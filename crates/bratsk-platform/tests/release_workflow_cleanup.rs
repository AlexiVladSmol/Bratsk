//! Изолированная регрессия очистки процессов шага `Test Rust workspace`
//! в `.github/workflows/release-linux.yml`.
//!
//! Шаг workflow извлекается из файла и запускается в отдельной сессии с
//! синтетическими `cargo` и (для ранней инициализации) `setsid`. Внешние
//! системные настройки и рабочий workflow не изменяются.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use support::{
    harness_thread_count, kill_group, kill_pids, process_alive, recorded_pids, session_of, session_pids,
    wait_harness_clean, write_script, CLEANUP_WITHIN, OPERATION_LIMIT,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_tests() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

const FAKE_CARGO_SH: &str = r#"#!/bin/sh
echo "$$" > "$BRATSK_TEST_CARGO_PID"
sleep 300 &
child=$!
echo "$$ $child" > "$BRATSK_TEST_TREE"
: > "$BRATSK_TEST_READY"
if [ "${BRATSK_FAKE_CARGO_MODE:-hang}" = "fail" ]; then
  exit 7
fi
wait "$child"
"#;

const FAKE_SETSID_SH: &str = r#"#!/bin/sh
echo "$$" > "$BRATSK_EARLY_PID"
sleep 300 &
echo "$!" > "$BRATSK_EARLY_CHILD"
: > "$BRATSK_EARLY_READY"
wait
"#;

fn workflow_test_script() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/release-linux.yml");
    let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("чтение {}: {error}", path.display()));
    let lines: Vec<&str> = text.lines().collect();
    let step = lines
        .iter()
        .position(|line| line.trim() == "- name: Test Rust workspace")
        .unwrap_or_else(|| panic!("в {} нет шага Test Rust workspace", path.display()));
    let mut raw: Vec<String> = Vec::new();
    let mut run_indent = None;
    for line in &lines[step + 1..] {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if run_indent.is_none() {
            if trimmed == "run: |" || trimmed == "run: |-" {
                run_indent = Some(indent);
            }
            continue;
        }
        let run_indent = run_indent.unwrap();
        if !trimmed.is_empty() && indent <= run_indent {
            break;
        }
        raw.push(line.to_string());
    }
    assert!(!raw.is_empty(), "не найден блок run шага Test Rust workspace");
    let base = raw
        .iter()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .expect("непустой блок скрипта");
    let script: Vec<String> = raw
        .iter()
        .map(|line| {
            if line.trim().is_empty() {
                String::new()
            } else {
                let indent = line.len() - line.trim_start().len();
                assert!(indent >= base, "неожиданный отступ в шаге workflow: {line:?}");
                line[base..].to_string()
            }
        })
        .collect();
    let script = format!("{}\n", script.join("\n"));
    assert!(script.contains("on_exit"), "в извлечённом скрипте нет on_exit");
    assert!(script.contains("cargo test --workspace"), "извлечён не тот шаг workflow");
    script
}

fn read_optional(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn wait_file(path: &Path, deadline: Instant, context: &str) {
    while !path.exists() {
        assert!(Instant::now() < deadline, "{context}: файл {} не появился", path.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_pid_file(path: &Path, deadline: Instant, context: &str) -> u32 {
    loop {
        if let Some(pid) = read_pid(path) {
            return pid;
        }
        assert!(Instant::now() < deadline, "{context}: PID в {} не появился", path.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_session_leader(pid: u32, deadline: Instant, context: &str) {
    loop {
        if session_of(pid) == Some(pid) {
            return;
        }
        assert!(Instant::now() < deadline, "{context}: PID {pid} не стал лидером сессии");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signal_pid(pid: u32, signal: &str) {
    let status = Command::new("/bin/sh")
        .args(["-c", "kill -s \"$2\" \"$1\"", "sh", &pid.to_string(), signal])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("запуск /bin/sh для сигнала");
    assert!(status.success(), "не удалось отправить {signal} PID {pid}: {status:?}");
}

fn wait_child(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => return Some(status),
            None if Instant::now() >= deadline => return None,
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[derive(Debug, Default)]
struct Leftovers {
    recorded: Vec<u32>,
    step_session: Vec<u32>,
    test_session: Vec<u32>,
    early_session: Vec<u32>,
}

impl Leftovers {
    fn is_empty(&self) -> bool {
        self.recorded.is_empty()
            && self.step_session.is_empty()
            && self.test_session.is_empty()
            && self.early_session.is_empty()
    }
}

fn scan_leftovers(
    recorded: &[u32],
    step_sid: u32,
    test_sid: Option<u32>,
    early_sid: Option<u32>,
) -> Leftovers {
    Leftovers {
        recorded: recorded.iter().copied().filter(|pid| process_alive(*pid)).collect(),
        step_session: session_pids(step_sid),
        test_session: test_sid.map(session_pids).unwrap_or_default(),
        early_session: early_sid.map(session_pids).unwrap_or_default(),
    }
}

fn wait_leftovers_clear(
    recorded: &[u32],
    step_sid: u32,
    test_sid: Option<u32>,
    early_sid: Option<u32>,
) -> (Leftovers, bool) {
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let leftovers = scan_leftovers(recorded, step_sid, test_sid, early_sid);
        if leftovers.is_empty() {
            return (leftovers, false);
        }
        if Instant::now() >= deadline {
            return (leftovers, true);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn cleanup_scenario(recorded: &[u32], sessions: &[u32]) -> Option<String> {
    let mut targets: Vec<u32> = Vec::new();
    for &pid in recorded {
        if process_alive(pid) && !targets.contains(&pid) {
            targets.push(pid);
        }
    }
    for &sid in sessions {
        for pid in session_pids(sid) {
            if !targets.contains(&pid) {
                targets.push(pid);
            }
        }
    }
    if targets.is_empty() {
        return None;
    }
    let kill_result = kill_pids(&targets);
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let alive: Vec<u32> = targets.iter().copied().filter(|pid| process_alive(*pid)).collect();
        if alive.is_empty() {
            return kill_result.err();
        }
        if Instant::now() >= deadline {
            let detail = kill_result.err().map(|error| format!("; {error}")).unwrap_or_default();
            return Some(format!("очистка: остались живы {alive:?}{detail}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Paths {
    root: PathBuf,
    runner_temp: PathBuf,
    sidfile: PathBuf,
    stdout: PathBuf,
    stderr: PathBuf,
    cargo_pid: PathBuf,
    tree: PathBuf,
    ready: PathBuf,
    early_pid: PathBuf,
    early_child: PathBuf,
    early_ready: PathBuf,
}

fn paths(root: &Path) -> Paths {
    Paths {
        root: root.to_path_buf(),
        runner_temp: root.join("runner"),
        sidfile: root.join("runner/diagnostics/command.sid"),
        stdout: root.join("step.stdout"),
        stderr: root.join("step.stderr"),
        cargo_pid: root.join("cargo.pid"),
        tree: root.join("tree.pids"),
        ready: root.join("cargo.ready"),
        early_pid: root.join("early.pid"),
        early_child: root.join("early.child"),
        early_ready: root.join("early.ready"),
    }
}

fn spawn_step(paths: &Paths, script: &str, fake_setsid: bool, cargo_mode: &str) -> (Child, String) {
    fs::create_dir_all(&paths.runner_temp).unwrap();
    let bin = paths.root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    write_script(&bin, "cargo", FAKE_CARGO_SH);
    if fake_setsid {
        write_script(&bin, "setsid", FAKE_SETSID_SH);
    }
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    let stdout = fs::File::create(&paths.stdout).unwrap();
    let stderr = fs::File::create(&paths.stderr).unwrap();
    let child = Command::new("/usr/bin/setsid")
        .args(["--wait", "bash", "-c", script])
        .env_remove("BASH_ENV")
        .env_remove("ENV")
        .env("PATH", &path)
        .env("HOME", &paths.root)
        .env("RUNNER_TEMP", &paths.runner_temp)
        .env("BRATSK_FAKE_CARGO_MODE", cargo_mode)
        .env("BRATSK_TEST_CARGO_PID", &paths.cargo_pid)
        .env("BRATSK_TEST_TREE", &paths.tree)
        .env("BRATSK_TEST_READY", &paths.ready)
        .env("BRATSK_EARLY_PID", &paths.early_pid)
        .env("BRATSK_EARLY_CHILD", &paths.early_child)
        .env("BRATSK_EARLY_READY", &paths.early_ready)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("запуск шага workflow");
    (child, path)
}

fn fixture_detail(
    status: Option<ExitStatus>,
    leftovers: &Leftovers,
    timed_out: bool,
    cleanup: &Option<String>,
    paths: &Paths,
) -> String {
    format!(
        "status={status:?}, timed_out={timed_out}, leftovers={leftovers:?}, cleanup={cleanup:?}, stdout={:?}, stderr={:?}",
        read_optional(&paths.stdout),
        read_optional(&paths.stderr)
    )
}

fn run_interrupt_scenario(signal: &str, expected_code: i32, early: bool) {
    let _guard = lock_tests();
    let script = workflow_test_script();
    let tmp = tempfile::tempdir().unwrap();
    let paths = paths(tmp.path());
    let before = harness_thread_count();
    let started = Instant::now();
    let (mut step, _path) = spawn_step(&paths, &script, early, "hang");
    let step_pid = step.id();
    let ready_deadline = Instant::now() + OPERATION_LIMIT;
    wait_session_leader(step_pid, ready_deadline, "шаг workflow");
    let step_sid = session_of(step_pid).expect("SID шага workflow");

    let mut recorded = Vec::new();
    let mut test_sid = None;
    let mut early_sid = None;
    if early {
        wait_file(&paths.early_ready, ready_deadline, "ранняя инициализация");
        assert!(
            !paths.sidfile.exists()
                || fs::read_to_string(&paths.sidfile).is_ok_and(|text| text.trim().is_empty()),
            "до ранней инициализации sidfile должен отсутствовать"
        );
        let test_pid = wait_pid_file(&paths.early_pid, ready_deadline, "ранний test_pid");
        let child = wait_pid_file(&paths.early_child, ready_deadline, "ранний потомок");
        assert!(process_alive(test_pid), "ранний test_pid {test_pid} не жив");
        assert!(process_alive(child), "ранний потомок {child} не жив");
        recorded.extend([test_pid, child]);
    } else {
        wait_file(&paths.ready, ready_deadline, "cargo");
        let sid = wait_pid_file(&paths.sidfile, ready_deadline, "sidfile");
        let cargo = wait_pid_file(&paths.cargo_pid, ready_deadline, "PID cargo");
        let tree_path = paths.tree.to_string_lossy().into_owned();
        recorded.push(sid);
        recorded.push(cargo);
        recorded.extend(recorded_pids(&tree_path));
        assert_ne!(sid, step_sid, "sidfile не должен указывать на сессию шага");
        assert_eq!(session_of(sid), Some(sid), "PID из sidfile должен быть лидером сессии");
        test_sid = Some(sid);
    }

    signal_pid(step_pid, signal);
    let status = match wait_child(&mut step, started + OPERATION_LIMIT) {
        Some(status) => Some(status),
        None => {
            let _ = kill_group(step_pid);
            let _ = step.kill();
            let _ = step.wait();
            let cleanup = cleanup_scenario(&recorded, &[step_sid]);
            panic!(
                "шаг workflow не завершился после {signal}: {}",
                fixture_detail(None, &Leftovers::default(), true, &cleanup, &paths)
            );
        }
    };

    if early {
        early_sid = Some(step_sid);
    }
    let (leftovers, still_present) = wait_leftovers_clear(&recorded, step_sid, test_sid, early_sid);
    let mut sessions = vec![step_sid];
    if let Some(sid) = test_sid {
        sessions.push(sid);
    }
    let cleanup = cleanup_scenario(&recorded, &sessions);
    let detail = fixture_detail(status, &leftovers, still_present, &cleanup, &paths);

    assert!(cleanup.is_none(), "не удалось убрать процессы сценария: {detail}");
    wait_harness_clean(before, None, "release_workflow_cleanup").unwrap_or_else(|error| {
        panic!("{error}: {detail}");
    });
    assert_eq!(
        status.as_ref().and_then(ExitStatus::code),
        Some(expected_code),
        "статус шага после {signal} не сохранён: {detail}"
    );
    assert!(!still_present, "после {signal} остались свои процессы: {detail}");
}

#[test]
fn workflow_step_term_cleans_session_and_preserves_status() {
    run_interrupt_scenario("TERM", 143, false);
}

#[test]
fn workflow_step_int_cleans_session_and_preserves_status() {
    run_interrupt_scenario("INT", 130, false);
}

#[test]
fn workflow_step_early_term_cleans_test_pid_and_preserves_status() {
    run_interrupt_scenario("TERM", 143, true);
}

#[test]
fn workflow_step_early_int_cleans_test_pid_and_preserves_status() {
    run_interrupt_scenario("INT", 130, true);
}

#[test]
fn workflow_step_preserves_failing_cargo_status_after_cleanup() {
    let _guard = lock_tests();
    let script = workflow_test_script();
    let tmp = tempfile::tempdir().unwrap();
    let paths = paths(tmp.path());
    let before = harness_thread_count();
    let started = Instant::now();
    let (mut step, _path) = spawn_step(&paths, &script, false, "fail");
    let step_pid = step.id();
    let ready_deadline = Instant::now() + OPERATION_LIMIT;
    wait_session_leader(step_pid, ready_deadline, "шаг workflow");
    let step_sid = session_of(step_pid).expect("SID шага workflow");
    wait_file(&paths.ready, ready_deadline, "cargo");
    let sid = wait_pid_file(&paths.sidfile, ready_deadline, "sidfile");
    let tree_path = paths.tree.to_string_lossy().into_owned();
    let mut recorded = vec![sid];
    recorded.extend(recorded_pids(&tree_path));

    let status = match wait_child(&mut step, started + OPERATION_LIMIT) {
        Some(status) => status,
        None => {
            let _ = kill_group(step_pid);
            let _ = step.kill();
            let _ = step.wait();
            let cleanup = cleanup_scenario(&recorded, &[step_sid]);
            panic!(
                "шаг workflow не завершился при коде отказа cargo: {}",
                fixture_detail(None, &Leftovers::default(), true, &cleanup, &paths)
            );
        }
    };
    let (leftovers, still_present) = wait_leftovers_clear(&recorded, step_sid, Some(sid), None);
    let cleanup = cleanup_scenario(&recorded, &[step_sid, sid]);
    let detail = fixture_detail(Some(status), &leftovers, still_present, &cleanup, &paths);
    assert!(cleanup.is_none(), "не удалось убрать процессы сценария: {detail}");
    wait_harness_clean(before, None, "release_workflow_cleanup").unwrap_or_else(|error| {
        panic!("{error}: {detail}");
    });
    assert_eq!(status.code(), Some(7), "код отказа cargo не сохранён: {detail}");
    assert!(!still_present, "после отказа cargo остались свои процессы: {detail}");
}
