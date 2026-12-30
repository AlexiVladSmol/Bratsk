//! Регрессия изоляции завершения тестовой группы процессов.
//!
//! В procps 3.3.17 (Ubuntu 22.04) внешний `kill -9 -<pgid>` из-за ошибки
//! разбора аргументов превращается в `kill(0, SIGKILL)` и завершает группу
//! вызывающего процесса. Тестовая обвязка не должна использовать внешний
//! `kill` или `sh` из PATH: worker и его цель изолированы в собственных
//! группах, а синтетические `kill` и `sh` в PATH лишь имитируют опасный разбор
//! и фиксируют любое обращение.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use support::{
    descendant_pids, harness_thread_count, kill_group, kill_pids, process_alive, recorded_pids, run_worker,
    wait_harness_clean, write_script, CLEANUP_WITHIN, OPERATION_LIMIT,
};

const DRIVER_TIMEOUT: Duration = Duration::from_secs(10);

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_tests() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

const FAKE_KILL_SH: &str = r#"#!/bin/sh
if [ -n "$BRATSK_FAKE_KILL_LOG" ]; then
  printf 'external kill: %s\n' "$*" >> "$BRATSK_FAKE_KILL_LOG"
fi
case "$1 $2" in
  "-9 -"*)
    # Как procps 3.3.17: отрицательный PID после числового сигнала
    # разбирается как PID 0 — сигнал всей группе вызывающего процесса.
    kill -s KILL 0
    exit 0
    ;;
esac
exit 1
"#;

const FAKE_SH_SH: &str = r#"#!/bin/sh
if [ -n "$BRATSK_FAKE_KILL_LOG" ]; then
  printf 'external sh: %s\n' "$*" >> "$BRATSK_FAKE_KILL_LOG"
fi
exit 1
"#;

struct FakeEnv {
    path: String,
    log: PathBuf,
    pidfile: PathBuf,
}

fn fake_kill_env(root: &Path) -> FakeEnv {
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    write_script(&bin, "kill", FAKE_KILL_SH);
    write_script(&bin, "sh", FAKE_SH_SH);
    let log = root.join("kill.log");
    let pidfile = root.join("target.pids");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    FakeEnv { path, log, pidfile }
}

fn read_optional(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn wait_pids_dead(pids: &[u32], context: &str) -> Result<(), String> {
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let alive: Vec<u32> = pids.iter().copied().filter(|pid| process_alive(*pid)).collect();
        if alive.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("{context}: за {CLEANUP_WITHIN:?} остались живы {alive:?}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn cleanup_recorded(pidfile: &Path) -> Result<(), String> {
    let path = pidfile.to_string_lossy().into_owned();
    let kill_result = kill_pids(&recorded_pids(&path));
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let alive: Vec<u32> = recorded_pids(&path).into_iter().filter(|pid| process_alive(*pid)).collect();
        if alive.is_empty() {
            return kill_result;
        }
        if Instant::now() >= deadline {
            let detail = kill_result.err().map(|error| format!("; {error}")).unwrap_or_default();
            return Err(format!(
                "записанные потомки не завершились за {CLEANUP_WITHIN:?}: {alive:?}{detail}"
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn collect_leftovers(pidfile: &Path, self_pidfile: &Path, extra: &[u32]) -> Vec<u32> {
    let recorded = recorded_pids(&pidfile.to_string_lossy());
    let self_pid = read_pid(self_pidfile);
    let mut leftovers = Vec::new();
    for pid in recorded.into_iter().chain(self_pid).chain(extra.iter().copied()) {
        if process_alive(pid) && !leftovers.contains(&pid) {
            leftovers.push(pid);
        }
    }
    leftovers
}

fn cleanup_driver(
    driver_pid: u32,
    driver: &mut std::process::Child,
    descendants: &[u32],
    pidfile: &Path,
    self_pidfile: &Path,
) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(error) = kill_group(driver_pid) {
        errors.push(error);
    }
    if let Err(error) = driver.kill() {
        errors.push(format!("driver.kill: {error}"));
    }
    if let Err(error) = driver.wait() {
        errors.push(format!("driver.wait: {error}"));
    }
    if let Err(error) = kill_pids(descendants) {
        errors.push(error);
    }
    if let Err(error) = cleanup_recorded(pidfile) {
        errors.push(error);
    }
    if let Some(pid) = read_pid(self_pidfile) {
        if process_alive(pid) {
            if let Err(error) = kill_pids(&[pid]) {
                errors.push(error);
            }
            if let Err(error) = wait_pids_dead(&[pid], "PID worker драйвера") {
                errors.push(error);
            }
        }
    }
    if let Err(error) = wait_pids_dead(descendants, "потомки драйвера") {
        errors.push(error);
    }
    errors
}

#[derive(Debug)]
struct DriverOutcome {
    status: Option<ExitStatus>,
    result: String,
    log_text: String,
    driver_stdout: String,
    driver_stderr: String,
    elapsed: Duration,
    timed_out: bool,
    leftovers: Vec<u32>,
    cleanup_errors: Vec<String>,
    recorded_count: usize,
}

impl DriverOutcome {
    fn detail(&self) -> String {
        format!(
            "status={:?}, timed_out={}, elapsed={:?}, leftovers={:?}, cleanup_errors={:?}, recorded_count={}, result={:?}, log={:?}, driver_stdout={:?}, driver_stderr={:?}",
            self.status,
            self.timed_out,
            self.elapsed,
            self.leftovers,
            self.cleanup_errors,
            self.recorded_count,
            self.result,
            self.log_text,
            self.driver_stdout,
            self.driver_stderr
        )
    }
}

fn drive_worker(
    root: &Path,
    inner_worker: &str,
    inner_limit: Duration,
    fake: &FakeEnv,
    self_pidfile: &Path,
) -> DriverOutcome {
    let result_path = root.join("driver.result");
    let stdout_path = root.join("driver.stdout");
    let stderr_path = root.join("driver.stderr");
    let escape_pidfile = root.join("escape.pids");
    for path in
        [&fake.log, &fake.pidfile, self_pidfile, &escape_pidfile, &result_path, &stdout_path, &stderr_path]
    {
        let _ = fs::remove_file(path);
    }
    let stdout = fs::File::create(&stdout_path).unwrap();
    let stderr = fs::File::create(&stderr_path).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut driver = Command::new(exe)
        .args(["--ignored", "--exact", "run_worker_driver", "--nocapture"])
        .env("PATH", &fake.path)
        .env("BRATSK_FAKE_PATH", &fake.path)
        .env("BRATSK_FAKE_KILL_LOG", &fake.log)
        .env("BRATSK_FAKE_PIDFILE", &fake.pidfile)
        .env("BRATSK_FAKE_SELF_PIDFILE", self_pidfile)
        .env("BRATSK_ESCAPE_PIDFILE", &escape_pidfile)
        .env("BRATSK_DRIVER_WORKER", inner_worker)
        .env("BRATSK_DRIVER_LIMIT_MS", inner_limit.as_millis().to_string())
        .env("BRATSK_DRIVER_RESULT", &result_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .process_group(0)
        .spawn()
        .unwrap();
    let driver_pid = driver.id();
    let started = Instant::now();
    let deadline = started + DRIVER_TIMEOUT;
    let mut timed_out = false;
    let mut status = None;
    let mut cleanup_errors = Vec::new();
    loop {
        match driver.try_wait() {
            Ok(Some(exit)) => {
                status = Some(exit);
                break;
            }
            Ok(None) if Instant::now() >= deadline => {
                timed_out = true;
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                let descendants = descendant_pids(driver_pid);
                let leftovers = collect_leftovers(&fake.pidfile, self_pidfile, &descendants);
                let errors =
                    cleanup_driver(driver_pid, &mut driver, &descendants, &fake.pidfile, self_pidfile);
                panic!("run_worker_driver: try_wait: {error}; оставшиеся {leftovers:?}; очистка: {errors:?}");
            }
        }
    }
    let elapsed = started.elapsed();
    let descendants = if timed_out { descendant_pids(driver_pid) } else { Vec::new() };
    let recorded_count = recorded_pids(&fake.pidfile.to_string_lossy()).len();
    let leftovers = collect_leftovers(&fake.pidfile, self_pidfile, &descendants);
    if timed_out {
        let errors = cleanup_driver(driver_pid, &mut driver, &descendants, &fake.pidfile, self_pidfile);
        cleanup_errors.extend(errors);
    } else {
        if let Err(error) = cleanup_recorded(&fake.pidfile) {
            cleanup_errors.push(error);
        }
        if let Some(pid) = read_pid(self_pidfile) {
            if process_alive(pid) {
                if let Err(error) = kill_pids(&[pid]) {
                    cleanup_errors.push(error);
                }
                if let Err(error) = wait_pids_dead(&[pid], "PID worker драйвера") {
                    cleanup_errors.push(error);
                }
            }
        }
    }
    DriverOutcome {
        status,
        result: read_optional(&result_path),
        log_text: read_optional(&fake.log),
        driver_stdout: read_optional(&stdout_path),
        driver_stderr: read_optional(&stderr_path),
        elapsed,
        timed_out,
        leftovers,
        cleanup_errors,
        recorded_count,
    }
}

#[test]
fn group_cleanup_does_not_trigger_procps_negative_pid_bug() {
    let _guard = lock_tests();
    let tmp = tempfile::tempdir().unwrap();
    let fake = fake_kill_env(tmp.path());
    let stdout_path = tmp.path().join("stdout.log");
    let stderr_path = tmp.path().join("stderr.log");
    let stdout = fs::File::create(&stdout_path).unwrap();
    let stderr = fs::File::create(&stderr_path).unwrap();
    let exe = std::env::current_exe().unwrap();
    let before = harness_thread_count();
    let mut child = Command::new(exe)
        .args(["--ignored", "--exact", "group_kill_worker", "--nocapture"])
        .env("PATH", &fake.path)
        .env("BRATSK_FAKE_KILL_LOG", &fake.log)
        .env("BRATSK_TARGET_PIDFILE", &fake.pidfile)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .process_group(0)
        .spawn()
        .unwrap();
    let child_pid = child.id();
    let deadline = Instant::now() + OPERATION_LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let group_result = kill_group(child_pid);
                let kill_result = child.kill();
                let wait_result = child.wait();
                let cleanup = cleanup_recorded(&fake.pidfile);
                panic!(
                    "worker не завершился за {OPERATION_LIMIT:?}; kill_group={group_result:?}, kill={kill_result:?}, wait={wait_result:?}, очистка={cleanup:?}"
                );
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                let group_result = kill_group(child_pid);
                let kill_result = child.kill();
                let wait_result = child.wait();
                let cleanup = cleanup_recorded(&fake.pidfile);
                panic!(
                    "try_wait: {error}; kill_group={group_result:?}, kill={kill_result:?}, wait={wait_result:?}, очистка={cleanup:?}"
                );
            }
        }
    };
    let cleanup = cleanup_recorded(&fake.pidfile);
    let out = read_optional(&stdout_path);
    let err = read_optional(&stderr_path);
    let log_text = read_optional(&fake.log);
    let context = format!("stdout:\n{out}\nstderr:\n{err}\nkill.log:\n{log_text}");
    assert!(cleanup.is_ok(), "ошибка очистки: {cleanup:?}\n{context}");
    assert!(status.success(), "worker завершился неуспешно: {status:?}\n{context}");
    assert!(log_text.is_empty(), "вызван внешний kill/sh: {log_text}");
    let pidfile_text = fake.pidfile.to_string_lossy().into_owned();
    wait_harness_clean(before, Some(&pidfile_text), "group_cleanup").unwrap();
}

#[test]
fn kill_group_zero_is_ignored_safely() {
    let _guard = lock_tests();
    let tmp = tempfile::tempdir().unwrap();
    let fake = fake_kill_env(tmp.path());
    let marker = tmp.path().join("zero.marker");
    let marker_text = marker.to_string_lossy().into_owned();
    let log_text_path = fake.log.to_string_lossy().into_owned();
    let envs = [
        ("PATH", fake.path.as_str()),
        ("BRATSK_FAKE_KILL_LOG", log_text_path.as_str()),
        ("BRATSK_ZERO_MARKER", marker_text.as_str()),
    ];
    let before = harness_thread_count();
    let started = Instant::now();
    run_worker("kill_group_zero_worker", &envs, Duration::from_secs(10))
        .expect("kill_group(0) должен быть безопасным no-op в изолированной группе");
    assert!(started.elapsed() < OPERATION_LIMIT, "сценарий занял {:?}", started.elapsed());
    let log_text = read_optional(&fake.log);
    assert!(log_text.is_empty(), "вызван внешний kill/sh: {log_text}");
    assert_eq!(read_optional(&marker), "alive\n");
    wait_harness_clean(before, None, "kill_group_zero").unwrap();
}

#[test]
fn kill_pids_ignores_zero_and_own_pid() {
    let _guard = lock_tests();
    let tmp = tempfile::tempdir().unwrap();
    let fake = fake_kill_env(tmp.path());
    let marker = tmp.path().join("filter.marker");
    let marker_text = marker.to_string_lossy().into_owned();
    let log_text_path = fake.log.to_string_lossy().into_owned();
    let envs = [
        ("PATH", fake.path.as_str()),
        ("BRATSK_FAKE_KILL_LOG", log_text_path.as_str()),
        ("BRATSK_FILTER_MARKER", marker_text.as_str()),
    ];
    let before = harness_thread_count();
    let started = Instant::now();
    run_worker("kill_pids_filter_target", &envs, Duration::from_secs(10))
        .expect("kill_pids должен игнорировать 0 и собственный PID");
    assert!(started.elapsed() < OPERATION_LIMIT, "сценарий занял {:?}", started.elapsed());
    let log_text = read_optional(&fake.log);
    assert!(log_text.is_empty(), "вызван внешний kill/sh: {log_text}");
    assert_eq!(read_optional(&marker), "alive\n");
    wait_harness_clean(before, None, "kill_pids_filter").unwrap();
}

#[test]
fn run_worker_timeout_cleans_descendant_without_external_kill() {
    let _guard = lock_tests();
    let tmp = tempfile::tempdir().unwrap();
    let fake = fake_kill_env(tmp.path());
    let self_pidfile = tmp.path().join("worker.self.pid");
    let before = harness_thread_count();
    let outcome =
        drive_worker(tmp.path(), "run_worker_timeout_target", Duration::from_secs(2), &fake, &self_pidfile);
    let context = outcome.detail();
    let pidfile_text = fake.pidfile.to_string_lossy().into_owned();
    assert!(!outcome.timed_out, "run_worker завис: {context}");
    assert!(
        outcome.status.as_ref().is_some_and(|status| status.success()),
        "драйвер завершился неуспешно: {context}"
    );
    assert!(outcome.result.starts_with("ERR:"), "ожидалась ошибка таймаута: {context}");
    assert!(outcome.result.contains("worker не завершился за"), "нет диагностики таймаута: {context}");
    assert!(outcome.result.contains("timeout-stdout-marker"), "потерян stdout worker: {context}");
    assert!(outcome.result.contains("timeout-stderr-marker"), "потерян stderr worker: {context}");
    assert!(outcome.recorded_count >= 2, "потомок не записан в pidfile: {context}");
    assert!(outcome.log_text.is_empty(), "вызван внешний kill/sh: {}", outcome.log_text);
    assert!(outcome.leftovers.is_empty(), "после run_worker остались живые процессы: {context}");
    assert!(outcome.cleanup_errors.is_empty(), "ошибки уборки: {context}");
    assert!(outcome.elapsed < OPERATION_LIMIT, "сценарий занял {:?}: {context}", outcome.elapsed);
    wait_harness_clean(before, Some(&pidfile_text), "run_worker_timeout").unwrap();
}

#[test]
fn run_worker_nonzero_exit_cleans_descendant_without_hang() {
    let _guard = lock_tests();
    let tmp = tempfile::tempdir().unwrap();
    let fake = fake_kill_env(tmp.path());
    let self_pidfile = tmp.path().join("worker.self.pid");
    let before = harness_thread_count();
    let outcome =
        drive_worker(tmp.path(), "run_worker_nonzero_target", Duration::from_secs(5), &fake, &self_pidfile);
    let context = outcome.detail();
    let pidfile_text = fake.pidfile.to_string_lossy().into_owned();
    assert!(!outcome.timed_out, "run_worker завис на ненулевом выходе: {context}");
    assert!(
        outcome.status.as_ref().is_some_and(|status| status.success()),
        "драйвер завершился неуспешно: {context}"
    );
    assert!(outcome.result.starts_with("ERR:"), "ожидалась ошибка worker: {context}");
    assert!(outcome.result.contains("код Some(7)"), "потерян код выхода: {context}");
    assert!(outcome.result.contains("nonzero-stdout-marker"), "потерян stdout worker: {context}");
    assert!(outcome.result.contains("nonzero-stderr-marker"), "потерян stderr worker: {context}");
    assert!(outcome.recorded_count >= 2, "потомок не записан в pidfile: {context}");
    assert!(outcome.log_text.is_empty(), "вызван внешний kill/sh: {}", outcome.log_text);
    assert!(outcome.leftovers.is_empty(), "после run_worker остались живые процессы: {context}");
    assert!(outcome.cleanup_errors.is_empty(), "ошибки уборки: {context}");
    assert!(outcome.elapsed < OPERATION_LIMIT, "сценарий занял {:?}: {context}", outcome.elapsed);
    wait_harness_clean(before, Some(&pidfile_text), "run_worker_nonzero").unwrap();
}

#[test]
fn run_worker_success_unclosed_pipe_preserves_partial_output_and_cleans_descendant() {
    let _guard = lock_tests();
    let tmp = tempfile::tempdir().unwrap();
    let fake = fake_kill_env(tmp.path());
    let self_pidfile = tmp.path().join("worker.self.pid");
    let before = harness_thread_count();
    let started = Instant::now();
    let outcome = drive_worker(
        tmp.path(),
        "run_worker_unclosed_success_target",
        Duration::from_secs(5),
        &fake,
        &self_pidfile,
    );
    let elapsed = started.elapsed();
    let context = outcome.detail();
    let pidfile_text = fake.pidfile.to_string_lossy().into_owned();
    assert!(!outcome.timed_out, "run_worker завис на незакрытой трубе: {context}");
    assert!(
        outcome.status.as_ref().is_some_and(|status| status.success()),
        "драйвер завершился неуспешно: {context}"
    );
    assert!(outcome.result.starts_with("ERR:"), "ожидалась ошибка незакрытого вывода: {context}");
    assert!(outcome.result.contains("вывод не закрыт"), "нет диагностики незакрытого вывода: {context}");
    assert!(outcome.result.contains("unclosed-success-stdout-marker"), "потерян частичный stdout: {context}");
    assert!(outcome.result.contains("unclosed-success-stderr-marker"), "потерян частичный stderr: {context}");
    assert!(outcome.recorded_count >= 2, "потомок не записан в pidfile: {context}");
    assert!(outcome.log_text.is_empty(), "вызван внешний kill/sh: {}", outcome.log_text);
    assert!(outcome.leftovers.is_empty(), "после run_worker остались живые процессы: {context}");
    assert!(outcome.cleanup_errors.is_empty(), "ошибки уборки: {context}");
    assert!(elapsed < OPERATION_LIMIT, "сценарий занял {elapsed:?}: {context}");
    wait_harness_clean(before, Some(&pidfile_text), "run_worker_unclosed_success").unwrap();
}

#[test]
fn run_worker_timeout_unclosed_pipe_preserves_partial_output_and_cleans() {
    let _guard = lock_tests();
    let tmp = tempfile::tempdir().unwrap();
    let fake = fake_kill_env(tmp.path());
    let self_pidfile = tmp.path().join("worker.self.pid");
    let escape_pidfile = tmp.path().join("escape.pids");
    let before = harness_thread_count();
    let started = Instant::now();
    let outcome = drive_worker(
        tmp.path(),
        "run_worker_unclosed_timeout_target",
        Duration::from_secs(2),
        &fake,
        &self_pidfile,
    );
    let elapsed = started.elapsed();
    let escaped = recorded_pids(&escape_pidfile.to_string_lossy());
    let escape_cleanup = cleanup_recorded(&escape_pidfile);
    let context = outcome.detail();
    let pidfile_text = fake.pidfile.to_string_lossy().into_owned();
    assert!(!outcome.timed_out, "run_worker завис на незакрытой трубе: {context}");
    assert!(
        outcome.status.as_ref().is_some_and(|status| status.success()),
        "драйвер завершился неуспешно: {context}"
    );
    assert!(outcome.result.starts_with("ERR:"), "ожидалась ошибка таймаута: {context}");
    assert!(outcome.result.contains("worker не завершился за"), "нет диагностики таймаута: {context}");
    assert!(
        outcome.result.contains("вывод не закрыт за отведённое время"),
        "нет диагностики незакрытой трубы: {context}"
    );
    assert!(outcome.result.contains("unclosed-timeout-stdout-marker"), "потерян частичный stdout: {context}");
    assert!(outcome.result.contains("unclosed-timeout-stderr-marker"), "потерян частичный stderr: {context}");
    assert!(escaped.len() >= 2, "незаписанный потомок не оставил PID: {context}");
    assert!(escape_cleanup.is_ok(), "ошибка очистки незаписанного потомка: {escape_cleanup:?}");
    wait_pids_dead(&escaped, "незаписанный потомок").unwrap();
    assert!(outcome.log_text.is_empty(), "вызван внешний kill/sh: {}", outcome.log_text);
    assert!(outcome.leftovers.is_empty(), "после run_worker остались живые записанные процессы: {context}");
    assert!(outcome.cleanup_errors.is_empty(), "ошибки уборки: {context}");
    assert!(elapsed < OPERATION_LIMIT, "сценарий занял {elapsed:?}: {context}");
    wait_harness_clean(before, Some(&pidfile_text), "run_worker_unclosed_timeout").unwrap();
}

#[test]
#[ignore = "worker"]
fn run_worker_driver() {
    let worker = std::env::var("BRATSK_DRIVER_WORKER").unwrap();
    let limit_ms: u64 = std::env::var("BRATSK_DRIVER_LIMIT_MS").unwrap().parse().unwrap();
    let result_path = std::env::var("BRATSK_DRIVER_RESULT").unwrap();
    let path = std::env::var("BRATSK_FAKE_PATH").unwrap();
    let log = std::env::var("BRATSK_FAKE_KILL_LOG").unwrap();
    let pidfile = std::env::var("BRATSK_FAKE_PIDFILE").unwrap();
    let self_pidfile = std::env::var("BRATSK_FAKE_SELF_PIDFILE").unwrap();
    let envs = [
        ("PATH", path.as_str()),
        ("BRATSK_FAKE_KILL_LOG", log.as_str()),
        ("BRATSK_FAKE_PIDFILE", pidfile.as_str()),
        ("BRATSK_FAKE_SELF_PIDFILE", self_pidfile.as_str()),
    ];
    let outcome = match run_worker(&worker, &envs, Duration::from_millis(limit_ms)) {
        Ok(()) => "OK".to_owned(),
        Err(error) => format!("ERR:{error}"),
    };
    fs::write(result_path, outcome).unwrap();
}

fn record_self_pid() {
    let path = std::env::var("BRATSK_FAKE_SELF_PIDFILE").expect("BRATSK_FAKE_SELF_PIDFILE");
    fs::write(path, std::process::id().to_string()).unwrap();
}

// Потомок намеренно удерживает унаследованные stdout/stderr и не ожидается здесь:
// его должны завершить run_worker и очистка теста.
#[allow(clippy::zombie_processes)]
fn spawn_holding_descendant_to(pidfile_var: &str) {
    let pidfile = std::env::var(pidfile_var).unwrap_or_else(|_| panic!("{pidfile_var}"));
    let _child = Command::new("/bin/sh")
        .args(["-c", "sleep 30 & echo \"$$ $!\" > \"$1\"; wait", "sh", &pidfile])
        .stdin(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("запуск удерживающего stdout/stderr потомка");
    let deadline = Instant::now() + CLEANUP_WITHIN;
    while !fs::read_to_string(&pidfile).is_ok_and(|text| text.split_whitespace().count() >= 2) {
        assert!(Instant::now() < deadline, "потомок не записал PID в {pidfile}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spawn_holding_descendant() {
    spawn_holding_descendant_to("BRATSK_FAKE_PIDFILE");
}

#[test]
#[ignore = "worker"]
fn run_worker_timeout_target() {
    record_self_pid();
    spawn_holding_descendant();
    println!("timeout-stdout-marker");
    eprintln!("timeout-stderr-marker");
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
#[ignore = "worker"]
fn run_worker_nonzero_target() {
    record_self_pid();
    spawn_holding_descendant();
    println!("nonzero-stdout-marker");
    eprintln!("nonzero-stderr-marker");
    std::io::stdout().flush().unwrap();
    std::process::exit(7);
}

#[test]
#[ignore = "worker"]
fn run_worker_unclosed_success_target() {
    record_self_pid();
    spawn_holding_descendant();
    println!("unclosed-success-stdout-marker");
    eprintln!("unclosed-success-stderr-marker");
    std::io::stdout().flush().unwrap();
    std::io::stderr().flush().unwrap();
}

#[test]
#[ignore = "worker"]
fn run_worker_unclosed_timeout_target() {
    record_self_pid();
    spawn_holding_descendant_to("BRATSK_ESCAPE_PIDFILE");
    println!("unclosed-timeout-stdout-marker");
    eprintln!("unclosed-timeout-stderr-marker");
    std::io::stdout().flush().unwrap();
    std::io::stderr().flush().unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
#[ignore = "worker"]
fn kill_group_zero_worker() {
    let marker = std::env::var("BRATSK_ZERO_MARKER").expect("BRATSK_ZERO_MARKER");
    kill_group(0).expect("kill_group(0) должен быть безопасным no-op");
    fs::write(marker, "alive\n").unwrap();
}

#[test]
#[ignore = "worker"]
fn kill_pids_filter_target() {
    let marker = std::env::var("BRATSK_FILTER_MARKER").expect("BRATSK_FILTER_MARKER");
    kill_pids(&[0, std::process::id(), u32::MAX]).expect("некорректные PID должны игнорироваться");
    fs::write(marker, "alive\n").unwrap();
}

#[test]
#[ignore = "worker"]
fn group_kill_worker() {
    let pidfile = PathBuf::from(std::env::var_os("BRATSK_TARGET_PIDFILE").unwrap());
    let mut target = Command::new("/bin/sh")
        .args(["-c", "sleep 30 & echo \"$$ $!\" > \"$1\"; wait", "sh"])
        .arg(&pidfile)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let pgid = target.id();
    let deadline = Instant::now() + CLEANUP_WITHIN;
    while !fs::read_to_string(&pidfile).is_ok_and(|text| text.split_whitespace().count() >= 2) {
        assert!(Instant::now() < deadline, "целевая группа не записала PID");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pids = recorded_pids(&pidfile.to_string_lossy());
    kill_group(pgid).expect("kill_group собственной изолированной группы");
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let alive: Vec<u32> = pids.iter().copied().filter(|pid| process_alive(*pid)).collect();
        if !process_alive(pgid) && alive.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "группа {pgid} не освободилась: живы {alive:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let wait_result = target.wait();
    assert!(wait_result.is_ok(), "ожидание целевой группы: {wait_result:?}");
    let log = std::env::var_os("BRATSK_FAKE_KILL_LOG")
        .map(|path| fs::read_to_string(path).unwrap_or_default())
        .unwrap_or_default();
    assert!(log.is_empty(), "вызван внешний kill/sh: {log}");
}
