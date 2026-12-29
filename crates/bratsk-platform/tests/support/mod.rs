//! Общие помощники автономных Linux-тестов завершения подпроцессов.
//!
//! Тесты используют только синтетические скрипты в отдельном каталоге PATH,
//! временный XDG-каталог и изолированную группу процессов.
#![allow(dead_code)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;

/// Согласованный срок возврата потоков и потомков к исходному числу после операции.
pub const CLEANUP_WITHIN: Duration = Duration::from_secs(5);
/// Верхняя граница всей операции с таймаутом, включая очистку внутри неё.
pub const OPERATION_LIMIT: Duration = Duration::from_secs(15);
/// Ограничение времени worker-процесса для одного сценария.
pub const WORKER_LIMIT: Duration = Duration::from_secs(25);
/// Ограничение времени worker-процесса для серии таймаутов.
pub const SERIES_WORKER_LIMIT: Duration = Duration::from_secs(35);

pub fn write_script(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

pub fn thread_count() -> usize {
    fs::read_dir("/proc/self/task").expect("Linux /proc/self/task").count()
}

fn stat_state_and_ppid(pid: u32) -> Option<(char, u32)> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = text.rsplit_once(')')?.1;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse().ok()?;
    Some((state, ppid))
}

pub fn process_alive(pid: u32) -> bool {
    stat_state_and_ppid(pid).is_some_and(|(state, _)| state != 'Z' && state != 'X')
}

pub fn direct_children() -> Vec<u32> {
    let me = std::process::id();
    let mut children = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return children;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Some((state, ppid)) = stat_state_and_ppid(pid) else {
            continue;
        };
        // Зомби — тоже невозвращённый дочерний процесс: родитель не выполнил wait.
        if ppid == me && state != 'X' {
            children.push(pid);
        }
    }
    children
}

pub fn recorded_pids(pidfile: &str) -> Vec<u32> {
    fs::read_to_string(pidfile)
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|value| value.parse().ok())
        .collect()
}

/// Ждёт возврата числа потоков и отсутствия дочерних/записанных потомков
/// в пределах [`CLEANUP_WITHIN`].
pub fn wait_clean(threads_before: usize, pidfile: Option<&str>, context: &str) -> Result<(), String> {
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let threads = thread_count();
        let children = direct_children();
        let alive: Vec<u32> = pidfile
            .map(recorded_pids)
            .unwrap_or_default()
            .into_iter()
            .filter(|pid| process_alive(*pid))
            .collect();
        if threads <= threads_before && children.is_empty() && alive.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{context}: за {CLEANUP_WITHIN:?} ресурсы не освободились: потоков {threads} (было {threads_before}), дочерние {children:?}, живые потомки {alive:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn kill_pids(pids: &[u32]) {
    for pid in pids {
        let pid = pid.to_string();
        let _ = Command::new("kill")
            .args(["-9", &pid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("sh")
            .args(["-c", "kill -9 \"$1\" 2>/dev/null || true", "sh", &pid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn kill_recorded(path: &str) {
    let alive: Vec<u32> = recorded_pids(path).into_iter().filter(|pid| process_alive(*pid)).collect();
    kill_pids(&alive);
}

/// Завершает только собственную группу процессов по её PGID.
///
/// Используется встроенный `kill` POSIX-оболочки с явным `--`, чтобы не
/// зависеть от внешнего `kill`: в procps 3.3.17 (Ubuntu 22.04) команда
/// `kill -9 -<pgid>` ошибочно разбирается как `kill(0, SIGKILL)` и завершает
/// группу вызывающего процесса, включая оболочку или runner CI.
pub fn kill_group(pid: u32) {
    let negative = format!("-{pid}");
    let _ = Command::new("/bin/sh")
        .args(["-c", "kill -s KILL -- \"$1\" >/dev/null 2>&1", "sh", &negative])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Запускает тест-worker отдельным процессом в собственной группе процессов,
/// чтобы зависание в проверяемом коде не остановило весь прогон.
pub fn run_worker(worker: &str, envs: &[(&str, &str)], limit: Duration) -> Result<(), String> {
    let pidfile = envs.iter().find(|(key, _)| *key == "BRATSK_FAKE_PIDFILE").map(|(_, value)| *value);
    let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    cmd.args(["--ignored", "--exact", worker, "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let mut child = cmd.spawn().map_err(|e| format!("{worker}: запуск не удался: {e}"))?;
    let pid = child.id();
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                kill_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                if let Some(path) = pidfile {
                    kill_recorded(path);
                }
                return Err(format!("{worker}: worker не завершился за {limit:?} (зависание)"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                kill_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{worker}: ошибка ожидания: {e}"));
            }
        }
    }
    let output = child.wait_with_output().map_err(|e| format!("{worker}: чтение вывода: {e}"))?;
    if output.status.success() {
        // Успешный worker сам проверил отсутствие потомков; после wait()
        // повторно сигналить по освобождённому PID нельзя.
        return Ok(());
    }
    if let Some(path) = pidfile {
        kill_recorded(path);
    }
    Err(format!(
        "{worker}: код {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}
