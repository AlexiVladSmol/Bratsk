//! Регрессия изоляции завершения тестовой группы процессов.
//!
//! В procps 3.3.17 (Ubuntu 22.04) внешний `kill -9 -<pgid>` из-за ошибки
//! разбора аргументов превращается в `kill(0, SIGKILL)` и завершает группу
//! вызывающего процесса. Тестовая обвязка не должна использовать внешний
//! `kill` для отрицательного PID: worker и его цель изолированы в собственных
//! группах, а синтетический `kill` в PATH лишь имитирует опасный разбор.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use support::{process_alive, recorded_pids, write_script};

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

fn fake_kill_env(root: &Path) -> (String, PathBuf, PathBuf) {
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    write_script(&bin, "kill", FAKE_KILL_SH);
    let log = root.join("kill.log");
    let pidfile = root.join("target.pids");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    (path, log, pidfile)
}

fn cleanup_target(pidfile: &Path) {
    for pid in recorded_pids(&pidfile.to_string_lossy()) {
        if process_alive(pid) {
            let _ = Command::new("/bin/sh")
                .args(["-c", "kill -s KILL \"$1\" 2>/dev/null || true", "sh", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[test]
fn group_cleanup_does_not_trigger_procps_negative_pid_bug() {
    let tmp = tempfile::tempdir().unwrap();
    let (path, log, pidfile) = fake_kill_env(tmp.path());
    let stdout_path = tmp.path().join("stdout.log");
    let stderr_path = tmp.path().join("stderr.log");
    let stdout = fs::File::create(&stdout_path).unwrap();
    let stderr = fs::File::create(&stderr_path).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args(["--ignored", "--exact", "group_kill_worker", "--nocapture"])
        .env("PATH", &path)
        .env("BRATSK_FAKE_KILL_LOG", &log)
        .env("BRATSK_TARGET_PIDFILE", &pidfile)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .process_group(0)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                cleanup_target(&pidfile);
                panic!("worker не завершился за 20 с");
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    cleanup_target(&pidfile);
    let out = fs::read_to_string(&stdout_path).unwrap_or_default();
    let err = fs::read_to_string(&stderr_path).unwrap_or_default();
    let log_text = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        status.success(),
        "worker завершился неуспешно: {status:?}\nstdout:\n{out}\nstderr:\n{err}\nkill.log:\n{log_text}"
    );
    assert!(log_text.is_empty(), "вызван внешний kill: {log_text}");
}

#[test]
#[ignore = "worker"]
fn group_kill_worker() {
    let pidfile = PathBuf::from(std::env::var_os("BRATSK_TARGET_PIDFILE").unwrap());
    let mut target = Command::new("sh")
        .args(["-c", "sleep 30 & echo \"$$ $!\" > \"$1\"; wait", "sh"])
        .arg(&pidfile)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let pgid = target.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fs::read_to_string(&pidfile).is_ok_and(|text| text.split_whitespace().count() >= 2) {
        assert!(Instant::now() < deadline, "целевая группа не записала PID");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pids = recorded_pids(&pidfile.to_string_lossy());
    support::kill_group(pgid);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let alive: Vec<u32> = pids.iter().copied().filter(|pid| process_alive(*pid)).collect();
        if !process_alive(pgid) && alive.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "группа {pgid} не освободилась: живы {alive:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = target.wait();
    let log = std::env::var_os("BRATSK_FAKE_KILL_LOG")
        .map(|path| fs::read_to_string(path).unwrap_or_default())
        .unwrap_or_default();
    assert!(log.is_empty(), "вызван внешний kill: {log}");
}
