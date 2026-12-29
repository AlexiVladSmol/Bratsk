//! Автономные регрессии GNOME: завершение системных команд без взаимоблокировки
//! канала, ограничение объёма ответа, таймаут и освобождение потоков/потомков.
//!
//! Запускаются на Linux без рабочего стола и без реального dconf: PATH указывает
//! на синтетические gsettings/dconf во временном каталоге.
#![cfg(target_os = "linux")]

mod support;

use bratsk_platform::gnome::GnomeOps;
use bratsk_platform::{SystemOps, SystemProxyState};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use support::{
    run_worker, thread_count, wait_clean, write_script, OPERATION_LIMIT, SERIES_WORKER_LIMIT, WORKER_LIMIT,
};

const DCONF_SH: &str = r#"#!/bin/sh
if [ -n "$BRATSK_FAKE_LOG" ]; then
  printf 'dconf %s\n' "$*" >> "$BRATSK_FAKE_LOG"
fi
case "$BRATSK_FAKE_MODE" in
  ok)
    if [ "$1" = read ]; then printf "'ok'\n"; fi
    exit 0
    ;;
  fail)
    exit 3
    ;;
  large)
    case "$*" in
      *"$BRATSK_FAKE_MATCH"*)
        printf "'"
        head -c "$BRATSK_FAKE_BYTES" /dev/zero | tr '\0' 'a'
        printf "'\n"
        ;;
      *)
        if [ "$1" = read ]; then printf "'ok'\n"; fi
        ;;
    esac
    exit 0
    ;;
  hang|hang_child|hold_child)
    case "$*" in
      *"$BRATSK_FAKE_MATCH"*)
        case "$BRATSK_FAKE_MODE" in
          hang)
            echo "$$" > "$BRATSK_FAKE_PIDFILE"
            exec sleep 30
            ;;
          hang_child)
            sleep 30 &
            echo "$$ $!" > "$BRATSK_FAKE_PIDFILE"
            wait
            ;;
          hold_child)
            trap '' HUP
            sleep 30 &
            echo "$$ $!" > "$BRATSK_FAKE_PIDFILE"
            exit 0
            ;;
        esac
        ;;
    esac
    if [ "$1" = read ]; then printf "'ok'\n"; fi
    exit 0
    ;;
esac
exit 0
"#;

const GSETTINGS_SH: &str = r#"#!/bin/sh
if [ -n "$BRATSK_FAKE_LOG" ]; then
  printf 'gsettings %s\n' "$*" >> "$BRATSK_FAKE_LOG"
fi
case "$BRATSK_FAKE_MODE" in
  large)
    case "$*" in
      *"$BRATSK_FAKE_MATCH"*)
        head -c "$BRATSK_FAKE_BYTES" /dev/zero | tr '\0' 'a'
        printf '\n'
        ;;
      *)
        printf 'true\n'
        ;;
    esac
    ;;
  *)
    printf 'true\n'
    ;;
esac
exit 0
"#;

const CHANNEL_BYTES: usize = 128 * 1024;
const OVER_LIMIT_BYTES: usize = 4 * 1024 * 1024 + 1024;

struct Harness {
    _tmp: tempfile::TempDir,
    bin: PathBuf,
    root: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        write_script(&bin, "dconf", DCONF_SH);
        write_script(&bin, "gsettings", GSETTINGS_SH);
        Self { _tmp: tmp, bin, root }
    }

    fn run(
        &self,
        worker: &str,
        mode: &str,
        pattern: &str,
        bytes: usize,
        limit: Duration,
    ) -> Result<(), String> {
        let case = self.root.join(format!("case-{worker}"));
        fs::create_dir_all(&case).unwrap();
        let log = case.join("calls.log");
        let pidfile = case.join("descendant.pid");
        let _ = fs::remove_file(&log);
        let _ = fs::remove_file(&pidfile);
        let xdg = case.join("config");
        fs::create_dir_all(&xdg).unwrap();
        let path = format!("{}:{}", self.bin.display(), std::env::var("PATH").unwrap_or_default());
        let log = log.to_string_lossy().into_owned();
        let pidfile = pidfile.to_string_lossy().into_owned();
        let xdg = xdg.to_string_lossy().into_owned();
        let bytes = bytes.to_string();
        let envs = [
            ("PATH", path.as_str()),
            ("BRATSK_FAKE_MODE", mode),
            ("BRATSK_FAKE_MATCH", pattern),
            ("BRATSK_FAKE_BYTES", bytes.as_str()),
            ("BRATSK_FAKE_LOG", log.as_str()),
            ("BRATSK_FAKE_PIDFILE", pidfile.as_str()),
            ("XDG_CURRENT_DESKTOP", "GNOME"),
            ("GSETTINGS_BACKEND", "dconf"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent-bratsk-test"),
            ("XDG_CONFIG_HOME", xdg.as_str()),
            ("HOME", xdg.as_str()),
        ];
        run_worker(worker, &envs, limit).map_err(|error| format!("{error}\nлоги: {log}, pid: {pidfile}"))
    }
}

fn fake_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("нет переменной {name}"))
}

fn check_clean(before: usize, context: &str) {
    let pidfile = fake_env("BRATSK_FAKE_PIDFILE");
    wait_clean(before, Some(&pidfile), context).unwrap();
}

#[test]
fn gnome_command_contract() {
    let harness = Harness::new();

    harness
        .run("worker_large_within_limit", "large", "/system/proxy/ignore-hosts", CHANNEL_BYTES, WORKER_LIMIT)
        .unwrap();
    harness
        .run(
            "worker_large_over_limit_read",
            "large",
            "/system/proxy/ignore-hosts",
            OVER_LIMIT_BYTES,
            WORKER_LIMIT,
        )
        .unwrap();
    harness
        .run("worker_large_over_limit_write", "large", "writable", OVER_LIMIT_BYTES, WORKER_LIMIT)
        .unwrap();
    harness.run("worker_nonzero_exit", "fail", "", 0, WORKER_LIMIT).unwrap();
    harness.run("worker_hung_command", "hang", "/system/proxy/ignore-hosts", 0, WORKER_LIMIT).unwrap();
    harness
        .run("worker_descendant_holds_stdout", "hold_child", "/system/proxy/ignore-hosts", 0, WORKER_LIMIT)
        .unwrap();
    harness
        .run(
            "worker_series_timeouts_release_resources",
            "hang_child",
            "/system/proxy/ignore-hosts",
            0,
            SERIES_WORKER_LIMIT,
        )
        .unwrap();
}

#[test]
#[ignore = "worker"]
fn worker_large_within_limit() {
    let before = thread_count();
    let ops = GnomeOps;
    let started = Instant::now();
    let state = ops
        .read_system_proxy()
        .expect("ответ больше ёмкости канала в пределах лимита должен читаться полностью");
    assert!(started.elapsed() < OPERATION_LIMIT, "операция заняла {:?}", started.elapsed());
    let values = state.gnome.expect("снимок GNOME");
    assert_eq!(values.len(), 12, "нужны все ключи GNOME: {:?}", values.keys().collect::<Vec<_>>());
    let bytes: usize = fake_env("BRATSK_FAKE_BYTES").parse().unwrap();
    let ignore = values["ignore-hosts"].as_deref().expect("ignore-hosts");
    assert_eq!(ignore.len(), bytes + 2, "ответ обрезан или искажён");
    assert!(ignore.starts_with('\'') && ignore.ends_with('\''));
    assert!(ignore[1..ignore.len() - 1].bytes().all(|b| b == b'a'));
    assert_eq!(values["http/host"].as_deref(), Some("'ok'"), "чтение не продолжилось после большого ключа");
    wait_clean(before, None, "large_within_limit").unwrap();
}

#[test]
#[ignore = "worker"]
fn worker_large_over_limit_read() {
    let before = thread_count();
    let ops = GnomeOps;
    let err = ops.read_system_proxy().expect_err("превышение лимита должно вернуть ошибку");
    assert_ne!(err.kind(), io::ErrorKind::TimedOut, "превышение лимита не должно считаться таймаутом: {err}");
    let log = fs::read_to_string(fake_env("BRATSK_FAKE_LOG")).unwrap_or_default();
    assert!(
        !log.lines().any(|line| line.starts_with("dconf write") || line.starts_with("dconf reset")),
        "после ошибки чтения не должно быть частичной записи:\n{log}"
    );
    wait_clean(before, None, "large_over_limit_read").unwrap();
}

#[test]
#[ignore = "worker"]
fn worker_large_over_limit_write() {
    let before = thread_count();
    let ops = GnomeOps;
    let state = SystemProxyState {
        enabled: true,
        server: Some("127.0.0.1:18080".into()),
        bypass: Some("localhost;127.0.0.0/8".into()),
        ..Default::default()
    };
    let err = ops
        .write_system_proxy(&state)
        .expect_err("превышение лимита ответа gsettings должно остановить запись");
    assert_ne!(err.kind(), io::ErrorKind::TimedOut, "превышение лимита не должно считаться таймаутом: {err}");
    let log = fs::read_to_string(fake_env("BRATSK_FAKE_LOG")).unwrap_or_default();
    assert!(
        !log.lines().any(|line| line.starts_with("dconf ")),
        "запись в dconf началась до проверки лимита:\n{log}"
    );
    wait_clean(before, None, "large_over_limit_write").unwrap();
}

#[test]
#[ignore = "worker"]
fn worker_nonzero_exit() {
    let before = thread_count();
    let ops = GnomeOps;
    let err = ops.read_system_proxy().expect_err("ненулевой код dconf должен вернуть ошибку");
    assert_ne!(err.kind(), io::ErrorKind::TimedOut, "ненулевой код не должен подменяться таймаутом: {err}");
    wait_clean(before, None, "nonzero_exit").unwrap();
}

#[test]
#[ignore = "worker"]
fn worker_hung_command() {
    let before = thread_count();
    let ops = GnomeOps;
    let started = Instant::now();
    let err = ops.read_system_proxy().expect_err("зависшая команда должна завершиться по таймауту");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(started.elapsed() < OPERATION_LIMIT, "таймаут и очистка заняли {:?}", started.elapsed());
    check_clean(before, "hung_command");
}

#[test]
#[ignore = "worker"]
fn worker_descendant_holds_stdout() {
    let before = thread_count();
    let ops = GnomeOps;
    let started = Instant::now();
    let err = ops
        .read_system_proxy()
        .expect_err("потомок, удерживающий stdout после выхода команды, должен приводить к таймауту");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(started.elapsed() < OPERATION_LIMIT, "таймаут и очистка заняли {:?}", started.elapsed());
    let pidfile = fake_env("BRATSK_FAKE_PIDFILE");
    assert!(
        support::recorded_pids(&pidfile).len() >= 2,
        "подменная команда не записала PID родителя и удерживающего канал потомка"
    );
    check_clean(before, "descendant_holds_stdout");
}

#[test]
#[ignore = "worker"]
fn worker_series_timeouts_release_resources() {
    let before = thread_count();
    let ops = GnomeOps;
    let pidfile = fake_env("BRATSK_FAKE_PIDFILE");
    for attempt in 1..=2 {
        let _ = fs::remove_file(&pidfile);
        let started = Instant::now();
        let err =
            ops.read_system_proxy().expect_err("потомок, удерживающий канал, должен приводить к таймауту");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "попытка {attempt}: {err}");
        assert!(started.elapsed() < OPERATION_LIMIT, "попытка {attempt}: {:?}", started.elapsed());
        wait_clean(before, Some(&pidfile), &format!("series_timeouts, попытка {attempt}")).unwrap();
        assert_eq!(thread_count(), before, "попытка {attempt}: число потоков не вернулось к исходному");
    }
}
