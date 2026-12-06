//! Только изолированный dconf: scripts/test-gnome-proxy.sh.
#![cfg(target_os = "linux")]
use bratsk_platform::{system_ops, SystemChanges, SystemProxyState};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn dconf(args: &[&str]) -> String {
    let o = Command::new("/usr/bin/dconf").args(args).output().unwrap();
    assert!(o.status.success());
    String::from_utf8(o.stdout).unwrap()
}
fn ours() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("127.0.0.1:18080".into()),
        bypass: Some("localhost;127.0.0.0/8;::1;*.example.org".into()),
        ..Default::default()
    }
}
fn isolated() {
    assert_eq!(std::env::var("BRATSK_GNOME_TEST_ISOLATED").as_deref(), Ok("1"));
}

#[test]
#[ignore = "run scripts/test-gnome-proxy.sh"]
fn gnome_integration() {
    isolated();
    dconf(&["write", "/system/proxy/mode", "'auto'"]);
    dconf(&["write", "/system/proxy/autoconfig-url", "'https://example.invalid/proxy.pac'"]);
    dconf(&["write", "/system/proxy/http/host", "'previous-proxy'"]);
    dconf(&["write", "/system/proxy/http/port", "8123"]);
    dconf(&["write", "/system/proxy/http/use-authentication", "true"]);
    dconf(&["write", "/system/proxy/http/authentication-password", "'fixture-must-not-enter-journal'"]);
    dconf(&["write", "/system/proxy/ignore-hosts", "['localhost', '*.corp.invalid']"]);
    let before = dconf(&["dump", "/system/proxy/"]);
    let dir = tempfile::tempdir().unwrap();
    let ops = system_ops();
    let (mut changes, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    changes.set_system_proxy(&ours()).unwrap();
    assert_eq!(dconf(&["read", "/system/proxy/mode"]).trim(), "'manual'");
    for kind in ["http", "https", "socks"] {
        assert_eq!(dconf(&["read", &format!("/system/proxy/{kind}/port")]).trim(), "18080");
        assert_eq!(dconf(&["read", &format!("/system/proxy/{kind}/host")]).trim(), "'127.0.0.1'");
    }
    assert_eq!(dconf(&["read", "/system/proxy/http/use-authentication"]).trim(), "false");
    let mut resolver = Command::new("/usr/bin/python3");
    resolver.args([
        "-c",
        r#"
from gi.repository import Gio
resolver = Gio.ProxyResolver.get_default()
for uri in ('http://remote.invalid/', 'https://remote.invalid/'):
    assert resolver.lookup(uri, None) == ['http://127.0.0.1:18080'], resolver.lookup(uri, None)
assert resolver.lookup('https://localhost/', None) == ['direct://']
print('GIO selected Bratsk for HTTP/HTTPS and honoured localhost bypass')
"#,
    ]);
    // Проверяется выбор локального прокси; сетевых запросов здесь нет.
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        resolver.env_remove(variable);
    }
    assert!(resolver.status().unwrap().success());
    let journal = fs::read_to_string(dir.path().join("journal.json")).unwrap();
    assert!(!journal.contains("fixture-must-not-enter-journal"));
    assert!(!journal.contains("proxy.pac"));
    assert!(changes.rollback().is_clean());
    assert_eq!(dconf(&["dump", "/system/proxy/"]), before);

    // Имитация ошибки второго поля после успешной записи первого.
    let wrapper = dir.path().join("bin");
    fs::create_dir(&wrapper).unwrap();
    let script = wrapper.join("dconf");
    fs::write(&script, "#!/bin/sh\nif [ \"$1\" = write ] && [ \"$2\" = /system/proxy/http/port ] && [ \"$3\" = 18080 ]; then exit 1; fi\nexec /usr/bin/dconf \"$@\"\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "failure_worker"])
        .env("PATH", format!("{}:{}", wrapper.display(), std::env::var("PATH").unwrap()))
        .env("BRATSK_GNOME_STATE", dir.path())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(dconf(&["dump", "/system/proxy/"]), before);

    // Настоящий SIGKILL: Drop не выполняется, восстановление идёт из журнала.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "crash_worker"])
        .env("BRATSK_GNOME_STATE", dir.path())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !dir.path().join("ready").exists() {
        if child.try_wait().unwrap().is_some() || Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("worker did not apply proxy");
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(dconf(&["read", "/system/proxy/mode"]).trim(), "'manual'");
    // Неудачный откат сохраняет журнал для следующей попытки.
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "recovery_failure_worker"])
        .env("BRATSK_GNOME_STATE", dir.path())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .status()
        .unwrap();
    assert!(status.success());
    assert!(dir.path().join("journal.json").exists());
    let (_changes, report) = SystemChanges::begin(dir.path(), ops).unwrap();
    let report = report.unwrap();
    assert!(report.is_clean(), "{:?}", report.failed);
    assert!(report.previous_pid.is_some());
    assert_eq!(dconf(&["dump", "/system/proxy/"]), before);
    assert!(!dir.path().join("journal.json").exists());
}

#[test]
#[ignore = "integration worker"]
fn crash_worker() {
    isolated();
    let path = std::env::var("BRATSK_GNOME_STATE").unwrap();
    let (mut changes, _) = SystemChanges::begin(Path::new(&path), system_ops()).unwrap();
    changes.set_system_proxy(&ours()).unwrap();
    fs::write(Path::new(&path).join("ready"), b"ready").unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
#[ignore = "integration worker"]
fn failure_worker() {
    isolated();
    let path = std::env::var("BRATSK_GNOME_STATE").unwrap();
    let (mut changes, _) = SystemChanges::begin(Path::new(&path), system_ops()).unwrap();
    assert!(changes.set_system_proxy(&ours()).is_err());
    assert!(changes.changes().is_empty(), "partial failure was not rolled back");
}

#[test]
#[ignore = "integration worker"]
fn recovery_failure_worker() {
    isolated();
    let path = std::env::var("BRATSK_GNOME_STATE").unwrap();
    let (_changes, report) = SystemChanges::begin(Path::new(&path), system_ops()).unwrap();
    assert!(!report.unwrap().is_clean());
}
