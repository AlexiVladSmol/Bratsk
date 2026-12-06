//! Run only through scripts/test-kde-proxy.sh with isolated XDG and D-Bus.
#![cfg(target_os = "linux")]
use bratsk_platform::{system_ops, SystemChanges, SystemProxyState};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};
fn isolated() {
    assert_eq!(std::env::var("BRATSK_KDE_TEST_ISOLATED").as_deref(), Ok("1"));
}
fn file() -> PathBuf {
    PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").unwrap()).join("kioslaverc")
}
fn ours() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("127.0.0.1:18080".into()),
        bypass: Some("localhost;127.0.0.0/8;::1;*.example.org".into()),
        ..Default::default()
    }
}
fn worker(name: &str, path: &Path) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--ignored", "--exact", name]).env("BRATSK_KDE_STATE", path);
    cmd
}
struct Probe {
    child: Child,
    rx: mpsc::Receiver<String>,
}
impl Probe {
    fn start() -> Self {
        let mut cmd = Command::new(std::env::var_os("BRATSK_KDE_PROBE").unwrap());
        // Resolver-only child: no network requests; inherited build proxies must not win.
        for v in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
        ] {
            cmd.env_remove(v);
        }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), "READY");
        Self { child, rx }
    }
    fn query(&mut self, uri: &str) -> String {
        writeln!(self.child.stdin.as_mut().unwrap(), "{uri}").unwrap();
        self.rx.recv_timeout(Duration::from_secs(10)).unwrap()
    }
    fn expect(&mut self, uri: &str, expected: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let value = self.query(uri);
            if value == expected {
                return;
            }
            assert!(Instant::now() < deadline, "{uri}: {value:?}, expected {expected:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "run scripts/test-kde-proxy.sh"]
fn kde_integration() {
    isolated();
    // Untouched PAC/authentication/other groups must not enter the journal.
    // Explicit empty keys, an unset socksProxy and a nondefault reverse flag are distinct.
    fs::write(file(), "[Other]\nPassword=fixture-must-not-enter-journal\n\n[Proxy Settings]\nProxyType=0\nhttpProxy=http://previous.invalid:8123\nhttpsProxy=\nNoProxyFor=old.invalid\nReversedException=true\nProxy Config Script=https://example.invalid/proxy.pac\nAuthMode=fixture-auth\n").unwrap();
    let ops = system_ops();
    let before = ops.read_system_proxy().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut probe = Probe::start();
    probe.expect("http://198.51.100.22/", "DIRECT");
    let (mut changes, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    changes.set_system_proxy(&ours()).unwrap();
    for uri in ["http://198.51.100.22/", "https://198.51.100.22/"] {
        probe.expect(uri, "http://127.0.0.1:18080");
    }
    for uri in ["http://localhost/", "http://127.0.0.2/", "http://[::1]/", "http://host.example.org/"] {
        probe.expect(uri, "DIRECT");
    }
    let journal = fs::read_to_string(dir.path().join("journal.json")).unwrap();
    assert!(
        !journal.contains("fixture-must-not-enter-journal")
            && !journal.contains("proxy.pac")
            && !journal.contains("fixture-auth")
    );
    assert!(changes.rollback().is_clean());
    assert_eq!(ops.read_system_proxy().unwrap(), before);
    probe.expect("http://198.51.100.22/", "DIRECT");
    let content = fs::read_to_string(file()).unwrap();
    assert!(
        content.contains("Password=fixture-must-not-enter-journal")
            && content.contains("Proxy Config Script=https://example.invalid/proxy.pac")
            && content.contains("AuthMode=fixture-auth")
    );
    // Both resolver generations must parse a bracketed IPv6 endpoint.
    let (mut ipv6_changes, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    ipv6_changes
        .set_system_proxy(&SystemProxyState { server: Some("[::1]:18080".into()), ..ours() })
        .unwrap();
    probe.expect("https://198.51.100.22/", "http://[::1]:18080");
    assert!(ipv6_changes.rollback().is_clean());
    probe.expect("https://198.51.100.22/", "DIRECT");
    drop(probe);

    // PAC mode survives without executing a PAC script during this test.
    let content = content.replace("ProxyType=0", "ProxyType=2");
    fs::write(file(), content).unwrap();
    let before = ops.read_system_proxy().unwrap();
    // Actual partial-write failure, followed by immediate journal rollback.
    let wrapper = dir.path().join("bin");
    fs::create_dir(&wrapper).unwrap();
    let version = std::env::var("KDE_SESSION_VERSION").unwrap();
    let tool = format!("kwriteconfig{version}");
    let script = wrapper.join(&tool);
    fs::write(
        &script,
        format!("#!/bin/sh\ncase \"$*\" in *httpsProxy*18080*) exit 1;; esac\nexec /usr/bin/{tool} \"$@\"\n"),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(worker("failure_worker", dir.path())
        .env("PATH", format!("{}:{}", wrapper.display(), std::env::var("PATH").unwrap()))
        .status()
        .unwrap()
        .success());
    assert_eq!(ops.read_system_proxy().unwrap(), before);

    let mut child = worker("crash_worker", dir.path()).stdout(Stdio::null()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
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
    assert!(worker("recovery_failure_worker", dir.path())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .status()
        .unwrap()
        .success());
    assert!(dir.path().join("journal.json").exists());
    // Recovery follows the journal's backend, not the desktop of the new session.
    assert!(worker("recovery_worker", dir.path())
        .env("XDG_CURRENT_DESKTOP", "GNOME")
        .status()
        .unwrap()
        .success());
    assert_eq!(ops.read_system_proxy().unwrap(), before);
    assert!(!dir.path().join("journal.json").exists());

    // Absence of a user key restores inherited defaults (no [$d] tombstones).
    fs::write(file(), "[Other]\nKeep=yes\n").unwrap();
    let defaults = PathBuf::from(std::env::var_os("XDG_CONFIG_DIRS").unwrap()).join("kioslaverc");
    fs::write(
        &defaults,
        "[Proxy Settings]\nProxyType=1\nhttpProxy=http://system.invalid:8888\nNoProxyFor=system.invalid\n",
    )
    .unwrap();
    let before = ops.read_system_proxy().unwrap();
    let (mut changes, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    changes.set_system_proxy(&ours()).unwrap();
    assert!(changes.rollback().is_clean());
    assert_eq!(ops.read_system_proxy().unwrap(), before);
    let output = Command::new(format!("kreadconfig{version}"))
        .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "http://system.invalid:8888");

    // Immutable system settings must not be bypassed.
    fs::write(&defaults, "[Proxy Settings][$i]\nProxyType=0\n").unwrap();
    let local = fs::read(file()).unwrap();
    let (mut changes, _) = SystemChanges::begin(dir.path(), ops).unwrap();
    assert!(changes.set_system_proxy(&ours()).is_err());
    assert_eq!(fs::read(file()).unwrap(), local);
    assert!(changes.changes().is_empty(), "unchanged immutable policy must not leave a journal");
    drop(changes);
    // A later immutable field fails after some writable fields have changed.
    fs::write(&defaults, "[Proxy Settings]\nhttpsProxy[$i]=http://locked.invalid:8888\n").unwrap();
    let (mut changes, _) = SystemChanges::begin(dir.path(), system_ops()).unwrap();
    assert!(changes.set_system_proxy(&ours()).is_err());
    assert!(changes.changes().is_empty(), "partial write before immutable key must roll back");
    assert_eq!(system_ops().read_system_proxy().unwrap(), before);
    fs::remove_file(defaults).unwrap();
    drop(changes);
    for content in [
        "[Proxy Settings]\nhttpProxy=http://user:password@old.invalid:8888\n",
        "[Proxy Settings]\nhttpProxy[$e]=$PROXY_SERVER\n",
    ] {
        fs::write(file(), content).unwrap();
        let (mut changes, _) = SystemChanges::begin(dir.path(), system_ops()).unwrap();
        assert!(changes.set_system_proxy(&ours()).is_err());
        assert!(changes.changes().is_empty());
        assert_eq!(fs::read_to_string(file()).unwrap(), content);
        assert!(!dir.path().join("journal.json").exists());
    }
}
#[test]
#[ignore = "integration worker"]
fn failure_worker() {
    isolated();
    let path = std::env::var("BRATSK_KDE_STATE").unwrap();
    let (mut changes, _) = SystemChanges::begin(Path::new(&path), system_ops()).unwrap();
    assert!(changes.set_system_proxy(&ours()).is_err());
    assert!(changes.changes().is_empty(), "partial write was not rolled back");
}
#[test]
#[ignore = "integration worker"]
fn crash_worker() {
    isolated();
    let path = std::env::var("BRATSK_KDE_STATE").unwrap();
    let (mut changes, _) = SystemChanges::begin(Path::new(&path), system_ops()).unwrap();
    changes.set_system_proxy(&ours()).unwrap();
    fs::write(Path::new(&path).join("ready"), "ready").unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}
#[test]
#[ignore = "integration worker"]
fn recovery_failure_worker() {
    isolated();
    let path = std::env::var("BRATSK_KDE_STATE").unwrap();
    let (_changes, report) = SystemChanges::begin(Path::new(&path), system_ops()).unwrap();
    assert!(!report.unwrap().is_clean());
}
#[test]
#[ignore = "integration worker"]
fn recovery_worker() {
    isolated();
    let path = std::env::var("BRATSK_KDE_STATE").unwrap();
    let (_changes, report) = SystemChanges::begin(Path::new(&path), system_ops()).unwrap();
    let report = report.unwrap();
    assert!(report.is_clean(), "{:?}", report.failed);
}
