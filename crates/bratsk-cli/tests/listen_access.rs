//! B05 (#13): CLI-точка правила доступа к адресу прослушивания.
//!
//! Здесь запускаются только loopback-слушатели без `--system-proxy`:
//! реальные системные настройки не читаются и не меняются, внешние и
//! wildcard-адреса не открываются даже кратковременно. Правило для внешних
//! адресов, wildcard и обеих версий IP проверяется чистыми функциями
//! `check_listen_policy` и `system_proxy_addr` в
//! `crates/bratsk-core/tests/inbound_limits.rs`. В CLI дополнительно
//! проверяются loopback IPv4/IPv6 и разбор флага `--allow-external`.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("bratsk-cli-test-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
    fn kill_and_wait(&mut self) -> std::process::Output {
        let mut child = self.0.take().expect("процесс уже забран");
        let _ = child.kill();
        child.wait_with_output().expect("не дождались завершения процесса")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.local_addr().unwrap().port()
}

fn write_config(dir: &TempDir, listen: &str) -> PathBuf {
    let path = dir.path().join("bratsk.toml");
    let text = format!(
        "[listen]\n\
         addr = {listen:?}\n\
         profile = \"test\"\n\
         \n\
         [[profiles]]\n\
         name = \"test\"\n\
         kind = \"http\"\n\
         host = \"127.0.0.1\"\n\
         port = 9\n"
    );
    fs::write(&path, text).unwrap();
    path
}

fn command_with(config: &Path, state_dir: &Path, extra_args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bratsk-cli"));
    cmd.args(["run", "--config"])
        .arg(config)
        .arg("--no-protect")
        .arg("--state-dir")
        .arg(state_dir)
        .args(extra_args)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn combined(out: &std::process::Output) -> String {
    format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn wait_listening(addr: SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    let started = Instant::now();
    loop {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(s) => return Ok(s),
            Err(e) if started.elapsed() >= timeout => return Err(e),
            Err(_) => sleep(Duration::from_millis(25)),
        }
    }
}

fn assert_loopback_runs(listen: SocketAddr, label: &str) {
    assert_loopback_runs_with(listen, label, &[]);
}

fn assert_loopback_runs_with(listen: SocketAddr, label: &str, extra_args: &[&str]) {
    let dir = TempDir::new("loopback");
    let config = write_config(&dir, &listen.to_string());
    let mut child = ChildGuard::new(
        command_with(&config, dir.path(), extra_args).spawn().expect("не удалось запустить bratsk-cli"),
    );
    let stream = match wait_listening(listen, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(e) => {
            let out = child.kill_and_wait();
            panic!("{label}: локальный прокси не поднялся на {listen}: {e}; вывод: {}", combined(&out));
        }
    };
    // Проверяем, что это действительно прокси Bratsk: SOCKS5 без пароля.
    use std::io::{Read, Write};
    let mut stream = stream;
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0], "{label}: неожиданный ответ SOCKS5");
    drop(stream);
    drop(child.kill_and_wait());
}

#[test]
fn allow_external_flag_is_accepted_by_cli() {
    let out = Command::new(env!("CARGO_BIN_EXE_bratsk-cli"))
        .args(["run", "--help"])
        .output()
        .expect("не удалось запустить bratsk-cli run --help");
    assert!(out.status.success(), "run --help завершился ошибкой: {}", combined(&out));
    let text = combined(&out);
    assert!(text.contains("--allow-external"), "в справке run нет флага --allow-external: {text}");

    // Флаг не должен мешать обычному loopback-запуску; внешний и wildcard
    // слушатель в этом тесте не открываются.
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, free_port()).into();
    assert_loopback_runs_with(addr, "CLI loopback с --allow-external", &["--allow-external"]);
}

#[test]
fn loopback_ipv4_runs_by_default() {
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, free_port()).into();
    assert_loopback_runs(addr, "CLI IPv4 loopback");
}

#[test]
fn loopback_ipv6_runs_by_default_when_supported() {
    match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(l) => drop(l),
        Err(e) => {
            eprintln!("ПРОПУСК CLI IPv6 loopback: ОС не дала открыть [::1]: {e}");
            return;
        }
    }
    let addr: SocketAddr = (Ipv6Addr::LOCALHOST, free_port()).into();
    assert_loopback_runs(addr, "CLI IPv6 loopback");
}
