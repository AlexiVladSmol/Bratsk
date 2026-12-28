//! B05 (#13): CLI-точка правила доступа к адресу прослушивания.
//!
//! Проверяем только изолированные запуски без `--system-proxy`: реальные
//! системные настройки не читаются и не меняются. Для отказа от запуска
//! внешнего/wildcard-адреса без явного разрешения процесс должен завершиться
//! с ошибкой, не открыв порт. Loopback без разрешения работает как раньше.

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

fn command(config: &Path, state_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bratsk-cli"));
    cmd.args(["run", "--config"])
        .arg(config)
        .arg("--no-protect")
        .arg("--state-dir")
        .arg(state_dir)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let started = Instant::now();
    loop {
        match child.try_wait().unwrap() {
            Some(st) => return Some(st),
            None if started.elapsed() >= timeout => return None,
            None => sleep(Duration::from_millis(20)),
        }
    }
}

fn assert_refused(listen_addr: &str, port: u16, label: &str) {
    let dir = TempDir::new("refuse");
    let config = write_config(&dir, listen_addr);
    let mut child =
        ChildGuard::new(command(&config, dir.path()).spawn().expect("не удалось запустить bratsk-cli"));
    let status = wait_exit(child.0.as_mut().unwrap(), Duration::from_secs(5));
    match status {
        None => {
            let out = child.kill_and_wait();
            panic!(
                "{label}: CLI не отказал за 5 с (запуск не должен открывать {listen_addr}); вывод: {}",
                combined(&out)
            );
        }
        Some(st) => {
            let out = child.kill_and_wait();
            assert!(
                !st.success(),
                "{label}: CLI завершился успешно при запрещённом адресе: {}",
                combined(&out)
            );
            let text = combined(&out);
            assert!(!text.trim().is_empty(), "{label}: отказ без объяснения");
            assert!(
                !text.contains("не удалось занять"),
                "{label}: ошибка похожа на занятость порта, а не на отказ правила доступа: {text}"
            );
        }
    }
    let bind = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .unwrap_or_else(|e| panic!("{label}: порт {port} остался занят после отказа: {e}"));
    drop(bind);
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
    let dir = TempDir::new("loopback");
    let config = write_config(&dir, &listen.to_string());
    let mut child =
        ChildGuard::new(command(&config, dir.path()).spawn().expect("не удалось запустить bratsk-cli"));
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
fn old_config_with_wildcards_is_refused_without_binding() {
    let port = free_port();
    assert_refused(&format!("0.0.0.0:{port}"), port, "CLI 0.0.0.0 без разрешения");
    assert_refused(&format!("[::]:{port}"), port, "CLI :: без разрешения");
}

#[test]
fn external_address_is_refused_without_binding() {
    let port = free_port();
    assert_refused(&format!("192.0.2.1:{port}"), port, "CLI внешний IPv4 без разрешения");
    assert_refused(&format!("[2001:db8::1]:{port}"), port, "CLI внешний IPv6 без разрешения");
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
