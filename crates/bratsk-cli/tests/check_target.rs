//! PR #41: граница CLI обрезает пробелы вокруг адреса назначения `check`,
//! сохраняя строгий разбор `TargetAddr::parse` в ядре.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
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

fn write_config(dir: &TempDir, proxy: SocketAddr) -> PathBuf {
    let path = dir.path().join("bratsk.toml");
    let text = format!(
        "[listen]\n\
         addr = \"127.0.0.1:0\"\n\
         profile = \"test\"\n\
         \n\
         [[profiles]]\n\
         name = \"test\"\n\
         kind = \"socks5\"\n\
         host = \"127.0.0.1\"\n\
         port = {}\n",
        proxy.port()
    );
    fs::write(&path, text).unwrap();
    path
}

type SeenTarget = Option<(String, u16)>;

/// Минимальный SOCKS5 upstream без аутентификации: запоминает цель CONNECT
/// и отвечает успехом. Остановка через `stop`, чтобы отказ до подключения
/// не ждал ввода-вывода.
fn start_mock_socks5() -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<SeenTarget>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match listener.accept() {
                Ok((mut c, _)) => {
                    // Windows наследует неблокирующий режим слушателя принятым
                    // сокетом; для read_exact с таймаутом нужен блокирующий.
                    c.set_nonblocking(false).unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut h = [0u8; 2];
                    c.read_exact(&mut h).unwrap();
                    let mut methods = vec![0u8; h[1] as usize];
                    c.read_exact(&mut methods).unwrap();
                    c.write_all(&[5, 0]).unwrap();

                    let mut head = [0u8; 4];
                    c.read_exact(&mut head).unwrap();
                    let host = match head[3] {
                        1 => {
                            let mut b = [0u8; 4];
                            c.read_exact(&mut b).unwrap();
                            Ipv4Addr::from(b).to_string()
                        }
                        3 => {
                            let mut n = [0u8; 1];
                            c.read_exact(&mut n).unwrap();
                            let mut b = vec![0u8; n[0] as usize];
                            c.read_exact(&mut b).unwrap();
                            String::from_utf8(b).unwrap()
                        }
                        atyp => panic!("неожиданный ATYP в запросе проверки: {atyp:#04x}"),
                    };
                    let mut p = [0u8; 2];
                    c.read_exact(&mut p).unwrap();
                    let port = u16::from_be_bytes(p);
                    let _ = c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                    return Some((host, port));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if stop_thread.load(Ordering::SeqCst) || Instant::now() >= deadline {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("ошибка accept mock-прокси: {e}"),
            }
        }
    });
    (addr, stop, handle)
}

#[test]
fn check_trims_surrounding_whitespace_in_target() {
    let dir = TempDir::new("check-trim");
    let (proxy, stop, handle) = start_mock_socks5();
    let config = write_config(&dir, proxy);
    let out = Command::new(env!("CARGO_BIN_EXE_bratsk-cli"))
        .args(["check", "--config"])
        .arg(&config)
        .arg("--target")
        .arg(" 127.0.0.1:9 ")
        .arg("--no-protect")
        .output()
        .expect("не удалось запустить bratsk-cli check");
    stop.store(true, Ordering::SeqCst);
    let seen = handle.join().expect("поток mock-прокси завершился паникой");
    let text = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "bratsk-cli check завершился ошибкой: {text}");
    assert!(text.contains("OK"), "в выводе check нет успешной проверки: {text}");
    assert_eq!(
        seen,
        Some(("127.0.0.1".to_string(), 9)),
        "CLI должен передать в прокси адрес без пробелов по краям: {text}"
    );
}
