//! PR #91, замечание Helium №2: CLI редактирует секреты до форматирования
//! ошибки и сохраняет метку категории с разделителем `:`. Все сервисы
//! локальные, учётные данные синтетические.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SECRET: &str = "Cli-S3cret-91-Label-Never-Leak";

static NEXT: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("bratsk-cli-label-{tag}-{}-{id}", std::process::id()));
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

fn write_config(dir: &TempDir, host: &str, port: u16, username: &str, password: &str) -> PathBuf {
    let path = dir.path().join("bratsk.toml");
    let text = format!(
        "[listen]\n\
         profile = \"test\"\n\
         \n\
         [[profiles]]\n\
         name = \"test\"\n\
         kind = \"http\"\n\
         host = {host:?}\n\
         port = {port}\n\
         username = {username:?}\n\
         password = {password:?}\n"
    );
    fs::write(&path, text).unwrap();
    path
}

fn run_check(config: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bratsk-cli"))
        .args(["check", "--config"])
        .arg(config)
        .args(["--target", "198.51.100.10:443", "--no-protect"])
        .env("RUST_LOG", "info")
        .output()
        .expect("не удалось запустить bratsk-cli check")
}

fn combined(out: &std::process::Output) -> String {
    format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

async fn http_fake(response: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => buf.push(b[0]),
                    }
                    if buf.len() > 32 * 1024 {
                        return;
                    }
                }
                let _ = c.write_all(response).await;
                let _ = c.flush().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_dns_error_keeps_category_with_short_login_and_colon_password() {
    let dir = TempDir::new("dns");
    let config = write_config(&dir, "bratsk-pr91-cli-dns.invalid", 3128, "DNS", ":");
    let out = tokio::task::spawn_blocking(move || run_check(&config)).await.unwrap();
    let text = combined(&out);
    assert!(!out.status.success(), "DNS-сбой должен завершиться ошибкой: {text}");
    assert!(text.contains("DNS:"), "метка категории DNS и `:` искажены: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_tcp_error_keeps_category_with_short_login_and_colon_password() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dir = TempDir::new("tcp");
    let config = write_config(&dir, "127.0.0.1", port, "TCP", ":");
    let out = tokio::task::spawn_blocking(move || run_check(&config)).await.unwrap();
    let text = combined(&out);
    assert!(!out.status.success(), "TCP-сбой должен завершиться ошибкой: {text}");
    assert!(text.contains("TCP:"), "метка категории TCP и `:` искажены: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_auth_error_keeps_category_and_redacts_label_collision() {
    let response: &'static [u8] = Box::leak(
        format!("HTTP/1.1 407 авторизация-утечка {SECRET}\r\nContent-Length: 0\r\n\r\n")
            .into_bytes()
            .into_boxed_slice(),
    );
    let proxy = http_fake(response).await;
    let dir = TempDir::new("auth");
    let config = write_config(&dir, "127.0.0.1", proxy.port(), "авторизация", SECRET);
    let out = tokio::task::spawn_blocking(move || run_check(&config)).await.unwrap();
    let text = combined(&out);
    assert!(!out.status.success(), "407 должен завершиться ошибкой: {text}");
    assert!(text.contains("авторизация:"), "метка категории авторизации искажена: {text}");
    assert!(!text.contains(SECRET), "пароль попал в вывод CLI: {text}");
    assert!(!text.contains("авторизация-утечка"), "логин попал в полезную нагрузку: {text}");
}
