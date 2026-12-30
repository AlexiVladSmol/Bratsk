//! #70: вывод `bratsk-cli check` различает класс ошибки и показывает задержку,
//! не раскрывая логин/пароль профиля. Все сервисы локальные, синтетические.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SECRET: &str = "Cli-S3cret-70-Do-Not-Leak";
const BASIC_TOKEN: &str = "dXNlci03MDpDbGktUzNjcmV0LTcwLURvLU5vdC1MZWFr";

static NEXT: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("bratsk-cli-check-{tag}-{}-{id}", std::process::id()));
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

fn write_config(dir: &TempDir, host: &str, port: u16) -> PathBuf {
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
         username = \"user-70\"\n\
         password = {SECRET:?}\n"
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

fn assert_no_secret(text: &str) {
    assert!(!text.contains(SECRET), "пароль попал в вывод CLI: {text}");
    assert!(!text.contains(BASIC_TOKEN), "Basic-токен попал в вывод CLI: {text}");
}

async fn http_fake(respond: &'static [u8]) -> SocketAddr {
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
                let _ = c.write_all(respond).await;
                let _ = c.flush().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_http_success_prints_latency_and_hides_secret() {
    let proxy = http_fake(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
    let dir = TempDir::new("ok");
    let config = write_config(&dir, "127.0.0.1", proxy.port());
    let out = tokio::task::spawn_blocking(move || run_check(&config)).await.unwrap();
    let text = combined(&out);
    assert!(out.status.success(), "успешная проверка вернула ошибку: {text}");
    assert!(text.contains("OK"), "нет отметки успеха: {text}");
    assert!(text.contains("мс"), "не показана задержка в мс: {text}");
    let before = text.split("мс").next().unwrap_or("").trim_end();
    let digits = before.chars().rev().take_while(|c| c.is_ascii_digit()).count();
    assert!(digits > 0, "перед «мс» нет числа задержки: {text}");
    assert_no_secret(&text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_auth_failure_is_classified_and_hides_secret() {
    // Сервер эхом возвращает пароль и Basic-токен в тексте причины 407:
    // CLI обязан скрыть секреты, сохранив класс авторизации.
    let response: &'static [u8] = Box::leak(
        format!("HTTP/1.1 407 {SECRET} Basic {BASIC_TOKEN}\r\nContent-Length: 0\r\n\r\n")
            .into_bytes()
            .into_boxed_slice(),
    );
    let proxy = http_fake(response).await;
    let dir = TempDir::new("auth");
    let config = write_config(&dir, "127.0.0.1", proxy.port());
    let out = tokio::task::spawn_blocking(move || run_check(&config)).await.unwrap();
    let text = combined(&out);
    assert!(!out.status.success(), "проверка с 407 должна завершиться ошибкой: {text}");
    let lower = text.to_lowercase();
    assert!(
        lower.contains("авторизац") || lower.contains("аутентификац"),
        "ошибка авторизации не классифицирована: {text}"
    );
    assert!(!text.contains("user-70"), "логин попал в вывод CLI: {text}");
    assert_no_secret(&text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_dns_failure_is_classified_and_hides_secret() {
    let dir = TempDir::new("dns");
    let config = write_config(&dir, "bratsk-check-70.invalid", 3128);
    let out = tokio::task::spawn_blocking(move || run_check(&config)).await.unwrap();
    let text = combined(&out);
    assert!(!out.status.success(), "проверка несуществующего имени должна завершиться ошибкой: {text}");
    assert!(text.contains("DNS"), "ошибка DNS не классифицирована: {text}");
    assert_no_secret(&text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_tcp_failure_is_classified_and_hides_secret() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dir = TempDir::new("tcp");
    let config = write_config(&dir, "127.0.0.1", port);
    let out = tokio::task::spawn_blocking(move || run_check(&config)).await.unwrap();
    let text = combined(&out);
    assert!(!out.status.success(), "проверка закрытого порта должна завершиться ошибкой: {text}");
    assert!(text.to_lowercase().contains("tcp"), "отказ TCP не классифицирован: {text}");
    assert_no_secret(&text);
}

#[test]
fn config_parse_error_does_not_echo_password() {
    let dir = TempDir::new("bad-config");
    let path = dir.path().join("bratsk.toml");
    // Незакрытая кавычка в строке пароля: стандартная ошибка TOML раньше
    // печатала фрагмент исходника вместе с секретом.
    let text = format!(
        "[listen]\n\
         profile = \"p\"\n\
         [[profiles]]\n\
         name = \"p\"\n\
         kind = \"http\"\n\
         host = \"127.0.0.1\"\n\
         port = 3128\n\
         password = \"{SECRET}\n"
    );
    fs::write(&path, text).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bratsk-cli"))
        .args(["check", "--config"])
        .arg(&path)
        .args(["--target", "198.51.100.10:443", "--no-protect"])
        .env("RUST_LOG", "info")
        .output()
        .expect("не удалось запустить bratsk-cli check");
    let text = combined(&out);
    assert!(!out.status.success(), "сломанный TOML должен завершиться ошибкой: {text}");
    assert!(text.contains("TOML"), "ошибка TOML потеряна: {text}");
    assert_no_secret(&text);
}
