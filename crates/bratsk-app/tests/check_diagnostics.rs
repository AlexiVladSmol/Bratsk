//! #70: проверка профиля через `Engine::check` классифицирует сбои, не
//! раскрывает пароль/заголовок авторизации и возвращает задержку успеха.
//! Все сервисы локальные, данные синтетические.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bratsk_app::Engine;
use bratsk_core::{ProxyKind, ProxyProfile};
use bratsk_platform::{RouteSpec, SystemOps, SystemProxyState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

const SECRET: &str = "App-S3cret-70-Do-Not-Leak";
const BASIC: &str = "dXNlci03MDpBcHAtUzNjcmV0LTcwLURvLU5vdC1MZWFr";

struct FakeOps;

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Ok(SystemProxyState::default())
    }
    fn write_system_proxy(&self, _: &SystemProxyState) -> io::Result<()> {
        Ok(())
    }
    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }
    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }
    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
}

fn profile(host: &str, port: u16) -> ProxyProfile {
    ProxyProfile {
        name: "проверка-70-app".into(),
        kind: ProxyKind::Http,
        host: host.into(),
        port,
        username: Some("user-70".into()),
        password: Some(SECRET.into()),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

async fn http_fake(response: &'static str) -> SocketAddr {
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
                let _ = c.write_all(response.as_bytes()).await;
                let _ = c.flush().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        }
    });
    addr
}

fn make_engine(rt: &Runtime, dir: &std::path::Path) -> Engine {
    let mut e = Engine::new(rt.handle().clone(), dir.to_path_buf(), Arc::new(FakeOps));
    e.protect = false;
    e
}

fn assert_no_secret(text: &str) {
    assert!(!text.contains(SECRET), "пароль попал в ошибку Engine: {text}");
    assert!(!text.contains(BASIC), "Basic-токен попал в ошибку Engine: {text}");
}

#[test]
fn engine_check_success_returns_latency() {
    let rt = Runtime::new().unwrap();
    let proxy = rt.block_on(http_fake("HTTP/1.1 200 Connection established\r\n\r\n"));
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());
    let rx = e.check(profile("127.0.0.1", proxy.port()), "198.51.100.10:443".into());
    let d = rt.block_on(rx).unwrap().expect("успешная проверка");
    assert!(d <= Duration::from_secs(5), "задержка не должна быть огромной: {d:?}");
}

#[test]
fn engine_check_redacts_echoed_credentials_and_keeps_auth_class() {
    let rt = Runtime::new().unwrap();
    let response: &'static str = Box::leak(
        format!("HTTP/1.1 407 {SECRET} Basic {BASIC}\r\nContent-Length: 0\r\n\r\n").into_boxed_str(),
    );
    let proxy = rt.block_on(http_fake(response));
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());
    let rx = e.check(profile("127.0.0.1", proxy.port()), "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("407 должен быть ошибкой");
    assert!(text.contains("авторизация"), "класс авторизации потерян: {text}");
    assert_no_secret(&text);
    assert!(!text.contains("user-70"), "логин попал в ошибку Engine: {text}");
}

#[test]
fn engine_check_classifies_dns_tcp_and_tls_ca() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());

    let rx = e.check(profile("bratsk-check-70.invalid", 3128), "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("DNS должен быть ошибкой");
    assert!(text.contains("DNS"), "класс DNS потерян: {text}");
    assert_no_secret(&text);

    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let rx = e.check(profile("127.0.0.1", port), "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("TCP должен быть ошибкой");
    assert!(text.contains("TCP"), "класс TCP потерян: {text}");
    assert_no_secret(&text);

    let mut tls = profile("127.0.0.1", 443);
    tls.tls = true;
    tls.tls_ca_file = Some(std::env::temp_dir().join("bratsk-70-app-missing-cert.pem"));
    let rx = e.check(tls, "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("CA должен быть ошибкой");
    assert!(text.contains("TLS/CA"), "класс TLS/CA потерян: {text}");
    assert_no_secret(&text);
}
