//! PR #91, замечание Helium №2: `Engine::check` редактирует секреты только в
//! полезной нагрузке ошибки и не портит метку категории и разделитель `:`.
//! Все сервисы локальные, учётные данные синтетические.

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

const SECRET: &str = "S3cret-91-Label-Never-Leak";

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

fn profile(host: &str, port: u16, username: &str, password: &str) -> ProxyProfile {
    ProxyProfile {
        name: "проверка-91".into(),
        kind: ProxyKind::Http,
        host: host.into(),
        port,
        username: Some(username.into()),
        password: Some(password.into()),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn make_engine(rt: &Runtime, dir: &std::path::Path) -> Engine {
    let mut e = Engine::new(rt.handle().clone(), dir.to_path_buf(), Arc::new(FakeOps));
    e.protect = false;
    e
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

fn close_port(rt: &Runtime) -> u16 {
    let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

#[test]
fn engine_dns_failure_keeps_category_with_short_login_and_colon_password() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());
    let p = profile("bratsk-pr91-label-dns.invalid", 3128, "DNS", ":");
    let rx = e.check(p, "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("DNS-сбой должен быть ошибкой");
    assert!(text.starts_with("DNS:"), "метка категории DNS и `:` искажены: {text}");
    assert_eq!(text.split_once(':').map(|(kind, _)| kind), Some("DNS"), "{text}");
}

#[test]
fn engine_tcp_failure_keeps_category_with_short_login_and_colon_password() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());
    let port = close_port(&rt);
    let p = profile("127.0.0.1", port, "TCP", ":");
    let rx = e.check(p, "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("TCP-сбой должен быть ошибкой");
    assert!(text.starts_with("TCP:"), "метка категории TCP и `:` искажены: {text}");
    assert_eq!(text.split_once(':').map(|(kind, _)| kind), Some("TCP"), "{text}");
}

#[test]
fn engine_config_error_keeps_category_when_login_matches_label() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());
    let p = profile("", 3128, "конфигурация", ":");
    let rx = e.check(p, "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("невалидный профиль должен быть ошибкой");
    assert!(text.starts_with("конфигурация:"), "метка категории конфигурации искажена: {text}");
    assert_eq!(text.split_once(':').map(|(kind, _)| kind), Some("конфигурация"), "{text}");
}

#[test]
fn engine_target_error_keeps_category_when_login_matches_label() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());
    let p = profile("127.0.0.1", 3128, "протокол", ":");
    let rx = e.check(p, "198.51.100.10:99999".into());
    let text = rt.block_on(rx).unwrap().expect_err("некорректная цель должна быть ошибкой");
    assert!(text.starts_with("протокол:"), "метка категории протокола искажена: {text}");
    assert_eq!(text.split_once(':').map(|(kind, _)| kind), Some("протокол"), "{text}");
    assert!(text.contains("некорректный адрес назначения"), "полезная нагрузка потеряна: {text}");
}

#[test]
fn engine_auth_echo_redacts_payload_but_keeps_category_label() {
    let rt = Runtime::new().unwrap();
    let response: &'static str = Box::leak(
        format!("HTTP/1.1 407 авторизация-утечка {SECRET}\r\nContent-Length: 0\r\n\r\n").into_boxed_str(),
    );
    let proxy = rt.block_on(http_fake(response));
    let dir = tempfile::tempdir().unwrap();
    let e = make_engine(&rt, dir.path());
    let p = profile("127.0.0.1", proxy.port(), "авторизация", SECRET);
    let rx = e.check(p, "198.51.100.10:443".into());
    let text = rt.block_on(rx).unwrap().expect_err("407 должен быть ошибкой");
    assert!(text.starts_with("авторизация:"), "метка категории авторизации искажена: {text}");
    assert_eq!(text.split_once(':').map(|(kind, _)| kind), Some("авторизация"), "{text}");
    assert!(!text.contains(SECRET), "пароль попал в ошибку Engine: {text}");
    assert!(!text.contains("авторизация-утечка"), "логин попал в полезную нагрузку ошибки: {text}");
}
