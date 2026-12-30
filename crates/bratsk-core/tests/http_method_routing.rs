//! Регрессия #22: нестандартные валидные HTTP-методы из `tchar` (RFC 9110).
//!
//! Все сценарии работают только по loopback с подменными upstream-прокси и
//! локальным сервером-заглушкой. Проверяется, что первый байт метода из
//! `tchar` (включая `!` и `~`) направляет соединение в HTTP-обработчик, а не
//! в SOCKS5, и что метод без изменений доходит до upstream.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::LocalProxy;
use bratsk_core::{ProxyKind, ProxyProfile, Upstream};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(5);
const TOTAL: Duration = Duration::from_secs(20);

/// Все специальные символы `tchar` из RFC 9110 §5.6.2 (кроме ALPHA/DIGIT).
const TCHAR_SPECIAL: &str = "!#$%&'*+-.^_`|~";

async fn start_local(
    kind: ProxyKind,
    upstream_addr: SocketAddr,
) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let profile = ProxyProfile {
        name: "http-method-routing-test".into(),
        kind,
        host: upstream_addr.ip().to_string(),
        port: upstream_addr.port(),
        username: None,
        password: None,
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    };
    let up = Arc::new(Upstream::new(profile, Arc::new(DirectDialer::default())).unwrap());
    let proxy = LocalProxy::new(up);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let shutdown = token.clone();
    let task = tokio::spawn(async move { proxy.serve(listener, shutdown).await.unwrap() });
    (addr, token, task)
}

async fn send_plain_http(local: SocketAddr, request: &str) -> String {
    tokio::time::timeout(TOTAL, async {
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        c.read_to_string(&mut response).await.unwrap();
        response
    })
    .await
    .expect("HTTP-запрос через локальный прокси не уложился в таймаут")
}

async fn read_head(s: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    String::from_utf8(head).ok()
}

/// Локальный origin-сервер: записывает полученный заголовок и отвечает 200.
async fn recording_origin(seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let seen = seen.clone();
            tokio::spawn(async move {
                let Some(head) = read_head(&mut s).await else { return };
                seen.lock().unwrap().push(head);
                let _ =
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn local_http_routes_special_tchar_method_starts_to_http_and_preserves_method() {
    assert_eq!(TCHAR_SPECIAL.len(), 15);
    let opts = HttpProxyOpts::default();
    let seen = opts.seen_heads.clone();
    let upstream = http_proxy(opts).await;
    let (local, token, task) = start_local(ProxyKind::Http, upstream).await;

    for (index, lead) in TCHAR_SPECIAL.chars().enumerate() {
        let method = format!("{lead}METHOD{TCHAR_SPECIAL}");
        let target = "http://example.test/tchar?x=1";
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: example.test\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        let response = send_plain_http(local, &request).await;
        assert!(response.starts_with("HTTP/1.1 200"), "метод {method:?}: ответ {response:?}");
        assert!(response.ends_with("ok"), "метод {method:?}: ответ {response:?}");

        let heads = seen.lock().unwrap();
        assert_eq!(
            heads.len(),
            index + 1,
            "метод {method:?}: HTTP-upstream должен получить ровно один запрос"
        );
        let first_line = heads[index].lines().next().unwrap_or("");
        let expected = format!("{method} {target} HTTP/1.1");
        assert_eq!(
            first_line,
            expected.as_str(),
            "метод {method:?}: строка запроса к HTTP-upstream должна сохранить метод без изменений"
        );
    }

    token.cancel();
    tokio::time::timeout(STEP, task).await.expect("локальный прокси не остановился").unwrap();
}

#[tokio::test]
async fn local_http_tchar_method_preserved_through_socks5_upstream() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin = recording_origin(seen.clone()).await;
    let socks = socks5_proxy(false).await;
    let (local, token, task) = start_local(ProxyKind::Socks5, socks).await;

    let method = format!("~METHOD{TCHAR_SPECIAL}");
    let uri = format!("http://{origin}/tchar?x=1");
    let request = format!("{method} {uri} HTTP/1.1\r\nHost: {origin}\r\n\r\n");
    let response = send_plain_http(local, &request).await;
    assert!(response.starts_with("HTTP/1.1 200"), "метод {method:?}: ответ {response:?}");
    assert!(response.ends_with("ok"), "метод {method:?}: ответ {response:?}");

    {
        let heads = seen.lock().unwrap();
        assert_eq!(heads.len(), 1, "origin должен получить ровно один HTTP-запрос");
        let first_line = heads[0].lines().next().unwrap_or("");
        let expected = format!("{method} /tchar?x=1 HTTP/1.1");
        assert_eq!(
            first_line,
            expected.as_str(),
            "метод {method:?} должен сохраниться при передаче через SOCKS5-upstream"
        );
        assert!(
            heads[0].contains(&format!("Host: {origin}\r\n")),
            "origin должен получить Host удалённого URI: {:?}",
            heads[0]
        );
        assert!(heads[0].contains("Connection: close\r\n"), "заголовок {:?}", heads[0]);
    }

    token.cancel();
    tokio::time::timeout(STEP, task).await.expect("локальный прокси не остановился").unwrap();
}
