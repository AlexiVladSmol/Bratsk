//! B12 (#20): лимиты HTTP-заголовка и числа полей, полный разбор CONNECT.
//!
//! Сценарии только по loopback: клиент → LocalProxy → подменный HTTP-прокси
//! (или цель). Внешние слушатели и реальные секреты не используются.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::LocalProxy;
use bratsk_core::{Error, ProxyKind, ProxyProfile, TargetAddr, Upstream};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const UPSTREAM_HEAD_LIMIT: usize = 16 * 1024;
const INBOUND_HEAD_LIMIT: usize = 64 * 1024;
const UPSTREAM_FIELD_LIMIT: usize = 64;
const INBOUND_FIELD_LIMIT: usize = 128;
const STEP: Duration = Duration::from_secs(5);
const CASE_TIMEOUT: Duration = Duration::from_secs(30);
const SPLIT_DELAY: Duration = Duration::from_millis(30);
const PAYLOAD_LEN: usize = 5000;

async fn bounded<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(CASE_TIMEOUT, f).await.expect("тест не завершился за ограниченное время")
}

fn http_profile(addr: SocketAddr) -> ProxyProfile {
    ProxyProfile {
        name: "http-limits-test".into(),
        kind: ProxyKind::Http,
        host: addr.ip().to_string(),
        port: addr.port(),
        username: None,
        password: None,
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn upstream(addr: SocketAddr) -> Upstream {
    Upstream::new(http_profile(addr), Arc::new(DirectDialer::default())).unwrap()
}

fn connect_target() -> TargetAddr {
    TargetAddr::parse("example.test:443", None).unwrap()
}

fn tunnel_payload() -> Vec<u8> {
    (0..PAYLOAD_LEN).map(|i| b'0' + (i % 10) as u8).collect()
}

/// Одноразовый HTTP-прокси: читает CONNECT, затем пишет куски ответа с
/// задержкой между ними (чтобы разделитель заголовка попал на границу чтения).
async fn scripted_proxy(chunks: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut c, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = tokio::time::timeout(STEP, c.read(&mut b))
                .await
                .expect("таймаут чтения запроса прокси")
                .unwrap();
            assert_ne!(n, 0, "клиент закрыл соединение до конца запроса");
            head.push(b[0]);
        }
        for (i, chunk) in chunks.into_iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(SPLIT_DELAY).await;
            }
            // При ожидаемом отказе клиент может закрыть сокет раньше хвоста.
            if c.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = c.shutdown().await;
    });
    (addr, task)
}

async fn join_ok(task: JoinHandle<()>, what: &str) {
    let result =
        tokio::time::timeout(STEP, task).await.unwrap_or_else(|_| panic!("{what}: задача не завершилась"));
    if let Err(e) = result {
        panic!("{what}: задача завершилась ошибкой: {e}");
    }
}

fn assert_protocol_error(err: &Error, ctx: &str) {
    match err {
        Error::Protocol(msg) => {
            assert!(!msg.trim().is_empty(), "{ctx}: пустое сообщение ошибки протокола")
        }
        other => panic!("{ctx}: ожидалась ошибка разбора Error::Protocol, получено {other}"),
    }
}

/// Ответ CONNECT ровно заданной длины (включая завершающие CRLFCRLF).
fn upstream_response_head(total_len: usize) -> Vec<u8> {
    const STATUS: &str = "HTTP/1.1 200 Connection established\r\n";
    const TAIL: &str = "X-Fill: \r\n\r\n";
    let base = STATUS.len() + TAIL.len();
    assert!(total_len >= base, "слишком малый размер заголовка: {total_len}");
    let filler = "a".repeat(total_len - base);
    let head = format!("{STATUS}X-Fill: {filler}\r\n\r\n");
    assert_eq!(head.len(), total_len);
    head.into_bytes()
}

/// Запрос CONNECT ровно заданной длины (включая завершающие CRLFCRLF).
fn inbound_connect_head(target: SocketAddr, total_len: usize) -> Vec<u8> {
    let prefix = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nX-Fill: ");
    let suffix = "\r\n\r\n";
    assert!(total_len >= prefix.len() + suffix.len(), "слишком малый размер запроса: {total_len}");
    let filler = "a".repeat(total_len - prefix.len() - suffix.len());
    let req = format!("{prefix}{filler}{suffix}");
    assert_eq!(req.len(), total_len);
    req.into_bytes()
}

fn upstream_response_with_fields(fields: usize) -> Vec<u8> {
    let mut head = String::from("HTTP/1.1 200 Connection established\r\n");
    for i in 0..fields {
        head.push_str(&format!("X-Field-{i}: v\r\n"));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// Запрос CONNECT с заданным общим числом полей (Host входит в число полей).
fn inbound_connect_with_fields(target: SocketAddr, fields: usize) -> Vec<u8> {
    let mut req = format!("CONNECT {target} HTTP/1.1\r\n");
    if fields > 0 {
        req.push_str(&format!("Host: {target}\r\n"));
        for i in 1..fields {
            req.push_str(&format!("X-Field-{i}: v\r\n"));
        }
    }
    req.push_str("\r\n");
    req.into_bytes()
}

/// Куски записи: при `split_last > 0` последние байты заголовка (включая
/// конец разделителя) и остаток туннеля уходят отдельной записью.
fn split_head_chunks(head: &[u8], split_last: usize, payload: &[u8]) -> Vec<Vec<u8>> {
    if split_last == 0 {
        let mut all = head.to_vec();
        all.extend_from_slice(payload);
        vec![all]
    } else {
        assert!(split_last < head.len());
        let cut = head.len() - split_last;
        let mut second = head[cut..].to_vec();
        second.extend_from_slice(payload);
        vec![head[..cut].to_vec(), second]
    }
}

async fn check_upstream_head(total_len: usize, split_last: usize, payload: &[u8], expect_ok: bool) {
    let head = upstream_response_head(total_len);
    let chunks = split_head_chunks(&head, split_last, payload);
    let (addr, proxy_task) = scripted_proxy(chunks).await;
    let result =
        tokio::time::timeout(STEP, upstream(addr).connect(&connect_target())).await.expect("CONNECT завис");

    match (expect_ok, result) {
        (true, Ok(mut stream)) => {
            let mut got = Vec::new();
            tokio::time::timeout(STEP, stream.read_to_end(&mut got))
                .await
                .expect("чтение туннеля зависло")
                .unwrap();
            assert_eq!(got, payload, "остаток после заголовка {total_len} байт потерян или искажён");
        }
        (true, Err(e)) => panic!("заголовок {total_len} байт отклонён: {e}"),
        (false, Ok(_)) => panic!("заголовок {total_len} байт принят сверх предела"),
        (false, Err(e)) => assert_protocol_error(&e, &format!("заголовок {total_len} байт выше предела")),
    }
    join_ok(proxy_task, "скриптовый HTTP-прокси").await;
}

async fn read_head_bytes<S: AsyncReadExt + Unpin>(s: &mut S) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = tokio::time::timeout(STEP, s.read(&mut b)).await.expect("таймаут чтения заголовка ответа")?;
        if n == 0 {
            return Ok(if buf.is_empty() { None } else { Some(buf) });
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(Some(buf));
        }
        assert!(buf.len() <= 256 * 1024, "слишком длинный ответ локального прокси");
    }
}

fn assert_explicit_header_rejection(resp: &[u8], ctx: &str) {
    let text = String::from_utf8_lossy(resp);
    assert!(
        text.starts_with("HTTP/1.1 431 ") || text.starts_with("HTTP/1.1 400 "),
        "{ctx}: ожидался явный ответ 431 Request Header Fields Too Large или 400 Bad Request, \
         получено {text:?}"
    );
}

struct LocalHarness {
    addr: SocketAddr,
    token: CancellationToken,
    task: JoinHandle<()>,
}

impl LocalHarness {
    async fn stop(self) {
        self.token.cancel();
        join_ok(self.task, "локальный прокси").await;
    }
}

async fn start_local(upstream_addr: SocketAddr) -> LocalHarness {
    let up = Arc::new(upstream(upstream_addr));
    let proxy = LocalProxy::new(up);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let shutdown = token.clone();
    let task = tokio::spawn(async move {
        proxy.serve(listener, shutdown).await.unwrap();
    });
    LocalHarness { addr, token, task }
}

#[tokio::test]
async fn upstream_head_length_boundary_preserves_rest() {
    bounded(async {
        let payload = tunnel_payload();

        // Ниже предела: разделитель пересекает границу чтения, а хвост
        // заголовка и остаток туннеля поднимают сырой буфер выше лимита —
        // учитываться должна только длина заголовка.
        check_upstream_head(UPSTREAM_HEAD_LIMIT - 1, 1, &payload, true).await;

        // Ровно предел: один и два байта разделителя приходят отдельной записью.
        check_upstream_head(UPSTREAM_HEAD_LIMIT, 1, &payload, true).await;
        check_upstream_head(UPSTREAM_HEAD_LIMIT, 2, &payload, true).await;

        // Выше предела на байт: и целиком, и с разделителем на границе чтения.
        check_upstream_head(UPSTREAM_HEAD_LIMIT + 1, 0, &payload, false).await;
        check_upstream_head(UPSTREAM_HEAD_LIMIT + 1, 1, &payload, false).await;
    })
    .await;
}

#[tokio::test]
async fn upstream_header_fields_limit_is_64() {
    bounded(async {
        let (addr, task) = scripted_proxy(vec![upstream_response_with_fields(UPSTREAM_FIELD_LIMIT)]).await;
        let result = tokio::time::timeout(STEP, upstream(addr).connect(&connect_target()))
            .await
            .expect("CONNECT завис");
        if let Err(e) = result {
            panic!("{} полей при допустимом размере отклонено: {e}", UPSTREAM_FIELD_LIMIT);
        }
        join_ok(task, "скриптовый HTTP-прокси (64 поля)").await;

        let (addr, task) =
            scripted_proxy(vec![upstream_response_with_fields(UPSTREAM_FIELD_LIMIT + 1)]).await;
        let result = tokio::time::timeout(STEP, upstream(addr).connect(&connect_target()))
            .await
            .expect("CONNECT завис");
        match result {
            Ok(_) => panic!("{} полей принято сверх предела", UPSTREAM_FIELD_LIMIT + 1),
            Err(e) => assert_protocol_error(&e, "65 полей в ответе прокси"),
        }
        join_ok(task, "скриптовый HTTP-прокси (65 полей)").await;
    })
    .await;
}

#[tokio::test]
async fn connect_response_classifies_parse_errors_and_proxy_refusals() {
    bounded(async {
        enum Expect {
            Ok,
            Protocol,
            Denied(&'static str),
            Auth(&'static str),
        }

        let cases: Vec<(&'static str, &'static [u8], Expect)> = vec![
            (
                "полный 200 с полем",
                b"HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n",
                Expect::Ok,
            ),
            ("неполный пустой ответ", b"\r\n\r\n", Expect::Protocol),
            ("обрыв посреди заголовка", b"HTTP/1.1 200 Connection established\r\n", Expect::Protocol),
            ("невалидный ответ", b"NOT-HTTP\r\n\r\n", Expect::Protocol),
            ("невалидный код ответа", b"HTTP/1.1 2OO Nope\r\n\r\n", Expect::Protocol),
            ("отказ 403", b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", Expect::Denied("403")),
            (
                "отказ 407",
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                Expect::Auth("407"),
            ),
            ("отказ 502", b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", Expect::Denied("502")),
        ];

        for (label, response, expect) in cases {
            let (addr, task) = scripted_proxy(vec![response.to_vec()]).await;
            let result = tokio::time::timeout(STEP, upstream(addr).connect(&connect_target()))
                .await
                .unwrap_or_else(|_| panic!("{label}: CONNECT завис"));
            match expect {
                Expect::Ok => {
                    if let Err(e) = result {
                        panic!("{label}: ожидался успех, получено {e}");
                    }
                }
                Expect::Protocol => match result {
                    Ok(_) => panic!("{label}: ошибка разбора принята как успех"),
                    Err(e) => assert_protocol_error(&e, label),
                },
                Expect::Denied(code) => match result {
                    Err(Error::ProxyDenied(msg)) => {
                        assert!(msg.contains(code), "{label}: в сообщении нет кода {code}: {msg}")
                    }
                    Err(other) => panic!("{label}: ожидался ProxyDenied {code}, получено {other}"),
                    Ok(_) => panic!("{label}: ожидался ProxyDenied {code}, получен успех"),
                },
                Expect::Auth(code) => match result {
                    Err(Error::ProxyAuth(msg)) => {
                        assert!(msg.contains(code), "{label}: в сообщении нет кода {code}: {msg}")
                    }
                    Err(other) => panic!("{label}: ожидался ProxyAuth {code}, получено {other}"),
                    Ok(_) => panic!("{label}: ожидался ProxyAuth {code}, получен успех"),
                },
            }
            join_ok(task, label).await;
        }
    })
    .await;
}

#[tokio::test]
async fn inbound_head_length_boundary_preserves_rest() {
    bounded(async {
        let echo = echo_server(None).await;
        let opts = HttpProxyOpts::default();
        let seen = opts.seen_heads.clone();
        let upstream_addr = http_proxy(opts).await;
        let local = start_local(upstream_addr).await;
        let payload = tunnel_payload();
        let mut accepted = 0usize;

        let ok_cases = [(INBOUND_HEAD_LIMIT - 1, 1usize), (INBOUND_HEAD_LIMIT, 1), (INBOUND_HEAD_LIMIT, 2)];
        for (total, split_last) in ok_cases {
            let head = inbound_connect_head(echo, total);
            let chunks = split_head_chunks(&head, split_last, &payload);
            let mut c = TcpStream::connect(local.addr).await.unwrap();
            for (i, chunk) in chunks.iter().enumerate() {
                if i > 0 {
                    tokio::time::sleep(SPLIT_DELAY).await;
                }
                c.write_all(chunk).await.unwrap();
            }
            let resp = read_head_bytes(&mut c)
                .await
                .expect("чтение ответа локального прокси")
                .expect("локальный прокси закрыл соединение без ответа");
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 200"), "заголовок {total} байт отклонён: {text:?}");

            let mut got = vec![0u8; payload.len()];
            tokio::time::timeout(STEP, c.read_exact(&mut got))
                .await
                .expect("чтение туннеля зависло")
                .unwrap();
            assert_eq!(got, payload, "остаток после заголовка {total} байт потерян или искажён");
            accepted += 1;
            assert_eq!(
                seen.lock().unwrap().len(),
                accepted,
                "запрос {total} байт не дошёл до upstream или дошёл лишний раз"
            );
            drop(c);
        }

        // Выше предела на байт: явный HTTP-отказ (431 или 400) до обращения
        // к upstream. Шлём заголовок двумя частями: первая меньше лимита,
        // а разделитель во второй переводит заголовок за предел. Все байты
        // прочитаны до ответа, поэтому сокет закрывается без RST.
        let too_long = INBOUND_HEAD_LIMIT + 1;
        let head = inbound_connect_head(echo, too_long);
        let split = INBOUND_HEAD_LIMIT - 10;
        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(&head[..split]).await.unwrap();
        tokio::time::sleep(SPLIT_DELAY).await;
        c.write_all(&head[split..]).await.unwrap();
        let resp = read_head_bytes(&mut c)
            .await
            .expect("чтение ответа на заголовок выше лимита")
            .expect("локальный прокси закрыл соединение без HTTP-ответа");
        assert_explicit_header_rejection(&resp, &format!("заголовок {too_long} байт"));
        assert_eq!(seen.lock().unwrap().len(), accepted, "запрос выше лимита длины дошёл до upstream");
        drop(c);

        // Ровно лимит байт без завершающего CRLFCRLF: разделитель уже не
        // помещается в лимит, поэтому тоже нужен явный отказ.
        let mut unterminated = inbound_connect_head(echo, INBOUND_HEAD_LIMIT + 1);
        unterminated.truncate(INBOUND_HEAD_LIMIT);
        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(&unterminated).await.unwrap();
        let resp = read_head_bytes(&mut c)
            .await
            .expect("чтение ответа на заголовок ровно на лимите")
            .expect("локальный прокси закрыл соединение без HTTP-ответа");
        assert_explicit_header_rejection(&resp, "заголовок ровно на лимите без разделителя");
        assert_eq!(
            seen.lock().unwrap().len(),
            accepted,
            "заголовок без разделителя ровно на лимите дошёл до upstream"
        );
        drop(c);
        local.stop().await;
    })
    .await;
}

#[tokio::test]
async fn inbound_header_fields_limit_is_128() {
    bounded(async {
        let echo = echo_server(None).await;
        let opts = HttpProxyOpts::default();
        let seen = opts.seen_heads.clone();
        let upstream_addr = http_proxy(opts).await;
        let local = start_local(upstream_addr).await;

        // 128 полей при допустимом размере — принимаются.
        let req = inbound_connect_with_fields(echo, INBOUND_FIELD_LIMIT);
        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(&req).await.unwrap();
        let resp = read_head_bytes(&mut c)
            .await
            .expect("чтение ответа локального прокси")
            .expect("локальный прокси закрыл соединение без ответа");
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200"), "{} полей отклонено: {text:?}", INBOUND_FIELD_LIMIT);
        assert_echo(&mut c, b"fields-128").await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        drop(c);

        // 129 полей при допустимом размере — явная ошибка 400 без upstream.
        let req = inbound_connect_with_fields(echo, INBOUND_FIELD_LIMIT + 1);
        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(&req).await.unwrap();
        let resp = read_head_bytes(&mut c)
            .await
            .expect("чтение ответа на 129 полей")
            .expect("нет явного ответа на 129 полей");
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "{} полей: ожидался явный 400 Bad Request, получено {text:?}",
            INBOUND_FIELD_LIMIT + 1
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "запрос со 129 полями дошёл до upstream");
        drop(c);
        local.stop().await;
    })
    .await;
}
