//! B13 (#21): пересылка обычного HTTP — байты заголовков, служебные поля,
//! очистка absolute-form URI и явный отказ для неподдерживаемого режима.
//!
//! Только loopback: клиент → LocalProxy → подменный upstream (HTTP-прокси или
//! SOCKS5) → локальный стенд. Внешняя сеть и реальные настройки не нужны.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::LocalProxy;
use bratsk_core::{ProxyKind, ProxyProfile, Upstream};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::fmt::MakeWriter;

const STEP: Duration = Duration::from_secs(5);
const CASE_TIMEOUT: Duration = Duration::from_secs(30);
const SPLIT_DELAY: Duration = Duration::from_millis(30);

async fn bounded<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(CASE_TIMEOUT, f).await.expect("тест не завершился за ограниченное время")
}

fn profile(kind: ProxyKind, addr: SocketAddr) -> ProxyProfile {
    ProxyProfile {
        name: "http-forward-test".into(),
        kind,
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

struct LocalHarness {
    addr: SocketAddr,
    token: CancellationToken,
    task: JoinHandle<()>,
}

impl LocalHarness {
    async fn stop(self) {
        self.token.cancel();
        let result = tokio::time::timeout(STEP, self.task)
            .await
            .expect("локальный прокси не остановился за ограниченное время");
        if let Err(e) = result {
            panic!("локальный прокси завершился ошибкой: {e}");
        }
    }
}

async fn start_local(kind: ProxyKind, upstream_addr: SocketAddr) -> LocalHarness {
    let up = Upstream::new(profile(kind, upstream_addr), Arc::new(DirectDialer::default())).unwrap();
    let proxy = LocalProxy::new(Arc::new(up));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let shutdown = token.clone();
    let task = tokio::spawn(async move {
        proxy.serve(listener, shutdown).await.unwrap();
    });
    LocalHarness { addr, token, task }
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn content_length(head: &[u8]) -> Option<usize> {
    for line in head.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let (name, value) = line.split_at(colon);
        if name.eq_ignore_ascii_case(b"content-length") {
            return std::str::from_utf8(trim_ows(&value[1..])).ok()?.trim().parse().ok();
        }
    }
    None
}

async fn read_http_request(s: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = s.read(&mut b).await?;
        if n == 0 {
            return Ok(if buf.is_empty() { None } else { Some(buf) });
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if let Some(len) = content_length(&buf) {
        if len > 0 {
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).await?;
            buf.extend_from_slice(&body);
        }
    }
    Ok(Some(buf))
}

#[derive(Clone)]
struct CaptureServer {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl CaptureServer {
    fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

/// Подменный HTTP-сервер/прокси: запоминает сырой запрос (заголовок и тело)
/// и отвечает фиксированным `200 OK`.
async fn start_capture_server() -> CaptureServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let conns = connections.clone();
    let reqs = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            conns.fetch_add(1, Ordering::SeqCst);
            let reqs = reqs.clone();
            tokio::spawn(async move {
                let read = tokio::time::timeout(STEP, read_http_request(&mut s)).await;
                let Ok(Ok(Some(raw))) = read else { return };
                reqs.lock().unwrap().push(raw);
                let _ =
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                let _ = s.shutdown().await;
            });
        }
    });
    CaptureServer { addr, connections, requests }
}

async fn send_parts_and_read(local: SocketAddr, parts: &[&[u8]], delay: Duration) -> Vec<u8> {
    let mut c = TcpStream::connect(local).await.unwrap();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        c.write_all(part).await.unwrap();
    }
    c.flush().await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(STEP, c.read_to_end(&mut resp))
        .await
        .expect("локальный прокси не закрыл ответ")
        .unwrap();
    resp
}

async fn forward_http_parts(
    kind: ProxyKind,
    capture: &CaptureServer,
    parts: &[&[u8]],
    delay: Duration,
) -> Vec<u8> {
    let upstream_addr = match kind {
        ProxyKind::Http => capture.addr,
        ProxyKind::Socks5 => socks5_proxy(false).await,
    };
    let local = start_local(kind, upstream_addr).await;
    let resp = send_parts_and_read(local.addr, parts, delay).await;
    local.stop().await;
    resp
}

async fn forward_http(kind: ProxyKind, capture: &CaptureServer, request: &[u8]) -> Vec<u8> {
    forward_http_parts(kind, capture, &[request], Duration::ZERO).await
}

fn status_code(resp: &[u8]) -> u16 {
    let line_end = resp.windows(2).position(|w| w == b"\r\n").unwrap_or(resp.len());
    let line = std::str::from_utf8(&resp[..line_end]).expect("статусная строка не UTF-8");
    let mut parts = line.split_whitespace();
    assert_eq!(parts.next(), Some("HTTP/1.1"), "неожиданная статусная строка: {line:?}");
    parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("нет числового кода статуса: {line:?}"))
}

fn head_of(raw: &[u8]) -> &[u8] {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("в запросе нет конца заголовка");
    &raw[..pos + 4]
}

fn body_of(raw: &[u8]) -> &[u8] {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("в запросе нет конца заголовка");
    &raw[pos + 4..]
}

fn request_line(raw: &[u8]) -> &[u8] {
    let head = head_of(raw);
    let end = head.windows(2).position(|w| w == b"\r\n").expect("нет конца строки запроса");
    &head[..end]
}

fn header_lines(head: &[u8]) -> Vec<&[u8]> {
    assert!(head.ends_with(b"\r\n\r\n"), "заголовок не заканчивается CRLFCRLF");
    let section = &head[..head.len() - 2];
    let mut lines = Vec::new();
    for line in section.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.is_empty() {
            lines.push(line);
        }
    }
    lines
}

fn header_values<'a>(head: &'a [u8], name: &str) -> Vec<&'a [u8]> {
    header_lines(head)
        .into_iter()
        .filter_map(|line| {
            let colon = line.iter().position(|&b| b == b':')?;
            let (n, v) = line.split_at(colon);
            if n.eq_ignore_ascii_case(name.as_bytes()) {
                Some(trim_ows(&v[1..]))
            } else {
                None
            }
        })
        .collect()
}

fn has_header(head: &[u8], name: &str) -> bool {
    !header_values(head, name).is_empty()
}

// ---------- Захват диагностики (tracing) ----------

static LOG_BUFFER: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

#[derive(Clone)]
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CaptureWriter {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn init_logs() {
    // Тесты в одном файле могут стартовать одновременно; глобальный
    // подписчик устанавливается до возврата из get_or_init, остальные
    // потоки ждут и разделяют тот же буфер.
    let _ = LOG_BUFFER.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber =
            tracing_subscriber::fmt().with_ansi(false).with_writer(CaptureWriter(buf.clone())).finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    });
}

fn captured_logs() -> String {
    let buf = LOG_BUFFER.get_or_init(|| Arc::new(Mutex::new(Vec::new()))).clone();
    let guard = buf.lock().unwrap();
    String::from_utf8_lossy(&guard).into_owned()
}

// ---------- Критерий 1: байты заголовков и служебные поля ----------

#[tokio::test]
async fn non_ascii_header_values_are_forwarded_byte_for_byte() {
    bounded(async {
        const RAW: &[u8] = b"\x80\xff\xfe\x81\xc3\x28\xa0\x9f";
        let utf8 = "Привет".as_bytes();

        for kind in [ProxyKind::Http, ProxyKind::Socks5] {
            let capture = start_capture_server().await;
            let (uri, host, expected_line) = match kind {
                ProxyKind::Http => (
                    "http://example.test/raw".to_string(),
                    "example.test".to_string(),
                    b"GET http://example.test/raw HTTP/1.1".as_slice(),
                ),
                ProxyKind::Socks5 => {
                    let port = capture.addr.port();
                    (
                        format!("http://127.0.0.1:{port}/raw"),
                        format!("127.0.0.1:{port}"),
                        b"GET /raw HTTP/1.1".as_slice(),
                    )
                }
            };

            let mut req = format!("GET {uri} HTTP/1.1\r\nHost: {host}\r\n").into_bytes();
            req.extend_from_slice(b"X-Raw: ");
            req.extend_from_slice(RAW);
            req.extend_from_slice(b"\r\nX-Utf8: ");
            req.extend_from_slice(utf8);
            req.extend_from_slice(b"\r\n\r\n");

            let resp = forward_http(kind, &capture, &req).await;
            assert_eq!(status_code(&resp), 200, "{kind:?}: неожиданный ответ");

            let captured = capture.requests();
            assert_eq!(captured.len(), 1, "{kind:?}: upstream не получил запрос");
            let raw = &captured[0];
            let head = head_of(raw);
            assert_eq!(request_line(raw), expected_line, "{kind:?}: искажена строка запроса");
            assert_eq!(
                header_values(head, "x-raw"),
                vec![RAW],
                "{kind:?}: байты значения вне ASCII искажены: {:?}",
                header_values(head, "x-raw")
            );
            assert_eq!(header_values(head, "x-utf8"), vec![utf8], "{kind:?}: UTF-8 значение искажено");
            assert!(
                !contains_bytes(head, b"\xef\xbf\xbd"),
                "{kind:?}: в пересланном заголовке появился U+FFFD"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn connection_names_and_hop_headers_are_removed_and_body_boundaries_preserved() {
    bounded(async {
        let capture = start_capture_server().await;
        let body = b"hello\r\n\r\nConnection: body\r\nX-Hop: body\x00\xff\xfe";
        let mut req = Vec::new();
        req.extend_from_slice(b"POST http://example.test:8080/upload?x=1 HTTP/1.1\r\n");
        req.extend_from_slice(b"Host: example.test:8080\r\n");
        req.extend_from_slice(b"Connection: X-Foo, keep-alive\r\n");
        req.extend_from_slice(b"connection:   x-bar ,  X-Baz\t, x-foo\r\n");
        req.extend_from_slice(b"CONNECTION: X-Foo, TE, Trailer\r\n");
        req.extend_from_slice(b"X-Foo: one\r\n");
        req.extend_from_slice(b"x-foo: two\r\n");
        req.extend_from_slice(b"X-BAR: 2\r\n");
        req.extend_from_slice(b"x-baz: 3\r\n");
        req.extend_from_slice(b"X-Keep: value\r\n");
        req.extend_from_slice(b"Keep-Alive: timeout=5\r\n");
        req.extend_from_slice(b"Proxy-Connection: keep-alive\r\n");
        req.extend_from_slice(b"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n");
        req.extend_from_slice(b"Proxy-Authenticate: Basic\r\n");
        req.extend_from_slice(b"TE: trailers\r\n");
        req.extend_from_slice(b"Trailer: X-Checksum\r\n");
        req.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        req.extend_from_slice(body);

        let resp = forward_http(ProxyKind::Http, &capture, &req).await;
        assert_eq!(status_code(&resp), 200);
        let captured = capture.requests();
        assert_eq!(captured.len(), 1, "upstream не получил запрос");
        let raw = &captured[0];
        let head = head_of(raw);

        assert_eq!(request_line(raw), b"POST http://example.test:8080/upload?x=1 HTTP/1.1");
        assert_eq!(body_of(raw), body, "тело запроса повреждено или сдвинуты границы");
        assert_eq!(header_values(head, "host"), vec![b"example.test:8080".as_slice()]);
        assert_eq!(header_values(head, "x-keep"), vec![b"value".as_slice()]);
        let body_len = body.len().to_string();
        assert_eq!(
            header_values(head, "content-length"),
            vec![body_len.as_bytes()],
            "Content-Length должен сохраниться"
        );
        assert_eq!(
            header_values(head, "connection"),
            vec![b"close".as_slice()],
            "должен остаться только собственный Connection: close"
        );

        for name in [
            "keep-alive",
            "proxy-connection",
            "proxy-authorization",
            "proxy-authenticate",
            "x-foo",
            "x-bar",
            "x-baz",
            "te",
            "trailer",
        ] {
            assert!(
                !has_header(head, name),
                "служебное поле {name} переслано следующему узлу: {:?}",
                String::from_utf8_lossy(head)
            );
        }
    })
    .await;
}

#[tokio::test]
async fn standalone_trailer_and_unsupported_te_are_not_forwarded() {
    bounded(async {
        let capture = start_capture_server().await;
        let req = b"GET http://example.test/headers HTTP/1.1\r\n\
                    Host: example.test\r\n\
                    TE: gzip\r\n\
                    Trailer: X-Checksum\r\n\
                    \r\n";
        let resp = forward_http(ProxyKind::Http, &capture, req).await;
        let code = status_code(&resp);
        let captured = capture.requests();

        if (400..=599).contains(&code) {
            assert!(
                captured.is_empty() && capture.connection_count() == 0,
                "явный отказ по TE/Trailer не должен обращаться к upstream"
            );
        } else {
            assert!((200..300).contains(&code), "неожиданный ответ на TE/Trailer: {code}");
            assert_eq!(captured.len(), 1);
            let head = head_of(&captured[0]);
            for name in ["te", "trailer"] {
                assert!(
                    !has_header(head, name),
                    "hop-by-hop поле {name} переслано без объявления в Connection: {:?}",
                    String::from_utf8_lossy(head)
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn upgrade_request_is_not_silently_forwarded_as_upgrade() {
    bounded(async {
        let capture = start_capture_server().await;
        let req = b"GET http://example.test/ws HTTP/1.1\r\n\
                    Host: example.test\r\n\
                    Connection: Upgrade\r\n\
                    Upgrade: h2c\r\n\
                    \r\n";
        let resp = forward_http(ProxyKind::Http, &capture, req).await;
        let code = status_code(&resp);
        let captured = capture.requests();

        if (400..=599).contains(&code) {
            assert!(
                captured.is_empty() && capture.connection_count() == 0,
                "явный отказ по Upgrade не должен обращаться к upstream"
            );
        } else {
            assert!((200..300).contains(&code), "неожиданный ответ на Upgrade: {code}");
            assert_eq!(captured.len(), 1, "запрос с Upgrade не дошёл до upstream");
            let head = head_of(&captured[0]);
            assert!(
                !has_header(head, "upgrade"),
                "Upgrade передан следующему узлу: {:?}",
                String::from_utf8_lossy(head)
            );
            for value in header_values(head, "connection") {
                let lower = String::from_utf8_lossy(value).to_ascii_lowercase();
                assert!(
                    !lower.split(',').any(|t| t.trim() == "upgrade"),
                    "в Connection остался upgrade: {:?}",
                    String::from_utf8_lossy(value)
                );
            }
        }
    })
    .await;
}

// ---------- Критерий 2: очистка absolute-form URI ----------

#[tokio::test]
async fn absolute_uri_is_cleaned_for_direct_request() {
    bounded(async {
        init_logs();
        let capture = start_capture_server().await;
        let port = capture.addr.port();
        let uri = format!("http://uSeRd7:pWsD7@127.0.0.1:{port}/a/b?x=1&y=%2F%23#fRgD7");
        let req = format!("GET {uri} HTTP/1.1\r\n\r\n").into_bytes();

        let resp = forward_http(ProxyKind::Socks5, &capture, &req).await;
        assert_eq!(status_code(&resp), 200);
        let captured = capture.requests();
        assert_eq!(captured.len(), 1, "прямой запрос не дошёл до локального стенда");
        let raw = &captured[0];
        let head = head_of(raw);

        assert_eq!(request_line(raw), b"GET /a/b?x=1&y=%2F%23 HTTP/1.1");
        let expected_host = format!("127.0.0.1:{port}");
        assert_eq!(
            header_values(head, "host"),
            vec![expected_host.as_bytes()],
            "порт назначения должен попасть в Host"
        );
        for marker in ["uSeRd7", "pWsD7", "fRgD7"] {
            assert!(
                !contains_bytes(raw, marker.as_bytes()),
                "в пересланном запросе остался фрагмент URI {marker}: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
        let logs = captured_logs();
        for marker in ["uSeRd7", "pWsD7", "fRgD7"] {
            assert!(!logs.contains(marker), "маркер {marker} из URI попал в диагностику:\n{logs}");
        }
    })
    .await;
}

#[tokio::test]
async fn absolute_uri_is_cleaned_for_http_proxy_upstream() {
    bounded(async {
        init_logs();
        let capture = start_capture_server().await;
        let cases = [
            (
                "http://uSeRh7:pWsH7@example.test:8080/a/b?x=1&y=%2F%23#fRgH7",
                b"GET http://example.test:8080/a/b?x=1&y=%2F%23 HTTP/1.1".as_slice(),
                b"example.test:8080".as_slice(),
                ["uSeRh7", "pWsH7", "fRgH7"],
            ),
            (
                "http://uSeRh8:pWsH8@example.test/a/b?x=2#fRgH8",
                b"GET http://example.test/a/b?x=2 HTTP/1.1".as_slice(),
                b"example.test".as_slice(),
                ["uSeRh8", "pWsH8", "fRgH8"],
            ),
        ];

        for (i, (uri, expected_line, expected_host, markers)) in cases.iter().enumerate() {
            let req = format!("GET {uri} HTTP/1.1\r\n\r\n").into_bytes();
            let resp = forward_http(ProxyKind::Http, &capture, &req).await;
            assert_eq!(status_code(&resp), 200, "случай {i}: неожиданный ответ");
            let captured = capture.requests();
            assert_eq!(captured.len(), i + 1, "случай {i}: upstream не получил запрос");
            let raw = &captured[i];
            let head = head_of(raw);

            assert_eq!(
                request_line(raw),
                *expected_line,
                "случай {i}: absolute-form должен сохранить адрес, порт, путь и query без userinfo/fragment"
            );
            assert_eq!(header_values(head, "host"), vec![*expected_host], "случай {i}: неверный Host");
            for marker in *markers {
                assert!(
                    !contains_bytes(raw, marker.as_bytes()),
                    "случай {i}: в запросе к HTTP-прокси остался маркер {marker}: {:?}",
                    String::from_utf8_lossy(raw)
                );
            }
        }

        let logs = captured_logs();
        for marker in ["uSeRh7", "pWsH7", "fRgH7", "uSeRh8", "pWsH8", "fRgH8"] {
            assert!(!logs.contains(marker), "маркер {marker} из URI попал в диагностику:\n{logs}");
        }
    })
    .await;
}

#[tokio::test]
async fn rejected_uri_does_not_leak_userinfo_or_fragment_into_response_or_logs() {
    bounded(async {
        init_logs();
        let capture = start_capture_server().await;
        let cases = [
            ("ftp://uSeDiAg1:pWsDiAg1@example.test/path?q=1#fRgDiAg1", ["uSeDiAg1", "pWsDiAg1", "fRgDiAg1"]),
            (
                "http://uSeDiAg2:pWsDiAg2@example.test:99999/path?q=1#fRgDiAg2",
                ["uSeDiAg2", "pWsDiAg2", "fRgDiAg2"],
            ),
        ];

        for (i, (uri, markers)) in cases.iter().enumerate() {
            let req = format!("GET {uri} HTTP/1.1\r\nHost: example.test\r\n\r\n").into_bytes();
            let resp = forward_http(ProxyKind::Http, &capture, &req).await;
            let code = status_code(&resp);
            assert!(
                (400..=599).contains(&code),
                "случай {i}: некорректный URI должен получить явный отказ, получено {code}"
            );
            for marker in *markers {
                assert!(
                    !contains_bytes(&resp, marker.as_bytes()),
                    "случай {i}: маркер {marker} попал в ответ клиенту: {}",
                    String::from_utf8_lossy(&resp)
                );
            }
        }

        assert_eq!(capture.connection_count(), 0, "некорректный URI не должен уходить в upstream");
        let logs = captured_logs();
        for marker in ["uSeDiAg1", "pWsDiAg1", "fRgDiAg1", "uSeDiAg2", "pWsDiAg2", "fRgDiAg2"] {
            assert!(
                !logs.contains(marker),
                "маркер {marker} из отклонённого URI попал в диагностику:\n{logs}"
            );
        }
    })
    .await;
}

// ---------- Критерий 3: тело, CONNECT, неподдерживаемый режим ----------

#[tokio::test]
async fn request_body_is_forwarded_intact_for_pipelined_and_split_delivery() {
    bounded(async {
        let body = b"line1\r\n\r\nConnection: body\r\n\x00\xff\xfeend";

        for (kind, split) in [(ProxyKind::Http, false), (ProxyKind::Socks5, true)] {
            let capture = start_capture_server().await;
            let (uri, host, expected_line) = match kind {
                ProxyKind::Http => (
                    "http://example.test/upload?x=1".to_string(),
                    "example.test".to_string(),
                    b"POST http://example.test/upload?x=1 HTTP/1.1".as_slice(),
                ),
                ProxyKind::Socks5 => {
                    let port = capture.addr.port();
                    (
                        format!("http://127.0.0.1:{port}/upload?x=1"),
                        format!("127.0.0.1:{port}"),
                        b"POST /upload?x=1 HTTP/1.1".as_slice(),
                    )
                }
            };

            let head = format!(
                "POST {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\nConnection: X-Hop\r\nX-Hop: must-not-forward\r\n\r\n",
                body.len()
            )
            .into_bytes();
            let resp = if split {
                forward_http_parts(kind, &capture, &[&head, body], SPLIT_DELAY).await
            } else {
                let mut all = head.clone();
                all.extend_from_slice(body);
                forward_http(kind, &capture, &all).await
            };
            assert_eq!(status_code(&resp), 200, "{kind:?}: неожиданный ответ");

            let captured = capture.requests();
            assert_eq!(captured.len(), 1, "{kind:?}: upstream не получил запрос");
            let raw = &captured[0];
            let head_part = head_of(raw);
            assert_eq!(request_line(raw), expected_line, "{kind:?}: искажена строка запроса");
            assert_eq!(body_of(raw), body, "{kind:?}: тело запроса повреждено");
            let body_len = body.len().to_string();
            assert_eq!(
                header_values(head_part, "content-length"),
                vec![body_len.as_bytes()],
                "{kind:?}: Content-Length должен сохраниться"
            );
            assert!(!has_header(head_part, "x-hop"), "{kind:?}: поле из Connection переслано");
        }
    })
    .await;
}

#[tokio::test]
async fn connect_tunnel_is_not_broken_by_header_filtering() {
    bounded(async {
        let echo = echo_server(None).await;
        let upstream = http_proxy(HttpProxyOpts::default()).await;
        let local = start_local(ProxyKind::Http, upstream).await;

        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(
            format!(
                "CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\
                 Connection: keep-alive, X-Hop\r\nX-Hop: 1\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let n =
                tokio::time::timeout(STEP, c.read(&mut b)).await.expect("таймаут ответа CONNECT").unwrap();
            assert_ne!(n, 0, "локальный прокси закрыл соединение до ответа CONNECT");
            head.push(b[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(head.len() <= 16 * 1024, "слишком длинный ответ CONNECT");
        }
        assert!(head.starts_with(b"HTTP/1.1 200"), "CONNECT отклонён: {:?}", String::from_utf8_lossy(&head));
        assert_echo(&mut c, b"connect-still-works").await;
        drop(c);
        local.stop().await;
    })
    .await;
}

#[tokio::test]
async fn unsupported_transfer_encoding_is_refused_explicitly_without_upstream() {
    bounded(async {
        let body = b"5\r\nhello\r\n0\r\n\r\n";

        for kind in [ProxyKind::Http, ProxyKind::Socks5] {
            let capture = start_capture_server().await;
            let (uri, host) = match kind {
                ProxyKind::Http => ("http://example.test/upload".to_string(), "example.test".to_string()),
                ProxyKind::Socks5 => {
                    let port = capture.addr.port();
                    (format!("http://127.0.0.1:{port}/upload"), format!("127.0.0.1:{port}"))
                }
            };
            let mut req = format!("POST {uri} HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: gzip\r\n\r\n")
                .into_bytes();
            req.extend_from_slice(body);

            let resp = forward_http(kind, &capture, &req).await;
            let code = status_code(&resp);
            assert!(
                (400..=599).contains(&code),
                "{kind:?}: неподдерживаемый Transfer-Encoding должен получить явный HTTP-отказ, \
                 получено {code}: {}",
                String::from_utf8_lossy(&resp)
            );
            assert_eq!(capture.connection_count(), 0, "{kind:?}: запрос дошёл до upstream");
            assert!(capture.requests().is_empty(), "{kind:?}: upstream получил данные запроса");
        }
    })
    .await;
}

#[tokio::test]
async fn http_1_0_with_chunked_transfer_encoding_is_refused_with_400_without_upstream() {
    bounded(async {
        for kind in [ProxyKind::Http, ProxyKind::Socks5] {
            let capture = start_capture_server().await;
            let (uri, host) = match kind {
                ProxyKind::Http => ("http://example.test/upload".to_string(), "example.test".to_string()),
                ProxyKind::Socks5 => {
                    let port = capture.addr.port();
                    (format!("http://127.0.0.1:{port}/upload"), format!("127.0.0.1:{port}"))
                }
            };
            let req = format!("POST {uri} HTTP/1.0\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n")
                .into_bytes();

            let resp = forward_http(kind, &capture, &req).await;
            let code = status_code(&resp);
            assert_eq!(
                code,
                400,
                "{kind:?}: HTTP/1.0 с Transfer-Encoding: chunked должен получить явный 400 Bad Request, \
                 получено {code}: {}",
                String::from_utf8_lossy(&resp)
            );
            assert_eq!(capture.connection_count(), 0, "{kind:?}: запрос дошёл до upstream");
            assert!(capture.requests().is_empty(), "{kind:?}: upstream получил данные запроса");
        }
    })
    .await;
}
