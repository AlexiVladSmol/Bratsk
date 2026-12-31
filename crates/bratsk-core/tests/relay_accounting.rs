//! B10 (#18): учёт переданных байтов, классификация ошибок по стадиям и
//! освобождение сессий в локальном прокси (HTTP CONNECT и SOCKS5).
//!
//! Все сценарии идут только по loopback: клиент → LocalProxy → подменный
//! upstream-прокси (или цель) → тестовый сервер. Внешние слушатели и
//! зависимости не используются; все ожидания ограничены по времени.

mod common;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bratsk_core::dialer::{DialFuture, Dialer, DirectDialer};
use bratsk_core::inbound::{LocalProxy, GRACEFUL_DRAIN_TIMEOUT};
use bratsk_core::relay::{Stats, StatsSnapshot, TransferRate};
use bratsk_core::{ProxyKind, ProxyProfile, Upstream};
use common::*;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context as TracingContext, Layer};
use tracing_subscriber::prelude::*;

const STEP: Duration = Duration::from_secs(5);
const TEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Ограничивает весь сценарий, чтобы возможная ошибка не подвесила тест.
async fn bounded<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(TEST_TIMEOUT, f).await.expect("тест не завершился за ограниченное время")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inbound {
    HttpConnect,
    Socks5,
}

impl Inbound {
    fn all() -> [Self; 2] {
        [Self::HttpConnect, Self::Socks5]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpstreamKind {
    Http,
    Socks5,
}

impl UpstreamKind {
    fn all() -> [Self; 2] {
        [Self::Http, Self::Socks5]
    }

    fn profile_kind(self) -> ProxyKind {
        match self {
            Self::Http => ProxyKind::Http,
            Self::Socks5 => ProxyKind::Socks5,
        }
    }
}

fn profile(kind: ProxyKind, addr: SocketAddr) -> ProxyProfile {
    ProxyProfile {
        name: "accounting-test".into(),
        kind,
        host: addr.ip().to_string(),
        port: addr.port(),
        // Без логина/пароля, чтобы startup-предупреждение о TLS не смешивалось
        // с событиями проверяемой сессии.
        username: None,
        password: None,
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

struct Harness {
    stats: Arc<Stats>,
    local: SocketAddr,
    token: CancellationToken,
    task: Option<JoinHandle<()>>,
}

async fn start_local_profile(p: ProxyProfile) -> Harness {
    let upstream = Arc::new(Upstream::new(p, Arc::new(DirectDialer::default())).unwrap());
    let proxy = LocalProxy::new(upstream);
    let stats = proxy.stats();
    let listener = tokio::time::timeout(STEP, TcpListener::bind("127.0.0.1:0"))
        .await
        .expect("bind локального прокси")
        .unwrap();
    let local = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let shutdown = token.clone();
    let task = tokio::spawn(async move {
        proxy.serve(listener, shutdown).await.unwrap();
    });
    Harness { stats, local, token, task: Some(task) }
}

async fn start_local(kind: ProxyKind, upstream: SocketAddr) -> Harness {
    start_local_profile(profile(kind, upstream)).await
}

impl Harness {
    async fn stop(&mut self) {
        self.token.cancel();
        let task = self.task.take().expect("прокси уже остановлен");
        tokio::time::timeout(STEP, task)
            .await
            .expect("локальный прокси не остановился за ограниченное время")
            .expect("задача локального прокси завершилась паникой");
        wait_active(&self.stats, 0).await;
    }
}

async fn wait_active(stats: &Stats, expected: usize) {
    let started = Instant::now();
    loop {
        let now = stats.snapshot().active;
        if now == expected {
            return;
        }
        assert!(started.elapsed() < STEP, "активных подключений {now}, ожидали {expected} за {STEP:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn read_head_from<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut buf = Vec::new();
    loop {
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(STEP, s.read(&mut b)).await.expect("таймаут чтения заголовка").unwrap();
        if n == 0 {
            panic!("соединение закрыто до конца заголовка: {:?}", String::from_utf8_lossy(&buf));
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return buf;
        }
        assert!(buf.len() < 8192, "слишком длинный заголовок");
    }
}

async fn open_tunnel(local: SocketAddr, target: SocketAddr, inbound: Inbound) -> TcpStream {
    let mut s = tokio::time::timeout(STEP, TcpStream::connect(local))
        .await
        .expect("таймаут подключения к локальному прокси")
        .unwrap();
    match inbound {
        Inbound::HttpConnect => {
            s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let head = read_head_from(&mut s).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200"),
                "ожидали 200 на CONNECT, получено: {}",
                String::from_utf8_lossy(&head)
            );
        }
        Inbound::Socks5 => {
            s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut method = [0u8; 2];
            s.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [0x05, 0x00]);
            let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            request.extend_from_slice(&target.port().to_be_bytes());
            s.write_all(&request).await.unwrap();
            let mut reply = [0u8; 10];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[0], 0x05, "SOCKS5 reply {reply:?}");
            assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT отклонён: {reply:?}");
        }
    }
    s
}

fn reset_tcp(stream: TcpStream) {
    // SO_LINGER=0 при закрытии отправляет RST, как аварийный обрыв соединения.
    stream.set_zero_linger().expect("SO_LINGER=0");
    drop(stream);
}

async fn spawn_upstream(kind: UpstreamKind) -> SocketAddr {
    match kind {
        UpstreamKind::Http => http_proxy(HttpProxyOpts::default()).await,
        UpstreamKind::Socks5 => socks5_proxy(false).await,
    }
}

/// Подменный upstream-прокси, который отвечает на рукопожатие успехом и
/// дальше работает как обычный туннель до цели (HTTP CONNECT или SOCKS5).
async fn accept_mock_tunnel(mut s: TcpStream, kind: ProxyKind) -> TcpStream {
    match kind {
        ProxyKind::Http => {
            let head = read_head_from(&mut s).await;
            assert!(head.starts_with(b"CONNECT "), "{}", String::from_utf8_lossy(&head));
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
        }
        ProxyKind::Socks5 => {
            let mut greeting = [0u8; 2];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[0], 0x05);
            let mut methods = vec![0u8; greeting[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0], 0x05);
            assert_eq!(req[1], 0x01);
            let addr_len = match req[3] {
                0x01 => 4,
                0x04 => 16,
                0x03 => s.read_u8().await.unwrap() as usize,
                other => panic!("неожиданный ATYP {other:#04x}"),
            };
            let mut rest = vec![0u8; addr_len + 2];
            s.read_exact(&mut rest).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        }
    }
    s
}

/// Подменный upstream-прокси, отклоняющий установление туннеля на рукопожатии.
async fn rejecting_upstream(kind: UpstreamKind) -> SocketAddr {
    let listener = tokio::time::timeout(STEP, TcpListener::bind("127.0.0.1:0")).await.unwrap().unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        match kind.profile_kind() {
            ProxyKind::Http => {
                let _ = read_head_from(&mut s).await;
                let _ = s
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
            ProxyKind::Socks5 => {
                let mut greeting = [0u8; 2];
                s.read_exact(&mut greeting).await.unwrap();
                let mut methods = vec![0u8; greeting[1] as usize];
                s.read_exact(&mut methods).await.unwrap();
                s.write_all(&[0x05, 0x00]).await.unwrap();
                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.unwrap();
                let addr_len = match req[3] {
                    0x01 => 4,
                    0x04 => 16,
                    0x03 => s.read_u8().await.unwrap() as usize,
                    _ => 0,
                };
                let mut rest = vec![0u8; addr_len + 2];
                let _ = s.read_exact(&mut rest).await;
                let _ = s.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            }
        }
    });
    addr
}

/// Цель, которая пишет `down` первой, принимает ровно `up` и затем ждёт EOF.
async fn origin_server_first(up: &'static [u8], down: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(down).await.unwrap();
        let mut got = vec![0u8; up.len()];
        tokio::time::timeout(STEP, s.read_exact(&mut got)).await.expect("чтение up").unwrap();
        assert_eq!(got, up, "искажение данных клиент→сервер");
        let mut tail = Vec::new();
        s.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty(), "лишние байты клиент→сервер: {tail:?}");
    });
    (addr, task)
}

/// Цель для полузакрытия со стороны клиента: читает до EOF, потом отвечает.
async fn origin_client_half_close(up: &'static [u8], down: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, up, "искажение данных до полузакрытия клиента");
        s.write_all(down).await.unwrap();
    });
    (addr, task)
}

/// Цель для полузакрытия со стороны сервера: отвечает и закрывает запись,
/// продолжая читать данные клиента.
async fn origin_server_half_close(up: &'static [u8], down: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(down).await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, up, "искажение данных после полузакрытия сервера");
    });
    (addr, task)
}

/// Цель, которая принимает часть данных и подтверждает их, оставаясь открытой:
/// клиент затем сбрасывает соединение (RST) в направлении клиент→сервер.
async fn origin_for_client_reset(
    up: &'static [u8],
    banner: &'static [u8],
    ack: &'static [u8],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(banner).await.unwrap();
        let mut got = vec![0u8; up.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, up);
        s.write_all(ack).await.unwrap();
        let mut tail = Vec::new();
        // После RST чтение может вернуть ошибку или EOF — оба варианта
        // означают, что обрыв дошёл до цели.
        let _ = s.read_to_end(&mut tail).await;
    });
    (addr, task)
}

/// Подменный upstream, который пишет `down`, принимает `up` и затем сбрасывает
/// соединение (RST), не послав EOF: обрыв в направлении сервер→клиент.
async fn upstream_reset_midstream(
    kind: UpstreamKind,
    up: &'static [u8],
    down: &'static [u8],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let kind = kind.profile_kind();
    let task = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let mut s = accept_mock_tunnel(s, kind).await;
        s.write_all(down).await.unwrap();
        let mut got = vec![0u8; up.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, up);
        reset_tcp(s);
    });
    (addr, task)
}

/// Цель для отмены: принимает `up`, отвечает `down` и держит соединение, пока
/// прокси не отменит сессию.
async fn origin_for_cancel(up: &'static [u8], down: &'static [u8]) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut got = vec![0u8; up.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, up);
        s.write_all(down).await.unwrap();
        let mut tail = Vec::new();
        let _ = s.read_to_end(&mut tail).await;
    });
    (addr, task)
}

/// Цель для проверки ограниченного drain: обменивается частью данных до
/// остановки, затем по сигналу дочитывает оставшиеся байты клиента до EOF
/// (полузакрытие) и отвечает.
async fn origin_for_drain_completion(
    up_before: &'static [u8],
    down_before: &'static [u8],
    up_after: &'static [u8],
    down_after: &'static [u8],
) -> (SocketAddr, oneshot::Receiver<()>, oneshot::Sender<()>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(down_before).await.unwrap();
        let mut got = vec![0u8; up_before.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, up_before, "искажение данных до остановки");
        ready_tx.send(()).unwrap();
        release_rx.await.unwrap();
        let mut tail = Vec::new();
        s.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, up_after, "искажение данных после остановки");
        s.write_all(down_after).await.unwrap();
        s.shutdown().await.unwrap();
        let mut drain = Vec::new();
        let _ = s.read_to_end(&mut drain).await;
    });
    (addr, ready_rx, release_tx, task)
}

/// Цель, ожидающая полузакрытие клиента до остановки прокси: подтверждает
/// получение EOF, затем по сигналу отправляет ответ в оставшемся направлении.
async fn origin_for_half_close_before_shutdown(
    up: &'static [u8],
    down: &'static [u8],
) -> (SocketAddr, oneshot::Receiver<()>, oneshot::Sender<()>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, up, "искажение данных до полузакрытия клиента");
        ready_tx.send(()).unwrap();
        release_rx.await.unwrap();
        s.write_all(down).await.unwrap();
        s.shutdown().await.unwrap();
        let mut drain = Vec::new();
        let _ = s.read_to_end(&mut drain).await;
    });
    (addr, ready_rx, release_tx, task)
}

/// Ждёт, пока слушатель локального прокси перестанет принимать подключения.
/// Используется, чтобы убедиться, что отмена уже обработана, пока активная
/// сессия ещё находится в окне штатного завершения.
///
/// Закрытый loopback-порт на Windows может отвечать отказом дольше окна
/// drain (1 с), поэтому таймаут попытки подключения без установленного
/// соединения тоже считается признаком остановки слушателя: открытый
/// локальный слушатель завершает рукопожатие почти мгновенно.
async fn wait_listener_stopped(local: SocketAddr) {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match tokio::time::timeout(Duration::from_millis(100), TcpStream::connect(local)).await {
            Ok(Err(_)) | Err(_) => return,
            Ok(Ok(s)) => drop(s),
        }
        assert!(
            Instant::now() < deadline,
            "локальный прокси продолжает принимать новые подключения после отмены"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Upstream для обычного HTTP: принимает переписанный запрос и чисто отвечает.
async fn ordinary_upstream_ok(
    kind: UpstreamKind,
    response: &'static [u8],
    rest_len: usize,
) -> (SocketAddr, oneshot::Receiver<(Vec<u8>, Vec<u8>)>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen_tx, seen_rx) = oneshot::channel();
    let profile_kind = kind.profile_kind();
    let task = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let mut s = match profile_kind {
            ProxyKind::Http => s,
            ProxyKind::Socks5 => accept_mock_tunnel(s, ProxyKind::Socks5).await,
        };
        let head = read_head_from(&mut s).await;
        let mut tail = vec![0u8; rest_len];
        if rest_len != 0 {
            s.read_exact(&mut tail).await.unwrap();
        }
        let _ = seen_tx.send((head, tail));
        s.write_all(response).await.unwrap();
        s.shutdown().await.unwrap();
        let mut drain = Vec::new();
        let _ = s.read_to_end(&mut drain).await;
    });
    (addr, seen_rx, task)
}

/// Upstream для обычного HTTP: принимает переписанный запрос, ждёт сигнала,
/// затем отдаёт полный ответ и штатно закрывает соединение.
async fn ordinary_upstream_deferred(
    kind: UpstreamKind,
    response: &'static [u8],
    rest_len: usize,
) -> (SocketAddr, oneshot::Receiver<(Vec<u8>, Vec<u8>)>, oneshot::Sender<()>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen_tx, seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let profile_kind = kind.profile_kind();
    let task = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let mut s = match profile_kind {
            ProxyKind::Http => s,
            ProxyKind::Socks5 => accept_mock_tunnel(s, ProxyKind::Socks5).await,
        };
        let head = read_head_from(&mut s).await;
        let mut tail = vec![0u8; rest_len];
        if rest_len != 0 {
            s.read_exact(&mut tail).await.unwrap();
        }
        let _ = seen_tx.send((head, tail));
        release_rx.await.unwrap();
        s.write_all(response).await.unwrap();
        s.flush().await.unwrap();
        s.shutdown().await.unwrap();
        let mut drain = Vec::new();
        let _ = s.read_to_end(&mut drain).await;
    });
    (addr, seen_rx, release_tx, task)
}

/// Upstream для обычного HTTP: принимает переписанный запрос, отдаёт часть
/// ответа, ждёт подтверждения получения клиентом и сбрасывает соединение.
async fn ordinary_upstream_abort(
    kind: UpstreamKind,
    partial: &'static [u8],
    rest_len: usize,
) -> (SocketAddr, oneshot::Receiver<(Vec<u8>, Vec<u8>)>, Arc<Notify>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen_tx, seen_rx) = oneshot::channel();
    let release = Arc::new(Notify::new());
    let notify = release.clone();
    let profile_kind = kind.profile_kind();
    let task = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let mut s = match profile_kind {
            ProxyKind::Http => s,
            ProxyKind::Socks5 => accept_mock_tunnel(s, ProxyKind::Socks5).await,
        };
        let head = read_head_from(&mut s).await;
        let mut tail = vec![0u8; rest_len];
        if rest_len != 0 {
            s.read_exact(&mut tail).await.unwrap();
        }
        let _ = seen_tx.send((head, tail));
        s.write_all(partial).await.unwrap();
        s.flush().await.unwrap();
        notify.notified().await;
        reset_tcp(s);
    });
    (addr, seen_rx, release, task)
}

/// Корректный TLS ClientHello с SNI, который `tls_split` делит на две записи.
fn tls_client_hello() -> Vec<u8> {
    let host = b"video.example.test";
    let mut payload = vec![3, 3];
    payload.extend_from_slice(&[0; 32]);
    payload.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    payload.extend_from_slice(&((host.len() + 9) as u16).to_be_bytes());
    payload.extend_from_slice(&[0, 0]);
    payload.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
    payload.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    payload.push(0);
    payload.extend_from_slice(&(host.len() as u16).to_be_bytes());
    payload.extend_from_slice(host);
    let mut body = vec![1, 0, 0, payload.len() as u8];
    body.extend_from_slice(&payload);
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

// --- Перехват логов -------------------------------------------------------

#[derive(Clone, Debug)]
struct LogEvent {
    level: Level,
    target: String,
    message: String,
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<LogEvent>>>);

impl LogBuffer {
    fn push(&self, event: LogEvent) {
        self.0.lock().unwrap().push(event);
    }

    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    fn events(&self) -> Vec<LogEvent> {
        self.0.lock().unwrap().clone()
    }

    fn session_events(&self) -> Vec<LogEvent> {
        self.events()
            .into_iter()
            .filter(|e| {
                e.target.starts_with("bratsk_core::inbound") || e.target.starts_with("bratsk_core::relay")
            })
            .collect()
    }

    fn warnings(&self) -> Vec<LogEvent> {
        self.session_events().into_iter().filter(|e| matches!(e.level, Level::WARN | Level::ERROR)).collect()
    }

    fn debug_closed(&self) -> Option<LogEvent> {
        self.session_events()
            .into_iter()
            .rev()
            .find(|e| e.level == Level::DEBUG && e.message.contains("закрыто"))
    }

    fn has_debug(&self) -> bool {
        self.session_events().iter().any(|e| e.level == Level::DEBUG)
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: String,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        }
    }
}

struct CaptureLayer(LogBuffer);

impl<S: Subscriber> Layer<S> for CaptureLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: TracingContext<'_, S>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        self.0.push(LogEvent {
            level: *event.metadata().level(),
            target: event.metadata().target().to_string(),
            message: visitor.message,
        });
    }
}

fn capture() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let logs = LogBuffer::default();
    let subscriber = tracing_subscriber::registry().with(CaptureLayer(logs.clone()));
    let guard = tracing::subscriber::set_default(subscriber);
    (logs, guard)
}

fn assert_exact_counts(snap: StatsSnapshot, up: usize, down: usize, failed: u64) {
    assert_eq!(
        snap,
        StatsSnapshot { active: 0, total: 1, failed, bytes_up: up as u64, bytes_down: down as u64 }
    );
}

// --- Основные сценарии ----------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn normal_close_counts_each_direction_once_for_both_protocols() {
    bounded(async {
        const UP: &[u8] = b"up-request-7";
        const DOWN: &[u8] = b"down-response-more-bytes";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_server_first(UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;

                let mut c = open_tunnel(h.local, origin, inbound).await;
                let mut down = vec![0u8; DOWN.len()];
                tokio::time::timeout(STEP, c.read_exact(&mut down))
                    .await
                    .expect("чтение ответа")
                    .unwrap();
                assert_eq!(down, DOWN);
                c.write_all(UP).await.unwrap();
                c.shutdown().await.unwrap();
                let mut eof = Vec::new();
                tokio::time::timeout(STEP, c.read_to_end(&mut eof))
                    .await
                    .expect("EOF после закрытия")
                    .unwrap();
                assert!(eof.is_empty());
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;

                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
                let warns = logs.warnings();
                assert!(
                    warns.is_empty(),
                    "нормальное закрытие ({upstream_kind:?}/{inbound:?}) не должно писать WARN/ERROR: {warns:?}"
                );
                let closed = logs
                    .debug_closed()
                    .unwrap_or_else(|| panic!("нет DEBUG-строки о закрытии для {upstream_kind:?}/{inbound:?}"));
                assert!(
                    closed.message.contains(&format!("↑{}", UP.len())),
                    "в логе закрытия нет ↑{}: {closed:?}",
                    UP.len()
                );
                assert!(
                    closed.message.contains(&format!("↓{}", DOWN.len())),
                    "в логе закрытия нет ↓{}: {closed:?}",
                    DOWN.len()
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn half_close_in_both_directions_preserves_data_and_counts() {
    bounded(async {
        const UP: &[u8] = b"half-up-9";
        const DOWN: &[u8] = b"half-down-13-bytes";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                // Полузакрытие инициирует клиент: сначала закрывается его запись.
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_client_half_close(UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
                let mut c = open_tunnel(h.local, origin, inbound).await;
                c.write_all(UP).await.unwrap();
                c.shutdown().await.unwrap();
                let mut down = Vec::new();
                tokio::time::timeout(STEP, c.read_to_end(&mut down))
                    .await
                    .expect("чтение после полузакрытия клиента")
                    .unwrap();
                assert_eq!(down, DOWN);
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;
                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
                assert!(
                    logs.warnings().is_empty(),
                    "полузакрытие клиента {upstream_kind:?}/{inbound:?}: {:?}",
                    logs.warnings()
                );
                drop(c);
                h.stop().await;

                // Полузакрытие инициирует сервер: его запись закрывается первой,
                // но клиент ещё передаёт данные.
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_server_half_close(UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
                let mut c = open_tunnel(h.local, origin, inbound).await;
                let mut down = Vec::new();
                tokio::time::timeout(STEP, c.read_to_end(&mut down))
                    .await
                    .expect("чтение после полузакрытия сервера")
                    .unwrap();
                assert_eq!(down, DOWN);
                c.write_all(UP).await.unwrap();
                c.shutdown().await.unwrap();
                let mut eof = Vec::new();
                let _ = tokio::time::timeout(STEP, c.read_to_end(&mut eof)).await;
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;
                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
                assert!(
                    logs.warnings().is_empty(),
                    "полузакрытие сервера {upstream_kind:?}/{inbound:?}: {:?}",
                    logs.warnings()
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn reset_from_client_counts_delivered_bytes_and_stays_visible() {
    bounded(async {
        const UP: &[u8] = b"up-part-9";
        const BANNER: &[u8] = b"banner-7";
        const ACK: &[u8] = b"ack4";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_for_client_reset(UP, BANNER, ACK).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;

                let mut c = open_tunnel(h.local, origin, inbound).await;
                let mut banner = vec![0u8; BANNER.len()];
                c.read_exact(&mut banner).await.unwrap();
                assert_eq!(banner, BANNER);
                c.write_all(UP).await.unwrap();
                let mut ack = vec![0u8; ACK.len()];
                c.read_exact(&mut ack).await.unwrap();
                assert_eq!(ack, ACK);
                reset_tcp(c);
                wait_active(&h.stats, 0).await;
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();

                assert_exact_counts(h.stats.snapshot(), UP.len(), BANNER.len() + ACK.len(), 1);
                assert!(
                    !logs.warnings().is_empty(),
                    "сброс клиента ({upstream_kind:?}/{inbound:?}) должен оставаться видимым"
                );
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn reset_from_server_counts_delivered_bytes_and_stays_visible() {
    bounded(async {
        const UP: &[u8] = b"up-6b";
        const DOWN: &[u8] = b"down-payload-15";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let (upstream, upstream_task) = upstream_reset_midstream(upstream_kind, UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;

                let mut c = open_tunnel(h.local, "127.0.0.1:9".parse().unwrap(), inbound).await;
                let mut down = vec![0u8; DOWN.len()];
                tokio::time::timeout(STEP, c.read_exact(&mut down))
                    .await
                    .expect("чтение down до сброса")
                    .unwrap();
                assert_eq!(down, DOWN);
                c.write_all(UP).await.unwrap();
                tokio::time::timeout(STEP, upstream_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;

                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 1);
                assert!(
                    !logs.warnings().is_empty(),
                    "сброс сервера ({upstream_kind:?}/{inbound:?}) должен оставаться видимым"
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_counts_delivered_bytes_and_releases_active_session() {
    bounded(async {
        const UP: &[u8] = b"cancel-up-11";
        const DOWN: &[u8] = b"cancel-down-15b";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_for_cancel(UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
                let local = h.local;

                let mut c = open_tunnel(local, origin, inbound).await;
                c.write_all(UP).await.unwrap();
                let mut down = vec![0u8; DOWN.len()];
                tokio::time::timeout(STEP, c.read_exact(&mut down))
                    .await
                    .expect("чтение down до отмены")
                    .unwrap();
                assert_eq!(down, DOWN);
                wait_active(&h.stats, 1).await;

                h.stop().await;
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();

                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
                assert!(
                    logs.warnings().is_empty(),
                    "отмена ({upstream_kind:?}/{inbound:?}) не должна считаться ошибкой: {:?}",
                    logs.warnings()
                );
                assert!(
                    tokio::time::timeout(STEP, TcpStream::connect(local)).await.unwrap().is_err(),
                    "после отмены порт не должен принимать подключения"
                );
                drop(c);
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_of_pending_handshake_releases_session_without_failure() {
    bounded(async {
        let (logs, _guard) = capture();
        let mut h = start_local(ProxyKind::Http, "127.0.0.1:9".parse().unwrap()).await;
        let c = tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().unwrap();
        wait_active(&h.stats, 1).await;
        h.stop().await;
        assert_eq!(
            h.stats.snapshot(),
            StatsSnapshot { active: 0, total: 1, failed: 0, bytes_up: 0, bytes_down: 0 }
        );
        assert!(logs.warnings().is_empty(), "{:?}", logs.warnings());
        drop(c);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_drain_allows_active_tunnel_to_finish_with_half_close() {
    bounded(async {
        const UP_BEFORE: &[u8] = b"drain-up-before";
        const DOWN_BEFORE: &[u8] = b"drain-down-before";
        const UP_AFTER: &[u8] = b"drain-up-after";
        const DOWN_AFTER: &[u8] = b"drain-down-after";
        let (logs, _guard) = capture();

        for inbound in Inbound::all() {
            logs.clear();
            let upstream = spawn_upstream(UpstreamKind::Http).await;
            let (origin, ready_rx, release_tx, origin_task) =
                origin_for_drain_completion(UP_BEFORE, DOWN_BEFORE, UP_AFTER, DOWN_AFTER).await;
            let mut h = start_local(ProxyKind::Http, upstream).await;

            let mut c = open_tunnel(h.local, origin, inbound).await;
            let mut down = vec![0u8; DOWN_BEFORE.len()];
            tokio::time::timeout(STEP, c.read_exact(&mut down)).await.unwrap().unwrap();
            assert_eq!(down, DOWN_BEFORE, "{inbound:?}");
            c.write_all(UP_BEFORE).await.unwrap();
            tokio::time::timeout(STEP, ready_rx).await.expect("цель не получила данные до отмены").unwrap();
            wait_active(&h.stats, 1).await;

            h.token.cancel();
            wait_listener_stopped(h.local).await;
            // Соединение, оставшееся активным в момент отмены, должно штатно
            // завершиться в пределах drain-окна, включая полузакрытие клиента.
            release_tx.send(()).unwrap();
            c.write_all(UP_AFTER).await.unwrap();
            c.shutdown().await.unwrap();
            let mut tail = vec![0u8; DOWN_AFTER.len()];
            tokio::time::timeout(STEP, c.read_exact(&mut tail))
                .await
                .expect("ответ после отмены не доставлен")
                .unwrap();
            assert_eq!(tail, DOWN_AFTER, "{inbound:?}");
            let mut eof = Vec::new();
            tokio::time::timeout(STEP, c.read_to_end(&mut eof)).await.expect("нет EOF").unwrap();
            assert!(eof.is_empty(), "{inbound:?}: лишние данные после ответа: {eof:?}");
            tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();

            let task = h.task.take().expect("задача прокси уже завершена");
            tokio::time::timeout(STEP, task).await.expect("прокси не остановился").expect("паника");
            wait_active(&h.stats, 0).await;

            assert_exact_counts(
                h.stats.snapshot(),
                UP_BEFORE.len() + UP_AFTER.len(),
                DOWN_BEFORE.len() + DOWN_AFTER.len(),
                0,
            );
            assert!(
                logs.warnings().is_empty(),
                "drain с штатным завершением ({inbound:?}): {:?}",
                logs.warnings()
            );
            assert!(
                logs.session_events().iter().all(|e| !e.message.contains("принудительно")),
                "штатное завершение не должно попадать в принудительные ({inbound:?}): {:?}",
                logs.session_events()
            );
            let expected_up = UP_BEFORE.len() + UP_AFTER.len();
            let expected_down = DOWN_BEFORE.len() + DOWN_AFTER.len();
            let closed =
                logs.debug_closed().unwrap_or_else(|| panic!("нет DEBUG-строки о закрытии для {inbound:?}"));
            assert!(closed.message.contains(&format!("↑{expected_up}")), "{closed:?}");
            assert!(closed.message.contains(&format!("↓{expected_down}")), "{closed:?}");
            drop(c);
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_drain_preserves_half_close_initiated_before_shutdown() {
    bounded(async {
        const UP: &[u8] = b"half-closed-up";
        const DOWN: &[u8] = b"response-during-drain";
        let (logs, _guard) = capture();

        for inbound in Inbound::all() {
            logs.clear();
            let upstream = spawn_upstream(UpstreamKind::Http).await;
            let (origin, ready_rx, release_tx, origin_task) =
                origin_for_half_close_before_shutdown(UP, DOWN).await;
            let mut h = start_local(ProxyKind::Http, upstream).await;

            let mut c = open_tunnel(h.local, origin, inbound).await;
            c.write_all(UP).await.unwrap();
            c.shutdown().await.unwrap();
            tokio::time::timeout(STEP, ready_rx)
                .await
                .expect("цель не увидела полузакрытие до отмены")
                .unwrap();
            wait_active(&h.stats, 1).await;

            h.token.cancel();
            wait_listener_stopped(h.local).await;
            release_tx.send(()).unwrap();

            let mut down = Vec::new();
            tokio::time::timeout(STEP, c.read_to_end(&mut down))
                .await
                .expect("ответ в оставшемся направлении не доставлен при drain")
                .unwrap();
            assert_eq!(down, DOWN, "{inbound:?}");
            tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();

            let task = h.task.take().expect("задача прокси уже завершена");
            tokio::time::timeout(STEP, task).await.expect("прокси не остановился").expect("паника");
            wait_active(&h.stats, 0).await;

            assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
            assert!(
                logs.warnings().is_empty(),
                "полузакрытие при drain ({inbound:?}): {:?}",
                logs.warnings()
            );
            assert!(
                logs.session_events().iter().all(|e| !e.message.contains("принудительно")),
                "полузакрытие при drain ({inbound:?}) не должно быть принудительным: {:?}",
                logs.session_events()
            );
            let closed =
                logs.debug_closed().unwrap_or_else(|| panic!("нет DEBUG-строки о закрытии для {inbound:?}"));
            assert!(closed.message.contains(&format!("↑{}", UP.len())), "{closed:?}");
            assert!(closed.message.contains(&format!("↓{}", DOWN.len())), "{closed:?}");
            drop(c);
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_force_closes_remaining_sessions_after_parallel_bounded_drain() {
    bounded(async {
        const UP: &[u8] = b"still-open-up-8";
        const DOWN: &[u8] = b"still-open-down-11";
        let (logs, _guard) = capture();
        logs.clear();

        let upstream = spawn_upstream(UpstreamKind::Http).await;
        let mut h = start_local(ProxyKind::Http, upstream).await;
        let mut clients = Vec::new();
        let mut origins = Vec::new();
        for inbound in [Inbound::HttpConnect, Inbound::Socks5, Inbound::HttpConnect] {
            let (origin, origin_task) = origin_for_cancel(UP, DOWN).await;
            let mut c = open_tunnel(h.local, origin, inbound).await;
            c.write_all(UP).await.unwrap();
            let mut down = vec![0u8; DOWN.len()];
            tokio::time::timeout(STEP, c.read_exact(&mut down)).await.unwrap().unwrap();
            assert_eq!(down, DOWN, "{inbound:?}");
            clients.push(c);
            origins.push(origin_task);
        }
        wait_active(&h.stats, 3).await;

        let started = Instant::now();
        h.token.cancel();
        let task = h.task.take().expect("задача прокси уже завершена");
        tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT + Duration::from_secs(2), task)
            .await
            .expect("остановка не ограничена drain-таймаутом")
            .expect("задача прокси завершилась паникой");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= GRACEFUL_DRAIN_TIMEOUT.saturating_sub(Duration::from_millis(100)),
            "оставшимся соединениям не дали окно {GRACEFUL_DRAIN_TIMEOUT:?}: {elapsed:?}"
        );
        assert!(
            elapsed < GRACEFUL_DRAIN_TIMEOUT * 2 + Duration::from_millis(200),
            "три сессии ждали drain последовательно вместо общего ограничения: {elapsed:?}"
        );
        wait_active(&h.stats, 0).await;

        for (i, c) in clients.iter_mut().enumerate() {
            let mut b = [0u8; 1];
            let closed = tokio::time::timeout(STEP, c.read(&mut b))
                .await
                .unwrap_or_else(|_| panic!("клиент {i} не закрыт после принудительной остановки"));
            assert!(
                matches!(closed, Ok(0) | Err(_)),
                "клиент {i} получил данные после остановки: {closed:?}"
            );
        }
        for (i, origin_task) in origins.into_iter().enumerate() {
            tokio::time::timeout(STEP, origin_task)
                .await
                .unwrap_or_else(|_| panic!("цель {i} не завершилась после принудительной остановки"))
                .unwrap();
        }

        assert_eq!(
            h.stats.snapshot(),
            StatsSnapshot {
                active: 0,
                total: 3,
                failed: 0,
                bytes_up: (UP.len() * 3) as u64,
                bytes_down: (DOWN.len() * 3) as u64,
            }
        );
        assert!(
            tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().is_err(),
            "после остановки порт не должен принимать подключения"
        );
        let warns = logs.warnings();
        assert!(
            warns.is_empty(),
            "принудительное завершение по таймауту не должно считаться ошибкой: {warns:?}"
        );
        let events = logs.session_events();
        let forced_debug = events
            .iter()
            .filter(|e| e.level == Level::DEBUG && e.message.contains("соединение прервано принудительно"))
            .count();
        assert_eq!(forced_debug, 3, "ожидали 3 записи о принудительном прерывании: {events:?}");
        let summary = events
            .iter()
            .find(|e| e.level == Level::INFO && e.message.contains("локальный прокси остановлен"))
            .unwrap_or_else(|| panic!("нет итоговой записи об остановке: {events:?}"));
        assert!(
            summary.message.contains("принудительно прервано: 3"),
            "итоговая запись не сообщает о 3 принудительно прерванных соединениях: {summary:?}"
        );
    })
    .await;
}

struct OneShotDialer {
    stream: Mutex<Option<TcpStream>>,
}

impl Dialer for OneShotDialer {
    fn dial<'a>(&'a self, _host: &'a str, _port: u16) -> DialFuture<'a> {
        let stream = self.stream.lock().unwrap().take();
        Box::pin(async move {
            stream
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "повторное подключение к upstream"))
        })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_http_request_write_error_is_logged_and_counted_without_bytes() {
    bounded(async {
        let (logs, _guard) = capture();
        logs.clear();

        // Готовим соединение к upstream, у которого запись уже закрыта:
        // первая же запись запроса обязана завершиться ошибкой доставки.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let mut client_side = TcpStream::connect(upstream_addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        drop(accepted);
        client_side.shutdown().await.unwrap();

        let dialer = Arc::new(OneShotDialer { stream: Mutex::new(Some(client_side)) });
        let upstream =
            Arc::new(Upstream::new(profile(ProxyKind::Http, upstream_addr), dialer).unwrap());
        let proxy = LocalProxy::new(upstream);
        let stats = proxy.stats();
        let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = local_listener.local_addr().unwrap();
        let token = CancellationToken::new();
        let shutdown = token.clone();
        let task = tokio::spawn(async move {
            proxy.serve(local_listener, shutdown).await.unwrap();
        });

        let mut c = tokio::time::timeout(STEP, TcpStream::connect(local)).await.unwrap().unwrap();
        c.write_all(
            b"POST http://example.test/upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nTAIL",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 1];
        let closed = tokio::time::timeout(STEP, c.read(&mut buf))
            .await
            .expect("клиент не дождался закрытия после ошибки записи");
        assert!(matches!(closed, Ok(0) | Err(_)), "неожиданный ответ при ошибке записи: {closed:?}");
        wait_active(&stats, 0).await;

        token.cancel();
        tokio::time::timeout(STEP, task)
            .await
            .expect("локальный прокси не остановился")
            .expect("задача локального прокси завершилась паникой");

        assert_eq!(
            stats.snapshot(),
            StatsSnapshot { active: 0, total: 1, failed: 1, bytes_up: 0, bytes_down: 0 }
        );
        assert!(!logs.warnings().is_empty(), "ошибка записи запроса должна быть видна в журнале");
        let closed = logs.debug_closed().unwrap_or_else(|| {
            panic!("нет DEBUG-строки о закрытии после ошибки записи: {:?}", logs.events())
        });
        assert!(
            closed.message.contains("↑0 Б ↓0 Б"),
            "при ошибке до первой записи журнал должен показать 0 переданных байт: {closed:?}"
        );
        drop(c);
    })
    .await;
}

struct PanickingDialer {
    entered: Arc<Notify>,
}

impl Dialer for PanickingDialer {
    fn dial<'a>(&'a self, _host: &'a str, _port: u16) -> DialFuture<'a> {
        let entered = self.entered.clone();
        Box::pin(async move {
            entered.notify_one();
            panic!("синтетическая паника внутри handle");
        })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn panic_inside_handle_releases_active_counter() {
    bounded(async {
        let entered = Arc::new(Notify::new());
        let upstream = Arc::new(
            Upstream::new(
                profile(ProxyKind::Http, "127.0.0.1:9".parse().unwrap()),
                Arc::new(PanickingDialer { entered: entered.clone() }),
            )
            .unwrap(),
        );
        let proxy = LocalProxy::new(upstream);
        let stats = proxy.stats();
        let listener = tokio::time::timeout(STEP, TcpListener::bind("127.0.0.1:0"))
            .await
            .expect("bind локального прокси")
            .unwrap();
        let local = listener.local_addr().unwrap();
        let token = CancellationToken::new();
        let shutdown = token.clone();
        let task = tokio::spawn(async move {
            proxy.serve(listener, shutdown).await.unwrap();
        });

        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut c = tokio::time::timeout(STEP, TcpStream::connect(local)).await.unwrap().unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
        tokio::time::timeout(STEP, entered.notified()).await.expect("handle не дошёл до dialer");

        // Панику в задаче Tokio изолирует; счётчик active должен уменьшиться
        // при раскручивании стека, а не остаться завышенным навсегда.
        wait_active(&stats, 0).await;
        token.cancel();
        tokio::time::timeout(STEP, task)
            .await
            .expect("локальный прокси не остановился за ограниченное время")
            .expect("задача локального прокси завершилась паникой");
        assert_eq!(
            stats.snapshot(),
            StatsSnapshot { active: 0, total: 1, failed: 0, bytes_up: 0, bytes_down: 0 }
        );
        assert!(
            tokio::time::timeout(STEP, TcpStream::connect(local)).await.unwrap().is_err(),
            "после отмены порт не должен принимать подключения"
        );
        drop(c);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn upstream_handshake_failure_is_visible_for_both_inbound_protocols() {
    bounded(async {
        let (logs, _guard) = capture();
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = rejecting_upstream(upstream_kind).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
                let mut c = tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().unwrap();
                match inbound {
                    Inbound::HttpConnect => {
                        c.write_all(
                            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
                        )
                        .await
                        .unwrap();
                        let head = read_head_from(&mut c).await;
                        assert!(
                            head.starts_with(b"HTTP/1.1 502"),
                            "ожидали 502: {}",
                            String::from_utf8_lossy(&head)
                        );
                    }
                    Inbound::Socks5 => {
                        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                        let mut method = [0u8; 2];
                        c.read_exact(&mut method).await.unwrap();
                        assert_eq!(method, [0x05, 0x00]);
                        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
                        request.extend_from_slice(&target.port().to_be_bytes());
                        c.write_all(&request).await.unwrap();
                        let mut reply = [0u8; 10];
                        c.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply[0], 0x05);
                        assert_ne!(reply[1], 0x00, "ошибка upstream должна дать ненулевой ответ");
                    }
                }
                wait_active(&h.stats, 0).await;
                assert_exact_counts(h.stats.snapshot(), 0, 0, 1);
                assert!(
                    !logs.warnings().is_empty(),
                    "сбой рукопожатия ({upstream_kind:?}/{inbound:?}) должен быть виден в логе"
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_client_handshake_is_visible_and_releases_session() {
    bounded(async {
        let (logs, _guard) = capture();
        let upstream = http_proxy(HttpProxyOpts::default()).await;
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();

        for inbound in Inbound::all() {
            logs.clear();
            let mut h = start_local(ProxyKind::Http, upstream).await;
            let mut c = tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().unwrap();
            match inbound {
                Inbound::HttpConnect => {
                    c.write_all(b"BAD\r\n\r\n").await.unwrap();
                    let head = read_head_from(&mut c).await;
                    assert!(
                        head.starts_with(b"HTTP/1.1 400"),
                        "ожидали 400: {}",
                        String::from_utf8_lossy(&head)
                    );
                }
                Inbound::Socks5 => {
                    // Ни одного поддерживаемого метода (нужен 0x00).
                    c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
                    let mut reply = [0u8; 2];
                    c.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply, [0x05, 0xFF]);

                    // Отдельное соединение с неподдерживаемой командой BIND.
                    let mut h2 = start_local(ProxyKind::Http, upstream).await;
                    let mut c2 =
                        tokio::time::timeout(STEP, TcpStream::connect(h2.local)).await.unwrap().unwrap();
                    c2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                    let mut method = [0u8; 2];
                    c2.read_exact(&mut method).await.unwrap();
                    assert_eq!(method, [0x05, 0x00]);
                    let mut request = vec![0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1];
                    request.extend_from_slice(&target.port().to_be_bytes());
                    c2.write_all(&request).await.unwrap();
                    let mut reply = [0u8; 10];
                    c2.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply[1], 0x07, "BIND должен получить код 0x07: {reply:?}");
                    wait_active(&h2.stats, 0).await;
                    assert_exact_counts(h2.stats.snapshot(), 0, 0, 1);
                    drop(c2);
                    h2.stop().await;
                }
            }
            wait_active(&h.stats, 0).await;
            assert_exact_counts(h.stats.snapshot(), 0, 0, 1);
            assert!(
                !logs.warnings().is_empty(),
                "ошибка рукопожатия клиента ({inbound:?}) должна быть видна в логе"
            );
            drop(c);
            h.stop().await;
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn pipelined_data_after_handshake_is_counted_once_for_both_protocols() {
    bounded(async {
        const UP: &[u8] = b"pipelined-up-12";
        const DOWN: &[u8] = b"pipelined-down-14b";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_server_first(UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;

                let mut c = tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().unwrap();
                match inbound {
                    Inbound::HttpConnect => {
                        let mut packet =
                            format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").into_bytes();
                        packet.extend_from_slice(UP);
                        c.write_all(&packet).await.unwrap();
                        let head = read_head_from(&mut c).await;
                        assert!(head.starts_with(b"HTTP/1.1 200"));
                    }
                    Inbound::Socks5 => {
                        let mut packet = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
                        packet.extend_from_slice(&origin.port().to_be_bytes());
                        packet.extend_from_slice(UP);
                        c.write_all(&packet).await.unwrap();
                        let mut method = [0u8; 2];
                        c.read_exact(&mut method).await.unwrap();
                        assert_eq!(method, [0x05, 0x00]);
                        let mut reply = [0u8; 10];
                        c.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply[1], 0x00);
                    }
                }
                let mut down = vec![0u8; DOWN.len()];
                c.read_exact(&mut down).await.unwrap();
                assert_eq!(down, DOWN);
                c.shutdown().await.unwrap();
                let mut eof = Vec::new();
                let _ = c.read_to_end(&mut eof).await;
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;

                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
                assert!(logs.warnings().is_empty(), "{:?}", logs.warnings());
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_shutdown_error_after_complete_transfer_is_classified_separately() {
    bounded(async {
        const UP: &[u8] = b"up-after-close-notify";
        const DOWN: &[u8] = b"down-before-shutdown";
        let (logs, _guard) = capture();

        for inbound in Inbound::all() {
            logs.clear();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let ca_file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(ca_file.path(), cert.cert.pem()).unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
                )
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let server_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let head = read_head_from(&mut tls).await;
                assert!(head.starts_with(b"CONNECT "));
                tls.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                tls.write_all(DOWN).await.unwrap();
                tls.flush().await.unwrap();
                // Чистый close_notify в сторону клиента: обе стороны уже
                // получили данные, сессия успешно передана.
                tls.shutdown().await.unwrap();
                let mut got = vec![0u8; UP.len()];
                tls.read_exact(&mut got).await.unwrap();
                assert_eq!(got, UP);
                let (tcp, _) = tls.get_mut();
                tcp.set_zero_linger().unwrap();
                drop(tls);
            });

            let p = ProxyProfile {
                name: "tls-shutdown-test".into(),
                kind: ProxyKind::Http,
                host: "127.0.0.1".into(),
                port: upstream.port(),
                username: None,
                password: None,
                tls: true,
                tls_server_name: Some("localhost".into()),
                tls_ca_file: Some(PathBuf::from(ca_file.path())),
                tls_split: true,
            };
            let mut h = start_local_profile(p).await;
            let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
            let mut c = open_tunnel(h.local, target, inbound).await;
            let mut down = Vec::new();
            tokio::time::timeout(STEP, c.read_to_end(&mut down))
                .await
                .expect("чтение down до close_notify")
                .unwrap();
            assert_eq!(down, DOWN);
            c.write_all(UP).await.unwrap();
            tokio::time::timeout(STEP, server_task).await.unwrap().unwrap();
            // Даём RST дойти до локального прокси до завершающего shutdown.
            tokio::time::sleep(Duration::from_millis(100)).await;
            c.shutdown().await.unwrap();
            wait_active(&h.stats, 0).await;

            assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
            let warns = logs.warnings();
            assert!(
                warns.is_empty(),
                "ошибка shutdown после переданной сессии ({inbound:?}) не должна считаться сбоем: {warns:?}"
            );
            assert!(logs.has_debug(), "ошибка завершения ({inbound:?}) должна быть видна на уровне DEBUG");
            drop(c);
            h.stop().await;
            drop(ca_file);
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_shutdown_error_on_empty_tunnel_stays_non_fatal() {
    bounded(async {
        let (logs, _guard) = capture();

        for inbound in Inbound::all() {
            logs.clear();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let ca_file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(ca_file.path(), cert.cert.pem()).unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
                )
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = listener.local_addr().unwrap();
            let (release_tx, release_rx) = oneshot::channel::<()>();
            let server_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let head = read_head_from(&mut tls).await;
                assert!(head.starts_with(b"CONNECT "));
                tls.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                tls.flush().await.unwrap();
                // Пустой туннель: прикладных байтов нет, сразу чистый close_notify.
                // Отправляем только TLS alert, не закрывая TCP-запись: иначе
                // на Windows shutdown(SD_SEND) до abortive close может не дать
                // ошибки при последующем завершающем shutdown прокси.
                {
                    let (_tcp, conn) = tls.get_mut();
                    conn.send_close_notify();
                }
                tls.flush().await.unwrap();
                let _ = release_rx.await;
                // После того как прокси увидел EOF, сбрасываем ещё открытый TCP:
                // завершающий shutdown записи прокси должен получить ошибку при
                // 0 переданных байт.
                let (tcp, _) = tls.get_mut();
                tcp.set_zero_linger().unwrap();
                drop(tls);
            });

            let p = ProxyProfile {
                name: "tls-empty-shutdown-test".into(),
                kind: ProxyKind::Http,
                host: "127.0.0.1".into(),
                port: upstream.port(),
                username: None,
                password: None,
                tls: true,
                tls_server_name: Some("localhost".into()),
                tls_ca_file: Some(PathBuf::from(ca_file.path())),
                tls_split: true,
            };
            let mut h = start_local_profile(p).await;
            let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
            let mut c = open_tunnel(h.local, target, inbound).await;
            let mut down = Vec::new();
            tokio::time::timeout(STEP, c.read_to_end(&mut down))
                .await
                .expect("чтение EOF пустого туннеля")
                .unwrap();
            assert!(down.is_empty(), "пустой туннель не должен передавать данные: {down:?}");
            release_tx.send(()).unwrap();
            tokio::time::timeout(STEP, server_task).await.unwrap().unwrap();
            // Даём RST дойти до локального прокси до завершающего shutdown.
            tokio::time::sleep(Duration::from_millis(100)).await;
            c.shutdown().await.unwrap();
            wait_active(&h.stats, 0).await;

            assert_exact_counts(h.stats.snapshot(), 0, 0, 0);
            let warns = logs.warnings();
            assert!(
                warns.is_empty(),
                "ошибка shutdown пустого туннеля ({inbound:?}) не должна считаться сбоем: {warns:?}"
            );
            let events = logs.session_events();
            assert!(
                events.iter().any(|e| {
                    e.level == Level::DEBUG && e.message.contains("ошибка завершения записи после 0 Б")
                }),
                "ошибка завершения пустого туннеля ({inbound:?}) должна попасть в DEBUG как 0 Б: {events:?}"
            );
            drop(c);
            h.stop().await;
            drop(ca_file);
        }
    })
    .await;
}

async fn read_tls_record(s: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
    let mut head = [0u8; 5];
    tokio::time::timeout(STEP, s.read_exact(&mut head)).await.expect("чтение заголовка TLS-записи").unwrap();
    let len = u16::from_be_bytes([head[3], head[4]]) as usize;
    let mut body = vec![0u8; len];
    tokio::time::timeout(STEP, s.read_exact(&mut body)).await.expect("чтение тела TLS-записи").unwrap();
    (head.to_vec(), body)
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_http_abort_keeps_delivered_bytes_and_reports_failure() {
    bounded(async {
        const PARTIAL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart";
        const TAIL: &[u8] = b"aborted-request-tail";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            logs.clear();
            let (upstream, seen_rx, release, upstream_task) =
                ordinary_upstream_abort(upstream_kind, PARTIAL, TAIL.len()).await;
            let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
            let mut c = tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().unwrap();
            let mut request = b"GET http://127.0.0.1/abort HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec();
            request.extend_from_slice(TAIL);
            c.write_all(&request).await.unwrap();

            let (head, tail) =
                tokio::time::timeout(STEP, seen_rx).await.expect("upstream не получил запрос").unwrap();
            match upstream_kind {
                UpstreamKind::Http => assert!(
                    head.starts_with(b"GET http://127.0.0.1/abort HTTP/1.1\r\n"),
                    "{}",
                    String::from_utf8_lossy(&head)
                ),
                UpstreamKind::Socks5 => assert!(
                    head.starts_with(b"GET /abort HTTP/1.1\r\n"),
                    "{}",
                    String::from_utf8_lossy(&head)
                ),
            }
            assert_eq!(tail, TAIL, "{upstream_kind:?}: тело после заголовка изменено");
            let mut part = vec![0u8; PARTIAL.len()];
            tokio::time::timeout(STEP, c.read_exact(&mut part))
                .await
                .expect("клиент не получил часть ответа")
                .unwrap();
            assert_eq!(part, PARTIAL);
            release.notify_one();
            tokio::time::timeout(STEP, upstream_task).await.unwrap().unwrap();
            wait_active(&h.stats, 0).await;

            let expected_up = head.len() + tail.len();
            assert_exact_counts(h.stats.snapshot(), expected_up, PARTIAL.len(), 1);
            assert!(
                !logs.warnings().is_empty(),
                "обрыв обычного HTTP ({upstream_kind:?}) должен оставаться видимым"
            );
            let closed = logs.debug_closed().unwrap_or_else(|| {
                panic!(
                    "нет DEBUG-строки о закрытии при обрыве обычного HTTP ({upstream_kind:?}): {:?}",
                    logs.session_events()
                )
            });
            assert!(closed.message.contains(&format!("↑{expected_up}")), "{closed:?}");
            assert!(closed.message.contains(&format!("↓{}", PARTIAL.len())), "{closed:?}");
            drop(c);
            h.stop().await;
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_drain_completes_inflight_ordinary_http_and_counts_exactly() {
    bounded(async {
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone";
        const TAIL: &[u8] = b"ordinary-body-tail";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            logs.clear();
            let (upstream, seen_rx, release_tx, upstream_task) =
                ordinary_upstream_deferred(upstream_kind, RESPONSE, TAIL.len()).await;
            let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
            let mut c = tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().unwrap();
            let mut request = b"POST http://127.0.0.1/upload HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec();
            request.extend_from_slice(TAIL);
            c.write_all(&request).await.unwrap();
            c.shutdown().await.unwrap();
            let (head, tail) = tokio::time::timeout(STEP, seen_rx)
                .await
                .expect("upstream не получил запрос до отмены")
                .unwrap();
            assert_eq!(tail, TAIL, "{upstream_kind:?}: остаток запроса изменён");

            h.token.cancel();
            wait_listener_stopped(h.local).await;
            release_tx.send(()).unwrap();

            let mut response = Vec::new();
            tokio::time::timeout(STEP, c.read_to_end(&mut response))
                .await
                .expect("ответ обычного HTTP не доставлен при drain")
                .unwrap();
            assert_eq!(response, RESPONSE, "{upstream_kind:?}");
            tokio::time::timeout(STEP, upstream_task).await.unwrap().unwrap();
            let task = h.task.take().expect("задача прокси уже завершена");
            tokio::time::timeout(STEP, task).await.expect("прокси не остановился").expect("паника");
            wait_active(&h.stats, 0).await;

            let expected_up = head.len() + tail.len();
            assert_exact_counts(h.stats.snapshot(), expected_up, RESPONSE.len(), 0);
            assert!(
                logs.warnings().is_empty(),
                "штатный drain обычного HTTP ({upstream_kind:?}): {:?}",
                logs.warnings()
            );
            assert!(
                logs.session_events().iter().all(|e| !e.message.contains("принудительно")),
                "штатный drain обычного HTTP ({upstream_kind:?}) не должен быть принудительным: {:?}",
                logs.session_events()
            );
            let closed = logs
                .debug_closed()
                .unwrap_or_else(|| panic!("нет DEBUG-строки о закрытии обычного HTTP ({upstream_kind:?})"));
            assert!(closed.message.contains(&format!("↑{expected_up}")), "{closed:?}");
            assert!(closed.message.contains(&format!("↓{}", RESPONSE.len())), "{closed:?}");
            drop(c);
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_http_close_log_matches_bytes_up_after_request_rewrite() {
    bounded(async {
        const TAIL: &[u8] = b"request-tail-body";
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            logs.clear();
            let (upstream, seen_rx, upstream_task) =
                ordinary_upstream_ok(upstream_kind, RESPONSE, TAIL.len()).await;
            let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
            let mut c = tokio::time::timeout(STEP, TcpStream::connect(h.local)).await.unwrap().unwrap();
            let mut request = b"GET http://127.0.0.1/log-test HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec();
            request.extend_from_slice(TAIL);
            c.write_all(&request).await.unwrap();
            c.shutdown().await.unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(STEP, c.read_to_end(&mut response))
                .await
                .expect("чтение ответа обычного HTTP")
                .unwrap();
            assert_eq!(response, RESPONSE, "{upstream_kind:?}");
            let (head, tail) =
                tokio::time::timeout(STEP, seen_rx).await.expect("upstream не получил запрос").unwrap();
            assert_eq!(tail, TAIL, "{upstream_kind:?}: остаток запроса изменён");
            tokio::time::timeout(STEP, upstream_task).await.unwrap().unwrap();
            wait_active(&h.stats, 0).await;

            let expected_up = head.len() + tail.len();
            assert_exact_counts(h.stats.snapshot(), expected_up, RESPONSE.len(), 0);
            let warns = logs.warnings();
            assert!(
                warns.is_empty(),
                "успешный обычный HTTP ({upstream_kind:?}) не должен писать WARN/ERROR: {warns:?}"
            );
            let closed = logs
                .debug_closed()
                .unwrap_or_else(|| panic!("нет DEBUG-строки о закрытии для {upstream_kind:?}"));
            assert!(
                closed.message.contains(&format!("↑{expected_up}")),
                "в логе закрытия обычного HTTP ({upstream_kind:?}) нет ↑{expected_up} \
                 (stats.bytes_up={expected_up}): {closed:?}"
            );
            assert!(
                closed.message.contains(&format!("↓{}", RESPONSE.len())),
                "в логе закрытия обычного HTTP ({upstream_kind:?}) нет ↓{}: {closed:?}",
                RESPONSE.len()
            );
            drop(c);
            h.stop().await;
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_split_counts_application_bytes_without_extra_record_header() {
    bounded(async {
        const AFTER: &[u8] = b"after-client-hello";
        const DOWN: &[u8] = b"tls-split-down-response";
        const SNI: &[u8] = b"video.example.test";
        let (logs, _guard) = capture();
        let hello = tls_client_hello();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let origin = {
                    let hello = hello.clone();
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let task = tokio::spawn(async move {
                        let (mut s, _) = listener.accept().await.unwrap();
                        let (h1, b1) = read_tls_record(&mut s).await;
                        let (h2, b2) = read_tls_record(&mut s).await;
                        assert_eq!(h1[0], 0x16, "первая запись не TLS");
                        assert_eq!(h2[0], 0x16, "вторая запись не TLS");
                        assert!(!b1.windows(SNI.len()).any(|w| w == SNI), "SNI целиком в первой записи");
                        assert!(!b2.windows(SNI.len()).any(|w| w == SNI), "SNI целиком во второй записи");
                        assert_eq!(
                            [b1.as_slice(), b2.as_slice()].concat(),
                            hello[5..],
                            "разделённый ClientHello искажён"
                        );
                        let mut tail = vec![0u8; AFTER.len()];
                        tokio::time::timeout(STEP, s.read_exact(&mut tail)).await.unwrap().unwrap();
                        assert_eq!(tail, AFTER);
                        s.write_all(DOWN).await.unwrap();
                        s.shutdown().await.unwrap();
                        let mut drain = Vec::new();
                        let _ = s.read_to_end(&mut drain).await;
                    });
                    (addr, task)
                };
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
                let mut c = open_tunnel(h.local, origin.0, inbound).await;
                let mut packet = hello.clone();
                packet.extend_from_slice(AFTER);
                c.write_all(&packet).await.unwrap();
                let mut down = Vec::new();
                tokio::time::timeout(STEP, c.read_to_end(&mut down))
                    .await
                    .expect("чтение ответа после TLS-разделения")
                    .unwrap();
                assert_eq!(down, DOWN);
                c.shutdown().await.unwrap();
                tokio::time::timeout(STEP, origin.1).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;

                let expected_up = hello.len() + AFTER.len();
                assert_exact_counts(h.stats.snapshot(), expected_up, DOWN.len(), 0);
                let warns = logs.warnings();
                assert!(
                    warns.is_empty(),
                    "TLS-разделение ({upstream_kind:?}/{inbound:?}) не должно писать WARN/ERROR: {warns:?}"
                );
                let closed = logs.debug_closed().unwrap_or_else(|| {
                    panic!("нет DEBUG-строки о закрытии для {upstream_kind:?}/{inbound:?}")
                });
                assert!(
                    closed.message.contains(&format!("↑{expected_up}")),
                    "в логе закрытия нет ↑{expected_up}: {closed:?}"
                );
                assert!(
                    closed.message.contains(&format!("↓{}", DOWN.len())),
                    "в логе закрытия нет ↓{}: {closed:?}",
                    DOWN.len()
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_split_cancel_counts_application_bytes_without_extra_header() {
    bounded(async {
        let hello = tls_client_hello();
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (seen_tx, seen_rx) = oneshot::channel();
                let origin_hello = hello.clone();
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let origin_addr = listener.local_addr().unwrap();
                let origin_task = tokio::spawn(async move {
                    let (mut s, _) = listener.accept().await.unwrap();
                    let (h1, b1) = read_tls_record(&mut s).await;
                    let (h2, b2) = read_tls_record(&mut s).await;
                    assert_eq!(h1[0], 0x16, "первая запись не TLS");
                    assert_eq!(h2[0], 0x16, "вторая запись не TLS");
                    assert_eq!(
                        [b1.as_slice(), b2.as_slice()].concat(),
                        origin_hello[5..],
                        "разделённый ClientHello искажён"
                    );
                    let _ = seen_tx.send(());
                    let mut drain = Vec::new();
                    let _ = s.read_to_end(&mut drain).await;
                });
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
                let mut c = open_tunnel(h.local, origin_addr, inbound).await;
                c.write_all(&hello).await.unwrap();
                tokio::time::timeout(STEP, seen_rx).await.expect("origin не получил обе TLS-записи").unwrap();
                wait_active(&h.stats, 1).await;
                h.stop().await;
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();

                assert_exact_counts(h.stats.snapshot(), hello.len(), 0, 0);
                let warns = logs.warnings();
                assert!(
                    warns.is_empty(),
                    "отмена TLS-разделения ({upstream_kind:?}/{inbound:?}) не должна быть ошибкой: {warns:?}"
                );
                drop(c);
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn tls_split_reset_counts_application_bytes_and_stays_visible() {
    bounded(async {
        let hello = tls_client_hello();
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let (seen_tx, seen_rx) = oneshot::channel();
                let upstream_hello = hello.clone();
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let upstream_addr = listener.local_addr().unwrap();
                let kind = upstream_kind.profile_kind();
                let upstream_task = tokio::spawn(async move {
                    let (s, _) = listener.accept().await.unwrap();
                    let mut s = accept_mock_tunnel(s, kind).await;
                    let (h1, b1) = read_tls_record(&mut s).await;
                    let (h2, b2) = read_tls_record(&mut s).await;
                    assert_eq!(h1[0], 0x16, "первая запись не TLS");
                    assert_eq!(h2[0], 0x16, "вторая запись не TLS");
                    assert_eq!(
                        [b1.as_slice(), b2.as_slice()].concat(),
                        upstream_hello[5..],
                        "разделённый ClientHello искажён"
                    );
                    let _ = seen_tx.send(());
                    reset_tcp(s);
                });
                let mut h = start_local(kind, upstream_addr).await;
                let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
                let mut c = open_tunnel(h.local, target, inbound).await;
                c.write_all(&hello).await.unwrap();
                tokio::time::timeout(STEP, seen_rx)
                    .await
                    .expect("upstream не получил обе TLS-записи")
                    .unwrap();
                tokio::time::timeout(STEP, upstream_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;

                assert_exact_counts(h.stats.snapshot(), hello.len(), 0, 1);
                assert!(
                    !logs.warnings().is_empty(),
                    "сброс после TLS-разделения ({upstream_kind:?}/{inbound:?}) должен быть виден"
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn short_non_split_transfer_does_not_subtract_header_length() {
    bounded(async {
        const UP: &[u8] = b"abc";
        const DOWN: &[u8] = b"de";
        let (logs, _guard) = capture();

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                logs.clear();
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_server_first(UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;
                let mut c = open_tunnel(h.local, origin, inbound).await;
                let mut down = vec![0u8; DOWN.len()];
                tokio::time::timeout(STEP, c.read_exact(&mut down))
                    .await
                    .expect("чтение короткого ответа")
                    .unwrap();
                assert_eq!(down, DOWN);
                c.write_all(UP).await.unwrap();
                c.shutdown().await.unwrap();
                let mut eof = Vec::new();
                tokio::time::timeout(STEP, c.read_to_end(&mut eof))
                    .await
                    .expect("EOF после короткого закрытия")
                    .unwrap();
                assert!(eof.is_empty());
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;

                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
                assert!(
                    logs.warnings().is_empty(),
                    "короткий неразделённый поток ({upstream_kind:?}/{inbound:?}): {:?}",
                    logs.warnings()
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}

/// Осознанно фиксирует текущее поведение до отдельного решения: при TLS до
/// прокси разделение внутреннего ClientHello сохраняется, данные и счётчики
/// остаются точными. Задача #19 меняет только память и это поведение не трогает.
#[tokio::test(flavor = "current_thread")]
async fn protected_proxy_keeps_current_nested_tls_split_and_counts() {
    bounded(async {
        const AFTER: &[u8] = b"after-nested-hello";
        const DOWN: &[u8] = b"nested-tls-down";
        let hello = tls_client_hello();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let ca_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca_file.path(), cert.cert.pem()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            loop {
                let (tcp, _) = proxy_listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        handle_http_proxy(tls, HttpProxyOpts::default()).await;
                    }
                });
            }
        });

        for inbound in Inbound::all() {
            let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_listener.local_addr().unwrap();
            let origin_hello = hello.clone();
            let origin_task = tokio::spawn(async move {
                let (mut s, _) = origin_listener.accept().await.unwrap();
                let (h1, b1) = read_tls_record(&mut s).await;
                let (h2, b2) = read_tls_record(&mut s).await;
                assert_eq!(h1[0], 0x16, "первая вложенная запись не TLS");
                assert_eq!(h2[0], 0x16, "вторая вложенная запись не TLS");
                assert_eq!(
                    [b1.as_slice(), b2.as_slice()].concat(),
                    origin_hello[5..],
                    "разделённый внутренний ClientHello искажён"
                );
                let mut tail = vec![0u8; AFTER.len()];
                tokio::time::timeout(STEP, s.read_exact(&mut tail))
                    .await
                    .expect("чтение данных после вложенного ClientHello")
                    .unwrap();
                assert_eq!(tail, AFTER);
                s.write_all(DOWN).await.unwrap();
                s.shutdown().await.unwrap();
                let mut drain = Vec::new();
                let _ = s.read_to_end(&mut drain).await;
            });

            let profile = ProxyProfile {
                name: "protected-proxy-test".into(),
                kind: ProxyKind::Http,
                host: "127.0.0.1".into(),
                port: proxy_addr.port(),
                username: None,
                password: None,
                tls: true,
                tls_server_name: Some("localhost".into()),
                tls_ca_file: Some(PathBuf::from(ca_file.path())),
                tls_split: true,
            };
            let mut h = start_local_profile(profile).await;
            let mut c = open_tunnel(h.local, origin_addr, inbound).await;
            let mut packet = hello.clone();
            packet.extend_from_slice(AFTER);
            c.write_all(&packet).await.unwrap();
            let mut down = Vec::new();
            tokio::time::timeout(STEP, c.read_to_end(&mut down))
                .await
                .expect("чтение ответа через защищённый прокси")
                .unwrap();
            assert_eq!(down, DOWN, "{inbound:?}");
            c.shutdown().await.unwrap();
            tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();
            wait_active(&h.stats, 0).await;

            let expected_up = hello.len() + AFTER.len();
            assert_exact_counts(h.stats.snapshot(), expected_up, DOWN.len(), 0);
            drop(c);
            h.stop().await;
        }

        proxy_task.abort();
        drop(ca_file);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn speed_reflects_interval_traffic_and_resets_to_zero_when_idle() {
    bounded(async {
        const UP: &[u8] = b"speed-up-payload-20b";
        const DOWN: &[u8] = b"speed-down-response";

        for upstream_kind in UpstreamKind::all() {
            for inbound in Inbound::all() {
                let upstream = spawn_upstream(upstream_kind).await;
                let (origin, origin_task) = origin_server_first(UP, DOWN).await;
                let mut h = start_local(upstream_kind.profile_kind(), upstream).await;

                let t0 = Instant::now();
                assert_eq!(h.stats.speed_at(t0), TransferRate::default());

                let mut c = open_tunnel(h.local, origin, inbound).await;
                let mut down = vec![0u8; DOWN.len()];
                tokio::time::timeout(STEP, c.read_exact(&mut down)).await.expect("чтение ответа").unwrap();
                assert_eq!(down, DOWN);
                c.write_all(UP).await.unwrap();
                c.shutdown().await.unwrap();
                let mut eof = Vec::new();
                tokio::time::timeout(STEP, c.read_to_end(&mut eof))
                    .await
                    .expect("EOF после закрытия")
                    .unwrap();
                assert!(eof.is_empty());
                tokio::time::timeout(STEP, origin_task).await.unwrap().unwrap();
                wait_active(&h.stats, 0).await;

                assert_exact_counts(h.stats.snapshot(), UP.len(), DOWN.len(), 0);
                let measured = TransferRate { up: UP.len() as u64, down: DOWN.len() as u64 };
                assert_eq!(
                    h.stats.speed_at(t0 + Duration::from_secs(1)),
                    measured,
                    "{upstream_kind:?}/{inbound:?}"
                );
                // Частый кадр внутри минимального окна не сдвигает опорную точку
                // и не обнуляет последнюю измеренную скорость.
                assert_eq!(
                    h.stats.speed_at(t0 + Duration::from_millis(1100)),
                    measured,
                    "частый замер не должен дробить окно: {upstream_kind:?}/{inbound:?}"
                );
                assert_eq!(
                    h.stats.speed_at(t0 + Duration::from_secs(2)),
                    TransferRate::default(),
                    "без трафика между замерами скорость должна обнулиться: {upstream_kind:?}/{inbound:?}"
                );
                drop(c);
                h.stop().await;
            }
        }
    })
    .await;
}
