//! Задача #56: явный режим `tls_split` профиля.
//!
//! Проверяем включённый и выключенный режимы через локальный прокси (HTTP
//! CONNECT и SOCKS5) и оба протокола upstream (HTTP CONNECT и SOCKS5), а также
//! совместимость старых профилей без поля `tls_split`: они сохраняют прежнее
//! поведение (первый TLS ClientHello делится на две записи).

mod common;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::LocalProxy;
use bratsk_core::relay::{Stats, StatsSnapshot};
use bratsk_core::{Config, ProxyKind, ProxyProfile, Upstream};
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(5);
const TEST_TIMEOUT: Duration = Duration::from_secs(30);
const HOST: &[u8] = b"video.example.test";

/// Ограничивает весь сценарий, чтобы возможная ошибка не подвесила тест.
async fn bounded<F: Future>(f: F) -> F::Output {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SplitMode {
    /// Старый профиль без поля `tls_split`: прежнее поведение — делим.
    LegacyOmitted,
    Enabled,
    Disabled,
}

impl SplitMode {
    fn all() -> [Self; 3] {
        [Self::LegacyOmitted, Self::Enabled, Self::Disabled]
    }

    fn toml_field(self) -> &'static str {
        match self {
            Self::LegacyOmitted => "",
            Self::Enabled => "tls_split = true",
            Self::Disabled => "tls_split = false",
        }
    }

    fn expects_split(self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

fn config_source(kind: ProxyKind, addr: SocketAddr, field: &str) -> String {
    let kind_str = match kind {
        ProxyKind::Http => "http",
        ProxyKind::Socks5 => "socks5",
    };
    format!(
        "[listen]\n\
         profile = \"mode-test\"\n\
         \n\
         [[profiles]]\n\
         name = \"mode-test\"\n\
         kind = \"{kind_str}\"\n\
         host = \"{}\"\n\
         port = {}\n\
         {field}\n",
        addr.ip(),
        addr.port()
    )
}

/// Строит профиль через публичный TOML-контракт, чтобы заодно проверить
/// разбор и значение по умолчанию для старых конфигураций.
fn profile_from_toml(kind: ProxyKind, addr: SocketAddr, mode: SplitMode) -> ProxyProfile {
    let source = config_source(kind, addr, mode.toml_field());
    Config::from_toml(&source)
        .unwrap_or_else(|e| panic!("профиль не разобран ({mode:?}): {e}"))
        .profile("mode-test")
        .expect("профиль mode-test отсутствует")
        .clone()
}

struct Harness {
    stats: Arc<Stats>,
    local: SocketAddr,
    token: CancellationToken,
    task: Option<JoinHandle<()>>,
}

async fn start_local_profile(profile: ProxyProfile) -> Harness {
    let upstream = Arc::new(Upstream::new(profile, Arc::new(DirectDialer::default())).unwrap());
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

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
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
            let head = read_head(&mut s).await;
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

/// Корректный TLS ClientHello с SNI, который `tls_split` делит внутри имени.
fn tls_client_hello() -> Vec<u8> {
    let mut payload = vec![3, 3];
    payload.extend_from_slice(&[0; 32]);
    payload.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    payload.extend_from_slice(&((HOST.len() + 9) as u16).to_be_bytes());
    payload.extend_from_slice(&[0, 0]);
    payload.extend_from_slice(&((HOST.len() + 5) as u16).to_be_bytes());
    payload.extend_from_slice(&((HOST.len() + 3) as u16).to_be_bytes());
    payload.push(0);
    payload.extend_from_slice(&(HOST.len() as u16).to_be_bytes());
    payload.extend_from_slice(HOST);
    let mut body = vec![1, 0, 0, payload.len() as u8];
    body.extend_from_slice(&payload);
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

async fn read_tls_record<S: AsyncRead + Unpin>(s: &mut S) -> (Vec<u8>, Vec<u8>) {
    let mut head = [0u8; 5];
    tokio::time::timeout(STEP, s.read_exact(&mut head)).await.expect("чтение заголовка TLS-записи").unwrap();
    let len = u16::from_be_bytes([head[3], head[4]]) as usize;
    let mut body = vec![0u8; len];
    tokio::time::timeout(STEP, s.read_exact(&mut body)).await.expect("чтение тела TLS-записи").unwrap();
    (head.to_vec(), body)
}

async fn origin_for_mode(
    hello: Vec<u8>,
    expect_split: bool,
    after: Vec<u8>,
    down: &'static [u8],
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout_accept(&listener).await;
        let payload_len = hello.len() - 5;
        if expect_split {
            let (h1, b1) = read_tls_record(&mut s).await;
            let (h2, b2) = read_tls_record(&mut s).await;
            assert_eq!(h1[0], 0x16, "первая запись не TLS: {h1:?}");
            assert_eq!(h2[0], 0x16, "вторая запись не TLS: {h2:?}");
            assert!(!b1.is_empty(), "первая TLS-запись пуста");
            assert!(!b2.is_empty(), "вторая TLS-запись пуста");
            assert_eq!(b1.len() + b2.len(), payload_len, "размер тела ClientHello изменён");
            assert_eq!(
                [b1.as_slice(), b2.as_slice()].concat(),
                &hello[5..],
                "разделённый ClientHello искажён"
            );
            assert!(
                !b1.windows(HOST.len()).any(|w| w == HOST),
                "SNI остался в первой записи — разделения внутри имени нет"
            );
            assert!(
                !b2.windows(HOST.len()).any(|w| w == HOST),
                "SNI остался во второй записи — разделения внутри имени нет"
            );
        } else {
            let (head, body) = read_tls_record(&mut s).await;
            assert_eq!(head, hello[..5], "заголовок ClientHello изменён в выключенном режиме");
            assert_eq!(body, hello[5..], "ClientHello изменён в выключенном режиме");
            // В выключенном режиме продолжение не должно приходить отдельной
            // синтетической TLS-записью: после ClientHello сразу идёт хвост.
        }
        let mut tail = vec![0u8; after.len()];
        tokio::time::timeout(STEP, s.read_exact(&mut tail))
            .await
            .expect("чтение данных после ClientHello")
            .unwrap();
        assert_eq!(tail, after, "данные после ClientHello искажены");
        s.write_all(down).await.unwrap();
        s.shutdown().await.unwrap();
        let mut drain = Vec::new();
        let _ = s.read_to_end(&mut drain).await;
    });
    (addr, task)
}

async fn timeout_accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("таймаут подключения к тестовому origin")
        .unwrap()
}

#[test]
fn old_profile_toml_parses_and_explicit_tls_split_roundtrips() {
    let addr: SocketAddr = "127.0.0.1:3128".parse().unwrap();
    let legacy = Config::from_toml(&config_source(ProxyKind::Http, addr, ""))
        .expect("старый профиль без tls_split должен по-прежнему разбираться");
    assert_eq!(legacy.profile("mode-test").unwrap().name, "mode-test");
    assert!(
        legacy.profile("mode-test").unwrap().tls_split,
        "старый профиль без tls_split должен сохранять прежнее поведение — деление включено"
    );

    let disabled = Config::from_toml(&config_source(ProxyKind::Http, addr, "tls_split = false"))
        .expect("явный tls_split = false должен разбираться");
    assert!(!disabled.profile("mode-test").unwrap().tls_split, "tls_split = false не сохранён при разборе");

    // Проверка сохраняемости: false нельзя потерять при записи конфигурации.
    let written = toml::to_string(&disabled).unwrap();
    assert!(written.contains("tls_split = false"), "tls_split = false потерян при сериализации: {written}");
    let reparsed = Config::from_toml(&written).unwrap();
    assert!(
        !reparsed.profile("mode-test").unwrap().tls_split,
        "tls_split = false потерян после повторного разбора: {written}"
    );

    let enabled = Config::from_toml(&config_source(ProxyKind::Socks5, addr, "tls_split = true"))
        .expect("явный tls_split = true должен разбираться");
    assert!(enabled.profile("mode-test").unwrap().tls_split);

    let invalid = config_source(ProxyKind::Http, addr, "tls_split = \"false\"");
    assert!(Config::from_toml(&invalid).is_err(), "строка вместо bool должна отклоняться");
}

#[tokio::test(flavor = "current_thread")]
async fn tls_split_modes_control_first_client_hello_record() {
    bounded(async {
        const AFTER: &[u8] = b"after-client-hello";
        const DOWN: &[u8] = b"response-after-hello";
        let hello = tls_client_hello();

        for upstream_kind in UpstreamKind::all() {
            let upstream = match upstream_kind {
                UpstreamKind::Http => http_proxy(HttpProxyOpts::default()).await,
                UpstreamKind::Socks5 => socks5_proxy(false).await,
            };
            for mode in SplitMode::all() {
                let profile = profile_from_toml(upstream_kind.profile_kind(), upstream, mode);
                let mut h = start_local_profile(profile).await;
                let mut expected_up = 0usize;
                let mut expected_down = 0usize;
                for (index, inbound) in Inbound::all().into_iter().enumerate() {
                    let (origin, origin_task) =
                        origin_for_mode(hello.clone(), mode.expects_split(), AFTER.to_vec(), DOWN).await;
                    let mut c = open_tunnel(h.local, origin, inbound).await;
                    let mut packet = hello.clone();
                    packet.extend_from_slice(AFTER);
                    c.write_all(&packet).await.unwrap();
                    let mut down = Vec::new();
                    tokio::time::timeout(STEP, c.read_to_end(&mut down))
                        .await
                        .expect("чтение ответа через локальный прокси")
                        .unwrap();
                    assert_eq!(down, DOWN, "upstream={upstream_kind:?}, mode={mode:?}, inbound={inbound:?}");
                    c.shutdown().await.unwrap();
                    tokio::time::timeout(STEP, origin_task)
                        .await
                        .expect("origin не завершился")
                        .expect("origin завершился паникой");
                    wait_active(&h.stats, 0).await;
                    expected_up += hello.len() + AFTER.len();
                    expected_down += DOWN.len();
                    assert_eq!(
                        h.stats.snapshot(),
                        StatsSnapshot {
                            active: 0,
                            total: index as u64 + 1,
                            failed: 0,
                            bytes_up: expected_up as u64,
                            bytes_down: expected_down as u64,
                        },
                        "upstream={upstream_kind:?}, mode={mode:?}, inbound={inbound:?}"
                    );
                    drop(c);
                }
                h.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn non_tls_and_server_first_streams_work_in_both_modes() {
    bounded(async {
        const BANNER: &[u8] = b"SSH-2.0-test\r\n";
        const REQUEST: &[u8] = b"plain payload without ClientHello";
        for mode in [SplitMode::Enabled, SplitMode::Disabled] {
            let echo = echo_server(Some(BANNER)).await;
            let upstream = http_proxy(HttpProxyOpts::default()).await;
            let profile = profile_from_toml(ProxyKind::Http, upstream, mode);
            let mut h = start_local_profile(profile).await;
            let mut expected_up = 0usize;
            let mut expected_down = 0usize;
            for (index, inbound) in Inbound::all().into_iter().enumerate() {
                let mut c = open_tunnel(h.local, echo, inbound).await;
                let mut banner = vec![0u8; BANNER.len()];
                tokio::time::timeout(STEP, c.read_exact(&mut banner))
                    .await
                    .expect("сервер должен писать первым, не дожидаясь ClientHello")
                    .unwrap();
                assert_eq!(banner, BANNER, "mode={mode:?}, inbound={inbound:?}");
                assert_echo(&mut c, REQUEST).await;
                c.shutdown().await.unwrap();
                wait_active(&h.stats, 0).await;
                expected_up += REQUEST.len();
                expected_down += REQUEST.len() + BANNER.len();
                assert_eq!(
                    h.stats.snapshot(),
                    StatsSnapshot {
                        active: 0,
                        total: index as u64 + 1,
                        failed: 0,
                        bytes_up: expected_up as u64,
                        bytes_down: expected_down as u64,
                    },
                    "mode={mode:?}, inbound={inbound:?}"
                );
                drop(c);
            }
            h.stop().await;
        }
    })
    .await;
}
