//! Задача #56 / PR #94: режим `tls_split` при защищённом upstream.
//!
//! При `tls = true` явные `tls_split = false` и `tls_split = true` сохраняют
//! прежнее разделение вложенного TLS ClientHello и точный учёт байтов.
//! В обычном режиме (`tls = false`) явный `tls_split = false` действительно
//! отключает разделение. Сценарии идут только по loopback с подменными
//! прокси и тестовым сертификатом.

mod common;

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::LocalProxy;
use bratsk_core::relay::{Stats, StatsSnapshot};
use bratsk_core::{Config, ProxyKind, ProxyProfile, Upstream};
use common::{http_proxy, socks5_proxy, HttpProxyOpts};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(5);
const TEST_TIMEOUT: Duration = Duration::from_secs(30);
const HOST: &[u8] = b"video.example.test";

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

async fn timeout_accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("таймаут подключения к тестовому origin")
        .unwrap()
}

/// Origin проверяет, что вложенный ClientHello либо разделён на две записи
/// внутри SNI, либо передан одной исходной записью, и что хвост не искажён.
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
            assert_eq!(h1[0], 0x16, "первая вложенная запись не TLS: {h1:?}");
            assert_eq!(h2[0], 0x16, "вторая вложенная запись не TLS: {h2:?}");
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

struct TlsProxy {
    addr: SocketAddr,
    ca_path: PathBuf,
    task: JoinHandle<()>,
    _ca_file: tempfile::NamedTempFile,
}

impl TlsProxy {
    async fn start(kind: ProxyKind) -> Self {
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
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    match kind {
                        ProxyKind::Http => common::handle_http_proxy(tls, HttpProxyOpts::default()).await,
                        ProxyKind::Socks5 => {
                            let _ = handle_socks5(tls).await;
                        }
                    }
                });
            }
        });
        Self { addr, ca_path: ca_file.path().to_path_buf(), task, _ca_file: ca_file }
    }

    fn stop(self) {
        self.task.abort();
    }
}

async fn handle_socks5<S: AsyncRead + AsyncWrite + Unpin>(mut c: S) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    c.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "не SOCKS5"));
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    c.read_exact(&mut methods).await?;
    c.write_all(&[0x05, 0x00]).await?;
    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 || req[2] != 0x00 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "неожиданный SOCKS5 запрос"));
    }
    let host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            c.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let n = c.read_u8().await? as usize;
            let mut b = vec![0u8; n];
            c.read_exact(&mut b).await?;
            String::from_utf8(b).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        }
        0x04 => {
            let mut b = [0u8; 16];
            c.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "неизвестный ATYP")),
    };
    let port = c.read_u16().await?;
    let mut s = TcpStream::connect((host.as_str(), port)).await?;
    c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
    Ok(())
}

fn profile_from_toml(
    kind: ProxyKind,
    addr: SocketAddr,
    tls: bool,
    ca_path: Option<&Path>,
    tls_split: Option<bool>,
) -> ProxyProfile {
    let kind_str = match kind {
        ProxyKind::Http => "http",
        ProxyKind::Socks5 => "socks5",
    };
    let mut source = format!(
        "[listen]\n\
         profile = \"p\"\n\
         \n\
         [[profiles]]\n\
         name = \"p\"\n\
         kind = \"{kind_str}\"\n\
         host = \"{}\"\n\
         port = {}\n",
        addr.ip(),
        addr.port()
    );
    if tls {
        source.push_str("tls = true\ntls_server_name = \"localhost\"\n");
        if let Some(path) = ca_path {
            let literal = toml::Value::String(path.display().to_string()).to_string();
            source.push_str(&format!("tls_ca_file = {literal}\n"));
        }
    }
    if let Some(split) = tls_split {
        source.push_str(&format!("tls_split = {split}\n"));
    }
    Config::from_toml(&source)
        .unwrap_or_else(|e| panic!("конфигурация не разобрана: {e}\n{source}"))
        .profile("p")
        .expect("профиль p отсутствует")
        .clone()
}

#[test]
fn protected_profile_toml_preserves_tls_split_and_effective_mode() {
    let addr: SocketAddr = "127.0.0.1:3128".parse().unwrap();
    let cases = [
        (true, Some(false), false, true),
        (true, Some(true), true, true),
        (true, None, true, true),
        (false, Some(false), false, false),
        (false, Some(true), true, true),
        (false, None, true, true),
    ];
    for (tls, split, expected_raw, expected_effective) in cases {
        let profile = profile_from_toml(ProxyKind::Http, addr, tls, None, split);
        assert_eq!(profile.tls, tls);
        assert_eq!(
            profile.tls_split, expected_raw,
            "сырое значение tls_split должно сохраняться (tls={tls}, split={split:?})"
        );
        assert_eq!(
            profile.effective_tls_split(),
            expected_effective,
            "действующий режим tls_split неверен (tls={tls}, split={split:?})"
        );
        let written = toml::to_string(&profile).unwrap();
        let reparsed: ProxyProfile = toml::from_str(&written).unwrap();
        assert_eq!(reparsed, profile, "профиль потерял поле при сериализации: {written}");
        if split == Some(false) {
            assert!(
                written.contains("tls_split = false"),
                "явный tls_split = false потерян при сериализации: {written}"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn protected_tls_keeps_nested_split_for_explicit_false_and_true_and_counts() {
    bounded(async {
        const AFTER: &[u8] = b"after-nested-hello";
        const DOWN: &[u8] = b"nested-tls-down";
        let hello = tls_client_hello();

        for kind in [ProxyKind::Http, ProxyKind::Socks5] {
            let proxy = TlsProxy::start(kind).await;
            for tls_split in [false, true] {
                let profile =
                    profile_from_toml(kind, proxy.addr, true, Some(&proxy.ca_path), Some(tls_split));
                assert!(profile.tls);
                assert_eq!(profile.tls_split, tls_split);
                assert!(
                    profile.effective_tls_split(),
                    "при tls=true разделение вложенного TLS сохраняется при обоих значениях tls_split"
                );
                let mut h = start_local_profile(profile).await;
                let mut expected_up = 0usize;
                let mut expected_down = 0usize;
                for (index, inbound) in Inbound::all().into_iter().enumerate() {
                    let (origin, origin_task) =
                        origin_for_mode(hello.clone(), true, AFTER.to_vec(), DOWN).await;
                    let mut c = open_tunnel(h.local, origin, inbound).await;
                    let mut packet = hello.clone();
                    packet.extend_from_slice(AFTER);
                    c.write_all(&packet).await.unwrap();
                    let mut down = Vec::new();
                    tokio::time::timeout(STEP, c.read_to_end(&mut down))
                        .await
                        .expect("чтение ответа через защищённый прокси")
                        .unwrap();
                    assert_eq!(down, DOWN, "kind={kind:?}, tls_split={tls_split}, inbound={inbound:?}");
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
                        "kind={kind:?}, tls_split={tls_split}, inbound={inbound:?}"
                    );
                    drop(c);
                }
                h.stop().await;
            }
            proxy.stop();
        }
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn non_tls_explicit_false_disables_split_and_true_splits() {
    bounded(async {
        const AFTER: &[u8] = b"after-client-hello";
        const DOWN: &[u8] = b"plain-upstream-down";
        let hello = tls_client_hello();

        for kind in [ProxyKind::Http, ProxyKind::Socks5] {
            let upstream = match kind {
                ProxyKind::Http => http_proxy(HttpProxyOpts::default()).await,
                ProxyKind::Socks5 => socks5_proxy(false).await,
            };
            for tls_split in [false, true] {
                let profile = profile_from_toml(kind, upstream, false, None, Some(tls_split));
                assert!(!profile.tls);
                assert_eq!(profile.tls_split, tls_split);
                assert_eq!(profile.effective_tls_split(), tls_split);
                let mut h = start_local_profile(profile).await;
                let mut expected_up = 0usize;
                let mut expected_down = 0usize;
                for (index, inbound) in Inbound::all().into_iter().enumerate() {
                    let (origin, origin_task) =
                        origin_for_mode(hello.clone(), tls_split, AFTER.to_vec(), DOWN).await;
                    let mut c = open_tunnel(h.local, origin, inbound).await;
                    let mut packet = hello.clone();
                    packet.extend_from_slice(AFTER);
                    c.write_all(&packet).await.unwrap();
                    let mut down = Vec::new();
                    tokio::time::timeout(STEP, c.read_to_end(&mut down))
                        .await
                        .expect("чтение ответа через обычный прокси")
                        .unwrap();
                    assert_eq!(down, DOWN, "kind={kind:?}, tls_split={tls_split}, inbound={inbound:?}");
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
                        "kind={kind:?}, tls_split={tls_split}, inbound={inbound:?}"
                    );
                    drop(c);
                }
                h.stop().await;
            }
        }
    })
    .await;
}
