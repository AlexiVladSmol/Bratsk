//! #70: классификация ошибок проверки профиля, таймауты и задержка.
//!
//! Сценарии используют локальные подменные HTTP/SOCKS5/TLS-сервисы и
//! подменный Dialer для ошибки DNS. Внешняя сеть не требуется, реальные
//! настройки ОС не затрагиваются. Пароль синтетический: проверяется, что он,
//! логин и заголовок Basic не попадают в текст ошибки.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bratsk_core::dialer::{DialError, DialFuture, Dialer, DirectDialer};
use bratsk_core::{CheckErrorKind, Error, ProxyKind, ProxyProfile, TargetAddr, Upstream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const USER: &str = "user-70";
const SECRET: &str = "S3cret-70-Do-Not-Leak";
const BASIC_TOKEN: &str = "dXNlci03MDpTM2NyZXQtNzAtRG8tTm90LUxlYWs=";

fn target() -> TargetAddr {
    // TEST-NET-2: подменный прокси не устанавливает соединение с целью.
    TargetAddr::parse("198.51.100.10:443", None).unwrap()
}

fn profile(kind: ProxyKind, host: &str, port: u16) -> ProxyProfile {
    ProxyProfile {
        name: "проверка-70".into(),
        kind,
        host: host.into(),
        port,
        username: Some(USER.into()),
        password: Some(SECRET.into()),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn profile_addr(kind: ProxyKind, addr: SocketAddr) -> ProxyProfile {
    profile(kind, &addr.ip().to_string(), addr.port())
}

fn direct(connect_timeout: Duration) -> Arc<dyn Dialer> {
    Arc::new(DirectDialer { connect_timeout })
}

async fn check_failure(p: ProxyProfile) -> Error {
    let dialer = direct(Duration::from_secs(3));
    match Upstream::new(p, dialer) {
        Err(e) => e,
        Ok(up) => up.probe(&target()).await.expect_err("проверка должна завершиться ошибкой"),
    }
}

fn assert_no_secret(text: &str) {
    assert!(!text.contains(SECRET), "пароль попал в ошибку: {text}");
    assert!(!text.contains(BASIC_TOKEN), "Basic-токен попал в ошибку: {text}");
    let encoded =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("{USER}:{SECRET}"));
    assert_eq!(encoded, BASIC_TOKEN);
    assert!(!text.contains(&encoded), "base64 логина/пароля попал в ошибку: {text}");
}

fn assert_kind(err: &Error, kind: CheckErrorKind) {
    let text = err.to_string();
    assert_eq!(err.check_kind(), kind, "неожиданный класс ошибки «{text}»");
    assert_eq!(err.check_label(), kind.label(), "подпись класса не совпала с текстом «{text}»");
    assert_no_secret(&text);
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut buf = [0u8; 1024];
    let mut seen = Vec::new();
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                seen.extend_from_slice(&buf[..n]);
                if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    return Some(seen);
                }
                if seen.len() > 32 * 1024 {
                    return None;
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum HttpMode {
    Ok,
    AuthRequired,
    Unauthorized,
    Denied,
    Hang,
    /// Враждебный/сломанный прокси возвращает полученный заголовок
    /// авторизации и пароль в тексте причины 407.
    EchoAuth,
}

async fn serve_http<S>(mut s: S, mode: HttpMode)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(head) = read_head(&mut s).await else { return };
    match mode {
        HttpMode::Ok => {
            let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
            let _ = s.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        HttpMode::AuthRequired => {
            let _ =
                s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
        }
        HttpMode::Unauthorized => {
            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n").await;
        }
        HttpMode::Denied => {
            let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
        }
        HttpMode::Hang => {
            std::future::pending::<()>().await;
        }
        HttpMode::EchoAuth => {
            let text = String::from_utf8_lossy(&head);
            let auth = text
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("proxy-authorization:"))
                .unwrap_or("")
                .trim();
            let reason = format!("HTTP/1.1 407 {SECRET} {auth}\r\nContent-Length: 0\r\n\r\n");
            let _ = s.write_all(reason.as_bytes()).await;
        }
    }
}

async fn http_fake(mode: HttpMode) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            tokio::spawn(serve_http(stream, mode));
        }
    });
    addr
}

#[derive(Clone, Copy)]
enum SocksMode {
    Ok,
    WrongAuth,
    Denied,
    HostUnreachable,
}

async fn serve_socks(mut s: TcpStream, mode: SocksMode) {
    let mut greeting = [0u8; 2];
    if s.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    if s.read_exact(&mut methods).await.is_err() {
        return;
    }
    match mode {
        SocksMode::WrongAuth => {
            if methods.contains(&2) {
                if s.write_all(&[5, 2]).await.is_err() {
                    return;
                }
                let mut sub = [0u8; 2];
                if s.read_exact(&mut sub).await.is_err() {
                    return;
                }
                let mut user = vec![0u8; sub[1] as usize];
                if s.read_exact(&mut user).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if s.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut pass = vec![0u8; plen[0] as usize];
                if s.read_exact(&mut pass).await.is_err() {
                    return;
                }
                let _ = s.write_all(&[1, 1]).await;
            } else {
                let _ = s.write_all(&[5, 0xff]).await;
            }
        }
        SocksMode::Ok | SocksMode::Denied | SocksMode::HostUnreachable => {
            if s.write_all(&[5, 0]).await.is_err() {
                return;
            }
            let mut head = [0u8; 4];
            if s.read_exact(&mut head).await.is_err() {
                return;
            }
            let addr_len = match head[3] {
                1 => 4,
                4 => 16,
                3 => {
                    let mut n = [0u8; 1];
                    if s.read_exact(&mut n).await.is_err() {
                        return;
                    }
                    n[0] as usize
                }
                _ => return,
            };
            let mut rest = vec![0u8; addr_len + 2];
            if s.read_exact(&mut rest).await.is_err() {
                return;
            }
            let reply = match mode {
                SocksMode::Ok => [5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
                SocksMode::Denied => [5, 2, 0, 1, 0, 0, 0, 0, 0, 0],
                SocksMode::HostUnreachable => [5, 4, 0, 1, 0, 0, 0, 0, 0, 0],
                SocksMode::WrongAuth => unreachable!(),
            };
            let _ = s.write_all(&reply).await;
            if matches!(mode, SocksMode::Ok) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn socks_fake(mode: SocksMode) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            tokio::spawn(serve_socks(stream, mode));
        }
    });
    addr
}

struct TlsFake {
    addr: SocketAddr,
    ca_file: tempfile::NamedTempFile,
}

async fn tls_http_fake(mode: HttpMode) -> TlsFake {
    use std::io::Write;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut ca_file = tempfile::NamedTempFile::new().unwrap();
    ca_file.write_all(cert.cert.pem().as_bytes()).unwrap();

    let certs = vec![CertificateDer::from(cert.cert.der().to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { break };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    serve_http(tls, mode).await;
                }
            });
        }
    });
    TlsFake { addr, ca_file }
}

fn tls_profile(fake: &TlsFake) -> ProxyProfile {
    let mut p = profile_addr(ProxyKind::Http, fake.addr);
    p.tls = true;
    p.tls_server_name = Some("localhost".into());
    p.tls_ca_file = Some(fake.ca_file.path().to_path_buf());
    p
}

#[tokio::test]
async fn dns_failure_is_classified_as_dns() {
    // Системный резолвер в CI может ответить не сразу, поэтому NXDOMAIN
    // проверяем через локальный подменный Dialer без обращения к DNS.
    let p = profile(ProxyKind::Http, "bratsk-check-70.invalid", 3128);
    for (kind, message) in [
        (io::ErrorKind::NotFound, "имя не разрешилось"),
        (io::ErrorKind::Other, "failed to lookup address information: Name or service not known"),
    ] {
        let dialer = FailingDialer { kind, message, delay: Duration::ZERO };
        let up = Upstream::new(p.clone(), Arc::new(dialer)).unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), up.probe(&target()))
            .await
            .expect("ошибка DNS не должна зависать")
            .unwrap_err();
        assert_kind(&err, CheckErrorKind::Dns);
        assert!(!err.is_timeout(), "NXDOMAIN не должен считаться таймаутом: {err}");
    }

    // Типизированная ошибка DialError::Dns не должна превращаться в TCP.
    struct DnsDialer;
    impl Dialer for DnsDialer {
        fn dial<'a>(&'a self, _host: &'a str, _port: u16) -> DialFuture<'a> {
            Box::pin(async {
                Err(DialError::Dns {
                    host: "bratsk-check-70.invalid".into(),
                    source: io::Error::new(io::ErrorKind::NotFound, "имя не разрешилось"),
                }
                .into_io())
            })
        }
    }
    let up = Upstream::new(p.clone(), Arc::new(DnsDialer)).unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), up.probe(&target()))
        .await
        .expect("ошибка DNS не должна зависать")
        .unwrap_err();
    assert_kind(&err, CheckErrorKind::Dns);
    assert!(!err.is_timeout(), "DNS NotFound не должен считаться таймаутом: {err}");

    // Реальный DirectDialer тоже относит сбой разрешения имени к DNS.
    // Резолвер CI может задержать ответ до таймаута — это допустимый исход.
    let up = Upstream::new(p, direct(Duration::from_secs(1))).unwrap();
    let err = tokio::time::timeout(Duration::from_secs(5), up.probe(&target()))
        .await
        .expect("проверка с недоступным именем не должна зависать")
        .unwrap_err();
    assert_kind(&err, CheckErrorKind::Dns);
}

#[tokio::test]
async fn tcp_refused_is_classified_as_tcp() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let p = profile_addr(ProxyKind::Http, addr);
    let err = tokio::time::timeout(Duration::from_secs(5), check_failure(p))
        .await
        .expect("отказ TCP должен завершиться быстро");
    assert_kind(&err, CheckErrorKind::Tcp);
    assert!(!err.is_timeout(), "Connection refused не должен считаться таймаутом: {err}");
}

struct FailingDialer {
    kind: io::ErrorKind,
    message: &'static str,
    delay: Duration,
}

impl Dialer for FailingDialer {
    fn dial<'a>(&'a self, _host: &'a str, _port: u16) -> DialFuture<'a> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            Err(io::Error::new(self.kind, self.message))
        })
    }
}

#[tokio::test]
async fn connection_timeout_is_tcp_timeout_and_bounded() {
    let p = profile_addr(ProxyKind::Http, "127.0.0.1:1".parse().unwrap());
    let dialer = FailingDialer {
        kind: io::ErrorKind::TimedOut,
        message: "таймаут TCP-соединения",
        delay: Duration::from_millis(20),
    };
    let up = Upstream::new(p, Arc::new(dialer)).unwrap();
    let started = Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(2), up.probe(&target()))
        .await
        .expect("таймаут подключения не должен зависать")
        .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(2), "слишком долгий таймаут: {:?}", started.elapsed());
    assert_kind(&err, CheckErrorKind::Tcp);
    assert!(err.is_timeout(), "таймаут TCP должен отмечаться признаком таймаута: {err}");
    assert!(err.to_string().to_lowercase().contains("таймаут"), "{err}");
}

#[tokio::test]
async fn hanging_handshake_times_out_and_hides_secret() {
    let addr = http_fake(HttpMode::Hang).await;
    let p = profile_addr(ProxyKind::Http, addr);
    let up = Upstream::new(p, direct(Duration::from_secs(5)))
        .unwrap()
        .with_handshake_timeout(Duration::from_millis(150));
    let started = Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(3), up.probe(&target()))
        .await
        .expect("зависшее рукопожатие должно прерываться по таймауту")
        .unwrap_err();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(100), "таймаут наступил слишком рано: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "таймаут рукопожатия не ограничен: {elapsed:?}");
    assert_kind(&err, CheckErrorKind::Timeout);
    assert!(err.is_timeout(), "таймаут рукопожатия должен отмечаться: {err}");
    let lower = err.to_string().to_lowercase();
    assert!(
        lower.contains("таймаут") || lower.contains("время ожидания") || lower.contains("timeout"),
        "ожидалась ошибка таймаута: {err}"
    );
}

#[tokio::test]
async fn hanging_tls_handshake_times_out_and_is_classified_as_timeout() {
    // TCP-сервер принимает соединение, но не говорит TLS.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let _keep = stream;
                std::future::pending::<()>().await;
            });
        }
    });
    let mut p = profile_addr(ProxyKind::Http, addr);
    p.tls = true;
    p.tls_server_name = Some("localhost".into());
    let up = Upstream::new(p, direct(Duration::from_secs(5)))
        .unwrap()
        .with_handshake_timeout(Duration::from_millis(150));
    let started = Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(3), up.probe(&target()))
        .await
        .expect("TLS-рукопожатие должно прерываться по таймауту")
        .unwrap_err();
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_kind(&err, CheckErrorKind::Timeout);
    assert!(err.is_timeout(), "{err}");
}

#[tokio::test]
async fn authentication_failures_are_classified_for_http_and_socks5() {
    for mode in [HttpMode::AuthRequired, HttpMode::Unauthorized] {
        let http = http_fake(mode).await;
        let err = check_failure(profile_addr(ProxyKind::Http, http)).await;
        assert_kind(&err, CheckErrorKind::Auth);
        assert!(!err.is_timeout(), "{err}");
    }

    let socks = socks_fake(SocksMode::WrongAuth).await;
    let err = check_failure(profile_addr(ProxyKind::Socks5, socks)).await;
    assert_kind(&err, CheckErrorKind::Auth);
    assert!(!err.is_timeout(), "{err}");
}

#[tokio::test]
async fn connect_denied_is_distinct_from_auth_for_http_and_socks5() {
    let http = http_fake(HttpMode::Denied).await;
    let err = check_failure(profile_addr(ProxyKind::Http, http)).await;
    assert_kind(&err, CheckErrorKind::ConnectDenied);
    assert!(err.to_string().to_lowercase().contains("connect"), "{err}");

    for mode in [SocksMode::Denied, SocksMode::HostUnreachable] {
        let socks = socks_fake(mode).await;
        let err = check_failure(profile_addr(ProxyKind::Socks5, socks)).await;
        assert_kind(&err, CheckErrorKind::ConnectDenied);
    }
}

#[tokio::test]
async fn tls_ca_failures_are_classified_as_tls_ca() {
    let fake = tls_http_fake(HttpMode::Ok).await;

    // Сертификат прокси не доверен (CA не задан).
    let mut untrusted = profile_addr(ProxyKind::Http, fake.addr);
    untrusted.tls = true;
    untrusted.tls_server_name = Some("localhost".into());
    let err = check_failure(untrusted).await;
    assert_kind(&err, CheckErrorKind::TlsCa);

    // В профиле указан другой (валидный) CA — сертификат всё равно не доверен.
    use std::io::Write;
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut wrong_ca = tempfile::NamedTempFile::new().unwrap();
    wrong_ca.write_all(other.cert.pem().as_bytes()).unwrap();
    let mut wrong = profile_addr(ProxyKind::Http, fake.addr);
    wrong.tls = true;
    wrong.tls_server_name = Some("localhost".into());
    wrong.tls_ca_file = Some(wrong_ca.path().to_path_buf());
    let err = check_failure(wrong).await;
    assert_kind(&err, CheckErrorKind::TlsCa);

    // Несуществующий и пустой файл CA — тоже класс TLS/CA, а не общий Config.
    let mut missing = profile_addr(ProxyKind::Http, fake.addr);
    missing.tls = true;
    missing.tls_server_name = Some("localhost".into());
    missing.tls_ca_file = Some(std::env::temp_dir().join("bratsk-70-missing-cert.pem"));
    let err = check_failure(missing).await;
    assert_kind(&err, CheckErrorKind::TlsCa);

    let empty_ca = tempfile::NamedTempFile::new().unwrap();
    let mut empty = profile_addr(ProxyKind::Http, fake.addr);
    empty.tls = true;
    empty.tls_server_name = Some("localhost".into());
    empty.tls_ca_file = Some(empty_ca.path().to_path_buf());
    let err = check_failure(empty).await;
    assert_kind(&err, CheckErrorKind::TlsCa);
}

#[tokio::test]
async fn echoed_credentials_are_redacted_but_auth_class_remains() {
    let http = http_fake(HttpMode::EchoAuth).await;
    let err = check_failure(profile_addr(ProxyKind::Http, http)).await;
    assert_kind(&err, CheckErrorKind::Auth);
    let text = err.to_string();
    assert!(!text.contains(USER), "логин из эха попал в ошибку: {text}");
    assert!(!text.contains(SECRET), "пароль из эха попал в ошибку: {text}");
    assert!(!text.contains(BASIC_TOKEN), "Basic-токен из эха попал в ошибку: {text}");
}

#[tokio::test]
async fn successful_checks_return_latency_for_http_socks5_and_tls() {
    let http = http_fake(HttpMode::Ok).await;
    let d = tokio::time::timeout(
        Duration::from_secs(5),
        Upstream::new(profile_addr(ProxyKind::Http, http), direct(Duration::from_secs(3)))
            .unwrap()
            .probe(&target()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(d <= Duration::from_secs(5));

    let socks = socks_fake(SocksMode::Ok).await;
    let d = tokio::time::timeout(
        Duration::from_secs(5),
        Upstream::new(profile_addr(ProxyKind::Socks5, socks), direct(Duration::from_secs(3)))
            .unwrap()
            .probe(&target()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(d <= Duration::from_secs(5));

    let fake = tls_http_fake(HttpMode::Ok).await;
    let d = tokio::time::timeout(
        Duration::from_secs(5),
        Upstream::new(tls_profile(&fake), direct(Duration::from_secs(3))).unwrap().probe(&target()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(d <= Duration::from_secs(5));
}
