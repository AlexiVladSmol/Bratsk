mod common;

use std::sync::Arc;

use bratsk_core::dialer::DirectDialer;
use bratsk_core::{Error, ProxyKind, ProxyProfile, TargetAddr, Upstream};
use common::*;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

fn profile(kind: ProxyKind, addr: std::net::SocketAddr, auth: Option<(&str, &str)>) -> ProxyProfile {
    ProxyProfile {
        name: "test".into(),
        kind,
        host: addr.ip().to_string(),
        port: addr.port(),
        username: auth.map(|a| a.0.to_string()),
        password: auth.map(|a| a.1.to_string()),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn up(p: ProxyProfile) -> Upstream {
    Upstream::new(p, Arc::new(DirectDialer::default())).unwrap()
}

#[tokio::test]
async fn http_connect_with_auth() {
    let echo = echo_server(None).await;
    let proxy = http_proxy(HttpProxyOpts { require_auth: true, ..Default::default() }).await;
    let u = up(profile(ProxyKind::Http, proxy, Some((USER, PASS))));
    let mut s = u.connect(&TargetAddr::Ip(echo)).await.unwrap();
    assert_echo(&mut s, b"privet").await;
}

#[tokio::test]
async fn http_connect_wrong_password() {
    let proxy = http_proxy(HttpProxyOpts { require_auth: true, ..Default::default() }).await;
    let u = up(profile(ProxyKind::Http, proxy, Some((USER, "bad"))));
    let err = u.connect(&TargetAddr::parse("example.com:443", None).unwrap()).await.err().unwrap();
    assert!(matches!(err, Error::ProxyAuth(_)), "{err}");
}

#[tokio::test]
async fn http_connect_forbidden_port() {
    let proxy = http_proxy(HttpProxyOpts::default()).await;
    let u = up(profile(ProxyKind::Http, proxy, None));
    let err = u.connect(&TargetAddr::parse("mail.example.com:25", None).unwrap()).await.err().unwrap();
    assert!(matches!(err, Error::ProxyDenied(_)), "{err}");
}

#[tokio::test]
async fn http_connect_banner_in_same_segment() {
    // Сервер «говорит первым» (SSH), баннер приходит вместе с 200 — не должен потеряться.
    let echo = echo_server(Some(b"SSH-2.0-Test\r\n")).await;
    let proxy = http_proxy(HttpProxyOpts { coalesce_banner: true, ..Default::default() }).await;
    let u = up(profile(ProxyKind::Http, proxy, None));
    let mut s = u.connect(&TargetAddr::Ip(echo)).await.unwrap();
    let mut b = [0u8; 14];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"SSH-2.0-Test\r\n");
    assert_echo(&mut s, b"after-banner").await;
}

#[tokio::test]
async fn socks5_with_auth_and_domain() {
    let echo = echo_server(None).await;
    let proxy = socks5_proxy(true).await;
    let u = up(profile(ProxyKind::Socks5, proxy, Some((USER, PASS))));
    let target = TargetAddr::Domain("localhost".into(), echo.port());
    let mut s = u.connect(&target).await.unwrap();
    assert_echo(&mut s, b"socks-ok").await;
}

#[tokio::test]
async fn socks5_no_auth() {
    let echo = echo_server(None).await;
    let proxy = socks5_proxy(false).await;
    let u = up(profile(ProxyKind::Socks5, proxy, None));
    let mut s = u.connect(&TargetAddr::Ip(echo)).await.unwrap();
    assert_echo(&mut s, b"x").await;
}

#[tokio::test]
async fn socks5_wrong_password() {
    let proxy = socks5_proxy(true).await;
    let u = up(profile(ProxyKind::Socks5, proxy, Some((USER, "bad"))));
    let err = u.connect(&TargetAddr::parse("example.com:443", None).unwrap()).await.err().unwrap();
    assert!(matches!(err, Error::ProxyAuth(_)), "{err}");
}

#[tokio::test]
async fn socks5_auth_required_but_missing() {
    let proxy = socks5_proxy(true).await;
    let u = up(profile(ProxyKind::Socks5, proxy, None));
    let err = u.connect(&TargetAddr::parse("example.com:443", None).unwrap()).await.err().unwrap();
    assert!(matches!(err, Error::ProxyAuth(_)), "{err}");
}

#[tokio::test]
async fn socks5_target_refused() {
    // Закрытый порт: сервер отвечает кодом 5.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let proxy = socks5_proxy(false).await;
    let u = up(profile(ProxyKind::Socks5, proxy, None));
    let err = u.connect(&TargetAddr::Ip(dead)).await.err().unwrap();
    assert!(matches!(err, Error::ProxyDenied(_)), "{err}");
}

#[tokio::test]
async fn proxy_unreachable() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let u = up(profile(ProxyKind::Http, dead, None));
    let err = u.connect(&TargetAddr::parse("example.com:443", None).unwrap()).await.err().unwrap();
    assert!(matches!(err, Error::ProxyUnreachable { .. }), "{err}");
}

// ---------- TLS до прокси ----------

struct TlsProxy {
    addr: std::net::SocketAddr,
    ca_file: tempfile::NamedTempFile,
}

async fn tls_http_proxy() -> TlsProxy {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::Write;

    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut ca_file = tempfile::NamedTempFile::new().unwrap();
    ca_file.write_all(ck.cert.pem().as_bytes()).unwrap();

    let certs = vec![CertificateDer::from(ck.cert.der().to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (c, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(c).await {
                    handle_http_proxy(tls, HttpProxyOpts { require_auth: true, ..Default::default() }).await;
                }
            });
        }
    });
    TlsProxy { addr, ca_file }
}

#[tokio::test]
async fn http_connect_over_tls() {
    let echo = echo_server(None).await;
    let tp = tls_http_proxy().await;
    let mut p = profile(ProxyKind::Http, tp.addr, Some((USER, PASS)));
    p.tls = true;
    p.tls_server_name = Some("localhost".into());
    p.tls_ca_file = Some(tp.ca_file.path().to_path_buf());
    assert!(p.security_warning().is_none());
    let mut s = up(p).connect(&TargetAddr::Ip(echo)).await.unwrap();
    assert_echo(&mut s, b"encrypted").await;
}

#[tokio::test]
async fn tls_untrusted_certificate_rejected() {
    let tp = tls_http_proxy().await;
    let mut p = profile(ProxyKind::Http, tp.addr, Some((USER, PASS)));
    p.tls = true;
    p.tls_server_name = Some("localhost".into());
    // Без нашего CA самоподписанный сертификат не должен приниматься.
    let err = up(p).connect(&TargetAddr::parse("example.com:443", None).unwrap()).await.err().unwrap();
    assert!(matches!(err, Error::Tls(_)), "{err}");
}
