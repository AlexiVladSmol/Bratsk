//! Сквозные тесты: приложение → локальный прокси Bratsk → upstream → сервер.
mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::LocalProxy;
use bratsk_core::{ProxyKind, ProxyProfile, Upstream};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

fn profile(kind: ProxyKind, addr: SocketAddr) -> ProxyProfile {
    ProxyProfile {
        name: "test".into(),
        kind,
        host: addr.ip().to_string(),
        port: addr.port(),
        username: Some(USER.into()),
        password: Some(PASS.into()),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

async fn start_local(p: ProxyProfile) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let up = Arc::new(Upstream::new(p, Arc::new(DirectDialer::default())).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let token = CancellationToken::new();
    let t = token.clone();
    let h = tokio::spawn(async move {
        LocalProxy::new(up).serve(l, t).await.unwrap();
    });
    (addr, token, h)
}

async fn read_until_head_end(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).await.unwrap(), 1);
        buf.push(b[0]);
    }
    String::from_utf8(buf).unwrap()
}

#[tokio::test]
async fn local_http_connect_via_socks5_upstream() {
    let echo = echo_server(None).await;
    let (local, _t, _) = start_local(profile(ProxyKind::Socks5, socks5_proxy(true).await)).await;

    let mut c = TcpStream::connect(local).await.unwrap();
    c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
    let head = read_until_head_end(&mut c).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_echo(&mut c, b"through-local-proxy").await;
}

#[tokio::test]
async fn local_socks5_via_http_upstream() {
    let echo = echo_server(None).await;
    let proxy = http_proxy(HttpProxyOpts { require_auth: true, ..Default::default() }).await;
    let (local, _t, _) = start_local(profile(ProxyKind::Http, proxy)).await;

    let mut c = TcpStream::connect(local).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    c.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);
    let mut req = vec![5, 1, 0, 3, 9];
    req.extend_from_slice(b"localhost");
    req.extend_from_slice(&echo.port().to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "SOCKS5 reply {rep:?}");
    assert_echo(&mut c, b"socks-in-http-out").await;
}

#[tokio::test]
async fn local_plain_http_forwarded_to_http_proxy_with_auth() {
    let opts = HttpProxyOpts { require_auth: true, ..Default::default() };
    let seen = opts.seen_heads.clone();
    let proxy = http_proxy(opts).await;
    let (local, _t, _) = start_local(profile(ProxyKind::Http, proxy)).await;

    let mut c = TcpStream::connect(local).await.unwrap();
    c.write_all(
        b"GET http://example.com/page?x=1 HTTP/1.1\r\nHost: example.com\r\n\
          Proxy-Connection: keep-alive\r\nUser-Agent: t\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp = String::new();
    c.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("ok"));

    let head = seen.lock().unwrap()[0].clone();
    assert!(head.starts_with("GET http://example.com/page?x=1 HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("Proxy-Authorization: Basic "));
    assert!(head.contains("Connection: close"));
    assert!(!head.contains("Proxy-Connection"));
    assert!(head.contains("User-Agent: t"));
}

#[tokio::test]
async fn local_upstream_error_reported_as_502() {
    let proxy = http_proxy(HttpProxyOpts { require_auth: true, ..Default::default() }).await;
    let mut p = profile(ProxyKind::Http, proxy);
    p.password = Some("wrong".into());
    let (local, _t, _) = start_local(p).await;

    let mut c = TcpStream::connect(local).await.unwrap();
    c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n").await.unwrap();
    let mut resp = String::new();
    c.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains("аутентификац"), "{resp}");
}

#[tokio::test]
async fn stop_closes_active_connections() {
    let echo = echo_server(None).await;
    let (local, token, handle) = start_local(profile(ProxyKind::Socks5, socks5_proxy(true).await)).await;

    let mut c = TcpStream::connect(local).await.unwrap();
    c.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    read_until_head_end(&mut c).await;
    assert_echo(&mut c, b"alive").await;

    token.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), handle).await.unwrap().unwrap();
    // Соединение должно быть закрыто нашей стороной.
    let mut b = [0u8; 1];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), c.read(&mut b)).await.unwrap();
    assert!(matches!(n, Ok(0) | Err(_)));
    // И порт больше не слушается.
    assert!(TcpStream::connect(local).await.is_err());
}

async fn tunnel(local: SocketAddr, target: SocketAddr, socks: bool) -> TcpStream {
    let mut stream = TcpStream::connect(local).await.unwrap();
    if socks {
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
    } else {
        stream.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        assert!(read_until_head_end(&mut stream).await.starts_with("HTTP/1.1 200"));
    }
    stream
}

#[tokio::test]
async fn tls_video_ranges_through_both_proxy_protocols() {
    use bratsk_core::stream::Prefixed;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    const HOST: &str = "video.example.test";
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let cert = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[version]).unwrap().with_no_client_auth()
                .with_single_cert(vec![cert.cert.der().clone()], PrivateKeyDer::Pkcs8(
                    PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()))).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let client = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version]).unwrap().with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            for kind in [ProxyKind::Http, ProxyKind::Socks5] {
                let upstream = match kind {
                    ProxyKind::Http => http_proxy(HttpProxyOpts { require_auth: true, ..Default::default() }).await,
                    ProxyKind::Socks5 => socks5_proxy(true).await,
                };
                let (local, token, proxy_task) = start_local(profile(kind, upstream)).await;
                for socks in [false, true] {
                    // Three successive video connections, three range requests per connection.
                    for video in 0..3 {
                        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let target = listener.local_addr().unwrap();
                        let acceptor = acceptor.clone();
                        let origin = tokio::spawn(async move {
                            let (mut tcp, _) = listener.accept().await.unwrap();
                            let mut records = Vec::new();
                            for _ in 0..2 {
                                let mut head = [0; 5];
                                tcp.read_exact(&mut head).await.unwrap();
                                assert_eq!(head[0], 0x16);
                                let mut data = vec![0; u16::from_be_bytes([head[3],head[4]]) as usize];
                                tcp.read_exact(&mut data).await.unwrap();
                                // Model a path that rejects an intact SNI in a single TLS record.
                                assert!(!data.windows(HOST.len()).any(|s| s == HOST.as_bytes()), "unsplit SNI reached origin");
                                records.extend_from_slice(&head);
                                records.extend_from_slice(&data);
                            }
                            let mut tls = acceptor.accept(Prefixed::new(records, tcp)).await.unwrap();
                            for chunk in 0..3 {
                                let mut head = Vec::new();
                                while !head.ends_with(b"\r\n\r\n") {
                                    head.push(tls.read_u8().await.unwrap());
                                }
                                let start = chunk * 524288;
                                let expected = format!("Range: bytes={start}-{}", start + 524287);
                                let text = String::from_utf8(head).unwrap();
                                assert!(text.contains(&expected));
                                assert!(text.starts_with(&format!("GET /video/{video} ")));
                                tls.write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: 524288\r\nContent-Range: bytes {start}-{}/1572864\r\n\r\n", start+524287).as_bytes()).await.unwrap();
                                tls.write_all(&vec![(video * 3 + chunk) as u8;524288]).await.unwrap();
                                tls.flush().await.unwrap();
                            }
                            tls.shutdown().await.unwrap();
                        });
                        let tcp = tunnel(local, target, socks).await;
                        let mut tls = connector.connect(ServerName::try_from(HOST).unwrap(), tcp).await.unwrap();
                        for chunk in 0..3 {
                            let start = chunk * 524288;
                            tls.write_all(format!("GET /video/{video} HTTP/1.1\r\nHost: {HOST}\r\nRange: bytes={start}-{}\r\n\r\n",start+524287).as_bytes()).await.unwrap();
                            tls.flush().await.unwrap();
                            let mut head = Vec::new();
                            while !head.ends_with(b"\r\n\r\n") { head.push(tls.read_u8().await.unwrap()); }
                            assert!(head.starts_with(b"HTTP/1.1 206"));
                            let mut bytes = vec![0;524288];
                            tls.read_exact(&mut bytes).await.unwrap();
                            assert!(bytes.iter().all(|b| *b == (video * 3 + chunk) as u8));
                        }
                        tls.shutdown().await.unwrap();
                        origin.await.unwrap();
                    }
                }
                token.cancel();
                proxy_task.await.unwrap();
            }
        }
    }).await.unwrap();
}

#[tokio::test]
async fn tunnel_preserves_server_first_and_half_close() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"SSH-banner").await.unwrap();
            let mut request = Vec::new();
            s.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"client-data");
            s.write_all(b"last-response").await.unwrap();
        });
        let upstream = http_proxy(HttpProxyOpts::default()).await;
        let (local, token, task) = start_local(profile(ProxyKind::Http, upstream)).await;
        let mut c = tunnel(local, target, false).await;
        let mut banner = [0; 10];
        c.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-banner");
        c.write_all(b"client-data").await.unwrap();
        c.shutdown().await.unwrap();
        let mut tail = Vec::new();
        c.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"last-response");
        origin.await.unwrap();
        token.cancel();
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pipelined_connect_data_is_preserved() {
    let echo = echo_server(None).await;
    let upstream = http_proxy(HttpProxyOpts::default()).await;
    let (local, token, task) = start_local(profile(ProxyKind::Http, upstream)).await;
    let mut c = TcpStream::connect(local).await.unwrap();
    c.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\npipelined-data").as_bytes()).await.unwrap();
    assert!(read_until_head_end(&mut c).await.starts_with("HTTP/1.1 200"));
    let mut received = [0; 14];
    tokio::time::timeout(std::time::Duration::from_secs(3), c.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"pipelined-data");
    token.cancel();
    task.await.unwrap();
}
