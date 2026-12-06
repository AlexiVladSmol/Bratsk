//! Тестовые «серверы»: эхо, HTTP CONNECT прокси, SOCKS5 прокси.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const USER: &str = "ivan";
pub const PASS: &str = "s3cret";

/// Эхо-сервер; если `banner` задан — сразу шлёт его (как SSH/SMTP).
pub async fn echo_server(banner: Option<&'static [u8]>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                if let Some(b) = banner {
                    s.write_all(b).await.unwrap();
                }
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap() == 0 {
            break;
        }
        buf.push(b[0]);
    }
    String::from_utf8(buf).unwrap()
}

#[derive(Clone, Default)]
pub struct HttpProxyOpts {
    pub require_auth: bool,
    /// Склеить «200» и первые байты от сервера в одну запись.
    pub coalesce_banner: bool,
    /// Ответ на обычные (не CONNECT) запросы; сюда же пишется полученный заголовок.
    pub seen_heads: Arc<Mutex<Vec<String>>>,
}

pub async fn handle_http_proxy<S: AsyncRead + AsyncWrite + Unpin>(mut c: S, o: HttpProxyOpts) {
    let head = read_head(&mut c).await;
    o.seen_heads.lock().unwrap().push(head.clone());
    let expected = format!("Proxy-Authorization: Basic {}", b64(&format!("{USER}:{PASS}")));
    if o.require_auth && !head.contains(&expected) {
        c.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        return;
    }
    let first = head.lines().next().unwrap().to_string();
    let mut parts = first.split(' ');
    let method = parts.next().unwrap();
    let target = parts.next().unwrap().to_string();
    if method != "CONNECT" {
        let body = "ok";
        let _ = c
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await;
        return;
    }
    if target.ends_with(":25") {
        c.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await.unwrap();
        return;
    }
    let mut s = TcpStream::connect(&target).await.unwrap();
    if o.coalesce_banner {
        let mut b = [0u8; 64];
        let n = s.read(&mut b).await.unwrap();
        let mut out = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
        out.extend_from_slice(&b[..n]);
        c.write_all(&out).await.unwrap();
    } else {
        c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
    }
    let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
}

pub async fn http_proxy(o: HttpProxyOpts) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (c, _) = l.accept().await.unwrap();
            tokio::spawn(handle_http_proxy(c, o.clone()));
        }
    });
    addr
}

pub async fn socks5_proxy(require_auth: bool) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (c, _) = l.accept().await.unwrap();
            tokio::spawn(handle_socks5(c, require_auth));
        }
    });
    addr
}

async fn handle_socks5(mut c: TcpStream, require_auth: bool) {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await.unwrap();
    let mut m = vec![0u8; h[1] as usize];
    c.read_exact(&mut m).await.unwrap();
    if require_auth {
        if !m.contains(&2) {
            c.write_all(&[5, 0xFF]).await.unwrap();
            return;
        }
        c.write_all(&[5, 2]).await.unwrap();
        let ver = c.read_u8().await.unwrap();
        assert_eq!(ver, 1);
        let ul = c.read_u8().await.unwrap() as usize;
        let mut u = vec![0u8; ul];
        c.read_exact(&mut u).await.unwrap();
        let pl = c.read_u8().await.unwrap() as usize;
        let mut p = vec![0u8; pl];
        c.read_exact(&mut p).await.unwrap();
        if u != USER.as_bytes() || p != PASS.as_bytes() {
            c.write_all(&[1, 1]).await.unwrap();
            return;
        }
        c.write_all(&[1, 0]).await.unwrap();
    } else {
        c.write_all(&[5, 0]).await.unwrap();
    }
    let mut r = [0u8; 4];
    c.read_exact(&mut r).await.unwrap();
    let host = match r[3] {
        1 => {
            let mut b = [0u8; 4];
            c.read_exact(&mut b).await.unwrap();
            std::net::Ipv4Addr::from(b).to_string()
        }
        3 => {
            let n = c.read_u8().await.unwrap() as usize;
            let mut b = vec![0u8; n];
            c.read_exact(&mut b).await.unwrap();
            String::from_utf8(b).unwrap()
        }
        _ => panic!("atyp"),
    };
    let port = c.read_u16().await.unwrap();
    match TcpStream::connect((host.as_str(), port)).await {
        Ok(mut s) => {
            // BND.ADDR как домен — проверяем, что клиент корректно его дочитывает.
            c.write_all(&[5, 0, 0, 3, 4, b'b', b'n', b'd', b'x', 0, 1]).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
        }
        Err(_) => {
            c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        }
    }
}

pub fn b64(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// Проверка «эхо»: пишем строку, читаем её обратно.
pub async fn assert_echo<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(s: &mut S, msg: &[u8]) {
    s.write_all(msg).await.unwrap();
    let mut got = vec![0u8; msg.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(got, msg);
}
