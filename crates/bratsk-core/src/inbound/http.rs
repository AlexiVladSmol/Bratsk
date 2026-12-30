//! Серверная часть HTTP-прокси для локальных приложений.
//!
//! * `CONNECT host:port` — туннель через upstream.
//! * Обычный запрос (`GET http://host/path`) — одна пара запрос/ответ на
//!   соединение (`Connection: close`). В HTTP-прокси уходит как есть, с
//!   добавленным `Proxy-Authorization` (так Squid пускает порт 80, не требуя
//!   CONNECT на него); через SOCKS5 — туннель до host:80 и origin-form путь.

use std::fmt::Write as _;
use std::net::SocketAddr;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::info;

use super::{log_closed, CLIENT_HANDSHAKE_TIMEOUT};
use crate::config::ProxyKind;
use crate::error::{Error, Result};
use crate::httputil::{is_hop_header, read_head, ReadHeadError};
use crate::relay::{relay_tunnel_with_stats_split, relay_with_stats, write_all_up, Stats};
use crate::target::TargetAddr;
use crate::upstream::Upstream;

const MAX_HEAD: usize = 64 * 1024;
/// Максимум полей заголовка в запросе локального клиента.
const MAX_HEADER_FIELDS: usize = 128;

pub(super) async fn serve(mut c: TcpStream, peer: SocketAddr, up: &Upstream, stats: &Stats) -> Result<()> {
    let (head, rest) = match tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, read_head(&mut c, MAX_HEAD)).await
    {
        Ok(Ok(v)) => v,
        Ok(Err(ReadHeadError::TooLong { limit })) => {
            respond(
                &mut c,
                431,
                "Request Header Fields Too Large",
                &format!("HTTP-заголовок длиннее {limit} байт"),
            )
            .await;
            return Err(Error::Protocol(format!("HTTP-заголовок длиннее {limit} байт")));
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(Error::Timeout("HTTP-запрос от клиента")),
    };

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_FIELDS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            respond(&mut c, 400, "Bad Request", "неполный HTTP-запрос").await;
            return Err(Error::Protocol("неполный HTTP-запрос от клиента".into()));
        }
        Err(httparse::Error::TooManyHeaders) => {
            respond(
                &mut c,
                400,
                "Bad Request",
                &format!("HTTP-запрос содержит больше {MAX_HEADER_FIELDS} полей заголовка"),
            )
            .await;
            return Err(Error::Protocol(format!(
                "HTTP-запрос от клиента содержит больше {MAX_HEADER_FIELDS} полей заголовка"
            )));
        }
        Err(e) => {
            respond(&mut c, 400, "Bad Request", "некорректный HTTP-запрос").await;
            return Err(Error::Protocol(format!("некорректный HTTP-запрос от клиента: {e}")));
        }
    }
    let method = req.method.unwrap_or_default().to_string();
    let path = req.path.unwrap_or_default().to_string();

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = match TargetAddr::parse(&path, Some(443)) {
            Ok(t) => t,
            Err(e) => {
                respond(&mut c, 400, "Bad Request", &e.to_string()).await;
                return Err(e);
            }
        };
        let mut server = match up.connect(&target).await {
            Ok(s) => s,
            Err(e) => {
                respond(&mut c, 502, "Bad Gateway", &e.to_string()).await;
                return Err(e);
            }
        };
        c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        info!("{peer} → {target} [CONNECT] через «{}»", up.profile().name);
        let mut client = crate::stream::Prefixed::new(rest, c);
        let (u, d) = relay_tunnel_with_stats_split(
            &mut client,
            &mut server,
            stats,
            up.profile().effective_tls_split(),
        )
        .await?;
        log_closed(peer, &target, u, d);
        return Ok(());
    }

    // Обычный HTTP-запрос в absolute-form.
    let Some((target, origin)) = parse_absolute(&path) else {
        respond(&mut c, 400, "Bad Request", "ожидается запрос вида GET http://host/path").await;
        return Err(Error::Protocol(format!("{method} {path}: не absolute-form URI")));
    };

    let version = req.version.unwrap_or(1);
    let via_http = up.profile().kind == ProxyKind::Http;
    let request_target = if via_http { path.as_str() } else { origin.as_str() };
    let mut out = format!("{method} {request_target} HTTP/1.{version}\r\n");
    let mut has_host = false;
    for h in req.headers.iter() {
        if is_hop_header(h.name) {
            continue;
        }
        has_host |= h.name.eq_ignore_ascii_case("host");
        let _ = write!(out, "{}: {}\r\n", h.name, String::from_utf8_lossy(h.value));
    }
    if !has_host {
        let _ = write!(out, "Host: {}\r\n", host_header(&target));
    }
    if via_http {
        if let Some(auth) = up.proxy_authorization() {
            let _ = write!(out, "Proxy-Authorization: {auth}\r\n");
        }
    }
    out.push_str("Connection: close\r\n\r\n");

    let server = if via_http { up.open_raw().await } else { up.connect(&target).await };
    let mut server = match server {
        Ok(s) => s,
        Err(e) => {
            respond(&mut c, 502, "Bad Gateway", &e.to_string()).await;
            return Err(e);
        }
    };
    write_all_up(&mut server, out.as_bytes(), stats).await?;
    write_all_up(&mut server, &rest, stats).await?;
    info!("{peer} → {target} [{method} http] через «{}»", up.profile().name);
    let (u, d) = relay_with_stats(&mut c, &mut server, stats).await?;
    let up_bytes = u + out.len() as u64 + rest.len() as u64;
    log_closed(peer, &target, up_bytes, d);
    Ok(())
}

/// `http://user@host:port/p?q` → (host:port, "/p?q").
fn parse_absolute(uri: &str) -> Option<(TargetAddr, String)> {
    let scheme_end = uri.find("://")?;
    if !uri[..scheme_end].eq_ignore_ascii_case("http") {
        return None;
    }
    let rest = &uri[scheme_end + 3..];
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split];
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let mut origin = rest[split..].split('#').next().unwrap_or("").to_string();
    if !origin.starts_with('/') {
        origin.insert(0, '/');
    }
    let target = TargetAddr::parse(authority, Some(80)).ok()?;
    Some((target, origin))
}

fn host_header(t: &TargetAddr) -> String {
    if t.port() == 80 {
        t.host()
    } else {
        t.to_string()
    }
}

async fn respond(c: &mut TcpStream, code: u16, reason: &str, msg: &str) {
    let body = format!("Bratsk: {msg}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = c.write_all(resp.as_bytes()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_uri() {
        let (t, p) = parse_absolute("http://Example.com/a/b?x=1#frag").unwrap();
        assert_eq!(t.to_string(), "example.com:80");
        assert_eq!(p, "/a/b?x=1");
        let (t, p) = parse_absolute("http://u:pw@10.0.0.1:8080?q").unwrap();
        assert_eq!(t.to_string(), "10.0.0.1:8080");
        assert_eq!(p, "/?q");
        assert!(parse_absolute("/relative").is_none());
        assert!(parse_absolute("ftp://x/").is_none());
    }
}
