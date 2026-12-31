//! Серверная часть HTTP-прокси для локальных приложений.
//!
//! * `CONNECT host:port` — туннель через upstream.
//! * Обычный запрос (`GET http://host/path`) — одна пара запрос/ответ на
//!   соединение (`Connection: close`). Служебные поля и имена из `Connection`
//!   удаляются, а адрес в запросе очищается от данных пользователя и фрагмента.
//!   В HTTP-прокси уходит в absolute-form с добавленным `Proxy-Authorization`
//!   (так Squid пускает порт 80, не требуя CONNECT на него); через SOCKS5 —
//!   туннель до host:80 и origin-form путь. Тело с `Content-Length` или
//!   `chunked` (только HTTP/1.1) передаётся без перекодирования, остальные
//!   `Transfer-Encoding` отклоняются явно.

use std::net::SocketAddr;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::info;

use super::{log_closed, CLIENT_HANDSHAKE_TIMEOUT};
use crate::config::ProxyKind;
use crate::error::{Error, Result};
use crate::httputil::{
    connection_options, is_connection_option, is_hop_header, read_head, trim_ows, ReadHeadError,
};
use crate::relay::{relay_tunnel_with_stats_split, relay_with_stats_detailed, write_all_up, Stats};
use crate::target::TargetAddr;
use crate::upstream::Upstream;

const MAX_HEAD: usize = 64 * 1024;
/// Максимум полей заголовка в запросе локального клиента.
const MAX_HEADER_FIELDS: usize = 128;

/// Режим передачи тела запроса, который поддерживает локальный HTTP-прокси.
enum TransferEncoding {
    /// Тела нет или оно ограничено Content-Length.
    None,
    /// Единственное кодирование chunked: передаём тело без перекодирования.
    Chunked,
    /// Кодирование, которое прокси не поддерживает.
    Unsupported,
    /// Некорректный или противоречивый список кодирований.
    Malformed,
}

fn classify_transfer_encoding(headers: &[httparse::Header<'_>]) -> TransferEncoding {
    let mut seen = false;
    let mut chunked = 0usize;
    let mut unsupported = false;
    let mut malformed = false;
    for h in headers {
        if !h.name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        seen = true;
        for raw in h.value.split(|b| *b == b',') {
            let token = trim_ows(raw);
            let (coding, has_params) = match token.iter().position(|b| *b == b';') {
                Some(i) => (trim_ows(&token[..i]), true),
                None => (token, false),
            };
            if coding.is_empty() {
                malformed = true;
            } else if coding.eq_ignore_ascii_case(b"chunked") {
                if has_params {
                    malformed = true;
                } else {
                    chunked += 1;
                }
            } else {
                unsupported = true;
            }
        }
    }
    if !seen {
        TransferEncoding::None
    } else if unsupported {
        TransferEncoding::Unsupported
    } else if malformed || chunked != 1 {
        TransferEncoding::Malformed
    } else {
        TransferEncoding::Chunked
    }
}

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
        if path.contains('@') || path.contains('#') {
            respond(&mut c, 400, "Bad Request", "некорректный адрес назначения").await;
            return Err(Error::Protocol("некорректный адрес назначения в CONNECT".into()));
        }
        let target = match TargetAddr::parse(&path, Some(443)) {
            Ok(t) => t,
            Err(_) => {
                respond(&mut c, 400, "Bad Request", "некорректный адрес назначения").await;
                return Err(Error::Protocol("некорректный адрес назначения в CONNECT".into()));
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
        return Err(Error::Protocol(format!("{method}: ожидается запрос в absolute-form URI")));
    };

    // Имена из всех Connection удаляем, но не даём им затронуть границы тела.
    let conn_options = connection_options(req.headers);
    if conn_options
        .iter()
        .any(|o| o.eq_ignore_ascii_case(b"content-length") || o.eq_ignore_ascii_case(b"transfer-encoding"))
    {
        respond(&mut c, 400, "Bad Request", "Connection указывает поле границ тела").await;
        return Err(Error::Protocol("Connection указывает поле границ тела запроса".into()));
    }

    let version = req.version.unwrap_or(1);
    let has_content_length = req.headers.iter().any(|h| h.name.eq_ignore_ascii_case("content-length"));
    match classify_transfer_encoding(req.headers) {
        TransferEncoding::Unsupported => {
            respond(&mut c, 501, "Not Implemented", "неподдерживаемый режим передачи тела").await;
            return Err(Error::Protocol("неподдерживаемый режим передачи тела запроса".into()));
        }
        TransferEncoding::Malformed => {
            respond(&mut c, 400, "Bad Request", "некорректный Transfer-Encoding").await;
            return Err(Error::Protocol("некорректный Transfer-Encoding в запросе".into()));
        }
        TransferEncoding::Chunked if version == 0 => {
            respond(&mut c, 400, "Bad Request", "Transfer-Encoding: chunked не поддерживается в HTTP/1.0")
                .await;
            return Err(Error::Protocol("Transfer-Encoding: chunked не поддерживается в HTTP/1.0".into()));
        }
        TransferEncoding::Chunked if has_content_length => {
            respond(&mut c, 400, "Bad Request", "запрос содержит и Transfer-Encoding, и Content-Length")
                .await;
            return Err(Error::Protocol("запрос содержит и Transfer-Encoding, и Content-Length".into()));
        }
        TransferEncoding::None | TransferEncoding::Chunked => {}
    }

    let via_http = up.profile().kind == ProxyKind::Http;
    let target_uri = format!("http://{}{}", host_header(&target), origin);
    let request_target = if via_http { target_uri.as_str() } else { origin.as_str() };
    let mut out = format!("{method} {request_target} HTTP/1.{version}\r\n").into_bytes();
    let mut has_host = false;
    for h in req.headers.iter() {
        if is_hop_header(h.name) || is_connection_option(h.name, &conn_options) {
            continue;
        }
        has_host |= h.name.eq_ignore_ascii_case("host");
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value);
        out.extend_from_slice(b"\r\n");
    }
    if !has_host {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(host_header(&target).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if via_http {
        if let Some(auth) = up.proxy_authorization() {
            out.extend_from_slice(b"Proxy-Authorization: ");
            out.extend_from_slice(auth.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");

    let server = if via_http { up.open_raw().await } else { up.connect(&target).await };
    let mut server = match server {
        Ok(s) => s,
        Err(e) => {
            respond(&mut c, 502, "Bad Gateway", &e.to_string()).await;
            return Err(e);
        }
    };
    let (out_written, result) = write_all_up(&mut server, &out, stats).await;
    if let Err(e) = result {
        log_closed(peer, &target, out_written, 0);
        return Err(e.into());
    }
    let (rest_written, result) = write_all_up(&mut server, &rest, stats).await;
    if let Err(e) = result {
        log_closed(peer, &target, out_written + rest_written, 0);
        return Err(e.into());
    }
    info!("{peer} → {target} [{method} http] через «{}»", up.profile().name);
    let (u, d, result) = relay_with_stats_detailed(&mut c, &mut server, stats).await;
    let up_bytes = out_written + rest_written + u;
    log_closed(peer, &target, up_bytes, d);
    result?;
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
