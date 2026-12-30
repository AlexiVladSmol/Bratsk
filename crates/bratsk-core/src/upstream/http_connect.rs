use base64::Engine;
use tokio::io::AsyncWriteExt;

use crate::error::{Error, Result};
use crate::httputil::read_head;
use crate::stream::{with_prefix, BoxStream};
use crate::target::TargetAddr;

/// Максимум заголовка ответа HTTP-прокси вместе с `\r\n\r\n`.
const MAX_HEAD: usize = 16 * 1024;
/// Максимум полей заголовка в ответе HTTP-прокси.
const MAX_HEADER_FIELDS: usize = 64;

pub(crate) fn basic_auth(user: &str, pass: &str) -> String {
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {token}")
}

/// `CONNECT host:port` к HTTP-прокси.
pub(super) async fn handshake(
    mut s: BoxStream,
    target: &TargetAddr,
    creds: Option<(&str, &str)>,
) -> Result<BoxStream> {
    let authority = target.to_string();
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((u, p)) = creds {
        req.push_str(&format!("Proxy-Authorization: {}\r\n", basic_auth(u, p)));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;

    let (head, rest) = read_head(&mut s, MAX_HEAD).await?;
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_FIELDS];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err(Error::Protocol("неполный ответ HTTP-прокси".into()));
        }
        Err(httparse::Error::TooManyHeaders) => {
            return Err(Error::Protocol(format!(
                "ответ HTTP-прокси содержит больше {MAX_HEADER_FIELDS} полей заголовка"
            )));
        }
        Err(e) => {
            return Err(Error::Protocol(format!("некорректный ответ HTTP-прокси: {e}")));
        }
    }
    let code =
        resp.code.ok_or_else(|| Error::Protocol("в ответе HTTP-прокси отсутствует код статуса".into()))?;
    let reason = resp.reason.unwrap_or("").to_string();

    match code {
        200..=299 => Ok(with_prefix(rest, s)),
        401 | 407 => Err(Error::ProxyAuth(format!("{code} {reason}"))),
        403 => Err(Error::ProxyDenied(format!(
            "403 {reason} — CONNECT на {authority} запрещён правилами прокси \
             (Squid по умолчанию разрешает CONNECT только на порт 443)"
        ))),
        502..=504 => Err(Error::ProxyDenied(format!(
            "{code} {reason} — прокси не смог подключиться к {authority} \
             (адрес недоступен, не разрешается имя или отказ в соединении)"
        ))),
        _ => Err(Error::ProxyDenied(format!("{code} {reason}"))),
    }
}
