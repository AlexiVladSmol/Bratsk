use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::{Error, Result};

/// Читает HTTP-заголовок до `\r\n\r\n`.
/// Возвращает (заголовок включая разделитель, байты, прочитанные сверх него).
/// Лимит `limit` ограничивает только длину заголовка вместе с разделителем;
/// байты после разделителя в лимит не входят и возвращаются отдельно.
pub(crate) async fn read_head<S: AsyncRead + Unpin + ?Sized>(
    s: &mut S,
    limit: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(Error::Protocol(if buf.is_empty() {
                "соединение закрыто до получения ответа".into()
            } else {
                "соединение закрыто посреди HTTP-заголовка".into()
            }));
        }
        let search_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = find(&buf[search_from..], b"\r\n\r\n") {
            let end = search_from + i + 4;
            if end > limit {
                return Err(Error::Protocol(format!("HTTP-заголовок длиннее {limit} байт")));
            }
            let rest = buf.split_off(end);
            return Ok((buf, rest));
        }
        if buf.len() >= limit {
            return Err(Error::Protocol(format!("HTTP-заголовок длиннее {limit} байт")));
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Заголовки, которые относятся к «прыжку» до прокси и не должны уходить дальше.
pub(crate) fn is_hop_header(name: &str) -> bool {
    ["proxy-authorization", "proxy-connection", "connection", "keep-alive", "proxy-authenticate"]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn head_and_rest() {
        let data = b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nSSH-2.0-banner".to_vec();
        let (h, r) = read_head(&mut &data[..], 1024).await.unwrap();
        assert!(h.ends_with(b"\r\n\r\n"));
        assert_eq!(r, b"SSH-2.0-banner");
    }

    #[tokio::test]
    async fn too_long() {
        let data = vec![b'a'; 10_000];
        assert!(read_head(&mut &data[..], 1024).await.is_err());
    }
}
