use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::Error;

/// Ошибка чтения HTTP-заголовка.
#[derive(Debug)]
pub(crate) enum ReadHeadError {
    Io(io::Error),
    TooLong { limit: usize },
    ClosedEmpty,
    ClosedMid,
}

impl From<io::Error> for ReadHeadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ReadHeadError> for Error {
    fn from(e: ReadHeadError) -> Self {
        match e {
            ReadHeadError::Io(e) => Error::Io(e),
            ReadHeadError::TooLong { limit } => {
                Error::Protocol(format!("HTTP-заголовок длиннее {limit} байт"))
            }
            ReadHeadError::ClosedEmpty => Error::Protocol("соединение закрыто до получения ответа".into()),
            ReadHeadError::ClosedMid => Error::Protocol("соединение закрыто посреди HTTP-заголовка".into()),
        }
    }
}

/// Читает HTTP-заголовок до `\r\n\r\n`.
/// Возвращает (заголовок включая разделитель, байты, прочитанные сверх него).
/// Лимит `limit` ограничивает только длину заголовка вместе с разделителем;
/// байты после разделителя в лимит не входят и возвращаются отдельно.
pub(crate) async fn read_head<S: AsyncRead + Unpin + ?Sized>(
    s: &mut S,
    limit: usize,
) -> std::result::Result<(Vec<u8>, Vec<u8>), ReadHeadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(if buf.is_empty() { ReadHeadError::ClosedEmpty } else { ReadHeadError::ClosedMid });
        }
        let search_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = find(&buf[search_from..], b"\r\n\r\n") {
            let end = search_from + i + 4;
            if end > limit {
                return Err(ReadHeadError::TooLong { limit });
            }
            let rest = buf.split_off(end);
            return Ok((buf, rest));
        }
        if buf.len() >= limit {
            return Err(ReadHeadError::TooLong { limit });
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Заголовки, которые относятся к текущему соединению и не должны уходить дальше.
///
/// `Transfer-Encoding` сюда намеренно не входит: он задаёт границы тела, и его
/// нельзя удалять без перекодирования тела. В `inbound::http` допустимый
/// `chunked` передаётся как есть, а неподдерживаемые режимы отклоняются явно.
pub(crate) fn is_hop_header(name: &str) -> bool {
    [
        "proxy-authorization",
        "proxy-connection",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "te",
        "trailer",
        "upgrade",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// Имена полей из всех заголовков `Connection` в нижнем регистре.
///
/// Повторные `Connection`, разный регистр имён и пробелы/табуляции вокруг
/// элементов списка учитываются; пустые элементы игнорируются.
pub(crate) fn connection_options(headers: &[httparse::Header<'_>]) -> Vec<Vec<u8>> {
    let mut options = Vec::new();
    for h in headers {
        if !h.name.eq_ignore_ascii_case("connection") {
            continue;
        }
        for raw in h.value.split(|b| *b == b',') {
            let token = trim_ows(raw);
            if !token.is_empty() {
                options.push(token.iter().map(|b| b.to_ascii_lowercase()).collect());
            }
        }
    }
    options
}

/// Проверяет, указано ли имя поля среди опций `Connection`.
pub(crate) fn is_connection_option(name: &str, options: &[Vec<u8>]) -> bool {
    let name = name.as_bytes();
    options.iter().any(|opt| opt.as_slice().eq_ignore_ascii_case(name))
}

/// Отбрасывает OWS (пробелы и табуляции) с краёв значения поля.
pub(crate) fn trim_ows(value: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = value.len();
    while start < end && matches!(value[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(value[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &value[start..end]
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
