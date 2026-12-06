//! Reframe the first ClientHello without decrypting TLS or changing its handshake.
//! Inspired by the TLS-record splitting in the user's squid-client reference.
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_RECORD: usize = 16 * 1024;

/// Only inspect client -> server data. The reverse direction runs concurrently,
/// so server-first protocols (SSH/SMTP) do not wait for this inspection.
pub(crate) async fn forward<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut prefix = Vec::with_capacity(MAX_RECORD + 5);
    let mut first = [0; 1];
    if reader.read(&mut first).await? != 0 {
        prefix.push(first[0]);
    }
    if prefix == [0x16] {
        // Bound buffering even for an incomplete TLS-looking non-TLS message.
        // On timeout/EOF keep every byte and resume ordinary streaming.
        tokio::time::timeout(Duration::from_secs(1), async {
            fill(reader, &mut prefix, 6).await?;
            if valid_header(&prefix) {
                let size = 5 + u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
                fill(reader, &mut prefix, size).await?;
            }
            Ok::<_, io::Error>(())
        })
        .await
        .unwrap_or(Ok(()))?;
    }
    if let Some((first, second)) = split(&prefix) {
        writer.write_all(&first).await?;
        writer.flush().await?;
        writer.write_all(&second).await?;
        writer.flush().await?;
        tracing::debug!("TLS ClientHello: отправлен двумя записями");
    } else {
        writer.write_all(&prefix).await?;
    }
    let count = prefix.len() as u64 + tokio::io::copy(reader, writer).await?;
    writer.shutdown().await?;
    Ok(count)
}

async fn fill<R: AsyncRead + Unpin + ?Sized>(r: &mut R, buf: &mut Vec<u8>, size: usize) -> io::Result<()> {
    let mut chunk = [0; 4096];
    while buf.len() < size {
        let limit = chunk.len().min(size - buf.len());
        let n = r.read(&mut chunk[..limit]).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

fn valid_header(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && bytes[0] == 0x16
        && bytes[1] == 3
        && bytes[2] <= 3
        && bytes[5] == 1
        && (2..=MAX_RECORD).contains(&(u16::from_be_bytes([bytes[3], bytes[4]]) as usize))
}

fn split(bytes: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if !valid_header(bytes) || bytes.len() < 7 {
        return None;
    }
    let size = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let body = &bytes[5..];
    let available = &body[..body.len().min(size)];
    // Even a fragmented ClientHello may be split inside its handshake header.
    let cut = sni_cut(available).unwrap_or(2).min(available.len() - 1);
    let record = |length: usize, data: &[u8]| {
        let mut out = bytes[..3].to_vec();
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    };
    Some((record(cut, &body[..cut]), record(size - cut, &body[cut..])))
}

/// Parse only bounded slices: malformed extensions cannot select an offset
/// outside the ClientHello, SNI extension, or server-name list.
fn sni_cut(body: &[u8]) -> Option<usize> {
    let length = u32::from_be_bytes([0, *body.get(1)?, *body.get(2)?, *body.get(3)?]) as usize;
    let hello = body.get(4..4 + length)?;
    let mut pos = 34; // legacy_version + random
    let session = *hello.get(pos)? as usize;
    pos += 1 + session;
    let ciphers = word(hello.get(pos..pos + 2)?)?;
    pos += 2 + ciphers;
    let compression = *hello.get(pos)? as usize;
    pos += 1 + compression;
    let extensions = word(hello.get(pos..pos + 2)?)?;
    pos += 2;
    let end = pos.checked_add(extensions)?;
    if end != hello.len() {
        return None;
    }
    while pos < end {
        let kind = word(hello.get(pos..pos + 2)?)?;
        let len = word(hello.get(pos + 2..pos + 4)?)?;
        pos += 4;
        let data = hello.get(pos..pos + len)?;
        if kind == 0 {
            let names_len = word(data.get(..2)?)?;
            if names_len + 2 != data.len() {
                return None;
            }
            let mut name_pos = 2;
            while name_pos < data.len() {
                let name_type = *data.get(name_pos)?;
                let n = word(data.get(name_pos + 1..name_pos + 3)?)?;
                name_pos += 3;
                data.get(name_pos..name_pos + n)?;
                if name_type == 0 && n >= 2 {
                    return Some(4 + pos + name_pos + n / 2);
                }
                name_pos += n;
            }
        }
        pos += len;
    }
    None
}

fn word(bytes: &[u8]) -> Option<usize> {
    Some(u16::from_be_bytes(bytes.try_into().ok()?) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Vec<u8> {
        let host = b"video.example.test";
        let mut payload = vec![3, 3];
        payload.extend_from_slice(&[0; 32]);
        payload.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        payload.extend_from_slice(&((host.len() + 9) as u16).to_be_bytes());
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        payload.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        payload.push(0);
        payload.extend_from_slice(&(host.len() as u16).to_be_bytes());
        payload.extend_from_slice(host);
        let mut body = vec![1, 0, 0, payload.len() as u8];
        body.extend_from_slice(&payload);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(&body);
        record
    }

    #[test]
    fn preserves_handshake_and_following_records() {
        let mut input = hello();
        let size = input.len() - 5;
        let suffix = b"\x17\x03\x03\x00\x03abc";
        input.extend_from_slice(suffix);
        let (a, b) = split(&input).unwrap();
        assert_eq!([&a[5..], &b[5..]].concat(), input[5..]);
        assert_eq!(word(&a[3..5]).unwrap() + word(&b[3..5]).unwrap(), size);
        for part in [&a, &b] {
            assert!(!part.windows(18).any(|w| w == b"video.example.test"));
        }
        assert!(b.ends_with(suffix));
    }

    #[test]
    fn incomplete_and_malformed_inputs_never_lose_bytes() {
        let input = hello();
        for end in 0..=input.len() {
            if let Some((a, b)) = split(&input[..end]) {
                assert_eq!([&a[5..], &b[5..]].concat(), input[5..end]);
                assert_eq!(word(&a[3..5]).unwrap() + word(&b[3..5]).unwrap(), input.len() - 5);
            }
        }
        // Exercise broken lengths and SNI fields, with bounded parsing.
        for i in 0..input.len() {
            for value in [0, 1, 0xff] {
                let mut mutated = input.clone();
                mutated[i] = value;
                if let Some((a, b)) = split(&mutated) {
                    assert_eq!([&a[5..], &b[5..]].concat(), mutated[5..]);
                }
            }
        }
        for input in [&b"SSH-2.0-test\r\n"[..], &b"GET / HTTP/1.1\r\n"[..], &[0x16, 3, 3, 0xff, 0xff, 1, 0]] {
            assert!(split(input).is_none());
        }
    }

    #[tokio::test]
    async fn every_byte_arriving_separately_still_splits_sni() {
        let input = hello();
        let (mut tx, mut rx) = tokio::io::duplex(1);
        let original = input.clone();
        let sender = tokio::spawn(async move {
            for byte in input {
                tx.write_all(&[byte]).await.unwrap();
            }
            tx.shutdown().await.unwrap();
        });
        let mut output = Vec::new();
        let count = forward(&mut rx, &mut output).await.unwrap();
        sender.await.unwrap();
        let (a, b) = split(&original).unwrap();
        assert_eq!(output, [a, b].concat());
        assert_eq!(count, original.len() as u64);
    }

    #[tokio::test]
    async fn incomplete_non_tls_prefix_is_forwarded_after_bounded_wait() {
        let (mut tx, mut rx) = tokio::io::duplex(32);
        let (mut out, mut capture) = tokio::io::duplex(32);
        let forwarder = tokio::spawn(async move { forward(&mut rx, &mut out).await.unwrap() });
        tx.write_all(&[0x16, 3]).await.unwrap();
        let mut prefix = [0; 2];
        tokio::time::timeout(Duration::from_secs(3), capture.read_exact(&mut prefix)).await.unwrap().unwrap();
        assert_eq!(prefix, [0x16, 3]);
        tx.write_all(b"suffix").await.unwrap();
        tx.shutdown().await.unwrap();
        let mut tail = Vec::new();
        capture.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"suffix");
        assert_eq!(forwarder.await.unwrap(), 8);
    }
}
