//! Клиентская часть SOCKS5 (RFC 1928) с аутентификацией по паролю (RFC 1929).

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{Error, Result};
use crate::stream::BoxStream;
use crate::target::TargetAddr;

const VER: u8 = 0x05;
const NO_AUTH: u8 = 0x00;
const USER_PASS: u8 = 0x02;
const NO_ACCEPTABLE: u8 = 0xFF;

pub(super) async fn handshake(
    mut s: BoxStream,
    target: &TargetAddr,
    creds: Option<(&str, &str)>,
) -> Result<BoxStream> {
    // 1. Выбор метода аутентификации.
    let greeting: &[u8] = if creds.is_some() { &[VER, 2, NO_AUTH, USER_PASS] } else { &[VER, 1, NO_AUTH] };
    s.write_all(greeting).await?;
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await?;
    if sel[0] != VER {
        return Err(Error::Protocol(format!("сервер ответил не по SOCKS5 (версия {})", sel[0])));
    }
    match sel[1] {
        NO_AUTH => {}
        USER_PASS => {
            let (u, p) =
                creds.ok_or_else(|| Error::ProxyAuth("SOCKS5-сервер требует логин и пароль".into()))?;
            let mut msg = Vec::with_capacity(3 + u.len() + p.len());
            msg.push(0x01);
            msg.push(u.len() as u8);
            msg.extend_from_slice(u.as_bytes());
            msg.push(p.len() as u8);
            msg.extend_from_slice(p.as_bytes());
            s.write_all(&msg).await?;
            let mut st = [0u8; 2];
            s.read_exact(&mut st).await?;
            if st[1] != 0 {
                return Err(Error::ProxyAuth("неверный логин или пароль SOCKS5".into()));
            }
        }
        NO_ACCEPTABLE => {
            return Err(Error::ProxyAuth(if creds.is_some() {
                "SOCKS5-сервер не принял ни один метод аутентификации".into()
            } else {
                "SOCKS5-сервер требует аутентификацию, а логин не задан".into()
            }))
        }
        m => return Err(Error::Protocol(format!("SOCKS5: неожиданный метод {m:#04x}"))),
    }

    // 2. CONNECT.
    let mut req = vec![VER, 0x01, 0x00];
    encode_addr(&mut req, target)?;
    s.write_all(&req).await?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != VER {
        return Err(Error::Protocol("SOCKS5: некорректный ответ на CONNECT".into()));
    }
    // BND.ADDR / BND.PORT нам не нужны, но их надо дочитать.
    skip_addr(&mut s, head[3]).await?;
    if head[1] != 0 {
        return Err(Error::ProxyDenied(format!(
            "SOCKS5: {} (код {:#04x}, {target})",
            reply_text(head[1]),
            head[1]
        )));
    }
    Ok(s)
}

pub(crate) fn encode_addr(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(a)) => {
            buf.push(0x01);
            buf.extend_from_slice(&a.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(a)) => {
            buf.push(0x04);
            buf.extend_from_slice(&a.ip().octets());
        }
        TargetAddr::Domain(d, _) => {
            if d.len() > 255 {
                return Err(Error::Protocol("доменное имя длиннее 255 байт".into()));
            }
            buf.push(0x03);
            buf.push(d.len() as u8);
            buf.extend_from_slice(d.as_bytes());
        }
    }
    buf.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}

async fn skip_addr(s: &mut BoxStream, atyp: u8) -> Result<()> {
    let n = match atyp {
        0x01 => 4,
        0x04 => 16,
        0x03 => s.read_u8().await? as usize,
        t => return Err(Error::Protocol(format!("SOCKS5: неизвестный тип адреса {t:#04x}"))),
    };
    let mut buf = vec![0u8; n + 2];
    s.read_exact(&mut buf).await?;
    Ok(())
}

pub(crate) fn reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "общая ошибка сервера",
        0x02 => "соединение запрещено правилами",
        0x03 => "сеть недоступна",
        0x04 => "хост недоступен",
        0x05 => "в соединении отказано",
        0x06 => "истёк TTL",
        0x07 => "команда не поддерживается",
        0x08 => "тип адреса не поддерживается",
        _ => "неизвестная ошибка",
    }
}
