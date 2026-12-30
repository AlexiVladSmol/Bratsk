//! Серверная часть SOCKS5 для локальных приложений (собственной
//! аутентификации нет; доступ к слушателю задаёт политика адреса в `inbound`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::info;

use super::{log_closed, CLIENT_HANDSHAKE_TIMEOUT};
use crate::error::{Error, Result};
use crate::relay::{relay_tunnel, Stats};
use crate::target::TargetAddr;
use crate::upstream::Upstream;

pub(super) async fn serve(mut c: TcpStream, peer: SocketAddr, up: &Upstream, stats: &Stats) -> Result<()> {
    let target = tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, read_request(&mut c))
        .await
        .map_err(|_| Error::Timeout("SOCKS5-запрос от клиента"))??;

    let mut server = match up.connect(&target).await {
        Ok(s) => s,
        Err(e) => {
            let _ = c.write_all(&reply(error_code(&e))).await;
            return Err(e);
        }
    };
    c.write_all(&reply(0x00)).await?;
    info!("{peer} → {target} [SOCKS5] через «{}»", up.profile().name);
    let (u, d) = relay_tunnel(&mut c, &mut server).await?;
    stats.add_bytes(u, d);
    log_closed(peer, &target, u, d);
    Ok(())
}

async fn read_request(c: &mut TcpStream) -> Result<TargetAddr> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await?;
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        c.write_all(&[0x05, 0xFF]).await?;
        return Err(Error::Protocol("SOCKS5-клиент не поддерживает вход без пароля".into()));
    }
    c.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(Error::Protocol("SOCKS5: неверная версия запроса".into()));
    }
    let target = read_addr(c, req[3]).await?;
    if req[1] != 0x01 {
        // UDP ASSOCIATE появится на этапе 5, BIND не нужен.
        c.write_all(&reply(0x07)).await?;
        return Err(Error::Protocol(format!("SOCKS5: команда {:#04x} не поддерживается", req[1])));
    }
    Ok(target)
}

async fn read_addr(c: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    let t = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            c.read_exact(&mut b).await?;
            TargetAddr::Ip(SocketAddr::new(Ipv4Addr::from(b).into(), c.read_u16().await?))
        }
        0x04 => {
            let mut b = [0u8; 16];
            c.read_exact(&mut b).await?;
            TargetAddr::Ip(SocketAddr::new(Ipv6Addr::from(b).into(), c.read_u16().await?))
        }
        0x03 => {
            let len = c.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            c.read_exact(&mut b).await?;
            let host =
                String::from_utf8(b).map_err(|_| Error::Protocol("SOCKS5: имя хоста не UTF-8".into()))?;
            let port = c.read_u16().await?;
            TargetAddr::parse(&host, Some(port)).map(|t| match t {
                // parse() мог взять порт из самой строки — используем порт из запроса
                TargetAddr::Domain(d, _) => TargetAddr::Domain(d, port),
                TargetAddr::Ip(a) => TargetAddr::Ip(SocketAddr::new(a.ip(), port)),
            })?
        }
        _ => {
            c.write_all(&reply(0x08)).await?;
            return Err(Error::Protocol(format!("SOCKS5: тип адреса {atyp:#04x}")));
        }
    };
    Ok(t)
}

fn reply(code: u8) -> [u8; 10] {
    [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

/// Код ответа SOCKS5 для клиента по ошибке upstream.
fn error_code(e: &Error) -> u8 {
    match e {
        Error::ProxyDenied(_) => 0x02,
        Error::ProxyUnreachable { .. } => 0x03,
        Error::Timeout(_) | Error::Dns { .. } => 0x04,
        _ => 0x01,
    }
}
