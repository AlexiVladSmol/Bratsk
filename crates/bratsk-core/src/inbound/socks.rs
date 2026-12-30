//! Серверная часть SOCKS5 для локальных приложений (собственной
//! аутентификации нет; доступ к слушателю задаёт политика адреса в `inbound`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::info;

use super::{log_closed, CLIENT_HANDSHAKE_TIMEOUT};
use crate::error::{Error, Result};
use crate::relay::{relay_tunnel_with_stats_split, Stats};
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
    let (u, d) =
        relay_tunnel_with_stats_split(&mut c, &mut server, stats, up.profile().effective_tls_split()).await?;
    log_closed(peer, &target, u, d);
    Ok(())
}

async fn read_request(c: &mut TcpStream) -> Result<TargetAddr> {
    let mut version = [0u8; 1];
    c.read_exact(&mut version).await?;
    if version[0] != 0x05 {
        drain_incoming(c).await;
        return Err(Error::Protocol(format!("SOCKS5: неверная версия приветствия {:#04x}", version[0])));
    }
    let mut n_methods = [0u8; 1];
    c.read_exact(&mut n_methods).await?;
    let mut methods = vec![0u8; n_methods[0] as usize];
    c.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        c.write_all(&[0x05, 0xFF]).await?;
        return Err(Error::Protocol("SOCKS5-клиент не поддерживает вход без пароля".into()));
    }
    c.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        reject_request(c, 0x01).await;
        return Err(Error::Protocol("SOCKS5: неверная версия запроса".into()));
    }
    if req[1] != 0x01 {
        // UDP ASSOCIATE появится на этапе 5, BIND не нужен.
        reject_request(c, 0x07).await;
        return Err(Error::Protocol(format!("SOCKS5: команда {:#04x} не поддерживается", req[1])));
    }
    read_addr(c, req[3]).await
}

async fn read_addr(c: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            c.read_exact(&mut b).await?;
            let port = c.read_u16().await?;
            if port == 0 {
                return reject_address(c, "SOCKS5: порт 0 недопустим".into()).await;
            }
            Ok(TargetAddr::Ip(SocketAddr::new(Ipv4Addr::from(b).into(), port)))
        }
        0x04 => {
            let mut b = [0u8; 16];
            c.read_exact(&mut b).await?;
            let port = c.read_u16().await?;
            if port == 0 {
                return reject_address(c, "SOCKS5: порт 0 недопустим".into()).await;
            }
            Ok(TargetAddr::Ip(SocketAddr::new(Ipv6Addr::from(b).into(), port)))
        }
        0x03 => {
            let len = c.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            c.read_exact(&mut b).await?;
            let port = c.read_u16().await?;
            let host = match String::from_utf8(b) {
                Ok(host) => host,
                Err(_) => return reject_address(c, "SOCKS5: имя хоста не UTF-8".into()).await,
            };
            if port == 0 {
                return reject_address(c, "SOCKS5: порт 0 недопустим".into()).await;
            }
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
            }
            if !crate::target::is_valid_domain(&host) {
                return reject_address(c, format!("SOCKS5: некорректное имя хоста {host:?}")).await;
            }
            Ok(TargetAddr::Domain(host.to_ascii_lowercase(), port))
        }
        _ => {
            reject_request(c, 0x08).await;
            Err(Error::Protocol(format!("SOCKS5: тип адреса {atyp:#04x}")))
        }
    }
}

/// Отправляет код отказа и дочитывает уже присланный запрос, чтобы закрытие
/// сокета с непрочитанными данными не превращалось в RST и не теряло ответ.
async fn reject_request(c: &mut TcpStream, code: u8) {
    if c.write_all(&reply(code)).await.is_err() {
        return;
    }
    drain_incoming(c).await;
}

/// Ограниченно дочитывает уже присланные клиентом байты перед закрытием,
/// чтобы непрочитанные данные не превратили закрытие в RST.
async fn drain_incoming(c: &mut TcpStream) {
    let mut buf = [0u8; 512];
    let mut drained = 0usize;
    while drained < 4096 {
        match tokio::time::timeout(std::time::Duration::from_millis(100), c.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => drained += n,
        }
    }
}

async fn reject_address(c: &mut TcpStream, msg: String) -> Result<TargetAddr> {
    let _ = c.write_all(&reply(0x01)).await;
    Err(Error::Protocol(msg))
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
