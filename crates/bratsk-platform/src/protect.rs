//! Защищённые исходящие соединения.
//!
//! Каждый сокет, который Bratsk открывает сам (к прокси-серверу, а позже —
//! для правила «Пропустить»), до `connect()` привязывается к интерфейсу,
//! выбранному [`InterfaceSelector`] в обход TUN. На Windows это опция
//! `IP_UNICAST_IF`/`IPV6_UNICAST_IF`: пакеты такого сокета уходят только
//! через указанный адаптер, какие бы маршруты ни были установлены.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bratsk_core::dialer::{DialFuture, Dialer};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream};
use tracing::debug;

use crate::routing::InterfaceSelector;

/// Привязка сокета к интерфейсу (зависит от ОС).
pub trait SocketBinder: Send + Sync + 'static {
    fn bind_to_interface(&self, sock: &Socket, if_index: u32, ipv6: bool) -> io::Result<()>;
}

pub struct ProtectedDialer {
    selector: Arc<InterfaceSelector>,
    binder: Arc<dyn SocketBinder>,
    /// Заранее разрешённые имена (адреса прокси): когда TUN поднят, системный
    /// DNS сам идёт через туннель, и разрешать имя прокси через него нельзя.
    pinned: Mutex<HashMap<String, Vec<IpAddr>>>,
    pub connect_timeout: Duration,
}

impl ProtectedDialer {
    pub fn new(selector: Arc<InterfaceSelector>, binder: Arc<dyn SocketBinder>) -> Self {
        Self {
            selector,
            binder,
            pinned: Mutex::new(HashMap::new()),
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub fn selector(&self) -> &Arc<InterfaceSelector> {
        &self.selector
    }

    /// Разрешает имя сейчас (до поднятия TUN) и запоминает адреса.
    pub async fn pin_host(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let ips = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip]
        } else {
            let v: Vec<IpAddr> = tokio::net::lookup_host((host, port)).await?.map(|a| a.ip()).collect();
            dedup_ips(v)
        };
        if ips.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("имя {host} не разрешилось")));
        }
        self.pinned.lock().unwrap().insert(host.to_ascii_lowercase(), ips.clone());
        Ok(ips)
    }

    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if let Some(v) = self.pinned.lock().unwrap().get(&host.to_ascii_lowercase()) {
            return Ok(dedup_ips(v.clone()));
        }
        let ips: Vec<IpAddr> = tokio::net::lookup_host((host, port)).await?.map(|a| a.ip()).collect();
        Ok(dedup_ips(ips))
    }

    /// Соединение с конкретным адресом через физический интерфейс.
    pub async fn connect_addr(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        self.connect_addr_with_timeout(addr, self.connect_timeout).await
    }

    async fn connect_addr_with_timeout(&self, addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let connect = async {
            let route = self.selector.route_for_async(addr.ip()).await?;
            let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
            self.binder.bind_to_interface(&sock, route.if_index, addr.is_ipv6())?;
            sock.set_nonblocking(true)?;
            sock.set_tcp_nodelay(true)?;
            debug!("{addr}: защищённый сокет через интерфейс {}", route.if_index);
            let std: std::net::TcpStream = sock.into();
            TcpSocket::from_std_stream(std).connect(addr).await
        };
        tokio::time::timeout(timeout, connect)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "таймаут TCP-соединения"))?
    }
}

/// Удаляет повторяющиеся адреса, сохраняя порядок первого вхождения.
fn dedup_ips(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut seen = HashSet::with_capacity(ips.len());
    ips.into_iter().filter(|ip| seen.insert(*ip)).collect()
}

impl Dialer for ProtectedDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        Box::pin(async move {
            // Общий бюджет включает разрешение имени: зависший DNS не должен
            // выходить за connect_timeout.
            let deadline = tokio::time::Instant::now() + self.connect_timeout;
            let ips = tokio::time::timeout_at(deadline, self.resolve(host, port))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "таймаут TCP-соединения"))??;
            if ips.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, format!("имя {host} не разрешилось")));
            }
            let total = ips.len();
            let mut last = io::Error::new(io::ErrorKind::NotFound, format!("имя {host} не разрешилось"));
            for (index, ip) in ips.into_iter().enumerate() {
                let remaining_ips = total - index;
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    last = io::Error::new(io::ErrorKind::TimedOut, "таймаут TCP-соединения");
                    break;
                }
                // Делим остаток общего бюджета между оставшимися адресами,
                // чтобы недоступные адреса не израсходовали время рабочего.
                let share_count = u32::try_from(remaining_ips).unwrap_or(u32::MAX);
                // В самом хвосте бюджета не отдаём попытке Duration::ZERO:
                // иначе timeout() завершится мгновенно, даже если соединение
                // уже готово.
                let attempt_timeout = (remaining / share_count).max(Duration::from_nanos(1));
                match self.connect_addr_with_timeout(SocketAddr::new(ip, port), attempt_timeout).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last = e,
                }
            }
            Err(last)
        })
    }
}

#[cfg(test)]
mod budget_tests;
