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

use bratsk_core::dialer::{DialError, DialFuture, Dialer};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant as TokioInstant;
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

    async fn resolve_until(
        &self,
        host: &str,
        port: u16,
        external: Option<TokioInstant>,
    ) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if let Some(v) = self.pinned.lock().unwrap().get(&host.to_ascii_lowercase()) {
            return Ok(dedup_ips(v.clone()));
        }
        let own_deadline = TokioInstant::now() + self.connect_timeout;
        let deadline = external.map_or(own_deadline, |deadline| deadline.min(own_deadline));
        // `timeout_at` сначала опрашивает будущее, поэтому при уже истёкшем
        // дедлайне системный резолвер успевает запуститься и на Windows может
        // вернуть свою ошибку раньше таймера. Не начинаем разрешение имени.
        if deadline <= TokioInstant::now() {
            return Err(dns_timeout());
        }
        let lookup = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| dns_timeout())??;
        Ok(dedup_ips(lookup.map(|a| a.ip()).collect()))
    }

    #[cfg(test)]
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        self.resolve_until(host, port, None).await
    }

    /// Соединение с конкретным адресом через физический интерфейс.
    pub async fn connect_addr(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        self.connect_addr_until(addr, None).await
    }

    async fn connect_addr_until(
        &self,
        addr: SocketAddr,
        external: Option<TokioInstant>,
    ) -> io::Result<TcpStream> {
        let own_deadline = TokioInstant::now() + self.connect_timeout;
        let deadline = external.map_or(own_deadline, |deadline| deadline.min(own_deadline));
        self.connect_addr_with_deadline(addr, deadline).await
    }

    async fn connect_addr_with_deadline(
        &self,
        addr: SocketAddr,
        deadline: TokioInstant,
    ) -> io::Result<TcpStream> {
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
        tokio::time::timeout_at(deadline, connect).await.map_err(|_| tcp_timeout())?
    }

    async fn dial_within(
        &self,
        host: &str,
        port: u16,
        external: Option<TokioInstant>,
    ) -> io::Result<TcpStream> {
        let own_deadline = TokioInstant::now() + self.connect_timeout;
        let deadline = external.map_or(own_deadline, |deadline| deadline.min(own_deadline));
        let ips = match self.resolve_until(host, port, Some(deadline)).await {
            Ok(ips) if !ips.is_empty() => ips,
            Ok(_) => {
                return Err(DialError::Dns {
                    host: host.to_string(),
                    source: io::Error::new(io::ErrorKind::NotFound, format!("имя {host} не разрешилось")),
                }
                .into_io());
            }
            Err(source) => {
                return Err(DialError::Dns { host: host.to_string(), source }.into_io());
            }
        };
        let total = ips.len();
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("имя {host} не разрешилось"));
        let mut timed_out = false;
        for (index, ip) in ips.into_iter().enumerate() {
            let remaining_ips = total - index;
            let now = TokioInstant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                last = tcp_timeout();
                timed_out = true;
                break;
            }
            // Делим остаток общего бюджета между оставшимися адресами,
            // чтобы недоступные адреса не израсходовали время рабочего.
            let share_count = u32::try_from(remaining_ips).unwrap_or(u32::MAX);
            // В самом хвосте бюджета не отдаём попытке Duration::ZERO:
            // иначе timeout() завершится мгновенно, даже если соединение
            // уже готово.
            let attempt_timeout = (remaining / share_count).max(Duration::from_nanos(1));
            let attempt_deadline = deadline.min(now + attempt_timeout);
            match self.connect_addr_with_deadline(SocketAddr::new(ip, port), attempt_deadline).await {
                Ok(s) => return Ok(s),
                Err(e) => {
                    // Таймаут одной попытки не отменяет попытки к следующим
                    // адресам, но более поздняя не-таймаут ошибка (например,
                    // route lookup) не должна затирать признак таймаута.
                    if e.kind() == io::ErrorKind::TimedOut {
                        last = e;
                        timed_out = true;
                    } else if !timed_out {
                        last = e;
                    }
                    if TokioInstant::now() >= deadline {
                        last = tcp_timeout();
                        break;
                    }
                }
            }
        }
        if timed_out {
            last = tcp_timeout();
        }
        Err(DialError::Tcp { addr: format!("{host}:{port}"), source: last }.into_io())
    }
}

fn dns_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "таймаут разрешения имени")
}

fn tcp_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "таймаут TCP-соединения")
}

/// Удаляет повторяющиеся адреса, сохраняя порядок первого вхождения.
fn dedup_ips(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut seen = HashSet::with_capacity(ips.len());
    ips.into_iter().filter(|ip| seen.insert(*ip)).collect()
}

impl Dialer for ProtectedDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        Box::pin(self.dial_within(host, port, None))
    }

    fn dial_until<'a>(&'a self, host: &'a str, port: u16, deadline: TokioInstant) -> DialFuture<'a> {
        Box::pin(self.dial_within(host, port, Some(deadline)))
    }
}

#[cfg(test)]
mod budget_tests;
