//! Защищённые исходящие соединения.
//!
//! Каждый сокет, который Bratsk открывает сам (к прокси-серверу, а позже —
//! для правила «Пропустить»), до `connect()` привязывается к интерфейсу,
//! выбранному [`InterfaceSelector`] в обход TUN. На Windows это опция
//! `IP_UNICAST_IF`/`IPV6_UNICAST_IF`: пакеты такого сокета уходят только
//! через указанный адаптер, какие бы маршруты ни были установлены.

use std::collections::HashMap;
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
            let mut v: Vec<IpAddr> = tokio::net::lookup_host((host, port)).await?.map(|a| a.ip()).collect();
            v.dedup();
            v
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
            return Ok(v.clone());
        }
        let own_deadline = TokioInstant::now() + self.connect_timeout;
        let deadline = external.map_or(own_deadline, |deadline| deadline.min(own_deadline));
        let lookup = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "таймаут разрешения имени"))??;
        Ok(lookup.map(|a| a.ip()).collect())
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
        let route = self.selector.route_for(addr.ip())?;
        let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        self.binder.bind_to_interface(&sock, route.if_index, addr.is_ipv6())?;
        sock.set_nonblocking(true)?;
        sock.set_tcp_nodelay(true)?;
        debug!("{addr}: защищённый сокет через интерфейс {}", route.if_index);
        let std: std::net::TcpStream = sock.into();
        let fut = TcpSocket::from_std_stream(std).connect(addr);
        let own_deadline = TokioInstant::now() + self.connect_timeout;
        let deadline = external.map_or(own_deadline, |deadline| deadline.min(own_deadline));
        tokio::time::timeout_at(deadline, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "таймаут TCP-соединения"))?
    }

    async fn dial_within(
        &self,
        host: &str,
        port: u16,
        deadline: Option<TokioInstant>,
    ) -> io::Result<TcpStream> {
        let ips = match self.resolve_until(host, port, deadline).await {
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
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("имя {host} не разрешилось"));
        for ip in ips {
            match self.connect_addr_until(SocketAddr::new(ip, port), deadline).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(DialError::Tcp { addr: format!("{host}:{port}"), source: last }.into_io())
    }
}

impl Dialer for ProtectedDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        Box::pin(self.dial_within(host, port, None))
    }

    fn dial_until<'a>(&'a self, host: &'a str, port: u16, deadline: TokioInstant) -> DialFuture<'a> {
        Box::pin(self.dial_within(host, port, Some(deadline)))
    }
}
