//! Исходящие TCP-соединения «мимо перехвата».
//!
//! Все сокеты, которые Bratsk открывает сам (к прокси-серверу и, позже, для
//! правила «Пропустить»), создаются только через [`Dialer`]. На этапе 2 здесь
//! появится защищённая реализация, которая привязывает сокет к физическому
//! адаптеру (Windows: `IP_UNICAST_IF`), чтобы трафик не вернулся в наш же
//! TUN-интерфейс и не образовал петлю.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::Instant as TokioInstant;

pub type DialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;

pub trait Dialer: Send + Sync + 'static {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a>;

    /// Подключение с общим дедлайном, чтобы отличать таймаут DNS от TCP.
    ///
    /// Реализации, которые умеют классифицировать фазу сбоя, учитывают
    /// переданный срок; остальные могут ограничиться собственным таймаутом.
    fn dial_until<'a>(&'a self, host: &'a str, port: u16, _deadline: TokioInstant) -> DialFuture<'a> {
        self.dial(host, port)
    }
}

/// Сбой исходящего соединения с разделением DNS и TCP.
///
/// Переносится внутри [`io::Error`], чтобы не менять сигнатуру [`Dialer::dial`];
/// [`DialError::into_io`] сохраняет [`io::ErrorKind`], а [`DialError::from_io`]
/// возвращает причину для классификации проверки профиля.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error("DNS: имя {host} не разрешилось: {source}")]
    Dns { host: String, source: io::Error },
    #[error("{addr}: {source}")]
    Tcp { addr: String, source: io::Error },
}

impl DialError {
    pub fn into_io(self) -> io::Error {
        let kind = match &self {
            DialError::Dns { source, .. } | DialError::Tcp { source, .. } => source.kind(),
        };
        io::Error::new(kind, self)
    }

    /// Извлекает причину, если ошибка создана этим модулем.
    pub fn from_io(err: io::Error) -> std::result::Result<Self, io::Error> {
        if !err.get_ref().is_some_and(|e| e.is::<DialError>()) {
            return Err(err);
        }
        match err.into_inner() {
            Some(inner) => match inner.downcast::<DialError>() {
                Ok(dial) => Ok(*dial),
                Err(other) => Err(io::Error::other(other)),
            },
            None => Err(io::Error::other("ошибка подключения без причины")),
        }
    }
}

/// Обычное соединение через стек ОС (режим «Системный прокси»).
#[derive(Clone, Debug)]
pub struct DirectDialer {
    pub connect_timeout: Duration,
}

impl Default for DirectDialer {
    fn default() -> Self {
        Self { connect_timeout: Duration::from_secs(10) }
    }
}

impl DirectDialer {
    async fn dial_within(&self, host: &str, port: u16, deadline: TokioInstant) -> io::Result<TcpStream> {
        let deadline = deadline.min(TokioInstant::now() + self.connect_timeout);
        let addrs = resolve_addrs(host, port, deadline).await?;
        let mut last: Option<io::Error> = None;
        for addr in addrs {
            match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    if let Err(source) = s.set_nodelay(true) {
                        return Err(DialError::Tcp { addr: format!("{host}:{port}"), source }.into_io());
                    }
                    return Ok(s);
                }
                Ok(Err(e)) => last = Some(e),
                Err(_) => {
                    last = Some(io::Error::new(io::ErrorKind::TimedOut, "таймаут TCP-соединения"));
                    break;
                }
            }
        }
        let source = last.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("у адреса {host}:{port} нет IP"))
        });
        Err(DialError::Tcp { addr: format!("{host}:{port}"), source }.into_io())
    }
}

impl Dialer for DirectDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        let deadline = TokioInstant::now() + self.connect_timeout;
        Box::pin(self.dial_within(host, port, deadline))
    }

    fn dial_until<'a>(&'a self, host: &'a str, port: u16, deadline: TokioInstant) -> DialFuture<'a> {
        Box::pin(self.dial_within(host, port, deadline))
    }
}

async fn resolve_addrs(host: &str, port: u16, deadline: TokioInstant) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let lookup = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| {
            DialError::Dns {
                host: host.to_string(),
                source: io::Error::new(io::ErrorKind::TimedOut, "таймаут разрешения имени"),
            }
            .into_io()
        })?
        .map_err(|source| DialError::Dns { host: host.to_string(), source }.into_io())?;
    let addrs: Vec<SocketAddr> = lookup.collect();
    if addrs.is_empty() {
        return Err(DialError::Dns {
            host: host.to_string(),
            source: io::Error::new(io::ErrorKind::NotFound, "имя не разрешилось"),
        }
        .into_io());
    }
    Ok(addrs)
}
