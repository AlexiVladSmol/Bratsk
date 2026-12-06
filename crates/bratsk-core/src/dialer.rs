//! Исходящие TCP-соединения «мимо перехвата».
//!
//! Все сокеты, которые Bratsk открывает сам (к прокси-серверу и, позже, для
//! правила «Пропустить»), создаются только через [`Dialer`]. На этапе 2 здесь
//! появится защищённая реализация, которая привязывает сокет к физическому
//! адаптеру (Windows: `IP_UNICAST_IF`), чтобы трафик не вернулся в наш же
//! TUN-интерфейс и не образовал петлю.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use tokio::net::TcpStream;

pub type DialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;

pub trait Dialer: Send + Sync + 'static {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a>;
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

impl Dialer for DirectDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        Box::pin(async move {
            let s = tokio::time::timeout(self.connect_timeout, TcpStream::connect((host, port)))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "таймаут TCP-соединения"))??;
            s.set_nodelay(true)?;
            Ok(s)
        })
    }
}
