//! Подключение к целевому адресу через прокси-сервер профиля.

mod http_connect;
mod socks5;
mod tls;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::time::{timeout_at, Instant as TokioInstant};
use tokio_rustls::TlsConnector;

use crate::config::{ProxyKind, ProxyProfile};
use crate::dialer::{DialError, Dialer};
use crate::error::{Error, Result};
use crate::stream::BoxStream;
use crate::target::TargetAddr;

/// Готовый к работе upstream: профиль + TLS-конфигурация + способ открыть сокет.
pub struct Upstream {
    profile: ProxyProfile,
    tls: Option<TlsConnector>,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Duration,
}

impl Upstream {
    pub fn new(profile: ProxyProfile, dialer: Arc<dyn Dialer>) -> Result<Self> {
        if let Err(e) = profile.validate() {
            return Err(e.redact(|text| profile.redact_secrets(text)));
        }
        let tls = if profile.tls {
            match tls::connector(profile.tls_ca_file.as_deref()) {
                Ok(c) => Some(c),
                Err(e) => return Err(e.redact(|text| profile.redact_secrets(text))),
            }
        } else {
            None
        };
        Ok(Self { profile, tls, dialer, handshake_timeout: Duration::from_secs(15) })
    }

    /// Общий бюджет текущей проверки/подключения.
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Задать общий бюджет подключения и рукопожатия (полезно для тестов).
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn profile(&self) -> &ProxyProfile {
        &self.profile
    }

    /// Открывает туннель до `target` через прокси.
    pub async fn connect(&self, target: &TargetAddr) -> Result<BoxStream> {
        let deadline = TokioInstant::now() + self.handshake_timeout;
        let s = self.open_raw_until(deadline).await?;
        let creds = self.profile.credentials();
        let handshake = match self.profile.kind {
            ProxyKind::Http => timeout_at(deadline, http_connect::handshake(s, target, creds)).await,
            ProxyKind::Socks5 => timeout_at(deadline, socks5::handshake(s, target, creds)).await,
        };
        let result = match handshake {
            Ok(result) => result,
            Err(_) => Err(Error::Timeout(match self.profile.kind {
                ProxyKind::Http => "CONNECT-рукопожатие с HTTP-прокси",
                ProxyKind::Socks5 => "рукопожатие с SOCKS5-прокси",
            })),
        };
        result.map_err(|e| self.redact_error(e))
    }

    /// Соединение с самим прокси (с TLS, если включён), без рукопожатия.
    /// Используется для пересылки обычных HTTP-запросов в HTTP-прокси.
    pub async fn open_raw(&self) -> Result<BoxStream> {
        let deadline = TokioInstant::now() + self.handshake_timeout;
        self.open_raw_until(deadline).await.map_err(|e| self.redact_error(e))
    }

    /// Заголовок `Proxy-Authorization` для HTTP-прокси, если заданы учётные данные.
    pub fn proxy_authorization(&self) -> Option<String> {
        self.profile.credentials().map(|(u, p)| http_connect::basic_auth(u, p))
    }

    /// Проверка профиля: туннель до `target`. Возвращает время установки.
    pub async fn probe(&self, target: &TargetAddr) -> Result<Duration> {
        let t = Instant::now();
        drop(self.connect(target).await?);
        Ok(t.elapsed())
    }

    async fn open_raw_until(&self, deadline: TokioInstant) -> Result<BoxStream> {
        let p = &self.profile;
        let dial = self.dialer.dial_until(&p.host, p.port, deadline);
        let tcp = match timeout_at(deadline, dial).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(source)) => return Err(self.dial_error(source)),
            Err(_) => return Err(Error::Timeout("TCP-подключение к прокси")),
        };
        match &self.tls {
            None => Ok(Box::new(tcp)),
            Some(conn) => {
                let name = p.tls_server_name.as_deref().unwrap_or(&p.host);
                match timeout_at(deadline, tls::handshake(conn, name, tcp)).await {
                    Ok(res) => Ok(Box::new(res?)),
                    Err(_) => Err(Error::Timeout("TLS-рукопожатие с прокси")),
                }
            }
        }
    }

    fn dial_error(&self, source: std::io::Error) -> Error {
        let p = &self.profile;
        let addr = format!("{}:{}", p.host, p.port);
        match DialError::from_io(source) {
            Ok(DialError::Dns { host, source }) => Error::Dns { host, source: normalize_dns_timeout(source) },
            Ok(DialError::Tcp { source, .. }) => {
                Error::ProxyUnreachable { addr, source: normalize_tcp_timeout(source) }
            }
            Err(source) => {
                if p.host.parse::<IpAddr>().is_err()
                    && (source.kind() == std::io::ErrorKind::NotFound || looks_like_dns(&source))
                {
                    Error::Dns { host: p.host.clone(), source: normalize_dns_timeout(source) }
                } else {
                    Error::ProxyUnreachable { addr, source: normalize_tcp_timeout(source) }
                }
            }
        }
    }

    fn redact_error(&self, err: Error) -> Error {
        let profile = &self.profile;
        err.redact(|text| profile.redact_secrets(text))
    }
}

fn normalize_tcp_timeout(source: std::io::Error) -> std::io::Error {
    if source.kind() == std::io::ErrorKind::TimedOut {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "таймаут TCP-соединения")
    } else {
        source
    }
}

fn normalize_dns_timeout(source: std::io::Error) -> std::io::Error {
    if source.kind() == std::io::ErrorKind::TimedOut {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "таймаут разрешения имени")
    } else {
        source
    }
}

fn looks_like_dns(err: &std::io::Error) -> bool {
    let text = err.to_string().to_lowercase();
    [
        "lookup address",
        "failed to lookup",
        "name or service not known",
        "nodename nor servname",
        "no address associated",
        "temporary failure in name resolution",
        "could not resolve",
        "resolve host",
        "не удалось разрешить имя",
        "имя не разрешилось",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}
