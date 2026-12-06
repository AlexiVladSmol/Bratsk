//! Подключение к целевому адресу через прокси-сервер профиля.

mod http_connect;
mod socks5;
mod tls;

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_rustls::TlsConnector;

use crate::config::{ProxyKind, ProxyProfile};
use crate::dialer::Dialer;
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
        profile.validate()?;
        let tls = if profile.tls { Some(tls::connector(profile.tls_ca_file.as_deref())?) } else { None };
        Ok(Self { profile, tls, dialer, handshake_timeout: Duration::from_secs(15) })
    }

    pub fn profile(&self) -> &ProxyProfile {
        &self.profile
    }

    /// Открывает туннель до `target` через прокси.
    pub async fn connect(&self, target: &TargetAddr) -> Result<BoxStream> {
        tokio::time::timeout(self.handshake_timeout, async {
            let s = self.open_raw_inner().await?;
            let creds = self.profile.credentials();
            match self.profile.kind {
                ProxyKind::Http => http_connect::handshake(s, target, creds).await,
                ProxyKind::Socks5 => socks5::handshake(s, target, creds).await,
            }
        })
        .await
        .map_err(|_| Error::Timeout("рукопожатие с прокси"))?
    }

    /// Соединение с самим прокси (с TLS, если включён), без рукопожатия.
    /// Используется для пересылки обычных HTTP-запросов в HTTP-прокси.
    pub async fn open_raw(&self) -> Result<BoxStream> {
        tokio::time::timeout(self.handshake_timeout, self.open_raw_inner())
            .await
            .map_err(|_| Error::Timeout("подключение к прокси"))?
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

    async fn open_raw_inner(&self) -> Result<BoxStream> {
        let p = &self.profile;
        let tcp = self
            .dialer
            .dial(&p.host, p.port)
            .await
            .map_err(|source| Error::ProxyUnreachable { addr: format!("{}:{}", p.host, p.port), source })?;
        match &self.tls {
            None => Ok(Box::new(tcp)),
            Some(conn) => {
                let name = p.tls_server_name.as_deref().unwrap_or(&p.host);
                Ok(Box::new(tls::handshake(conn, name, tcp).await?))
            }
        }
    }
}
