//! Локальный прокси-сервер (режим «Системный прокси»).
//!
//! На одном порту принимает и HTTP-прокси запросы, и SOCKS5 (протокол
//! определяется по первому байту: начало HTTP-метода — HTTP-запрос, остальное —
//! SOCKS5 с ранней проверкой версии) и отправляет соединения через [`Upstream`].

mod http;
mod socks;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use crate::error::{Error, Result};
use crate::relay::Stats;
use crate::upstream::Upstream;

/// Сколько ждём от локального клиента запрос (CONNECT / SOCKS5-рукопожатие).
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Предельное время штатного завершения активных соединений при остановке.
///
/// После отмены `shutdown` слушатель закрывается сразу и новые подключения
/// не принимаются. Уже обслуживаемые сессии продолжают работу до этого срока;
/// по его истечении оставшиеся соединения принудительно прерываются (сессии
/// не считаются сбойными, уже переданные байты сохраняются в статистике).
pub const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Максимум одновременно обслуживаемых подключений на один экземпляр прокси.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Проверяет, разрешено ли слушать локальный прокси на `addr`.
///
/// По умолчанию разрешены только loopback-адреса (127.0.0.0/8 и ::1).
/// Wildcard (0.0.0.0, ::) и внешние адреса требуют явного `allow_external`.
pub fn check_listen_policy(addr: SocketAddr, allow_external: bool) -> Result<()> {
    if allow_external || addr.ip().is_loopback() {
        return Ok(());
    }
    Err(Error::Config(format!(
        "адрес локального прокси {addr} доступен другим устройствам: \
         без явного разрешения разрешены только локальные адреса (127.0.0.1 или ::1)"
    )))
}

/// Адрес, который следует указать в настройках системного прокси для `listen`.
///
/// Для wildcard берётся loopback того же семейства с сохранением порта:
/// `0.0.0.0:port` → `127.0.0.1:port`, `[::]:port` → `[::1]:port`.
/// Остальные адреса (включая явно разрешённые внешние) не меняются.
pub fn system_proxy_addr(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// Уменьшает `stats.active` при любом завершении сессии, включая панику.
struct ActiveGuard<'a>(&'a Stats);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct LocalProxy {
    upstream: Arc<Upstream>,
    stats: Arc<Stats>,
    max_connections: usize,
}

impl LocalProxy {
    pub fn new(upstream: Arc<Upstream>) -> Self {
        Self::with_max_connections(upstream, MAX_CONCURRENT_CONNECTIONS)
    }

    /// Создать прокси с заданным лимитом одновременных подключений
    /// (для тестов; рабочий лимит — [`MAX_CONCURRENT_CONNECTIONS`]).
    pub fn with_max_connections(upstream: Arc<Upstream>, max_connections: usize) -> Self {
        Self { upstream, stats: Arc::new(Stats::default()), max_connections }
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    /// Принимает соединения, пока не отменён `shutdown`. При отмене сразу
    /// закрывает слушатель, даёт активным соединениям ограниченное время
    /// ([`GRACEFUL_DRAIN_TIMEOUT`]) завершиться штатно и затем принудительно
    /// прерывает оставшиеся.
    pub async fn serve(&self, listener: TcpListener, shutdown: CancellationToken) -> Result<()> {
        let local = listener.local_addr()?;
        info!(
            "локальный прокси слушает {local} (HTTP и SOCKS5) → профиль «{}» [{} {}:{}]",
            self.upstream.profile().name,
            self.upstream.profile().kind_label(),
            self.upstream.profile().host,
            self.upstream.profile().port,
        );
        if let Some(w) = self.upstream.profile().security_warning() {
            warn!("{w}");
        }

        let limit = Arc::new(Semaphore::new(self.max_connections));
        let tracker = TaskTracker::new();
        let forced = Arc::new(AtomicUsize::new(0));
        loop {
            let (sock, peer) = tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                r = listener.accept() => match r {
                    Ok(v) => v,
                    Err(e) => {
                        // Например, исчерпаны дескрипторы — не роняем сервер.
                        warn!("accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            // Слот берём без ожидания: при исчерпании лимита новое подключение
            // сразу закрывается и не ставится в очередь.
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                debug!(
                    "{peer}: отклонено — достигнут лимит {} одновременных подключений",
                    self.max_connections
                );
                drop(sock);
                continue;
            };
            let up = self.upstream.clone();
            let stats = self.stats.clone();
            let token = shutdown.clone();
            let forced = forced.clone();
            tracker.spawn(async move {
                let _permit = permit;
                stats.active.fetch_add(1, Ordering::Relaxed);
                let _active = ActiveGuard(&stats);
                stats.total.fetch_add(1, Ordering::Relaxed);
                if token.is_cancelled() {
                    return;
                }
                let mut session = std::pin::pin!(handle(sock, peer, &up, &stats));
                let done = tokio::select! {
                    biased;
                    _ = token.cancelled() => None,
                    r = session.as_mut() => Some(r),
                };
                let result = match done {
                    Some(result) => result,
                    None => match tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, session.as_mut()).await {
                        Ok(result) => result,
                        Err(_) => {
                            forced.fetch_add(1, Ordering::Relaxed);
                            debug!(
                                "{peer}: штатное завершение при остановке не уложилось \
                                     в {GRACEFUL_DRAIN_TIMEOUT:?}, соединение прервано принудительно"
                            );
                            Ok(())
                        }
                    },
                };
                if let Err(e) = result {
                    stats.failed.fetch_add(1, Ordering::Relaxed);
                    warn!("{peer}: {e}");
                }
            });
        }
        drop(listener);
        tracker.close();
        tracker.wait().await;
        let forced = forced.load(Ordering::Relaxed);
        if forced == 0 {
            info!("локальный прокси остановлен");
        } else {
            info!(
                "локальный прокси остановлен: соединений, не завершившихся за \
                 {GRACEFUL_DRAIN_TIMEOUT:?}, принудительно прервано: {forced}"
            );
        }
        Ok(())
    }
}

async fn handle(sock: TcpStream, peer: SocketAddr, up: &Upstream, stats: &Stats) -> Result<()> {
    let _ = sock.set_nodelay(true);
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, sock.peek(&mut first))
        .await
        .map_err(|_| Error::Timeout("запрос от локального клиента"))??;
    if n == 0 {
        debug!("{peer}: закрыл соединение без данных");
        return Ok(());
    }
    if is_http_method_start(first[0]) {
        http::serve(sock, peer, up, stats).await
    } else {
        // Не начало HTTP-метода: разбираем как SOCKS5, чтобы сразу проверить
        // версию приветствия (в том числе отклонить SOCKS4 с 0x04), а не
        // ждать полного HTTP-заголовка до истечения таймаута.
        socks::serve(sock, peer, up, stats).await
    }
}

/// Может ли байт начинать HTTP-метод (`token` по RFC 9110).
fn is_http_method_start(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn log_closed(peer: SocketAddr, target: &dyn std::fmt::Display, up: u64, down: u64) {
    debug!("{peer} → {target}: закрыто, ↑{up} Б ↓{down} Б");
}
