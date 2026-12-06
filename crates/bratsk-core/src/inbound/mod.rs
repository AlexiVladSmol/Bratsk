//! Локальный прокси-сервер (режим «Системный прокси»).
//!
//! На одном порту принимает и HTTP-прокси запросы, и SOCKS5 (протокол
//! определяется по первому байту) и отправляет соединения через [`Upstream`].

mod http;
mod socks;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

use crate::error::{Error, Result};
use crate::relay::Stats;
use crate::upstream::Upstream;

/// Сколько ждём от локального клиента запрос (CONNECT / SOCKS5-рукопожатие).
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct LocalProxy {
    upstream: Arc<Upstream>,
    stats: Arc<Stats>,
}

impl LocalProxy {
    pub fn new(upstream: Arc<Upstream>) -> Self {
        Self { upstream, stats: Arc::new(Stats::default()) }
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    /// Принимает соединения, пока не отменён `shutdown`. При отмене
    /// закрывает и все активные соединения («Стоп» в GUI).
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

        let tracker = TaskTracker::new();
        loop {
            let (sock, peer) = tokio::select! {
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
            let up = self.upstream.clone();
            let stats = self.stats.clone();
            let token = shutdown.clone();
            tracker.spawn(async move {
                stats.active.fetch_add(1, Ordering::Relaxed);
                stats.total.fetch_add(1, Ordering::Relaxed);
                tokio::select! {
                    _ = token.cancelled() => {}
                    r = handle(sock, peer, &up, &stats) => if let Err(e) = r {
                        stats.failed.fetch_add(1, Ordering::Relaxed);
                        warn!("{peer}: {e}");
                    }
                }
                stats.active.fetch_sub(1, Ordering::Relaxed);
            });
        }
        drop(listener);
        tracker.close();
        tracker.wait().await;
        info!("локальный прокси остановлен");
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
    if first[0] == 0x05 {
        socks::serve(sock, peer, up, stats).await
    } else {
        http::serve(sock, peer, up, stats).await
    }
}

fn log_closed(peer: SocketAddr, target: &dyn std::fmt::Display, up: u64, down: u64) {
    debug!("{peer} → {target}: закрыто, ↑{up} Б ↓{down} Б");
}
