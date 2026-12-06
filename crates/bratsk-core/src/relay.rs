use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite};

/// Двунаправленная пересылка. Возвращает (клиент→сервер, сервер→клиент) байт.
pub async fn relay<A, B>(client: &mut A, server: &mut B) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    match copy_bidirectional(client, server).await {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("пересылка прервана: {e}");
            (0, 0)
        }
    }
}

/// Счётчики для строки состояния в GUI.
#[derive(Debug, Default)]
pub struct Stats {
    pub active: AtomicUsize,
    pub total: AtomicU64,
    pub failed: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub active: usize,
    pub total: u64,
    pub failed: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

impl Stats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            active: self.active.load(Ordering::Relaxed),
            total: self.total.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn add_bytes(&self, up: u64, down: u64) {
        self.bytes_up.fetch_add(up, Ordering::Relaxed);
        self.bytes_down.fetch_add(down, Ordering::Relaxed);
    }
}

/// Tunnel relay with first-ClientHello record splitting. Count application bytes,
/// excluding the extra TLS record header. Preserve TCP half-close semantics.
pub(crate) async fn relay_tunnel<A, B>(client: &mut A, server: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::AsyncWriteExt;
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    tokio::try_join!(crate::tls_split::forward(&mut cr, &mut sw), async {
        let n = tokio::io::copy(&mut sr, &mut cw).await?;
        cw.shutdown().await?;
        Ok(n)
    })
}
