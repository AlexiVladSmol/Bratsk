use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Двунаправленная пересылка. Возвращает (клиент→сервер, сервер→клиент) байт.
///
/// Байты засчитываются по каждой успешной записи, поэтому при обрыве
/// возвращаются уже фактически переданные байты. Ошибки передачи остаются
/// видимыми в журнале; ошибка завершающей записи после переданных данных
/// классифицируется отдельно.
pub async fn relay<A, B>(client: &mut A, server: &mut B) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let stats = Stats::default();
    match relay_with_stats(client, server, &stats).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("пересылка прервана: {e}");
            (stats.bytes_up.load(Ordering::Relaxed), stats.bytes_down.load(Ordering::Relaxed))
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

    #[allow(dead_code)]
    pub(crate) fn add_bytes(&self, up: u64, down: u64) {
        self.bytes_up.fetch_add(up, Ordering::Relaxed);
        self.bytes_down.fetch_add(down, Ordering::Relaxed);
    }

    fn add_up(&self, n: u64) {
        self.bytes_up.fetch_add(n, Ordering::Relaxed);
    }

    fn add_down(&self, n: u64) {
        self.bytes_down.fetch_add(n, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Up,
    Down,
}

impl Direction {
    fn label(self) -> &'static str {
        match self {
            Direction::Up => "клиент→сервер",
            Direction::Down => "сервер→клиент",
        }
    }
}

/// Поток, учитывающий только успешно записанные байты в выбранном
/// направлении. Ошибка завершающей записи после переданных данных не
/// превращает штатное закрытие в сбой, но фиксируется в журнале отдельно.
pub(crate) struct CountedStream<'a, S: ?Sized> {
    inner: &'a mut S,
    stats: &'a Stats,
    direction: Direction,
    written: u64,
    shutdown_error_logged: bool,
}

impl<'a, S: ?Sized> CountedStream<'a, S> {
    pub(crate) fn new(inner: &'a mut S, stats: &'a Stats, direction: Direction) -> Self {
        Self { inner, stats, direction, written: 0, shutdown_error_logged: false }
    }

    fn record(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        let n = n as u64;
        self.written += n;
        match self.direction {
            Direction::Up => self.stats.add_up(n),
            Direction::Down => self.stats.add_down(n),
        }
    }
}

impl<S: AsyncRead + Unpin + ?Sized> AsyncRead for CountedStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.as_mut().get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin + ?Sized> AsyncWrite for CountedStream<'_, S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut *this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.record(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut *this.inner).poll_shutdown(cx) {
            Poll::Ready(Err(e)) => {
                if !this.shutdown_error_logged {
                    this.shutdown_error_logged = true;
                    tracing::debug!(
                        "ошибка завершения записи после {} Б ({}): {e}",
                        this.written,
                        this.direction.label()
                    );
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                this.record(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Обёртка для половины потока внутри `relay_tunnel`: отделяет ошибку
/// завершающего shutdown от ошибки передачи.
struct ShutdownWriter<'a, W> {
    inner: W,
    direction: Direction,
    written: u64,
    app_written: Option<&'a AtomicU64>,
    shutdown_error_logged: bool,
}

impl<'a, W> ShutdownWriter<'a, W> {
    fn new(inner: W, direction: Direction, app_written: Option<&'a AtomicU64>) -> Self {
        Self { inner, direction, written: 0, app_written, shutdown_error_logged: false }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ShutdownWriter<'_, W> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.written += n as u64;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Ready(Err(e)) => {
                if !this.shutdown_error_logged {
                    this.shutdown_error_logged = true;
                    let written = this.app_written.map_or(this.written, |c| c.load(Ordering::Relaxed));
                    tracing::debug!(
                        "ошибка завершения записи после {} Б ({}): {e}",
                        written,
                        this.direction.label()
                    );
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                this.written += n as u64;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Двунаправленная пересылка с немедленным учётом успешных записей.
/// Возвращает (клиент→сервер, сервер→клиент) байт при успешном завершении;
/// при обрыве уже записанные байты остаются в `stats`, а ошибка возвращается.
pub(crate) async fn relay_with_stats<A, B>(
    client: &mut A,
    server: &mut B,
    stats: &Stats,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut client = CountedStream::new(client, stats, Direction::Down);
    let mut server = CountedStream::new(server, stats, Direction::Up);
    tokio::io::copy_bidirectional(&mut client, &mut server).await
}

/// Записать данные в сторону сервера (клиент→сервер), учитывая каждую
/// успешную запись ровно один раз.
pub(crate) async fn write_all_up<W>(writer: &mut W, data: &[u8], stats: &Stats) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::AsyncWriteExt;
    let mut counted = CountedStream::new(writer, stats, Direction::Up);
    counted.write_all(data).await
}

/// Tunnel relay with first-ClientHello record splitting. Count application bytes,
/// excluding the extra TLS record header. Preserve TCP half-close semantics.
#[allow(dead_code)]
pub(crate) async fn relay_tunnel<A, B>(client: &mut A, server: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    relay_tunnel_inner(client, server, None).await
}

async fn relay_tunnel_inner<A, B>(
    client: &mut A,
    server: &mut B,
    stats: Option<&Stats>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::AsyncWriteExt;
    let (mut cr, cw) = tokio::io::split(client);
    let (mut sr, sw) = tokio::io::split(server);
    let up_app = AtomicU64::new(0);
    let mut cw = ShutdownWriter::new(cw, Direction::Down, None);
    let mut sw = ShutdownWriter::new(sw, Direction::Up, stats.map(|_| &up_app));
    tokio::try_join!(
        async {
            match stats {
                Some(stats) => {
                    let mut report = |n: u64| {
                        up_app.fetch_add(n, Ordering::Relaxed);
                        stats.add_up(n);
                    };
                    crate::tls_split::forward_with_report(&mut cr, &mut sw, &mut report).await
                }
                None => crate::tls_split::forward(&mut cr, &mut sw).await,
            }
        },
        async {
            let n = tokio::io::copy(&mut sr, &mut cw).await?;
            cw.shutdown().await?;
            Ok(n)
        }
    )
}

/// Пересылка туннеля с немедленным учётом записанных байт в обоих
/// направлениях, включая отмену активной сессии.
pub(crate) async fn relay_tunnel_with_stats<A, B>(
    client: &mut A,
    server: &mut B,
    stats: &Stats,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut client = CountedStream::new(client, stats, Direction::Down);
    relay_tunnel_inner(&mut client, server, Some(stats)).await
}
