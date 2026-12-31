use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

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

/// Скорость передачи по последнему измеренному интервалу, байт/с.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransferRate {
    pub up: u64,
    pub down: u64,
}

/// Минимальное окно усреднения скорости.
///
/// GUI перерисовывается на каждом кадре (в том числе при движении мыши и
/// анимациях), поэтому более частые обращения к [`SpeedMeter::sample`] не
/// должны дробить интервал и давать пики на отдельных кадрах.
pub const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy)]
struct SpeedSample {
    at: Instant,
    up: u64,
    down: u64,
}

/// Расчёт скорости передачи по изменениям счётчиков за окно измерения.
///
/// Состояние принадлежит одному потребителю: для нескольких независимых
/// потребителей (например, GUI и CLI) создайте отдельный `SpeedMeter` на
/// каждого и передавайте снимки счётчиков.
#[derive(Debug, Default)]
pub struct SpeedMeter {
    last: Option<SpeedSample>,
    rate: TransferRate,
}

impl SpeedMeter {
    /// Обновляет скорость по текущим значениям счётчиков и времени `now`.
    ///
    /// Пока с последнего принятого замера прошло меньше
    /// [`MIN_SAMPLE_INTERVAL`], возвращается прежняя скорость без сдвига
    /// опорной точки: накопленные байты учтёт следующий полный интервал.
    pub fn sample(&mut self, now: Instant, up: u64, down: u64) -> TransferRate {
        let Some(last) = self.last else {
            self.last = Some(SpeedSample { at: now, up, down });
            self.rate = TransferRate::default();
            return self.rate;
        };
        let elapsed = now.saturating_duration_since(last.at);
        if elapsed < MIN_SAMPLE_INTERVAL {
            return self.rate;
        }
        let delta_up = counter_delta(last.up, up);
        let delta_down = counter_delta(last.down, down);
        self.rate = TransferRate {
            up: rate_per_second(delta_up, elapsed),
            down: rate_per_second(delta_down, elapsed),
        };
        self.last = Some(SpeedSample { at: now, up, down });
        self.rate
    }
}

/// Разница монотонного счётчика с учётом переполнения `u64`.
///
/// Скачок вниз меньше половины диапазона считается переносом через границу
/// `u64::MAX`; больший скачок — сбросом счётчика (например, новым сеансом),
/// который не должен давать фиктивную огромную скорость.
fn counter_delta(previous: u64, current: u64) -> u64 {
    if current >= previous {
        current - previous
    } else {
        let wrapped = current.wrapping_sub(previous);
        if wrapped < (1u64 << 63) {
            wrapped
        } else {
            0
        }
    }
}

fn rate_per_second(bytes: u64, elapsed: Duration) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let nanos = elapsed.as_nanos();
    if nanos == 0 {
        return 0;
    }
    let per_second = u128::from(bytes).saturating_mul(1_000_000_000) / nanos;
    per_second.min(u128::from(u64::MAX)) as u64
}

/// Счётчики трафика и встроенный расчёт скорости для одного потребителя.
///
/// `Stats` разделяется сетевыми задачами, но методы [`Stats::speed`] и
/// [`Stats::speed_at`] используют общее изменяемое состояние замера. Это
/// удобно для одиночного потребителя (например, строки состояния GUI);
/// нескольким независимым потребителям следует брать [`Stats::snapshot`] и
/// вести собственный [`SpeedMeter`].
#[derive(Debug, Default)]
pub struct Stats {
    pub active: AtomicUsize,
    pub total: AtomicU64,
    pub failed: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    speed: Mutex<SpeedMeter>,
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

    /// Скорость по интервалу между текущим и предыдущим обращением.
    ///
    /// Состояние замера одно на все вызовы: рассчитано на одного
    /// потребителя. Для нескольких потребителей используйте
    /// [`Stats::snapshot`] и собственный [`SpeedMeter`].
    pub fn speed(&self) -> TransferRate {
        self.speed_at(Instant::now())
    }

    /// То же, но с явным временем измерения (для детерминированных проверок).
    ///
    /// Как и [`Stats::speed`], делит состояние замера между всеми
    /// вызывающими.
    pub fn speed_at(&self, now: Instant) -> TransferRate {
        let up = self.bytes_up.load(Ordering::Relaxed);
        let down = self.bytes_down.load(Ordering::Relaxed);
        let mut meter = self.speed.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        meter.sample(now, up, down)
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
/// Возвращает доставленные байты по направлениям даже при ошибке и отдельно
/// результат передачи, чтобы вызывающий мог точно учесть и залогировать
/// частично переданные данные.
pub(crate) async fn relay_with_stats_detailed<A, B>(
    client: &mut A,
    server: &mut B,
    stats: &Stats,
) -> (u64, u64, io::Result<()>)
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut client = CountedStream::new(client, stats, Direction::Down);
    let mut server = CountedStream::new(server, stats, Direction::Up);
    let result = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    (server.written, client.written, result.map(|_| ()))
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
    let (up, down, result) = relay_with_stats_detailed(client, server, stats).await;
    result.map(|()| (up, down))
}

/// Записать данные в сторону сервера (клиент→сервер), учитывая каждую
/// успешную запись ровно один раз. Возвращает фактически записанные байты и
/// результат, чтобы при ошибке сохранить точный учёт уже доставленного.
pub(crate) async fn write_all_up<W>(writer: &mut W, data: &[u8], stats: &Stats) -> (u64, io::Result<()>)
where
    W: AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::AsyncWriteExt;
    let mut counted = CountedStream::new(writer, stats, Direction::Up);
    let result = counted.write_all(data).await;
    (counted.written, result)
}

/// Tunnel relay with first-ClientHello record splitting. Count application bytes,
/// excluding the extra TLS record header. Preserve TCP half-close semantics.
#[allow(dead_code)]
pub(crate) async fn relay_tunnel<A, B>(client: &mut A, server: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    relay_tunnel_inner(client, server, None, true).await
}

async fn relay_tunnel_inner<A, B>(
    client: &mut A,
    server: &mut B,
    stats: Option<&Stats>,
    tls_split: bool,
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
            match (stats, tls_split) {
                (Some(stats), true) => {
                    let mut report = |n: u64| {
                        up_app.fetch_add(n, Ordering::Relaxed);
                        stats.add_up(n);
                    };
                    crate::tls_split::forward_with_report(&mut cr, &mut sw, &mut report).await
                }
                (Some(stats), false) => {
                    let mut report = |n: u64| {
                        up_app.fetch_add(n, Ordering::Relaxed);
                        stats.add_up(n);
                    };
                    crate::tls_split::forward_unmodified_with_report(&mut cr, &mut sw, &mut report).await
                }
                (None, true) => crate::tls_split::forward(&mut cr, &mut sw).await,
                (None, false) => crate::tls_split::forward_unmodified(&mut cr, &mut sw).await,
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
/// направлениях, включая отмену активной сессии. Разделение ClientHello
/// включено (поведение по умолчанию для старых профилей).
#[allow(dead_code)]
pub(crate) async fn relay_tunnel_with_stats<A, B>(
    client: &mut A,
    server: &mut B,
    stats: &Stats,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    relay_tunnel_with_stats_split(client, server, stats, true).await
}

/// Пересылка туннеля с явным выбором разделения первого TLS ClientHello.
/// Вызывающий передаёт действующий режим профиля (`effective_tls_split`):
/// для защищённого upstream разделение сохраняется при обоих значениях настройки.
pub(crate) async fn relay_tunnel_with_stats_split<A, B>(
    client: &mut A,
    server: &mut B,
    stats: &Stats,
    tls_split: bool,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut client = CountedStream::new(client, stats, Direction::Down);
    relay_tunnel_inner(&mut client, server, Some(stats), tls_split).await
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::Waker;

    use super::*;

    const HELLO_LEN: usize = 79;
    const FIRST_LEN: usize = 70;
    const SPLIT_LEN: usize = 84;
    const SYNTHETIC_HEADER: usize = 5;

    fn client_hello() -> Vec<u8> {
        let host = b"video.example.test";
        let mut payload = vec![3, 3];
        payload.extend_from_slice(&[0; 32]);
        payload.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        payload.extend_from_slice(&((host.len() + 9) as u16).to_be_bytes());
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        payload.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        payload.push(0);
        payload.extend_from_slice(&(host.len() as u16).to_be_bytes());
        payload.extend_from_slice(host);
        let mut body = vec![1, 0, 0, payload.len() as u8];
        body.extend_from_slice(&payload);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(&body);
        record
    }

    #[derive(Clone, Copy, Debug)]
    enum Stop {
        Error,
        Pending,
    }

    struct MockStream {
        read: Vec<u8>,
        read_pos: usize,
        written: Vec<u8>,
        max_chunk: usize,
        accept_limit: Option<usize>,
        stop: Stop,
        shutdown_error: bool,
    }

    impl MockStream {
        fn new(read: &[u8]) -> Self {
            Self {
                read: read.to_vec(),
                read_pos: 0,
                written: Vec::new(),
                max_chunk: usize::MAX,
                accept_limit: None,
                stop: Stop::Error,
                shutdown_error: false,
            }
        }

        fn limited(read: &[u8], max_chunk: usize, accept_limit: usize, stop: Stop) -> Self {
            Self { accept_limit: Some(accept_limit), max_chunk, stop, ..Self::new(read) }
        }
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            if this.read_pos >= this.read.len() {
                return Poll::Ready(Ok(()));
            }
            let n = (this.read.len() - this.read_pos).min(buf.remaining());
            buf.put_slice(&this.read[this.read_pos..this.read_pos + n]);
            this.read_pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.as_mut().get_mut();
            let limit = match this.accept_limit {
                Some(max) => {
                    if this.written.len() >= max {
                        return match this.stop {
                            Stop::Error => Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "инъекция ошибки записи",
                            ))),
                            Stop::Pending => Poll::Pending,
                        };
                    }
                    this.max_chunk.min(max - this.written.len())
                }
                None => this.max_chunk,
            };
            let n = buf.len().min(limit);
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            this.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.as_mut().get_mut().shutdown_error {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "ошибка shutdown")))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_to_pending<F: Future>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        fut.as_mut().poll(&mut cx)
    }

    fn expected_up_bytes(accepted: usize) -> u64 {
        if accepted <= FIRST_LEN {
            accepted as u64
        } else {
            (FIRST_LEN + (accepted - FIRST_LEN).saturating_sub(SYNTHETIC_HEADER)) as u64
        }
    }

    #[tokio::test]
    async fn relay_tunnel_with_stats_counts_split_hello_excluding_synthetic_header() {
        let input = client_hello();
        assert_eq!(input.len(), HELLO_LEN);
        let down = b"down-response";
        for max_chunk in [1usize, 2, 3, 5, 7] {
            let mut client = MockStream::new(&input);
            client.max_chunk = 2;
            let mut server = MockStream::new(down);
            server.max_chunk = max_chunk;
            let stats = Stats::default();
            let (up, down_count) = relay_tunnel_with_stats(&mut client, &mut server, &stats).await.unwrap();
            assert_eq!(up, HELLO_LEN as u64, "max_chunk={max_chunk}");
            assert_eq!(down_count, down.len() as u64, "max_chunk={max_chunk}");
            assert_eq!(stats.bytes_up.load(Ordering::Relaxed), HELLO_LEN as u64);
            assert_eq!(stats.bytes_down.load(Ordering::Relaxed), down.len() as u64);
            assert_eq!(client.written, down);
            assert_eq!(server.written.len(), SPLIT_LEN, "max_chunk={max_chunk}");
            let first_len = 5 + u16::from_be_bytes([server.written[3], server.written[4]]) as usize;
            assert_eq!(first_len, FIRST_LEN);
            assert_eq!(&server.written[FIRST_LEN..FIRST_LEN + 5], &[0x16, 3, 1, 0, 9]);
        }
    }

    #[tokio::test]
    async fn relay_tunnel_without_split_does_not_subtract_bytes() {
        let cases: [&[u8]; 4] = [b"ab", b"abc", b"GET / HTTP/1.1\r\n\r\n", &[0x16, 3, 3, 0, 1, 2]];
        for input in cases {
            for max_chunk in [1usize, 2, 3] {
                let mut client = MockStream::new(input);
                let mut server = MockStream::new(b"");
                server.max_chunk = max_chunk;
                let stats = Stats::default();
                let (up, down) = relay_tunnel_with_stats(&mut client, &mut server, &stats).await.unwrap();
                assert_eq!(up, input.len() as u64, "max_chunk={max_chunk}");
                assert_eq!(down, 0);
                assert_eq!(stats.bytes_up.load(Ordering::Relaxed), input.len() as u64);
                assert_eq!(stats.bytes_down.load(Ordering::Relaxed), 0);
                assert_eq!(server.written, input);
            }
        }
    }

    #[tokio::test]
    async fn partial_write_error_keeps_only_delivered_application_bytes() {
        let input = client_hello();
        let cases = [
            (2usize, 2usize),
            (3, FIRST_LEN),
            (1, FIRST_LEN + 4),
            (4, FIRST_LEN + 8),
            (3, FIRST_LEN + 5),
            (5, FIRST_LEN + 12),
        ];
        for (max_chunk, accept_limit) in cases {
            assert!(accept_limit < SPLIT_LEN);
            let mut client = MockStream::new(&input);
            let mut server = MockStream::limited(&[], max_chunk, accept_limit, Stop::Error);
            let stats = Stats::default();
            let err = relay_tunnel_with_stats(&mut client, &mut server, &stats).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(server.written.len(), accept_limit);
            assert_eq!(stats.bytes_up.load(Ordering::Relaxed), expected_up_bytes(accept_limit));
            assert_eq!(stats.bytes_down.load(Ordering::Relaxed), 0);
        }

        let mut with_tail = input.clone();
        with_tail.extend_from_slice(b"trailing-after-hello");
        let tail_accept = 4usize;
        let accept_limit = SPLIT_LEN + tail_accept;
        let mut client = MockStream::new(&with_tail);
        let mut server = MockStream::limited(&[], 3, accept_limit, Stop::Error);
        let stats = Stats::default();
        let err = relay_tunnel_with_stats(&mut client, &mut server, &stats).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(server.written.len(), accept_limit);
        assert_eq!(stats.bytes_up.load(Ordering::Relaxed), HELLO_LEN as u64 + tail_accept as u64);
    }

    #[tokio::test]
    async fn write_all_up_returns_exact_partial_bytes_on_error() {
        let data = b"0123456789abcdef";
        for (max_chunk, accept_limit) in [(1usize, 0usize), (1, 1), (3, 5), (7, data.len() - 1)] {
            let mut writer = MockStream::limited(&[], max_chunk, accept_limit, Stop::Error);
            let stats = Stats::default();
            let (written, result) = write_all_up(&mut writer, data, &stats).await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(written, accept_limit as u64);
            assert_eq!(writer.written.as_slice(), &data[..accept_limit]);
            assert_eq!(stats.bytes_up.load(Ordering::Relaxed), accept_limit as u64);
            assert_eq!(stats.bytes_down.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn write_all_up_counts_full_data_once_with_short_writes() {
        let data = b"0123456789abcdef";
        for max_chunk in [1usize, 3, 5, 16] {
            let mut writer = MockStream::new(&[]);
            writer.max_chunk = max_chunk;
            let stats = Stats::default();
            let (written, result) = write_all_up(&mut writer, data, &stats).await;
            result.unwrap();
            assert_eq!(written, data.len() as u64);
            assert_eq!(writer.written.as_slice(), data);
            assert_eq!(stats.bytes_up.load(Ordering::Relaxed), data.len() as u64);
            assert_eq!(stats.bytes_down.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn relay_with_stats_detailed_returns_delivered_bytes_on_error() {
        let input = b"client-to-server-payload";
        for (max_chunk, accept_limit) in [(1usize, 0usize), (1, 1), (3, 5), (4, input.len() - 1)] {
            let mut client = MockStream::new(input);
            let mut server = MockStream::limited(&[], max_chunk, accept_limit, Stop::Error);
            let stats = Stats::default();
            let (up, down, result) = relay_with_stats_detailed(&mut client, &mut server, &stats).await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(up, accept_limit as u64);
            assert_eq!(down, 0);
            assert_eq!(server.written.as_slice(), &input[..accept_limit]);
            assert_eq!(stats.bytes_up.load(Ordering::Relaxed), up);
            assert_eq!(stats.bytes_down.load(Ordering::Relaxed), down);
        }
    }

    #[tokio::test]
    async fn cancelled_partial_writes_keep_only_delivered_application_bytes() {
        let input = client_hello();
        let cases = [
            (2usize, 2usize),
            (3, FIRST_LEN),
            (1, FIRST_LEN + 4),
            (4, FIRST_LEN + 8),
            (3, FIRST_LEN + 5),
            (5, FIRST_LEN + 12),
        ];
        for (max_chunk, accept_limit) in cases {
            assert!(accept_limit < SPLIT_LEN);
            let mut client = MockStream::new(&input);
            let mut server = MockStream::limited(&[], max_chunk, accept_limit, Stop::Pending);
            let stats = Stats::default();
            let outcome = {
                let mut fut = std::pin::pin!(relay_tunnel_with_stats(&mut client, &mut server, &stats));
                poll_to_pending(fut.as_mut())
            };
            assert!(matches!(outcome, Poll::Pending), "max_chunk={max_chunk}, limit={accept_limit}");
            assert_eq!(server.written.len(), accept_limit);
            assert_eq!(stats.bytes_up.load(Ordering::Relaxed), expected_up_bytes(accept_limit));
            assert_eq!(stats.bytes_down.load(Ordering::Relaxed), 0);
        }

        let mut with_tail = input.clone();
        with_tail.extend_from_slice(b"trailing-after-hello");
        let tail_accept = 4usize;
        let accept_limit = SPLIT_LEN + tail_accept;
        let mut client = MockStream::new(&with_tail);
        let mut server = MockStream::limited(&[], 3, accept_limit, Stop::Pending);
        let stats = Stats::default();
        let outcome = {
            let mut fut = std::pin::pin!(relay_tunnel_with_stats(&mut client, &mut server, &stats));
            poll_to_pending(fut.as_mut())
        };
        assert!(matches!(outcome, Poll::Pending));
        assert_eq!(server.written.len(), accept_limit);
        assert_eq!(stats.bytes_up.load(Ordering::Relaxed), HELLO_LEN as u64 + tail_accept as u64);
    }

    #[tokio::test]
    async fn shutdown_error_after_split_stays_non_fatal_and_keeps_application_counts() {
        let input = client_hello();
        let mut client = MockStream::new(&input);
        let mut server = MockStream::new(&[]);
        server.shutdown_error = true;
        let stats = Stats::default();
        let (up, down) = relay_tunnel_with_stats(&mut client, &mut server, &stats).await.unwrap();
        assert_eq!(up, HELLO_LEN as u64);
        assert_eq!(down, 0);
        assert_eq!(stats.bytes_up.load(Ordering::Relaxed), HELLO_LEN as u64);
        assert_eq!(server.written.len(), SPLIT_LEN);
    }

    #[tokio::test]
    async fn shutdown_error_on_empty_tunnel_stays_non_fatal_and_keeps_zero_counts() {
        for (client_shutdown_error, server_shutdown_error) in [(false, true), (true, false), (true, true)] {
            let mut client = MockStream::new(&[]);
            let mut server = MockStream::new(&[]);
            client.shutdown_error = client_shutdown_error;
            server.shutdown_error = server_shutdown_error;
            let stats = Stats::default();
            let (up, down) = relay_tunnel_with_stats(&mut client, &mut server, &stats).await.unwrap();
            assert_eq!(
                (up, down),
                (0, 0),
                "client_shutdown_error={client_shutdown_error}, server_shutdown_error={server_shutdown_error}"
            );
            assert_eq!(
                stats.bytes_up.load(Ordering::Relaxed),
                0,
                "client_shutdown_error={client_shutdown_error}, server_shutdown_error={server_shutdown_error}"
            );
            assert_eq!(
                stats.bytes_down.load(Ordering::Relaxed),
                0,
                "client_shutdown_error={client_shutdown_error}, server_shutdown_error={server_shutdown_error}"
            );
        }
    }

    #[test]
    fn speed_is_zero_until_an_interval_with_traffic_is_measured() {
        let stats = Stats::default();
        let t0 = Instant::now();
        // Первое обращение задаёт опорную точку и не считает накопленные ранее байты.
        assert_eq!(stats.speed_at(t0), TransferRate::default());

        stats.add_bytes(1500, 600);
        let window = MIN_SAMPLE_INTERVAL;
        let expected = |bytes: u64| -> u64 {
            (u128::from(bytes) * 1_000_000_000 / window.as_nanos()).min(u128::from(u64::MAX)) as u64
        };
        assert_eq!(stats.speed_at(t0 + window), TransferRate { up: expected(1500), down: expected(600) });

        // Следующий интервал считается только по новым байтам, а не по сумме.
        let t1 = t0 + window;
        let interval = Duration::from_secs(1);
        stats.add_bytes(500, 0);
        assert_eq!(stats.speed_at(t1 + interval), TransferRate { up: 500, down: 0 });

        // Без нового трафика скорость падает до нуля, суммарные счётчики сохраняются.
        assert_eq!(stats.speed_at(t1 + interval * 2), TransferRate::default());
        assert_eq!(stats.snapshot().bytes_up, 2000);
        assert_eq!(stats.snapshot().bytes_down, 600);
    }

    #[test]
    fn speed_zero_elapsed_keeps_previous_rate_and_accumulates_bytes() {
        let stats = Stats::default();
        let t0 = Instant::now();
        assert_eq!(stats.speed_at(t0), TransferRate::default());

        stats.add_bytes(1000, 0);
        let first = stats.speed_at(t0 + Duration::from_secs(1));
        assert_eq!(first, TransferRate { up: 1000, down: 0 });

        // Повтор в ту же отметку не делит на ноль и сохраняет последнюю скорость.
        stats.add_bytes(250, 500);
        assert_eq!(stats.speed_at(t0 + Duration::from_secs(1)), first);

        // Накопленные за нулевой интервал байты попадают в следующий интервал.
        assert_eq!(stats.speed_at(t0 + Duration::from_secs(2)), TransferRate { up: 250, down: 500 });
    }

    #[test]
    fn speed_minimum_window_suppresses_per_frame_spikes_and_keeps_baseline() {
        let mut meter = SpeedMeter::default();
        let t0 = Instant::now();
        assert_eq!(meter.sample(t0, 0, 0), TransferRate::default());

        // Кадр через 2 мс после трафика: без минимального окна получилось бы
        // 1500 Б / 2 мс = 750 000 Б/с. Опорная точка не должна сдвигаться.
        assert_eq!(meter.sample(t0 + Duration::from_millis(2), 1500, 750), TransferRate::default());
        assert_eq!(meter.sample(t0 + Duration::from_millis(250), 1500, 750), TransferRate::default());

        // Ровно полное окно принимается и учитывает все накопленные байты.
        let t1 = t0 + MIN_SAMPLE_INTERVAL;
        let full = TransferRate { up: 3000, down: 1500 };
        assert_eq!(meter.sample(t1, 1500, 750), full);

        // Быстрые кадры после принятого замера возвращают прежнюю скорость,
        // не обнуляют её и не дробят следующий интервал.
        assert_eq!(meter.sample(t1 + Duration::from_millis(2), 3000, 1500), full);
        assert_eq!(meter.sample(t1 + MIN_SAMPLE_INTERVAL - Duration::from_millis(1), 3000, 1500), full);

        // На следующем полном окне новые байты усредняются за всё окно.
        let t2 = t1 + MIN_SAMPLE_INTERVAL;
        assert_eq!(meter.sample(t2, 3000, 1500), TransferRate { up: 3000, down: 1500 });

        // Обратный ход времени не сдвигает опорную точку и не делит на ноль.
        assert_eq!(meter.sample(t2, 4500, 3000), TransferRate { up: 3000, down: 1500 });
        assert_eq!(meter.sample(t2 + MIN_SAMPLE_INTERVAL, 4500, 3000), TransferRate { up: 3000, down: 3000 });
    }

    #[test]
    fn speed_stats_rapid_frames_do_not_spike_or_shift_window() {
        let stats = Stats::default();
        let t0 = Instant::now();
        assert_eq!(stats.speed_at(t0), TransferRate::default());

        stats.add_bytes(1536, 1024);
        assert_eq!(stats.speed_at(t0 + Duration::from_millis(2)), TransferRate::default());
        assert_eq!(stats.speed_at(t0 + Duration::from_millis(250)), TransferRate::default());

        let full = TransferRate { up: 3072, down: 2048 };
        assert_eq!(stats.speed_at(t0 + MIN_SAMPLE_INTERVAL), full);

        // Новый трафик в быстром кадре не даёт пика и не обнуляет скорость.
        stats.add_bytes(1536, 1024);
        assert_eq!(stats.speed_at(t0 + MIN_SAMPLE_INTERVAL + Duration::from_millis(10)), full);
        assert_eq!(stats.speed_at(t0 + MIN_SAMPLE_INTERVAL * 2), full);
    }

    #[test]
    fn speed_handles_counter_overflow_and_reset() {
        assert_eq!(counter_delta(10, 25), 15);
        assert_eq!(counter_delta(25, 25), 0);
        assert_eq!(counter_delta(1_000_000, 1_000), 0, "сброс не должен давать огромную дельту");
        assert_eq!(counter_delta(u64::MAX - 9, 5), 15, "перенос через границу u64");
        assert_eq!(counter_delta(1u64 << 63, 0), 0, "ровно половина диапазона считается сбросом");

        let stats = Stats::default();
        let t0 = Instant::now();
        stats.bytes_up.store(u64::MAX - 999, Ordering::Relaxed);
        stats.bytes_down.store(1_000_000, Ordering::Relaxed);
        assert_eq!(stats.speed_at(t0), TransferRate::default());

        // up: (MAX-999) + 1000 = 0 (перенос) → дельта 1000.
        // down: сброс 1_000_000 → 1000 → дельта 0, без фиктивного всплеска.
        stats.bytes_up.fetch_add(1000, Ordering::Relaxed);
        stats.bytes_down.store(1000, Ordering::Relaxed);
        assert_eq!(stats.speed_at(t0 + Duration::from_secs(1)), TransferRate { up: 1000, down: 0 });

        // После сброса и переноса опорная точка обновлена: новые байты снова считаются.
        stats.bytes_up.fetch_add(250, Ordering::Relaxed);
        stats.bytes_down.fetch_add(500, Ordering::Relaxed);
        assert_eq!(stats.speed_at(t0 + Duration::from_secs(2)), TransferRate { up: 250, down: 500 });
    }

    #[test]
    fn rate_calculation_saturates_and_handles_zero_inputs() {
        assert_eq!(rate_per_second(0, Duration::from_secs(1)), 0);
        assert_eq!(rate_per_second(1000, Duration::ZERO), 0);
        assert_eq!(rate_per_second(1500, Duration::from_millis(500)), 3000);
        assert_eq!(rate_per_second(u64::MAX, Duration::from_nanos(1)), u64::MAX);

        let stats = Stats::default();
        let t0 = Instant::now();
        assert_eq!(stats.speed_at(t0), TransferRate::default());
        stats.bytes_up.store(u64::MAX, Ordering::Relaxed);
        stats.bytes_down.store(0, Ordering::Relaxed);
        assert_eq!(stats.speed_at(t0 + MIN_SAMPLE_INTERVAL), TransferRate { up: u64::MAX, down: 0 });
    }
}
