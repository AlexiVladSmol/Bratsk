//! Reframe the first ClientHello without decrypting TLS or changing its handshake.
//! Inspired by the TLS-record splitting in the user's squid-client reference.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_RECORD: usize = 16 * 1024;
const RECORD_HEADER_LEN: u64 = 5;

/// Only inspect client -> server data. The reverse direction runs concurrently,
/// so server-first protocols (SSH/SMTP) do not wait for this inspection.
pub(crate) async fn forward<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut report = |_| {};
    forward_with_report(reader, writer, &mut report).await
}

/// Same as [`forward`], but reports application bytes after every successful
/// write. The synthetic header of the second TLS record is not reported.
pub(crate) async fn forward_with_report<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    report: &mut F,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
    F: FnMut(u64),
{
    let mut accounted = AccountingWriter { inner: writer, report, skip: 0 };
    let prefix_len = forward_prefix(reader, &mut accounted).await?;
    let count = prefix_len + tokio::io::copy(reader, &mut accounted).await?;
    accounted.shutdown().await?;
    Ok(count)
}

/// Passes client -> server data unchanged when splitting is disabled.
/// No TLS record is buffered, inspected, or reframed.
pub(crate) async fn forward_unmodified<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut report = |_| {};
    forward_unmodified_with_report(reader, writer, &mut report).await
}

/// Same as [`forward_unmodified`], but reports every written application byte.
pub(crate) async fn forward_unmodified_with_report<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    report: &mut F,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
    F: FnMut(u64),
{
    let mut accounted = AccountingWriter { inner: writer, report, skip: 0 };
    let count = tokio::io::copy(reader, &mut accounted).await?;
    accounted.shutdown().await?;
    Ok(count)
}

/// Sends the optional TLS prefix. Its buffer lives only inside this function
/// and is released before the long-lived copy starts.
async fn forward_prefix<R, W, F>(
    reader: &mut R,
    writer: &mut AccountingWriter<'_, '_, W, F>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
    F: FnMut(u64),
{
    let mut first = [0; 1];
    if reader.read(&mut first).await? == 0 {
        return Ok(0);
    }
    if first[0] != 0x16 {
        writer.write_all(&first).await?;
        return Ok(1);
    }

    // Allocate only a small header buffer first. The record buffer grows only
    // after a valid TLS record header and only as bytes arrive.
    let mut prefix = Vec::with_capacity(6);
    prefix.push(first[0]);
    tokio::time::timeout(Duration::from_secs(1), async {
        fill(reader, &mut prefix, 6).await?;
        if valid_header(&prefix) {
            let record_len = 5 + u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
            fill(reader, &mut prefix, record_len).await?;
        }
        Ok::<_, io::Error>(())
    })
    .await
    .unwrap_or(Ok(()))?;

    let len = prefix.len() as u64;
    if let Some(cut) = split_cut(&prefix) {
        let payload_len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
        let first_len = 5 + cut;
        prefix[3..5].copy_from_slice(&(cut as u16).to_be_bytes());
        writer.write_all(&prefix[..first_len]).await?;
        writer.flush().await?;
        let remaining = prefix.len() - first_len;
        prefix.copy_within(first_len.., 5);
        prefix[3..5].copy_from_slice(&((payload_len - cut) as u16).to_be_bytes());
        writer.skip = RECORD_HEADER_LEN;
        writer.write_all(&prefix[..5 + remaining]).await?;
        writer.flush().await?;
        tracing::debug!("TLS ClientHello: отправлен двумя записями");
    } else {
        writer.write_all(&prefix).await?;
    }
    Ok(len)
}

/// Passes writes through unchanged and reports only application bytes.
/// A prefix can be skipped across any number of partial writes.
struct AccountingWriter<'a, 'b, W: ?Sized, F> {
    inner: &'a mut W,
    report: &'b mut F,
    skip: u64,
}

impl<W: ?Sized, F: FnMut(u64)> AccountingWriter<'_, '_, W, F> {
    fn on_written(&mut self, n: usize) {
        let n = n as u64;
        let skipped = self.skip.min(n);
        self.skip -= skipped;
        let application = n - skipped;
        if application != 0 {
            (self.report)(application);
        }
    }
}

impl<W, F> AsyncWrite for AccountingWriter<'_, '_, W, F>
where
    W: AsyncWrite + Unpin + ?Sized,
    F: FnMut(u64),
{
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut *this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.on_written(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.as_mut().get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                this.on_written(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

async fn fill<R: AsyncRead + Unpin + ?Sized>(r: &mut R, buf: &mut Vec<u8>, size: usize) -> io::Result<()> {
    let mut chunk = [0; 4096];
    while buf.len() < size {
        let limit = chunk.len().min(size - buf.len());
        let n = r.read(&mut chunk[..limit]).await?;
        if n == 0 {
            break;
        }
        let new_len = buf.len() + n;
        if new_len > buf.capacity() {
            let capacity = buf.capacity().saturating_mul(2).max(new_len).min(size);
            buf.reserve_exact(capacity - buf.len());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

fn valid_header(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && bytes[0] == 0x16
        && bytes[1] == 3
        && bytes[2] <= 3
        && bytes[5] == 1
        && (2..=MAX_RECORD).contains(&(u16::from_be_bytes([bytes[3], bytes[4]]) as usize))
}

fn split_cut(bytes: &[u8]) -> Option<usize> {
    if !valid_header(bytes) || bytes.len() < 7 {
        return None;
    }
    let size = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let body = &bytes[5..];
    let available = &body[..body.len().min(size)];
    // Even a fragmented ClientHello may be split inside its handshake header.
    Some(sni_cut(available).unwrap_or(2).min(available.len() - 1))
}

#[cfg(test)]
fn split(bytes: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let cut = split_cut(bytes)?;
    let size = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let body = &bytes[5..];
    let record = |length: usize, data: &[u8]| {
        let mut out = bytes[..3].to_vec();
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    };
    Some((record(cut, &body[..cut]), record(size - cut, &body[cut..])))
}

/// Parse only bounded slices: malformed extensions cannot select an offset
/// outside the ClientHello, SNI extension, or server-name list.
fn sni_cut(body: &[u8]) -> Option<usize> {
    let length = u32::from_be_bytes([0, *body.get(1)?, *body.get(2)?, *body.get(3)?]) as usize;
    let hello = body.get(4..4 + length)?;
    let mut pos = 34; // legacy_version + random
    let session = *hello.get(pos)? as usize;
    pos += 1 + session;
    let ciphers = word(hello.get(pos..pos + 2)?)?;
    pos += 2 + ciphers;
    let compression = *hello.get(pos)? as usize;
    pos += 1 + compression;
    let extensions = word(hello.get(pos..pos + 2)?)?;
    pos += 2;
    let end = pos.checked_add(extensions)?;
    if end != hello.len() {
        return None;
    }
    while pos < end {
        let kind = word(hello.get(pos..pos + 2)?)?;
        let len = word(hello.get(pos + 2..pos + 4)?)?;
        pos += 4;
        let data = hello.get(pos..pos + len)?;
        if kind == 0 {
            let names_len = word(data.get(..2)?)?;
            if names_len + 2 != data.len() {
                return None;
            }
            let mut name_pos = 2;
            while name_pos < data.len() {
                let name_type = *data.get(name_pos)?;
                let n = word(data.get(name_pos + 1..name_pos + 3)?)?;
                name_pos += 3;
                data.get(name_pos..name_pos + n)?;
                if name_type == 0 && n >= 2 {
                    return Some(4 + pos + name_pos + n / 2);
                }
                name_pos += n;
            }
        }
        pos += len;
    }
    None
}

fn word(bytes: &[u8]) -> Option<usize> {
    Some(u16::from_be_bytes(bytes.try_into().ok()?) as usize)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::Waker;

    use tokio::io::ReadBuf;

    use super::*;

    /// Точный учёт крупных выделений текущего потока для проверок памяти.
    /// Нужен `unsafe impl GlobalAlloc` как минимальная обёртка над `System`:
    /// иначе нельзя отличить раннее выделение 16-КиБ буфера от 8-КиБ буфера
    /// `tokio::io::copy` и проверить освобождение до длительной пересылки.
    /// Учёт ведётся в TLS, поэтому проверки с `guard` должны выполняться на
    /// рантайме `current_thread` (см. `assert_current_thread_runtime`).
    mod alloc_probe {
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::cell::Cell;

        pub const LARGE: usize = 12 * 1024;

        #[derive(Clone, Copy)]
        struct State {
            enabled: bool,
            live: usize,
            peak: usize,
            allocs: usize,
            deallocs_without_live: usize,
        }

        impl State {
            const EMPTY: Self =
                Self { enabled: false, live: 0, peak: 0, allocs: 0, deallocs_without_live: 0 };
        }

        thread_local! {
            static STATE: Cell<State> = const { Cell::new(State::EMPTY) };
        }

        /// `try_with`, а не `with`: аллокатор вызывается и при завершении TLS
        /// потока, когда `with` паниковал бы. `const`-инициализация исключает
        /// выделение памяти при первом обращении из аллокатора.
        fn update(f: impl FnOnce(&mut State)) {
            let _ = STATE.try_with(|cell| {
                let mut state = cell.get();
                f(&mut state);
                cell.set(state);
            });
        }

        fn record_alloc(state: &mut State, size: usize) {
            if state.enabled && size >= LARGE {
                state.live = state.live.saturating_add(size);
                state.peak = state.peak.max(state.live);
                state.allocs += 1;
            }
        }

        fn record_dealloc(state: &mut State, size: usize) {
            if state.enabled && size >= LARGE {
                if state.live >= size {
                    state.live -= size;
                } else {
                    state.deallocs_without_live += 1;
                }
            }
        }

        struct Allocator;

        unsafe impl GlobalAlloc for Allocator {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                let ptr = unsafe { System.alloc(layout) };
                if !ptr.is_null() && layout.size() >= LARGE {
                    update(|state| record_alloc(state, layout.size()));
                }
                ptr
            }

            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                if layout.size() >= LARGE {
                    update(|state| record_dealloc(state, layout.size()));
                }
                unsafe { System.dealloc(ptr, layout) };
            }

            unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
                let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
                if !new_ptr.is_null() && (layout.size() >= LARGE || new_size >= LARGE) {
                    update(|state| {
                        // Сначала снимаем старый размер, затем учитываем новый:
                        // переход через LARGE не должен временно удваивать peak.
                        record_dealloc(state, layout.size());
                        record_alloc(state, new_size);
                    });
                }
                new_ptr
            }
        }

        #[global_allocator]
        static ALLOCATOR: Allocator = Allocator;

        #[derive(Debug)]
        pub struct Snapshot {
            pub live: usize,
            pub peak: usize,
            pub allocs: usize,
            pub deallocs_without_live: usize,
        }

        pub struct Guard;

        impl Guard {
            pub fn snapshot(&self) -> Snapshot {
                STATE.with(|cell| {
                    let state = cell.get();
                    Snapshot {
                        live: state.live,
                        peak: state.peak,
                        allocs: state.allocs,
                        deallocs_without_live: state.deallocs_without_live,
                    }
                })
            }
        }

        impl Drop for Guard {
            fn drop(&mut self) {
                // При панике или разрушении потока TLS может быть уже
                // недоступен; не паникуем повторно.
                let _ = STATE.try_with(|cell| cell.set(State::EMPTY));
            }
        }

        pub fn guard() -> Guard {
            STATE.with(|cell| cell.set(State { enabled: true, ..State::EMPTY }));
            Guard
        }
    }

    /// Читатель, который отдаёт подготовленные байты, а затем остаётся
    /// ожидающим (как активное длинное соединение), не завершая поток.
    struct PendingAfterReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_chunk: usize,
    }

    impl<'a> PendingAfterReader<'a> {
        fn new(data: &'a [u8], max_chunk: usize) -> Self {
            Self { data, pos: 0, max_chunk }
        }
    }

    impl AsyncRead for PendingAfterReader<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            if this.pos >= this.data.len() {
                return Poll::Pending;
            }
            let n = (this.data.len() - this.pos).min(buf.remaining()).min(this.max_chunk);
            buf.put_slice(&this.data[this.pos..this.pos + n]);
            this.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    /// Писатель без накопления вывода в куче: сверяет каждый байт с ожидаемым
    /// заранее буфером и при необходимости сообщает прогресс наружу.
    struct VerifiedWriter<'a> {
        expected: &'a [u8],
        pos: usize,
        mismatch: Option<usize>,
        progress: Option<Arc<AtomicUsize>>,
    }

    impl<'a> VerifiedWriter<'a> {
        fn new(expected: &'a [u8]) -> Self {
            Self { expected, pos: 0, mismatch: None, progress: None }
        }

        fn with_progress(expected: &'a [u8], progress: Arc<AtomicUsize>) -> Self {
            Self { expected, pos: 0, mismatch: None, progress: Some(progress) }
        }

        fn assert_matches(&self, context: &str) {
            assert_eq!(self.mismatch, None, "{context}: искажение данных с позиции {:?}", self.mismatch);
            assert_eq!(
                self.pos,
                self.expected.len(),
                "{context}: передано {} из {} байт",
                self.pos,
                self.expected.len()
            );
        }
    }

    impl AsyncWrite for VerifiedWriter<'_> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.as_mut().get_mut();
            let n = buf.len();
            if this.pos + n > this.expected.len() || this.expected[this.pos..this.pos + n] != *buf {
                this.mismatch.get_or_insert(this.pos);
            }
            this.pos += n;
            if let Some(progress) = &this.progress {
                progress.fetch_add(n, Ordering::Relaxed);
            }
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn hello() -> Vec<u8> {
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

    #[test]
    fn preserves_handshake_and_following_records() {
        let mut input = hello();
        let size = input.len() - 5;
        let suffix = b"\x17\x03\x03\x00\x03abc";
        input.extend_from_slice(suffix);
        let (a, b) = split(&input).unwrap();
        assert_eq!([&a[5..], &b[5..]].concat(), input[5..]);
        assert_eq!(word(&a[3..5]).unwrap() + word(&b[3..5]).unwrap(), size);
        for part in [&a, &b] {
            assert!(!part.windows(18).any(|w| w == b"video.example.test"));
        }
        assert!(b.ends_with(suffix));
    }

    #[test]
    fn incomplete_and_malformed_inputs_never_lose_bytes() {
        let input = hello();
        for end in 0..=input.len() {
            if let Some((a, b)) = split(&input[..end]) {
                assert_eq!([&a[5..], &b[5..]].concat(), input[5..end]);
                assert_eq!(word(&a[3..5]).unwrap() + word(&b[3..5]).unwrap(), input.len() - 5);
            }
        }
        // Exercise broken lengths and SNI fields, with bounded parsing.
        for i in 0..input.len() {
            for value in [0, 1, 0xff] {
                let mut mutated = input.clone();
                mutated[i] = value;
                if let Some((a, b)) = split(&mutated) {
                    assert_eq!([&a[5..], &b[5..]].concat(), mutated[5..]);
                }
            }
        }
        for input in [&b"SSH-2.0-test\r\n"[..], &b"GET / HTTP/1.1\r\n"[..], &[0x16, 3, 3, 0xff, 0xff, 1, 0]] {
            assert!(split(input).is_none());
        }
    }

    #[tokio::test]
    async fn every_byte_arriving_separately_still_splits_sni() {
        let input = hello();
        let (mut tx, mut rx) = tokio::io::duplex(1);
        let original = input.clone();
        let sender = tokio::spawn(async move {
            for byte in input {
                tx.write_all(&[byte]).await.unwrap();
            }
            tx.shutdown().await.unwrap();
        });
        let mut output = Vec::new();
        let count = forward(&mut rx, &mut output).await.unwrap();
        sender.await.unwrap();
        let (a, b) = split(&original).unwrap();
        assert_eq!(output, [a, b].concat());
        assert_eq!(count, original.len() as u64);
    }

    #[tokio::test]
    async fn incomplete_non_tls_prefix_is_forwarded_after_bounded_wait() {
        let (mut tx, mut rx) = tokio::io::duplex(32);
        let (mut out, mut capture) = tokio::io::duplex(32);
        let forwarder = tokio::spawn(async move { forward(&mut rx, &mut out).await.unwrap() });
        tx.write_all(&[0x16, 3]).await.unwrap();
        let mut prefix = [0; 2];
        tokio::time::timeout(Duration::from_secs(3), capture.read_exact(&mut prefix)).await.unwrap().unwrap();
        assert_eq!(prefix, [0x16, 3]);
        tx.write_all(b"suffix").await.unwrap();
        tx.shutdown().await.unwrap();
        let mut tail = Vec::new();
        capture.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"suffix");
        assert_eq!(forwarder.await.unwrap(), 8);
    }

    #[derive(Clone, Copy, Debug)]
    enum Stop {
        Error,
        Pending,
    }

    struct ScriptedWriter {
        written: Vec<u8>,
        max_chunk: usize,
        accept_limit: Option<usize>,
        stop: Stop,
    }

    impl ScriptedWriter {
        fn new(max_chunk: usize) -> Self {
            Self { written: Vec::new(), max_chunk, accept_limit: None, stop: Stop::Error }
        }

        fn limited(max_chunk: usize, accept_limit: usize, stop: Stop) -> Self {
            Self { written: Vec::new(), max_chunk, accept_limit: Some(accept_limit), stop }
        }
    }

    impl AsyncWrite for ScriptedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.as_mut().get_mut();
            let mut limit = this.max_chunk;
            if let Some(max) = this.accept_limit {
                if this.written.len() >= max {
                    return match this.stop {
                        Stop::Error => Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "инъекция ошибки записи",
                        ))),
                        Stop::Pending => Poll::Pending,
                    };
                }
                limit = limit.min(max - this.written.len());
            }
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

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_to_pending<F: Future>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        fut.as_mut().poll(&mut cx)
    }

    /// `alloc_probe` учитывает только выделения текущего потока. Явная проверка
    /// не позволяет молча получить пустые счётчики при смене flavor рантайма.
    fn assert_current_thread_runtime() {
        assert_eq!(
            tokio::runtime::Handle::current().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::CurrentThread,
            "alloc_probe ведёт учёт в TLS текущего потока; тест должен идти на current_thread"
        );
    }

    fn expected_application_bytes(first_len: usize, accepted: usize) -> u64 {
        if accepted <= first_len {
            accepted as u64
        } else {
            (first_len + (accepted - first_len).saturating_sub(RECORD_HEADER_LEN as usize)) as u64
        }
    }

    #[tokio::test]
    async fn partial_writes_split_count_application_bytes_without_synthetic_header() {
        let input = hello();
        let (first, second) = split(&input).unwrap();
        let expected = [first.as_slice(), second.as_slice()].concat();
        assert_eq!(expected.len(), input.len() + RECORD_HEADER_LEN as usize);
        for max_chunk in [1usize, 2, 3, 5, 7] {
            let mut writer = ScriptedWriter::new(max_chunk);
            let mut reader = input.as_slice();
            let mut report = Vec::new();
            let count = {
                let mut record = |n: u64| report.push(n);
                forward_with_report(&mut reader, &mut writer, &mut record).await.unwrap()
            };
            assert_eq!(count, input.len() as u64, "max_chunk={max_chunk}");
            assert_eq!(report.iter().sum::<u64>(), input.len() as u64, "max_chunk={max_chunk}");
            assert_eq!(writer.written, expected, "max_chunk={max_chunk}");
        }
    }

    #[tokio::test]
    async fn partial_writes_without_split_do_not_subtract_header() {
        let cases: [&[u8]; 4] = [b"ab", b"abc", b"GET / HTTP/1.1\r\n\r\n", &[0x16, 3, 3, 0, 1, 2]];
        for input in cases {
            for max_chunk in [1usize, 2, 3] {
                let mut writer = ScriptedWriter::new(max_chunk);
                let mut reader = input;
                let mut report = Vec::new();
                let count = {
                    let mut record = |n: u64| report.push(n);
                    forward_with_report(&mut reader, &mut writer, &mut record).await.unwrap()
                };
                assert_eq!(count, input.len() as u64, "max_chunk={max_chunk}");
                assert_eq!(report.iter().sum::<u64>(), input.len() as u64, "max_chunk={max_chunk}");
                assert_eq!(writer.written, input, "max_chunk={max_chunk}");
            }
        }
    }

    #[tokio::test]
    async fn partial_write_errors_never_count_synthetic_header() {
        let input = hello();
        let (first, second) = split(&input).unwrap();
        let first_len = first.len();
        let output = [first.as_slice(), second.as_slice()].concat();
        let output_len = output.len();
        let cases = [
            (2usize, 2usize),
            (3, first_len),
            (1, first_len + 4),
            (4, first_len + 8),
            (3, first_len + 5),
            (5, first_len + 12),
        ];
        for (max_chunk, accept_limit) in cases {
            assert!(accept_limit < output_len);
            let mut writer = ScriptedWriter::limited(max_chunk, accept_limit, Stop::Error);
            let mut reader = input.as_slice();
            let mut report = Vec::new();
            let err = {
                let mut record = |n: u64| report.push(n);
                forward_with_report(&mut reader, &mut writer, &mut record).await.unwrap_err()
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(writer.written, output[..accept_limit]);
            assert_eq!(report.iter().sum::<u64>(), expected_application_bytes(first_len, accept_limit));
        }

        let mut with_tail = input.clone();
        with_tail.extend_from_slice(b"trailing-after-hello");
        let tail_accept = 4usize;
        let accept_limit = output_len + tail_accept;
        let mut writer = ScriptedWriter::limited(3, accept_limit, Stop::Error);
        let mut reader = with_tail.as_slice();
        let mut report = Vec::new();
        let err = {
            let mut record = |n: u64| report.push(n);
            forward_with_report(&mut reader, &mut writer, &mut record).await.unwrap_err()
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let mut expected = output.clone();
        expected.extend_from_slice(&with_tail[input.len()..input.len() + tail_accept]);
        assert_eq!(writer.written, expected);
        assert_eq!(
            report.iter().sum::<u64>(),
            expected_application_bytes(first_len, output_len) + tail_accept as u64
        );
    }

    #[tokio::test]
    async fn cancelled_partial_writes_never_count_synthetic_header() {
        let input = hello();
        let (first, second) = split(&input).unwrap();
        let first_len = first.len();
        let output = [first.as_slice(), second.as_slice()].concat();
        let output_len = output.len();
        let cases = [
            (2usize, 2usize),
            (3, first_len),
            (1, first_len + 4),
            (4, first_len + 8),
            (3, first_len + 5),
            (5, first_len + 12),
        ];
        for (max_chunk, accept_limit) in cases {
            assert!(accept_limit < output_len);
            let mut writer = ScriptedWriter::limited(max_chunk, accept_limit, Stop::Pending);
            let mut reader = input.as_slice();
            let mut report = Vec::new();
            let outcome = {
                let mut record = |n: u64| report.push(n);
                let mut fut = std::pin::pin!(forward_with_report(&mut reader, &mut writer, &mut record));
                poll_to_pending(fut.as_mut())
            };
            assert!(matches!(outcome, Poll::Pending), "max_chunk={max_chunk}, limit={accept_limit}");
            assert_eq!(writer.written, output[..accept_limit]);
            assert_eq!(report.iter().sum::<u64>(), expected_application_bytes(first_len, accept_limit));
        }

        let mut with_tail = input.clone();
        with_tail.extend_from_slice(b"trailing-after-hello");
        let tail_accept = 4usize;
        let accept_limit = output_len + tail_accept;
        let mut writer = ScriptedWriter::limited(3, accept_limit, Stop::Pending);
        let mut reader = with_tail.as_slice();
        let mut report = Vec::new();
        let outcome = {
            let mut record = |n: u64| report.push(n);
            let mut fut = std::pin::pin!(forward_with_report(&mut reader, &mut writer, &mut record));
            poll_to_pending(fut.as_mut())
        };
        assert!(matches!(outcome, Poll::Pending));
        let mut expected = output.clone();
        expected.extend_from_slice(&with_tail[input.len()..input.len() + tail_accept]);
        assert_eq!(writer.written, expected);
        assert_eq!(report.iter().sum::<u64>(), input.len() as u64 + tail_accept as u64);
    }

    /// ClientHello с валидным SNI и расширением-заполнителем до `body_size`
    /// байт в записи (без 5-байтного TLS-заголовка).
    fn hello_with_padding(body_size: usize) -> Vec<u8> {
        let host = b"video.example.test";
        // Заголовок рукопожатия (4) + version/random (34) + session_id_len (1)
        // + cipher_suites (4) + compression (2) + extensions_len (2)
        // + SNI extension (4 + 5 + host).
        let minimal_body = 56 + host.len();
        assert!(body_size > minimal_body + 4);
        let padding_ext_total = body_size - minimal_body;
        let padding_len = padding_ext_total - 4;
        let extensions_len = 9 + host.len() + padding_ext_total;

        let mut payload = Vec::with_capacity(body_size - 4);
        payload.extend_from_slice(&[3, 3]);
        payload.extend_from_slice(&[0; 32]);
        payload.push(0);
        payload.extend_from_slice(&[0, 2, 0x13, 0x01]);
        payload.extend_from_slice(&[1, 0]);
        payload.extend_from_slice(&(extensions_len as u16).to_be_bytes());
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        payload.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        payload.push(0);
        payload.extend_from_slice(&(host.len() as u16).to_be_bytes());
        payload.extend_from_slice(host);
        payload.extend_from_slice(&[0, 21]);
        payload.extend_from_slice(&(padding_len as u16).to_be_bytes());
        payload.resize(payload.len() + padding_len, 0);
        assert_eq!(payload.len(), body_size - 4);

        let mut record = vec![0x16, 3, 3];
        record.extend_from_slice(&(body_size as u16).to_be_bytes());
        record.push(1);
        record.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        record.extend_from_slice(&payload);
        assert_eq!(record.len(), body_size + 5);
        record
    }

    /// Разбирает последовательность TLS-заголовков (в том числе неполную
    /// последнюю запись) и возвращает только полезную нагрузку записей.
    fn tls_record_bodies(mut data: &[u8]) -> Vec<u8> {
        let mut bodies = Vec::new();
        while !data.is_empty() {
            assert!(data.len() >= 5, "недостаточно байт для TLS-заголовка: {data:?}");
            assert_eq!(data[0], 0x16, "ожидался TLS-заголовок записи: {data:?}");
            let len = u16::from_be_bytes([data[3], data[4]]) as usize;
            let available = len.min(data.len() - 5);
            bodies.extend_from_slice(&data[5..5 + available]);
            data = &data[5 + available..];
        }
        bodies
    }

    #[tokio::test(flavor = "current_thread")]
    async fn short_and_ordinary_streams_do_not_allocate_large_tls_prefix() {
        assert_current_thread_runtime();
        let cases: [&[u8]; 6] = [
            b"",
            b"a",
            b"ab",
            b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
            &[0x16, 3],
            &[0x16, 3, 3, 0, 1, 2],
        ];
        for input in cases {
            let guard = alloc_probe::guard();
            let mut reader = input;
            let mut writer = ScriptedWriter::new(usize::MAX);
            let reported = Cell::new(0u64);
            let count = {
                let mut report = |n: u64| reported.set(reported.get() + n);
                forward_with_report(&mut reader, &mut writer, &mut report).await.unwrap()
            };
            let snapshot = guard.snapshot();
            assert_eq!(count, input.len() as u64, "input={input:?}");
            assert_eq!(reported.get(), input.len() as u64, "input={input:?}");
            assert_eq!(writer.written, input, "input={input:?}");
            assert_eq!(snapshot.live, 0, "input={input:?}: {snapshot:?}");
            assert_eq!(snapshot.peak, 0, "input={input:?}: раннее выделение крупного буфера: {snapshot:?}");
            assert_eq!(snapshot.allocs, 0, "input={input:?}: крупные выделения: {snapshot:?}");
            assert_eq!(snapshot.deallocs_without_live, 0, "input={input:?}: {snapshot:?}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn incomplete_inputs_preserve_payload_and_report_original_bytes() {
        for input in [&b"a"[..], b"abc", b"\x16\x03", &[0x16, 3, 3, 0, 10, 1]] {
            let mut reader = input;
            let mut writer = ScriptedWriter::new(usize::MAX);
            let reported = Cell::new(0u64);
            let count = {
                let mut report = |n: u64| reported.set(reported.get() + n);
                forward_with_report(&mut reader, &mut writer, &mut report).await.unwrap()
            };
            assert_eq!(count, input.len() as u64, "input={input:?}");
            assert_eq!(reported.get(), input.len() as u64, "input={input:?}");
            assert_eq!(writer.written, input, "input={input:?}");
        }

        // Валидный заголовок с обещанной длиной 10, но тело оборвано на EOF.
        let incomplete = [0x16, 3, 3, 0, 10, 1, 0, 0, 0];
        let mut reader = &incomplete[..];
        let mut writer = ScriptedWriter::new(usize::MAX);
        let reported = Cell::new(0u64);
        let count = {
            let mut report = |n: u64| reported.set(reported.get() + n);
            forward_with_report(&mut reader, &mut writer, &mut report).await.unwrap()
        };
        assert_eq!(count, incomplete.len() as u64);
        assert_eq!(reported.get(), incomplete.len() as u64);
        assert_eq!(tls_record_bodies(&writer.written), &incomplete[5..]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn large_tls_hello_is_split_and_large_prefix_is_released_during_long_copy() {
        assert_current_thread_runtime();
        const BODY_SIZE: usize = 15_000;
        let input = hello_with_padding(BODY_SIZE);
        let (first, second) = split(&input).unwrap();
        assert_eq!([&first[5..], &second[5..]].concat(), input[5..]);
        assert_eq!(word(&first[3..5]).unwrap() + word(&second[3..5]).unwrap(), BODY_SIZE);
        let expected = [first.as_slice(), second.as_slice()].concat();

        let guard = alloc_probe::guard();
        let mut reader = PendingAfterReader::new(&input, 1024);
        let mut writer = VerifiedWriter::new(&expected);
        let reported = Cell::new(0u64);
        let mut report = |n: u64| reported.set(reported.get() + n);
        let (outcome, snapshot) = {
            let mut future = std::pin::pin!(forward_with_report(&mut reader, &mut writer, &mut report));
            let outcome = poll_to_pending(future.as_mut());
            let snapshot = guard.snapshot();
            (outcome, snapshot)
        };

        assert!(matches!(outcome, Poll::Pending), "forward должен ждать продолжения передачи");
        assert_eq!(reported.get(), input.len() as u64);
        writer.assert_matches("большой TLS ClientHello");
        assert_eq!(
            snapshot.live, 0,
            "буфер префикса должен быть освобождён до tokio::io::copy: {snapshot:?}"
        );
        assert_eq!(snapshot.deallocs_without_live, 0, "{snapshot:?}");
    }

    #[test]
    fn alloc_probe_tracks_realloc_across_large_threshold_without_double_counting() {
        // Крупный блок, вырастающий через realloc: в промежутке не должно
        // появляться одновременного учёта старого и нового размера.
        {
            let guard = alloc_probe::guard();
            let mut buffer: Vec<u8> = Vec::with_capacity(alloc_probe::LARGE);
            let initial = buffer.capacity();
            assert!(initial >= alloc_probe::LARGE);
            let first = guard.snapshot();
            assert_eq!(first.live, initial, "{first:?}");
            assert_eq!(first.peak, initial, "{first:?}");
            assert_eq!(first.allocs, 1, "{first:?}");
            assert_eq!(first.deallocs_without_live, 0, "{first:?}");

            buffer.reserve_exact(initial + 1);
            let grown = buffer.capacity();
            assert!(grown > initial);
            let after_grow = guard.snapshot();
            assert_eq!(after_grow.live, grown, "{after_grow:?}");
            assert_eq!(
                after_grow.peak, grown,
                "realloc не должен временно учитывать старый и новый блок: {after_grow:?}"
            );
            assert_eq!(after_grow.deallocs_without_live, 0, "{after_grow:?}");

            // Уменьшение ниже порога LARGE через realloc.
            buffer.push(1);
            buffer.shrink_to_fit();
            assert!(buffer.capacity() < alloc_probe::LARGE);
            let after_shrink = guard.snapshot();
            assert_eq!(after_shrink.live, 0, "{after_shrink:?}");
            assert_eq!(after_shrink.deallocs_without_live, 0, "{after_shrink:?}");
            drop(buffer);
            let after_drop = guard.snapshot();
            assert_eq!(after_drop.live, 0, "{after_drop:?}");
            assert_eq!(after_drop.deallocs_without_live, 0, "{after_drop:?}");
        }

        // Переход малого блока в крупный и обратно.
        {
            let guard = alloc_probe::guard();
            let mut buffer: Vec<u8> = Vec::with_capacity(1);
            assert_eq!(guard.snapshot().live, 0);
            buffer.reserve_exact(alloc_probe::LARGE);
            let grown = buffer.capacity();
            assert!(grown >= alloc_probe::LARGE);
            let snapshot = guard.snapshot();
            assert_eq!(snapshot.live, grown, "{snapshot:?}");
            assert_eq!(snapshot.peak, grown, "{snapshot:?}");
            assert_eq!(snapshot.allocs, 1, "{snapshot:?}");
            assert_eq!(snapshot.deallocs_without_live, 0, "{snapshot:?}");
            drop(buffer);
            let after_drop = guard.snapshot();
            assert_eq!(after_drop.live, 0, "{after_drop:?}");
            assert_eq!(after_drop.deallocs_without_live, 0, "{after_drop:?}");
        }
    }

    async fn wait_progress(progress: &AtomicUsize, target: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while progress.load(Ordering::Relaxed) < target {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("потоки не дошли до длительной пересылки");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn same_number_of_active_ordinary_and_tls_tunnels_keep_no_large_prefix_buffers() {
        assert_current_thread_runtime();
        const CONNECTIONS: usize = 32;
        const BODY_SIZE: usize = 15_000;

        let hello = hello_with_padding(BODY_SIZE);
        let (first, second) = split(&hello).unwrap();
        let split_hello = [first.as_slice(), second.as_slice()].concat();
        let plain = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec();

        let tls_cases: Vec<(Vec<u8>, Vec<u8>)> =
            (0..CONNECTIONS).map(|_| (hello.clone(), split_hello.clone())).collect();
        let plain_cases: Vec<Vec<u8>> = (0..CONNECTIONS).map(|_| plain.clone()).collect();
        let progress = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        let guard = alloc_probe::guard();
        for (input, expected) in tls_cases {
            let progress = progress.clone();
            handles.push(tokio::spawn(async move {
                let mut reader = PendingAfterReader::new(&input, 1024);
                let mut writer = VerifiedWriter::with_progress(&expected, progress);
                let mut report = |_: u64| {};
                let _ = forward_with_report(&mut reader, &mut writer, &mut report).await;
            }));
        }
        wait_progress(&progress, CONNECTIONS * split_hello.len()).await;
        let tls_snapshot = guard.snapshot();
        assert_eq!(tls_snapshot.live, 0, "{CONNECTIONS} TLS-туннелей: {tls_snapshot:?}");
        assert_eq!(tls_snapshot.deallocs_without_live, 0, "{tls_snapshot:?}");

        progress.store(0, Ordering::Relaxed);
        for input in plain_cases {
            let progress = progress.clone();
            handles.push(tokio::spawn(async move {
                let mut reader = PendingAfterReader::new(&input, 1024);
                let mut writer = VerifiedWriter::with_progress(&input, progress);
                let mut report = |_: u64| {};
                let _ = forward_with_report(&mut reader, &mut writer, &mut report).await;
            }));
        }
        wait_progress(&progress, CONNECTIONS * plain.len()).await;
        let plain_snapshot = guard.snapshot();
        assert_eq!(plain_snapshot.live, 0, "{CONNECTIONS} обычных туннелей: {plain_snapshot:?}");
        assert_eq!(
            plain_snapshot.allocs, tls_snapshot.allocs,
            "обычные туннели не должны добавлять крупных выделений: {plain_snapshot:?}"
        );
        assert_eq!(plain_snapshot.deallocs_without_live, 0, "{plain_snapshot:?}");

        for handle in handles {
            handle.abort();
        }
    }

    #[tokio::test]
    async fn unmodified_forward_preserves_client_hello_and_counts_all_bytes() {
        let mut input = hello();
        input.extend_from_slice(b"after-hello");
        for max_chunk in [1usize, 2, 3, 5, 7] {
            let mut writer = ScriptedWriter::new(max_chunk);
            let mut reader = input.as_slice();
            let mut report = Vec::new();
            let count = {
                let mut record = |n: u64| report.push(n);
                forward_unmodified_with_report(&mut reader, &mut writer, &mut record).await.unwrap()
            };
            assert_eq!(count, input.len() as u64, "max_chunk={max_chunk}");
            assert_eq!(report.iter().sum::<u64>(), input.len() as u64, "max_chunk={max_chunk}");
            assert_eq!(writer.written, input, "max_chunk={max_chunk}");
        }

        let mut writer = ScriptedWriter::new(usize::MAX);
        let mut reader = input.as_slice();
        let count = forward_unmodified(&mut reader, &mut writer).await.unwrap();
        assert_eq!(count, input.len() as u64);
        assert_eq!(writer.written, input);
    }

    #[tokio::test]
    async fn unmodified_forward_error_and_cancel_count_only_delivered_bytes() {
        let input = hello();
        let cases = [(1usize, 0usize), (2, 1), (3, 7), (1, 5), (5, 13), (7, input.len() - 1)];
        for (max_chunk, accept_limit) in cases {
            assert!(accept_limit < input.len());
            let mut writer = ScriptedWriter::limited(max_chunk, accept_limit, Stop::Error);
            let mut reader = input.as_slice();
            let mut report = Vec::new();
            let err = {
                let mut record = |n: u64| report.push(n);
                forward_unmodified_with_report(&mut reader, &mut writer, &mut record).await.unwrap_err()
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(writer.written, input[..accept_limit]);
            assert_eq!(report.iter().sum::<u64>(), accept_limit as u64);

            let mut writer = ScriptedWriter::limited(max_chunk, accept_limit, Stop::Pending);
            let mut reader = input.as_slice();
            let mut report = Vec::new();
            let outcome = {
                let mut record = |n: u64| report.push(n);
                let mut fut =
                    std::pin::pin!(forward_unmodified_with_report(&mut reader, &mut writer, &mut record));
                poll_to_pending(fut.as_mut())
            };
            assert!(matches!(outcome, Poll::Pending), "max_chunk={max_chunk}, limit={accept_limit}");
            assert_eq!(writer.written, input[..accept_limit]);
            assert_eq!(report.iter().sum::<u64>(), accept_limit as u64);
        }
    }
}
