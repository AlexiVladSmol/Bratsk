//! B03 (#11): блокирующие операции ОС и чтение файла CA не должны занимать
//! рабочие потоки Tokio. Управляемые задержки — только синтетические.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bratsk_app::{Mode, Status};
use support::{engine, original_proxy, runtime, settings, wait_for, wait_inactive, FakeOps, Gate};

fn count_async_ticks_during(rt: &tokio::runtime::Runtime, pause: Duration) -> usize {
    let ticks = Arc::new(AtomicUsize::new(0));
    let sink = ticks.clone();
    let handle = rt.handle().spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            sink.fetch_add(1, Ordering::Relaxed);
        }
    });
    thread::sleep(pause);
    let observed = ticks.load(Ordering::Relaxed);
    handle.abort();
    observed
}

#[test]
fn slow_system_proxy_read_does_not_starve_async_tasks() {
    let rt = runtime(1);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let gate = Gate::new();
    ops.block_next_read(gate.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert!(gate.wait_reached(Duration::from_secs(5)), "запуск должен дойти до чтения системного прокси");
    let observed = count_async_ticks_during(&rt, Duration::from_millis(300));
    gate.release();
    e.stop();
    let _ = wait_inactive(&e, Duration::from_secs(5));

    assert_eq!(ops.current(), original);
    assert!(
        observed >= 3,
        "блокирующее чтение системного прокси не должно останавливать другие async-задачи: тиков {observed}"
    );
}

#[test]
fn slow_system_proxy_write_does_not_starve_async_tasks() {
    let rt = runtime(1);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s != &original, gate.clone());
    }
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert!(gate.wait_reached(Duration::from_secs(5)), "запуск должен дойти до записи системного прокси");
    let observed = count_async_ticks_during(&rt, Duration::from_millis(300));
    gate.release();
    e.stop();
    let _ = wait_inactive(&e, Duration::from_secs(5));

    assert_eq!(ops.current(), original);
    assert!(
        observed >= 3,
        "блокирующая запись системного прокси не должна останавливать другие async-задачи: тиков {observed}"
    );
}

#[test]
fn slow_rollback_does_not_starve_async_tasks() {
    let rt = runtime(1);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));

    let restore_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s == &original, restore_gate.clone());
    }
    e.stop();
    assert!(
        restore_gate.wait_reached(Duration::from_secs(5)),
        "остановка должна дойти до отката системного прокси"
    );
    let observed = count_async_ticks_during(&rt, Duration::from_millis(300));
    restore_gate.release();
    let status = wait_inactive(&e, Duration::from_secs(5));

    assert_eq!(status, Status::Stopped);
    assert_eq!(ops.current(), original);
    assert!(observed >= 3, "блокирующий откат не должен останавливать другие async-задачи: тиков {observed}");
}

#[cfg(unix)]
#[test]
fn slow_ca_file_read_does_not_starve_async_tasks() {
    let rt = runtime(1);
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("synthetic-slow-ca.pem");
    let mkfifo = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("для проверки нужен mkfifo (Linux/Unix)");
    assert!(mkfifo.success(), "mkfifo завершился ошибкой");

    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let e = engine(&rt, dir.path(), ops.clone());
    let mut cfg = settings(Mode::LocalOnly);
    cfg.profiles[0].tls = true;
    cfg.profiles[0].tls_ca_file = Some(fifo.clone());
    e.start(&cfg).unwrap();
    // Даём задаче открыть FIFO и заблокироваться на чтении файла CA.
    thread::sleep(Duration::from_millis(250));

    let observed = count_async_ticks_during(&rt, Duration::from_millis(300));

    // Освобождаем FIFO: запись без данных и закрытие дают пустой CA.
    let writer = std::fs::OpenOptions::new().write(true).open(&fifo);
    let writer_opened = writer.is_ok();
    drop(writer);
    let final_status = wait_for(&e, |s| !s.is_active(), Duration::from_secs(5));

    assert!(writer_opened, "не удалось открыть FIFO для освобождения чтения");
    assert_eq!(ops.current(), original);
    assert!(ops.writes().is_empty());
    assert!(
        matches!(
            final_status,
            Status::Failed(ref m) if m.contains("synthetic-slow-ca.pem") || m.contains("нет сертификатов")
        ),
        "чтение пустого CA должно завершиться Failed: {final_status:?}"
    );
    assert!(observed >= 3, "чтение файла CA не должно останавливать другие async-задачи: тиков {observed}");
}
