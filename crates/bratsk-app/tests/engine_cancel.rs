//! B03 (#11): управляемые задержки, отмена, владение запуском и откатом.
//!
//! Сценарии используют только публичный контракт `Engine` и синтетическую
//! подделку `SystemOps` с барьерами. Никаких изменений реальной ОС и сети.

mod support;

use std::io;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bratsk_app::engine::ShutdownOutcome;
use bratsk_app::{Mode, Status};
use support::{
    current_thread_runtime, engine, journal_exists, original_proxy, runtime, settings, settings_with_profile,
    wait_for, wait_inactive, write_recovery_journal, FakeOps, Gate,
};

#[test]
fn stop_while_starting_queued_before_job_steps_never_loses_cancel() {
    let rt = current_thread_runtime();
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    // Рантайм ещё не опрашивает задачи: start() публикует Starting и токен
    // отмены одним действием под блокировкой состояния, а задача ждёт запуска.
    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert_eq!(e.status(), Status::Starting);
    e.stop();
    assert_eq!(e.status(), Status::Stopping);
    assert!(
        e.start(&settings(Mode::SystemProxy)).is_err(),
        "пока отменённый запуск не завершён, новый запуск запрещён"
    );

    // Запускаем рантайм: задача обязана увидеть отменённый токен до первого
    // шага и не обращаться к ОС.
    rt.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(5);
        while e.status().is_active() {
            assert!(Instant::now() < deadline, "отменённый запуск не завершился, статус {:?}", e.status());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    assert_eq!(e.status(), Status::Stopped, "отмена после Starting и до шагов задачи не должна теряться");
    assert!(
        ops.calls().is_empty(),
        "отменённый до первого шага запуск не должен обращаться к ОС: {:?}",
        ops.calls()
    );
    assert_eq!(ops.current(), original);
    assert!(!journal_exists(dir.path()));
}

#[test]
fn stop_during_recovery_before_os_change_skips_proxy_install() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let recovery_gate = Gate::new();
    ops.block_next_delete_route(recovery_gate.clone());
    write_recovery_journal(dir.path());
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert!(
        recovery_gate.wait_reached(Duration::from_secs(5)),
        "запуск должен дойти до восстановления журнала прошлого сеанса"
    );
    assert_eq!(e.status(), Status::Starting);
    assert!(ops.writes().is_empty(), "до изменения ОС запись прокси ещё не выполнялась");

    e.stop();
    assert_eq!(e.status(), Status::Stopping);
    recovery_gate.release();
    let final_status = wait_inactive(&e, Duration::from_secs(5));

    assert_eq!(e.status(), final_status);
    assert_eq!(final_status, Status::Stopped);
    assert!(
        ops.writes().is_empty(),
        "отмена до записи системного прокси не должна устанавливать прокси: {:?}",
        ops.writes()
    );
    assert_eq!(ops.current(), original);
    assert!(!journal_exists(dir.path()), "восстановленный журнал должен быть удалён");
}

#[test]
fn stop_during_system_proxy_read_never_publishes_running_and_rolls_back() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let read_gate = Gate::new();
    ops.block_next_read(read_gate.clone());
    let restore_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s == &original, restore_gate.clone());
    }
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert!(
        read_gate.wait_reached(Duration::from_secs(5)),
        "запуск должен дойти до чтения системного прокси"
    );
    assert_eq!(e.status(), Status::Starting);
    assert!(ops.writes().is_empty(), "до изменения ОС запись прокси ещё не выполнялась");

    e.stop();
    assert_eq!(e.status(), Status::Stopping);
    read_gate.release();

    // Даём отменённому запуску дойти до исхода либо до блокировки отката.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && e.status().is_active() && !restore_gate.is_reached() {
        thread::sleep(Duration::from_millis(5));
    }
    let observed = e.status();
    restore_gate.release();
    let final_status = wait_inactive(&e, Duration::from_secs(5));

    assert!(
        !matches!(observed, Status::Running { .. }),
        "после отмены нельзя публиковать Running: {observed:?}"
    );
    // Запись системного прокси выполняется внутри SystemChanges::set_system_proxy
    // после чтения; отмена во время этого чтения может привести к поздней
    // установке только вместе с откатом (см. критерий приёмки).
    let writes = ops.writes();
    if let Some(pos) = writes.iter().position(|w| w != &original) {
        assert!(
            writes[pos + 1..].iter().any(|w| w == &original),
            "поздняя установка прокси обязана сопровождаться откатом: {writes:?}"
        );
    }
    assert_eq!(final_status, Status::Stopped, "отменённый запуск должен завершиться Stopped");
    assert_eq!(ops.current(), original);
    assert!(!journal_exists(dir.path()), "после отмены журнал изменений не должен оставаться");
}

#[test]
fn stop_during_system_proxy_write_rolls_back_and_never_publishes_running() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let write_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s != &original, write_gate.clone());
    }
    let restore_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s == &original, restore_gate.clone());
    }
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert!(
        write_gate.wait_reached(Duration::from_secs(5)),
        "запуск должен дойти до записи системного прокси"
    );
    assert_eq!(e.status(), Status::Starting);

    e.stop();
    write_gate.release();

    let restore_started = restore_gate.wait_reached(Duration::from_secs(5));
    let observed = e.status();
    restore_gate.release();
    let final_status = wait_inactive(&e, Duration::from_secs(5));

    assert!(restore_started, "после отмены во время записи откат обязан восстановить системный прокси");
    assert!(
        !matches!(observed, Status::Running { .. }),
        "отмена принята до публикации Running, но статус стал {observed:?}"
    );
    assert_eq!(final_status, Status::Stopped);
    assert_eq!(ops.current(), original);
    assert!(!journal_exists(dir.path()));
}

#[test]
fn shutdown_timeout_keeps_unfinished_run_visible_and_rolls_back_after_release() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let write_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s != &original, write_gate.clone());
    }
    let restore_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s == &original, restore_gate.clone());
    }
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert!(write_gate.wait_reached(Duration::from_secs(5)));

    let started = Instant::now();
    let first = e.shutdown(Duration::from_millis(150));
    let elapsed = started.elapsed();
    let after_timeout = e.status();
    let stats_after_timeout = e.stats();
    let state_after_timeout = ops.current();

    assert_eq!(first, ShutdownOutcome::TimedOut, "shutdown по истечении бюджета обязан вернуть TimedOut");
    assert!(elapsed >= Duration::from_millis(100), "shutdown завершился раньше бюджета: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "shutdown завис сверх бюджета: {elapsed:?}");
    assert_eq!(
        after_timeout,
        Status::Stopping,
        "незавершённая работа должна оставаться Stopping: {after_timeout:?}"
    );
    assert!(stats_after_timeout.is_none(), "статистика не должна публиковаться до Running");
    assert_eq!(state_after_timeout, original, "заблокированная запись ещё не изменила систему");

    // Повторный shutdown ждёт ту же задачу и снова упирается в бюджет.
    let second = e.shutdown(Duration::from_millis(80));
    assert_eq!(second, ShutdownOutcome::TimedOut, "повторный shutdown до освобождения не завершён");
    assert_eq!(e.status(), Status::Stopping);

    write_gate.release();
    let restore_started = restore_gate.wait_reached(Duration::from_secs(5));
    let observed = e.status();
    restore_gate.release();
    let final_outcome = e.shutdown(Duration::from_secs(5));
    let final_status = e.status();

    assert!(restore_started, "отмена после таймаута должна всё ещё приводить к откату");
    assert_eq!(final_outcome, ShutdownOutcome::Completed, "после освобождения shutdown обязан завершиться");
    assert!(
        !matches!(observed, Status::Running { .. }),
        "после отмены не должно быть нового Running: {observed:?}"
    );
    assert!(
        !matches!(final_status, Status::Running { .. }),
        "итоговый статус не должен быть Running: {final_status:?}"
    );
    assert_eq!(
        final_status,
        Status::Stopped,
        "после успешного отката итоговый статус должен быть Stopped: {final_status:?}"
    );
    assert_eq!(ops.current(), original);
    assert!(!journal_exists(dir.path()));
}

#[test]
fn parallel_stop_and_shutdown_do_not_lose_cancel_or_rollback() {
    let rt = runtime(3);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let write_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s != &original, write_gate.clone());
    }
    let restore_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s == &original, restore_gate.clone());
    }
    let e = Arc::new(engine(&rt, dir.path(), ops.clone()));

    e.start(&settings(Mode::SystemProxy)).unwrap();
    assert!(write_gate.wait_reached(Duration::from_secs(5)));

    let e1 = e.clone();
    let t1 = thread::spawn(move || e1.stop());
    let e2 = e.clone();
    let t2 = thread::spawn(move || e2.shutdown(Duration::from_secs(5)));
    let e3 = e.clone();
    let t3 = thread::spawn(move || e3.stop());
    thread::sleep(Duration::from_millis(50));

    assert!(!matches!(e.status(), Status::Running { .. }), "до записи прокси Running недопустим");
    write_gate.release();
    let restore_started = restore_gate.wait_reached(Duration::from_secs(5));
    let observed = e.status();
    restore_gate.release();

    t1.join().unwrap();
    let shutdown_outcome = t2.join().unwrap();
    t3.join().unwrap();
    let final_status = wait_inactive(&e, Duration::from_secs(5));

    assert_eq!(
        shutdown_outcome,
        ShutdownOutcome::Completed,
        "shutdown, дождавшийся отката, обязан вернуть Completed"
    );
    assert!(restore_started, "параллельные stop/shutdown должны привести к откату");
    assert!(
        !matches!(observed, Status::Running { .. }),
        "после принятой отмены не должно быть Running: {observed:?}"
    );
    assert!(matches!(final_status, Status::Stopped | Status::Failed(_)));
    assert_eq!(ops.current(), original);
    assert!(!journal_exists(dir.path()));
}

#[test]
fn old_cancelled_run_does_not_change_new_run_state() {
    let rt = runtime(3);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let write_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s != &original, write_gate.clone());
    }
    let restore_gate = Gate::new();
    {
        let original = original.clone();
        ops.block_next_write(move |s| s == &original, restore_gate.clone());
    }
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings_with_profile("старый", Mode::SystemProxy)).unwrap();
    assert!(write_gate.wait_reached(Duration::from_secs(5)));
    e.stop();
    write_gate.release();
    let restore_started = restore_gate.wait_reached(Duration::from_secs(5));
    assert!(restore_started, "старый запуск должен дойти до отката");

    // Старый запуск ещё не завершил откат. Новый запуск либо отклоняется
    // (контроль сохранён), либо принимается и не должен быть испорчен старым.
    let new_settings = settings_with_profile("новый", Mode::LocalOnly);
    let overlapped = match e.start(&new_settings) {
        Ok(()) => {
            let running = wait_for(
                &e,
                |s| matches!(s, Status::Running { profile, .. } if profile == "новый"),
                Duration::from_secs(5),
            );
            assert!(matches!(running, Status::Running { .. }));
            restore_gate.release();
            thread::sleep(Duration::from_millis(200));
            let after_old_finish = e.status();
            e.stop();
            let _ = wait_inactive(&e, Duration::from_secs(5));
            assert!(
                matches!(after_old_finish, Status::Running { ref profile, .. } if profile == "новый"),
                "завершение старого запуска изменило состояние нового: {after_old_finish:?}"
            );
            true
        }
        Err(_) => {
            restore_gate.release();
            let _ = wait_inactive(&e, Duration::from_secs(5));
            false
        }
    };

    if !overlapped {
        e.start(&new_settings).unwrap();
        let running = wait_for(
            &e,
            |s| matches!(s, Status::Running { profile, .. } if profile == "новый"),
            Duration::from_secs(5),
        );
        assert!(matches!(running, Status::Running { .. }));
        e.stop();
        let _ = wait_for(&e, |s| *s == Status::Stopped, Duration::from_secs(5));
    }

    assert_eq!(ops.current(), original);
    let deadline = Instant::now() + Duration::from_secs(5);
    while journal_exists(dir.path()) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!journal_exists(dir.path()), "журнал старого запуска должен быть закрыт");
}

#[test]
fn repeated_start_after_stop_gets_fresh_state() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    let first = settings_with_profile("первый", Mode::LocalOnly);
    e.start(&first).unwrap();
    let st = wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    assert!(matches!(st, Status::Running { ref profile, .. } if profile == "первый"));
    assert!(e.start(&first).is_err(), "повторный старт во время работы запрещён");
    let stats = e.stats().expect("статистика текущего запуска");
    assert_eq!(stats.total, 0);

    e.stop();
    assert_eq!(wait_for(&e, |s| *s == Status::Stopped, Duration::from_secs(5)), Status::Stopped);

    let second = settings_with_profile("второй", Mode::LocalOnly);
    e.start(&second).unwrap();
    let st = wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    assert!(matches!(st, Status::Running { ref profile, .. } if profile == "второй"));
    assert_eq!(e.stats().expect("статистика нового запуска").total, 0);

    e.stop();
    assert_eq!(wait_for(&e, |s| *s == Status::Stopped, Duration::from_secs(5)), Status::Stopped);
    assert_eq!(ops.current(), original);
    assert!(ops.writes().is_empty());
}

#[test]
fn shutdown_on_idle_and_after_running_reports_completed() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    assert_eq!(e.shutdown(Duration::from_secs(1)), ShutdownOutcome::Completed);
    assert_eq!(e.status(), Status::Stopped);
    assert!(ops.calls().is_empty(), "ожидание на остановленном движке не трогает ОС");

    e.start(&settings_with_profile("тест", Mode::LocalOnly)).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
    assert_eq!(e.status(), Status::Stopped);
    // Повторный вызов после завершения тоже успешен.
    assert_eq!(e.shutdown(Duration::from_secs(1)), ShutdownOutcome::Completed);
    assert_eq!(e.status(), Status::Stopped);
    assert_eq!(ops.current(), original);
    assert!(ops.writes().is_empty());
}

#[test]
fn ca_read_error_is_reported_and_system_stays_untouched() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    let missing = dir.path().join("synthetic-missing-ca.pem");
    let mut bad = settings(Mode::SystemProxy);
    bad.profiles[0].tls = true;
    bad.profiles[0].tls_ca_file = Some(missing.clone());
    e.start(&bad).unwrap();
    let status = wait_for(&e, |s| matches!(s, Status::Failed(_)), Duration::from_secs(5));
    let message = match status {
        Status::Failed(m) => m,
        other => panic!("ожидали Failed, получили {other:?}"),
    };
    assert!(!message.is_empty());
    assert!(message.contains("synthetic-missing-ca.pem"), "ошибка должна называть файл CA: {message}");
    assert_eq!(ops.current(), original);
    assert!(ops.writes().is_empty(), "при ошибке CA системный прокси не меняется");
    assert!(!journal_exists(dir.path()));
    assert!(e.stats().is_none());
    assert_eq!(
        e.shutdown(Duration::from_secs(1)),
        ShutdownOutcome::Completed,
        "shutdown после ошибки CA не должен ждать завершённого запуска"
    );
    assert!(
        matches!(e.status(), Status::Failed(_)),
        "результат ошибки CA не должен теряться при shutdown: {:?}",
        e.status()
    );

    // Пустой файл — тоже ошибка чтения CA, без изменения системы.
    let empty = dir.path().join("synthetic-empty-ca.pem");
    std::fs::write(&empty, b"").unwrap();
    let mut bad_empty = bad.clone();
    bad_empty.profiles[0].tls_ca_file = Some(empty);
    e.start(&bad_empty).unwrap();
    let status = wait_for(&e, |s| matches!(s, Status::Failed(_)), Duration::from_secs(5));
    match status {
        Status::Failed(m) => {
            assert!(
                m.contains("synthetic-empty-ca.pem") || m.contains("нет сертификатов"),
                "ошибка должна описывать пустой файл CA: {m}"
            );
        }
        other => panic!("ожидали Failed, получили {other:?}"),
    }
    assert_eq!(ops.current(), original);
    assert!(ops.writes().is_empty());
    assert!(!journal_exists(dir.path()));

    // После ошибки запуск с корректными настройками снова работает.
    let mut good = bad;
    good.mode = Mode::LocalOnly;
    good.profiles[0].tls = false;
    good.profiles[0].tls_ca_file = None;
    e.start(&good).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    e.stop();
    assert_eq!(wait_for(&e, |s| *s == Status::Stopped, Duration::from_secs(5)), Status::Stopped);
    assert_eq!(ops.current(), original);
    assert!(ops.writes().is_empty());
}

#[test]
fn failed_rollback_is_visible_and_retried_by_recover() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let original = original_proxy();
    let ops = FakeOps::new(original.clone());
    {
        let original = original.clone();
        ops.fail_next_write(
            move |s| s == &original,
            io::ErrorKind::PermissionDenied,
            "синтетический отказ записи",
        );
    }
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    e.stop();
    let status = wait_inactive(&e, Duration::from_secs(5));
    assert_eq!(
        e.shutdown(Duration::from_secs(1)),
        ShutdownOutcome::Completed,
        "shutdown после неудачного отката должен видеть завершённую задачу"
    );
    assert_eq!(e.status(), status, "shutdown не должен затирать видимый Failed");
    let before_recover = ops.current();
    let journal_before = journal_exists(dir.path());
    let report = e.recover().expect("recover не должен падать").expect("журнал должен остаться для повтора");
    let recover_clean = report.is_clean();
    let after_recover = ops.current();

    assert!(
        matches!(status, Status::Failed(_)),
        "ошибка отката должна быть видима в статусе, а не скрыта как Stopped: {status:?}"
    );
    assert_ne!(before_recover, original, "неудачная запись не должна была восстановить прокси");
    assert!(journal_before, "неудачный пункт должен остаться в журнале для следующего запуска");
    assert!(recover_clean, "повторный recover должен восстановить систему: {:?}", report.failed);
    assert_eq!(after_recover, original);
    assert!(!journal_exists(dir.path()));
}
