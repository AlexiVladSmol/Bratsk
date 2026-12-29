//! B04 (#12): управляемый выход из приложения возвращает системный прокси.
//!
//! Используются только публичные контракты `Engine`/`SystemChanges` и
//! подменные `SystemOps` с управляемыми задержками. Без реальной ОС и сети.

mod support;

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bratsk_app::engine::ShutdownOutcome;
use bratsk_app::{Mode, Status};
use support::{engine, journal_exists, runtime, settings, wait_for, wait_inactive, FakeOps, Gate};

fn prior_proxy() -> bratsk_platform::SystemProxyState {
    bratsk_platform::SystemProxyState {
        enabled: true,
        server: Some("corp-proxy.test:8080".into()),
        bypass: Some("<local>;*.corp.invalid".into()),
        auto_config_url: Some("http://wpad.invalid/proxy.pac".into()),
        ..Default::default()
    }
}

/// Повторные события выхода (несколько shutdown/stop, затем shutdown и
/// recover после остановки) должны восстановить ранее включённый прокси
/// ровно один раз и не оставить журнал.
#[test]
fn repeated_exit_events_restore_prior_enabled_proxy_exactly_once() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(prior.clone());
    let e = Arc::new(engine(&rt, dir.path(), ops.clone()));

    e.start(&settings(Mode::SystemProxy)).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    let installed = ops.current();
    assert_ne!(installed, prior);
    assert!(installed.enabled);
    assert_eq!(installed.auto_config_url, None, "на время работы PAC отключается");
    assert!(journal_exists(dir.path()));

    let restore_gate = Gate::new();
    {
        let prior = prior.clone();
        ops.block_next_write(move |s| s == &prior, restore_gate.clone());
    }

    let t1 = {
        let e = e.clone();
        thread::spawn(move || e.shutdown(Duration::from_secs(5)))
    };
    let t2 = {
        let e = e.clone();
        thread::spawn(move || e.shutdown(Duration::from_secs(5)))
    };
    let t3 = {
        let e = e.clone();
        thread::spawn(move || e.stop())
    };

    assert!(
        restore_gate.wait_reached(Duration::from_secs(5)),
        "события выхода должны дойти до восстановления системного прокси"
    );
    assert_eq!(e.status(), Status::Stopping);
    assert_eq!(ops.current(), installed, "до завершения записи прокси ещё изменён");
    assert!(journal_exists(dir.path()));
    assert!(
        e.start(&settings(Mode::SystemProxy)).is_err(),
        "во время незавершённого выхода новый запуск запрещён"
    );

    restore_gate.release();
    assert_eq!(t1.join().unwrap(), ShutdownOutcome::Completed);
    assert_eq!(t2.join().unwrap(), ShutdownOutcome::Completed);
    t3.join().unwrap();
    let final_status = wait_inactive(&e, Duration::from_secs(5));
    assert_eq!(final_status, Status::Stopped);
    assert_eq!(ops.current(), prior, "исходный включённый прокси восстановлен полностью");
    assert!(!journal_exists(dir.path()), "после управляемого выхода журнал закрыт");

    let writes = ops.writes();
    assert_eq!(writes.len(), 2, "ровно одна установка и один откат: {writes:?}");
    assert_eq!(writes[0], installed);
    assert_eq!(writes[1], prior);

    // Повторные события после остановки и обычный recover не пишут прокси снова.
    e.stop();
    assert_eq!(e.shutdown(Duration::from_secs(1)), ShutdownOutcome::Completed);
    assert!(e.recover().unwrap().is_none());
    assert_eq!(e.status(), Status::Stopped);
    assert_eq!(ops.writes(), writes, "повторный выход не должен вызывать двойной откат");
}

/// Ошибка восстановления не должна выглядеть как штатная остановка, а
/// перезапуск обязан один раз восстановить исходный прокси из журнала.
#[test]
fn exit_with_failed_restore_reports_failure_and_restart_recovers_once() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(prior.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    let installed = ops.current();

    {
        let prior = prior.clone();
        ops.fail_next_write(
            move |s| s == &prior,
            std::io::ErrorKind::PermissionDenied,
            "синтетический отказ восстановления",
        );
    }
    assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
    let failed_status = e.status();
    match &failed_status {
        Status::Failed(message) => assert!(!message.is_empty(), "ошибка отката должна быть описана"),
        other => panic!("неудачное восстановление нельзя скрывать как Stopped: {other:?}"),
    }
    assert_eq!(ops.current(), installed, "неудачная запись не восстановила прокси");
    assert!(journal_exists(dir.path()), "журнал должен остаться для повтора");
    let after_failure = ops.writes();
    assert_eq!(after_failure.len(), 2, "были установка и одна неудачная попытка отката");

    // Повторные события выхода не повторяют откат и не затирают видимую ошибку.
    e.stop();
    assert_eq!(e.shutdown(Duration::from_secs(1)), ShutdownOutcome::Completed);
    assert_eq!(e.status(), failed_status);
    assert_eq!(ops.writes(), after_failure);

    // Перезапуск: новый экземпляр движка восстанавливает прокси из журнала.
    let restarted = engine(&rt, dir.path(), ops.clone());
    let report = restarted.recover().expect("recover не должен падать").expect("журнал должен быть найден");
    assert!(report.is_clean(), "{:?}", report.failed);
    assert_eq!(report.undone.len(), 1);
    assert_eq!(ops.current(), prior);
    assert_eq!(ops.writes().last(), Some(&prior));
    assert!(!journal_exists(dir.path()));

    let after_recover = ops.writes();
    assert!(restarted.recover().unwrap().is_none(), "повторный перезапуск не находит журнал");
    assert_eq!(ops.current(), prior);
    assert_eq!(ops.writes(), after_recover, "исходное состояние не меняется повторно");
}

/// Истечение бюджета выхода — это TimedOut, а не успех. Оставленный журнал
/// после принудительного завершения процесса восстанавливается при запуске.
#[test]
fn timed_out_exit_is_not_success_and_persisted_journal_recovers_prior_proxy() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let restart_dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(prior.clone());
    let restore_gate = Gate::new();
    {
        let prior = prior.clone();
        ops.block_next_write(move |s| s == &prior, restore_gate.clone());
    }
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(Mode::SystemProxy)).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    let installed = ops.current();
    assert_ne!(installed, prior);

    let outcome = e.shutdown(Duration::from_millis(150));
    assert_eq!(outcome, ShutdownOutcome::TimedOut, "истечение бюджета нельзя выдавать за успех");
    assert_eq!(e.status(), Status::Stopping, "незавершённый выход остаётся видимым");
    assert_eq!(ops.current(), installed, "откат ещё не применён");
    assert!(journal_exists(dir.path()), "журнал сохраняется до завершения отката");
    assert!(
        e.start(&settings(Mode::SystemProxy)).is_err(),
        "нельзя запускать новый сеанс поверх незавершённого выхода"
    );

    // Имитация принудительной остановки процесса после истечения бюджета:
    // журнал с диска переносится в каталог нового запуска.
    std::fs::copy(dir.path().join("journal.json"), restart_dir.path().join("journal.json")).unwrap();

    restore_gate.release();
    assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
    assert_eq!(e.status(), Status::Stopped);
    assert_eq!(ops.current(), prior);
    assert!(!journal_exists(dir.path()));

    let restart_ops = FakeOps::new(installed);
    let restarted = engine(&rt, restart_dir.path(), restart_ops.clone());
    let report = restarted.recover().unwrap().expect("сохранённый журнал должен восстановиться");
    assert!(report.is_clean(), "{:?}", report.failed);
    assert_eq!(report.undone.len(), 1);
    assert_eq!(restart_ops.current(), prior);
    assert_eq!(restart_ops.writes(), vec![prior.clone()]);
    assert!(!journal_exists(restart_dir.path()));

    assert!(restarted.recover().unwrap().is_none());
    assert_eq!(restart_ops.current(), prior);
    assert_eq!(restart_ops.writes(), vec![prior], "повторное восстановление идемпотентно");
}
