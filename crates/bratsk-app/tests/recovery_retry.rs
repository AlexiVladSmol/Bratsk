//! #78: фоновая попытка восстановления системного прокси из журнала.
//! Проверяются успешный повтор, сохранение журнала при ошибке, недоступность
//! операции (нет журнала, движок активен, журнал занят) и ограниченная очередь
//! событий. Только синтетические данные и подменные `SystemOps`.

mod support;

use std::io;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use bratsk_app::engine::{RecoveryEvent, ShutdownOutcome};
use bratsk_app::{Engine, LogBuffer, Mode, Settings, Status};
use bratsk_platform::journal::JournalError;
use bratsk_platform::{SystemChanges, SystemProxyState};
use support::{engine, journal_exists, original_proxy, runtime, settings, wait_for, FakeOps, Gate};

fn installed_proxy() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("127.0.0.1:18080".into()),
        bypass: Some("<local>".into()),
        ..Default::default()
    }
}

/// Оставляет на диске журнал с изменённым системным прокси, имитируя
/// аварийное завершение прошлого сеанса.
fn leave_recovery_journal(dir: &Path, ops: Arc<FakeOps>) -> SystemProxyState {
    let installed = installed_proxy();
    let (mut changes, report) = SystemChanges::begin(dir, ops).expect("начало журнала");
    assert!(report.is_none());
    changes.set_system_proxy(&installed).expect("установка прокси в журнал");
    changes.keep_journal_for_recovery();
    installed
}

fn fail_restore(ops: &FakeOps, prior: &SystemProxyState, message: &str) {
    let prior = prior.clone();
    ops.fail_next_write(move |state| state == &prior, io::ErrorKind::PermissionDenied, message);
}

fn wait_until(mut predicate: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if predicate() {
            return;
        }
        assert!(Instant::now() < deadline, "не дождались: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn take_events(engine: &Engine) -> Vec<RecoveryEvent> {
    engine.take_recovery_events()
}

/// Повтор после неудачного восстановления выполняется один раз, блокирует
/// параллельный запуск и повторный клик, затем закрывает журнал и снимает
/// ошибку. После завершения запуск снова разрешён.
#[test]
fn retry_after_failed_recovery_runs_once_and_restores_prior_proxy() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = original_proxy();
    let ops = FakeOps::new(prior.clone());
    let installed = leave_recovery_journal(dir.path(), ops.clone());
    assert_eq!(ops.current(), installed);
    assert!(journal_exists(dir.path()));

    let e = engine(&rt, dir.path(), ops.clone());
    fail_restore(&ops, &prior, "синтетический отказ первого восстановления");
    let first = e.recover().unwrap().expect("журнал прошлого сеанса должен быть найден");
    assert!(!first.is_clean());
    assert!(e.recovery_failure().is_some_and(|text| text.contains("первого восстановления")));
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Failed(message)] if message.contains("не всё удалось откатить")),
        "ожидалось событие Failed: {events:?}"
    );
    assert!(journal_exists(dir.path()), "после ошибки журнал остаётся для повтора");
    assert_eq!(ops.current(), installed, "неудачный откат не меняет систему");
    assert_eq!(ops.writes().len(), 2, "установка и одна неудачная попытка: {:?}", ops.writes());

    let gate = Gate::new();
    {
        let prior = prior.clone();
        ops.block_next_write(move |state| state == &prior, gate.clone());
    }
    e.start_recovery_retry().expect("повтор должен запуститься");
    assert!(gate.wait_reached(Duration::from_secs(5)), "повтор должен дойти до записи прокси");
    assert!(e.recovery_retry_running());

    let writes_while_running = ops.writes();
    assert_eq!(writes_while_running.len(), 3, "ожидалась одна попытка повтора: {writes_while_running:?}");
    e.start_recovery_retry().expect("повторный запуск во время попытки идемпотентен");
    assert_eq!(ops.writes(), writes_while_running, "вторая попытка не должна стартовать одновременно");
    assert!(e.take_recovery_events().is_empty(), "до завершения и таймаута событий быть не должно");
    let start_error = e
        .start(&settings(Mode::LocalOnly))
        .expect_err("во время восстановления запуск должен быть недоступен");
    assert!(start_error.contains("восстановление"), "неожиданная причина отказа запуска: {start_error}");

    gate.release();
    wait_until(|| !e.recovery_retry_running(), "повтор отката не завершился");
    let events = take_events(&e);
    assert!(
        matches!(
            &events[..],
            [RecoveryEvent::Recovered { undone }]
                if undone.len() == 1 && undone[0] == "системный прокси"
        ),
        "ожидалось событие Recovered: {events:?}"
    );
    assert_eq!(e.recovery_failure(), None);
    assert_eq!(ops.current(), prior);
    assert!(!journal_exists(dir.path()), "успешный повтор закрывает журнал");
    let writes = ops.writes();
    assert_eq!(writes.len(), 3, "установка, неудачный recover и один успешный повтор: {writes:?}");
    assert_eq!(writes.last(), Some(&prior));

    e.start(&settings(Mode::LocalOnly)).expect("после восстановления запуск снова разрешён");
    wait_for(&e, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
    assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
    assert_eq!(e.status(), Status::Stopped);
}

/// Неудачный повтор не теряет журнал и ошибку, а следующий повтор снова
/// пытается восстановить прокси и при успехе закрывает журнал.
#[test]
fn failed_retry_keeps_journal_and_failure_until_next_attempt_succeeds() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = original_proxy();
    let ops = FakeOps::new(prior.clone());
    let installed = leave_recovery_journal(dir.path(), ops.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    fail_restore(&ops, &prior, "первый отказ");
    assert!(!e.recover().unwrap().expect("журнал найден").is_clean());
    let _ = take_events(&e);
    assert!(journal_exists(dir.path()));

    fail_restore(&ops, &prior, "второй синтетический отказ");
    e.start_recovery_retry().expect("повтор должен запуститься");
    wait_until(|| !e.recovery_retry_running(), "неудачный повтор не завершился");
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Failed(message)] if message.contains("второй синтетический отказ")),
        "ожидалось событие Failed: {events:?}"
    );
    assert!(
        e.recovery_failure().is_some_and(|text| text.contains("второй синтетический отказ")),
        "ошибка повтора должна сохраняться: {:?}",
        e.recovery_failure()
    );
    assert!(journal_exists(dir.path()), "после неудачного повтора журнал остаётся");
    assert_eq!(ops.current(), installed);
    assert_eq!(ops.writes().len(), 3, "установка, ошибка recover и ошибка повтора: {:?}", ops.writes());

    e.start_recovery_retry().expect("следующий повтор должен запуститься");
    wait_until(|| !e.recovery_retry_running(), "успешный повтор не завершился");
    let events = take_events(&e);
    assert!(matches!(&events[..], [RecoveryEvent::Recovered { .. }]), "{events:?}");
    assert_eq!(e.recovery_failure(), None);
    assert_eq!(ops.current(), prior);
    assert!(!journal_exists(dir.path()));
    assert_eq!(ops.writes().len(), 4, "добавилась ровно одна успешная попытка: {:?}", ops.writes());
}

/// Без сохранённой ошибки и без журнала повтор сообщает о недоступности
/// операции, ничего не меняя.
#[test]
fn retry_without_failure_or_journal_reports_unavailable() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new(SystemProxyState::default());
    let e = engine(&rt, dir.path(), ops.clone());
    assert!(e.recover().unwrap().is_none());

    e.start_recovery_retry().expect("недоступность не должна быть ошибкой запуска");
    assert!(!e.recovery_retry_running());
    let events = take_events(&e);
    assert!(
        matches!(
            &events[..],
            [RecoveryEvent::Unavailable(message)]
                if message.contains("недоступно") && message.contains("журнал изменений не найден")
        ),
        "ожидалось событие Unavailable: {events:?}"
    );
    assert_eq!(e.recovery_failure(), None, "недоступность без сбоя не должна включать признак ошибки");
    assert!(ops.writes().is_empty(), "недоступный повтор не должен менять системный прокси");
    assert!(!journal_exists(dir.path()));
}

/// Во время работы движка повтор отката недоступен и ничего не запускает.
#[test]
fn retry_is_rejected_while_engine_is_active() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new(original_proxy());
    let e = engine(&rt, dir.path(), ops.clone());
    e.start(&settings(Mode::LocalOnly)).unwrap();
    wait_for(&e, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));

    let error = e.start_recovery_retry().expect_err("во время работы повтор должен быть недоступен");
    assert!(
        error.contains("недоступен") && error.contains("запущен"),
        "неожиданный текст недоступности: {error}"
    );
    assert!(!e.recovery_retry_running());
    assert!(e.take_recovery_events().is_empty(), "отказ запуска не должен добавлять событие");
    assert!(ops.writes().is_empty());

    assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
    assert_eq!(e.status(), Status::Stopped);
    assert!(e.recovery_failure().is_none());
}

/// Одновременные `start()` и `start_recovery_retry()` не могут быть приняты
/// оба: порядок замков state → recovery даёт ровно одного победителя, а
/// проигравший получает отказ без запуска второй операции.
#[test]
fn concurrent_start_and_recovery_retry_are_mutually_exclusive() {
    const STARTERS: usize = 6;
    const RETRIERS: usize = 6;
    const ITERATIONS: usize = 20;

    for iteration in 0..ITERATIONS {
        let rt = runtime(4);
        let dir = tempfile::tempdir().unwrap();
        let prior = original_proxy();
        let ops = FakeOps::new(prior.clone());
        let installed = leave_recovery_journal(dir.path(), ops.clone());
        let e = Arc::new(engine(&rt, dir.path(), ops.clone()));
        fail_restore(&ops, &prior, "синтетический отказ перед гонкой");
        assert!(!e.recover().unwrap().expect("журнал найден").is_clean());
        let _ = take_events(&e);
        assert!(e.recovery_failure().is_some());

        let gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |state| state == &prior, gate.clone());
        }
        let barrier = Arc::new(Barrier::new(STARTERS + RETRIERS));
        let start_settings = settings(Mode::LocalOnly);
        let mut handles = Vec::with_capacity(STARTERS + RETRIERS);
        for _ in 0..RETRIERS {
            let engine = e.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                engine.start_recovery_retry()
            }));
        }
        for _ in 0..STARTERS {
            let engine = e.clone();
            let barrier = barrier.clone();
            let start_settings = start_settings.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                engine.start(&start_settings)
            }));
        }
        let results: Vec<Result<(), String>> =
            handles.into_iter().map(|handle| handle.join().expect("поток")).collect();
        let retry_ok = results[..RETRIERS].iter().filter(|result| result.is_ok()).count();
        let start_ok = results[RETRIERS..].iter().filter(|result| result.is_ok()).count();

        assert!(
            start_ok == 0 || retry_ok == 0,
            "итерация {iteration}: запуск и повтор одновременно приняты: {results:?}"
        );
        if start_ok > 0 {
            assert_eq!(retry_ok, 0, "итерация {iteration}: {results:?}");
            assert!(
                !e.recovery_retry_running(),
                "итерация {iteration}: повтор не должен идти параллельно запуску"
            );
            let status = e.status();
            assert!(
                status.is_active(),
                "итерация {iteration}: принятый запуск должен оставаться активным: {status:?}"
            );
            assert_eq!(ops.current(), installed, "LocalOnly-запуск не трогает системный прокси");
            assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
            assert_eq!(e.status(), Status::Stopped);
            assert!(e.recovery_failure().is_some(), "неразрешённая ошибка остаётся после LocalOnly");
        } else {
            assert_eq!(
                retry_ok, RETRIERS,
                "итерация {iteration}: без принятого запуска все повторы идемпотентны: {results:?}"
            );
            for result in &results[RETRIERS..] {
                let message = result.as_ref().expect_err("запуск обязан быть отклонён");
                assert!(
                    message.contains("восстановление"),
                    "итерация {iteration}: неожиданная причина отказа запуска: {message}"
                );
            }
            assert!(
                gate.wait_reached(Duration::from_secs(5)),
                "итерация {iteration}: повтор не дошёл до восстановления"
            );
            assert!(e.recovery_retry_running(), "итерация {iteration}: повтор должен выполняться");
            gate.release();
            wait_until(|| !e.recovery_retry_running(), "повтор после гонки не завершился");
            assert_eq!(e.recovery_failure(), None);
            assert_eq!(ops.current(), prior);
            assert!(!journal_exists(dir.path()));
            assert_eq!(e.status(), Status::Stopped);
        }
    }
}

/// Ошибка блокировки журнала при recover() становится событием Unavailable
/// и сохраняет причину для интерфейса.
#[test]
fn recover_journal_lock_error_reports_unavailable_event() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new(original_proxy());
    let held = SystemChanges::begin(dir.path(), ops.clone()).expect("первый владелец журнала");
    let e = engine(&rt, dir.path(), ops);

    let error = e.recover().expect_err("второй владелец журнала должен получить ошибку");
    assert!(matches!(error, JournalError::AlreadyRunning(_)), "неожиданная ошибка журнала: {error:?}");
    let failure = e.recovery_failure().expect("недоступность должна запомниться");
    assert!(
        failure.contains("недоступно") && failure.contains("уже запущен"),
        "неожиданный текст ошибки: {failure}"
    );
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Unavailable(message)] if message.contains("уже запущен")),
        "ожидалось событие Unavailable: {events:?}"
    );
    e.start_recovery_retry().expect("запуск повтора не падает синхронно");
    wait_until(|| !e.recovery_retry_running(), "повтор при занятом журнале не завершился");
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Unavailable(message)] if message.contains("уже запущен")),
        "повтор при занятом журнале должен снова сообщить о недоступности: {events:?}"
    );
    drop(held);
}

/// Если журнал исчез до повтора, повтор сообщает о недоступности и обновляет
/// сохранённую ошибку, не пытаясь писать системный прокси.
#[test]
fn retry_after_journal_disappeared_reports_unavailable_without_writes() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = original_proxy();
    let ops = FakeOps::new(prior.clone());
    let installed = leave_recovery_journal(dir.path(), ops.clone());
    let e = engine(&rt, dir.path(), ops.clone());
    fail_restore(&ops, &prior, "первый отказ");
    assert!(!e.recover().unwrap().expect("журнал найден").is_clean());
    let _ = take_events(&e);
    let writes_before = ops.writes();
    std::fs::remove_file(dir.path().join("journal.json")).unwrap();

    e.start_recovery_retry().expect("запуск повтора не падает синхронно");
    wait_until(|| !e.recovery_retry_running(), "повтор без журнала не завершился");
    let events = take_events(&e);
    assert!(
        matches!(
            &events[..],
            [RecoveryEvent::Unavailable(message)] if message.contains("журнал изменений не найден")
        ),
        "ожидалось событие Unavailable: {events:?}"
    );
    assert!(
        e.recovery_failure().is_some_and(|text| text.contains("журнал изменений не найден")),
        "недоступность должна заменить прежнюю ошибку: {:?}",
        e.recovery_failure()
    );
    assert_eq!(ops.writes(), writes_before, "без журнала писать прокси нельзя");
    assert_eq!(ops.current(), installed);
    assert!(!journal_exists(dir.path()));
}

/// Очередь событий восстановления ограничена: старые события вытесняются,
/// а успешный recover() после ошибки присылает ровно одно Recovered.
#[test]
fn recovery_event_queue_is_bounded_and_success_after_failure_emits_recovered() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = original_proxy();
    let ops = FakeOps::new(prior.clone());
    let installed = leave_recovery_journal(dir.path(), ops.clone());
    let e = engine(&rt, dir.path(), ops.clone());

    for i in 0..12 {
        fail_restore(&ops, &prior, &format!("отказ-{i}"));
        let report = e.recover().unwrap().expect("журнал должен оставаться для повтора");
        assert!(!report.is_clean(), "попытка {i} должна быть неудачной");
    }
    let events = take_events(&e);
    assert_eq!(events.len(), 8, "очередь событий должна быть ограничена восемью: {events:?}");
    assert!(
        matches!(&events[0], RecoveryEvent::Failed(message) if message.contains("отказ-4")),
        "первое сохранённое событие должно быть поздним: {events:?}"
    );
    assert!(
        matches!(&events[7], RecoveryEvent::Failed(message) if message.contains("отказ-11")),
        "последнее событие должно быть самым новым: {events:?}"
    );
    assert!(e.recovery_failure().is_some_and(|text| text.contains("отказ-11")));
    assert_eq!(ops.current(), installed);

    let report = e.recover().unwrap().expect("журнал ещё на месте");
    assert!(report.is_clean(), "{:?}", report.failed);
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Recovered { undone }] if undone.len() == 1),
        "успешный recover после ошибки должен прислать Recovered: {events:?}"
    );
    assert_eq!(e.recovery_failure(), None);
    assert_eq!(ops.current(), prior);
    assert!(!journal_exists(dir.path()));
}
const SECRET_USER: &str = "synthetic-78-saved-user";
const SECRET_PASS: &str = "synthetic-78-saved-password";
const SECRET_BASIC: &str = "c3ludGhldGljLTc4LXNhdmVkLXVzZXI6c3ludGhldGljLTc4LXNhdmVkLXBhc3N3b3Jk";

fn settings_with_secret(mode: Mode) -> Settings {
    let mut settings = settings(mode);
    settings.profiles[0].username = Some(SECRET_USER.into());
    settings.profiles[0].password = Some(SECRET_PASS.into());
    settings
}

fn assert_no_secret(text: &str, place: &str) {
    for (name, secret) in [("логин", SECRET_USER), ("пароль", SECRET_PASS), ("Basic-токен", SECRET_BASIC)]
    {
        assert!(!text.contains(secret), "в {place} попал {name}: {text}");
    }
}

fn global_test_logs() -> &'static LogBuffer {
    use std::sync::OnceLock;
    use tracing_subscriber::prelude::*;

    static LOGS: OnceLock<LogBuffer> = OnceLock::new();
    LOGS.get_or_init(|| {
        let buffer = LogBuffer::new(20_000);
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::filter::LevelFilter::TRACE)
            .with(buffer.layer());
        let _ = tracing::subscriber::set_global_default(subscriber);
        buffer
    })
}

fn logs_since(logs: &LogBuffer, after_seq: u64) -> String {
    logs.since(after_seq).into_iter().map(|line| line.message).collect::<Vec<_>>().join("\n")
}

/// Стартовое восстановление: ошибка с секретами профиля не попадает в
/// recovery_failure, события и журнал tracing (включая предупреждение отката).
#[test]
fn startup_recovery_failure_redacts_failure_events_and_log() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = original_proxy();
    let ops = FakeOps::new(prior.clone());
    let installed = leave_recovery_journal(dir.path(), ops.clone());
    let settings = settings_with_secret(Mode::LocalOnly);
    let e = engine(&rt, dir.path(), ops.clone());
    e.set_redaction_profiles(&settings.profiles);
    let marker = "engine-78-startup-marker";
    let message = format!("{marker} {SECRET_USER}:{SECRET_PASS} Basic {SECRET_BASIC}");
    fail_restore(&ops, &prior, &message);
    let logs = global_test_logs();
    let before = logs.since(0).last().map(|line| line.seq).unwrap_or(0);

    let report = e.recover().unwrap().expect("журнал прошлого сеанса должен быть найден");
    assert!(!report.is_clean());
    let failure = e.recovery_failure().expect("ошибка восстановления сохраняется");
    assert!(failure.contains(marker), "ошибка потеряла текст: {failure}");
    assert_no_secret(&failure, "recovery_failure стартового восстановления");
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Failed(message)] if message.contains(marker)),
        "ожидалось событие Failed с текстом ошибки: {events:?}"
    );
    assert_no_secret(&format!("{events:?}"), "события стартового восстановления");
    let logs_text = logs_since(logs, before);
    assert!(logs_text.contains(marker), "журнал не содержит ошибку восстановления: {logs_text}");
    assert_no_secret(&logs_text, "журнал стартового восстановления");
    assert_eq!(ops.current(), installed);
    assert!(journal_exists(dir.path()), "журнал сохраняется для повтора");
}

/// Ошибка отката при остановке: Status::Failed, recovery_failure и события
/// не раскрывают логин/пароль/Basic-токен активного профиля.
#[test]
fn shutdown_rollback_failure_redacts_status_failure_and_events() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = original_proxy();
    let ops = FakeOps::new(prior.clone());
    let e = engine(&rt, dir.path(), ops.clone());
    let settings = settings_with_secret(Mode::SystemProxy);
    e.start(&settings).unwrap();
    wait_for(&e, |status| matches!(status, Status::Running { .. }), Duration::from_secs(5));
    let installed = ops.current();
    let marker = "engine-78-shutdown-marker";
    let message = format!("{marker} {SECRET_USER}:{SECRET_PASS} Basic {SECRET_BASIC}");
    fail_restore(&ops, &prior, &message);

    assert_eq!(e.shutdown(Duration::from_secs(5)), ShutdownOutcome::Completed);
    let status_text = match e.status() {
        Status::Failed(message) => message,
        other => panic!("ожидался Status::Failed после ошибки отката: {other:?}"),
    };
    assert!(status_text.contains(marker), "статус потерял текст ошибки: {status_text}");
    assert_no_secret(&status_text, "Status::Failed после ошибки отката");
    let failure = e.recovery_failure().expect("ошибка восстановления сохраняется");
    assert!(failure.contains(marker), "{failure}");
    assert_no_secret(&failure, "recovery_failure после ошибки отката");
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Failed(message)] if message.contains(marker)),
        "ожидалось событие Failed: {events:?}"
    );
    assert_no_secret(&format!("{events:?}"), "события ошибки отката");
    assert_eq!(ops.current(), installed);
    assert!(journal_exists(dir.path()));
}

const SECOND_USER: &str = "synthetic-78-second-user";
const SECOND_PASS: &str = "synthetic-78-second-password";
const SECOND_BASIC: &str = "c3ludGhldGljLTc4LXNlY29uZC11c2VyOnN5bnRoZXRpYy03OC1zZWNvbmQtcGFzc3dvcmQ=";
const NEW_FORM_USER: &str = "synthetic-78-form-user-new";
const NEW_FORM_PASS: &str = "synthetic-78-form-password-new";
const NEW_FORM_BASIC: &str = "c3ludGhldGljLTc4LWZvcm0tdXNlci1uZXc6c3ludGhldGljLTc4LWZvcm0tcGFzc3dvcmQtbmV3";

fn settings_with_all_profiles(mode: Mode) -> Settings {
    let mut settings = settings_with_secret(mode);
    let mut second = settings.profiles[0].clone();
    second.name = "второй-78".into();
    second.port = 1081;
    second.username = Some(SECOND_USER.into());
    second.password = Some(SECOND_PASS.into());
    settings.profiles.push(second);
    settings
}

fn assert_no_all_profile_secrets(text: &str, place: &str) {
    for (name, secret) in [
        ("логин активного профиля", SECRET_USER),
        ("пароль активного профиля", SECRET_PASS),
        ("Basic-токен активного профиля", SECRET_BASIC),
        ("логин второго профиля", SECOND_USER),
        ("пароль второго профиля", SECOND_PASS),
        ("Basic-токен второго профиля", SECOND_BASIC),
        ("логин несохранённого профиля", NEW_FORM_USER),
        ("пароль несохранённого профиля", NEW_FORM_PASS),
        ("Basic-токен несохранённого профиля", NEW_FORM_BASIC),
    ] {
        assert!(!text.contains(secret), "в {place} попал {name}: {text}");
    }
    for (name, pair) in [
        ("пара активного профиля", format!("{SECRET_USER}:{SECRET_PASS}")),
        ("пара второго профиля", format!("{SECOND_USER}:{SECOND_PASS}")),
        ("пара несохранённого профиля", format!("{NEW_FORM_USER}:{NEW_FORM_PASS}")),
    ] {
        assert!(!text.contains(&pair), "в {place} попала {name}: {text}");
    }
}

fn all_profile_payload(marker: &str) -> String {
    format!(
        "{marker}: active={SECRET_USER}/{SECRET_PASS}/{SECRET_USER}:{SECRET_PASS}/\
         Basic {SECRET_BASIC}/{SECRET_BASIC}; second={SECOND_USER}/{SECOND_PASS}/\
         {SECOND_USER}:{SECOND_PASS}/Basic {SECOND_BASIC}/{SECOND_BASIC}; \
         form={NEW_FORM_USER}/{NEW_FORM_PASS}/{NEW_FORM_USER}:{NEW_FORM_PASS}/\
         Basic {NEW_FORM_BASIC}/{NEW_FORM_BASIC}; end"
    )
}

/// Стартовое восстановление с ошибкой, содержащей секреты активного, второго
/// и несохранённого профилей (включая Basic), не раскрывает их в событиях,
/// recovery_failure и журнале tracing; успешный повтор также безопасен.
#[test]
fn startup_recovery_failure_redacts_active_second_and_unsaved_profiles_everywhere() {
    let rt = runtime(2);
    let dir = tempfile::tempdir().unwrap();
    let prior = original_proxy();
    let ops = FakeOps::new(prior.clone());
    let installed = leave_recovery_journal(dir.path(), ops.clone());
    let settings = settings_with_all_profiles(Mode::LocalOnly);
    let extra = bratsk_core::credential_redaction_secrets(Some(NEW_FORM_USER), Some(NEW_FORM_PASS));
    let e = engine(&rt, dir.path(), ops.clone());
    e.set_redaction_profiles_and_extra_secrets(&settings.profiles, &extra);
    let marker = "engine-78-all-profiles-startup-marker";
    let message = all_profile_payload(marker);
    fail_restore(&ops, &prior, &message);
    let logs = global_test_logs();
    let before = logs.since(0).last().map(|line| line.seq).unwrap_or(0);

    let report = e.recover().unwrap().expect("журнал прошлого сеанса должен быть найден");
    assert!(!report.is_clean());
    let failure = e.recovery_failure().expect("ошибка восстановления сохраняется");
    assert!(failure.contains(marker), "ошибка потеряла текст: {failure}");
    assert!(failure.contains("***"), "ошибка должна маскировать секреты: {failure}");
    assert_no_all_profile_secrets(&failure, "recovery_failure стартового восстановления");
    let events = take_events(&e);
    assert!(
        matches!(&events[..], [RecoveryEvent::Failed(message)] if message.contains(marker)),
        "ожидалось событие Failed с текстом ошибки: {events:?}"
    );
    assert_no_all_profile_secrets(&format!("{events:?}"), "события стартового восстановления");
    let logs_text = logs
        .since(before)
        .into_iter()
        .filter(|line| line.message.contains(marker))
        .map(|line| line.message)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(logs_text.contains(marker), "журнал не содержит ошибку восстановления: {logs_text}");
    assert_no_all_profile_secrets(&logs_text, "журнал стартового восстановления");
    assert_eq!(ops.current(), installed);
    assert!(journal_exists(dir.path()), "журнал сохраняется для повтора");

    e.start_recovery_retry().expect("повтор должен запуститься");
    wait_until(|| !e.recovery_retry_running(), "повтор отката не завершился");
    let recovered = take_events(&e);
    assert!(
        matches!(
            &recovered[..],
            [RecoveryEvent::Recovered { undone }]
                if undone.len() == 1 && undone[0] == "системный прокси"
        ),
        "ожидалось событие Recovered: {recovered:?}"
    );
    assert_no_all_profile_secrets(&format!("{recovered:?}"), "события успешного повтора");
    assert_eq!(e.recovery_failure(), None);
    assert_eq!(ops.current(), prior);
    assert!(!journal_exists(dir.path()));
}
