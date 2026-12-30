//! B15 (#23): безопасное состояние журнала маршрутов при `AlreadyExists`
//! и отказе записи журнала.
//!
//! Все сценарии используют только публичный контракт `bratsk_platform`:
//! временные каталоги, подменные `SystemOps` и искусственные отказы
//! файловой системы. Реальные настройки ОС и сеть не затрагиваются.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard};

use bratsk_platform::journal::JournalError;
use bratsk_platform::{Change, RouteSpec, SystemChanges, SystemOps, SystemProxyState};

const CHILD_LOCK_DIR_ENV: &str = "BRATSK_TEST_JOURNAL_LOCK_DIR";

/// Тесты используют независимые каталоги, но запуск дочернего процесса для
/// проверки блокировки не должен пересекаться с удержанием блокировок в
/// других тестах того же процесса (форк наследует открытые дескрипторы).
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Искусственно запрещает обновление/удаление `journal.json`: на время
/// блокировки исходный файл убирается в `journal.json.blocked`, а на его
/// месте создаётся непустой каталог. Его нельзя удалить как файл и на него
/// нельзя заменить временный файл; это работает и на Unix, и на Windows,
/// не полагаясь на права каталога (которые `ensure_dir` способен восстановить).
struct JournalWriteBlock {
    journal_path: PathBuf,
    saved_journal: Option<PathBuf>,
}

impl JournalWriteBlock {
    fn acquire(dir: &Path) -> Self {
        let journal_path = dir.join("journal.json");
        let saved_journal = if journal_path.exists() {
            let saved = dir.join("journal.json.blocked");
            fs::rename(&journal_path, &saved).expect("не удалось временно убрать журнал");
            Some(saved)
        } else {
            None
        };
        fs::create_dir(&journal_path).expect("не удалось занять путь журнала каталогом");
        fs::write(journal_path.join("blocker"), b"").expect("не удалось заполнить блокировщик");
        Self { journal_path, saved_journal }
    }
}

impl Drop for JournalWriteBlock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.journal_path);
        if let Some(saved) = self.saved_journal.take() {
            let _ = fs::rename(saved, &self.journal_path);
        }
    }
}

/// Занимает путь временного файла журнала каталогом: атомарная запись
/// `journal.json.tmp -> journal.json` не сможет создать временный файл.
struct TempPathBlocker {
    path: PathBuf,
}

impl TempPathBlocker {
    fn block(dir: &Path) -> Self {
        let path = dir.join("journal.json.tmp");
        fs::create_dir(&path).expect("не удалось занять путь временного файла журнала");
        Self { path }
    }
}

impl Drop for TempPathBlocker {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}

#[derive(Default)]
struct FakeState {
    routes: BTreeSet<String>,
    delete_calls: Vec<String>,
    fail_next_add: bool,
    fail_next_delete: bool,
    fail_next_proxy_write: bool,
    block_journal_on_already_exists: Option<PathBuf>,
    block_journal_on_delete: Option<PathBuf>,
    journal_block: Option<JournalWriteBlock>,
}

/// Подменные системные операции с записью всех обращений и управляемым
/// отказом записи журнала в момент `AlreadyExists`.
#[derive(Default)]
struct FakeOps {
    state: Mutex<FakeState>,
}

impl FakeOps {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn preinsert_foreign_route(&self, route: &RouteSpec) {
        self.lock().routes.insert(route.to_string());
    }

    fn fail_next_add(&self) {
        self.lock().fail_next_add = true;
    }

    fn fail_next_delete(&self) {
        self.lock().fail_next_delete = true;
    }

    fn fail_next_proxy_write(&self) {
        self.lock().fail_next_proxy_write = true;
    }

    fn block_journal_on_already_exists(&self, dir: &Path) {
        self.lock().block_journal_on_already_exists = Some(dir.to_path_buf());
    }

    fn block_journal_on_delete(&self, dir: &Path) {
        self.lock().block_journal_on_delete = Some(dir.to_path_buf());
    }

    fn release_journal_block(&self) {
        let mut state = self.lock();
        state.journal_block.take();
    }

    fn has_route(&self, route: &RouteSpec) -> bool {
        self.lock().routes.contains(&route.to_string())
    }

    fn remove_route_silently(&self, route: &RouteSpec) -> bool {
        self.lock().routes.remove(&route.to_string())
    }

    fn delete_calls(&self) -> Vec<String> {
        self.lock().delete_calls.clone()
    }
}

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Ok(SystemProxyState::default())
    }

    fn write_system_proxy(&self, _: &SystemProxyState) -> io::Result<()> {
        let mut state = self.lock();
        if state.fail_next_proxy_write {
            state.fail_next_proxy_write = false;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "синтетический отказ записи системного прокси",
            ));
        }
        Ok(())
    }

    fn add_route(&self, route: &RouteSpec) -> io::Result<()> {
        let mut state = self.lock();
        let key = route.to_string();
        if state.fail_next_add {
            state.fail_next_add = false;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "синтетический отказ добавления маршрута",
            ));
        }
        if state.routes.contains(&key) {
            if let Some(dir) = state.block_journal_on_already_exists.take() {
                state.journal_block = Some(JournalWriteBlock::acquire(&dir));
            }
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "маршрут уже существует"));
        }
        state.routes.insert(key);
        Ok(())
    }

    fn delete_route(&self, route: &RouteSpec) -> io::Result<()> {
        let mut state = self.lock();
        let key = route.to_string();
        state.delete_calls.push(key.clone());
        if state.fail_next_delete {
            state.fail_next_delete = false;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "синтетический отказ удаления маршрута",
            ));
        }
        if let Some(dir) = state.block_journal_on_delete.take() {
            state.journal_block = Some(JournalWriteBlock::acquire(&dir));
        }
        if state.routes.remove(&key) {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, "маршрута нет"))
        }
    }

    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
}

fn route(prefix: &str) -> RouteSpec {
    RouteSpec {
        prefix: prefix.parse().unwrap(),
        if_index: 7,
        next_hop: Some("192.0.2.1".parse::<IpAddr>().unwrap()),
        metric: 15,
    }
}

fn journal_path(dir: &Path) -> PathBuf {
    dir.join("journal.json")
}

fn read_journal(dir: &Path) -> serde_json::Value {
    let text = fs::read_to_string(journal_path(dir)).expect("журнал должен читаться");
    serde_json::from_str(&text).expect("журнал должен оставаться корректным JSON")
}

#[test]
fn foreign_route_survives_already_exists_and_failed_journal_update() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let foreign = route("198.51.100.23/32");
    let ops = FakeOps::new();
    ops.preinsert_foreign_route(&foreign);
    ops.block_journal_on_already_exists(dir.path());

    let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());

    let attempt = session.add_route(foreign.clone());
    if let Ok(created) = &attempt {
        assert!(!created, "уже существовавший маршрут нельзя считать созданным Bratsk");
    }
    assert!(
        !session.changes().iter().any(|c| matches!(c, Change::Route { route } if *route == foreign)),
        "чужой маршрут не должен попасть в список отката"
    );
    assert!(ops.has_route(&foreign), "чужой маршрут не должен исчезнуть сразу");
    assert!(ops.delete_calls().is_empty(), "чужой маршрут нельзя удалять при AlreadyExists");

    // Аварийный выход: журнал остаётся на диске в том виде, в каком его
    // успели записать до отказа файловой системы.
    session.keep_journal_for_recovery();
    ops.release_journal_block();

    // Два последовательных перезапуска/восстановления.
    let (recovered_once, report_once) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    recovered_once.keep_journal_for_recovery();
    let (recovered_twice, report_twice) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    recovered_twice.keep_journal_for_recovery();

    assert!(
        ops.has_route(&foreign),
        "чужой маршрут должен остаться после двух последовательных восстановлений"
    );
    assert!(
        ops.delete_calls().is_empty(),
        "отсутствие подтверждения владения не является разрешением на удаление: {:?}",
        ops.delete_calls()
    );
    for report in [report_once, report_twice].into_iter().flatten() {
        assert!(
            !report.undone.iter().any(|item| item.contains(&foreign.to_string())),
            "восстановление не должно отчитываться об удалении чужого маршрута: {:?}",
            report.undone
        );
    }
}

#[test]
fn own_route_is_confirmed_recorded_and_recovered_once() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let own = route("203.0.113.10/32");

    let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());
    assert!(session.add_route(own.clone()).unwrap(), "собственный маршрут должен быть создан");
    assert!(ops.has_route(&own));
    assert!(journal_path(dir.path()).exists(), "создание собственного маршрута должно попасть в журнал");
    assert!(!dir.path().join("journal.json.tmp").exists(), "временный файл журнала не должен оставаться");
    let journal = read_journal(dir.path());
    assert_eq!(
        journal["changes"].as_array().map(Vec::len),
        Some(1),
        "в журнале должна быть ровно одна подтверждённая запись"
    );

    session.keep_journal_for_recovery();
    let (recovered, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report = report.expect("журнал собственного маршрута должен быть найден");
    assert!(report.is_clean(), "{:?}", report.failed);
    assert_eq!(report.undone.len(), 1);
    assert_eq!(report.previous_pid, Some(std::process::id()));
    assert!(!ops.has_route(&own), "собственный маршрут должен быть удалён при восстановлении");
    assert_eq!(ops.delete_calls(), vec![own.to_string()]);
    assert!(!journal_path(dir.path()).exists(), "успешное восстановление закрывает журнал");
    recovered.keep_journal_for_recovery();

    let (next, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());
    assert_eq!(
        ops.delete_calls(),
        vec![own.to_string()],
        "повторное восстановление не удаляет маршрут снова"
    );
    assert!(!ops.has_route(&own));
    next.keep_journal_for_recovery();
}

#[test]
fn repeated_delete_of_missing_own_route_is_clean() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let own = route("203.0.113.11/32");

    let (mut session, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(session.add_route(own.clone()).unwrap());
    session.keep_journal_for_recovery();

    // Кто-то другой удалил уже созданный Bratsk маршрут до восстановления.
    assert!(ops.remove_route_silently(&own));

    let (recovered, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report = report.expect("журнал должен быть найден");
    assert!(report.is_clean(), "отсутствие уже удалённого маршрута — не ошибка: {:?}", report.failed);
    assert_eq!(report.undone.len(), 1);
    assert_eq!(ops.delete_calls(), vec![own.to_string()]);
    assert!(!journal_path(dir.path()).exists());
    recovered.keep_journal_for_recovery();

    let (next, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());
    assert_eq!(ops.delete_calls(), vec![own.to_string()], "повторное удаление не повторяется");
    next.keep_journal_for_recovery();
}

#[test]
fn unavailable_journal_does_not_leave_unconfirmed_own_route() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let own = route("203.0.113.20/32");

    let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());

    // После захвата блокировки записать журнал невозможно: временный путь
    // занят каталогом.
    let blocker = TempPathBlocker::block(dir.path());
    let result = session.add_route(own.clone());
    assert!(result.is_err(), "при недоступном журнале добавление маршрута должно сообщать ошибку");
    assert!(
        !session.changes().iter().any(|c| matches!(c, Change::Route { route } if *route == own)),
        "маршрут без записанного журнала не остаётся в списке отката"
    );

    // Безопасно как при отказе до изменения ОС (сначала журнал), так и при
    // компенсации уже созданного собственного маршрута: после завершения
    // операции или отката в ОС не должно остаться маршрута без журнала.
    drop(blocker);
    let rollback = session.rollback();
    assert!(
        rollback.is_clean(),
        "компенсация собственного маршрута не должна оставлять ошибок: {:?}",
        rollback.failed
    );
    assert!(!ops.has_route(&own), "маршрут не должен остаться в ОС без подтверждённого журнала");
    assert!(!journal_path(dir.path()).exists(), "подтверждённого журнала быть не должно");
}

#[test]
fn own_route_save_failure_and_failed_compensation_are_reported_and_retried_on_drop() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let own = route("203.0.113.21/32");

    let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());
    let blocker = TempPathBlocker::block(dir.path());
    ops.fail_next_delete();

    let err = session
        .add_route(own.clone())
        .expect_err("при несохранённом журнале и неудачном удалении нужна ошибка");
    assert!(
        err.to_string().contains("неоднознач"),
        "ошибка должна сообщать о неоднозначном состоянии: {err}"
    );
    assert!(ops.has_route(&own), "созданный ОС маршрут остаётся до повторной попытки удаления");
    assert_eq!(
        ops.delete_calls(),
        vec![own.to_string()],
        "компенсация должна была попытаться удалить маршрут"
    );
    assert_eq!(
        session.changes(),
        &[Change::Route { route: own.clone() }],
        "подтверждённый ОС собственный маршрут остаётся в памяти для повтора удаления"
    );
    assert!(!journal_path(dir.path()).exists(), "недоступный журнал не должен появиться на диске");
    drop(blocker);

    drop(session);
    assert!(!ops.has_route(&own), "уничтожение сеанса должно повторить удаление собственного маршрута");
    assert_eq!(ops.delete_calls(), vec![own.to_string(), own.to_string()]);
    assert!(!journal_path(dir.path()).exists(), "после успешного удаления журнал не остаётся");
    assert!(!dir.path().join("journal.json.tmp").exists(), "временный файл журнала не должен оставаться");
}

#[test]
fn add_route_failure_other_than_already_exists_leaves_no_journal_or_delete() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let own = route("203.0.113.22/32");

    let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());
    ops.fail_next_add();

    let err = session.add_route(own.clone()).expect_err("отказ ОС должен вернуться вызывающему");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(!ops.has_route(&own));
    assert!(session.changes().is_empty(), "неудачное добавление не должно попадать в откат");
    assert!(ops.delete_calls().is_empty(), "отсутствие созданного маршрута не повод вызывать удаление");
    assert!(!journal_path(dir.path()).exists(), "журнал не должен создаваться для неудачного добавления");

    let report = session.rollback();
    assert!(report.is_clean(), "{:?}", report.failed);
    assert!(ops.delete_calls().is_empty());
    assert!(!journal_path(dir.path()).exists());
}

#[test]
fn already_exists_keeps_journal_snapshot_and_returns_false_when_write_is_blocked() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let foreign = route("198.51.100.24/32");
    ops.preinsert_foreign_route(&foreign);

    let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());
    session.set_system_proxy(&SystemProxyState::default()).unwrap();
    let before = fs::read_to_string(journal_path(dir.path())).unwrap();
    ops.block_journal_on_already_exists(dir.path());

    let created = session.add_route(foreign.clone()).expect("AlreadyExists не является ошибкой");
    assert!(!created, "уже существовавший маршрут нельзя считать созданным Bratsk");
    assert!(ops.has_route(&foreign));
    assert!(ops.delete_calls().is_empty());
    assert_eq!(session.changes().len(), 1, "AlreadyExists не должен менять список отката");
    ops.release_journal_block();
    assert_eq!(
        fs::read_to_string(journal_path(dir.path())).unwrap(),
        before,
        "AlreadyExists не должен перезаписывать уже сохранённый журнал"
    );

    let report = session.rollback();
    assert!(report.is_clean(), "{:?}", report.failed);
    assert!(ops.has_route(&foreign), "чужой маршрут остаётся после штатного отката");
    assert!(ops.delete_calls().is_empty(), "чужой маршрут нельзя удалять: {:?}", ops.delete_calls());
    assert!(!journal_path(dir.path()).exists());
}

#[test]
fn foreign_route_survives_two_recoveries_while_own_route_is_undone() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let foreign = route("198.51.100.25/32");
    let own = route("203.0.113.12/32");
    ops.preinsert_foreign_route(&foreign);

    let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report.is_none());
    assert!(session.add_route(own.clone()).unwrap(), "собственный маршрут должен быть создан");
    ops.block_journal_on_already_exists(dir.path());
    assert!(!session.add_route(foreign.clone()).expect("AlreadyExists не является ошибкой"));
    assert!(ops.has_route(&foreign));
    assert!(ops.delete_calls().is_empty());
    session.keep_journal_for_recovery();
    ops.release_journal_block();

    let (first, report_first) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report_first = report_first.expect("журнал собственного маршрута должен быть найден");
    assert!(report_first.is_clean(), "{:?}", report_first.failed);
    assert_eq!(report_first.undone.len(), 1);
    assert!(!ops.has_route(&own), "собственный маршрут должен быть удалён");
    assert!(ops.has_route(&foreign), "чужой маршрут должен остаться после первого восстановления");
    assert_eq!(ops.delete_calls(), vec![own.to_string()]);
    first.keep_journal_for_recovery();

    let (second, report_second) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(report_second.is_none(), "повторное восстановление не должно находить журнал");
    second.keep_journal_for_recovery();
    assert!(ops.has_route(&foreign), "чужой маршрут должен остаться после второго восстановления");
    assert_eq!(
        ops.delete_calls(),
        vec![own.to_string()],
        "восстановление не должно пытаться удалить чужой маршрут: {:?}",
        ops.delete_calls()
    );
    assert!(!journal_path(dir.path()).exists());
}

#[test]
fn failed_journal_update_preserves_previous_atomic_snapshot() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let first = route("203.0.113.30/32");
    let second = route("203.0.113.31/32");

    let (mut session, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(session.add_route(first.clone()).unwrap());
    let before = fs::read_to_string(journal_path(dir.path())).unwrap();
    let parsed_before: serde_json::Value = serde_json::from_str(&before).unwrap();
    assert_eq!(parsed_before["changes"].as_array().map(Vec::len), Some(1));

    let blocker = TempPathBlocker::block(dir.path());
    let result = session.add_route(second.clone());
    assert!(result.is_err(), "недоступный журнал должен остановить второе изменение");
    assert!(!ops.has_route(&second), "неудачное изменение не должно остаться в ОС");
    assert!(ops.has_route(&first), "уже созданный собственный маршрут не должен пострадать");
    assert_eq!(
        session.changes(),
        &[Change::Route { route: first.clone() }],
        "в памяти остаётся только предыдущее подтверждённое изменение"
    );
    assert_eq!(
        fs::read_to_string(journal_path(dir.path())).unwrap(),
        before,
        "неудачная атомарная запись не должна портить прежний журнал"
    );
    assert!(dir.path().join("journal.json.tmp").is_dir(), "путь временного файла занят блокировщиком");

    drop(blocker);
    assert!(
        !dir.path().join("journal.json.tmp").exists(),
        "временный файл не остаётся после снятия блокировки"
    );
    let report = session.rollback();
    assert!(report.is_clean(), "{:?}", report.failed);
    assert!(!ops.has_route(&first));
    assert!(!journal_path(dir.path()).exists());
}

#[test]
fn recovery_preserves_original_journal_when_partial_rollback_save_fails() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let own = route("203.0.113.23/32");

    {
        let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(report.is_none());
        session
            .set_system_proxy(&SystemProxyState {
                enabled: true,
                server: Some("127.0.0.1:18080".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(session.add_route(own.clone()).unwrap());
        session.keep_journal_for_recovery();
    }
    let original = fs::read_to_string(journal_path(dir.path())).unwrap();
    ops.fail_next_proxy_write();
    ops.block_journal_on_delete(dir.path());

    let (first, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report = report.expect("журнал прошлого сеанса должен быть найден");
    assert!(!report.is_clean(), "частичный отказ должен попасть в отчёт: {report:?}");
    assert!(
        report.undone.iter().any(|item| item.contains(&own.to_string())),
        "собственный маршрут должен быть удалён до отказа прокси: {report:?}"
    );
    assert!(
        report.failed.iter().any(|item| item.contains("системный прокси")),
        "неудачный откат прокси должен быть в отчёте: {report:?}"
    );
    assert!(
        report.failed.iter().any(|item| item.contains("журнал")),
        "неудачная запись журнала должна быть в отчёте: {report:?}"
    );
    assert!(!ops.has_route(&own), "собственный маршрут уже удалён");
    first.keep_journal_for_recovery();
    ops.release_journal_block();
    assert_eq!(
        fs::read_to_string(journal_path(dir.path())).unwrap(),
        original,
        "неудачная запись не должна портить прежний журнал"
    );

    let (second, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report = report.expect("журнал должен остаться для повторного восстановления");
    assert!(report.is_clean(), "повторное восстановление должно завершиться: {:?}", report.failed);
    assert_eq!(report.undone.len(), 2, "{:?}", report.undone);
    assert!(!ops.has_route(&own));
    assert_eq!(ops.delete_calls(), vec![own.to_string(), own.to_string()]);
    assert!(!journal_path(dir.path()).exists(), "после успешного восстановления журнал закрывается");
    second.keep_journal_for_recovery();
}

#[test]
fn recovery_reports_failed_journal_save_and_retries_missing_route_safely() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let own = route("203.0.113.40/32");

    let (mut session, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(session.add_route(own.clone()).unwrap());
    session.keep_journal_for_recovery();

    // Журнал становится недоступен для удаления/записи уже после чтения
    // прежнего журнала, в момент удаления собственного маршрута.
    ops.block_journal_on_delete(dir.path());
    let (first, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report = report.expect("журнал должен быть найден");
    assert!(!report.is_clean(), "ошибка сохранения журнала должна попасть в отчёт");
    assert_eq!(report.undone.len(), 1, "сам маршрут уже удалён");
    assert!(report.failed.iter().any(|e| e.contains("журнал")), "{:?}", report.failed);
    assert!(!ops.has_route(&own));
    assert_eq!(ops.delete_calls(), vec![own.to_string()]);
    first.keep_journal_for_recovery();
    ops.release_journal_block();

    let (second, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report = report.expect("журнал с неудачной записью должен повториться");
    assert!(report.is_clean(), "повторное удаление отсутствующего маршрута безопасно: {:?}", report.failed);
    assert_eq!(report.undone.len(), 1);
    assert_eq!(ops.delete_calls(), vec![own.to_string(), own.to_string()]);
    assert!(!ops.has_route(&own));
    assert!(!journal_path(dir.path()).exists(), "после успешного повтора журнал закрывается");
    second.keep_journal_for_recovery();
}

fn run_lock_contender(dir: &Path) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("journal_lock_contender_child")
        .arg("--ignored")
        .arg("--nocapture")
        .env(CHILD_LOCK_DIR_ENV, dir)
        .output()
        .expect("не удалось запустить процесс-конкурент за блокировку")
}

/// Вспомогательный процесс для проверки настоящей межпроцессной блокировки.
/// Запускается только из `journal_lock_is_interprocess_and_released`.
#[test]
#[ignore = "вспомогательный процесс для проверки блокировки"]
fn journal_lock_contender_child() {
    let Ok(dir) = std::env::var(CHILD_LOCK_DIR_ENV) else {
        return;
    };
    let ops = FakeOps::new();
    match SystemChanges::begin(Path::new(&dir), ops) {
        Err(JournalError::AlreadyRunning(_)) => {
            println!("CHILD:ALREADY_RUNNING");
        }
        Err(other) => {
            eprintln!("CHILD:ERROR:{other}");
            std::process::exit(2);
        }
        Ok((_session, report)) => {
            assert!(report.is_none());
            println!("CHILD:ACQUIRED");
        }
    }
}

#[test]
fn journal_lock_is_interprocess_and_released() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new();
    let (session, report) = SystemChanges::begin(dir.path(), ops).unwrap();
    assert!(report.is_none());

    let blocked = run_lock_contender(dir.path());
    let stdout = String::from_utf8_lossy(&blocked.stdout);
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        blocked.status.success() && stdout.contains("CHILD:ALREADY_RUNNING"),
        "второй процесс не должен получить блокировку: status={:?} stdout={stdout:?} stderr={stderr:?}",
        blocked.status
    );

    session.keep_journal_for_recovery();

    let acquired = run_lock_contender(dir.path());
    let stdout = String::from_utf8_lossy(&acquired.stdout);
    let stderr = String::from_utf8_lossy(&acquired.stderr);
    assert!(
        acquired.status.success() && stdout.contains("CHILD:ACQUIRED"),
        "после освобождения блокировки второй процесс должен запуститься: status={:?} stdout={stdout:?} stderr={stderr:?}",
        acquired.status
    );
    assert!(dir.path().join("bratsk.lock").exists(), "файл блокировки не удаляется");
}
