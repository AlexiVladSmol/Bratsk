//! B15 (#23): совместимость формата журнала при понижении версии и
//! безопасная обработка неподтверждённого маршрута.
//!
//! Проверяются только публичный контракт `bratsk_platform`, временные
//! каталоги и подменные `SystemOps`. Реальные маршруты, системный прокси,
//! реестр и сеть не затрагиваются.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use bratsk_platform::{Change, RouteSpec, SystemChanges, SystemOps, SystemProxyState};
use serde::Deserialize;
use serde_json::json;

/// Искусственно запрещает обновление/удаление `journal.json`, сохраняя уже
/// записанный файл читаемым. На Unix каталог становится недоступен для
/// создания/удаления файлов, на Windows — только сам файл журнала.
struct JournalWriteBlock {
    #[cfg(unix)]
    dir: PathBuf,
    #[cfg(unix)]
    dir_permissions: Option<fs::Permissions>,
    #[cfg(windows)]
    journal_path: PathBuf,
    #[cfg(windows)]
    file_permissions: Option<fs::Permissions>,
}

impl JournalWriteBlock {
    fn acquire(dir: &Path) -> Self {
        #[cfg(unix)]
        {
            let permissions = fs::metadata(dir).expect("каталог журнала должен существовать").permissions();
            let mut readonly = permissions.clone();
            readonly.set_readonly(true);
            fs::set_permissions(dir, readonly).expect("не удалось закрыть каталог журнала на запись");
            Self { dir: dir.to_path_buf(), dir_permissions: Some(permissions) }
        }
        #[cfg(windows)]
        {
            let journal_path = dir.join("journal.json");
            let file_permissions = match fs::metadata(&journal_path) {
                Ok(metadata) => {
                    let permissions = metadata.permissions();
                    let mut readonly = permissions.clone();
                    readonly.set_readonly(true);
                    fs::set_permissions(&journal_path, readonly)
                        .expect("не удалось закрыть журнал на запись");
                    Some(permissions)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => panic!("не удалось прочитать атрибуты журнала: {e}"),
            };
            Self { journal_path, file_permissions }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = dir;
            panic!("искусственный отказ журнала не реализован для этой ОС")
        }
    }
}

impl Drop for JournalWriteBlock {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(permissions) = self.dir_permissions.take() {
            let _ = fs::set_permissions(&self.dir, permissions);
        }
        #[cfg(windows)]
        if let Some(permissions) = self.file_permissions.take() {
            let _ = fs::set_permissions(&self.journal_path, permissions);
        }
    }
}

#[derive(Default)]
struct FakeState {
    proxy: SystemProxyState,
    routes: BTreeSet<String>,
    delete_calls: Vec<String>,
    fail_next_proxy_write: bool,
    block_journal_on_already_exists: Option<PathBuf>,
    journal_block: Option<JournalWriteBlock>,
}

/// Подменные системные операции с записью всех обращений и управляемым
/// отказом записи журнала в момент `AlreadyExists`.
struct FakeOps {
    state: Mutex<FakeState>,
}

impl FakeOps {
    fn new(initial_proxy: SystemProxyState) -> Arc<Self> {
        Arc::new(Self { state: Mutex::new(FakeState { proxy: initial_proxy, ..Default::default() }) })
    }

    fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn current_proxy(&self) -> SystemProxyState {
        self.lock().proxy.clone()
    }

    fn preinsert_route(&self, route: &RouteSpec) {
        self.lock().routes.insert(route.to_string());
    }

    fn fail_next_proxy_write(&self) {
        self.lock().fail_next_proxy_write = true;
    }

    fn block_journal_on_already_exists(&self, dir: &Path) {
        self.lock().block_journal_on_already_exists = Some(dir.to_path_buf());
    }

    fn release_journal_block(&self) {
        let mut state = self.lock();
        state.journal_block.take();
    }

    fn has_route(&self, route: &RouteSpec) -> bool {
        self.lock().routes.contains(&route.to_string())
    }

    fn delete_calls(&self) -> Vec<String> {
        self.lock().delete_calls.clone()
    }
}

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Ok(self.current_proxy())
    }

    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        let mut state = self.lock();
        if state.fail_next_proxy_write {
            state.fail_next_proxy_write = false;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "синтетический отказ записи системного прокси",
            ));
        }
        state.proxy = s.clone();
        Ok(())
    }

    fn add_route(&self, route: &RouteSpec) -> io::Result<()> {
        let mut state = self.lock();
        let key = route.to_string();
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

/// Формат журнала старого клиента (до расширения #23): только известные ему
/// варианты `changes`. Поля верхнего уровня и лишние поля записей serde
/// старого клиента игнорировал, поэтому `deny_unknown_fields` здесь не нужен.
#[derive(Debug, Deserialize)]
struct LegacyJournal {
    version: u32,
    pid: u32,
    created_unix: u64,
    changes: Vec<LegacyChange>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LegacyChange {
    SystemProxy { previous: SystemProxyState },
    Route { route: RouteSpec },
    TunAdapter { name: String },
}

/// Повторяет откат старого клиента по прочитанному им журналу.
fn old_client_recover(journal: &LegacyJournal, ops: &FakeOps) -> io::Result<()> {
    let _ = (journal.version, journal.pid, journal.created_unix);
    for change in journal.changes.iter().rev() {
        match change {
            LegacyChange::SystemProxy { previous } => ops.write_system_proxy(previous)?,
            LegacyChange::Route { route } => match ops.delete_route(route) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            },
            LegacyChange::TunAdapter { name } => ops.remove_tun_adapter(name)?,
        }
    }
    Ok(())
}

fn route(prefix: &str) -> RouteSpec {
    RouteSpec {
        prefix: prefix.parse().unwrap(),
        if_index: 7,
        next_hop: Some("192.0.2.1".parse::<IpAddr>().unwrap()),
        metric: 15,
    }
}

fn prior_proxy() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("corp-proxy.test:8080".into()),
        bypass: Some("<local>;*.corp.invalid".into()),
        auto_config_url: Some("http://wpad.invalid/proxy.pac".into()),
        ..Default::default()
    }
}

fn ours_proxy() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("127.0.0.1:18080".into()),
        bypass: Some("<local>".into()),
        auto_config_url: None,
        ..Default::default()
    }
}

fn journal_path(dir: &Path) -> PathBuf {
    dir.join("journal.json")
}

fn read_legacy_journal(dir: &Path) -> LegacyJournal {
    let path = journal_path(dir);
    let text = fs::read_to_string(&path).expect("журнал должен существовать и читаться");
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("старый клиент не может прочитать журнал {path:?}: {e}\n{text}"))
}

/// Прежний журнал (версия 1, только `system_proxy`/`route`) полностью
/// восстанавливается новым клиентом.
#[test]
fn old_format_journal_is_recovered_by_new_client() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new(ours_proxy());
    let own = route("198.51.100.40/32");
    ops.preinsert_route(&own);

    let journal = json!({
        "version": 1,
        "pid": 4242,
        "created_unix": 0,
        "changes": [
            {
                "kind": "system_proxy",
                "previous": {
                    "enabled": true,
                    "server": "corp-proxy.test:8080",
                    "bypass": "<local>;*.corp.invalid",
                    "auto_config_url": "http://wpad.invalid/proxy.pac"
                }
            },
            {
                "kind": "route",
                "route": {
                    "prefix": "198.51.100.40/32",
                    "if_index": 7,
                    "next_hop": "192.0.2.1",
                    "metric": 15
                }
            }
        ]
    });
    fs::write(journal_path(dir.path()), serde_json::to_vec_pretty(&journal).unwrap()).unwrap();

    let (recovered, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report = report.expect("старый журнал должен быть найден");
    assert!(report.is_clean(), "старый формат должен восстанавливаться без ошибок: {:?}", report.failed);
    assert_eq!(report.undone.len(), 2, "{:?}", report.undone);
    assert_eq!(report.previous_pid, Some(4242));
    assert_eq!(ops.current_proxy(), prior_proxy(), "прежний системный прокси восстановлен");
    assert!(!ops.has_route(&own), "собственный маршрут удалён");
    assert_eq!(ops.delete_calls(), vec![own.to_string()]);
    assert!(!journal_path(dir.path()).exists(), "успешное восстановление закрывает журнал");
    recovered.keep_journal_for_recovery();
}

/// Журнал подтверждённых изменений нового клиента читается и откатывается
/// старым клиентом (понижение версии без потери восстановления прокси).
#[test]
fn confirmed_journal_downgrades_to_old_client() {
    let dir = tempfile::tempdir().unwrap();
    let ops = FakeOps::new(prior_proxy());
    let own = route("203.0.113.10/32");

    {
        let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(report.is_none());
        session.set_system_proxy(&ours_proxy()).unwrap();
        assert!(session.add_route(own.clone()).unwrap(), "собственный маршрут должен быть создан");
        session.keep_journal_for_recovery();
    }
    assert!(journal_path(dir.path()).exists(), "после аварии журнал остаётся на диске");

    let legacy = read_legacy_journal(dir.path());
    assert!(
        legacy.changes.iter().any(|c| matches!(c, LegacyChange::SystemProxy { .. })),
        "подтверждённое изменение системного прокси должно остаться в старом формате"
    );
    assert!(
        legacy.changes.iter().any(|c| matches!(c, LegacyChange::Route { route } if *route == own)),
        "подтверждённый собственный маршрут должен читаться старым клиентом: {:?}",
        legacy.changes
    );

    old_client_recover(&legacy, &ops).unwrap();
    let _ = fs::remove_file(journal_path(dir.path()));
    assert_eq!(ops.current_proxy(), prior_proxy(), "старый клиент восстанавливает прежний прокси");
    assert!(!ops.has_route(&own), "старый клиент удаляет подтверждённый собственный маршрут");
    assert_eq!(ops.delete_calls(), vec![own.to_string()]);
}

/// Сбой AlreadyExists с отказом записи журнала не должен оставлять старому
/// клиенту запись, по которой он откатит чужой маршрут; подтверждённое
/// изменение системного прокси при этом должно остаться восстановимым.
#[test]
fn downgrade_after_foreign_already_exists_keeps_foreign_route_and_restores_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(prior.clone());
    let foreign = route("198.51.100.23/32");
    ops.preinsert_route(&foreign);
    ops.block_journal_on_already_exists(dir.path());

    {
        let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(report.is_none());
        session.set_system_proxy(&ours_proxy()).unwrap();
        let attempt = session.add_route(foreign.clone());
        if let Ok(created) = attempt {
            assert!(!created, "уже существовавший маршрут нельзя считать созданным Bratsk");
        }
        assert!(ops.has_route(&foreign), "чужой маршрут не должен исчезнуть сразу");
        assert!(ops.delete_calls().is_empty(), "чужой маршрут нельзя удалять при AlreadyExists");
        assert!(
            !session.changes().iter().any(|c| matches!(c, Change::Route { route } if *route == foreign)),
            "чужой маршрут не должен попасть в список отката"
        );
        session.keep_journal_for_recovery();
    }
    ops.release_journal_block();

    assert!(ops.has_route(&foreign), "чужой маршрут должен остаться");
    assert!(ops.delete_calls().is_empty());
    assert!(
        journal_path(dir.path()).exists(),
        "подтверждённое изменение системного прокси должно остаться в журнале для отката"
    );

    let legacy = read_legacy_journal(dir.path());
    assert!(
        !legacy.changes.iter().any(|c| matches!(c, LegacyChange::Route { route } if *route == foreign)),
        "неподтверждённый чужой маршрут не должен быть записан как Route старого формата"
    );
    old_client_recover(&legacy, &ops).unwrap();
    let _ = fs::remove_file(journal_path(dir.path()));

    assert!(ops.has_route(&foreign), "старый клиент не должен ошибочно откатывать чужой маршрут");
    assert!(
        ops.delete_calls().is_empty(),
        "старый клиент не должен вызывать удаление чужого маршрута: {:?}",
        ops.delete_calls()
    );
    assert_eq!(ops.current_proxy(), prior, "старый клиент должен восстановить прежний системный прокси");
}

/// После AlreadyExists и отказа записи журнала новый клиент не оставляет
/// бессрочную неподтверждённую запись: чужой маршрут цел, прокси восстановлен,
/// журнал закрыт, повторный запуск не находит ошибок.
#[test]
fn foreign_already_exists_does_not_leave_indefinite_unconfirmed_entry() {
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(prior.clone());
    let foreign = route("198.51.100.50/32");
    ops.preinsert_route(&foreign);
    ops.block_journal_on_already_exists(dir.path());

    {
        let (mut session, report) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(report.is_none());
        session.set_system_proxy(&ours_proxy()).unwrap();
        let attempt = session.add_route(foreign.clone());
        if let Ok(created) = attempt {
            assert!(!created, "уже существовавший маршрут нельзя считать созданным Bratsk");
        }
        assert!(ops.has_route(&foreign));
        assert!(ops.delete_calls().is_empty());
        session.keep_journal_for_recovery();
    }
    ops.release_journal_block();
    assert!(ops.has_route(&foreign));
    assert!(ops.delete_calls().is_empty());

    let (recovered_once, report_once) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report_once = report_once.expect("журнал подтверждённого системного прокси должен быть найден");
    assert!(
        !report_once.undone.iter().any(|item| item.contains(&foreign.to_string())),
        "восстановление не должно отчитываться об удалении чужого маршрута: {:?}",
        report_once.undone
    );
    assert_eq!(ops.current_proxy(), prior, "подтверждённый системный прокси должен восстановиться");
    assert!(ops.has_route(&foreign), "чужой маршрут должен остаться после первого восстановления");
    assert!(
        ops.delete_calls().is_empty(),
        "отсутствие подтверждения владения не считается разрешением на удаление: {:?}",
        ops.delete_calls()
    );
    recovered_once.keep_journal_for_recovery();

    assert!(
        !journal_path(dir.path()).exists(),
        "неподтверждённая запись не должна оставаться в журнале: {}",
        fs::read_to_string(journal_path(dir.path())).unwrap_or_default()
    );

    let (recovered_twice, report_twice) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(
        report_twice.is_none(),
        "повторное восстановление не должно снова находить неподтверждённую запись: {:?}",
        report_twice.map(|r| (r.undone, r.failed))
    );
    recovered_twice.keep_journal_for_recovery();
    assert!(ops.has_route(&foreign));
    assert!(ops.delete_calls().is_empty());
}

/// Журнал предыдущей расширенной версии с `route_unconfirmed` (версия 1)
/// не считается повреждённым: подтверждённый прокси откатывается, чужой
/// маршрут не удаляется, неоднозначность сообщается один раз, после чего
/// неподтверждённая запись не остаётся навсегда.
#[test]
fn legacy_unconfirmed_journal_is_reported_once_without_deleting_route() {
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(ours_proxy());
    let foreign = route("198.51.100.60/32");
    ops.preinsert_route(&foreign);

    let journal = json!({
        "version": 1,
        "pid": 4242,
        "created_unix": 0,
        "changes": [
            {
                "kind": "system_proxy",
                "previous": {
                    "enabled": true,
                    "server": "corp-proxy.test:8080",
                    "bypass": "<local>;*.corp.invalid",
                    "auto_config_url": "http://wpad.invalid/proxy.pac"
                }
            },
            {
                "kind": "route_unconfirmed",
                "route": {
                    "prefix": "198.51.100.60/32",
                    "if_index": 7,
                    "next_hop": "192.0.2.1",
                    "metric": 15
                }
            }
        ]
    });
    fs::write(journal_path(dir.path()), serde_json::to_vec_pretty(&journal).unwrap()).unwrap();

    let (recovered_once, report_once) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report_once = report_once.expect("журнал с подтверждённым прокси должен быть прочитан");
    assert_eq!(
        ops.current_proxy(),
        prior,
        "подтверждённый системный прокси должен восстановиться даже при неподтверждённом маршруте"
    );
    assert!(ops.has_route(&foreign), "чужой маршрут не должен удаляться");
    assert!(
        ops.delete_calls().is_empty(),
        "неподтверждённый маршрут нельзя удалять: {:?}",
        ops.delete_calls()
    );
    assert!(
        !report_once.failed.is_empty(),
        "неоднозначное состояние должно быть сообщено в отчёте: {report_once:?}"
    );
    assert!(
        !report_once.undone.iter().any(|item| item.contains(&foreign.to_string())),
        "неподтверждённый маршрут не должен числиться откатанным: {:?}",
        report_once.undone
    );
    assert!(
        !dir.path().join("journal.json.bad").exists(),
        "журнал с route_unconfirmed нельзя считать повреждённым"
    );
    recovered_once.keep_journal_for_recovery();

    let (recovered_twice, report_twice) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    if let Some(report) = &report_twice {
        assert!(
            report.is_clean(),
            "неподтверждённая запись не должна повторно падать при каждом запуске: {report:?}"
        );
    }
    recovered_twice.keep_journal_for_recovery();
    assert!(
        !journal_path(dir.path()).exists(),
        "неподтверждённая запись не должна оставаться бессрочно: {}",
        fs::read_to_string(journal_path(dir.path())).unwrap_or_default()
    );
    assert!(ops.has_route(&foreign));
    assert!(ops.delete_calls().is_empty());
}

/// Неподтверждённый (потенциально чужой) маршрут не должен нигде в журнале
/// оказаться подтверждённой записью `route`: иначе откат любого клиента
/// попытается удалить его как собственный.
fn assert_no_confirmed_route_entry(value: &serde_json::Value, prefix: &str) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("kind").and_then(serde_json::Value::as_str) == Some("route") {
                let route_prefix = map
                    .get("route")
                    .and_then(|route| route.get("prefix"))
                    .and_then(serde_json::Value::as_str);
                assert_ne!(
                    route_prefix,
                    Some(prefix),
                    "неподтверждённый маршрут {prefix} не должен записываться как подтверждённый `route`"
                );
            }
            for child in map.values() {
                assert_no_confirmed_route_entry(child, prefix);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_confirmed_route_entry(item, prefix);
            }
        }
        _ => {}
    }
}

/// При частичном отказе (подтверждённое изменение не восстановилось) журнал
/// остаётся на диске, поэтому предупреждение о legacy-записи `route_unconfirmed`
/// должно сохраниться до следующего запуска, а чужой маршрут — не удаляться.
fn assert_legacy_warning_survives_partial_recovery(legacy_first: bool) {
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(ours_proxy());
    let foreign = route("198.51.100.61/32");
    ops.preinsert_route(&foreign);

    let proxy_change = json!({
        "kind": "system_proxy",
        "previous": prior_proxy()
    });
    let legacy_change = json!({
        "kind": "route_unconfirmed",
        "route": foreign.clone()
    });
    let changes =
        if legacy_first { vec![legacy_change, proxy_change] } else { vec![proxy_change, legacy_change] };
    let journal = json!({
        "version": 1,
        "pid": 4242,
        "created_unix": 0,
        "changes": changes
    });
    fs::write(journal_path(dir.path()), serde_json::to_vec_pretty(&journal).unwrap()).unwrap();

    ops.fail_next_proxy_write();
    let (first, report_first) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report_first = report_first.expect("журнал с подтверждённым прокси и legacy-записью должен читаться");
    assert!(!report_first.is_clean(), "частичный отказ должен попасть в отчёт: {report_first:?}");
    assert!(
        report_first.failed.iter().any(|item| item.contains("198.51.100.61/32")),
        "в отчёте должно быть предупреждение о неподтверждённом маршруте: {report_first:?}"
    );
    assert!(
        report_first.failed.len() >= 2,
        "должны быть и отказ прокси, и предупреждение о legacy-записи: {report_first:?}"
    );
    assert_eq!(ops.current_proxy(), ours_proxy(), "неудачная запись прокси не меняет состояние");
    assert!(ops.has_route(&foreign), "чужой маршрут должен остаться после частичного отказа");
    assert!(
        ops.delete_calls().is_empty(),
        "неподтверждённый маршрут нельзя удалять при частичном отказе: {:?}",
        ops.delete_calls()
    );
    assert!(journal_path(dir.path()).exists(), "незавершённое восстановление сохраняет журнал");
    let intermediate: serde_json::Value =
        serde_json::from_slice(&fs::read(journal_path(dir.path())).unwrap()).unwrap();
    assert_no_confirmed_route_entry(&intermediate, "198.51.100.61/32");
    first.keep_journal_for_recovery();

    let (second, report_second) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let report_second = report_second.expect("сохранённый журнал должен быть найден повторно");
    assert!(
        !report_second.is_clean(),
        "предупреждение о legacy-записи должно сохраниться до завершения восстановления: {report_second:?}"
    );
    assert!(
        report_second.failed.iter().any(|item| item.contains("198.51.100.61/32")),
        "повторное восстановление должно снова предупредить о неподтверждённом маршруте: {report_second:?}"
    );
    assert_eq!(ops.current_proxy(), prior, "подтверждённое изменение должно восстановиться на повторе");
    assert!(ops.has_route(&foreign), "чужой маршрут должен пережить повторное восстановление");
    assert!(
        ops.delete_calls().is_empty(),
        "повторный откат не должен удалять неподтверждённый маршрут: {:?}",
        ops.delete_calls()
    );
    second.keep_journal_for_recovery();
    assert!(
        !journal_path(dir.path()).exists(),
        "после восстановления подтверждённых изменений журнал закрывается: {}",
        fs::read_to_string(journal_path(dir.path())).unwrap_or_default()
    );

    let (third, report_third) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(
        report_third.is_none(),
        "после успешного восстановления журнал не должен находиться снова: {report_third:?}"
    );
    third.keep_journal_for_recovery();
    assert!(ops.has_route(&foreign), "чужой маршрут должен остаться и после завершения восстановления");
    assert!(
        ops.delete_calls().is_empty(),
        "завершённое восстановление не должно удалять неподтверждённый маршрут: {:?}",
        ops.delete_calls()
    );
}

#[test]
fn legacy_unconfirmed_warning_survives_partial_recovery_when_proxy_precedes_legacy() {
    assert_legacy_warning_survives_partial_recovery(false);
}

#[test]
fn legacy_unconfirmed_warning_survives_partial_recovery_when_legacy_precedes_proxy() {
    assert_legacy_warning_survives_partial_recovery(true);
}
