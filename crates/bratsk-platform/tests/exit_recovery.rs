//! B04 (#12): аварийный откат и повторное восстановление системного прокси.
//!
//! Сценарии используют только публичный контракт `bratsk_platform`:
//! временные журналы, подменные `SystemOps` и глобальную охрану
//! `emergency`. Реальные настройки ОС, сеть и сигналы не затрагиваются.

use std::io;
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;

use bratsk_platform::emergency;
use bratsk_platform::{Change, RecoveryReport, RouteSpec, SystemChanges, SystemOps, SystemProxyState};
use serde::Serialize;

/// `emergency::ACTIVE` — один глобальный слот на процесс; тесты, которые его
/// используют, не должны выполняться параллельно друг с другом.
static EMERGENCY_LOCK: Mutex<()> = Mutex::new(());

fn emergency_lock() -> MutexGuard<'static, ()> {
    let guard = EMERGENCY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Очищаем возможный остаток предыдущего неудачного теста до начала сценария.
    let _ = emergency::rollback();
    guard
}

struct FakeOps {
    state: Mutex<SystemProxyState>,
    writes: Mutex<Vec<SystemProxyState>>,
    fail_writes: Mutex<Vec<SystemProxyState>>,
}

impl FakeOps {
    fn new(initial: SystemProxyState) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(initial),
            writes: Mutex::new(Vec::new()),
            fail_writes: Mutex::new(Vec::new()),
        })
    }

    fn current(&self) -> SystemProxyState {
        self.state.lock().unwrap().clone()
    }

    fn writes(&self) -> Vec<SystemProxyState> {
        self.writes.lock().unwrap().clone()
    }

    fn fail_next_write(&self, expected: SystemProxyState) {
        self.fail_writes.lock().unwrap().push(expected);
    }
}

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Ok(self.current())
    }

    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        self.writes.lock().unwrap().push(s.clone());
        let failed = {
            let mut fails = self.fail_writes.lock().unwrap();
            match fails.iter().position(|expected| expected == s) {
                Some(pos) => {
                    fails.remove(pos);
                    true
                }
                None => false,
            }
        };
        if failed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "синтетический отказ записи системного прокси",
            ));
        }
        *self.state.lock().unwrap() = s.clone();
        Ok(())
    }

    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }

    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }

    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Ok(())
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

fn ours(port: u16) -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some(format!("127.0.0.1:{port}")),
        bypass: Some("<local>".into()),
        auto_config_url: None,
        ..Default::default()
    }
}

fn journal_exists(dir: &Path) -> bool {
    dir.join("journal.json").exists()
}

#[derive(Serialize)]
struct JournalFile<'a> {
    version: u32,
    pid: u32,
    created_unix: u64,
    changes: &'a [Change],
}

/// Пишет журнал в публичном формате так, будто прошлый процесс был убит без
/// обработчика выхода после изменения системного прокси.
fn write_forced_stop_journal(dir: &Path, previous: SystemProxyState, pid: u32) {
    let changes = vec![Change::SystemProxy { previous }];
    let journal = JournalFile { version: 1, pid, created_unix: 0, changes: &changes };
    let text = serde_json::to_vec_pretty(&journal).unwrap();
    std::fs::write(dir.join("journal.json"), text).unwrap();
}

#[test]
fn emergency_events_restore_prior_enabled_proxy_once_and_stay_idempotent() {
    let _lock = emergency_lock();
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let installed = ours(18080);
    let ops = FakeOps::new(prior.clone());

    let (mut changes, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(recovered.is_none());
    changes.set_system_proxy(&installed).unwrap();
    emergency::guard(changes);

    assert_eq!(ops.current(), installed);
    assert!(journal_exists(dir.path()));

    // Два одновременных события выхода: откатить сеанс должен ровно один.
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            emergency::rollback()
        }));
    }
    barrier.wait();
    let results: Vec<Option<RecoveryReport>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let reports: Vec<RecoveryReport> = results.into_iter().flatten().collect();

    assert_eq!(reports.len(), 1, "повторное событие выхода не должно выполнять откат дважды");
    assert!(reports[0].is_clean(), "{:?}", reports[0].failed);
    assert_eq!(reports[0].undone.len(), 1);
    assert_eq!(ops.current(), prior, "исходный включённый прокси восстановлен полностью");
    assert!(!journal_exists(dir.path()), "штатный откат должен закрыть журнал");
    assert_eq!(
        ops.writes(),
        vec![installed.clone(), prior.clone()],
        "ожидалась одна установка прокси и ровно один откат"
    );

    // Следующие события выхода и новый сеанс без журнала не пишут прокси снова.
    assert!(emergency::rollback().is_none(), "повторный rollback после отката — не ошибка и не запись");
    assert_eq!(ops.writes(), vec![installed, prior.clone()]);
    let (_session, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(recovered.is_none());
    assert_eq!(ops.current(), prior);
    assert_eq!(ops.writes(), vec![ours(18080), prior]);
    assert!(!journal_exists(dir.path()));
}

#[test]
fn emergency_failed_rollback_is_not_success_and_next_restart_recovers_once() {
    let _lock = emergency_lock();
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let installed = ours(18080);
    let ops = FakeOps::new(prior.clone());

    let (mut changes, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    changes.set_system_proxy(&installed).unwrap();
    emergency::guard(changes);

    ops.fail_next_write(prior.clone());
    let report = emergency::rollback().expect("активный сеанс должен быть взят обработчиком");
    assert!(!report.is_clean(), "неудачный откат нельзя выдавать за чистый успех");
    assert!(report.undone.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert_eq!(ops.current(), installed, "после ошибки записи прокси остаётся изменённым");
    assert!(journal_exists(dir.path()), "неудачный пункт остаётся в журнале для следующего запуска");
    let after_first = ops.writes();
    assert_eq!(after_first, vec![installed.clone(), prior.clone()]);

    assert!(emergency::rollback().is_none(), "повторное событие не запускает второй откат");
    assert_eq!(ops.writes(), after_first);

    // Имитация перезапуска: новый процесс видит оставленный ОС прокси и журнал.
    let restarted_ops = FakeOps::new(ops.current());
    let (restarted, recovered) = SystemChanges::begin(dir.path(), restarted_ops.clone()).unwrap();
    let recovered = recovered.expect("журнал неудачного отката должен быть найден");
    assert!(recovered.is_clean(), "{:?}", recovered.failed);
    assert_eq!(recovered.undone.len(), 1);
    assert!(recovered.previous_pid.is_some());
    assert_eq!(restarted_ops.current(), prior);
    assert_eq!(restarted_ops.writes(), vec![prior.clone()]);
    assert!(!journal_exists(dir.path()));
    drop(restarted);

    // Повторный перезапуск не портит восстановленное исходное состояние.
    let (again, recovered) = SystemChanges::begin(dir.path(), restarted_ops.clone()).unwrap();
    assert!(recovered.is_none());
    assert_eq!(restarted_ops.current(), prior);
    assert_eq!(restarted_ops.writes(), vec![prior.clone()]);
    drop(again);
}

#[test]
fn failed_journal_recovery_is_retried_and_preserves_original_state() {
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();
    let ops = FakeOps::new(ours(18080));
    write_forced_stop_journal(dir.path(), prior.clone(), 4242);
    ops.fail_next_write(prior.clone());
    ops.fail_next_write(prior.clone());

    // Первая попытка восстановления при запуске завершается ошибкой.
    let (first, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let recovered = recovered.expect("синтетический журнал должен быть найден");
    assert!(!recovered.is_clean());
    assert!(recovered.undone.is_empty());
    assert_eq!(recovered.failed.len(), 1);
    assert_eq!(ops.current(), ours(18080));
    assert!(journal_exists(dir.path()));
    drop(first); // Drop повторяет неудачный откат, но вторая ошибка не теряет журнал

    assert_eq!(ops.current(), ours(18080));
    assert!(journal_exists(dir.path()));
    assert_eq!(ops.writes().len(), 2, "две попытки восстановления до успеха");

    // Следующий запуск после устранения причины ошибки восстанавливает прокси.
    let (second, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let recovered = recovered.expect("журнал должен сохраниться после неудачных попыток");
    assert!(recovered.is_clean(), "{:?}", recovered.failed);
    assert_eq!(recovered.undone.len(), 1);
    assert!(recovered.previous_pid.is_some());
    assert_eq!(ops.current(), prior);
    assert_eq!(ops.writes().last(), Some(&prior));
    assert!(!journal_exists(dir.path()));
    drop(second);

    let before = ops.writes().len();
    let (third, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    assert!(recovered.is_none());
    assert_eq!(ops.current(), prior);
    assert_eq!(ops.writes().len(), before, "повторный запуск не должен писать прокси снова");
    drop(third);
}

#[test]
fn forced_stop_without_handler_is_recovered_repeatably_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let prior = prior_proxy();

    for (cycle, port) in [18080, 18081].into_iter().enumerate() {
        let installed = ours(port);
        write_forced_stop_journal(dir.path(), prior.clone(), 5000 + cycle as u32);
        let ops = FakeOps::new(installed.clone());

        let (session, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        let recovered = recovered.expect("после принудительной остановки журнал должен быть найден");
        assert!(recovered.is_clean(), "{:?}", recovered.failed);
        assert_eq!(recovered.undone.len(), 1);
        assert_eq!(recovered.previous_pid, Some(5000 + cycle as u32));
        assert_eq!(ops.current(), prior, "восстановлен ранее включённый прокси со всеми полями");
        assert_eq!(ops.writes(), vec![prior.clone()]);
        assert!(!journal_exists(dir.path()));
        drop(session);

        let (next, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(recovered.is_none());
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes(), vec![prior.clone()], "повторный перезапуск не меняет исходный прокси");
        drop(next);
    }
}
