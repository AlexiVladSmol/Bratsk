//! Аварийный откат при завершении процесса извне.
//!
//! Когда пользователь закрывает окно консоли, выходит из системы или
//! выключает компьютер, Windows даёт процессу несколько секунд и убивает его.
//! Асинхронная остановка может не успеть, поэтому активный сеанс изменений
//! хранится здесь, и обработчик консоли откатывает его синхронно.
//! (Если не успеет и это — сработает восстановление по журналу при запуске.)
//!
//! GUI дополнительно ставит [`window::SessionShutdownHook`] на своё окно:
//! запрос завершения (`WM_QUERYENDSESSION`) сразу разрешается без остановки,
//! отмена (`WM_ENDSESSION` с `wParam = FALSE`) ничего не меняет, а
//! подтверждение выполняет единый ограниченный общим бюджетом путь остановки
//! (`ShutdownController::stop_and_wait`). Обработчик консоли остаётся для CLI
//! и отладочной сборки с консолью; окно работает и без консоли.

#[cfg(windows)]
pub mod window;

use std::sync::Mutex;

use crate::journal::{RecoveryReport, SystemChanges};

static ACTIVE: Mutex<Option<SystemChanges>> = Mutex::new(None);

/// Обработчик управляемой остановки, если приложение само владеет сеансом
/// (GUI: движок отменяет задачу и выполняет штатный откат). Вызов повторяемый:
/// движок не допускает второго отката, а бюджет ожидания общий.
type ShutdownHook = std::sync::Arc<dyn Fn() + Send + Sync + 'static>;

static SHUTDOWN_HOOK: Mutex<Option<ShutdownHook>> = Mutex::new(None);

/// Устанавливает обработчик завершения сеанса Windows.
pub fn set_shutdown_hook<F>(hook: F)
where
    F: Fn() + Send + Sync + 'static,
{
    *SHUTDOWN_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Arc::new(hook));
}

/// Передаёт сеанс под охрану аварийного обработчика.
pub fn guard(changes: SystemChanges) {
    *ACTIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(changes);
}

/// Штатная остановка: забрать сеанс и откатить его.
pub fn rollback() -> Option<RecoveryReport> {
    take().map(SystemChanges::rollback)
}

fn take() -> Option<SystemChanges> {
    ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Вид консольного события завершения Windows (для обработчика и
/// синтетических проверок без регистрации настоящего обработчика ОС).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleEvent {
    Close,
    Logoff,
    Shutdown,
    Other,
}

/// Устанавливает обработчик закрытия консоли / выхода из системы (Windows).
pub fn install_console_handler() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
        SetConsoleCtrlHandler(Some(handler), 1);
    }
}

fn run_shutdown_hook() -> bool {
    let hook = SHUTDOWN_HOOK.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(hook) = hook else { return false };
    // Паника не должна пересекать границу обработчика ОС.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook())) {
        Ok(()) => true,
        Err(_) => {
            tracing::error!("обработчик аварийной остановки завершился паникой");
            false
        }
    }
}

/// Общая безопасная часть обработчика консольных событий завершения.
/// Возвращает `true`, если событие относится к завершению консоли/сеанса.
/// Паника или ошибка отката не считаются успехом; журнал остаётся для
/// следующего запуска. Не заменяет `WM_QUERYENDSESSION`/`WM_ENDSESSION` окна.
pub fn handle_console_event(event: ConsoleEvent) -> bool {
    if matches!(event, ConsoleEvent::Other) {
        return false;
    }
    let hooked = run_shutdown_hook();
    if !hooked {
        if let Some(c) = take() {
            let r = c.rollback();
            if r.is_clean() {
                tracing::warn!("аварийный откат при завершении: откатано {}", r.undone.len());
            } else {
                tracing::warn!(
                    "аварийный откат при завершении: откатано {}, ошибок {}",
                    r.undone.len(),
                    r.failed.len()
                );
            }
        }
    }
    true
}

#[cfg(windows)]
unsafe extern "system" fn handler(ctrl: u32) -> windows_sys::core::BOOL {
    use windows_sys::Win32::System::Console::{CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT};
    let event = match ctrl {
        CTRL_CLOSE_EVENT => ConsoleEvent::Close,
        CTRL_LOGOFF_EVENT => ConsoleEvent::Logoff,
        CTRL_SHUTDOWN_EVENT => ConsoleEvent::Shutdown,
        _ => ConsoleEvent::Other,
    };
    // Паника не должна пересекать границу обработчика ОС.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        handle_console_event(event);
    }));
    // FALSE: передать событие следующему обработчику (tokio / стандартный).
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Barrier, Mutex, MutexGuard};
    use std::thread;

    use crate::journal::{RouteSpec, SystemOps, SystemProxyState};

    /// `ACTIVE` — один глобальный слот на процесс; сценарии не должны
    /// выполняться параллельно друг с другом.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> MutexGuard<'static, ()> {
        let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ = rollback();
        guard
    }

    struct FakeOps {
        state: Mutex<SystemProxyState>,
        writes: Mutex<Vec<SystemProxyState>>,
        fail_next_write: Mutex<Option<SystemProxyState>>,
    }

    impl FakeOps {
        fn new(initial: SystemProxyState) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(initial),
                writes: Mutex::new(Vec::new()),
                fail_next_write: Mutex::new(None),
            })
        }

        fn current(&self) -> SystemProxyState {
            self.state.lock().unwrap().clone()
        }

        fn writes(&self) -> Vec<SystemProxyState> {
            self.writes.lock().unwrap().clone()
        }

        fn fail_next_write(&self, expected: SystemProxyState) {
            *self.fail_next_write.lock().unwrap() = Some(expected);
        }
    }

    impl SystemOps for FakeOps {
        fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
            Ok(self.current())
        }

        fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
            self.writes.lock().unwrap().push(s.clone());
            {
                let mut fail = self.fail_next_write.lock().unwrap();
                if fail.as_ref() == Some(s) {
                    *fail = None;
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "синтетический отказ восстановления",
                    ));
                }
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

    fn installed_proxy() -> SystemProxyState {
        SystemProxyState { enabled: true, server: Some("127.0.0.1:18080".into()), ..Default::default() }
    }

    fn journal_exists(dir: &std::path::Path) -> bool {
        dir.join("journal.json").exists()
    }

    #[test]
    fn guard_and_concurrent_rollback_restore_prior_proxy_once() {
        let _lock = lock();
        let dir = tempfile::tempdir().unwrap();
        let prior = prior_proxy();
        let installed = installed_proxy();
        let ops = FakeOps::new(prior.clone());

        let (mut changes, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(recovered.is_none());
        changes.set_system_proxy(&installed).unwrap();
        guard(changes);
        assert_eq!(ops.current(), installed);
        assert!(journal_exists(dir.path()));

        let barrier = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                rollback()
            }));
        }
        barrier.wait();
        let reports: Vec<RecoveryReport> = handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
        assert_eq!(reports.len(), 1, "повторное событие не запускает второй откат");
        assert!(reports[0].is_clean(), "{:?}", reports[0].failed);
        assert_eq!(reports[0].undone.len(), 1);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let expected = vec![installed.clone(), prior.clone()];
        assert_eq!(ops.writes(), expected);

        assert!(rollback().is_none(), "повторный rollback после отката — не ошибка и не запись");
        assert_eq!(ops.writes(), expected);
        let (_session, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(recovered.is_none());
        assert_eq!(ops.current(), prior);
        assert_eq!(ops.writes(), expected);
        assert!(!journal_exists(dir.path()));
    }

    #[test]
    fn failed_rollback_keeps_journal_and_next_start_restores_once() {
        let _lock = lock();
        let dir = tempfile::tempdir().unwrap();
        let prior = prior_proxy();
        let installed = installed_proxy();
        let ops = FakeOps::new(prior.clone());

        let (mut changes, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        changes.set_system_proxy(&installed).unwrap();
        guard(changes);

        ops.fail_next_write(prior.clone());
        let report = rollback().expect("активный сеанс должен быть взят обработчиком");
        assert!(!report.is_clean(), "неудачный откат нельзя выдавать за успех");
        assert!(report.undone.is_empty());
        assert_eq!(report.failed.len(), 1);
        assert_eq!(ops.current(), installed);
        assert!(journal_exists(dir.path()));
        let after_first = ops.writes();
        assert_eq!(after_first, vec![installed.clone(), prior.clone()]);

        assert!(rollback().is_none(), "повторное событие не повторяет откат");
        assert_eq!(ops.writes(), after_first);

        let restart_ops = FakeOps::new(ops.current());
        let (restarted, recovered) = SystemChanges::begin(dir.path(), restart_ops.clone()).unwrap();
        let recovered = recovered.expect("журнал неудачного отката должен быть найден");
        assert!(recovered.is_clean(), "{:?}", recovered.failed);
        assert_eq!(recovered.undone.len(), 1);
        assert!(recovered.previous_pid.is_some());
        assert_eq!(restart_ops.current(), prior);
        assert_eq!(restart_ops.writes(), vec![prior.clone()]);
        assert!(!journal_exists(dir.path()));
        drop(restarted);

        let (_again, recovered) = SystemChanges::begin(dir.path(), restart_ops.clone()).unwrap();
        assert!(recovered.is_none());
        assert_eq!(restart_ops.current(), prior);
        assert_eq!(restart_ops.writes(), vec![prior.clone()], "повторный запуск не пишет прокси снова");
    }

    /// Консольные события завершения: `Other` ничего не делает, а Close,
    /// Logoff и Shutdown откатывают активный сеанс ровно один раз; повторные
    /// события после отката прокси не пишут. Установленный shutdown hook
    /// имеет приоритет над прямым rollback и остаётся повторяемым.
    #[test]
    fn console_events_rollback_once_and_hook_takes_precedence() {
        let _lock = lock();
        let dir = tempfile::tempdir().unwrap();
        let prior = prior_proxy();
        let installed = installed_proxy();
        let ops = FakeOps::new(prior.clone());

        let (mut changes, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(recovered.is_none());
        changes.set_system_proxy(&installed).unwrap();
        guard(changes);

        assert!(!handle_console_event(ConsoleEvent::Other), "Other не является событием завершения");
        assert_eq!(ops.current(), installed);
        assert!(journal_exists(dir.path()));
        let initial_writes = ops.writes();
        assert_eq!(initial_writes, vec![installed.clone()]);

        assert!(handle_console_event(ConsoleEvent::Close));
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let after_close = ops.writes();
        assert_eq!(after_close, vec![installed.clone(), prior.clone()]);

        assert!(handle_console_event(ConsoleEvent::Logoff));
        assert!(handle_console_event(ConsoleEvent::Shutdown));
        assert_eq!(ops.writes(), after_close, "повторные события не запускают второй откат");
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));

        for event in [ConsoleEvent::Logoff, ConsoleEvent::Shutdown] {
            let (mut changes, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
            assert!(recovered.is_none());
            changes.set_system_proxy(&installed).unwrap();
            guard(changes);
            let before = ops.writes();
            assert!(handle_console_event(event));
            let after = ops.writes();
            assert_eq!(after.len(), before.len() + 1, "{event:?} должен выполнить один откат");
            assert_eq!(after.last(), Some(&prior));
            assert_eq!(ops.current(), prior);
            assert!(!journal_exists(dir.path()));
            assert!(handle_console_event(event));
            assert_eq!(ops.writes(), after, "повторное {event:?} не запускает второй откат");
        }

        let hook_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = hook_calls.clone();
        set_shutdown_hook(move || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = rollback();
        });
        let (mut changes, recovered) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
        assert!(recovered.is_none());
        changes.set_system_proxy(&installed).unwrap();
        guard(changes);
        let before_hook = ops.writes();
        assert!(handle_console_event(ConsoleEvent::Close));
        assert_eq!(hook_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let after_hook = ops.writes();
        assert_eq!(after_hook.len(), before_hook.len() + 1, "hook должен выполнить один откат");
        assert_eq!(after_hook.last(), Some(&prior));

        assert!(handle_console_event(ConsoleEvent::Shutdown));
        assert_eq!(hook_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(ops.writes(), after_hook, "повторное событие через hook не откатывает прокси снова");
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
    }
}
