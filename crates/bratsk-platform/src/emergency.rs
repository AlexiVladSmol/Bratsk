//! Аварийный откат при завершении процесса извне.
//!
//! Когда пользователь закрывает окно консоли, выходит из системы или
//! выключает компьютер, Windows даёт процессу несколько секунд и убивает его.
//! Асинхронная остановка может не успеть, поэтому активный сеанс изменений
//! хранится здесь, и обработчик консоли откатывает его синхронно.
//! (Если не успеет и это — сработает восстановление по журналу при запуске.)

use std::sync::Mutex;

use crate::journal::{RecoveryReport, SystemChanges};

static ACTIVE: Mutex<Option<SystemChanges>> = Mutex::new(None);

/// Обработчик управляемой остановки, если приложение само владеет сеансом
/// (GUI: движок отменяет задачу и выполняет штатный откат). Вызов повторяемый:
/// движок не допускает второго отката, а бюджет ожидания общий.
#[cfg(windows)]
type ShutdownHook = std::sync::Arc<dyn Fn() + Send + Sync + 'static>;

#[cfg(windows)]
static SHUTDOWN_HOOK: Mutex<Option<ShutdownHook>> = Mutex::new(None);

/// Устанавливает обработчик завершения сеанса Windows.
#[cfg(windows)]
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

/// Устанавливает обработчик закрытия консоли / выхода из системы (Windows).
pub fn install_console_handler() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
        SetConsoleCtrlHandler(Some(handler), 1);
    }
}

#[cfg(windows)]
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

#[cfg(windows)]
unsafe extern "system" fn handler(ctrl: u32) -> windows_sys::core::BOOL {
    use windows_sys::Win32::System::Console::{CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT};
    if matches!(ctrl, CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT) && !run_shutdown_hook() {
        if let Some(c) = take() {
            let r = c.rollback();
            tracing::warn!(
                "аварийный откат при завершении: откатано {}, ошибок {}",
                r.undone.len(),
                r.failed.len()
            );
        }
    }
    // FALSE: передать событие следующему обработчику (tokio / стандартный).
    0
}
