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
unsafe extern "system" fn handler(ctrl: u32) -> windows_sys::core::BOOL {
    use windows_sys::Win32::System::Console::{CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT};
    if matches!(ctrl, CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT) {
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
