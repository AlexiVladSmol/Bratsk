//! ОС-зависимая часть Bratsk.
//!
//! * [`routing`] — таблица маршрутов и выбор физического интерфейса в обход
//!   нашего TUN-адаптера (логика не зависит от ОС и покрыта тестами).
//! * [`protect`] — «защищённый» dialer: сокеты Bratsk привязываются к
//!   физическому интерфейсу, поэтому не могут вернуться в перехват (петля).
//! * [`loopguard`] — последний рубеж: перехваченное соединение к самому
//!   прокси-серверу рвётся с ошибкой.
//! * [`journal`] — журнал изменений системы с откатом при «Стоп» и
//!   восстановлением после аварийного завершения.
//! * `windows` — реализации для Windows (IP Helper API, реестр, WinSock).

#[cfg(target_os = "linux")]
pub mod gnome;
#[cfg(target_os = "linux")]
pub mod kde;
#[cfg(target_os = "linux")]
mod linux;
mod process;

pub mod emergency;
pub mod journal;
pub mod loopguard;
pub mod protect;
pub mod routing;

#[cfg(windows)]
pub mod windows;

use std::path::PathBuf;
use std::sync::Arc;

pub use journal::{Change, RecoveryReport, RouteSpec, SystemChanges, SystemOps, SystemProxyState};
pub use loopguard::LoopGuard;
pub use protect::{ProtectedDialer, SocketBinder};
pub use routing::{InterfaceSelector, IpPrefix, RouteRow, RouteTable};

/// Каталог состояния: журнал изменений и файл блокировки экземпляра.
/// Windows: `%LOCALAPPDATA%\Bratsk`, иначе `$XDG_STATE_HOME/bratsk` или `~/.local/state/bratsk`.
pub fn default_state_dir() -> PathBuf {
    if cfg!(windows) {
        if let Some(d) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(d).join("Bratsk");
        }
    }
    if let Some(d) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(d).join("bratsk");
    }
    if let Some(h) = std::env::var_os("HOME") {
        return PathBuf::from(h).join(".local/state/bratsk");
    }
    std::env::temp_dir().join("bratsk")
}

/// Реализация [`SystemOps`] для текущей ОС.
pub fn system_ops() -> Arc<dyn SystemOps> {
    #[cfg(windows)]
    {
        Arc::new(windows::WindowsOps)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxOps)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Arc::new(journal::UnsupportedOps)
    }
}

/// Защищённый dialer для текущей ОС (`None`, если ОС пока не поддержана).
pub fn protected_dialer() -> Option<Arc<ProtectedDialer>> {
    #[cfg(windows)]
    {
        let selector = Arc::new(InterfaceSelector::new(Arc::new(windows::WindowsRouteTable)));
        Some(Arc::new(ProtectedDialer::new(selector, Arc::new(windows::UnicastIfBinder))))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Поддерживается ли интеграция системного прокси в текущем рабочем столе.
pub fn system_proxy_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        gnome::is_gnome_session() || kde::is_kde_session()
    }
    #[cfg(not(target_os = "linux"))]
    {
        cfg!(windows)
    }
}
