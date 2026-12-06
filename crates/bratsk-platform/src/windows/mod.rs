//! Реализация для Windows.
//!
//! * [`WindowsRouteTable`] — `GetIpForwardTable2` + метрики интерфейсов.
//! * [`UnicastIfBinder`] — `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
//! * [`WindowsOps`] — маршруты (`CreateIpForwardEntry2`/`DeleteIpForwardEntry2`)
//!   и системный прокси (реестр HKCU «Internet Settings» + уведомление WinINet).

mod binder;
mod proxy;
mod routes;
mod sockaddr;

pub use binder::UnicastIfBinder;
pub use routes::WindowsRouteTable;

use std::io;

use crate::journal::{RouteSpec, SystemOps, SystemProxyState};

pub struct WindowsOps;

impl SystemOps for WindowsOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        proxy::read()
    }
    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        proxy::write(s)
    }
    fn add_route(&self, r: &RouteSpec) -> io::Result<()> {
        routes::add(r)
    }
    fn delete_route(&self, r: &RouteSpec) -> io::Result<()> {
        routes::delete(r)
    }
    fn remove_tun_adapter(&self, name: &str) -> io::Result<()> {
        // Появится вместе с Wintun на этапе 4. Ошибка (а не NotFound) оставляет
        // запись в журнале, чтобы адаптер был удалён, когда это станет возможно.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("удаление адаптера «{name}» будет реализовано на этапе 4"),
        ))
    }
}

/// Код ошибки Win32 → `io::Error` с правильным `ErrorKind` для журнала.
pub(crate) fn win32_error(code: u32, what: &str) -> io::Error {
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS};
    let os = io::Error::from_raw_os_error(code as i32);
    match code {
        ERROR_NOT_FOUND => io::Error::new(io::ErrorKind::NotFound, format!("{what}: {os}")),
        ERROR_OBJECT_ALREADY_EXISTS => io::Error::new(io::ErrorKind::AlreadyExists, format!("{what}: {os}")),
        _ => io::Error::new(os.kind(), format!("{what}: {os}")),
    }
}
