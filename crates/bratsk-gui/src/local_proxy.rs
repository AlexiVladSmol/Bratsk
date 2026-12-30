//! Адрес и готовые примеры для локального прокси.
//!
//! Все примеры строятся только из адреса прослушивания: учётные данные
//! профиля-посредника сюда не попадают. Wildcard-адрес для приложений на этом
//! же компьютере заменяется loopback того же семейства с тем же портом.

use std::net::SocketAddr;

use bratsk_core::inbound::system_proxy_addr;

/// Оболочка, для которой форматируются переменные окружения.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shell {
    Posix,
    PowerShell,
    Cmd,
    Fish,
}

impl Shell {
    pub(crate) const ALL: [Shell; 4] = [Shell::Posix, Shell::PowerShell, Shell::Cmd, Shell::Fish];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Shell::Posix => "bash / zsh / sh",
            Shell::PowerShell => "PowerShell",
            Shell::Cmd => "cmd.exe",
            Shell::Fish => "fish",
        }
    }
}

/// Адрес, который следует указать приложениям на этом компьютере.
///
/// `0.0.0.0:port` превращается в `127.0.0.1:port`, `[::]:port` — в
/// `[::1]:port`; остальные адреса и порт сохраняются.
pub(crate) fn client_addr(listen: SocketAddr) -> SocketAddr {
    system_proxy_addr(listen)
}

/// URL локального HTTP-прокси без учётных данных.
pub(crate) fn http_url(listen: SocketAddr) -> String {
    format!("http://{}", client_addr(listen))
}

/// URL локального SOCKS5-прокси без учётных данных.
///
/// `socks5h` просит клиент разрешать имена через прокси, а не локально.
pub(crate) fn socks_url(listen: SocketAddr) -> String {
    format!("socks5h://{}", client_addr(listen))
}

/// Переменные окружения для выбранной оболочки.
pub(crate) fn env_lines(listen: SocketAddr, shell: Shell) -> String {
    let http = http_url(listen);
    let socks = socks_url(listen);
    match shell {
        Shell::Posix => format!(
            "export HTTP_PROXY=\"{http}\"\n\
             export HTTPS_PROXY=\"{http}\"\n\
             export ALL_PROXY=\"{socks}\""
        ),
        Shell::PowerShell => format!(
            "$env:HTTP_PROXY = \"{http}\"\n\
             $env:HTTPS_PROXY = \"{http}\"\n\
             $env:ALL_PROXY = \"{socks}\""
        ),
        Shell::Cmd => format!(
            "set HTTP_PROXY={http}\n\
             set HTTPS_PROXY={http}\n\
             set ALL_PROXY={socks}"
        ),
        Shell::Fish => format!(
            "set -gx HTTP_PROXY \"{http}\"\n\
             set -gx HTTPS_PROXY \"{http}\"\n\
             set -gx ALL_PROXY \"{socks}\""
        ),
    }
}

/// Примеры команд терминала для проверки и настройки клиентов.
pub(crate) fn terminal_commands(listen: SocketAddr) -> String {
    let http = http_url(listen);
    let socks = socks_url(listen);
    format!(
        "curl --proxy {http} https://example.com\n\
         curl --proxy {socks} https://example.com\n\
         git -c http.proxy={http} -c https.proxy={http} clone https://example.com/repo.git"
    )
}
