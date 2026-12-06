//! Системный прокси Windows (режим «Системный прокси», права администратора не нужны).
//!
//! Настройки лежат в `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
//! После записи WinINet уведомляется, чтобы браузеры и программы подхватили
//! изменения без перезапуска.

use std::io;

use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

use crate::journal::SystemProxyState;

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
const INTERNET_OPTION_REFRESH: u32 = 37;

fn key() -> io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).create_subkey_with_flags(KEY, KEY_READ | KEY_WRITE).map(|(k, _)| k)
}

pub(super) fn read() -> io::Result<SystemProxyState> {
    let k = key()?;
    let opt = |name: &str| k.get_value::<String, _>(name).ok().filter(|s| !s.is_empty());
    Ok(SystemProxyState {
        enabled: k.get_value::<u32, _>("ProxyEnable").unwrap_or(0) != 0,
        server: opt("ProxyServer"),
        bypass: opt("ProxyOverride"),
        auto_config_url: opt("AutoConfigURL"),
        ..Default::default()
    })
}

pub(super) fn write(s: &SystemProxyState) -> io::Result<()> {
    if s.gnome.is_some() || s.kde.is_some() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "журнал относится к Linux, а не к Windows"));
    }
    let k = key()?;
    k.set_value("ProxyEnable", &(s.enabled as u32))?;
    let set = |name: &str, v: &Option<String>| -> io::Result<()> {
        match v {
            Some(v) => k.set_value(name, v),
            None => match k.delete_value(name) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
        }
    };
    set("ProxyServer", &s.server)?;
    set("ProxyOverride", &s.bypass)?;
    set("AutoConfigURL", &s.auto_config_url)?;
    notify();
    Ok(())
}

fn notify() {
    unsafe {
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
}
