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
const PROXY_ENABLE: &str = "ProxyEnable";
const PROXY_SERVER: &str = "ProxyServer";
const PROXY_OVERRIDE: &str = "ProxyOverride";
const AUTO_CONFIG_URL: &str = "AutoConfigURL";
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
const INTERNET_OPTION_REFRESH: u32 = 37;

fn key() -> io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).create_subkey_with_flags(KEY, KEY_READ | KEY_WRITE).map(|(k, _)| k)
}

/// Операции над нужными значениями ветки «Internet Settings». Отделены,
/// чтобы проверять порядок записи и отказ каждого шага без настоящего HKCU.
trait Registry {
    fn get_u32(&self, name: &str) -> io::Result<Option<u32>>;
    fn get_string(&self, name: &str) -> io::Result<Option<String>>;
    fn set_u32(&self, name: &str, value: u32) -> io::Result<()>;
    fn set_string(&self, name: &str, value: Option<&str>) -> io::Result<()>;
}

struct HkcuRegistry(RegKey);

impl HkcuRegistry {
    fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Registry for HkcuRegistry {
    fn get_u32(&self, name: &str) -> io::Result<Option<u32>> {
        Self::optional(self.0.get_value::<u32, _>(name))
    }

    fn get_string(&self, name: &str) -> io::Result<Option<String>> {
        Self::optional(self.0.get_value::<String, _>(name))
    }

    fn set_u32(&self, name: &str, value: u32) -> io::Result<()> {
        self.0.set_value(name, &value)
    }

    fn set_string(&self, name: &str, value: Option<&str>) -> io::Result<()> {
        match value {
            Some(value) => self.0.set_value(name, &value),
            None => Self::optional(self.0.delete_value(name)).map(|_| ()),
        }
    }
}

pub(super) fn read() -> io::Result<SystemProxyState> {
    let k = key()?;
    Ok(read_from(&HkcuRegistry(k)))
}

fn read_from(registry: &impl Registry) -> SystemProxyState {
    let opt = |name: &str| registry.get_string(name).ok().flatten().filter(|s| !s.is_empty());
    SystemProxyState {
        enabled: registry.get_u32(PROXY_ENABLE).ok().flatten().unwrap_or(0) != 0,
        server: opt(PROXY_SERVER),
        bypass: opt(PROXY_OVERRIDE),
        auto_config_url: opt(AUTO_CONFIG_URL),
        ..Default::default()
    }
}

pub(super) fn write(s: &SystemProxyState) -> io::Result<()> {
    validate(s)?;
    let k = key()?;
    write_to(&HkcuRegistry(k), s)?;
    notify();
    Ok(())
}

fn validate(s: &SystemProxyState) -> io::Result<()> {
    if s.gnome.is_some() || s.kde.is_some() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "журнал относится к Linux, а не к Windows"));
    }
    if s.enabled && s.server.as_deref().is_none_or(|server| server.trim().is_empty()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "нельзя включить системный прокси Windows без адреса прокси",
        ));
    }
    Ok(())
}

fn write_to(registry: &impl Registry, s: &SystemProxyState) -> io::Result<()> {
    validate(s)?;
    // Сначала выключаем прокси: старый адрес не остаётся активным, пока
    // меняются параметры, а новый включится только после их подготовки.
    // Это также безопасно для исходно включённого прокси и его отката.
    registry.set_u32(PROXY_ENABLE, 0)?;
    registry.set_string(PROXY_SERVER, s.server.as_deref())?;
    registry.set_string(PROXY_OVERRIDE, s.bypass.as_deref())?;
    registry.set_string(AUTO_CONFIG_URL, s.auto_config_url.as_deref())?;
    if s.enabled {
        registry.set_u32(PROXY_ENABLE, 1)?;
    }
    Ok(())
}

fn notify() {
    unsafe {
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
}
