//! Движок приложения Bratsk — всё, что нужно окну (и консоли), кроме
//! самого интерфейса: запуск/остановка, состояние и статистика, настройки,
//! пароли в защищённом хранилище ОС, журнал событий для окна лога.

pub mod engine;
pub mod logbuf;
pub mod secrets;
pub mod settings;

pub use engine::{Engine, RecoveryEvent, Status};
pub use logbuf::{LogBuffer, LogLine};
pub use secrets::{default_secret_store, SecretStore};
pub use settings::{Mode, Settings};

use std::path::PathBuf;

/// Каталог настроек: Windows `%APPDATA%\Bratsk`, иначе `$XDG_CONFIG_HOME/bratsk` или `~/.config/bratsk`.
/// Пустые и относительные XDG/HOME отбрасываются; при отсутствии надёжного
/// пользовательского каталога используется отдельный частный каталог или отказ.
pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(d) = std::env::var_os("APPDATA") {
            return PathBuf::from(d).join("Bratsk");
        }
        if let Some(d) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(d).join("bratsk");
        }
        if let Some(h) = std::env::var_os("HOME") {
            return PathBuf::from(h).join(".config/bratsk");
        }
        std::env::temp_dir().join("bratsk")
    }
    #[cfg(not(windows))]
    {
        if let Some(d) = bratsk_platform::private_fs::absolute_env_dir("XDG_CONFIG_HOME") {
            return d.join("bratsk");
        }
        if let Some(h) = bratsk_platform::private_fs::absolute_env_dir("HOME") {
            return h.join(".config/bratsk");
        }
        bratsk_platform::private_fs::user_fallback_dir("config").unwrap_or_default()
    }
}
