//! Движок приложения Bratsk — всё, что нужно окну (и консоли), кроме
//! самого интерфейса: запуск/остановка, состояние и статистика, настройки,
//! пароли в защищённом хранилище ОС, журнал событий для окна лога.

pub mod engine;
pub mod logbuf;
pub mod secrets;
pub mod settings;

pub use engine::{Engine, Status};
pub use logbuf::{LogBuffer, LogLine};
pub use secrets::{default_secret_store, SecretStore};
pub use settings::{Mode, Settings};

use std::path::PathBuf;

/// Каталог настроек: Windows `%APPDATA%\Bratsk`, иначе `$XDG_CONFIG_HOME/bratsk` или `~/.config/bratsk`.
pub fn config_dir() -> PathBuf {
    if cfg!(windows) {
        if let Some(d) = std::env::var_os("APPDATA") {
            return PathBuf::from(d).join("Bratsk");
        }
    }
    if let Some(d) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(d).join("bratsk");
    }
    if let Some(h) = std::env::var_os("HOME") {
        return PathBuf::from(h).join(".config/bratsk");
    }
    std::env::temp_dir().join("bratsk")
}
