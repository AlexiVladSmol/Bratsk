//! Задача #56: совместимость `settings.toml` и сохранение явного `tls_split`.
//!
//! Используются только синтетические профили, временный каталог и хранилище
//! секретов в памяти.

use std::fs;

use bratsk_app::secrets::MemoryStore;
use bratsk_app::Settings;

const OLD_SETTINGS_WITHOUT_TLS_SPLIT: &str = r#"
[[profiles]]
name = "old"
kind = "http"
host = "127.0.0.1"
port = 3128
"#;

const SETTINGS_WITH_TLS_SPLIT_DISABLED: &str = r#"
[[profiles]]
name = "p"
kind = "http"
host = "127.0.0.1"
port = 3128
tls_split = false
"#;

#[test]
fn old_settings_without_tls_split_load_and_save_without_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    fs::write(&path, OLD_SETTINGS_WITHOUT_TLS_SPLIT).unwrap();
    let store = MemoryStore::default();

    let loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.file_load_error, None);
    assert_eq!(loaded.profiles.len(), 1);
    assert_eq!(loaded.profiles[0].name, "old");
    assert!(loaded.profiles[0].tls_split, "старый профиль должен сохранять прежнее поведение");

    loaded.save(&path, &store, &[]).unwrap();
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.file_load_error, None);
    assert_eq!(reloaded.profiles.len(), 1);
    assert_eq!(reloaded.profiles[0].name, "old");
    assert!(reloaded.profiles[0].tls_split);
}

#[test]
fn explicit_tls_split_false_survives_settings_save_and_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    fs::write(&path, SETTINGS_WITH_TLS_SPLIT_DISABLED).unwrap();
    let store = MemoryStore::default();

    let loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.file_load_error, None);
    assert_eq!(loaded.profiles.len(), 1);
    assert!(!loaded.profiles[0].tls_split, "tls_split = false не разобран в настройках");

    loaded.save(&path, &store, &[]).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("tls_split = false"),
        "tls_split = false потерян при сохранении settings.toml: {text}"
    );
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.file_load_error, None);
    assert!(!reloaded.profiles[0].tls_split, "tls_split = false потерян после перезагрузки");
}
