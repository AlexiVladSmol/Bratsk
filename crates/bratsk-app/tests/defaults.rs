//! Issue #55: единые значения по умолчанию `listen`/`bypass` для CLI и GUI.
//!
//! `bratsk-core` загружает `bratsk.toml` (CLI), `bratsk-app` — `settings.toml`
//! (GUI). Дефолты обязаны совпадать и не меняться для прежних конфигураций:
//! отсутствующие поля получают прежние значения, явные (включая пустой
//! `bypass`) сохраняются.

use std::fs;
use std::net::SocketAddr;

use bratsk_app::secrets::MemoryStore;
use bratsk_app::Settings;
use bratsk_core::Config;

const DEFAULT_LISTEN: &str = "127.0.0.1:18080";

#[cfg(target_os = "linux")]
const EXPECTED_BYPASS: &str = "localhost;127.0.0.0/8;::1";
#[cfg(not(target_os = "linux"))]
const EXPECTED_BYPASS: &str = "<local>;localhost;127.*;[::1]";

const MINIMAL_CLI_CONFIG: &str = r#"
[listen]
profile = "test"

[[profiles]]
name = "test"
kind = "http"
host = "127.0.0.1"
port = 3128
"#;

const OLD_SETTINGS_WITHOUT_DEFAULTS: &str = r#"
[[profiles]]
name = "old"
kind = "socks5"
host = "127.0.0.1"
port = 1080
"#;

fn default_listen() -> SocketAddr {
    DEFAULT_LISTEN.parse().unwrap()
}

fn cli_defaults() -> (SocketAddr, String) {
    let cfg = Config::from_toml(MINIMAL_CLI_CONFIG).unwrap();
    (cfg.listen.addr, cfg.listen.bypass)
}

fn load_settings(text: Option<&str>) -> Settings {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    if let Some(text) = text {
        fs::write(&path, text).unwrap();
    }
    Settings::load(&path, &MemoryStore::default()).unwrap()
}

#[test]
fn cli_and_gui_defaults_match_documented_values() {
    let settings = Settings::default();
    let (core_listen, core_bypass) = cli_defaults();

    assert_eq!(settings.listen, default_listen());
    assert_eq!(core_listen, default_listen());
    assert_eq!(settings.listen, core_listen, "CLI и GUI должны слушать один адрес");

    assert_eq!(settings.bypass, EXPECTED_BYPASS);
    assert_eq!(core_bypass, EXPECTED_BYPASS);
    assert_eq!(settings.bypass, core_bypass, "CLI и GUI должны иметь одинаковый bypass");
}

#[test]
fn missing_settings_file_uses_the_same_defaults_as_cli() {
    let loaded = load_settings(None);
    let (core_listen, core_bypass) = cli_defaults();
    assert_eq!(loaded.listen, default_listen());
    assert_eq!(loaded.bypass, EXPECTED_BYPASS);
    assert_eq!(loaded.listen, core_listen);
    assert_eq!(loaded.bypass, core_bypass);
    assert_eq!(loaded.file_load_error, None);
}

#[test]
fn old_settings_without_listen_and_bypass_get_defaults_and_keep_profiles() {
    let loaded = load_settings(Some(OLD_SETTINGS_WITHOUT_DEFAULTS));
    assert_eq!(loaded.listen, default_listen());
    assert_eq!(loaded.bypass, EXPECTED_BYPASS);
    assert_eq!(loaded.file_load_error, None);
    assert_eq!(loaded.profiles.len(), 1);
    assert_eq!(loaded.profiles[0].name, "old");
}

#[test]
fn legacy_top_level_listen_without_bypass_keeps_addr_and_gets_default_bypass() {
    let loaded = load_settings(Some(
        "listen = \"127.0.0.1:19080\"\n\
         [[profiles]]\n\
         name = \"old\"\n\
         kind = \"socks5\"\n\
         host = \"127.0.0.1\"\n\
         port = 1080\n",
    ));
    assert_eq!(loaded.listen, "127.0.0.1:19080".parse::<SocketAddr>().unwrap());
    assert_eq!(loaded.bypass, EXPECTED_BYPASS);
    assert_eq!(loaded.file_load_error, None);
}

#[test]
fn legacy_top_level_listen_and_bypass_are_preserved() {
    let loaded = load_settings(Some(
        "listen = \"127.0.0.1:19081\"\n\
         bypass = \"<local>;*.corp.invalid\"\n",
    ));
    assert_eq!(loaded.listen, "127.0.0.1:19081".parse::<SocketAddr>().unwrap());
    assert_eq!(loaded.bypass, "<local>;*.corp.invalid");
    assert_eq!(loaded.file_load_error, None);
}

#[test]
fn explicit_settings_bypass_and_listen_override_defaults() {
    let loaded = load_settings(Some(
        "listen = \"127.0.0.1:19082\"\n\
         bypass = \"localhost;127.0.0.0/8;::1;*.example.test\"\n",
    ));
    assert_eq!(loaded.listen, "127.0.0.1:19082".parse::<SocketAddr>().unwrap());
    assert_eq!(loaded.bypass, "localhost;127.0.0.0/8;::1;*.example.test");
}

#[test]
fn explicit_empty_bypass_is_not_replaced_by_default() {
    let loaded = load_settings(Some("bypass = \"\"\n"));
    assert_eq!(loaded.bypass, "");
    assert_eq!(loaded.listen, default_listen());
}

#[test]
fn settings_with_defaults_save_and_reload_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = MemoryStore::default();
    let settings = Settings::default();
    settings.save(&path, &store, &[]).unwrap();

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen, default_listen());
    assert_eq!(reloaded.bypass, EXPECTED_BYPASS);
    assert_eq!(reloaded, settings);
}
