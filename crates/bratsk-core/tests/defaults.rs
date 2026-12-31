//! Issue #55: значения по умолчанию `listen`/`bypass` для CLI-конфигурации.
//!
//! Проверяется публичный контракт загрузки `bratsk.toml`: отсутствующие
//! `[listen] addr` и `bypass` получают прежние значения, явные значения
//! сохраняются, а старые файлы без этих полей продолжают загружаться.

use std::net::SocketAddr;

use bratsk_core::Config;

const DEFAULT_LISTEN: &str = "127.0.0.1:18080";

#[cfg(target_os = "linux")]
const EXPECTED_BYPASS: &str = "localhost;127.0.0.0/8;::1";
#[cfg(not(target_os = "linux"))]
const EXPECTED_BYPASS: &str = "<local>;localhost;127.*;[::1]";

fn config_with(listen_table: &str) -> String {
    format!(
        "{listen_table}\n\
         \n\
         [[profiles]]\n\
         name = \"test\"\n\
         kind = \"socks5\"\n\
         host = \"127.0.0.1\"\n\
         port = 1080\n"
    )
}

fn default_listen() -> SocketAddr {
    DEFAULT_LISTEN.parse().unwrap()
}

#[test]
fn missing_listen_addr_and_bypass_use_documented_defaults() {
    let cfg = Config::from_toml(&config_with("[listen]\nprofile = \"test\"")).unwrap();
    assert_eq!(cfg.listen.addr, default_listen());
    assert_eq!(cfg.listen.addr.to_string(), DEFAULT_LISTEN);
    assert_eq!(cfg.listen.bypass, EXPECTED_BYPASS);
}

#[test]
fn old_config_with_explicit_addr_keeps_it_and_gets_default_bypass() {
    let cfg =
        Config::from_toml(&config_with("[listen]\naddr = \"127.0.0.1:19090\"\nprofile = \"test\"")).unwrap();
    assert_eq!(cfg.listen.addr, "127.0.0.1:19090".parse::<SocketAddr>().unwrap());
    assert_eq!(cfg.listen.bypass, EXPECTED_BYPASS);
}

#[test]
fn explicit_bypass_keeps_value_when_addr_is_defaulted() {
    let cfg = Config::from_toml(&config_with(
        "[listen]\nprofile = \"test\"\nbypass = \"localhost;*.corp.invalid\"",
    ))
    .unwrap();
    assert_eq!(cfg.listen.addr, default_listen());
    assert_eq!(cfg.listen.bypass, "localhost;*.corp.invalid");
}

#[test]
fn explicit_listen_and_bypass_are_not_replaced() {
    let cfg = Config::from_toml(&config_with(
        "[listen]\n\
         addr = \"127.0.0.1:19091\"\n\
         profile = \"test\"\n\
         bypass = \"<local>;localhost;127.*;[::1]\"",
    ))
    .unwrap();
    assert_eq!(cfg.listen.addr, "127.0.0.1:19091".parse::<SocketAddr>().unwrap());
    assert_eq!(cfg.listen.bypass, "<local>;localhost;127.*;[::1]");
}

#[test]
fn explicit_empty_bypass_is_preserved() {
    let cfg = Config::from_toml(&config_with("[listen]\nprofile = \"test\"\nbypass = \"\"")).unwrap();
    assert_eq!(cfg.listen.addr, default_listen());
    assert_eq!(cfg.listen.bypass, "");
}

#[test]
fn config_without_listen_table_is_still_rejected() {
    let text = "[[profiles]]\n\
                name = \"test\"\n\
                kind = \"socks5\"\n\
                host = \"127.0.0.1\"\n\
                port = 1080\n";
    assert!(Config::from_toml(text).is_err(), "без [listen] профиль запускать не от чего");
}
