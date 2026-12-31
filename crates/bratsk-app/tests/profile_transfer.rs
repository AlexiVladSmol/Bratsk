//! Issue #69: экспорт и импорт профилей в `Settings` без паролей.
//!
//! Используются только синтетические профили, временные каталоги и хранилище
//! секретов в памяти; реальные настройки и файлы пользователя не затрагиваются.

use std::fs;
use std::io::ErrorKind;

use bratsk_app::secrets::{profile_key, MemoryStore, SecretStore};
use bratsk_app::{Mode, Settings};
use bratsk_core::{Config, ProxyKind, ProxyProfile};

const EXISTING_SECRET: &str = "synthetic-69-app-existing";
const IMPORTED_SECRET: &str = "synthetic-69-app-imported";
const HOME_SECRET: &str = "synthetic-69-app-home";
const STALE_SECRET: &str = "synthetic-69-app-stale";

const IMPORT_TEXT: &str = r#"
[[profiles]]
name = "office"
kind = "http"
host = "imported.invalid"
port = 3129
username = "bob"
password = "synthetic-69-app-imported"

[[profiles]]
name = "home"
kind = "socks5"
host = "198.51.100.10"
port = 1080
password = "synthetic-69-app-home"
"#;

fn profile(name: &str, host: &str, port: u16, password: Option<&str>) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        kind: ProxyKind::Http,
        host: host.into(),
        port,
        username: Some("ivan".into()),
        password: password.map(str::to_owned),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn assert_no_secret(text: &str, label: &str) {
    for secret in [EXISTING_SECRET, IMPORTED_SECRET, HOME_SECRET, STALE_SECRET] {
        assert!(!text.contains(secret), "{label}: секрет {secret:?} раскрыт:\n{text}");
    }
}

#[test]
fn settings_export_is_clean_and_uses_active_or_first_profile_for_listen() {
    let mut settings = Settings {
        listen: "127.0.0.1:19090".parse().unwrap(),
        bypass: "<local>;localhost;127.*;[::1]".into(),
        mode: Mode::LocalOnly,
        active_profile: Some("office".into()),
        profiles: vec![
            profile("office", "10.0.0.5", 3128, Some(EXISTING_SECRET)),
            profile("home", "198.51.100.10", 1080, Some(HOME_SECRET)),
        ],
        ..Settings::default()
    };

    let text = settings.export_profiles_toml().unwrap();
    assert_no_secret(&text, "Settings::export_profiles_toml");
    assert!(!text.contains("password"));
    let cfg = Config::from_toml(&text).unwrap();
    assert_eq!(cfg.listen.addr, settings.listen);
    assert_eq!(cfg.listen.bypass, settings.bypass);
    assert_eq!(cfg.listen.profile, "office");
    assert_eq!(cfg.profiles.len(), 2);
    assert!(cfg.profiles.iter().all(|p| p.password.is_none()));
    assert_eq!(cfg.profiles[0].username.as_deref(), Some("ivan"));

    settings.active_profile = Some("missing".into());
    let cfg = Config::from_toml(&settings.export_profiles_toml().unwrap()).unwrap();
    assert_eq!(cfg.listen.profile, "office", "неизвестный активный профиль заменяется первым");
    settings.active_profile = None;
    let cfg = Config::from_toml(&settings.export_profiles_toml().unwrap()).unwrap();
    assert_eq!(cfg.listen.profile, "office");

    settings.profiles.clear();
    assert!(settings.export_profiles_toml().is_err());
}

#[test]
fn settings_export_to_file_is_clean_and_loadable_as_bratsk_toml() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profiles.toml");
    let settings = Settings {
        listen: "127.0.0.1:19090".parse().unwrap(),
        active_profile: Some("office".into()),
        profiles: vec![
            profile("office", "10.0.0.5", 3128, Some(EXISTING_SECRET)),
            profile("home", "198.51.100.10", 1080, Some(HOME_SECRET)),
        ],
        ..Settings::default()
    };

    settings.export_profiles_to_file(&path).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert_no_secret(&text, "файл экспорта Settings");
    assert!(!text.contains("password"));
    let cfg = Config::load(&path).unwrap();
    assert_eq!(cfg.profiles.len(), 2);
    assert_eq!(cfg.listen.profile, "office");
    assert!(cfg.profiles.iter().all(|p| p.password.is_none()));
    let imported = bratsk_core::read_profiles_file(&path).unwrap();
    assert_eq!(imported.ignored_passwords, 0);
    assert_eq!(imported.profiles.len(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "экспорт настроек должен иметь права 0600");
    }

    let empty = Settings::default();
    let empty_path = dir.path().join("empty.toml");
    let err = empty.export_profiles_to_file(&empty_path).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    assert!(!empty_path.exists());
}

#[test]
fn settings_import_merges_conflicts_without_passwords_until_saved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = MemoryStore::default();
    let initial = Settings {
        listen: "127.0.0.1:19080".parse().unwrap(),
        active_profile: Some("office".into()),
        profiles: vec![profile("office", "10.0.0.5", 3128, Some(EXISTING_SECRET))],
        ..Settings::default()
    };
    initial.save(&path, &store, &[]).unwrap();
    let mut loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.profiles[0].password.as_deref(), Some(EXISTING_SECRET));
    let original_file = fs::read(&path).unwrap();

    let report = loaded.import_profiles_toml(IMPORT_TEXT).unwrap();
    assert_eq!(report.ignored_passwords, 2);
    assert_eq!(report.renamed, vec![("office".to_string(), "office (2)".to_string())]);
    let names: Vec<&str> = loaded.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["office", "office (2)", "home"]);
    assert_eq!(loaded.profiles[0].password.as_deref(), Some(EXISTING_SECRET));
    assert!(loaded.profiles[1].password.is_none());
    assert!(loaded.profiles[2].password.is_none());
    assert_eq!(loaded.active_profile.as_deref(), Some("office"));
    assert_eq!(fs::read(&path).unwrap(), original_file, "импорт в память не должен менять файл");
    assert_eq!(store.get(&profile_key("office")).unwrap().as_deref(), Some(EXISTING_SECRET));
    assert_eq!(store.get(&profile_key("office (2)")).unwrap(), None);
    assert_eq!(store.get(&profile_key("home")).unwrap(), None);

    let exported = loaded.export_profiles_toml().unwrap();
    assert_no_secret(&exported, "экспорт после импорта Settings");
    assert!(!exported.contains("password"));

    loaded.save(&path, &store, &[]).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert_no_secret(&text, "settings.toml после импорта");
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles.len(), 3);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(EXISTING_SECRET));
    assert!(reloaded.profiles[1].password.is_none());
    assert!(reloaded.profiles[2].password.is_none());
    assert_eq!(store.get(&profile_key("office (2)")).unwrap(), None);
    assert_eq!(store.get(&profile_key("home")).unwrap(), None);
}

#[test]
fn settings_import_from_file_roundtrips_export_and_reports_file_errors() {
    let dir = tempfile::tempdir().unwrap();
    let export_path = dir.path().join("export.toml");
    let source = Settings {
        listen: "127.0.0.1:19080".parse().unwrap(),
        active_profile: Some("office".into()),
        profiles: vec![profile("office", "10.0.0.5", 3128, Some(EXISTING_SECRET))],
        ..Settings::default()
    };
    source.export_profiles_to_file(&export_path).unwrap();

    let mut target = Settings::default();
    let report = target.import_profiles_from_file(&export_path).unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(report.ignored_passwords, 0);
    assert!(report.added[0].password.is_none());
    assert_eq!(target.profiles[0].name, "office");
    assert!(target.profiles[0].password.is_none());

    let report = target.import_profiles_from_file(&export_path).unwrap();
    assert_eq!(report.renamed, vec![("office".to_string(), "office (2)".to_string())]);
    assert_eq!(target.profiles.len(), 2);

    let before = target.clone();
    let err = target.import_profiles_from_file(&dir.path().join("missing.toml")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err}");
    assert_eq!(target, before);

    let bad_utf8 = dir.path().join("bad-utf8.toml");
    fs::write(&bad_utf8, [0xff, 0x00]).unwrap();
    let err = target.import_profiles_from_file(&bad_utf8).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    assert_eq!(target, before);

    let bad_text = dir.path().join("bad.toml");
    fs::write(
        &bad_text,
        "[[profiles]]\nname = \"bad\"\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 0\n\
         password = \"synthetic-69-app-imported\"\n",
    )
    .unwrap();
    let err = target.import_profiles_from_file(&bad_text).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    let message = err.to_string();
    assert_no_secret(&message, "ошибка импорта из файла");
    assert_eq!(target, before, "ошибка файла не должна менять настройки");
}

#[test]
fn settings_import_errors_do_not_leak_passwords_or_change_settings() {
    let mut settings = Settings {
        active_profile: Some("keep".into()),
        profiles: vec![profile("keep", "10.0.0.5", 3128, Some(EXISTING_SECRET))],
        ..Settings::default()
    };
    let before = settings.clone();

    let malformed = "[[profiles]]\nname = \"broken\"\nkind = \"http\"\nhost = \"127.0.0.1\"\n\
                     port = \"synthetic-69-app-imported\"\npassword = \"synthetic-69-app-home\"\n";
    let err = settings.import_profiles_toml(malformed).unwrap_err().to_string();
    assert_no_secret(&err, "ошибка TOML Settings");
    assert!(err.contains("TOML"), "{err}");
    assert_eq!(settings, before);

    let invalid = "[[profiles]]\nname = \"bad\"\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 0\n\
                   password = \"synthetic-69-app-imported\"\n";
    let err = settings.import_profiles_toml(invalid).unwrap_err().to_string();
    assert_no_secret(&err, "ошибка проверки Settings");
    assert_eq!(settings, before);

    let empty = settings.import_profiles_toml("").unwrap_err().to_string();
    assert!(empty.contains("нет профилей"), "{empty}");
    assert_eq!(settings, before);
}

#[test]
fn imported_profile_does_not_inherit_stale_store_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = MemoryStore::default();
    store.set(&profile_key("home"), STALE_SECRET).unwrap();

    let mut settings = Settings::default();
    settings
        .import_profiles_toml(
            "[[profiles]]\nname = \"home\"\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 3128\n",
        )
        .unwrap();
    assert!(settings.profiles[0].password.is_none());

    settings.save(&path, &store, &[]).unwrap();
    assert_eq!(
        store.get(&profile_key("home")).unwrap(),
        None,
        "устаревший пароль не должен оставаться у импортированного профиля"
    );
    let reloaded = Settings::load(&path, &store).unwrap();
    assert!(reloaded.profiles[0].password.is_none());
    let text = fs::read_to_string(&path).unwrap();
    assert_no_secret(&text, "файл после очистки устаревшего секрета");
}

#[test]
fn settings_import_from_file_rejects_oversized_file_without_changes() {
    const MAX: usize = 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("too-big.toml");
    let mut text =
        String::from("[[profiles]]\nname = \"huge\"\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 3128\n# ");
    text.push_str(&"a".repeat(MAX + 1 - text.len()));
    assert_eq!(text.len(), MAX + 1);
    fs::write(&path, text).unwrap();

    let mut settings = Settings {
        active_profile: Some("keep".into()),
        profiles: vec![profile("keep", "10.0.0.5", 3128, Some(EXISTING_SECRET))],
        ..Settings::default()
    };
    let before = settings.clone();
    let err = settings.import_profiles_from_file(&path).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    let message = err.to_string();
    assert!(message.contains("слишком большой"), "{message}");
    assert_no_secret(&message, "ошибка размера файла");
    assert_eq!(settings, before);
}
