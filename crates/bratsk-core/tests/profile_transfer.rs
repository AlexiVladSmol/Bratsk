//! Issue #69: экспорт и импорт профилей без паролей и совместимость с `bratsk.toml`.
//!
//! Используются только синтетические профили, пароли и временные каталоги;
//! реальные настройки, сеть и хранилища секретов не затрагиваются.

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

#[cfg(unix)]
use bratsk_core::write_text_atomic;
use bratsk_core::{
    export_profiles_toml, import_profiles_toml, merge_imported_profiles, read_profiles_file,
    write_profiles_file, Config, ListenConfig, ProxyKind, ProxyProfile,
};

const SECRET_OFFICE: &str = "synthetic-69-office-secret";
const SECRET_TLS: &str = "synthetic-69-tls-secret";
const SECRET_IMPORTED: &str = "synthetic-69-imported-secret";

fn profile(name: &str, password: Option<&str>) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        kind: ProxyKind::Http,
        host: "10.0.0.5".into(),
        port: 3128,
        username: Some("ivan".into()),
        password: password.map(str::to_owned),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn listen(profile: &str) -> ListenConfig {
    ListenConfig {
        addr: "127.0.0.1:19080".parse().unwrap(),
        profile: profile.into(),
        bypass: "<local>;localhost;127.*;[::1]".into(),
    }
}

fn cleaned(profile: &ProxyProfile) -> ProxyProfile {
    let mut profile = profile.clone();
    profile.password = None;
    profile
}

fn assert_no_secret(text: &str, label: &str) {
    for secret in [SECRET_OFFICE, SECRET_TLS, SECRET_IMPORTED] {
        assert!(!text.contains(secret), "{label}: секрет {secret:?} раскрыт:\n{text}");
    }
}

#[test]
fn export_omits_passwords_and_roundtrips_as_bratsk_toml() {
    let mut office = profile("офис", Some(SECRET_OFFICE));
    office.username = Some("ivan".into());
    let mut tls = profile("windows-tls", Some(SECRET_TLS));
    tls.kind = ProxyKind::Socks5;
    tls.host = "proxy.example.test".into();
    tls.port = 1080;
    tls.username = Some("alice".into());
    tls.tls = true;
    tls.tls_server_name = Some("proxy.example.test".into());
    tls.tls_ca_file = Some(PathBuf::from(r"C:\Bratsk\corp-ca.pem"));
    tls.tls_split = false;
    let profiles = vec![office, tls];
    let original = profiles.clone();
    let listen = listen("офис");

    let text = export_profiles_toml(&profiles, Some(&listen)).unwrap();
    assert_no_secret(&text, "экспорт bratsk.toml");
    assert!(!text.contains("password"), "поле password не должно попадать в экспорт:\n{text}");
    assert!(text.contains("[listen]"), "нет [listen]:\n{text}");
    assert!(text.contains("[[profiles]]"), "нет [[profiles]]:\n{text}");
    assert_eq!(profiles, original, "экспорт не должен менять переданные профили");

    let cfg = Config::from_toml(&text).expect("экспорт должен читаться как bratsk.toml");
    assert_eq!(cfg.listen.addr, listen.addr);
    assert_eq!(cfg.listen.profile, listen.profile);
    assert_eq!(cfg.listen.bypass, listen.bypass);
    assert_eq!(cfg.profiles, profiles.iter().map(cleaned).collect::<Vec<_>>());
    assert!(cfg.profiles[1].tls);
    assert_eq!(cfg.profiles[1].tls_ca_file, Some(PathBuf::from(r"C:\Bratsk\corp-ca.pem")));
    assert!(!cfg.profiles[1].tls_split);
    assert!(cfg.profiles[1].effective_tls_split());
}

#[test]
fn write_and_read_profiles_file_roundtrip_without_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("profiles.toml");
    let profiles = vec![profile("офис", Some(SECRET_OFFICE)), profile("home", Some(SECRET_TLS))];
    let listen = listen("офис");

    write_profiles_file(&path, &profiles, Some(&listen)).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert_no_secret(&text, "файл экспорта");
    assert!(!text.contains("password"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "временный файл должен быть удалён");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "экспорт содержит данные профилей и должен иметь права 0600");
    }

    let imported = read_profiles_file(&path).unwrap();
    assert_eq!(imported.ignored_passwords, 0);
    assert_eq!(imported.profiles, profiles.iter().map(cleaned).collect::<Vec<_>>());
}

#[test]
fn export_without_listen_is_profiles_only_and_can_be_merged_into_config() {
    let profiles = vec![profile("a", None), profile("b", None)];
    let text = export_profiles_toml(&profiles, None).unwrap();
    assert!(!text.contains("[listen]"), "без listen не должно быть таблицы [listen]:\n{text}");

    let imported = import_profiles_toml(&text).unwrap();
    assert_eq!(imported.profiles, profiles);
    assert_eq!(imported.ignored_passwords, 0);
    assert!(Config::from_toml(&text).is_err(), "фрагмент без [listen] не является полной конфигурацией");

    let full = format!("[listen]\nprofile = \"a\"\n\n{text}");
    let cfg = Config::from_toml(&full).expect("фрагмент должен вставляться в bratsk.toml");
    assert_eq!(cfg.profiles, profiles);
}

#[test]
fn legacy_bratsk_example_and_settings_import_without_passwords() {
    let example = include_str!("../../../bratsk.example.toml");
    let imported = import_profiles_toml(example).unwrap();
    assert_eq!(imported.ignored_passwords, 3);
    assert_eq!(imported.profiles.len(), 3);
    assert_eq!(imported.profiles[0].name, "squid-office");
    assert_eq!(imported.profiles[2].name, "dante");
    assert_eq!(imported.profiles[2].kind, ProxyKind::Socks5);
    for profile in &imported.profiles {
        assert!(profile.password.is_none(), "пароль «{}» не должен импортироваться", profile.name);
        assert!(profile.tls_split, "старый профиль без tls_split должен получать прежнее поведение");
    }

    let cfg = Config::from_toml(example).unwrap();
    let exported = cfg.export_profiles_toml().unwrap();
    assert!(!exported.contains("change-me"), "пароль примера попал в экспорт:\n{exported}");
    assert!(!exported.contains("password"));
    let reparsed = Config::from_toml(&exported).unwrap();
    assert_eq!(reparsed.profiles.len(), 3);
    assert!(reparsed.profiles.iter().all(|p| p.password.is_none()));
    assert_eq!(reparsed.listen.profile, cfg.listen.profile);

    let settings = r#"
        listen = "127.0.0.1:19091"
        bypass = "localhost;*.corp.invalid"
        mode = "local_only"
        active_profile = "old"
        check_target = "example.test:443"

        [[profiles]]
        name = "old"
        kind = "socks5"
        host = "127.0.0.1"
        port = 1080
        username = "ivan"
        password = "synthetic-settings-secret"
        tls_split = false
    "#;
    let imported = import_profiles_toml(settings).unwrap();
    assert_eq!(imported.ignored_passwords, 1);
    assert_eq!(imported.profiles.len(), 1);
    assert_eq!(imported.profiles[0].name, "old");
    assert_eq!(imported.profiles[0].kind, ProxyKind::Socks5);
    assert_eq!(imported.profiles[0].username.as_deref(), Some("ivan"));
    assert!(imported.profiles[0].password.is_none());
    assert!(!imported.profiles[0].tls_split, "явный tls_split = false должен сохраняться");
}

#[test]
fn import_errors_do_not_leak_passwords_and_reject_empty_input() {
    let err = import_profiles_toml("").unwrap_err().to_string();
    assert!(err.contains("нет профилей"), "{err}");
    let err = import_profiles_toml("[listen]\nprofile = \"x\"\n").unwrap_err().to_string();
    assert!(err.contains("нет профилей"), "{err}");

    let malformed = r#"
        [[profiles]]
        name = "broken"
        kind = "http"
        host = "127.0.0.1"
        port = "synthetic-69-imported-secret"
        password = "synthetic-69-office-secret"
    "#;
    let err = import_profiles_toml(malformed).unwrap_err().to_string();
    assert!(err.contains("TOML"), "ошибка разбора TOML потеряна: {err}");
    assert!(err.contains("***"), "значение не замаскировано: {err}");
    assert_no_secret(&err, "ошибка TOML");

    let invalid = r#"
        [[profiles]]
        name = "bad-port"
        kind = "http"
        host = "127.0.0.1"
        port = 0
        password = "synthetic-69-tls-secret"
    "#;
    let err = import_profiles_toml(invalid).unwrap_err().to_string();
    assert!(err.contains("bad-port"), "ошибка должна называть профиль: {err}");
    assert!(err.contains("порт"), "ошибка должна объяснять причину: {err}");
    assert_no_secret(&err, "ошибка проверки профиля");
}

#[test]
fn read_profiles_file_reports_missing_invalid_utf8_and_malformed_files() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.toml");
    let err = read_profiles_file(&missing).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err}");
    assert!(err.to_string().contains("missing.toml"), "путь потерян в ошибке: {err}");

    let invalid_utf8 = dir.path().join("bad-utf8.toml");
    fs::write(&invalid_utf8, [0xff, 0xfe, 0x00]).unwrap();
    let err = read_profiles_file(&invalid_utf8).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    assert!(err.to_string().contains("UTF-8"), "{err}");

    let malformed = dir.path().join("malformed.toml");
    fs::write(
        &malformed,
        "[[profiles]]\nname = \"p\"\nkind = \"http\"\nhost = \"127.0.0.1\"\n\
         port = \"synthetic-69-imported-secret\"\npassword = \"synthetic-69-office-secret\"\n",
    )
    .unwrap();
    let err = read_profiles_file(&malformed).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    let message = err.to_string();
    assert!(message.contains("malformed.toml"), "путь потерян: {message}");
    assert_no_secret(&message, "ошибка чтения файла");
}

#[test]
fn merge_renames_conflicts_and_strips_passwords_without_touching_existing() {
    let existing_profile = profile("офис", Some(SECRET_OFFICE));
    let mut existing = vec![existing_profile.clone(), profile("офис (2)", None), profile("other", None)];
    let mut first = profile("офис", Some(SECRET_IMPORTED));
    first.host = "first.imported.invalid".into();
    first.port = 3129;
    let mut second = profile("офис", Some(SECRET_TLS));
    second.kind = ProxyKind::Socks5;
    second.host = "second.imported.invalid".into();
    second.port = 1080;
    let imported = vec![first, second, profile("new", Some(SECRET_IMPORTED))];
    let original_imported = imported.clone();

    let report = merge_imported_profiles(&mut existing, &imported).unwrap();
    assert_eq!(report.ignored_passwords, 3);
    assert_eq!(
        report.renamed,
        vec![("офис".to_string(), "офис (3)".to_string()), ("офис".to_string(), "офис (4)".to_string()),]
    );
    let added_names: Vec<&str> = report.added.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(added_names, ["офис (3)", "офис (4)", "new"]);
    assert!(report.added.iter().all(|p| p.password.is_none()));
    assert_eq!(existing.len(), 6);
    assert_eq!(existing[0], existing_profile, "существующий профиль не должен меняться");
    assert_eq!(existing[0].password.as_deref(), Some(SECRET_OFFICE));
    assert_eq!(existing[1].name, "офис (2)");
    assert_eq!(existing[2].name, "other");
    assert_eq!(existing[3].name, "офис (3)");
    assert_eq!(existing[3].host, "first.imported.invalid");
    assert_eq!(existing[4].name, "офис (4)");
    assert_eq!(existing[4].kind, ProxyKind::Socks5);
    assert_eq!(existing[5].name, "new");
    assert_eq!(imported, original_imported, "исходный список импорта не должен меняться");

    let mut existing = vec![profile("p (2)", None)];
    let report = merge_imported_profiles(&mut existing, &[profile("p", Some(SECRET_IMPORTED))]).unwrap();
    assert!(report.renamed.is_empty(), "имя p свободно, если занято только p (2)");
    assert_eq!(existing.last().unwrap().name, "p");
}

#[test]
fn merge_is_atomic_when_imported_profile_is_invalid() {
    let mut existing = vec![profile("keep", Some(SECRET_OFFICE))];
    let before = existing.clone();
    let mut invalid = profile("bad", Some(SECRET_IMPORTED));
    invalid.port = 0;
    let imported = vec![profile("valid", Some(SECRET_TLS)), invalid];

    let err = merge_imported_profiles(&mut existing, &imported).unwrap_err().to_string();
    assert!(err.contains("bad"), "{err}");
    assert_no_secret(&err, "ошибка слияния");
    assert_eq!(existing, before, "при ошибке проверки существующие профили не меняются");
}

#[test]
fn config_import_merges_conflicts_preserves_existing_password_and_is_repeatable() {
    let base = format!(
        "[listen]\nprofile = \"office\"\n\n[[profiles]]\nname = \"office\"\nkind = \"http\"\n\
         host = \"127.0.0.1\"\nport = 3128\npassword = {SECRET_OFFICE:?}\n"
    );
    let mut cfg = Config::from_toml(&base).unwrap();
    let incoming = format!(
        "[[profiles]]\nname = \"office\"\nkind = \"http\"\nhost = \"imported.invalid\"\nport = 3129\n\
         password = {SECRET_IMPORTED:?}\n\n[[profiles]]\nname = \"home\"\nkind = \"socks5\"\n\
         host = \"198.51.100.10\"\nport = 1080\npassword = {SECRET_TLS:?}\n"
    );

    let report = cfg.import_profiles_toml(&incoming).unwrap();
    assert_eq!(report.ignored_passwords, 2);
    assert_eq!(report.renamed, vec![("office".to_string(), "office (2)".to_string())]);
    let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["office", "office (2)", "home"]);
    assert_eq!(cfg.profiles[0].password.as_deref(), Some(SECRET_OFFICE));
    assert!(cfg.profiles[1].password.is_none());
    assert!(cfg.profiles[2].password.is_none());
    assert_eq!(cfg.listen.profile, "office");

    let report = cfg.import_profiles_toml(&incoming).unwrap();
    let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["office", "office (2)", "home", "office (3)", "home (2)"]);
    assert_eq!(
        report.renamed,
        vec![("office".to_string(), "office (3)".to_string()), ("home".to_string(), "home (2)".to_string()),]
    );

    let exported = cfg.export_profiles_toml().unwrap();
    assert_no_secret(&exported, "экспорт после импорта");
    assert!(!exported.contains("password"));
}

#[test]
fn write_profiles_file_reports_errors_and_keeps_existing_destination() {
    let dir = tempfile::tempdir().unwrap();
    let missing_parent = dir.path().join("missing").join("profiles.toml");
    let err = write_profiles_file(&missing_parent, &[profile("a", None)], None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err}");
    assert!(!missing_parent.parent().unwrap().exists(), "каталог не должен создаваться неявно");

    let target = dir.path().join("profiles.toml");
    fs::write(&target, b"previous-content").unwrap();
    let err = write_profiles_file(&target, &[], None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    assert_eq!(
        fs::read(&target).unwrap(),
        b"previous-content",
        "ошибка экспорта не должна менять существующий файл"
    );

    let duplicate = vec![profile("same", Some(SECRET_OFFICE)), profile("same", None)];
    let err = export_profiles_toml(&duplicate, None).unwrap_err().to_string();
    assert!(err.contains("дважды"), "{err}");
    assert_no_secret(&err, "ошибка дубля профиля");

    let listen = listen("missing-profile");
    let err =
        export_profiles_toml(&[profile("a", Some(SECRET_OFFICE))], Some(&listen)).unwrap_err().to_string();
    assert!(err.contains("не найден"), "{err}");
    assert_no_secret(&err, "ошибка profile в listen");

    let dir_target = dir.path().join("outdir");
    fs::create_dir(&dir_target).unwrap();
    assert!(write_profiles_file(&dir_target, &[profile("a", None)], None).is_err());
    assert!(dir_target.is_dir(), "каталог на месте файла не должен удаляться");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2, "временные файлы должны быть удалены");

    let err = export_profiles_toml(&[], None).unwrap_err().to_string();
    assert!(err.contains("нет профилей"), "{err}");
    let mut invalid = profile("bad", Some(SECRET_IMPORTED));
    invalid.host = "   ".into();
    let err = export_profiles_toml(&[invalid], None).unwrap_err().to_string();
    assert!(err.contains("адрес"), "{err}");
    assert_no_secret(&err, "ошибка проверки при экспорте");
}

#[test]
fn read_profiles_file_enforces_size_limit_at_boundary() {
    const MAX: usize = 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let prefix = "[[profiles]]\nname = \"limit\"\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 3128\n# ";
    let exact = dir.path().join("exact.toml");
    let mut text = String::from(prefix);
    text.push_str(&"a".repeat(MAX - text.len()));
    assert_eq!(text.len(), MAX);
    fs::write(&exact, &text).unwrap();

    let imported = read_profiles_file(&exact).unwrap();
    assert_eq!(imported.ignored_passwords, 0);
    assert_eq!(imported.profiles.len(), 1);
    assert_eq!(imported.profiles[0].name, "limit");

    let over = dir.path().join("over.toml");
    let mut too_big = text;
    too_big.push('a');
    assert_eq!(too_big.len(), MAX + 1);
    fs::write(&over, &too_big).unwrap();
    let err = read_profiles_file(&over).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    let message = err.to_string();
    assert!(message.contains("слишком большой"), "{message}");
    assert!(message.contains(&MAX.to_string()), "{message}");
    assert!(message.contains("over.toml"), "{message}");
}

#[cfg(unix)]
#[test]
fn write_text_atomic_replaces_symlink_destination_without_touching_target() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("victim.toml");
    fs::write(&victim, b"victim-content").unwrap();
    let link = dir.path().join("config.toml");
    symlink(&victim, &link).unwrap();

    write_text_atomic(&link, b"replacement-content").unwrap();
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"victim-content",
        "запись не должна следовать по символической ссылке в её цель"
    );
    let meta = fs::symlink_metadata(&link).unwrap();
    assert!(meta.file_type().is_file(), "на месте ссылки должен появиться обычный файл");
    assert_eq!(fs::read(&link).unwrap(), b"replacement-content");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["config.toml", "victim.toml"], "временные файлы должны быть удалены");
}
