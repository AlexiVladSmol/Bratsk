//! Issue #69: CLI-команды экспорта и импорта профилей без переноса паролей.
//!
//! Запускается собранный бинарник `bratsk-cli` с синтетическими файлами во
//! временном каталоге; реальные настройки, сеть и sudo не используются.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use bratsk_core::{Config, ProxyKind};

const EXISTING_SECRET: &str = "synthetic-69-cli-existing";
const OFFICE_SECRET: &str = "synthetic-69-cli-office";
const HOME_SECRET: &str = "synthetic-69-cli-home";

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("bratsk-cli-69-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bratsk-cli"))
        .args(args)
        .output()
        .expect("не удалось запустить bratsk-cli")
}

fn combined(out: &Output) -> String {
    format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn assert_success(out: Output, label: &str) -> Output {
    assert!(out.status.success(), "{label}: команда завершилась ошибкой:\n{}", combined(&out));
    out
}

fn assert_no_import_secrets(text: &str, label: &str) {
    for secret in [OFFICE_SECRET, HOME_SECRET] {
        assert!(!text.contains(secret), "{label}: секрет {secret:?} раскрыт:\n{text}");
    }
}

fn source_config() -> String {
    format!(
        "[listen]\n\
         addr = \"127.0.0.1:19090\"\n\
         profile = \"office\"\n\
         bypass = \"localhost;*.corp.invalid\"\n\
         \n\
         [[profiles]]\n\
         name = \"office\"\n\
         kind = \"http\"\n\
         host = \"10.0.0.5\"\n\
         port = 3128\n\
         username = \"ivan\"\n\
         password = {OFFICE_SECRET:?}\n\
         \n\
         [[profiles]]\n\
         name = \"home\"\n\
         kind = \"socks5\"\n\
         host = \"198.51.100.10\"\n\
         port = 1080\n\
         username = \"alice\"\n\
         password = {HOME_SECRET:?}\n\
         tls = true\n\
         tls_server_name = \"proxy.example.test\"\n\
         tls_ca_file = \"C:/Bratsk/corp-ca.pem\"\n\
         tls_split = false\n"
    )
}

fn minimal_dest_config() -> String {
    format!(
        "[listen]\n\
         addr = \"127.0.0.1:19100\"\n\
         profile = \"existing\"\n\
         \n\
         [[profiles]]\n\
         name = \"existing\"\n\
         kind = \"http\"\n\
         host = \"10.0.0.4\"\n\
         port = 3128\n\
         password = {EXISTING_SECRET:?}\n"
    )
}

#[test]
fn export_stdout_and_file_are_clean_and_compatible_with_bratsk_toml() {
    let dir = TempDir::new("export");
    let config = dir.path().join("bratsk.toml");
    fs::write(&config, source_config()).unwrap();

    let out = assert_success(run_cli(&["export", "--config", config.to_str().unwrap()]), "export в stdout");
    let text = combined(&out);
    assert_no_import_secrets(&text, "вывод export");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("password"), "поле password попало в экспорт:\n{stdout}");

    let cfg = Config::from_toml(&stdout).expect("stdout export должен читаться как bratsk.toml");
    assert_eq!(cfg.listen.addr, "127.0.0.1:19090".parse().unwrap());
    assert_eq!(cfg.listen.profile, "office");
    assert_eq!(cfg.listen.bypass, "localhost;*.corp.invalid");
    assert_eq!(cfg.profiles.len(), 2);
    assert!(cfg.profiles.iter().all(|p| p.password.is_none()));
    assert_eq!(cfg.profiles[0].kind, ProxyKind::Http);
    assert_eq!(cfg.profiles[1].kind, ProxyKind::Socks5);
    assert!(cfg.profiles[1].tls);
    assert_eq!(cfg.profiles[1].tls_server_name.as_deref(), Some("proxy.example.test"));
    assert_eq!(cfg.profiles[1].tls_ca_file.as_deref(), Some(Path::new("C:/Bratsk/corp-ca.pem")));
    assert!(!cfg.profiles[1].tls_split);

    let out = assert_success(
        run_cli(&["export", "--config", config.to_str().unwrap(), "--profile", "home"]),
        "export одного профиля",
    );
    let text = combined(&out);
    assert_no_import_secrets(&text, "вывод export --profile");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let cfg = Config::from_toml(&stdout).unwrap();
    assert_eq!(cfg.profiles.len(), 1);
    assert_eq!(cfg.profiles[0].name, "home");
    assert!(cfg.profiles[0].password.is_none());
    assert_eq!(cfg.listen.profile, "home");

    let missing = run_cli(&["export", "--config", config.to_str().unwrap(), "--profile", "missing"]);
    assert!(!missing.status.success(), "неизвестный профиль должен отклоняться");
    let text = combined(&missing);
    assert!(text.contains("не найден"), "{text}");
    assert_no_import_secrets(&text, "ошибка export --profile");

    let output_path = dir.path().join("export.toml");
    let out = assert_success(
        run_cli(&["export", "--config", config.to_str().unwrap(), "--output", output_path.to_str().unwrap()]),
        "export в файл",
    );
    let text = combined(&out);
    assert_no_import_secrets(&text, "вывод export --output");
    assert!(text.contains("Экспортировано профилей: 2"), "{text}");
    let file_text = fs::read_to_string(&output_path).unwrap();
    assert_no_import_secrets(&file_text, "файл export --output");
    assert!(!file_text.contains("password"));
    let cfg = Config::load(&output_path).unwrap();
    assert_eq!(cfg.profiles.len(), 2);
    assert!(cfg.profiles.iter().all(|p| p.password.is_none()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&output_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "экспорт CLI должен иметь права 0600");
    }

    let missing_dir = dir.path().join("missing").join("export.toml");
    let out =
        run_cli(&["export", "--config", config.to_str().unwrap(), "--output", missing_dir.to_str().unwrap()]);
    assert!(!out.status.success(), "экспорт в несуществующий каталог должен падать");
    assert!(!missing_dir.exists());
    assert_no_import_secrets(&combined(&out), "ошибка export --output");
    assert_eq!(
        fs::read_to_string(&config).unwrap(),
        source_config(),
        "экспорт не должен изменять исходную конфигурацию с паролями"
    );
}

#[test]
fn import_adds_profiles_without_imported_passwords_and_renames_conflicts() {
    let dir = TempDir::new("import");
    let config = dir.path().join("bratsk.toml");
    let input = dir.path().join("import.toml");
    fs::write(
        &config,
        format!(
            "[listen]\n\
             addr = \"127.0.0.1:19100\"\n\
             profile = \"office\"\n\
             bypass = \"localhost;*.corp.invalid\"\n\
             \n\
             [[profiles]]\n\
             name = \"office\"\n\
             kind = \"http\"\n\
             host = \"10.0.0.5\"\n\
             port = 3128\n\
             username = \"ivan\"\n\
             password = {EXISTING_SECRET:?}\n"
        ),
    )
    .unwrap();
    fs::write(
        &input,
        format!(
            "[[profiles]]\n\
             name = \"office\"\n\
             kind = \"http\"\n\
             host = \"imported.invalid\"\n\
             port = 3129\n\
             username = \"bob\"\n\
             password = {OFFICE_SECRET:?}\n\
             \n\
             [[profiles]]\n\
             name = \"home\"\n\
             kind = \"socks5\"\n\
             host = \"198.51.100.10\"\n\
             port = 1080\n\
             password = {HOME_SECRET:?}\n"
        ),
    )
    .unwrap();

    let out = assert_success(
        run_cli(&["import", "--config", config.to_str().unwrap(), "--input", input.to_str().unwrap()]),
        "import",
    );
    let text = combined(&out);
    assert!(!text.contains(EXISTING_SECRET), "вывод import раскрыл существующий пароль:\n{text}");
    assert_no_import_secrets(&text, "вывод import");
    assert!(text.contains("Импортировано профилей: 2"), "{text}");
    assert!(text.contains("«office» → «office (2)»"), "{text}");
    assert!(text.contains("проигнорировано: 2"), "{text}");

    let cfg = Config::load(&config).unwrap();
    let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["office", "office (2)", "home"]);
    assert_eq!(cfg.profiles[0].password.as_deref(), Some(EXISTING_SECRET));
    assert_eq!(cfg.profiles[0].host, "10.0.0.5", "существующий профиль не должен меняться");
    assert!(cfg.profiles[1].password.is_none());
    assert_eq!(cfg.profiles[1].host, "imported.invalid");
    assert_eq!(cfg.profiles[1].port, 3129);
    assert_eq!(cfg.profiles[1].username.as_deref(), Some("bob"));
    assert!(cfg.profiles[2].password.is_none());
    assert_eq!(cfg.profiles[2].kind, ProxyKind::Socks5);
    assert!(cfg.profiles[2].tls_split, "профиль без tls_split должен получать true");
    assert_eq!(cfg.listen.addr, "127.0.0.1:19100".parse().unwrap());
    assert_eq!(cfg.listen.profile, "office");
    assert_eq!(cfg.listen.bypass, "localhost;*.corp.invalid");

    let dest_text = fs::read_to_string(&config).unwrap();
    assert_no_import_secrets(&dest_text, "bratsk.toml после import");
    let mut entries: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, ["bratsk.toml", "import.toml"], "временные файлы импорта должны быть удалены");

    let out = assert_success(
        run_cli(&["import", "--config", config.to_str().unwrap(), "--input", input.to_str().unwrap()]),
        "повторный import",
    );
    let text = combined(&out);
    assert_no_import_secrets(&text, "вывод повторного import");
    assert!(text.contains("«office» → «office (3)»"), "{text}");
    assert!(text.contains("«home» → «home (2)»"), "{text}");
    let cfg = Config::load(&config).unwrap();
    let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["office", "office (2)", "home", "office (3)", "home (2)"]);
}

#[test]
fn import_accepts_settings_toml_and_exported_files() {
    let dir = TempDir::new("import-shapes");
    let config = dir.path().join("bratsk.toml");
    fs::write(&config, minimal_dest_config()).unwrap();
    let settings = dir.path().join("settings.toml");
    fs::write(
        &settings,
        "listen = \"127.0.0.1:18080\"\n\
         mode = \"local_only\"\n\
         active_profile = \"from-settings\"\n\
         \n\
         [[profiles]]\n\
         name = \"from-settings\"\n\
         kind = \"http\"\n\
         host = \"settings.invalid\"\n\
         port = 3128\n",
    )
    .unwrap();
    let out = assert_success(
        run_cli(&["import", "--config", config.to_str().unwrap(), "--input", settings.to_str().unwrap()]),
        "import settings.toml",
    );
    let text = combined(&out);
    assert!(!text.contains(EXISTING_SECRET), "{text}");
    let cfg = Config::load(&config).unwrap();
    let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["existing", "from-settings"]);
    assert!(cfg.profiles[1].password.is_none());

    let source = dir.path().join("source.toml");
    fs::write(&source, source_config()).unwrap();
    let exported = dir.path().join("exported.toml");
    assert_success(
        run_cli(&["export", "--config", source.to_str().unwrap(), "--output", exported.to_str().unwrap()]),
        "export источника",
    );
    let out = assert_success(
        run_cli(&["import", "--config", config.to_str().unwrap(), "--input", exported.to_str().unwrap()]),
        "import экспорта",
    );
    let text = combined(&out);
    assert!(!text.contains(EXISTING_SECRET), "{text}");
    assert_no_import_secrets(&text, "вывод import экспорта");
    let cfg = Config::load(&config).unwrap();
    let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["existing", "from-settings", "office", "home"]);
    assert!(cfg.profiles.iter().skip(1).all(|p| p.password.is_none()));
}

#[test]
fn import_errors_leave_config_unchanged_and_do_not_leak_secrets() {
    let dir = TempDir::new("import-errors");
    let config = dir.path().join("bratsk.toml");
    let initial = minimal_dest_config();
    fs::write(&config, &initial).unwrap();

    let malformed = dir.path().join("malformed.toml");
    fs::write(
        &malformed,
        format!(
            "[[profiles]]\nname = \"broken\"\nkind = \"http\"\nhost = \"127.0.0.1\"\n\
             port = {OFFICE_SECRET:?}\npassword = {HOME_SECRET:?}\n"
        ),
    )
    .unwrap();
    let invalid = dir.path().join("invalid.toml");
    fs::write(
        &invalid,
        format!(
            "[[profiles]]\nname = \"bad\"\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 0\n\
             password = {OFFICE_SECRET:?}\n"
        ),
    )
    .unwrap();
    let empty = dir.path().join("empty.toml");
    fs::write(&empty, "").unwrap();
    let bad_utf8 = dir.path().join("bad-utf8.toml");
    fs::write(&bad_utf8, [0xff, 0xfe, 0x00]).unwrap();
    let missing = dir.path().join("missing.toml");

    for (label, input) in [
        ("malformed", &malformed),
        ("invalid", &invalid),
        ("empty", &empty),
        ("bad-utf8", &bad_utf8),
        ("missing", &missing),
    ] {
        let out =
            run_cli(&["import", "--config", config.to_str().unwrap(), "--input", input.to_str().unwrap()]);
        assert!(!out.status.success(), "{label}: импорт должен завершиться ошибкой");
        let text = combined(&out);
        assert!(!text.contains(EXISTING_SECRET), "{label}: раскрыт существующий пароль:\n{text}");
        assert_no_import_secrets(&text, label);
        assert_eq!(
            fs::read_to_string(&config).unwrap(),
            initial,
            "{label}: конфигурация изменилась при ошибке"
        );
        let hidden: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(hidden.is_empty(), "{label}: остался временный файл: {hidden:?}");
    }

    let missing_config = dir.path().join("missing-config.toml");
    let out = run_cli(&[
        "import",
        "--config",
        missing_config.to_str().unwrap(),
        "--input",
        empty.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(!missing_config.exists(), "ошибка импорта не должна создавать конфигурацию");
    assert_no_import_secrets(&combined(&out), "отсутствующая конфигурация");

    let bad_config = dir.path().join("bad-config.toml");
    let bad_text = "[listen]\nprofile = \"broken\"\n";
    fs::write(&bad_config, bad_text).unwrap();
    let out =
        run_cli(&["import", "--config", bad_config.to_str().unwrap(), "--input", empty.to_str().unwrap()]);
    assert!(!out.status.success(), "некорректная конфигурация должна отклоняться");
    assert_eq!(fs::read_to_string(&bad_config).unwrap(), bad_text, "файл конфигурации не должен меняться");
    assert_no_import_secrets(&combined(&out), "некорректная конфигурация");
}
