//! B07 (#15): изоляция пользовательских настроек, временных файлов и журнала.
//!
//! Проверяются публичные функции `bratsk_app` и `Settings`/`SettingsFs` на
//! синтетических данных во временных каталогах. Реальные настройки, секреты,
//! сеть и sudo не используются. Переменные окружения задаются только дочерним
//! worker-процессам, поэтому параллельные тесты не влияют друг на друга.

#![cfg(unix)]

mod support;

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

use bratsk_app::secrets::MemoryStore;
use bratsk_app::settings::{backup_path, pending_path, RealFs, Settings, SettingsFs};
use bratsk_core::{ProxyKind, ProxyProfile};

fn run_worker(
    worker: &str,
    root: &Path,
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
    umask: Option<u32>,
) -> Output {
    let exe = std::env::current_exe().expect("текущий исполняемый файл теста");
    let mut cmd = match umask {
        Some(mask) => {
            let mut c = Command::new("sh");
            c.arg("-c").arg(format!("umask {:03o}; exec \"$0\" \"$@\"", mask & 0o777));
            c.arg(&exe);
            c
        }
        None => Command::new(&exe),
    };
    cmd.args(["--ignored", "--exact", worker, "--nocapture"]);
    cmd.env("BRATSK_TEST_ROOT", root);
    for key in ["HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"] {
        cmd.env_remove(key);
    }
    for (key, value) in envs {
        cmd.env(key, value);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.output().unwrap_or_else(|e| panic!("не удалось запустить worker {worker}: {e}"))
}

fn assert_worker_ok(out: Output, label: &str) {
    assert!(
        out.status.success(),
        "{label}: worker завершился с {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn worker_root() -> PathBuf {
    PathBuf::from(std::env::var_os("BRATSK_TEST_ROOT").expect("BRATSK_TEST_ROOT"))
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display())).permissions().mode()
        & 0o777
}

fn uid_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display())).uid()
}

fn profile(name: &str, password: Option<&str>) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        kind: ProxyKind::Http,
        host: "10.0.0.5".into(),
        port: 3128,
        username: Some("ivan".into()),
        password: password.map(Into::into),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

struct Recorded {
    path: PathBuf,
    is_dir: bool,
    mode: u32,
    uid: u32,
}

/// Обёртка над `RealFs`, которая записывает права и владельца каждого
/// созданного/записанного пути, включая временные файлы сохранения.
#[derive(Default)]
struct RecordingFs {
    events: Mutex<Vec<Recorded>>,
}

impl RecordingFs {
    fn record(&self, path: &Path, is_dir: bool) {
        let meta = fs::metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display()));
        self.events.lock().unwrap().push(Recorded {
            path: path.to_path_buf(),
            is_dir,
            mode: meta.permissions().mode() & 0o777,
            uid: meta.uid(),
        });
    }

    fn assert_private(&self, dir: &Path) {
        let me = uid_of(dir);
        let events = self.events.lock().unwrap();
        assert!(!events.is_empty(), "не было операций записи через SettingsFs");
        for ev in events.iter() {
            assert_eq!(ev.uid, me, "{}: владелец файла/каталога", ev.path.display());
            if ev.is_dir {
                assert_eq!(
                    ev.mode,
                    0o700,
                    "каталог {} должен быть 0700, получено {:o}",
                    ev.path.display(),
                    ev.mode
                );
            } else {
                assert_eq!(
                    ev.mode,
                    0o600,
                    "файл {} должен быть 0600, получено {:o}",
                    ev.path.display(),
                    ev.mode
                );
            }
            assert!(
                ev.path.starts_with(dir),
                "запись вне каталога настроек {}: {}",
                dir.display(),
                ev.path.display()
            );
        }
    }
}

impl SettingsFs for RecordingFs {
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        let res = RealFs.create_dir_all(dir);
        if res.is_ok() {
            self.record(dir, true);
        }
        res
    }

    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealFs.read_file(path)
    }

    fn write_file(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let res = RealFs.write_file(path, data);
        if res.is_ok() {
            self.record(path, false);
        }
        res
    }

    fn sync_file(&self, path: &Path) -> io::Result<()> {
        RealFs.sync_file(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let res = RealFs.rename(from, to);
        if res.is_ok() {
            self.record(to, false);
        }
        res
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        RealFs.sync_dir(dir)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        RealFs.remove_file(path)
    }
}

fn write_foreign_recovery_journal(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    let json = r#"{
  "version": 1,
  "pid": 91,
  "created_unix": 0,
  "changes": [
    {
      "kind": "system_proxy",
      "previous": {
        "enabled": true,
        "server": "corp-proxy.test:8080",
        "bypass": "<local>"
      }
    }
  ]
}"#;
    fs::write(dir.join("journal.json"), json).unwrap();
}

#[test]
fn absolute_xdg_config_dir_is_used() {
    let root = tempfile::tempdir().unwrap();
    let xdg = root.path().join("xdg-config");
    let home = root.path().join("home");
    let envs = [("XDG_CONFIG_HOME", xdg.to_str().unwrap()), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_config_dir_absolute_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "абсолютный XDG_CONFIG_HOME");
}

#[test]
fn relative_xdg_config_dir_is_ignored_and_old_settings_load() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("XDG_CONFIG_HOME", "relative/config"), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_config_dir_relative_xdg", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "относительный XDG_CONFIG_HOME и старые настройки");
}

#[test]
fn empty_xdg_config_dir_is_ignored() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let envs = [("XDG_CONFIG_HOME", ""), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_config_dir_empty_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "пустой XDG_CONFIG_HOME");
}

#[test]
fn parent_dir_xdg_config_dir_is_ignored() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let unsafe_xdg = root.path().join("xdg/../escaped-config");
    let envs = [("XDG_CONFIG_HOME", unsafe_xdg.to_str().unwrap()), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_config_dir_parent_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "XDG_CONFIG_HOME с переходом ..");
}

#[test]
fn parent_dir_home_is_not_used_for_config_fallback() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let unsafe_home = root.path().join("home/../escaped-home");
    let envs = [("HOME", unsafe_home.to_str().unwrap()), ("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_config_dir_no_home", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "HOME с переходом ..");
}

#[test]
fn occupied_fallback_config_path_is_refused_without_touching_decoy() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_config_dir_occupied_fallback_symlink", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "занятый резервный путь настроек");
}

#[test]
fn relative_xdg_runtime_dir_is_not_used_for_config_fallback() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap()), ("XDG_RUNTIME_DIR", "relative/runtime")];
    let out = run_worker("worker_config_dir_no_home", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "относительный XDG_RUNTIME_DIR");
}

#[test]
fn missing_home_does_not_use_shared_or_current_directory() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_config_dir_no_home", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "отсутствие HOME для настроек");
}

#[test]
fn old_settings_in_home_location_are_available() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let envs = [("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_config_dir_old_home_settings", root.path(), &envs, None, None);
    assert_worker_ok(out, "прежний каталог ~/.config/bratsk");
}

#[test]
fn occupied_shared_config_path_is_refused_or_isolated() {
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    let cwd = root.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let envs = [("TMPDIR", shared.to_str().unwrap())];
    let out = run_worker("worker_config_dir_occupied_shared", root.path(), &envs, Some(&cwd), None);
    assert_worker_ok(out, "занятый общий каталог настроек");
}

#[test]
fn occupied_absolute_xdg_config_path_is_refused_or_secured() {
    let root = tempfile::tempdir().unwrap();
    let xdg = root.path().join("xdg-config");
    let home = root.path().join("home");
    let envs = [("XDG_CONFIG_HOME", xdg.to_str().unwrap()), ("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_config_dir_occupied_xdg", root.path(), &envs, None, None);
    assert_worker_ok(out, "занятый абсолютный XDG_CONFIG_HOME/bratsk");
}

#[test]
fn symlinked_config_dir_is_refused_and_foreign_target_untouched() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let envs = [("HOME", home.to_str().unwrap())];
    let out = run_worker("worker_config_dir_symlink", root.path(), &envs, None, None);
    assert_worker_ok(out, "символическая ссылка каталога настроек");
}

#[test]
fn settings_and_temp_files_are_private_under_different_umasks() {
    for mask in [0o000, 0o022, 0o077] {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config");
        let home = root.path().join("home");
        let envs = [("XDG_CONFIG_HOME", config.to_str().unwrap()), ("HOME", home.to_str().unwrap())];
        let out = run_worker("worker_settings_private_permissions", root.path(), &envs, None, Some(mask));
        assert_worker_ok(out, &format!("права настроек и временных файлов при umask {mask:03o}"));
    }
}

#[test]
fn engine_recovery_symlink_state_dir_is_refused_before_system_changes() {
    let root = tempfile::tempdir().unwrap();
    let out = run_worker("worker_engine_recovery_symlink_state", root.path(), &[], None, None);
    assert_worker_ok(out, "отказ восстановления журнала до изменения системы");
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_absolute_xdg() {
    let root = worker_root();
    let expected = root.join("xdg-config/bratsk");
    assert_eq!(bratsk_app::config_dir(), expected);
    assert_eq!(Settings::default_path(), expected.join("settings.toml"));
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_relative_xdg() {
    let root = worker_root();
    let home = root.join("home");
    let cwd = std::env::current_dir().unwrap();
    let expected = home.join(".config/bratsk");
    assert_eq!(bratsk_app::config_dir(), expected, "относительный XDG_CONFIG_HOME должен отбрасываться");
    assert_eq!(Settings::default_path(), expected.join("settings.toml"));
    assert!(!cwd.join("relative").exists(), "рабочий каталог не должен использоваться");

    let path = expected.join("settings.toml");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    let legacy = "listen = \"127.0.0.1:19090\"\nmode = \"local_only\"\n";
    fs::write(&path, legacy).unwrap();
    let store = MemoryStore::default();
    let loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.listen.port(), 19090, "старые настройки должны загружаться");
    assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_empty_xdg() {
    let root = worker_root();
    assert_eq!(
        bratsk_app::config_dir(),
        root.join("home/.config/bratsk"),
        "пустой XDG_CONFIG_HOME должен отбрасываться"
    );
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_parent_xdg() {
    let root = worker_root();
    let expected = root.join("home/.config/bratsk");
    assert_eq!(bratsk_app::config_dir(), expected, "XDG_CONFIG_HOME с компонентом .. должен отбрасываться");
    assert_eq!(Settings::default_path(), expected.join("settings.toml"));
    assert!(!root.join("escaped-config").exists());
    assert!(!expected.exists(), "путь не должен создаваться при вычислении");
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_occupied_fallback_symlink() {
    let root = worker_root();
    let shared = root.join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let decoy = root.join("decoy");
    fs::create_dir_all(&decoy).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = decoy.join("foreign.txt");
    fs::write(&sentinel, b"keep").unwrap();
    let sentinel_mode = mode_of(&sentinel);
    let dir = bratsk_app::config_dir();
    if !dir.starts_with(&root) {
        // Резервный путь вне изолированного каталога не трогаем.
        assert!(dir.is_absolute(), "ожидали абсолютный путь, получили {}", dir.display());
        return;
    }
    std::os::unix::fs::symlink(&decoy, &dir).unwrap();
    let path = dir.join("settings.toml");
    let store = MemoryStore::default();
    let res = Settings::default().save(&path, &store, &[]);
    assert!(res.is_err(), "занятый резервный путь {} должен приводить к отказу", dir.display());
    assert!(fs::symlink_metadata(&dir).unwrap().file_type().is_symlink());
    assert!(!decoy.join("settings.toml").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
    assert_eq!(mode_of(&sentinel), sentinel_mode);
    assert_eq!(mode_of(&decoy), 0o700, "права цели ссылки не должны меняться");
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_no_home() {
    let root = worker_root();
    let shared = root.join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let cwd = std::env::current_dir().unwrap();
    let dir = bratsk_app::config_dir();
    assert!(dir.is_absolute(), "ожидали абсолютный путь, получили {}", dir.display());
    assert!(
        !dir.starts_with(shared.join("bratsk")),
        "нельзя использовать общий {}/bratsk: {}",
        shared.display(),
        dir.display()
    );
    assert!(!dir.starts_with(&cwd), "нельзя использовать текущий каталог: {}", dir.display());
    assert_eq!(Settings::default_path(), dir.join("settings.toml"));
    assert!(!Settings::default_path().starts_with(&cwd));
    assert!(fs::read_dir(&cwd).unwrap().next().is_none(), "в текущем каталоге появились файлы");
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_old_home_settings() {
    let root = worker_root();
    let path = Settings::default_path();
    assert_eq!(path, root.join("home/.config/bratsk/settings.toml"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    let legacy = "listen = \"127.0.0.1:19091\"\nmode = \"local_only\"\n";
    fs::write(&path, legacy).unwrap();
    let store = MemoryStore::default();
    let loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.listen.port(), 19091);
    assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_occupied_shared() {
    let root = worker_root();
    let shared = root.join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let occupied = shared.join("bratsk");
    fs::create_dir_all(&occupied).unwrap();
    fs::set_permissions(&occupied, fs::Permissions::from_mode(0o777)).unwrap();
    let sentinel = occupied.join("foreign.txt");
    fs::write(&sentinel, b"keep").unwrap();
    let cwd = std::env::current_dir().unwrap();

    let dir = bratsk_app::config_dir();
    assert!(dir.is_absolute(), "ожидали абсолютный путь, получили {}", dir.display());
    assert!(!dir.starts_with(&cwd), "нельзя использовать текущий каталог: {}", dir.display());
    assert!(
        !dir.starts_with(shared.join("bratsk")),
        "нельзя использовать общий {}/bratsk: {}",
        shared.display(),
        dir.display()
    );
    if !dir.starts_with(&root) {
        // Реализация могла взять системный домашний каталог из учётной записи;
        // не трогаем реальные файлы вне изолированного временного каталога.
        assert_eq!(mode_of(&occupied), 0o777);
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
        return;
    }
    let path = dir.join("settings.toml");
    let store = MemoryStore::default();
    let res = Settings::default().save(&path, &store, &[]);

    if dir.starts_with(&occupied) {
        assert!(res.is_err(), "занятый чужой путь {} должен приводить к отказу", dir.display());
        assert!(!occupied.join("settings.toml").exists());
    } else {
        assert!(!dir.starts_with(&occupied));
        if res.is_ok() {
            assert_eq!(mode_of(&dir), 0o700, "новый безопасный каталог должен быть 0700");
            assert_eq!(uid_of(&dir), uid_of(&root));
        }
    }
    assert_eq!(mode_of(&occupied), 0o777, "нельзя менять права чужого каталога");
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep", "чужой файл не должен меняться");
    assert!(fs::read_dir(&cwd).unwrap().next().is_none(), "текущий каталог не должен использоваться");
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_occupied_xdg() {
    let root = worker_root();
    let parent = root.join("xdg-config");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    let occupied = parent.join("bratsk");
    fs::create_dir_all(&occupied).unwrap();
    fs::set_permissions(&occupied, fs::Permissions::from_mode(0o777)).unwrap();
    let sentinel = occupied.join("foreign.txt");
    fs::write(&sentinel, b"keep").unwrap();

    let dir = bratsk_app::config_dir();
    assert_eq!(dir, occupied, "абсолютный XDG_CONFIG_HOME используется");
    assert_eq!(Settings::default_path(), occupied.join("settings.toml"));
    let store = MemoryStore::default();
    let res = Settings::default().save(&occupied.join("settings.toml"), &store, &[]);
    match res {
        Ok(()) => assert_eq!(mode_of(&occupied), 0o700, "каталог должен быть ограничен до записи"),
        Err(_) => {
            assert!(!occupied.join("settings.toml").exists());
            assert!(matches!(mode_of(&occupied), 0o777 | 0o700));
        }
    }
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
    assert_eq!(mode_of(&parent), 0o755, "права XDG_CONFIG_HOME не меняются");
}

#[test]
#[ignore = "worker"]
fn worker_config_dir_symlink() {
    let root = worker_root();
    let home = root.join("home");
    let config_base = home.join(".config");
    fs::create_dir_all(&config_base).unwrap();
    let decoy = root.join("decoy");
    fs::create_dir_all(&decoy).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();
    let sentinel = decoy.join("foreign.txt");
    fs::write(&sentinel, b"keep").unwrap();
    let link = config_base.join("bratsk");
    std::os::unix::fs::symlink(&decoy, &link).unwrap();

    let path = Settings::default_path();
    assert_eq!(path, link.join("settings.toml"));
    let store = MemoryStore::default();
    let res = Settings::default().save(&path, &store, &[]);
    assert!(res.is_err(), "символическая ссылка вместо каталога настроек должна отвергаться");
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert!(!decoy.join("settings.toml").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
    assert_eq!(mode_of(&decoy), 0o755, "нельзя менять права чужого каталога по ссылке");
}

#[test]
#[ignore = "worker"]
fn worker_settings_private_permissions() {
    let root = worker_root();
    let config = root.join("config");
    fs::create_dir_all(&config).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).unwrap();
    let expected_dir = config.join("bratsk");
    let path = Settings::default_path();
    assert_eq!(path, expected_dir.join("settings.toml"));

    let store = MemoryStore::default();
    let recording = RecordingFs::default();
    let mut settings = Settings::default();
    settings.profiles.push(profile("office", Some("synthetic-secret-one")));
    settings.save_with(&path, &store, &[], &recording).unwrap();
    settings.profiles[0].password = Some("synthetic-secret-two".into());
    settings.save_with(&path, &store, &[], &recording).unwrap();
    recording.assert_private(&expected_dir);

    let me = uid_of(&root);
    assert_eq!(mode_of(&expected_dir), 0o700, "каталог настроек должен быть 0700");
    assert_eq!(uid_of(&expected_dir), me, "каталог настроек должен принадлежать пользователю");
    for p in [path.clone(), backup_path(&path)] {
        assert_eq!(mode_of(&p), 0o600, "{} должен быть 0600", p.display());
        assert_eq!(uid_of(&p), me, "{} должен принадлежать пользователю", p.display());
    }
    assert!(!pending_path(&path).exists(), "маркер снимается после успешного сохранения");
    assert_eq!(mode_of(&config), 0o755, "права XDG_CONFIG_HOME не меняются");
    let loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.profiles[0].password.as_deref(), Some("synthetic-secret-two"));
}

#[test]
#[ignore = "worker"]
fn worker_engine_recovery_symlink_state() {
    let root = worker_root();
    let real = root.join("real-state");
    fs::create_dir_all(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    write_foreign_recovery_journal(&real);
    let journal = real.join("journal.json");
    let original = fs::read(&journal).unwrap();
    let link = root.join("state-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let rt = support::runtime(1);
    let ops = support::FakeOps::new(support::original_proxy());
    let engine = bratsk_app::Engine::new(rt.handle().clone(), link.clone(), ops.clone());
    let res = engine.recover();
    assert!(res.is_err(), "символическая ссылка вместо каталога состояния должна отвергаться");
    assert!(ops.calls().is_empty(), "отказ до изменения системной конфигурации: {:?}", ops.calls());
    assert_eq!(fs::read(&journal).unwrap(), original, "чужой журнал не должен изменяться");
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(mode_of(&real), 0o700);
}
