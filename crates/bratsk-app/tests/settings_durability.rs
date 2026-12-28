//! Регрессии B06 (#14): сохранность `settings.toml` и паролей при сбоях.
//!
//! Проверяется только публичный контракт `Settings::load` / `Settings::save`
//! и подменного `SecretStore`. Реальные секреты не используются.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::sync::Mutex;

use bratsk_app::settings::Settings;
use bratsk_app::SecretStore;
use bratsk_core::{ProxyKind, ProxyProfile};

fn profile(name: &str, pw: Option<&str>) -> ProxyProfile {
    ProxyProfile {
        name: name.into(),
        kind: ProxyKind::Http,
        host: "10.0.0.5".into(),
        port: 3128,
        username: Some("ivan".into()),
        password: pw.map(Into::into),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
    }
}

#[derive(Default)]
struct StoreState {
    map: HashMap<String, String>,
    fail_get: HashSet<String>,
    fail_set: HashSet<String>,
    fail_delete: HashSet<String>,
    gets: Vec<String>,
    sets: Vec<(String, String)>,
    deletes: Vec<String>,
}

/// Подменное хранилище секретов с журналом операций и точечными отказами.
#[derive(Default)]
struct SpyStore(Mutex<StoreState>);

impl SpyStore {
    fn value(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().map.get(key).cloned()
    }
    fn fail_set(&self, key: &str) {
        self.0.lock().unwrap().fail_set.insert(key.into());
    }
    fn fail_delete(&self, key: &str) {
        self.0.lock().unwrap().fail_delete.insert(key.into());
    }
    fn clear_log(&self) {
        let mut s = self.0.lock().unwrap();
        s.gets.clear();
        s.sets.clear();
        s.deletes.clear();
    }
    fn sets(&self) -> Vec<(String, String)> {
        self.0.lock().unwrap().sets.clone()
    }
    fn deletes(&self) -> Vec<String> {
        self.0.lock().unwrap().deletes.clone()
    }
}

impl SecretStore for SpyStore {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        let mut s = self.0.lock().unwrap();
        s.gets.push(key.to_string());
        if s.fail_get.contains(key) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"));
        }
        Ok(s.map.get(key).cloned())
    }
    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.sets.push((key.to_string(), secret.to_string()));
        if s.fail_set.contains(key) {
            return Err(io::Error::other("secret store write failed"));
        }
        s.map.insert(key.to_string(), secret.to_string());
        Ok(())
    }
    fn delete(&self, key: &str) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.deletes.push(key.to_string());
        if s.fail_delete.contains(key) {
            return Err(io::Error::other("secret store delete failed"));
        }
        s.map.remove(key);
        Ok(())
    }
    fn persistent(&self) -> bool {
        true
    }
}

fn save_two_profiles(path: &std::path::Path, store: &SpyStore) -> Settings {
    let mut s = Settings::default();
    s.profiles.push(profile("office", Some("old-office-secret")));
    s.profiles.push(profile("home", Some("old-home-secret")));
    s.active_profile = Some("office".into());
    s.save(path, store, &[]).unwrap();
    store.clear_log();
    s
}

/// Список всех файлов в каталоге рекурсивно (для проверки утечек секретов).
fn all_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            all_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn corrupted_toml_is_not_overwritten_by_implicit_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let corrupt = b"[[profiles]\nname = \"broken\"\nhost = \"10.0.0.1\"\n";
    fs::write(&path, corrupt).unwrap();

    assert!(Settings::load(&path, &store).is_err(), "повреждённый TOML должен давать явную ошибку загрузки");
    assert_eq!(fs::read(&path).unwrap(), corrupt, "загрузка не должна менять файл");

    // Запуск с настройками по умолчанию и последующее автосохранение
    // не должны затирать исходные повреждённые данные без явного действия.
    let default = Settings::default();
    assert!(
        default.save(&path, &store, &[]).is_err(),
        "сохранение поверх повреждённого TOML должно требовать явного сброса/восстановления"
    );
    assert_eq!(fs::read(&path).unwrap(), corrupt, "исходный повреждённый файл должен остаться нетронутым");
}

#[test]
fn unchanged_passwords_do_not_touch_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);
    let loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.profiles.len(), 2);
    store.clear_log();

    // Повторное сохранение без изменения паролей (например, смена режима).
    let mut changed = loaded.clone();
    changed.listen = "127.0.0.1:19090".parse().unwrap();
    changed.save(&path, &store, &[]).unwrap();

    assert!(
        store.sets().is_empty(),
        "неизменённые пароли не должны записываться в хранилище: {:?}",
        store.sets()
    );
    assert!(
        store.deletes().is_empty(),
        "неизменённые пароли не должны удаляться из хранилища: {:?}",
        store.deletes()
    );
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19090);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some("old-office-secret"));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some("old-home-secret"));
}

#[test]
fn only_changed_and_cleared_passwords_update_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);

    let mut s = Settings::load(&path, &store).unwrap();
    store.clear_log();
    s.profiles[0].password = Some("new-office-secret".into());
    s.profiles[1].password = Some(String::new()); // очистка пароля
    s.save(&path, &store, &[]).unwrap();

    let sets = store.sets();
    assert_eq!(sets.len(), 1, "должна быть запись только изменённого пароля: {sets:?}");
    assert_eq!(sets[0].0, "Bratsk/office");
    assert_eq!(sets[0].1, "new-office-secret");
    assert_eq!(store.deletes(), vec!["Bratsk/home".to_string()]);

    // После повторного запуска состояние согласовано.
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some("new-office-secret"));
    assert_eq!(reloaded.profiles[1].password, None);
}

#[test]
fn failed_secret_write_for_second_profile_keeps_previous_set() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();

    let mut s = Settings::load(&path, &store).unwrap();
    store.clear_log();
    s.profiles[0].password = Some("new-office-secret".into());
    s.profiles[1].password = Some("new-home-secret".into());
    store.fail_set("Bratsk/home");

    assert!(s.save(&path, &store, &[]).is_err(), "отказ второго профиля должен быть ошибкой");

    // Первый профиль не должен остаться с новым паролем при провале второго.
    assert_eq!(
        store.value("Bratsk/office").as_deref(),
        Some("old-office-secret"),
        "частично применённая запись первого профиля должна быть откачена"
    );
    assert_eq!(store.value("Bratsk/home").as_deref(), Some("old-home-secret"));
    assert_eq!(fs::read(&path).unwrap(), before_file, "файл настроек не должен меняться при отказе");

    // После перезапуска — прежний рабочий комплект.
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some("old-office-secret"));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some("old-home-secret"));
}

#[test]
fn failed_password_delete_keeps_old_secret_and_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();

    let mut s = Settings::load(&path, &store).unwrap();
    store.clear_log();
    s.profiles[0].password = Some(String::new());
    store.fail_delete("Bratsk/office");

    assert!(s.save(&path, &store, &[]).is_err());
    assert_eq!(store.value("Bratsk/office").as_deref(), Some("old-office-secret"));
    assert_eq!(fs::read(&path).unwrap(), before_file);
}

#[test]
fn failed_file_replace_restores_changed_and_cleared_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);
    let mut s = Settings::load(&path, &store).unwrap();
    s.profiles[0].password = Some("new-office-secret".into());
    s.profiles[1].password = Some(String::new());

    // Замена файла путается каталогом с тем же именем на всех платформах.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("keep"), b"x").unwrap();

    assert!(s.save(&path, &store, &[]).is_err(), "замена файла должна завершиться ошибкой");
    assert_eq!(
        store.value("Bratsk/office").as_deref(),
        Some("old-office-secret"),
        "новый пароль должен быть откачен при отказе замены файла"
    );
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some("old-home-secret"),
        "удалённый пароль должен быть восстановлен при отказе замены файла"
    );
}

#[test]
fn failed_file_replace_keeps_removed_profile_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);

    // Путь настроек занят непустым каталогом — запись/замена невозможна.
    let blocked = dir.path().join("blocked.toml");
    fs::create_dir(&blocked).unwrap();
    fs::write(blocked.join("x"), b"y").unwrap();

    let mut s = Settings::load(&path, &store).unwrap();
    s.profiles.retain(|p| p.name != "home");
    assert!(s.save(&blocked, &store, &["home".into()]).is_err());
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some("old-home-secret"),
        "секрет удалённого профиля нельзя стирать до успешного сохранения файла"
    );
    assert_eq!(store.value("Bratsk/office").as_deref(), Some("old-office-secret"));
}

#[test]
fn secrets_never_appear_in_files_backups_or_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let marker = "SYNTHETIC-SECRET-MARKER-B06";
    let mut s = Settings::default();
    s.profiles.push(profile("office", Some(marker)));
    s.save(&path, &store, &[]).unwrap();

    // Повторное сохранение поверх каталога оставляет временные файлы,
    // но и они, и текст ошибки не должны содержать пароль.
    let blocked = dir.path().join("blocked.toml");
    fs::create_dir(&blocked).unwrap();
    s.profiles[0].password = Some(marker.into());
    // Принудительно помечаем пароль изменённым, чтобы хранилище получило его.
    let err = s.save(&blocked, &store, &[]).unwrap_err();
    assert!(!err.to_string().contains(marker), "пароль в тексте ошибки: {err}");

    let mut files = Vec::new();
    all_files(dir.path(), &mut files);
    for f in files {
        let bytes = fs::read(&f).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(marker), "пароль попал в файл {}: {text}", f.display());
    }
}
