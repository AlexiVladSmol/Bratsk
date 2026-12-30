//! Регрессии P3 из ревью B06 (a52fff3): сохранение настроек не должно
//! обращаться к хранилищу паролей для заведомо неизменённых профилей.
//!
//! Проверяется только публичный контракт `Settings::load` / `Settings::save`
//! (`load_with` / `save_with`) с подменным `SecretStore` со счётчиками.
//! Используются синтетические пароли; реальное хранилище не затрагивается.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use bratsk_app::settings::{backup_path, pending_path, RealFs, Settings, SettingsFs};
use bratsk_app::SecretStore;
use bratsk_core::{ProxyKind, ProxyProfile};

const OFFICE_SECRET: &str = "synthetic-p3-office-secret";
const HOME_SECRET: &str = "synthetic-p3-home-secret";
const NEW_OFFICE_SECRET: &str = "synthetic-p3-new-office-secret";
const NEW_GUEST_SECRET: &str = "synthetic-p3-new-guest-secret";
const EXTERNAL_SECRET: &str = "synthetic-p3-external-secret";
const ORPHAN_SECRET: &str = "synthetic-p3-orphan-secret";
const MANUAL_SECRET: &str = "synthetic-p3-manual-secret";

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

#[derive(Default)]
struct StoreState {
    map: HashMap<String, String>,
    fail_get: HashSet<String>,
    gets: Vec<String>,
    sets: Vec<(String, String)>,
    deletes: Vec<String>,
}

/// Подменное хранилище секретов со счётчиками вызовов и точечными отказами.
#[derive(Default)]
struct SpyStore(Mutex<StoreState>);

impl SpyStore {
    fn value(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().map.get(key).cloned()
    }
    fn put(&self, key: &str, secret: &str) {
        self.0.lock().unwrap().map.insert(key.into(), secret.into());
    }
    fn fail_get(&self, key: &str) {
        self.0.lock().unwrap().fail_get.insert(key.into());
    }
    fn allow_get(&self, key: &str) {
        self.0.lock().unwrap().fail_get.remove(key);
    }
    fn snapshot(&self) -> HashMap<String, String> {
        self.0.lock().unwrap().map.clone()
    }
    fn clear_log(&self) {
        let mut s = self.0.lock().unwrap();
        s.gets.clear();
        s.sets.clear();
        s.deletes.clear();
    }
    fn gets(&self) -> Vec<String> {
        self.0.lock().unwrap().gets.clone()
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
        s.map.insert(key.to_string(), secret.to_string());
        Ok(())
    }
    fn delete(&self, key: &str) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.deletes.push(key.to_string());
        s.map.remove(key);
        Ok(())
    }
    fn persistent(&self) -> bool {
        true
    }
}

/// Реальная ФС с управляемым отказом замены основного файла настроек.
/// Позволяет проверить откат после уже начатой записи пароля.
struct ToggleReplaceFs {
    path: PathBuf,
    fail_replace: AtomicBool,
}

impl ToggleReplaceFs {
    fn new(path: &Path) -> Self {
        Self { path: path.to_path_buf(), fail_replace: AtomicBool::new(true) }
    }
    fn allow_replace(&self) {
        self.fail_replace.store(false, Ordering::SeqCst);
    }
}

impl SettingsFs for ToggleReplaceFs {
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        RealFs.create_dir_all(dir)
    }
    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealFs.read_file(path)
    }
    fn write_file(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        RealFs.write_file(path, data)
    }
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        RealFs.sync_file(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if to == self.path && self.fail_replace.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected settings replace failure"));
        }
        RealFs.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        RealFs.sync_dir(dir)
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        RealFs.remove_file(path)
    }
}

fn seed_two_profiles(path: &Path, store: &SpyStore) -> Settings {
    let mut s = Settings::default();
    s.profiles.push(profile("office", Some(OFFICE_SECRET)));
    s.profiles.push(profile("home", Some(HOME_SECRET)));
    s.active_profile = Some("office".into());
    s.save(path, store, &[]).unwrap();
    store.clear_log();
    s
}

fn seed_with_backup(path: &Path, store: &SpyStore) -> Settings {
    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OFFICE_SECRET)));
    v1.profiles.push(profile("home", Some(HOME_SECRET)));
    v1.active_profile = Some("office".into());
    v1.save(path, store, &[]).unwrap();
    let mut v2 = v1.clone();
    v2.listen = "127.0.0.1:19092".parse().unwrap();
    v2.save(path, store, &[]).unwrap();
    store.clear_log();
    v2
}

fn load_known(path: &Path, store: &SpyStore) -> Settings {
    let loaded = Settings::load(path, store).unwrap();
    assert!(loaded.file_load_error.is_none(), "{:?}", loaded.file_load_error);
    assert!(loaded.secret_load_errors.is_empty(), "{:?}", loaded.secret_load_errors);
    store.clear_log();
    loaded
}

fn assert_secret_untouched(store: &SpyStore, context: &str) {
    assert!(store.gets().is_empty(), "{context}: не должно быть чтения паролей: {:?}", store.gets());
    assert!(store.sets().is_empty(), "{context}: не должно быть записи паролей: {:?}", store.sets());
    assert!(store.deletes().is_empty(), "{context}: не должно быть удаления паролей: {:?}", store.deletes());
}

fn assert_no_other_profile_get(store: &SpyStore, allowed: &[&str], context: &str) {
    for key in store.gets() {
        assert!(
            allowed.iter().any(|allowed_key| key == *allowed_key),
            "{context}: лишнее чтение пароля {key}: {:?}",
            store.gets()
        );
    }
}

#[test]
fn nonsecret_change_after_load_does_not_touch_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.listen = "127.0.0.1:19090".parse().unwrap();
    loaded.bypass = "localhost".into();
    loaded.check_target = "example.test:443".into();
    loaded.mode = bratsk_app::Mode::LocalOnly;
    loaded.active_profile = Some("home".into());
    loaded.save(&path, &store, &[]).unwrap();

    assert_secret_untouched(&store, "сохранение несекретных полей");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19090);
    assert_eq!(reloaded.bypass, "localhost");
    assert_eq!(reloaded.check_target, "example.test:443");
    assert_eq!(reloaded.active_profile.as_deref(), Some("home"));
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn cloned_loaded_settings_keep_known_secret_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let loaded = load_known(&path, &store);
    let mut changed = loaded.clone();
    changed.listen = "127.0.0.1:19089".parse().unwrap();
    changed.save(&path, &store, &[]).unwrap();

    assert_secret_untouched(&store, "копия загруженных настроек");
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19089);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn locked_store_does_not_block_nonsecret_save_after_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    store.fail_get("Bratsk/office");
    store.fail_get("Bratsk/home");
    loaded.listen = "127.0.0.1:19088".parse().unwrap();
    loaded.save(&path, &store, &[]).unwrap();

    assert_secret_untouched(&store, "заблокированное хранилище при несекретном сохранении");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    store.allow_get("Bratsk/office");
    store.allow_get("Bratsk/home");
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19088);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn changing_one_password_reads_and_writes_only_that_profile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.profiles[0].password = Some(NEW_OFFICE_SECRET.into());
    loaded.save(&path, &store, &[]).unwrap();

    assert_no_other_profile_get(&store, &["Bratsk/office"], "смена пароля office");
    assert_eq!(store.sets(), vec![("Bratsk/office".to_string(), NEW_OFFICE_SECRET.to_string())]);
    assert!(store.deletes().is_empty(), "{:?}", store.deletes());
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn clearing_one_password_deletes_only_that_profile_without_reading_others() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.profiles[0].password = Some(String::new());
    loaded.save(&path, &store, &[]).unwrap();

    assert_no_other_profile_get(&store, &["Bratsk/office"], "очистка пароля office");
    assert!(store.sets().is_empty(), "{:?}", store.sets());
    assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
    assert_eq!(store.value("Bratsk/office"), None);
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password, None);
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn removing_profile_touches_only_removed_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.profiles.retain(|p| p.name != "home");
    loaded.save(&path, &store, &["home".into()]).unwrap();

    assert_no_other_profile_get(&store, &["Bratsk/home"], "удаление профиля home");
    assert!(
        !store.sets().iter().any(|(key, _)| key == "Bratsk/office"),
        "неизменённый office не должен писаться: {:?}",
        store.sets()
    );
    assert_eq!(store.deletes(), vec!["Bratsk/home".to_string()]);
    assert_eq!(store.value("Bratsk/home"), None);
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles.len(), 1);
    assert_eq!(reloaded.profiles[0].name, "office");
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_SECRET));
}

#[test]
fn adding_profile_reads_and_writes_only_new_profile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.profiles.push(profile("guest", Some(NEW_GUEST_SECRET)));
    loaded.save(&path, &store, &[]).unwrap();

    assert_no_other_profile_get(&store, &["Bratsk/guest"], "добавление профиля guest");
    assert_eq!(store.sets(), vec![("Bratsk/guest".to_string(), NEW_GUEST_SECRET.to_string())]);
    assert!(store.deletes().is_empty(), "{:?}", store.deletes());
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(store.value("Bratsk/guest").as_deref(), Some(NEW_GUEST_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles.len(), 3);
    assert_eq!(reloaded.profiles[2].password.as_deref(), Some(NEW_GUEST_SECRET));
}

#[test]
fn failed_nonsecret_save_with_unchanged_passwords_does_not_read_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();

    let mut loaded = load_known(&path, &store);
    let fs = ToggleReplaceFs::new(&path);
    loaded.listen = "127.0.0.1:19087".parse().unwrap();
    let err = loaded.save_with(&path, &store, &[], &fs).unwrap_err().to_string();
    assert!(err.contains("заменить файл"), "{err}");
    assert!(err.contains("прежние настройки и пароли восстановлены"), "{err}");

    assert_secret_untouched(&store, "отказ замены файла без смены паролей");
    assert_eq!(fs::read(&path).unwrap(), before_file);
    assert!(!pending_path(&path).exists());
}

#[test]
fn failed_change_rolls_back_actual_external_secret_without_reading_others() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();

    let mut loaded = load_known(&path, &store);
    // Внешнее изменение хранилища после загрузки: откат обязан вернуть
    // фактическое значение EXTERNAL, а не запомненное при загрузке старое.
    store.put("Bratsk/office", EXTERNAL_SECRET);
    loaded.profiles[0].password = Some(NEW_OFFICE_SECRET.into());
    let fs = ToggleReplaceFs::new(&path);
    let err = loaded.save_with(&path, &store, &[], &fs).unwrap_err().to_string();

    assert!(err.contains("заменить файл"), "{err}");
    assert!(!err.contains(NEW_OFFICE_SECRET), "секрет в ошибке: {err}");
    assert!(!err.contains(EXTERNAL_SECRET), "секрет в ошибке: {err}");
    assert_no_other_profile_get(&store, &["Bratsk/office"], "откат смены пароля office");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(EXTERNAL_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(fs::read(&path).unwrap(), before_file);
    assert!(!pending_path(&path).exists());
}

#[test]
fn failed_password_save_keeps_old_baseline_and_retry_writes_changed_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.profiles[0].password = Some(NEW_OFFICE_SECRET.into());
    let fs = ToggleReplaceFs::new(&path);
    let err = loaded.save_with(&path, &store, &[], &fs).unwrap_err().to_string();
    assert!(err.contains("заменить файл"), "{err}");
    assert_no_other_profile_get(&store, &["Bratsk/office"], "неудачная смена пароля office");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    // Повторная попытка с теми же настройками обязана снова записать пароль:
    // при неудаче состояние «заведомо сохранено» не должно обновляться.
    store.clear_log();
    fs.allow_replace();
    loaded.save_with(&path, &store, &[], &fs).unwrap();
    assert_no_other_profile_get(&store, &["Bratsk/office"], "повторная смена пароля office");
    assert_eq!(
        store.sets(),
        vec![("Bratsk/office".to_string(), NEW_OFFICE_SECRET.to_string())],
        "повторная попытка должна записать изменённый пароль"
    );
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn after_successful_password_save_next_nonsecret_save_reads_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.profiles[0].password = Some(NEW_OFFICE_SECRET.into());
    loaded.save(&path, &store, &[]).unwrap();
    assert_eq!(store.sets(), vec![("Bratsk/office".to_string(), NEW_OFFICE_SECRET.to_string())]);
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE_SECRET));

    store.clear_log();
    loaded.listen = "127.0.0.1:19086".parse().unwrap();
    loaded.save(&path, &store, &[]).unwrap();
    assert_secret_untouched(&store, "несекретное сохранение после успешной смены пароля");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19086);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn external_store_update_is_preserved_by_nonsecret_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    store.put("Bratsk/home", EXTERNAL_SECRET);
    loaded.listen = "127.0.0.1:19085".parse().unwrap();
    loaded.save(&path, &store, &[]).unwrap();

    assert_secret_untouched(&store, "внешнее изменение неизменённого профиля");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(EXTERNAL_SECRET),
        "несекретное сохранение не должно затирать внешнее изменение пароля"
    );

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19085);
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(EXTERNAL_SECRET));
}

#[test]
fn changing_one_password_preserves_external_update_to_unchanged_profile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    store.put("Bratsk/home", EXTERNAL_SECRET);
    loaded.profiles[0].password = Some(NEW_OFFICE_SECRET.into());
    loaded.save(&path, &store, &[]).unwrap();

    assert_no_other_profile_get(&store, &["Bratsk/office"], "смена office при внешнем изменении home");
    assert_eq!(store.sets(), vec![("Bratsk/office".to_string(), NEW_OFFICE_SECRET.to_string())]);
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(EXTERNAL_SECRET),
        "смена пароля office не должна затирать внешний пароль home"
    );

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(EXTERNAL_SECRET));
}

#[test]
fn unknown_manual_state_still_checks_store_before_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    store.put("Bratsk/office", OFFICE_SECRET);
    store.put("Bratsk/home", HOME_SECRET);

    let mut settings = Settings::default();
    settings.profiles.push(profile("office", Some(OFFICE_SECRET)));
    settings.profiles.push(profile("home", Some(HOME_SECRET)));
    settings.save(&path, &store, &[]).unwrap();

    let mut gets = store.gets();
    gets.sort();
    assert_eq!(
        gets,
        vec!["Bratsk/home".to_string(), "Bratsk/office".to_string()],
        "для настроек вне load состояние хранилища неизвестно: нужна проверка"
    );
    assert!(store.sets().is_empty(), "совпадающие пароли писать нельзя: {:?}", store.sets());
    assert!(store.deletes().is_empty(), "{:?}", store.deletes());
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
}

#[test]
fn manual_password_from_file_is_checked_against_store_before_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    fs::write(
        &path,
        format!(
            "[[profiles]]\nname = \"legacy\"\nkind = \"socks5\"\nhost = \"h\"\nport = 1080\npassword = \"{MANUAL_SECRET}\"\n"
        ),
    )
    .unwrap();

    let mut loaded = Settings::load(&path, &store).unwrap();
    assert_eq!(loaded.profiles[0].password.as_deref(), Some(MANUAL_SECRET));
    assert!(store.gets().is_empty(), "пароль из файла не читается из хранилища: {:?}", store.gets());
    loaded.listen = "127.0.0.1:19084".parse().unwrap();
    loaded.save(&path, &store, &[]).unwrap();

    assert_eq!(store.gets(), vec!["Bratsk/legacy".to_string()]);
    assert_eq!(store.sets(), vec![("Bratsk/legacy".to_string(), MANUAL_SECRET.to_string())]);
    assert_eq!(store.value("Bratsk/legacy").as_deref(), Some(MANUAL_SECRET));
    assert!(!fs::read_to_string(&path).unwrap().contains(MANUAL_SECRET));
}

#[test]
fn failed_get_for_changed_password_leaves_file_and_other_profile_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();

    let mut loaded = load_known(&path, &store);
    store.fail_get("Bratsk/office");
    loaded.listen = "127.0.0.1:19083".parse().unwrap();
    loaded.profiles[0].password = Some(NEW_OFFICE_SECRET.into());
    let err = loaded.save(&path, &store, &[]).unwrap_err().to_string();

    assert!(err.contains("не удалось прочитать пароль «office»"), "{err}");
    assert!(!err.contains(NEW_OFFICE_SECRET), "секрет в ошибке: {err}");
    assert!(!err.contains(OFFICE_SECRET), "секрет в ошибке: {err}");
    assert_no_other_profile_get(&store, &["Bratsk/office"], "отказ чтения изменённого пароля");
    assert!(store.sets().is_empty(), "{:?}", store.sets());
    assert!(store.deletes().is_empty(), "{:?}", store.deletes());
    assert_eq!(fs::read(&path).unwrap(), before_file);
    assert!(!pending_path(&path).exists());
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
}

#[test]
fn failed_new_profile_save_restores_preexisting_orphan_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();
    store.put("Bratsk/guest", ORPHAN_SECRET);

    let mut loaded = load_known(&path, &store);
    loaded.profiles.push(profile("guest", Some(NEW_GUEST_SECRET)));
    let fs = ToggleReplaceFs::new(&path);
    let err = loaded.save_with(&path, &store, &[], &fs).unwrap_err().to_string();
    assert!(err.contains("заменить файл"), "{err}");

    assert_no_other_profile_get(&store, &["Bratsk/guest"], "откат нового профиля guest");
    assert_eq!(
        store.value("Bratsk/guest").as_deref(),
        Some(ORPHAN_SECRET),
        "откат нового профиля должен вернуть прежний секрет этого ключа"
    );
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(fs::read(&path).unwrap(), before_file);
    assert!(!pending_path(&path).exists());
}

#[test]
fn secret_load_error_blocks_save_without_touching_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();

    store.fail_get("Bratsk/office");
    let mut loaded = Settings::load(&path, &store).unwrap();
    assert!(loaded.secret_load_errors.contains_key("office"), "{:?}", loaded.secret_load_errors);
    let before_secrets = store.snapshot();
    store.clear_log();

    loaded.listen = "127.0.0.1:19082".parse().unwrap();
    let err = loaded.save(&path, &store, &[]).unwrap_err().to_string();
    assert!(err.contains("Не все пароли удалось загрузить"), "{err}");
    assert_secret_untouched(&store, "сохранение после ошибки загрузки паролей");
    assert_eq!(fs::read(&path).unwrap(), before_file);
    assert_eq!(store.snapshot(), before_secrets);
}

#[test]
fn pending_marker_blocks_save_without_touching_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_with_backup(&path, &store);
    let before_file = fs::read(&path).unwrap();
    let before_bak = fs::read(backup_path(&path)).unwrap();
    fs::write(pending_path(&path), "version = 1\nsecret_keys = [\"Bratsk/office\"]\n").unwrap();
    let before_marker = fs::read(pending_path(&path)).unwrap();

    let mut loaded = Settings::load(&path, &store).unwrap();
    assert!(loaded.file_load_error.is_some(), "маркер должен блокировать загрузку");
    let before_secrets = store.snapshot();
    store.clear_log();

    loaded.listen = "127.0.0.1:19081".parse().unwrap();
    let err = loaded.save(&path, &store, &[]).unwrap_err().to_string();
    assert!(err.contains("маркер незавершённого сохранения"), "{err}");
    assert_secret_untouched(&store, "сохранение при маркере восстановления");
    assert_eq!(fs::read(&path).unwrap(), before_file);
    assert_eq!(fs::read(backup_path(&path)).unwrap(), before_bak);
    assert_eq!(fs::read(pending_path(&path)).unwrap(), before_marker);
    assert_eq!(store.snapshot(), before_secrets);
}

#[test]
fn restored_settings_skip_store_on_next_nonsecret_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_with_backup(&path, &store);
    fs::write(&path, b"damaged toml {{{").unwrap();
    store.clear_log();

    let mut restored = Settings::restore_backup(&path, &store).unwrap();
    assert!(restored.file_load_error.is_none(), "{:?}", restored.file_load_error);
    assert!(restored.secret_load_errors.is_empty(), "{:?}", restored.secret_load_errors);
    store.clear_log();
    restored.listen = "127.0.0.1:19080".parse().unwrap();
    restored.save(&path, &store, &[]).unwrap();

    assert_secret_untouched(&store, "несекретное сохранение после restore_backup");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_SECRET));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19080);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(HOME_SECRET));
}

#[test]
fn external_store_update_after_successful_save_survives_nonsecret_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);

    let mut loaded = load_known(&path, &store);
    loaded.profiles[0].password = Some(NEW_OFFICE_SECRET.into());
    loaded.save(&path, &store, &[]).unwrap();
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE_SECRET));
    store.clear_log();

    // Внешнее изменение после успешного сохранения и обновления снимка.
    store.put("Bratsk/home", EXTERNAL_SECRET);
    loaded.listen = "127.0.0.1:19078".parse().unwrap();
    loaded.save(&path, &store, &[]).unwrap();

    assert_secret_untouched(&store, "внешнее изменение после успешного сохранения");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(EXTERNAL_SECRET),
        "внешнее изменение неизменённого профиля должно сохраниться"
    );

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19078);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(NEW_OFFICE_SECRET));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(EXTERNAL_SECRET));
}

#[test]
fn secret_baseline_fingerprints_do_not_leak_in_serialization_or_debug() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_two_profiles(&path, &store);
    let loaded = load_known(&path, &store);

    let baseline_debug = format!("{:?}", loaded.secret_baseline);
    assert_eq!(
        baseline_debug, "SecretBaseline { entries: 2 }",
        "Debug снимка должен показывать только число записей, без отпечатков и ключей"
    );
    for forbidden in ["hasher", "h1", "h2", "Bratsk/", OFFICE_SECRET, HOME_SECRET] {
        assert!(
            !baseline_debug.contains(forbidden),
            "утечка «{forbidden}» в Debug SecretBaseline: {baseline_debug}"
        );
    }

    let debug = format!("{:?}", loaded);
    for secret in [OFFICE_SECRET, HOME_SECRET] {
        assert!(!debug.contains(secret), "секрет попал в Debug Settings: {debug}");
    }
    for forbidden in ["hasher: ", "h1: ", "h2: ", "entries: {"] {
        assert!(!debug.contains(forbidden), "отпечаток попал в Debug Settings: {debug}");
    }

    let saved_text = fs::read_to_string(&path).unwrap();
    let mut without_passwords = loaded.clone();
    for p in &mut without_passwords.profiles {
        p.password = None;
    }
    let serialized = toml::to_string_pretty(&without_passwords).unwrap();
    for text in [&saved_text, &serialized] {
        for forbidden in ["secret_baseline", "SecretBaseline", "entries", "hasher", "h1", "h2"] {
            assert!(!text.contains(forbidden), "служебный снимок попал в сериализацию ({forbidden}): {text}");
        }
        for secret in [OFFICE_SECRET, HOME_SECRET] {
            assert!(!text.contains(secret), "секрет попал в сериализацию: {text}");
        }
    }
}

#[test]
fn recovered_pending_settings_skip_store_on_next_nonsecret_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    seed_with_backup(&path, &store);
    fs::write(pending_path(&path), "version = 1\nsecret_keys = [\"Bratsk/office\"]\n").unwrap();
    store.clear_log();

    let mut recovered = Settings::recover_pending(&path, &store).unwrap();
    assert!(recovered.file_load_error.is_none(), "{:?}", recovered.file_load_error);
    assert!(recovered.secret_load_errors.is_empty(), "{:?}", recovered.secret_load_errors);
    let office = recovered.profiles.iter().find(|p| p.name == "office").unwrap();
    let home = recovered.profiles.iter().find(|p| p.name == "home").unwrap();
    assert_eq!(office.password, None);
    assert_eq!(home.password.as_deref(), Some(HOME_SECRET));

    store.clear_log();
    recovered.listen = "127.0.0.1:19079".parse().unwrap();
    recovered.save(&path, &store, &[]).unwrap();

    assert_secret_untouched(&store, "несекретное сохранение после recover_pending");
    assert_eq!(store.value("Bratsk/office"), None);
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19079);
    let office = reloaded.profiles.iter().find(|p| p.name == "office").unwrap();
    let home = reloaded.profiles.iter().find(|p| p.name == "home").unwrap();
    assert_eq!(office.password, None);
    assert_eq!(home.password.as_deref(), Some(HOME_SECRET));
}
