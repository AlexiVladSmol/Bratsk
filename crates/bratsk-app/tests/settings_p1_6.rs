//! P1.6 (#17): сохранение настроек без записи на каждый символ, без обращения
//! к неизменённым секретам и без потери последнего корректного значения.
//!
//! Проверяется публичный контракт `Settings::load` / `Settings::save` с
//! подменным хранилищем и счётчиками операций. Используются только
//! синтетические профили и пароли; реальные хранилища и сеть не затрагиваются.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use bratsk_app::settings::Settings;
use bratsk_app::SecretStore;
use bratsk_core::{ProxyKind, ProxyProfile};

const OFFICE_OLD: &str = "synthetic-p17-office-old";
const OFFICE_NEW: &str = "synthetic-p17-office-new";
const OFFICE_LATEST: &str = "synthetic-p17-office-latest";
const HOME_SECRET: &str = "synthetic-p17-home-secret";
const PANEL_SECRET: &str = "synthetic-p17-panel-secret";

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
    fail_set: bool,
    set_gate: Option<Arc<Gate>>,
    gets: Vec<String>,
    sets: Vec<(String, String)>,
    deletes: Vec<String>,
}

#[derive(Default)]
struct Gate {
    reached: AtomicBool,
    released: Mutex<bool>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn enter(&self) {
        self.reached.store(true, Ordering::SeqCst);
        let mut released = self.released.lock().unwrap();
        while !*released {
            released = self.cv.wait(released).unwrap();
        }
    }

    fn wait_reached(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while !self.reached.load(Ordering::SeqCst) {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.cv.notify_all();
    }
}

#[derive(Default)]
struct SpyStore {
    state: Mutex<StoreState>,
}

impl SpyStore {
    fn with_secrets(entries: &[(&str, &str)]) -> Arc<Self> {
        let store = Arc::new(Self::default());
        for (key, value) in entries {
            store.state.lock().unwrap().map.insert((*key).into(), (*value).into());
        }
        store
    }

    fn value(&self, key: &str) -> Option<String> {
        self.state.lock().unwrap().map.get(key).cloned()
    }

    fn clear_log(&self) {
        let mut s = self.state.lock().unwrap();
        s.gets.clear();
        s.sets.clear();
        s.deletes.clear();
    }

    fn log(&self) -> (Vec<String>, Vec<(String, String)>, Vec<String>) {
        let s = self.state.lock().unwrap();
        (s.gets.clone(), s.sets.clone(), s.deletes.clone())
    }

    fn set_fail_set(&self, fail: bool) {
        self.state.lock().unwrap().fail_set = fail;
    }

    fn block_set(&self, gate: Arc<Gate>) {
        self.state.lock().unwrap().set_gate = Some(gate);
    }
}

impl SecretStore for SpyStore {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        let mut s = self.state.lock().unwrap();
        s.gets.push(key.to_string());
        Ok(s.map.get(key).cloned())
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        let gate = {
            let mut s = self.state.lock().unwrap();
            s.sets.push((key.to_string(), secret.to_string()));
            if s.fail_set {
                return Err(io::Error::other("синтетический отказ записи пароля"));
            }
            s.set_gate.take()
        };
        if let Some(gate) = gate {
            gate.enter();
        }
        self.state.lock().unwrap().map.insert(key.to_string(), secret.to_string());
        Ok(())
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        let mut s = self.state.lock().unwrap();
        s.deletes.push(key.to_string());
        s.map.remove(key);
        Ok(())
    }

    fn persistent(&self) -> bool {
        true
    }
}

fn seed(path: &Path, store: &Arc<SpyStore>) -> Settings {
    let mut settings = Settings::default();
    settings.profiles.push(profile("office", Some(OFFICE_OLD)));
    settings.profiles.push(profile("home", Some(HOME_SECRET)));
    settings.profiles.push(profile("panel", Some(PANEL_SECRET)));
    settings.active_profile = Some("office".into());
    settings.save(path, store.as_ref(), &[]).unwrap();
    store.clear_log();
    settings
}

fn load_known(path: &Path, store: &Arc<SpyStore>) -> Settings {
    let loaded = Settings::load(path, store.as_ref()).unwrap();
    assert!(loaded.file_load_error.is_none(), "{:?}", loaded.file_load_error);
    assert!(loaded.secret_load_errors.is_empty(), "{:?}", loaded.secret_load_errors);
    store.clear_log();
    loaded
}

fn assert_no_secret_ops(store: &Arc<SpyStore>, context: &str) {
    let (gets, sets, deletes) = store.log();
    assert!(gets.is_empty(), "{context}: лишние чтения секретов: {gets:?}");
    assert!(sets.is_empty(), "{context}: лишние записи секретов: {sets:?}");
    assert!(deletes.is_empty(), "{context}: лишние удаления секретов: {deletes:?}");
}

fn assert_no_secret_in_text(text: &str, place: &str) {
    for secret in [OFFICE_OLD, OFFICE_NEW, OFFICE_LATEST, HOME_SECRET, PANEL_SECRET] {
        assert!(!text.contains(secret), "секрет в {place}: {text}");
    }
}

#[test]
fn keystroke_saves_of_advanced_fields_do_not_touch_secrets_and_keep_last_value() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::with_secrets(&[]);
    seed(&path, &store);
    let mut loaded = load_known(&path, &store);

    // Ввод в bypass, check_target и listen по одному символу, как если бы
    // интерфейс сохранял форму на каждое изменение. Даже при таком вызове
    // сохранение несекретных полей не должно обращаться к хранилищу паролей.
    for ch in "*.corp.invalid;localhost".chars() {
        loaded.bypass.push(ch);
        loaded.save(&path, store.as_ref(), &[]).unwrap();
        assert_no_secret_ops(&store, "ввод bypass");
    }
    for ch in "example.test:443".chars() {
        loaded.check_target.push(ch);
        loaded.save(&path, store.as_ref(), &[]).unwrap();
        assert_no_secret_ops(&store, "ввод check_target");
    }
    for port in ["18081", "18082", "18083"] {
        loaded.listen = format!("127.0.0.1:{port}").parse().unwrap();
        loaded.save(&path, store.as_ref(), &[]).unwrap();
        assert_no_secret_ops(&store, "ввод listen");
    }

    let text = fs::read_to_string(&path).unwrap();
    assert_no_secret_in_text(&text, "файл настроек после ввода");
    let reloaded = load_known(&path, &store);
    assert_eq!(reloaded.bypass, loaded.bypass);
    assert_eq!(reloaded.check_target, loaded.check_target);
    assert_eq!(reloaded.listen, loaded.listen);
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_OLD));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(store.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));
}

#[test]
fn blocked_store_save_runs_off_input_thread_and_touches_only_changed_profile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::with_secrets(&[]);
    seed(&path, &store);
    let loaded = load_known(&path, &store);

    // Снимок формы для фонового сохранения: подтверждённое изменение одного
    // профиля не блокирует поток ввода, пока хранилище отвечает медленно.
    let mut snapshot = loaded.clone();
    snapshot.profiles[0].password = Some(OFFICE_NEW.into());
    let gate = Gate::new();
    store.block_set(gate.clone());
    let save_path = path.clone();
    let save_store = store.clone();
    let handle = thread::spawn(move || snapshot.save(&save_path, save_store.as_ref(), &[]));

    assert!(gate.wait_reached(Duration::from_secs(5)), "запись пароля должна начаться");
    assert!(!handle.is_finished(), "поток сохранения должен ждать медленное хранилище");

    // Пока сохранение ждёт хранилище, ввод в несекретные поля продолжается
    // независимо: последующий снимок формируется и не ждёт завершения записи.
    let mut latest = loaded.clone();
    latest.bypass = "localhost;127.0.0.0/8".into();
    latest.check_target = "latest.example.test:443".into();
    latest.listen = "127.0.0.1:18090".parse().unwrap();
    assert_eq!(latest.bypass, "localhost;127.0.0.0/8");

    gate.release();
    let result = handle.join().unwrap();
    result.expect("сохранение изменённого пароля должно завершиться после разблокировки");
    let (gets, sets, deletes) = store.log();
    assert_eq!(gets, vec!["Bratsk/office".to_string()], "должен читаться только изменённый профиль");
    assert_eq!(
        sets,
        vec![("Bratsk/office".to_string(), OFFICE_NEW.to_string())],
        "должен записываться только изменённый профиль"
    );
    assert!(deletes.is_empty(), "удалений быть не должно: {deletes:?}");
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(store.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));

    latest.save(&path, store.as_ref(), &[]).unwrap();
    let reloaded = load_known(&path, &store);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_NEW));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(store.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));
}

#[test]
fn failed_save_keeps_last_value_hides_secret_and_retry_writes_latest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::with_secrets(&[]);
    seed(&path, &store);
    let mut loaded = load_known(&path, &store);

    loaded.profiles[0].password = Some(OFFICE_NEW.into());
    store.set_fail_set(true);
    let err = loaded.save(&path, store.as_ref(), &[]).unwrap_err();
    let message = err.to_string();
    assert!(!message.is_empty(), "ошибка сохранения должна быть видимой");
    assert_no_secret_in_text(&message, "текст ошибки сохранения");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_OLD));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(store.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));
    let (_, sets, deletes) = store.log();
    assert_eq!(sets, vec![("Bratsk/office".to_string(), OFFICE_NEW.to_string())]);
    assert!(deletes.is_empty(), "{deletes:?}");
    let on_disk_store = SpyStore::with_secrets(&[
        ("Bratsk/office", OFFICE_OLD),
        ("Bratsk/home", HOME_SECRET),
        ("Bratsk/panel", PANEL_SECRET),
    ]);
    let on_disk = Settings::load(&path, on_disk_store.as_ref()).unwrap();
    assert_eq!(on_disk.listen, loaded.listen);
    assert_eq!(on_disk.profiles[0].password.as_deref(), Some(OFFICE_OLD));

    store.set_fail_set(false);
    store.clear_log();
    loaded.profiles[0].password = Some(OFFICE_LATEST.into());
    loaded.bypass = "localhost;*.latest.invalid".into();
    loaded.save(&path, store.as_ref(), &[]).unwrap();
    let (gets, sets, deletes) = store.log();
    assert_eq!(gets, vec!["Bratsk/office".to_string()]);
    assert_eq!(sets, vec![("Bratsk/office".to_string(), OFFICE_LATEST.to_string())]);
    assert!(deletes.is_empty(), "{deletes:?}");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_LATEST));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(HOME_SECRET));
    assert_eq!(store.value("Bratsk/panel").as_deref(), Some(PANEL_SECRET));
    let reloaded = load_known(&path, &store);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OFFICE_LATEST));
    assert_eq!(reloaded.bypass, "localhost;*.latest.invalid");
}

#[test]
fn repeated_loads_reflect_external_password_changes_without_cache() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::with_secrets(&[]);
    seed(&path, &store);

    let first = load_known(&path, &store);
    assert_eq!(first.profiles[0].password.as_deref(), Some(OFFICE_OLD));
    store.clear_log();
    store.state.lock().unwrap().map.insert("Bratsk/office".into(), OFFICE_NEW.into());
    let second = Settings::load(&path, store.as_ref()).unwrap();
    assert!(second.secret_load_errors.is_empty(), "{:?}", second.secret_load_errors);
    assert_eq!(
        second.profiles[0].password.as_deref(),
        Some(OFFICE_NEW),
        "повторная загрузка обязана читать актуальный пароль из хранилища"
    );
    let (gets, sets, deletes) = store.log();
    assert_eq!(gets.len(), 3, "загрузка читает каждый профиль: {gets:?}");
    assert!(sets.is_empty(), "{sets:?}");
    assert!(deletes.is_empty(), "{deletes:?}");
    assert_no_secret_in_text(&fs::read_to_string(&path).unwrap(), "файл настроек");
}

#[test]
fn removing_profile_clears_externally_added_secret_even_with_empty_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::with_secrets(&[]);
    let external_secret = "synthetic-p17-ghost-external";

    // Профиль загружается без пароля: в снимке отпечатков фиксируется None.
    let mut initial = Settings::default();
    initial.profiles.push(profile("office", Some(OFFICE_OLD)));
    initial.profiles.push(profile("ghost", None));
    initial.active_profile = Some("office".into());
    initial.save(&path, store.as_ref(), &[]).unwrap();
    store.clear_log();

    let mut loaded = load_known(&path, &store);
    assert_eq!(
        loaded.profiles.iter().find(|p| p.name == "ghost").unwrap().password,
        None,
        "профиль ghost должен быть загружен без пароля"
    );

    // Внешнее средство добавляет пароль удалённому позже профилю.
    store.state.lock().unwrap().map.insert("Bratsk/ghost".into(), external_secret.into());
    store.clear_log();

    loaded.profiles.retain(|p| p.name != "ghost");
    loaded.save(&path, store.as_ref(), &["ghost".to_string()]).unwrap();

    let (gets, sets, deletes) = store.log();
    assert!(
        gets.iter().any(|key| key == "Bratsk/ghost"),
        "явно удаляемый ключ должен читаться из хранилища даже при пустом снимке отпечатков: {gets:?}"
    );
    assert_eq!(
        deletes,
        vec!["Bratsk/ghost".to_string()],
        "пароль удалённого профиля, добавленный внешним средством, должен быть удалён"
    );
    assert_eq!(store.value("Bratsk/ghost"), None, "внешний пароль остался в хранилище");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OFFICE_OLD));
    assert!(
        !sets.iter().any(|(key, _)| key == "Bratsk/office" || key == "Bratsk/ghost"),
        "неизменённые и удаляемые ключи не должны перезаписываться: {sets:?}"
    );
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains(external_secret), "секрет в файле настроек: {text}");
    assert_no_secret_in_text(&text, "файл настроек после удаления профиля");
}
