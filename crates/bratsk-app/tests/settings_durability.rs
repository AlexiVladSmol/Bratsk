//! Регрессии B06 (#14): сохранность `settings.toml` и паролей при сбоях.
//!
//! Проверяется только публичный контракт `Settings::load` / `Settings::save`,
//! `Settings::load_with` / `Settings::save_with` с подменной файловой системой
//! и подменного `SecretStore`. Реальные секреты не используются.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bratsk_app::settings::{backup_path, corrupt_backup_path, pending_path, RealFs, Settings, SettingsFs};
use bratsk_app::{LogBuffer, SecretStore};
use bratsk_core::{ProxyKind, ProxyProfile};

const OLD_OFFICE: &str = "old-office-secret";
const OLD_HOME: &str = "old-home-secret";
const NEW_OFFICE: &str = "new-office-secret";
const NEW_HOME: &str = "new-home-secret";
const NEW_GUEST: &str = "new-guest-secret";
const FOREIGN_SECRET: &str = "synthetic-foreign-secret-b06";
const ORPHAN_SECRET: &str = "synthetic-orphan-secret-b06";
const STALE_CORRUPT_SECRET: &str = "synthetic-stale-corrupt-secret-b06";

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
        tls_split: true,
    }
}

#[derive(Default)]
struct StoreState {
    map: HashMap<String, String>,
    fail_get: HashSet<String>,
    fail_set_values: HashSet<(String, String)>,
    fail_delete: HashSet<String>,
    gets: Vec<String>,
    sets: Vec<(String, String)>,
    deletes: Vec<String>,
    stop_set_at: Option<usize>,
    stop_delete_at: Option<usize>,
}

/// Подменное хранилище секретов с журналом операций и точечными отказами.
#[derive(Default)]
struct SpyStore(Mutex<StoreState>);

impl SpyStore {
    fn value(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().map.get(key).cloned()
    }
    fn fail_get(&self, key: &str) {
        self.0.lock().unwrap().fail_get.insert(key.into());
    }
    fn fail_set_value(&self, key: &str, secret: &str) {
        self.0.lock().unwrap().fail_set_values.insert((key.into(), secret.into()));
    }
    fn fail_delete(&self, key: &str) {
        self.0.lock().unwrap().fail_delete.insert(key.into());
    }
    fn allow_delete(&self, key: &str) {
        self.0.lock().unwrap().fail_delete.remove(key);
    }
    /// Остановка процесса на N-й записи пароля (до изменения хранилища).
    fn stop_set_at(&self, call: usize) {
        self.0.lock().unwrap().stop_set_at = Some(call);
    }
    /// Остановка процесса на N-м удалении пароля (до изменения хранилища).
    fn stop_delete_at(&self, call: usize) {
        self.0.lock().unwrap().stop_delete_at = Some(call);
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
        let stop = {
            let mut s = self.0.lock().unwrap();
            s.sets.push((key.to_string(), secret.to_string()));
            if s.fail_set_values.contains(&(key.to_string(), secret.to_string())) {
                return Err(io::Error::other("secret store write failed"));
            }
            if s.stop_set_at == Some(s.sets.len()) {
                true
            } else {
                s.map.insert(key.to_string(), secret.to_string());
                false
            }
        };
        if stop {
            panic!("simulated process stop during secret write");
        }
        Ok(())
    }
    fn delete(&self, key: &str) -> io::Result<()> {
        let stop = {
            let mut s = self.0.lock().unwrap();
            s.deletes.push(key.to_string());
            if s.fail_delete.contains(key) {
                return Err(io::Error::other("secret store delete failed"));
            }
            if s.stop_delete_at == Some(s.deletes.len()) {
                true
            } else {
                s.map.remove(key);
                false
            }
        };
        if stop {
            panic!("simulated process stop during secret delete");
        }
        Ok(())
    }
    fn persistent(&self) -> bool {
        true
    }
}

fn save_two_profiles(path: &Path, store: &SpyStore) -> Settings {
    let mut s = Settings::default();
    s.profiles.push(profile("office", Some(OLD_OFFICE)));
    s.profiles.push(profile("home", Some(OLD_HOME)));
    s.active_profile = Some("office".into());
    s.save(path, store, &[]).unwrap();
    store.clear_log();
    s
}

fn file_label(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string())
}

#[derive(Default)]
struct FsState {
    files: HashMap<PathBuf, Vec<u8>>,
    ops: Vec<String>,
    fail_write: HashSet<PathBuf>,
    fail_write_contains: Vec<String>,
    fail_sync_file: HashSet<PathBuf>,
    fail_sync_file_contains: Vec<String>,
    fail_rename_to_nth: HashMap<PathBuf, usize>,
    rename_to_counts: HashMap<PathBuf, usize>,
    fail_sync_dir_after_rename_to: Option<PathBuf>,
    fail_next_sync_dir: bool,
    panic_on_rename_to: Option<PathBuf>,
}

/// Подменная файловая система с журналом операций и точечными отказами.
#[derive(Default)]
struct MockFs(Mutex<FsState>);

impl MockFs {
    fn new() -> Self {
        Self::default()
    }
    fn file(&self, path: &Path) -> Option<Vec<u8>> {
        self.0.lock().unwrap().files.get(path).cloned()
    }
    fn has_file(&self, path: &Path) -> bool {
        self.0.lock().unwrap().files.contains_key(path)
    }
    fn all_file_contents(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().files.values().cloned().collect()
    }
    fn snapshot(&self) -> HashMap<PathBuf, Vec<u8>> {
        self.0.lock().unwrap().files.clone()
    }
    fn paths(&self) -> Vec<PathBuf> {
        self.0.lock().unwrap().files.keys().cloned().collect()
    }
    fn ops(&self) -> Vec<String> {
        self.0.lock().unwrap().ops.clone()
    }
    fn clear_ops(&self) {
        self.0.lock().unwrap().ops.clear();
    }
    fn reset_rename_counts(&self) {
        let mut st = self.0.lock().unwrap();
        st.rename_to_counts.clear();
    }
    fn fail_write(&self, path: &Path) {
        self.0.lock().unwrap().fail_write.insert(path.to_path_buf());
    }
    fn fail_write_containing(&self, fragment: &str) {
        self.0.lock().unwrap().fail_write_contains.push(fragment.to_string());
    }
    fn fail_sync_file(&self, path: &Path) {
        self.0.lock().unwrap().fail_sync_file.insert(path.to_path_buf());
    }
    fn fail_sync_file_containing(&self, fragment: &str) {
        self.0.lock().unwrap().fail_sync_file_contains.push(fragment.to_string());
    }
    /// Отказ на N-й (с 1) попытке `rename` в указанный путь.
    fn fail_rename_to_nth(&self, path: &Path, nth: usize) {
        self.0.lock().unwrap().fail_rename_to_nth.insert(path.to_path_buf(), nth);
    }
    /// Отказ первого `sync_dir` после успешной замены указанного пути.
    fn fail_sync_dir_after_rename_to(&self, path: &Path) {
        self.0.lock().unwrap().fail_sync_dir_after_rename_to = Some(path.to_path_buf());
    }
    fn panic_on_rename_to(&self, path: &Path) {
        self.0.lock().unwrap().panic_on_rename_to = Some(path.to_path_buf());
    }
}

impl SettingsFs for MockFs {
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        self.0.lock().unwrap().ops.push(format!("mkdir {}", file_label(dir)));
        Ok(())
    }
    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(format!("read {}", file_label(path)));
        st.files.get(path).cloned().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "нет файла"))
    }
    fn write_file(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let mut st = self.0.lock().unwrap();
        let label = file_label(path);
        st.ops.push(format!("write {label}"));
        let matching = |fragments: &[String]| fragments.iter().any(|f| label.contains(f.as_str()));
        if st.fail_write.contains(path) || matching(&st.fail_write_contains) {
            // Как `File::create` в RealFs: целевой файл уже создан/обрезан
            // до ошибки записи.
            st.files.insert(path.to_path_buf(), Vec::new());
            return Err(io::Error::other("injected write failure"));
        }
        st.files.insert(path.to_path_buf(), data.to_vec());
        Ok(())
    }
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        let mut st = self.0.lock().unwrap();
        let label = file_label(path);
        st.ops.push(format!("sync {label}"));
        if st.fail_sync_file.contains(path)
            || st.fail_sync_file_contains.iter().any(|f| label.contains(f.as_str()))
        {
            return Err(io::Error::other("injected sync failure"));
        }
        Ok(())
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let panic_now = {
            let mut st = self.0.lock().unwrap();
            st.ops.push(format!("rename {} -> {}", file_label(from), file_label(to)));
            let count = {
                let entry = st.rename_to_counts.entry(to.to_path_buf()).or_insert(0);
                *entry += 1;
                *entry
            };
            if st.panic_on_rename_to.as_deref() == Some(to) {
                true
            } else if st.fail_rename_to_nth.get(to).copied() == Some(count) {
                return Err(io::Error::other("injected rename failure"));
            } else {
                let data = st.files.remove(from).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "нет исходного файла для замены")
                })?;
                st.files.insert(to.to_path_buf(), data);
                if st.fail_sync_dir_after_rename_to.as_deref() == Some(to) {
                    st.fail_next_sync_dir = true;
                    st.fail_sync_dir_after_rename_to = None;
                }
                false
            }
        };
        if panic_now {
            panic!("simulated process stop before file replace");
        }
        Ok(())
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(format!("sync_dir {}", file_label(dir)));
        if st.fail_next_sync_dir {
            st.fail_next_sync_dir = false;
            return Err(io::Error::other("injected dir sync failure"));
        }
        Ok(())
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        let mut st = self.0.lock().unwrap();
        st.ops.push(format!("remove {}", file_label(path)));
        st.files.remove(path);
        Ok(())
    }
}

fn seed_mock_two_profiles(path: &Path, store: &SpyStore, fs: &MockFs) -> Settings {
    let mut s = Settings::default();
    s.profiles.push(profile("office", Some(OLD_OFFICE)));
    s.profiles.push(profile("home", Some(OLD_HOME)));
    s.active_profile = Some("office".into());
    s.save_with(path, store, &[], fs).unwrap();
    store.clear_log();
    fs.reset_rename_counts();
    s
}

/// Два успешных сохранения в подменной ФС: у текущего файла и прежней
/// валидной резервной копии заведомо разное содержимое.
fn seed_mock_with_distinct_backup(path: &Path, store: &SpyStore, fs: &MockFs) -> Settings {
    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OLD_OFFICE)));
    v1.profiles.push(profile("home", Some(OLD_HOME)));
    v1.active_profile = Some("office".into());
    v1.save_with(path, store, &[], fs).unwrap();
    let mut v2 = v1.clone();
    v2.listen = "127.0.0.1:19092".parse().unwrap();
    v2.save_with(path, store, &[], fs).unwrap();
    store.clear_log();
    fs.reset_rename_counts();
    v2
}

/// Реальная файловая система, имитирующая остановку процесса в выбранной
/// точке сохранения без выполнения оставшихся шагов и отката.
struct StopFs {
    path: PathBuf,
    stop_before_replace: bool,
    stop_before_marker_clear: bool,
}

impl StopFs {
    fn before_replace(path: &Path) -> Self {
        Self { path: path.to_path_buf(), stop_before_replace: true, stop_before_marker_clear: false }
    }

    fn before_marker_clear(path: &Path) -> Self {
        Self { path: path.to_path_buf(), stop_before_replace: false, stop_before_marker_clear: true }
    }
}

impl SettingsFs for StopFs {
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
        if self.stop_before_replace && to == self.path {
            panic!("simulated process stop before settings replace");
        }
        RealFs.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        RealFs.sync_dir(dir)
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        if self.stop_before_marker_clear && path == pending_path(&self.path) {
            panic!("simulated process stop before pending marker clear");
        }
        RealFs.remove_file(path)
    }
}

fn crash_save(path: &Path, store: &SpyStore, settings: &Settings, fs: &StopFs) {
    let stopped = catch_unwind(AssertUnwindSafe(|| settings.save_with(path, store, &[], fs)));
    assert!(stopped.is_err(), "имитация остановки должна прервать сохранение");
}

fn assert_pending_paths_reported(msg: &str, path: &Path) {
    let render = |p: PathBuf| p.display().to_string();
    for (label, candidate) in [
        ("маркер", pending_path(path)),
        ("резервная копия", backup_path(path)),
        ("копия повреждённого файла", corrupt_backup_path(path)),
    ] {
        let shown = render(candidate);
        assert!(msg.contains(&shown), "в сообщении нет пути ({label} {shown}): {msg}");
    }
}

fn assert_no_secrets_in_dir(dir: &Path, context: &str) {
    let mut files = Vec::new();
    all_files(dir, &mut files);
    for f in files {
        let bytes = fs::read(&f).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert_no_secrets_in_text(&text, &format!("{context}: файл {}", f.display()));
    }
}

fn seed_real_two_profiles_with_backup(path: &Path, store: &SpyStore) -> Settings {
    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OLD_OFFICE)));
    v1.profiles.push(profile("home", Some(OLD_HOME)));
    v1.active_profile = Some("office".into());
    v1.save(path, store, &[]).unwrap();
    assert!(!pending_path(path).exists(), "успешное сохранение должно снять маркер");

    let mut v2 = v1.clone();
    v2.listen = "127.0.0.1:19092".parse().unwrap();
    v2.save(path, store, &[]).unwrap();
    assert!(!pending_path(path).exists(), "сохранение без смены секретов не оставляет маркер");
    store.clear_log();
    v2
}

fn write_pending_marker(path: &Path, keys: &[&str]) {
    let list = keys.iter().map(|key| format!("\"{key}\"")).collect::<Vec<_>>().join(", ");
    fs::write(pending_path(path), format!("version = 1\nsecret_keys = [{list}]\n")).unwrap();
}

/// Содержимое всех файлов каталога (для проверки отсутствия любых записей).
fn dir_snapshot(dir: &Path) -> HashMap<PathBuf, Vec<u8>> {
    let mut files = Vec::new();
    all_files(dir, &mut files);
    files
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

/// Имитирует сбой сохранения после добавления профиля `guest`: маркер
/// называет ключ нового профиля, которого ещё нет в резервной копии.
/// В хранилище дополнительно лежат секреты, не относящиеся к профилям.
fn seed_crash_with_new_profile_and_unrelated_secrets(path: &Path, store: &SpyStore) -> Settings {
    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OLD_OFFICE)));
    v1.profiles.push(profile("home", Some(OLD_HOME)));
    v1.active_profile = Some("office".into());
    v1.save(path, store, &[]).unwrap();

    let mut v2 = v1.clone();
    v2.listen = "127.0.0.1:19092".parse().unwrap();
    v2.save(path, store, &[]).unwrap();

    store.set("OtherApp/account", FOREIGN_SECRET).unwrap();
    store.set("Bratsk/orphan", ORPHAN_SECRET).unwrap();

    let mut changed = v2.clone();
    changed.profiles.push(profile("guest", Some(NEW_GUEST)));
    store.clear_log();
    crash_save(path, store, &changed, &StopFs::before_replace(path));
    assert_eq!(store.value("Bratsk/guest").as_deref(), Some(NEW_GUEST));
    store.clear_log();
    v2
}

/// Список всех файлов в каталоге рекурсивно (для проверки утечек секретов).
fn all_files(dir: &Path, out: &mut Vec<PathBuf>) {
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

const ALL_SECRETS: [&str; 8] = [
    OLD_OFFICE,
    OLD_HOME,
    NEW_OFFICE,
    NEW_HOME,
    NEW_GUEST,
    FOREIGN_SECRET,
    ORPHAN_SECRET,
    STALE_CORRUPT_SECRET,
];

fn assert_no_secrets_in_text(text: &str, place: &str) {
    for secret in ALL_SECRETS {
        assert!(!text.contains(secret), "секрет попал в {place}: {text}");
    }
}

fn assert_no_secrets_in_mock_files(fs: &MockFs, context: &str) {
    for (path, data) in fs.snapshot() {
        let text = String::from_utf8_lossy(&data);
        assert_no_secrets_in_text(&text, &format!("{context}: файл {}", path.display()));
    }
}

/// Ошибка загрузки либо ошибки чтения секретов должны быть видны пользователю.
fn recovery_error(settings: &Settings) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(err) = &settings.file_load_error {
        parts.push(err.clone());
    }
    for (profile, err) in &settings.secret_load_errors {
        parts.push(format!("профиль «{profile}»: {err}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn assert_recovery_path_reported(msg: &str, path: &Path, fs: &MockFs) {
    let mut candidates = vec![
        path.to_path_buf(),
        backup_path(path),
        corrupt_backup_path(path),
        path.with_extension("toml.tmp"),
    ];
    candidates.extend(fs.paths());
    let found = candidates.iter().any(|candidate| {
        let full = candidate.display().to_string();
        let name = file_label(candidate);
        !name.is_empty() && (msg.contains(&full) || msg.contains(&name))
    });
    assert!(found, "ошибка должна содержать явный путь восстановления: {msg}");
}

fn is_previous_two_profile_set(settings: &Settings) -> bool {
    if settings.active_profile.as_deref() != Some("office") || settings.profiles.len() != 2 {
        return false;
    }
    let office = settings.profiles.iter().find(|p| p.name == "office");
    let home = settings.profiles.iter().find(|p| p.name == "home");
    matches!(
        (office, home),
        (Some(office), Some(home))
            if office.host == "10.0.0.5"
                && office.port == 3128
                && office.username.as_deref() == Some("ivan")
                && office.password.as_deref() == Some(OLD_OFFICE)
                && home.host == "10.0.0.5"
                && home.port == 3128
                && home.username.as_deref() == Some("ivan")
                && home.password.as_deref() == Some(OLD_HOME)
    )
}

/// После остановки процесса загрузка обязана вернуть прежний согласованный
/// комплект либо видимую ошибку с путём восстановления. Автосохранение после
/// сбоя не должно молча закреплять смешанное состояние или затирать следы
/// восстановления.
fn check_crash_reload_and_autosave(
    path: &Path,
    store: &SpyStore,
    fs: &MockFs,
    previous_listen_port: u16,
    context: &str,
) -> Settings {
    assert_no_secrets_in_mock_files(fs, context);
    let reloaded = Settings::load_with(path, store, fs).unwrap();
    let reload_err = recovery_error(&reloaded);
    if let Some(err) = reload_err {
        assert_no_secrets_in_text(&err, &format!("{context}: сообщение о сбое"));
        assert_recovery_path_reported(&err, path, fs);

        let files_before = fs.snapshot();
        let secrets_before = store.snapshot();
        let mut autosave = reloaded.clone();
        autosave.listen = "127.0.0.1:19099".parse().unwrap();
        let save_err = autosave
            .save_with(path, store, &[], fs)
            .expect_err("после сбоя с видимой ошибкой автосохранение должно быть заблокировано");
        let save_msg = save_err.to_string();
        assert_no_secrets_in_text(&save_msg, &format!("{context}: ошибка автосохранения"));
        assert_eq!(
            fs.snapshot(),
            files_before,
            "{context}: автосохранение не должно менять файлы до явного восстановления"
        );
        assert_eq!(
            store.snapshot(),
            secrets_before,
            "{context}: автосохранение не должно менять секреты до явного восстановления"
        );
    } else {
        assert_eq!(
            reloaded.listen.port(),
            previous_listen_port,
            "{context}: перезапуск получил новую конфигурацию без явной ошибки; \
             profile_set_ok={}, error={:?}",
            is_previous_two_profile_set(&reloaded),
            reload_err
        );
        assert!(
            is_previous_two_profile_set(&reloaded),
            "{context}: после сбоя загружен смешанный комплект без предупреждения \
             (file_load_error={:?}, secret_load_errors={:?})",
            reloaded.file_load_error,
            reloaded.secret_load_errors
        );

        // Повторная загрузка должна быть стабильной и не зависеть от порядка вызовов.
        let second = Settings::load_with(path, store, fs).unwrap();
        assert!(recovery_error(&second).is_none(), "{context}: повторная загрузка дала ошибку");
        assert_eq!(second.listen, reloaded.listen, "{context}");
        assert!(is_previous_two_profile_set(&second), "{context}: повторная загрузка нестабильна");

        let mut autosave = reloaded.clone();
        autosave.listen = "127.0.0.1:19099".parse().unwrap();
        match autosave.save_with(path, store, &[], fs) {
            Ok(()) => {
                let after = Settings::load_with(path, store, fs).unwrap();
                assert!(recovery_error(&after).is_none(), "{context}: ошибка после автосохранения");
                assert_eq!(after.listen.port(), 19099, "{context}");
                assert!(
                    is_previous_two_profile_set(&after),
                    "{context}: автосохранение после сбоя смешало настройки и пароли"
                );
                assert_no_secrets_in_mock_files(fs, &format!("{context}: после автосохранения"));
            }
            Err(err) => {
                let msg = err.to_string();
                assert_no_secrets_in_text(&msg, &format!("{context}: отказ автосохранения"));
                let after = Settings::load_with(path, store, fs).unwrap();
                if let Some(err) = recovery_error(&after) {
                    assert_no_secrets_in_text(&err, &format!("{context}: ошибка после отказа"));
                    assert_recovery_path_reported(&err, path, fs);
                } else {
                    assert_eq!(after.listen.port(), previous_listen_port, "{context}");
                    assert!(is_previous_two_profile_set(&after), "{context}");
                }
                assert_no_secrets_in_mock_files(fs, &format!("{context}: после отказа автосохранения"));
            }
        }
    }
    reloaded
}

#[test]
fn corrupted_toml_is_not_overwritten_by_implicit_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let corrupt_marker = "SYNTHETIC-CORRUPT-MARKER-B06";
    let corrupt =
        format!("[[profiles]\nname = \"broken\"\nhost = \"10.0.0.1\"\npassword = \"{corrupt_marker}\"\n");
    fs::write(&path, corrupt.as_bytes()).unwrap();

    // Повреждённый TOML не роняет запуск, но даёт явную ошибку загрузки и не
    // меняет исходный файл. Текст ошибки не должен цитировать содержимое.
    let loaded = Settings::load(&path, &store).unwrap();
    let load_err =
        loaded.file_load_error.as_deref().expect("повреждённый TOML должен выставлять file_load_error");
    assert!(load_err.contains("ошибка разбора TOML"), "{load_err}");
    assert!(!load_err.contains(corrupt_marker), "секрет в ошибке загрузки: {load_err}");
    assert!(loaded.profiles.is_empty());
    assert_eq!(fs::read(&path).unwrap(), corrupt.as_bytes(), "загрузка не должна менять файл");

    // Запуск с настройками по умолчанию и последующее автосохранение
    // не должны затирать исходные повреждённые данные без явного действия.
    let loaded_err = loaded
        .save(&path, &store, &[])
        .expect_err("сохранение поверх повреждённого TOML должно требовать явного сброса/восстановления");
    let loaded_err = loaded_err.to_string();
    assert!(
        loaded_err.contains(&corrupt_backup_path(&path).display().to_string()),
        "ошибка должна указывать путь явного сброса: {loaded_err}"
    );
    assert!(!loaded_err.contains(corrupt_marker), "секрет в ошибке сохранения: {loaded_err}");
    assert_eq!(
        fs::read(&path).unwrap(),
        corrupt.as_bytes(),
        "исходный повреждённый файл должен остаться нетронутым"
    );

    // Даже «свежие» настройки по умолчанию не могут перезаписать файл,
    // который не удаётся разобрать для резервной копии.
    let default_err = Settings::default()
        .save(&path, &store, &[])
        .expect_err("нельзя перезаписывать нечитаемый файл настроек");
    assert!(!default_err.to_string().contains(corrupt_marker));
    assert_eq!(fs::read(&path).unwrap(), corrupt.as_bytes());
    assert!(!path.with_extension("toml.tmp").exists());
    assert!(!backup_path(&path).exists());
    assert!(store.sets().is_empty());
    assert!(store.deletes().is_empty());
}

#[test]
fn explicit_reset_preserves_corrupt_original_and_unblocks_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let corrupt = b"[[profiles]\nname = \"broken\"\nhost = \"10.0.0.1\"\n";
    fs::write(&path, corrupt).unwrap();

    let loaded = Settings::load(&path, &store).unwrap();
    assert!(loaded.file_load_error.is_some());
    loaded.save(&path, &store, &[]).unwrap_err();

    // Без явного действия файл на месте; сброс переносит оригинал, а не удаляет.
    let reset = Settings::reset_corrupt(&path).unwrap();
    assert_eq!(reset, Settings::default());
    assert!(!path.exists());
    assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), corrupt);

    store.clear_log();
    reset.save(&path, &store, &[]).unwrap();
    let reloaded = Settings::load(&path, &store).unwrap();
    assert!(reloaded.file_load_error.is_none());
    assert!(store.sets().is_empty());
    assert!(store.deletes().is_empty());
}

#[test]
fn explicit_restore_from_backup_recovers_previous_settings_without_leaking_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let marker = "SYNTHETIC-RESTORE-MARKER-B06";

    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(marker)));
    v1.active_profile = Some("office".into());
    v1.save(&path, &store, &[]).unwrap();

    // Второе сохранение создаёт резервную копию прежнего файла без пароля.
    let mut v2 = v1.clone();
    v2.listen = "127.0.0.1:19092".parse().unwrap();
    v2.profiles[0].host = "10.0.0.6".into();
    v2.save(&path, &store, &[]).unwrap();
    let bak_bytes = fs::read(backup_path(&path)).unwrap();
    assert!(!String::from_utf8_lossy(&bak_bytes).contains(marker), "пароль в резервной копии");
    assert!(!fs::read_to_string(&path).unwrap().contains(marker), "пароль в новом файле");

    let corrupted = b"this is not valid toml {{{{";
    fs::write(&path, corrupted).unwrap();
    assert!(Settings::load(&path, &store).unwrap().file_load_error.is_some());

    let restored = Settings::restore_backup(&path, &store).unwrap();
    assert_eq!(restored.listen.port(), 19091);
    assert_eq!(restored.profiles[0].host, "10.0.0.5");
    assert_eq!(restored.profiles[0].password.as_deref(), Some(marker), "пароль подтянут из хранилища");
    assert!(restored.file_load_error.is_none());
    assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), corrupted);
    assert!(!fs::read_to_string(&path).unwrap().contains(marker));
    assert!(!String::from_utf8_lossy(&fs::read(backup_path(&path)).unwrap()).contains(marker));

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.listen.port(), 19091);
    assert_eq!(reloaded.profiles[0].host, "10.0.0.5");
}

#[test]
fn restore_backup_failure_leaves_current_file_intact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let current = b"current corrupt bytes";
    let marker = "SYNTHETIC-BAD-BAK-MARKER-B06";
    fs::write(&path, current).unwrap();

    // Нет резервной копии.
    assert!(Settings::restore_backup(&path, &store).is_err());
    assert_eq!(fs::read(&path).unwrap(), current);
    assert!(!corrupt_backup_path(&path).exists());

    // Повреждённая резервная копия: текущий файл не должен пострадать,
    // текст ошибки не должен содержать секрет из резервной копии.
    fs::write(backup_path(&path), format!("[[profiles]\npassword = \"{marker}\"\n")).unwrap();
    let err = Settings::restore_backup(&path, &store).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("ошибка разбора TOML"), "{msg}");
    assert!(!msg.contains(marker), "секрет в ошибке восстановления: {msg}");
    assert_eq!(fs::read(&path).unwrap(), current);
    assert!(!corrupt_backup_path(&path).exists());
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
        store.gets().is_empty(),
        "неизменённые пароли не должны читаться из хранилища: {:?}",
        store.gets()
    );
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
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OLD_OFFICE));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME));
}

#[test]
fn only_changed_and_cleared_passwords_update_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);

    let mut s = Settings::load(&path, &store).unwrap();
    store.clear_log();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    s.profiles[1].password = Some(String::new()); // очистка пароля
    s.save(&path, &store, &[]).unwrap();

    let sets = store.sets();
    assert_eq!(sets.len(), 1, "должна быть запись только изменённого пароля: {sets:?}");
    assert_eq!(sets[0].0, "Bratsk/office");
    assert_eq!(sets[0].1, NEW_OFFICE);
    assert_eq!(store.deletes(), vec!["Bratsk/home".to_string()]);

    // После повторного запуска состояние согласовано.
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(NEW_OFFICE));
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
    s.profiles[0].password = Some(NEW_OFFICE.into());
    s.profiles[1].password = Some(NEW_HOME.into());
    // Ключи обходятся в лексикографическом порядке: home применяется первым,
    // office — вторым. Отказ office должен откатить уже записанный home.
    store.fail_set_value("Bratsk/office", NEW_OFFICE);

    assert!(s.save(&path, &store, &[]).is_err(), "отказ второго профиля должен быть ошибкой");

    // Первый профиль не должен остаться с новым паролем при провале второго.
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(OLD_HOME),
        "частично применённая запись первого профиля должна быть откачена"
    );
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    assert!(
        store.sets().iter().any(|(k, v)| k == "Bratsk/home" && v == NEW_HOME),
        "первый профиль должен был записаться до отказа: {:?}",
        store.sets()
    );
    assert!(
        store.sets().iter().any(|(k, v)| k == "Bratsk/home" && v == OLD_HOME),
        "откат должен вернуть прежний пароль первого профиля: {:?}",
        store.sets()
    );
    assert_eq!(fs::read(&path).unwrap(), before_file, "файл настроек не должен меняться при отказе");

    // После перезапуска — прежний рабочий комплект.
    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OLD_OFFICE));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME));
}

#[test]
fn failed_secret_write_with_failed_rollback_reports_backup_path_without_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let mut s = Settings::default();
    s.profiles.push(profile("office", Some(OLD_OFFICE)));
    s.profiles.push(profile("home", Some(OLD_HOME)));
    s.save(&path, &store, &[]).unwrap();
    let before_file = fs::read(&path).unwrap();

    let mut loaded = Settings::load(&path, &store).unwrap();
    loaded.profiles[0].password = Some(NEW_OFFICE.into());
    loaded.profiles[1].password = Some(NEW_HOME.into());
    store.clear_log();
    // home записывается первым и успешно; office — вторым и с отказом.
    // Откат home (возврат OLD_HOME) тоже терпит отказ.
    store.fail_set_value("Bratsk/office", NEW_OFFICE);
    store.fail_set_value("Bratsk/home", OLD_HOME);

    let err = loaded.save(&path, &store, &[]).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("неустранимая ошибка сохранения настроек"), "{msg}");
    assert!(msg.contains("откат выполнен не полностью"), "{msg}");
    assert!(
        msg.contains(&backup_path(&path).display().to_string()),
        "ошибка должна указывать путь резервной копии: {msg}"
    );
    assert!(!msg.contains(NEW_OFFICE), "секрет в ошибке: {msg}");
    assert!(!msg.contains(NEW_HOME), "секрет в ошибке: {msg}");
    assert!(!msg.contains(OLD_OFFICE), "секрет в ошибке: {msg}");
    assert!(!msg.contains(OLD_HOME), "секрет в ошибке: {msg}");
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(NEW_HOME),
        "неустранимый откат оставляет новый пароль первого профиля"
    );
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    assert_eq!(fs::read(&path).unwrap(), before_file);
    assert!(!path.with_extension("toml.tmp").exists());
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
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    assert_eq!(fs::read(&path).unwrap(), before_file);
}

#[test]
fn failed_second_password_delete_restores_first_deleted_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);
    let before_file = fs::read(&path).unwrap();

    let mut s = Settings::load(&path, &store).unwrap();
    store.clear_log();
    s.profiles[0].password = Some(String::new()); // office
    s.profiles[1].password = Some(String::new()); // home
                                                  // Удаляются home, затем office; отказ на втором должен восстановить первый.
    store.fail_delete("Bratsk/office");

    assert!(s.save(&path, &store, &[]).is_err());
    assert_eq!(store.deletes(), vec!["Bratsk/home".to_string(), "Bratsk/office".to_string()]);
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(OLD_HOME),
        "удалённый первым секрет должен быть восстановлен"
    );
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    assert_eq!(fs::read(&path).unwrap(), before_file);

    let reloaded = Settings::load(&path, &store).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OLD_OFFICE));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME));
}

#[test]
fn failed_file_replace_restores_changed_and_cleared_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);
    let mut s = Settings::load(&path, &store).unwrap();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    s.profiles[1].password = Some(String::new());

    // Замена файла путается каталогом с тем же именем на всех платформах.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("keep"), b"x").unwrap();

    assert!(s.save(&path, &store, &[]).is_err(), "замена файла должна завершиться ошибкой");
    assert_eq!(
        store.value("Bratsk/office").as_deref(),
        Some(OLD_OFFICE),
        "новый пароль должен быть откачен при отказе замены файла"
    );
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(OLD_HOME),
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
        Some(OLD_HOME),
        "секрет удалённого профиля нельзя стирать до успешного сохранения файла"
    );
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
}

#[test]
fn pending_marker_created_after_load_blocks_save_without_touching_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    save_two_profiles(&path, &store);
    let mut loaded = Settings::load(&path, &store).unwrap();
    assert!(loaded.file_load_error.is_none(), "{:?}", loaded.file_load_error);
    let before_file = fs::read(&path).unwrap();
    let before_secrets = store.snapshot();

    // Устаревшее состояние после загрузки: маркер незавершённого сохранения
    // появился внешне уже после того, как настройки были прочитаны.
    write_pending_marker(&path, &["Bratsk/office"]);
    let before_marker = fs::read(pending_path(&path)).unwrap();
    store.clear_log();

    loaded.listen = "127.0.0.1:19077".parse().unwrap();
    let err = loaded.save(&path, &store, &[]).unwrap_err().to_string();
    assert!(err.contains("незавершённое сохранение"), "{err}");
    assert!(err.contains(&pending_path(&path).display().to_string()), "{err}");
    assert_no_secrets_in_text(&err, "отказ сохранения по новому маркеру");
    assert!(store.gets().is_empty(), "хранилище не должно читаться: {:?}", store.gets());
    assert!(store.sets().is_empty(), "{:?}", store.sets());
    assert!(store.deletes().is_empty(), "{:?}", store.deletes());
    assert_eq!(store.snapshot(), before_secrets);
    assert_eq!(fs::read(&path).unwrap(), before_file, "файл настроек не должен меняться");
    assert_eq!(fs::read(pending_path(&path)).unwrap(), before_marker, "маркер не должен меняться");
    assert!(!path.with_extension("toml.tmp").exists());
}

#[test]
fn save_prepares_and_syncs_before_replace_and_touches_only_changed_secrets() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let store = SpyStore::default();
    let fs = MockFs::new();
    seed_mock_two_profiles(&path, &store, &fs);

    let mut s = Settings::load_with(&path, &store, &fs).unwrap();
    s.listen = "127.0.0.1:19098".parse().unwrap();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    fs.clear_ops();
    s.save_with(&path, &store, &[], &fs).unwrap();

    let ops = fs.ops();
    let pos = |label: &str| {
        ops.iter().position(|op| op == label).unwrap_or_else(|| panic!("нет операции {label}: {ops:?}"))
    };
    assert!(pos("write settings.toml.tmp") < pos("sync settings.toml.tmp"));

    // Резервная копия готовится через отдельный временный файл, который
    // синхронизируется и заменяет `.bak` атомарным `rename`.
    let bak_label = file_label(&backup_path(&path));
    let (bak_rename_idx, bak_tmp_label) = ops
        .iter()
        .enumerate()
        .find_map(|(idx, op)| {
            let (from, to) = op.strip_prefix("rename ")?.split_once(" -> ")?;
            (to == bak_label).then(|| (idx, from.to_string()))
        })
        .unwrap_or_else(|| panic!("резервная копия должна заменяться через rename: {ops:?}"));
    assert_ne!(bak_tmp_label, bak_label, "нельзя заменять .bak файлом с тем же именем");
    assert!(!ops.contains(&format!("write {bak_label}")), "нельзя перезаписывать .bak напрямую: {ops:?}");
    let bak_tmp_write = pos(&format!("write {bak_tmp_label}"));
    let bak_tmp_sync = pos(&format!("sync {bak_tmp_label}"));
    assert!(bak_tmp_write < bak_tmp_sync, "временная копия должна синхронизироваться: {ops:?}");
    assert!(bak_tmp_sync < bak_rename_idx, "rename .bak должен идти после sync: {ops:?}");
    assert!(
        pos("sync settings.toml.tmp") < pos("rename settings.toml.tmp -> settings.toml"),
        "временный файл настроек должен синхронизироваться до замены: {ops:?}"
    );
    assert!(
        bak_rename_idx < pos("rename settings.toml.tmp -> settings.toml"),
        "резервная копия должна быть готова до замены настроек: {ops:?}"
    );
    let last_sync_dir =
        ops.iter().rposition(|op| op == "sync_dir virtual").expect("sync_dir после замены настроек");
    assert!(
        pos("rename settings.toml.tmp -> settings.toml") < last_sync_dir,
        "каталог должен синхронизироваться после замены: {ops:?}"
    );
    assert!(!fs.has_file(&path.with_extension("toml.tmp")));
    let mut paths = fs.paths();
    paths.sort();
    let mut expected_paths = vec![path.clone(), backup_path(&path)];
    expected_paths.sort();
    assert_eq!(paths, expected_paths, "после успешного сохранения не должно оставаться временных файлов");

    assert_eq!(store.sets(), vec![("Bratsk/office".to_string(), NEW_OFFICE.to_string())]);
    assert!(store.deletes().is_empty());
    assert_eq!(
        store.gets(),
        vec!["Bratsk/office".to_string()],
        "изменённый профиль проверяется, неизменённый home не читается"
    );

    let reloaded = Settings::load_with(&path, &store, &fs).unwrap();
    assert_eq!(reloaded.listen.port(), 19098);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(NEW_OFFICE));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME));

    let bak = fs.file(&backup_path(&path)).expect("резервная копия должна быть создана");
    let bak_text = String::from_utf8_lossy(&bak);
    assert!(!bak_text.contains(NEW_OFFICE));
    assert!(!bak_text.contains(OLD_OFFICE));
    assert!(!bak_text.contains(OLD_HOME));
    for data in fs.all_file_contents() {
        let text = String::from_utf8_lossy(&data);
        assert!(!text.contains(NEW_OFFICE), "секрет попал в файл подменной ФС: {text}");
    }
}

#[test]
fn write_and_fsync_failures_keep_previous_file_and_secrets() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let tmp = path.with_extension("toml.tmp");

    for case in ["write_tmp", "sync_tmp", "write_bak", "sync_bak"] {
        let store = SpyStore::default();
        let fs = MockFs::new();
        seed_mock_two_profiles(&path, &store, &fs);
        let before_file = fs.file(&path).unwrap();
        match case {
            "write_tmp" => fs.fail_write(&tmp),
            "sync_tmp" => fs.fail_sync_file(&tmp),
            "write_bak" => fs.fail_write_containing("bak"),
            "sync_bak" => fs.fail_sync_file_containing("bak"),
            _ => unreachable!(),
        }

        let mut s = Settings::load_with(&path, &store, &fs).unwrap();
        s.listen = "127.0.0.1:19097".parse().unwrap();
        s.profiles[0].password = Some(NEW_OFFICE.into());
        store.clear_log();

        let err = s.save_with(&path, &store, &[], &fs).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("не удалось подготовить"), "{case}: {msg}");
        assert!(msg.contains("прежние настройки не изменены"), "{case}: {msg}");
        assert!(!msg.contains(NEW_OFFICE), "{case}: секрет в ошибке: {msg}");
        assert_eq!(fs.file(&path), Some(before_file), "{case}: файл изменён");
        assert_eq!(
            store.value("Bratsk/office").as_deref(),
            Some(OLD_OFFICE),
            "{case}: секреты не должны меняться до подготовки"
        );
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
        assert!(
            store.sets().is_empty(),
            "{case}: хранилище не должно трогаться при отказе подготовки: {:?}",
            store.sets()
        );
        assert!(!fs.has_file(&tmp), "{case}: временный файл должен быть удалён");
        for data in fs.all_file_contents() {
            let text = String::from_utf8_lossy(&data);
            assert!(!text.contains(NEW_OFFICE), "{case}: секрет попал в файл: {text}");
        }

        // После перезапуска — прежний рабочий комплект.
        let reloaded = Settings::load_with(&path, &store, &fs).unwrap();
        assert_eq!(reloaded.listen.port(), 18080, "{case}");
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OLD_OFFICE), "{case}");
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME), "{case}");
    }
}

#[test]
fn backup_is_replaced_through_synced_temp_file() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let store = SpyStore::default();
    let fs = MockFs::new();
    seed_mock_with_distinct_backup(&path, &store, &fs);

    let old_file = fs.file(&path).unwrap();
    let old_bak = fs.file(&backup_path(&path)).unwrap();
    assert!(String::from_utf8_lossy(&old_bak).contains("19091"));

    let mut s = Settings::load_with(&path, &store, &fs).unwrap();
    s.listen = "127.0.0.1:19093".parse().unwrap();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    fs.clear_ops();
    s.save_with(&path, &store, &[], &fs).unwrap();

    let ops = fs.ops();
    let bak_label = file_label(&backup_path(&path));
    let (rename_idx, temp_label) = ops
        .iter()
        .enumerate()
        .find_map(|(idx, op)| {
            let (from, to) = op.strip_prefix("rename ")?.split_once(" -> ")?;
            (to == bak_label).then(|| (idx, from.to_string()))
        })
        .unwrap_or_else(|| panic!("замена .bak должна выполняться через rename: {ops:?}"));
    assert_ne!(temp_label, bak_label);
    assert!(
        !ops.iter().any(|op| op == &format!("write {bak_label}")),
        "нельзя писать напрямую в .bak: {ops:?}"
    );
    let write_idx = ops
        .iter()
        .position(|op| op == &format!("write {temp_label}"))
        .unwrap_or_else(|| panic!("нет записи временной резервной копии {temp_label}: {ops:?}"));
    let sync_idx = ops
        .iter()
        .position(|op| op == &format!("sync {temp_label}"))
        .unwrap_or_else(|| panic!("нет sync временной резервной копии {temp_label}: {ops:?}"));
    assert!(write_idx < sync_idx, "{ops:?}");
    assert!(sync_idx < rename_idx, "rename .bak должен идти после sync: {ops:?}");
    assert!(
        ops.iter().skip(rename_idx + 1).any(|op| op == "sync_dir virtual"),
        "после замены .bak каталог должен синхронизироваться: {ops:?}"
    );
    assert_ne!(
        fs.file(&backup_path(&path)).unwrap(),
        old_bak,
        "резервная копия должна содержать уже прежние настройки v2"
    );
    assert_ne!(fs.file(&path).unwrap(), old_file);
}

#[test]
fn backup_prepare_failure_preserves_previous_backup_and_settings() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let tmp = path.with_extension("toml.tmp");
    let bak = backup_path(&path);

    for case in ["write_bak", "sync_bak", "rename_bak"] {
        let store = SpyStore::default();
        let fs = MockFs::new();
        seed_mock_with_distinct_backup(&path, &store, &fs);
        let old_file = fs.file(&path).unwrap();
        let old_bak = fs.file(&bak).expect("прежняя резервная копия должна существовать");
        assert!(String::from_utf8_lossy(&old_bak).contains("19091"));

        let mut s = Settings::load_with(&path, &store, &fs).unwrap();
        s.listen = "127.0.0.1:19093".parse().unwrap();
        s.profiles[0].password = Some(NEW_OFFICE.into());
        store.clear_log();
        fs.clear_ops();
        match case {
            "write_bak" => fs.fail_write_containing("bak"),
            "sync_bak" => fs.fail_sync_file_containing("bak"),
            "rename_bak" => fs.fail_rename_to_nth(&bak, 1),
            _ => unreachable!(),
        }

        let err = s
            .save_with(&path, &store, &[], &fs)
            .expect_err(&format!("{case}: отказ подготовки .bak должен быть ошибкой"));
        let msg = err.to_string();
        assert!(msg.contains("не удалось подготовить"), "{case}: {msg}");
        assert!(msg.contains("прежние настройки не изменены"), "{case}: {msg}");
        assert_no_secrets_in_text(&msg, &format!("{case}: ошибка подготовки"));

        assert_eq!(fs.file(&path), Some(old_file), "{case}: текущий файл настроек не должен меняться");
        assert_eq!(
            fs.file(&bak),
            Some(old_bak),
            "{case}: прежняя валидная резервная копия не должна уничтожаться"
        );
        assert!(
            store.sets().is_empty(),
            "{case}: хранилище не должно трогаться до подготовки: {:?}",
            store.sets()
        );
        assert!(store.deletes().is_empty(), "{case}: удалений секретов быть не должно");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE), "{case}");
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME), "{case}");
        assert!(!fs.has_file(&tmp), "{case}: временный файл настроек должен быть удалён");
        assert!(
            !fs.has_file(&pending_path(&path)),
            "{case}: маркер не должен остаться после отказа подготовки"
        );

        let mut paths = fs.paths();
        paths.sort();
        let mut expected = vec![path.clone(), bak.clone()];
        expected.sort();
        assert_eq!(paths, expected, "{case}: не должно оставаться временных файлов");
        assert_no_secrets_in_mock_files(&fs, case);

        let reloaded = Settings::load_with(&path, &store, &fs).unwrap();
        assert_eq!(reloaded.listen.port(), 19092, "{case}");
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OLD_OFFICE), "{case}");
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME), "{case}");
    }
}

#[cfg(unix)]
#[test]
fn corrupt_replacement_failure_on_unix_preserves_previous_corrupt() {
    for api in ["reset_corrupt", "restore_backup"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();
        seed_real_two_profiles_with_backup(&path, &store);
        let bak_before = fs::read(backup_path(&path)).unwrap();

        // На Unix rename каталога поверх существующего обычного файла `.corrupt`
        // завершается ошибкой. Старый код сначала удалял `.corrupt`, теряя его.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("keep"), b"x").unwrap();
        let previous_corrupt = b"SYNTHETIC-PREVIOUS-CORRUPT-B06";
        fs::write(corrupt_backup_path(&path), previous_corrupt).unwrap();
        let secrets_before = store.snapshot();
        store.clear_log();

        let result = match api {
            "reset_corrupt" => Settings::reset_corrupt(&path),
            "restore_backup" => Settings::restore_backup(&path, &store),
            _ => unreachable!(),
        };
        let err = result.expect_err(&format!("{api}: замена .corrupt должна завершиться ошибкой"));
        assert_no_secrets_in_text(&err.to_string(), &format!("{api}: ошибка замены .corrupt"));

        assert_eq!(
            fs::read(corrupt_backup_path(&path)).unwrap(),
            previous_corrupt,
            "{api}: прежний .corrupt должен сохраниться при отказе rename"
        );
        assert!(path.is_dir(), "{api}: исходный путь не должен исчезать");
        assert!(path.join("keep").is_file(), "{api}");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), bak_before, "{api}");
        assert_eq!(store.snapshot(), secrets_before, "{api}");
        assert!(store.sets().is_empty(), "{api}");
        assert!(store.deletes().is_empty(), "{api}");
    }
}

#[cfg(windows)]
#[test]
fn corrupt_replacement_failure_on_windows_preserves_previous_corrupt() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    for api in ["reset_corrupt", "restore_backup"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();
        seed_real_two_profiles_with_backup(&path, &store);
        let bak_before = fs::read(backup_path(&path)).unwrap();
        let file_before = fs::read(&path).unwrap();
        let previous_corrupt = b"SYNTHETIC-PREVIOUS-CORRUPT-B06";
        fs::write(corrupt_backup_path(&path), previous_corrupt).unwrap();

        // Открываем settings.toml без FILE_SHARE_DELETE: удалить старый
        // `.corrupt` можно, а rename заблокированного исходного файла — нет.
        let _lock = OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&path)
            .expect("открыть settings.toml для имитации блокировки");
        let secrets_before = store.snapshot();
        store.clear_log();

        let result = match api {
            "reset_corrupt" => Settings::reset_corrupt(&path),
            "restore_backup" => Settings::restore_backup(&path, &store),
            _ => unreachable!(),
        };
        let err = result.expect_err(&format!("{api}: заблокированный файл не должен заменяться"));
        assert_no_secrets_in_text(&err.to_string(), &format!("{api}: ошибка замены .corrupt"));

        assert_eq!(
            fs::read(corrupt_backup_path(&path)).unwrap(),
            previous_corrupt,
            "{api}: прежний .corrupt должен сохраниться при отказе rename"
        );
        assert_eq!(fs::read(&path).unwrap(), file_before, "{api}: файл настроек не должен меняться");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), bak_before, "{api}");
        assert_eq!(store.snapshot(), secrets_before, "{api}");
        assert!(store.sets().is_empty(), "{api}");
        assert!(store.deletes().is_empty(), "{api}");
    }
}

#[test]
fn stale_corrupt_does_not_confirm_pending_secret_keys() {
    for api in ["recover_pending", "restore_backup"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();
        seed_real_two_profiles_with_backup(&path, &store);

        let stale = "[[profiles]]\nname = \"legacy\"\nkind = \"socks5\"\nhost = \"10.0.0.7\"\nport = 1080\n";
        fs::write(corrupt_backup_path(&path), stale.as_bytes()).unwrap();
        store.set("Bratsk/legacy", STALE_CORRUPT_SECRET).unwrap();
        write_pending_marker(&path, &["Bratsk/legacy"]);
        assert!(!fs::read_to_string(&path).unwrap().contains("legacy"));
        assert!(!fs::read_to_string(backup_path(&path)).unwrap().contains("legacy"));

        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();
        store.clear_log();

        let result = match api {
            "recover_pending" => Settings::recover_pending(&path, &store),
            "restore_backup" => Settings::restore_backup(&path, &store),
            _ => unreachable!(),
        };
        let err =
            result.expect_err(&format!("{api}: устаревший .corrupt не должен подтверждать ключ маркера"));
        let msg = err.to_string();
        assert!(msg.contains("маркер"), "{api}: {msg}");
        assert!(msg.contains("не подтверждён"), "{api}: {msg}");
        assert_no_secrets_in_text(&msg, &format!("{api}: отказ по устаревшему .corrupt"));

        assert_eq!(
            store.value("Bratsk/legacy"),
            Some(STALE_CORRUPT_SECRET.to_string()),
            "{api}: пароль профиля из устаревшего .corrupt не должен удаляться"
        );
        assert_eq!(store.snapshot(), secrets_before, "{api}: при отказе хранилище не должно меняться");
        assert!(store.sets().is_empty(), "{api}");
        assert!(store.deletes().is_empty(), "{api}");
        assert_eq!(
            dir_snapshot(dir.path()),
            files_before,
            "{api}: при отказе файлы и маркер не должны меняться"
        );
        assert!(pending_path(&path).exists(), "{api}: маркер должен остаться");
        assert_no_secrets_in_dir(dir.path(), &format!("{api}: отказ по устаревшему .corrupt"));
    }
}

#[test]
fn recovery_fs_failure_before_secret_delete_preserves_secrets_and_marker() {
    for api in ["recover_pending", "restore_backup"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();
        let base = seed_real_two_profiles_with_backup(&path, &store);

        let mut changed = base.clone();
        changed.listen = "127.0.0.1:19094".parse().unwrap();
        changed.profiles[0].host = "10.0.0.99".into();
        changed.profiles[0].password = Some(NEW_OFFICE.into());
        store.clear_log();
        crash_save(&path, &store, &changed, &StopFs::before_replace(&path));
        assert!(pending_path(&path).exists());
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));

        // Каталог на месте временного файла заставляет запись восстановления
        // завершиться ошибкой до удаления маркера. Незавершённый временный
        // файл после остановки сохранения удаляем перед подменой на каталог.
        let tmp = path.with_extension("toml.tmp");
        let _ = fs::remove_file(&tmp);
        fs::create_dir(&tmp).unwrap();
        fs::write(tmp.join("blocker"), b"x").unwrap();
        let bak_before = fs::read(backup_path(&path)).unwrap();
        let secrets_before = store.snapshot();
        store.clear_log();

        let result = match api {
            "recover_pending" => Settings::recover_pending(&path, &store),
            "restore_backup" => Settings::restore_backup(&path, &store),
            _ => unreachable!(),
        };
        let err = result.expect_err(&format!("{api}: сбой записи временного файла должен быть ошибкой"));
        assert_no_secrets_in_text(&err.to_string(), &format!("{api}: ошибка восстановления"));
        assert!(
            store.deletes().is_empty(),
            "{api}: пароли нельзя удалять до успешной записи файла: {:?}",
            store.deletes()
        );
        assert!(store.sets().is_empty(), "{api}: восстановление не должно писать секреты");
        assert_eq!(store.snapshot(), secrets_before, "{api}: секреты должны сохраниться при сбое ФС");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE), "{api}");
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME), "{api}");
        assert!(pending_path(&path).exists(), "{api}: маркер должен остаться для повторной попытки");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), bak_before, "{api}");
        assert_no_secrets_in_dir(dir.path(), &format!("{api}: сбой ФС до удаления секретов"));

        // После устранения сбоя ФС повторное восстановление проходит штатно.
        fs::remove_dir_all(&tmp).unwrap();
        store.clear_log();
        let recovered = match api {
            "recover_pending" => Settings::recover_pending(&path, &store).unwrap(),
            "restore_backup" => Settings::restore_backup(&path, &store).unwrap(),
            _ => unreachable!(),
        };
        assert!(recovered.file_load_error.is_none(), "{api}: {:?}", recovered.file_load_error);
        assert!(recovered.secret_load_errors.is_empty(), "{api}: {:?}", recovered.secret_load_errors);
        assert_eq!(recovered.listen.port(), 19092, "{api}");
        let office = recovered.profiles.iter().find(|p| p.name == "office").unwrap();
        let home = recovered.profiles.iter().find(|p| p.name == "home").unwrap();
        assert_eq!(office.password, None, "{api}");
        assert_eq!(home.password.as_deref(), Some(OLD_HOME), "{api}");
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()], "{api}");
        assert!(store.sets().is_empty(), "{api}");
        assert!(!pending_path(&path).exists(), "{api}");
        assert_no_secrets_in_dir(dir.path(), &format!("{api}: после повторного восстановления"));
    }
}

#[test]
fn failed_file_replace_with_mock_fs_rolls_back_secrets_and_cleans_temp() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let tmp = path.with_extension("toml.tmp");
    let store = SpyStore::default();
    let fs = MockFs::new();
    seed_mock_two_profiles(&path, &store, &fs);
    let before = fs.file(&path).unwrap();

    let mut s = Settings::load_with(&path, &store, &fs).unwrap();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    s.profiles[1].password = Some(String::new());
    store.clear_log();
    fs.reset_rename_counts();
    fs.fail_rename_to_nth(&path, 1);

    let err = s.save_with(&path, &store, &[], &fs).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("заменить файл"), "{msg}");
    assert!(msg.contains("восстановлены"), "{msg}");
    assert!(!msg.contains(NEW_OFFICE), "секрет в ошибке: {msg}");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
    assert_eq!(fs.file(&path), Some(before));
    assert!(!fs.has_file(&tmp));
    for data in fs.all_file_contents() {
        assert!(!String::from_utf8_lossy(&data).contains(NEW_OFFICE), "секрет попал в файл подменной ФС");
    }

    let reloaded = Settings::load_with(&path, &store, &fs).unwrap();
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OLD_OFFICE));
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME));
}

#[test]
fn failed_dir_sync_after_replace_rolls_back_file_and_secrets() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let tmp = path.with_extension("toml.tmp");
    let store = SpyStore::default();
    let fs = MockFs::new();
    seed_mock_two_profiles(&path, &store, &fs);
    let before = fs.file(&path).unwrap();

    let mut s = Settings::load_with(&path, &store, &fs).unwrap();
    s.listen = "127.0.0.1:19096".parse().unwrap();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    fs.reset_rename_counts();
    fs.fail_sync_dir_after_rename_to(&path);

    let err = s.save_with(&path, &store, &[], &fs).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("синхронизировать каталог"), "{msg}");
    assert!(msg.contains("восстановлены"), "{msg}");
    assert!(!msg.contains("неустранимая"), "{msg}");
    assert!(!msg.contains(NEW_OFFICE), "секрет в ошибке: {msg}");
    assert_eq!(fs.file(&path), Some(before), "файл должен быть восстановлен");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
    assert!(!fs.has_file(&tmp));

    let reloaded = Settings::load_with(&path, &store, &fs).unwrap();
    assert_eq!(reloaded.listen.port(), 18080);
    assert_eq!(reloaded.profiles[0].password.as_deref(), Some(OLD_OFFICE));
}

#[test]
fn failed_rollback_reports_irrecoverable_error_and_backup_path() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let tmp = path.with_extension("toml.tmp");
    let store = SpyStore::default();
    let fs = MockFs::new();
    seed_mock_two_profiles(&path, &store, &fs);

    let mut s = Settings::load_with(&path, &store, &fs).unwrap();
    s.listen = "127.0.0.1:19095".parse().unwrap();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    fs.reset_rename_counts();
    // Первая замена проходит, синхронизация каталога падает, откат начинает
    // вторую замену — и она тоже падает.
    fs.fail_sync_dir_after_rename_to(&path);
    fs.fail_rename_to_nth(&path, 2);

    let err = s.save_with(&path, &store, &[], &fs).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("неустранимая ошибка сохранения настроек"), "{msg}");
    assert!(msg.contains("откат выполнен не полностью"), "{msg}");
    assert!(
        msg.contains(&backup_path(&path).display().to_string()),
        "ошибка должна указывать путь резервной копии: {msg}"
    );
    assert!(msg.contains("пароли в резервную копию не записываются"), "{msg}");
    assert!(!msg.contains(NEW_OFFICE), "секрет в ошибке: {msg}");
    assert!(!msg.contains(OLD_OFFICE), "секрет в ошибке: {msg}");
    // Пароли откатываются, файл остаётся новым из-за отказа откатной замены.
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    let current = fs.file(&path).unwrap();
    assert!(
        String::from_utf8_lossy(&current).contains("19095"),
        "после отказа отката на диске остаётся новый файл"
    );
    let bak = fs.file(&backup_path(&path)).expect("резервная копия должна существовать");
    let bak_text = String::from_utf8_lossy(&bak);
    assert!(bak_text.contains("18080"), "в резервной копии прежние настройки");
    assert!(!bak_text.contains(NEW_OFFICE));
    assert!(!fs.has_file(&tmp));
}

#[test]
fn stop_between_password_change_and_file_replace_preserves_previous_set_or_exposes_recovery() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let tmp = path.with_extension("toml.tmp");
    let store = SpyStore::default();
    let fs = MockFs::new();
    seed_mock_two_profiles(&path, &store, &fs);
    let old_file = fs.file(&path).unwrap();

    let mut s = Settings::load_with(&path, &store, &fs).unwrap();
    s.profiles[0].host = "10.0.0.99".into();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    s.listen = "127.0.0.1:19094".parse().unwrap();
    store.clear_log();
    fs.reset_rename_counts();
    fs.panic_on_rename_to(&path);

    // Остановка процесса непосредственно перед заменой файла: разворачивание
    // не выполняется, поэтому откат из save_with не успевает сработать.
    let stopped = catch_unwind(AssertUnwindSafe(|| s.save_with(&path, &store, &[], &fs)));
    assert!(stopped.is_err(), "имитация остановки должна прервать сохранение");
    assert_eq!(fs.file(&path), Some(old_file), "на диске остался прежний файл");
    assert_eq!(
        store.value("Bratsk/office").as_deref(),
        Some(NEW_OFFICE),
        "новый пароль уже записан в хранилище до замены файла"
    );
    let tmp_bytes = fs.file(&tmp).expect("незавершённый временный файл");
    assert!(!String::from_utf8_lossy(&tmp_bytes).contains(NEW_OFFICE));

    // Повторный запуск приложения.
    let reloaded = Settings::load_with(&path, &store, &fs).unwrap();
    let office = reloaded.profiles.iter().find(|p| p.name == "office").expect("профиль office");
    let previous_preserved = office.host == "10.0.0.5" && office.password.as_deref() == Some(OLD_OFFICE);
    let explicit_recovery = reloaded.file_load_error.is_some() || !reloaded.secret_load_errors.is_empty();
    assert!(
        previous_preserved || explicit_recovery,
        "после остановки между сменой пароля и заменой файла перезапуск получил старую \
         конфигурацию с новым паролем (host={}, password={:?}, listen={}); \
         ни прежний комплект, ни явный путь восстановления не предоставлены \
         (file_load_error={:?}, secret_load_errors={:?})",
        office.host,
        office.password,
        reloaded.listen,
        reloaded.file_load_error,
        reloaded.secret_load_errors
    );
}

#[test]
fn stop_between_multiple_password_updates_preserves_previous_set_or_exposes_recovery() {
    let path = PathBuf::from("virtual").join("settings.toml");
    let store = SpyStore::default();
    let fs = MockFs::new();
    seed_mock_two_profiles(&path, &store, &fs);

    let mut s = Settings::load_with(&path, &store, &fs).unwrap();
    s.listen = "127.0.0.1:19094".parse().unwrap();
    s.profiles[0].host = "10.0.0.99".into();
    s.profiles[1].host = "10.0.0.98".into();
    s.profiles[0].password = Some(NEW_OFFICE.into());
    s.profiles[1].password = Some(NEW_HOME.into());
    store.clear_log();
    fs.reset_rename_counts();
    // Первый пароль успевает записаться, второй процесс уже не записывает.
    store.stop_set_at(2);

    let stopped = catch_unwind(AssertUnwindSafe(|| s.save_with(&path, &store, &[], &fs)));
    assert!(stopped.is_err(), "имитация остановки должна прервать сохранение");
    let office_new = store.value("Bratsk/office").as_deref() == Some(NEW_OFFICE);
    let home_new = store.value("Bratsk/home").as_deref() == Some(NEW_HOME);
    assert!(
        office_new ^ home_new,
        "остановка должна застать частичное обновление двух паролей: office_new={office_new}, home_new={home_new}"
    );

    check_crash_reload_and_autosave(&path, &store, &fs, 18080, "частичное обновление нескольких паролей");
}

#[test]
fn stop_between_multiple_password_deletes_preserves_previous_set_or_exposes_recovery() {
    for stop_at in [1usize, 2] {
        let path = PathBuf::from("virtual").join("settings.toml");
        let store = SpyStore::default();
        let fs = MockFs::new();
        seed_mock_two_profiles(&path, &store, &fs);

        let mut s = Settings::load_with(&path, &store, &fs).unwrap();
        s.listen = "127.0.0.1:19094".parse().unwrap();
        s.profiles[0].host = "10.0.0.99".into();
        s.profiles[1].host = "10.0.0.98".into();
        s.profiles[0].password = Some(String::new());
        s.profiles[1].password = Some(String::new());
        store.clear_log();
        fs.reset_rename_counts();
        // Остановка до первого либо между первым и вторым удалением паролей.
        store.stop_delete_at(stop_at);

        let stopped = catch_unwind(AssertUnwindSafe(|| s.save_with(&path, &store, &[], &fs)));
        assert!(stopped.is_err(), "остановка на удалении {stop_at} должна прервать сохранение");
        let deleted =
            ["Bratsk/office", "Bratsk/home"].iter().filter(|key| store.value(key).is_none()).count();
        assert_eq!(
            deleted,
            stop_at - 1,
            "остановка на удалении {stop_at} должна застать частичное удаление паролей"
        );

        check_crash_reload_and_autosave(
            &path,
            &store,
            &fs,
            18080,
            &format!("частичное удаление нескольких паролей, остановка {stop_at}"),
        );
    }
}

#[test]
fn manual_password_is_migrated_and_never_written_to_backup_or_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let marker = "SYNTHETIC-MANUAL-MARKER-B06";
    fs::write(
        &path,
        format!(
            "[[profiles]]\nname = \"legacy\"\nkind = \"socks5\"\nhost = \"h\"\nport = 1080\npassword = \"{marker}\"\n"
        ),
    )
    .unwrap();

    let mut s = Settings::load(&path, &store).unwrap();
    assert_eq!(s.profiles[0].password.as_deref(), Some(marker));
    s.listen = "127.0.0.1:19093".parse().unwrap();
    s.save(&path, &store, &[]).unwrap();

    assert_eq!(store.value("Bratsk/legacy").as_deref(), Some(marker));
    let new_text = fs::read_to_string(&path).unwrap();
    assert!(!new_text.contains(marker), "пароль в новом settings.toml:\n{new_text}");
    let bak = fs::read(backup_path(&path)).unwrap();
    assert!(!String::from_utf8_lossy(&bak).contains(marker), "пароль в резервной копии");
    assert!(!path.with_extension("toml.tmp").exists());

    let mut files = Vec::new();
    all_files(dir.path(), &mut files);
    for f in files {
        let bytes = fs::read(&f).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(marker), "пароль попал в файл {}: {text}", f.display());
    }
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

#[test]
fn failed_load_blocks_save_and_errors_do_not_leak_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let marker = "SYNTHETIC-LOAD-FAIL-MARKER-B06";
    save_two_profiles(&path, &store);
    let before = fs::read(&path).unwrap();

    store.fail_get("Bratsk/office");
    let mut loaded = Settings::load(&path, &store).unwrap();
    assert!(loaded.secret_load_errors.contains_key("office"));
    loaded.profiles.clear();
    let err = loaded.save(&path, &store, &["office".into()]).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("Не все пароли удалось загрузить"), "{msg}");
    assert!(!msg.contains(marker), "секрет в ошибке: {msg}");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
    assert!(store.sets().is_empty());
    assert!(store.deletes().is_empty());
}

#[test]
fn secrets_never_appear_in_log_buffer() {
    use tracing_subscriber::prelude::*;

    let marker = "SYNTHETIC-LOG-MARKER-B06";
    let log = LogBuffer::new(100);
    let subscriber = tracing_subscriber::registry().with(log.layer());
    tracing::subscriber::with_default(subscriber, || {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();

        // Предупреждение о непостоянном хранилище не должно содержать пароль.
        let memory = bratsk_app::secrets::MemoryStore::default();
        let mut s = Settings::default();
        s.profiles.push(profile("office", Some(marker)));
        s.save(&path, &memory, &[]).unwrap();

        // Предупреждение о повреждённом файле не должно цитировать строку.
        fs::write(&path, format!("[[profiles]\nname = \"office\"\npassword = \"{marker}\"\n")).unwrap();
        let loaded = Settings::load(&path, &store).unwrap();
        assert!(loaded.file_load_error.is_some());

        // Ошибка чтения секрета логируется по имени профиля, без секрета.
        let mut saved = Settings::default();
        saved.profiles.push(profile("office", Some(marker)));
        let valid_path = dir.path().join("valid.toml");
        let memory = bratsk_app::secrets::MemoryStore::default();
        saved.save(&valid_path, &memory, &[]).unwrap();
        let failing = SpyStore::default();
        failing.fail_get("Bratsk/office");
        let loaded = Settings::load(&valid_path, &failing).unwrap();
        assert!(loaded.secret_load_errors.contains_key("office"));
    });

    let lines = log.since(0);
    assert!(!lines.is_empty(), "ожидались события журнала от Settings");
    for line in &lines {
        assert!(!line.message.contains(marker), "секрет попал в журнал: {}", line.message);
    }
}

#[test]
fn pending_marker_failure_during_prepare_leaves_secrets_and_files_untouched() {
    for case in ["write_marker", "sync_marker", "rename_marker"] {
        let path = PathBuf::from("virtual").join("settings.toml");
        let tmp = path.with_extension("toml.tmp");
        let marker = pending_path(&path);
        let marker_tmp = path.with_extension("toml.pending.tmp");
        let bak = backup_path(&path);
        let bak_tmp = path.with_extension("toml.bak.tmp");
        let store = SpyStore::default();
        let fs = MockFs::new();
        seed_mock_two_profiles(&path, &store, &fs);
        let before_file = fs.file(&path).unwrap();
        let before_bak = fs.file(&bak);

        let mut s = Settings::load_with(&path, &store, &fs).unwrap();
        s.listen = "127.0.0.1:19094".parse().unwrap();
        s.profiles[0].password = Some(NEW_OFFICE.into());
        store.clear_log();
        match case {
            "write_marker" => fs.fail_write(&marker_tmp),
            "sync_marker" => fs.fail_sync_file(&marker_tmp),
            "rename_marker" => fs.fail_rename_to_nth(&marker, 1),
            _ => unreachable!(),
        }

        let err = s.save_with(&path, &store, &[], &fs).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("не удалось подготовить"), "{case}: {msg}");
        assert!(msg.contains("прежние настройки не изменены"), "{case}: {msg}");
        assert_no_secrets_in_text(&msg, &format!("{case}: ошибка подготовки"));
        assert_eq!(fs.file(&path), Some(before_file.clone()), "{case}: текущий файл изменён");
        if let Some(bak) = &before_bak {
            assert_eq!(
                fs.file(&backup_path(&path)),
                Some(bak.clone()),
                "{case}: прежняя резервная копия не должна повреждаться"
            );
        } else if let Some(bak) = fs.file(&backup_path(&path)) {
            assert_eq!(bak, before_file, "{case}: новая копия должна соответствовать прежнему файлу");
            assert!(!String::from_utf8_lossy(&bak).contains(NEW_OFFICE), "{case}: секрет в резервной копии");
        }
        assert!(!fs.has_file(&tmp), "{case}: временный файл должен быть удалён");
        assert!(!fs.has_file(&marker_tmp), "{case}: временный маркер должен быть удалён");
        assert!(!fs.has_file(&bak_tmp), "{case}: временная резервная копия должна быть удалена");
        assert!(!fs.has_file(&marker), "{case}: недописанный маркер должен быть удалён");
        for leftover in fs.paths() {
            assert!(
                leftover == path || leftover == bak,
                "{case}: после отказа подготовки остался лишний файл {}",
                leftover.display()
            );
        }
        assert!(
            store.sets().is_empty(),
            "{case}: секреты нельзя менять до долговечного маркера: {:?}",
            store.sets()
        );
        assert!(store.deletes().is_empty(), "{case}: удалений секретов быть не должно");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE), "{case}");
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME), "{case}");
        assert_no_secrets_in_mock_files(&fs, case);
    }
}

#[test]
fn pending_marker_blocks_load_and_autosave_and_keeps_secrets_intact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let tmp = path.with_extension("toml.tmp");
    let store = SpyStore::default();

    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OLD_OFFICE)));
    v1.profiles.push(profile("home", Some(OLD_HOME)));
    v1.active_profile = Some("office".into());
    v1.save(&path, &store, &[]).unwrap();
    assert!(!pending_path(&path).exists(), "успешное сохранение должно снять маркер");
    let old_file = fs::read(&path).unwrap();

    let mut changed = v1.clone();
    changed.listen = "127.0.0.1:19092".parse().unwrap();
    changed.profiles[0].host = "10.0.0.99".into();
    changed.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    crash_save(&path, &store, &changed, &StopFs::before_replace(&path));

    assert_eq!(fs::read(&path).unwrap(), old_file, "до замены файла на диске прежние настройки");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));

    let marker_text = fs::read_to_string(pending_path(&path)).unwrap();
    assert!(marker_text.contains("version = 1"), "{marker_text}");
    assert!(marker_text.contains("Bratsk/office"), "маркер должен назвать затронутый ключ: {marker_text}");
    assert!(
        !marker_text.contains("Bratsk/home"),
        "неизменённый профиль не должен попадать в маркер: {marker_text}"
    );
    assert_no_secrets_in_text(&marker_text, "маркер незавершённого сохранения");
    assert_no_secrets_in_dir(dir.path(), "после остановки перед заменой файла");

    store.clear_log();
    let loaded = Settings::load(&path, &store).unwrap();
    assert!(
        store.deletes().is_empty(),
        "обычная загрузка с маркером не должна удалять пароли: {:?}",
        store.deletes()
    );
    assert!(store.sets().is_empty(), "загрузка не должна менять пароли: {:?}", store.sets());
    let secrets_before = store.snapshot();
    assert_eq!(secrets_before.get("Bratsk/office").map(String::as_str), Some(NEW_OFFICE));
    assert_eq!(secrets_before.get("Bratsk/home").map(String::as_str), Some(OLD_HOME));

    let load_err = loaded
        .file_load_error
        .as_deref()
        .expect("маркер незавершённого сохранения должен выставлять ошибку загрузки");
    assert!(load_err.contains("незавершён"), "{load_err}");
    assert_pending_paths_reported(load_err, &path);
    assert_no_secrets_in_text(load_err, "ошибка загрузки с маркером");
    assert_eq!(loaded.profiles.len(), 2);
    let office = loaded.profiles.iter().find(|p| p.name == "office").unwrap();
    let home = loaded.profiles.iter().find(|p| p.name == "home").unwrap();
    assert_eq!(office.password, None, "затронутый пароль не подставляется до явного восстановления");
    assert_eq!(home.password.as_deref(), Some(OLD_HOME), "неизменённый пароль загружается как прежде");
    for name in ["office", "home"] {
        assert!(
            loaded.secret_load_errors.contains_key(name),
            "запуск и сохранение должны быть заблокированы для профиля {name}: {:?}",
            loaded.secret_load_errors
        );
    }
    let error_text = recovery_error(&loaded).unwrap();
    assert_pending_paths_reported(&error_text, &path);
    assert_no_secrets_in_text(&error_text, "ошибки загрузки с маркером");

    let snapshot_file = fs::read(&path).unwrap();
    let snapshot_bak = fs::read(backup_path(&path)).unwrap();
    let snapshot_marker = fs::read(pending_path(&path)).unwrap();
    let snapshot_tmp = fs::read(&tmp).unwrap();

    for (label, mut candidate) in [("loaded", loaded.clone()), ("fresh", Settings::default())] {
        candidate.listen = "127.0.0.1:19093".parse().unwrap();
        store.clear_log();
        let err = candidate.save(&path, &store, &[]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("незавершён"), "{label}: {msg}");
        assert_pending_paths_reported(&msg, &path);
        assert_no_secrets_in_text(&msg, &format!("{label}: отказ автосохранения"));
        assert_eq!(fs::read(&path).unwrap(), snapshot_file, "{label}: файл настроек изменён");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), snapshot_bak, "{label}: копия изменена");
        assert_eq!(fs::read(pending_path(&path)).unwrap(), snapshot_marker, "{label}: маркер изменён");
        assert_eq!(fs::read(&tmp).unwrap(), snapshot_tmp, "{label}: временный файл изменён");
        assert_eq!(store.snapshot(), secrets_before, "{label}: хранилище секретов изменено");
        assert!(store.sets().is_empty(), "{label}: не должно быть записи секретов");
        assert!(
            store.deletes().is_empty(),
            "{label}: недопустимо неявное удаление паролей при автосохранении"
        );
    }
    assert_no_secrets_in_dir(dir.path(), "после заблокированного автосохранения");
}

#[test]
fn recover_pending_restores_backup_and_deletes_only_affected_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let base = seed_real_two_profiles_with_backup(&path, &store);

    let mut changed = base.clone();
    changed.listen = "127.0.0.1:19094".parse().unwrap();
    changed.profiles[0].host = "10.0.0.99".into();
    changed.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    crash_save(&path, &store, &changed, &StopFs::before_marker_clear(&path));

    assert!(pending_path(&path).exists(), "маркер должен остаться после остановки");
    let current_before = fs::read(&path).unwrap();
    let backup_before = fs::read(backup_path(&path)).unwrap();
    assert!(String::from_utf8_lossy(&current_before).contains("19094"));
    assert!(String::from_utf8_lossy(&backup_before).contains("19092"));
    assert_no_secrets_in_dir(dir.path(), "после остановки перед снятием маркера");

    store.clear_log();
    let recovered = Settings::recover_pending(&path, &store).unwrap();
    assert!(recovered.file_load_error.is_none(), "{:?}", recovered.file_load_error);
    assert!(recovered.secret_load_errors.is_empty(), "{:?}", recovered.secret_load_errors);
    assert_eq!(recovered.listen.port(), 19092);
    let office = recovered.profiles.iter().find(|p| p.name == "office").unwrap();
    let home = recovered.profiles.iter().find(|p| p.name == "home").unwrap();
    assert_eq!(office.host, "10.0.0.5");
    assert_eq!(office.password, None, "затронутый пароль удалён при явном восстановлении");
    assert_eq!(home.password.as_deref(), Some(OLD_HOME), "неизменённый пароль сохранён");

    assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
    assert!(store.sets().is_empty(), "восстановление не должно записывать пароли: {:?}", store.sets());
    assert_eq!(store.value("Bratsk/office"), None);
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
    assert!(!pending_path(&path).exists(), "маркер должен быть снят после восстановления");
    assert!(!path.with_extension("toml.tmp").exists());
    assert_eq!(fs::read(&path).unwrap(), backup_before);
    assert_eq!(
        fs::read(corrupt_backup_path(&path)).unwrap(),
        current_before,
        "прежний текущий файл должен быть сохранён в .corrupt"
    );
    assert_no_secrets_in_dir(dir.path(), "после явного восстановления");

    let mut after = recovered.clone();
    after.listen = "127.0.0.1:19095".parse().unwrap();
    after.save(&path, &store, &[]).unwrap();
    let reloaded = Settings::load(&path, &store).unwrap();
    assert!(reloaded.file_load_error.is_none());
    assert_eq!(reloaded.listen.port(), 19095);
    assert_eq!(reloaded.profiles[0].password, None);
    assert_eq!(reloaded.profiles[1].password.as_deref(), Some(OLD_HOME));
}

#[test]
fn repeated_recover_pending_after_partial_secret_delete_failure_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();

    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OLD_OFFICE)));
    v1.profiles.push(profile("home", Some(OLD_HOME)));
    v1.active_profile = Some("office".into());
    v1.save(&path, &store, &[]).unwrap();
    let old_file = fs::read(&path).unwrap();

    let mut changed = v1.clone();
    changed.listen = "127.0.0.1:19092".parse().unwrap();
    changed.profiles[0].password = Some(NEW_OFFICE.into());
    changed.profiles[1].password = Some(NEW_HOME.into());
    store.clear_log();
    crash_save(&path, &store, &changed, &StopFs::before_replace(&path));

    let marker_text = fs::read_to_string(pending_path(&path)).unwrap();
    assert!(marker_text.contains("Bratsk/home"), "{marker_text}");
    assert!(marker_text.contains("Bratsk/office"), "{marker_text}");
    assert_no_secrets_in_text(&marker_text, "маркер с двумя ключами");
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(NEW_HOME));
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));

    // Ключи в маркере отсортированы: home удаляется первым, office — вторым.
    store.fail_delete("Bratsk/office");
    store.clear_log();
    let err = Settings::recover_pending(&path, &store).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("не удалось удалить пароль"), "{msg}");
    assert!(msg.contains("office"), "ошибка должна называть профиль без пароля: {msg}");
    assert_no_secrets_in_text(&msg, "частичный отказ восстановления");
    assert!(pending_path(&path).exists(), "маркер должен остаться для повторной попытки");
    let current = fs::read(&path).unwrap();
    if current == old_file {
        assert!(!corrupt_backup_path(&path).exists(), ".corrupt не должен создаваться, пока файл не заменён");
    } else {
        assert_eq!(
            current,
            fs::read(backup_path(&path)).unwrap(),
            "если файл настроек уже восстановлен, он должен совпадать с резервной копией"
        );
        assert_eq!(
            fs::read(corrupt_backup_path(&path)).unwrap(),
            old_file,
            "прежний текущий файл должен быть сохранён в .corrupt"
        );
    }
    assert_eq!(store.deletes(), vec!["Bratsk/home".to_string(), "Bratsk/office".to_string()]);
    assert_eq!(store.value("Bratsk/home"), None, "первый пароль уже удалён частично");
    assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
    assert!(store.sets().is_empty());

    let still_blocked = Settings::load(&path, &store).unwrap();
    assert!(still_blocked.file_load_error.is_some());
    assert!(store.deletes().len() == 2, "повторная загрузка не должна удалять пароли");

    store.allow_delete("Bratsk/office");
    store.clear_log();
    let recovered = Settings::recover_pending(&path, &store).unwrap();
    assert!(recovered.file_load_error.is_none(), "{:?}", recovered.file_load_error);
    assert!(recovered.secret_load_errors.is_empty(), "{:?}", recovered.secret_load_errors);
    assert_eq!(recovered.listen.port(), 19091);
    assert_eq!(recovered.profiles[0].password, None);
    assert_eq!(recovered.profiles[1].password, None);
    assert_eq!(store.value("Bratsk/home"), None);
    assert_eq!(store.value("Bratsk/office"), None);
    assert_eq!(store.deletes(), vec!["Bratsk/home".to_string(), "Bratsk/office".to_string()]);
    assert!(store.sets().is_empty());
    assert!(!pending_path(&path).exists());
    assert_eq!(fs::read(&path).unwrap(), fs::read(backup_path(&path)).unwrap());
    assert_no_secrets_in_dir(dir.path(), "после повторного восстановления");
}

#[test]
fn recover_pending_without_backup_moves_current_to_corrupt_and_preserves_unaffected_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();

    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OLD_OFFICE)));
    v1.profiles.push(profile("home", Some(OLD_HOME)));
    v1.active_profile = Some("office".into());
    v1.save(&path, &store, &[]).unwrap();
    let old_file = fs::read(&path).unwrap();

    let mut changed = v1.clone();
    changed.listen = "127.0.0.1:19094".parse().unwrap();
    changed.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    crash_save(&path, &store, &changed, &StopFs::before_replace(&path));
    fs::remove_file(backup_path(&path)).unwrap();

    store.clear_log();
    let recovered = Settings::recover_pending(&path, &store).unwrap();
    assert_eq!(recovered, Settings::default(), "без резервной копии возвращаются настройки по умолчанию");
    assert!(recovered.file_load_error.is_none());
    assert!(recovered.secret_load_errors.is_empty());
    assert!(!path.exists());
    assert!(!pending_path(&path).exists());
    assert!(!path.with_extension("toml.tmp").exists());
    assert_eq!(
        fs::read(corrupt_backup_path(&path)).unwrap(),
        old_file,
        "текущий файл сохранён в .corrupt, а не удалён"
    );
    assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
    assert!(store.sets().is_empty());
    assert_eq!(store.value("Bratsk/office"), None);
    assert_eq!(
        store.value("Bratsk/home").as_deref(),
        Some(OLD_HOME),
        "неизменённый пароль не входит в маркер и остаётся в хранилище"
    );
    assert_no_secrets_in_dir(dir.path(), "после восстановления без резервной копии");

    store.clear_log();
    let empty = Settings::load(&path, &store).unwrap();
    assert_eq!(empty, Settings::default());
    empty.save(&path, &store, &[]).unwrap();
    assert!(store.sets().is_empty());
    assert!(store.deletes().is_empty(), "сохранение по умолчанию не удаляет чужие секреты");
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
}

#[test]
fn corrupted_pending_marker_blocks_save_and_recovery_and_requires_explicit_reset() {
    const CORRUPT_MARKER_TEXT: &str = "SYNTHETIC-CORRUPT-PENDING-MARKER-B06";
    let cases: [(&str, Vec<u8>); 3] = [
        ("invalid_utf8", vec![0xff, 0xfe, 0x00]),
        (
            "malformed_toml",
            format!("version = 1\nsecret_keys = [\"Bratsk/office\"\n# {CORRUPT_MARKER_TEXT}\n").into_bytes(),
        ),
        ("unsupported_version", b"version = 2\nsecret_keys = [\"Bratsk/office\"]\n".to_vec()),
    ];

    for (case, marker_bytes) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();
        seed_real_two_profiles_with_backup(&path, &store);
        fs::write(pending_path(&path), &marker_bytes).unwrap();

        let current_before = fs::read(&path).unwrap();
        let bak_before = fs::read(backup_path(&path)).unwrap();
        let secrets_before = store.snapshot();

        store.clear_log();
        let loaded = Settings::load(&path, &store).unwrap();
        let load_err = loaded
            .file_load_error
            .as_deref()
            .unwrap_or_else(|| panic!("{case}: повреждённый маркер должен давать ошибку"));
        assert!(load_err.contains("незавершён"), "{case}: {load_err}");
        assert_pending_paths_reported(load_err, &path);
        assert_no_secrets_in_text(load_err, case);
        assert!(!load_err.contains(CORRUPT_MARKER_TEXT), "{case}: содержимое маркера в ошибке");
        assert_eq!(loaded.profiles.len(), 2, "{case}");
        for p in &loaded.profiles {
            assert_eq!(p.password, None, "{case}: при нечитаемом маркере пароли не загружаются");
            assert!(
                loaded.secret_load_errors.contains_key(&p.name),
                "{case}: ошибка должна блокировать профиль {}",
                p.name
            );
        }
        assert!(store.deletes().is_empty(), "{case}: загрузка не должна удалять пароли");
        assert!(store.sets().is_empty(), "{case}");
        assert_eq!(store.snapshot(), secrets_before, "{case}");

        store.clear_log();
        let mut auto = loaded.clone();
        auto.listen = "127.0.0.1:19093".parse().unwrap();
        let auto_err = auto.save(&path, &store, &[]).unwrap_err().to_string();
        assert!(auto_err.contains("незавершён"), "{case}: {auto_err}");
        assert_pending_paths_reported(&auto_err, &path);
        assert_no_secrets_in_text(&auto_err, case);
        assert!(!auto_err.contains(CORRUPT_MARKER_TEXT), "{case}: утечка содержимого маркера");
        assert_eq!(fs::read(&path).unwrap(), current_before, "{case}");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), bak_before, "{case}");
        assert_eq!(fs::read(pending_path(&path)).unwrap(), marker_bytes, "{case}");
        assert_eq!(store.snapshot(), secrets_before, "{case}");
        assert!(store.sets().is_empty(), "{case}");
        assert!(store.deletes().is_empty(), "{case}");

        store.clear_log();
        let recover_err = Settings::recover_pending(&path, &store).unwrap_err().to_string();
        assert!(recover_err.contains("маркер"), "{case}: {recover_err}");
        assert!(
            recover_err.contains(&corrupt_backup_path(&path).display().to_string()),
            "{case}: должен быть указан путь явного сброса: {recover_err}"
        );
        assert_no_secrets_in_text(&recover_err, case);
        assert!(!recover_err.contains(CORRUPT_MARKER_TEXT), "{case}");
        assert_eq!(fs::read(&path).unwrap(), current_before, "{case}");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), bak_before, "{case}");
        assert_eq!(fs::read(pending_path(&path)).unwrap(), marker_bytes, "{case}");
        assert_eq!(store.snapshot(), secrets_before, "{case}");
        assert!(store.sets().is_empty(), "{case}");
        assert!(store.deletes().is_empty(), "{case}");

        store.clear_log();
        let restore_err = Settings::restore_backup(&path, &store).unwrap_err().to_string();
        assert!(restore_err.contains("маркер"), "{case}: {restore_err}");
        assert!(
            restore_err.contains(&corrupt_backup_path(&path).display().to_string()),
            "{case}: должен быть указан путь явного сброса: {restore_err}"
        );
        assert_no_secrets_in_text(&restore_err, case);
        assert!(!restore_err.contains(CORRUPT_MARKER_TEXT), "{case}");
        assert_eq!(fs::read(&path).unwrap(), current_before, "{case}");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), bak_before, "{case}");
        assert_eq!(fs::read(pending_path(&path)).unwrap(), marker_bytes, "{case}");
        assert_eq!(store.snapshot(), secrets_before, "{case}");
        assert!(store.sets().is_empty(), "{case}");
        assert!(store.deletes().is_empty(), "{case}");

        // Явный сброс — единственный путь для нечитаемого маркера.
        let reset = Settings::reset_corrupt(&path).unwrap();
        assert_eq!(reset, Settings::default(), "{case}");
        assert!(!path.exists(), "{case}");
        assert!(!pending_path(&path).exists(), "{case}");
        assert!(!path.with_extension("toml.tmp").exists(), "{case}");
        assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), current_before, "{case}");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), bak_before, "{case}");
        assert_eq!(store.snapshot(), secrets_before, "{case}: сброс не удаляет пароли молча");

        store.clear_log();
        let after_reset = Settings::load(&path, &store).unwrap();
        assert_eq!(after_reset, Settings::default(), "{case}");
        assert!(after_reset.file_load_error.is_none(), "{case}");
        assert!(after_reset.secret_load_errors.is_empty(), "{case}");
        after_reset.save(&path, &store, &[]).unwrap();
        assert!(store.sets().is_empty(), "{case}");
        assert!(store.deletes().is_empty(), "{case}");
        assert_eq!(store.snapshot(), secrets_before, "{case}");
    }
}

#[test]
fn restore_backup_with_pending_marker_clears_only_affected_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let base = seed_real_two_profiles_with_backup(&path, &store);

    let mut changed = base.clone();
    changed.listen = "127.0.0.1:19094".parse().unwrap();
    changed.profiles[0].host = "10.0.0.99".into();
    changed.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    crash_save(&path, &store, &changed, &StopFs::before_replace(&path));

    let current_before = fs::read(&path).unwrap();
    let bak_before = fs::read(backup_path(&path)).unwrap();
    assert!(pending_path(&path).exists());

    store.clear_log();
    let restored = Settings::restore_backup(&path, &store).unwrap();
    assert!(restored.file_load_error.is_none(), "{:?}", restored.file_load_error);
    assert!(restored.secret_load_errors.is_empty(), "{:?}", restored.secret_load_errors);
    assert_eq!(restored.listen.port(), 19092);
    let office = restored.profiles.iter().find(|p| p.name == "office").unwrap();
    let home = restored.profiles.iter().find(|p| p.name == "home").unwrap();
    assert_eq!(office.host, "10.0.0.5");
    assert_eq!(office.password, None);
    assert_eq!(home.password.as_deref(), Some(OLD_HOME));
    assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
    assert!(store.sets().is_empty());
    assert_eq!(store.value("Bratsk/office"), None);
    assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
    assert!(!pending_path(&path).exists());
    assert_eq!(fs::read(&path).unwrap(), bak_before);
    assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), current_before);
    assert_no_secrets_in_dir(dir.path(), "после явного restore_backup с маркером");
}

#[test]
fn recover_pending_with_corrupted_backup_refuses_then_retries_after_repair() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let fail_marker = "SYNTHETIC-BAD-PENDING-BACKUP-B06";

    let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
    v1.profiles.push(profile("office", Some(OLD_OFFICE)));
    v1.profiles.push(profile("home", Some(OLD_HOME)));
    v1.active_profile = Some("office".into());
    v1.save(&path, &store, &[]).unwrap();
    let old_file = fs::read(&path).unwrap();

    let mut changed = v1.clone();
    changed.listen = "127.0.0.1:19092".parse().unwrap();
    changed.profiles[0].password = Some(NEW_OFFICE.into());
    store.clear_log();
    crash_save(&path, &store, &changed, &StopFs::before_replace(&path));
    let good_backup = fs::read(backup_path(&path)).unwrap();

    fs::write(backup_path(&path), format!("[[profiles]\nname = \"office\"\npassword = \"{fail_marker}\"\n"))
        .unwrap();
    let secrets_before = store.snapshot();
    store.clear_log();
    let err = Settings::recover_pending(&path, &store).unwrap_err().to_string();
    assert!(err.contains("ошибка разбора TOML"), "{err}");
    assert!(err.contains(&backup_path(&path).display().to_string()), "{err}");
    assert_no_secrets_in_text(&err, "повреждённая резервная копия");
    assert!(!err.contains(fail_marker), "содержимое резервной копии не должно попадать в ошибку");
    assert!(pending_path(&path).exists(), "маркер остаётся до успешного восстановления");
    assert_eq!(fs::read(&path).unwrap(), old_file);
    assert_eq!(store.snapshot(), secrets_before, "до проверки копии пароли не удаляются");
    assert!(store.sets().is_empty());
    assert!(store.deletes().is_empty(), "недопустимо удалять пароли до проверки резервной копии");

    fs::write(backup_path(&path), &good_backup).unwrap();
    store.clear_log();
    let recovered = Settings::recover_pending(&path, &store).unwrap();
    assert!(recovered.file_load_error.is_none());
    assert!(recovered.secret_load_errors.is_empty());
    assert_eq!(recovered.listen.port(), 19091);
    assert_eq!(recovered.profiles[0].password, None);
    assert_eq!(recovered.profiles[1].password.as_deref(), Some(OLD_HOME));
    assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
    assert!(store.sets().is_empty());
    assert!(!pending_path(&path).exists());
    assert_eq!(fs::read(&path).unwrap(), good_backup);
    assert_no_secrets_in_dir(dir.path(), "после повторного восстановления с исправленной копией");
}

#[test]
fn recovery_with_marker_profile_missing_from_backup_preserves_unchanged_and_unrelated_secrets() {
    for api in ["recover_pending", "restore_backup"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();
        let v2 = seed_crash_with_new_profile_and_unrelated_secrets(&path, &store);

        let marker_text = fs::read_to_string(pending_path(&path)).unwrap();
        assert!(marker_text.contains("Bratsk/guest"), "{api}: {marker_text}");
        assert!(!marker_text.contains("Bratsk/office"), "{api}: {marker_text}");
        assert!(!marker_text.contains("Bratsk/home"), "{api}: {marker_text}");
        assert_no_secrets_in_text(&marker_text, &format!("{api}: маркер нового профиля"));

        let recovered = match api {
            "recover_pending" => Settings::recover_pending(&path, &store).unwrap(),
            "restore_backup" => Settings::restore_backup(&path, &store).unwrap(),
            _ => unreachable!(),
        };
        assert!(recovered.file_load_error.is_none(), "{api}: {:?}", recovered.file_load_error);
        assert!(recovered.secret_load_errors.is_empty(), "{api}: {:?}", recovered.secret_load_errors);
        assert_eq!(recovered.listen, v2.listen, "{api}");
        assert_eq!(recovered.profiles.len(), 2, "{api}");
        assert!(recovered.profiles.iter().all(|p| p.name != "guest"), "{api}");
        let office = recovered.profiles.iter().find(|p| p.name == "office").unwrap();
        let home = recovered.profiles.iter().find(|p| p.name == "home").unwrap();
        assert_eq!(office.password.as_deref(), Some(OLD_OFFICE), "{api}");
        assert_eq!(home.password.as_deref(), Some(OLD_HOME), "{api}");

        assert_eq!(
            store.deletes(),
            vec!["Bratsk/guest".to_string()],
            "{api}: удаляется только новый профиль"
        );
        assert!(store.sets().is_empty(), "{api}: восстановление не должно писать пароли: {:?}", store.sets());
        assert_eq!(store.value("Bratsk/guest"), None, "{api}");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(OLD_OFFICE), "{api}");
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME), "{api}");
        assert_eq!(
            store.value("OtherApp/account").as_deref(),
            Some(FOREIGN_SECRET),
            "{api}: чужой секрет не относится к профилям и должен остаться"
        );
        assert_eq!(
            store.value("Bratsk/orphan").as_deref(),
            Some(ORPHAN_SECRET),
            "{api}: секрет профиля вне настроек не должен удаляться"
        );
        assert!(!pending_path(&path).exists(), "{api}: маркер должен быть снят");
        assert!(!path.with_extension("toml.tmp").exists(), "{api}");
        assert_eq!(
            fs::read(&path).unwrap(),
            fs::read(backup_path(&path)).unwrap(),
            "{api}: должен быть восстановлен прежний файл"
        );
        assert_no_secrets_in_dir(dir.path(), &format!("{api}: восстановление с новым профилем"));
    }
}

#[test]
fn recovery_does_not_delete_secret_unrelated_to_profiles_even_if_marker_names_it() {
    for api in ["recover_pending", "restore_backup"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = SpyStore::default();

        let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
        v1.profiles.push(profile("office", Some(OLD_OFFICE)));
        v1.profiles.push(profile("home", Some(OLD_HOME)));
        v1.active_profile = Some("office".into());
        v1.save(&path, &store, &[]).unwrap();
        let mut v2 = v1.clone();
        v2.listen = "127.0.0.1:19092".parse().unwrap();
        v2.save(&path, &store, &[]).unwrap();

        store.set("OtherApp/account", FOREIGN_SECRET).unwrap();
        store.set("Bratsk/orphan", ORPHAN_SECRET).unwrap();
        // Несогласованный маркер перечисляет секреты, не относящиеся ни к
        // одному профилю ни в текущем файле, ни в резервной копии.
        write_pending_marker(&path, &["Bratsk/office", "OtherApp/account", "Bratsk/orphan"]);

        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();
        store.clear_log();

        let result = match api {
            "recover_pending" => Settings::recover_pending(&path, &store),
            "restore_backup" => Settings::restore_backup(&path, &store),
            _ => unreachable!(),
        };
        let err = result.expect_err(&format!(
            "{api}: маркер с посторонними ключами должен приводить к отказу восстановления"
        ));
        let msg = err.to_string();
        assert!(msg.contains("маркер"), "{api}: {msg}");
        assert!(msg.contains("не подтверждён"), "{api}: {msg}");
        assert_no_secrets_in_text(&msg, &format!("{api}: ошибка отказа"));
        assert!(
            !msg.contains("OtherApp/account") && !msg.contains("Bratsk/orphan"),
            "{api}: имена посторонних ключей не должны попадать в ошибку: {msg}"
        );

        assert_eq!(
            store.value("OtherApp/account").as_deref(),
            Some(FOREIGN_SECRET),
            "{api}: секрет другого приложения удалён маркером"
        );
        assert_eq!(
            store.value("Bratsk/orphan").as_deref(),
            Some(ORPHAN_SECRET),
            "{api}: секрет профиля, отсутствующего в настройках, удалён маркером"
        );
        assert_eq!(
            store.value("Bratsk/office").as_deref(),
            Some(OLD_OFFICE),
            "{api}: при отказе нельзя частично удалять даже подтверждённый ключ"
        );
        assert!(
            store.sets().is_empty(),
            "{api}: восстановление не должно писать секреты: {:?}",
            store.sets()
        );
        assert!(
            store.deletes().is_empty(),
            "{api}: при отказе не должно быть частичных удалений: {:?}",
            store.deletes()
        );
        assert_eq!(
            dir_snapshot(dir.path()),
            files_before,
            "{api}: отказ должен оставлять файлы без изменений"
        );
        assert_eq!(store.snapshot(), secrets_before, "{api}: отказ должен оставлять хранилище без изменений");
        assert!(pending_path(&path).exists(), "{api}: маркер должен остаться до успешного восстановления");
        let still = Settings::load(&path, &store).unwrap();
        assert!(still.file_load_error.is_some(), "{api}: повторное открытие должно требовать восстановления");
        assert_no_secrets_in_dir(dir.path(), &format!("{api}: несогласованный маркер"));
    }
}

#[test]
fn opening_inconsistent_pending_state_and_declining_recovery_perform_no_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.toml");
    let store = SpyStore::default();
    let v2 = seed_crash_with_new_profile_and_unrelated_secrets(&path, &store);

    let files_before = dir_snapshot(dir.path());
    let secrets_before = store.snapshot();
    store.clear_log();

    // Простое открытие: пользователь ещё не подтвердил восстановление.
    let first = Settings::load(&path, &store).unwrap();
    assert_failed_pending_open(&first, &path, &v2);
    assert_eq!(dir_snapshot(dir.path()), files_before, "открытие не должно менять файлы");
    assert_eq!(store.snapshot(), secrets_before, "открытие не должно менять секреты");
    assert!(store.sets().is_empty(), "открытие не должно писать секреты: {:?}", store.sets());
    assert!(store.deletes().is_empty(), "открытие не должно удалять секреты: {:?}", store.deletes());

    // Отмена/отказ от восстановления: состояние остаётся нетронутым и
    // повторное открытие снова показывает ту же ошибку восстановления.
    let second = Settings::load(&path, &store).unwrap();
    assert_failed_pending_open(&second, &path, &v2);
    assert_eq!(dir_snapshot(dir.path()), files_before, "отказ не должен менять файлы");
    assert_eq!(store.snapshot(), secrets_before, "отказ не должен менять секреты");
    assert!(store.sets().is_empty(), "отказ не должен писать секреты: {:?}", store.sets());
    assert!(store.deletes().is_empty(), "отказ не должен удалять секреты: {:?}", store.deletes());
    assert_eq!(
        store.value("OtherApp/account").as_deref(),
        Some(FOREIGN_SECRET),
        "чужой секрет должен остаться"
    );
    assert_eq!(store.value("Bratsk/orphan").as_deref(), Some(ORPHAN_SECRET));
    assert_eq!(store.value("Bratsk/guest").as_deref(), Some(NEW_GUEST));
    assert_no_secrets_in_dir(dir.path(), "после открытия и отказа от восстановления");
}

fn assert_failed_pending_open(settings: &Settings, path: &Path, previous: &Settings) {
    let err = settings
        .file_load_error
        .as_deref()
        .expect("несогласованное незавершённое сохранение должно требовать явного восстановления");
    assert!(err.contains("незавершён"), "{err}");
    assert_pending_paths_reported(err, path);
    assert_no_secrets_in_text(err, "ошибка открытия с несогласованным маркером");
    assert_eq!(settings.listen, previous.listen);
    assert_eq!(settings.profiles.len(), 2);
    assert!(settings.profiles.iter().all(|p| p.name != "guest"));
    let office = settings.profiles.iter().find(|p| p.name == "office").unwrap();
    let home = settings.profiles.iter().find(|p| p.name == "home").unwrap();
    assert_eq!(office.password.as_deref(), Some(OLD_OFFICE));
    assert_eq!(home.password.as_deref(), Some(OLD_HOME));
}
