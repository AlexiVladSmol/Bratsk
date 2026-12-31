//! Настройки приложения (`settings.toml`). Пароли в файл не пишутся — они в [`SecretStore`].

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::hash::BuildHasher;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bratsk_core::config::{default_bypass, default_listen, ListenConfig};
use bratsk_core::ProxyProfile;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::secrets::{profile_key, SecretStore};

/// Режим работы.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Локальный прокси + системный прокси Windows. Права администратора не нужны.
    #[cfg_attr(windows, default)]
    SystemProxy,
    /// Только локальный прокси: приложения настраиваются вручную.
    #[cfg_attr(not(windows), default)]
    LocalOnly,
    /// Полный перехват через виртуальный адаптер (этап 4, нужны права администратора).
    FullTunnel,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::SystemProxy => "Системный прокси",
            Mode::LocalOnly => "Только локальный прокси",
            Mode::FullTunnel => "Полный перехват (TUN)",
        }
    }

    /// Ограничения штатной интеграции с ОС для интерфейса приложения.
    /// Движок может использовать отдельную реализацию SystemOps (например, в тестах).
    pub fn platform_unavailable_reason(self) -> Option<&'static str> {
        match self {
            Mode::SystemProxy if !bratsk_platform::system_proxy_supported() => {
                Some("Системный прокси доступен в Windows, GNOME и KDE Plasma. Выберите «Только локальный прокси».")
            }
            Mode::FullTunnel => Some("Полный перехват пока не реализован."),
            _ => None,
        }
    }

    pub fn available(self) -> bool {
        !matches!(self, Mode::FullTunnel)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Исключения системного прокси (формат Windows `ProxyOverride`).
    #[serde(default = "default_bypass")]
    pub bypass: String,
    #[serde(default)]
    pub mode: Mode,
    /// Профиль, через который идёт трафик.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    /// Адрес для кнопки «Проверить».
    #[serde(default = "default_check_target")]
    pub check_target: String,
    #[serde(default)]
    pub profiles: Vec<ProxyProfile>,
    /// Ошибки чтения секретов: блокируют сохранение, чтобы не стереть непрочитанные пароли.
    #[serde(skip)]
    pub secret_load_errors: BTreeMap<String, String>,
    /// Ошибка чтения или разбора файла настроек: блокирует перезапись файла,
    /// чтобы не затереть повреждённый оригинал без явного действия пользователя.
    #[serde(skip)]
    pub file_load_error: Option<String>,
    /// Отпечатки значений секретов, которые заведомо синхронизированы с
    /// хранилищем после загрузки или успешного сохранения. Сами пароли здесь
    /// не хранятся; снимок нужен только чтобы не обращаться к хранилищу при
    /// сохранении несекретных полей и обновляется после успешной записи.
    #[serde(skip)]
    #[doc(hidden)]
    pub secret_baseline: SecretBaseline,
}

impl PartialEq for Settings {
    fn eq(&self, other: &Self) -> bool {
        self.listen == other.listen
            && self.bypass == other.bypass
            && self.mode == other.mode
            && self.active_profile == other.active_profile
            && self.check_target == other.check_target
            && self.profiles == other.profiles
            && self.secret_load_errors == other.secret_load_errors
            && self.file_load_error == other.file_load_error
    }
}

impl Eq for Settings {}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SecretFingerprint {
    h1: u64,
    h2: u64,
}

/// Служебный снимок отпечатков уже сохранённых секретов (без открытых
/// значений). Не сериализуется и не входит в сравнение [`Settings`].
#[doc(hidden)]
pub struct SecretBaseline {
    hasher: RandomState,
    entries: Arc<Mutex<BTreeMap<String, SecretFingerprint>>>,
}

impl SecretBaseline {
    fn new() -> Self {
        Self { hasher: RandomState::new(), entries: Arc::new(Mutex::new(BTreeMap::new())) }
    }

    fn shared(&self) -> Self {
        Self { hasher: self.hasher.clone(), entries: Arc::clone(&self.entries) }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, SecretFingerprint>> {
        self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn fingerprint(&self, value: Option<&str>) -> SecretFingerprint {
        SecretFingerprint { h1: self.hasher.hash_one((0u8, value)), h2: self.hasher.hash_one((1u8, value)) }
    }

    fn record(&self, key: String, value: Option<&str>) {
        let fingerprint = self.fingerprint(value);
        self.lock().insert(key, fingerprint);
    }

    fn remove(&self, key: &str) {
        self.lock().remove(key);
    }

    fn matches(&self, key: &str, want: Option<&str>) -> bool {
        self.lock().get(key).is_some_and(|known| *known == self.fingerprint(want))
    }

    fn replace_from(&self, desired: &BTreeMap<String, Option<String>>) {
        let entries =
            desired.iter().map(|(key, want)| (key.clone(), self.fingerprint(want.as_deref()))).collect();
        *self.lock() = entries;
    }
}

impl Default for SecretBaseline {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for SecretBaseline {
    fn clone(&self) -> Self {
        let entries = self.lock().clone();
        Self { hasher: self.hasher.clone(), entries: Arc::new(Mutex::new(entries)) }
    }
}

impl fmt::Debug for SecretBaseline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBaseline").field("entries", &self.lock().len()).finish()
    }
}

fn default_check_target() -> String {
    "www.google.com:443".into()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            bypass: default_bypass(),
            mode: Mode::default(),
            active_profile: None,
            check_target: default_check_target(),
            profiles: Vec::new(),
            secret_load_errors: BTreeMap::new(),
            file_load_error: None,
            secret_baseline: SecretBaseline::new(),
        }
    }
}

/// Файловые операции, которые выполняет загрузка и сохранение настроек.
///
/// Типаж выделен, чтобы проверять отказы записи, синхронизации, замены файла
/// и отката подменной реализацией без изменения реальной файловой системы.
pub trait SettingsFs {
    /// Проверка безопасности пути перед операциями (реализация по умолчанию
    /// сохраняет совместимость с подменными файловыми системами в тестах).
    fn validate_path(&self, _path: &Path) -> io::Result<()> {
        Ok(())
    }
    fn create_dir_all(&self, dir: &Path) -> io::Result<()>;
    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>>;
    fn write_file(&self, path: &Path, data: &[u8]) -> io::Result<()>;
    fn sync_file(&self, path: &Path) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
    fn remove_file(&self, path: &Path) -> io::Result<()>;
}

/// Реальная файловая система для [`SettingsFs`].
pub struct RealFs;

impl SettingsFs for RealFs {
    fn validate_path(&self, path: &Path) -> io::Result<()> {
        bratsk_platform::private_fs::validate_file(path)
    }

    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        bratsk_platform::private_fs::ensure_dir(dir)
    }

    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        bratsk_platform::private_fs::read_file(path)
    }

    fn write_file(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let mut file = bratsk_platform::private_fs::create_file(path)?;
        file.write_all(data)?;
        file.flush()
    }

    fn sync_file(&self, path: &Path) -> io::Result<()> {
        if path.is_dir() {
            return bratsk_platform::private_fs::sync_dir(path);
        }
        bratsk_platform::private_fs::sync_file(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        bratsk_platform::private_fs::validate_file(from)?;
        bratsk_platform::private_fs::validate_file(to)?;
        fs::rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        bratsk_platform::private_fs::sync_dir(dir)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        bratsk_platform::private_fs::validate_file(path)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Временный файл рядом с `settings.toml` (до синхронизации и замены).
fn temp_path(path: &Path) -> PathBuf {
    path.with_extension("toml.tmp")
}

/// Временный файл для атомарного обновления резервной копии `.bak`.
fn temp_backup_path(path: &Path) -> PathBuf {
    path.with_extension("toml.bak.tmp")
}

/// Временный файл для атомарного обновления маркера `.pending`.
fn temp_pending_path(path: &Path) -> PathBuf {
    path.with_extension("toml.pending.tmp")
}

/// Временный файл для атомарной записи восстановленного `settings.toml`.
/// Не совпадает с `temp_path`, чтобы до завершения восстановления сохранить
/// временный файл незавершённого сохранения для проверки ключей маркера.
fn restore_temp_path(path: &Path) -> PathBuf {
    path.with_extension("toml.restore.tmp")
}

/// Резервная копия предыдущих настроек без паролей (`settings.toml.bak`).
pub fn backup_path(path: &Path) -> PathBuf {
    path.with_extension("toml.bak")
}

/// Копия повреждённого файла, сохраняемая при явном сбросе (`settings.toml.corrupt`).
pub fn corrupt_backup_path(path: &Path) -> PathBuf {
    path.with_extension("toml.corrupt")
}

/// Долговечный маркер незавершённого сохранения (`settings.toml.pending`).
/// Содержит только имена задействованных ключей хранилища, без паролей.
pub fn pending_path(path: &Path) -> PathBuf {
    path.with_extension("toml.pending")
}

#[derive(Serialize, Deserialize)]
struct PendingMarker {
    version: u32,
    #[serde(default)]
    secret_keys: Vec<String>,
}

enum PendingState {
    Absent,
    Present(Vec<String>),
    Invalid(String),
}

impl PendingState {
    fn is_present(&self) -> bool {
        !matches!(self, PendingState::Absent)
    }
}

fn read_pending_state(fs: &dyn SettingsFs, path: &Path) -> PendingState {
    let marker = pending_path(path);
    let bytes = match fs.read_file(&marker) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return PendingState::Absent,
        Err(e) => {
            return PendingState::Invalid(format!("не удалось прочитать маркер {}: {e}", marker.display()));
        }
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return PendingState::Invalid(format!("маркер {} не является корректным UTF-8", marker.display()));
    };
    match toml::from_str::<PendingMarker>(&text) {
        Ok(m) if m.version == 1 => PendingState::Present(m.secret_keys),
        Ok(_) => PendingState::Invalid(format!("неподдерживаемая версия маркера {}", marker.display())),
        Err(e) => PendingState::Invalid(format!(
            "маркер {} повреждён: {}",
            marker.display(),
            describe_toml_error(&text, &e)
        )),
    }
}

fn encode_pending_marker(keys: &[String]) -> io::Result<Vec<u8>> {
    let marker = PendingMarker { version: 1, secret_keys: keys.to_vec() };
    toml::to_string(&marker)
        .map(String::into_bytes)
        .map_err(|_| io::Error::other("не удалось сериализовать маркер незавершённого сохранения"))
}

fn pending_load_error(path: &Path, pending: &PendingState) -> String {
    let marker = pending_path(path);
    let detail = match pending {
        PendingState::Invalid(reason) => format!(" ({reason})"),
        _ => String::new(),
    };
    format!(
        "обнаружен маркер незавершённого сохранения настроек {}{}: файл настроек и пароли могли \
         обновиться не полностью; автосохранение и запуск заблокированы до явного восстановления — \
         восстановите настройки из {} или выполните явный сброс (текущий файл будет сохранён в {}); \
         резервная копия не содержит паролей",
        marker.display(),
        detail,
        backup_path(path).display(),
        corrupt_backup_path(path).display()
    )
}

fn clear_pending_marker(fs: &dyn SettingsFs, path: &Path) -> io::Result<()> {
    let marker = pending_path(path);
    fs.remove_file(&marker)?;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs.sync_dir(dir)?;
        }
    }
    Ok(())
}

fn cleanup_recovery_temp(fs: &dyn SettingsFs, path: &Path) {
    let tmp = temp_path(path);
    if let Err(e) = fs.remove_file(&tmp) {
        warn!("не удалось удалить временный файл настроек {}: {e}", tmp.display());
    }
}

/// Возвращает прежнюю резервную копию после неудачной подготовки сохранения.
fn restore_previous_backup(
    fs: &dyn SettingsFs,
    path: &Path,
    bak: &Path,
    previous: Option<&Vec<u8>>,
) -> Vec<String> {
    let mut failures = Vec::new();
    let bak_tmp = temp_backup_path(path);
    match previous {
        Some(data) => {
            if let Err(e) = fs.write_file(&bak_tmp, data) {
                failures.push(format!("восстановление прежней резервной копии {}: {e}", bak.display()));
                let _ = fs.remove_file(&bak_tmp);
                return failures;
            }
            if let Err(e) = fs.sync_file(&bak_tmp) {
                failures.push(format!("синхронизация прежней резервной копии {}: {e}", bak.display()));
                let _ = fs.remove_file(&bak_tmp);
                return failures;
            }
            if let Err(e) = fs.rename(&bak_tmp, bak) {
                failures.push(format!("замена прежней резервной копии {}: {e}", bak.display()));
                let _ = fs.remove_file(&bak_tmp);
                return failures;
            }
        }
        None => {
            if let Err(e) = fs.remove_file(bak) {
                failures.push(format!("удаление новой резервной копии {}: {e}", bak.display()));
            }
        }
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            if let Err(e) = fs.sync_dir(dir) {
                failures.push(format!("синхронизация каталога после возврата резервной копии: {e}"));
            }
        }
    }
    failures
}

fn sync_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            RealFs.sync_dir(dir)?;
        }
    }
    Ok(())
}

fn move_to_corrupt(path: &Path) -> io::Result<()> {
    let corrupt = corrupt_backup_path(path);
    bratsk_platform::private_fs::validate_file(&corrupt)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "не удалось сохранить копию текущего файла {}: путь не является файлом",
                    path.display()
                ),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    bratsk_platform::private_fs::validate_file(path)?;
    match fs::rename(path, &corrupt) {
        Ok(()) => {
            let _ = bratsk_platform::private_fs::tighten_file(&corrupt);
            sync_parent_dir(path)
        }
        Err(first_err) if first_err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(first_err) => {
            if !corrupt.is_file() {
                return Err(io::Error::new(
                    first_err.kind(),
                    format!("не удалось сохранить копию текущего файла {}: {first_err}", path.display()),
                ));
            }
            replace_corrupt_preserving_previous(path, &corrupt, first_err)
        }
    }
}

/// Пытается заменить `.corrupt`, не удаляя прежнюю копию до успешной замены.
/// Прямой `rename` на Unix атомарно заменяет существующий файл; если целевой
/// файл занят (например, на Windows), прежняя копия сначала переносится под
/// уникальное временное имя и возвращается обратно при отказе замены.
fn replace_corrupt_preserving_previous(path: &Path, corrupt: &Path, first_err: io::Error) -> io::Result<()> {
    let parent = corrupt.parent().unwrap_or_else(|| Path::new(""));
    let name = corrupt.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut aside: Option<PathBuf> = None;
    for attempt in 0..100u32 {
        let file_name = format!(".{name}.prev.{}.{attempt}", std::process::id());
        let candidate =
            if parent.as_os_str().is_empty() { PathBuf::from(file_name) } else { parent.join(file_name) };
        if candidate.exists() {
            continue;
        }
        match fs::rename(corrupt, &candidate) {
            Ok(()) => {
                let _ = bratsk_platform::private_fs::tighten_file(&candidate);
                aside = Some(candidate);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(io::Error::new(
                    first_err.kind(),
                    format!(
                        "не удалось сохранить копию текущего файла {}: {first_err}; \
                         прежняя копия {} не изменена ({e})",
                        path.display(),
                        corrupt.display()
                    ),
                ));
            }
        }
    }
    if aside.is_none() && corrupt.exists() {
        return Err(io::Error::new(
            first_err.kind(),
            format!(
                "не удалось сохранить копию текущего файла {}: {first_err}; \
                 прежняя копия {} не изменена",
                path.display(),
                corrupt.display()
            ),
        ));
    }
    match fs::rename(path, corrupt) {
        Ok(()) => {
            let _ = bratsk_platform::private_fs::tighten_file(corrupt);
            if let Some(aside) = aside {
                let _ = fs::remove_file(&aside);
            }
            sync_parent_dir(path)
        }
        Err(second_err) => {
            let mut restore_failure = None;
            if let Some(aside) = aside {
                if let Err(e) = fs::rename(&aside, corrupt) {
                    restore_failure = Some(format!(
                        "не удалось вернуть прежнюю копию {} из {}: {e}",
                        corrupt.display(),
                        aside.display()
                    ));
                }
            }
            let mut msg =
                format!("не удалось сохранить копию текущего файла {}: {second_err}", path.display());
            match restore_failure {
                Some(failure) => {
                    msg.push_str("; ");
                    msg.push_str(&failure);
                }
                None => msg.push_str("; прежняя копия сохранена"),
            }
            Err(io::Error::new(second_err.kind(), msg))
        }
    }
}

fn collect_profile_keys(settings: &Settings, out: &mut BTreeSet<String>) {
    for profile in &settings.profiles {
        out.insert(profile_key(&profile.name));
    }
}

fn add_profile_keys_from_file(fs: &dyn SettingsFs, path: &Path, out: &mut BTreeSet<String>) {
    let Ok(bytes) = fs.read_file(path) else {
        return;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return;
    };
    let Ok(settings) = toml::from_str::<Settings>(&text) else {
        return;
    };
    collect_profile_keys(&settings, out);
}

/// Сохраняет профили текущего файла во временный файл `.tmp`, если его ещё
/// нет. Это нужно для идемпотентного повтора восстановления: после переноса
/// текущего файла в `.corrupt` ключи новых профилей из маркера должны
/// подтверждаться файлами текущего цикла, а не старой копией `.corrupt`.
/// Пароли в снимок не попадают. Возвращает `true`, если файл был создан.
fn preserve_confirmation_temp(fs: &dyn SettingsFs, path: &Path) -> io::Result<bool> {
    let tmp = temp_path(path);
    match fs.read_file(&tmp) {
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("не удалось прочитать временный файл {}: {e}", tmp.display()),
            ));
        }
    }
    let bytes = match fs.read_file(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("не удалось прочитать текущий файл {}: {e}", path.display()),
            ));
        }
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(false);
    };
    let Ok(mut settings) = toml::from_str::<Settings>(&text) else {
        return Ok(false);
    };
    for p in &mut settings.profiles {
        p.password = None;
    }
    settings.secret_load_errors.clear();
    settings.file_load_error = None;
    let data = toml::to_string_pretty(&settings).map(String::into_bytes).map_err(|_| {
        io::Error::other("не удалось сохранить подтверждение профилей для повторного восстановления")
    })?;
    fs.write_file(&tmp, &data)?;
    fs.sync_file(&tmp)?;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs.sync_dir(dir)?;
        }
    }
    Ok(true)
}

/// Проверяет весь набор ключей маркера до любых изменений: каждый ключ должен
/// принадлежать пространству имён приложения и подтверждаться профилем из
/// актуальных файлов текущего цикла сохранения: файла настроек, резервной
/// копии или временного файла. Устаревшая копия `.corrupt` не учитывается,
/// чтобы старый сброс не подтвердил удаление пароля отсутствующего профиля.
/// Это пропускает штатные добавление, удаление и переименование профилей, но
/// не позволяет маркеру удалить посторонний секрет. Сообщение об отказе не
/// содержит имён ключей и значений.
fn verify_pending_keys_confirmed(
    fs: &dyn SettingsFs,
    path: &Path,
    backup_settings: Option<&Settings>,
    keys: &[String],
) -> io::Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut confirmed = BTreeSet::new();
    if let Some(settings) = backup_settings {
        collect_profile_keys(settings, &mut confirmed);
    }
    add_profile_keys_from_file(fs, path, &mut confirmed);
    add_profile_keys_from_file(fs, &temp_path(path), &mut confirmed);
    if keys.iter().all(|key| confirmed.contains(key)) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "маркер незавершённого сохранения {} содержит ключи, не подтверждённые профилями приложения; \
             удаление паролей и изменение файлов отменены; проверьте файл настроек {} и резервную копию {} \
             либо выполните явный сброс с сохранением текущего файла в {}",
            pending_path(path).display(),
            path.display(),
            backup_path(path).display(),
            corrupt_backup_path(path).display()
        ),
    ))
}

fn clear_pending_secrets(secrets: &dyn SecretStore, keys: &[String]) -> io::Result<()> {
    for key in keys {
        secrets.delete(key).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("не удалось удалить пароль «{}» при явном восстановлении: {e}", display_key(key)),
            )
        })?;
    }
    Ok(())
}

fn write_restored_text(path: &Path, text: &str) -> io::Result<()> {
    let fs = RealFs;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs.create_dir_all(dir)?;
        }
    }
    let tmp = restore_temp_path(path);
    let res = (|| -> io::Result<()> {
        fs.write_file(&tmp, text.as_bytes())?;
        fs.sync_file(&tmp)?;
        fs.rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs.sync_dir(dir)?;
            }
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs.remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Описывает ошибку TOML без цитирования содержимого файла: в строке может
/// оказаться пароль, а секреты не должны попадать в сообщения об ошибках.
fn describe_toml_error(text: &str, e: &toml::de::Error) -> String {
    match e.span() {
        Some(span) => {
            let start = span.start.min(text.len());
            let prefix = text.get(..start).unwrap_or("");
            let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
            let col = prefix.rsplit('\n').next().map(|s| s.chars().count()).unwrap_or(0) + 1;
            format!("ошибка разбора TOML в строке {line}, столбце {col}")
        }
        None => "ошибка разбора TOML".into(),
    }
}

/// Имя профиля из ключа хранилища для сообщений об ошибках (без секрета).
fn display_key(key: &str) -> &str {
    key.strip_prefix("Bratsk/").unwrap_or(key)
}

enum SecretChange {
    Set { key: String, old: Option<String>, new: String },
    Delete { key: String, old: String },
}

fn rollback_sets(secrets: &dyn SecretStore, applied: &[(String, Option<String>)]) -> Vec<String> {
    let mut failures = Vec::new();
    for (key, old) in applied.iter().rev() {
        let res = match old {
            Some(value) => secrets.set(key, value),
            None => secrets.delete(key),
        };
        if let Err(e) = res {
            failures.push(format!("пароль «{}»: {e}", display_key(key)));
        }
    }
    failures
}

fn rollback_deletes(secrets: &dyn SecretStore, applied: &[(String, String)]) -> Vec<String> {
    let mut failures = Vec::new();
    for (key, old) in applied.iter().rev() {
        if let Err(e) = secrets.set(key, old) {
            failures.push(format!("пароль «{}»: {e}", display_key(key)));
        }
    }
    failures
}

/// Возвращает прежний файл настроек после частично выполненного сохранения.
fn rollback_file(fs: &dyn SettingsFs, path: &Path, old_bytes: &Option<Vec<u8>>, tmp: &Path) -> Vec<String> {
    let mut failures = Vec::new();
    match old_bytes {
        Some(old) => {
            if let Err(e) = fs.write_file(tmp, old) {
                failures.push(format!("восстановление файла настроек: {e}"));
                let _ = fs.remove_file(tmp);
                return failures;
            }
            if let Err(e) = fs.sync_file(tmp) {
                failures.push(format!("синхронизация восстановленного файла: {e}"));
            }
            match fs.rename(tmp, path) {
                Ok(()) => {}
                Err(e) => {
                    failures.push(format!("замена файла настроек при откате: {e}"));
                    let _ = fs.remove_file(tmp);
                    return failures;
                }
            }
        }
        None => {
            if let Err(e) = fs.remove_file(path) {
                failures.push(format!("удаление нового файла настроек при откате: {e}"));
            }
        }
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            if let Err(e) = fs.sync_dir(dir) {
                failures.push(format!("синхронизация каталога при откате: {e}"));
            }
        }
    }
    failures
}

fn save_failure(primary: String, rollback_failures: Vec<String>, path: &Path, bak: &Path) -> io::Error {
    if rollback_failures.is_empty() {
        io::Error::other(format!(
            "не удалось сохранить настройки: {primary}; прежние настройки и пароли восстановлены"
        ))
    } else {
        io::Error::other(format!(
            "неустранимая ошибка сохранения настроек: {primary}; откат выполнен не полностью: {}; \
             проверьте файл {} и резервную копию {} (пароли в резервную копию не записываются)",
            rollback_failures.join("; "),
            path.display(),
            bak.display()
        ))
    }
}

/// Сериализует прежние настройки для резервной копии без паролей.
fn sanitize_for_backup(bytes: &[u8], path: &Path) -> io::Result<Vec<u8>> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("файл настроек {} не является корректным UTF-8", path.display()),
        )
    })?;
    let mut old: Settings = toml::from_str(text).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {}", path.display(), describe_toml_error(text, &e)),
        )
    })?;
    for p in &mut old.profiles {
        p.password = None;
    }
    toml::to_string_pretty(&old)
        .map(String::into_bytes)
        .map_err(|_| io::Error::other("не удалось сериализовать резервную копию настроек"))
}

impl Settings {
    pub fn default_path() -> PathBuf {
        crate::config_dir().join("settings.toml")
    }

    pub fn active(&self) -> Option<&ProxyProfile> {
        let name = self.active_profile.as_ref()?;
        self.profiles.iter().find(|p| &p.name == name)
    }

    /// `[listen]` для экспорта профилей в формате `bratsk.toml`: адрес и
    /// исключения берутся из настроек, активный профиль — из `active_profile`
    /// либо первый экспортируемый.
    fn export_listen(&self) -> ListenConfig {
        let profile = self
            .active_profile
            .as_ref()
            .filter(|name| self.profiles.iter().any(|p| &p.name == *name))
            .cloned()
            .or_else(|| self.profiles.first().map(|p| p.name.clone()))
            .unwrap_or_default();
        ListenConfig { addr: self.listen, profile, bypass: self.bypass.clone() }
    }

    /// Экспортирует все профили в TOML без паролей, совместимый с `bratsk.toml`.
    pub fn export_profiles_toml(&self) -> Result<String, bratsk_core::Error> {
        let listen = self.export_listen();
        bratsk_core::export_profiles_toml(&self.profiles, Some(&listen))
    }

    /// Импортирует профили из TOML (`bratsk.toml`, `settings.toml` или экспорт
    /// Bratsk) в память настроек: без паролей и с переименованием конфликтов.
    /// Файл и хранилище секретов не изменяются; для записи вызовите
    /// [`Settings::save`] (или сохранение GUI).
    pub fn import_profiles_toml(
        &mut self,
        text: &str,
    ) -> Result<bratsk_core::ImportReport, bratsk_core::Error> {
        let parsed = bratsk_core::import_profiles_toml(text)?;
        self.merge_imported(parsed)
    }

    /// Импортирует профили из файла в память настроек без паролей.
    pub fn import_profiles_from_file(&mut self, path: &Path) -> io::Result<bratsk_core::ImportReport> {
        let parsed = bratsk_core::read_profiles_file(path)?;
        self.merge_imported(parsed).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    /// Атомарно записывает все профили без паролей в файл, совместимый с `bratsk.toml`.
    pub fn export_profiles_to_file(&self, path: &Path) -> io::Result<()> {
        let listen = self.export_listen();
        bratsk_core::write_profiles_file(path, &self.profiles, Some(&listen))
    }

    fn merge_imported(
        &mut self,
        parsed: bratsk_core::ImportedProfiles,
    ) -> Result<bratsk_core::ImportReport, bratsk_core::Error> {
        let mut report = bratsk_core::merge_imported_profiles(&mut self.profiles, &parsed.profiles)?;
        report.ignored_passwords = report.ignored_passwords.max(parsed.ignored_passwords);
        for profile in &report.added {
            self.secret_baseline.remove(&profile_key(&profile.name));
        }
        Ok(report)
    }

    /// Копия настроек для фонового сохранения, разделяющая снимок отпечатков
    /// уже синхронизированных секретов с исходным экземпляром. Это позволяет
    /// после успешной записи обновить снимок так, чтобы следующие сохранения
    /// не обращались к хранилищу для неизменённых профилей. Сами пароли в
    /// снимке отпечатков не хранятся.
    #[doc(hidden)]
    pub fn snapshot_for_save(&self) -> Self {
        let mut snapshot = self.clone();
        snapshot.secret_baseline = self.secret_baseline.shared();
        snapshot
    }

    /// Загружает настройки и подставляет пароли из хранилища.
    ///
    /// Нет файла — настройки по умолчанию. Повреждённый файл не изменяется:
    /// возвращаются настройки по умолчанию с ошибкой в [`Settings::file_load_error`],
    /// а сохранение блокируется до явного сброса или восстановления.
    pub fn load(path: &Path, secrets: &dyn SecretStore) -> io::Result<Self> {
        Self::load_with(path, secrets, &RealFs)
    }

    /// То же, что [`Settings::load`], но с подменяемой файловой системой.
    pub fn load_with(path: &Path, secrets: &dyn SecretStore, fs: &dyn SettingsFs) -> io::Result<Self> {
        fs.validate_path(path)?;
        let pending = read_pending_state(fs, path);
        let pending_present = pending.is_present();
        let bytes = match fs.read_file(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut s = Settings::default();
                if pending_present {
                    let msg = pending_load_error(path, &pending);
                    warn!("незавершённое сохранение настроек: {msg}");
                    s.file_load_error = Some(msg);
                }
                return Ok(s);
            }
            Err(e) => {
                let msg = format!("{}: {e}", path.display());
                warn!("не удалось прочитать настройки: {msg}");
                let mut s = Settings { file_load_error: Some(msg), ..Settings::default() };
                if pending_present {
                    let pending_msg = pending_load_error(path, &pending);
                    warn!("незавершённое сохранение настроек: {pending_msg}");
                    if let Some(existing) = &mut s.file_load_error {
                        existing.push_str("; ");
                        existing.push_str(&pending_msg);
                    }
                }
                return Ok(s);
            }
        };
        let Ok(text) = String::from_utf8(bytes) else {
            let mut msg = format!("{}: файл не является корректным UTF-8", path.display());
            if pending_present {
                msg.push_str("; ");
                msg.push_str(&pending_load_error(path, &pending));
            }
            warn!("файл настроек повреждён: {msg}");
            return Ok(Settings { file_load_error: Some(msg), ..Settings::default() });
        };
        let mut s: Settings = match toml::from_str(&text) {
            Ok(s) => s,
            Err(e) => {
                let mut msg = format!("{}: {}", path.display(), describe_toml_error(&text, &e));
                if pending_present {
                    msg.push_str("; ");
                    msg.push_str(&pending_load_error(path, &pending));
                }
                warn!("файл настроек повреждён: {msg}");
                return Ok(Settings { file_load_error: Some(msg), ..Settings::default() });
            }
        };
        s.file_load_error = if pending_present {
            let msg = pending_load_error(path, &pending);
            warn!("незавершённое сохранение настроек: {msg}");
            Some(msg)
        } else {
            None
        };
        s.secret_load_errors.clear();
        s.secret_baseline = SecretBaseline::new();
        for p in &mut s.profiles {
            let key = profile_key(&p.name);
            let affected = match &pending {
                PendingState::Present(keys) => keys.iter().any(|k| k == &key),
                PendingState::Invalid(_) => true,
                PendingState::Absent => false,
            };
            if p.password.is_some() {
                // Пароль вписан в файл вручную — при следующем сохранении уедет в хранилище.
                s.secret_baseline.remove(&key);
            } else if affected {
                let err = "незавершённое сохранение настроек: пароль не загружен до явного восстановления"
                    .to_string();
                warn!("профиль «{}»: {err}", p.name);
                s.secret_load_errors.insert(p.name.clone(), err);
                s.secret_baseline.remove(&key);
            } else {
                match secrets.get(&key) {
                    Ok(pw) => {
                        // Отпечаток допустим только для значения, которое
                        // сохранение считает уже согласованным (пустая строка
                        // будет удалена как отсутствие пароля).
                        let normalized = pw.as_deref().filter(|v| !v.is_empty());
                        if normalized == pw.as_deref() {
                            s.secret_baseline.record(key.clone(), normalized);
                        } else {
                            s.secret_baseline.remove(&key);
                        }
                        p.password = pw;
                    }
                    Err(e) => {
                        warn!("профиль «{}»: {e}", p.name);
                        s.secret_load_errors.insert(p.name.clone(), e.to_string());
                        s.secret_baseline.remove(&key);
                    }
                }
            }
            if pending_present {
                s.secret_load_errors.entry(p.name.clone()).or_insert_with(|| {
                    "незавершённое сохранение настроек: запуск и сохранение заблокированы до явного восстановления".to_string()
                });
            }
        }
        Ok(s)
    }

    /// Явный сброс повреждённого файла настроек или незавершённого сохранения:
    /// переносит оригинал в [`corrupt_backup_path`] (данные не удаляются),
    /// удаляет временный файл и маркер незавершённого сохранения и возвращает
    /// настройки по умолчанию, готовые к сохранению. Без явного вызова оригинала
    /// не трогается.
    pub fn reset_corrupt(path: &Path) -> io::Result<Self> {
        let fs = RealFs;
        fs.validate_path(path)?;
        move_to_corrupt(path)?;
        fs.remove_file(&temp_path(path))?;
        fs.remove_file(&temp_backup_path(path))?;
        fs.remove_file(&temp_pending_path(path))?;
        fs.remove_file(&restore_temp_path(path))?;
        fs.remove_file(&pending_path(path))?;
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs.sync_dir(dir)?;
            }
        }
        Ok(Settings::default())
    }

    /// Явное восстановление настроек из резервной копии `.bak` (без паролей).
    /// Текущий файл при наличии сохраняется как `.corrupt`; пароли подтягиваются
    /// из хранилища. Если обнаружен маркер незавершённого сохранения, сначала
    /// завершается запись и замена файла, а затем удаляются пароли затронутых
    /// профилей (резервный TOML их не восстанавливает) и снимается маркер.
    pub fn restore_backup(path: &Path, secrets: &dyn SecretStore) -> io::Result<Self> {
        let bak = backup_path(path);
        let fs = RealFs;
        fs.validate_path(path)?;
        let bytes = fs.read_file(&bak).map_err(|e| {
            io::Error::new(e.kind(), format!("не удалось прочитать резервную копию {}: {e}", bak.display()))
        })?;
        let text = String::from_utf8(bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("резервная копия {} не является корректным UTF-8", bak.display()),
            )
        })?;
        let backup_settings: Settings = toml::from_str(&text).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {}", bak.display(), describe_toml_error(&text, &e)),
            )
        })?;
        let pending_keys = match read_pending_state(&fs, path) {
            PendingState::Absent => None,
            PendingState::Present(keys) => {
                verify_pending_keys_confirmed(&fs, path, Some(&backup_settings), &keys)?;
                Some(keys)
            }
            PendingState::Invalid(reason) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{reason}; выполните явный сброс с сохранением в {}",
                        corrupt_backup_path(path).display()
                    ),
                ));
            }
        };
        let created_tmp = if pending_keys.is_some() {
            preserve_confirmation_temp(&fs, path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "не удалось восстановить настройки из {}: {e}; текущий файл не изменён",
                        bak.display()
                    ),
                )
            })?
        } else {
            false
        };
        let current_bytes = fs.read_file(path).ok();
        let same_as_backup = current_bytes.as_deref() == Some(text.as_bytes());
        let should_move_to_corrupt = !same_as_backup || !corrupt_backup_path(path).exists();
        if should_move_to_corrupt {
            if let Err(e) = move_to_corrupt(path) {
                if created_tmp && path.exists() {
                    let _ = fs.remove_file(&temp_path(path));
                }
                return Err(e);
            }
        }
        if let Err(e) = write_restored_text(path, &text) {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "не удалось восстановить настройки из {}: {e}; исходный файл сохранён в {}",
                    bak.display(),
                    corrupt_backup_path(path).display()
                ),
            ));
        }
        if let Some(keys) = &pending_keys {
            clear_pending_secrets(secrets, keys)?;
            clear_pending_marker(&fs, path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "настройки восстановлены, но не удалось удалить маркер {}: {e}",
                        pending_path(path).display()
                    ),
                )
            })?;
        }
        cleanup_recovery_temp(&fs, path);
        Settings::load(path, secrets)
    }

    /// Явное восстановление после прерванного сохранения по маркеру
    /// [`pending_path`]: восстанавливает прежний TOML из `.bak` либо возвращает
    /// отсутствие файла (настройки по умолчанию), сохраняя текущий файл в
    /// `.corrupt`, затем удаляет из хранилища пароли задействованных профилей
    /// (их значения могли не совпасть с файлом) и только после этого снимает
    /// маркер. Повторный вызов после сбоя во время самого восстановления
    /// безопасен.
    pub fn recover_pending(path: &Path, secrets: &dyn SecretStore) -> io::Result<Self> {
        let fs = RealFs;
        fs.validate_path(path)?;
        let pending = read_pending_state(&fs, path);
        let keys = match pending {
            PendingState::Absent => {
                return Err(io::Error::other(format!(
                    "незавершённое сохранение настроек не найдено: нет маркера {}",
                    pending_path(path).display()
                )));
            }
            PendingState::Invalid(reason) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{reason}; выполните явный сброс с сохранением в {}",
                        corrupt_backup_path(path).display()
                    ),
                ));
            }
            PendingState::Present(keys) => keys,
        };
        let bak = backup_path(path);
        let backup = match fs.read_file(&bak) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("резервная копия {} не является корректным UTF-8", bak.display()),
                    )
                })?;
                let settings = toml::from_str::<Settings>(&text).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}: {}", bak.display(), describe_toml_error(&text, &e)),
                    )
                })?;
                Some((text, settings))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("не удалось прочитать резервную копию {}: {e}", bak.display()),
                ));
            }
        };
        verify_pending_keys_confirmed(&fs, path, backup.as_ref().map(|(_, s)| s), &keys)?;
        let created_tmp = preserve_confirmation_temp(&fs, path)
            .map_err(|e| io::Error::new(e.kind(), format!("не удалось восстановить настройки: {e}")))?;
        match backup {
            Some((text, _)) => {
                let same = fs.read_file(path).map(|b| b == text.as_bytes()).unwrap_or(false);
                if !same {
                    if let Err(e) = move_to_corrupt(path) {
                        if created_tmp && path.exists() {
                            let _ = fs.remove_file(&temp_path(path));
                        }
                        return Err(e);
                    }
                }
                if let Err(e) = write_restored_text(path, &text) {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "не удалось восстановить настройки из {}: {e}; исходный файл сохранён в {}",
                            bak.display(),
                            corrupt_backup_path(path).display()
                        ),
                    ));
                }
            }
            None => {
                if let Err(e) = move_to_corrupt(path) {
                    if created_tmp && path.exists() {
                        let _ = fs.remove_file(&temp_path(path));
                    }
                    return Err(e);
                }
            }
        }
        clear_pending_secrets(secrets, &keys)?;
        clear_pending_marker(&fs, path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "настройки восстановлены, но не удалось удалить маркер {}: {e}",
                    pending_path(path).display()
                ),
            )
        })?;
        cleanup_recovery_temp(&fs, path);
        Settings::load(path, secrets)
    }

    /// Сохраняет настройки: пароли — в хранилище, остальное — в файл
    /// (атомарно). `removed` — имена удалённых/переименованных профилей,
    /// чьи пароли надо стереть.
    ///
    /// Сначала готовится и синхронизируется временный файл и резервная копия,
    /// затем применяются только изменившиеся секреты, заменяется файл и только
    /// после этого удаляются пароли удалённых профилей. При отказе выполненные
    /// шаги откатываются; если откат не удался, ошибка содержит явный путь к
    /// резервной копии.
    pub fn save(&self, path: &Path, secrets: &dyn SecretStore, removed: &[String]) -> io::Result<()> {
        self.save_with(path, secrets, removed, &RealFs)
    }

    /// То же, что [`Settings::save`], но с подменяемой файловой системой.
    pub fn save_with(
        &self,
        path: &Path,
        secrets: &dyn SecretStore,
        removed: &[String],
        fs: &dyn SettingsFs,
    ) -> io::Result<()> {
        fs.validate_path(path)?;
        if let Some(err) = &self.file_load_error {
            return Err(io::Error::other(format!(
                "Файл настроек повреждён и защищён от перезаписи ({err}). Исправьте файл {} или \
                 выполните явный сброс: оригинал будет сохранён в {}.",
                path.display(),
                corrupt_backup_path(path).display()
            )));
        }
        if !self.secret_load_errors.is_empty() {
            return Err(io::Error::other("Не все пароли удалось загрузить. Разблокируйте хранилище и перезапустите Bratsk перед сохранением настроек."));
        }
        if let PendingState::Present(_) | PendingState::Invalid(_) = read_pending_state(fs, path) {
            return Err(io::Error::other(format!(
                "Обнаружено незавершённое сохранение настроек (маркер {}). Выполните явное \
                 восстановление из {} или сброс с сохранением в {} перед повторным сохранением.",
                pending_path(path).display(),
                backup_path(path).display(),
                corrupt_backup_path(path).display()
            )));
        }

        let tmp = temp_path(path);
        let bak = backup_path(path);
        let bak_tmp = temp_backup_path(path);
        let marker = pending_path(path);
        let marker_tmp = temp_pending_path(path);

        // Прежний файл нужен для резервной копии (без паролей) и для отката.
        let old_bytes = match fs.read_file(path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("не удалось прочитать прежние настройки {}: {e}", path.display()),
                ));
            }
        };
        let backup_bytes = match &old_bytes {
            Some(bytes) => Some(sanitize_for_backup(bytes, path)?),
            None => None,
        };
        let previous_bak = if backup_bytes.is_some() {
            match fs.read_file(&bak) {
                Ok(bytes) => Some(bytes),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("не удалось прочитать прежнюю резервную копию {}: {e}", bak.display()),
                    ));
                }
            }
        } else {
            None
        };

        // Новый файл настроек никогда не содержит паролей.
        let mut on_disk = self.clone();
        for p in &mut on_disk.profiles {
            p.password = None;
        }
        let new_bytes = toml::to_string_pretty(&on_disk)
            .map(String::into_bytes)
            .map_err(|_| io::Error::other("не удалось сериализовать настройки"))?;

        // План изменений секретов: только изменившиеся ключи. Совпадение с
        // известным снимком проверяется отдельно по каждому ключу, поэтому
        // изменение, добавление или удаление одного профиля не читает пароли
        // неизменённых профилей. Для неизвестных, удалённых и изменившихся
        // ключей актуальное значение читается из хранилища для отката.
        let mut desired: BTreeMap<String, Option<String>> = BTreeMap::new();
        for p in &self.profiles {
            let password = p.password.as_deref().filter(|v| !v.is_empty()).map(str::to_owned);
            desired.insert(profile_key(&p.name), password);
        }
        let mut removed_keys = BTreeSet::new();
        for name in removed {
            if !self.profiles.iter().any(|p| &p.name == name) {
                let key = profile_key(name);
                desired.entry(key.clone()).or_insert(None);
                removed_keys.insert(key);
            }
        }
        let mut sets = Vec::new();
        let mut deletes = Vec::new();
        for (key, want) in &desired {
            // Для явно удаляемого профиля проверяем хранилище даже при
            // совпавшем отпечатке: внешнее добавление пароля после загрузки
            // не должно оставлять запись после удаления профиля.
            if !removed_keys.contains(key) && self.secret_baseline.matches(key, want.as_deref()) {
                continue;
            }
            let current = secrets.get(key).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("не удалось прочитать пароль «{}» из хранилища: {e}", display_key(key)),
                )
            })?;
            if &current == want {
                continue;
            }
            match want {
                Some(new) => {
                    sets.push(SecretChange::Set { key: key.clone(), old: current, new: new.clone() })
                }
                None => {
                    if let Some(old) = current {
                        deletes.push(SecretChange::Delete { key: key.clone(), old });
                    }
                }
            }
        }

        if !secrets.persistent() && self.profiles.iter().any(|p| p.password.is_some()) {
            warn!("пароли на этой ОС пока не сохраняются между запусками");
        }

        let mut affected_keys: Vec<String> = Vec::new();
        for change in &sets {
            if let SecretChange::Set { key, .. } = change {
                affected_keys.push(key.clone());
            }
        }
        for change in &deletes {
            if let SecretChange::Delete { key, .. } = change {
                affected_keys.push(key.clone());
            }
        }
        affected_keys.sort();
        affected_keys.dedup();
        let marker_bytes =
            if affected_keys.is_empty() { None } else { Some(encode_pending_marker(&affected_keys)?) };

        // Подготовка: временный файл, резервная копия и долговечный маркер
        // синхронизируются до замены и до первой мутации хранилища секретов.
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs.create_dir_all(dir)?;
            }
        }
        // Подготовка: временный файл, временные копии резервной копии и маркера
        // синхронизируются, затем `.pending` и `.bak` атомарно заменяются через
        // `rename` до замены основного файла и до первой мутации хранилища.
        let mut marker_created = false;
        let mut bak_replaced = false;
        let prepare = (|| -> io::Result<()> {
            fs.write_file(&tmp, &new_bytes)?;
            fs.sync_file(&tmp)?;
            if let Some(data) = &backup_bytes {
                fs.write_file(&bak_tmp, data)?;
                fs.sync_file(&bak_tmp)?;
            }
            if let Some(data) = &marker_bytes {
                fs.write_file(&marker_tmp, data)?;
                fs.sync_file(&marker_tmp)?;
            }
            if marker_bytes.is_some() {
                fs.rename(&marker_tmp, &marker)?;
                marker_created = true;
            }
            if backup_bytes.is_some() {
                fs.rename(&bak_tmp, &bak)?;
                bak_replaced = true;
            }
            if marker_bytes.is_some() || backup_bytes.is_some() {
                if let Some(dir) = path.parent() {
                    if !dir.as_os_str().is_empty() {
                        fs.sync_dir(dir)?;
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = prepare {
            let _ = fs.remove_file(&tmp);
            let _ = fs.remove_file(&bak_tmp);
            let _ = fs.remove_file(&marker_tmp);
            let mut failures = Vec::new();
            if marker_created {
                if let Err(e) = clear_pending_marker(fs, path) {
                    failures.push(format!("удаление маркера незавершённого сохранения: {e}"));
                }
            }
            if bak_replaced {
                failures.extend(restore_previous_backup(fs, path, &bak, previous_bak.as_ref()));
            }
            let mut message = format!(
                "не удалось подготовить файл настроек {}: {e}; прежние настройки не изменены",
                path.display()
            );
            if !failures.is_empty() {
                message.push_str("; не удалось вернуть служебные файлы: ");
                message.push_str(&failures.join("; "));
            }
            return Err(io::Error::new(e.kind(), message));
        }

        // Применение новых паролей до замены файла, чтобы при сбое старый файл
        // оставался рабочим; удаления выполняются только после замены файла.
        let mut applied_sets: Vec<(String, Option<String>)> = Vec::new();
        for change in &sets {
            let SecretChange::Set { key, old, new } = change else {
                continue;
            };
            if let Err(e) = secrets.set(key, new) {
                let mut failures = rollback_sets(secrets, &applied_sets);
                let _ = fs.remove_file(&tmp);
                if failures.is_empty() && marker_bytes.is_some() {
                    if let Err(e) = clear_pending_marker(fs, path) {
                        failures.push(format!("удаление маркера незавершённого сохранения: {e}"));
                    }
                }
                return Err(save_failure(
                    format!("не удалось записать пароль «{}»: {e}", display_key(key)),
                    failures,
                    path,
                    &bak,
                ));
            }
            applied_sets.push((key.clone(), old.clone()));
        }

        if let Err(e) = fs.rename(&tmp, path) {
            let mut failures = rollback_sets(secrets, &applied_sets);
            let _ = fs.remove_file(&tmp);
            if failures.is_empty() && marker_bytes.is_some() {
                if let Err(e) = clear_pending_marker(fs, path) {
                    failures.push(format!("удаление маркера незавершённого сохранения: {e}"));
                }
            }
            return Err(save_failure(
                format!("не удалось заменить файл настроек {}: {e}", path.display()),
                failures,
                path,
                &bak,
            ));
        }

        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                if let Err(e) = fs.sync_dir(dir) {
                    let mut failures = rollback_sets(secrets, &applied_sets);
                    failures.extend(rollback_file(fs, path, &old_bytes, &tmp));
                    if failures.is_empty() && marker_bytes.is_some() {
                        if let Err(e) = clear_pending_marker(fs, path) {
                            failures.push(format!("удаление маркера незавершённого сохранения: {e}"));
                        }
                    }
                    return Err(save_failure(
                        format!("не удалось синхронизировать каталог настроек {}: {e}", dir.display()),
                        failures,
                        path,
                        &bak,
                    ));
                }
            }
        }

        // Старый пароль удаляется только после сохранения нового профиля и файла.
        let mut applied_deletes: Vec<(String, String)> = Vec::new();
        for change in &deletes {
            let SecretChange::Delete { key, old } = change else {
                continue;
            };
            if let Err(e) = secrets.delete(key) {
                let mut failures = rollback_deletes(secrets, &applied_deletes);
                failures.extend(rollback_sets(secrets, &applied_sets));
                failures.extend(rollback_file(fs, path, &old_bytes, &tmp));
                if failures.is_empty() && marker_bytes.is_some() {
                    if let Err(e) = clear_pending_marker(fs, path) {
                        failures.push(format!("удаление маркера незавершённого сохранения: {e}"));
                    }
                }
                return Err(save_failure(
                    format!("не удалось удалить пароль «{}»: {e}", display_key(key)),
                    failures,
                    path,
                    &bak,
                ));
            }
            applied_deletes.push((key.clone(), old.clone()));
        }

        if marker_bytes.is_some() {
            clear_pending_marker(fs, path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "настройки сохранены, но не удалось удалить маркер незавершённого сохранения {}: {e}",
                        marker.display()
                    ),
                )
            })?;
        }
        self.secret_baseline.replace_from(&desired);
        Ok(())
    }
}

/// Результат успешного фонового сохранения: какие имена удалённых профилей
/// можно убрать из списка ожидающих очистки секретов.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveSuccess {
    pub seq: u64,
    pub removed: Vec<String>,
}

/// Ошибка фонового сохранения без значений секретов.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveFailure {
    pub seq: u64,
    pub kind: io::ErrorKind,
    pub message: String,
}

/// События, накопившиеся со времени предыдущего опроса. Хранится не более
/// одного последнего успеха и одной последней ошибки, поэтому очередь
/// ограничена независимо от числа сохранений.
#[doc(hidden)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SaveEvents {
    pub success: Option<SaveSuccess>,
    pub failure: Option<SaveFailure>,
}

type SaveJobResult = Result<(), (io::ErrorKind, String)>;

struct SaveJob {
    seq: u64,
    settings: Settings,
    removed: Vec<String>,
}

#[derive(Default)]
struct SaverState {
    next_seq: u64,
    pending: Option<SaveJob>,
    running: bool,
    closed: bool,
    last_success: Option<SaveSuccess>,
    last_error: Option<SaveFailure>,
    waiters: BTreeMap<u64, Option<SaveJobResult>>,
}

struct SaverShared {
    state: Mutex<SaverState>,
    cv: Condvar,
}

impl SaverShared {
    fn lock(&self) -> MutexGuard<'_, SaverState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Фоновое сохранение настроек: ввод и отрисовка интерфейса только ставят
/// последний подтверждённый снимок в очередь, а синхронная запись файла и
/// обращение к хранилищу секретов выполняются в отдельном потоке.
///
/// В очереди не более одного ожидающего задания: новый подтверждённый снимок
/// заменяет ещё не начатый предыдущий, поэтому очередь не растёт. Уже начатая
/// запись завершается, после чего выполняется последний снимок.
#[doc(hidden)]
pub struct SettingsSaver {
    shared: Arc<SaverShared>,
}

impl SettingsSaver {
    pub fn new(path: PathBuf, secrets: Arc<dyn SecretStore>) -> Self {
        let shared = Arc::new(SaverShared { state: Mutex::new(SaverState::default()), cv: Condvar::new() });
        let worker_shared = Arc::clone(&shared);
        let thread_name = format!("bratsk-save-{}", path.display());
        let spawn = std::thread::Builder::new().name(thread_name).spawn(move || loop {
            let job = {
                let mut state = worker_shared.lock();
                loop {
                    if let Some(job) = state.pending.take() {
                        state.running = true;
                        break job;
                    }
                    state.running = false;
                    if state.closed {
                        return;
                    }
                    state = worker_shared.cv.wait(state).unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            };
            let SaveJob { seq, settings, removed } = job;
            let result = match settings.save(&path, secrets.as_ref(), &removed) {
                Ok(()) => Ok(()),
                Err(e) => {
                    let mut message = e.to_string();
                    for profile in &settings.profiles {
                        if let Some(secret) = profile.password.as_deref().filter(|value| !value.is_empty()) {
                            if message.contains(secret) {
                                message = message.replace(secret, "[скрыто]");
                            }
                        }
                    }
                    Err((e.kind(), message))
                }
            };
            drop(settings);
            let mut state = worker_shared.lock();
            state.running = false;
            if let Some(slot) = state.waiters.get_mut(&seq) {
                *slot = Some(result.clone());
            }
            match result {
                Ok(()) => {
                    // Более новое успешное сохранение делает прежнюю ошибку
                    // устаревшей: её нельзя показывать после успешной записи.
                    state.last_error = None;
                    state.last_success = Some(SaveSuccess { seq, removed });
                }
                Err((kind, message)) => {
                    state.last_error = Some(SaveFailure { seq, kind, message });
                }
            }
            worker_shared.cv.notify_all();
        });
        if let Err(e) = spawn {
            warn!("не удалось запустить фоновое сохранение настроек: {e}");
            let mut state = shared.lock();
            state.closed = true;
        }
        Self { shared }
    }

    /// Ставит последний подтверждённый снимок настроек в очередь. Возвращает
    /// номер задания либо `None`, если фоновое сохранение уже остановлено.
    pub fn enqueue(&self, settings: &Settings, removed: &[String]) -> Option<u64> {
        let snapshot = settings.snapshot_for_save();
        let removed = removed.to_vec();
        let mut state = self.shared.lock();
        if state.closed {
            return None;
        }
        state.next_seq = state.next_seq.wrapping_add(1).max(1);
        let seq = state.next_seq;
        state.pending = Some(SaveJob { seq, settings: snapshot, removed });
        self.shared.cv.notify_all();
        Some(seq)
    }

    /// Забирает накопленные события сохранения, не дожидаясь завершения.
    pub fn take_events(&self) -> SaveEvents {
        let mut state = self.shared.lock();
        SaveEvents { success: state.last_success.take(), failure: state.last_error.take() }
    }

    /// Ждёт, пока в очереди не останется текущего и ожидающего сохранения.
    /// Возвращает `false` при истечении срока.
    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.lock();
        loop {
            if !state.running && state.pending.is_none() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }

    /// Ставит последний снимок и ждёт его завершения в пределах `timeout`.
    /// События успеха и ошибки при этом не поглощаются: их можно получить
    /// через [`SettingsSaver::take_events`].
    pub fn flush(&self, settings: &Settings, removed: &[String], timeout: Duration) -> io::Result<()> {
        let snapshot = settings.snapshot_for_save();
        let removed = removed.to_vec();
        let seq = {
            let mut state = self.shared.lock();
            if state.closed {
                return Err(io::Error::other("сохранение настроек остановлено"));
            }
            state.next_seq = state.next_seq.wrapping_add(1).max(1);
            let seq = state.next_seq;
            state.pending = Some(SaveJob { seq, settings: snapshot, removed });
            state.waiters.insert(seq, None);
            self.shared.cv.notify_all();
            seq
        };
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.lock();
        loop {
            if matches!(state.waiters.get(&seq), Some(Some(_))) {
                let result = state.waiters.remove(&seq).flatten();
                return match result {
                    Some(Ok(())) => Ok(()),
                    Some(Err((kind, message))) => Err(io::Error::new(kind, message)),
                    None => Err(io::Error::other("сохранение настроек не дало результата")),
                };
            }
            let now = Instant::now();
            if now >= deadline {
                state.waiters.remove(&seq);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "превышено время ожидания сохранения настроек",
                ));
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }
}

impl Drop for SettingsSaver {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.closed = true;
        self.shared.cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::MemoryStore;
    use bratsk_core::ProxyKind;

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

    #[test]
    fn fresh_and_legacy_settings_choose_a_supported_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = MemoryStore::default();
        let expected = if cfg!(windows) { Mode::SystemProxy } else { Mode::LocalOnly };
        assert_eq!(Settings::load(&path, &store).unwrap().mode, expected);
        // Старые файлы без поля mode должны получать тот же рабочий режим.
        fs::write(&path, r#"listen = "127.0.0.1:19080""#).unwrap();
        let loaded = Settings::load(&path, &store).unwrap();
        assert_eq!(loaded.mode, expected);
        assert_eq!(loaded.listen.port(), 19080);
        assert!(loaded.mode.platform_unavailable_reason().is_none());
    }

    #[test]
    fn explicit_unsupported_modes_are_not_silently_downgraded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = MemoryStore::default();
        for (name, mode) in [("system_proxy", Mode::SystemProxy), ("full_tunnel", Mode::FullTunnel)] {
            let text = format!("mode = {name:?}\n");
            fs::write(&path, &text).unwrap();
            let loaded = Settings::load(&path, &store).unwrap();
            assert_eq!(loaded.mode, mode);
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
            if mode == Mode::FullTunnel || !bratsk_platform::system_proxy_supported() {
                assert!(loaded.mode.platform_unavailable_reason().is_some());
            }
        }
    }

    struct UnavailableStore;

    impl SecretStore for UnavailableStore {
        fn get(&self, _: &str) -> io::Result<Option<String>> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
        }
        fn set(&self, _: &str, _: &str) -> io::Result<()> {
            panic!("нельзя менять секреты после ошибки загрузки");
        }
        fn delete(&self, _: &str) -> io::Result<()> {
            panic!("нельзя удалять непрочитанный пароль");
        }
        fn persistent(&self) -> bool {
            true
        }
    }

    #[test]
    fn failed_secret_load_blocks_save_without_losing_profiles_or_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = MemoryStore::default();
        let mut initial = Settings::default();
        initial.profiles.push(profile("office", Some("keep-this-secret")));
        initial.save(&path, &store, &[]).unwrap();
        let original = fs::read(&path).unwrap();
        let mut loaded = Settings::load(&path, &UnavailableStore).unwrap();
        assert_eq!(loaded.profiles[0].name, "office");
        assert!(loaded.secret_load_errors.contains_key("office"));
        assert!(!toml::to_string(&loaded).unwrap().contains("secret_load_errors"));
        loaded.profiles.clear();
        assert!(loaded.save(&path, &UnavailableStore, &["office".into()]).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        let restored = Settings::load(&path, &store).unwrap();
        assert!(restored.secret_load_errors.is_empty());
        assert_eq!(restored.profiles[0].password.as_deref(), Some("keep-this-secret"));
    }

    #[test]
    fn failed_settings_write_does_not_delete_renamed_profile_secret() {
        let dir = tempfile::tempdir().unwrap();
        // Замена каталога файлом заведомо завершается ошибкой на всех платформах.
        let path = dir.path().join("settings.toml");
        fs::create_dir(&path).unwrap();
        let store = MemoryStore::default();
        store.set("Bratsk/old", "keep-me").unwrap();
        let mut settings = Settings::default();
        settings.profiles.push(profile("new", Some("keep-me")));
        assert!(settings.save(&path, &store, &["old".into()]).is_err());
        assert_eq!(store.get("Bratsk/old").unwrap().as_deref(), Some("keep-me"));
    }

    #[test]
    fn passwords_go_to_store_not_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = MemoryStore::default();
        let mut s = Settings::default();
        s.profiles.push(profile("офис", Some("секрет-123")));
        s.active_profile = Some("офис".into());
        s.save(&path, &store, &[]).unwrap();

        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("секрет-123"), "пароль попал в файл:\n{text}");
        assert_eq!(store.get("Bratsk/офис").unwrap().as_deref(), Some("секрет-123"));

        let loaded = Settings::load(&path, &store).unwrap();
        assert_eq!(loaded, s, "после загрузки пароль восстановлен из хранилища");
        assert_eq!(loaded.active().unwrap().name, "офис");
    }

    #[test]
    fn removed_and_renamed_profiles_lose_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = MemoryStore::default();
        let mut s = Settings::default();
        s.profiles.push(profile("a", Some("1")));
        s.profiles.push(profile("b", Some("2")));
        s.save(&path, &store, &[]).unwrap();

        s.profiles.retain(|p| p.name != "b");
        s.profiles[0].name = "a2".into();
        s.save(&path, &store, &["a".into(), "b".into()]).unwrap();
        assert_eq!(store.get("Bratsk/a").unwrap(), None);
        assert_eq!(store.get("Bratsk/b").unwrap(), None);
        assert_eq!(store.get("Bratsk/a2").unwrap().as_deref(), Some("1"));
    }

    #[test]
    fn empty_password_clears_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = MemoryStore::default();
        let mut s = Settings::default();
        s.profiles.push(profile("a", Some("1")));
        s.save(&path, &store, &[]).unwrap();
        s.profiles[0].password = Some(String::new());
        s.save(&path, &store, &[]).unwrap();
        assert_eq!(store.get("Bratsk/a").unwrap(), None);
    }

    #[test]
    fn missing_file_gives_defaults_and_manual_password_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let store = MemoryStore::default();
        assert_eq!(Settings::load(&path, &store).unwrap(), Settings::default());

        fs::write(
            &path,
            "[[profiles]]\nname = \"x\"\nkind = \"socks5\"\nhost = \"h\"\nport = 1080\npassword = \"manual\"\n",
        )
        .unwrap();
        let s = Settings::load(&path, &store).unwrap();
        assert_eq!(s.profiles[0].password.as_deref(), Some("manual"));
        s.save(&path, &store, &[]).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("manual"));
        assert_eq!(store.get("Bratsk/x").unwrap().as_deref(), Some("manual"));
    }
    const SAVER_OFFICE_OLD: &str = "synthetic-saver-office-old";
    const SAVER_OFFICE_NEW: &str = "synthetic-saver-office-new";
    const SAVER_HOME: &str = "synthetic-saver-home-secret";
    const SAVER_PANEL: &str = "synthetic-saver-panel-secret";

    fn saver_profile(name: &str, pw: Option<&str>) -> ProxyProfile {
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

    struct SaverGate {
        reached: std::sync::atomic::AtomicBool,
        released: Mutex<bool>,
        cv: Condvar,
    }

    impl SaverGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                reached: std::sync::atomic::AtomicBool::new(false),
                released: Mutex::new(false),
                cv: Condvar::new(),
            })
        }

        fn enter(&self) {
            self.reached.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut released = self.released.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let started = Instant::now();
            while !*released {
                let left = Duration::from_secs(10).saturating_sub(started.elapsed());
                if left.is_zero() {
                    break;
                }
                let (guard, _) =
                    self.cv.wait_timeout(released, left).unwrap_or_else(|poisoned| poisoned.into_inner());
                released = guard;
            }
        }

        fn wait_reached(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            while !self.reached.load(std::sync::atomic::Ordering::SeqCst) {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        }

        fn release(&self) {
            let mut released = self.released.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            *released = true;
            self.cv.notify_all();
        }
    }

    #[derive(Default)]
    struct SaverSpyState {
        map: std::collections::HashMap<String, String>,
        fail_set: bool,
        set_gate: Option<Arc<SaverGate>>,
        gets: Vec<String>,
        sets: Vec<(String, String)>,
        deletes: Vec<String>,
    }

    #[derive(Default)]
    struct SaverSpy {
        state: Mutex<SaverSpyState>,
    }

    impl SaverSpy {
        fn lock(&self) -> MutexGuard<'_, SaverSpyState> {
            self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        fn value(&self, key: &str) -> Option<String> {
            self.lock().map.get(key).cloned()
        }

        fn clear_log(&self) {
            let mut state = self.lock();
            state.gets.clear();
            state.sets.clear();
            state.deletes.clear();
        }

        fn log(&self) -> (Vec<String>, Vec<(String, String)>, Vec<String>) {
            let state = self.lock();
            (state.gets.clone(), state.sets.clone(), state.deletes.clone())
        }

        fn set_fail(&self, fail: bool) {
            self.lock().fail_set = fail;
        }

        fn block_set(&self, gate: Arc<SaverGate>) {
            self.lock().set_gate = Some(gate);
        }
    }

    impl SecretStore for SaverSpy {
        fn get(&self, key: &str) -> io::Result<Option<String>> {
            let mut state = self.lock();
            state.gets.push(key.to_string());
            Ok(state.map.get(key).cloned())
        }

        fn set(&self, key: &str, secret: &str) -> io::Result<()> {
            let gate = {
                let mut state = self.lock();
                state.sets.push((key.to_string(), secret.to_string()));
                if state.fail_set {
                    return Err(io::Error::other(format!(
                        "синтетический отказ записи пароля для значения {secret}"
                    )));
                }
                state.set_gate.take()
            };
            if let Some(gate) = gate {
                gate.enter();
            }
            self.lock().map.insert(key.to_string(), secret.to_string());
            Ok(())
        }

        fn delete(&self, key: &str) -> io::Result<()> {
            let mut state = self.lock();
            state.deletes.push(key.to_string());
            state.map.remove(key);
            Ok(())
        }

        fn persistent(&self) -> bool {
            true
        }
    }

    fn seed_saver_settings(path: &Path, spy: &Arc<SaverSpy>) -> Settings {
        let settings = Settings {
            profiles: vec![
                saver_profile("office", Some(SAVER_OFFICE_OLD)),
                saver_profile("home", Some(SAVER_HOME)),
                saver_profile("panel", Some(SAVER_PANEL)),
            ],
            active_profile: Some("office".into()),
            ..Settings::default()
        };
        settings.save(path, spy.as_ref(), &[]).unwrap();
        spy.clear_log();
        let loaded = Settings::load(path, spy.as_ref()).unwrap();
        assert!(loaded.file_load_error.is_none(), "{:?}", loaded.file_load_error);
        assert!(loaded.secret_load_errors.is_empty(), "{:?}", loaded.secret_load_errors);
        spy.clear_log();
        loaded
    }

    fn assert_no_secret_in_message(message: &str) {
        for secret in [SAVER_OFFICE_OLD, SAVER_OFFICE_NEW, SAVER_HOME, SAVER_PANEL] {
            assert!(!message.contains(secret), "секрет в тексте ошибки: {message}");
        }
    }

    #[test]
    fn background_saver_coalesces_snapshots_and_touches_only_changed_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let spy = Arc::new(SaverSpy::default());
        let mut current = seed_saver_settings(&path, &spy);
        let saver = SettingsSaver::new(path.clone(), spy.clone());

        let gate = SaverGate::new();
        spy.block_set(gate.clone());
        current.profiles[0].password = Some(SAVER_OFFICE_NEW.into());
        let first_seq = saver.enqueue(&current, &[]).expect("задание должно приняться");
        assert_eq!(first_seq, 1);
        assert!(gate.wait_reached(Duration::from_secs(5)), "первая запись должна дойти до хранилища");

        // Пока рабочая запись заблокирована, поток ввода/подтверждения только
        // заменяет один ожидающий снимок и не ждёт хранилище.
        let mut last_seq = first_seq;
        for i in 0..30 {
            current.profiles[0].password = Some(format!("synthetic-saver-latest-{i}"));
            current.bypass = format!("localhost;*.saver-{i}.invalid");
            let started = Instant::now();
            let seq = saver.enqueue(&current, &[]).expect("очередь не должна закрываться");
            assert!(
                started.elapsed() < Duration::from_millis(100),
                "постановка снимка не должна ждать хранилище: {:?}",
                started.elapsed()
            );
            last_seq = seq;
        }
        {
            let state = saver.shared.lock();
            assert!(state.running, "первая запись ещё выполняется");
            assert!(state.pending.is_some(), "должен остаться один ожидающий снимок");
            assert!(state.waiters.is_empty(), "без flush ожидающих результата быть не должно");
            let pending = state.pending.as_ref().unwrap();
            assert_eq!(
                pending.settings.profiles[0].password.as_deref(),
                Some("synthetic-saver-latest-29"),
                "в очереди должен быть только последний подтверждённый снимок"
            );
        }

        gate.release();
        assert!(saver.wait_idle(Duration::from_secs(5)), "очередь должна опустеть после разблокировки");

        let (gets, sets, deletes) = spy.log();
        assert_eq!(
            gets,
            vec!["Bratsk/office".to_string(), "Bratsk/office".to_string()],
            "читать разрешено только изменённый профиль: {gets:?}"
        );
        assert_eq!(
            sets,
            vec![
                ("Bratsk/office".to_string(), SAVER_OFFICE_NEW.to_string()),
                ("Bratsk/office".to_string(), "synthetic-saver-latest-29".to_string()),
            ],
            "должны выполниться только первая запись и последний снимок: {sets:?}"
        );
        assert!(deletes.is_empty(), "удалений быть не должно: {deletes:?}");

        let events = saver.take_events();
        assert!(events.failure.is_none(), "{:?}", events.failure);
        let success = events.success.expect("успешное сохранение должно быть видно");
        assert_eq!(success.seq, last_seq);
        assert!(success.removed.is_empty());

        assert_eq!(spy.value("Bratsk/office").as_deref(), Some("synthetic-saver-latest-29"));
        assert_eq!(spy.value("Bratsk/home").as_deref(), Some(SAVER_HOME));
        assert_eq!(spy.value("Bratsk/panel").as_deref(), Some(SAVER_PANEL));
        let text = fs::read_to_string(&path).unwrap();
        for secret in [SAVER_OFFICE_OLD, SAVER_OFFICE_NEW, SAVER_HOME, SAVER_PANEL] {
            assert!(!text.contains(secret), "секрет попал в файл настроек: {text}");
        }
        assert!(!text.contains("synthetic-saver-latest-29"));

        // Общий снимок отпечатков после успешной записи: последующее
        // сохранение только несекретных полей не обращается к хранилищу.
        spy.clear_log();
        current.bypass = "localhost;*.after-background-save.invalid".into();
        assert!(saver.enqueue(&current, &[]).is_some());
        assert!(saver.wait_idle(Duration::from_secs(5)));
        let (gets, sets, deletes) = spy.log();
        assert!(gets.is_empty(), "неизменённые секреты не читаются: {gets:?}");
        assert!(sets.is_empty(), "неизменённые секреты не пишутся: {sets:?}");
        assert!(deletes.is_empty(), "{deletes:?}");
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.bypass, "localhost;*.after-background-save.invalid");
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some("synthetic-saver-latest-29"));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(SAVER_HOME));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(SAVER_PANEL));
    }

    #[test]
    fn flush_timeout_is_bounded_and_keeps_operation_retryable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let spy = Arc::new(SaverSpy::default());
        let mut current = seed_saver_settings(&path, &spy);
        let saver = SettingsSaver::new(path.clone(), spy.clone());

        let gate = SaverGate::new();
        spy.block_set(gate.clone());
        current.profiles[0].password = Some(SAVER_OFFICE_NEW.into());
        let started = Instant::now();
        let err = saver
            .flush(&current, &[], Duration::from_millis(150))
            .expect_err("заблокированное хранилище обязано упереться в срок flush");
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(
            elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(2),
            "flush должен ждать не дольше заданного срока: {elapsed:?}"
        );
        assert_no_secret_in_message(&err.to_string());
        assert!(saver.shared.lock().waiters.is_empty(), "ожидание по таймауту должно быть убрано");

        gate.release();
        assert!(saver.wait_idle(Duration::from_secs(5)));
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some(SAVER_OFFICE_NEW));
        assert_eq!(spy.value("Bratsk/home").as_deref(), Some(SAVER_HOME));
        assert_eq!(spy.value("Bratsk/panel").as_deref(), Some(SAVER_PANEL));
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some(SAVER_OFFICE_NEW));
        assert!(saver.take_events().success.is_some(), "отложенная запись должна завершиться успешно");
        assert!(saver.take_events().success.is_none(), "события забираются один раз");
    }

    #[test]
    fn flush_failure_is_sanitized_and_keeps_last_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let spy = Arc::new(SaverSpy::default());
        let mut current = seed_saver_settings(&path, &spy);
        let original_file = fs::read(&path).unwrap();
        let saver = SettingsSaver::new(path.clone(), spy.clone());

        spy.set_fail(true);
        current.profiles[0].password = Some(SAVER_OFFICE_NEW.into());
        let err = saver
            .flush(&current, &[], Duration::from_secs(5))
            .expect_err("отказ хранилища должен вернуться из flush");
        let message = err.to_string();
        assert_eq!(err.kind(), io::ErrorKind::Other, "{message}");
        assert_no_secret_in_message(&message);
        assert!(message.contains("[скрыто]"), "значение секрета должно быть скрыто: {message}");
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some(SAVER_OFFICE_OLD));
        assert_eq!(spy.value("Bratsk/home").as_deref(), Some(SAVER_HOME));
        assert_eq!(spy.value("Bratsk/panel").as_deref(), Some(SAVER_PANEL));
        assert_eq!(fs::read(&path).unwrap(), original_file, "при ошибке прежний файл не меняется");

        let events = saver.take_events();
        let failure = events.failure.expect("ошибка фонового сохранения должна быть видна");
        assert_eq!(failure.kind, io::ErrorKind::Other);
        assert_no_secret_in_message(&failure.message);
        assert!(events.success.is_none());

        spy.set_fail(false);
        current.profiles[0].password = Some("synthetic-saver-office-latest".into());
        saver
            .flush(&current, &[], Duration::from_secs(5))
            .expect("после устранения отказа сохранение проходит");
        assert_eq!(spy.value("Bratsk/office").as_deref(), Some("synthetic-saver-office-latest"));
        let reloaded = Settings::load(&path, spy.as_ref()).unwrap();
        assert_eq!(reloaded.profiles[0].password.as_deref(), Some("synthetic-saver-office-latest"));
        assert_eq!(reloaded.profiles[1].password.as_deref(), Some(SAVER_HOME));
        assert_eq!(reloaded.profiles[2].password.as_deref(), Some(SAVER_PANEL));
        let text = fs::read_to_string(&path).unwrap();
        for secret in [SAVER_OFFICE_NEW, SAVER_HOME, SAVER_PANEL, "synthetic-saver-office-latest"] {
            assert!(!text.contains(secret), "секрет в файле настроек: {text}");
        }
    }
}
