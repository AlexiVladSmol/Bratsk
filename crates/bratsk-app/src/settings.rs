//! Настройки приложения (`settings.toml`). Пароли в файл не пишутся — они в [`SecretStore`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:18080".parse().unwrap()
}
fn default_bypass() -> String {
    if cfg!(target_os = "linux") {
        "localhost;127.0.0.0/8;::1".into()
    } else {
        "<local>;localhost;127.*;[::1]".into()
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
        }
    }
}

/// Файловые операции, которые выполняет загрузка и сохранение настроек.
///
/// Типаж выделен, чтобы проверять отказы записи, синхронизации, замены файла
/// и отката подменной реализацией без изменения реальной файловой системы.
pub trait SettingsFs {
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
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)
    }

    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        fs::read(path)
    }

    fn write_file(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let mut file = fs::File::create(path)?;
        file.write_all(data)?;
        file.flush()
    }

    fn sync_file(&self, path: &Path) -> io::Result<()> {
        if path.is_dir() {
            #[cfg(unix)]
            {
                return fs::File::open(path)?.sync_all();
            }
            #[cfg(not(unix))]
            {
                return Ok(());
            }
        }
        fs::OpenOptions::new().write(true).open(path)?.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            fs::File::open(dir)?.sync_all()
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(())
        }
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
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

fn move_to_corrupt(path: &Path) -> io::Result<()> {
    let corrupt = corrupt_backup_path(path);
    if !path.exists() {
        return Ok(());
    }
    if corrupt.exists() {
        fs::remove_file(&corrupt).map_err(|e| {
            io::Error::new(e.kind(), format!("не удалось заменить прежнюю копию {}: {e}", corrupt.display()))
        })?;
    }
    fs::rename(path, &corrupt).map_err(|e| {
        io::Error::new(e.kind(), format!("не удалось сохранить копию текущего файла {}: {e}", path.display()))
    })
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

/// Проверяет весь набор ключей маркера до любых изменений: каждый ключ должен
/// принадлежать пространству имён приложения и подтверждаться профилем из
/// файла настроек, резервной копии, временного файла или сохранённой копии
/// текущего файла. Это пропускает штатные добавление, удаление и переименование
/// профилей, но не позволяет маркеру удалить посторонний секрет. Сообщение об
/// отказе не содержит имён ключей и значений.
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
    add_profile_keys_from_file(fs, &corrupt_backup_path(path), &mut confirmed);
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
    let tmp = temp_path(path);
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
        for p in &mut s.profiles {
            let key = profile_key(&p.name);
            let affected = match &pending {
                PendingState::Present(keys) => keys.iter().any(|k| k == &key),
                PendingState::Invalid(_) => true,
                PendingState::Absent => false,
            };
            if p.password.is_some() {
                // Пароль вписан в файл вручную — при следующем сохранении уедет в хранилище.
            } else if affected {
                let err = "незавершённое сохранение настроек: пароль не загружен до явного восстановления"
                    .to_string();
                warn!("профиль «{}»: {err}", p.name);
                s.secret_load_errors.insert(p.name.clone(), err);
            } else {
                match secrets.get(&key) {
                    Ok(pw) => p.password = pw,
                    Err(e) => {
                        warn!("профиль «{}»: {e}", p.name);
                        s.secret_load_errors.insert(p.name.clone(), e.to_string());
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
        move_to_corrupt(path)?;
        let fs = RealFs;
        fs.remove_file(&temp_path(path))?;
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
    /// из хранилища. Если обнаружен маркер незавершённого сохранения, пароли
    /// затронутых профилей удаляются из хранилища (резервный TOML их не
    /// восстанавливает) и маркер снимается только после успешного восстановления.
    pub fn restore_backup(path: &Path, secrets: &dyn SecretStore) -> io::Result<Self> {
        let bak = backup_path(path);
        let fs = RealFs;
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
        let pending = read_pending_state(&fs, path);
        match &pending {
            PendingState::Absent => {}
            PendingState::Present(keys) => {
                verify_pending_keys_confirmed(&fs, path, Some(&backup_settings), keys)?;
                clear_pending_secrets(secrets, keys)?;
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
        }
        move_to_corrupt(path)?;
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
        if pending.is_present() {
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
        Settings::load(path, secrets)
    }

    /// Явное восстановление после прерванного сохранения по маркеру
    /// [`pending_path`]: удаляет из хранилища пароли задействованных профилей
    /// (их значения могли не совпасть с файлом), восстанавливает прежний TOML из
    /// `.bak` либо возвращает отсутствие файла (настройки по умолчанию), сохраняя
    /// текущий файл в `.corrupt`, и только затем снимает маркер. Повторный вызов
    /// после сбоя во время самого восстановления безопасен.
    pub fn recover_pending(path: &Path, secrets: &dyn SecretStore) -> io::Result<Self> {
        let fs = RealFs;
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
        clear_pending_secrets(secrets, &keys)?;
        match backup {
            Some((text, _)) => {
                let same = fs.read_file(path).map(|b| b == text.as_bytes()).unwrap_or(false);
                if !same {
                    move_to_corrupt(path)?;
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
                move_to_corrupt(path)?;
                fs.remove_file(&temp_path(path))?;
            }
        }
        clear_pending_marker(&fs, path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "настройки восстановлены, но не удалось удалить маркер {}: {e}",
                    pending_path(path).display()
                ),
            )
        })?;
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
        let marker = pending_path(path);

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

        // Новый файл настроек никогда не содержит паролей.
        let mut on_disk = self.clone();
        for p in &mut on_disk.profiles {
            p.password = None;
        }
        let new_bytes = toml::to_string_pretty(&on_disk)
            .map(String::into_bytes)
            .map_err(|_| io::Error::other("не удалось сериализовать настройки"))?;

        // План изменений секретов: только изменившиеся ключи.
        let mut desired: BTreeMap<String, Option<String>> = BTreeMap::new();
        for p in &self.profiles {
            let password = p.password.as_deref().filter(|v| !v.is_empty()).map(str::to_owned);
            desired.insert(profile_key(&p.name), password);
        }
        for name in removed {
            if !self.profiles.iter().any(|p| &p.name == name) {
                desired.entry(profile_key(name)).or_insert(None);
            }
        }
        let mut sets = Vec::new();
        let mut deletes = Vec::new();
        for (key, want) in desired {
            let current = secrets.get(&key).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("не удалось прочитать пароль «{}» из хранилища: {e}", display_key(&key)),
                )
            })?;
            if current == want {
                continue;
            }
            match want {
                Some(new) => sets.push(SecretChange::Set { key, old: current, new }),
                None => {
                    if let Some(old) = current {
                        deletes.push(SecretChange::Delete { key, old });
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
        let prepare = (|| -> io::Result<()> {
            fs.write_file(&tmp, &new_bytes)?;
            fs.sync_file(&tmp)?;
            if let Some(data) = &backup_bytes {
                fs.write_file(&bak, data)?;
                fs.sync_file(&bak)?;
            }
            if let Some(data) = &marker_bytes {
                fs.write_file(&marker, data)?;
                fs.sync_file(&marker)?;
                if let Some(dir) = path.parent() {
                    if !dir.as_os_str().is_empty() {
                        fs.sync_file(dir)?;
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = prepare {
            let _ = fs.remove_file(&tmp);
            if marker_bytes.is_some() {
                let _ = fs.remove_file(&marker);
            }
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "не удалось подготовить файл настроек {}: {e}; прежние настройки не изменены",
                    path.display()
                ),
            ));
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
        Ok(())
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
}
