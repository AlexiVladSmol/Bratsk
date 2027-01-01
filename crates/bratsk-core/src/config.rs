use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Протокол, на котором говорит прокси-сервер.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    /// HTTP CONNECT (Squid, 3proxy, ...). Только TCP.
    Http,
    /// SOCKS5 (Dante, 3proxy, ssh -D). TCP, а также UDP (этап 5).
    Socks5,
}

/// Профиль подключения к прокси-серверу.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyProfile {
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// На этапе 3 пароль переедет в диспетчер учётных данных Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Шифровать соединение с прокси (Squid `https_port`, stunnel перед Dante).
    #[serde(default)]
    pub tls: bool,
    /// Имя для проверки сертификата, если отличается от `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// Доп. корневой сертификат (PEM) для собственного УЦ организации.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_file: Option<PathBuf>,
    /// Делить первый TLS ClientHello туннеля на две записи.
    ///
    /// По умолчанию включено: старые профили без этого поля сохраняют
    /// прежнее поведение. Для защищённого upstream (`tls = true`) разделение
    /// вложенного ClientHello пока сохраняется всегда, в том числе при явном
    /// `false`, до отдельного решения; см. [`ProxyProfile::effective_tls_split`].
    #[serde(default = "default_tls_split")]
    pub tls_split: bool,
}

/// Значение `tls_split` для профилей, где поле не указано.
fn default_tls_split() -> bool {
    true
}

impl ProxyProfile {
    pub fn credentials(&self) -> Option<(&str, &str)> {
        match (&self.username, &self.password) {
            (Some(u), p) if !u.is_empty() => Some((u.as_str(), p.as_deref().unwrap_or(""))),
            _ => None,
        }
    }

    /// Действует ли разделение первого TLS ClientHello для этого профиля.
    ///
    /// Для защищённого upstream (`tls = true`) прежнее разделение вложенного
    /// ClientHello сохраняется при обоих значениях `tls_split`, включая явное
    /// `false`, до отдельного архитектурного решения. В остальных режимах
    /// используется значение `tls_split`.
    pub fn effective_tls_split(&self) -> bool {
        self.tls || self.tls_split
    }

    /// Краткое описание типа для UI и лога: «HTTP», «SOCKS5+TLS», ...
    pub fn kind_label(&self) -> String {
        let base = match self.kind {
            ProxyKind::Http => "HTTP",
            ProxyKind::Socks5 => "SOCKS5",
        };
        if self.tls {
            format!("{base}+TLS")
        } else {
            base.to_string()
        }
    }

    pub fn validate(&self) -> Result<()> {
        let err = |m: &str| Err(Error::Config(format!("профиль «{}»: {m}", self.name)));
        if self.name.trim().is_empty() {
            return Err(Error::Config("у профиля пустое имя".into()));
        }
        if self.host.trim().is_empty() {
            return err("не указан адрес прокси");
        }
        if self.port == 0 {
            return err("не указан порт");
        }
        if self.kind == ProxyKind::Socks5 {
            if let Some((u, p)) = self.credentials() {
                if u.len() > 255 || p.len() > 255 {
                    return err("для SOCKS5 логин и пароль не длиннее 255 байт");
                }
            }
        }
        Ok(())
    }

    /// Предупреждение о небезопасной настройке (пароль без шифрования).
    pub fn security_warning(&self) -> Option<String> {
        (self.credentials().is_some() && !self.tls).then(|| {
            format!(
                "профиль «{}»: логин и пароль передаются прокси без шифрования — \
                 включите TLS, если сервер это поддерживает",
                self.name
            )
        })
    }

    /// Значения, которые нужно скрывать в тексте: логин, пароль, пара
    /// `логин:пароль` и основанный на ней Basic-токен.
    pub fn redaction_secrets(&self) -> Vec<String> {
        credential_redaction_secrets(self.username.as_deref(), self.password.as_deref())
    }

    /// Скрывает логин, пароль и основанный на них заголовок авторизации в тексте.
    pub fn redact_secrets(&self, text: &str) -> String {
        redact_secrets_in_text(text, &self.redaction_secrets())
    }
}

/// Значения, которые нужно скрывать для пары «логин/пароль»: сам логин,
/// пароль, пара `логин:пароль` и основанный на ней заголовок `Basic`.
pub fn credential_redaction_secrets(username: Option<&str>, password: Option<&str>) -> Vec<String> {
    use base64::Engine as _;

    fn push(secrets: &mut Vec<String>, value: &str) {
        if !value.is_empty() {
            secrets.push(value.to_string());
        }
    }

    let mut secrets = Vec::new();
    if let Some(user) = username {
        push(&mut secrets, user);
    }
    if let Some(pass) = password {
        push(&mut secrets, pass);
    }
    if let Some(user) = username.filter(|user| !user.is_empty()) {
        let pass = password.unwrap_or("");
        let pair = format!("{user}:{pass}");
        push(&mut secrets, &pair);
        let token = base64::engine::general_purpose::STANDARD.encode(pair.as_bytes());
        push(&mut secrets, &format!("Basic {token}"));
        push(&mut secrets, &token);
    }
    secrets
}

/// Скрывает перечисленные секреты в тексте от самых длинных к коротким,
/// чтобы короткий логин не разрезал пару или Base64-токен.
pub fn redact_secrets_in_text(text: &str, secrets: &[String]) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut ordered: Vec<&str> =
        secrets.iter().map(String::as_str).filter(|secret| !secret.is_empty()).collect();
    if ordered.is_empty() {
        return text.to_string();
    }
    ordered.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    let mut out = text.to_string();
    for secret in ordered {
        if out.contains(secret) {
            out = out.replace(secret, "***");
        }
    }
    out
}

impl fmt::Debug for ProxyProfile {
    // Пароль никогда не попадает в лог.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyProfile")
            .field("name", &self.name)
            .field("kind", &self.kind_label())
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_ca_file", &self.tls_ca_file)
            .field("tls_split", &self.tls_split)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListenConfig {
    /// Адрес локального прокси (HTTP и SOCKS5 на одном порту).
    #[serde(default = "default_listen")]
    pub addr: SocketAddr,
    /// Имя профиля, через который идёт трафик.
    pub profile: String,
    /// Исключения системного прокси (формат Windows `ProxyOverride`):
    /// эти адреса приложения открывают напрямую, мимо Bratsk.
    #[serde(default = "default_bypass")]
    pub bypass: String,
}

/// Адрес локального прокси по умолчанию (HTTP и SOCKS5 на одном порту).
pub fn default_listen() -> SocketAddr {
    "127.0.0.1:18080".parse().unwrap()
}

/// Исключения системного прокси по умолчанию для текущей ОС.
pub fn default_bypass() -> String {
    if cfg!(target_os = "linux") {
        "localhost;127.0.0.0/8;::1".into()
    } else {
        "<local>;localhost;127.*;[::1]".into()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub listen: ListenConfig,
    #[serde(default)]
    pub profiles: Vec<ProxyProfile>,
}

/// Текст ошибки TOML без строки исходника: в конфигурации есть пароль.
pub fn toml_error(source: &str, err: &toml::de::Error) -> String {
    let message = mask_quoted(err.message());
    let Some(span) = err.span() else {
        return format!("TOML: {message}");
    };
    let mut offset = span.start.min(source.len());
    while offset > 0 && !source.is_char_boundary(offset) {
        offset -= 1;
    }
    let prefix = &source[..offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
    let column = source[line_start..offset].chars().count() + 1;
    format!("TOML: {message} (строка {line}, столбец {column})")
}

/// Скрывает значения в кавычках из сообщения TOML-парсера.
fn mask_quoted(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in message.chars() {
        match quote {
            Some('"') if escaped => {
                escaped = false;
            }
            Some('"') if ch == '\\' => {
                escaped = true;
            }
            Some(q) if ch == q => {
                quote = None;
                out.push(ch);
            }
            Some(_) => {}
            None if matches!(ch, '`' | '\'' | '"') => {
                quote = Some(ch);
                out.push(ch);
                out.push_str("***");
            }
            None => out.push(ch),
        }
    }
    out
}

/// Профили, прочитанные из файла импорта (пароли удалены).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportedProfiles {
    pub profiles: Vec<ProxyProfile>,
    /// Сколько полей `password` из файла проигнорировано.
    pub ignored_passwords: usize,
}

/// Результат добавления импортированных профилей к существующим.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Добавленные профили с итоговыми уникальными именами и без паролей.
    pub added: Vec<ProxyProfile>,
    /// Профили, переименованные из-за конфликта имён: `(имя в файле, новое имя)`.
    pub renamed: Vec<(String, String)>,
    /// Сколько полей `password` было проигнорировано.
    pub ignored_passwords: usize,
}

#[derive(Deserialize)]
struct ProfilesImportFile {
    #[serde(default)]
    profiles: Vec<ProxyProfile>,
}

#[derive(Serialize)]
struct ProfilesExportFile<'a> {
    profiles: &'a [ProxyProfile],
}

static PROFILE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Максимальный допустимый размер файла импорта профилей.
const MAX_PROFILES_FILE_BYTES: usize = 1024 * 1024;

fn validate_profile_list(profiles: &[ProxyProfile]) -> Result<()> {
    for (i, p) in profiles.iter().enumerate() {
        p.validate()?;
        if profiles[..i].iter().any(|q| q.name == p.name) {
            return Err(Error::Config(format!("профиль «{}» указан дважды", p.name)));
        }
    }
    Ok(())
}

/// Сериализует профили в TOML без паролей.
///
/// Формат совместим с `bratsk.toml`: при переданном `listen` получается полная
/// конфигурация с `[listen]` и `[[profiles]]`; без него — документ только с
/// `[[profiles]]`, который можно вставить в `bratsk.toml` или `settings.toml`.
/// Поле `password` не записывается ни при каком значении.
pub fn export_profiles_toml(profiles: &[ProxyProfile], listen: Option<&ListenConfig>) -> Result<String> {
    if profiles.is_empty() {
        return Err(Error::Config("нет профилей для экспорта".into()));
    }
    let mut clean = profiles.to_vec();
    for p in &mut clean {
        p.password = None;
    }
    validate_profile_list(&clean)?;
    if let Some(listen) = listen {
        let cfg = Config { listen: listen.clone(), profiles: clean };
        cfg.validate()?;
        return toml::to_string_pretty(&cfg)
            .map_err(|_| Error::Config("не удалось сериализовать профили".into()));
    }
    toml::to_string_pretty(&ProfilesExportFile { profiles: &clean })
        .map_err(|_| Error::Config("не удалось сериализовать профили".into()))
}

/// Разбирает профили из экспорта Bratsk, `bratsk.toml` или `settings.toml`.
///
/// Пароли из файла не импортируются; ошибки TOML не раскрывают значения полей.
pub fn import_profiles_toml(text: &str) -> Result<ImportedProfiles> {
    let doc: ProfilesImportFile = toml::from_str(text).map_err(|e| Error::Config(toml_error(text, &e)))?;
    if doc.profiles.is_empty() {
        return Err(Error::Config("в файле импорта нет профилей".into()));
    }
    let mut profiles = doc.profiles;
    let mut ignored_passwords = 0usize;
    for p in &mut profiles {
        if p.password.take().is_some() {
            ignored_passwords += 1;
        }
        p.validate()?;
    }
    Ok(ImportedProfiles { profiles, ignored_passwords })
}

/// Добавляет импортированные профили к существующим без перезаписи.
///
/// Пароли из `imported` отбрасываются. Конфликты имён решаются суффиксом
/// ` (2)`, ` (3)`, …; при ошибке проверки списки не изменяются.
pub fn merge_imported_profiles(
    existing: &mut Vec<ProxyProfile>,
    imported: &[ProxyProfile],
) -> Result<ImportReport> {
    let mut clean = Vec::with_capacity(imported.len());
    let mut ignored_passwords = 0usize;
    for p in imported {
        let mut p = p.clone();
        if p.password.take().is_some() {
            ignored_passwords += 1;
        }
        p.validate()?;
        clean.push(p);
    }
    let mut used: BTreeSet<String> = existing.iter().map(|p| p.name.clone()).collect();
    let mut added = Vec::with_capacity(clean.len());
    let mut renamed = Vec::new();
    for mut p in clean {
        let original = p.name.clone();
        if used.contains(&p.name) {
            let mut suffix = 2u32;
            loop {
                let candidate = format!("{original} ({suffix})");
                if !used.contains(&candidate) {
                    p.name = candidate;
                    break;
                }
                suffix = suffix
                    .checked_add(1)
                    .ok_or_else(|| Error::Config("не удалось подобрать свободное имя профиля".into()))?;
            }
            renamed.push((original, p.name.clone()));
        }
        used.insert(p.name.clone());
        added.push(p);
    }
    existing.extend(added.iter().cloned());
    Ok(ImportReport { added, renamed, ignored_passwords })
}

/// Атомарно записывает данные в файл без перехода по символическим ссылкам.
///
/// Временный файл создаётся эксклюзивно (`create_new`) рядом с целевым с
/// правами 0600 на Unix, поэтому существующий файл или ссылка с тем же именем
/// не перезаписываются. Замена выполняется через `rename`, не следующую по
/// конечной ссылке; после записи синхронизируются файл и каталог.
pub fn write_text_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let Some(file_name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("некорректный путь файла {}", path.display()),
        ));
    };
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        if !parent.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("каталог {} не существует", parent.display()),
            ));
        }
    }
    for attempt in 0..16u32 {
        let seq = PROFILE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{}.{}.{}.tmp", file_name.to_string_lossy(), std::process::id(), seq);
        let tmp = match parent {
            Some(parent) => parent.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 15 => continue,
            Err(e) => return Err(e),
        };
        let result = (|| -> io::Result<()> {
            file.write_all(data)?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)?;
            #[cfg(unix)]
            if let Some(parent) = parent {
                if let Ok(dir) = fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        return result;
    }
    unreachable!("цикл всегда возвращает результат или повторяет попытку")
}

/// Атомарно записывает профили без паролей в файл, совместимый с `bratsk.toml`.
pub fn write_profiles_file(
    path: &Path,
    profiles: &[ProxyProfile],
    listen: Option<&ListenConfig>,
) -> io::Result<()> {
    let text = export_profiles_toml(profiles, listen)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    write_text_atomic(path, text.as_bytes())
}

fn profiles_file_too_large(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "файл профилей {} слишком большой: допустимо не более {} байт",
            path.display(),
            MAX_PROFILES_FILE_BYTES
        ),
    )
}

/// Читает профили из файла импорта; пароли игнорируются.
pub fn read_profiles_file(path: &Path) -> io::Result<ImportedProfiles> {
    let mut file = fs::File::open(path).map_err(|e| {
        io::Error::new(e.kind(), format!("не удалось прочитать файл профилей {}: {e}", path.display()))
    })?;
    if let Ok(meta) = file.metadata() {
        if meta.is_file() && meta.len() > MAX_PROFILES_FILE_BYTES as u64 {
            return Err(profiles_file_too_large(path));
        }
    }
    let mut bytes = Vec::new();
    (&mut file).take(MAX_PROFILES_FILE_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|e| {
        io::Error::new(e.kind(), format!("не удалось прочитать файл профилей {}: {e}", path.display()))
    })?;
    if bytes.len() > MAX_PROFILES_FILE_BYTES {
        return Err(profiles_file_too_large(path));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("файл профилей {} не является корректным UTF-8", path.display()),
        )
    })?;
    import_profiles_toml(&text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))
}

impl Config {
    pub fn from_toml(s: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(s).map_err(|e| Error::Config(toml_error(s, &e)))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("не удалось прочитать {}: {e}", path.display())))?;
        Self::from_toml(&s)
    }

    /// Экспортирует все профили без паролей в TOML, совместимый с `bratsk.toml`.
    pub fn export_profiles_toml(&self) -> Result<String> {
        export_profiles_toml(&self.profiles, Some(&self.listen))
    }

    /// Добавляет профили из TOML в конфигурацию без паролей и без перезаписи
    /// существующих профилей.
    pub fn import_profiles_toml(&mut self, text: &str) -> Result<ImportReport> {
        let parsed = import_profiles_toml(text)?;
        let mut report = merge_imported_profiles(&mut self.profiles, &parsed.profiles)?;
        report.ignored_passwords = report.ignored_passwords.max(parsed.ignored_passwords);
        Ok(report)
    }

    pub fn validate(&self) -> Result<()> {
        validate_profile_list(&self.profiles)?;
        self.profile(&self.listen.profile)?;
        Ok(())
    }

    pub fn profile(&self, name: &str) -> Result<&ProxyProfile> {
        self.profiles
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::Config(format!("профиль «{name}» не найден")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
        [listen]
        profile = "squid"

        [[profiles]]
        name = "squid"
        kind = "http"
        host = "10.0.0.5"
        port = 3128
        username = "ivan"
        password = "secret"

        [[profiles]]
        name = "dante"
        kind = "socks5"
        host = "10.0.0.6"
        port = 1080
        tls = true
    "#;

    #[test]
    fn parse_sample() {
        let c = Config::from_toml(SAMPLE).unwrap();
        assert_eq!(c.listen.addr.port(), 18080);
        assert_eq!(c.profiles.len(), 2);
        assert_eq!(c.profile("dante").unwrap().kind_label(), "SOCKS5+TLS");
        assert!(c.profile("squid").unwrap().security_warning().is_some());
    }

    #[test]
    fn debug_hides_password() {
        let c = Config::from_toml(SAMPLE).unwrap();
        let s = format!("{:?}", c.profile("squid").unwrap());
        assert!(!s.contains("secret"), "{s}");
    }

    fn profile_with_credentials(name: &str, user: &str, pass: &str) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: Some(user.into()),
            password: Some(pass.into()),
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }
    }

    /// Секреты активного, второго (неактивного) и несохранённого профилей,
    /// включая `Basic`-токены, собраны и скрываются от длинных значений к
    /// коротким: логин не разрезает пару и заголовок авторизации.
    #[test]
    fn redaction_secrets_cover_active_second_and_unsaved_profiles_with_basic() {
        const ACTIVE_USER: &str = "synthetic-78-active-user";
        const ACTIVE_PASS: &str = "synthetic-78-active-password";
        const ACTIVE_BASIC: &str = "c3ludGhldGljLTc4LWFjdGl2ZS11c2VyOnN5bnRoZXRpYy03OC1hY3RpdmUtcGFzc3dvcmQ=";
        const SECOND_USER: &str = "synthetic-78-second-user";
        const SECOND_PASS: &str = "synthetic-78-second-password";
        const SECOND_BASIC: &str = "c3ludGhldGljLTc4LXNlY29uZC11c2VyOnN5bnRoZXRpYy03OC1zZWNvbmQtcGFzc3dvcmQ=";
        const FORM_USER: &str = "synthetic-78-form-user-new";
        const FORM_PASS: &str = "synthetic-78-form-password-new";
        const FORM_BASIC: &str =
            "c3ludGhldGljLTc4LWZvcm0tdXNlci1uZXc6c3ludGhldGljLTc4LWZvcm0tcGFzc3dvcmQtbmV3";

        let active = profile_with_credentials("активный", ACTIVE_USER, ACTIVE_PASS);
        let second = profile_with_credentials("второй", SECOND_USER, SECOND_PASS);
        let form_secrets = credential_redaction_secrets(Some(FORM_USER), Some(FORM_PASS));

        for (label, profile, user, pass, token) in [
            ("активный", &active, ACTIVE_USER, ACTIVE_PASS, ACTIVE_BASIC),
            ("второй", &second, SECOND_USER, SECOND_PASS, SECOND_BASIC),
        ] {
            let secrets = profile.redaction_secrets();
            let pair = format!("{user}:{pass}");
            let header = format!("Basic {token}");
            for expected in [user, pass, pair.as_str(), header.as_str(), token] {
                assert!(
                    secrets.iter().any(|secret| secret == expected),
                    "в секретах {label} профиля нет {expected:?}: {secrets:?}"
                );
            }
        }
        let form_header = format!("Basic {FORM_BASIC}");
        for expected in [FORM_USER, FORM_PASS, &format!("{FORM_USER}:{FORM_PASS}"), &form_header, FORM_BASIC]
        {
            assert!(
                form_secrets.iter().any(|secret| secret == expected),
                "в секретах формы нет {expected:?}: {form_secrets:?}"
            );
        }

        let mut all_secrets = active.redaction_secrets();
        all_secrets.extend(second.redaction_secrets());
        all_secrets.extend(form_secrets);
        let payload = format!(
            "marker|active_user={ACTIVE_USER}|active_pass={ACTIVE_PASS}|\
             active_pair={ACTIVE_USER}:{ACTIVE_PASS}|active_header=Basic {ACTIVE_BASIC}|\
             active_token={ACTIVE_BASIC}|second_user={SECOND_USER}|second_pass={SECOND_PASS}|\
             second_pair={SECOND_USER}:{SECOND_PASS}|second_header=Basic {SECOND_BASIC}|\
             second_token={SECOND_BASIC}|form_user={FORM_USER}|form_pass={FORM_PASS}|\
             form_pair={FORM_USER}:{FORM_PASS}|form_header=Basic {FORM_BASIC}|form_token={FORM_BASIC}"
        );
        let redacted = redact_secrets_in_text(&payload, &all_secrets);
        assert!(redacted.contains("marker"), "маркер потерян: {redacted}");
        for expected in [
            "active_pair=***",
            "active_header=***",
            "active_token=***",
            "second_pair=***",
            "second_header=***",
            "second_token=***",
            "form_pair=***",
            "form_header=***",
            "form_token=***",
        ] {
            assert!(redacted.contains(expected), "нет «{expected}» в результате: {redacted}");
        }
        for secret in &all_secrets {
            assert!(!secret.is_empty());
            assert!(!redacted.contains(secret), "не скрыт секрет {secret:?}: {redacted}");
        }
    }

    #[test]
    fn unknown_profile_rejected() {
        let s = SAMPLE.replace("profile = \"squid\"", "profile = \"nope\"");
        assert!(Config::from_toml(&s).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_text_atomic_skips_preexisting_temp_symlinks_and_gives_up_safely() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"victim").unwrap();
        let target = dir.path().join("config.toml");
        std::fs::write(&target, b"old").unwrap();
        let tmp_name = |seq: u64| dir.path().join(format!(".config.toml.{}.{seq}.tmp", std::process::id()));

        // Первое предсказуемое имя занято ссылкой: запись должна взять следующее.
        let first = PROFILE_TMP_SEQ.load(Ordering::Relaxed);
        symlink(&victim, tmp_name(first)).unwrap();
        write_text_atomic(&target, b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(
            std::fs::symlink_metadata(tmp_name(first)).unwrap().file_type().is_symlink(),
            "существующая ссылка не должна удаляться или перезаписываться"
        );

        // Если заняты все 16 допустимых имён, ошибка не меняет цель и ссылки.
        std::fs::write(&target, b"old-2").unwrap();
        let start = PROFILE_TMP_SEQ.load(Ordering::Relaxed);
        for i in 0..16 {
            symlink(&victim, tmp_name(start + i)).unwrap();
        }
        let err = write_text_atomic(&target, b"never").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"old-2");
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        for i in 0..16 {
            assert!(std::fs::symlink_metadata(tmp_name(start + i)).unwrap().file_type().is_symlink());
        }
    }
}
