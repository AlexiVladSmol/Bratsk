//! Форма редактирования профиля: строки как ввёл пользователь + проверка.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use bratsk_core::{ProxyKind, ProxyProfile};

/// Разобранные из URI поля профиля. Пароль не показывается в отладочном выводе.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyUri {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: bool,
}

impl fmt::Debug for ProxyUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyUri")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("tls", &self.tls)
            .finish()
    }
}

/// Разбирает URI прокси `http://`, `https://` или `socks5://`.
///
/// Поддерживаются IPv6 в квадратных скобках, процентное кодирование логина,
/// пароля и адреса, а также порт по умолчанию для схемы. Текст ошибки не
/// содержит исходный URI и секреты.
pub fn parse_proxy_uri(input: &str) -> Result<ProxyUri, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("вставьте URI прокси, например http://user:pass@10.0.0.5:3128".into());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("URI прокси не должен содержать пробелы и управляющие символы".into());
    }
    let Some((scheme_raw, rest)) = s.split_once("://") else {
        return Err("URI прокси должен начинаться со схемы http://, https:// или socks5://".into());
    };
    if scheme_raw.is_empty()
        || !scheme_raw.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return Err("URI прокси должен начинаться со схемы http://, https:// или socks5://".into());
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let (kind, tls, default_port) = match scheme.as_str() {
        "http" => (ProxyKind::Http, false, 80),
        "https" => (ProxyKind::Http, true, 443),
        "socks5" => (ProxyKind::Socks5, false, 1080),
        _ => return Err("поддерживаются только URI http://, https:// и socks5://".into()),
    };

    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !(tail.is_empty() || tail == "/") {
        return Err("URI прокси не должен содержать путь, параметры или фрагмент".into());
    }
    if authority.is_empty() {
        return Err("в URI прокси не указан адрес сервера".into());
    }

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    if hostport.is_empty() {
        return Err("в URI прокси не указан адрес сервера".into());
    }
    let (host, port) = parse_host_port(hostport, default_port)?;
    let (username, password) = match userinfo {
        Some(raw) => parse_userinfo(raw, kind)?,
        None => (None, None),
    };

    Ok(ProxyUri { kind, host, port, username, password, tls })
}

fn parse_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let close =
            rest.find(']').ok_or_else(|| "не закрыта квадратная скобка в IPv6-адресе URI".to_string())?;
        let raw_host = &rest[..close];
        let after = &rest[close + 1..];
        if raw_host.is_empty() {
            return Err("пустой IPv6-адрес в URI прокси".into());
        }
        let host = percent_decode(raw_host, "адресе")?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err("некорректный IPv6-адрес в URI прокси".into());
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(raw_port) = after.strip_prefix(':') {
            parse_port(raw_port)?
        } else {
            return Err("после IPv6-адреса в URI прокси ожидается «:порт»".into());
        };
        return Ok((host, port));
    }
    if hostport.contains('[') || hostport.contains(']') {
        return Err("некорректные квадратные скобки в адресе URI прокси".into());
    }
    let (raw_host, port) = match hostport.rsplit_once(':') {
        Some((host, raw_port)) => {
            if host.contains(':') {
                return Err("IPv6-адрес в URI прокси указывается в квадратных скобках".into());
            }
            (host, parse_port(raw_port)?)
        }
        None => (hostport, default_port),
    };
    if raw_host.is_empty() {
        return Err("в URI прокси не указан адрес сервера".into());
    }
    let host = percent_decode(raw_host, "адресе")?;
    validate_host(&host)?;
    Ok((host, port))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let err = || "порт в URI прокси — число от 1 до 65535".to_string();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err());
    }
    let port: u16 = raw.parse().map_err(|_| err())?;
    if port == 0 {
        return Err(err());
    }
    Ok(port)
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 255 {
        return Err("некорректный адрес прокси в URI".into());
    }
    if host.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '/' | '\\' | '?' | '#' | '@' | '[' | ']' | ':' | '%')
    }) {
        return Err("некорректный адрес прокси в URI".into());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Err("некорректный IPv4-адрес в URI прокси".into());
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return Err("некорректный адрес прокси в URI".into());
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err("некорректный адрес прокси в URI".into());
        }
        if !label.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_') {
            return Err("некорректный адрес прокси в URI".into());
        }
    }
    Ok(())
}

fn parse_userinfo(raw: &str, kind: ProxyKind) -> Result<(Option<String>, Option<String>), String> {
    if raw.is_empty() {
        return Err("пустые учётные данные в URI прокси".into());
    }
    let (user_raw, pass_raw) = match raw.split_once(':') {
        Some((user, pass)) => (user, Some(pass)),
        None => (raw, None),
    };
    let username = percent_decode(user_raw, "логине")?;
    if username.trim().is_empty() {
        return Err("в URI прокси не указан логин".into());
    }
    if username.chars().any(|c| c.is_control()) {
        return Err("некорректный логин в URI прокси".into());
    }
    if username != username.trim() {
        return Err("логин в URI прокси не должен начинаться или заканчиваться пробелом".into());
    }
    let password = match pass_raw {
        Some(raw_password) => {
            let value = percent_decode(raw_password, "пароле")?;
            if value.chars().any(|c| c.is_control()) {
                return Err("некорректный пароль в URI прокси".into());
            }
            (!value.is_empty()).then_some(value)
        }
        None => None,
    };
    if kind == ProxyKind::Socks5
        && (username.len() > 255 || password.as_deref().is_some_and(|p| p.len() > 255))
    {
        return Err("для SOCKS5 логин и пароль не должны быть длиннее 255 байт".into());
    }
    Ok((Some(username), password))
}

fn percent_decode(input: &str, field: &str) -> Result<String, String> {
    if !input.contains('%') {
        return Ok(input.to_string());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("некорректное процентное кодирование в {field} URI прокси"));
            }
            let Some(hi) = hex_value(bytes[i + 1]) else {
                return Err(format!("некорректное процентное кодирование в {field} URI прокси"));
            };
            let Some(lo) = hex_value(bytes[i + 2]) else {
                return Err(format!("некорректное процентное кодирование в {field} URI прокси"));
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("некорректная UTF-8 последовательность в {field} URI прокси"))
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
/// Результат применения выбора файла в диалоге.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CaSelection {
    /// Диалог закрыт без выбора: форму и прежнее сообщение не меняем.
    Cancelled,
    /// Файл выбран и доступен для чтения.
    Accepted,
    /// Файл выбран, но не прошёл быструю проверку; текст безопасен для показа.
    Rejected(String),
}

/// Ошибка доступа к CA-файлу. На Windows std не относит блокировку файла
/// другим процессом (`ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`)
/// к `PermissionDenied`, поэтому учитываем эти коды отдельно.
fn ca_access_denied(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied || ca_locked_by_other_process(error)
}

#[cfg(windows)]
fn ca_locked_by_other_process(error: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    matches!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION) | Some(ERROR_LOCK_VIOLATION))
}

#[cfg(not(windows))]
fn ca_locked_by_other_process(_error: &io::Error) -> bool {
    false
}

/// Быстрая проверка CA-файла: существует, является обычным файлом и читается.
/// Содержимое файла никогда не попадает в текст ошибки.
pub(crate) fn validate_ca_file(path: &Path) -> Result<(), String> {
    let display = path.display();
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!("файл сертификата CA не найден: {display}"));
        }
        Err(e) if ca_access_denied(&e) => {
            return Err(format!("файл сертификата CA недоступен для чтения: {display}"));
        }
        Err(_) => {
            return Err(format!("не удалось проверить файл сертификата CA: {display}"));
        }
    };
    if !metadata.is_file() {
        return Err(format!("файл сертификата CA не является обычным файлом: {display}"));
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!("файл сертификата CA не найден: {display}"));
        }
        Err(e) if ca_access_denied(&e) => {
            return Err(format!("файл сертификата CA недоступен для чтения: {display}"));
        }
        Err(_) => return Err(format!("не удалось открыть файл сертификата CA: {display}")),
    };
    let mut probe = [0u8; 1];
    match file.read_exact(&mut probe) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        Err(e) if ca_access_denied(&e) => {
            Err(format!("файл сертификата CA недоступен для чтения: {display}"))
        }
        Err(_) => Err(format!("не удалось прочитать файл сертификата CA: {display}")),
    }
}

/// Применяет результат диалога выбора к форме. При отмене форма остаётся
/// прежней; выбранный путь сохраняется в поле, даже если быстрая проверка
/// не прошла, чтобы пользователь видел, какой файл недоступен.
pub(crate) fn apply_ca_selection(form: &mut ProfileForm, choice: Option<PathBuf>) -> CaSelection {
    let Some(path) = choice else {
        return CaSelection::Cancelled;
    };
    form.tls_ca_file = path.display().to_string();
    match validate_ca_file(&path) {
        Ok(()) => CaSelection::Accepted,
        Err(message) => CaSelection::Rejected(message),
    }
}

#[derive(Clone)]
pub struct ProfileForm {
    /// Имя профиля до редактирования (`None` — новый профиль).
    pub original_name: Option<String>,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: String,
    /// Порт изменён пользователем вручную и не подменяется при смене типа.
    pub(crate) port_manual: bool,
    pub username: String,
    pub password: String,
    pub show_password: bool,
    pub tls: bool,
    pub tls_server_name: String,
    pub tls_ca_file: String,
    pub tls_split: bool,
}

impl PartialEq for ProfileForm {
    fn eq(&self, other: &Self) -> bool {
        // `port_manual` — только признак того, что порт меняли вручную; он не
        // входит в сохраняемый профиль, поэтому не должен делать форму
        // «грязной» после возврата порта к значению по умолчанию.
        self.original_name == other.original_name
            && self.name == other.name
            && self.kind == other.kind
            && self.host == other.host
            && self.port == other.port
            && self.username == other.username
            && self.password == other.password
            && self.show_password == other.show_password
            && self.tls == other.tls
            && self.tls_server_name == other.tls_server_name
            && self.tls_ca_file == other.tls_ca_file
            && self.tls_split == other.tls_split
    }
}

impl fmt::Debug for ProfileForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileForm")
            .field("original_name", &self.original_name)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &(!self.password.is_empty()).then_some("***"))
            .field("show_password", &self.show_password)
            .field("tls", &self.tls)
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_ca_file", &self.tls_ca_file)
            .field("tls_split", &self.tls_split)
            .finish()
    }
}

/// Порт прокси по умолчанию для типа подключения.
pub fn default_port(kind: ProxyKind) -> u16 {
    match kind {
        ProxyKind::Http => 3128,
        ProxyKind::Socks5 => 1080,
    }
}

/// Подбирает свободное имя для копии профиля: `имя (2)`, `имя (3)`, ...
/// Используется та же схема, что и при импорте конфликтующих имён.
fn unique_duplicate_name(name: &str, existing: &[ProxyProfile]) -> String {
    let name = name.trim();
    let name = if name.is_empty() { "Профиль" } else { name };
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{name} ({suffix})");
        if !existing.iter().any(|p| p.name == candidate) {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

impl ProfileForm {
    pub fn new_profile(existing: &[ProxyProfile]) -> Self {
        let mut n = existing.len() + 1;
        let mut name = format!("Профиль {n}");
        while existing.iter().any(|p| p.name == name) {
            n += 1;
            name = format!("Профиль {n}");
        }
        let kind = ProxyKind::Http;
        Self {
            original_name: None,
            name,
            kind,
            host: String::new(),
            port: default_port(kind).to_string(),
            port_manual: false,
            username: String::new(),
            password: String::new(),
            show_password: false,
            tls: false,
            tls_server_name: String::new(),
            tls_ca_file: String::new(),
            tls_split: true,
        }
    }

    /// Создаёт форму нового профиля — копию `source` с уникальным именем.
    ///
    /// Пароль копируется в скрытое поле формы и попадёт в хранилище секретов
    /// под новым именем только после подтверждения «Сохранить»; исходный
    /// профиль и его секрет не меняются. До подтверждения форму можно
    /// закрыть кнопкой «Отменить» без создания профиля и записи секрета.
    pub fn duplicate(source: &ProxyProfile, existing: &[ProxyProfile]) -> Self {
        let mut form = Self::from_profile(source);
        form.original_name = None;
        form.name = unique_duplicate_name(&source.name, existing);
        form.show_password = false;
        form
    }

    /// Меняет тип подключения и подставляет порт по умолчанию для нового
    /// типа, только если порт ещё не менялся пользователем (совпадает с
    /// портом по умолчанию текущего типа). Ручной порт сохраняется.
    pub fn set_kind(&mut self, kind: ProxyKind) {
        if self.kind == kind {
            return;
        }
        if !self.port_manual && self.port.trim() != default_port(self.kind).to_string() {
            self.port_manual = true;
        }
        if !self.port_manual {
            self.port = default_port(kind).to_string();
        }
        self.kind = kind;
    }

    /// Отмечает ручное изменение порта пользователем.
    pub fn mark_port_edited(&mut self) {
        self.port_manual = true;
    }

    pub fn from_profile(p: &ProxyProfile) -> Self {
        Self {
            original_name: Some(p.name.clone()),
            name: p.name.clone(),
            kind: p.kind,
            host: p.host.clone(),
            port: p.port.to_string(),
            port_manual: p.port != default_port(p.kind),
            username: p.username.clone().unwrap_or_default(),
            password: p.password.clone().unwrap_or_default(),
            show_password: false,
            tls: p.tls,
            tls_server_name: p.tls_server_name.clone().unwrap_or_default(),
            tls_ca_file: p.tls_ca_file.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            tls_split: p.tls_split,
        }
    }

    /// Проверяет поля и собирает профиль. `others` — остальные профили (для уникальности имени).
    pub fn to_profile(&self, others: &[ProxyProfile]) -> Result<ProxyProfile, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("укажите название профиля".into());
        }
        if others.iter().any(|p| p.name == name && Some(&p.name) != self.original_name.as_ref()) {
            return Err(format!("профиль «{name}» уже существует"));
        }
        let host = self.host.trim();
        if host.is_empty() {
            return Err("укажите IP-адрес или имя прокси-сервера".into());
        }
        if host.contains(|c: char| c.is_whitespace() || c == '/') {
            return Err("адрес прокси указывается без «http://» и пробелов, например 10.0.0.5".into());
        }
        let port: u16 = match self.port.trim().parse() {
            Ok(p) if p > 0 => p,
            _ => return Err("порт — число от 1 до 65535".into()),
        };
        let opt = |s: &str| {
            let s = s.trim();
            (!s.is_empty()).then(|| s.to_string())
        };
        let p = ProxyProfile {
            name: name.to_string(),
            kind: self.kind,
            host: host.to_string(),
            port,
            username: opt(&self.username),
            // пароль не обрезаем: пробелы могут быть его частью
            password: (!self.password.is_empty()).then(|| self.password.clone()),
            tls: self.tls,
            tls_server_name: opt(&self.tls_server_name).filter(|_| self.tls),
            tls_ca_file: opt(&self.tls_ca_file).filter(|_| self.tls).map(PathBuf::from),
            tls_split: self.tls_split,
        };
        if p.tls {
            if let Some(path) = p.tls_ca_file.as_deref() {
                validate_ca_file(path)?;
            }
        }
        p.validate().map_err(|e| e.to_string())?;
        Ok(p)
    }

    /// Заполняет поля профиля из URI (`http://`, `https://`, `socks5://`) без
    /// сохранения настроек. При ошибке форма остаётся прежней. Поля, которых
    /// нет в URI (имя в сертификате и путь к CA-файлу), очищаются, чтобы не
    /// переносить их от прежнего сервера.
    pub fn apply_proxy_uri(&mut self, input: &str) -> Result<(), String> {
        let parsed = parse_proxy_uri(input)?;
        self.kind = parsed.kind;
        self.host = parsed.host;
        self.port = parsed.port.to_string();
        self.port_manual = parsed.port != default_port(parsed.kind);
        self.username = parsed.username.unwrap_or_default();
        self.password = parsed.password.unwrap_or_default();
        self.show_password = false;
        self.tls = parsed.tls;
        self.tls_server_name.clear();
        self.tls_ca_file.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_validation() {
        let mut f = ProfileForm::new_profile(&[]);
        assert_eq!(f.name, "Профиль 1");
        assert!(f.to_profile(&[]).unwrap_err().contains("адрес"));
        f.host = " 10.0.0.5 ".into();
        f.port = "abc".into();
        assert!(f.to_profile(&[]).unwrap_err().contains("порт"));
        f.port = "3128".into();
        f.username = "ivan".into();
        f.password = " pw ".into();
        let p = f.to_profile(&[]).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("10.0.0.5", 3128));
        assert_eq!(p.password.as_deref(), Some(" pw "));
        assert_eq!(
            ProfileForm::from_profile(&p).to_profile(std::slice::from_ref(&p)).unwrap(),
            p,
            "переименования нет — не конфликт"
        );

        let mut dup = ProfileForm::new_profile(std::slice::from_ref(&p));
        assert_eq!(dup.name, "Профиль 2");
        dup.name = p.name.clone();
        dup.host = "h".into();
        assert!(dup.to_profile(&[p]).unwrap_err().contains("уже существует"));

        let mut u = ProfileForm::new_profile(&[]);
        u.host = "http://proxy".into();
        assert!(u.to_profile(&[]).is_err());
    }

    #[test]
    fn tls_split_false_survives_form_roundtrip() {
        let mut f = ProfileForm::new_profile(&[]);
        f.host = "127.0.0.1".into();
        let default_profile = f.to_profile(&[]).unwrap();
        assert!(
            default_profile.tls_split,
            "новый профиль должен сохранять прежнее поведение — деление включено"
        );

        f.tls_split = false;
        let disabled = f.to_profile(&[]).unwrap();
        assert!(!disabled.tls_split);
        let restored = ProfileForm::from_profile(&disabled);
        assert!(!restored.tls_split, "форма редактирования потеряла tls_split = false");
        let roundtripped = restored.to_profile(std::slice::from_ref(&disabled)).unwrap();
        assert!(!roundtripped.tls_split, "повторное сохранение формы вернуло tls_split = true");
    }

    #[test]
    fn tls_proxy_form_preserves_explicit_tls_split_values() {
        for split in [false, true] {
            let mut form = ProfileForm::new_profile(&[]);
            form.host = "127.0.0.1".into();
            form.tls = true;
            form.tls_split = split;
            let profile = form.to_profile(&[]).unwrap();
            assert!(profile.tls);
            assert_eq!(profile.tls_split, split, "форма потеряла tls_split = {split}");
            assert!(
                profile.effective_tls_split(),
                "при tls = true действующее разделение должно быть включено"
            );

            let restored = ProfileForm::from_profile(&profile);
            assert_eq!(restored.tls_split, split);
            let roundtripped = restored.to_profile(std::slice::from_ref(&profile)).unwrap();
            assert_eq!(roundtripped.tls_split, split);
            assert!(roundtripped.effective_tls_split());
        }
    }

    #[test]
    fn parse_proxy_uri_parses_schemes_defaults_and_explicit_ports() {
        let http = parse_proxy_uri("http://proxy.example:3128").unwrap();
        assert_eq!(http.kind, ProxyKind::Http);
        assert_eq!(http.host, "proxy.example");
        assert_eq!(http.port, 3128);
        assert_eq!(http.username, None);
        assert_eq!(http.password, None);
        assert!(!http.tls);

        let https = parse_proxy_uri("  HTTPS://alice:secret@proxy.example:8443/  ").unwrap();
        assert_eq!(https.kind, ProxyKind::Http);
        assert_eq!(https.host, "proxy.example");
        assert_eq!(https.port, 8443);
        assert_eq!(https.username.as_deref(), Some("alice"));
        assert_eq!(https.password.as_deref(), Some("secret"));
        assert!(https.tls);

        let socks = parse_proxy_uri("socks5://bob:pw@10.0.0.6:1080").unwrap();
        assert_eq!(socks.kind, ProxyKind::Socks5);
        assert_eq!(socks.host, "10.0.0.6");
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.username.as_deref(), Some("bob"));
        assert_eq!(socks.password.as_deref(), Some("pw"));
        assert!(!socks.tls);

        assert_eq!(parse_proxy_uri("http://proxy.example").unwrap().port, 80);
        assert_eq!(parse_proxy_uri("http://proxy.example/").unwrap().port, 80);
        let https_default = parse_proxy_uri("https://proxy.example").unwrap();
        assert_eq!(https_default.port, 443);
        assert!(https_default.tls);
        let socks_default = parse_proxy_uri("socks5://proxy.example").unwrap();
        assert_eq!(socks_default.port, 1080);
        assert!(!socks_default.tls);
    }

    #[test]
    fn parse_proxy_uri_supports_bracketed_ipv6_with_default_and_explicit_ports() {
        let cases = [
            ("http://[2001:db8::1]:3128", ProxyKind::Http, "2001:db8::1", 3128, false),
            ("https://[2001:db8::1]", ProxyKind::Http, "2001:db8::1", 443, true),
            ("socks5://user:pass@[::1]:1080", ProxyKind::Socks5, "::1", 1080, false),
            ("socks5://[::1]/", ProxyKind::Socks5, "::1", 1080, false),
            ("http://[::ffff:192.0.2.1]:8080", ProxyKind::Http, "::ffff:192.0.2.1", 8080, false),
            ("http://[2001:DB8::1]", ProxyKind::Http, "2001:DB8::1", 80, false),
        ];
        for (uri, kind, host, port, tls) in cases {
            let parsed = parse_proxy_uri(uri).unwrap_or_else(|e| panic!("{uri}: {e}"));
            assert_eq!(parsed.kind, kind, "{uri}");
            assert_eq!(parsed.host, host, "{uri}");
            assert_eq!(parsed.port, port, "{uri}");
            assert_eq!(parsed.tls, tls, "{uri}");
        }

        let with_creds = parse_proxy_uri("http://user:pass@[2001:db8::1]:8080").unwrap();
        assert_eq!(with_creds.host, "2001:db8::1");
        assert_eq!(with_creds.port, 8080);
        assert_eq!(with_creds.username.as_deref(), Some("user"));
        assert_eq!(with_creds.password.as_deref(), Some("pass"));

        for bad in [
            "http://2001:db8::1:3128",
            "http://[2001:db8::1",
            "http://[2001:db8::1]]",
            "http://[]:3128",
            "http://[2001:db8::zz]:3128",
            "http://[2001:db8::1]extra",
            "http://[2001:db8::1]3128",
            "http://[2001:db8::1]:",
            "http://[2001:db8::1]:0",
            "http://[2001:db8::1]:65536",
            "http://user:pass@[::1",
            "http://user:pass@[::1]junk",
        ] {
            assert!(parse_proxy_uri(bad).is_err(), "IPv6-URI должен быть отклонён: {bad}");
        }
    }

    #[test]
    fn parse_proxy_uri_percent_decodes_credentials_and_host() {
        let uri = parse_proxy_uri("socks5://us%65r:p%40ss%3A%2F%20%D0%BF@ex%61mple.com:1080").unwrap();
        assert_eq!(uri.username.as_deref(), Some("user"));
        assert_eq!(uri.password.as_deref(), Some("p@ss:/ п"));
        assert_eq!(uri.host, "example.com");

        let ipv4 = parse_proxy_uri("http://127%2E0%2E0%2E1:3128").unwrap();
        assert_eq!(ipv4.host, "127.0.0.1");

        let ipv6 = parse_proxy_uri("http://[2001%3Adb8%3A%3A1]").unwrap();
        assert_eq!(ipv6.host, "2001:db8::1");

        let colon_in_user = parse_proxy_uri("http://a%3Ab:c:d@proxy.example").unwrap();
        assert_eq!(colon_in_user.username.as_deref(), Some("a:b"));
        assert_eq!(colon_in_user.password.as_deref(), Some("c:d"));

        let encoded_at = parse_proxy_uri("http://user:p%40ss@proxy.example").unwrap();
        assert_eq!(encoded_at.password.as_deref(), Some("p@ss"));
        assert_eq!(encoded_at.host, "proxy.example");

        for bad in [
            "http://user:pass%@proxy.example",
            "http://user:pass%2@proxy.example",
            "http://user:pass%GG@proxy.example",
            "http://user:pass%FF@proxy.example",
            "http://user%ZZ:pass@proxy.example",
            "http://host%GG.example",
            "http://host%2Fevil.example",
            "http://host%00.example",
            "http://[2001:db8::1%ZZ]",
        ] {
            assert!(parse_proxy_uri(bad).is_err(), "некорректный процент должен быть отклонён: {bad}");
        }
    }

    #[test]
    fn parse_proxy_uri_validates_credentials_hosts_paths_and_ports() {
        let user_only = parse_proxy_uri("http://alice@proxy.example:3128").unwrap();
        assert_eq!(user_only.username.as_deref(), Some("alice"));
        assert_eq!(user_only.password, None);

        let empty_pass = parse_proxy_uri("http://alice:@proxy.example").unwrap();
        assert_eq!(empty_pass.username.as_deref(), Some("alice"));
        assert_eq!(empty_pass.password, None);

        let spaced_pass = parse_proxy_uri("http://alice:%20@proxy.example").unwrap();
        assert_eq!(spaced_pass.password.as_deref(), Some(" "));

        let trailing_dot = parse_proxy_uri("http://proxy.example.").unwrap();
        assert_eq!(trailing_dot.host, "proxy.example.");
        let underscored = parse_proxy_uri("http://my-proxy_1.example").unwrap();
        assert_eq!(underscored.host, "my-proxy_1.example");

        assert_eq!(parse_proxy_uri("http://proxy.example:1").unwrap().port, 1);
        assert_eq!(parse_proxy_uri("http://proxy.example:65535").unwrap().port, 65535);
        assert_eq!(parse_proxy_uri("http://127.0.0.1:3128").unwrap().host, "127.0.0.1");

        let max_label = format!("http://{}.example", "a".repeat(63));
        assert_eq!(parse_proxy_uri(&max_label).unwrap().host, format!("{}.example", "a".repeat(63)));

        for bad in [
            "",
            "   ",
            "proxy.example:3128",
            "http//proxy.example:3128",
            "://proxy.example:3128",
            "ftp://proxy.example:21",
            "socks4://proxy.example:1080",
            "socks5h://proxy.example:1080",
            "http://",
            "http:///",
            "http:///path",
            "http://:3128",
            "http://@proxy.example:3128",
            "http://user:pass@:3128",
            "http://proxy.example:3128/path",
            "http://proxy.example?x=1",
            "http://proxy.example#frag",
            "http://proxy.example:3128//",
            "http://proxy.example:3128?x=1",
            "http://proxy.example:3128#frag",
            "http://proxy.example:0",
            "http://proxy.example:65536",
            "http://proxy.example:999999999999999999999",
            "http://proxy.example:-1",
            "http://proxy.example:+3128",
            "http://proxy.example:abc",
            "http://proxy.example:",
            "http://proxy.example:80abc",
            "http://user :pass@proxy.example",
            "http://user:pass@proxy example",
            "http://exa\tmple.com",
            "http://user:pass%00@proxy.example",
            "http://user%0A:pass@proxy.example",
            "http://%20@proxy.example",
            "http://%20alice%20@proxy.example",
            "http://:pass@proxy.example",
            "http://user@:3128",
            "http://999.1.1.1:3128",
            "http://1.2.3:3128",
            "http://1.2.3.4.5:3128",
            "http://host..example:3128",
            "http://.host.example:3128",
            "http://host..",
            "http://-host.example:3128",
            "http://host-.example:3128",
            "http://host:3128\u{0007}",
            &format!("http://{}.example", "a".repeat(64)),
            &format!("http://{}", "a".repeat(256)),
        ] {
            assert!(parse_proxy_uri(bad).is_err(), "ошибочный URI должен быть отклонён: {bad:?}");
        }
    }

    #[test]
    fn parse_proxy_uri_enforces_socks5_credential_length_limit() {
        let u255 = "u".repeat(255);
        let p255 = "p".repeat(255);
        let ok = parse_proxy_uri(&format!("socks5://{u255}:{p255}@proxy.example:1080")).unwrap();
        assert_eq!(ok.username.as_deref(), Some(u255.as_str()));
        assert_eq!(ok.password.as_deref(), Some(p255.as_str()));

        let u256 = "u".repeat(256);
        let p256 = "p".repeat(256);
        assert!(parse_proxy_uri(&format!("socks5://{u256}:p@proxy.example")).is_err());
        assert!(parse_proxy_uri(&format!("socks5://u:{p256}@proxy.example")).is_err());
        assert!(
            parse_proxy_uri(&format!("http://{u256}:{p256}@proxy.example")).is_ok(),
            "ограничение 255 байт относится к SOCKS5, а не к HTTP"
        );
    }

    #[test]
    fn proxy_uri_errors_and_debug_do_not_expose_passwords() {
        const SECRET: &str = "synthetic-67-uri-secret";
        let uri = parse_proxy_uri(&format!("socks5://user:{SECRET}@[2001:db8::1]:1080")).unwrap();
        let debug = format!("{uri:?}");
        assert!(!debug.contains(SECRET), "Debug ProxyUri раскрыл пароль: {debug}");
        assert!(debug.contains("***"), "Debug ProxyUri должен явно маскировать пароль: {debug}");

        let mut form = ProfileForm::new_profile(&[]);
        form.apply_proxy_uri(&format!("https://user:{SECRET}@proxy.example:8443")).unwrap();
        let form_debug = format!("{form:?}");
        assert!(!form_debug.contains(SECRET), "Debug ProfileForm раскрыл пароль: {form_debug}");
        assert!(form_debug.contains("***"), "Debug ProfileForm должен явно маскировать пароль: {form_debug}");

        for bad in [
            format!("http://user:{SECRET}@proxy.example:0"),
            format!("http://user:{SECRET}%ZZ@proxy.example"),
            format!("http://user:{SECRET}@proxy example"),
            format!("http://user:{SECRET}@[2001:db8::1"),
            format!("http://user:{SECRET}@proxy.example/path"),
            format!("socks5://user:{}@proxy.example", "p".repeat(256)),
            format!("http://user:%0A{SECRET}@proxy.example"),
        ] {
            let err = parse_proxy_uri(&bad).unwrap_err();
            assert!(!err.contains(SECRET), "ошибка разбора раскрыла пароль: {err}");
            assert!(!err.contains("http://") && !err.contains("socks5://"), "ошибка раскрыла URI: {err}");
        }
    }

    #[test]
    fn apply_proxy_uri_updates_form_and_keeps_it_unchanged_on_error() {
        let mut form = ProfileForm::new_profile(&[]);
        form.name = "Мой профиль".into();
        form.kind = ProxyKind::Socks5;
        form.host = "old.example".into();
        form.port = "9999".into();
        form.username = "olduser".into();
        form.password = "old-secret".into();
        form.show_password = true;
        form.tls = true;
        form.tls_server_name = "old.example".into();
        form.tls_ca_file = "/tmp/old-ca.pem".into();
        form.tls_split = false;
        let before = form.clone();

        let err = form.apply_proxy_uri("http://user:secret@bad host:3128").unwrap_err();
        assert!(!err.contains("secret"), "ошибка формы раскрыла пароль: {err}");
        assert_eq!(form, before, "ошибка импорта не должна менять форму");

        form.apply_proxy_uri("https://alice:s%40cret@[2001:db8::1]:8443").unwrap();
        assert_eq!(form.name, "Мой профиль");
        assert_eq!(form.original_name, None);
        assert_eq!(form.kind, ProxyKind::Http);
        assert_eq!(form.host, "2001:db8::1");
        assert_eq!(form.port, "8443");
        assert_eq!(form.username, "alice");
        assert_eq!(form.password, "s@cret");
        assert!(!form.show_password, "импорт не должен оставлять пароль открытым");
        assert!(form.tls);
        assert_eq!(
            form.tls_server_name, "",
            "импорт URI должен сбрасывать имя в сертификате старого сервера"
        );
        assert_eq!(form.tls_ca_file, "", "импорт URI должен сбрасывать путь CA старого сервера");
        let profile = form.to_profile(&[]).unwrap();
        assert_eq!(profile.kind, ProxyKind::Http);
        assert_eq!(profile.host, "2001:db8::1");
        assert_eq!(profile.port, 8443);
        assert_eq!(profile.username.as_deref(), Some("alice"));
        assert_eq!(profile.password.as_deref(), Some("s@cret"));
        assert!(profile.tls);
        assert!(profile.effective_tls_split());

        // Последующий импорт без учётных данных очищает прежние логин, пароль и TLS.
        form.apply_proxy_uri("socks5://proxy.example").unwrap();
        assert_eq!(form.kind, ProxyKind::Socks5);
        assert_eq!(form.host, "proxy.example");
        assert_eq!(form.port, "1080");
        assert_eq!(form.username, "");
        assert_eq!(form.password, "");
        assert!(!form.tls);
        assert!(!form.show_password);
        let profile = form.to_profile(&[]).unwrap();
        assert_eq!(profile.username, None);
        assert_eq!(profile.password, None);
        assert!(!profile.tls);
    }

    // ---------- #77: выбор и быстрая проверка CA-файла ----------

    const SECRET_CA_CONTENT: &str = "SYNTHETIC-CA-77-SECRET-CONTENT";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "bratsk-gui-ca-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ca_form(tls: bool) -> ProfileForm {
        let mut form = ProfileForm::new_profile(&[]);
        form.host = "127.0.0.1".into();
        form.tls = tls;
        form
    }

    fn write_ca(dir: &TempDir, name: &str) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            format!("-----BEGIN CERTIFICATE-----\n{SECRET_CA_CONTENT}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
        path
    }

    #[test]
    fn ca_access_denied_classifies_permission_and_platform_lock_errors() {
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        let missing = io::Error::from(io::ErrorKind::NotFound);
        assert!(ca_access_denied(&denied));
        assert!(!ca_access_denied(&missing));

        let sharing_violation = io::Error::from_raw_os_error(32);
        let lock_violation = io::Error::from_raw_os_error(33);
        #[cfg(windows)]
        {
            assert!(
                ca_locked_by_other_process(&sharing_violation),
                "ERROR_SHARING_VIOLATION должен считаться блокировкой файла"
            );
            assert!(
                ca_locked_by_other_process(&lock_violation),
                "ERROR_LOCK_VIOLATION должен считаться блокировкой файла"
            );
            assert!(ca_access_denied(&sharing_violation));
            assert!(ca_access_denied(&lock_violation));
            assert!(!ca_access_denied(&io::Error::from_raw_os_error(2)));
        }
        #[cfg(not(windows))]
        {
            assert!(
                !ca_locked_by_other_process(&sharing_violation),
                "на Unix код 32 не является блокировкой файла Windows"
            );
            assert!(
                !ca_locked_by_other_process(&lock_violation),
                "на Unix код 33 не является блокировкой файла Windows"
            );
            assert!(!ca_access_denied(&sharing_violation));
            assert!(!ca_access_denied(&lock_violation));
        }
    }

    #[test]
    fn ca_selection_cancel_keeps_form_unchanged() {
        let mut form = ca_form(true);
        form.tls_ca_file = "existing-ca.pem".into();
        let before = form.clone();

        assert_eq!(apply_ca_selection(&mut form, None), CaSelection::Cancelled);
        assert_eq!(form, before, "отмена выбора не должна менять форму");
    }

    #[test]
    fn ca_selection_accepts_readable_and_empty_regular_files() {
        let dir = TempDir::new("accept");
        let path = write_ca(&dir, "ca.pem");
        let mut form = ca_form(true);

        assert_eq!(apply_ca_selection(&mut form, Some(path.clone())), CaSelection::Accepted);
        assert_eq!(form.tls_ca_file, path.display().to_string());

        // Быстрая проверка касается существования и читаемости, а не разбора PEM:
        // пустой обычный файл читается, поэтому на этом этапе он допустим.
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(validate_ca_file(&empty), Ok(()));
        assert_eq!(apply_ca_selection(&mut form, Some(empty.clone())), CaSelection::Accepted);
        assert_eq!(form.tls_ca_file, empty.display().to_string());
    }

    #[test]
    fn ca_selection_rejects_missing_file_and_directory_without_content_leak() {
        let dir = TempDir::new("reject");
        let missing = dir.path().join("missing-ca.pem");
        let mut form = ca_form(true);

        match apply_ca_selection(&mut form, Some(missing.clone())) {
            CaSelection::Rejected(message) => {
                assert!(message.contains("не найден"), "нет понятной причины: {message}");
                assert!(message.contains(&missing.display().to_string()), "нет пути: {message}");
            }
            other => panic!("ожидали Rejected для отсутствующего файла, получили {other:?}"),
        }
        assert_eq!(form.tls_ca_file, missing.display().to_string());

        let directory = dir.path().to_path_buf();
        match apply_ca_selection(&mut form, Some(directory.clone())) {
            CaSelection::Rejected(message) => {
                assert!(
                    message.contains("не является обычным файлом"),
                    "каталог должен отклоняться как не-файл: {message}"
                );
                assert!(!message.contains(SECRET_CA_CONTENT), "содержимое раскрыто: {message}");
            }
            other => panic!("ожидали Rejected для каталога, получили {other:?}"),
        }
        assert_eq!(form.tls_ca_file, directory.display().to_string());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_ca_file_is_rejected_without_content_disclosure() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("unreadable");
        let path = write_ca(&dir, "unreadable-ca.pem");
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o000);
        std::fs::set_permissions(&path, perms).unwrap();
        let restore = |path: &Path| {
            let mut perms = std::fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(path, perms).unwrap();
        };

        if std::fs::File::open(&path).is_ok() {
            // root или ACL разрешают чтение вопреки mode 000 — сценарий
            // PermissionDenied недоступен без смены пользователя.
            restore(&path);
            eprintln!("пропуск сценария нечитаемого файла: чтение разрешено текущему пользователю");
            return;
        }

        let mut form = ca_form(true);
        let selection = apply_ca_selection(&mut form, Some(path.clone()));
        restore(&path);
        match selection {
            CaSelection::Rejected(message) => {
                assert!(
                    message.contains("недоступен для чтения"),
                    "ожидали понятную ошибку доступа: {message}"
                );
                assert!(
                    !message.contains(SECRET_CA_CONTENT),
                    "содержимое файла раскрыто в сообщении: {message}"
                );
            }
            other => panic!("ожидали Rejected для нечитаемого файла, получили {other:?}"),
        }
        assert_eq!(form.tls_ca_file, path.display().to_string());
    }

    #[cfg(windows)]
    #[test]
    fn locked_ca_file_is_rejected_without_content_disclosure() {
        use std::fs::OpenOptions;
        use std::os::windows::fs::OpenOptionsExt;

        let dir = TempDir::new("locked");
        let path = write_ca(&dir, "locked-ca.pem");
        let _lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .expect("открыть файл без совместного доступа для имитации блокировки");

        let mut form = ca_form(true);
        match apply_ca_selection(&mut form, Some(path.clone())) {
            CaSelection::Rejected(message) => {
                assert!(message.contains("файл сертификата CA"), "нет понятной причины: {message}");
                assert!(
                    message.contains("недоступен для чтения"),
                    "блокировка другим процессом должна считаться отказом доступа: {message}"
                );
                assert!(
                    !message.contains(SECRET_CA_CONTENT),
                    "содержимое файла раскрыто в сообщении: {message}"
                );
            }
            other => panic!("ожидали Rejected для заблокированного файла, получили {other:?}"),
        }
        assert_eq!(form.tls_ca_file, path.display().to_string());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_readable_ca_is_accepted_and_broken_symlink_is_missing() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("symlink");
        let target = write_ca(&dir, "real-ca.pem");
        let link = dir.path().join("ca-link.pem");
        symlink(&target, &link).unwrap();
        assert_eq!(validate_ca_file(&link), Ok(()));

        let broken = dir.path().join("broken-link.pem");
        let missing = dir.path().join("absent.pem");
        symlink(&missing, &broken).unwrap();
        let mut form = ca_form(true);
        match apply_ca_selection(&mut form, Some(broken)) {
            CaSelection::Rejected(message) => {
                assert!(
                    message.contains("не найден"),
                    "битая ссылка должна считаться отсутствующей: {message}"
                );
            }
            other => panic!("ожидали Rejected для битой ссылки, получили {other:?}"),
        }
    }

    #[test]
    fn tls_profile_validation_requires_readable_ca_file_when_path_given() {
        let dir = TempDir::new("profile-ca");
        let missing = dir.path().join("missing-ca.pem");
        let mut form = ca_form(true);

        form.tls_ca_file = missing.display().to_string();
        let err = form.to_profile(&[]).unwrap_err();
        assert!(err.contains("не найден"), "сохранение с отсутствующим CA должно отклоняться: {err}");

        let good = write_ca(&dir, "good-ca.pem");
        form.tls_ca_file = good.display().to_string();
        let profile = form.to_profile(&[]).unwrap();
        assert_eq!(profile.tls_ca_file.as_deref(), Some(good.as_path()));

        form.tls_ca_file = dir.path().display().to_string();
        let err = form.to_profile(&[]).unwrap_err();
        assert!(err.contains("не является обычным файлом"), "каталог в поле CA должен отклоняться: {err}");
    }

    #[test]
    fn tls_profile_without_ca_file_and_non_tls_profile_are_not_forced_to_have_ca() {
        let dir = TempDir::new("optional-ca");
        let missing = dir.path().join("missing-ca.pem");

        let tls_form = ca_form(true);
        let profile = tls_form.to_profile(&[]).unwrap();
        assert!(profile.tls);
        assert_eq!(profile.tls_ca_file, None, "CA-файл остаётся необязательным");

        let mut plain_form = ca_form(false);
        plain_form.tls_ca_file = missing.display().to_string();
        let profile = plain_form.to_profile(&[]).unwrap();
        assert!(!profile.tls);
        assert_eq!(profile.tls_ca_file, None, "без TLS путь CA не сохраняется и не проверяется");
    }

    // ---------- #76: дублирование профиля и порт по умолчанию ----------

    fn duplicate_profile(name: &str, kind: ProxyKind, port: u16, password: Option<&str>) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind,
            host: "proxy.invalid".into(),
            port,
            username: Some("ivan".into()),
            password: password.map(str::to_owned),
            tls: true,
            tls_server_name: Some("proxy.invalid".into()),
            tls_ca_file: None,
            tls_split: false,
        }
    }

    #[test]
    fn duplicate_copies_all_fields_with_unique_name_and_hidden_password() {
        const SECRET: &str = "synthetic-76-form-secret";
        let source = duplicate_profile("office", ProxyKind::Socks5, 1081, Some(SECRET));
        let existing = vec![source.clone(), duplicate_profile("home", ProxyKind::Http, 3128, None)];

        let form = ProfileForm::duplicate(&source, &existing);
        assert_eq!(form.original_name, None, "копия должна быть новым профилем");
        assert_eq!(form.name, "office (2)");
        assert_eq!(form.kind, source.kind);
        assert_eq!(form.host, source.host);
        assert_eq!(form.port, source.port.to_string());
        assert_eq!(form.username, "ivan");
        assert_eq!(form.password, SECRET);
        assert!(!form.show_password, "пароль копии должен быть скрыт");
        assert_eq!(form.tls, source.tls);
        assert_eq!(form.tls_server_name, "proxy.invalid");
        assert!(!form.tls_split);
        assert!(form.port_manual, "нестандартный порт исходника должен считаться ручным");

        let debug = format!("{form:?}");
        assert!(!debug.contains(SECRET), "Debug формы раскрыл пароль: {debug}");
        assert!(debug.contains("***"), "Debug формы должен маскировать пароль: {debug}");

        let saved = form.to_profile(&existing).unwrap();
        assert_eq!(saved.name, "office (2)");
        assert_eq!(saved.password.as_deref(), Some(SECRET));
        assert_eq!(saved.host, "proxy.invalid");
        assert_eq!(saved.port, 1081);
        assert!(saved.tls);
        assert!(!saved.tls_split);
        assert_eq!(source.name, "office", "исходный профиль не должен изменяться");

        // Стандартный порт исходного профиля не считается ручным и копируется как есть.
        let default_source = duplicate_profile("plain", ProxyKind::Http, 3128, None);
        let copy = ProfileForm::duplicate(&default_source, std::slice::from_ref(&default_source));
        assert_eq!(copy.name, "plain (2)");
        assert_eq!(copy.port, "3128");
        assert!(!copy.port_manual);
        assert_eq!(copy.password, "", "отсутствующий пароль копируется пустым");
    }

    #[test]
    fn duplicate_name_skips_taken_suffixes_and_normalizes_blank_or_padded_source() {
        let source = duplicate_profile("office", ProxyKind::Http, 3128, None);
        let existing = vec![
            source.clone(),
            duplicate_profile("office (2)", ProxyKind::Http, 3128, None),
            duplicate_profile("office (3)", ProxyKind::Http, 3128, None),
        ];
        assert_eq!(ProfileForm::duplicate(&source, &existing).name, "office (4)");

        // Свободный промежуток в нумерации используется первым.
        let gap = vec![source.clone(), duplicate_profile("office (3)", ProxyKind::Http, 3128, None)];
        assert_eq!(ProfileForm::duplicate(&source, &gap).name, "office (2)");

        // Пробелы по краям имени исходника не создают имя с пробелами,
        // а пустое имя получает понятную основу.
        let padded = duplicate_profile("  office  ", ProxyKind::Http, 3128, None);
        let existing = vec![
            padded.clone(),
            duplicate_profile("office (2)", ProxyKind::Http, 3128, None),
            duplicate_profile("office (3)", ProxyKind::Http, 3128, None),
        ];
        assert_eq!(ProfileForm::duplicate(&padded, &existing).name, "office (4)");

        let blank = duplicate_profile("   ", ProxyKind::Http, 3128, None);
        let existing = vec![
            blank.clone(),
            duplicate_profile("Профиль (2)", ProxyKind::Http, 3128, None),
            duplicate_profile("Профиль (3)", ProxyKind::Http, 3128, None),
        ];
        assert_eq!(ProfileForm::duplicate(&blank, &existing).name, "Профиль (4)");
    }

    #[test]
    fn set_kind_substitutes_default_port_until_port_is_changed_by_user() {
        assert_eq!(default_port(ProxyKind::Http), 3128);
        assert_eq!(default_port(ProxyKind::Socks5), 1080);

        let mut form = ProfileForm::new_profile(&[]);
        assert_eq!(form.kind, ProxyKind::Http);
        assert_eq!(form.port, "3128");
        assert!(!form.port_manual);

        form.set_kind(ProxyKind::Socks5);
        assert_eq!(form.kind, ProxyKind::Socks5);
        assert_eq!(form.port, "1080");
        assert!(!form.port_manual);

        form.set_kind(ProxyKind::Socks5);
        assert_eq!(form.port, "1080", "повторный выбор того же типа ничего не меняет");

        form.set_kind(ProxyKind::Http);
        assert_eq!(form.kind, ProxyKind::Http);
        assert_eq!(form.port, "3128");
        assert!(!form.port_manual);

        // Ручной ввод сохраняется при смене типа, даже если значение
        // совпадает с портом по умолчанию.
        form.mark_port_edited();
        assert!(form.port_manual);
        form.set_kind(ProxyKind::Socks5);
        assert_eq!(form.kind, ProxyKind::Socks5);
        assert_eq!(form.port, "3128", "порт, изменённый пользователем, подменять нельзя");
        form.set_kind(ProxyKind::Http);
        assert_eq!(form.port, "3128");

        // Порт, изменённый в обход UI, тоже не должен затираться.
        let mut changed = ProfileForm::new_profile(&[]);
        changed.port = " 8080 ".into();
        changed.set_kind(ProxyKind::Socks5);
        assert_eq!(changed.kind, ProxyKind::Socks5);
        assert_eq!(changed.port, " 8080 ");
        assert!(changed.port_manual);
    }

    #[test]
    fn from_profile_switches_only_nondefault_ports_and_preserves_them() {
        let cases = [
            (ProxyKind::Http, 3128, false, ProxyKind::Socks5, "1080"),
            (ProxyKind::Socks5, 1080, false, ProxyKind::Http, "3128"),
            (ProxyKind::Http, 8080, true, ProxyKind::Socks5, "8080"),
            (ProxyKind::Http, 1080, true, ProxyKind::Socks5, "1080"),
            (ProxyKind::Socks5, 3128, true, ProxyKind::Http, "3128"),
            (ProxyKind::Socks5, 9050, true, ProxyKind::Http, "9050"),
        ];
        for (kind, port, expect_manual, new_kind, expected_port) in cases {
            let profile = duplicate_profile("p", kind, port, None);
            let mut form = ProfileForm::from_profile(&profile);
            assert_eq!(form.port_manual, expect_manual, "{kind:?}/{port}");
            form.set_kind(new_kind);
            assert_eq!(form.kind, new_kind, "{kind:?}/{port}");
            assert_eq!(form.port, expected_port, "{kind:?}/{port}");
        }
    }

    #[test]
    fn uri_import_port_manual_state_uses_default_ports() {
        let mut form = ProfileForm::new_profile(&[]);
        form.apply_proxy_uri("socks5://proxy.example").unwrap();
        assert_eq!((form.kind, form.port.as_str()), (ProxyKind::Socks5, "1080"));
        assert!(!form.port_manual);
        form.set_kind(ProxyKind::Http);
        assert_eq!(form.port, "3128");

        let mut custom = ProfileForm::new_profile(&[]);
        custom.apply_proxy_uri("socks5://proxy.example:1081").unwrap();
        assert!(custom.port_manual);
        custom.set_kind(ProxyKind::Http);
        assert_eq!(custom.port, "1081");

        let mut http_default = ProfileForm::new_profile(&[]);
        http_default.apply_proxy_uri("http://proxy.example:3128").unwrap();
        assert!(!http_default.port_manual);
        http_default.set_kind(ProxyKind::Socks5);
        assert_eq!(http_default.port, "1080");
    }

    #[test]
    fn port_manual_is_excluded_from_equality_but_other_saved_fields_are_not() {
        const SECRET: &str = "synthetic-76-equality-secret";
        let source = duplicate_profile("office", ProxyKind::Http, 3128, Some(SECRET));
        let baseline = ProfileForm::from_profile(&source);
        assert!(!baseline.port_manual);

        // Ручной ввод и возврат порта к значению по умолчанию оставляют
        // port_manual=true, но сохранённые поля совпадают с исходными.
        let mut form = baseline.clone();
        form.mark_port_edited();
        form.port = "8080".into();
        assert_ne!(form, baseline, "изменённый порт должен делать форму отличной");
        form.port = "3128".into();
        assert!(form.port_manual, "признак ручного ввода нужен для защиты порта при смене типа");
        assert_eq!(form, baseline, "возврат порта к значению по умолчанию не должен оставлять форму грязной");

        // Для профиля с нестандартным портом признак ручного ввода также не
        // влияет на сравнение, пока сохранённые поля не изменились.
        let custom = duplicate_profile("custom", ProxyKind::Http, 8080, Some(SECRET));
        let custom_baseline = ProfileForm::from_profile(&custom);
        assert!(custom_baseline.port_manual);
        let mut custom_form = custom_baseline.clone();
        custom_form.mark_port_edited();
        assert_eq!(custom_form, custom_baseline);
        custom_form.port = "3128".into();
        assert_ne!(custom_form, custom_baseline);
        custom_form.port = "8080".into();
        assert_eq!(custom_form, custom_baseline);

        // Ручная реализация PartialEq не должна пропустить ни одно сохраняемое
        // поле формы: иначе изменение настроек профиля не считалось бы грязным.
        let assert_differs = |label: &str, mutate: fn(&mut ProfileForm)| {
            let mut changed = baseline.clone();
            mutate(&mut changed);
            assert_ne!(changed, baseline, "поле {label} должно участвовать в сравнении");
        };
        assert_differs("original_name", |f| f.original_name = Some("other".into()));
        assert_differs("name", |f| f.name = "other".into());
        assert_differs("kind", |f| f.kind = ProxyKind::Socks5);
        assert_differs("host", |f| f.host = "other.invalid".into());
        assert_differs("port", |f| f.port = "8080".into());
        assert_differs("username", |f| f.username = "other".into());
        assert_differs("password", |f| f.password = "synthetic-76-other-password".into());
        assert_differs("tls", |f| f.tls = false);
        assert_differs("tls_server_name", |f| f.tls_server_name = "other.invalid".into());
        assert_differs("tls_ca_file", |f| f.tls_ca_file = "/tmp/ca.pem".into());
        assert_differs("tls_split", |f| f.tls_split = !f.tls_split);
    }
}
