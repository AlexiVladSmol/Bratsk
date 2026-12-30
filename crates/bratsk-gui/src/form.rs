//! Форма редактирования профиля: строки как ввёл пользователь + проверка.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;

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

#[derive(Clone, PartialEq)]
pub struct ProfileForm {
    /// Имя профиля до редактирования (`None` — новый профиль).
    pub original_name: Option<String>,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: String,
    pub username: String,
    pub password: String,
    pub show_password: bool,
    pub tls: bool,
    pub tls_server_name: String,
    pub tls_ca_file: String,
    pub tls_split: bool,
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

impl ProfileForm {
    pub fn new_profile(existing: &[ProxyProfile]) -> Self {
        let mut n = existing.len() + 1;
        let mut name = format!("Профиль {n}");
        while existing.iter().any(|p| p.name == name) {
            n += 1;
            name = format!("Профиль {n}");
        }
        Self {
            original_name: None,
            name,
            kind: ProxyKind::Http,
            host: String::new(),
            port: "3128".into(),
            username: String::new(),
            password: String::new(),
            show_password: false,
            tls: false,
            tls_server_name: String::new(),
            tls_ca_file: String::new(),
            tls_split: true,
        }
    }

    pub fn from_profile(p: &ProxyProfile) -> Self {
        Self {
            original_name: Some(p.name.clone()),
            name: p.name.clone(),
            kind: p.kind,
            host: p.host.clone(),
            port: p.port.to_string(),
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
        p.validate().map_err(|e| e.to_string())?;
        Ok(p)
    }

    /// Заполняет поля профиля из URI (`http://`, `https://`, `socks5://`) без
    /// сохранения настроек. При ошибке форма остаётся прежней.
    pub fn apply_proxy_uri(&mut self, input: &str) -> Result<(), String> {
        let parsed = parse_proxy_uri(input)?;
        self.kind = parsed.kind;
        self.host = parsed.host;
        self.port = parsed.port.to_string();
        self.username = parsed.username.unwrap_or_default();
        self.password = parsed.password.unwrap_or_default();
        self.show_password = false;
        self.tls = parsed.tls;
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
}
