use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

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

    /// Скрывает логин, пароль и основанный на них заголовок авторизации в тексте.
    pub fn redact_secrets(&self, text: &str) -> String {
        use base64::Engine as _;

        let mut secrets: Vec<String> = Vec::new();
        let push = |value: &str, secrets: &mut Vec<String>| {
            if !value.is_empty() {
                secrets.push(value.to_string());
            }
        };
        if let Some(user) = &self.username {
            push(user, &mut secrets);
        }
        if let Some(password) = &self.password {
            push(password, &mut secrets);
        }
        if let Some((user, password)) = self.credentials() {
            let pair = format!("{user}:{password}");
            push(&pair, &mut secrets);
            let token = base64::engine::general_purpose::STANDARD.encode(pair.as_bytes());
            push(&format!("Basic {token}"), &mut secrets);
            push(&token, &mut secrets);
        }
        secrets.sort_by_key(|value| std::cmp::Reverse(value.len()));
        let mut out = text.to_string();
        for secret in secrets {
            out = out.replace(&secret, "***");
        }
        out
    }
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
fn toml_error(source: &str, err: &toml::de::Error) -> String {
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

    pub fn validate(&self) -> Result<()> {
        for (i, p) in self.profiles.iter().enumerate() {
            p.validate()?;
            if self.profiles[..i].iter().any(|q| q.name == p.name) {
                return Err(Error::Config(format!("профиль «{}» указан дважды", p.name)));
            }
        }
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

    #[test]
    fn unknown_profile_rejected() {
        let s = SAMPLE.replace("profile = \"squid\"", "profile = \"nope\"");
        assert!(Config::from_toml(&s).is_err());
    }
}
