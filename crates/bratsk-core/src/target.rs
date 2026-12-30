use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::error::{Error, Result};

/// Адрес назначения соединения: IP или доменное имя (имя передаём в прокси
/// как есть, чтобы его ACL по доменам и логи работали).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(a) => a.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }

    /// Хост без порта; IPv6 — в квадратных скобках (как в HTTP authority).
    pub fn host(&self) -> String {
        match self {
            TargetAddr::Ip(SocketAddr::V6(a)) => format!("[{}]", a.ip()),
            TargetAddr::Ip(a) => a.ip().to_string(),
            TargetAddr::Domain(d, _) => d.clone(),
        }
    }

    /// Проверяет, что адрес пригоден для передачи в прокси.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.port() == 0 {
            return Err(Error::Protocol("порт назначения не может быть 0".into()));
        }
        if let TargetAddr::Domain(host, _) = self {
            if host.len() > 255 {
                return Err(Error::Protocol("доменное имя длиннее 255 байт".into()));
            }
            if !is_valid_domain(host) {
                return Err(Error::Protocol(format!("некорректное доменное имя: {host:?}")));
            }
        }
        Ok(())
    }

    /// Разбирает `host:port`, `[v6]:port`, `1.2.3.4:port`; если порта нет —
    /// берётся `default_port` (если задан).
    pub fn parse(s: &str, default_port: Option<u16>) -> Result<Self> {
        let bad = || Error::Protocol(format!("некорректный адрес назначения: {s:?}"));
        if let Ok(sa) = s.parse::<SocketAddr>() {
            if sa.port() == 0 {
                return Err(bad());
            }
            return Ok(TargetAddr::Ip(sa));
        }

        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            // [v6] или [v6]:port
            let (h, tail) = rest.split_once(']').ok_or_else(bad)?;
            if h.parse::<Ipv6Addr>().is_err() {
                return Err(bad());
            }
            let port = match tail.strip_prefix(':') {
                Some(p) => Some(p.parse::<u16>().map_err(|_| bad())?),
                None if tail.is_empty() => None,
                None => return Err(bad()),
            };
            (h, port)
        } else {
            match s.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') => (h, Some(p.parse::<u16>().map_err(|_| bad())?)),
                Some(_) => (s, None), // голый IPv6 без порта
                None => (s, None),
            }
        };
        let port = port.or(default_port).ok_or_else(bad)?;
        if port == 0 || host.is_empty() {
            return Err(bad());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
        }
        if !is_valid_domain(host) {
            return Err(bad());
        }
        Ok(TargetAddr::Domain(host.to_ascii_lowercase(), port))
    }
}

/// Допустимое доменное имя для передачи в прокси: непустое, не длиннее
/// 255 байт, метки не длиннее 63 байт, только ASCII-символы (IDN должны быть
/// уже в punycode), без управляющих символов и служебных разделителей
/// authority.
pub(crate) fn is_valid_domain(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host(), self.port())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_variants() {
        assert_eq!(
            TargetAddr::parse("Example.COM:443", None).unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );
        assert_eq!(TargetAddr::parse("example.com", Some(80)).unwrap().port(), 80);
        assert_eq!(TargetAddr::parse("[::1]:8080", None).unwrap().to_string(), "[::1]:8080");
        assert_eq!(TargetAddr::parse("[::1]", Some(80)).unwrap().to_string(), "[::1]:80");
        assert_eq!(TargetAddr::parse("10.0.0.1:22", None).unwrap().to_string(), "10.0.0.1:22");
        assert!(TargetAddr::parse("example.com", None).is_err());
        assert!(TargetAddr::parse("example.com:99999", None).is_err());
        assert!(TargetAddr::parse(":80", None).is_err());
    }
}
