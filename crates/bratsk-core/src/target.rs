use std::fmt;
use std::net::{IpAddr, SocketAddr};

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

    /// Разбирает `host:port`, `[v6]:port`, `1.2.3.4:port`; если порта нет —
    /// берётся `default_port` (если задан).
    pub fn parse(s: &str, default_port: Option<u16>) -> Result<Self> {
        let s = s.trim();
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(TargetAddr::Ip(sa));
        }
        let bad = || Error::Protocol(format!("некорректный адрес назначения: {s:?}"));

        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            // [v6] или [v6]:port
            let (h, tail) = rest.split_once(']').ok_or_else(bad)?;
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
        if host.is_empty() {
            return Err(bad());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
        }
        if host.len() > 255 || host.contains(|c: char| c.is_whitespace() || c == '/') {
            return Err(bad());
        }
        Ok(TargetAddr::Domain(host.to_ascii_lowercase(), port))
    }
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
