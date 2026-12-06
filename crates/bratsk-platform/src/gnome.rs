//! Системный прокси GNOME через gsettings/dconf, без изменения окружения процессов.
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{RouteSpec, SystemOps, SystemProxyState};

const KEYS: &[&str] = &[
    "mode",
    "use-same-proxy",
    "ignore-hosts",
    "http/use-authentication",
    "http/host",
    "http/port",
    "https/host",
    "https/port",
    "ftp/host",
    "ftp/port",
    "socks/host",
    "socks/port",
];

pub struct GnomeOps;

pub fn is_gnome_session() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .split(':')
        .any(|name| name.eq_ignore_ascii_case("gnome"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "Операция не поддерживается интеграцией GNOME")
}

fn command(program: &str, args: &[&str]) -> io::Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| {
            io::Error::other(format!(
                "Не удалось запустить {program}. Установите libglib2.0-bin и dconf-cli."
            ))
        })?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{program}: превышено время ожидания"),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!("{program}: не удалось прочитать/изменить настройки GNOME; проверьте сеанс D-Bus и ограничения администратора")));
    }
    String::from_utf8(output.stdout)
        .map(|s| s.trim().to_string())
        .map_err(|_| invalid("Некорректный ответ GNOME"))
}

fn session() -> io::Result<()> {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return Err(io::Error::other("Нет пользовательского сеанса D-Bus для GNOME"));
    }
    if std::env::var("GSETTINGS_BACKEND").is_ok_and(|b| b != "dconf") {
        return Err(unsupported());
    }
    Ok(())
}

fn writable() -> io::Result<()> {
    session()?;
    for key in KEYS {
        let (schema, name) = match key.split_once('/') {
            Some((child, name)) => (format!("org.gnome.system.proxy.{child}"), name),
            None => ("org.gnome.system.proxy".into(), *key),
        };
        if command("gsettings", &["writable", &schema, name])? != "true" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Настройки прокси GNOME заблокированы администратором",
            ));
        }
    }
    Ok(())
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn desired(s: &SystemProxyState) -> io::Result<BTreeMap<String, Option<String>>> {
    let server: SocketAddr = s
        .server
        .as_deref()
        .ok_or_else(|| invalid("Не задан адрес локального прокси"))?
        .parse()
        .map_err(|_| invalid("Ожидается IP:порт локального прокси"))?;
    if server.port() == 0 || server.ip().is_unspecified() {
        return Err(invalid("Нужен конкретный IP и ненулевой порт прокси"));
    }
    let bypass: Vec<_> =
        s.bypass.as_deref().unwrap_or("").split(';').map(str::trim).filter(|v| !v.is_empty()).collect();
    if bypass.iter().any(|v| {
        v.contains(['<', '>', '[', ']'])
            || v.chars().any(char::is_control)
            || (v.contains('*') && !v.starts_with("*."))
    }) {
        return Err(invalid("Исключения GNOME: имена, *.example.org, IP или CIDR через ;. Замените <local>, 127.* и [::1] на localhost;127.0.0.0/8;::1."));
    }
    let mut values = BTreeMap::from([
        ("mode".into(), Some("'manual'".into())),
        ("use-same-proxy".into(), Some("false".into())),
        (
            "ignore-hosts".into(),
            Some(format!("[{}]", bypass.iter().map(|v| quote(v)).collect::<Vec<_>>().join(", "))),
        ),
        ("http/use-authentication".into(), Some("false".into())),
        ("ftp/host".into(), Some("''".into())),
        ("ftp/port".into(), Some("0".into())),
    ]);
    for protocol in ["http", "https", "socks"] {
        values.insert(format!("{protocol}/host"), Some(quote(&server.ip().to_string())));
        values.insert(format!("{protocol}/port"), Some(server.port().to_string()));
    }
    Ok(values)
}

fn apply(values: &BTreeMap<String, Option<String>>) -> io::Result<()> {
    if values.len() != KEYS.len() || KEYS.iter().any(|key| !values.contains_key(*key)) {
        return Err(invalid("Некорректный снимок настроек GNOME"));
    }
    writable()?;
    command("dconf", &["write", "/system/proxy/mode", "'none'"])?;
    // Режим включается последним; восстанавливаются и явно заданные значения, и reset.
    for key in KEYS.iter().skip(1).chain(KEYS.iter().take(1)) {
        let path = format!("/system/proxy/{key}");
        match &values[*key] {
            Some(value) => {
                command("dconf", &["write", &path, value])?;
            }
            None => {
                command("dconf", &["reset", &path])?;
            }
        }
    }
    Ok(())
}

impl SystemOps for GnomeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        if !is_gnome_session() {
            return Err(unsupported());
        }
        writable()?;
        let mut values = BTreeMap::new();
        for key in KEYS {
            let value = command("dconf", &["read", &format!("/system/proxy/{key}")])?;
            values.insert((*key).into(), if value.is_empty() { None } else { Some(value) });
        }
        Ok(SystemProxyState { gnome: Some(values), ..Default::default() })
    }

    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        if s.kde.is_some() {
            return Err(unsupported());
        }
        // После аварии восстанавливаем именно GNOME даже если пользователь сменил рабочий стол.
        if let Some(values) = &s.gnome {
            return apply(values);
        }
        if !is_gnome_session() {
            return Err(unsupported());
        }
        if s.auto_config_url.is_some() {
            return Err(invalid("Настройка PAC через Bratsk не поддерживается"));
        }
        if !s.enabled {
            writable()?;
            command("dconf", &["write", "/system/proxy/mode", "'none'"])?;
            return Ok(());
        }
        apply(&desired(s)?)
    }
    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Err(unsupported())
    }
    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        Err(unsupported())
    }
    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_endpoints_and_quoted_exceptions() {
        let state = SystemProxyState {
            enabled: true,
            server: Some("[::1]:18080".into()),
            bypass: Some("localhost;127.0.0.0/8;::1;*.example.org;host'quote".into()),
            ..Default::default()
        };
        let values = desired(&state).unwrap();
        assert_eq!(values["https/host"].as_deref(), Some("'::1'"));
        assert_eq!(values["socks/port"].as_deref(), Some("18080"));
        assert!(values["ignore-hosts"].as_deref().unwrap().contains("host\\'quote"));
    }
    #[test]
    fn ambiguous_windows_bypass_is_rejected() {
        let state = SystemProxyState {
            enabled: true,
            server: Some("127.0.0.1:18080".into()),
            bypass: Some("<local>;127.*;[::1]".into()),
            ..Default::default()
        };
        assert!(desired(&state).is_err());
    }
}
