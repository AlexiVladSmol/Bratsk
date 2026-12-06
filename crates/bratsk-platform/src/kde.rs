//! KDE Plasma 5/6: KConfig owns parsing, escaping, locking and atomic file writes.
use crate::journal::KdeProxyState;
use crate::{RouteSpec, SystemOps, SystemProxyState};
use std::{
    collections::BTreeMap,
    fs, io,
    net::SocketAddr,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const KEYS: &[&str] =
    &["ProxyType", "httpProxy", "httpsProxy", "ftpProxy", "socksProxy", "NoProxyFor", "ReversedException"];
pub struct KdeOps;
pub fn is_kde_session() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().split(':').any(|s| s.eq_ignore_ascii_case("KDE"))
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "Операция не поддерживается интеграцией KDE")
}

fn command(program: &str, args: &[&str], config_home: Option<&std::path::Path>) -> io::Result<String> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    if let Some(home) = config_home {
        cmd.env("XDG_CONFIG_HOME", home);
    }
    // Drain stdout concurrently: a large previous value must not fill the pipe and deadlock.
    let mut child = cmd.spawn().map_err(|_| {
        io::Error::other(format!("Не удалось запустить {program}; нужны утилиты KConfig и dbus-send"))
    })?;
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        use io::Read;
        let mut text = String::new();
        stdout.take(1024 * 1024).read_to_string(&mut text)?;
        if text.len() == 1024 * 1024 {
            return Err(invalid("Слишком большой ответ утилиты KDE"));
        }
        Ok(text)
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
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
    };
    let text = reader.join().map_err(|_| io::Error::other("Не удалось прочитать ответ KDE"))??;
    if !status.success() {
        return Err(io::Error::other(format!("{program}: настройки KDE недоступны для записи/чтения; проверьте D-Bus и ограничения администратора")));
    }
    Ok(text.strip_suffix('\n').unwrap_or(&text).to_string())
}
fn session() -> io::Result<()> {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return Err(io::Error::other("Нет пользовательского сеанса D-Bus для KDE"));
    }
    command(
        "dbus-send",
        &[
            "--session",
            "--print-reply",
            "--reply-timeout=3000",
            "--dest=org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.ListNames",
        ],
        None,
    )?;
    Ok(())
}
fn notify() -> io::Result<()> {
    command(
        "dbus-send",
        &[
            "--session",
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ],
        None,
    )?;
    Ok(())
}
fn config_file() -> io::Result<PathBuf> {
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))
        .ok_or_else(|| invalid("Нет каталога настроек KDE"))?;
    if !dir.is_absolute() {
        return Err(invalid("Каталог настроек KDE должен иметь абсолютный путь"));
    }
    Ok(dir.join("kioslaverc"))
}

// kreadconfig returns decoded strings, not KConfig metadata. Refuse decorated/expanded
// entries rather than silently losing their semantics during rollback. This is a guard,
// not an INI parser: KConfig does all value reads/writes. Unrelated entries stay intact.
fn standard_config(text: &str) -> io::Result<()> {
    let mut proxy = false;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if line.starts_with('[') {
            if line.contains('\\') {
                return Err(invalid("Экранированные имена групп KDE пока не поддерживаются"));
            }
            proxy = line.starts_with("[Proxy Settings]");
            if proxy && line != "[Proxy Settings]" {
                return Err(invalid("Специальные атрибуты группы прокси KDE пока не поддерживаются"));
            }
        } else if proxy {
            let key = line.split('=').next().unwrap().trim();
            if key.contains('\\') || KEYS.iter().any(|k| key.starts_with(k) && key != *k) {
                return Err(invalid("Локализованные/расширяемые ключи прокси KDE пока не поддерживаются"));
            }
        }
    }
    Ok(())
}
struct Config {
    read: String,
    write: String,
    file: PathBuf,
}
impl Config {
    fn open(file: PathBuf) -> io::Result<Self> {
        session()?;
        if !file.is_absolute() || file.file_name().and_then(|s| s.to_str()) != Some("kioslaverc") {
            return Err(invalid("Некорректный путь снимка KDE"));
        }
        match fs::read_to_string(&file) {
            Ok(text) => standard_config(&text)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let versions = match std::env::var("KDE_SESSION_VERSION").as_deref() {
            Ok("5") => vec![5],
            Ok("6") => vec![6],
            _ => vec![6, 5],
        };
        for version in versions {
            let read = format!("kreadconfig{version}");
            let write = format!("kwriteconfig{version}");
            if command(&read, &["--help"], None).is_ok() && command(&write, &["--help"], None).is_ok() {
                return Ok(Self { read, write, file });
            }
        }
        Err(io::Error::other(
            "Установите утилиты KConfig: libkf5config-bin (Plasma 5) или libkf6config-bin (Plasma 6)",
        ))
    }
    fn read(&self, key: &str) -> io::Result<Option<String>> {
        // Absolute path excludes inherited system defaults. Two defaults avoid sentinel collisions.
        let read = |default: &str| {
            command(
                &self.read,
                &[
                    "--file",
                    self.file.to_str().ok_or_else(|| invalid("Путь KDE не UTF-8"))?,
                    "--group",
                    "Proxy Settings",
                    "--key",
                    key,
                    "--default",
                    default,
                ],
                self.file.parent(),
            )
        };
        let a = read("__bratsk_absent_a__")?;
        if a == "__bratsk_absent_a__" && read("__bratsk_absent_b__")? == "__bratsk_absent_b__" {
            Ok(None)
        } else {
            Ok(Some(a))
        }
    }
    fn write(&self, key: &str, value: Option<&str>) -> io::Result<()> {
        let write = |file: &str, value: Option<&str>| {
            let mut args = vec!["--file", file, "--group", "Proxy Settings", "--key", key];
            if let Some(v) = value {
                args.extend(["--", v]);
            } else {
                args.push("--delete");
            }
            command(&self.write, &args, self.file.parent())
        };
        if value.is_some() {
            // Relative path honors immutable system defaults.
            write("kioslaverc", value)?;
        } else if let Some(current) = self.read(key)? {
            // First ask KConfig to validate write access including inherited locks.
            // Then delete locally: relative --delete would mask inherited defaults with
            // a [$d] tombstone. A crash between these steps still leaves an ordinary key.
            write("kioslaverc", Some(&current))?;
            write(self.file.to_str().ok_or_else(|| invalid("Путь KDE не UTF-8"))?, None)?;
        }
        if self.read(key)?.as_deref() != value {
            return Err(io::Error::other(
                "KConfig не сохранил ожидаемое значение; настройки будут восстановлены",
            ));
        }
        Ok(())
    }
    fn snapshot(&self) -> io::Result<KdeProxyState> {
        let mut values = BTreeMap::new();
        for key in KEYS {
            let value = self.read(key)?;
            // Do not persist credentials embedded in proxy URLs in the recovery journal.
            if key.ends_with("Proxy") && value.as_deref().is_some_and(|v| v.contains('@')) {
                return Err(invalid(
                    "Уберите встроенные логин/пароль из URL прокси KDE перед запуском Bratsk",
                ));
            }
            values.insert((*key).into(), value);
        }
        Ok(KdeProxyState { config_file: self.file.clone(), values })
    }
    fn apply(&self, values: &BTreeMap<String, Option<String>>, restoring: bool) -> io::Result<()> {
        if values.len() != KEYS.len() || KEYS.iter().any(|k| !values.contains_key(*k)) {
            return Err(invalid("Некорректный снимок прокси KDE"));
        }
        if restoring {
            let current = KEYS
                .iter()
                .map(|key| Ok(((*key).to_string(), self.read(key)?)))
                .collect::<io::Result<BTreeMap<_, _>>>()?;
            // Failed writes may not have changed anything. Do not retry locked, untouched keys.
            if &current == values {
                return notify();
            }
        }
        if !restoring || self.read("ProxyType")?.as_deref() != Some("0") {
            self.write("ProxyType", Some("0"))?;
        }
        for key in KEYS.iter().skip(1).chain(KEYS.iter().take(1)) {
            if !restoring || self.read(key)? != values[*key] {
                self.write(key, values[*key].as_deref())?;
            }
        }
        notify()
    }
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
    let mut bypass = Vec::new();
    for entry in s.bypass.as_deref().unwrap_or("").split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if entry.contains([',', '<', '>', '[', ']', '\\'])
            || entry.chars().any(char::is_whitespace)
            || entry.chars().any(char::is_control)
            || (entry.contains('*') && !entry.starts_with("*."))
        {
            return Err(invalid("Исключения KDE: имена, *.example.org, IP или CIDR через ;"));
        }
        // KIO5 matches domain suffixes, not shell globs; libproxy accepts this form too.
        bypass.push(entry.strip_prefix('*').unwrap_or(entry));
    }
    Ok(BTreeMap::from([
        ("ProxyType".into(), Some("1".into())),
        ("ReversedException".into(), Some("false".into())),
        ("httpProxy".into(), Some(format!("http://{server}"))),
        ("httpsProxy".into(), Some(format!("http://{server}"))),
        ("ftpProxy".into(), Some(String::new())),
        ("socksProxy".into(), Some(format!("socks://{server}"))),
        ("NoProxyFor".into(), Some(bypass.join(","))),
    ]))
}
impl SystemOps for KdeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        if !is_kde_session() {
            return Err(unsupported());
        }
        Ok(SystemProxyState { kde: Some(Config::open(config_file()?)?.snapshot()?), ..Default::default() })
    }
    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        if let Some(snapshot) = &s.kde {
            return Config::open(snapshot.config_file.clone())?.apply(&snapshot.values, true);
        }
        if !is_kde_session() || s.gnome.is_some() {
            return Err(unsupported());
        }
        if s.auto_config_url.is_some() {
            return Err(invalid("Настройка PAC через Bratsk не поддерживается"));
        }
        let config = Config::open(config_file()?)?;
        if !s.enabled {
            config.write("ProxyType", Some("0"))?;
            return notify();
        }
        config.apply(&desired(s)?, false)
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
    fn endpoint_and_bypass() {
        let s = SystemProxyState {
            enabled: true,
            server: Some("[::1]:18080".into()),
            bypass: Some("localhost;127.0.0.0/8;::1;*.example.org".into()),
            ..Default::default()
        };
        let values = desired(&s).unwrap();
        assert_eq!(values["httpsProxy"].as_deref(), Some("http://[::1]:18080"));
        assert_eq!(values["NoProxyFor"].as_deref(), Some("localhost,127.0.0.0/8,::1,.example.org"));
        assert!(desired(&SystemProxyState { bypass: Some("a,b".into()), ..s.clone() }).is_err());
        assert!(desired(&SystemProxyState { server: Some("0.0.0.0:0".into()), ..s }).is_err());
    }
    #[test]
    fn decorated_entries_are_refused_before_changes() {
        for text in [
            "[Proxy Settings]\nhttpProxy[$e]=$HOST",
            "[Proxy Settings][$i]\nProxyType=1",
            "[Proxy Settings]\nhttpProxy[ru]=x",
            "[Proxy\\x20Settings]\nProxyType=1",
        ] {
            assert!(standard_config(text).is_err());
        }
        assert!(standard_config(
            "[Unrelated]\nPassword[$e]=$SECRET\n[Proxy Settings]\nhttpProxy=http://old:123"
        )
        .is_ok());
    }
}
