//! Настройки приложения (`settings.toml`). Пароли в файл не пишутся — они в [`SecretStore`].

use std::collections::BTreeMap;
use std::fs;
use std::io;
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
        }
    }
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
    /// Нет файла — настройки по умолчанию.
    pub fn load(path: &Path, secrets: &dyn SecretStore) -> io::Result<Self> {
        let mut s: Settings = match fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Settings::default(),
            Err(e) => return Err(e),
        };
        for p in &mut s.profiles {
            if p.password.is_some() {
                // Пароль вписан в файл вручную — при следующем сохранении уедет в хранилище.
                continue;
            }
            match secrets.get(&profile_key(&p.name)) {
                Ok(pw) => p.password = pw,
                Err(e) => {
                    warn!("профиль «{}»: {e}", p.name);
                    s.secret_load_errors.insert(p.name.clone(), e.to_string());
                }
            }
        }
        Ok(s)
    }

    /// Сохраняет настройки: пароли — в хранилище, остальное — в файл
    /// (атомарно). `removed` — имена удалённых/переименованных профилей,
    /// чьи пароли надо стереть.
    pub fn save(&self, path: &Path, secrets: &dyn SecretStore, removed: &[String]) -> io::Result<()> {
        if !self.secret_load_errors.is_empty() {
            return Err(io::Error::other("Не все пароли удалось загрузить. Разблокируйте хранилище и перезапустите Bratsk перед сохранением настроек."));
        }
        let mut on_disk = self.clone();
        for p in &mut on_disk.profiles {
            let key = profile_key(&p.name);
            match p.password.take() {
                Some(pw) if !pw.is_empty() => secrets.set(&key, &pw)?,
                _ => secrets.delete(&key)?,
            }
        }
        if !secrets.persistent() && self.profiles.iter().any(|p| p.password.is_some()) {
            warn!("пароли на этой ОС пока не сохраняются между запусками");
        }
        let text = toml::to_string_pretty(&on_disk).map_err(io::Error::other)?;
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, path)?;
        // Старый пароль удаляется только после сохранения нового профиля и файла.
        for name in removed {
            if !self.profiles.iter().any(|p| &p.name == name) {
                secrets.delete(&profile_key(name))?;
            }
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
