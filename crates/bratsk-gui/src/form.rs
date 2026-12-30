//! Форма редактирования профиля: строки как ввёл пользователь + проверка.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bratsk_core::{ProxyKind, ProxyProfile};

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

/// Быстрая проверка CA-файла: существует, является обычным файлом и читается.
/// Содержимое файла никогда не попадает в текст ошибки.
pub(crate) fn validate_ca_file(path: &Path) -> Result<(), String> {
    let display = path.display();
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!("файл сертификата CA не найден: {display}"));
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
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(format!("файл сертификата CA недоступен для чтения: {display}"));
        }
        Err(_) => return Err(format!("не удалось открыть файл сертификата CA: {display}")),
    };
    let mut probe = [0u8; 1];
    match file.read_exact(&mut probe) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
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

#[derive(Clone, Debug, PartialEq)]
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
        if p.tls {
            if let Some(path) = p.tls_ca_file.as_deref() {
                validate_ca_file(path)?;
            }
        }
        p.validate().map_err(|e| e.to_string())?;
        Ok(p)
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
