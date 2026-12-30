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
}
