//! ОС-зависимая часть Bratsk.
//!
//! * [`routing`] — таблица маршрутов и выбор физического интерфейса в обход
//!   нашего TUN-адаптера (логика не зависит от ОС и покрыта тестами).
//! * [`protect`] — «защищённый» dialer: сокеты Bratsk привязываются к
//!   физическому интерфейсу, поэтому не могут вернуться в перехват (петля).
//! * [`loopguard`] — последний рубеж: перехваченное соединение к самому
//!   прокси-серверу рвётся с ошибкой.
//! * [`journal`] — журнал изменений системы с откатом при «Стоп» и
//!   восстановлением после аварийного завершения.
//! * `windows` — реализации для Windows (IP Helper API, реестр, WinSock).

#[cfg(target_os = "linux")]
pub mod gnome;
#[cfg(target_os = "linux")]
pub mod kde;
#[cfg(target_os = "linux")]
mod linux;
mod process;

pub mod emergency;
pub mod journal;
pub mod loopguard;
pub mod protect;
pub mod routing;

#[cfg(windows)]
pub mod windows;

use std::path::PathBuf;
use std::sync::Arc;

pub use journal::{Change, RecoveryReport, RouteSpec, SystemChanges, SystemOps, SystemProxyState};
pub use loopguard::LoopGuard;
pub use protect::{ProtectedDialer, SocketBinder};
pub use routing::{InterfaceSelector, IpPrefix, RouteRow, RouteTable};

/// Безопасная работа с пользовательскими каталогами и файлами.
///
/// На Unix частный каталог создаётся с правами 0700, файлы — 0600, независимо
/// от umask; проверяется владелец и запрещаются символические ссылки. Права
/// чужих каталогов не изменяются. На Windows поведение прежнее.
#[doc(hidden)]
pub mod private_fs {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::{Component, Path, PathBuf};

    pub fn absolute_env_dir(name: &str) -> Option<PathBuf> {
        let value = std::env::var_os(name)?;
        if value.is_empty() {
            return None;
        }
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            return None;
        }
        if path.components().any(|component| matches!(component, Component::ParentDir)) {
            return None;
        }
        Some(path)
    }

    #[cfg(unix)]
    fn validate_absolute(path: &Path) -> io::Result<()> {
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("небезопасный путь {}: требуется абсолютный путь", path.display()),
            ));
        }
        if path.components().any(|component| matches!(component, Component::ParentDir)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("небезопасный путь {}: недопустимый переход ..", path.display()),
            ));
        }
        Ok(())
    }

    #[cfg(all(unix, target_os = "linux"))]
    fn current_uid() -> Option<u32> {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut fields = rest.split_whitespace();
                let _real = fields.next()?;
                let effective = fields.next()?;
                return effective.parse().ok();
            }
        }
        None
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn current_uid() -> Option<u32> {
        None
    }

    #[cfg(unix)]
    fn ensure_owned(meta: &fs::Metadata, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        if let Some(uid) = current_uid() {
            if meta.uid() != uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("путь {} принадлежит другому пользователю (uid {})", path.display(), meta.uid()),
                ));
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn validate_parent_owned(path: &Path) -> io::Result<()> {
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Ok(());
        };
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "небезопасный путь {}: родительский каталог — символическая ссылка",
                            path.display()
                        ),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("небезопасный путь {}: родитель не является каталогом", path.display()),
                    ));
                }
                ensure_owned(&meta, parent)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Создаёт частный каталог (или проверяет существующий): владелец — текущий
    /// пользователь, права 0700. Чужие каталоги не изменяются.
    pub fn ensure_dir(dir: &Path) -> io::Result<()> {
        #[cfg(not(unix))]
        {
            let _ = dir;
            return fs::create_dir_all(dir);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

            validate_absolute(dir)?;
            let components: Vec<Component<'_>> = dir.components().collect();
            let last = components.len().saturating_sub(1);
            let mut current = PathBuf::new();
            for (index, component) in components.iter().enumerate() {
                current.push(component);
                let is_final = index == last;
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if is_final {
                            if meta.file_type().is_symlink() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!("каталог {} не должен быть символической ссылкой", dir.display()),
                                ));
                            }
                            if !meta.is_dir() {
                                return Err(io::Error::new(
                                    io::ErrorKind::AlreadyExists,
                                    format!("путь {} не является каталогом", dir.display()),
                                ));
                            }
                        } else if meta.file_type().is_symlink() {
                            let target = fs::metadata(&current)?;
                            if !target.is_dir() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!("путь {} не является каталогом", current.display()),
                                ));
                            }
                        } else if !meta.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("путь {} не является каталогом", current.display()),
                            ));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        let mut builder = fs::DirBuilder::new();
                        builder.mode(0o700);
                        match builder.create(&current) {
                            Ok(()) => {
                                fs::set_permissions(&current, fs::Permissions::from_mode(0o700))?;
                            }
                            Err(e2) if e2.kind() == io::ErrorKind::AlreadyExists => {
                                let meta = fs::symlink_metadata(&current)?;
                                if meta.file_type().is_symlink() || !meta.is_dir() {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        format!("путь {} не является каталогом", current.display()),
                                    ));
                                }
                            }
                            Err(e2) => return Err(e2),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("путь {} не является каталогом", dir.display()),
                ));
            }
            ensure_owned(&meta, dir)?;
            if meta.permissions().mode() & 0o777 != 0o700 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
    }

    /// Проверяет путь файла: абсолютный, без символической ссылки, владелец
    /// файла и существующего родительского каталога — текущий пользователь.
    pub fn validate_file(path: &Path) -> io::Result<()> {
        #[cfg(not(unix))]
        {
            let _ = path;
            return Ok(());
        }
        #[cfg(unix)]
        {
            validate_absolute(path)?;
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("файл {} не должен быть символической ссылкой", path.display()),
                        ));
                    }
                    ensure_owned(&meta, path)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            validate_parent_owned(path)
        }
    }

    /// Проверяет существующий каталог без создания и без изменения прав.
    pub fn validate_dir(dir: &Path) -> io::Result<()> {
        #[cfg(not(unix))]
        {
            let _ = dir;
            return Ok(());
        }
        #[cfg(unix)]
        {
            validate_absolute(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("путь {} не является каталогом", dir.display()),
                ));
            }
            ensure_owned(&meta, dir)
        }
    }

    /// Создаёт/перезаписывает файл с правами 0600 независимо от umask.
    pub fn create_file(path: &Path) -> io::Result<File> {
        validate_file(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_dir(parent)?;
            }
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            options.mode(0o600);
            let file = options.open(path)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            Ok(file)
        }
        #[cfg(not(unix))]
        {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            options.open(path)
        }
    }

    /// Открывает или создаёт файл блокировки с правами 0600, не обрезая его.
    pub fn open_lock_file(path: &Path) -> io::Result<File> {
        validate_file(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_dir(parent)?;
            }
            let mut options = OpenOptions::new();
            options.create(true).truncate(false).write(true);
            options.mode(0o600);
            let file = options.open(path)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            Ok(file)
        }
        #[cfg(not(unix))]
        {
            let mut options = OpenOptions::new();
            options.create(true).truncate(false).write(true);
            options.open(path)
        }
    }

    pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
        validate_file(path)?;
        fs::read(path)
    }

    /// Ужесточает права существующего собственного файла до 0600.
    pub fn tighten_file(path: &Path) -> io::Result<()> {
        #[cfg(not(unix))]
        {
            let _ = path;
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            validate_file(path)?;
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.is_file() => {
                    if meta.permissions().mode() & 0o777 != 0o600 {
                        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                    }
                    Ok(())
                }
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
    }

    /// Безопасный отдельный каталог для случая, когда XDG/HOME недоступны.
    /// Не использует общий `/tmp/bratsk` и текущий каталог.
    #[cfg(unix)]
    pub fn user_fallback_dir(kind: &str) -> Option<PathBuf> {
        let uid = current_uid()?;
        let base = std::env::temp_dir();
        let base = if base.is_absolute() { base } else { PathBuf::from("/tmp") };
        Some(base.join(format!("bratsk-{uid}-{kind}")))
    }

    #[cfg(not(unix))]
    pub fn user_fallback_dir(_kind: &str) -> Option<PathBuf> {
        None
    }
}

/// Каталог состояния: журнал изменений и файл блокировки экземпляра.
/// Windows: `%LOCALAPPDATA%\Bratsk`, иначе `$XDG_STATE_HOME/bratsk` или `~/.local/state/bratsk`.
/// Пустые и относительные XDG/HOME отбрасываются; при отсутствии надёжного
/// пользовательского каталога используется отдельный частный каталог или отказ.
pub fn default_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(d) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(d).join("Bratsk");
        }
        if let Some(d) = std::env::var_os("XDG_STATE_HOME") {
            return PathBuf::from(d).join("bratsk");
        }
        if let Some(h) = std::env::var_os("HOME") {
            return PathBuf::from(h).join(".local/state/bratsk");
        }
        std::env::temp_dir().join("bratsk")
    }
    #[cfg(not(windows))]
    {
        if let Some(d) = private_fs::absolute_env_dir("XDG_STATE_HOME") {
            return d.join("bratsk");
        }
        if let Some(h) = private_fs::absolute_env_dir("HOME") {
            return h.join(".local/state/bratsk");
        }
        private_fs::user_fallback_dir("state").unwrap_or_default()
    }
}

/// Реализация [`SystemOps`] для текущей ОС.
pub fn system_ops() -> Arc<dyn SystemOps> {
    #[cfg(windows)]
    {
        Arc::new(windows::WindowsOps)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxOps)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Arc::new(journal::UnsupportedOps)
    }
}

/// Защищённый dialer для текущей ОС (`None`, если ОС пока не поддержана).
pub fn protected_dialer() -> Option<Arc<ProtectedDialer>> {
    #[cfg(windows)]
    {
        let selector = Arc::new(InterfaceSelector::new(Arc::new(windows::WindowsRouteTable)));
        Some(Arc::new(ProtectedDialer::new(selector, Arc::new(windows::UnicastIfBinder))))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Поддерживается ли интеграция системного прокси в текущем рабочем столе.
pub fn system_proxy_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        gnome::is_gnome_session() || kde::is_kde_session()
    }
    #[cfg(not(target_os = "linux"))]
    {
        cfg!(windows)
    }
}
