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
//! * [`process_resolver`] — определение процесса-клиента по локальному
//!   сокету (Linux `/proc`, Windows таблицы IP Helper).
//! * `windows` — реализации для Windows (IP Helper API, реестр, WinSock).

#[cfg(target_os = "linux")]
pub mod gnome;
#[cfg(target_os = "linux")]
pub mod kde;
#[cfg(target_os = "linux")]
mod linux;
mod process;
pub mod process_resolver;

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
#[cfg(target_os = "linux")]
pub use process_resolver::LinuxProcessResolver;
#[cfg(windows)]
pub use process_resolver::WindowsProcessResolver;
pub use process_resolver::{
    platform_process_resolver, resolve_process_async, LocalSocket, PlatformProcessResolver, ProcessInfo,
    ProcessResolver, SocketProtocol, UnsupportedProcessResolver,
};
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

    #[cfg(unix)]
    fn current_uid() -> u32 {
        // SAFETY: geteuid() не имеет предусловий и не изменяет состояние процесса.
        unsafe { libc::geteuid() }
    }

    #[cfg(unix)]
    fn ensure_owned(meta: &fs::Metadata, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let uid = current_uid();
        if meta.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("путь {} принадлежит другому пользователю (uid {})", path.display(), meta.uid()),
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn map_open_error(path: &Path, err: io::Error) -> io::Error {
        if err.raw_os_error() == Some(libc::ELOOP) {
            return io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("путь {} не должен быть символической ссылкой", path.display()),
            );
        }
        err
    }

    #[cfg(unix)]
    fn open_secure(path: &Path, read: bool, write: bool, create: bool, truncate: bool) -> io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.read(read).write(write).create(create).truncate(truncate);
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options.open(path).map_err(|err| map_open_error(path, err))
    }

    #[cfg(unix)]
    fn validate_open_file(file: &File, path: &Path) -> io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("путь {} не является обычным файлом", path.display()),
            ));
        }
        ensure_owned(&meta, path)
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
            fs::create_dir_all(dir)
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
            Ok(())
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
                    if !meta.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("путь {} не является обычным файлом", path.display()),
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
            Ok(())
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
            use std::os::unix::fs::PermissionsExt;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_dir(parent)?;
            }
            let file = open_secure(path, false, true, true, false)?;
            validate_open_file(&file, path)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.set_len(0)?;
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
            use std::os::unix::fs::PermissionsExt;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_dir(parent)?;
            }
            let file = open_secure(path, false, true, true, false)?;
            validate_open_file(&file, path)?;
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
        #[cfg(unix)]
        {
            use std::io::Read;
            validate_file(path)?;
            let mut file = open_secure(path, true, false, false, false)?;
            validate_open_file(&file, path)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(bytes)
        }
        #[cfg(not(unix))]
        {
            validate_file(path)?;
            fs::read(path)
        }
    }

    /// Ужесточает права существующего собственного файла до 0600.
    pub fn tighten_file(path: &Path) -> io::Result<()> {
        #[cfg(not(unix))]
        {
            let _ = path;
            Ok(())
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            validate_file(path)?;
            let file = match open_secure(path, true, false, false, false) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            };
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Ok(());
            }
            ensure_owned(&meta, path)?;
            if meta.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        }
    }

    /// Синхронизирует файл с диском, открывая его без перехода по конечной
    /// символической ссылке.
    pub fn sync_file(path: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            validate_file(path)?;
            let file = open_secure(path, false, true, false, false)?;
            validate_open_file(&file, path)?;
            file.sync_all()
        }
        #[cfg(not(unix))]
        {
            validate_file(path)?;
            OpenOptions::new().write(true).open(path)?.sync_all()
        }
    }

    /// Синхронизирует каталог с диском, открывая его без перехода по конечной
    /// символической ссылке.
    pub fn sync_dir(dir: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            validate_dir(dir)?;
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(dir)
                .map_err(|e| map_open_error(dir, e))?;
            let meta = file.metadata()?;
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("путь {} не является каталогом", dir.display()),
                ));
            }
            ensure_owned(&meta, dir)?;
            file.sync_all()
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(())
        }
    }

    /// Безопасный отдельный каталог для случая, когда XDG/HOME недоступны.
    /// Не использует общий `/tmp/bratsk` и текущий каталог.
    #[cfg(unix)]
    pub fn user_fallback_dir(kind: &str) -> Option<PathBuf> {
        if let Some(runtime) = absolute_env_dir("XDG_RUNTIME_DIR") {
            if validate_dir(&runtime).is_ok() {
                return Some(runtime.join(format!("bratsk-{kind}")));
            }
        }
        let uid = current_uid();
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

/// Определение процесса-клиента по локальному сокету для текущей ОС.
///
/// На неподдерживаемой ОС возвращает резолвер, который отвечает явной
/// ошибкой `Unsupported`.
pub fn process_resolver() -> Arc<dyn ProcessResolver> {
    Arc::new(platform_process_resolver())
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
