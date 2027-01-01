//! Определение процесса-клиента по локальному сокету.
//!
//! Модуль задаёт [`ProcessResolver`] и платформенные реализации:
//!
//! * Linux читает `/proc/net/{tcp,tcp6,udp,udp6}`, находит inode сокета и
//!   ищет владеющий им процесс по `/proc/<pid>/fd/*`, затем путь из
//!   `/proc/<pid>/exe`;
//! * Windows использует `GetExtendedTcpTable` / `GetExtendedUdpTable` и
//!   `QueryFullProcessImageNameW`.
//!
//! Неизвестный процесс — явная ошибка с [`io::ErrorKind`] (`NotFound` для
//! короткоживущего соединения, `PermissionDenied` при недостатке прав,
//! `Unsupported` на неподдерживаемой платформе или при недоступных таблицах,
//! `InvalidData` при некорректных данных/PID 0), а не выдуманный PID.
//!
//! Синхронный [`ProcessResolver::resolve`] читает данные ОС и может
//! блокировать поток. Для UI и асинхронного кода используйте
//! [`ProcessResolver::resolve_async`]: опрос выполняется в пуле блокирующих
//! задач Tokio.
//!
//! ## Ограничения
//!
//! * Снимок таблиц сокетов не кэшируется: на Linux каждый запрос читает
//!   `/proc/net/*` и просматривает `/proc/<pid>/fd` (без `inet_diag`), поэтому
//!   синхронный вызов нужно уводить с потока UI через `resolve_async`.
//! * Linux видит PID только в текущем пространстве имён PID и при доступном
//!   `/proc` (правила `hidepid` дают явный `NotFound`/`PermissionDenied`).
//!   Если один inode унаследован несколькими процессами, возвращается
//!   минимальный PID; наследование и идентичность — задача #86.
//! * Windows для UDP использует таблицу владельцев без удалённого адреса,
//!   поэтому UDP сопоставляется по локальному адресу и порту.
//! * Короткоживущее соединение может исчезнуть между приёмом и запросом;
//!   это явный `NotFound`, а не догадка о PID.
//! * PID — не вечная идентичность: процесс может завершиться и
//!   переиспользовать PID (уточнение идентичности — отдельная задача #86).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::LinuxProcessResolver;
#[cfg(windows)]
pub use windows::WindowsProcessResolver;

/// Транспортный протокол локального сокета.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

impl SocketProtocol {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// Локальный сокет клиента, процесс которого нужно определить.
///
/// `local` — адрес самого клиентского сокета (для принятого локальным
/// прокси соединения это `peer`), `remote` — адрес второй стороны
/// (локальный прокси), если он известен. Точное совпадение по 5-tuple
/// (протокол, локальный и удалённый адреса) защищает от путаницы при
/// повторном использовании локального порта.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalSocket {
    pub protocol: SocketProtocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
}

impl LocalSocket {
    pub fn new(protocol: SocketProtocol, local: SocketAddr, remote: Option<SocketAddr>) -> Self {
        Self { protocol, local, remote }
    }

    pub fn tcp(local: SocketAddr, remote: Option<SocketAddr>) -> Self {
        Self::new(SocketProtocol::Tcp, local, remote)
    }

    pub fn udp(local: SocketAddr, remote: Option<SocketAddr>) -> Self {
        Self::new(SocketProtocol::Udp, local, remote)
    }
}

/// Результат определения процесса-клиента.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    /// PID в пространстве имён текущего процесса/сеанса ОС.
    pub pid: u32,
    /// Полный путь к исполняемому файлу процесса.
    pub path: PathBuf,
}

impl ProcessInfo {
    /// Имя исполняемого файла без каталога.
    pub fn name(&self) -> Option<&str> {
        self.path.file_name().and_then(|name| name.to_str())
    }

    /// Путь к исполняемому файлу.
    pub fn executable(&self) -> &Path {
        &self.path
    }
}

/// Будущее асинхронного поиска процесса.
pub type ProcessFuture = Pin<Box<dyn Future<Output = io::Result<ProcessInfo>> + Send>>;

/// Определение процесса по локальному сокету.
pub trait ProcessResolver: Send + Sync + 'static {
    /// Синхронный поиск. Может читать таблицы ОС и блокировать вызывающий
    /// поток; из UI и асинхронного кода используйте
    /// [`ProcessResolver::resolve_async`].
    fn resolve(&self, socket: &LocalSocket) -> io::Result<ProcessInfo>;

    /// Поиск по TCP-сокету клиента.
    fn resolve_tcp(&self, local: SocketAddr, remote: Option<SocketAddr>) -> io::Result<ProcessInfo> {
        self.resolve(&LocalSocket::tcp(local, remote))
    }

    /// Поиск по UDP-сокету клиента.
    fn resolve_udp(&self, local: SocketAddr, remote: Option<SocketAddr>) -> io::Result<ProcessInfo> {
        self.resolve(&LocalSocket::udp(local, remote))
    }

    /// Поиск по локальному адресу без уточнения удалённой стороны.
    fn resolve_local(&self, protocol: SocketProtocol, local: SocketAddr) -> io::Result<ProcessInfo> {
        self.resolve(&LocalSocket::new(protocol, local, None))
    }

    /// Асинхронный поиск: блокирующее чтение данных ОС выполняется в
    /// `tokio::task::spawn_blocking`, поэтому поток UI и другие задачи
    /// асинхронного рантайма не блокируются.
    fn resolve_async(self: Arc<Self>, socket: LocalSocket) -> ProcessFuture {
        Box::pin(async move {
            match tokio::task::spawn_blocking(move || self.resolve(&socket)).await {
                Ok(result) => result,
                Err(error) => Err(io::Error::other(format!(
                    "определение процесса: фоновая задача завершилась ошибкой: {error}"
                ))),
            }
        })
    }
}

/// Асинхронный поиск через [`ProcessResolver::resolve_async`].
pub async fn resolve_process_async(
    resolver: Arc<dyn ProcessResolver>,
    socket: LocalSocket,
) -> io::Result<ProcessInfo> {
    resolver.resolve_async(socket).await
}

/// Явный fallback для неподдерживаемой ОС или сборки.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedProcessResolver;

impl ProcessResolver for UnsupportedProcessResolver {
    fn resolve(&self, _socket: &LocalSocket) -> io::Result<ProcessInfo> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "определение процесса клиента не поддерживается на этой платформе",
        ))
    }
}

/// Резолвер процессов текущей ОС.
#[derive(Clone, Debug, Default)]
pub struct PlatformProcessResolver {
    #[cfg(target_os = "linux")]
    inner: LinuxProcessResolver,
    #[cfg(windows)]
    inner: WindowsProcessResolver,
}

impl PlatformProcessResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Синхронный поиск процесса (см. [`ProcessResolver::resolve`]).
    pub fn resolve(&self, socket: &LocalSocket) -> io::Result<ProcessInfo> {
        #[cfg(target_os = "linux")]
        {
            self.inner.resolve(socket)
        }
        #[cfg(windows)]
        {
            self.inner.resolve(socket)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            UnsupportedProcessResolver.resolve(socket)
        }
    }

    /// Асинхронный поиск без блокировки UI.
    pub async fn resolve_async(&self, socket: LocalSocket) -> io::Result<ProcessInfo> {
        let resolver: Arc<dyn ProcessResolver> = Arc::new(self.clone());
        resolve_process_async(resolver, socket).await
    }
}

impl ProcessResolver for PlatformProcessResolver {
    fn resolve(&self, socket: &LocalSocket) -> io::Result<ProcessInfo> {
        PlatformProcessResolver::resolve(self, socket)
    }
}

/// Резолвер процессов для текущей ОС (на неподдерживаемой ОС вернёт явную
/// ошибку `Unsupported` при вызове).
pub fn platform_process_resolver() -> PlatformProcessResolver {
    PlatformProcessResolver::new()
}

/// Приводит IPv4-mapped IPv6 (`::ffff:a.b.c.d`) к IPv4.
#[cfg(any(target_os = "linux", windows))]
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn endpoint_eq(left: SocketAddr, right: SocketAddr) -> bool {
    normalize_ip(left.ip()) == normalize_ip(right.ip()) && left.port() == right.port()
}

#[cfg(any(target_os = "linux", windows))]
fn is_wildcard_endpoint(addr: SocketAddr) -> bool {
    normalize_ip(addr.ip()).is_unspecified() && addr.port() == 0
}

/// Нормализованное описание строки таблицы сокетов для сопоставления.
#[cfg(any(target_os = "linux", windows))]
#[derive(Clone, Copy)]
pub(crate) struct RowCandidate {
    pub local: SocketAddr,
    /// `None` — удалённый конец не задан (прослушивание или несвязанный UDP).
    pub remote: Option<SocketAddr>,
    pub listening: bool,
    pub has_owner: bool,
}

/// Выбирает наиболее подходящую строку таблицы сокетов.
///
/// Строка с известным владельцем (inode/PID) важнее строки без владельца;
/// при равенстве предпочтение у точного совпадения локального и удалённого
/// адресов. Строки прослушивания TCP не считаются клиентским сокетом.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn choose_candidate<'a, T>(
    rows: impl IntoIterator<Item = &'a T>,
    query: &LocalSocket,
    candidate: impl Fn(&'a T) -> &'a RowCandidate,
) -> Option<&'a T> {
    let mut best: Option<(&'a T, u8)> = None;
    for row in rows {
        let view = candidate(row);
        let Some(score) = candidate_score(view, query) else {
            continue;
        };
        // Владелец важнее степени совпадения адресов, но внутри группы —
        // точное совпадение 5-tuple.
        let rank = ((view.has_owner as u8) << 4) | score;
        if best.is_none_or(|(_, best_rank)| rank > best_rank) {
            best = Some((row, rank));
        }
    }
    best.map(|(row, _)| row)
}

#[cfg(any(target_os = "linux", windows))]
fn candidate_score(row: &RowCandidate, query: &LocalSocket) -> Option<u8> {
    let local_exact = endpoint_eq(row.local, query.local);
    let local_wildcard = query.protocol == SocketProtocol::Udp
        && row.local.port() == query.local.port()
        && normalize_ip(row.local.ip()).is_unspecified();
    if !local_exact && !local_wildcard {
        return None;
    }
    let mut score = if local_exact { 2 } else { 0 };
    // Адрес прослушивания может быть wildcard (0.0.0.0 / ::); для клиентского
    // сокета он не задаёт конкретный удалённый адрес, поэтому не уточняем
    // сопоставление по нему.
    let remote = query.remote.filter(|addr| addr.port() != 0 && !normalize_ip(addr.ip()).is_unspecified());
    match remote {
        Some(remote) => {
            if row.remote.is_some_and(|row_remote| endpoint_eq(row_remote, remote)) {
                score += 2;
            } else if query.protocol == SocketProtocol::Udp && row.remote.is_none_or(is_wildcard_endpoint) {
                // UDP-сокет без connect(): удалённый адрес в таблице не задан.
            } else {
                return None;
            }
        }
        None => {
            if query.protocol == SocketProtocol::Tcp && row.listening {
                return None;
            }
        }
    }
    Some(score)
}

#[cfg(any(target_os = "linux", windows))]
pub(crate) fn socket_label(socket: &LocalSocket) -> String {
    match socket.remote {
        Some(remote) => format!("{} {} → {remote}", socket.protocol.label(), socket.local),
        None => format!("{} {}", socket.protocol.label(), socket.local),
    }
}
