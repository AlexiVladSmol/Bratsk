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
//! короткоживущего соединения или неоднозначного UDP-сокета с равнозначными
//! владельцами, `PermissionDenied` при недостатке прав, `Unsupported` на
//! неподдерживаемой платформе или при недоступных таблицах, `InvalidData` при
//! некорректных данных/PID 0), а не выдуманный PID.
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
//!   поэтому UDP сопоставляется по локальному адресу и порту; при равенстве
//!   лучших кандидатов с разными владельцами принадлежность не предполагается.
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

/// Семейство адреса с учётом приведения IPv4-mapped IPv6 к IPv4.
#[cfg(any(target_os = "linux", windows))]
fn same_address_family(left: IpAddr, right: IpAddr) -> bool {
    matches!(
        (normalize_ip(left), normalize_ip(right)),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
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

/// Выбирает наиболее подходящую строку таблицы сокетов без проверки
/// владельцев (совместимая вспомогательная функция для сопоставления строк).
///
/// Строка с известным владельцем (inode/PID) важнее строки без владельца;
/// при равенстве предпочтение у точного совпадения локального и удалённого
/// адресов. Строки прослушивания TCP не считаются клиентским сокетом.
#[cfg(all(any(target_os = "linux", windows), test))]
pub(crate) fn choose_candidate<'a, T>(
    rows: impl IntoIterator<Item = &'a T>,
    query: &LocalSocket,
    candidate: impl Fn(&'a T) -> &'a RowCandidate,
) -> Option<&'a T> {
    choose_candidate_with_owner(rows, query, candidate, |_| 0).ok().flatten()
}

/// Выбирает наиболее подходящую строку таблицы сокетов и отклоняет
/// неоднозначный UDP-сокет, если лучший ранг делят кандидаты с разными
/// владельцами (`inode` на Linux, `pid` на Windows).
///
/// Строка с известным владельцем важнее строки без владельца; при равенстве
/// предпочтение у точного совпадения локального и удалённого адресов. Для
/// UDP при совпадении максимального ранга у разных владельцев принадлежность
/// не предполагается: возвращается явная ошибка неоднозначности.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn choose_candidate_with_owner<'a, T>(
    rows: impl IntoIterator<Item = &'a T>,
    query: &LocalSocket,
    candidate: impl Fn(&'a T) -> &'a RowCandidate,
    owner: impl Fn(&'a T) -> u64,
) -> io::Result<Option<&'a T>> {
    let mut best: Option<(&'a T, u8, u64)> = None;
    let mut ambiguous = false;
    for row in rows {
        let view = candidate(row);
        let Some(score) = candidate_score(view, query) else {
            continue;
        };
        // Владелец важнее степени совпадения адресов, но внутри группы —
        // точное совпадение 5-tuple.
        let rank = ((view.has_owner as u8) << 4) | score;
        let row_owner = owner(row);
        match best {
            None => best = Some((row, rank, row_owner)),
            Some((_, best_rank, _)) if rank > best_rank => {
                best = Some((row, rank, row_owner));
                ambiguous = false;
            }
            Some((_, best_rank, best_owner)) if rank == best_rank => {
                if query.protocol == SocketProtocol::Udp && view.has_owner && row_owner != best_owner {
                    ambiguous = true;
                }
            }
            Some(_) => {}
        }
    }
    if ambiguous {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "неоднозначный UDP-сокет {}: несколько процессов с одинаковым приоритетом владеют сокетом; принадлежность не предполагается",
                socket_label(query)
            ),
        ));
    }
    Ok(best.map(|(row, _, _)| row))
}

#[cfg(any(target_os = "linux", windows))]
fn candidate_score(row: &RowCandidate, query: &LocalSocket) -> Option<u8> {
    let local_exact = endpoint_eq(row.local, query.local);
    // UDP wildcard-сокет принимает трафик только своего семейства: IPv4-only
    // wildcard (0.0.0.0) не может владеть IPv6-запросом, а IPv6 wildcard (::)
    // может быть как v6only, так и dual-stack. Последнее нельзя определить по
    // таблице сокетов, поэтому IPv6 wildcard не сопоставляется с IPv4-запросом:
    // процесс не приписывается без достоверного подтверждения.
    let local_wildcard = query.protocol == SocketProtocol::Udp
        && row.local.port() == query.local.port()
        && normalize_ip(row.local.ip()).is_unspecified()
        && same_address_family(row.local.ip(), query.local.ip());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn local_socket_and_process_info_helpers() {
        let local = sa("127.0.0.1:40000");
        let remote = sa("127.0.0.1:18080");
        let tcp = LocalSocket::tcp(local, Some(remote));
        assert_eq!(tcp.protocol, SocketProtocol::Tcp);
        assert_eq!(tcp.local, local);
        assert_eq!(tcp.remote, Some(remote));

        let udp = LocalSocket::udp(local, None);
        assert_eq!(udp.protocol, SocketProtocol::Udp);
        assert_eq!(udp.local, local);
        assert_eq!(udp.remote, None);

        let explicit = LocalSocket::new(SocketProtocol::Udp, local, Some(remote));
        assert_eq!(explicit.protocol, SocketProtocol::Udp);
        assert_eq!(explicit.local, local);
        assert_eq!(explicit.remote, Some(remote));

        let info = ProcessInfo { pid: 4242, path: PathBuf::from("/usr/bin/firefox") };
        assert_eq!(info.name(), Some("firefox"));
        assert_eq!(info.executable(), Path::new("/usr/bin/firefox"));
        assert_eq!(ProcessInfo { pid: 1, path: PathBuf::from("/") }.name(), None);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn normalization_merges_only_ipv4_mapped_ipv6() {
        let v4: IpAddr = Ipv4Addr::new(192, 0, 2, 5).into();
        let mapped: IpAddr = "::ffff:192.0.2.5".parse().unwrap();
        let unspecified_v6: IpAddr = "::".parse().unwrap();
        assert_eq!(normalize_ip(mapped), v4);
        assert_eq!(normalize_ip(v4), v4);
        assert_eq!(normalize_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), IpAddr::V6(Ipv6Addr::LOCALHOST));

        let compatible: IpAddr = "::192.0.2.5".parse().unwrap();
        assert_eq!(normalize_ip(compatible), compatible);
        assert_eq!(normalize_ip(unspecified_v6), unspecified_v6);
        let mapped_zero: IpAddr = "::ffff:0.0.0.0".parse().unwrap();
        assert_ne!(normalize_ip(mapped_zero), unspecified_v6);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn endpoint_matching_handles_mapped_ipv6_and_ports() {
        assert!(endpoint_eq(sa("192.0.2.5:3128"), sa("[::ffff:192.0.2.5]:3128")));
        assert!(endpoint_eq(sa("[::ffff:192.0.2.5]:3128"), sa("192.0.2.5:3128")));
        assert!(!endpoint_eq(sa("192.0.2.5:3128"), sa("[::ffff:192.0.2.5]:3129")));
        assert!(!endpoint_eq(sa("127.0.0.1:3128"), sa("[::1]:3128")));
        assert!(!endpoint_eq(sa("192.0.2.5:3128"), sa("[::c000:205]:3128")));
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn wildcard_endpoint_requires_unspecified_address_and_zero_port() {
        assert!(is_wildcard_endpoint(sa("0.0.0.0:0")));
        assert!(is_wildcard_endpoint(sa("[::]:0")));
        assert!(is_wildcard_endpoint(sa("[::ffff:0.0.0.0]:0")));
        assert!(!is_wildcard_endpoint(sa("0.0.0.0:53")));
        assert!(!is_wildcard_endpoint(sa("[::]:53")));
        assert!(!is_wildcard_endpoint(sa("127.0.0.1:0")));
        assert!(!is_wildcard_endpoint(sa("[::1]:0")));
    }

    #[cfg(any(target_os = "linux", windows))]
    fn candidate(local: &str, remote: Option<&str>, listening: bool, has_owner: bool) -> RowCandidate {
        RowCandidate { local: sa(local), remote: remote.map(sa), listening, has_owner }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn tcp_listener_and_wrong_remote_are_rejected() {
        let listener = candidate("0.0.0.0:18080", None, true, true);
        let listener_query = LocalSocket::tcp(sa("0.0.0.0:18080"), None);
        assert!(choose_candidate([&listener], &listener_query, |row| row).is_none());

        let client_query = LocalSocket::tcp(sa("127.0.0.1:40000"), Some(sa("127.0.0.1:18080")));
        assert!(choose_candidate([&listener], &client_query, |row| row).is_none());

        let established = candidate("127.0.0.1:40000", Some("127.0.0.1:18080"), false, true);
        let wrong_remote = LocalSocket::tcp(sa("127.0.0.1:40000"), Some(sa("127.0.0.1:18081")));
        assert!(choose_candidate([&established], &wrong_remote, |row| row).is_none());
        assert!(choose_candidate([&established], &client_query, |row| row).is_some());

        let local_only = LocalSocket::new(SocketProtocol::Tcp, sa("127.0.0.1:40000"), None);
        assert!(choose_candidate([&established], &local_only, |row| row).is_some());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn owner_row_wins_over_more_exact_ownerless_row() {
        let ownerless = candidate("127.0.0.1:40000", Some("127.0.0.1:18080"), false, false);
        let owner = candidate("127.0.0.1:40000", Some("127.0.0.1:18080"), false, true);
        let query = LocalSocket::tcp(sa("127.0.0.1:40000"), Some(sa("127.0.0.1:18080")));
        let chosen = choose_candidate([&ownerless, &owner], &query, |row| row).unwrap();
        assert!(chosen.has_owner);

        let ownerless_exact = candidate("127.0.0.1:5355", None, false, false);
        let owner_wildcard = candidate("0.0.0.0:5355", None, false, true);
        let udp_query = LocalSocket::udp(sa("127.0.0.1:5355"), None);
        let chosen = choose_candidate([&ownerless_exact, &owner_wildcard], &udp_query, |row| row).unwrap();
        assert!(chosen.has_owner, "владелец важнее степени совпадения адресов");
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn udp_candidates_match_connected_and_wildcard_sockets() {
        let unconnected = candidate("127.0.0.1:5353", None, false, true);
        let connected = candidate("127.0.0.1:5353", Some("127.0.0.1:9000"), false, true);
        let query_connected = LocalSocket::udp(sa("127.0.0.1:5353"), Some(sa("127.0.0.1:9000")));
        let chosen = choose_candidate([&unconnected, &connected], &query_connected, |row| row).unwrap();
        assert_eq!(chosen.remote, Some(sa("127.0.0.1:9000")));

        let other_remote = LocalSocket::udp(sa("127.0.0.1:5353"), Some(sa("127.0.0.1:9001")));
        let chosen = choose_candidate([&unconnected, &connected], &other_remote, |row| row).unwrap();
        assert_eq!(chosen.remote, None);
        assert!(choose_candidate([&connected], &other_remote, |row| row).is_none());

        let wildcard = candidate("0.0.0.0:5353", None, false, true);
        let exact = candidate("127.0.0.1:5353", None, false, true);
        let query_local = LocalSocket::udp(sa("127.0.0.1:5353"), None);
        let chosen = choose_candidate([&wildcard, &exact], &query_local, |row| row).unwrap();
        assert_eq!(chosen.local, sa("127.0.0.1:5353"));

        let wildcard6 = candidate("[::]:5353", None, false, true);
        let query6 = LocalSocket::udp(sa("[::1]:5353"), None);
        assert!(choose_candidate([&wildcard6], &query6, |row| row).is_some());
        let query6_wrong_port = LocalSocket::udp(sa("[::1]:5354"), None);
        assert!(choose_candidate([&wildcard6], &query6_wrong_port, |row| row).is_none());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn udp_wildcard_matches_only_same_address_family() {
        let v4_wildcard = candidate("0.0.0.0:5353", None, false, true);
        let v6_wildcard = candidate("[::]:5353", None, false, true);
        let mapped_wildcard = candidate("[::ffff:0.0.0.0]:5353", None, false, true);
        let query4 = LocalSocket::udp(sa("127.0.0.1:5353"), None);
        let query6 = LocalSocket::udp(sa("[::1]:5353"), None);
        let query_mapped = LocalSocket::udp(sa("[::ffff:127.0.0.1]:5353"), None);

        assert!(choose_candidate([&v4_wildcard], &query4, |row| row).is_some());
        assert!(choose_candidate([&v4_wildcard], &query_mapped, |row| row).is_some());
        assert!(
            choose_candidate([&v4_wildcard], &query6, |row| row).is_none(),
            "IPv4 wildcard не может владеть IPv6-запросом"
        );

        assert!(choose_candidate([&v6_wildcard], &query6, |row| row).is_some());
        assert!(
            choose_candidate([&v6_wildcard], &query4, |row| row).is_none(),
            "IPv6 wildcard :: не приписывается IPv4-запросу из-за неоднозначности dual-stack"
        );
        assert!(
            choose_candidate([&v6_wildcard], &query_mapped, |row| row).is_none(),
            "IPv4-mapped IPv6 запрос относится к IPv4-семейству"
        );

        assert!(choose_candidate([&mapped_wildcard], &query4, |row| row).is_some());
        assert!(choose_candidate([&mapped_wildcard], &query6, |row| row).is_none());

        let query4_remote = LocalSocket::udp(sa("127.0.0.1:5353"), Some(sa("127.0.0.1:9000")));
        let query6_remote = LocalSocket::udp(sa("[::1]:5353"), Some(sa("[::1]:9000")));
        assert!(choose_candidate([&v4_wildcard], &query4_remote, |row| row).is_some());
        assert!(choose_candidate([&v4_wildcard], &query6_remote, |row| row).is_none());
        assert!(choose_candidate([&v6_wildcard], &query6_remote, |row| row).is_some());
        assert!(choose_candidate([&v6_wildcard], &query4_remote, |row| row).is_none());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn udp_dual_stack_rows_are_separated_by_family() {
        let v4_wildcard = candidate("0.0.0.0:5353", None, false, true);
        let v6_wildcard = candidate("[::]:5353", None, false, true);
        let query4 = LocalSocket::udp(sa("127.0.0.1:5353"), None);
        let query6 = LocalSocket::udp(sa("[::1]:5353"), None);

        let chosen4 = choose_candidate([&v6_wildcard, &v4_wildcard], &query4, |row| row).unwrap();
        assert_eq!(chosen4.local, sa("0.0.0.0:5353"));
        let chosen6 = choose_candidate([&v4_wildcard, &v6_wildcard], &query6, |row| row).unwrap();
        assert_eq!(chosen6.local, sa("[::]:5353"));

        let v4_exact_ownerless = candidate("127.0.0.1:5353", None, false, false);
        let chosen = choose_candidate([&v6_wildcard, &v4_exact_ownerless], &query4, |row| row).unwrap();
        assert_eq!(chosen.local, sa("127.0.0.1:5353"));
        assert!(!chosen.has_owner, "владелец чужого семейства не должен перехватывать запрос");

        let v6_exact_ownerless = candidate("[::1]:5353", None, false, false);
        let chosen = choose_candidate([&v4_wildcard, &v6_exact_ownerless], &query6, |row| row).unwrap();
        assert_eq!(chosen.local, sa("[::1]:5353"));
        assert!(!chosen.has_owner, "владелец чужого семейства не должен перехватывать запрос");
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn candidate_matching_normalizes_ipv4_mapped_ipv6() {
        let mapped_row = candidate("[::ffff:127.0.0.1]:40000", Some("[::ffff:127.0.0.1]:18080"), false, true);
        let query_v4 = LocalSocket::tcp(sa("127.0.0.1:40000"), Some(sa("127.0.0.1:18080")));
        assert!(choose_candidate([&mapped_row], &query_v4, |row| row).is_some());

        let v4_row = candidate("127.0.0.1:40000", Some("127.0.0.1:18080"), false, true);
        let query_mapped =
            LocalSocket::tcp(sa("[::ffff:127.0.0.1]:40000"), Some(sa("[::ffff:127.0.0.1]:18080")));
        assert!(choose_candidate([&v4_row], &query_mapped, |row| row).is_some());
    }

    #[cfg(any(target_os = "linux", windows))]
    fn owned_candidate(
        local: &str,
        remote: Option<&str>,
        listening: bool,
        has_owner: bool,
        owner: u64,
    ) -> (RowCandidate, u64) {
        (candidate(local, remote, listening, has_owner), owner)
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn udp_equal_rank_with_different_owners_is_rejected_as_ambiguous() {
        let first = owned_candidate("127.0.0.1:5353", None, false, true, 101);
        let second = owned_candidate("127.0.0.1:5353", None, false, true, 202);
        let query = LocalSocket::udp(sa("127.0.0.1:5353"), None);
        for rows in [[&first, &second], [&second, &first]] {
            let error = choose_candidate_with_owner(rows, &query, |row| &row.0, |row| row.1)
                .err()
                .expect("ничья разных владельцев UDP должна быть явной ошибкой");
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            let message = error.to_string();
            assert!(message.contains("неоднозначный UDP-сокет"), "сообщение: {message}");
            assert!(message.contains("127.0.0.1:5353"), "сообщение: {message}");
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn udp_equal_rank_with_same_owner_is_accepted() {
        let first = owned_candidate("127.0.0.1:5354", None, false, true, 303);
        let second = owned_candidate("127.0.0.1:5354", Some("127.0.0.1:9000"), false, true, 303);
        let query = LocalSocket::udp(sa("127.0.0.1:5354"), None);
        let chosen = choose_candidate_with_owner([&first, &second], &query, |row| &row.0, |row| row.1)
            .unwrap()
            .expect("одинаковый владелец не должен считаться неоднозначностью");
        assert_eq!(chosen.1, 303);
        assert_eq!(chosen.0.remote, None);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn udp_ambiguity_is_cleared_by_better_ranked_candidate() {
        let lower_1 = owned_candidate("127.0.0.1:5355", None, false, true, 10);
        let lower_2 = owned_candidate("127.0.0.1:5355", None, false, true, 20);
        let best = owned_candidate("127.0.0.1:5355", Some("127.0.0.1:9000"), false, true, 30);
        let query = LocalSocket::udp(sa("127.0.0.1:5355"), Some(sa("127.0.0.1:9000")));
        for rows in [[&lower_1, &lower_2, &best], [&lower_1, &best, &lower_2], [&best, &lower_1, &lower_2]] {
            let chosen = choose_candidate_with_owner(rows, &query, |row| &row.0, |row| row.1)
                .unwrap()
                .expect("лучший кандидат должен выбираться без ошибки");
            assert_eq!(chosen.1, 30);
            assert_eq!(chosen.0.remote, Some(sa("127.0.0.1:9000")));
        }
    }
}
