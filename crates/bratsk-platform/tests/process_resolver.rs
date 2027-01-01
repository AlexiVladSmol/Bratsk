//! Issue #82: публичный контракт `ProcessResolver`, явные ошибки и отсутствие
//! блокировки асинхронного/UI-потока.
//!
//! Сценарии с реальными таблицами ОС синтетические: на Linux используется
//! временный procfs-корень, а блокирующий резолвер управляется из отдельной
//! задачи Tokio.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bratsk_platform::{
    platform_process_resolver, resolve_process_async, LocalSocket, PlatformProcessResolver, ProcessInfo,
    ProcessResolver, SocketProtocol, UnsupportedProcessResolver,
};

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn tcp_socket() -> LocalSocket {
    LocalSocket::tcp(sa("127.0.0.1:40000"), Some(sa("127.0.0.1:18080")))
}

struct GateResolver {
    entered: AtomicBool,
    released: AtomicBool,
}

impl GateResolver {
    fn new() -> Self {
        Self { entered: AtomicBool::new(false), released: AtomicBool::new(false) }
    }
}

impl ProcessResolver for GateResolver {
    fn resolve(&self, _socket: &LocalSocket) -> io::Result<ProcessInfo> {
        self.entered.store(true, Ordering::SeqCst);
        let start = Instant::now();
        while !self.released.load(Ordering::SeqCst) {
            if start.elapsed() >= Duration::from_secs(2) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "блокирующий резолвер не был отпущен конкурентной задачей",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(ProcessInfo { pid: 4242, path: PathBuf::from("/usr/bin/ui-client") })
    }
}

#[test]
fn unsupported_resolver_returns_unsupported() {
    let resolver = UnsupportedProcessResolver;
    let socket = tcp_socket();
    let results = [
        resolver.resolve(&socket),
        resolver.resolve_tcp(sa("127.0.0.1:40000"), None),
        resolver.resolve_udp(sa("127.0.0.1:5353"), None),
        resolver.resolve_local(SocketProtocol::Tcp, sa("127.0.0.1:40000")),
    ];
    for result in results {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(!error.to_string().is_empty());
    }
}

#[tokio::test]
async fn unsupported_resolver_returns_unsupported_async() {
    let socket = tcp_socket();
    let resolver: Arc<dyn ProcessResolver> = Arc::new(UnsupportedProcessResolver);
    let error = resolve_process_async(resolver.clone(), socket).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = resolver.resolve_async(socket).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}

#[tokio::test(flavor = "current_thread")]
async fn resolve_async_moves_blocking_work_off_runtime_thread() {
    let resolver = Arc::new(GateResolver::new());
    let worker = resolver.clone();
    let release = tokio::spawn(async move {
        while !worker.entered.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        worker.released.store(true, Ordering::SeqCst);
    });

    let result = tokio::time::timeout(Duration::from_secs(5), resolver.clone().resolve_async(tcp_socket()))
        .await
        .expect("resolve_async не завершился вовремя")
        .expect("резолвер должен быть разблокирован задачей рантайма");
    release.await.unwrap();
    assert_eq!(result.pid, 4242);
    assert_eq!(result.executable(), Path::new("/usr/bin/ui-client"));
    assert!(resolver.entered.load(Ordering::SeqCst));
    assert!(resolver.released.load(Ordering::SeqCst));

    let dynamic: Arc<dyn ProcessResolver> = resolver.clone();
    let again = resolve_process_async(dynamic, tcp_socket()).await.unwrap();
    assert_eq!(again.pid, 4242);
}

#[test]
fn platform_resolver_returns_explicit_error_for_unknown_socket() {
    let resolver = PlatformProcessResolver::new();
    let error = resolver.resolve(&tcp_socket()).expect_err("неизвестный сокет должен вернуть ошибку");
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
        ),
        "неожиданный вид ошибки: {error}"
    );
    assert!(!error.to_string().is_empty());

    let via_factory = platform_process_resolver();
    let udp = LocalSocket::udp(sa("127.0.0.1:1"), None);
    let error = via_factory.resolve(&udp).expect_err("неизвестный UDP-сокет должен вернуть ошибку");
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
        ),
        "неожиданный вид ошибки: {error}"
    );

    let error = bratsk_platform::process_resolver()
        .resolve(&LocalSocket::tcp(sa("127.0.0.1:1"), Some(sa("127.0.0.1:2"))))
        .expect_err("фабричный резолвер должен вернуть ошибку");
    assert!(matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    ));
}

#[tokio::test]
async fn platform_resolver_async_returns_explicit_error_for_unknown_socket() {
    let resolver = PlatformProcessResolver::new();
    let error = resolver
        .resolve_async(LocalSocket::tcp(sa("127.0.0.1:1"), Some(sa("127.0.0.1:2"))))
        .await
        .expect_err("неизвестный сокет должен вернуть ошибку");
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
        ),
        "неожиданный вид ошибки: {error}"
    );
}

fn assert_send<T: Send>() {}
fn assert_send_sync<T: Send + Sync>() {}
fn assert_process_resolver<T: ProcessResolver>() {}

#[test]
fn resolver_public_contract_types_and_traits() {
    assert_send_sync::<PlatformProcessResolver>();
    assert_send_sync::<UnsupportedProcessResolver>();
    assert_send_sync::<Arc<dyn ProcessResolver>>();
    assert_send::<bratsk_platform::process_resolver::ProcessFuture>();
    assert_process_resolver::<PlatformProcessResolver>();
    assert_process_resolver::<UnsupportedProcessResolver>();
}

#[cfg(target_os = "linux")]
const PROC_HEADER: &str =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

#[cfg(target_os = "linux")]
fn proc_v4(ip: std::net::Ipv4Addr, port: u16) -> String {
    format!("{:08X}:{port:04X}", u32::from_ne_bytes(ip.octets()))
}

#[cfg(target_os = "linux")]
fn proc_v6(ip: std::net::Ipv6Addr, port: u16) -> String {
    let mut address = String::with_capacity(32);
    for chunk in ip.octets().as_chunks::<4>().0 {
        address.push_str(&format!("{:08X}", u32::from_ne_bytes(*chunk)));
    }
    format!("{address}:{port:04X}")
}

#[cfg(target_os = "linux")]
fn proc_row(sl: usize, local: &str, remote: &str, state: &str, uid: u32, inode: u64) -> String {
    format!(
        "{sl:4}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {uid} 0 {inode} 1 0 0 0 0\n"
    )
}

#[cfg(target_os = "linux")]
fn proc_add_holder(root: &Path, pid: u32, inode: u64, exe: Option<&str>) {
    use std::fs;
    use std::os::unix::fs::symlink;
    let dir = root.join(pid.to_string());
    fs::create_dir_all(dir.join("fd")).unwrap();
    symlink(format!("socket:[{inode}]"), dir.join("fd").join("7")).unwrap();
    if let Some(exe) = exe {
        symlink(exe, dir.join("exe")).unwrap();
    }
}

#[cfg(any(target_os = "linux", windows))]
fn assert_resolves_current_process_sockets(resolver: &impl ProcessResolver) {
    use std::net::{TcpListener, TcpStream, UdpSocket};

    let pid = std::process::id();
    let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(server_addr).unwrap();
    let (_accepted, _) = listener.accept().unwrap();
    let info = resolver.resolve_tcp(client.local_addr().unwrap(), Some(server_addr)).unwrap();
    assert_eq!(info.pid, pid);
    assert_eq!(std::fs::canonicalize(info.executable()).unwrap(), exe);

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let info = resolver.resolve_udp(udp.local_addr().unwrap(), None).unwrap();
    assert_eq!(info.pid, pid);
    assert_eq!(std::fs::canonicalize(info.executable()).unwrap(), exe);
}

#[cfg(target_os = "linux")]
fn fake_linux_proc(pid: u32, inode: u64, exe: &str) -> tempfile::TempDir {
    use std::fs;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::{symlink, MetadataExt};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("net")).unwrap();
    let uid = fs::metadata(root).unwrap().uid();
    let ip = u32::from_ne_bytes(Ipv4Addr::new(127, 0, 0, 1).octets());
    let table = format!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: {ip:08X}:{local_port:04X} {ip:08X}:{remote_port:04X} 01 00000000:00000000 00:00000000 00000000 {uid} 0 {inode} 1 0 0 0 0\n",
        local_port = 40000u16,
        remote_port = 18080u16,
    );
    fs::write(root.join("net").join("tcp"), table).unwrap();
    let pid_dir = root.join(pid.to_string());
    fs::create_dir_all(pid_dir.join("fd")).unwrap();
    symlink(format!("socket:[{inode}]"), pid_dir.join("fd").join("7")).unwrap();
    symlink(exe, pid_dir.join("exe")).unwrap();
    dir
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_resolver_with_proc_root_resolves_sync_and_async() {
    use bratsk_platform::LinuxProcessResolver;

    let dir = fake_linux_proc(3210, 54321, "/usr/bin/fake-client");
    let resolver = LinuxProcessResolver::with_proc_root(dir.path());
    let socket = tcp_socket();
    let expected = ProcessInfo { pid: 3210, path: PathBuf::from("/usr/bin/fake-client") };
    assert_eq!(resolver.resolve(&socket).unwrap(), expected);
    assert_eq!(resolver.resolve_async(socket).await.unwrap(), expected);

    let dynamic: Arc<dyn ProcessResolver> = Arc::new(resolver);
    assert_eq!(resolve_process_async(dynamic.clone(), socket).await.unwrap(), expected);

    let missing_tcp = LocalSocket::tcp(sa("127.0.0.1:40001"), Some(sa("127.0.0.1:18080")));
    assert_eq!(dynamic.resolve(&missing_tcp).unwrap_err().kind(), io::ErrorKind::NotFound);

    let unsupported_udp = LocalSocket::udp(sa("127.0.0.1:5353"), None);
    assert_eq!(dynamic.resolve(&unsupported_udp).unwrap_err().kind(), io::ErrorKind::Unsupported);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_resolver_udp_wildcard_respects_family_and_dual_stack_ambiguity() {
    use bratsk_platform::LinuxProcessResolver;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::{symlink, MetadataExt};

    fn v4(ip: Ipv4Addr, port: u16) -> String {
        format!("{:08X}:{port:04X}", u32::from_ne_bytes(ip.octets()))
    }

    fn v6(ip: Ipv6Addr, port: u16) -> String {
        let mut address = String::with_capacity(32);
        let octets = ip.octets();
        for chunk in octets.as_chunks::<4>().0 {
            address.push_str(&format!("{:08X}", u32::from_ne_bytes(*chunk)));
        }
        format!("{address}:{port:04X}")
    }

    fn row(sl: usize, local: &str, remote: &str, uid: u32, inode: u64) -> String {
        format!(
            "{sl:4}: {local} {remote} 07 00000000:00000000 00:00000000 00000000 {uid:5} 0 {inode} 1 0 0 0 0\n"
        )
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("net")).unwrap();
    let uid = fs::metadata(root).unwrap().uid();
    let header =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    fs::write(
        root.join("net").join("udp"),
        format!(
            "{header}{}{}",
            row(0, &v4(Ipv4Addr::UNSPECIFIED, 5353), &v4(Ipv4Addr::UNSPECIFIED, 0), uid, 20001),
            row(1, &v4(Ipv4Addr::UNSPECIFIED, 5354), &v4(Ipv4Addr::UNSPECIFIED, 0), uid, 20002),
        ),
    )
    .unwrap();
    fs::write(
        root.join("net").join("udp6"),
        format!(
            "{header}{}{}",
            row(0, &v6(Ipv6Addr::UNSPECIFIED, 5353), &v6(Ipv6Addr::UNSPECIFIED, 0), uid, 20003),
            row(1, &v6(Ipv6Addr::UNSPECIFIED, 5355), &v6(Ipv6Addr::UNSPECIFIED, 0), uid, 20004),
        ),
    )
    .unwrap();
    for (pid, inode, exe) in [
        (4101u32, 20001u64, "/usr/bin/udp4-dual"),
        (4102, 20002, "/usr/bin/udp4-only"),
        (4103, 20003, "/usr/bin/udp6-dual"),
        (4104, 20004, "/usr/bin/udp6-only"),
    ] {
        let pid_dir = root.join(pid.to_string());
        fs::create_dir_all(pid_dir.join("fd")).unwrap();
        symlink(format!("socket:[{inode}]"), pid_dir.join("fd").join("7")).unwrap();
        symlink(exe, pid_dir.join("exe")).unwrap();
    }

    let resolver = LinuxProcessResolver::with_proc_root(root);
    let v4_dual = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 5353);
    let v6_dual = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 5353);
    let mapped_dual = SocketAddr::new("::ffff:127.0.0.1".parse::<std::net::IpAddr>().unwrap(), 5353);
    assert_eq!(resolver.resolve_udp(v4_dual, None).unwrap().pid, 4101);
    assert_eq!(resolver.resolve_udp(v6_dual, None).unwrap().pid, 4103);
    assert_eq!(resolver.resolve_udp(mapped_dual, None).unwrap().pid, 4101);

    let v4_only = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 5354);
    assert_eq!(resolver.resolve_udp(v4_only, None).unwrap().pid, 4102);
    let v6_on_v4_only = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 5354);
    assert_eq!(resolver.resolve_udp(v6_on_v4_only, None).unwrap_err().kind(), io::ErrorKind::NotFound);

    let v4_on_v6_only = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 5355);
    assert_eq!(
        resolver.resolve_udp(v4_on_v6_only, None).unwrap_err().kind(),
        io::ErrorKind::NotFound,
        "IPv6 wildcard :: не приписывается IPv4-запросу при неопределённости dual-stack"
    );
    let v6_only = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 5355);
    assert_eq!(resolver.resolve_udp(v6_only, None).unwrap().pid, 4104);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_resolver_finds_current_process_for_real_tcp_and_udp_sockets() {
    use bratsk_platform::LinuxProcessResolver;

    assert_resolves_current_process_sockets(&LinuxProcessResolver::new());
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn platform_resolver_finds_current_process_for_real_tcp_and_udp_sockets() {
    assert_resolves_current_process_sockets(&platform_process_resolver());
}

#[cfg(windows)]
#[test]
fn windows_resolver_finds_current_process_for_real_tcp_and_udp_sockets() {
    use bratsk_platform::WindowsProcessResolver;

    assert_resolves_current_process_sockets(&WindowsProcessResolver::new());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_resolver_reports_ambiguous_udp_equal_rank_owners() {
    use bratsk_platform::LinuxProcessResolver;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("net")).unwrap();
    let uid = fs::metadata(root).unwrap().uid();
    let local = proc_v4(Ipv4Addr::new(127, 0, 0, 1), 5353);
    let remote = proc_v4(Ipv4Addr::UNSPECIFIED, 0);
    fs::write(
        root.join("net").join("udp"),
        format!(
            "{PROC_HEADER}{}{}",
            proc_row(0, &local, &remote, "07", uid, 24001),
            proc_row(1, &local, &remote, "07", uid, 24002)
        ),
    )
    .unwrap();
    proc_add_holder(root, 8101, 24001, Some("/usr/bin/udp-a"));
    proc_add_holder(root, 8102, 24002, Some("/usr/bin/udp-b"));
    let resolver = LinuxProcessResolver::with_proc_root(root);
    let error = resolver
        .resolve_udp(sa("127.0.0.1:5353"), None)
        .expect_err("равный ранг UDP с разными inode должен быть неоднозначным");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("неоднозначный UDP-сокет"), "сообщение: {error}");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_resolver_continues_after_holder_pid_vanishes() {
    use bratsk_platform::LinuxProcessResolver;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("net")).unwrap();
    let uid = fs::metadata(root).unwrap().uid();
    let local = proc_v4(Ipv4Addr::new(127, 0, 0, 1), 40040);
    let remote = proc_v4(Ipv4Addr::new(127, 0, 0, 1), 18080);
    fs::write(
        root.join("net").join("tcp"),
        format!("{PROC_HEADER}{}", proc_row(0, &local, &remote, "01", uid, 25001)),
    )
    .unwrap();
    // Первый PID исчез между чтением fd и exe: остаётся только fd-ссылка.
    proc_add_holder(root, 100, 25001, None);
    proc_add_holder(root, 200, 25001, Some("/usr/bin/survivor"));
    let resolver = LinuxProcessResolver::with_proc_root(root);
    let socket = LocalSocket::tcp(sa("127.0.0.1:40040"), Some(sa("127.0.0.1:18080")));
    let info = resolver.resolve(&socket).unwrap();
    assert_eq!(info.pid, 200);
    assert_eq!(info.executable(), Path::new("/usr/bin/survivor"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_resolver_keeps_readable_table_when_other_table_is_denied() {
    use bratsk_platform::LinuxProcessResolver;
    use std::fs;
    use std::net::Ipv6Addr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("net")).unwrap();
    let uid = fs::metadata(root).unwrap().uid();
    if uid == 0 {
        return;
    }
    let tcp = root.join("net").join("tcp");
    let tcp6 = root.join("net").join("tcp6");
    let local6 = proc_v6(Ipv6Addr::LOCALHOST, 40050);
    let remote6 = proc_v6(Ipv6Addr::LOCALHOST, 18080);
    fs::write(&tcp, PROC_HEADER).unwrap();
    fs::write(&tcp6, format!("{PROC_HEADER}{}", proc_row(0, &local6, &remote6, "01", uid, 26001))).unwrap();
    proc_add_holder(root, 8201, 26001, Some("/usr/bin/v6-survivor"));
    fs::set_permissions(&tcp, fs::Permissions::from_mode(0o000)).unwrap();
    let resolver = LinuxProcessResolver::with_proc_root(root);
    let result = resolver.resolve_tcp(sa("[::1]:40050"), Some(sa("[::1]:18080")));
    fs::set_permissions(&tcp, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(result.unwrap().pid, 8201);

    // Если совпадения в доступной таблице нет, запрет на другую таблицу
    // сохраняется как PermissionDenied, а не превращается в NotFound.
    fs::write(&tcp6, PROC_HEADER).unwrap();
    fs::set_permissions(&tcp, fs::Permissions::from_mode(0o000)).unwrap();
    let result = resolver.resolve_tcp(sa("[::1]:40051"), Some(sa("[::1]:18080")));
    fs::set_permissions(&tcp, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
}
