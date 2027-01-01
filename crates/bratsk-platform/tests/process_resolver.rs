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
        for chunk in ip.octets().chunks_exact(4) {
            let bytes: [u8; 4] = chunk.try_into().unwrap();
            address.push_str(&format!("{:08X}", u32::from_ne_bytes(bytes)));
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
    use std::net::{TcpListener, TcpStream, UdpSocket};

    let resolver = LinuxProcessResolver::new();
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
