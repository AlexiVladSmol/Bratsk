use std::ffi::OsStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{
    choose_candidate_with_owner, is_wildcard_endpoint, resolve_process_async, socket_label, LocalSocket,
    ProcessInfo, ProcessResolver, RowCandidate, SocketProtocol,
};

/// Linux: определение процесса по таблицам `/proc/net/*` и inode сокета.
#[derive(Clone, Debug)]
pub struct LinuxProcessResolver {
    proc_root: PathBuf,
}

impl LinuxProcessResolver {
    pub fn new() -> Self {
        Self { proc_root: PathBuf::from("/proc") }
    }

    /// Резолвер с альтернативным корнем procfs, повторяющим структуру
    /// `/proc` (для диагностики и тестов).
    pub fn with_proc_root(proc_root: impl Into<PathBuf>) -> Self {
        Self { proc_root: proc_root.into() }
    }

    pub fn resolve(&self, socket: &LocalSocket) -> io::Result<ProcessInfo> {
        resolve_linux(&self.proc_root, socket)
    }

    /// Асинхронный поиск без блокировки потока UI/рантайма.
    pub async fn resolve_async(&self, socket: LocalSocket) -> io::Result<ProcessInfo> {
        let resolver: Arc<dyn ProcessResolver> = Arc::new(self.clone());
        resolve_process_async(resolver, socket).await
    }
}

impl Default for LinuxProcessResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResolver for LinuxProcessResolver {
    fn resolve(&self, socket: &LocalSocket) -> io::Result<ProcessInfo> {
        LinuxProcessResolver::resolve(self, socket)
    }
}

#[derive(Clone, Copy)]
struct SocketRow {
    candidate: RowCandidate,
    inode: u64,
    uid: u32,
}

fn resolve_linux(proc_root: &Path, socket: &LocalSocket) -> io::Result<ProcessInfo> {
    let scan = read_proc_tables(proc_root, socket.protocol);
    let Some(row) =
        choose_candidate_with_owner(scan.rows.iter(), socket, |row| &row.candidate, |row| row.inode)?
    else {
        return Err(scan.no_candidate_error(proc_root, socket));
    };
    if row.inode == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "сокет {} не связан с процессом: inode 0 (соединение уже закрыто?)",
                socket_label(socket)
            ),
        ));
    }
    find_process(proc_root, row, socket)
}

struct ProcTableScan {
    rows: Vec<SocketRow>,
    readable: usize,
    permission_denied: Option<String>,
    errors: Vec<String>,
}

impl ProcTableScan {
    fn no_candidate_error(&self, proc_root: &Path, socket: &LocalSocket) -> io::Error {
        if let Some(message) = &self.permission_denied {
            return io::Error::new(io::ErrorKind::PermissionDenied, message.clone());
        }
        if let Some(error) = self.errors.first() {
            return io::Error::other(format!("чтение таблицы сокетов: {error}"));
        }
        if self.readable == 0 {
            return io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "таблицы сокетов {} не найдены в {} (procfs недоступен?)",
                    socket.protocol.label(),
                    proc_root.join("net").display()
                ),
            );
        }
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "сокет {} не найден в таблице {} (соединение закрыто или короткоживущее?)",
                socket_label(socket),
                socket.protocol.label()
            ),
        )
    }
}

fn read_proc_tables(proc_root: &Path, protocol: SocketProtocol) -> ProcTableScan {
    let files: [(&str, bool); 2] = match protocol {
        SocketProtocol::Tcp => [("tcp", false), ("tcp6", true)],
        SocketProtocol::Udp => [("udp", false), ("udp6", true)],
    };
    let net_dir = proc_root.join("net");
    let mut scan =
        ProcTableScan { rows: Vec::new(), readable: 0, permission_denied: None, errors: Vec::new() };
    for (name, v6) in files {
        let path = net_dir.join(name);
        match fs::read_to_string(&path) {
            Ok(text) => {
                scan.readable += 1;
                parse_proc_socket_table(&text, v6, protocol, &mut scan.rows);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                if scan.permission_denied.is_none() {
                    scan.permission_denied = Some(format!("чтение {}: {error}", path.display()));
                }
            }
            Err(error) => scan.errors.push(format!("{}: {error}", path.display())),
        }
    }
    scan
}

fn parse_proc_socket_table(text: &str, v6: bool, protocol: SocketProtocol, out: &mut Vec<SocketRow>) {
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(slot) = fields[0].strip_suffix(':') else {
            continue;
        };
        if slot.is_empty() || !slot.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Some(local) = parse_proc_addr(fields[1], v6) else {
            continue;
        };
        let Some(remote) = parse_proc_addr(fields[2], v6) else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(fields[3], 16) else {
            continue;
        };
        let Ok(uid) = fields[7].parse::<u32>() else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        let listening = protocol == SocketProtocol::Tcp && state == 0x0A;
        let remote = if is_wildcard_endpoint(remote) { None } else { Some(remote) };
        out.push(SocketRow {
            candidate: RowCandidate { local, remote, listening, has_owner: inode != 0 },
            inode,
            uid,
        });
    }
}

fn parse_proc_addr(text: &str, v6: bool) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if v6 {
        if address.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for (index, chunk) in address.as_bytes().as_chunks::<8>().0.iter().enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            // /proc/net/* печатает каждый 32-битный блок в порядке байт хоста.
            octets[index * 4..index * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        if address.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(address, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes()))
    };
    Some(SocketAddr::new(ip, port))
}

fn find_process(proc_root: &Path, row: &SocketRow, socket: &LocalSocket) -> io::Result<ProcessInfo> {
    let euid = current_euid();
    let other_owner = euid != 0 && row.uid != euid;
    let mut deny_owner = other_owner;
    let entries = fs::read_dir(proc_root).map_err(|error| {
        io::Error::new(
            if error.kind() == io::ErrorKind::PermissionDenied {
                io::ErrorKind::PermissionDenied
            } else {
                error.kind()
            },
            format!("чтение {}: {error}", proc_root.display()),
        )
    })?;
    let mut pids = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                deny_owner = true;
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io::Error::other(format!("чтение {}: {error}", proc_root.display())));
            }
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(pid) = valid_pid(name) else {
            continue;
        };
        pids.push(pid);
    }
    pids.sort_unstable();
    for pid in pids {
        let pid_dir = proc_root.join(pid.to_string());
        let meta = match fs::metadata(&pid_dir) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                deny_owner = true;
                continue;
            }
            Err(_) => continue,
        };
        if euid != 0 && meta.uid() != euid {
            // Чужие процессы недоступны без прав; это не ошибка, если сокет
            // принадлежит нашему uid.
            continue;
        }
        let fd_dir = pid_dir.join("fd");
        let fds = match fs::read_dir(&fd_dir) {
            Ok(fds) => fds,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                if meta.uid() == row.uid {
                    deny_owner = true;
                }
                continue;
            }
            Err(_) => continue,
        };
        for fd in fds {
            let fd = match fd {
                Ok(fd) => fd,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    if meta.uid() == row.uid {
                        deny_owner = true;
                    }
                    continue;
                }
                Err(_) => continue,
            };
            let target = match fs::read_link(fd.path()) {
                Ok(target) => target,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    if meta.uid() == row.uid {
                        deny_owner = true;
                    }
                    continue;
                }
                Err(_) => continue,
            };
            if socket_inode(target.as_os_str()) != Some(row.inode) {
                continue;
            }
            let exe = pid_dir.join("exe");
            let path = match fs::read_link(&exe) {
                Ok(path) => path,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("нет прав на чтение {} (PID {pid}): {error}", exe.display()),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(io::Error::other(format!("чтение {}: {error}", exe.display())));
                }
            };
            return Ok(ProcessInfo { pid, path });
        }
    }
    if deny_owner {
        let detail = if other_owner {
            format!("сокет принадлежит uid {}, текущий uid {euid}", row.uid)
        } else {
            "нет прав на чтение /proc/<pid>/fd".to_owned()
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("недостаточно прав для определения процесса сокета {}: {detail}", socket_label(socket)),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "процесс для сокета {} (inode {}) не найден: соединение короткоживущее или процесс уже завершился",
            socket_label(socket),
            row.inode
        ),
    ))
}

fn valid_pid(name: &str) -> Option<u32> {
    let pid: u32 = name.parse().ok()?;
    // Linux pid_t — знаковый 32-битный; pid_max может доходить до 4 194 304.
    // Не ограничиваем PID 16 битами, но отбрасываем 0 и значения выше i32::MAX.
    (pid > 0 && pid <= i32::MAX as u32).then_some(pid)
}

fn socket_inode(target: &OsStr) -> Option<u64> {
    let inner = target.as_bytes().strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    std::str::from_utf8(inner).ok()?.parse::<u64>().ok()
}

fn current_euid() -> u32 {
    // SAFETY: geteuid() не имеет предусловий, не разыменовывает память и
    // только возвращает эффективный идентификатор пользователя.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_resolver::ProcessResolver;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    const HEADER: &str =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    const TAIL: &str = "00000000:00000000 00:00000000 00000000";

    struct FakeProc {
        dir: TempDir,
        uid: u32,
    }

    impl FakeProc {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("net")).unwrap();
            let uid = fs::metadata(dir.path()).unwrap().uid();
            Self { dir, uid }
        }

        fn root(&self) -> &Path {
            self.dir.path()
        }

        fn write_table(&self, name: &str, text: &str) {
            fs::write(self.root().join("net").join(name), text).unwrap();
        }

        fn resolver(&self) -> LinuxProcessResolver {
            LinuxProcessResolver::with_proc_root(self.root())
        }

        fn add_named_process(&self, name: &str, inode: u64, exe: &str) -> PathBuf {
            let dir = self.root().join(name);
            fs::create_dir_all(dir.join("fd")).unwrap();
            symlink(format!("socket:[{inode}]"), dir.join("fd").join("7")).unwrap();
            symlink(exe, dir.join("exe")).unwrap();
            dir
        }

        fn add_process(&self, pid: u32, inode: u64, exe: &str) -> PathBuf {
            self.add_named_process(&pid.to_string(), inode, exe)
        }

        fn add_fd_only(&self, pid: u32, inode: u64) -> PathBuf {
            let dir = self.root().join(pid.to_string());
            fs::create_dir_all(dir.join("fd")).unwrap();
            symlink(format!("socket:[{inode}]"), dir.join("fd").join("7")).unwrap();
            dir
        }
    }

    fn v4(ip: &str, port: u16) -> String {
        let ip: Ipv4Addr = ip.parse().unwrap();
        format!("{:08X}:{port:04X}", u32::from_ne_bytes(ip.octets()))
    }

    fn v6(ip: &str, port: u16) -> String {
        let ip: Ipv6Addr = ip.parse().unwrap();
        let mut address = String::with_capacity(32);
        let octets = ip.octets();
        for chunk in octets.as_chunks::<4>().0 {
            address.push_str(&format!("{:08X}", u32::from_ne_bytes(*chunk)));
        }
        format!("{address}:{port:04X}")
    }

    fn table_row(sl: usize, local: &str, remote: &str, state: &str, uid: u32, inode: u64) -> String {
        format!("{sl:4}: {local} {remote} {state} {TAIL} {uid:5} 0 {inode} 1 0 0 0 0\n",)
    }

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn tcp(local: &str, remote: &str) -> LocalSocket {
        LocalSocket::tcp(sa(local), Some(sa(remote)))
    }

    fn assert_kind(result: io::Result<ProcessInfo>, expected: io::ErrorKind) -> io::Error {
        let error = result.expect_err("ожидалась ошибка резолвера");
        assert_eq!(error.kind(), expected, "неожиданная ошибка: {error}");
        error
    }

    #[test]
    fn resolves_ipv4_tcp_client() {
        let proc = FakeProc::new();
        let local = v4("127.0.0.1", 40000);
        let remote = v4("127.0.0.1", 18080);
        proc.write_table("tcp", &format!("{HEADER}{}", table_row(0, &local, &remote, "01", proc.uid, 12345)));
        proc.add_process(2222, 12345, "/usr/bin/client");
        let resolver = proc.resolver();
        let expected = ProcessInfo { pid: 2222, path: PathBuf::from("/usr/bin/client") };
        assert_eq!(resolver.resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")).unwrap(), expected);
        assert_eq!(
            resolver.resolve_tcp(sa("127.0.0.1:40000"), Some(sa("127.0.0.1:18080"))).unwrap(),
            expected
        );
        assert_eq!(resolver.resolve_local(SocketProtocol::Tcp, sa("127.0.0.1:40000")).unwrap(), expected);
    }

    #[test]
    fn resolves_ipv6_tcp_client() {
        let proc = FakeProc::new();
        let local = v6("::1", 40001);
        let remote = v6("::1", 18080);
        proc.write_table(
            "tcp6",
            &format!("{HEADER}{}", table_row(0, &local, &remote, "01", proc.uid, 12346)),
        );
        proc.add_process(2223, 12346, "/opt/app/client6");
        assert_eq!(
            proc.resolver().resolve(&tcp("[::1]:40001", "[::1]:18080")).unwrap(),
            ProcessInfo { pid: 2223, path: PathBuf::from("/opt/app/client6") }
        );
    }

    #[test]
    fn matches_ipv4_mapped_ipv6_addresses() {
        let proc = FakeProc::new();
        let mapped_local = v6("::ffff:127.0.0.1", 40002);
        let mapped_remote = v6("::ffff:127.0.0.1", 18080);
        proc.write_table(
            "tcp6",
            &format!("{HEADER}{}", table_row(0, &mapped_local, &mapped_remote, "01", proc.uid, 12347)),
        );
        proc.add_process(2224, 12347, "/usr/bin/mapped");
        let resolver = proc.resolver();
        assert_eq!(resolver.resolve(&tcp("127.0.0.1:40002", "127.0.0.1:18080")).unwrap().pid, 2224);

        let v4_local = v4("127.0.0.1", 40003);
        let v4_remote = v4("127.0.0.1", 18080);
        proc.write_table(
            "tcp",
            &format!("{HEADER}{}", table_row(0, &v4_local, &v4_remote, "01", proc.uid, 12348)),
        );
        proc.add_process(2225, 12348, "/usr/bin/v4row");
        assert_eq!(
            resolver.resolve(&tcp("[::ffff:127.0.0.1]:40003", "[::ffff:127.0.0.1]:18080")).unwrap().pid,
            2225
        );
    }

    #[test]
    fn resolves_udp_wildcard_ipv4_and_ipv6() {
        let proc = FakeProc::new();
        let table = format!(
            "{HEADER}{}{}{}",
            table_row(0, &v4("0.0.0.0", 5353), &v4("0.0.0.0", 0), "07", proc.uid, 13001),
            table_row(1, &v4("0.0.0.0", 5355), &v4("0.0.0.0", 0), "07", proc.uid, 13003),
            table_row(2, &v4("127.0.0.1", 5355), &v4("0.0.0.0", 0), "07", proc.uid, 13004),
        );
        proc.write_table("udp", &table);
        proc.write_table(
            "udp6",
            &format!("{HEADER}{}", table_row(0, &v6("::", 5356), &v6("::", 0), "07", proc.uid, 13002)),
        );
        proc.add_process(3001, 13001, "/usr/bin/dns4");
        proc.add_process(3003, 13003, "/usr/bin/wild");
        proc.add_process(3004, 13004, "/usr/bin/exact");
        proc.add_process(3002, 13002, "/usr/bin/dns6");
        let resolver = proc.resolver();
        assert_eq!(resolver.resolve_udp(sa("127.0.0.1:5353"), None).unwrap().pid, 3001);
        assert_eq!(
            resolver.resolve_udp(sa("127.0.0.1:5355"), None).unwrap().pid,
            3004,
            "точный локальный адрес важнее wildcard того же порта"
        );
        assert_eq!(
            resolver.resolve_udp(sa("[::1]:5356"), None).unwrap().pid,
            3002,
            "IPv6 wildcard матчится по порту"
        );
        assert_kind(resolver.resolve_udp(sa("127.0.0.1:5354"), None), io::ErrorKind::NotFound);
    }

    #[test]
    fn resolves_udp_wildcard_only_within_family_and_rejects_dual_stack_ambiguity() {
        let proc = FakeProc::new();
        let table = format!(
            "{HEADER}{}{}{}",
            table_row(0, &v4("0.0.0.0", 5353), &v4("0.0.0.0", 0), "07", proc.uid, 13201),
            table_row(1, &v4("0.0.0.0", 5354), &v4("0.0.0.0", 0), "07", proc.uid, 13203),
            table_row(2, &v4("0.0.0.0", 5356), &v4("0.0.0.0", 0), "07", proc.uid, 13207),
        );
        proc.write_table("udp", &table);
        proc.write_table(
            "udp6",
            &format!(
                "{HEADER}{}{}{}{}",
                table_row(0, &v6("::", 5353), &v6("::", 0), "07", proc.uid, 13202),
                table_row(1, &v6("::", 5355), &v6("::", 0), "07", proc.uid, 13204),
                table_row(2, &v6("::1", 5354), &v6("::", 0), "07", proc.uid, 13205),
                table_row(3, &v6("::ffff:0.0.0.0", 5358), &v6("::", 0), "07", proc.uid, 13208),
            ),
        );
        proc.add_process(3201, 13201, "/usr/bin/udp4-wildcard");
        proc.add_process(3202, 13202, "/usr/bin/udp6-wildcard");
        proc.add_process(3203, 13203, "/usr/bin/udp4-only");
        proc.add_process(3204, 13204, "/usr/bin/udp6-only");
        proc.add_process(3205, 13205, "/usr/bin/udp6-exact");
        proc.add_process(3207, 13207, "/usr/bin/udp4-only-2");
        proc.add_process(3208, 13208, "/usr/bin/udp4-mapped-wildcard");
        let resolver = proc.resolver();

        assert_eq!(
            resolver.resolve_udp(sa("127.0.0.1:5353"), None).unwrap().pid,
            3201,
            "IPv4 wildcard 0.0.0.0 матчится только с IPv4-запросом"
        );
        assert_eq!(
            resolver.resolve_udp(sa("[::1]:5353"), None).unwrap().pid,
            3202,
            "IPv6 wildcard :: матчится с IPv6-запросом"
        );
        assert_eq!(
            resolver.resolve_udp(sa("[::ffff:127.0.0.1]:5353"), None).unwrap().pid,
            3201,
            "IPv4-mapped IPv6 запрос нормализуется к IPv4"
        );
        assert_eq!(
            resolver.resolve_udp(sa("127.0.0.1:5354"), None).unwrap().pid,
            3203,
            "IPv4-запрос выбирает IPv4 wildcard, а не IPv6 exact"
        );
        assert_eq!(
            resolver.resolve_udp(sa("[::1]:5354"), None).unwrap().pid,
            3205,
            "IPv6 exact важнее IPv4 wildcard"
        );
        assert_eq!(
            resolver.resolve_udp(sa("[::ffff:127.0.0.1]:5354"), None).unwrap().pid,
            3203,
            "IPv4-mapped запрос не должен матчиться с IPv6 exact"
        );
        assert_eq!(
            resolver.resolve_udp(sa("[::1]:5355"), None).unwrap().pid,
            3204,
            "IPv6 wildcard работает для IPv6-запроса"
        );
        assert_kind(resolver.resolve_udp(sa("127.0.0.1:5355"), None), io::ErrorKind::NotFound);
        assert_kind(resolver.resolve_udp(sa("[::ffff:127.0.0.1]:5355"), None), io::ErrorKind::NotFound);
        assert_eq!(resolver.resolve_udp(sa("127.0.0.1:5356"), None).unwrap().pid, 3207);
        assert_kind(resolver.resolve_udp(sa("[::1]:5356"), None), io::ErrorKind::NotFound);
        assert_kind(resolver.resolve_udp(sa("[2001:db8::1]:5356"), None), io::ErrorKind::NotFound);
        assert_eq!(
            resolver.resolve_udp(sa("127.0.0.1:5358"), None).unwrap().pid,
            3208,
            "IPv4-mapped wildcard row нормализуется к IPv4"
        );
        assert_kind(resolver.resolve_udp(sa("[::1]:5358"), None), io::ErrorKind::NotFound);
        assert_kind(resolver.resolve_udp(sa("127.0.0.1:5357"), None), io::ErrorKind::NotFound);
    }

    #[test]
    fn udp_connected_prefers_remote_and_accepts_unconnected_sendto() {
        let proc = FakeProc::new();
        let local = v4("127.0.0.1", 5356);
        let table = format!(
            "{HEADER}{}{}{}",
            table_row(0, &local, &v4("0.0.0.0", 0), "07", proc.uid, 13103),
            table_row(1, &local, &v4("127.0.0.1", 9000), "01", proc.uid, 13101),
            table_row(2, &local, &v4("127.0.0.1", 9001), "01", proc.uid, 13102),
        );
        proc.write_table("udp", &table);
        proc.add_process(3101, 13101, "/usr/bin/udp9000");
        proc.add_process(3102, 13102, "/usr/bin/udp9001");
        proc.add_process(3103, 13103, "/usr/bin/udp-sendto");
        let resolver = proc.resolver();
        assert_eq!(
            resolver.resolve_udp(sa("127.0.0.1:5356"), Some(sa("127.0.0.1:9000"))).unwrap().pid,
            3101,
            "точное совпадение remote важнее несвязанного сокета"
        );
        assert_eq!(resolver.resolve_udp(sa("127.0.0.1:5356"), Some(sa("127.0.0.1:9001"))).unwrap().pid, 3102);
        assert_eq!(
            resolver.resolve_udp(sa("127.0.0.1:5356"), Some(sa("127.0.0.1:9002"))).unwrap().pid,
            3103,
            "несвязанный UDP сокет подходит для sendto к любому адресу"
        );

        proc.write_table(
            "udp",
            &format!(
                "{HEADER}{}{}",
                table_row(0, &local, &v4("127.0.0.1", 9000), "01", proc.uid, 13101),
                table_row(1, &local, &v4("127.0.0.1", 9001), "01", proc.uid, 13102),
            ),
        );
        assert_kind(
            resolver.resolve_udp(sa("127.0.0.1:5356"), Some(sa("127.0.0.1:9002"))),
            io::ErrorKind::NotFound,
        );
    }

    #[test]
    fn tcp_listeners_and_remote_mismatch_are_rejected() {
        let proc = FakeProc::new();
        let table = format!(
            "{HEADER}{}{}{}",
            table_row(0, &v4("0.0.0.0", 18080), &v4("0.0.0.0", 0), "0A", proc.uid, 14001),
            table_row(1, &v4("127.0.0.1", 18081), &v4("0.0.0.0", 0), "0A", proc.uid, 14002),
            table_row(2, &v4("127.0.0.1", 40005), &v4("127.0.0.1", 18080), "01", proc.uid, 14003),
        );
        proc.write_table("tcp", &table);
        proc.add_process(4001, 14001, "/usr/bin/listener");
        proc.add_process(4002, 14002, "/usr/bin/listener2");
        proc.add_process(4003, 14003, "/usr/bin/client");
        let resolver = proc.resolver();
        assert_kind(resolver.resolve(&LocalSocket::tcp(sa("0.0.0.0:18080"), None)), io::ErrorKind::NotFound);
        assert_kind(
            resolver.resolve(&LocalSocket::tcp(sa("127.0.0.1:18081"), None)),
            io::ErrorKind::NotFound,
        );
        assert_kind(resolver.resolve(&tcp("127.0.0.1:40005", "127.0.0.1:18081")), io::ErrorKind::NotFound);
        assert_eq!(resolver.resolve(&tcp("127.0.0.1:40005", "127.0.0.1:18080")).unwrap().pid, 4003);
        assert_eq!(resolver.resolve_local(SocketProtocol::Tcp, sa("127.0.0.1:40005")).unwrap().pid, 4003);
    }

    #[test]
    fn short_lived_and_vanished_processes_report_not_found() {
        let no_row = FakeProc::new();
        no_row.write_table("tcp", HEADER);
        assert_kind(
            no_row.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );

        let time_wait = FakeProc::new();
        time_wait.write_table(
            "tcp",
            &format!(
                "{HEADER}{}",
                table_row(0, &v4("127.0.0.1", 40000), &v4("127.0.0.1", 18080), "06", time_wait.uid, 0)
            ),
        );
        let error = assert_kind(
            time_wait.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );
        assert!(error.to_string().contains("inode 0"), "сообщение: {error}");

        let gone = FakeProc::new();
        gone.write_table(
            "tcp",
            &format!(
                "{HEADER}{}",
                table_row(0, &v4("127.0.0.1", 40000), &v4("127.0.0.1", 18080), "01", gone.uid, 15001)
            ),
        );
        assert_kind(
            gone.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );

        let vanished = FakeProc::new();
        vanished.write_table(
            "tcp",
            &format!(
                "{HEADER}{}",
                table_row(0, &v4("127.0.0.1", 40000), &v4("127.0.0.1", 18080), "01", vanished.uid, 15002)
            ),
        );
        vanished.add_fd_only(2502, 15002);
        assert_kind(
            vanished.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );

        let other_inode = FakeProc::new();
        other_inode.write_table(
            "tcp",
            &format!(
                "{HEADER}{}",
                table_row(0, &v4("127.0.0.1", 40000), &v4("127.0.0.1", 18080), "01", other_inode.uid, 15003)
            ),
        );
        other_inode.add_process(2503, 9999, "/usr/bin/other");
        assert_kind(
            other_inode.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );
    }

    #[test]
    fn pid_limits_support_high_pids_and_ignore_invalid_entries() {
        assert_eq!(valid_pid("1"), Some(1));
        assert_eq!(valid_pid("65535"), Some(65_535));
        assert_eq!(valid_pid("65536"), Some(65_536));
        assert_eq!(valid_pid("4194304"), Some(4_194_304));
        let max_pid = i32::MAX.to_string();
        assert_eq!(valid_pid(&max_pid), Some(i32::MAX as u32));
        for bad in ["", "0", "-1", "12x", "2147483648", "4294967295", "99999999999999999999"] {
            assert!(valid_pid(bad).is_none(), "PID {bad} должен быть отклонён");
        }

        let proc = FakeProc::new();
        let local = v4("127.0.0.1", 42000);
        let remote = v4("127.0.0.1", 18080);
        proc.write_table(
            "tcp",
            &format!(
                "{HEADER}{}{}",
                table_row(0, &local, &remote, "01", proc.uid, 16001),
                table_row(1, &v4("127.0.0.1", 42001), &remote, "01", proc.uid, 16002),
            ),
        );
        for bad in ["0", "2147483648", "notapid", "-5", "123x"] {
            proc.add_named_process(bad, 16001, "/usr/bin/invalid-pid");
        }
        proc.add_process(70_000, 16001, "/usr/bin/high-pid");
        proc.add_process(4_194_304, 16002, "/usr/bin/pid-max");
        let resolver = proc.resolver();
        assert_eq!(
            resolver.resolve(&tcp("127.0.0.1:42000", "127.0.0.1:18080")).unwrap(),
            ProcessInfo { pid: 70_000, path: PathBuf::from("/usr/bin/high-pid") }
        );
        assert_eq!(
            resolver.resolve(&tcp("127.0.0.1:42001", "127.0.0.1:18080")).unwrap(),
            ProcessInfo { pid: 4_194_304, path: PathBuf::from("/usr/bin/pid-max") }
        );

        let only_invalid = FakeProc::new();
        only_invalid.write_table(
            "tcp",
            &format!("{HEADER}{}", table_row(0, &local, &remote, "01", only_invalid.uid, 16003)),
        );
        only_invalid.add_named_process("0", 16003, "/usr/bin/invalid-pid");
        assert_kind(
            only_invalid.resolver().resolve(&tcp("127.0.0.1:42000", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );
    }

    #[test]
    fn permission_errors_are_explicit() {
        let foreign = FakeProc::new();
        if foreign.uid != 0 {
            let other_uid = foreign.uid.wrapping_add(1);
            foreign.write_table(
                "tcp",
                &format!(
                    "{HEADER}{}",
                    table_row(0, &v4("127.0.0.1", 40000), &v4("127.0.0.1", 18080), "01", other_uid, 17001)
                ),
            );
            let error = assert_kind(
                foreign.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
                io::ErrorKind::PermissionDenied,
            );
            assert!(error.to_string().contains("uid"), "сообщение: {error}");
        }

        let fd_denied = FakeProc::new();
        if fd_denied.uid != 0 {
            fd_denied.write_table(
                "tcp",
                &format!(
                    "{HEADER}{}",
                    table_row(
                        0,
                        &v4("127.0.0.1", 40000),
                        &v4("127.0.0.1", 18080),
                        "01",
                        fd_denied.uid,
                        17002
                    )
                ),
            );
            let pid_dir = fd_denied.add_process(2600, 17002, "/usr/bin/secret");
            let fd_dir = pid_dir.join("fd");
            fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let result = fd_denied.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080"));
            fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert_kind(result, io::ErrorKind::PermissionDenied);
        }

        let table_denied = FakeProc::new();
        if table_denied.uid != 0 {
            table_denied.write_table("tcp", HEADER);
            let tcp_table = table_denied.root().join("net").join("tcp");
            fs::set_permissions(&tcp_table, fs::Permissions::from_mode(0o000)).unwrap();
            let result = table_denied.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080"));
            fs::set_permissions(&tcp_table, fs::Permissions::from_mode(0o644)).unwrap();
            assert_kind(result, io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn missing_and_broken_tables_have_explicit_fallbacks() {
        let missing = FakeProc::new();
        assert_kind(
            missing.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::Unsupported,
        );
        assert_kind(missing.resolver().resolve_udp(sa("127.0.0.1:5353"), None), io::ErrorKind::Unsupported);

        let one_table = FakeProc::new();
        one_table.write_table(
            "tcp6",
            &format!(
                "{HEADER}{}",
                table_row(0, &v6("::1", 40001), &v6("::1", 18080), "01", one_table.uid, 18001)
            ),
        );
        one_table.add_process(5001, 18001, "/usr/bin/v6-only");
        assert_eq!(one_table.resolver().resolve(&tcp("[::1]:40001", "[::1]:18080")).unwrap().pid, 5001);

        let empty = FakeProc::new();
        empty.write_table("tcp", HEADER);
        assert_kind(
            empty.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );

        let broken = FakeProc::new();
        fs::create_dir(broken.root().join("net").join("tcp")).unwrap();
        let error = assert_kind(
            broken.resolver().resolve(&tcp("127.0.0.1:40000", "127.0.0.1:18080")),
            io::ErrorKind::Other,
        );
        assert!(error.to_string().contains("таблицы сокетов"), "сообщение: {error}");
    }

    #[test]
    fn parses_proc_addresses_and_inodes() {
        for (ip, port) in [("0.0.0.0", 0), ("127.0.0.1", 80), ("255.255.255.255", 65535)] {
            assert_eq!(
                parse_proc_addr(&v4(ip, port), false),
                Some(SocketAddr::new(ip.parse().unwrap(), port))
            );
        }
        for (ip, port) in [("::", 0), ("::1", 443), ("::ffff:127.0.0.1", 8080), ("2001:db8::1", 65535)] {
            let parsed = parse_proc_addr(&v6(ip, port), true);
            let expected = SocketAddr::new(ip.parse().unwrap(), port);
            assert_eq!(parsed, Some(expected));
        }
        assert!(parse_proc_addr("0100007F", false).is_none());
        assert!(parse_proc_addr("0100007F:10000", false).is_none());
        assert!(parse_proc_addr("ZZZZZZZZ:0050", false).is_none());
        assert!(parse_proc_addr(&v4("127.0.0.1", 80), true).is_none());
        assert!(parse_proc_addr(&v6("::1", 80), false).is_none());
        let short_v6 = format!("{}:0050", "0".repeat(30));
        let long_v6 = format!("{}:0050", "0".repeat(33));
        assert!(parse_proc_addr(&short_v6, true).is_none());
        assert!(parse_proc_addr(&long_v6, true).is_none());

        assert_eq!(socket_inode(OsStr::new("socket:[42]")), Some(42));
        assert_eq!(socket_inode(OsStr::new("socket:[0]")), Some(0));
        assert_eq!(socket_inode(OsStr::new("socket:[18446744073709551615]")), Some(u64::MAX));
        assert!(socket_inode(OsStr::new("socket:[]")).is_none());
        assert!(socket_inode(OsStr::new("socket:[x]")).is_none());
        assert!(socket_inode(OsStr::new("pipe:[42]")).is_none());
        assert!(socket_inode(OsStr::new("socket:[42] ")).is_none());
    }

    #[test]
    fn parses_socket_table_rows_and_ignores_malformed_lines() {
        let local4 = v4("127.0.0.1", 18080);
        let remote4 = v4("127.0.0.1", 40000);
        let text4 = format!(
            "{HEADER}\
             garbage\n\
               0: {local4} {} 0A {TAIL}   1000 0 200 1 00000000 100 0 0 10 0\n\
               1: {local4} {remote4} 01 {TAIL}   1000 0 201 1\n\
               2: ZZZZ:0050 00000000:0000 01 {TAIL}   1000 0 202 1\n\
               3: {local4} {remote4} XX {TAIL}   1000 0 203 1\n\
               4: {local4} {remote4} 07 {TAIL}     -1 0 204 1\n\
               5: {local4} {remote4} 07 {TAIL}   1000 0 notinode 1\n\
               6: {local4}\n",
            v4("0.0.0.0", 0),
        );
        let mut rows = Vec::new();
        parse_proc_socket_table(&text4, false, SocketProtocol::Tcp, &mut rows);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].candidate.local, sa("127.0.0.1:18080"));
        assert_eq!(rows[0].candidate.remote, None);
        assert!(rows[0].candidate.listening);
        assert!(rows[0].candidate.has_owner);
        assert_eq!((rows[0].uid, rows[0].inode), (1000, 200));
        assert_eq!(rows[1].candidate.remote, Some(sa("127.0.0.1:40000")));
        assert!(!rows[1].candidate.listening);
        assert_eq!((rows[1].uid, rows[1].inode), (1000, 201));

        let mut udp_rows = Vec::new();
        parse_proc_socket_table(&text4, false, SocketProtocol::Udp, &mut udp_rows);
        assert_eq!(udp_rows.len(), 2);
        assert!(!udp_rows[0].candidate.listening, "0A не означает LISTEN для UDP");
        assert!(udp_rows[0].candidate.has_owner);

        let local6 = v6("2001:db8::1", 40001);
        let remote6 = v6("2001:db8::2", 18080);
        let text6 = format!(
            "{HEADER}\
               0: {local6} {remote6} 01 {TAIL}   1001 0 301 1\n\
               1: {local6} {} 0A {TAIL}   1001 0 0 1\n",
            v6("::", 0)
        );
        let mut rows6 = Vec::new();
        parse_proc_socket_table(&text6, true, SocketProtocol::Tcp, &mut rows6);
        assert_eq!(rows6.len(), 2);
        assert_eq!(rows6[0].candidate.local, sa("[2001:db8::1]:40001"));
        assert_eq!(rows6[0].candidate.remote, Some(sa("[2001:db8::2]:18080")));
        assert!(!rows6[0].candidate.listening);
        assert_eq!(rows6[1].candidate.remote, None);
        assert!(rows6[1].candidate.listening);
        assert!(!rows6[1].candidate.has_owner);
        assert_eq!((rows6[1].uid, rows6[1].inode), (1001, 0));
    }

    #[test]
    fn chooses_owner_row_and_lowest_pid_among_duplicate_holders() {
        let proc = FakeProc::new();
        let local = v4("127.0.0.1", 40010);
        let remote = v4("127.0.0.1", 18080);
        let mut table = String::from(HEADER);
        table.push_str("garbage line\n");
        table.push_str("short: :\n");
        table.push_str(
            "   0: ZZZZ:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000 1000 0 18000 1\n",
        );
        table.push_str(
            "   1: 0100007F:0050 00000000:0000 ZZ 00000000:00000000 00:00000000 00000000 1000 0 18001 1\n",
        );
        table.push_str(
            "   2: 0100007F:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000 nope 0 18002 1\n",
        );
        table.push_str(&table_row(3, &local, &remote, "01", proc.uid, 0));
        table.push_str(&table_row(4, &local, &remote, "01", proc.uid, 18001));
        proc.write_table("tcp", &table);
        proc.add_process(900, 18001, "/usr/bin/p900");
        proc.add_process(120, 18001, "/usr/bin/p120");
        proc.add_process(300, 18001, "/usr/bin/p300");
        assert_eq!(
            proc.resolver().resolve(&tcp("127.0.0.1:40010", "127.0.0.1:18080")).unwrap(),
            ProcessInfo { pid: 120, path: PathBuf::from("/usr/bin/p120") }
        );
    }

    #[test]
    fn udp_equal_rank_with_different_inodes_is_ambiguous() {
        let proc = FakeProc::new();
        let local = v4("127.0.0.1", 5353);
        let wildcard_remote = v4("0.0.0.0", 0);
        proc.write_table(
            "udp",
            &format!(
                "{HEADER}{}{}{}",
                table_row(0, &local, &wildcard_remote, "07", proc.uid, 21001),
                table_row(1, &local, &wildcard_remote, "07", proc.uid, 21002),
                table_row(2, &v4("0.0.0.0", 5354), &wildcard_remote, "07", proc.uid, 21003),
            ),
        );
        proc.add_process(6001, 21001, "/usr/bin/udp-a");
        proc.add_process(6002, 21002, "/usr/bin/udp-b");
        proc.add_process(6003, 21003, "/usr/bin/udp-wild");
        let resolver = proc.resolver();
        let error = assert_kind(resolver.resolve_udp(sa("127.0.0.1:5353"), None), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("неоднозначный UDP-сокет"), "сообщение: {error}");
        assert_eq!(
            resolver.resolve_udp(sa("127.0.0.1:5354"), None).unwrap().pid,
            6003,
            "одиночный wildcard другого порта не становится неоднозначным"
        );
    }

    #[test]
    fn udp_inherited_inode_prefers_lowest_pid_without_ambiguity() {
        let proc = FakeProc::new();
        proc.write_table(
            "udp",
            &format!(
                "{HEADER}{}",
                table_row(0, &v4("127.0.0.1", 5355), &v4("0.0.0.0", 0), "07", proc.uid, 21101)
            ),
        );
        proc.add_process(7002, 21101, "/usr/bin/inherited-b");
        proc.add_process(7001, 21101, "/usr/bin/inherited-a");
        assert_eq!(
            proc.resolver().resolve_udp(sa("127.0.0.1:5355"), None).unwrap(),
            ProcessInfo { pid: 7001, path: PathBuf::from("/usr/bin/inherited-a") }
        );
    }

    #[test]
    fn vanished_holder_falls_back_to_next_pid_with_same_inode() {
        let proc = FakeProc::new();
        let local = v4("127.0.0.1", 40020);
        let remote = v4("127.0.0.1", 18080);
        proc.write_table("tcp", &format!("{HEADER}{}", table_row(0, &local, &remote, "01", proc.uid, 22001)));
        proc.add_fd_only(100, 22001);
        proc.add_process(200, 22001, "/usr/bin/survivor");
        assert_eq!(
            proc.resolver().resolve(&tcp("127.0.0.1:40020", "127.0.0.1:18080")).unwrap(),
            ProcessInfo { pid: 200, path: PathBuf::from("/usr/bin/survivor") }
        );

        let gone = FakeProc::new();
        gone.write_table(
            "tcp",
            &format!("{HEADER}{}", table_row(0, &v4("127.0.0.1", 40021), &remote, "01", gone.uid, 22002)),
        );
        gone.add_fd_only(100, 22002);
        gone.add_fd_only(200, 22002);
        assert_kind(
            gone.resolver().resolve(&tcp("127.0.0.1:40021", "127.0.0.1:18080")),
            io::ErrorKind::NotFound,
        );
    }

    #[test]
    fn denied_table_does_not_hide_readable_other_family_table() {
        let proc = FakeProc::new();
        if proc.uid == 0 {
            return;
        }
        proc.write_table("tcp", HEADER);
        proc.write_table(
            "tcp6",
            &format!("{HEADER}{}", table_row(0, &v6("::1", 40030), &v6("::1", 18080), "01", proc.uid, 23001)),
        );
        proc.add_process(7001, 23001, "/usr/bin/v6-readable");
        let tcp_path = proc.root().join("net").join("tcp");
        fs::set_permissions(&tcp_path, fs::Permissions::from_mode(0o000)).unwrap();
        let result = proc.resolver().resolve(&tcp("[::1]:40030", "[::1]:18080"));
        fs::set_permissions(&tcp_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(result.unwrap(), ProcessInfo { pid: 7001, path: PathBuf::from("/usr/bin/v6-readable") });

        let reverse = FakeProc::new();
        reverse.write_table(
            "tcp",
            &format!(
                "{HEADER}{}",
                table_row(0, &v4("127.0.0.1", 40031), &v4("127.0.0.1", 18080), "01", reverse.uid, 23002)
            ),
        );
        reverse.write_table("tcp6", HEADER);
        reverse.add_process(7002, 23002, "/usr/bin/v4-readable");
        let tcp6_path = reverse.root().join("net").join("tcp6");
        fs::set_permissions(&tcp6_path, fs::Permissions::from_mode(0o000)).unwrap();
        let result = reverse.resolver().resolve(&tcp("127.0.0.1:40031", "127.0.0.1:18080"));
        fs::set_permissions(&tcp6_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(result.unwrap().pid, 7002);

        let absent = FakeProc::new();
        absent.write_table("tcp6", HEADER);
        let tcp_path = absent.root().join("net").join("tcp");
        fs::write(&tcp_path, HEADER).unwrap();
        fs::set_permissions(&tcp_path, fs::Permissions::from_mode(0o000)).unwrap();
        let result = absent.resolver().resolve(&tcp("[::1]:40032", "[::1]:18080"));
        fs::set_permissions(&tcp_path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = assert_kind(result, io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("чтение"), "сообщение: {error}");
    }
}
