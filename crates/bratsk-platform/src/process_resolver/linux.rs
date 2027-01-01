use std::ffi::OsStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{
    choose_candidate, is_wildcard_endpoint, resolve_process_async, socket_label, LocalSocket, ProcessInfo,
    ProcessResolver, RowCandidate, SocketProtocol,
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
    let rows = read_proc_tables(proc_root, socket.protocol)?;
    let Some(row) = choose_candidate(rows.iter(), socket, |row| &row.candidate) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "сокет {} не найден в таблице {} (соединение закрыто или короткоживущее?)",
                socket_label(socket),
                socket.protocol.label()
            ),
        ));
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

fn read_proc_tables(proc_root: &Path, protocol: SocketProtocol) -> io::Result<Vec<SocketRow>> {
    let files: [(&str, bool); 2] = match protocol {
        SocketProtocol::Tcp => [("tcp", false), ("tcp6", true)],
        SocketProtocol::Udp => [("udp", false), ("udp6", true)],
    };
    let net_dir = proc_root.join("net");
    let mut rows = Vec::new();
    let mut readable = 0usize;
    let mut errors = Vec::new();
    for (name, v6) in files {
        let path = net_dir.join(name);
        match fs::read_to_string(&path) {
            Ok(text) => {
                readable += 1;
                parse_proc_socket_table(&text, v6, protocol, &mut rows);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("чтение {}: {error}", path.display()),
                ));
            }
            Err(error) => errors.push(format!("{}: {error}", path.display())),
        }
    }
    if let Some(error) = errors.into_iter().next() {
        return Err(io::Error::other(format!("чтение таблицы сокетов: {error}")));
    }
    if readable == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "таблицы сокетов {} не найдены в {} (procfs недоступен?)",
                protocol.label(),
                net_dir.display()
            ),
        ));
    }
    Ok(rows)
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
        for (index, chunk) in address.as_bytes().chunks_exact(8).enumerate() {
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
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("процесс PID {pid} завершился до чтения пути: {error}"),
                    ));
                }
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
