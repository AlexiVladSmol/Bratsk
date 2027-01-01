use std::ffi::{c_void, OsString};
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE,
    ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_DELETE_TCB,
    MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_TIME_WAIT, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::{
    choose_candidate, is_wildcard_endpoint, resolve_process_async, socket_label, LocalSocket, ProcessInfo,
    ProcessResolver, RowCandidate, SocketProtocol,
};

const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;
const PATH_BUFFER_CHARS: usize = 32768;

/// Windows: определение процесса по таблицам IP Helper (владелец PID).
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsProcessResolver;

impl WindowsProcessResolver {
    pub fn new() -> Self {
        Self
    }

    pub fn resolve(&self, socket: &LocalSocket) -> io::Result<ProcessInfo> {
        resolve_windows(socket)
    }

    /// Асинхронный поиск без блокировки потока UI/рантайма.
    pub async fn resolve_async(&self, socket: LocalSocket) -> io::Result<ProcessInfo> {
        let resolver: Arc<dyn ProcessResolver> = Arc::new(*self);
        resolve_process_async(resolver, socket).await
    }
}

impl ProcessResolver for WindowsProcessResolver {
    fn resolve(&self, socket: &LocalSocket) -> io::Result<ProcessInfo> {
        WindowsProcessResolver::resolve(self, socket)
    }
}

#[derive(Clone, Copy)]
struct SocketRow {
    candidate: RowCandidate,
    pid: u32,
}

struct TableBuffer {
    words: Vec<u32>,
    bytes: usize,
}

fn resolve_windows(socket: &LocalSocket) -> io::Result<ProcessInfo> {
    let mut rows = Vec::new();
    let mut any_ok = false;
    let mut query_errors = Vec::new();
    let mut parse_error = None;
    for af in [AF_INET, AF_INET6] {
        let table = match socket.protocol {
            SocketProtocol::Tcp => get_table("GetExtendedTcpTable", |buf, size| {
                // SAFETY: буфер и его размер передаются по контракту API;
                // вызов не сохраняет указатели после возврата.
                unsafe { GetExtendedTcpTable(buf, size, 0, af as u32, TCP_TABLE_OWNER_PID_ALL, 0) }
            }),
            SocketProtocol::Udp => get_table("GetExtendedUdpTable", |buf, size| {
                // SAFETY: буфер и его размер передаются по контракту API;
                // вызов не сохраняет указатели после возврата.
                unsafe { GetExtendedUdpTable(buf, size, 0, af as u32, UDP_TABLE_OWNER_PID, 0) }
            }),
        };
        match table {
            Ok(table) => {
                any_ok = true;
                let parsed = match socket.protocol {
                    SocketProtocol::Tcp => parse_tcp_table(af, &table, &mut rows),
                    SocketProtocol::Udp => parse_udp_table(af, &table, &mut rows),
                };
                if let Err(error) = parsed {
                    if parse_error.is_none() {
                        parse_error = Some(error);
                    }
                }
            }
            Err(error) => query_errors.push(error),
        }
    }

    if let Some(row) = choose_candidate(rows.iter(), socket, |row| &row.candidate) {
        if row.pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("для сокета {} ОС вернула PID 0", socket_label(socket)),
            ));
        }
        let path = process_image_path(row.pid)?;
        return Ok(ProcessInfo { pid: row.pid, path });
    }
    if let Some(error) = query_errors.iter().position(|error| error.kind() == io::ErrorKind::PermissionDenied)
    {
        return Err(query_errors.swap_remove(error));
    }
    if !any_ok {
        if let Some(error) = query_errors.into_iter().next() {
            return Err(error);
        }
    }
    if let Some(error) = parse_error {
        return Err(error);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "сокет {} не найден в таблице {} (соединение закрыто или короткоживущее?)",
            socket_label(socket),
            socket.protocol.label()
        ),
    ))
}

fn get_table(name: &str, call: impl Fn(*mut c_void, *mut u32) -> u32) -> io::Result<TableBuffer> {
    let mut size: u32 = 0;
    // SAFETY: нулевой буфер допускается для запроса размера; API пишет только
    // в переданный указатель размера.
    let rc = call(ptr::null_mut(), &mut size);
    if rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER {
        return Err(win32_error(rc, name));
    }
    if size == 0 {
        return Ok(TableBuffer { words: Vec::new(), bytes: 0 });
    }
    let mut attempts = 0;
    loop {
        let size_usize = usize::try_from(size).map_err(|_| invalid_table())?;
        if size_usize > MAX_TABLE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name}: слишком большой размер таблицы {size} байт"),
            ));
        }
        let words = size_usize.div_ceil(size_of::<u32>());
        let capacity = words.checked_mul(size_of::<u32>()).ok_or_else(invalid_table)?;
        let capacity = u32::try_from(capacity).map_err(|_| invalid_table())?;
        let mut buf = vec![0u32; words];
        let mut returned = capacity;
        // SAFETY: `buf` выровнен под u32 и содержит `capacity` байт; API
        // заполняет буфер не более переданного размера.
        let rc = call(buf.as_mut_ptr().cast::<c_void>(), &mut returned);
        if rc == NO_ERROR {
            if returned as usize > capacity as usize {
                return Err(invalid_table());
            }
            return Ok(TableBuffer { words: buf, bytes: returned as usize });
        }
        if rc == ERROR_INSUFFICIENT_BUFFER && attempts < 4 {
            size = returned.max(size);
            attempts += 1;
            continue;
        }
        return Err(win32_error(rc, name));
    }
}

fn table_entries<T: Copy>(buf: &TableBuffer, table_offset: usize) -> io::Result<Vec<T>> {
    if buf.bytes == 0 {
        return Ok(Vec::new());
    }
    if buf.bytes < size_of::<u32>() {
        return Err(invalid_table());
    }
    let base = buf.words.as_ptr().cast::<u8>();
    // SAFETY: буфер содержит не менее 4 байт; читаем заголовок без требования
    // к выравниванию.
    let count = unsafe { ptr::read_unaligned(base.cast::<u32>()) } as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    let row_size = size_of::<T>();
    let table_bytes = count.checked_mul(row_size).ok_or_else(invalid_table)?;
    let needed = table_offset.checked_add(table_bytes).ok_or_else(invalid_table)?;
    let available = buf.words.len().checked_mul(size_of::<u32>()).ok_or_else(invalid_table)?;
    if needed > buf.bytes || needed > available {
        return Err(invalid_table());
    }
    let mut rows = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: границы проверены выше (needed <= bytes <= available);
        // read_unaligned не требует выравнивания указателя.
        let row = unsafe { ptr::read_unaligned(base.add(table_offset + index * row_size).cast::<T>()) };
        rows.push(row);
    }
    Ok(rows)
}

fn parse_tcp_table(af: u16, buf: &TableBuffer, out: &mut Vec<SocketRow>) -> io::Result<()> {
    if af == AF_INET {
        let rows =
            table_entries::<MIB_TCPROW_OWNER_PID>(buf, std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table))?;
        for row in rows {
            if row.dwState == MIB_TCP_STATE_CLOSED as u32
                || row.dwState == MIB_TCP_STATE_TIME_WAIT as u32
                || row.dwState == MIB_TCP_STATE_DELETE_TCB as u32
            {
                continue;
            }
            let local = SocketAddr::new(ipv4(row.dwLocalAddr), port(row.dwLocalPort));
            let remote_addr = SocketAddr::new(ipv4(row.dwRemoteAddr), port(row.dwRemotePort));
            let remote = (!is_wildcard_endpoint(remote_addr)).then_some(remote_addr);
            let listening = row.dwState == MIB_TCP_STATE_LISTEN as u32;
            out.push(SocketRow {
                candidate: RowCandidate { local, remote, listening, has_owner: row.dwOwningPid != 0 },
                pid: row.dwOwningPid,
            });
        }
    } else {
        let rows = table_entries::<MIB_TCP6ROW_OWNER_PID>(
            buf,
            std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
        )?;
        for row in rows {
            if row.dwState == MIB_TCP_STATE_CLOSED as u32
                || row.dwState == MIB_TCP_STATE_TIME_WAIT as u32
                || row.dwState == MIB_TCP_STATE_DELETE_TCB as u32
            {
                continue;
            }
            let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)), port(row.dwLocalPort));
            let remote_addr =
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)), port(row.dwRemotePort));
            let remote = (!is_wildcard_endpoint(remote_addr)).then_some(remote_addr);
            let listening = row.dwState == MIB_TCP_STATE_LISTEN as u32;
            out.push(SocketRow {
                candidate: RowCandidate { local, remote, listening, has_owner: row.dwOwningPid != 0 },
                pid: row.dwOwningPid,
            });
        }
    }
    Ok(())
}

fn parse_udp_table(af: u16, buf: &TableBuffer, out: &mut Vec<SocketRow>) -> io::Result<()> {
    if af == AF_INET {
        let rows =
            table_entries::<MIB_UDPROW_OWNER_PID>(buf, std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table))?;
        for row in rows {
            let local = SocketAddr::new(ipv4(row.dwLocalAddr), port(row.dwLocalPort));
            out.push(SocketRow {
                candidate: RowCandidate {
                    local,
                    remote: None,
                    listening: false,
                    has_owner: row.dwOwningPid != 0,
                },
                pid: row.dwOwningPid,
            });
        }
    } else {
        let rows = table_entries::<MIB_UDP6ROW_OWNER_PID>(
            buf,
            std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
        )?;
        for row in rows {
            let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)), port(row.dwLocalPort));
            out.push(SocketRow {
                candidate: RowCandidate {
                    local,
                    remote: None,
                    listening: false,
                    has_owner: row.dwOwningPid != 0,
                },
                pid: row.dwOwningPid,
            });
        }
    }
    Ok(())
}

fn process_image_path(pid: u32) -> io::Result<PathBuf> {
    if pid == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "недопустимый PID 0"));
    }
    let mut buffer = vec![0u16; PATH_BUFFER_CHARS];
    let mut len = u32::try_from(PATH_BUFFER_CHARS).map_err(|_| invalid_table())?;
    // SAFETY: OpenProcess не принимает указателей; для pid=0 вызов не нужен.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(process_error(io::Error::last_os_error(), "OpenProcess", pid));
    }
    // SAFETY: дескриптор открыт выше и валиден до CloseHandle; буфер и его
    // длина корректны на время вызова.
    let ok = unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut len) };
    let last_error = (ok == 0).then(io::Error::last_os_error);
    // SAFETY: дескриптор открыт OpenProcess и закрывается ровно один раз.
    unsafe { CloseHandle(handle) };
    if let Some(error) = last_error {
        return Err(process_error(error, "QueryFullProcessImageNameW", pid));
    }
    let len = usize::try_from(len).map_err(|_| invalid_table())?;
    if len == 0 || len > buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("QueryFullProcessImageNameW вернул некорректную длину {len} для PID {pid}"),
        ));
    }
    let slice = &buffer[..len];
    let end = slice.iter().position(|&ch| ch == 0).unwrap_or(slice.len());
    if end == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("пустой путь процесса PID {pid}")));
    }
    Ok(PathBuf::from(OsString::from_wide(&slice[..end])))
}

fn ipv4(raw: u32) -> IpAddr {
    // Поля адресов таблицы IP Helper хранят адрес в сетевом порядке байт.
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn port(raw: u32) -> u16 {
    // Младшие 16 бит поля порта записаны в сетевом порядке байт.
    u16::from_be(raw as u16)
}

fn process_error(error: io::Error, what: &str, pid: u32) -> io::Error {
    let kind = match error.raw_os_error() {
        Some(code) if code == ERROR_ACCESS_DENIED as i32 => io::ErrorKind::PermissionDenied,
        Some(code)
            if code == ERROR_INVALID_HANDLE as i32
                || code == ERROR_INVALID_PARAMETER as i32
                || code == ERROR_NOT_FOUND as i32 =>
        {
            io::ErrorKind::NotFound
        }
        _ => error.kind(),
    };
    io::Error::new(kind, format!("{what} для PID {pid}: {error}"))
}

fn win32_error(code: u32, what: &str) -> io::Error {
    let kind = match code {
        ERROR_ACCESS_DENIED => io::ErrorKind::PermissionDenied,
        ERROR_NOT_FOUND | ERROR_INVALID_PARAMETER | ERROR_INVALID_HANDLE => io::ErrorKind::NotFound,
        _ => io::Error::from_raw_os_error(code as i32).kind(),
    };
    io::Error::new(kind, format!("{what}: {}", io::Error::from_raw_os_error(code as i32)))
}

fn invalid_table() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "некорректная таблица сокетов ОС")
}
