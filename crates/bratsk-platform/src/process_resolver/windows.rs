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
    choose_candidate_with_owner, is_wildcard_endpoint, resolve_process_async, socket_label, LocalSocket,
    ProcessInfo, ProcessResolver, RowCandidate, SocketProtocol,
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

    if let Some(row) =
        choose_candidate_with_owner(rows.iter(), socket, |row| &row.candidate, |row| u64::from(row.pid))?
    {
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
        if rc == ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name}: API вернул ERROR_INSUFFICIENT_BUFFER с нулевым размером таблицы"),
            ));
        }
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
            if returned == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{name}: API вернул ERROR_INSUFFICIENT_BUFFER с нулевым размером таблицы"),
                ));
            }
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

#[cfg(test)]
mod tests {
    use super::{
        get_table, ipv4, parse_tcp_table, parse_udp_table, port, process_error, process_image_path,
        table_entries, win32_error, TableBuffer, MAX_TABLE_BYTES,
    };
    use crate::process_resolver::{choose_candidate_with_owner, LocalSocket};
    use std::io;
    use std::mem::{offset_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
        ERROR_NOT_FOUND, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN,
        MIB_TCP_STATE_TIME_WAIT, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn table_buffer(bytes: Vec<u8>) -> TableBuffer {
        let len = bytes.len();
        let mut padded = bytes;
        padded.resize(len.next_multiple_of(4), 0);
        let words = padded.as_chunks::<4>().0.iter().map(|chunk| u32::from_ne_bytes(*chunk)).collect();
        TableBuffer { words, bytes: len }
    }

    fn table_with_rows(rows: impl IntoIterator<Item = Vec<u8>>) -> TableBuffer {
        let rows: Vec<Vec<u8>> = rows.into_iter().collect();
        let count = u32::try_from(rows.len()).unwrap();
        let mut bytes = count.to_ne_bytes().to_vec();
        for row in rows {
            bytes.extend_from_slice(&row);
        }
        table_buffer(bytes)
    }

    fn addr_v4(ip: Ipv4Addr) -> u32 {
        u32::from_ne_bytes(ip.octets())
    }

    fn port_raw(port: u16) -> u32 {
        u32::from(port.to_be())
    }

    fn tcp4_row(state: u32, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16), pid: u32) -> Vec<u8> {
        let mut row = Vec::with_capacity(size_of::<MIB_TCPROW_OWNER_PID>());
        row.extend_from_slice(&state.to_ne_bytes());
        row.extend_from_slice(&addr_v4(local.0).to_ne_bytes());
        row.extend_from_slice(&port_raw(local.1).to_ne_bytes());
        row.extend_from_slice(&addr_v4(remote.0).to_ne_bytes());
        row.extend_from_slice(&port_raw(remote.1).to_ne_bytes());
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), size_of::<MIB_TCPROW_OWNER_PID>());
        row
    }

    fn tcp6_row(state: u32, local: (Ipv6Addr, u16), remote: (Ipv6Addr, u16), pid: u32) -> Vec<u8> {
        let mut row = Vec::with_capacity(size_of::<MIB_TCP6ROW_OWNER_PID>());
        row.extend_from_slice(&local.0.octets());
        row.extend_from_slice(&0u32.to_ne_bytes());
        row.extend_from_slice(&port_raw(local.1).to_ne_bytes());
        row.extend_from_slice(&remote.0.octets());
        row.extend_from_slice(&0u32.to_ne_bytes());
        row.extend_from_slice(&port_raw(remote.1).to_ne_bytes());
        row.extend_from_slice(&state.to_ne_bytes());
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), size_of::<MIB_TCP6ROW_OWNER_PID>());
        row
    }

    fn udp4_row(local: (Ipv4Addr, u16), pid: u32) -> Vec<u8> {
        let mut row = Vec::with_capacity(size_of::<MIB_UDPROW_OWNER_PID>());
        row.extend_from_slice(&addr_v4(local.0).to_ne_bytes());
        row.extend_from_slice(&port_raw(local.1).to_ne_bytes());
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), size_of::<MIB_UDPROW_OWNER_PID>());
        row
    }

    fn udp6_row(local: (Ipv6Addr, u16), pid: u32) -> Vec<u8> {
        let mut row = Vec::with_capacity(size_of::<MIB_UDP6ROW_OWNER_PID>());
        row.extend_from_slice(&local.0.octets());
        row.extend_from_slice(&0u32.to_ne_bytes());
        row.extend_from_slice(&port_raw(local.1).to_ne_bytes());
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), size_of::<MIB_UDP6ROW_OWNER_PID>());
        row
    }

    #[test]
    fn table_layouts_match_raw_row_encodings() {
        assert_eq!(size_of::<MIB_TCPROW_OWNER_PID>(), 24);
        assert_eq!(size_of::<MIB_TCP6ROW_OWNER_PID>(), 56);
        assert_eq!(size_of::<MIB_UDPROW_OWNER_PID>(), 12);
        assert_eq!(size_of::<MIB_UDP6ROW_OWNER_PID>(), 28);
        assert_eq!(offset_of!(MIB_TCPTABLE_OWNER_PID, table), 4);
        assert_eq!(offset_of!(MIB_TCP6TABLE_OWNER_PID, table), 4);
        assert_eq!(offset_of!(MIB_UDPTABLE_OWNER_PID, table), 4);
        assert_eq!(offset_of!(MIB_UDP6TABLE_OWNER_PID, table), 4);
    }

    #[test]
    fn parses_ipv4_tcp_rows_and_filters_closed_states() {
        let established = tcp4_row(
            MIB_TCP_STATE_ESTAB as u32,
            (Ipv4Addr::new(127, 0, 0, 1), 40000),
            (Ipv4Addr::new(127, 0, 0, 1), 18080),
            111,
        );
        let listening = tcp4_row(
            MIB_TCP_STATE_LISTEN as u32,
            (Ipv4Addr::UNSPECIFIED, 18080),
            (Ipv4Addr::UNSPECIFIED, 0),
            222,
        );
        let closed = tcp4_row(
            MIB_TCP_STATE_CLOSED as u32,
            (Ipv4Addr::new(127, 0, 0, 1), 40001),
            (Ipv4Addr::new(127, 0, 0, 1), 18080),
            333,
        );
        let time_wait = tcp4_row(
            MIB_TCP_STATE_TIME_WAIT as u32,
            (Ipv4Addr::new(127, 0, 0, 1), 40002),
            (Ipv4Addr::new(127, 0, 0, 1), 18080),
            444,
        );
        let delete_tcb = tcp4_row(
            MIB_TCP_STATE_DELETE_TCB as u32,
            (Ipv4Addr::new(127, 0, 0, 1), 40003),
            (Ipv4Addr::new(127, 0, 0, 1), 18080),
            555,
        );
        let ownerless = tcp4_row(
            MIB_TCP_STATE_ESTAB as u32,
            (Ipv4Addr::new(127, 0, 0, 1), 40004),
            (Ipv4Addr::new(127, 0, 0, 1), 18080),
            0,
        );
        let table = table_with_rows([established, listening, closed, time_wait, delete_tcb, ownerless]);
        let mut rows = Vec::new();
        parse_tcp_table(AF_INET, &table, &mut rows).unwrap();
        assert_eq!(rows.len(), 3, "CLOSED/TIME_WAIT/DELETE_TCB должны отбрасываться");
        assert_eq!(rows[0].candidate.local, sa("127.0.0.1:40000"));
        assert_eq!(rows[0].candidate.remote, Some(sa("127.0.0.1:18080")));
        assert!(!rows[0].candidate.listening);
        assert!(rows[0].candidate.has_owner);
        assert_eq!(rows[0].pid, 111);

        assert_eq!(rows[1].candidate.local, sa("0.0.0.0:18080"));
        assert_eq!(rows[1].candidate.remote, None);
        assert!(rows[1].candidate.listening);
        assert_eq!(rows[1].pid, 222);

        assert!(!rows[2].candidate.has_owner);
        assert_eq!(rows[2].pid, 0);
    }

    #[test]
    fn parses_ipv6_tcp_rows_including_mapped_addresses() {
        let row = tcp6_row(
            MIB_TCP_STATE_ESTAB as u32,
            ("::1".parse().unwrap(), 40001),
            ("::ffff:127.0.0.1".parse().unwrap(), 18080),
            333,
        );
        let listener = tcp6_row(
            MIB_TCP_STATE_LISTEN as u32,
            ("::".parse().unwrap(), 18081),
            ("::".parse().unwrap(), 0),
            444,
        );
        let table = table_with_rows([row, listener]);
        let mut rows = Vec::new();
        parse_tcp_table(AF_INET6, &table, &mut rows).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].candidate.local, sa("[::1]:40001"));
        assert_eq!(rows[0].candidate.remote, Some(sa("[::ffff:127.0.0.1]:18080")));
        assert!(!rows[0].candidate.listening);
        assert_eq!(rows[0].pid, 333);
        assert_eq!(rows[1].candidate.local, sa("[::]:18081"));
        assert_eq!(rows[1].candidate.remote, None);
        assert!(rows[1].candidate.listening);
        assert_eq!(rows[1].pid, 444);
    }

    #[test]
    fn parses_udp_rows_for_both_families() {
        let table4 = table_with_rows([
            udp4_row((Ipv4Addr::UNSPECIFIED, 5353), 555),
            udp4_row((Ipv4Addr::new(127, 0, 0, 1), 5354), 0),
        ]);
        let mut rows4 = Vec::new();
        parse_udp_table(AF_INET, &table4, &mut rows4).unwrap();
        assert_eq!(rows4.len(), 2);
        assert_eq!(rows4[0].candidate.local, sa("0.0.0.0:5353"));
        assert_eq!(rows4[0].candidate.remote, None);
        assert!(!rows4[0].candidate.listening);
        assert!(rows4[0].candidate.has_owner);
        assert_eq!(rows4[0].pid, 555);
        assert!(!rows4[1].candidate.has_owner);
        assert_eq!(rows4[1].pid, 0);

        let table6 = table_with_rows([udp6_row(("::".parse().unwrap(), 5356), 666)]);
        let mut rows6 = Vec::new();
        parse_udp_table(AF_INET6, &table6, &mut rows6).unwrap();
        assert_eq!(rows6.len(), 1);
        assert_eq!(rows6[0].candidate.local, sa("[::]:5356"));
        assert_eq!(rows6[0].candidate.remote, None);
        assert!(!rows6[0].candidate.listening);
        assert!(rows6[0].candidate.has_owner);
        assert_eq!(rows6[0].pid, 666);
    }

    fn table_error<T>(result: io::Result<T>) -> io::Error {
        match result {
            Ok(_) => panic!("ожидалась ошибка"),
            Err(error) => error,
        }
    }

    #[test]
    fn table_entries_rejects_truncated_and_invalid_tables() {
        let empty = TableBuffer { words: Vec::new(), bytes: 0 };
        assert!(table_entries::<MIB_TCPROW_OWNER_PID>(&empty, 4).unwrap().is_empty());
        let short = TableBuffer { words: vec![0], bytes: 2 };
        assert_eq!(
            table_error(table_entries::<MIB_TCPROW_OWNER_PID>(&short, 4)).kind(),
            io::ErrorKind::InvalidData
        );
        let empty_header = table_buffer(0u32.to_ne_bytes().to_vec());
        assert!(table_entries::<MIB_TCPROW_OWNER_PID>(&empty_header, 4).unwrap().is_empty());
        let truncated = table_buffer(1u32.to_ne_bytes().to_vec());
        assert_eq!(
            table_error(table_entries::<MIB_TCPROW_OWNER_PID>(&truncated, 4)).kind(),
            io::ErrorKind::InvalidData
        );
        let wrong_size = TableBuffer { words: vec![1, 0], bytes: 8 };
        assert_eq!(
            table_error(table_entries::<MIB_TCPROW_OWNER_PID>(&wrong_size, 4)).kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn network_order_helpers_roundtrip() {
        let ip = Ipv4Addr::new(192, 0, 2, 5);
        assert_eq!(ipv4(u32::from_ne_bytes(ip.octets())), IpAddr::V4(ip));
        for value in [0u16, 1, 80, 3128, 65535] {
            assert_eq!(port(port_raw(value)), value);
        }
    }

    #[test]
    fn os_error_mapping_is_explicit() {
        assert_eq!(
            win32_error(ERROR_ACCESS_DENIED, "GetExtendedTcpTable").kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(win32_error(ERROR_NOT_FOUND, "GetExtendedTcpTable").kind(), io::ErrorKind::NotFound);
        assert_eq!(
            win32_error(ERROR_INVALID_PARAMETER, "GetExtendedTcpTable").kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(win32_error(ERROR_INVALID_HANDLE, "GetExtendedTcpTable").kind(), io::ErrorKind::NotFound);
        let expected_other = io::Error::from_raw_os_error(ERROR_INSUFFICIENT_BUFFER as i32).kind();
        assert_eq!(win32_error(ERROR_INSUFFICIENT_BUFFER, "GetExtendedTcpTable").kind(), expected_other);

        let denied =
            process_error(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32), "OpenProcess", 7);
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        assert!(denied.to_string().contains("PID 7"), "сообщение: {denied}");
        for code in [ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND] {
            let error =
                process_error(io::Error::from_raw_os_error(code as i32), "QueryFullProcessImageNameW", 9);
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
            assert!(error.to_string().contains("PID 9"), "сообщение: {error}");
        }
        let other_code = ERROR_INSUFFICIENT_BUFFER as i32;
        let other = process_error(io::Error::from_raw_os_error(other_code), "OpenProcess", 11);
        assert_eq!(other.kind(), io::Error::from_raw_os_error(other_code).kind());
        assert!(other.to_string().contains("PID 11"), "сообщение: {other}");
    }

    #[test]
    fn process_image_path_rejects_pid_zero() {
        let error = process_image_path(0).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("PID 0"), "сообщение: {error}");
    }

    #[test]
    fn get_table_treats_zero_size_insufficient_buffer_as_invalid_data() {
        let calls = std::cell::Cell::new(0u32);
        let error = table_error(get_table("GetExtendedTcpTable", |buf, size| {
            calls.set(calls.get() + 1);
            assert!(buf.is_null());
            // SAFETY: get_table передаёт валидный указатель на размер таблицы.
            unsafe { *size = 0 };
            ERROR_INSUFFICIENT_BUFFER
        }));
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("нулевым размером"), "сообщение: {error}");
        assert_eq!(calls.get(), 1);

        let calls = std::cell::Cell::new(0u32);
        let error = table_error(get_table("GetExtendedUdpTable", |buf, size| {
            let call = calls.get() + 1;
            calls.set(call);
            if call == 1 {
                assert!(buf.is_null());
                // SAFETY: get_table передаёт валидный указатель на размер таблицы.
                unsafe { *size = 16 };
                ERROR_INSUFFICIENT_BUFFER
            } else {
                assert!(!buf.is_null());
                // SAFETY: get_table передаёт валидный указатель на размер таблицы.
                unsafe { *size = 0 };
                ERROR_INSUFFICIENT_BUFFER
            }
        }));
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("нулевым размером"), "сообщение: {error}");
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn get_table_retries_and_returns_valid_buffer() {
        let calls = std::cell::Cell::new(0u32);
        let table = get_table("GetExtendedTcpTable", |buf, size| {
            let call = calls.get() + 1;
            calls.set(call);
            match call {
                1 => {
                    assert!(buf.is_null());
                    // SAFETY: get_table передаёт валидный указатель на размер таблицы.
                    unsafe { *size = 8 };
                    ERROR_INSUFFICIENT_BUFFER
                }
                2 => {
                    assert!(!buf.is_null());
                    // SAFETY: буфер выровнен под u32, размер 8 байт достаточен для записи.
                    unsafe {
                        buf.cast::<u32>().write(0x1122_3344);
                        *size = 16;
                    }
                    ERROR_INSUFFICIENT_BUFFER
                }
                _ => {
                    assert!(!buf.is_null());
                    // SAFETY: буфер выровнен под u32, размер 16 байт достаточен для записи.
                    unsafe {
                        buf.cast::<u32>().write(0x5566_7788);
                        *size = 12;
                    }
                    NO_ERROR
                }
            }
        })
        .unwrap();
        assert_eq!(calls.get(), 3);
        assert_eq!(table.bytes, 12);
        assert_eq!(table.words.len(), 4);
        assert_eq!(table.words[0], 0x5566_7788);
    }

    #[test]
    fn get_table_handles_empty_table_and_error_cases() {
        let empty = get_table("GetExtendedTcpTable", |buf, size| {
            assert!(buf.is_null());
            // SAFETY: get_table передаёт валидный указатель на размер таблицы.
            unsafe { *size = 0 };
            NO_ERROR
        })
        .unwrap();
        assert_eq!(empty.bytes, 0);
        assert!(empty.words.is_empty());

        let denied = table_error(get_table("GetExtendedTcpTable", |_, size| {
            // SAFETY: get_table передаёт валидный указатель на размер таблицы.
            unsafe { *size = 0 };
            ERROR_ACCESS_DENIED
        }));
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);

        let huge = table_error(get_table("GetExtendedUdpTable", |_, size| {
            // SAFETY: get_table передаёт валидный указатель на размер таблицы.
            unsafe { *size = u32::try_from(MAX_TABLE_BYTES + 1).unwrap() };
            ERROR_INSUFFICIENT_BUFFER
        }));
        assert_eq!(huge.kind(), io::ErrorKind::InvalidData);
        assert!(huge.to_string().contains("слишком большой"), "сообщение: {huge}");

        let calls = std::cell::Cell::new(0u32);
        let oversized = table_error(get_table("GetExtendedTcpTable", |buf, size| {
            let call = calls.get() + 1;
            calls.set(call);
            if call == 1 {
                assert!(buf.is_null());
                // SAFETY: get_table передаёт валидный указатель на размер таблицы.
                unsafe { *size = 4 };
                ERROR_INSUFFICIENT_BUFFER
            } else {
                // SAFETY: get_table передаёт валидный указатель на размер таблицы.
                unsafe { *size = 8 };
                NO_ERROR
            }
        }));
        assert_eq!(oversized.kind(), io::ErrorKind::InvalidData);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn udp_equal_rank_with_different_pids_is_ambiguous() {
        let table = table_with_rows([
            udp4_row((Ipv4Addr::new(127, 0, 0, 1), 5353), 1001),
            udp4_row((Ipv4Addr::new(127, 0, 0, 1), 5353), 1002),
        ]);
        let mut rows = Vec::new();
        parse_udp_table(AF_INET, &table, &mut rows).unwrap();
        assert_eq!(rows.len(), 2);
        let query = LocalSocket::udp(sa("127.0.0.1:5353"), None);
        let error =
            choose_candidate_with_owner(rows.iter(), &query, |row| &row.candidate, |row| u64::from(row.pid))
                .err()
                .expect("равный ранг UDP с разными PID должен быть неоднозначным");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("неоднозначный UDP-сокет"), "сообщение: {error}");

        let same_pid = table_with_rows([
            udp4_row((Ipv4Addr::new(127, 0, 0, 1), 5354), 2001),
            udp4_row((Ipv4Addr::new(127, 0, 0, 1), 5354), 2001),
        ]);
        let mut rows_same = Vec::new();
        parse_udp_table(AF_INET, &same_pid, &mut rows_same).unwrap();
        let query = LocalSocket::udp(sa("127.0.0.1:5354"), None);
        let chosen = choose_candidate_with_owner(
            rows_same.iter(),
            &query,
            |row| &row.candidate,
            |row| u64::from(row.pid),
        )
        .unwrap()
        .expect("строки с тем же PID должны выбираться без неоднозначности");
        assert_eq!(chosen.pid, 2001);

        let ranked = table_with_rows([
            udp4_row((Ipv4Addr::UNSPECIFIED, 5355), 3001),
            udp4_row((Ipv4Addr::new(127, 0, 0, 1), 5355), 3002),
        ]);
        let mut rows_ranked = Vec::new();
        parse_udp_table(AF_INET, &ranked, &mut rows_ranked).unwrap();
        let query = LocalSocket::udp(sa("127.0.0.1:5355"), None);
        let chosen = choose_candidate_with_owner(
            rows_ranked.iter(),
            &query,
            |row| &row.candidate,
            |row| u64::from(row.pid),
        )
        .unwrap()
        .expect("точный локальный адрес важнее wildcard того же порта");
        assert_eq!(chosen.pid, 3002);
    }
}
