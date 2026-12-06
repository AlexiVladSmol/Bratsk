use std::io;
use std::os::windows::io::AsRawSocket;

use socket2::Socket;
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
};

use crate::protect::SocketBinder;

/// Привязка сокета к интерфейсу через `IP_UNICAST_IF`.
///
/// Тонкость Windows: для IPv4 индекс передаётся в **сетевом** порядке байт,
/// а для IPv6 — в обычном.
pub struct UnicastIfBinder;

impl SocketBinder for UnicastIfBinder {
    fn bind_to_interface(&self, sock: &Socket, if_index: u32, ipv6: bool) -> io::Result<()> {
        let s = sock.as_raw_socket() as SOCKET;
        let (level, opt, value) = if ipv6 {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
        } else {
            (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
        };
        let rc = unsafe {
            setsockopt(s, level, opt, &value as *const u32 as *const u8, std::mem::size_of::<u32>() as i32)
        };
        if rc != 0 {
            let code = unsafe { WSAGetLastError() };
            return Err(io::Error::new(
                io::Error::from_raw_os_error(code).kind(),
                format!("привязка сокета к интерфейсу {if_index}: {}", io::Error::from_raw_os_error(code)),
            ));
        }
        Ok(())
    }
}
