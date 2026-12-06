//! Преобразования `SOCKADDR_INET` ↔ `IpAddr`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

pub(crate) fn to_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: поле объединения выбирается по si_family, которое общее для всех вариантов.
    unsafe {
        match sa.si_family {
            AF_INET => {
                // S_addr хранится в сетевом порядке байт.
                let raw = sa.Ipv4.sin_addr.S_un.S_addr;
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))))
            }
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

pub(crate) fn from_ip(ip: IpAddr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(a) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from(a).to_be();
        }
        IpAddr::V6(a) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = a.octets();
        }
    }
    sa
}

/// «Нулевой» адрес нужного семейства (для on-link маршрутов без шлюза).
pub(crate) fn unspecified(v6: bool) -> SOCKADDR_INET {
    from_ip(if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) })
}
