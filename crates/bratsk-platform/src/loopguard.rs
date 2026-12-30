//! Последний рубеж против петли.
//!
//! Защищённые сокеты ([`crate::protect`]) и маршруты-исключения не дают
//! трафику Bratsk попасть в собственный TUN. Если же из-за ошибки или
//! внешней программы, поменявшей маршруты, перехваченное соединение всё-таки
//! направлено на сам прокси-сервер, отправлять его в прокси нельзя: каждое
//! такое соединение породит новое, и так до исчерпания портов. Его нужно
//! сбросить и громко сообщить в лог.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

#[derive(Default)]
pub struct LoopGuard {
    endpoints: RwLock<HashSet<SocketAddr>>,
    hits: AtomicU64,
}

impl LoopGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Регистрирует адреса прокси-сервера (все IP, в которые разрешилось имя).
    ///
    /// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) хранится как эквивалентный IPv4,
    /// чтобы один и тот же адрес в двух представлениях определялся одинаково.
    pub fn add_proxy(&self, ips: impl IntoIterator<Item = IpAddr>, port: u16) {
        let mut e = self.endpoints.write().unwrap();
        e.extend(ips.into_iter().map(|ip| SocketAddr::new(normalize_ip(ip), port)));
    }

    pub fn clear(&self) {
        self.endpoints.write().unwrap().clear();
    }

    pub fn endpoints(&self) -> Vec<SocketAddr> {
        self.endpoints.read().unwrap().iter().copied().collect()
    }

    /// `true`, если перехваченное соединение к `dest` — петля и его надо сбросить.
    pub fn is_loop(&self, dest: SocketAddr) -> bool {
        let key = normalize_socket_addr(dest);
        let hit = self.endpoints.read().unwrap().contains(&key);
        if hit {
            let n = self.hits.fetch_add(1, Ordering::Relaxed) + 1;
            // Не заливаем лог: первые случаи и далее каждый сотый.
            if n <= 3 || n.is_multiple_of(100) {
                tracing::error!(
                    "обнаружена петля: перехвачено соединение к самому прокси {dest} \
                     (случай №{n}) — соединение сброшено. Проверьте маршруты и \
                     другие VPN/прокси-программы"
                );
            }
        }
        hit
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
}

/// Приводит IPv4-mapped IPv6 (`::ffff:a.b.c.d`) к IPv4; нативный IPv6 и
/// IPv4-совместимые адреса (`::a.b.c.d`) не меняет.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Нормализует адрес для поиска в наборе петель, сохраняя порт и параметры
/// нативного IPv6 (включая scope id).
fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_only_proxy_endpoints() {
        let g = LoopGuard::new();
        g.add_proxy(["10.0.0.5".parse().unwrap(), "2001:db8::5".parse().unwrap()], 3128);
        assert!(g.is_loop("10.0.0.5:3128".parse().unwrap()));
        assert!(g.is_loop("[2001:db8::5]:3128".parse().unwrap()));
        assert!(!g.is_loop("10.0.0.5:443".parse().unwrap()), "другой порт того же хоста — не петля");
        assert!(!g.is_loop("10.0.0.6:3128".parse().unwrap()));
        assert_eq!(g.hits(), 2);
    }
}
