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
    pub fn add_proxy(&self, ips: impl IntoIterator<Item = IpAddr>, port: u16) {
        let mut e = self.endpoints.write().unwrap();
        e.extend(ips.into_iter().map(|ip| SocketAddr::new(ip, port)));
    }

    pub fn clear(&self) {
        self.endpoints.write().unwrap().clear();
    }

    pub fn endpoints(&self) -> Vec<SocketAddr> {
        self.endpoints.read().unwrap().iter().copied().collect()
    }

    /// `true`, если перехваченное соединение к `dest` — петля и его надо сбросить.
    pub fn is_loop(&self, dest: SocketAddr) -> bool {
        let hit = self.endpoints.read().unwrap().contains(&dest);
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
