//! Таблица маршрутов и выбор интерфейса «в обход туннеля».
//!
//! Когда на этапе 4 появится TUN-адаптер, он заберёт себе маршруты
//! 0.0.0.0/1 и 128.0.0.0/1. Собственные соединения Bratsk должны идти так,
//! как шли бы без него: поэтому маршрут выбирается по обычным правилам
//! (самый длинный префикс, затем наименьшая метрика), но интерфейсы TUN из
//! рассмотрения исключаются. Так корректно работают и локальная сеть, и
//! корпоративный VPN, а не только маршрут по умолчанию.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Префикс сети, например `10.0.0.0/8` или `2001:db8::/32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpPrefix {
    addr: IpAddr,
    len: u8,
}

impl IpPrefix {
    /// Создаёт префикс; биты адреса за пределами длины обнуляются.
    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if len > max {
            return None;
        }
        Some(Self { addr: mask(addr, len), len })
    }

    /// Префикс одного адреса (/32 или /128).
    pub fn host(addr: IpAddr) -> Self {
        Self { addr, len: if addr.is_ipv4() { 32 } else { 128 } }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    pub fn is_default(&self) -> bool {
        self.len == 0
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.len) == self.addr
    }
}

fn mask(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for IpPrefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, l) = s.split_once('/').ok_or_else(|| format!("нет длины префикса: {s}"))?;
        let addr: IpAddr = a.parse().map_err(|_| format!("некорректный адрес: {s}"))?;
        let len: u8 = l.parse().map_err(|_| format!("некорректная длина: {s}"))?;
        IpPrefix::new(addr, len).ok_or_else(|| format!("слишком длинный префикс: {s}"))
    }
}

impl Serialize for IpPrefix {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpPrefix {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Строка таблицы маршрутов.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteRow {
    pub prefix: IpPrefix,
    pub if_index: u32,
    /// Шлюз; `None` — сеть доступна напрямую (on-link).
    pub next_hop: Option<IpAddr>,
    /// Итоговая метрика: метрика маршрута + метрика интерфейса (как в Windows).
    pub metric: u32,
}

/// Лучший маршрут до `dest`, не проходящий через интерфейсы `exclude`.
pub fn best_route<'a>(rows: &'a [RouteRow], dest: IpAddr, exclude: &[u32]) -> Option<&'a RouteRow> {
    rows.iter()
        .filter(|r| r.prefix.contains(dest) && !exclude.contains(&r.if_index))
        .min_by(|a, b| b.prefix.prefix_len().cmp(&a.prefix.prefix_len()).then(a.metric.cmp(&b.metric)))
}

/// Источник таблицы маршрутов (Windows: `GetIpForwardTable2`).
pub trait RouteTable: Send + Sync + 'static {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>>;
}

/// Снимок таблицы маршрутов и время его получения для кэша.
type CachedTable = Option<(Instant, Arc<Vec<RouteRow>>)>;

/// Выбирает интерфейс для собственных соединений Bratsk.
///
/// Таблица кэшируется на [`CACHE_TTL`]: соединений к прокси много, а
/// запрашивать таблицу у ОС на каждое — лишняя работа. При смене сети
/// (Wi-Fi ↔ кабель) кэш можно сбросить явно через [`Self::invalidate`].
pub struct InterfaceSelector {
    table: Arc<dyn RouteTable>,
    excluded: RwLock<Vec<u32>>,
    cache: Arc<Mutex<CachedTable>>,
    /// Сериализует обновление кэша в асинхронном пути, не удерживая
    /// общую блокировку кэша во время медленного снимка таблицы.
    refresh: tokio::sync::Mutex<()>,
}

pub const CACHE_TTL: Duration = Duration::from_secs(2);

impl InterfaceSelector {
    pub fn new(table: Arc<dyn RouteTable>) -> Self {
        Self {
            table,
            excluded: RwLock::new(Vec::new()),
            cache: Arc::new(Mutex::new(None)),
            refresh: tokio::sync::Mutex::new(()),
        }
    }

    /// Интерфейсы, через которые свои соединения идти не должны (наш TUN).
    pub fn set_excluded(&self, if_indexes: Vec<u32>) {
        *self.excluded.write().unwrap() = if_indexes;
        self.invalidate();
    }

    pub fn excluded(&self) -> Vec<u32> {
        self.excluded.read().unwrap().clone()
    }

    pub fn invalidate(&self) {
        *self.cache.lock().unwrap() = None;
    }

    /// Синхронный выбор маршрута. Может заблокировать вызывающий поток на
    /// время снимка таблицы маршрутов; из асинхронного кода используйте
    /// [`Self::route_for_async`].
    pub fn route_for(&self, dest: IpAddr) -> io::Result<RouteRow> {
        let rows = match self.cached_rows() {
            Some(rows) => rows,
            None => {
                let rows = Arc::new(self.table.snapshot()?);
                *self.cache.lock().unwrap() = Some((Instant::now(), rows.clone()));
                rows
            }
        };
        self.pick_route(&rows, dest)
    }

    /// Асинхронный выбор маршрута: медленный снимок таблицы выполняется в
    /// пуле блокирующих задач, а общая блокировка кэша удерживается только
    /// на чтение и запись готового значения.
    pub async fn route_for_async(&self, dest: IpAddr) -> io::Result<RouteRow> {
        let rows = match self.cached_rows() {
            Some(rows) => rows,
            None => self.refresh_rows().await?,
        };
        self.pick_route(&rows, dest)
    }

    fn cached_rows(&self) -> Option<Arc<Vec<RouteRow>>> {
        let cache = self.cache.lock().unwrap();
        match cache.as_ref() {
            Some((t, rows)) if t.elapsed() < CACHE_TTL => Some(rows.clone()),
            _ => None,
        }
    }

    fn pick_route(&self, rows: &[RouteRow], dest: IpAddr) -> io::Result<RouteRow> {
        let excluded = self.excluded.read().unwrap();
        best_route(rows, dest, &excluded).cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!("нет маршрута до {dest} в обход туннеля"),
            )
        })
    }

    async fn refresh_rows(&self) -> io::Result<Arc<Vec<RouteRow>>> {
        let _guard = self.refresh.lock().await;
        if let Some(rows) = self.cached_rows() {
            return Ok(rows);
        }
        let table = self.table.clone();
        let cache = self.cache.clone();
        tokio::task::spawn_blocking(move || {
            let rows = Arc::new(table.snapshot()?);
            *cache.lock().unwrap() = Some((Instant::now(), rows.clone()));
            Ok::<_, io::Error>(rows)
        })
        .await
        .map_err(|e| io::Error::other(format!("снимок таблицы маршрутов: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> IpPrefix {
        s.parse().unwrap()
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn row(prefix: &str, if_index: u32, gw: Option<&str>, metric: u32) -> RouteRow {
        RouteRow { prefix: p(prefix), if_index, next_hop: gw.map(ip), metric }
    }

    #[test]
    fn prefix_basics() {
        assert_eq!(p("10.1.2.3/8").to_string(), "10.0.0.0/8");
        assert!(p("10.0.0.0/8").contains(ip("10.200.0.1")));
        assert!(!p("10.0.0.0/8").contains(ip("11.0.0.1")));
        assert!(p("0.0.0.0/0").contains(ip("1.2.3.4")));
        assert!(!p("0.0.0.0/0").contains(ip("::1")), "IPv4-префикс не покрывает IPv6");
        assert!(p("2001:db8::/32").contains(ip("2001:db8:1::5")));
        assert!("10.0.0.0/33".parse::<IpPrefix>().is_err());
        assert_eq!(IpPrefix::host(ip("1.2.3.4")).to_string(), "1.2.3.4/32");
    }

    /// Типичная машина: Wi-Fi (if 7), VPN в корп. сеть (if 12), наш TUN (if 40).
    fn table() -> Vec<RouteRow> {
        vec![
            row("0.0.0.0/0", 7, Some("192.168.1.1"), 35),
            row("192.168.1.0/24", 7, None, 35),
            row("10.0.0.0/8", 12, Some("10.8.0.1"), 5),
            // TUN забирает весь интернет двумя половинками и имеет низкую метрику
            row("0.0.0.0/1", 40, None, 1),
            row("128.0.0.0/1", 40, None, 1),
            row("::/0", 7, Some("fe80::1"), 35),
        ]
    }

    #[test]
    fn without_exclusion_tun_wins() {
        let t = table();
        assert_eq!(best_route(&t, ip("8.8.8.8"), &[]).unwrap().if_index, 40);
    }

    #[test]
    fn tun_excluded_falls_back_to_physical_default() {
        let t = table();
        let r = best_route(&t, ip("8.8.8.8"), &[40]).unwrap();
        assert_eq!((r.if_index, r.next_hop), (7, Some(ip("192.168.1.1"))));
    }

    #[test]
    fn vpn_and_lan_routes_respected() {
        let t = table();
        assert_eq!(best_route(&t, ip("10.20.30.40"), &[40]).unwrap().if_index, 12);
        let lan = best_route(&t, ip("192.168.1.50"), &[40]).unwrap();
        assert_eq!((lan.if_index, lan.next_hop), (7, None));
        assert_eq!(best_route(&t, ip("2a00::1"), &[40]).unwrap().if_index, 7);
    }

    #[test]
    fn metric_breaks_ties() {
        let t =
            vec![row("0.0.0.0/0", 7, Some("192.168.1.1"), 50), row("0.0.0.0/0", 9, Some("172.16.0.1"), 20)];
        assert_eq!(best_route(&t, ip("1.1.1.1"), &[]).unwrap().if_index, 9);
    }

    #[test]
    fn no_route_when_only_tun() {
        let t = vec![row("0.0.0.0/1", 40, None, 1), row("128.0.0.0/1", 40, None, 1)];
        assert!(best_route(&t, ip("8.8.8.8"), &[40]).is_none());
    }

    struct Counting(std::sync::atomic::AtomicUsize, Vec<RouteRow>);
    impl RouteTable for Counting {
        fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.1.clone())
        }
    }

    #[test]
    fn selector_caches_and_excludes() {
        let src = Arc::new(Counting(Default::default(), table()));
        let sel = InterfaceSelector::new(src.clone());
        assert_eq!(sel.route_for(ip("8.8.8.8")).unwrap().if_index, 40);
        assert_eq!(sel.route_for(ip("1.1.1.1")).unwrap().if_index, 40);
        assert_eq!(src.0.load(std::sync::atomic::Ordering::SeqCst), 1, "таблица должна кэшироваться");
        sel.set_excluded(vec![40]);
        assert_eq!(sel.route_for(ip("8.8.8.8")).unwrap().if_index, 7);
        assert_eq!(src.0.load(std::sync::atomic::Ordering::SeqCst), 2, "смена исключений сбрасывает кэш");
    }

    #[test]
    fn prefix_serde_roundtrip() {
        let j = serde_json::to_string(&p("10.0.0.0/8")).unwrap();
        assert_eq!(j, "\"10.0.0.0/8\"");
        assert_eq!(serde_json::from_str::<IpPrefix>(&j).unwrap(), p("10.0.0.0/8"));
    }
}
