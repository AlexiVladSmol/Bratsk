//! Замечание P2 ревью PR #43: сброс кэша таблицы маршрутов во время
//! медленного снимка не должен приводить к записи устаревшей таблицы.
//!
//! Все сценарии синтетические: поддельная `RouteTable` возвращает разные
//! версии таблицы и управляемо задерживает первый снимок через `Condvar`.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bratsk_platform::{InterfaceSelector, RouteRow, RouteTable};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn rows(if_index: u32) -> Vec<RouteRow> {
    vec![RouteRow { prefix: "0.0.0.0/0".parse().unwrap(), if_index, next_hop: None, metric: 10 }]
}

struct Gate {
    state: Mutex<(bool, bool)>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self { state: Mutex::new((false, false)), cv: Condvar::new() })
    }

    /// Блокирует первый снимок до `release()`.
    fn enter(&self) {
        let mut g = self.state.lock().unwrap();
        g.0 = true;
        self.cv.notify_all();
        let start = Instant::now();
        while !g.1 {
            let left = Duration::from_secs(5).saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            let (guard, _) = self.cv.wait_timeout(g, left).unwrap();
            g = guard;
        }
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.state.lock().unwrap();
        while !g.0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self.cv.wait_timeout(g, deadline - now).unwrap();
            g = guard;
        }
        true
    }

    fn release(&self) {
        let mut g = self.state.lock().unwrap();
        g.1 = true;
        self.cv.notify_all();
    }
}

/// Таблица, у которой первый снимок задерживается и возвращает `first_if`,
/// а все последующие снимки сразу возвращают `later_if`.
struct VersionedTable {
    calls: AtomicUsize,
    gate: Arc<Gate>,
    first_if: u32,
    later_if: u32,
}

impl VersionedTable {
    fn new(first_if: u32, later_if: u32) -> (Arc<Self>, Arc<Gate>) {
        let gate = Gate::new();
        let table = Arc::new(Self { calls: AtomicUsize::new(0), gate: gate.clone(), first_if, later_if });
        (table, gate)
    }
}

impl RouteTable for VersionedTable {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 1 {
            self.gate.enter();
            Ok(rows(self.first_if))
        } else {
            Ok(rows(self.later_if))
        }
    }
}

/// `invalidate()` во время синхронного снимка должен отменить запись
/// устаревшей таблицы в кэш: следующий `route_for()` обязан сделать новый
/// снимок и увидеть новую таблицу.
#[test]
fn invalidate_during_snapshot_is_not_overwritten_by_stale_rows() {
    let (table, gate) = VersionedTable::new(7, 9);
    let selector = Arc::new(InterfaceSelector::new(table.clone()));

    let sel = selector.clone();
    let worker = std::thread::spawn(move || sel.route_for(ip("8.8.8.8")));
    assert!(gate.wait_entered(Duration::from_secs(2)), "снимок таблицы не начался");

    selector.invalidate();
    gate.release();

    let first = worker.join().expect("поток route_for").expect("первый маршрут");
    assert_eq!(first.if_index, 7);

    let second = selector.route_for(ip("8.8.8.8")).expect("маршрут после сброса кэша");
    assert_eq!(
        second.if_index, 9,
        "устаревший снимок, завершившийся после invalidate(), не должен попасть в кэш"
    );
    assert_eq!(
        table.calls.load(Ordering::SeqCst),
        2,
        "после invalidate() во время снимка нужен свежий снимок таблицы"
    );
}

/// Снимок, начатый до `invalidate()`, завершается позже более свежего
/// снимка и не должен перезаписывать свежий кэш.
#[test]
fn stale_snapshot_does_not_overwrite_newer_cached_rows() {
    let (table, gate) = VersionedTable::new(10, 20);
    let selector = Arc::new(InterfaceSelector::new(table.clone()));

    let sel = selector.clone();
    let worker = std::thread::spawn(move || sel.route_for(ip("8.8.8.8")));
    assert!(gate.wait_entered(Duration::from_secs(2)), "первый снимок не начался");

    selector.invalidate();
    // Пока старый снимок заблокирован, новый снимок успевает завершиться
    // и попасть в кэш.
    let fresh = selector.route_for(ip("8.8.8.8")).expect("свежий маршрут");
    assert_eq!(fresh.if_index, 20);
    assert_eq!(table.calls.load(Ordering::SeqCst), 2);

    gate.release();
    let stale = worker.join().expect("поток route_for").expect("устаревший маршрут");
    assert_eq!(stale.if_index, 10);

    let next = selector.route_for(ip("8.8.8.8")).expect("маршрут из кэша");
    assert_eq!(next.if_index, 20, "устаревший снимок не должен перезаписать уже сохранённый свежий кэш");
    assert_eq!(table.calls.load(Ordering::SeqCst), 2, "свежий кэш должен использоваться без лишнего снимка");
}

/// `set_excluded()` во время асинхронного снимка: результат устаревшего
/// снимка не должен кэшироваться, иначе следующий выбор маршрута не увидит
/// новую таблицу.
#[tokio::test]
async fn set_excluded_during_async_snapshot_forces_fresh_table() {
    let (table, gate) = VersionedTable::new(40, 9);
    let selector = Arc::new(InterfaceSelector::new(table.clone()));

    let sel = selector.clone();
    let task = tokio::spawn(async move { sel.route_for_async(ip("8.8.8.8")).await });

    let gate_wait = gate.clone();
    let entered = tokio::task::spawn_blocking(move || gate_wait.wait_entered(Duration::from_secs(2)))
        .await
        .expect("ожидание снимка");
    assert!(entered, "асинхронный снимок не начался");

    selector.set_excluded(vec![40]);
    gate.release();
    let _ = task.await.expect("задача route_for_async не должна паниковать");

    let second = tokio::time::timeout(Duration::from_secs(2), selector.route_for_async(ip("8.8.8.8")))
        .await
        .expect("route_for_async не должен зависнуть")
        .expect("после свежего снимка маршрут должен найтись");
    assert_eq!(
        second.if_index, 9,
        "после set_excluded() устаревший снимок не должен обслуживать новые вызовы"
    );
    assert_eq!(
        table.calls.load(Ordering::SeqCst),
        2,
        "после set_excluded() во время снимка нужен свежий снимок таблицы"
    );
}

/// Отмена `route_for_async()` не отменяет уже запущенный `spawn_blocking`
/// снимок. Если снимок завершается после `invalidate()`, он не должен
/// заполнить кэш устаревшей таблицей.
#[tokio::test]
async fn cancelled_async_snapshot_does_not_repopulate_cache_after_invalidate() {
    let (table, gate) = VersionedTable::new(10, 20);
    let selector = Arc::new(InterfaceSelector::new(table.clone()));

    let sel = selector.clone();
    let task = tokio::spawn(async move { sel.route_for_async(ip("8.8.8.8")).await });

    let gate_wait = gate.clone();
    let entered = tokio::task::spawn_blocking(move || gate_wait.wait_entered(Duration::from_secs(2)))
        .await
        .expect("ожидание снимка");
    assert!(entered, "асинхронный снимок не начался");

    task.abort();
    let _ = task.await;

    selector.invalidate();
    gate.release();
    // Даём фоновой blocking-задаче завершиться и записать кэш, если
    // реализация ошибочно позволяет ей это сделать.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let fresh = tokio::time::timeout(Duration::from_secs(2), selector.route_for_async(ip("8.8.8.8")))
        .await
        .expect("route_for_async не должен зависнуть")
        .expect("маршрут после сброса кэша");
    assert_eq!(
        fresh.if_index, 20,
        "снимок отменённой задачи, завершившийся после invalidate(), не должен кэшироваться"
    );
    assert_eq!(
        table.calls.load(Ordering::SeqCst),
        2,
        "после отменённого устаревшего снимка нужен новый снимок таблицы"
    );
}
