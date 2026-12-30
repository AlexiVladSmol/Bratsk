//! B16 (#24): общий бюджет попыток подключения и неблокирующее обновление
//! таблицы маршрутов.
//!
//! Все сценарии синтетические: используется локальный loopback и поддельная
//! таблица маршрутов, внешняя сеть не нужна.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bratsk_core::dialer::Dialer;
use bratsk_platform::{InterfaceSelector, ProtectedDialer, RouteRow, RouteTable, SocketBinder};
use socket2::Socket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[cfg(target_os = "linux")]
fn warmed_selector() -> Arc<InterfaceSelector> {
    let selector = Arc::new(InterfaceSelector::new(Arc::new(StaticTable)));
    selector.set_excluded(vec![40]);
    // Прогреваем кэш маршрутов, чтобы проверки бюджета не зависели от
    // планировщика `spawn_blocking` при управляемом времени.
    let route = selector.route_for("127.0.0.1".parse().unwrap()).unwrap();
    assert_eq!(route.if_index, 1);
    selector
}

fn physical_rows() -> Vec<RouteRow> {
    vec![
        // «физический» loopback
        RouteRow { prefix: "127.0.0.0/8".parse().unwrap(), if_index: 1, next_hop: None, metric: 50 },
        // «TUN» с более длинным префиксом и меньшей метрикой — должен быть обойдён
        RouteRow { prefix: "127.0.0.0/9".parse().unwrap(), if_index: 40, next_hop: None, metric: 1 },
    ]
}

/// Управляемая задержка внутри синхронного `RouteTable::snapshot`.
struct Gate {
    state: Mutex<(bool, bool)>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self { state: Mutex::new((false, false)), cv: Condvar::new() })
    }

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

    fn wait_reached(&self, timeout: Duration) -> bool {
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

struct GatedTable(Arc<Gate>);
impl RouteTable for GatedTable {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
        self.0.enter();
        Ok(physical_rows())
    }
}

#[cfg(target_os = "linux")]
struct StaticTable;
#[cfg(target_os = "linux")]
impl RouteTable for StaticTable {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
        Ok(physical_rows())
    }
}

#[derive(Default)]
struct RecordingBinder(Mutex<Vec<(u32, bool)>>);
impl SocketBinder for RecordingBinder {
    fn bind_to_interface(&self, _s: &Socket, if_index: u32, ipv6: bool) -> io::Result<()> {
        self.0.lock().unwrap().push((if_index, ipv6));
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn syn_sent_to_port(port: u16) -> usize {
    let needle = format!(":{port:04X}");
    let mut count = 0;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[3] == "02" && fields[2].ends_with(&needle) {
                count += 1;
            }
        }
    }
    count
}

#[cfg(target_os = "linux")]
async fn wait_no_syn_sent(port: u16) {
    for _ in 0..50 {
        if syn_sent_to_port(port) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("остались соединения в SYN_SENT к порту {port}: {}", syn_sent_to_port(port));
}

async fn echo() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    a
}

/// Медленный `snapshot()` таблицы маршрутов не должен занимать единственный
/// рабочий поток Tokio: остальные async-задачи продолжают исполняться.
#[tokio::test(flavor = "current_thread")]
async fn slow_route_snapshot_does_not_block_async_tasks() {
    let gate = Gate::new();
    let selector = Arc::new(InterfaceSelector::new(Arc::new(GatedTable(gate.clone()))));
    selector.set_excluded(vec![40]);
    let binder = Arc::new(RecordingBinder::default());
    let dialer = ProtectedDialer::new(selector, binder.clone());
    let addr = echo().await;

    let ticks = Arc::new(AtomicUsize::new(0));
    let sink = ticks.clone();
    let ticker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            sink.fetch_add(1, Ordering::Relaxed);
        }
    });

    let dial = tokio::spawn(async move { dialer.dial("127.0.0.1", addr.port()).await });

    // Освобождаем snapshot из отдельного системного потока, чтобы проверка
    // завершилась, даже если реализация всё ещё блокирует рабочий поток Tokio.
    let releaser = gate.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        releaser.release();
    });

    let stream = dial.await.expect("задача dial не должна паниковать");
    let observed = ticks.load(Ordering::Relaxed);
    ticker.abort();
    assert!(stream.is_ok(), "dial до доступного loopback не удался: {stream:?}");
    assert!(observed >= 5, "медленная таблица маршрутов остановила другие async-задачи: тиков {observed}");
    assert_eq!(
        *binder.0.lock().unwrap(),
        vec![(1, false)],
        "сокет должен быть привязан к физическому интерфейсу"
    );
}

/// Обновление таблицы маршрутов не должно удерживать общую блокировку
/// селектора: `invalidate()` обязан возвращаться, пока медленный `snapshot()`
/// ещё выполняется.
#[test]
fn slow_route_snapshot_does_not_hold_selector_lock() {
    let gate = Gate::new();
    let selector = Arc::new(InterfaceSelector::new(Arc::new(GatedTable(gate.clone()))));

    let sel = selector.clone();
    let route_thread = std::thread::spawn(move || sel.route_for("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(gate.wait_reached(Duration::from_secs(1)), "snapshot маршрутов не начался");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let sel = selector.clone();
    std::thread::spawn(move || {
        sel.invalidate();
        let _ = done_tx.send(());
    });
    let returned_promptly = done_rx.recv_timeout(Duration::from_millis(200)).is_ok();

    gate.release();
    let route = route_thread.join().expect("поток route_for").expect("маршрут до loopback");
    assert_eq!(route.if_index, 40, "без исключений должен выбираться TUN-маршрут");
    assert!(returned_promptly, "invalidate() ждал завершения медленного snapshot под общей блокировкой");
}

/// `set_excluded()` также не должен ждать медленный `snapshot()` под общей
/// блокировкой кэша.
#[test]
fn slow_route_snapshot_does_not_block_set_excluded() {
    let gate = Gate::new();
    let selector = Arc::new(InterfaceSelector::new(Arc::new(GatedTable(gate.clone()))));

    let sel = selector.clone();
    let route_thread = std::thread::spawn(move || sel.route_for("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(gate.wait_reached(Duration::from_secs(1)), "snapshot маршрутов не начался");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let sel = selector.clone();
    std::thread::spawn(move || {
        sel.set_excluded(vec![40]);
        let _ = done_tx.send(());
    });
    let returned_promptly = done_rx.recv_timeout(Duration::from_millis(200)).is_ok();

    gate.release();
    route_thread.join().expect("поток route_for").expect("маршрут до loopback");
    assert!(returned_promptly, "set_excluded() ждал завершения медленного snapshot под общей блокировкой");
}

/// Занимает очередь accept у слушателя с backlog=0: следующее подключение
/// к этому адресу зависает в SYN без внешней сети.
#[cfg(target_os = "linux")]
fn hanging_listener(ip: &str, port: u16) -> (std::net::TcpListener, std::net::TcpStream) {
    use socket2::{Domain, Protocol, Type};

    let addr: std::net::SocketAddr = format!("{ip}:{port}").parse().unwrap();
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).unwrap();
    sock.set_reuse_address(true).unwrap();
    sock.bind(&addr.into()).unwrap();
    sock.listen(0).unwrap();
    let listener: std::net::TcpListener = sock.into();
    let port = listener.local_addr().unwrap().port();
    let fill = std::net::TcpStream::connect((ip, port)).expect("очередь accept должна принять один сокет");
    (listener, fill)
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn single_hanging_address_timeout_uses_controlled_time() {
    let (listener, _fill) = hanging_listener("127.0.0.2", 0);
    let port = listener.local_addr().unwrap().port();
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = ProtectedDialer::new(warmed_selector(), binder.clone());
    dialer.connect_timeout = Duration::from_secs(10);

    let started = tokio::time::Instant::now();
    let res = dialer.connect_addr(std::net::SocketAddr::from(([127, 0, 0, 2], port))).await;
    let elapsed = started.elapsed();
    let err = res.expect_err("подключение к переполненной очереди должно завершиться таймаутом");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(
        elapsed >= Duration::from_secs(10) && elapsed < Duration::from_secs(11),
        "таймаут должен отсчитываться управляемым временем: {elapsed:?}"
    );
    assert_eq!(*binder.0.lock().unwrap(), vec![(1, false)]);
}

/// Отмена `dial` должна закрыть незавершённое соединение и не оставлять
/// отложенных повторных попыток.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn cancelled_dial_closes_socket_and_leaves_no_retries() {
    let (listener, _fill) = hanging_listener("127.0.0.2", 0);
    let port = listener.local_addr().unwrap().port();
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = ProtectedDialer::new(warmed_selector(), binder.clone());
    dialer.connect_timeout = Duration::from_secs(10);

    let timed_out =
        tokio::time::timeout(Duration::from_millis(50), dialer.dial("127.0.0.2", port)).await.is_err();
    assert!(timed_out, "dial к зависшему адресу должен быть отменён внешним таймаутом");
    assert!(!binder.0.lock().unwrap().is_empty(), "попытка должна успеть начаться");
    wait_no_syn_sent(port).await;

    // Managed time: если реализация оставила таймер/фоновую попытку, после
    // сдвига времени появилась бы новая попытка.
    let attempts = binder.0.lock().unwrap().len();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(binder.0.lock().unwrap().len(), attempts, "после отмены не должно быть новых попыток");
    drop(listener);
}
