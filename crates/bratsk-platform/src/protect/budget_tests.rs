//! B16 (#24): перебор адресов `ProtectedDialer` укладывается в общий бюджет
//! `connect_timeout`, а лишние попытки не остаются после успеха или отмены.
//!
//! Для детерминированного воспроизведения недоступных адресов без внешней
//! сети используется loopback-слушатель с переполненной очередью accept и
//! управляемое время Tokio.

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bratsk_core::dialer::Dialer;
use socket2::Socket;

use super::{ProtectedDialer, SocketBinder};
use crate::routing::{InterfaceSelector, RouteRow, RouteTable};

struct Table;

impl RouteTable for Table {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
        Ok(vec![
            // «физический» интерфейс и TUN с более длинными префиксами.
            RouteRow { prefix: "0.0.0.0/0".parse().unwrap(), if_index: 1, next_hop: None, metric: 50 },
            RouteRow { prefix: "0.0.0.0/1".parse().unwrap(), if_index: 40, next_hop: None, metric: 1 },
            RouteRow { prefix: "128.0.0.0/1".parse().unwrap(), if_index: 40, next_hop: None, metric: 1 },
            RouteRow { prefix: "::/0".parse().unwrap(), if_index: 1, next_hop: None, metric: 50 },
            RouteRow { prefix: "::/1".parse().unwrap(), if_index: 40, next_hop: None, metric: 1 },
            RouteRow { prefix: "8000::/1".parse().unwrap(), if_index: 40, next_hop: None, metric: 1 },
        ])
    }
}

#[derive(Default)]
struct RecordingBinder(Mutex<Vec<(u32, bool)>>);

impl SocketBinder for RecordingBinder {
    fn bind_to_interface(&self, _sock: &Socket, if_index: u32, ipv6: bool) -> io::Result<()> {
        self.0.lock().unwrap().push((if_index, ipv6));
        Ok(())
    }
}

fn selector() -> Arc<InterfaceSelector> {
    let selector = Arc::new(InterfaceSelector::new(Arc::new(Table)));
    selector.set_excluded(vec![40]);
    // Прогреваем кэш маршрутов, чтобы проверки бюджета не зависели от
    // планировщика `spawn_blocking` при управляемом времени.
    let route = selector.route_for("127.0.0.1".parse().unwrap()).unwrap();
    assert_eq!(route.if_index, 1, "должен выбираться физический интерфейс");
    selector
}

fn dialer_with_pins(pins: &[&str], binder: Arc<dyn SocketBinder>) -> ProtectedDialer {
    let dialer = ProtectedDialer::new(selector(), binder);
    let ips: Vec<IpAddr> = pins.iter().map(|ip| ip.parse().unwrap()).collect();
    dialer.pinned.lock().unwrap().insert("multi.test".into(), ips);
    dialer
}

/// `resolve()` должен удалять повторяющиеся адреса, сохраняя порядок их
/// первого появления (в том числе для заранее закреплённого списка).
#[tokio::test]
async fn resolve_deduplicates_pinned_addresses_preserving_order() {
    let binder = Arc::new(RecordingBinder::default());
    let dialer =
        dialer_with_pins(&["::ffff:127.0.0.2", "::ffff:127.0.0.2", "127.0.0.1", "::ffff:127.0.0.2"], binder);

    let ips = dialer.resolve("multi.test", 80).await.unwrap();
    assert_eq!(
        ips,
        vec!["::ffff:127.0.0.2".parse::<IpAddr>().unwrap(), "127.0.0.1".parse::<IpAddr>().unwrap(),],
        "resolve должен удалять повторы, сохраняя порядок первого появления"
    );
}

/// Недоступный IPv6, доступный IPv4 без внешней сети: закрытый порт loopback
/// отвечает отказом сразу.
#[tokio::test]
async fn falls_back_from_closed_ipv6_to_ipv4_without_network() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["::1", "::1", "127.0.0.1"], binder.clone());
    dialer.connect_timeout = Duration::from_secs(2);

    let stream = tokio::time::timeout(Duration::from_secs(2), dialer.dial("multi.test", port))
        .await
        .expect("dial не должен зависнуть")
        .expect("должен подключиться доступный IPv4");
    assert_eq!(stream.peer_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    let calls = binder.0.lock().unwrap().clone();
    assert!(calls.iter().any(|(if_index, ipv6)| *if_index == 1 && *ipv6));
    assert!(calls.iter().any(|(if_index, ipv6)| *if_index == 1 && !*ipv6));
    drop(listener);
}

#[tokio::test]
async fn all_closed_addresses_return_error_instead_of_last_success() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["::1", "::1", "127.0.0.1"], binder.clone());
    dialer.connect_timeout = Duration::from_secs(2);

    let res = tokio::time::timeout(Duration::from_secs(2), dialer.dial("multi.test", port)).await;
    assert!(res.is_ok(), "перебор закрытых адресов не должен зависать");
    assert!(res.unwrap().is_err(), "при отказе всех адресов должна быть ошибка");
    assert!(!binder.0.lock().unwrap().is_empty(), "должна быть хотя бы одна попытка");
}

/// Занимает единственный слот очереди accept: последующее подключение к
/// этому адресу зависает в SYN, не требуя внешней сети.
#[cfg(target_os = "linux")]
fn bind_hanging(ip: &str, port: u16) -> io::Result<(std::net::TcpListener, std::net::TcpStream, u16)> {
    use socket2::{Domain, Protocol, Type};

    let addr: std::net::SocketAddr = format!("{ip}:{port}").parse().unwrap();
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.listen(0)?;
    let listener: std::net::TcpListener = sock.into();
    let actual = listener.local_addr()?.port();
    let fill_addr: std::net::SocketAddr = format!("{ip}:{actual}").parse().unwrap();
    let fill = std::net::TcpStream::connect_timeout(&fill_addr, Duration::from_secs(1))?;
    Ok((listener, fill, actual))
}

#[cfg(target_os = "linux")]
struct HangingSetup {
    _listeners: Vec<std::net::TcpListener>,
    _fills: Vec<std::net::TcpStream>,
    _reachable: std::net::TcpListener,
    port: u16,
}

#[cfg(target_os = "linux")]
fn setup_hanging() -> HangingSetup {
    for _ in 0..64 {
        let Ok((l2, f2, port)) = bind_hanging("127.0.0.2", 0) else { continue };
        let Ok((l3, f3, _)) = bind_hanging("127.0.0.3", port) else { continue };
        let Ok((l4, f4, _)) = bind_hanging("127.0.0.4", port) else { continue };
        let Ok(reachable) = std::net::TcpListener::bind(("127.0.0.1", port)) else { continue };
        return HangingSetup {
            _listeners: vec![l2, l3, l4],
            _fills: vec![f2, f3, f4],
            _reachable: reachable,
            port,
        };
    }
    panic!("не удалось подобрать общий loopback-порт для сценария");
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

/// Повторяющийся адрес не должен занимать отдельную долю бюджета и
/// выполняться как отдельная попытка.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn duplicate_pinned_address_is_not_tried_as_separate_attempt() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(300);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["::ffff:127.0.0.2", "::ffff:127.0.0.2", "127.0.0.1"], binder.clone());
    dialer.connect_timeout = budget;

    let started = tokio::time::Instant::now();
    let stream = dialer.dial("multi.test", setup.port).await.expect("доступный IPv4 должен подключиться");
    let elapsed = started.elapsed();
    assert!(elapsed <= budget, "подключение не уложилось в общий бюджет {budget:?}: {elapsed:?}");
    assert_eq!(stream.peer_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    assert_eq!(
        binder.0.lock().unwrap().len(),
        2,
        "повторяющийся адрес не должен становиться отдельной попыткой"
    );
}

/// В хвосте бюджета, где остаток в наносекундах меньше числа оставшихся
/// адресов, деление не должно приводить к попытке с нулевым таймаутом.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn tiny_remaining_budget_does_not_use_zero_timeout() {
    let setup = setup_hanging();
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["::ffff:127.0.0.2", "::ffff:127.0.0.4"], binder.clone());
    dialer.connect_timeout = Duration::from_nanos(1);

    let err = dialer.dial("multi.test", setup.port).await.expect_err("бюджет исчерпан");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    let attempts = binder.0.lock().unwrap().len();
    assert!(
        attempts <= 1,
        "при остатке меньше числа адресов нельзя тратить попытку с нулевым таймаутом: попыток {attempts}"
    );
}

/// Два недоступных IPv6 не должны израсходовать общий бюджет до попытки
/// доступного IPv4.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn shared_budget_two_unreachable_ipv6_then_available_ipv4() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(300);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["::ffff:127.0.0.2", "::ffff:127.0.0.3", "127.0.0.1"], binder.clone());
    dialer.connect_timeout = budget;

    let started = tokio::time::Instant::now();
    let stream = dialer
        .dial("multi.test", setup.port)
        .await
        .expect("доступный IPv4 должен успеть подключиться в общем бюджете");
    let elapsed = started.elapsed();
    assert!(elapsed <= budget, "подключение к IPv4 не уложилось в общий бюджет {budget:?}: {elapsed:?}");
    assert_eq!(stream.peer_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    let calls = binder.0.lock().unwrap().clone();
    assert!(calls.iter().all(|(if_index, _)| *if_index == 1));
    assert!(calls.iter().any(|(_, ipv6)| *ipv6), "IPv6-попытки должны быть привязаны как IPv6");
    assert!(calls.iter().any(|(_, ipv6)| !*ipv6), "IPv4-попытка должна быть привязана как IPv4");
}

/// Обратный порядок: доступный IPv4 первым должен сразу завершать dial.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn shared_budget_reverse_order_available_ipv4_first() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(300);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["127.0.0.1", "::ffff:127.0.0.2", "::ffff:127.0.0.3"], binder.clone());
    dialer.connect_timeout = budget;

    let started = tokio::time::Instant::now();
    let stream =
        dialer.dial("multi.test", setup.port).await.expect("первый доступный IPv4 должен подключиться сразу");
    let elapsed = started.elapsed();
    assert!(elapsed <= budget, "обратный порядок не уложился в бюджет: {elapsed:?}");
    assert_eq!(stream.peer_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    assert!(binder.0.lock().unwrap().iter().any(|(if_index, ipv6)| *if_index == 1 && !*ipv6));
}

/// Один адрес: недоступный получает весь бюджет и завершается таймаутом,
/// доступный подключается.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn shared_budget_single_unreachable_address_times_out() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(300);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["::ffff:127.0.0.2"], binder);
    dialer.connect_timeout = budget;

    let started = tokio::time::Instant::now();
    let err = dialer
        .dial("multi.test", setup.port)
        .await
        .expect_err("единственный недоступный адрес должен завершиться ошибкой");
    let elapsed = started.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(
        elapsed >= budget && elapsed <= budget + Duration::from_millis(1),
        "единственный адрес должен получить весь бюджет {budget:?}: {elapsed:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn shared_budget_single_available_address_succeeds() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(300);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["127.0.0.1"], binder);
    dialer.connect_timeout = budget;

    let started = tokio::time::Instant::now();
    let stream = dialer.dial("multi.test", setup.port).await.expect("доступный адрес должен подключиться");
    assert!(started.elapsed() <= budget);
    assert_eq!(stream.peer_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
}

/// Полный отказ всех адресов должен уложиться в общий бюджет, а не умножать
/// его на число адресов.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn shared_budget_full_failure_bounded_by_total_budget() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(300);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["::ffff:127.0.0.2", "::ffff:127.0.0.3", "::ffff:127.0.0.4"], binder);
    dialer.connect_timeout = budget;

    let started = tokio::time::Instant::now();
    let err =
        dialer.dial("multi.test", setup.port).await.expect_err("при отказе всех адресов должна быть ошибка");
    let elapsed = started.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(
        elapsed <= budget + Duration::from_millis(1),
        "полный отказ должен уложиться в общий бюджет {budget:?}: {elapsed:?}"
    );
}

/// После успеха лишние попытки не должны оставлять открытых сокетов и
/// отложенных повторов.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn shared_budget_success_leaves_no_extra_sockets_or_timers() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(400);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["127.0.0.1", "::ffff:127.0.0.2", "::ffff:127.0.0.3"], binder.clone());
    dialer.connect_timeout = budget;

    let stream = dialer.dial("multi.test", setup.port).await.expect("доступный IPv4 должен подключиться");
    assert!(!binder.0.lock().unwrap().is_empty());
    let attempts = binder.0.lock().unwrap().len();
    wait_no_syn_sent(setup.port).await;

    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(binder.0.lock().unwrap().len(), attempts, "после успеха не должно быть новых попыток");
    drop(stream);
}

/// Отмена `dial` должна закрыть все незавершённые сокеты и не оставить
/// отложенных повторных попыток.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn shared_budget_cancel_leaves_no_extra_sockets_or_timers() {
    let setup = setup_hanging();
    let budget = Duration::from_secs(10);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer =
        dialer_with_pins(&["::ffff:127.0.0.2", "::ffff:127.0.0.3", "::ffff:127.0.0.4"], binder.clone());
    dialer.connect_timeout = budget;

    let st = tokio::time::timeout(Duration::from_millis(150), dialer.dial("multi.test", setup.port)).await;
    assert!(st.is_err(), "dial к зависшим адресам должен быть отменён внешним таймаутом");
    assert!(!binder.0.lock().unwrap().is_empty(), "хотя бы одна попытка должна успеть начаться");
    wait_no_syn_sent(setup.port).await;
    let attempts = binder.0.lock().unwrap().len();

    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(binder.0.lock().unwrap().len(), attempts, "после отмены не должно быть новых попыток");
}
