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

fn pinned_dialer(
    selector: Arc<InterfaceSelector>,
    pins: &[&str],
    binder: Arc<dyn SocketBinder>,
) -> ProtectedDialer {
    let dialer = ProtectedDialer::new(selector, binder);
    let ips: Vec<IpAddr> = pins.iter().map(|ip| ip.parse().unwrap()).collect();
    dialer.pinned.lock().unwrap().insert("multi.test".into(), ips);
    dialer
}

fn dialer_with_pins(pins: &[&str], binder: Arc<dyn SocketBinder>) -> ProtectedDialer {
    pinned_dialer(selector(), pins, binder)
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

/// #92: после таймаута первого IP ошибка route lookup на следующем адресе
/// не должна затирать признак таймаута: итог обязан остаться TimedOut.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn timeout_is_not_overwritten_by_later_route_lookup_error() {
    struct HangingRouteOnly;
    impl RouteTable for HangingRouteOnly {
        fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
            Ok(vec![RouteRow {
                prefix: "127.0.0.2/32".parse().unwrap(),
                if_index: 1,
                next_hop: None,
                metric: 50,
            }])
        }
    }

    let (_listener, _fill, port) =
        bind_hanging("127.0.0.2", 0).expect("очередь accept для 127.0.0.2 должна заполниться");
    let selector = Arc::new(InterfaceSelector::new(Arc::new(HangingRouteOnly)));
    // Прогреваем кэш, чтобы route lookup не зависел от `spawn_blocking`.
    assert_eq!(selector.route_for("127.0.0.2".parse().unwrap()).unwrap().if_index, 1);
    assert!(selector.route_for("127.0.0.3".parse().unwrap()).is_err());

    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = pinned_dialer(selector, &["127.0.0.2", "127.0.0.3"], binder.clone());
    dialer.connect_timeout = Duration::from_millis(300);

    let started = tokio::time::Instant::now();
    let err = dialer.dial("multi.test", port).await.expect_err("ни один адрес не доступен");
    let elapsed = started.elapsed();

    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "ошибка route lookup не должна затирать таймаут: {err}");
    match bratsk_core::dialer::DialError::from_io(err) {
        Ok(bratsk_core::dialer::DialError::Tcp { addr, source }) => {
            assert_eq!(addr, format!("multi.test:{port}"));
            assert_eq!(source.kind(), io::ErrorKind::TimedOut, "источник DialError: {source}");
        }
        Ok(other) => panic!("ожидалась DialError::Tcp, получено: {other}"),
        Err(other) => panic!("ошибка потеряла DialError: {other}"),
    }
    assert_eq!(
        *binder.0.lock().unwrap(),
        vec![(1, false)],
        "для адреса без маршрута сокет не должен создаваться"
    );
    assert!(
        elapsed >= Duration::from_millis(150) && elapsed <= Duration::from_millis(300),
        "первая попытка должна получить половину бюджета: {elapsed:?}"
    );
}

/// #92: ошибка route lookup после таймаута не прерывает перебор: следующий
/// доступный адрес всё ещё должен подключиться в остатке общего бюджета.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn route_lookup_error_after_timeout_still_allows_later_address() {
    struct PartialRoutes;
    impl RouteTable for PartialRoutes {
        fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
            Ok(vec![
                RouteRow { prefix: "127.0.0.1/32".parse().unwrap(), if_index: 1, next_hop: None, metric: 50 },
                RouteRow { prefix: "127.0.0.2/32".parse().unwrap(), if_index: 1, next_hop: None, metric: 50 },
            ])
        }
    }

    let setup = setup_hanging();
    let selector = Arc::new(InterfaceSelector::new(Arc::new(PartialRoutes)));
    assert_eq!(selector.route_for("127.0.0.1".parse().unwrap()).unwrap().if_index, 1);
    assert!(selector.route_for("127.0.0.3".parse().unwrap()).is_err());

    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = pinned_dialer(selector, &["127.0.0.2", "127.0.0.3", "127.0.0.1"], binder.clone());
    dialer.connect_timeout = Duration::from_millis(300);

    let started = tokio::time::Instant::now();
    let stream = dialer
        .dial("multi.test", setup.port)
        .await
        .expect("адрес 127.0.0.1 должен подключиться после таймаута и route-ошибки");
    let elapsed = started.elapsed();
    assert_eq!(stream.peer_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    assert!(
        elapsed >= Duration::from_millis(100) && elapsed < Duration::from_millis(300),
        "подключение к последнему адресу должно уложиться в общий бюджет: {elapsed:?}"
    );
    assert_eq!(
        *binder.0.lock().unwrap(),
        vec![(1, false), (1, false)],
        "route-ошибка не создаёт сокет, а последний адрес привязывается к физическому интерфейсу"
    );
    drop(setup);
}

/// #92: общий внешний дедлайн `dial_until` ограничивает весь перебор
/// нескольких IP, а не только одну попытку или собственный `connect_timeout`.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn external_deadline_is_shared_by_all_addresses() {
    let setup = setup_hanging();
    let budget = Duration::from_millis(200);
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["127.0.0.2", "127.0.0.3"], binder.clone());
    dialer.connect_timeout = Duration::from_secs(10);

    let started = tokio::time::Instant::now();
    let err = dialer
        .dial_until("multi.test", setup.port, started + budget)
        .await
        .expect_err("внешний дедлайн должен прервать перебор адресов");
    let elapsed = started.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(
        elapsed >= budget && elapsed <= budget + Duration::from_millis(1),
        "общий дедлайн {budget:?} должен ограничить все попытки: {elapsed:?}"
    );
    let calls = binder.0.lock().unwrap().clone();
    assert_eq!(calls, vec![(1, false), (1, false)], "оба адреса должны успеть получить свою долю бюджета");
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        binder.0.lock().unwrap().len(),
        2,
        "после исчерпания общего дедлайна не должно быть новых попыток"
    );
    drop(setup);
}

/// #92: если общий дедлайн уже истёк, перебор не должен начинать ни одной
/// попытки подключения и создания сокета.
#[tokio::test(start_paused = true)]
async fn expired_external_deadline_does_not_start_any_attempt() {
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&["127.0.0.2", "127.0.0.3"], binder.clone());
    dialer.connect_timeout = Duration::from_secs(10);

    let deadline = tokio::time::Instant::now() - Duration::from_millis(1);
    let err = dialer
        .dial_until("multi.test", 80, deadline)
        .await
        .expect_err("истёкший дедлайн должен вернуть ошибку");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(binder.0.lock().unwrap().is_empty(), "при истёкшем дедлайне сокеты не создаются");
}

/// #92: без таймаута ошибки route lookup должны возвращаться как есть,
/// а не превращаться в TimedOut.
#[tokio::test(start_paused = true)]
async fn route_lookup_errors_without_timeout_are_not_replaced_by_timeout() {
    struct NoRoutes;
    impl RouteTable for NoRoutes {
        fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
            Ok(Vec::new())
        }
    }

    let selector = Arc::new(InterfaceSelector::new(Arc::new(NoRoutes)));
    // Кэшируем пустую таблицу, чтобы не зависеть от `spawn_blocking`.
    assert!(selector.route_for("127.0.0.2".parse::<IpAddr>().unwrap()).is_err());

    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = pinned_dialer(selector, &["127.0.0.2", "127.0.0.3"], binder.clone());
    dialer.connect_timeout = Duration::from_secs(1);

    let err = dialer.dial("multi.test", 80).await.expect_err("маршрутов до адресов нет");
    assert_eq!(err.kind(), io::ErrorKind::NetworkUnreachable, "{err}");
    assert!(binder.0.lock().unwrap().is_empty(), "без маршрута сокет не создаётся");
}

/// #92: закреплённый хост не требует DNS, поэтому истёкший общий дедлайн
/// должен давать TCP-таймаут без создания сокета; поиск регистронезависим,
/// а повторы удаляются с сохранением порядка.
#[tokio::test(start_paused = true)]
async fn pinned_addresses_ignore_expired_deadline_and_are_case_insensitive() {
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = pinned_dialer(selector(), &["127.0.0.2", "127.0.0.2", "127.0.0.1"], binder.clone());
    dialer.connect_timeout = Duration::from_secs(10);
    let deadline = tokio::time::Instant::now() - Duration::from_millis(1);

    let expected: Vec<IpAddr> = vec!["127.0.0.2".parse().unwrap(), "127.0.0.1".parse().unwrap()];
    assert_eq!(
        dialer.resolve_until("MuLtI.TeSt", 80, Some(deadline)).await.unwrap(),
        expected,
        "закреплённые адреса должны находиться без DNS и без учёта регистра"
    );

    let err = dialer.dial_until("MULTI.TEST", 80, deadline).await.expect_err("истёкший дедлайн");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    match bratsk_core::dialer::DialError::from_io(err) {
        Ok(bratsk_core::dialer::DialError::Tcp { addr, source }) => {
            assert_eq!(addr, "MULTI.TEST:80");
            assert_eq!(source.kind(), io::ErrorKind::TimedOut, "{source}");
        }
        Ok(other) => panic!("закреплённый хост ошибочно классифицирован как DNS: {other}"),
        Err(other) => panic!("ошибка закреплённого хоста потеряла DialError: {other}"),
    }
    assert!(binder.0.lock().unwrap().is_empty(), "при истёкшем дедлайне сокеты не создаются");
}

/// #92: для незакреплённого имени уже истёкший общий дедлайн сразу даёт
/// DNS-таймаут, не ожидая системный резолвер.
#[tokio::test(start_paused = true)]
async fn expired_deadline_for_unpinned_host_is_dns_timeout_without_lookup() {
    let binder = Arc::new(RecordingBinder::default());
    let mut dialer = dialer_with_pins(&[], binder.clone());
    dialer.connect_timeout = Duration::from_secs(10);
    let deadline = tokio::time::Instant::now() - Duration::from_millis(1);

    let err = dialer
        .dial_until("bratsk-pr92-expired.invalid", 3128, deadline)
        .await
        .expect_err("истёкший дедлайн должен давать ошибку DNS");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    match bratsk_core::dialer::DialError::from_io(err) {
        Ok(bratsk_core::dialer::DialError::Dns { host, source }) => {
            assert_eq!(host, "bratsk-pr92-expired.invalid");
            assert_eq!(source.kind(), io::ErrorKind::TimedOut, "{source}");
            assert!(source.to_string().contains("таймаут разрешения имени"), "{source}");
        }
        Ok(other) => panic!("истёкший дедлайн имени должен быть DNS-таймаутом: {other}"),
        Err(other) => panic!("ошибка DNS потеряла DialError: {other}"),
    }
    assert!(binder.0.lock().unwrap().is_empty(), "при истёкшем дедлайне сокеты не создаются");
}
