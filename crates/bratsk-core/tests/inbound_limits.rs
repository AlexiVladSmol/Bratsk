//! B05 (#13): лимит одновременных подключений локального прокси.
//!
//! По решению владельца допустимо не более 256 одновременных подключений на
//! один экземпляр прокси. 257-е отклоняется сразу, без очереди, остальные
//! продолжают работу. Отказ, отмена и закрытие возвращают слот. Ожидающие
//! рукопожатия задачи тоже учитываются в лимите.

mod common;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::{check_listen_policy, system_proxy_addr, LocalProxy, MAX_CONCURRENT_CONNECTIONS};
use bratsk_core::relay::Stats;
use bratsk_core::{ProxyKind, ProxyProfile, Upstream};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// Тяжёлые сценарии по 256 сокетов не запускаем одновременно.
static HEAVY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const LIMIT: usize = 256;

fn profile(kind: ProxyKind, addr: SocketAddr) -> ProxyProfile {
    ProxyProfile {
        name: "test".into(),
        kind,
        host: addr.ip().to_string(),
        port: addr.port(),
        username: Some(USER.into()),
        password: Some(PASS.into()),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

async fn start_local(
    p: ProxyProfile,
) -> (Arc<Stats>, SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let up = Arc::new(Upstream::new(p, Arc::new(DirectDialer::default())).unwrap());
    let proxy = LocalProxy::new(up);
    let stats = proxy.stats();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let token = CancellationToken::new();
    let t = token.clone();
    let h = tokio::spawn(async move {
        proxy.serve(l, t).await.unwrap();
    });
    (stats, addr, token, h)
}

enum Attempt {
    Open,
    Rejected(String),
    TimedOut,
}

async fn open_http_tunnel(local: SocketAddr, target: SocketAddr) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(local).await?;
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await?;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if s.read(&mut b).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "соединение закрыто до ответа"));
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 8192 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "слишком длинный ответ"));
        }
    }
    if !head.starts_with(b"HTTP/1.1 200") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("ответ не 200: {}", String::from_utf8_lossy(&head)),
        ));
    }
    Ok(s)
}

async fn try_open(local: SocketAddr, target: SocketAddr, wait: Duration) -> Attempt {
    match tokio::time::timeout(wait, open_http_tunnel(local, target)).await {
        Ok(Ok(_stream)) => Attempt::Open,
        Ok(Err(e)) => Attempt::Rejected(e.to_string()),
        Err(_) => Attempt::TimedOut,
    }
}

async fn wait_active(stats: &Stats, expected: usize, deadline: Duration) {
    let started = Instant::now();
    loop {
        let now = stats.snapshot().active;
        if now == expected {
            return;
        }
        assert!(
            started.elapsed() < deadline,
            "активных подключений {now}, ожидали {expected} за {deadline:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn shutdown_local(stats: &Stats, token: CancellationToken, task: tokio::task::JoinHandle<()>) {
    token.cancel();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("локальный прокси не остановился за 10 с")
        .expect("задача локального прокси завершилась паникой");
    wait_active(stats, 0, Duration::from_secs(5)).await;
}

#[test]
fn max_concurrent_connections_constant_is_256() {
    assert_eq!(MAX_CONCURRENT_CONNECTIONS, LIMIT);
}

#[test]
fn listen_policy_allows_only_loopback_without_explicit_permission() {
    let loopback = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3128),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3128),
    ];
    for addr in loopback {
        for allow in [false, true] {
            assert!(
                check_listen_policy(addr, allow).is_ok(),
                "loopback {addr} должен быть разрешён при allow_external={allow}"
            );
        }
    }

    let restricted: [(&str, SocketAddr); 4] = [
        ("IPv4 wildcard 0.0.0.0", SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3128)),
        ("IPv6 wildcard ::", SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 3128)),
        ("внешний IPv4 192.0.2.1", SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 3128)),
        ("внешний IPv6 2001:db8::1", SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), 3128)),
    ];
    for (label, addr) in restricted {
        let denied = check_listen_policy(addr, false);
        assert!(denied.is_err(), "{label}: {addr} должно быть запрещено без разрешения");
        let message = denied.unwrap_err().to_string();
        assert!(!message.trim().is_empty(), "{label}: отказ без объяснения");
        assert!(
            check_listen_policy(addr, true).is_ok(),
            "{label}: {addr} должно быть разрешено явным флагом allow_external"
        );
    }
}

#[test]
fn system_proxy_address_maps_wildcards_to_same_family_loopback_and_keeps_port() {
    let v6_external: IpAddr = "2001:db8::1".parse().unwrap();
    let cases: [(SocketAddr, SocketAddr); 8] = [
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3128),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3128),
        ),
        (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 3128),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3128),
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        ),
        (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 65535),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 65535),
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        ),
        (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080),
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8080),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8080),
        ),
        (SocketAddr::new(v6_external, 8080), SocketAddr::new(v6_external, 8080)),
    ];
    for (listen, expected) in cases {
        let got = system_proxy_addr(listen);
        assert_eq!(got, expected, "system_proxy_addr({listen})");
        assert_eq!(got.port(), listen.port(), "порт должен сохраняться для {listen}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limit_256_active_tunnels_rejects_257th_and_releases_slot() {
    let _serial = HEAVY.lock().await;
    let echo = echo_server(None).await;
    let upstream = http_proxy(HttpProxyOpts::default()).await;
    let (stats, local, token, task) = start_local(profile(ProxyKind::Http, upstream)).await;

    let mut tunnels = Vec::with_capacity(LIMIT);
    for i in 0..LIMIT {
        let s = tokio::time::timeout(Duration::from_secs(10), open_http_tunnel(local, echo))
            .await
            .unwrap_or_else(|_| panic!("туннель {i} не открылся за 10 с"))
            .unwrap_or_else(|e| panic!("туннель {i}: {e}"));
        tunnels.push(s);
    }
    wait_active(&stats, LIMIT, Duration::from_secs(10)).await;

    // 257-е подключение должно быть отклонено сразу, а не ждать освобождения слота.
    let started = Instant::now();
    match try_open(local, echo, Duration::from_secs(2)).await {
        Attempt::Rejected(reason) => assert!(!reason.is_empty(), "отказ без причины"),
        Attempt::Open => panic!("257-е подключение принято при {LIMIT} активных"),
        Attempt::TimedOut => panic!("257-е подключение поставлено в очередь вместо отказа"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "отказ 257-го подключения занял {:?}",
        started.elapsed()
    );
    assert_eq!(stats.snapshot().active, LIMIT, "отказ не должен менять число активных");

    // Поток отказов не должен открывать новые слоты и копить задачи сверх лимита.
    for i in 0..16 {
        match try_open(local, echo, Duration::from_secs(2)).await {
            Attempt::Rejected(reason) => assert!(!reason.is_empty(), "отказ без причины"),
            Attempt::Open => panic!("лишнее подключение {i} принято сверх лимита"),
            Attempt::TimedOut => panic!("лишнее подключение {i} попало в очередь"),
        }
    }
    assert_eq!(stats.snapshot().active, LIMIT, "после серии отказов активных больше лимита");

    // Все 256 существующих туннелей продолжают работать.
    for (i, s) in tunnels.iter_mut().enumerate() {
        let msg = format!("alive-{i}");
        tokio::time::timeout(Duration::from_secs(10), assert_echo(s, msg.as_bytes()))
            .await
            .unwrap_or_else(|_| panic!("туннель {i} перестал отвечать после отказов"));
    }

    // Закрытие одного соединения возвращает слот.
    tunnels.pop();
    wait_active(&stats, LIMIT - 1, Duration::from_secs(10)).await;
    let mut replacement = tokio::time::timeout(Duration::from_secs(10), open_http_tunnel(local, echo))
        .await
        .expect("новый туннель не открылся за 10 с после освобождения слота")
        .expect("слот не вернулся после закрытия соединения");
    tokio::time::timeout(Duration::from_secs(10), assert_echo(&mut replacement, b"replacement"))
        .await
        .expect("новый туннель не пропустил данные");
    tunnels.push(replacement);
    wait_active(&stats, LIMIT, Duration::from_secs(10)).await;

    drop(tunnels);
    shutdown_local(&stats, token, task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_handshakes_are_limited_and_release_slots_after_close_and_failure() {
    let _serial = HEAVY.lock().await;
    let echo = echo_server(None).await;
    let upstream = http_proxy(HttpProxyOpts::default()).await;
    let (stats, local, token, task) = start_local(profile(ProxyKind::Http, upstream)).await;

    // 256 TCP-подключений без единого байта: это ожидающие рукопожатия задачи.
    let mut idle = Vec::with_capacity(LIMIT);
    for i in 0..LIMIT {
        let s = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(local))
            .await
            .unwrap_or_else(|_| panic!("ожидающее подключение {i} не установилось за 10 с"))
            .unwrap_or_else(|e| panic!("ожидающее подключение {i}: {e}"));
        idle.push(s);
    }
    wait_active(&stats, LIMIT, Duration::from_secs(10)).await;

    // Ожидающие задачи учитываются в лимите: 257-е не должно обслуживаться.
    match try_open(local, echo, Duration::from_secs(2)).await {
        Attempt::Rejected(reason) => assert!(!reason.is_empty(), "отказ без причины"),
        Attempt::Open => panic!("257-е подключение принято при {LIMIT} ожидающих рукопожатиях"),
        Attempt::TimedOut => panic!("257-е подключение ждёт в очереди при заполненном лимите"),
    }
    assert_eq!(stats.snapshot().active, LIMIT);

    // Клиент отменил ожидание (закрыл сокет) — слот возвращается.
    drop(idle.pop());
    wait_active(&stats, LIMIT - 1, Duration::from_secs(10)).await;
    let mut live = tokio::time::timeout(Duration::from_secs(10), open_http_tunnel(local, echo))
        .await
        .expect("туннель не открылся за 10 с после отмены ожидания")
        .expect("слот не вернулся после закрытия ожидающего клиента");
    assert_echo(&mut live, b"after-cancel").await;
    wait_active(&stats, LIMIT, Duration::from_secs(10)).await;

    // Остальные ожидающие подключения тоже закрываются и освобождают слоты.
    drop(idle);
    wait_active(&stats, 1, Duration::from_secs(10)).await;

    // Отклонённые/некорректные запросы не должны утекать слотами.
    for i in 0..64 {
        let mut bad = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(local))
            .await
            .unwrap_or_else(|_| panic!("проверка {i}: подключение не установилось"))
            .unwrap_or_else(|e| panic!("проверка {i}: {e}"));
        let _ = bad.write_all(b"BAD\r\n\r\n").await;
        let mut buf = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_secs(5), bad.read(&mut buf)).await;
        drop(bad);
        wait_active(&stats, 1, Duration::from_secs(10)).await;
    }

    // После 64 ошибок рукопожатия слоты не потеряны: снова можно занять все 256.
    drop(live);
    wait_active(&stats, 0, Duration::from_secs(10)).await;
    let mut tunnels = Vec::with_capacity(LIMIT);
    for i in 0..LIMIT {
        let s = tokio::time::timeout(Duration::from_secs(10), open_http_tunnel(local, echo))
            .await
            .unwrap_or_else(|_| panic!("туннель {i} после ошибок не открылся за 10 с"))
            .unwrap_or_else(|e| panic!("туннель {i} после ошибок: {e}"));
        tunnels.push(s);
    }
    wait_active(&stats, LIMIT, Duration::from_secs(10)).await;
    drop(tunnels);
    shutdown_local(&stats, token, task).await;
}
