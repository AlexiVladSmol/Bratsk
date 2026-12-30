//! B05 (#13): правило доступа к адресу прослушивания локального прокси.
//!
//! По умолчанию разрешены только loopback-адреса. Внешний адрес и оба
//! wildcard-адреса (`0.0.0.0`, `::`) без явного разрешения должны приводить
//! к отказу до открытия слушателя и до изменения системных настроек; старый
//! профиль без разрешения не запускается, а его файл не переписывается.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bratsk_app::secrets::MemoryStore;
use bratsk_app::{Engine, Mode, Settings, Status};
use bratsk_core::inbound::{check_listen_policy, system_proxy_addr};
use bratsk_core::{ProxyKind, ProxyProfile};
use bratsk_platform::{RouteSpec, SystemOps, SystemProxyState};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;

#[derive(Default)]
struct FakeOps {
    state: Mutex<SystemProxyState>,
    writes: AtomicUsize,
}

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Ok(self.state.lock().unwrap().clone())
    }
    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        *self.state.lock().unwrap() = s.clone();
        Ok(())
    }
    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }
    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        Ok(())
    }
    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
}

impl FakeOps {
    fn is_untouched(&self) -> bool {
        self.writes.load(Ordering::SeqCst) == 0 && *self.state.lock().unwrap() == SystemProxyState::default()
    }
}

fn profile() -> ProxyProfile {
    ProxyProfile {
        name: "тест".into(),
        kind: ProxyKind::Http,
        host: "127.0.0.1".into(),
        port: 9,
        username: None,
        password: None,
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn settings(listen: SocketAddr, mode: Mode) -> Settings {
    Settings {
        listen,
        mode,
        active_profile: Some("тест".into()),
        profiles: vec![profile()],
        ..Settings::default()
    }
}

fn engine(rt: &Runtime, dir: &Path, ops: Arc<FakeOps>) -> Engine {
    let mut e = Engine::new(rt.handle().clone(), dir.to_path_buf(), ops);
    e.protect = false;
    e
}

fn wait_status(e: &Engine, pred: impl Fn(&Status) -> bool, timeout: Duration) -> Status {
    let started = Instant::now();
    loop {
        let s = e.status();
        if pred(&s) {
            return s;
        }
        assert!(started.elapsed() < timeout, "не дождались статуса, сейчас {s:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.local_addr().unwrap().port()
}

/// Запуск с запрещённым адресом должен завершиться отказом с объяснением,
/// не открыв слушатель и не изменяя системные настройки.
fn expect_refused(e: &Engine, s: &Settings, ops: &FakeOps, label: &str) -> String {
    let msg = match e.start(s) {
        Err(m) => m,
        Ok(()) => {
            let st = wait_status(e, |st| st != &Status::Starting, Duration::from_secs(5));
            match st {
                Status::Failed(m) => m,
                other => {
                    e.stop();
                    e.shutdown(Duration::from_secs(2));
                    panic!("{label}: запуск должен быть отклонён, получен статус {other:?}");
                }
            }
        }
    };
    assert!(!msg.trim().is_empty(), "{label}: отказ без объяснения");
    assert!(
        !msg.contains("не удалось занять"),
        "{label}: похоже на ошибку привязки, а не на отказ правила доступа: {msg}"
    );
    assert!(ops.is_untouched(), "{label}: при отказе системные настройки не должны меняться");
    msg
}

fn assert_port_free(port: u16, label: &str) {
    let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .unwrap_or_else(|e| panic!("{label}: порт {port} остался занят после отказа: {e}"));
    drop(l);
}

#[test]
fn loopback_ipv4_and_ipv6_are_allowed_by_default() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ops = Arc::new(FakeOps::default());
    let e = engine(&rt, dir.path(), ops.clone());

    let v4: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    e.start(&settings(v4, Mode::LocalOnly)).unwrap();
    let st = wait_status(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    match st {
        Status::Running { listen, .. } => {
            assert_eq!(listen.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST), "IPv4 loopback");
        }
        other => panic!("ожидали Running, получили {other:?}"),
    }
    e.shutdown(Duration::from_secs(5));
    assert_eq!(e.status(), Status::Stopped);
    assert!(ops.is_untouched(), "loopback-режим без системного прокси не меняет систему");

    // IPv6 loopback; если ОС не поддерживает IPv6, явно сообщаем об этом.
    match std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(l) => drop(l),
        Err(err) => {
            eprintln!("ПРОПУСК IPv6 loopback: ОС не дала открыть [::1]: {err}");
            return;
        }
    }
    let v6: SocketAddr = (Ipv6Addr::LOCALHOST, 0).into();
    e.start(&settings(v6, Mode::LocalOnly)).unwrap();
    let st = wait_status(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    let listen = match st {
        Status::Running { listen, .. } => listen,
        other => panic!("ожидали Running для [::1], получили {other:?}"),
    };
    assert_eq!(listen.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST), "IPv6 loopback");
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(listen))
            .await
            .expect("[::1] не принял соединение за 5 с")
            .expect("подключение к [::1] не установилось");
    });
    e.shutdown(Duration::from_secs(5));
    assert_eq!(e.status(), Status::Stopped);
    assert!(ops.is_untouched(), "IPv6 loopback без системного прокси не меняет систему");

    // Обычный IPv6 loopback в режиме системного прокси: адрес сервера — [::1]:port.
    e.start(&settings(v6, Mode::SystemProxy)).unwrap();
    let st = wait_status(&e, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
    let listen = match st {
        Status::Running { listen, .. } => listen,
        other => panic!("ожидали Running для [::1] (системный прокси), получили {other:?}"),
    };
    assert_eq!(listen.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    {
        let now = ops.state.lock().unwrap().clone();
        assert!(now.enabled, "системный прокси должен включаться для [::1]");
        assert_eq!(now.server.as_deref(), Some(listen.to_string().as_str()));
    }
    e.shutdown(Duration::from_secs(5));
    assert_eq!(e.status(), Status::Stopped);
    assert_eq!(*ops.state.lock().unwrap(), SystemProxyState::default(), "системный прокси восстановлен");
}

#[test]
fn wildcard_and_external_listen_refused_before_bind_and_system_proxy() {
    let rt = Runtime::new().unwrap();
    let port = free_port();
    let cases: Vec<(&str, SocketAddr)> = vec![
        ("IPv4 wildcard 0.0.0.0", (Ipv4Addr::UNSPECIFIED, port).into()),
        ("IPv6 wildcard ::", (Ipv6Addr::UNSPECIFIED, port).into()),
        ("внешний IPv4 192.0.2.1", SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port)),
        ("внешний IPv6 2001:db8::1", SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), port)),
    ];

    for (label, listen) in cases {
        let dir = tempfile::tempdir().unwrap();
        let ops = Arc::new(FakeOps::default());
        let e = engine(&rt, dir.path(), ops.clone());
        let s = settings(listen, Mode::SystemProxy);
        expect_refused(&e, &s, &ops, label);
        assert!(!e.status().is_active(), "{label}: двигатель остался активным");
        assert_port_free(port, label);
        assert!(ops.is_untouched(), "{label}: системные настройки изменены");
    }
}

#[test]
fn refusal_rule_checked_before_attempt_to_bind_busy_port() {
    let rt = Runtime::new().unwrap();
    // Тот же wildcard-адрес уже занят другим слушателем: корректное правило
    // должно отказать по адресу, не пытаясь занять порт и не сообщая об
    // ошибке привязки.
    let busy4 = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port = busy4.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let ops = Arc::new(FakeOps::default());
    let e = engine(&rt, dir.path(), ops.clone());
    let s = settings((Ipv4Addr::UNSPECIFIED, port).into(), Mode::SystemProxy);
    expect_refused(&e, &s, &ops, "0.0.0.0 при занятом порту");
    drop(busy4);

    if let Ok(busy6) = std::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        let port6 = busy6.local_addr().unwrap().port();
        let dir6 = tempfile::tempdir().unwrap();
        let ops6 = Arc::new(FakeOps::default());
        let e6 = engine(&rt, dir6.path(), ops6.clone());
        let s6 = settings((Ipv6Addr::UNSPECIFIED, port6).into(), Mode::SystemProxy);
        expect_refused(&e6, &s6, &ops6, ":: при занятом порту");
        drop(busy6);
    } else {
        eprintln!("ПРОПУСК сценария :: при занятом порту: IPv6 недоступен");
    }
}

#[test]
fn legacy_profile_without_permission_is_not_started_or_rewritten() {
    let rt = Runtime::new().unwrap();
    let port = free_port();
    for (label, addr) in
        [("IPv4 wildcard", format!("0.0.0.0:{port}")), ("IPv6 wildcard", format!("[::]:{port}"))]
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let text = format!(
            "listen = {addr:?}\n\
             mode = \"system_proxy\"\n\
             active_profile = \"старый\"\n\
             bypass = \"localhost\"\n\
             \n\
             [[profiles]]\n\
             name = \"старый\"\n\
             kind = \"http\"\n\
             host = \"127.0.0.1\"\n\
             port = 9\n"
        );
        fs::write(&path, &text).unwrap();
        let original = fs::read(&path).unwrap();
        let store = MemoryStore::default();
        let loaded = Settings::load(&path, &store).unwrap();
        assert_eq!(loaded.listen, addr.parse::<SocketAddr>().unwrap(), "{label}: адрес не прочитан");

        let ops = Arc::new(FakeOps::default());
        let e = engine(&rt, dir.path(), ops.clone());
        expect_refused(&e, &loaded, &ops, &format!("старый профиль, {label}"));
        assert_eq!(fs::read(&path).unwrap(), original, "{label}: файл настроек изменён при отказе");
        assert_port_free(port, &format!("старый профиль, {label}"));
    }
}

#[test]
fn listen_policy_and_system_proxy_address_are_pure() {
    let port = 34567;
    let loopbacks = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 1, 2, 3)), port),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
    ];
    for addr in loopbacks {
        assert!(check_listen_policy(addr, false).is_ok(), "{addr} — loopback, разрешён по умолчанию");
        assert!(check_listen_policy(addr, true).is_ok());
    }
    let restricted = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port),
        SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), port),
    ];
    for addr in restricted {
        let err = check_listen_policy(addr, false).expect_err("внешний адрес и wildcard требуют разрешения");
        assert!(err.to_string().contains("доступен другим устройствам"), "{addr}: {err}");
        assert!(check_listen_policy(addr, true).is_ok(), "{addr}: явное разрешение допускает адрес");
    }

    // Разрешённый wildcard в системном прокси заменяется loopback того же семейства,
    // порт сохраняется; остальные адреса не переписываются.
    assert_eq!(
        system_proxy_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    );
    assert_eq!(
        system_proxy_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    );
    assert_eq!(
        system_proxy_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        "IPv6 loopback (в т.ч. IPv6-only) сохраняется"
    );
    assert_eq!(
        system_proxy_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    );
    let external = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port);
    assert_eq!(system_proxy_addr(external), external, "явно разрешённый внешний адрес не меняется");
}

#[test]
fn explicit_external_access_is_one_time_and_default_start_still_refuses() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ops = Arc::new(FakeOps::default());
    let e = engine(&rt, dir.path(), ops.clone());
    // Внешний адрес из TEST-NET-1: привязка к нему не выполняется, поэтому
    // wildcard/внешний слушатель не открывается. Проверяем только шлюз правила.
    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0);
    let s = settings(listen, Mode::SystemProxy);

    let err = e.start(&s).expect_err("обычный start обязан отказать");
    assert!(
        err.contains("доступен другим устройствам") && !err.contains("не удалось занять"),
        "отказ должен быть до привязки: {err}"
    );
    assert_eq!(e.status(), Status::Stopped);
    assert!(ops.is_untouched());

    e.start_with_external_access(&s).expect("явный запуск должен проходить правило адреса");
    let st = wait_status(&e, |st| !st.is_active(), Duration::from_secs(5));
    match st {
        Status::Failed(msg) => {
            assert!(
                !msg.contains("доступен другим устройствам"),
                "явное разрешение должно обходить правило адреса: {msg}"
            );
            assert!(
                msg.contains("не удалось занять"),
                "после прохождения правила ожидается ошибка привязки: {msg}"
            );
        }
        Status::Stopped => {}
        other => panic!("неожиданный статус после явного запуска: {other:?}"),
    }
    assert!(ops.is_untouched(), "внешний адрес не должен менять системные настройки");

    // Согласие не сохраняется: следующий обычный вызов снова отклоняется правилом.
    let err = e.start(&s).expect_err("после явного запуска обычный start снова обязан отказать");
    assert!(
        err.contains("доступен другим устройствам") && !err.contains("не удалось занять"),
        "отказ после явного запуска должен быть правилом адреса: {err}"
    );
    assert!(ops.is_untouched());
}
