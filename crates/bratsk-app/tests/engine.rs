//! Сценарии окна без окна: Старт → работа → Стоп, системный прокси, ошибки.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bratsk_app::{Engine, Mode, Settings, Status};
use bratsk_core::relay::{TransferRate, MIN_SAMPLE_INTERVAL};
use bratsk_core::{ProxyKind, ProxyProfile};
use bratsk_platform::{RouteSpec, SystemOps, SystemProxyState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

#[derive(Default)]
struct FakeOps(Mutex<SystemProxyState>);

impl SystemOps for FakeOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
        *self.0.lock().unwrap() = s.clone();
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

/// SOCKS5-прокси без пароля + эхо-сервер.
async fn socks_and_echo() -> (SocketAddr, SocketAddr) {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = proxy.accept().await.unwrap();
            tokio::spawn(async move {
                let mut h = [0u8; 2];
                c.read_exact(&mut h).await.unwrap();
                let mut methods = vec![0u8; h[1] as usize];
                c.read_exact(&mut methods).await.unwrap();
                if methods.contains(&2) {
                    // клиент предлагает вход по паролю — у нас любой пароль «неверный»
                    c.write_all(&[5, 2]).await.unwrap();
                    let mut v = [0u8; 2];
                    c.read_exact(&mut v).await.unwrap();
                    let mut skip = vec![0u8; v[1] as usize];
                    c.read_exact(&mut skip).await.unwrap();
                    let pl = c.read_u8().await.unwrap() as usize;
                    let mut skip = vec![0u8; pl];
                    c.read_exact(&mut skip).await.unwrap();
                    c.write_all(&[1, 1]).await.unwrap();
                    return;
                }
                c.write_all(&[5, 0]).await.unwrap();
                let mut h = [0u8; 4];
                c.read_exact(&mut h).await.unwrap();
                let mut a = [0u8; 6];
                c.read_exact(&mut a).await.unwrap();
                let target = SocketAddr::from(([a[0], a[1], a[2], a[3]], u16::from_be_bytes([a[4], a[5]])));
                let mut s = TcpStream::connect(target).await.unwrap();
                c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
            });
        }
    });
    (proxy_addr, echo_addr)
}

fn settings(proxy: SocketAddr, mode: Mode) -> Settings {
    Settings {
        listen: "127.0.0.1:0".parse().unwrap(),
        mode,
        active_profile: Some("тест".into()),
        profiles: vec![ProxyProfile {
            name: "тест".into(),
            kind: ProxyKind::Socks5,
            host: proxy.ip().to_string(),
            port: proxy.port(),
            username: None,
            password: None,
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }],
        ..Settings::default()
    }
}

fn engine(rt: &Runtime, dir: &std::path::Path, ops: Arc<FakeOps>) -> Engine {
    let mut e = Engine::new(rt.handle().clone(), dir.to_path_buf(), ops);
    e.protect = false;
    e
}

fn wait_for(e: &Engine, pred: impl Fn(&Status) -> bool) -> Status {
    let t = Instant::now();
    loop {
        let s = e.status();
        if pred(&s) {
            return s;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "не дождались статуса, сейчас {s:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn running_listen(s: &Status) -> SocketAddr {
    match s {
        Status::Running { listen, .. } => *listen,
        other => panic!("ожидали Running, получили {other:?}"),
    }
}

#[test]
fn start_use_stop_local_only() {
    let rt = Runtime::new().unwrap();
    let (proxy, echo) = rt.block_on(socks_and_echo());
    let dir = tempfile::tempdir().unwrap();
    let ops = Arc::new(FakeOps::default());
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(proxy, Mode::LocalOnly)).unwrap();
    assert!(e.start(&settings(proxy, Mode::LocalOnly)).is_err(), "повторный старт запрещён");
    let listen = running_listen(&wait_for(&e, |s| matches!(s, Status::Running { .. })));

    rt.block_on(async {
        let mut c = TcpStream::connect(listen).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let mut head = vec![0u8; 39];
        c.read_exact(&mut head).await.unwrap();
        assert!(head.starts_with(b"HTTP/1.1 200"));
        c.write_all(b"hello").await.unwrap();
        let mut b = [0u8; 5];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
    });
    let st = e.stats().unwrap();
    assert_eq!(st.total, 1);

    e.stop();
    wait_for(&e, |s| *s == Status::Stopped);
    assert_eq!(*ops.0.lock().unwrap(), SystemProxyState::default(), "в этом режиме система не трогается");
}

#[test]
fn system_proxy_is_set_and_restored() {
    let rt = Runtime::new().unwrap();
    let (proxy, _) = rt.block_on(socks_and_echo());
    let dir = tempfile::tempdir().unwrap();
    let original = SystemProxyState { enabled: true, server: Some("corp:8080".into()), ..Default::default() };
    let ops = Arc::new(FakeOps(Mutex::new(original.clone())));
    let e = engine(&rt, dir.path(), ops.clone());

    e.start(&settings(proxy, Mode::SystemProxy)).unwrap();
    let listen = running_listen(&wait_for(&e, |s| matches!(s, Status::Running { .. })));
    {
        let now = ops.0.lock().unwrap().clone();
        assert!(now.enabled);
        assert_eq!(now.server, Some(listen.to_string()));
        assert_eq!(now.bypass.as_deref(), Some(Settings::default().bypass.as_str()));
    }
    // Второе окно с тем же каталогом состояния не должно запуститься.
    let e2 = engine(&rt, dir.path(), ops.clone());
    e2.start(&settings(proxy, Mode::SystemProxy)).unwrap();
    match wait_for(&e2, |s| matches!(s, Status::Failed(_))) {
        Status::Failed(m) => assert!(m.contains("уже запущен"), "{m}"),
        _ => unreachable!(),
    }

    e.shutdown(Duration::from_secs(5));
    assert_eq!(e.status(), Status::Stopped);
    assert_eq!(*ops.0.lock().unwrap(), original, "системный прокси восстановлен");
}

#[test]
fn busy_port_reports_error() {
    let rt = Runtime::new().unwrap();
    let (proxy, _) = rt.block_on(socks_and_echo());
    let busy = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let mut s = settings(proxy, Mode::LocalOnly);
    s.listen = busy.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let e = engine(&rt, dir.path(), Arc::new(FakeOps::default()));
    e.start(&s).unwrap();
    match wait_for(&e, |s| matches!(s, Status::Failed(_))) {
        Status::Failed(m) => assert!(m.contains("не удалось занять"), "{m}"),
        _ => unreachable!(),
    }
    // После ошибки можно запускать снова.
    s.listen = "127.0.0.1:0".parse().unwrap();
    e.start(&s).unwrap();
    wait_for(&e, |s| matches!(s, Status::Running { .. }));
    e.shutdown(Duration::from_secs(5));
}

#[test]
fn start_requires_profile_and_available_mode() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let e = engine(&rt, dir.path(), Arc::new(FakeOps::default()));
    assert!(e.start(&Settings::default()).unwrap_err().contains("профиль"));
    let s = settings("127.0.0.1:1".parse().unwrap(), Mode::FullTunnel);
    assert!(e.start(&s).unwrap_err().contains("этапах"));
    assert_eq!(e.status(), Status::Stopped);
}

#[test]
fn check_trims_surrounding_whitespace_in_target() {
    let rt = Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (proxy, seen) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut h = [0u8; 2];
            c.read_exact(&mut h).await.unwrap();
            let mut methods = vec![0u8; h[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            c.write_all(&[5, 0]).await.unwrap();

            let mut head = [0u8; 4];
            c.read_exact(&mut head).await.unwrap();
            let host = match head[3] {
                1 => {
                    let mut b = [0u8; 4];
                    c.read_exact(&mut b).await.unwrap();
                    std::net::Ipv4Addr::from(b).to_string()
                }
                3 => {
                    let n = c.read_u8().await.unwrap() as usize;
                    let mut b = vec![0u8; n];
                    c.read_exact(&mut b).await.unwrap();
                    String::from_utf8(b).unwrap()
                }
                atyp => panic!("неожиданный ATYP в запросе проверки: {atyp:#04x}"),
            };
            let port = c.read_u16().await.unwrap();
            let _ = tx.send((host, port));
            let _ = c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            let _ = c.shutdown().await;
        });
        (addr, rx)
    });

    let e = engine(&rt, dir.path(), Arc::new(FakeOps::default()));
    let p = settings(proxy, Mode::LocalOnly).profiles.remove(0);
    let rx = e.check(p, " 127.0.0.1:9 ".into());
    let res = rt.block_on(rx).unwrap();
    assert!(res.is_ok(), "пробелы по краям адреса проверки должны обрезаться: {res:?}");
    let seen = rt.block_on(seen).unwrap();
    assert_eq!(seen, ("127.0.0.1".to_string(), 9), "проверка должна идти на обрезанный адрес");
}

#[test]
fn check_reports_wrong_password() {
    let rt = Runtime::new().unwrap();
    let (proxy, _) = rt.block_on(socks_and_echo());
    let dir = tempfile::tempdir().unwrap();
    let e = engine(&rt, dir.path(), Arc::new(FakeOps::default()));
    let mut p = settings(proxy, Mode::LocalOnly).profiles.remove(0);
    p.username = Some("u".into());
    p.password = Some("bad".into());
    let rx = e.check(p, "127.0.0.1:9".into());
    let r = rt.block_on(rx).unwrap();
    assert!(r.unwrap_err().contains("неверный логин или пароль"));
}

#[test]
fn speed_tracks_intervals_is_hidden_outside_running_and_resets_on_profile_change() {
    let rt = Runtime::new().unwrap();
    let (proxy, echo) = rt.block_on(socks_and_echo());
    let dir = tempfile::tempdir().unwrap();
    let e = engine(&rt, dir.path(), Arc::new(FakeOps::default()));
    let first = settings(proxy, Mode::LocalOnly);

    assert_eq!(e.speed(), None, "до запуска скорость не показывается");
    e.start(&first).unwrap();
    let listen = running_listen(&wait_for(&e, |s| matches!(s, Status::Running { .. })));
    assert_eq!(e.speed(), Some(TransferRate::default()), "первый замер задаёт опорную точку");

    const PAYLOAD: usize = 64 * 1024;
    rt.block_on(async {
        let mut c = TcpStream::connect(listen).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0u8; 1];
            c.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        let payload = vec![b'x'; PAYLOAD];
        c.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; PAYLOAD];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
    });
    std::thread::sleep(MIN_SAMPLE_INTERVAL + Duration::from_millis(150));
    let busy = e.speed().expect("в состоянии Running скорость доступна");
    assert!(busy.up > 0, "скорость отправки должна быть ненулевой: {busy:?}");
    assert!(busy.down > 0, "скорость приёма должна быть ненулевой: {busy:?}");

    // Частый кадр UI внутри минимального окна не должен обнулять скорость
    // или давать новый пик: возвращается последний принятый замер.
    assert_eq!(e.speed(), Some(busy), "частый замер сохраняет предыдущую скорость");

    std::thread::sleep(MIN_SAMPLE_INTERVAL + Duration::from_millis(150));
    assert_eq!(e.speed(), Some(TransferRate::default()), "без нового трафика скорость обнуляется");
    let snap = e.stats().unwrap();
    assert!(snap.bytes_up >= PAYLOAD as u64, "суммарные отправленные байты: {snap:?}");
    assert!(snap.bytes_down >= PAYLOAD as u64, "суммарные полученные байты: {snap:?}");

    e.stop();
    assert_eq!(e.speed(), None, "вне Running скорость не возвращается");
    wait_for(&e, |s| *s == Status::Stopped);

    let mut second = first.clone();
    second.profiles.push(ProxyProfile { name: "второй".into(), ..first.profiles[0].clone() });
    second.active_profile = Some("второй".into());
    e.start(&second).unwrap();
    let running = wait_for(&e, |s| matches!(s, Status::Running { .. }));
    match running {
        Status::Running { profile, .. } => assert_eq!(profile, "второй"),
        other => panic!("ожидали Running, получили {other:?}"),
    }
    assert_eq!(e.speed(), Some(TransferRate::default()), "новый профиль начинает с нулевой скорости");
    std::thread::sleep(MIN_SAMPLE_INTERVAL + Duration::from_millis(150));
    assert_eq!(e.speed(), Some(TransferRate::default()), "без трафика скорость остаётся нулевой");
    let snap = e.stats().unwrap();
    assert_eq!((snap.total, snap.failed, snap.bytes_up, snap.bytes_down), (0, 0, 0, 0));

    e.shutdown(Duration::from_secs(5));
    assert_eq!(e.status(), Status::Stopped);
    assert_eq!(e.speed(), None);
}
