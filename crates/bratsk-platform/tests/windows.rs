//! Тесты на настоящей Windows (запускаются в CI на windows-latest).
#![cfg(windows)]

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use bratsk_core::dialer::Dialer;
use bratsk_platform::windows::{UnicastIfBinder, WindowsOps, WindowsRouteTable};
use bratsk_platform::{
    routing::best_route, InterfaceSelector, IpPrefix, ProtectedDialer, RouteSpec, RouteTable, SystemChanges,
    SystemOps, SystemProxyState,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn route_table_has_default_route() {
    let rows = WindowsRouteTable.snapshot().unwrap();
    assert!(!rows.is_empty());
    let def = best_route(&rows, ip("8.8.8.8"), &[]).expect("нет маршрута по умолчанию");
    println!("маршрут до 8.8.8.8: {def:?}");
    assert!(rows.iter().any(|r| r.prefix.is_default()));
}

fn protected() -> ProtectedDialer {
    let sel = Arc::new(InterfaceSelector::new(Arc::new(WindowsRouteTable)));
    ProtectedDialer::new(sel, Arc::new(UnicastIfBinder))
}

#[tokio::test]
async fn protected_dialer_loopback() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
    });
    let mut s = protected().dial("127.0.0.1", port).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
}

#[tokio::test]
async fn protected_dialer_internet() {
    let d = protected();
    let route = d.selector().route_for(ip("140.82.112.3")).unwrap();
    println!("интерфейс для github.com: {route:?}");
    let mut s = d.dial("github.com", 443).await.expect("соединение через физический интерфейс");
    // Минимальная проверка, что соединение живое: отправим мусор, сервер ответит/закроет.
    s.write_all(b"\x16\x03\x01\x00\x01\x00").await.unwrap();
}

/// Требует прав администратора (на раннерах GitHub они есть).
#[test]
fn add_and_delete_route() {
    let rows = WindowsRouteTable.snapshot().unwrap();
    let def = best_route(&rows, ip("198.51.100.77"), &[]).unwrap().clone();
    let spec = RouteSpec {
        prefix: IpPrefix::host(ip("198.51.100.77")), // TEST-NET-2, в интернете не используется
        if_index: def.if_index,
        next_hop: def.next_hop,
        metric: 5,
    };
    let ops = WindowsOps;
    match ops.add_route(&spec) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("нет прав администратора — тест пропущен");
            return;
        }
        r => r.unwrap(),
    }
    let found = |rows: &[bratsk_platform::RouteRow]| rows.iter().any(|r| r.prefix == spec.prefix);
    assert!(found(&WindowsRouteTable.snapshot().unwrap()), "маршрут не появился");
    assert_eq!(ops.add_route(&spec).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    ops.delete_route(&spec).unwrap();
    assert!(!found(&WindowsRouteTable.snapshot().unwrap()), "маршрут не удалён");
    assert_eq!(ops.delete_route(&spec).unwrap_err().kind(), io::ErrorKind::NotFound);
}

#[test]
fn system_proxy_set_and_rollback() {
    let ops: Arc<dyn SystemOps> = Arc::new(WindowsOps);
    let before = ops.read_system_proxy().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, _) = SystemChanges::begin(dir.path(), ops.clone()).unwrap();
    let ours = SystemProxyState {
        enabled: true,
        server: Some("127.0.0.1:18080".into()),
        bypass: Some("<local>".into()),
        auto_config_url: None,
        ..Default::default()
    };
    s.set_system_proxy(&ours).unwrap();
    assert_eq!(ops.read_system_proxy().unwrap(), ours);
    assert!(s.rollback().is_clean());
    assert_eq!(ops.read_system_proxy().unwrap(), before);
}
