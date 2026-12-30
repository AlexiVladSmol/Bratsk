//! Защищённый dialer на Linux с поддельной таблицей маршрутов и привязкой:
//! проверяем, что каждый сокет перед connect() привязывается к интерфейсу,
//! выбранному в обход «туннеля».

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use bratsk_core::dialer::Dialer;
use bratsk_platform::{InterfaceSelector, ProtectedDialer, RouteRow, RouteTable, SocketBinder};
use socket2::Socket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Table;
impl RouteTable for Table {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
        Ok(vec![
            // «физический» loopback
            RouteRow { prefix: "127.0.0.0/8".parse().unwrap(), if_index: 1, next_hop: None, metric: 50 },
            // «TUN» с более длинным префиксом и меньшей метрикой — должен быть обойдён
            RouteRow { prefix: "127.0.0.0/9".parse().unwrap(), if_index: 40, next_hop: None, metric: 1 },
        ])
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

async fn echo() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    a
}

fn dialer() -> (ProtectedDialer, Arc<RecordingBinder>, Arc<InterfaceSelector>) {
    let sel = Arc::new(InterfaceSelector::new(Arc::new(Table)));
    sel.set_excluded(vec![40]);
    let b = Arc::new(RecordingBinder::default());
    (ProtectedDialer::new(sel.clone(), b.clone()), b, sel)
}

#[tokio::test]
async fn binds_to_physical_interface_and_connects() {
    let addr = echo().await;
    let (d, binder, _) = dialer();
    let mut s = d.dial("127.0.0.1", addr.port()).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
    assert_eq!(*binder.0.lock().unwrap(), vec![(1, false)]);
}

#[tokio::test]
async fn no_route_outside_tunnel_is_an_error() {
    let (d, binder, sel) = dialer();
    sel.set_excluded(vec![1, 40]);
    let e = d.dial("127.0.0.1", 9).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NetworkUnreachable);
    assert!(binder.0.lock().unwrap().is_empty(), "без маршрута сокет не создаётся");
}

/// `pin_host` принимает IP-литералы (IPv4 и IPv6) локально, без DNS, и
/// возвращает ровно переданный адрес.
#[tokio::test]
async fn pin_host_accepts_ip_literals_without_dns() {
    let (d, binder, _) = dialer();
    for host in ["192.0.2.77", "2001:db8::77"] {
        let expected: IpAddr = host.parse().unwrap();
        assert_eq!(d.pin_host(host, 3128).await.unwrap(), vec![expected], "литерал {host} без DNS");
    }
    assert!(binder.0.lock().unwrap().is_empty(), "pin_host не создаёт сокетов");
}

#[tokio::test]
async fn pinned_host_is_used_without_dns() {
    let addr = echo().await;
    let (d, binder, _) = dialer();
    let ips = d.pin_host("localhost", addr.port()).await.unwrap();
    assert!(ips.iter().any(IpAddr::is_loopback));
    // Имя в верхнем регистре берётся из закреплённых адресов.
    let r = d.dial("LOCALHOST", addr.port()).await;
    if ips.contains(&"127.0.0.1".parse().unwrap()) {
        r.unwrap();
        assert!(binder.0.lock().unwrap().contains(&(1, false)));
    }
}
