//! PR #91, замечание Helium №3: таймаут разрешения имени в `ProtectedDialer`
//! классифицируется как DNS-таймаут и при собственном таймауте, и при внешнем
//! общем дедлайне `Upstream` (короче `connect_timeout`). Время Tokio
//! остановлено, поэтому нулевые таймауты истекают синхронно и не соревнуются
//! с системным резолвером имён в зоне `.invalid` (на Windows таймер и
//! `spawn_blocking` иначе могут завершиться в любом порядке).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bratsk_core::dialer::{DialError, Dialer};
use bratsk_core::{CheckErrorKind, ProxyKind, ProxyProfile, TargetAddr, Upstream};
use bratsk_platform::{InterfaceSelector, ProtectedDialer, RouteRow, RouteTable, SocketBinder};
use socket2::Socket;

struct EmptyTable;

impl RouteTable for EmptyTable {
    fn snapshot(&self) -> io::Result<Vec<RouteRow>> {
        Ok(Vec::new())
    }
}

struct NoopBinder;

impl SocketBinder for NoopBinder {
    fn bind_to_interface(&self, _s: &Socket, _if_index: u32, _ipv6: bool) -> io::Result<()> {
        Ok(())
    }
}

fn dialer(connect_timeout: Duration) -> ProtectedDialer {
    let sel = Arc::new(InterfaceSelector::new(Arc::new(EmptyTable)));
    let mut d = ProtectedDialer::new(sel, Arc::new(NoopBinder));
    d.connect_timeout = connect_timeout;
    d
}

fn profile(host: &str) -> ProxyProfile {
    ProxyProfile {
        name: "проверка-91-dns".into(),
        kind: ProxyKind::Http,
        host: host.into(),
        port: 3128,
        username: None,
        password: None,
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn target() -> TargetAddr {
    TargetAddr::parse("198.51.100.10:443", None).unwrap()
}

#[tokio::test(start_paused = true)]
async fn protected_dialer_own_dns_timeout_is_dns_error() {
    let d = dialer(Duration::ZERO);
    let result =
        tokio::time::timeout(Duration::from_secs(3), d.dial("bratsk-pr91-protected-timeout.invalid", 3128))
            .await
            .expect("таймаут DNS ProtectedDialer не должен зависать");
    let err = result.expect_err("нулевой таймаут разрешения имени должен быть ошибкой");
    match DialError::from_io(err) {
        Ok(DialError::Dns { host, source }) => {
            assert_eq!(host, "bratsk-pr91-protected-timeout.invalid");
            assert_eq!(source.kind(), io::ErrorKind::TimedOut, "{source}");
        }
        Ok(other) => panic!("таймаут DNS пришёл как не-DNS ошибка: {other}"),
        Err(other) => panic!("таймаут DNS потерял DialError: {other}"),
    }
}

#[tokio::test(start_paused = true)]
async fn protected_dialer_external_deadline_dns_timeout_is_dns_error() {
    // Собственный connect_timeout больше общего дедлайна Upstream: сработать
    // должен именно общий дедлайн, но фаза разрешения имени обязана остаться
    // DNS-таймаутом, а не «TCP-подключением к прокси».
    let d = Arc::new(dialer(Duration::from_secs(10)));
    let up = Upstream::new(profile("bratsk-pr91-external-deadline.invalid"), d)
        .unwrap()
        .with_handshake_timeout(Duration::ZERO);
    let err = tokio::time::timeout(Duration::from_secs(3), up.probe(&target()))
        .await
        .expect("внешний дедлайн DNS ProtectedDialer не должен зависать")
        .expect_err("нулевой общий дедлайн должен быть ошибкой");
    assert_eq!(err.check_kind(), CheckErrorKind::Dns, "неверная категория: {err}");
    assert!(err.is_timeout(), "таймаут DNS не отмечен признаком таймаута: {err}");
    let text = err.to_string();
    assert!(text.starts_with("DNS:"), "ожидалась метка DNS: {text}");
    assert!(text.contains("таймаут разрешения имени"), "ожидался текст DNS-таймаута: {text}");
}

/// IP-литерал не проходит через DNS: при истёкшем дедлайне это TCP-таймаут,
/// а не DNS-таймаут, и системный резолвер не запускается.
#[tokio::test(start_paused = true)]
async fn ip_literal_with_expired_deadline_is_tcp_timeout() {
    for host in ["127.0.0.1", "::1"] {
        let d = dialer(Duration::ZERO);
        let err = d.dial(host, 3128).await.expect_err("нулевой таймаут не должен подключаться");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        match DialError::from_io(err) {
            Ok(DialError::Tcp { addr, source }) => {
                assert_eq!(addr, format!("{host}:3128"), "IP-литерал должен попасть в TCP-ошибку");
                assert_eq!(source.kind(), io::ErrorKind::TimedOut, "{source}");
            }
            Ok(other) => panic!("IP-литерал {host} ошибочно классифицирован как DNS: {other}"),
            Err(other) => panic!("ошибка IP-литерала потеряла DialError: {other}"),
        }
    }
}
