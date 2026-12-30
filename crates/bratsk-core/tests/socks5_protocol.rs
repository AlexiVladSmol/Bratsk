//! B14 (#22): SOCKS5 — проверка адресов, полей и точная передача отказов.
//!
//! Все сценарии работают только по loopback с подменными upstream-прокси и
//! локальными эхо-серверами. Проверяются:
//! * разбор `TargetAddr` (порт 0, управляющие символы, некорректные имена,
//!   пределы 255/256 байт, валидные IPv4/IPv6/домен);
//! * ответы upstream SOCKS5 (версия ответа авторизации, короткие ответы,
//!   неизвестный тип адреса, сохранение кода отказа без адреса);
//! * отказы локального SOCKS5 до открытия соединения с целью и валидные цели;
//! * HTTP-регрессия общего `TargetAddr`.

mod common;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bratsk_core::dialer::DirectDialer;
use bratsk_core::inbound::LocalProxy;
use bratsk_core::{Error, ProxyKind, ProxyProfile, TargetAddr, Upstream};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(5);
const TOTAL: Duration = Duration::from_secs(20);

type BoxFut = Pin<Box<dyn Future<Output = ()> + Send>>;

fn proxy_profile(kind: ProxyKind, addr: SocketAddr, creds: Option<(&str, &str)>) -> ProxyProfile {
    ProxyProfile {
        name: "socks5-protocol-test".into(),
        kind,
        host: addr.ip().to_string(),
        port: addr.port(),
        username: creds.map(|(u, _)| u.to_string()),
        password: creds.map(|(_, p)| p.to_string()),
        tls: false,
        tls_server_name: None,
        tls_ca_file: None,
        tls_split: true,
    }
}

fn socks_upstream(addr: SocketAddr, creds: Option<(&str, &str)>) -> Upstream {
    Upstream::new(proxy_profile(ProxyKind::Socks5, addr, creds), Arc::new(DirectDialer::default())).unwrap()
}

fn local_target(port: u16) -> TargetAddr {
    TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
}

/// Запускает mock-сервер, который обслуживает ровно одно входящее соединение.
async fn spawn_mock<F>(script: F) -> SocketAddr
where
    F: FnOnce(TcpStream) -> BoxFut + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            script(stream).await;
        }
    });
    addr
}

async fn accept_socks_no_auth(c: &mut TcpStream) {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await.unwrap();
    assert_eq!(h[0], 0x05, "версия приветствия SOCKS5");
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await.unwrap();
    assert!(methods.contains(&0x00), "клиент должен предложить NO_AUTH: {methods:?}");
    c.write_all(&[0x05, 0x00]).await.unwrap();
}

async fn read_socks_connect_request(c: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 4];
    c.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05, "версия запроса клиента");
    let mut req = head.to_vec();
    let extra = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let len = c.read_u8().await.unwrap();
            req.push(len);
            len as usize + 2
        }
        atyp => panic!("неожиданный ATYP в запросе клиента: {atyp:#04x}"),
    };
    let mut rest = vec![0u8; extra];
    c.read_exact(&mut rest).await.unwrap();
    req.extend_from_slice(&rest);
    req
}

/// Mock-upstream без аутентификации: читает приветствие и CONNECT, отвечает
/// заранее заданными байтами и закрывает соединение.
async fn static_reply_server(reply: Vec<u8>) -> SocketAddr {
    spawn_mock(move |mut c| {
        Box::pin(async move {
            accept_socks_no_auth(&mut c).await;
            let _ = read_socks_connect_request(&mut c).await;
            let _ = c.write_all(&reply).await;
            let _ = c.shutdown().await;
        })
    })
    .await
}

/// Mock-upstream с аутентификацией: читает приветствие и сообщение
/// USER/PASS, затем отвечает заранее заданными байтами.
async fn static_auth_reply_server(reply: Vec<u8>) -> SocketAddr {
    spawn_mock(move |mut c| {
        Box::pin(async move {
            let mut h = [0u8; 2];
            c.read_exact(&mut h).await.unwrap();
            assert_eq!(h[0], 0x05);
            let mut methods = vec![0u8; h[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0x02), "клиент с логином должен предложить USER/PASS");
            c.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_head = [0u8; 2];
            c.read_exact(&mut auth_head).await.unwrap();
            assert_eq!(auth_head[0], 0x01, "версия сообщения RFC 1929");
            let mut user = vec![0u8; auth_head[1] as usize];
            c.read_exact(&mut user).await.unwrap();
            let pass_len = c.read_u8().await.unwrap();
            let mut pass = vec![0u8; pass_len as usize];
            c.read_exact(&mut pass).await.unwrap();

            let _ = c.write_all(&reply).await;
            let _ = c.shutdown().await;
        })
    })
    .await
}

// ---------------------------------------------------------------------------
// TargetAddr::parse
// ---------------------------------------------------------------------------

#[test]
fn target_parse_accepts_valid_ipv4_ipv6_domain_and_field_limit_255() {
    let v4 = TargetAddr::parse("192.0.2.10:8443", None).unwrap();
    assert_eq!(v4.to_string(), "192.0.2.10:8443");
    assert_eq!(v4.host(), "192.0.2.10");
    assert_eq!(v4.port(), 8443);

    let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let parsed_v6 = TargetAddr::parse("[2001:db8::1]:443", None).unwrap();
    assert_eq!(parsed_v6, TargetAddr::Ip(v6));
    assert_eq!(parsed_v6.to_string(), "[2001:db8::1]:443");
    assert_eq!(parsed_v6.host(), "[2001:db8::1]");

    let bare_v6 = TargetAddr::parse("::1", Some(80)).unwrap();
    assert_eq!(bare_v6, TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 80)));

    let domain = TargetAddr::parse("Example.COM:443", None).unwrap();
    assert_eq!(domain, TargetAddr::Domain("example.com".into(), 443));

    let domain255 = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(63));
    assert_eq!(domain255.len(), 255);
    let parsed = TargetAddr::parse(&format!("{domain255}:443"), None).unwrap();
    assert_eq!(parsed, TargetAddr::Domain(domain255, 443));
}

#[test]
fn target_parse_rejects_port_zero_for_ip_and_domain_forms() {
    for (value, default_port) in [
        ("127.0.0.1:0", None),
        ("[::1]:0", None),
        ("example.com:0", None),
        ("example.com", Some(0)),
        ("[::1]", Some(0)),
    ] {
        assert!(
            TargetAddr::parse(value, default_port).is_err(),
            "адрес {value:?} с портом 0 (default={default_port:?}) должен отклоняться"
        );
    }
    assert_eq!(TargetAddr::parse("127.0.0.1:1", None).unwrap().port(), 1);
    assert_eq!(TargetAddr::parse("example.com", Some(65535)).unwrap().port(), 65535);
}

#[test]
fn target_parse_rejects_control_characters_and_invalid_names() {
    let invalid = [
        "bad\0host:80",
        "bad\x1bhost:80",
        "bad\x7fhost:80",
        "bad host:80",
        "bad\thost:80",
        "bad/host:80",
        "[not-an-ip]:80",
        "[example.com]:80",
        "a:b:80",
        "host:80:90",
        ":80",
        "[]:80",
    ];
    for value in invalid {
        assert!(
            TargetAddr::parse(value, Some(443)).is_err(),
            "некорректный адрес {value:?} должен отклоняться"
        );
    }
    let too_long = format!(
        "{}.{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(60),
        "e".repeat(3)
    );
    assert_eq!(too_long.len(), 256);
    assert!(TargetAddr::parse(&format!("{too_long}:443"), None).is_err());
}

#[test]
fn target_parse_rejects_overlong_label_and_non_ascii_domains() {
    let label63 = "a".repeat(63);
    assert_eq!(
        TargetAddr::parse(&format!("{label63}.example:443"), None).unwrap(),
        TargetAddr::Domain(format!("{label63}.example"), 443),
        "метка ровно 63 байта должна приниматься"
    );

    let label64 = "a".repeat(64);
    let cases = [
        ("метка 64 байта", format!("{label64}.example:443")),
        ("кириллица", "пример.рф:443".into()),
        ("полноширинные символы", "example.１２３:443".into()),
    ];
    for (label, value) in cases {
        assert!(TargetAddr::parse(&value, None).is_err(), "{label}: домен {value:?} должен отклоняться");
    }
}

#[test]
fn target_parse_stays_strict_about_surrounding_whitespace() {
    for value in [" example.com:443", "example.com:443 ", "\texample.com:443\n", " 127.0.0.1:80 "] {
        assert!(
            TargetAddr::parse(value, None).is_err(),
            "протокольный разбор {value:?} должен оставаться строгим (без trim)"
        );
    }
}

// ---------------------------------------------------------------------------
// Upstream SOCKS5
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upstream_rejects_wrong_auth_response_version() {
    let server = spawn_mock(|mut c| {
        Box::pin(async move {
            let mut h = [0u8; 2];
            c.read_exact(&mut h).await.unwrap();
            let mut methods = vec![0u8; h[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            c.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_head = [0u8; 2];
            c.read_exact(&mut auth_head).await.unwrap();
            assert_eq!(auth_head, [0x01, 4]);
            let mut user = [0u8; 4];
            c.read_exact(&mut user).await.unwrap();
            assert_eq!(&user, b"user");
            let pass_len = c.read_u8().await.unwrap();
            assert_eq!(pass_len, 4);
            let mut pass = [0u8; 4];
            c.read_exact(&mut pass).await.unwrap();
            assert_eq!(&pass, b"pass");

            // Неверная версия ответа RFC 1929 (0x05 вместо 0x01), статус успеха.
            c.write_all(&[0x05, 0x00]).await.unwrap();

            // Чтобы баговая версия клиента могла вернуть успех, отвечаем на CONNECT.
            let mut head = [0u8; 4];
            if c.read_exact(&mut head).await.is_ok() {
                let mut rest = [0u8; 6];
                let _ = c.read_exact(&mut rest).await;
                let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            }
        })
    })
    .await;

    let up = socks_upstream(server, Some(("user", "pass")));
    let err = up
        .connect(&local_target(8080))
        .await
        .err()
        .expect("неверная версия ответа авторизации не должна приниматься как успех");
    assert!(matches!(err, Error::Protocol(_)), "ожидалась ошибка протокола, получено {err:?}");
}

#[tokio::test]
async fn upstream_rejects_short_auth_reply_and_nonzero_auth_status() {
    let target = local_target(8080);

    let server = static_auth_reply_server(vec![0x01]).await;
    let err = socks_upstream(server, Some(("user", "pass")))
        .connect(&target)
        .await
        .err()
        .expect("короткий ответ аутентификации должен быть отказом");
    assert!(!matches!(err, Error::ProxyDenied(_)), "короткий ответ — не отказ цели: {err:?}");

    let server = static_auth_reply_server(vec![0x01, 0x01]).await;
    let err = socks_upstream(server, Some(("user", "pass")))
        .connect(&target)
        .await
        .err()
        .expect("ненулевой статус аутентификации должен быть отказом");
    assert!(matches!(err, Error::ProxyAuth(_)), "ожидался ProxyAuth, получено {err:?}");
}

#[tokio::test]
async fn upstream_error_reply_without_address_preserves_socks_error_code() {
    let target = local_target(8080);
    let codes = [
        (0x01, "общая ошибка сервера"),
        (0x02, "соединение запрещено правилами"),
        (0x03, "сеть недоступна"),
        (0x04, "хост недоступен"),
        (0x05, "в соединении отказано"),
        (0x06, "истёк TTL"),
        (0x07, "команда не поддерживается"),
        (0x08, "тип адреса не поддерживается"),
    ];
    for (code, phrase) in codes {
        // Полный заголовок ошибки с неизвестным ATYP и без адреса.
        let server = static_reply_server(vec![0x05, code, 0x00, 0x09]).await;
        let err = socks_upstream(server, None)
            .connect(&target)
            .await
            .err()
            .unwrap_or_else(|| panic!("код отказа {code:#04x} без адреса должен вернуть ошибку"));
        match err {
            Error::ProxyDenied(msg) => {
                assert!(msg.contains(phrase), "код {code:#04x}: ожидался текст {phrase:?}, получено {msg:?}")
            }
            other => panic!("код {code:#04x}: ожидался ProxyDenied, получено {other:?}"),
        }
    }

    let truncated = [
        (vec![0x05, 0x05, 0x00, 0x01], "в соединении отказано"),
        (vec![0x05, 0x04, 0x00, 0x01, 127, 0], "хост недоступен"),
        (vec![0x05, 0x07, 0x00, 0x03, 5, b'a', b'b'], "команда не поддерживается"),
    ];
    for (reply, phrase) in truncated {
        let server = static_reply_server(reply).await;
        let err = socks_upstream(server, None)
            .connect(&target)
            .await
            .err()
            .unwrap_or_else(|| panic!("оборванный ответ отказа ({phrase}) не должен быть успехом"));
        match err {
            Error::ProxyDenied(msg) => assert!(
                msg.contains(phrase),
                "оборванный ответ отказа: ожидался текст {phrase:?}, получено {msg:?}"
            ),
            other => panic!("оборванный ответ отказа: ожидался ProxyDenied, получено {other:?}"),
        }
    }
}

#[tokio::test]
async fn upstream_incomplete_success_reply_is_error_and_not_refusal() {
    let target = local_target(8080);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("один байт ответа", vec![0x05]),
        ("короткий заголовок", vec![0x05, 0x00]),
        ("нет адреса IPv4", vec![0x05, 0x00, 0x00, 0x01]),
        ("нет адреса IPv6", vec![0x05, 0x00, 0x00, 0x04]),
        ("неизвестный ATYP", vec![0x05, 0x00, 0x00, 0x09]),
        ("обрезан IPv4", vec![0x05, 0x00, 0x00, 0x01, 127, 0]),
        ("обрезан IPv6", vec![0x05, 0x00, 0x00, 0x04, 0, 0]),
        ("обрезан домен", vec![0x05, 0x00, 0x00, 0x03, 4, b'a', b'b']),
    ];
    for (label, reply) in cases {
        let server = static_reply_server(reply).await;
        match socks_upstream(server, None).connect(&target).await {
            Ok(_) => panic!("{label}: неполный успешный ответ принят как успех"),
            Err(Error::ProxyDenied(msg)) => {
                panic!("{label}: неполный успешный ответ ошибочно выдан за отказ прокси: {msg}")
            }
            Err(_) => {}
        }
    }
}

#[tokio::test]
async fn upstream_greeting_and_connect_reply_version_errors_are_visible() {
    let target = local_target(8080);

    let server = spawn_mock(|mut c| {
        Box::pin(async move {
            let mut h = [0u8; 2];
            c.read_exact(&mut h).await.unwrap();
            let mut methods = vec![0u8; h[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            let _ = c.write_all(&[0x05]).await;
            let _ = c.shutdown().await;
        })
    })
    .await;
    let err = socks_upstream(server, None)
        .connect(&target)
        .await
        .err()
        .expect("короткий выбор метода аутентификации должен быть отказом");
    assert!(!matches!(err, Error::ProxyDenied(_)), "короткий ответ выбора метода: {err:?}");

    let server = spawn_mock(|mut c| {
        Box::pin(async move {
            let mut h = [0u8; 2];
            c.read_exact(&mut h).await.unwrap();
            let mut methods = vec![0u8; h[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            let _ = c.write_all(&[0x04, 0x00]).await;
            let _ = c.shutdown().await;
        })
    })
    .await;
    let err = socks_upstream(server, None)
        .connect(&target)
        .await
        .err()
        .expect("неверная версия выбора метода должна отклоняться");
    assert!(matches!(err, Error::Protocol(_)), "ожидалась ошибка протокола, получено {err:?}");

    let server = static_reply_server(vec![0x04, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
    let err = socks_upstream(server, None)
        .connect(&target)
        .await
        .err()
        .expect("неверная версия ответа CONNECT должна отклоняться");
    assert!(matches!(err, Error::Protocol(_)), "ожидалась ошибка протокола, получено {err:?}");
}

#[tokio::test]
async fn upstream_socks5_valid_targets_are_encoded_for_ipv4_ipv6_and_domain() {
    let v4: SocketAddr = "10.1.2.3:8080".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::1]:8443".parse().unwrap();
    let domain = TargetAddr::Domain("example.com".into(), 443);
    let cases = [
        ("IPv4", TargetAddr::Ip(v4), {
            let mut expected = vec![0x05, 0x01, 0x00, 0x01];
            expected.extend_from_slice(&[10, 1, 2, 3]);
            expected.extend_from_slice(&8080u16.to_be_bytes());
            expected
        }),
        ("IPv6", TargetAddr::Ip(v6), {
            let mut expected = vec![0x05, 0x01, 0x00, 0x04];
            expected.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            expected.extend_from_slice(&8443u16.to_be_bytes());
            expected
        }),
        ("домен", domain, {
            let mut expected = vec![0x05, 0x01, 0x00, 0x03, 11];
            expected.extend_from_slice(b"example.com");
            expected.extend_from_slice(&443u16.to_be_bytes());
            expected
        }),
    ];
    for (label, target, expected) in cases {
        let (tx, rx) = oneshot::channel();
        let server = spawn_mock(move |mut c| {
            Box::pin(async move {
                accept_socks_no_auth(&mut c).await;
                let req = read_socks_connect_request(&mut c).await;
                let _ = tx.send(req);
                let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            })
        })
        .await;
        socks_upstream(server, None)
            .connect(&target)
            .await
            .unwrap_or_else(|e| panic!("{label}: валидная цель должна приниматься: {e}"));
        let req = tokio::time::timeout(STEP, rx)
            .await
            .unwrap_or_else(|_| panic!("{label}: mock не получил запрос"))
            .unwrap();
        assert_eq!(req, expected, "{label}: неверное кодирование запроса CONNECT");
    }
}

#[tokio::test]
async fn upstream_socks5_domain_and_credential_field_limits_255_and_256() {
    let target = local_target(8080);

    // Домен 255 байт кодируется целиком, длина не усекается.
    let domain255 = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(63));
    assert_eq!(domain255.len(), 255);
    let (tx, rx) = oneshot::channel();
    let server = spawn_mock(move |mut c| {
        Box::pin(async move {
            accept_socks_no_auth(&mut c).await;
            let req = read_socks_connect_request(&mut c).await;
            let _ = tx.send(req);
            let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        })
    })
    .await;
    socks_upstream(server, None)
        .connect(&TargetAddr::Domain(domain255.clone(), 443))
        .await
        .expect("домен 255 байт должен приниматься");
    let req = tokio::time::timeout(STEP, rx).await.unwrap().unwrap();
    assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x03]);
    assert_eq!(req[4], 255, "длина домена в запросе");
    assert_eq!(&req[5..5 + 255], domain255.as_bytes());
    assert_eq!(&req[5 + 255..], &443u16.to_be_bytes());

    // Домен 256 байт отклоняется до отправки запроса (без усечения длины).
    let (tx, rx) = oneshot::channel();
    let server = spawn_mock(move |mut c| {
        Box::pin(async move {
            accept_socks_no_auth(&mut c).await;
            let mut buf = [0u8; 16];
            let n = match tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf)).await {
                Ok(Ok(n)) => n as isize,
                _ => -1,
            };
            let _ = tx.send(n);
        })
    })
    .await;
    let domain256 = format!(
        "{}.{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(60),
        "e".repeat(3)
    );
    assert_eq!(domain256.len(), 256);
    let err = socks_upstream(server, None)
        .connect(&TargetAddr::Domain(domain256, 443))
        .await
        .err()
        .expect("домен 256 байт должен отклоняться");
    assert!(matches!(err, Error::Protocol(_)), "ожидалась ошибка протокола, получено {err:?}");
    let read_result = tokio::time::timeout(STEP, rx).await.unwrap().unwrap();
    assert_eq!(read_result, 0, "при отказе 256-байтного домена запрос не должен отправляться");

    // Логин и пароль по 255 байт передаются без усечения.
    let user255 = "u".repeat(255);
    let pass255 = "p".repeat(255);
    let expected_user = user255.clone();
    let expected_pass = pass255.clone();
    let server = spawn_mock(move |mut c| {
        Box::pin(async move {
            let mut h = [0u8; 2];
            c.read_exact(&mut h).await.unwrap();
            let mut methods = vec![0u8; h[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            c.write_all(&[0x05, 0x02]).await.unwrap();

            let ver = c.read_u8().await.unwrap();
            assert_eq!(ver, 0x01);
            let ulen = c.read_u8().await.unwrap();
            assert_eq!(ulen, 255, "длина логина не должна усекаться");
            let mut user = vec![0u8; 255];
            c.read_exact(&mut user).await.unwrap();
            assert_eq!(user, expected_user.as_bytes());
            let plen = c.read_u8().await.unwrap();
            assert_eq!(plen, 255, "длина пароля не должна усекаться");
            let mut pass = vec![0u8; 255];
            c.read_exact(&mut pass).await.unwrap();
            assert_eq!(pass, expected_pass.as_bytes());

            c.write_all(&[0x01, 0x00]).await.unwrap();
            let _ = read_socks_connect_request(&mut c).await;
            let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        })
    })
    .await;
    let up = socks_upstream(server, Some((&user255, &pass255)));
    up.connect(&target).await.expect("логин и пароль 255 байт должны приниматься");

    // 256 байт отклоняются профилем до рукопожатия и без усечения.
    for (label, user, pass) in
        [("логин", "u".repeat(256), "p".to_string()), ("пароль", "u".to_string(), "p".repeat(256))]
    {
        let profile = proxy_profile(
            ProxyKind::Socks5,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            Some((&user, &pass)),
        );
        let err = Upstream::new(profile, Arc::new(DirectDialer::default()))
            .err()
            .unwrap_or_else(|| panic!("{label} 256 байт должен отклоняться профилем"));
        assert!(matches!(err, Error::Config(_)), "{label}: ожидалась ошибка конфигурации, получено {err:?}");
    }
}

// ---------------------------------------------------------------------------
// Локальный SOCKS5
// ---------------------------------------------------------------------------

struct LocalHandle {
    addr: SocketAddr,
    upstream_hits: Arc<AtomicUsize>,
    token: CancellationToken,
    task: JoinHandle<()>,
}

impl LocalHandle {
    async fn stop(self) {
        self.token.cancel();
        tokio::time::timeout(STEP, self.task)
            .await
            .expect("локальный прокси не остановился вовремя")
            .expect("задача локального прокси завершилась паникой");
    }
}

/// Локальный прокси с upstream-ловушкой: считает попытки подключиться к
/// upstream и сразу закрывает их, не открывая соединение с целью.
async fn start_spy_local() -> LocalHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits = upstream_hits.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let up = Arc::new(socks_upstream(upstream_addr, None));
    let proxy = LocalProxy::new(up);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let shutdown = token.clone();
    let task = tokio::spawn(async move { proxy.serve(listener, shutdown).await.unwrap() });
    LocalHandle { addr, upstream_hits, token, task }
}

async fn start_local_http_upstream() -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let upstream_addr = http_proxy(HttpProxyOpts::default()).await;
    let profile = proxy_profile(ProxyKind::Http, upstream_addr, None);
    let up = Arc::new(Upstream::new(profile, Arc::new(DirectDialer::default())).unwrap());
    let proxy = LocalProxy::new(up);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let shutdown = token.clone();
    let task = tokio::spawn(async move { proxy.serve(listener, shutdown).await.unwrap() });
    (addr, token, task)
}

async fn send_socks_request(local: SocketAddr, request: &[u8]) -> Vec<u8> {
    let request = request.to_vec();
    tokio::time::timeout(TOTAL, async move {
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut selection = [0u8; 2];
        c.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [0x05, 0x00], "выбор метода локального SOCKS5");
        c.write_all(&request).await.unwrap();
        c.shutdown().await.unwrap();
        let mut response = Vec::new();
        c.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .expect("локальный SOCKS5 не ответил вовремя")
}

fn assert_socks_reply(response: &[u8], code: u8, label: &str) {
    assert_eq!(response.len(), 10, "{label}: ожидался 10-байтовый ответ SOCKS5, получено {response:?}");
    assert_eq!(response[0], 0x05, "{label}: версия ответа");
    assert_eq!(response[1], code, "{label}: код ответа (получено {response:?})");
    assert_eq!(response[2], 0x00, "{label}: зарезервированный байт");
    assert_eq!(response[3], 0x01, "{label}: ATYP ответа");
    assert!(response[4..].iter().all(|&b| b == 0), "{label}: BND.ADDR/BND.PORT должны быть нулевыми");
}

async fn run_invalid_request(local: &LocalHandle, request: &[u8], expected_code: u8, label: &str) {
    let before = local.upstream_hits.load(Ordering::SeqCst);
    let response = send_socks_request(local.addr, request).await;
    assert_socks_reply(&response, expected_code, label);
    let after = local.upstream_hits.load(Ordering::SeqCst);
    assert_eq!(
        after, before,
        "{label}: локальный прокси не должен подключаться к upstream/цели при невалидном запросе"
    );
}

fn domain_request(host: &[u8], port: u16) -> Vec<u8> {
    assert!(host.len() <= 255);
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&port.to_be_bytes());
    req
}

async fn socks_connect_echo(local: SocketAddr, request: &[u8], payload: &[u8]) {
    tokio::time::timeout(TOTAL, async move {
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut selection = [0u8; 2];
        c.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [0x05, 0x00]);
        c.write_all(request).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05, "{reply:?}");
        assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT отклонён: {reply:?}");
        assert_echo(&mut c, payload).await;
    })
    .await
    .expect("обмен через локальный SOCKS5 не уложился в таймаут");
}

#[tokio::test]
async fn local_socks5_rejects_port_zero_for_ipv4_ipv6_and_domain_without_connecting() {
    let local = start_spy_local().await;

    let mut ipv4 = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    ipv4.extend_from_slice(&0u16.to_be_bytes());
    run_invalid_request(&local, &ipv4, 0x01, "IPv4 порт 0").await;

    let mut ipv6 = vec![0x05, 0x01, 0x00, 0x04];
    ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    ipv6.extend_from_slice(&0u16.to_be_bytes());
    run_invalid_request(&local, &ipv6, 0x01, "IPv6 порт 0").await;

    let domain = domain_request(b"localhost", 0);
    run_invalid_request(&local, &domain, 0x01, "домен с портом 0").await;

    local.stop().await;
}

#[tokio::test]
async fn local_socks5_rejects_control_characters_and_bad_names_without_connecting() {
    let local = start_spy_local().await;

    for (label, host) in [
        ("NUL в имени", b"bad\0host".as_slice()),
        ("ESC в имени", b"bad\x1bhost".as_slice()),
        ("DEL в имени", b"bad\x7fhost".as_slice()),
        ("пробел в имени", b"bad host".as_slice()),
        ("слеш в имени", b"bad/host".as_slice()),
        ("пустое имя", b"".as_slice()),
        ("не UTF-8 имя", &[0xff, 0xfe][..]),
        ("двоеточие в имени", b"bad:name".as_slice()),
    ] {
        let req = domain_request(host, 80);
        run_invalid_request(&local, &req, 0x01, label).await;
    }

    local.stop().await;
}

#[tokio::test]
async fn local_socks5_rejects_overlong_label_and_non_ascii_domains_without_connecting() {
    let local = start_spy_local().await;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("метка 64 байта", format!("{}.com", "a".repeat(64)).into_bytes()),
        ("кириллица", "пример.рф".as_bytes().to_vec()),
        ("полноширинные символы", "example.１２３".as_bytes().to_vec()),
    ];
    for (label, host) in cases {
        let req = domain_request(&host, 80);
        run_invalid_request(&local, &req, 0x01, label).await;
    }
    local.stop().await;
}

#[tokio::test]
async fn local_socks5_rejects_wrong_greeting_version_before_methods() {
    let local = start_spy_local().await;

    // Заголовок приветствия с версией 0x04 и одним методом, но без байта метода:
    // сервер обязан проверить версию сразу и не ждать список методов.
    tokio::time::timeout(STEP, async {
        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(&[0x04, 0x01]).await.unwrap();
        let mut reply = Vec::new();
        c.read_to_end(&mut reply).await.unwrap();
        assert!(
            reply.is_empty() || reply == [0x05, 0xFF],
            "неверная версия приветствия должна отклоняться, получено {reply:?}"
        );
    })
    .await
    .expect("сервер не проверил версию приветствия сразу после заголовка");

    // Полное приветствие с неверной версией и валидный CONNECT: отказ без
    // выбора метода и без обращения к upstream.
    let before = local.upstream_hits.load(Ordering::SeqCst);
    let full = [
        0x04, 0x01, 0x00, // версия 0x04, один метод NO_AUTH
        0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80, // CONNECT 127.0.0.1:80
    ];
    tokio::time::timeout(STEP, async {
        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(&full).await.unwrap();
        let _ = c.shutdown().await;
        let mut reply = Vec::new();
        // Сервер мог закрыть сокет с непрочитанным CONNECT (RST) — важен
        // только сам факт, что выбор NO_AUTH не был отправлен.
        let _ = c.read_to_end(&mut reply).await;
        assert!(
            !reply.starts_with(&[0x05, 0x00]),
            "неверная версия приветствия не должна завершаться выбором NO_AUTH: {reply:?}"
        );
    })
    .await
    .expect("локальный SOCKS5 не ответил вовремя");
    assert_eq!(
        local.upstream_hits.load(Ordering::SeqCst),
        before,
        "при неверной версии приветствия соединение с upstream/целью не открывается"
    );

    local.stop().await;
}

#[tokio::test]
async fn local_socks5_rejects_unknown_address_type_with_0x08() {
    let local = start_spy_local().await;
    for atyp in [0x02u8, 0x05, 0xff] {
        let req = [0x05, 0x01, 0x00, atyp];
        run_invalid_request(&local, &req, 0x08, &format!("неизвестный ATYP {atyp:#04x}")).await;
    }
    local.stop().await;
}

#[tokio::test]
async fn local_socks5_rejects_unsupported_command_with_0x07_before_address_checks() {
    let local = start_spy_local().await;

    // Команда проверяется до разбора адреса: BIND с неизвестным ATYP -> 0x07, не 0x08.
    run_invalid_request(&local, &[0x05, 0x02, 0x00, 0x09], 0x07, "BIND с неизвестным ATYP").await;
    // И с обрезанным адресом: ответ 0x07 приходит без ожидания остальных байт.
    run_invalid_request(&local, &[0x05, 0x02, 0x00, 0x01, 127], 0x07, "BIND с обрезанным адресом").await;

    // Неподдерживаемые команды с валидным адресом тоже отклоняются кодом 0x07.
    for cmd in [0x00u8, 0x02, 0x03, 0x09] {
        let mut req = vec![0x05, cmd, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&8080u16.to_be_bytes());
        run_invalid_request(&local, &req, 0x07, &format!("команда {cmd:#04x}")).await;
    }

    local.stop().await;
}

#[tokio::test]
async fn local_socks5_accepts_valid_ipv4_domain_and_ipv6() {
    let (local, token, task) = start_local_http_upstream().await;

    let echo4 = echo_server(None).await;
    let mut req4 = vec![0x05, 0x01, 0x00, 0x01];
    match echo4.ip() {
        IpAddr::V4(ip) => req4.extend_from_slice(&ip.octets()),
        other => panic!("ожидался IPv4 echo-сервер: {other}"),
    }
    req4.extend_from_slice(&echo4.port().to_be_bytes());
    socks_connect_echo(local, &req4, b"ipv4-ok").await;

    let req_domain = domain_request(b"localhost", echo4.port());
    socks_connect_echo(local, &req_domain, b"domain-ok").await;

    let listener6 = TcpListener::bind("[::1]:0").await.expect("нужен loopback IPv6 для проверки");
    let echo6 = listener6.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener6.accept().await else { break };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let mut req6 = vec![0x05, 0x01, 0x00, 0x04];
    match echo6.ip() {
        IpAddr::V6(ip) => req6.extend_from_slice(&ip.octets()),
        other => panic!("ожидался IPv6 echo-сервер: {other}"),
    }
    req6.extend_from_slice(&echo6.port().to_be_bytes());
    socks_connect_echo(local, &req6, b"ipv6-ok").await;

    token.cancel();
    tokio::time::timeout(STEP, task).await.expect("локальный прокси не остановился").unwrap();
}

// ---------------------------------------------------------------------------
// HTTP-регрессия общего TargetAddr
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_http_connect_rejects_port_zero_without_upstream_contact() {
    let local = start_spy_local().await;
    let before = local.upstream_hits.load(Ordering::SeqCst);
    let response = tokio::time::timeout(TOTAL, async {
        let mut c = TcpStream::connect(local.addr).await.unwrap();
        c.write_all(b"CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n").await.unwrap();
        c.shutdown().await.unwrap();
        let mut response = Vec::new();
        c.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    })
    .await
    .expect("HTTP-ответ не получен вовремя");
    assert!(
        response.starts_with("HTTP/1.1 400"),
        "порт 0 должен давать 400 Bad Request, получено: {response}"
    );
    assert_eq!(
        local.upstream_hits.load(Ordering::SeqCst),
        before,
        "при отказе HTTP CONNECT соединение с целью/upstream не открывается"
    );
    local.stop().await;
}

#[tokio::test]
async fn local_http_connect_accepts_valid_ipv6_target() {
    let (local, token, task) = start_local_http_upstream().await;
    let listener6 = TcpListener::bind("[::1]:0").await.expect("нужен loopback IPv6 для проверки");
    let echo6 = listener6.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener6.accept().await else { break };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    tokio::time::timeout(TOTAL, async {
        let mut c = TcpStream::connect(local).await.unwrap();
        c.write_all(format!("CONNECT {echo6} HTTP/1.1\r\nHost: {echo6}\r\n\r\n").as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_echo(&mut c, b"http-ipv6-ok").await;
    })
    .await
    .expect("HTTP CONNECT через IPv6 не уложился в таймаут");

    token.cancel();
    tokio::time::timeout(STEP, task).await.expect("локальный прокси не остановился").unwrap();
}
