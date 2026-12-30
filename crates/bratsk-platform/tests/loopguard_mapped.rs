//! B17 / P3.3 (#25): IPv4-mapped IPv6 адреса в `LoopGuard`.
//!
//! Один и тот же адрес в IPv4 и `::ffff:a.b.c.d` должен регистрироваться,
//! находиться и удаляться как одна запись. Нативный IPv6 (включая устаревшую
//! IPv4-compatible форму `::a.b.c.d`) и другие порты объединять нельзя.

use std::net::{IpAddr, SocketAddr};

use bratsk_platform::LoopGuard;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn ipv4_and_mapped_ipv6_match_in_both_directions() {
    let v4_registered = LoopGuard::new();
    v4_registered.add_proxy([ip("192.0.2.5")], 3128);
    assert!(v4_registered.is_loop(sa("192.0.2.5:3128")));
    assert!(
        v4_registered.is_loop(sa("[::ffff:192.0.2.5]:3128")),
        "mapped-представление должно находить IPv4-прокси"
    );
    assert_eq!(v4_registered.hits(), 2);

    let mapped_registered = LoopGuard::new();
    mapped_registered.add_proxy([ip("::ffff:192.0.2.5")], 3128);
    assert!(mapped_registered.is_loop(sa("[::ffff:192.0.2.5]:3128")));
    assert!(
        mapped_registered.is_loop(sa("192.0.2.5:3128")),
        "IPv4-представление должно находить mapped-прокси"
    );
    assert_eq!(mapped_registered.hits(), 2);
}

#[test]
fn registration_canonicalizes_and_deduplicates_mapped_and_ipv4() {
    let g = LoopGuard::new();
    g.add_proxy([ip("192.0.2.5"), ip("::ffff:192.0.2.5"), ip("192.0.2.5")], 3128);

    assert_eq!(
        g.endpoints(),
        vec![sa("192.0.2.5:3128")],
        "две формы одного адреса должны храниться как одна каноническая запись"
    );
    assert_eq!(g.hits(), 0);
}

#[test]
fn native_ipv6_is_not_merged_with_ipv4_or_mapped() {
    let g = LoopGuard::new();
    g.add_proxy([ip("2001:db8::5"), ip("::1"), ip("::192.0.2.5"), ip("::")], 3128);

    assert_eq!(g.endpoints().len(), 4, "нативные IPv6-адреса не должны сливаться друг с другом");
    assert!(g.is_loop(sa("[2001:db8::5]:3128")));
    assert!(g.is_loop(sa("[::1]:3128")));
    assert!(g.is_loop(sa("[::c000:205]:3128")), "IPv4-compatible ::192.0.2.5 остаётся IPv6");
    assert!(g.is_loop(sa("[::]:3128")));

    assert!(!g.is_loop(sa("192.0.2.5:3128")), "IPv4-compatible IPv6 нельзя путать с IPv4");
    assert!(!g.is_loop(sa("[::ffff:192.0.2.5]:3128")), "IPv4-compatible IPv6 нельзя путать с IPv4-mapped");
    assert!(!g.is_loop(sa("127.0.0.1:3128")), "::1 нельзя превращать в IPv4 loopback");
    assert!(!g.is_loop(sa("[::ffff:127.0.0.1]:3128")));
    assert!(!g.is_loop(sa("[::ffff:0.0.0.0]:3128")), ":: нельзя объединять с mapped 0.0.0.0");
    assert_eq!(g.hits(), 4);
}

#[test]
fn mapped_loopback_matches_ipv4_but_not_native_ipv6_loopback() {
    let g = LoopGuard::new();
    g.add_proxy([ip("::ffff:127.0.0.1")], 3128);

    assert!(g.is_loop(sa("127.0.0.1:3128")));
    assert!(g.is_loop(sa("[::ffff:127.0.0.1]:3128")));
    assert!(!g.is_loop(sa("[::1]:3128")), "нативный IPv6 loopback отличается от mapped");
    assert_eq!(g.endpoints(), vec![sa("127.0.0.1:3128")]);
    assert_eq!(g.hits(), 2);
}

#[test]
fn different_ports_are_not_merged_across_representations() {
    let g = LoopGuard::new();
    g.add_proxy([ip("::ffff:192.0.2.5")], 3128);
    assert!(g.is_loop(sa("[::ffff:192.0.2.5]:3128")));
    assert!(g.is_loop(sa("192.0.2.5:3128")));
    assert!(!g.is_loop(sa("192.0.2.5:443")), "другой порт IPv4 — не петля");
    assert!(!g.is_loop(sa("[::ffff:192.0.2.5]:443")), "другой порт mapped — не петля");

    g.add_proxy([ip("192.0.2.5")], 8443);
    assert!(g.is_loop(sa("[::ffff:192.0.2.5]:8443")));
    assert_eq!(g.endpoints().len(), 2, "один адрес на двух портах — две записи");
    assert_eq!(g.hits(), 3);
}

#[test]
fn clear_removes_normalized_endpoints() {
    let g = LoopGuard::new();
    g.add_proxy([ip("::ffff:192.0.2.5")], 3128);
    assert!(g.is_loop(sa("192.0.2.5:3128")));

    g.clear();
    assert!(g.endpoints().is_empty());
    assert!(!g.is_loop(sa("192.0.2.5:3128")));
    assert!(!g.is_loop(sa("[::ffff:192.0.2.5]:3128")));
    assert_eq!(g.hits(), 1);
}
