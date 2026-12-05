//! The exchange rules (proofs/wg_psk_model.py) and the QUIC-only gate.

use super::*;
use anyhow::Result;
use std::any::Any;
use std::net::{Ipv6Addr, SocketAddr};

fn ip(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
}

const C1: LinkId = [1; 16];
const C2: LinkId = [2; 16];

/// Cross-implementation invariant: both daemons compute the role from the same
/// two addresses, each passing its own first. Exactly one of them initiates,
/// for every pair, and the answer does not depend on which end asks.
#[test]
fn exactly_one_end_initiates_and_both_agree_which() {
    let addrs = [
        ip("fd7a:115c:a1e0::1"),
        ip("fd7a:115c:a1e0::2"),
        ip("fd7a:115c:a1e0:ab12::1"),
        ip("fdf1:2:3::9"),
        ip("fd00::ffff"),
    ];
    for &a in &addrs {
        for &b in &addrs {
            if a == b {
                assert!(!initiator(a, b), "a node never initiates with itself");
                continue;
            }
            assert!(initiator(a, b) ^ initiator(b, a), "{a} {b}: exactly one initiates");
            // What end A computes about the pair equals what end B computes,
            // seen from A: the inputs are the same two public addresses.
            let a_thinks_a_starts = initiator(a, b);
            let b_thinks_a_starts = !initiator(b, a);
            assert_eq!(a_thinks_a_starts, b_thinks_a_starts);
        }
    }
}

/// The model's happy path, then a rotation to a new connection.
#[test]
fn offer_answer_and_rotation() {
    let peer = ip("fd00::2");
    let mut i: Exchange<&str> = Exchange::default();
    let mut r: Exchange<&str> = Exchange::default();
    assert!(i.wants_offer(peer, C1, false));
    let s1 = i.offer(peer, C1, "c1");
    assert!(i.wants_offer(peer, C1, true), "re-offer while unanswered");

    assert!(r.offer_is_newer(ip("fd00::1"), "Ikey", s1));
    r.offer_installed(ip("fd00::1"), "Ikey", s1);

    assert_eq!(i.answer(peer, s1, C1), Some("c1"));
    i.answered(peer, s1, C1);
    assert!(!i.wants_offer(peer, C1, true), "at rest");
    assert!(i.wants_offer(peer, C1, false), "a removed WireGuard peer is offered again");

    // A new connection: offer again, and the answer installs that key.
    assert!(i.wants_offer(peer, C2, true));
    let s2 = i.offer(peer, C2, "c2");
    assert!(r.offer_is_newer(ip("fd00::1"), "Ikey", s2));
    assert_eq!(i.answer(peer, s2, C2), Some("c2"));
    i.answered(peer, s2, C2);
    assert!(!i.wants_offer(peer, C2, true));
}

/// The model's no-seq mutant: answers can arrive out of order across two
/// connections. The older one must not overwrite the newer.
#[test]
fn a_stale_answer_or_offer_is_never_installed() {
    let peer = ip("fd00::2");
    let mut i: Exchange<&str> = Exchange::default();
    let s1 = i.offer(peer, C1, "c1");
    let s2 = i.offer(peer, C2, "c2");
    i.answered(peer, s2, C2);
    assert_eq!(i.answer(peer, s1, C1), None, "older than what is installed");

    let mut r: Exchange<&str> = Exchange::default();
    r.offer_installed(ip("fd00::1"), "Ikey", s2);
    assert!(!r.offer_is_newer(ip("fd00::1"), "Ikey", s1));
    assert!(!r.offer_is_newer(ip("fd00::1"), "Ikey", s2), "a repeat is not newer");
    assert!(r.offer_is_newer(ip("fd00::1"), "new-key-after-restart", s1));
}

/// An answer must name an offer we made, on the connection we made it on.
#[test]
fn an_answer_for_another_link_is_refused() {
    let peer = ip("fd00::2");
    let mut i: Exchange<&str> = Exchange::default();
    let s1 = i.offer(peer, C1, "c1");
    assert_eq!(i.answer(peer, s1, C2), None);
    assert_eq!(i.answer(peer, s1 + 7, C1), None);
    assert_eq!(i.answer(ip("fd00::3"), s1, C1), None);
}

#[test]
fn forget_starts_over() {
    let peer = ip("fd00::2");
    let mut i: Exchange<&str> = Exchange::default();
    let s1 = i.offer(peer, C1, "c1");
    i.answered(peer, s1, C1);
    i.offer_installed(peer, "k", 9);
    i.forget(peer);
    assert!(i.wants_offer(peer, C1, true));
    assert!(i.offer_is_newer(peer, "k", 1));
}

#[test]
fn messages_round_trip_and_malformed_ones_are_refused() {
    let key = "CGvr2hJ9SEx9RyPPiaZ5RJgZ7XwnOI0X/1BGBkDXBH0=";
    let v = message("wg-key", key, 51820, 3, &C1);
    let m = Message::parse(&v).expect("parses");
    assert_eq!((m.pubkey.as_str(), m.port, m.seq, m.link), (key, 51820, 3, C1));
    assert_eq!(Some(m.key), key_bytes(key));
    for bad in [
        serde_json::json!({"pubkey": key, "port": 51820, "seq": 3}),
        serde_json::json!({"pubkey": "short", "port": 51820, "seq": 3, "link": hex::encode(C1)}),
        serde_json::json!({"pubkey": key, "port": 0, "seq": 3, "link": hex::encode(C1)}),
        serde_json::json!({"pubkey": key, "port": 70000, "seq": 3, "link": hex::encode(C1)}),
        serde_json::json!({"pubkey": key, "port": 51820, "seq": 0, "link": hex::encode(C1)}),
        serde_json::json!({"pubkey": key, "port": 51820, "seq": 3, "link": "abcd"}),
    ] {
        assert_eq!(Message::parse(&bad), None, "{bad}");
    }
}

/// A link that is not direct QUIC, even one that reports a socket address.
struct NotQuic(Option<SocketAddr>);
/// A link over a real (hybrid) direct QUIC connection.
struct Quic(quinn::Connection);

macro_rules! stub_transport {
    ($t:ty, $quic:expr) => {
        #[async_trait::async_trait]
        impl filament_transport::net::Transport for $t {
            async fn send_control(&self, _: &serde_json::Value) -> Result<()> {
                Ok(())
            }
            async fn send_frame(&self, _: u32, _: u64, _: &[u8]) -> Result<()> {
                Ok(())
            }
            async fn flush(&self) -> Result<()> {
                Ok(())
            }
            fn max_payload(&self) -> usize {
                1200
            }
            fn as_any(&self) -> &dyn Any {
                self
            }
            fn quic_connection(&self) -> Option<quinn::Connection> {
                ($quic)(self)
            }
        }
    };
}
stub_transport!(NotQuic, |_: &NotQuic| None);
stub_transport!(Quic, |s: &Quic| Some(s.0.clone()));

/// A link without a QUIC connection never reaches the WireGuard exchange,
/// whatever address it reports; a direct QUIC link does, with the address its
/// connection is pinned to.
#[tokio::test]
async fn only_a_direct_quic_link_passes_the_wireguard_gate() {
    for addr in [None, Some("203.0.113.7:41641".parse().unwrap())] {
        assert!(wg_link(&NotQuic(addr)).is_none(), "non-QUIC link with address {addr:?}");
    }

    let acc = quinn::Endpoint::server(
        filament_transport::direct::server_config().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = acc.local_addr().unwrap();
    let mut dial = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    dial.set_default_client_config(filament_transport::direct::client_config().unwrap());
    let (d, _a) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::join!(
            async { dial.connect(addr, "filament-direct").unwrap().await.unwrap() },
            async { acc.accept().await.unwrap().await.unwrap() },
        )
    })
    .await
    .expect("handshake within 20 s");
    let (conn, at) = wg_link(&Quic(d.clone())).expect("a direct QUIC link passes");
    assert_eq!(at, addr);
    assert_eq!(conn.stable_id(), d.stable_id());
    // And after it: a non-QUIC link (the same peer gone relayed) still has
    // nothing to derive from. No earlier connection stands in for it.
    for addr in [None, Some(at)] {
        assert!(wg_link(&NotQuic(addr)).is_none(), "non-QUIC link after a QUIC one, {addr:?}");
    }
}
