//! The path socket's decisions, each on its own, and its send fallback on a
//! real socket. Every await on a socket is bounded (see direct/tests.rs).
use super::*;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("address")
}

const KEY: [u8; 32] = [9; 32];

/// A short-header QUIC packet to us carrying `cid`.
fn short(cid: [u8; CID_LEN]) -> Vec<u8> {
    let mut p = vec![0x40];
    p.extend_from_slice(&cid);
    p.extend_from_slice(&[0u8; 40]);
    p
}

/// A table that knows one peer at `old`, armed, whose packets carried `cid`.
fn known(old: SocketAddr, cid: [u8; CID_LEN]) -> Paths {
    let mut p = Paths::default();
    let (to, copy) = p.best_path(old, &[0u8; 100], true);
    assert_eq!((to, copy), (old, None));
    let i = p.remember(old);
    p.peers[i].key = Some(KEY);
    assert_eq!(p.arrived(old, None, &short(cid), 60, Instant::now()).0, old);
    p
}

/// The one challenge among what `arrived` sends.
fn challenge(outs: &[Out]) -> &Out {
    let mut c = outs.iter().filter(|o| parse_probe(&o.bytes).is_some_and(|(k, _, _)| k == CHALLENGE));
    let first = c.next().expect("the new address is challenged");
    assert!(c.next().is_none(), "one challenge");
    first
}

/// The answer the peer's socket gives to a challenge `out`.
fn answer_to(out: &Out, key: &[u8; 32]) -> ([u8; NONCE_LEN], [u8; MAC_LEN]) {
    let (kind, nonce, _) = parse_probe(&out.bytes).expect("a probe");
    assert_eq!(kind, CHALLENGE);
    (nonce, probe_mac(key, ANSWER, &nonce))
}

#[test]
fn a_datagram_from_a_new_address_of_a_peer_is_delivered_at_once_as_that_peer() {
    let (old, new) = (addr("10.77.2.2:5000"), addr("10.77.2.3:21000"));
    let cid = [1; CID_LEN];
    let mut p = known(old, cid);
    let (seen, out) = p.arrived(new, None, &short(cid), 1200, Instant::now());
    assert_eq!(seen, old, "quinn must see the peer's packet from the address it knows");
    let out = challenge(&out);
    assert_eq!(out.to, new);
}

#[test]
fn bulk_goes_to_a_new_address_only_once_its_answer_validates_it() {
    let (old, new) = (addr("10.77.2.2:5000"), addr("10.77.2.3:21000"));
    let cid = [2; CID_LEN];
    let mut p = known(old, cid);
    let outs = p.arrived(new, None, &short(cid), 1200, Instant::now()).1;
    let out = challenge(&outs);
    let (to, _) = p.best_path(old, &[0u8; 1200], false);
    assert_eq!(to, old, "an unvalidated address carried the send itself");
    let (nonce, mac) = answer_to(out, &KEY);
    assert!(p.validated(new, &nonce, &mac));
    assert_eq!(p.best_path(old, &[0u8; 1200], false), (new, None), "a validated address is the path, with no copy");
}

#[test]
fn copies_to_an_unvalidated_address_stay_within_three_times_what_it_sent() {
    let (old, new) = (addr("10.77.2.2:5000"), addr("10.77.2.3:21000"));
    let cid = [3; CID_LEN];
    let mut p = known(old, cid);
    let replayed: usize = p
        .arrived(new, None, &short(cid), 100, Instant::now())
        .1
        .iter()
        .filter(|o| parse_probe(&o.bytes).is_none())
        .map(|o| o.bytes.len())
        .sum();
    let mut copied = 0;
    for _ in 0..10 {
        if p.best_path(old, &[0u8; 50], false).1 == Some((new, None)) {
            copied += 50;
        }
    }
    assert_eq!(replayed + copied, 300, "what goes to an unvalidated address must stop at 3x the 100 bytes it sent");
}

#[test]
fn an_answer_from_elsewhere_or_under_another_key_validates_nothing() {
    let (old, new, other) = (addr("10.77.2.2:5000"), addr("10.77.2.3:21000"), addr("10.77.9.9:1"));
    let cid = [4; CID_LEN];
    let mut p = known(old, cid);
    let outs = p.arrived(new, None, &short(cid), 1200, Instant::now()).1;
    let out = challenge(&outs);
    let (nonce, mac) = answer_to(out, &KEY);
    assert!(!p.validated(other, &nonce, &mac), "an answer from another address validated the candidate");
    let (_, forged) = answer_to(out, &[1; 32]);
    assert!(!p.validated(new, &nonce, &forged), "an answer under another key validated the candidate");
    assert!(!p.validated(new, &[0; NONCE_LEN], &probe_mac(&KEY, ANSWER, &[0; NONCE_LEN])), "a stale nonce validated it");
    assert_eq!(p.best_path(old, &[0u8; 10], true).0, old);
}

#[test]
fn a_stranger_is_passed_through_untouched() {
    let (old, stranger) = (addr("10.77.2.2:5000"), addr("10.77.5.5:7000"));
    let mut p = known(old, [5; CID_LEN]);
    let (seen, out) = p.arrived(stranger, None, &short([6; CID_LEN]), 1200, Instant::now());
    assert_eq!(seen, stranger);
    assert!(out.is_empty());
    assert!(p.peers.iter().all(|peer| peer.candidate.is_none()));
}

#[test]
fn a_challenge_is_answered_only_under_a_key_this_socket_holds() {
    let (peer, from) = (addr("10.77.1.2:4000"), addr("10.77.1.2:4000"));
    let mut p = Paths::default();
    let i = p.remember(peer);
    p.peers[i].key = Some(KEY);
    let nonce = [7; NONCE_LEN];
    let answer = p
        .probed(from, None, CHALLENGE, &nonce, &probe_mac(&KEY, CHALLENGE, &nonce))
        .expect("a challenge under our key is answered");
    assert_eq!(answer.to, from);
    let (kind, n, mac) = parse_probe(&answer.bytes).expect("a probe");
    assert_eq!((kind, n), (ANSWER, nonce));
    assert!(super::super::ct_eq(mac, &probe_mac(&KEY, ANSWER, &nonce)));
    assert!(p.probed(from, None, CHALLENGE, &nonce, &probe_mac(&[1; 32], CHALLENGE, &nonce)).is_none());
}

/// quinn pins a server connection's sends to the local address its first
/// packet arrived on. When the host loses that address (the slow-link gate's
/// S2 removes it), the send leaves from the routed address instead of being
/// refused forever.
#[tokio::test]
async fn a_send_pinned_to_an_address_the_host_lacks_leaves_from_the_routed_one() {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
    sock.set_nonblocking(true).expect("nonblocking");
    let ps = UdpSocket::new(sock).expect("socket");
    let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("receiver");
    let to = rx.local_addr().expect("receiver addr");
    // 192.0.2.1 (TEST-NET-1) is no address of this host.
    let pinned = Some("192.0.2.1".parse().expect("ip"));
    let t = Transmit { destination: to, ecn: None, contents: b"pinned", segment_size: None, src_ip: pinned };
    tokio::time::timeout(Duration::from_secs(2), ps.io.writable())
        .await
        .expect("the socket never became writable")
        .expect("writable");
    ps.try_send(&t).expect("send");
    let mut buf = [0u8; 16];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
        .await
        .expect("a send pinned to an address the host lacks never arrived")
        .expect("recv");
    assert_eq!(&buf[..n], b"pinned");
    assert_eq!(ps.send_source(pinned), None, "the lost source is remembered");
}

/// What went to the address the peer left before its new one was heard was
/// lost: at the new address's first contact the newest small datagrams go
/// there, newest first and within three times what it sent; bulk never.
#[test]
fn a_new_address_gets_the_newest_small_datagrams_the_old_path_swallowed() {
    let (old, new) = (addr("10.77.2.2:5000"), addr("10.77.2.3:21000"));
    let cid = [8; CID_LEN];
    let mut p = known(old, cid);
    p.best_path(old, &[0xbb; 1200], false);
    for n in 1..=4u8 {
        p.best_path(old, &[n; 60], true);
    }
    // The first datagram from the new address is 100 bytes: 300 may go back.
    let outs = p.arrived(new, None, &short(cid)[..49], 100, Instant::now()).1;
    let replayed: Vec<u8> = outs.iter().filter(|o| parse_probe(&o.bytes).is_none()).map(|o| o.bytes[0]).collect();
    assert_eq!(replayed, [4, 3, 2, 1], "the newest small datagrams, newest first, within 3x 100 bytes");
    assert!(outs.iter().all(|o| o.to == new));
    // A second datagram from the same address replays nothing again.
    let again = p.arrived(new, None, &short(cid), 100, Instant::now()).1;
    assert!(again.iter().all(|o| parse_probe(&o.bytes).is_some()));
}
