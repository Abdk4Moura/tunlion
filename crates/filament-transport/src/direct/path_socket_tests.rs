//! The path socket's decisions, each on its own, and its send fallback on a
//! real socket. Every await on a socket is bounded (see direct/tests.rs).
use super::*;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("address")
}

const KEY: [u8; 32] = [9; 32];

/// Where quinn's datagram to `dest` goes: the route's first path, and the
/// copy to a candidate.
fn sent(p: &mut Paths, dest: SocketAddr, contents: &[u8], single: bool) -> (SocketAddr, Option<(SocketAddr, Option<IpAddr>)>) {
    let segment = if single { contents.len() } else { contents.len() / 2 };
    let s = p.send_to(dest, contents, segment, Instant::now());
    (s.to[0].expect("a path").1, s.copy.map(|(_, to, local)| (to, local)))
}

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
    let (to, copy) = sent(&mut p, old, &[0u8; 100], true);
    assert_eq!((to, copy), (old, None));
    let i = p.remember(old);
    p.peers[i].key = Some(KEY);
    assert_eq!(p.arrived(PRIMARY, old, None, &short(cid), 60, Instant::now()).0, old);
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
    let (seen, out) = p.arrived(PRIMARY, new, None, &short(cid), 1200, Instant::now());
    assert_eq!(seen, old, "quinn must see the peer's packet from the address it knows");
    let out = challenge(&out);
    assert_eq!(out.to, new);
}

#[test]
fn bulk_goes_to_a_new_address_only_once_its_answer_validates_it() {
    let (old, new) = (addr("10.77.2.2:5000"), addr("10.77.2.3:21000"));
    let cid = [2; CID_LEN];
    let mut p = known(old, cid);
    let outs = p.arrived(PRIMARY, new, None, &short(cid), 1200, Instant::now()).1;
    let out = challenge(&outs);
    let (to, _) = sent(&mut p, old, &[0u8; 1200], false);
    assert_eq!(to, old, "an unvalidated address carried the send itself");
    let (nonce, mac) = answer_to(out, &KEY);
    assert!(p.validated(PRIMARY, new, &nonce, &mac, Instant::now()).is_some());
    assert_eq!(sent(&mut p, old, &[0u8; 1200], false), (new, None), "a validated address is the path, with no copy");
}

#[test]
fn copies_to_an_unvalidated_address_stay_within_three_times_what_it_sent() {
    let (old, new) = (addr("10.77.2.2:5000"), addr("10.77.2.3:21000"));
    let cid = [3; CID_LEN];
    let mut p = known(old, cid);
    let replayed: usize = p
        .arrived(PRIMARY, new, None, &short(cid), 100, Instant::now())
        .1
        .iter()
        .filter(|o| parse_probe(&o.bytes).is_none())
        .map(|o| o.bytes.len())
        .sum();
    let mut copied = 0;
    for _ in 0..10 {
        if sent(&mut p, old, &[0u8; 50], false).1 == Some((new, None)) {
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
    let outs = p.arrived(PRIMARY, new, None, &short(cid), 1200, Instant::now()).1;
    let out = challenge(&outs);
    let (nonce, mac) = answer_to(out, &KEY);
    assert!(p.validated(PRIMARY, other, &nonce, &mac, Instant::now()).is_none(), "an answer from another address validated the candidate");
    let (_, forged) = answer_to(out, &[1; 32]);
    assert!(p.validated(PRIMARY, new, &nonce, &forged, Instant::now()).is_none(), "an answer under another key validated the candidate");
    assert!(p.validated(PRIMARY, new, &[0; NONCE_LEN], &probe_mac(&KEY, ANSWER, &[0; NONCE_LEN]), Instant::now()).is_none(), "a stale nonce validated it");
    assert_eq!(sent(&mut p, old, &[0u8; 10], true).0, old);
}

#[test]
fn a_stranger_is_passed_through_untouched() {
    let (old, stranger) = (addr("10.77.2.2:5000"), addr("10.77.5.5:7000"));
    let mut p = known(old, [5; CID_LEN]);
    let (seen, out) = p.arrived(PRIMARY, stranger, None, &short([6; CID_LEN]), 1200, Instant::now());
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
    let now = Instant::now();
    let (answers, _) = p.probed(PRIMARY, from, None, PROBE_LEN, CHALLENGE, &nonce, &[], &probe_mac(&KEY, CHALLENGE, &nonce), now);
    let answer = answers.first().expect("a challenge under our key is answered");
    assert_eq!(answer.to, from);
    let (kind, n, mac) = parse_probe(&answer.bytes).expect("a probe");
    assert_eq!((kind, n), (ANSWER, nonce));
    assert!(super::super::ct_eq(mac, &probe_mac(&KEY, ANSWER, &nonce)));
    assert!(p.probed(PRIMARY, from, None, PROBE_LEN, CHALLENGE, &nonce, &[], &probe_mac(&[1; 32], CHALLENGE, &nonce), now).0.is_empty());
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
    sent(&mut p, old, &[0xbb; 1200], false);
    for n in 1..=4u8 {
        sent(&mut p, old, &[n; 60], true);
    }
    // The first datagram from the new address is 100 bytes: 300 may go back.
    let outs = p.arrived(PRIMARY, new, None, &short(cid)[..49], 100, Instant::now()).1;
    let replayed: Vec<u8> = outs.iter().filter(|o| parse_probe(&o.bytes).is_none()).map(|o| o.bytes[0]).collect();
    assert_eq!(replayed, [4, 3, 2, 1], "the newest small datagrams, newest first, within 3x 100 bytes");
    assert!(outs.iter().all(|o| o.to == new));
    // A second datagram from the same address replays nothing again.
    let again = p.arrived(PRIMARY, new, None, &short(cid), 100, Instant::now()).1;
    assert!(again.iter().all(|o| parse_probe(&o.bytes).is_some()));
}

#[test]
fn the_direct_path_carries_while_trusted_then_the_relay_then_both() {
    use PathState::{Failed, Suspect, Trusted};
    assert_eq!(best_path(Trusted, None), Route::Direct);
    assert_eq!(best_path(Failed, None), Route::Direct, "with no relay path the direct one is all there is");
    assert_eq!(best_path(Suspect, None), Route::Direct);
    assert_eq!(best_path(Trusted, Some(Trusted)), Route::Direct, "a trusted direct path wins over a trusted relay");
    assert_eq!(best_path(Trusted, Some(Failed)), Route::Direct);
    assert_eq!(best_path(Trusted, Some(Suspect)), Route::Direct);
    assert_eq!(best_path(Failed, Some(Trusted)), Route::Relay, "a silent direct path fails over to the trusted relay");
    assert_eq!(best_path(Failed, Some(Failed)), Route::Both, "with nothing trusted both paths carry");
    assert_eq!(best_path(Failed, Some(Suspect)), Route::Both, "a failed direct path and a suspect relay: both carry");
    assert_eq!(best_path(Suspect, Some(Trusted)), Route::Both, "a suspect direct path: both carry, and it keeps its trust");
    assert_eq!(best_path(Suspect, Some(Failed)), Route::Both);
}

/// A path's state from its own record: failed with no answer within the
/// trust window or once its data stalled, suspect once its data is overdue
/// or a challenge goes unanswered for three of its lowest recent round
/// trips, trusted again by an answer to a challenge asked since.
#[test]
fn a_path_is_suspect_on_the_first_sign_and_failed_only_on_a_stall_or_silence() {
    let t0 = Instant::now();
    let rtt = Duration::from_millis(200);
    let mut trust = Trust::default();
    assert_eq!(trust.path_state(t0), PathState::Failed, "never answered");
    let nonce = trust.ask(t0);
    assert!(trust.answered(&nonce, t0 + rtt));
    let t1 = t0 + rtt;
    assert_eq!(trust.path_state(t1), PathState::Trusted);
    // The connection's data on it is overdue: suspect until an answer to a
    // challenge asked since.
    let stale = trust.ask(t1);
    let overdue = t1 + Duration::from_millis(10);
    trust.suspected(overdue);
    assert_eq!(trust.path_state(overdue), PathState::Suspect);
    let fresh = trust.ask(overdue);
    assert!(trust.answered(&stale, overdue + rtt));
    assert_eq!(trust.path_state(overdue + rtt), PathState::Suspect, "an answer to a challenge from before the sign does not end it");
    assert!(trust.answered(&fresh, overdue + rtt * 2));
    assert_eq!(trust.path_state(overdue + rtt * 2), PathState::Trusted, "the path answered again");
    // A challenge owed for three round trips (the queue bound's allowance,
    // never under its floor) makes it suspect, by time alone.
    let t2 = overdue + rtt * 2;
    let owed = trust.ask(t2);
    let at = t2 + allowed_queue(rtt) * SUSPECT_RTTS;
    assert_eq!(trust.suspect_at(), Some(at));
    assert_eq!(trust.path_state(at - Duration::from_millis(1)), PathState::Trusted);
    assert_eq!(trust.path_state(at), PathState::Suspect);
    assert!(trust.path_trusted(at), "a suspect path keeps its trust");
    assert!(trust.answered(&owed, at + rtt));
    assert_eq!(trust.path_state(at + rtt), PathState::Trusted, "a late answer: slow, not gone");
    // A stall fails it at once; only a new answer trusts it again.
    trust.failed(at + rtt);
    assert_eq!(trust.path_state(at + rtt), PathState::Failed);
    let again = trust.ask(at + rtt);
    assert!(trust.answered(&again, at + rtt * 2));
    assert_eq!(trust.path_state(at + rtt * 2), PathState::Trusted);
    // Silence for the trust window fails it too.
    assert_eq!(trust.path_state(at + rtt * 2 + TRUST_FOR), PathState::Failed);
}

#[test]
fn a_late_answer_still_trusts_its_path_and_only_silence_lets_it_lapse() {
    let t0 = Instant::now();
    let mut trust = Trust::default();
    assert!(!trust.path_trusted(t0), "a path no answer vouched for is not trusted");
    let first = trust.ask(t0);
    for _ in 0..3 {
        trust.ask(t0);
    }
    // The first challenge's answer comes four challenges late (a queue of
    // seconds in front of the path): slow, not dead.
    let late = t0 + PROBE_EVERY * 4;
    assert!(trust.answered(&first, late), "a late answer to one of our challenges counts");
    assert!(trust.path_trusted(late + TRUST_FOR - Duration::from_millis(1)));
    assert!(!trust.path_trusted(late + TRUST_FOR), "trust lapses with no answer for the whole window");
    assert!(!trust.answered(&first, late), "an answer counts once");
    assert!(!trust.answered(&[0xee; NONCE_LEN], late), "an answer to no challenge of ours counts for nothing");
}

/// A table with one armed peer at `direct` whose relay path to `theirs`
/// has a view in slot 1.
fn with_relay(direct: SocketAddr, theirs: SocketAddr) -> Paths {
    let mut p = Paths::default();
    let i = p.remember(direct);
    p.peers[i].key = Some(KEY);
    p.peers[i].direct.proven(Instant::now());
    p.peers[i].relay = Some(Relay::new(theirs, Some((1, theirs, Weak::new()))));
    p
}

#[test]
fn a_relayed_address_announced_under_the_session_key_and_only_that_makes_a_relay_path() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = Paths::default();
    let i = p.remember(direct);
    p.peers[i].key = Some(KEY);
    let nonce = [3; NONCE_LEN];
    let body = addr_bytes(theirs);
    let forged = probe_mac_with(&[1; 32], RELAYED, &nonce, &body);
    assert!(!p.announced(&nonce, &body, &forged), "an announce under another key made a relay path");
    assert!(p.peers[i].relay.is_none());
    let mac = probe_mac_with(&KEY, RELAYED, &nonce, &body);
    let probe = probe_with(RELAYED, &nonce, &body, &KEY);
    assert_eq!(parse_probe_with(&probe), Some((RELAYED, nonce, &body[..], &mac[..])));
    assert!(p.announced(&nonce, &body, &mac), "the announce is the relay path's address");
    assert_eq!(p.peers[i].relay.as_ref().map(|r| r.theirs), Some(theirs));
    assert!(!p.announced(&nonce, &body, &mac), "the same address again changes nothing");
}

#[test]
fn bulk_rides_the_relay_only_while_the_direct_path_is_silent_and_the_relay_answers() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let t0 = Instant::now();
    let to = |p: &mut Paths, at: Instant| p.send_to(direct, &[0u8; 1200], 1200, at).to.into_iter().flatten().collect::<Vec<_>>();
    assert_eq!(to(&mut p, t0), vec![(PRIMARY, direct)]);
    // The relay answers a challenge; the direct path says nothing more.
    let nonce = p.peers[0].relay.as_mut().unwrap().trust.ask(t0);
    let mac = probe_mac(&KEY, ANSWER, &nonce);
    p.probed(1, theirs, None, PROBE_LEN, ANSWER, &nonce, &[], &mac, t0);
    assert_eq!(to(&mut p, t0), vec![(PRIMARY, direct)], "a trusted direct path keeps the bulk");
    let lapsed = t0 + TRUST_FOR;
    assert_eq!(to(&mut p, lapsed), vec![(PRIMARY, direct), (1, theirs)], "nothing trusted: both carry");
    let nonce = p.peers[0].relay.as_mut().unwrap().trust.ask(lapsed);
    p.probed(1, theirs, None, PROBE_LEN, ANSWER, &nonce, &[], &probe_mac(&KEY, ANSWER, &nonce), lapsed);
    assert_eq!(to(&mut p, lapsed), vec![(1, theirs)], "a silent direct path: the relay alone");
    // An answer from the relay address on the direct socket proves nothing.
    let nonce = p.peers[0].direct.ask(lapsed);
    p.probed(PRIMARY, theirs, None, PROBE_LEN, ANSWER, &nonce, &[], &probe_mac(&KEY, ANSWER, &nonce), lapsed);
    assert_eq!(to(&mut p, lapsed), vec![(1, theirs)]);
    // The direct path answers again: back to it.
    p.probed(PRIMARY, direct, None, PROBE_LEN, ANSWER, &nonce, &[], &probe_mac(&KEY, ANSWER, &nonce), lapsed);
    assert_eq!(to(&mut p, lapsed), vec![(PRIMARY, direct)], "the direct path answered again");
}

/// Answer every challenge of one path among `outs`, at `at`.
fn answer_path(p: &mut Paths, outs: &[Out], slot: Slot, at: Instant) {
    for o in outs.iter().filter(|o| o.slot == slot && parse_probe(&o.bytes).is_some_and(|(k, _, _)| k == CHALLENGE)) {
        let (nonce, mac) = answer_to(o, &KEY);
        p.probed(slot, o.to, None, PROBE_LEN, ANSWER, &nonce, &[], &mac, at);
    }
}

/// Where a datagram of the session goes at `at`.
fn route_at(p: &mut Paths, direct: SocketAddr, at: Instant) -> Vec<(Slot, SocketAddr)> {
    p.send_to(direct, &[0u8; 1200], 1200, at).to.into_iter().flatten().collect()
}

/// A path whose challenge goes unanswered for three times its lowest recent
/// round trip is suspect: the session sends on the direct and the relay path
/// both, and the direct path keeps its trust. The moment it answers again
/// the session is back on it alone: a slow path loses nothing.
///
/// Before, the session kept sending on the silent direct path alone until
/// its trust ran out, 6.5 s after its last answer.
#[test]
fn a_challenge_unanswered_for_three_round_trips_sends_on_both_paths_until_the_path_answers() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let rtt = Duration::from_millis(100);
    let t0 = Instant::now();
    // Two rounds answered on both paths: the direct path's lowest round
    // trip is 100 ms.
    for k in 0..2 {
        let at = t0 + PROBE_EVERY * k;
        let outs = p.round(None, at);
        answer_path(&mut p, &outs, PRIMARY, at + rtt);
        answer_path(&mut p, &outs, 1, at + rtt);
    }
    assert_eq!(route_at(&mut p, direct, t0 + PROBE_EVERY + rtt), vec![(PRIMARY, direct)]);
    // The third round: the relay answers, the direct path does not.
    let t2 = t0 + PROBE_EVERY * 2;
    let outs = p.round(None, t2);
    answer_path(&mut p, &outs, 1, t2 + rtt);
    let just_before = t2 + rtt * 3 - Duration::from_millis(1);
    assert_eq!(route_at(&mut p, direct, just_before), vec![(PRIMARY, direct)], "within three round trips nothing is suspect");
    let suspect = t2 + rtt * 3;
    assert_eq!(
        route_at(&mut p, direct, suspect),
        vec![(PRIMARY, direct), (1, theirs)],
        "a challenge unanswered for three round trips: both paths carry"
    );
    assert!(p.peers[0].direct.path_trusted(suspect), "a suspect path keeps its trust");
    // The answer comes late: the path is slow, not gone.
    let late = t2 + rtt * 5;
    answer_path(&mut p, &outs, PRIMARY, late);
    assert_eq!(route_at(&mut p, direct, late), vec![(PRIMARY, direct)], "the direct path answered again: it alone carries");
}

/// A switch of route is the one place the connection hears its path
/// changed (quinn's `path_changed`): once per switch, never without one.
#[test]
fn a_switch_of_route_tells_the_connection_once() {
    use futures_util::FutureExt;
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let changed = p.peers[0].changed.clone();
    let t0 = Instant::now();
    p.send_to(direct, &[0u8; 1200], 1200, t0);
    assert!(changed.notified().now_or_never().is_none(), "no switch, no path change");
    let nonce = p.peers[0].relay.as_mut().unwrap().trust.ask(t0);
    let lapsed = t0 + TRUST_FOR;
    p.probed(1, theirs, None, PROBE_LEN, ANSWER, &nonce, &[], &probe_mac(&KEY, ANSWER, &nonce), lapsed);
    assert!(changed.notified().now_or_never().is_some(), "the switch to the relay is a path change");
    p.round(None, lapsed);
    p.send_to(direct, &[0u8; 1200], 1200, lapsed);
    assert!(changed.notified().now_or_never().is_none(), "one switch, one path change");
}

/// A suspect direct path still carries: the session sends on both paths
/// meanwhile, but it has not settled on another path, so the connection is
/// not told its path changed and the direct path keeps its congestion
/// window and RTT. The path the session settles on changing is a path
/// change: the relay once the direct path failed, and the direct path again
/// once it answers.
///
/// Before, every change of the network paths the datagrams took was a path
/// change, so a slow direct path flagged suspect lost its congestion state
/// twice, going to both paths and coming back.
#[test]
fn a_suspect_path_is_not_a_path_change_and_settling_on_another_is() {
    use futures_util::FutureExt;
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let changed = p.peers[0].changed.clone();
    let rtt = Duration::from_millis(100);
    let t0 = Instant::now();
    for k in 0..2 {
        let at = t0 + PROBE_EVERY * k;
        let outs = p.round(None, at);
        answer_path(&mut p, &outs, PRIMARY, at + rtt);
        answer_path(&mut p, &outs, 1, at + rtt);
    }
    assert_eq!(route_at(&mut p, direct, t0 + PROBE_EVERY + rtt), vec![(PRIMARY, direct)]);
    assert!(changed.notified().now_or_never().is_none(), "no switch, no path change");
    // The direct path's challenge goes unanswered for three round trips:
    // suspect, both carry, and it answers late.
    let t2 = t0 + PROBE_EVERY * 2;
    let outs = p.round(None, t2);
    answer_path(&mut p, &outs, 1, t2 + rtt);
    assert_eq!(route_at(&mut p, direct, t2 + rtt * 3), vec![(PRIMARY, direct), (1, theirs)], "suspect: both carry");
    assert!(changed.notified().now_or_never().is_none(), "a suspect path is not a path change");
    answer_path(&mut p, &outs, PRIMARY, t2 + rtt * 5);
    assert_eq!(route_at(&mut p, direct, t2 + rtt * 5), vec![(PRIMARY, direct)]);
    assert!(changed.notified().now_or_never().is_none(), "the suspect path answering again is not a path change");
    // Data overdue on it: suspect again, and again no path change.
    let t3 = t2 + rtt * 6;
    let outs = p.evidence(0, Evidence::Overdue, t3);
    assert_eq!(route_at(&mut p, direct, t3), vec![(PRIMARY, direct), (1, theirs)], "overdue: both carry");
    assert!(changed.notified().now_or_never().is_none(), "overdue data is not a path change");
    answer_path(&mut p, &outs, PRIMARY, t3 + rtt);
    assert!(changed.notified().now_or_never().is_none());
    // Data stalled on it: it failed, the session settles on the relay.
    let t4 = t3 + rtt * 2;
    p.evidence(0, Evidence::Stalled, t4);
    assert_eq!(route_at(&mut p, direct, t4), vec![(1, theirs)]);
    assert!(changed.notified().now_or_never().is_some(), "settling on the relay is a path change");
    // The direct path answers a challenge asked since: back to it.
    let outs = p.round(None, t4);
    answer_path(&mut p, &outs, PRIMARY, t4 + rtt);
    assert_eq!(route_at(&mut p, direct, t4 + rtt), vec![(PRIMARY, direct)]);
    assert!(changed.notified().now_or_never().is_some(), "the return to the direct path is a path change");
    assert!(changed.notified().now_or_never().is_none(), "one return, one path change");
}

/// A failed path is trusted again only by an answer to a challenge asked
/// after it failed, as a suspect one only by an answer to a challenge asked
/// after the sign: an answer that sat in a queue in front of the path
/// through the cut says nothing about the path now.
#[test]
fn an_answer_asked_before_a_path_failed_does_not_trust_it_again() {
    let t0 = Instant::now();
    let rtt = Duration::from_millis(100);
    // Failed by a stall.
    let mut trust = Trust::default();
    let first = trust.ask(t0);
    assert!(trust.answered(&first, t0 + rtt));
    let stale = trust.ask(t0 + rtt);
    let stalled = t0 + rtt * 2;
    trust.failed(stalled);
    assert!(!trust.answered(&stale, stalled + rtt), "an answer asked before the stall counted");
    assert_eq!(trust.path_state(stalled + rtt), PathState::Failed, "a stale answer trusted the failed path again");
    let fresh = trust.ask(stalled + rtt);
    assert!(trust.answered(&fresh, stalled + rtt * 2));
    assert_eq!(trust.path_state(stalled + rtt * 2), PathState::Trusted, "an answer asked since the stall trusts it");
    // Failed by silence: its trust lapsed.
    let mut trust = Trust::default();
    let first = trust.ask(t0);
    assert!(trust.answered(&first, t0 + rtt));
    let stale = trust.ask(t0 + rtt * 2);
    let lapsed = t0 + rtt + TRUST_FOR;
    assert_eq!(trust.path_state(lapsed), PathState::Failed);
    assert!(!trust.answered(&stale, lapsed + rtt), "an answer asked before the lapse counted");
    assert_eq!(trust.path_state(lapsed + rtt), PathState::Failed, "a stale answer trusted the lapsed path again");
    let fresh = trust.ask(lapsed + rtt);
    assert!(trust.answered(&fresh, lapsed + rtt * 2));
    assert_eq!(trust.path_state(lapsed + rtt * 2), PathState::Trusted);
    // Suspect on overdue data: only an answer asked since ends it.
    let mut trust = Trust::default();
    let first = trust.ask(t0);
    assert!(trust.answered(&first, t0 + rtt));
    let stale = trust.ask(t0 + rtt);
    trust.suspected(t0 + rtt * 2);
    assert!(trust.answered(&stale, t0 + rtt * 3));
    assert_eq!(trust.path_state(t0 + rtt * 3), PathState::Suspect, "a stale answer ended the suspicion");
}

/// The session's route: a stale answer on the failed direct path, one that
/// sat in the queue in front of it through the cut, does not take the
/// session back to it; an answer to a challenge asked since does.
#[test]
fn a_stale_answer_does_not_take_the_session_back_to_a_failed_direct_path() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let rtt = Duration::from_millis(100);
    let t0 = Instant::now();
    let outs = p.round(None, t0);
    answer_path(&mut p, &outs, 1, t0 + rtt);
    let stale = p.round(None, t0 + PROBE_EVERY);
    answer_path(&mut p, &stale, 1, t0 + PROBE_EVERY + rtt);
    let stalled = t0 + PROBE_EVERY + rtt;
    p.evidence(0, Evidence::Stalled, stalled);
    assert_eq!(route_at(&mut p, direct, stalled), vec![(1, theirs)]);
    answer_path(&mut p, &stale, PRIMARY, stalled + rtt);
    assert_eq!(route_at(&mut p, direct, stalled + rtt), vec![(1, theirs)], "a stale answer took the session back to the failed direct path");
    let fresh = p.round(None, stalled + rtt);
    answer_path(&mut p, &fresh, PRIMARY, stalled + rtt * 2);
    assert_eq!(route_at(&mut p, direct, stalled + rtt * 2), vec![(PRIMARY, direct)], "an answer asked since the stall");
}

#[test]
fn the_prober_wakes_when_a_trust_lapses() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let t0 = Instant::now();
    let until = p.peers[0].direct.until.expect("the direct path is trusted");
    assert_eq!(p.next_lapse(t0), Some(until));
    assert_eq!(p.next_lapse(until), None, "nothing more lapses");
    // A challenge the direct path owes makes it suspect by time alone: the
    // prober wakes for that too.
    let nonce = p.peers[0].direct.ask(t0);
    assert!(p.peers[0].direct.answered(&nonce, t0 + Duration::from_millis(100)));
    p.peers[0].direct.ask(t0 + Duration::from_millis(100));
    let suspect = p.peers[0].direct.suspect_at().expect("a challenge is owed");
    assert_eq!(p.next_lapse(t0), Some(suspect));
    p.peers[0].key = None;
    assert_eq!(p.next_lapse(t0), None, "a session that ended has nothing to switch");
}

/// The connection's evidence moves the session: data overdue on the direct
/// path sends on both and challenges it at once; the answer brings the
/// session back to it alone; data stalled on it fails it, the session goes
/// to the relay, and the peer hears so over the relay under the session key
/// and fails its own direct path to us.
#[test]
fn overdue_data_sends_on_both_paths_and_stalled_data_fails_the_path() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let t0 = Instant::now();
    let outs = p.round(None, t0);
    answer_path(&mut p, &outs, 1, t0);
    assert_eq!(route_at(&mut p, direct, t0), vec![(PRIMARY, direct)]);
    let outs = p.evidence(0, Evidence::Overdue, t0);
    assert_eq!(route_at(&mut p, direct, t0), vec![(PRIMARY, direct), (1, theirs)], "overdue: both carry");
    assert!(p.peers[0].direct.path_trusted(t0), "and the direct path keeps its trust");
    assert_eq!(challenge(&outs).to, direct, "the suspect path is challenged at once");
    assert!(p.evidence(0, Evidence::Overdue, t0).is_empty(), "with both carrying there is nothing to move");
    answer_path(&mut p, &outs, PRIMARY, t0 + Duration::from_millis(50));
    assert_eq!(route_at(&mut p, direct, t0 + Duration::from_millis(50)), vec![(PRIMARY, direct)], "it answered: back to it alone");
    let outs = p.evidence(0, Evidence::Stalled, t0 + Duration::from_millis(60));
    assert_eq!(route_at(&mut p, direct, t0 + Duration::from_millis(60)), vec![(1, theirs)], "stalled: the relay alone");
    assert!(!p.peers[0].direct.path_trusted(t0 + Duration::from_millis(60)), "a stalled path loses its trust");
    let told = outs.iter().find(|o| parse_probe(&o.bytes).is_some_and(|(k, _, _)| k == DIRECT_STALLED)).expect("the peer is told");
    assert_eq!((told.slot, told.to), (1, theirs), "over the relay path");
    // The peer's socket fails its direct path on the notice, and only under
    // the session's key.
    let mut peer = with_relay(addr("10.77.1.2:6000"), addr("192.0.2.8:49153"));
    let (kind, nonce, mac) = parse_probe(&told.bytes).expect("a probe");
    let forged = probe_mac(&[1; 32], DIRECT_STALLED, &nonce);
    peer.probed(1, addr("192.0.2.8:49153"), None, told.bytes.len(), kind, &nonce, &[], &forged, t0);
    assert!(peer.peers[0].direct.path_trusted(t0), "a notice under another key fails nothing");
    peer.probed(1, addr("192.0.2.8:49153"), None, told.bytes.len(), kind, &nonce, &[], mac, t0);
    assert!(!peer.peers[0].direct.path_trusted(t0), "the peer's direct path failed on the notice");
}

#[test]
fn a_connection_id_carries_its_endpoints_tag_and_hides_it() {
    use quinn_proto::ConnectionIdGenerator;
    let mut g = TaggedCids { tag: 0x0102_0304 };
    let (x, y) = (g.generate_cid(), g.generate_cid());
    assert_eq!((x.len(), g.cid_len()), (CID_LEN, CID_LEN));
    let tag_of = |cid: &quinn_proto::ConnectionId| cid_tag(&short(cid[..].try_into().expect("8 bytes")));
    assert_eq!((tag_of(&x), tag_of(&y)), (Some(0x0102_0304), Some(0x0102_0304)));
    assert_ne!(x[4..], y[4..], "two IDs of one endpoint share no visible tag");
    assert_ne!(tag_of(&TaggedCids { tag: 9 }.generate_cid()), Some(0x0102_0304));
}

#[test]
fn only_an_initial_to_an_id_we_did_not_issue_opens_a_connection() {
    let mut initial = vec![0xc3, 0, 0, 0, 1, 20];
    initial.extend_from_slice(&[7u8; 40]);
    assert!(opens_connection(&initial));
    let mut ours = initial.clone();
    ours[5] = CID_LEN as u8;
    assert!(!opens_connection(&ours), "an Initial to our own ID continues a connection");
    let mut handshake = initial.clone();
    handshake[0] = 0xe3;
    assert!(!opens_connection(&handshake));
    assert!(!opens_connection(&short([1; CID_LEN])));
    assert!(!opens_connection(&probe(CHALLENGE, &[0; NONCE_LEN], &KEY, 0)), "a path probe opens nothing");
}

/// A validated new address of the peer is a new path to the connection
/// (RFC 9000 9.4) when its IP changed; a port-only change is a NAT
/// rebinding, the same path, and quinn keeps its state for it.
#[test]
fn a_new_ip_is_a_new_path_and_a_new_port_is_not() {
    use futures_util::FutureExt;
    for (new, path_change) in [("10.77.2.3:21000", true), ("10.77.2.2:21000", false)] {
        let (old, new) = (addr("10.77.2.2:5000"), addr(new));
        let cid = [9; CID_LEN];
        let mut p = known(old, cid);
        let changed = p.peers[0].changed.clone();
        let outs = p.arrived(PRIMARY, new, None, &short(cid), 1200, Instant::now()).1;
        let (nonce, mac) = answer_to(challenge(&outs), &KEY);
        assert!(p.validated(PRIMARY, new, &nonce, &mac, Instant::now()).is_some());
        assert_eq!(
            changed.notified().now_or_never().is_some(),
            path_change,
            "{old} -> {new}: a path change is told exactly when the IP changed"
        );
    }
}

/// A path is proven only for what it carries: every challenge of a round is
/// as long as the session's current datagram, its answer as long as the
/// challenge, and the padding after the MAC leaves the probe valid.
#[test]
fn a_challenge_and_its_answer_are_as_long_as_the_sessions_datagrams() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("198.51.100.9:3478"));
    let mut p = with_relay(direct, theirs);
    p.peers[0].size = 1448;
    let outs = p.round(None, Instant::now());
    let challenges: Vec<&Out> = outs.iter().filter(|o| parse_probe(&o.bytes).is_some_and(|(k, _, _)| k == CHALLENGE)).collect();
    assert_eq!(challenges.len(), 2, "one challenge on each path");
    assert!(challenges.iter().all(|o| o.bytes.len() == 1448), "each challenge is a full-size datagram");
    let (kind, nonce, mac) = parse_probe(&challenges[0].bytes).expect("a padded probe parses");
    assert_eq!(kind, CHALLENGE);
    assert!(super::super::ct_eq(&probe_mac(&KEY, CHALLENGE, &nonce), mac), "the MAC is intact under the padding");
    let mut answerer = known(addr("10.0.0.1:4000"), [3; CID_LEN]);
    let (answers, _) =
        answerer.probed(PRIMARY, direct, None, 1448, CHALLENGE, &nonce, &[], &probe_mac(&KEY, CHALLENGE, &nonce), Instant::now());
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].bytes.len(), 1448, "the answer proves the way back for the same size");
    assert_eq!(proving_len(0), PROBE_LEN, "before the session said its size a probe is bare");
}

/// Probe-learned direct addresses: a session with no direct path challenges
/// the addresses its peer announced under the session key, from our own
/// socket, and only an answer from one of them makes it the direct path.
/// An announce under another key teaches nothing.
#[test]
fn an_announced_direct_address_becomes_the_path_only_once_it_answers() {
    let (theirs, there) = (addr("198.51.100.9:3478"), addr("203.0.113.7:41000"));
    let mut p = with_relay(addr("10.77.2.2:5000"), theirs);
    p.peers[0].current = None;
    let nonce = [5; NONCE_LEN];
    let mut body = vec![1u8];
    body.extend_from_slice(&addr_bytes(there));
    let forged = probe_mac_with(&[1; 32], CANDIDATES, &nonce, &body);
    assert!(p.probed(1, theirs, None, PROBE_LEN, CANDIDATES, &nonce, &body, &forged, Instant::now()).0.is_empty());
    let announce = probe_with(CANDIDATES, &nonce, &body, &KEY);
    let (kind, n, b, mac) = parse_probe_with(&announce).expect("an announce parses");
    let (outs, _) = p.probed(1, theirs, None, announce.len(), kind, &n, b, mac, Instant::now());
    assert_eq!(outs.len(), 1, "the announced address is challenged");
    assert_eq!((outs[0].slot, outs[0].to), (PRIMARY, there), "from our own socket, to the announced address");
    let (challenge_nonce, answer) = answer_to(&outs[0], &KEY);
    assert!(p.validated(PRIMARY, addr("203.0.113.8:41000"), &challenge_nonce, &answer, Instant::now()).is_none());
    assert!(p.validated(PRIMARY, there, &challenge_nonce, &answer, Instant::now()).is_some());
    assert_eq!(p.peers[0].current, Some(there), "the answering address is the direct path");
    assert_eq!(p.peers[0].route, Route::Direct, "and carries the session");
}

/// What the path socket costs a session in steady state, per end: each
/// round (every [`PROBE_EVERY`], 2 s) a challenge, a relayed-address
/// announce and a direct-addresses announce on each of the two paths, and
/// the answers to the peer's two challenges, each datagram with 28 bytes of
/// IPv4 and UDP header. A liveness challenge and its answer are bare probes
/// (54 bytes); only a size proof is as long as the session's datagrams, and
/// that is sparse (a path's validation, its return after it failed, a larger
/// datagram). So per round: 2 x (54 + 72 + 73) sent, 2 x 54 answered, 8 x 28
/// of headers: 730 bytes, 365 B/s, 2.9 kbit/s, under the budget of 400 B/s
/// (3.2 kbit/s, 5 % of a 64 kbit/s link).
///
/// Before, every challenge and answer was a full-size datagram: 2 x (1448 +
/// 72 + 73) + 2 x 1448 + 8 x 28 = 6306 bytes a round, 3153 B/s, 25 kbit/s:
/// two fifths of a 64 kbit/s link, both ways, gone to probes.
#[test]
fn probes_cost_a_small_fraction_of_a_64_kbit_link() {
    const BUDGET: u64 = 400;
    const HEADER: u64 = 28;
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    p.peers[0].size = 1448;
    p.ours = vec![addr("10.77.1.2:6000")];
    let ours = Some(addr("192.0.2.8:49153"));
    let rtt = Duration::from_millis(100);
    let t0 = Instant::now();
    let mut bytes = 0u64;
    let rounds = 32u32;
    for k in 0..rounds {
        let at = t0 + PROBE_EVERY * k;
        let outs = p.round(ours, at);
        answer_path(&mut p, &outs, PRIMARY, at + rtt);
        answer_path(&mut p, &outs, 1, at + rtt);
        if k >= 2 {
            for o in &outs {
                bytes += o.bytes.len() as u64 + HEADER;
                // The peer asks the same of us: our answer to its challenge
                // is as long as ours.
                if parse_probe(&o.bytes).is_some_and(|(kind, _, _)| kind == CHALLENGE) {
                    bytes += o.bytes.len() as u64 + HEADER;
                }
            }
        }
    }
    let per_sec = bytes / (PROBE_EVERY.as_secs() * u64::from(rounds - 2));
    println!("probe bytes per second, steady state, one end: {per_sec}");
    assert!(per_sec <= BUDGET, "the probes cost {per_sec} B/s, over the {BUDGET} B/s budget (5 % of 64 kbit/s)");
    assert_eq!(route_at(&mut p, direct, t0 + PROBE_EVERY * rounds), vec![(PRIMARY, direct)], "the direct path stayed trusted");
}

/// A size proof is sparse and sufficient: a path is challenged at the
/// session's datagram size when it is validated, when the session's
/// datagram grows, and after its data stalled (a black hole is suspected);
/// otherwise its challenges are bare. A failed path is trusted again only by
/// a size proof answered, so a path that passes small datagrams and drops
/// full-size ones stays failed after a stall.
#[test]
fn a_size_proof_is_asked_on_validation_growth_and_stall_and_only_it_trusts_a_failed_path() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    p.peers[0].size = 1200;
    let rtt = Duration::from_millis(100);
    let t0 = Instant::now();
    let lens = |outs: &[Out], slot: Slot| -> Vec<usize> {
        outs.iter()
            .filter(|o| o.slot == slot && parse_probe(&o.bytes).is_some_and(|(k, _, _)| k == CHALLENGE))
            .map(|o| o.bytes.len())
            .collect()
    };
    let outs = p.round(None, t0);
    assert_eq!((lens(&outs, PRIMARY), lens(&outs, 1)), (vec![1200], vec![1200]), "a size proof on each path at first");
    answer_path(&mut p, &outs, PRIMARY, t0 + rtt);
    answer_path(&mut p, &outs, 1, t0 + rtt);
    let t1 = t0 + PROBE_EVERY;
    let outs = p.round(None, t1);
    assert_eq!((lens(&outs, PRIMARY), lens(&outs, 1)), (vec![PROBE_LEN], vec![PROBE_LEN]), "then bare liveness challenges");
    answer_path(&mut p, &outs, PRIMARY, t1 + rtt);
    answer_path(&mut p, &outs, 1, t1 + rtt);
    p.peers[0].size = 1448;
    let t2 = t1 + PROBE_EVERY;
    let outs = p.round(None, t2);
    assert_eq!(lens(&outs, PRIMARY), vec![1448], "the session's datagram grew: one size proof");
    answer_path(&mut p, &outs, PRIMARY, t2 + rtt);
    answer_path(&mut p, &outs, 1, t2 + rtt);
    let t3 = t2 + PROBE_EVERY;
    let outs = p.round(None, t3);
    assert_eq!(lens(&outs, PRIMARY), vec![PROBE_LEN], "once");
    answer_path(&mut p, &outs, 1, t3 + rtt);
    // A stall: the path failed, and is asked for the size again.
    let stalled = t3 + rtt;
    p.evidence(0, Evidence::Stalled, stalled);
    let t4 = t3 + PROBE_EVERY;
    let outs = p.round(None, t4);
    assert_eq!(lens(&outs, PRIMARY), vec![1448], "after a stall a size proof");
    answer_path(&mut p, &outs, 1, t4 + rtt);
    // A small answer asked since (a liveness challenge, as an answer to a
    // challenge the evidence asked would be) does not trust it again.
    let small = p.peers[0].direct.ask_len(t4, PROBE_LEN, false);
    let mac = probe_mac(&KEY, ANSWER, &small);
    p.probed(PRIMARY, direct, None, PROBE_LEN, ANSWER, &small, &[], &mac, t4 + rtt);
    assert_eq!(route_at(&mut p, direct, t4 + rtt), vec![(1, theirs)], "a small answer trusted a path that stalled");
    answer_path(&mut p, &outs, PRIMARY, t4 + rtt * 2);
    assert_eq!(route_at(&mut p, direct, t4 + rtt * 2), vec![(PRIMARY, direct)], "the size proof answered: back to the direct path");
}

/// Two sessions of one path socket, each with a relay view on one
/// allocation. Every view of the socket serves the endpoint's one tag, so
/// the allocation hands a tagged packet to the view that served last: a
/// packet of the second session can come through the first session's view,
/// or through an earlier allocation's view the first keeps receiving on
/// after a rotation. Its connection ID names its session: it goes to quinn
/// as from the second session's peer, never handed to the first
/// connection (which fails to authenticate it, a sane packet number and
/// all, and the packet is lost).
#[test]
fn a_packet_through_another_sessions_relay_view_goes_to_its_own_connection() {
    let (t1, t2) = (addr("127.0.0.1:50001"), addr("127.0.0.1:50002"));
    let (cid1, cid2) = ([1u8; CID_LEN], [2u8; CID_LEN]);
    let mut p = Paths::default();
    for (theirs, slot, cid) in [(t1, 1, cid1), (t2, 2, cid2)] {
        let i = p.remember(theirs);
        p.peers[i].key = Some(KEY);
        p.peers[i].current = None;
        p.peers[i].relay = Some(Relay::new(theirs, Some((slot, theirs, Weak::new()))));
        let now = Instant::now();
        assert_eq!(p.arrived(slot, theirs, None, &short(cid), 60, now).0, theirs, "a session's own packet on its own view");
    }
    let now = Instant::now();
    assert_eq!(p.arrived(1, t2, None, &short(cid2), 60, now).0, t2, "the second session's packet, through the first's view, went to the first connection");
    assert_eq!(p.arrived(1, t1, None, &short(cid1), 60, now).0, t1);
    // The first session rotates: its view moves to slot 3, slot 1 keeps
    // receiving as an earlier allocation's view.
    let i = p.index_of(t1).expect("first");
    let r = p.peers[i].relay.as_mut().expect("relay");
    r.leaving.push(1);
    r.view = Some((3, t1, Weak::new()));
    assert_eq!(p.arrived(1, t2, None, &short(cid2), 60, now).0, t2, "the second session's packet, through the first's leaving view");
    assert_eq!(p.arrived(1, t1, None, &short(cid1), 60, now).0, t1, "the first session's own packet on its leaving view");
}


/// A session's path announce goes through signaling only while no path
/// carries it (`announce_through_signaling`): nothing is owed while a path
/// is trusted or suspect, and once none is, each probe round owes its
/// announces, MACed under the session key, which the peer takes as an
/// in-band announce.
#[test]
fn the_path_announce_goes_through_signaling_only_when_no_path_carries_it() {
    use PathState::*;
    for (d, r, want) in [
        (Some(Trusted), None, false),
        (Some(Suspect), Some(Failed), false),
        (Some(Failed), Some(Trusted), false),
        (None, Some(Suspect), false),
        (Some(Failed), Some(Failed), true),
        (None, Some(Failed), true),
        (None, None, true),
    ] {
        assert_eq!(announce_through_signaling(d, r), want, "{d:?} {r:?}");
    }
    let (theirs, ours) = (addr("192.0.2.7:49152"), addr("192.0.2.9:40000"));
    let mut p = Paths::default();
    let i = p.remember(theirs);
    p.peers[i].key = Some(KEY);
    p.peers[i].current = None;
    p.peers[i].relay = Some(Relay::new(theirs, Some((1, theirs, Weak::new()))));
    p.peers[i].relay.as_mut().expect("relay").trust.proven(Instant::now());
    p.ours = vec![addr("10.0.0.5:7000")];
    p.round(Some(ours), Instant::now());
    assert!(p.peers[i].owed.is_empty(), "owed to signaling while the relay path carries");
    p.peers[i].relay.as_mut().expect("relay").trust = Trust::default();
    p.round(Some(ours), Instant::now());
    let kinds: Vec<u8> = p.peers[i].owed.iter().map(|b| parse_probe_with(b).expect("a probe").0).collect();
    assert_eq!(kinds, [RELAYED, CANDIDATES]);
    // The peer's table takes the relayed one as its relay path's address.
    let mut q = Paths::default();
    let j = q.remember(addr("192.0.2.9:1"));
    q.peers[j].key = Some(KEY);
    let (_, nonce, body, mac) = parse_probe_with(&p.peers[i].owed[0]).expect("relayed");
    assert!(q.announced(&nonce, body, mac));
    assert_eq!(q.peers[j].relay.as_ref().map(|r| r.theirs), Some(ours));
}

/// An announce through signaling is taken, never answered by a round of
/// probes and announces of our own. It ran one (`probe_round`), and while
/// neither end had a carrying path each end's round owed an announce the
/// other took and answered with a round: the two ends announced to each
/// other as fast as signaling carried it, about four rounds a second (803
/// in three minutes on slow-link gate S1 at 64 kbit/s), and every round
/// put its challenges, size proofs and announces on the starved direct
/// path, which filled the 8 s queue and never carried the bulk again.
#[tokio::test]
async fn an_announce_through_signaling_is_not_answered_by_a_round() {
    let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    std_sock.set_nonblocking(true).expect("nonblocking");
    let sock = PathSocket::over(UdpSocket::new(std_sock).expect("socket")).expect("path socket");
    let stable = addr("127.0.0.1:9");
    let size: SessionSize = Arc::new(|| 1200);
    sock.arm(stable, KEY, size);
    {
        let mut p = sock.paths.lock().expect("paths");
        let i = p.index_of(stable).expect("armed");
        p.peers[i].direct = Trust::default();
        p.peers[i].owed.clear();
        p.ours = vec![addr("10.0.0.5:7000")];
    }
    let mut body = vec![1u8];
    body.extend_from_slice(&addr_bytes(addr("10.0.0.6:7000")));
    sock.signaled_announce(&probe_with(CANDIDATES, &[7; NONCE_LEN], &body, &KEY));
    assert!(
        sock.signal_announces(stable).is_empty(),
        "an announce through signaling was answered through signaling at once"
    );
    let p = sock.paths.lock().expect("paths");
    let i = p.index_of(stable).expect("armed");
    assert_eq!(p.peers[i].learned.len(), 1, "the announced address was not learned");
}

/// Probe bytes stay a small fraction of a 64 kbit/s link however long its
/// paths stay congested. Probes go outside quinn's congestion control, and
/// every probe round put a challenge on each path, a size proof once it was
/// no longer trusted, an announce of each kind on each path, and a
/// full-size challenge to every direct address the peer announced: on a
/// congested 64 kbit/s path (slow-link run 19) that was about a third of
/// the link, all of it in front of the data the congestion was about.
#[test]
fn probe_bytes_stay_a_bounded_fraction_of_a_congested_64k_link() {
    let (direct, theirs) = (addr("10.77.2.2:5000"), addr("192.0.2.7:49152"));
    let mut p = with_relay(direct, theirs);
    let i = p.index_of(direct).expect("peer");
    let t0 = Instant::now();
    p.peers[i].size = 1252;
    p.peers[i].learned = (1..=3).map(|n| (addr(&format!("10.77.2.{n}:6000")), [n as u8; NONCE_LEN])).collect();
    p.ours = (1..=3).map(|n| addr(&format!("10.77.1.{n}:6000"))).collect();
    // The connection's data on the direct path stalled; nothing answers.
    p.peers[i].direct.stalled = Some(t0);
    let mut bytes = 0usize;
    let secs = 120u64;
    for round in 0..secs / 2 {
        let now = t0 + Duration::from_secs(round * 2);
        bytes += p.round(Some(addr("192.0.2.9:40000")), now).iter().map(|o| o.bytes.len()).sum::<usize>();
    }
    // Each path holds at most one challenge at a time, at most a datagram
    // every TRUST_FOR (under 3 % of 64 kbit/s each), and only a path that is
    // not congested carries announces: well under a sixteenth of the link.
    let link = 64_000 / 8 * secs as usize;
    assert!(
        bytes * 16 <= link,
        "probes took {bytes} of {link} bytes ({:.1} %) of a congested 64 kbit/s link in {secs} s",
        bytes as f64 * 100.0 / link as f64
    );
}
