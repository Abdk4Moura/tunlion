//! The step-2 transport gate: two ends that can reach each other only through
//! a TURN server allocate, race the direct handshake relay to relay, and come
//! out with the same authenticated link a direct race makes, labeled and
//! described as relayed. Every await is bounded.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use webrtc::ice_transport::ice_server::RTCIceServer;

use super::path::allocate_first;
use super::servers::{relay_servers, relay_to_relay_servers};
use super::tests::{creds, server};
use crate::net::{AttemptId, Ev, Transport};

const BOUND: Duration = Duration::from_secs(30);

fn config(addr: std::net::SocketAddr) -> Vec<RTCIceServer> {
    let c = creds(Duration::from_secs(3600));
    vec![RTCIceServer {
        urls: vec![format!("turn:{addr}")],
        username: c.username,
        credential: c.password,
    }]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_ends_race_the_direct_handshake_relay_to_relay() {
    let (srv, addr) = server().await;
    let servers = relay_to_relay_servers(&relay_servers(&config(addr)));
    assert_eq!(
        servers.len(),
        1,
        "our relay on loopback carries relay-to-relay pairs"
    );
    let a = tokio::time::timeout(BOUND, allocate_first(servers.clone()))
        .await
        .expect("bounded")
        .expect("a");
    let b = tokio::time::timeout(BOUND, allocate_first(servers))
        .await
        .expect("bounded")
        .expect("b");
    let (ra, rb) = (a.relayed(), b.relayed());
    assert_eq!(a.route_label(), "relay via tunlion");

    let ctx = crate::TransportContext::default();
    let (txa, _rxa) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let (txb, _rxb) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let secret = "pair-secret-for-the-relay-race";
    let fa = a.race(
        &ctx,
        rb,
        secret,
        "pid-b".into(),
        AttemptId::next(),
        "uid-a".into(),
        "uid-b".into(),
        "id-a".into(),
        txa.clone(),
        true,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let fb = b.race(
        &ctx,
        ra,
        secret,
        "pid-a".into(),
        AttemptId::next(),
        "uid-b".into(),
        "uid-a".into(),
        "id-b".into(),
        txb.clone(),
        true,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (wa, wb) = tokio::time::timeout(BOUND, async { tokio::join!(fa, fb) })
        .await
        .expect("race bounded");
    let (wa, wb) = (
        wa.expect("a won the relayed race"),
        wb.expect("b won the relayed race"),
    );

    let mut ta: Option<Arc<dyn Transport>> = None;
    let mut tb: Option<Arc<dyn Transport>> = None;
    wa.announce(&txa, |t| {
        ta = Some(t);
        Ev::BuildWake
    });
    wb.announce(&txb, |t| {
        tb = Some(t);
        Ev::BuildWake
    });
    let (ta, tb) = (ta.expect("a's transport"), tb.expect("b's transport"));
    for (t, peer) in [(&ta, rb), (&tb, ra)] {
        assert!(t.relayed(), "a relayed QUIC link says it is relayed");
        assert_eq!(
            t.remote_addr(),
            Some(peer),
            "quinn sees the peer's relayed address"
        );
        let path = crate::net::describe_path(t.as_ref(), None).await;
        assert!(path.relay, "doctor's path says relay");
        assert_eq!(
            path.key_exchange.as_deref(),
            Some(
                filament_signal::hybrid_kx::group_label(rustls::NamedGroup::X25519MLKEM768)
                    .as_str()
            )
        );
    }

    // Control frames cross both ways, as on any direct link.
    ta.send_control(&serde_json::json!({"type": "hello-over-relay"}))
        .await
        .expect("a sends");
    tb.send_control(&serde_json::json!({"type": "hello-back"}))
        .await
        .expect("b sends");
    ta.force_close();
    tb.force_close();
    srv.close().await.expect("close");
}

/// One allocation carries several links at once, each over its own view: a
/// races b and c concurrently over its single allocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_allocation_carries_two_links_at_once() {
    let (srv, addr) = server().await;
    let servers = relay_to_relay_servers(&relay_servers(&config(addr)));
    let alloc = || async {
        tokio::time::timeout(BOUND, allocate_first(servers.clone()))
            .await
            .expect("bounded")
            .expect("allocation")
    };
    let (a, b, c) = (alloc().await, alloc().await, alloc().await);
    let ctx = crate::TransportContext::default();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let secret = "pair-secret-shared-allocation";
    let race = |me: &super::path::RelayPath, peer: std::net::SocketAddr, my: &str, other: &str| {
        let (me, ctx, tx) = (me.clone(), ctx.clone(), tx.clone());
        let (my, other) = (my.to_string(), other.to_string());
        async move {
            me.race(
                &ctx,
                peer,
                secret,
                format!("pid-{other}"),
                AttemptId::next(),
                format!("uid-{my}"),
                format!("uid-{other}"),
                format!("id-{my}"),
                tx,
                true,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            )
            .await
        }
    };
    let (ab, ba, ac, ca) = tokio::time::timeout(BOUND, async {
        tokio::join!(
            race(&a, b.relayed(), "a", "b"),
            race(&b, a.relayed(), "b", "a"),
            race(&a, c.relayed(), "a", "c"),
            race(&c, a.relayed(), "c", "a"),
        )
    })
    .await
    .expect("races bounded");
    for (what, won) in [
        ("a to b", &ab),
        ("b to a", &ba),
        ("a to c", &ac),
        ("c to a", &ca),
    ] {
        assert!(won.is_some(), "{what} won over the shared allocation");
    }
    assert!(!a.socket.lost());
    srv.close().await.expect("close");
}

/// The Cloudflare shape (design 4.1, section 10): a relay that does not
/// forward between two of its own allocations still carries a link, as a
/// peer's plain socket to the other's relayed address. Both ends hold an
/// allocation on such a relay and no direct candidate; the race comes out on
/// one QUIC link through one relay hop, never relay to relay, and frames
/// cross both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_cannot_relay_to_itself_carries_the_half_relay_shape() {
    use super::leg::{race_legs, PeerRelay, PeerRelayCand};
    use super::pool::RelayPool;
    use super::servers::RelayName;

    let (srv, addr) = server().await;
    // The in-process server named as Cloudflare: the race must treat it as a
    // relay that cannot carry relay to relay.
    let mut servers = relay_servers(&config(addr));
    for s in &mut servers {
        s.name = RelayName::Cloudflare;
    }
    assert!(!RelayName::Cloudflare.relays_to_itself());
    let alloc = || async {
        tokio::time::timeout(BOUND, allocate_first(servers.clone()))
            .await
            .expect("bounded")
            .expect("allocation")
    };
    let (a, b) = (alloc().await, alloc().await);
    let (ra, rb) = (a.relayed(), b.relayed());
    assert_eq!(a.route_label(), "relay via cloudflare");

    let ctx = crate::TransportContext::default();
    let (txa, _rxa) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let (txb, _rxb) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let secret = "pair-secret-for-the-half-relay";
    let cand = |p: &super::path::RelayPath| PeerRelayCand {
        addr: p.relayed(),
        label: p.route_label(),
        to_relay: p.server.name.relays_to_itself(),
    };
    let end = |me: super::path::RelayPath, other: PeerRelayCand, my: &'static str, peer: &'static str, tx| {
        let ctx = ctx.clone();
        async move {
            let pool = RelayPool::default();
            pool.set(Some(me));
            let peer_relay = PeerRelay::default();
            peer_relay.note(Some(other));
            let (ep, _) = crate::direct::bind_endpoint().expect("shared endpoint");
            #[cfg(feature = "sim")]
            let ep = crate::direct::BoundEndpoint::Real(ep);
            crate::direct::race_connect_legs(
                &ctx,
                ep,
                Vec::new(),
                secret,
                format!("pid-{peer}"),
                AttemptId::next(),
                format!("uid-{my}"),
                format!("uid-{peer}"),
                format!("id-{my}"),
                tx,
                "direct-quic",
                true,
                None,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Default::default(),
                race_legs(pool, peer_relay, vec!["127.0.0.1".parse().unwrap()], BOUND),
            )
            .await
        }
    };
    let (wa, wb) = tokio::time::timeout(BOUND, async {
        let (ca, cb) = (cand(&a), cand(&b));
        tokio::join!(end(a, cb, "a", "b", txa.clone()), end(b, ca, "b", "a", txb.clone()))
    })
    .await
    .expect("race bounded");
    let ((wa, la), (wb, lb)) = (wa.expect("a won the race"), wb.expect("b won the race"));
    assert_eq!((la, lb), ("relay via cloudflare", "relay via cloudflare"));

    let mut ta: Option<Arc<dyn Transport>> = None;
    let mut tb: Option<Arc<dyn Transport>> = None;
    wa.announce(&txa, |t| {
        ta = Some(t);
        Ev::BuildWake
    });
    wb.announce(&txb, |t| {
        tb = Some(t);
        Ev::BuildWake
    });
    let (ta, tb) = (ta.expect("a's transport"), tb.expect("b's transport"));
    assert!(ta.relayed() && tb.relayed(), "a half-relayed link says it is relayed");
    // One hop: exactly one end sees the other's relayed address, the other
    // sees a plain socket. Relay to relay would show both relayed addresses.
    let (sa, sb) = (ta.remote_addr().expect("a's remote"), tb.remote_addr().expect("b's remote"));
    assert!(
        (sa == rb) != (sb == ra),
        "not one relay hop: a sees {sa} (b relayed {rb}), b sees {sb} (a relayed {ra})"
    );
    ta.send_control(&serde_json::json!({"type": "hello-over-half-relay"}))
        .await
        .expect("a sends");
    tb.send_control(&serde_json::json!({"type": "hello-back"}))
        .await
        .expect("b sends");
    ta.force_close();
    tb.force_close();
    srv.close().await.expect("close");
}

/// A link riding an allocation of ours reports that allocation, and the
/// allocation's loss (here released; a refused refresh or rebind, or the
/// server's port refusing us, latch the same) is a path event, never the
/// link's end: restated for owner decision 1 (a session ends only when
/// closed, cut or superseded) and the durable session's rotation rule (a
/// rotation or loss of our allocation moves the session's relay path to the
/// pool's next one, `relay::socket_tests::a_relay_born_session_rides_its_allocation_rotating`).
/// It asserted the link dead at once, the end of the session the decision
/// keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_on_a_lost_allocation_lives_on_and_reports_it() {
    use super::leg::{race_legs, PeerRelay, PeerRelayCand};
    use super::pool::RelayPool;

    let (srv, addr) = server().await;
    let servers = relay_servers(&config(addr));
    let alloc = || async {
        tokio::time::timeout(BOUND, allocate_first(servers.clone()))
            .await
            .expect("bounded")
            .expect("allocation")
    };
    let (a, b) = (alloc().await, alloc().await);
    let (sa, sb) = (a.socket.clone(), b.socket.clone());
    let ctx = crate::TransportContext::default();
    let (txa, _rxa) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let (txb, _rxb) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let cand = |p: &super::path::RelayPath| PeerRelayCand {
        addr: p.relayed(),
        label: p.route_label(),
        to_relay: p.server.name.relays_to_itself(),
    };
    let end = |me: super::path::RelayPath, other: PeerRelayCand, my: &'static str, peer: &'static str, tx| {
        let ctx = ctx.clone();
        async move {
            let pool = RelayPool::default();
            pool.set(Some(me));
            let peer_relay = PeerRelay::default();
            peer_relay.note(Some(other));
            let (ep, _) = crate::direct::bind_endpoint().expect("shared endpoint");
            #[cfg(feature = "sim")]
            let ep = crate::direct::BoundEndpoint::Real(ep);
            crate::direct::race_connect_legs(
                &ctx,
                ep,
                Vec::new(),
                "pair-secret-for-the-lost-allocation",
                format!("pid-{peer}"),
                AttemptId::next(),
                format!("uid-{my}"),
                format!("uid-{peer}"),
                format!("id-{my}"),
                tx,
                "direct-quic",
                true,
                None,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Default::default(),
                race_legs(pool, peer_relay, vec!["127.0.0.1".parse().unwrap()], BOUND),
            )
            .await
        }
    };
    let (ca, cb) = (cand(&a), cand(&b));
    let (wa, wb) = tokio::time::timeout(BOUND, async {
        tokio::join!(end(a, cb, "a", "b", txa.clone()), end(b, ca, "b", "a", txb.clone()))
    })
    .await
    .expect("race bounded");
    let ((wa, _), (wb, _)) = (wa.expect("a won"), wb.expect("b won"));
    let mut ta: Option<Arc<dyn Transport>> = None;
    let mut tb: Option<Arc<dyn Transport>> = None;
    wa.announce(&txa, |t| {
        ta = Some(t);
        Ev::BuildWake
    });
    wb.announce(&txb, |t| {
        tb = Some(t);
        Ev::BuildWake
    });
    let (ta, tb) = (ta.expect("a's transport"), tb.expect("b's transport"));
    // At least one end rides its own allocation (it accepted on it, or the
    // pair is relay to relay); that end's link reports it.
    let (rider, socket) = match (ta.relay_allocation(), tb.relay_allocation()) {
        (Some(r), _) => {
            assert_eq!(r, sa.relayed());
            (ta.clone(), sa.clone())
        }
        (None, Some(r)) => {
            assert_eq!(r, sb.relayed());
            (tb.clone(), sb.clone())
        }
        (None, None) => panic!("neither link rides an allocation of its own end"),
    };
    assert!(!rider.is_dead(), "premise: the link is alive while its allocation is");
    tokio::time::timeout(BOUND, socket.release())
        .await
        .expect("release bounded")
        .expect("released");
    assert!(socket.lost());
    assert!(!rider.is_dead(), "a lost allocation is a path event: the session lives on (owner decision 1)");
    ta.force_close();
    tb.force_close();
    srv.close().await.expect("close");
}
