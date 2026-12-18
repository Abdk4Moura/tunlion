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

/// A path that never carried a link gives its allocation back when dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unused_relay_path_releases_its_allocation() {
    let (srv, addr) = server().await;
    let servers = relay_to_relay_servers(&relay_servers(&config(addr)));
    let a = tokio::time::timeout(BOUND, allocate_first(servers))
        .await
        .expect("bounded")
        .expect("a");
    let socket = a.socket.clone();
    drop(a);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !socket.lost() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(socket.lost(), "the drop released the allocation");
    srv.close().await.expect("close");
}
