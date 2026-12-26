//! `Transport::force_close` ends a WebRTC link for real: this end reads it as
//! ended at once, and the other end sees it go.
//!
//! It was a no-op on a data-channel link (the trait default), though the
//! trait says it closes the link and ~60 callers rely on that: the exec
//! server's expiry hook closed nothing, the peer kept the link Up and kept
//! sending on it, and gateR1 could never see the order it exists to hold.
//!
//! Its own test binary (real ICE, DTLS and SCTP over loopback).

#![cfg(all(target_os = "linux", feature = "test-hooks"))]

use std::sync::Arc;
use std::time::Duration;

use filament_transport::net::{Ev, Peer, Transport};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::time::Instant;

/// The one deadline for a pair to connect, or for one end to see the other go.
const CONNECT: Duration = Duration::from_secs(20);

async fn description(p: &Peer, pc: u32) -> Value {
    let mut complete = p.raw_pc().gathering_complete_promise().await;
    tokio::time::timeout(CONNECT, complete.recv()).await.expect("ICE gathering never completed");
    let ld = p.raw_pc().local_description().await.expect("local description");
    json!({ "type": "description", "link": 2, "uid": "u", "pc": pc, "description": ld })
}

struct Side {
    peer: Arc<Peer>,
    events: mpsc::UnboundedReceiver<Ev>,
}

async fn side(polite: bool, sio: &filament_signal::Client) -> Side {
    let (tx, events) = mpsc::unbounded_channel();
    let peer = Peer::connect(format!("sid-{polite}"), format!("uid-{polite}"), polite, Vec::new(), false, sio.clone(), tx, 1)
        .await
        .expect("peer");
    Side { peer, events }
}

/// This side's link transport, once its channel is up.
async fn channel(s: &mut Side) -> Arc<dyn Transport> {
    let deadline = Instant::now() + CONNECT;
    loop {
        let ev = tokio::time::timeout_at(deadline, s.events.recv())
            .await
            .expect("no ChannelReady")
            .expect("event stream ended");
        let ev = match ev {
            Ev::Sourced { inner, .. } => *inner,
            other => other,
        };
        if let Ev::ChannelReady(_, t) = ev {
            return t;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn force_close_ends_a_data_channel_link_at_both_ends() {
    std::env::set_var("TUNLION_DIRECT_LOOPBACK_ONLY", "1");
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");
    let mut a = side(false, &sio).await;
    let mut b = side(true, &sio).await;
    b.peer.handle_signal(description(&a.peer, 1).await).await.expect("offer applies");
    a.peer.handle_signal(description(&b.peer, 1).await).await.expect("answer applies");
    let ta = channel(&mut a).await;
    let _tb = channel(&mut b).await;
    assert!(ta.is_alive() && b.peer.is_connected(), "the pair is not up");

    ta.force_close();

    assert!(!ta.is_alive(), "force_close left this end's link alive");
    let deadline = Instant::now() + CONNECT;
    while b.peer.is_connected() {
        let ev = tokio::time::timeout_at(deadline, b.events.recv())
            .await
            .expect("the other end never saw the link go: force_close closed nothing")
            .expect("event stream ended");
        drop(ev);
    }
}
