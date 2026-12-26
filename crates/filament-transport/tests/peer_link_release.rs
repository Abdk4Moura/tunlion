//! An ended link gives back its ICE agent and every socket it bound.
//!
//! `peer_fd_release` ends peers that never reached anyone. This connects real
//! pairs over loopback (two `Peer`s in this process, real UDP sockets, real
//! ICE, DTLS and SCTP, descriptions handed across directly) and ends them the
//! ways a daemon's links end: a link that opened and then dropped (a flap,
//! with `close()` and by plain drop), a link the answering side refused once
//! its channel was up (a refused fleet hello closes the link from one end
//! while the other end still holds it), and an offer that was never
//! answered. After each one the census (`filament_transport::live`) must be
//! back where it started: no peer connection (ICE agent) left allocated, no
//! UDP socket left open, and the process's descriptor count with it.
//!
//! The answering side's peer connection used to keep itself alive through its
//! negotiation task, so every link it answered kept its ICE agent and sockets
//! after `close()`: a daemon answering a peer that reconnected all day held
//! two hundred UDP sockets.
//!
//! Every wait is on an event (gathering complete, a connection state change, a
//! peer connection freed) under one deadline. The one exception is the
//! kernel's socket table, which announces nothing when a socket closes.
//!
//! Its own test binary, so no other test opens sockets while it counts.

#![cfg(all(target_os = "linux", feature = "test-hooks"))]

use std::sync::Arc;
use std::time::Duration;

use filament_transport::live;
use filament_transport::net::{Ev, Peer};
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState;

/// Attempts per way of ending.
const ROUNDS: u32 = 4;
/// Descriptors the runtime may settle on between counts (a lazily started
/// helper thread's eventfd). A leaked pair costs at least four UDP sockets.
const FD_SLACK: usize = 2;
/// The one deadline for everything an ended link must give back. Release
/// happens in tasks (the close, the ICE agent's receive loops); a leak never
/// comes back at all.
const SETTLE: Duration = Duration::from_secs(15);
/// The one deadline for a pair to connect, or for one end to see the other go.
const CONNECT: Duration = Duration::from_secs(20);
/// How often the kernel's socket table is re-read once every peer connection
/// is freed. It has no close event to wait on.
const SOCKET_TABLE_REREAD: Duration = Duration::from_millis(100);

fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").expect("/proc/self/fd").count()
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Census {
    agents: usize,
    udp: usize,
    fds: usize,
}

fn census() -> Census {
    Census { agents: live::ice_agents(), udp: live::udp_sockets(), fds: open_fds() }
}

/// Wait until the census is back at `base`, or fail naming what was kept.
async fn released(base: Census, what: &str) {
    let deadline = Instant::now() + SETTLE;
    let kept = |now: Census| -> ! {
        panic!("{what}: {now:?} after the link ended, baseline {base:?} (the link kept what it created)")
    };
    // Peer connections: each free is an event.
    loop {
        let freed = live::agents_changed().notified();
        tokio::pin!(freed);
        freed.as_mut().enable();
        if live::ice_agents() <= base.agents {
            break;
        }
        if tokio::time::timeout_at(deadline, freed).await.is_err() {
            kept(census());
        }
    }
    // Sockets and descriptors: the kernel's table is read again until it
    // agrees, within the same deadline.
    loop {
        let now = census();
        if now.udp <= base.udp && now.fds <= base.fds + FD_SLACK {
            return;
        }
        if Instant::now() >= deadline {
            kept(now);
        }
        // allowance: time (the kernel's socket table has no close event to wait on; this re-reads it, bounded by the one deadline above)
        tokio::time::sleep(SOCKET_TABLE_REREAD).await;
    }
}

/// The complete local description, candidates included, as a signal.
async fn description(p: &Peer, pc: u32) -> Value {
    // Ends (None) when gathering is complete, at once if it already is.
    let mut complete = p.raw_pc().gathering_complete_promise().await;
    tokio::time::timeout(CONNECT, complete.recv()).await.expect("ICE gathering never completed");
    let ld = p.raw_pc().local_description().await.expect("local description");
    json!({ "type": "description", "link": 2, "uid": "u", "pc": pc, "description": ld })
}

struct Side {
    peer: Arc<Peer>,
    events: mpsc::UnboundedReceiver<Ev>,
}

async fn side(n: u32, polite: bool, sio: &filament_signal::Client) -> Side {
    let (tx, events) = mpsc::unbounded_channel();
    let peer = Peer::connect(
        format!("sid-{n}-{polite}"),
        format!("uid-{n}-{polite}"),
        polite,
        Vec::new(),
        false,
        sio.clone(),
        tx,
        n,
    )
    .await
    .expect("peer");
    Side { peer, events }
}

/// Wait for this side's keyed channel; the transport is dropped at once, as
/// the daemon's link would drop it when the link ends.
async fn channel_ready(s: &mut Side) {
    let deadline = Instant::now() + CONNECT;
    loop {
        let ev = tokio::time::timeout_at(deadline, s.events.recv())
            .await
            .expect("no ChannelReady")
            .expect("event stream ended");
        if ev.kind() == "ChannelReady" {
            return;
        }
    }
}

/// Wait for this side's connection state to report the link gone.
async fn sees_link_go(s: &mut Side) {
    let deadline = Instant::now() + CONNECT;
    while s.peer.is_connected() {
        let ev = tokio::time::timeout_at(deadline, s.events.recv())
            .await
            .expect("the offerer never saw the refused link go")
            .expect("event stream ended");
        drop(ev);
    }
}

/// An offerer and an answerer, connected, each with its channel up.
async fn open_pair(n: u32, sio: &filament_signal::Client) -> (Side, Side) {
    let mut offerer = side(n, false, sio).await;
    let mut answerer = side(n, true, sio).await;
    answerer.peer.handle_signal(description(&offerer.peer, n).await).await.expect("offer applies");
    offerer.peer.handle_signal(description(&answerer.peer, n).await).await.expect("answer applies");
    channel_ready(&mut offerer).await;
    channel_ready(&mut answerer).await;
    assert!(offerer.peer.is_connected() && answerer.peer.is_connected(), "pair {n} not connected");
    (offerer, answerer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ended_links_release_their_agents_and_sockets() {
    // Host candidates on loopback only (a test-hooks switch read per peer).
    std::env::set_var("TUNLION_DIRECT_LOOPBACK_ONLY", "1");
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");

    // Warm up once, so lazily created process state (runtime threads, the
    // resolver) is in the descriptor baseline. The warm-up link itself must
    // still give back its agents and sockets.
    let start = census();
    let (a, b) = open_pair(0, &sio).await;
    a.peer.close().await;
    b.peer.close().await;
    drop((a, b));
    released(Census { fds: usize::MAX - FD_SLACK, ..start }, "warm-up flap").await;
    let base = census();
    eprintln!("baseline {base:?}");

    // The census can see a link at all.
    let (a, b) = open_pair(1, &sio).await;
    let open = census();
    eprintln!("one open pair {open:?}");
    assert!(open.agents >= base.agents + 2, "an open pair is not counted as two agents: {open:?}");
    assert!(open.udp >= base.udp + 2, "an open pair's sockets are not counted: {open:?}");
    a.peer.close().await;
    b.peer.close().await;
    drop((a, b));
    released(base, "first flap").await;

    let mut n = 10;
    for round in 1..=ROUNDS {
        // Flap: the link opened, then both ends closed it.
        n += 1;
        let (a, b) = open_pair(n, &sio).await;
        a.peer.close().await;
        b.peer.close().await;
        drop((a, b));
        released(base, &format!("flap, closed (round {round})")).await;

        // Flap: both ends dropped it without close().
        n += 1;
        let (a, b) = open_pair(n, &sio).await;
        drop((a, b));
        released(base, &format!("flap, dropped (round {round})")).await;

        // Refused: the answering daemon refuses the link once its channel is
        // up and closes its end; the offerer holds its end until its
        // connection state says the link went, then drops it.
        n += 1;
        let (mut a, b) = open_pair(n, &sio).await;
        b.peer.close().await;
        drop(b);
        sees_link_go(&mut a).await;
        drop(a);
        released(base, &format!("refused by the answerer (round {round})")).await;

        // Never answered: the answerer applied the offer and its agent is
        // checking the offerer's candidates, but its answer never arrives.
        n += 1;
        let a = side(n, false, &sio).await;
        let b = side(n, true, &sio).await;
        let (checking_tx, mut checking) = watch::channel(RTCIceConnectionState::New);
        b.peer.raw_pc().on_ice_connection_state_change(Box::new(move |s| {
            let _ = checking_tx.send(s);
            Box::pin(async {})
        }));
        b.peer.handle_signal(description(&a.peer, n).await).await.expect("offer applies");
        tokio::time::timeout(CONNECT, checking.wait_for(|s| *s != RTCIceConnectionState::New))
            .await
            .expect("the answerer's agent never started checking")
            .expect("state channel ended");
        a.peer.close().await;
        b.peer.close().await;
        drop((a, b));
        released(base, &format!("never answered (round {round})")).await;

        eprintln!("round {round}: {:?}", census());
    }
}
