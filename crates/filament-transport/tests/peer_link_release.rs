//! An ended link gives back its ICE agent and every socket it bound.
//!
//! `peer_fd_release` ends peers that never reached anyone. This connects real
//! pairs over loopback (two `Peer`s in this process, real UDP sockets, real
//! ICE, DTLS and SCTP, descriptions handed across directly) and ends them the
//! ways a daemon's links end: a link that opened and then dropped (a flap,
//! with `close()` and by plain drop), a link the answering side refused once
//! its channel was up (a refused fleet hello closes the link from one end
//! while the other end still holds it), and an attempt that was never
//! answered. After each one the census (`filament_transport::live`) must be
//! back where it started: no peer connection (ICE agent) left allocated, no
//! UDP socket left open, and the process's descriptor count with it.
//!
//! The answering side's peer connection used to keep itself alive through its
//! negotiation task, so every link it answered kept its ICE agent and sockets
//! after `close()`: a daemon answering a peer that reconnected all day held
//! two hundred UDP sockets.
//!
//! Its own test binary, so no other test opens sockets while it counts.

#![cfg(all(target_os = "linux", feature = "test-hooks"))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use filament_transport::live;
use filament_transport::net::{Ev, Peer};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use webrtc::ice_transport::ice_gathering_state::RTCIceGatheringState;

/// Attempts per way of ending.
const ROUNDS: u32 = 4;
/// Descriptors the runtime may settle on between counts (a lazily started
/// helper thread's eventfd). A leaked pair costs at least four UDP sockets.
const FD_SLACK: usize = 2;
/// How long a released link may take to give everything back. Release
/// happens in tasks (the close, the ICE agent's receive loops), so it is
/// observed, not assumed; a leak never comes back at all.
const SETTLE: Duration = Duration::from_secs(15);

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
    loop {
        let now = census();
        if now.agents <= base.agents && now.udp <= base.udp && now.fds <= base.fds + FD_SLACK {
            return;
        }
        if Instant::now() >= deadline {
            panic!("{what}: {now:?} after the link ended, baseline {base:?} (the link kept what it created)");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn gathered(p: &Peer) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while p.raw_pc().ice_gathering_state() != RTCIceGatheringState::Complete {
        assert!(Instant::now() < deadline, "ICE gathering never completed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The complete local description, candidates included, as a signal.
async fn description(p: &Peer, pc: u32) -> Value {
    gathered(p).await;
    let ld = p.raw_pc().local_description().await.expect("local description");
    json!({ "type": "description", "uid": "u", "pc": pc, "description": ld })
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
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
    tokio::time::sleep(Duration::from_secs(1)).await;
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
        // up and closes its end; the offerer holds its end until it sees the
        // link go, then drops it.
        n += 1;
        let (a, b) = open_pair(n, &sio).await;
        b.peer.close().await;
        drop(b);
        let gone = Instant::now() + Duration::from_secs(20);
        while a.peer.is_connected() && Instant::now() < gone {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(a);
        released(base, &format!("refused by the answerer (round {round})")).await;

        // Never answered: the answerer applied the offer (its agent checks
        // the offerer's candidates) but its answer never arrives.
        n += 1;
        let a = side(n, false, &sio).await;
        let b = side(n, true, &sio).await;
        b.peer.handle_signal(description(&a.peer, n).await).await.expect("offer applies");
        gathered(&b.peer).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        a.peer.close().await;
        b.peer.close().await;
        drop((a, b));
        released(base, &format!("never answered (round {round})")).await;

        eprintln!("round {round}: {:?}", census());
    }
}
