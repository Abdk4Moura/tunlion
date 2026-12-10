//! A peer connection gives back every descriptor it opened.
//!
//! Each WebRTC peer binds a socket per interface and address family, an mDNS
//! socket, TURN client sockets, and one loopback socket per TCP/TLS TURN URL
//! (the bridges in `turn_bridge`). A daemon that serves short exec links makes
//! one per link; any path that let one go without stopping it kept all of
//! those open, and a daemon at the macOS default limit of 256 descriptors then
//! failed every spawn with EMFILE. This builds connections in a loop, ends
//! them by `close()` and by plain drop, and requires the process's descriptor
//! count to come back to where it started.
//!
//! Its own test binary, so no other test opens descriptors while it counts.

#![cfg(unix)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use filament_transport::net::{Ev, Peer};
use tokio::sync::mpsc;
use webrtc::ice_transport::ice_server::RTCIceServer;

const ROUNDS: usize = 8;
/// Descriptors the runtime may legitimately settle on between counts (a
/// lazily started helper, a DNS resolver socket). A leaked peer costs far more.
const SLACK: usize = 3;

fn open_fds() -> usize {
    // /dev/fd lists this process's descriptors on Linux and macOS alike. The
    // directory handle read_dir opens is counted every time, so it cancels.
    std::fs::read_dir("/dev/fd").expect("/dev/fd").count()
}

/// TURN over UDP, TCP and TLS, all pointing at a closed loopback port: the
/// peer gathers relays (and installs two TURN bridges) without any network.
fn ice_servers() -> Vec<RTCIceServer> {
    vec![RTCIceServer {
        urls: vec![
            "turn:127.0.0.1:9?transport=udp".into(),
            "turn:127.0.0.1:9?transport=tcp".into(),
            "turns:127.0.0.1:9?transport=tcp".into(),
        ],
        username: "u".into(),
        credential: "p".into(),
    }]
}

async fn connect(sio: &filament_signal::Client, tx: &mpsc::UnboundedSender<Ev>, n: usize) -> Arc<Peer> {
    // Impolite: it offers at once, so gathering (and every socket) starts.
    Peer::connect(
        format!("sid-{n}"),
        format!("uid-{n}"),
        false,
        ice_servers(),
        false,
        sio.clone(),
        tx.clone(),
        n as u32,
    )
    .await
    .expect("peer")
}

/// Wait until the count is back within `SLACK` of `baseline`, or report it.
async fn settles_to(baseline: usize, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = open_fds();
        if now <= baseline + SLACK {
            return;
        }
        if Instant::now() >= deadline {
            panic!("{what}: {now} descriptors open, baseline {baseline} (a peer kept its sockets)");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_closed_or_dropped_release_their_descriptors() {
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");
    let (tx, _rx) = mpsc::unbounded_channel::<Ev>();

    // Warm up once, so lazily created process state is in the baseline.
    let p = connect(&sio, &tx, 0).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    p.close().await;
    drop(p);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let baseline = open_fds();

    // Live peers hold sockets: proof the count can see a leak at all.
    let mut live = Vec::new();
    for n in 1..=ROUNDS {
        live.push(connect(&sio, &tx, n).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let peak = open_fds();
    eprintln!("baseline {baseline}, {ROUNDS} live peers {peak}");
    assert!(
        peak >= baseline + ROUNDS,
        "{ROUNDS} live peers added only {} descriptors; the count cannot see a leak",
        peak.saturating_sub(baseline)
    );

    // Ended by close(), the way the daemon ends a link.
    for p in live.drain(..) {
        p.close().await;
    }
    settles_to(baseline, "after close()").await;
    eprintln!("after close(): {}", open_fds());

    // Ended by dropping the last reference, with no close() at all.
    for n in 1..=ROUNDS {
        live.push(connect(&sio, &tx, 100 + n).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    live.clear();
    settles_to(baseline, "after drop").await;
    eprintln!("after drop: {}", open_fds());
}
