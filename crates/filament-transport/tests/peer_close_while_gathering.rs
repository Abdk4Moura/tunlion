//! A peer connection closed while it is still gathering gives back every
//! descriptor it opened.
//!
//! A direct path that wins the race closes the WebRTC attempt beside it at
//! once (the adoption closes the attempt it beat), which is often while that
//! attempt is still gathering its candidates. This closes peers at a sweep of
//! short delays after their gathering starts and requires the process's
//! descriptor count to come back to where it started.
//!
//! Its own test binary, so no other test opens descriptors while it counts.

#![cfg(unix)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use filament_transport::net::{Ev, Peer};
use tokio::sync::mpsc;
use webrtc::ice_transport::ice_server::RTCIceServer;

/// Descriptors the runtime may legitimately settle on between counts. A
/// leaked peer costs one per interface and address family, and more.
const SLACK: usize = 3;

fn open_fds() -> usize {
    std::fs::read_dir("/dev/fd").expect("/dev/fd").count()
}

/// A STUN server that answers nothing, on loopback: each peer also gathers a
/// server-reflexive candidate, whose request is in flight when it is closed.
fn ice_servers(stun: std::net::SocketAddr) -> Vec<RTCIceServer> {
    vec![RTCIceServer { urls: vec![format!("stun:{stun}")], ..Default::default() }]
}

async fn connect(
    sio: &filament_signal::Client,
    tx: &mpsc::UnboundedSender<Ev>,
    n: usize,
    stun: std::net::SocketAddr,
) -> Arc<Peer> {
    // Impolite: it offers at once, so gathering starts at once.
    Peer::connect(format!("sid-{n}"), format!("uid-{n}"), false, ice_servers(stun), false, sio.clone(), tx.clone(), n as u32)
        .await
        .expect("peer")
}

async fn settles_to(baseline: usize, what: &str) {
    // Bounded by the STUN gathering timeout of a closed peer's request.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = open_fds();
        if now <= baseline + SLACK {
            return;
        }
        if Instant::now() >= deadline {
            panic!("{what}: {now} descriptors open, baseline {baseline} (a peer closed while gathering kept its sockets)");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_closed_while_gathering_release_their_descriptors() {
    let stun = std::net::UdpSocket::bind("127.0.0.1:0").expect("silent stun");
    let stun_addr = stun.local_addr().unwrap();
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");
    let (tx, _rx) = mpsc::unbounded_channel::<Ev>();

    let p = connect(&sio, &tx, 0, stun_addr).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    p.close().await;
    drop(p);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let baseline = open_fds();

    // Closed at once and after a few milliseconds, many times: gathering is
    // spawned, so where the close lands in it varies from round to round.
    let mut n = 1;
    for delay_ms in [0u64, 0, 0, 1, 1, 2, 2, 3, 5, 8, 13] {
        for _ in 0..3 {
            let p = connect(&sio, &tx, n, stun_addr).await;
            n += 1;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            p.mark_closed();
            p.close().await;
        }
    }
    eprintln!("baseline {baseline}, after {} closes {}", n - 1, open_fds());
    settles_to(baseline, "after close() while gathering").await;
}
