//! A peer connection closed while it is still gathering gives back its ICE
//! agent and every socket the agent bound.
//!
//! A direct path that wins the race closes the WebRTC attempt beside it at
//! once (the adoption closes the attempt it beat), which is often while that
//! attempt is still gathering. A candidate whose gathering finished after the
//! close was started on the closed agent and kept: its receive loop held the
//! agent, and through the gatherer's handlers the peer connection's
//! internals, with every socket. This closes peers at a sweep of points in
//! their gathering and requires every one to be freed and the process's UDP
//! sockets to come back to where they started.
//!
//! Its own test binary, so no other test opens sockets while it counts.

#![cfg(all(target_os = "linux", feature = "test-hooks"))]

use std::sync::Arc;
use std::time::Duration;

use filament_transport::live;
use filament_transport::net::{Ev, Peer};
use tokio::sync::mpsc;
use tokio::time::Instant;
use webrtc::ice_transport::ice_server::RTCIceServer;

/// The one deadline for every closed peer to be freed: a closed peer's STUN
/// request may wait out its gathering timeout (5 s) before it lets go.
const SETTLE: Duration = Duration::from_secs(20);
/// How often the kernel's socket table is re-read once every peer connection
/// is freed. It has no close event to wait on.
const SOCKET_TABLE_REREAD: Duration = Duration::from_millis(100);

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_closed_while_gathering_release_their_agents() {
    let stun = std::net::UdpSocket::bind("127.0.0.1:0").expect("silent stun");
    let stun_addr = stun.local_addr().unwrap();
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");
    let (tx, _rx) = mpsc::unbounded_channel::<Ev>();
    let base_agents = live::ice_agents();
    let base_udp = live::udp_sockets();

    // Closed after 0 to 40 scheduler turns, three times each: gathering runs
    // in spawned tasks, so where the close lands in it varies with the turns.
    let mut n = 0;
    for turns in [0usize, 0, 1, 2, 4, 8, 16, 24, 32, 40] {
        for _ in 0..3 {
            let p = connect(&sio, &tx, n, stun_addr).await;
            n += 1;
            for _ in 0..turns {
                tokio::task::yield_now().await;
            }
            p.mark_closed();
            p.close().await;
        }
    }

    let deadline = Instant::now() + SETTLE;
    loop {
        let freed = live::agents_changed().notified();
        tokio::pin!(freed);
        freed.as_mut().enable();
        if live::ice_agents() <= base_agents {
            break;
        }
        if tokio::time::timeout_at(deadline, freed).await.is_err() {
            panic!(
                "{} of {n} peers closed while gathering were never freed ({} UDP sockets, baseline {base_udp})",
                live::ice_agents() - base_agents,
                live::udp_sockets()
            );
        }
    }
    loop {
        let udp = live::udp_sockets();
        if udp <= base_udp {
            return;
        }
        if Instant::now() >= deadline {
            panic!("every peer was freed, yet {udp} UDP sockets remain, baseline {base_udp}");
        }
        // allowance: time (the kernel's socket table has no close event to wait on; this re-reads it, bounded by the one deadline above)
        tokio::time::sleep(SOCKET_TABLE_REREAD).await;
    }
}
