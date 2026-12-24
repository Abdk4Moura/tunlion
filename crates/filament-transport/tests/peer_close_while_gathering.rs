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

/// A STUN server on loopback that answers every binding request with the
/// requester's address, as a real one would: each peer gathers a
/// server-reflexive candidate, whose answer races the close.
fn answering_stun() -> std::net::SocketAddr {
    use webrtc::stun::message::{Message, BINDING_SUCCESS};
    use webrtc::stun::xoraddr::XorMappedAddress;
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("stun");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let mut req = Message::new();
            req.raw = buf[..n].to_vec();
            if req.decode().is_err() {
                continue;
            }
            let mut res = Message::new();
            let built = res.build(&[
                Box::new(req.transaction_id),
                Box::new(BINDING_SUCCESS),
                Box::new(XorMappedAddress { ip: from.ip(), port: from.port() }),
            ]);
            if built.is_ok() {
                let _ = sock.send_to(&res.raw, from);
            }
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_closed_while_gathering_release_their_agents() {
    let stun = std::net::UdpSocket::bind("127.0.0.1:0").expect("silent stun");
    closes_while_gathering_release(stun.local_addr().unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_closed_while_their_srflx_is_answered_release_their_agents() {
    closes_while_gathering_release(answering_stun()).await;
}

async fn closes_while_gathering_release(stun_addr: std::net::SocketAddr) {
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");
    let (tx, _rx) = mpsc::unbounded_channel::<Ev>();
    let base = census();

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

    all_released(base, "closed while gathering").await;
}

/// The complete local description, candidates included, as a signal.
async fn description(p: &Peer, pc: u32) -> serde_json::Value {
    let mut complete = p.raw_pc().gathering_complete_promise().await;
    tokio::time::timeout(SETTLE, complete.recv()).await.expect("ICE gathering never completed");
    let ld = p.raw_pc().local_description().await.expect("local description");
    serde_json::json!({ "type": "description", "uid": "u", "pc": pc, "description": ld })
}

/// Wait until every peer connection the test made is freed and every ICE
/// socket it bound is closed (each census changes by event), then until the
/// kernel's UDP table agrees, or fail naming what was kept.
async fn all_released(base: (usize, usize, usize), what: &str) {
    let (base_agents, base_ice, base_udp) = base;
    let deadline = Instant::now() + SETTLE;
    loop {
        let changed = live::agents_changed().notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if live::ice_agents() <= base_agents && live::ice_sockets() <= base_ice {
            break;
        }
        if tokio::time::timeout_at(deadline, changed).await.is_err() {
            panic!(
                "{what}: {} peer connections never freed, {} ICE sockets never closed ({} UDP sockets, baseline {base_udp})",
                live::ice_agents().saturating_sub(base_agents),
                live::ice_sockets().saturating_sub(base_ice),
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
            panic!("{what}: every peer and ICE socket was released, yet {udp} UDP sockets remain, baseline {base_udp}");
        }
        // allowance: time (the kernel's socket table has no close event to wait on; this re-reads it, bounded by the one deadline above)
        tokio::time::sleep(SOCKET_TABLE_REREAD).await;
    }
}

fn census() -> (usize, usize, usize) {
    (live::ice_agents(), live::ice_sockets(), live::udp_sockets())
}

/// The attempt a direct path beat, closed at each step of connecting: when
/// its agent starts checking, and when ICE connects (DTLS starting). A stop
/// that came while the agent was connecting found no mux to close, and the
/// mux made after it held the agent connection and its sockets. Every peer
/// connection and ICE socket is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_closed_at_each_connecting_step_release_their_agents() {
    use webrtc::ice_transport::ice_connection_state::RTCIceConnectionState as Ice;
    std::env::set_var("TUNLION_DIRECT_LOOPBACK_ONLY", "1");
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");
    let (tx, _rx) = mpsc::unbounded_channel::<Ev>();
    let base = census();
    let mut n = 2000;
    for step in [Ice::Checking, Ice::Connected, Ice::Checking, Ice::Connected, Ice::Checking, Ice::Connected] {
        for _ in 0..3 {
            n += 1;
            let a = Peer::connect(format!("a-{n}"), format!("ua-{n}"), false, Vec::new(), false, sio.clone(), tx.clone(), n)
                .await
                .expect("offerer");
            let b = Peer::connect(format!("b-{n}"), format!("ub-{n}"), true, Vec::new(), false, sio.clone(), tx.clone(), n)
                .await
                .expect("answerer");
            let (state_tx, mut state) = tokio::sync::watch::channel(Ice::New);
            a.raw_pc().on_ice_connection_state_change(Box::new(move |st| {
                let _ = state_tx.send(st);
                Box::pin(async {})
            }));
            b.handle_signal(description(&a, n).await).await.expect("offer applies");
            a.handle_signal(description(&b, n).await).await.expect("answer applies");
            let _ = tokio::time::timeout(SETTLE, state.wait_for(|st| *st == step)).await;
            assert!(live::ice_sockets() > base.1, "the ICE socket census does not see a connecting pair's sockets");
            a.mark_closed();
            a.close().await;
            b.close().await;
        }
    }
    all_released(base, "closed at a connecting step").await;
}

/// The attempt a direct path beat, closed the moment its DTLS connects. A
/// stop the SCTP transport saw before its start waited was lost, and the
/// start then waited on a closed DTLS connection for good; an SRTP or SRTCP
/// session made after the stop was never closed, and its acceptor held the
/// DTLS transport. Either held the ICE transport and every ICE socket.
/// Every peer connection and ICE socket is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_closed_as_dtls_connects_release_their_agents() {
    use webrtc::dtls_transport::dtls_transport_state::RTCDtlsTransportState as Dtls;
    std::env::set_var("TUNLION_DIRECT_LOOPBACK_ONLY", "1");
    let sio = filament_signal::Client::offline().await.expect("offline signaling client");
    let (tx, _rx) = mpsc::unbounded_channel::<Ev>();
    let base = census();
    let mut n = 3000;
    for _ in 0..18 {
        n += 1;
        let a = Peer::connect(format!("a-{n}"), format!("ua-{n}"), false, Vec::new(), false, sio.clone(), tx.clone(), n)
            .await
            .expect("offerer");
        let b = Peer::connect(format!("b-{n}"), format!("ub-{n}"), true, Vec::new(), false, sio.clone(), tx.clone(), n)
            .await
            .expect("answerer");
        let (state_tx, mut state) = tokio::sync::watch::channel(Dtls::New);
        a.raw_pc().sctp().transport().on_state_change(Box::new(move |st| {
            let _ = state_tx.send(st);
            Box::pin(async {})
        }));
        b.handle_signal(description(&a, n).await).await.expect("offer applies");
        a.handle_signal(description(&b, n).await).await.expect("answer applies");
        let _ = tokio::time::timeout(SETTLE, state.wait_for(|st| *st == Dtls::Connected)).await;
        a.mark_closed();
        a.close().await;
        b.close().await;
    }
    all_released(base, "closed as DTLS connects").await;
}
