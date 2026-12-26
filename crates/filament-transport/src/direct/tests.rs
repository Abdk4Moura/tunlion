//! EVERY AWAIT IN A TEST THAT TOUCHES A REAL SOCKET OR ENDPOINT IS BOUNDED.
//!
//! A bound on the part you thought of is still an unbounded await somewhere
//! else. The first version of the T2 pair bounded its handshake and then hung
//! in the test BODY, and the job's whole 25-minute budget went twice: the
//! only thing that named the cause was the cleanup line
//! (`Terminate orphan process: ... (filament_transport-...)`) while the test
//! binary printed 20 tests `ok` and named neither of the new ones.
//!
//! A test that HANGS is worse than a test that fails: it names nothing and
//! reports as infrastructure, so nobody looks at the test. Hence the general
//! rule rather than "the setup is bounded": every await here sits inside a
//! `tokio::time::timeout` whose panic sentence says what did not complete.
use super::*;
use super::candidates::pubip_fresh;

#[test]
fn answerer_role_is_opposite_for_both_quic_ends() {
    let a = answerer_for("uid-a", "uid-b", "sid-a", "sid-b").unwrap();
    let b = answerer_for("uid-b", "uid-a", "sid-b", "sid-a").unwrap();
    assert_ne!(a, b, "QUIC ends must allocate opposite sid halves");
}

#[test]
fn answerer_role_rejects_non_ascii_session_id() {
    assert!(answerer_for("uid-a", "uid-b", "sid-😀", "sid-b").is_err());
}

#[test]
fn hkdf_is_deterministic_and_independent() {
    let a = transport_key("secret-one");
    let b = transport_key("secret-one");
    let c = transport_key("secret-two");
    assert_eq!(a, b, "same secret -> same key");
    assert_ne!(a, c, "different secret -> different key");
    // Not equal to the raw secret bytes (independence sanity).
    assert_ne!(&a[..], b"secret-one\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
}

#[test]
fn pubip_cache_freshness() {
    use std::time::Duration;
    let ttl = Duration::from_secs(300);
    let server = "https://api.tunlion.autumated.com";
    // Same server, well within TTL -> reusable.
    assert!(pubip_fresh(server, Duration::from_secs(10), server, ttl));
    // Same server, exactly at the boundary -> expired (strict <).
    assert!(!pubip_fresh(server, ttl, server, ttl));
    // Same server, past TTL -> expired.
    assert!(!pubip_fresh(server, Duration::from_secs(600), server, ttl));
    // Different server, even when fresh -> never reused (avoids serving one
    // deployment's reflexive IP to another).
    assert!(!pubip_fresh("https://other.example.com", Duration::from_secs(1), server, ttl));
}

#[test]
fn ct_eq_basic() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
}

/// Build one authenticated in-process connection pair over loopback and hand
/// back both ends' stream halves, so a test can drive the reader without a
/// daemon.
async fn connected_pair() -> (
    (quinn::Connection, SendStream, RecvStream),
    (quinn::Connection, SendStream, RecvStream),
) {
    // BOTH ENDS MUST BE DRIVEN CONCURRENTLY, and the whole thing is BOUNDED.
    //
    // The first version awaited the accept before the dial, so the dialer's
    // handshake was a future nobody polled and the accept never arrived; and
    // the two `authenticate` calls were sequential, which deadlocks the same
    // way if the exchange is mutual. A test that HANGS is worse than one that
    // fails: it prints no test name and consumes the job's whole timeout, so
    // CI reports "timed out" rather than "this test". That is exactly how
    // this was found -- the linux job died at 25m with `filament_transport-...`
    // as its orphaned process and neither T2 test named anywhere in the log.
    let exchange = async {
        let (dial_ep, _) = bind_endpoint().expect("dialer endpoint");
        let (acc_ep, acc_port) = bind_endpoint().expect("acceptor endpoint");
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], acc_port));
        let dialing = dial_ep.connect(addr, "filament-direct").expect("connect");
        let tkey = transport_key("t2-secret");
        let (conn, incoming) = tokio::join!(
            async { dialing.await.expect("dial handshake") },
            async { acc_ep.accept().await.expect("accept").await.expect("handshake") },
        );
        let (dial_auth, acc_auth) = tokio::join!(
            authenticate(&conn, &tkey, true),
            authenticate(&incoming, &tkey, false),
        );
        let (send_d, recv_d) = dial_auth.expect("dialer auth");
        let (send_a, recv_a) = acc_auth.expect("acceptor auth");
        ((conn, send_d, recv_d), (incoming, send_a, recv_a))
    };
    // A STALL MUST FAIL LOUDLY: a bounded wait turns a deadlock into a named
    // assertion failure instead of a job-wide timeout.
    tokio::time::timeout(std::time::Duration::from_secs(20), exchange)
        .await
        .expect("connected_pair: the QUIC handshake/authenticate exchange did not                      complete within 20s (it must FAIL here, never hang the job)")
}

/// Poll a predicate for a bounded time, so a test states HOW LONG it is
/// willing to wait instead of assuming the reader has already run.
async fn within(mut f: impl FnMut() -> bool, ms: u64) -> bool {
    let deadline = crate::clock::Instant::now() + std::time::Duration::from_millis(ms);
    while crate::clock::Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    f()
}

#[tokio::test]
async fn primary_datagram_reader_echoes_heartbeat_without_consuming_ip() {
    let ((a_conn, a_send, a_recv), (b_conn, b_send, b_recv)) = connected_pair().await;
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
    let a = make_transport("b".into(), a_conn, a_send, a_recv, a_tx, false, None, true, None);
    let b = make_transport("a".into(), b_conn, b_send, b_recv, b_tx, true, None, true, None);
    assert!(b.take_heartbeat_ack().is_none()); // start the shared receive lane
    let ip = [0x45; 20];
    a.send_datagram(&ip).expect("send IP");
    a.send_heartbeat(42).expect("send probe");
    let mut echoed = None;
    assert!(within(|| {
        echoed = a.take_heartbeat_ack();
        echoed.is_some()
    }, 2_000).await, "probe was not echoed while the IP queue was undrained");
    assert_eq!(echoed.unwrap().nonce, 42);
    let packet = tokio::time::timeout(std::time::Duration::from_secs(2), b.recv_datagram())
        .await
        .expect("IP receive timed out")
        .expect("IP receive closed");
    assert_eq!(packet.as_ref(), ip);
}

/// A heartbeat ack means the daemon behind the transport is alive. The
/// datagram reader runs on a task of its own, so before the loop's pass was
/// tied to it a daemon whose receive loop was wedged kept acking and read Up
/// for as long as its process lived.
#[tokio::test]
async fn a_wedged_receive_loop_stops_its_transport_acking_heartbeats() {
    let ((a_conn, a_send, a_recv), (b_conn, b_send, b_recv)) = connected_pair().await;
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
    let a = make_transport("b".into(), a_conn, a_send, a_recv, a_tx, false, None, true, None);
    let b = make_transport("a".into(), b_conn, b_send, b_recv, b_tx, true, None, true, None);
    assert!(b.take_heartbeat_ack().is_none()); // start the shared receive lane
    // b's loop makes a pass: it answers.
    b.note_loop_progress();
    a.send_heartbeat(1).expect("send probe");
    assert!(within(|| a.take_heartbeat_ack().is_some(), 2_000).await, "a live loop's transport did not ack");
    // b's loop wedges: its transport stays connected and silent.
    tokio::time::sleep(std::time::Duration::from_millis(crate::heartbeat::LOOP_ANSWER_BOUND_MS + 300)).await;
    a.send_heartbeat(2).expect("send probe");
    assert!(
        !within(|| a.take_heartbeat_ack().is_some(), 1_000).await,
        "a transport whose loop made no pass for the bound still acked"
    );
    // The loop recovers: the next probe is answered again.
    b.note_loop_progress();
    a.send_heartbeat(3).expect("send probe");
    assert!(within(|| a.take_heartbeat_ack().is_some(), 2_000).await, "a recovered loop's transport did not ack");
}

/// A peer that stays connected but stops reading must not freeze every
/// other write on the link. Before the bound, the data writer parked on flow
/// control holding the send lock, and a control send (what the daemon's event
/// loop does) waited on that lock forever: the production daemon hang.
#[tokio::test]
async fn a_peer_that_stops_reading_cannot_wedge_control_sends() {
    TEST_STALL_MS.with(|c| c.set(1500));
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        let ((conn_d, send_d, recv_d), (_conn_a, _send_a, _recv_a)) = connected_pair().await;
        // The peer side never reads `_recv_a`: alive, connected, not draining.
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, true, None);
        let writer = ours.clone();
        let flood = tokio::spawn(async move {
            let chunk = vec![7u8; 60 * 1024];
            for i in 0..2000u64 {
                if writer.send_frame(0x8000_0001, i, &chunk).await.is_err() {
                    return true;
                }
            }
            false
        });
        // Let the flood fill the peer's receive window and park.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        // Restated 2026-12-23 for the control/data lanes (`frame_lane`): a
        // control send is no longer behind the data lane, so it does not wait
        // for the wedged flood at all; it used to fail at its lock bound.
        let t0 = crate::clock::Instant::now();
        ours.send_control(&serde_json::json!({"type": "liveness-pong"}))
            .await
            .expect("a control send must not wait behind a wedged data lane");
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(500),
            "the control send waited behind the data lane: {:?}",
            t0.elapsed()
        );
        assert!(
            within(|| ours.is_dead(), 10_000).await,
            "a link whose peer stopped reading its data must be marked dead"
        );
        let flood_failed = tokio::time::timeout(std::time::Duration::from_secs(10), flood)
            .await
            .expect("the parked data writer must be woken when the link is closed")
            .expect("flood task");
        assert!(flood_failed, "the parked data writer must get an error once the link is closed");
    })
    .await
    .expect("a control send behind a peer that stopped reading HUNG (the daemon-wedge bug)");
    TEST_STALL_MS.with(|c| c.set(0));
}

/// Control never queues behind bulk data: a control frame sent after a data
/// frame is the next frame on the link's control stream, whatever the data
/// lane still holds. (Slow-link gate, 1 Mbit/s: exec opens and their acks
/// waited behind 2 MB of exec output on the one stream the link shared, and
/// every warm exec placed during the output failed.)
#[tokio::test]
async fn a_control_frame_is_not_queued_behind_data() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (_conn_a, _send_a, mut recv_a)) = connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, true, None);
        ours.send_frame(0x8000_0001, 0, &vec![7u8; 60 * 1024]).await.expect("data frame");
        ours.send_control(&serde_json::json!({"type": "exec-open"})).await.expect("control frame");
        let mut hdr = [0u8; 5];
        recv_a.read_exact(&mut hdr).await.expect("a frame on the control stream");
        assert_eq!(hdr[0], KIND_CONTROL, "the control frame queued behind the data frame");
    })
    .await
    .expect("the control frame never arrived");
}

/// The one-stream direct protocol, as a build before the data lane offers it.
const ONE_STREAM_ALPN: &[u8] = b"filament-direct/1";

/// A peer on a build before the data lane reads only the link's first stream.
/// Linked, it lost every frame this build sent on the data lane: mesh-matrix
/// fleet_mixed, all three lanes, an exec from a device on the previous build
/// to one on this build was refused, the refusal (`l2-close`) rode the data
/// lane the old build never reads, and the exec said "offline" while the
/// devices list and `reach` said online. The owner retired the one-stream
/// protocol (2026-12-24, no compatibility): such a peer is refused at the
/// handshake, from either role, and both ends say it is a version refusal.
/// Where the handshake still completes (the build before this one), the test
/// shows what the old end then sees: the data frame never reaches its only
/// stream.
#[tokio::test]
async fn an_older_build_is_refused_at_the_handshake_with_a_version_reason() {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let old_listener = || handshake::server_config_with_alpn(&[ONE_STREAM_ALPN]).unwrap();
        let old_dialer = || handshake::client_config_with_alpn(&[ONE_STREAM_ALPN]).unwrap();
        for (role, server, client, new_dials) in [
            ("this build dials", old_listener(), client_config().unwrap(), true),
            ("this build listens", server_config().unwrap(), old_dialer(), false),
        ] {
            let (d, a) = dial_once(server.clone(), client.clone()).await;
            if d.is_ok() && a.is_ok() {
                let what = silent_loss_on_a_completed_link(server, client, new_dials).await;
                panic!("{role}: linked with a build of the one-stream protocol: {what}");
            }
            let (ours, theirs) = if new_dials { (d, a) } else { (a, d) };
            let ours = ours.expect_err("this build's end fails the handshake");
            let theirs = theirs.expect_err("the old build's end fails the handshake");
            assert!(version_refusal(&ours), "{role}: this end: {ours:?}");
            assert!(version_refusal(&theirs), "{role}: the old end: {theirs:?}");
            assert!(!kx_refusal(&ours), "{role}: a version refusal is not a key exchange refusal");
            let said = handshake_error(ours, "handshake").to_string();
            assert!(
                said.contains("DIRECT-VERSION-REFUSED") && said.contains("another version of the direct link protocol"),
                "{role}: {said}"
            );
        }
    })
    .await
    .expect("an older build: the exchange did not finish within 60s");
}

/// On a link that completed with a one-stream peer: send it a data frame and
/// the close that follows it, and say whether its only stream got them.
async fn silent_loss_on_a_completed_link(server: quinn::ServerConfig, client: quinn::ClientConfig, new_dials: bool) -> String {
    let (d, a) = connected_pair_with(server, client).await;
    let (ours, theirs) = if new_dials { (d, a) } else { (a, d) };
    let (conn_o, send_o, recv_o) = ours;
    let (_conn_t, _send_t, mut recv_t) = theirs;
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let new = make_transport("peer".to_string(), conn_o, send_o, recv_o, tx, false, None, true, None);
    new.send_frame(0x8000_0001, 0, &[7u8; 100]).await.expect("data frame");
    new.send_control(&serde_json::json!({"type": "l2-close", "sid": 0x8000_0001u32})).await.expect("close");
    match tokio::time::timeout(std::time::Duration::from_secs(5), read_raw_frame(&mut recv_t)).await {
        Err(_) => "the data frame never reached the old end's only stream (silent loss)".to_string(),
        Ok((kind, _)) => format!("the old end's only stream got a frame of kind {kind}"),
    }
}

/// One authenticated pair as `connected_pair` makes it, from the listener and
/// dialer configs given, so a test can stand one end in for another build.
async fn connected_pair_with(
    server: quinn::ServerConfig,
    client: quinn::ClientConfig,
) -> (
    (quinn::Connection, SendStream, RecvStream),
    (quinn::Connection, SendStream, RecvStream),
) {
    let exchange = async {
        let acc_ep = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).expect("acceptor endpoint");
        let addr = acc_ep.local_addr().unwrap();
        let dial_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("dialer endpoint");
        let dialing = dial_ep.connect_with(client, addr, "filament-direct").expect("connect");
        let tkey = transport_key("lanes-secret");
        let (conn, incoming) = tokio::join!(
            async { dialing.await.expect("dial handshake") },
            async { acc_ep.accept().await.expect("accept").await.expect("handshake") },
        );
        let (dial_auth, acc_auth) = tokio::join!(
            authenticate(&conn, &tkey, true),
            authenticate(&incoming, &tkey, false),
        );
        let (send_d, recv_d) = dial_auth.expect("dialer auth");
        let (send_a, recv_a) = acc_auth.expect("acceptor auth");
        ((conn, send_d, recv_d), (incoming, send_a, recv_a))
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), exchange)
        .await
        .expect("connected_pair_with: the handshake/authenticate exchange did not complete within 20s")
}

/// Read one frame `[kind][len][body]` off a raw stream, as a build that reads
/// only the link's first stream reads it.
async fn read_raw_frame(recv: &mut RecvStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    recv.read_exact(&mut hdr).await.expect("a frame header on the first stream");
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await.expect("a frame body on the first stream");
    (hdr[0], body)
}

/// A race that dials a peer of another direct protocol loses, and keeps the
/// version sentence for its caller to hold as that peer's refusal: the new
/// end that offered the WebRTC key exchange to an old answerer sees only a
/// closed channel, and without this its `exec` said "offline".
#[tokio::test]
async fn a_race_keeps_the_refusal_of_a_peer_of_another_version() {
    let old = Endpoint::server(handshake::server_config_with_alpn(&[ONE_STREAM_ALPN]).unwrap(), "127.0.0.1:0".parse().unwrap())
        .expect("old listener");
    let addr = old.local_addr().unwrap();
    let listening = tokio::spawn(async move {
        while let Some(incoming) = old.accept().await {
            let _ = incoming.await;
        }
    });
    let (ep, _) = bind_endpoint().expect("our endpoint");
    #[cfg(feature = "sim")]
    let ep = BoundEndpoint::Real(ep);
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let refused = RefusalSlot::default();
    let ctx = crate::TransportContext::default();
    let won = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        race_connect_legs(
            &ctx,
            ep,
            vec![addr.to_string()],
            "secret",
            "pid-old".to_string(),
            AttemptId::next(),
            "uid-new".to_string(),
            "uid-old".to_string(),
            "id-new".to_string(),
            tx,
            "direct-quic",
            true,
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            refused.clone(),
            Vec::new(),
        ),
    )
    .await
    .expect("the race ends at its budget");
    assert!(won.is_none(), "no link with a peer of another version");
    assert_eq!(refused.lock().unwrap().as_deref(), Some(handshake::VERSION_REFUSAL_LINE));
    listening.abort();
}

/// Both ends of a direct link offer and accept one ALPN: there is no other
/// protocol to fall back to, so no build of another protocol can link.
#[tokio::test]
async fn a_direct_link_offers_and_accepts_one_protocol() {
    let (d, a) = dial_once(server_config().unwrap(), client_config().unwrap()).await;
    let (d, a) = (d.expect("dialer handshake"), a.expect("acceptor handshake"));
    assert_eq!(crate::lan::negotiated_alpn(&d).as_deref(), Some(ALPN));
    assert_eq!(crate::lan::negotiated_alpn(&a).as_deref(), Some(ALPN));
    let (d, a) = dial_once(server_config_lan().unwrap(), client_config().unwrap()).await;
    assert_eq!(crate::lan::negotiated_alpn(&d.expect("lan dialer")).as_deref(), Some(ALPN));
    assert_eq!(crate::lan::negotiated_alpn(&a.expect("lan acceptor")).as_deref(), Some(ALPN));
}

/// Source guard: which lane a frame rides rests on `lanes`, the one value
/// `lane::has_data_lane` decides, and the direct configs name one ALPN. The
/// one-stream mode chose on what the peer negotiated; a peer that never reads
/// a second stream is now refused at the handshake instead.
#[test]
fn the_lane_decision_is_made_once_and_the_protocol_is_one() {
    let body = tunlion_source_scan::production(&tunlion_source_scan::source!("../direct.rs"));
    for line in body.lines().filter(|l| l.contains("frame_lane(") || l.contains("control_lane(")) {
        if line.trim_start().starts_with("//") || line.contains("use crate::lane") {
            continue;
        }
        assert!(line.contains("self.lanes"), "a lane is chosen on something other than `lanes`: {line}");
    }
    assert_eq!(body.matches("has_data_lane(").count(), 1, "`lanes` is decided in one place");
    assert!(body.contains("let lanes = has_data_lane(primary);"));
    // The data lane is a stream per L2 stream (`DataStreams`): a reader for
    // each, only on a link that has a data lane.
    assert!(body.contains("if !lanes {\n                return;\n            }\n            while let Ok(recv) = conn.accept_uni()"),
        "the data lane is read only on a link that has one");
    let hs = tunlion_source_scan::production(&tunlion_source_scan::source!("handshake.rs"));
    assert!(hs.contains("server_config_with_alpn(&[ALPN])") && hs.contains("client_config_with_alpn(&[ALPN])"),
        "a direct listener and dialer name the one ALPN");
    assert!(hs.contains("server_config_with_alpn(&[ALPN, PAIR_ALPN])"), "the LAN listener adds only the pairing carrier");
}

/// Data sent on a primary link arrives at the peer's transport as chunks,
/// whole and in order, whichever lane carried them.
#[tokio::test]
async fn data_on_a_primary_link_reaches_the_peers_reader() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, true, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, true, None);
        for i in 0..3u64 {
            ours.send_frame(0x8000_0001, i, &[i as u8; 1000]).await.expect("data frame");
        }
        let mut got = Vec::new();
        while got.len() < 3 {
            match rx_a.recv().await.expect("the peer's reader is gone") {
                crate::net::Ev::Sourced { inner, .. } => {
                    if let crate::net::Ev::Chunk(_, sid, Some(off), bytes) = *inner {
                        got.push((sid, off, bytes.len()));
                    }
                }
                _ => {}
            }
        }
        assert_eq!(got, vec![(0x8000_0001, 0, 1000), (0x8000_0001, 1, 1000), (0x8000_0001, 2, 1000)]);
    })
    .await
    .expect("the data never reached the peer's reader");
}

/// A control frame that ends a stream never overtakes that stream's data:
/// the peer drops a closed stream's pipe, so data arriving after its close is
/// lost. (Slow-link gate, 64 kbit/s, data on its own lane: exec output
/// crossed the path but none reached the caller, as the `exec-close` and the
/// streams' `l2-close` arrived first.)
#[tokio::test]
async fn a_streams_close_arrives_after_its_data() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, true, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, true, None);
        let chunk = vec![7u8; 1024 * 1024];
        for i in 0..8u64 {
            ours.send_frame(0x8000_0001, i, &chunk).await.expect("data frame");
        }
        ours.send_control(&serde_json::json!({"type": "l2-close", "sid": 0x8000_0001u32})).await.expect("close");
        let mut chunks = 0;
        loop {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            match *inner {
                crate::net::Ev::Chunk(..) => chunks += 1,
                crate::net::Ev::Control(_, v) if v["type"] == "l2-close" => {
                    assert_eq!(chunks, 8, "the close arrived before its stream's data");
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the stream's data or close never arrived");
}

/// The data path's own bound. `send_frame`'s production path wrote under
/// the shared send lock with no timeout, so a peer that stops reading
/// parked it forever (and every write queued behind the lock with it). It
/// must now give up within the stall budget, mark the link dead and close
/// it, exactly like `write_control`.
#[tokio::test]
async fn a_peer_that_stops_reading_cannot_park_send_frame() {
    TEST_STALL_MS.with(|c| c.set(1000));
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        let ((conn_d, send_d, recv_d), (_conn_a, _send_a, _recv_a)) = connected_pair().await;
        // The peer side never reads `_recv_a`: alive, connected, not draining.
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, true, None);
        let chunk = vec![7u8; 60 * 1024];
        let mut stalled = None;
        for i in 0..2000u64 {
            let t0 = crate::clock::Instant::now();
            if ours.send_frame(0x8000_0001, i, &chunk).await.is_err() {
                stalled = Some(t0.elapsed());
                break;
            }
        }
        let took = stalled.expect("send_frame to a peer that stopped reading must eventually fail");
        assert!(
            took < std::time::Duration::from_secs(5),
            "the parked send_frame must give up within its 1 s bound, took {took:?}"
        );
        assert!(ours.is_dead(), "a link whose data write stalled must be marked dead");
        assert!(
            ours.send_frame(0x8000_0001, 0, &chunk).await.is_err(),
            "a later send_frame on the stalled link must fail at once, not park"
        );
    })
    .await
    .expect("send_frame to a peer that stopped reading HUNG (unbounded data write)");
    TEST_STALL_MS.with(|c| c.set(0));
}

/// The bound is on PROGRESS, not on the whole frame. A receiver that reads
/// slowly but continuously must keep the link however long each frame
/// takes: the whole-frame bound turned a slow link into a throughput floor
/// and killed it (the Android emulator transfer failure). The reader drains
/// in bursts larger than quinn's stream window-update step (1/8 of the
/// 16 MiB window), pausing well inside the stall budget between bursts, so
/// every write makes progress within the budget while each 16 MiB frame
/// takes clearly longer than it.
#[tokio::test]
async fn a_slow_but_progressing_reader_keeps_the_link() {
    const BUDGET_MS: u64 = 1000;
    const FRAMES: u64 = 3;
    const FRAME: usize = 16 * 1024 * 1024;
    const BURST: usize = 2 * 1024 * 1024 + 512 * 1024;
    const PAUSE_MS: u64 = 300;
    const SID: u32 = 0x8000_0001;
    TEST_STALL_MS.with(|c| c.set(BUDGET_MS));
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let ((conn_d, send_d, recv_d), (conn_a, _send_a, _recv_a)) = connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, true, None);
        let total = FRAMES as usize * (5 + 4 + 8 + FRAME);
        let reader = tokio::spawn(async move {
            // Data rides the link's data lane (`frame_lane`).
            let mut recv = conn_a.accept_uni().await.expect("the data lane");
            let mut got: Vec<u8> = Vec::with_capacity(total);
            let mut burst = 0usize;
            let mut buf = vec![0u8; 256 * 1024];
            while got.len() < total {
                let want = (total - got.len()).min(buf.len());
                match recv.read(&mut buf[..want]).await {
                    Ok(Some(n)) => {
                        got.extend_from_slice(&buf[..n]);
                        burst += n;
                    }
                    Ok(None) => break,
                    Err(e) => panic!("slow reader: read failed: {e}"),
                }
                if burst >= BURST {
                    burst = 0;
                    tokio::time::sleep(std::time::Duration::from_millis(PAUSE_MS)).await;
                }
            }
            got
        });
        let pattern: Vec<u8> = (0..251u32).map(|b| b as u8).collect();
        let mut expected: Vec<u8> = Vec::with_capacity(total);
        let mut slowest = std::time::Duration::ZERO;
        for i in 0..FRAMES {
            let mut payload: Vec<u8> = Vec::with_capacity(FRAME + pattern.len());
            payload.extend_from_slice(&pattern[i as usize..]);
            while payload.len() < FRAME {
                payload.extend_from_slice(&pattern);
            }
            payload.truncate(FRAME);
            let offset = i * FRAME as u64;
            expected.push(KIND_DATA);
            expected.extend_from_slice(&((4 + 8 + FRAME) as u32).to_be_bytes());
            expected.extend_from_slice(&SID.to_be_bytes());
            expected.extend_from_slice(&offset.to_be_bytes());
            expected.extend_from_slice(&payload);
            let t0 = crate::clock::Instant::now();
            if let Err(e) = ours.send_frame(SID, offset, &payload).await {
                panic!("send_frame {i} to a slow but draining reader failed: {e}");
            }
            slowest = slowest.max(t0.elapsed());
            assert!(!ours.is_dead(), "a slow but draining reader must not kill the link (frame {i})");
        }
        assert!(
            slowest > std::time::Duration::from_millis(BUDGET_MS),
            "the test must make a whole frame outlast the {BUDGET_MS} ms stall budget \
             (else it proves nothing), slowest frame took {slowest:?}"
        );
        let got = tokio::time::timeout(std::time::Duration::from_secs(30), reader)
            .await
            .expect("the slow reader must finish draining")
            .expect("reader task");
        assert_eq!(got.len(), expected.len(), "every byte sent must arrive");
        assert!(got == expected, "the bytes must arrive intact and in order");
        assert!(!ours.is_dead(), "the link must still be alive after the transfer");
    })
    .await
    .expect("a transfer to a slow but draining reader HUNG");
    TEST_STALL_MS.with(|c| c.set(0));
}

/// Waiting on the shared send lock has its own bound, and running out of it
/// is contention, not a dead peer: every holder is progress-bounded and
/// closes the link itself if it stalls. So a write that cannot get the lock
/// in time fails on its own, and the link (and whoever holds the lock) is
/// kept.
#[tokio::test]
async fn a_contended_send_lock_fails_the_write_but_keeps_the_link() {
    TEST_STALL_MS.with(|c| c.set(200));
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (_conn_a, _send_a, _recv_a)) = connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, true, None);
        let dt = ours
            .as_any()
            .downcast_ref::<DirectTransport>()
            .expect("make_transport builds a DirectTransport");
        let data_bound = send_lock_budget(KIND_DATA);
        let control_bound = send_lock_budget(KIND_CONTROL);
        // Another writer holds each lane's lock for longer than either bound
        // (data rides its own lane on a primary link, `frame_lane`: the
        // stream of the sid written below, `DataStreams`).
        let held_data = dt.data_stream(0x8000_0001).await.expect("data lane").lock_owned().await;
        let held = dt.send.lock().await;
        let t0 = crate::clock::Instant::now();
        let r = ours.send_frame(0x8000_0001, 0, b"queued").await;
        let took = t0.elapsed();
        assert!(r.is_err(), "a data write that cannot get the send lock in time must fail");
        assert!(
            took >= data_bound / 2 && took < data_bound + std::time::Duration::from_secs(3),
            "the data write must give up at its lock bound ({data_bound:?}), took {took:?}"
        );
        assert!(!ours.is_dead(), "lock contention must not mark the link dead");
        let t0 = crate::clock::Instant::now();
        let r = ours.send_control(&serde_json::json!({"type": "liveness-pong"})).await;
        let took = t0.elapsed();
        assert!(r.is_err(), "a control write that cannot get the send lock in time must fail");
        assert!(
            took < control_bound + std::time::Duration::from_secs(3),
            "the control write must give up at its lock bound ({control_bound:?}), took {took:?}"
        );
        assert!(!ours.is_dead(), "lock contention must not mark the link dead");
        drop(held);
        drop(held_data);
        ours.send_frame(0x8000_0001, 0, b"after")
            .await
            .expect("once the lock is free the same link must carry data again");
        ours.send_control(&serde_json::json!({"type": "liveness-pong"}))
            .await
            .expect("once the lock is free the same link must carry control again");
        assert!(!ours.is_dead(), "the link must still be alive");
    })
    .await
    .expect("a write behind a held send lock HUNG");
    TEST_STALL_MS.with(|c| c.set(0));
}

/// The join hang's direct twin: the peer writes the moment its side is up,
/// so the frame is already waiting when we build our primary. The consumer
/// must see DirectReady (which attaches the transport to the link) before
/// that frame, or a handler finds `transport_of(pid)` empty and drops it.
/// The frame is made to arrive BEFORE we announce, which is exactly the
/// case the old order lost: with the reader started inside
/// `make_transport`, the Control was queued first.
#[tokio::test]
async fn direct_ready_is_queued_before_a_frame_the_peer_already_sent() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (peer_tx, _peer_rx) = tokio::sync::mpsc::unbounded_channel();
        let peer = make_transport(
            "us".to_string(), conn_d, send_d, recv_d, peer_tx, false, None, true, None,
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport_unread(
            "peer".to_string(), conn_a, send_a, recv_a, tx.clone(), true, None, true, None,
        );
        peer.send_control(&serde_json::json!({ "type": "identity-auth-key-enroll-request" }))
            .await
            .expect("peer sends its first frame");
        // Let the frame land in our stream before we announce.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            rx.try_recv().is_err(),
            "nothing may be queued before the link is announced"
        );
        let announced_source = ours.transport().source_id().expect("source id");
        ours.announce(&tx, |t| crate::net::Ev::DirectReady("peer".to_string(), t, "direct-quic"));
        let first = rx.recv().await.expect("an event");
        assert!(
            matches!(first, crate::net::Ev::DirectReady(ref p, _, _) if p == "peer"),
            "a Control from the peer was queued before its DirectReady"
        );
        let second = rx.recv().await.expect("the peer's frame");
        match second {
            crate::net::Ev::Sourced { pid, source, inner } => {
                assert_eq!(pid, "peer");
                assert_eq!(source, announced_source, "envelope source must be the originating transport");
                assert!(
                    matches!(*inner, crate::net::Ev::Control(ref p, ref v)
                        if p == "peer" && v["type"] == "identity-auth-key-enroll-request"),
                    "the buffered frame must still be delivered, after DirectReady"
                );
            }
            other => panic!("expected a Sourced Control, got {other:?}"),
        }
    })
    .await
    .expect("announce-order test did not finish within 20s (a stall must FAIL here)");
}

#[tokio::test]
async fn worker_ready_precedes_actual_sourced_chunk() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (peer_tx, _peer_rx) = tokio::sync::mpsc::unbounded_channel();
        let peer = make_transport("us".into(), conn_d, send_d, recv_d, peer_tx, false, None, false, None);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = make_transport_unread("peer".into(), conn_a, send_a, recv_a, tx.clone(), true, None, false, None);
        let source = worker.transport().source_id().unwrap();
        let primary = SourceId::next();
        peer.send_frame(42, 17, b"payload").await.unwrap();
        announce_workers(vec![worker], &tx, "peer".into(), primary);
        assert!(matches!(rx.recv().await, Some(crate::net::Ev::DirectWorkersReady(ref pid, ref workers, s))
            if pid == "peer" && s == primary && workers[0].source_id() == Some(source)));
        match rx.recv().await.unwrap() {
            crate::net::Ev::Sourced { pid, source: seen, inner } => {
                assert_eq!(pid, "peer");
                assert_eq!(seen, source);
                assert!(matches!(*inner, crate::net::Ev::Chunk(ref p, 42, Some(17), ref data)
                    if p == "peer" && data.as_ref() == b"payload"));
            }
            other => panic!("expected sourced chunk from actual worker reader, got {other:?}"),
        }
    }).await.expect("worker reader test timed out");
}

/// Dropping an unannounced link must still start its reader: a link that
/// never reads would be a silent hang of its own.
#[tokio::test]
async fn an_unannounced_link_still_reads_when_dropped() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (peer_tx, _peer_rx) = tokio::sync::mpsc::unbounded_channel();
        let peer = make_transport(
            "us".to_string(), conn_d, send_d, recv_d, peer_tx, false, None, true, None,
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport_unread(
            "peer".to_string(), conn_a, send_a, recv_a, tx, true, None, true, None,
        );
        let t = ours.transport().clone();
        let source = t.source_id().expect("source id");
        drop(ours);
        peer.send_control(&serde_json::json!({ "type": "ping" }))
            .await
            .expect("peer sends");
        let ev = rx.recv().await.expect("the reader runs after a drop");
        match ev {
            crate::net::Ev::Sourced { pid, source: seen, inner } => {
                assert_eq!(pid, "peer");
                assert_eq!(seen, source, "the dropped link's reader must keep its source");
                assert!(matches!(*inner, crate::net::Ev::Control(ref p, _) if p == "peer"));
            }
            other => panic!("expected a Sourced Control, got {other:?}"),
        }
        drop(t);
    })
    .await
    .expect("drop test did not finish within 20s (a stall must FAIL here)");
}

/// #312 T2: a PRIMARY link whose peer ends its send half must report DEAD
/// within a stated bound, so the reaper re-establishes it instead of writing
/// into a link that can never answer. Before the fix this stayed alive for
/// the life of the process -- the one-way link: writes succeed (the comment
/// at the EOF arm is why `dead` was deliberately left false), nothing is ever
/// received again, and no health check notices.
#[tokio::test]
async fn primary_link_reports_dead_when_the_peer_ends_its_send_half() {
    // EVERY await in a socket-touching test is bounded. The first version of
    // this pair bounded the handshake but not the body, and the worker arm
    // then hung the linux job to its 25-minute timeout while printing no
    // failing test name -- a hang is worse than a failure because it names
    // nothing and reports as infrastructure.
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (_conn_a, mut send_a, _recv_a)) =
            connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let primary = make_transport(
            "peer".to_string(),
            conn_d,
            send_d,
            recv_d,
            tx,
            true,
            None,
            true, // PRIMARY: its inbound path is the link's inbound path
            None,
        );
        assert!(!primary.is_dead(), "a fresh link is alive");
        // The peer cleanly ends its send half, exactly as a dropped or
        // one-shot sender does.
        let _ = send_a.finish();
        assert!(
            within(|| primary.is_dead(), 2_000).await,
            "a primary link must report dead once the peer can no longer send to it"
        );
    })
    .await
    .expect("primary-link test did not finish within 20s (a stall must FAIL here)");
}

/// #312 T2, the other arm: the SAME event on a one-shot WORKER stream must
/// NOT kill the transport. Workers end this way as a matter of course (the
/// final file chunk), and their write half is still owed a delivery-ack.
#[tokio::test]
async fn worker_stream_is_not_killed_by_its_peers_send_half_ending() {
    // Deliberately the SAME pair and the same event as the test above, with
    // `primary=false`: that is what makes the two an A/B rather than two
    // unrelated tests. The first version opened a second bi stream for the
    // worker and awaited `open_bi`/`accept_bi` in sequence, which hung on a
    // runner -- and an extra stream was never needed, because a worker is
    // defined by the FLAG, not by how its stream was obtained.
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (_conn_a, mut send_a, _recv_a)) =
            connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = make_transport(
            "peer".to_string(),
            conn_d,
            send_d,
            recv_d,
            tx,
            false,
            None,
            false, // WORKER: ending a one-shot stream is normal
            None,
        );
        let _ = send_a.finish();
        // Give the reader time to see the EOF, then require it NOT to be
        // death: the worker still owes its delivery-ack write half.
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        assert!(
            !worker.is_dead(),
            "a worker stream ending must not be reported as link death"
        );
    })
    .await
    .expect("worker-arm test did not finish within 20s (a stall must FAIL here)");
}

#[test]
fn auth_tags_directional_and_secret_bound() {
    let k1 = transport_key("right");
    let k2 = transport_key("wrong");
    let km = [7u8; 32];
    let dialer = auth_tag(&k1, &km, "dialer");
    let acceptor = auth_tag(&k1, &km, "acceptor");
    assert_ne!(dialer, acceptor, "direction-tagged tags differ");
    // Wrong secret -> wrong tag (the negative-auth property).
    assert_ne!(auth_tag(&k2, &km, "dialer"), dialer);
}

/// Finding 83e2d5588e: the preferred-direction grace capped the whole race
/// at a quarter of the budget, so a connection that took longer than that
/// to authenticate was never taken.
#[tokio::test]
async fn a_slow_handshake_still_wins_the_race() {
    use futures_util::stream::FuturesUnordered;
    type Fut = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(u32, bool)>> + Send>>;
    let after = |ms: u64, id: u32, preferred: bool| -> Fut {
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            Ok((id, preferred))
        })
    };
    let grace = |_: &(u32, bool)| std::time::Duration::from_millis(50);
    let bound = std::time::Duration::from_secs(5);
    // One connection, arriving well past the grace: it is the winner.
    let mut set: FuturesUnordered<Fut> = vec![after(200, 1, false)].into_iter().collect();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, std::time::Duration::from_secs(2), &AtomicBool::new(false), &AtomicU8::new(u8::MAX), std::time::Duration::from_secs(2))).await;
    assert_eq!(got.expect("race bounded").map(|w| w.0), Some(1), "a slow sole connection was dropped");
    // A preferred one inside the grace after a non-preferred one beats it.
    let mut set: FuturesUnordered<Fut> =
        vec![after(10, 1, false), after(40, 2, true)].into_iter().collect();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, std::time::Duration::from_secs(2), &AtomicBool::new(false), &AtomicU8::new(u8::MAX), std::time::Duration::from_secs(2))).await;
    assert_eq!(got.expect("race bounded").map(|w| w.0), Some(2));
    // Past the grace, the non-preferred one held is taken; the race does
    // not wait for a preferred one that is still far off.
    let mut set: FuturesUnordered<Fut> =
        vec![after(10, 1, false), after(3_000, 2, true)].into_iter().collect();
    let t0 = std::time::Instant::now();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, std::time::Duration::from_secs(2), &AtomicBool::new(false), &AtomicU8::new(u8::MAX), std::time::Duration::from_secs(2))).await;
    assert_eq!(got.expect("race bounded").map(|w| w.0), Some(1));
    assert!(t0.elapsed() < std::time::Duration::from_millis(1_500), "waited past the grace");
    // Nothing at all within the budget: no direct path.
    let mut set: FuturesUnordered<Fut> = vec![after(3_000, 1, true)].into_iter().collect();
    let t0 = std::time::Instant::now();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, std::time::Duration::from_millis(100), &AtomicBool::new(false), &AtomicU8::new(u8::MAX), std::time::Duration::from_millis(100))).await;
    assert!(got.expect("race bounded").is_none() && t0.elapsed() < std::time::Duration::from_millis(1_500));
    // A connection held when the budget runs out is kept, not dropped.
    let mut set: FuturesUnordered<Fut> =
        vec![after(80, 1, false), after(3_000, 2, true)].into_iter().collect();
    let long = |_: &(u32, bool)| std::time::Duration::from_secs(2);
    let t0 = std::time::Instant::now();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), long, std::time::Duration::from_millis(300), &AtomicBool::new(false), &AtomicU8::new(u8::MAX), std::time::Duration::from_millis(300))).await;
    assert_eq!(got.expect("race bounded").map(|w| w.0), Some(1));
    assert!(t0.elapsed() < std::time::Duration::from_millis(1_500), "the grace ran past the budget");
    // Only errors: nothing, once the set is exhausted.
    let mut set: FuturesUnordered<Fut> =
        vec![Box::pin(async { Err(anyhow!("unreachable")) }) as Fut].into_iter().collect();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, std::time::Duration::from_secs(2), &AtomicBool::new(false), &AtomicU8::new(u8::MAX), std::time::Duration::from_secs(2))).await;
    assert!(got.expect("race bounded").is_none());
}

/// Cold sends on send-slow-lossy-link (800 ms RTT, 20 % loss each way):
/// the handshake completed inside the budget, the authentication a moment
/// after it, and the race had already given up. A path that answered runs
/// to the answered budget; one that never answered still ends at the base
/// budget.
#[tokio::test]
async fn a_race_on_a_path_that_answered_waits_for_its_authentication() {
    use futures_util::stream::FuturesUnordered;
    type Fut = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(u32, bool)>> + Send>>;
    let ms = std::time::Duration::from_millis;
    let grace = |_: &(u32, bool)| ms(50);
    let bound = std::time::Duration::from_secs(5);
    let auth_after = |answered: Arc<AtomicBool>, hs: u64, auth: u64| -> Fut {
        Box::pin(async move {
            tokio::time::sleep(ms(hs)).await;
            answered.store(true, Ordering::Relaxed);
            tokio::time::sleep(ms(auth)).await;
            Ok((1, true))
        })
    };
    // Handshake at 100 ms, authenticated at 500 ms, base budget 300 ms.
    let answered = Arc::new(AtomicBool::new(false));
    let mut set: FuturesUnordered<Fut> =
        vec![auth_after(answered.clone(), 100, 400)].into_iter().collect();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, ms(300), &answered, &AtomicU8::new(u8::MAX), ms(2_000))).await;
    assert_eq!(got.expect("race bounded").map(|w| w.0), Some(1), "an answered path was given up");
    // Never answered: ends at the base budget, not the answered one.
    let answered = Arc::new(AtomicBool::new(false));
    let never: Fut = Box::pin(async {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        Ok((1, true))
    });
    let mut set: FuturesUnordered<Fut> = vec![never].into_iter().collect();
    let t0 = std::time::Instant::now();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, ms(300), &answered, &AtomicU8::new(u8::MAX), ms(2_000))).await;
    assert!(got.expect("race bounded").is_none());
    assert!(t0.elapsed() < ms(1_000), "a path that never answered waited for the answered budget");
    // Answered but the authentication never completes: still bounded.
    let answered = Arc::new(AtomicBool::new(false));
    let mut set: FuturesUnordered<Fut> =
        vec![auth_after(answered.clone(), 50, 60_000)].into_iter().collect();
    let t0 = std::time::Instant::now();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, ms(300), &answered, &AtomicU8::new(u8::MAX), ms(800))).await;
    assert!(got.expect("race bounded").is_none());
    assert!(t0.elapsed() < ms(1_500), "the answered budget did not bound the race");
}

/// The two ends must take the same connection. Holding the non-preferred
/// one past its grace while the preferred one's handshake had completed,
/// the race took the held one and dropped the one the other end took:
/// "connection lost" with zero frames at both ends. A preferred connection
/// whose handshake completed is waited for; one that never answered is
/// not.
#[tokio::test]
async fn a_preferred_connection_that_answered_is_waited_for() {
    use futures_util::stream::FuturesUnordered;
    type Fut = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(u32, bool)>> + Send>>;
    let ms = std::time::Duration::from_millis;
    let grace = |_: &(u32, bool)| ms(50);
    let bound = std::time::Duration::from_secs(5);
    let held: Fut = Box::pin(async move {
        tokio::time::sleep(ms(10)).await;
        Ok((1, false))
    });
    let pref = Arc::new(AtomicU8::new(u8::MAX));
    let p = pref.clone();
    let preferred: Fut = Box::pin(async move {
        tokio::time::sleep(ms(30)).await;
        p.store(0, Ordering::Relaxed); // its handshake completed
        tokio::time::sleep(ms(400)).await; // the authentication is slow
        Ok((2, true))
    });
    let any = AtomicBool::new(true);
    let mut set: FuturesUnordered<Fut> = vec![held, preferred].into_iter().collect();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, ms(300), &any, &pref, ms(2_000))).await;
    assert_eq!(got.expect("race bounded").map(|w| w.0), Some(2), "the answered preferred connection was dropped");
    // The preferred one never answered: the held one at its grace.
    let held: Fut = Box::pin(async move {
        tokio::time::sleep(ms(10)).await;
        Ok((1, false))
    });
    let silent: Fut = Box::pin(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        Ok((2, true))
    });
    let mut set: FuturesUnordered<Fut> = vec![held, silent].into_iter().collect();
    let t0 = std::time::Instant::now();
    let got = tokio::time::timeout(bound, pick_preferred(&mut set, |w| u8::from(!w.1), grace, ms(300), &any, &AtomicU8::new(u8::MAX), ms(2_000))).await;
    assert_eq!(got.expect("race bounded").map(|w| w.0), Some(1));
    assert!(t0.elapsed() < ms(250), "waited for a preferred connection that never answered");
}

#[test]
fn the_preferred_grace_covers_a_slow_path() {
    let ms = std::time::Duration::from_millis;
    assert_eq!(preferred_grace(ms(1)), DIRECT_BUDGET / 4);
    assert_eq!(preferred_grace(ms(800)), ms(3_200));
    assert!(preferred_grace(ms(800)) < DIRECT_BUDGET);
}

/// The relay races beside rung 1 (design 4.4): a direct connection beats a
/// relayed one held inside its grace, in either direction; a relayed one is
/// taken at its grace when no direct one came; and a direct one whose
/// handshake completed is waited for past that grace, so both ends take it.
#[tokio::test]
async fn a_relayed_connection_yields_to_a_direct_one() {
    use futures_util::stream::FuturesUnordered;
    // (id, path, preferred direction)
    type W = (u32, RacePath, bool);
    type Fut = std::pin::Pin<Box<dyn std::future::Future<Output = Result<W>> + Send>>;
    let ms = std::time::Duration::from_millis;
    let after = |t: u64, w: W| -> Fut {
        Box::pin(async move {
            tokio::time::sleep(ms(t)).await;
            Ok(w)
        })
    };
    let rank = |w: &W| race_rank(w.1, w.2);
    let grace = |w: &W| if w.1.relayed() { ms(200) } else { ms(50) };
    let bound = std::time::Duration::from_secs(5);
    let pick = |set: FuturesUnordered<Fut>, best: Arc<AtomicU8>| async move {
        let mut set = set;
        tokio::time::timeout(bound, pick_preferred(&mut set, rank, grace, ms(1_000), &AtomicBool::new(true), &best, ms(3_000)))
            .await
            .expect("race bounded")
            .map(|w| w.0)
    };
    // A non-preferred direct connection inside the relay's grace wins over
    // the preferred relayed one held first.
    let set = vec![after(10, (1, RacePath::Relay, true)), after(60, (2, RacePath::Direct, false))].into_iter().collect();
    assert_eq!(pick(set, Arc::new(AtomicU8::new(u8::MAX))).await, Some(2));
    // No direct connection: the relayed one at its grace, not the budget.
    let set = vec![after(10, (1, RacePath::Relay, false)), after(60_000, (2, RacePath::Direct, true))].into_iter().collect();
    let t0 = std::time::Instant::now();
    assert_eq!(pick(set, Arc::new(AtomicU8::new(u8::MAX))).await, Some(1));
    assert!(t0.elapsed() < ms(800), "the relayed connection waited for the budget");
    // Of two relayed connections the preferred direction wins.
    let set = vec![after(10, (1, RacePath::Relay, false)), after(40, (2, RacePath::Relay, true))].into_iter().collect();
    assert_eq!(pick(set, Arc::new(AtomicU8::new(u8::MAX))).await, Some(2));
    // A direct connection whose handshake completed is waited for past the
    // relay's grace (its authentication is slow).
    let best = Arc::new(AtomicU8::new(u8::MAX));
    let b = best.clone();
    let direct: Fut = Box::pin(async move {
        tokio::time::sleep(ms(30)).await;
        b.fetch_min(race_rank(RacePath::Direct, false), Ordering::Relaxed);
        tokio::time::sleep(ms(600)).await;
        Ok((2, RacePath::Direct, false))
    });
    let set = vec![after(10, (1, RacePath::Relay, true)), direct].into_iter().collect();
    assert_eq!(pick(set, best).await, Some(2), "an answered direct connection was dropped for a relayed one");
}

/// Both ends rank every connection the same, and every direct connection
/// above every relayed one.
#[test]
fn race_rank_puts_every_direct_connection_above_every_relayed_one() {
    for d in [true, false] {
        for r in [true, false] {
            assert!(race_rank(RacePath::Direct, d) < race_rank(RacePath::Relay, r));
        }
        assert!(race_rank(RacePath::Direct, true) < race_rank(RacePath::Direct, false));
    }
    for d in [true, false] {
        for r in [true, false] {
            assert!(race_rank(RacePath::Direct, d) < race_rank(RacePath::Punched, r));
            assert!(race_rank(RacePath::Punched, d) < race_rank(RacePath::Relay, r), "a punched path is direct");
        }
    }
    assert_eq!(race_rank(RacePath::Direct, true), 0, "the one connection taken at once");
    let ms = std::time::Duration::from_millis;
    assert_eq!(hold_grace(RacePath::Relay, ms(1)), RELAY_GRACE);
    assert_eq!(hold_grace(RacePath::Relay, ms(400)), ms(1_600));
    assert_eq!(hold_grace(RacePath::Direct, ms(1)), preferred_grace(ms(1)));
}

#[test]
fn preferred_connection_matches_on_both_ends() {
    assert!(preferred_connection(true, false));
    assert!(!preferred_connection(true, true));
    assert!(!preferred_connection(false, false));
    assert!(preferred_connection(false, true));
}

/// #237 regression: once a peer has observed our address, `gather_candidates`
/// advertises THAT and does not consult the `/api/whoami` cache (which
/// `warm_public_ip` pre-warms at daemon start with a server assertion). The
/// server is unreachable here, so if whoami WERE consulted it would return
/// None and no public candidate would exist; the observed address being
/// present proves whoami was bypassed. The carried `adopted_server_public`
/// must be None (a peer-observed address is NOT server-asserted), so the
/// relay fallback would not name anything for a connection adopted this way.
/// #237: the fallback may name a peer's claimed server-asserted address only
/// when that EXACT address was dialed. `dials_claimed` is the two-value
/// comparison at the dial site: parse-normalized equality (so a merely
/// cosmetic difference in the label cannot defeat the claim), and false for
/// everything that does not prove a dial of the claim - a claim that does
/// not parse surfaces as `None` and can never match, a candidate that does
/// not parse is skipped by the dial loop, and an address that merely looks
/// close is not the dialed one.
#[test]
fn claimed_means_dialed_exactly() {
    let claimed = Some("8.8.8.8:53".parse::<SocketAddr>().unwrap());
    assert!(dials_claimed(claimed, "8.8.8.8:53"));
    assert!(dials_claimed(claimed, "8.8.8.8:0053"), "cosmetic port formatting must match");
    assert!(!dials_claimed(claimed, "8.8.8.9:53"), "a look-alike address is not the dialed one");
    assert!(!dials_claimed(None, "8.8.8.8:53"), "an absent/unparseable claim is never a dialed claim");
    assert!(
        !dials_claimed(claimed, "8.8.8.8:notaport"),
        "an unparseable candidate is skipped by the dial loop, never a dial of the claim"
    );
}
/// #237 regression: once a peer has observed our address, `gather_candidates`
/// advertises THAT and does not consult the `/api/whoami` cache (which
/// `warm_public_ip` pre-warms at daemon start with a server assertion). The
/// server is unreachable here, so if whoami WERE consulted it would return
/// None and no public candidate would exist; the observed address being
/// present proves whoami was bypassed. The carried `adopted_server_public`
/// must be None (a peer-observed address is NOT server-asserted), so the
/// relay fallback would not name anything for a connection adopted this way.
#[test]
fn peer_observed_address_supersedes_whoami() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let context = crate::TransportContext::default();
        record_observed_ip(&context, "192.0.2.55".parse().unwrap()).await;
        let (cands, adopted) = gather_candidates(&context, "http://127.0.0.1:1", 4242).await;
        assert!(
            cands.iter().any(|c| c.starts_with("192.0.2.55:4242")),
            "the peer-observed address must be advertised and whoami bypassed, got: {cands:?}"
        );
        assert!(
            adopted.is_none(),
            "a peer-observed address must not be reported as server-asserted, got: {adopted:?}"
        );
    });
}

/// A quinn client config as a build without the hybrid group makes it: ring's
/// default groups (X25519, P-256, P-384) and protocol versions.
fn classical_client_config() -> quinn::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(handshake::AcceptAnyCert(provider)))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap()))
}

/// A quinn server config as a build without the hybrid group makes it.
fn classical_server_config() -> quinn::ServerConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ck = rcgen::generate_simple_self_signed(vec!["filament-direct".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der());
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(ck.cert.der().clone())], key.into())
        .unwrap();
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(crypto).unwrap()))
}

/// Dial `server` from a fresh endpoint with `client`, both ends driven, bounded.
async fn dial_once(
    server: quinn::ServerConfig,
    client: quinn::ClientConfig,
) -> (Result<quinn::Connection, quinn::ConnectionError>, Result<quinn::Connection, quinn::ConnectionError>) {
    let acc = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).expect("acceptor");
    let addr = acc.local_addr().unwrap();
    let dial = Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("dialer");
    let run = async {
        tokio::join!(
            async { dial.connect_with(client, addr, "filament-direct").expect("connect").await },
            async { acc.accept().await.expect("accept").await },
        )
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), run)
        .await
        .expect("dial_once: the handshake neither completed nor failed within 20s")
}

#[tokio::test]
async fn direct_links_negotiate_the_hybrid_group() {
    let (d, a) = dial_once(server_config().unwrap(), client_config().unwrap()).await;
    let (d, a) = (d.expect("dialer handshake"), a.expect("acceptor handshake"));
    assert_eq!(negotiated_group(&d), Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(negotiated_group(&a), Some(rustls::NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn the_pairing_carrier_negotiates_the_hybrid_group() {
    let (d, a) = dial_once(server_config_lan().unwrap(), pair_client_config().unwrap()).await;
    let (d, a) = (d.expect("dialer handshake"), a.expect("acceptor handshake"));
    assert_eq!(negotiated_group(&d), Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(negotiated_group(&a), Some(rustls::NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn a_classical_dialer_is_refused() {
    let (d, a) = dial_once(server_config().unwrap(), classical_client_config()).await;
    let a = a.expect_err("the acceptor must refuse an X25519-only dialer");
    let d = d.expect_err("the dialer sees the refusal");
    assert!(kx_refusal(&a), "{a:?}");
    assert!(kx_refusal(&d), "{d:?}");
    let said = handshake_error(a, "accept handshake").to_string();
    assert!(said.contains("DIRECT-KX-REFUSED") && said.contains("X25519MLKEM768"), "{said}");
}

#[tokio::test]
async fn a_classical_acceptor_is_refused() {
    let (d, a) = dial_once(classical_server_config(), client_config().unwrap()).await;
    let d = d.expect_err("a hybrid-only dialer cannot complete with an X25519-only acceptor");
    assert!(kx_refusal(&d), "{d:?}");
    assert!(kx_refusal(&a.expect_err("the acceptor fails too")));
}

/// The refusal check names only the handshake-failure close, not every close.
#[test]
fn kx_refusal_is_only_the_handshake_failure() {
    let other = quinn::ConnectionError::TimedOut;
    assert!(!kx_refusal(&other));
    let closed = |code: u8| {
        quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::crypto(code),
            frame_type: None,
            reason: bytes::Bytes::new(),
        })
    };
    assert!(kx_refusal(&closed(40)));
    assert!(!kx_refusal(&closed(120)), "no_application_protocol is not a key exchange refusal");
    assert!(version_refusal(&closed(120)), "no_application_protocol is a version refusal");
    assert!(!version_refusal(&closed(40)) && !version_refusal(&other));
}

/// A direct link carries a full-size overlay packet (1280 bytes, the TUN MTU)
/// from the moment its handshake completes, not only once path MTU discovery
/// has raised it: until then every full-size packet was dropped. Read at
/// handshake completion, before any further round trip lets discovery run.
#[tokio::test]
async fn a_direct_link_carries_a_full_size_overlay_packet_from_the_start() {
    let (dial_ep, _) = bind_endpoint().expect("dialer endpoint");
    let (acc_ep, acc_port) = bind_endpoint().expect("acceptor endpoint");
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], acc_port));
    let dialing = dial_ep.connect(addr, "filament-direct").expect("connect");
    let ((dialer, dial_max), (acceptor, acc_max)) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::join!(
            async {
                let c = dialing.await.expect("dial handshake");
                let m = c.max_datagram_size();
                (c, m)
            },
            async {
                let c = acc_ep.accept().await.expect("accept").await.expect("handshake");
                let m = c.max_datagram_size();
                (c, m)
            },
        )
    })
    .await
    .expect("handshake within 20 s");
    for (end, max) in [("dialer", dial_max), ("acceptor", acc_max)] {
        let max = max.expect("datagrams negotiated");
        assert!(max >= 1280, "{end}: the link starts at {max}-byte datagrams, under the 1280-byte TUN MTU");
    }
    let mut packet = vec![0u8; 1280];
    packet[0] = 0x60;
    dialer.send_datagram(packet.clone().into()).expect("a full-size packet is accepted");
    let got = tokio::time::timeout(std::time::Duration::from_secs(2), acceptor.read_datagram())
        .await
        .expect("the full-size packet did not arrive")
        .expect("receive lane closed");
    assert_eq!(&got[..], &packet[..]);
}

/// A NAT in front of one end, in user space: the outside world sees that end
/// at the NAT's outside socket, and `rebind` swaps the outside socket for a
/// fresh one, so the end's address and port change under its connections
/// exactly as a NAT rebind (or a new address leaving through SNAT) changes
/// them. The old outside socket is closed: nothing sent to it arrives.
struct UserNat {
    inner: SocketAddr,
    inside: Arc<tokio::net::UdpSocket>,
    outside: Arc<std::sync::Mutex<Arc<tokio::net::UdpSocket>>>,
    /// The far end, learned from the datagrams it sends to the outside.
    far: Arc<std::sync::Mutex<Option<SocketAddr>>>,
    outside_reader: std::sync::Mutex<tokio::task::JoinHandle<()>>,
    inside_reader: tokio::task::JoinHandle<()>,
}

impl UserNat {
    async fn start(inner_port: u16) -> Self {
        let inner = SocketAddr::from(([127, 0, 0, 1], inner_port));
        let inside = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("nat inside"));
        let first = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("nat outside"));
        let outside = Arc::new(std::sync::Mutex::new(first.clone()));
        let far = Arc::new(std::sync::Mutex::new(None));
        let outside_reader = std::sync::Mutex::new(Self::read_outside(first, inside.clone(), inner, far.clone()));
        let inside_reader = {
            let (inside, outside, far) = (inside.clone(), outside.clone(), far.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, _)) = inside.recv_from(&mut buf).await {
                    let to = *far.lock().unwrap();
                    let out = outside.lock().unwrap().clone();
                    if let Some(to) = to {
                        let _ = out.send_to(&buf[..n], to).await;
                    }
                }
            })
        };
        Self { inner, inside, outside, far, outside_reader, inside_reader }
    }

    fn read_outside(
        sock: Arc<tokio::net::UdpSocket>,
        inside: Arc<tokio::net::UdpSocket>,
        inner: SocketAddr,
        far: Arc<std::sync::Mutex<Option<SocketAddr>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                *far.lock().unwrap() = Some(from);
                let _ = inside.send_to(&buf[..n], inner).await;
            }
        })
    }

    fn outside_addr(&self) -> SocketAddr {
        self.outside.lock().unwrap().local_addr().expect("outside addr")
    }

    /// The inside end now leaves from a new address and port; the old
    /// outside socket closes, so what is still sent to it is lost.
    async fn rebind(&self) {
        let fresh = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("nat new outside"));
        let reader = Self::read_outside(fresh.clone(), self.inside.clone(), self.inner, self.far.clone());
        let old_reader = std::mem::replace(&mut *self.outside_reader.lock().unwrap(), reader);
        old_reader.abort();
        let _old = std::mem::replace(&mut *self.outside.lock().unwrap(), fresh);
    }
}

impl Drop for UserNat {
    fn drop(&mut self) {
        self.outside_reader.lock().unwrap().abort();
        self.inside_reader.abort();
    }
}

/// The slow-link gate's S2 in one process: the end that accepted a direct
/// link (the QUIC server) changes address and port while a stream carries
/// data from it. The session carries on: the stream opened before the change
/// delivers after it in both directions, the connection never closes, and the
/// link names the new address once it is validated.
///
/// Before the path socket, the dialing end (the QUIC client) discarded every
/// packet from the new address (RFC 9000 lets only a client migrate) and kept
/// sending to the old one, so the link idled out and everything on it died.
#[tokio::test]
async fn a_link_survives_its_accepting_end_changing_address() {
    const STEP: std::time::Duration = std::time::Duration::from_secs(10);
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let (a_ep, _) = bind_endpoint().expect("dialer endpoint");
        let (b_ep, b_port) = bind_endpoint().expect("acceptor endpoint");
        let nat = UserNat::start(b_port).await;
        let dialing = a_ep.connect(nat.outside_addr(), "filament-direct").expect("connect");
        let (a_conn, b_conn) = tokio::join!(
            async { dialing.await.expect("dial handshake") },
            async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
        );
        let tkey = transport_key("rebind-secret");
        let (a_auth, b_auth) = tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false));
        let (a_s, a_r) = a_auth.expect("dialer auth");
        let (b_s, b_r) = b_auth.expect("acceptor auth");
        let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
        let a = make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(a_ep.clone()), true, None);
        let _b = make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(b_ep.clone()), true, None);

        // A stream opened before the change; the accepting end sends on it,
        // the bulk's direction in the gate.
        let (mut a_send, mut a_recv) = a_conn.open_bi().await.expect("open stream");
        a_send.write_all(b"hello").await.expect("write hello");
        let (mut b_send, mut b_recv) = b_conn.accept_bi().await.expect("accept stream");
        let mut hello = [0u8; 5];
        b_recv.read_exact(&mut hello).await.expect("read hello");
        let chunk = vec![7u8; 256 * 1024];
        let mut got = vec![0u8; chunk.len()];
        b_send.write_all(&chunk).await.expect("write before");
        a_recv.read_exact(&mut got).await.expect("read before");

        let before = nat.outside_addr();
        nat.rebind().await;
        let after = nat.outside_addr();
        assert_ne!(before, after, "the rebind gave the accepting end a new address");

        let (wrote, read) = tokio::join!(
            tokio::time::timeout(STEP, b_send.write_all(&chunk)),
            tokio::time::timeout(STEP, a_recv.read_exact(&mut got)),
        );
        wrote.expect("the accepting end's write after its address changed did not complete").expect("write after");
        read.expect("the stream opened before the address change delivered nothing after it").expect("read after");
        tokio::time::timeout(STEP, a_send.write_all(b"after"))
            .await
            .expect("the dialing end's write after the change did not complete")
            .expect("write after");
        let mut back = [0u8; 5];
        tokio::time::timeout(STEP, b_recv.read_exact(&mut back))
            .await
            .expect("the dialing end's bytes after the change never reached the accepting end")
            .expect("read back");
        assert_eq!(&back, b"after");
        assert!(a_conn.close_reason().is_none(), "the dialing end's connection closed: {:?}", a_conn.close_reason());
        assert!(b_conn.close_reason().is_none(), "the accepting end's connection closed: {:?}", b_conn.close_reason());
        assert!(
            within(|| a.remote_addr() == Some(after), 5_000).await,
            "the link names {:?}, not the accepting end's new address {after}",
            a.remote_addr()
        );
    })
    .await
    .expect("the rebind test did not finish within 60 s");
}

/// A UDP path with a bottleneck, in user space: what `near` sends to the
/// shaper's address goes to `far` through the bottleneck (`ShapedPath`), in
/// order; the reverse direction only takes the delay. Like the slow-link
/// gate's shaped member-to-member path. `start`: the bottleneck alone, its
/// queue unbounded (the gate's tbf queue, without its drop), no delay.
struct Shaper {
    addr: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// The path a [`Shaper`] makes. `rate`: the bottleneck's bytes per second
/// towards `far` (None: no bottleneck). `one_way`: the delay each way, like
/// the gate's netem. `queue`: the bottleneck queue's depth in time, a packet
/// arriving to a longer wait is dropped, like the gate's `tbf latency` (None:
/// unbounded).
#[derive(Clone, Copy)]
struct ShapedPath {
    rate: Option<u64>,
    one_way: std::time::Duration,
    queue: Option<std::time::Duration>,
}

impl Shaper {
    async fn start(far_port: u16, bytes_per_sec: u64) -> Self {
        Self::with(far_port, ShapedPath { rate: Some(bytes_per_sec), one_way: std::time::Duration::ZERO, queue: None }).await
    }

    async fn with(far_port: u16, path: ShapedPath) -> Self {
        let far = SocketAddr::from(([127, 0, 0, 1], far_port));
        let outside = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("shaper outside"));
        let inside = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("shaper inside"));
        let addr = outside.local_addr().expect("shaper addr");
        let near = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
        // Each direction: packets with the instant they reach the far side.
        let (fwd_tx, fwd_rx) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        let (rev_tx, rev_rx) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        let read_near = {
            let (outside, near) = (outside.clone(), near.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                // When the bottleneck finishes sending what it holds.
                let mut free_at = tokio::time::Instant::now();
                while let Ok((n, from)) = outside.recv_from(&mut buf).await {
                    *near.lock().unwrap() = Some(from);
                    let now = tokio::time::Instant::now();
                    let start = free_at.max(now);
                    if path.queue.is_some_and(|q| start - now > q) {
                        continue;
                    }
                    let tx = path
                        .rate
                        .map(|r| std::time::Duration::from_nanos(n as u64 * 1_000_000_000 / r))
                        .unwrap_or_default();
                    free_at = start + tx;
                    let _ = fwd_tx.send((free_at + path.one_way, buf[..n].to_vec()));
                }
            })
        };
        let deliver_far = {
            let inside = inside.clone();
            tokio::spawn(async move {
                let mut rx = fwd_rx;
                while let Some((at, d)) = rx.recv().await {
                    // allowance: time (the path's rate and delay are the subject)
                    tokio::time::sleep_until(at).await;
                    let _ = inside.send_to(&d, far).await;
                }
            })
        };
        let read_far = {
            let inside = inside.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, _)) = inside.recv_from(&mut buf).await {
                    let _ = rev_tx.send((tokio::time::Instant::now() + path.one_way, buf[..n].to_vec()));
                }
            })
        };
        let deliver_near = {
            let (outside, near) = (outside.clone(), near.clone());
            tokio::spawn(async move {
                let mut rx = rev_rx;
                while let Some((at, d)) = rx.recv().await {
                    // allowance: time (the path's delay is the subject)
                    tokio::time::sleep_until(at).await;
                    let to = *near.lock().unwrap();
                    if let Some(to) = to {
                        let _ = outside.send_to(&d, to).await;
                    }
                }
            })
        };
        Self { addr, tasks: vec![read_near, deliver_far, read_far, deliver_near] }
    }
}

impl Drop for Shaper {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// The slow-link gate's held shell beside a bulk exec, in one process: one
/// stream of a link queues a megabyte of data, then another stream of the
/// same link sends a few bytes (a keystroke's echo). On a 1 Mbit/s path the
/// megabyte takes eight seconds; the few bytes must not wait for it.
///
/// They did: every stream's data rode one QUIC stream (the data lane), and
/// quinn takes a megabyte into a stream's send buffer at once, so the echo
/// queued behind all of it. A shell beside a bulk exec stopped echoing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streams_few_bytes_do_not_wait_behind_another_streams_bulk() {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let (a_ep, _) = bind_endpoint().expect("sender endpoint");
        let (b_ep, b_port) = bind_endpoint().expect("receiver endpoint");
        let shaper = Shaper::start(b_port, 125_000).await;
        let dialing = a_ep.connect(shaper.addr, "filament-direct").expect("connect");
        let (a_conn, b_conn) = tokio::join!(
            async { dialing.await.expect("dial handshake") },
            async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
        );
        let tkey = transport_key("lanes-secret");
        let (a_auth, b_auth) = tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false));
        let (a_s, a_r) = a_auth.expect("sender auth");
        let (b_s, b_r) = b_auth.expect("receiver auth");
        let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
        let a = make_transport("b".into(), a_conn, a_s, a_r, a_tx, false, Some(a_ep.clone()), true, None);
        let _b = make_transport("a".into(), b_conn, b_s, b_r, b_tx, true, Some(b_ep.clone()), true, None);

        // The bulk: a megabyte on stream 1, written as fast as the link takes it.
        let chunk = vec![7u8; 16 * 1024];
        for i in 0..64u64 {
            a.send_frame(1, i * chunk.len() as u64, &chunk).await.expect("bulk frame");
        }
        // The echo, on stream 2, after the bulk is queued.
        let sent = crate::clock::Instant::now();
        a.send_frame(2, 0, b"echo").await.expect("echo frame");
        let arrived = loop {
            let ev = b_rx.recv().await.expect("receiver events");
            let ev = match ev {
                crate::net::Ev::Sourced { inner, .. } => *inner,
                other => other,
            };
            if let crate::net::Ev::Chunk(_, 2, _, data) = ev {
                assert_eq!(&data[..], b"echo");
                break sent.elapsed();
            }
        };
        assert!(
            arrived < std::time::Duration::from_secs(3),
            "stream 2's four bytes took {arrived:?}: they waited behind stream 1's megabyte (8 s at 1 Mbit/s)"
        );
    })
    .await
    .expect("the lanes test did not finish within 60 s");
}

/// A shell fed input and then hung up, over a 1 Mbit/s bottleneck: the
/// client opens a PTY session, writes 128 KiB of input on its stream (a
/// paste), and sends `pty-close` naming the session, as the CLI and the warm
/// PTY bridge send it. The acceptor acts on the close when it reads it, so
/// every input byte written before the close must have arrived by then.
///
/// The close rode the control stream, which quinn sends ahead of the data
/// streams: it arrived while most of the paste was still queued, and the
/// shell was killed with that input unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn input_written_before_a_pty_close_arrives_before_it() {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let (a_ep, _) = bind_endpoint().expect("client endpoint");
        let (b_ep, b_port) = bind_endpoint().expect("acceptor endpoint");
        let shaper = Shaper::start(b_port, 125_000).await;
        let dialing = a_ep.connect(shaper.addr, "filament-direct").expect("connect");
        let (a_conn, b_conn) = tokio::join!(
            async { dialing.await.expect("dial handshake") },
            async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
        );
        let tkey = transport_key("pty-close-secret");
        let (a_auth, b_auth) = tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false));
        let (a_s, a_r) = a_auth.expect("client auth");
        let (b_s, b_r) = b_auth.expect("acceptor auth");
        let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
        let a = make_transport("b".into(), a_conn, a_s, a_r, a_tx, false, Some(a_ep.clone()), true, None);
        let _b = make_transport("a".into(), b_conn, b_s, b_r, b_tx, true, Some(b_ep.clone()), true, None);

        const SID: u32 = 0x8000_0007;
        a.send_control(&serde_json::json!({
            "type": "pty-open", "sid": SID, "session": "s1", "cols": 80, "rows": 24, "term": "xterm"
        }))
        .await
        .expect("pty-open");
        let chunk = vec![b'x'; 8 * 1024];
        let total = 16 * chunk.len();
        for i in 0..16u64 {
            a.send_frame(SID, i * chunk.len() as u64, &chunk).await.expect("input frame");
        }
        a.send_control(&serde_json::json!({ "type": "pty-close", "session": "s1" }))
            .await
            .expect("pty-close");
        let mut got = 0usize;
        loop {
            let ev = b_rx.recv().await.expect("acceptor events");
            let ev = match ev {
                crate::net::Ev::Sourced { inner, .. } => *inner,
                other => other,
            };
            match ev {
                crate::net::Ev::Chunk(_, SID, _, data) => got += data.len(),
                crate::net::Ev::Control(_, v) if v["type"] == "pty-close" => break,
                _ => {}
            }
        }
        assert_eq!(got, total, "the pty-close arrived with {got} of the {total} input bytes written before it");
    })
    .await
    .expect("the pty-close test did not finish within 60 s");
}

/// A primary link through `path`, the dialing end first, its receiver's events.
async fn shaped_link(
    path: ShapedPath,
    secret: &str,
) -> (Arc<dyn Transport>, Arc<dyn Transport>, tokio::sync::mpsc::UnboundedReceiver<crate::net::Ev>, Shaper) {
    let (a_ep, _) = bind_endpoint().expect("sender endpoint");
    let (b_ep, b_port) = bind_endpoint().expect("receiver endpoint");
    let shaper = Shaper::with(b_port, path).await;
    let dialing = a_ep.connect(shaper.addr, "filament-direct").expect("connect");
    let (a_conn, b_conn) = tokio::join!(
        async { dialing.await.expect("dial handshake") },
        async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
    );
    let tkey = transport_key(secret);
    let (a_auth, b_auth) = tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false));
    let (a_s, a_r) = a_auth.expect("sender auth");
    let (b_s, b_r) = b_auth.expect("receiver auth");
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
    let a = make_transport("b".into(), a_conn, a_s, a_r, a_tx, false, Some(a_ep), true, None);
    let b = make_transport("a".into(), b_conn, b_s, b_r, b_tx, true, Some(b_ep), true, None);
    (a, b, b_rx, shaper)
}

/// The slow-link gate's shaped path in user space: 1 Mbit/s with an 8 s
/// bottleneck queue (its tbf), 100 ms each way (its netem). One stream of a
/// link sends 4 MB as fast as the link takes it, and every 250 ms the same
/// link sends a control message (what a liveness probe or an exec's open
/// rides). A control message must not wait behind the link's own bulk.
///
/// It waited seconds. quinn sends control ahead of the data streams, but only
/// ahead of what it has not sent yet: what the congestion window already put
/// in flight sits in the bottleneck queue ahead of it, and CUBIC, which backs
/// off only on loss, grows that window until the whole 8 s queue is full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_does_not_wait_behind_the_links_own_bulk_in_a_deep_queue() {
    const PROBES: u64 = 48;
    const EVERY: std::time::Duration = std::time::Duration::from_millis(250);
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let path = ShapedPath {
            rate: Some(125_000),
            one_way: std::time::Duration::from_millis(100),
            queue: Some(std::time::Duration::from_secs(8)),
        };
        let (a, _b, mut b_rx, _shaper) = shaped_link(path, "deep-queue-secret").await;

        let bulk = {
            let a = a.clone();
            tokio::spawn(async move {
                let chunk = vec![7u8; 16 * 1024];
                for i in 0..256u64 {
                    if a.send_frame(1, i * chunk.len() as u64, &chunk).await.is_err() {
                        return;
                    }
                }
            })
        };
        let arrivals = tokio::spawn(async move {
            let mut at = vec![None; PROBES as usize];
            let mut bulk_bytes = 0usize;
            while at.iter().any(|a: &Option<crate::clock::Instant>| a.is_none()) {
                let Some(ev) = b_rx.recv().await else { break };
                let ev = match ev {
                    crate::net::Ev::Sourced { inner, .. } => *inner,
                    other => other,
                };
                match ev {
                    crate::net::Ev::Control(_, v) if v["type"] == "bulk-probe" => {
                        let n = v["n"].as_u64().expect("probe number") as usize;
                        at[n] = Some(crate::clock::Instant::now());
                    }
                    crate::net::Ev::Chunk(_, 1, _, data) => bulk_bytes += data.len(),
                    _ => {}
                }
            }
            (at, bulk_bytes)
        });

        let mut sent = Vec::new();
        let mut tick = tokio::time::interval(EVERY);
        for n in 0..PROBES {
            tick.tick().await;
            sent.push(crate::clock::Instant::now());
            a.send_control(&serde_json::json!({ "type": "bulk-probe", "n": n })).await.expect("probe");
        }
        let (at, bulk_bytes) = tokio::time::timeout(std::time::Duration::from_secs(30), arrivals)
            .await
            .expect("the probes did not all arrive within 30 s of the last")
            .expect("receiver task");
        bulk.abort();
        let delays: Vec<std::time::Duration> =
            sent.iter().zip(&at).map(|(s, a)| a.expect("every probe arrived").duration_since(*s)).collect();
        let ms: Vec<u128> = delays.iter().map(|d| d.as_millis()).collect();
        eprintln!("deep queue: probe one-way delays (ms) {ms:?}; bulk delivered {bulk_bytes} B meanwhile");
        // The path's own one-way delay is 100 ms; a standing queue of about one
        // round trip adds 200 ms more, and a control message's own frame little.
        let worst = delays.iter().max().copied().unwrap_or_default();
        assert!(
            worst < std::time::Duration::from_millis(1_000),
            "a control message took {worst:?} to cross a 100 ms path: it waited behind the link's own bulk in the bottleneck queue (delays in ms: {ms:?})"
        );
        // The bulk kept the bottleneck busy all the while: not a quiet link.
        assert!(
            bulk_bytes as u64 >= 125_000 * PROBES * EVERY.as_millis() as u64 / 1000 / 2,
            "the bulk delivered only {bulk_bytes} B in the probes' {:?}: the link was not loaded",
            EVERY * PROBES as u32
        );
    })
    .await
    .expect("the deep-queue test did not finish within 90 s");
}

/// Bulk throughput of one data stream over `path` (no bottleneck: the
/// shaper's own forwarding is the limit), the sending end's controller `cc`,
/// in Mbit/s, and the sender's congestion state at the end.
async fn stream_throughput(
    path: ShapedPath,
    cc: Arc<dyn quinn_proto::congestion::ControllerFactory + Send + Sync>,
    bytes: u64,
) -> (f64, Box<dyn quinn_proto::congestion::Controller>) {
    let (a_ep, _) = bind_endpoint().expect("sender endpoint");
    let (b_ep, b_port) = bind_endpoint().expect("receiver endpoint");
    let shaper = Shaper::with(b_port, path).await;
    let mut client = client_config().expect("client config");
    client.transport_config(handshake::transport_config_with(cc));
    let dialing = a_ep.connect_with(client, shaper.addr, "filament-direct").expect("connect");
    let (a_conn, b_conn) = tokio::join!(
        async { dialing.await.expect("dial handshake") },
        async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
    );
    let tkey = transport_key("throughput-secret");
    let (a_auth, b_auth) = tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false));
    let (a_s, a_r) = a_auth.expect("sender auth");
    let (b_s, b_r) = b_auth.expect("receiver auth");
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let a = make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(a_ep), true, None);
    let _b = make_transport("a".into(), b_conn, b_s, b_r, b_tx, true, Some(b_ep), true, None);
    let started = crate::clock::Instant::now();
    let sender = tokio::spawn(async move {
        let chunk = vec![7u8; 256 * 1024];
        let mut off = 0u64;
        while off < bytes {
            a.send_frame(1, off, &chunk).await.expect("bulk frame");
            off += chunk.len() as u64;
        }
        a
    });
    let mut got = 0u64;
    while got < bytes {
        let ev = b_rx.recv().await.expect("receiver events");
        let ev = match ev {
            crate::net::Ev::Sourced { inner, .. } => *inner,
            other => other,
        };
        if let crate::net::Ev::Chunk(_, 1, _, data) = ev {
            got += data.len() as u64;
        }
    }
    let secs = started.elapsed().as_secs_f64();
    let _a = sender.await.expect("sender task");
    drop(shaper);
    (got as f64 * 8.0 / secs / 1e6, a_conn.congestion_state())
}

/// The queue bound costs a path without a bottleneck queue nothing: on a
/// 20 ms path limited only by the shaper's own forwarding, one stream's bulk
/// moves as fast as under CUBIC alone (the line it prints; measured with
/// `--profile ci-test`, 256 MB x 5 each: CUBIC 365-575 Mbit/s, bounded
/// 352-602 Mbit/s, the bound never drained). What it asserts is the failure
/// a delay bound can have there: a delay the window does not make (the
/// shaper's or the hosts' own processing) read as queue, drained again and
/// again until the window is two packets, about 1 Mbit/s at 20 ms. That is
/// how the first version of the bound stalled the loopback tests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_bound_costs_a_fast_path_nothing() {
    const BYTES: u64 = 64 * 1024 * 1024;
    /// Ten times the two-packet window's rate at 20 ms.
    const COLLAPSED_MBIT: f64 = 10.0;
    tokio::time::timeout(std::time::Duration::from_secs(240), async {
        let path = ShapedPath { rate: None, one_way: std::time::Duration::from_millis(10), queue: None };
        let mut cubic = Vec::new();
        let mut bounded = Vec::new();
        let mut drains = Vec::new();
        for _ in 0..3 {
            cubic.push(stream_throughput(path, Arc::new(quinn_proto::congestion::CubicConfig::default()), BYTES).await.0);
            let (mbit, state) =
                stream_throughput(path, Arc::new(queue_bound::QueueBoundedConfig::default()), BYTES).await;
            bounded.push(mbit);
            let state = state.into_any().downcast::<queue_bound::QueueBounded>().expect("the bounded controller");
            drains.push(state.drains());
        }
        eprintln!("fast path, 20 ms: cubic {cubic:.0?} Mbit/s, bounded {bounded:.0?} Mbit/s, drains {drains:?}");
        for (mbit, drains) in bounded.iter().zip(&drains) {
            assert!(
                *mbit >= COLLAPSED_MBIT,
                "a bounded run moved {mbit:.1} Mbit/s after {drains} drains (CUBIC alone: {cubic:.0?}): the bound collapsed the window on a path with no queue"
            );
        }
    })
    .await
    .expect("the fast-path test did not finish within 240 s");
}

/// The direct path between two ends, in user space, with a switch: what one
/// end sends to the gate's address goes to the other end and back, until
/// `silence` drops everything both ways (a path that stopped answering:
/// Wi-Fi gone, a firewall, a NAT that forgot the mapping); `restore` carries
/// it again; `black_hole_above` drops only the datagrams longer than a size
/// both ways (an MTU black hole: small datagrams pass, full-size ones die).
/// Counts the bytes it carried, so a test can see which path the session
/// rides.
struct Gate {
    addr: SocketAddr,
    silent: Arc<AtomicBool>,
    largest: Arc<std::sync::atomic::AtomicUsize>,
    carried: Arc<std::sync::atomic::AtomicU64>,
    /// Extra delay, in ms, for the path socket's probes (QUIC fixed bit
    /// clear), both ways ([`Gate::slow_probes`]).
    probe_delay_ms: Arc<std::sync::atomic::AtomicU64>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// A shaped direct path: each direction carries `bytes_per_sec` after
/// `delay`, its queue unbounded, as the slow-link gate's netem and tbf do.
#[derive(Clone, Copy)]
struct Shape {
    bytes_per_sec: u64,
    delay: std::time::Duration,
}

impl Gate {
    async fn start(far_port: u16) -> Self {
        Self::start_shaped(far_port, None).await
    }

    async fn start_shaped(far_port: u16, shape: Option<Shape>) -> Self {
        let far = SocketAddr::from(([127, 0, 0, 1], far_port));
        let outside = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("gate outside"));
        let inside = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("gate inside"));
        let addr = outside.local_addr().expect("gate addr");
        let near = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
        let silent = Arc::new(AtomicBool::new(false));
        let largest = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
        let carried = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let probe_delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut pacers = Vec::new();
        let mut forward = |from: Arc<tokio::net::UdpSocket>, to: Arc<tokio::net::UdpSocket>, outward: bool| {
            let (near, silent, largest, carried) = (near.clone(), silent.clone(), largest.clone(), carried.clone());
            let probe_delay_ms = probe_delay_ms.clone();
            let paced = shape.map(|shape| {
                let (q, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
                let to = to.clone();
                pacers.push(tokio::spawn(async move {
                    let mut free = tokio::time::Instant::now();
                    while let Some((d, dest)) = rx.recv().await {
                        let now = tokio::time::Instant::now();
                        free = free.max(now) + std::time::Duration::from_nanos(d.len() as u64 * 1_000_000_000 / shape.bytes_per_sec);
                        // allowance: time (the shaped path's rate and delay are the subject)
                        tokio::time::sleep_until(free.max(now + shape.delay)).await;
                        let _ = to.send_to(&d, dest).await;
                    }
                }));
                q
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, src)) = from.recv_from(&mut buf).await {
                    let dest = if outward {
                        *near.lock().unwrap() = Some(src);
                        Some(far)
                    } else {
                        *near.lock().unwrap()
                    };
                    if silent.load(Ordering::Relaxed) || n > largest.load(Ordering::Relaxed) {
                        continue;
                    }
                    if let Some(dest) = dest {
                        carried.fetch_add(n as u64, Ordering::Relaxed);
                        let extra = probe_delay_ms.load(Ordering::Relaxed);
                        if n > 0 && buf[0] & 0x40 == 0 && extra > 0 {
                            let (to, d) = (to.clone(), buf[..n].to_vec());
                            tokio::spawn(async move {
                                // allowance: time (a path slow for its probes is the subject)
                                tokio::time::sleep(std::time::Duration::from_millis(extra)).await;
                                let _ = to.send_to(&d, dest).await;
                            });
                            continue;
                        }
                        match &paced {
                            Some(q) => {
                                let _ = q.send((buf[..n].to_vec(), dest));
                            }
                            None => {
                                let _ = to.send_to(&buf[..n], dest).await;
                            }
                        }
                    }
                }
            })
        };
        let mut tasks = vec![forward(outside.clone(), inside.clone(), true), forward(inside, outside, false)];
        tasks.extend(pacers);
        Self { addr, silent, largest, carried, probe_delay_ms, tasks }
    }

    /// The path socket's probes (its challenges and their answers) take
    /// `extra` longer both ways while the connection's own packets pass as
    /// before: the direct path turns suspect on its challenges alone, with
    /// nothing wrong in what the connection sees. Zero restores them.
    fn slow_probes(&self, extra: std::time::Duration) {
        self.probe_delay_ms.store(extra.as_millis() as u64, Ordering::Relaxed);
    }

    fn silence(&self) {
        self.silent.store(true, Ordering::Relaxed);
    }

    fn black_hole_above(&self, len: usize) {
        self.largest.store(len, Ordering::Relaxed);
    }

    fn restore(&self) {
        self.silent.store(false, Ordering::Relaxed);
    }

    fn carried(&self) -> u64 {
        self.carried.load(Ordering::Relaxed)
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// A warm relay for one end: an allocation on the in-process TURN server,
/// held as the daemon holds its one (`RelayPool`).
async fn warm_relay_pool(turn: SocketAddr) -> crate::relay::pool::RelayPool {
    use crate::relay::servers::{Leg, RelayName, RelayServer};
    let creds = crate::relay::tests::creds(std::time::Duration::from_secs(600));
    let socket = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        crate::relay::socket::RelaySocket::allocate(turn, creds.clone()),
    )
    .await
    .expect("no allocation within 10 s")
    .expect("allocate");
    let pool = crate::relay::pool::RelayPool::default();
    pool.set(Some(crate::relay::path::RelayPath {
        socket,
        server: RelayServer {
            name: RelayName::of_host("127.0.0.1"),
            host: "127.0.0.1".into(),
            port: turn.port(),
            leg: Leg::Udp,
            url: format!("turn:{turn}?transport=udp"),
            creds,
        },
    }));
    pool
}

/// Two ends of one direct link through a [`Gate`], each with a warm relay
/// path under the same connection, and a stream open from the accepting end.
struct TwoPaths {
    _turn: webrtc::turn::server::Server,
    gate: Gate,
    a_ep: quinn::Endpoint,
    b_ep: quinn::Endpoint,
    a_conn: quinn::Connection,
    b_conn: quinn::Connection,
    a_paths: Arc<path_socket::PathSocket>,
    b_paths: Arc<path_socket::PathSocket>,
    _transports: (Arc<dyn Transport>, Arc<dyn Transport>),
}

impl TwoPaths {
    async fn start(secret: &str) -> Self {
        Self::start_shaped(secret, None).await
    }

    async fn start_shaped(secret: &str, shape: Option<Shape>) -> Self {
        let (turn, turn_addr) = crate::relay::tests::server().await;
        let (a_ep, _) = bind_endpoint().expect("dialer endpoint");
        let (b_ep, b_port) = bind_endpoint().expect("acceptor endpoint");
        let gate = Gate::start_shaped(b_port, shape).await;
        let dialing = a_ep.connect(gate.addr, "filament-direct").expect("connect");
        let (a_conn, b_conn) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                async { dialing.await.expect("dial handshake") },
                async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
            )
        })
        .await
        .expect("no handshake within 10 s");
        let tkey = transport_key(secret);
        let (a_auth, b_auth) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false))
        })
        .await
        .expect("no authentication within 10 s");
        let (a_s, a_r) = a_auth.expect("dialer auth");
        let (b_s, b_r) = b_auth.expect("acceptor auth");
        let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
        let a = make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(a_ep.clone()), true, None);
        let b = make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(b_ep.clone()), true, None);
        let a_paths = path_socket::of(&a_ep, a_conn.remote_address()).expect("the dialer's path socket");
        let b_paths = path_socket::of(&b_ep, b_conn.remote_address()).expect("the acceptor's path socket");
        a_paths.warm_relay(warm_relay_pool(turn_addr).await);
        b_paths.warm_relay(warm_relay_pool(turn_addr).await);
        let me = Self { _turn: turn, gate, a_ep, b_ep, a_conn, b_conn, a_paths, b_paths, _transports: (a, b) };
        assert!(
            within(|| me.relay_trusted(), 10_000).await,
            "the relay path was not warm on both ends within 10 s (a relay validated under the session)"
        );
        me
    }

    fn route(&self) -> (path_socket::Route, path_socket::Route) {
        (
            self.a_paths.route(self.a_conn.remote_address()),
            self.b_paths.route(self.b_conn.remote_address()),
        )
    }

    fn relay_trusted(&self) -> bool {
        self.a_paths.relay_trusted(self.a_conn.remote_address())
            && self.b_paths.relay_trusted(self.b_conn.remote_address())
    }

    /// One session all along: neither connection closed, each endpoint
    /// carried exactly one connection, and the connection is the one the
    /// handshake made.
    fn assert_one_session(&self, a_id: usize, b_id: usize) {
        assert!(self.a_conn.close_reason().is_none(), "the dialer's connection closed: {:?}", self.a_conn.close_reason());
        assert!(self.b_conn.close_reason().is_none(), "the acceptor's connection closed: {:?}", self.b_conn.close_reason());
        assert_eq!((self.a_conn.stable_id(), self.b_conn.stable_id()), (a_id, b_id), "a new connection replaced the session");
        assert_eq!(
            (self.a_ep.open_connections(), self.b_ep.open_connections()),
            (1, 1),
            "a new link was built beside the session"
        );
    }
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// The durable session's step 2 (docs/design/durable-peer-session.md 6.2,
/// 6.3): the direct path goes silent in the middle of a stream, and the
/// stream carries on over the warm relay path under the same QUIC
/// connection, every byte in order, with no handshake and no new link.
///
/// Before, a link was one path: a direct link whose path went silent idled
/// out, and everything on it died with it; the relay was only ever a new
/// link built after the verdict said Down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_continues_over_the_relay_when_the_direct_path_goes_silent() {
    use sha2::Digest;
    const STEP: std::time::Duration = std::time::Duration::from_secs(15);
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let p = TwoPaths::start("failover-secret").await;
        let ids = (p.a_conn.stable_id(), p.b_conn.stable_id());
        assert_eq!(
            p.route(),
            (path_socket::Route::Direct, path_socket::Route::Direct),
            "a validated, answering direct path carries the session"
        );
        let (mut a_send, mut a_recv) = tokio::time::timeout(STEP, p.a_conn.open_bi())
            .await
            .expect("no stream opened within the step")
            .expect("open stream");
        tokio::time::timeout(STEP, a_send.write_all(b"hello")).await.expect("hello not written").expect("write hello");
        let (mut b_send, mut b_recv) = tokio::time::timeout(STEP, p.b_conn.accept_bi())
            .await
            .expect("no stream within the step")
            .expect("accept stream");
        let mut hello = [0u8; 5];
        tokio::time::timeout(STEP, b_recv.read_exact(&mut hello)).await.expect("hello not read").expect("read hello");

        let data = pattern(4 * 1024 * 1024, 0x5eed);
        let half = data.len() / 2;
        let mut got = vec![0u8; data.len()];
        let (wrote, read) = tokio::join!(
            tokio::time::timeout(STEP, b_send.write_all(&data[..half])),
            tokio::time::timeout(STEP, a_recv.read_exact(&mut got[..half])),
        );
        wrote.expect("the first half was not written").expect("write first half");
        read.expect("the first half did not arrive").expect("read first half");

        p.gate.silence();
        let (wrote, read) = tokio::join!(
            async {
                tokio::time::timeout(STEP, b_send.write_all(&data[half..])).await?.expect("write second half");
                b_send.finish().expect("finish");
                Ok::<_, tokio::time::error::Elapsed>(())
            },
            tokio::time::timeout(STEP, a_recv.read_exact(&mut got[half..])),
        );
        wrote.expect("the second half was not written after the direct path went silent");
        read.expect("the stream delivered nothing more after the direct path went silent")
            .expect("read second half");
        assert_eq!(sha2::Sha256::digest(&got), sha2::Sha256::digest(&data), "every byte arrived, in order");
        // The silent direct path is suspect from its first unanswered sign
        // and both paths carry; it fails once its trust lapses, at most
        // TRUST_FOR after its last answer, which came before the cut.
        assert!(
            within(|| p.route() == (path_socket::Route::Relay, path_socket::Route::Relay), path_socket::TRUST_FOR.as_millis() as u64).await,
            "both ends send on the relay while the direct path is silent: {:?}",
            p.route()
        );
        p.assert_one_session(ids.0, ids.1);
    })
    .await
    .expect("the failover test did not finish within 90 s");
}

/// A path is trusted only for what it is proven to carry: an MTU black hole
/// on the direct path (datagrams up to 1000 bytes pass, every longer one
/// dies, both ways) in the middle of a stream. The session's full-size
/// datagrams die there while its small probes pass, so the direct path must
/// lose trust and the stream carry on over the relay, every byte in order,
/// under the same connection.
///
/// Before, the path probes were 70 bytes: the black hole answered every one,
/// the direct path stayed trusted, and the stream stalled on it for good
/// (quinn's own black-hole fallback, 1200 bytes, is still above the hole).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_continues_over_the_relay_when_the_direct_path_black_holes_full_size_datagrams() {
    use sha2::Digest;
    const STEP: std::time::Duration = std::time::Duration::from_secs(20);
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let p = TwoPaths::start("black-hole-secret").await;
        let ids = (p.a_conn.stable_id(), p.b_conn.stable_id());
        let (mut a_send, mut a_recv) = tokio::time::timeout(STEP, p.a_conn.open_bi())
            .await
            .expect("no stream opened within the step")
            .expect("open stream");
        tokio::time::timeout(STEP, a_send.write_all(b"hello")).await.expect("hello not written").expect("write hello");
        let (mut b_send, mut b_recv) = tokio::time::timeout(STEP, p.b_conn.accept_bi())
            .await
            .expect("no stream within the step")
            .expect("accept stream");
        let mut hello = [0u8; 5];
        tokio::time::timeout(STEP, b_recv.read_exact(&mut hello)).await.expect("hello not read").expect("read hello");

        let data = pattern(4 * 1024 * 1024, 0xb1ac);
        let half = data.len() / 2;
        let mut got = vec![0u8; data.len()];
        let (wrote, read) = tokio::join!(
            tokio::time::timeout(STEP, b_send.write_all(&data[..half])),
            tokio::time::timeout(STEP, a_recv.read_exact(&mut got[..half])),
        );
        wrote.expect("the first half was not written").expect("write first half");
        read.expect("the first half did not arrive").expect("read first half");

        p.gate.black_hole_above(1000);
        let (wrote, read) = tokio::join!(
            async {
                tokio::time::timeout(STEP, b_send.write_all(&data[half..])).await?.expect("write second half");
                b_send.finish().expect("finish");
                Ok::<_, tokio::time::error::Elapsed>(())
            },
            tokio::time::timeout(STEP, a_recv.read_exact(&mut got[half..])),
        );
        wrote.expect("the second half was not written after the direct path black-holed full-size datagrams");
        read.expect("the stream delivered nothing more after the direct path black-holed full-size datagrams")
            .expect("read second half");
        assert_eq!(sha2::Sha256::digest(&got), sha2::Sha256::digest(&data), "every byte arrived, in order");
        // The silent direct path is suspect from its first unanswered sign
        // and both paths carry; it fails once its trust lapses, at most
        // TRUST_FOR after its last answer, which came before the cut.
        assert!(
            within(|| p.route() == (path_socket::Route::Relay, path_socket::Route::Relay), path_socket::TRUST_FOR.as_millis() as u64).await,
            "both ends send on the relay while the direct path black-holes full-size datagrams: {:?}",
            p.route()
        );
        p.assert_one_session(ids.0, ids.1);
    })
    .await
    .expect("the black-hole test did not finish within 90 s");
}

/// A slow direct path flagged suspect is not a new path (owner decision 7,
/// docs/design/durable-peer-session.md 6.3): its challenges go unanswered
/// for three of its round trips, so both paths carry the session for a
/// while, and then it answers again. The connection is never told its path
/// changed, so the direct path keeps its congestion window and RTT
/// estimate; the session never settled on another path.
///
/// Before, sending on both paths was a change of the network paths the
/// datagrams took and so a path change: quinn reset the direct path's
/// congestion controller going to both paths and again coming back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspect_direct_path_keeps_its_congestion_state() {
    use path_socket::Route::{Both, Direct};
    const STEP: std::time::Duration = std::time::Duration::from_secs(10);
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        // A 10 Mbit/s direct path, 20 ms each way.
        let shape = Shape { bytes_per_sec: 1_250_000, delay: std::time::Duration::from_millis(20) };
        let p = TwoPaths::start_shaped("suspect-secret", Some(shape)).await;
        let ids = (p.a_conn.stable_id(), p.b_conn.stable_id());
        let changes = || (p.a_conn.stats().path.path_changes, p.b_conn.stats().path.path_changes);
        assert_eq!(p.route(), (Direct, Direct));
        assert_eq!(changes(), (0, 0), "a path change before the episode");
        // Challenges and answers take a second and a half longer: well
        // over three round trips, well within the trust window.
        p.gate.slow_probes(std::time::Duration::from_millis(1_500));
        let (mut a_both, mut b_both) = (false, false);
        assert!(
            within(
                || {
                    let (a, b) = p.route();
                    a_both |= a == Both;
                    b_both |= b == Both;
                    a_both && b_both
                },
                STEP.as_millis() as u64
            )
            .await,
            "the direct path was not suspect on both ends within {STEP:?} of its challenges going unanswered: {:?}",
            p.route()
        );
        p.gate.slow_probes(std::time::Duration::ZERO);
        assert!(
            within(|| p.route() == (Direct, Direct), STEP.as_millis() as u64).await,
            "both ends did not settle back on the direct path alone within {STEP:?}: {:?}",
            p.route()
        );
        assert_eq!(changes(), (0, 0), "a suspect episode told the connection its path changed: its congestion state was reset");
        p.assert_one_session(ids.0, ids.1);
    })
    .await
    .expect("the suspect path test did not finish within 90 s");
}

/// The other half of step 2: once the direct path answers again the session
/// goes back to it, under the same connection, and bulk rides it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_returns_to_the_direct_path_when_it_answers_again() {
    use sha2::Digest;
    const STEP: std::time::Duration = std::time::Duration::from_secs(15);
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let p = TwoPaths::start("return-secret").await;
        let ids = (p.a_conn.stable_id(), p.b_conn.stable_id());
        p.gate.silence();
        assert!(
            within(|| p.route() == (path_socket::Route::Relay, path_socket::Route::Relay), STEP.as_millis() as u64).await,
            "both ends did not move to the relay within {STEP:?} of the direct path going silent: {:?}",
            p.route()
        );
        p.gate.restore();
        assert!(
            within(|| p.route() == (path_socket::Route::Direct, path_socket::Route::Direct), STEP.as_millis() as u64).await,
            "both ends did not return to the direct path within {STEP:?} of it answering again: {:?}",
            p.route()
        );

        let data = pattern(1024 * 1024, 0xd1ec7);
        let before = p.gate.carried();
        let (_, got) = tokio::time::timeout(STEP, async {
            tokio::join!(
                async {
                    // A bidirectional stream: the link's own reader takes
                    // every unidirectional one (its data lane).
                    let (mut s, _r) = p.b_conn.open_bi().await.expect("open");
                    s.write_all(&data).await.expect("write");
                    s.finish().expect("finish");
                },
                async {
                    let (_s, mut r) = p.a_conn.accept_bi().await.expect("accept stream");
                    r.read_to_end(data.len() + 1).await.expect("read")
                },
            )
        })
        .await
        .expect("a megabyte did not cross the restored direct path within the step");
        assert_eq!(sha2::Sha256::digest(&got), sha2::Sha256::digest(&data), "every byte arrived");
        let carried = p.gate.carried() - before;
        assert!(
            carried >= data.len() as u64,
            "the direct path carried {carried} bytes of a {} byte transfer after the return: the bulk stayed on the relay",
            data.len()
        );
        p.assert_one_session(ids.0, ids.1);
    })
    .await
    .expect("the return test did not finish within 90 s");
}

/// A session's datagrams must fit every path it may switch to (design 6.2):
/// path MTU discovery on a direct path stops at what the relay path
/// carries, so the switch never meets datagrams too large for the relay.
/// It stopped at quinn's 1452, four bytes more than a relayed datagram
/// can carry on a 1500-byte path.
#[tokio::test]
async fn path_mtu_discovery_stops_at_what_the_relay_path_carries() {
    let ((a, _, _), (_b, _, _)) = connected_pair().await;
    assert!(
        within(|| a.stats().path.current_mtu >= SESSION_MAX_UDP_PAYLOAD, 10_000).await,
        "path MTU discovery did not reach {SESSION_MAX_UDP_PAYLOAD} on loopback within 10 s: {}",
        a.stats().path.current_mtu
    );
    assert_eq!(a.stats().path.current_mtu, SESSION_MAX_UDP_PAYLOAD, "the direct path's MTU went past the relay's");
}

/// Data on a primary link has one way out: its stream's own QUIC stream
/// (`DataStreams`). The relay-to-direct upgrade hook
/// (`TUNLION_TEST_DIRECT_UNBLOCK_MS`, the direct-flap gates) wrote its data
/// frames through a path that named the data lane without a stream, and
/// every one failed: "a data-lane write names its stream".
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn a_data_frame_through_the_upgrade_hook_arrives_on_its_stream() {
    // The hook lifts its freeze for links born after 1 ms of uptime, so every
    // link of this process takes the hook's path; once fixed, that path is
    // the one every data frame takes.
    std::env::set_var("TUNLION_TEST_DIRECT_UNBLOCK_MS", "1");
    // Uptime is counted from the clock's first reading; the handshake below
    // takes longer than the 1 ms the lift waits for.
    let _ = now_ms();
    let ((a_conn, a_s, a_r), (b_conn, b_s, b_r)) = connected_pair().await;
    let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let a = make_transport("b".into(), a_conn, a_s, a_r, a_tx, false, None, true, None);
    let _b = make_transport("a".into(), b_conn, b_s, b_r, b_tx, true, None, true, None);
    tokio::time::timeout(std::time::Duration::from_secs(10), a.send_frame(0x8000_0003, 0, b"through the hook"))
        .await
        .expect("the hook's data write did not finish within 10 s")
        .expect("the hook's data write failed");
    assert!(direct_unblock_after_ms().is_some_and(|after| now_ms() >= after), "the hook's lift is in force");
    let got = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let ev = b_rx.recv().await.expect("receiver events");
            let ev = match ev {
                crate::net::Ev::Sourced { inner, .. } => *inner,
                other => other,
            };
            if let crate::net::Ev::Chunk(_, 0x8000_0003, _, data) = ev {
                break data;
            }
        }
    })
    .await
    .expect("the frame never arrived");
    assert_eq!(&got[..], b"through the hook");
}

/// The slow-link gate's S4 in one process: the direct path goes silent while
/// the accepting end is in the middle of a bulk send, its congestion window
/// full of packets the silent path swallowed. The link heartbeat must be
/// answered again over the relay before its verdict says Down: nine seconds
/// after the last answer (`filament_proto::link_liveness`, `DOWN_MS`), the
/// verdict a warm exec placed on the link ends on.
///
/// The path switch came in time, but quinn still counted every swallowed
/// packet as in flight, so the answering end stayed blocked by its
/// congestion window until its backed-off probe timer fired, about ten
/// seconds after the switch; the answers waited behind it and the verdict
/// went Down.
///
/// The silence must also stay under the slow-link gate's probe deadline
/// (`PROBE_DEADLINE`): the gate's probe (`probe()` in
/// cli/tests/slow-link-gates.sh) is a warm `exec m1 -- true` started every
/// second during the bulk, failed when it exits non-zero, and the daemon
/// fails a warm exec whose open is not acknowledged within
/// `answer_wait(EXEC_ACK_WAIT, rtt)` (crates/filament-peerloop/src/l2/
/// warm_exec.rs: `EXEC_ACK_WAIT`, 10 s, plus three round trips; the CLI
/// waits 15 s for the daemon's first line and the gate 120 s, both longer).
/// The 10 s floor is the deadline a probe opened at the cut must beat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_heartbeat_is_answered_over_the_relay_before_the_verdict_would_say_down() {
    const DOWN: std::time::Duration = std::time::Duration::from_secs(9);
    const PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
    const BEAT: std::time::Duration = std::time::Duration::from_secs(2);
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        // The gate's direct path at 1 Mbit/s, 100 ms each way.
        let shape = Shape { bytes_per_sec: 125_000, delay: std::time::Duration::from_millis(100) };
        let p = TwoPaths::start_shaped("bulk-failover-secret", Some(shape)).await;
        let ids = (p.a_conn.stable_id(), p.b_conn.stable_id());
        let (a, b) = (p._transports.0.clone(), p._transports.1.clone());
        // The answering end's receive loop makes passes, as a daemon's does.
        let passes = {
            let b = b.clone();
            tokio::spawn(async move {
                loop {
                    b.note_loop_progress();
                    // allowance: time (a receive loop's passes are the subject)
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            })
        };
        assert!(b.take_heartbeat_ack().is_none()); // start the shared receive lane
        let (mut a_send, mut a_recv) = tokio::time::timeout(DOWN, p.a_conn.open_bi())
            .await
            .expect("no stream opened")
            .expect("open stream");
        tokio::time::timeout(DOWN, a_send.write_all(b"go")).await.expect("go not written").expect("write go");
        let (mut b_send, mut b_recv) = tokio::time::timeout(DOWN, p.b_conn.accept_bi())
            .await
            .expect("no stream accepted")
            .expect("accept stream");
        let mut go = [0u8; 2];
        tokio::time::timeout(DOWN, b_recv.read_exact(&mut go)).await.expect("go not read").expect("read go");
        // The accepting end sends without pause, as an exec's output does,
        // and the reader drains it.
        let writer = tokio::spawn(async move {
            let _ = b_send.write_all(&pattern(64 * 1024 * 1024, 0xb01c)).await;
            b_send
        });
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(Some(_)) = a_recv.read(&mut buf).await {}
        });
        // The link heartbeat, as the daemon runs it: a challenge every beat,
        // the time of each answer noted.
        let answers: Arc<std::sync::Mutex<Vec<crate::clock::Instant>>> = Arc::default();
        let heartbeat = {
            let (a, answers) = (a.clone(), answers.clone());
            tokio::spawn(async move {
                let mut nonce = 0u64;
                let mut next = crate::clock::Instant::now();
                loop {
                    if crate::clock::Instant::now() >= next {
                        nonce += 1;
                        let _ = a.send_heartbeat(nonce);
                        next = crate::clock::Instant::now() + BEAT;
                    }
                    while a.take_heartbeat_ack().is_some() {
                        answers.lock().unwrap().push(crate::clock::Instant::now());
                    }
                    // allowance: time (the heartbeat's beat is the subject)
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
        };
        // The queue in front of the path fills: a quarter megabyte through it.
        let filled = p.gate.carried() + 256 * 1024;
        assert!(
            within(|| p.gate.carried() >= filled, 60_000).await,
            "the bulk did not put a quarter megabyte through the gate within 60 s"
        );
        assert!(!answers.lock().unwrap().is_empty(), "the heartbeat was not answered before the cut");
        p.gate.silence();
        let cut = crate::clock::Instant::now();
        // The verdict's window and more: every gap between answers from the
        // last one before the cut must stay under it.
        // allowance: time (the verdict's window is the subject)
        tokio::time::sleep(DOWN * 2).await;
        heartbeat.abort();
        let end = crate::clock::Instant::now();
        let answers = answers.lock().unwrap().clone();
        let before = answers.iter().filter(|t| **t <= cut).last().copied().expect("an answer before the cut");
        let mut times: Vec<_> = std::iter::once(before).chain(answers.into_iter().filter(|t| *t > cut)).collect();
        times.push(end);
        let silent = times.windows(2).map(|w| w[1].duration_since(w[0])).max().unwrap_or_default();
        println!("longest heartbeat silence across the switch: {silent:?}");
        assert!(
            silent < DOWN,
            "the heartbeat went unanswered for {silent:?} across the switch to the relay: the verdict says Down at {DOWN:?}"
        );
        assert!(
            silent < PROBE_DEADLINE,
            "the heartbeat went unanswered for {silent:?} across the switch to the relay: a warm exec opened at the cut fails at {PROBE_DEADLINE:?}"
        );
        writer.abort();
        reader.abort();
        passes.abort();
        p.assert_one_session(ids.0, ids.1);
    })
    .await
    .expect("the heartbeat failover test did not finish within 120 s");
}

/// Owner decision 1 (docs/design/durable-peer-session.md 8): a session
/// never expires while both daemons run. Every path between the two ends
/// goes silent for longer than QUIC's idle timeout used to allow (21 s), then
/// carries again: the session is the same, and a stream opened before the
/// silence delivers after it.
///
/// Before, quinn closed the connection 21 s into the silence and everything
/// on it ended with it.
#[tokio::test]
async fn a_session_outlives_a_silence_longer_than_the_old_idle_timeout() {
    const STEP: std::time::Duration = std::time::Duration::from_secs(20);
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let (a_ep, _) = bind_endpoint().expect("dialer endpoint");
        let (b_ep, b_port) = bind_endpoint().expect("acceptor endpoint");
        let gate = Gate::start(b_port).await;
        let dialing = a_ep.connect(gate.addr, "filament-direct").expect("connect");
        let (a_conn, b_conn) = tokio::time::timeout(STEP, async {
            tokio::join!(
                async { dialing.await.expect("dial handshake") },
                async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
            )
        })
        .await
        .expect("no handshake");
        // The two ends of a session, as the daemon makes them.
        let tkey = transport_key("silence-secret");
        let (a_auth, b_auth) = tokio::time::timeout(STEP, async {
            tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false))
        })
        .await
        .expect("no authentication");
        let (a_s, a_r) = a_auth.expect("dialer auth");
        let (b_s, b_r) = b_auth.expect("acceptor auth");
        let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
        let _a = make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(a_ep.clone()), true, None);
        let _b = make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(b_ep.clone()), true, None);
        let (mut a_send, mut a_recv) = tokio::time::timeout(STEP, a_conn.open_bi()).await.expect("open").expect("open");
        tokio::time::timeout(STEP, a_send.write_all(b"before")).await.expect("write").expect("write");
        let (mut b_send, mut b_recv) = tokio::time::timeout(STEP, b_conn.accept_bi()).await.expect("accept").expect("accept");
        let mut buf = [0u8; 6];
        tokio::time::timeout(STEP, b_recv.read_exact(&mut buf)).await.expect("read").expect("read");

        gate.silence();
        // allowance: time (a silence longer than the old idle timeout is the subject)
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        gate.restore();

        tokio::time::timeout(STEP, b_send.write_all(b"after!")).await.expect("write after").expect("write after");
        tokio::time::timeout(STEP, a_recv.read_exact(&mut buf))
            .await
            .expect("the stream delivered nothing after the silence")
            .expect("the session ended in the silence");
        assert_eq!(&buf, b"after!");
        assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none(), "the session ended in the silence");
    })
    .await
    .expect("the silence test did not finish within 120 s");
}

/// Design step 4, probe-learned direct addresses: a session born over the
/// relay learns the peer's direct address from a probe MACed under the
/// session key, challenges it over the session's own UDP socket, and once
/// the answer validates it the session carries its bulk on the direct path:
/// the same connection and connection IDs, one connection on each endpoint,
/// no new link and no new handshake. The accepting end's direct address is
/// behind a user-space gate, so the bytes the gate carries are the bytes
/// the direct path carried.
///
/// Before, a session born over the relay stayed relayed for its whole life.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_born_over_the_relay_gains_a_direct_path_once_one_answers() {
    use sha2::Digest;
    const STEP: std::time::Duration = std::time::Duration::from_secs(15);
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let (_turn, turn_addr) = crate::relay::tests::server().await;
        let (pool_a, pool_b) = (warm_relay_pool(turn_addr).await, warm_relay_pool(turn_addr).await);
        let (a_alloc, b_alloc) = (pool_a.current().expect("a's allocation"), pool_b.current().expect("b's allocation"));
        let a_ep = a_alloc.endpoint(Some(b_alloc.relayed())).expect("a endpoint");
        let b_ep = b_alloc.endpoint(Some(a_alloc.relayed())).expect("b endpoint");
        tokio::time::timeout(STEP, b_alloc.socket.permit(vec![a_alloc.relayed().ip()]))
            .await
            .expect("no permission within the step")
            .expect("permission");
        let dialing = a_ep.connect(b_alloc.relayed(), "filament-direct").expect("connect");
        let (a_conn, b_conn) = tokio::time::timeout(STEP, async {
            tokio::join!(
                async { dialing.await.expect("dial handshake") },
                async { b_ep.accept().await.expect("accept").await.expect("accept handshake") },
            )
        })
        .await
        .expect("no handshake over the relay within the step");
        let tkey = transport_key("learned-direct-secret");
        let (a_auth, b_auth) = tokio::time::timeout(STEP, async {
            tokio::join!(authenticate(&a_conn, &tkey, true), authenticate(&b_conn, &tkey, false))
        })
        .await
        .expect("no authentication within the step");
        let (a_s, a_r) = a_auth.expect("dialer auth");
        let (b_s, b_r) = b_auth.expect("acceptor auth");
        let (a_tx, _a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, _b_rx) = tokio::sync::mpsc::unbounded_channel();
        let _a = make_transport("b".into(), a_conn.clone(), a_s, a_r, a_tx, false, Some(a_ep.clone()), true, None);
        let _b = make_transport("a".into(), b_conn.clone(), b_s, b_r, b_tx, true, Some(b_ep.clone()), true, None);
        let a_paths = path_socket::of(&a_ep, a_conn.remote_address()).expect("the dialer's path socket");
        let b_paths = path_socket::of(&b_ep, b_conn.remote_address()).expect("the acceptor's path socket");
        a_paths.warm_relay(pool_a.clone());
        b_paths.warm_relay(pool_b.clone());
        let ids = (a_conn.stable_id(), b_conn.stable_id());
        let route = || (a_paths.route(a_conn.remote_address()), b_paths.route(b_conn.remote_address()));
        assert_eq!(route(), (path_socket::Route::Relay, path_socket::Route::Relay), "a session born over the relay rides it");

        // The accepting end's direct address, reachable through the gate.
        let b_port = b_ep.local_addr().expect("b's own socket").port();
        let gate = Gate::start(b_port).await;
        b_paths.set_direct_candidates(vec![gate.addr]);
        assert!(
            within(|| route() == (path_socket::Route::Direct, path_socket::Route::Direct), STEP.as_millis() as u64).await,
            "the session did not move to the direct path within {STEP:?} of the address being announced: {:?}",
            route()
        );

        let data = pattern(1024 * 1024, 0x1ea2);
        let before = gate.carried();
        let (_, got) = tokio::time::timeout(STEP, async {
            tokio::join!(
                async {
                    let (mut s, _r) = a_conn.open_bi().await.expect("open");
                    s.write_all(&data).await.expect("write");
                    s.finish().expect("finish");
                },
                async {
                    let (_s, mut r) = b_conn.accept_bi().await.expect("accept stream");
                    r.read_to_end(data.len() + 1).await.expect("read")
                },
            )
        })
        .await
        .expect("a megabyte did not cross within the step");
        assert_eq!(sha2::Sha256::digest(&got), sha2::Sha256::digest(&data), "every byte arrived");
        let carried = gate.carried() - before;
        assert!(carried >= data.len() as u64, "the direct path carried {carried} bytes of a {} byte transfer", data.len());
        assert!(a_conn.close_reason().is_none() && b_conn.close_reason().is_none(), "the session ended");
        assert_eq!((a_conn.stable_id(), b_conn.stable_id()), ids, "a new connection replaced the session");
        assert_eq!((a_ep.open_connections(), b_ep.open_connections()), (1, 1), "a new link was built beside the session");
    })
    .await
    .expect("the learned direct path test did not finish within 90 s");
}

/// An endpoint lives exactly as long as the connection it was kept for. When
/// that connection ends, the endpoint closes, and every other connection on it
/// with it: one left open (here a second connection the peer dialed into the
/// same endpoint, as a race leg can) kept the endpoint and its UDP socket
/// until that connection idled out, one socket per rebuilt link while a peer
/// came and went (idle-cpu gate I3).
#[tokio::test]
async fn a_kept_endpoint_closes_with_its_connection() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let (ours, port) = bind_endpoint().expect("our endpoint");
        let (theirs, _) = bind_endpoint().expect("their endpoint");
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let dial = |ep: &Endpoint| ep.connect(addr, "filament-direct").expect("connect");
        let (link_theirs, link_ours) = tokio::join!(
            async { dial(&theirs).await.expect("dial handshake") },
            async { ours.accept().await.expect("accept").await.expect("handshake") },
        );
        let (_other_theirs, other_ours) = tokio::join!(
            async { dial(&theirs).await.expect("second dial handshake") },
            async { ours.accept().await.expect("second accept").await.expect("second handshake") },
        );
        keep_endpoint_alive(ours, &link_ours, "test");
        drop(link_ours);
        link_theirs.close(0u32.into(), b"dropped");
        let why = tokio::time::timeout(std::time::Duration::from_secs(5), other_ours.closed())
            .await
            .expect("a connection on the endpoint outlived the connection the endpoint was kept for");
        assert!(matches!(why, quinn::ConnectionError::LocallyClosed), "{why:?}");
    })
    .await
    .expect("the kept-endpoint test did not finish");
}

/// The release rule, pinned in literals: a closed link's socket is released
/// within the close grace (2 s) plus three probe timeouts (RFC 9000 10.2) at
/// quinn's PTO (smoothed RTT + max(4 x RTT variance, 1 ms) + max_ack_delay
/// 25 ms, the variance at its initial RTT/2), or, for the race's losing
/// connections, three PTOs at the initial RTT (333 ms) counted from the race.
/// The idle-cpu gate's ordering checks mean something only while this holds.
#[test]
fn release_bound_is_the_grace_plus_three_ptos() {
    use std::time::Duration;
    let ms = Duration::from_millis;
    let us = Duration::from_micros;
    // A measured RTT of 10 ms, long after the race: 2 s + 3 x (10 + 20 + 25) ms.
    assert_eq!(release_bound(ms(10), Duration::from_secs(60)), ms(2000) + 3 * ms(55));
    // 200 us on loopback: the 1 ms granularity floors the variance term.
    assert_eq!(release_bound(us(200), Duration::from_secs(60)), ms(2000) + 3 * (us(200) + ms(1) + ms(25)));
    // Right after the race the losing connections bound it: 3 x (333 + 666 + 25) ms.
    assert_eq!(release_bound(ms(10), Duration::ZERO), 3 * ms(1024));
    // 100 ms after the race, 100 ms less of their drain is left.
    assert_eq!(release_bound(ms(10), ms(100)), 3 * ms(1024) - ms(100));
    // The constants the rule is built from.
    assert_eq!(DROP_CLOSE_GRACE, ms(2000));
    assert_eq!(INITIAL_RTT, ms(333));
}

/// The ends of one stream keep their order. An exec that wrote no output
/// ends its stream by the control stream (`exec-close`, nothing written to
/// follow); the end-of-pipe frame written after it opens the sid's data
/// stream, and the `l2-close` after that must not take the data stream,
/// where it could overtake the `exec-close` (seen: 1-4 of 20 warm execs of
/// `true` failed with "exec session ended without a delivered exit status").
/// A stream whose data came first keeps every end on its data stream.
#[tokio::test]
async fn every_end_of_a_stream_rides_the_channel_its_first_end_took() {
    let ((conn, _send, _recv), _peer) = connected_pair().await;
    let mut d = DataStreams::default();
    let quiet = 0x8000_0003u32;
    assert_eq!(d.follows(&serde_json::json!({ "type": "exec-close", "sid": quiet, "status": 0 })), None);
    // The end-of-pipe frame opens the sid's data stream.
    let _ = d.insert(quiet, Arc::new(Mutex::new(conn.open_uni().await.expect("a stream"))));
    assert_eq!(
        d.follows(&serde_json::json!({ "type": "l2-close", "sid": quiet })),
        None,
        "the l2-close took the data stream while the exec-close before it took the control stream"
    );
    // Output first: the exit and the close both follow it on its data stream.
    let talky = 0x8000_0005u32;
    let _ = d.insert(talky, Arc::new(Mutex::new(conn.open_uni().await.expect("a stream"))));
    assert_eq!(d.follows(&serde_json::json!({ "type": "exec-close", "sid": talky, "status": 0 })), Some(talky));
    assert_eq!(d.follows(&serde_json::json!({ "type": "l2-close", "sid": talky })), Some(talky));
}

/// A close of an L2 stream this end never wrote data on (a refusal of the
/// peer's open, "too many streams") rides the control stream: there is no
/// data of it for the close to overtake. Opening a data stream only to carry
/// it waited for the peer's stream credit, on the daemon's loop when the
/// refusal was sent from there (slow-link gate failover at 64 kbit/s: the
/// loop stalled 120 s and the daemon exited under a warm exec). A pty-close
/// of a session whose input was never written rides it too.
#[test]
fn a_close_of_a_stream_this_end_never_wrote_rides_the_control_stream() {
    let mut d = DataStreams::default();
    let refusal = serde_json::json!({ "type": "l2-close", "sid": 7, "err": "too many streams" });
    assert_eq!(d.follows(&refusal), None, "a refusal opened a data stream of its own");
    assert_eq!(d.follows(&serde_json::json!({ "type": "exec-close", "sid": 9 })), None);
    assert_eq!(d.follows(&serde_json::json!({ "type": "pty-open", "session": "s1", "sid": 11 })), None);
    assert_eq!(
        d.follows(&serde_json::json!({ "type": "pty-close", "session": "s1" })),
        None,
        "a pty-close with no input written opened a data stream"
    );
}

/// A control message never waits behind a data stream's open. Each L2
/// stream's data opens a QUIC stream of its own, and an open waits for the
/// peer's stream credit, which a slow link gives back slowly. The open held
/// the table of data streams, which every control message takes to decide
/// its stream, so every control message on the link waited for that credit:
/// at 64 kbit/s under a 2 MB exec an exec-open took 2.3 s and more to leave,
/// with the bottleneck queue empty, and warm execs piled up to the link's
/// stream limit (slow-link gate direct S1, 36 of 606 probes refused). Here
/// the peer grants one stream: L2 stream 1 holds it, L2 stream 2's data waits
/// for credit, and a control message still goes out at once.
#[tokio::test]
async fn a_control_message_never_waits_for_a_data_streams_credit() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let mut sc = server_config().expect("server config");
        let mut tc = quinn::TransportConfig::default();
        tc.max_concurrent_uni_streams(1u32.into());
        sc.transport_config(std::sync::Arc::new(tc));
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) =
            connected_pair_with(sc, client_config().expect("client config")).await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, true, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, true, None);
        ours.send_frame(0x8000_0001, 0, &[1u8; 100]).await.expect("stream 1 takes the one credit");
        let waiting = {
            let ours = ours.clone();
            tokio::spawn(async move { ours.send_frame(0x8000_0002, 0, &[2u8; 100]).await })
        };
        // allowance: time (stream 2's open must be waiting for credit first)
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!waiting.is_finished(), "premise: stream 2's data waits for the peer's credit");
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            ours.send_control(&serde_json::json!({ "type": "exec-open", "sid": 0x8000_0003u32 })),
        )
        .await
        .expect("a control message waited behind a data stream's open")
        .expect("control message");
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await {
                    if let crate::net::Ev::Control(_, v) = *inner {
                        if v["type"] == "exec-open" {
                            return v;
                        }
                    }
                }
            }
        })
        .await
        .expect("the control message did not reach the peer");
        assert_eq!(got["sid"], 0x8000_0003u32);
        waiting.abort();
    })
    .await
    .expect("bounded");
}

/// A stream's every close follows its data, not only the first. An exec's
/// end is two closes on one L2 stream: `exec-close` (the exit status) and
/// then `l2-close`. The first close finished the stream and left the table,
/// so the second took the control stream and overtook the data and the exit
/// status still in flight: the peer dropped the pipe and the exec ended
/// "without a delivered exit status" (exec-gates gateH, 1 MiB through cat).
#[tokio::test]
async fn every_close_of_a_stream_arrives_after_its_data() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, true, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, true, None);
        let chunk = vec![7u8; 1024 * 1024];
        for i in 0..8u64 {
            ours.send_frame(0x8000_0001, i, &chunk).await.expect("data frame");
        }
        ours.send_control(&serde_json::json!({"type": "exec-close", "sid": 0x8000_0001u32, "code": 0})).await.expect("exit");
        ours.send_control(&serde_json::json!({"type": "l2-close", "sid": 0x8000_0001u32})).await.expect("close");
        let mut seen = Vec::new();
        loop {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            match *inner {
                crate::net::Ev::Chunk(..) => seen.push("data"),
                crate::net::Ev::Control(_, v) if v["type"] == "exec-close" => seen.push("exec-close"),
                crate::net::Ev::Control(_, v) if v["type"] == "l2-close" => {
                    seen.push("l2-close");
                    break;
                }
                _ => {}
            }
        }
        let mut want = vec!["data"; 8];
        want.extend(["exec-close", "l2-close"]);
        assert_eq!(seen, want, "a close overtook its stream's data or the close before it");
    })
    .await
    .expect("the stream's data or closes never arrived");
}

/// A kept endpoint closes with the last connection it was kept for, never
/// under another one. The peer's restarted daemon dialed back into the
/// endpoint of the session its old self rode, and the race kept the endpoint
/// for the new session too; when the old session ended, its waiter closed
/// the endpoint and the new session with it, in the second the receiver's
/// delivery ack was on the way (gates.sh 14b daemon-restart on CI: "the
/// receiver disconnected and did not come back", the file whole and acked).
/// A connection no one kept the endpoint for (a race leg) still closes with
/// the last kept one (`a_kept_endpoint_closes_with_its_connection`).
#[tokio::test]
async fn a_kept_endpoint_never_closes_under_another_kept_connection() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let (ours, port) = bind_endpoint().expect("our endpoint");
        let (theirs, _) = bind_endpoint().expect("their endpoint");
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let dial = |ep: &Endpoint| ep.connect(addr, "filament-direct").expect("connect");
        let (old_theirs, old_ours) = tokio::join!(
            async { dial(&theirs).await.expect("dial handshake") },
            async { ours.accept().await.expect("accept").await.expect("handshake") },
        );
        let (new_theirs, new_ours) = tokio::join!(
            async { dial(&theirs).await.expect("second dial handshake") },
            async { ours.accept().await.expect("second accept").await.expect("second handshake") },
        );
        keep_endpoint_alive(ours.clone(), &old_ours, "old session");
        keep_endpoint_alive(ours.clone(), &new_ours, "new session");
        drop(ours);
        old_theirs.close(0u32.into(), b"dropped");
        let _ = old_ours.closed().await;
        // The new session still carries both ways after the old one ended.
        let (mut s, mut r) = new_theirs.open_bi().await.expect("open on the new session");
        s.write_all(b"after").await.expect("write");
        let (mut s2, mut r2) = tokio::time::timeout(std::time::Duration::from_secs(5), new_ours.accept_bi())
            .await
            .expect("the new session died with the old one's endpoint")
            .expect("accept on the new session");
        let mut got = [0u8; 5];
        r2.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"after");
        s2.write_all(b"back!").await.expect("write back");
        r.read_exact(&mut got).await.expect("read back");
        assert!(new_ours.close_reason().is_none(), "the new session was closed with the old one's endpoint");
        new_theirs.close(0u32.into(), b"done");
    })
    .await
    .expect("bounded");
}
