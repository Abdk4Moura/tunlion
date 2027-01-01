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
    let a = make_transport("b".into(), a_conn, a_send, a_recv, a_tx, false, None, None);
    let b = make_transport("a".into(), b_conn, b_send, b_recv, b_tx, true, None, None);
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
    let a = make_transport("b".into(), a_conn, a_send, a_recv, a_tx, false, None, None);
    let b = make_transport("a".into(), b_conn, b_send, b_recv, b_tx, true, None, None);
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
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, None);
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
        // Restated 2026-12-23 for the control/data lanes (`lane::lane_of`): a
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
/// A control larger than any peer accepts is refused by the sender, in its
/// own words, and the link lives: the peer's reader ends a link on one
/// (`control-metadata-too-large`), the link came back and the same message
/// ended it again, every few seconds (the owner's Mac and dovm, 2027-01-01).
#[tokio::test]
async fn a_control_no_peer_accepts_is_refused_before_it_is_written() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (_conn_a, _send_a, mut recv_a)) = connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, None);
        let big = "x".repeat(crate::control_limits::MAX_CONTROL_BYTES);
        for msg in [
            serde_json::json!({"type": "exec-open", "pad": big}),
            serde_json::json!({"type": crate::lane::DECIDING_GOSSIP_TYPE, "pad": big}),
            serde_json::json!({"type": "obj-gossip-objs", "pad": big}),
        ] {
            let e = ours.send_control(&msg).await.expect_err("an oversized control was written");
            assert!(e.to_string().contains("larger than"), "{e}");
            let e = ours.send_control_wait(&msg).await.expect_err("an oversized control was written");
            assert!(e.to_string().contains("larger than"), "{e}");
        }
        assert!(!ours.is_dead(), "refusing a message ended the link");
        ours.send_control(&serde_json::json!({"type": "exec-open"})).await.expect("a control that fits");
        let mut hdr = [0u8; 5];
        recv_a.read_exact(&mut hdr).await.expect("the fitting control arrives");
        assert_eq!(hdr[0], KIND_CONTROL);
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        assert!(len < 64, "the refused message reached the wire first ({len} bytes)");
    })
    .await
    .expect("the test did not finish");
}

#[tokio::test]
async fn a_control_frame_is_not_queued_behind_data() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (_conn_a, _send_a, mut recv_a)) = connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, None);
        ours.send_frame(0x8000_0001, 0, &vec![7u8; 60 * 1024]).await.expect("data frame");
        ours.send_control(&serde_json::json!({"type": "exec-open"})).await.expect("control frame");
        let mut hdr = [0u8; 5];
        recv_a.read_exact(&mut hdr).await.expect("a frame on the control stream");
        assert_eq!(hdr[0], KIND_CONTROL, "the control frame queued behind the data frame");
    })
    .await
    .expect("the control frame never arrived");
}

/// A keystroke typed while the link carries a 2 MB file transfer and a burst
/// of access gossip reaches the peer before both. Bytes within one stream
/// are in order, so on one data stream the keystroke waited for every file
/// byte written before it; and on a data stream below the control stream it
/// waited for the whole gossip burst while the congestion window was full
/// (the link-latency echo gate: keystrokes 130 to 390 ms over a 100 ms path
/// right after twenty warm execs, the gossip of their history going round).
/// Now each class has its stream, sent in the order control, interactive,
/// background, bulk (`lane::lane_of`).
#[tokio::test]
async fn a_keystroke_overtakes_a_file_transfer_and_a_gossip_burst() {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
        const FILE: u32 = 0x8000_0003;
        const SHELL: u32 = 0x8000_0005;
        // 2 MB of a file, then 1.6 MB of gossip, then one keystroke, written
        // before the first packet of the transfer can be acknowledged.
        let chunk = vec![7u8; 64 * 1024];
        for i in 0..32u64 {
            ours.send_bulk_frame(FILE, i * chunk.len() as u64, &chunk).await.expect("file data");
        }
        // The gossip goes from its own task, as the daemon's gossip writer
        // does: a paced background write never holds up a session's writer.
        let objs = "x".repeat(8 * 1024);
        let gossip = ours.clone();
        let burst = tokio::spawn(async move {
            for n in 0..200 {
                gossip.send_control(&serde_json::json!({"type": "obj-gossip-objs", "n": n, "objs": objs})).await.expect("gossip");
            }
        });
        tokio::task::yield_now().await;
        ours.send_frame(SHELL, 0, b"k").await.expect("keystroke");
        let (mut file_bytes, mut gossip) = (0usize, 0usize);
        loop {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            match *inner {
                crate::net::Ev::Chunk(_, FILE, _, b) => file_bytes += b.len(),
                crate::net::Ev::Control(_, v) if v["type"] == "obj-gossip-objs" => gossip += 1,
                crate::net::Ev::Chunk(_, SHELL, _, _) => {
                    assert!(file_bytes < 2 * 1024 * 1024, "the keystroke waited for the whole file ({file_bytes} bytes)");
                    assert!(gossip < 200, "the keystroke waited for the whole gossip burst ({gossip} messages)");
                    burst.abort();
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the keystroke never arrived");
}

/// On a slow path (a 14 720-byte window over 100 ms, about 147 KB/s), a burst
/// of access gossip puts at most `lane::background_cap` bytes on the wire per
/// round trip (1 472 here), so a keystroke typed during the burst waits at
/// most `lane::BACKGROUND_WAIT` behind it; the whole burst still arrives.
/// (Unpaced, the whole burst went at once and held the window: the
/// link-latency echo gate's remaining slow keystroke, its echo 80 to 100 ms
/// on the 50 ms leg while gossip already sent was unacknowledged.)
#[tokio::test]
async fn a_gossip_burst_holds_at_most_the_background_cap_per_round_trip() {
    let rtt = std::time::Duration::from_millis(100);
    TEST_PATH.with(|c| c.set(Some((14_720, rtt))));
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
        let objs = "x".repeat(1_000);
        let gossip = ours.clone();
        let burst = tokio::spawn(async move {
            for n in 0..6 {
                gossip.send_control(&serde_json::json!({"type": "obj-gossip-objs", "n": n, "objs": objs})).await.expect("gossip");
            }
        });
        tokio::task::yield_now().await;
        ours.send_frame(0x8000_0005, 0, b"k").await.expect("keystroke");
        let mut gossip_seen = 0;
        let mut keystroke_at = None;
        while gossip_seen < 6 {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            match *inner {
                crate::net::Ev::Control(_, v) if v["type"] == "obj-gossip-objs" => gossip_seen += 1,
                crate::net::Ev::Chunk(_, 0x8000_0005, ..) => keystroke_at = Some(gossip_seen),
                _ => {}
            }
        }
        burst.await.expect("the burst");
        let dt = ours.as_any().downcast_ref::<DirectTransport>().expect("a DirectTransport");
        let cap = crate::lane::background_cap(14_720, rtt);
        let peak = dt.background.lock().unwrap().peak;
        assert!(peak <= cap, "{peak} background bytes went within one round trip, cap {cap}");
        assert!(keystroke_at.is_some_and(|n| n < 6), "the keystroke waited for the whole burst");
    })
    .await
    .expect("the burst or the keystroke never arrived");
    TEST_PATH.with(|c| c.set(None));
}

/// A removal sent during a burst of audit records on a slow path (a
/// 14 720-byte window over 100 ms) reaches the peer within the round trip
/// plus its own size over the link's rate: it rides the control lane,
/// uncapped (`lane::DECIDING_GOSSIP_TYPE`), never behind the paced burst.
#[tokio::test]
async fn a_removal_during_a_history_burst_is_not_paced() {
    let rtt = std::time::Duration::from_millis(100);
    let cwnd = 14_720u64;
    TEST_PATH.with(|c| c.set(Some((cwnd, rtt))));
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
        let history = "h".repeat(1_000);
        for n in 0..10 {
            ours.send_control(&serde_json::json!({"type": "obj-gossip-objs", "n": n, "objects": [history]})).await.expect("history");
        }
        let removal = serde_json::json!({"type": crate::lane::DECIDING_GOSSIP_TYPE, "objects": ["r".repeat(300)]});
        let size = removal.to_string().len() as f64;
        let sent = crate::clock::Instant::now();
        ours.send_control(&removal).await.expect("removal");
        loop {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            if let crate::net::Ev::Control(_, v) = *inner {
                if v["type"] == crate::lane::DECIDING_GOSSIP_TYPE {
                    break;
                }
            }
        }
        let took = sent.elapsed();
        let bound = rtt + std::time::Duration::from_secs_f64(size / (cwnd as f64 / rtt.as_secs_f64()));
        assert!(took <= bound, "the removal took {took:?}, bound {bound:?} (RTT + its size over the rate)");
    })
    .await
    .expect("the removal never arrived");
    TEST_PATH.with(|c| c.set(None));
}

/// A stream's end follows its data on the lane the data went on: a file's
/// end on the bulk lane after its 8 MB, a session's on the interactive lane.
#[tokio::test]
async fn each_streams_end_follows_its_data_on_its_lane() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
        let chunk = vec![7u8; 1024 * 1024];
        for i in 0..8u64 {
            ours.send_bulk_frame(0x8000_0003, i, &chunk).await.expect("file data");
            ours.send_frame(0x8000_0005, i, b"session").await.expect("session data");
        }
        ours.send_control(&serde_json::json!({"type": "file-end", "sid": 0x8000_0003u32})).await.expect("file end");
        ours.send_control(&serde_json::json!({"type": "l2-close", "sid": 0x8000_0005u32})).await.expect("close");
        let (mut file, mut session, mut ends) = (0, 0, 0);
        while ends < 2 {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            match *inner {
                crate::net::Ev::Chunk(_, 0x8000_0003, ..) => file += 1,
                crate::net::Ev::Chunk(_, 0x8000_0005, ..) => session += 1,
                crate::net::Ev::Control(_, v) if v["type"] == "file-end" => {
                    assert_eq!(file, 8, "the file's end arrived before its data");
                    ends += 1;
                }
                crate::net::Ev::Control(_, v) if v["type"] == "l2-close" => {
                    assert_eq!(session, 8, "the session's close arrived before its data");
                    ends += 1;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("a stream's data or end never arrived");
}

/// The healed standby of the relay upgrade gate (`TUNLION_TEST_DIRECT_UNBLOCK_MS`)
/// sends a file the way every link does: its end follows its data on the
/// bulk lane. The hook used to write the standby's frames itself, the lane
/// went unrecorded, and the end rode the interactive lane ahead of the
/// file's last megabytes (relay upgrade gate U1 (c), Capability CI run
/// 52166447196). The peer reads its data lanes slowly here, as a loaded
/// receiver does, so an end on any other lane arrives first.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn a_healed_standbys_file_end_follows_its_data() {
    super::TEST_UNBLOCK_AFTER_MS.with(|c| c.set(Some(0)));
    super::TEST_DATA_LANE_DELAY_MS.with(|c| c.set(Some(20)));
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
        let chunk = vec![7u8; 1024 * 1024];
        for i in 0..8u64 {
            ours.send_bulk_frame(0x8000_0003, i, &chunk).await.expect("file data");
        }
        ours.send_control(&serde_json::json!({"type": "file-end", "sid": 0x8000_0003u32})).await.expect("file end");
        let mut file = 0;
        loop {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            match *inner {
                crate::net::Ev::Chunk(_, 0x8000_0003, ..) => file += 1,
                crate::net::Ev::Control(_, v) if v["type"] == "file-end" => {
                    assert_eq!(file, 8, "the file's end arrived before its data");
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the file's data or end never arrived");
    super::TEST_UNBLOCK_AFTER_MS.with(|c| c.set(None));
    super::TEST_DATA_LANE_DELAY_MS.with(|c| c.set(None));
}

/// `path-done` says this end sent everything it will on a replaced path, so
/// the peer may close that path on it. It must not reach the peer before any
/// data this end wrote on the path, on any lane: the lanes are separate
/// streams read by separate tasks, and on the control stream alone it
/// overtook a file's last megabytes. The relay was closed under them and the
/// file ended truncated (relay-quic-gates U1, run 52099897750: "huge.bin:
/// TRUNCATED (1.8 GiB/1.9 GiB)", "resuming at 1.8 GiB of 1.9 GiB", send rc=6;
/// R4's allocation rotation the same).
#[tokio::test]
async fn a_path_done_reaches_the_peer_after_every_lanes_data() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx_d, _rx_d) = tokio::sync::mpsc::unbounded_channel();
        let (tx_a, mut rx_a) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
        let chunk = vec![7u8; 1024 * 1024];
        for i in 0..8u64 {
            ours.send_bulk_frame(0x8000_0003, i, &chunk).await.expect("file data");
            ours.send_frame(0x8000_0005, i, b"session").await.expect("session data");
        }
        ours.send_control(&serde_json::json!({"type": "path-done", "v": 1})).await.expect("path-done");
        let (mut file, mut session) = (0, 0);
        let mut lanes_done = std::collections::HashSet::new();
        let mut expected = None;
        loop {
            let Some(crate::net::Ev::Sourced { inner, .. }) = rx_a.recv().await else { continue };
            match *inner {
                crate::net::Ev::Chunk(_, 0x8000_0003, ..) => file += 1,
                crate::net::Ev::Chunk(_, 0x8000_0005, ..) => session += 1,
                crate::net::Ev::Control(_, v) if v["type"] == "path-done" => {
                    let of = v["of"].as_u64().unwrap_or(1);
                    expected = Some(of);
                    lanes_done.insert(v["lane"].as_str().unwrap_or("control").to_string());
                    if lanes_done.len() as u64 >= of {
                        assert_eq!(file, 8, "the path's done arrived before its file data");
                        assert_eq!(session, 8, "the path's done arrived before its session data");
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(expected.is_some_and(|n| n > 1), "a path-done on a link with lanes follows each data lane");
    })
    .await
    .expect("the path's data or its done never arrived");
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
    let new = make_transport("peer".to_string(), conn_o, send_o, recv_o, tx, false, None, None);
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
            None,
            None,
            vec![addr.to_string()],
            "secret",
            "pid-old".to_string(),
            AttemptId::next(),
            "uid-new".to_string(),
            "uid-old".to_string(),
            "id-new".to_string(),
            tx,
            "direct-quic",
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

/// Source guard: which lane a frame rides is decided by `lane::lane_of`
/// alone, from the frame; every direct link has its lanes; no write names a
/// lane of its own but the ordered control writer's wait, and the
/// direct configs name one ALPN. A peer that reads fewer streams is refused
/// at the handshake (`filament-direct/4`).
#[test]
fn the_lane_decision_is_made_once_and_the_protocol_is_one() {
    let body = tunlion_source_scan::production(&tunlion_source_scan::source!("../direct.rs"));
    let calls: Vec<&str> = body.lines().filter(|l| l.contains("lane_of(") && !l.trim_start().starts_with("//")).collect();
    for line in &calls {
        if line.contains("fn control_lane_of") || line.contains("fn data_lane_of") || line.contains("self.control_lane_of(") || line.contains("self.data_lane_of(") {
            continue;
        }
        assert!(line.contains("lane_of(Frame::"), "a lane is chosen on something other than the frame: {line}");
    }
    for named in ["Lane::Interactive", "Lane::Background", "Lane::Bulk"] {
        for line in body.lines().filter(|l| l.contains(named) && !l.trim_start().starts_with("//")) {
            // Choosing a lane's stream, or how a lane's bytes are paced.
            let paces = line.contains("lane == Lane::Background") || line.contains("lane_stream(Lane::Background)") || line.contains("Lane::Background.name()");
            assert!(line.contains("=> &self.lane_streams[") || paces, "a write names a lane instead of asking `lane_of`: {line}");
        }
    }
    assert!(!body.contains("Lane::Control, KIND"), "a control write names its lane instead of asking `lane_of`");
    // A data frame goes out through the one write that records its lane for
    // the end that follows it; a hook decides only whether it goes out.
    assert_eq!(body.matches("KIND_DATA, payload").count(), 0, "a data frame is written without recording its lane");
    assert_eq!(body.matches("self.write_data_frame(").count(), 1, "one data write, after `data_lane_of`");
    assert!(!body.contains("lanes: bool"), "a direct link without lanes is back");
    assert!(body.contains("got = conn.accept_uni(), if accepting"), "every stream the peer opens is read");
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
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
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
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx_d, false, None, None);
        let _theirs = make_transport("peer".to_string(), conn_a, send_a, recv_a, tx_a, true, None, None);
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
/// it, exactly like `write_framed_inner`.
#[tokio::test]
async fn a_peer_that_stops_reading_cannot_park_send_frame() {
    TEST_STALL_MS.with(|c| c.set(1000));
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        let ((conn_d, send_d, recv_d), (_conn_a, _send_a, _recv_a)) = connected_pair().await;
        // The peer side never reads `_recv_a`: alive, connected, not draining.
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, None);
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
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, None);
        let total = FRAMES as usize * (5 + 4 + 8 + FRAME);
        let reader = tokio::spawn(async move {
            // Data rides the link's interactive lane (`lane::lane_of`).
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
        let ours = make_transport("peer".to_string(), conn_d, send_d, recv_d, tx, false, None, None);
        let dt = ours
            .as_any()
            .downcast_ref::<DirectTransport>()
            .expect("make_transport builds a DirectTransport");
        let data_bound = send_lock_budget(KIND_DATA);
        let control_bound = send_lock_budget(KIND_CONTROL);
        // Another writer holds each lane's lock for longer than either bound
        // (data rides its own lane on a primary link, `lane::lane_of`).
        let held_data = dt.lane_stream(crate::lane::Lane::Interactive).await.expect("data lane").lock().await;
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
            "us".to_string(), conn_d, send_d, recv_d, peer_tx, false, None, None,
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport_unread(
            "peer".to_string(), conn_a, send_a, recv_a, tx.clone(), true, None, None,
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

/// Dropping an unannounced link must still start its reader: a link that
/// never reads would be a silent hang of its own.
#[tokio::test]
async fn an_unannounced_link_still_reads_when_dropped() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (peer_tx, _peer_rx) = tokio::sync::mpsc::unbounded_channel();
        let peer = make_transport(
            "us".to_string(), conn_d, send_d, recv_d, peer_tx, false, None, None,
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport_unread(
            "peer".to_string(), conn_a, send_a, recv_a, tx, true, None, None,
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
    // this test bounded the handshake but not the body, and its sibling arm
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
        keep_endpoint_alive(ours, &link_ours, "test", None, true);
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

/// The loop can read a closed connection and end its link before the reader
/// task has stamped the loss (direct-flap F1 on f89821ccd: the verdict closed
/// the link 2 ms ahead of the reader's "idle-timed out"). How the path ended
/// is then read from the connection's own close reason: a lost path is a
/// loss whichever of the two looked first; a close either end chose is not.
#[test]
fn a_lost_path_reads_as_lost_before_the_reader_has_run() {
    use quinn::ConnectionError as E;
    assert!(close_is_path_loss(&E::TimedOut), "an idle timeout is a lost path");
    assert!(close_is_path_loss(&E::Reset), "a reset is a lost path");
    assert!(!close_is_path_loss(&E::LocallyClosed), "our own close is chosen");
    let app = quinn::ApplicationClose { error_code: quinn::VarInt::from_u32(0), reason: Default::default() };
    assert!(!close_is_path_loss(&E::ApplicationClosed(app)), "the peer's close is chosen");
    let life = path_life_at(1_000, 0, 5_002);
    assert_eq!((life.lived_ms, life.lost), (4_002, false), "not stamped, not lost");
    let life = path_life_at(1_000, 5_000, 9_000);
    assert_eq!((life.lived_ms, life.lost), (4_000, true), "stamped at the loss: lived to it");
}

/// `path_life` asks the connection, as `is_alive` does, before it reads the
/// reader's stamp: the reader alone was the race.
#[test]
fn path_life_reads_the_connections_close_reason() {
    let src = tunlion_source_scan::source!("../direct.rs");
    let at = src.find("fn path_life(&self)").expect("path_life");
    let body = &src[at..at + src[at..].find("\n    }\n").expect("its end")];
    assert!(body.contains("self.conn.close_reason()"), "{body}");
    assert!(body.contains("record_path_end("), "{body}");
}

/// The far end of a dropped path, before its reader has recorded the loss:
/// the peer drops the path (the test path drop), the connection here reads
/// closed, and how the path ended must already say lost. Here the reader is
/// never started, which is the order direct-flap F1 on f89821ccd met by 2 ms
/// (the verdict ended the link before the reader stamped the loss) held for
/// as long as the test looks. Before the fix `path_life` read only the
/// reader's stamp and said "not lost", so the death struck nothing.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn the_far_end_of_a_dropped_path_reads_lost_before_its_reader_runs() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let ((conn_d, send_d, recv_d), (conn_a, send_a, recv_a)) = connected_pair().await;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let ours = make_transport_unread("peer".into(), conn_a.clone(), send_a, recv_a, tx, true, None, None);
        let t = ours.transport().clone();
        drop((send_d, recv_d));
        conn_d.close(TEST_PATH_DROP_CODE.into(), b"test path drop");
        assert!(within(|| !t.is_alive(), 5_000).await, "the far end never saw the close");
        let life = t.path_life().expect("a direct link tracks its path");
        assert!(life.lost, "a path the peer dropped read as a chosen end before the reader ran");
        assert!(life.lived_ms < 5_000, "lived to the loss, not to now");
        let again = t.path_life().unwrap();
        assert!(again.lost, "the loss is recorded once read");
        drop(ours);
    })
    .await
    .expect("the test did not finish within 20s (a stall must FAIL here)");
}

/// `connected_pair`, with each end's endpoint: a test that runs the link's
/// endpoint watcher (`keep_endpoint_alive`) needs the endpoint it closes.
async fn connected_pair_eps() -> (
    (quinn::Endpoint, quinn::Connection, SendStream, RecvStream),
    (quinn::Endpoint, quinn::Connection, SendStream, RecvStream),
) {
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
        ((dial_ep, conn, send_d, recv_d), (acc_ep, incoming, send_a, recv_a))
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), exchange)
        .await
        .expect("connected_pair_eps: the handshake did not complete within 20s")
}

/// The far end of a dropped path reads it as lost whichever of its readers
/// looks first. Both orders on one pair each:
/// - the link's end is read before the endpoint watcher has run (the verdict
///   ended the link 2 ms before the reader recorded the loss: direct-flap F1
///   on f89821ccd);
/// - the endpoint watcher ran first and closed the endpoint, which quinn
///   reports to every later reader as LocallyClosed, a close this end chose
///   (the second miss: "lived=4057ms lost=false class=Neutral", no strike).
/// Before the fix the first order read "not lost"; the second still did with
/// only the close-reason read, until the watcher recorded the end before
/// closing the endpoint.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn a_dropped_path_reads_lost_in_either_order() {
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        for watcher_first in [false, true] {
            let ((_dial_ep, conn_d, send_d, recv_d), (acc_ep, conn_a, send_a, recv_a)) = connected_pair_eps().await;
            let lost_at = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            if watcher_first {
                keep_endpoint_alive(acc_ep.clone(), &conn_a, "test", Some(lost_at.clone()), true);
            }
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let ours = make_transport_unread_with(
                "peer".into(), conn_a.clone(), send_a, recv_a, tx, true, None, None, lost_at.clone(),
            );
            let t = ours.transport().clone();
            drop((send_d, recv_d));
            conn_d.close(TEST_PATH_DROP_CODE.into(), b"test path drop");
            if watcher_first {
                // The watcher has closed the endpoint: this connection now
                // reports our own close to anyone who reads it.
                assert!(
                    within(|| matches!(conn_a.close_reason(), Some(quinn::ConnectionError::LocallyClosed)), 5_000).await,
                    "the watcher never closed the endpoint"
                );
            } else {
                assert!(within(|| !t.is_alive(), 5_000).await, "the far end never saw the close");
            }
            let life = t.path_life().expect("a direct link tracks its path");
            assert!(life.lost, "watcher_first={watcher_first}: a dropped path read as a chosen end");
            if !watcher_first {
                keep_endpoint_alive(acc_ep.clone(), &conn_a, "test", Some(lost_at.clone()), true);
            }
            drop(ours);
        }
    })
    .await
    .expect("the test did not finish within 40s (a stall must FAIL here)");
}

/// Review finding 4: a claimed address counts as "never answered" only when
/// it was dialed, heard nothing back, and ran long enough: at least a second,
/// and three round trips of the path that won instead.
#[test]
fn no_answer_needs_a_dial_that_heard_nothing_for_long_enough() {
    let s = std::time::Duration::from_secs;
    let ms = std::time::Duration::from_millis;
    let silent = AtomicBool::new(false);
    let heard = AtomicBool::new(true);
    assert!(!no_answer(None, s(10), None), "never dialed");
    assert!(!no_answer(Some(&heard), s(10), None), "it answered (a handshake or a refusal)");
    assert!(!no_answer(Some(&silent), ms(500), None), "cut short");
    assert!(no_answer(Some(&silent), s(5), None), "the race ran to its budget in silence");
    assert!(!no_answer(Some(&silent), s(2), Some(s(1))), "a relay at 1 s RTT won before three of its round trips");
    assert!(no_answer(Some(&silent), ms(3100), Some(s(1))));
    assert!(no_answer(Some(&silent), ms(1200), Some(ms(20))), "a fast relay: the one-second floor");
}

/// The race marks the claimed address unanswered only after dialing it and
/// hearing nothing: a silent port does, a listening peer does not.
#[tokio::test]
async fn the_claimed_address_is_named_only_after_it_stayed_silent() {
    let run = async {
        let silent_port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent: SocketAddr = silent_port.local_addr().unwrap();
        let (ep, _) = bind_endpoint().expect("our endpoint");
        #[cfg(feature = "sim")]
        let ep = BoundEndpoint::Real(ep);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let dialed = Arc::new(AtomicBool::new(false));
        let won = race_connect_legs(
            &crate::TransportContext::default(),
            ep,
            None,
            None,
            vec![silent.to_string()],
            "secret",
            "sid-peer".to_string(),
            AttemptId::next(),
            "uid-me".to_string(),
            "uid-peer".to_string(),
            "sid-me".to_string(),
            tx,
            "direct-quic",
            Some(silent),
            dialed.clone(),
            Arc::new(AtomicBool::new(false)),
            RefusalSlot::default(),
            Vec::new(),
        )
        .await;
        assert!(won.is_none());
        assert!(dialed.load(Ordering::Relaxed), "a silent claimed address is named after the race");
        drop(silent_port);
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), run).await.expect("the race ends at its budget");
}
