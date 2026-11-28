use super::*;
use super::resolve::{cached_addrs_from_doc, host_port_from_url};
use super::signaling::{roster_from_ack, spawn_signal_forwarder};

/// A waking sink puts the event straight on the channel (no task, so it
/// is there when `send` returns), wakes once until the consumer clears
/// `pending`, and on a closed channel neither queues nor wakes.
#[test]
fn a_waking_sink_queues_directly_and_wakes_once_per_clear() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let (wake_tx, mut wake_rx) = mpsc::unbounded_channel::<Ev>();
    let pending = Arc::new(AtomicBool::new(false));
    let sink = EvSink::waking(tx, wake_tx, pending.clone());
    for i in 0..3 {
        sink.send(Ev::Control("p".into(), json!({ "i": i }))).unwrap();
    }
    for i in 0..3 {
        match rx.try_recv() {
            Ok(Ev::Control(_, v)) => assert_eq!(v["i"], i),
            _ => panic!("event {i} was not queued synchronously"),
        }
    }
    assert!(matches!(wake_rx.try_recv(), Ok(Ev::BuildWake)));
    assert!(wake_rx.try_recv().is_err(), "more than one wake before a clear");

    pending.store(false, Ordering::SeqCst);
    sink.send(Ev::Control("p".into(), json!({}))).unwrap();
    assert!(matches!(wake_rx.try_recv(), Ok(Ev::BuildWake)), "the clear must re-arm");

    pending.store(false, Ordering::SeqCst);
    drop(rx);
    assert!(sink.send(Ev::Control("p".into(), json!({}))).is_err());
    assert!(wake_rx.try_recv().is_err(), "a closed channel woke the consumer");
}

/// A plain sink is the bare channel: no wake channel, nothing else sent.
#[test]
fn a_plain_sink_only_queues() {
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let sink: EvSink = tx.into();
    sink.send(Ev::BuildWake).unwrap();
    assert!(matches!(rx.try_recv(), Ok(Ev::BuildWake)));
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_live_connection_keeps_its_remote_dtls_fingerprint() {
    // First description records it.
    assert_eq!(next_remote_fingerprint(None, Some("AA".into())).unwrap().as_deref(), Some("AA"));
    // A renegotiation naming the same certificate is accepted.
    assert_eq!(next_remote_fingerprint(Some("AA"), Some("AA".into())).unwrap().as_deref(), Some("AA"));
    // Once recorded, a description without one is refused.
    assert!(next_remote_fingerprint(Some("AA"), None).is_err());
    // Before anything is recorded, a missing one records nothing.
    assert_eq!(next_remote_fingerprint(None, None).unwrap(), None);
    // A different certificate on the same connection is refused.
    assert!(next_remote_fingerprint(Some("AA"), Some("BB".into())).is_err());
}

struct StubTransport;

#[async_trait]
impl Transport for StubTransport {
    async fn send_control(&self, _msg: &Value) -> Result<()> {
        Ok(())
    }
    async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
        Ok(())
    }
    async fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn max_payload(&self) -> usize {
        1024
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// A channel that reproduces webrtc-sctp's duplicate-SSN merge: a write
/// that starts while another is in flight joins the open message instead
/// of becoming its own. The gate must prevent the overlap, so every JSON
/// control arrives intact and alone. Without the gate this fails exactly
/// the way the pty revision flow did: `{...}{...}` in one frame, both
/// controls dropped by the single-document decoder, then a timeout.
#[derive(Default)]
struct MergingChannel {
    messages: std::sync::Mutex<Vec<Vec<u8>>>,
    writing: std::sync::atomic::AtomicBool,
}

impl MergingChannel {
    async fn write(&self, bytes: &[u8]) {
        if self.writing.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let mut messages = self.messages.lock().unwrap();
            messages
                .last_mut()
                .expect("a message to merge into")
                .extend_from_slice(bytes);
            self.writing.store(false, std::sync::atomic::Ordering::SeqCst);
            return;
        }
        self.messages.lock().unwrap().push(bytes.to_vec());
        tokio::task::yield_now().await;
        self.writing.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// CONTRACT ONLY: a source-bearing transport's readiness envelope. This
/// pins `Ev::sourced_channel_ready`, not the production
/// `DataChannelTransport` wiring (it could pass before that fix). The real
/// constructor regression is `real_data_channel_transport_exposes_its_build_source`.
struct SourcedWebRtcStub {
    source: SourceId,
}

#[async_trait]
impl Transport for SourcedWebRtcStub {
    async fn send_control(&self, _msg: &Value) -> Result<()> {
        Ok(())
    }
    async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
        Ok(())
    }
    async fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn max_payload(&self) -> usize {
        MAX_DC_PAYLOAD
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn source_id(&self) -> Option<SourceId> {
        Some(self.source)
    }
}

#[test]
fn data_channel_readiness_carries_the_build_source() {
    let source = SourceId::next();
    let transport: Arc<dyn Transport> = Arc::new(SourcedWebRtcStub { source });
    assert_eq!(transport.source_id(), Some(source), "the build source was not exposed");
    assert_eq!(transport.attempt_id(), None, "WebRTC invented a direct attempt identity");

    let ready = Ev::sourced_channel_ready("webrtc".into(), transport.clone());
    let Ev::Sourced { pid, source: tagged, inner } = ready else {
        panic!("an untagged readiness event is dropped by the exact-source gate");
    };
    assert_eq!(pid, "webrtc");
    assert_eq!(tagged, source, "the callback source is not the transport's build source");
    let Ev::ChannelReady(inner_pid, inner_transport) = *inner else {
        panic!("the sourced envelope must wrap ChannelReady");
    };
    assert_eq!(inner_pid, "webrtc");
    assert!(Arc::ptr_eq(&inner_transport, &transport), "the callback transport was replaced");
}

/// An actual `webrtc-data` channel over an in-memory SCTP association pair
/// (the public `webrtc::util` Bridge seam, no ICE/network), wrapped in the
/// production `DataChannelTransport`. Returns its source and `dead` latch.
async fn real_data_channel_transport() -> (Arc<dyn Transport>, SourceId, DcLatches) {
    use webrtc::data::data_channel::Config as DataChannelConfig;
    use webrtc::sctp::association::{Association as SctpAssociation, Config as SctpConfig};
    use webrtc::util::conn::conn_bridge::Bridge;

    let (bridge, ca, cb) = Bridge::new(0, None, None);
    let ticker = {
        let bridge = bridge.clone();
        tokio::spawn(async move {
            loop {
                bridge.tick().await;
                tokio::task::yield_now().await;
            }
        })
    };
    let config = |name: &str, net_conn: Arc<dyn webrtc::util::Conn + Send + Sync>| SctpConfig {
        net_conn,
        max_receive_buffer_size: 0,
        max_message_size: 0,
        name: name.into(),
        remote_port: 5000,
        local_port: 5000,
    };
    let (client, server) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            SctpAssociation::client(config("client", Arc::new(ca))),
            SctpAssociation::server(config("server", Arc::new(cb))),
        )
    }).await.expect("in-memory SCTP handshake timed out");
    let client = Arc::new(client.expect("sctp client handshake"));
    let _server = Arc::new(server.expect("sctp server handshake"));
    let raw = tokio::time::timeout(Duration::from_secs(5), RawDataChannel::dial(
        &client,
        100,
        DataChannelConfig { label: "filament".into(), ..Default::default() },
    ))
    .await
    .expect("in-memory data channel timed out")
    .expect("a real data channel");
    ticker.abort();
    let _ = ticker.await;

    let source = SourceId::next();
    let latches = DcLatches {
        dead: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        last_heard: Arc::new(std::sync::atomic::AtomicU64::new(now_ms())),
        peer_keepalives: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let (l3_out_tx, _l3_out_rx) = mpsc::channel(1);
    let (_l3_in_tx, l3_in_rx) = mpsc::channel(1);
    let transport: Arc<dyn Transport> = Arc::new(DataChannelTransport {
        raw: Arc::new(raw),
        source,
        drained: Arc::new(Notify::new()),
        dead: latches.dead.clone(),
        last_activity: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        last_heard: latches.last_heard.clone(),
        first_data: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        peer_keepalives: latches.peer_keepalives.clone(),
        answerer: false,
        write_gate: Arc::new(WriteGate::new()),
        l3_in: Mutex::new(l3_in_rx),
        l3_out: l3_out_tx,
    });
    (transport, source, latches)
}

/// The shared state a real `DataChannelTransport`'s tasks write.
struct DcLatches {
    dead: Arc<std::sync::atomic::AtomicBool>,
    last_heard: Arc<std::sync::atomic::AtomicU64>,
    peer_keepalives: Arc<std::sync::atomic::AtomicBool>,
}

/// REAL constructor regression: build an actual `webrtc-data` channel over
/// an in-memory SCTP association pair (the public `webrtc::util` Bridge
/// seam, no ICE/network), wrap it in the production
/// `DataChannelTransport`, and prove the getter returns the build source.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_data_channel_transport_exposes_its_build_source() {
    let (transport, source, _dead) = real_data_channel_transport().await;
    assert!(
        transport.as_any().is::<DataChannelTransport>(),
        "the fixture built a different transport"
    );
    assert_eq!(transport.source_id(), Some(source), "the build source was not exposed");
    assert_eq!(transport.attempt_id(), None, "WebRTC invented a direct attempt identity");

    let ready = Ev::sourced_channel_ready("webrtc".into(), transport.clone());
    let Ev::Sourced { pid, source: tagged, inner } = ready else {
        panic!("an untagged readiness event is dropped by the exact-source gate");
    };
    assert_eq!(pid, "webrtc");
    assert_eq!(tagged, source, "readiness did not carry the build source");
    let Ev::ChannelReady(inner_pid, inner_transport) = *inner else {
        panic!("the sourced envelope must wrap ChannelReady");
    };
    assert_eq!(inner_pid, "webrtc");
    assert!(Arc::ptr_eq(&inner_transport, &transport), "re-emit swapped the transport");
}

/// The REAL transport answers the strict question through the trait. A
/// channel that latched dead (here as a write the association never
/// acknowledged latches it) kept the trait default `is_dead() == false`
/// while `is_alive()` said false, so every caller that asked `is_dead()`
/// (reconcile, re-dial gates, the fresh-responder check for a re-dialed
/// peer) went on treating it as serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_latched_data_channel_is_dead_through_the_trait() {
    let (transport, _source, latches) = real_data_channel_transport().await;
    assert!(!transport.is_dead() && transport.is_alive(), "a fresh channel reads dead");
    latches.dead.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(transport.is_dead(), "a latched channel reads not-dead through the trait");
    assert!(!transport.is_alive());
    assert_eq!(transport.heard_ms(), Some(u64::MAX));
    assert!(transport.send_control(&json!({ "type": "ping" })).await.is_err());
}

/// The half-open link, on the real transport: a CLI peer (it keepalives)
/// reports how long it has been silent, a browser peer (no keepalive)
/// reports nothing, and `sever` latches the channel dead through the trait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_cli_peer_is_reported_and_severable() {
    use std::sync::atomic::Ordering::Relaxed;
    // `now_ms` counts from a process-wide monotonic epoch, so a test can
    // only make a peer older by moving `last_heard` back to that epoch.
    let (browser, _, b) = real_data_channel_transport().await;
    b.last_heard.store(0, Relaxed);
    assert_eq!(browser.keepalive_silence_ms(), None, "a quiet browser peer was judged by its silence");
    assert!(!browser.is_dead(), "silence alone latched a channel");

    let (cli, _, c) = real_data_channel_transport().await;
    c.peer_keepalives.store(true, Relaxed);
    let fresh = cli.keepalive_silence_ms().expect("a CLI peer reports its silence");
    assert!(!peer_silent(Some(fresh)), "a CLI peer heard just now reads silent: {fresh}ms");
    c.last_heard.store(0, Relaxed);
    let before = now_ms();
    let old = cli.keepalive_silence_ms().expect("a CLI peer reports its silence");
    assert!(old >= before, "silence is not measured from the last word: {old}ms < {before}ms");
    assert!(!cli.is_dead(), "silence alone latched a channel");
    cli.sever();
    assert!(cli.is_dead() && !cli.is_alive(), "sever did not latch the channel dead");
    assert!(c.dead.load(Relaxed));
    assert_eq!(cli.keepalive_silence_ms(), Some(u64::MAX), "a severed channel reads heard");
    assert!(cli.send_control(&json!({ "type": "ping" })).await.is_err());
}

/// The half-open bound: past `DC_WRITE_STALL` plus a keepalive period, so
/// the peer's own write-stall latch fires first; nothing is silent without
/// a keepalive to miss.
/// Finding 83e2d5588e: no acknowledgement for `DC_WRITE_STALL` is a dead
/// peer only when the peer is silent too (or sends no keepalive to tell);
/// a peer still heard from gets until `DC_ACK_CEILING`.
#[test]
fn a_slow_association_with_a_live_peer_is_not_dead() {
    let s = |secs: u64| std::time::Duration::from_secs(secs);
    let stall = DC_WRITE_STALL.as_secs();
    let heard = Some(2_000);
    let silent = Some(DC_WRITE_STALL.as_millis() as u64);
    // Under the stall bound nothing is dead, silent or not.
    assert!(!ack_stall_is_dead(s(stall - 1), silent));
    assert!(!ack_stall_is_dead(s(stall - 1), None));
    // Past it: a killed peer (silent) and an untracked one end as before.
    assert!(ack_stall_is_dead(s(stall), silent));
    assert!(ack_stall_is_dead(s(stall), None));
    // A peer heard just now is in SCTP's backoff, not gone.
    assert!(!ack_stall_is_dead(s(stall), heard));
    assert!(!ack_stall_is_dead(DC_ACK_CEILING - s(1), heard));
    // Heard, but nothing acknowledged for the ceiling: a one-way path.
    assert!(ack_stall_is_dead(DC_ACK_CEILING, heard));
    assert!(DC_ACK_CEILING > DC_WRITE_STALL && DC_ACK_CEILING > DC_PEER_SILENT);
}

#[test]
fn a_silent_keepalive_peer_is_half_open() {
    let bound = DC_PEER_SILENT.as_millis() as u64;
    assert!(bound >= DC_WRITE_STALL.as_millis() as u64 + DC_KEEPALIVE.as_millis() as u64);
    assert!(!peer_silent(Some(0)));
    assert!(!peer_silent(Some(bound - 1)));
    assert!(peer_silent(Some(bound)));
    assert!(peer_silent(Some(u64::MAX)));
    assert!(!peer_silent(None));
    assert!(is_keepalive(&json!({ "type": "ping", "reason": "keepalive" })));
    assert!(!is_keepalive(&json!({ "type": "ping", "v": 1, "reason": "stall-probe" })));
    assert!(!is_keepalive(&json!({ "type": "state", "v": 1 })));
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writes_keep_one_control_per_message() {
    for round in 0..100 {
        let gate = Arc::new(WriteGate::new());
        let channel = Arc::new(MergingChannel::default());
        let mut writers = Vec::new();
        for sid in 0..16u64 {
            let gate = gate.clone();
            let channel = channel.clone();
            writers.push(tokio::spawn(async move {
                let frame = json!({"type":"l2-open-ack","sid":sid,"credit":0}).to_string();
                gate.write(channel.write(frame.as_bytes())).await;
            }));
        }
        for writer in writers {
            writer.await.unwrap();
        }
        let messages = channel.messages.lock().unwrap();
        assert_eq!(messages.len(), 16, "round {round}: two writes shared one message");
        let mut sids: Vec<u64> = messages
            .iter()
            .map(|message| {
                let frame = crate::control_limits::decode_control(message)
                    .unwrap_or_else(|| panic!(
                        "round {round}: merged frame is not one control: {}",
                        String::from_utf8_lossy(message)
                    ));
                frame["sid"].as_u64().expect("ack sid")
            })
            .collect();
        sids.sort_unstable();
        assert_eq!(sids, (0..16).collect::<Vec<_>>(), "round {round}: acks lost or reordered");
        drop(messages);
    }
}

/// A wedged producer holding the gate must not park every later write. The
/// bounded callers give up inside their stall and tear the producer down;
/// this pins that a later write can never wait forever, and that releasing
/// the holder lets the next write proceed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_writer_cannot_park_a_later_write_past_the_bound() {
    let gate = Arc::new(WriteGate::new());
    let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let holder = {
        let gate = gate.clone();
        tokio::spawn(async move {
            let _open = gate.0.lock().await;
            let _ = held_tx.send(());
            let _ = release_rx.await;
        })
    };
    held_rx.await.expect("holder took the gate");

    let started = crate::clock::Instant::now();
    let stalled = write_within(
        &gate,
        std::time::Duration::from_millis(100),
        std::future::ready(Ok::<u8, std::io::Error>(1)),
    )
    .await;
    assert!(stalled.is_none(), "a later write waited out a stalled holder instead of its bound");
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "the bound did not fire");

    let _ = release_tx.send(());
    holder.await.unwrap();
    assert!(
        matches!(
            write_within(&gate, std::time::Duration::from_secs(1), std::future::ready(Ok::<u8, std::io::Error>(1))).await,
            Some(Ok(1))
        ),
        "the gate stayed locked after its holder finished"
    );
}

/// The join hang: a frame the peer wrote the instant ITS side opened is
/// already buffered when ours opens, so our reader forwards it at once. The
/// consumer must still see ChannelReady first, or it handles the frame on a
/// link with no transport and drops it (the enrolment request, lost without
/// a word, left `tunlion join` waiting out its deadline). The reader here
/// does exactly that, forwarding on its first poll from another worker
/// thread, and the check runs many times because the old order lost only
/// a race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_ready_is_queued_before_any_control_from_the_peer() {
    for round in 0..200 {
        let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
        let reader_tx = tx.clone();
        let reader = async move {
            let _ = reader_tx.send(Ev::Control(
                "peer".into(),
                json!({ "type": "identity-auth-key-enroll-request" }),
            ));
        };
        let transport: Arc<dyn Transport> = Arc::new(StubTransport);
        announce_then_read(
            &tx.clone().into(),
            Some(Ev::ChannelReady("peer".into(), transport)),
            reader,
        );
        let first = rx.recv().await.expect("an event");
        assert!(
            matches!(first, Ev::ChannelReady(ref p, _) if p == "peer"),
            "round {round}: a Control from the peer was queued before its ChannelReady"
        );
        let second = rx.recv().await.expect("the reader's frame");
        assert!(
            matches!(second, Ev::Control(ref p, _) if p == "peer"),
            "round {round}: the buffered frame must still be delivered, after ChannelReady"
        );
    }
}

// -------------------------------------------------- signaling ownership --

/// Build a `Signaling` around a loopback client and a forwarder fed by a
/// channel the test controls, so its ownership semantics can be exercised
/// without a signaling server. The far socket keeps emits from failing.
async fn owned_test_signaling() -> (
    Signaling,
    mpsc::UnboundedSender<filament_signal::Incoming>,
    mpsc::UnboundedReceiver<Ev>,
    tokio::net::TcpStream,
) {
    let (sio, far) = filament_signal::Client::loopback().await.unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (raw_tx, raw_rx) = mpsc::unbounded_channel::<filament_signal::Incoming>();
    let (tx, rx) = mpsc::unbounded_channel::<Ev>();
    let forwarder = spawn_signal_forwarder(raw_rx, tx, stop.clone());
    let sig = Signaling {
        client: sio,
        stop,
        task: std::sync::Mutex::new(Some(forwarder)),
        shutdown_gate: Mutex::new(()),
        owns_task: std::sync::atomic::AtomicBool::new(true),
    };
    (sig, raw_tx, rx, far)
}

/// The forwarder maps every modeled packet and drops unmodeled ones, and a
/// `Down` still carries the connection id it belongs to.
#[tokio::test]
async fn signal_forwarder_maps_modeled_events_and_drops_unknown_ones() {
    let (raw_tx, raw_rx) = mpsc::unbounded_channel::<filament_signal::Incoming>();
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task = spawn_signal_forwarder(raw_rx, tx, stop.clone());

    raw_tx
        .send(filament_signal::Incoming::Event {
            name: "welcome".into(),
            data: json!({ "sid": "s" }),
        })
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a modeled event must be forwarded")
        .expect("channel open");
    assert!(matches!(ev, Ev::Welcome(_)), "welcome must map to Ev::Welcome");

    // An event a newer server added must be dropped, not surfaced. A
    // following `Down` is the marker that the unknown packet was passed
    // over rather than merely slow.
    raw_tx
        .send(filament_signal::Incoming::Event {
            name: "added-by-a-newer-server".into(),
            data: json!({}),
        })
        .unwrap();
    raw_tx
        .send(filament_signal::Incoming::Down { conn: 7, reason: "test".into() })
        .unwrap();
    let next = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("Down must be forwarded")
        .expect("channel open");
    assert!(
        matches!(next, Ev::SignalingDown(ref r, 7) if r == "test"),
        "an unmodeled event must be dropped, not surfaced"
    );

    stop.store(true, std::sync::atomic::Ordering::Release);
    drop(raw_tx);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("forwarder must exit")
        .unwrap();
}

/// A stop set before the packet is read suppresses it: the forwarder checks
/// the flag BEFORE forwarding, so a packet already queued when the
/// connection was torn down is never delivered.
#[tokio::test]
async fn signal_forwarder_drops_a_queued_packet_once_stopped() {
    let (raw_tx, raw_rx) = mpsc::unbounded_channel::<filament_signal::Incoming>();
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let task = spawn_signal_forwarder(raw_rx, tx, stop);
    raw_tx
        .send(filament_signal::Incoming::Event { name: "signal".into(), data: json!({}) })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("forwarder must exit")
        .unwrap();
    assert!(
        rx.try_recv().is_err(),
        "a stopped forwarder must not emit the queued packet"
    );
}

/// `shutdown` joins the forwarder; after it returns nothing more is emitted,
/// and repeated or concurrent shutdowns are safe.
#[tokio::test]
async fn signaling_shutdown_joins_the_forwarder_and_is_idempotent() {
    let (sig, raw_tx, mut rx, _far) = owned_test_signaling().await;
    raw_tx
        .send(filament_signal::Incoming::Event { name: "welcome".into(), data: json!({}) })
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("welcome before shutdown")
        .expect("channel open");
    assert!(matches!(first, Ev::Welcome(_)));

    tokio::time::timeout(Duration::from_secs(5), sig.shutdown())
        .await
        .expect("shutdown must complete");

    // The forwarder is joined and the producer is stopped, so a packet sent
    // now cannot be delivered.
    let _ = raw_tx.send(filament_signal::Incoming::Event {
        name: "signal".into(),
        data: json!({}),
    });
    assert!(rx.try_recv().is_err(), "no event may be emitted after shutdown");

    // Idempotent, and safe from two callers at once.
    tokio::time::timeout(Duration::from_secs(5), sig.shutdown())
        .await
        .expect("repeat shutdown must complete");
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(sig.shutdown(), sig.shutdown());
    })
    .await
    .expect("concurrent shutdown must complete");
    assert!(rx.try_recv().is_err());
}

/// Each connection is its own generation: the id is stable on the handle and
/// differs between two connects, so a re-dial never looks like the
/// connection it replaced.
#[tokio::test]
async fn signaling_generation_is_the_connection_id() {
    let (a, _raw_a, _rx_a, _far_a) = owned_test_signaling().await;
    let (b, _raw_b, _rx_b, _far_b) = owned_test_signaling().await;
    assert_eq!(a.generation(), a.client().id());
    assert_ne!(a.generation(), b.generation(), "two connects are two generations");
}

/// The compatibility path hands back the bare client and leaves the forwarder
/// running: events keep flowing exactly as before this handle existed.
#[tokio::test]
async fn into_client_keeps_the_forwarder_running() {
    let (sig, raw_tx, mut rx, _far) = owned_test_signaling().await;
    let client = sig.into_client();
    let _ = client.id();
    raw_tx
        .send(filament_signal::Incoming::Event { name: "synced".into(), data: json!({}) })
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a detached forwarder keeps forwarding")
        .expect("channel open");
    assert!(matches!(ev, Ev::Synced(_)));
}

/// A failed connect cancels and joins the forwarder instead of leaving a task
/// behind: the startup-failure half of the ownership contract.
#[tokio::test]
async fn connect_signaling_owned_cleans_up_on_startup_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Accept, then drop at once: the websocket handshake can never
        // complete.
        let (socket, _) = listener.accept().await.unwrap();
        drop(socket);
    });
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let result = tokio::time::timeout(
        Duration::from_secs(25),
        connect_signaling_owned(
            &crate::TransportContext::default(),
            &format!("http://{addr}"),
            tx,
        ),
    )
    .await
    .expect("connect must not hang on a server that closes");
    assert!(result.is_err(), "connect to a closed server must fail");
    assert!(rx.try_recv().is_err(), "a failed connect must emit nothing");
    server.await.unwrap();
}

/// A link closed while opening announces nothing, but its reader still runs
/// (it drains the channel and marks it dead), so nothing is leaked or stuck.
#[tokio::test]
async fn a_closed_channel_announces_nothing_but_still_reads() {
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    let (ran_tx, ran_rx) = tokio::sync::oneshot::channel::<()>();
    announce_then_read(&tx.clone().into(), None, async move {
        let _ = ran_tx.send(());
    });
    tokio::time::timeout(Duration::from_secs(5), ran_rx)
        .await
        .expect("the reader must run even when nothing is announced")
        .expect("reader signalled");
    assert!(rx.try_recv().is_err(), "a closed channel must not announce ChannelReady");
}

#[test]
fn c3_defers_once_for_ice_to_pc_handoff_only() {
    assert!(c3_needs_handoff_grace(
        RTCPeerConnectionState::Connecting,
        RTCIceConnectionState::Connected,
    ));
    assert!(c3_needs_handoff_grace(
        RTCPeerConnectionState::Connecting,
        RTCIceConnectionState::Completed,
    ));
    assert!(!c3_needs_handoff_grace(
        RTCPeerConnectionState::Connected,
        RTCIceConnectionState::Connected,
    ));
    assert!(!c3_needs_handoff_grace(
        RTCPeerConnectionState::Connecting,
        RTCIceConnectionState::Checking,
    ));
}

/// The establish timer keeps a connection whose ICE has heard the far end
/// and abandons one that has not.
#[test]
fn ice_progressing_is_checking_or_connected_only() {
    for s in [
        RTCIceConnectionState::Checking,
        RTCIceConnectionState::Connected,
        RTCIceConnectionState::Completed,
    ] {
        assert!(ice_progressing(s), "{s} is progress");
    }
    for s in [
        RTCIceConnectionState::New,
        RTCIceConnectionState::Disconnected,
        RTCIceConnectionState::Failed,
        RTCIceConnectionState::Closed,
    ] {
        assert!(!ice_progressing(s), "{s} is not progress");
    }
}

/// A reflexive local candidate resolves its interface from its base, not
/// from the public mapping no interface owns ("direct over ?").
#[test]
fn reflexive_local_candidate_resolves_by_its_base() {
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Srflx, "74.152.64.39", "10.0.0.4"),
        "10.0.0.4"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Prflx, "74.152.64.39", "10.0.0.4"),
        "10.0.0.4"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Srflx, "74.152.64.39", "0.0.0.0"),
        "74.152.64.39",
        "an unspecified base is not an interface"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Srflx, "74.152.64.39", ""),
        "74.152.64.39"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Host, "10.0.0.4", "1.2.3.4"),
        "10.0.0.4",
        "a host candidate is its own interface address"
    );
}

/// With no usable base, a reflexive candidate falls back to the source the
/// OS routes to the remote from (loopback here, so no network is needed).
/// A host candidate never takes the fallback.
#[test]
fn reflexive_candidate_without_base_uses_the_routed_source() {
    assert_eq!(
        selected_local_iface_addr(RTCIceCandidateType::Srflx, "74.152.64.39", "", "127.0.0.1", 9),
        "127.0.0.1"
    );
    assert_eq!(
        selected_local_iface_addr(RTCIceCandidateType::Srflx, "74.152.64.39", "10.0.0.4", "127.0.0.1", 9),
        "10.0.0.4",
        "a usable base wins over the routed source"
    );
    assert_eq!(
        selected_local_iface_addr(RTCIceCandidateType::Host, "10.0.0.4", "", "127.0.0.1", 9),
        "10.0.0.4"
    );
}

#[test]
fn polite_role_prefers_uid_then_sid() {
    // Distinct uids: lexical comparison of uids decides (mirrors webrtc.js).
    assert!(polite_role("uid-z", "uid-a", "s1", "s9").unwrap());
    assert!(!polite_role("uid-a", "uid-z", "s9", "s1").unwrap());
    assert!(polite_role("u", "u", "s9", "s1").unwrap());
}

#[test]
fn polite_role_is_antisymmetric_for_all_distinct_tuples() {
    let xor = |a: bool, b: bool| assert_ne!(a, b, "exactly one side must be polite");

    xor(
        polite_role("uid-a", "uid-b", "sid-a", "sid-b").unwrap(),
        polite_role("uid-b", "uid-a", "sid-b", "sid-a").unwrap(),
    );
    xor(
        polite_role("uid-z", "uid-a", "sid-a", "sid-b").unwrap(),
        polite_role("uid-a", "uid-z", "sid-b", "sid-a").unwrap(),
    );
    xor(
        polite_role("same-user", "same-user", "sid-a", "sid-b").unwrap(),
        polite_role("same-user", "same-user", "sid-b", "sid-a").unwrap(),
    );
    xor(
        polite_role("uid-a", "uid-b", "sid-z", "sid-a").unwrap(),
        polite_role("uid-b", "uid-a", "sid-a", "sid-z").unwrap(),
    );
}

#[test]
fn polite_role_rejects_equal_identity_tuple() {
    assert!(polite_role("same", "same", "sid", "sid").is_err());
}

#[test]
fn polite_role_rejects_non_ascii_uid() {
    assert!(polite_role("uid-😀", "uid-a", "sid-a", "sid-b").is_err());
}

#[test]
fn polite_role_rejects_non_ascii_session_id() {
    assert!(polite_role("uid-a", "uid-b", "sid-😀", "sid-b").is_err());
    assert!(polite_role("uid-a", "uid-b", "sid-a", "sid-😀").is_err());
}

#[test]
fn polite_role_legacy_rejects_non_ascii_session_id() {
    assert!(polite_role_legacy("uid-a", None, "sid-😀", "sid-b", "test", false).is_err());
    assert!(polite_role_legacy("uid-a", None, "sid-a", "sid-😀", "test", false).is_err());
}

#[test]
fn roster_from_ack_extracts_present_peers() {
    // A real subscribe ACK: {ok, n, peers:[...]}. Every roster entry is
    // shaped like a known-peer push and must be forwarded.
    let ack = json!({
        "ok": true, "n": 1,
        "peers": [
            {"id": "sidA", "name": "dovm", "uid": "cli-r-1", "channel": "ch"},
            {"id": "sidB", "name": "dovm2", "uid": "cli-r-2", "channel": "ch"}
        ]
    });
    let out = roster_from_ack(&[ack]);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0]["id"], "sidA");
    assert_eq!(out[1]["id"], "sidB");
    assert_eq!(out[0]["channel"], "ch");
}

#[test]
fn host_port_parses_scheme_defaults_and_explicit() {
    assert_eq!(
        host_port_from_url("https://api.tunlion.autumated.com"),
        Some(("api.tunlion.autumated.com".to_string(), 443))
    );
    assert_eq!(
        host_port_from_url("http://example.com/api/config?x=1"),
        Some(("example.com".to_string(), 80))
    );
    assert_eq!(
        host_port_from_url("https://example.com:8443/api/config"),
        Some(("example.com".to_string(), 8443))
    );
    assert_eq!(
        host_port_from_url("wss://relay.example.com"),
        Some(("relay.example.com".to_string(), 443))
    );
    // userinfo is dropped; path/query ignored.
    assert_eq!(
        host_port_from_url("https://user:pass@host.example/path"),
        Some(("host.example".to_string(), 443))
    );
    // IPv6 literal with and without explicit port.
    assert_eq!(
        host_port_from_url("https://[2606:4700::1]:443/api"),
        Some(("2606:4700::1".to_string(), 443))
    );
    assert_eq!(
        host_port_from_url("http://[::1]"),
        Some(("::1".to_string(), 80))
    );
    // Unknown scheme: no default port, decline.
    assert_eq!(host_port_from_url("ftp://example.com"), None);
    assert_eq!(host_port_from_url("not a url"), None);
}

#[test]
fn cached_addrs_select_host_and_apply_port() {
    let doc = json!({
        "api.tunlion.autumated.com": ["104.21.73.85", "172.67.142.8"],
        "other.example": ["10.0.0.1"]
    });
    let mut got = cached_addrs_from_doc(&doc, "api.tunlion.autumated.com", 443);
    got.sort();
    assert_eq!(got.len(), 2);
    assert!(got.contains(&"104.21.73.85:443".parse::<SocketAddr>().unwrap()));
    assert!(got.contains(&"172.67.142.8:443".parse::<SocketAddr>().unwrap()));
    // Other host, different port applied.
    let other = cached_addrs_from_doc(&doc, "other.example", 8443);
    assert_eq!(other, vec!["10.0.0.1:8443".parse::<SocketAddr>().unwrap()]);
}

#[test]
fn cached_addrs_robust_to_missing_or_malformed() {
    // Host absent.
    assert!(cached_addrs_from_doc(&json!({}), "nope.example", 443).is_empty());
    // Entry not an array.
    assert!(cached_addrs_from_doc(&json!({"h": "oops"}), "h", 443).is_empty());
    // Array with junk: only valid IPs survive, no panic.
    let doc = json!({"h": ["not-an-ip", "192.0.2.7", 42, null]});
    assert_eq!(
        cached_addrs_from_doc(&doc, "h", 443),
        vec!["192.0.2.7:443".parse::<SocketAddr>().unwrap()]
    );
}

#[test]
fn roster_from_ack_robust_to_empty_or_missing() {
    // Empty roster (nobody present yet): no entries, no panic.
    assert!(roster_from_ack(&[json!({"ok": true, "n": 1, "peers": []})]).is_empty());
    // `peers` absent entirely (error ack / older server): no entries.
    assert!(roster_from_ack(&[json!({"ok": false, "n": 0})]).is_empty());
    // `peers` present but not an array: ignored, no panic.
    assert!(roster_from_ack(&[json!({"peers": "oops"})]).is_empty());
    // No payload values at all.
    assert!(roster_from_ack(&[]).is_empty());
}
