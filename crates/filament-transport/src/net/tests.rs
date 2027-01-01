use super::*;

const FP_O: &str = "SHA-256 0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29";
const FP_A: &str = "SHA-256 F1:F2:F3:F4:F5:F6:F7:F8:F9:FA:FB:FC:FD:FE:E0:E1:E2:E3:E4:E5:E6:E7:E8:E9:EA:EB:EC:ED:EE:EF:D0:D1";

/// A sealing direction and the opening direction that matches it, from one
/// in-process run of the link key exchange.
fn sealed_pair() -> (Sealer, kex::Opener) {
    let (o, offer) = kex::Offerer::start();
    let (answer, a) = kex::answer(&offer, FP_O, FP_A).expect("an honest offer");
    let (sealer, _) = o.finish(&answer, FP_O, FP_A).expect("an honest answer").split();
    let (_, opener) = a.split();
    (sealer, opener)
}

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
    dc_transport(Arc::new(raw), sealed_pair().0)
}

/// A WebRTC DataChannel names its link by the key-exchange transcript, but
/// proves `fleet-hello`/`l3-announce` with the DTLS fingerprint pair and the
/// per-link nonce challenge: its arbitration binding is not a proof exporter.
#[tokio::test]
async fn a_data_channels_arbitration_binding_is_not_a_proof_exporter() {
    let (t, _, _) = real_data_channel_transport().await;
    assert_eq!(t.channel_binding(), Some(vec![7u8; 32]), "the link arbiter still names every link by its own binding");
    assert!(
        t.proof_exporter().is_none(),
        "a DataChannel's proof binding is the DTLS fingerprint pair plus the challenge nonce"
    );
}

/// The production `DataChannelTransport` around a raw channel that the link
/// key exchange keyed with `sealer`.
fn dc_transport(raw: Arc<RawDataChannel>, sealer: Sealer) -> (Arc<dyn Transport>, SourceId, DcLatches) {
    let source = SourceId::next();
    let latches = DcLatches {
        dead: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        last_heard: Arc::new(std::sync::atomic::AtomicU64::new(now_ms())),
        keepalive_heard: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let (l3_out_tx, _l3_out_rx) = mpsc::channel(1);
    let (_l3_in_tx, l3_in_rx) = mpsc::channel(1);
    let transport: Arc<dyn Transport> = Arc::new(DataChannelTransport {
        binding: [7; 32],
        heartbeat: None,
        pc: std::sync::Weak::new(),
        raw,
        source,
        drained: Arc::new(Notify::new()),
        dead: latches.dead.clone(),
        last_activity: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        last_heard: latches.last_heard.clone(),
        keepalive_heard: latches.keepalive_heard.clone(),
        first_data: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        data_heard: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        answerer: false,
        write_gate: Arc::new(WriteGate::new(sealer)),
        l3_in: Mutex::new(l3_in_rx),
        l3_out: l3_out_tx,
    });
    (transport, source, latches)
}

/// The shared state a real `DataChannelTransport`'s tasks write.
struct DcLatches {
    dead: Arc<std::sync::atomic::AtomicBool>,
    last_heard: Arc<std::sync::atomic::AtomicU64>,
    keepalive_heard: Arc<std::sync::atomic::AtomicBool>,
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

/// The half-open link, on the real transport. A peer's silence on the
/// session channel counts only once it has spoken the keepalive on this link
/// (a device's own, or a page's answer to ours): a page from before the
/// answer (a cached tab, the CLI updated before the site) never has, and an
/// idle web shell from it was cut after 20 s, again after every reconnect
/// (review of merge/0910-roots, H1). Once latched, silence is reported;
/// `sever` latches the channel dead through the trait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_peer_is_reported_and_severable() {
    use std::sync::atomic::Ordering::Relaxed;
    // `now_ms` counts from a process-wide monotonic epoch, so a test can
    // only make a peer older by moving `last_heard` back to that epoch.
    let (browser, _, b) = real_data_channel_transport().await;
    b.last_heard.store(0, Relaxed);
    assert_eq!(browser.keepalive_silence_ms(), None, "a page that never answered a keepalive was judged by its silence");
    assert!(!browser.is_dead(), "silence alone latched a channel");

    let (cli, _, c) = real_data_channel_transport().await;
    assert_eq!(cli.keepalive_silence_ms(), None, "before its first keepalive");
    c.keepalive_heard.store(true, Relaxed);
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

/// A channel whose peer connection was marked closed drops every control and
/// frame it reads, so what it reads is not the peer being heard: its silence
/// grows and the link verdict gives the link up, instead of reading "heard"
/// while every answer a session waits for is dropped.
#[test]
fn a_closed_peer_connection_hears_nothing() {
    let closed = std::sync::atomic::AtomicBool::new(false);
    assert!(heard_counts(&closed));
    closed.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(!heard_counts(&closed));
    // The reader stamps `last_heard` only through this one question.
    let src = tunlion_source_scan::source!("../net.rs");
    let stamps = src.matches("last_heard.store(").count();
    let gated = src.matches("if n > 0) && heard_counts(&closed)").count();
    assert_eq!((stamps, gated), (1, 1), "a second place stamps the peer heard");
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
    // What latches a peer's silence: its keepalive, or a page's answer.
    assert!(is_keepalive(&json!({ "type": "ping", "reason": "keepalive" })));
    assert!(!is_keepalive(&json!({ "type": "ping", "v": 1, "reason": "stall-probe" })));
    assert!(!is_keepalive(&json!({ "type": "state", "v": 1 })));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writes_keep_one_control_per_message() {
    for round in 0..100 {
        let (sealer, mut opener) = sealed_pair();
        let gate = Arc::new(WriteGate::new(sealer));
        let channel = Arc::new(MergingChannel::default());
        let mut writers = Vec::new();
        for sid in 0..16u64 {
            let gate = gate.clone();
            let channel = channel.clone();
            writers.push(tokio::spawn(async move {
                let frame = json!({"type":"l2-open-ack","sid":sid,"credit":0}).to_string();
                gate.send(Kind::Control, frame.as_bytes(), |m| async move {
                    channel.write(&m).await;
                    Ok(())
                })
                .await
                .unwrap();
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
                let (kind, message) = opener
                    .open(message)
                    .unwrap_or_else(|e| panic!("round {round}: a merged message does not open: {e}"));
                assert_eq!(kind, Kind::Control);
                let frame = crate::control_limits::decode_control(&message)
                    .unwrap_or_else(|| panic!(
                        "round {round}: merged frame is not one control: {}",
                        String::from_utf8_lossy(&message)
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
    let gate = Arc::new(WriteGate::new(sealed_pair().0));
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
        Kind::Control,
        b"{}",
        |_| std::future::ready(Ok(())),
    )
    .await;
    assert!(stalled.is_none(), "a later write waited out a stalled holder instead of its bound");
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "the bound did not fire");

    let _ = release_tx.send(());
    holder.await.unwrap();
    assert!(
        matches!(
            write_within(&gate, std::time::Duration::from_secs(1), Kind::Control, b"{}", |_| std::future::ready(Ok(())))
                .await,
            Some(Ok(()))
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

/// The end that offered first answers a later renegotiation (the peer's ICE
/// restart) with the DTLS role it already holds. Two in-process webrtc-rs
/// peer connections, no network needed for the SDP.
#[tokio::test]
async fn the_first_offerer_answers_a_restart_with_its_dtls_role() {
    async fn pc(polite: bool) -> Arc<RTCPeerConnection> {
        let mut se = SettingEngine::default();
        se.set_answering_dtls_role(answering_dtls_role(polite)).unwrap();
        let api = APIBuilder::new().with_setting_engine(se).build();
        Arc::new(api.new_peer_connection(RTCConfiguration::default()).await.unwrap())
    }
    let setup = |sdp: &str| sdp.lines().find(|l| l.starts_with("a=setup:")).unwrap_or("").to_string();
    let first = pc(false).await; // impolite: offers first
    let peer = pc(true).await;
    first.create_data_channel("t", None).await.unwrap();
    let offer = first.create_offer(None).await.unwrap();
    assert_eq!(setup(&offer.sdp), "a=setup:actpass");
    first.set_local_description(offer.clone()).await.unwrap();
    peer.set_remote_description(offer).await.unwrap();
    let answer = peer.create_answer(None).await.unwrap();
    assert_eq!(setup(&answer.sdp), "a=setup:active", "the peer becomes the DTLS client");
    peer.set_local_description(answer.clone()).await.unwrap();
    first.set_remote_description(answer).await.unwrap();

    // The peer renegotiates (as an ICE restart does); the first offerer answers.
    let restart = peer.create_offer(None).await.unwrap();
    peer.set_local_description(restart.clone()).await.unwrap();
    first.set_remote_description(restart).await.unwrap();
    let reanswer = first.create_answer(None).await.unwrap();
    assert_eq!(setup(&reanswer.sdp), "a=setup:passive", "still the DTLS server");
    let _ = first.close().await;
    let _ = peer.close().await;
}

#[tokio::test]
async fn keyed_data_channel_negotiates_a_separate_heartbeat_lane() {
    tokio::time::timeout(Duration::from_secs(12), async {
        async fn pc(polite: bool) -> Arc<RTCPeerConnection> {
            let mut se = SettingEngine::default();
            se.detach_data_channels();
            se.set_include_loopback_candidate(true);
            se.set_answering_dtls_role(answering_dtls_role(polite)).unwrap();
            let api = APIBuilder::new().with_setting_engine(se).build();
            Arc::new(api.new_peer_connection(RTCConfiguration::default()).await.unwrap())
        }
        async fn ready(mut rx: mpsc::UnboundedReceiver<Ev>) -> Arc<dyn Transport> {
            loop {
                if let Ev::Sourced { inner, .. } = rx.recv().await.expect("event queue") {
                    if let Ev::ChannelReady(_, transport) = *inner { return transport; }
                }
            }
        }
        let a = pc(false).await;
        let b = pc(true).await;
        let (a_tx, a_rx) = mpsc::unbounded_channel();
        let (b_tx, b_rx) = mpsc::unbounded_channel();
        let b_kex = Arc::new(std::sync::Mutex::new(LinkKex::default()));
        let b_weak = Arc::downgrade(&b);
        let b_source = SourceId::next();
        let b_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        b.on_data_channel(Box::new(move |dc| {
            let kex = b_kex.clone();
            let tx = b_tx.clone();
            let weak = b_weak.clone();
            let closed = b_closed.clone();
            Box::pin(async move {
                if dc.label() == dc_heartbeat::LABEL {
                    let lane = kex.lock().unwrap().heartbeat.clone().expect("keyed primary first");
                    assert!(lane.accept_incoming());
                    lane.wire(dc).await;
                } else {
                    wire_channel("a".into(), dc, tx.into(), closed, true, b_source, weak, kex, None).await;
                }
            })
        }));
        let dc = a.create_data_channel("filament", None).await.unwrap();
        wire_channel("b".into(), dc, a_tx.into(), Arc::new(std::sync::atomic::AtomicBool::new(false)), false,
            SourceId::next(), Arc::downgrade(&a), Arc::new(std::sync::Mutex::new(LinkKex::default())), None).await;
        let mut gather = a.gathering_complete_promise().await;
        a.set_local_description(a.create_offer(None).await.unwrap()).await.unwrap();
        gather.recv().await;
        b.set_remote_description(a.local_description().await.unwrap()).await.unwrap();
        let mut gather = b.gathering_complete_promise().await;
        b.set_local_description(b.create_answer(None).await.unwrap()).await.unwrap();
        gather.recv().await;
        a.set_remote_description(b.local_description().await.unwrap()).await.unwrap();
        let (ta, tb) = tokio::join!(ready(a_rx), ready(b_rx));
        while !ta.heartbeat_ready() || !tb.heartbeat_ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        ta.send_heartbeat(42).unwrap();
        loop {
            if let Some(ack) = ta.take_heartbeat_ack() {
                assert_eq!(ack.nonce, 42);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ta.is_alive() && tb.is_alive());
        a.close().await.unwrap();
        b.close().await.unwrap();
    }).await.expect("keyed heartbeat lane did not answer");
}

/// A restart offer that lands while we still gather is held, not refused:
/// webrtc-ice rejects a restart mid-gathering and the offerer never hears back.
#[test]
fn a_renegotiation_offer_waits_for_local_gathering() {
    use RTCIceGatheringState::*;
    assert!(hold_offer_for_gathering(RTCSdpType::Offer, true, Gathering));
    assert!(!hold_offer_for_gathering(RTCSdpType::Offer, true, Complete));
    assert!(!hold_offer_for_gathering(RTCSdpType::Offer, false, Gathering), "the first offer never waits");
    assert!(!hold_offer_for_gathering(RTCSdpType::Answer, true, Gathering));
}

/// C3 judges establishment only: a PC that connected once and is
/// re-converging through an ICE restart at the deadline is not stuck. Driven
/// through the peer connection's real state callback, which feeds the latch.
#[tokio::test]
async fn c3_never_drops_an_established_link_mid_restart() {
    use RTCPeerConnectionState::*;
    let drive = |states: &[RTCPeerConnectionState]| {
        let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
        let latch = Arc::new(EstablishLatch::default());
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut on_state = pc_state_handler("p".into(), SourceId::next(), tx.into(), closed, latch.clone());
        for s in states {
            let _ = on_state(*s);
        }
        let mut reported = 0;
        while rx.try_recv().is_ok() {
            reported += 1;
        }
        assert_eq!(reported, states.len(), "every state change reaches the consumer");
        latch
    };
    let never = drive(&[New, Connecting]);
    assert!(never.stuck(Connecting), "never connected: stuck at the deadline");
    assert!(!never.stuck(Connected));

    let restarted = drive(&[New, Connecting, Connected, Connecting]);
    assert!(!restarted.stuck(Connecting), "connected once, re-converging: not stuck");
    assert!(!restarted.stuck(Disconnected));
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
        local_iface_addr(RTCIceCandidateType::Srflx, "203.0.113.39", "10.0.0.4"),
        "10.0.0.4"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Prflx, "203.0.113.39", "10.0.0.4"),
        "10.0.0.4"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Srflx, "203.0.113.39", "0.0.0.0"),
        "203.0.113.39",
        "an unspecified base is not an interface"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Srflx, "203.0.113.39", ""),
        "203.0.113.39"
    );
    assert_eq!(
        local_iface_addr(RTCIceCandidateType::Host, "10.0.0.4", "1.2.3.4"),
        "10.0.0.4",
        "a host candidate is its own interface address"
    );
}

/// #926: the interface named is the one packets leave by, the routed source
/// to the remote, whatever address the local candidate is bound to. A host
/// candidate on a Docker bridge reaching another host's eth0 is "over eth0".
#[test]
fn the_carrying_interface_is_the_routed_one() {
    let eth0: std::net::IpAddr = "10.1.0.4".parse().unwrap();
    assert_eq!(
        carrying_iface_addr(RTCIceCandidateType::Host, "172.17.0.1", "", Some(eth0)),
        "10.1.0.4",
        "a bridge-bound host candidate is carried by the routed interface"
    );
    assert_eq!(
        carrying_iface_addr(RTCIceCandidateType::Srflx, "203.0.113.39", "172.17.0.1", Some(eth0)),
        "10.1.0.4"
    );
    // No routed source: the candidate's own interface address stands in.
    assert_eq!(carrying_iface_addr(RTCIceCandidateType::Host, "10.0.0.4", "", None), "10.0.0.4");
    assert_eq!(carrying_iface_addr(RTCIceCandidateType::Srflx, "203.0.113.39", "10.0.0.4", None), "10.0.0.4");
    // The lookup itself, against loopback (no network needed).
    assert_eq!(routed_source("127.0.0.1", 9), Some("127.0.0.1".parse().unwrap()));
    assert_eq!(routed_source("host.local", 9), None);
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

/// The native CLI is the polite answerer against a browser peer whatever
/// the lexical order of their unrelated uid namespaces: a browser tab uid
/// (often d/e/f...) sorted above `cli-s-...` made the CLI offer and ICE
/// controller, which settled on the relay-to-relay pair.
#[test]
fn polite_role_keeps_the_cli_polite_against_a_browser_in_either_order() {
    assert!(polite_role("cli-s-1", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "sid-a", "sid-z").unwrap());
    assert!(!polite_role("f47ac10b-58cc-4372-a567-0e02b2c3d479", "cli-s-1", "sid-z", "sid-a").unwrap());
    assert!(polite_role("cli-s-1", "0a1b2c3d-0000-4000-8000-000000000000", "sid-z", "sid-a").unwrap());
    assert!(!polite_role("0a1b2c3d-0000-4000-8000-000000000000", "cli-s-1", "sid-a", "sid-z").unwrap());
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

/// Two ends of a real `webrtc-data` channel over an in-memory SCTP pair, the
/// bridge kept ticking so messages flow. Abort the handle when done.
async fn raw_channel_pair() -> (Arc<RawDataChannel>, Arc<RawDataChannel>, tokio::task::JoinHandle<()>) {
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
    })
    .await
    .expect("in-memory SCTP handshake timed out");
    let client = Arc::new(client.expect("sctp client handshake"));
    let server = Arc::new(server.expect("sctp server handshake"));
    let existing: Vec<RawDataChannel> = Vec::new();
    let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            RawDataChannel::dial(&client, 100, DataChannelConfig { label: "filament".into(), ..Default::default() }),
            RawDataChannel::accept(&server, DataChannelConfig::default(), &existing),
        )
    })
    .await
    .expect("in-memory data channel timed out");
    (
        Arc::new(dialed.expect("the dialing end")),
        Arc::new(accepted.expect("the accepting end")),
        ticker,
    )
}

/// Control always gets into a link's send queue: bulk data never fills the
/// SCTP association's shared send queue, so a control frame written while a
/// flood waits on a receiver that stopped reading goes out at once, instead
/// of waiting behind the flood's write (the slow-link gate's exec opens and
/// acks, and the heartbeat lane, which shares the association's queue).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_write_is_not_held_behind_a_bulk_flood() {
    let (o_raw, _a_raw, ticker) = raw_channel_pair().await;
    let (t, _, _) = dc_transport(o_raw, sealed_pair().0);
    let flood = {
        let t = t.clone();
        tokio::spawn(async move {
            let chunk = vec![7u8; 60 * 1024];
            for i in 0..1000u64 {
                if t.send_frame(0x8000_0001, i, &chunk).await.is_err() {
                    return;
                }
            }
        })
    };
    // The far end never reads: its receive window fills, then the flood waits.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let t0 = std::time::Instant::now();
    let sent = tokio::time::timeout(
        Duration::from_secs(5),
        t.send_control(&serde_json::json!({"type": "exec-open"})),
    )
    .await;
    let took = t0.elapsed();
    flood.abort();
    ticker.abort();
    assert!(
        matches!(sent, Ok(Ok(()))) && took < Duration::from_millis(500),
        "a control write waited {took:?} behind the bulk flood ({sent:?})"
    );
}

/// The channel carries the key exchange first, and after it only sealed
/// binary messages: a control and a data frame sent through the production
/// transport arrive as ciphertext that opens under the link key, and their
/// plaintext appears nowhere on the channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_carries_the_key_exchange_first_and_only_sealed_messages_after() {
    let (o_raw, a_raw, ticker) = raw_channel_pair().await;
    let (mut ob, mut ab) = (vec![0u8; READ_BUF], vec![0u8; READ_BUF]);
    let (o, a) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            key_channel(&o_raw, true, FP_O, FP_A, &mut ob),
            key_channel(&a_raw, false, FP_O, FP_A, &mut ab),
        )
    })
    .await
    .expect("the key exchange finished");
    let (o, a) = (o.expect("the offerer keyed"), a.expect("the answerer keyed"));
    assert_eq!(o.binding(), a.binding(), "the two ends bound different exchanges");
    let (sealer, _) = o.split();
    let (_, mut opener) = a.split();
    let (t, _, _) = dc_transport(o_raw.clone(), sealer);
    t.send_control(&json!({ "type": "probe", "v": "PLAINTEXT-CONTROL" })).await.unwrap();
    t.send_frame(7, 0, b"PLAINTEXT-FRAME").await.unwrap();
    for want in [Kind::Control, Kind::Frame] {
        let (n, text) = tokio::time::timeout(Duration::from_secs(5), a_raw.read_data_channel(&mut ab))
            .await
            .expect("a message arrived")
            .expect("read");
        assert!(!text, "a keyed link sent a text message");
        assert!(!ab[..n].windows(9).any(|w| w == b"PLAINTEXT"), "plaintext on a keyed channel");
        let (kind, body) = opener.open(&ab[..n]).expect("sealed under the link key");
        assert_eq!(kind, want);
        assert!(body.windows(9).any(|w| w == b"PLAINTEXT"));
    }
    ticker.abort();
}

/// A build without the exchange starts with a control (text) or a plain
/// frame. Either end refuses it with the sentence, and the refusal is kept
/// for `doctor`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_the_exchange_is_refused_with_the_sentence() {
    for offerer in [true, false] {
        for text in [true, false] {
            let (ours, theirs, ticker) = raw_channel_pair().await;
            let first: Bytes = if text {
                Bytes::from_static(br#"{"type":"announce","uid":"old"}"#)
            } else {
                Bytes::from_static(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 42])
            };
            theirs.write_data_channel(&first, text).await.unwrap();
            let mut buf = vec![0u8; READ_BUF];
            let err = tokio::time::timeout(
                Duration::from_secs(10),
                key_channel(&ours, offerer, FP_O, FP_A, &mut buf),
            )
            .await
            .expect("refused at once, not at the deadline")
            .err()
            .expect("a peer without the exchange is refused");
            assert!(
                matches!(err, KexFailure::Refused(kex::ChannelError::NotKeyExchange)),
                "offerer={offerer} text={text}: {err:?}"
            );
            assert_eq!(err.to_string(), kex::REFUSAL_LINE);
            if offerer {
                // The offer is the only thing it ever wrote.
                let (n, is_text) = theirs.read_data_channel(&mut buf).await.unwrap();
                assert!(!is_text && n == kex::OFFER_LEN && buf.starts_with(b"TLKX"));
            }
            let state = std::sync::Mutex::new(LinkKex::default());
            refuse_link("old-peer", &err, &state, &std::sync::Weak::new());
            assert_eq!(state.lock().unwrap().refusal.as_deref(), Some(kex::REFUSAL_LINE));
            assert!(state.lock().unwrap().binding.is_none());
            ticker.abort();
        }
    }
}

/// An offerer of another version of the exchange (the build before VERSION 2
/// sends version 1) is refused, and is told why before the channel closes:
/// the answerer writes an answer header carrying its own version, which every
/// version parses as `Version(ours)` and says. (Mesh-matrix fleet_mixed,
/// reshaped: the previous build's exec to an upgraded device said "offline",
/// its daemon having seen only a closed channel.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offerer_of_another_version_hears_which_version_refused_it() {
    let (ours, theirs, ticker) = raw_channel_pair().await;
    let (_, mut offer) = kex::Offerer::start();
    offer[4] = 1;
    theirs.write_data_channel(&Bytes::from(offer), false).await.unwrap();
    let mut buf = vec![0u8; READ_BUF];
    let err = tokio::time::timeout(Duration::from_secs(10), key_channel(&ours, false, FP_O, FP_A, &mut buf))
        .await
        .expect("refused at once, not at the deadline")
        .err()
        .expect("a version 1 offer is refused");
    assert!(matches!(err, KexFailure::Refused(kex::ChannelError::Version(1))), "{err:?}");
    let mut got = vec![0u8; READ_BUF];
    let (n, is_text) = tokio::time::timeout(Duration::from_secs(5), theirs.read_data_channel(&mut got))
        .await
        .expect("the offerer of another version was told nothing: it sees only a closed channel")
        .unwrap();
    assert!(!is_text && got[..n].starts_with(b"TLKX"), "{:?}", &got[..n]);
    assert_eq!(got[4], kex::VERSION, "the reply names this end's version");
    ticker.abort();
}

/// The gate's guarantee rests on one fact of the source: a channel is written
/// only by the key exchange (its two messages) and by `write_raw`, which only
/// a write gate calls. The crate's sources are discovered by walking `src/`
/// at test time, so a new module (the heartbeat sidecar escaped a named-file
/// list once) cannot add a writer unseen: any `write_raw` call must sit in a
/// gate call on the same line, and the raw `write_data_channel` primitive
/// stays in `write_raw` and the exchange only. No other crate in the
/// workspace may reference either primitive.
#[test]
fn only_the_key_exchange_and_the_write_gate_write_to_a_channel() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !matches!(name, "target" | ".git" | "node_modules") {
                    walk(&path, out);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    // One line, comment stripped: a trailing `// gate` must not count.
    fn strip_comment(line: &str) -> &str {
        match line.find(" //") {
            Some(i) => line[..i].trim_end(),
            None => line.trim_end(),
        }
    }
    // The gate shape, precisely: `gate<word>.send(` or `write_within(&gate...`
    // immediately wrapping the closure that carries the raw write.
    fn gate_wraps(line: &str) -> bool {
        let gate_opens = line.contains("write_within(&gate") || {
            let mut rest = line;
            let mut found = false;
            while let Some(i) = rest.find("gate") {
                let after = &rest[i + 4..];
                let wbytes = after
                    .char_indices()
                    .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '_')
                    .last()
                    .map(|(idx, c)| idx + c.len_utf8())
                    .unwrap_or(0);
                if after[wbytes..].starts_with(".send(") {
                    found = true;
                    break;
                }
                rest = &after[wbytes.max(1)..];
            }
            found
        };
        gate_opens
            && (line.contains("|m| write_raw(") || line.contains("|m| super::write_raw("))
    }
    fn fn_name(line: &str) -> Option<String> {
        let at = line.find("fn ")?;
        let name: String = line[at + 3..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        (!name.is_empty()).then_some(name)
    }
    // Relative to the crate root (cargo runs tests there): spelling the
    // manifest dir out would mark this crate "open" to the CI shard picker.
    let transport_src =
        std::fs::canonicalize("src").unwrap_or_else(|_| std::path::PathBuf::from("src"));
    let mut files = Vec::new();
    walk(&transport_src, &mut files);
    assert!(
        !files.is_empty(),
        "discovery found no transport sources under {}",
        transport_src.display()
    );
    let mut writes: Vec<String> = Vec::new();
    // Every `write_raw` call site, pinned by file and enclosing function.
    // A new writer needs an explicit edit here, checked like the code.
    let mut sites: Vec<(String, String)> = Vec::new();
    for path in &files {
        let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if base == "tests.rs" || path.components().any(|c| c.as_os_str() == "tests") {
            continue;
        }
        let rel = path
            .strip_prefix(&transport_src)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = tunlion_source_scan::read_to_string(path) else { continue };
        let mut enclosing = String::new();
        for raw_line in tunlion_source_scan::production(&text).lines() {
            let line = strip_comment(raw_line.trim());
            if line.starts_with("//") {
                continue;
            }
            if let Some(name) = fn_name(line) {
                enclosing = name;
            }
            if line.contains("write_data_channel(") {
                writes.push(line.to_string());
            }
            if line.contains("write_raw(") && !line.starts_with("async fn write_raw(") {
                assert!(
                    gate_wraps(line),
                    "{}: raw write outside a write gate: {line}",
                    path.display()
                );
                sites.push((rel.clone(), enclosing.clone()));
            }
        }
    }
    sites.sort();
    let mut expected_sites: Vec<(String, String)> = [
        ("net.rs", "open_keyed"),
        ("net.rs", "open_keyed"),
        ("net.rs", "open_keyed"),
        ("net.rs", "send_control"),
        ("net.rs", "send_frame"),
        ("net/dc_heartbeat.rs", "wire"),
    ]
    .iter()
    .map(|(f, fun)| (f.to_string(), fun.to_string()))
    .collect();
    expected_sites.sort();
    assert_eq!(
        sites,
        expected_sites,
        "write_raw call sites changed; a new writer needs an explicit edit to this list"
    );
    assert_eq!(
        writes.iter().map(String::as_str).collect::<Vec<_>>(),
        [
            "raw.write_data_channel(&message, false).await?;",
            "raw.write_data_channel(&Bytes::from(offer), false).await.map_err(|_| KexFailure::Closed)?;",
            // The key exchange's refusal of another version: the answer header
            // naming this end's version (an_offerer_of_another_version_hears_which_version_refused_it).
            "let _ = raw.write_data_channel(&Bytes::from(kex::version_reply()), false).await;",
            "raw.write_data_channel(&Bytes::from(answer), false).await.map_err(|_| KexFailure::Closed)?;",
        ],
        "the raw channel primitive escaped write_raw and the key exchange"
    );
    // No other crate references either primitive (comment lines excluded; the
    // terminal `ui::write_raw` and secret-write's own helper are different
    // functions and do not match these needles).
    let root = std::fs::canonicalize("../..").unwrap_or_else(|_| std::path::PathBuf::from("../.."));
    let mut all = Vec::new();
    walk(&root, &mut all);
    for path in &all {
        if path.starts_with(&transport_src) {
            continue;
        }
        let Ok(text) = tunlion_source_scan::read_to_string(path) else { continue };
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with("//")) {
            assert!(
                !line.contains("write_data_channel(") && !line.contains("write_raw(&"),
                "{}: transport channel primitive referenced outside filament-transport: {line}",
                path.display()
            );
        }
    }
}

/// One data channel per connection, keyed once. A second channel, or keying a
/// connection that already has a binding, is refused, so a proved link can
/// never move to a channel keyed by someone else.
#[test]
fn a_second_channel_or_a_rekey_is_refused() {
    let mut st = LinkKex::default();
    assert!(admit_channel(&mut st).is_ok(), "the first channel is the link");
    assert!(matches!(admit_channel(&mut st), Err(KexFailure::SecondChannel)));
    assert!(matches!(admit_channel(&mut st), Err(KexFailure::SecondChannel)), "and every one after it");
    let mut keyed = LinkKex { binding: Some([1; 32]), ..LinkKex::default() };
    assert!(matches!(admit_channel(&mut keyed), Err(KexFailure::SecondChannel)), "a bound connection is never re-keyed");
    let state = std::sync::Mutex::new(LinkKex::default());
    refuse_link("p", &KexFailure::SecondChannel, &state, &std::sync::Weak::new());
    assert!(state.lock().unwrap().refusal.as_deref().unwrap().contains("second data channel"));
}

/// The admission runs before anything else on every channel the connection
/// gets, the one it opens and the ones the other end opens.
#[test]
fn every_channel_goes_through_admission() {
    let src = tunlion_source_scan::source!("../net.rs");
    let wire = &src[src.find("async fn wire_channel(").expect("wire_channel")..];
    let body = &wire[..wire.find("dc.on_open(").expect("on_open")];
    assert!(body.contains("admit_channel(&mut kex_state"), "wire_channel admits before wiring");
    assert_eq!(src.matches("wire_channel(").count(), 3, "one definition, two call sites, all admitted inside");
}

/// Bulk data on a WebRTC link pipelines: the largest data frame, sealed, is a
/// fraction of the association-queue share bulk may hold, so several are in
/// flight at once. When one frame was nearly the whole share, the next could
/// go only once the previous was almost acknowledged: one frame per round
/// trip (relayed slow-link gate, 1 Mbit/s: 77 KB/s, the 2 MB exec timed out).
#[test]
fn bulk_frames_pipeline_within_the_share() {
    let (mut sealer, _) = sealed_pair();
    let frame = vec![0u8; 4 + 8 + MAX_DC_PAYLOAD];
    let sealed = sealer.seal(Kind::Frame, &frame).len();
    let in_flight = crate::lane::BULK_QUEUE_SHARE / sealed;
    assert!(in_flight >= 4, "only {in_flight} data frame(s) of {sealed} bytes fit the {} byte share", crate::lane::BULK_QUEUE_SHARE);
}

/// What the link sends after the key fits one data channel message. A
/// control part is sized by `max_payload()` (an auth-key reply split to fit
/// it, #1068) and a data frame carries at most `MAX_DC_PAYLOAD` bytes behind
/// its 12-byte header; sealed, each must stay within the 64 KiB a browser
/// assumes when the description names no larger size.
#[test]
fn a_sealed_message_of_the_largest_size_fits_one_data_channel_message() {
    const DEFAULT_SCTP_MESSAGE: usize = 65536;
    let (mut sealer, mut opener) = sealed_pair();
    let control = vec![b'x'; MAX_DC_PAYLOAD.min(crate::control_limits::MAX_CONTROL_BYTES)];
    let sealed = sealer.seal(Kind::Control, &control);
    assert!(sealed.len() <= DEFAULT_SCTP_MESSAGE, "a sealed control part of {} bytes", sealed.len());
    assert!(opener.open(&sealed).is_ok());
    let frame = vec![0u8; 4 + 8 + MAX_DC_PAYLOAD];
    let sealed = sealer.seal(Kind::Frame, &frame);
    assert!(sealed.len() <= DEFAULT_SCTP_MESSAGE, "a sealed frame of {} bytes", sealed.len());
}

/// A control message larger than a peer accepts is refused at the sender with
/// a sentence that says why; the largest accepted one is not.
#[test]
fn an_oversized_control_message_is_refused_before_it_is_sealed() {
    let max = crate::control_limits::MAX_CONTROL_BYTES;
    assert!(control_fits(max).is_ok());
    let err = control_fits(max + 1).unwrap_err().to_string();
    assert!(err.contains("larger than") && err.contains("split it"), "{err}");
}

/// A parked bulk writer waits on the LEVEL (room in the bulk share), not on
/// the low-water EDGE alone: the edge can be missed (webrtc-sctp judged it
/// from a stale amount when a write landed during a release) or never come
/// (the amount fell below the threshold and stayed there). Here the edge is
/// never delivered at all: the channel acknowledges both frames within
/// milliseconds, and the second, parked behind the first, must still go.
/// Parked on the edge it waited until the no-acknowledgement deadline
/// declared a healthy channel dead (live on the Mac: eleven `exec -- echo ok`
/// outputs held for ten minutes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_frame_goes_when_room_returns_without_the_low_water_event() {
    let (o_raw, a_raw, ticker) = raw_channel_pair().await;
    // The far end reads everything.
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 256 * 1024];
        while let Ok((n, _)) = a_raw.read_data_channel(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });
    // `dc_transport` wires no low-water event: every edge is missed.
    let (t, _, _) = dc_transport(o_raw, sealed_pair().0);
    let chunk = vec![7u8; 40 * 1024];
    t.send_frame(0x8000_0001, 0, &chunk).await.expect("the first frame fits the share");
    let second = tokio::time::timeout(Duration::from_secs(3), t.send_frame(0x8000_0001, 1, &chunk)).await;
    reader.abort();
    ticker.abort();
    assert!(
        matches!(second, Ok(Ok(()))),
        "a frame parked for room stayed parked after the channel drained: {second:?}"
    );
}

/// Every wait for bulk room is `wait_for_bulk_room`, which re-reads the level
/// on a timer as well as on the low-water event: no other code awaits the
/// drained notification for room (`bounded` awaits it only for death).
#[test]
fn every_bulk_room_wait_is_level_checked() {
    let src = tunlion_source_scan::source!("../net.rs");
    let prod = tunlion_source_scan::production(&src);
    let prod = prod.as_str();
    let waits: Vec<_> = prod.match_indices(".drained.notified()").map(|(i, _)| i).collect();
    let in_fn = |name: &str, at: usize| {
        let start = prod[..at].rfind("fn ").map(|f| &prod[f..]).unwrap_or("");
        start.starts_with(&format!("fn {name}"))
    };
    for at in &waits {
        assert!(
            in_fn("wait_for_bulk_room", *at) || in_fn("bounded", *at),
            "a drained-notification wait outside wait_for_bulk_room/bounded: {}",
            &prod[(*at).saturating_sub(200)..*at + 30]
        );
    }
    let room = &prod[prod.find("async fn wait_for_bulk_room(").expect("wait_for_bulk_room")..];
    let room = &room[..room.find("\n    }\n").unwrap()];
    assert!(room.contains("tokio::time::sleep(BULK_ROOM_RECHECK)"), "the room wait re-reads the level on its own timer");
    assert_eq!(prod.matches("bulk_has_room(").count() - prod.matches("fn bulk_has_room(").count(), 3, "send_frame's check, the room wait, the L3 writer's drop");
}
