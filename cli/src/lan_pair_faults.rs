//! Fault-injection tests for the serverless plain-pair carrier.
//!
//! Each test drives the shipping functions (`persist_plain`,
//! `persist_then_ack`, `stored_ack_within`, `start_signaling_claim`,
//! `store_after_signaling_claim`, `HostHandle::shutdown`) rather than a
//! parallel model. Only the timing seam in `test_seams` and the short ack
//! budget are test-only; both are compiled out of every production build.

use super::*;

use crate::pair_code::Carrier;
use crate::pair_cmd::{
    SignalingClaimStart, start_signaling_claim, store_after_signaling_claim,
};
use crate::tests::lock_test_config;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Barrier;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// A per-test `TUNLION_CONFIG_DIR`. The env var is process-global, so every
/// test in this file holds `TEST_CONFIG_LOCK` for its whole body, exactly as
/// the crate's existing isolated-store tests do.
struct ConfigDir {
    path: PathBuf,
    previous: Option<OsString>,
}

impl ConfigDir {
    fn new(tag: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tunlion-lan-fault-{tag}-{}-{unique}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let previous = std::env::var_os("TUNLION_CONFIG_DIR");
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &path) };
        Self { path, previous }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write_devices(&self, records: &Value) {
        std::fs::write(
            self.path.join("devices.json"),
            serde_json::to_string_pretty(records).unwrap(),
        )
        .unwrap();
    }

    fn devices(&self) -> Vec<Value> {
        let raw = std::fs::read_to_string(self.path.join("devices.json")).unwrap_or_else(|_| "[]".into());
        serde_json::from_str(&raw).expect("devices.json stays a JSON list")
    }

    fn record<'a>(&self, records: &'a [Value], name: &str) -> Option<&'a Value> {
        records.iter().find(|d| d["name"].as_str() == Some(name))
    }
}

impl Drop for ConfigDir {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(value) => unsafe { std::env::set_var("TUNLION_CONFIG_DIR", value) },
            None => unsafe { std::env::remove_var("TUNLION_CONFIG_DIR") },
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn valid_cert() -> crate::identity::DeviceCert {
    let key = crate::identity::UserKey::generate(&crate::platform::PlatformKeyStore)
        .expect("a fresh test identity key");
    crate::identity::DeviceCert::certify(&key, [0x11; 32], crate::identity::now_secs(), 3_600)
        .expect("a valid test certificate")
}

fn unique_dir(tag: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tunlion-lan-link-{tag}-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A real loopback `filament-pair/1` session: the host side has a live
/// pairing listener and both sides hold the QUIC streams the production frame
/// helpers use.
struct LinkedPair {
    host: PairLink,
    peer: PairLink,
    _host_service: LanService,
    _peer_service: LanService,
    _host_dir: PathBuf,
    _peer_dir: PathBuf,
}

async fn connected_pair() -> LinkedPair {
    let host_dir = unique_dir("host");
    let peer_dir = unique_dir("peer");
    let (host_ev_tx, _host_ev_rx) = mpsc::unbounded_channel();
    let (pair_tx, mut pair_rx) = mpsc::channel(2);
    let host_service = LanService::start(
        &host_dir,
        Options { serve: true, pairing: Some([5; 16]), ..Default::default() },
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(pair_tx),
        None,
        host_ev_tx,
    )
    .await
    .expect("host pairing service starts");
    let port = host_service.hello_json()["port"]
        .as_u64()
        .expect("host advertises its bound pairing port") as u16;
    let (peer_ev_tx, _peer_ev_rx) = mpsc::unbounded_channel();
    let peer_service = LanService::start(
        &peer_dir,
        Options::default(),
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        None,
        None,
        peer_ev_tx,
    )
    .await
    .expect("peer dial service starts");
    let mut peer = peer_service
        .pair_dial(vec![(Ipv4Addr::LOCALHOST, port).into()])
        .await
        .expect("pair dial completes");
    // QUIC `open_bi` is local until the first byte reaches the wire, so the
    // host's accept_bi cannot see the stream until this frame is written.
    pair_write(&mut peer.send, &json!({"type": "pake-msg", "v": 2}))
        .await
        .expect("the first frame opens the pairing stream");
    let host = tokio::time::timeout(Duration::from_secs(10), pair_rx.recv())
        .await
        .expect("host accepted the pair link")
        .expect("pair link channel is open");
    LinkedPair {
        host,
        peer,
        _host_service: host_service,
        _peer_service: peer_service,
        _host_dir: host_dir,
        _peer_dir: peer_dir,
    }
}

async fn dial_pair(port: u16) -> (PairLink, LanService, PathBuf) {
    let dir = unique_dir("dial");
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
    let service = LanService::start(
        &dir,
        Options::default(),
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        None,
        None,
        ev_tx,
    )
    .await
    .expect("dial service starts");
    let link = service
        .pair_dial(vec![(Ipv4Addr::LOCALHOST, port).into()])
        .await
        .expect("pair dial completes");
    (link, service, dir)
}

/// Wait until a UDP port that was bound by the service is free again.
async fn wait_for_port_free(port: u16) -> bool {
    for _ in 0..60 {
        if std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

// ---------------------------------------------------------------------------
// 1. Durable store succeeded, provisional store failed, with a pre-existing
//    same-pair record and a real concurrent writer.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provisional_failure_keeps_the_durable_record_and_sends_no_ack() {
    let _guard = lock_test_config();
    let cfg = ConfigDir::new("provisional");
    let cert = valid_cert();
    let cert_pub = hex::encode(cert.device_pub);
    let secret = "same-pair-secret";
    cfg.write_devices(&json!([
        {
            "name": "laptop",
            "secret": secret,
            "deviceCert": cert.to_json(),
            "caps": ["transfer"],
            "v": 2
        },
        {"name": "phone", "secret": "phone-secret", "caps": ["transfer"], "v": 2}
    ]));

    // A real filesystem failure at the provisional path, not a mock: the
    // sidecar path is a directory, so SecretFile's atomic write must fail.
    std::fs::create_dir(cfg.path().join("provisional_laptop.json")).unwrap();

    let linked = connected_pair().await;
    let mut host = linked.host;
    let mut peer = linked.peer;

    // Hold the writer after the durable upsert and before the provisional
    // write, so the concurrent legitimate writer is guaranteed to run inside
    // that window rather than racing it by luck.
    let reached = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    test_seams::set_persist_pause(test_seams::PersistPause {
        reached: reached.clone(),
        release: release.clone(),
    });

    let outcome = Outcome {
        token: 1,
        peer_name: "laptop".into(),
        secret: secret.into(),
        cert: Some(cert.clone()),
        hello: json!({}),
    };
    let persist = tokio::spawn(async move {
        let result = persist_then_ack(&mut host, &outcome).await;
        (result, host)
    });

    // The writer is another real store operation in the same locked file. It
    // targets a different device so a rollback-by-name could only be caught
    // by the laptop record disappearing, never masked by this write.
    let (writer_done_tx, writer_done_rx) = tokio::sync::oneshot::channel();
    let writer = tokio::task::spawn_blocking(move || {
        reached.wait();
        crate::devices_store::devices_upsert_atomic(
            "phone",
            Some("phone-secret"),
            None,
            Some(&["transfer".to_string(), "mount".to_string()]),
            Some(crate::identity::IntroScope::Device.to_byte()),
            None,
            None,
            false,
        )
        .expect("the legitimate concurrent writer succeeds");
        let _ = writer_done_tx.send(());
    });
    writer_done_rx.await.expect("the concurrent writer completed");
    // Let the persisted side continue into the forced provisional failure,
    // only after the concurrent legitimate write has landed.
    release.wait();
    writer.await.unwrap();

    let (result, _host) = persist.await.expect("the persist task does not panic");
    let error = result.expect_err("a missing provisional identity must not report success");
    let message = format!("{error:#}");
    assert!(message.contains("durable record was kept"), "got: {message}");
    assert!(message.contains("no success is claimed"), "got: {message}");

    // No post-store frame reached the peer: `persist_then_ack` returns before
    // `stored_ack`, so there is no pair-stored nonce or acknowledgement.
    let peer_frame = tokio::time::timeout(Duration::from_millis(750), pair_read(&mut peer.recv)).await;
    match peer_frame {
        Err(_) => {}
        Ok(Ok(frame)) => panic!("the peer received a post-store frame after a failed persist: {frame}"),
        // A closed stream is also an honest non-ack; only a frame is a false ack.
        Ok(Err(_)) => {}
    }

    let records = cfg.devices();
    let laptop = cfg
        .record(&records, "laptop")
        .expect("the durable same-pair record was not deleted");
    assert_eq!(laptop["secret"].as_str(), Some(secret));
    assert_eq!(laptop["deviceCert"]["devicePub"].as_str(), Some(cert_pub.as_str()));
    let phone = cfg
        .record(&records, "phone")
        .expect("the concurrent legitimate writer's record survived");
    let phone_caps = phone["caps"].as_array().expect("caps array");
    assert!(phone_caps.iter().any(|c| c == "mount"), "the concurrent write landed");
    assert!(
        cfg.record(&records, "laptop-2").is_none(),
        "a same-pair record must not be renamed into a duplicate"
    );
    assert!(
        !cfg.path().join("provisional_laptop.json").is_file(),
        "the forced provisional failure stays failed"
    );
}

// ---------------------------------------------------------------------------
// 2. Post-store acknowledgement: loss, a wrong session, and a frame queued
//    before the exchange. Only a nonce-bound match is a mutual success.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_or_wrong_session_ack_is_local_unknown_not_mutual_success() {
    let linked = connected_pair().await;
    let mut host = linked.host;
    let mut peer = linked.peer;

    // The peer queues an ack for a DIFFERENT session before it has seen this
    // one's nonce, then reads the host nonce and stays silent.
    let peer_task = tokio::spawn(async move {
        pair_write(
            &mut peer.send,
            &json!({"type": "pair-stored", "v": 1, "ack_of": "another-session"}),
        )
        .await
        .expect("pre-queued wrong-session ack");
        let host_nonce = pair_read(&mut peer.recv)
            .await
            .expect("the host asked this session to acknowledge");
        host_nonce
    });

    let acked = stored_ack_within(&mut host, Duration::from_millis(800)).await;
    assert!(!acked, "a pre-queued wrong-session ack is not this session's success");
    assert_eq!(
        saved_claim(acked),
        "  saved here; the other device has not confirmed it saved"
    );
    assert!(!saved_claim(acked).contains("says it saved"));
    let host_nonce = peer_task.await.expect("peer task");
    assert!(host_nonce["nonce"].is_string(), "the host did send its own nonce");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nonce_bound_peer_ack_is_the_only_reason_to_say_it_saved() {
    let linked = connected_pair().await;
    let mut host = linked.host;
    let mut peer = linked.peer;

    let peer_task = tokio::spawn(async move {
        // Two adversarial frames first: one for another session, one with no
        // nonce at all. Neither may be read as this session's success.
        pair_write(
            &mut peer.send,
            &json!({"type": "pair-stored", "v": 1, "ack_of": "stale-session"}),
        )
        .await
        .expect("pre-queued stale ack");
        pair_write(&mut peer.send, &json!({"type": "pair-stored", "v": 1}))
            .await
            .expect("pre-queued nonce-less ack");
        let host_nonce = pair_read(&mut peer.recv)
            .await
            .expect("the host asked this session to acknowledge");
        let nonce = host_nonce["nonce"].as_str().expect("host nonce").to_string();
        // A stale ack still does not match; only the nonce-bound reply does.
        pair_write(
            &mut peer.send,
            &json!({"type": "pair-stored", "v": 1, "ack_of": "stale-session"}),
        )
        .await
        .expect("stale ack");
        pair_write(
            &mut peer.send,
            &json!({"type": "pair-stored", "v": 1, "ack_of": nonce}),
        )
        .await
        .expect("the matching ack");
        // Keep the link open until the host has had time to read the frame;
        // dropping it at once can turn a valid ack into a stream-closed race.
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    let acked = stored_ack_within(&mut host, Duration::from_secs(2)).await;
    peer_task.await.expect("peer task");
    assert!(acked, "a nonce-bound acknowledgement is the only mutual success");
    assert_eq!(saved_claim(acked), "  the other device says it saved this pairing");
    assert!(saved_claim(true).contains("says it saved"));
}

// ---------------------------------------------------------------------------
// 3. The real pair_cmd coordinator seam: a delayed or missing PairUsed leaves
//    no token, and no token means no store. One carrier wins; a stale loser
//    still stores nothing.
// ---------------------------------------------------------------------------

#[test]
fn a_missing_pair_used_token_cannot_reach_the_real_store() {
    let _guard = lock_test_config();
    let cfg = ConfigDir::new("missing-used");
    let code = PairCode::new([3; 16], Instant::now());
    let now = Instant::now();
    let mut token = None;

    let error = store_after_signaling_claim(Some(&code), token, now, || {
        crate::devices_store::devices_upsert_atomic(
            "late",
            Some("late-secret"),
            None,
            Some(&["transfer".to_string()]),
            Some(crate::identity::IntroScope::Device.to_byte()),
            None,
            None,
            false,
        )
    })
    .expect_err("a host without a claim token must not store");
    assert!(
        error.to_string().contains("without a signaling claim token"),
        "got: {error}"
    );
    assert!(
        !cfg.path().join("devices.json").exists(),
        "the store closure must not have run"
    );

    // The delayed PairUsed finally arrives: the same seam acquires the token,
    // and only then does the real store run.
    assert_eq!(
        start_signaling_claim(&code, &mut token, now + Duration::from_secs(1)),
        SignalingClaimStart::Started
    );
    let name = store_after_signaling_claim(
        Some(&code),
        token,
        now + Duration::from_secs(2),
        || {
            crate::devices_store::devices_upsert_atomic(
                "late",
                Some("late-secret"),
                None,
                Some(&["transfer".to_string()]),
                Some(crate::identity::IntroScope::Device.to_byte()),
                None,
                None,
                false,
            )
        },
    )
    .expect("the delayed claim stores");
    assert_eq!(name, "late");
    assert!(
        cfg.device_exists("late"),
        "the delayed token reached the real store"
    );
}

impl ConfigDir {
    fn device_exists(&self, name: &str) -> bool {
        self.devices().iter().any(|d| d["name"].as_str() == Some(name))
    }
}

#[test]
fn one_carrier_wins_and_a_stale_loser_stores_nothing() {
    let _guard = lock_test_config();
    let cfg = ConfigDir::new("stale-loser");
    let now = Instant::now();

    // A LAN carrier wins the code while the signaling carrier is still busy.
    let code = PairCode::new([4; 16], now);
    let lan_token = match code.begin(Carrier::Lan, now) {
        Begin::Started(t) => t,
        other => panic!("LAN carrier starts: {other:?}"),
    };
    assert!(code.confirm(lan_token, now + Duration::from_secs(1)));
    let mut signaling_token = None;
    assert_eq!(
        start_signaling_claim(&code, &mut signaling_token, now + Duration::from_secs(2)),
        SignalingClaimStart::Blocked
    );
    assert!(signaling_token.is_none(), "a consumed code hands out no token");
    let error = store_after_signaling_claim(Some(&code), signaling_token, now + Duration::from_secs(2), || {
        crate::devices_store::devices_upsert_atomic(
            "loser",
            Some("loser-secret"),
            None,
            Some(&["transfer".to_string()]),
            Some(crate::identity::IntroScope::Device.to_byte()),
            None,
            None,
            false,
        )
    })
    .expect_err("the losing carrier stores nothing");
    assert!(error.to_string().contains("without a signaling claim token"), "got: {error}");
    assert!(!cfg.device_exists("loser"), "the loser's closure never ran");

    // A stale signaling token (released by a failed attempt, then superseded
    // by a LAN winner) is just as unable to store.
    let code = PairCode::new([6; 16], now);
    let mut token = None;
    assert_eq!(
        start_signaling_claim(&code, &mut token, now),
        SignalingClaimStart::Started
    );
    let stale = token.expect("signaling token");
    code.fail(stale, now);
    let lan_token = match code.begin(Carrier::Lan, now + Duration::from_secs(10)) {
        Begin::Started(t) => t,
        other => panic!("LAN carrier starts after backoff: {other:?}"),
    };
    assert!(code.confirm(lan_token, now + Duration::from_secs(11)));
    let error = store_after_signaling_claim(Some(&code), Some(stale), now + Duration::from_secs(12), || {
        crate::devices_store::devices_upsert_atomic(
            "stale",
            Some("stale-secret"),
            None,
            Some(&["transfer".to_string()]),
            Some(crate::identity::IntroScope::Device.to_byte()),
            None,
            None,
            false,
        )
    })
    .expect_err("a stale token must not store");
    assert!(
        error.to_string().contains("already used by a nearby device"),
        "got: {error}"
    );
    assert!(!cfg.device_exists("stale"), "the stale closure never ran");
}

#[test]
fn an_expired_signaling_claim_is_reclaimed_and_its_old_token_cannot_store() {
    let _guard = lock_test_config();
    let cfg = ConfigDir::new("expired-claim");
    let now = Instant::now();
    let code = PairCode::new([8; 16], now);
    let mut token = None;

    // A signaling carrier starts and then abandons without calling fail().
    assert_eq!(
        start_signaling_claim(&code, &mut token, now),
        SignalingClaimStart::Started
    );
    let stale = token.expect("the abandoned claim's token");
    assert_eq!(
        start_signaling_claim(&code, &mut token, now + Duration::from_secs(1)),
        SignalingClaimStart::Waiting,
        "a fresh active attempt still owns the slot"
    );

    // Once its attempt deadline passes, the next carrier reclaims it.
    assert_eq!(
        start_signaling_claim(&code, &mut token, now + crate::pair_code::CEREMONY_BUDGET),
        SignalingClaimStart::Started
    );
    let fresh = token.expect("the reclaiming carrier's token");
    assert_ne!(stale, fresh, "reclaim must issue a new token");

    let error = store_after_signaling_claim(
        Some(&code),
        Some(stale),
        now + crate::pair_code::CEREMONY_BUDGET + Duration::from_secs(1),
        || {
            crate::devices_store::devices_upsert_atomic(
                "abandoned",
                Some("abandoned-secret"),
                None,
                Some(&["transfer".to_string()]),
                Some(crate::identity::IntroScope::Device.to_byte()),
                None,
                None,
                false,
            )
        },
    )
    .expect_err("the abandoned token must not store");
    assert!(
        error.to_string().contains("already used by a nearby device"),
        "got: {error}"
    );
    assert!(!cfg.device_exists("abandoned"), "the stale closure never ran");
}

// ---------------------------------------------------------------------------
// 4. Forced host cancel after a real ceremony failure: the listener, service
//    tasks and ceremony task are all closed or joined, leaving no orphan pair
//    service.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_host_closes_its_listener_and_joins_its_ceremony_task() {
    let _guard = lock_test_config();
    let cfg = ConfigDir::new("host-cancel");
    let code = PairCode::new([9; 16], Instant::now());
    let mut host = spawn_host(code.clone(), "brave otter".into(), "3141".into())
        .await
        .expect("the host starts on the real LanService");
    let port = host
        .svc
        .as_ref()
        .expect("the host owns its LAN service before cancel")
        .hello_json()["port"]
        .as_u64()
        .expect("the host advertises its listener") as u16;
    assert_ne!(port, 0);

    // Force a real ceremony failure on a real QUIC link: an identity-expose
    // before key confirmation is refused by `run_ceremony`.
    let (mut peer, _peer_service, _peer_dir) = dial_pair(port).await;
    pair_write(&mut peer.send, &json!({"type": "identity-expose", "v": 2}))
        .await
        .expect("send the out-of-phase frame");
    let event = tokio::time::timeout(Duration::from_secs(10), host.events.recv())
        .await
        .expect("the host reports the failed ceremony")
        .expect("the host event channel is open");
    match event {
        HostEvent::Failed { why, .. } => {
            assert!(why.contains("before key confirmation"), "got: {why}");
        }
        HostEvent::Stored(acked) => {
            panic!("expected a failed ceremony, got Stored({acked})")
        }
        // Never format the Outcome: it carries the pair secret.
        HostEvent::Outcome(_) => {
            panic!("expected a failed ceremony, got a successful Outcome")
        }
    }

    // The production cancellation path (`pair_cmd`'s finally block) calls this.
    host.shutdown().await;
    // A repeated cancel path must be harmless: no panic and no listener
    // resurrection after the owned service was already released.
    host.shutdown().await;

    assert!(
        host.task.is_none(),
        "the ceremony task was joined and cleared"
    );
    assert!(
        wait_for_port_free(port).await,
        "the pairing listener port {port} stayed bound after cancel"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), host.events.recv())
            .await
            .expect("the event channel closes promptly")
            .is_none(),
        "the host event channel must close, not stay open"
    );
    assert!(code.winner().is_none(), "a failed ceremony must not claim a winner");
    let _ = cfg;
}

// ---------------------------------------------------------------------------
// 5. Standalone join: a reachable bad candidate is retried, a later real host
//    succeeds, and a silent candidate consumes only its bounded budget.
// ---------------------------------------------------------------------------

/// A real silent host: it accepts the pairing stream but never runs a
/// ceremony, so the candidate can only end through the bounded read/timeout.
async fn silent_host() -> (u16, LanService, mpsc::Receiver<PairLink>, PathBuf) {
    let dir = unique_dir("silent-host");
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
    let (pair_tx, pair_rx) = mpsc::channel(2);
    let service = LanService::start(
        &dir,
        Options { serve: true, pairing: Some([6; 16]), ..Default::default() },
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(pair_tx),
        None,
        ev_tx,
    )
    .await
    .expect("silent host starts");
    let port = service.hello_json()["port"]
        .as_u64()
        .expect("silent host advertises its port") as u16;
    (port, service, pair_rx, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_candidate_is_retried_then_the_right_host_succeeds() {
    let _guard = lock_test_config();
    // Isolate device-certificate state like the production join-loop fixture;
    // ambient certs otherwise leave the host awaiting an identity frame.
    let _cfg = ConfigDir::new("bad-candidate-right-host");

    // A real candidate that is reachable but sends an out-of-phase frame.
    let mut bad = connected_pair().await;
    pair_write(&mut bad.host.send, &json!({"type": "identity-expose", "v": 2}))
        .await
        .expect("queue the bad candidate's frame");
    let local_hello = json!({"role": "joiner-test"});
    let first = join_candidate(
        &mut bad.peer,
        "brave otter",
        "3141",
        &local_hello,
        Instant::now() + Duration::from_secs(5),
    )
    .await;
    assert!(
        matches!(first, JoinCandidate::Retry(_)),
        "the bad candidate must be retryable"
    );

    // Then the legitimate host runs the real production ceremony concurrently.
    let host_dir = unique_dir("right-host");
    let peer_dir = unique_dir("right-peer");
    let (host_ev_tx, _host_ev_rx) = mpsc::unbounded_channel();
    let (host_pair_tx, mut host_pair_rx) = mpsc::channel(2);
    let host_service = LanService::start(
        &host_dir,
        Options { serve: true, pairing: Some([7; 16]), ..Default::default() },
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(host_pair_tx),
        None,
        host_ev_tx,
    )
    .await
    .expect("right host starts");
    let port = host_service.hello_json()["port"]
        .as_u64()
        .expect("right host advertises its port") as u16;
    let (peer_ev_tx, _peer_ev_rx) = mpsc::unbounded_channel();
    let peer_service = LanService::start(
        &peer_dir,
        Options::default(),
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        None,
        None,
        peer_ev_tx,
    )
    .await
    .expect("joiner dial service starts");
    let mut peer = peer_service
        .pair_dial(vec![(Ipv4Addr::LOCALHOST, port).into()])
        .await
        .expect("dial the right host");
    // `hello_json` advertises port 0 on a non-serving dialer, and a
    // `lan-hello` with port 0 is malformed. Production uses `pair_hello`, which
    // fills in the daemon/default port; mirror that on both fixture sides.
    let peer_hello = pair_hello(&peer_service);
    let host_hello = pair_hello(&host_service);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let host_task = tokio::spawn(async move {
        let mut host = tokio::time::timeout(Duration::from_secs(10), host_pair_rx.recv())
            .await
            .expect("the right host accepted a pairing stream")
            .expect("the right host's pair channel is open");
        // Production derives the PAKE password from `split_code`, so this
        // fixture must pass the same normalized bytes as the joiner below.
        let ceremony = run_ceremony(&mut host, "brave-otter", "3141", "host", &host_hello).await;
        // `run_ceremony` does not await the post-store acknowledgement. Keep
        // this fixture's last `PairLink`, and its QUIC connection, alive until
        // the joiner has finished reading every final frame; otherwise this
        // task's return can drop the connection mid-read and turn a valid
        // ceremony into a spurious retry. The sender drops on any joiner panic.
        let _ = release_rx.await;
        ceremony
    });

    let second = join_candidate(
        &mut peer,
        "brave-otter",
        "3141",
        &peer_hello,
        Instant::now() + Duration::from_secs(10),
    )
    .await;
    match second {
        JoinCandidate::Paired { secret, .. } => {
            assert!(!secret.is_empty());
            // The joiner has read the host's final frames and owns no more of
            // them, so the fixture host may now return and release its link.
            let _ = release_tx.send(());
        }
        JoinCandidate::Retry(reason) => panic!("the right host was retried away: {reason:?}"),
    }
    let host_result = tokio::time::timeout(Duration::from_secs(15), host_task)
        .await
        .expect("the right host's ceremony finished")
        .expect("the right host task did not panic");
    assert!(host_result.is_ok(), "the right host completed its ceremony");
    let _ = (host_service, peer_service, host_dir, peer_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_candidate_is_bounded_and_all_invalid_errors_are_honest() {
    let _guard = lock_test_config();
    let (port, host_service, _pair_rx, host_dir) = silent_host().await;
    let peer_dir = unique_dir("silent-peer");
    let (peer_ev_tx, _peer_ev_rx) = mpsc::unbounded_channel();
    let peer_service = LanService::start(
        &peer_dir,
        Options::default(),
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        None,
        None,
        peer_ev_tx,
    )
    .await
    .expect("silent-candidate dial service starts");
    let mut peer = peer_service
        .pair_dial(vec![(Ipv4Addr::LOCALHOST, port).into()])
        .await
        .expect("dial the silent host");
    let hello = peer_service.hello_json();
    let start = Instant::now();
    let result = join_candidate(
        &mut peer,
        "brave otter",
        "3141",
        &hello,
        start + Duration::from_millis(250),
    )
    .await;
    assert!(
        matches!(result, JoinCandidate::Retry(CandidateFailure::TimedOut)),
        "a silent candidate is bounded by the remaining budget"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "the silent candidate consumed more than its slice"
    );

    let error = join_timeout_error(1, Some(CandidateFailure::TimedOut));
    let text = error.to_string();
    assert!(text.contains("1 candidate(s) tried"), "got: {text}");
    assert!(text.contains("ceremony timed out"), "got: {text}");
    assert!(!text.contains("brave"), "the code words must not leak: {text}");
    let _ = (host_service, peer_service, host_dir, peer_dir);
}

/// A candidate that reaches the ceremony with the join's budget already spent
/// (dialing took the rest of it, which a slow machine does) ran out of time; it
/// did not refuse the code. The ceremony's own deadline check used to report it
/// as a refusal, so a slow dial printed "rejected the code" and the join's last
/// reason read as a refusal instead of "ceremony timed out".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_candidate_met_after_the_budget_is_spent_timed_out_it_did_not_refuse() {
    let _guard = lock_test_config();
    let _cfg = ConfigDir::new("spent-budget");
    let mut pair = connected_pair().await;
    let hello = json!({"role": "joiner-test"});
    let result = join_candidate(
        &mut pair.peer,
        "brave otter",
        "3141",
        &hello,
        Instant::now(),
    )
    .await;
    assert!(
        matches!(result, JoinCandidate::Retry(CandidateFailure::TimedOut)),
        "a candidate reached with no budget left timed out; it must not be called a refusal"
    );
    assert_eq!(
        rejected_code_line(CandidateFailure::TimedOut, "lpa1"),
        None,
        "and nothing may tell the person their code was rejected"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_invalid_candidates_exit_at_the_original_join_budget() {
    let _guard = lock_test_config();
    let _cfg = ConfigDir::new("all-invalid");
    let (port, host_service, _pair_rx, host_dir) = silent_host().await;
    let notice = filament_transport::lan::PairingNotice {
        addr: (Ipv4Addr::LOCALHOST, port).into(),
        label: "test".to_string(),
    };
    let _seam = test_seams::install_join_seam(
        Duration::from_millis(400),
        vec![notice],
    );
    let start = Instant::now();
    let error = join_standalone("brave-otter-3141", None, true)
        .await
        .expect_err("an all-invalid join must not report success");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "the join must stop at its original budget"
    );
    let text = error.to_string();
    assert!(text.contains("candidate(s) tried"), "got: {text}");
    assert!(text.contains("ceremony timed out"), "got: {text}");
    assert!(!text.contains("brave"), "the code words must not leak: {text}");
    let _ = (host_service, host_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_loop_retries_a_bad_notice_and_persists_the_right_host() {
    let _guard = lock_test_config();
    let cfg = ConfigDir::new("join-loop-success");
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));

    // Reachable candidate that sends an out-of-phase frame: the real join loop
    // must close it and move to the next pre-dialed notice.
    let bad_dir = unique_dir("bad-notice-host");
    let (bad_ev_tx, _bad_ev_rx) = mpsc::unbounded_channel();
    let (bad_pair_tx, mut bad_pair_rx) = mpsc::channel(2);
    let bad_service = LanService::start(
        &bad_dir,
        Options { serve: true, pairing: Some([11; 16]), ..Default::default() },
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(bad_pair_tx),
        None,
        bad_ev_tx,
    )
    .await
    .expect("bad notice host starts");
    let bad_port = bad_service.hello_json()["port"]
        .as_u64()
        .expect("bad notice host advertises its port") as u16;
    let bad_order = order.clone();
    let bad_task = tokio::spawn(async move {
        let mut link = tokio::time::timeout(Duration::from_secs(10), bad_pair_rx.recv())
            .await
            .expect("bad notice host accepted a stream")
            .expect("bad notice host pair channel is open");
        bad_order.lock().unwrap().push("bad");
        pair_write(&mut link.send, &json!({"type": "identity-expose", "v": 2}))
            .await
            .expect("send the bad candidate's frame");
    });

    // The legitimate host runs the real ceremony and the post-store ack.
    let good_dir = unique_dir("good-notice-host");
    let (good_ev_tx, _good_ev_rx) = mpsc::unbounded_channel();
    let (good_pair_tx, mut good_pair_rx) = mpsc::channel(2);
    let good_service = LanService::start(
        &good_dir,
        Options { serve: true, pairing: Some([12; 16]), ..Default::default() },
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(good_pair_tx),
        None,
        good_ev_tx,
    )
    .await
    .expect("good notice host starts");
    let good_port = good_service.hello_json()["port"]
        .as_u64()
        .expect("good notice host advertises its port") as u16;
    let good_hello = pair_hello(&good_service);
    let good_order = order.clone();
    let good_task = tokio::spawn(async move {
        let mut host = tokio::time::timeout(Duration::from_secs(10), good_pair_rx.recv())
            .await
            .expect("good notice host accepted a stream")
            .expect("good notice host pair channel is open");
        good_order.lock().unwrap().push("good");
        let ceremony = run_ceremony(&mut host, "brave-otter", "3141", "host", &good_hello).await;
        let acked = if ceremony.is_ok() {
            stored_ack(&mut host).await
        } else {
            false
        };
        (ceremony, acked)
    });

    let _seam = test_seams::install_join_seam(
        Duration::from_secs(10),
        vec![
            filament_transport::lan::PairingNotice {
                addr: (Ipv4Addr::LOCALHOST, bad_port).into(),
                label: tunlion_lan::wire::pairing_label(&[11; 16]),
            },
            filament_transport::lan::PairingNotice {
                addr: (Ipv4Addr::LOCALHOST, good_port).into(),
                label: tunlion_lan::wire::pairing_label(&[12; 16]),
            },
        ],
    );
    join_standalone("brave-otter-3141", None, true)
        .await
        .expect("the loop reaches and stores the right host");
    // No wall-clock bound here: at the 10 s seam deadline the loop returns its
    // timeout error instead of Ok, so reaching the ordered "bad" then "good"
    // attempts and a durable ack already proves the first candidate did not
    // consume the whole deadline. A wall-clock margin would only add load flake.
    assert_eq!(
        *order.lock().unwrap(),
        vec!["bad", "good"],
        "the bad candidate is attempted first, then the right host"
    );
    // Host and joiner run in this same process, so both report the same
    // `display_name`; the stored name cannot distinguish them without a
    // production change. Attempt order, exactly one durable record, and the
    // host-side ack identify the successful remote ceremony instead.
    let records = cfg.devices();
    assert_eq!(records.len(), 1, "exactly one durable pairing record");
    assert!(
        records[0]["secret"].as_str().is_some_and(|s| !s.is_empty()),
        "the durable record carries the pair secret"
    );

    bad_task.await.expect("bad candidate task did not panic");
    let (ceremony, acked) = good_task.await.expect("good host task did not panic");
    assert!(ceremony.is_ok(), "the right host completed its ceremony");
    assert!(acked, "the right host acknowledged the durable store");
    let _ = (bad_service, good_service, bad_dir, good_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_failure_ends_the_join_without_another_candidate() {
    let _guard = lock_test_config();
    let cfg = ConfigDir::new("store-failure");
    std::fs::write(cfg.path().join("devices.json"), "not a JSON list")
        .expect("seed an unreadable device store");

    let host_dir = unique_dir("store-failure-host");
    let (host_ev_tx, _host_ev_rx) = mpsc::unbounded_channel();
    let (host_pair_tx, mut host_pair_rx) = mpsc::channel(2);
    let host_service = LanService::start(
        &host_dir,
        Options { serve: true, pairing: Some([9; 16]), ..Default::default() },
        Arc::new(Vec::<filament_transport::lan::LanKey>::new),
        Some(host_pair_tx),
        None,
        host_ev_tx,
    )
    .await
    .expect("store-failure host starts");
    let port = host_service.hello_json()["port"]
        .as_u64()
        .expect("store-failure host advertises its port") as u16;
    let host_hello = pair_hello(&host_service);
    let host_task = tokio::spawn(async move {
        let mut host = tokio::time::timeout(Duration::from_secs(10), host_pair_rx.recv())
            .await
            .expect("store-failure host accepted a stream")
            .expect("store-failure host pair channel is open");
        // The joiner parses `brave-otter-3141` with `split_code`, so its PAKE
        // password is `brave-otter`; the host fixture must use the same bytes.
        let ceremony = run_ceremony(&mut host, "brave-otter", "3141", "host", &host_hello).await;
        // The joiner's next step is the forced store failure, after which it
        // returns and releases this connection. Keep this side open until that
        // close: dropping the last handle here can discard the host frames the
        // joiner is still reading, turning its expected store error into a
        // ceremony failure. Production hosts hold the link through
        // their store and post-store acknowledgement for the same reason.
        if ceremony.is_ok() {
            let _ = host.conn.closed().await;
        }
        ceremony
    });
    let notice = filament_transport::lan::PairingNotice {
        addr: (Ipv4Addr::LOCALHOST, port).into(),
        label: "test".to_string(),
    };
    let _seam = test_seams::install_join_seam(
        Duration::from_secs(15),
        vec![notice],
    );
    let start = Instant::now();
    let error = join_standalone("brave-otter-3141", None, true)
        .await
        .expect_err("a store failure must not report success");
    assert!(
        error.to_string().contains("devices.json is not a JSON list"),
        "got: {error}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "the join returned on the store failure instead of retrying"
    );
    let host_result = tokio::time::timeout(Duration::from_secs(15), host_task)
        .await
        .expect("the host ceremony finished")
        .expect("the host task did not panic");
    assert!(host_result.is_ok(), "host ceremony: {:#}", host_result.err().unwrap());
    let _ = (host_service, host_dir);
}

/// A candidate that resets the connection mid-ceremony did not judge the
/// code. The typed outcome is a transport failure: nothing may tell the
/// person their code was rejected, and the join's last reason must not be a
/// refusal. Before typed outcomes this was inferred as a refusal by
/// elimination.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_candidate_that_resets_mid_ceremony_is_not_a_refusal() {
    let _guard = lock_test_config();
    let _cfg = ConfigDir::new("reset-candidate");
    let mut pair = connected_pair().await;
    pair.host.conn.close(quinn::VarInt::from_u32(7), b"reset mid-ceremony");
    let hello = json!({"role": "joiner-test"});
    let result = join_candidate(
        &mut pair.peer,
        "brave otter",
        "3141",
        &hello,
        Instant::now() + Duration::from_secs(5),
    )
    .await;
    let failure = match result {
        JoinCandidate::Retry(failure) => failure,
        JoinCandidate::Paired { .. } => panic!("a reset candidate cannot pair"),
    };
    assert_eq!(
        failure,
        CandidateFailure::Transport,
        "a reset mid-ceremony is a transport failure, not a refusal"
    );
    assert_eq!(
        rejected_code_line(failure, "lpa1"),
        None,
        "and nothing may tell the person their code was rejected"
    );
}

/// A wrong-code peer is refused deterministically, by construction: a
/// scripted host runs a real ceremony with a different code, so the
/// joiner\'s own confirmation check fails first (its confirm frame
/// precedes any refusal frame on the stream), and the refusal frame the
/// joiner sends back must actually arrive — delivered and finished, not
/// discarded by a racing close. A second scripted exchange covers the
/// peer-refusal direction: a host that sends only the explicit
/// `pake-refused` frame after the exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_code_host_is_a_refusal_via_its_refusal_frame() {
    let _guard = lock_test_config();
    let _cfg = ConfigDir::new("wrong-code-host");
    let scope = crate::identity::IntroScope::Device.to_byte();

    // Wrong-code exchange: scripted host ceremony runs concurrently with
    // the joiner; the joiner aborts on the host confirm, and its refusal
    // frame must reach the host.
    {
        let pair = connected_pair().await;
        let LinkedPair { mut host, mut peer, _host_service, _peer_service, .. } = pair;
        // connected_pair pre-writes a dummy pake-msg to open the stream;
        // drain it so the exchange starts from the real frames.
        let _ = pair_read(&mut host.recv).await;
        let hello = json!({"role": "joiner-test"});
        let joiner = tokio::spawn(async move {
            join_candidate(
                &mut peer,
                "brave otter",
                "3141",
                &hello,
                Instant::now() + Duration::from_secs(10),
            )
            .await
        });
        let mut cer = Ceremony::new("other-otter", "3141", pair_v2_caps(), scope);
        let host_fp = binding(&host.keying_material, "host");
        let joiner_fp = binding(&host.keying_material, "joiner");
        let msg = cer.take_msg_payload().expect("host element");
        pair_write(&mut host.send, &msg).await.expect("write host element");
        // KEM roles are picked per ceremony: if this side decapsulates, its
        // confirm is issuable only after the joiner confirm carrying the
        // ciphertext. Drive the scripted ceremony like the real loop does:
        // feed joiner frames until a confirm payload exists.
        let fps = (host_fp.as_str(), joiner_fp.as_str());
        let mut confirm = None;
        let mut host_aborted = false;
        for _ in 0..4 {
            if let Some(c) = cer.take_confirm_payload(&host_fp, &joiner_fp) {
                confirm = Some(c);
                break;
            }
            let frame = tokio::time::timeout(Duration::from_secs(10), pair_read(&mut host.recv))
                .await
                .expect("joiner frame in time")
                .expect("joiner frame reads");
            match cer.on_signal(&frame, Some(fps)) {
                PakeInbound::Consumed => {}
                PakeInbound::Abort(_) => {
                    // This side aborted first (decapsulator reading the
                    // encapsulator confirm): answer with the refusal
                    // frame, finished, and let the joiner outcome below
                    // prove delivery.
                    host_aborted = true;
                    break;
                }
                other => panic!("host script: unexpected joiner frame outcome: {other:?}"),
            }
        }
        if host_aborted {
            if let Some(refusal) = cer.take_refusal() {
                pair_write(&mut host.send, &refusal).await.expect("write refusal frame");
                let _ = host.send.finish();
            }
        } else {
            let confirm = confirm.expect("host confirm payload");
            pair_write(&mut host.send, &confirm).await.expect("write host confirm");
        }

        // Drain joiner frames concurrently (a real host reads promptly):
        // the joiner\'s refusal must arrive on the finished stream and
        // must not be discarded by its close.
        let mut drain = if host_aborted {
            None
        } else {
            let mut recv = host.recv;
            Some(tokio::spawn(async move {
                // Delayed reader: the refusal must survive a peer that
                // reads 3 s late (transport ack, not a timed wait, is what
                // lets the refuser close safely before this read).
                tokio::time::sleep(Duration::from_secs(3)).await;
                let mut seen = false;
                for _ in 0..4 {
                    match tokio::time::timeout(Duration::from_secs(5), pair_read(&mut recv)).await {
                        Ok(Ok(frame)) => {
                            if frame["type"] == "pake-refused" {
                                seen = true;
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                seen
            }))
        };
        let result = tokio::time::timeout(Duration::from_secs(15), joiner)
            .await
            .expect("joiner task in time")
            .expect("joiner task did not panic");
        let failure = match result {
            JoinCandidate::Retry(failure) => failure,
            JoinCandidate::Paired { .. } => panic!("a wrong-code host cannot pair"),
        };
        assert_eq!(failure, CandidateFailure::Refused, "seed: confirm check failed");
        assert!(
            rejected_code_line(failure, "lpa1").is_some(),
            "only a real refusal may tell the person their code was rejected"
        );
        if let Some(drain) = drain.take() {
            let seen = tokio::time::timeout(Duration::from_secs(10), drain)
                .await
                .expect("drain task in time")
                .expect("drain task did not panic");
            assert!(seen, "the joiner\'s refusal frame must arrive before its close");
        }
        // If the host aborted first it sent the refusal and the joiner
        // reporting Refused (asserted above) is the delivery proof.
    }

    // Peer-refusal exchange: the scripted host sends the explicit
    // `pake-refused` frame after absorbing the joiner element; the joiner
    // must report that refusal, not a transport failure.
    {
        let pair = connected_pair().await;
        let LinkedPair { mut host, mut peer, _host_service, _peer_service, .. } = pair;
        let _ = pair_read(&mut host.recv).await;
        let hello = json!({"role": "joiner-test"});
        let joiner = tokio::spawn(async move {
            join_candidate(
                &mut peer,
                "brave otter",
                "3141",
                &hello,
                Instant::now() + Duration::from_secs(10),
            )
            .await
        });
        let mut cer = Ceremony::new("other-otter", "3141", pair_v2_caps(), scope);
        let host_fp = binding(&host.keying_material, "host");
        let joiner_fp = binding(&host.keying_material, "joiner");
        let msg = cer.take_msg_payload().expect("host element");
        pair_write(&mut host.send, &msg).await.expect("write host element");
        let joiner_msg = tokio::time::timeout(Duration::from_secs(10), pair_read(&mut host.recv))
            .await
            .expect("joiner element in time")
            .expect("joiner element reads");
        let fps = (host_fp.as_str(), joiner_fp.as_str());
        match cer.on_signal(&joiner_msg, Some(fps)) {
            PakeInbound::Consumed => {}
            other => panic!("host script: joiner element not consumed: {other:?}"),
        }
        // Send the explicit refusal frame right after absorbing the
        // joiner element, before any host confirm: the joiner has nothing
        // of ours to abort on, so the refusal frame is its outcome.
        pair_write(&mut host.send, &json!({"type": "pake-refused", "v": 2, "np": "3141"}))
            .await
            .expect("write refusal frame");
        let _ = host.send.finish();

        let result = tokio::time::timeout(Duration::from_secs(15), joiner)
            .await
            .expect("joiner task in time")
            .expect("joiner task did not panic");
        let failure = match result {
            JoinCandidate::Retry(failure) => failure,
            JoinCandidate::Paired { .. } => panic!("a refusing host cannot pair"),
        };
        assert_eq!(failure, CandidateFailure::Refused, "seed: explicit refusal frame");
        assert!(rejected_code_line(failure, "lpa1").is_some());
    }
}
