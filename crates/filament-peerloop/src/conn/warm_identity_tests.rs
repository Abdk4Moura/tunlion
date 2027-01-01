use super::builds::MAX_BUILD_EVENT_BYTES;
use super::*;
use crate::handoff;
use std::sync::atomic::AtomicUsize;

/// A direct-QUIC-shaped transport whose liveness, activity and close are
/// observable. `idle_ms`/`heard_ms` let a test model a link that is quiet
/// but alive (an idle shell) without pretending it is dead.
struct FakeQuic {
    alive: AtomicBool,
    closes: AtomicUsize,
    /// `u64::MAX` = never moved a byte (the Transport default).
    idle_ms: u64,
    /// `None` = transport does not track peer-originated traffic (direct
    /// QUIC); `Some` = relay/DataChannel-style `heard_ms`.
    heard: Option<u64>,
    /// The explicit `dead` flag, separate from `alive`: a QUIC connection
    /// can report closed (`is_alive` false) before that flag latches.
    dead_flag: bool,
    /// True for the fixture where `is_alive` is false but the transport has
    /// not reported `is_dead` yet (a QUIC close before the flag latches).
    closed_not_dead: bool,
    /// The last heartbeat nonce this end sent; the next `take_heartbeat_ack`
    /// answers it, as a live peer's echo would.
    beat_nonce: std::sync::Mutex<Option<(u64, u64)>>,
    /// Set when a heartbeat ack has arrived (stamped at send), cleared on take.
    ack_present: AtomicBool,
    ack_notify: tokio::sync::Notify,
    /// Whether this fixture reports ICE gathering in flight.
    gathering: std::sync::Mutex<bool>,
}
impl FakeQuic {
    fn set_gathering(&self, gathering: bool) {
        *self.gathering.lock().unwrap() = gathering;
    }
    /// Await the ack-arrival event (the transport-level heartbeat ack),
    /// mirroring how production readers stamp arrival before the loop
    /// drains it. No polling: registers interest before checking.
    async fn await_ack(&self) {
        loop {
            let notified = self.ack_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.ack_present.load(Ordering::Relaxed) {
                return;
            }
            notified.await;
        }
    }
    fn with(
        idle_ms: u64,
        heard: Option<u64>,
        alive: bool,
        dead_flag: bool,
        closed_not_dead: bool,
    ) -> Arc<Self> {
        Arc::new(FakeQuic {
            alive: AtomicBool::new(alive),
            closes: AtomicUsize::new(0),
            idle_ms,
            heard,
            dead_flag,
            closed_not_dead,
            beat_nonce: std::sync::Mutex::new(None),
            ack_present: AtomicBool::new(false),
            ack_notify: tokio::sync::Notify::new(),
            gathering: std::sync::Mutex::new(false),
        })
    }
    fn live() -> Arc<Self> {
        Self::with(u64::MAX, None, true, false, false)
    }
    fn idle(idle_ms: u64) -> Arc<Self> {
        Self::with(idle_ms, None, true, false, false)
    }
    fn relay(idle_ms: u64, heard_ms: u64) -> Arc<Self> {
        Self::with(idle_ms, Some(heard_ms), true, false, false)
    }
    fn with_activity(idle_ms: u64, heard_ms: Option<u64>) -> Arc<Self> {
        Self::with(idle_ms, heard_ms, true, false, false)
    }
    /// A transport that is actively moving bytes (idle 0ms).
    fn flowing() -> Arc<Self> {
        Self::with(0, None, true, false, false)
    }
    /// A relay link whose OWN keepalive writes keep `idle_ms` near zero
    /// while the peer has sent nothing (`heard_ms` is old).
    fn relay_writes_only() -> Arc<Self> {
        Self::with(0, Some(u64::MAX), true, false, false)
    }
    /// A relay link whose peer-originated `heard_ms` is fresh.
    fn relay_heard(heard_ms: u64) -> Arc<Self> {
        Self::with(u64::MAX, Some(heard_ms), true, false, false)
    }
    fn dead() -> Arc<Self> {
        Self::with(u64::MAX, Some(u64::MAX), false, true, false)
    }
    /// A WebRTC data channel that latched dead, as the trait sees it:
    /// dead, not alive, heard never.
    fn dead_data_channel() -> Arc<Self> {
        Self::with(u64::MAX, Some(u64::MAX), false, true, false)
    }
    /// QUIC has closed the connection (`is_alive` false) but the `dead`
    /// flag has not latched yet (`is_dead` false).
    fn closed_not_dead() -> Arc<Self> {
        Self::with(u64::MAX, None, false, false, true)
    }
}
#[async_trait::async_trait]
impl Transport for FakeQuic {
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
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    fn is_dead(&self) -> bool {
        self.dead_flag || (!self.alive.load(Ordering::Relaxed) && !self.closed_not_dead)
    }
    fn idle_ms(&self) -> u64 {
        if self.is_dead() {
            return u64::MAX;
        }
        self.idle_ms
    }
    fn heard_ms(&self) -> Option<u64> {
        self.heard
    }
    fn is_gathering(&self) -> bool {
        *self.gathering.lock().unwrap()
    }
    fn force_close(&self) {
        self.closes.fetch_add(1, Ordering::Relaxed);
        self.alive.store(false, Ordering::Relaxed);
    }
    fn heartbeat_ready(&self) -> bool {
        true
    }
    fn send_heartbeat(&self, nonce: u64) -> Result<()> {
        *self.beat_nonce.lock().unwrap() = Some((nonce, filament_transport::clock::now_ms()));
        self.ack_present.store(true, Ordering::Relaxed);
        self.ack_notify.notify_waiters();
        Ok(())
    }
    fn take_heartbeat_ack(&self) -> Option<filament_transport::heartbeat::HeartbeatAck> {
        let (nonce, sent_ms) = self.beat_nonce.lock().unwrap().take()?;
        self.ack_present.store(false, Ordering::Relaxed);
        Some(filament_transport::heartbeat::HeartbeatAck {
            nonce,
            // Arrival-stamped like a real transport reader at the send
            // instant, whenever the loop next drains it.
            received_ms: sent_ms,
        })
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// The link `adopt_direct` builds on the dialer: named by PETNAME, while
/// the roster entry for the same sid carries the DISPLAY name.
fn direct_link(pid: &str, petname: &str, display: &str, t: Arc<dyn Transport>) -> Link {
    let source = t.source_id().unwrap_or(net::SourceId::UNASSIGNED);
    let attempt = t.attempt_id();
    Link {
        peer: None,
        info: json!({ "id": pid, "name": display }),
        name: petname.to_string(),
        uid: None,
        transport: Some(t),
        generation: 7,
        source,
        attempt,
        attempts: 0,
        trusted: true,
        expected_secret: Some((petname.to_string(), "s3cret".to_string())),
        lan_binding: None,
        verified_name: Some(petname.to_string()),
        presence: Presence::Ready,
        direct: true,
        direct_route: "direct-quic".into(),
        established_at: Some(Instant::now()),
        peer_daemon: false,
        identity_device_pub: None,
        announced_device_pub: None,
        transport_id: crate::conn::next_transport_id(),
        pair_proof_answered_epoch: None,
        identity_user_pub: None,
        identity_binding: BindingStrength::None,
        identity_state: IdentityState::Pending,
        identity_cert_expires: None,
        identity_proven_fps: None,
        principal_kind: PrincipalKind::OwnerDevice,
        host: Arc::new(crate::host::NoHost),
    }
}

/// The same link record on a non-direct (WebRTC/DataChannel/relay)
/// transport. `digest_link_active` keys the transport-bounded direct rule
/// on `direct`, so a relay fixture must not be built by `direct_link`.
fn relay_link(pid: &str, petname: &str, display: &str, t: Arc<dyn Transport>) -> Link {
    let mut l = direct_link(pid, petname, display, t);
    l.direct = false;
    l.direct_route = "relay".into();
    l
}

/// A direct link carrying the uid a same-device reconnect is matched on.
fn linked_direct(pid: &str, petname: &str, uid: &str, t: Arc<dyn Transport>) -> Link {
    let mut l = direct_link(pid, petname, &format!("user@{petname}"), t);
    l.uid = Some(uid.to_string());
    l
}

/// The host facts these tests need: the devices a warm-hold tick would dial.
/// Everything else is the host-free default. This replaces the old
/// `TUNLION_CONFIG_DIR` + `devices.json` setup, so the tests need no process
/// global and can run in parallel.
/// The device key these tests give the peer labelled `name`.
fn key_of(name: &str) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in name.bytes().enumerate() {
        k[i % 32] ^= b.wrapping_add(i as u8);
    }
    k
}

#[derive(Default)]
struct TestHost {
    devices: Vec<(String, String)>,
    fleet_rv: bool,
    /// Records the store still carries with their pair secret but which are
    /// REVOKED (`certRevoked` / terminal `principalState`).
    revoked_records: Vec<String>,
    /// Devices whose record denies the L0 transfer capability.
    denied_transfer: Vec<String>,
    /// Mirror the CLI host's baseline: `device_allows(_, "transfer")` is true
    /// for every live record. Off by default so pre-existing tests keep the
    /// inert-host answer.
    transfer_allowed: bool,
    /// The live store record's capability ceiling for `device_ceiling`.
    ceilings: Vec<(String, Vec<String>)>,
    /// Delegated (invited) records' ceilings for `principal_ceiling_for`.
    principal_ceilings: Vec<(String, Vec<String>)>,
    /// The certificate each record holds, for `device_cert_for`.
    certs: Vec<(String, filament_id::DeviceCert)>,
}

#[async_trait::async_trait]
impl HostServices for TestHost {
    fn settings_get_str(&self, _key: &str) -> Option<String> {
        None
    }
    fn pairings(&self) -> Vec<crate::host::Pairing> {
        self.devices
            .iter()
            .map(|(label, secret)| {
                // A record that holds a certificate is bound to that
                // certificate's key, as the store binds it.
                let key = self.certs.iter().find(|(n, _)| n == label).map(|(_, c)| c.device_pub).unwrap_or_else(|| key_of(label));
                crate::host::Pairing::bind(key, secret.clone(), label.clone())
            })
            .collect()
    }
    fn pairing_revoked(&self, key: &[u8; 32]) -> bool {
        self.pairings()
            .into_iter()
            .find(|p| p.key() == *key)
            .is_some_and(|p| self.revoked_records.iter().any(|n| n.eq_ignore_ascii_case(&p.label)))
    }
    fn cert_for_key(&self, key: &[u8; 32]) -> Option<filament_id::DeviceCert> {
        self.certs.iter().find(|(_, c)| c.device_pub == *key).map(|(_, c)| c.clone())
    }
    fn principal_ceiling_for_key(&self, key: &[u8; 32]) -> Option<Vec<String>> {
        let label = self.pairings().into_iter().find(|p| p.key() == *key)?.label;
        self.principal_ceilings.iter().find(|(n, _)| n.eq_ignore_ascii_case(&label)).map(|(_, caps)| caps.clone())
    }
    fn revoked_secrets(&self) -> std::collections::HashSet<String> {
        self.devices
            .iter()
            .filter(|(n, _)| self.revoked_records.iter().any(|r| r.eq_ignore_ascii_case(n)))
            .map(|(_, secret)| secret.clone())
            .collect()
    }
    fn is_self_uid(&self, _my_uid: &str, _peer_uid: Option<&str>) -> bool {
        false
    }
    fn rejoin_unwarned(&self) -> Duration {
        Duration::from_secs(25)
    }
    fn relay_banner(&self) -> String {
        String::new()
    }
    fn relay_forbidden(&self) -> bool {
        false
    }
    fn channel_of(&self, secret: &str) -> String {
        format!("channel-of-{secret}")
    }
    fn fleet_rv_present(&self) -> bool {
        self.fleet_rv
    }
    fn now_secs(&self) -> u64 {
        filament_id::now_secs()
    }
}

/// A `Conn` on a loopback signaling client, with a fresh ICE config cached
/// so no establish ever reaches for the network. Keep the returned socket
/// alive for the duration of the test.
async fn test_conn() -> (Conn, tokio::net::TcpStream, mpsc::UnboundedReceiver<Ev>) {
    test_conn_with_host(Arc::new(TestHost::default())).await
}

/// A `Conn` on a loopback signaling client over an explicit host, with a
/// fresh ICE config cached so no establish ever reaches for the network.
async fn test_conn_with_host(
    host: Arc<dyn HostServices>,
) -> (Conn, tokio::net::TcpStream, mpsc::UnboundedReceiver<Ev>) {
    let (sio, far) = filament_signal::Client::loopback()
        .await
        .expect("loopback client");
    let (tx, rx) = mpsc::unbounded_channel();
    // Port 9 (discard) on loopback: a config GET that does escape the cache
    // fails fast instead of hanging.
    let conn = Conn::for_command(
        filament_transport::TransportContext::default(),
        "http://127.0.0.1:9",
        sio,
        tx,
        "zz-me".to_string(),
        false,
        None,
        false,
        false,
        Arc::new(crate::host::NoLog),
        host,
    );
    lock_ice(&conn.builds.ice_cache).cfg = Some((
        Instant::now(),
        net::ServerConfig {
            ice_servers: vec![],
            chunk_size: 16 * 1024,
        },
    ));
    (conn, far, rx)
}

/// Chaos finding 83681ee4ef: a daemon restarted under 20% loss met a
/// known peer before its `/api/whoami` answer was cached, and the
/// KnownPeer handler awaited candidate gathering inline (1224 ms against
/// the loop's 1000 ms budget). Gathering must never hold the caller; the
/// attempt is armed at once and a peer offer that arrives while we gather
/// is raced as soon as our candidates are in.
#[tokio::test]
async fn a_known_peer_dial_never_waits_for_candidate_gathering() {
    // A server that accepts and never answers: whoami waits out its timeout.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut socks = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            socks.push(sock);
        }
    });
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("peer".into(), "pair-secret".into()), ("peer2".into(), "pair-secret-2".into())],
        ..TestHost::default()
    })).await;
    conn.direct_ok = true;
    conn.server = format!("http://{addr}");
    let pid = "sid-alpha";
    conn.roster
        .insert(pid.into(), json!({ "id": pid, "uid": "uid-alpha" }));

    let started = Instant::now();
    conn.start_direct(pid, "pair-secret").await;
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_millis(200),
        "arming a direct attempt waited {waited:?} for candidate gathering"
    );
    assert!(conn.direct_pending.contains_key(pid), "no direct attempt was armed");
    assert!(conn.direct_gathering_for(pid), "the attempt is not marked as gathering");
    // Still idempotent while gathering: a repeat KnownPeer arms nothing new.
    let attempt = conn.direct_pending[pid].attempt;
    conn.start_direct(pid, "pair-secret").await;
    assert_eq!(conn.direct_pending[pid].attempt, attempt, "a repeat contact re-armed");

    // The peer's offer lands before our candidates: it waits for them.
    conn.on_transport_offer(pid, vec!["127.0.0.1:9".into()], None, None);
    assert!(!conn.direct_pending[pid].racing, "raced before our candidates were gathered");

    // Gathering ends; the loop's pump hands it over and races the held offer.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            conn.pump_builds();
            if !conn.direct_gathering_for(pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("candidate gathering never reported back");
    let pending = &conn.direct_pending[pid];
    assert_eq!(pending.attempt, attempt);
    assert!(pending.racing, "the offer that arrived while gathering was not raced");
    assert!(
        pending.deadline <= Instant::now() + direct_ladder_budget(),
        "the ladder budget did not restart when gathering ended"
    );
    held.abort();
}

/// A gathering report for an attempt that was replaced or retired changes
/// nothing, and the peer offer it was holding is kept for the next
/// attempt, as an offer that finds no pending always is.
#[tokio::test]
async fn a_stale_gathering_report_touches_no_newer_attempt() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-bravo";
    let stale = net::AttemptId::next();
    conn.direct.direct_gathering.insert(
        pid.into(),
        DirectGathering {
            attempt: stale,
            offer: Some((vec!["127.0.0.1:9".into()], None, None, None)),
        },
    );
    conn.apply_direct_gathered(DirectGathered {
        pid: pid.into(),
        attempt: stale,
        punch_sock: None,
        my_srflx: None,
    });
    assert!(!conn.direct.direct_gathering.contains_key(pid), "the stale gathering lingered");
    assert!(!conn.direct_pending.contains_key(pid), "a stale report armed an attempt");
    assert_eq!(
        conn.direct.buffered_offers.get(pid).map(|s| s.offer.0.clone()),
        Some(vec!["127.0.0.1:9".to_string()]),
        "the held peer offer was lost"
    );
}

/// The live LAN regression: an exact authenticated DEVICE reservation that
/// is still the current store's binding must resolve for reach/send routing
/// even though the link stays untrusted and un-Proven. A revoked record
/// (which the store keeps, WITH its pair secret) must resolve nothing even
/// before the next sweep, and its LAN MAC key must not be offered.
/// 2026-11-29, dvps -> studio: studio's daemon held a WebRTC link to dvps and
/// a `tunlion shell dvps` on studio held a younger DIRECT one, both proven as
/// 'studio'. Warm `send` rode the shell client's link (its offer was never
/// answered, 60 s stall) and warm `exec` dropped it as a zombie. A request
/// rides only the link whose far end said, in its `caps`, that it is the
/// daemon; the client's link still counts as "a link to studio" for dedup.
#[tokio::test]
async fn warm_reuse_rides_only_the_link_whose_far_end_is_the_daemon() {
    let (mut conn, _far, _rx) = test_conn().await;
    let mut daemon = relay_link("sid-daemon", "studio", "someone@studio", FakeQuic::flowing());
    daemon.established_at = Some(Instant::now() - Duration::from_secs(140));
    conn.links.insert("sid-daemon".into(), daemon);
    conn.links.insert(
        "sid-shell".into(),
        direct_link("sid-shell", "studio", "someone@studio", FakeQuic::flowing()),
    );
    conn.observe_heartbeats();
    conn.observe_heartbeats();

    // Neither far end has said what it is: nothing is placed, but the device
    // is linked.
    assert!(warm_link_for(&conn, "studio").is_none());
    assert!(conn.has_link_to("studio"));

    // The shell client runs no receive loop; even a `caps` without the daemon
    // flag (a `recv`) does not make a link a place for requests.
    conn.note_peer_caps("sid-shell", &json!({ "type": "caps", "shell": false, "daemon": false }));
    conn.note_peer_caps("sid-shell", &json!({ "type": "caps", "shell": true }));
    assert!(warm_link_for(&conn, "studio").is_none());

    // The daemon's `caps`: its relayed link wins over the direct client link.
    conn.note_peer_caps("sid-daemon", &json!({ "type": "caps", "shell": true, "daemon": true }));
    assert_eq!(warm_link_for(&conn, "studio").map(|(pid, _)| pid).as_deref(), Some("sid-daemon"));
    // Sticky for the pid: a later caps without the flag does not unsay it.
    conn.note_peer_caps("sid-daemon", &json!({ "type": "caps", "shell": false }));
    assert_eq!(warm_link_for(&conn, "studio").map(|(pid, _)| pid).as_deref(), Some("sid-daemon"));
    // A caps for a pid with no link changes nothing.
    conn.note_peer_caps("sid-gone", &json!({ "type": "caps", "daemon": true }));
    assert!(!conn.links.contains_key("sid-gone"));

    // The daemon's link gone: the request dials cold rather than ride the client.
    conn.links.remove("sid-daemon");
    assert!(warm_link_for(&conn, "studio").is_none());
    assert!(conn.has_link_to("studio"));
}

/// A transport that closed flows through the link verdict: the loop's pass
/// records it Down as an event, and placement reads that verdict instead of
/// probing the transport itself.
#[tokio::test]
async fn a_closed_transport_flows_through_the_verdict_and_is_not_placed() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::live();
    let mut l = direct_link("sid-daemon", "studio", "someone@studio", t.clone());
    l.peer_daemon = true;
    conn.links.insert("sid-daemon".into(), l);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert_eq!(
        warm_link_for(&conn, "studio").map(|(pid, _)| pid).as_deref(),
        Some("sid-daemon")
    );
    t.alive.store(false, Ordering::Relaxed);
    conn.observe_heartbeats();
    assert!(
        warm_link_for(&conn, "studio").is_none(),
        "the closed transport's Down verdict is not placed"
    );
}

/// A reach probe is placed by a device's KEY NAME (the CLI resolves a signed
/// name to the key) and the link that proved the device by name answers it:
/// the pong must wake the probe by the rule that placed it. Matching the
/// link's proven name against the probe's spelling left every reach to a
/// sibling this device never paired with "unreachable" while exec, L3 and the
/// daemon's own link to it were fine.
#[tokio::test]
async fn a_pong_on_the_link_that_placed_a_probe_wakes_it_whatever_the_spelling() {
    let key = [9u8; 32];
    let key_name = crate::device_ref::DeviceRef::for_key(&key, None).key_name;
    let mut link = direct_link("sid-sib", "boxb", "boxb", FakeQuic::flowing());
    link.peer_daemon = true;
    link.identity_state = filament_cap::capability::IdentityState::Resolved;
    link.identity_binding = filament_cap::capability::BindingStrength::Proven;
    link.identity_device_pub = Some(key);
    link.identity_proven_fps = None;
    let host = Arc::new(TestHost::default());
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    conn.links.insert("sid-sib".to_string(), link);
    conn.observe_heartbeats();
    conn.observe_heartbeats();

    assert_eq!(conn.link_peer_name("sid-sib").as_deref(), Some("boxb"), "the link names the device by its proven name");
    assert_ne!(conn.link_peer_name("sid-sib").as_deref(), Some(key_name.as_str()), "which is not the spelling the probe used");
    assert!(warm_link_for(&conn, &key_name).is_some(), "placement finds the link by the key name");
}

#[tokio::test]
async fn an_exact_lan_device_binding_resolves_for_reach_and_send_without_trust() {
    fn lan_link(pid: &str) -> Link {
        let mut link = direct_link(pid, "boxb", "boxb", FakeQuic::flowing());
        link.trusted = false;
        link.verified_name = None;
        link.expected_secret = None;
        link.direct_route = filament_transport::lan::ROUTE_LAN.into();
        link.lan_binding = Some(LanBinding {
            name: "boxb".to_string(),
            device: Some(("boxb".to_string(), "s1".to_string())),
        });
        // A LAN link is daemon to daemon: boxb's receive loop said so in its
        // `caps` when the link came up.
        link.peer_daemon = true;
        link
    }

    let host = Arc::new(TestHost {
        devices: vec![("boxb".to_string(), "s1".to_string())],
        transfer_allowed: true,
        ceilings: vec![("boxb".to_string(), vec!["transfer".to_string()])],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let pid = "lan-live";
    conn.links.insert(pid.to_string(), lan_link(pid));
    conn.observe_heartbeats();
    conn.observe_heartbeats();

    assert!(
        warm_link_for(&conn, "boxb").is_some(),
        "reach could not route a live LAN device link"
    );
    assert!(
        conn.link_matches_device(pid, "boxb", "s1"),
        "send could not select the LAN target"
    );
    assert_eq!(conn.authenticated_lan_peer(pid).as_deref(), Some("boxb"));
    assert_eq!(
        conn.link_peer_name(pid).as_deref(),
        Some("boxb"),
        "reach-pong could not key a LAN link by its exact device binding"
    );
    assert!(!conn.link(pid).unwrap().trusted, "routing must not mint trust");
    assert!(
        conn.link(pid).unwrap().verified_name.is_none(),
        "routing must not mint a verified name"
    );

    // A re-pair (different secret) resolves nothing.
    assert!(!conn.link_matches_device(pid, "boxb", "other"));
    // A session-revoked binding resolves nothing.
    conn.builds.revoked_bindings.insert("s1".to_string());
    assert!(warm_link_for(&conn, "boxb").is_none());
    assert_eq!(conn.authenticated_lan_peer(pid), None);

    // A record revoked on disk RETAINS its pair secret. With no sweep yet
    // (revoked_bindings empty) it must still never route, be selected, be
    // consented to, or yield a LAN MAC key.
    let revoked_host = Arc::new(TestHost {
        devices: vec![("boxb".to_string(), "s1".to_string())],
        revoked_records: vec!["boxb".to_string()],
        transfer_allowed: true,
        ceilings: vec![("boxb".to_string(), vec!["transfer".to_string()])],
        ..Default::default()
    });
    let (mut revoked_conn, _far, _rx) = test_conn_with_host(revoked_host.clone()).await;
    revoked_conn.links.insert(pid.to_string(), lan_link(pid));
    assert!(revoked_conn.builds.revoked_bindings.is_empty(), "no sweep has run yet");
    assert!(
        warm_link_for(&revoked_conn, "boxb").is_none(),
        "a revoked record with a retained secret routed reach"
    );
    assert!(!revoked_conn.link_matches_device(pid, "boxb", "s1"));
    assert_eq!(revoked_conn.authenticated_lan_peer(pid), None);
    assert!(revoked_conn.link_peer_name(pid).is_none());
    assert!(
        crate::lan_glue::keys(&*revoked_host, None).is_empty(),
        "a revoked record's retained secret was offered as a LAN MAC key"
    );
    // #932: the fleet secret is a listener key of its own, under the name no
    // petname can be, so a sibling's LAN dial authenticates and its link is
    // then admitted by certificate.
    let with_fleet = crate::lan_glue::keys(&*revoked_host, Some("rv".to_string()));
    assert_eq!(with_fleet.len(), 1, "only the fleet key: the revoked record still yields none");
    assert!(with_fleet[0].fleet && with_fleet[0].secret == "rv");
    assert_eq!(with_fleet[0].name, crate::limits::FLEET_LINK_NAME);

    // A REMOVED record (forgotten) has no live row, so it must also keep the
    // empty ceiling and never answer the pong registry.
    let removed_host = Arc::new(TestHost {
        devices: vec![],
        transfer_allowed: true,
        ceilings: vec![("boxb".to_string(), vec!["transfer".to_string()])],
        ..Default::default()
    });
    let (mut removed_conn, _far, _rx) = test_conn_with_host(removed_host).await;
    removed_conn.links.insert(pid.to_string(), lan_link(pid));
    assert!(removed_conn.link_peer_name(pid).is_none());
}

/// A key-joined device's link (met on an access channel, no pair, no name
/// proved) is placed and its reach-pong keyed by the key name of the key its
/// overlay announce proved, and by nothing else: not its presence name.
#[tokio::test]
async fn a_link_known_only_by_its_announced_key_is_reached_by_its_key_name() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "access-link";
    let mut link = direct_link(pid, "ci-runner", "dvps", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = true;
    conn.links.insert(pid.to_string(), link);
    let key = [0x5a; 32];
    let kn = crate::device_ref::DeviceRef::for_key(&key, None).key_name;
    assert!(warm_link_for(&conn, &kn).is_none(), "no key proved yet: not reachable by any key name");
    assert_eq!(conn.link_peer_name(pid), None);
    conn.note_announced_key(pid, key);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert_eq!(warm_link_for(&conn, &kn).map(|(p, _)| p).as_deref(), Some(pid));
    assert_eq!(warm_link_for(&conn, &hex::encode(key)).map(|(p, _)| p).as_deref(), Some(pid));
    assert_eq!(conn.link_peer_name(pid).as_deref(), Some(kn.as_str()), "the reach-pong keys it by its key name");
    for presence in ["dvps", "ci-runner"] {
        assert!(warm_link_for(&conn, presence).is_none(), "{presence}: a presence name reaches nothing");
    }
}

/// A live daemon link, re-made seconds ago and not yet proven, is a proof in
/// flight: a warm request by key that misses is told so (the client asks
/// again). Once its key is proven, or once it has been unproven for
/// `PROOF_IN_FLIGHT`, it is not.
#[tokio::test]
async fn a_fresh_unproven_daemon_link_is_a_proof_in_flight() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "lease-link";
    let mut link = direct_link(pid, "ci-runner", "ci-runner", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = true;
    link.identity_device_pub = None;
    link.identity_state = filament_cap::capability::IdentityState::Pending;
    link.identity_binding = filament_cap::capability::BindingStrength::None;
    let now = Instant::now();
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    assert!(crate::conn::proof_in_flight(&conn, now), "fresh and unproven: in flight");
    assert!(
        !crate::conn::proof_in_flight(&conn, now + crate::conn::PROOF_IN_FLIGHT + Duration::from_secs(1)),
        "unproven for longer than the bound: not in flight"
    );
    conn.note_announced_key(pid, [0x5a; 32]);
    assert!(!crate::conn::proof_in_flight(&conn, now), "its key is known: nothing in flight");
}

/// A live link whose key is proven but whose `caps` (what says it is the
/// device's daemon) has not arrived yet is also a request in flight: the
/// verdict is Up before the caps lands, and a request by key in between
/// found "no link". The client is told to ask again, until the link is old
/// enough that it is plainly no daemon.
#[tokio::test]
async fn a_fresh_proven_link_whose_caps_has_not_arrived_is_in_flight() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "caps-pending";
    let mut link = direct_link(pid, "test-b", "test-b", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = false;
    let now = Instant::now();
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    conn.note_announced_key(pid, [0x5a; 32]);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(crate::access_gate::peer_device_key(&conn.links[pid]).is_some(), "the key is proven");
    assert!(crate::conn::proof_in_flight(&conn, now), "proven, caps not yet here: in flight");
    conn.note_peer_caps(pid, &serde_json::json!({"daemon": true}));
    assert!(!crate::conn::proof_in_flight(&conn, now), "the caps arrived: nothing in flight");
    conn.links.get_mut(pid).unwrap().peer_daemon = false;
    assert!(
        !crate::conn::proof_in_flight(&conn, now + crate::conn::PROOF_IN_FLIGHT + Duration::from_secs(1)),
        "no caps for longer than the bound: it is no daemon link"
    );
}

/// A link the daemon is building for a peer (no transport yet: verdict
/// Dialing) is a link in flight: a warm request for that peer waits for the
/// build's outcome instead of being told at once there is no live link (the
/// relayed slow-link gate: an exec during a rebuild failed in milliseconds
/// while the link came Up seconds later). A peer the link does not name, or
/// one that said it is away, has nothing in flight.
#[tokio::test]
async fn a_link_being_built_for_the_peer_is_in_flight() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "building";
    let mut link = relay_link(pid, "test-b", "test-b", FakeQuic::flowing());
    link.transport = None;
    link.established_at = None;
    link.verified_name = None;
    conn.links.insert(pid.to_string(), link);
    let now = Instant::now();
    assert_eq!(conn.link_liveness(pid), crate::link_manager::liveness::Liveness::Dialing);
    assert!(crate::conn::replacement_connecting(&conn, "test-b", now), "its link is being built: in flight");
    assert!(!crate::conn::replacement_connecting(&conn, "test-c", now), "another peer: nothing in flight");
}

/// A warm exec held for a link being built waits on the build, not a clock:
/// it is not given back while the build runs, however long, and when the
/// ladder gives up on the link it is answered at once with why the link
/// closed (not held again for a replacement nothing will build).
#[tokio::test]
async fn a_held_exec_waits_for_the_build_and_hears_why_it_ended() {
    use crate::control::{Req, ReqKind};
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "building";
    let mut link = relay_link(pid, "test-b", "test-b", FakeQuic::flowing());
    link.transport = None;
    link.established_at = None;
    link.verified_name = None;
    conn.links.insert(pid.to_string(), link);
    let now = Instant::now();

    let dir = std::env::temp_dir().join(format!("hb-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let mut client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock = listener.accept().await.unwrap();
    let req = Req {
        kind: ReqKind::Exec { peer: "test-b".into(), argv: vec!["true".into()], cwd: None, env: vec![], tty: false, ask: None, account: None, hold_until: None },
        sock,
    };
    let (tx, _evrx) = tokio::sync::mpsc::unbounded_channel();
    let mut muxes = crate::l2::MuxMap::default();
    crate::l2::warm_exec::handle_warm_exec(&conn, &mut muxes, &tx, req).await;
    assert_eq!(conn.held_count(), 1, "held for the build");
    let held = tunlion_client::read_line(&mut client, 4096).await.unwrap();
    assert!(tunlion_client::is_held(&held), "{held}");
    // A build's hold states its deadline, the proof window, like every hold
    // (review of merge/0910-roots, M3: it stated none, and a client waited on
    // it forever); within it the build, not a clock, ends the hold.
    let stated = serde_json::from_str::<serde_json::Value>(&held).unwrap()["answer_within_ms"].as_u64();
    assert!(stated.is_some_and(|ms| ms <= PROOF_IN_FLIGHT.as_millis() as u64 && ms > 0), "{held}");
    assert!(conn.take_ready_held(now + Duration::from_secs(10)).is_empty(), "the build still runs within its window");

    conn.retire_sid(pid, false);
    conn.retire_link(pid, crate::conn::DropReason::StuckLadder);
    let ready = conn.take_ready_held(Instant::now());
    assert_eq!(ready.len(), 1, "the build ended: the request comes back");
    crate::l2::warm_exec::handle_warm_exec(&conn, &mut muxes, &tx, ready.into_iter().next().unwrap()).await;
    assert_eq!(conn.held_count(), 0, "answered, not held again for a rebuild nothing makes");
    let answer = tunlion_client::read_line(&mut client, 4096).await.unwrap();
    let v: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(v["ok"], false, "{answer}");
    assert!(v["err"].as_str().unwrap().contains("StuckLadder"), "the answer says why the link closed: {answer}");
    std::fs::remove_dir_all(&dir).ok();
}

/// A warm exec for a peer whose link is still in flight is held by the daemon,
/// not bounced to the client to ask again: it comes back (`take_ready_execs`)
/// when the link's caps arrives, and is not given back while it is still
/// waiting; after the hold it comes back to be told "no warm path".
#[tokio::test]
async fn a_warm_exec_for_a_link_in_flight_is_held_until_it_is_ready() {
    use crate::control::{Req, ReqKind};
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "caps-pending";
    let mut link = direct_link(pid, "test-b", "test-b", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = false;
    let now = Instant::now();
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    conn.note_announced_key(pid, [0x5a; 32]);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let kn = crate::device_ref::DeviceRef::for_key(&[0x5a; 32], None).key_name;

    let dir = std::env::temp_dir().join(format!("hx-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let _client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock = listener.accept().await.unwrap();
    let req = Req {
        kind: ReqKind::Exec { peer: kn, argv: vec![], cwd: None, env: vec![], tty: false, ask: None, account: None, hold_until: None },
        sock,
    };
    conn.hold_request(req);
    assert!(conn.take_ready_held(now).is_empty(), "the link is in flight: the request waits");
    conn.note_peer_caps(pid, &serde_json::json!({"daemon": true}));
    let ready = conn.take_ready_held(now);
    assert_eq!(ready.len(), 1, "the caps arrived: the request is served again");
    conn.hold_request(ready.into_iter().next().unwrap());
    conn.links.get_mut(pid).unwrap().peer_daemon = false;
    assert!(conn.take_ready_held(now).is_empty(), "in flight again: waits");
    let late = now + crate::conn::PROOF_IN_FLIGHT + Duration::from_secs(1);
    assert_eq!(conn.take_ready_held(late).len(), 1, "the hold ran out: it comes back to be answered");
    std::fs::remove_dir_all(&dir).ok();
}

/// A starting daemon answers no request "no link" before it knows who is
/// online: until the first digest is heard, and then until each of the
/// owner's devices it listed has a link here, every device's link is in
/// flight; once settled, a device with no link is a miss again. Right after
/// a daemon start ssh and exec said "the daemon holds no link" (2027-01-01).
#[tokio::test]
async fn a_starting_daemon_holds_a_request_until_presence_settles() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let now = Instant::now();
    let kn = crate::device_ref::DeviceRef::for_key(&[0x5b; 32], None).key_name;
    assert!(link_in_flight(&conn, &kn, now).is_none(), "a command that never waits on presence: nothing in flight");
    conn.await_first_presence(now);
    assert!(link_in_flight(&conn, &kn, now).is_some(), "nothing heard yet: in flight");
    conn.note_presence_heard(vec!["sid-sibling".to_string()]);
    assert!(link_in_flight(&conn, &kn, now).is_some(), "the digest listed a sibling with no link yet: in flight");
    // The sibling's link appears: presence settles (said once, at the next
    // look), and what is in flight from here is links, not presence.
    conn.links.insert("sid-sibling".to_string(), direct_link("sid-sibling", "test-b", "test-b", FakeQuic::flowing()));
    let _ = link_in_flight(&conn, &kn, now);
    conn.links.remove("sid-sibling");
    assert!(link_in_flight(&conn, &kn, now).is_none(), "settled once every listed sibling had a link: a missing link is a miss");
    conn.await_first_presence(now);
    let late = now + crate::conn::PROOF_IN_FLIGHT + Duration::from_secs(1);
    assert!(link_in_flight(&conn, &kn, late).is_none(), "the window ran out: settled");
}

/// A held request whose client has gone is never released: the client
/// disconnects while its exec waits on the link, the link comes up, and the
/// request is dropped, not served (the command is never sent to the peer).
/// A client still connected is served as before.
#[tokio::test]
async fn a_held_request_whose_client_left_is_dropped_not_sent() {
    use crate::control::{Req, ReqKind};
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "caps-pending";
    let mut link = direct_link(pid, "test-b", "test-b", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = false;
    let now = Instant::now();
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    conn.note_announced_key(pid, [0x5a; 32]);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let kn = crate::device_ref::DeviceRef::for_key(&[0x5a; 32], None).key_name;

    let dir = std::env::temp_dir().join(format!("hg-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let exec = |sock| Req {
        kind: ReqKind::Exec { peer: kn.clone(), argv: vec!["touch".into(), "x".into()], cwd: None, env: vec![], tty: false, ask: None, account: None, hold_until: None },
        sock,
    };
    let gone_client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let gone = exec(listener.accept().await.unwrap());
    let kept_client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let kept = exec(listener.accept().await.unwrap());
    conn.hold_request(gone);
    conn.hold_request(kept);
    assert!(conn.take_ready_held(now).is_empty(), "the link is in flight: both wait");
    drop(gone_client);
    conn.note_peer_caps(pid, &serde_json::json!({"daemon": true}));
    let ready = conn.take_ready_held(now);
    assert_eq!(ready.len(), 1, "the link is up: only the request whose client is still there is served");
    assert!(!ready[0].client_gone());
    assert_eq!(conn.held_count(), 0, "the gone client's request is dropped, not kept");
    drop(kept_client);
    std::fs::remove_dir_all(&dir).ok();
}

/// A paired device is never held on a starting daemon's presence: its verb
/// has a cold dial of its own, and waited out the 20 s window first.
#[tokio::test]
async fn presence_never_holds_a_request_for_a_paired_device() {
    let host = TestHost { devices: vec![("desk".to_string(), "sec-desk".to_string())], ..TestHost::default() };
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(host)).await;
    let now = Instant::now();
    conn.await_first_presence(now);
    let desk_kn = crate::device_ref::DeviceRef::for_key(&key_of("desk"), None).key_name;
    assert!(link_in_flight(&conn, "desk", now).is_none(), "the pairing by its label: not held");
    assert!(link_in_flight(&conn, &desk_kn, now).is_none(), "the pairing by its key name: not held");
    let member = crate::device_ref::DeviceRef::for_key(&[0x6c; 32], None).key_name;
    assert!(link_in_flight(&conn, &member, now).is_some(), "a member is still held on presence");
}

/// A link being built that has proved no key may be any device, so it holds
/// a request by key only as a guess: until the proof window from the first
/// hold, never as long as that build lasts (device C redialling must not
/// hang `tunlion ssh B` while B is offline).
#[tokio::test]
async fn an_unkeyed_build_holds_a_request_by_key_for_the_proof_window_only() {
    use crate::control::{Req, ReqKind};
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let mut redial = direct_link("sid-c", "c", "c", FakeQuic::flowing());
    redial.transport = None; // Dialing
    redial.verified_name = None;
    redial.expected_secret = None;
    redial.trusted = false;
    conn.links.insert("sid-c".to_string(), redial);
    let now = Instant::now();
    let b = crate::device_ref::DeviceRef::for_key(&[0x7d; 32], None).key_name;
    assert_eq!(link_in_flight(&conn, &b, now), Some(InFlight::Unkeyed));
    assert_eq!(InFlight::Unkeyed.deadline(None, now), now + PROOF_IN_FLIGHT, "first held: the proof window from now");
    let first = now + Duration::from_secs(3);
    assert_eq!(InFlight::Unkeyed.deadline(Some(first), now + Duration::from_secs(9)), first, "later looks keep the first deadline");
    assert_eq!(InFlight::Build.deadline(None, now), now + PROOF_IN_FLIGHT, "a build of the peer itself states the proof window");
    assert_eq!(InFlight::Build.deadline(Some(first), now), first, "a stated deadline is kept across a build");
    assert_eq!(InFlight::Until(first + PROOF_IN_FLIGHT).deadline(Some(first), now), first, "never moved later");
    // The client's slack past a stated deadline is the daemon's own loop-pass
    // bound: a daemon that made no pass within it is wedged by its own rule.
    assert_eq!(tunlion_client::HELD_ANSWER_SLACK.as_millis() as u64, filament_transport::heartbeat::LOOP_ANSWER_BOUND_MS);

    let dir = std::env::temp_dir().join(format!("hu-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let _client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock = listener.accept().await.unwrap();
    let req = Req { kind: ReqKind::Open { peer: b, rport: 22, hold_until: None }, sock };
    conn.hold_request(req);
    let late = Instant::now() + PROOF_IN_FLIGHT + Duration::from_secs(1);
    assert_eq!(conn.take_ready_held(late).len(), 1, "past the window it is answered, though C still dials");
    assert_eq!(conn.links.get("sid-c").map(|_| conn.link_liveness("sid-c")), Some(crate::link_manager::liveness::Liveness::Dialing));
    std::fs::remove_dir_all(&dir).ok();
}

/// The daemon, handed a warm exec while its link to the peer is in flight
/// (key proven, caps not here), neither answers nor drops it: it holds it. The
/// client sees nothing yet; the link's caps arriving (a link event, no timer)
/// makes it ready; and past the hold it is answered "no warm path" at once
/// (the client then takes the cold path).
#[tokio::test]
async fn the_daemon_holds_a_warm_exec_for_a_link_in_flight_and_answers_when_the_hold_ends() {
    use crate::control::{Req, ReqKind};
    use tokio::io::AsyncReadExt as _;
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "caps-pending";
    let mut link = direct_link(pid, "test-b", "test-b", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = false;
    let now = Instant::now();
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    conn.note_announced_key(pid, [0x5a; 32]);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let kn = crate::device_ref::DeviceRef::for_key(&[0x5a; 32], None).key_name;

    let dir = std::env::temp_dir().join(format!("hd-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let mut client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock = listener.accept().await.unwrap();
    let exec = |sock, hold_until| Req {
        kind: ReqKind::Exec { peer: kn.clone(), argv: vec!["true".into()], cwd: None, env: vec![], tty: false, ask: None, account: None, hold_until },
        sock,
    };
    let (tx, _evrx) = tokio::sync::mpsc::unbounded_channel();
    let mut muxes = crate::l2::MuxMap::default();

    crate::l2::warm_exec::handle_warm_exec(&conn, &mut muxes, &tx, exec(sock, None)).await;
    assert_eq!(conn.held_count(), 1, "the daemon holds the request");
    // The client is told the request is held, and nothing else: no answer
    // (ok or err) while the link is in flight.
    let held = tokio::time::timeout(Duration::from_secs(1), tunlion_client::read_line(&mut client, 4096))
        .await
        .expect("the held line arrives")
        .expect("a line");
    assert!(tunlion_client::is_held(&held), "the first line says the request is held: {held}");
    let mut byte = [0u8; 1];
    let silent = tokio::time::timeout(Duration::from_millis(150), client.read(&mut byte)).await;
    assert!(silent.is_err(), "the client was answered while the link was in flight");

    assert!(conn.take_ready_held(now).is_empty(), "no link event since: still waiting");
    conn.note_peer_caps(pid, &serde_json::json!({"daemon": true}));
    let ready = conn.take_ready_held(now);
    assert_eq!(ready.len(), 1, "the caps arrived: the request is ready");

    // Past the hold, with the link still in flight: answered, not held again.
    conn.links.get_mut(pid).unwrap().peer_daemon = false;
    let sock = {
        let _client2 = tunlion_client::ControlStream::connect(&path).await.unwrap();
        let s = listener.accept().await.unwrap();
        std::mem::forget(_client2);
        s
    };
    let past = Some(now - Duration::from_secs(1));
    crate::l2::warm_exec::handle_warm_exec(&conn, &mut muxes, &tx, exec(sock, past)).await;
    assert_eq!(conn.held_count(), 0, "a request whose hold ended is answered, not held again");
    std::fs::remove_dir_all(&dir).ok();
}

/// V1 run 5's shape: the old link is gone and the replacement link is still
/// connecting (fresh, alive, neither its key nor its daemon caps landed yet).
/// An exec and a shell (PTY) request for that device must wait for the
/// replacement's up event, not fail at once with "no link".
#[tokio::test]
async fn exec_and_shell_wait_for_a_connecting_replacement_link() {
    use crate::control::{Req, ReqKind};
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let now = Instant::now();
    let mut old = direct_link("old", "studio", "someone@studio", FakeQuic::live());
    old.established_at = Some(now - Duration::from_secs(60));
    conn.links.insert("old".into(), old);
    conn.drop_link("old", DropReason::VerdictDown);
    assert!(crate::conn::replacement_connecting(&conn, "studio", now), "a just-dropped old link still expects its replacement");

    let pid = "replacement";
    let mut link = direct_link(pid, "studio", "someone@studio", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = false;
    link.identity_state = filament_cap::capability::IdentityState::Pending;
    link.identity_binding = filament_cap::capability::BindingStrength::None;
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    assert!(
        crate::conn::replacement_connecting(&conn, "studio", now),
        "a fresh connecting link for the peer is a replacement in flight"
    );

    let dir = std::env::temp_dir().join(format!("hv-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let _c1 = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock1 = listener.accept().await.unwrap();
    let _c2 = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock2 = listener.accept().await.unwrap();
    let (tx, _evrx) = tokio::sync::mpsc::unbounded_channel();
    let mut muxes = crate::l2::MuxMap::default();
    let ptys = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

    let exec = Req {
        kind: ReqKind::Exec { peer: "studio".into(), argv: vec!["true".into()], cwd: None, env: vec![], tty: false, ask: None, account: None, hold_until: None },
        sock: sock1,
    };
    crate::l2::warm_exec::handle_warm_exec(&conn, &mut muxes, &tx, exec).await;
    let pty = Req {
        kind: ReqKind::Pty {
            peer: "studio".into(),
            session: "s1".into(),
            cols: 80,
            rows: 24,
            term: "xterm".into(),
            cmd: String::new(),
            ask: None,
            keep: false,
            account: None,
            resume_from: None,
            hold_until: None,
        },
        sock: sock2,
    };
    crate::daemon_ctl::handle_warm_pty(&conn, &mut muxes, &ptys, &tx, pty).await;
    assert_eq!(conn.held_count(), 2, "exec and shell both wait for the replacement");
    assert!(conn.take_ready_held(now).is_empty(), "the replacement is still connecting");

    conn.note_announced_key(pid, [0x5a; 32]);
    conn.note_peer_caps(pid, &serde_json::json!({"daemon": true}));
    conn.links.get_mut(pid).unwrap().verified_name = Some("studio".into());
    conn.links.get_mut(pid).unwrap().trusted = true;
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(warm_link_for(&conn, "studio").is_some(), "the replacement is up");
    let ready = conn.take_ready_held(now);
    assert_eq!(ready.len(), 2, "both waiters are served on the replacement's up event");
    std::fs::remove_dir_all(&dir).ok();
}

/// A warm open whose link died under verification re-holds through the shared
/// queue handle (dirty), waits for the replacement, and is served on its up.
#[tokio::test]
async fn a_reheld_warm_request_waits_for_the_replacement_up_event() {
    use crate::control::{Req, ReqKind};
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let now = Instant::now();
    let old_t = FakeQuic::flowing();
    let mut old = direct_link("old", "studio", "someone@studio", old_t.clone());
    old.peer_daemon = true;
    conn.links.insert("old".into(), old);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(warm_link_for(&conn, "studio").is_some(), "premise: old link warm");
    old_t.alive.store(false, Ordering::Relaxed);
    conn.observe_heartbeats();
    conn.drop_link("old", DropReason::VerdictDown);

    let pid = "replacement";
    let mut link = direct_link(pid, "studio", "someone@studio", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = false;
    link.identity_state = filament_cap::capability::IdentityState::Pending;
    link.identity_binding = filament_cap::capability::BindingStrength::None;
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);

    let dir = std::env::temp_dir().join(format!("hr-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let _client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock = listener.accept().await.unwrap();
    let req = Req {
        kind: ReqKind::Pty {
            peer: "studio".into(),
            session: "s1".into(),
            cols: 80,
            rows: 24,
            term: "xterm".into(),
            cmd: String::new(),
            ask: None,
            keep: false,
            account: None,
            resume_from: None,
            hold_until: None,
        },
        sock,
    };
    let rehold = conn.rehold_handle();
    rehold(req);
    assert_eq!(conn.held_count(), 1);
    assert!(conn.take_ready_held(now).is_empty(), "reheld request waits for the replacement");

    conn.note_announced_key(pid, [0x5a; 32]);
    conn.note_peer_caps(pid, &serde_json::json!({"daemon": true}));
    conn.links.get_mut(pid).unwrap().verified_name = Some("studio".into());
    conn.links.get_mut(pid).unwrap().trusted = true;
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(warm_link_for(&conn, "studio").is_some());
    assert_eq!(conn.take_ready_held(now).len(), 1, "served on the replacement up event");
    std::fs::remove_dir_all(&dir).ok();
}

/// A dropped link keeps its peer name/key as "replacement expected" only for
/// the proof-in-flight bound; after that a request fails as before.
#[tokio::test]
async fn a_recent_drop_waits_only_until_the_replacement_bound() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let now = Instant::now();
    let mut old = direct_link("old", "studio", "someone@studio", FakeQuic::live());
    old.established_at = Some(now - Duration::from_secs(60));
    conn.links.insert("old".into(), old);
    conn.drop_link("old", DropReason::VerdictDown);
    assert!(crate::conn::replacement_connecting(&conn, "studio", now));
    assert!(
        !crate::conn::replacement_connecting(&conn, "studio", now + crate::conn::PROOF_IN_FLIGHT + Duration::from_secs(1)),
        "past the replacement bound, no link is waited for"
    );
}

/// The same decision for a send: the daemon, handed a `send-link` while its link to the peer is in flight
/// (key proven, caps not here), neither answers nor drops it: it holds it. The
/// client sees nothing yet; the link's caps arriving (a link event, no timer)
/// makes it ready; and past the hold it is answered "no warm path" at once
/// (the client then takes the cold path).
#[tokio::test]
async fn the_daemon_holds_a_warm_send_for_a_link_in_flight_and_answers_when_the_hold_ends() {
    use crate::control::{Req, ReqKind};
    use tokio::io::AsyncReadExt as _;
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "caps-pending";
    let mut link = direct_link(pid, "test-b", "test-b", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = false;
    let now = Instant::now();
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    conn.note_announced_key(pid, [0x5a; 32]);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let kn = crate::device_ref::DeviceRef::for_key(&[0x5a; 32], None).key_name;

    let dir = std::env::temp_dir().join(format!("hs-{}-{}", std::process::id(), now.elapsed().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&path, tunlion_client::Access::Owner).unwrap();
    let mut client = tunlion_client::ControlStream::connect(&path).await.unwrap();
    let sock = listener.accept().await.unwrap();
    let exec = |sock, hold_until| Req {
        kind: ReqKind::SendLink { peer: kn.clone(), ids: vec!["t1".into()], any: false, hold_until },
        sock,
    };

    crate::l2::warm_send::handle_warm_send(&conn, exec(sock, None)).await;
    assert_eq!(conn.held_count(), 1, "the daemon holds the request");
    // The client is told the request is held, and nothing else: no answer
    // (ok or err) while the link is in flight.
    let held = tokio::time::timeout(Duration::from_secs(1), tunlion_client::read_line(&mut client, 4096))
        .await
        .expect("the held line arrives")
        .expect("a line");
    assert!(tunlion_client::is_held(&held), "the first line says the request is held: {held}");
    let mut byte = [0u8; 1];
    let silent = tokio::time::timeout(Duration::from_millis(150), client.read(&mut byte)).await;
    assert!(silent.is_err(), "the client was answered while the link was in flight");

    assert!(conn.take_ready_held(now).is_empty(), "no link event since: still waiting");
    conn.note_peer_caps(pid, &serde_json::json!({"daemon": true}));
    let ready = conn.take_ready_held(now);
    assert_eq!(ready.len(), 1, "the caps arrived: the request is ready");

    // Past the hold, with the link still in flight: answered, not held again.
    conn.links.get_mut(pid).unwrap().peer_daemon = false;
    let sock = {
        let _client2 = tunlion_client::ControlStream::connect(&path).await.unwrap();
        let s = listener.accept().await.unwrap();
        std::mem::forget(_client2);
        s
    };
    let past = Some(now - Duration::from_secs(1));
    crate::l2::warm_send::handle_warm_send(&conn, exec(sock, past)).await;
    assert_eq!(conn.held_count(), 0, "a request whose hold ended is answered, not held again");
    std::fs::remove_dir_all(&dir).ok();
}

/// Re-adopting an EXISTING link over LAN starts its identity over. A link
/// that had proven a device key, or held sibling or owner standing, keeps
/// none of it when the LAN binding no longer resolves, and a LAN pair is
/// re-resolved from the record rather than inheriting the old key.
#[tokio::test]
async fn an_existing_link_adopted_over_lan_keeps_no_stale_identity() {
    fn stale(pid: &str, log: &Arc<std::sync::Mutex<Vec<String>>>) -> Link {
        let dead: Arc<dyn Transport> = Rec::new("dead-serving", log);
        dead.force_close();
        let mut link = relay_link(pid, "boxb", "boxb", dead);
        link.trusted = true;
        link.verified_name = Some("boxb".into());
        link.identity_device_pub = Some([7; 32]);
        link.identity_user_pub = Some([8; 32]);
        link.identity_binding = BindingStrength::Proven;
        link.identity_state = IdentityState::Resolved;
        link.identity_cert_expires = Some(u64::MAX);
        link.principal_kind = PrincipalKind::FleetSibling;
        link
    }
    for (what, host) in [
        (
            "revoked record",
            TestHost {
                devices: vec![("boxb".to_string(), "s1".to_string())],
                revoked_records: vec!["boxb".to_string()],
                ..Default::default()
            },
        ),
        ("forgotten record", TestHost::default()),
    ] {
        let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(host)).await;
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pid = "sid-lan-stale";
        conn.links.insert(pid.into(), stale(pid, &log));
        let t: Arc<dyn Transport> = Rec::with_attempt("lan", &log, net::AttemptId::next());
        conn.seed_lan(pid, "boxb", "s1", false, t.attempt_id().unwrap());
        assert!(matches!(
            conn.adopt_direct(pid, t, filament_transport::lan::ROUTE_LAN),
            DirectAdoption::Adopted { .. }
        ));
        let link = &conn.links[pid];
        assert!(!link.trusted, "{what}: stale trust survived");
        assert!(link.verified_name.is_none(), "{what}: stale name survived");
        assert!(link.identity_device_pub.is_none(), "{what}: stale device key survived");
        assert!(link.identity_user_pub.is_none(), "{what}: stale user key survived");
        assert_eq!(link.identity_binding, BindingStrength::None, "{what}");
        assert!(link.identity_cert_expires.is_none(), "{what}");
        assert!(!matches!(link.identity_state, IdentityState::Resolved), "{what}");
        assert!(!link.fleet_proven(), "{what}: sibling standing survived");
        assert!(
            matches!(&link.principal_kind, PrincipalKind::Delegated { caps } if caps.is_empty()),
            "{what}: stale principal survived"
        );
        assert!(link.expected_secret.is_none(), "{what}: a pair-proof hypothesis survived");
    }

    // A live binding: the pair, re-resolved, with no inherited key.
    let host = TestHost {
        devices: vec![("boxb".to_string(), "s1".to_string())],
        ..Default::default()
    };
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(host)).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lan-stale";
    conn.links.insert(pid.into(), stale(pid, &log));
    let t: Arc<dyn Transport> = Rec::with_attempt("lan", &log, net::AttemptId::next());
    conn.seed_lan(pid, "boxb", "s1", false, t.attempt_id().unwrap());
    assert!(matches!(
        conn.adopt_direct(pid, t, filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Adopted { .. }
    ));
    let link = &conn.links[pid];
    assert!(link.trusted);
    assert_eq!(link.verified_name.as_deref(), Some("boxb"));
    assert!(link.identity_device_pub.is_none(), "the old device key was inherited");
    assert!(matches!(link.principal_kind, PrincipalKind::OwnerDevice));
}

/// A LAN DEVICE link is the pair only while its exact binding is live. A
/// record revoked on disk (secret retained, no sweep yet) or a forgotten
/// record adopts untrusted, unnamed and with the empty ceiling, exactly
/// what the old blanket LAN rule gave every link. A session-revoked
/// binding is refused before adoption and installs no link at all.
#[tokio::test]
async fn a_lan_link_is_the_pair_only_while_its_binding_is_live() {
    async fn try_adopt(host: TestHost, session_revoked: bool) -> Option<Link> {
        let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(host)).await;
        if session_revoked {
            conn.builds.revoked_bindings.insert("s1".to_string());
        }
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pid = "sid-lan-binding";
        let t: Arc<dyn Transport> = Rec::with_attempt("lan", &log, net::AttemptId::next());
        let attempt = t.attempt_id().unwrap();
        conn.seed_lan(pid, "boxb", "s1", false, attempt);
        match conn.adopt_direct(pid, t, filament_transport::lan::ROUTE_LAN) {
            DirectAdoption::Adopted { .. } => {
                Some(conn.links.remove(pid).unwrap())
            }
            DirectAdoption::Rejected => {
                assert!(!conn.links.contains_key(pid));
                None
            }
            _ => panic!("unexpected LAN adoption outcome"),
        }
    }
    async fn adopt(host: TestHost) -> Link {
        try_adopt(host, false).await.expect("LAN adoption was refused")
    }
    fn live() -> TestHost {
        TestHost {
            devices: vec![("BoxB".to_string(), "s1".to_string())],
            transfer_allowed: true,
            ..Default::default()
        }
    }
    let pair = adopt(live()).await;
    assert!(pair.trusted);
    assert_eq!(
        pair.verified_name.as_deref(),
        Some("BoxB"),
        "the LAN pair must be named by the canonical stored petname"
    );
    assert!(matches!(pair.principal_kind, PrincipalKind::OwnerDevice));
    assert!(pair.expected_secret.is_none(), "a LAN link minted a pair-proof hypothesis");

    // An invited (delegated) record is resolved at adoption like any pair
    // link: with no live certificate it is pinned to the empty ceiling,
    // never left owner-equivalent by the LAN route.
    let invited = TestHost {
        principal_ceilings: vec![("boxb".to_string(), vec!["transfer".to_string()])],
        ..live()
    };
    let invited = adopt(invited).await;
    assert!(
        matches!(&invited.principal_kind, PrincipalKind::Delegated { caps } if caps.is_empty()),
        "a delegated record over LAN was not resolved from its record"
    );

    let revoked = TestHost { revoked_records: vec!["boxb".to_string()], ..live() };
    let forgotten = TestHost { devices: vec![], ..live() };
    assert!(
        try_adopt(live(), true).await.is_none(),
        "a session-revoked LAN binding installed a link"
    );
    for (what, link) in [
        ("revoked record", adopt(revoked).await),
        ("forgotten record", adopt(forgotten).await),
    ] {
        assert!(!link.trusted, "{what}: LAN link was trusted");
        assert!(link.verified_name.is_none(), "{what}: LAN link was named");
        assert!(
            matches!(&link.principal_kind, PrincipalKind::Delegated { caps } if caps.is_empty()),
            "{what}: LAN link carried authority"
        );
    }
}

// --- the pure decision ------------------------------------------------

const CH: &str = "chan-of-x";

#[test]
fn display_name_roster_and_petname_direct_link_is_a_skip() {
    // THE defect: roster says `user@x`, the live direct link is named `x`.
    let roster = [WarmRosterView {
        pid: "sid-1",
        name: Some("user@x"),
        channel: Some(CH),
    }];
    let links = [WarmLinkView {
        pid: "sid-1",
        petname: Some("x"),
        name: "x",
        live: true,
        held: true,
    }];
    assert_eq!(
        warm_decide("x", Some(CH), &links, &roster, 0),
        WarmDecision::Skip {
            pid: "sid-1".into()
        }
    );
    // The pre-fix key (the display name) must not establish either: it is
    // not a paired-device key, but the sid is the live link's sid.
    assert_eq!(
        warm_decide("user@x", None, &links, &roster, 0),
        WarmDecision::Skip {
            pid: "sid-1".into()
        }
    );
}

#[test]
fn a_live_link_to_the_device_under_any_sid_or_name_is_a_skip() {
    // The device reconnected signaling (new sid) and an old daemon instance
    // left a ghost entry; the live link still runs on the original sid,
    // which is no longer in the roster at all. Petname identity carries it.
    let roster = [
        WarmRosterView {
            pid: "sid-ghost",
            name: Some("user@x"),
            channel: Some(CH),
        },
        WarmRosterView {
            pid: "sid-new",
            name: Some("user@x"),
            channel: Some(CH),
        },
    ];
    let links = [WarmLinkView {
        pid: "sid-old",
        petname: Some("x"),
        name: "x",
        live: true,
        held: true,
    }];
    for rotation in 0..4 {
        assert_eq!(
            warm_decide("x", Some(CH), &links, &roster, rotation),
            WarmDecision::Skip {
                pid: "sid-old".into()
            }
        );
    }
}

#[test]
fn no_live_link_dials_only_present_sids_of_the_device_and_rotates() {
    let roster = [
        WarmRosterView {
            pid: "sid-b",
            name: Some("user@x"),
            channel: Some(CH),
        },
        WarmRosterView {
            pid: "sid-a",
            name: Some("user@x"),
            channel: Some(CH),
        },
        // Same display name, different device: never this device's sid.
        WarmRosterView {
            pid: "sid-stranger",
            name: Some("user@x"),
            channel: Some("someone-elses-channel"),
        },
    ];
    // A dead link to the device does not count.
    let links = [WarmLinkView {
        pid: "sid-a",
        petname: Some("x"),
        name: "x",
        live: false,
        held: false,
    }];
    let pick = |r| match warm_decide("x", Some(CH), &links, &roster, r) {
        WarmDecision::Establish { pid } => pid,
        other => panic!("expected an establish, got {other:?}"),
    };
    assert_eq!(pick(0), "sid-a");
    assert_eq!(pick(1), "sid-b");
    assert_eq!(pick(2), "sid-a");
}

#[test]
fn an_absent_device_is_not_dialled() {
    let roster = [WarmRosterView {
        pid: "sid-other",
        name: Some("user@y"),
        channel: Some("chan-of-y"),
    }];
    assert_eq!(
        warm_decide("x", Some(CH), &[], &roster, 0),
        WarmDecision::Absent
    );
}

// --- the Conn paths ---------------------------------------------------

/// The required unit gate: warm_hold_tick with the roster entry `user@x`
/// and a live direct link named by petname `x` neither establishes nor
/// drops anything.
#[tokio::test]
async fn warm_hold_tick_keeps_a_live_direct_link_named_by_petname() {
    let host = Arc::new(TestHost {
        devices: vec![("x".to_string(), "s3cret".to_string())],
        ..Default::default()
    });
    let channel = host.channel_of("s3cret");

    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let t = FakeQuic::live();
    let mut daemon_link = direct_link("sid-1", "x", "user@x", t.clone());
    // The link warm-hold holds is the one to the device's DAEMON (its caps
    // said `daemon: true`); see the #892 tests for a command process's link.
    daemon_link.peer_daemon = true;
    conn.links.insert("sid-1".into(), daemon_link);
    conn.roster.insert(
        "sid-1".into(),
        json!({ "id": "sid-1", "name": "user@x", "uid": "uid-x", "channel": channel }),
    );
    // A ghost from an earlier instance of the same device.
    conn.roster.insert(
        "sid-ghost".into(),
        json!({ "id": "sid-ghost", "name": "user@x", "uid": "uid-x", "channel": channel }),
    );

    for _ in 0..3 {
        let dialled = conn.warm_hold_tick().await;
        assert!(dialled.is_empty(), "warm-hold dialled {dialled:?} over a live link");
    }
    let l = conn.links.get("sid-1").expect("the live direct link must survive");
    assert_eq!(l.generation, 7, "the live direct link was replaced");
    assert!(l.direct);
    assert_eq!(t.closes.load(Ordering::Relaxed), 0, "the live transport was closed");
    assert!(conn.direct_pending.is_empty(), "a re-dial was armed");
    assert!(!conn.links.contains_key("sid-ghost"), "a ghost sid was dialled");
    assert!(conn.warm_hold.auto.contains("x"), "the device is warm-held by petname");
}

/// A live, certificate-admitted fleet sibling with no device record (no
/// pair secret, so the auto tier never holds it): the shape gate T2b reads.
fn cert_only_sibling(pid: &str, name: &str, t: Arc<dyn Transport>) -> Link {
    let mut l = direct_link(pid, name, &format!("user@{name}"), t);
    l.trusted = false;
    l.expected_secret = None;
    l.verified_name = Some(name.to_string());
    l.admit_fleet([1u8; 32], [2u8; 32], u64::MAX);
    l
}

/// "Which peers this device keeps linked" is one fact: pairings plus the
/// members of its mesh, each with the dial that holds it (the pair dial for a
/// pairing, the fleet dial, which redials on presence, for a member). A member
/// with a live admitted link is in the set; warm-hold neither dials it nor
/// closes its link, and a pairing keeps its pair dial.
#[tokio::test]
async fn kept_warm_peers_is_pairings_plus_live_mesh_members() {
    let host = Arc::new(TestHost {
        devices: vec![("paired".to_string(), "s3cret".to_string())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let t = FakeQuic::live();
    conn.links.insert("sid-m".into(), cert_only_sibling("sid-m", "member", t.clone()));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let devices = conn.store_devices();
    let kept = conn.kept_warm_peers(&devices);
    assert_eq!(
        kept,
        vec![
            KeptPeer { name: "member".into(), dial: WarmDial::Fleet, secret: None },
            KeptPeer { name: "paired".into(), dial: WarmDial::Pair, secret: Some("s3cret".into()) },
        ]
    );
    let dialled = conn.warm_hold_tick().await;
    assert!(!dialled.contains(&"member".to_string()), "a member was pair-dialled");
    assert!(conn.links.contains_key("sid-m"), "the member's link was closed");
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);
}

/// The pair-link rule as every fleet arm site reads it, on real links: a
/// pair link whose secret the store still holds blocks the arm; the same
/// link after the device was forgotten (secret no longer held) does not;
/// a fleet-shaped link (untrusted, no pair secret) does not.
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn a_fleet_arm_is_blocked_only_by_a_held_pair_link() {
    use crate::recv::dispatch::fleet_arm_blocked_by_pair_link as blocked;
    let (mut conn, _far, _rx) = test_conn().await;
    let held = vec![("dev".to_string(), "s3cret".to_string())];
    conn.links.insert("sid-p".into(), direct_link("sid-p", "dev", "user@dev", FakeQuic::live()));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(blocked(&conn, "sid-p", &held), "a fleet arm may take over a held pair link");
    assert!(!blocked(&conn, "sid-p", &[]), "a forgotten device's stale link blocked the arm");
    conn.links.insert("sid-f".into(), cert_only_sibling("sid-f", "sib", FakeQuic::live()));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(!blocked(&conn, "sid-f", &held), "a fleet link blocked the fleet arm");
    assert!(!blocked(&conn, "sid-none", &held), "a peer with no link blocked the arm");
}

/// A held pair link blocks the fleet arm only while its transport is live
/// (link_manager_model R1). One still building (no transport) or one whose
/// transport died carries nothing, and blocking on it left a restarted
/// sibling's re-dial offer buffered with nothing to answer it.
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn a_pair_link_that_carries_nothing_does_not_block_the_fleet_arm() {
    use crate::recv::dispatch::fleet_arm_blocked_by_pair_link as blocked;
    let (mut conn, _far, _rx) = test_conn().await;
    let held = vec![("dev".to_string(), "s3cret".to_string())];
    let mut building = direct_link("sid-b", "dev", "user@dev", FakeQuic::live());
    building.transport = None;
    conn.links.insert("sid-b".into(), building);
    assert!(!blocked(&conn, "sid-b", &held), "a pair link still building blocked the fleet arm");
    let dead = FakeQuic::live();
    dead.alive.store(false, Ordering::Relaxed);
    conn.links.insert("sid-d".into(), direct_link("sid-d", "dev", "user@dev", dead));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(!blocked(&conn, "sid-d", &held), "a pair link with a dead transport blocked the fleet arm");
    conn.links.insert("sid-l".into(), direct_link("sid-l", "dev", "user@dev", FakeQuic::live()));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(blocked(&conn, "sid-l", &held), "a live held pair link no longer blocks the fleet arm");
}

/// One completed receive from a certificate-only sibling, with no other
/// stream in flight, leaves that sender warm, and the next warm tick
/// reports its live link as a FleetSibling without dialling. Before, the
/// warm tier was fed from the streams still in flight once something had
/// completed; the finished stream was already gone, so this sender was
/// never recorded and the tick never named it.
#[tokio::test]
async fn a_completed_receive_warms_its_certificate_only_sender() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(crate::host::VecLog::new());
    conn.log = log.clone() as Arc<dyn LogSink>;
    let mut sibling = cert_only_sibling("sid-c", "charlie", FakeQuic::live());
    // The sibling's daemon sent the file (its caps said `daemon: true`).
    sibling.peer_daemon = true;
    conn.links.insert("sid-c".into(), sibling);
    conn.observe_heartbeats();
    conn.observe_heartbeats();

    // Nothing completed yet: not warm, and the tick says nothing of it.
    assert!(!conn.warm_hold.peers_to_connect().iter().any(|p| p == "charlie"));
    assert!(conn.warm_hold_tick().await.is_empty());
    assert!(
        !log.take().iter().any(|(_, l)| l.contains("warm-hold: skip 'charlie'")),
        "the tick named a sender before any transfer completed"
    );

    conn.note_completed_transfer("sid-c", Some("charlie"));
    assert!(
        conn.warm_hold.peers_to_connect().iter().any(|p| p == "charlie"),
        "the completed sender is not warm"
    );
    let dialled = conn.warm_hold_tick().await;
    assert!(dialled.is_empty(), "warm-hold dialled {dialled:?} over a live link");
    let lines = log.take();
    assert!(
        lines.iter().any(|(_, l)| l.contains("warm-hold: skip 'charlie'")
            && l.contains("principal=FleetSibling sibling=true")),
        "the tick did not report the live sibling link: {lines:?}"
    );
}

/// Two senders, one completes while the other is still in flight: the
/// one that COMPLETED is recorded, and only that one.
#[tokio::test]
async fn the_completed_sender_is_the_one_recorded() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.links.insert("sid-a".into(), cert_only_sibling("sid-a", "alpha", FakeQuic::live()));
    conn.links.insert("sid-b".into(), cert_only_sibling("sid-b", "bravo", FakeQuic::live()));
    conn.note_completed_transfer("sid-a", Some("alpha"));
    let warm = conn.warm_hold.peers_to_connect();
    assert!(warm.iter().any(|p| p == "alpha"), "the completed sender was not recorded");
    assert!(!warm.iter().any(|p| p == "bravo"), "the in-flight sender was recorded instead");
}

/// Only a PROVEN name is recorded. The live link's verified name wins;
/// with the link gone (the sender left before file-end) the name captured
/// when the stream was accepted is used; a link with no proven name and
/// nothing captured records nothing, whatever name the peer claimed.
#[tokio::test]
async fn a_completed_transfer_records_only_a_proven_name() {
    let (mut conn, _far, _rx) = test_conn().await;
    // The link is gone: the captured name stands in.
    conn.note_completed_transfer("sid-gone", Some("delta"));
    assert!(conn.warm_hold.peers_to_connect().iter().any(|p| p == "delta"));
    // An unproven link: its claimed petname is never recorded.
    let mut l = direct_link("sid-u", "mallory", "user@mallory", FakeQuic::live());
    l.verified_name = None;
    conn.links.insert("sid-u".into(), l);
    conn.note_completed_transfer("sid-u", None);
    assert!(
        !conn.warm_hold.peers_to_connect().iter().any(|p| p == "mallory"),
        "a claimed name was recorded as warm"
    );
}

#[tokio::test]
async fn establish_refuses_to_replace_a_live_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::live();
    conn.links
        .insert("sid-1".into(), direct_link("sid-1", "x", "user@x", t.clone()));
    conn.establish_as(json!({ "id": "sid-1", "name": "user@x", "uid": "uid-x" }), None)
        .await
        .expect("a refusal is not an error: the caller's link exists");
    let l = conn.links.get("sid-1").expect("the live link must survive");
    assert_eq!(l.generation, 7);
    assert!(l.direct && l.peer.is_none(), "replaced by a WebRTC link");
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);

    // Once its transport is dead the same call does replace it, closing it.
    t.alive.store(false, Ordering::Relaxed);
    conn.establish_as(json!({ "id": "sid-1", "name": "user@x", "uid": "uid-x" }), Some(true))
        .await
        .expect("rebuild a dead link");
    let l = conn.links.get("sid-1").expect("rebuilt");
    assert!(!l.direct && l.peer.is_some());
    assert_eq!(
        l.expected_secret.as_ref().map(|(n, _)| n.as_str()),
        Some("x"),
        "the pair binding must carry over"
    );
    tokio::time::sleep(DROP_CLOSE_GRACE + Duration::from_millis(300)).await;
    assert_eq!(t.closes.load(Ordering::Relaxed), 1, "the dropped transport was not closed");
}

/// Make a link read Up in the registry: the peer answers two heartbeats.
fn make_up(conn: &mut Conn, pid: &str, t: &Arc<FakeQuic>) {
    let _ = t;
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(conn.link_answers(pid), "premise: the link reads Up");
}

/// The acceptance-soak regression: a shell sitting idle at a prompt has
/// moved no bytes for minutes, but its direct transport is still alive. A
/// cosmetic signaling reconnect (same uid, new sid) must keep that link and
/// must not create a second one for the new sid. Pre-fix `link_flowing`
/// called the quiet link supersedable and dropped the pty. It is kept
/// because its verdict is Up (its peer answers heartbeats), not because its
/// transport is open.
#[tokio::test]
async fn idle_alive_link_survives_a_cosmetic_same_uid_reconnect() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::idle(120_000);
    assert!(t.idle_ms() >= 120_000, "the fixture must model a long-idle link");
    conn.links
        .insert("sid-old".into(), linked_direct("sid-old", "soak-b", "uid-b", t.clone()));
    conn.bind_active("sid-old");
    make_up(&mut conn, "sid-old", &t);

    let active = conn
        .maybe_adopt(
            &json!({ "id": "sid-new", "name": "user@soak-b", "uid": "uid-b" }),
            true,
        )
        .await
        .expect("keeping an idle link is not an error");

    assert!(active, "the kept link is still the active one");
    assert!(conn.is_active("sid-old"), "active moved off the surviving link");
    assert!(conn.links.contains_key("sid-old"), "the idle shell link was dropped");
    assert_eq!(conn.links["sid-old"].generation, 7, "the idle link was replaced");
    assert!(!conn.links.contains_key("sid-new"), "keep path created a duplicate link");
    assert_eq!(conn.links.len(), 1, "keep path left more than one link");
    assert_eq!(t.closes.load(Ordering::Relaxed), 0, "the idle transport was closed");
}

/// The other half of the rule: a dead transport is not preserved. The new
/// sid supersedes it and the pair secret carries forward.
#[tokio::test]
async fn dead_old_link_is_superseded_on_same_uid_reconnect() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::live();
    t.alive.store(false, Ordering::Relaxed);
    conn.links
        .insert("sid-old".into(), linked_direct("sid-old", "soak-b", "uid-b", t.clone()));
    conn.bind_active("sid-old");

    let active = conn
        .maybe_adopt(
            &json!({ "id": "sid-new", "name": "user@soak-b", "uid": "uid-b" }),
            true,
        )
        .await
        .expect("rebuild over a dead link");

    assert!(active, "establish_as did not make the replacement active");
    assert!(!conn.links.contains_key("sid-old"), "the dead link survived");
    assert!(conn.links.contains_key("sid-new"), "no replacement link");
    assert!(conn.is_active("sid-new"));
    assert_eq!(
        conn.links["sid-new"].expected_secret.as_ref().map(|(n, _)| n.as_str()),
        Some("soak-b"),
        "the pair binding must carry across the supersede"
    );
}

/// A link with no transport at all has nothing to keep, even if its peer
/// object still claims to be connecting.
#[tokio::test]
async fn transportless_old_link_is_superseded_on_same_uid_reconnect() {
    let (mut conn, _far, _rx) = test_conn().await;
    let mut old = linked_direct("sid-old", "soak-b", "uid-b", FakeQuic::live());
    old.transport = None;
    conn.links.insert("sid-old".into(), old);
    conn.bind_active("sid-old");

    let active = conn
        .maybe_adopt(
            &json!({ "id": "sid-new", "name": "user@soak-b", "uid": "uid-b" }),
            true,
        )
        .await
        .expect("rebuild over a transportless link");

    assert!(active);
    assert!(!conn.links.contains_key("sid-old"), "the transportless link survived");
    assert!(conn.links.contains_key("sid-new"), "no replacement link");
    assert!(conn.is_active("sid-new"));
}

/// #28's flowing case must not change: an in-flight transfer that is still
/// moving bytes keeps the old link across the reconnect (gate 11b).
#[tokio::test]
async fn flowing_inflight_link_is_kept_on_same_uid_reconnect() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::flowing(); // idle_ms 0: bytes are moving
    conn.links
        .insert("sid-old".into(), linked_direct("sid-old", "soak-b", "uid-b", t.clone()));
    conn.bind_active("sid-old");
    make_up(&mut conn, "sid-old", &t);
    conn.resil
        .in_flight_since
        .insert("sid-old".into(), Instant::now());

    let active = conn
        .maybe_adopt(
            &json!({ "id": "sid-new", "name": "user@soak-b", "uid": "uid-b" }),
            true,
        )
        .await
        .expect("keeping a flowing link is not an error");

    assert!(active);
    assert!(conn.is_active("sid-old"));
    assert!(conn.links.contains_key("sid-old"), "the flowing link was dropped");
    assert!(!conn.links.contains_key("sid-new"), "keep path created a duplicate link");
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);
}

/// Gate 11's frozen receiver: the transport is still alive but an in-flight
/// transfer has stopped moving. That is a stall, not an idle shell, so the
/// reconnect must supersede it. This is why an in-flight check remains.
#[tokio::test]
async fn frozen_inflight_link_is_still_superseded() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::idle(60_000); // alive transport, no byte progress
    conn.links
        .insert("sid-old".into(), linked_direct("sid-old", "soak-b", "uid-b", t.clone()));
    conn.bind_active("sid-old");
    conn.resil
        .in_flight_since
        .insert("sid-old".into(), Instant::now());

    let active = conn
        .maybe_adopt(
            &json!({ "id": "sid-new", "name": "user@soak-b", "uid": "uid-b" }),
            true,
        )
        .await
        .expect("rebuild a frozen transfer");

    assert!(active, "establish_as did not make the replacement active");
    assert!(!conn.links.contains_key("sid-old"), "the frozen link was kept");
    assert!(conn.links.contains_key("sid-new"), "no replacement link");
    assert!(conn.is_active("sid-new"));
}

/// A relay link has no QUIC keepalive; its life is the registry's verdict
/// (the peer answering heartbeats). A quiet link whose peer answers reads Up
/// and is kept; one whose peer does not answer never reads Up and is
/// superseded. The old rule asked the transport how long ago it last heard
/// the peer (`peer_present`); that second rule is gone.
#[tokio::test]
async fn relay_idle_link_is_kept_only_while_its_verdict_is_up() {
    for (heard_ms, expect_keep) in [(2_000u64, true), (30_000u64, false)] {
        let (mut conn, _far, _rx) = test_conn().await;
        let t = FakeQuic::relay(120_000, heard_ms);
        let mut old = linked_direct("sid-old", "soak-b", "uid-b", t.clone());
        old.direct = false; // relay/DataChannel link
        conn.links.insert("sid-old".into(), old);
        conn.bind_active("sid-old");
        // A relay link whose peer is heard answers heartbeats and reads Up; a
        // silent one never does (this fixture echoes, so it is left unobserved).
        if expect_keep {
            make_up(&mut conn, "sid-old", &t);
        }

        let active = conn
            .maybe_adopt(
                &json!({ "id": "sid-new", "name": "user@soak-b", "uid": "uid-b" }),
                true,
            )
            .await
            .expect("relay adoption");

        assert!(active, "heard={heard_ms}");
        if expect_keep {
            assert!(conn.links.contains_key("sid-old"), "a heard relay link was dropped");
            assert!(!conn.links.contains_key("sid-new"), "keep path created a duplicate link");
            assert_eq!(t.closes.load(Ordering::Relaxed), 0);
        } else {
            assert!(!conn.links.contains_key("sid-old"), "a silent relay link was kept");
            assert!(conn.links.contains_key("sid-new"), "no replacement link");
            assert!(conn.is_active("sid-new"));
        }
    }
}

/// The same-device keep rule must never reuse a link belonging to a
/// different identity. A different uid is a different device (or a changed
/// identity): it gets its own link rather than silently inheriting this
/// one's transport, secret and trust.
#[tokio::test]
async fn different_uid_is_not_reused_as_the_same_device() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::idle(120_000);
    conn.links
        .insert("sid-old".into(), linked_direct("sid-old", "someone-else", "uid-other", t.clone()));
    conn.bind_active("sid-old");

    conn.maybe_adopt(
        &json!({ "id": "sid-new", "name": "user@soak-b", "uid": "uid-b" }),
        true,
    )
    .await
    .expect("adopt a different identity");

    assert!(conn.links.contains_key("sid-old"), "another identity's link was dropped");
    assert_eq!(conn.links["sid-old"].generation, 7);
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);
    assert!(conn.links.contains_key("sid-new"), "the new identity got no link");
    assert_eq!(conn.links.len(), 2, "an identity change must not reuse the old link");
}

/// A pending direct attempt shaped like the one `start_direct_promote`
/// arms for a confirmed code ceremony (`ephemeral`).
fn promote_pending(attempt: net::AttemptId, sid: &str, secret: &str) -> DirectPending {
    DirectPending {
        offer_nonce: String::new(),
        attempt,
        auth: DirectAuth::device(1, "box", "00"),
        race_task: None,
        secret: (sid.into(), secret.into()),
        fleet: false,
        lan: false,
        ephemeral: true,
        deadline: Instant::now() + Duration::from_secs(30),
        racing: false,
        endpoint: None,
        punch_sock: None,
        peer_relay: Default::default(),
        relay_only: false,
        my_srflx: None,
        peer_server_public: None,
        server_public_dialed: Arc::new(AtomicBool::new(false)),
        answered: Arc::new(AtomicBool::new(false)),
        refused: Default::default(),
        probe: false,
        cancel: Arc::new(AtomicBool::new(false)),
    }
}

/// The direct link that ceremony's promotion publishes: born untrusted,
/// keyed by the ceremony secret, owned by the promotion's attempt.
fn promoted_link(pid: &str, uid: &str, secret: &str, attempt: net::AttemptId) -> Link {
    let mut l = linked_direct(pid, "peer", uid, FakeQuic::live());
    l.trusted = false;
    l.verified_name = None;
    l.expected_secret = Some((pid.to_string(), secret.to_string()));
    l.attempt = Some(attempt);
    l
}

/// Code authority after a confirmed ceremony with S1: the confirmed
/// transport (WebRTC fingerprints, or the ceremony's own direct promotion)
/// is authorized; a same-uid NEW sid installed from signal data, a rebuilt
/// WebRTC link with other fingerprints, and a direct link some other
/// attempt published are not. The receive gates (file-offer, code
/// consent, pair-keep) and the identity-unavailable consent all read this.
#[tokio::test]
async fn code_authority_is_bound_to_the_confirmed_session_and_transport() {
    let (mut conn, _far, _rx) = test_conn().await;
    let promote = net::AttemptId::next();
    conn.roster.insert("sid-s1".into(), json!({ "id": "sid-s1", "name": "user@s", "uid": "uid-u" }));
    conn.direct_pending.insert("sid-s1".into(), promote_pending(promote, "sid-s1", "k-secret"));
    conn.links.insert("sid-s1".into(), promoted_link("sid-s1", "uid-u", "k-secret", promote));

    // Unconfirmed: nothing is authorized, even the right link (policy
    // unchanged: no authority before the ceremony confirms).
    assert!(!conn.holds_code_authority("sid-s1").await);
    // consented_identity_peer lives behind the `dispatch` feature.
    #[cfg(feature = "dispatch")]
    assert!(!crate::recv::dispatch::consented_identity_peer(&conn, "sid-s1", true, true, false, false).await);

    conn.bind_active("sid-s1");
    conn.bind_code_session("sid-s1", ("fp-a", "fp-b"), "k-secret");
    assert_eq!(conn.code_session.as_ref().map(|c| c.sid()), Some("sid-s1"));

    // Positive control: the ceremony's own direct promotion.
    assert_eq!(conn.code_authority("sid-s1").await, Ok(()));
    assert!(conn.holds_code_authority("sid-s1").await);
    // consented_identity_peer lives behind the `dispatch` feature.
    #[cfg(feature = "dispatch")]
    assert!(crate::recv::dispatch::consented_identity_peer(&conn, "sid-s1", true, true, false, false).await);
    // ... but not before this run's ceremony confirmed (recv_pake_done).
    // consented_identity_peer lives behind the `dispatch` feature.
    #[cfg(feature = "dispatch")]
    assert!(!crate::recv::dispatch::consented_identity_peer(&conn, "sid-s1", true, false, false, false).await);

    // Same uid U, NEW sid S2, named only by an unauthenticated signal.
    conn.ensure_responder("sid-s2", &json!({ "type": "candidate", "uid": "uid-u" }))
        .await
        .expect("a candidate signal is not an error");
    assert_eq!(conn.roster["sid-s2"]["uid"], "uid-u", "first-seen uid is still recorded");
    conn.links.insert("sid-s2".into(), promoted_link("sid-s2", "uid-u", "k-secret", promote));
    assert_eq!(conn.code_authority("sid-s2").await, Err(CodeAuthorityRefusal::SessionMismatch));
    assert!(!conn.holds_code_authority("sid-s2").await);
    // consented_identity_peer lives behind the `dispatch` feature.
    #[cfg(feature = "dispatch")]
    assert!(!crate::recv::dispatch::consented_identity_peer(&conn, "sid-s2", true, true, false, false).await);

    // Same sid, a direct link some OTHER attempt published.
    conn.links.insert("sid-s1".into(), promoted_link("sid-s1", "uid-u", "k-secret", net::AttemptId::next()));
    assert_eq!(conn.code_authority("sid-s1").await, Err(CodeAuthorityRefusal::ForeignDirect));
    // consented_identity_peer lives behind the `dispatch` feature.
    #[cfg(feature = "dispatch")]
    assert!(!crate::recv::dispatch::consented_identity_peer(&conn, "sid-s1", true, true, false, false).await);

    // Same sid on a WebRTC link: only the confirmed fingerprint pair.
    let mut webrtc = promoted_link("sid-s1", "uid-u", "k-secret", promote);
    webrtc.direct = false;
    conn.links.insert("sid-s1".into(), webrtc);
    assert_eq!(conn.code_authority_on("sid-s1", Some(("fp-a", "fp-b"))), Ok(()));
    assert_eq!(
        conn.code_authority_on("sid-s1", Some(("fp-a", "fp-c"))),
        Err(CodeAuthorityRefusal::FingerprintMismatch)
    );
    // This fixture has no RTCPeerConnection, so no fingerprints to read.
    assert_eq!(conn.code_authority("sid-s1").await, Err(CodeAuthorityRefusal::NoTransport));

    // The confirmed session is set once and never moved.
    conn.bind_code_session("sid-s2", ("fp-x", "fp-y"), "k-secret");
    assert_eq!(conn.code_session.as_ref().map(|c| c.sid()), Some("sid-s1"));
}

/// The code-receive binding never hands the transfer slot to a new sid:
/// a same-install peer reconnecting on S2 (its S1 link gone) is refused
/// `want_active`, and the confirmed session still names S1. Control: the
/// exact sid takes the slot through the same path first.
#[tokio::test]
async fn a_same_uid_new_sid_cannot_take_the_code_receive_slot() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.roster.insert("sid-s1".into(), json!({ "id": "sid-s1", "name": "user@s", "uid": "uid-u" }));
    conn.bind_active("sid-s1");
    conn.bind_code_session("sid-s1", ("fp-a", "fp-b"), "k-secret");
    conn.active = None;

    // Control: the confirmed sid itself is claimable as the target.
    let active = conn
        .maybe_adopt(&json!({ "id": "sid-s1", "name": "user@s", "uid": "uid-u" }), true)
        .await
        .expect("adoption is not an error");
    assert!(active, "the confirmed sid could not take its own slot");

    // The S1 link dies and releases the slot; the same install returns on S2.
    conn.drop_link("sid-s1", DropReason::VerdictDown);
    assert!(conn.active.is_none());
    let active = conn
        .maybe_adopt(&json!({ "id": "sid-s2", "name": "user@s", "uid": "uid-u" }), true)
        .await
        .expect("adoption is not an error");
    assert!(!active, "a same-uid new sid took the code-receive slot");
    assert!(conn.active.is_none());
    assert_eq!(conn.active_binding.as_ref().map(|b| b.0.as_str()), Some("sid-s1"));
    assert_eq!(conn.code_session.as_ref().map(|c| c.sid()), Some("sid-s1"));
    assert!(!conn.holds_code_authority("sid-s2").await);
}

#[tokio::test]
async fn an_in_flight_code_transfer_continues_only_on_the_covered_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let promote = net::AttemptId::next();
    conn.direct_pending.insert("sid-s1".into(), promote_pending(promote, "sid-s1", "k-secret"));
    conn.links.insert("sid-s1".into(), promoted_link("sid-s1", "uid-u", "k-secret", promote));
    let mut cache = CodeAuthorityCache::default();

    assert_eq!(conn.code_continuation("sid-s1", &mut cache).await, CodeContinuation::Lost);

    conn.bind_code_session("sid-s1", ("fp-a", "fp-b"), "k-secret");
    assert_eq!(conn.code_continuation("sid-s1", &mut cache).await, CodeContinuation::Holds);
    assert_eq!(conn.code_continuation("sid-s1", &mut cache).await, CodeContinuation::Holds);

    conn.links.insert("sid-s1".into(), promoted_link("sid-s1", "uid-u", "k-secret", net::AttemptId::next()));
    assert_eq!(conn.code_continuation("sid-s1", &mut cache).await, CodeContinuation::Lost);

    conn.links.insert("sid-s1".into(), promoted_link("sid-s1", "uid-u", "k-secret", promote));
    assert_eq!(conn.code_continuation("sid-s1", &mut cache).await, CodeContinuation::Holds);

    let mut rebuilt = promoted_link("sid-s1", "uid-u", "k-secret", promote);
    rebuilt.direct = false;
    conn.links.insert("sid-s1".into(), rebuilt);
    assert_eq!(conn.code_continuation("sid-s1", &mut cache).await, CodeContinuation::Lost);

    conn.links.remove("sid-s1");
    assert_eq!(conn.code_continuation("sid-s1", &mut cache).await, CodeContinuation::NoLink);

    conn.links.insert("sid-s2".into(), promoted_link("sid-s2", "uid-u", "k-secret", promote));
    assert_eq!(conn.code_continuation("sid-s2", &mut cache).await, CodeContinuation::Lost);
}

/// A signal payload never replaces a roster uid the server already gave
/// (control: a peer with none yet still gets the first-seen one).
#[tokio::test]
async fn ensure_responder_does_not_overwrite_a_known_roster_uid() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.roster.insert("sid-a".into(), json!({ "id": "sid-a", "name": "a", "uid": "uid-real" }));
    conn.ensure_responder("sid-a", &json!({ "type": "candidate", "uid": "uid-claimed" }))
        .await
        .expect("not an error");
    assert_eq!(conn.roster["sid-a"]["uid"], "uid-real");

    conn.roster.insert("sid-b".into(), json!({ "id": "sid-b", "name": "b" }));
    conn.ensure_responder("sid-b", &json!({ "type": "candidate", "uid": "uid-first" }))
        .await
        .expect("not an error");
    assert_eq!(conn.roster["sid-b"]["uid"], "uid-first");
}

#[tokio::test]
async fn drop_link_closes_the_direct_connection() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::live();
    conn.links.insert("sid-1".into(), direct_link("sid-1", "x", "user@x", t.clone()));
    conn.drop_link("sid-1", DropReason::VerdictDown);
    assert!(!conn.links.contains_key("sid-1"));
    // Not at once: a last frame written before the drop must get out first.
    assert_eq!(t.closes.load(Ordering::Relaxed), 0, "closed before the grace");
    tokio::time::sleep(DROP_CLOSE_GRACE + Duration::from_millis(300)).await;
    assert_eq!(t.closes.load(Ordering::Relaxed), 1, "primary QUIC left open: split-brain");
}

/// The engine's stop closes every WebRTC peer connection it holds, not only
/// the transports. A link still connecting (an attempt the far end answered
/// late, or never) has a peer connection and no transport; stop used to
/// close transports only, so in a process that outlives its engine (the
/// tunlion-core app restarts its engine on every network change) that peer
/// connection lived on with its TURN allocations, refreshing them for hours
/// after their credentials expired (coturn on dovm, 2026-12-19).
#[tokio::test]
async fn exit_closes_a_connecting_peer_connection() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-still-connecting";
    let offer = offer_from(&conn, pid, 1).await;
    conn.ensure_responder(pid, &offer["data"]).await.expect("responder");
    conn.apply_signal(pid, offer["data"].clone()).await;
    let peer = conn.links[pid].peer.clone().expect("a connecting responder");
    assert!(conn.links[pid].transport.is_none(), "fixture: no transport yet");
    use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState as State;
    // The peer connection's own state events, watched from before the stop.
    let (states_tx, mut states) = mpsc::unbounded_channel();
    peer.raw_pc().on_peer_connection_state_change(Box::new(move |s| {
        let _ = states_tx.send(s);
        Box::pin(async {})
    }));
    conn.close_links_for_exit();
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        if peer.raw_pc().connection_state() == State::Closed {
            return;
        }
        while let Some(s) = states.recv().await {
            if s == State::Closed {
                return;
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "the connecting peer connection outlived the engine's stop (state {:?})",
        peer.raw_pc().connection_state()
    );
}

#[tokio::test]
async fn exit_closes_every_direct_connection_at_once() {
    let (mut conn, _far, _rx) = test_conn().await;
    let a = FakeQuic::live();
    let b = FakeQuic::live();
    conn.links.insert("sid-a".into(), direct_link("sid-a", "a", "user@a", a.clone()));
    conn.links.insert("sid-b".into(), direct_link("sid-b", "b", "user@b", b.clone()));
    assert_eq!(conn.close_links_for_exit(), 2);
    // At once, not after a grace: the process is about to exit.
    assert_eq!(a.closes.load(Ordering::Relaxed), 1, "primary left open at exit");
    assert_eq!(b.closes.load(Ordering::Relaxed), 1, "second link left open at exit");
}

#[tokio::test]
async fn known_peer_left_drops_the_sid_from_the_roster() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.roster.insert(
        "sid-gone".into(),
        json!({ "id": "sid-gone", "name": "user@x", "channel": CH }),
    );
    conn.roster.insert(
        "sid-linked".into(),
        json!({ "id": "sid-linked", "name": "user@x", "channel": CH }),
    );
    let t: Arc<dyn Transport> = FakeQuic::relay(0, 0);
    let link = direct_link("sid-linked", "x", "user@x", t);
    conn.links.insert("sid-linked".into(), link);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(matches!(
        conn.link_liveness("sid-linked"),
        crate::link_manager::liveness::Liveness::Up { .. }
    ));
    assert!(conn.on_known_peer_left(&json!({ "id": "sid-gone", "channel": CH })));
    assert!(!conn.roster.contains_key("sid-gone"));
    // A sid still carrying a live link keeps its entry (role election and
    // adoption read it); the link reapers own that link's fate.
    assert!(!conn.on_known_peer_left(&json!({ "id": "sid-linked", "channel": CH })));
    assert!(conn.roster.contains_key("sid-linked"));
}

/// A link still mid-attempt (WebRTC peer New/Connecting, nothing
/// serving) does not keep a departed sid in the roster. It used to: the
/// retry ladder toward a vanished visitor was in flight at every
/// known-peer-left and every digest, so the entry outlived the sid and
/// warm-hold re-dialled it from there without bound (chaos O12,
/// transient-visitors-sequential). The link itself is left to its ladder.
#[tokio::test]
async fn an_in_flight_attempt_does_not_keep_a_departed_sid_in_the_roster() {
    let (mut conn, _far, _rx) = test_conn().await;
    for pid in ["sid-kpl", "sid-digest"] {
        conn.establish_as(
            json!({ "id": pid, "name": "visitor-4", "uid": format!("uid-{pid}") }),
            Some(true),
        )
        .await
        .expect("a WebRTC attempt that never connects");
        assert!(conn.has_live_transport(pid), "precondition: the attempt counts as progress");
        assert!(
            !matches!(
                conn.link_liveness(pid),
                crate::link_manager::liveness::Liveness::Up { .. }
            ),
            "an attempt in flight carries nothing"
        );
        conn.roster.insert(
            pid.into(),
            json!({ "id": pid, "name": "visitor-4", "channel": CH }),
        );
    }
    assert!(conn.on_known_peer_left(&json!({ "id": "sid-kpl", "channel": CH })));
    assert!(!conn.roster.contains_key("sid-kpl"));
    assert!(conn.links.contains_key("sid-kpl"), "the ladder owns the link, not the roster");

    let none: HashSet<String> = HashSet::new();
    assert!(conn.prune_roster_absent(&none, &none).is_empty());
    assert_eq!(
        conn.prune_roster_absent(&none, &none),
        vec!["sid-digest".to_string()],
        "an in-flight attempt reset the absence count"
    );
    assert!(!conn.roster.contains_key("sid-digest"));
}

/// Warm-hold dials only a sid presence still vouches for and the ladder
/// has not given up on. A departed visitor's old sid (suppressed after its
/// ladder exhausted, or missing from the last digest) is never dialled and
/// does not hold the device in the auto tier; the same device back on a
/// NEW sid (a laptop waking) is dialled at once.
#[tokio::test]
async fn warm_hold_skips_a_departed_sid_and_rewarms_a_new_one() {
    let host = Arc::new(TestHost {
        devices: vec![("visitor-4".to_string(), "s4".to_string())],
        ..Default::default()
    });
    let channel = host.channel_of("s4");
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let entry = |pid: &str| json!({ "id": pid, "name": "user@visitor-4", "uid": "uid-v4", "channel": channel });

    // Its ladder gave up on the sid.
    conn.roster.insert("sid-old".into(), entry("sid-old"));
    conn.digest.suppressed_digest_adoptions.insert("sid-old".into());
    for _ in 0..3 {
        assert!(conn.warm_hold_tick().await.is_empty());
    }
    assert!(!conn.links.contains_key("sid-old"), "warm-hold dialled a sid its ladder gave up on");
    assert!(conn.direct_pending.is_empty(), "warm-hold armed a direct dial to it");
    assert!(!conn.warm_hold.auto.contains("visitor-4"), "a departed sid kept the device warm");

    // Missing from the last digest (presence says it is gone).
    conn.digest.suppressed_digest_adoptions.clear();
    conn.digest.roster_absent.insert("sid-old".into(), 1);
    assert!(conn.warm_hold_tick().await.is_empty());
    assert!(!conn.links.contains_key("sid-old"), "warm-hold dialled a sid presence dropped");
    assert!(conn.direct_pending.is_empty());

    // The device is back on a new sid: re-warmed.
    conn.roster.insert("sid-new".into(), entry("sid-new"));
    conn.warm_hold_tick().await;
    assert!(conn.warm_hold.auto.contains("visitor-4"));
    assert!(
        conn.links.contains_key("sid-new") || conn.direct_pending.contains_key("sid-new"),
        "the device's new sid was not dialled"
    );
    assert!(!conn.links.contains_key("sid-old"));
}

#[tokio::test]
async fn digest_absence_prunes_the_roster_after_two_digests() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.roster.insert(
        "sid-ch".into(),
        json!({ "id": "sid-ch", "name": "user@x", "channel": CH }),
    );
    conn.roster
        .insert("sid-room".into(), json!({ "id": "sid-room", "name": "guest" }));
    conn.roster.insert(
        "sid-here".into(),
        json!({ "id": "sid-here", "name": "user@y", "channel": "c2" }),
    );
    // A build in flight toward a sid that leaves the digest ends with it
    // (Conn::sid_left), as one toward a sid the server reports gone does.
    conn.builds.builds.insert("sid-ch".into(), build_state(5));
    conn.builds.current_intent.insert("sid-ch".into(), 5);
    let channel_present: HashSet<String> = ["sid-here".to_string()].into();
    let room_present: HashSet<String> = HashSet::new();
    assert!(conn.prune_roster_absent(&channel_present, &room_present).is_empty());
    assert_eq!(conn.roster.len(), 3, "one absent digest is not enough (hysteresis)");
    assert!(conn.builds.builds.contains_key("sid-ch"), "one absent digest ended the build");
    let mut gone = conn.prune_roster_absent(&channel_present, &room_present);
    gone.sort();
    assert_eq!(gone, vec!["sid-ch".to_string(), "sid-room".to_string()]);
    assert!(conn.roster.contains_key("sid-here"));
    assert!(conn.digest.roster_absent.is_empty());
    assert!(!conn.builds.builds.contains_key("sid-ch"), "the build toward a sid that left was kept");
    assert!(conn.intent_retired("sid-ch", 5), "its candidate would still install at apply");
}

// --- digest reconcile liveness (PR512) --------------------------------

/// The failure: a channel digest miss on a signaling reconnect retired a
/// direct link that was still moving a shell's bytes. While the transport
/// flows, the reconcile must defer, however long the miss persists: a
/// moving data channel is stronger evidence than a missing presence entry.
#[tokio::test]
async fn digest_absence_defers_a_flowing_live_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::flowing();
    conn.links.insert(
        "sid-old".into(),
        direct_link("sid-old", "x", "user@x", t.clone()),
    );
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let t0 = Instant::now();
    assert!(!conn.digest_absent_retirable_at("sid-old", t0));
    assert!(!conn.digest_absent_retirable_at(
        "sid-old",
        t0 + Duration::from_secs(60 * 60)
    ));
    assert!(conn.links.contains_key("sid-old"));
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);
}

/// A send whose WebRTC data channel latched dead under loss (a write the
/// association never acknowledged) while its peer connection stayed
/// connected: the chaos fuzzer's send-stuck-reconnecting-after-heal. The
/// stall watchdog read the dead transport as "establishing" and never fired,
/// the establishment watchdog keys on the peer connection and never fired
/// either, so the send printed "the link is down, trying to reconnect"
/// until its rejoin window ran out, long after the network healed.
#[tokio::test]
async fn a_dead_webrtc_transport_reaches_the_stall_ladder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let dc = FakeQuic::dead_data_channel();
    assert!(dc.is_dead() && !dc.is_alive(), "fixture: the data channel's real shape");
    let pid = "sid-dc";
    conn.links
        .insert(pid.into(), relay_link(pid, "bravo", "bravo", dc));
    assert!(conn.detect_stall(pid, true, true).is_some(), "a dead channel mid-transfer is a stall");
    // Closed but not yet latched (quinn's window before the reader sees
    // it): `transport_severed` still calls that dead.
    conn.links.insert(
        "sid-closed".into(),
        relay_link("sid-closed", "bravo", "bravo", FakeQuic::closed_not_dead()),
    );
    assert!(conn.detect_stall("sid-closed", true, true).is_some());
    assert!(conn.detect_stall(pid, false, true).is_none(), "nothing in flight, nothing to repair");
    // The receiver leaves a dead channel to the sender's re-dial.
    assert!(conn.detect_stall(pid, true, false).is_none());
    // A link that has no transport yet is still the establishment
    // watchdog's, never the stall ladder's.
    let mut fresh = relay_link("sid-new", "bravo", "bravo", FakeQuic::live());
    fresh.transport = None;
    conn.links.insert("sid-new".into(), fresh);
    assert!(conn.detect_stall("sid-new", true, true).is_none());
}

/// The ladder's repair rung for that link must rebuild it: an ICE restart
/// keeps the same data channel, which stays dead whatever ICE does. The
/// dead link goes, a fresh dial of the known device is armed, and the
/// transfer target stays pointed at the peer so the new link's
/// ChannelReady re-offers with resume.
#[tokio::test]
async fn the_repair_rung_rebuilds_a_dead_webrtc_link() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("bravo".into(), "s3cret".into())],
        ..TestHost::default()
    })).await;
    conn.direct_ok = true;
    let pid = "sid-dc";
    conn.links
        .insert(pid.into(), relay_link(pid, "bravo", "bravo", FakeQuic::dead_data_channel()));
    conn.active = Some(pid.to_string());
    assert_eq!(conn.correct_stall(pid).await, Rung::Repaired);
    assert!(
        conn.links
            .get(pid)
            .is_none_or(|l| l.transport.as_ref().is_none_or(|t| crate::link_manager::liveness::carries(t))),
        "the dead channel is still the link's transport"
    );
    assert!(conn.direct_pending.contains_key(pid), "no fresh dial was armed");
    assert_eq!(conn.active.as_deref(), Some(pid));
    // Stalls queued before that repair ran were measured on the link it
    // replaced: they must not climb the ladder toward the relay.
    let attempts = conn.resil.stall_repairs.get(pid).map(|s| s.attempts);
    for _ in 0..STALL_MAX_REPAIRS {
        assert_eq!(conn.correct_stall(pid).await, Rung::Repaired);
    }
    assert_eq!(conn.resil.stall_repairs.get(pid).map(|s| s.attempts), attempts);
    assert!(!conn.relay_only, "queued stalls escalated to the relay");
    // While that dial converges the ladder holds instead of re-firing.
    assert!(conn.detect_stall(pid, true, true).is_none());
}

/// The other side of the contract: a dead transport is a departure. The
/// reconcile retires it at once, with no grace at all.
#[tokio::test]
async fn digest_absence_retires_a_dead_link_immediately() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.links.insert(
        "sid-dead".into(),
        direct_link("sid-dead", "x", "user@x", FakeQuic::dead()),
    );
    assert!(conn.digest_absent_retirable_at("sid-dead", Instant::now()));
    assert!(conn.links.contains_key("sid-dead"), "the caller owns the drop");
}

/// An idle but ALIVE direct shell link is transport-bounded, not
/// grace-bounded: a signaling reconnect makes its old sid absent from the
/// digest, but retiring it 30 s later would drop the shell the establish
/// fix just kept. It survives past the grace and stays retired only when
/// QUIC says the connection is gone.
#[tokio::test]
async fn digest_absence_keeps_an_idle_alive_direct_link_past_the_grace() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::live(); // alive, idle_ms u64::MAX (never wrote)
    conn.links.insert(
        "sid-idle".into(),
        direct_link("sid-idle", "x", "user@x", t.clone()),
    );
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let t0 = Instant::now();
    assert!(!conn.digest_absent_retirable_at("sid-idle", t0));
    assert!(!conn.digest_absent_retirable_at(
        "sid-idle",
        t0 + DIGEST_ABSENT_IDLE_GRACE - Duration::from_millis(1)
    ));
    assert!(
        !conn.digest_absent_retirable_at(
            "sid-idle",
            t0 + DIGEST_ABSENT_IDLE_GRACE
        ),
        "an alive direct link was retired by the digest grace"
    );
    assert!(!conn.digest_absent_retirable_at(
        "sid-idle",
        t0 + Duration::from_secs(60 * 60)
    ));
    assert!(conn.links.contains_key("sid-idle"));
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);
}

/// The transport bound does not depend on the heartbeat verdict: an alive
/// direct link whose verdict never reached Up (no ack observed yet, a
/// heartbeat sample missed to scheduling, a feature set without the
/// heartbeat lanes) is still transport-bounded, never grace-retired.
#[tokio::test]
async fn digest_absence_keeps_an_unproven_alive_direct_link_past_the_grace() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::live();
    conn.links.insert(
        "sid-idle-unproven".into(),
        direct_link("sid-idle-unproven", "x", "user@x", t.clone()),
    );
    let t0 = Instant::now();
    assert!(!conn.digest_absent_retirable_at("sid-idle-unproven", t0));
    assert!(
        !conn.digest_absent_retirable_at(
            "sid-idle-unproven",
            t0 + DIGEST_ABSENT_IDLE_GRACE
        ),
        "an alive direct link was retired by the digest grace before any heartbeat verdict"
    );
    assert!(conn.links.contains_key("sid-idle-unproven"));
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);
}

/// The other side of the transport bound: once QUIC reports the direct
/// connection closed, retirement is immediate, even if `is_dead` has not
/// latched. No half-closed zombie waits out the grace.
#[tokio::test]
async fn digest_absence_retires_a_closed_direct_transport_immediately() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::closed_not_dead();
    assert!(!t.is_alive() && !t.is_dead(), "fixture: closed before dead");
    conn.links.insert(
        "sid-closed".into(),
        direct_link("sid-closed", "x", "user@x", t.clone()),
    );
    assert!(conn.digest_absent_retirable_at("sid-closed", Instant::now()));
    assert!(conn.links.contains_key("sid-closed"), "the caller owns the drop");
}

/// Relay/DataChannel remains peer-originated: a fresh `heard_ms` keeps an
/// otherwise-idle relay link; a silent one still reaches the bounded grace.
#[tokio::test]
async fn digest_relay_busy_is_bounded_by_heard_not_idle() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.links.insert(
        "sid-relay".into(),
        relay_link("sid-relay", "x", "user@x", FakeQuic::relay_heard(2_000)),
    );
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let t0 = Instant::now();
    assert!(!conn.digest_absent_retirable_at("sid-relay", t0));
    assert!(!conn.digest_absent_retirable_at(
        "sid-relay",
        t0 + DIGEST_ABSENT_IDLE_GRACE
    ));
}

/// Presence returning clears the clock. Without the clear, the second call
/// at exactly `t0 + GRACE` would already be retirable; with it, that moment
/// is merely the new first absence, and only a full fresh window retires.
#[tokio::test]
async fn digest_present_clears_the_deferral_clock() {
    let (mut conn, _far, _rx) = test_conn().await;
    // A relay link with a silent peer is grace-bounded (direct links are
    // transport-bounded, so they would never reach this clock).
    conn.links.insert(
        "sid-idle".into(),
        relay_link("sid-idle", "x", "user@x", FakeQuic::relay_writes_only()),
    );
    let t0 = Instant::now();
    assert!(!conn.digest_absent_retirable_at("sid-idle", t0));
    assert!(conn.digest.digest_deferred.contains_key("sid-idle"));
    conn.digest_present("sid-idle");
    assert!(!conn.digest.digest_deferred.contains_key("sid-idle"));
    // A no-op `digest_present` would return true here (30s since t0).
    assert!(!conn.digest_absent_retirable_at(
        "sid-idle",
        t0 + DIGEST_ABSENT_IDLE_GRACE
    ));
    assert!(!conn.digest_absent_retirable_at(
        "sid-idle",
        t0 + DIGEST_ABSENT_IDLE_GRACE + Duration::from_secs(29)
    ));
    assert!(conn.digest_absent_retirable_at(
        "sid-idle",
        t0 + DIGEST_ABSENT_IDLE_GRACE + DIGEST_ABSENT_IDLE_GRACE
    ));
}

/// A fresh signaling sid discards both the miss counters and the clock, so
/// a gap straddling the reconnect cannot be carried into the new one.
#[tokio::test]
async fn reset_digest_reconcile_starts_a_fresh_window() {
    let (mut conn, _far, _rx) = test_conn().await;
    // Grace-bounded relay shape: direct alive links are transport-bounded
    // and would never start this window.
    conn.links.insert(
        "sid-idle".into(),
        relay_link("sid-idle", "x", "user@x", FakeQuic::relay_writes_only()),
    );
    let t0 = Instant::now();
    assert!(!conn.digest_note_at(
        "sid-idle",
        DigestSurface::Room,
        false,
        false,
        t0
    ));
    assert!(!conn.digest_note_at(
        "sid-idle",
        DigestSurface::Room,
        false,
        false,
        t0 + Duration::from_secs(1)
    ));
    assert!(conn.digest.digest_deferred.contains_key("sid-idle"));
    assert_eq!(conn.digest.room_digest_absent.get("sid-idle"), Some(&2));

    conn.reset_digest_reconcile();
    assert!(conn.digest.digest_deferred.is_empty());
    assert!(conn.digest.room_digest_absent.is_empty());
    assert!(conn.digest.channel_digest_absent.is_empty());

    assert!(!conn.digest_note_at(
        "sid-idle",
        DigestSurface::Room,
        false,
        false,
        t0 + Duration::from_secs(30)
    ));
    assert!(!conn.digest_note_at(
        "sid-idle",
        DigestSurface::Room,
        false,
        false,
        t0 + Duration::from_secs(31)
    ));
    assert!(!conn.digest_absent_retirable_at(
        "sid-idle",
        t0 + Duration::from_secs(60)
    ));
    assert!(conn.digest_absent_retirable_at(
        "sid-idle",
        t0 + Duration::from_secs(61)
    ));
}

/// BLOCKER regression: the channel surface is ticked every digest for its
/// own link, and must not clear the clock of a room-sourced link that is
/// idle but alive. Before the fix every non-channel link went through the
/// channel surface's `digest_present`, restarting the room grace forever.
#[tokio::test]
async fn channel_loop_does_not_reset_a_room_links_grace() {
    let (mut conn, _far, _rx) = test_conn().await;
    // Quiet relay shape, so the 30 s grace is what this surface test
    // measures (an alive direct link is transport-bounded instead).
    let mut room =
        relay_link("sid-room", "room", "user@room", FakeQuic::relay_writes_only());
    room.expected_secret = None; // room-sourced: no pair channel
    conn.links.insert("sid-room".into(), room);
    conn.links.insert(
        "sid-ch".into(),
        direct_link("sid-ch", "ch", "user@ch", FakeQuic::live()),
    );

    let t0 = Instant::now();
    // Two room misses make it a candidate and start the idle grace.
    assert!(!conn.digest_note_at(
        "sid-room",
        DigestSurface::Room,
        false,
        false,
        t0
    ));
    assert!(!conn.digest_note_at(
        "sid-room",
        DigestSurface::Room,
        false,
        false,
        t0 + Duration::from_secs(1)
    ));
    assert!(conn.digest.digest_deferred.contains_key("sid-room"));

    // The channel loop runs on every digest. Its own link is present; the
    // room link must not be touched by it.
    assert!(!conn.digest_note_at(
        "sid-ch",
        DigestSurface::Channel,
        true,
        false,
        t0 + Duration::from_secs(10)
    ));
    assert!(
        conn.digest.digest_deferred.contains_key("sid-room"),
        "the channel surface cleared a room-sourced link's clock"
    );

    // 29s after the first deferral: still inside the bounded grace.
    assert!(!conn.digest_note_at(
        "sid-room",
        DigestSurface::Room,
        false,
        false,
        t0 + Duration::from_secs(30)
    ));
    // 30s after it: retirable, exactly as the room surface alone would.
    assert!(conn.digest_note_at(
        "sid-room",
        DigestSurface::Room,
        false,
        false,
        t0 + Duration::from_secs(31)
    ));
}

/// Relay/DataChannel keepalives are OUR writes and stamp `idle_ms`; a
/// wiped peer can look busy forever. Retirement prefers `heard_ms` (what
/// the PEER sent), so it still reaches the bounded grace and retires.
#[tokio::test]
async fn digest_absence_is_bounded_on_a_relay_link_that_only_writes() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.links.insert(
        "sid-relay".into(),
        relay_link("sid-relay", "x", "user@x", FakeQuic::relay_writes_only()),
    );
    let t0 = Instant::now();
    assert!(!conn.digest_absent_retirable_at("sid-relay", t0));
    assert!(conn.digest.digest_deferred.contains_key("sid-relay"));
    assert!(!conn.digest_absent_retirable_at(
        "sid-relay",
        t0 + DIGEST_ABSENT_IDLE_GRACE - Duration::from_millis(1)
    ));
    assert!(conn.digest_absent_retirable_at(
        "sid-relay",
        t0 + DIGEST_ABSENT_IDLE_GRACE
    ));
}

/// Dropping a link discharges its digest bookkeeping with the link itself.
#[tokio::test]
async fn drop_link_clears_digest_deferral_and_counters() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::live();
    let mut l = direct_link("sid-idle", "x", "user@x", t.clone());
    l.expected_secret = None;
    conn.links.insert("sid-idle".into(), l);
    let t0 = Instant::now();
    assert!(!conn.digest_note_at(
        "sid-idle",
        DigestSurface::Room,
        false,
        false,
        t0
    ));
    assert!(!conn.digest_note_at(
        "sid-idle",
        DigestSurface::Room,
        false,
        false,
        t0 + Duration::from_secs(1)
    ));
    assert!(conn.digest.digest_deferred.contains_key("sid-idle"));
    assert_eq!(conn.digest.room_digest_absent.get("sid-idle"), Some(&2));

    conn.drop_link("sid-idle", DropReason::VerdictDown);
    assert!(!conn.digest.digest_deferred.contains_key("sid-idle"));
    assert!(!conn.digest.room_digest_absent.contains_key("sid-idle"));
    assert!(!conn.digest.channel_digest_absent.contains_key("sid-idle"));
}

/// A sid absent after its link was already dropped stays retirable: the
/// deferral map is not a link registry and cannot resurrect a dead peer.
#[tokio::test]
async fn digest_absence_with_no_link_is_retirable() {
    let (mut conn, _far, _rx) = test_conn().await;
    assert!(conn.digest_absent_retirable("sid-never-linked"));
}

/// Exit reconciliation still does NOT treat a digest-deferred link as
/// discharged: a presence gap can coexist with an active sender that may
/// offer more work. Only a real peer-left is safe to exit past.
#[tokio::test]
async fn only_deferred_links_ignores_digest_deferrals() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.links.insert(
        "sid-idle".into(),
        direct_link("sid-idle", "x", "user@x", FakeQuic::live()),
    );
    conn.digest.digest_deferred.insert("sid-idle".into(), Instant::now());
    assert!(!conn.only_deferred_links());
    conn.digest.deferred_left.insert("sid-idle".into(), json!({}));
    assert!(conn.only_deferred_links());
}

/// The event-loop gate: a mini loop that dispatches Stuck/RetryLink to
/// the REAL `on_stuck`/`on_retry_due` and answers a control request in
/// between, the way the daemon loop does. Stuck is re-injected for the
/// current attempt on every request. Before the fix `on_stuck` slept the
/// backoff (1,2,4,8s) inline and a request waited up to 4s behind it.
#[tokio::test]
async fn the_retry_ladder_never_blocks_a_control_request() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let pid = "sid-stuck".to_string();
    conn.establish_as(
        json!({ "id": pid, "name": "user@x", "uid": "uid-x" }),
        Some(true),
    )
    .await
    .expect("build a WebRTC link that will never connect");
    let first_gen = conn.links[&pid].generation;

    type Probe = (Instant, oneshot::Sender<Duration>);
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Probe>();
    let driver = tokio::spawn(async move {
        let mut worst = Duration::ZERO;
        // ~5s: long enough for the 1s and 2s backoffs to fire.
        for _ in 0..100 {
            let (reply_tx, reply_rx) = oneshot::channel();
            ctl_tx.send((Instant::now(), reply_tx)).unwrap();
            worst = worst.max(reply_rx.await.unwrap());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        worst
    });

    let mut retries = 0;
    let worst = loop {
        tokio::select! {
            Some(ev) = rx.recv() => match ev {
                Ev::Stuck(p, g) => {
                    // The peer keeps negotiating, so every rung may rebuild.
                    conn.stage_signal(&sdp_from(&p));
                    conn.on_stuck(&p, g, "stuck").await.unwrap();
                }
                Ev::RetryLink(p, g) => {
                    retries += 1;
                    conn.on_retry_due(&p, g).await.unwrap();
                }
                _ => {}
            },
            Some((sent, reply)) = ctl_rx.recv() => {
                let _ = reply.send(sent.elapsed());
                if let Some(l) = conn.links.get(&pid) {
                    let _ = conn.tx.send(Ev::Stuck(pid.clone(), l.generation));
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        if driver.is_finished() {
            break driver.await.unwrap();
        }
    };
    assert!(
        worst < Duration::from_millis(200),
        "a control request waited {worst:?} behind the retry ladder"
    );
    assert!(retries >= 2, "the ladder did not run ({retries} retries)");
    let l = conn.links.get(&pid).expect("the link is still being retried");
    assert!(l.generation > first_gen, "no retry rebuilt the stuck link");
    assert!(l.attempts >= 2, "attempts were not counted ({})", l.attempts);
}

#[tokio::test]
async fn a_stale_retry_is_ignored() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-stuck";
    conn.establish_as(
        json!({ "id": pid, "name": "user@x", "uid": "uid-x" }),
        Some(true),
    )
    .await
    .unwrap();
    let g = conn.links[pid].generation;
    conn.stage_signal(&sdp_from(pid));
    assert!(!conn.on_stuck(pid, g, "stuck").await.unwrap());
    assert!(conn.builds.stuck_retry.contains_key(pid));
    // A second watchdog for the same attempt does not count again.
    assert!(!conn.on_stuck(pid, g, "lost").await.unwrap());
    assert_eq!(conn.builds.stuck_retry[pid].attempts, 1);
    // The link is replaced meanwhile: the retry must not touch it.
    let t = FakeQuic::live();
    conn.links
        .insert(pid.into(), direct_link(pid, "x", "user@x", t.clone()));
    assert!(!conn.on_retry_due(pid, g).await.unwrap());
    assert!(conn.links[pid].direct, "a stale retry replaced the new link");
    assert_eq!(t.closes.load(Ordering::Relaxed), 0);
}

// --- browser transport hint (web-shell "connecting" stall) -------------

#[test]
fn only_an_explicit_false_disables_direct() {
    assert!(Conn::direct_disabled_by_peer(
        &json!({ "direct": false })
    ));
    // CLI peers (and older clients) carry no field: direct-first stays.
    assert!(!Conn::direct_disabled_by_peer(&json!({})));
    assert!(!Conn::direct_disabled_by_peer(
        &json!({ "direct": true })
    ));
    assert!(!Conn::direct_disabled_by_peer(
        &json!({ "direct": "false" })
    ));
}

/// The web-shell regression: a browser sent a valid offer, but the CLI's
/// direct-QUIC attempt owned the peer until DIRECT_BUDGET expired, so
/// `establish_as` silently refused the responder and the web UI sat on
/// "connecting". A transport hint must cancel that wait and build the
/// WebRTC link immediately, with no time advance.
#[tokio::test]
async fn a_browser_transport_hint_establishes_without_the_direct_wait() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let pid = "sid-browser";
    // Authenticated presence already resolved this peer. An unauthenticated
    // hint must not be able to replace these fields.
    conn.roster.insert(
        pid.to_string(),
        json!({ "id": pid, "name": "real-device", "uid": "real-uid" }),
    );

    // A direct attempt already armed, exactly as KnownPeer does before the
    // hint arrives on the next signaling message.
    let cancel = Arc::new(AtomicBool::new(false));
    conn.direct_pending.insert(
        pid.to_string(),
        DirectPending {
            offer_nonce: String::new(),
            attempt: net::AttemptId::next(),
            auth: DirectAuth::device(1, "web", "00"),
            race_task: None,
            secret: ("web".into(), "00".into()),
            fleet: false,
            lan: false,
            ephemeral: false,
            deadline: Instant::now() + Duration::from_secs(30),
            racing: false,
            endpoint: None,
            punch_sock: None,
            peer_relay: Default::default(),
            relay_only: false,
            my_srflx: None,
            peer_server_public: None,
            server_public_dialed: Arc::new(AtomicBool::new(false)),
            answered: Arc::new(AtomicBool::new(false)),
            refused: Default::default(),
            probe: false,
            cancel: cancel.clone(),
        },
    );

    let t0 = Instant::now();
    assert!(
        conn.accept_transport_hint(
            pid,
            &json!({ "type": "transport-hint", "direct": false, "uid": "spoof-uid", "name": "spoof-name" }),
        )
        .await
    );
    assert!(
        conn.direct_pending.is_empty(),
        "the direct-QUIC wait was not cancelled"
    );
    assert!(
        cancel.load(Ordering::Relaxed),
        "the transport-offer re-emitter was not cancelled"
    );
    assert_eq!(conn.roster[pid]["name"], json!("real-device"));
    assert_eq!(conn.roster[pid]["uid"], json!("real-uid"));
    assert!(
        conn.links.contains_key(pid),
        "the WebRTC responder was not built immediately"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "establish waited {}ms after the hint",
        t0.elapsed().as_millis()
    );
    // The link built as the direct attempt's fallback must keep that
    // attempt's binding: its ChannelReady proves the target with it, and the
    // post-channel pair-proof is keyed by it. A rebuild that drops it leaves
    // a live, authenticated channel that the sender never treats as the
    // peer it asked for (gate 16 phase 2: "no peer connected within 60s").
    assert_eq!(
        conn.links[pid].expected_secret,
        Some(("web".to_string(), "00".to_string())),
        "the fallback link lost the cancelled direct attempt's pair binding"
    );
    assert!(conn.direct.webrtc_only.contains(pid));

    // The periodic KnownPeer push replaces the roster entry and has no
    // `direct` field. The fact lives in the dedicated set, so it survives.
    conn.maybe_adopt(
        &json!({ "id": pid, "name": "web", "uid": "browser-uid" }),
        false,
    )
    .await
    .unwrap();
    assert!(
        conn.direct.webrtc_only.contains(pid),
        "a KnownPeer push erased the WebRTC-only fact"
    );

    // A later KnownPeer / warm-hold tick must not re-arm the wait.
    conn.start_direct(pid, "00").await;
    assert!(
        conn.direct_pending.is_empty(),
        "a re-announce re-armed the direct wait for a browser peer"
    );
}

/// The carry-forward above is scoped to the hint's own peer and to a direct
/// attempt that actually exists: a hint must never invent a pair binding,
/// and one peer's pending secret must never be attached to another peer.
#[tokio::test]
async fn a_transport_hint_binds_nothing_without_its_own_pending() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let cancel = Arc::new(AtomicBool::new(false));
    conn.direct_pending.insert(
        "sid-someone-else".into(),
        DirectPending {
            offer_nonce: String::new(),
            attempt: net::AttemptId::next(),
            auth: DirectAuth::device(1, "other", "11"),
            race_task: None,
            secret: ("other".into(), "11".into()),
            fleet: false,
            lan: false,
            ephemeral: false,
            deadline: Instant::now() + Duration::from_secs(30),
            racing: false,
            endpoint: None,
            punch_sock: None,
            peer_relay: Default::default(),
            relay_only: false,
            my_srflx: None,
            peer_server_public: None,
            server_public_dialed: Arc::new(AtomicBool::new(false)),
            answered: Arc::new(AtomicBool::new(false)),
            refused: Default::default(),
            probe: false,
            cancel,
        },
    );
    let pid = "sid-no-direct-attempt";
    // Presence knows the peer, so its uid is there for role election.
    conn.roster.insert(pid.into(), json!({ "id": pid, "uid": "uid-peer" }));
    assert!(
        conn.accept_transport_hint(pid, &json!({ "direct": false }))
            .await
    );
    assert_eq!(
        conn.links[pid].expected_secret, None,
        "a hint invented a pair binding with no direct attempt of its own"
    );
    assert_eq!(
        conn.direct_pending["sid-someone-else"].secret,
        ("other".to_string(), "11".to_string()),
        "another peer's direct attempt was consumed by this hint"
    );
}

/// A hint can cancel a direct attempt while a link already exists (an ICE
/// agent still gathering has no transport yet, so `start_direct` legitimately
/// armed one alongside it). Then the hint takes the early "link present"
/// return: an EMPTY binding is filled from the cancelled attempt, and a
/// binding that is already established is never overwritten by it.
#[tokio::test]
async fn a_hint_fills_an_empty_binding_and_never_overwrites_one() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let pid = "sid-existing-link";
    // Presence knows the peer, so its uid is there for role election.
    conn.roster.insert(pid.into(), json!({ "id": pid, "uid": "uid-peer" }));
    let hint = json!({ "direct": false });
    assert!(conn.accept_transport_hint(pid, &hint).await);
    assert!(conn.links.contains_key(pid));

    let arm = |conn: &mut Conn, secret: (&str, &str)| {
        conn.direct_pending.insert(
            pid.into(),
            DirectPending {
                offer_nonce: String::new(),
                attempt: net::AttemptId::next(),
                auth: DirectAuth::device(1, secret.0, secret.1),
                race_task: None,
                secret: (secret.0.into(), secret.1.into()),
                fleet: false,
                lan: false,
                ephemeral: false,
                deadline: Instant::now() + Duration::from_secs(30),
                racing: false,
                endpoint: None,
                punch_sock: None,
                peer_relay: Default::default(),
                relay_only: false,
                my_srflx: None,
                peer_server_public: None,
                server_public_dialed: Arc::new(AtomicBool::new(false)),
                answered: Arc::new(AtomicBool::new(false)),
                refused: Default::default(),
                probe: false,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
    };

    // No binding yet: the cancelled attempt's own secret fills it.
    arm(&mut conn, ("web", "00"));
    assert!(conn.accept_transport_hint(pid, &hint).await);
    assert_eq!(
        conn.links[pid].expected_secret,
        Some(("web".to_string(), "00".to_string())),
        "an empty binding was not filled from the cancelled direct attempt"
    );

    // Bound already: the newer attempt must not replace it.
    conn.links.get_mut(pid).unwrap().expected_secret =
        Some(("first".into(), "22".into()));
    arm(&mut conn, ("second", "33"));
    assert!(conn.accept_transport_hint(pid, &hint).await);
    assert_eq!(
        conn.links[pid].expected_secret,
        Some(("first".to_string(), "22".to_string())),
        "a cancelled attempt overwrote an established pair binding"
    );
    assert!(
        conn.direct_pending.is_empty(),
        "the cancelled attempt was left armed"
    );
}

/// A hint is scoped to one sid/link. Drop/replacement and peer-left must
/// clear it so a later session on that sid (or a CLI peer reusing the
/// roster slot) is direct-first again.
#[tokio::test]
async fn a_transport_hint_is_cleared_with_its_link_or_peer() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-scoped";
    conn.direct.webrtc_only.insert(pid.to_string());
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(!conn.direct.webrtc_only.contains(pid), "drop_link kept the hint");
    conn.direct.webrtc_only.insert(pid.to_string());
    conn.on_known_peer_left(&json!({ "id": pid, "channel": "chan" }));
    assert!(
        !conn.direct.webrtc_only.contains(pid),
        "known-peer-left kept the hint"
    );
    conn.direct.webrtc_only.insert(pid.to_string());
    conn.on_peer_left(&json!({ "id": pid }));
    assert!(!conn.direct.webrtc_only.contains(pid), "peer-left kept the hint");
}

/// The L2/exec initiator deliberately races WebRTC against direct. Its
/// inbound offer must NOT cancel our pending direct attempt; only an
/// explicit `direct:false` hint may do that. Otherwise the direct link's
/// expiry/revocation close semantics regress.
#[tokio::test]
async fn an_offer_from_a_cli_peer_does_not_cancel_its_direct_race() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let pid = "sid-cli-race";
    let cancel = Arc::new(AtomicBool::new(false));
    conn.direct_pending.insert(
        pid.to_string(),
        DirectPending {
            offer_nonce: String::new(),
            attempt: net::AttemptId::next(),
            auth: DirectAuth::device(1, "box", "00"),
            race_task: None,
            secret: ("box".into(), "00".into()),
            fleet: false,
            lan: false,
            ephemeral: false,
            deadline: Instant::now() + Duration::from_secs(30),
            racing: false,
            endpoint: None,
            punch_sock: None,
            peer_relay: Default::default(),
            relay_only: false,
            my_srflx: None,
            peer_server_public: None,
            server_public_dialed: Arc::new(AtomicBool::new(false)),
            answered: Arc::new(AtomicBool::new(false)),
            refused: Default::default(),
            probe: false,
            cancel: cancel.clone(),
        },
    );
    conn.ensure_responder(
        pid,
        &json!({
            "type": "description",
            "uid": "cli-uid",
            "description": { "type": "offer", "sdp": "v=0" }
        }),
    )
    .await
    .unwrap();
    assert!(
        conn.direct_pending.contains_key(pid),
        "a CLI peer's WebRTC offer cancelled its direct race"
    );
    assert!(
        !cancel.load(Ordering::Relaxed),
        "a CLI peer's offer cancelled the direct offer re-emitter"
    );
    assert!(
        !conn.links.contains_key(pid),
        "WebRTC was built while the direct race still owned the peer"
    );
}

/// Skipping direct for a browser must not disable the relay path: the hint
/// only removes the QUIC wait, and the WebRTC link is still built with the
/// session's relay policy/config.
#[tokio::test]
async fn a_hint_still_builds_the_relay_responder() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    conn.relay_only = true;
    let pid = "sid-relay-browser";
    // Presence knows the peer, so its uid is there for role election.
    conn.roster.insert(pid.into(), json!({ "id": pid, "uid": "uid-peer" }));
    assert!(
        conn.accept_transport_hint(pid, &json!({ "direct": false }))
            .await
    );
    assert!(conn.direct_pending.is_empty());
    assert!(
        conn.links.contains_key(pid),
        "the relay/WebRTC responder was suppressed by the hint"
    );
}

// --- post-PAKE promotion: make-before-break ---------------------------

/// A serving path that records every control type and frame offset, in
/// order, so a test can read what each end put on which path.
struct Rec {
    name: &'static str,
    log: Arc<std::sync::Mutex<Vec<String>>>,
    alive: AtomicBool,
    closed: tokio::sync::Notify,
    source: Option<net::SourceId>,
    attempt: net::AttemptId,
    beat_nonce: std::sync::Mutex<Option<(u64, u64)>>,
    /// The peer's silence on the session channel (`keepalive_silence_ms`).
    silence: std::sync::Mutex<Option<u64>>,
}
impl Rec {
    fn new(name: &'static str, log: &Arc<std::sync::Mutex<Vec<String>>>) -> Arc<Self> {
        Arc::new(Rec {
            name,
            log: log.clone(),
            alive: AtomicBool::new(true),
            closed: tokio::sync::Notify::new(),
            source: Some(net::SourceId::next()),
            attempt: net::AttemptId::next(),
            beat_nonce: std::sync::Mutex::new(None),
            silence: std::sync::Mutex::new(None),
        })
    }
    fn without_source(
        name: &'static str,
        log: &Arc<std::sync::Mutex<Vec<String>>>,
        attempt: net::AttemptId,
    ) -> Arc<Self> {
        Arc::new(Rec {
            name,
            log: log.clone(),
            alive: AtomicBool::new(true),
            closed: tokio::sync::Notify::new(),
            source: None,
            attempt,
            beat_nonce: std::sync::Mutex::new(None),
            silence: std::sync::Mutex::new(None),
        })
    }
    fn with_attempt(
        name: &'static str,
        log: &Arc<std::sync::Mutex<Vec<String>>>,
        attempt: net::AttemptId,
    ) -> Arc<Self> {
        Arc::new(Rec {
            name,
            log: log.clone(),
            alive: AtomicBool::new(true),
            closed: tokio::sync::Notify::new(),
            source: Some(net::SourceId::next()),
            attempt,
            beat_nonce: std::sync::Mutex::new(None),
            silence: std::sync::Mutex::new(None),
        })
    }
}
#[async_trait::async_trait]
impl Transport for Rec {
    async fn send_control(&self, msg: &Value) -> Result<()> {
        let kind = msg["type"].as_str().unwrap_or("?");
        self.log.lock().unwrap().push(format!("{}:{kind}", self.name));
        Ok(())
    }
    async fn send_frame(&self, _sid: u32, offset: u64, _payload: &[u8]) -> Result<()> {
        self.log.lock().unwrap().push(format!("{}:@{offset}", self.name));
        Ok(())
    }
    async fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn max_payload(&self) -> usize {
        1024
    }
    fn is_dead(&self) -> bool {
        !self.alive.load(Ordering::Relaxed)
    }
    fn heartbeat_ready(&self) -> bool {
        true
    }
    fn send_heartbeat(&self, nonce: u64) -> Result<()> {
        *self.beat_nonce.lock().unwrap() = Some((nonce, filament_transport::clock::now_ms()));
        Ok(())
    }
    fn take_heartbeat_ack(&self) -> Option<filament_transport::heartbeat::HeartbeatAck> {
        let (nonce, sent_ms) = self.beat_nonce.lock().unwrap().take()?;
        Some(filament_transport::heartbeat::HeartbeatAck {
            nonce,
            received_ms: sent_ms,
        })
    }
    fn keepalive_silence_ms(&self) -> Option<u64> {
        *self.silence.lock().unwrap()
    }
    fn force_close(&self) {
        self.alive.store(false, Ordering::Relaxed);
        self.closed.notify_one();
    }
    fn sever(&self) {
        self.log.lock().unwrap().push(format!("{}:severed", self.name));
        self.alive.store(false, Ordering::Relaxed);
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn source_id(&self) -> Option<net::SourceId> {
        self.source
    }
    fn attempt_id(&self) -> Option<net::AttemptId> {
        Some(self.attempt)
    }
}

fn rec_log(log: &Arc<std::sync::Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// The code-path WebRTC link a PAKE just authenticated: untrusted, no
/// stored secret, active.
fn code_link(conn: &mut Conn, pid: &str, t: Arc<dyn Transport>) {
    let mut l = relay_link(pid, "peer", "peer", t);
    l.trusted = false;
    l.expected_secret = None;
    l.verified_name = None;
    conn.links.insert(pid.to_string(), l);
    conn.active = Some(pid.to_string());
}

/// What `start_direct_promote` registers, without the network: the
/// ephemeral pending and the promotion, gated on the lead end. Returns the
/// exact armed attempt so a fixture transport can carry the same immutable
/// identity production receives from the race.
fn armed_promotion(
    conn: &mut Conn,
    pid: &str,
    role: PromoteRole,
    deadline: Instant,
) -> net::AttemptId {
    let attempt = net::AttemptId::next();
    conn.direct_pending.insert(
        pid.to_string(),
        DirectPending {
            offer_nonce: String::new(),
            attempt,
            auth: DirectAuth::ephemeral(1),
            race_task: None,
            secret: (pid.to_string(), "ceremony".into()),
            fleet: false,
            lan: false,
            ephemeral: true,
            deadline,
            racing: true,
            endpoint: None,
            punch_sock: None,
            peer_relay: Default::default(),
            relay_only: false,
            my_srflx: None,
            peer_server_public: None,
            server_public_dialed: Arc::new(AtomicBool::new(false)),
            answered: Arc::new(AtomicBool::new(false)),
            refused: Default::default(),
            probe: false,
            cancel: Arc::new(AtomicBool::new(false)),
        },
    );
    let auth = conn.direct_pending.get(pid).map(|pending| pending.auth.clone());
    let mut state = PromoteState::new(role);
    state.attempt = Some(attempt);
    state.auth = auth;
    conn.promote.entries.insert(pid.to_string(), state);
    conn.gate_for_promotion(pid);
    attempt
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

/// A direct attempt that lost its race, without the network: the deadline
/// is already past, so the next reaper call returns it.
fn expired_direct_pending(conn: &mut Conn, pid: &str, deadline: Instant) {
    conn.direct_pending.insert(
        pid.to_string(),
        DirectPending {
            offer_nonce: String::new(),
            attempt: net::AttemptId::next(),
            auth: DirectAuth::fleet(1),
            race_task: None,
            secret: (pid.to_string(), "fleet".into()),
            fleet: true,
            lan: false,
            ephemeral: false,
            deadline,
            racing: false,
            endpoint: None,
            punch_sock: None,
            peer_relay: Default::default(),
            relay_only: false,
            my_srflx: None,
            peer_server_public: None,
            server_public_dialed: Arc::new(AtomicBool::new(false)),
            answered: Arc::new(AtomicBool::new(false)),
            refused: Default::default(),
            probe: false,
            cancel: Arc::new(AtomicBool::new(false)),
        },
    );
}

/// THE latency fix. The promotion used to tear the authenticated WebRTC
/// link down here and make the transfer wait for QUIC. It must keep the
/// link, put the transfer's gate around it, and leave it to be announced
/// so the offer goes out on it at once.
#[tokio::test]
async fn a_promotion_keeps_the_serving_link_and_announces_it() {
    let (mut conn, _far, mut rx) = test_conn().await;
    conn.direct_ok = true;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-code";
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    let promo = conn
        .start_direct_promote(pid, pid, "ceremony", PromoteRole::Lead)
        .await;
    assert!(conn.links.contains_key(pid), "the promotion tore the serving link down");
    assert!(conn.is_active(pid), "the promotion released the transfer slot");
    assert!(
        conn.direct_pending.get(pid).is_some_and(|p| p.ephemeral),
        "no direct race was armed beside the link"
    );
    let served = conn.transport_of(pid).expect("the link lost its transport");
    assert!(handoff::as_handoff(&served).is_some(), "the transfer would not ride the gate");
    conn.rearm_channel_ready(pid, promo);
    let mut announced = false;
    while let Ok(ev) = rx.try_recv() {
        // The announcement must SURVIVE the loop's exact-source gate. The
        // gate fails closed on an untagged ChannelReady, so a handoff
        // wrapper that hides its serving transport's source makes this
        // re-emit vanish: no offer is ever sent and a `receive <code>`
        // waits forever after "authenticated, sending". Routing the event
        // through `stage_event` is what pins that (regression: the wrapper
        // returned the trait default `None`, the event arrived untagged and
        // was dropped here).
        if let Some((Ev::ChannelReady(p, t), source)) = conn.stage_event(ev) {
            announced = p == pid
                && Arc::ptr_eq(&t, &served)
                && source == conn.link(pid).map(|l| l.source);
        }
    }
    assert!(
        announced,
        "the retained link was not announced, so nothing would be offered"
    );
}


/// A FLEET direct is keyed by the secret the whole fleet shares: it proves
/// fleet membership, not who the peer is. So a link that had been
/// PAIR-PROVEN must not keep that standing when it adopts a fleet-keyed
/// direct: the standing has to be re-established by the verified fleet
/// hello. Before this, the adopted link still read as pair-trusted with the
/// pair's name and principal, so a transport that authenticates only
/// against the fleet secret carried pair standing (and a cut in place left
/// it behind).
#[tokio::test]
async fn a_pair_proven_link_that_adopts_a_fleet_direct_loses_the_pair_standing() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-fleet";
    // The link before the adoption: a PAIR-proven WebRTC link, still
    // live. A live DIRECT primary with another attempt is not replaceable
    // through this path, so the fixture has to be the non-direct link that
    // adopts a fleet direct IN PLACE, which is the case this is about.
    let mut link = relay_link(pid, "peer", "peer", Rec::new("webrtc", &log));
    link.trusted = true;
    link.verified_name = Some("peer".to_string());
    link.principal_kind = PrincipalKind::OwnerDevice;
    link.expected_secret = Some(("peer".to_string(), "pair-secret".to_string()));
    conn.links.insert(pid.to_string(), link);

    // A fleet-keyed attempt for that peer: the pending says the attempt is
    // a fleet one, so the adoption is the fleet case.
    let attempt = net::AttemptId::next();
    let mut pending = direct_pending_with(attempt, ("peer", "fleet-rv"));
    pending.fleet = true;
    pending.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.to_string(), pending);

    let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
    assert!(matches!(
        conn.adopt_direct(pid, quic.clone(), "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    let l = conn.link(pid).expect("the adopted link");
    assert!(l.direct, "the adoption did not replace the transport");
    // The pair standing is gone: the fleet hello has to re-establish it.
    assert!(!l.trusted, "a fleet-keyed link kept pair trust");
    assert!(l.verified_name.is_none(), "a fleet-keyed link kept the pair name");
    assert!(
        matches!(l.principal_kind, PrincipalKind::Delegated { .. }),
        "a fleet-keyed link kept the pair principal"
    );
    assert!(!l.is_sibling_link(), "a fleet-keyed link read as a sibling");
    assert!(!l.fleet_proven(), "a fleet-keyed link claimed a proven fleet link");
    // The binding is the fleet one now, and the link is not yet a sibling
    // until the hello names it.
    assert_eq!(
        l.expected_secret.as_ref().map(|(_, s)| s.as_str()),
        Some("fleet-rv"),
        "the fleet binding did not replace the pair one"
    );
}

#[tokio::test]
async fn direct_adoption_does_not_grant_pair_standing_for_stale_or_revoked_binding() {
    for (held, revoked, expect_trusted) in [
        (None, false, false),
        (Some("different"), false, false),
        (Some("pair-secret"), true, false),
        (Some("pair-secret"), false, true),
    ] {
        let host = Arc::new(TestHost {
            fleet_rv: true,
            devices: held.map(|s| vec![("peer".into(), s.into())]).unwrap_or_default(),
            revoked_records: if revoked { vec!["peer".into()] } else { vec![] },
            ..TestHost::default()
        });
        let (mut conn, _far, _rx) = test_conn_with_host(host).await;
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pid = "sid-pair";
        conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", Rec::new("webrtc", &log)));
        let attempt = net::AttemptId::next();
        conn.direct_pending.insert(pid.into(), direct_pending_with(attempt, ("peer", "pair-secret")));
        let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
        assert!(matches!(conn.adopt_direct(pid, quic, "direct-quic"), DirectAdoption::Adopted { .. }));
        assert_eq!(conn.link(pid).unwrap().trusted, expect_trusted, "held={held:?}, revoked={revoked}");
    }
}

/// A pair-keyed direct adopted in place names the link by its record, and the
/// record decides its key: a key the link carried from before (proven while it
/// had no name, on the transport it replaces) never survives as proven. A
/// record holding that same key gives it back as inferred, to be proved again
/// on the new link; a record holding another key gives that one; a record
/// holding a key and no certificate (a device the code ceremony enrolled)
/// gives its key, inferred, the same way.
#[tokio::test]
async fn a_pair_direct_adoption_takes_the_key_from_the_record() {
    let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
    let cert = |k: u8| {
        filament_id::DeviceCert::certify_with(&owner, [k; 32], filament_id::now_secs(), 3600).unwrap()
    };
    let (carried, other) = (cert(0x41), cert(0x42));
    for (record, expect) in [
        (None, Some((key_of("peer"), BindingStrength::Inferred))),
        (Some(other.clone()), Some((other.device_pub, BindingStrength::Inferred))),
        (Some(carried.clone()), Some((carried.device_pub, BindingStrength::Inferred))),
    ] {
        let host = Arc::new(TestHost {
            devices: vec![("peer".into(), "pair-secret".into())],
            certs: record.iter().map(|c| ("peer".to_string(), c.clone())).collect(),
            ..TestHost::default()
        });
        let (mut conn, _far, _rx) = test_conn_with_host(host).await;
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pid = "sid-pair";
        // Before the adoption: a WebRTC link with no pair proof yet (no
        // name), on which a key was proven.
        let mut link = relay_link(pid, "peer", "peer", Rec::new("webrtc", &log));
        link.host = conn.host.clone();
        link.trusted = false;
        link.verified_name = None;
        link.expected_secret = None;
        link.identity_device_pub = Some(carried.device_pub);
        link.identity_user_pub = Some(carried.user_pub);
        link.identity_binding = BindingStrength::Proven;
        link.identity_state = IdentityState::Resolved;
        conn.links.insert(pid.into(), link);
        let attempt = net::AttemptId::next();
        conn.direct_pending.insert(pid.into(), direct_pending_with(attempt, ("peer", "pair-secret")));
        let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
        assert!(matches!(conn.adopt_direct(pid, quic, "direct-quic"), DirectAdoption::Adopted { .. }));
        let l = conn.link(pid).unwrap();
        assert_eq!(l.verified_name.as_deref(), Some("peer"));
        assert_eq!(
            l.identity_device_pub.map(|k| (k, l.identity_binding)),
            expect,
            "record holds {:?}",
            record.as_ref().map(|c| c.device_pub[0])
        );
    }
}

/// A key the link carried before a pair-keyed adoption is the device on it
/// until the new link proves otherwise: when that key is cut, the adoption is
/// refused, whatever key the record holds (none, another, the same). Naming
/// the link clears a carried key its record does not hold, so the cut is read
/// before the naming.
#[tokio::test]
async fn a_pair_direct_adoption_refuses_a_cut_carried_key_whatever_the_record_holds() {
    let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
    let cert = |k: u8| {
        filament_id::DeviceCert::certify_with(&owner, [k; 32], filament_id::now_secs(), 3600).unwrap()
    };
    let (carried, other) = (cert(0x51), cert(0x52));
    for record in [None, Some(other.clone()), Some(carried.clone())] {
        let host = Arc::new(TestHost {
            devices: vec![("peer".into(), "pair-secret".into())],
            certs: record.iter().map(|c| ("peer".to_string(), c.clone())).collect(),
            ..TestHost::default()
        });
        let (mut conn, _far, _rx) = test_conn_with_host(host).await;
        let cache = crate::access_store::SharedAccessStore::new();
        cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(
            std::iter::once(carried.device_pub).collect(),
        ));
        conn.set_access_cache(cache);
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pid = "sid-pair-cut";
        let mut link = relay_link(pid, "peer", "peer", Rec::new("webrtc", &log));
        link.host = conn.host.clone();
        link.trusted = false;
        link.verified_name = None;
        link.expected_secret = None;
        link.identity_device_pub = Some(carried.device_pub);
        link.identity_user_pub = Some(carried.user_pub);
        link.identity_binding = BindingStrength::Proven;
        link.identity_state = IdentityState::Resolved;
        conn.links.insert(pid.into(), link);
        let attempt = net::AttemptId::next();
        conn.direct_pending.insert(pid.into(), direct_pending_with(attempt, ("peer", "pair-secret")));
        let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
        assert_eq!(
            conn.adopt_direct(pid, quic, "direct-quic"),
            DirectAdoption::Rejected,
            "record holds {:?}",
            record.as_ref().map(|c| c.device_pub[0])
        );
        assert!(conn.link(pid).is_none());
    }
}

/// The whole fleet standing cycle on a real Link, through the same
/// functions the hello arm and the ChannelReady rotation call: an
/// admitted sibling adopts a fleet-keyed direct in place (Delegated, the
/// binding rotated), the rotation drops the verdict earned on the old
/// binding and leaves our hello owed, and the next verified hello makes
/// the link a FleetSibling again. Before the epoch stamps, nothing in
/// this path tied the verdict to the binding that earned it.
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn a_sibling_that_adopts_a_fleet_direct_is_a_sibling_again_after_its_hello() {
    use crate::recv::dispatch::{
        admit_verified_fleet_hello, fleet_standing_after_rotation, link_epoch,
    };
    use crate::recv::fleet_bind::Standing;
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-sib";
    let mut link = relay_link(pid, "sib", "sib", Rec::new("webrtc", &log));
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
    conn.links.insert(pid.to_string(), link);
    let mut standing = Standing::default();
    let mut verified = std::collections::HashSet::new();
    let mut pending = std::collections::HashSet::new();
    let (owner, device) = ([1u8; 32], [2u8; 32]);

    // 1. FleetSibling: the hello verified on the WebRTC binding.
    let old = link_epoch(&conn, pid).expect("installed");
    assert!(admit_verified_fleet_hello(
        &mut conn, &Default::default(), &mut standing, &mut verified, pid, Some("sib".into()), owner, device, u64::MAX
    ).expect("the sibling is admitted").0);
    standing.greeted(pid, old);
    assert!(conn.link(pid).unwrap().is_sibling_link(), "the hello did not admit a sibling");

    // 2. Rotate: a fleet-keyed direct is adopted in place.
    let attempt = net::AttemptId::next();
    let mut p = direct_pending_with(attempt, ("sib", "fleet-rv"));
    p.fleet = true;
    p.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.to_string(), p);
    let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
    assert!(matches!(
        conn.adopt_direct(pid, quic, "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    let new = link_epoch(&conn, pid).expect("installed");
    assert_ne!(old, new, "the adoption did not rotate the binding epoch");

    // 3. Delegated: nothing the old binding proved stands on the new one.
    let l = conn.link(pid).unwrap();
    assert!(matches!(l.principal_kind, PrincipalKind::Delegated { .. }));
    assert!(!l.is_sibling_link());
    assert!(
        fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, pid, new),
        "the rotation kept a verdict from the old binding"
    );
    assert!(!verified.contains(pid));
    assert!(pending.contains(pid), "the hello was not queued again");
    assert!(standing.hello_owed(pid, Some(new)), "our hello is not owed on the new binding");

    // 4. Hello on the new binding: a sibling again, and the verdict is
    // stamped with the new epoch, so the same rotation event replayed
    // does not drop it.
    assert!(admit_verified_fleet_hello(
        &mut conn, &Default::default(), &mut standing, &mut verified, pid, Some("sib".into()), owner, device, u64::MAX
    ).expect("the sibling is admitted").0);
    let l = conn.link(pid).unwrap();
    assert!(matches!(l.principal_kind, PrincipalKind::FleetSibling));
    assert!(l.is_sibling_link(), "the link did not become a sibling again");
    assert_eq!(l.verified_name.as_deref(), Some("sib"));
    assert!(!fleet_standing_after_rotation(&mut standing, &mut verified, &mut pending, pid, new));
    assert!(verified.contains(pid), "a verdict on the installed binding was dropped");
}

/// A restarted peer's new daemon link proves the same device key: its
/// verified hello retires the earlier daemon link at once, even while the
/// old transport still reads alive and Up. Otherwise the old half-open link
/// squats until the heartbeat timeout.
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn a_verified_fleet_hello_supersedes_the_earlier_daemon_link_of_that_device() {
    use crate::recv::dispatch::admit_verified_fleet_hello;
    use crate::recv::fleet_bind::Standing;
    let (mut conn, _far, _rx) = test_conn().await;
    let key = [2u8; 32];
    let pid = "sid-new";
    let mut old = linked_direct("sid-old", "mac", "uid-mac", FakeQuic::idle(120_000));
    old.peer_daemon = true;
    old.identity_device_pub = Some(key);
    old.trusted = false;
    old.expected_secret = None;
    conn.links.insert("sid-old".into(), old);
    let mut new = linked_direct(pid, "mac", "uid-mac", FakeQuic::idle(120_000));
    new.peer_daemon = true;
    new.trusted = false;
    new.expected_secret = None;
    conn.links.insert(pid.into(), new);
    let mut standing = Standing::default();
    let mut verified = std::collections::HashSet::new();
    let (_, crate::recv::dispatch::Superseded { retired, .. }) = admit_verified_fleet_hello(
        &mut conn, &Default::default(),
        &mut standing,
        &mut verified,
        pid,
        Some("mac".into()),
        [1u8; 32],
        key,
        u64::MAX,
    )
    .expect("the replacement is admitted");
    assert_eq!(retired, ["sid-old"], "the retired daemon link was not reported for cleanup");
    assert!(conn.links.contains_key(pid), "the verified replacement link was dropped");
    assert!(
        !conn.links.contains_key("sid-old"),
        "the earlier daemon link of the same device survived the verified hello"
    );
}


/// Code authority follows the make-before-break handoff: the confirmed
/// WebRTC link holds before it, the ceremony's direct link after it.
#[tokio::test]
async fn a_handed_promotion_carries_code_authority_to_its_own_direct_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-code-new";
    let webrtc: Arc<dyn Transport> = Rec::new("webrtc", &log);
    let webrtc_attempt = webrtc.attempt_id().expect("a fixture attempt");
    code_link(&mut conn, pid, webrtc);
    let promo = conn
        .start_direct_promote(pid, pid, "ceremony", PromoteRole::Lead)
        .await;
    assert_eq!(promo, Promotion::Retained);
    conn.bind_code_session(pid, ("fp-a", "fp-b"), "ceremony");
    let attempt = conn.direct_pending.get(pid).expect("an armed attempt").attempt;
    assert_eq!(conn.code_authority_on(pid, Some(("fp-a", "fp-b"))), Ok(()));

    let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
    {
        let promotion = conn.promote.entries.get_mut(pid).expect("a promotion");
        promotion.standby = Some((quic.clone(), "direct-quic"));
        promotion.handed = true;
    }
    // While handed, another attempt is not adopted and changes nothing.
    let foreign: Arc<dyn Transport> = Rec::with_attempt("foreign", &log, net::AttemptId::next());
    assert_eq!(conn.adopt_direct(pid, foreign.clone(), "direct-quic"), DirectAdoption::Rejected);
    await_path_close(&mut conn, pid, foreign.as_ref()).await;
    assert!(!conn.link(pid).expect("the serving link").direct);
    assert!(conn.promote.entries.get(pid).is_some_and(|p| p.handed));
    assert!(conn.direct_pending.contains_key(pid));
    assert!(matches!(
        conn.adopt_direct(pid, quic.clone(), "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    let l = conn.link(pid).expect("the link");
    assert!(l.direct, "the serving link was not retired");
    assert!(l.transport.as_ref().is_some_and(|t| Arc::ptr_eq(t, &quic)));
    assert_eq!(l.attempt, Some(attempt));
    // Retired and replaced, not updated in place: the serving link's own
    // attempt is retired and the promotion is gone.
    assert!(conn.direct.retired_attempts.contains_key(&webrtc_attempt));
    assert!(!conn.promote.entries.contains_key(pid));
    let mut cache = CodeAuthorityCache::default();
    assert_eq!(conn.code_authority(pid).await, Ok(()));
    assert_eq!(conn.code_continuation(pid, &mut cache).await, CodeContinuation::Holds);

    // After adoption, another attempt is still not adopted.
    let late: Arc<dyn Transport> = Rec::with_attempt("late", &log, net::AttemptId::next());
    assert_eq!(conn.adopt_direct(pid, late, "direct-quic"), DirectAdoption::Rejected);
    assert!(conn.transport_of(pid).is_some_and(|t| Arc::ptr_eq(&t, &quic)));
    assert_eq!(conn.code_continuation(pid, &mut cache).await, CodeContinuation::Holds);

    // A cached verdict does not survive a changed secret on the same link.
    conn.links.get_mut(pid).unwrap().expected_secret = Some((pid.to_string(), "other".into()));
    assert_eq!(conn.code_continuation(pid, &mut cache).await, CodeContinuation::Lost);

    // Restored, it holds; under another attempt it does not.
    conn.links.get_mut(pid).unwrap().expected_secret = Some((pid.to_string(), "ceremony".into()));
    assert_eq!(conn.code_continuation(pid, &mut cache).await, CodeContinuation::Holds);
    conn.links.get_mut(pid).unwrap().attempt = Some(net::AttemptId::next());
    assert_eq!(conn.code_authority(pid).await, Err(CodeAuthorityRefusal::ForeignDirect));
    assert_eq!(conn.code_continuation(pid, &mut cache).await, CodeContinuation::Lost);
}

/// QUIC never comes up: WebRTC keeps serving. No fallback establish (the
/// old rebuild), no teardown, nothing left armed.
#[tokio::test]
async fn a_lost_race_leaves_webrtc_serving_with_nothing_to_rebuild() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lost";
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    let _ = armed_promotion(&mut conn, pid, PromoteRole::Lead, Instant::now() - Duration::from_millis(1));
    let fell_back = conn.expired_direct();
    assert!(fell_back.is_empty(), "a lost race rebuilt WebRTC: {fell_back:?}");
    assert!(conn.links.contains_key(pid), "the serving link was dropped");
    assert!(conn.direct_pending.is_empty() && conn.promote.entries.is_empty());
    let t = conn.transport_of(pid).unwrap();
    t.send_frame(1, 0, b"x").await.unwrap();
    assert_eq!(rec_log(&log), vec!["webrtc:@0"], "the transfer did not stay on WebRTC");
}

/// A fleet join starts one direct attempt per sibling, so the attempts that
/// lose their race expire together. Each fallback is a full WebRTC establish
/// awaited inline by the daemon loop, so the reaper must hand them over one
/// at a time: draining the whole batch in one loop turn added N establishes
/// to one iteration and exceeded the 20 s loop watchdog. Deferring must not
/// drop a peer: every pending is returned on a later call.
/// Cold sends on send-slow-lossy-link: the reaper retired the attempt at
/// its deadline while the race (started later, when the peer's offer came
/// over a slow signaling path) was still authenticating, or had just won
/// A direct race the peer refused at the handshake (a peer of another link
/// protocol version) leaves the sentence in its pending; the reaper holds it
/// as that peer's refusal, under the name its binding dialed, so `exec` and
/// the other commands addressed to it say why instead of "offline" (the
/// WebRTC end that offered the key exchange sees only a closed channel).
#[tokio::test]
async fn a_refused_direct_handshake_is_held_as_the_peers_refusal() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-old-build";
    expired_direct_pending(&mut conn, pid, soon());
    let line = filament_transport::direct::VERSION_REFUSAL_LINE;
    *conn.direct_pending[pid].refused.lock().unwrap() = Some(line.to_string());
    let _ = conn.expired_direct();
    let held = conn.refused.get(pid).expect("the refusal is held under the name the binding dialed");
    // Said by the name it is held under and both versions (no offer here).
    assert_eq!(held.why, filament_transport::direct::version_refusal_line(pid, None));
    assert!(held.why.contains(&format!("'{pid}'")), "{}", held.why);
    assert!(conn.direct_pending[pid].refused.lock().unwrap().is_none(), "held once, not on every tick");
}

/// with its DirectReady still queued. A running race, or a won one, is
/// owed until the backstop; a lost one falls back at once.
#[tokio::test]
async fn the_reaper_waits_for_a_race_still_owed() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let pid = "sid-slow-path";
    let past = Instant::now() - Duration::from_millis(1);
    expired_direct_pending(&mut conn, pid, past);
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = gate.await;
    });
    conn.direct_pending.get_mut(pid).unwrap().race_task = Some(task);
    assert!(conn.expired_direct().is_empty(), "a running race was retired at the deadline");
    // It won: the task is done, answered stays set, the adoption is queued.
    conn.direct_pending.get_mut(pid).unwrap().answered.store(true, Ordering::Relaxed);
    let _ = release.send(());
    for _ in 0..100 {
        if conn.direct_pending[pid].race_task.as_ref().unwrap().is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(conn.expired_direct().is_empty(), "a won race was retired before its adoption");
    // It lost: answered cleared, the task done, so it falls back now.
    conn.direct_pending.get_mut(pid).unwrap().answered.store(false, Ordering::Relaxed);
    assert_eq!(conn.expired_direct().len(), 1, "a lost race did not fall back");
    // Past the backstop even a running race falls back.
    let stale = Instant::now() - DIRECT_ANSWERED_BACKSTOP - Duration::from_millis(1);
    expired_direct_pending(&mut conn, pid, stale);
    conn.direct_pending.get_mut(pid).unwrap().race_task =
        Some(tokio::spawn(std::future::pending::<()>()));
    assert_eq!(conn.expired_direct().len(), 1, "the backstop did not bound the wait");
}

#[tokio::test]
async fn expired_direct_returns_one_fallback_per_call() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    for pid in ["sid-a", "sid-b", "sid-c"] {
        expired_direct_pending(&mut conn, pid, Instant::now() - Duration::from_millis(1));
    }
    let mut seen = std::collections::HashSet::new();
    for _ in 0..3 {
        let batch = conn.expired_direct();
        assert_eq!(batch.len(), 1, "more than one fallback in a single loop turn");
        seen.insert(batch[0].0.clone());
    }
    assert_eq!(seen.len(), 3, "a peer was dropped instead of deferred: {seen:?}");
    assert!(conn.direct_pending.is_empty(), "deferred fallbacks were not drained");
    assert!(conn.expired_direct().is_empty());
}

/// A LAN reservation has no signaling peer to establish: expiry retires its
/// exact attempt and never returns a pid for a WebRTC fallback. A fleet LAN
/// reservation is still a LAN reservation; an ordinary expired attempt
/// still falls back exactly as before.
#[tokio::test]
async fn expired_lan_reservation_retires_without_webrtc_fallback() {
    let (mut conn, _far, _rx) = test_conn().await;
    let past = Instant::now() - Duration::from_millis(1);
    let lan_pid = "sid-lan-expired-device";
    let lan_attempt = net::AttemptId::next();
    conn.seed_lan(lan_pid, "dev", "secret", false, lan_attempt);
    conn.direct_pending.get_mut(lan_pid).unwrap().deadline = past;
    let fleet_pid = "sid-lan-expired-fleet";
    let fleet_attempt = net::AttemptId::next();
    conn.seed_lan(fleet_pid, "fleet", "fleet-rv", true, fleet_attempt);
    conn.direct_pending.get_mut(fleet_pid).unwrap().deadline = past;
    let normal_pid = "sid-normal-expired";
    expired_direct_pending(&mut conn, normal_pid, past);

    let batch = conn.expired_direct();
    assert!(
        batch.iter().all(|(pid, _, _)| pid != lan_pid && pid != fleet_pid),
        "a LAN reservation was handed to the WebRTC fallback"
    );
    assert_eq!(batch.len(), 1, "the normal pending must still fall back");
    assert_eq!(batch[0].0, normal_pid);
    assert!(!conn.direct_pending.contains_key(lan_pid));
    assert!(!conn.direct_pending.contains_key(fleet_pid));
    assert!(conn.direct.retired_attempts.contains_key(&lan_attempt));
    assert!(conn.direct.retired_attempts.contains_key(&fleet_attempt));
    assert!(!conn.direct_pending.contains_key(normal_pid));
}

/// A fleet one-shot's direct race must outlive the fleet-secret WebRTC link
/// that lands beside it. That WebRTC link exposes no channel binding, so it
/// can never carry the certificate proof the one-shot must present. Reaping
/// the race here retired the only attempt able to prove the dialer, and
/// `adopt_direct` then rejected the valid QUIC connection as `attempt
/// retired` (the one-shot saw `direct connection closed` right after
/// `tunnel up`).
#[tokio::test]
async fn a_fleet_direct_attempt_outlives_its_unbound_webrtc_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-fleet-oneshot";
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    expired_direct_pending(&mut conn, pid, soon());
    let attempt = conn.direct_pending[pid].attempt;

    assert!(conn.expired_direct().is_empty(), "a live link armed a fallback");
    assert!(
        conn.direct_pending.contains_key(pid),
        "the fleet race was reaped by an unproven WebRTC link"
    );
    assert!(
        !conn.direct.retired_attempts.contains_key(&attempt),
        "the direct attempt was retired before its connection could be adopted"
    );

    // The exception is bounded by the attempt's own budget: once it has
    // expired the pending is retired (no fallback is needed, a link exists).
    conn.direct_pending.get_mut(pid).unwrap().deadline =
        Instant::now() - Duration::from_millis(1);
    assert!(conn.expired_direct().is_empty());
    assert!(!conn.direct_pending.contains_key(pid), "an expired fleet pending leaked");
    assert!(
        conn.direct.retired_attempts.contains_key(&attempt),
        "an expired fleet attempt was not retired"
    );
}

/// A fleet-proven WebRTC link must not reap a fleet direct pending either: the
/// peer can adopt that direct attempt while the link is already proven, and
/// `adopt_direct` needs its pending. Before this, the proven link retired the
/// attempt and the peer's valid DirectReady was refused as `attempt retired`.
#[tokio::test]
async fn a_fleet_pending_outlives_a_fleet_proven_webrtc_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-fleet-proven";
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    if let Some(l) = conn.link_mut(pid) {
        l.principal_kind = PrincipalKind::FleetSibling;
        l.identity_binding = BindingStrength::Proven;
        l.identity_device_pub = Some([9u8; 32]);
        l.verified_name = Some("sib".into());
    }
    assert!(conn.link(pid).is_some_and(|l| l.fleet_proven()));
    expired_direct_pending(&mut conn, pid, soon());
    let attempt = conn.direct_pending[pid].attempt;

    assert!(conn.expired_direct().is_empty(), "a live link armed a fallback");
    assert!(
        conn.direct_pending.contains_key(pid),
        "a fleet-proven WebRTC link reaped the fleet direct race"
    );
    assert!(
        !conn.direct.retired_attempts.contains_key(&attempt),
        "the direct attempt was retired before its connection could be adopted"
    );

    // Still bounded by the attempt's own budget.
    conn.direct_pending.get_mut(pid).unwrap().deadline =
        Instant::now() - Duration::from_millis(1);
    assert!(conn.expired_direct().is_empty());
    assert!(!conn.direct_pending.contains_key(pid), "an expired fleet pending leaked");
    assert!(
        conn.direct.retired_attempts.contains_key(&attempt),
        "an expired fleet attempt was not retired"
    );
}

/// The fleet exception must not change the ordinary cleanup: for any other
/// attempt, a link that landed by another route makes the direct race
/// redundant and it is retired exactly as before.
#[tokio::test]
async fn a_normal_direct_attempt_is_still_reaped_by_its_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-normal-linked";
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    expired_direct_pending(&mut conn, pid, soon());
    conn.direct_pending.get_mut(pid).unwrap().fleet = false;
    let attempt = conn.direct_pending[pid].attempt;

    assert!(conn.expired_direct().is_empty());
    assert!(!conn.direct_pending.contains_key(pid), "a redundant direct attempt survived");
    assert!(conn.direct.retired_attempts.contains_key(&attempt));
}

/// The dispatch loop's shape: one reaper call and one awaited establish per
/// iteration, with the watchdog heartbeat stamped at the top. An establish
/// stand-in is awaited for each fallback; with the batch capped, the
/// heartbeat advances between them instead of only after all of them.
/// Before the cap, the first iteration returned every expired attempt, so
/// N establishes ran against ONE heartbeat.
#[tokio::test]
async fn expired_direct_keeps_the_loop_heartbeat_between_fallbacks() {
    const PEERS: usize = 4;
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    for n in 0..PEERS {
        expired_direct_pending(
            &mut conn,
            &format!("sid-{n}"),
            Instant::now() - Duration::from_millis(1),
        );
    }
    let mut beats = 0usize;
    let mut fallbacks = 0usize;
    let mut largest_batch = 0usize;
    // Bounded by PEERS: one fallback per iteration, so the loop above
    // drains every peer in exactly PEERS turns.
    for _ in 0..PEERS {
        beats += 1; // top-of-iteration watchdog tick
        let batch = conn.expired_direct();
        largest_batch = largest_batch.max(batch.len());
        for (_pid, _info, _secret) in batch {
            // Stands in for the awaited WebRTC establish. Its real ceiling
            // is ICE_CONFIG_BUDGET + PEER_BUILD_BUDGET (8 s cold).
            tokio::time::sleep(Duration::from_millis(5)).await;
            fallbacks += 1;
        }
    }
    assert_eq!(largest_batch, 1, "one loop turn drained more than one fallback");
    assert_eq!(fallbacks, PEERS, "a deferred fallback was never established");
    assert_eq!(beats, PEERS, "the loop advanced one heartbeat per fallback");
    assert!(conn.direct_pending.is_empty(), "a deferred fallback was left pending");
}

/// Deferring one per call must not starve a long-expired attempt. The
/// earliest deadline is always the one returned next.
#[tokio::test]
async fn expired_direct_falls_back_earliest_deadline_first() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let now = Instant::now();
    expired_direct_pending(&mut conn, "sid-new", now - Duration::from_secs(1));
    expired_direct_pending(&mut conn, "sid-old", now - Duration::from_secs(3));
    expired_direct_pending(&mut conn, "sid-mid", now - Duration::from_secs(2));
    let order: Vec<String> = std::iter::from_fn(|| conn.expired_direct().pop())
        .map(|(pid, _, _)| pid)
        .collect();
    assert_eq!(
        order,
        vec!["sid-old".to_string(), "sid-mid".to_string(), "sid-new".to_string()]
    );
}

fn build_state(generation: u32) -> BuildState {
    let (_tx, events_rx) = mpsc::unbounded_channel();
    BuildState {
        generation,
        cancel: Arc::new(BuildCancel::new()),
        handle: tokio::spawn(async {}),
        started: Instant::now(),
        signals: std::collections::VecDeque::new(),
        signal_bytes: 0,
        early: std::collections::VecDeque::new(),
        early_bytes: 0,
        events_rx: std::sync::Mutex::new(events_rx),
        binding: None,
        beside_incumbent: false,
    }
}

/// Test build state plus its candidate-local sender, so a test can prove
/// which events reach the installed link and which are discarded.
fn build_state_with_tx(generation: u32) -> (BuildState, mpsc::UnboundedSender<Ev>) {
    let (tx, events_rx) = mpsc::unbounded_channel();
    let mut state = build_state(generation);
    state.events_rx = std::sync::Mutex::new(events_rx);
    (state, tx)
}

fn direct_pending_with(attempt: net::AttemptId, secret: (&str, &str)) -> DirectPending {
    DirectPending {
        offer_nonce: String::new(),
        attempt,
        auth: DirectAuth::device(1, secret.0, secret.1),
        race_task: None,
        secret: (secret.0.into(), secret.1.into()),
        fleet: false,
        lan: false,
        ephemeral: false,
        deadline: Instant::now() + Duration::from_secs(30),
        racing: false,
        endpoint: None,
        punch_sock: None,
        peer_relay: Default::default(),
        relay_only: false,
        my_srflx: None,
        peer_server_public: None,
        server_public_dialed: Arc::new(AtomicBool::new(false)),
        answered: Arc::new(AtomicBool::new(false)),
        refused: Default::default(),
        probe: false,
        cancel: Arc::new(AtomicBool::new(false)),
    }
}

/// Prepare one intent for a test, optionally recording its binding first.
fn prepared_plan(conn: &mut Conn, pid: &str, binding: Option<(&str, &str)>) -> BuildPlan {
    if let Some((name, secret)) = binding {
        conn.note_binding(pid, (name.to_string(), secret.to_string()));
    }
    conn.prepare_build(
        json!({ "id": pid, "name": "peer", "uid": "uid-peer" }),
        None,
        std::panic::Location::caller(),
        Replace::StuckAttempt,
    )
    .expect("prepare")
    .expect("a plan")
}

/// Candidate events never travel on the main queue, so an old link's
/// Control/PcState cannot be replayed onto a replacement. The dedicated
/// channel is the provenance.
#[tokio::test]
async fn candidate_events_are_candidate_local() {
    let (mut conn, _far, mut _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-building";
    let old = Rec::new("old", &log);
    let mut link = relay_link(pid, "peer", "peer", old.clone());
    link.transport = Some(old.clone());
    conn.links.insert(pid.to_string(), link);
    let (state, candidate_tx) = build_state_with_tx(7);
    conn.builds.builds.insert(pid.to_string(), state);
    // A loop-authored event passes straight through the main queue.
    let old_event = Ev::LocalControl(pid.to_string(), json!({ "type": "ping" }));
    assert!(conn.stage_event(old_event).is_some());
    // Only events sent on the build's own channel are buffered.
    let candidate = Rec::new("candidate", &log);
    candidate_tx
        .send(Ev::ChannelReady(pid.to_string(), candidate))
        .unwrap();
    conn.pump_builds();
    assert_eq!(conn.builds.builds[pid].early.len(), 1);
}

/// An installed WebRTC link's events wake the loop: the first event queues
/// one `BuildWake` on the main queue, further events before the next drain
/// queue none, and `pump_builds` forwards them in order and re-arms the
/// wake. Before this, nothing woke the loop and the events waited for an
/// unrelated one (promote-mbb M1/M3: 2.41 or 3.61 s instead of ~0.1 s).
#[tokio::test]
async fn an_installed_links_events_wake_the_loop_once_per_drain() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-wake";
    let t = Rec::new("webrtc", &log);
    let link = relay_link(pid, "peer", "peer", t);
    let generation = link.generation;
    conn.links.insert(pid.to_string(), link);
    let (candidate_tx, candidate_rx) = mpsc::unbounded_channel();
    conn.sources.link_events.insert(
        pid.to_string(),
        LinkEvents {
            generation,
            rx: std::sync::Mutex::new(candidate_rx),
            departure_ready: None,
            departure_pending: None,
        },
    );
    let sink = net::EvSink::waking(candidate_tx, conn.tx.clone(), conn.builds.candidate_wake.clone());
    let wakes = |rx: &mut mpsc::UnboundedReceiver<Ev>| {
        let mut n = 0;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, Ev::BuildWake) {
                n += 1;
            }
        }
        n
    };
    let _ = wakes(&mut rx);

    for i in 0..50 {
        sink.send(Ev::Control(pid.to_string(), json!({ "type": "data", "i": i })))
            .unwrap();
    }
    assert_eq!(wakes(&mut rx), 1, "a burst must wake the loop exactly once");

    conn.pump_builds();
    let mut seen = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let Ev::Control(from, v) = ev {
            assert_eq!(from, pid);
            seen.push(v["i"].as_i64().unwrap());
        }
    }
    assert_eq!(seen, (0..50).collect::<Vec<i64>>(), "forwarded in order, none lost");

    sink.send(Ev::Control(pid.to_string(), json!({ "type": "data", "i": 50 })))
        .unwrap();
    assert_eq!(wakes(&mut rx), 1, "the drain must re-arm the wake");
}

/// The departure path drains the link's queue directly. With no forwarder
/// between the peer and that queue, an event the peer sent before departure
/// is already in it, so the drain sees it; and once the queue is gone a
/// late send fails and wakes nothing.
#[tokio::test]
async fn a_sent_event_is_in_the_queue_at_departure_and_a_dropped_queue_wakes_nothing() {
    let (conn, _far, mut rx) = test_conn().await;
    let (candidate_tx, mut candidate_rx) = mpsc::unbounded_channel();
    let sink = net::EvSink::waking(candidate_tx, conn.tx.clone(), conn.builds.candidate_wake.clone());
    sink.send(Ev::Control("p".into(), json!({ "type": "l2-close", "sid": 1 })))
        .unwrap();
    // No await between the send and the drain: nothing else had to run.
    match candidate_rx.try_recv() {
        Ok(Ev::Control(_, v)) => assert_eq!(v["type"], "l2-close"),
        _ => panic!("the final control was not in the link's queue"),
    }
    while rx.try_recv().is_ok() {}
    conn.builds.candidate_wake.store(false, Ordering::SeqCst);
    drop(candidate_rx);
    assert!(
        sink.send(Ev::Control("p".into(), json!({ "type": "late" }))).is_err(),
        "a dropped link's queue must refuse the event"
    );
    assert!(
        !std::iter::from_fn(|| rx.try_recv().ok()).any(|ev| matches!(ev, Ev::BuildWake)),
        "a dropped link's event woke the loop"
    );
}

/// Signaling can arrive before installation; the envelope names the peer in
/// `from`, which is what a candidate build must be matched on.
#[tokio::test]
async fn candidate_signals_are_staged_by_from_and_bounded_on_cancel() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-signal";
    conn.builds.builds.insert(pid.to_string(), build_state(3));
    assert!(conn.stage_signal(&json!({ "from": pid, "data": { "type": "description" } })));
    assert!(!conn.stage_signal(&json!({ "from": "someone-else", "data": {} })));
    conn.cancel_build(pid);
    assert!(!conn.builds.builds.contains_key(pid));
    assert!(conn.builds.pending_bindings.is_empty());
}

/// The shipping path, not the inline test convenience: establish spawns a
/// task and the completion pump installs the link. This test sets the
/// test-only inline flag off on its own current thread.
#[tokio::test(flavor = "current_thread")]
async fn shipping_path_spawns_and_pumps_a_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-shipping";
    test_inline::set(false);
    let result = conn
        .establish_as(
            json!({ "id": pid, "name": "peer", "uid": "uid-shipping" }),
            Some(true),
        )
        .await;
    if result.is_err() {
        test_inline::set(true);
        panic!("shipping establish failed: {result:?}");
    }
    for _ in 0..100 {
        conn.pump_builds();
        if conn.links.contains_key(pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    test_inline::set(true);
    assert!(
        conn.links.contains_key(pid),
        "the shipping task path never installed its link"
    );
    assert!(conn.builds.builds.is_empty());
}

/// A present peer is being connected from adoption on, before its build
/// installs a link: the fleet presence evidence is kept through exactly
/// that window (recv dispatch), and lost once nothing connects to it.
#[tokio::test(flavor = "current_thread")]
async fn a_peer_with_an_uninstalled_build_is_connecting() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-building";
    assert!(!conn.connecting_or_linked(pid));
    conn.builds.builds.insert(pid.to_string(), build_state(1));
    assert!(!conn.links.contains_key(pid), "premise: no link while it builds");
    assert!(conn.connecting_or_linked(pid));
    conn.cancel_build(pid);
    assert!(!conn.connecting_or_linked(pid));
}

/// The production retry ladder: every stuck rebuild goes through the
/// off-loop build and `install_built`. Before the fix the install reset
/// `attempts` to 0 (the stamp `on_retry_due` put on the old link died with
/// it), so a dead peer was re-dialled at "retrying (2/5)" forever and
/// every digest clock restarted. The ladder must exhaust and drop the link.
#[tokio::test(flavor = "current_thread")]
async fn shipping_stuck_rebuilds_keep_the_episode_and_exhaust() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-departed";
    conn.establish_as(
        json!({ "id": pid, "name": "ci-worker", "uid": "uid-departed" }),
        Some(true),
    )
    .await
    .expect("a WebRTC link that will never connect");
    conn.digest.room_digest_absent.insert(pid.to_string(), 1);
    let deferred_at = Instant::now();
    conn.digest.digest_deferred.insert(pid.to_string(), deferred_at);
    let mut rebuilds = 0u32;
    loop {
        let Some(g) = conn.links.get(pid).map(|l| l.generation) else {
            break;
        };
        assert!(
            rebuilds < MAX_ATTEMPTS + 1,
            "the ladder never exhausted ({rebuilds} rebuilds)"
        );
        // A peer that keeps negotiating: each rung has an offer to answer.
        conn.stage_signal(&sdp_from(pid));
        conn.on_stuck(pid, g, "stuck").await.unwrap();
        if !conn.links.contains_key(pid) {
            break;
        }
        test_inline::set(false);
        let due = conn.on_retry_due(pid, g).await;
        test_inline::set(true);
        due.unwrap();
        for _ in 0..200 {
            conn.pump_builds();
            if conn.links.get(pid).is_some_and(|l| l.generation != g) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let l = conn.links.get(pid).expect("the rebuild installed");
        assert_ne!(l.generation, g, "the off-loop rebuild never installed");
        rebuilds += 1;
        assert_eq!(l.attempts, rebuilds, "the install lost the ladder count");
        assert_eq!(conn.digest.room_digest_absent.get(pid), Some(&1));
        assert_eq!(conn.digest.digest_deferred.get(pid), Some(&deferred_at));
    }
    assert!(!conn.links.contains_key(pid), "the dead peer is still linked");
    assert_eq!(rebuilds, MAX_ATTEMPTS - 1);
}

/// A WebRTC SDP signal from `pid`, as the server stamps it.
fn sdp_from(pid: &str) -> Value {
    json!({ "from": pid, "data": { "type": "candidate", "candidate": "" } })
}

/// Build an answering (polite) WebRTC link to `pid` that will never connect.
async fn answering_link(conn: &mut Conn, pid: &str) -> u32 {
    conn.establish_as(
        json!({ "id": pid, "name": "user@x", "uid": format!("uid-{pid}") }),
        Some(true),
    )
    .await
    .expect("a WebRTC link that will never connect");
    conn.links[pid].generation
}

/// Rebuild the stuck attempt `g` the way the ladder does and return the new
/// generation.
async fn rebuild_rung(conn: &mut Conn, pid: &str, g: u32) -> u32 {
    test_inline::set(false);
    let due = conn.on_retry_due(pid, g).await;
    test_inline::set(true);
    due.unwrap();
    for _ in 0..200 {
        conn.pump_builds();
        if conn.links.get(pid).is_some_and(|l| l.generation != g) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let l = conn.links.get(pid).expect("the rebuild installed");
    assert_ne!(l.generation, g, "the off-loop rebuild never installed");
    l.generation
}

/// Mode A: signaling reported the sid gone while its attempt was stuck.
/// The ladder ends at that verdict (link dropped, sid retired) instead of
/// rebuilding toward a peer that left. Before the fix it rebuilt the
/// departed sid every 15-20 s until the five attempts ran out.
#[tokio::test(flavor = "current_thread")]
async fn a_departed_sid_is_not_rebuilt_by_the_stuck_ladder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-left";
    let g = answering_link(&mut conn, pid).await;
    // It was negotiating, so only the departure can end the ladder here.
    conn.stage_signal(&sdp_from(pid));
    conn.on_known_peer_left(&json!({ "id": pid, "channel": "ch-x" }));
    assert!(conn.builds.departed.contains(pid), "the departure was not noted");
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(!conn.links.contains_key(pid), "the departed sid's link was kept");
    assert!(
        !conn.builds.stuck_retry.contains_key(pid),
        "a rebuild was scheduled for a sid that left"
    );
    assert!(conn.sid_retired(pid), "the departed sid was not retired");
    assert!(!conn.builds.departed.contains(pid));
}

/// Mode A, the common timing: the sid leaves during the backoff. The due
/// retry ends the ladder instead of rebuilding.
#[tokio::test(flavor = "current_thread")]
async fn a_sid_that_leaves_during_the_backoff_is_not_rebuilt() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-left-later";
    let g = answering_link(&mut conn, pid).await;
    conn.stage_signal(&sdp_from(pid));
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(conn.builds.stuck_retry.contains_key(pid), "premise: a retry is scheduled");
    // A digest that no longer lists it, twice, is the other departure path.
    conn.roster.insert(pid.to_string(), json!({ "id": pid, "name": "user@x", "channel": "ch-x" }));
    let none = HashSet::new();
    conn.prune_roster_absent(&none, &none);
    conn.prune_roster_absent(&none, &none);
    assert!(conn.builds.departed.contains(pid), "the digest departure was not noted");
    conn.on_retry_due(pid, g).await.unwrap();
    assert!(!conn.links.contains_key(pid), "the departed sid was rebuilt");
    assert!(!conn.builds.builds.contains_key(pid), "a rebuild is in flight for it");
    assert!(conn.sid_retired(pid));
}

/// The device restarted: a newer sid of the same device is up, so the ladder
/// toward its older sid ends at the due retry instead of building another
/// peer connection (ICE host and STUN sockets) toward a process that is gone.
/// Supersession by the device is the signal, not a timer.
#[tokio::test(flavor = "current_thread")]
async fn a_newer_sid_of_the_same_device_ends_the_ladder_toward_its_older_sid() {
    let (mut conn, _far, _rx) = test_conn().await;
    let old = "sid-before-restart";
    let g = answering_link(&mut conn, old).await;
    let uid = conn.links[old].uid.clone().expect("the stuck link carries its device's uid");
    conn.stage_signal(&sdp_from(old));
    conn.on_stuck(old, g, "connection lost").await.unwrap();
    assert!(conn.builds.stuck_retry.contains_key(old), "premise: a retry is scheduled");
    // The same device, after its restart, on a new sid whose link is up.
    let t: Arc<dyn Transport> = FakeQuic::relay(0, 0);
    conn.links.insert("sid-after-restart".into(), linked_direct("sid-after-restart", "x", &uid, t));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(matches!(
        conn.link_liveness("sid-after-restart"),
        crate::link_manager::liveness::Liveness::Up { .. }
    ));
    conn.on_retry_due(old, g).await.unwrap();
    assert!(!conn.links.contains_key(old), "the older sid's link was rebuilt");
    assert!(!conn.builds.builds.contains_key(old), "a rebuild is in flight toward the older sid");
    assert!(!conn.builds.stuck_retry.contains_key(old), "the ladder is still scheduled");
    assert!(conn.links.contains_key("sid-after-restart"), "the newer sid's link was touched");
}

/// A different device's live link does not end it: the ladder climbs.
#[tokio::test(flavor = "current_thread")]
async fn another_devices_live_link_does_not_end_the_ladder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-stuck";
    let g = answering_link(&mut conn, pid).await;
    conn.stage_signal(&sdp_from(pid));
    conn.on_stuck(pid, g, "connection lost").await.unwrap();
    let t: Arc<dyn Transport> = FakeQuic::relay(0, 0);
    conn.links.insert("sid-other".into(), linked_direct("sid-other", "x", "uid-another-device", t));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    test_inline::set(false);
    conn.on_retry_due(pid, g).await.unwrap();
    test_inline::set(true);
    assert!(
        conn.links.contains_key(pid) || conn.builds.builds.contains_key(pid),
        "a stuck link was dropped because an unrelated device is up"
    );
}

/// Mode A is lifted by the sid itself: a signal from it means it is there,
/// and the ladder climbs as before.
#[tokio::test(flavor = "current_thread")]
async fn contact_from_a_departed_sid_lets_its_ladder_climb() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-back";
    let g = answering_link(&mut conn, pid).await;
    conn.on_known_peer_left(&json!({ "id": pid, "channel": "ch-x" }));
    conn.note_sid_contact(pid);
    conn.stage_signal(&sdp_from(pid));
    assert!(!conn.builds.departed.contains(pid));
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(conn.links.contains_key(pid), "a present sid's link was dropped");
    assert!(conn.builds.stuck_retry.contains_key(pid), "the ladder did not climb");
}

/// Mode B: an answering link whose peer never sent SDP. A rebuild is only
/// another responder waiting for the same missing offer. The first verdict
/// still rebuilds (the offering end's own first rebuild may yet offer); the
/// second in a row ends the ladder instead of three more rebuilds.
#[tokio::test(flavor = "current_thread")]
async fn an_answering_link_that_heard_no_offer_in_two_verdicts_is_not_rebuilt() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-silent";
    let g = answering_link(&mut conn, pid).await;
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(
        conn.builds.stuck_retry.contains_key(pid),
        "the first verdict with no offer already stopped the ladder"
    );
    let g2 = rebuild_rung(&mut conn, pid, g).await;
    let was_active = conn.on_stuck(pid, g2, "stuck while connecting").await.unwrap();
    assert!(!was_active);
    assert!(!conn.links.contains_key(pid), "the unanswered link was kept");
    assert!(
        !conn.builds.stuck_retry.contains_key(pid),
        "an answering link with no offer to answer was scheduled for a rebuild"
    );
    // Retired as an exhausted ladder is: a roster re-push does not restart
    // it, but the sid signalling us does (#892).
    assert!(conn.sid_retired(pid));
    conn.note_sid_contact(pid);
    assert!(!conn.sid_retired(pid));
}

/// The no-offer stop counts verdicts in a row: an offer resets it, and
/// only two later verdicts with nothing heard end the ladder.
#[tokio::test(flavor = "current_thread")]
async fn an_offer_resets_the_no_offer_count() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-quieted";
    let g = answering_link(&mut conn, pid).await;
    conn.stage_signal(&sdp_from(pid));
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(conn.builds.stuck_retry.contains_key(pid), "an offered rung did not climb");
    assert!(!conn.builds.sdp_heard.contains(pid), "the verdict kept the old offer");
    let g2 = rebuild_rung(&mut conn, pid, g).await;
    conn.on_stuck(pid, g2, "stuck while connecting").await.unwrap();
    assert!(conn.builds.stuck_retry.contains_key(pid), "one quiet verdict stopped it");
    let g3 = rebuild_rung(&mut conn, pid, g2).await;
    conn.stage_signal(&sdp_from(pid));
    conn.on_stuck(pid, g3, "stuck while connecting").await.unwrap();
    assert!(conn.builds.stuck_retry.contains_key(pid), "an offer did not reset the count");
    let g4 = rebuild_rung(&mut conn, pid, g3).await;
    conn.on_stuck(pid, g4, "stuck while connecting").await.unwrap();
    assert!(
        conn.links.contains_key(pid),
        "one quiet verdict after an offer stopped it"
    );
}

/// Mode B with the peer's own dial in hand: it sent a direct transport-offer
/// (buffered, no pending to take it) instead of SDP. The verdict answers
/// that offer with a direct attempt. The offer is kept exactly as staged
/// (its tags still guard every later replay), the target slot is carried
/// to whichever link the dial yields, and the detour is a rung: the next
/// link for the sid continues the ladder's count.
#[tokio::test(flavor = "current_thread")]
async fn an_answering_link_with_a_buffered_direct_offer_dials_direct() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("mac".into(), "ab".repeat(32))],
        ..TestHost::default()
    })).await;
    conn.direct_ok = true;
    let pid = "sid-direct-dialer";
    let g = answering_link(&mut conn, pid).await;
    let secret = "ab".repeat(32);
    conn.links.get_mut(pid).unwrap().expected_secret = Some(("mac".into(), secret));
    conn.active = Some(pid.to_string());
    conn.buffer_offer(pid, (vec!["10.0.0.2:4433".to_string()], None, None, None));
    let staged_intent = conn.direct.buffered_offers[pid].intent;
    assert!(conn.direct.buffered_offers[pid].linked, "premise: staged under the link");
    let exhausted = conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(!exhausted, "a detour reported the target as lost");
    assert!(conn.direct_pending.contains_key(pid), "no direct attempt took the offer");
    // Gathering reports through `pump_builds`, which replays the offer into
    // the pending; until then it must still be buffered, as staged.
    let kept = conn.direct.buffered_offers.get(pid).expect("the peer's offer was lost");
    assert_eq!(kept.offer.0, vec!["10.0.0.2:4433".to_string()]);
    assert!(kept.linked, "the offer was re-tagged as never linked");
    assert_eq!(kept.intent, staged_intent, "the offer's intent was re-tagged");
    assert!(conn.builds.pending_active.contains(pid), "the send's target was dropped");
    assert_eq!(conn.builds.detour_attempts.get(pid), Some(&1));
    assert!(!conn.builds.stuck_retry.contains_key(pid), "WebRTC was rebuilt as well");
    assert!(!conn.sid_retired(pid), "a sid that is dialling us was retired");
    // The direct attempt does not hold; the WebRTC link built after it is the
    // ladder's next rung, not a fresh ladder.
    conn.direct_pending.remove(pid);
    answering_link(&mut conn, pid).await;
    assert_eq!(conn.links[pid].attempts, 1, "the detour did not count as a rung");
    assert!(!conn.builds.detour_attempts.contains_key(pid));
}

/// A departure noted for a sid is stale once the sid sends SDP or its link
/// connects: the ladder must not retire a sid that is plainly there.
#[tokio::test(flavor = "current_thread")]
async fn sdp_or_a_connect_clears_a_departure() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-still-here";
    answering_link(&mut conn, pid).await;
    conn.on_known_peer_left(&json!({ "id": pid, "channel": "ch-x" }));
    assert!(conn.builds.departed.contains(pid));
    conn.stage_signal(&sdp_from(pid));
    assert!(!conn.builds.departed.contains(pid), "SDP from the sid left it departed");
    conn.on_known_peer_left(&json!({ "id": pid, "channel": "ch-x" }));
    assert!(conn.builds.departed.contains(pid));
    conn.on_pc_state(pid, "connected").await;
    assert!(!conn.builds.departed.contains(pid), "a connected link left it departed");
}

/// A stop for a departure or a missing offer says nothing about the path,
/// so it keeps the sid's #892 retirement level; running out of rungs still
/// raises it.
#[tokio::test(flavor = "current_thread")]
async fn only_an_exhausted_ladder_raises_the_retirement_level() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-level";
    let g = answering_link(&mut conn, pid).await;
    conn.digest.retired_at.insert(pid.to_string(), (Instant::now(), 2));
    conn.stage_signal(&sdp_from(pid));
    // The digest departure: `known-peer-left` clears the level itself (the
    // sid is gone for good), which would hide what the stop does with it.
    conn.roster.insert(pid.to_string(), json!({ "id": pid, "name": "user@x", "channel": "ch-x" }));
    let none = HashSet::new();
    conn.prune_roster_absent(&none, &none);
    conn.prune_roster_absent(&none, &none);
    assert!(conn.builds.departed.contains(pid), "premise: the digest departure was noted");
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(!conn.links.contains_key(pid), "premise: the departed stop ran");
    assert_eq!(conn.digest.retired_at[pid].1, 2, "a departed stop raised the level");
    let other = "sid-level-exhausted";
    let g2 = answering_link(&mut conn, other).await;
    conn.digest.retired_at.insert(other.to_string(), (Instant::now(), 2));
    conn.links.get_mut(other).unwrap().attempts = MAX_ATTEMPTS - 1;
    conn.stage_signal(&sdp_from(other));
    conn.on_stuck(other, g2, "stuck while connecting").await.unwrap();
    assert!(!conn.links.contains_key(other), "premise: the ladder ran out");
    assert_eq!(conn.digest.retired_at[other].1, 3, "exhaustion did not raise the level");
}

/// A direct attempt pending beside a stuck WebRTC link (a sibling's
/// re-dial re-arms one every few seconds) must not decline the ladder's
/// rebuild. Before the fix `prepare_build` refused it, the stuck link kept
/// its spent watchdog, and the ladder stopped until the direct budget ran
/// out; where direct never works the link never came up.
#[tokio::test(flavor = "current_thread")]
async fn a_pending_direct_attempt_does_not_wedge_the_stuck_ladder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-direct-beside";
    let g = answering_link(&mut conn, pid).await;
    conn.stage_signal(&sdp_from(pid));
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(conn.builds.stuck_retry.contains_key(pid), "premise: a rebuild is due");
    // During the backoff, the peer's transport-offer armed a direct attempt.
    conn.direct_pending
        .insert(pid.to_string(), direct_pending_with(net::AttemptId::next(), ("nodeb", "00")));
    let g2 = rebuild_rung(&mut conn, pid, g).await;
    assert!(g2 > g, "the rebuild was declined beside the pending direct attempt");
    assert_eq!(conn.links[pid].attempts, 1, "the rebuild lost the ladder count");
    assert!(conn.direct_pending.contains_key(pid), "the direct attempt was disturbed");
}

/// A first establish still yields to a pending direct attempt: the attempt
/// owns the peer and builds WebRTC itself when it runs out.
#[tokio::test(flavor = "current_thread")]
async fn a_first_establish_still_yields_to_a_pending_direct_attempt() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-direct-owner";
    conn.direct_pending
        .insert(pid.to_string(), direct_pending_with(net::AttemptId::next(), ("nodeb", "00")));
    conn.establish_as(
        json!({ "id": pid, "name": "user@x", "uid": format!("uid-{pid}") }),
        Some(true),
    )
    .await
    .unwrap();
    assert!(!conn.links.contains_key(pid), "a first establish raced the direct attempt");
}

/// The ladder's marks end with the link that earned them, so a later link
/// for the same sid starts its own ladder: no inherited no-offer count, no
/// higher start rung. A direct detour still pending keeps its rung.
#[tokio::test(flavor = "current_thread")]
async fn ladder_marks_end_with_their_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-marks";
    answering_link(&mut conn, pid).await;
    conn.builds.no_offer_once.insert(pid.to_string());
    conn.builds.detour_attempts.insert(pid.to_string(), 3);
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(!conn.builds.no_offer_once.contains(pid), "the no-offer count outlived its link");
    assert!(!conn.builds.detour_attempts.contains_key(pid), "the start rung outlived its link");
    answering_link(&mut conn, pid).await;
    assert_eq!(conn.links[pid].attempts, 0, "a new link inherited a higher start rung");

    // A detour in flight: its rung waits for the link the attempt yields.
    conn.builds.detour_attempts.insert(pid.to_string(), 2);
    conn.direct_pending
        .insert(pid.to_string(), direct_pending_with(net::AttemptId::next(), ("nodeb", "00")));
    conn.drop_link(pid, DropReason::VerdictDown);
    assert_eq!(conn.builds.detour_attempts.get(pid), Some(&2), "a pending detour lost its rung");
}

/// Contact from a sid mid-ladder (a dialer re-sends transport-offers every
/// few seconds) keeps the ladder's counts; contact that lifts a retirement
/// starts a fresh ladder and clears them.
#[tokio::test(flavor = "current_thread")]
async fn only_contact_that_lifts_a_retirement_resets_the_ladder_marks() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-contact";
    conn.builds.no_offer_once.insert(pid.to_string());
    conn.builds.detour_attempts.insert(pid.to_string(), 2);
    conn.note_sid_contact(pid);
    assert!(conn.builds.no_offer_once.contains(pid), "mid-ladder contact reset the count");
    assert_eq!(conn.builds.detour_attempts.get(pid), Some(&2));
    conn.retire_sid(pid, false);
    conn.note_sid_contact(pid);
    assert!(!conn.builds.no_offer_once.contains(pid), "a lifted retirement kept the count");
    assert!(!conn.builds.detour_attempts.contains_key(pid));
}

/// The offering (impolite) end is unaffected: its rebuild sends a new offer
/// itself, so it climbs without having heard anything.
#[tokio::test(flavor = "current_thread")]
async fn an_offering_link_climbs_without_hearing_an_offer() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-we-offer";
    conn.establish_as(
        json!({ "id": pid, "name": "user@x", "uid": "uid-we-offer" }),
        Some(false),
    )
    .await
    .expect("an offering WebRTC link");
    let g = conn.links[pid].generation;
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(conn.links.contains_key(pid), "the offering link was dropped");
    assert!(conn.builds.stuck_retry.contains_key(pid), "the offering link did not climb");
}

/// At the link cap a new contact (an enrolling device) displaces a link
/// the retry ladder keeps failing on, never a link that has not failed.
#[tokio::test]
async fn link_cap_admits_a_new_contact_over_a_retrying_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    for i in 0..MAX_LINKS {
        conn.establish_as(
            json!({ "id": format!("sid-{i}"), "name": format!("p{i}"), "uid": format!("uid-{i}") }),
            Some(true),
        )
        .await
        .unwrap();
    }
    assert_eq!(conn.links.len(), MAX_LINKS);
    let newcomer = json!({ "id": "sid-new", "name": "enrollee", "uid": "uid-new" });
    conn.maybe_adopt(&newcomer, false).await.unwrap();
    assert!(
        !conn.links.contains_key("sid-new"),
        "a link that never failed was evicted"
    );
    conn.links.get_mut("sid-3").unwrap().attempts = 2;
    conn.maybe_adopt(&newcomer, false).await.unwrap();
    assert!(conn.links.contains_key("sid-new"), "the new contact was starved");
    assert!(!conn.links.contains_key("sid-3"), "the retrying link was kept");
    assert_eq!(conn.links.len(), MAX_LINKS);
    // Evicting gives up on the sid as an exhausted ladder does: neither
    // digest adoption nor warm-hold restarts it at attempt 0.
    assert!(conn.digest.suppressed_digest_adoptions.contains("sid-3"));
}

/// Room adoption chooses its target after spawning the build. Installing
/// that candidate must not erase the newer choice, or ChannelReady becomes
/// a responder-only event and no file is ever offered.
#[tokio::test(flavor = "current_thread")]
async fn room_target_selected_during_build_survives_installation() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-room-target";
    test_inline::set(false);
    let result = conn
        .maybe_adopt(
            &json!({ "id": pid, "name": "receiver", "uid": "cli-r-room-target" }),
            true,
        )
        .await;
    // Restore the convenience path even if the assertion below fails.
    test_inline::set(true);
    assert!(result.expect("room adoption"));
    assert!(conn.is_active(pid), "adoption never selected the room target");
    assert!(
        !conn.links.contains_key(pid),
        "the build was not asynchronous"
    );
    for _ in 0..100 {
        conn.pump_builds();
        if conn.links.contains_key(pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        conn.links.contains_key(pid),
        "the room candidate was not installed"
    );
    assert!(
        conn.is_active(pid),
        "installing the room candidate erased its target slot"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn installing_a_room_responder_preserves_another_target() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-room-responder";
    conn.active = Some("selected-target".to_string());
    test_inline::set(false);
    let result = conn
        .maybe_adopt(
            &json!({ "id": pid, "name": "bystander", "uid": "cli-r-bystander" }),
            false,
        )
        .await;
    test_inline::set(true);
    assert!(!result.expect("room responder adoption"));
    for _ in 0..100 {
        conn.pump_builds();
        if conn.links.contains_key(pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        conn.links.contains_key(pid),
        "the responder candidate was not installed"
    );
    assert!(
        conn.is_active("selected-target"),
        "a responder stole another target's slot"
    );
}

/// A failed build reports its cause, releases the slot and is retried with
/// a bounded backoff instead of looking like a successful spawn.
#[tokio::test]
async fn a_failed_build_is_retried_with_backoff() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-fail";
    let plan = conn
        .prepare_build(
            json!({ "id": pid, "name": "peer", "uid": "uid-peer" }),
            None,
            std::panic::Location::caller(),
            Replace::NeverLive,
        )
        .expect("prepare")
        .expect("plan");
    let generation = plan.generation;
    conn.builds.builds.insert(pid.to_string(), build_state(generation));
    conn.builds.build_tx
        .send(BuildDone::Failed { plan, reason: "test cause".into() })
        .unwrap();
    conn.pump_builds();
    assert!(!conn.builds.builds.contains_key(pid), "the failed build kept its slot");
    let (retry, due) = conn.builds.build_deferred.get(pid).expect("retry intent");
    assert_eq!(retry.attempt, 1);
    assert!(*due > Instant::now(), "the retry is not delayed");
}

/// The retry ladder stops after three failed builds; a failed attempt is
/// never an unbounded loop.
#[tokio::test]
async fn failed_builds_exhaust_after_three_attempts() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-exhaust";
    let mut plan = conn
        .prepare_build(
            json!({ "id": pid, "name": "peer", "uid": "uid-peer" }),
            None,
            std::panic::Location::caller(),
            Replace::NeverLive,
        )
        .expect("prepare")
        .expect("plan");
    for attempt in 0..3 {
        let generation = plan.generation;
        conn.builds.builds.insert(pid.to_string(), build_state(generation));
        conn.builds.build_tx
            .send(BuildDone::Failed {
                plan: plan.clone(),
                reason: "test cause".into(),
            })
            .unwrap();
        conn.pump_builds();
        if attempt < 2 {
            let (next, _due) = conn.builds.build_deferred.remove(pid).expect("retry intent");
            assert_eq!(next.attempt, attempt + 1);
            plan = next;
        }
    }
    assert!(!conn.builds.build_deferred.contains_key(pid), "a failed build retried forever");
    assert!(!conn.builds.builds.contains_key(pid));
}

/// Relay escalation must carry the old link's pair binding into the build
/// before the replacement drop clears it.
#[tokio::test]
async fn relay_escalation_keeps_the_pair_binding() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-relay";
    let mut link = relay_link(pid, "peer", "peer", Rec::new("relay", &log));
    link.expected_secret = Some(("peer".into(), "secret".into()));
    // The link was built from presence, which named the peer's uid.
    link.info["uid"] = json!("uid-peer");
    conn.links.insert(pid.to_string(), link);
    conn.escalate_to_relay(pid).await;
    assert_eq!(
        conn.links.get(pid).and_then(|l| l.expected_secret.clone()),
        Some(("peer".to_string(), "secret".to_string())),
        "relay rebuild lost the target binding"
    );
}

/// A direct link whose data path is frozen but whose heartbeat still answers
/// is not retired by the stall ladder (the verdict gate refuses
/// `StallTeardown` against Up). The relay escalation must then build its
/// relay beside it: `relay_committed` plus the surviving incumbent used to
/// make `prepare_build` return no plan, so the relay was never built and the
/// transfer sat on the black-holed direct path (CI relay upgrade gate, RUN F).
#[tokio::test(flavor = "current_thread")]
async fn relay_escalation_builds_beside_a_frozen_heartbeat_live_direct_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-escalate-frozen";
    let frozen = FakeQuic::with(25_000, None, true, false, false);
    let mut incumbent = direct_link(pid, "peer", "peer", frozen);
    incumbent.generation = 7;
    // The link was built from presence, which named the peer's uid.
    incumbent.info["uid"] = json!("uid-peer");
    conn.links.insert(pid.into(), incumbent);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(
            conn.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Up { .. }
        ),
        "premise: the frozen incumbent's verdict is Up"
    );
    assert!(!conn.link_flowing(pid), "premise: the incumbent's data is not flowing");
    test_inline::set(false);
    conn.escalate_to_relay(pid).await;
    test_inline::set(true);
    assert!(conn.links.contains_key(pid), "the gate must keep a heartbeat-live incumbent");
    assert!(
        conn.builds.builds.contains_key(pid) || conn.builds.build_deferred.contains_key(pid),
        "no relay build was started beside the frozen direct link"
    );
}

/// Peer-left cancels a candidate that has no installed link, matching the
/// live forget/revoke sweep.
#[tokio::test]
async fn peer_left_cancels_a_build_only_peer() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-left";
    conn.builds.builds.insert(pid.to_string(), build_state(4));
    conn.on_peer_left(&json!({ "id": pid }));
    assert!(!conn.builds.builds.contains_key(pid));
}

/// A terminal failure must not tear down a newer successful direct link.
#[tokio::test]
async fn a_terminal_failure_keeps_a_newer_direct_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-fail-race";
    let mut plan = conn
        .prepare_build(
            json!({ "id": pid, "name": "peer", "uid": "uid-peer" }),
            None,
            std::panic::Location::caller(),
            Replace::NeverLive,
        )
        .expect("prepare")
        .expect("plan");
    plan.attempt = 2;
    plan.prior_generation = Some(7);
    let generation = plan.generation;
    let direct: Arc<dyn Transport> = Rec::new("direct", &log);
    let mut link = direct_link(pid, "peer", "peer", direct.clone());
    link.generation = 99;
    link.transport = Some(direct.clone());
    conn.links.insert(pid.to_string(), link);
    conn.builds.builds.insert(pid.to_string(), build_state(generation));
    conn.builds.build_tx
        .send(BuildDone::Failed { plan, reason: "terminal".into() })
        .unwrap();
    conn.pump_builds();
    assert!(
        conn.links[pid]
            .transport
            .as_ref()
            .is_some_and(|t| Arc::ptr_eq(t, &direct)),
        "a failed old intent dropped the newer direct link"
    );
}

/// Shutdown is an invalidation for every held candidate, not just live links.
#[tokio::test]
async fn shutdown_cancels_every_pending_build() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.builds.builds.insert("sid-a".into(), build_state(1));
    conn.builds.builds.insert("sid-b".into(), build_state(2));
    conn.note_binding("sid-a", ("a".into(), "1".into()));
    conn.note_active("sid-b");
    conn.cancel_builds();
    assert!(conn.builds.builds.is_empty());
    assert!(conn.builds.pending_bindings.is_empty());
    assert!(conn.builds.pending_active.is_empty());
}

/// A drop invalidates a candidate building for the same peer. This covers
/// forget/revoke/peer-left paths that call drop_link while a build is held.
#[tokio::test]
async fn dropping_a_link_cancels_a_pending_candidate() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-drop";
    conn.builds.builds.insert(pid.to_string(), build_state(11));
    conn.note_binding(pid, ("peer".into(), "secret".into()));
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(!conn.builds.builds.contains_key(pid), "a dropped peer kept its build");
    assert!(!conn.builds.pending_bindings.contains_key(pid));
}

/// A newer direct link that landed while a WebRTC candidate was building
/// must survive the candidate's release. The candidate is closed, not
/// installed, and the build slot is released.
#[tokio::test]
async fn a_newer_direct_link_survives_a_released_candidate() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-race";
    let direct: Arc<dyn Transport> = Rec::new("direct", &log);
    let mut link = direct_link(pid, "peer", "peer", direct.clone());
    link.generation = 99;
    link.transport = Some(direct.clone());
    conn.links.insert(pid.to_string(), link);
    conn.builds.builds.insert(pid.to_string(), build_state(42));
    let peer = net::Peer::connect(
        pid.to_string(),
        conn.my_uid.clone(),
        true,
        Vec::new(),
        false,
        conn.sio.clone(),
        conn.tx.clone(),
        42,
    )
    .await
    .expect("build a local candidate");
    conn.builds.current_intent.insert(pid.to_string(), 42);
    let source = peer.source();
    conn.apply_built_peer(BuiltPeer {
        peer_id: pid.to_string(),
        generation: 42,
        source,
        peer,
        info: json!({ "id": pid, "name": "peer" }),
        name: "peer".to_string(),
        uid: None,
        carried_secret: None,
        active_on_apply: false,
        replace: Replace::StuckAttempt,
        caller: std::panic::Location::caller(),
        prior_generation: Some(7),
    });
    assert!(
        conn.links[pid]
            .transport
            .as_ref()
            .is_some_and(|t| Arc::ptr_eq(t, &direct)),
        "the newer direct link was replaced by the released candidate"
    );
    assert!(conn.builds.builds.is_empty(), "the rejected candidate held its slot");
}

/// A proven, answering incumbent is never replaced by an unproven build,
/// even from the stuck-attempt ladder (the dovm burst shape: healthy CI
/// links dropped by apply while a rebuild landed).
#[tokio::test]
async fn an_up_incumbent_survives_a_released_candidate() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-up";
    let direct: Arc<dyn Transport> = FakeQuic::flowing();
    let mut link = direct_link(pid, "peer", "peer", direct.clone());
    link.generation = 7;
    conn.links.insert(pid.to_string(), link);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(
            conn.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Up { .. }
        ),
        "fixture: the incumbent is up"
    );
    conn.builds.builds.insert(pid.to_string(), build_state(42));
    let peer = net::Peer::connect(
        pid.to_string(),
        conn.my_uid.clone(),
        true,
        Vec::new(),
        false,
        conn.sio.clone(),
        conn.tx.clone(),
        42,
    )
    .await
    .expect("build a local candidate");
    conn.builds.current_intent.insert(pid.to_string(), 42);
    let source = peer.source();
    conn.apply_built_peer(BuiltPeer {
        peer_id: pid.to_string(),
        generation: 42,
        source,
        peer,
        info: json!({ "id": pid, "name": "peer" }),
        name: "peer".to_string(),
        uid: None,
        carried_secret: None,
        active_on_apply: false,
        replace: Replace::StuckAttempt,
        caller: std::panic::Location::caller(),
        prior_generation: Some(7),
    });
    assert!(
        conn.links[pid]
            .transport
            .as_ref()
            .is_some_and(|t| Arc::ptr_eq(t, &direct)),
        "an up incumbent was replaced by an unproven candidate"
    );
    assert!(conn.builds.builds.is_empty(), "the rejected candidate held its slot");
}

/// A candidate built toward a sid that then left is never installed: the
/// departure retires the build's intent, and the candidate that completes
/// afterwards (held, as in cli/tests/loop-stall-hold-gates.sh) is discarded at
/// apply.
#[tokio::test]
async fn a_candidate_built_before_its_sid_left_is_not_installed() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-left-while-built";
    conn.roster.insert(pid.to_string(), json!({ "id": pid, "name": "peer" }));
    conn.builds.builds.insert(pid.to_string(), build_state(42));
    conn.builds.current_intent.insert(pid.to_string(), 42);
    let peer = net::Peer::connect(
        pid.to_string(),
        conn.my_uid.clone(),
        true,
        Vec::new(),
        false,
        conn.sio.clone(),
        conn.tx.clone(),
        42,
    )
    .await
    .expect("build a local candidate");
    assert!(conn.on_known_peer_left(&json!({ "id": pid, "channel": "ch-x" })));
    let source = peer.source();
    conn.apply_built_peer(BuiltPeer {
        peer_id: pid.to_string(),
        generation: 42,
        source,
        peer,
        info: json!({ "id": pid, "name": "peer" }),
        name: "peer".to_string(),
        uid: None,
        carried_secret: None,
        active_on_apply: false,
        replace: Replace::NeverLive,
        caller: std::panic::Location::caller(),
        prior_generation: None,
    });
    assert!(!conn.links.contains_key(pid), "a link was installed to a sid that left");
    assert!(conn.builds.builds.is_empty(), "the departed sid's build held its slot");
}

/// Cancelling a build releases the slot and the captured binding without
/// touching a serving link.
#[tokio::test]
async fn cancel_build_releases_the_slot_and_binding() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-cancel";
    conn.builds.builds.insert(pid.to_string(), build_state(9));
    conn.note_binding(pid, ("peer".into(), "secret".into()));
    conn.note_active(pid);
    conn.cancel_build(pid);
    assert!(conn.builds.builds.is_empty());
    assert!(!conn.builds.pending_bindings.contains_key(pid));
    assert!(!conn.builds.pending_active.contains(pid));
}

/// Forget A must not freeze B or an unrelated build-only peer C. The
/// departed device secret refuses any pid that presents it, and a fresh
/// authorized re-pair is a new intent above the retired generation.
#[tokio::test]
async fn forgetting_one_peer_leaves_unrelated_peers_building() {
    let host = Arc::new(TestHost {
        devices: vec![("a".into(), "secret-a2".into())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let a: Arc<dyn Transport> = Rec::new("a", &log);
    let mut link = direct_link("sid-a", "a", "a", a);
    link.expected_secret = Some(("a".into(), "secret-a".into()));
    conn.links.insert("sid-a".into(), link);
    conn.builds.builds.insert("sid-b".into(), build_state(5));
    conn.note_binding("sid-b", ("b".into(), "secret-b".into()));
    conn.builds.builds.insert("sid-c".into(), build_state(6));
    conn.note_binding("sid-c", ("c".into(), "secret-c".into()));
    let mut dropped = HashSet::new();
    dropped.insert("secret-a".to_string());
    conn.invalidate_peers(&[("sid-a".into(), "a".into())], &dropped);
    assert!(conn.builds.revoked_bindings.contains("secret-a"));
    assert!(!conn.builds.revoked_bindings.contains("secret-b"));
    assert!(!conn.builds.revoked_peers.contains_key("sid-b"));
    assert!(!conn.builds.revoked_peers.contains_key("sid-c"));
    assert!(conn.builds.builds.contains_key("sid-b"), "forget A cancelled B's build");
    assert!(conn.builds.builds.contains_key("sid-c"), "forget A cancelled C's build");
    assert!(conn.intent_blocked("sid-a", Some(&("a".into(), "secret-a".into()))));
    assert!(
        !conn.intent_blocked("sid-a", Some(&("a".into(), "secret-a2".into()))),
        "a fresh authorized secret was refused"
    );
    assert!(
        conn.intent_blocked("sid-new", Some(&("a".into(), "secret-a".into()))),
        "a revoked binding was accepted on a new pid"
    );
}

/// A re-pair's fresh authorized binding supersedes an older deferred retry
/// for the same pid instead of letting the old generation race it.
#[tokio::test]
async fn a_re_pair_supersedes_an_older_deferred_retry() {
    let host = Arc::new(TestHost {
        devices: vec![("dev".into(), "new-secret".into())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let pid = "sid-repair";
    let old = prepared_plan(&mut conn, pid, Some(("dev", "old-secret")));
    let old_generation = old.generation;
    conn.builds.build_deferred.insert(pid.into(), (old.clone(), Instant::now()));
    let new = prepared_plan(&mut conn, pid, Some(("dev", "new-secret")));
    assert!(new.generation > old_generation);
    assert!(
        !conn.builds.build_deferred.contains_key(pid),
        "an older deferred retry survived the re-pair"
    );
    assert!(matches!(conn.start_build(old), BuildStart::AlreadyBuilding));
    assert_eq!(conn.builds.current_intent.get(pid), Some(&new.generation));
}

/// A failure queued before peer-left/drop/cancel must not requeue a retry.
#[tokio::test]
async fn a_failure_queued_before_drop_does_not_retry() {
    for left in [false, true] {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-fail-cancel";
        let plan = prepared_plan(&mut conn, pid, None);
        conn.builds.builds.insert(pid.into(), build_state(plan.generation));
        conn.builds.build_tx
            .send(BuildDone::Failed { plan, reason: "held".into() })
            .unwrap();
        if left {
            conn.on_peer_left(&json!({ "id": pid }));
        } else {
            conn.cancel_build(pid);
        }
        conn.pump_builds();
        assert!(conn.builds.builds.is_empty(), "retired build was re-created");
        assert!(conn.builds.build_deferred.is_empty(), "retired build was retried");
        assert!(conn.links.is_empty(), "retired build installed a link");
    }
}

/// An older Cancelled completion is terminal for its own generation only;
/// it must not remove a newer intent's build slot.
#[tokio::test]
async fn an_older_cancelled_completion_cannot_remove_a_newer_intent() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-older";
    let old = prepared_plan(&mut conn, pid, None);
    conn.builds.builds.insert(pid.into(), build_state(old.generation));
    conn.builds.build_tx
        .send(BuildDone::Cancelled { plan: old.clone() })
        .unwrap();
    conn.builds.builds.insert(pid.into(), build_state(old.generation + 1));
    conn.builds.current_intent.insert(pid.into(), old.generation + 1);
    conn.pump_builds();
    assert_eq!(
        conn.builds.builds.get(pid).map(|state| state.generation),
        Some(old.generation + 1),
        "an older Cancelled removed a newer intent"
    );
}

/// The fleet rendezvous secret is shared by every sibling. Forgetting one
/// sibling retires its pid, never the shared binding.
#[tokio::test]
async fn revoking_a_fleet_sibling_does_not_revoke_the_shared_rendezvous() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let t: Arc<dyn Transport> = Rec::new("fleet", &log);
    let mut link = direct_link("sid-fleet", "sib", "sib", t);
    link.expected_secret = Some(("fleet".into(), "fleet-rv".into()));
    conn.links.insert("sid-fleet".into(), link);
    let mut dropped = HashSet::new();
    dropped.insert("device-secret".to_string());
    conn.invalidate_peers(&[("sid-fleet".into(), "sib".into())], &dropped);
    assert!(
        !conn.builds.revoked_bindings.contains("fleet-rv"),
        "the shared fleet rendezvous secret was revoked"
    );
    assert!(!conn.intent_blocked(
        "sid-other",
        Some(&("sib".into(), "fleet-rv".into()))
    ));
}

/// Only the introduced secret is re-authorized by a vouch.
#[tokio::test]
async fn authorize_binding_clears_only_the_vouched_secret() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.builds.revoked_bindings.insert("forgotten".into());
    conn.builds.revoked_bindings.insert("vouched".into());
    conn.authorize_binding("vouched");
    assert!(!conn.builds.revoked_bindings.contains("vouched"));
    assert!(conn.builds.revoked_bindings.contains("forgotten"));
}

/// Signal staging follows the server-stamped `from`, never a payload `to`.
#[tokio::test]
async fn stage_signal_attributes_only_the_server_envelope_from() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-signal-attr";
    conn.builds.builds.insert(pid.to_string(), build_state(3));
    assert!(conn.stage_signal(&json!({
        "from": pid,
        "data": { "to": "decoy", "type": "description" }
    })));
    assert!(!conn.stage_signal(&json!({
        "from": "someone-else",
        "data": { "to": pid, "type": "description" }
    })));
    assert_eq!(conn.builds.builds[pid].signals.len(), 1);
}

/// P4: a transport-offer that arrived while the peer had neither a pending
/// nor a link (its candidate was still building) is buffered. Installing
/// the link must replay it once, under that pid, through the driver's
/// ordinary signal path; the old-link cleanup inside the install used to
/// discard it, so the offer was never answered.
#[tokio::test]
async fn a_buffered_offer_is_replayed_once_when_its_link_installs() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let pid = "sid-buffered-offer";
    let other = "sid-other-offer";
    conn.buffer_offer(
        pid,
        (
            vec!["10.0.0.2:4433".to_string()],
            Some("203.0.113.7:5000".to_string()),
            None,
            Some("chan-fleet".to_string()),
        ),
    );
    conn.buffer_offer(other, (vec!["10.0.0.3:4433".to_string()], None, None, None));
    for generation in [5u32, 6u32] {
        let peer = net::Peer::connect(
            pid.to_string(),
            conn.my_uid.clone(),
            true,
            Vec::new(),
            false,
            conn.sio.clone(),
            conn.tx.clone(),
            generation,
        )
        .await
        .expect("local candidate");
        let source = peer.source();
        conn.install_built(
            BuiltPeer {
                peer_id: pid.to_string(),
                generation,
                source,
                peer,
                info: json!({ "id": pid, "name": "peer" }),
                name: "peer".to_string(),
                uid: None,
                carried_secret: None,
                active_on_apply: false,
                replace: Replace::NeverLive,
                caller: std::panic::Location::caller(),
                prior_generation: None,
            },
            std::collections::VecDeque::new(),
            std::collections::VecDeque::new(),
            None,
            false,
        );
        assert!(conn.links.contains_key(pid), "the candidate was not installed");
        assert!(
            !conn.direct.buffered_offers.contains_key(pid),
            "the replayed offer stayed buffered and could apply twice"
        );
        assert!(
            conn.direct.buffered_offers.contains_key(other),
            "another peer's buffered offer was consumed by this install"
        );
        let mut replayed: Vec<Value> = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let Ev::Signal(v) = ev {
                if v["data"]["type"].as_str() == Some("transport-offer") {
                    replayed.push(v);
                }
            }
        }
        if generation == 5 {
            assert_eq!(replayed.len(), 1, "the buffered offer was not replayed on install");
            let v = &replayed[0];
            assert_eq!(v["from"].as_str(), Some(pid), "the replay named another peer");
            assert_eq!(v["data"]["addrs"][0].as_str(), Some("10.0.0.2:4433"));
            assert_eq!(v["data"]["srflx"].as_str(), Some("203.0.113.7:5000"));
            assert!(v["data"]["server_public"].is_null());
            assert_eq!(v["data"]["ch"].as_str(), Some("chan-fleet"));
            assert!(v["data"]["probe"].is_null(), "a replay re-answered an upgrade probe");
        } else {
            assert!(replayed.is_empty(), "a second install replayed the offer again");
        }
    }
}

/// Install a locally built candidate for `pid` the way `apply_built_peer`
/// does, then return every transport-offer signal the install queued.
async fn install_candidate_offers(
    conn: &mut Conn,
    rx: &mut mpsc::UnboundedReceiver<Ev>,
    pid: &str,
    generation: u32,
    replace: Replace,
    uid: Option<String>,
) -> Vec<Value> {
    let peer = net::Peer::connect(
        pid.to_string(),
        conn.my_uid.clone(),
        true,
        Vec::new(),
        false,
        conn.sio.clone(),
        conn.tx.clone(),
        generation,
    )
    .await
    .expect("local candidate");
    let source = peer.source();
    conn.install_built(
        BuiltPeer {
            peer_id: pid.to_string(),
            generation,
            source,
            peer,
            info: json!({ "id": pid, "name": "peer" }),
            name: "peer".to_string(),
            uid,
            carried_secret: None,
            active_on_apply: false,
            replace,
            caller: std::panic::Location::caller(),
            prior_generation: None,
        },
        std::collections::VecDeque::new(),
        std::collections::VecDeque::new(),
        None,
        false,
    );
    let mut offers: Vec<Value> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let Ev::Signal(v) = ev {
            if v["data"]["type"].as_str() == Some("transport-offer") {
                offers.push(v);
            }
        }
    }
    offers
}

/// The offer the install-time replay exists for: it arrived while the
/// peer's FIRST candidate (generation 7) was building, with no link and
/// no pending. Installing that candidate replays it once, addressed to its
/// own pid only; another never-live peer's buffered offer is neither
/// consumed nor re-addressed (the `--to bob` shape).
#[tokio::test]
async fn a_first_link_install_replays_only_its_own_buffered_offer() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let bob = "sid-bob";
    let carol = "sid-carol";
    conn.builds.current_intent.insert(bob.to_string(), 7);
    conn.builds.current_intent.insert(carol.to_string(), 9);
    conn.buffer_offer(bob, (vec!["10.0.0.2:4433".to_string()], None, None, None));
    conn.buffer_offer(carol, (vec!["10.0.0.3:4433".to_string()], None, None, None));
    assert_eq!(conn.direct.buffered_offers[bob].intent, Some(7));
    assert!(!conn.direct.buffered_offers[bob].linked);

    let offers =
        install_candidate_offers(&mut conn, &mut rx, bob, 7, Replace::NeverLive, None).await;
    assert_eq!(offers.len(), 1, "the first-link install did not replay its offer");
    assert_eq!(offers[0]["from"].as_str(), Some(bob), "the replay named another peer");
    assert_eq!(offers[0]["data"]["addrs"][0].as_str(), Some("10.0.0.2:4433"));
    assert!(!conn.direct.buffered_offers.contains_key(bob), "the replayed offer stayed buffered");
    assert_eq!(
        conn.direct.buffered_offers.get(carol).map(|s| s.offer.0.clone()),
        Some(vec!["10.0.0.3:4433".to_string()]),
        "another peer's buffered offer was consumed or altered by this install"
    );
}

/// Replay is by rule: a superseding install hands the staged offer to the
/// driver arm like any other, and the arm declines it (no pending attempt
/// exists for the old incarnation, and re-arm declines against the live
/// link just installed), so no second dialer is armed. The buffered entry
/// itself is consumed at install and never survives to replay twice.
#[tokio::test]
async fn an_install_that_supersedes_a_link_replays_but_the_driver_declines_it() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let pid = "sid-superseded";
    conn.builds.current_intent.insert(pid.to_string(), 8);
    // Buffered before any link, so only the supersede itself can refuse it.
    conn.buffer_offer(pid, (vec!["10.0.0.2:4433".to_string()], None, None, None));
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let t: Arc<dyn Transport> = Rec::new("old", &log);
    conn.links.insert(pid.to_string(), direct_link(pid, "peer", "peer", t));

    let offers =
        install_candidate_offers(&mut conn, &mut rx, pid, 8, Replace::StuckAttempt, None)
            .await;
    assert!(conn.links.contains_key(pid), "the replacement was not installed");
    assert_eq!(conn.links[pid].generation, 8, "the old link was kept");
    assert_eq!(offers.len(), 1, "a supersede did not replay its buffered offer by rule");
    assert!(
        !conn.direct.buffered_offers.contains_key(pid),
        "the replayed offer survived the install and could replay twice"
    );
    // The driver arm declines it: no pending attempt was created for the
    // old incarnation's offer (no second dialer against the new link).
    conn.on_transport_offer(pid, vec!["10.0.0.2:4433".to_string()], None, None);
    assert!(
        !conn.direct_pending.contains_key(pid),
        "the driver armed a direct attempt from the superseded link's offer"
    );
}

/// Same pid, same uid, reconnecting while its earlier link still exists:
/// an offer buffered under that link belongs to it (a re-emit of an offer
/// it already answered). Installing the reconnect's candidate replays it
/// by rule, and the driver arm declines it (it belongs to the old link,
/// and re-arm declines against the live replacement link).
#[tokio::test]
async fn a_same_uid_reconnect_does_not_replay_an_offer_buffered_under_the_old_link() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let pid = "sid-same-uid";
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let t: Arc<dyn Transport> = Rec::new("old", &log);
    let mut old = direct_link(pid, "peer", "peer", t);
    old.uid = Some("uid-same".to_string());
    conn.links.insert(pid.to_string(), old);
    conn.builds.current_intent.insert(pid.to_string(), 7);
    conn.buffer_offer(pid, (vec!["10.0.0.2:4433".to_string()], None, None, None));
    assert!(conn.direct.buffered_offers[pid].linked, "the offer was not tagged with its link");
    // The reconnect's candidate takes the next intent.
    conn.builds.current_intent.insert(pid.to_string(), 9);

    let offers = install_candidate_offers(
        &mut conn,
        &mut rx,
        pid,
        9,
        Replace::NeverLive,
        Some("uid-same".to_string()),
    )
    .await;
    assert_eq!(offers.len(), 1, "a same-uid reconnect did not replay by rule");
    assert!(!conn.direct.buffered_offers.contains_key(pid));
    conn.on_transport_offer(pid, vec!["10.0.0.2:4433".to_string()], None, None);
    assert!(
        !conn.direct_pending.contains_key(pid),
        "the driver armed a direct attempt from the old link's re-emitted offer"
    );
}

/// An offer staged under an older build generation replays by rule like
/// any other, but the driver arm declines it: no pending attempt exists
/// under the superseding intent, so nothing dials from the stale offer.
#[tokio::test]
async fn a_stale_generation_buffered_offer_is_not_replayed() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let pid = "sid-stale-gen";
    conn.builds.current_intent.insert(pid.to_string(), 3);
    conn.buffer_offer(pid, (vec!["10.0.0.2:4433".to_string()], None, None, None));
    // A re-pair superseded generation 3 before it installed.
    conn.builds.current_intent.insert(pid.to_string(), 4);

    let offers =
        install_candidate_offers(&mut conn, &mut rx, pid, 4, Replace::NeverLive, None).await;
    assert!(conn.links.contains_key(pid), "the candidate was not installed");
    assert_eq!(offers.len(), 1, "a stale-generation install did not replay by rule");
    assert!(!conn.direct.buffered_offers.contains_key(pid));
    conn.on_transport_offer(pid, vec!["10.0.0.2:4433".to_string()], None, None);
    assert!(
        !conn.direct_pending.contains_key(pid),
        "the driver armed a direct attempt from a stale generation's offer"
    );
}

/// P5: a build stages ONLY its own SDP traffic. A transport-hint,
/// transport-offer or PAKE frame from the same peer is handed straight
/// back to the caller's normal handler, so cancelling the build cannot
/// take it down with the staged SDP.
#[tokio::test]
async fn a_build_stages_only_sdp_and_cancel_keeps_other_frames() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-stage-sdp";
    conn.builds.builds.insert(pid.to_string(), build_state(3));
    let non_sdp = [
        json!({ "from": pid, "data": { "type": "transport-hint", "direct": false } }),
        json!({ "from": pid, "data": { "type": "transport-offer", "v": 1, "addrs": [] } }),
        json!({ "from": pid, "data": { "type": "pake-msg", "msg": "x" } }),
        json!({ "from": pid, "data": { "type": "pake-confirm", "mac": "x" } }),
    ];
    for frame in &non_sdp {
        assert!(
            !conn.stage_signal(frame),
            "a non-SDP frame was parked for the build: {frame}"
        );
    }
    assert!(conn.stage_signal(&json!({
        "from": pid,
        "data": { "type": "description", "description": { "type": "offer", "sdp": "v=0" } }
    })));
    assert!(conn.stage_signal(&json!({
        "from": pid,
        "data": { "type": "candidate", "candidate": { "candidate": "candidate:1" } }
    })));
    assert_eq!(conn.builds.builds[pid].signals.len(), 2, "only the SDP payloads are staged");
    assert!(
        conn.builds.builds[pid]
            .signals
            .iter()
            .all(|v| matches!(v["data"]["type"].as_str(), Some("description") | Some("candidate"))),
        "a non-SDP frame reached the build's staging area"
    );
    // A deferred intent follows the same rule.
    let other = "sid-stage-deferred";
    let plan = conn
        .prepare_build(
            json!({ "id": other, "name": "peer", "uid": "uid-peer" }),
            None,
            std::panic::Location::caller(),
            Replace::NeverLive,
        )
        .expect("prepare")
        .expect("plan");
    conn.builds.build_deferred.insert(other.to_string(), (plan, Instant::now()));
    assert!(!conn.stage_signal(&json!({ "from": other, "data": { "type": "transport-offer" } })));
    assert!(conn.stage_signal(&json!({ "from": other, "data": { "type": "candidate" } })));
    assert_eq!(conn.builds.build_deferred[other].0.signals.len(), 1);
    // Cancelling the build discards only the staged SDP; every non-SDP frame
    // was already returned to its handler and still is after the cancel.
    conn.cancel_build(pid);
    assert!(!conn.builds.builds.contains_key(pid));
    for frame in &non_sdp {
        assert!(!conn.stage_signal(frame), "a frame was held after the cancel");
    }
}

/// A dropped/replaced link's queued candidate events are discarded, not
/// forwarded to whatever link reuses the pid.
#[tokio::test]
async fn a_replaced_link_cannot_forward_queued_events() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-forwarder";
    let t: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = relay_link(pid, "peer", "peer", t);
    link.generation = 7;
    conn.links.insert(pid.to_string(), link);
    let (tx, events_rx) = mpsc::unbounded_channel();
    conn.sources.link_events
        .insert(pid.to_string(), LinkEvents { generation: 7, rx: std::sync::Mutex::new(events_rx), departure_ready: None, departure_pending: None });
    tx.send(Ev::Control(pid.to_string(), json!({ "type": "ping" })))
        .unwrap();
    conn.pump_builds();
    assert!(
        matches!(rx.try_recv(), Ok(Ev::Control(p, _)) if p == pid),
        "a live link's event was not forwarded"
    );
    tx.send(Ev::Control(pid.to_string(), json!({ "type": "stale" })))
        .unwrap();
    let retired_attempt = conn.links[pid].attempt;
    conn.drop_link(pid, DropReason::VerdictDown);
    conn.pump_builds();
    let forwarded: Vec<Ev> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    assert!(
        !forwarded
            .iter()
            .any(|ev| matches!(ev, Ev::Control(p, _) if p == pid)),
        "a stale old-link event was forwarded after replacement"
    );
    assert!(
        retired_attempt.is_none()
            || forwarded
                .iter()
                .any(|ev| matches!(ev, Ev::AttemptDrained(a) if Some(*a) == retired_attempt)),
        "the dropped link's drain barrier was not delivered"
    );
}

/// Retiring the old link's generation must not cancel a newer authorized
/// build for the same pid (a re-pair racing a forget).
#[tokio::test]
async fn a_forget_does_not_kill_a_newer_authorized_build() {
    let host = Arc::new(TestHost {
        devices: vec![("dev".into(), "new-secret".into())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let pid = "sid-race-forget";
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let old: Arc<dyn Transport> = Rec::new("old", &log);
    let mut link = direct_link(pid, "dev", "dev", old);
    link.generation = 7;
    link.expected_secret = Some(("dev".into(), "old-secret".into()));
    conn.links.insert(pid.into(), link);
    conn.builds.builds.insert(pid.into(), build_state(8));
    conn.note_binding(pid, ("dev".into(), "new-secret".into()));
    conn.builds.current_intent.insert(pid.into(), 8);
    let mut dropped = HashSet::new();
    dropped.insert("old-secret".to_string());
    conn.invalidate_peers(&[(pid.into(), "dev".into())], &dropped);
    assert!(
        conn.builds.builds.contains_key(pid),
        "a newer authorized build was cancelled by the old link's revocation"
    );
    assert!(!conn.intent_retired(pid, 8));
    assert!(conn.intent_retired(pid, 7));
}

/// Two devices may share a display name. A forgotten device selects only
/// its own build by device secret; the same-named peer is untouched.
#[tokio::test]
async fn a_duplicate_display_name_does_not_select_an_unrelated_build() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.builds.builds.insert("sid-one".into(), build_state(5));
    conn.note_binding("sid-one", ("same-name".into(), "secret-one".into()));
    conn.builds.builds.insert("sid-two".into(), build_state(6));
    conn.note_binding("sid-two", ("same-name".into(), "secret-two".into()));
    let mut dropped = HashSet::new();
    dropped.insert("secret-one".to_string());
    conn.invalidate_peers(&[], &dropped);
    assert!(
        !conn.builds.builds.contains_key("sid-one"),
        "the forgotten device's build was not retired"
    );
    assert!(
        conn.builds.builds.contains_key("sid-two"),
        "a same-named unrelated device was retired"
    );
}

/// A revoked armed attempt is retired at the exact attempt. Its tombstone
/// rejects a matching late DirectReady before mutation, and the reaper has
/// no pending left to turn into a WebRTC fallback.
#[tokio::test]
async fn a_revoked_armed_pending_cannot_be_resurrected_by_late_ready() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-revoke-late";
    let t: Arc<dyn Transport> = Rec::new("late", &log);
    let attempt = t.attempt_id().unwrap();
    let mut pending = direct_pending_with(attempt, ("dev", "old-secret"));
    pending.auth = DirectAuth::device(8, "dev", "old-secret");
    conn.direct_pending.insert(pid.into(), pending);
    let mut dropped = HashSet::new();
    dropped.insert("old-secret".to_string());
    conn.invalidate_peers(&[], &dropped);
    assert!(!conn.direct_pending.contains_key(pid), "revoked pending survived");
    assert!(
        conn.direct.retired_attempts.contains_key(&attempt),
        "the exact attempt was not tombstoned for its drain barrier"
    );
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), "direct-quic"),
        DirectAdoption::Rejected
    ));
    assert!(!conn.links.contains_key(pid), "late ready resurrected a link");
    await_path_close(&mut conn, pid, t.as_ref()).await;
    assert!(conn.expired_direct().is_empty(), "a revoked pending fell back");
}

/// Invalidation cleans only the promotion, probe, and source entries that
/// carry the affected immutable attempt; unrelated newer metadata survives.
#[tokio::test]
async fn revocation_cleans_only_matching_promotion_probe_and_sources() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let promo_pid = "sid-revoke-promo";
    let promo_attempt = net::AttemptId::next();
    let promo_standby: Arc<dyn Transport> = Rec::new("promo-standby", &log);
    let mut pending = direct_pending_with(promo_attempt, ("dev", "old-secret"));
    pending.ephemeral = true;
    pending.auth = DirectAuth::ephemeral(8);
    conn.direct_pending.insert(promo_pid.into(), pending);
    let mut promotion = PromoteState::new(PromoteRole::Lead);
    promotion.attempt = Some(promo_attempt);
    promotion.auth = Some(DirectAuth::ephemeral(8));
    promotion.standby = Some((promo_standby.clone(), "direct-quic"));
    conn.promote.entries.insert(promo_pid.into(), promotion);
    conn.sources.pending_sources.insert(
        net::SourceId::next(),
        PendingSource {
            pid: promo_pid.into(),
            attempt: Some(promo_attempt),
            at: Instant::now(),
            events: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );

    let probe_pid = "sid-revoke-probe";
    let probe_attempt = net::AttemptId::next();
    let probe_standby: Arc<dyn Transport> = Rec::new("probe-standby", &log);
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(probe_attempt);
    probe.auth = Some(DirectAuth::device(8, "dev", "old-secret"));
    probe.standby = Some(probe_standby.clone());
    probe.verify_started = Some(Instant::now());
    conn.resil.upgrade_probe.insert(probe_pid.into(), probe);
    conn.sources.pending_sources.insert(
        net::SourceId::next(),
        PendingSource {
            pid: probe_pid.into(),
            attempt: Some(probe_attempt),
            at: Instant::now(),
            events: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );

    let keep_pid = "sid-keep-direct";
    let keep_attempt = net::AttemptId::next();
    let mut keep = direct_pending_with(keep_attempt, ("dev", "current-secret"));
    keep.auth = DirectAuth::device(9, "dev", "current-secret");
    conn.direct_pending.insert(keep_pid.into(), keep);
    let mut keep_probe = UpgradeProbe::armed();
    keep_probe.token = Some(net::AttemptId::next());
    keep_probe.auth = Some(DirectAuth::device(9, "dev", "current-secret"));
    conn.resil.upgrade_probe.insert(keep_pid.into(), keep_probe);
    let keep_source = net::SourceId::next();
    conn.sources.pending_sources.insert(
        keep_source,
        PendingSource {
            pid: keep_pid.into(),
            attempt: Some(keep_attempt),
            at: Instant::now(),
            events: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );

    let mut dropped = HashSet::new();
    dropped.insert("old-secret".to_string());
    conn.invalidate_peers(
        &[(promo_pid.into(), "dev".into()), (probe_pid.into(), "dev".into())],
        &dropped,
    );
    assert!(!conn.promote.entries.contains_key(promo_pid));
    assert!(!conn.resil.upgrade_probe.contains_key(probe_pid));
    assert!(promo_standby.is_dead() && probe_standby.is_dead());
    assert!(conn
        .sources.pending_sources
        .values()
        .all(|pending| pending.pid != promo_pid && pending.pid != probe_pid));
    assert!(conn.direct_pending.contains_key(keep_pid));
    assert!(conn.resil.upgrade_probe.contains_key(keep_pid));
    assert!(conn.sources.pending_sources.contains_key(&keep_source));
}

/// A newer same-pid device attempt whose binding the current store holds
/// survives the old link's forget and adopts without the revoked secret.
/// The old primary is replaced whole (Arc, attempt, source), never a hybrid
/// epoch that keeps the old transport.
#[tokio::test]
async fn a_newer_current_store_device_attempt_survives_old_link_forget() {
    let host = Arc::new(TestHost {
        devices: vec![("dev".into(), "new-secret".into())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let pid = "sid-new-device-successor";
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let old: Arc<dyn Transport> = Rec::new("old", &log);
    let old_attempt = old.attempt_id().unwrap();
    let old_source = old.source_id().unwrap();
    let mut link = direct_link(pid, "dev", "dev", old.clone());
    link.generation = 7;
    link.expected_secret = Some(("dev".into(), "old-secret".into()));
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    let successor: Arc<dyn Transport> = Rec::new("successor", &log);
    let successor_attempt = successor.attempt_id().unwrap();
    let successor_source = successor.source_id().unwrap();
    let mut pending = direct_pending_with(successor_attempt, ("dev", "new-secret"));
    pending.auth = DirectAuth::device(8, "dev", "new-secret");
    conn.direct_pending.insert(pid.into(), pending);
    let unrelated_pid = "sid-unrelated-pending";
    conn.direct_pending.insert(
        unrelated_pid.into(),
        direct_pending_with(net::AttemptId::next(), ("dev", "unrelated-secret")),
    );
    let mut dropped = HashSet::new();
    dropped.insert("old-secret".to_string());
    conn.invalidate_peers(&[(pid.into(), "dev".into())], &dropped);
    assert!(conn.direct_pending.contains_key(pid), "the new store binding was swept");
    assert_eq!(conn.links[pid].attempt, Some(old_attempt));
    assert_eq!(conn.links[pid].source, old_source);
    assert!(!conn.direct.retired_attempts.contains_key(&successor_attempt));
    assert!(matches!(
        conn.adopt_direct(pid, successor.clone(), "direct-quic"),
        DirectAdoption::Adopted { attempt, .. } if attempt == successor_attempt
    ));
    let installed = conn.links[pid].transport.as_ref().unwrap();
    assert!(Arc::ptr_eq(installed, &successor), "the successor epoch kept the OLD Arc (hybrid)");
    assert!(!Arc::ptr_eq(installed, &old));
    assert_eq!(conn.links[pid].attempt, Some(successor_attempt));
    assert_eq!(conn.links[pid].source, successor_source);
    assert_ne!(conn.links[pid].source, old_source);
    assert!(conn.is_active(pid), "active was lost while replacing the primary");
    assert!(conn.direct.retired_attempts.contains_key(&old_attempt));
    assert!(
        !conn.direct.retired_attempts.contains_key(&successor_attempt),
        "the old link's drop retired the newer attempt"
    );
    assert!(!conn.direct_pending.contains_key(pid));
    assert!(conn.direct_pending.contains_key(unrelated_pid));
    assert_eq!(
        conn.links[pid].expected_secret,
        Some(("dev".to_string(), "new-secret".to_string())),
        "the revoked secret was restored instead of the current binding"
    );
}

/// The fleet rendezvous secret is shared. Forgetting sibling A retires only
/// A's exact attempt; B and the shared secret remain untouched.
#[tokio::test]
async fn fleet_sibling_attempts_are_isolated_by_pid() {
    let (mut conn, _far, _rx) = test_conn().await;
    let a_pid = "sid-fleet-a";
    let b_pid = "sid-fleet-b";
    let a_attempt = net::AttemptId::next();
    let b_attempt = net::AttemptId::next();
    let mut a = direct_pending_with(a_attempt, ("fleet", "fleet-rv"));
    a.fleet = true;
    a.auth = DirectAuth::fleet(8);
    let mut b = direct_pending_with(b_attempt, ("fleet", "fleet-rv"));
    b.fleet = true;
    b.auth = DirectAuth::fleet(9);
    conn.direct_pending.insert(a_pid.into(), a);
    conn.direct_pending.insert(b_pid.into(), b);
    let mut dropped = HashSet::new();
    dropped.insert("device-secret".to_string());
    conn.invalidate_peers(&[(a_pid.into(), "sib-a".into())], &dropped);
    assert!(!conn.direct_pending.contains_key(a_pid));
    assert!(conn.direct_pending.contains_key(b_pid), "sibling B was revoked");
    assert!(!conn.builds.revoked_bindings.contains("fleet-rv"));
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let b_transport: Arc<dyn Transport> = Rec::new("fleet-b", &log);
    if let Some(pending) = conn.direct_pending.get_mut(b_pid) {
        pending.attempt = b_transport.attempt_id().unwrap();
    }
    assert!(matches!(
        conn.adopt_direct(b_pid, b_transport, "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
}

/// A revoked binding is refused by the final adoption gate before any link
/// mutation; the serving Arc, generation, active slot, and pending survive.
#[tokio::test]
async fn revoked_binding_is_rejected_before_adoption_mutation() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-adopt-revoked";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "dev", "dev", serving.clone());
    link.generation = 7;
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let attempt = incoming.attempt_id().unwrap();
    let mut pending = direct_pending_with(attempt, ("dev", "revoked-secret"));
    pending.auth = DirectAuth::device(8, "dev", "revoked-secret");
    conn.direct_pending.insert(pid.into(), pending);
    conn.builds.revoked_bindings.insert("revoked-secret".into());
    assert!(matches!(
        conn.adopt_direct(pid, incoming.clone(), "direct-quic"),
        DirectAdoption::Rejected
    ));
    await_path_close(&mut conn, pid, incoming.as_ref()).await;
    let link = &conn.links[pid];
    assert!(Arc::ptr_eq(link.transport.as_ref().unwrap(), &serving));
    assert_eq!(link.generation, 7);
    assert!(conn.is_active(pid));
    assert!(conn.direct_pending.contains_key(pid));
}

/// A revoked or retired upgrade standby is refused before relay commitment,
/// active state, serving link, probe, or pending can be mutated.
#[tokio::test]
async fn revoked_or_retired_upgrade_is_rejected_pre_mutation() {
    for retired in [false, true] {
        let (mut conn, _far, _rx) = test_conn().await;
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pid = if retired { "sid-upgrade-retired" } else { "sid-upgrade-revoked" };
        let serving: Arc<dyn Transport> = Rec::new("serving", &log);
        let mut link = direct_link(pid, "dev", "dev", serving.clone());
        link.generation = 7;
        link.expected_secret = Some(("dev".into(), "old-secret".into()));
        conn.links.insert(pid.into(), link);
        conn.active = Some(pid.into());
        conn.resil.relay_committed.insert(pid.into());
        let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
        let attempt = incoming.attempt_id().unwrap();
        let mut pending = direct_pending_with(attempt, ("dev", "old-secret"));
        pending.auth = DirectAuth::device(8, "dev", "old-secret");
        conn.direct_pending.insert(pid.into(), pending);
        let mut probe = UpgradeProbe::armed();
        probe.token = Some(attempt);
        probe.auth = Some(DirectAuth::device(8, "dev", "old-secret"));
        conn.resil.upgrade_probe.insert(pid.into(), probe);
        if retired {
            conn.direct.retired_attempts.insert(
                attempt,
                RetiredAttempt::new(pid),
            );
        } else {
            conn.builds.revoked_bindings.insert("old-secret".into());
        }
        conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
        assert!(incoming.is_dead());
        let link = &conn.links[pid];
        assert!(Arc::ptr_eq(link.transport.as_ref().unwrap(), &serving));
        assert_eq!(link.generation, 7);
        assert!(conn.is_active(pid));
        assert!(conn.resil.relay_committed.contains(pid));
        assert!(conn.resil.upgrade_probe.contains_key(pid));
        assert!(conn.direct_pending.contains_key(pid));
    }
}

/// A same-attempt different-Arc upgrade ready is rejected before the
/// serving link or probe state is touched.
#[tokio::test]
async fn upgrade_same_attempt_different_arc_rejected_pre_mutation() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-different-arc";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let attempt = serving.attempt_id().unwrap();
    let mut link = direct_link(pid, "peer", "peer", serving.clone());
    link.generation = 7;
    link.attempt = Some(attempt);
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(attempt);
    probe.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    let incoming: Arc<dyn Transport> = Rec::with_attempt("incoming", &log, attempt);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(incoming.is_dead());
    assert!(Arc::ptr_eq(conn.links[pid].transport.as_ref().unwrap(), &serving));
    assert_eq!(conn.links[pid].generation, 7);
    assert!(conn.is_active(pid));
    assert!(conn.resil.relay_committed.contains(pid));
    assert!(conn.resil.upgrade_probe.contains_key(pid));
}

/// An authorized normal ready adopts the exact pending attempt.
#[tokio::test]
async fn authorized_normal_adopt_succeeds() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-normal-authorized";
    let t: Arc<dyn Transport> = Rec::new("direct", &log);
    let attempt = t.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), "direct-quic"),
        DirectAdoption::Adopted { attempt: seen, .. } if seen == attempt
    ));
    assert!(conn.links.contains_key(pid));
    assert!(Arc::ptr_eq(conn.links[pid].transport.as_ref().unwrap(), &t));
}

/// A real WebRTC offer envelope from `pid`, tagged with peer connection `pc`.
async fn offer_from(conn: &Conn, pid: &str, pc: u32) -> Value {
    let (otx, _orx) = mpsc::unbounded_channel();
    let offerer = net::Peer::connect(
        "sid-acceptor".to_string(),
        "cli-l2-far".to_string(),
        false,
        Vec::new(),
        false,
        conn.sio.clone(),
        otx,
        pc,
    )
    .await
    .expect("local offerer");
    let ld = offerer.raw_pc().local_description().await.expect("offer");
    json!({
        "from": pid,
        "data": { "type": "description", "link": 2, "uid": "cli-l2-far", "pc": pc, "description": ld }
    })
}

/// Cause 1 of the cold-connect failure: the initiator's offer arrived
/// while our direct attempt for its sid was pending. It used to be dropped
/// (no build may start during a pending) and, sent once per connection,
/// was never answered. It is held, and the fallback responder answers it.
#[tokio::test]
async fn an_offer_during_a_pending_direct_attempt_is_held_then_answered() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let pid = "sid-cold-cli";
    expired_direct_pending(&mut conn, pid, Instant::now() + Duration::from_secs(30));
    let offer = offer_from(&conn, pid, 1).await;
    let cand = json!({
        "from": pid,
        "data": { "type": "candidate", "pc": 1, "candidate": { "candidate": "candidate:1 1 udp 1 10.0.0.9 9 typ host" } }
    });
    assert!(conn.hold_for_direct(&offer), "the offer was not held");
    assert!(conn.hold_for_direct(&cand), "its candidate was not held");
    assert_eq!(conn.direct.held_signals[pid].signals.len(), 2);
    // A signal for a sid with no pending is not ours to hold.
    assert!(!conn.hold_for_direct(&json!({ "from": "sid-other", "data": offer["data"].clone() })));

    // The direct path loses: the reaper falls back and establishes.
    conn.direct_pending.get_mut(pid).unwrap().deadline = Instant::now();
    let fell = conn.expired_direct();
    assert_eq!(fell.len(), 1);
    conn.establish_as(json!({ "id": pid, "uid": "cli-l2-far", "name": "far" }), None)
        .await
        .expect("fallback establish");
    assert!(conn.direct.held_signals.is_empty(), "the hold outlived its replay");
    let peer = conn.links[pid].peer.clone().expect("responder link");
    assert!(peer.polite, "a held offer must make the fallback its responder");

    // The replayed signals reach the loop in order; applying them answers.
    let mut replayed = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let Ev::Signal(v) = ev {
            replayed.push(v);
        }
    }
    assert_eq!(replayed.len(), 2, "held offer and candidate are replayed once");
    assert_eq!(replayed[0]["data"]["description"]["type"], "offer");
    for v in replayed {
        conn.apply_signal(pid, v["data"].clone()).await;
    }
    let local = peer.raw_pc().local_description().await.expect("answer");
    assert_eq!(local.sdp_type.to_string(), "answer");
    assert_eq!(peer.remote_pc().await, Some(1));
}

/// A held offer is discarded when the direct path wins and adopts, so a
/// later rebuild can never answer a connection the peer has abandoned. A
/// newer offer from the same sid replaces an older held one.
#[tokio::test]
async fn a_held_offer_is_discarded_when_direct_adopts() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-held-direct-wins";
    let t: Arc<dyn Transport> = Rec::new("direct", &log);
    let attempt = t.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    let first = json!({
        "from": pid,
        "data": { "type": "description", "pc": 1, "description": { "type": "offer", "sdp": "v=0" } }
    });
    let second = json!({
        "from": pid,
        "data": { "type": "description", "pc": 2, "description": { "type": "offer", "sdp": "v=0" } }
    });
    assert!(conn.hold_for_direct(&first));
    assert!(conn.hold_for_direct(&second));
    assert_eq!(conn.direct.held_signals[pid].pc, Some(2), "a newer connection replaces the hold");
    assert_eq!(conn.direct.held_signals[pid].signals.len(), 1);
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), "direct-quic"),
        DirectAdoption::Adopted { attempt: seen, .. } if seen == attempt
    ));
    assert!(!conn.direct.held_signals.contains_key(pid), "direct adopted but the offer stayed held");
}

/// Cause 3: an offer from a NEW peer connection on the same sid (the
/// initiator rotated) rebuilds the responder instead of renegotiating the
/// one that answered the old connection.
#[tokio::test]
async fn an_offer_from_a_new_peer_connection_gets_a_fresh_responder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rotated-cli";
    let first = offer_from(&conn, pid, 1).await;
    conn.ensure_responder(pid, &first["data"]).await.expect("responder");
    conn.apply_signal(pid, first["data"].clone()).await;
    let old = conn.links[pid].peer.clone().expect("first responder");
    assert_eq!(old.remote_pc().await, Some(1));

    let second = offer_from(&conn, pid, 2).await;
    conn.apply_signal(pid, second["data"].clone()).await;
    let new = conn.links[pid].peer.clone().expect("fresh responder");
    assert!(!Arc::ptr_eq(&old, &new), "the old responder was renegotiated");
    assert_eq!(new.remote_pc().await, Some(2));
    let local = new.raw_pc().local_description().await.expect("answer");
    assert_eq!(local.sdp_type.to_string(), "answer");
}

/// A peer may rebuild its peer connection a few ms after its first offer (a
/// browser closing and re-creating a link). The responder built for the newer
/// offer stands in for the one it replaces, so what the first one was bound to
/// (the pair secret a `send --to` dialled it with) is carried over; without it
/// the new link never proves the device and the pending send waits for ever.
#[tokio::test]
async fn a_replaced_responder_keeps_the_binding_of_the_one_it_replaces() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rebuilt-quickly";
    let first = offer_from(&conn, pid, 1).await;
    conn.ensure_responder(pid, &first["data"]).await.expect("responder");
    conn.apply_signal(pid, first["data"].clone()).await;
    let bound = ("pwdev".to_string(), "secret-a".to_string());
    conn.links.get_mut(pid).expect("first link").expected_secret = Some(bound.clone());

    let second = offer_from(&conn, pid, 2).await;
    conn.apply_signal(pid, second["data"].clone()).await;
    let link = &conn.links[pid];
    assert_eq!(link.peer.as_ref().expect("fresh responder").remote_pc().await, Some(2));
    assert_eq!(link.expected_secret.as_ref(), Some(&bound), "the replacing link lost the binding");
}

/// A real offerer (its own peer connection, real UDP on loopback) whose offer
/// carries its gathered candidates, so the answer can connect to it.
async fn live_offerer(conn: &Conn, pc: u32) -> (Arc<net::Peer>, mpsc::UnboundedReceiver<Ev>, Value) {
    let (otx, orx) = mpsc::unbounded_channel();
    let offerer = net::Peer::connect(
        "sid-acceptor".to_string(),
        "cli-l2-far".to_string(),
        false,
        Vec::new(),
        false,
        conn.sio.clone(),
        otx,
        pc,
    )
    .await
    .expect("local offerer");
    let mut done = offerer.raw_pc().gathering_complete_promise().await;
    tokio::time::timeout(Duration::from_secs(20), done.recv()).await.expect("offerer gathered");
    let ld = offerer.raw_pc().local_description().await.expect("offer");
    let offer = json!({ "from": "sid-rebuilt-live", "data": { "type": "description", "link": 2, "uid": "cli-l2-far", "pc": pc, "description": ld } });
    (offerer, orx, offer)
}

/// End to end over real loopback ICE and DTLS: a peer rebuilds its peer
/// connection a few ms after its first offer. The responder built for the
/// newer offer is the one that connects, and it holds the pair secret the
/// dial for the known device bound, so the proof that follows can name the
/// device. (The proof itself is the pair-proof ceremony, covered elsewhere.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_rebuilds_its_connection_connects_to_the_replacement_responder_bound() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rebuilt-live";
    let (first_offerer, _first_rx, first) = live_offerer(&conn, 1).await;
    conn.ensure_responder(pid, &first["data"]).await.expect("responder");
    conn.apply_signal(pid, first["data"].clone()).await;
    let bound = ("pwdev".to_string(), "secret-a".to_string());
    conn.links.get_mut(pid).expect("first link").expected_secret = Some(bound.clone());
    drop(first_offerer); // the peer rebuilt: its first connection never answers

    let (second_offerer, mut second_rx, second) = live_offerer(&conn, 2).await;
    conn.apply_signal(pid, second["data"].clone()).await;
    let responder = conn.links[pid].peer.clone().expect("replacement responder");
    assert_eq!(responder.remote_pc().await, Some(2));
    let mut done = responder.raw_pc().gathering_complete_promise().await;
    tokio::time::timeout(Duration::from_secs(20), done.recv()).await.expect("responder gathered");
    let answer = responder.raw_pc().local_description().await.expect("answer");
    second_offerer
        .handle_signal(json!({ "type": "description", "link": 2, "uid": "zz-me", "pc": 7, "description": answer }))
        .await
        .expect("answer applies");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !(second_offerer.is_connected() && responder.is_connected()) {
        let ev = tokio::time::timeout_at(deadline, second_rx.recv()).await.expect("never connected");
        assert!(ev.is_some(), "the offerer's event stream ended before it connected");
    }
    assert_eq!(
        conn.links[pid].expected_secret.as_ref(),
        Some(&bound),
        "the connected replacement does not hold the binding the dial gave its predecessor"
    );
}

/// A link whose peer still ANSWERS (verdict Up) is never torn down for an
/// offer its responder refuses: `drop_link`'s gate keeps it, with its peer
/// and transport. The refusal is logged; the offerer still has the working
/// link it is answering on. A link whose peer does not answer is replaced,
/// see `a_refused_offer_is_answered_by_a_fresh_responder`.
#[tokio::test]
async fn a_serving_link_never_gets_a_fresh_responder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-serving";
    let first = offer_from(&conn, pid, 2).await;
    conn.ensure_responder(pid, &first["data"]).await.expect("responder");
    conn.apply_signal(pid, first["data"].clone()).await;
    let old = conn.links[pid].peer.clone().expect("responder");
    let serving: Arc<dyn Transport> = FakeQuic::relay(0, 0);
    {
        let l = conn.links.get_mut(pid).unwrap();
        l.transport = Some(serving.clone());
        l.trusted = true;
        l.verified_name = Some("far".into());
    }
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(conn.link_liveness(pid), crate::link_manager::liveness::Liveness::Up { .. }),
        "fixture: the link must be Up"
    );

    let second = offer_from(&conn, pid, 1).await;
    conn.apply_signal(pid, second["data"].clone()).await;
    let link = &conn.links[pid];
    assert!(
        Arc::ptr_eq(link.peer.as_ref().expect("peer kept"), &old),
        "a serving link was rebuilt for a new-pc offer"
    );
    assert!(
        link.transport.as_ref().is_some_and(|t| Arc::ptr_eq(t, &serving)),
        "the serving transport was replaced"
    );
    assert!(!serving.is_dead(), "the serving transport was closed");
}

/// dovm, 2026-12-19: a tunlion-core client answered every offer ~20 s late,
/// after the attempt it answered was abandoned. Each late answer and its
/// trickled candidates counted as the sid making contact and lifted the
/// retirement its exhausted ladder had earned, so the next tick dialled it
/// again: a rebuild every ~17 s, forever. Only a signal that starts something
/// from the peer (an offer, a transport-offer or hint) is contact; an answer
/// or a candidate only continues one of OUR attempts.
#[tokio::test]
async fn only_a_signal_that_starts_an_attempt_lifts_a_retirement() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-answers-late";
    conn.retire_sid(pid, false);
    let answer = json!({ "type": "description", "pc": 3, "description": { "type": "answer", "sdp": "v=0" } });
    let cand = json!({ "type": "candidate", "pc": 3, "candidate": { "candidate": "candidate:1 1 udp 1 10.0.0.9 9 typ host" } });
    conn.note_sid_signal(pid, &answer);
    conn.note_sid_signal(pid, &cand);
    assert!(conn.sid_retired(pid), "a late answer or candidate for an abandoned attempt lifted the retirement");
    let offer = json!({ "type": "description", "pc": 4, "description": { "type": "offer", "sdp": "v=0" } });
    conn.note_sid_signal(pid, &offer);
    assert!(!conn.sid_retired(pid), "an offer from the sid is contact");
    conn.retire_sid(pid, false);
    conn.note_sid_signal(pid, &json!({ "type": "transport-offer", "v": 1, "addrs": [] }));
    assert!(!conn.sid_retired(pid), "a transport-offer from the sid is contact");
}

/// The owner's Mac and dovm, 2026-12-19: a fleet WebRTC link was Up, the
/// path dropped, and dovm (the offerer) rebuilt its peer connection, closing
/// the old one; the close never reached the Mac, so nothing latched the Mac's
/// data channel dead and its link still read as serving. Every later offer
/// from dovm carried a newer `pc` tag and went to the OLD responder as a
/// renegotiation, which `next_remote_fingerprint` refuses (each peer
/// connection has its own DTLS certificate): no answer, no candidates, for
/// as long as that dead link stayed, across every new Mac session. A newer
/// tag from the same (server-stamped) sid is the peer saying it abandoned the
/// connection this link rides, so it gets a fresh responder that answers.
#[tokio::test]
async fn a_newer_peer_connection_offer_is_answered_even_when_the_old_link_reads_serving() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-offerer-rebuilt";
    let first = offer_from(&conn, pid, 1).await;
    conn.ensure_responder(pid, &first["data"]).await.expect("responder");
    conn.apply_signal(pid, first["data"].clone()).await;
    let old = conn.links[pid].peer.clone().expect("first responder");
    // The far end vanished without a close: the transport is not latched dead.
    let stale: Arc<dyn Transport> = Rec::new("stale", &log);
    conn.links.get_mut(pid).unwrap().transport = Some(stale.clone());

    let second = offer_from(&conn, pid, 2).await;
    conn.apply_signal(pid, second["data"].clone()).await;
    let new = conn.links[pid].peer.clone().expect("a responder for the newer connection");
    assert!(!Arc::ptr_eq(&old, &new), "the newer offer went to the abandoned responder");
    assert_eq!(new.remote_pc().await, Some(2));
    let local = new.raw_pc().local_description().await.expect("the newer offer was never answered");
    assert_eq!(local.sdp_type.to_string(), "answer");
}

/// Refusal is not silence. An untagged sender (a browser, an older build)
/// that rebuilt its peer connection sends an offer the old responder must
/// refuse: a new connection has a new DTLS certificate, and the fingerprint
/// guard refuses a changed one on a live connection. That refusal used to be
/// a trace line and nothing else, so the sender waited out its watchdog for
/// an answer that never came, and retried into the same refusal. Now the
/// refusal is logged at info and the offer gets a fresh responder that
/// answers (a link whose peer still answers is kept by `drop_link`'s gate).
#[tokio::test]
async fn a_refused_offer_is_answered_by_a_fresh_responder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-untagged";
    let untag = |mut v: Value| {
        if let Some(d) = v["data"].as_object_mut() {
            d.remove("pc");
        }
        v
    };
    let first = untag(offer_from(&conn, pid, 1).await);
    conn.ensure_responder(pid, &first["data"]).await.expect("responder");
    conn.apply_signal(pid, first["data"].clone()).await;
    let old = conn.links[pid].peer.clone().expect("responder");
    assert_eq!(old.remote_pc().await, None);
    let second = untag(offer_from(&conn, pid, 2).await);
    conn.apply_signal(pid, second["data"].clone()).await;
    let now = conn.links[pid].peer.clone().expect("responder");
    assert!(!Arc::ptr_eq(&old, &now), "the refused offer was left on the old responder, unanswered");
    let local = now.raw_pc().local_description().await.expect("the refused offer was never answered");
    assert_eq!(local.sdp_type.to_string(), "answer");
}

/// The driver loops' shared SDP tail (`deliver_sdp_signal`, called by
/// recv dispatch, send engine and join after `ensure_responder`): during a
/// pending direct attempt the offer is held, not applied or dropped; with
/// no pending it is applied to the responder.
#[tokio::test]
async fn the_driver_sdp_tail_holds_during_a_pending_direct_attempt() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-driver-tail";
    expired_direct_pending(&mut conn, pid, Instant::now() + Duration::from_secs(30));
    let offer = offer_from(&conn, pid, 1).await;
    conn.ensure_responder(pid, &offer["data"]).await.expect("no error during a pending");
    assert!(!conn.links.contains_key(pid), "a responder was built during the pending");
    conn.deliver_sdp_signal(&offer).await;
    assert!(conn.direct.held_signals.get(pid).is_some_and(|h| h.has_offer), "the offer was not held");

    let other = "sid-driver-tail-nopending";
    let offer2 = offer_from(&conn, other, 1).await;
    conn.ensure_responder(other, &offer2["data"]).await.expect("responder");
    conn.deliver_sdp_signal(&offer2).await;
    assert!(!conn.direct.held_signals.contains_key(other), "held with no pending");
    let p = conn.links[other].peer.clone().expect("responder");
    assert!(p.raw_pc().local_description().await.is_some(), "the offer was not applied");
}

/// The upgrade adoption site discards a hold too.
#[tokio::test]
async fn upgrade_adoption_discards_a_held_offer() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-held";
    conn.direct.held_signals.insert(
        pid.to_string(),
        HeldSignals {
            since: Instant::now(),
            pc: Some(1),
            has_offer: true,
            signals: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );
    let t: Arc<dyn Transport> = Rec::new("upgrade", &log);
    let attempt = t.attempt_id().unwrap();
    let adopted = conn.adopt_direct_transport(
        pid,
        t,
        "direct-quic",
        attempt,
        Some(("peer".into(), "secret".into())),
        None,
        Some(DirectAuth::device(1, "peer", "secret")),
        None,
    );
    assert!(matches!(adopted, DirectAdoption::Adopted { .. }));
    assert!(!conn.direct.held_signals.contains_key(pid), "upgrade adopted but the offer stayed held");
}

/// A hold whose direct attempt ended with nothing built to take it is
/// purged by the next reaper call; one still pending is kept.
#[tokio::test]
async fn an_orphan_hold_is_purged_by_the_reaper() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-orphan";
    let live = "sid-still-pending";
    expired_direct_pending(&mut conn, live, Instant::now() + Duration::from_secs(30));
    for p in [pid, live] {
        conn.direct.held_signals.insert(
            p.to_string(),
            HeldSignals {
                since: Instant::now(),
                pc: None,
                has_offer: true,
                signals: std::collections::VecDeque::new(),
                bytes: 0,
            },
        );
    }
    let _ = conn.expired_direct();
    assert!(!conn.direct.held_signals.contains_key(pid), "an orphan hold survived the reaper");
    assert!(conn.direct.held_signals.contains_key(live), "a pending's hold was purged");
}

/// A fleet one-shot's direct connection usually replaces the unverified
/// WebRTC link already held for the same signaling id. Adoption must not
/// turn that into a pair-trusted link: `trusted` is what makes
/// `is_sibling_link()` false, and then the target ignores the owner grant
/// for the device its certificate just named (observed as "shell not
/// granted to 'bravo' here" on an otherwise verified direct link).
#[tokio::test]
async fn fleet_direct_adoption_over_webrtc_does_not_gain_pair_trust() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-fleet-oneshot-adopt";
    code_link(&mut conn, pid, Rec::new("webrtc", &log));

    let t: Arc<dyn Transport> = Rec::new("direct", &log);
    let attempt = t.attempt_id().unwrap();
    let mut pending = direct_pending_with(attempt, (crate::limits::FLEET_LINK_NAME, "fleet-rv"));
    pending.fleet = true;
    pending.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.into(), pending);

    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), "direct-quic"),
        DirectAdoption::Adopted { attempt: seen, .. } if seen == attempt
    ));
    let link = &conn.links[pid];
    assert!(
        Arc::ptr_eq(link.transport.as_ref().unwrap(), &t),
        "adopted fleet direct transport was discarded for its live WebRTC predecessor"
    );
    assert!(link.direct, "the fleet transport was not installed");
    assert!(
        !link.trusted,
        "fleet direct adoption inherited pair trust from the unverified WebRTC link"
    );
    assert!(
        link.verified_name.is_none(),
        "fleet direct adoption minted a petname before fleet-hello"
    );
}

/// An authorized upgrade adopts the verified standby exactly once.
#[tokio::test]
async fn authorized_perform_upgrade_succeeds() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-authorized";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "peer", "peer", serving);
    link.generation = 7;
    link.expected_secret = Some(("peer".into(), "secret".into()));
    link.identity_device_pub = Some([7; 32]);
    link.identity_state = IdentityState::Resolved;
    link.identity_binding = BindingStrength::Proven;
    link.trusted = false;
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let attempt = incoming.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(attempt);
    probe.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(!incoming.is_dead());
    assert!(conn.links[pid].direct);
    assert!(Arc::ptr_eq(conn.links[pid].transport.as_ref().unwrap(), &incoming));
    // Order fix: the relay commitment clears only at the proven edge, and
    // the probe entry stays while the switch is pending.
    assert!(conn.resil.relay_committed.contains(pid));
    assert!(conn.resil.upgrade_probe.contains_key(pid));
    assert!(!conn.direct_pending.contains_key(pid));
    assert!(conn.is_active(pid));
    // The carried identity (Inferred after the adopt downgrade) is the
    // release identity; heartbeat ACKs then take the verdict Up.
    assert_eq!(conn.links[pid].identity_binding, BindingStrength::Inferred);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    conn.tick_upgrade_prober().await;
    assert!(!conn.resil.relay_committed.contains(pid));
    assert!(!conn.resil.upgrade_probe.contains_key(pid));
}


/// The relay->direct upgrade carries the serving link's authenticated
/// identity across the swap: the standby was dialed with the pair secret for
/// this same pid and passed `check_direct_ready`, so the device key the relay
/// link resolved is this peer's key on the new link too (downgraded to
/// Inferred: the proof was made over the old transport). Without the carry
/// the adopted link reads Pending/None, `peer_device_key` is `None`, and the
/// receiver's daemon gate declines the sender's resume re-offer on the new
/// link with NOCHAIN before identity re-resolves there (the relay-upgrade
/// gate's missing-file shape: upgrade banner, then the file never lands).
#[tokio::test]
async fn upgrade_carries_authenticated_identity_across_the_swap() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-identity";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "peer", "peer", serving);
    link.generation = 7;
    link.expected_secret = Some(("peer".into(), "secret".into()));
    link.identity_device_pub = Some([7; 32]);
    link.identity_state = IdentityState::Resolved;
    link.identity_binding = BindingStrength::Proven;
    // A WebRTC relay link stands trusted=false (its identity rides the
    // cert/proof, not the pair-trusted flag); the carry must still land.
    link.trusted = false;
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let attempt = incoming.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(attempt);
    probe.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(conn.links[pid].direct, "the upgrade did not adopt the standby");
    assert_eq!(
        conn.authenticated_device_key(pid),
        Some([7; 32]),
        "the adopted link lost the serving link's authenticated device key"
    );
    assert_ne!(
        conn.links[pid].identity_binding,
        BindingStrength::Proven,
        "the old transport's proof must not read as proven on the new transport"
    );
}

/// When the serving (relay) link never resolved an identity, the upgrade
/// adoption resolves it from the pair record at adopt time, synchronously:
/// the adopted link's `verified_name` is the pair-secret-authenticated name
/// for this pid, and resolve-at-adopt is what every other adoption path does
/// in its ChannelReady handler. Leaving it Pending until that handler runs
/// loses the race against the sender's resume re-offer on the new transport:
/// the offer is dequeued first, `peer_device_key` reads `None`, and the
/// daemon gate declines the resume with NOCHAIN (the relay-upgrade gate's
/// missing-file shape). Resolving in `adopt_direct_transport` makes the
/// answer independent of event-queue order.
#[tokio::test]
async fn upgrade_adoption_resolves_identity_from_the_record_at_adopt() {
    let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
    let cert =
        filament_id::DeviceCert::certify_with(&owner, [0x41; 32], filament_id::now_secs(), 3600).unwrap();
    let host = Arc::new(TestHost {
        devices: vec![("peer".into(), "secret".into())],
        certs: vec![("peer".to_string(), cert.clone())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-resolve";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "peer", "peer", serving);
    link.generation = 7;
    link.expected_secret = Some(("peer".into(), "secret".into()));
    link.trusted = false;
    // Identity deliberately left Pending/None, as a relay link that never
    // completed the WebRTC-path identity exchange stands.
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let attempt = incoming.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(attempt);
    probe.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(conn.links[pid].direct, "the upgrade did not adopt the standby");
    assert_eq!(
        conn.authenticated_device_key(pid),
        Some(cert.device_pub),
        "the adopted link did not resolve the record's device key at adopt time"
    );
    assert_eq!(
        conn.links[pid].identity_binding,
        BindingStrength::Inferred,
        "record resolution is Inferred, never Proven possession"
    );
}

/// Upgrade adoption adopts the exact attempt under a DEVICE authorization,
/// and a non-device adoption remains safe.
#[tokio::test]
async fn upgrade_adoption_adopts_its_attempt_under_any_authorization() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-key";
    let t: Arc<dyn Transport> = Rec::new("upgrade", &log);
    let attempt = t.attempt_id().unwrap();
    let adopted = conn.adopt_direct_transport(
        pid,
        t,
        "direct-quic",
        attempt,
        Some(("peer".into(), "secret".into())),
        None,
        Some(DirectAuth::device(1, "peer", "secret")),
        None,
    );
    assert!(matches!(
        adopted,
        DirectAdoption::Adopted { attempt: seen } if seen == attempt
    ));
    let no_key_pid = "sid-upgrade-no-key";
    let no_key: Arc<dyn Transport> = Rec::new("no-key", &log);
    let no_key_attempt = no_key.attempt_id().unwrap();
    assert!(matches!(
        conn.adopt_direct_transport(
            no_key_pid,
            no_key,
            "direct-quic",
            no_key_attempt,
            None,
            None,
            Some(DirectAuth::ephemeral(2)),
            None,
        ),
        DirectAdoption::Adopted { .. }
    ));
    assert!(conn.links.contains_key(no_key_pid));
}

/// A queued ready for the revoked old attempt cannot consume the newer
/// same-pid pending; that pending can still adopt its own exact attempt.
#[tokio::test]
async fn old_revoked_ready_cannot_consume_new_same_pid_pending() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-old-ready-new-pending";
    let old: Arc<dyn Transport> = Rec::new("old", &log);
    let old_attempt = old.attempt_id().unwrap();
    let mut old_pending = direct_pending_with(old_attempt, ("dev", "old-secret"));
    old_pending.auth = DirectAuth::device(1, "dev", "old-secret");
    conn.direct_pending.insert(pid.into(), old_pending);
    let mut dropped = HashSet::new();
    dropped.insert("old-secret".into());
    conn.invalidate_peers(&[], &dropped);
    let new: Arc<dyn Transport> = Rec::new("new", &log);
    let new_attempt = new.attempt_id().unwrap();
    let mut new_pending = direct_pending_with(new_attempt, ("dev", "new-secret"));
    new_pending.auth = DirectAuth::device(8, "dev", "new-secret");
    conn.direct_pending.insert(pid.into(), new_pending);
    assert!(matches!(
        conn.adopt_direct(pid, old, "direct-quic"),
        DirectAdoption::Rejected
    ));
    assert!(conn.direct_pending.contains_key(pid));
    assert!(matches!(
        conn.adopt_direct(pid, new, "direct-quic"),
        DirectAdoption::Adopted { attempt, .. } if attempt == new_attempt
    ));
}

/// Newer same-pid probe and promotion attempts survive retirement of an
/// older pending, including their source registration.
#[tokio::test]
async fn newer_same_pid_probe_and_promotion_survive_old_retirement() {
    let host = Arc::new(TestHost {
        devices: vec![("dev".into(), "new-secret".into())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-newer-same-pid";
    let old: Arc<dyn Transport> = Rec::new("old", &log);
    let mut link = direct_link(pid, "dev", "dev", old);
    link.generation = 7;
    link.expected_secret = Some(("dev".into(), "old-secret".into()));
    conn.links.insert(pid.into(), link);
    let old_attempt = net::AttemptId::next();
    let mut pending = direct_pending_with(old_attempt, ("dev", "old-secret"));
    pending.auth = DirectAuth::device(7, "dev", "old-secret");
    conn.direct_pending.insert(pid.into(), pending);
    let newer_attempt = net::AttemptId::next();
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(newer_attempt);
    probe.auth = Some(DirectAuth::device(9, "dev", "new-secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    let mut promotion = PromoteState::new(PromoteRole::Lead);
    promotion.attempt = Some(newer_attempt);
    promotion.auth = Some(DirectAuth::device(9, "dev", "new-secret"));
    conn.promote.entries.insert(pid.into(), promotion);
    let source = net::SourceId::next();
    conn.sources.pending_sources.insert(
        source,
        PendingSource {
            pid: pid.into(),
            attempt: Some(newer_attempt),
            at: Instant::now(),
            events: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );
    let mut dropped = HashSet::new();
    dropped.insert("old-secret".into());
    conn.invalidate_peers(&[(pid.into(), "dev".into())], &dropped);
    assert!(!conn.direct_pending.contains_key(pid));
    assert!(conn.direct.retired_attempts.contains_key(&old_attempt));
    assert_eq!(
        conn.resil.upgrade_probe.get(pid).and_then(|p| p.token),
        Some(newer_attempt)
    );
    assert_eq!(
        conn.promote.entries.get(pid).and_then(|p| p.attempt),
        Some(newer_attempt)
    );
    assert!(conn.sources.pending_sources.contains_key(&source));
}

/// drop_link retires only the removed link attempt and leaves a newer
/// same-pid pending, probe, and source untouched.
#[tokio::test]
async fn exact_drop_link_preserves_unrelated_new_state() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-drop-exact";
    let old: Arc<dyn Transport> = Rec::new("old", &log);
    let old_attempt = old.attempt_id().unwrap();
    let mut link = direct_link(pid, "dev", "dev", old);
    link.generation = 7;
    link.attempt = Some(old_attempt);
    conn.links.insert(pid.into(), link);
    let newer_attempt = net::AttemptId::next();
    let mut pending = direct_pending_with(newer_attempt, ("dev", "new-secret"));
    pending.auth = DirectAuth::device(9, "dev", "new-secret");
    conn.direct_pending.insert(pid.into(), pending);
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(newer_attempt);
    probe.auth = Some(DirectAuth::device(9, "dev", "new-secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    let source = net::SourceId::next();
    conn.sources.pending_sources.insert(
        source,
        PendingSource {
            pid: pid.into(),
            attempt: Some(newer_attempt),
            at: Instant::now(),
            events: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(conn.direct.retired_attempts.contains_key(&old_attempt));
    assert!(conn.direct_pending.contains_key(pid));
    assert!(conn.resil.upgrade_probe.contains_key(pid));
    assert!(conn.sources.pending_sources.contains_key(&source));
}

/// Promotion staging rejects source-less, different-Arc-same-attempt,
/// revoked, and retired readiness before any source or held state mutation.
#[tokio::test]
async fn promotion_helpers_reject_before_mutation() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-promo-prevalidate";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    conn.links
        .insert(pid.into(), relay_link(pid, "peer", "peer", serving.clone()));
    conn.active = Some(pid.into());
    let attempt = net::AttemptId::next();
    let mut pending = direct_pending_with(attempt, ("peer", "secret"));
    pending.ephemeral = true;
    pending.auth = DirectAuth::device(1, "peer", "secret");
    conn.direct_pending.insert(pid.into(), pending);
    let mut promotion = PromoteState::new(PromoteRole::Lead);
    promotion.attempt = Some(attempt);
    promotion.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.promote.entries.insert(pid.into(), promotion);
    let held: Arc<dyn Transport> = Rec::with_attempt("held", &log, attempt);
    conn.promote.entries.get_mut(pid).unwrap().standby = Some((held.clone(), "direct-quic"));
    let no_source: Arc<dyn Transport> = Rec::without_source("nosource", &log, attempt);
    conn.stash_upgrade_standby(pid, no_source.clone(), "direct-quic");
    assert!(no_source.is_dead());
    let different: Arc<dyn Transport> = Rec::with_attempt("different", &log, attempt);
    conn.stash_upgrade_standby(pid, different.clone(), "direct-quic");
    assert!(different.is_dead());
    assert!(!held.is_dead());
    conn.promote.entries.get_mut(pid).unwrap().standby = None;
    conn.builds.revoked_bindings.insert("secret".into());
    let revoked: Arc<dyn Transport> = Rec::with_attempt("revoked", &log, attempt);
    conn.stash_upgrade_standby(pid, revoked.clone(), "direct-quic");
    assert!(revoked.is_dead());
    conn.builds.revoked_bindings.remove("secret");
    conn.direct.retired_attempts.insert(
        attempt,
        RetiredAttempt::new(pid),
    );
    let retired: Arc<dyn Transport> = Rec::with_attempt("retired", &log, attempt);
    conn.stash_upgrade_standby(pid, retired.clone(), "direct-quic");
    assert!(retired.is_dead());
    assert!(conn.promote.entries.contains_key(pid));
    assert!(conn.direct_pending.contains_key(pid));
    assert!(conn.sources.pending_sources.values().all(|p| p.pid != pid));
    assert!(conn.is_active(pid));
    assert!(conn.links.contains_key(pid));
}

/// A handed promotion does not accept a new standby, and a rejected stash
/// leaves no orphan pending source.
#[tokio::test]
async fn handed_promotion_duplicate_leaves_no_orphan() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-promo-handed";
    let attempt = net::AttemptId::next();
    let mut pending = direct_pending_with(attempt, ("peer", "secret"));
    pending.ephemeral = true;
    pending.auth = DirectAuth::device(1, "peer", "secret");
    conn.direct_pending.insert(pid.into(), pending);
    let mut promotion = PromoteState::new(PromoteRole::Follow);
    promotion.handed = true;
    promotion.attempt = Some(attempt);
    promotion.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.promote.entries.insert(pid.into(), promotion);
    let incoming: Arc<dyn Transport> = Rec::with_attempt("incoming", &log, attempt);
    conn.stash_upgrade_standby(pid, incoming.clone(), "direct-quic");
    assert!(incoming.is_dead());
    assert!(conn.promote.entries.get(pid).is_some_and(|p| p.handed));
    assert!(conn.sources.pending_sources.values().all(|p| p.pid != pid));
}

/// A dead primary can be replaced atomically: the new epoch installs the
/// incoming Arc, attempt and source.
#[tokio::test]
async fn a_changed_primary_is_replaced_whole() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-primary-replace";
    let old_primary: Arc<dyn Transport> = Rec::new("old-primary", &log);
    let old_source = old_primary.source_id().unwrap();
    let old_attempt = net::AttemptId::next();
    let mut link = direct_link(pid, "peer", "peer", old_primary.clone());
    link.source = old_source;
    link.attempt = Some(old_attempt);
    link.generation = 7;
    conn.links.insert(pid.into(), link);
    old_primary.force_close();
    let new_primary: Arc<dyn Transport> = Rec::new("new-primary", &log);
    let new_attempt = new_primary.attempt_id().unwrap();
    let new_source = new_primary.source_id().unwrap();
    conn.direct_pending.insert(
        pid.into(),
        direct_pending_with(new_attempt, ("peer", "secret")),
    );
    assert!(matches!(
        conn.adopt_direct(pid, new_primary.clone(), "direct-quic"),
        DirectAdoption::Adopted { attempt, .. } if attempt == new_attempt
    ));
    assert!(Arc::ptr_eq(conn.links[pid].transport.as_ref().unwrap(), &new_primary));
    assert_eq!(conn.links[pid].attempt, Some(new_attempt));
    assert_eq!(conn.links[pid].source, new_source);
    assert!(!new_primary.is_dead());
}

/// A live different-attempt primary is rejected before mutation; the old
/// primary, source authority, and epoch stay exact and the incoming
/// transport is discarded.
#[tokio::test]
async fn live_different_attempt_primary_is_rejected_without_hybrid() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-primary-live-reject";
    let old_primary: Arc<dyn Transport> = Rec::new("old-primary", &log);
    let old_source = old_primary.source_id().unwrap();
    let old_attempt = net::AttemptId::next();
    let mut link = direct_link(pid, "peer", "peer", old_primary.clone());
    link.source = old_source;
    link.attempt = Some(old_attempt);
    link.generation = 7;
    conn.links.insert(pid.into(), link);
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let incoming_attempt = incoming.attempt_id().unwrap();
    conn.direct_pending.insert(
        pid.into(),
        direct_pending_with(incoming_attempt, ("peer", "secret")),
    );
    assert!(matches!(
        conn.adopt_direct(pid, incoming.clone(), "direct-quic"),
        DirectAdoption::Rejected
    ));
    let link = &conn.links[pid];
    assert!(Arc::ptr_eq(link.transport.as_ref().unwrap(), &old_primary));
    assert_eq!(link.attempt, Some(old_attempt));
    assert_eq!(link.source, old_source);
    assert_eq!(link.generation, 7);
    assert!(!old_primary.is_dead());
    assert!(conn.direct_pending.contains_key(pid));
    await_path_close(&mut conn, pid, incoming.as_ref()).await;
}

/// A LAN reservation carries the exact checked attempt and authenticated
/// device binding. It adopts once, consumes only that reservation, is the
/// pair (trusted, named, `OwnerDevice`) while its binding
/// is live, and a duplicate Arc is harmless.
#[tokio::test]
async fn lan_reservation_adopts_once_and_duplicate_is_harmless() {
    let host = Arc::new(TestHost {
        devices: vec![("dev".into(), "secret".into())],
        transfer_allowed: true,
        ceilings: vec![("dev".to_string(), vec!["transfer".to_string()])],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lan-owned";
    let t: Arc<dyn Transport> =
        Rec::with_attempt("lan", &log, net::AttemptId::next());
    let attempt = t.attempt_id().unwrap();
    conn.seed_lan(pid, "dev", "secret", false, attempt);
    assert_eq!(
        conn.direct_pending.get(pid).map(|pending| pending.attempt),
        Some(attempt)
    );
    assert!(matches!(
        conn.direct_pending.get(pid).map(|pending| pending.auth.domain),
        Some(DirectAuthDomain::Lan)
    ));
    let other = "sid-lan-unrelated";
    conn.direct_pending.insert(
        other.into(),
        direct_pending_with(net::AttemptId::next(), ("dev", "secret")),
    );
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(net::AttemptId::next());
    probe.auth = Some(DirectAuth::device(1, "dev", "secret"));
    conn.resil.upgrade_probe.insert(other.into(), probe);
    conn.builds.pending_bindings
        .insert("sid-lan-provision".into(), ("dev".into(), "secret".into()));

    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Adopted { attempt: seen } if seen == attempt
    ));
    let link = &conn.links[pid];
    assert_eq!(link.direct_route, filament_transport::lan::ROUTE_LAN);
    assert!(link.trusted, "a LAN link to a live paired device was not the pair");
    assert_eq!(link.verified_name.as_deref(), Some("dev"));
    assert!(link.expected_secret.is_none());
    assert_eq!(
        link.lan_binding.as_ref().and_then(|b| b.device.clone()),
        Some(("dev".to_string(), "secret".to_string())),
        "the authenticated LAN device binding was lost"
    );
    assert!(!t.is_dead());
    assert!(!conn.direct_pending.contains_key(pid), "LAN reservation survived adoption");
    assert!(conn.direct_pending.contains_key(other));
    assert!(conn.resil.upgrade_probe.contains_key(other));
    assert!(conn.builds.pending_bindings.contains_key("sid-lan-provision"));
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Duplicate
    ));
    assert!(!t.is_dead(), "duplicate LAN ready closed the live transport");

    // The existing-link update path must clear the same field, not restore
    // it after the LAN exemption. A dead serving transport forces that path.
    let existing_pid = "sid-lan-existing";
    let dead: Arc<dyn Transport> = Rec::new("dead-serving", &log);
    let mut existing = relay_link(existing_pid, "dev", "dev", dead.clone());
    existing.expected_secret = Some(("dev".into(), "secret".into()));
    dead.force_close();
    conn.links.insert(existing_pid.into(), existing);
    let lan_existing: Arc<dyn Transport> =
        Rec::with_attempt("lan-existing", &log, net::AttemptId::next());
    let lan_existing_attempt = lan_existing.attempt_id().unwrap();
    conn.seed_lan(existing_pid, "dev", "secret", false, lan_existing_attempt);
    assert!(matches!(
        conn.adopt_direct(existing_pid, lan_existing.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Adopted { attempt, .. } if attempt == lan_existing_attempt
    ));
    assert!(
        conn.links[existing_pid].expected_secret.is_none(),
        "existing-link LAN adoption restored a device binding"
    );
    assert_eq!(
        conn.links[existing_pid]
            .lan_binding
            .as_ref()
            .and_then(|b| b.device.clone()),
        Some(("dev".to_string(), "secret".to_string()))
    );
    assert!(Arc::ptr_eq(
        conn.links[existing_pid].transport.as_ref().unwrap(),
        &lan_existing
    ));
    // Both paths give the pair link's principal and trust, resolved from
    // the record exactly as a pair link is, not the empty delegated
    // ceiling that refused the forward a granted pair carries.
    for owned in [pid, existing_pid] {
        let link = &conn.links[owned];
        assert!(link.trusted, "LAN adoption of {owned} was not the pair");
        assert_eq!(link.verified_name.as_deref(), Some("dev"));
        assert!(
            matches!(&link.principal_kind, PrincipalKind::OwnerDevice),
            "LAN adoption of {owned} did not carry the pair principal"
        );
    }

    // A LAN fleet reservation keeps its name for dedup but exposes NO
    // device binding: the shared rendezvous secret never becomes one.
    let fleet_pid = "sid-lan-fleet";
    let fleet_lan: Arc<dyn Transport> =
        Rec::with_attempt("lan-fleet", &log, net::AttemptId::next());
    let fleet_lan_attempt = fleet_lan.attempt_id().unwrap();
    conn.seed_lan(fleet_pid, "fleet", "fleet-rv", true, fleet_lan_attempt);
    assert!(matches!(
        conn.adopt_direct(fleet_pid, fleet_lan, filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Adopted { .. }
    ));
    assert!(!conn.links[fleet_pid].trusted, "a fleet LAN reservation was trusted");
    assert!(conn.links[fleet_pid].verified_name.is_none());
    let fleet_binding = conn.links[fleet_pid].lan_binding.as_ref().unwrap();
    assert_eq!(fleet_binding.name, "fleet");
    assert!(fleet_binding.device.is_none());
    assert!(conn.links[fleet_pid].expected_secret.is_none());
    assert!(conn.links[fleet_pid].device_secret().is_none());
    assert!(
        matches!(
            &conn.links[fleet_pid].principal_kind,
            PrincipalKind::Delegated { caps } if caps.is_empty()
        ),
        "a fleet reservation must never inherit a device ceiling"
    );
    let auth = DirectAuth::lan_device(1, "dev", "secret");
    assert!(auth.device_binding.is_some());
}

/// A fleet LAN dial is answered by whichever member holds the address it
/// dialed (the fleet secret is every member's), so the name it was dialed
/// for is never the name the link is filed under: the Mac's daemon filed a
/// link that authenticated as dovm under "build-1" (2026-12-30; build-1
/// announces its docker bridge 172.17.0.1, which dovm carries too). The dial
/// target stands for the device only until the link's hello names who
/// answered; after that nothing on the link names build-1.
#[tokio::test]
async fn a_fleet_lan_link_is_filed_under_who_answered_not_who_was_dialed() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lan-fleet-dialed";
    let t: Arc<dyn Transport> = Rec::with_attempt("lan-fleet-dialed", &log, net::AttemptId::next());
    let attempt = t.attempt_id().unwrap();
    conn.seed_lan(pid, "build-1", "fleet-rv", true, attempt);
    assert!(matches!(
        conn.adopt_direct(pid, t, filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Adopted { .. }
    ));
    let link = &conn.links[pid];
    assert_ne!(link.name, "build-1", "the link was filed under the name it was dialed for");
    assert_ne!(link.info["name"], "build-1", "its presence entry names the dial target");
    // Unverified, the dial target stands for the device (dedup, a hold, the
    // display label of a link still being dialed).
    assert_eq!(link.label(), "build-1");
    assert_eq!(link.lan_reservation_name(), Some("build-1"));
    assert!(link_mentions_peer(link, "build-1"));

    // Its hello verifies a different member.
    let link = conn.links.get_mut(pid).unwrap();
    link.verified_name = Some("dovm".into());
    link.identity_device_pub = Some([0x3d; 32]);
    let link = &conn.links[pid];
    assert_eq!(link.lan_reservation_name(), None, "the refuted dial target still names the link");
    assert!(!link_mentions_peer(link, "build-1"), "a request for build-1 would wait on dovm's link");
    assert!(link_mentions_peer(link, "dovm"));
    assert_eq!(link.label(), "dovm");
    conn.note_recent_drop(link, "test", true);
    let drops = conn.recently_dropped.lock().unwrap();
    assert!(
        !drops.iter().any(|d| d.names.iter().any(|n| n == "build-1")),
        "a drop of dovm's link was recorded under build-1"
    );
}

/// A live LAN link is deduped by its authenticated reservation. Its exact
/// device binding drives
/// revocation, while a dead LAN link no longer dedups and unrelated device
/// or fleet links survive the LAN link's removal.
#[tokio::test]
async fn lan_binding_dedups_and_drives_revocation_only_for_its_device() {
    use crate::recv::revocation::{facts_for, link_must_close};
    let host = Arc::new(TestHost {
        devices: vec![
            ("dev".into(), "secret".into()),
            ("other".into(), "other-secret".into()),
        ],
        transfer_allowed: true,
        ceilings: vec![("dev".to_string(), vec!["transfer".to_string()])],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lan-live";
    let t: Arc<dyn Transport> = Rec::with_attempt("lan-live", &log, net::AttemptId::next());
    let attempt = t.attempt_id().unwrap();
    conn.seed_lan(pid, "dev", "secret", false, attempt);
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Adopted { .. }
    ));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(conn.links[pid].trusted);
    assert_eq!(conn.links[pid].verified_name.as_deref(), Some("dev"));
    assert!(conn.links[pid].expected_secret.is_none());
    assert_eq!(
        conn.links[pid].lan_binding.as_ref().and_then(|b| b.device.clone()),
        Some(("dev".to_string(), "secret".to_string()))
    );
    assert!(conn.has_link_to("dev"));
    assert!(conn.has_link_to("DEV"));

    let other: Arc<dyn Transport> = Rec::new("other", &log);
    let mut other_link = relay_link("sid-other-device", "other", "other", other);
    other_link.expected_secret = Some(("other".into(), "other-secret".into()));
    conn.links.insert("sid-other-device".into(), other_link);
    let fleet: Arc<dyn Transport> = Rec::new("fleet", &log);
    let mut fleet_link = direct_link("sid-fleet", "fleet", "fleet", fleet);
    fleet_link.expected_secret = Some(("fleet".into(), "fleet-rv".into()));
    conn.links.insert("sid-fleet".into(), fleet_link);

    let mut forgotten = HashSet::new();
    forgotten.insert("secret".to_string());
    let never = |_: &[u8; 32]| false;
    assert!(link_must_close(&facts_for(&conn, pid), &forgotten, &never));
    assert!(!link_must_close(&facts_for(&conn, "sid-other-device"), &forgotten, &never));
    assert!(!link_must_close(&facts_for(&conn, "sid-fleet"), &forgotten, &never));

    t.force_close();
    conn.observe_heartbeats();
    assert!(!conn.has_link_to("dev"), "a dead LAN link still deduped");
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(!conn.links.contains_key(pid));
    assert!(conn.links.contains_key("sid-other-device"));
    assert!(conn.links.contains_key("sid-fleet"));
}

/// A retired LAN attempt cannot resurrect, and a withdrawn LAN link retires
/// its exact attempt for a queued duplicate.
#[tokio::test]
async fn retired_lan_attempt_cannot_resurrect() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lan-retired";
    let t: Arc<dyn Transport> =
        Rec::with_attempt("lan", &log, net::AttemptId::next());
    let attempt = t.attempt_id().unwrap();
    conn.seed_lan(pid, "dev", "secret", false, attempt);
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Adopted { .. }
    ));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(conn.direct.retired_attempts.contains_key(&attempt));
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Rejected
    ));
    assert!(!conn.links.contains_key(pid));

    let fresh_pid = "sid-lan-already-retired";
    let fresh: Arc<dyn Transport> =
        Rec::with_attempt("lan-retired", &log, net::AttemptId::next());
    let fresh_attempt = fresh.attempt_id().unwrap();
    conn.seed_lan(fresh_pid, "dev", "secret", false, fresh_attempt);
    conn.direct.retired_attempts.insert(
        fresh_attempt,
        RetiredAttempt::new(fresh_pid),
    );
    assert!(matches!(
        conn.adopt_direct(fresh_pid, fresh.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Rejected
    ));
    await_path_close(&mut conn, fresh_pid, fresh.as_ref()).await;
    assert!(!conn.links.contains_key(fresh_pid));
}

/// A FULL retirement drain refuses new direct attempts, but not the relay
/// recovery or the no-op returns, which consume no drain capacity. With
/// the check first, a relay-committed peer with no link was refused its
/// relay re-establish whenever the drain was full, and stayed disconnected.
#[tokio::test]
async fn a_full_drain_still_re_establishes_a_relay_committed_peer() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("peer".into(), "pair-secret".into()), ("peer2".into(), "pair-secret-2".into())],
        ..TestHost::default()
    })).await;
    conn.direct_ok = true;
    let log = Arc::new(crate::host::VecLog::new());
    conn.log = log.clone() as Arc<dyn LogSink>;
    // Live producers: the backstop cannot reap any of them.
    for _ in 0..MAX_RETIRED_ATTEMPTS {
        conn.direct.retired_attempts
            .insert(net::AttemptId::next(), RetiredAttempt::new("sid-other"));
    }
    let pid = "sid-relay";
    // Present: a rebuild is made only from a roster entry.
    conn.roster.insert(pid.to_string(), json!({ "id": pid, "name": "peer", "uid": "uid-relay" }));
    conn.resil.relay_committed.insert(pid.into());
    conn.start_direct(pid, "pair-secret").await;
    assert!(
        conn.links.contains_key(pid),
        "the relay re-establish was refused by a full drain"
    );
    assert!(!conn.direct_pending.contains_key(pid), "a direct attempt was armed");
    let lines = log.take();
    assert!(
        !lines.iter().any(|(_, l)| l.contains("retirement drain capacity full")),
        "the relay recovery was counted as a refused direct attempt: {lines:?}"
    );

    // A peer that is NOT relay-committed is still refused, before any
    // pending exists: the drain bound itself is unchanged.
    let other = "sid-direct";
    conn.start_direct(other, "pair-secret-2").await;
    assert!(!conn.direct_pending.contains_key(other), "a full drain armed a direct attempt");
    assert!(
        log.take().iter().any(|(_, l)| l.contains(&format!(
            "direct attempt for {other} refused: retirement drain capacity full"
        ))),
        "the full drain did not refuse the direct attempt"
    );
}

/// The capacity backstop reaps a tombstone by age only once its producer
/// is terminal. A drained tombstone past the TTL is reaped (its drain event
/// was lost); an undrained one past the TTL is kept, because its producer
/// may still emit a ready; a drained one inside the TTL is kept, because
/// its barrier may still be queued.
#[tokio::test]
async fn only_a_drained_tombstone_is_reaped_past_its_ttl() {
    let (mut conn, _far, _rx) = test_conn().await;
    let drained_old = net::AttemptId::next();
    let live_old = net::AttemptId::next();
    let drained_young = net::AttemptId::next();
    let at = Instant::now();
    let tombstone = |drained: bool| RetiredAttempt {
        pid: "sid-retired".into(),
        at,
        drained: Arc::new(AtomicBool::new(drained)),
    };
    conn.direct.retired_attempts.insert(drained_old, tombstone(true));
    conn.direct.retired_attempts.insert(live_old, tombstone(false));
    conn.reap_drained_tombstones(at + RETIRED_TOMBSTONE_TTL / 2);
    assert_eq!(conn.direct.retired_attempts.len(), 2, "nothing is reaped inside the TTL");

    conn.direct.retired_attempts.insert(drained_young, RetiredAttempt {
        pid: "sid-retired".into(),
        at: at + RETIRED_TOMBSTONE_TTL,
        drained: Arc::new(AtomicBool::new(true)),
    });
    conn.reap_drained_tombstones(at + RETIRED_TOMBSTONE_TTL + Duration::from_secs(1));
    assert!(
        !conn.direct.retired_attempts.contains_key(&drained_old),
        "a drained tombstone past its TTL must be reaped"
    );
    assert!(
        conn.direct.retired_attempts.contains_key(&live_old),
        "a tombstone whose producer is still live must keep its slot past the TTL"
    );
    assert!(
        conn.direct.retired_attempts.contains_key(&drained_young),
        "a drained tombstone inside its TTL must be kept"
    );
}

/// The drain task marks a tombstone drained only after the producer's
/// handle has returned. A producer still running leaves it undrained.
#[tokio::test]
async fn retire_marks_drained_only_after_the_producer_is_terminal() {
    let (mut conn, _far, _rx) = test_conn().await;
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let producer = tokio::spawn(async move {
        let _ = released.await;
    });
    let attempt = net::AttemptId::next();
    conn.retire_attempt("sid-producer", attempt, Some(producer));
    let drained = conn.direct.retired_attempts[&attempt].drained.clone();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !drained.load(Ordering::Acquire),
        "a live producer must leave its tombstone undrained"
    );
    let _ = release.send(());
    tokio::time::timeout(Duration::from_secs(5), async {
        while !drained.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a finished producer must mark its tombstone drained");

    let sync_attempt = net::AttemptId::next();
    conn.retire_attempt("sid-sync", sync_attempt, None);
    assert!(
        conn.direct.retired_attempts[&sync_attempt].drained.load(Ordering::Acquire),
        "a retirement with no async producer is drained at once"
    );
}

/// A LAN reservation must match its exact attempt, and a forgotten device
/// secret cannot be reused by a queued ready even though the LAN pid is new.
#[tokio::test]
async fn lan_mismatch_and_forgotten_secret_reject() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lan-mismatch";
    let reserved: Arc<dyn Transport> =
        Rec::with_attempt("reserved", &log, net::AttemptId::next());
    let reserved_attempt = reserved.attempt_id().unwrap();
    conn.seed_lan(pid, "dev", "secret", false, reserved_attempt);
    let incoming: Arc<dyn Transport> =
        Rec::with_attempt("incoming", &log, net::AttemptId::next());
    assert!(matches!(
        conn.adopt_direct(pid, incoming.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Rejected
    ));
    await_path_close(&mut conn, pid, incoming.as_ref()).await;
    assert!(conn.direct_pending.contains_key(pid));
    assert!(!conn.links.contains_key(pid));

    let forgotten_pid = "sid-lan-forgotten";
    let forgotten: Arc<dyn Transport> =
        Rec::with_attempt("forgotten", &log, net::AttemptId::next());
    let forgotten_attempt = forgotten.attempt_id().unwrap();
    conn.seed_lan(forgotten_pid, "dev", "forgotten-secret", false, forgotten_attempt);
    conn.builds.revoked_bindings.insert("forgotten-secret".into());
    assert!(matches!(
        conn.adopt_direct(forgotten_pid, forgotten.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Rejected
    ));
    await_path_close(&mut conn, forgotten_pid, forgotten.as_ref()).await;
    assert!(!conn.links.contains_key(forgotten_pid));
}

/// LAN ownership does not widen any other route, and a LAN ready with no
/// reservation fails closed.
#[tokio::test]
async fn unknown_no_reservation_ready_still_fails_closed() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let non_lan_pid = "sid-non-lan-unknown";
    let non_lan: Arc<dyn Transport> =
        Rec::with_attempt("unknown", &log, net::AttemptId::next());
    assert!(matches!(
        conn.adopt_direct(non_lan_pid, non_lan.clone(), "direct-quic"),
        DirectAdoption::Rejected
    ));
    await_path_close(&mut conn, non_lan_pid, non_lan.as_ref()).await;
    assert!(!conn.links.contains_key(non_lan_pid));

    let lan_pid = "sid-lan-no-reservation";
    let lan: Arc<dyn Transport> =
        Rec::with_attempt("lan-unknown", &log, net::AttemptId::next());
    assert!(matches!(
        conn.adopt_direct(lan_pid, lan.clone(), filament_transport::lan::ROUTE_LAN),
        DirectAdoption::Rejected
    ));
    await_path_close(&mut conn, lan_pid, lan.as_ref()).await;
    assert!(!conn.links.contains_key(lan_pid));
}

/// A source event forwarded while its link was current must be rejected if
/// the same pid is replaced before dequeue/dispatch (final-handler check).
#[tokio::test]
async fn a_forwarded_current_source_then_replaced_is_rejected() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-source-race";
    let old = Rec::new("old", &log);
    let source_a = old.source_id().unwrap();
    let mut link = relay_link(pid, "peer", "peer", old.clone());
    link.source = source_a;
    link.generation = 7;
    conn.links.insert(pid.to_string(), link);
    // Queue while A is current; do NOT dequeue yet.
    conn.tx
        .send(Ev::Sourced {
            pid: pid.into(),
            source: source_a,
            inner: Box::new(Ev::Control(
                pid.into(),
                json!({ "type": "l3-nonce", "nonce": "aaaa" }),
            )),
        })
        .unwrap();
    conn.tx
        .send(Ev::Sourced {
            pid: pid.into(),
            source: source_a,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "path-promote" }))),
        })
        .unwrap();
    // Replace the same pid before dispatch.
    let new = Rec::new("new", &log);
    let source_b = new.source_id().unwrap();
    let mut link = relay_link(pid, "peer", "peer", new);
    link.source = source_b;
    link.generation = 8;
    conn.links.insert(pid.to_string(), link);
    for _ in 0..2 {
        let ev = rx.try_recv().unwrap();
        assert!(conn.stage_event(ev).is_none(), "stale source accepted");
    }
}

/// The same event shape with the CURRENT source is accepted.
#[tokio::test]
async fn a_current_source_control_is_accepted() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-source-current";
    let t = Rec::new("current", &log);
    let source = t.source_id().unwrap();
    let mut link = relay_link(pid, "peer", "peer", t);
    link.source = source;
    conn.links.insert(pid.to_string(), link);
    conn.tx
        .send(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control(
                pid.into(),
                json!({ "type": "l3-nonce", "nonce": "bbbb" }),
            )),
        })
        .unwrap();
    let ev = rx.try_recv().unwrap();
    assert!(matches!(conn.stage_event(ev), Some((Ev::Control(..), Some(s))) if s == source));
}

#[tokio::test]
async fn retained_webrtc_readiness_is_tagged_and_stale_readiness_rejected() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-readiness-source";
    let t: Arc<dyn Transport> = Rec::new("webrtc", &log);
    let source = t.source_id().unwrap();
    let mut link = relay_link(pid, "peer", "peer", t.clone());
    link.source = source;
    conn.links.insert(pid.to_string(), link);

    conn.tx
        .send(Ev::sourced_channel_ready(pid.into(), t.clone()))
        .unwrap();
    let ev = rx.try_recv().unwrap();
    match conn.stage_event(ev) {
        Some((Ev::ChannelReady(got_pid, got), Some(seen))) => {
            assert_eq!(got_pid, pid);
            assert!(Arc::ptr_eq(&got, &t), "the callback transport was replaced");
            assert_eq!(seen, source, "readiness did not carry the build source");
        }
        _ => panic!("retained WebRTC readiness was dropped by the exact-source gate"),
    }

    // The same immutable callback after the pid gains a newer build source
    // must be refused: it cannot re-attach the retired transport or open a
    // transfer on the replacement link.
    let new = Rec::new("webrtc-new", &log);
    let new_source = new.source_id().unwrap();
    let mut link = relay_link(pid, "peer", "peer", new);
    link.source = new_source;
    conn.links.insert(pid.to_string(), link);
    conn.tx.send(Ev::sourced_channel_ready(pid.into(), t)).unwrap();
    let ev = rx.try_recv().unwrap();
    assert!(
        conn.stage_event(ev).is_none(),
        "stale readiness reopened a replaced link"
    );
}

/// Envelope/inner pid mismatch, nesting, and untagged transport events are
/// all refused; the explicit internal variant is accepted.
#[tokio::test]
async fn source_envelope_validation_is_strict() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-source-shape";
    let t = Rec::new("shape", &log);
    let source = t.source_id().unwrap();
    let mut link = relay_link(pid, "peer", "peer", t);
    link.source = source;
    conn.links.insert(pid.to_string(), link);
    assert!(conn
        .stage_event(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control("other-pid".into(), json!({ "type": "x" }))),
        })
        .is_none());
    assert!(conn
        .stage_event(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Sourced {
                pid: pid.into(),
                source,
                inner: Box::new(Ev::Control(pid.into(), json!({ "type": "x" }))),
            }),
        })
        .is_none());
    assert!(conn
        .stage_event(Ev::Control(pid.into(), json!({ "type": "x" })))
        .is_none());
    assert!(conn
        .stage_event(Ev::LocalControl(pid.into(), json!({ "type": "x" })))
        .is_some());
}

#[tokio::test]
async fn chunk_attribution_fences_pairing_dispatch() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "pairing-peer";
    let primary = Rec::new("primary", &log);
    let source = primary.source_id().unwrap();
    let retired = net::SourceId::next();
    let mut link = relay_link(pid, "peer", "peer", primary);
    link.source = source;
    conn.links.insert(pid.into(), link);
    let chunk = |s, envelope: &str, inner: &str| Ev::Sourced {
        pid: envelope.into(), source: s,
        inner: Box::new(Ev::Chunk(inner.into(), 42, Some(0), bytes::Bytes::from_static(b"pair"))),
    };
    assert!(matches!(conn.stage_event(chunk(source, pid, pid)), Some((Ev::Chunk(..), Some(s))) if s == source));
    assert!(conn.stage_event(chunk(retired, pid, pid)).is_none());
    assert!(conn.stage_event(chunk(source, pid, "other")).is_none());
    assert!(conn.stage_event(Ev::Chunk(pid.into(), 42, Some(0), bytes::Bytes::new())).is_none());

    // A registered standby may read before adoption. Replay stays tagged,
    // and replacement between flush and dispatch must still fence it.
    let standby = Rec::new("standby", &log);
    let standby_source = standby.source_id().unwrap();
    conn.sources.pending_sources.insert(standby_source, PendingSource {
        pid: pid.into(), attempt: None, at: Instant::now(),
        events: std::collections::VecDeque::new(), bytes: 0,
    });
    assert!(conn.stage_event(chunk(standby_source, pid, pid)).is_none());
    assert_eq!(conn.sources.pending_sources[&standby_source].events.len(), 1);
    assert_eq!(conn.sources.pending_sources[&standby_source].bytes, 4);
    conn.links.get_mut(pid).unwrap().source = standby_source;
    conn.flush_pending_source(standby_source);
    assert!(matches!(conn.stage_event(rx.try_recv().unwrap()), Some((Ev::Chunk(..), Some(s))) if s == standby_source));

    conn.links.get_mut(pid).unwrap().source = source;
    conn.sources.pending_sources.insert(standby_source, PendingSource {
        pid: pid.into(), attempt: None, at: Instant::now(),
        events: std::collections::VecDeque::new(), bytes: 0,
    });
    assert!(conn.stage_event(chunk(standby_source, pid, pid)).is_none());
    conn.links.get_mut(pid).unwrap().source = standby_source;
    conn.flush_pending_source(standby_source);
    conn.links.get_mut(pid).unwrap().source = source;
    assert!(conn.stage_event(rx.try_recv().unwrap()).is_none());
}

#[tokio::test]
async fn buffered_standby_chunks_cannot_be_overtaken_at_adoption() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "ordered-standby";
    let old = Rec::new("old", &log);
    let old_source = old.source_id().unwrap();
    let standby = Rec::new("standby", &log);
    let source = standby.source_id().unwrap();
    let mut link = relay_link(pid, "peer", "peer", old);
    link.source = old_source;
    conn.links.insert(pid.into(), link);
    conn.sources.pending_sources.insert(source, PendingSource {
        pid: pid.into(), attempt: None, at: Instant::now(),
        events: std::collections::VecDeque::new(), bytes: 0,
    });
    let chunk = |offset, data: &'static [u8]| Ev::Sourced {
        pid: pid.into(), source,
        inner: Box::new(Ev::Chunk(pid.into(), 42, Some(offset), bytes::Bytes::from_static(data))),
    };
    assert!(conn.stage_event(chunk(0, b"old")).is_none());
    // This event is already in the normal queue when adoption happens.
    conn.tx.send(chunk(3, b"new")).unwrap();
    conn.links.get_mut(pid).unwrap().source = source;
    conn.flush_pending_source(source);
    let first = conn.stage_event(rx.try_recv().unwrap()).unwrap().0;
    let second = conn.stage_event(rx.try_recv().unwrap()).unwrap().0;
    assert!(matches!(first, Ev::Chunk(_, 42, Some(0), ref data) if data.as_ref() == b"old"));
    assert!(matches!(second, Ev::Chunk(_, 42, Some(3), ref data) if data.as_ref() == b"new"));
    assert!(conn.sources.replaying_sources.is_empty());
}

#[tokio::test]
async fn replay_precedes_real_departure_paths_and_fences_replacement() {
    for sourced_barrier in [false, true] {
        let (mut conn, _far, mut rx) = test_conn().await;
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pid = "replay-departure";
        let transport = Rec::new("current", &log);
        let source = transport.source_id().unwrap();
        conn.links.insert(pid.into(), delegated_link(pid, transport));
        if sourced_barrier {
            let (_tx, queued) = tokio::sync::mpsc::unbounded_channel();
            conn.sources.link_events.insert(pid.into(), LinkEvents {
                generation: 7, rx: std::sync::Mutex::new(queued),
                departure_ready: None, departure_pending: Some(source),
            });
        }
        conn.sources.pending_sources.insert(source, PendingSource {
            pid: pid.into(), attempt: None, at: Instant::now(),
            events: std::collections::VecDeque::from([Ev::Chunk(
                pid.into(), 42, Some(0), bytes::Bytes::from_static(b"before-left"),
            )]), bytes: 11,
        });
        let payload = json!({"id": pid});
        let departure = if sourced_barrier {
            Ev::Sourced { pid: pid.into(), source, inner: Box::new(Ev::PeerLeft(payload.clone())) }
        } else { Ev::PeerLeft(payload.clone()) };
        conn.tx.send(departure).unwrap();
        conn.flush_pending_source(source);
        if let Some((Ev::PeerLeft(v), _)) = conn.stage_event(rx.try_recv().unwrap()) {
            assert!(!conn.on_peer_left(&v));
        } else {
            assert!(sourced_barrier, "ordinary room departure was not dispatched");
        }
        assert!(conn.links.contains_key(pid), "departure overtook buffered data");
        assert!(matches!(conn.stage_event(rx.try_recv().unwrap()), Some((Ev::Chunk(_, 42, Some(0), ref b), Some(s))) if s == source && b.as_ref() == b"before-left"));
        let (Ev::PeerLeft(v), seen) = conn.stage_event(rx.try_recv().unwrap()).expect("deferred departure") else { panic!("expected departure") };
        assert_eq!(seen, Some(source));
        conn.on_peer_left(&v);
        assert!(!conn.links.contains_key(pid), "departure did not finalize");
    }

    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "replay-replacement";
    let old = Rec::new("old", &log);
    let source = old.source_id().unwrap();
    conn.links.insert(pid.into(), delegated_link(pid, old));
    conn.sources.pending_sources.insert(source, PendingSource {
        pid: pid.into(), attempt: None, at: Instant::now(),
        events: std::collections::VecDeque::from([Ev::Chunk(pid.into(), 42, None, bytes::Bytes::from_static(b"x"))]), bytes: 1,
    });
    conn.flush_pending_source(source);
    assert!(!conn.on_peer_left(&json!({"id": pid})));
    let successor = Rec::new("successor", &log);
    conn.links.insert(pid.into(), delegated_link(pid, successor));
    assert!(conn.stage_event(rx.try_recv().unwrap()).is_none());
    assert!(conn.stage_event(rx.try_recv().unwrap()).is_none());
    assert!(conn.links.contains_key(pid), "stale deferred departure dropped replacement");

    // A replacement after the deferred event passes staging but before its
    // caller invokes on_peer_left must also survive.
    let current = conn.links[pid].source;
    conn.sources.replaying_sources.insert(current, PendingSource {
        pid: pid.into(), attempt: None, at: Instant::now(),
        events: std::collections::VecDeque::from([Ev::Chunk(pid.into(), 42, None, bytes::Bytes::from_static(b"y"))]), bytes: 1,
    });
    conn.tx.send(Ev::ReplaySource(current)).unwrap();
    assert!(!conn.on_peer_left(&json!({"id": pid})));
    assert!(matches!(conn.stage_event(rx.try_recv().unwrap()), Some((Ev::Chunk(..), _))));
    let (Ev::PeerLeft(deferred), _) = conn.stage_event(rx.try_recv().unwrap()).unwrap() else { panic!("expected staged departure") };
    conn.drop_link(pid, DropReason::VerdictDown);
    let newer = Rec::new("newer", &log);
    conn.links.insert(pid.into(), delegated_link(pid, newer));
    assert!(!conn.on_peer_left(&deferred));
    assert!(conn.links.contains_key(pid), "staged departure dropped a newer link");
}

/// The replay swap path closes the CURRENT, already adopted transport when
/// the replay would exceed the event budget. That is a behaviour change on
/// a live link, so it is pinned here rather than left implicit: the
/// standby's replay is dropped, the adopted link's transport is closed,
/// and the daemon keeps running.
#[tokio::test]
async fn a_replay_overflow_closes_the_adopted_link_not_the_standby() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "replay-overflow";
    let adopted = Rec::new("adopted", &log);
    let source = adopted.source_id().unwrap();
    conn.links
        .insert(pid.into(), delegated_link(pid, adopted.clone()));
    // A replay already in flight for this source, with one buffered event.
    conn.sources.replaying_sources.insert(source, PendingSource {
        pid: pid.into(), attempt: None, at: Instant::now(),
        events: std::collections::VecDeque::from([Ev::Chunk(pid.into(), 42, None, bytes::Bytes::from_static(b"old"))]), bytes: 3,
    });
    // A new event over the budget: the swap overflows and must close the
    // adopted transport.
    // The comparison is strict (`>`), so exactly the limit is allowed.
    // One byte above it must take the overflow path.
    let big = vec![0u8; MAX_BUILD_EVENT_BYTES + 1];
    let ev = Ev::Sourced {
        pid: pid.into(),
        source,
        inner: Box::new(Ev::Chunk(pid.into(), 42, None, bytes::Bytes::from(big))),
    };
    assert!(conn.stage_event(ev).is_none(), "the overflowing event must not be dispatched");
    assert!(!conn.sources.replaying_sources.contains_key(&source), "the replay entry must be dropped");
    assert!(conn.links.contains_key(pid), "the daemon must survive the overflow");
    assert!(adopted.is_dead(), "overflow must close the adopted transport");
}

/// A held event's store read must go only to that event. When the link's
/// source is replaying, staging swaps the arrival behind the oldest buffered
/// event and hands THAT one back: `stage_event_swapped` says so, so the
/// caller does not handle the older event against the read made for the
/// arrival. The arrival itself comes back later, by its replay, unswapped.
#[tokio::test]
async fn a_replay_swap_says_the_event_handed_back_is_another() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "replay-swap-view";
    let adopted = Rec::new("adopted", &log);
    let source = adopted.source_id().unwrap();
    conn.links.insert(pid.into(), delegated_link(pid, adopted.clone()));
    // Not replaying: the event handed back is the one staged.
    let offer = |n: u64| Ev::Sourced {
        pid: pid.into(),
        source,
        inner: Box::new(Ev::Control(pid.into(), json!({ "type": "file-offer", "n": n }))),
    };
    let (staged, swapped) = conn.stage_event_swapped(offer(0));
    assert!(!swapped);
    assert!(matches!(&staged, Some((Ev::Control(_, v), _)) if v["n"] == 0));
    // Replaying with one older event buffered: the held offer E is swapped
    // behind it, and the older event is handed back instead.
    conn.sources.replaying_sources.insert(source, PendingSource {
        pid: pid.into(), attempt: None, at: Instant::now(),
        events: std::collections::VecDeque::from([Ev::Control(pid.into(), json!({ "type": "older" }))]), bytes: 1,
    });
    let (staged, swapped) = conn.stage_event_swapped(offer(1));
    assert!(swapped, "the swap must be reported");
    assert!(matches!(&staged, Some((Ev::Control(_, v), _)) if v["type"] == "older"), "{staged:?}");
    // E comes back by its replay, as itself.
    conn.tx.send(Ev::ReplaySource(source)).unwrap();
    let (staged, swapped) = conn.stage_event_swapped(rx.try_recv().unwrap());
    assert!(!swapped);
    assert!(matches!(&staged, Some((Ev::Control(_, v), _)) if v["n"] == 1), "{staged:?}");
}

/// A registered standby source buffers until adoption, replays with its tag,
/// and is still checked at the final gate.
#[tokio::test]
async fn a_standby_source_buffers_until_adoption_then_replays() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-source-standby";
    let t = Rec::new("standby", &log);
    let source = t.source_id().unwrap();
    conn.sources.pending_sources.insert(
        source,
        PendingSource {
            pid: pid.into(),
            attempt: None,
            at: Instant::now(),
            events: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );
    let ev = Ev::Sourced {
        pid: pid.into(),
        source,
        inner: Box::new(Ev::Control(pid.into(), json!({ "type": "l3-nonce" }))),
    };
    assert!(conn.stage_event(ev).is_none());
    assert_eq!(conn.sources.pending_sources[&source].events.len(), 1);
    // Adopt: make the source current and flush the buffered event.
    let mut link = relay_link(pid, "peer", "peer", t);
    link.source = source;
    conn.links.insert(pid.to_string(), link);
    conn.flush_pending_source(source);
    let ev = rx.try_recv().unwrap();
    assert!(matches!(conn.stage_event(ev), Some((Ev::Control(..), Some(s))) if s == source));
}

/// Exact duplicate readiness for an adopted attempt is harmless; the live
/// transport is not closed and the link is unchanged.
#[tokio::test]
async fn duplicate_ready_after_adoption_is_harmless() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-attempt-duplicate";
    let t: Arc<dyn Transport> = Rec::new("direct", &log);
    let attempt = t.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), "direct-quic"),
        DirectAdoption::Adopted { attempt: seen, .. } if seen == attempt
    ));
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), "direct-quic"),
        DirectAdoption::Duplicate
    ));
    assert!(conn.links.contains_key(pid));
    assert!(!t.is_dead(), "duplicate readiness closed the live transport");
}

/// A queued ready for an attempt whose link was dropped must not resurrect it.
#[tokio::test]
async fn ready_after_drop_does_not_resurrect() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-attempt-drop";
    let t: Arc<dyn Transport> = Rec::new("direct", &log);
    let attempt = t.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    assert!(matches!(
        conn.adopt_direct(pid, t.clone(), "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(!conn.links.contains_key(pid));
    assert!(matches!(
        conn.adopt_direct(pid, t, "direct-quic"),
        DirectAdoption::Rejected
    ));
    assert!(!conn.links.contains_key(pid), "retired readiness resurrected a link");
}

/// A ready for a different attempt must not consume the pending or its
/// secret/fleet metadata.
#[tokio::test]
async fn mismatched_ready_does_not_consume_pending() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-attempt-mismatch";
    let pending_attempt = net::AttemptId::next();
    conn.direct_pending.insert(
        pid.into(),
        direct_pending_with(pending_attempt, ("peer", "keep-me")),
    );
    let t: Arc<dyn Transport> = Rec::new("other", &log);
    assert!(matches!(
        conn.adopt_direct(pid, t, "direct-quic"),
        DirectAdoption::Rejected
    ));
    let pending = conn.direct_pending.get(pid).expect("pending was consumed");
    assert_eq!(pending.attempt, pending_attempt);
    assert_eq!(pending.secret, ("peer".to_string(), "keep-me".to_string()));
}

/// No pending/promotion ownership means no Conn adoption.
#[tokio::test]
async fn unowned_ready_is_rejected() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-attempt-unowned";
    let t: Arc<dyn Transport> = Rec::new("direct", &log);
    assert!(matches!(
        conn.adopt_direct(pid, t, "direct-quic"),
        DirectAdoption::Rejected
    ));
    assert!(!conn.links.contains_key(pid));
}

/// A rejected upgrade must not destroy the serving relay link, active flag,
/// probe token, pending metadata, or relay commitment.
#[tokio::test]
async fn upgrade_mismatch_preserves_serving_state() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-mismatch";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "peer", "peer", serving.clone());
    link.generation = 7;
    let pending_attempt = net::AttemptId::next();
    link.attempt = Some(pending_attempt);
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    let pending = direct_pending_with(pending_attempt, ("peer", "keep"));
    conn.direct_pending.insert(pid.into(), pending);
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(pending_attempt);
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(conn.links[pid]
        .transport
        .as_ref()
        .is_some_and(|live| Arc::ptr_eq(live, &serving)));
    assert_eq!(conn.links[pid].generation, 7);
    assert!(conn.is_active(pid));
    assert!(conn.resil.relay_committed.contains(pid));
    assert_eq!(
        conn.direct_pending.get(pid).map(|p| p.attempt),
        Some(pending_attempt)
    );
    assert_eq!(
        conn.resil.upgrade_probe.get(pid).and_then(|p| p.token),
        Some(pending_attempt)
    );
    assert!(incoming.is_dead(), "the rejected standby must be closed");
}

/// A matching attempt with no source identity still fails before any
/// destructive upgrade step.
#[tokio::test]
async fn upgrade_missing_source_preserves_serving_state() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-nosource";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "peer", "peer", serving.clone());
    link.generation = 7;
    let try_attempt = net::AttemptId::next();
    link.attempt = Some(try_attempt);
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    conn.direct_pending.insert(
        pid.into(),
        direct_pending_with(try_attempt, ("peer", "keep")),
    );
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(try_attempt);
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    let incoming: Arc<dyn Transport> =
        Rec::without_source("incoming", &log, try_attempt);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(conn.links[pid]
        .transport
        .as_ref()
        .is_some_and(|live| Arc::ptr_eq(live, &serving)));
    assert_eq!(conn.links[pid].generation, 7);
    assert!(conn.is_active(pid));
    assert!(conn.resil.relay_committed.contains(pid));
    assert_eq!(
        conn.direct_pending.get(pid).map(|p| p.attempt),
        Some(try_attempt)
    );
    assert_eq!(
        conn.resil.upgrade_probe.get(pid).and_then(|p| p.token),
        Some(try_attempt)
    );
    assert!(incoming.is_dead());
}

/// A matching pending with no armed probe must not be consumed by standby
/// staging.
#[tokio::test]
async fn standby_without_probe_preserves_pending() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-standby-noprobe";
    let attempt = net::AttemptId::next();
    conn.direct_pending.insert(
        pid.into(),
        direct_pending_with(attempt, ("peer", "keep")),
    );
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let source = incoming.source_id().unwrap();
    conn.stash_upgrade_standby(pid, incoming.clone(), "direct-quic");
    let pending = conn.direct_pending.get(pid).expect("pending was consumed");
    assert_eq!(pending.attempt, attempt);
    assert_eq!(pending.secret, ("peer".to_string(), "keep".to_string()));
    assert!(!conn.sources.pending_sources.contains_key(&source));
    assert!(incoming.is_dead());
}

/// A probe whose token does not match the pending must not consume pending
/// metadata or replace the probe token.
#[tokio::test]
async fn standby_probe_mismatch_preserves_pending_and_token() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-standby-mismatch";
    let attempt = net::AttemptId::next();
    let other = net::AttemptId::next();
    conn.direct_pending.insert(
        pid.into(),
        direct_pending_with(attempt, ("peer", "keep")),
    );
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(other);
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let source = incoming.source_id().unwrap();
    conn.stash_upgrade_standby(pid, incoming.clone(), "direct-quic");
    let pending = conn.direct_pending.get(pid).expect("pending was consumed");
    assert_eq!(pending.attempt, attempt);
    assert_eq!(
        conn.resil.upgrade_probe.get(pid).and_then(|p| p.token),
        Some(other)
    );
    assert!(!conn.sources.pending_sources.contains_key(&source));
    assert!(incoming.is_dead());
}

/// A promotion with no upstream-attempt token is not authorization; a ready
/// must not consume pending metadata or create a source registration.
#[tokio::test]
async fn standby_promotion_none_token_preserves_pending() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-promo-none";
    let attempt = net::AttemptId::next();
    let mut pending = direct_pending_with(attempt, ("peer", "keep"));
    pending.ephemeral = true;
    conn.direct_pending.insert(pid.into(), pending);
    conn.promote.entries
        .insert(pid.into(), PromoteState::new(PromoteRole::Lead));
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let source = incoming.source_id().unwrap();
    conn.stash_upgrade_standby(pid, incoming.clone(), "direct-quic");
    let pending = conn.direct_pending.get(pid).expect("pending was consumed");
    assert_eq!(pending.attempt, attempt);
    assert_eq!(pending.secret, ("peer".to_string(), "keep".to_string()));
    assert!(!conn.sources.pending_sources.contains_key(&source));
    assert!(conn.promote.entries[pid].attempt.is_none());
    assert!(incoming.is_dead());
}

/// promote_adopt_now must not mint a promotion token from a ready when no
/// upstream pending/promotion token exists.
#[tokio::test]
async fn promote_adopt_now_without_upstream_token_is_rejected() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-promo-adopt-none";
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    conn.promote_adopt_now(pid, incoming.clone(), "direct-quic");
    assert!(!conn.links.contains_key(pid));
    assert!(!conn.promote.entries.contains_key(pid));
    assert!(incoming.is_dead());
}

/// on_promote_standby requires the upstream token even when a promotion
/// record exists.
#[tokio::test]
async fn on_promote_standby_none_token_is_rejected() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-promo-standby-none";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", serving));
    conn.promote.entries
        .insert(pid.into(), PromoteState::new(PromoteRole::Lead));
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    conn.on_promote_standby(pid, incoming.clone(), "direct-quic");
    assert!(conn.promote.entries[pid].standby.is_none());
    assert!(incoming.is_dead());
}

/// A duplicate upgrade carrying the active link transport is harmless.
#[tokio::test]
async fn upgrade_duplicate_is_harmless() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-upgrade-duplicate";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "peer", "peer", serving.clone());
    link.generation = 7;
    let attempt = serving.attempt_id().unwrap();
    link.attempt = Some(attempt);
    conn.links.insert(pid.into(), link);
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(attempt);
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    conn.perform_upgrade(pid, serving.clone(), "direct-quic").await;
    assert!(conn.links[pid]
        .transport
        .as_ref()
        .is_some_and(|live| Arc::ptr_eq(live, &serving)));
    assert_eq!(conn.links[pid].generation, 7);
    assert!(!serving.is_dead(), "duplicate upgrade closed the live link");
}

/// A race that won must not be expired or reaped while it waits beside the
/// serving link: the old cleanup dropped any pending whose peer had a link.
#[tokio::test]
async fn a_won_race_survives_the_deadline_and_the_linked_cleanup() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-parked";
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    let armed = armed_promotion(&mut conn, pid, PromoteRole::Follow, soon());
    let quic = Rec::with_attempt("quic", &log, armed);
    conn.stash_upgrade_standby(pid, quic, "direct-quic");
    conn.direct_pending.get_mut(pid).unwrap().deadline = Instant::now() - Duration::from_millis(1);
    assert!(conn.expired_direct().is_empty());
    assert!(conn.direct_pending.contains_key(pid), "the won race's pending was reaped");
    assert!(conn.promote.entries.get(pid).is_some_and(|s| s.has_standby()));
    assert!(!conn.link(pid).unwrap().direct, "the follower moved before it was asked");
}

/// The lead's half: the winner is held beside the serving link, the ask
/// goes out on the old path after the last frame, frames wait for the
/// answer, and the answer moves them to QUIC and installs the direct link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lead_moves_frames_to_quic_only_after_the_peer_answers() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-lead";
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    let armed = armed_promotion(&mut conn, pid, PromoteRole::Lead, soon());
    let stream = conn.transport_of(pid).unwrap(); // what a running stream_one holds
    stream.send_frame(1, 0, b"a").await.unwrap();
    let quic = Rec::with_attempt("quic", &log, armed);
    conn.stash_upgrade_standby(pid, quic.clone(), "direct-quic");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!conn.link(pid).unwrap().direct, "the serving link changed before the answer");
    let blocked = {
        let s = stream.clone();
        tokio::spawn(async move { s.send_frame(1, 1, b"b").await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rec_log(&log), vec!["webrtc:@0", "webrtc:path-promote"]);
    assert!(
        conn.on_promote_control(pid, &handoff::message(handoff::PATH_PROMOTED))
            .await
    );
    blocked.await.unwrap().unwrap();
    stream.send_control(&json!({ "type": "file-end" })).await.unwrap();
    assert_eq!(
        rec_log(&log),
        vec!["webrtc:@0", "webrtc:path-promote", "quic:@1", "quic:file-end"]
    );
    let l = conn.link(pid).unwrap();
    assert!(l.direct, "the direct link was not installed");
    assert!(Arc::ptr_eq(l.transport.as_ref().unwrap(), &(quic as Arc<dyn Transport>)));
    assert!(!l.trusted, "a ceremony-keyed direct link was born trusted");
    assert!(conn.is_active(pid), "the move released the transfer slot");
    assert!(conn.promote.entries.is_empty() && conn.direct_pending.is_empty());
}

/// The follower's half: asked before its own race finished, it moves when
/// the race wins, answering on the serving path and handing the direct
/// link to the loop's DirectReady arm, whose adoption replaces the WebRTC
/// link in one step.
#[tokio::test]
async fn the_follower_moves_when_asked_and_its_race_wins() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-follow";
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    let armed = armed_promotion(&mut conn, pid, PromoteRole::Follow, soon());
    assert!(
        conn.on_promote_control(pid, &handoff::message(handoff::PATH_PROMOTE))
            .await
    );
    assert!(rec_log(&log).is_empty(), "answered before it had a direct link");
    let quic = Rec::with_attempt("quic", &log, armed);
    conn.stash_upgrade_standby(pid, quic.clone(), "direct-quic");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rec_log(&log), vec!["webrtc:path-promoted"]);
    let mut ready = None;
    while let Ok(ev) = rx.try_recv() {
        if let Ev::DirectReady(p, t, route) = ev {
            ready = Some((p, t, route));
        }
    }
    let (p, t, route) = ready.expect("the direct link was not handed to the loop");
    assert_eq!(p, pid);
    // The expiry tick between the hand-over and the arm must not reap the
    // pending the adoption needs.
    conn.direct_pending.get_mut(pid).unwrap().deadline = Instant::now() - Duration::from_millis(1);
    assert!(conn.expired_direct().is_empty());
    assert!(conn.links.contains_key(pid), "the peer had no link before its successor");
    assert!(conn
        .direct_pending
        .get(pid)
        .is_some_and(|pending| pending.attempt == t.attempt_id().unwrap()));
    conn.adopt_direct(&p, t, route);
    let l = conn.link(pid).unwrap();
    assert!(l.direct && !l.trusted);
    assert!(Arc::ptr_eq(l.transport.as_ref().unwrap(), &(quic as Arc<dyn Transport>)));
    assert!(conn.is_active(pid));
    assert!(conn.promote.entries.is_empty() && conn.direct_pending.is_empty());
}

/// No direct link at this end: the ask is declined at once; asked with a
/// race still running that then loses, the decline comes at its deadline.
/// Either way the receiver never leaves WebRTC.
#[tokio::test]
async fn a_follower_without_a_direct_link_declines() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    code_link(&mut conn, "sid-none", Rec::new("webrtc", &log));
    assert!(
        conn.on_promote_control("sid-none", &handoff::message(handoff::PATH_PROMOTE))
            .await
    );
    assert_eq!(rec_log(&log), vec!["webrtc:path-declined"]);

    let log2 = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-racing";
    code_link(&mut conn, pid, Rec::new("webrtc", &log2));
    armed_promotion(&mut conn, pid, PromoteRole::Follow, soon());
    let _ = conn
        .on_promote_control(pid, &handoff::message(handoff::PATH_PROMOTE))
        .await;
    conn.direct_pending.get_mut(pid).unwrap().deadline = Instant::now() - Duration::from_millis(1);
    assert!(conn.expired_direct().is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rec_log(&log2), vec!["webrtc:path-declined"]);
    assert!(!conn.link(pid).unwrap().direct);
    assert!(conn.promote.entries.is_empty() && conn.direct_pending.is_empty());
}

/// The lead stays on WebRTC when the peer declines, and its frames, held
/// for the round trip, resume there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_handoff_resumes_on_webrtc() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-declined";
    code_link(&mut conn, pid, Rec::new("webrtc", &log));
    let armed = armed_promotion(&mut conn, pid, PromoteRole::Lead, soon());
    let stream = conn.transport_of(pid).unwrap();
    let quic = Rec::with_attempt("quic", &log, armed);
    conn.stash_upgrade_standby(pid, quic, "direct-quic");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let held = {
        let s = stream.clone();
        tokio::spawn(async move { s.send_frame(1, 0, b"a").await })
    };
    assert!(
        conn.on_promote_control(pid, &handoff::message(handoff::PATH_DECLINED))
            .await
    );
    held.await.unwrap().unwrap();
    assert_eq!(rec_log(&log), vec!["webrtc:path-promote", "webrtc:@0"]);
    assert!(!conn.link(pid).unwrap().direct);
    assert!(conn.promote.entries.is_empty() && conn.direct_pending.is_empty());
}

/// A finished receive does not wait out the deferral for a sender that has
/// left: the deferral protects a transfer still in flight, and there is
/// none. Mid-transfer the deferral is unchanged.
#[tokio::test]
async fn a_completed_receive_does_not_defer_the_departed_sender() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-sender";
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", FakeQuic::flowing()));
    conn.recv_done = false;
    assert!(!conn.on_peer_left(&json!({ "id": pid })) && conn.links.contains_key(pid));
    assert!(conn.digest.deferred_left.contains_key(pid), "a mid-transfer departure was not deferred");
    conn.recv_done = true;
    conn.on_peer_left(&json!({ "id": pid }));
    assert!(!conn.links.contains_key(pid), "a completed receive deferred its departed sender");
}

/// C9 mechanism, pinned: a deferred leave must not be discharged on
/// flow-idle alone. During an ICE restart's gathering no frames move for
/// seconds while the transport stays alive; reaping on idle>3s tore down
/// a live, restarting transfer (sender log: "link went idle after
/// deferred leave, dropping now"). Only a DEAD transport discharges.
#[tokio::test]
async fn a_deferred_leave_survives_a_restart_gathering_idle() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-restart";
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", FakeQuic::flowing()));
    assert!(!conn.on_peer_left(&json!({ "id": pid })) && conn.links.contains_key(pid));
    assert!(conn.digest.deferred_left.contains_key(pid), "mid-transfer leave deferred");
    // Restart gathering: no frames for 10s, transport alive and gathering.
    let gathering = FakeQuic::with_activity(10_000, None);
    gathering.set_gathering(true);
    conn.links.get_mut(pid).unwrap().transport = Some(gathering);
    conn.reap_deferred();
    assert!(
        conn.digest.deferred_left.contains_key(pid),
        "a live restarting link must not be reaped on idle alone"
    );
    assert!(conn.links.contains_key(pid));
    // A dead transport discharges at once (green guard).
    let dead_pid = "sid-restart-dead";
    conn.links.insert(dead_pid.into(), relay_link(dead_pid, "peer", "peer", FakeQuic::flowing()));
    assert!(!conn.on_peer_left(&json!({ "id": dead_pid })));
    conn.links.get_mut(dead_pid).unwrap().transport = Some(FakeQuic::dead());
    conn.reap_deferred();
    assert!(!conn.digest.deferred_left.contains_key(dead_pid), "dead transport discharges the deferral");
    assert!(conn.digest.deferred_left.contains_key(pid), "live link still deferred after the dead one reaped");
    // Dead-flagged DURING gathering (a transient read error latched it):
    // still kept while gathering, discharged once gathering ends.
    let gdead_pid = "sid-restart-gdead";
    conn.links.insert(gdead_pid.into(), relay_link(gdead_pid, "peer", "peer", FakeQuic::flowing()));
    assert!(!conn.on_peer_left(&json!({ "id": gdead_pid })));
    let gdead = FakeQuic::dead();
    gdead.set_gathering(true);
    conn.links.get_mut(gdead_pid).unwrap().transport = Some(gdead);
    conn.reap_deferred();
    assert!(
        conn.digest.deferred_left.contains_key(gdead_pid),
        "dead-flagged but gathering: kept (reader retry in flight)"
    );
    conn.links.get_mut(gdead_pid).unwrap().transport.as_ref().unwrap().as_any()
        .downcast_ref::<FakeQuic>().unwrap().set_gathering(false);
    conn.reap_deferred();
    assert!(!conn.digest.deferred_left.contains_key(gdead_pid), "gathering over + dead discharges");
    // Gathering over on the same idle transport: flow-idle reap applies
    // again, exactly as before this fix. (A verdict of Down also discharges;
    // see the last phase and reap_deferred.)
    conn.links.get_mut(pid).unwrap().transport.as_ref().unwrap().as_any()
        .downcast_ref::<FakeQuic>().unwrap().set_gathering(false);
    conn.reap_deferred();
    assert!(!conn.digest.deferred_left.contains_key(pid), "gathering over + idle discharges as before");
    // Gathering over, still merely idle: the old flow-idle reap applies.
    let done_pid = "sid-restart-done";
    conn.links.insert(done_pid.into(), relay_link(done_pid, "peer", "peer", FakeQuic::flowing()));
    assert!(!conn.on_peer_left(&json!({ "id": done_pid })));
    conn.links.get_mut(done_pid).unwrap().transport = Some(FakeQuic::with_activity(10_000, None));
    conn.reap_deferred();
    assert!(!conn.digest.deferred_left.contains_key(done_pid), "idle and not gathering discharges as before");
    // Verdict Down discharges even while the transport still reports
    // flowing: the heartbeat manager's verdict, not an idle backstop, is
    // the bound for a blackholed peer. The closed observation below puts
    // this generation Down in the registry; the link's transport is the
    // flowing fake, so neither the dead nor the flow clause can fire.
    let vdown_pid = "sid-restart-vdown";
    conn.links.insert(vdown_pid.into(), relay_link(vdown_pid, "peer", "peer", FakeQuic::flowing()));
    assert!(!conn.on_peer_left(&json!({ "id": vdown_pid })));
    let tid = conn.links.get(vdown_pid).unwrap().transport_id;
    conn.heartbeat.observe(
        vdown_pid,
        tid,
        &*FakeQuic::dead(),
        false,
        filament_transport::clock::now_ms(),
    );
    conn.reap_deferred();
    assert!(
        !conn.digest.deferred_left.contains_key(vdown_pid),
        "a Down verdict discharges the deferral while the transport reports flowing"
    );
}

/// A control the transport already READ, but the loop had not forwarded
/// yet when the peer's signaling departure arrived, must still be
/// dispatched. The departure waits behind it (one turn) instead of deleting
/// its queue with the link. This is the minimum-forget/decline-then-leave
/// race, deterministically: pre-fix the departure drops the link first and
/// `stage_event` never sees the control.
#[tokio::test]
async fn a_queued_control_is_dispatched_before_the_departed_link_is_dropped() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-leave-with-control";
    let t = Rec::new("webrtc", &log);
    let source = t.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", t));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(!conn.on_peer_left(&json!({ "id": pid })), "a queued departure was taken as immediate");
    assert!(conn.links.contains_key(pid), "the link died before its queued control was dispatched");
    let control = rx.try_recv().expect("the queued control was not forwarded");
    let (inner, seen) = conn.stage_event(control).expect("the queued control was dropped");
    assert!(
        matches!(inner, Ev::Control(_, ref v)
            if v["type"].as_str() == Some("access-decline")),
        "a different event was dispatched"
    );
    assert_eq!(seen, Some(source), "the control lost its provenance");
    assert!(conn.links.contains_key(pid), "dispatching the control dropped the link");
    // A duplicate room signal while the barrier is queued must not finalize
    // on the now-empty local queue and beat the barrier.
    assert!(
        !conn.on_peer_left(&json!({ "id": pid })),
        "a duplicate departure finalized ahead of its barrier"
    );
    assert!(conn.links.contains_key(pid), "a duplicate departure dropped the link early");
    let barrier = rx.try_recv().expect("no departure barrier was queued behind the control");
    let payload = match conn.stage_event(barrier) {
        Some((Ev::PeerLeft(payload), seen)) => {
            assert_eq!(seen, Some(source), "the barrier lost its provenance");
            payload
        }
        _ => panic!("the barrier was not dispatched as an ordinary room departure"),
    };
    // The caller gets the normal bool: the handed-over control already ran,
    // and the departure still reports the active link.
    assert!(
        conn.on_peer_left(&payload),
        "the barrier no longer reports the active departure"
    );
    assert!(!conn.links.contains_key(pid), "the barrier did not finish the departure");
    // The drop's own tombstone is all that is left; nothing that could act on
    // the departed link survives it.
    let rest: Vec<Ev> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    assert!(
        !rest.iter().any(|e| matches!(e, Ev::Sourced { inner, .. }
            if matches!(inner.as_ref(), Ev::PeerLeft(_) | Ev::Control(..)))),
        "a departure or control leaked past the drop"
    );
    assert!(
        rest.iter().all(|e| matches!(e, Ev::AttemptDrained(_))),
        "unexpected events after the drop"
    );
    // Even a frame queued behind the barrier cannot be processed afterwards.
    let _ = conn.tx.send(Ev::Sourced {
        pid: pid.into(),
        source,
        inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
    });
    assert!(
        conn.stage_event(rx.try_recv().expect("the late frame was not queued")).is_none(),
        "a frame behind the barrier was processed after the drop"
    );
}

/// The barrier is tied to the exact link that departed. A newer authorized
/// link adopted for the same pid before the queue drains is not the link it
/// names, so the stale barrier rejects itself and the successor survives -
/// and the departed source's own control is not revived onto it.
#[tokio::test]
async fn a_departure_barrier_cannot_drop_a_replacement_link() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-leave-replaced";
    let old = Rec::new("webrtc", &log);
    let old_source = old.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), delegated_link(pid, old));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source: old_source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(!conn.on_peer_left(&json!({ "id": pid })));
    let successor = Rec::new("direct", &log);
    let successor_source = successor.source_id().expect("fixture transport has a source");
    let mut replacement = relay_link(pid, "peer", "peer", successor);
    replacement.generation = 8;
    conn.links.insert(pid.into(), replacement);

    assert!(conn.stage_event(rx.try_recv().unwrap()).is_none(), "a departed source's control was revived");
    assert!(conn.stage_event(rx.try_recv().unwrap()).is_none(), "the stale barrier was dispatched");
    assert!(
        conn.link(pid).is_some_and(|l| l.source == successor_source && l.generation == 8),
        "the stale departure dropped the replacement link"
    );
}

/// Nothing queued: the departure is still immediate and still reports the
/// active link, exactly as before the queue-drain was added.
#[tokio::test]
async fn a_departure_with_nothing_queued_still_drops_the_link_at_once() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-leave-immediate";
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", Rec::new("webrtc", &log)));
    conn.bind_active(pid);
    let (_queue, queued) = tokio::sync::mpsc::unbounded_channel();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );
    assert!(conn.on_peer_left(&json!({ "id": pid })), "an idle departure stopped reporting the active link");
    assert!(!conn.links.contains_key(pid), "the departure did not drop the link");
    // The drop may queue its own retirement tombstone; it must not queue a
    // barrier or any control that could act on the gone link.
    let after = drained(&mut rx);
    assert!(!after.iter().any(is_barrier_or_control), "an empty queue still produced a barrier");
    assert!(after.iter().all(|e| matches!(e, Ev::AttemptDrained(_))), "unexpected events after the drop");
}

/// A link that is still moving bytes keeps the pre-existing deferral: the
/// queue belongs to a live channel, so it is left for `pump_builds` and no
/// departure barrier is queued.
#[tokio::test]
async fn a_flowing_link_keeps_the_old_deferral_even_with_queued_events() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let pid = "sid-leave-flowing";
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", FakeQuic::flowing()));
    conn.bind_active(pid);
    let source = net::SourceId::next();
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(!conn.on_peer_left(&json!({ "id": pid })));
    assert!(conn.links.contains_key(pid), "a flowing link was dropped on departure");
    assert!(conn.digest.deferred_left.contains_key(pid), "the flowing deferral stopped recording the leave");
    assert!(rx.try_recv().is_err(), "a flowing link's departure was queued as a barrier");
    let still_queued = conn
        .sources.link_events
        .get(pid)
        .expect("the flowing link lost its event stream")
        .rx
        .lock()
        .unwrap()
        .try_recv()
        .is_ok();
    assert!(still_queued, "the flowing path consumed the queued events early");
}

/// The exact authz a temporary-access/service-offer guest carries: delegated
/// (ephemeral), never a standing device.
fn delegated_link(pid: &str, t: Arc<dyn Transport>) -> Link {
    let mut l = relay_link(pid, "guest", "guest", t);
    l.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
    l.trusted = false;
    l
}

/// The diagnosed temporary-access decline: the guest sends `access-decline`
/// and its signaling socket closes in the same breath. The frame is already
/// read, but the host's per-link queue has not forwarded it when peer-left
/// arrives. Pre-fix the delegated drop removes the link and the queue, so
/// the host never sees the decline. Here it is staged `Some` before the
/// enrollment ends, and the enrollment still ends (no rejoin window).
#[tokio::test]
async fn a_delegated_link_hands_its_queued_decline_over_before_its_enrollment_ends() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-temporary-guest";
    let t = Rec::new("webrtc", &log);
    let source = t.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), delegated_link(pid, t));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(
        !conn.on_peer_left(&json!({ "id": pid })),
        "a delegated departure was reported as a rejoinable leave"
    );
    assert!(
        conn.links.contains_key(pid),
        "the delegated link died before its queued decline was handed over"
    );
    let control = rx.try_recv().expect("the queued decline was destroyed with the link");
    let (inner, seen) = conn.stage_event(control).expect("the delegated decline was not dispatched");
    assert!(
        matches!(inner, Ev::Control(_, ref v) if v["type"].as_str() == Some("access-decline")),
        "the delegated link dispatched something other than the decline"
    );
    assert_eq!(seen, Some(source), "the decline lost its provenance");
    let barrier = rx.try_recv().expect("no departure barrier followed the decline");
    let payload = match conn.stage_event(barrier) {
        Some((Ev::PeerLeft(payload), seen)) => {
            assert_eq!(seen, Some(source), "the delegated barrier lost its provenance");
            payload
        }
        _ => panic!("the delegated barrier was not dispatched as a room departure"),
    };
    assert!(
        !conn.on_peer_left(&payload),
        "the delegated departure reported a rejoinable leave"
    );
    assert!(!conn.links.contains_key(pid), "the delegated enrollment did not end");
    assert!(
        !conn.digest.deferred_left.contains_key(pid),
        "a delegated departure was made rejoinable"
    );
}

/// A forced (reap/revoked) departure must never hand over queued control:
/// there is no authenticated live link left to act on it. The drop stays
/// immediate, the source's queue dies with it, and its tags are dead.
#[tokio::test]
async fn a_forced_delegated_departure_never_processes_queued_control() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-temporary-revoked";
    let t = Rec::new("webrtc", &log);
    let source = t.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), delegated_link(pid, t));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-accept" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(!conn.on_peer_left(&json!({ "id": pid, "__fil_force_drop": true })));
    assert!(!conn.links.contains_key(pid), "a forced departure was retained");
    assert!(!conn.sources.link_events.contains_key(pid), "the forced departure kept the source's queue");
    // Forced teardown queues no hand-over: only its own retirement
    // tombstone may appear, never queued control or a barrier.
    let after = drained(&mut rx);
    assert!(!after.iter().any(is_barrier_or_control), "a forced departure queued a handover barrier");
    assert!(after.iter().all(|e| matches!(e, Ev::AttemptDrained(_))), "unexpected events after the forced drop");
    let stale = Ev::Sourced {
        pid: pid.into(),
        source,
        inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-accept" }))),
    };
    assert!(conn.stage_event(stale).is_none(), "a force-dropped source's control was revived");
}

fn drained(rx: &mut mpsc::UnboundedReceiver<Ev>) -> Vec<Ev> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

/// A departure barrier or a control that could act on a link. Tombstones
/// (`AttemptDrained`) are teardown bookkeeping, not retained authority.
fn is_barrier_or_control(ev: &Ev) -> bool {
    match ev {
        Ev::Sourced { inner, .. } => matches!(inner.as_ref(), Ev::PeerLeft(_) | Ev::Control(..)),
        Ev::PeerLeft(_) => true,
        _ => false,
    }
}

/// A barrier that `stage_event` already validated is bound to the exact
/// link. If that link is replaced before the ordinary handler runs, the
/// marker must die with it: no cleanup of the successor, no rejoin window,
/// no drop of newer authority.
#[tokio::test]
async fn a_validated_departure_marker_dies_with_its_link_not_the_successor() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-marker-replaced";
    let old = Rec::new("webrtc", &log);
    let old_source = old.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), delegated_link(pid, old));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source: old_source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );
    assert!(!conn.on_peer_left(&json!({ "id": pid })));
    let _ = rx.try_recv().expect("the queued control was not handed over");
    let payload = match conn.stage_event(rx.try_recv().expect("no barrier")) {
        Some((Ev::PeerLeft(payload), _)) => payload,
        _ => panic!("the barrier was not dispatched as a room departure"),
    };
    assert!(
        conn.sources.link_events.get(pid).is_some_and(|e| e.departure_ready == Some(old_source)),
        "the validated barrier did not record its once-only marker"
    );

    let successor = Rec::new("direct", &log);
    let successor_source = successor.source_id().expect("fixture transport has a source");
    let mut replacement = relay_link(pid, "peer", "peer", successor);
    replacement.generation = 8;
    conn.links.insert(pid.into(), replacement);

    assert!(
        !conn.on_peer_left(&payload),
        "a stale marker reported the successor's departure"
    );
    assert!(
        conn.link(pid).is_some_and(|l| l.source == successor_source && l.generation == 8),
        "a stale marker dropped the replacement link"
    );
    assert!(
        conn.sources.link_events.get(pid).is_some_and(|e| e.departure_ready.is_none()),
        "the stale marker survived its link"
    );
}

/// A concurrent producer must not turn the hand-over into an event-loop
/// stall: the batch is capped at the existing per-link event budget, and an
/// over-budget queue fails closed (drop now) instead of retaining or
/// retrying. The already-forwarded prefix is dead because the link is gone.
#[tokio::test]
async fn an_over_budget_queue_fails_closed_without_a_hand_over() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-leave-over-budget";
    let t = Rec::new("webrtc", &log);
    let source = t.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", t));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    for _ in 0..MAX_BUILD_EVENTS + 1 {
        queue
            .send(Ev::Sourced {
                pid: pid.into(),
                source,
                inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
            })
            .unwrap();
    }
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(
        conn.on_peer_left(&json!({ "id": pid })),
        "the over-budget departure did not run the ordinary finalizer"
    );
    assert!(!conn.links.contains_key(pid), "an over-budget queue retained the link");
    let forwarded = drained(&mut rx);
    assert!(
        !forwarded.iter().any(|e| matches!(e, Ev::Sourced { inner, .. }
            if matches!(inner.as_ref(), Ev::PeerLeft(_)))),
        "an over-budget queue still queued a barrier"
    );
    assert_eq!(
        forwarded
            .iter()
            .filter(|e| matches!(e, Ev::Sourced { inner, .. }
                if matches!(inner.as_ref(), Ev::Control(..))))
            .count(),
        MAX_BUILD_EVENTS,
        "the hand-over was not capped at the per-link event budget"
    );
    let first = forwarded
        .into_iter()
        .find(|e| matches!(e, Ev::Sourced { inner, .. }
            if matches!(inner.as_ref(), Ev::Control(..))))
        .expect("the capped prefix is missing");
    assert!(
        conn.stage_event(first).is_none(),
        "an over-budget hand-over prefix was processed after the drop"
    );
}

/// A force/revoked order arriving while a hand-over barrier is QUEUED must
/// tear down immediately: both markers are cleared, the link drops, and the
/// already-handed-over control and the barrier itself fail the source gate.
#[tokio::test]
async fn a_forced_departure_beats_a_pending_barrier() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-force-after-pending";
    let t = Rec::new("webrtc", &log);
    let source = t.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", t));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(!conn.on_peer_left(&json!({ "id": pid })));
    assert!(
        conn.sources.link_events.get(pid).is_some_and(|e| e.departure_pending == Some(source)),
        "the barrier was not recorded as pending"
    );
    assert!(
        conn.on_peer_left(&json!({ "id": pid, "__fil_force_drop": true })),
        "a forced departure did not run the ordinary finalizer immediately"
    );
    assert!(!conn.links.contains_key(pid), "a forced departure was deferred behind its barrier");
    assert!(!conn.sources.link_events.contains_key(pid), "the forced departure kept the link's markers");
    let control = rx.try_recv().expect("the hand-over prefix is missing");
    assert!(
        conn.stage_event(control).is_none(),
        "an old control was processed after the forced drop"
    );
    let barrier = rx.try_recv().expect("the barrier is missing");
    assert!(
        matches!(&barrier, Ev::Sourced { inner, .. } if matches!(inner.as_ref(), Ev::PeerLeft(_))),
        "the queued follow-up was not the barrier"
    );
    assert!(
        conn.stage_event(barrier).is_none(),
        "the queued barrier survived the forced drop"
    );
    let after = drained(&mut rx);
    assert!(
        after.iter().all(|e| matches!(e, Ev::AttemptDrained(_))),
        "unexpected events after the forced drop"
    );
}

/// A force/revoked order arriving between `stage_event` validating the
/// barrier (ready marker set) and the caller invoking `on_peer_left` must
/// still be immediate; the validated marker cannot resurrect the drop.
#[tokio::test]
async fn a_forced_departure_beats_an_already_validated_barrier() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-force-after-ready";
    let t = Rec::new("webrtc", &log);
    let source = t.source_id().expect("fixture transport has a source");
    conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", t));
    conn.bind_active(pid);
    let (queue, queued) = tokio::sync::mpsc::unbounded_channel();
    queue
        .send(Ev::Sourced {
            pid: pid.into(),
            source,
            inner: Box::new(Ev::Control(pid.into(), json!({ "type": "access-decline" }))),
        })
        .unwrap();
    conn.sources.link_events.insert(
        pid.into(),
        LinkEvents { generation: 7, rx: std::sync::Mutex::new(queued), departure_ready: None, departure_pending: None },
    );

    assert!(!conn.on_peer_left(&json!({ "id": pid })));
    let _ = rx.try_recv().expect("the queued control was not handed over");
    let payload = match conn.stage_event(rx.try_recv().expect("no barrier")) {
        Some((Ev::PeerLeft(payload), _)) => payload,
        _ => panic!("the barrier was not dispatched as a room departure"),
    };
    assert!(
        conn.sources.link_events.get(pid).is_some_and(|e| e.departure_ready == Some(source)),
        "the validated barrier did not record its marker"
    );

    assert!(
        conn.on_peer_left(&json!({ "id": pid, "__fil_force_drop": true })),
        "a forced departure behind a validated barrier was not immediate"
    );
    assert!(!conn.links.contains_key(pid), "the validated marker blocked the forced drop");
    assert!(!conn.sources.link_events.contains_key(pid), "the forced departure kept the validated marker");
    assert!(
        !conn.on_peer_left(&payload),
        "the validated barrier re-reported a link the forced drop already removed"
    );
    assert!(!conn.links.contains_key(pid), "the forced drop left the link behind");
}

/// The serving link died while the race ran: there is nothing to hand off
/// from, so the winner is adopted at once, as the promotion always did.
#[tokio::test]
async fn a_winner_with_no_serving_link_is_adopted_at_once() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-dead";
    let webrtc = Rec::new("webrtc", &log);
    code_link(&mut conn, pid, webrtc.clone());
    let armed = armed_promotion(&mut conn, pid, PromoteRole::Lead, soon());
    webrtc.alive.store(false, Ordering::Relaxed);
    conn.stash_upgrade_standby(pid, Rec::with_attempt("quic", &log, armed), "direct-quic");
    let readied = std::iter::from_fn(|| rx.try_recv().ok())
        .any(|ev| matches!(ev, Ev::DirectReady(ref p, _, _) if p == pid));
    assert!(readied, "the winner was not adopted");
    assert!(rec_log(&log).is_empty(), "a handoff was attempted over a dead path");
}

/// Cross-dial regression: an inbound WebRTC candidate for the current pair
/// secret must keep the channel the peer is answering, and a redundant
/// outbound establish must not delete it or strand the live serving link.
///
/// Deterministic: the candidate/install states are constructed directly, so
/// no ICE, STUN or timing is involved. What is asserted is the scheduling
/// rule and the readiness gate, not a network race.
#[tokio::test]
async fn a_binding_claim_joins_the_answered_candidate_and_reannounces_the_serving_link() {
    let host = Arc::new(TestHost {
        devices: vec![("boxb".to_string(), "pair-secret".to_string())],
        ..TestHost::default()
    });
    let (mut conn, _far, mut rx) = test_conn_with_host(host).await;
    // Keep generated intents above the generations this test names by hand,
    // exactly as the monotonic allocator does in production.
    conn.next_gen = 100;
    let pid = "sid-b";
    let info = json!({ "id": pid, "name": "boxb", "uid": "uid-b" });

    // 1. The inbound responder candidate the peer is answering: it is
    //    building and carries no binding yet.
    let gen1: u32 = 11;
    conn.builds.current_intent.insert(pid.to_string(), gen1);
    conn.builds.builds.insert(pid.to_string(), build_state(gen1));
    conn.note_binding(pid, ("boxb".into(), "pair-secret".into()));
    let plan = conn
        .prepare_build(info.clone(), Some(true), std::panic::Location::caller(), Replace::NeverLive)
        .expect("prepare");
    assert!(plan.is_none(), "the binding claim minted a rival candidate");
    assert_eq!(conn.builds.current_intent[pid], gen1, "the answered candidate was retired");
    assert_eq!(
        conn.builds.builds[pid].binding.as_ref().map(|(_, s)| s.as_str()),
        Some("pair-secret"),
        "the retained candidate did not take the claim"
    );

    // 2. That candidate installs: live transport, active target, but its
    //    readiness was already consumed while it was still unbound.
    conn.builds.builds.clear();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let serving = Rec::new("serving", &log);
    let serving_arc: Arc<dyn Transport> = serving.clone();
    let serving_source = serving.source.expect("fixture source");
    let mut link = relay_link(pid, "boxb", "boxb", serving_arc.clone());
    link.source = serving_source;
    link.expected_secret = None;
    conn.links.insert(pid.to_string(), link);
    conn.active = Some(pid.to_string());

    // A redundant known-target adoption on that live link reuses it: the
    // establish is skipped (a link exists), so the claim must land HERE and
    // the serving transport must be re-announced with its own immutable
    // source, or the target slot can never be taken.
    let adopted = conn
        .maybe_adopt(&json!({ "id": pid, "name": "boxb", "uid": "uid-b" }), true)
        .await
        .expect("adopt");
    assert!(adopted, "the live target was not adopted");
    assert_eq!(
        conn.links[pid].expected_secret.as_ref().map(|(_, s)| s.as_str()),
        Some("pair-secret"),
        "the live serving link never took the claim"
    );
    match conn.stage_event(rx.try_recv().expect("the serving link was not re-announced")) {
        Some((Ev::ChannelReady(got, t), Some(seen))) => {
            assert_eq!(got, pid);
            assert!(Arc::ptr_eq(&t, &serving_arc), "a different transport was announced");
            assert_eq!(seen, serving_source, "readiness lost its build source");
        }
        _ => panic!("the source-tagged readiness of the serving link was rejected"),
    }
    // A second claim is a no-op: an already-bound serving link is never
    // re-announced, so steady roster ticks cannot re-offer on it.
    let plan = conn
        .prepare_build(info.clone(), Some(true), std::panic::Location::caller(), Replace::NeverLive)
        .expect("prepare");
    assert!(plan.is_none(), "a redundant establish beat a live serving link");
    assert!(rx.try_recv().is_err(), "a bound serving link was re-announced");
    // The same Arc keeps serving, and it is still the active target.
    conn.mark_ready(pid, &serving_arc, false);
    assert!(conn.links[pid]
        .transport
        .as_ref()
        .is_some_and(|t| Arc::ptr_eq(t, &serving_arc)));
    assert!(conn.is_active(pid));
    serving_arc.send_control(&json!({ "type": "ping" })).await.unwrap();
    assert!(rec_log(&log).contains(&"serving:ping".to_string()));

    // 3. A concurrent redundant outbound candidate completes with the SAME
    //    authorized binding: it must not replace the live serving Arc.
    let redundant_source = net::SourceId::next();
    let peer = net::Peer::connect(
        pid.to_string(),
        conn.my_uid.clone(),
        true,
        Vec::new(),
        false,
        conn.sio.clone(),
        conn.tx.clone(),
        12,
    )
    .await
    .expect("local candidate");
    conn.builds.builds.insert(pid.to_string(), build_state(12));
    conn.builds.current_intent.insert(pid.to_string(), 12);
    conn.apply_built_peer(BuiltPeer {
        peer_id: pid.to_string(),
        generation: 12,
        source: redundant_source,
        peer,
        info: info.clone(),
        name: "boxb".to_string(),
        uid: Some("uid-b".to_string()),
        carried_secret: Some(("boxb".into(), "pair-secret".into())),
        active_on_apply: true,
        replace: Replace::NeverLive,
        caller: std::panic::Location::caller(),
        prior_generation: Some(gen1),
    });
    assert!(conn.builds.builds.is_empty(), "the refused candidate held its slot");
    assert_eq!(conn.links[pid].source, serving_source, "the serving source was replaced");
    assert!(
        conn.links[pid]
            .transport
            .as_ref()
            .is_some_and(|t| Arc::ptr_eq(t, &serving_arc)),
        "a redundant completion replaced the serving transport"
    );

    // 4. A real replacement still happens, and then the OLD source must be
    //    refused while the replacement's own source is accepted.
    let replacement = Rec::new("replacement", &log);
    let replacement_arc: Arc<dyn Transport> = replacement.clone();
    let replacement_source = replacement.source.expect("fixture source");
    let peer2 = net::Peer::connect(
        pid.to_string(),
        conn.my_uid.clone(),
        true,
        Vec::new(),
        false,
        conn.sio.clone(),
        conn.tx.clone(),
        13,
    )
    .await
    .expect("local replacement candidate");
    conn.install_built(
        BuiltPeer {
            peer_id: pid.to_string(),
            generation: 13,
            source: replacement_source,
            peer: peer2,
            info: info.clone(),
            name: "boxb".to_string(),
            uid: Some("uid-b".to_string()),
            carried_secret: Some(("boxb".into(), "new-secret".into())),
            active_on_apply: true,
            replace: Replace::NeverLive,
            caller: std::panic::Location::caller(),
            prior_generation: Some(12),
        },
        std::collections::VecDeque::new(),
        std::collections::VecDeque::new(),
        Some(("boxb".into(), "new-secret".into())),
        false,
    );
    assert_eq!(conn.links[pid].source, replacement_source);
    assert!(conn.stage_event(Ev::Sourced {
        pid: pid.to_string(),
        source: serving_source,
        inner: Box::new(Ev::ChannelReady(pid.to_string(), serving_arc.clone())),
    })
    .is_none(), "the replaced link's source reopened it");
    assert!(
        conn.stage_event(Ev::sourced_channel_ready(pid.to_string(), replacement_arc)).is_some(),
        "the replacement's own readiness was refused"
    );

    // 5. A changed, still-authorized binding is a real re-pair: it must
    //    still supersede an in-flight candidate bound to a revoked one.
    let other = "sid-repair";
    let mut stale = build_state(21);
    stale.binding = Some(("boxb".into(), "old-secret".into()));
    conn.builds.builds.insert(other.to_string(), stale);
    conn.builds.current_intent.insert(other.to_string(), 21);
    conn.builds.revoked_bindings.insert("old-secret".into());
    conn.note_binding(other, ("boxb".into(), "pair-secret".into()));
    let plan = conn
        .prepare_build(
            json!({ "id": other, "name": "boxb", "uid": "uid-b" }),
            Some(true),
            std::panic::Location::caller(),
            Replace::NeverLive,
        )
        .expect("prepare");
    assert!(plan.is_some(), "a changed authorized binding could not replace");
    assert!(!conn.builds.builds.contains_key(other), "the revoked-bound candidate survived");
}

/// A transport for the revoked-link closer: it records each control it
/// writes and each close, carries a real source (so an ack can be bound
/// to it), and can be told to never complete a write (a frozen peer) or
/// to fail every write (a transport already gone).
struct RefusalT {
    source: net::SourceId,
    sent: std::sync::Mutex<Vec<Value>>,
    /// Woken on every `send_control` ([`first_sent`] waits on it).
    sent_notify: tokio::sync::Notify,
    closes: AtomicUsize,
    hang: bool,
    fail: bool,
    dead: AtomicBool,
}
fn refusal_t(hang: bool) -> Arc<RefusalT> {
    Arc::new(RefusalT {
        source: net::SourceId::next(),
        sent: std::sync::Mutex::new(Vec::new()),
        sent_notify: tokio::sync::Notify::new(),
        closes: AtomicUsize::new(0),
        hang,
        fail: false,
        dead: AtomicBool::new(false),
    })
}
fn failing_refusal_t() -> Arc<RefusalT> {
    Arc::new(RefusalT {
        source: net::SourceId::next(),
        sent: std::sync::Mutex::new(Vec::new()),
        sent_notify: tokio::sync::Notify::new(),
        closes: AtomicUsize::new(0),
        hang: false,
        fail: true,
        dead: AtomicBool::new(false),
    })
}
#[async_trait::async_trait]
impl Transport for RefusalT {
    async fn send_control(&self, msg: &Value) -> Result<()> {
        if self.hang {
            std::future::pending::<()>().await;
        }
        if self.fail {
            anyhow::bail!("channel closed");
        }
        self.sent.lock().unwrap().push(msg.clone());
        self.sent_notify.notify_waiters();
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
    fn force_close(&self) {
        self.closes.fetch_add(1, Ordering::Relaxed);
    }
    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn source_id(&self) -> Option<net::SourceId> {
        Some(self.source)
    }
}

fn refusal() -> Value {
    json!({ "type": "link-revoked", "reason": "forgotten" })
}

/// The first control frame written to `t`, once one is: waits on the
/// transport's own write event (interest registered before the check, so a
/// write between the check and the wait is not missed), bounded at 1 s.
async fn first_sent(t: &RefusalT) -> Option<Value> {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let written = t.sent_notify.notified();
            tokio::pin!(written);
            written.as_mut().enable();
            if let Some(v) = t.sent.lock().unwrap().first() {
                return v.clone();
            }
            written.await;
        }
    })
    .await
    .ok()
}

/// The nonce of the `link-revoked` the closer task wrote, once it has.
async fn written_refusal_nonce(t: &RefusalT) -> String {
    let v = first_sent(t).await.expect("the closer never wrote the refusal");
    assert_eq!(v["type"], "link-revoked", "the refusal is the first frame");
    assert_eq!(v["reason"], "forgotten", "the refusal keeps its reason");
    v["nonce"].as_str().expect("the refusal carries a nonce").to_string()
}

fn revoked_ack(pid: &str, source: net::SourceId, nonce: &str) -> Ev {
    Ev::Sourced {
        pid: pid.to_string(),
        source,
        inner: Box::new(Ev::Control(
            pid.to_string(),
            json!({ "type": "link-revoked-ack", "nonce": nonce }),
        )),
    }
}

async fn closed_within(t: &RefusalT, bound: Duration) -> bool {
    let until = Instant::now() + bound;
    while Instant::now() < until {
        if t.closes.load(Ordering::Relaxed) > 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    t.closes.load(Ordering::Relaxed) > 0
}

/// An installed WebRTC link's event stream, as `apply_built_peer` leaves it.
fn own_stream(conn: &mut Conn, pid: &str, generation: u32) -> mpsc::UnboundedSender<Ev> {
    let (etx, erx) = mpsc::unbounded_channel();
    conn.sources.link_events.insert(
        pid.to_string(),
        LinkEvents {
            generation,
            rx: std::sync::Mutex::new(erx),
            departure_ready: None,
            departure_pending: None,
        },
    );
    etx
}

/// F1 (daemon-path gate): a write returning Ok is not delivery, and the
/// close discards what is still queued. The revoked link leaves routing at
/// once, but its transport closes only on the peer's ack for THIS cut,
/// bound by NONCE only (pid plus nonce): a stale nonce, or the right nonce
/// for another pid, does nothing, while the right nonce for this pid counts
/// from any source. This is the main-queue path (a link with no candidate
/// stream).
#[tokio::test]
async fn a_revoked_link_closes_on_the_peers_ack_and_not_before() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = refusal_t(false);
    conn.links.insert("sid-r".into(), direct_link("sid-r", "b", "user@b", t.clone()));
    let start = Instant::now();
    assert!(conn.drop_link_after_refusal("sid-r", refusal()));
    assert!(!conn.links.contains_key("sid-r"), "the cut link stayed routable");
    let nonce = written_refusal_nonce(&t).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(t.closes.load(Ordering::Relaxed), 0, "closed before the peer acked");
    assert!(conn.stage_event(revoked_ack("sid-r", t.source, "not-this-cut")).is_none());
    assert!(conn.stage_event(revoked_ack("sid-x", t.source, &nonce)).is_none());
    assert_eq!(conn.sources.closing.len(), 1, "a stale nonce or another pid completed the cut");
    assert!(!closed_within(&t, Duration::from_millis(100)).await, "closed on a stale ack");
    // The peer may answer on another path of the same session (its primary
    // after a promotion): the nonce binds it, not the source.
    assert!(
        conn.stage_event(revoked_ack("sid-r", net::SourceId::next(), &nonce)).is_none(),
        "the ack authorizes nothing and is never dispatched"
    );
    assert!(conn.sources.closing.is_empty(), "the matching ack did not complete the cut");
    assert!(closed_within(&t, Duration::from_millis(500)).await, "not closed after the ack");
    assert!(
        start.elapsed() < REFUSAL_ACK_BUDGET,
        "closed by the budget, not by the ack ({:?})",
        start.elapsed()
    );
}

/// The path the first version missed: a link built by `apply_built_peer`
/// (a WebRTC DataChannel link) delivers ONLY on its own candidate stream,
/// which the loop drains once per turn (up to 2 s on an idle daemon). The
/// closer reads that stream itself, so the ack closes the link with no
/// loop turn at all: nothing here calls `pump_builds` or `stage_event`.
/// Nothing else read from the cut link is forwarded.
#[tokio::test]
async fn a_cut_links_own_stream_ack_needs_no_loop_turn() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let t = refusal_t(false);
    conn.links.insert("sid-e".into(), direct_link("sid-e", "b", "user@b", t.clone()));
    let etx = own_stream(&mut conn, "sid-e", 7);
    let start = Instant::now();
    assert!(conn.drop_link_after_refusal("sid-e", refusal()));
    assert_eq!(conn.sources.closing.len(), 1, "the main-queue path is watched as well");
    let nonce = written_refusal_nonce(&t).await;
    let _ = etx.send(Ev::Sourced {
        pid: "sid-e".into(),
        source: t.source,
        inner: Box::new(Ev::Control("sid-e".into(), json!({ "type": "exec-close", "sid": 1 }))),
    });
    let _ = etx.send(revoked_ack("sid-e", t.source, "not-this-cut"));
    let _ = etx.send(revoked_ack("sid-x", t.source, &nonce));
    assert!(!closed_within(&t, Duration::from_millis(150)).await, "closed on a stale ack");
    let _ = etx.send(revoked_ack("sid-e", t.source, &nonce));
    assert!(closed_within(&t, Duration::from_millis(300)).await, "not closed after the ack");
    assert!(start.elapsed() < REFUSAL_ACK_BUDGET, "closed by the budget, not by the ack");
    while let Ok(ev) = rx.try_recv() {
        if let Ev::Sourced { pid, .. } = &ev {
            assert_ne!(pid, "sid-e", "an event from the cut link was forwarded");
        }
    }
}

/// A device that cannot read its own access store cuts nobody as revoked:
/// it refuses the link (fail closed) but never tells the peer "device
/// revoked" and records no refusal of the peer's key. The owner's Mac ran a
/// 0.9.10 daemon on 0.9.9 state and closed its link to build-1 as "frozen or
/// removed in access store (device revoked)"; build-1 was never revoked.
#[tokio::test]
async fn an_unreadable_store_cuts_nobody_as_revoked() {
    let (mut conn, _far, _rx) = test_conn().await;
    let cache = crate::access_store::SharedAccessStore::new();
    cache.set_cut_snapshot(crate::access_store::CutSnapshot::FailClosed);
    conn.set_access_cache(cache);
    let t = refusal_t(false);
    conn.links.insert("sid-u".into(), direct_link("sid-u", "b", "user@b", t.clone()));
    assert_eq!(conn.peer_standing(&[7; 32]), crate::access_store::PeerStanding::Unknown, "an unreadable store is no verdict");
    assert!(conn.peer_standing(&[7; 32]).refuses(), "an unreadable store still refuses (fail closed)");
    conn.cut_link("sid-u", Some((&[7; 32], "b")));
    assert!(!conn.links.contains_key("sid-u"), "the link stayed routable");
    // The drop's last act is the transport's close (`close_dropped_link`,
    // after its grace): once it has run, a refusal the cut was going to
    // write has been written (a closer writes before it closes).
    assert!(
        closed_within(&t, DROP_CLOSE_GRACE + Duration::from_secs(1)).await,
        "the refused link was never closed"
    );
    let sent = t.sent.lock().unwrap().clone();
    assert!(
        sent.iter().all(|v| v["type"] != "link-revoked" && v["code"] != "cert-revoked"),
        "the peer was told it is revoked: {sent:?}"
    );
    assert!(conn.key_refusals.is_empty(), "a refusal of the peer's key was recorded");
    assert!(conn.cut_senders.is_empty(), "a local sender would be told the peer was revoked");
    // FailClosed is also a store that was busy: the words never tell anyone
    // to reset (that advice is `state_refusal`'s, before the daemon starts).
    let src = tunlion_source_scan::source!("../conn.rs");
    let cut = src.split("pub fn cut_link(").nth(1).unwrap().split("\n    }\n").next().unwrap();
    assert!(!cut.contains("UNREADABLE_STATE") && !cut.contains("reset"), "cut_link names a remedy for a busy store");
}

/// The control: a device the owner cut IS told it was revoked, with its
/// key recorded; the same call for a key the snapshot does not cut tells
/// nothing. What the peer is told follows the standing, never the call.
#[tokio::test]
async fn only_a_cut_standing_is_told_as_revoked() {
    let (mut conn, _far, _rx) = test_conn().await;
    let cache = crate::access_store::SharedAccessStore::new();
    cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active([[7u8; 32]].into_iter().collect()));
    conn.set_access_cache(cache);
    assert_eq!(conn.peer_standing(&[7; 32]), crate::access_store::PeerStanding::Cut);
    assert_eq!(conn.peer_standing(&[8; 32]), crate::access_store::PeerStanding::Admitted);
    let cut = refusal_t(false);
    conn.links.insert("sid-c".into(), direct_link("sid-c", "b", "user@b", cut.clone()));
    conn.cut_link("sid-c", Some((&[7; 32], "b")));
    let told = first_sent(&cut).await.expect("a cut device was not told why");
    assert_eq!(told["type"], "link-revoked", "{told}");
    assert_eq!(told["code"], "cert-revoked", "{told}");
    assert_eq!(conn.key_refusals.len(), 1, "the cut key was not recorded");
    let other = refusal_t(false);
    conn.links.insert("sid-a".into(), direct_link("sid-a", "c", "user@c", other.clone()));
    conn.cut_link("sid-a", Some((&[8; 32], "c")));
    assert!(!conn.links.contains_key("sid-a"));
    assert!(closed_within(&other, DROP_CLOSE_GRACE + Duration::from_secs(1)).await);
    assert!(
        other.sent.lock().unwrap().iter().all(|v| v["type"] != "link-revoked"),
        "a device the store does not cut was told it is revoked"
    );
    assert_eq!(conn.key_refusals.len(), 1, "a key the store does not cut was recorded as refused");
}

/// The cut link's reader ended (its stream's sender dropped) on a dead
/// transport: no ack can arrive on any path, so the closer closes at once,
/// not at the budget.
#[tokio::test]
async fn a_cut_link_whose_reader_ended_closes_at_once() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = refusal_t(false);
    conn.links.insert("sid-d".into(), direct_link("sid-d", "b", "user@b", t.clone()));
    let etx = own_stream(&mut conn, "sid-d", 7);
    let start = Instant::now();
    assert!(conn.drop_link_after_refusal("sid-d", refusal()));
    let _ = written_refusal_nonce(&t).await;
    t.dead.store(true, Ordering::Relaxed);
    drop(etx);
    assert!(closed_within(&t, Duration::from_millis(500)).await, "left open after the reader ended");
    assert!(start.elapsed() < REFUSAL_ACK_BUDGET, "waited out the budget for a dead reader");
}

/// The branch the two-link fix relies on: a cut link with its OWN stream
/// whose reader ends while the transport is still alive (the peer answers
/// on another path of the same session). The closer must keep waiting,
/// and the ack for the SAME nonce from a DIFFERENT source, delivered
/// through the main queue, completes the cut. Fails if the stream's end
/// stopped the wait unconditionally, or if the main-queue signal were not
/// registered alongside the stream.
#[tokio::test]
async fn an_ack_on_another_path_completes_a_cut_whose_own_stream_ended() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = refusal_t(false);
    conn.links.insert("sid-s".into(), direct_link("sid-s", "b", "user@b", t.clone()));
    let etx = own_stream(&mut conn, "sid-s", 7);
    let start = Instant::now();
    assert!(conn.drop_link_after_refusal("sid-s", refusal()));
    let nonce = written_refusal_nonce(&t).await;
    drop(etx);
    assert!(
        !closed_within(&t, Duration::from_millis(300)).await,
        "the stream's end on a live transport stopped the wait"
    );
    assert!(
        conn.stage_event(revoked_ack("sid-s", net::SourceId::next(), &nonce)).is_none(),
        "the ack was dispatched"
    );
    assert!(
        closed_within(&t, REFUSAL_ACK_BUDGET.saturating_sub(start.elapsed())).await,
        "the ack on another path did not complete the cut"
    );
    assert!(start.elapsed() < REFUSAL_ACK_BUDGET, "closed by the budget, not by the ack");
}

/// A candidate stream left from an EARLIER generation of the pid (a
/// replacement such as a direct upgrade) is not where this transport
/// delivers, and must not be watched: an event on it is not this link's.
/// The cut still waits on the main-queue signal for its ack.
#[tokio::test]
async fn a_stale_generation_stream_is_not_taken_for_the_ack() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = refusal_t(false);
    conn.links.insert("sid-g".into(), direct_link("sid-g", "b", "user@b", t.clone()));
    let stale = own_stream(&mut conn, "sid-g", 6);
    assert!(conn.drop_link_after_refusal("sid-g", refusal()));
    assert_eq!(conn.sources.closing.len(), 1, "a stale stream was taken instead of the signal path");
    let nonce = written_refusal_nonce(&t).await;
    let _ = stale.send(revoked_ack("sid-g", t.source, &nonce));
    assert!(
        !closed_within(&t, Duration::from_millis(300)).await,
        "the stale stream was watched"
    );
    assert!(conn.stage_event(revoked_ack("sid-g", t.source, &nonce)).is_none());
    assert!(closed_within(&t, Duration::from_millis(500)).await, "not closed after the ack");
}

/// A peer that never acks (dead, or an older build) costs the budget and
/// no more: the transport is closed then, and the entry is forgotten. An
/// ack arriving after that is consumed, never dispatched, and closes
/// nothing twice.
#[tokio::test]
async fn a_revoked_link_with_no_ack_closes_at_the_budget() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = refusal_t(false);
    conn.links.insert("sid-n".into(), direct_link("sid-n", "b", "user@b", t.clone()));
    assert!(conn.drop_link_after_refusal("sid-n", refusal()));
    let nonce = written_refusal_nonce(&t).await;
    tokio::time::sleep(REFUSAL_ACK_BUDGET - Duration::from_millis(500)).await;
    assert_eq!(t.closes.load(Ordering::Relaxed), 0, "closed before the budget");
    assert!(closed_within(&t, Duration::from_millis(1500)).await, "left open past the budget");
    assert!(
        conn.stage_event(revoked_ack("sid-n", t.source, &nonce)).is_none(),
        "a late ack was dispatched"
    );
    conn.pump_builds();
    assert!(conn.sources.closing.is_empty(), "a finished cut stayed registered");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(t.closes.load(Ordering::Relaxed), 1, "a late ack closed the link again");
}

/// A frozen peer whose write never completes: the drop returns at once (it
/// is synchronous; the wait is on a task), and the transport is still
/// closed at the budget.
#[tokio::test]
async fn a_revoked_link_to_a_frozen_peer_never_holds_the_caller() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = refusal_t(true);
    conn.links.insert("sid-f".into(), direct_link("sid-f", "b", "user@b", t.clone()));
    let start = Instant::now();
    assert!(conn.drop_link_after_refusal("sid-f", refusal()));
    assert!(start.elapsed() < Duration::from_millis(200), "the drop waited on the peer");
    assert!(
        closed_within(&t, REFUSAL_ACK_BUDGET + Duration::from_millis(1500)).await,
        "a frozen peer kept the cut transport open"
    );
}

/// A write that fails (the transport is already gone) closes at once.
#[tokio::test]
async fn a_revoked_link_whose_write_fails_closes_at_once() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = failing_refusal_t();
    conn.links.insert("sid-w".into(), direct_link("sid-w", "b", "user@b", t.clone()));
    let start = Instant::now();
    assert!(conn.drop_link_after_refusal("sid-w", refusal()));
    assert!(closed_within(&t, Duration::from_millis(500)).await, "left open after a failed write");
    assert!(start.elapsed() < REFUSAL_ACK_BUDGET);
}

/// No transport (a WebRTC link that never reached ChannelReady): nothing
/// is attempted, the link is still dropped, and nothing is registered.
#[tokio::test]
async fn a_revoked_link_with_no_transport_is_a_plain_drop() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(crate::host::VecLog::new());
    conn.log = log.clone() as Arc<dyn LogSink>;
    let t = refusal_t(false);
    let mut l = direct_link("sid-t", "b", "user@b", t.clone());
    l.transport = None;
    conn.links.insert("sid-t".into(), l);
    assert!(!conn.drop_link_after_refusal("sid-t", refusal()));
    assert!(!conn.links.contains_key("sid-t"), "the link survived");
    assert!(conn.sources.closing.is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(t.sent.lock().unwrap().is_empty(), "a refusal went out with no transport");
    let lines = log.take();
    assert!(
        lines.iter().any(|(_, l)| l.contains("link-revoked to sid-t: dropped_no_transport")),
        "the skipped refusal was not logged: {lines:?}"
    );
}

/// An unassigned source cannot carry a source-tagged ack: the refusal is
/// still written, nothing is awaited or registered, and the link closes
/// at once.
#[tokio::test]
async fn a_revoked_link_with_an_unassigned_source_awaits_no_ack() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = refusal_t(false);
    let mut l = direct_link("sid-u", "b", "user@b", t.clone());
    l.source = net::SourceId::UNASSIGNED;
    conn.links.insert("sid-u".into(), l);
    let start = Instant::now();
    assert!(conn.drop_link_after_refusal("sid-u", refusal()));
    assert!(conn.sources.closing.is_empty(), "an unbindable cut was registered");
    let _ = written_refusal_nonce(&t).await;
    assert!(closed_within(&t, Duration::from_millis(500)).await);
    assert!(start.elapsed() < REFUSAL_ACK_BUDGET, "waited for an ack that cannot come");
}

/// F1a's shape: a forget dooms TWO links to one peer together (here a
/// stale one whose transport is already gone, and the live one). Each cut
/// has its own nonce and waits for its own ack: the dead one closes at once
/// on its failed write, the live one only on ITS nonce. An ack with the
/// other cut's nonce, or for the other pid, cannot complete it.
#[tokio::test]
async fn two_links_of_one_peer_cut_together_each_wait_for_their_own_ack() {
    let (mut conn, _far, _rx) = test_conn().await;
    let gone = failing_refusal_t();
    let live = refusal_t(false);
    conn.links.insert("sid-old".into(), direct_link("sid-old", "b", "user@b", gone.clone()));
    conn.links.insert("sid-new".into(), direct_link("sid-new", "b", "user@b", live.clone()));
    assert!(conn.drop_link_after_refusal("sid-old", refusal()));
    assert!(conn.drop_link_after_refusal("sid-new", refusal()));
    assert!(closed_within(&gone, Duration::from_millis(500)).await, "the dead link stayed open");
    let n_live = written_refusal_nonce(&live).await;
    let n_other = conn
        .sources.closing
        .iter()
        .find(|(n, e)| e.pid == "sid-old" && **n != n_live)
        .map(|(n, _)| n.clone())
        .expect("the dead cut keeps its own entry until the next prune");
    assert!(conn.stage_event(revoked_ack("sid-new", live.source, &n_other)).is_none());
    assert!(conn.stage_event(revoked_ack("sid-old", live.source, &n_live)).is_none());
    assert!(!closed_within(&live, Duration::from_millis(150)).await, "closed on another cut's ack");
    assert!(conn.stage_event(revoked_ack("sid-new", live.source, &n_live)).is_none());
    assert!(closed_within(&live, Duration::from_millis(500)).await, "not closed after its ack");
}

/// An ack that comes back on a CURRENT link of the same pid (the peer
/// answered on a path this side re-established) still completes the cut,
/// and is consumed, never dispatched.
#[tokio::test]
async fn an_ack_on_a_current_link_of_the_same_pid_completes_the_cut() {
    let (mut conn, _far, _rx) = test_conn().await;
    let cut = refusal_t(false);
    conn.links.insert("sid-c".into(), direct_link("sid-c", "b", "user@b", cut.clone()));
    assert!(conn.drop_link_after_refusal("sid-c", refusal()));
    let nonce = written_refusal_nonce(&cut).await;
    let again = refusal_t(false);
    conn.links.insert("sid-c".into(), direct_link("sid-c", "b", "user@b", again.clone()));
    assert!(
        conn.stage_event(revoked_ack("sid-c", again.source, &nonce)).is_none(),
        "an ack on a current link was dispatched"
    );
    assert!(conn.sources.closing.is_empty());
    assert!(closed_within(&cut, Duration::from_millis(500)).await, "not closed after the ack");
    assert_eq!(again.closes.load(Ordering::Relaxed), 0, "the current link was closed");
}

/// A store view set for one event's handler is gone once its scope ends,
/// however the handler ends (here, the loop pass cut short), so nothing the
/// loop runs next (`pump_builds` installing a build, an adoption) answers a
/// store question from it: each reads the store as it is then.
#[tokio::test]
async fn a_store_view_never_outlives_its_handler() {
    let host = TestHost {
        devices: vec![("now".into(), "s-now".into())],
        revoked_records: vec!["now".into()],
        ..Default::default()
    };
    let (conn, _far, _rx) = test_conn_with_host(Arc::new(host)).await;
    let view = Arc::new(StoreView { devices: vec![("then".into(), "s-then".into())], ..Default::default() });
    for pass in 0..2 {
        let _scope = conn.scope_store_view((pass == 0).then(|| view.clone()));
        if pass == 0 {
            assert_eq!(conn.store_devices(), vec![("then".to_string(), "s-then".to_string())]);
            assert!(!conn.store_secret_revoked("s-now"), "the handler answers from its view");
            continue;
        }
        assert!(conn.store_view().is_none(), "the previous handler's view leaked");
        assert_eq!(conn.store_devices(), vec![("now".to_string(), "s-now".to_string())]);
        assert!(conn.store_secret_revoked("s-now"), "read the store as it is now");
    }
    let scope = conn.scope_store_view(Some(view));
    drop(scope);
    assert!(conn.store_view().is_none());
}

// --- #892: the direct flap memory and warm-hold's held link, on the Conn ---

/// A direct-QUIC-shaped transport that reports how its path ended
/// (`Transport::path_life`), with a real source and attempt so it can stand
/// as an upgrade standby.
struct FlapQuic {
    alive: AtomicBool,
    lived_ms: u64,
    lost: bool,
    source: net::SourceId,
    attempt: net::AttemptId,
    beat_nonce: std::sync::Mutex<Option<(u64, u64)>>,
    /// Test clock control for heartbeat acks: stamp override for the next
    /// send_heartbeat (None = real now) and a kill switch for acks.
    /// Defaults preserve the instant-ack behavior every other test uses.
    ack_stamp: std::sync::Mutex<Option<u64>>,
    acks_on: AtomicBool,
    /// How many times the owning loop said it made a pass.
    noted: AtomicUsize,
}
impl FlapQuic {
    fn with(attempt: net::AttemptId, lived_ms: u64, lost: bool) -> Arc<Self> {
        Arc::new(FlapQuic {
            alive: AtomicBool::new(true),
            lived_ms,
            lost,
            source: net::SourceId::next(),
            attempt,
            beat_nonce: std::sync::Mutex::new(None),
            ack_stamp: std::sync::Mutex::new(None),
            acks_on: AtomicBool::new(true),
            noted: AtomicUsize::new(0),
        })
    }
    /// The network lost this path `ms` after setup (QUIC idle timeout).
    fn lost_after(ms: u64) -> Arc<Self> {
        Self::with(net::AttemptId::next(), ms, true)
    }
    /// Closed by a choice (a one-shot finishing) after `ms`.
    fn closed_after(ms: u64) -> Arc<Self> {
        Self::with(net::AttemptId::next(), ms, false)
    }
    fn healthy() -> Arc<Self> {
        Self::with(net::AttemptId::next(), 0, false)
    }
}
#[async_trait::async_trait]
impl Transport for FlapQuic {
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
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    fn is_dead(&self) -> bool {
        !self.alive.load(Ordering::Relaxed)
    }
    fn idle_ms(&self) -> u64 {
        0
    }
    fn force_close(&self) {
        self.alive.store(false, Ordering::Relaxed);
    }
    fn heartbeat_ready(&self) -> bool {
        true
    }
    fn note_loop_progress(&self) {
        self.noted.fetch_add(1, Ordering::Relaxed);
    }
    fn send_heartbeat(&self, nonce: u64) -> Result<()> {
        let stamp = self
            .ack_stamp
            .lock()
            .unwrap()
            .unwrap_or_else(filament_transport::clock::now_ms);
        *self.beat_nonce.lock().unwrap() = Some((nonce, stamp));
        Ok(())
    }
    fn take_heartbeat_ack(&self) -> Option<filament_transport::heartbeat::HeartbeatAck> {
        if !self.acks_on.load(Ordering::Relaxed) {
            return None;
        }
        let (nonce, sent_ms) = self.beat_nonce.lock().unwrap().take()?;
        Some(filament_transport::heartbeat::HeartbeatAck {
            nonce,
            received_ms: sent_ms,
        })
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn source_id(&self) -> Option<net::SourceId> {
        Some(self.source)
    }
    fn attempt_id(&self) -> Option<net::AttemptId> {
        Some(self.attempt)
    }
    fn path_life(&self) -> Option<net::PathLife> {
        Some(net::PathLife {
            lived_ms: self.lived_ms,
            lost: self.lost,
        })
    }
}

const MAC_DEVICE: [u8; 32] = [0x3a; 32];
const OTHER_DEVICE: [u8; 32] = [0x3b; 32];
fn flap_key_of(device: [u8; 32]) -> String {
    crate::link_manager::flap_keys(Some(&device)).remove(0)
}
fn mac_key() -> String {
    flap_key_of(MAC_DEVICE)
}

fn mac_entry(pid: &str) -> Value {
    json!({ "id": pid, "name": "user@mac", "uid": "uid-mac", "channel": "channel-of-s-mac" })
}

/// A direct link to the mac's DAEMON, as `adopt_direct` builds it.
fn mac_direct(pid: &str, t: Arc<dyn Transport>) -> Link {
    let mut l = direct_link(pid, "mac", "user@mac", t);
    l.uid = Some("uid-mac".into());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    l.peer_daemon = true;
    l.identity_device_pub = Some(MAC_DEVICE);
    l
}

async fn flap_conn() -> (Conn, tokio::net::TcpStream, mpsc::UnboundedReceiver<Ev>) {
    let host = Arc::new(TestHost {
        devices: vec![
            ("mac".to_string(), "s-mac".to_string()),
            ("other".to_string(), "s-other".to_string()),
        ],
        certs: vec![(
            "mac".to_string(),
            filament_id::DeviceCert::certify_with(
                &ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap(),
                MAC_DEVICE,
                filament_id::now_secs(),
                3600,
            )
            .unwrap(),
        )],
        ..Default::default()
    });
    let (mut conn, far, rx) = test_conn_with_host(host).await;
    // A daemon session: direct is permitted and the upgrade prober eligible.
    conn.direct_ok = true;
    conn.resil.warm_standby = true;
    conn.resil.flap_params = crate::link_manager::FlapParams::DEFAULT;
    (conn, far, rx)
}

/// Two direct paths to the mac's daemon lost 23 s and 26 s after setup.
fn two_early_deaths(conn: &mut Conn) {
    for (pid, lived) in [("sid-d1", 23_000), ("sid-d2", 26_000)] {
        conn.roster.insert(pid.into(), mac_entry(pid));
        conn.links.insert(pid.into(), mac_direct(pid, FlapQuic::lost_after(lived)));
        conn.drop_link(pid, DropReason::VerdictDown);
    }
}

/// A fleet sibling that restarted comes back as a new sid. Its dial has no
/// pairing (the fleet rendezvous secret keys it) and no link yet, so the only
/// thing that says whose device the sid is is the presence name its roster
/// entry carries, which a link of that device proved a key for. The cooldown the
/// device earned is not forgotten by the restart: the new sid's dial goes to
/// WebRTC (#892 gate F6).
#[tokio::test]
async fn a_restarted_fleet_sibling_in_cooldown_is_dialed_on_webrtc() {
    let (mut conn, _far, _rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    conn.roster.insert("sid-new".into(), mac_entry("sid-new"));
    conn.start_direct_fleet("sid-new", "fleet-rendezvous-secret").await;
    assert!(
        conn.resil.relay_committed.contains("sid-new"),
        "the restarted device's new sid was dialed direct inside its cooldown"
    );
    assert!(!conn.direct_pending.contains_key("sid-new"));
}

/// A peer whose links never prove is built again only when the one pacing
/// decision allows, from every path alike: a WebRTC build (or a responder to
/// its offer), a direct dial (or the answer to its direct dial), a LAN link,
/// and the retry ladder's next rung. Each unproven end doubles the wait, up to
/// the heal bound; the peer signalling us again (which lifts its sid's
/// retirement) does not shorten it; a proof or a network change clears it.
/// On the live mesh (2027-01-01) the Mac and dovm rebuilt a link that could
/// not prove every 15 to 20 s from both ends for twelve minutes, each side's
/// offers restarting the other's builds.
#[tokio::test]
async fn a_peer_whose_links_never_prove_is_rebuilt_on_one_backed_off_schedule() {
    let (mut conn, _far, _rx) = flap_conn().await;
    let (never, fresh) = ("sid-never-proves", "sid-fresh");
    // Control: a peer with no history is built at once by each path.
    conn.roster.insert(fresh.into(), mac_entry(fresh));
    assert_eq!(conn.may_build(fresh, crate::conn::BuildRole::Start), crate::conn::Pace::Now);
    conn.start_direct_fleet(fresh, "fleet-rv").await;
    assert!(conn.direct_pending.contains_key(fresh), "precondition: the direct path dials a fresh peer");

    // The peer's link never proved and was given up.
    conn.roster.insert(never.into(), mac_entry(never));
    conn.links.insert(never.into(), relay_link(never, "mac", "user@mac", FlapQuic::healthy()));
    conn.retire_link(never, DropReason::StuckLadder);
    assert!(!conn.links.contains_key(never));
    assert_eq!(conn.may_build(never, crate::conn::BuildRole::Start), crate::conn::Pace::Now, "the first rebuild is free");
    conn.note_build_unproven(never, 100);
    let crate::conn::Pace::NotBefore(at) = conn.may_build(never, crate::conn::BuildRole::Start) else { panic!("a second unproven end paces the next build") };
    assert!(at > Instant::now() && at <= Instant::now() + Duration::from_secs(1));
    // Its signal lifts the sid's retirement; it does not make a build due.
    conn.note_sid_contact(never);
    assert!(matches!(conn.may_build(never, crate::conn::BuildRole::Start), crate::conn::Pace::NotBefore(_)), "the peer's contact restarted the build");
    // Every path asks and builds nothing.
    conn.start_direct_fleet(never, "fleet-rv").await;
    assert!(!conn.direct_pending.contains_key(never), "the direct dial was not paced");
    conn.establish_as(json!({ "id": never, "name": "user@mac", "uid": "uid-mac" }), None).await.unwrap();
    assert!(!conn.links.contains_key(never) && !conn.build_pending(never), "the WebRTC build was not paced");
    // Each further unproven end doubles the wait, to the heal bound.
    for (generation, wait) in [(101u32, 2u64), (102, 4), (103, 8), (104, 16), (105, 30), (106, 30)] {
        conn.note_build_unproven(never, generation);
        let crate::conn::Pace::NotBefore(at) = conn.may_build(never, crate::conn::BuildRole::Start) else { panic!("paced") };
        let left = at.saturating_duration_since(Instant::now());
        assert!(left <= Duration::from_secs(wait) && left + Duration::from_secs(1) > Duration::from_secs(wait), "gen {generation}: {left:?}");
    }
    // A proof clears it; so does a local network change.
    conn.note_link_proved(never, 107);
    assert_eq!(conn.may_build(never, crate::conn::BuildRole::Start), crate::conn::Pace::Now);
    conn.note_build_unproven(never, 108);
    conn.forget_build_pacing();
    assert_eq!(conn.may_build(never, crate::conn::BuildRole::Start), crate::conn::Pace::Now);
}

/// Only the side that starts a build is paced: an answer to the peer's
/// attempt (a responder to its offer, the answer to its direct dial) is never
/// refused, however many of this peer's links ended unproven. When both ends
/// paced their answers too, each refused the other's attempts in alternating
/// windows and both could sit at the cap with nothing connecting (review of
/// merge/0910-roots, M6).
#[tokio::test]
async fn a_paced_peer_is_still_answered() {
    let (mut conn, _far, _rx) = flap_conn().await;
    let pid = "sid-paced-dialer";
    conn.roster.insert(pid.into(), mac_entry(pid));
    for generation in 200..206 {
        conn.note_build_unproven(pid, generation);
    }
    assert!(matches!(conn.may_build(pid, crate::conn::BuildRole::Start), crate::conn::Pace::NotBefore(_)));
    assert_eq!(conn.may_build(pid, crate::conn::BuildRole::Answer), crate::conn::Pace::Now);
    // This end's own dial waits ...
    conn.start_direct_fleet(pid, "fleet-rv").await;
    assert!(!conn.direct_pending.contains_key(pid), "this end's own dial was not paced");
    // ... its answer to the peer's direct dial does not.
    conn.answer_direct_fleet(pid, "fleet-rv").await;
    assert!(conn.direct_pending.contains_key(pid), "the answer to the peer's direct dial was paced");
    let _ = conn.take_direct_pending(pid);
    // Nor does a responder to its offer; this end's own build does.
    conn.establish_as(json!({ "id": pid, "name": "user@mac", "uid": "uid-mac" }), None).await.unwrap();
    assert!(!conn.links.contains_key(pid) && !conn.build_pending(pid), "this end's own build was not paced");
    conn.establish_as(json!({ "id": pid, "name": "user@mac", "uid": "uid-mac" }), Some(true)).await.unwrap();
    assert!(conn.links.contains_key(pid) || conn.build_pending(pid), "the responder to the peer's offer was paced");
}

/// A sibling met on the fleet channel is bound to the fleet label and the
/// fleet rendezvous secret; no pairing holds that secret. Re-dialling its
/// binding (heartbeat Down, a wedged link's rebuild, a ladder rung) dials it
/// the fleet way: it is not dropped as "no record holds the pair secret"
/// (#892 gate F1: the second early death never came because the first one's
/// re-dial was never made).
#[tokio::test]
async fn a_fleet_sibling_binding_is_redialled_as_a_fleet_dial() {
    let (mut conn, _far, _rx) = flap_conn().await;
    conn.roster.insert("sid-f".into(), mac_entry("sid-f"));
    conn.redial_direct("sid-f", &(crate::limits::FLEET_LINK_NAME.to_string(), "fleet-rendezvous-secret".into())).await;
    assert!(conn.direct_pending.contains_key("sid-f"), "a fleet binding was not re-dialled");
}

/// The name is a hint to cool a dial, never an identity: a peer announcing
/// a name no proved link carried is not cooled.
#[tokio::test]
async fn an_unknown_name_is_not_cooled() {
    let (mut conn, _far, _rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    let mut e = mac_entry("sid-x");
    e["name"] = json!("user@someone-else");
    conn.roster.insert("sid-x".into(), e);
    conn.start_direct_fleet("sid-x", "fleet-rendezvous-secret").await;
    assert!(!conn.resil.relay_committed.contains("sid-x"));
}

/// #892: the first early death changes nothing; the second puts the device
/// in a cooldown, and its next dial is built on WebRTC with the upgrade
/// prober armed for the cooldown's end. Another device is untouched.
#[tokio::test]
async fn the_second_early_direct_death_builds_the_next_link_on_webrtc() {
    let (mut conn, _far, _rx) = flap_conn().await;
    conn.links.insert("sid-d1".into(), mac_direct("sid-d1", FlapQuic::lost_after(23_000)));
    conn.drop_link("sid-d1", DropReason::VerdictDown);
    conn.roster.insert("sid-d2".into(), mac_entry("sid-d2"));
    conn.start_direct("sid-d2", "s-mac").await;
    assert!(
        conn.direct_pending.contains_key("sid-d2"),
        "one early death must not take direct away"
    );
    assert!(!conn.resil.relay_committed.contains("sid-d2"));
    let _ = conn.take_direct_pending("sid-d2");

    conn.links.insert("sid-d2".into(), mac_direct("sid-d2", FlapQuic::lost_after(26_000)));
    conn.drop_link("sid-d2", DropReason::VerdictDown);
    let st = conn.resil.direct_flap.get(&mac_key()).copied().expect("no flap record");
    assert_eq!(st.level, 1, "the second early death did not start a cooldown");

    conn.roster.insert("sid-d3".into(), mac_entry("sid-d3"));
    conn.start_direct("sid-d3", "s-mac").await;
    assert!(!conn.direct_pending.contains_key("sid-d3"), "direct was raced during the cooldown");
    assert!(conn.resil.relay_committed.contains("sid-d3"), "the dial was not committed to WebRTC");
    assert!(
        conn.links.contains_key("sid-d3") || conn.builds.builds.contains_key("sid-d3"),
        "no WebRTC link was started for the device"
    );
    assert!(!conn.relay_only, "a flap cooldown must not force the session onto TURN");
    let next_at = conn
        .resil
        .upgrade_probe
        .get("sid-d3")
        .and_then(|u| u.next_at)
        .expect("the upgrade prober was not armed");
    assert!(
        next_at >= Instant::now() + Duration::from_secs(29 * 60),
        "the first direct probe is not held to the cooldown's end"
    );

    // A device whose direct path never flapped still races direct first.
    conn.roster.insert(
        "sid-o".into(),
        json!({ "id": "sid-o", "name": "user@other", "uid": "uid-other", "channel": "channel-of-s-other" }),
    );
    conn.start_direct("sid-o", "s-other").await;
    assert!(conn.direct_pending.contains_key("sid-o"), "a stable device lost direct");
    assert!(!conn.resil.relay_committed.contains("sid-o"));
}

/// The relay leg of the direct race is a QUIC link (`direct` is set) whose
/// path is a relay server: its end says nothing about the direct path, so
/// it is never a direct-flap strike, under any relay or leg (build-1,
/// 2026-12-30: dying TURN legs put the Mac's device in a one-hour
/// DIRECT-COOLDOWN). A true direct path that dies the same way strikes.
#[tokio::test]
async fn a_relayed_quic_link_ending_is_never_a_direct_flap() {
    let (mut conn, _far, _rx) = flap_conn().await;
    for (i, route) in ["relay via tunlion", "relay via tunlion over tls", "relay via cloudflare over tcp"]
        .into_iter()
        .enumerate()
    {
        for n in 0..3 {
            let pid = format!("sid-r{i}-{n}");
            let mut relayed = mac_direct(&pid, FlapQuic::lost_after(30_000));
            relayed.direct_route = route.to_string();
            assert!(relayed.direct, "premise: the relay leg is a QUIC link");
            conn.links.insert(pid.clone(), relayed);
            conn.drop_link(&pid, DropReason::VerdictDown);
        }
    }
    assert!(
        conn.resil.direct_flap.is_empty(),
        "a relayed QUIC link's end was counted as a direct flap: {:?}",
        conn.resil.direct_flap
    );
    conn.links.insert("sid-d".into(), mac_direct("sid-d", FlapQuic::lost_after(30_000)));
    conn.drop_link("sid-d", DropReason::VerdictDown);
    assert_eq!(
        conn.resil.direct_flap.get(&mac_key()).map(|st| st.strikes),
        Some(1),
        "a true direct path lost at 30 s is a strike (the test is not vacuous)"
    );
}

/// A killed command process leaves the same idle timeout on our side as a
/// lost path, and a one-shot closes early by choice: neither cools a device.
#[tokio::test]
async fn command_links_and_chosen_closes_never_cool_a_device() {
    let (mut conn, _far, _rx) = flap_conn().await;
    for i in 0..6 {
        let pid = format!("sid-c{i}");
        let mut cli = mac_direct(&pid, FlapQuic::lost_after(20_000));
        cli.peer_daemon = false;
        conn.links.insert(pid.clone(), cli);
        conn.drop_link(&pid, DropReason::VerdictDown);
        let pid = format!("sid-q{i}");
        conn.links.insert(pid.clone(), mac_direct(&pid, FlapQuic::closed_after(4_000)));
        conn.drop_link(&pid, DropReason::VerdictDown);
    }
    assert!(conn.resil.direct_flap.get(&mac_key()).is_none(), "a neutral end left a record");
    conn.roster.insert("sid-n".into(), mac_entry("sid-n"));
    conn.start_direct("sid-n", "s-mac").await;
    assert!(conn.direct_pending.contains_key("sid-n"));
}

/// After the cooldown, direct comes back ONLY through the existing upgrade
/// prober: no probe fires inside the cooldown (not even on a network
/// change), the standby is not adopted before the verify window holds, and
/// is adopted once it has. If that upgraded path dies early again, the
/// device is on probation: one death re-cools it, for twice as long.
#[tokio::test]
async fn after_the_cooldown_direct_returns_only_through_the_verify_window() {
    let (mut conn, _far, _rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    let pid = "sid-w";
    conn.roster.insert(pid.into(), mac_entry(pid));
    // The WebRTC link the cooldown built, to the mac's daemon.
    let serving = FlapQuic::healthy();
    let mut l = relay_link(pid, "mac", "user@mac", serving.clone());
    l.uid = Some("uid-mac".into());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    l.peer_daemon = true;
    conn.links.insert(pid.into(), l);
    let until = conn.direct_cooldown_for(pid, Some("s-mac")).expect("the device is not cooling down");
    conn.commit_flap_cooldown(pid, until).await;

    // Inside the cooldown: a network-change re-probe does not dial direct.
    conn.reprobe_on_network_event();
    conn.tick_upgrade_prober().await;
    assert!(!conn.direct_pending.contains_key(pid), "the prober dialled direct inside the cooldown");
    assert!(
        conn.resil.upgrade_probe[pid].next_at.is_some_and(|at| at + Duration::from_secs(1) >= until),
        "the probe was not pushed back to the cooldown's end"
    );

    // The cooldown ends: the prober fires a probe beside the WebRTC link.
    for st in conn.resil.direct_flap.values_mut() {
        st.cooled_until_ms = Some(filament_transport::clock::now_ms());
    }
    conn.resil.upgrade_probe.get_mut(pid).unwrap().next_at = Some(Instant::now());
    conn.tick_upgrade_prober().await;
    let attempt = match conn.direct_pending.get(pid) {
        Some(p) if p.probe => p.attempt,
        _ => panic!("no upgrade probe once the cooldown ended"),
    };
    let serving_dyn: Arc<dyn Transport> = serving.clone();
    assert!(Arc::ptr_eq(conn.links[pid].transport.as_ref().unwrap(), &serving_dyn));

    // The standby connects (its path will die 25 s in, but holds for now).
    let standby = FlapQuic::with(attempt, 25_000, true);
    let standby_dyn: Arc<dyn Transport> = standby.clone();
    {
        let up = conn.resil.upgrade_probe.get_mut(pid).unwrap();
        up.standby = Some(standby_dyn.clone());
        up.standby_route = "direct-quic";
    }
    conn.judge_upgrade_standby(pid).await; // starts the window
    conn.judge_upgrade_standby(pid).await; // inside it
    assert!(
        conn.resil.relay_committed.contains(pid) && !conn.links[pid].direct,
        "cut over to direct before the verify window held"
    );
    let held = Duration::from_millis(net::upgrade_verify_ms() + 100);
    conn.resil.upgrade_probe.get_mut(pid).unwrap().verify_started = Instant::now().checked_sub(held);
    conn.judge_upgrade_standby(pid).await;
    assert!(
        conn.resil.relay_committed.contains(pid) && !conn.links[pid].direct,
        "cut over on elapsed time alone, before the sustained-beat floor"
    );
    // Sustained samples: adoption only once the beat floor is met too.
    for _ in 0..400 {
        conn.judge_upgrade_standby(pid).await;
    }
    assert!(conn.links[pid].direct, "a standby that held the window was not adopted");
    assert!(conn.links[pid].peer_daemon, "the upgrade forgot the far end is the daemon");
    assert!(Arc::ptr_eq(conn.links[pid].transport.as_ref().unwrap(), &standby_dyn));
    // The relay commitment clears only at the proven edge (release), not at adoption.
    assert!(conn.resil.relay_committed.contains(pid));

    // The upgraded path dies 25 s in: one death on probation re-cools,
    // doubled.
    conn.drop_link(pid, DropReason::VerdictDown);
    let st = conn.resil.direct_flap.get(&mac_key()).copied().unwrap();
    assert_eq!(st.level, 2, "probation did not re-cool on one early death");
    let now = filament_transport::clock::now_ms();
    let left = st.cooled_until_ms.unwrap().saturating_sub(now);
    assert!(left > 59 * 60_000 && left <= 60 * 60_000, "second cooldown is {left} ms, not doubled");
}

/// Order invariant for the upgrade cutover: the relay is not torn down
/// until the adopted direct link carries an authenticated identity and has
/// reached verdict Up. Until then the verified standby sits adopted
/// (ChannelReady drives the loop's identity proof, and the send loop gates
/// any re-offer on that proof by epoch), the relay transport stays held in
/// the probe, and only that edge releases it (no timer: unproven forever
/// leaves the session on relay, direct death rolls back to it). The
/// release identity is the carried Inferred one (the relay link's Proven
/// downgraded at adopt), never a fresh Proven on the new transport.
#[tokio::test]
async fn upgrade_holds_relay_and_reoffer_until_direct_proves_up() {
    let (mut conn, _far, mut rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    let pid = "sid-w";
    conn.roster.insert(pid.into(), mac_entry(pid));
    let serving = FlapQuic::healthy();
    let mut l = relay_link(pid, "mac", "user@mac", serving.clone());
    l.uid = Some("uid-mac".into());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    l.peer_daemon = true;
    // The relay link resolved this peer and proved it over the relay
    // transport; the adopt carry downgrades that proof to Inferred.
    l.identity_device_pub = Some(MAC_DEVICE);
    l.identity_state = IdentityState::Resolved;
    l.identity_binding = BindingStrength::Proven;
    l.trusted = false;
    conn.links.insert(pid.into(), l);
    let until = conn.direct_cooldown_for(pid, Some("s-mac")).expect("the device is not cooling down");
    conn.commit_flap_cooldown(pid, until).await;
    for st in conn.resil.direct_flap.values_mut() {
        st.cooled_until_ms = Some(filament_transport::clock::now_ms());
    }
    conn.resil.upgrade_probe.get_mut(pid).unwrap().next_at = Some(Instant::now());
    conn.tick_upgrade_prober().await;
    let attempt = conn.direct_pending.get(pid).expect("no upgrade probe").attempt;
    let standby = FlapQuic::with(attempt, 25_000, true);
    {
        let up = conn.resil.upgrade_probe.get_mut(pid).unwrap();
        up.standby = Some(standby.clone());
        up.standby_route = "direct-quic";
    }
    conn.judge_upgrade_standby(pid).await;
    conn.judge_upgrade_standby(pid).await;
    let held = Duration::from_millis(net::upgrade_verify_ms() + 100);
    conn.resil.upgrade_probe.get_mut(pid).unwrap().verify_started = Instant::now().checked_sub(held);
    for _ in 0..400 {
        conn.judge_upgrade_standby(pid).await;
    }
    assert!(conn.links[pid].direct, "standby adopted into the link at perform");
    assert!(
        conn.resil.relay_committed.contains(pid),
        "relay commitment cleared before the direct link proved Up"
    );
    assert!(
        conn.resil.upgrade_probe[pid].retiring.is_some(),
        "relay transport not held across the adoption"
    );
    while rx.try_recv().is_ok() {}

    // The carried identity (Inferred after the adopt downgrade) is present
    // from adoption; heartbeat acks land: verdict Up, and the edge releases.
    assert_eq!(
        conn.links[pid].identity_binding,
        BindingStrength::Inferred,
        "the relay proof must read Inferred, not Proven, on the new transport"
    );
    assert_eq!(
        conn.authenticated_device_key(pid),
        Some(MAC_DEVICE),
        "carried identity not authenticated on the adopted link"
    );
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(conn.link_liveness(pid), crate::link_manager::liveness::Liveness::Up { .. }),
        "direct verdict not Up after proof+ack"
    );
    conn.tick_upgrade_prober().await;
    assert!(
        !conn.resil.relay_committed.contains(pid),
        "relay not released after the switch was acknowledged by proof"
    );
    assert!(
        !conn.resil.upgrade_probe.contains_key(pid),
        "switch probe entry not cleared at release"
    );
    let _ = &serving;
}

/// #892 warm-hold: a FleetSibling CLI link of the mac (carrying, but not the
/// daemon) does not stand for the device; warm-hold dials the daemon's sid
/// and leaves the CLI's link alone. With the daemon's link held, it skips.
#[tokio::test]
async fn a_command_link_does_not_keep_warm_hold_from_dialling_the_daemon() {
    let (mut conn, _far, _rx) = flap_conn().await;
    conn.roster.insert("sid-cli".into(), mac_entry("sid-cli"));
    conn.roster.insert("sid-daemon".into(), mac_entry("sid-daemon"));
    let mut cli = relay_link("sid-cli", "mac", "user@mac", FakeQuic::flowing());
    cli.peer_daemon = false;
    conn.links.insert("sid-cli".into(), cli);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    conn.warm_hold_tick().await;
    assert!(
        conn.links.contains_key("sid-daemon") || conn.direct_pending.contains_key("sid-daemon"),
        "warm-hold did not dial the device's daemon"
    );
    assert!(conn.links.contains_key("sid-cli"), "the command link was torn down");

    let (mut conn, _far, _rx) = flap_conn().await;
    conn.roster.insert("sid-daemon".into(), mac_entry("sid-daemon"));
    conn.roster.insert("sid-ghost".into(), mac_entry("sid-ghost"));
    conn.links.insert("sid-daemon".into(), mac_direct("sid-daemon", FlapQuic::healthy()));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(conn.warm_hold_tick().await.is_empty());
    assert!(
        !conn.links.contains_key("sid-ghost") && !conn.direct_pending.contains_key("sid-ghost"),
        "warm-hold dialled past a held daemon link"
    );
}

/// #892: a sid whose ladder was exhausted stays retired from the
/// re-announce paths until it signals us itself, or for at most
/// `RETIRED_SID_TTL`; digest adoption keeps its own suppression.
#[tokio::test]
async fn an_exhausted_sid_stays_retired_until_it_signals() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.retire_sid("sid-g", false);
    assert!(conn.sid_retired("sid-g"));
    assert!(!conn.warm_dialable("sid-g"), "warm-hold may dial a retired sid");
    conn.note_sid_contact("sid-g");
    assert!(!conn.sid_retired("sid-g"), "a signal from the sid did not lift its retirement");
    assert!(conn.warm_dialable("sid-g"));

    // The window starts at 2 minutes and doubles per re-retirement of the
    // same sid, to a 30-minute cap; a lapsed window's re-adoption does not
    // reset it, a signal from the sid does.
    assert_eq!(retired_sid_ttl(0), Duration::from_secs(120));
    assert_eq!(retired_sid_ttl(1), Duration::from_secs(240));
    assert_eq!(retired_sid_ttl(3), Duration::from_secs(960));
    assert_eq!(retired_sid_ttl(4), RETIRED_SID_TTL_CAP);
    assert_eq!(retired_sid_ttl(u32::MAX), RETIRED_SID_TTL_CAP);
    conn.retire_sid("sid-g", false);
    assert_eq!(conn.digest.retired_at["sid-g"].1, 0);
    assert!(conn.maybe_adopt(&json!({ "id": "sid-g", "name": "g" }), false).await.is_ok());
    conn.retire_sid("sid-g", false);
    assert_eq!(conn.digest.retired_at["sid-g"].1, 1, "re-retirement did not back off");
    match Instant::now().checked_sub(retired_sid_ttl(1) + Duration::from_secs(1)) {
        Some(long_ago) => {
            conn.digest.retired_at.insert("sid-g".into(), (long_ago, 1));
            assert!(!conn.sid_retired("sid-g"), "the retirement outlived its window");
            assert!(
                !crate::match_adoption_source(
                    &mut conn.digest.suppressed_digest_adoptions,
                    "sid-g",
                    crate::AdoptSource::Digest
                ),
                "digest adoption lost its own suppression"
            );
        }
        None => eprintln!("clock too young to back-date the TTL; TTL half skipped"),
    }
}

/// #892: the peer's verify heartbeats on an unadopted upgrade standby are
/// not buffered. They filled the source's event bound in half a second of
/// the peer's verify window and the overflow closed the standby.
#[tokio::test]
async fn verify_heartbeats_never_overflow_an_unadopted_standby() {
    let (mut conn, _far, _rx) = flap_conn().await;
    let pid = "sid-hb";
    let source = net::SourceId::next();
    // Registered as `stash_upgrade_standby` registers a probe's standby.
    conn.sources.pending_sources.insert(
        source,
        PendingSource {
            pid: pid.into(),
            attempt: None,
            at: Instant::now(),
            events: std::collections::VecDeque::new(),
            bytes: 0,
        },
    );
    for _ in 0..(MAX_BUILD_EVENTS * 4) {
        conn.buffer_pending_source(
            pid.to_string(),
            source,
            Ev::Chunk(
                pid.to_string(),
                crate::limits::VERIFY_PROBE_SID,
                Some(0),
                bytes::Bytes::from_static(b"upgrade-verify"),
            ),
        );
    }
    assert!(
        conn.sources.pending_sources.get(&source).is_some_and(|p| p.events.is_empty()),
        "verify heartbeats were buffered, or overflowed and dropped the standby"
    );
    conn.buffer_pending_source(
        pid.to_string(),
        source,
        Ev::Chunk(pid.to_string(), 7, Some(0), bytes::Bytes::from_static(b"data")),
    );
    assert_eq!(
        conn.sources.pending_sources[&source].events.len(),
        1,
        "real data was not buffered"
    );
}

/// #892: when both ends are committed, the end with the larger signaling id
/// defers its due probe once (the leader's probe is answered instead), then
/// fires; the smaller id fires at once.
#[tokio::test]
async fn the_follower_end_defers_its_upgrade_probe_once() {
    for (me, leads) in [("zz-later", false), ("aa-first", true)] {
        let (mut conn, _far, _rx) = flap_conn().await;
        conn.my_id = me.to_string();
        let pid = "mm-peer";
        conn.roster.insert(pid.into(), mac_entry(pid));
        let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
        l.expected_secret = Some(("mac".into(), "s-mac".into()));
        conn.links.insert(pid.into(), l);
        conn.resil.relay_committed.insert(pid.into());
        let mut up = UpgradeProbe::armed();
        up.next_at = Some(Instant::now());
        conn.resil.upgrade_probe.insert(pid.into(), up);
        conn.tick_upgrade_prober().await;
        assert_eq!(conn.direct_pending.contains_key(pid), leads, "{me}: first due tick");
        if !leads {
            assert!(conn.resil.upgrade_probe[pid].deferred);
            conn.resil.upgrade_probe.get_mut(pid).unwrap().next_at = Some(Instant::now());
            conn.tick_upgrade_prober().await;
            assert!(conn.direct_pending.contains_key(pid), "the follower never probed");
        }
    }
}

// --- #892 review: liveness of the cooldown ---------------------------------

/// Review 1: a session that cannot run the upgrade prober (here: not a
/// warm-standby session) never commits a cooling device to WebRTC, since
/// nothing could bring it back: the dial stays direct-first.
#[tokio::test]
async fn no_prober_no_cooldown_commitment() {
    let (mut conn, _far, _rx) = flap_conn().await;
    conn.resil.warm_standby = false;
    two_early_deaths(&mut conn);
    assert!(conn.direct_cooldown_for("sid-x", Some("s-mac")).is_some(), "the device should be cooling");
    conn.roster.insert("sid-x".into(), mac_entry("sid-x"));
    conn.start_direct("sid-x", "s-mac").await;
    assert!(conn.direct_pending.contains_key("sid-x"), "direct was withheld with no way back");
    assert!(!conn.resil.relay_committed.contains("sid-x"));
    assert!(!conn.resil.flap_committed.contains("sid-x"));
}

/// Review 1: a cooldown commitment with no prober left is lifted once the
/// cooldown has passed; an escalation commitment is never lifted by it.
#[tokio::test]
async fn an_expired_cooldown_commitment_without_a_prober_is_lifted() {
    let (mut conn, _far, _rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    conn.roster.insert("sid-c".into(), mac_entry("sid-c"));
    conn.start_direct("sid-c", "s-mac").await;
    assert!(conn.resil.flap_committed.contains("sid-c"));
    conn.resil.relay_committed.insert("sid-esc".into());
    // Inside the cooldown nothing is lifted, prober or not.
    conn.resil.upgrade_probe.remove("sid-c");
    conn.tick_upgrade_prober().await;
    assert!(conn.resil.relay_committed.contains("sid-c"), "lifted inside the cooldown");
    // The cooldown passes with no prober: lifted, and the next dial is direct.
    for st in conn.resil.direct_flap.values_mut() {
        st.cooled_until_ms = Some(filament_transport::clock::now_ms());
    }
    conn.resil.upgrade_probe.remove("sid-c");
    conn.tick_upgrade_prober().await;
    assert!(!conn.resil.relay_committed.contains("sid-c"), "a cooldown commitment outlived its cooldown");
    assert!(!conn.resil.flap_committed.contains("sid-c"));
    assert!(conn.resil.relay_committed.contains("sid-esc"), "an escalation was lifted");
    conn.links.remove("sid-c");
    conn.start_direct("sid-c", "s-mac").await;
    assert!(conn.direct_pending.contains_key("sid-c"), "the device did not go back to direct-first");
}

/// Review 2: a WebRTC link dropped and re-dialled during the cooldown gets
/// its prober back (the tick dropped it with the old link), held to the
/// cooldown's end; after the cooldown the prober fires.
#[tokio::test]
async fn a_link_rebuilt_during_the_cooldown_gets_its_prober_back() {
    let (mut conn, _far, _rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    let pid = "sid-r";
    conn.roster.insert(pid.into(), mac_entry(pid));
    conn.start_direct(pid, "s-mac").await;
    assert!(conn.resil.upgrade_probe.contains_key(pid));
    // The WebRTC link dies; the tick finds no link and no build and drops
    // the prober.
    conn.drop_link(pid, DropReason::VerdictDown);
    conn.builds.builds.remove(pid);
    conn.tick_upgrade_prober().await;
    assert!(!conn.resil.upgrade_probe.contains_key(pid), "precondition: the tick dropped the prober");
    // Re-dialled during the cooldown.
    conn.start_direct(pid, "s-mac").await;
    let until = conn.direct_cooldown_for(pid, Some("s-mac")).expect("still cooling");
    let next_at = conn.resil.upgrade_probe.get(pid).and_then(|u| u.next_at);
    assert!(
        next_at.is_some_and(|at| at + Duration::from_secs(1) >= until),
        "the rebuilt link has no prober held to the cooldown's end"
    );
    // The rebuilt link serves; the cooldown ends; the prober fires.
    let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
    l.uid = Some("uid-mac".into());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    conn.links.insert(pid.into(), l);
    for st in conn.resil.direct_flap.values_mut() {
        st.cooled_until_ms = Some(filament_transport::clock::now_ms());
    }
    conn.resil.upgrade_probe.get_mut(pid).unwrap().next_at = Some(Instant::now());
    conn.tick_upgrade_prober().await;
    assert!(
        conn.direct_pending.get(pid).is_some_and(|p| p.probe),
        "no probe after the cooldown on the rebuilt link"
    );
}

/// Re-review 2: the peer re-dials first and we answer as the responder, so
/// the WebRTC link installs before our own dial's relay branch runs. The
/// link still gets its prober, held to the cooldown's end.
#[tokio::test]
async fn a_responder_link_for_a_committed_pid_gets_its_prober() {
    let (mut conn, _far, _rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    let pid = "sid-resp";
    conn.roster.insert(pid.into(), mac_entry(pid));
    conn.start_direct(pid, "s-mac").await;
    assert!(conn.resil.flap_committed.contains(pid));
    // The link dies; the tick drops the prober with it.
    conn.drop_link(pid, DropReason::VerdictDown);
    conn.builds.builds.remove(pid);
    conn.tick_upgrade_prober().await;
    assert!(!conn.resil.upgrade_probe.contains_key(pid), "precondition: the prober was dropped");
    // The peer's re-dial arrives first: our adoption builds the responder
    // link directly (`maybe_adopt`), never reaching `start_direct`.
    conn.establish_as(mac_entry(pid), None).await.unwrap();
    assert!(conn.links.contains_key(pid), "the responder link was not installed");
    assert!(
        conn.resil.upgrade_probe.contains_key(pid),
        "a responder link for a committed pid came up with no prober"
    );
    // The responder link learns the device's name at pair-proof; until the
    // cooldown ends the prober still holds off, then it fires.
    conn.links.get_mut(pid).unwrap().verified_name = Some("mac".into());
    let until = conn.direct_cooldown_for(pid, Some("s-mac")).expect("still cooling");
    conn.resil.upgrade_probe.get_mut(pid).unwrap().next_at = Some(Instant::now());
    let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    conn.links.insert(pid.into(), l);
    conn.tick_upgrade_prober().await;
    assert!(!conn.direct_pending.contains_key(pid), "probed inside the cooldown");
    assert!(
        conn.resil.upgrade_probe[pid].next_at.is_some_and(|at| at + Duration::from_secs(1) >= until),
        "the prober is not held to the cooldown's end"
    );
    for st in conn.resil.direct_flap.values_mut() {
        st.cooled_until_ms = Some(filament_transport::clock::now_ms());
    }
    conn.resil.upgrade_probe.get_mut(pid).unwrap().next_at = Some(Instant::now());
    conn.tick_upgrade_prober().await;
    assert!(
        conn.direct_pending.get(pid).is_some_and(|p| p.probe),
        "no probe on the responder link after the cooldown"
    );
}

/// Re-review 3: a browser's (untagged) `direct:false` holds back our upgrade
/// probe too; only a peer whose hint said `cooldown: true` lets it through.
#[tokio::test]
async fn only_a_cooldown_hint_lets_an_upgrade_probe_through() {
    for (cooldown, probes) in [(false, false), (true, true)] {
        let (mut conn, _far, _rx) = flap_conn().await;
        let pid = "sid-h";
        conn.roster.insert(pid.into(), mac_entry(pid));
        let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
        l.expected_secret = Some(("mac".into(), "s-mac".into()));
        conn.links.insert(pid.into(), l);
        let mut hint = json!({ "type": "transport-hint", "v": 1, "direct": false });
        if cooldown {
            hint["cooldown"] = json!(true);
        }
        conn.accept_transport_hint(pid, &hint).await;
        assert!(conn.direct.webrtc_only.contains(pid));
        conn.resil.relay_committed.insert(pid.into());
        conn.resil.upgrade_probe.insert(pid.into(), UpgradeProbe::armed());
        conn.fire_upgrade_probe(pid, &("mac".to_string(), "s-mac".to_string())).await;
        assert_eq!(
            conn.direct_pending.get(pid).is_some_and(|p| p.probe),
            probes,
            "cooldown-tagged hint = {cooldown}"
        );
    }
}

/// #892 gate F6 shape: the peer's re-dial built our WebRTC link before our
/// dial path committed this sid, so committing it must still tell the peer
/// now (`cooldown: true` hint): without it a fresh peer daemon keeps a
/// normal direct pending alive, answers our later upgrade probe with that
/// pending instead of a probe standby, and adopts direct over the serving
/// link, so the upgrade never happens.
#[tokio::test]
async fn committing_a_cooling_sid_tells_the_peer_even_when_its_link_is_already_up() {
    use tokio::io::AsyncReadExt as _;
    let (mut conn, mut far, _rx) = flap_conn().await;
    two_early_deaths(&mut conn);
    let pid = "sid-hint";
    conn.roster.insert(pid.into(), mac_entry(pid));
    let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    conn.links.insert(pid.into(), l);
    let until = conn.direct_cooldown_for(pid, Some("s-mac")).expect("the device is not cooling down");
    conn.commit_flap_cooldown(pid, until).await;
    // The loopback signaling client speaks masked websocket frames; unmask
    // what arrived and look for the hint's payload.
    fn unmasked(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 2 <= bytes.len() {
            let masked = bytes[i + 1] & 0x80 != 0;
            let (len, mut hdr) = match bytes[i + 1] & 0x7f {
                126 if i + 4 <= bytes.len() => (u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize, 4),
                127 if i + 10 <= bytes.len() => {
                    (u64::from_be_bytes(bytes[i + 2..i + 10].try_into().unwrap()) as usize, 10)
                }
                n => (n as usize, 2),
            };
            if masked {
                hdr += 4;
            }
            if i + hdr + len > bytes.len() {
                break;
            }
            if masked {
                let key = &bytes[i + hdr - 4..i + hdr];
                out.extend(bytes[i + hdr..i + hdr + len].iter().enumerate().map(|(j, b)| b ^ key[j % 4]));
            } else {
                out.extend_from_slice(&bytes[i + hdr..i + hdr + len]);
            }
            i += hdr + len;
        }
        out
    }
    let mut seen: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if unmasked(&seen).windows(b"transport-hint".len()).any(|w| w == b"transport-hint") {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(200), far.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => seen.extend_from_slice(&buf[..n]),
            _ => {}
        }
    }
    let text = String::from_utf8_lossy(&unmasked(&seen)).into_owned();
    assert!(
        text.contains("transport-hint") && text.contains("\"cooldown\":true"),
        "committing the cooling sid sent no cooldown hint: {text:?}"
    );
}

/// Review 5: a direct link whose sid left signaling first (a restart, a
/// crash the server saw) ends by the departure, not by its path.
#[tokio::test]
async fn a_departed_peer_is_not_a_strike() {
    let (mut conn, _far, _rx) = flap_conn().await;
    for pid in ["sid-a1", "sid-a2", "sid-a3"] {
        conn.links.insert(pid.into(), mac_direct(pid, FlapQuic::lost_after(20_000)));
        conn.on_known_peer_left(&json!({ "id": pid, "channel": "channel-of-s-mac" }));
        conn.drop_link(pid, DropReason::VerdictDown);
    }
    assert!(conn.resil.direct_flap.is_empty(), "a departure counted as a strike");
    assert!(conn.resil.departed.is_empty(), "departure marks leaked");
}

/// Review 8: an end that committed only to answer the peer's probe
/// (UPGRADE-JOIN) un-commits when that upgrade fails.
#[tokio::test]
async fn a_failed_joined_upgrade_uncommits() {
    let (mut conn, _far, _rx) = flap_conn().await;
    let pid = "sid-j";
    conn.roster.insert(pid.into(), mac_entry(pid));
    let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    conn.links.insert(pid.into(), l);
    conn.answer_upgrade_probe(pid, None, false).await;
    assert!(conn.resil.relay_committed.contains(pid), "the probe was not joined");
    assert!(conn.resil.upgrade_probe.get(pid).is_some_and(|u| u.joined));
    conn.mark_probe_failed(pid);
    assert!(!conn.resil.relay_committed.contains(pid), "a failed join left us committed");
    assert!(!conn.resil.upgrade_probe.contains_key(pid));
}

/// #892 gate F4-F6: this end restarted while the peer was cooling. The peer's
/// `cooldown: true` hint reached us, so it is a WebRTC-only peer here, and its
/// upgrade probe finds a fleet link with no pair binding (a certified sibling).
/// Answering the probe must arm a probe-capable pending that accepts the
/// standby, and commit this end to the upgrade with the fleet dial's name and
/// secret kept on the probe. A plain fleet dial is held back by the hint, so
/// it armed nothing and the peer's probe timed out every cycle, for ever.
#[tokio::test]
async fn a_probe_from_a_cooling_fleet_sibling_is_answered_with_a_probe_pending() {
    let (mut conn, _far, _rx) = flap_conn().await;
    let pid = "sid-fleet";
    conn.roster.insert(pid.into(), mac_entry(pid));
    let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
    l.expected_secret = None;
    l.admit_fleet([9; 32], MAC_DEVICE, u64::MAX);
    conn.links.insert(pid.into(), l);
    conn.accept_transport_hint(pid, &json!({ "type": "transport-hint", "v": 1, "direct": false, "cooldown": true })).await;
    assert!(conn.direct.cooldown_hinted.contains(pid));
    conn.answer_upgrade_probe(pid, Some("fleet-rv"), false).await;
    assert!(
        conn.direct_pending.get(pid).is_some_and(|p| p.probe),
        "the probe of a cooling fleet sibling armed nothing here"
    );
    assert!(conn.resil.upgrade_probe.get(pid).is_some_and(|u| u.joined));
    assert!(
        conn.links.get(pid).is_some_and(|l| l.expected_secret.is_none()),
        "the fleet binding was written onto the link (that would read as a pairing)"
    );
}

/// #892 gate F4-F6, the restart race: this end restarted inside the peer's
/// cooldown, and the peer's `cooldown: true` hint arrived while our fleet dial
/// to its sid was still pending ("is WebRTC-only, cancelled the direct-QUIC
/// wait"). The cancelled dial's binding, the fleet label and the fleet
/// rendezvous secret, is carried onto the WebRTC link. When the upgrade
/// prober comes due it must dial that binding as a fleet probe. A probe that
/// named its dial by looking the secret up among the pairings found no record
/// for a rendezvous secret, armed nothing, and came due again on every pass:
/// the peer's probes were never answered and direct never came back.
#[tokio::test]
async fn a_cooldown_hint_during_a_pending_fleet_dial_leaves_a_prober_that_dials() {
    let (mut conn, _far, _rx) = flap_conn().await;
    let pid = "sid-fleet-restart";
    conn.roster.insert(pid.into(), mac_entry(pid));
    conn.start_direct_fleet(pid, "fleet-rv").await;
    assert!(conn.direct_pending.contains_key(pid), "precondition: the fleet dial is pending");
    let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
    l.expected_secret = None;
    l.admit_fleet([9; 32], MAC_DEVICE, u64::MAX);
    conn.links.insert(pid.into(), l);
    conn.accept_transport_hint(pid, &json!({ "type": "transport-hint", "v": 1, "direct": false, "cooldown": true }))
        .await;
    assert!(!conn.direct_pending.contains_key(pid), "precondition: the hint cancelled the pending fleet dial");
    assert!(conn.direct.cooldown_hinted.contains(pid));
    // Committed to WebRTC, the prober due now, and this end leads.
    conn.my_id = String::new();
    conn.resil.relay_committed.insert(pid.into());
    let mut up = UpgradeProbe::armed();
    up.next_at = Some(Instant::now());
    conn.resil.upgrade_probe.insert(pid.into(), up);
    conn.tick_upgrade_prober().await;
    assert!(
        conn.direct_pending.get(pid).is_some_and(|p| p.probe),
        "the due prober armed no dial for the fleet binding the hint carried onto the link"
    );
}

/// A due probe that arms nothing still moves the prober's schedule: here a
/// plain (browser-style) `direct:false` hint holds back every dial, so the
/// probe is refused. Its prober must not come due again on the next pass; a
/// refusal left `next_at` in the past and the prober fired on every pass, four
/// times a second, for as long as the link lived (#892 gate F4-F6 logs).
#[tokio::test]
async fn a_due_probe_that_arms_nothing_moves_the_schedule() {
    let (mut conn, _far, _rx) = flap_conn().await;
    let pid = "sid-refused";
    conn.roster.insert(pid.into(), mac_entry(pid));
    let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
    l.expected_secret = Some(("mac".into(), "s-mac".into()));
    conn.links.insert(pid.into(), l);
    conn.accept_transport_hint(pid, &json!({ "type": "transport-hint", "v": 1, "direct": false })).await;
    assert!(!conn.direct.cooldown_hinted.contains(pid));
    conn.my_id = String::new();
    conn.resil.relay_committed.insert(pid.into());
    let mut up = UpgradeProbe::armed();
    up.next_at = Some(Instant::now());
    conn.resil.upgrade_probe.insert(pid.into(), up);
    conn.tick_upgrade_prober().await;
    assert!(!conn.direct_pending.contains_key(pid), "precondition: the hint refused the probe");
    let next_at = conn.resil.upgrade_probe.get(pid).and_then(|u| u.next_at);
    assert!(
        next_at.is_some_and(|at| at > Instant::now()),
        "a probe that armed nothing left the prober due: it fires again on the next pass"
    );
}

/// A link carrying a fleet binding (the fleet label over the rendezvous
/// secret, carried from a fleet dial a cooldown hint cancelled) is a fleet
/// link: the peer's probe is joined when its hello proved a device key, and
/// answered with a fleet probe, whatever `verified_name` says. A fleet
/// binding never stands for a verified pairing: without a proved device key
/// the probe is not joined, even with a name on the link.
#[tokio::test]
async fn a_probe_over_a_link_carrying_a_fleet_binding_is_joined_by_its_device_key() {
    for proved in [true, false] {
        let (mut conn, _far, _rx) = flap_conn().await;
        let pid = "sid-fleet-carried";
        conn.roster.insert(pid.into(), mac_entry(pid));
        let mut l = relay_link(pid, "mac", "user@mac", FlapQuic::healthy());
        l.expected_secret = Some((crate::limits::FLEET_LINK_NAME.to_string(), "fleet-rv".into()));
        if proved {
            l.verified_name = None;
            l.admit_fleet([9; 32], MAC_DEVICE, u64::MAX);
        } else {
            l.verified_name = Some("mac".into());
        }
        conn.links.insert(pid.into(), l);
        conn.answer_upgrade_probe(pid, Some("fleet-rv"), false).await;
        assert_eq!(
            conn.resil.upgrade_probe.get(pid).is_some_and(|u| u.joined),
            proved,
            "joined a fleet-binding link's probe with a proved device key = {proved}"
        );
        assert_eq!(
            conn.direct_pending.get(pid).is_some_and(|p| p.probe && p.fleet),
            proved,
            "answered with a fleet probe with a proved device key = {proved}"
        );
    }
}

/// A live link whose far end is at `remote`.
struct AtAddr {
    addr: std::net::SocketAddr,
    alive: bool,
    beat_nonce: std::sync::Mutex<Option<(u64, u64)>>,
}
impl AtAddr {
    fn new(addr: std::net::SocketAddr, alive: bool) -> Self {
        Self { addr, alive, beat_nonce: std::sync::Mutex::new(None) }
    }
}
#[async_trait::async_trait]
impl Transport for AtAddr {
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
    fn is_alive(&self) -> bool {
        self.alive
    }
    fn is_dead(&self) -> bool {
        !self.alive
    }
    fn idle_ms(&self) -> u64 {
        0
    }
    fn heard_ms(&self) -> Option<u64> {
        self.alive.then_some(0)
    }
    fn heartbeat_ready(&self) -> bool {
        self.alive
    }
    fn send_heartbeat(&self, nonce: u64) -> Result<()> {
        *self.beat_nonce.lock().unwrap() = Some((nonce, filament_transport::clock::now_ms()));
        Ok(())
    }
    fn take_heartbeat_ack(&self) -> Option<filament_transport::heartbeat::HeartbeatAck> {
        let (nonce, sent_ms) = self.beat_nonce.lock().unwrap().take()?;
        Some(filament_transport::heartbeat::HeartbeatAck { nonce, received_ms: sent_ms })
    }
    fn force_close(&self) {}
    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        Some(self.addr)
    }
    fn channel_binding(&self) -> Option<Vec<u8>> {
        Some(vec![0xaa; 32])
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// #931: the path a re-dial without the server tries is the far address of
/// a live, direct, trusted link to a paired device, and nothing else: not a
/// relay's address, not a LAN link (its address came from the store), not a
/// fleet link (no LAN key to re-dial with), not a dead link.
#[tokio::test]
async fn direct_paths_are_the_far_ends_of_live_direct_paired_links() {
    let (mut conn, _far, _rx) = test_conn().await;
    let at = |a: &str, alive: bool| -> Arc<dyn Transport> { Arc::new(AtAddr::new(a.parse().unwrap(), alive)) };
    conn.links.insert("p-vps".into(), direct_link("p-vps", "vps", "vps", at("203.0.113.7:51320", true)));
    conn.links.insert("p-relay".into(), relay_link("p-relay", "laptop", "laptop", at("198.51.100.9:3478", true)));
    let mut lan = direct_link("p-lan", "desk", "desk", at("192.168.1.4:47821", true));
    lan.direct_route = filament_transport::lan::ROUTE_LAN.into();
    conn.links.insert("p-lan".into(), lan);
    let mut fleet = direct_link("p-fleet", "sibling", "sibling", at("198.51.100.20:4000", true));
    fleet.trusted = false;
    conn.links.insert("p-fleet".into(), fleet);
    conn.links.insert("p-dead".into(), direct_link("p-dead", "gone", "gone", at("203.0.113.8:4000", false)));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let paths = crate::lan_glue::far_ips(crate::lan_glue::direct_paths(&conn)).await;
    assert_eq!(paths, vec![("vps".to_string(), "203.0.113.7".parse::<std::net::IpAddr>().unwrap())]);
}

#[tokio::test]
async fn a_frozen_peer_is_not_redialled_after_its_link_ends() {
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let key = [0x42u8; 32];
    let cache = crate::access_store::SharedAccessStore::new();
    cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(
        std::iter::once(key).collect(),
    ));
    conn.set_access_cache(cache);
    conn.roster.insert(
        "sid-old".into(),
        json!({ "id": "sid-old", "name": "frozen", "uid": "uid-frozen" }),
    );
    let mut old = linked_direct("sid-old", "frozen", "uid-frozen", FakeQuic::idle(120_000));
    old.identity_device_pub = Some(key);
    conn.links.insert("sid-old".into(), old);
    conn.drop_link("sid-old", DropReason::Refused);
    let presence = json!({ "id": "sid-new", "name": "frozen", "uid": "uid-frozen", "channel": "fleet" });
    conn.roster.insert("sid-new".into(), presence.clone());
    assert_eq!(conn.peer_standing_of("sid-new"), crate::access_store::PeerStanding::Cut, "the same device's new sid is not known cut");
    conn.start_direct_fleet("sid-new", "fleet-rv").await;
    assert!(
        !conn.direct_pending.contains_key("sid-new"),
        "a frozen device was fleet-dialled again"
    );
    let adopted = conn.maybe_adopt(&presence, true).await.unwrap();
    assert!(!adopted, "a frozen device was adopted again");
    assert!(!conn.links.contains_key("sid-new"));
    assert!(!conn.builds.builds.contains_key("sid-new"));
}

#[tokio::test]
async fn adopt_direct_rejects_and_drops_cut_peer() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-cut-adopt";
    let existing = Rec::new("existing", &log);
    let mut link = relay_link(pid, "peer", "peer", existing);
    let cut_key = [0x66u8; 32];
    link.identity_device_pub = Some(cut_key);
    link.identity_user_pub = Some([0x77u8; 32]);
    conn.links.insert(pid.into(), link);

    let cache = crate::access_store::SharedAccessStore::new();
    cache.set_cut_snapshot(crate::access_store::CutSnapshot::Active(
        std::iter::once(cut_key).collect(),
    ));
    conn.set_access_cache(cache);

    let attempt = net::AttemptId::next();
    conn.direct_pending
        .insert(pid.into(), promote_pending(attempt, pid, "secret"));
    let direct_t = Rec::with_attempt("direct", &log, attempt);
    let verdict = conn.adopt_direct(pid, direct_t.clone(), "direct-quic");
    assert_eq!(verdict, DirectAdoption::Rejected);
    assert!(conn.link(pid).is_none(), "cut peer link must be dropped on direct adoption");
    for _ in 0..60 {
        if direct_t.is_dead() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(direct_t.is_dead(), "cut peer transport must be closed after refusal");
}

#[tokio::test]
async fn a_refused_direct_candidate_is_told_on_its_own_transport() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-refused-candidate";
    let incumbent = Rec::new("incumbent", &log);
    conn.links.insert(pid.into(), direct_link(pid, "peer", "peer", incumbent.clone()));
    let candidate = Rec::new("candidate", &log);
    assert_eq!(conn.adopt_direct(pid, candidate.clone(), "direct-quic"), DirectAdoption::Rejected);
    tokio::task::yield_now().await;
    assert_eq!(&*log.lock().unwrap(), &["candidate:link-revoked"]);
    assert!(!candidate.is_dead(), "the notice must precede the close");
    await_path_close(&mut conn, pid, candidate.as_ref()).await;
    assert!(incumbent.is_alive(), "the incumbent was not refused");
}

async fn await_path_close(conn: &mut Conn, pid: &str, candidate: &dyn Transport) {
    if candidate.is_dead() { return; }
    let nonce = conn.sources.closing.iter().find(|(_, close)| close.pid == pid).unwrap().0.clone();
    let source = candidate.source_id().unwrap();
    conn.stage_event(revoked_ack(pid, source, &nonce));
    let rec = candidate.as_any().downcast_ref::<Rec>().unwrap();
    tokio::time::timeout(Duration::from_secs(1), rec.closed.notified()).await.expect("close after ack");
    assert!(candidate.is_dead());
}

#[tokio::test]
async fn a_half_open_link_is_told_before_it_is_severed() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-half-open";
    let link = Rec::new("link", &log);
    conn.links.insert(pid.into(), direct_link(pid, "peer", "peer", link.clone()));
    conn.sever_after_notice(pid).expect("the link is held").await.unwrap();
    assert_eq!(&*log.lock().unwrap(), &["link:link-revoked", "link:severed"]);
    assert!(link.is_dead());
}

/// The registry gives up a link whose session channel went silent while
/// its heartbeats answered; the same pass severs it after telling the peer,
/// so every reader of the transport agrees with the verdict (review
/// 2027-01-01, bug 2: l2/mod.rs kept handing sessions to the dead link's mux
/// because its transport still read alive). A link the registry keeps is
/// not severed.
#[tokio::test]
async fn a_link_the_registry_gives_up_as_silent_is_severed() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (silent, kept) = ("sid-silent", "sid-kept");
    let silent_t = Rec::new("silent", &log);
    let kept_t = Rec::new("kept", &log);
    conn.links.insert(silent.into(), direct_link(silent, "peer", "peer", silent_t.clone()));
    conn.links.insert(kept.into(), direct_link(kept, "other", "other", kept_t.clone()));
    let bound = filament_transport::net::DC_PEER_SILENT.as_millis() as u64;
    let t0 = filament_transport::clock::now_ms();
    *silent_t.silence.lock().unwrap() = Some(0);
    *kept_t.silence.lock().unwrap() = Some(0);
    let observe = |conn: &mut Conn, pid: &str, t: &Arc<Rec>, at: u64| {
        let id = conn.links.get(pid).unwrap().transport_id;
        conn.heartbeat.observe(pid, id, t.as_ref(), true, at)
    };
    assert!(observe(&mut conn, silent, &silent_t, t0).is_none());
    assert!(observe(&mut conn, kept, &kept_t, t0).is_none());
    *silent_t.silence.lock().unwrap() = Some(bound);
    *kept_t.silence.lock().unwrap() = Some(bound - 1);
    let gave_up = observe(&mut conn, silent, &silent_t, t0 + bound).expect("a silent session channel is given up");
    assert!(observe(&mut conn, kept, &kept_t, t0 + bound).is_none());
    let (silent_dyn, kept_dyn): (Arc<dyn Transport>, Arc<dyn Transport>) = (silent_t.clone(), kept_t.clone());
    assert!(crate::link_manager::liveness::carries(&silent_dyn), "premise: the transport still reads carrying");
    for sever in conn.sever_silent(&[gave_up]) {
        sever.await.unwrap();
    }
    assert_eq!(rec_log(&log), vec!["silent:link-revoked".to_string(), "silent:severed".to_string()], "told, then severed");
    assert!(!crate::link_manager::liveness::carries(&silent_dyn), "the transport agrees with the verdict");
    assert!(crate::link_manager::liveness::carries(&kept_dyn));
}

#[test]
fn the_incumbent_and_rescue_decisions_tell_the_candidate() {
    let builds = tunlion_source_scan::source!("builds.rs");
    let parked = builds.split_once("RESCUE-PARKED peer=").unwrap().1;
    let refused = builds.split_once("the incumbent link is up").unwrap().1;
    assert!(parked.split("return;").next().unwrap().contains("notify_parked_rescue("));
    assert!(refused.split("return;").next().unwrap().contains("refuse_built_candidate("));
}

/// #941: a WebRTC link's path is its ICE-selected pair. The peer's address
/// is kept for a host, server-reflexive or peer-reflexive candidate, the
/// same as a direct-QUIC link's; never for a pair either end relays, whose
/// address is the TURN server's.
#[test]
fn a_webrtc_pair_gives_the_peer_address_unless_relayed() {
    use crate::lan_glue::ice_far_ip;
    let pair = |local: &str, remote: &str, ip: &str| net::PathPair {
        local_ip: "10.88.1.1".into(),
        local_typ: local.into(),
        remote_ip: ip.into(),
        remote_port: 50123,
        remote_typ: remote.into(),
        relayed: local == "relay" || remote == "relay",
    };
    let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
    assert_eq!(ice_far_ip(&pair("host", "srflx", "203.0.113.7")), ip("203.0.113.7"));
    assert_eq!(ice_far_ip(&pair("srflx", "prflx", "198.51.100.4")), ip("198.51.100.4"));
    assert_eq!(ice_far_ip(&pair("host", "host", "192.168.1.4")), ip("192.168.1.4"));
    assert_eq!(ice_far_ip(&pair("relay", "srflx", "203.0.113.7")), None, "our side relays");
    assert_eq!(ice_far_ip(&pair("host", "relay", "198.51.100.9")), None, "their side relays");
    assert_eq!(ice_far_ip(&pair("host", "host", "abcd.local")), None, "an mDNS name is no address");
}

/// #932 review: `hello_identity` is the one gate for sending our local
/// discovery hello and for learning a peer's. A pair-proven link passes; a
/// fleet link passes only once its fleet-hello verified (`admit_fleet`); a
/// link that only completed the fleet-secret MAC does not, even with a name
/// on it.
#[test]
fn hello_identity_needs_a_pair_secret_or_a_verified_fleet_hello() {
    use crate::lan_glue::hello_identity;
    let paired = direct_link("sid-p", "laptop", "laptop", FakeQuic::flowing());
    assert_eq!(hello_identity(&paired), Some("laptop"));

    // Born the way adopt_direct leaves a fleet LAN link: untrusted,
    // delegated with no ceiling, nothing proven. Named, to show the name is
    // not what decides.
    let mut mac_only = direct_link("lan-1", "sib", "sib", FakeQuic::flowing());
    mac_only.trusted = false;
    mac_only.expected_secret = None;
    mac_only.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
    assert_eq!(hello_identity(&mac_only), None, "a fleet MAC alone proves membership only");

    let mut verified = mac_only;
    verified.admit_fleet([1; 32], [2; 32], u64::MAX);
    assert_eq!(hello_identity(&verified), Some("sib"));

    // Verified, but its record never resolved to a name: nothing to file
    // addresses under, so no hello either way.
    let mut nameless = direct_link("lan-2", "x", "x", FakeQuic::flowing());
    nameless.trusted = false;
    nameless.verified_name = None;
    nameless.admit_fleet([1; 32], [3; 32], u64::MAX);
    assert_eq!(hello_identity(&nameless), None);
}

/// #932 review: a LAN link only the fleet secret opened is closed if its
/// fleet-hello has not verified by the deadline, and only such a link: a
/// verified one (even with no record name yet), a pair-device LAN link and a
/// server-met link are not.
#[test]
fn an_unverified_lan_fleet_link_has_a_deadline() {
    use crate::lan_glue::{is_unverified_lan_fleet, lan_fleet_overdue, LAN_FLEET_VERIFY_DEADLINE};
    let mut l = direct_link("lan-9", "sib", "sib", FakeQuic::flowing());
    l.trusted = false;
    l.verified_name = None;
    l.direct_route = filament_transport::lan::ROUTE_LAN.into();
    l.lan_binding = Some(crate::conn::LanBinding { name: "sib".into(), device: None });
    l.established_at = Some(Instant::now());
    assert!(is_unverified_lan_fleet(&l));
    let later = Instant::now() + LAN_FLEET_VERIFY_DEADLINE;
    assert!(!lan_fleet_overdue(&l, Instant::now()), "within the deadline");
    assert!(lan_fleet_overdue(&l, later), "past the deadline it is closed");

    let mut verified = direct_link("lan-a", "sib", "sib", FakeQuic::flowing());
    verified.trusted = false;
    verified.verified_name = None;
    verified.direct_route = filament_transport::lan::ROUTE_LAN.into();
    verified.lan_binding = Some(crate::conn::LanBinding { name: "sib".into(), device: None });
    verified.admit_fleet([1; 32], [2; 32], u64::MAX);
    assert!(!lan_fleet_overdue(&verified, later), "a verified sibling stays");

    let mut paired_lan = direct_link("lan-b", "box", "box", FakeQuic::flowing());
    paired_lan.direct_route = filament_transport::lan::ROUTE_LAN.into();
    paired_lan.lan_binding = Some(crate::conn::LanBinding { name: "box".into(), device: Some(("box".into(), "s".into())) });
    assert!(!lan_fleet_overdue(&paired_lan, later));

    let server_met = direct_link("sid-x", "box", "box", FakeQuic::flowing());
    assert!(!lan_fleet_overdue(&server_met, later));
}

/// An unverified fleet LAN link from `ip`, Proven as its own key `key` by a
/// link-bound possession proof and nothing else: no fleet-hello admitted it.
/// `principal` is what the proof left (an unrecorded key's, or the same
/// owner's with no record).
fn lan_proof_only(pid: &str, ip: &str, key: [u8; 32], principal: PrincipalKind) -> Link {
    let at: Arc<dyn Transport> = Arc::new(AtAddr::new(format!("{ip}:4000").parse().unwrap(), true));
    let mut l = direct_link(pid, "sib", "sib", at);
    l.trusted = false;
    l.expected_secret = None;
    l.verified_name = None;
    l.direct_route = filament_transport::lan::ROUTE_LAN.into();
    l.lan_binding = Some(crate::conn::LanBinding { name: "sib".into(), device: None });
    l.identity_device_pub = Some(key);
    l.identity_user_pub = Some(key);
    l.identity_binding = BindingStrength::Proven;
    l.identity_state = IdentityState::Resolved;
    let fp = crate::conn::exporter_fps(&[0xaa; 32]);
    l.identity_proven_fps = Some((fp.clone(), fp));
    l.principal_kind = principal;
    l
}

/// A fleet LAN link that proved a key by possession alone (its own, a
/// self-certificate or any certificate it holds) is still unverified: it is
/// closed at the deadline and counts toward the per-address and total caps.
/// One a fleet-hello admitted is not.
#[tokio::test]
async fn a_lan_fleet_link_proven_only_by_possession_stays_unverified() {
    use crate::lan_glue::{
        admit_unverified, is_unverified_lan_fleet, lan_fleet_overdue, unverified_lan_fleet_held, UnverifiedAdmit,
        LAN_FLEET_VERIFY_DEADLINE, LAN_UNVERIFIED_PER_ADDR,
    };
    for principal in [PrincipalKind::OwnerDevice, PrincipalKind::Delegated { caps: Vec::new() }] {
        let l = lan_proof_only("lan-x", "192.168.1.9", [5; 32], principal.clone());
        let later = l.established_at.expect("up") + LAN_FLEET_VERIFY_DEADLINE;
        assert!(is_unverified_lan_fleet(&l), "{principal:?}");
        assert!(lan_fleet_overdue(&l, later), "closed at the deadline: {principal:?}");

        let (mut conn, _far, _rx) = test_conn().await;
        for i in 0..LAN_UNVERIFIED_PER_ADDR {
            let pid = format!("lan-{i}");
            conn.links.insert(pid.clone(), lan_proof_only(&pid, "192.168.1.9", [i as u8 + 1; 32], principal.clone()));
        }
        assert_eq!(unverified_lan_fleet_held(&conn).len(), LAN_UNVERIFIED_PER_ADDR, "each one counts");
        let ip: std::net::IpAddr = "192.168.1.9".parse().unwrap();
        assert_eq!(admit_unverified(&unverified_lan_fleet_held(&conn), ip), UnverifiedAdmit::Refuse);
    }

    // Allowed arm: the same link once a fleet-hello admitted it.
    let mut admitted = lan_proof_only("lan-ok", "192.168.1.9", [5; 32], PrincipalKind::OwnerDevice);
    admitted.admit_fleet([1; 32], [5; 32], u64::MAX);
    let later = admitted.established_at.expect("up") + LAN_FLEET_VERIFY_DEADLINE;
    assert!(!is_unverified_lan_fleet(&admitted));
    assert!(!lan_fleet_overdue(&admitted, later));
    let (mut conn, _far, _rx) = test_conn().await;
    conn.links.insert("lan-ok".into(), admitted);
    assert!(unverified_lan_fleet_held(&conn).is_empty());
}

/// A link that proved a sibling's key by possession alone never takes part in
/// the duplicate-link tie-break: whichever side dialed it and however the
/// links sort, the admitted sibling link is never dropped for it. Two
/// admitted links still reduce to one.
#[tokio::test]
async fn a_proof_only_lan_link_never_displaces_an_admitted_sibling_link() {
    let sib = [9u8; 32];
    for (proof_pid, real_pid) in [("lan-a", "lan-z"), ("lan-z", "lan-a")] {
        for ours_lower in [true, false] {
            let our_pub = if ours_lower { [0u8; 32] } else { [0xffu8; 32] };
            let (mut conn, _far, _rx) = test_conn().await;
            let proof = lan_proof_only(proof_pid, "192.168.1.9", sib, PrincipalKind::OwnerDevice);
            let mut real = lan_proof_only(real_pid, "192.168.1.7", sib, PrincipalKind::OwnerDevice);
            real.identity_proven_fps = None;
            real.admit_fleet([1; 32], sib, u64::MAX);
            conn.links.insert(proof_pid.into(), proof);
            conn.links.insert(real_pid.into(), real);
            conn.observe_heartbeats();
            conn.observe_heartbeats();
            // The tie-break keeps a link we dialed when our key is lower,
            // else one the sibling dialed: make the proof-only link that one.
            if ours_lower {
                conn.lan_dialed.insert(proof_pid.into());
            } else {
                conn.lan_dialed.insert(real_pid.into());
            }
            assert!(
                crate::lan_glue::lan_duplicates_for(&conn, &our_pub, &sib).is_empty(),
                "proof-only {proof_pid}, admitted {real_pid}, ours lower: {ours_lower}"
            );
            // Allowed arm: once a fleet-hello admits it too, one is dropped
            // (which one is the lowest channel binding's call, the same on
            // both ends: `lan_duplicates`).
            conn.links.get_mut(proof_pid).unwrap().admit_fleet([1; 32], sib, u64::MAX);
            conn.observe_heartbeats();
            conn.observe_heartbeats();
            let dropped = crate::lan_glue::lan_duplicates_for(&conn, &our_pub, &sib);
            assert_eq!(dropped.len(), 1, "two admitted links reduce to one: {dropped:?}");
            assert!(dropped[0] == real_pid || dropped[0] == proof_pid, "{dropped:?}");
        }
    }
}

/// #965 review: the duplicate-link tie-break counts only LAN links on which
/// the sibling's key is PROVEN. A second link that merely carries the key,
/// unproven, is neither kept nor dropped by it.
#[tokio::test]
async fn lan_duplicates_count_only_proven_links() {
    let (mut conn, _far, _rx) = test_conn().await;
    let sib = [9u8; 32];
    let lan = |pid: &str| {
        let mut l = direct_link(pid, "sib", "sib", FakeQuic::flowing());
        l.trusted = false;
        l.direct_route = filament_transport::lan::ROUTE_LAN.into();
        l.lan_binding = Some(crate::conn::LanBinding { name: "sib".into(), device: None });
        l
    };
    let mut proven = lan("lan-p");
    proven.admit_fleet([1; 32], sib, u64::MAX);
    let mut unproven = lan("lan-u");
    unproven.identity_device_pub = Some(sib);
    conn.links.insert("lan-p".into(), proven);
    conn.links.insert("lan-u".into(), unproven);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    conn.lan_dialed.insert("lan-u".into());
    // Our key is lower, so the tie-break would keep a link WE dialed: only
    // the unproven one is ours. It must not be kept, and the proven one must
    // not be dropped in its favour.
    assert!(crate::lan_glue::lan_duplicates_for(&conn, &[0u8; 32], &sib).is_empty());
    // Once both are proven, the rule applies.
    conn.links.get_mut("lan-u").unwrap().admit_fleet([1; 32], sib, u64::MAX);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert_eq!(crate::lan_glue::lan_duplicates_for(&conn, &[0u8; 32], &sib), vec!["lan-p".to_string()]);
}

/// The CLI end that offered first answers the peer's later renegotiation (a
/// browser ICE restart) as the DTLS server it already is (`a=setup:passive`).
/// webrtc-rs answers `active` by default, which Chrome refuses on such a link
/// ("Failed to set SSL role"). Drives the real `Peer::connect` (impolite), so
/// it covers the setting installed there, against a plain webrtc-rs peer
/// standing in for the browser.
#[tokio::test]
async fn the_cli_offerer_answers_a_browser_renegotiation_as_dtls_server() {
    use webrtc::api::APIBuilder;
    use webrtc::peer_connection::configuration::RTCConfiguration;
    let (conn, _far, _rx) = test_conn().await;
    let (otx, _orx) = mpsc::unbounded_channel();
    let cli = net::Peer::connect(
        "sid-browser".to_string(),
        "cli-offerer".to_string(),
        false,
        Vec::new(),
        false,
        conn.sio.clone(),
        otx,
        3,
    )
    .await
    .expect("CLI offerer");
    let offer = cli.raw_pc().local_description().await.expect("offer");
    let browser = APIBuilder::new()
        .build()
        .new_peer_connection(RTCConfiguration::default())
        .await
        .expect("stand-in peer");
    browser.set_remote_description(offer).await.expect("offer applies");
    let answer = browser.create_answer(None).await.expect("answer");
    browser.set_local_description(answer.clone()).await.expect("answer set");
    cli.handle_signal(json!({ "type": "description", "link": 2, "description": answer }))
        .await
        .expect("answer applies");

    let reoffer = browser.create_offer(None).await.expect("renegotiation offer");
    browser.set_local_description(reoffer.clone()).await.expect("reoffer set");
    let _ = cli
        .handle_signal(json!({ "type": "description", "link": 2, "description": reoffer }))
        .await;
    // The answer may finish off the inline budget; wait for it, bounded.
    let mut reanswer = None;
    for _ in 0..100 {
        if let Some(ld) = cli.raw_pc().local_description().await {
            if ld.sdp_type.to_string() == "answer" {
                reanswer = Some(ld);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let reanswer = reanswer.expect("the CLI answered the renegotiation");
    let setup = reanswer.sdp.lines().find(|l| l.starts_with("a=setup:")).unwrap_or("").to_string();
    assert_eq!(setup, "a=setup:passive", "the first offerer must keep its DTLS server role");
    let _ = browser.close().await;
}

/// The 2026-12-07 bypass, adoption half: a roster entry carrying a device's
/// channel hash is a dial hint only. It may not take the send target slot on
/// adoption, and it may carry nothing until the link proves the device key.
/// Revert arm: remove the `may_carry_now` condition in `maybe_adopt`; the first
/// assertion then fails, because the unproven link takes the slot.
#[tokio::test]
async fn an_unproven_channel_bound_link_never_takes_the_send_slot_on_adoption() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let t: Arc<dyn Transport> = Rec::new("impostor", &log);
    let pid = "sid-impostor";
    let info = json!({ "id": pid, "name": "target", "uid": "uid-target" });
    // It looks like the target by the roster channel alone: a relay link with
    // the pair secret attached but no identity proof.
    let mut l = relay_link(pid, "target", "target", t);
    l.uid = Some("uid-target".into());
    l.expected_secret = Some(("target".into(), "pair-secret".into()));
    conn.links.insert(pid.into(), l);

    let target = ("target".to_string(), "pair-secret".to_string());
    assert!(
        !conn.link_may_carry(pid, false, Some(&target)),
        "a channel-matched relay link may not carry"
    );
    assert!(
        !conn.maybe_adopt(&info, true).await.expect("adopt"),
        "an unproven channel-bound link took the send slot on adoption"
    );
    assert!(conn.active.is_none(), "the slot was claimed with no proof");

    // It proves the device key over this link; only then may it carry.
    {
        let l = conn.link_mut(pid).expect("the fixture link");
        l.identity_state = filament_cap::capability::IdentityState::Resolved;
        l.identity_binding = filament_cap::capability::BindingStrength::Proven;
        l.identity_device_pub = Some([7u8; 32]);
        l.identity_proven_fps = None;
        l.verified_name = Some("target".into());
    }
    assert!(conn.link_may_carry(pid, false, Some(&target)), "a proved target link may carry");
    assert!(
        conn.maybe_adopt(&info, true).await.expect("adopt"),
        "a proved link still could not take the slot"
    );
    assert_eq!(conn.active.as_deref(), Some(pid));
}

/// The 2026-12-07 bypass, reconnect half: the routing slot follows the same
/// install across a reconnect, but the PROOF does not. The replacement link
/// may not carry a send until it proves on its own transport.
#[tokio::test]
async fn a_same_uid_reconnect_inherits_the_slot_but_not_the_proof() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let old_transport: Arc<dyn Transport> = Rec::new("old", &log);
    let old_pid = "sid-old";
    let mut old = relay_link(old_pid, "target", "target", old_transport.clone());
    old.uid = Some("uid-target".into());
    conn.links.insert(old_pid.into(), old);
    conn.active = Some(old_pid.into());

    // The old link dies and the same install returns on a new sid.
    old_transport.force_close();
    let info = json!({ "id": "sid-new", "name": "target", "uid": "uid-target" });
    let active = conn.maybe_adopt(&info, true).await.expect("adopt");
    assert!(active, "the routing slot must follow the same install");
    assert_eq!(conn.active.as_deref(), Some("sid-new"));
    let target = ("target".to_string(), "pair-secret".to_string());
    assert!(
        !conn.link_may_carry("sid-new", false, Some(&target)),
        "the replacement link may carry only after it proves on its own transport"
    );
}

/// A roster push for a link that is already live, bound to the same secret and
/// past any slot decision changes nothing, so the known-device handler skips
/// the adoption instead of logging one more ADOPT. Revert arm: make
/// `roster_push_changes_nothing` return false; the first assertion fails.
#[tokio::test]
async fn a_duplicate_roster_push_changes_nothing() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-live";
    let t: Arc<dyn Transport> = Rec::new("live", &log);
    let mut l = relay_link(pid, "boxb", "boxb", t.clone());
    l.uid = Some("uid-b".into());
    l.expected_secret = Some(("boxb".into(), "pair-secret".into()));
    conn.links.insert(pid.into(), l);
    conn.active = Some(pid.into());
    assert!(conn.roster_push_changes_nothing(pid, "boxb", "pair-secret", Some("uid-b")));

    // A different secret is a real rebind, and a dead transport is a real
    // re-dial.
    assert!(!conn.roster_push_changes_nothing(pid, "boxb", "other", Some("uid-b")));
    t.force_close();
    assert!(!conn.roster_push_changes_nothing(pid, "boxb", "pair-secret", Some("uid-b")));
}

/// The pushes that still do something are not skipped: claiming a free slot,
/// claiming a deferred one, and superseding a stale link of the same install.
#[tokio::test]
async fn a_roster_push_with_real_work_is_not_skipped() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-live";
    let t: Arc<dyn Transport> = Rec::new("live", &log);
    let mut l = relay_link(pid, "boxb", "boxb", t);
    l.uid = Some("uid-b".into());
    l.expected_secret = Some(("boxb".into(), "pair-secret".into()));
    conn.links.insert(pid.into(), l);

    // A free slot: this push may claim it.
    conn.active = None;
    assert!(!conn.roster_push_changes_nothing(pid, "boxb", "pair-secret", Some("uid-b")));

    // A settled slot held by another peer: nothing to claim.
    let t2: Arc<dyn Transport> = Rec::new("other", &log);
    let mut other = relay_link("sid-other", "boxd", "boxd", t2);
    other.uid = Some("uid-d".into());
    conn.links.insert("sid-other".into(), other);
    conn.active = Some("sid-other".into());
    assert!(conn.roster_push_changes_nothing(pid, "boxb", "pair-secret", Some("uid-b")));

    // That slot is deferred: this push may claim it.
    conn.digest.deferred_left.insert("sid-other".into(), json!({}));
    assert!(!conn.roster_push_changes_nothing(pid, "boxb", "pair-secret", Some("uid-b")));

    // A stale link of the same install is superseded: real work.
    conn.digest.deferred_left.clear();
    let t3: Arc<dyn Transport> = Rec::new("sibling", &log);
    let mut sibling = relay_link("sid-old", "boxb", "boxb", t3);
    sibling.uid = Some("uid-b".into());
    conn.links.insert("sid-old".into(), sibling);
    assert!(!conn.roster_push_changes_nothing(pid, "boxb", "pair-secret", Some("uid-b")));
}

/// The link kind rule for a warm exec (CONTRACT.md, WARM EXEC): a WebRTC link
/// carries it when it reaches the target device's DAEMON and the target's
/// identity is proven on it (here a verified fleet hello). The transport kind
/// is not a criterion. A link to a command process of the device, or a link
/// whose identity is not proven, never carries one, even beside a daemon
/// link or when it is the only live link to the device.
#[tokio::test]
async fn warm_exec_rides_a_verified_daemon_webrtc_link_and_refuses_other_links() {
    /// A fleet sibling on a WebRTC data channel: no pair secret, admitted by
    /// its verified fleet hello (the name resolved from the proven key).
    fn verified_sibling(pid: &str) -> Link {
        let mut l = relay_link(pid, "mac", "user@mac", FakeQuic::flowing());
        l.trusted = false;
        l.expected_secret = None;
        l.verified_name = Some("mac".into());
        l.admit_fleet([1u8; 32], [2u8; 32], u64::MAX);
        l
    }
    let daemon_caps = json!({ "type": "caps", "shell": true, "daemon": true });

    // The positive control: the daemon's verified WebRTC link is placed.
    let (mut conn, _far, _rx) = test_conn().await;
    let fake = FakeQuic::flowing();
    let mut sibling = verified_sibling("sid-daemon");
    sibling.transport = Some(fake.clone());
    conn.links.insert("sid-daemon".into(), sibling);
    conn.note_peer_caps("sid-daemon", &daemon_caps);
    conn.observe_heartbeats();
    fake.await_ack().await;
    conn.observe_heartbeats();
    assert!(!conn.link("sid-daemon").unwrap().direct, "fixture: a WebRTC link");
    assert_eq!(
        warm_link_for(&conn, "mac").map(|(pid, _)| pid).as_deref(),
        Some("sid-daemon"),
        "a verified daemon link over WebRTC was refused for its transport kind"
    );

    // A command process of the device (`tunlion shell` on the mac): the
    // same proven identity, but its far end sends no daemon caps. Refused,
    // whether it is alone or beside an unverified link that claims to be
    // the daemon.
    let (mut conn, _far, _rx) = test_conn().await;
    conn.links.insert("sid-cli".into(), verified_sibling("sid-cli"));
    conn.note_peer_caps("sid-cli", &json!({ "type": "caps", "shell": false, "daemon": false }));
    assert!(
        warm_link_for(&conn, "mac").is_none(),
        "a warm exec was placed on a command process's link"
    );

    // An unverified link to the device: its far end says it is a daemon, but
    // no fleet hello or pair proof has proven who it is. Refused.
    let mut unverified = relay_link("sid-unverified", "mac", "user@mac", FakeQuic::flowing());
    unverified.trusted = false;
    unverified.expected_secret = None;
    unverified.verified_name = None;
    unverified.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
    conn.links.insert("sid-unverified".into(), unverified);
    conn.note_peer_caps("sid-unverified", &daemon_caps);
    assert!(
        warm_link_for(&conn, "mac").is_none(),
        "a warm exec was placed on an unverified link"
    );
    // A claimed display name is not a proof either.
    conn.link_mut("sid-unverified").unwrap().verified_name = Some("mac".into());
    assert!(
        warm_link_for(&conn, "mac").is_none(),
        "a name without a proven identity placed a warm exec"
    );
}

/// A link is the device of the record it proved, whichever proof binds its
/// key: a fleet hello on a paired link that names another device key leaves
/// the link the record's device, and the record's own device key is admitted.
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn a_fleet_hello_binds_a_paired_link_only_to_its_records_device() {
    use crate::recv::dispatch::admit_verified_fleet_hello;
    use crate::recv::fleet_bind::Standing;
    let owner_key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
    let cert = filament_id::DeviceCert::certify_with(&owner_key, [0x41; 32], filament_id::now_secs(), 3600).unwrap();
    let host = Arc::new(TestHost {
        devices: vec![("mac".to_string(), "s3cret".to_string())],
        certs: vec![("mac".to_string(), cert.clone())],
        ..Default::default()
    });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let pid = "sid-mac";
    let mut link = direct_link(pid, "mac", "mac", FakeQuic::flowing());
    link.host = conn.host.clone();
    conn.links.insert(pid.to_string(), link);
    let (owner, record_key, other) = (cert.user_pub, cert.device_pub, [0x5a; 32]);
    assert_ne!(record_key, other, "fixture: two devices");
    let mut standing = Standing::default();
    let mut verified = std::collections::HashSet::new();
    let _ = admit_verified_fleet_hello(&mut conn, &Default::default(), &mut standing, &mut verified, pid, Some("mac".into()), owner, other, u64::MAX);
    assert_ne!(
        crate::access_gate::peer_device_key(&conn.links[pid]),
        Some(other),
        "the paired link was bound to another device's key"
    );
    admit_verified_fleet_hello(&mut conn, &Default::default(), &mut standing, &mut verified, pid, Some("mac".into()), owner, record_key, u64::MAX)
        .expect("the record's own device is admitted");
    assert_eq!(crate::access_gate::peer_device_key(&conn.links[pid]), Some(record_key));
}

/// The proof belongs to the transport it was made on: when a verified fleet
/// daemon link adopts another transport (a new epoch), it carries no warm
/// exec until a hello verifies on the new transport.
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn warm_exec_waits_for_the_fleet_proof_on_a_rotated_transport() {
    use crate::recv::dispatch::admit_verified_fleet_hello;
    use crate::recv::fleet_bind::Standing;
    let (mut conn, _far, _rx) = test_conn().await;
    conn.direct_ok = true;
    let pid = "sid-mac";
    let mut link = relay_link(pid, "mac", "user@mac", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.principal_kind = PrincipalKind::Delegated { caps: Vec::new() };
    conn.links.insert(pid.to_string(), link);
    conn.note_peer_caps(pid, &json!({ "type": "caps", "daemon": true }));
    let mut standing = Standing::default();
    let mut verified = std::collections::HashSet::new();
    let (owner, device) = ([1u8; 32], [2u8; 32]);
    assert!(warm_link_for(&conn, "mac").is_none(), "placed before any proof");

    // The hello verified on the WebRTC binding: placed.
    let _ = admit_verified_fleet_hello(&mut conn, &Default::default(), &mut standing, &mut verified, pid, Some("mac".into()), owner, device, u64::MAX);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let before = conn.transport_epoch(pid);
    assert_eq!(warm_link_for(&conn, "mac").map(|(p, _)| p).as_deref(), Some(pid));

    // A fleet-keyed direct is adopted in place: a new transport epoch, and
    // nothing proven on the old one carries a warm exec.
    let attempt = net::AttemptId::next();
    let mut p = direct_pending_with(attempt, ("mac", "fleet-rv"));
    p.fleet = true;
    p.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.to_string(), p);
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
    assert!(matches!(conn.adopt_direct(pid, quic, "direct-quic"), DirectAdoption::Adopted { .. }));
    assert_ne!(conn.transport_epoch(pid), before, "fixture: the adoption rotated the epoch");
    assert!(
        warm_link_for(&conn, "mac").is_none(),
        "a proof from the previous transport placed a warm exec"
    );

    // The hello verifies on the new transport: placed again.
    let _ = admit_verified_fleet_hello(&mut conn, &Default::default(), &mut standing, &mut verified, pid, Some("mac".into()), owner, device, u64::MAX);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert_eq!(warm_link_for(&conn, "mac").map(|(p, _)| p).as_deref(), Some(pid));
}

/// Lifecycle fence: dropping an older link must not cancel a NEWER
/// in-flight build for the same peer. A build ends only by its own failure
/// or by a proven replacement installing; an unrelated teardown (a stuck
/// ladder rung, a direct install's cleanup) cancelling it is how a relay
/// build starved under direct churn in the relay-upgrade gate.
#[tokio::test]
async fn drop_of_older_link_keeps_newer_in_flight_build() {
    use super::builds::{BuildCancel, BuildState};
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-fence";
    let mut link = direct_link(pid, "peer", "peer", Rec::new("old", &log));
    link.generation = 3;
    conn.links.insert(pid.into(), link);
    let (_tx, rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    conn.builds.builds.insert(
        pid.into(),
        BuildState {
            generation: 5,
            cancel: Arc::new(BuildCancel::new()),
            handle: tokio::spawn(async {}),
            started: Instant::now(),
            signals: std::collections::VecDeque::new(),
            signal_bytes: 0,
            early: std::collections::VecDeque::new(),
            early_bytes: 0,
            events_rx: std::sync::Mutex::new(rx),
            binding: None,
            beside_incumbent: false,
        },
    );
    conn.drop_link(pid, DropReason::VerdictDown);
    assert!(!conn.links.contains_key(pid), "the old link was not dropped");
    assert!(
        conn.builds.builds.contains_key(pid),
        "a newer in-flight build was cancelled by the older link's drop"
    );
}

/// Security (gateU6 shape): an impostor link at verdict Up whose identity
/// proof fails is dropped AT ONCE by the refusing caller. The refusal
/// reason is `Refused` (immediate), so the Up-verdict gate never refuses the
/// drop, and the teardown log names the refusing caller (the instrument
/// gates grep for), never the forwarding entry in the manager.
#[tokio::test]
async fn an_up_impostor_link_is_dropped_at_once_and_names_the_refusing_caller() {
    struct CaptureLog(Arc<std::sync::Mutex<Vec<String>>>);
    impl crate::host::LogSink for CaptureLog {
        fn debug(&self, line: &str) {
            self.0.lock().unwrap().push(line.to_string());
        }
        fn trace(&self, _line: &str) {}
        fn say(&self, _line: &str) {}
        fn critical(&self, _line: &str) {}
        fn paint(&self, _tone: crate::host::Tone, s: &str) -> String {
            s.to_string()
        }
        fn glyph_ok(&self) -> &'static str {
            "ok"
        }
        fn glyph_warn(&self) -> &'static str {
            "!"
        }
        fn enabled(&self, _level: crate::host::Level) -> bool {
            true
        }
    }
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (sio, _far) = filament_signal::Client::loopback().await.expect("loopback client");
    let (tx, _rx) = mpsc::unbounded_channel();
    let mut conn = Conn::for_command(
        filament_transport::TransportContext::default(),
        "http://127.0.0.1:9",
        sio,
        tx,
        "zz-me".to_string(),
        false,
        None,
        false,
        false,
        Arc::new(CaptureLog(lines.clone())),
        Arc::new(TestHost::default()),
    );
    lock_ice(&conn.builds.ice_cache).cfg = Some((
        Instant::now(),
        net::ServerConfig {
            ice_servers: vec![],
            chunk_size: 16 * 1024,
        },
    ));
    let pid = "sid-impostor";
    conn.links
        .insert(pid.into(), direct_link(pid, "mac", "user@mac", FlapQuic::healthy()));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(
            conn.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Up { .. }
        ),
        "premise: the impostor link stands at verdict Up"
    );
    conn.retire_link(pid, DropReason::Refused);
    assert!(
        !conn.links.contains_key(pid),
        "an Up impostor link was not dropped at once"
    );
    let captured = lines.lock().unwrap().join("\n");
    assert!(
        captured.contains(&format!("drop_link({pid}) ordered by")) && captured.contains("warm_identity_tests"),
        "the drop log does not name the refusing caller: {captured}"
    );
}

/// The prober tick observes verdicts itself: a process with no receive
/// loop (the one-shot CLI sender) must still advance an adopted link to
/// verdict Up and release the held relay, without any manual observe call.
#[tokio::test]
async fn prober_tick_alone_advances_verdict_and_releases_relay() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-tick-observe";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    let mut link = direct_link(pid, "peer", "peer", serving);
    link.generation = 7;
    link.expected_secret = Some(("peer".into(), "secret".into()));
    link.identity_device_pub = Some([7; 32]);
    link.identity_state = IdentityState::Resolved;
    link.identity_binding = BindingStrength::Proven;
    link.trusted = false;
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    let incoming: Arc<dyn Transport> = Rec::new("incoming", &log);
    let attempt = incoming.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(attempt);
    probe.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(conn.resil.upgrade_probe[pid].retiring.is_some(), "premise: relay held");
    assert!(
        !matches!(conn.link_liveness(pid), crate::link_manager::liveness::Liveness::Up { .. }),
        "premise: verdict not yet Up (no observe call made)"
    );
    for _ in 0..4 {
        conn.tick_upgrade_prober().await;
    }
    assert!(
        matches!(conn.link_liveness(pid), crate::link_manager::liveness::Liveness::Up { .. }),
        "prober tick alone never advanced the verdict to Up"
    );
    assert!(
        !conn.resil.relay_committed.contains(pid),
        "relay not released by tick-observed Up edge"
    );
    assert!(
        !conn.resil.upgrade_probe.contains_key(pid),
        "switch probe entry not cleared at release"
    );
}

/// Rollback on verdict Down: an adopted direct link that goes silent
/// (transport still alive, heartbeat acks gone, verdict Down) must roll
/// back to the held relay snapshot at the prober tick. Waiting forever
/// for transport death strands the transfer on a frozen adopted link
/// with the relay held in the probe (CI RUN F e2 shape: flaky standby
/// adopted, then frozen, file never completes on relay). Deterministic:
/// ack stamps are aged in the registry clock space, no wall-clock waits.
#[tokio::test]
async fn adopted_link_at_verdict_down_rolls_back_to_held_relay() {
    let (mut conn, _far, mut rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-rollback-down";
    let serving: Arc<dyn Transport> = Rec::new("serving", &log);
    // Serving identity deliberately Pending/None (the default TestHost holds
    // no record to resolve from), so the adopted link carries no device key:
    // finish cannot fire on Up alone, and the verdict is the only mover.
    let mut link = direct_link(pid, "peer", "peer", serving.clone());
    link.generation = 7;
    link.expected_secret = Some(("peer".into(), "secret".into()));
    conn.links.insert(pid.into(), link);
    conn.active = Some(pid.into());
    conn.resil.relay_committed.insert(pid.into());
    let incoming = FlapQuic::healthy();
    let attempt = incoming.attempt_id().unwrap();
    conn.direct_pending
        .insert(pid.into(), direct_pending_with(attempt, ("peer", "secret")));
    let mut probe = UpgradeProbe::armed();
    probe.token = Some(attempt);
    probe.auth = Some(DirectAuth::device(1, "peer", "secret"));
    conn.resil.upgrade_probe.insert(pid.into(), probe);
    conn.perform_upgrade(pid, incoming.clone(), "direct-quic").await;
    assert!(conn.resil.upgrade_probe[pid].retiring.is_some(), "premise: relay held");

    // Age the adopted link in registry-clock space: one valid ack stamped
    // at 0 (verdict Up at that instant), then ack silence to Down. The
    // transport itself stays alive throughout (frozen, not dead). The
    // finish call reads the stored verdict directly (no tick-observe
    // refresh in between), exactly as the prober tick does after its
    // observe in prod where ack silence ages in real time.
    *incoming.ack_stamp.lock().unwrap() = Some(0);
    let tid = conn.links[pid].transport_id;
    conn.heartbeat.observe(pid, tid, incoming.as_ref(), true, 0);
    conn.heartbeat.observe(pid, tid, incoming.as_ref(), true, 0);
    assert!(
        matches!(
            conn.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Up { .. }
        ),
        "premise: adopted link verdict Up at the aged instant"
    );
    assert!(
        conn.resil.upgrade_probe[pid].retiring.is_some(),
        "premise: finish waits (no authenticated identity) with relay held"
    );
    incoming.acks_on.store(false, Ordering::Relaxed);
    conn.heartbeat.observe(pid, tid, incoming.as_ref(), true, 10_000);
    assert!(
        matches!(
            conn.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Down
        ),
        "premise: adopted link verdict Down but transport alive"
    );
    assert!(!incoming.is_dead(), "premise: transport not dead");
    // The daemon receive loop must skip this pid's redial intent (the tick
    // finish owns it): pin the predicate it checks.
    assert!(
        conn.switch_pending(pid),
        "pending switch not marked for the receive-loop skip"
    );

    conn.finish_upgrade_switch(pid).await;
    assert!(
        conn.links[pid]
            .transport
            .as_ref()
            .is_some_and(|t| Arc::ptr_eq(t, &serving)),
        "verdict-Down adopted link did not roll back to the held relay transport"
    );
    assert!(
        conn.resil.relay_committed.contains(pid),
        "rollback must keep the relay commitment (session still relay's)"
    );
    assert!(
        conn.resil
            .upgrade_probe
            .get(pid)
            .is_some_and(|u| u.retiring.is_none()),
        "rollback must clear the held relay snapshot from the probe"
    );
    let mut relay_ready = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(&ev, Ev::Sourced { inner, .. } if matches!(&**inner, Ev::ChannelReady(_, t) if Arc::ptr_eq(t, &serving))) {
            relay_ready = true;
        }
    }
    assert!(relay_ready, "rollback did not re-announce the relay link");
}

/// Install a locally built candidate for `pid` over whatever link is there;
/// true when it took the slot.
async fn install_candidate_over(
    conn: &mut Conn,
    pid: &str,
    generation: u32,
    replace: Replace,
) -> bool {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    conn.builds.builds.insert(
        pid.to_string(),
        super::builds::BuildState {
            generation,
            cancel: Arc::new(super::builds::BuildCancel::new()),
            handle: tokio::spawn(async {}),
            started: Instant::now(),
            signals: std::collections::VecDeque::new(),
            signal_bytes: 0,
            early: std::collections::VecDeque::new(),
            early_bytes: 0,
            events_rx: std::sync::Mutex::new(rx),
            binding: None,
            beside_incumbent: false,
        },
    );
    conn.builds.current_intent.insert(pid.to_string(), generation);
    let peer = net::Peer::connect(
        pid.to_string(),
        conn.my_uid.clone(),
        true,
        Vec::new(),
        false,
        conn.sio.clone(),
        conn.tx.clone(),
        generation,
    )
    .await
    .expect("local candidate");
    let source = peer.source();
    conn.apply_built_peer(BuiltPeer {
        peer_id: pid.to_string(),
        generation,
        source,
        peer,
        info: json!({ "id": pid, "name": "peer" }),
        name: "peer".to_string(),
        uid: None,
        carried_secret: None,
        active_on_apply: false,
        replace,
        caller: std::panic::Location::caller(),
        prior_generation: Some(7),
    });
    let _ = tx;
    conn.links.get(pid).is_some_and(|l| l.source == source)
}

/// Install guard vs a frozen incumbent: a candidate build must not be
/// discarded merely because the incumbent's heartbeat verdict is Up when
/// its DATA path is frozen (idle past the flowing bound). That discard
/// strands relay rescue behind a heartbeat-alive but data-dead link
/// (CI RUN F/U relay shape: escalate retire refused vs Up, candidate
/// install refused vs Up, relay never lands). A flowing incumbent keeps
/// the protection.
#[tokio::test]
async fn install_guard_discards_only_a_flowing_incumbent() {
    // Frozen incumbent: verdict Up (heartbeat acks flow) but data idle.
    {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-guard-frozen";
        let frozen = FakeQuic::with(25_000, None, true, false, false);
        let mut incumbent = direct_link(pid, "peer", "peer", frozen);
        incumbent.generation = 7;
        conn.links.insert(pid.into(), incumbent);
        conn.observe_heartbeats();
        conn.observe_heartbeats();
        assert!(
            matches!(
                conn.link_liveness(pid),
                crate::link_manager::liveness::Liveness::Up { .. }
            ),
            "premise: frozen incumbent verdict Up"
        );
        assert!(!conn.link_flowing(pid), "premise: incumbent not flowing");
        assert!(
            install_candidate_over(&mut conn, pid, 8, Replace::NeverLive).await,
            "candidate discarded over a frozen Up incumbent (relay rescue blocked)"
        );
    }
    // Flowing incumbent: verdict Up and data moving - still protected.
    {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-guard-flowing";
        let flowing = FakeQuic::with(0, None, true, false, false);
        let mut incumbent = direct_link(pid, "peer", "peer", flowing);
        incumbent.generation = 7;
        conn.links.insert(pid.into(), incumbent);
        conn.observe_heartbeats();
        conn.observe_heartbeats();
        assert!(
            matches!(
                conn.link_liveness(pid),
                crate::link_manager::liveness::Liveness::Up { .. }
            ),
            "premise: flowing incumbent verdict Up"
        );
        assert!(conn.link_flowing(pid), "premise: incumbent flowing");
        assert!(
            !install_candidate_over(&mut conn, pid, 8, Replace::NeverLive).await,
            "candidate replaced a flowing Up incumbent"
        );
    }
}

/// "Flowing" is one rule with the stall watchdog: the bound is the configured
/// stall threshold. A fixed 3 s sat above `TUNLION_STALL_MS` values under it
/// (the relay upgrade gate runs at 1.5 s), so an end whose ladder had fired
/// still read its incumbent as flowing and discarded its own relay rescue.
#[tokio::test]
async fn the_flowing_bound_is_the_stall_threshold() {
    let stall = net::stall_ms();
    assert_eq!(Conn::flowing_bound_ms(), stall, "premise: no TUNLION_ADOPT_ACTIVE_MS in tests");
    for (idle, flowing) in [(stall - 1, true), (stall, false), (stall + 1, false)] {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-bound";
        let transport = FakeQuic::with(idle, None, true, false, false);
        conn.links.insert(pid.into(), direct_link(pid, "peer", "peer", transport));
        assert_eq!(conn.link_flowing(pid), flowing, "idle {idle} ms against a {stall} ms stall threshold");
    }
}

/// The relay offer reaches the end that still holds the direct link before
/// that end's own relay build lands, and the offer is sent once per
/// connection. A signal for a relay rescue built beside a direct incumbent
/// stages into the build (`deliver_sdp_signal` asks `build_pending`, and the
/// incumbent's transport must not make the build look absent); beside any
/// other build it does not.
#[tokio::test]
async fn a_signal_stages_into_a_relay_rescue_built_beside_a_direct_link() {
    for (beside, staged) in [(true, true), (false, false)] {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-stage";
        let t = FakeQuic::with(100, None, true, false, false);
        conn.links.insert(pid.into(), direct_link(pid, "peer", "peer", t));
        let mut state = build_state(3);
        state.beside_incumbent = beside;
        conn.builds.builds.insert(pid.into(), state);
        assert_eq!(conn.build_pending(pid), staged, "beside_incumbent={beside}");
    }
}

/// The flowing bound is the stall threshold for every caller, the room digest's
/// deferred-leave reap included: a link silent for LESS than the threshold is
/// still flowing (its deferred leave waits), a link silent past it is reaped.
#[tokio::test]
async fn a_deferred_leave_is_reaped_past_the_stall_threshold_only() {
    let stall = net::stall_ms();
    for (idle, reaped) in [(stall - 1, false), (stall + 1, true)] {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-deferred-bound";
        conn.links.insert(pid.into(), relay_link(pid, "peer", "peer", FakeQuic::flowing()));
        assert!(!conn.on_peer_left(&json!({ "id": pid })));
        assert!(conn.digest.deferred_left.contains_key(pid), "premise: leave deferred");
        conn.links.get_mut(pid).unwrap().transport = Some(FakeQuic::with_activity(idle, None));
        conn.reap_deferred();
        assert_eq!(
            !conn.digest.deferred_left.contains_key(pid),
            reaped,
            "idle {idle} ms against a {stall} ms stall threshold"
        );
    }
}

/// A real teardown ends a relay-rescue hold for its pid: the displaced direct
/// link closes with it instead of outliving a peer that left.
#[tokio::test]
async fn a_teardown_releases_the_rescue_hold() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-hold-teardown";
    let wedged = FakeQuic::with(25_000, None, true, false, false);
    let mut incumbent = direct_link(pid, "peer", "peer", wedged);
    incumbent.generation = 7;
    conn.links.insert(pid.into(), incumbent);
    assert!(install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await);
    assert!(conn.resil.rescue_hold.contains_key(pid), "premise: displaced link held");
    conn.drop_link(pid, DropReason::Refused);
    assert!(!conn.resil.rescue_hold.contains_key(pid), "the hold outlived the teardown");
}

/// A peer's relay offer never displaces a link THIS end sees flowing. The
/// rescue candidate is built and parked as a standby; it installs only once
/// this end's own stall ladder fired on the link (`rescue_may_displace`), and
/// is discarded after the hold bound.
#[tokio::test]
async fn a_peers_rescue_never_displaces_a_link_this_end_sees_flowing() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rescue-flowing";
    let flowing = FakeQuic::with(0, None, true, false, false);
    let mut incumbent = direct_link(pid, "peer", "peer", flowing);
    incumbent.generation = 7;
    conn.links.insert(pid.into(), incumbent);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(conn.link_flowing(pid), "premise: the direct link flows");

    // The peer's rescue arrives: direct stays, the candidate waits.
    assert!(
        !install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await,
        "a rescue candidate displaced a link this end sees flowing"
    );
    assert!(conn.links[pid].direct, "direct was displaced");
    assert!(conn.resil.rescue_parked.contains_key(pid), "the candidate was not kept as a standby");
    assert!(conn.builds.builds.contains_key(pid), "the build must stay pending so signals stage into it");

    // Still flowing: settle changes nothing.
    conn.settle_rescue_holds();
    assert!(conn.links[pid].direct);
    assert!(conn.resil.rescue_parked.contains_key(pid));

    // The data path stalls on this end too (its ladder fired on data that
    // made no progress): the standby installs.
    let stalled = FakeQuic::with(25_000, None, true, false, false);
    conn.links.get_mut(pid).unwrap().transport = Some(stalled);
    conn.resil.stall_repairs.entry(pid.to_string()).or_default().pending = true;
    assert!(conn.rescue_may_displace(pid), "premise: this end now sees the path stalled");
    conn.settle_rescue_holds();
    assert!(!conn.links[pid].direct, "the parked relay did not install once this end saw the stall");
    assert!(!conn.resil.rescue_parked.contains_key(pid));
}

/// A parked rescue that this end never agrees with is discarded at the bound.
#[tokio::test]
async fn a_parked_rescue_is_discarded_at_the_hold_bound() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rescue-parked-bound";
    let flowing = FakeQuic::with(0, None, true, false, false);
    let mut incumbent = direct_link(pid, "peer", "peer", flowing);
    incumbent.generation = 7;
    conn.links.insert(pid.into(), incumbent);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(!install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await);
    let bound = Conn::rescue_hold_bound();
    conn.resil.rescue_parked.get_mut(pid).unwrap().1 =
        Instant::now().checked_sub(bound).expect("clock");
    conn.settle_rescue_holds();
    assert!(!conn.resil.rescue_parked.contains_key(pid), "the standby outlived its bound");
    assert!(!conn.builds.builds.contains_key(pid), "the build state was left behind");
    assert!(conn.links[pid].direct, "direct must stay");
}

/// A relay rescue installed over a direct link keeps that link open until the
/// relay link is Up: this end must not close the direct path alone, or the
/// peer sees a lost connection before its own ladder has cut over and never
/// answers the relay (CI relay upgrade gate, RUN F). After the bound it
/// closes either way.
#[tokio::test]
async fn a_relay_rescue_holds_the_displaced_direct_link_until_the_relay_is_up() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rescue-hold";
    let wedged = FakeQuic::with(25_000, None, true, false, false);
    let mut incumbent = direct_link(pid, "peer", "peer", wedged.clone());
    incumbent.generation = 7;
    conn.links.insert(pid.into(), incumbent);
    assert!(
        install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await,
        "the rescue candidate did not install over the wedged incumbent"
    );
    assert!(conn.resil.rescue_hold.contains_key(pid), "the displaced direct link was not held");
    assert!(!conn.links[pid].direct, "the relay link took the slot");
    assert_eq!(wedged.closes.load(Ordering::Relaxed), 0, "the displaced direct link was closed at install");

    // The relay is not up and the bound has not passed: still held.
    conn.settle_rescue_holds();
    assert!(conn.resil.rescue_hold.contains_key(pid), "released before the relay was up");

    // The relay link goes Up: the displaced link is released.
    let mut relay_up = direct_link(pid, "peer", "peer", FakeQuic::with(0, None, true, false, false));
    relay_up.direct = false;
    relay_up.generation = 9;
    conn.links.insert(pid.into(), relay_up);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(
            conn.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Up { .. }
        ),
        "premise: the relay link's verdict is Up"
    );
    conn.settle_rescue_holds();
    assert!(!conn.resil.rescue_hold.contains_key(pid), "not released once the relay was up");
}

/// The hold ends at its bound even when the relay never comes up.
#[tokio::test]
async fn a_relay_rescue_hold_ends_at_its_bound() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rescue-bound";
    let wedged = FakeQuic::with(25_000, None, true, false, false);
    let mut incumbent = direct_link(pid, "peer", "peer", wedged);
    incumbent.generation = 7;
    conn.links.insert(pid.into(), incumbent);
    assert!(install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await);
    let bound = Conn::rescue_hold_bound();
    conn.resil.rescue_hold.get_mut(pid).unwrap().since =
        Instant::now().checked_sub(bound).expect("clock");
    conn.settle_rescue_holds();
    assert!(!conn.resil.rescue_hold.contains_key(pid), "the hold outlived its bound");
}

/// Red-first: LAN discovery dedup (`has_lan_link_to`, `lan_duplicates_for`)
/// and `direct_paths` must read ONLY the link verdict (`Up` only), never raw
/// transport `is_alive()` / `!is_dead()`. A half-open LAN link whose transport
/// is still `is_alive()` after peer restart must not block LAN redial once
/// its heartbeat verdict leaves `Up`.
#[tokio::test]
async fn lan_dedup_and_paths_require_verdict_up() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FlapQuic::healthy();
    let pid = "lan-bravo-1";
    let mut link = direct_link(pid, "bravo", "bravo", t.clone());
    link.direct_route = filament_transport::lan::ROUTE_LAN.into();
    link.lan_binding = Some(LanBinding {
        name: "bravo".into(),
        device: None,
    });
    link.identity_device_pub = Some([1u8; 32]);
    link.identity_state = filament_cap::capability::IdentityState::Resolved;
    link.identity_binding = BindingStrength::Proven;
    conn.links.insert(pid.into(), link);

    let no_revoked = std::collections::HashSet::new();
    // While Dialing (not Up), even with t.is_alive() == true, dedup must be false.
    assert!(
        !conn.has_link_to_in("bravo", &[], &no_revoked),
        "Dialing LAN link must not satisfy has_lan_link_to"
    );

    // Second Dialing fleet-admitted LAN link to the same device_pub: neither is Up.
    let mut dup = direct_link("lan-bravo-2", "bravo", "bravo", FlapQuic::healthy());
    dup.direct_route = filament_transport::lan::ROUTE_LAN.into();
    dup.lan_binding = Some(LanBinding {
        name: "bravo".into(),
        device: None,
    });
    dup.identity_device_pub = Some([1u8; 32]);
    dup.identity_state = filament_cap::capability::IdentityState::Resolved;
    dup.identity_binding = BindingStrength::Proven;
    conn.links.insert("lan-bravo-2".into(), dup);
    conn.lan_dialed.insert(pid.into());
    assert!(
        crate::lan_glue::lan_duplicates_for(&conn, &[0u8; 32], &[1u8; 32]).is_empty(),
        "Dialing LAN links must not be treated as live duplicates"
    );
    conn.links.remove("lan-bravo-2");

    // Drive lan-bravo-1 to Up.
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(
            conn.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Up { .. }
        ),
        "premise: LAN link reached Up"
    );
    assert!(
        conn.has_link_to_in("bravo", &[], &no_revoked),
        "Up LAN link must satisfy has_lan_link_to"
    );

    // Peer restarts: acks stop while t.is_alive() stays true; age past Down (9s).
    let tid = conn.links[pid].transport_id;
    t.acks_on.store(false, Ordering::Release);
    let now = filament_transport::clock::now_ms() + 10_000;
    conn.heartbeat.observe(pid, tid, t.as_ref(), true, now);
    assert_eq!(
        conn.link_liveness(pid),
        crate::link_manager::liveness::Liveness::Down,
        "half-open LAN link must go Down within 9s bound"
    );
    assert!(t.is_alive(), "premise: transport still reports is_alive()");
    assert!(
        !conn.has_link_to_in("bravo", &[], &no_revoked),
        "Down LAN link must not block LAN discovery dedup"
    );
}


/// A temporary-access link has no device identity (nobody paired), but the
/// code ceremony authenticated its session. The liveness registry judges it
/// like every held link: after its first probe answer it is Up (never
/// Proving for its whole life), and when its transport dies it is Down.
#[tokio::test]
async fn a_code_session_link_is_judged_up_then_down_like_any_held_link() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FakeQuic::flowing();
    let mut link = direct_link("sid-temp", "temp", "temp", t.clone());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    conn.links.insert("sid-temp".into(), link);
    conn.bind_code_session("sid-temp", ("fp-a", "fp-b"), "ceremony");
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(
        matches!(conn.link_liveness("sid-temp"), crate::link_manager::liveness::Liveness::Up { .. }),
        "a link the code ceremony authenticated stayed {:?} after its probe was answered",
        conn.link_liveness("sid-temp")
    );
    t.alive.store(false, Ordering::Relaxed);
    conn.observe_heartbeats();
    assert_eq!(conn.link_liveness("sid-temp"), crate::link_manager::liveness::Liveness::Down, "a dead temporary link still reads as carrying");
}


/// The confirmed ceremony binds as the link's code session on either
/// transport: a direct QUIC link has no DTLS fingerprints, and still reads Up.
#[tokio::test]
async fn the_ceremony_binds_a_direct_link_and_it_is_judged_up() {
    let (mut conn, _far, _rx) = test_conn().await;
    let mut link = direct_link("sid-temp", "temp", "temp", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    conn.links.insert("sid-temp".into(), link);
    assert!(conn.bind_ceremony_session("sid-temp", "ceremony").await, "a direct link has no fingerprints to wait for");
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(matches!(
        conn.link_liveness("sid-temp"),
        crate::link_manager::liveness::Liveness::Up { .. }
    ), "a direct temporary link stayed {:?}", conn.link_liveness("sid-temp"));
}

/// A device of another owner admitted for the mesh (the KeepForMesh arm of
/// the fleet hello): no verified name, no identity of its own, the key its
/// hello proved noted on the link. One link, one device: every question
/// "is it linked" must get one answer for it.
#[tokio::test]
async fn a_link_kept_for_the_mesh_has_one_verdict_for_every_consumer() {
    let (mut conn, _far, _rx) = test_conn().await;
    let key = [0x42u8; 32];
    let mut link = direct_link("sid-mac", "mac", "macs-macbook-pro", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = true;
    conn.links.insert("sid-mac".into(), link);
    conn.note_announced_key("sid-mac", key);
    conn.observe_heartbeats();
    conn.observe_heartbeats();

    let key_name = crate::device_ref::DeviceRef::for_key(&key, None).key_name;
    let verdict = conn.link_liveness("sid-mac");
    let placed = warm_link_for(&conn, &key_name).map(|(p, _)| p);
    let listed = crate::access_gate::peer_device_key(&conn.links["sid-mac"]);
    eprintln!("verdict={verdict:?} placed_by_key_name={placed:?} listed_key={listed:?}");
    let up = matches!(verdict, crate::link_manager::liveness::Liveness::Up { .. });
    assert_eq!(
        (up, placed.is_some(), listed.is_some()),
        (true, true, true),
        "the registry, placement and the listing disagree about one link: verdict={verdict:?} placed={placed:?} listed={listed:?}"
    );
}

/// A key-joined member's link is admitted by its proved key like any other:
/// the link's identity IS that key (liveness, placement and the access matcher
/// read it), with no fleet standing and no owner of its own.
#[tokio::test]
async fn a_key_joined_members_link_has_its_proved_key_as_identity() {
    let (mut conn, _far, _rx) = test_conn().await;
    let key = [0x43u8; 32];
    let mut link = direct_link("sid-kj", "kj", "key-joined", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    conn.links.insert("sid-kj".into(), link);
    conn.bind_mesh_member("sid-kj", key);
    let l = &conn.links["sid-kj"];
    assert_eq!(l.identity_device_pub, Some(key), "the proved key is the link's identity");
    assert_eq!(l.identity_state, IdentityState::Resolved);
    assert_eq!(conn.authenticated_device_key("sid-kj"), Some(key));
    assert!(!l.is_sibling_link(), "a mesh member is not one of the owner's fleet siblings");
    assert!(l.identity_user_pub.is_none() && l.identity_cert_expires.is_none());
}

/// A link whose first message is a verified announce has that key as its
/// proved key at once (the admission asks only the proved key), and a key the
/// link already proved is never replaced by an announce.
#[tokio::test]
async fn a_verified_announce_is_the_links_proved_key_when_it_has_none() {
    let (mut conn, _far, _rx) = test_conn().await;
    let mut link = direct_link("sid-an", "an", "announcer", FakeQuic::flowing());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    conn.links.insert("sid-an".into(), link);
    assert_eq!(conn.authenticated_device_key("sid-an"), None);
    conn.prove_key_from_announce("sid-an", [0x51; 32]);
    assert_eq!(conn.authenticated_device_key("sid-an"), Some([0x51; 32]));
    conn.prove_key_from_announce("sid-an", [0x52; 32]);
    assert_eq!(conn.authenticated_device_key("sid-an"), Some([0x51; 32]), "a proved key is kept");
}

/// A `Conn` whose log is recorded, to read back what the daemon says of its
/// links.
async fn logged_conn() -> (Conn, Arc<crate::host::VecLog>, tokio::net::TcpStream) {
    let (sio, far) = filament_signal::Client::loopback().await.expect("loopback client");
    let (tx, _rx) = mpsc::unbounded_channel();
    let log = Arc::new(crate::host::VecLog::new());
    let conn = Conn::for_command(
        filament_transport::TransportContext::default(),
        "http://127.0.0.1:9",
        sio,
        tx,
        "zz-me".to_string(),
        false,
        None,
        false,
        false,
        log.clone(),
        Arc::new(TestHost::default()),
    );
    (conn, log, far)
}

fn info_lines(log: &crate::host::VecLog) -> Vec<String> {
    log.take()
        .into_iter()
        .filter(|(l, _)| matches!(l, crate::host::Level::Info))
        .map(|(_, s)| s)
        .collect()
}

/// A daemon that cannot explain its own links is the defect behind "the warm
/// link died" with an empty journal: every open, verdict change and close of
/// a link says so at info, once, with the link's identity and the cause.
#[tokio::test]
async fn a_links_open_verdict_and_close_are_each_said_once_with_their_cause() {
    let (mut conn, log, _far) = logged_conn().await;
    let key = [0x42u8; 32];
    let key_name = crate::device_ref::DeviceRef::for_key(&key, None).key_name;
    let t = FakeQuic::flowing();
    let mut link = direct_link("sid-mac", "mac", "macs-macbook-pro", t.clone());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = true;
    conn.links.insert("sid-mac".into(), link);
    conn.note_link_open("sid-mac", "test");
    let opened = info_lines(&log);
    assert_eq!(opened.len(), 1, "an open is said once: {opened:?}");
    assert!(opened[0].contains("link opened") && opened[0].contains("sid-mac") && opened[0].contains("direct-quic"), "{opened:?}");

    conn.note_announced_key("sid-mac", key);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let changes = info_lines(&log);
    assert!(
        changes.iter().any(|l| l.contains("link verdict") && l.contains("Up") && l.contains(&key_name)),
        "the verdict reaching Up is said, with the key it proved: {changes:?}"
    );
    conn.observe_heartbeats();
    assert!(info_lines(&log).is_empty(), "an unchanged verdict is not said again");

    t.alive.store(false, Ordering::Relaxed);
    conn.observe_heartbeats();
    let down = info_lines(&log);
    assert!(
        down.iter().any(|l| l.contains("link verdict") && l.contains("Down") && l.contains("transport")),
        "the fall to Down names its cause: {down:?}"
    );

    conn.drop_link("sid-mac", DropReason::VerdictDown);
    let closed = info_lines(&log);
    assert_eq!(closed.len(), 1, "a close is said once: {closed:?}");
    assert!(closed[0].contains("link closed") && closed[0].contains("VerdictDown") && closed[0].contains(&key_name), "{closed:?}");
}

/// A peer whose daemon loop is wedged while its transport lives gets no ack
/// from its carrier (`LoopProgress`). Seen from here that is ack silence on a
/// live transport: the verdict must go Suspect, then Down, and neither is
/// online: `devices` does not list it and reach and exec do not place it.
#[tokio::test]
async fn a_peer_whose_loop_stalls_reads_suspect_then_down_and_is_not_placed() {
    let (mut conn, _far, _rx) = test_conn().await;
    let key = [0x42u8; 32];
    let key_name = crate::device_ref::DeviceRef::for_key(&key, None).key_name;
    let t = FlapQuic::healthy();
    let mut link = direct_link("sid-mac", "mac", "macs-macbook-pro", t.clone());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = true;
    conn.links.insert("sid-mac".into(), link);
    conn.note_announced_key("sid-mac", key);
    let tid = conn.links["sid-mac"].transport_id;
    let up = |c: &Conn| matches!(c.link_liveness("sid-mac"), crate::link_manager::liveness::Liveness::Up { .. });

    // The peer's loop is making passes: it acks, the link is Up and is placed.
    *t.ack_stamp.lock().unwrap() = Some(0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    assert!(up(&conn), "premise: {:?}", conn.link_liveness("sid-mac"));
    assert!(conn.link_answers("sid-mac"), "premise: an Up link is online");
    assert!(warm_link_for(&conn, &key_name).is_some(), "premise: an Up link is placed");

    // The peer's loop wedges: the transport is alive and connected, and says
    // nothing. Silence is not online: the one verdict `devices` lists by is
    // the one placement reads, so reach and exec do not claim it either.
    t.acks_on.store(false, Ordering::Relaxed);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 7_000);
    assert_eq!(conn.link_liveness("sid-mac"), crate::link_manager::liveness::Liveness::Suspect);
    assert!(!conn.link_answers("sid-mac"), "a Suspect link is not online: devices does not list it");
    assert!(
        warm_link_for(&conn, &key_name).is_none(),
        "a Suspect link is not online: reach and exec must not place it"
    );
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 10_000);
    assert_eq!(conn.link_liveness("sid-mac"), crate::link_manager::liveness::Liveness::Down);
    assert!(warm_link_for(&conn, &key_name).is_none(), "a Down link must not carry an exec");
    assert!(!t.is_dead(), "the transport itself never died");
}

/// Whether an old link survives a signaling reconnect is the registry's
/// verdict, not a second rule over the transport (`heard_ms`/`idle_ms`): a
/// link whose peer's loop wedged is alive and connected to the transport and
/// reads Suspect, and a reconnect must replace it, not keep it.
#[tokio::test]
async fn an_old_link_survives_a_reconnect_only_while_the_registry_says_up() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FlapQuic::healthy();
    conn.links.insert("sid-mac".into(), direct_link("sid-mac", "mac", "macs-macbook-pro", t.clone()));
    let tid = conn.links["sid-mac"].transport_id;
    *t.ack_stamp.lock().unwrap() = Some(0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    assert!(matches!(conn.link_liveness("sid-mac"), crate::link_manager::liveness::Liveness::Up { .. }), "premise");
    assert!(conn.old_link_survives_reconnect("sid-mac"), "an Up link survives");
    t.acks_on.store(false, Ordering::Relaxed);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 7_000);
    assert_eq!(conn.link_liveness("sid-mac"), crate::link_manager::liveness::Liveness::Suspect);
    assert!(!t.is_dead() && t.is_alive(), "the transport itself is fine");
    assert!(!conn.old_link_survives_reconnect("sid-mac"), "a Suspect link is replaced by the reconnect");
}

/// A link's journal line names what the link rides: a WebRTC link logged the
/// direct route it had tried (`route=direct-quic`), so a relayed Mac link read
/// as direct QUIC through a whole incident.
#[tokio::test]
async fn the_link_line_names_the_transport_the_link_rides() {
    let (conn, _far, _rx) = test_conn().await;
    let webrtc = relay_link("sid-r", "mac", "mac", FakeQuic::flowing());
    let direct = direct_link("sid-d", "mac", "mac", FakeQuic::flowing());
    assert!(conn.link_facts("sid-r", &webrtc).contains(" route=webrtc "), "{}", conn.link_facts("sid-r", &webrtc));
    assert!(conn.link_facts("sid-d", &direct).contains(" route=direct-quic "), "{}", conn.link_facts("sid-d", &direct));
}

/// Down does not retire a link whose transport is open: a peer that stopped
/// answering on an open transport may be behind a slow path, and retiring
/// the link there dropped every session it carried for a rebuild over the
/// same path (the owner's Mac, 2026-12-22: 325 rebuilds in 19 h). The link
/// stays and a replacement is built beside it; an ended transport is retired.
#[tokio::test]
async fn down_retires_a_link_only_when_its_transport_ended() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FlapQuic::healthy();
    conn.links.insert("sid-mac".into(), direct_link("sid-mac", "mac", "macs-macbook-pro", t.clone()));
    let tid = conn.links["sid-mac"].transport_id;
    *t.ack_stamp.lock().unwrap() = Some(0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    assert!(conn.link_answers("sid-mac"), "premise: Up");
    t.acks_on.store(false, Ordering::Relaxed);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 10_000);
    assert_eq!(conn.link_liveness("sid-mac"), crate::link_manager::liveness::Liveness::Down);
    assert!(!conn.down_retires_link("sid-mac"), "an open transport is retired at Down");
    conn.redial_pid("sid-mac").await;
    assert!(conn.links.contains_key("sid-mac"), "the silent link with an open transport was retired");
    assert!(t.is_alive() && !t.is_dead(), "its transport was closed");
    t.alive.store(false, Ordering::Relaxed);
    assert!(conn.down_retires_link("sid-mac"), "an ended transport is kept at Down");
}

/// "Is the peer answering" and "has the transport ended" are read from the
/// link's verdict, never from a probe of the link's own: a link whose peer's
/// loop wedged is connected and would accept a control ping, yet it is not
/// answering, and a stalled transfer on it is not a stall to repair.
#[tokio::test]
async fn a_stall_asks_the_verdict_whether_the_peer_answers_not_a_probe() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FlapQuic::healthy();
    conn.links.insert("sid-mac".into(), direct_link("sid-mac", "mac", "macs-macbook-pro", t.clone()));
    let tid = conn.links["sid-mac"].transport_id;
    *t.ack_stamp.lock().unwrap() = Some(0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 0);
    assert!(conn.link_answers("sid-mac") && !conn.link_ended("sid-mac"), "an Up link answers");
    t.acks_on.store(false, Ordering::Relaxed);
    conn.heartbeat.observe("sid-mac", tid, t.as_ref(), true, 7_000);
    assert!(!conn.link_answers("sid-mac"), "a silent peer does not answer");
    assert!(!conn.link_ended("sid-mac"), "and its transport has not ended");
    t.alive.store(false, Ordering::Relaxed);
    assert!(conn.link_ended("sid-mac"), "a closed transport is an ended link");
    assert!(!conn.link_answers("sid-mac"));
}

/// A transport answers heartbeats only for a loop that stamps it. The daemon
/// must never run unstamped by accident: every pass of its receive loop goes
/// through `observe_heartbeats`, and that stamps every link's transport.
#[tokio::test]
async fn the_daemons_loop_pass_stamps_every_links_transport() {
    let (mut conn, _far, _rx) = test_conn().await;
    let (a, b) = (FlapQuic::healthy(), FlapQuic::healthy());
    conn.links.insert("sid-a".into(), direct_link("sid-a", "a", "a", a.clone()));
    conn.links.insert("sid-b".into(), direct_link("sid-b", "b", "b", b.clone()));
    conn.observe_heartbeats();
    assert_eq!((a.noted.load(Ordering::Relaxed), b.noted.load(Ordering::Relaxed)), (1, 1));
    // And the receive loop's pass does call it, before it answers anything.
    let src = tunlion_source_scan::source!("../recv/dispatch/recv_loop.rs");
    let pass = &src[src.find("pub(super) async fn pass(").expect("the loop's pass")..];
    assert!(pass.contains("self.conn.observe_heartbeats()"), "the loop's pass no longer stamps its transports");
    // And the overlay plane is told which links are Up on that same pass: it
    // keeps no liveness of its own.
    assert!(pass.contains("note_link_verdicts(self.conn.link_verdicts())"), "the loop no longer tells the overlay which links are Up");
}

/// Which link carries a device's overlay route is ONE decision
/// (`link_manager::route_link`), planned again on a verdict change: two Up
/// links to one device whose bindings are both recorded (one link's announce
/// was refused as a stale sequence; its binding still verified on its own
/// channel) carry the route on route_link's answer, whichever announce won;
/// that link goes Down and the route follows to the other one (mesh-matrix
/// fleet_mixed, step 10 restart a).
#[cfg(all(feature = "mesh", feature = "dispatch"))]
#[tokio::test]
async fn the_overlay_route_rides_route_links_answer_and_follows_it_down() {
    use crate::recv::l3_route::{plan, RouteState};
    let (mut conn, _far, _rx) = test_conn().await;
    let key = key_of("studio");
    let mut lan = direct_link("lan-1", "studio", "someone@studio", FakeQuic::flowing());
    lan.established_at = Some(Instant::now() - Duration::from_secs(5));
    let quic_t = FakeQuic::flowing();
    let mut quic = direct_link("q-1", "studio", "someone@studio", quic_t.clone());
    quic.established_at = Some(Instant::now() - Duration::from_secs(60));
    for l in [&mut lan, &mut quic] {
        l.announced_device_pub = Some(key);
    }
    conn.links.insert("lan-1".into(), lan);
    conn.links.insert("q-1".into(), quic);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    // lan-1's announce was the one accepted, and the route rode it; q-1's was
    // refused for its sequence, and only its binding was recorded.
    let bound: std::collections::HashMap<String, [u8; 32]> =
        [("lan-1".to_string(), key), ("q-1".to_string(), key)].into_iter().collect();
    let mut st = RouteState::default();
    let installed = |st: &mut RouteState, conn: &Conn| {
        let moves = plan(conn, &bound, st);
        let pids: Vec<String> = moves.iter().map(|m| m.pid.clone()).collect();
        for m in &moves {
            st.installed(m);
        }
        pids
    };

    assert_eq!(l3_route_link(&conn, &key, &|p| bound.get(p).copied()).as_deref(), Some("q-1"));
    assert_eq!(installed(&mut st, &conn), vec!["q-1".to_string()], "the route sits on route_link's answer");
    assert_eq!(st.routed(&key), Some("q-1"));
    assert!(installed(&mut st, &conn).is_empty(), "nothing changed: nothing moves");

    // That link goes Down: the verdict change routes the device again.
    quic_t.alive.store(false, Ordering::Relaxed);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert_eq!(l3_route_link(&conn, &key, &|p| bound.get(p).copied()).as_deref(), Some("lan-1"));
    let moved = plan(&conn, &bound, &mut st);
    assert_eq!(moved.iter().map(|m| (m.pid.as_str(), m.from.as_deref())).collect::<Vec<_>>(), vec![("lan-1", Some("q-1"))]);
    for m in &moved {
        st.installed(m);
    }
    assert_eq!(st.routed(&key), Some("lan-1"), "the route followed to the live link");

    // The link leaves altogether: still on the live one, nothing to move.
    conn.drop_link("q-1", DropReason::VerdictDown);
    assert!(installed(&mut st, &conn).is_empty());
    assert_eq!(st.routed(&key), Some("lan-1"));
}

/// A promotion whose attempt has lost its pending (nothing retired it) is
/// adopted. Whatever the store holds and whatever name the roster gives the
/// peer, the adoption is refused, the transport closed, and the serving link
/// keeps the trust it had: none.
async fn adopt_without_pending(fleet_rv: bool, devices: Vec<(String, String)>, claimed: &str) {
    let host = Arc::new(TestHost { fleet_rv, devices, ..TestHost::default() });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    conn.direct_ok = true;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-ceremony";
    conn.roster.insert(pid.into(), json!({ "id": pid, "name": claimed, "uid": "uid-ceremony" }));
    let webrtc: Arc<dyn Transport> = Rec::new("webrtc", &log);
    code_link(&mut conn, pid, webrtc.clone());
    let attempt = armed_promotion(&mut conn, pid, PromoteRole::Follow, soon());
    conn.direct_pending.remove(pid);
    conn.promote.entries.get_mut(pid).expect("the promotion").handed = true;
    let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
    let verdict = conn.adopt_direct(pid, quic.clone(), "direct-quic");
    let case = format!("fleet_rv={fleet_rv} claimed={claimed}");
    assert_eq!(verdict, DirectAdoption::Rejected, "{case}");
    await_path_close(&mut conn, pid, quic.as_ref()).await;
    let l = conn.link(pid).expect("the serving link");
    assert!(!l.trusted, "{case}: the link was made trusted");
    assert!(!l.direct, "{case}: the serving link was replaced");
    assert!(l.transport.as_ref().is_some_and(|t| Arc::ptr_eq(t, &webrtc)), "{case}");
    assert!(conn.promote.entries.contains_key(pid), "{case}: the promotion was consumed");
}

#[tokio::test]
async fn an_adoption_without_its_pending_is_refused_whatever_name_the_peer_claims() {
    // A paired label, with a fleet secret: was born trusted, OwnerDevice.
    adopt_without_pending(true, vec![("boxa".into(), "pair-secret-a".into())], "boxa").await;
    // An unknown name, with a fleet secret.
    adopt_without_pending(true, vec![("boxa".into(), "pair-secret-a".into())], "nobody").await;
    // No fleet secret at all: was born trusted, OwnerDevice, for any name.
    adopt_without_pending(false, vec![], "nobody").await;
}

/// Guard: `adopt_direct` decides trust from the pending that authenticated
/// the transport and the store, never from the roster, whose `name` the peer
/// chooses. The one roster read it keeps is the link's display info.
#[test]
fn adopt_direct_reads_no_roster_name() {
    let src = tunlion_source_scan::source!("direct.rs");
    let start = src.find("pub fn adopt_direct(").expect("adopt_direct");
    let rest = &src[start..];
    let end = ["\n    pub fn ", "\n    fn ", "\n    pub(super) fn ", "\n    pub(crate) fn "]
        .iter()
        .filter_map(|m| rest[1..].find(m))
        .min()
        .expect("the next fn")
        + 1;
    let body = &rest[..end];
    assert!(!body.contains(concat!("[\"na", "me\"]")), "adopt_direct reads a roster name");
    let reads: Vec<usize> = body.match_indices(".roster").map(|(i, _)| i).collect();
    assert_eq!(reads.len(), 1, "adopt_direct reads the roster more than once");
    let after = &body[reads[0]..];
    let info = after.find(".cloned()").is_some_and(|i| after[..i].contains(".get(pid)") && i < 80);
    assert!(info, "the one roster read is not the link's display info");
}

/// Guard: a held binding is told fleet or pairing in one place
/// (`is_fleet_binding`, by the binding's name), and an upgrade probe is handed
/// the whole binding, so it never names its dial from the secret alone. A
/// probe that looked the fleet rendezvous secret up among the pairings found
/// no record, armed nothing, and its prober came due on every pass (#892 gate
/// F4-F6).
#[test]
fn a_binding_is_told_fleet_by_one_function_and_probes_dial_the_whole_binding() {
    let fleet_name = concat!("FLEET_LINK", "_NAME");
    let mut compares = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        if rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for line in prod.lines() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if t.contains(&format!("== {fleet_name}")) || t.contains(&format!("{fleet_name} ==")) {
                compares.push(format!("{rel}: {t}"));
            }
        }
    }
    assert_eq!(
        compares,
        vec![format!("crates/filament-peerloop/src/conn/direct.rs: name == {fleet_name}")],
        "a binding is told fleet outside is_fleet_binding"
    );
    let src = tunlion_source_scan::source!("direct.rs");
    let start = src
        .find(concat!("async fn start_upgrade", "_probe(&mut self, pid: &str, binding: &(String, String))"))
        .expect("start_upgrade_probe takes the whole binding");
    let rest = &src[start..];
    let body = &rest[..rest.find("\n    }\n").expect("the end of start_upgrade_probe")];
    assert!(
        body.contains(concat!("self.dial_name_for", "_binding(binding)")),
        "start_upgrade_probe does not name its dial from the binding"
    );
    assert!(
        !body.contains(concat!("label_for", "_secret(")),
        "start_upgrade_probe names its dial from the secret alone"
    );
    // The answer to a probe tells a fleet binding by `is_fleet_binding` too,
    // never by the link carrying no binding at all.
    let start = src.find(concat!("pub async fn answer_upgrade", "_probe(")).expect("answer_upgrade_probe");
    let rest = &src[start..];
    let body = &rest[..rest.find("\n    }\n").expect("the end of answer_upgrade_probe")];
    assert!(body.contains(concat!("is_fleet", "_binding(")), "answer_upgrade_probe does not ask is_fleet_binding");
    assert!(
        !body.contains(concat!("expected_secret.is", "_none()")),
        "answer_upgrade_probe tells a fleet link by a missing binding"
    );
}

/// Guard: a probe is started in one place, `fire_upgrade_probe`, which sets
/// the prober's schedule from what `start_upgrade_probe` answered. Any other
/// production call could drop that answer and leave a due probe that armed
/// nothing to fire again on every pass.
#[test]
fn a_probe_is_started_only_where_its_answer_sets_the_schedule() {
    let call = concat!("start_upgrade", "_probe(");
    let mut sites = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        if rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        for line in tunlion_source_scan::production(&text).lines() {
            let t = line.trim();
            if t.starts_with("//") || t.contains(&format!("fn {call}")) {
                continue;
            }
            if t.contains(call) {
                sites.push(format!("{rel}: {t}"));
            }
        }
    }
    assert_eq!(
        sites,
        vec![format!("crates/filament-peerloop/src/conn/direct.rs: let arm = self.{call}pid, binding).await;")],
        "start_upgrade_probe is called outside fire_upgrade_probe"
    );
    let src = tunlion_source_scan::source!("direct.rs");
    let start = src.find(concat!("async fn fire_upgrade", "_probe(")).expect("fire_upgrade_probe");
    let rest = &src[start..];
    let body = &rest[..rest.find("\n    }\n").expect("the end of fire_upgrade_probe")];
    assert!(
        body.contains("!arm.running()") && body.contains(concat!("self.mark_probe", "_failed(pid)")),
        "fire_upgrade_probe does not back off a probe that armed nothing"
    );
}

/// An interface change is reported to the loop once, and an unchanged set is
/// not a change.
#[tokio::test]
async fn tick_upgrade_prober_reports_an_interface_change_once() {
    let (mut conn, _far, _rx) = flap_conn().await;
    conn.resil.iface_snapshot = vec!["192.0.2.0/24".into()];
    assert!(conn.tick_upgrade_prober().await, "a changed interface set reports");
    assert!(!conn.tick_upgrade_prober().await, "the same set reports nothing");
}

/// A link built on a binding no pairing holds (the fleet rendezvous secret)
/// is born with no owner-device standing: the empty ceiling, until a verified
/// fleet hello admits it as a sibling. Only a pairing's secret, which the
/// store holds, births an owner device, as the direct path already decides.
#[tokio::test]
async fn a_link_built_on_a_secret_no_pairing_holds_is_born_a_stranger() {
    use filament_cap::capability::PrincipalKind;
    let host = TestHost { devices: vec![("laptop".into(), "pair-secret".into())], fleet_rv: true, ..TestHost::default() };
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(host)).await;
    for (pid, binding, want) in [
        ("sid-rv", Some(("fleet: unverified".to_string(), "rv-secret".to_string())), PrincipalKind::Delegated { caps: Vec::new() }),
        ("sid-paired", Some(("laptop".to_string(), "pair-secret".to_string())), PrincipalKind::OwnerDevice),
    ] {
        conn.builds.current_intent.insert(pid.to_string(), 3);
        let peer = net::Peer::connect(pid.to_string(), conn.my_uid.clone(), true, Vec::new(), false, conn.sio.clone(), conn.tx.clone(), 3)
            .await
            .expect("local candidate");
        let source = peer.source();
        conn.install_built(
            BuiltPeer {
                peer_id: pid.to_string(),
                generation: 3,
                source,
                peer,
                info: json!({ "id": pid, "name": "peer" }),
                name: "peer".to_string(),
                uid: None,
                carried_secret: binding.clone(),
                active_on_apply: false,
                replace: Replace::NeverLive,
                caller: std::panic::Location::caller(),
                prior_generation: None,
            },
            std::collections::VecDeque::new(),
            std::collections::VecDeque::new(),
            binding,
            false,
        );
        assert_eq!(conn.links[pid].principal_kind, want, "{pid}: the principal a built link is born with");
    }
}

/// A warm send already riding a live WebRTC link is moved onto the direct
/// path at a frame boundary when cold adoption replaces that link; the old
/// path stays readable until the handoff completes.
#[tokio::test]
async fn adopting_direct_over_a_serving_webrtc_link_hands_off_a_warm_send() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-cold-handoff";
    let old: Arc<dyn Transport> = Rec::new("webrtc", &log);
    conn.links
        .insert(pid.into(), relay_link(pid, "peer", "peer", old.clone()));
    let gate = crate::l2::warm_send::gate_for(pid, old.clone());
    let quic: Arc<dyn Transport> = Rec::new("quic", &log);
    let attempt = quic.attempt_id().unwrap();
    let mut pending = direct_pending_with(attempt, ("peer", "fleet-rv"));
    pending.fleet = true;
    pending.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.into(), pending);
    assert!(matches!(
        conn.adopt_direct(pid, quic.clone(), "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    let old_source = old.source_id().unwrap();
    assert!(
        conn.draining_for(pid, old_source),
        "the replaced path stopped draining before the handoff"
    );
    let mut promoted = false;
    for _ in 0..1000 {
        if rec_log(&log).iter().any(|l| l == "webrtc:path-promote") {
            promoted = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        promoted,
        "adoption did not ask the send to move: {:?}",
        rec_log(&log)
    );
    assert!(
        crate::l2::warm_send::answer_handoff(pid, Some(quic.clone())),
        "no warm send was waiting for the move to land"
    );
    let mut moved = false;
    for _ in 0..1000 {
        if gate.serves_on(&quic) {
            moved = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(moved, "the warm send stayed on the replaced path");
}

/// A warm exec placed on a WebRTC link, whose open is still waiting for its
/// answer when a direct path is adopted in place on the same link, keeps the
/// replaced path draining and is asked to move, as a warm send is.
///
/// Capability CI run 51888710561 (smoke, ubuntu, attempt 1),
/// `warm_exec_rides_the_daemon_link_over_the_control_channel`: "warm-exec:
/// ... placed on pid=C2gOL... route=webrtc gen=1", then in the same second the
/// direct path was adopted on that pid with "WARM-HANDOFF ...: 0 session(s) on
/// the link". Nothing rode the WebRTC path, so it was released at once: the
/// acceptor's answer, sent back over it, was dropped as a stale source, the
/// path closed two seconds later ("[pc-state] C2gOL... -> closed") and the exec
/// failed "the warm link died before the peer answered".
#[tokio::test]
async fn a_warm_exec_on_a_path_replaced_in_place_keeps_it_draining_and_moves() {
    use crate::control::{Req, ReqKind};
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-exec-handoff";
    let old: Arc<dyn Transport> = Rec::new("webrtc", &log);
    let mut link = relay_link(pid, "test-b", "test-b", old.clone());
    link.established_at = Some(Instant::now() - Duration::from_secs(140));
    conn.links.insert(pid.into(), link);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    conn.note_peer_caps(pid, &json!({ "type": "caps", "shell": true, "daemon": true }));
    assert_eq!(
        warm_link_for(&conn, "test-b").map(|(p, _)| p).as_deref(),
        Some(pid),
        "premise: the WebRTC link is the warm path"
    );

    let dir = std::env::temp_dir().join(format!("hxr-{}-{}", std::process::id(), pid));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("c.sock");
    let mut listener = tunlion_client::ControlListener::bind(&sock_path, tunlion_client::Access::Owner).unwrap();
    let _client = tunlion_client::ControlStream::connect(&sock_path).await.unwrap();
    let sock = listener.accept().await.unwrap();
    let req = Req {
        kind: ReqKind::Exec { peer: "test-b".into(), argv: vec!["true".into()], cwd: None, env: vec![], tty: false, ask: None, account: None, hold_until: None },
        sock,
    };
    let (tx, _evrx) = tokio::sync::mpsc::unbounded_channel();
    let mut muxes = crate::l2::MuxMap::default();
    crate::l2::warm_exec::handle_warm_exec(&conn, &mut muxes, &tx, req).await;
    let mut opened = false;
    for _ in 0..1000 {
        if rec_log(&log).iter().any(|l| l == "webrtc:exec-open") {
            opened = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(opened, "premise: the exec-open went out on the WebRTC path: {:?}", rec_log(&log));

    // The direct path is adopted in place while the open waits for its answer.
    let quic: Arc<dyn Transport> = Rec::new("quic", &log);
    let attempt = quic.attempt_id().unwrap();
    let mut pending = direct_pending_with(attempt, ("test-b", "fleet-rv"));
    pending.fleet = true;
    pending.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.into(), pending);
    assert!(matches!(
        conn.adopt_direct(pid, quic.clone(), "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    let old_source = old.source_id().unwrap();
    let mut promoted = false;
    for _ in 0..1000 {
        if rec_log(&log).iter().any(|l| l == "webrtc:path-promote") {
            promoted = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        conn.draining_for(pid, old_source),
        "the replaced path was released under an exec waiting for its answer"
    );
    assert!(promoted, "adoption did not ask the exec to move: {:?}", rec_log(&log));
    assert!(
        crate::l2::warm_send::answer_handoff(pid, Some(quic.clone())),
        "no exec was waiting for the move to land"
    );
    let mut moved = false;
    for _ in 0..1000 {
        if crate::l2::warm_send::rides(pid, &quic) && !crate::l2::warm_send::rides(pid, &old) {
            moved = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(moved, "the exec stayed on the replaced path");
    std::fs::remove_dir_all(&dir).ok();
}

/// A one-sided adoption: this end moved onto the direct path with nothing of
/// its own riding the WebRTC path, while the peer, which has not moved yet,
/// is still placing work on it. Its `exec-open` arriving on the old path is
/// admitted, and its `path-promote` is answered `path-promoted`, until the
/// peer says it is done with that path.
///
/// Capability CI run 51944262866: the acceptor logged "WARM-HANDOFF ...: 0
/// session(s) on the link", released the WebRTC path at once, and dropped the
/// initiator's `exec-open` (and later its `path-promote`) at the source gate;
/// the path closed two seconds later and the exec died "before the peer
/// answered".
#[tokio::test]
async fn after_a_one_sided_adoption_the_peers_open_on_the_old_path_is_admitted() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-one-sided";
    let old: Arc<dyn Transport> = Rec::new("webrtc", &log);
    let mut proven = relay_link(pid, "peer", "peer", old.clone());
    proven.identity_device_pub = Some([0x4b; 32]);
    proven.identity_binding = BindingStrength::Proven;
    conn.links.insert(pid.into(), proven);
    let quic: Arc<dyn Transport> = Rec::new("quic", &log);
    let attempt = quic.attempt_id().unwrap();
    let mut pending = direct_pending_with(attempt, ("peer", "fleet-rv"));
    pending.fleet = true;
    pending.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.into(), pending);
    assert!(matches!(
        conn.adopt_direct(pid, quic.clone(), "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    // The new path proves identity again from nothing; an open the peer
    // placed on the old path in that window is held for the proof of the key
    // the old path had proven, not refused "does not know yours".
    let generation = conn.links[pid].generation;
    assert_eq!(conn.links[pid].claimed_key(), None, "premise: the adoption starts identity over");
    assert_eq!(conn.reproving_key(pid, generation), Some([0x4b; 32]), "the proven key was not kept for the re-proof");
    assert_eq!(conn.reproving_key(pid, generation + 1), None, "a later generation must not inherit it");
    let old_source = old.source_id().unwrap();
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
    assert!(
        rec_log(&log).iter().any(|l| l == "webrtc:path-done"),
        "nothing of ours rides the old path: this end says so at once: {:?}",
        rec_log(&log)
    );
    let open = json!({ "type": "exec-open", "sid": 0x8000_0007u32, "err_sid": 0x8000_0008u32, "argv": ["true"] });
    let staged = conn.stage_event(Ev::Sourced {
        pid: pid.to_string(),
        source: old_source,
        inner: Box::new(Ev::Control(pid.to_string(), open)),
    });
    assert!(
        staged.is_some(),
        "the peer's exec-open on the path it has not finished with was dropped at the source gate"
    );
    conn.on_upgrade_path_promote(pid).await;
    assert!(
        rec_log(&log).iter().any(|l| l == "quic:path-promoted"),
        "the peer's move was declined: {:?}",
        rec_log(&log)
    );
    // The peer's word is what lets the drain end (the release itself is timed
    // in the sim tests: a_replaced_path_nothing_rides_is_released_at_once).
    conn.note_peer_path_done(pid, old_source);
    assert!(
        conn.resil.draining.get(&old_source).is_some_and(|d| d.peer_done.load(Ordering::Relaxed)),
        "the peer's path-done was not recorded on the drain"
    );
}

/// A peer's path-promote that arrives while this end is still adopting the
/// direct path is answered when the adoption lands, not declined early.
#[tokio::test]
async fn a_path_promote_before_cold_direct_adoption_is_answered_when_it_lands() {
    let (mut conn, _far, _rx) = test_conn().await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-cold-handoff-early";
    let old: Arc<dyn Transport> = Rec::new("webrtc", &log);
    conn.links
        .insert(pid.into(), relay_link(pid, "peer", "peer", old.clone()));
    let quic: Arc<dyn Transport> = Rec::new("quic", &log);
    let attempt = quic.attempt_id().unwrap();
    let mut pending = direct_pending_with(attempt, ("peer", "fleet-rv"));
    pending.fleet = true;
    pending.auth = DirectAuth::fleet(1);
    conn.direct_pending.insert(pid.into(), pending);
    assert!(
        conn.on_promote_control(pid, &handoff::message(handoff::PATH_PROMOTE))
            .await
    );
    assert!(
        rec_log(&log).is_empty(),
        "answered before the direct path was adopted: {:?}",
        rec_log(&log)
    );
    assert!(matches!(
        conn.adopt_direct(pid, quic.clone(), "direct-quic"),
        DirectAdoption::Adopted { .. }
    ));
    let mut answered = false;
    for _ in 0..1000 {
        if rec_log(&log).iter().any(|l| l == "quic:path-promoted") {
            answered = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        answered,
        "the waiting send was not told the move landed: {:?}",
        rec_log(&log)
    );
}

/// A dropped link whose transport already ended owes its peer no close: it is
/// closed and released at once. Held for DROP_CLOSE_GRACE, a direct link's
/// transport kept its endpoint and UDP socket open two seconds past the
/// link's end (idle-cpu gate I3).
#[tokio::test]
async fn a_dropped_link_on_an_ended_transport_is_released_at_once() {
    let t = FakeQuic::dead();
    close_dropped_link(direct_link("sid-1", "x", "x", t.clone()));
    tokio::task::yield_now().await;
    assert_eq!(Arc::strong_count(&t), 1, "the close grace still holds a transport that ended");
    assert_eq!(t.closes.load(Ordering::Relaxed), 1, "the ended transport was not closed");
}

/// A dropped link on a live transport still gets the grace: its last frame is
/// delivered before the close.
#[tokio::test]
async fn a_dropped_link_on_a_live_transport_keeps_the_close_grace() {
    let t = FakeQuic::live();
    close_dropped_link(direct_link("sid-1", "x", "x", t.clone()));
    tokio::task::yield_now().await;
    assert_eq!(t.closes.load(Ordering::Relaxed), 0, "closed before the grace");
    assert!(Arc::strong_count(&t) > 1, "the grace does not hold the live transport");
}

/// A sid that left signaling cannot be reached again (its signals are
/// refused): a direct attempt still in flight toward it ends at its
/// departure, without the WebRTC fallback that would only build toward a sid
/// that left (a peer connection and an upgrade prober per departed sid).
#[tokio::test]
async fn a_departed_sids_direct_attempt_ends_without_a_fallback() {
    let (mut conn, _s, _rx) = test_conn().await;
    expired_direct_pending(&mut conn, "sid-gone", Instant::now());
    conn.on_known_peer_left(&json!({ "id": "sid-gone", "channel": CH }));
    assert!(!conn.direct_pending.contains_key("sid-gone"), "the attempt outlived its sid's departure");
    assert!(conn.expired_direct().is_empty(), "a fallback toward a sid that left");
}

/// A link whose transport ended, to a sid that already left, is retired and
/// not redialled: the departure is recorded on the link before its verdict
/// edge, and a dial toward that sid could only fall back to a build toward it.
#[tokio::test]
async fn an_ended_link_to_a_departed_sid_is_retired_without_a_redial() {
    let (mut conn, _s, _rx) = test_conn().await;
    let t: Arc<dyn Transport> = FakeQuic::dead();
    let mut link = direct_link("sid-left", "x", "user@x", t);
    link.expected_secret = Some((crate::limits::FLEET_LINK_NAME.to_string(), "rv".to_string()));
    conn.direct_ok = true;
    conn.links.insert("sid-left".into(), link);
    conn.on_known_peer_left(&json!({ "id": "sid-left", "channel": CH }));
    conn.observe_heartbeats();
    conn.redial_pid("sid-left").await;
    assert!(!conn.links.contains_key("sid-left"), "the ended link was not retired");
    assert!(!conn.direct_pending.contains_key("sid-left"), "a sid that left was redialled");
}

/// A direct adoption that replaced a live path hands the old path's sessions
/// to the new link and then waits for the old path to go quiet (up to
/// `RELEASE_BOUND`, 30 s). The new link's transport belongs to the link; the
/// waiter held it to its end, so a new link that ended in the meantime kept
/// its endpoint and UDP socket for up to 30 s (idle-cpu I3: freed 30.05 s
/// after the link ended, bound 3.04 s).
#[tokio::test]
async fn retiring_a_replaced_path_does_not_hold_the_new_link() {
    let (mut conn, _s, _rx) = test_conn().await;
    let next = FakeQuic::live();
    let old = FakeQuic::flowing();
    let retiring = super::stall::RetiringLink {
        transport: Some(old.clone()),
        peer: None,
        direct: false,
        direct_route: "webrtc".into(),
        transport_id: crate::conn::next_transport_id(),
        generation: 1,
        source: net::SourceId::next(),
        attempt: None,
        identity_binding: BindingStrength::None,
        identity_state: IdentityState::Pending,
    };
    conn.retire_replaced_path("sid-1", retiring, next.clone());
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(Arc::strong_count(&next), 1, "the retiring path's waiter still holds the new link's transport");
    assert!(Arc::strong_count(&old) > 1, "the old path was released before it went quiet");
}

#[cfg(feature = "sim")]
fn retiring_link(t: Arc<dyn Transport>) -> super::stall::RetiringLink {
    super::stall::RetiringLink {
        transport: Some(t),
        peer: None,
        direct: false,
        direct_route: "webrtc".into(),
        transport_id: crate::conn::next_transport_id(),
        generation: 1,
        source: net::SourceId::next(),
        attempt: None,
        identity_binding: BindingStrength::None,
        identity_state: IdentityState::Pending,
    }
}

/// Let the waiter's tasks run up to `secs` of paused time.
#[cfg(feature = "sim")]
async fn run_for(secs: u64) {
    for _ in 0..secs * 10 {
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }
}

/// The I3 socket budget, restated for the drain rule: a replaced path that
/// nothing rides on either end is released at once, that is as soon as the
/// peer's `path-done` (its side of the same decision) is in, not held to
/// RELEASE_BOUND. Its heartbeats and keepalives are no session: read as
/// traffic in general they kept its idle time near zero, so a quiet test on
/// traffic never read it idle and every replaced path was held for 30 s,
/// with its peer connection and sockets. This end says it is done at once.
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_replaced_path_nothing_rides_is_released_at_once() {
    let (mut conn, _s, _rx) = test_conn().await;
    let old = FakeQuic::flowing();
    let link = retiring_link(old.clone());
    let source = link.source;
    conn.retire_replaced_path("sid-q", link, FakeQuic::live());
    run_for(1).await;
    conn.note_peer_path_done("sid-q", source);
    conn.note_path_done_acked("sid-q", source);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 1, "a path neither end rides was held past its close grace");
}

/// The peer's `path-done` comes once per lane of its path, each behind that
/// lane's data: the path counts as done only when every copy is in. On the
/// first copy alone the relay was released while a file's last megabytes
/// were still on its bulk lane (relay-quic-gates U1, run 52099897750).
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_path_done_counts_only_when_every_lanes_copy_is_in() {
    let (mut conn, _s, _rx) = test_conn().await;
    let old = FakeQuic::flowing();
    let link = retiring_link(old.clone());
    let source = link.source;
    conn.retire_replaced_path("sid-l", link, FakeQuic::live());
    conn.note_peer_path_done_on("sid-l", source, "interactive", 3);
    conn.note_peer_path_done_on("sid-l", source, "interactive", 3);
    conn.note_peer_path_done_on("sid-l", source, "background", 3);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 0, "released before the bulk lane's copy came");
    conn.note_peer_path_done_on("sid-l", source, "bulk", 3);
    conn.note_path_done_acked("sid-l", source);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 1, "not released once every lane's copy came");
}

/// The peer's own `path-done` is not enough: this end closes the path only
/// once the peer has also read this end's `path-done`, that is everything
/// this end sent on the path before it. On the peer's word alone the relay
/// was closed with this end's last file frames still queued on it
/// (relay-quic-gates U1: "TRUNCATED (1.9 GiB/1.9 GiB)", send rc=6).
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_replaced_path_is_held_until_the_peer_has_read_our_done() {
    let (mut conn, _s, _rx) = test_conn().await;
    let old = FakeQuic::flowing();
    let link = retiring_link(old.clone());
    let source = link.source;
    conn.retire_replaced_path("sid-k", link, FakeQuic::live());
    conn.note_peer_path_done("sid-k", source);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 0, "closed before the peer read this end's done");
    conn.note_path_done_acked("sid-k", source);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 1, "held once the peer read this end's done");
}

/// Without the peer's word the replaced path is held, since the peer may
/// still be sending on it (an open it placed before it saw the new path),
/// but only to the stated bound, never for good.
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_replaced_path_the_peer_has_not_finished_is_held_to_the_bound() {
    let (mut conn, _s, _rx) = test_conn().await;
    let old = FakeQuic::flowing();
    conn.retire_replaced_path("sid-b", retiring_link(old.clone()), FakeQuic::live());
    run_for(10).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 0, "closed while the peer may still be sending on it");
    run_for(25).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 1, "held past RELEASE_BOUND");
}

/// The peer's `path-done` that came before this end replaced the path (the
/// peer moved first) is not lost: the drain starts with it.
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_path_done_that_came_first_is_kept_for_the_drain() {
    let (mut conn, _s, _rx) = test_conn().await;
    let old = FakeQuic::flowing();
    let link = retiring_link(old.clone());
    let source = link.source;
    conn.note_peer_path_done("sid-e", source);
    conn.retire_replaced_path("sid-e", link, FakeQuic::live());
    conn.note_path_done_acked("sid-e", source);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 1, "the peer's early word was lost");
}

/// A session that stayed on the replaced path keeps it: the path is
/// released only once that session no longer rides it (and the peer is done).
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_replaced_path_a_session_still_rides_is_kept() {
    let (mut conn, _s, _rx) = test_conn().await;
    let old = FakeQuic::flowing();
    let session = crate::l2::warm_send::gate_for("sid-r", old.clone());
    let link = retiring_link(old.clone());
    let source = link.source;
    conn.retire_replaced_path("sid-r", link, FakeQuic::live());
    conn.note_peer_path_done("sid-r", source);
    conn.note_path_done_acked("sid-r", source);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 0, "released under a session that still rides it");
    drop(session);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 1, "not released once the session ended");
}

/// A live stream on the mux of the replaced path (a forward, a pty, an exec:
/// anything registered there) keeps the path until it ends, though nothing
/// gated rides it.
#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_replaced_path_a_live_mux_stream_rides_is_kept() {
    let (mut conn, _s, _rx) = test_conn().await;
    let old = FakeQuic::flowing();
    let old_dyn: Arc<dyn Transport> = old.clone();
    let mux = crate::l2::Mux::new(old_dyn, Arc::new(crate::host::NoHost));
    let sid = mux.alloc_sid();
    let _rx = mux.register_stream(sid).await.expect("registered");
    let link = retiring_link(old.clone());
    let source = link.source;
    conn.retire_replaced_path("sid-m", link, FakeQuic::live());
    conn.note_peer_path_done("sid-m", source);
    conn.note_path_done_acked("sid-m", source);
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 0, "released under a live forward/pty/exec stream");
    mux.drop_stream(sid).await;
    run_for(5).await;
    assert_eq!(old.closes.load(Ordering::Relaxed), 1, "not released once the stream ended");
}

/// A relay-committed peer's sid leaves while its redial is on the way: the
/// redial builds nothing. Its link was gone when the leave came, so nothing
/// marked the departure, and the rebuild from a bare `{id, name}` built a
/// WebRTC link toward a sid that could never answer; the link held its peer
/// connection for the life of the daemon (I3 on build-1, run 12). A build is
/// made only from a roster entry (`roster_info_to_build`).
#[tokio::test]
async fn a_relay_committed_redial_builds_nothing_for_a_sid_that_left() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("peer".into(), "pair-secret".into())],
        ..TestHost::default()
    })).await;
    conn.direct_ok = true;
    let pid = "sid-left-before-redial";
    conn.roster.insert(pid.to_string(), json!({ "id": pid, "name": "user@x", "uid": "uid-x", "channel": "ch-x" }));
    conn.resil.relay_committed.insert(pid.into());
    assert!(conn.on_known_peer_left(&json!({ "id": pid, "channel": "ch-x" })), "premise: the entry went");
    conn.start_direct(pid, "pair-secret").await;
    assert!(!conn.links.contains_key(pid), "a link was built toward a sid that left");
    assert!(!conn.builds.builds.contains_key(pid), "a build is in flight toward a sid that left");
}

/// A stuck link whose rebuild is declined (a relay-committed peer's link
/// exists, so `prepare_build` refuses) ends its ladder: the rung either
/// rebuilds or ends, never neither. The declined rung used to leave the
/// link with its watchdog spent and no retry scheduled, so a link that never
/// proved its peer held its peer connection until shutdown.
#[tokio::test(flavor = "current_thread")]
async fn a_declined_rebuild_ends_the_stuck_ladder() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-stuck-committed";
    let g = answering_link(&mut conn, pid).await;
    conn.stage_signal(&sdp_from(pid));
    conn.on_stuck(pid, g, "stuck while connecting").await.unwrap();
    assert!(conn.builds.stuck_retry.contains_key(pid), "premise: a retry is scheduled");
    conn.resil.relay_committed.insert(pid.into());
    conn.on_retry_due(pid, g).await.unwrap();
    assert!(!conn.builds.builds.contains_key(pid), "premise: the rebuild was declined");
    assert!(!conn.links.contains_key(pid), "the stuck link outlived its declined rebuild");
    assert!(!conn.builds.stuck_retry.contains_key(pid), "the ladder is still scheduled");
}

/// fleet_mixed step 13: a device on a new build exec'd to one of the owner's
/// devices still on the old build and was told "offline". The old device
/// refused the link with a version reason, before any proof, so the refusal
/// was held unattributed and no verb could read it as that device's answer.
/// Who a refusal belongs to is one decision: a proved key; else the pairing
/// record this end dialed; else, on the owner's fleet channel, only the name
/// the peer claims there; else nothing.
#[tokio::test]
async fn a_refusal_before_proof_belongs_to_the_record_dialed_or_the_name_claimed() {
    let host = TestHost { devices: vec![("laptop".into(), "pair-secret".into())], fleet_rv: true, ..Default::default() };
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(host)).await;
    let pair = ("laptop".to_string(), "pair-secret".to_string());
    assert_eq!(conn.refusal_owner("sid-p", Some(&pair)), crate::conn::RefusalOwner::Dialed(key_of("laptop")));
    let fleet = (crate::limits::FLEET_LINK_NAME.to_string(), "fleet-rv".to_string());
    assert_eq!(conn.refusal_owner("sid-f", Some(&fleet)), crate::conn::RefusalOwner::Unknown, "no presence: nothing claimed");
    conn.roster.insert("sid-f".into(), json!({ "id": "sid-f", "name": "dev-c", "uid": "cli-r-0c0c0c0c-1" }));
    assert_eq!(conn.refusal_owner("sid-f", Some(&fleet)), crate::conn::RefusalOwner::Claimed("dev-c".into()));
    // A secret that is no record's names nobody, unless the peer is known on
    // the fleet channel, where it is a claim like any fleet-shaped link's.
    let stray = ("x".to_string(), "no-such-secret".to_string());
    assert_eq!(conn.refusal_owner("sid-s", Some(&stray)), crate::conn::RefusalOwner::Unknown);
    conn.roster.insert("sid-s".into(), json!({ "id": "sid-s", "name": "alpha" }));
    assert_eq!(conn.refusal_owner("sid-s", None), crate::conn::RefusalOwner::Claimed("alpha".into()));
    // A device in no fleet holds no claims.
    let (mut lone, _far2, _rx2) = test_conn_with_host(Arc::new(TestHost::default())).await;
    lone.roster.insert("sid-f".into(), json!({ "id": "sid-f", "name": "dev-c" }));
    assert_eq!(lone.refusal_owner("sid-f", Some(&fleet)), crate::conn::RefusalOwner::Unknown);

    let why = "the other device runs version 1 of the link key exchange, this one runs 2; update both devices";
    let dialed = crate::conn::HeldRefusal::on(None, None, why.into(), 5, None).owned_by(crate::conn::RefusalOwner::Dialed(key_of("laptop")));
    assert_eq!((dialed.key.as_deref(), dialed.dialed), (Some(hex::encode(key_of("laptop")).as_str()), true));
    let claimed = crate::conn::HeldRefusal::on(None, Some("cli-r-0c0c0c0c-1"), why.into(), 5, None)
        .owned_by(crate::conn::RefusalOwner::Claimed("dev-c".into()));
    assert_eq!((claimed.key.as_deref(), claimed.claimed.as_deref()), (None, Some("dev-c")));
    let listed = crate::daemon_ctl::refused_json(
        &[("cli-r-0c0c0c0c-1 (unverified)".to_string(), claimed.clone()), ("laptop".to_string(), dialed)].into_iter().collect(),
        &[],
    );
    assert_eq!(listed[0]["by"], "claimed");
    assert_eq!(listed[0]["claimed"], "dev-c");
    assert_eq!(listed[1]["by"], "dialed");
    // The device that claimed the name links proven under it, from another
    // install too: the claim is answered, the refusal is gone.
    let proven = crate::conn::ProvenPeer { name: "dev-c".into(), key: Some("ab".repeat(32)), install: Some("99999999".into()), generation: None };
    assert!(!crate::conn::refusal_is_current("cli-r-0c0c0c0c-1 (unverified)", &claimed, std::slice::from_ref(&proven)));
    let other = crate::conn::ProvenPeer { name: "dev-b".into(), key: Some("cd".repeat(32)), install: None, generation: None };
    assert!(crate::conn::refusal_is_current("cli-r-0c0c0c0c-1 (unverified)", &claimed, std::slice::from_ref(&other)));
}

/// A peer that cuts this device sends its refusal on the link and closes that
/// link only once the refusal is acknowledged, so the refusal is held while
/// the link that carried it is still up and proven. A loop pass in that gap
/// (the cut notice the same frame carried, applied on the store lane, wakes
/// it) ran the supersede sweep, which read that very link as the peer linking
/// again and dropped the refusal: the forward that rode the link then saw only
/// "no answer" and kept running (l2-revoke gate C). The link a refusal came
/// on never answers it; a link built after it does.
#[tokio::test]
async fn a_refusal_is_not_superseded_by_the_link_that_carried_it() {
    let (mut conn, _far, _rx) = test_conn().await;
    let t = FlapQuic::healthy();
    conn.links.insert("sid-alpha".into(), direct_link("sid-alpha", "alpha", "alpha", t.clone()));
    let tid = conn.links["sid-alpha"].transport_id;
    *t.ack_stamp.lock().unwrap() = Some(0);
    conn.heartbeat.observe("sid-alpha", tid, t.as_ref(), true, 0);
    conn.heartbeat.observe("sid-alpha", tid, t.as_ref(), true, 0);
    assert!(conn.link_answers("sid-alpha"), "premise: the link that carries the refusal is up");
    assert_eq!(crate::daemon_ctl::proven_peers(&conn).len(), 1, "premise: and proven");

    // What `on_link_revoked` holds for the link-revoked frame.
    let link = conn.link("sid-alpha");
    let name = crate::conn::refused_name(link.unwrap(), "sid-alpha");
    let held = crate::conn::HeldRefusal::on(link, None, "device revoked".into(), 10, Some(crate::refusal::Code::CertRevoked))
        .owned_by(conn.refusal_owner("sid-alpha", None));
    conn.hold_refusal(name, held);

    // A loop pass before the peer's close lands.
    conn.drop_superseded_refusals();
    let listed = conn.refused_json();
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "the link that carried the refusal dropped it: {listed}");
    assert_eq!(listed[0]["name"], "alpha");
    assert_eq!(listed[0]["code"], "cert-revoked");

    // The peer closes the link: the refusal is what this device holds of it.
    conn.links.remove("sid-alpha");
    conn.drop_superseded_refusals();
    assert_eq!(conn.refused_json()[0]["code"], "cert-revoked", "held once the link is gone");

    // The peer takes the device back: a link built after the refusal, under
    // its name, supersedes it as before.
    let t2 = FlapQuic::healthy();
    let mut again = direct_link("sid-alpha", "alpha", "alpha", t2.clone());
    again.generation = 9;
    conn.links.insert("sid-alpha".into(), again);
    let tid2 = conn.links["sid-alpha"].transport_id;
    *t2.ack_stamp.lock().unwrap() = Some(0);
    conn.heartbeat.observe("sid-alpha", tid2, t2.as_ref(), true, 0);
    conn.heartbeat.observe("sid-alpha", tid2, t2.as_ref(), true, 0);
    assert!(conn.link_answers("sid-alpha"), "premise: the new link is up");
    conn.drop_superseded_refusals();
    assert_eq!(conn.refused_json().as_array().map(Vec::len), Some(0), "a link built after the refusal supersedes it");
}

/// A WebRTC offer arriving on a direct link that holds no WebRTC peer is the
/// peer's relay rescue only when the peer marks it relay-only: the peer's
/// ordinary establishment offer (its WebRTC build that lost the race to the
/// direct connection, delivered after this end adopted the direct one) builds
/// nothing beside the direct link. Read as a rescue, it built an answering
/// relay for a peer connection the peer had already freed; that relay
/// replaced the healthy direct link once it went idle, and the device read
/// offline until a fresh link came up (mesh-matrix fleet_mixed step 18,
/// userspace lane).
#[tokio::test(flavor = "current_thread")]
async fn only_a_relay_only_offer_builds_a_rescue_beside_the_direct_link() {
    for relay_only in [false, true] {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-offer-beside-direct";
        conn.links.insert(pid.into(), direct_link(pid, "peer", "peer", FakeQuic::flowing()));
        conn.observe_heartbeats();
        conn.observe_heartbeats();
        let mut offer = json!({ "type": "description", "pc": 2, "description": { "type": "offer", "sdp": "" } });
        if relay_only {
            offer["relay_only"] = json!(true);
        }
        test_inline::set(false);
        let _ = conn.ensure_responder(pid, &offer).await;
        test_inline::set(true);
        assert_eq!(
            conn.resil.relay_committed.contains(pid),
            relay_only,
            "relay_only={relay_only}: committed to a relay the peer did not ask for, or ignored one it did"
        );
        assert_eq!(
            conn.builds.builds.contains_key(pid) || conn.builds.build_deferred.contains_key(pid),
            relay_only,
            "relay_only={relay_only}: an answering relay build beside the direct link"
        );
        assert!(conn.links[pid].direct, "the direct link stays");
    }
}

/// The overlay route rides a link's transport, identified by its
/// `transport_id`. A direct connection adopted in place on a link whose WebRTC
/// transport already carried the route is a new transport, so the route
/// moves onto it. It kept the WebRTC transport's id, so the route stayed on
/// the transport the adoption replaced, which then closed: the device was
/// unreachable over the overlay while its link was Up. Which happened first
/// (the WebRTC link carrying the route, or the direct adoption) decided it
/// (mesh-matrix fleet_mixed step 11, upgrade b, user lane).
#[cfg(all(feature = "mesh", feature = "dispatch"))]
#[tokio::test]
async fn a_direct_adopted_in_place_carries_the_overlay_route() {
    use crate::recv::l3_route::{plan, RouteState};
    let host = Arc::new(TestHost { devices: vec![("peer".into(), "pair-secret".into())], ..TestHost::default() });
    let (mut conn, _far, _rx) = test_conn_with_host(host).await;
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pid = "sid-route-adopt";
    let key = key_of("peer");
    let webrtc: Arc<dyn Transport> = Rec::new("webrtc", &log);
    let mut link = relay_link(pid, "peer", "peer", webrtc.clone());
    link.announced_device_pub = Some(key);
    conn.links.insert(pid.into(), link);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let bound: std::collections::HashMap<String, [u8; 32]> = [(pid.to_string(), key)].into_iter().collect();
    let mut st = RouteState::default();
    let moves = plan(&conn, &bound, &mut st);
    assert_eq!(moves.len(), 1, "premise: the WebRTC link carries the route");
    assert!(Arc::ptr_eq(&moves[0].t, &webrtc));
    st.installed(&moves[0]);
    let before = conn.links[pid].transport_id;

    // The direct connection wins after that and is adopted onto the same pid.
    let attempt = net::AttemptId::next();
    conn.direct_pending.insert(pid.into(), direct_pending_with(attempt, ("peer", "pair-secret")));
    let quic: Arc<dyn Transport> = Rec::with_attempt("quic", &log, attempt);
    assert!(matches!(conn.adopt_direct(pid, quic.clone(), "direct-quic"), DirectAdoption::Adopted { .. }));
    conn.links.get_mut(pid).unwrap().announced_device_pub = Some(key);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let moves = plan(&conn, &bound, &mut st);
    assert!(
        moves.iter().any(|m| m.pid == pid && Arc::ptr_eq(&m.t, &quic)),
        "the route stayed on the transport the adoption replaced"
    );
    assert_ne!(conn.links[pid].transport_id, before, "a transport adopted in place kept the id of the one it replaced");
}

/// Guard: a link takes a new transport through ONE decision,
/// `Link::carry_transport` (a different transport, a new `transport_id`); the
/// in-place direct adoption, ChannelReady and `mark_ready` all go through it.
/// And the relay rescue beside a direct link is built on ONE decision,
/// `offer_rescues_direct_link`.
#[test]
fn a_new_transport_and_a_rescue_offer_each_have_one_decision() {
    let conn_src = tunlion_source_scan::source!("../conn.rs");
    assert_eq!(
        conn_src.matches("transport_id = next_transport_id()").count(),
        1,
        "a transport id is renewed outside Link::carry_transport"
    );
    assert!(conn_src.contains("if offer_rescues_direct_link(&data, is_offer"), "the beside-direct relay is built on another decision");
    for (file, src) in [
        ("conn/direct.rs", tunlion_source_scan::source!("direct.rs")),
        ("recv/dispatch/handlers/channel_ready.rs", tunlion_source_scan::source!("../recv/dispatch/handlers/channel_ready.rs")),
    ] {
        assert!(!src.contains("transport_id = "), "{file} renews a transport id itself");
        assert!(!src.contains(".transport = Some(t"), "{file} attaches a new transport without Link::carry_transport");
    }
}

/// An idle link is not a stalled link. A parked relay rescue never displaces
/// a direct link that answers and on which this end's stall ladder has not
/// fired, however long it has been idle; once this end has evidence it is
/// broken (its ladder fired on data in flight that made no progress, the
/// frozen data path), the rescue installs. Replacing an idle healthy link with
/// a relay that never connected took a device offline (mesh-matrix
/// fleet_mixed step 18).
#[tokio::test]
async fn a_parked_rescue_displaces_a_broken_link_never_an_idle_one() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-rescue-idle";
    let mut incumbent = direct_link(pid, "peer", "peer", FakeQuic::flowing());
    incumbent.generation = 7;
    conn.links.insert(pid.into(), incumbent);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(!install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await);
    assert!(conn.resil.rescue_parked.contains_key(pid), "premise: the rescue is parked");

    // Idle past the stall threshold, still answering, nothing in flight.
    conn.links.get_mut(pid).unwrap().transport = Some(FakeQuic::with(25_000, None, true, false, false));
    conn.observe_heartbeats();
    assert!(conn.link_answers(pid) && !conn.link_flowing(pid), "premise: idle and answering");
    conn.settle_rescue_holds();
    assert!(conn.links[pid].direct, "an idle, healthy direct link was replaced by the parked relay");
    assert!(conn.resil.rescue_parked.contains_key(pid), "the standby was dropped before its bound");

    // The frozen data path: this end's ladder fired on data that made no
    // progress. Now the standby installs.
    conn.resil.stall_repairs.entry(pid.to_string()).or_default().pending = true;
    conn.settle_rescue_holds();
    assert!(!conn.links[pid].direct, "the parked relay did not install over a broken link");
    assert!(!conn.resil.rescue_parked.contains_key(pid));
}

/// The same decision when the rescue lands: over an idle but answering
/// incumbent it parks; over one that stopped answering it installs.
#[tokio::test]
async fn a_rescue_landing_over_an_idle_answering_link_parks() {
    for (answering, parked) in [(true, true), (false, false)] {
        let (mut conn, _far, _rx) = test_conn().await;
        let pid = "sid-rescue-land-idle";
        let mut incumbent = direct_link(pid, "peer", "peer", FakeQuic::with(25_000, None, true, false, false));
        incumbent.generation = 7;
        conn.links.insert(pid.into(), incumbent);
        if answering {
            conn.observe_heartbeats();
            conn.observe_heartbeats();
        }
        assert_eq!(conn.link_answers(pid), answering, "premise");
        let installed = install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await;
        assert_eq!(installed, !parked, "answering={answering}");
        assert_eq!(conn.resil.rescue_parked.contains_key(pid), parked, "answering={answering}");
        assert_eq!(conn.links[pid].direct, parked, "answering={answering}");
    }
}

/// Slow is not stalled: a direct link whose data keeps moving, each byte
/// inside the stall threshold, with a transfer in flight, never opens a stall
/// episode, so a parked relay rescue never displaces it.
#[tokio::test]
async fn a_slow_link_that_keeps_moving_is_never_displaced() {
    let (mut conn, _far, _rx) = test_conn().await;
    let pid = "sid-slow-moving";
    let mut incumbent = direct_link(pid, "peer", "peer", FakeQuic::flowing());
    incumbent.generation = 7;
    conn.links.insert(pid.into(), incumbent);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(!install_candidate_over(&mut conn, pid, 8, Replace::RelayRescue).await);
    assert!(conn.resil.rescue_parked.contains_key(pid), "premise: the rescue is parked");
    // Slow: the last byte arrived just inside the stall threshold, and a
    // transfer is in flight.
    let slow = FakeQuic::with(net::stall_ms() - 1, None, true, false, false);
    conn.links.get_mut(pid).unwrap().transport = Some(slow);
    for pass in 0..5 {
        conn.observe_heartbeats();
        assert!(conn.detect_stall(pid, true, true).is_none(), "pass {pass}: a slow, moving link read as stalled");
        conn.settle_rescue_holds();
        assert!(!conn.rescue_may_displace(pid), "pass {pass}: a slow, moving link may be displaced");
        assert!(conn.links[pid].direct, "pass {pass}: the parked relay displaced a slow, moving link");
    }
    assert!(conn.resil.rescue_parked.contains_key(pid), "the standby was dropped before its bound");
}

/// Make before break for a superseded daemon link: a proven replacement
/// retires the earlier link of that device only once no session rides it. A
/// session already on it (here a warm send; an L2 stream is the same,
/// `ridden`) finishes on it; the link is retired when the session ends, and a
/// link whose replacement left is the device's link again. Retiring it at
/// the proof cut a warm exec mid-stream (gate exec-stream W3: "link to
/// 'boxa' died during exec", `link closed (ReplacementProven)`).
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn a_superseded_link_a_session_rides_is_retired_when_the_session_ends() {
    use crate::recv::dispatch::{admit_verified_fleet_hello, retire_quiet_superseded};
    use crate::recv::fleet_bind::Standing;
    let link = |pid: &str, key: Option<[u8; 32]>| {
        let mut l = linked_direct(pid, "mac", "uid-mac", FakeQuic::flowing());
        l.peer_daemon = true;
        l.identity_device_pub = key;
        if key.is_some() {
            // Its key proven on its own channel: the link answers.
            l.identity_binding = BindingStrength::Proven;
            l.identity_state = IdentityState::Resolved;
        }
        l.trusted = false;
        l.expected_secret = None;
        l
    };
    let key = [3u8; 32];
    let none = std::collections::HashSet::new();

    // A warm send rides the earlier link.
    let (mut conn, _far, _rx) = test_conn().await;
    let (old_pid, pid) = ("sid-old-ridden", "sid-new-ridden");
    conn.links.insert(old_pid.into(), link(old_pid, Some(key)));
    conn.links.insert(pid.into(), link(pid, None));
    // Both links answer: the session can finish on the earlier one.
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let (tx, _answers) = tokio::sync::mpsc::unbounded_channel();
    let session = crate::l2::warm_send::register(old_pid, &["t1".to_string()], tx);
    let (_, crate::recv::dispatch::Superseded { retired, .. }) = admit_verified_fleet_hello(&mut conn, &none, &mut Standing::default(), &mut Default::default(), pid, Some("mac".into()), [1u8; 32], key, u64::MAX)
        .expect("the replacement is admitted");
    assert!(retired.is_empty(), "a link a session rides was retired at the proof: {retired:?}");
    assert!(conn.links.contains_key(old_pid), "the session's link was cut by the replacement's proof");
    assert!(retire_quiet_superseded(&mut conn, &none).is_empty(), "retired while the session lasts");
    drop(session);
    assert_eq!(retire_quiet_superseded(&mut conn, &none), [old_pid], "the session ended: the link is retired");
    assert!(!conn.links.contains_key(old_pid));
    assert!(conn.links.contains_key(pid), "the replacement stays");

    // An L2 stream (a warm exec) rides the earlier link.
    let (mut conn, _far, _rx) = test_conn().await;
    let (old_pid, pid) = ("sid-old-exec", "sid-new-exec");
    conn.links.insert(old_pid.into(), link(old_pid, Some(key)));
    conn.links.insert(pid.into(), link(pid, None));
    // Both links answer: the session can finish on the earlier one.
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let exec: std::collections::HashSet<String> = [old_pid.to_string()].into_iter().collect();
    let (_, crate::recv::dispatch::Superseded { retired, .. }) = admit_verified_fleet_hello(&mut conn, &exec, &mut Standing::default(), &mut Default::default(), pid, Some("mac".into()), [1u8; 32], key, u64::MAX)
        .expect("the replacement is admitted");
    assert!(retired.is_empty() && conn.links.contains_key(old_pid), "a link a stream rides was retired at the proof");
    // The replacement leaves first: the earlier link is the device's link again.
    conn.links.remove(pid);
    assert!(retire_quiet_superseded(&mut conn, &none).is_empty());
    assert!(conn.links.contains_key(old_pid), "the device's only link was retired");
    assert!(conn.resil.superseded.is_empty(), "a link whose replacement left stayed superseded");
}

/// Guard: a superseded daemon link ends in ONE place,
/// `retire_quiet_superseded`, which keeps a link a session rides; the proof
/// only records what it superseded.
#[test]
fn a_superseded_link_ends_only_where_its_sessions_are_read() {
    let src = tunlion_source_scan::source!("../recv/dispatch/fleet_link.rs");
    assert_eq!(src.matches("DropReason::ReplacementProven").count(), 1, "a second path retires a superseded link");
    let at = src.find("pub fn retire_quiet_superseded(").expect("the one decision");
    let body = &src[at..];
    let end = body.find("\n}\n").expect("its body");
    assert!(body[..end].contains("DropReason::ReplacementProven"), "the retirement moved out of retire_quiet_superseded");
    assert!(body[..end].contains("ridden.contains(") && body[..end].contains("has_live_session("), "the session check left the decision");
    assert!(body[..end].contains("conn.link_answers(&old)"), "a session keeps a superseded link that no longer answers");
}

/// A superseded daemon link kept for the session riding it keeps ONLY that
/// session. The overlay route belongs to the replacement from the proof on:
/// a peer whose daemon restarted (SIGKILL) while an exec rode its earlier
/// link otherwise kept routing to the dead link, the older of two links to
/// the device, and ping by name failed after the restart
/// (overlay-chaos-gates chaos-ping-by-name).
#[cfg(all(feature = "mesh", feature = "dispatch"))]
#[tokio::test]
async fn the_overlay_route_moves_to_the_replacement_at_proof_while_a_session_rides_the_old_link() {
    use crate::recv::dispatch::retire_superseded_daemon_links;
    use crate::recv::l3_route::{plan, RouteState};
    let (mut conn, _far, _rx) = test_conn().await;
    let key = key_of("studio");
    let link = |pid: &str, age_s: u64| {
        let mut l = direct_link(pid, "studio", "someone@studio", FakeQuic::flowing());
        l.peer_daemon = true;
        l.identity_device_pub = Some(key);
        l.announced_device_pub = Some(key);
        l.established_at = Some(Instant::now() - Duration::from_secs(age_s));
        l
    };
    conn.links.insert("old-1".into(), link("old-1", 60));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let mut bound: std::collections::HashMap<String, [u8; 32]> = [("old-1".to_string(), key)].into_iter().collect();
    let mut st = RouteState::default();
    for m in plan(&conn, &bound, &mut st) {
        st.installed(&m);
    }
    assert_eq!(st.routed(&key), Some("old-1"), "premise: the route rides the earlier link");

    // The replacement proves the device while an exec rides the earlier link.
    conn.links.insert("new-1".into(), link("new-1", 1));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    bound.insert("new-1".to_string(), key);
    let ridden: std::collections::HashSet<String> = ["old-1".to_string()].into_iter().collect();
    assert!(retire_superseded_daemon_links(&mut conn, "new-1", &key, &ridden).retired.is_empty(), "premise: the session's link is kept");
    assert!(conn.links.contains_key("old-1"), "premise: the session's link is kept");
    for m in plan(&conn, &bound, &mut st) {
        st.installed(&m);
    }
    assert_eq!(st.routed(&key), Some("new-1"), "the overlay route stayed on the superseded link the session keeps");
}

/// A link superseded by a proof is THAT link: a new link on the same pid (a
/// new generation after a restart, a re-join or a rebuild) is not superseded.
/// It carries the route and new placements, and the sweep never retires it.
/// Keyed by pid alone, the mark outlived its link and the next generation on
/// that pid was excluded from routing and retired as a replacement
/// (pty-resume R1/R2, fuzz root-2 owned_join).
#[cfg(all(feature = "mesh", feature = "dispatch"))]
#[tokio::test]
async fn a_new_link_on_a_superseded_pid_is_not_superseded() {
    use crate::recv::dispatch::{retire_quiet_superseded, retire_superseded_daemon_links};
    let (mut conn, _far, _rx) = test_conn().await;
    let key = key_of("studio");
    let link = |pid: &str| {
        let mut l = direct_link(pid, "studio", "someone@studio", FakeQuic::flowing());
        l.peer_daemon = true;
        l.identity_device_pub = Some(key);
        l.announced_device_pub = Some(key);
        l
    };
    conn.links.insert("old-2".into(), link("old-2"));
    conn.links.insert("new-2".into(), link("new-2"));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let ridden: std::collections::HashSet<String> = ["old-2".to_string()].into_iter().collect();
    assert!(retire_superseded_daemon_links(&mut conn, "new-2", &key, &ridden).retired.is_empty(), "premise: kept for its session");
    // That link ends, and a new link to the device opens on the same pid.
    conn.drop_link("old-2", DropReason::Refused);
    let mut fresh = link("old-2");
    fresh.transport_id = crate::conn::next_transport_id();
    conn.links.insert("old-2".into(), fresh);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let bound = |p: &str| (p == "old-2").then_some(key);
    assert_eq!(l3_route_link(&conn, &key, &bound).as_deref(), Some("old-2"), "the new link on the pid was excluded as superseded");
    let none = std::collections::HashSet::new();
    assert!(retire_quiet_superseded(&mut conn, &none).is_empty(), "the new link on the pid was retired as superseded");
    assert!(conn.links.contains_key("old-2"));
}

/// A supersession outlives the replacement's move to a new transport. After
/// a daemon restart (SIGKILL) the peer holds the earlier daemon's link, kept
/// for the exec riding it and still answering until its heartbeat runs out;
/// the restarted daemon's link proves the device and then moves, on the same
/// pid, to a better transport (WebRTC to hole-punched QUIC). The mark named the
/// replacement's transport, so that move ended it: the earlier daemon's link
/// was the device's link again and, older and answering, took the overlay
/// route while the new transport proved (macOS network helper
/// chaos-ping-by-name on 315cd20f9, "L3 route to mac-utun moved from link
/// 2Yqg.. to Lly43h..", and the ping was lost).
#[cfg(all(feature = "mesh", feature = "dispatch"))]
#[tokio::test]
async fn a_supersession_outlives_the_replacements_move_to_a_new_transport() {
    use crate::recv::dispatch::{retire_quiet_superseded, retire_superseded_daemon_links};
    use crate::recv::l3_route::{plan, RouteState};
    let (mut conn, _far, _rx) = test_conn().await;
    let key = key_of("studio");
    let link = |pid: &str, age_s: u64| {
        let mut l = direct_link(pid, "studio", "someone@studio", FakeQuic::flowing());
        l.peer_daemon = true;
        l.identity_device_pub = Some(key);
        l.announced_device_pub = Some(key);
        l.established_at = Some(Instant::now() - Duration::from_secs(age_s));
        l
    };
    conn.links.insert("old-4".into(), link("old-4", 60));
    conn.links.insert("new-4".into(), link("new-4", 0));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let bound: std::collections::HashMap<String, [u8; 32]> =
        [("old-4".to_string(), key), ("new-4".to_string(), key)].into_iter().collect();
    let ridden: std::collections::HashSet<String> = ["old-4".to_string()].into_iter().collect();
    assert!(retire_superseded_daemon_links(&mut conn, "new-4", &key, &ridden).retired.is_empty(), "premise: kept for its session");
    let mut st = RouteState::default();
    for m in plan(&conn, &bound, &mut st) {
        st.installed(&m);
    }
    assert_eq!(st.routed(&key), Some("new-4"), "premise: the route rides the replacement");
    // The replacement moves to a better transport on its pid, in place.
    assert!(conn.links.get_mut("new-4").expect("linked").carry_transport(FakeQuic::flowing()), "premise: a new transport");
    assert!(retire_quiet_superseded(&mut conn, &ridden).is_empty(), "premise: the session still rides the old link");
    assert!(conn.is_superseded("old-4"), "the replacement's new transport ended the supersession");
    assert_ne!(
        l3_route_link(&conn, &key, &|p| bound.get(p).copied()).as_deref(),
        Some("old-4"),
        "the earlier daemon's link was the device's link again"
    );
    st.binding_changed();
    for m in plan(&conn, &bound, &mut st) {
        st.installed(&m);
    }
    assert_ne!(st.routed(&key), Some("old-4"), "the overlay route moved back to the earlier daemon's link");
    // The replacement leaving still ends it.
    conn.links.remove("new-4");
    assert!(retire_quiet_superseded(&mut conn, &ridden).is_empty());
    assert!(!conn.is_superseded("old-4"), "a link whose replacement left stayed superseded");
}

/// Guard: whether a supersession holds is ONE decision
/// (`supersession_holds`), and it names the replacement by its pid, never by
/// the transport it carried at the proof.
#[test]
fn a_supersession_holds_by_one_decision_on_the_replacements_pid() {
    let src = tunlion_source_scan::production(&tunlion_source_scan::source!("../recv/dispatch/fleet_link.rs"));
    assert_eq!(src.matches("supersession_holds(").count(), 2, "defined once and asked once");
    assert!(src.contains("supersession_holds(conn.is_superseded(&old), conn.links.contains_key(&by))"));
    assert!(!src.contains("by_transport_id"), "the replacement is named by a transport again");
}

/// A superseded link is kept for its session only while it answers. Once its
/// verdict leaves Up (the peer's daemon was stopped past the idle timeout and
/// its link stopped answering, while the transport still reads open), it is
/// retired, session or not: the session's bridge ends and the client
/// reattaches over the proven replacement. Kept, the session sat on a link
/// that would never answer again and never reattached (shell-exit S0/S1,
/// pty-resume R1/R2; whether the replacement's proof came before or after
/// the old link went Down decided it).
#[cfg(feature = "dispatch")]
#[tokio::test]
async fn a_superseded_link_that_stops_answering_is_retired_though_a_session_rides_it() {
    use crate::recv::dispatch::{retire_quiet_superseded, retire_superseded_daemon_links};
    let (mut conn, _far, _rx) = test_conn().await;
    let key = key_of("studio");
    let link = |pid: &str, t: Arc<dyn Transport>| {
        let mut l = direct_link(pid, "studio", "someone@studio", t);
        l.peer_daemon = true;
        l.identity_device_pub = Some(key);
        l
    };
    let old_t = FlapQuic::healthy();
    conn.links.insert("old-3".into(), link("old-3", old_t.clone()));
    conn.links.insert("new-3".into(), link("new-3", FlapQuic::healthy()));
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    let ridden: std::collections::HashSet<String> = ["old-3".to_string()].into_iter().collect();
    // Proven while the old link still answers: the session keeps it.
    assert!(retire_superseded_daemon_links(&mut conn, "new-3", &key, &ridden).retired.is_empty());
    assert!(retire_quiet_superseded(&mut conn, &ridden).is_empty(), "premise: kept while it answers");
    // The old link stops answering; its transport still reads open.
    old_t.acks_on.store(false, Ordering::Release);
    let tid = conn.links["old-3"].transport_id;
    let now = filament_transport::clock::now_ms() + 10_000;
    conn.heartbeat.observe("old-3", tid, old_t.as_ref(), true, now);
    assert_eq!(conn.link_liveness("old-3"), crate::link_manager::liveness::Liveness::Down, "premise: Down");
    assert!(old_t.is_alive(), "premise: the transport still reads open");
    assert_eq!(
        retire_quiet_superseded(&mut conn, &ridden),
        ["old-3"],
        "a superseded link that stopped answering was kept for a session that can never finish on it"
    );
    assert!(!conn.links.contains_key("old-3"));
    assert!(conn.links.contains_key("new-3"), "the replacement stays");
}

/// The owner held bravo's link open, Dialing, with no key, for 106 ms before
/// its proof landed (Gate Suite core-b on 2ca529010): an `access-sync` asked
/// then left bravo out of both `confirmed` and `lost`. Such a link is proving,
/// and access-sync waits for it; once its key is proven and its heartbeat
/// answers it is not, nor past its proof window, nor once its transport died.
#[tokio::test]
async fn an_open_keyless_link_is_proving_for_access_sync() {
    let (mut conn, _far, _rx) = test_conn_with_host(Arc::new(TestHost::default())).await;
    let pid = "bravo-link";
    let t = FakeQuic::flowing();
    let mut link = direct_link(pid, "bravo", "bravo", t.clone());
    link.trusted = false;
    link.verified_name = None;
    link.expected_secret = None;
    link.peer_daemon = true;
    link.identity_device_pub = None;
    link.identity_state = filament_cap::capability::IdentityState::Pending;
    link.identity_binding = filament_cap::capability::BindingStrength::None;
    let now = Instant::now();
    link.established_at = Some(now);
    conn.links.insert(pid.to_string(), link);
    assert!(!conn.link_liveness(pid).answering(), "not Up yet: access-sync would skip it");
    let until = crate::conn::access_sync_proving_until(&conn, pid, now);
    assert_eq!(until, Some(now + crate::conn::PROOF_IN_FLIGHT), "open and keyless: proving");
    assert!(crate::conn::access_sync_proving_until(&conn, pid, now + crate::conn::PROOF_IN_FLIGHT).is_none(), "past its window");
    conn.note_announced_key(pid, [0x5a; 32]);
    conn.observe_heartbeats();
    conn.observe_heartbeats();
    assert!(conn.link_liveness(pid).answering(), "Up");
    assert!(crate::access_gate::peer_device_key(&conn.links[pid]).is_some(), "keyed");
    assert!(crate::conn::access_sync_proving_until(&conn, pid, now).is_none(), "proven: asked at once");
}

/// A direct fleet link is named by the peer, never by the fleet binding's
/// placeholder: before its hello verifies it reads as its roster name, after
/// as its verified name. Announced with the placeholder, a sibling on direct
/// QUIC said "✓ fleet: unverified" and never said its own name.
#[test]
fn a_direct_fleet_link_is_labelled_by_the_peer_not_the_fleet_placeholder() {
    let mut l = direct_link("sid-sib", "alpha", "alpha", FakeQuic::flowing());
    l.name = "alpha".to_string();
    l.verified_name = None;
    l.expected_secret = Some((crate::limits::FLEET_LINK_NAME.to_string(), "rv-secret".to_string()));
    assert_eq!(l.label(), "alpha", "before the hello: the roster name");
    l.verified_name = Some("alpha-verified".to_string());
    assert_eq!(l.label(), "alpha-verified", "after the hello: the verified name");
    let mut paired = direct_link("sid-pair", "laptop", "someone@laptop", FakeQuic::flowing());
    paired.verified_name = None;
    assert_eq!(paired.label(), "laptop", "a pairing's binding name is still the petname");
}

/// A relayed link whose allocation is lost ends with its transport: Down
/// retires it and redials at once (`link_manager::verdict_repair`). Every
/// relayed link has an upgrade prober, and the prober's tick, in the same
/// pass, found the pid with no link and dropped its entry and with it the
/// redial's pending: no offer went out, and the pair was linked again only at
/// the next warm-hold tick, about ten seconds later (relay-quic-gates R5,
/// #1364). The prober takes only its own probe with it.
#[tokio::test]
async fn the_prober_leaves_the_redial_of_a_retired_link_standing() {
    let (mut conn, _s, _rx) = test_conn().await;
    let t: Arc<dyn Transport> = FakeQuic::dead();
    let mut link = direct_link("sid-relay", "x", "user@x", t);
    link.expected_secret = Some((crate::limits::FLEET_LINK_NAME.to_string(), "rv".to_string()));
    conn.direct_ok = true;
    conn.links.insert("sid-relay".into(), link);
    conn.resil.upgrade_probe.insert("sid-relay".into(), UpgradeProbe::armed());
    conn.observe_heartbeats();
    conn.redial_pid("sid-relay").await;
    assert!(!conn.links.contains_key("sid-relay"), "premise: the ended link was retired");
    assert!(
        conn.direct_pending.get("sid-relay").is_some_and(|p| !p.probe),
        "premise: the retire redialled"
    );
    conn.tick_upgrade_prober().await;
    assert!(
        conn.direct_pending.get("sid-relay").is_some_and(|p| !p.probe),
        "the prober's tick dropped the redial of the link it probed"
    );
    assert!(
        !conn.resil.upgrade_probe.contains_key("sid-relay"),
        "the prober of a retired link stays armed"
    );
}

/// Arm a direct attempt for `pid` and wait until its candidates are in, so
/// the next transport-offer is raced at once. The gathering task reports and
/// then wakes the loop with `Ev::BuildWake` on the main queue (`rx`); each
/// wake is answered with a pump, as the daemon loop does.
async fn armed_and_gathered(conn: &mut Conn, rx: &mut mpsc::UnboundedReceiver<Ev>, pid: &str, secret: &str) {
    conn.start_direct(pid, secret).await;
    assert!(conn.direct_pending.contains_key(pid), "no direct attempt was armed");
    tokio::time::timeout(Duration::from_secs(10), async {
        while conn.direct_gathering_for(pid) {
            while !matches!(rx.recv().await.expect("the main queue closed"), Ev::BuildWake) {}
            conn.pump_builds();
        }
    })
    .await
    .expect("candidate gathering never reported back");
}

/// An engine running a direct listener on a free port.
fn engine_with_listener() -> (filament_transport::TransportContext, Arc<filament_transport::direct::listener::DirectListener>) {
    let port = std::net::UdpSocket::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
    let ctx = filament_transport::TransportContext::new(
        None,
        move |k: &str, _: Option<&str>| (k == filament_transport::direct::port::SETTING).then(|| port.to_string()),
        |_: Option<&str>| String::new(),
    );
    filament_transport::direct::listener::start(&ctx).expect("the listener starts");
    let l = ctx.direct_listener().expect("a listener");
    (ctx, l)
}

/// Second review finding 3: retiring an attempt withdraws its claim on the
/// direct listener at once, while its race still runs, so a successor's
/// identical claim is the only one and its inbound dial is not refused.
#[tokio::test]
async fn a_retired_attempt_withdraws_its_listener_claim_while_its_race_runs() {
    let (mut conn, _far, mut rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("peer".into(), "pair-secret".into())],
        ..TestHost::default()
    }))
    .await;
    let (ctx, listener) = engine_with_listener();
    conn.transport_context = ctx;
    conn.direct_ok = true;
    let pid = "sid-retired";
    conn.roster.insert(pid.into(), json!({ "id": pid, "uid": "uid-retired" }));
    armed_and_gathered(&mut conn, &mut rx, pid, "pair-secret").await;
    // The peer's offer: the race starts and holds the claim (a silent
    // candidate keeps it running to its budget).
    conn.on_transport_offer(pid, vec!["127.0.0.1:9".into()], None, None);
    assert!(conn.direct_pending[pid].racing, "the race did not start");
    assert_eq!(listener.claims(), 1, "the racing attempt holds one claim");
    let mut p = conn.direct_pending.remove(pid).unwrap();
    conn.retire_attempt(pid, p.attempt, p.race_task.take());
    assert_eq!(listener.claims(), 0, "the retired attempt's claim outlived it while its race ran");
}

/// Second review finding 5: an offer that arrives before the roster has the
/// peer's uid leaves the attempt raceable (endpoint kept, not marked
/// racing); the next offer, once the uid is known, races.
#[tokio::test]
async fn an_offer_without_the_peers_uid_leaves_the_attempt_raceable() {
    let (mut conn, _far, mut rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("peer".into(), "pair-secret".into())],
        ..TestHost::default()
    }))
    .await;
    conn.direct_ok = true;
    let pid = "sid-no-uid";
    conn.roster.insert(pid.into(), json!({ "id": pid }));
    armed_and_gathered(&mut conn, &mut rx, pid, "pair-secret").await;
    conn.on_transport_offer(pid, vec!["127.0.0.1:9".into()], None, None);
    let p = &conn.direct_pending[pid];
    assert!(!p.racing, "marked racing with no race");
    assert!(p.endpoint.is_some(), "the endpoint was taken with no race to use it");
    conn.roster.insert(pid.into(), json!({ "id": pid, "uid": "uid-now-known" }));
    conn.on_transport_offer(pid, vec!["127.0.0.1:9".into()], None, None);
    assert!(conn.direct_pending[pid].racing, "the re-emitted offer did not race once the uid was known");
}

/// Last review M3: a newer offer from the peer (its retry, another nonce)
/// while this end's race runs re-keys the race's listener claim to the
/// peer's new attempt.
#[tokio::test]
async fn a_newer_peer_offer_rekeys_the_running_races_claim() {
    let (mut conn, _far, mut rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("peer".into(), "pair-secret".into())],
        ..TestHost::default()
    }))
    .await;
    let (ctx, _listener) = engine_with_listener();
    conn.transport_context = ctx;
    conn.direct_ok = true;
    let pid = "sid-rekey";
    conn.roster.insert(pid.into(), json!({ "id": pid, "uid": "uid-rekey" }));
    armed_and_gathered(&mut conn, &mut rx, pid, "pair-secret").await;
    let mine = conn.direct_pending[pid].offer_nonce.clone();
    assert_eq!(mine.len(), 32, "this attempt's offer carries a nonce");
    let offer = |n: &str| json!({ "type": "transport-offer", "v": filament_transport::direct::LINK_PROTOCOL, "addrs": ["127.0.0.1:9"], "nonce": n });
    let (c, s, p, _) = conn.wire_offer(pid, &offer("peer-1"));
    conn.on_transport_offer(pid, c, s, p);
    let attempt = conn.direct_pending[pid].attempt;
    assert!(conn.direct_pending[pid].racing);
    assert_eq!(conn.direct.claims[&attempt].handle.expected_nonces(), Some((mine.clone(), "peer-1".to_string())));
    let (c, s, p, _) = conn.wire_offer(pid, &offer("peer-2"));
    conn.on_transport_offer(pid, c, s, p);
    assert_eq!(
        conn.direct.claims[&attempt].handle.expected_nonces(),
        Some((mine, "peer-2".to_string())),
        "the running race still expects the peer's older attempt"
    );
}

/// Versioned protocol: an offer that states another direct link protocol
/// is not raced; the attempt holds the version sentence as the peer's
/// refusal (said by name, not a silent failed handshake).
#[tokio::test]
async fn an_offer_of_another_protocol_is_refused_by_version() {
    let (mut conn, _far, mut rx) = test_conn_with_host(Arc::new(TestHost {
        devices: vec![("peer".into(), "pair-secret".into())],
        ..TestHost::default()
    }))
    .await;
    conn.direct_ok = true;
    let pid = "sid-old-build";
    conn.roster.insert(pid.into(), json!({ "id": pid, "uid": "uid-old-build" }));
    armed_and_gathered(&mut conn, &mut rx, pid, "pair-secret").await;
    let old = json!({ "type": "transport-offer", "v": 1, "addrs": ["127.0.0.1:9"] });
    let (c, s, p, _) = conn.wire_offer(pid, &old);
    conn.on_transport_offer(pid, c, s, p);
    let pending = &conn.direct_pending[pid];
    assert!(!pending.racing, "raced a peer of another protocol");
    assert_eq!(
        pending.refused.lock().unwrap().as_deref(),
        Some(filament_transport::direct::VERSION_REFUSAL_LINE),
        "the refusal is not a version refusal"
    );
    // Held and said by the device's name and both versions.
    let dialed = pending.secret.0.clone();
    let _ = conn.expired_direct();
    let held = conn.refused.get(&dialed).expect("the version refusal is held as the peer's refusal");
    assert_eq!(held.why, filament_transport::direct::version_refusal_line(&dialed, Some(1)));
    assert!(held.why.contains("before the versions were numbered") && held.why.contains(&format!("'{dialed}'")), "{}", held.why);
    // This build's own offer is raced.
    let pid2 = "sid-same-build";
    conn.roster.insert(pid2.into(), json!({ "id": pid2, "uid": "uid-same-build" }));
    armed_and_gathered(&mut conn, &mut rx, pid2, "pair-secret").await;
    let (c, s, p, _) = conn.wire_offer(pid2, &filament_transport::direct::protocol::offer(vec!["127.0.0.1:9".into()]));
    conn.on_transport_offer(pid2, c, s, p);
    assert!(conn.direct_pending[pid2].racing, "this build's offer was not raced");
}
