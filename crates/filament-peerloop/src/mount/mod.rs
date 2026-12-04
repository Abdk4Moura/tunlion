//! Inbound mount endpoint admission. The receive driver retains link admission,
//! the serving guard, and the shared per-peer mux/data dispatch.
//!
//! This is an opt-in sector capability, not ambient host selection: the caller
//! resolves a fresh share root, passes the shared [`MuxMap`], and decides
//! whether mount is served at all. Nothing here reads a config directory,
//! `fleet_share_root`, `TUNLION_L2` or a settings file.

pub mod gate;
#[cfg(all(feature = "mount-daemon", unix))]
pub mod daemon;

use crate::conn::{Conn, dropped_no_transport};
use crate::host::CapGate;
use crate::l2::{self, MuxMap};
use crate::mount::gate::{confine_mount_root, mount_legacy_allowed};
use crate::mount_proto;
use crate::shell_gate::peer_authz;
use filament_cap::capability as cap;
use serde_json::{Value, json};
use std::path::Path;
use tokio::task::JoinHandle;

/// Handle an enabled `mount-open`, using the caller's shared SID namespace.
///
/// The caller retains the L2 serving guard, link admission and the shared
/// ack/close/data dispatch, and resolves `share_root` freshly for this open
/// (not cached at daemon startup). Only the canonical confined root reaches the
/// mount server.
///
/// `None` means ignored or refused (a close was sent on the wire when a peer was
/// identifiable); `Some` is the serving task. Dropping the handle detaches
/// exactly as the CLI always did; a future driver may retain it to join.
pub async fn handle_mount_open(
    conn: &mut Conn,
    pid: &str,
    v: &Value,
    muxes: &mut MuxMap,
    share_root: &Path,
) -> Option<JoinHandle<()>> {
    let host = conn.host.clone();
    let log = conn.log.clone();
    let Some(t) = conn.transport_of(pid) else {
        dropped_no_transport(log.as_ref(), pid, "mount-open");
        return None;
    };
    // wire_sid rejects a missing OR out-of-range sid instead of
    // defaulting to 0 / wrapping into a forged is_l2_sid value.
    let Some(sid) = l2::wire_sid(v) else {
        return None;
    };
    if !l2::is_l2_sid(sid) {
        return None;
    }
    let trusted = conn.link(pid).map(|l| l.trusted).unwrap_or(false);
    // Decode and confine before authorization, in BOTH enforcement modes.
    // A grant never permits serving outside the operator's share root.
    let root_encoded = v["root"].as_str().unwrap_or(".");
    let requested_root = mount_proto::path_decode(root_encoded)
        .unwrap_or_else(|_| std::path::PathBuf::from("."));
    let confined_root = confine_mount_root(share_root, &requested_root);
    let within_share = confined_root.is_some();
    let verified = conn.link(pid).and_then(|l| l.verified_name.clone());
    // Evaluate unconditionally: shadow samples the legacy-allowed population;
    // the injected host remains the effective policy site in either mode.
    let (authorized, read_only) = {
        let az = peer_authz(conn, pid);
        let (idev, iusr, binding, expires, cert_revoked, ak_caps) = az.parts();
        let store = host.cap_store();
        let now = host.now_secs();
        let authoritative = host.cap_authoritative();
        let outcome = cap::authorize_in(
            &store, "self", cap::CAP_MOUNT, idev, iusr, ak_caps, now,
        );
        let outcome = cap::cap_trust_floor(&outcome, trusted, binding, authoritative);
        let (own_user, has_grant) = cap::fleet_inputs_in(
            &store, "self", cap::CAP_MOUNT, idev, iusr, ak_caps, now,
        );
        let same_owner = match (iusr, own_user.as_ref()) {
            (Some(u), Some(o)) => u == o,
            _ => false,
        };
        // #42 HOLD-OUT: the same-owner read-only scoped default is deliberately
        // not shipped. Re-enabling it requires auth-key-driven end-to-end proof
        // of confinement and EROFS; explicit mount grants remain required.
        let _ = within_share;
        let mount_scoped_default = false;
        let read_only = same_owner
            && binding == cap::BindingStrength::Proven
            && mount_scoped_default
            && !has_grant;
        // Trust alone is insufficient even in shadow: require a record or
        // signed mount grant and no recorded deny (not a shell/transfer grant).
        let (record_grants, denied) = verified
            .as_deref()
            .map(|n| {
                (
                    host.device_allows(n, cap::CAP_MOUNT),
                    host.device_capability_denied(n, cap::CAP_MOUNT),
                )
            })
            .unwrap_or((false, false));
        // FleetSibling: an owner-signed mount grant about this device counts as a
        // grant; no mount default is implied by the kind (or shipped at all).
        let sib = crate::shell_gate::sibling_facts(conn, pid, cap::CAP_MOUNT);
        let record_grants = record_grants || (sib.is_sibling && sib.owner_grant);
        let has_grant = has_grant || (sib.is_sibling && sib.owner_grant);
        // Pair: this device's own record mount grant counts as an explicit grant
        // in authoritative mode too; the deny read above still outranks it.
        let (outcome, has_grant) = crate::shell_gate::pair_facts(conn, pid, cap::CAP_MOUNT, ak_caps)
            .apply(outcome, has_grant);
        // A proven sibling's identity answers "is this the device the grant
        // names" as strongly as a pair MAC does (same rule as the shell fold).
        let trusted_for_grant = trusted || conn.link(pid).is_some_and(|l| l.fleet_proven());
        let legacy_ok = mount_legacy_allowed(trusted_for_grant, record_grants, has_grant, denied);
        let d = host.cap_gate_effective(CapGate {
            legacy_allowed: legacy_ok,
            outcome: &outcome,
            action: cap::CAP_MOUNT,
            resource: "self",
            device_pub: idev,
            user_pub: iusr,
            binding,
            cert_expires: expires,
            auth_key_caps: ak_caps,
            own_user_pub: own_user.as_ref(),
            scoped_in_bounds: mount_scoped_default,
            has_explicit_grant: has_grant,
            cert_revoked,
            identity_state: conn.identity_state_of(pid),
            denied,
            ceiling_authorizes: false,
        });
        (d, read_only)
    };
    if !authorized.allowed() {
        let who = conn
            .link(pid)
            .and_then(|l| l.verified_name.clone())
            .unwrap_or_else(|| "<unverified>".into());
        log.say(&format!(
            "mount: refused for '{who}': {}",
            authorized.deny_reason("not authorized (mount capability required)")
        ));
        host.enqueue_request_if_requestable(&who, "mount");
        let deny = authorized.deny_reason("");
        let close = match crate::refusal::Refusal::final_cause(
            (!deny.is_empty()).then_some(deny),
            verified.clone(),
        ) {
            Some(r) => r.close_frame(sid),
            None => json!({ "type": "l2-close", "sid": sid, "err": "not authorized: mount capability required" }),
        };
        let _ = t.send_control(&close).await;
        return None;
    }
    let Some(root_path) = confined_root else {
        let who = verified.clone().unwrap_or_else(|| "<unverified>".into());
        log.say(&format!(
            "mount: refused for '{who}': {} is outside the share root {} (set `share` in the config to serve another directory)",
            requested_root.display(),
            share_root.display()
        ));
        let _ = t.send_control(&json!({ "type": "l2-close", "sid": sid, "err": "not authorized: path is outside the share root" })).await;
        return None;
    };
    let mut caps = mount_proto::mount_caps_for_root(&root_path);
    // Advertise and enforce read-only together; the server rejects writes even
    // if a client ignores the zero writable size in the acknowledgement.
    if read_only {
        caps.max_write_size = 0;
    }
    let mux = muxes
        .entry(pid.to_owned())
        .or_insert_with(|| l2::Mux::new(t.clone(), conn.host.clone()))
        .clone();
    if mux.at_stream_cap().await {
        let _ = t.send_control(&json!({ "type": "l2-close", "sid": sid, "err": "too many streams" })).await;
        return None;
    }
    // Never displace another endpoint's live stream in the shared mux.
    let Some(rx) = mux.register_stream(sid).await else {
        let _ = t
            .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "sid in use" }))
            .await;
        return None;
    };
    let _ = t
        .send_control(&json!({ "type": "mount-open-ack", "sid": sid, "caps": caps }))
        .await;
    let transport = t.clone();
    let spawn_sid = sid;
    let proto_version = caps.protocol_version;
    // Keep the admitted identity for the existing per-request live-cut check.
    let spawn_idev = conn.link(pid).and_then(|l| l.identity_device_pub);
    Some(mount_proto::spawn_mount_server(mount_proto::MountServerConfig {
        root: root_path,
        transport,
        sid: spawn_sid,
        stream: rx,
        protocol_version: proto_version,
        read_only,
        device_pub: spawn_idev,
        host,
        log,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::{Link, Presence};
    use crate::host::{HostServices, NoHost, NoLog};
    use filament_transport::net::Transport;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::{Mutex, atomic::{AtomicU64, Ordering}};
    use std::time::Duration;

    const PID: &str = "mount-peer";
    const SID: u32 = l2::L2_SID_BASE + 7;
    const DEVICE: [u8; 32] = [7; 32];

    #[derive(Default)]
    struct CaptureTransport {
        controls: Mutex<Vec<Value>>,
        frames: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl Transport for CaptureTransport {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, payload: &[u8]) -> anyhow::Result<()> {
            self.frames.lock().unwrap().push(payload.to_vec());
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> { Ok(()) }
        fn max_payload(&self) -> usize { 64 * 1024 }
        fn is_alive(&self) -> bool { true }
        fn is_dead(&self) -> bool { false }
        fn as_any(&self) -> &dyn std::any::Any { self }
    }

    // The policy site is injected, not reimplemented here. It checks the inputs
    // delivered by the real handler, then supplies a verdict. Existing gate
    // suites cover the full policy matrix and persistent record/consent I/O.
    struct TestHost {
        authoritative: bool,
        grant: bool,
        /// THIS device's own record lists `mount` for the peer (a pair grant),
        /// read through `device_record_grants` and `device_allows`.
        record_grant: bool,
        refusal: Option<&'static str>,
        calls: AtomicU64,
        enqueued: Mutex<Vec<(String, String)>>,
    }

    impl TestHost {
        fn new(grant: bool, authoritative: bool) -> Arc<Self> {
            Arc::new(Self {
                authoritative,
                grant,
                record_grant: false,
                refusal: None,
                calls: AtomicU64::new(0),
                enqueued: Mutex::new(Vec::new()),
            })
        }

        fn enqueued(&self) -> Vec<(String, String)> {
            self.enqueued.lock().unwrap().clone()
        }

        /// Either grant source: the owner-signed store or this device's own
        /// record grant to its pair.
        fn granted(&self) -> bool {
            self.grant || self.record_grant
        }
    }

    #[async_trait::async_trait]
    impl HostServices for TestHost {
        fn settings_get_str(&self, key: &str) -> Option<String> { NoHost.settings_get_str(key) }
        fn devices_load(&self) -> Vec<(String, String)> { NoHost.devices_load() }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> Duration { NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { NoHost.channel_of(secret) }
        fn roster_snapshot_json(&self) -> Option<String> { NoHost.roster_snapshot_json() }
        fn fleet_rv_present(&self) -> bool { false }
        fn now_secs(&self) -> u64 { 100 }
        fn cap_authoritative(&self) -> bool { self.authoritative }
        fn cert_revoked_for(&self, device: Option<&[u8; 32]>) -> bool {
            assert_eq!(device, Some(&DEVICE));
            self.refusal == Some("device revoked")
        }
        fn cap_store(&self) -> Vec<Value> {
            // Parsed host snapshot: signature verification/store mutation are
            // outside this handler. A transfer-only snapshot must not grant mount.
            let header = cap::CapHeader {
                resource: "self".into(), epoch: 0, owner_pub: [1; 32], nonce: [2; 32],
                floors: vec![], issued_at: 1, prev_owner_pub: None,
                prev_header_hash: None, sig: [0; 64],
            };
            let mut store = vec![header.to_json()];
            cap::update_ratchet(&mut store, &[1; 32], 1).unwrap();
            store.push(json!({
                "type": "cap_grant", "resource": "self", "grantor": hex::encode([1; 32]),
                "targetKind": 1, "target": hex::encode(DEVICE), "expires": 1000,
                "permissions": [if self.grant { "mount" } else { "transfer" }],
            }));
            store
        }
        fn enqueue_request_if_requestable(&self, peer: &str, capability: &str) {
            self.enqueued
                .lock()
                .unwrap()
                .push((peer.to_string(), capability.to_string()));
        }
        fn device_allows(&self, _name: &str, capability: &str) -> bool {
            self.record_grant && capability == "mount"
        }
        fn device_record_grants(&self, _name: &str, capability: &str) -> bool {
            self.record_grant && capability == "mount"
        }
        fn cap_gate_effective(&self, gate: CapGate<'_>) -> cap::GateDecision {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(gate.action, "mount");
            assert_eq!(gate.resource, "self");
            assert_eq!(gate.device_pub, Some(&DEVICE));
            assert_eq!(gate.has_explicit_grant, self.granted());
            assert_eq!(gate.legacy_allowed, self.granted());
            assert!(!gate.scoped_in_bounds, "mount scoped default remains held out");
            assert!(!gate.ceiling_authorizes);
            assert!(!gate.denied);
            assert_eq!(gate.cert_revoked, self.refusal == Some("device revoked"));
            if let Some(reason) = self.refusal {
                return cap::GateDecision::Deny { cap_reason: Some(reason.into()) };
            }
            if self.granted() {
                assert!(matches!(gate.outcome, cap::CapOutcome::Authorized));
                cap::GateDecision::Allow
            } else {
                assert!(matches!(gate.outcome, cap::CapOutcome::Denied(_)));
                cap::GateDecision::Deny { cap_reason: None }
            }
        }
    }

    /// Create a symlink for a fixture. The target-type rule mirrors the CLI's
    /// test helper (a Windows file link to a directory cannot be traversed).
    fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link)
        }
        #[cfg(windows)]
        {
            if target.is_dir() {
                std::os::windows::fs::symlink_dir(target, link)
            } else {
                std::os::windows::fs::symlink_file(target, link)
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "no symlink support on this platform",
            ))
        }
    }

    struct Share(PathBuf);
    impl Share {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "tunlion-mount-recv-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Share {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    async fn connection(host: Arc<TestHost>, t: Arc<CaptureTransport>) -> (Conn, tokio::net::TcpStream) {
        let (sio, far) = filament_signal::Client::loopback().await.unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut conn = Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9", sio, tx, "me".into(), false, None, false, false,
            Arc::new(NoLog), host.clone(),
        );
        conn.links.insert(PID.into(), Link {
            peer: None, info: json!({"id": PID}), name: "untrusted display name".into(),
            uid: None, transport: Some(t), workers: vec![], generation: 1,
            source: Default::default(), attempt: None, worker_sources: Default::default(), attempts: 0,            trusted: true, expected_secret: None, lan_binding: None,
            // Avoid ambient device-record/consent I/O: the signed grant is keyed
            // by the already-resolved device, never by the display name.
            verified_name: None, presence: Presence::Ready, direct: true,
            direct_route: "direct-quic".into(), established_at: None, peer_daemon: false,
            identity_device_pub: Some(DEVICE), identity_user_pub: Some([3; 32]),
            identity_binding: cap::BindingStrength::Proven, identity_cert_expires: Some(1000),
            identity_state: cap::IdentityState::Resolved,
            principal_kind: cap::PrincipalKind::OwnerDevice, host,
        });
        (conn, far)
    }

    fn open(root: &Path) -> Value {
        json!({"type": "mount-open", "sid": SID, "root": mount_proto::path_encode(root)})
    }

    fn assert_close(t: &CaptureTransport, err: &str) {
        assert_eq!(*t.controls.lock().unwrap(), vec![json!({
            "type": "l2-close", "sid": SID, "err": err,
        })]);
        assert!(t.frames.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn transfer_only_is_refused_before_mux_creation_in_both_modes() {
        let share = Share::new();
        for authoritative in [false, true] {
            let host = TestHost::new(false, authoritative);
            let t = Arc::new(CaptureTransport::default());
            let (mut conn, _far) = connection(host.clone(), t.clone()).await;
            let mut muxes = HashMap::new();
            let handle =
                handle_mount_open(&mut conn, PID, &open(Path::new(".")), &mut muxes, &share.0)
                    .await;
            assert!(handle.is_none(), "a refusal must not leave a server task");
            assert_close(&t, "not authorized: mount capability required");
            assert!(muxes.is_empty(), "refusal must not register or spawn a server");
            assert_eq!(host.calls.load(Ordering::Relaxed), 1);
            // The host owns the filter; the endpoint reports the refusal once.
            assert_eq!(host.enqueued(), vec![("<unverified>".to_string(), "mount".to_string())]);
        }
    }

    #[tokio::test]
    async fn deny_requests_consent_once_for_the_verified_name() {
        let share = Share::new();
        let host = TestHost::new(false, true);
        let t = Arc::new(CaptureTransport::default());
        let (mut conn, _far) = connection(host.clone(), t.clone()).await;
        conn.links.get_mut(PID).unwrap().verified_name = Some("phone".into());
        let mut muxes = HashMap::new();
        let handle = handle_mount_open(&mut conn, PID, &open(Path::new(".")), &mut muxes, &share.0)
            .await;
        assert!(handle.is_none());
        assert_close(&t, "not authorized: mount capability required");
        // Exactly one enqueue, with the name the acceptor resolved and the
        // capability the peer asked for. The host owns dedup/bar/TTL.
        assert_eq!(host.enqueued(), vec![("phone".to_string(), "mount".to_string())]);
        assert!(muxes.is_empty());
    }

    /// Pairwise-first, through the real mount gate: under authoritative, a
    /// mount grant this device gave its pair (no owner-signed mount grant; the
    /// signed store holds transfer only) admits the open, and without the
    /// record grant the same open is refused. Pins the `pair_facts(...).apply`
    /// line in `handle_mount_open`: without it `has_explicit_grant` and the
    /// outcome stay at the signed store's answer and the host's checks fail.
    #[tokio::test]
    async fn a_pair_record_mount_grant_is_admitted_under_authoritative() {
        let share = Share::new();
        for record_grant in [true, false] {
            let host = Arc::new(TestHost {
                authoritative: true,
                grant: false,
                record_grant,
                refusal: None,
                calls: AtomicU64::new(0),
                enqueued: Mutex::new(Vec::new()),
            });
            let t = Arc::new(CaptureTransport::default());
            let (mut conn, _far) = connection(host.clone(), t.clone()).await;
            conn.links.get_mut(PID).unwrap().verified_name = Some("phone".into());
            let mut muxes = HashMap::new();
            let handle =
                handle_mount_open(&mut conn, PID, &open(Path::new(".")), &mut muxes, &share.0)
                    .await;
            assert_eq!(host.calls.load(Ordering::Relaxed), 1);
            if record_grant {
                assert!(handle.is_some(), "a pair mount grant must admit under authoritative");
                assert_eq!(t.controls.lock().unwrap()[0]["type"], "mount-open-ack");
                if let Some(h) = handle {
                    h.abort();
                }
            } else {
                assert!(handle.is_none(), "no grant is still refused");
                assert_close(&t, "not authorized: mount capability required");
            }
        }
    }

    #[tokio::test]
    async fn invalid_sid_and_missing_transport_never_reach_the_gate() {
        let share = Share::new();
        let host = TestHost::new(true, false);
        let t = Arc::new(CaptureTransport::default());
        let (mut conn, _far) = connection(host.clone(), t.clone()).await;
        let mut muxes = HashMap::new();
        for sid in [Value::Null, json!("bad"), json!(1), json!(u64::MAX)] {
            let mut frame = open(Path::new("."));
            frame["sid"] = sid;
            let handle = handle_mount_open(&mut conn, PID, &frame, &mut muxes, &share.0).await;
            assert!(handle.is_none());
        }
        conn.links.get_mut(PID).unwrap().transport = None;
        let handle = handle_mount_open(&mut conn, PID, &open(Path::new(".")), &mut muxes, &share.0)
            .await;
        assert!(handle.is_none());
        assert!(t.controls.lock().unwrap().is_empty());
        assert!(muxes.is_empty());
        assert_eq!(host.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn policy_refusals_preserve_final_cause_frames_and_never_start_a_stream() {
        let share = Share::new();
        for authoritative in [false, true] {
            for (reason, code) in [
                ("device revoked", Some("cert-revoked")),
                ("access expired at 1970-01-01 00:00:01 UTC", Some("expired")),
                ("explicit deny", None),
            ] {
                let host = Arc::new(TestHost {
                    authoritative,
                    grant: true,
                    record_grant: false,
                    refusal: Some(reason),
                    calls: AtomicU64::new(0),
                    enqueued: Mutex::new(Vec::new()),
                });
                let t = Arc::new(CaptureTransport::default());
                let (mut conn, _far) = connection(host.clone(), t.clone()).await;
                let mut muxes = HashMap::new();
                let handle =
                    handle_mount_open(&mut conn, PID, &open(Path::new(".")), &mut muxes, &share.0)
                        .await;
                assert!(handle.is_none(), "a policy refusal must not leave a server task");
                assert_eq!(host.enqueued(), vec![("<unverified>".to_string(), "mount".to_string())]);
                let expected = match code {
                    Some(code) => json!({"type": "l2-close", "sid": SID, "err": reason, "code": code}),
                    None => json!({"type": "l2-close", "sid": SID, "err": "not authorized: mount capability required"}),
                };
                assert_eq!(*t.controls.lock().unwrap(), vec![expected]);
                assert!(t.frames.lock().unwrap().is_empty());
                assert!(muxes.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn grant_never_bypasses_path_confinement() {
        let share = Share::new();
        let outside = Share::new();
        symlink(&outside.0, &share.0.join("escape")).unwrap();
        assert_eq!(
            share.0.join("escape").canonicalize().unwrap(),
            outside.0.canonicalize().unwrap(),
            "the escape fixture must be a traversable directory link",
        );
        for authoritative in [false, true] {
            let roots = [Path::new("/"), Path::new(".."), Path::new("escape")];
            for root in roots {
                let t = Arc::new(CaptureTransport::default());
                let (mut conn, _far) = connection(TestHost::new(true, authoritative), t.clone()).await;
                let mut muxes = HashMap::new();
                let handle =
                    handle_mount_open(&mut conn, PID, &open(root), &mut muxes, &share.0).await;
                assert!(handle.is_none());
                assert_close(&t, "not authorized: path is outside the share root");
                assert!(muxes.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn collision_and_capacity_do_not_ack_or_replace_existing_streams() {
        let share = Share::new();
        for full in [false, true] {
            let t = Arc::new(CaptureTransport::default());
            let (mut conn, _far) = connection(TestHost::new(true, false), t.clone()).await;
            let mux = l2::Mux::new(t.clone(), conn.host.clone());
            let mut original = mux.register_stream(SID).await.unwrap();
            let mut receivers = Vec::new();
            if full {
                for offset in 1..l2::MAX_STREAMS_PER_LINK as u32 {
                    receivers.push(mux.register_stream(SID + offset).await.unwrap());
                }
            }
            let before = mux.live_sids().await;
            let mut muxes = HashMap::from([(PID.into(), mux.clone())]);
            let handle =
                handle_mount_open(&mut conn, PID, &open(Path::new(".")), &mut muxes, &share.0)
                    .await;
            assert!(handle.is_none(), "no server is spawned without a registered stream");
            assert_close(&t, if full { "too many streams" } else { "sid in use" });
            assert_eq!(mux.live_sids().await, before);
            assert!(Arc::ptr_eq(muxes.get(PID).unwrap(), &mux));
            mux.on_frame(SID, bytes::Bytes::from_static(b"original endpoint")).await;
            assert_eq!(original.recv().await.unwrap().unwrap(), "original endpoint");
        }
    }

    #[tokio::test]
    async fn success_acks_caps_and_serves_the_canonical_root_on_the_shared_mux() {
        let share = Share::new();
        let inside = share.0.join("inside");
        std::fs::create_dir(&inside).unwrap();
        std::fs::write(inside.join("marker"), b"canonical").unwrap();
        let alias = share.0.join("alias");
        symlink(&inside, &alias).unwrap();
        assert_eq!(alias.canonicalize().unwrap(), inside.canonicalize().unwrap());
        let t = Arc::new(CaptureTransport::default());
        let (mut conn, _far) = connection(TestHost::new(true, true), t.clone()).await;
        let mux = l2::Mux::new(t.clone(), conn.host.clone());
        let other_sid = SID + 1;
        let mut other = mux.register_stream(other_sid).await.unwrap();
        let mut muxes = HashMap::from([(PID.into(), mux.clone())]);
        let handle =
            handle_mount_open(&mut conn, PID, &open(Path::new("alias")), &mut muxes, &share.0)
                .await;
        assert!(handle.is_some(), "an admitted open returns the serving task");
        assert_eq!(*t.controls.lock().unwrap(), vec![json!({
            "type": "mount-open-ack", "sid": SID,
            "caps": mount_proto::mount_caps_for_root(&inside.canonicalize().unwrap()),
        })]);
        assert!(Arc::ptr_eq(muxes.get(PID).unwrap(), &mux));
        // Retarget the requested alias after admission. A server holding that
        // path rather than the canonical confined root cannot find our marker.
        let outside = Share::new();
        std::fs::remove_file(&alias).or_else(|_| std::fs::remove_dir(&alias)).unwrap();
        symlink(&outside.0, &alias).unwrap();
        let request = mount_proto::MountRequest {
            id: 42, bin: None,
            op: mount_proto::MountOp::GetAttr { path: mount_proto::path_encode(Path::new("marker")) },
        };
        let mut payload = serde_json::to_vec(&request).unwrap();
        payload.push(b'\n');
        mux.on_frame(SID, bytes::Bytes::from(payload)).await;
        let response = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(frame) = t.frames.lock().unwrap().first().cloned() { break frame; }
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        let (header, _) = mount_proto::decode_frame(&response);
        let response: Value = serde_json::from_slice(header).unwrap();
        assert_eq!(response["id"], 42);
        assert_eq!(response["status"], "ok");
        assert_eq!(response["value"]["size"], 9);
        mux.on_frame(other_sid, bytes::Bytes::from_static(b"still shared")).await;
        assert_eq!(other.recv().await.unwrap().unwrap(), "still shared");
        mux.drop_stream(SID).await;
    }
}
