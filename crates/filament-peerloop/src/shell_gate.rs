//! The shell-class gate shared by pty-open, exec-open and ssh-sign, and the
//! scope a running terminal is rechecked against.
//!
//! The decision is the engine's ([`crate::access_gate`]): may the device key
//! this link authenticated use the shell here? There is no other input: no
//! launch policy, no record grant, no grant set, no pair secret.

use crate::access_gate::{self, Verdict};
use crate::access_store::SharedAccessStore;
use crate::conn::Conn;
use crate::host::HostServices;
use crate::refusal::Refusal;
use tunlion_access::{Reason, Verb};

/// One shell-class decision for the peer on a link.
pub struct ShellGate {
    /// This device's petname for the peer, when the link named it. Display only.
    pub device: Option<String>,
    /// The device key the link authenticated.
    pub device_pub: Option<[u8; 32]>,
    pub verdict: Verdict,
}

impl ShellGate {
    pub fn allowed(&self) -> bool {
        self.verdict.allowed
    }

    /// The refusal the initiator is sent.
    pub fn refusal(&self) -> Refusal {
        Refusal::from_verdict(self.verdict, "shell", self.device.clone())
    }
}

/// Ask the engine whether the peer on `pid` may open a shell here.
pub fn shell_gate(conn: &Conn, pid: &str) -> ShellGate {
    let link = conn.link(pid);
    let device = link.and_then(|l| l.verified_name.clone());
    let device_pub = conn.authenticated_device_key(pid);
    let verdict = access_gate::decide_for(
        conn.host.as_ref(),
        conn.access_cache(),
        device_pub,
        &access_gate::use_ask(Verb::Shell),
    );
    ShellGate { device, device_pub, verdict }
}

/// The authenticated scope of one terminal: the device key its link
/// authenticated when it opened. Rechecks ask the engine about that key, so a
/// later link under a reused petname can never keep or end this terminal.
#[derive(Clone)]
pub struct TerminalSessionScope {
    name: Option<String>,
    device: Option<[u8; 32]>,
    cache: SharedAccessStore,
}

impl TerminalSessionScope {
    pub fn capture(conn: &Conn, pid: &str) -> Self {
        let link = conn.link(pid);
        Self {
            name: link.and_then(|l| l.verified_name.clone()),
            device: conn.authenticated_device_key(pid),
            cache: conn.access_cache().clone(),
        }
    }

    fn verdict(&self, host: &dyn HostServices) -> Verdict {
        access_gate::decide_for(host, &self.cache, self.device, &access_gate::use_ask(Verb::Shell))
    }

    /// The engine no longer allows this terminal's device a shell here. A
    /// busy store is no answer: the terminal stays, and the next recheck asks
    /// again (`decide_for_recheck`).
    pub fn withdrawn(&self, host: &dyn HostServices) -> bool {
        access_gate::decide_for_recheck(host, &self.cache, self.device, &access_gate::use_ask(Verb::Shell))
            .is_some_and(|v| !v.allowed)
    }

    /// Asked on a blocking thread (the store wait must not hold an async
    /// worker): `Some(why)` when the engine no longer allows this terminal's
    /// device a shell, in the engine's words; `None` while it does, and when
    /// the store is busy or the check cannot run (no answer).
    pub async fn withdrawn_off_thread(&self, host: std::sync::Arc<dyn HostServices>) -> Option<String> {
        let me = self.clone();
        crate::sim_rt::run_blocking(move || {
            let v = access_gate::decide_for_recheck(host.as_ref(), &me.cache, me.device, &access_gate::use_ask(Verb::Shell))?;
            (!v.allowed).then(|| Refusal::from_verdict(v, "shell", me.name.clone()).reason)
        })
        .await
        .ok()
        .flatten()
    }

    /// Why a withdrawn terminal closes, in the engine's words.
    pub fn withdrawn_reason(&self, host: &dyn HostServices) -> String {
        let v = self.verdict(host);
        if v.allowed {
            // Raced with a grant: report the generic withdrawal, never "allowed".
            return Verdict::refused(Reason::NoGrant).text("shell");
        }
        Refusal::from_verdict(v, "shell", self.name.clone()).reason
    }
}

/// A live `Conn` with one link whose identity resolved to a device key, over a
/// host whose config directory holds a real access store. Shared by the gate
/// tests here and the enrolment tests.
#[cfg(test)]
pub(crate) mod link_fixture {
    use super::*;
    use crate::conn::{Link, Presence};
    use crate::host::{NoHost, NoLog};
    use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    pub(crate) const PID: &str = "peer-link";
    pub(crate) const NAME: &str = "phone";

    /// This device: a config dir and a device key; nothing else.
    pub(crate) struct StoreHost {
        pub(crate) dir: PathBuf,
        pub(crate) me: [u8; 32],
    }

    impl HostServices for StoreHost {
        fn settings_get_str(&self, key: &str) -> Option<String> { NoHost.settings_get_str(key) }
        fn devices_load(&self) -> Vec<(String, String)> { NoHost.devices_load() }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> Duration { NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { NoHost.channel_of(secret) }
        fn roster_snapshot_json(&self) -> Option<String> { NoHost.roster_snapshot_json() }
        fn fleet_rv_present(&self) -> bool { false }
        fn config_dir(&self) -> PathBuf { self.dir.clone() }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> { Some(self.me) }
        // A decision needs trusted time; the inert default (0) refuses.
        fn now_secs(&self) -> u64 { crate::access_store::now_utc_secs() }
    }

    /// The link as a peer presents it: `device` is the key its identity
    /// resolved to (`None`: none), `user` the user id it carries.
    pub(crate) fn link(host: Arc<dyn HostServices>, device: Option<[u8; 32]>, user: Option<[u8; 32]>) -> Link {
        Link {
            peer: None,
            info: serde_json::json!({"id": PID}),
            name: "untrusted display name".into(),
            uid: None,
            transport: None,
            workers: vec![],
            generation: 1,
            source: Default::default(),
            attempt: None,
            worker_sources: Default::default(),
            attempts: 0,
            trusted: false,
            expected_secret: None,
            lan_binding: None,
            verified_name: Some(NAME.to_string()),
            presence: Presence::Ready,
            direct: true,
            direct_route: "direct-quic".into(),
            established_at: None,
            peer_daemon: false,
            identity_device_pub: device,
            announced_device_pub: None,
            transport_id: crate::conn::next_transport_id(),
            pair_proof_answered_epoch: None,
            identity_user_pub: user,
            identity_binding: BindingStrength::Proven,
            identity_state: IdentityState::Resolved,
            identity_cert_expires: Some(u64::MAX),
            identity_proven_fps: None,
            principal_kind: PrincipalKind::OwnerDevice,
            host,
        }
    }

    /// The `Conn` and its loopback socket (keep the socket alive for the test).
    pub(crate) async fn conn_with(host: Arc<dyn HostServices>, link: Link) -> (Conn, tokio::net::TcpStream) {
        let (sio, far) = filament_signal::Client::loopback().await.unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut conn = Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9",
            sio,
            tx,
            "me".into(),
            false,
            None,
            false,
            false,
            Arc::new(NoLog),
            host,
        );
        conn.links.insert(PID.into(), link);
        (conn, far)
    }
}

#[cfg(test)]
mod tests {
    use super::link_fixture::{conn_with, link, StoreHost, PID};
    use super::*;
    use crate::access_gate::test_store::TestMesh;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::sync::Arc;
    use tunlion_objects::Object;

    fn key() -> [u8; 32] {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap().public_key().as_ref().try_into().unwrap()
    }

    struct Rig {
        mesh: TestMesh,
        peer: [u8; 32],
    }

    impl Rig {
        fn new() -> Rig {
            let peer = key();
            Rig { mesh: TestMesh::new(key(), &[peer]), peer }
        }
        fn host(&self) -> Arc<dyn HostServices> {
            Arc::new(StoreHost { dir: self.mesh.dir.clone(), me: self.mesh.me })
        }
        async fn gate(&self, device: Option<[u8; 32]>, user: Option<[u8; 32]>) -> ShellGate {
            let host = self.host();
            let (conn, _far) = conn_with(host.clone(), link(host, device, user)).await;
            shell_gate(&conn, PID)
        }
    }

    #[tokio::test]
    async fn the_daemon_shell_gate_opens_only_on_a_held_grant() {
        let rig = Rig::new();
        let refused = rig.gate(Some(rig.peer), None).await;
        assert!(!refused.allowed(), "no grant: refused");
        assert_eq!(refused.verdict.reason, tunlion_access::Reason::NoGrant);
        assert!(refused.refusal().reason.contains("not granted"), "{}", refused.refusal().reason);
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let allowed = rig.gate(Some(rig.peer), None).await;
        assert!(allowed.allowed(), "a held grant allows");
        assert_eq!(allowed.device_pub, Some(rig.peer));
        // A grant for another verb opens nothing else.
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Files);
        assert!(!rig.gate(Some(rig.peer), None).await.allowed());
    }

    /// A link met on an access channel: no pair, no certificate, no proved
    /// name; only the key a verified overlay announce proved on it.
    async fn announced_gate(rig: &Rig, announced: [u8; 32]) -> ShellGate {
        let host = rig.host();
        let mut l = link(host.clone(), None, None);
        l.verified_name = None;
        l.identity_binding = filament_cap::capability::BindingStrength::None;
        l.identity_state = filament_cap::capability::IdentityState::Pending;
        l.announced_device_pub = Some(announced);
        let (conn, _far) = conn_with(host, l).await;
        shell_gate(&conn, PID)
    }

    /// The engine decides a link known only by its announced key exactly as
    /// it decides any other: a grant allows, no grant refuses, and the key
    /// being known grants nothing by itself.
    #[tokio::test]
    async fn a_link_known_by_its_announced_key_is_decided_by_the_engine() {
        let rig = Rig::new();
        let refused = announced_gate(&rig, rig.peer).await;
        assert!(!refused.allowed(), "known, not granted: refused");
        assert_eq!(refused.device_pub, Some(rig.peer));
        assert_eq!(refused.verdict.reason, tunlion_access::Reason::NoGrant);
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let allowed = announced_gate(&rig, rig.peer).await;
        assert!(allowed.allowed(), "the grant for that key allows");
        // Another announced key is not the granted one.
        assert!(!announced_gate(&rig, key()).await.allowed());
    }

    #[tokio::test]
    async fn a_freeze_closes_the_daemon_shell_gate_over_a_grant() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        assert!(rig.gate(Some(rig.peer), None).await.allowed());
        rig.mesh.owner(Object::Freeze { device: rig.peer });
        let frozen = rig.gate(Some(rig.peer), None).await;
        assert!(!frozen.allowed());
        assert_eq!(frozen.verdict.reason, tunlion_access::Reason::Freeze);
        assert_eq!(frozen.refusal().code, crate::refusal::Code::CertRevoked);
    }

    #[tokio::test]
    async fn a_user_id_alone_never_opens_the_daemon_shell_gate() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        // The link carries a user id (the granted device's key, this device's
        // own key, an owner id) but no authenticated device key.
        for user in [Some(rig.peer), Some(rig.mesh.me), Some([0x33; 32])] {
            let g = rig.gate(None, user).await;
            assert!(!g.allowed(), "a user id is not a device key: {user:?}");
            assert_eq!(g.device_pub, None);
        }
        // Another device's key is not the granted one.
        assert!(!rig.gate(Some(key()), Some(rig.peer)).await.allowed());
    }

    /// Hold the rig's `access.lock` as another process would.
    fn hold_lock(rig: &Rig) -> crate::access_store::AccessLock {
        crate::access_store::AccessLock::acquire(&rig.mesh.dir.join("access").join("access.lock")).unwrap()
    }

    /// The same granted store: allowed while free, refused while busy (so the
    /// refusal is the busy store's, not an empty one's), allowed again once
    /// free; a recheck while busy gets no answer, so an open terminal stays.
    #[tokio::test]
    async fn a_granted_admission_is_refused_only_while_the_store_is_busy() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        assert!(rig.gate(Some(rig.peer), None).await.allowed(), "granted, store free: allowed");
        let host = rig.host();
        let (conn, _far) = conn_with(host.clone(), link(host.clone(), Some(rig.peer), None)).await;
        let scope = TerminalSessionScope::capture(&conn, PID);
        let held = hold_lock(&rig);
        let at = std::time::Instant::now();
        assert!(!rig.gate(Some(rig.peer), None).await.allowed(), "granted, store busy: refused");
        assert!(at.elapsed() < crate::access_store::DECISION_WAIT + std::time::Duration::from_secs(2), "{:?}", at.elapsed());
        assert!(!scope.withdrawn(host.as_ref()), "a recheck while busy keeps the terminal");
        drop(held);
        assert!(rig.gate(Some(rig.peer), None).await.allowed(), "store free again: allowed");
        assert!(!scope.withdrawn(host.as_ref()));
    }

    /// A revoke written by the lock's holder: no recheck while the lock is
    /// held ends the terminal (no answer), and the first one after it is
    /// released does.
    #[tokio::test]
    async fn a_revoke_written_under_a_held_lock_ends_the_terminal_on_the_first_recheck_after() {
        let rig = Rig::new();
        let grant = rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let host = rig.host();
        let (conn, _far) = conn_with(host.clone(), link(host.clone(), Some(rig.peer), None)).await;
        let scope = TerminalSessionScope::capture(&conn, PID);
        assert!(!scope.withdrawn(host.as_ref()));
        let held = hold_lock(&rig);
        assert!(!scope.withdrawn(host.as_ref()), "busy: no answer, the terminal stays");
        // The holder writes the revoke and lets go.
        drop(held);
        rig.mesh.owner(Object::Revoke { grant });
        assert!(scope.withdrawn(host.as_ref()), "the first recheck after the release ends it");
    }

    /// A temporary session's veto on a busy store: an admission refuses
    /// (`NoChain`), a recheck has no answer (`Err`), and no veto once free.
    #[tokio::test]
    async fn the_agreement_veto_refuses_an_admission_and_gives_a_recheck_no_answer_while_busy() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let host = rig.host();
        let cache = crate::access_store::SharedAccessStore::new();
        let verb = Some(tunlion_access::Verb::Shell);
        assert_eq!(crate::access::agreement_veto(host.as_ref(), &cache, &rig.peer, verb), None);
        let held = hold_lock(&rig);
        assert_eq!(
            crate::access::agreement_veto(host.as_ref(), &cache, &rig.peer, verb),
            Some(tunlion_access::Reason::Busy),
            "an admission refuses on a busy store"
        );
        assert_eq!(
            crate::access::agreement_veto_or_busy(host.as_ref(), &cache, &rig.peer, verb),
            Err(crate::access_gate::StoreBusy),
            "a recheck has no answer"
        );
        drop(held);
        assert_eq!(crate::access::agreement_veto_or_busy(host.as_ref(), &cache, &rig.peer, verb), Ok(None));
    }

    /// Every prefix of an announce is decided in ONE wait for the store: N
    /// prefixes on a busy store cost one bound, not N, and answer busy (the
    /// caller keeps its routes) rather than "none granted".
    #[tokio::test]
    async fn every_advertised_prefix_is_decided_in_one_bounded_wait() {
        let rig = Rig::new();
        let host = rig.host();
        let cache = crate::access_store::SharedAccessStore::new();
        let cidrs: Vec<String> = (0..8).map(|i| format!("10.{i}.0.0/24")).collect();
        let free = crate::access_gate::routes_via(host.as_ref(), &cache, Some(rig.peer), &cidrs);
        assert_eq!(free, Ok(vec![false; 8]), "no route grant: none granted");
        let held = hold_lock(&rig);
        let at = std::time::Instant::now();
        let busy = crate::access_gate::routes_via(host.as_ref(), &cache, Some(rig.peer), &cidrs);
        let took = at.elapsed();
        assert_eq!(busy, Err(crate::access_gate::StoreBusy), "busy is no answer, not none granted");
        assert!(took < crate::access_store::DECISION_WAIT + std::time::Duration::from_secs(2), "one bound for all eight: {took:?}");
        drop(held);
    }

    /// A recheck on a busy store waits on a blocking thread, not on the
    /// runtime's: on a single-threaded runtime another task keeps running
    /// through the whole wait, and the recheck has no answer (the terminal
    /// stays). Once the store is free a revoke is seen.
    #[tokio::test(flavor = "current_thread")]
    async fn a_recheck_on_a_busy_store_does_not_hold_the_runtime() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let rig = Rig::new();
        let grant = rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let host = rig.host();
        let (conn, _far) = conn_with(host.clone(), link(host.clone(), Some(rig.peer), None)).await;
        let scope = TerminalSessionScope::capture(&conn, PID);
        const TICK: std::time::Duration = std::time::Duration::from_millis(50);
        let ticks = std::sync::Arc::new(AtomicUsize::new(0));
        let t = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(TICK).await;
                t.fetch_add(1, Ordering::Relaxed);
            }
        });
        let held = hold_lock(&rig);
        assert_eq!(scope.withdrawn_off_thread(host.clone()).await, None, "busy: no answer");
        // The busy recheck waits the whole DECISION_WAIT. Had it held the
        // only runtime thread, the ticker would not have run at all; running
        // through the wait, it ticks about DECISION_WAIT / TICK times. Half
        // of that leaves room for a loaded box and still needs the runtime
        // free for most of the wait.
        let n = ticks.load(Ordering::Relaxed);
        let whole = (crate::access_store::DECISION_WAIT.as_millis() / TICK.as_millis()) as usize;
        assert!(n >= whole / 2, "the runtime kept running through the wait ({n} ticks, at least {} expected)", whole / 2);
        drop(held);
        rig.mesh.owner(Object::Revoke { grant });
        assert!(scope.withdrawn_off_thread(host.clone()).await.is_some_and(|why| why.contains("not granted")));
        ticker.abort();
    }

    /// A device in lockdown says so even while its access store is busy:
    /// lockdown is its own setting, checked before the store is read, never
    /// "does not know yours" or "busy". Per test thread (LOCKDOWN_T).
    #[tokio::test(flavor = "current_thread")]
    async fn lockdown_is_the_refusal_even_while_the_store_is_busy() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let held = hold_lock(&rig);
        access_gate::set_lockdown(true);
        let g = rig.gate(Some(rig.peer), None).await;
        let veto = crate::access::agreement_veto(
            rig.host().as_ref(),
            &SharedAccessStore::new(),
            &rig.peer,
            Some(Verb::Shell),
        );
        access_gate::set_lockdown(false);
        drop(held);
        assert!(!g.allowed());
        assert_eq!(g.verdict.reason, Reason::Lockdown);
        assert_eq!(g.verdict.text("shell"), "shell refused: this device is in lockdown");
        assert!(!g.refusal().reason.contains("does not know"), "{}", g.refusal().reason);
        assert_eq!(veto, Some(Reason::Lockdown));
    }

    /// A busy store with no lockdown refuses with its own reason and plain
    /// words, never as an unknown device; its wire code is `busy`, and it
    /// files no request.
    #[tokio::test]
    async fn a_busy_store_refuses_as_busy_never_as_an_unknown_device() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let held = hold_lock(&rig);
        let g = rig.gate(Some(rig.peer), None).await;
        let veto = crate::access::agreement_veto(
            rig.host().as_ref(),
            &SharedAccessStore::new(),
            &rig.peer,
            Some(Verb::Shell),
        );
        drop(held);
        assert_eq!(g.verdict.reason, Reason::Busy);
        assert_eq!(g.verdict.text("shell"), "shell refused: this device is busy, try again in a moment");
        let r = g.refusal();
        assert_eq!(r.code, crate::refusal::Code::Busy);
        assert!(!r.reason.contains("does not know"), "{}", r.reason);
        assert_eq!(crate::refusal::code_from_reason(&r.reason), Some(crate::refusal::Code::Busy));
        assert!(!crate::refusal::files_a_request(Some(Reason::Busy)));
        assert_eq!(veto, Some(Reason::Busy));
    }

    #[tokio::test]
    async fn a_terminal_is_withdrawn_when_its_grant_is_revoked() {
        let rig = Rig::new();
        let grant = rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let host = rig.host();
        let (conn, _far) = conn_with(host.clone(), link(host.clone(), Some(rig.peer), None)).await;
        let scope = TerminalSessionScope::capture(&conn, PID);
        assert!(!scope.withdrawn(host.as_ref()));
        rig.mesh.owner(Object::Revoke { grant });
        assert!(scope.withdrawn(host.as_ref()), "the revoked grant ends the terminal");
        assert!(scope.withdrawn_reason(host.as_ref()).contains("not granted"));
    }
}
