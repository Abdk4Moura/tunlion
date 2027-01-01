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
    /// This device's petname for the peer, when the link named it: the name
    /// its requests are filed under (the refusal's `as`).
    pub device: Option<String>,
    /// The peer as the owner's devices list it ([`Conn::link_shown_name`]),
    /// for the refusal's words only.
    pub shown: Option<String>,
    /// The device key the link authenticated.
    pub device_pub: Option<[u8; 32]>,
    pub verdict: Verdict,
    /// What the owner's grants say about the accounts this peer may log in as.
    pub cover: tunlion_access::ShellCover,
    /// True when the peer presented a non-self certificate whose `user_pub`
    /// does not match this device's current registry owner authority.
    pub stale_cert: bool,
}

impl ShellGate {
    pub fn allowed(&self) -> bool {
        self.verdict.allowed
    }

    /// The refusal the initiator is sent.
    pub fn refusal(&self) -> Refusal {
        if !self.verdict.allowed
            && self.stale_cert
            && matches!(self.verdict.reason, Reason::NoChain | Reason::FailClosed)
        {
            return Refusal::new(crate::refusal::Code::StaleCert, self.device.clone());
        }
        Refusal::from_verdict_named(self.verdict, "shell", self.device.clone(), self.shown.clone())
    }
}

/// Ask the engine whether the peer on `pid` may open a shell here.
pub fn shell_gate(conn: &Conn, pid: &str) -> ShellGate {
    let link = conn.link(pid);
    let device = conn.link_peer_name(pid);
    let shown = conn.link_shown_name(pid);
    let device_pub = conn.authenticated_device_key(pid);
    let stale_cert = link
        .and_then(|l| {
            let peer_user = l.identity_user_pub?;
            // claimed_key: the cert check compares the key the link CLAIMS with its user key (one key = the owner device); no decision rests on it.
            if l.claimed_key() == Some(peer_user) {
                return None;
            }
            let own_user = conn.host.owner_pub().or_else(|| {
                let dir = conn.host.config_dir();
                (!dir.as_os_str().is_empty())
                    .then(|| crate::recv::store::DeviceStore::open(&dir).owner_pub_for_resources(None))
                    .flatten()
            })?;
            Some(peer_user != own_user)
        })
        .unwrap_or(false);
    let mut gate = shell_gate_for_key(conn.host.as_ref(), conn.access_cache(), device_pub, device);
    gate.stale_cert = stale_cert;
    gate.shown = shown;
    gate
}

/// The shell decision for a device known only by its key (the built-in ssh
/// server knows the peer by the overlay address its packets came from, which
/// derives from its key): the same engine question [`shell_gate`] asks for a
/// link. `device` is this device's name for it, display only.
pub fn shell_gate_for_key(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    device_pub: Option<[u8; 32]>,
    device: Option<String>,
) -> ShellGate {
    // The decision and the accounts it covers, over one store snapshot and
    // one translation of it for the engine: this runs on the daemon's loop
    // for every shell-class open.
    let (verdict, cover) = access_gate::shell_decision_for(host, cache, device_pub);
    ShellGate { device, shown: None, device_pub, verdict, cover, stale_cert: false }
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
            name: conn.link_peer_name(pid),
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
    pub async fn withdrawn_off_thread(&self, host: std::sync::Arc<dyn HostServices>) -> Option<Refusal> {
        let me = self.clone();
        crate::sim_rt::run_blocking(move || {
            let v = access_gate::decide_for_recheck(host.as_ref(), &me.cache, me.device, &access_gate::use_ask(Verb::Shell))?;
            (!v.allowed).then(|| Refusal::from_verdict(v, "shell", me.name.clone()))
        })
        .await
        .ok()
        .flatten()
    }

    /// Why a withdrawn terminal closes, in the engine's words.
    pub fn withdrawn_reason(&self, host: &dyn HostServices) -> Refusal {
        let v = self.verdict(host);
        if v.allowed {
            // Raced with a grant: report the generic withdrawal, never "allowed".
            return Refusal::from_verdict(Verdict::refused(Reason::NoGrant), "shell", self.name.clone());
        }
        Refusal::from_verdict(v, "shell", self.name.clone())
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
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { NoHost.pairings() }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> Duration { NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { NoHost.channel_of(secret) }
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
            generation: 1,
            source: Default::default(),
            attempt: None,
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

    /// An admission decides and finds the accounts the grant covers over one
    /// translation of the store for the engine. It translated the store twice
    /// (once to decide, once for the cover), on the daemon's loop, for every
    /// warm `exec`: with a fleet-sized log 16-23 ms of the loop's CPU on a CI
    /// runner, a pass at the edge of its 25 ms budget.
    #[tokio::test]
    async fn an_admission_translates_the_store_once() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let host = rig.host();
        let (conn, _far) = conn_with(host.clone(), link(host, Some(rig.peer), None)).await;
        let before = crate::access_store::bridges_in_process();
        let gate = crate::access_store::with_own_translations(|| shell_gate(&conn, PID));
        let translated = crate::access_store::bridges_in_process() - before;
        assert!(gate.allowed(), "a held grant allows");
        assert_eq!(translated, 1, "the admission translated the store {translated} times");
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

    /// A member known only by its key has a name for a refusal and for an ask:
    /// its key name, from the one naming path (`Conn::link_peer_name`). Without
    /// one, `ask_subject` found no subject and an ask by such a member (an
    /// `exec --request` from a device the owner made) was never filed.
    /// The account a shell opens as is the machine's lend set intersected with
    /// what the owner's live grants cover, decided from the real gate: a grant
    /// that names none covers the default account only, a wildcard never root.
    #[tokio::test]
    async fn the_gate_carries_the_owners_account_say_into_the_login_decision() {
        use crate::shell::admit::login_for;
        use tunlion_objects::Accounts;
        let root_daemon = ("root".to_string(), true);
        let lent = Some("builder,alice,root".to_string());
        // A plain shell grant: the default account only (builder, never root).
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let g = announced_gate(&rig, rig.peer).await;
        assert_eq!(login_for(&root_daemon, None, &g, &lent, "build-1").unwrap().account, "builder");
        assert!(login_for(&root_daemon, Some("alice"), &g, &lent, "build-1").is_err(), "alice is not covered");
        // Any: any lent account, root excluded, for an owner's own device.
        let rig = Rig::new();
        rig.mesh.grant_as(rig.peer, tunlion_objects::Verb::Shell, Some(Accounts::Any));
        let g = announced_gate(&rig, rig.peer).await;
        assert!(g.cover.owner_device, "the rig's peer is one of the owner's devices");
        assert_eq!(login_for(&root_daemon, Some("alice"), &g, &lent, "build-1").unwrap().account, "alice");
        assert!(matches!(
            login_for(&root_daemon, Some("root"), &g, &lent, "build-1").unwrap_err().reason.as_str(),
            r if r.contains("your grant does not cover root")
        ));
        // Named, root by name.
        let rig = Rig::new();
        rig.mesh.grant_as(rig.peer, tunlion_objects::Verb::Shell, Accounts::named(["root"]));
        let g = announced_gate(&rig, rig.peer).await;
        assert_eq!(login_for(&root_daemon, Some("root"), &g, &lent, "build-1").unwrap().account, "root");
        // The machine's lock: not lent is refused whatever the grant says.
        let r = login_for(&root_daemon, Some("bob"), &g, &lent, "build-1").unwrap_err();
        assert_eq!(r.reason, "build-1 does not lend bob: it lends only builder, alice, root");
    }

    #[tokio::test]
    async fn a_member_known_only_by_its_key_may_ask() {
        let rig = Rig::new();
        let g = announced_gate(&rig, rig.peer).await;
        let r = g.refusal();
        assert_eq!(r.as_name.as_deref(), Some(crate::device_ref::DeviceRef::for_key(&rig.peer, None).key_name.as_str()));
        assert!(crate::shell::off::ask_subject(&r).is_some(), "an ask by a key-named member has a subject: {r:?}");
        // Its words name it as the owner's devices list it (the name its
        // presence said, display only); its requests stay under its key.
        assert!(r.reason.contains("'untrusted display name'"), "{}", r.reason);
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

    /// A busy store's refusal says it is busy, in the refusal table's words
    /// and with its own code, never "this device does not know yours": that
    /// sent the owner after an enrolment that was fine (dovm's `exec mac`,
    /// 2026-12-19) for what was a lock held a moment.
    #[tokio::test]
    async fn a_busy_store_refusal_says_busy() {
        let rig = Rig::new();
        rig.mesh.grant(rig.peer, tunlion_objects::Verb::Shell);
        let held = hold_lock(&rig);
        let gate = rig.gate(Some(rig.peer), None).await;
        drop(held);
        assert!(!gate.allowed());
        assert_eq!(gate.verdict.reason, Reason::Busy, "a busy store refused as {:?}", gate.verdict.reason);
        let r = gate.refusal();
        assert_eq!(r.code, crate::refusal::Code::Busy, "{r:?}");
        assert!(r.reason.contains(crate::refusal::BUSY_REASON), "{}", r.reason);
        assert!(!r.reason.contains("does not know yours"), "{}", r.reason);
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

    /// A temporary session's veto on a busy store: an ADMISSION refuses
    /// (`Busy`) while a writer holds the lock, the snapshot's outcome
    /// is not the store's yet, while a recheck keeps its last answer
    /// from the published snapshot.
    #[tokio::test]
    async fn the_agreement_veto_refuses_an_admission_while_busy() {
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
            "an admission refuses on a busy store, as busy"
        );
        assert_eq!(
            crate::access::agreement_veto_or_busy(host.as_ref(), &cache, &rig.peer, verb),
            Ok(None),
            "a recheck keeps its last answer from the snapshot"
        );
        drop(held);
        assert_eq!(crate::access::agreement_veto_or_busy(host.as_ref(), &cache, &rig.peer, verb), Ok(None));
    }

    /// Every prefix of an announce is decided from the snapshot at once:
    /// N prefixes on a busy store cost no wait at all and answer from the
    /// published revision, rather than "none granted" behind a refusal.
    #[tokio::test]
    async fn every_advertised_prefix_is_decided_from_the_snapshot_at_once() {
        let rig = Rig::new();
        let host = rig.host();
        let cache = crate::access_store::SharedAccessStore::new();
        let cidrs: Vec<String> = (0..8).map(|i| format!("10.{i}.0.0/24")).collect();
        let free = crate::access_gate::route_ranks_via(host.as_ref(), &cache, Some(rig.peer), &cidrs);
        assert_eq!(free, Ok(vec![0; 8]), "no route grant: none granted");
        let held = hold_lock(&rig);
        let at = std::time::Instant::now();
        let busy = crate::access_gate::route_ranks_via(host.as_ref(), &cache, Some(rig.peer), &cidrs);
        let took = at.elapsed();
        assert_eq!(busy, Ok(vec![0; 8]), "the snapshot answers for all eight");
        assert!(took < std::time::Duration::from_secs(1), "no wait for all eight: {took:?}");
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
        let ticks = std::sync::Arc::new(AtomicUsize::new(0));
        let t = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                t.fetch_add(1, Ordering::Relaxed);
            }
        });
        let held = hold_lock(&rig);
        assert_eq!(scope.withdrawn_off_thread(host.clone()).await, None, "busy: no answer");
        // The wait itself exists only in a real build: a simulation build
        // (`access_store::poll_until`) makes one lock attempt and answers busy
        // at once, so there is no wait for the runtime to be held across.
        #[cfg(not(feature = "sim"))]
        {
            let n = ticks.load(Ordering::Relaxed);
            assert!(n >= 20, "the runtime kept running through the wait ({n} ticks)");
        }
        #[cfg(feature = "sim")]
        let _ = &ticks;
        drop(held);
        rig.mesh.owner(Object::Revoke { grant });
        // End now on a live grant: said as ended by its owner.
        assert!(scope.withdrawn_off_thread(host.clone()).await.is_some_and(|why| {
            crate::refusal::grant_ended_from_reason(&why.reason) == Some(("shell".to_string(), crate::access_gate::GrantEnded::ByOwner))
        }));
        ticker.abort();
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
        assert_eq!(
            crate::refusal::grant_ended_from_reason(&scope.withdrawn_reason(host.as_ref()).reason),
            Some(("shell".to_string(), crate::access_gate::GrantEnded::ByOwner)),
            "a revoked live grant reads as ended by its owner, not as never granted"
        );
    }
}

#[cfg(test)]
mod missing_grant_tests {
    use super::*;
    use crate::refusal::Code;

    fn gate(reason: Reason, stale_cert: bool) -> ShellGate {
        ShellGate {
            cover: tunlion_access::ShellCover { accounts: Vec::new(), owner_device: false },
            device: Some("build-2".into()),
            shown: None,
            device_pub: Some([1; 32]),
            verdict: Verdict { allowed: false, reason, until: None, ended: None, ended_on: None, rule: None },
            stale_cert,
        }
    }

    /// A device the engine knows but that holds no shell grant is refused for
    /// the missing grant, whatever certificate its link presented: the engine
    /// found the device, so the certificate is not why. The stale-certificate
    /// text is for a device the engine cannot place at all.
    #[test]
    fn a_missing_grant_says_a_missing_grant_even_when_the_certificate_is_from_another_authority() {
        assert_eq!(gate(Reason::NoGrant, true).refusal().code, Code::NotGranted);
        assert_eq!(gate(Reason::NoGrant, false).refusal().code, Code::NotGranted);
        assert_eq!(gate(Reason::NoChain, true).refusal().code, Code::StaleCert, "no chain at all: the certificate is the question");
    }
}
