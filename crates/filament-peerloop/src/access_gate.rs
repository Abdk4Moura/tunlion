//! Every daemon access decision: shell, exec, folders (mount, sync), files and
//! forwards. One question to the engine (`tunlion_access::Engine`) over the
//! verified objects this device holds (docs/design-access.md sections 3, 17
//! and 18). Nothing else allows: no capability file, no grant set, no pair
//! secret, no launch flag and no user id.
//!
//! The peer is named only by the device key its link authenticated. A link
//! that carries a user id but no authenticated device key is asked about as
//! nobody, and nobody is granted anything.

use std::collections::BTreeMap;

use tunlion_access::{Ask, Engine, Ports, Reason, Service, Verb};
use tunlion_objects::{DeviceKey, Store};

use crate::access_store::{self, LocalState, PersistentAccessStore, SharedAccessStore};
use crate::conn::{Conn, Link};
use crate::host::HostServices;

/// The engine's answer for one ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub allowed: bool,
    pub reason: Reason,
    /// When an allow by grant ends (UTC seconds); `None` for a refusal, an
    /// allow with no end, and an allow that rests on no grant.
    pub until: Option<u64>,
}

impl Verdict {
    pub fn refused(reason: Reason) -> Self {
        Verdict { allowed: false, reason, until: None }
    }

    /// The refusal as one plain sentence for the initiator. Pure.
    pub fn text(&self, what: &str) -> String {
        let why = match self.reason {
            Reason::Grant | Reason::Lan | Reason::Exception => return format!("{what} allowed"),
            Reason::Freeze => "this device or yours is frozen or removed",
            Reason::Cascade => "the grant or introduction it rested on has ended",
            Reason::NoChain => "this device does not know yours",
            Reason::FailClosed => "this device has not heard from its mesh recently",
            Reason::Outsider => "outside devices route nothing",
            Reason::NoGrant => "no grant allows it",
            Reason::Expose => "that port is not shared",
            Reason::Never => "switched off on this device",
            Reason::OwnerShell => "owner devices are closed to shell",
        };
        format!("{what} refused: {why}")
    }
}

/// What a daemon path asks, in the engine's words.
pub fn use_ask(verb: Verb) -> Ask {
    Ask::Use(verb)
}

/// A forward to `port` on this device. Pure.
pub fn connect_ask(port: u16) -> Ask {
    Ask::Connect(Service::Port(port))
}

/// Decide from a verified store snapshot. Pure: no I/O, no clock read.
///
/// This device's own ports are reported as `Any`: whether something listens
/// is the host network stack's answer when the stream opens.
pub fn decide_in(
    store: &Store,
    local: &LocalState,
    self_key: &DeviceKey,
    peer: &DeviceKey,
    ask: &Ask,
    clock_now: u64,
) -> Verdict {
    let now = access_store::effective_now(clock_now, store, Some(self_key), local);
    let me = access_store::device_id(self_key);
    let listening = BTreeMap::from([(me.clone(), Ports::Any)]);
    let b = access_store::bridge_store(
        store,
        Some(self_key),
        local,
        listening,
        BTreeMap::new(),
        Vec::new(),
        now,
    );
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let them = access_store::device_id(peer);
    let (allowed, reason) = engine.decide(&me, &them, ask);
    let until = if allowed && reason == Reason::Grant {
        engine
            .grant_until(&me, &them, ask)
            .filter(|t| *t != tunlion_access::FOREVER)
            .map(|t| t.max(0) as u64)
    } else {
        None
    };
    Verdict { allowed, reason, until }
}

/// The device key this link authenticated, or `None`.
///
/// Authenticated means the identity resolved and was either proven by
/// possession on this link or bound to the record the link's pair proof
/// named. A user id is never a device key and never stands in for one: it is
/// not even an input here.
pub fn peer_device_key(link: &Link) -> Option<DeviceKey> {
    authenticated_key(
        link.identity_state == filament_cap::capability::IdentityState::Resolved,
        link.identity_binding == filament_cap::capability::BindingStrength::Proven || link.trusted,
        link.identity_device_pub,
    )
}

/// The pure rule behind [`peer_device_key`].
pub fn authenticated_key(resolved: bool, bound: bool, device: Option<DeviceKey>) -> Option<DeviceKey> {
    if resolved && bound { device } else { None }
}

/// May this device route all of `cidr` through `via`, the device that
/// advertised it? A route grant on `via` from this device must contain it.
/// Pure over a store snapshot.
pub fn route_via_in(
    store: &Store,
    local: &LocalState,
    self_key: &DeviceKey,
    via: &DeviceKey,
    cidr: &str,
    clock_now: u64,
) -> bool {
    let Ok(norm) = filament_cap::capability::normalize_cidr(cidr) else { return false };
    let Ok(prefix) = norm.parse::<tunlion_access::Prefix>() else { return false };
    let now = access_store::effective_now(clock_now, store, Some(self_key), local);
    let b = access_store::bridge_store(store, Some(self_key), local, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    engine.route_prefix_allowed(&access_store::device_id(via), &access_store::device_id(self_key), prefix)
}

/// [`route_via_in`] against the store this device holds. No store or no
/// authenticated key for `via`: not allowed.
pub fn route_via(host: &dyn HostServices, cache: &SharedAccessStore, via: Option<DeviceKey>, cidr: &str) -> bool {
    let (Some(via), Some(self_key)) = (via, host.device_pubkey_bytes()) else { return false };
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return false;
    }
    let now = host.now_secs();
    cache
        .with_store(&dir, |ps| Ok(route_via_in(ps.store(), ps.local_state(), &self_key, &via, cidr, now)))
        .unwrap_or(false)
}

/// Ask the store this device holds. No store, no device key, or a store that
/// cannot be read: refused.
pub fn decide_for(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    peer: Option<DeviceKey>,
    ask: &Ask,
) -> Verdict {
    let Some(peer) = peer else { return Verdict::refused(Reason::NoChain) };
    if locally_refused(host, &peer) {
        return Verdict::refused(Reason::Freeze);
    }
    let Some(self_key) = host.device_pubkey_bytes() else { return Verdict::refused(Reason::NoChain) };
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return Verdict::refused(Reason::NoChain);
    }
    let now = host.now_secs();
    cache
        .with_store(&dir, |ps| Ok(decide_in(ps.store(), ps.local_state(), &self_key, &peer, ask, now)))
        .unwrap_or(Verdict::refused(Reason::NoChain))
}

/// The engine verb an approved request names, in the request queue's words
/// (`transfer`, `mount`, `shell`). Pure.
pub fn verb_of_request(capability: &str) -> Option<Verb> {
    match capability {
        "transfer" | "files" => Some(Verb::Files),
        "mount" | "folders" => Some(Verb::Folders),
        "shell" => Some(Verb::Shell),
        _ => None,
    }
}

/// What `subject` holds here for `verb` right now: `None` when nothing allows
/// it, `Some(None)` when it has no end, `Some(Some(t))` until `t`.
pub fn held_until(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    subject: DeviceKey,
    verb: Verb,
) -> Option<Option<u64>> {
    let v = decide_for(host, cache, Some(subject), &use_ask(verb));
    v.allowed.then_some(v.until)
}

fn object_verb(verb: Verb) -> tunlion_objects::Verb {
    match verb {
        Verb::Files => tunlion_objects::Verb::Files,
        Verb::Folders => tunlion_objects::Verb::Folders,
        Verb::Shell => tunlion_objects::Verb::Shell,
    }
}

/// The grant on `self_key` to `subject` for `verb`, as this device writes it.
fn here_grant(self_key: DeviceKey, subject: DeviceKey, verb: Verb, until: Option<u64>) -> tunlion_objects::Grant {
    tunlion_objects::Grant {
        from: tunlion_objects::Grantee::Device(subject),
        verb: tunlion_objects::GrantVerb::Use(object_verb(verb)),
        target: tunlion_objects::Target::Device(self_key),
        until,
    }
}

fn sign_device(
    object: tunlion_objects::Object,
    self_key: DeviceKey,
    sign: &dyn Fn(&[u8]) -> Result<[u8; 64], String>,
) -> Result<tunlion_objects::Signed, String> {
    let mut err = None;
    let signed = tunlion_objects::Signed::sign(object, tunlion_objects::PublicKey::ed25519(self_key), |m| match sign(m) {
        Ok(sig) => sig.to_vec(),
        Err(e) => {
            err = Some(e);
            Vec::new()
        }
    });
    match err {
        Some(e) => Err(format!("device signing failed: {e}")),
        None => Ok(signed),
    }
}

/// [`held_until`] for a process that is not the daemon: opens the store in
/// `config_dir` directly.
pub fn held_until_in_dir(
    config_dir: &std::path::Path,
    self_key: DeviceKey,
    subject: DeviceKey,
    verb: Verb,
    clock_now: u64,
) -> Option<Option<u64>> {
    if !PersistentAccessStore::has_files(config_dir) {
        return None;
    }
    let ps = PersistentAccessStore::open(config_dir).ok()?;
    let v = decide_in(ps.store(), ps.local_state(), &self_key, &subject, &use_ask(verb), clock_now);
    v.allowed.then_some(v.until)
}

/// Does the store in `config_dir` hold any grant of a shell that could name
/// this device (on it, on a group, or on everything)? Not a decision: a hint
/// for setting up what a shell needs (the ssh CA trust) before the first one
/// is asked for. Each open is still decided by the engine.
pub fn may_serve_shells(config_dir: &std::path::Path, self_key: DeviceKey) -> bool {
    if !PersistentAccessStore::has_files(config_dir) {
        return false;
    }
    let Ok(ps) = PersistentAccessStore::open(config_dir) else { return false };
    let any = ps.store().iter().any(|(_, s)| match &s.object {
        tunlion_objects::Object::Grant(g) => {
            g.verb == tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Shell)
                && match &g.target {
                    tunlion_objects::Target::Device(d) => *d == self_key,
                    _ => true,
                }
        }
        _ => false,
    });
    any
}

/// Sign, with this device's key, a grant on this device to `subject` for
/// `verb` until `until`, and record it. Device layer (design section 3, rule
/// 2): a device grants only on its own side.
pub fn grant_here_in(
    ps: &mut PersistentAccessStore,
    self_key: DeviceKey,
    sign: &dyn Fn(&[u8]) -> Result<[u8; 64], String>,
    subject: DeviceKey,
    verb: Verb,
    until: Option<u64>,
) -> Result<(), String> {
    let signed = sign_device(
        tunlion_objects::Object::Grant(here_grant(self_key, subject, verb, until)),
        self_key,
        sign,
    )?;
    ps.insert_signed(&signed).map(|_| ()).map_err(|e| e.to_string())
}

/// Revoke every grant this device signed on itself to `subject` for `verb`.
/// Returns how many were revoked. Grants signed with owner proof are not this
/// device's to revoke here; its never switch is the local "no".
pub fn revoke_here_in(
    ps: &mut PersistentAccessStore,
    self_key: DeviceKey,
    sign: &dyn Fn(&[u8]) -> Result<[u8; 64], String>,
    subject: DeviceKey,
    verb: Verb,
) -> Result<usize, String> {
    let me = tunlion_objects::PublicKey::ed25519(self_key);
    let want = here_grant(self_key, subject, verb, None);
    let targets: Vec<tunlion_objects::Hash> = ps
        .store()
        .iter()
        .filter_map(|(h, s)| match &s.object {
            tunlion_objects::Object::Grant(g)
                if s.signer == me && g.from == want.from && g.verb == want.verb && g.target == want.target =>
            {
                Some(*h)
            }
            _ => None,
        })
        .collect();
    let mut revoked = 0;
    for grant in targets {
        let signed = sign_device(tunlion_objects::Object::Revoke { grant }, self_key, sign)?;
        if let tunlion_objects::Inserted::New(_) = ps.insert_signed(&signed).map_err(|e| e.to_string())? {
            revoked += 1;
        }
    }
    Ok(revoked)
}

/// [`grant_here_in`] against the store this daemon holds.
pub fn grant_here(
    host: &dyn HostServices,
    cache: &SharedAccessStore,
    subject: DeviceKey,
    verb: Verb,
    until: Option<u64>,
) -> Result<(), String> {
    let self_key = host.device_pubkey_bytes().ok_or("this device has no device key")?;
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return Err("this device holds no access store (run `tunlion setup`, or join a mesh)".into());
    }
    let sign = |m: &[u8]| host.device_sign_bytes(m);
    cache
        .with_store(&dir, |ps| grant_here_in(ps, self_key, &sign, subject, verb, until).map_err(anyhow::Error::msg))
        .map_err(|e| e.to_string())
}

/// The decision for the peer on link `pid`.
pub fn decide_link(conn: &Conn, pid: &str, ask: &Ask) -> Verdict {
    let peer = conn.authenticated_device_key(pid);
    decide_for(conn.host.as_ref(), conn.access_cache(), peer, ask)
}

/// This device's own local refusals that are not signed objects: a key it
/// forgot or revoked in place (`devices forget`, the key block). They only
/// refuse; they never allow. Checked before the engine.
fn locally_refused(host: &dyn HostServices, peer: &DeviceKey) -> bool {
    host.cert_revoked_for(Some(peer))
}

/// A mesh whose store lives on disk in a fresh config directory, for tests
/// that drive the daemon's real decision path.
#[cfg(test)]
pub(crate) mod test_store {
    use super::*;
    use std::path::PathBuf;
    use tunlion_objects::{owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Object, Signed, Target};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    pub(crate) struct TestMesh {
        pub(crate) phrase: RecoveryPhrase,
        pub(crate) dir: PathBuf,
        /// This device.
        pub(crate) me: DeviceKey,
    }

    impl TestMesh {
        /// `me` and every one of `members` enrolled with owner proof, and this
        /// device heard from its mesh just now.
        pub(crate) fn new(me: DeviceKey, members: &[DeviceKey]) -> TestMesh {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("tunlion-test-mesh-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let m = TestMesh { phrase: RecoveryPhrase::generate().unwrap(), dir, me };
            PersistentAccessStore::open(&m.dir)
                .unwrap()
                .set_root(owner_fingerprint(&m.phrase.signing_key().public_key()))
                .unwrap();
            let cred = Credential {
                kind: CredKind::Phrase,
                key: m.phrase.signing_key().public_key(),
                label: "paper".into(),
                held_on: None,
            };
            m.owner(Object::Genesis { cred });
            m.owner(Object::Mesh { window: 24 * 3600, until: None });
            m.owner(Object::Enrol { device: me, until: None });
            for d in members {
                m.owner(Object::Enrol { device: *d, until: None });
            }
            PersistentAccessStore::open(&m.dir)
                .unwrap()
                .update_local_settings(|l| l.last_heard = access_store::now_utc_secs())
                .unwrap();
            m
        }

        /// Sign `o` with the phrase and record it; returns its hash.
        pub(crate) fn owner(&self, o: Object) -> tunlion_objects::Hash {
            let sk = self.phrase.signing_key();
            let signed = Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec());
            PersistentAccessStore::open(&self.dir).unwrap().insert_signed(&signed).unwrap();
            signed.hash()
        }

        /// An owner-signed grant on this device to `subject` for `verb`.
        pub(crate) fn grant(&self, subject: DeviceKey, verb: tunlion_objects::Verb) -> tunlion_objects::Hash {
            self.owner(Object::Grant(Grant {
                from: Grantee::Device(subject),
                verb: GrantVerb::Use(verb),
                target: Target::Device(self.me),
                until: None,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_objects::{
        owner_fingerprint, CredKind, Credential, Grant, GrantVerb, Grantee, Object, PublicKey, Signed, Target,
        Verb as ObjVerb,
    };
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    use tunlion_owner_proof::OwnerVerifier;

    struct Mesh {
        phrase: RecoveryPhrase,
        store: Store,
        me: DeviceKey,
        peer: DeviceKey,
    }

    fn key() -> DeviceKey {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        kp.public_key().as_ref().try_into().unwrap()
    }

    impl Mesh {
        fn new() -> Self {
            let phrase = RecoveryPhrase::generate().unwrap();
            let root = owner_fingerprint(&phrase.signing_key().public_key());
            let mut m = Mesh { store: Store::new(root), phrase, me: key(), peer: key() };
            let cred = Credential {
                kind: CredKind::Phrase,
                key: m.phrase.signing_key().public_key(),
                label: "paper".into(),
                held_on: None,
            };
            m.owner(Object::Genesis { cred });
            m.owner(Object::Mesh { window: 24 * 3600, until: None });
            m.owner(Object::Enrol { device: m.me, until: None });
            m.owner(Object::Enrol { device: m.peer, until: None });
            m
        }
        fn owner(&mut self, o: Object) {
            let sk = self.phrase.signing_key();
            let raw = Signed::sign(o, sk.public_key(), |b| sk.sign(b).to_vec()).encode();
            self.store.insert(&raw, &OwnerVerifier::tunlion()).unwrap();
        }
        fn grant(&mut self, verb: GrantVerb) {
            self.owner(Object::Grant(Grant {
                from: Grantee::Device(self.peer),
                verb,
                target: Target::Device(self.me),
                until: None,
            }));
        }
        fn ask(&self, ask: &Ask) -> Verdict {
            let local = LocalState { last_heard: now(), ..LocalState::default() };
            decide_in(&self.store, &local, &self.me, &self.peer, ask, now())
        }
    }

    fn now() -> u64 {
        access_store::now_utc_secs()
    }

    #[test]
    fn a_held_grant_allows_only_its_verb() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        assert_eq!(m.ask(&use_ask(Verb::Shell)), Verdict { allowed: true, reason: Reason::Grant, until: None });
        assert!(!m.ask(&use_ask(Verb::Folders)).allowed);
        assert!(!m.ask(&use_ask(Verb::Files)).allowed);
    }

    #[test]
    fn no_grant_refuses_every_daemon_verb() {
        let m = Mesh::new();
        for v in [Verb::Shell, Verb::Folders, Verb::Files] {
            assert_eq!(m.ask(&use_ask(v)), Verdict::refused(Reason::NoGrant), "{v:?}");
        }
        // Inside the mesh a forward reaches a listening port (LAN rule)
        // unless this device is explicit-only, which owner devices default to.
        assert!(m.ask(&connect_ask(22)).allowed);
    }

    #[test]
    fn a_freeze_refuses_even_with_a_grant() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        m.grant(GrantVerb::Use(ObjVerb::Files));
        let peer = m.peer;
        m.owner(Object::Freeze { device: peer });
        assert_eq!(m.ask(&use_ask(Verb::Shell)), Verdict::refused(Reason::Freeze));
        assert_eq!(m.ask(&use_ask(Verb::Files)), Verdict::refused(Reason::Freeze));
        assert_eq!(m.ask(&connect_ask(22)), Verdict::refused(Reason::Freeze));
    }

    #[test]
    fn a_bounded_grant_reports_its_end() {
        let mut m = Mesh::new();
        let end = now() + 3600;
        let (peer, me) = (m.peer, m.me);
        m.owner(Object::Grant(Grant {
            from: Grantee::Device(peer),
            verb: GrantVerb::Use(ObjVerb::Shell),
            target: Target::Device(me),
            until: Some(end),
        }));
        let v = m.ask(&use_ask(Verb::Shell));
        assert!(v.allowed);
        assert_eq!(v.until, Some(end));
    }

    #[test]
    fn a_route_is_installed_only_inside_a_route_grant() {
        let mut m = Mesh::new();
        let (me, peer) = (m.me, m.peer);
        let local = LocalState { last_heard: now(), ..LocalState::default() };
        // `me` installs routes `peer` advertises.
        assert!(!route_via_in(&m.store, &local, &me, &peer, "10.66.0.0/24", now()), "no grant, no route");
        m.owner(Object::Grant(Grant {
            from: Grantee::Device(me),
            verb: GrantVerb::Route(tunlion_objects::Prefix::new("10.0.0.0".parse().unwrap(), 8).unwrap()),
            target: Target::Device(peer),
            until: None,
        }));
        assert!(route_via_in(&m.store, &local, &me, &peer, "10.66.0.0/24", now()));
        assert!(route_via_in(&m.store, &local, &me, &peer, " 10.66.0.9/24", now()), "host bits are masked");
        assert!(!route_via_in(&m.store, &local, &me, &peer, "0.0.0.0/0", now()), "never wider than the grant");
        assert!(!route_via_in(&m.store, &local, &me, &peer, "192.168.1.0/24", now()));
        assert!(!route_via_in(&m.store, &local, &peer, &me, "10.66.0.0/24", now()), "one direction per grant");
        m.owner(Object::Freeze { device: peer });
        assert!(!route_via_in(&m.store, &local, &me, &peer, "10.66.0.0/24", now()), "a frozen router carries nothing");
    }

    #[test]
    fn a_local_never_switch_wins_over_a_grant() {
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        let local = LocalState { last_heard: now(), never: ["shell".to_string()].into(), ..LocalState::default() };
        let v = decide_in(&m.store, &local, &m.me, &m.peer, &use_ask(Verb::Shell), now());
        assert_eq!(v, Verdict::refused(Reason::Never));
    }

    #[test]
    fn a_user_id_alone_is_never_authority() {
        // Whatever user id a link carries, without an authenticated device key
        // there is nobody to ask about.
        assert_eq!(authenticated_key(true, true, None), None);
        assert_eq!(authenticated_key(false, true, Some([7; 32])), None);
        assert_eq!(authenticated_key(true, false, Some([7; 32])), None);
        assert_eq!(authenticated_key(true, true, Some([7; 32])), Some([7; 32]));
        let host = crate::host::NoHost;
        let cache = SharedAccessStore::new();
        for v in [Verb::Shell, Verb::Folders, Verb::Files] {
            assert_eq!(decide_for(&host, &cache, None, &use_ask(v)), Verdict::refused(Reason::NoChain));
        }
        // A key that the store does not know is refused too, even with a grant
        // to someone else.
        let mut m = Mesh::new();
        m.grant(GrantVerb::Use(ObjVerb::Shell));
        let local = LocalState { last_heard: now(), ..LocalState::default() };
        let stranger = key();
        assert!(!decide_in(&m.store, &local, &m.me, &stranger, &use_ask(Verb::Shell), now()).allowed);
    }

    #[test]
    fn no_store_refuses() {
        // A host with no access store (NoHost has no config dir) refuses a
        // well-formed key.
        let host = crate::host::NoHost;
        let cache = SharedAccessStore::new();
        assert!(!decide_for(&host, &cache, Some([1; 32]), &use_ask(Verb::Files)).allowed);
    }
}
