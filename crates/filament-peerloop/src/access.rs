//! Foreground pairwise resource agreements, independent of transport/contact storage.
//!
//! Offers must be addressed to the peer key authenticated by the existing PAKE or
//! proven-link ceremony. This module does not allocate invitation codes or enroll
//! devices. In particular, an agreement ID is not a bearer credential.
//! No restart/background persistence is promised: dropping the engine cancels all
//! operations. A future daemon adapter must acknowledge durable handoff first.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::driver::{Cancellation, DriverOutcome};
use crate::host::HostServices;

const MAX_AGREEMENTS: usize = 128;
const MAX_RESOURCES: usize = 64;
const MAX_EVENTS: usize = 256;
const MAX_OPERATIONS: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderMode { #[default] ReadOnly, ReadWrite }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderAccess {
    pub id: String,
    pub path: PathBuf,
    pub mode: FolderMode,
}
impl FolderAccess {
    /// Resolve the actual host-selected directory before authenticating review.
    /// The peer never supplies a replacement root at endpoint activation.
    pub fn canonical(id: String, path: impl AsRef<std::path::Path>, mode: FolderMode) -> Result<Self, AccessError> {
        let path = path.as_ref();
        // A host-selected Windows root must be a real directory, not a
        // junction/symlink/reparse alias. canonicalize() would follow it; the
        // agreement pins the actual entry, so refuse the alias up front.
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            let meta = std::fs::symlink_metadata(path).map_err(|_| AccessError::Unavailable)?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(AccessError::InvalidSpec);
            }
        }
        let path = path.canonicalize().map_err(|_| AccessError::Unavailable)?;
        if !path.is_dir() { return Err(AccessError::InvalidSpec); }
        Ok(Self { id, path, mode })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceProtocol { Tcp, Udp }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccess {
    pub id: String,
    /// An exact socket, not a hostname, wildcard listener or subnet grant.
    pub target: SocketAddr,
    pub protocol: ServiceProtocol,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessSpec {
    pub folders: Vec<FolderAccess>,
    pub services: Vec<ServiceAccess>,
    pub shell: bool,
    /// Device networking is not subnet access. Currently unavailable here.
    pub device_network: bool,
    /// The shell runs as root: signed into the offer, so the guest is told
    /// before accepting. Only with `shell`, and served only by a host that
    /// opted in (`AgreementEngine::allow_root_terminal`).
    pub shell_as_root: bool,
}

impl AccessSpec {
    pub fn validate(&self) -> Result<(), AccessError> {
        if self.folders.len() + self.services.len() > MAX_RESOURCES {
            return Err(AccessError::Capacity);
        }
        let mut ids = BTreeSet::new();
        for id in self.folders.iter().map(|f| &f.id).chain(self.services.iter().map(|s| &s.id)) {
            if id.is_empty() || id.len() > 128 || !ids.insert(id) {
                return Err(AccessError::InvalidSpec);
            }
        }
        if self.folders.iter().any(|f| !f.path.is_absolute() || f.path.as_os_str().len() > 4096)
            || self.services.iter().any(|s| s.target.port() == 0 || s.target.ip().is_unspecified() || s.target.ip().is_multicast()) {
            return Err(AccessError::InvalidSpec);
        }
        if self.shell_as_root && !self.shell {
            return Err(AccessError::InvalidSpec);
        }
        Ok(())
    }

    /// Every retained resource is byte-for-byte identical. Changing a target or
    /// RO to RW is an addition requiring acceptance, even with the same ID.
    fn is_subset_of(&self, old: &Self) -> bool {
        self.folders.iter().all(|f| old.folders.contains(f))
            && self.services.iter().all(|s| old.services.contains(s))
            && (!self.shell || old.shell)
            && (!self.device_network || old.device_network)
            && (!self.shell_as_root || old.shell_as_root)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lifetime {
    #[default]
    UntilEnded,
    ExpiresAt(u64),
}

impl Lifetime {
    fn expired(self, now: u64) -> bool { matches!(self, Self::ExpiresAt(at) if now >= at) }
    fn no_longer_than(self, old: Self) -> bool {
        match (self, old) {
            (_, Self::UntilEnded) => true,
            (Self::ExpiresAt(a), Self::ExpiresAt(b)) => a <= b,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Relationship { Owned, External, Delegated, Temporary }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgreementState { Offered, Active, Ended, Expired, Declined }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgreementSnapshot {
    pub id: String,
    pub revision: u64,
    pub peer: [u8; 32],
    pub host_peer: [u8; 32],
    pub name: String,
    pub relationship: Relationship,
    pub spec: AccessSpec,
    pub lifetime: Lifetime,
    pub claim_expires_at: u64,
    pub state: AgreementState,
    /// Transport status is deliberately absent: disconnect does not revoke or renew.
    pub accepted_revision: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessEvent { pub sequence: u64, pub agreement: AgreementSnapshot }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<AccessEvent>,
    pub latest: u64,
    /// Caller must reload snapshots when its cursor predates the bounded log.
    pub reset_required: bool,
}

/// Authenticated full review, returned only after purpose-bound PAKE and host
/// signature verification. Viewing is not acceptance.
#[derive(Clone, Debug)]
pub struct AuthenticatedReview(AgreementSnapshot);

/// What a guest does with an authentic, host-signed revision.
#[derive(Clone, Debug)]
pub enum Revision {
    /// Within its time limit: show it for review.
    Review(AuthenticatedReview),
    /// Its time limit had already passed when it arrived: the agreement ended
    /// by that limit. The guest revokes its side and stays for the host's end,
    /// so the receipt that confirms the expiry is still given. A short limit
    /// set from a busy host reaches the guest after it has passed; refusing it
    /// as an error left the session first, and the host's end found no peer.
    Lapsed,
}
impl AuthenticatedReview {
    pub fn snapshot(&self) -> &AgreementSnapshot { &self.0 }
    pub fn acceptance_message(&self) -> Result<Vec<u8>, AccessError> { acceptance_bytes(&self.0) }
    /// Review a new full revision on the established agreement without claiming
    /// another invitation. The caller retains the most recent review/cursor and
    /// must discard it when the agreement is ended; no resurrection is implied.
    ///
    /// A revision that is authentic but already past its time limit when it
    /// arrives is [`Revision::Lapsed`], not an error: see there. The signature is
    /// checked first, so only the host can end the agreement this way.
    pub fn review_revision(&self, snapshot: AgreementSnapshot, host_signature: [u8;64], now: u64)
        -> Result<Revision, AccessError> {
        snapshot.spec.validate()?;
        if snapshot.id != self.0.id || snapshot.peer != self.0.peer || snapshot.host_peer != self.0.host_peer
            || snapshot.relationship != self.0.relationship || snapshot.name != self.0.name
            || snapshot.claim_expires_at != self.0.claim_expires_at {
            return Err(AccessError::InvalidProof);
        }
        if snapshot.revision <= self.0.revision { return Err(AccessError::StaleRevision); }
        check_revision(&snapshot, snapshot.revision)?;
        filament_id::verify_possession_sig(&snapshot.host_peer, &review_bytes(&snapshot)?, &host_signature)
            .map_err(|_| AccessError::InvalidProof)?;
        if snapshot.lifetime.expired(now) { return Ok(Revision::Lapsed); }
        Ok(Revision::Review(Self(snapshot)))
    }
    #[cfg(feature = "dispatch")]
    pub(crate) fn verify(binding: &crate::send::ceremony::TemporaryBinding, snapshot: AgreementSnapshot,
        signature: [u8;64], local_peer: [u8;32], now: u64) -> Result<Self, AccessError> {
        if snapshot.host_peer != binding.host_peer || snapshot.peer != local_peer
            || snapshot.peer == snapshot.host_peer || snapshot.id != binding.offer_id
            || snapshot.revision != binding.revision || snapshot.relationship != Relationship::Temporary
            || snapshot.state != AgreementState::Offered || snapshot.accepted_revision.is_some()
            || snapshot.lifetime.expired(now) || snapshot.claim_expires_at <= now
            || binding.digest_for(&snapshot.spec, snapshot.lifetime, snapshot.claim_expires_at)? != binding.offer_digest {
            return Err(AccessError::InvalidProof);
        }
        filament_id::verify_possession_sig(&binding.host_peer, &review_bytes(&snapshot)?, &signature)
            .map_err(|_| AccessError::InvalidProof)?;
        Ok(Self(snapshot))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessError {
    NotFound, InvalidSpec, Capacity, StaleRevision, NotAccepted, Ended,
    Expired, WrongPeer, InvalidProof, Unsupported, Unavailable, Poisoned,
    /// The access engine refuses this peer or verb here: the peer (or this
    /// device) is frozen or removed, or this device's never switch is on.
    /// Those win over every agreement.
    Refused,
}
impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "access: {self:?}") }
}
impl std::error::Error for AccessError {}

#[derive(Clone, PartialEq, Eq)]
enum ResourceAccess { Service(ServiceAccess), Folder(FolderAccess), Shell }
impl ResourceAccess {
    fn retained_by(&self, spec: &AccessSpec) -> bool {
        match self {
            Self::Service(s) => spec.services.contains(s),
            Self::Folder(f) => spec.folders.contains(f),
            Self::Shell => spec.shell,
        }
    }
}
struct Operation { resource: ResourceAccess, cancel: Cancellation }
#[cfg(any(feature = "forward-server", all(feature = "mount-server", target_os = "linux")))]
struct StreamCleanup { mux: Arc<crate::l2::Mux>, sid: u32, generation: u64, armed: bool }
#[cfg(any(feature = "forward-server", all(feature = "mount-server", target_os = "linux")))]
impl Drop for StreamCleanup {
    fn drop(&mut self) {
        if !self.armed { return; }
        // Cooperative end awaits cleanup. Aborting/dropping an embedding future
        // must also reap pumps without removing a newer registration's SID.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let mux=self.mux.clone(); let sid=self.sid; let generation=self.generation;
            runtime.spawn(async move { mux.drop_stream_if(sid,generation).await; });
        }
    }
}
/// The shell session owns TWO stream ids (stdin/stdout and stderr). An aborted
/// embedding future must release both without touching a newer generation.
#[cfg(feature = "exec-server")]
struct ShellCleanup {
    mux: Arc<crate::l2::Mux>, sid: u32, err_sid: u32,
    generation: u64, err_generation: u64, armed: bool,
}
#[cfg(feature = "exec-server")]
impl Drop for ShellCleanup {
    fn drop(&mut self) {
        if !self.armed { return; }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let mux=self.mux.clone(); let (sid,err_sid)=(self.sid,self.err_sid);
            let (generation,err_generation)=(self.generation,self.err_generation);
            runtime.spawn(async move {
                mux.drop_stream_if(sid,generation).await;
                mux.drop_stream_if(err_sid,err_generation).await;
            });
        }
    }
}
/// The PTY session is owned by the host's session map, so dropping this future
/// does not end it by itself. The guard ends the shell on every abnormal exit
/// and releases the host's record asynchronously.
// The PTY plumbing is the dispatch layer's (recv::servers); a build without
// `dispatch` has no PTY backend to drive, so these items do not exist there.
#[cfg(all(unix, feature = "dispatch"))]
struct PtySessionGuard {
    session: Option<Arc<dyn crate::recv::servers::shell::PtySession>>,
    backend: Arc<dyn crate::recv::servers::shell::PtyBackend>,
    session_id: String, mux: Arc<crate::l2::Mux>, sid: u32, armed: bool,
}
#[cfg(all(unix, feature = "dispatch"))]
impl Drop for PtySessionGuard {
    fn drop(&mut self) {
        if !self.armed { return; }
        if let Some(session) = &self.session { session.end(); }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let backend=self.backend.clone(); let session_id=self.session_id.clone();
            let mux=self.mux.clone(); let sid=self.sid;
            runtime.spawn(async move {
                backend.forget(&session_id).await;
                mux.drop_pty(sid).await;
            });
        }
    }
}
#[cfg(all(unix, feature = "dispatch"))]
async fn teardown_pty(
    session: &Arc<dyn crate::recv::servers::shell::PtySession>,
    backend: &dyn crate::recv::servers::shell::PtyBackend,
    session_id: &str, mux: &Arc<crate::l2::Mux>, sid: u32,
) {
    session.end();
    backend.forget(session_id).await;
    mux.drop_pty(sid).await;
}

struct Agreement { snapshot: AgreementSnapshot, operations: Vec<Operation>, claimed: bool }
#[derive(Default)]
struct State {
    agreements: BTreeMap<String, Agreement>,
    names: BTreeSet<String>,
    events: VecDeque<AccessEvent>,
    sequence: u64,
}
impl State {
    fn publish(&mut self, snapshot: AgreementSnapshot) {
        self.sequence += 1;
        self.events.push_back(AccessEvent { sequence: self.sequence, agreement: snapshot });
        if self.events.len() > MAX_EVENTS { self.events.pop_front(); }
    }
    fn terminate(&mut self, id: &str, status: AgreementState) -> Result<AgreementSnapshot, AccessError> {
        let a = self.agreements.get_mut(id).ok_or(AccessError::NotFound)?;
        if matches!(a.snapshot.state, AgreementState::Ended | AgreementState::Expired | AgreementState::Declined) {
            return Ok(a.snapshot.clone());
        }
        a.snapshot.state = status;
        a.snapshot.accepted_revision = None;
        for op in a.operations.drain(..) { op.cancel.cancel(); }
        self.names.remove(&a.snapshot.name);
        let snapshot = a.snapshot.clone();
        self.publish(snapshot.clone());
        Ok(snapshot)
    }
    fn expire(&mut self, now: u64) {
        let expired: Vec<_> = self.agreements.iter().filter(|(_, a)| {
            a.snapshot.lifetime.expired(now) || (!a.claimed && now >= a.snapshot.claim_expires_at)
        }).map(|(id, _)| id.clone()).collect();
        for id in expired { let _ = self.terminate(&id, AgreementState::Expired); }
    }
}
impl Drop for State {
    fn drop(&mut self) {
        for a in self.agreements.values() {
            for op in &a.operations { op.cancel.cancel(); }
        }
    }
}

/// One foreground owner. There is no ambient policy, persistent device insertion,
/// label-based identity or authorization callback while the mutex is held.
pub struct AgreementEngine {
    state: Arc<Mutex<State>>,
    local_peer: [u8; 32],
    /// This device's access store, asked for freezes and never switches.
    access: crate::access_store::SharedAccessStore,
    /// The host opted in to serving the temporary terminal as root: an
    /// operator who is root at a terminal, told so in the review. Off by
    /// default; a root process otherwise serves no temporary shell.
    root_terminal: std::sync::atomic::AtomicBool,
}

/// What the access engine still says about serving an agreement. The
/// agreement is the authority for what it names, but a freeze or removal of
/// the peer or of this device, and this device's never switch for the verb,
/// win over it (design rule 5). `verb` is `None` for a port, which no never
/// switch covers. No access store: no freeze or never can exist, nothing to
/// refuse. A store that exists but cannot be read, or a store without a
/// device key to ask it with: refused. This device's lockdown refuses every
/// verb but files before any of that.
pub(crate) fn agreement_veto(
    host: &dyn HostServices,
    access: &crate::access_store::SharedAccessStore,
    peer: &[u8; 32],
    verb: Option<tunlion_access::Verb>,
) -> Option<tunlion_access::Reason> {
    agreement_veto_inner(host, access, peer, verb, true).unwrap_or(Some(tunlion_access::Reason::Busy))
}

/// [`agreement_veto`], with a store not free within `DECISION_WAIT` told apart
/// (`Err`): admission refuses on it, a recheck keeps its last answer.
pub(crate) fn agreement_veto_or_busy(
    host: &dyn HostServices,
    access: &crate::access_store::SharedAccessStore,
    peer: &[u8; 32],
    verb: Option<tunlion_access::Verb>,
) -> Result<Option<tunlion_access::Reason>, crate::access_gate::StoreBusy> {
    agreement_veto_inner(host, access, peer, verb, false)
}

fn agreement_veto_inner(
    host: &dyn HostServices,
    access: &crate::access_store::SharedAccessStore,
    peer: &[u8; 32],
    verb: Option<tunlion_access::Verb>,
    admission: bool,
) -> Result<Option<tunlion_access::Reason>, crate::access_gate::StoreBusy> {
    use crate::access_gate::{decide_in, use_ask};
    use crate::access_store::PersistentAccessStore;
    use tunlion_access::{Reason, Verb};
    // A key this device forgot or revoked in place refuses before the store.
    if host.cert_revoked_for(Some(peer)) {
        return Ok(Some(Reason::Freeze));
    }
    // Lockdown refuses temporary access too, with or without a store: every
    // verb but files, and a port (`None`). The revoke watch re-asks, so
    // turning it on ends a live temporary session.
    if crate::access_gate::lockdown_refuses(verb) {
        return Ok(Some(Reason::Lockdown));
    }
    let dir = host.config_dir();
    if dir.as_os_str().is_empty() || !PersistentAccessStore::has_files(&dir) {
        return Ok(None);
    }
    let Some(me) = host.device_pubkey_bytes() else { return Ok(Some(Reason::NoChain)) };
    let now = host.now_secs();
    // Snapshot first, as in decide_or_busy: no lock on the decision path,
    // except an admission while a writer holds the lock (see decide_or_busy).
    let snap = if admission && !access.lock_free(&dir) {
        None
    } else {
        access.decision_snapshot(&dir)
    };
    if let Some(snap) = snap {
        let ask = use_ask(verb.unwrap_or(Verb::Files));
        let reason = decide_in(&snap.store, &snap.local, &me, peer, &ask, now).reason;
        if matches!(reason, Reason::Freeze | Reason::FailClosed) {
            return Ok(Some(reason));
        }
        if let Some(verb) = verb {
            if decide_in(&snap.store, &snap.local, &me, &me, &use_ask(verb), now).reason == Reason::Never {
                return Ok(Some(Reason::Never));
            }
        }
        return Ok(None);
    }
    match access.with_store_within(&dir, crate::access_store::DECISION_WAIT, |ps| {
            // A freeze or removal of either side is the engine's first answer
            // to any ask between them.
            let ask = use_ask(verb.unwrap_or(Verb::Files));
            // With no trusted time the engine refuses first (FailClosed),
            // which would hide a freeze: fail closed here too.
            match decide_in(ps.store(), ps.local_state(), &me, peer, &ask, now).reason {
                r @ (Reason::Freeze | Reason::FailClosed) => return Ok(Some(r)),
                _ => {}
            }
            // This device's never switch, asked of the device itself: the
            // engine reaches it for any member of the mesh, and it does not
            // depend on the peer being one.
            if let Some(verb) = verb {
                if decide_in(ps.store(), ps.local_state(), &me, &me, &use_ask(verb), now).reason == Reason::Never {
                    return Ok(Some(Reason::Never));
                }
            }
            Ok(None)
        }) {
        Ok(veto) => Ok(veto),
        Err(e) if crate::access_store::is_busy(&e) => Err(crate::access_gate::StoreBusy),
        Err(_) => Ok(Some(Reason::NoChain)),
    }
}

/// May this peer's next mount request run: the request-time form of a session
/// recheck. The record half (revoked, expired, forgotten, lapsed) and the
/// engine half (a freeze, this device's `never`, lockdown) compose through
/// [`crate::liveness::session_end`], the same answer the serving loops take.
/// A delegated principal never gets a folder.
pub(crate) fn request_admission(
    host: &dyn HostServices,
    access: &crate::access_store::SharedAccessStore,
    peer: &[u8; 32],
    verb: Option<tunlion_access::Verb>,
) -> Result<(), AccessError> {
    if host.delegated_access_for(peer).is_some() {
        return Err(AccessError::Unsupported);
    }
    let withdrawn = agreement_veto(host, access, peer, verb)
        .map(|_| crate::refusal::Refusal::new(crate::refusal::Code::Revoked, None));
    match crate::liveness::session_end(host, Some(peer), withdrawn) {
        Some(_) => Err(AccessError::Ended),
        None => Ok(()),
    }
}

/// Resolves when [`agreement_veto`] refuses, re-asked on the host's revoke
/// recheck cadence. Never resolves while the engine has nothing against it.
async fn vetoed_later(
    host: &dyn HostServices,
    access: &crate::access_store::SharedAccessStore,
    peer: [u8; 32],
    verb: Option<tunlion_access::Verb>,
) {
    // At most a second apart: a temporary session served outside the daemon
    // (a foreground `pair`) is told about lockdown by nobody, and reads the
    // settings file again here.
    let every = host
        .revoke_recheck_interval()
        .min(std::time::Duration::from_secs(1))
        .max(std::time::Duration::from_millis(50));
    let mut served = crate::access_gate::ServedSession::begin();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = served.lockdown_began() => {}
        }
        // A recheck: a busy store is no answer, not a veto (the next pass
        // asks again).
        if matches!(agreement_veto_or_busy(host, access, &peer, verb), Ok(Some(_))) {
            return;
        }
    }
}

/// Identity obtained from the existing verified link, never a display-name or
/// caller supplied key. Obtaining a snapshot alone cannot manufacture this.
#[derive(Clone, Copy, Debug)]
pub struct ProvenPeer([u8; 32], Option<[u8; 32]>);
impl ProvenPeer {
    pub fn from_conn(conn: &crate::conn::Conn, pid: &str) -> Result<Self, AccessError> {
        let link = conn.link(pid).ok_or(AccessError::WrongPeer)?;
        if !link.trusted || !link.is_proven() {
            return Err(AccessError::InvalidProof);
        }
        // This adapter does not replace the authoritative signed delegated ceiling.
        if matches!(link.principal_kind, filament_cap::capability::PrincipalKind::Delegated { .. }) {
            return Err(AccessError::Unsupported);
        }
        link.proved_key().map(|key| Self(key, None)).ok_or(AccessError::InvalidProof)
    }
    pub fn public_key(self) -> [u8; 32] { self.0 }
    #[cfg(feature = "dispatch")]
    pub(crate) fn from_temporary_proof(key: [u8; 32], digest: [u8; 32]) -> Self { Self(key, Some(digest)) }
}

impl AgreementEngine {
    pub fn new(local_peer: [u8; 32], remembered_names: impl IntoIterator<Item = String>) -> Self {
        let mut state = State::default();
        state.names = remembered_names.into_iter().map(|s| agreement_label(&s)).collect();
        Self {
            state: Arc::new(Mutex::new(state)),
            local_peer,
            access: crate::access_store::SharedAccessStore::new(),
            root_terminal: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Serve this host's temporary terminal as root when the host is root
    /// (see `root_terminal`). The host calls it only for an operator who is
    /// root at a terminal and was shown "as root" in the review.
    pub fn allow_root_terminal(&self) {
        self.root_terminal.store(true, std::sync::atomic::Ordering::Release);
    }

    /// An offer or revision that says its shell is root's comes only from a
    /// host that opted in: no other host signs "as root".
    fn check_root(&self, spec: &AccessSpec) -> Result<(), AccessError> {
        if spec.shell_as_root && !self.root_terminal.load(std::sync::atomic::Ordering::Acquire) {
            return Err(AccessError::Unsupported);
        }
        Ok(())
    }

    /// Refuse before admission when the engine refuses the peer or verb.
    fn check_veto(&self, host: &dyn HostServices, peer: &ProvenPeer, verb: Option<tunlion_access::Verb>)
        -> Result<(), AccessError> {
        match agreement_veto(host, &self.access, &peer.0, verb) {
            Some(_) => Err(AccessError::Refused),
            None => Ok(()),
        }
    }

    /// `peer` must come from an authenticated PAKE/proven-link result, not a label.
    /// The host never treats possession of the returned ID as authentication.
    pub fn offer(&self, peer: ProvenPeer, label: &str, spec: AccessSpec, lifetime: Lifetime,
                 claim_expires_at: u64, now: u64) -> Result<AgreementSnapshot, AccessError> {
        if peer.1.is_some() { return Err(AccessError::InvalidProof); }
        self.offer_with_id(peer, label, spec, lifetime, claim_expires_at, now, None)
    }

    /// Install the exact proposal authenticated by a temporary-purpose PAKE.
    /// The binding is not authority by itself: `peer` is still a sealed proof.
    #[cfg(feature = "dispatch")]
    pub fn offer_bound(&self, peer: ProvenPeer, binding: &crate::send::ceremony::TemporaryBinding,
        label: &str, spec: AccessSpec, lifetime: Lifetime, claim_expires_at: u64, now: u64)
        -> Result<AgreementSnapshot, AccessError> {
        if peer.1 != Some(binding.offer_digest) || binding.host_peer != self.local_peer || binding.revision != 1
            || binding.offer_id.len() != 64 || !binding.offer_id.bytes().all(|b| b.is_ascii_hexdigit())
            || binding.digest_for(&spec, lifetime, claim_expires_at)? != binding.offer_digest {
            return Err(AccessError::InvalidProof);
        }
        self.offer_with_id(peer, label, spec, lifetime, claim_expires_at, now, Some(binding.offer_id.clone()))
    }

    fn offer_with_id(&self, peer: ProvenPeer, label: &str, spec: AccessSpec, lifetime: Lifetime,
        claim_expires_at: u64, now: u64, bound_id: Option<String>) -> Result<AgreementSnapshot, AccessError> {
        spec.validate()?;
        self.check_root(&spec)?;
        if peer.0 == self.local_peer { return Err(AccessError::WrongPeer); }
        if lifetime.expired(now) || claim_expires_at <= now { return Err(AccessError::Expired); }
        let mut random = [0; 32];
        getrandom::getrandom(&mut random).map_err(|_| AccessError::Unavailable)?;
        let id = bound_id.unwrap_or_else(|| hex::encode(random));
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        if state.agreements.contains_key(&id) { return Err(AccessError::InvalidProof); }
        if state.agreements.len() >= MAX_AGREEMENTS { return Err(AccessError::Capacity); }
        let name = allocate_name(&state.names, label);
        let snapshot = AgreementSnapshot { id: id.clone(), revision: 1, peer: peer.0, host_peer: self.local_peer, name: name.clone(),
            relationship: Relationship::Temporary, spec, lifetime, claim_expires_at,
            state: AgreementState::Offered, accepted_revision: None };
        state.names.insert(name);
        state.agreements.insert(id, Agreement { snapshot: snapshot.clone(), operations: Vec::new(), claimed: false });
        state.publish(snapshot.clone());
        Ok(snapshot)
    }

    pub fn snapshot(&self, id: &str, now: u64) -> Result<AgreementSnapshot, AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        Ok(state.agreements.get(id).ok_or(AccessError::NotFound)?.snapshot.clone())
    }

    pub fn snapshots(&self, now: u64) -> Result<Vec<AgreementSnapshot>, AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        Ok(state.agreements.values().map(|a| a.snapshot.clone()).collect())
    }

    /// Full typed review serialized under a domain separator, never display text.
    /// Sign these bytes with the peer's existing overlay Ed25519 key only after
    /// explicit review. Byte encoding is versioned and must not be reconstructed
    /// by an adapter. No new unauthenticated wire protocol is defined here.
    pub fn acceptance_message(&self, id: &str, revision: u64, now: u64) -> Result<Vec<u8>, AccessError> {
        let snapshot = self.snapshot(id, now)?;
        check_revision(&snapshot, revision)?;
        acceptance_bytes(&snapshot)
    }

    /// Host signs this with the existing overlay key and relays the snapshot
    /// over the same authenticated transport; it is not an acceptance signature.
    pub fn review_message(&self, id: &str, revision: u64, now: u64) -> Result<Vec<u8>, AccessError> {
        let snapshot = self.snapshot(id, now)?;
        check_revision(&snapshot, revision)?;
        review_bytes(&snapshot)
    }

    pub fn accept(&self, id: &str, revision: u64, peer: ProvenPeer, signature: [u8; 64], now: u64)
        -> Result<AgreementSnapshot, AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        let a = state.agreements.get_mut(id).ok_or(AccessError::NotFound)?;
        check_revision(&a.snapshot, revision)?;
        if a.snapshot.peer != peer.0 { return Err(AccessError::WrongPeer); }
        filament_id::verify_possession_sig(&peer.0, &acceptance_bytes(&a.snapshot)?, &signature)
            .map_err(|_| AccessError::InvalidProof)?;
        a.snapshot.state = AgreementState::Active;
        a.snapshot.accepted_revision = Some(revision);
        a.claimed = true;
        let snapshot = a.snapshot.clone();
        state.publish(snapshot.clone());
        Ok(snapshot)
    }

    /// Removal takes effect synchronously under the same lock as operation
    /// admission. Additions suspend new operations until the new full revision
    /// is accepted. Even retained active operations are cancelled on widening.
    pub fn revise(&self, id: &str, expected_revision: u64, spec: AccessSpec, lifetime: Lifetime, now: u64)
        -> Result<AgreementSnapshot, AccessError> {
        spec.validate()?;
        self.check_root(&spec)?;
        if lifetime.expired(now) { return Err(AccessError::Expired); }
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        let a = state.agreements.get_mut(id).ok_or(AccessError::NotFound)?;
        check_revision(&a.snapshot, expected_revision)?;
        let narrowed = spec.is_subset_of(&a.snapshot.spec) && lifetime.no_longer_than(a.snapshot.lifetime);
        a.operations.retain(|op| {
            // A shell whose account changes (root dropped) is not the one kept.
            let same_account = op.resource != ResourceAccess::Shell || spec.shell_as_root == a.snapshot.spec.shell_as_root;
            let keep = narrowed && lifetime == a.snapshot.lifetime && op.resource.retained_by(&spec) && same_account && !op.cancel.is_cancelled();
            if !keep { op.cancel.cancel(); }
            keep
        });
        a.snapshot.revision += 1;
        a.snapshot.spec = spec;
        a.snapshot.lifetime = lifetime;
        if narrowed && a.snapshot.state == AgreementState::Active {
            a.snapshot.accepted_revision = Some(a.snapshot.revision);
        } else {
            a.snapshot.state = AgreementState::Offered;
            a.snapshot.accepted_revision = None;
        }
        let snapshot = a.snapshot.clone();
        state.publish(snapshot.clone());
        Ok(snapshot)
    }

    pub fn end(&self, id: &str, now: u64) -> Result<AgreementSnapshot, AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        state.terminate(id, AgreementState::Ended)
    }

    pub fn decline(&self, id: &str, revision: u64, now: u64) -> Result<AgreementSnapshot, AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        check_revision(&state.agreements.get(id).ok_or(AccessError::NotFound)?.snapshot, revision)?;
        state.terminate(id, AgreementState::Declined)
    }

    pub fn events(&self, after: u64, now: u64) -> Result<EventPage, AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        Ok(EventPage {
            reset_required: after > state.sequence || state.events.front().is_some_and(|e| after.saturating_add(1) < e.sequence),
            latest: state.sequence,
            events: state.events.iter().filter(|e| e.sequence > after).cloned().collect(),
        })
    }

    fn admit_tcp(&self, id: &str, revision: u64, peer: ProvenPeer, resource: &str, now: u64)
        -> Result<(ServiceAccess, Cancellation, Lifetime), AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        let a = state.agreements.get_mut(id).ok_or(AccessError::NotFound)?;
        check_revision(&a.snapshot, revision)?;
        if a.snapshot.peer != peer.0 { return Err(AccessError::WrongPeer); }
        if a.snapshot.accepted_revision != Some(revision) { return Err(AccessError::NotAccepted); }
        let service = a.snapshot.spec.services.iter().find(|s| s.id == resource).ok_or(AccessError::InvalidSpec)?.clone();
        if service.protocol != ServiceProtocol::Tcp { return Err(AccessError::Unsupported); }
        a.operations.retain(|op| !op.cancel.is_cancelled());
        if a.operations.len() >= MAX_OPERATIONS { return Err(AccessError::Capacity); }
        let cancel = Cancellation::default();
        a.operations.push(Operation { resource: ResourceAccess::Service(service.clone()), cancel: cancel.clone() });
        Ok((service, cancel, a.snapshot.lifetime))
    }

    #[cfg(all(feature = "mount-server", any(target_os = "linux", target_os = "windows")))]
    fn admit_folder(&self, id: &str, revision: u64, peer: ProvenPeer, resource: &str, now: u64)
        -> Result<(FolderAccess, Cancellation, Lifetime), AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        let a = state.agreements.get_mut(id).ok_or(AccessError::NotFound)?;
        check_revision(&a.snapshot, revision)?;
        if a.snapshot.peer != peer.0 { return Err(AccessError::WrongPeer); }
        if a.snapshot.accepted_revision != Some(revision) { return Err(AccessError::NotAccepted); }
        let folder = a.snapshot.spec.folders.iter().find(|f| f.id == resource).ok_or(AccessError::InvalidSpec)?.clone();
        a.operations.retain(|op| !op.cancel.is_cancelled());
        if a.operations.len() >= MAX_OPERATIONS { return Err(AccessError::Capacity); }
        let cancel = Cancellation::default();
        a.operations.push(Operation { resource:ResourceAccess::Folder(folder.clone()),cancel:cancel.clone() });
        Ok((folder,cancel,a.snapshot.lifetime))
    }

    /// Admission for the agreement's shell resource. This is the authority the
    /// endpoint uses -- an accepted boolean from the caller is never enough. It
    /// requires the exact accepted revision and the exact proven peer, a live
    /// non-terminal agreement, and `spec.shell`. The returned cancellation is
    /// held by the serving session and is latched by end/removal/drop.
    fn admit_shell(&self, id: &str, revision: u64, peer: ProvenPeer, now: u64)
        -> Result<(Cancellation, Lifetime), AccessError> {
        let mut state = self.state.lock().map_err(|_| AccessError::Poisoned)?;
        state.expire(now);
        let a = state.agreements.get_mut(id).ok_or(AccessError::NotFound)?;
        check_revision(&a.snapshot, revision)?;
        if a.snapshot.peer != peer.0 { return Err(AccessError::WrongPeer); }
        if a.snapshot.accepted_revision != Some(revision) { return Err(AccessError::NotAccepted); }
        if !a.snapshot.spec.shell { return Err(AccessError::InvalidSpec); }
        a.operations.retain(|op| !op.cancel.is_cancelled());
        if a.operations.len() >= MAX_OPERATIONS { return Err(AccessError::Capacity); }
        let cancel = Cancellation::default();
        a.operations.push(Operation { resource: ResourceAccess::Shell, cancel: cancel.clone() });
        Ok((cancel, a.snapshot.lifetime))
    }

    /// The account an agreement's PTY runs as: root only when `revision`, the
    /// accepted one in force, says so on a host that opted in; otherwise the
    /// process's own non-root account (`resolve` refuses root).
    #[cfg(all(unix, feature = "dispatch"))]
    fn pty_account(&self, id: &str, revision: u64)
        -> Result<crate::shell::standard_account::StandardLocalAccount, crate::shell::standard_account::ShellAccountError> {
        use crate::shell::standard_account::StandardLocalAccount;
        if self.root_terminal_for(id, revision) { StandardLocalAccount::resolve_allowing_root() } else { StandardLocalAccount::resolve() }
    }

    /// Whether `revision`, still the accepted one in force, says its shell is
    /// root's (and this host opted in): only then is a root account served.
    fn root_terminal_for(&self, id: &str, revision: u64) -> bool {
        self.root_terminal.load(std::sync::atomic::Ordering::Acquire)
            && self.state.lock().ok()
                .and_then(|s| s.agreements.get(id).map(|a| a.snapshot.state == AgreementState::Active
                    && a.snapshot.revision == revision && a.snapshot.accepted_revision == Some(revision)
                    && a.snapshot.spec.shell_as_root))
                .unwrap_or(false)
    }

    /// Serve one agreement-scoped shell-class exec over the EXISTING L2 Mux and
    /// the existing `exec_server` state machine. The accepted `spec.shell` is
    /// the agreement authority. Ordinary shell admission (the standing
    /// grant/ceiling gate and the PTY/SSH paths) is not replaced or relaxed:
    /// this endpoint is reachable only from the temporary agreement dispatch,
    /// and there is no primary-role store or per-caller acceptance boolean.
    ///
    /// Unix only. The process mechanism is wrapped in
    /// [`crate::shell::standard_account::StandardLocalExecProcess`] before any
    /// stream is registered or argv is resolved, so the child runs as this
    /// daemon's existing nonroot login account. A root/service identity, a
    /// changed UID or a caller-requested account switch refuses the open; there
    /// is no daemon-identity, SYSTEM-token or elevation fallback. Windows keeps
    /// returning `Unsupported` until a standard token backend exists.
    ///
    /// `request` is the already-parsed `exec-open` vocabulary (`argv`, `cwd`,
    /// `env`, `alive_ms`); `sid` is stdin/stdout and `request.err_sid` is
    /// stderr, matching the existing exec protocol. End/removal/drop cancels the
    /// returned session and drops the `ExecChild`, whose host contract ends the
    /// process tree. This is exec-class serving, not a PTY.
    #[cfg(feature = "exec-server")]
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_shell(&self, id: &str, revision: u64, peer: ProvenPeer, sid: u32,
        request: crate::shell::exec::ExecOpen, mux: Arc<crate::l2::Mux>,
        host: Arc<dyn HostServices>, process: Arc<dyn crate::shell::exec::ExecProcess>,
        log: Arc<dyn crate::host::LogSink>) -> Result<(), AccessError> {
        #[cfg(not(unix))]
        { let _ = (id, revision, peer, sid, request, mux, host, process, log); Err(AccessError::Unsupported) }
        #[cfg(unix)]
        {
            use crate::shell::standard_account::{ShellAccountError, StandardLocalExecProcess};
            if host.delegated_access_for(&peer.0).is_some() { return Err(AccessError::Unsupported); }
            let err_sid = request.err_sid;
            if !crate::l2::is_l2_sid(sid) || !crate::l2::is_l2_sid(err_sid)
                || err_sid == sid {
                return Err(AccessError::InvalidSpec);
            }
            crate::l2::note_inbound_sid(mux.transport().as_ref(), sid, "agreement shell");
            crate::l2::note_inbound_sid(mux.transport().as_ref(), err_sid, "agreement shell stderr");
            let now = host.now_secs();
            self.check_veto(host.as_ref(), &peer, Some(tunlion_access::Verb::Shell))?;
            let (cancel, lifetime) = self.admit_shell(id, revision, peer, now)?;
            struct Finish(Cancellation);
            impl Drop for Finish { fn drop(&mut self) { self.0.cancel(); } }
            let _finish = Finish(cancel.clone());
            // Resolve the existing account BEFORE argv/stream work. The wrapper
            // revalidates at spawn, immediately before the existing primitive.
            let process: Arc<dyn crate::shell::exec::ExecProcess> = Arc::new(
                StandardLocalExecProcess::new(process).map_err(|error| match error {
                    ShellAccountError::Unsupported => AccessError::Unsupported,
                    ShellAccountError::IdentityChanged => AccessError::Ended,
                    ShellAccountError::PrivilegedService | ShellAccountError::Unavailable
                        => AccessError::Unavailable,
                })?,
            );
            let (stdout, generation) = mux.register_access_stream(sid).await
                .ok_or(AccessError::Capacity)?;
            let (stderr, err_generation) = match mux.register_access_stream(err_sid).await {
                Some(stream) => stream,
                None => {
                    mux.drop_stream_if(sid, generation).await;
                    return Err(AccessError::Capacity);
                }
            };
            let mut cleanup = ShellCleanup { mux: mux.clone(), sid, err_sid, generation,
                err_generation, armed: true };
            // The receiver is claimed to reserve the sid collision-safely; the
            // existing exec server pumps stderr onto it through the transport.
            let _stderr = stderr;
            let exec_ctl = mux.register_exec_ctl(sid).await;
            let authority = crate::shell::exec_server::ExecSessionAuthz {
                terminal_scope: None,
                dev_name: None,
                idev: None,
                ends: None,
            };
            let serving = crate::shell::exec_server::serve_exec(
                mux.transport(), mux.clone(), sid, request, stdout, exec_ctl,
                authority,
                // Never an account switch, never a daemon fallback.
                None, process, host.clone(), log,
            );
            let deadline = async {
                match lifetime {
                    Lifetime::UntilEnded => std::future::pending::<()>().await,
                    Lifetime::ExpiresAt(at) => tokio::time::sleep(std::time::Duration::from_secs(at.saturating_sub(now))).await,
                }
            };
            let result = tokio::select! {
                biased;
                _ = deadline => Err(AccessError::Expired),
                _ = vetoed_later(host.as_ref(), &self.access, peer.0, Some(tunlion_access::Verb::Shell)) => {
                    cancel.cancel();
                    Err(AccessError::Refused)
                }
                outcome = cancel.run(serving) => match outcome {
                    DriverOutcome::Cancelled => Err(AccessError::Ended),
                    DriverOutcome::Returned(()) => Ok(()),
                },
            };
            mux.drop_stream_if(sid, generation).await;
            mux.drop_stream_if(err_sid, err_generation).await;
            cleanup.armed = false;
            if let Err(reason) = &result {
                for stream in [sid, err_sid] {
                    let _ = mux.transport().send_control(
                        &serde_json::json!({"type":"l2-close","sid":stream,"err":reason.to_string()}),
                    ).await;
                }
            }
            result
        }
    }

    /// Serve one agreement-scoped interactive PTY over the EXISTING PTY host
    /// seam and the accepted agreement's Mux/transport.
    ///
    /// Admission is the same agreement check as exec shell: exact accepted
    /// revision, exact proven peer, live state and `spec.shell`; there is no
    /// caller boolean and the standing shell grant/ceiling gate is not
    /// substituted. The account is resolved with `StandardLocalAccount` (the
    /// account half of `StandardLocalExecProcess`) and revalidated immediately
    /// before the host spawn; root/service identity, UID changes and account
    /// switching are refused. Windows returns `Unsupported`.
    ///
    /// The shared `recv::servers::shell::attach_pty` seam owns reservation,
    /// stream/resizer registration, ack/spawn and pumps, so the standing PTY
    /// endpoint and this one do not diverge. End/removal/expiry/drop ends the
    /// session through `PtySession::end` (the host kills the shell process
    /// tree) and forgets the host's session record. This is a one-shot
    /// interactive attachment; it intentionally offers no resume/reattach.
    #[cfg(feature = "dispatch")]
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_pty(&self, id: &str, revision: u64, peer: ProvenPeer, sid: u32,
        request: crate::shell::admit::PtyOpenFields, mux: Arc<crate::l2::Mux>,
        host: Arc<dyn HostServices>, backend: Arc<dyn crate::recv::servers::shell::PtyBackend>)
        -> Result<(), AccessError> {
        #[cfg(not(unix))]
        { let _ = (id, revision, peer, sid, request, mux, host, backend); Err(AccessError::Unsupported) }
        #[cfg(unix)]
        {
            use crate::recv::servers::shell::attach_pty;
            use crate::shell::standard_account::ShellAccountError;
            if host.delegated_access_for(&peer.0).is_some() { return Err(AccessError::Unsupported); }
            if !crate::l2::is_l2_sid(sid) { return Err(AccessError::InvalidSpec); }
            crate::l2::note_inbound_sid(mux.transport().as_ref(), sid, "agreement open");
            let now = host.now_secs();
            self.check_veto(host.as_ref(), &peer, Some(tunlion_access::Verb::Shell))?;
            let (cancel, lifetime) = self.admit_shell(id, revision, peer, now)?;
            struct Finish(Cancellation);
            impl Drop for Finish { fn drop(&mut self) { self.0.cancel(); } }
            let _finish = Finish(cancel.clone());
            let account = self.pty_account(id, revision).map_err(|error| match error {
                ShellAccountError::Unsupported => AccessError::Unsupported,
                ShellAccountError::IdentityChanged => AccessError::Ended,
                ShellAccountError::PrivilegedService | ShellAccountError::Unavailable
                    => AccessError::Unavailable,
            })?;
            let shell = crate::shell::ShellHost::new(&backend.shell_argv(&None));
            let argv = if request.cmd.is_empty() {
                shell.interactive_args()
            } else {
                shell.exec_cmd_args(&request.cmd)
            };
            if argv.is_empty() { return Err(AccessError::Unavailable); }
            let session_id = format!("agreement\u{1}{id}\u{1}{sid:#x}");
            let session = match attach_pty(
                &mux, mux.transport(), sid, session_id.clone(), request.cols, request.rows,
                request.term, argv, None, None, None, backend.as_ref(),
                || account.revalidate().map_err(|error| error.to_string()),
            ).await {
                Ok(session) => session,
                // attach_pty sent the precise close (cap, collision, identity
                // revalidation or a backend spawn refusal).
                Err(_) => return Ok(()),
            };
            let mut guard = PtySessionGuard {
                session: Some(session.clone()), backend: backend.clone(),
                session_id: session_id.clone(), mux: mux.clone(), sid, armed: true,
            };
            let expires = match lifetime {
                Lifetime::UntilEnded => None,
                Lifetime::ExpiresAt(at) => Some(tokio::time::Instant::now()
                    + std::time::Duration::from_secs(at.saturating_sub(now))),
            };
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
            tick.tick().await;
            let veto = vetoed_later(host.as_ref(), &self.access, peer.0, Some(tunlion_access::Verb::Shell));
            tokio::pin!(veto);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut veto => {
                        teardown_pty(&session, backend.as_ref(), &session_id, &mux, sid).await;
                        guard.armed = false;
                        let _ = mux.transport().send_control(
                            &serde_json::json!({"type":"l2-close","sid":sid,"err":AccessError::Refused.to_string()}),
                        ).await;
                        return Err(AccessError::Refused);
                    }
                    _ = async {
                        match expires {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        teardown_pty(&session, backend.as_ref(), &session_id, &mux, sid).await;
                        guard.armed = false;
                        let _ = mux.transport().send_control(
                            &serde_json::json!({"type":"l2-close","sid":sid,"err":AccessError::Expired.to_string()}),
                        ).await;
                        return Err(AccessError::Expired);
                    }
                    outcome = cancel.run(std::future::pending::<()>()) => {
                        let _ = outcome;
                        teardown_pty(&session, backend.as_ref(), &session_id, &mux, sid).await;
                        guard.armed = false;
                        let _ = mux.transport().send_control(
                            &serde_json::json!({"type":"l2-close","sid":sid,"err":AccessError::Ended.to_string()}),
                        ).await;
                        return Err(AccessError::Ended);
                    }
                    _ = tick.tick() => {
                        // A client l2-close drops the stream; a natural shell
                        // exit drops it through the host's end cleanup. Either
                        // way this attachment is over: end the tree and forget
                        // the session id so a later open cannot reattach it.
                        if mux.stream_generation(sid).await.is_none() {
                            teardown_pty(&session, backend.as_ref(), &session_id, &mux, sid).await;
                            guard.armed = false;
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    /// Serve the existing confined filesystem protocol for an accepted folder.
    /// Linux pins a directory descriptor before acknowledgement, so renaming or
    /// substituting the offered path cannot redirect a live share. Other hosts
    /// refuse until they provide equivalent pinned-root integration. This is a
    /// protocol endpoint, NOT a claim that FUSE/WinFsp has mounted a local path.
    pub async fn serve_folder(&self, id: &str, revision: u64, peer: ProvenPeer, resource: &str,
        sid: u32, mux: Arc<crate::l2::Mux>, host: Arc<dyn HostServices>) -> Result<(), AccessError> {
        #[cfg(not(all(feature = "mount-server", any(target_os = "linux", target_os = "windows"))))]
        { let _=(id,revision,peer,resource,sid,mux,host); Err(AccessError::Unsupported) }
        #[cfg(all(feature = "mount-server", target_os = "linux"))]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::OpenOptionsExt;
            if host.delegated_access_for(&peer.0).is_some(){return Err(AccessError::Unsupported);}
            if !crate::l2::is_l2_sid(sid) { return Err(AccessError::InvalidSpec); }
            crate::l2::note_inbound_sid(mux.transport().as_ref(), sid, "agreement open");
            let now=host.now_secs();
            self.check_veto(host.as_ref(),&peer,Some(tunlion_access::Verb::Folders))?;
            let (folder,cancel,lifetime)=self.admit_folder(id,revision,peer,resource,now)?;
            struct Finish(Cancellation);
            impl Drop for Finish { fn drop(&mut self) { self.0.cancel(); } }
            let _finish=Finish(cancel.clone());
            // The folder resolved and pinned on a blocking thread, never this
            // runtime worker: each step reads the disk.
            let wanted=folder.path.clone();
            let pinned=crate::sim_rt::run_io(move||{
                if wanted.canonicalize()? != wanted {
                    return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
                }
                let pin=std::fs::OpenOptions::new().read(true)
                    .custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC)
                    .open(&wanted)?;
                let pinned_path=PathBuf::from(format!("/proc/self/fd/{}",pin.as_raw_fd()));
                if !pinned_path.is_dir() {
                    return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
                }
                Ok((pin,pinned_path))
            }).await;
            let (root_pin,pinned_path)=match pinned {
                Ok((pin,path))=>(Arc::new(pin),path),
                Err(e) if e.kind()==std::io::ErrorKind::InvalidInput=>return Err(AccessError::InvalidSpec),
                Err(_)=>return Err(AccessError::Unavailable),
            };
            let (rx,generation)=mux.register_access_stream(sid).await.ok_or(AccessError::Capacity)?;
            let mut cleanup=StreamCleanup { mux:mux.clone(),sid,generation,armed:true };
            let weak=Arc::downgrade(&self.state); let agreement_id=id.to_string();
            let gate_host=host.clone(); let gate_cancel=cancel.clone(); let gate_access=self.access.clone();
            let selected=ResourceAccess::Folder(folder.clone());
            let gate: crate::mount_proto::MountRequestAdmission=Arc::new(move || {
                // Retain the root descriptor until the server itself exits,
                // including when its owner's future is externally aborted.
                let _pin=&root_pin;
                let now=gate_host.now_secs();
                request_admission(gate_host.as_ref(),&gate_access,&peer.0,Some(tunlion_access::Verb::Folders)).map_err(|e|e.to_string())?;
                if gate_cancel.is_cancelled() { return Err(AccessError::Ended.to_string()); }
                let state=weak.upgrade().ok_or_else(||AccessError::Ended.to_string())?;
                let mut state=state.lock().map_err(|_|AccessError::Poisoned.to_string())?;
                state.expire(now);
                let a=state.agreements.get(&agreement_id).ok_or_else(||AccessError::NotFound.to_string())?;
                if gate_cancel.is_cancelled() || a.snapshot.state!=AgreementState::Active
                    || a.snapshot.accepted_revision!=Some(a.snapshot.revision) || !selected.retained_by(&a.snapshot.spec) {
                    return Err(AccessError::Ended.to_string());
                }
                // This is the admission linearization point. The mutex is
                // released BEFORE filesystem/network await. An already-admitted
                // write can finish during revoke; no rollback is promised.
                Ok(())
            });
            let mut caps=crate::mount_proto::mount_caps_for_root(&pinned_path);
            let read_only=folder.mode==FolderMode::ReadOnly;
            if read_only { caps.max_write_size=0; }
            let task=crate::mount_proto::spawn_mount_server_with_admission(crate::mount_proto::MountServerConfig {
                root:pinned_path,transport:mux.transport(),sid,stream:rx,protocol_version:caps.protocol_version,
                read_only,device_pub:None,access:None,host:host.clone(),log:Arc::new(crate::host::NoLog),
            },Some(gate));
            struct OwnedTask(tokio::task::JoinHandle<()>);
            impl Drop for OwnedTask { fn drop(&mut self) { self.0.abort(); } }
            let mut task=OwnedTask(task);
            let deadline=async {
                match lifetime {
                    Lifetime::UntilEnded=>std::future::pending::<()>().await,
                    Lifetime::ExpiresAt(at)=>tokio::time::sleep(std::time::Duration::from_secs(at.saturating_sub(now))).await,
                }
            };
            let mut joined=false;
            let serving=async {
                mux.transport().send_control(&serde_json::json!({"type":"mount-open-ack","sid":sid,"caps":caps})).await
                    .map_err(|_|AccessError::Unavailable)?;
                let result=(&mut task.0).await;
                joined=true;
                result.map_err(|_|AccessError::Unavailable)
            };
            let result=tokio::select! {
                biased;
                _=deadline=>Err(AccessError::Expired),
                _=vetoed_later(host.as_ref(),&self.access,peer.0,Some(tunlion_access::Verb::Folders))=>{
                    cancel.cancel();
                    Err(AccessError::Refused)
                }
                outcome=cancel.run(serving)=>match outcome {
                    DriverOutcome::Cancelled=>Err(AccessError::Ended),
                    DriverOutcome::Returned(result)=>result,
                }
            };
            if !joined { task.0.abort(); let _=(&mut task.0).await; }
            mux.drop_stream_if(sid,generation).await; cleanup.armed=false;
            let reason=result.as_ref().err().map(ToString::to_string);
            let _=mux.transport().send_control(&serde_json::json!({"type":"l2-close","sid":sid,"err":reason})).await;
            result
        }

        #[cfg(all(feature = "mount-server", target_os = "windows"))]
        {
            if host.delegated_access_for(&peer.0).is_some(){return Err(AccessError::Unsupported);}
            if !crate::l2::is_l2_sid(sid) { return Err(AccessError::InvalidSpec); }
            crate::l2::note_inbound_sid(mux.transport().as_ref(), sid, "agreement open");
            let now=host.now_secs();
            self.check_veto(host.as_ref(),&peer,Some(tunlion_access::Verb::Folders))?;
            let (folder,cancel,lifetime)=self.admit_folder(id,revision,peer,resource,now)?;
            struct Finish(Cancellation);
            impl Drop for Finish { fn drop(&mut self) { self.0.cancel(); } }
            let _finish=Finish(cancel.clone());
            // Re-check the accepted root is still canonical, then pin its
            // HANDLE before the acknowledgement. A junction/symlink root is
            // refused by the pin; a root swapped after acceptance cannot
            // redirect the share because the HANDLE, not the path, is served.
            if folder.path.canonicalize().map_err(|_| AccessError::Unavailable)? != folder.path {
                return Err(AccessError::InvalidSpec);
            }
            let root=Arc::new(crate::mount_proto::WinRoot::pin_host_path(
                &folder.path, folder.mode==FolderMode::ReadWrite,
            ).map_err(|error| if error.kind()==std::io::ErrorKind::Unsupported {
                AccessError::Unsupported
            } else {
                AccessError::Unavailable
            })?);
            let (rx,generation)=mux.register_access_stream(sid).await.ok_or(AccessError::Capacity)?;
            let mut cleanup=StreamCleanup { mux:mux.clone(),sid,generation,armed:true };
            let weak=Arc::downgrade(&self.state); let agreement_id=id.to_string();
            let gate_host=host.clone(); let gate_cancel=cancel.clone(); let gate_access=self.access.clone();
            let selected=ResourceAccess::Folder(folder.clone());
            let gate: crate::mount_proto::MountRequestAdmission=Arc::new(move || {
                // The retained root Arc keeps the pinned tree alive for the
                // server's whole life; aborting this owner drops the task and
                // with it the pin.
                let now=gate_host.now_secs();
                request_admission(gate_host.as_ref(),&gate_access,&peer.0,Some(tunlion_access::Verb::Folders)).map_err(|e|e.to_string())?;
                if gate_cancel.is_cancelled() { return Err(AccessError::Ended.to_string()); }
                let state=weak.upgrade().ok_or_else(||AccessError::Ended.to_string())?;
                let mut state=state.lock().map_err(|_|AccessError::Poisoned.to_string())?;
                state.expire(now);
                let a=state.agreements.get(&agreement_id).ok_or_else(||AccessError::NotFound.to_string())?;
                if gate_cancel.is_cancelled() || a.snapshot.state!=AgreementState::Active
                    || a.snapshot.accepted_revision!=Some(a.snapshot.revision) || !selected.retained_by(&a.snapshot.spec) {
                    return Err(AccessError::Ended.to_string());
                }
                // Admission linearization point. The mutex is released before
                // filesystem/network work; an admitted write may finish during
                // revoke and is not rolled back.
                Ok(())
            });
            let mut caps=crate::mount_proto::mount_caps_for_root(&folder.path);
            let read_only=folder.mode==FolderMode::ReadOnly;
            if read_only { caps.max_write_size=0; }
            let task=crate::mount_proto::spawn_mount_server_windows_pinned(crate::mount_proto::MountServerConfig {
                root:folder.path.clone(),transport:mux.transport(),sid,stream:rx,protocol_version:caps.protocol_version,
                read_only,device_pub:None,access:None,host:host.clone(),log:Arc::new(crate::host::NoLog),
            },root,Some(gate));
            struct OwnedTask(tokio::task::JoinHandle<()>);
            impl Drop for OwnedTask { fn drop(&mut self) { self.0.abort(); } }
            let mut task=OwnedTask(task);
            let deadline=async {
                match lifetime {
                    Lifetime::UntilEnded=>std::future::pending::<()>().await,
                    Lifetime::ExpiresAt(at)=>tokio::time::sleep(std::time::Duration::from_secs(at.saturating_sub(now))).await,
                }
            };
            let mut joined=false;
            let serving=async {
                mux.transport().send_control(&serde_json::json!({"type":"mount-open-ack","sid":sid,"caps":caps})).await
                    .map_err(|_| AccessError::Unavailable)?;
                let result=(&mut task.0).await;
                joined=true;
                result.map_err(|_| AccessError::Unavailable)
            };
            let result=tokio::select! {
                biased;
                _=deadline=>Err(AccessError::Expired),
                _=vetoed_later(host.as_ref(),&self.access,peer.0,Some(tunlion_access::Verb::Folders))=>{
                    cancel.cancel();
                    Err(AccessError::Refused)
                }
                outcome=cancel.run(serving)=>match outcome {
                    DriverOutcome::Cancelled=>Err(AccessError::Ended),
                    DriverOutcome::Returned(result)=>result,
                }
            };
            if !joined { task.0.abort(); let _=(&mut task.0).await; }
            mux.drop_stream_if(sid,generation).await; cleanup.armed=false;
            let reason=result.as_ref().err().map(ToString::to_string);
            let _=mux.transport().send_control(&serde_json::json!({"type":"l2-close","sid":sid,"err":reason})).await;
            result
        }
    }

    /// Existing L2 dispatch handoff: route an authenticated temporary open here,
    /// NOT through the standing shell/forward permission gate. Only resource ID
    /// and SID come from the peer; the target is read from accepted scope. The
    /// same per-peer Mux must receive subsequent L2 frames/close messages.
    pub async fn serve_forward(&self, id: &str, revision: u64, peer: ProvenPeer,
        resource: &str, sid: u32, mux: Arc<crate::l2::Mux>, host: Arc<dyn HostServices>) -> Result<(), AccessError> {
        #[cfg(not(feature = "forward-server"))]
        { let _ = (id, revision, peer, resource, sid, mux, host); Err(AccessError::Unsupported) }
        #[cfg(feature = "forward-server")]
        {
            if mux.access_delegated_principal(&peer.0){return Err(AccessError::Unsupported);}
            if !crate::l2::is_l2_sid(sid) { return Err(AccessError::InvalidSpec); }
            crate::l2::note_inbound_sid(mux.transport().as_ref(), sid, "agreement open");
            let now = host.now_secs();
            self.check_veto(host.as_ref(), &peer, None)?;
            let (service, cancel, lifetime) = self.admit_tcp(id, revision, peer, resource, now)?;
            struct Finish(Cancellation);
            impl Drop for Finish { fn drop(&mut self) { self.0.cancel(); } }
            let _finish = Finish(cancel.clone());
            let (rx, generation) = mux.register_access_stream(sid).await.ok_or(AccessError::Capacity)?;
            let mut cleanup = StreamCleanup { mux:mux.clone(),sid,generation,armed:true };
            let deadline = async {
                match lifetime {
                    Lifetime::UntilEnded => std::future::pending::<()>().await,
                    Lifetime::ExpiresAt(at) => tokio::time::sleep(std::time::Duration::from_secs(at.saturating_sub(now))).await,
                }
            };
            let result = tokio::select! {
                biased;
                _ = deadline => Err(AccessError::Expired),
                _ = vetoed_later(host.as_ref(), &self.access, peer.0, None) => {
                    cancel.cancel();
                    Err(AccessError::Refused)
                }
                outcome = cancel.run(mux.clone().dial_and_serve(sid, service.target.ip().to_string(), service.target.port(), rx, Some(peer.0), None)) => match outcome {
                    DriverOutcome::Cancelled => Err(AccessError::Ended),
                    // Dial success/failure is reported by the existing mux's
                    // l2-open-ack/l2-close, never invented as an endpoint here.
                    DriverOutcome::Returned(()) => Ok(()),
                }
            };
            mux.drop_stream_if(sid, generation).await;
            cleanup.armed = false;
            if let Err(ref reason) = result {
                let _ = mux.transport().send_control(&serde_json::json!({"type":"l2-close", "sid":sid, "err":reason.to_string()})).await;
            }
            result
        }
    }

    /// Serve an already authenticated stream from the existing transport. Uses
    /// the real host dial port; no new listener, tunnel, enrollment, allowlist or
    /// global environment. Target comes from accepted scope, NEVER peer input.
    /// Returning Unsupported/Unavailable is not endpoint activation success.
    pub async fn serve_tcp<S>(&self, id: &str, revision: u64, peer: ProvenPeer, resource: &str,
        stream: &mut S, host: &dyn HostServices) -> Result<(u64, u64), AccessError>
    where S: AsyncRead + AsyncWrite + Unpin {
        #[cfg(not(feature = "forward-server"))]
        { let _ = (id, revision, peer, resource, stream, host); Err(AccessError::Unsupported) }
        #[cfg(feature = "forward-server")]
        {
            if host.delegated_access_for(&peer.0).is_some(){return Err(AccessError::Unsupported);}
            self.check_veto(host, &peer, None)?;
            let (service, cancel, lifetime) = self.admit_tcp(id, revision, peer, resource, host.now_secs())?;
            // Cleanup cancellation also reclaims a completed operation's bounded slot.
            struct Finish(Cancellation);
            impl Drop for Finish { fn drop(&mut self) { self.0.cancel(); } }
            let _finish = Finish(cancel.clone());
            let transfer = async {
                let mut socket = host.connect_local_stream(&service.target.ip().to_string(), service.target.port()).await
                    .map_err(|e| if e.kind() == std::io::ErrorKind::Unsupported { AccessError::Unsupported } else { AccessError::Unavailable })?;
                tokio::io::copy_bidirectional(stream, &mut socket).await.map_err(|_| AccessError::Unavailable)
            };
            let deadline = async {
                match lifetime {
                    Lifetime::UntilEnded => std::future::pending::<()>().await,
                    Lifetime::ExpiresAt(at) => tokio::time::sleep(std::time::Duration::from_secs(at.saturating_sub(host.now_secs()))).await,
                }
            };
            tokio::select! {
                biased;
                _ = deadline => { cancel.cancel(); Err(AccessError::Expired) },
                _ = vetoed_later(host, &self.access, peer.0, None) => { cancel.cancel(); Err(AccessError::Refused) },
                outcome = cancel.run(transfer) => match outcome {
                    DriverOutcome::Cancelled => Err(AccessError::Ended),
                    DriverOutcome::Returned(result) => result,
                }
            }
        }
    }
}

// Scope signatures deliberately exclude mutable state/acceptance flags, so
// reconnect proof stays stable for the accepted revision. All scope is included.
fn acceptance_bytes(s: &AgreementSnapshot) -> Result<Vec<u8>, AccessError> {
    let mut bytes = b"tunlion/access-accept/v1\0".to_vec();
    bytes.extend(serde_json::to_vec(&(&s.id, s.revision, s.peer, s.host_peer, &s.name, s.relationship,
        &s.spec, s.lifetime, s.claim_expires_at)).map_err(|_| AccessError::InvalidSpec)?);
    Ok(bytes)
}
fn review_bytes(s: &AgreementSnapshot) -> Result<Vec<u8>, AccessError> {
    let mut bytes = b"tunlion/access-review/v1\0".to_vec();
    bytes.extend(serde_json::to_vec(s).map_err(|_| AccessError::InvalidSpec)?);
    Ok(bytes)
}
fn check_revision(s: &AgreementSnapshot, revision: u64) -> Result<(), AccessError> {
    match s.state {
        AgreementState::Ended | AgreementState::Declined => return Err(AccessError::Ended),
        AgreementState::Expired => return Err(AccessError::Expired),
        _ => {}
    }
    if s.revision != revision { return Err(AccessError::StaleRevision); }
    Ok(())
}

/// A name inside an agreement: the one label rule, `device` when nothing usable is left.
fn agreement_label(raw: &str) -> String {
    crate::device_name::label(raw).unwrap_or_else(|| crate::device_name::NO_NAME.to_string())
}

fn allocate_name(names: &BTreeSet<String>, raw: &str) -> String {
    let base = agreement_label(raw);
    if !names.contains(&base) { return base; }
    for n in 1u64.. {
        let suffix = format!("-{n}");
        let stem = base[..base.len().min(63 - suffix.len())].trim_end_matches('-');
        let candidate = format!("{stem}{suffix}");
        if !names.contains(&candidate) { return candidate; }
    }
    unreachable!("bounded agreement namespace cannot exhaust numeric suffixes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};

    fn key() -> Ed25519KeyPair {
        let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap()
    }
    fn peer(key: &Ed25519KeyPair) -> ProvenPeer {
        ProvenPeer(key.public_key().as_ref().try_into().unwrap(), None)
    }
    #[test]
    fn a_root_shell_needs_a_shell_and_is_a_widening() {
        let mut s = AccessSpec { shell: true, ..AccessSpec::default() };
        assert!(s.validate().is_ok());
        let plain = s.clone();
        s.shell_as_root = true;
        assert!(s.validate().is_ok());
        assert!(!s.is_subset_of(&plain), "adding root is a widening, accepted again");
        assert!(plain.is_subset_of(&s), "dropping root is a narrowing");
        s.shell = false;
        assert_eq!(s.validate(), Err(AccessError::InvalidSpec));
    }

    #[test]
    fn a_signed_revision_past_its_limit_ends_the_agreement_for_the_guest() {
        // The host sets a 1 s limit at t=10; the revision reaches the guest at
        // t=11, after the limit. That is the agreement ending, not a fault that
        // makes the guest leave before it can answer the host's end.
        let host = key(); let guest = key();
        let e = AgreementEngine::new(host.public_key().as_ref().try_into().unwrap(), Vec::new());
        let active = accept(&e, &offer(&e, peer(&guest)), &guest, 10);
        let review = AuthenticatedReview(active.clone());
        let revised = e.revise(&active.id, active.revision, active.spec.clone(), Lifetime::ExpiresAt(11), 10).unwrap();
        let signature: [u8; 64] = host.sign(&review_bytes(&revised).unwrap()).as_ref().try_into().unwrap();
        assert!(matches!(review.review_revision(revised.clone(), signature, 10), Ok(Revision::Review(_))), "in time: reviewed");
        assert!(matches!(review.review_revision(revised.clone(), signature, 11), Ok(Revision::Lapsed)), "late: the agreement ended");
        // Only the host can end it this way: an unsigned late revision is refused.
        assert_eq!(review.review_revision(revised, [0; 64], 11).err(), Some(AccessError::InvalidProof));
    }

    fn spec() -> AccessSpec {
        // `AccessSpec::validate` requires absolute paths; a bare `/docs` is not
        // absolute on Windows, so the fixture uses the platform's root spelling.
        let (docs, work) = if cfg!(windows) {
            (PathBuf::from(r"C:\docs"), PathBuf::from(r"C:\work"))
        } else {
            (PathBuf::from("/docs"), PathBuf::from("/work"))
        };
        AccessSpec {
            folders: vec![
                FolderAccess { id: "docs".into(), path: docs, mode: FolderMode::ReadOnly },
                FolderAccess { id: "work".into(), path: work, mode: FolderMode::ReadWrite },
            ],
            services: vec![
                ServiceAccess { id: "web".into(), target: "127.0.0.1:8080".parse().unwrap(), protocol: ServiceProtocol::Tcp },
                ServiceAccess { id: "dns".into(), target: "127.0.0.1:5353".parse().unwrap(), protocol: ServiceProtocol::Udp },
            ], shell: true, device_network: false, shell_as_root: false,
        }
    }
    fn engine() -> AgreementEngine { AgreementEngine::new([7; 32], Vec::new()) }
    fn offer(e: &AgreementEngine, p: ProvenPeer) -> AgreementSnapshot {
        e.offer(p, "Alex Laptop", spec(), Lifetime::UntilEnded, 50, 10).unwrap()
    }
    fn accept(e: &AgreementEngine, s: &AgreementSnapshot, key: &Ed25519KeyPair, now: u64) -> AgreementSnapshot {
        let message = e.acceptance_message(&s.id, s.revision, now).unwrap();
        e.accept(&s.id, s.revision, peer(key), key.sign(&message).as_ref().try_into().unwrap(), now).unwrap()
    }

    #[test]
    fn mixed_review_proof_peer_revision_and_no_permanent_store() {
        let e = engine(); let k = key(); let other = key();
        let s = offer(&e, peer(&k));
        assert_eq!(s.spec, spec());
        assert_eq!(s.relationship, Relationship::Temporary);
        assert_eq!(s.name, "alex-laptop");
        assert_eq!(e.admit_tcp(&s.id, 1, peer(&k), "web", 10).err(), Some(AccessError::NotAccepted));
        let msg = e.acceptance_message(&s.id, 1, 10).unwrap();
        let sig = k.sign(&msg).as_ref().try_into().unwrap();
        assert_eq!(e.accept(&s.id, 1, peer(&other), sig, 10), Err(AccessError::WrongPeer));
        assert_eq!(e.accept(&s.id, 1, peer(&k), [0;64], 10), Err(AccessError::InvalidProof));
        let s2 = offer(&e, peer(&k));
        assert_eq!(e.accept(&s2.id, 1, peer(&k), sig, 10), Err(AccessError::InvalidProof));
        let mut wider = s.spec.clone(); wider.device_network = true;
        let revised = e.revise(&s.id, 1, wider, Lifetime::UntilEnded, 10).unwrap();
        assert_eq!(e.accept(&s.id, 1, peer(&k), sig, 10), Err(AccessError::StaleRevision));
        assert_eq!(e.accept(&s.id, 2, peer(&k), sig, 10), Err(AccessError::InvalidProof));
        let active = accept(&e, &revised, &k, 10);
        assert_eq!(active.accepted_revision, Some(2));
        assert_eq!(e.admit_tcp(&s.id, 2, peer(&k), "dns", 10).err(), Some(AccessError::Unsupported));
    }

    #[test]
    fn decline_cancel_expiry_and_reconnect_never_restore() {
        let e = engine(); let k = key();
        let declined = offer(&e, peer(&k));
        e.decline(&declined.id, 1, 10).unwrap();
        assert_eq!(e.acceptance_message(&declined.id, 1, 10), Err(AccessError::Ended));
        let cancelled = offer(&e, peer(&k));
        e.end(&cancelled.id, 10).unwrap();
        assert_eq!(e.revise(&cancelled.id, 1, spec(), Lifetime::UntilEnded, 10), Err(AccessError::Ended));
        let unclaimed = offer(&e, peer(&k));
        assert_eq!(e.acceptance_message(&unclaimed.id, 1, 50), Err(AccessError::Expired));
        let expiring = e.offer(peer(&k), "host", spec(), Lifetime::ExpiresAt(30), 20, 10).unwrap();
        accept(&e, &expiring, &k, 10);
        let (_, cancel, _) = e.admit_tcp(&expiring.id, 1, peer(&k), "web", 29).unwrap();
        assert_eq!(e.admit_tcp(&expiring.id, 1, peer(&k), "web", 30).err(), Some(AccessError::Expired));
        assert!(cancel.is_cancelled());
        let indefinite = offer(&e, peer(&k));
        accept(&e, &indefinite, &k, 10);
        assert!(e.admit_tcp(&indefinite.id, 1, peer(&k), "web", 1000).is_ok());
        // A fresh revision after claim expiry is not a fresh invitation claim.
        let mut wider = spec(); wider.device_network = true;
        let revision = e.revise(&indefinite.id, 1, wider, Lifetime::UntilEnded, 1000).unwrap();
        accept(&e, &revision, &k, 1000);
        e.end(&indefinite.id, 1001).unwrap();
        assert_eq!(e.admit_tcp(&indefinite.id, 2, peer(&k), "web", 1002).err(), Some(AccessError::Ended));
    }

    #[test]
    fn shell_scope_is_the_accepted_revision_and_peer_not_a_caller_flag() {
        let e = engine(); let k = key(); let other = key(); let p = peer(&k);
        let s = offer(&e, p);
        assert_eq!(e.admit_shell(&s.id, 1, p, 10).err(), Some(AccessError::NotAccepted));
        let active = accept(&e, &s, &k, 10);
        assert_eq!(active.accepted_revision, Some(1));
        assert_eq!(e.admit_shell(&s.id, 1, peer(&other), 10).err(), Some(AccessError::WrongPeer));
        assert_eq!(e.admit_shell(&s.id, 2, p, 10).err(), Some(AccessError::StaleRevision));
        let (cancel, _) = e.admit_shell(&s.id, 1, p, 10).unwrap();
        assert!(!cancel.is_cancelled());
        let mut no_shell = spec(); no_shell.shell = false;
        let narrowed = e.revise(&s.id, 1, no_shell, Lifetime::UntilEnded, 10).unwrap();
        assert_eq!(narrowed.accepted_revision, Some(2));
        assert!(cancel.is_cancelled(), "removal tears down the admitted shell operation");
        assert_eq!(e.admit_shell(&s.id, 2, p, 10).err(), Some(AccessError::InvalidSpec));
        assert_eq!(e.admit_shell(&s.id, 1, p, 10).err(), Some(AccessError::StaleRevision));
        e.end(&s.id, 10).unwrap();
        assert_eq!(e.admit_shell(&s.id, 2, p, 10).err(), Some(AccessError::Ended));
    }

    #[test]
    fn root_is_signed_only_by_a_host_that_opted_in_and_adding_it_needs_a_fresh_accept() {
        let k = key(); let p = peer(&k);
        let mut root = spec(); root.shell_as_root = true;
        // A host that did not opt in signs no "as root", first or revised.
        let plain = engine();
        assert_eq!(plain.offer(p, "guest", root.clone(), Lifetime::UntilEnded, 20, 10).err(), Some(AccessError::Unsupported));
        let s = offer(&plain, p);
        assert_eq!(plain.revise(&s.id, 1, root.clone(), Lifetime::UntilEnded, 10).err(), Some(AccessError::Unsupported));
        // A host that opted in: root added to an active shell is a widening.
        let e = engine(); e.allow_root_terminal();
        let s = offer(&e, p);
        accept(&e, &s, &k, 10);
        let (cancel, _) = e.admit_shell(&s.id, 1, p, 10).unwrap();
        let revised = e.revise(&s.id, 1, root.clone(), Lifetime::UntilEnded, 10).unwrap();
        assert_eq!((revised.state, revised.accepted_revision), (AgreementState::Offered, None), "adding root waits for a fresh Accept");
        assert!(cancel.is_cancelled(), "the non-root shell ends when root is added");
        assert_eq!(e.admit_shell(&s.id, 2, p, 10).err(), Some(AccessError::NotAccepted));
        assert!(!e.root_terminal_for(&s.id, 2), "root is not served before the fresh Accept");
        let active = accept(&e, &revised, &k, 10);
        assert_eq!(active.accepted_revision, Some(2));
        assert!(e.root_terminal_for(&s.id, 2), "the accepted revision says root");
        let (root_shell, _) = e.admit_shell(&s.id, 2, p, 10).unwrap();
        // Dropping root again is a narrowing: in force without a new Accept,
        // and the root shell that was running ends.
        let back = e.revise(&s.id, 2, spec(), Lifetime::UntilEnded, 10).unwrap();
        assert_eq!(back.accepted_revision, Some(3));
        assert!(!e.root_terminal_for(&s.id, 3) && !e.root_terminal_for(&s.id, 2));
        assert!(root_shell.is_cancelled(), "the root shell does not outlive root being dropped");
    }

    #[cfg(all(unix, feature = "dispatch"))]
    #[test]
    fn the_pty_account_allows_root_only_for_a_root_agreement_on_an_opted_in_host() {
        let k = key(); let p = peer(&k);
        let mut root = spec(); root.shell_as_root = true;
        let is_root = unsafe { libc::getuid() == 0 && libc::geteuid() == 0 };
        // A plain agreement, opted-in host or not: the non-root account, so a
        // root process is refused rather than served root.
        for opted_in in [false, true] {
            let e = engine(); if opted_in { e.allow_root_terminal(); }
            let s = offer(&e, p); accept(&e, &s, &k, 10);
            match e.pty_account(&s.id, 1) {
                Ok(account) => assert!(!is_root && !account.allows_root(), "a plain agreement never resolves root (opted in {opted_in})"),
                Err(error) => assert!(is_root && error == crate::shell::standard_account::ShellAccountError::PrivilegedService, "{error:?}"),
            }
        }
        // A root agreement, accepted, on an opted-in host: root is allowed.
        let e = engine(); e.allow_root_terminal();
        let s = e.offer(p, "guest", root, Lifetime::UntilEnded, 20, 10).unwrap();
        accept(&e, &s, &k, 10);
        let account = e.pty_account(&s.id, 1).unwrap();
        assert!(account.allows_root(), "the accepted root agreement resolves allowing root");
        // A stale revision of it does not.
        if let Ok(account) = e.pty_account(&s.id, 2) { assert!(!account.allows_root()); }
    }

    #[cfg(all(unix, feature = "exec-server"))]
    mod shell_endpoint {
        use super::*;
        use crate::shell::exec::{ExecChild, ExecProcess, ExecSpawnSpec, ExecUserContext};
        use serde_json::Value;

        struct Host;
        #[async_trait::async_trait]
        impl HostServices for Host {
            fn now_secs(&self) -> u64 { 10 }
            fn settings_get_str(&self, _: &str) -> Option<String> { None }
            fn pairings(&self) -> Vec<crate::recv::store::Pairing> { Vec::new() }
            fn is_self_uid(&self, _: &str, _: Option<&str>) -> bool { false }
            fn rejoin_unwarned(&self) -> std::time::Duration { std::time::Duration::ZERO }
            fn relay_banner(&self) -> String { String::new() }
            fn relay_forbidden(&self) -> bool { false }
            fn channel_of(&self, _: &str) -> String { String::new() }
            fn fleet_rv_present(&self) -> bool { false }
        }

        struct NullTransport;
        #[async_trait::async_trait]
        impl filament_transport::net::Transport for NullTransport {
            async fn send_control(&self, _: &Value) -> anyhow::Result<()> { Ok(()) }
            async fn send_frame(&self, _: u32, _: u64, _: &[u8]) -> anyhow::Result<()> { Ok(()) }
            async fn flush(&self) -> anyhow::Result<()> { Ok(()) }
            fn max_payload(&self) -> usize { 65536 }
            fn is_dead(&self) -> bool { false }
            fn is_alive(&self) -> bool { true }
            // This end answers, so the peer's opens (L2_SID_BASE | n) are in the peer's half.
            fn sid_answerer(&self) -> bool { true }
            fn as_any(&self) -> &dyn std::any::Any { self }
        }

        /// Proves the PTY endpoint reaches no backend effect before agreement
        /// admission for the exact peer/revision.
        #[cfg(feature = "dispatch")]
        struct NeverPty;
        #[cfg(feature = "dispatch")]
        #[async_trait::async_trait]
        impl crate::recv::servers::shell::PtyBackend for NeverPty {
            async fn get_live(&self, _: &str) -> Option<Arc<dyn crate::recv::servers::shell::PtySession>> {
                panic!("looked up a session before admission")
            }
            fn reserve(&self) -> Option<Box<dyn std::any::Any + Send>> { panic!("reserved before admission") }
            async fn spawn(&self, _: crate::recv::servers::shell::PtySpawnSpec,
                _: Box<dyn std::any::Any + Send>) -> Option<Arc<dyn crate::recv::servers::shell::PtySession>> {
                panic!("spawned before admission")
            }
            async fn forget(&self, _: &str) { panic!("forgot a session before admission") }
            fn start_pumps(&self, _: Arc<dyn crate::recv::servers::shell::PtySession>,
                _: tokio::sync::mpsc::Receiver<crate::l2::PipeItem>,
                _: tokio::sync::mpsc::UnboundedReceiver<(u16, u16)>) {
                panic!("started pumps before admission")
            }
            fn shell_argv(&self, _: &Option<String>) -> Vec<String> { panic!("resolved argv before admission") }
            fn user_drop_available(&self, _: &Option<String>) -> bool { panic!("checked a user drop") }
            async fn evict_detached(&self, _: &str, _: crate::recv::servers::shell::Eviction) -> usize { panic!("evicted a session") }
            async fn end_device(&self, _: &[u8; 32]) -> usize { panic!("ended a device's sessions") }
        }

        /// Proves the endpoint never reaches program resolution, the account
        /// mechanism, or the existing spawn primitive while the agreement is
        /// not accepted for this exact peer/revision.
        struct NeverProcess;
        impl ExecProcess for NeverProcess {
            fn resolve_program(&self, _: &str) -> Option<PathBuf> { panic!("resolved before admission") }
            fn daemon_environment(&self) -> Vec<(String, String)> { panic!("environment read before admission") }
            fn user_context(&self, _: Option<&str>) -> Result<ExecUserContext, String> { panic!("account resolved before admission") }
            fn user_drop_argv(&self, _: &std::path::Path, _: &[String], _: &str) -> Result<Vec<String>, String> { panic!("account drop before admission") }
            fn spawn(&self, _: ExecSpawnSpec) -> Result<Box<dyn ExecChild>, String> { panic!("spawned before admission") }
        }

        fn request() -> crate::shell::exec::ExecOpen {
            crate::shell::exec::ExecOpen {
                run: None,
                approved: None,
                argv: vec!["/bin/true".into()],
                cwd: None, env: vec![], tty: false,
                err_sid: crate::l2::L2_SID_BASE | 62, alive_ms: None, window: None,
            }
        }

        #[tokio::test]
        async fn shell_serving_checks_the_agreement_before_it_resolves_or_spawns() {
            let e = engine(); let k = key(); let other = key(); let p = peer(&k);
            let s = offer(&e, p);
            let mux = crate::l2::Mux::new(Arc::new(NullTransport), Arc::new(Host));
            let sid = crate::l2::L2_SID_BASE | 61;
            // A sid (or stderr sid) in THIS end's half is accepted as before
            // (a mis-roled link must keep working) and reaches the agreement.
            let ours = sid | 0x4000_0000;
            let result = e.serve_shell(&s.id, 1, p, ours, request(), mux.clone(),
                Arc::new(Host), Arc::new(NeverProcess), Arc::new(crate::host::NoLog)).await;
            assert_eq!(result, Err(AccessError::NotAccepted));
            let mut our_err = request();
            our_err.err_sid |= 0x4000_0000;
            let result = e.serve_shell(&s.id, 1, p, sid, our_err, mux.clone(),
                Arc::new(Host), Arc::new(NeverProcess), Arc::new(crate::host::NoLog)).await;
            assert_eq!(result, Err(AccessError::NotAccepted));
            assert!(!mux.has_stream(ours).await);
            let result = e.serve_shell(&s.id, 1, p, sid, request(), mux.clone(),
                Arc::new(Host), Arc::new(NeverProcess), Arc::new(crate::host::NoLog)).await;
            assert_eq!(result, Err(AccessError::NotAccepted));
            assert!(!mux.has_stream(sid).await);

            accept(&e, &s, &k, 10);
            let result = e.serve_shell(&s.id, 1, peer(&other), sid, request(), mux.clone(),
                Arc::new(Host), Arc::new(NeverProcess), Arc::new(crate::host::NoLog)).await;
            assert_eq!(result, Err(AccessError::WrongPeer));
            let result = e.serve_shell(&s.id, 2, p, sid, request(), mux.clone(),
                Arc::new(Host), Arc::new(NeverProcess), Arc::new(crate::host::NoLog)).await;
            assert_eq!(result, Err(AccessError::StaleRevision));
            assert!(!mux.has_stream(sid).await);
        }
        #[cfg(feature = "dispatch")]
        #[tokio::test]
        async fn pty_serving_checks_the_agreement_before_it_reaches_the_backend() {
            let e = engine(); let k = key(); let other = key(); let p = peer(&k);
            let s = offer(&e, p);
            let mux = crate::l2::Mux::new(Arc::new(NullTransport), Arc::new(Host));
            let sid = crate::l2::L2_SID_BASE | 63;
            let request = crate::shell::admit::PtyOpenFields {
                term: "xterm-256color".into(), cmd: String::new(), cols: 100, rows: 40,
            };
            let ours = sid | 0x4000_0000;
            let result = e.serve_pty(&s.id, 1, p, ours, request.clone(), mux.clone(),
                Arc::new(Host), Arc::new(NeverPty)).await;
            assert_eq!(result, Err(AccessError::NotAccepted), "a sid in our half reaches the agreement");
            assert!(!mux.has_stream(ours).await);
            let result = e.serve_pty(&s.id, 1, p, sid, request.clone(), mux.clone(),
                Arc::new(Host), Arc::new(NeverPty)).await;
            assert_eq!(result, Err(AccessError::NotAccepted));
            assert!(!mux.has_stream(sid).await);

            accept(&e, &s, &k, 10);
            let result = e.serve_pty(&s.id, 1, peer(&other), sid, request, mux.clone(),
                Arc::new(Host), Arc::new(NeverPty)).await;
            assert_eq!(result, Err(AccessError::WrongPeer));
            assert!(!mux.has_stream(sid).await);
        }

        /// Forward and folder serving accept a sid in THIS end's half as
        /// before (it reaches the agreement) and count it.
        #[cfg(feature = "forward-server")]
        #[tokio::test]
        async fn forward_and_folder_serving_accept_a_sid_in_our_half() {
            let e = engine(); let k = key(); let p = peer(&k);
            let s = offer(&e, p);
            let mux = crate::l2::Mux::new(Arc::new(NullTransport), Arc::new(Host));
            let ours = crate::l2::L2_SID_BASE | 0x4000_0000 | 70;
            let before = crate::l2::our_half_sid_opens();
            let result = e.serve_forward(&s.id, 1, p, "web", ours, mux.clone(), Arc::new(Host)).await;
            assert_eq!(result, Err(AccessError::NotAccepted));
            #[cfg(all(feature = "mount-server", any(target_os = "linux", target_os = "windows")))]
            {
                let result = e.serve_folder(&s.id, 1, p, "folder", ours, mux.clone(), Arc::new(Host)).await;
                assert_eq!(result, Err(AccessError::NotAccepted));
            }
            assert!(crate::l2::our_half_sid_opens() > before);
            assert!(!mux.has_stream(ours).await);
        }
    }
    #[test]
    fn scoped_removal_cancels_only_affected_operations_and_names() {
        let e = engine(); let k = key();
        let s = offer(&e, peer(&k)); let unrelated = offer(&e, peer(&k));
        accept(&e, &s, &k, 10); accept(&e, &unrelated, &k, 10);
        let (_, removed, _) = e.admit_tcp(&s.id, 1, peer(&k), "web", 10).unwrap();
        let (_, retained, _) = e.admit_tcp(&unrelated.id, 1, peer(&k), "web", 10).unwrap();
        let mut smaller = spec(); smaller.services.clear();
        let revised = e.revise(&s.id, 1, smaller, Lifetime::UntilEnded, 10).unwrap();
        assert_eq!(revised.accepted_revision, Some(2));
        assert!(removed.is_cancelled()); assert!(!retained.is_cancelled());
        e.end(&s.id, 10).unwrap();
        assert!(!retained.is_cancelled());
        assert_eq!(e.snapshot(&unrelated.id, 10).unwrap().name, "alex-laptop-1");
        assert_eq!(offer(&e, peer(&k)).name, "alex-laptop");
    }

    #[test]
    fn ascending_stable_collision_labels_and_long_names() {
        let k = key();
        let e = AgreementEngine::new([7;32], vec!["alex-laptop".into()]);
        for n in 1..=3 {
            let s = offer(&e, peer(&k));
            assert_eq!(s.name, format!("alex-laptop-{n}"));
            accept(&e, &s, &k, 10);
            assert_eq!(e.snapshot(&s.id, 1000).unwrap().name, s.name);
        }
        assert_eq!(agreement_label("  A_B..C!  "), "a-b-c");
        assert_eq!(agreement_label("💻"), "device");
        let long = "a".repeat(80);
        let first = e.offer(peer(&k), &long, spec(), Lifetime::UntilEnded, 50, 10).unwrap();
        let second = e.offer(peer(&k), &long, spec(), Lifetime::UntilEnded, 50, 10).unwrap();
        assert_eq!(first.name.len(), 63); assert_eq!(second.name.len(), 63);
        assert!(second.name.ends_with("-1"));
    }

    #[test]
    fn concurrent_revision_and_revocation_are_linearized() {
        let e = Arc::new(engine()); let k = key(); let s = offer(&e, peer(&k)); accept(&e, &s, &k, 10);
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let mut jobs = Vec::new();
        for _ in 0..2 {
            let e = e.clone(); let barrier = barrier.clone(); let id = s.id.clone();
            jobs.push(std::thread::spawn(move || { barrier.wait(); e.revise(&id, 1, AccessSpec::default(), Lifetime::UntilEnded, 10) }));
        }
        barrier.wait();
        let outcomes: Vec<_> = jobs.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(outcomes.iter().filter(|r| **r == Err(AccessError::StaleRevision)).count(), 1);
        e.end(&s.id, 10).unwrap();
        assert_eq!(e.admit_tcp(&s.id, 2, peer(&k), "web", 10).err(), Some(AccessError::Ended));
    }

    #[test]
    fn concurrent_open_and_end_cannot_leave_a_live_permission() {
        let k = key(); let p = peer(&k);
        for _ in 0..32 {
            let e = Arc::new(engine()); let s = offer(&e,p); accept(&e,&s,&k,10);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let job = { let e=e.clone(); let id=s.id.clone(); let barrier=barrier.clone();
                std::thread::spawn(move || { barrier.wait(); e.admit_tcp(&id,1,p,"web",10) }) };
            barrier.wait(); e.end(&s.id,10).unwrap();
            match job.join().unwrap() {
                Ok((_,cancel,_)) => assert!(cancel.is_cancelled()),
                Err(error) => assert_eq!(error,AccessError::Ended),
            }
            assert_eq!(e.admit_tcp(&s.id,1,p,"web",10).err(),Some(AccessError::Ended));
        }
    }

    #[test]
    fn bounded_events_require_snapshot_reset_and_drop_revokes() {
        let e = engine(); let k = key(); let s = offer(&e, peer(&k)); accept(&e, &s, &k, 10);
        let (_, cancel, _) = e.admit_tcp(&s.id, 1, peer(&k), "web", 10).unwrap();
        for revision in 1..300 { e.revise(&s.id, revision, spec(), Lifetime::UntilEnded, 10).unwrap(); }
        let page = e.events(0, 10).unwrap();
        assert_eq!(page.events.len(), MAX_EVENTS); assert!(page.reset_required);
        assert!(!e.events(page.latest, 10).unwrap().reset_required);
        drop(e); assert!(cancel.is_cancelled());
    }

    #[cfg(all(feature="mount-server",target_os="linux"))]
    mod folders {
        use super::*;
        use crate::mount_proto::{MountOp,MountRequest,MountResponse,MountResult};
        use serde_json::Value;
        use tokio::sync::mpsc;

        struct Fixture(PathBuf);
        impl Fixture {
            fn new() -> Self {
                let mut random=[0;16];getrandom::getrandom(&mut random).unwrap();
                let path=std::env::temp_dir().join(format!("access-folders-{}",hex::encode(random)));
                std::fs::create_dir(&path).unwrap(); Self(path)
            }
        }
        impl Drop for Fixture { fn drop(&mut self) { let _=std::fs::remove_dir_all(&self.0); } }
        struct Capture {
            controls:mpsc::UnboundedSender<Value>,frames:mpsc::UnboundedSender<Vec<u8>>,
            cut:Option<(Arc<AgreementEngine>,String)>,
        }
        #[async_trait::async_trait]
        impl filament_transport::net::Transport for Capture {
            async fn send_control(&self,msg:&Value)->anyhow::Result<()> { let _=self.controls.send(msg.clone());Ok(()) }
            async fn send_frame(&self,_:u32,_:u64,payload:&[u8])->anyhow::Result<()> {
                let _=self.frames.send(payload.to_vec());
                if let Some((engine,id))=&self.cut {
                    let (header,_)=crate::mount_proto::decode_frame(payload);
                    if serde_json::from_slice::<Value>(header).ok().is_some_and(|v|v["id"]==1) { engine.end(id,10).unwrap(); }
                }
                Ok(())
            }
            async fn flush(&self)->anyhow::Result<()> { Ok(()) }
            fn max_payload(&self)->usize { 65536 }
            fn is_dead(&self)->bool { false }
            fn is_alive(&self)->bool { true }
            // This end answers, so the peer's opens (L2_SID_BASE | n) are in the peer's half.
            fn sid_answerer(&self) -> bool { true }
            fn as_any(&self)->&dyn std::any::Any { self }
        }
        fn transport(cut:Option<(Arc<AgreementEngine>,String)>)->(Arc<Capture>,mpsc::UnboundedReceiver<Value>,mpsc::UnboundedReceiver<Vec<u8>>) {
            let (controls,cr)=mpsc::unbounded_channel();let (frames,fr)=mpsc::unbounded_channel();
            (Arc::new(Capture{controls,frames,cut}),cr,fr)
        }
        async fn request(mux:&crate::l2::Mux,sid:u32,frames:&mut mpsc::UnboundedReceiver<Vec<u8>>,id:u64,op:MountOp)->MountResponse {
            request_data(mux,sid,frames,id,op).await.0
        }
        fn wire_op(mut op:MountOp)->MountOp {
            let encode=|path:&mut String|{*path=crate::mount_proto::path_encode(std::path::Path::new(path));};
            match &mut op {
                MountOp::GetAttr{path}|MountOp::ReadLink{path}|MountOp::Open{path,..}|MountOp::Create{path,..}
                |MountOp::Unlink{path}|MountOp::MkDir{path,..}|MountOp::RmDir{path}|MountOp::Truncate{path,..}=>encode(path),
                MountOp::Rename{from,to}=>{encode(from);encode(to);},
                _=>{},
            }op
        }
        async fn request_data(mux:&crate::l2::Mux,sid:u32,frames:&mut mpsc::UnboundedReceiver<Vec<u8>>,id:u64,op:MountOp)->(MountResponse,Option<Vec<u8>>) {
            let mut header=serde_json::to_vec(&MountRequest{id,bin:None,op:wire_op(op)}).unwrap();header.push(b'\n');
            mux.on_frame(sid,bytes::Bytes::from(header)).await;
            let response=tokio::time::timeout(std::time::Duration::from_secs(2),frames.recv()).await.unwrap().unwrap();
            let (header,data)=crate::mount_proto::decode_frame(&response);
            (serde_json::from_slice(header).unwrap(),data.map(|data|data.to_vec()))
        }
        fn agreement(e:&AgreementEngine,key:&Ed25519KeyPair,root:&std::path::Path,mode:FolderMode)->AgreementSnapshot {
            let spec=AccessSpec{folders:vec![FolderAccess::canonical("folder".into(),root,mode).unwrap()],..AccessSpec::default()};
            let s=e.offer(peer(key),"folder-host",spec,Lifetime::UntilEnded,50,10).unwrap();accept(e,&s,key,10);s
        }

        #[tokio::test]
        async fn folder_readonly_confines_and_root_substitution_cannot_redirect_active_share() {
            let fixture=Fixture::new();let root=fixture.0.join("root");std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("original"),b"private data").unwrap();
            let outside=fixture.0.join("outside");std::fs::write(&outside,b"outside secret").unwrap();
            std::os::unix::fs::symlink(&outside,root.join("escape")).unwrap();
            let e=Arc::new(engine());let k=key();let s=agreement(&e,&k,&root,FolderMode::ReadOnly);
            let (t,mut controls,mut frames)=transport(None);let mux=crate::l2::Mux::new(t,Arc::new(crate::host::NoHost));
            let sid=crate::l2::L2_SID_BASE|41;
            let serving={let e=e.clone();let id=s.id.clone();let mux=mux.clone();let p=peer(&k);
                tokio::spawn(async move{e.serve_folder(&id,1,p,"folder",sid,mux,Arc::new(crate::host::NoHost)).await})};
            let ack=controls.recv().await.unwrap();assert_eq!(ack["type"],"mount-open-ack");assert_eq!(ack["caps"]["max_write_size"],0);
            assert!(matches!(request(&mux,sid,&mut frames,1,MountOp::GetAttr{path:"original".into()}).await.result,MountResult::Ok(_)));
            let opened=request(&mux,sid,&mut frames,11,MountOp::Open{path:"original".into(),flags:libc::O_RDONLY}).await;
            let MountResult::Ok(opened)=opened.result else {panic!("read-only file open failed")};
            let (_,data)=request_data(&mux,sid,&mut frames,12,MountOp::Read{fh:opened["fh"].as_u64().unwrap(),offset:0,size:32}).await;
            assert_eq!(data.unwrap(),b"private data");
            for (id,op) in [
                (2,MountOp::Truncate{path:"original".into(),size:0}),
                (3,MountOp::Rename{from:"original".into(),to:"changed".into()}),
                (4,MountOp::Open{path:"escape".into(),flags:libc::O_RDONLY}),
                (5,MountOp::Open{path:"../outside".into(),flags:libc::O_RDONLY}),
            ] { assert!(matches!(request(&mux,sid,&mut frames,id,op).await.result,MountResult::Err(_))); }
            assert_eq!(std::fs::read(root.join("original")).unwrap(),b"private data");
            let moved=fixture.0.join("moved");std::fs::rename(&root,&moved).unwrap();std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("replacement-only"),b"wrong root").unwrap();
            assert!(matches!(request(&mux,sid,&mut frames,6,MountOp::GetAttr{path:"original".into()}).await.result,MountResult::Ok(_)));
            assert!(matches!(request(&mux,sid,&mut frames,7,MountOp::GetAttr{path:"replacement-only".into()}).await.result,MountResult::Err(_)));
            let other=crate::l2::L2_SID_BASE|42;let _other_rx=mux.register_stream(other).await.unwrap();
            e.end(&s.id,10).unwrap();assert_eq!(serving.await.unwrap(),Err(AccessError::Ended));
            assert!(!mux.has_stream(sid).await);assert!(mux.has_stream(other).await);mux.drop_stream(other).await;
        }

        #[tokio::test]
        async fn folder_writable_operations_work_but_cannot_escape_and_abort_reaps_task() {
            let fixture=Fixture::new();let root=fixture.0.join("root");std::fs::create_dir(&root).unwrap();
            let e=Arc::new(engine());let k=key();let s=agreement(&e,&k,&root,FolderMode::ReadWrite);
            let (t,mut controls,mut frames)=transport(None);let mux=crate::l2::Mux::new(t,Arc::new(crate::host::NoHost));
            let sid=crate::l2::L2_SID_BASE|43;
            let serving={let e=e.clone();let id=s.id.clone();let mux=mux.clone();let p=peer(&k);
                tokio::spawn(async move{e.serve_folder(&id,1,p,"folder",sid,mux,Arc::new(crate::host::NoHost)).await})};
            assert_eq!(controls.recv().await.unwrap()["type"],"mount-open-ack");
            let created=request(&mux,sid,&mut frames,1,MountOp::Create{path:"created".into(),mode:0o600,flags:libc::O_RDWR}).await;
            let MountResult::Ok(created)=created.result else{panic!("writable create failed")};
            let mut header=serde_json::to_vec(&MountRequest{id:11,bin:Some(true),op:MountOp::Write{fh:created["fh"].as_u64().unwrap(),offset:0,size:7}}).unwrap();header.push(b'\n');
            mux.on_frame(sid,bytes::Bytes::from(crate::mount_proto::encode_frame(&header,Some(b"written")))).await;
            let response=frames.recv().await.unwrap();
            let response:MountResponse=serde_json::from_slice(crate::mount_proto::decode_frame(&response).0).unwrap();
            assert!(matches!(response.result,MountResult::Ok(_)));
            assert_eq!(std::fs::read(root.join("created")).unwrap(),b"written");
            assert!(matches!(request(&mux,sid,&mut frames,2,MountOp::Rename{from:"created".into(),to:"renamed".into()}).await.result,MountResult::Ok(_)));
            assert!(root.join("renamed").exists());
            assert!(matches!(request(&mux,sid,&mut frames,3,MountOp::Rename{from:"renamed".into(),to:"../escape".into()}).await.result,MountResult::Err(_)));
            assert!(!fixture.0.join("escape").exists());
            serving.abort();assert!(serving.await.unwrap_err().is_cancelled());
            tokio::time::timeout(std::time::Duration::from_secs(2),async{while mux.has_stream(sid).await{tokio::task::yield_now().await;}}).await.unwrap();
            assert!(root.join("renamed").exists());
        }

        #[tokio::test]
        async fn buffered_requests_recheck_agreement_after_revoke_without_cadence_delay() {
            let fixture=Fixture::new();std::fs::write(fixture.0.join("keep"),b"never truncate").unwrap();
            let e=Arc::new(engine());let k=key();let s=agreement(&e,&k,&fixture.0,FolderMode::ReadWrite);
            let (_,cancel,_)=e.admit_folder(&s.id,1,peer(&k),"folder",10).unwrap();
            let (t,_controls,mut frames)=transport(Some((e.clone(),s.id.clone())));
            let (tx,rx)=mpsc::channel(4);
            let task=crate::mount_proto::spawn_mount_server_with_admission(crate::mount_proto::MountServerConfig{
                root:fixture.0.clone(),transport:t,sid:crate::l2::L2_SID_BASE|44,stream:rx,protocol_version:1,
                read_only:false,device_pub:None,access:None,host:Arc::new(crate::host::NoHost),log:Arc::new(crate::host::NoLog),
            },Some(Arc::new(move||if cancel.is_cancelled(){Err("agreement ended".into())}else{Ok(())})));
            let first=MountRequest{id:1,bin:None,op:wire_op(MountOp::GetAttr{path:"keep".into()})};
            let second=MountRequest{id:2,bin:None,op:wire_op(MountOp::Truncate{path:"keep".into(),size:0})};
            let third=MountRequest{id:3,bin:None,op:wire_op(MountOp::GetAttr{path:"keep".into()})};
            let mut batch=Vec::new();for req in [first,second,third]{batch.extend(serde_json::to_vec(&req).unwrap());batch.push(b'\n');}
            tx.send(Some(bytes::Bytes::from(batch))).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2),task).await.unwrap().unwrap();
            assert_eq!(std::fs::read(fixture.0.join("keep")).unwrap(),b"never truncate");
            let first:Value=serde_json::from_slice(crate::mount_proto::decode_frame(&frames.recv().await.unwrap()).0).unwrap();assert_eq!(first["id"],1);
            let second:Value=serde_json::from_slice(crate::mount_proto::decode_frame(&frames.recv().await.unwrap()).0).unwrap();assert_eq!(second["id"],2);assert_eq!(second["status"],"err");
            assert!(frames.try_recv().is_err());
            assert_eq!(e.snapshot(&s.id,10).unwrap().state,AgreementState::Ended);
        }

        #[cfg(feature="dispatch")]
        #[tokio::test]
        async fn authenticated_folder_async_reads_preserve_binary_bytes_over_same_mux_and_revoke() {
            use crate::send::ceremony::{Ceremony,Inbound,TemporaryBinding,TemporaryRole};
            use crate::mount_proto::{MountClient,path_encode,parse_mount_caps,DEFAULT_MOUNT_MAX_SIZE};
            use crate::driver::Cancellation;
            struct Bridge {
                peer:std::sync::Mutex<std::sync::Weak<crate::l2::Mux>>,
                controls:mpsc::UnboundedSender<Value>,
                // Opposite on the two ends, as on a real link.
                answerer:bool,
            }
            #[async_trait::async_trait]
            impl filament_transport::net::Transport for Bridge {
                async fn send_control(&self,v:&Value)->anyhow::Result<()> {
                    let _=self.controls.send(v.clone());
                    if v["type"]=="l2-close" {
                        let peer=self.peer.lock().unwrap().upgrade();
                        if let (Some(peer),Some(sid))=(peer,crate::l2::wire_sid(v)) { peer.on_close(sid,crate::refusal::Refused::from_close(v)).await; }
                    }Ok(())
                }
                async fn send_frame(&self,sid:u32,_:u64,payload:&[u8])->anyhow::Result<()> {
                    let peer=self.peer.lock().unwrap().upgrade().ok_or_else(||anyhow::anyhow!("peer mux closed"))?;
                    peer.on_frame(sid,bytes::Bytes::copy_from_slice(payload)).await;Ok(())
                }
                async fn flush(&self)->anyhow::Result<()> {Ok(())}
                fn max_payload(&self)->usize{65536}
                fn is_dead(&self)->bool{false}
                fn is_alive(&self)->bool{true}
                fn sid_answerer(&self)->bool{self.answerer}
                fn as_any(&self)->&dyn std::any::Any{self}
            }
            let fixture=Fixture::new();
            let expected:Vec<u8>=(0..DEFAULT_MOUNT_MAX_SIZE as usize*2+13).map(|n|(n%256)as u8).collect();
            std::fs::write(fixture.0.join("binary"),&expected).unwrap();std::fs::write(fixture.0.join("empty"),b"").unwrap();
            let hostkey=key();let hostpub=peer(&hostkey).public_key();let recipient=key();let recipientpub=peer(&recipient).public_key();
            let e=Arc::new(AgreementEngine::new(hostpub,Vec::new()));
            let scope=AccessSpec{folders:vec![FolderAccess::canonical("folder".into(),&fixture.0,FolderMode::ReadOnly).unwrap()],..AccessSpec::default()};
            let binding=TemporaryBinding::new(hostpub,&scope,Lifetime::UntilEnded,50).unwrap();
            let mut hostcer=Ceremony::new_temporary("folder fixture words","1234",binding.clone(),TemporaryRole::Host);
            let mut recipientcer=Ceremony::new_temporary("folder fixture words","1234",binding.clone(),TemporaryRole::Recipient);
            let hm=hostcer.msg_payload();let rm=recipientcer.msg_payload();hostcer.on_signal(&rm,None);recipientcer.on_signal(&hm,None);
            crate::send::ceremony::confirm_pair(&mut hostcer,("host-fp","recipient-fp"),&mut recipientcer,("recipient-fp","host-fp"));
            let msg=recipientcer.temporary_possession_message(recipientpub,hostpub).unwrap();
            let proven=hostcer.authenticate_temporary_peer(hostpub,recipientpub,recipient.sign(&msg).as_ref().try_into().unwrap()).unwrap();
            let s=e.offer_bound(proven,&binding,"folder-host",scope,Lifetime::UntilEnded,50,10).unwrap();
            let host_signature=hostkey.sign(&e.review_message(&s.id,1,10).unwrap()).as_ref().try_into().unwrap();
            let review=recipientcer.review_temporary_offer(s.clone(),host_signature,recipientpub,10).unwrap();
            e.accept(&s.id,1,proven,recipient.sign(&review.acceptance_message().unwrap()).as_ref().try_into().unwrap(),10).unwrap();

            let (control_tx,mut controls)=mpsc::unbounded_channel();
            let ht=Arc::new(Bridge{peer:std::sync::Mutex::new(std::sync::Weak::new()),controls:control_tx.clone(),answerer:true});
            let rt=Arc::new(Bridge{peer:std::sync::Mutex::new(std::sync::Weak::new()),controls:control_tx,answerer:false});
            let hmux=crate::l2::Mux::new(ht.clone(),Arc::new(crate::host::NoHost));let rmux=crate::l2::Mux::new(rt.clone(),Arc::new(crate::host::NoHost));
            *ht.peer.lock().unwrap()=Arc::downgrade(&rmux);*rt.peer.lock().unwrap()=Arc::downgrade(&hmux);
            let unrelated=crate::l2::L2_SID_BASE|50;let _unrelated_rx=rmux.register_stream(unrelated).await.unwrap();
            let sid=crate::l2::L2_SID_BASE|51;let sid2=crate::l2::L2_SID_BASE|52;
            let mut tasks=Vec::new();let mut clients=Vec::new();
            for sid in [sid,sid2] {
                let rx=rmux.register_stream(sid).await.unwrap();
                let engine=e.clone();let id=s.id.clone();let mux=hmux.clone();
                tasks.push(tokio::spawn(async move{engine.serve_folder(&id,1,proven,"folder",sid,mux,Arc::new(crate::host::NoHost)).await}));
                let ack=tokio::time::timeout(std::time::Duration::from_secs(2),controls.recv()).await.unwrap().unwrap();
                assert_eq!(ack["type"],"mount-open-ack");assert_eq!(ack["sid"],sid);
                let caps=parse_mount_caps(ack["caps"].clone()).unwrap();
                clients.push(MountClient::from_mux_v2_with_mode(rt.clone(),sid,rx,caps,review.snapshot().spec.folders[0].mode.clone()));
            }
            let mut second=clients.pop().unwrap();let mut first=clients.pop().unwrap();
            let open=|path:&str|MountOp::Open{path:path_encode(std::path::Path::new(path)),flags:libc::O_RDONLY};
            let opened=first.call(open("binary")).await.unwrap();let MountResult::Ok(opened)=opened.result else{panic!("open failed")};let fh=opened["fh"].as_u64().unwrap();
            let opened2=second.call(open("binary")).await.unwrap();let MountResult::Ok(opened2)=opened2.result else{panic!("second open failed")};let fh2=opened2["fh"].as_u64().unwrap();
            let stop=Cancellation::default();let timeout=std::time::Duration::from_secs(2);
            let (a,b)=tokio::join!(first.read_binary(fh,0,32,timeout,&stop),second.read_binary(fh2,20,32,timeout,&stop));
            assert_eq!(&a.unwrap()[..],&expected[..32]);assert_eq!(&b.unwrap()[..],&expected[20..52]);
            let mut received=Vec::new();
            loop {let chunk=first.read_binary(fh,received.len()as u64,DEFAULT_MOUNT_MAX_SIZE,timeout,&stop).await.unwrap();if chunk.is_empty(){break;}received.extend_from_slice(&chunk);}
            assert_eq!(received,expected);
            let empty=first.call(open("empty")).await.unwrap();let MountResult::Ok(empty)=empty.result else{panic!("empty open failed")};
            assert!(first.read_binary(empty["fh"].as_u64().unwrap(),0,DEFAULT_MOUNT_MAX_SIZE,timeout,&stop).await.unwrap().is_empty());
            assert!(first.call(MountOp::Truncate{path:path_encode(std::path::Path::new("binary")),size:0}).await.is_err());
            first.call(MountOp::Release{fh}).await.unwrap();
            e.end(&s.id,10).unwrap();for task in tasks{assert_eq!(task.await.unwrap(),Err(AccessError::Ended));}
            assert!(second.read_binary(fh2,0,1,timeout,&stop).await.is_err());
            assert!(rmux.has_stream(unrelated).await);rmux.drop_stream(unrelated).await;
            assert_eq!(std::fs::read(fixture.0.join("binary")).unwrap(),expected);
        }
    }

    #[cfg(all(feature="mount-server",target_os="windows"))]
    mod windows_folders {
        use super::*;
        use crate::mount_proto::{MountOp,MountRequest,MountResponse,MountResult};
        use serde_json::Value;
        use tokio::sync::mpsc;

        const O_RDONLY:i32=0;
        const O_RDWR:i32=2;

        struct Fixture(PathBuf);
        impl Fixture {
            fn new() -> Self {
                let mut random=[0;16];getrandom::getrandom(&mut random).unwrap();
                let path=std::env::temp_dir().join(format!("access-folders-win-{}",hex::encode(random)));
                std::fs::create_dir(&path).unwrap(); Self(path)
            }
        }
        impl Drop for Fixture { fn drop(&mut self) { let _=std::fs::remove_dir_all(&self.0); } }

        fn junction(target:&std::path::Path,link:&std::path::Path)->bool {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW:u32=0x0800_0000;
            std::process::Command::new("cmd")
                .creation_flags(CREATE_NO_WINDOW)
                .arg("/C").arg("mklink").arg("/J").arg(link).arg(target)
                .status().map(|s|s.success()).unwrap_or(false)
        }
        fn require_junction(target:&std::path::Path,link:&std::path::Path) {
            assert!(junction(target,link),"required Windows coverage: mklink /J is unavailable");
        }

        #[test]
        fn folder_canonical_refuses_a_junction_root() {
            let fixture=Fixture::new();
            let outside=fixture.0.join("outside");std::fs::create_dir(&outside).unwrap();
            let link=fixture.0.join("link");
            require_junction(&outside,&link);
            assert_eq!(
                FolderAccess::canonical("folder".into(),&link,FolderMode::ReadOnly).unwrap_err(),
                AccessError::InvalidSpec
            );
        }

        struct Capture {
            controls:mpsc::UnboundedSender<Value>,frames:mpsc::UnboundedSender<Vec<u8>>,
        }
        #[async_trait::async_trait]
        impl filament_transport::net::Transport for Capture {
            async fn send_control(&self,msg:&Value)->anyhow::Result<()> { let _=self.controls.send(msg.clone());Ok(()) }
            async fn send_frame(&self,_:u32,_:u64,payload:&[u8])->anyhow::Result<()> {
                let _=self.frames.send(payload.to_vec());Ok(())
            }
            async fn flush(&self)->anyhow::Result<()> { Ok(()) }
            fn max_payload(&self)->usize { 65536 }
            fn is_dead(&self)->bool { false }
            fn is_alive(&self)->bool { true }
            // This end answers, so the peer's opens (L2_SID_BASE | n) are in the peer's half.
            fn sid_answerer(&self) -> bool { true }
            fn as_any(&self)->&dyn std::any::Any { self }
        }
        fn transport()->(Arc<Capture>,mpsc::UnboundedReceiver<Value>,mpsc::UnboundedReceiver<Vec<u8>>) {
            let (controls,cr)=mpsc::unbounded_channel();let (frames,fr)=mpsc::unbounded_channel();
            (Arc::new(Capture{controls,frames}),cr,fr)
        }
        fn wire_op(mut op:MountOp)->MountOp {
            let encode=|path:&mut String|{*path=crate::mount_proto::path_encode(std::path::Path::new(path));};
            match &mut op {
                MountOp::GetAttr{path}|MountOp::ReadLink{path}|MountOp::Open{path,..}|MountOp::Create{path,..}
                |MountOp::Unlink{path}|MountOp::MkDir{path,..}|MountOp::RmDir{path}|MountOp::Truncate{path,..}=>encode(path),
                MountOp::Rename{from,to}=>{encode(from);encode(to);},
                _=>{},
            }op
        }
        async fn request(mux:&crate::l2::Mux,sid:u32,frames:&mut mpsc::UnboundedReceiver<Vec<u8>>,id:u64,op:MountOp)->MountResponse {
            request_data(mux,sid,frames,id,op).await.0
        }
        async fn request_data(mux:&crate::l2::Mux,sid:u32,frames:&mut mpsc::UnboundedReceiver<Vec<u8>>,id:u64,op:MountOp)->(MountResponse,Option<Vec<u8>>) {
            let mut header=serde_json::to_vec(&MountRequest{id,bin:None,op:wire_op(op)}).unwrap();header.push(b'\n');
            mux.on_frame(sid,bytes::Bytes::from(header)).await;
            let response=tokio::time::timeout(std::time::Duration::from_secs(2),frames.recv()).await.unwrap().unwrap();
            let (header,data)=crate::mount_proto::decode_frame(&response);
            (serde_json::from_slice(header).unwrap(),data.map(|data|data.to_vec()))
        }
        fn agreement(e:&AgreementEngine,key:&Ed25519KeyPair,root:&std::path::Path,mode:FolderMode)->AgreementSnapshot {
            let spec=AccessSpec{folders:vec![FolderAccess::canonical("folder".into(),root,mode).unwrap()],..AccessSpec::default()};
            let s=e.offer(peer(key),"folder-host",spec,Lifetime::UntilEnded,50,10).unwrap();accept(e,&s,key,10);s
        }

        #[tokio::test]
        async fn folder_readonly_confines_root_substitution_and_end_closes_only_its_sid() {
            let fixture=Fixture::new();let root=fixture.0.join("root");std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("original"),b"private data").unwrap();
            let outside=fixture.0.join("outside");std::fs::create_dir(&outside).unwrap();
            std::fs::write(outside.join("secret"),b"outside secret").unwrap();
            require_junction(&outside,&root.join("escape"));
            let e=Arc::new(engine());let k=key();let s=agreement(&e,&k,&root,FolderMode::ReadOnly);
            let (t,mut controls,mut frames)=transport();let mux=crate::l2::Mux::new(t,Arc::new(crate::host::NoHost));
            let sid=crate::l2::L2_SID_BASE|61;
            let serving={let e=e.clone();let id=s.id.clone();let mux=mux.clone();let p=peer(&k);
                tokio::spawn(async move{e.serve_folder(&id,1,p,"folder",sid,mux,Arc::new(crate::host::NoHost)).await})};
            let ack=tokio::time::timeout(std::time::Duration::from_secs(2),controls.recv()).await.unwrap().unwrap();
            assert_eq!(ack["type"],"mount-open-ack");assert_eq!(ack["caps"]["max_write_size"],0);
            assert!(matches!(request(&mux,sid,&mut frames,1,MountOp::GetAttr{path:"original".into()}).await.result,MountResult::Ok(_)));
            let opened=request(&mux,sid,&mut frames,11,MountOp::Open{path:"original".into(),flags:O_RDONLY}).await;
            let MountResult::Ok(opened)=opened.result else {panic!("read-only file open failed")};
            let (_,data)=request_data(&mux,sid,&mut frames,12,MountOp::Read{fh:opened["fh"].as_u64().unwrap(),offset:0,size:32}).await;
            assert_eq!(data.unwrap(),b"private data");
            for (id,op) in [
                (2,MountOp::Truncate{path:"original".into(),size:0}),
                (3,MountOp::Rename{from:"original".into(),to:"changed".into()}),
                (4,MountOp::Open{path:"escape/secret".into(),flags:O_RDONLY}),
                (5,MountOp::Open{path:"../outside/secret".into(),flags:O_RDONLY}),
            ] { assert!(matches!(request(&mux,sid,&mut frames,id,op).await.result,MountResult::Err(_))); }
            assert_eq!(std::fs::read(root.join("original")).unwrap(),b"private data");
            assert_eq!(std::fs::read(outside.join("secret")).unwrap(),b"outside secret");
            let moved=fixture.0.join("moved");
            if std::fs::rename(&root,&moved).is_ok() {
                std::fs::create_dir(&root).unwrap();
                std::fs::write(root.join("replacement-only"),b"wrong root").unwrap();
                assert!(matches!(request(&mux,sid,&mut frames,6,MountOp::GetAttr{path:"original".into()}).await.result,MountResult::Ok(_)));
                assert!(matches!(request(&mux,sid,&mut frames,7,MountOp::GetAttr{path:"replacement-only".into()}).await.result,MountResult::Err(_)));
            } else {
                assert!(root.is_dir()&&!moved.exists());
                assert!(matches!(request(&mux,sid,&mut frames,6,MountOp::GetAttr{path:"original".into()}).await.result,MountResult::Ok(_)));
            }
            let other=crate::l2::L2_SID_BASE|62;let _other_rx=mux.register_stream(other).await.unwrap();
            e.end(&s.id,10).unwrap();assert_eq!(serving.await.unwrap(),Err(AccessError::Ended));
            assert!(!mux.has_stream(sid).await);assert!(mux.has_stream(other).await);mux.drop_stream(other).await;
        }

        #[tokio::test]
        async fn folder_writable_operations_work_and_abort_reaps_task() {
            let fixture=Fixture::new();let root=fixture.0.join("root");std::fs::create_dir(&root).unwrap();
            let e=Arc::new(engine());let k=key();let s=agreement(&e,&k,&root,FolderMode::ReadWrite);
            let (t,mut controls,mut frames)=transport();let mux=crate::l2::Mux::new(t,Arc::new(crate::host::NoHost));
            let sid=crate::l2::L2_SID_BASE|63;
            let serving={let e=e.clone();let id=s.id.clone();let mux=mux.clone();let p=peer(&k);
                tokio::spawn(async move{e.serve_folder(&id,1,p,"folder",sid,mux,Arc::new(crate::host::NoHost)).await})};
            assert_eq!(controls.recv().await.unwrap()["type"],"mount-open-ack");
            let created=request(&mux,sid,&mut frames,1,MountOp::Create{path:"created".into(),mode:0o600,flags:O_RDWR}).await;
            let MountResult::Ok(created)=created.result else{panic!("writable create failed")};
            let mut header=serde_json::to_vec(&MountRequest{id:11,bin:Some(true),op:MountOp::Write{fh:created["fh"].as_u64().unwrap(),offset:0,size:7}}).unwrap();header.push(b'\n');
            mux.on_frame(sid,bytes::Bytes::from(crate::mount_proto::encode_frame(&header,Some(b"written")))).await;
            let response=frames.recv().await.unwrap();
            let response:MountResponse=serde_json::from_slice(crate::mount_proto::decode_frame(&response).0).unwrap();
            assert!(matches!(response.result,MountResult::Ok(_)));
            assert_eq!(std::fs::read(root.join("created")).unwrap(),b"written");
            assert!(matches!(request(&mux,sid,&mut frames,2,MountOp::Rename{from:"created".into(),to:"renamed".into()}).await.result,MountResult::Ok(_)));
            assert!(root.join("renamed").exists());
            assert!(matches!(request(&mux,sid,&mut frames,3,MountOp::Rename{from:"renamed".into(),to:"../escape".into()}).await.result,MountResult::Err(_)));
            assert!(!fixture.0.join("escape").exists());
            serving.abort();assert!(serving.await.unwrap_err().is_cancelled());
            tokio::time::timeout(std::time::Duration::from_secs(2),async{while mux.has_stream(sid).await{tokio::task::yield_now().await;}}).await.unwrap();
            assert!(root.join("renamed").exists());
        }
    }


    #[cfg(all(feature = "forward-server", feature = "dispatch"))]
    #[tokio::test]
    async fn real_tcp_host_activation_and_live_end_close_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use crate::send::ceremony::{Ceremony, Inbound, TemporaryBinding, TemporaryRole};
        struct TcpHost;
        #[async_trait::async_trait]
        impl HostServices for TcpHost {
            fn now_secs(&self) -> u64 { 10 }
            fn settings_get_str(&self, _: &str) -> Option<String> { None }
            fn pairings(&self) -> Vec<crate::recv::store::Pairing> { Vec::new() }
            fn is_self_uid(&self, _: &str, _: Option<&str>) -> bool { false }
            fn rejoin_unwarned(&self) -> std::time::Duration { std::time::Duration::ZERO }
            fn relay_banner(&self) -> String { String::new() }
            fn relay_forbidden(&self) -> bool { false }
            fn channel_of(&self, _: &str) -> String { String::new() }
            fn fleet_rv_present(&self) -> bool { false }
            async fn connect_local_stream(&self, host: &str, port: u16) -> std::io::Result<tokio::net::TcpStream> {
                tokio::net::TcpStream::connect((host, port)).await
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let host_key = key(); let host_pub = peer(&host_key).public_key();
        let e = Arc::new(AgreementEngine::new(host_pub, Vec::new())); let k = key();
        let scope = AccessSpec { services: vec![ServiceAccess { id: "echo".into(), target, protocol: ServiceProtocol::Tcp }], ..AccessSpec::default() };
        let binding = TemporaryBinding::new(host_pub, &scope, Lifetime::UntilEnded, 50).unwrap();
        let mut a = Ceremony::new_temporary("real test words", "1234", binding.clone(), TemporaryRole::Host);
        let mut b = Ceremony::new_temporary("real test words", "1234", binding.clone(), TemporaryRole::Recipient);
        let am = a.msg_payload(); let bm = b.msg_payload();
        a.on_signal(&bm,None); b.on_signal(&am,None);
        crate::send::ceremony::confirm_pair(&mut a,("host-fp","recipient-fp"),&mut b,("recipient-fp","host-fp"));
        let possession = b.temporary_possession_message(peer(&k).public_key(), host_pub).unwrap();
        let proven = a.authenticate_temporary_peer(host_pub, peer(&k).public_key(), k.sign(&possession).as_ref().try_into().unwrap()).unwrap();
        let s = e.offer_bound(proven, &binding, "echo", scope, Lifetime::UntilEnded, 50, 10).unwrap();
        let review = b.review_temporary_offer(s.clone(), host_key.sign(&e.review_message(&s.id,1,10).unwrap()).as_ref().try_into().unwrap(),peer(&k).public_key(),10).unwrap();
        e.accept(&s.id,1,proven,k.sign(&review.acceptance_message().unwrap()).as_ref().try_into().unwrap(),10).unwrap();
        let (mut client, mut transport) = tokio::io::duplex(1024);
        let serving = { let e = e.clone(); let id = s.id.clone(); let p = peer(&k);
            tokio::spawn(async move { e.serve_tcp(&id, 1, p, "echo", &mut transport, &TcpHost).await }) };
        let (mut accepted, _) = listener.accept().await.unwrap();
        client.write_all(b"real scope").await.unwrap();
        let mut bytes = [0;10]; accepted.read_exact(&mut bytes).await.unwrap(); assert_eq!(&bytes, b"real scope");
        accepted.write_all(b"ok").await.unwrap();
        let mut reply = [0;2]; client.read_exact(&mut reply).await.unwrap(); assert_eq!(&reply, b"ok");
        e.end(&s.id, 10).unwrap();
        assert_eq!(serving.await.unwrap(), Err(AccessError::Ended));
        assert_eq!(accepted.read(&mut bytes).await.unwrap(), 0);
        assert_eq!(client.read(&mut reply).await.unwrap(), 0);
        // Unsupported host is not activation; no invented working endpoint.
        let s = e.offer(peer(&k), "echo", s.spec, Lifetime::UntilEnded, 50, 10).unwrap(); accept(&e, &s, &k, 10);
        let (_, mut stream) = tokio::io::duplex(64);
        assert_eq!(e.serve_tcp(&s.id, 1, peer(&k), "echo", &mut stream, &crate::host::NoHost).await, Err(AccessError::Unavailable));

        // The actual existing L2 mux is also exercised, not only a generic IO seam.
        struct Capture(tokio::sync::mpsc::UnboundedSender<serde_json::Value>, tokio::sync::mpsc::UnboundedSender<Vec<u8>>);
        #[async_trait::async_trait]
        impl filament_transport::net::Transport for Capture {
            async fn send_control(&self, msg: &serde_json::Value) -> anyhow::Result<()> { self.0.send(msg.clone()).unwrap(); Ok(()) }
            async fn send_frame(&self, _: u32, _: u64, payload: &[u8]) -> anyhow::Result<()> { self.1.send(payload.to_vec()).unwrap(); Ok(()) }
            async fn flush(&self) -> anyhow::Result<()> { Ok(()) }
            fn max_payload(&self) -> usize { 1024 }
            fn is_dead(&self) -> bool { false }
            fn is_alive(&self) -> bool { true }
            // This end answers, so the peer's opens (L2_SID_BASE | n) are in the peer's half.
            fn sid_answerer(&self) -> bool { true }
            fn as_any(&self) -> &dyn std::any::Any { self }
        }
        let (controls,mut control_rx) = tokio::sync::mpsc::unbounded_channel();
        let (frames,mut frame_rx) = tokio::sync::mpsc::unbounded_channel();
        let mux = crate::l2::Mux::new(Arc::new(Capture(controls,frames)),Arc::new(TcpHost));
        let sid = crate::l2::L2_SID_BASE | 9;
        let serving = { let e=e.clone(); let id=s.id.clone(); let mux=mux.clone();
            tokio::spawn(async move { e.serve_forward(&id,1,proven,"echo",sid,mux,Arc::new(TcpHost)).await }) };
        let (mut socket,_) = listener.accept().await.unwrap();
        let ack = control_rx.recv().await.unwrap(); assert_eq!(ack["type"],"l2-open-ack");
        mux.on_frame(sid,bytes::Bytes::from_static(b"mux bytes")).await;
        let mut received=[0;9]; socket.read_exact(&mut received).await.unwrap(); assert_eq!(&received,b"mux bytes");
        socket.write_all(b"mux reply").await.unwrap();
        assert_eq!(frame_rx.recv().await.unwrap(),b"mux reply");
        e.end(&s.id,10).unwrap();
        assert_eq!(serving.await.unwrap(),Err(AccessError::Ended));
        assert_eq!(socket.read(&mut received).await.unwrap(),0);
        assert!(!mux.has_stream(sid).await);
        let close = control_rx.recv().await.unwrap(); assert_eq!(close["type"],"l2-close");
        // Cancellation of the embedding future also reaps pumps. Cleanup must
        // not remove another stream's SID on this same shared mux.
        let unrelated_sid = crate::l2::L2_SID_BASE | 10;
        let _unrelated_rx = mux.register_stream(unrelated_sid).await.unwrap();
        let next = e.offer(peer(&k),"echo",s.spec.clone(),Lifetime::UntilEnded,50,10).unwrap(); accept(&e,&next,&k,10);
        let aborted_sid = crate::l2::L2_SID_BASE | 11;
        let serving = { let e=e.clone(); let id=next.id.clone(); let mux=mux.clone();
            tokio::spawn(async move { e.serve_forward(&id,1,proven,"echo",aborted_sid,mux,Arc::new(TcpHost)).await }) };
        let (mut socket,_) = listener.accept().await.unwrap();
        assert_eq!(control_rx.recv().await.unwrap()["type"],"l2-open-ack");
        serving.abort(); assert!(serving.await.unwrap_err().is_cancelled());
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(2),socket.read(&mut received)).await.unwrap().unwrap(),0);
        assert!(!mux.has_stream(aborted_sid).await);
        assert!(mux.has_stream(unrelated_sid).await);
        mux.drop_stream(unrelated_sid).await;
    }

    /// A host whose access store is a real one on disk, with a real clock and
    /// a short recheck cadence.
    struct StoreHost { dir: PathBuf, me: [u8; 32] }
    #[async_trait::async_trait]
    impl HostServices for StoreHost {
        fn now_secs(&self) -> u64 { crate::access_store::now_utc_secs() }
        fn settings_get_str(&self, _: &str) -> Option<String> { None }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { Vec::new() }
        fn is_self_uid(&self, _: &str, _: Option<&str>) -> bool { false }
        fn rejoin_unwarned(&self) -> std::time::Duration { std::time::Duration::ZERO }
        fn relay_banner(&self) -> String { String::new() }
        fn relay_forbidden(&self) -> bool { false }
        fn channel_of(&self, _: &str) -> String { String::new() }
        fn fleet_rv_present(&self) -> bool { false }
        fn config_dir(&self) -> PathBuf { self.dir.clone() }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> { Some(self.me) }
        fn revoke_recheck_interval(&self) -> std::time::Duration { std::time::Duration::from_millis(20) }
    }

    fn store_host(me: [u8; 32], members: &[[u8; 32]]) -> (crate::access_gate::test_store::TestMesh, StoreHost) {
        let mesh = crate::access_gate::test_store::TestMesh::new(me, members);
        let host = StoreHost { dir: mesh.dir.clone(), me };
        (mesh, host)
    }

    #[test]
    fn veto_is_empty_without_a_store_and_closed_on_a_store_without_a_key() {
        let access = crate::access_store::SharedAccessStore::new();
        let peer = [9; 32];
        // No store: nothing can be frozen or switched off; the agreement decides.
        assert_eq!(agreement_veto(&crate::host::NoHost, &access, &peer, Some(tunlion_access::Verb::Shell)), None);
        // A store this host cannot ask (no device key): refused, never allowed.
        let (_mesh, host) = store_host([1; 32], &[]);
        struct Keyless(StoreHost);
        #[async_trait::async_trait]
        impl HostServices for Keyless {
            fn settings_get_str(&self, _: &str) -> Option<String> { None }
            fn pairings(&self) -> Vec<crate::recv::store::Pairing> { Vec::new() }
            fn is_self_uid(&self, _: &str, _: Option<&str>) -> bool { false }
            fn rejoin_unwarned(&self) -> std::time::Duration { std::time::Duration::ZERO }
            fn relay_banner(&self) -> String { String::new() }
            fn relay_forbidden(&self) -> bool { false }
            fn channel_of(&self, _: &str) -> String { String::new() }
            fn fleet_rv_present(&self) -> bool { false }
            fn config_dir(&self) -> PathBuf { self.0.dir.clone() }
        }
        assert_eq!(
            agreement_veto(&Keyless(host), &access, &peer, None),
            Some(tunlion_access::Reason::NoChain)
        );
    }

    /// Lockdown vetoes temporary access with and without a store: every verb
    /// but files, and a port. The flag is per test thread (access_gate).
    #[test]
    fn lockdown_vetoes_temporary_access_with_or_without_a_store() {
        use tunlion_access::{Reason, Verb};
        let access = crate::access_store::SharedAccessStore::new();
        let me = [1; 32];
        let them = [2; 32];
        let (_mesh, host) = store_host(me, &[them]);
        crate::access_gate::set_lockdown(true);
        let no_store: Vec<_> = [Some(Verb::Shell), Some(Verb::Folders), None, Some(Verb::Files)]
            .into_iter()
            .map(|v| agreement_veto(&crate::host::NoHost, &access, &them, v))
            .collect();
        let with_store: Vec<_> = [Some(Verb::Shell), Some(Verb::Folders), None, Some(Verb::Files)]
            .into_iter()
            .map(|v| agreement_veto(&host, &access, &them, v))
            .collect();
        crate::access_gate::set_lockdown(false);
        let want = vec![Some(Reason::Lockdown), Some(Reason::Lockdown), Some(Reason::Lockdown), None];
        assert_eq!(no_store, want, "no store");
        assert_eq!(with_store, want, "with a store");
        assert_eq!(agreement_veto(&host, &access, &them, Some(Verb::Shell)), None, "lockdown off");
    }

    /// A new mount request is refused by the engine half too: the record is
    /// fine (no cut, no lapse) and the grant is withdrawn (this device's never,
    /// a freeze), and the request is refused, not only a cut session.
    #[test]
    fn a_new_request_is_refused_when_the_record_is_fine_and_the_grant_is_withdrawn() {
        use tunlion_access::Verb;
        use tunlion_objects::{Object, Verb as ObjVerb};
        let me = [1; 32];
        let them = [2; 32];
        let (mesh, host) = store_host(me, &[them]);
        let access = crate::access_store::SharedAccessStore::new();
        assert!(request_admission(&host, &access, &them, Some(Verb::Folders)).is_ok(), "both fine");
        mesh.owner(Object::Never { who: tunlion_objects::Grantee::All, verb: ObjVerb::Folders, on: tunlion_objects::Target::Device(me) });
        assert!(matches!(request_admission(&host, &access, &them, Some(Verb::Folders)), Err(AccessError::Ended)), "never folders");
        mesh.owner(Object::Freeze { device: them });
        assert!(matches!(request_admission(&host, &access, &them, Some(Verb::Folders)), Err(AccessError::Ended)), "frozen");
    }

    #[test]
    fn a_freeze_vetoes_every_resource_and_never_vetoes_its_verb() {
        use tunlion_access::{Reason, Verb};
        use tunlion_objects::{Object, Verb as ObjVerb};
        let me = [1; 32];
        let them = [2; 32];
        let (mesh, host) = store_host(me, &[them]);
        let access = crate::access_store::SharedAccessStore::new();
        // Nothing against an agreement yet, for any resource.
        for verb in [Some(Verb::Shell), Some(Verb::Folders), None] {
            assert_eq!(agreement_veto(&host, &access, &them, verb), None, "{verb:?}");
        }
        // The never switch for shell on this device wins over a shell agreement,
        // and only over shell.
        mesh.owner(Object::Never { who: tunlion_objects::Grantee::All, verb: ObjVerb::Shell, on: tunlion_objects::Target::Device(me) });
        assert_eq!(agreement_veto(&host, &access, &them, Some(Verb::Shell)), Some(Reason::Never));
        assert_eq!(agreement_veto(&host, &access, &them, Some(Verb::Folders)), None);
        assert_eq!(agreement_veto(&host, &access, &them, None), None);
        // A freeze of the peer wins over every resource.
        mesh.owner(Object::Freeze { device: them });
        for verb in [Some(Verb::Shell), Some(Verb::Folders), None] {
            assert_eq!(agreement_veto(&host, &access, &them, verb), Some(Reason::Freeze), "{verb:?}");
        }
    }

    /// A served agreement is refused at admission when the peer is frozen, and
    /// the same serve without the freeze gets past the veto (the inert host
    /// then has no local stream: Unsupported).
    #[cfg(feature = "forward-server")]
    #[tokio::test]
    async fn serving_an_agreement_to_a_frozen_peer_is_refused_before_any_dial() {
        use tunlion_objects::Object;
        let host_key = key(); let me = peer(&host_key).public_key();
        let k = key(); let them = peer(&k).public_key();
        let (mesh, host) = store_host(me, &[them]);
        let e = AgreementEngine::new(me, Vec::new());
        let now = host.now_secs();
        let scope = AccessSpec {
            services: vec![ServiceAccess { id: "echo".into(), target: "127.0.0.1:9".parse().unwrap(), protocol: ServiceProtocol::Tcp }],
            ..AccessSpec::default()
        };
        let s = e.offer(peer(&k), "echo", scope, Lifetime::UntilEnded, now + 60, now).unwrap();
        accept(&e, &s, &k, now);
        let (_, mut stream) = tokio::io::duplex(64);
        let control = e.serve_tcp(&s.id, 1, peer(&k), "echo", &mut stream, &host).await;
        assert_ne!(control, Err(AccessError::Refused), "nothing is frozen yet: {control:?}");
        mesh.owner(Object::Freeze { device: them });
        let (_, mut stream) = tokio::io::duplex(64);
        assert_eq!(
            e.serve_tcp(&s.id, 1, peer(&k), "echo", &mut stream, &host).await,
            Err(AccessError::Refused)
        );
    }

    /// The reviewer's case: a claim code issued (offered and accepted) before
    /// lockdown, claimed after `tunlion set lockdown on` wrote the settings
    /// file, is refused. The serving process is told nothing: it reads the
    /// file again on its own.
    #[cfg(feature = "forward-server")]
    #[tokio::test]
    async fn a_claim_code_issued_before_lockdown_is_refused_after_it() {
        let host_key = key(); let me = peer(&host_key).public_key();
        let k = key(); let them = peer(&k).public_key();
        let (_mesh, host) = store_host(me, &[them]);
        let config = host.dir.join("config");
        std::fs::write(&config, "relay auto\n").unwrap();
        crate::access_gate::set_lockdown_file(config.clone());
        let e = AgreementEngine::new(me, Vec::new());
        let now = host.now_secs();
        let scope = AccessSpec {
            services: vec![ServiceAccess { id: "echo".into(), target: "127.0.0.1:9".parse().unwrap(), protocol: ServiceProtocol::Tcp }],
            ..AccessSpec::default()
        };
        let s = e.offer(peer(&k), "echo", scope, Lifetime::UntilEnded, now + 60, now).unwrap();
        accept(&e, &s, &k, now);
        std::fs::write(&config, "relay auto\nlockdown on\n").unwrap();
        crate::access_gate::refresh_lockdown();
        let (_, mut stream) = tokio::io::duplex(64);
        let got = e.serve_tcp(&s.id, 1, peer(&k), "echo", &mut stream, &host).await;
        // Editing the file back to off changes nothing: turning lockdown off
        // takes the owner's approval.
        std::fs::write(&config, "relay auto\nlockdown off\n").unwrap();
        crate::access_gate::refresh_lockdown();
        let still = crate::access_gate::lockdown();
        crate::access_gate::approve_lockdown_off();
        assert_eq!(got, Err(AccessError::Refused), "claimed under lockdown");
        assert!(still, "a settings-file edit to off is ignored without the owner's approval");
        let (_, mut stream) = tokio::io::duplex(64);
        assert_ne!(
            e.serve_tcp(&s.id, 1, peer(&k), "echo", &mut stream, &host).await,
            Err(AccessError::Refused),
            "lockdown off: the claim serves again"
        );
    }

    /// A live temporary session ends when the settings file turns lockdown
    /// on, without anyone telling the serving process (the recheck re-reads it).
    #[tokio::test]
    async fn the_recheck_ends_a_live_agreement_when_the_settings_file_locks_down() {
        let me = [1; 32];
        let them = [2; 32];
        let (_mesh, host) = store_host(me, &[them]);
        let config = host.dir.join("config");
        std::fs::write(&config, "lockdown off\n").unwrap();
        crate::access_gate::set_lockdown_file(config.clone());
        let access = crate::access_store::SharedAccessStore::new();
        let watch = vetoed_later(&host, &access, them, Some(tunlion_access::Verb::Shell));
        tokio::pin!(watch);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut watch).await.is_err(),
            "not locked down: the recheck keeps the session"
        );
        std::fs::write(&config, "lockdown on\n").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut watch)
            .await
            .expect("the recheck must see the settings file within its cadence");
        assert_eq!(crate::access_gate::read_lockdown_file(&config), (true, None));
        std::fs::write(&config, "lockdown maybe\n").unwrap();
        let (on, problem) = crate::access_gate::read_lockdown_file(&config);
        assert!(!on && problem.is_some(), "an invalid value counts as off, and says why");
    }

    /// The recheck: a live serve re-asks on the host's cadence and ends when a
    /// freeze arrives after it started.
    #[tokio::test]
    async fn the_recheck_ends_a_live_agreement_when_a_freeze_arrives() {
        use tunlion_objects::Object;
        let me = [1; 32];
        let them = [2; 32];
        let (mesh, host) = store_host(me, &[them]);
        let access = crate::access_store::SharedAccessStore::new();
        let watch = vetoed_later(&host, &access, them, Some(tunlion_access::Verb::Folders));
        tokio::pin!(watch);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut watch).await.is_err(),
            "nothing is frozen: the recheck must keep the agreement"
        );
        mesh.owner(Object::Freeze { device: them });
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut watch)
            .await
            .expect("the recheck must see the freeze within its cadence");
    }
}
