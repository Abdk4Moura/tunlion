//! Bringing a device or a person in from this device: a code for one of the
//! owner's own devices, an invite for another person, and a join key.
//!
//! All three are the CLI's signed invitation, minted and armed through the
//! one shared policy (`filament_peerloop::invitation::mint_armed`) with the
//! CLI's defaults, and claimed through this Core's running receiver (the
//! shared `EnrollmentService`). Nothing about the token, its signature, its
//! claim or its use count is decided here:
//!
//! - own device: `add --for device` (#1082). The token's kind is the owner's
//!   own device, so a joiner is asked, in its own words, whether it joins as
//!   one of the owner's devices; once it joins, its mesh enrolment takes owner
//!   proof ([`OwnerProofStep`]).
//! - person: `add --for person`. The kind `person` is signed into the token,
//!   so the joiner is never asked to hand over control.
//! - unattended device: the main menu's "An unattended device" (`add --for
//!   runner`), an invitation a device claims on its own. Not a `tlk_` join key.
//!   Ephemeral, transfer only by default, one box unless reuse is asked for.
//!
//! The state of a code is read from the same durable files the CLI reads: the
//! invitation use ledger, and the device record the claim wrote.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use filament_cap::ephemeral::Reuse;
use filament_id::UserKey;
use filament_peerloop::access_store::{is_owner_enrolled, now_utc_secs, PersistentAccessStore};
use filament_peerloop::invitation::{self as policy, InvitationKind, InvitationRequest};
use filament_peerloop::recv::store::{record_is_ephemeral, DeviceStore};
use serde_json::Value;

use crate::host::{existing_device_key, CoreSettings};
use crate::{Core, CoreError, CoreInvitationReuse, EngineState};

/// The CLI's default lifetime for an own-device invitation (`add --for
/// device`): 30 days.
pub const OWN_DEVICE_DEFAULT_SECS: u64 = 30 * 24 * 3600;
/// The CLI's default lifetime for a person's invite and a join key: 1 hour.
pub const SHORT_DEFAULT_SECS: u64 = 3600;
/// The longest a single `wait_join_code` call blocks.
pub const MAX_WAIT_SECS: u64 = 3600;
/// How long a used-up code may wait for its device record before the claim
/// is reported as failed (the use is counted before the record is written).
const CLAIM_SETTLE: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(250);
/// `wait_join_code` checks that something still listens once in this many polls.
const LISTEN_EVERY: u32 = 8;

/// Who the code brings in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum JoinCodeKind {
    /// Another of the owner's own devices (`add --for device`).
    OwnDevice,
    /// Another person (`add --for person`).
    Person,
    /// An unattended device: an invitation any device claims on its own, as a
    /// temporary member (`add --for runner`, "An unattended device"). Not a
    /// `tlk_` join key, which `join-key create` makes.
    JoinKey,
}

impl JoinCodeKind {
    fn policy(self) -> InvitationKind {
        match self {
            Self::OwnDevice => InvitationKind::Device,
            Self::Person => InvitationKind::Person,
            Self::JoinKey => InvitationKind::Runner,
        }
    }

    fn from_armed(kind: Option<&str>) -> Option<Self> {
        match kind? {
            "device" => Some(Self::OwnDevice),
            "person" => Some(Self::Person),
            "runner" => Some(Self::JoinKey),
            _ => None,
        }
    }

    fn default_secs(self) -> u64 {
        match self {
            Self::OwnDevice => OWN_DEVICE_DEFAULT_SECS,
            Self::Person | Self::JoinKey => SHORT_DEFAULT_SECS,
        }
    }
}

/// What to make. Every field may be left empty for the CLI's default.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinCodeRequest {
    /// How long the code can be used, in seconds (1 second to 30 days).
    /// `None` is the CLI's default: 30 days for an own device, 1 hour
    /// otherwise.
    pub length_secs: Option<u64>,
    /// The name the joiner is listed under here. `None` lets it name itself.
    pub name: Option<String>,
    /// What it may do (`transfer`, `mount`, `shell`, `route:<cidr>`, ...).
    /// Empty is the default: send files only.
    pub capabilities: Vec<String>,
    /// The person's deliberate yes to `shell` or `all-ports`, which give
    /// owner-equivalent authority. Refused without it.
    pub confirm_remote_authority: bool,
    /// How many may join. Join keys only; `None` is one. A code for one
    /// device or one person is used once.
    pub reuse: Option<CoreInvitationReuse>,
}

/// A code to show. `token` is the signed invitation the other device joins
/// with (`tunlion join`, or this library's `join_invitation`), as bytes, once:
/// the app shows it and draws its QR from these bytes. It is a credential:
/// never log it, so it is not a String and `Debug` redacts it.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinCode {
    /// The code's id (the invitation id `tunlion devices` lists), for
    /// `join_code_status`, `wait_join_code` and `end_join_code`.
    pub id: String,
    pub kind: JoinCodeKind,
    /// The invitation text's UTF-8 bytes: the code to show, and exactly what
    /// its QR carries.
    pub token: Vec<u8>,
    /// When it stops working, Unix seconds.
    pub expires_at: u64,
    /// What a device that joins may do, exactly as signed.
    pub capabilities: Vec<String>,
    /// How many may join; `None` with `reusable` for any number.
    pub max_uses: Option<u32>,
    pub reusable: bool,
}

impl std::fmt::Debug for JoinCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinCode")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("token", &format_args!("<{} bytes, redacted>", self.token.len()))
            .field("expires_at", &self.expires_at)
            .field("capabilities", &self.capabilities)
            .field("max_uses", &self.max_uses)
            .field("reusable", &self.reusable)
            .finish()
    }
}

/// A refused withdraw, as a sentence (never a Rust debug form).
fn withdraw_refused(refusal: filament_peerloop::recv::store::InvitationRefusal) -> &'static str {
    use filament_peerloop::recv::store::InvitationRefusal as R;
    match refusal {
        R::Withdrawn => "This code was already taken back.",
        R::AlreadyUsed | R::UseLimitReached => "This code is already used up, so there is nothing to take back.",
        R::Unverifiable => "Couldn't take this code back: its record on this device can't be read. Nothing was changed.",
    }
}

/// Where a joined own device stands in the owner's mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerProofStep {
    /// A person or a join key: nothing is enrolled, nothing to prove.
    NotNeeded,
    /// This device keeps no owner mesh (no access store), so there is no
    /// enrolment to sign here; the join made it one of the owner's devices.
    NoMesh,
    /// It joined, and its enrolment in the mesh waits for owner proof.
    NeedsOwnerProof,
    /// Enrolled in the mesh with owner proof.
    Enrolled,
}

/// One device that joined with a code.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinedDevice {
    /// Its name here, as `devices()` lists it.
    pub name: String,
    /// Its device public key, hex.
    pub device_pub: String,
    /// What it may do.
    pub capabilities: Vec<String>,
    /// When its access ends, Unix seconds, when bounded.
    pub access_ends: Option<u64>,
    pub owner_proof: OwnerProofStep,
}

/// The state of a code.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum JoinCodeState {
    /// It can be used, and this device is listening for it.
    Waiting,
    /// It can be used, but nothing on this device is listening, so nobody can
    /// join until the receiver is on again.
    NotListening,
    /// Used: every join it allows has happened (see `joined`).
    Joined,
    /// Its time ran out. A reusable join key reports who joined before that.
    Expired,
    /// Withdrawn with `end_join_code` or `withdraw_invitation`.
    Withdrawn,
    /// It was used up, but no device record followed: the claim was refused
    /// after it was counted (a revoked device key, for example).
    Failed { reason: String },
}

/// A code's state and who has joined with it so far.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinCodeStatus {
    pub id: String,
    pub kind: JoinCodeKind,
    pub state: JoinCodeState,
    pub joined: Vec<JoinedDevice>,
    /// Claims counted so far.
    pub uses: u64,
    pub expires_at: u64,
}

/// What this Core knows about a code it is following.
#[derive(Debug, Clone)]
pub(crate) struct Tracked {
    key_id: String,
    kind: JoinCodeKind,
    expires: u64,
    /// `Some(n)` admits n joins, `None` any number.
    total: Option<u64>,
    /// Device keys recorded before the code was made; a join key's box is a
    /// record that was not there. `None` when the code was made by another
    /// process (only own-device and person joins are then found).
    before: Option<BTreeSet<String>>,
    used_up_since: Option<Instant>,
}

/// The codes this Core made or was asked about, by id.
#[derive(Default)]
pub(crate) struct JoinCodes(Mutex<HashMap<String, Tracked>>);

/// One in-flight redemption: its polled status plus the cancel flag the
/// ceremony thread checks between steps. In-memory only until commit.
pub(crate) struct RedeemRecord {
    status: Mutex<RedeemStatus>,
    cancelled: std::sync::atomic::AtomicBool,
}

impl RedeemRecord {
    fn new(id: String) -> Self {
        Self {
            status: Mutex::new(RedeemStatus {
                id,
                state: RedeemState::Connecting,
                result: None,
                failure: None,
            }),
            cancelled: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> RedeemStatus {
        self.status.lock().unwrap().clone()
    }

    fn set(&self, state: RedeemState, failure: Option<String>) {
        let mut status = self.status.lock().unwrap();
        status.state = state;
        status.failure = failure;
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Redemptions this Core has started and not yet forgotten (join_codes.rs
/// sessions, like `JoinCodes`): poll targets for `wait_redeem`.
#[derive(Default)]
pub(crate) struct Redeems(pub(crate) Mutex<HashMap<String, std::sync::Arc<RedeemRecord>>>);

impl Redeems {
    fn insert(&self, record: std::sync::Arc<RedeemRecord>) {
        self.0.lock().unwrap().insert(record.snapshot().id, record);
    }

    fn get(&self, id: &str) -> Option<std::sync::Arc<RedeemRecord>> {
        self.0.lock().unwrap().get(id).cloned()
    }
}

static REDEEM_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

const NO_OWNER: &str = "This device has no owner identity, so it cannot bring anyone in. Create or restore your identity first. Nothing was made.";
const ONE_USE: &str = "A code for one device or one person is used once. Choose An unattended device to let more than one device join. Nothing was made.";
const UNKNOWN_CODE: &str = "No code with that id can be followed here: it ended, or it was never made on this device.";
const CLAIM_FAILED: &str = "Someone used this code, but their device did not join: it was refused after the code was counted. Make a new code. Nothing else changed.";

fn usage(e: anyhow::Error) -> CoreError {
    CoreError::Usage(format!("{e:#}"))
}

/// The CLI's split of `route:<cidr>[,<cidr>]` out of the ability list, so
/// the prefixes travel in the signed ceiling. Pure.
fn split_routes(capabilities: &[String]) -> (Vec<String>, Vec<String>) {
    let mut caps = Vec::new();
    let mut routes = Vec::new();
    for entry in capabilities {
        match entry.split_once(':') {
            Some((name, cidr)) if name.trim().eq_ignore_ascii_case("route") => {
                caps.push("route".to_string());
                routes.extend(cidr.split(',').map(str::trim).filter(|c| !c.is_empty()).map(str::to_string));
            }
            _ => caps.push(entry.clone()),
        }
    }
    (caps, routes)
}

/// The shared policy request for `kind`, with the CLI's defaults. Pure.
pub(crate) fn policy_request(
    kind: JoinCodeKind,
    request: &JoinCodeRequest,
    owner_name: String,
) -> Result<InvitationRequest, CoreError> {
    let reuse = match request.reuse {
        None => Reuse::Once,
        Some(r) => r.to_policy()?,
    };
    if kind != JoinCodeKind::JoinKey && reuse != Reuse::Once {
        return Err(CoreError::Usage(ONE_USE.into()));
    }
    let (capabilities, routes) = split_routes(&request.capabilities);
    Ok(InvitationRequest {
        owner_name,
        invitee_name: request.name.clone().filter(|n| !n.trim().is_empty()),
        kind: kind.policy(),
        capabilities,
        expires_secs: request.length_secs.unwrap_or_else(|| kind.default_secs()),
        reuse,
        ephemeral: kind == JoinCodeKind::JoinKey,
        routes,
        confirm_remote_authority: request.confirm_remote_authority,
    })
}

fn reuse_total(reuse: &Reuse) -> Option<u64> {
    match reuse {
        Reuse::Once => Some(1),
        Reuse::N(n) => Some(u64::from(*n)),
        Reuse::Reusable => None,
    }
}

fn record_pub(record: &Value) -> Option<&str> {
    record["deviceCert"]["devicePub"].as_str()
}

fn device_pubs(store: &DeviceStore) -> BTreeSet<String> {
    store.devices_records().iter().filter_map(record_pub).map(str::to_string).collect()
}

/// Whether `record` joined with the code `t`. A device the owner keeps (own
/// device, person) carries the invitation's absolute expiry as its access end,
/// the rule the CLI's `add` reports uptake by; a join key's box ends at its
/// own lease, so it is a new ephemeral record. The invited kind, when
/// recorded, must agree. Pure.
pub(crate) fn joined_by(t: &Tracked, record: &Value) -> bool {
    let Some(key) = record_pub(record) else { return false };
    let ephemeral = record_is_ephemeral(record);
    if ephemeral != (t.kind == JoinCodeKind::JoinKey) {
        return false;
    }
    if ephemeral {
        return t.before.as_ref().is_some_and(|before| !before.contains(key));
    }
    let want = if t.kind == JoinCodeKind::OwnDevice { "device" } else { "person" };
    let kind_agrees = record["invitedAs"].as_str().is_none_or(|k| k == want);
    kind_agrees && record["principalExpires"].as_u64() == Some(t.expires)
}

/// Where the joined own device `device_pub` stands: the CLI's own-device
/// check (`own_device::enrol_joined`) reads the same access store.
fn owner_proof(dir: &Path, kind: JoinCodeKind, device_pub: &str) -> OwnerProofStep {
    if kind != JoinCodeKind::OwnDevice {
        return OwnerProofStep::NotNeeded;
    }
    if !PersistentAccessStore::exists(dir) {
        return OwnerProofStep::NoMesh;
    }
    let (Ok(ps), Some(dev)) = (
        PersistentAccessStore::open(dir),
        hex::decode(device_pub).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()),
    ) else {
        return OwnerProofStep::NeedsOwnerProof;
    };
    let me = existing_device_key(&dir.join("overlay.ed25519")).and_then(|k| k.public_key_bytes().ok());
    if is_owner_enrolled(ps.store(), me.as_ref(), ps.local_state(), &dev, now_utc_secs()) {
        OwnerProofStep::Enrolled
    } else {
        OwnerProofStep::NeedsOwnerProof
    }
}

/// The state, from the counted uses, who joined, the clock, a withdrawal and
/// whether anything listens. Pure apart from `used_up_since`, which it sets.
pub(crate) fn state_of(
    t: &mut Tracked,
    uses: u64,
    joined: usize,
    withdrawn: bool,
    listening: bool,
    now: u64,
) -> JoinCodeState {
    if t.total.is_some_and(|n| uses >= n) {
        if joined > 0 {
            return JoinCodeState::Joined;
        }
        let since = *t.used_up_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= CLAIM_SETTLE {
            return JoinCodeState::Failed { reason: CLAIM_FAILED.into() };
        }
        return JoinCodeState::Waiting;
    }
    if withdrawn {
        JoinCodeState::Withdrawn
    } else if now >= t.expires {
        JoinCodeState::Expired
    } else if !listening {
        JoinCodeState::NotListening
    } else {
        JoinCodeState::Waiting
    }
}

fn is_final(state: &JoinCodeState) -> bool {
    !matches!(state, JoinCodeState::Waiting | JoinCodeState::NotListening)
}

/// Where a code redemption stands. Code pairing has NO nearby number
/// (owner ruling): the PAKE code itself authenticates the inviter, so
/// there is no compare-and-confirm step before the commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RedeemState {
    /// The rendezvous for the code has started.
    Connecting,
    /// Proving the pairing to the inviter (PAKE).
    Proving,
    /// The pairing committed locally.
    Committed,
    /// The redemption failed; `failure` says why, in the core's words.
    Failed,
    /// Withdrawn with `end_redeem` before it committed.
    Ended,
}

/// One redemption's status, polled like a join code's. `result` is set
/// only in `Committed`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RedeemStatus {
    pub id: String,
    pub state: RedeemState,
    pub result: Option<crate::CoreJoinResult>,
    pub failure: Option<String>,
}

/// The joiner-side sentence when the inviter says the code is spent.
pub const CODE_ALREADY_USED: &str = "This code was already used by another device.";

const REDEEM_UNKNOWN: &str = "unknown redeem id";

impl Core {
    fn owner_display_name(&self) -> String {
        CoreSettings::load(&self.dir)
            .ok()
            .and_then(|s| s.get("name"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "device".to_string())
    }

    /// A code nothing can claim is not offered: start this device's receiver
    /// when it is off. Another engine holding this root (the CLI daemon)
    /// serves the claim itself.
    fn ensure_listening(&self) -> Result<(), CoreError> {
        if matches!(self.engine_state()?, EngineState::Running | EngineState::Starting) {
            return Ok(());
        }
        match self.start() {
            Ok(()) | Err(CoreError::EngineLease) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn listening(&self) -> Result<bool, CoreError> {
        if matches!(self.engine_state()?, EngineState::Running | EngineState::Starting) {
            return Ok(true);
        }
        // Not this Core's engine: listening only if another engine holds the
        // root's lease (a probe that takes it is dropped at once).
        let probe = DeviceStore::open(&self.dir)
            .try_acquire_engine_lease()
            .map_err(|e| CoreError::Engine(format!("engine lease: {e}")))?;
        Ok(probe.is_none())
    }

    /// Make a code for `kind`: the CLI's signed invitation for that kind,
    /// minted and armed through the shared policy, with the CLI's defaults.
    /// Needs the owner identity. Starts this device's receiver first when it
    /// is off, so the code can be claimed. Blocking (the receiver's start is
    /// bounded); call it off the UI thread.
    pub fn make_join_code(&self, kind: JoinCodeKind, request: JoinCodeRequest) -> Result<JoinCode, CoreError> {
        let store = DeviceStore::open(&self.dir);
        let owner = UserKey::load(&store.keystore())
            .map_err(|e| CoreError::Identity(format!("{e:#}")))?
            .ok_or_else(|| CoreError::Identity(NO_OWNER.into()))?;
        let request = policy_request(kind, &request, self.owner_display_name())?;
        // Every refusal of the request comes before the receiver starts.
        policy::preview_request(&request, filament_id::now_secs()).map_err(usage)?;
        self.ensure_listening()?;
        let before = device_pubs(&store);
        let minted = policy::mint_armed(&store, owner.keypair(), &request, filament_id::now_secs()).map_err(usage)?;
        let key_id = hex::encode(minted.invitation.enroll_pub);
        let id = key_id.get(..12).unwrap_or(&key_id).to_string();
        let total = reuse_total(&minted.preview.reuse);
        let (max_uses, reusable) = match &minted.preview.reuse {
            Reuse::Once => (Some(1), false),
            Reuse::N(n) => (Some(*n), false),
            Reuse::Reusable => (None, true),
        };
        let token = minted.token_text();
        let code = JoinCode {
            id: id.clone(),
            kind,
            token: token.into_bytes(),
            expires_at: minted.preview.expires,
            capabilities: minted.preview.capabilities.clone(),
            max_uses,
            reusable,
        };
        let tracked = Tracked {
            key_id,
            kind,
            expires: minted.preview.expires,
            total,
            before: Some(before),
            used_up_since: None,
        };
        self.join_codes.0.lock().unwrap_or_else(|p| p.into_inner()).insert(id, tracked);
        Ok(code)
    }

    /// The code `id` as this Core follows it, or as `armed.json` still lists
    /// it (made by another process, or before a restart).
    fn tracked(&self, id: &str) -> Result<Tracked, CoreError> {
        if let Some(t) = self.join_codes.0.lock().unwrap_or_else(|p| p.into_inner()).get(id) {
            return Ok(t.clone());
        }
        let store = DeviceStore::open(&self.dir);
        let now = filament_id::now_secs();
        let armed = store.armed_invitations(now).unwrap_or_default();
        let entry = armed
            .iter()
            .find(|e| e.key_id.get(..12) == Some(id))
            .ok_or_else(|| CoreError::Usage(UNKNOWN_CODE.into()))?;
        let kind = JoinCodeKind::from_armed(entry.kind.as_deref()).ok_or_else(|| CoreError::Usage(UNKNOWN_CODE.into()))?;
        let total = match policy::outstanding(&store, now).iter().find(|o| o.key_id == entry.key_id) {
            Some(o) => o.total.unwrap_or(Some(1)),
            None => Some(1),
        };
        let t = Tracked { key_id: entry.key_id.clone(), kind, expires: entry.expires, total, before: None, used_up_since: None };
        self.join_codes.0.lock().unwrap_or_else(|p| p.into_inner()).insert(id.to_string(), t.clone());
        Ok(t)
    }

    /// Where the code `id` stands, and who joined with it. Reads only.
    pub fn join_code_status(&self, id: &str) -> Result<JoinCodeStatus, CoreError> {
        self.join_code_status_with(id, true)
    }

    /// [`Self::join_code_status`]; `check_listening` false skips the engine
    /// lease probe and treats the code as listened for (the wait loop asks
    /// it every few polls instead).
    fn join_code_status_with(&self, id: &str, check_listening: bool) -> Result<JoinCodeStatus, CoreError> {
        let mut t = self.tracked(id)?;
        let now = filament_id::now_secs();
        let store = DeviceStore::open(&self.dir);
        let joined: Vec<JoinedDevice> = store
            .devices_records()
            .iter()
            .filter(|r| joined_by(&t, r))
            .filter_map(|r| {
                let device_pub = record_pub(r)?.to_string();
                Some(JoinedDevice {
                    name: r["name"].as_str()?.to_string(),
                    capabilities: r["principalCeiling"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect())
                        .unwrap_or_default(),
                    access_ends: r["principalExpires"].as_u64().filter(|e| *e > 0),
                    owner_proof: owner_proof(&self.dir, t.kind, &device_pub),
                    device_pub,
                })
            })
            .collect();
        let line = store.invitation_ledger(now).into_iter().find(|l| l.key_id == t.key_id);
        let uses = line.as_ref().map_or(0, |l| l.uses).max(joined.len() as u64);
        let withdrawn = line.as_ref().is_some_and(|l| l.withdrawn);
        let listening = if check_listening { self.listening()? } else { true };
        let state = state_of(&mut t, uses, joined.len(), withdrawn, listening, now);
        if let Some(kept) = self.join_codes.0.lock().unwrap_or_else(|p| p.into_inner()).get_mut(id) {
            kept.used_up_since = t.used_up_since;
        }
        Ok(JoinCodeStatus { id: id.to_string(), kind: t.kind, state, joined, uses, expires_at: t.expires })
    }

    /// Block until the code `id` changes: someone joins, it is used up,
    /// expires, is withdrawn or fails, or nothing is listening for it; or
    /// `timeout_secs` (at most an hour) passes, which returns the current
    /// `Waiting` status. Call it again to keep following the code. Blocking;
    /// call it off the UI thread.
    pub fn wait_join_code(&self, id: &str, timeout_secs: u64) -> Result<JoinCodeStatus, CoreError> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs.min(MAX_WAIT_SECS));
        let first = self.join_code_status(id)?;
        if first.state != JoinCodeState::Waiting {
            return Ok(first);
        }
        let seen = first.joined.len();
        let mut polls: u32 = 0;
        loop {
            if Instant::now() >= deadline {
                return self.join_code_status(id);
            }
            std::thread::sleep(POLL);
            polls += 1;
            // Whether anything listens takes the engine lease to find out: ask
            // that every LISTEN_EVERY polls (2 s), not on every one.
            let now = self.join_code_status_with(id, polls % LISTEN_EVERY == 0)?;
            if is_final(&now.state) || now.state == JoinCodeState::NotListening || now.joined.len() != seen {
                return Ok(now);
            }
        }
    }

    /// Take the code `id` back, as the CLI does when its code screen is
    /// cancelled: it can never be claimed again. Devices that already joined
    /// keep their access. Returns the status after.
    pub fn end_join_code(&self, id: &str) -> Result<JoinCodeStatus, CoreError> {
        let t = self.tracked(id)?;
        let now = filament_id::now_secs();
        if now < t.expires {
            DeviceStore::open(&self.dir)
                .withdraw_invitation(&t.key_id, t.expires, now)
                .map_err(|refusal| CoreError::Config(withdraw_refused(refusal).into()))?;
        }
        self.join_code_status(id)
    }

    /// Begin redeeming a spoken or linked code: claim the inviter's
    /// rendezvous and prove the pairing on a core-owned thread (the PAKE
    /// code authenticates; there is no nearby number to compare), then
    /// commit. Returns the redeem id to poll with `redeem_status` /
    /// `wait_redeem` until it commits or fails typed.
    /// Needs an existing identity (typed Identity error otherwise,
    /// checked before any network work; this phone never mints one here).
    /// Session skeleton: the worker currently resolves to the same typed
    /// failure the stub returned, until the ceremony lands behind it.
    pub fn redeem_join_code(
        &self,
        code: &str,
        _join_as: crate::CoreJoinAs,
        _timeout: Option<u64>,
    ) -> Result<String, CoreError> {
        crate::parse_claim_code(code)?;
        if self.fingerprint()?.is_none() {
            return Err(CoreError::Identity(
                "this phone has no identity yet; set this phone up first, then redeem the code".into(),
            ));
        }
        let seq = REDEEM_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = format!("redeem-{}-{seq:x}", nanos % 0xFFFF_FFFF_FFFF_FFFF);
        let record = std::sync::Arc::new(RedeemRecord::new(id.clone()));
        self.redeems.insert(std::sync::Arc::clone(&record));
        std::thread::spawn(move || {
            if record.is_cancelled() {
                record.set(RedeemState::Ended, None);
            } else {
                record.set(
                    RedeemState::Failed,
                    Some("redeeming a join code is not available in this build yet".into()),
                );
            }
        });
        Ok(id)
    }

    /// Where a redemption stands. Reads only.
    pub fn redeem_status(&self, id: &str) -> Result<RedeemStatus, CoreError> {
        self.redeems
            .get(id)
            .map(|record| record.snapshot())
            .ok_or_else(|| CoreError::Usage(REDEEM_UNKNOWN.into()))
    }

    /// Block until the redemption reaches a terminal state or
    /// `timeout_secs` passes (at most [`MAX_WAIT_SECS`]), then report it.
    /// On timeout the current status is returned, as `wait_join_code` does.
    pub fn wait_redeem(&self, id: &str, timeout_secs: u64) -> Result<RedeemStatus, CoreError> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs.min(MAX_WAIT_SECS));
        loop {
            let status = self.redeem_status(id)?;
            if matches!(status.state, RedeemState::Committed | RedeemState::Failed | RedeemState::Ended)
                || Instant::now() >= deadline
            {
                return Ok(status);
            }
            std::thread::sleep(POLL);
        }
    }

    /// Abort a redemption before it commits. Committed redemptions are
    /// unaffected.
    pub fn end_redeem(&self, id: &str) -> Result<RedeemStatus, CoreError> {
        let record = self
            .redeems
            .get(id)
            .ok_or_else(|| CoreError::Usage(REDEEM_UNKNOWN.into()))?;
        record.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        {
            let mut status = record.status.lock().unwrap();
            if !matches!(status.state, RedeemState::Committed) {
                status.state = RedeemState::Ended;
            }
        }
        Ok(record.snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req() -> JoinCodeRequest {
        JoinCodeRequest { length_secs: None, name: None, capabilities: Vec::new(), confirm_remote_authority: false, reuse: None }
    }

    fn tracked(kind: JoinCodeKind, total: Option<u64>) -> Tracked {
        Tracked { key_id: "ab".repeat(32), kind, expires: 1_000, total, before: Some(BTreeSet::new()), used_up_since: None }
    }

    /// An owner directory: an identity, and no receiver (the tests never
    /// start one).
    fn owner_core() -> (tempfile::TempDir, Core) {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path().join("cfg")).unwrap();
        let pending = core.begin_identity().unwrap();
        let phrase = pending.phrase();
        core.commit_identity(pending, &phrase).unwrap();
        (dir, core)
    }

    #[test]
    fn each_kind_takes_the_clis_defaults() {
        let own = policy_request(JoinCodeKind::OwnDevice, &req(), "ada".into()).unwrap();
        assert_eq!((own.kind, own.expires_secs, own.ephemeral), (InvitationKind::Device, 30 * 24 * 3600, false));
        assert_eq!(own.reuse, Reuse::Once);
        let person = policy_request(JoinCodeKind::Person, &req(), "ada".into()).unwrap();
        assert_eq!((person.kind, person.expires_secs, person.ephemeral), (InvitationKind::Person, 3600, false));
        let key = policy_request(JoinCodeKind::JoinKey, &req(), "ada".into()).unwrap();
        assert_eq!((key.kind, key.expires_secs, key.ephemeral), (InvitationKind::Runner, 3600, true));
        for r in [own, person, key] {
            let preview = policy::preview_request(&r, 100).unwrap();
            assert_eq!(preview.capabilities, vec!["transfer".to_string()], "send files only by default");
        }
    }

    #[test]
    fn only_a_join_key_admits_more_than_one() {
        let many = JoinCodeRequest { reuse: Some(CoreInvitationReuse { max_uses: Some(5), reusable: false }), ..req() };
        for kind in [JoinCodeKind::OwnDevice, JoinCodeKind::Person] {
            assert_eq!(policy_request(kind, &many, "ada".into()).unwrap_err(), CoreError::Usage(ONE_USE.into()));
        }
        assert_eq!(policy_request(JoinCodeKind::JoinKey, &many, "ada".into()).unwrap().reuse, Reuse::N(5));
        let forever = JoinCodeRequest { reuse: Some(CoreInvitationReuse { max_uses: None, reusable: true }), ..req() };
        assert_eq!(policy_request(JoinCodeKind::JoinKey, &forever, "ada".into()).unwrap().reuse, Reuse::Reusable);
    }

    #[test]
    fn route_prefixes_travel_in_the_signed_ceiling() {
        let r = JoinCodeRequest { capabilities: vec!["transfer".into(), "route:10.0.0.0/24, 10.1.0.0/16".into()], ..req() };
        let p = policy_request(JoinCodeKind::OwnDevice, &r, "ada".into()).unwrap();
        assert_eq!(p.capabilities, vec!["transfer".to_string(), "route".to_string()]);
        assert_eq!(p.routes, vec!["10.0.0.0/24".to_string(), "10.1.0.0/16".to_string()]);
    }

    #[test]
    fn shell_needs_the_deliberate_yes() {
        let shell = JoinCodeRequest { capabilities: vec!["shell".into()], ..req() };
        let p = policy_request(JoinCodeKind::OwnDevice, &shell, "ada".into()).unwrap();
        assert!(policy::preview_request(&p, 100).is_err());
        let yes = JoinCodeRequest { confirm_remote_authority: true, ..shell };
        let p = policy_request(JoinCodeKind::OwnDevice, &yes, "ada".into()).unwrap();
        assert!(policy::preview_request(&p, 100).is_ok());
    }

    #[test]
    fn a_joined_device_is_matched_by_the_claims_record() {
        let own = tracked(JoinCodeKind::OwnDevice, Some(1));
        let rec = |pub_: &str, expires: u64, invited: Option<&str>, ephemeral: bool| {
            let mut r = json!({ "name": "laptop", "deviceCert": { "devicePub": pub_ }, "principalExpires": expires });
            if let Some(k) = invited {
                r["invitedAs"] = json!(k);
            }
            if ephemeral {
                r["ephemeral"] = json!(true);
            }
            r
        };
        assert!(joined_by(&own, &rec("11", 1_000, Some("device"), false)));
        assert!(joined_by(&own, &rec("11", 1_000, None, false)), "a failed kind write still shows who joined");
        assert!(!joined_by(&own, &rec("11", 999, Some("device"), false)), "another invitation's device");
        assert!(!joined_by(&own, &rec("11", 1_000, Some("person"), false)), "a person is not an own device");
        assert!(!joined_by(&own, &rec("11", 1_000, Some("device"), true)), "a box is never an own device");
        let person = tracked(JoinCodeKind::Person, Some(1));
        assert!(joined_by(&person, &rec("11", 1_000, Some("person"), false)));
        let mut key = tracked(JoinCodeKind::JoinKey, None);
        key.before = Some(["22".to_string()].into_iter().collect());
        assert!(joined_by(&key, &rec("11", 5, None, true)), "a new box, whatever its lease");
        assert!(!joined_by(&key, &rec("22", 5, None, true)), "a box that was here before");
        assert!(!joined_by(&key, &rec("33", 5, None, false)), "a kept device is not a box");
        key.before = None;
        assert!(!joined_by(&key, &rec("11", 5, None, true)), "without a snapshot a box cannot be attributed");
    }

    #[test]
    fn the_state_follows_uses_joins_time_and_listening() {
        let mut t = tracked(JoinCodeKind::OwnDevice, Some(1));
        assert_eq!(state_of(&mut t, 0, 0, false, true, 10), JoinCodeState::Waiting);
        assert_eq!(state_of(&mut t, 0, 0, false, false, 10), JoinCodeState::NotListening);
        assert_eq!(state_of(&mut t, 0, 0, true, true, 10), JoinCodeState::Withdrawn);
        assert_eq!(state_of(&mut t, 0, 0, false, true, 1_000), JoinCodeState::Expired);
        assert_eq!(state_of(&mut t, 1, 1, false, true, 10), JoinCodeState::Joined);
        assert_eq!(state_of(&mut t, 1, 1, false, true, 2_000), JoinCodeState::Joined, "a used code stays joined after its end");
        // Counted, no record yet: still waiting, then failed once it settles.
        let mut t = tracked(JoinCodeKind::OwnDevice, Some(1));
        assert_eq!(state_of(&mut t, 1, 0, false, true, 10), JoinCodeState::Waiting);
        t.used_up_since = Some(Instant::now() - CLAIM_SETTLE);
        assert!(matches!(state_of(&mut t, 1, 0, false, true, 10), JoinCodeState::Failed { .. }));
        // A reusable join key is never used up: it lists joins until it ends.
        let mut key = tracked(JoinCodeKind::JoinKey, None);
        assert_eq!(state_of(&mut key, 7, 7, false, true, 10), JoinCodeState::Waiting);
        assert_eq!(state_of(&mut key, 7, 7, false, true, 1_000), JoinCodeState::Expired);
    }

    #[test]
    fn nothing_is_made_without_an_owner_identity() {
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path().join("cfg")).unwrap();
        assert_eq!(core.make_join_code(JoinCodeKind::OwnDevice, req()), Err(CoreError::Identity(NO_OWNER.into())));
        assert!(core.invitations().unwrap().is_empty());
        assert!(!core.config_dir().join("identity.ed25519").exists(), "no identity is minted on the way");
    }

    #[test]
    fn a_refused_request_starts_nothing_and_mints_nothing() {
        let (_dir, core) = owner_core();
        let shell = JoinCodeRequest { capabilities: vec!["shell".into()], ..req() };
        assert!(matches!(core.make_join_code(JoinCodeKind::Person, shell), Err(CoreError::Usage(_))));
        let zero = JoinCodeRequest { length_secs: Some(0), ..req() };
        assert!(matches!(core.make_join_code(JoinCodeKind::JoinKey, zero), Err(CoreError::Usage(_))));
        assert!(core.invitations().unwrap().is_empty());
        assert_eq!(core.status().unwrap().engine, EngineState::NotLinked, "the receiver was not started");
    }

    #[test]
    fn an_armed_code_is_followed_and_ended_by_id() {
        // Minted through the shared policy as make_join_code does, without a
        // receiver: the status reads the same files.
        let (_dir, core) = owner_core();
        let store = DeviceStore::open(core.config_dir());
        let owner = UserKey::load(&store.keystore()).unwrap().unwrap();
        let r = policy_request(JoinCodeKind::Person, &req(), "ada".into()).unwrap();
        let minted = policy::mint_armed(&store, owner.keypair(), &r, filament_id::now_secs()).unwrap();
        let id = hex::encode(minted.invitation.enroll_pub)[..12].to_string();
        let status = core.join_code_status(&id).unwrap();
        assert_eq!((status.kind, status.uses, status.joined.len()), (JoinCodeKind::Person, 0, 0));
        assert_eq!(status.state, JoinCodeState::NotListening, "no receiver runs in this test");
        assert_eq!(core.wait_join_code(&id, 5).unwrap().state, JoinCodeState::NotListening, "returns at once");
        assert_eq!(core.end_join_code(&id).unwrap().state, JoinCodeState::Withdrawn);
        assert!(core.invitations().unwrap().is_empty(), "it can never be claimed again");
        assert_eq!(core.join_code_status("000000000000"), Err(CoreError::Usage(UNKNOWN_CODE.into())));
    }

    #[test]
    fn the_signed_token_says_who_it_is_for() {
        // #1082: the kind is signed. An own-device token is neither a
        // person's nor ephemeral, so its joiner is asked whether it joins as
        // one of the owner's devices; a person's never is.
        let (_dir, core) = owner_core();
        let store = DeviceStore::open(core.config_dir());
        let owner = UserKey::load(&store.keystore()).unwrap().unwrap();
        for (kind, person, ephemeral) in [
            (JoinCodeKind::OwnDevice, false, false),
            (JoinCodeKind::Person, true, false),
            (JoinCodeKind::JoinKey, false, true),
        ] {
            let r = policy_request(kind, &req(), "ada".into()).unwrap();
            let token = policy::mint_armed(&store, owner.keypair(), &r, filament_id::now_secs()).unwrap().token_text();
            let invitation = filament_cap::ephemeral::parse_invitation(&token).unwrap();
            assert_eq!((invitation.person, invitation.ephemeral), (person, ephemeral), "{kind:?}");
            assert_eq!(invitation.owner_name, "ada");
            assert_eq!(core.preview_invitation(token.into_bytes()).unwrap().ephemeral, ephemeral);
        }
    }

    #[test]
    fn no_message_uses_an_em_dash() {
        for m in [NO_OWNER, ONE_USE, UNKNOWN_CODE, CLAIM_FAILED] {
            assert!(!m.contains('\u{2014}'), "{m}");
        }
    }

    #[test]
    fn redeem_without_identity_is_typed_no_identity() {
        // Fresh phone (no identity committed): redeem must fail typed
        // NO_IDENTITY before any network work; the UI routes to setup.
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path().join("cfg")).unwrap();
        let err = core
            .redeem_join_code("brave-otter-3141", crate::CoreJoinAs::Mine, None)
            .unwrap_err();
        match &err {
            CoreError::Identity(msg) => assert!(msg.contains("identity"), "{msg}"),
            other => panic!("expected typed Identity (NO_IDENTITY), got {other:?}"),
        }
    }

    #[test]
    fn redeem_is_typed_unavailable_until_the_ceremony_lands() {
        // Interface phase with an identity present: redeem starts a session
        // on a core-owned thread and the poll reports the typed terminal
        // failure (no ceremony yet, nothing written). Unknown ids fail typed.
        let (_dir, core) = owner_core();
        let id = core
            .redeem_join_code("brave-otter-3141", crate::CoreJoinAs::Mine, None)
            .expect("redeem starts a session");
        let status = core.wait_redeem(&id, 5).expect("wait returns the terminal status");
        assert_eq!(status.state, RedeemState::Failed);
        assert!(status.failure.unwrap().contains("not available"), "typed failure reason");
        assert!(core.redeem_status("no-such-redeem").is_err());
        assert!(core.wait_redeem("no-such-redeem", 1).is_err());
        assert!(core.end_redeem("no-such-redeem").is_err());
    }

    #[test]
    fn redeem_states_have_no_number_to_compare() {
        // Owner ruling: code pairing has NO nearby number (the PAKE code
        // authenticates). The state set is exactly these five; a sixth
        // variant (e.g. NearbyNumberPending) fails this match to compile.
        for state in [
            RedeemState::Connecting,
            RedeemState::Proving,
            RedeemState::Committed,
            RedeemState::Failed,
            RedeemState::Ended,
        ] {
            let label = match state {
                RedeemState::Connecting => "connecting",
                RedeemState::Proving => "proving",
                RedeemState::Committed => "committed",
                RedeemState::Failed => "failed",
                RedeemState::Ended => "ended",
            };
            assert!(!label.is_empty());
        }
        assert_eq!(CODE_ALREADY_USED, "This code was already used by another device.");
    }
}
