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
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use filament_cap::ephemeral::Reuse;
use filament_id::DeviceCert;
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
    notify: std::sync::Condvar,
    cancelled: std::sync::atomic::AtomicBool,
    debug_lines: Mutex<Vec<String>>,
}

impl RedeemRecord {
    fn new(id: String) -> Self {
        Self {
            status: Mutex::new(RedeemStatus {
                id,
                state: RedeemState::Connecting,
                result: None,
                failure: None,
                failure_kind: None,
            }),
            notify: std::sync::Condvar::new(),
            cancelled: std::sync::atomic::AtomicBool::new(false),
            debug_lines: Mutex::new(Vec::new()),
        }
    }

    fn push_debug(&self, line: impl Into<String>) {
        self.debug_lines.lock().unwrap().push(line.into());
    }

    fn drain_debug(&self) -> Vec<String> {
        std::mem::take(&mut *self.debug_lines.lock().unwrap())
    }

    fn snapshot(&self) -> RedeemStatus {
        self.status.lock().unwrap().clone()
    }

    fn set(
        &self,
        state: RedeemState,
        failure: Option<String>,
        failure_kind: Option<crate::CoreErrorKind>,
    ) {
        let mut status = self.status.lock().unwrap();
        status.state = state;
        status.failure = failure;
        status.failure_kind = failure_kind;
        self.notify.notify_all();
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
    let me = existing_device_key(filament_peerloop::recv::store::OverlayKey::in_dir(dir).path()).and_then(|k| k.public_key_bytes().ok());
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
    pub failure_kind: Option<crate::CoreErrorKind>,
}

/// The joiner-side sentence when the inviter says the code is spent.
pub const CODE_ALREADY_USED: &str = "This code was already used by another device.";

/// The honest sentence for a server `pair-error` during redeem. Raw server
/// reason tokens (`unknown`, `sender-gone`, ...) never reach the person.
/// Already-used is claimed only when the server actually said taken/used;
/// every other refusal says only what was observed (no waiting device, the
/// other device gone, too many tries) and that nothing was joined.
fn pair_error_sentence(why: &str, error: &str) -> String {
    if error == "taken" || why.contains("used") || why.contains("taken") {
        return CODE_ALREADY_USED.to_string();
    }
    match (why, error) {
        ("sender-gone", _) => {
            "That code is not waiting for anyone any more. Nothing was joined.".into()
        }
        ("unknown", _) => {
            "That code does not match a waiting device. Check the words and number, then try again. Nothing was joined.".into()
        }
        (_, "slow-down") => {
            "Too many tries just now. Wait a moment, then try again. Nothing was joined.".into()
        }
        (_, "update-required") => {
            "This server needs a newer app for joining with a code. Nothing was joined.".into()
        }
        _ => "The code was not accepted. Nothing was joined.".into(),
    }
}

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
        if !filament_peerloop::owner_authority::owner_authority(&self.dir).holds_authority_here() {
            return Err(CoreError::Identity(NO_OWNER.into()));
        }
        let store = DeviceStore::open(&self.dir);
        let owner = filament_peerloop::owner_authority::load_owner_device_signer(&self.dir)
            .map_err(|_| CoreError::Identity(NO_OWNER.into()))?;
        let request = policy_request(kind, &request, self.owner_display_name())?;
        // Every refusal of the request comes before the receiver starts.
        policy::preview_request(&request, filament_id::now_secs()).map_err(usage)?;
        self.ensure_listening()?;
        let before = device_pubs(&store);
        let minted = policy::mint_armed(&store, &owner, &request, filament_id::now_secs()).map_err(usage)?;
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
        let armed = filament_peerloop::recv::store::ArmedStore::open(store.root())
            .armed_invitations(now)
            .unwrap_or_default();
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
    ///
    /// Joining IS setup (owner ruling): a phone with no identity yet
    /// creates its device identity here, as the first step of the join and
    /// before any network work: the overlay device key is generated
    /// locally under the identity lock (the same lock every identity
    /// writer takes), so one button press both sets this phone up and
    /// redeems the code. No owner (user) key is minted and no mesh is
    /// rooted: a joined device holds no owner fingerprint, and a ceremony
    /// never creates a root implicitly. A phone that already holds an
    /// identity is unchanged; the mint is load-or-create.
    pub fn redeem_join_code(
        &self,
        code: &str,
        join_as: crate::CoreJoinAs,
        timeout: Option<u64>,
    ) -> Result<String, CoreError> {
        self.redeem_join_code_over(code, join_as, timeout, None, None, None, None)
    }

    /// `redeem_join_code` with per-call overrides for embedders that carry
    /// their own answers (the CLI's `--server`, this device's display name,
    /// `--relay`, and `--name` petname): `None` keeps the config-derived value,
    /// exactly as the FFI entry behaves. Hidden: not part of the FFI surface.
    #[doc(hidden)]
    pub fn drain_redeem_debug(&self, id: &str) -> Vec<String> {
        self.redeems
            .get(id)
            .map(|r| r.drain_debug())
            .unwrap_or_default()
    }

    /// `redeem_join_code` with per-call overrides for embedders that carry
    /// their own answers (the CLI's `--server`, this device's display name,
    /// `--relay`, and `--name` petname): `None` keeps the config-derived value,
    /// exactly as the FFI entry behaves. Hidden: not part of the FFI surface.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn redeem_join_code_over(
        &self,
        code: &str,
        _join_as: crate::CoreJoinAs,
        _timeout: Option<u64>,
        server_over: Option<String>,
        display_name_over: Option<String>,
        relay_only_over: Option<bool>,
        petname_over: Option<String>,
    ) -> Result<String, CoreError> {
        crate::parse_claim_code(code)?;
        let store = DeviceStore::open(&self.dir);
        store
            .with_identity_lock(|_s| {
                filament_peerloop::recv::store::OverlayKey::new(
                    filament_peerloop::recv::store::OverlayKey::in_dir(&self.dir).into_path(),
                )
                .public_key_bytes()
                .map(|b| b.to_vec())
            })
            .map_err(|e| {
                CoreError::Identity(format!("cannot create this device's key: {e}"))
            })?;
        let seq = REDEEM_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = format!("redeem-{}-{seq:x}", nanos % 0xFFFF_FFFF_FFFF_FFFF);
        let record = std::sync::Arc::new(RedeemRecord::new(id.clone()));
        self.redeems.insert(std::sync::Arc::clone(&record));
        let dir = self.dir.clone();
        let code = code.to_string();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
                match rt {
                    Ok(rt) => rt.block_on(run_redeem(
                        dir.clone(),
                        &code,
                        _join_as,
                        _timeout,
                        server_over.as_deref(),
                        display_name_over.as_deref(),
                        relay_only_over,
                        petname_over.as_deref(),
                        &record,
                    )),
                    Err(e) => Err(CoreError::Io(format!("redeem runtime unavailable: {e}"))),
                }
            }));
            if record.is_cancelled() {
                record.set(RedeemState::Ended, None, None);
                return;
            }
            match outcome {
                Ok(Ok(result)) => {
                    let mut status = record.status.lock().unwrap();
                    status.state = RedeemState::Committed;
                    status.result = Some(result);
                    status.failure = None;
                    status.failure_kind = None;
                    record.notify.notify_all();
                }
                Ok(Err(CoreError::Cancelled)) => record.set(RedeemState::Ended, None, None),
                Ok(Err(e)) => {
                    let kind = e.kind();
                    record.set(RedeemState::Failed, Some(e.to_string()), Some(kind));
                }
                Err(_) => record.set(
                    RedeemState::Failed,
                    Some("redeeming the code could not finish".into()),
                    Some(crate::CoreErrorKind::Internal),
                ),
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
        let record = self
            .redeems
            .get(id)
            .ok_or_else(|| CoreError::Usage(REDEEM_UNKNOWN.into()))?;
        let mut status = record.status.lock().unwrap();
        loop {
            if matches!(status.state, RedeemState::Committed | RedeemState::Failed | RedeemState::Ended) {
                return Ok(status.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(status.clone());
            }
            let (next, _) = record.notify.wait_timeout(status, deadline - now).unwrap();
            status = next;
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
                record.notify.notify_all();
            }
        }
        Ok(record.snapshot())
    }
}

/// This device's certificate for identity-expose: the stored local cert,
/// else a self-certification from the overlay key (the CLI's `expose_cert`).
fn redeem_expose_cert(dir: &Path, store: &DeviceStore) -> Option<filament_id::DeviceCert> {
    let path = store.local_device_cert_path();
    if path.is_file() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(value) = serde_json::from_str::<Value>(&text) {
                if let Some(cert) = filament_id::DeviceCert::from_json(&value["cert"]) {
                    return Some(cert);
                }
            }
        }
    }
    let kp = filament_peerloop::recv::store::OverlayKey::in_dir(dir)
        .keypair()
        .ok()?;
    filament_id::DeviceCert::self_certify(
        &kp,
        filament_id::now_secs(),
        filament_peerloop::recv::identity::SELF_CERT_TTL_SECS,
    )
    .ok()
}

/// Store an owner-signed enrolment received over the pairing ceremony,
/// verified before it is stored (the CLI's `persist_mesh_grant`).
fn redeem_persist_grant(
    dir: &Path,
    store: &DeviceStore,
    overlay: &filament_peerloop::recv::store::OverlayKey,
    grant: &Value,
) -> Result<(), CoreError> {
    let path = store.local_device_cert_path();
    let our_pub = overlay
        .public_key_bytes()
        .map_err(|e| CoreError::Identity(format!("cannot read this device's key: {e}")))?;
    let has_owner_authority = filament_peerloop::owner_authority::owner_authority(dir).holds_authority_here();
    if has_owner_authority {
        return Err(CoreError::Refused(
            "this device already holds a certificate; refusing to overwrite it".into(),
        ));
    }
    if let Some(cert_val) = grant.get("device_cert").filter(|v| !v.is_null()) {
        let cert = DeviceCert::from_json(cert_val)
            .ok_or_else(|| CoreError::Refused("the enrolment carried no certificate".into()))?;
        if cert.device_pub != our_pub {
            return Err(CoreError::Refused(
                "the certificate names a different device; refusing it".into(),
            ));
        }
        cert.verify(filament_id::now_secs())
            .map_err(|e| CoreError::Refused(format!("the certificate does not verify: {e}")))?;
        if let Some(existing) = redeem_expose_cert(dir, store) {
            if !existing.is_self_cert() && existing.user_pub == cert.user_pub {
                return Err(CoreError::Refused(
                    "this device already holds a certificate; refusing to overwrite it".into(),
                ));
            }
        }
    } else if path.exists() {
        return Err(CoreError::Refused(
            "this device already holds a certificate; refusing to overwrite it".into(),
        ));
    }
    if let Some(arr) = grant.get("mesh_frames").and_then(|v| v.as_array()) {
        use base64::Engine as _;
        let root_hex = grant["root"]
            .as_str()
            .ok_or_else(|| CoreError::Refused("the enrolment carried no mesh root".into()))?;
        let root_bytes: [u8; 32] = hex::decode(root_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| CoreError::Refused("the enrolment carried an invalid mesh root".into()))?;
        let expected_root: tunlion_objects::Hash = root_bytes;
        let mut frames = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| CoreError::Refused("the enrolment carried a malformed frame".into()))?;
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|_| CoreError::Refused("the enrolment carried an invalid frame".into()))?;
            frames.push(bytes);
        }
        let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
        filament_peerloop::access_store::replace_from_join_bundle(
            dir,
            &our_pub,
            expected_root,
            &frames,
            filament_id::now_secs(),
            &verifier,
        )
        .map_err(|e| CoreError::Refused(format!("the enrolment bundle did not verify: {e:#}")))?;
    } else {
        return Err(CoreError::Refused("the enrolment carried no certificate".into()));
    }
    if let Some(cert_val) = grant.get("device_cert").filter(|v| !v.is_null()) {
        if let Some(cert) = DeviceCert::from_json(cert_val) {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let owner_name = filament_peerloop::own_enrol::claimed_name(
                grant["owner_name"].as_str().unwrap_or("owner"),
            );
            let body = serde_json::to_string_pretty(&serde_json::json!({
                "name": owner_name,
                "cert": cert.to_json(),
            }))
            .map_err(|e| CoreError::Identity(e.to_string()))?;
            std::fs::write(&path, body).map_err(|e| CoreError::Identity(e.to_string()))?;
        }
    }
    if let Some(rv) = grant["fleet_rv"].as_str() {
        let _ = store.store_fleet_rv(rv);
    }
    Ok(())
}

/// The joiner ceremony behind `redeem_join_code`: claim the inviter's
/// rendezvous over signaling, prove the pairing (PAKE), exchange identity
/// exposes, offer this device's key when certless, then commit the pair
/// (and any enrolment grant) through the same store writes the CLI makes.
/// Runs on the redeem worker thread's runtime; cancellation is checked
/// between steps and before every store write.
fn expose_unmet_sentence(unmet: &filament_peerloop::expose::Unmet, peer: &str) -> String {
    use filament_peerloop::expose::Unmet;
    match unmet {
        Unmet::CertMissing => format!(
            "pairing did not finish: {peer} said it would send its device certificate, and it never arrived. Nothing was stored; run the pairing again with a FRESH code"
        ),
        Unmet::CertRefused(why) => format!(
            "pairing REFUSED: {peer}'s device certificate did not verify ({why}). Nothing was stored; ask for a FRESH code"
        ),
        Unmet::NotAcknowledged => format!(
            "pairing did not finish: {peer} never confirmed it received this device's certificate. Nothing was stored here; run the pairing again with a FRESH code"
        ),
    }
}

#[cfg(feature = "test-hooks")]
fn drop_identity_expose() -> bool {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SENT: AtomicUsize = AtomicUsize::new(0);
    let n = SENT.fetch_add(1, Ordering::Relaxed);
    match std::env::var("TUNLION_TEST_DROP_IDENTITY_EXPOSE").ok().as_deref() {
        Some("all") => true,
        Some(v) => v.parse::<usize>().is_ok_and(|drop| n < drop),
        None => false,
    }
}

#[cfg(not(feature = "test-hooks"))]
fn drop_identity_expose() -> bool {
    false
}

#[allow(clippy::too_many_arguments)]
async fn run_redeem(
    dir: PathBuf,
    code: &str,
    _join_as: crate::CoreJoinAs,
    timeout: Option<u64>,
    server_over: Option<&str>,
    display_name_over: Option<&str>,
    relay_only_over: Option<bool>,
    petname_over: Option<&str>,
    record: &RedeemRecord,
) -> Result<crate::CoreJoinResult, CoreError> {
    use filament_peerloop::conn::{AdoptSource, Conn, Presence};
    use filament_peerloop::send::ceremony::{
        build_enrol_offer, build_identity_expose, open_enrol_offer, open_expose_ack,
        open_identity_expose, pair_v2_caps, partner_for, seal_expose_ack, Ceremony, Inbound,
        Partner,
    };
    use filament_transport::net::Ev;
    use serde_json::json;
    use std::time::Instant as StdInstant;

    let cancelled = || record.is_cancelled();
    let failed = |msg: String| CoreError::Refused(msg);
    if cancelled() {
        return Err(CoreError::Cancelled);
    }
    let store = DeviceStore::open(&dir);
    let settings = crate::host::CoreSettings::load(&dir)
        .map_err(|e| CoreError::Config(e.to_string()))?;
    let server = match server_over {
        Some(s) => s.trim().to_string(),
        None => crate::resolve_server(&settings)?,
    };
    let display_name = match display_name_over {
        Some(n) if !n.trim().is_empty() => n.trim().to_string(),
        _ => settings
            .get("name")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "device".to_string()),
    };
    let normalized = filament_pair::norm_code(code);
    let (my_nameplate, my_words) = filament_pair::split_code(&normalized);
    if my_nameplate.is_empty() || my_words.is_empty() {
        return Err(CoreError::Usage(
            "that code does not look right; it is words and a number, like brave-otter-3141".into(),
        ));
    }
    let settings_peer = settings.clone();
    let settings_membership = settings.clone();
    let transport_context = filament_transport::TransportContext::new(
        Some(filament_transport::net::signaling_dns_cache_path(&dir)),
        move |key, peer| settings_peer.setting(key, peer),
        move |peer| settings_membership.membership(peer),
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let sio = filament_transport::net::connect_signaling(&transport_context, &server, tx.clone())
        .await
        .map_err(|e| CoreError::Unreachable(format!("could not reach the signaling server: {e}")))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let my_uid = format!("p{}-{}-{stamp:x}", std::process::id(), REDEEM_SEQ.load(std::sync::atomic::Ordering::SeqCst));
    let mut sess = filament_peerloop::session::Session::new(&display_name, &my_uid);
    let solo = format!("pairc-{stamp:x}");
    sess.emit(&sio, "join", json!({ "room": solo, "name": display_name, "uid": my_uid })).await;
    sio.emit("pair-claim", json!({ "nameplate": my_nameplate, "v": 2 })).await.ok();

    let overlay = filament_peerloop::recv::store::OverlayKey::in_dir(&dir);
    let local_cert = redeem_expose_cert(&dir, &store);
    let has_owner_authority = filament_peerloop::owner_authority::owner_authority(&dir).holds_authority_here();
    let certless_at_start = local_cert.is_none()
        || !store.local_device_cert_path().is_file()
        || !has_owner_authority;
    let expose_cert = redeem_expose_cert(&dir, &store);
    let caps = pair_v2_caps();
    let scope = filament_id::IntroScope::Device.to_byte();
    let mut cer = Ceremony::new(&my_words, &my_nameplate, caps.clone(), scope);
    let exposes_at_start = expose_cert.is_some();
    cer.set_exposes(exposes_at_start);
    let mut expose_x = filament_peerloop::expose::ExposeExchange::new();
    if exposes_at_start {
        expose_x.promise();
    }
    let host = std::sync::Arc::new(crate::host::CoreHost::new(
        dir.clone(),
        store.clone(),
        settings.clone(),
        overlay.clone(),
    ));
    let log = crate::engine_log::engine_log(&dir);
    let mut conn = Conn::for_command(
        transport_context,
        &server,
        sio.clone(),
        tx.clone(),
        my_uid.clone(),
        relay_only_over.unwrap_or_else(|| settings.relay_only()),
        None,
        false,
        filament_transport::direct::direct_enabled(),
        log,
        host,
    );

    let overall_deadline = StdInstant::now() + Duration::from_secs(timeout.unwrap_or(600));
    let ceremony_budget = Duration::from_secs(
        std::env::var("TUNLION_PAIR_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60),
    );
    let mut ceremony_deadline: Option<StdInstant> = None;
    let mut host_element_received = false;
    let mut pake_peer: Option<String> = None;
    let mut petname: Option<String> = petname_over
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut peer_identity_cert: Option<filament_id::DeviceCert> = None;
    let mut agreed_secret: Option<String> = None;
    let mut enrol_settled = false;
    let mut enrol_declined = false;
    let mut joined_mesh = false;
    let mut joined_grant: Option<Value> = None;
    let mut enrol_deadline: Option<StdInstant> = None;
    let mut offer_resend_at: Option<StdInstant> = None;
    let mut sent_enrol_offer = false;
    let mut got_hold = false;
    let mut expose_ack: Option<Value> = None;
    let mut identity_exchange_window: Option<StdInstant> = None;

    let loop_result: Result<crate::CoreJoinResult, CoreError> = async {
    loop {
        if cancelled() {
            return Err(CoreError::Cancelled);
        }
        conn.pump_builds();

        // Certless offer: send our device key once the exchange is done,
        // re-send until answered (the CLI's offer block, joiner side).
        if certless_at_start
            && agreed_secret.is_some()
            && !enrol_settled
            && offer_resend_at.is_none_or(|t| StdInstant::now() >= t)
            && enrol_deadline.is_none_or(|dl| StdInstant::now() < dl)
        {
            if let (Some(pid2), Some(k)) = (pake_peer.clone(), cer.k()) {
                let fps = conn.link(&pid2).and_then(|l| l.peer.as_ref()).map(|p| p.fingerprints());
                if let Some(fps) = fps {
                    if let Some((my_fp, their_fp)) = fps.await {
                        if let Ok(dpub) = overlay.public_key_bytes() {
                            let sign = |m: &[u8]| overlay.sign(m).ok().map(|v| <[u8; 64]>::from(v));
                            if let Some(payload) = build_enrol_offer(
                                k, &my_fp, &their_fp, cer.caps_canon(), cer.scope(), dpub, &display_name, &sign,
                            ) {
                                sio.emit("signal", json!({"to": pid2, "data": payload})).await.ok();
                                if enrol_deadline.is_none() {
                                    enrol_deadline = Some(StdInstant::now() + Duration::from_secs(15));
                                }
                                sent_enrol_offer = true;
                                offer_resend_at = Some(StdInstant::now() + Duration::from_secs(1));
                            }
                        }
                    }
                }
            }
        }

        // Commit gate: petname settled, secret agreed, expose settled, and
        // no enrolment answer still outstanding.
        let expose_waiting = identity_exchange_window.is_some_and(|dl| StdInstant::now() < dl)
            && !cer.peer_acks_expose()
            && peer_identity_cert.is_none()
            || expose_x.waiting(cer.peer_acks_expose(), cer.peer_will_expose());
        if let (Some(n), Some(sec)) = (petname.clone(), agreed_secret.clone()) {
            if !expose_waiting {
                let awaiting_enrolment = certless_at_start && !enrol_settled && !enrol_declined && {
                    let dl = *enrol_deadline.get_or_insert_with(|| StdInstant::now() + Duration::from_secs(15));
                    StdInstant::now() < dl
                };
                if !awaiting_enrolment {
                    if let Some(unmet) = expose_x.unmet(cer.peer_acks_expose(), cer.peer_will_expose()) {
                        return Err(failed(expose_unmet_sentence(&unmet, &n)));
                    }
                    if cancelled() {
                        return Err(CoreError::Cancelled);
                    }
                    let store2 = DeviceStore::open(&dir);
                    let mut expires = 0u64;
                    match &peer_identity_cert {
                        None => {
                            let arr = store2.devices_snapshot().map_err(|e| CoreError::Io(e.to_string()))?;
                            filament_id::check_fail_closed(&arr, &n, None)
                                .map_err(|e| CoreError::Refused(e.to_string()))?;
                            store2
                                .devices_upsert_atomic(&n, Some(&sec), None, Some(&caps), Some(scope), None, None, true)
                                .map_err(|e| CoreError::Io(format!("record the pairing: {e}")))?;
                        }
                        Some(pcert) => {
                            store2
                                .devices_upsert_atomic(&n, Some(&sec), Some(pcert), Some(&caps), Some(scope), None, None, true)
                                .map_err(|e| CoreError::Io(format!("record the pairing: {e}")))?;
                            store2
                                .store_provisional_identity(&n, pcert)
                                .map_err(|e| CoreError::Io(format!("store provisional identity: {e}")))?;
                            if !joined_mesh {
                                let mut ps = PersistentAccessStore::open(&dir)
                                    .map_err(|e| CoreError::Io(e.to_string()))?;
                                let ident = overlay.identity().map_err(|e| CoreError::Identity(e.to_string()))?;
                                let self_key = ident.public_key_bytes();
                                let sign = |m: &[u8]| -> Result<[u8; 64], String> { Ok(ident.sign(m)) };
                                let verbs: Vec<_> = caps.iter().filter_map(|c| filament_peerloop::access_gate::verb_of_request(c)).collect();
                                let until = filament_id::now_secs() + 24 * 3600;
                                filament_peerloop::access_gate::introduce_in(&mut ps, self_key, &sign, pcert.device_pub, until, &verbs)
                                    .map_err(|e| CoreError::Io(format!("record the pairing in the access store: {e}")))?;
                                expires = until;
                            }
                        }
                    }
                    let owner_name = joined_grant
                        .as_ref()
                        .and_then(|g| g["owner_name"].as_str())
                        .map(filament_peerloop::own_enrol::claimed_name)
                        .unwrap_or_default();
                    let device_pub = overlay
                        .public_key_bytes()
                        .map(|b| hex::encode(b))
                        .unwrap_or_default();
                    let _ = sio.disconnect().await;
                    return Ok(crate::CoreJoinResult {
                        name: n,
                        owner_name,
                        device_pub,
                        ceiling: caps.clone(),
                        expires,
                        ephemeral: false,
                        approval: None,
                        owner_consent: None,
                    });
                }
            }
        }

        // Deadlines.
        let now = StdInstant::now();
        if now >= overall_deadline {
            return Err(CoreError::Unreachable(
                "the other device did not answer in time".into(),
            ));
        }
        if let Some(dl) = ceremony_deadline.filter(|_| !got_hold) {
            if now >= dl {
                if agreed_secret.is_some() {
                    if let Some(unmet) = expose_x.unmet(cer.peer_acks_expose(), cer.peer_will_expose()) {
                        let who = petname.as_deref().unwrap_or("the other device");
                        return Err(failed(expose_unmet_sentence(&unmet, who)));
                    }
                } else {
                    return Err(CoreError::Unreachable(
                        "the other device did not answer in time".into(),
                    ));
                }
            }
        }

        sess.tick(&sio).await;
        conn.reap_deferred();

        // PAKE progression.
        if let Some(pid) = pake_peer.clone() {
            if host_element_received {
                if let Some(data) = cer.take_msg_payload() {
                    sio.emit("signal", json!({"to": pid, "data": data})).await.ok();
                }
            }
            if cer.has_k() {
                if let Some(l) = conn.link(&pid) {
                    if let Some(p) = &l.peer {
                        if let Some((my_fp, their_fp)) = p.fingerprints().await {
                            if let Some(data) = cer.take_confirm_payload(&my_fp, &their_fp) {
                                sio.emit("signal", json!({"to": pid, "data": data})).await.ok();
                            }
                        }
                    }
                }
            }
            if agreed_secret.is_some() && !expose_x.offered() && (exposes_at_start || !cer.peer_acks_expose()) {
                if let (Some(local_cert), Some(k)) = (expose_cert.clone(), cer.k()) {
                    let fps = match conn.link(&pid) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    if let Some((my_fp, their_fp)) = fps {
                        let sign = |m: &[u8]| overlay.sign(m).ok().map(|v| <[u8; 64]>::from(v));
                        if let Some(payload) = build_identity_expose(k, &my_fp, &their_fp, cer.caps_canon(), cer.scope(), &local_cert, &sign) {
                            expose_x.offer(payload);
                        }
                    }
                }
            }
            let peer_acks = cer.peer_acks_expose();
            if let Some(payload) = expose_x.take_due(now, peer_acks) {
                if drop_identity_expose() {
                    record.push_debug(format!("pair: identity-expose to {pid} dropped by the test hook"));
                } else {
                    sio.emit("signal", json!({"to": pid, "data": payload})).await.ok();
                }
            }
        }

        let poll_interval = if pake_peer.is_some() && agreed_secret.is_none() {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(2)
        };
        let ev = match tokio::time::timeout(poll_interval, rx.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => return Err(failed("signaling closed".into())),
            Err(_) => continue,
        };
        let ev = match conn.stage_event(ev) { Some((ev, _)) => ev, None => continue };
        match ev {
            Ev::Welcome(v) => {
                conn.my_id = v["id"].as_str().unwrap_or_default().to_string();
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        conn.maybe_adopt(p, true).await.map_err(|e| CoreError::Io(e.to_string()))?;
                    }
                }
                sess.invalidate();
            }
            Ev::Synced(v) => {
                if let Some(roster) = sess.on_synced(&v) {
                    for p in &roster.peers {
                        conn.maybe_adopt_from(p, true, AdoptSource::Digest).await.map_err(|e| CoreError::Io(e.to_string()))?;
                    }
                }
            }
            Ev::PeerJoined(v) => {
                conn.maybe_adopt(&v, true).await.map_err(|e| CoreError::Io(e.to_string()))?;
            }
            Ev::PairMatched(v) => {
                let room = v["room"].as_str().unwrap_or_default().to_string();
                ceremony_deadline.get_or_insert_with(|| StdInstant::now() + ceremony_budget);
                record.set(RedeemState::Proving, None, None);
                sess.room = Some(room.clone());
                sess.touch();
                sess.emit(&sio, "join", json!({ "room": room, "name": display_name, "uid": my_uid })).await;
            }
            Ev::PairUsed(_) => {
                ceremony_deadline.get_or_insert_with(|| StdInstant::now() + ceremony_budget);
            }
            Ev::PairError(v) => {
                let why = v["why"].as_str().unwrap_or_default();
                let error = v["error"].as_str().unwrap_or_default();
                return Err(failed(pair_error_sentence(why, error)));
            }
            Ev::PairCode(_) => {
                return Err(failed("this server returned a legacy code; update the server or the other device to pair securely".into()));
            }
            Ev::Signal(v) => {
                let from = v["from"].as_str().unwrap_or_default().to_string();
                let data = v["data"].clone();
                let dtype = data["type"].as_str().unwrap_or_default().to_string();
                if matches!(dtype.as_str(), "pake-msg" | "pake-confirm" | "pake-refused") {
                    let partner = partner_for(
                        pake_peer.as_deref(),
                        &from,
                        dtype == "pake-msg",
                        filament_peerloop::send::ceremony::addressed_to(&data, &my_nameplate),
                        cer.has_k(),
                    );
                    match partner {
                        Partner::Ours => {}
                        Partner::Switch => {
                            pake_peer = Some(from.clone());
                            cer.rearm_msg();
                        }
                        Partner::Ignore => continue,
                    }
                    pake_peer.get_or_insert_with(|| from.clone());
                    let fps = match conn.link(&from) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                    if dtype == "pake-msg" {
                        host_element_received = true;
                    }
                    match cer.on_signal(&data, fp_ref) {
                        Inbound::Consumed => {
                            if agreed_secret.is_none() {
                                if let Some(sec) = cer.secret() {
                                    agreed_secret = Some(sec.clone());
                                    identity_exchange_window = Some(StdInstant::now() + Duration::from_secs(5));
                                }
                            }
                        }
                        Inbound::Abort(why) => {
                            if let Some(refusal) = cer.take_refusal() {
                                sio.emit("signal", json!({"to": from, "data": refusal})).await.ok();
                            }
                            if why.contains("update both devices") {
                                return Err(failed(why));
                            }
                            return Err(failed("the other device could not confirm the code; nothing was stored".into()));
                        }
                        Inbound::Ignored => {}
                        Inbound::Reply(reply) => {
                            sio.emit("signal", json!({"to": from, "data": reply})).await.ok();
                        }
                    }
                    continue;
                }
                // Sealed frames after PAKE.
                if dtype == "enrol-grant" && joined_mesh {
                    sio.emit("signal", json!({"to": from, "data": {"type": "enrol-ack", "v": 1}})).await.ok();
                    continue;
                }
                if dtype == "enrol-grant" {
                    if let Some(k) = cer.k() {
                        if let (Some(nh), Some(sh)) = (data.get("nonce").and_then(|x| x.as_str()), data.get("sealed").and_then(|x| x.as_str())) {
                            if let (Ok(nb), Ok(sb)) = (hex::decode(nh), hex::decode(sh)) {
                                if nb.len() == 12 {
                                    let mut na = [0u8; 12];
                                    na.copy_from_slice(&nb);
                                    let sk = filament_id::sealing_key_from_k(k);
                                    if let Ok(pt) = filament_id::open_sealed(&sk, &na, &sb) {
                                        if let Ok(grant) = serde_json::from_slice::<Value>(&pt) {
                                            enrol_settled = true;
                                            match redeem_persist_grant(&dir, &store, &overlay, &grant) {
                                                Ok(()) => {
                                                    joined_mesh = true;
                                                    joined_grant = Some(grant.clone());
                                                    sio.emit("signal", json!({"to": from, "data": {"type": "enrol-ack", "v": 1}})).await.ok();
                                                }
                                                Err(e) => {
                                                    return Err(e);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                if dtype == "enrol-hold" && sent_enrol_offer && !enrol_settled {
                    got_hold = true;
                    let until = StdInstant::now() + Duration::from_secs(300);
                    enrol_deadline = Some(enrol_deadline.map_or(until, |dl| dl.min(until)));
                    continue;
                }
                if dtype == "enrol-decline" && pake_peer.as_deref() == Some(from.as_str()) {
                    enrol_settled = true;
                    enrol_declined = true;
                    continue;
                }
                if dtype == "enrol-offer" {
                    // Owner-side certification of a certless peer is not part
                    // of redeem v1: decline plainly, never certify by reflex.
                    sio.emit("signal", json!({"to": from, "data": {"type": "enrol-decline", "v": 1}})).await.ok();
                    continue;
                }
                if dtype == "identity-expose" && data["binding_type"].as_u64() != Some(0x03) {
                    let fps = match conn.link(&from) {
                        Some(l) => match &l.peer {
                            Some(p) => p.fingerprints().await,
                            None => None,
                        },
                        None => None,
                    };
                    let own_pub = overlay.public_key_bytes().ok();
                    let opened = match (cer.k(), fps) {
                        (Some(k), Some((a, b))) => open_identity_expose(&data, k, Some((&a, &b)), cer.caps_canon(), cer.scope(), own_pub, filament_id::now_secs()),
                        _ => Err("no key exchange yet"),
                    };
                    let verdict = match opened {
                        Ok(cert) => {
                            peer_identity_cert = Some(cert);
                            filament_peerloop::expose::Verdict::Accepted
                        }
                        Err(why) => match why {
                            "no key exchange yet" | "this link's fingerprints are not known" => {
                                filament_peerloop::expose::Verdict::NotYet
                            }
                            other => filament_peerloop::expose::Verdict::Refused(other.to_string()),
                        },
                    };
                    let partner = pake_peer.as_deref() == Some(from.as_str());
                    if partner && expose_x.on_peer_frame(StdInstant::now(), verdict, cer.peer_acks_expose()) {
                        if expose_ack.is_none() {
                            if let Some(k) = cer.k() {
                                if let Some(of) = data["nonce"].as_str() {
                                    expose_ack = seal_expose_ack(k, of);
                                }
                            }
                        }
                        if let Some(ack) = expose_ack.clone() {
                            sio.emit("signal", json!({"to": from, "data": ack})).await.ok();
                        }
                    }
                    continue;
                }
                if dtype == filament_peerloop::expose::ACK_TYPE {
                    if pake_peer.as_deref() == Some(from.as_str()) {
                        if let Some(k) = cer.k() {
                            if let Some(of) = open_expose_ack(k, &data) {
                                expose_x.on_ack(&of);
                                record.push_debug(format!("pair: identity-expose acknowledged by {from}"));
                            }
                        }
                    }
                    continue;
                }
                conn.ensure_responder(&from, &data).await;
                if conn.build_pending(&from) {
                    conn.stage_signal(&v);
                    continue;
                }
                conn.apply_signal(&from, data).await;
            }
            Ev::ChannelReady(pid, t) => {
                let display = {
                    let Some(link) = conn.link_mut(&pid) else { continue };
                    link.transport = Some(t);
                    link.presence = Presence::Ready;
                    link.name.clone()
                };
                let was_pake_peer = pake_peer.as_deref() == Some(pid.as_str());
                pake_peer.get_or_insert_with(|| pid.clone());
                if host_element_received && !cer.has_k() && !was_pake_peer {
                    sio.emit("signal", json!({"to": pid, "data": cer.msg_payload()})).await.ok();
                }
                // Settle petname after the insert above (as the CLI does):
                // the first ChannelReady for the partner is also the moment
                // it becomes pake_peer, and the commit gate needs the name.
                if petname.is_none() && pake_peer.as_deref() == Some(pid.as_str()) && !display.is_empty() {
                    petname = Some(display);
                }
            }
            Ev::PeerLeft(v) => {
                conn.on_peer_left(&v);
            }
            Ev::Stuck(pid, g) => { let _ = conn.on_stuck(&pid, g, "stuck").await.map_err(|e| CoreError::Io(e.to_string()))?; }
            Ev::GraceExpired(pid, g) => { let _ = conn.on_stuck(&pid, g, "lost").await.map_err(|e| CoreError::Io(e.to_string()))?; }
            Ev::RetryLink(pid, g) => { let _ = conn.on_retry_due(&pid, g).await.map_err(|e| CoreError::Io(e.to_string()))?; }
            Ev::PcState(pid, st) => { conn.on_pc_state(&pid, &st).await; }
            Ev::Control(_, v) => {
                if v["type"].as_str() == Some("pair-keep") {
                    return Err(failed("the other device runs a legacy pairing build; update it to pair securely".into()));
                }
            }
            _ => {}
        }
    }
    }.await;
    loop_result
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
        assert!(!core.config_dir().join("access").exists(), "no identity is minted on the way");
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
        let owner = filament_peerloop::owner_authority::load_owner_device_signer(core.config_dir()).unwrap();
        let r = policy_request(JoinCodeKind::Person, &req(), "ada".into()).unwrap();
        let minted = policy::mint_armed(&store, &owner, &r, filament_id::now_secs()).unwrap();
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
        let owner = filament_peerloop::owner_authority::load_owner_device_signer(core.config_dir()).unwrap();
        for (kind, person, ephemeral) in [
            (JoinCodeKind::OwnDevice, false, false),
            (JoinCodeKind::Person, true, false),
            (JoinCodeKind::JoinKey, false, true),
        ] {
            let r = policy_request(kind, &req(), "ada".into()).unwrap();
            let token = policy::mint_armed(&store, &owner, &r, filament_id::now_secs()).unwrap().token_text();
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
    fn redeem_without_identity_creates_device_key_then_starts() {
        // Owner ruling: joining IS setup. A fresh phone (no identity)
        // creates its DEVICE identity locally as redeem's first step
        // (overlay key generation, no network, under the identity lock),
        // then starts the session; the poll then fails typed only because
        // no inviter is reachable. No owner (user) key is minted: a joined
        // device holds none, and minting one would make this phone owner
        // of a fleet of its own (see `ensure_identity_unless_key_joined`).
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path().join("cfg")).unwrap();
        std::fs::write(
            dir.path().join("cfg").join("config"),
            "server http://127.0.0.1:9\n",
        )
        .unwrap();
        assert!(core.fingerprint().unwrap().is_none());
        let overlay_path = dir.path().join("cfg").join(filament_peerloop::recv::store::OVERLAY_KEY_FILE);
        assert!(!overlay_path.exists(), "no device key before redeem");
        let id = core
            .redeem_join_code("brave-otter-3141", crate::CoreJoinAs::Mine, None)
            .expect("redeem creates the device key and starts a session");
        assert!(
            overlay_path.exists(),
            "device key exists immediately after redeem starts, before any network result"
        );
        assert!(
            core.fingerprint().unwrap().is_none(),
            "joining mints no owner key; a joined device has no fingerprint"
        );
        let status = core.wait_redeem(&id, 5).expect("wait returns the terminal status");
        assert_eq!(status.state, RedeemState::Failed);
    }

    #[test]
    fn redeem_server_override_reaches_the_ceremony() {
        // Embedder override (the CLI's --server): the ceremony dials the
        // override, not the config/default server. An unparseable override
        // fails typed at connect, with no config server line present.
        let dir = tempfile::tempdir().unwrap();
        let core = Core::open(dir.path().join("cfg")).unwrap();
        let id = core
            .redeem_join_code_over(
                "brave-otter-3141",
                crate::CoreJoinAs::Mine,
                None,
                Some("://not-a-server".into()),
                None,
                None,
                None,
            )
            .expect("redeem starts with an overridden server");
        let status = core.wait_redeem(&id, 5).expect("wait returns the terminal status");
        assert_eq!(status.state, RedeemState::Failed);
        assert!(
            status.failure.unwrap().contains("signaling"),
            "override server was dialed and refused typed"
        );
    }

    #[test]
    fn redeem_without_a_reachable_inviter_fails_typed() {
        // Ceremony phase: with an identity present redeem starts a session
        // on a core-owned thread; with the inviter's server unreachable the
        // poll reports a typed terminal failure and nothing is committed.
        // Unknown ids fail typed on every poll.
        let (dir, core) = owner_core();
        std::fs::write(
            dir.path().join("cfg").join("config"),
            "server http://127.0.0.1:9\n",
        )
        .unwrap();
        let id = core
            .redeem_join_code("brave-otter-3141", crate::CoreJoinAs::Mine, None)
            .expect("redeem starts a session");
        let status = core.wait_redeem(&id, 5).expect("wait returns the terminal status");
        assert_eq!(status.state, RedeemState::Failed);
        assert!(
            status.failure.unwrap().contains("signaling"),
            "typed failure reason names the unreachable server"
        );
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
        // Server pair-error reasons become honest sentences; a raw server
        // token (`unknown`, `sender-gone`, ...) never reaches the person,
        // and already-used is claimed only when the server said taken/used.
        for (why, error) in [("unknown", "invalid"), ("sender-gone", "invalid"), ("slow-down", "slow-down"), ("update-required", "update-required"), ("", "")] {
            let s = pair_error_sentence(why, error);
            assert!(!s.contains(why) || why.is_empty(), "raw why {why:?} leaked in {s:?}");
            assert!(s.contains("Nothing was joined."), "honest closing in {s:?}");
            assert!(!s.contains(CODE_ALREADY_USED), "already-used claimed without server saying so: {s:?}");
        }
        assert_eq!(pair_error_sentence("used", "taken"), CODE_ALREADY_USED);
        assert_eq!(pair_error_sentence("", "taken"), CODE_ALREADY_USED);
    }

    #[test]
    fn redeem_persist_grant_refuses_mesh_grant_when_cert_already_exists() {
        let dir = tempfile::tempdir().unwrap();
        let store = DeviceStore::open(dir.path());
        let overlay = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let _ = overlay.public_key_bytes().unwrap();
        std::fs::create_dir_all(store.local_device_cert_path().parent().unwrap()).unwrap();
        std::fs::write(store.local_device_cert_path(), "{}").unwrap();
        let grant = serde_json::json!({
            "type": "enrol-grant",
            "mesh_frames": [],
            "root": hex::encode([0u8; 32]),
        });
        let err = redeem_persist_grant(dir.path(), &store, &overlay, &grant).unwrap_err();
        assert!(err.to_string().contains("already holds a certificate"), "unexpected error: {err}");
    }
}
