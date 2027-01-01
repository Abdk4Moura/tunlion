//! Persistent access object store, engine bridge, anti-entropy gossip codec,
//! and per-device history hash-chain auditing (docs/design/access.md sections 6,
//! 14, and 18).
//!
//! Functional core, imperative shell:
//! - Pure translation from `tunlion_objects::Store` to `tunlion_access::Engine`
//!   inputs (`bridge_store`, `trusted_time_floor`, `effective_now`).
//! - Pure per-device history hash-chain builder and tamper audit
//!   (`build_history_entry`, `audit_peer_history`).
//! - Pure anti-entropy gossip messages and step planner (`GossipMsg`,
//!   `handle_gossip_msg`) that hides `History` objects and history heads from
//!   non-owner-enrolled peers and updates `last_heard` only from verified
//!   owner-enrolled members.
//! - Imperative `PersistentAccessStore` persisting canonical CBOR objects in an
//!   append-only log (`<config_dir>/access/objects.log`) and local device state
//!   in `<config_dir>/access/local.json`, serialized by an exclusive lock.

/// Legacy capability store file name, kept only for corrupt-state checks and cleanup assertions.
pub const LEGACY_CAPS_FILE: &str = "caps.json";

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::digest;
use ring::hmac;
use ring::signature::{UnparsedPublicKey, ED25519};
use secret_write::SecretFile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tunlion_access::requests::{
    answer_from, asked_token, expires_at as request_expires_at, lockdown as request_lockdown, note_text,
    approve_with as request_approve_with, decline_with as request_decline_with, one_touch_order, route as request_route, state as request_state,
    target_ui as request_target_ui, AnswerFrom, ApproveWith, Asked, AskerKind, AtHand, CredKind as AtHandKind, HeldAnswer,
    HeldRequest, RequestState, Route, RouteQuery, Scope,
};
use tunlion_access::{
    Allowance, Ask, Engine, Grant as AccessGrant, GrantVerb as AccessGrantVerb, Grantee as AccessGrantee,
    Interfaces, Local, Object as AccessObject, Ports, Prefix as AccessPrefix, Signer as AccessSigner,
    Revoked, Target as AccessTarget, Verb as AccessVerb, World, FOREVER,
};
use tunlion_objects::chain::{self, ChainCheck, Head, ZERO as CHAIN_ZERO};
use tunlion_objects::gossip;
use tunlion_objects::{
    redeem_bytes, Alg, BatchItem, CredKind, DeviceKey, Grant, GrantVerb, Grantee, Hash, Inserted,
    KeyId, Kind, Object, Prefix, PublicKey, Ref, Refusal, Signed, SignedBy, Store, Target, Time,
    Verb, Verifier, MAX_OBJECT,
};
use tunlion_owner_proof::OwnerVerifier;

/// Default fail-closed window when no `Mesh` object sets one (24 hours).
pub const DEFAULT_FAIL_CLOSED_WINDOW: i64 = 24 * 3600;

/// Gossip control message types.
pub const GOSSIP_FP_TYPE: &str = "obj-gossip-fp";
pub const GOSSIP_BUCKETS_TYPE: &str = "obj-gossip-buckets";
pub const GOSSIP_HASHES_TYPE: &str = "obj-gossip-hashes";
pub const GOSSIP_WANT_TYPE: &str = "obj-gossip-want";
pub const GOSSIP_OBJS_TYPE: &str = "obj-gossip-objs";
/// Objects of which at least one changes a decision (`changes_decisions`):
/// sent on the link's control lane, uncapped (`lane::DECIDING_GOSSIP_TYPE`).
/// `GOSSIP_OBJS_TYPE` carries only objects that change none (audit records),
/// on the paced background lane.
pub const GOSSIP_DECIDING_TYPE: &str = filament_transport::lane::DECIDING_GOSSIP_TYPE;

/// The one decision of how an objects message goes: any object in it that
/// changes a decision (or that does not decode, so nothing is assumed of it)
/// makes it `GOSSIP_DECIDING_TYPE`; otherwise it is `GOSSIP_OBJS_TYPE`.
pub fn objects_msg_type(objects: &[Vec<u8>]) -> &'static str {
    let deciding = objects
        .iter()
        .any(|raw| Signed::decode(raw).map_or(true, |s| changes_decisions(s.object.kind())));
    if deciding {
        GOSSIP_DECIDING_TYPE
    } else {
        GOSSIP_OBJS_TYPE
    }
}
pub const GOSSIP_DELTA_TYPE: &str = "obj-gossip-delta";

/// One debug line for a gossip message sent (`dir` "send") or received
/// ("recv") on link `pid`, with the millisecond of the transport clock (since the
/// process started in the product, simulated time in a simulation, so a run replays; the log line carries the date):
/// what a slow propagation needs to explain itself (who said what to whom,
/// and when). `None` for any other control message. Pure but for the clock.
pub fn gossip_trace_line(dir: &str, pid: &str, v: &Value) -> Option<String> {
    let kind = v["type"].as_str()?.strip_prefix("obj-gossip-")?;
    let n = match kind {
        "objs" | "deciding" => v["objects"].as_array().map(|a| a.len()).unwrap_or(0),
        "want" | "hashes" | "delta" => v["hashes"].as_array().map(|a| a.len()).unwrap_or(0),
        _ => 0,
    };
    let ms = filament_transport::clock::now_ms();
    Some(format!("gossip trace {dir} {kind} n={n} link={pid} ms={ms}"))
}

pub const MAX_GOSSIP_OBJECTS_PER_MSG: usize = 64;
/// The encoded objects one gossip message carries at most, in bytes before
/// base64 (which adds a third): half of what a peer accepts in one control
/// (`control_limits::MAX_CONTROL_BYTES`), so a message of large objects fits
/// with room for its envelope.
pub const MAX_GOSSIP_OBJECT_BYTES_PER_MSG: usize = filament_transport::control_limits::MAX_CONTROL_BYTES / 2;

/// THE packing of objects into gossip messages: in order, at most
/// `MAX_GOSSIP_OBJECTS_PER_MSG` and `MAX_GOSSIP_OBJECT_BYTES_PER_MSG` to a
/// message, an object larger than the byte bound alone. Counting objects
/// only, 64 large ones made a message no peer accepts; a direct link's
/// reader ended the link on it and the link came back to the same message.
/// Pure.
pub fn gossip_object_chunks(raws: &[Vec<u8>]) -> Vec<&[Vec<u8>]> {
    let mut out = Vec::new();
    let (mut start, mut bytes) = (0usize, 0usize);
    for (i, raw) in raws.iter().enumerate() {
        let full = i - start == MAX_GOSSIP_OBJECTS_PER_MSG || bytes + raw.len() > MAX_GOSSIP_OBJECT_BYTES_PER_MSG;
        if i > start && full {
            out.push(&raws[start..i]);
            (start, bytes) = (i, 0);
        }
        bytes += raw.len();
    }
    if start < raws.len() {
        out.push(&raws[start..]);
    }
    out
}
pub const MAX_GOSSIP_HASHES_PER_MSG: usize = 256;
#[cfg(test)]
mod gossip_chunk_guard {
    use super::*;

    /// Every gossip message of objects fits in one control a peer accepts,
    /// whatever the objects weigh; order is kept and nothing is lost.
    #[test]
    fn a_gossip_message_of_large_objects_fits_in_one_control() {
        for size in [10usize, 4 * 1024, 9 * 1024, 40 * 1024, MAX_GOSSIP_OBJECT_BYTES_PER_MSG + 1] {
            let raws: Vec<Vec<u8>> = (0..150u32).map(|i| { let mut v = vec![0u8; size]; v[..4].copy_from_slice(&i.to_be_bytes()); v }).collect();
            let chunks = gossip_object_chunks(&raws);
            let back: Vec<Vec<u8>> = chunks.iter().flat_map(|c| c.iter().cloned()).collect();
            assert_eq!(back, raws, "size {size}: objects lost or reordered");
            for c in &chunks {
                assert!(!c.is_empty() && c.len() <= MAX_GOSSIP_OBJECTS_PER_MSG, "size {size}");
                let msg = GossipMsg::Objects { root: [0; 32], objects: c.to_vec() }.to_json().to_string();
                if c.len() > 1 || size <= MAX_GOSSIP_OBJECT_BYTES_PER_MSG {
                    filament_transport::control_limits::control_fits(msg.len())
                        .unwrap_or_else(|e| panic!("size {size}, {} objects: {e}", c.len()));
                }
            }
        }
        assert!(gossip_object_chunks(&[]).is_empty());
    }
}

pub const HISTORY_RETENTION_SECS: u64 = 90 * 24 * 3600;
pub const MAX_OWN_HISTORY_ENTRIES: usize = 4096;
pub const HISTORY_DENIED_CAP: usize = 1024;
pub const MAX_STORE_OBJECTS: usize = 16_384;
pub const MAX_OUTSIDER_OBJECTS_PER_SIGNER: usize = 32;

const ACCESS_DIR: &str = "access";
const LOCK_FILE: &str = "access.lock";

/// Did any of the objects `inserted` (just applied to `store`) change a
/// decision ([`changes_decisions`])? What a newly applied object sets in
/// motion beyond being held (a revocation sweep, dialing new members, the
/// mesh's access) follows this, so audit records gossiped in set off none.
pub fn any_changes_decisions(store: &Store, inserted: &[Hash]) -> bool {
    inserted
        .iter()
        .any(|h| store.get(h).is_none_or(|s| changes_decisions(s.object.kind())))
}

/// Does an object of `kind` change any access decision? The one place this is
/// said. A History record (what was admitted, signed by the device that
/// admitted it) is audit only: the engine never reads it. Every cache of a
/// decision, and of anything derived from the store's decisions, keys on the
/// objects this says yes to ([`PersistentAccessStore::decision_print`]), so
/// the record each served command appends recomputes nothing.
pub fn changes_decisions(kind: Kind) -> bool {
    !matches!(kind, Kind::History)
}

/// How many times this thread has opened (read and verified) an access
/// store: what a guard counts to hold a command to one read.
thread_local! {
    static OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The store opens the calling thread has made so far.
thread_local! {
    /// How many times this thread translated a whole store for the engine
    /// (`bridge_store`). What a guard counts to hold a listing to one.
    static BRIDGES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// [`bridge_store`] runs on this thread so far. A test that counts them
/// asks over translations of its own ([`with_own_translations`]): the
/// process holds a few, which tests on other threads replace.
pub fn bridges_in_process() -> u64 {
    BRIDGES.with(|n| n.get())
}

pub fn opens_in_process() -> u64 {
    OPENS.with(|n| n.get())
}

// How many logged objects this thread has handed to signature verification
// while reading a store: a whole log on a full read, the appended objects on
// a refresh. What a guard counts to hold a reader to "verified once".
thread_local! {
    static VERIFIED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The logged objects the calling thread has verified while reading stores.
pub fn objects_verified_in_process() -> u64 {
    VERIFIED.with(|n| n.get())
}

fn note_verified(n: usize) {
    VERIFIED.with(|c| c.set(c.get() + n as u64));
}
const OBJECTS_LOG: &str = "objects.log";
const LOG_GEN_FILE: &str = "log.gen";
const LOCAL_FILE: &str = "local.json";
pub const ACTIVE_MARKER: &str = "active";

pub const MAX_MESH_JOIN_BUNDLE_BYTES: usize = 512 * 1024;

// ---- Canonical IDs ---------------------------------------------------------

pub fn device_id(key: &DeviceKey) -> String {
    hex::encode(key)
}

pub fn parse_device_id(s: &str) -> Option<DeviceKey> {
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
}

/// A group's id as the engine names it (32 hex characters).
pub fn group_id(g: &tunlion_objects::GroupId) -> String {
    hex::encode(g)
}

/// A group id from its 32 hex characters.
pub fn parse_group_id(s: &str) -> Option<tunlion_objects::GroupId> {
    hex::decode(s).ok()?.try_into().ok()
}

/// What a group is called now: the one naming record nothing replaces, or a
/// dispute (two or more such records, until a rename replacing them all).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupLabel {
    Named(String),
    Disputed(Vec<String>),
}

/// Each named group's label and the naming records nothing replaces (what a
/// rename names as `prev`), from the `GroupMake`s and `GroupRename`s whose
/// signer `counts` (top level, or batch items by their item names). A rename
/// replaces every record it names; no clock or arrival order decides. Pure.
///
/// `counts` is a trait object, not a generic: five callers each pass their
/// own closure, and a generic copy per closure was this whole function and
/// its sort compiled five times into the binary.
pub fn group_labels(
    store: &Store,
    counts: &dyn Fn(&PublicKey) -> bool,
) -> BTreeMap<tunlion_objects::GroupId, (GroupLabel, Vec<Hash>)> {
    let mut recs: Vec<(Hash, tunlion_objects::GroupId, String, Vec<Hash>)> = Vec::new();
    for (h, s) in store.iter() {
        if !counts(&s.signer) {
            continue;
        }
        let items: Vec<(Hash, &Object)> = match &s.object {
            Object::Batch { items } => items.iter().map(|i| (Signed::item_name(&i.object, &s.signer), &i.object)).collect(),
            o => vec![(*h, o)],
        };
        for (name_hash, o) in items {
            match o {
                Object::GroupMake { group, name } => recs.push((name_hash, *group, name.clone(), Vec::new())),
                Object::GroupRename { group, prev, name } => recs.push((name_hash, *group, name.clone(), prev.clone())),
                _ => {}
            }
        }
    }
    let replaced: BTreeSet<(tunlion_objects::GroupId, Hash)> =
        recs.iter().flat_map(|(_, g, _, prev)| prev.iter().map(move |p| (*g, *p))).collect();
    let mut heads: BTreeMap<tunlion_objects::GroupId, Vec<(Hash, String)>> = BTreeMap::new();
    for (h, g, name, _) in &recs {
        if !replaced.contains(&(*g, *h)) {
            heads.entry(*g).or_default().push((*h, name.clone()));
        }
    }
    heads
        .into_iter()
        .map(|(g, mut hs)| {
            hs.sort();
            hs.dedup();
            let mut names: Vec<String> = hs.iter().map(|(_, n)| n.clone()).collect();
            names.sort();
            names.dedup();
            let label = if hs.len() == 1 { GroupLabel::Named(names.remove(0)) } else { GroupLabel::Disputed(names) };
            (g, (label, hs.into_iter().map(|(h, _)| h).collect()))
        })
        .collect()
}

/// Each group's name for display, as the live credentials in `engine` name
/// it: its name, or every disputed name joined with " / ". Pure.
pub fn group_display_names(store: &Store, engine: &Engine) -> BTreeMap<tunlion_objects::GroupId, String> {
    group_labels(store, &|pk| engine.cred_ok(&AccessSigner::Credential(cred_id(pk))))
        .into_iter()
        .map(|(g, (l, _))| {
            (g, match l {
                GroupLabel::Named(n) => n,
                GroupLabel::Disputed(ns) => ns.join(" / "),
            })
        })
        .collect()
}

/// A group for display: its name from `names`, else its short id. Pure.
pub fn group_display(names: &BTreeMap<tunlion_objects::GroupId, String>, g: &tunlion_objects::GroupId) -> String {
    names.get(g).cloned().unwrap_or_else(|| group_id(g)[..8].to_string())
}

/// [`group_display`] for a group the engine names by its hex id.
pub fn group_display_hex(names: &BTreeMap<tunlion_objects::GroupId, String>, g: &str) -> String {
    match parse_group_id(g) {
        Some(id) => group_display(names, &id),
        None => g.to_string(),
    }
}

pub fn hash_id(h: &Hash) -> String {
    hex::encode(h)
}

pub fn parse_hash_id(s: &str) -> Option<Hash> {
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
}

pub fn key_id_str(k: &KeyId) -> String {
    hex::encode(k)
}

pub fn cred_id(pk: &PublicKey) -> String {
    let alg = match pk.alg {
        Alg::Ed25519 => "ed25519",
        Alg::P256 => "p256",
    };
    format!("{alg}:{}", hex::encode(&pk.key))
}

// ---- Local state & persistence structs ------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHead {
    pub len: u64,
    pub hash: String,
    pub updated_at: u64,
}

impl StoredHead {
    pub fn to_head(&self) -> Option<Head> {
        Some(Head { len: self.len, hash: parse_hash_id(&self.hash)? })
    }

    pub fn from_head(h: Head, updated_at: u64) -> Self {
        StoredHead { len: h.len, hash: hash_id(&h.hash), updated_at }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperAlert {
    pub seq: u64,
    pub kind: String,
    pub detected_at: u64,
    pub after_time: Option<u64>,
}

/// Device-local access state (never altered by received objects).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalState {
    /// The state format this file was written in: [`STATE_FORMAT`] of the
    /// build that wrote it, stamped by `write_local_state` alone. 0 is state
    /// from before the format was numbered. A build reads only formats it
    /// knows ([`state_refusal`]).
    #[serde(default)]
    pub format: u32,
    /// Hex-encoded 32-byte owner fingerprint (mesh ID), if in a mesh.
    pub root: Option<String>,
    /// Last UTC seconds this device heard from an owner-enrolled mesh member.
    pub last_heard: u64,
    /// When this device last heard from each peer, by device ID. A departure
    /// record only ends a member this device has not heard since (see
    /// `Engine::key_join`); cross-member liveness needs a gossiped object and
    /// is not represented here.
    pub seen: BTreeMap<String, u64>,
    /// "Only what I explicitly expose" (`None` defaults to on for owner devices).
    pub explicit_only: Option<bool>,
    /// "Only accept decisions made on this device".
    pub local_only: bool,
    /// Verbs switched off locally (`"files"`, `"folders"`, `"shell"`).
    pub never: BTreeSet<String>,
    /// Latest history chain head observed per peer device ID.
    pub held_heads: BTreeMap<String, StoredHead>,
    /// History chain rewrite or truncation alerts per peer device ID.
    pub tamper_alerts: BTreeMap<String, TamperAlert>,
    /// Own access history log has reached capacity (`MAX_OWN_HISTORY_ENTRIES`).
    pub history_full: bool,
    /// Setup completed all initial steps (genesis, mesh, enrolment, posture).
    pub setup_complete: bool,
    /// The pair this device's latest pairing by code wrote, per subject
    /// device ID (pair hash ID). An approval is made under it, never under an
    /// older pairing that pairing superseded.
    pub current_pairs: BTreeMap<String, String>,
    /// When this device left its mesh: `tunlion down` on a device that joined
    /// with an ephemeral auth key. Its own decisions treat its key membership
    /// as ended from then on, whatever its store still holds.
    pub departed_at: Option<u64>,
    /// When this device first held each redemption, by `"<key ID>/<device
    /// ID>"`: use counts are settled in that order, so a redemption held later
    /// never displaces a device already admitted here (FIRST-SIGHT).
    pub redeem_sight: BTreeMap<String, u64>,
    /// How far the effective clock led the raw clock when `seen` was last
    /// kept: a rise is a floor jump, and the kept stamps move with it.
    pub seen_shift: u64,
}

impl LocalState {
    pub fn root_hash(&self) -> Result<Option<Hash>> {
        match &self.root {
            None => Ok(None),
            Some(s) => parse_hash_id(s)
                .map(Some)
                .ok_or_else(|| anyhow!("corrupt local.json: invalid root hash")),
        }
    }

    pub fn set_root_hash(&mut self, root: Hash) {
        self.root = Some(hash_id(&root));
    }

    pub fn never_verbs(&self) -> BTreeSet<AccessVerb> {
        self.never
            .iter()
            .filter_map(|s| parse_access_verb(s))
            .collect()
    }
}

fn parse_access_verb(s: &str) -> Option<AccessVerb> {
    match s {
        "files" => Some(AccessVerb::Files),
        "folders" => Some(AccessVerb::Folders),
        "shell" => Some(AccessVerb::Shell),
        _ => None,
    }
}

// ---- Section A: Pure Engine Bridge -----------------------------------------

/// Minimum plausible wall-clock epoch (2023-11-14 UTC). Devices reporting
/// clocks below this threshold are treated as having no trustworthy RTC and
/// use the trusted time floor from signed store objects (A9).
pub const MIN_TRUSTED_RTC_EPOCH: u64 = 1_700_000_000;

/// How far ahead of this device's clock a gossiped departure record may be
/// dated (clock skew between members); a later one is refused at ingest.
pub const LEFT_FUTURE_SKEW_SECS: u64 = 300;

fn collect_trusted_floor_time(obj: &Object, signer_pk: &PublicKey, engine: &Engine, best: &mut u64) {
    match obj {
        Object::Batch { items } => {
            if engine.cred_ok(&AccessSigner::Credential(cred_id(signer_pk))) {
                for item in items {
                    collect_trusted_floor_time(&item.object, signer_pk, engine, best);
                }
            }
        }
        Object::KeyRevoke { at, .. } => {
            if engine.cred_ok(&AccessSigner::Credential(cred_id(signer_pk)))
                && *at < FOREVER as u64
            {
                *best = (*best).max(*at);
            }
        }
        // A device's signed time (a Left, Redeem or History entry, this
        // device's own included) is a claim, never a clock: it does not move
        // the floor (NO-TIME-WARP).
        _ => {}
    }
}

/// Latest signed timestamp held in `store` from a live credential (A9). Never
/// a device's, this device's own included (NO-TIME-WARP).
pub fn trusted_time_floor(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
) -> u64 {
    let b = bridge_store(
        store,
        local_device,
        local_state,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        0,
    );
    let engine = Engine::new(&b.objects, &b.local, &b.world, 0);
    let mut best = 0u64;
    for (_, s) in store.iter() {
        collect_trusted_floor_time(&s.object, &s.signer, &engine, &mut best);
    }
    best
}

pub fn effective_now(
    clock_now: u64,
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
) -> u64 {
    if clock_now >= MIN_TRUSTED_RTC_EPOCH {
        clock_now
    } else {
        clock_now.max(trusted_time_floor(store, local_device, local_state))
    }
}

/// The runtime guard ([`crate::self_guard`]) on the stored objects that would
/// end this device's own membership: another device's departure record about
/// it is refused (left out of every engine built here); its own signed record
/// of leaving, and an owner's removal or freeze of it, pass.
fn self_end_passes(obj: &Object, signer: &PublicKey, me: &DeviceKey) -> bool {
    use crate::self_guard::{allow, SelfEnd};
    match obj {
        // Its own signed record of leaving: a device is believed about itself.
        Object::Left { device, .. } if device == me && signer.device_key().as_ref() == Some(me) => {
            allow(&SelfEnd::OwnDeparture)
        }
        Object::Left { device, .. } if device == me => allow(&SelfEnd::Claim {
            what: "departure record",
            by: signer.device_key().map(|k| device_id(&k)).unwrap_or_else(|| hex::encode(&signer.key)),
        }),
        Object::Remove { device } | Object::Freeze { device } if device == me => allow(&SelfEnd::OwnerCut),
        _ => true,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BridgeOutput {
    pub objects: Vec<AccessObject>,
    pub world: World,
    pub local: BTreeMap<String, Local>,
}

impl BridgeOutput {
    /// Evaluate decisions over this immutable snapshot at `now` (UTC seconds).
    pub fn engine(&self, now: u64) -> Engine<'_> {
        Engine::new(&self.objects, &self.local, &self.world, clamp_time(now))
    }
}

/// Evaluate decisions over pre-built immutable snapshot parts at `now`.
pub fn engine_from_parts<'a>(
    objects: &'a [AccessObject],
    local: &'a BTreeMap<String, Local>,
    world: &'a World,
    now: i64,
) -> Engine<'a> {
    Engine::new(objects, local, world, now)
}

/// Translate the verified `tunlion_objects::Store` and local state into inputs
/// for `tunlion_access::Engine`.
pub fn bridge_store(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    listening: BTreeMap<String, Ports>,
    interfaces: BTreeMap<String, Interfaces>,
    overlays: Vec<AccessPrefix>,
    now: u64,
) -> BridgeOutput {
    // Inside a listing (`with_bridge_memo`), the store is translated once per
    // store and every answer of the listing reads that translation, at the
    // listing's first `now`. What an answer adds (the ports, interfaces and
    // overlays it asks about) is set on its own copy: the translation itself
    // does not depend on them.
    let in_listing = BRIDGE_MEMO.with(|m| m.borrow().is_some());
    if !in_listing {
        return bridge_store_uncached(store, local_device, local_state, listening, interfaces, overlays, now);
    }
    let key = (store as *const Store as usize, store.len(), *store.root(), local_device.copied(), local_state as *const LocalState as usize);
    let held = BRIDGE_MEMO.with(|m| m.borrow().as_ref().and_then(|map| map.get(&key).cloned()));
    let mut out = match held {
        Some(plain) => plain,
        None => {
            let plain = bridge_store_uncached(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
            BRIDGE_MEMO.with(|m| {
                if let Some(map) = m.borrow_mut().as_mut() {
                    map.insert(key, plain.clone());
                }
            });
            plain
        }
    };
    out.world.listening = listening;
    out.world.interfaces = interfaces;
    out.world.overlays = overlays;
    out
}

type BridgeKey = (usize, usize, Hash, Option<DeviceKey>, usize);

thread_local! {
    /// `None`: no listing on this thread. `Some(map)`: the listing's
    /// translations, one per store it translated.
    static BRIDGE_MEMO: std::cell::RefCell<Option<std::collections::HashMap<BridgeKey, BridgeOutput>>> = const { std::cell::RefCell::new(None) };
}

thread_local! {
    /// The store every [`PersistentAccessStore::open_shared`] of its config
    /// directory reads on this thread inside [`with_store_pinned`].
    static PINNED: std::cell::RefCell<Option<(PathBuf, Arc<PersistentAccessStore>)>> = const { std::cell::RefCell::new(None) };
}

fn pinned_store(config_dir: &Path) -> Option<Arc<PersistentAccessStore>> {
    PINNED.with(|p| p.borrow().as_ref().filter(|(d, _)| d == config_dir).map(|(_, s)| s.clone()))
}

/// Run `f` with every [`PersistentAccessStore::open_shared`] of `config_dir`
/// on this thread reading `store`: one snapshot, never the disk, never the
/// store's lock. Synchronous and per thread, so it reaches nothing outside
/// `f`. A run inside another keeps the outer one's store.
pub fn with_store_pinned<R>(config_dir: &Path, store: Arc<PersistentAccessStore>, f: impl FnOnce() -> R) -> R {
    if PINNED.with(|p| p.borrow().is_some()) {
        return f();
    }
    struct Unpin;
    impl Drop for Unpin {
        fn drop(&mut self) {
            PINNED.with(|p| *p.borrow_mut() = None);
        }
    }
    PINNED.with(|p| *p.borrow_mut() = Some((config_dir.to_path_buf(), store)));
    let _unpin = Unpin;
    f()
}

/// The access store a running daemon decides over for `config_dir` (its
/// loop's facts: every write it made through its cache, and every change
/// another process told it of), from any task, or `None` outside a daemon.
/// Reading it never takes the store's lock, so it never waits behind a
/// write (and that write's fsyncs) the way a read from the disk does.
pub fn daemon_store(config_dir: &Path) -> Option<Arc<PersistentAccessStore>> {
    crate::recv::store::loop_facts::decision_store(config_dir)
}

/// Run `f` as one listing: every [`bridge_store`] of the same store in it
/// reads the first one's translation (one translation of the store, not one
/// per answer). A run inside another keeps the outer one's. Per thread and
/// synchronous, so it never reaches a decision outside the listing.
pub fn with_bridge_memo<R>(f: impl FnOnce() -> R) -> R {
    if BRIDGE_MEMO.with(|m| m.borrow().is_some()) {
        return f();
    }
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            BRIDGE_MEMO.with(|m| *m.borrow_mut() = None);
        }
    }
    BRIDGE_MEMO.with(|m| *m.borrow_mut() = Some(Default::default()));
    let _clear = Clear;
    f()
}

/// Marks (`TUNLION_TEST_LATMARK`) one translation of a whole store for the
/// engine, with how long it took and on which thread (the loop's own, or
/// another): where an exec's time went when a translation sits on its path.
/// Test-hooks builds only.
#[cfg(feature = "test-hooks")]
struct BridgeMark(std::time::Instant);

#[cfg(feature = "test-hooks")]
impl Drop for BridgeMark {
    fn drop(&mut self) {
        crate::test_hooks::latmark(&format!(
            "exec bridge {}ms thread={}/{:?}",
            self.0.elapsed().as_millis(),
            std::thread::current().name().unwrap_or("-"),
            std::thread::current().id()
        ));
    }
}

fn bridge_store_uncached(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    listening: BTreeMap<String, Ports>,
    interfaces: BTreeMap<String, Interfaces>,
    overlays: Vec<AccessPrefix>,
    now: u64,
) -> BridgeOutput {
    let mut out = translated(store, local_device, local_state, now);
    out.world.listening = listening;
    out.world.interfaces = interfaces;
    out.world.overlays = overlays;
    out
}

/// What a translation is a function of: the objects the store holds that
/// can change a decision (their hashes, in order; [`changes_decisions`]) and
/// its root, this device, its local state and the time (and the departure
/// window a test may set). The same inputs translate the same.
type TranslationKey = (Hash, Option<DeviceKey>, Hash, u64, u64);

///
/// Complete by construction: a translation reads the store only through its
/// objects (each named by the hash of its object and signer; a signature is
/// never read) and its root, and reads nothing else but these arguments and
/// the departure window. An object that changes no decision (an audit
/// record) translates to nothing and is read by no step of a translation, so
/// it is not part of the key: every served command's record, as it goes
/// round, would otherwise make every daemon it reaches translate the whole
/// store again, several times (each gossip message's classification and
/// listing, the devices scan, the cut list), a few ms each and more on a busy
/// runner, while a shell's keystrokes wait for the CPU. `None` (never held) when the local state does not
/// serialize: a key that could not tell two states apart is never made.
fn translation_key(store: &Store, local_device: Option<&DeviceKey>, local_state: &LocalState, now: u64) -> Option<TranslationKey> {
    use sha2::Digest as _;
    let mut objects = sha2::Sha256::new();
    objects.update(store.root());
    for (hash, s) in store.iter() {
        if changes_decisions(s.object.kind()) {
            objects.update(hash);
        }
    }
    let local: Hash = sha2::Sha256::digest(serde_json::to_vec(local_state).ok()?).into();
    Some((objects.finalize().into(), local_device.copied(), local, now, crate::test_hooks::ephemeral_unheard_secs()))
}

/// Whether a held translation is checked against a fresh one on every use:
/// always in unit tests and simulator runs, and in a test-hooks build with
/// `TUNLION_TEST_VERIFY_TRANSLATIONS` set (the access vectors run so). A
/// stale answer is an access decision made on a store that is not there.
fn verify_held_translations() -> bool {
    if cfg!(any(test, feature = "sim")) {
        return true;
    }
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("TUNLION_TEST_VERIFY_TRANSLATIONS").is_some() {
        return true;
    }
    false
}

#[cfg(test)]
thread_local! {
    static NO_HELD_TRANSLATIONS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests: run `f` with every translation made fresh, none held or reused:
/// the reference a held answer is compared with.
#[cfg(test)]
pub(crate) fn without_held_translations<R>(f: impl FnOnce() -> R) -> R {
    NO_HELD_TRANSLATIONS.with(|c| c.set(true));
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            NO_HELD_TRANSLATIONS.with(|c| c.set(false));
        }
    }
    let _reset = Reset;
    f()
}

/// The last few translations this process made, by what they were made of.
/// A daemon asks about an unchanged store many times in a row: every gossip
/// message classifies its peer and lists what it shows (several per warm
/// exec, as each exec's history record goes round), every admission, every
/// listing. Each was a whole translation (a few ms, more on a busy runner,
/// with a fleet-sized log); now only a store, local state or second that
/// changed translates again.
const TRANSLATIONS_HELD: usize = 4;

type HeldTranslations = std::sync::Mutex<Vec<(TranslationKey, BridgeOutput)>>;

static TRANSLATIONS: HeldTranslations = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
thread_local! {
    /// Tests: the translations this thread holds instead of the process's,
    /// while it asks for them ([`with_own_translations`]).
    static OWN_TRANSLATIONS: std::cell::RefCell<Option<Arc<HeldTranslations>>> = const { std::cell::RefCell::new(None) };
}

/// Tests: run `f` over translations held for it alone, the same rule as the
/// process's ([`TRANSLATIONS_HELD`]) but out of reach of every other thread.
/// What a test counts ([`bridges_in_process`]) is then its own questions'
/// doing: a test on another thread cannot replace what this one holds.
#[cfg(test)]
pub(crate) fn with_own_translations<R>(f: impl FnOnce() -> R) -> R {
    let outer = OWN_TRANSLATIONS.with(|c| c.replace(Some(Arc::new(std::sync::Mutex::new(Vec::new())))));
    struct Restore(Option<Option<Arc<HeldTranslations>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let outer = self.0.take().flatten();
            OWN_TRANSLATIONS.with(|c| *c.borrow_mut() = outer);
        }
    }
    let _restore = Restore(Some(outer));
    f()
}

/// The translations this question reads and adds to: the process's, or in a
/// test the ones it holds alone ([`with_own_translations`]).
fn held_translations<R>(f: impl FnOnce(&HeldTranslations) -> R) -> R {
    #[cfg(test)]
    if let Some(own) = OWN_TRANSLATIONS.with(|c| c.borrow().clone()) {
        return f(&own);
    }
    f(&TRANSLATIONS)
}

/// The store translated for the engine at `now`, with no ports, interfaces
/// or overlays (each caller sets its own).
fn translated(store: &Store, local_device: Option<&DeviceKey>, local_state: &LocalState, now: u64) -> BridgeOutput {
    #[cfg(test)]
    if NO_HELD_TRANSLATIONS.with(|c| c.get()) {
        return translate(store, local_device, local_state, now);
    }
    let Some(key) = translation_key(store, local_device, local_state, now) else {
        return translate(store, local_device, local_state, now);
    };
    let hit = held_translations(|held| {
        let held = held.lock().unwrap_or_else(|e| e.into_inner());
        held.iter().find(|(k, _)| *k == key).map(|(_, out)| out.clone())
    });
    if let Some(out) = hit {
        if verify_held_translations() {
            let fresh = translate_uncounted(store, local_device, local_state, now);
            assert_eq!(out, fresh, "a held translation differs from a fresh one of the same inputs");
        }
        return out;
    }
    let out = translate(store, local_device, local_state, now);
    held_translations(|held| {
        let mut held = held.lock().unwrap_or_else(|e| e.into_inner());
        held.retain(|(k, _)| *k != key);
        held.insert(0, (key, out.clone()));
        held.truncate(TRANSLATIONS_HELD);
    });
    out
}

/// One translation of the whole store for the engine: what
/// [`bridges_in_process`] counts.
fn translate(store: &Store, local_device: Option<&DeviceKey>, local_state: &LocalState, now: u64) -> BridgeOutput {
    BRIDGES.with(|n| n.set(n.get() + 1));
    #[cfg(feature = "test-hooks")]
    let _mark = BridgeMark(std::time::Instant::now());
    translate_uncounted(store, local_device, local_state, now)
}

fn translate_uncounted(store: &Store, local_device: Option<&DeviceKey>, local_state: &LocalState, now: u64) -> BridgeOutput {
    let creds = credential_keys(store);
    // An `Answer` makes a grant only while its request's state is `Accepted`
    // by it (REQ-ONCE, REQ-STALE, REQ-WITHDRAW). The gate is built without
    // answer grants: credentials, membership and cuts do not rest on grants,
    // so the pass cannot recurse into itself.
    let accepted = accepted_answers(store, local_device, local_state, now);
    let (objects, device_groups, mesh_windows) = convert_store(store, local_device, &creds, &accepted);
    let local = local_map(local_device, local_state);
    let world = world_after(store, local_device, local_state, device_groups, mesh_windows, &objects, &local, now);
    BridgeOutput { objects, world, local }
}

/// Every credential key the store declares (its genesis and KEYDECLs): how a
/// signer key is told apart from a device key.
fn credential_keys(store: &Store) -> BTreeSet<PublicKey> {
    store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } => Some(cred.key.clone()),
            _ => None,
        })
        .collect()
}

/// This device's own settings as the engine takes them.
fn local_map(local_device: Option<&DeviceKey>, local_state: &LocalState) -> BTreeMap<String, Local> {
    let mut local = BTreeMap::new();
    if let Some(dk) = local_device {
        local.insert(
            device_id(dk),
            Local {
                last_heard: local_state.last_heard.min(i64::MAX as u64) as i64,
                never: local_state.never_verbs(),
                explicit_only: local_state.explicit_only,
                local_only: local_state.local_only,
                left: local_state.departed_at.map(|t| t.min(i64::MAX as u64) as i64),
                // This device's lockdown is its setting, put in by
                // access_gate::apply_lockdown wherever an engine decides;
                // every field not listed here takes its default.
                ..Default::default()
            },
        );
    }
    local
}

/// Every held object translated for the engine. `accepted` names the
/// `Answer`s that count as the card; only those become grants.
fn convert_store(
    store: &Store,
    local_device: Option<&DeviceKey>,
    creds: &BTreeSet<PublicKey>,
    accepted: &BTreeSet<Hash>,
) -> (Vec<AccessObject>, BTreeSet<String>, Vec<(AccessSigner, Time)>) {
    let mut device_groups: BTreeSet<String> = BTreeSet::new();
    let mut mesh_windows: Vec<(AccessSigner, Time)> = Vec::new();
    let mut objects = Vec::new();
    for (h, s) in store.iter() {
        // In this device's own view a member's departure record about it does
        // not end it; only its own departure, its key's end or an owner cut
        // does (#1087, #1091, NO-SELF-EVICT).
        if local_device.is_some_and(|me| !self_end_passes(&s.object, &s.signer, me)) {
            continue;
        }
        if let Some(converted) = convert_object(
            store,
            &s.object,
            &s.signer,
            creds,
            &mut device_groups,
            &mut mesh_windows,
            accepted,
            Some(*h),
        ) {
            objects.push(converted);
        }
    }
    (objects, device_groups, mesh_windows)
}

/// The world the engine is asked about, with the fail-closed window taken
/// from the mesh objects whose signer stands.
fn world_after(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    device_groups: BTreeSet<String>,
    mesh_windows: Vec<(AccessSigner, Time)>,
    objects: &[AccessObject],
    local: &BTreeMap<String, Local>,
    now: u64,
) -> World {
    let mut world = World {
        own_mesh: hash_id(store.root()),
        seen: local_state
            .seen
            .iter()
            .map(|(id, at)| (id.clone(), (*at).min(i64::MAX as u64) as i64))
            .collect(),
        me: local_device.map(device_id),
        first_sight: local_state
            .redeem_sight
            .iter()
            .filter_map(|(k, t)| {
                let (kid, did) = k.split_once('/')?;
                Some(((kid.to_string(), did.to_string()), (*t).min(i64::MAX as u64) as i64))
            })
            .collect(),
        departure_window: crate::test_hooks::ephemeral_unheard_secs().min(i64::MAX as u64) as i64,
        device_groups,
        names: BTreeMap::new(),
        group_names: BTreeMap::new(),
        listening: BTreeMap::new(),
        interfaces: BTreeMap::new(),
        overlays: Vec::new(),
        window: DEFAULT_FAIL_CLOSED_WINDOW,
    };
    // A probe without names or the mesh's window: neither decides which
    // credentials count, which is all it is asked.
    let probe = Engine::new(objects, local, &world, now.min(i64::MAX as u64) as i64);
    let window = mesh_windows
        .into_iter()
        .filter(|(signer, _)| probe.cred_ok(signer))
        .map(|(_, w)| w.min(i64::MAX as u64) as i64)
        .min();
    let names = signed_names(store, &probe);
    let counts = |pk: &PublicKey| probe.cred_ok(&AccessSigner::Credential(cred_id(pk)));
    let group_names = group_labels(store, &counts)
        .into_iter()
        .filter_map(|(g, (label, _))| match label {
            GroupLabel::Named(n) => Some((group_id(&g), n)),
            GroupLabel::Disputed(_) => None,
        })
        .collect();
    if let Some(w) = window {
        world.window = w;
    }
    world.names = names;
    world.group_names = group_names;
    world
}

/// The bridge of `store`, at the effective time, with `extra` added as if a
/// live owner credential had signed them: what a preview of owner-proof
/// changes decides from, before anything is signed. `None` when no owner
/// credential counts here (nothing could sign them). The objects are
/// converted exactly as held ones are.
pub fn bridge_with(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
    extra: &[Object],
) -> Option<(BridgeOutput, u64)> {
    let now = effective_now(clock_now, store, local_device, local_state);
    let mut b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    if extra.is_empty() {
        return Some((b, now));
    }
    let creds = credential_keys(store);
    let signer = {
        let e = b.engine(now);
        creds.iter().find(|pk| e.cred_ok(&AccessSigner::Credential(cred_id(pk))))?.clone()
    };
    let accepted = BTreeSet::new();
    let mut windows = Vec::new();
    for o in extra {
        match o {
            // A name as it will be: a rename replaces every record that names
            // the group now, so it is the group's one name.
            Object::GroupMake { group, name } | Object::GroupRename { group, name, .. } => {
                b.world.group_names.insert(group_id(group), name.clone());
            }
            _ => {
                let converted =
                    convert_object(store, o, &signer, &creds, &mut b.world.device_groups, &mut windows, &accepted, None)?;
                b.objects.push(converted);
            }
        }
    }
    Some((b, now))
}

/// The owner-given name of each device, from the `Enrol`s and `Rename`s a live
/// credential signed (at the top level or in a batch) and the names owned keys
/// gave: what a name pattern in a rule matches. The rule of
/// [`owner_given_names`], over signers that count in `engine`.
fn signed_names(store: &Store, engine: &Engine) -> BTreeMap<String, String> {
    let counts = |pk: &PublicKey| engine.cred_ok(&AccessSigner::Credential(cred_id(pk)));
    let mut enrols = Vec::new();
    let mut renames = Vec::new();
    let mut devices = BTreeSet::new();
    for (h, s) in store.iter() {
        if !counts(&s.signer) {
            continue;
        }
        let items: Vec<&Object> = match &s.object {
            Object::Batch { items } => items.iter().map(|i| &i.object).collect(),
            o => vec![o],
        };
        for o in items {
            match o {
                Object::Enrol { device, name, .. } => {
                    devices.insert(*device);
                    if let Some(n) = name {
                        enrols.push((*h, *device, n.clone()));
                    }
                }
                Object::Rename { device, name, at } => {
                    devices.insert(*device);
                    renames.push((*h, *device, name.clone(), *at));
                }
                _ => {}
            }
        }
    }
    let enrolled: Vec<DeviceKey> = devices.into_iter().collect();
    let mut names = given_names(&enrolled, enrols, renames);
    let owned: Vec<(DeviceKey, String, u64)> = store
        .of_kind(Kind::Redeem)
        .filter_map(|(_, s)| match &s.object {
            Object::Redeem { device, at, .. } => engine.owned_name(&device_id(device)).map(|n| (*device, n.clone(), *at)),
            _ => None,
        })
        .collect();
    owned_key_names(&mut names, owned, &BTreeSet::new());
    names.into_iter().map(|(k, v)| (device_id(&k), v)).collect()
}

fn signer_for(pk: &PublicKey, kind: Kind, creds: &BTreeSet<PublicKey>) -> Option<AccessSigner> {
    match kind.signed_by() {
        SignedBy::Itself | SignedBy::Owner => Some(AccessSigner::Credential(cred_id(pk))),
        SignedBy::Device => pk.device_key().map(|d| AccessSigner::Device(device_id(&d))),
        SignedBy::Either => {
            if creds.contains(pk) {
                Some(AccessSigner::Credential(cred_id(pk)))
            } else {
                pk.device_key().map(|d| AccessSigner::Device(device_id(&d)))
            }
        }
    }
}

fn to_time(t: Option<Time>) -> i64 {
    t.map(|v| v.min(i64::MAX as u64) as i64).unwrap_or(FOREVER)
}

pub fn convert_verb(v: Verb) -> AccessVerb {
    match v {
        Verb::Files => AccessVerb::Files,
        Verb::Folders => AccessVerb::Folders,
        Verb::Shell => AccessVerb::Shell,
    }
}

fn convert_prefix(p: Prefix) -> Option<AccessPrefix> {
    AccessPrefix::new(p.addr(), p.len())
}

/// A grant verb the request model asks and answers: a device verb, or a
/// route through the target (`tunlion_access::requests::Asked`). An answer
/// carrying one grants only while its request is accepted by it.
fn request_model_verb(v: &GrantVerb) -> bool {
    matches!(v, GrantVerb::Use(_) | GrantVerb::Route(_))
}

/// A request's or an answer's grant verb as the model's [`Asked`]; `None` for
/// a connect, which no request asks.
fn asked_of(v: &GrantVerb) -> Option<Asked> {
    match v {
        GrantVerb::Use(verb) => Some(Asked::Use(convert_verb(*verb))),
        GrantVerb::Route(p) => Some(Asked::Route(convert_prefix(*p)?)),
        GrantVerb::Connect => None,
    }
}

pub fn convert_grantee(g: &Grantee) -> AccessGrantee {
    match g {
        Grantee::Device(dk) => AccessGrantee::Device(device_id(dk)),
        Grantee::Group(g) => AccessGrantee::Group(group_id(g)),
        Grantee::All => AccessGrantee::All,
        Grantee::Mesh(h) => AccessGrantee::Mesh(hash_id(h)),
        Grantee::Default => AccessGrantee::Default,
        Grantee::Pattern(p) => AccessGrantee::Pattern(p.clone()),
    }
}

fn convert_accounts(a: &tunlion_objects::Accounts) -> tunlion_access::Accounts {
    match a {
        tunlion_objects::Accounts::Named(v) => tunlion_access::Accounts::Named(v.clone()),
        tunlion_objects::Accounts::Any => tunlion_access::Accounts::Any,
    }
}

pub fn convert_target(t: &Target) -> AccessTarget {
    match t {
        Target::Device(dk) => AccessTarget::Device(device_id(dk)),
        Target::All => AccessTarget::All,
        Target::Group(g) => AccessTarget::Group(group_id(g)),
        Target::Service(dk, svc) => AccessTarget::Service(device_id(dk), svc.clone()),
        Target::ServiceGroup(g) => AccessTarget::ServiceGroup(group_id(g)),
        Target::Default => AccessTarget::Default,
        Target::Pattern(p) => AccessTarget::Pattern(p.clone()),
    }
}

/// A wire grant as the engine's. A grant naming a pair this store does not
/// hold as a pair converts to nothing (fail closed): it never reads as a
/// grant made under no introduction.
fn convert_grant(store: &Store, g: &Grant, signer: AccessSigner, creds: &BTreeSet<PublicKey>) -> Option<AccessGrant> {
    let intro = match &g.intro {
        None => None,
        Some(h) => Some(resolve_pair(store, h, creds)?),
    };
    let verb = match g.verb {
        GrantVerb::Use(v) => AccessGrantVerb::Use(convert_verb(v)),
        GrantVerb::Connect => AccessGrantVerb::Connect,
        GrantVerb::Route(p) => AccessGrantVerb::Route(convert_prefix(p)?),
    };
    Some(AccessGrant {
        accounts: g.accounts.as_ref().map(convert_accounts),
        from: convert_grantee(&g.from),
        verb,
        target: convert_target(&g.target),
        until: to_time(g.until),
        intro,
        signer,
    })
}

fn pair_of(signer_pk: &PublicKey, subject: &DeviceKey, until: Option<Time>, introduced_by: &Option<DeviceKey>, signer: AccessSigner) -> Option<tunlion_access::Pair> {
    let target = signer_pk.device_key()?;
    Some(tunlion_access::Pair {
        target: device_id(&target),
        subject: device_id(subject),
        until: to_time(until),
        introduced_by: introduced_by.as_ref().map(device_id),
        signer,
    })
}

fn resolve_pair(store: &Store, h: &Hash, creds: &BTreeSet<PublicKey>) -> Option<tunlion_access::Pair> {
    let s = store.get(h)?;
    let Object::Pair { subject, until, introduced_by } = &s.object else { return None };
    let signer = signer_for(&s.signer, Kind::Pair, creds)?;
    pair_of(&s.signer, subject, *until, introduced_by, signer)
}

/// The freeze an unfreeze names: a held freeze, or a freeze item of a held
/// batch (by its item name), as signed by its signer.
fn resolve_freeze(store: &Store, h: &Hash, creds: &BTreeSet<PublicKey>) -> Option<tunlion_access::Freeze> {
    let (object, signer_pk) = store.named(h)?;
    let Object::Freeze { device } = object else { return None };
    let signer = signer_for(signer_pk, Kind::Freeze, creds)?;
    Some(tunlion_access::Freeze { device: device_id(device), signer })
}

/// The grant a revoke names: a held grant or answer, or a grant item of a
/// held batch (by its item name), as signed by its signer.
fn resolve_grant(store: &Store, h: &Hash, creds: &BTreeSet<PublicKey>) -> Option<AccessGrant> {
    let (object, signer_pk) = store.named(h)?;
    let signer = signer_for(signer_pk, object.kind(), creds)?;
    match object {
        Object::Grant(g) => convert_grant(store, g, signer, creds),
        Object::Answer { scope: Some(g), .. } => convert_grant(store, g, signer, creds),
        _ => None,
    }
}

pub fn convert_allowance(
    device: &DeviceKey,
    subject: &DeviceKey,
    verb: Verb,
    until: Option<Time>,
    signer: AccessSigner,
) -> Allowance {
    Allowance { device: device_id(device), subject: device_id(subject), verb: convert_verb(verb), until: to_time(until), signer }
}

/// The allowance a revoke names: a held allowance, or an allowance item of a
/// held batch (by its item name), as signed by its signer.
fn resolve_allowance(store: &Store, h: &Hash, creds: &BTreeSet<PublicKey>) -> Option<Allowance> {
    let (object, signer_pk) = store.named(h)?;
    let signer = signer_for(signer_pk, object.kind(), creds)?;
    match object {
        Object::Exception { device, subject, verb, until } => {
            Some(convert_allowance(device, subject, *verb, *until, signer))
        }
        _ => None,
    }
}

/// The never a revoke names: a held never, or a never item of a held batch
/// (by its item name), as signed by its signer.
fn resolve_never(store: &Store, h: &Hash, creds: &BTreeSet<PublicKey>) -> Option<AccessObject> {
    let (object, signer_pk) = store.named(h)?;
    let Object::Never { who, verb, on } = object else { return None };
    let signer = signer_for(signer_pk, Kind::Never, creds)?;
    Some(AccessObject::Never { who: convert_grantee(who), verb: convert_verb(*verb), on: convert_target(on), signer })
}

/// A redeem's proof under one auth key's public key: an Ed25519 check,
/// made once per process for the same bytes. The answer is a fact about
/// immutable inputs (the key, the signed message, the proof), and every
/// derivation from the store bridges it again: unmemoized, listing devices
/// re-ran every proof per row and cost dovm's daemon 4 s of a core each time.
fn redeem_proof_holds(public: &[u8; 32], msg: &[u8], proof: &[u8; 64]) -> bool {
    type Key = ([u8; 32], [u8; 64], Vec<u8>);
    /// Bounded: a store holds a bounded number of redeems; past this the memo
    /// starts over rather than grow.
    const MAX_REMEMBERED: usize = 4096;
    static CHECKED: std::sync::Mutex<Option<std::collections::HashMap<Key, bool>>> = std::sync::Mutex::new(None);
    let key: Key = (*public, *proof, msg.to_vec());
    if let Some(known) = CHECKED.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&key).copied()) {
        return known;
    }
    #[cfg(test)]
    REDEEM_PROOFS_CHECKED.with(|n| n.set(n.get() + 1));
    let holds = UnparsedPublicKey::new(&ED25519, public).verify(msg, proof).is_ok();
    let mut g = CHECKED.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(Default::default);
    if map.len() >= MAX_REMEMBERED {
        map.clear();
    }
    map.insert(key, holds);
    holds
}

#[cfg(test)]
thread_local! {
    /// Ed25519 checks of redeem proofs made by this thread.
    static REDEEM_PROOFS_CHECKED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn convert_object(
    store: &Store,
    obj: &Object,
    signer_pk: &PublicKey,
    creds: &BTreeSet<PublicKey>,
    device_groups: &mut BTreeSet<String>,
    mesh_windows: &mut Vec<(AccessSigner, Time)>,
    accepted: &BTreeSet<Hash>,
    name: Option<Hash>,
) -> Option<AccessObject> {
    let signer = signer_for(signer_pk, obj.kind(), creds)?;
    match obj {
        Object::Genesis { cred } => Some(AccessObject::Genesis {
            cred: cred_id(&cred.key),
            rank: cred.kind.rank(),
            held_on: cred.held_on.as_ref().map(device_id),
        }),
        Object::Mesh { window, until } => {
            mesh_windows.push((signer.clone(), *window));
            Some(AccessObject::Mesh { until: to_time(*until), signer })
        }
        Object::CredAdd { cred } => Some(AccessObject::CredAdd {
            cred: cred_id(&cred.key),
            rank: cred.kind.rank(),
            held_on: cred.held_on.as_ref().map(device_id),
            signer,
        }),
        Object::CredRm { key, keep } => {
            Some(AccessObject::CredRm { cred: cred_id(key), keep: keep.iter().map(cred_id).collect(), signer })
        }
        Object::Enrol { device, until, .. } => {
            Some(AccessObject::Enrol { device: device_id(device), until: to_time(*until), signer })
        }
        Object::Remove { device } => {
            Some(AccessObject::Remove { device: device_id(device), signer })
        }
        Object::Freeze { device } => Some(AccessObject::Freeze(tunlion_access::Freeze {
            device: device_id(device),
            signer,
        })),
        Object::Unfreeze { freeze } => Some(AccessObject::Unfreeze {
            freeze: resolve_freeze(store, freeze, creds)?,
            signer,
        }),
        Object::Tag { device, group, nonce } => {
            device_groups.insert(group_id(group));
            Some(AccessObject::Tag { device: device_id(device), group: group_id(group), nonce: hex::encode(nonce), signer })
        }
        Object::Untag { device, group, of } => {
            device_groups.insert(group_id(group));
            let of = match of {
                tunlion_objects::Ends::Tag(n) => Some(hex::encode(n)),
                tunlion_objects::Ends::Key => None,
            };
            Some(AccessObject::Untag { device: device_id(device), group: group_id(group), of, signer })
        }
        Object::SvcTag { device, service, group } => Some(AccessObject::SvcTag {
            device: device_id(device),
            service: service.clone(),
            group: group_id(group),
            signer,
        }),
        // A group's name is a label the bridge reads (`group_labels`), never
        // authority: the engine sees ids.
        Object::GroupMake { .. } | Object::GroupRename { .. } => None,
        // A name is never authority: the engine never sees it.
        Object::MeshName { .. } | Object::Rename { .. } => None,
        Object::Link { mesh, until, .. } => Some(AccessObject::Link {
            mesh: hash_id(mesh),
            until: to_time(*until),
            signer,
        }),
        Object::Pair { subject, until, introduced_by } => {
            Some(AccessObject::Pair(pair_of(signer_pk, subject, *until, introduced_by, signer)?))
        }
        Object::Publish { service, port } => {
            let dev = signer_pk.device_key()?;
            Some(AccessObject::Publish {
                device: device_id(&dev),
                service: service.clone(),
                port: *port,
                signer,
            })
        }
        Object::Grant(g) => Some(AccessObject::Grant(convert_grant(store, g, signer, creds)?)),
        Object::Revoke { grant } => Some(AccessObject::Revoke {
            of: match resolve_grant(store, grant, creds) {
                Some(g) => Revoked::Grant(g),
                None => match resolve_allowance(store, grant, creds) {
                    Some(a) => Revoked::Allowance(a),
                    None => Revoked::Never(Box::new(resolve_never(store, grant, creds)?)),
                },
            },
            signer,
        }),
        Object::Never { who, verb, on } => Some(AccessObject::Never {
            who: convert_grantee(who),
            verb: convert_verb(*verb),
            on: convert_target(on),
            signer,
        }),
        Object::Exception { device, subject, verb, until } => {
            Some(AccessObject::Exception(convert_allowance(device, subject, *verb, *until, signer)))
        }
        Object::AuthKey { key_id, groups, uses, expires, ephemeral, public } => {
            for g in groups {
                device_groups.insert(group_id(g));
            }
            Some(AccessObject::AuthKey {
                key_id: key_id_str(key_id),
                groups: groups.iter().map(group_id).collect(),
                uses: uses.map(|u| u.min(u32::MAX as u64) as u32),
                expires: to_time(Some(*expires)),
                ephemeral: *ephemeral,
                public: hash_id(public),
                signer,
            })
        }
        Object::OwnedKey { key_id, public, name, expires } => Some(AccessObject::OwnedKey {
            key_id: key_id_str(key_id),
            name: name.clone(),
            expires: to_time(Some(*expires)),
            public: hash_id(public),
            signer,
        }),
        Object::Redeem { key_id, device, nonce, at, proof } => {
            let recorder = signer_pk.device_key()?;
            let msg = redeem_bytes(key_id, device, *nonce, *at);
            // The key's record, signed alone or with the group it makes.
            let signed_by = store
                .items_of_kind(Kind::AuthKey)
                .chain(store.items_of_kind(Kind::OwnedKey))
                .find_map(|(_, ak)| match ak {
                    Object::AuthKey { key_id: k, public, .. } | Object::OwnedKey { key_id: k, public, .. }
                        if k == key_id && redeem_proof_holds(public, &msg, proof) =>
                    {
                        Some(hash_id(public))
                    }
                    _ => None,
                });
            Some(AccessObject::Redeem {
                key_id: key_id_str(key_id),
                device: device_id(device),
                nonce: *nonce,
                at: to_time(Some(*at)),
                signed_by,
                recorder: device_id(&recorder),
            })
        }
        Object::KeyRevoke { key_id, at } => Some(AccessObject::KeyRevoke {
            key_id: key_id_str(key_id),
            at: to_time(Some(*at)),
            signer,
        }),
        Object::Left { device, at } => {
            let rec = signer_pk.device_key()?;
            Some(AccessObject::Left {
                device: device_id(device),
                at: to_time(Some(*at)),
                signer: device_id(&rec),
            })
        }
        Object::Batch { items } => {
            let mut batch_groups = BTreeSet::new();
            let mut batch_windows = Vec::new();
            let mut converted = Vec::with_capacity(items.len());
            for BatchItem { object: item, .. } in items {
                // Batch items take the batch's signer; credential changes in a
                // batch are refused at Store::insert, and this guards again.
                if matches!(item, Object::Genesis { .. } | Object::CredAdd { .. } | Object::CredRm { .. }) {
                    return None;
                }
                // A name is a label the bridge reads, never an engine object:
                // it is no reason to drop what it was signed with.
                if matches!(
                    item,
                    Object::GroupMake { .. } | Object::GroupRename { .. } | Object::Rename { .. } | Object::MeshName { .. }
                ) {
                    continue;
                }
                // All-or-nothing (A11): if any item cannot convert yet (e.g. a
                // Revoke/Unfreeze whose target has not arrived), stage side
                // effects locally and drop the whole batch on failure.
                let c = convert_object(
                    store,
                    item,
                    signer_pk,
                    creds,
                    &mut batch_groups,
                    &mut batch_windows,
                    accepted,
                    Some(Signed::item_name(item, signer_pk)),
                )?;
                converted.push(c);
            }
            device_groups.extend(batch_groups);
            mesh_windows.extend(batch_windows);
            Some(AccessObject::Batch { items: converted, signer })
        }
        Object::Answer { request, scope: Some(g) } => {
            // An answer the request model reads (a device verb, or the use of
            // a router's network) is gated by its request's state (REQ-ONCE,
            // REQ-STALE, REQ-WITHDRAW, REQ-ROUTER, REQ-EXIT). A connect answer
            // is not one of those asks, so it stays the grant it shows.
            let held = store.get(request).is_some_and(|s| matches!(&s.object, Object::Request { .. }));
            let gated = request_model_verb(&g.verb);
            let counted = name.as_ref().is_some_and(|n| accepted.contains(n));
            if held && (!gated || counted) {
                Some(AccessObject::Grant(convert_grant(store, g, signer, creds)?))
            } else {
                None
            }
        }
        // An ask for the owner's phone counts for nothing in any decision:
        // only the object it carries does, once signed and published.
        Object::Request { .. }
        | Object::Answer { scope: None, .. }
        | Object::History { .. }
        | Object::OwnerAsk { .. } => None,
    }
}

/// Convenience helper: evaluate one `Ask` directly against a store snapshot.
pub fn decide(
    store: &Store,
    local_device: &DeviceKey,
    local_state: &LocalState,
    peer_device: &DeviceKey,
    ask: &Ask,
    clock_now: u64,
) -> (bool, tunlion_access::Reason) {
    let now = effective_now(clock_now, store, Some(local_device), local_state);
    let b = bridge_store(
        store,
        Some(local_device),
        local_state,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now,
    );
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    engine.decide(&device_id(local_device), &device_id(peer_device), ask)
}

/// The devices that are members of this mesh right now: enrolled with owner
/// proof or admitted by an auth key, live and not cut.
pub fn member_keys(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> Vec<DeviceKey> {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let mut keys: BTreeSet<DeviceKey> = BTreeSet::new();
    for (_, s) in store.iter() {
        match &s.object {
            Object::Enrol { device, .. } | Object::Redeem { device, .. } => {
                keys.insert(*device);
            }
            Object::Batch { items } => {
                for i in items {
                    if let Object::Enrol { device, .. } = &i.object {
                        keys.insert(*device);
                    }
                }
            }
            _ => {}
        }
    }
    keys.into_iter().filter(|k| engine.in_mesh(&device_id(k))).collect()
}

/// The devices this device's access mesh vouches for: every current, uncut
/// member (enrolled with owner proof, or admitted by a join key and in the
/// mesh) other than this device, when this device is itself a member; else
/// none. Computed off the event loop and published with the cut snapshot
/// ([`SharedAccessStore::set_mesh_members`]).
pub fn mesh_members(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> BTreeSet<DeviceKey> {
    mesh_members_with_self(store, local_device, local_state, clock_now).1
}

/// Whether this device is itself a current, uncut member, and the other
/// members it vouches for. One engine pass for both answers.
fn mesh_members_with_self(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> (bool, BTreeSet<DeviceKey>) {
    let Some(me) = local_device else { return (false, BTreeSet::new()) };
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let member = |d: &DeviceKey| {
        let id = device_id(d);
        engine.device_ok(&id) && (engine.owner_enrolled(&id) || (engine.key_until(&id).is_some() && engine.in_mesh(&id)))
    };
    if !member(me) {
        return (false, BTreeSet::new());
    }
    let mut named: BTreeSet<DeviceKey> = BTreeSet::new();
    for (_, s) in store.iter() {
        match &s.object {
            Object::Enrol { device, .. } | Object::Redeem { device, .. } => {
                named.insert(*device);
            }
            Object::Batch { items } => {
                for i in items {
                    if let Object::Enrol { device, .. } = &i.object {
                        named.insert(*device);
                    }
                }
            }
            _ => {}
        }
    }
    (true, named.into_iter().filter(|d| d != me && member(d)).collect())
}

/// Whether this device's access mesh vouches for `peer` ([`mesh_members`]).
pub fn mesh_vouches(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> bool {
    mesh_members(store, local_device, local_state, clock_now).contains(peer)
}

/// The devices an object names as removed: a `Remove`, or the `Remove`s a
/// batch carries. Pure.
fn removed_in(o: &Object) -> Vec<DeviceKey> {
    match o {
        Object::Remove { device } => vec![*device],
        Object::Batch { items } => items
            .iter()
            .filter_map(|i| match &i.object {
                Object::Remove { device } => Some(*device),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Every device a `Remove` in `store` names (whether it applies is the
/// engine's to say: `standing_of`).
pub fn removed_devices_named(store: &Store) -> Vec<DeviceKey> {
    let mut out: Vec<DeviceKey> = store.iter().flat_map(|(_, s)| removed_in(&s.object)).collect();
    out.sort();
    out.dedup();
    out
}

/// Whether `peer` is one of the owner's devices for a LISTING: enrolled and
/// not cut ([`is_owner_enrolled`]), or enrolled and frozen. A frozen device
/// is still the owner's (a freeze is lifted by an unfreeze), so every device
/// list files it among the owner's devices, marked frozen
/// (`Standing::Frozen`), never as a person's or a paired device. A removed
/// one is not listed at all ([`Standing::listed_apart`]; frozen wins where both hold, as in
/// [`standing_of`]). Never an access answer: the
/// gates read the standing and refuse a frozen device. Both lists (the CLI's
/// `device_view::row_tier`, the core's `relationship_of`) read this.
pub fn is_owner_device_listed(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> bool {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let id = device_id(peer);
    engine.owner_enrolled(&id) || (engine.is_frozen(&id) && engine.owner_device_even_if_cut(&id))
}

/// Whether `peer` is currently enrolled with owner proof (and not cut) in `store`.
pub fn is_owner_enrolled(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> bool {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(
        store,
        local_device,
        local_state,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now,
    );
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    engine.owner_enrolled(&device_id(peer))
}

/// What the owner's signed objects say a device is to this mesh. The ONE
/// membership answer every surface reads, with the reason it gives: a listing
/// row, a refusal, a status line. Removed and frozen are different causes and
/// say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Enrolled with owner proof and not cut.
    InMesh,
    /// Cut by a freeze (a phrase or a passkey lifts it).
    Frozen,
    /// Cut by a remove: it comes back only as a new device.
    Removed,
    /// Not an owner device and not cut: a stranger, or a paired device.
    Outside,
}

impl Standing {
    /// Cut by the owner: removed or frozen. The one test of the pair.
    pub fn is_cut(self) -> bool {
        matches!(self, Standing::Removed | Standing::Frozen)
    }

    /// Not listed as a device at all: the owner removed it, and removal
    /// forgets it (each device drops its record of it when the signed
    /// `Remove` applies there, `DeviceStore::forget_removed_keys`). The
    /// `Remove` stays in the store, where it refuses the old key; no list
    /// files the device under any section (`device_section::section_of`). A
    /// frozen device stays listed: it is still the owner's, only frozen.
    pub fn listed_apart(self) -> bool {
        matches!(self, Standing::Removed)
    }

    /// The word a listing or a state field says of a cut device; `None` for
    /// one in good standing or outside.
    pub fn word(self) -> Option<&'static str> {
        match self {
            Standing::Removed => Some("removed"),
            Standing::Frozen => Some("frozen"),
            Standing::InMesh | Standing::Outside => None,
        }
    }

    /// The sentence about `subject` ("laptop", "this device") when the owner
    /// cut it, in the cause's own words: what a command refusal, `status` and
    /// `devices` all say. `None` while it is in good standing. Pure.
    pub fn said_of(self, subject: &str) -> Option<String> {
        match self {
            Standing::Removed => Some(format!("{subject} was removed from this mesh by its owner; it comes back only as a new device")),
            Standing::Frozen => Some(format!("{subject} is frozen by its owner; nothing reaches it until it is unfrozen")),
            Standing::InMesh | Standing::Outside => None,
        }
    }
}

pub fn standing_of(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> Standing {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let id = device_id(peer);
    if !engine.device_ok(&id) {
        if engine.is_frozen(&id) { Standing::Frozen } else { Standing::Removed }
    } else if engine.owner_enrolled(&id) {
        Standing::InMesh
    } else {
        Standing::Outside
    }
}

/// The standing of each of `keys` at `clock_now` ([`standing_of`]), over one
/// engine, and until when all of them hold: the earliest end of an owner
/// enrolment among the keys in the mesh (`None`: none of them ends). A cut
/// is not undone by time passing, and an outside key does not come in by
/// it; an enrolment's end is the one way time alone changes a standing.
pub fn standings_until(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    keys: &[DeviceKey],
    clock_now: u64,
) -> (Vec<Standing>, Option<u64>) {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine_now = now.min(i64::MAX as u64) as i64;
    let engine = Engine::new(&b.objects, &b.local, &b.world, engine_now);
    let mut until: Option<u64> = None;
    let standings = keys
        .iter()
        .map(|peer| {
            let id = device_id(peer);
            if !engine.device_ok(&id) {
                return if engine.is_frozen(&id) { Standing::Frozen } else { Standing::Removed };
            }
            let end = engine.owner_enrolled_until(&id);
            if end > engine_now {
                if end != tunlion_access::FOREVER {
                    let end = end.max(0) as u64;
                    until = Some(until.map_or(end, |u| u.min(end)));
                }
                Standing::InMesh
            } else {
                Standing::Outside
            }
        })
        .collect();
    (standings, until)
}

/// Why a key is admitted here now, for the v4 overlay address it may claim
/// (`l3::v4_owner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// An owner device.
    Owner,
    /// A current mesh member (a join key), or a device this device's own live
    /// pair introduces.
    Other,
}

/// The admission of each of `keys` now, over one engine: `None` for a key
/// that is cut, or whose every admission here has ended.
pub fn admissions(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    keys: &[DeviceKey],
    clock_now: u64,
) -> Vec<Option<Admission>> {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine_now = now.min(i64::MAX as u64) as i64;
    let engine = Engine::new(&b.objects, &b.local, &b.world, engine_now);
    let me = local_device.map(device_id);
    keys.iter()
        .map(|k| {
            let id = device_id(k);
            if !engine.device_ok(&id) {
                None
            } else if engine.owner_enrolled(&id) {
                Some(Admission::Owner)
            } else if engine.in_mesh(&id) || me.as_deref().is_some_and(|m| engine.intro_until(m, &id) > engine_now) {
                Some(Admission::Other)
            } else {
                None
            }
        })
        .collect()
}

/// When an owner device's `Enrol` ends, as the engine counts it: `Some(at)` for
/// a device with a bounded enrolment (`at` at or before now means it has lapsed),
/// `None` for one enrolled with no end and for a device with no enrolment at all.
/// A certificate's lapse is not an access fact for an owner device; this is.
pub fn owner_enrol_end(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> Option<u64> {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let end = engine.owner_enrolled_until(&device_id(peer));
    (end != 0 && end != tunlion_access::FOREVER).then(|| end.max(0) as u64)
}

/// The members of this device's mesh a live owner-signed route grant pairs it
/// with, either way ([`Engine::route_relates`]): the routers it may route
/// through and the devices it carries. Empty when this device is no member.
pub fn route_paired_members(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> BTreeSet<DeviceKey> {
    let Some(me) = local_device else { return BTreeSet::new() };
    let members = mesh_members(store, local_device, local_state, clock_now);
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let me = device_id(me);
    members.into_iter().filter(|d| engine.route_relates(&me, &device_id(d))).collect()
}

/// Every device enrolled with owner proof, live and not cut, in `store`, in
/// key order: the owner's devices as the signed objects say, whichever
/// device signed the `Enrol` (an approval on the phone, `enrol` on the Mac).
pub fn owner_enrolled_devices(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> Vec<DeviceKey> {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    // A device an owned key admitted has a `Redeem` and no `Enrol` of its own
    // until an owner device signs one; the engine decides which redemptions
    // make an owner device.
    let named: BTreeSet<DeviceKey> = store
        .of_kind(Kind::Enrol)
        .filter_map(|(_, s)| match &s.object {
            Object::Enrol { device, .. } => Some(*device),
            _ => None,
        })
        .chain(store.of_kind(Kind::Redeem).filter_map(|(_, s)| match &s.object {
            Object::Redeem { device, .. } => Some(*device),
            _ => None,
        }))
        .chain(store.of_kind(Kind::Batch).flat_map(|(_, s)| match &s.object {
            Object::Batch { items } => items
                .iter()
                .filter_map(|i| match &i.object {
                    Object::Enrol { device, .. } => Some(*device),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        }))
        .collect();
    named.into_iter().filter(|d| engine.owner_enrolled(&device_id(d))).collect()
}

/// The owner keys this store holds: every live owner credential that signs
/// as an owner key (a device-held owner key, or the recovery phrase), as the
/// raw key a device certificate names as its user key. A device whose
/// certificate chains to one of these is this mesh's owner's, enrolled or
/// not yet; any other certificate is another owner's.
pub fn owner_user_keys(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> BTreeSet<[u8; 32]> {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred }
                if matches!(cred.kind, CredKind::Device | CredKind::Phrase)
                    && engine.credential(&cred_id(&cred.key)).0 =>
            {
                cred.key.device_key()
            }
            _ => None,
        })
        .collect()
}

/// The name the owner gave each of their devices, from the signed objects
/// alone: the `Rename` with the newest `at` (ties by hash), else the name in
/// the device's `Enrol` (several: the greatest hash, so every device picks
/// the same one). A device whose objects name it nothing has no entry. This
/// is the one place a device name is read from: a name a device says of itself
/// over a link is never one.
pub fn owner_given_names(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> BTreeMap<DeviceKey, String> {
    let mut enrolled = owner_enrolled_devices(store, local_device, local_state, clock_now);
    // A device the owner removed or froze keeps its name: it is still the
    // device that name means (a replacement is named apart from it), and a
    // verb naming it can say why it is out instead of "no such device".
    let ever: BTreeSet<DeviceKey> = store
        .of_kind(Kind::Enrol)
        .filter_map(|(_, s)| match &s.object {
            Object::Enrol { device, .. } => Some(*device),
            _ => None,
        })
        .collect();
    for d in ever {
        if !enrolled.contains(&d) && matches!(standing_of(store, local_device, local_state, &d, clock_now), Standing::Removed | Standing::Frozen) {
            enrolled.push(d);
        }
    }
    // The name the owner wrote in the owned key a device joined with is that
    // device's `Enrol` name until an `Enrol` or a `Rename` says otherwise
    // (the zero hash sorts below every real one).
    let now = effective_now(clock_now, store, local_device, local_state);
    let bridged = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&bridged.objects, &bridged.local, &bridged.world, now.min(i64::MAX as u64) as i64);
    // ONE NAME RULE: the key's name was signed before the device's key was
    // known, so the clash rule a code join meets at signing
    // ([`unique_device_name`]) is met here, by the same function, against the
    // names other devices hold (a removed one holds none), in the order the
    // keys were redeemed.
    let redeemed_at = |d: &DeviceKey| {
        store
            .of_kind(Kind::Redeem)
            .filter_map(|(_, s)| match &s.object {
                Object::Redeem { device, at, .. } if device == d => Some(*at),
                _ => None,
            })
            .min()
            .unwrap_or(u64::MAX)
    };
    let owned: Vec<(DeviceKey, String, u64)> = enrolled
        .iter()
        .filter_map(|d| engine.owned_name(&device_id(d)).map(|n| (*d, n.clone(), redeemed_at(d))))
        .collect();
    let removed: BTreeSet<DeviceKey> = enrolled
        .iter()
        .filter(|d| matches!(standing_of(store, local_device, local_state, d, clock_now), Standing::Removed))
        .copied()
        .collect();
    let enrols = store
        .of_kind(Kind::Enrol)
        .filter_map(|(h, s)| match &s.object {
            Object::Enrol { device, name: Some(n), .. } => Some((*h, *device, n.clone())),
            _ => None,
        });
    let batched = store.of_kind(Kind::Batch).flat_map(|(h, s)| match &s.object {
        Object::Batch { items } => items
            .iter()
            .filter_map(|i| match &i.object {
                Object::Enrol { device, name: Some(n), .. } => Some((*h, *device, n.clone())),
                _ => None,
            })
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    });
    let mut names = given_names(&enrolled, enrols.chain(batched).collect(), device_renames(store));
    owned_key_names(&mut names, owned, &removed);
    release_removed_names(&mut names, &removed);
    names
}

/// ONE NAME RULE: a removed device keeps its name for display only while no
/// other device holds it. Once a device not `removed` is given the same name
/// (a reset device re-joining under its old name), the name means that
/// device, for the listing and for every verb that takes a name: the removed
/// key gives it up and goes by its key name. Without this, a lookup of the
/// name could answer the removed key, and a grant written by name went to it.
/// Pure.
pub fn release_removed_names(names: &mut BTreeMap<DeviceKey, String>, removed: &BTreeSet<DeviceKey>) {
    let held: BTreeSet<String> = names.iter().filter(|(k, _)| !removed.contains(*k)).map(|(_, n)| n.clone()).collect();
    names.retain(|k, n| !removed.contains(k) || !held.contains(n));
}

/// The names owned keys give the devices they admitted (`owned`: device, the
/// key's name, when it was redeemed), added to `names` (the signed ones). An
/// `Enrol` or `Rename` of the device outranks its key's name; otherwise the
/// name goes through [`unique_device_name`] against every name a device not
/// `removed` holds, earliest redemption first: the name a code join of the
/// same device would be signed. Pure.
pub fn owned_key_names(names: &mut BTreeMap<DeviceKey, String>, mut owned: Vec<(DeviceKey, String, u64)>, removed: &BTreeSet<DeviceKey>) {
    owned.sort_by(|a, b| (a.2, a.0).cmp(&(b.2, b.0)));
    for (d, want, _) in owned {
        if names.contains_key(&d) {
            continue;
        }
        let taken: BTreeMap<DeviceKey, String> =
            names.iter().filter(|(k, _)| !removed.contains(*k)).map(|(k, v)| (*k, v.clone())).collect();
        names.insert(d, unique_device_name(&taken, &d, &want));
    }
}

/// Every `Rename` the store holds, (hash, device, name, at): the top-level
/// ones and those the owner confirmed from the pending queue, signed inside a
/// batch like an Enrol is. Pure.
fn device_renames(store: &Store) -> Vec<(Hash, DeviceKey, String, u64)> {
    let renames = store.of_kind(Kind::Rename).filter_map(|(h, s)| match &s.object {
        Object::Rename { device, name, at } => Some((*h, *device, name.clone(), *at)),
        _ => None,
    });
    let batched = store.of_kind(Kind::Batch).flat_map(|(h, s)| match &s.object {
        Object::Batch { items } => items
            .iter()
            .filter_map(|i| match &i.object {
                Object::Rename { device, name, at } => Some((*h, *device, name.clone(), *at)),
                _ => None,
            })
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    });
    renames.chain(batched).collect()
}

/// THE `at` of a new `Rename` of `device`: the clock, but past every rename
/// of it the store holds. [`given_names`] keeps the newest `at` and breaks a
/// tie by hash, so a rename signed in the same second as one before it would
/// lose to it half the time, and every device would keep the older name. A
/// rename the signer has heard of is always older than the one it signs.
/// Pure.
pub fn next_rename_at(store: &Store, device: &DeviceKey, clock_now: u64) -> u64 {
    device_renames(store)
        .into_iter()
        .filter(|r| r.1 == *device)
        .map(|r| r.3.saturating_add(1))
        .fold(clock_now, u64::max)
}

/// [`owner_given_names`] over the objects' contents. Pure.
pub fn given_names(
    enrolled: &[DeviceKey],
    enrols: Vec<(Hash, DeviceKey, String)>,
    renames: Vec<(Hash, DeviceKey, String, u64)>,
) -> BTreeMap<DeviceKey, String> {
    let mut out = BTreeMap::new();
    for d in enrolled {
        let renamed = renames.iter().filter(|r| r.1 == *d).max_by_key(|r| (r.3, r.0)).map(|r| r.2.clone());
        let enrolled_as = enrols.iter().filter(|e| e.1 == *d).max_by_key(|e| e.0).map(|e| e.2.clone());
        if let Some(n) = renamed.or(enrolled_as) {
            out.insert(*d, n);
        }
    }
    out
}

/// The names a NEW name must not repeat: [`owner_given_names`] of the devices
/// that are not Removed. A removed key keeps its name for display (a verb
/// naming it says why it is out) but releases it: a new `Enrol` or `Rename` may
/// take the name, so a re-joined device under its old name is not renamed
/// `name-1bec`. A frozen device keeps its name taken. Pure over the store.
pub fn owner_taken_names(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> BTreeMap<DeviceKey, String> {
    let mut names = owner_given_names(store, local_device, local_state, clock_now);
    names.retain(|d, _| !matches!(standing_of(store, local_device, local_state, d, clock_now), Standing::Removed));
    names
}

/// The name to put in `device`'s `Enrol` or `Rename`: `want`, unless another
/// device already holds it, then `want` with the first four hex digits of
/// `device`'s key, so one name never means two devices. `taken` is every name
/// given so far (including to the devices signed in the same batch). Pure.
pub fn unique_device_name(taken: &BTreeMap<DeviceKey, String>, device: &DeviceKey, want: &str) -> String {
    if name_holder(taken, Some(device), want).is_some() {
        format!("{want}-{}", &device_id(device)[..4])
    } else {
        servable_name(want, device)
    }
}

/// THE decision behind every name a device is given (a code join's `Enrol`, an
/// owned key's name, `join-key create --own-devices --name`): the device other
/// than `device` that already holds `want` in `taken`, if one does. The name is
/// then given with the device's key suffix ([`unique_device_name`]), never
/// refused; `None` for `device` is a device whose key is not known yet (an
/// owned key being signed). Pure.
pub fn name_holder(taken: &BTreeMap<DeviceKey, String>, device: Option<&DeviceKey>, want: &str) -> Option<DeviceKey> {
    taken.iter().find(|(d, n)| Some(*d) != device && n.as_str() == want).map(|(d, _)| *d)
}

/// `want` as a name the mesh can serve: itself, or with the first four hex
/// digits of `device`'s key when the mesh cannot serve it (`localhost`, the
/// search label `b`, digits only). The same suffix the clash rule adds, so
/// no name is ever silently unserved. Pure.
pub fn servable_name(want: &str, device: &DeviceKey) -> String {
    if crate::dns::servable(want) {
        want.to_string()
    } else {
        format!("{want}-{}", &device_id(device)[..4])
    }
}

/// Return every device key in `candidates` that is currently cut (frozen or
/// removed) in `store`.
pub fn cut_devices(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    candidates: &[DeviceKey],
    clock_now: u64,
) -> Vec<DeviceKey> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(
        store,
        local_device,
        local_state,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now,
    );
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    candidates
        .iter()
        .copied()
        .filter(|dk| !engine.device_ok(&device_id(dk)))
        .collect()
}

/// Every device whose links must close as cut: each device a `Freeze` or
/// `Remove` names that the engine cuts, and each device an `Enrol` or a
/// `Redeem` names of which no membership counts any more (its enrolments, or
/// the auth key it joined with, were signed or recorded by keys that no longer
/// count, such as an owner key on a frozen device) and that this device holds
/// no live introduction of (an outsider with a live pair stays: the engine
/// still counts its pair grants). A membership that only ended in time (an
/// enrolment or an invitation that expired, an ephemeral departure, the mesh's
/// end) is not a cut: the engine refuses it as expired, and live sessions end
/// on the expiry path with that reason. The local device is listed only when
/// a freeze or removal cuts it.
pub fn all_cut_devices(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> Vec<DeviceKey> {
    let mut named = BTreeSet::new();
    let mut enrolled = BTreeSet::new();
    let mut collect_obj = |o: &Object| match o {
        Object::Freeze { device } | Object::Remove { device } => {
            named.insert(*device);
        }
        Object::Enrol { device, .. } | Object::Redeem { device, .. } => {
            enrolled.insert(*device);
        }
        _ => {}
    };
    for (_, s) in store.iter() {
        match &s.object {
            Object::Batch { items } => {
                for it in items {
                    collect_obj(&it.object);
                }
            }
            other => collect_obj(other),
        }
    }
    if named.is_empty() && enrolled.is_empty() {
        return Vec::new();
    }
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let mut out: BTreeSet<DeviceKey> = named.into_iter().filter(|d| !engine.device_ok(&device_id(d))).collect();
    // A device that is no longer a member but that this device still holds a
    // live introduction of is an outsider the engine counts: its pair grants
    // still apply, so its link stays.
    let introduced = |d: &DeviceKey| {
        local_device.is_some_and(|me| engine.intro_until(&device_id(me), &device_id(d)) > now.min(i64::MAX as u64) as i64)
    };
    out.extend(
        enrolled
            .into_iter()
            .filter(|d| Some(d) != local_device && engine.member_until(&device_id(d)) == 0 && !introduced(d)),
    );
    out.into_iter().collect()
}

/// Whether `peer` is currently cut (frozen or removed) in `store`.
pub fn is_device_cut(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> bool {
    !cut_devices(store, local_device, local_state, &[*peer], clock_now).is_empty()
}

/// One grant the store holds, by the name a revoke gives it, with whether it
/// counts now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRow {
    pub name: Hash,
    pub grant: Grant,
    pub signer: PublicKey,
    /// The signer's signature counts (a live credential, or a device that is
    /// not cut).
    pub signer_live: bool,
    /// A counting revoke names it.
    pub revoked: bool,
    /// When it ends as the engine applies it (its own end, capped by the
    /// pairing or enrolment a one-device grant rests on, and by the mesh);
    /// None: nothing ends it.
    pub ends_at: Option<u64>,
    /// That end has passed.
    pub ended: bool,
    /// It names one device, and that device is cut (frozen or removed).
    pub subject_cut: bool,
}

impl GrantRow {
    pub fn counts(&self) -> bool {
        self.signer_live && !self.revoked && !self.ended && !self.subject_cut
    }
}

/// Every grant held, signed on its own, as a batch item, or by answering a
/// request, named as a revoke names it, in name order. A one-device-verb
/// answer's grant counts only while its request's state is `Accepted` by it;
/// a connect or route answer is not a request-model ask and stays. Pure.
pub fn grant_rows(store: &Store, local_device: Option<&DeviceKey>, local_state: &LocalState, clock_now: u64) -> Vec<GrantRow> {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(store, local_device, local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let creds = credential_keys(store);
    let accepted = accepted_answers(store, local_device, local_state, now);
    let mut named: BTreeMap<Hash, (Grant, PublicKey)> = BTreeMap::new();
    for (h, s) in store.iter() {
        match &s.object {
            Object::Grant(g) => {
                named.insert(*h, (g.clone(), s.signer.clone()));
            }
            Object::Batch { items } => {
                for it in items {
                    if let Object::Grant(g) = &it.object {
                        named.insert(Signed::item_name(&it.object, &s.signer), (g.clone(), s.signer.clone()));
                    }
                }
            }
            // A grant made by answering a request (named by the answer). The
            // request must be held, as in convert_object. A device-verb or
            // route answer counts only while its request accepts it; a
            // connect answer is not a request-model ask and stays.
            Object::Answer { request, scope: Some(g), .. }
                if store.get(request).is_some_and(|r| matches!(&r.object, Object::Request { .. }))
                    && (!request_model_verb(&g.verb) || accepted.contains(h)) =>
            {
                named.insert(*h, (g.clone(), s.signer.clone()));
            }
            _ => {}
        }
    }
    named
        .into_iter()
        .map(|(name, (grant, signer))| {
            // An answer signs as `Either`, like a grant.
            let converted = signer_for(&signer, Kind::Grant, &creds).and_then(|sg| {
                let live = match &sg {
                    AccessSigner::Device(d) => engine.device_ok(d),
                    AccessSigner::Credential(_) => engine.cred_ok(&sg),
                };
                convert_grant(store, &grant, sg, &creds).map(|g| {
                    // The end a decision applies, for a grant to one device
                    // on one device; any other ends as it names.
                    let applied = match (&grant.from, &grant.target) {
                        (Grantee::Device(s), Target::Device(t) | Target::Service(t, _)) => {
                            let end = engine.effective_grant_end(&g, &device_id(t), &device_id(s));
                            (end != FOREVER).then(|| end.max(0) as u64)
                        }
                        _ => grant.until,
                    };
                    (live, engine.is_revoked(&g), applied)
                })
            });
            let subject_cut = matches!(&grant.from, Grantee::Device(d) if !engine.device_ok(&device_id(d)));
            let (signer_live, revoked, applied) = converted.unwrap_or((false, false, grant.until));
            // A cut device's grant is cut, not ended: the membership it lost
            // is its standing, said by `subject_cut`, never an end that passed.
            let ends_at = if subject_cut { grant.until } else { applied };
            let ended = ends_at.is_some_and(|u| u <= now);
            GrantRow { name, grant, signer, signer_live, revoked, ends_at, ended, subject_cut }
        })
        .collect()
}

/// When `grant`, signed by `signer`, ends for the one device it is to, as
/// the engine caps it (the device's membership or enrolment, the pairing it
/// rests on, the mesh): the end a decision applies, not the end it names.
/// `None` when it names no one device or does not convert (an introduction
/// not held); `Some(None)` when nothing ends it. Pure.
pub fn effective_grant_end(
    store: &Store,
    local_device: &DeviceKey,
    local_state: &LocalState,
    clock_now: u64,
    grant: &Grant,
    signer: &PublicKey,
) -> Option<Option<u64>> {
    let (Grantee::Device(subject), Target::Device(target)) = (&grant.from, &grant.target) else { return None };
    let now = effective_now(clock_now, store, Some(local_device), local_state);
    let b = bridge_store(store, Some(local_device), local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    let creds = credential_keys(store);
    let g = convert_grant(store, grant, signer_for(signer, Kind::Grant, &creds)?, &creds)?;
    let end = engine.effective_grant_end(&g, &device_id(target), &device_id(subject));
    Some((end != FOREVER).then(|| end.max(0) as u64))
}

/// One held signed request and its state, with every routing and card input
/// the engine knows: the bridge half of the one request model
/// (docs/protocol/requests.md). The CLI only reads these and adds names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestRow {
    /// The request's hash: its id everywhere.
    pub hash: Hash,
    pub asker: DeviceKey,
    pub target: DeviceKey,
    /// The person's note (the text after the note's machine prefix), if any.
    pub note: Option<String>,
    /// The asked length token the asker signed (`--for` word: `today`, `1h`,
    /// `never`), when the request's note carries one. It keeps `today` from
    /// being rebuilt as a number of hours; the caller falls back to
    /// `until - at`.
    pub wants: Option<String>,
    /// The request as the engine reads it (signed values only).
    pub held: HeldRequest,
    /// `tunlion_access::requests::state` over every held request and answer.
    pub state: RequestState,
    /// `requests::expires_at` (the ask's shortest TTL from the signed `at`).
    pub expires_at: u64,
    /// The asker's relation to the target's owner.
    pub asker_kind: AskerKind,
    /// The target's owner's primary device ([`owner_primary`]) when the target
    /// is one of this mesh's owner-enrolled devices; `None` otherwise.
    pub owner_primary: Option<DeviceKey>,
    /// `requests::route` with nothing at hand (the one touch, if any, already
    /// happened on the asker's device), from `owner_primary`,
    /// `requests::target_ui` and `requests::lockdown`.
    pub route: Route,
    /// The device that has the card (`route`'s device); `None` when refused.
    pub holder: Option<DeviceKey>,
    /// The holder belongs to the asker's own owner (the same mesh).
    pub holder_is_mine: bool,
    /// The target is this device: it answers with its device key.
    pub target_is_here: bool,
    /// The target is one of this mesh's owner-enrolled devices: its owner
    /// answers for it from any device, with owner proof (REQ-OWNER).
    pub target_owner_enrolled: bool,
    /// How this device may approve it (`requests::approve_with` over
    /// `target_is_here` and `target_owner_enrolled`); `None`: it cannot. The
    /// one answer every client renders: none re-decides it from the verb.
    pub approve_with: Option<ApproveWith>,
    /// How this device may decline it (`requests::decline_with`, the same
    /// two facts); `None`: it cannot.
    pub decline_with: Option<ApproveWith>,
    /// This device signed the request: the asker's side.
    pub mine: bool,
    /// The asker already holds this verb on the target until then
    /// (`Engine::grant_until`), when it does.
    pub holds_until: Option<u64>,
    /// The device a counted answer came from (the target, or the device that
    /// holds the owner key that signed it); `None` when unanswered, when it
    /// was this device, or for a passkey.
    pub answered_on: Option<DeviceKey>,
}

/// Every held `Request` with its state at `clock_now`, oldest first, and every
/// routing and card input the CLI needs (the signed objects only: no local
/// arrival time is kept or read). An answer signer is resolved with
/// `requests::answer_from`, and an `Answer` makes a grant only while its
/// request's state is `Accepted` by it. Pure.
pub fn request_rows(store: &Store, local_device: &DeviceKey, local_state: &LocalState, clock_now: u64) -> Vec<RequestRow> {
    let now = effective_now(clock_now, store, Some(local_device), local_state);
    let held = held_request_objects(store);
    let requests: Vec<HeldRequest> = held.iter().map(|r| r.held.clone()).collect();
    let signed = signed_answers(store, Some(local_device), local_state, &requests, now);
    // The deciding engine: its objects include the grants accepted answers
    // make, which `holds_until` reads.
    let b = bridge_store(store, Some(local_device), local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, clamp_time(now));
    let primary = owner_primary_of(store, &engine);
    let local_id = device_id(local_device);
    let now_at = clamp_time(now);
    let mut rows: Vec<RequestRow> = held
        .into_iter()
        .map(|r| {
            let state = request_state(&r.held, &requests, &signed.answers, clamp_time(now));
            let owner_primary = if engine.owner_enrolled(&r.held.target) { primary } else { None };
            let owner_primary_id = owner_primary.map(|d| device_id(&d));
            let target_local = b.local.get(&r.held.target).cloned().unwrap_or_default();
            let route = request_route(&RouteQuery {
                at_hand: &[],
                asker: &r.held.asker,
                target: &r.held.target,
                target_owner: "",
                owner_primary: owner_primary_id.as_deref(),
                target_ui: request_target_ui(&r.held.target),
                lockdown: request_lockdown(&target_local),
                verb: r.held.verb,
            });
            let holder = route.device().and_then(parse_device_id);
            RequestRow {
                holder_is_mine: holder.is_some_and(|h| {
                    in_this_mesh(&engine, &device_id(&h), now_at)
                        && in_this_mesh(&engine, &r.held.asker, now_at)
                }),
                answered_on: answered_on(&state, &signed.origins, local_device),
                target_is_here: r.target == *local_device,
                target_owner_enrolled: engine.owner_enrolled(&r.held.target),
                approve_with: request_approve_with(
                    r.held.verb,
                    r.target == *local_device,
                    engine.owner_enrolled(&r.held.target),
                ),
                decline_with: request_decline_with(r.target == *local_device, engine.owner_enrolled(&r.held.target)),
                mine: r.held.asker == local_id,
                // A route ask's grant is read by the router's route check, not
                // by a device verb's end: none is shown as held.
                holds_until: r
                    .held
                    .verb
                    .verb()
                    .and_then(|v| engine.grant_until(&r.held.target, &r.held.asker, &Ask::Use(v)))
                    .map(|t| t.max(0) as u64),
                asker_kind: asker_kind(store, &engine, &r.held.asker, &r.held.target),
                expires_at: request_expires_at(&r.held, &requests).max(0) as u64,
                state,
                route,
                owner_primary,
                holder,
                hash: r.hash,
                asker: r.asker,
                target: r.target,
                // The card shows the person's text, not the machine prefix;
                // the asked token survives as the card's length word.
                note: note_text(r.note.as_deref()),
                wants: asked_token(r.note.as_deref()),
                held: r.held,
            }
        })
        .collect();
    rows.sort_by(|a, b| (a.held.at, a.hash).cmp(&(b.held.at, b.hash)));
    rows
}

/// The rows `tunlion requests` and the phone list here (the listing rule,
/// docs/protocol/requests.md section 4): every request whose target is this
/// device or one of the owner's devices (the owner answers from anywhere)
/// while it is pending; and every request this device asked (`mine`, its
/// waiting line) until `expires_at + SKEW` in any status, and for as long as
/// it is accepted. Pure over the rows.
pub fn listed_requests(rows: Vec<RequestRow>, now: u64) -> Vec<RequestRow> {
    let skew = tunlion_access::requests::SKEW.max(0) as u64;
    rows.into_iter()
        .filter(|r| {
            if r.mine {
                matches!(r.state, RequestState::Accepted { .. }) || now <= r.expires_at.saturating_add(skew)
            } else {
                r.state == RequestState::Pending && (r.target_is_here || r.target_owner_enrolled)
            }
        })
        .collect()
}

/// The owner credentials at hand on `local_device` that sign an approval of
/// `row`, in `requests::one_touch_order`: the owner-device key held here
/// (`CredKind::Primary`, `here.device_key`, for an owner-enrolled target)
/// first, then a passkey (`here.passkey`, this device's own, or
/// `roaming_key`, a security key at hand). Empty unless `row.approve_with`
/// is owner proof; an exit never takes the rank-1 key. The `proofs` of
/// `requests --json`. Pure.
pub fn approval_order(
    row: &RequestRow,
    local_device: &DeviceKey,
    here: &crate::owner_authority::OwnerKeyHere,
    roaming_key: bool,
) -> Vec<AtHandKind> {
    if !matches!(row.approve_with, Some(ApproveWith::OwnerProof { .. })) {
        return Vec::new();
    }
    // One person: this mesh's owner, whose credentials these are and who
    // owns the (owner-enrolled) target.
    const OWNER: &str = "owner";
    let mut at_hand: Vec<AtHand> = Vec::new();
    if here.device_key && row.target_owner_enrolled {
        at_hand.push(AtHand { person: OWNER.into(), kind: AtHandKind::Primary });
    }
    if here.passkey.is_some() || roaming_key {
        at_hand.push(AtHand { person: OWNER.into(), kind: AtHandKind::Passkey });
    }
    let here = device_id(local_device);
    let primary = row.owner_primary.map(|d| device_id(&d));
    let order = one_touch_order(&RouteQuery {
        at_hand: &at_hand,
        asker: &here,
        target: &row.held.target,
        target_owner: OWNER,
        owner_primary: primary.as_deref(),
        target_ui: request_target_ui(&row.held.target),
        lockdown: matches!(row.route, Route::Refused(_)),
        verb: row.held.verb,
    });
    order.into_iter().map(|c| c.kind).collect()
}

/// This mesh's owner's primary device: the device that holds the live
/// owner-device key (its declaration's `held_on`). `None` when there is
/// none, or more than one. Pure.
pub fn owner_primary(store: &Store, local_device: &DeviceKey, local_state: &LocalState, clock_now: u64) -> Option<DeviceKey> {
    let now = effective_now(clock_now, store, Some(local_device), local_state);
    let b = bridge_store(store, Some(local_device), local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, clamp_time(now));
    owner_primary_of(store, &engine)
}

/// The primary from an engine already built over the store.
fn owner_primary_of(store: &Store, engine: &Engine) -> Option<DeviceKey> {
    let mut holders: BTreeSet<DeviceKey> = BTreeSet::new();
    for (_, s) in store.iter() {
        let (Object::Genesis { cred } | Object::CredAdd { cred }) = &s.object else { continue };
        if cred.kind != CredKind::Device {
            continue;
        }
        let id = cred_id(&cred.key);
        if !engine.cred_ok(&AccessSigner::Credential(id.clone())) {
            continue;
        }
        // Rank 1 is an owner-device key; its deciding declaration names the
        // device that holds it.
        if let (_, Some((1, Some(holder)))) = engine.credential(&id) {
            if let Some(d) = parse_device_id(&holder) {
                holders.insert(d);
            }
        }
    }
    match holders.len() {
        1 => holders.into_iter().next(),
        _ => None,
    }
}

/// One held signed `Request`, with the parts [`RequestRow`] exposes.
struct HeldRequestObject {
    hash: Hash,
    asker: DeviceKey,
    target: DeviceKey,
    note: Option<String>,
    held: HeldRequest,
}

/// Where an answer's signer sat, for `RequestRow::answered_on`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnswerOrigin {
    /// The target's own device key.
    Target(DeviceKey),
    /// An owner credential: the device that holds it, when it names one (a
    /// passkey and the phrase name none).
    Owner(Option<DeviceKey>),
    /// The asker's own device key (the withdraw).
    Asker(DeviceKey),
}

/// The held answers the model reads, and where each signer sat.
struct SignedAnswers {
    answers: Vec<HeldAnswer>,
    origins: BTreeMap<String, AnswerOrigin>,
}

/// A time as the engine reads it.
fn clamp_time(t: u64) -> i64 {
    t.min(i64::MAX as u64) as i64
}

/// Every held `Request` the request model reads. A request asks one device
/// for one verb, or for the use of that device's network (a route grant on
/// it): a request for a group, or a connect grant, is not one the model can
/// answer and is not listed.
fn held_request_objects(store: &Store) -> Vec<HeldRequestObject> {
    store
        .iter()
        .filter_map(|(h, s)| {
            let Object::Request { grant, at, note } = &s.object else { return None };
            let asker = s.signer.device_key()?;
            let Target::Device(target) = &grant.target else { return None };
            let verb = asked_of(&grant.verb)?;
            Some(HeldRequestObject {
                hash: *h,
                asker,
                target: *target,
                note: note.clone(),
                held: HeldRequest {
                    id: hash_id(h),
                    asker: device_id(&asker),
                    target: device_id(target),
                    verb,
                    at: clamp_time(*at),
                    until: grant.until.map(clamp_time),
                    note: note.clone(),
                },
            })
        })
        .collect()
}

/// Every held `Answer` that names a held request, top-level or an item of a
/// held batch, as the model reads it, with where each signer sat. Answers
/// naming a request this device does not hold are left out: they count for
/// nothing.
fn signed_answers(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    requests: &[HeldRequest],
    now: u64,
) -> SignedAnswers {
    let creds = credential_keys(store);
    // Credentials, membership and cuts do not rest on grants, so the engine
    // that names a signer is built without the answer grants it gates.
    let (objects, device_groups, mesh_windows) = convert_store(store, local_device, &creds, &BTreeSet::new());
    let local = local_map(local_device, local_state);
    let world = world_after(store, local_device, local_state, device_groups, mesh_windows, &objects, &local, now);
    let engine = Engine::new(&objects, &local, &world, clamp_time(now));
    let by_id: BTreeMap<&str, usize> = requests.iter().enumerate().map(|(i, r)| (r.id.as_str(), i)).collect();
    let mut answers = Vec::new();
    let mut origins = BTreeMap::new();
    for (h, s) in store.iter() {
        match &s.object {
            Object::Answer { .. } => {
                let id = hash_id(h);
                if let Some((answer, origin)) =
                    answer_of(id.clone(), &s.object, &s.signer, requests, &by_id, &engine, &creds)
                {
                    origins.insert(id, origin);
                    answers.push(answer);
                }
            }
            Object::Batch { items } => {
                for it in items {
                    if !matches!(it.object, Object::Answer { .. }) {
                        continue;
                    }
                    let id = hash_id(&Signed::item_name(&it.object, &s.signer));
                    if let Some((answer, origin)) =
                        answer_of(id.clone(), &it.object, &s.signer, requests, &by_id, &engine, &creds)
                    {
                        origins.insert(id, origin);
                        answers.push(answer);
                    }
                }
            }
            _ => {}
        }
    }
    SignedAnswers { answers, origins }
}

/// One held `Answer` as the model reads it, with its origin, or `None` when
/// it names no held request or carries a grant no request can be answered
/// with. `id` is the answer's hash (or a batch item's name).
#[allow(clippy::too_many_arguments)]
fn answer_of(
    id: String,
    object: &Object,
    signer_pk: &PublicKey,
    requests: &[HeldRequest],
    by_id: &BTreeMap<&str, usize>,
    engine: &Engine,
    creds: &BTreeSet<PublicKey>,
) -> Option<(HeldAnswer, AnswerOrigin)> {
    let Object::Answer { request, scope } = object else { return None };
    let request = hash_id(request);
    let req = requests.get(*by_id.get(request.as_str())?)?;
    let signer = signer_for(signer_pk, Kind::Answer, creds)?;
    let from = answer_from(engine, req, &signer);
    let origin = match from {
        AnswerFrom::Target => AnswerOrigin::Target(signer_pk.device_key()?),
        AnswerFrom::Asker => AnswerOrigin::Asker(signer_pk.device_key()?),
        AnswerFrom::TargetOwner => AnswerOrigin::Owner(owner_holder(engine, signer_pk)),
        // Counts for nothing; the state never names this answer.
        AnswerFrom::Other => AnswerOrigin::Owner(None),
    };
    let scope = match scope {
        None => None,
        // A connect grant is no request's card and is not a decline either:
        // such an answer counts for nothing.
        Some(g) => Some(scope_of(g)?),
    };
    // The live rank of an owner credential: an exit ask counts only at 2 or
    // more (REQ-EXIT). A device key has none.
    let rank = match from {
        AnswerFrom::TargetOwner => engine.signer_rank(&signer),
        _ => 0,
    };
    Some((HeldAnswer { id, request, from, rank, scope }, origin))
}

/// The device that holds the owner credential `pk` answers with. Rank 1 is an
/// owner-device key and names its device; a passkey and the phrase name none.
fn owner_holder(engine: &Engine, pk: &PublicKey) -> Option<DeviceKey> {
    match engine.credential(&cred_id(pk)).1 {
        Some((1, Some(holder))) => parse_device_id(&holder),
        _ => None,
    }
}

/// Whether `d` is a live member of this mesh at `now`: enrolled with owner
/// proof, or admitted by one of its keys, and not past its end (a key join
/// lasts only until its own `until`).
fn in_this_mesh(engine: &Engine, d: &str, now: i64) -> bool {
    engine.member_until(d) > now
}

/// [`asker_kind`] for `asker` asking THIS device (a consent ask, which names
/// no target but the device it reached): the one relationship decision every
/// ask card reads, a signed request's and a consent ask's alike. A device
/// that joined with a join key is not "your device": only an owner-enrolled
/// one is (agent demo 2027-01-01: the desktop card said "your device" of a
/// key-joined agent). Pure over the store.
pub fn asker_kind_here(store: &Store, local_device: &DeviceKey, local_state: &LocalState, asker: &DeviceKey, clock_now: u64) -> AskerKind {
    let now = effective_now(clock_now, store, Some(local_device), local_state);
    let b = bridge_store(store, Some(local_device), local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, clamp_time(now));
    asker_kind(store, &engine, &device_id(asker), &device_id(local_device))
}

/// The asker's relation to this mesh's owner (docs/protocol/requests.md):
/// one of the owner's own devices, another person's device, or a device with
/// temporary access.
fn asker_kind(store: &Store, engine: &Engine, asker: &str, target: &str) -> AskerKind {
    if engine.owner_enrolled(asker) {
        return AskerKind::YourDevice;
    }
    let introduction_ends = {
        let until = engine.intro_until(target, asker);
        until != 0 && until != FOREVER
    };
    if introduction_ends || joined_with_ephemeral_key(store, asker) {
        return AskerKind::Guest;
    }
    AskerKind::Person
}

/// Whether `device` joined this mesh with an ephemeral auth key.
fn joined_with_ephemeral_key(store: &Store, device: &str) -> bool {
    let Some(dk) = parse_device_id(device) else { return false };
    store.iter().any(|(_, s)| match &s.object {
        Object::Redeem { key_id, device: d, .. } if *d == dk => store.iter().any(|(_, k)| {
            matches!(&k.object, Object::AuthKey { key_id: kid, ephemeral: true, .. } if kid == key_id)
        }),
        _ => false,
    })
}

/// The device a counted answer (accept or decline) came from, unless it is
/// this device or the answer names none (a passkey, or the phrase).
fn answered_on(state: &RequestState, origins: &BTreeMap<String, AnswerOrigin>, local: &DeviceKey) -> Option<DeviceKey> {
    let answer = match state {
        RequestState::Accepted { answer, .. } | RequestState::Declined { answer } => answer,
        _ => return None,
    };
    let device = match origins.get(answer)? {
        AnswerOrigin::Target(d) | AnswerOrigin::Asker(d) => *d,
        AnswerOrigin::Owner(Some(d)) => *d,
        AnswerOrigin::Owner(None) => return None,
    };
    (device != *local).then_some(device)
}

/// The grant an accepting answer shows, as the model's `Scope`.
fn scope_of(g: &Grant) -> Option<Scope> {
    Some(Scope {
        from: grantee_id(&g.from),
        target: target_id(&g.target),
        verb: asked_of(&g.verb)?,
        until: g.until.map(clamp_time),
    })
}

/// A grantee as the model's `from`: a device id, or a word no device id can
/// equal (a device id is 64 hex characters), so a grant to a group, to a mesh
/// or to everyone never fits an asker's card.
fn grantee_id(g: &Grantee) -> String {
    match g {
        Grantee::Device(d) => device_id(d),
        Grantee::Group(g) => format!("group:{}", group_id(g)),
        Grantee::All => "all".into(),
        Grantee::Mesh(h) => format!("mesh:{}", hash_id(h)),
        Grantee::Default => "@default".into(),
        Grantee::Pattern(p) => format!("pattern:{p}"),
    }
}

fn target_id(t: &Target) -> String {
    match t {
        Target::Device(d) => device_id(d),
        Target::All => "all".into(),
        Target::Group(g) => format!("group:{}", group_id(g)),
        Target::Service(d, service) => format!("service:{}:{service}", device_id(d)),
        Target::ServiceGroup(g) => format!("services:{}", group_id(g)),
        Target::Default => "@default".into(),
        Target::Pattern(p) => format!("pattern:{p}"),
    }
}

/// The `Answer`s whose request's state is `Accepted` by them: the only ones
/// that become grants (REQ-ONCE, REQ-STALE, REQ-WITHDRAW). Time never removes
/// one: an old store keeps every grant it holds.
fn accepted_answers(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    now: u64,
) -> BTreeSet<Hash> {
    let held = held_request_objects(store);
    if held.is_empty() {
        return BTreeSet::new();
    }
    let requests: Vec<HeldRequest> = held.iter().map(|r| r.held.clone()).collect();
    let signed = signed_answers(store, local_device, local_state, &requests, now);
    let mut accepted = BTreeSet::new();
    for req in &requests {
        if let RequestState::Accepted { answer, .. } =
            request_state(req, &requests, &signed.answers, clamp_time(now))
        {
            if let Some(h) = parse_hash_id(&answer) {
                accepted.insert(h);
            }
        }
    }
    accepted
}

/// One thing a device added: an object signed by an owner credential held on
/// it, or an item of a batch such a credential signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedItem {
    /// Its name (its hash, or its item name in the batch).
    pub name: Hash,
    pub object: Object,
    pub signer: PublicKey,
}

/// Everything signed by owner credentials held on `device`, in arrival order
/// by kind. These stop counting when the device is frozen or removed; the
/// removal screen offers to re-sign each. Pure.
pub fn added_by_device(store: &Store, device: &DeviceKey) -> Vec<AddedItem> {
    let held: BTreeSet<PublicKey> = store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } if cred.held_on.as_ref() == Some(device) => {
                Some(cred.key.clone())
            }
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    for (h, s) in store.iter() {
        if !held.contains(&s.signer) || !matches!(s.object.kind().signed_by(), SignedBy::Owner | SignedBy::Either) {
            continue;
        }
        match &s.object {
            Object::Batch { items } => {
                for it in items {
                    out.push(AddedItem {
                        name: Signed::item_name(&it.object, &s.signer),
                        object: it.object.clone(),
                        signer: s.signer.clone(),
                    });
                }
            }
            o => out.push(AddedItem { name: *h, object: o.clone(), signer: s.signer.clone() }),
        }
    }
    out
}

/// The freezes of `device` the store holds, signed on their own or as batch
/// items, by name. Pure.
pub fn freezes_of(store: &Store, device: &DeviceKey) -> Vec<(Hash, PublicKey)> {
    let mut out = Vec::new();
    for (h, s) in store.iter() {
        match &s.object {
            Object::Freeze { device: d } if d == device => out.push((*h, s.signer.clone())),
            Object::Batch { items } => {
                for it in items {
                    if matches!(&it.object, Object::Freeze { device: d } if d == device) {
                        out.push((Signed::item_name(&it.object, &s.signer), s.signer.clone()));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

// ---- Section B: Per-Device History Hash Chain ------------------------------

/// Build the next hash-chain history entry for `self_key`, continuing `seq` across compaction.
pub fn build_history_entry(
    store: &Store,
    self_key: &DeviceKey,
    at: u64,
    subject: DeviceKey,
    verb: &str,
    outcome: &str,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Signed {
    let links = store.history(self_key);
    let seq = links.last().map_or(0, |l| l.seq + 1);
    let prev = links.last().map_or(CHAIN_ZERO, |l| l.hash);
    let obj = Object::History {
        seq,
        at,
        subject,
        verb: verb.to_string(),
        outcome: outcome.to_string(),
        prev,
    };
    Signed::sign(obj, PublicKey::ed25519(*self_key), sign)
}

/// Current head of `device`'s history chain (handles compacted prefixes cleanly).
/// This is the last stored entry: for this device's own chain it has no gaps. A
/// peer view must use the contiguous prefix instead ([`chain::prefix_head`], as
/// the audit does).
pub fn history_head(store: &Store, device: &DeviceKey) -> Option<Head> {
    let links = store.history(device);
    links.last().map(|l| Head { len: l.seq + 1, hash: l.hash })
}

pub fn latest_history_time(store: &Store, device: &DeviceKey) -> Option<u64> {
    let pk = PublicKey::ed25519(*device);
    store
        .of_kind(Kind::History)
        .filter(|(_, s)| s.signer == pk)
        .filter_map(|(_, s)| match &s.object {
            Object::History { at, .. } => Some(*at),
            _ => None,
        })
        .max()
}

/// What of a device's history counts here (`proofs/access_model.py`
/// `history_view`). The held entries are walked from the lowest sequence
/// number by `prev`: a gap ends the walk; a fork or an entry that does not
/// name its predecessor at or below the held head is a rewrite, while a gap
/// above it is only an incomplete view. The head this device held must lie on
/// the walk. On any alert nothing counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryView {
    /// Indices into the links, in chain order, of the entries that count.
    pub counted: Vec<usize>,
    /// `("rewritten" | "truncated", seq)`. A fork reports the sequence number
    /// two entries share, the same number `chain::check` reports.
    pub alert: Option<(&'static str, u64)>,
}

/// Pure. `links` as [`Store::history`] returns them (sorted by sequence
/// number, forks included).
pub fn history_view(links: &[chain::Link], held: Option<Head>) -> HistoryView {
    let held = held.filter(|h| h.len > 0);
    let held_len = held.map_or(0, |h| h.len);
    let Some(start) = links.iter().map(|l| l.seq).min() else {
        let alert = held.map(|h| ("truncated", h.len - 1));
        return HistoryView { counted: Vec::new(), alert };
    };
    let mut walk: Vec<usize> = Vec::new();
    let mut alert = None;
    let mut prev: Option<Hash> = None;
    let mut seq = start;
    loop {
        let at: Vec<usize> = (0..links.len()).filter(|&i| links[i].seq == seq).collect();
        if at.is_empty() {
            break;
        }
        if at.len() > 1 {
            alert = Some(("rewritten", seq));
            break;
        }
        let l = &links[at[0]];
        let linked = if seq == 0 { l.prev == CHAIN_ZERO } else { prev.is_none_or(|p| l.prev == p) };
        if !linked {
            // A gap: at or below the held head it is a rewrite; above it the
            // entry may simply have arrived before its predecessor.
            if seq < held_len {
                alert = Some(("rewritten", seq));
            }
            break;
        }
        walk.push(at[0]);
        prev = Some(l.hash);
        seq += 1;
    }
    if alert.is_none() {
        let off: Vec<u64> =
            (0..links.len()).filter(|&i| !walk.contains(&i)).map(|i| links[i].seq).collect();
        // A fork is positive evidence at any sequence number, even beyond a gap.
        let mut seqs: Vec<u64> = links.iter().map(|l| l.seq).collect();
        seqs.sort_unstable();
        let fork = seqs.windows(2).find(|w| w[0] == w[1]).map(|w| w[0]);
        if let Some(s) = fork {
            alert = Some(("rewritten", s));
        } else if let Some(&s) = off.iter().min() {
            // An entry above the held head beyond a gap is not judged yet.
            if s < held_len {
                alert = Some(("rewritten", s));
            }
        }
    }
    if let (None, Some(h)) = (alert, held) {
        let pos = (h.len - 1).checked_sub(start).map(|i| i as usize).filter(|&i| i < walk.len());
        match pos {
            None => alert = Some(("truncated", h.len - 1)),
            Some(i) if links[walk[i]].hash != h.hash => alert = Some(("rewritten", h.len - 1)),
            Some(_) => {}
        }
    }
    if alert.is_some() {
        walk.clear();
    }
    HistoryView { counted: walk, alert }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryAudit {
    Unchanged,
    Advanced(Head),
    Tampered { seq: u64, kind: &'static str },
}

/// Check `peer`'s stored history chain and optional gossiped `reported` head
/// against our previously `held` head.
pub fn audit_peer_history(
    store: &Store,
    peer: &DeviceKey,
    held: Option<Head>,
    reported: Option<Head>,
) -> HistoryAudit {
    audit_peer_history_at(
        store,
        peer,
        held,
        None,
        reported,
        now_utc_secs(),
        HISTORY_RETENTION_SECS,
    )
}

/// Whether a peer's `reported` head of its own history contradicts what this
/// device holds: the sequence number of the entry it contradicts, if so.
/// The one place a reported head is judged (guarded by
/// `a_reported_head_is_judged_in_one_place`).
///
/// A report is a snapshot of the sender's chain when it built the message,
/// and a message can wait behind others (gossip rides a paced lane) while
/// the entries the sender appended since reach this device another way. A
/// device once took a peer's newest entry relayed by a third device, advanced
/// its held head past it on the peer's next message, and then read a
/// fingerprint the peer built before that entry as "truncated". So a report
/// shorter than the held head is a lagging view, never evidence:
/// only a hash is. A head no honest device ever reported is one with another
/// hash at the held head's length, or at the sequence number of an entry
/// stored here (`stored_hash_at`, on the contiguous prefix). A device whose
/// chain was truly cut back is caught when it appends again (the new entry
/// forks the one held here), and the entries cut from it stay here, shown.
pub fn reported_head_contradicts(
    held: Option<Head>,
    reported: Head,
    stored_hash_at: impl Fn(u64) -> Option<Hash>,
) -> Option<u64> {
    if reported.len == 0 {
        return None;
    }
    let seq = reported.len - 1;
    let held_at = held.filter(|h| h.len == reported.len).map(|h| h.hash);
    let contradicted = held_at.into_iter().chain(stored_hash_at(seq)).any(|hash| hash != reported.hash);
    contradicted.then_some(seq)
}

/// Check `peer`'s stored history chain and optional gossiped `reported` head
/// against our previously `held` head at `now` with `retention_secs`.
/// `Incomplete` (a gap above the held head) is `Unchanged`: no alert and no
/// held-head advance.
/// Accepts a missing prefix below `held` only when THIS device locally recorded
/// that held head at least `retention_secs` ago (`held_recorded_at + retention_secs <= now`).
pub fn audit_peer_history_at(
    store: &Store,
    peer: &DeviceKey,
    held: Option<Head>,
    held_recorded_at: Option<u64>,
    reported: Option<Head>,
    now: u64,
    retention_secs: u64,
) -> HistoryAudit {
    let links = store.history(peer);
    // A duplicate sequence number is a fork: positive evidence wherever it
    // sits, including behind a gap above the held head. `history_view` reports
    // the same sequence number.
    if let Some(seq) = chain::fork(&links) {
        return HistoryAudit::Tampered { seq, kind: "rewritten" };
    }
    // The contiguous prefix is all this device can judge. A restart re-gossips
    // a history, so entries above a gap may be honest but early: they are not
    // evidence of a rewrite.
    let prefix = chain::prefix_head(&links);
    let mut incomplete = false;
    if links.is_empty() {
        if let Some(h) = held {
            if h.len > 0 {
                return HistoryAudit::Tampered {
                    seq: h.len.saturating_sub(1),
                    kind: "truncated",
                };
            }
        }
    } else if links[0].seq == 0 {
        if let Some(h) = held {
            match chain::check(&h, &links) {
                ChainCheck::Extends => {}
                ChainCheck::Incomplete => incomplete = true,
                ChainCheck::Truncated => {
                    return HistoryAudit::Tampered {
                        seq: h.len.saturating_sub(1),
                        kind: "truncated",
                    };
                }
                ChainCheck::Rewritten { seq } => {
                    return HistoryAudit::Tampered { seq, kind: "rewritten" };
                }
            }
        } else {
            let empty = Head { len: 0, hash: CHAIN_ZERO };
            match chain::check(&empty, &links) {
                ChainCheck::Rewritten { seq } => {
                    return HistoryAudit::Tampered { seq, kind: "rewritten" };
                }
                ChainCheck::Incomplete => incomplete = true,
                ChainCheck::Extends | ChainCheck::Truncated => {}
            }
        }
    } else {
        // A compacted prefix (the oldest entries were pruned): judge from the
        // lowest stored entry with the same contiguous-prefix rule.
        let tip = prefix.expect("links is not empty");
        for i in 1..links.len() {
            if links[i].seq != links[i - 1].seq + 1 || links[i].prev != links[i - 1].hash {
                // A forward gap is an alert only at or below the held head;
                // above it the entry may simply have arrived early.
                let above_held = held.is_none_or(|h| h.len == 0 || h.len - 1 <= links[i - 1].seq);
                if !above_held {
                    return HistoryAudit::Tampered { seq: links[i].seq, kind: "rewritten" };
                }
                incomplete = true;
                break;
            }
        }
        if let Some(h) = held {
            if h.len > 0 {
                if h.len - 1 < links[0].seq {
                    let aged_out_locally = held_recorded_at
                        .is_some_and(|recorded_at| recorded_at.saturating_add(retention_secs) <= now);
                    if !aged_out_locally {
                        return HistoryAudit::Tampered {
                            seq: h.len - 1,
                            kind: "truncated",
                        };
                    }
                } else if h.len > tip.len {
                    // the verified prefix ends below the held head
                    return HistoryAudit::Tampered {
                        seq: h.len.saturating_sub(1),
                        kind: "truncated",
                    };
                } else {
                    let idx = (h.len - 1 - links[0].seq) as usize;
                    if let Some(l) = links.get(idx) {
                        if l.hash != h.hash {
                            return HistoryAudit::Tampered { seq: h.len - 1, kind: "rewritten" };
                        }
                    }
                }
            }
        }
    }

    let find_by_seq = |seq_idx: u64| -> Option<&chain::Link> {
        let first_seq = links.first()?.seq;
        let tip = prefix?;
        // Only the contiguous prefix can be judged: an index past a gap would
        // name some other entry.
        if seq_idx < first_seq || seq_idx >= tip.len {
            return None;
        }
        links.get((seq_idx - first_seq) as usize)
    };

    // The reported head is judged before an incomplete view returns: it does
    // not depend on the stored chain, and a peer reporting a different head
    // must still alert when our chain has a gap above the held head.
    if let Some(r) = reported {
        if let Some(seq) = reported_head_contradicts(held, r, |seq| find_by_seq(seq).map(|l| l.hash)) {
            return HistoryAudit::Tampered { seq, kind: "rewritten" };
        }
    }

    // A gap above the held head: no alert and no held-head advance; the next
    // complete exchange decides.
    if incomplete {
        return HistoryAudit::Unchanged;
    }

    // The new head is the contiguous prefix's tip, never an entry beyond a gap.
    match prefix {
        Some(new_head) if new_head.len > held.map_or(0, |h| h.len) => {
            HistoryAudit::Advanced(new_head)
        }
        _ => HistoryAudit::Unchanged,
    }
}

// ---- Section C: Pure Anti-Entropy Gossip Codec & Planner -------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipPeerScope {
    /// Enrolled with owner proof (not cut): sees mesh + history, advances `last_heard`.
    OwnerEnrolled,
    /// Key-joined member: sees mesh objects needed for access, never history.
    KeyJoined(DeviceKey),
    /// Paired outsider or unknown peer: sees only objects directly concerning it.
    Outsider(DeviceKey),
}

fn grant_involves_peer(g: &Grant, peer: &DeviceKey) -> bool {
    matches!(&g.from, Grantee::Device(d) if d == peer)
        || matches!(&g.target, Target::Device(d) | Target::Service(d, _) if d == peer)
}

/// A key-joined device sees the mesh objects it needs, but never history, and
/// of the key records the ones it redeemed plus every auth key of a group it
/// is in: members of one group see each other whichever key admitted them
/// (the owner's rule), and a record's public key is what finds the members
/// answering for that key. A redemption is shown only with its key's record
/// ([`insert_needs`], applied to every scope by [`visible_set_at`]), so the
/// members of another group, and the owner's own keys, stay hidden.
fn object_visible_to_key_joined(store: &Store, s: &Signed, peer: &DeviceKey, related: &BTreeSet<DeviceKey>) -> bool {
    match &s.object {
        // A key signed with the group it makes is shown as the key is.
        Object::Batch { items } => items.iter().all(|i| key_record_visible(store, &i.object, peer, related)),
        o => key_record_visible(store, o, peer, related),
    }
}

/// [`object_visible_to_key_joined`] for one object, alone or a batch item.
/// A key member sees its own key, the keys of its groups, and each member
/// a live owner-authorised grant relates it to (`related`, the engine's one
/// answer [`Engine::grant_relates`], read by [`grant_related`]): the owner's
/// grant between two devices is the owner's word that they deal with each
/// other, whatever group admitted each (pairwise unconstrained; grants
/// decide). Of a key's redemptions it sees those same members only, so a
/// grant with one member of another group never shows the rest of it.
fn key_record_visible(store: &Store, o: &Object, peer: &DeviceKey, related: &BTreeSet<DeviceKey>) -> bool {
    match o {
        Object::History { .. } | Object::OwnerAsk { .. } => false,
        Object::AuthKey { key_id, groups, .. } => {
            key_of_peer(store, key_id, groups, peer) || redeemers(store, key_id).iter().any(|d| related.contains(d))
        }
        Object::OwnedKey { key_id, .. } => redeemed_by(store, key_id, peer),
        Object::Redeem { key_id, device, .. } => {
            key_of_peer(store, key_id, &auth_key_groups(store, key_id), peer) || related.contains(device)
        }
        _ => true,
    }
}

/// Is the key `key_id` (with its `groups`) one `peer` sees whole: one it
/// redeemed, or one of a group it is in. Pure.
fn key_of_peer(store: &Store, key_id: &KeyId, groups: &[tunlion_objects::GroupId], peer: &DeviceKey) -> bool {
    redeemed_by(store, key_id, peer) || groups.iter().any(|g| key_joined_groups(store, peer).contains(g))
}

/// The groups the auth key `key_id` makes, as its record names them. Pure.
fn auth_key_groups(store: &Store, key_id: &KeyId) -> Vec<tunlion_objects::GroupId> {
    store
        .items_of_kind(Kind::AuthKey)
        .filter_map(|(_, o)| match o {
            Object::AuthKey { key_id: k, groups, .. } if k == key_id => Some(groups.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// The devices that redeemed the key `key_id`. Pure.
fn redeemers(store: &Store, key_id: &KeyId) -> Vec<DeviceKey> {
    store
        .about(&Ref::AuthKey(*key_id))
        .filter_map(|(_, r)| match &r.object {
            Object::Redeem { device, .. } => Some(*device),
            _ => None,
        })
        .collect()
}

/// The devices holding a redemption that a live owner-authorised grant
/// relates `peer` to, by the engine's one answer ([`Engine::grant_relates`]:
/// grants and accepted answers, revokes, ends, `CredRm` and ranks counted),
/// judged as gossip judges the store ([`gossip_bridge`]) at `now`. Asked
/// once per shown set. Pure.
fn grant_related(store: &Store, peer: &DeviceKey, now: u64) -> BTreeSet<DeviceKey> {
    let (b, eval_now) = gossip_bridge(store, now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, eval_now.min(i64::MAX as u64) as i64);
    let me = device_id(peer);
    store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::Redeem { device, .. } => Some(*device),
            _ => None,
        })
        .filter(|d| engine.grant_relates(&me, &device_id(d)))
        .collect()
}

/// Whether `peer` redeemed the key `key_id`. Pure.
fn redeemed_by(store: &Store, key_id: &KeyId, peer: &DeviceKey) -> bool {
    store.about(&Ref::AuthKey(*key_id)).any(|(_, r)| matches!(&r.object, Object::Redeem { device, .. } if device == peer))
}

/// The groups of the auth keys `peer` redeemed. Pure.
fn key_joined_groups(store: &Store, peer: &DeviceKey) -> BTreeSet<tunlion_objects::GroupId> {
    store
        .items_of_kind(Kind::AuthKey)
        .filter_map(|(_, o)| match o {
            Object::AuthKey { key_id, groups, .. } if redeemed_by(store, key_id, peer) => Some(groups.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn object_visible_to_outsider(store: &Store, s: &Signed, peer: &DeviceKey) -> bool {
    let signer_is_peer = s.signer.device_key().as_ref() == Some(peer);
    match &s.object {
        Object::Pair { subject, .. } => subject == peer || signer_is_peer,
        Object::Grant(g) | Object::Request { grant: g, .. } => grant_involves_peer(g, peer),
        // The asker sees its request's answer: an accept that names it, and
        // a decline or a withdraw, which name the request instead of a grant.
        Object::Answer { request, scope } => match scope {
            Some(g) => grant_involves_peer(g, peer),
            None => store.get(request).is_some_and(|rs| match &rs.object {
                Object::Request { grant, .. } => grant_involves_peer(grant, peer),
                _ => false,
            }),
        },
        Object::Revoke { grant } => store.get(grant).is_some_and(|gs| match &gs.object {
            Object::Grant(g) | Object::Answer { scope: Some(g), .. } => grant_involves_peer(g, peer),
            _ => false,
        }),
        Object::Freeze { device } | Object::Remove { device } => device == peer,
        _ => false,
    }
}

fn history_within_retention(store: &Store, now: u64) -> BTreeSet<Hash> {
    let mut per_device: BTreeMap<DeviceKey, Vec<(u64, u64, Hash)>> = BTreeMap::new();
    for (h, s) in store.iter() {
        if let Object::History { seq, at, .. } = &s.object {
            if now > 0 && now.saturating_sub(*at) > HISTORY_RETENTION_SECS {
                continue;
            }
            if let Some(dk) = s.signer.device_key() {
                per_device.entry(dk).or_default().push((*seq, *at, *h));
            }
        }
    }
    let mut keep = BTreeSet::new();
    for (_dk, mut list) in per_device {
        list.sort_by_key(|(seq, _, h)| (*seq, *h));
        let start = list.len().saturating_sub(MAX_OWN_HISTORY_ENTRIES);
        for (_, _, h) in &list[start..] {
            keep.insert(*h);
        }
    }
    keep
}

/// The engine gossip judges a store with: the store alone (no local state,
/// no local device) at the store's own clock. What a device accepts from a
/// peer and what it shows one are both judged by it.
fn gossip_bridge(store: &Store, now: u64) -> (BridgeOutput, u64) {
    let empty_local = LocalState::default();
    let eval_now = effective_now(now, store, None, &empty_local);
    (bridge_store(store, None, &empty_local, BTreeMap::new(), BTreeMap::new(), Vec::new(), eval_now), eval_now)
}

/// The credentials a store holds that the engine counts live: the signers
/// whose objects a device takes from anyone.
fn live_creds(store: &Store, engine: &Engine) -> BTreeSet<PublicKey> {
    store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred }
                if engine.cred_ok(&AccessSigner::Credential(cred_id(&cred.key))) =>
            {
                Some(cred.key.clone())
            }
            _ => None,
        })
        .collect()
}

/// The scope a device gives `peer`, as its engine judges it.
fn scope_by_engine(engine: &Engine, peer: &DeviceKey) -> GossipPeerScope {
    let pid = device_id(peer);
    if engine.owner_enrolled(&pid) {
        GossipPeerScope::OwnerEnrolled
    } else if engine.key_until(&pid).is_some() && engine.in_mesh(&pid) {
        GossipPeerScope::KeyJoined(*peer)
    } else {
        GossipPeerScope::Outsider(*peer)
    }
}

/// Whether a device takes `s` by gossip from a peer it scopes as `scope`,
/// judged on what it holds: `engine` over its store, `held_creds` the
/// credentials it holds live. The one rule for both ends of an exchange: the
/// receiver's filter asks it of what arrives, and [`visible_set_at`] asks it,
/// as the receiver will, of what it shows. An object shown and refused keeps
/// the two fingerprints apart forever, and an `access-sync` waiting on that
/// peer never returns (a key member's own history, a paired device's
/// request, an object signed by a member the receiver cannot see).
fn gossip_takes(
    engine: &Engine,
    held_creds: &BTreeSet<PublicKey>,
    s: &Signed,
    scope: GossipPeerScope,
    now: u64,
    eval_now: u64,
) -> bool {
    if matches!(&s.object, Object::History { at, .. } if now > 0 && now.saturating_sub(*at) > HISTORY_RETENTION_SECS) {
        return false;
    }
    // A departure dated ahead of this device's clock is refused: a member
    // states what it has not heard, never what it will not hear.
    if matches!(&s.object, Object::Left { at, .. } if eval_now > 0 && *at > eval_now.saturating_add(LEFT_FUTURE_SKEW_SECS)) {
        return false;
    }
    let signer_is_cred = held_creds.contains(&s.signer);
    let signer_did = s.signer.device_key().map(|dk| (dk, device_id(&dk)));
    let signer_owner_enrolled = signer_did.as_ref().is_some_and(|(_, id)| engine.owner_enrolled(id));
    let signer_member =
        signer_owner_enrolled || signer_did.as_ref().is_some_and(|(_, id)| engine.device_ok(id) && engine.in_mesh(id));
    match scope {
        GossipPeerScope::OwnerEnrolled | GossipPeerScope::KeyJoined(_) => match &s.object {
            // History is the mesh's to hold only from an owner-enrolled
            // signer: a key member's or an outsider's own record stays on it.
            Object::History { .. } => signer_owner_enrolled,
            // Owner asks never come by gossip.
            Object::OwnerAsk { .. } => false,
            Object::Left { .. } => signer_member || signer_is_cred,
            Object::Request { .. } => {
                signer_member
                    || match scope {
                        GossipPeerScope::KeyJoined(peer) => signer_did.as_ref().is_some_and(|(dk, _)| *dk == peer),
                        _ => false,
                    }
            }
            Object::Pair { .. } | Object::Publish { .. } | Object::Grant(_) | Object::Revoke { .. } | Object::Answer { .. } => {
                signer_member
                    || signer_is_cred
                    || matches!(
                        scope,
                        GossipPeerScope::KeyJoined(peer)
                            if signer_did.as_ref().is_some_and(|(dk, _)| *dk == peer)
                    )
            }
            _ => true, // Owner-signed & Redeem kinds are verified by Store::insert_many
        },
        GossipPeerScope::Outsider(peer) => {
            let from_peer = signer_did.as_ref().is_some_and(|(dk, _)| *dk == peer);
            match &s.object {
                Object::Pair { .. }
                | Object::Publish { .. }
                | Object::Grant(_)
                | Object::Revoke { .. }
                | Object::Request { .. }
                | Object::Answer { .. } => from_peer || signer_owner_enrolled || signer_is_cred,
                Object::Freeze { .. } | Object::Remove { .. } => signer_is_cred,
                _ => false,
            }
        }
    }
}

fn object_visible_to_scope(
    store: &Store,
    h: &Hash,
    s: &Signed,
    scope: GossipPeerScope,
    retained_history: Option<&BTreeSet<Hash>>,
    related: &BTreeSet<DeviceKey>,
) -> bool {
    match scope {
        GossipPeerScope::OwnerEnrolled => match s.object.kind() {
            Kind::History => retained_history.is_none_or(|set| set.contains(h)),
            // Owner asks travel only between the asker and the phones that
            // receive them, over links, never by gossip.
            Kind::OwnerAsk => false,
            _ => true,
        },
        GossipPeerScope::KeyJoined(ref peer) => object_visible_to_key_joined(store, s, peer, related),
        GossipPeerScope::Outsider(ref peer) => object_visible_to_outsider(store, s, peer),
    }
}

/// Classify a peer's gossip scope from the store via the access engine.
pub fn classify_peer_scope(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> GossipPeerScope {
    let now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(
        store,
        local_device,
        local_state,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now,
    );
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
    scope_by_engine(&engine, peer)
}

/// The held objects one object's insert check needs first ([`Store::insert`]:
/// `check_signer`), each a set of alternatives of which one is enough: an
/// owner-signed kind needs the credential object (genesis or `cred_add`)
/// that names its signer; a redemption needs its key's record (an auth key
/// or an owned key), which its proof is checked against. Nothing else is
/// checked against another object. `creds` and `records` index the store.
fn insert_needs(
    s: &Signed,
    creds: &BTreeMap<&PublicKey, Vec<Hash>>,
    records: &BTreeMap<KeyId, Vec<Hash>>,
) -> Vec<Vec<Hash>> {
    let mut needs = Vec::new();
    match s.object.kind().signed_by() {
        SignedBy::Owner => needs.push(creds.get(&s.signer).cloned().unwrap_or_default()),
        SignedBy::Itself | SignedBy::Device | SignedBy::Either => {}
    }
    if let Object::Redeem { key_id, .. } = &s.object {
        needs.push(records.get(key_id).cloned().unwrap_or_default());
    }
    needs
}

/// What a peer in `scope` is shown at `now` (`0` skips the retention cut):
/// what the scope lets it see ([`object_visible_to_scope`]), and of that only
/// what it can hold. An object is shown only with everything its insert check
/// needs ([`insert_needs`]): a peer shown an object it must refuse can never
/// reach our fingerprint, so anti-entropy goes round for ever and a change it
/// applied is never confirmed by its fingerprint equalling ours.
pub fn visible_set_at(store: &Store, sender: Option<&DeviceKey>, scope: GossipPeerScope, now: u64) -> BTreeSet<Hash> {
    let retained = (scope == GossipPeerScope::OwnerEnrolled).then(|| history_within_retention(store, now));
    let mut creds: BTreeMap<&PublicKey, Vec<Hash>> = BTreeMap::new();
    let mut records: BTreeMap<KeyId, Vec<Hash>> = BTreeMap::new();
    for (h, s) in store.iter() {
        match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } => creds.entry(&cred.key).or_default().push(*h),
            Object::AuthKey { key_id, .. } | Object::OwnedKey { key_id, .. } => records.entry(*key_id).or_default().push(*h),
            // A key signed with the group it makes: the batch is its record.
            Object::Batch { items } => {
                for it in items {
                    if let Object::AuthKey { key_id, .. } | Object::OwnedKey { key_id, .. } = &it.object {
                        records.entry(*key_id).or_default().push(*h);
                    }
                }
            }
            _ => {}
        }
    }
    let related = match scope {
        GossipPeerScope::KeyJoined(ref peer) => grant_related(store, peer, now),
        _ => BTreeSet::new(),
    };
    let mut shown: BTreeSet<Hash> = store
        .iter()
        .filter(|(h, s)| object_visible_to_scope(store, h, s, scope, retained.as_ref(), &related))
        .map(|(h, _)| *h)
        .collect();
    loop {
        // To a fixed point: a credential hidden for want of its own signer's
        // credential takes what it signed with it.
        loop {
            let unheld: Vec<Hash> = shown
                .iter()
                .filter(|h| {
                    store.get(h).is_some_and(|s| {
                        insert_needs(s, &creds, &records).iter().any(|alts| !alts.iter().any(|a| shown.contains(a)))
                    })
                })
                .copied()
                .collect();
            if unheld.is_empty() {
                break;
            }
            for h in unheld {
                shown.remove(&h);
            }
        }
        // Then what the peer takes, judged as the peer will judge it: on what
        // it is shown (its store once the exchange converges), scoping this
        // device as its engine does there (an unnamed sender is an owner
        // device: the bundles a joiner starts from).
        let peer = store.subset(|h| shown.contains(h));
        let (b, eval_now) = gossip_bridge(&peer, now);
        let engine = Engine::new(&b.objects, &b.local, &b.world, eval_now.min(i64::MAX as u64) as i64);
        let held = live_creds(&peer, &engine);
        let back = sender.map_or(GossipPeerScope::OwnerEnrolled, |me| scope_by_engine(&engine, me));
        let refused: Vec<Hash> = shown
            .iter()
            .filter(|h| peer.get(h).is_some_and(|s| !gossip_takes(&engine, &held, s, back, now, eval_now)))
            .copied()
            .collect();
        if refused.is_empty() {
            return shown;
        }
        for h in refused {
            shown.remove(&h);
        }
    }
}

/// Sorted distinct hashes shown to `scope` at `now` ([`visible_set_at`]).
pub fn visible_hashes_at(store: &Store, sender: Option<&DeviceKey>, scope: GossipPeerScope, now: u64) -> Vec<Hash> {
    visible_set_at(store, sender, scope, now).into_iter().collect()
}

/// Sorted distinct hashes visible to `scope`.
pub fn visible_hashes(store: &Store, scope: GossipPeerScope) -> Vec<Hash> {
    visible_hashes_at(store, None, scope, 0)
}

pub fn bucket_hashes(sorted: &[Hash], bucket: usize) -> Vec<Hash> {
    sorted
        .iter()
        .copied()
        .filter(|h| ((h[0] >> 4) as usize) == bucket)
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipMsg {
    Fingerprint {
        root: Hash,
        fp: Hash,
        count: u64,
        history_head: Option<Head>,
        /// The sender waits for the receiver's own fingerprint (a membership
        /// change it is confirming): answered even when the two already
        /// match, which anti-entropy otherwise leaves silent. Never answered
        /// with the flag set, so it cannot ping-pong.
        want_fp: bool,
    },
    Buckets {
        root: Hash,
        buckets: [Hash; gossip::BUCKETS],
        history_head: Option<Head>,
    },
    /// This side's hashes in every listed bucket (sorted, distinct): all the
    /// buckets that differ go in one message, so a reconciliation costs the
    /// same few messages however many buckets differ. A bucket with more
    /// hashes than a message holds is sent alone, in chunks.
    Hashes {
        root: Hash,
        buckets: Vec<u8>,
        hashes: Vec<Hash>,
    },
    Want {
        root: Hash,
        hashes: Vec<Hash>,
    },
    Objects {
        root: Hash,
        objects: Vec<Vec<u8>>,
    },
    /// What this side holds that it did not when the two sides last agreed
    /// (their fingerprints equal): sent in place of the bucket exchange
    /// while every hash agreed on is still held, so a change costs a list
    /// of what changed, not the buckets it fell in. The receiver wants what
    /// it lacks, or answers with its fingerprint; fingerprints that still
    /// differ after a delta go to the full exchange.
    Delta {
        root: Hash,
        hashes: Vec<Hash>,
    },
}

impl GossipMsg {
    pub fn root(&self) -> Hash {
        match self {
            GossipMsg::Fingerprint { root, .. }
            | GossipMsg::Buckets { root, .. }
            | GossipMsg::Hashes { root, .. }
            | GossipMsg::Want { root, .. }
            | GossipMsg::Objects { root, .. }
            | GossipMsg::Delta { root, .. } => *root,
        }
    }

    /// Whether this message carries a departure record: the object a judge
    /// must weigh against what it has heard, not against what it last
    /// persisted.
    pub fn carries_left(&self) -> bool {
        let GossipMsg::Objects { objects, .. } = self else {
            return false;
        };
        objects
            .iter()
            .any(|raw| Signed::decode(raw).is_ok_and(|s| matches!(s.object, Object::Left { .. })))
    }

    pub fn to_json(&self) -> Value {
        let head_json = |head: Option<Head>| -> Value {
            match head {
                Some(h) => json!({ "len": h.len, "hash": hash_id(&h.hash) }),
                None => Value::Null,
            }
        };
        match self {
            GossipMsg::Fingerprint { root, fp, count, history_head, want_fp } => {
                let mut v = json!({
                    "type": GOSSIP_FP_TYPE,
                    "root": hash_id(root),
                    "fp": hash_id(fp),
                    "count": count,
                    "history_head": head_json(*history_head),
                });
                if *want_fp {
                    v["want_fp"] = json!(true);
                }
                v
            }
            GossipMsg::Buckets { root, buckets, history_head } => json!({
                "type": GOSSIP_BUCKETS_TYPE,
                "root": hash_id(root),
                "buckets": buckets.iter().map(hash_id).collect::<Vec<_>>(),
                "history_head": head_json(*history_head),
            }),
            GossipMsg::Hashes { root, buckets, hashes } => json!({
                "type": GOSSIP_HASHES_TYPE,
                "root": hash_id(root),
                // The first bucket alone is what a reader of one bucket per
                // message takes; it settles the rest on later rounds.
                "bucket": buckets.first().copied().unwrap_or(0),
                "buckets": buckets,
                "hashes": hashes.iter().map(hash_id).collect::<Vec<_>>(),
            }),
            GossipMsg::Want { root, hashes } => json!({
                "type": GOSSIP_WANT_TYPE,
                "root": hash_id(root),
                "hashes": hashes.iter().map(hash_id).collect::<Vec<_>>(),
            }),
            GossipMsg::Delta { root, hashes } => json!({
                "type": GOSSIP_DELTA_TYPE,
                "root": hash_id(root),
                "hashes": hashes.iter().map(hash_id).collect::<Vec<_>>(),
            }),
            GossipMsg::Objects { root, objects } => json!({
                "type": objects_msg_type(objects),
                "root": hash_id(root),
                "objects": objects.iter().map(|b| B64.encode(b)).collect::<Vec<_>>(),
            }),
        }
    }

    pub fn from_json(v: &Value) -> Option<GossipMsg> {
        let root = parse_hash_id(v.get("root")?.as_str()?)?;
        let parse_head = |val: Option<&Value>| -> Option<Option<Head>> {
            match val {
                None | Some(Value::Null) => Some(None),
                Some(obj) => {
                    let len = obj.get("len")?.as_u64()?;
                    let hash = parse_hash_id(obj.get("hash")?.as_str()?)?;
                    Some(Some(Head { len, hash }))
                }
            }
        };
        let parse_hashes = |arr: &Value| -> Option<Vec<Hash>> {
            let items = arr.as_array()?;
            if items.len() > MAX_GOSSIP_HASHES_PER_MSG {
                return None;
            }
            items
                .iter()
                .map(|x| x.as_str().and_then(parse_hash_id))
                .collect()
        };

        match v.get("type")?.as_str()? {
            GOSSIP_FP_TYPE => {
                let fp = parse_hash_id(v.get("fp")?.as_str()?)?;
                let count = v.get("count")?.as_u64()?;
                let history_head = parse_head(v.get("history_head"))?;
                let want_fp = v.get("want_fp").and_then(Value::as_bool).unwrap_or(false);
                Some(GossipMsg::Fingerprint { root, fp, count, history_head, want_fp })
            }
            GOSSIP_BUCKETS_TYPE => {
                let arr = v.get("buckets")?.as_array()?;
                if arr.len() != gossip::BUCKETS {
                    return None;
                }
                let mut buckets = [[0u8; 32]; gossip::BUCKETS];
                for (i, item) in arr.iter().enumerate() {
                    buckets[i] = parse_hash_id(item.as_str()?)?;
                }
                let history_head = parse_head(v.get("history_head"))?;
                Some(GossipMsg::Buckets { root, buckets, history_head })
            }
            GOSSIP_HASHES_TYPE => {
                let listed: Vec<u64> = match v.get("buckets") {
                    Some(arr) => arr.as_array()?.iter().map(Value::as_u64).collect::<Option<_>>()?,
                    None => vec![v.get("bucket")?.as_u64()?],
                };
                if listed.is_empty() || listed.len() > gossip::BUCKETS || listed.iter().any(|b| *b >= gossip::BUCKETS as u64) {
                    return None;
                }
                let mut buckets: Vec<u8> = listed.into_iter().map(|b| b as u8).collect();
                buckets.sort_unstable();
                buckets.dedup();
                let hashes = parse_hashes(v.get("hashes")?)?;
                Some(GossipMsg::Hashes { root, buckets, hashes })
            }
            GOSSIP_WANT_TYPE => {
                let hashes = parse_hashes(v.get("hashes")?)?;
                Some(GossipMsg::Want { root, hashes })
            }
            GOSSIP_DELTA_TYPE => {
                let hashes = parse_hashes(v.get("hashes")?)?;
                Some(GossipMsg::Delta { root, hashes })
            }
            GOSSIP_OBJS_TYPE | GOSSIP_DECIDING_TYPE => {
                let arr = v.get("objects")?.as_array()?;
                if arr.len() > MAX_GOSSIP_OBJECTS_PER_MSG {
                    return None;
                }
                let mut objects = Vec::with_capacity(arr.len());
                for item in arr {
                    let raw = B64.decode(item.as_str()?).ok()?;
                    if raw.len() > MAX_OBJECT {
                        return None;
                    }
                    objects.push(raw);
                }
                Some(GossipMsg::Objects { root, objects })
            }
            _ => None,
        }
    }
}

fn own_head_for_scope(
    store: &Store,
    self_key: Option<&DeviceKey>,
    scope: GossipPeerScope,
) -> Option<Head> {
    if scope != GossipPeerScope::OwnerEnrolled {
        return None;
    }
    let dk = self_key?;
    // A peer stores the head it hears and judges this device's chain against
    // it: the head leaves only once every entry under it is durable, or a
    // power loss would shorten the chain under a head a peer holds and read
    // as a rewrite.
    flush_batched_appends();
    history_head(store, dk)
}

pub fn make_fingerprint_msg(
    store: &Store,
    self_key: Option<&DeviceKey>,
    scope: GossipPeerScope,
    now: u64,
) -> GossipMsg {
    let hashes = visible_hashes_at(store, self_key, scope, now);
    GossipMsg::Fingerprint {
        root: *store.root(),
        fp: gossip::fingerprint(&hashes),
        count: hashes.len() as u64,
        history_head: own_head_for_scope(store, self_key, scope),
        want_fp: false,
    }
}

/// The same fingerprint, asking the receiver for its own in return.
pub fn make_fingerprint_asking_msg(
    store: &Store,
    self_key: Option<&DeviceKey>,
    scope: GossipPeerScope,
    now: u64,
) -> GossipMsg {
    match make_fingerprint_msg(store, self_key, scope, now) {
        GossipMsg::Fingerprint { root, fp, count, history_head, .. } => {
            GossipMsg::Fingerprint { root, fp, count, history_head, want_fp: true }
        }
        other => other,
    }
}

/// What a peer's gossip message proves it HOLDS, read by whoever waits for a
/// membership change to reach it (link_sync's confirmation): its fingerprint
/// equals ours (it holds everything we do), or the hash list it sent for one
/// bucket (which names what it holds there).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerCovers {
    pub converged: bool,
    pub bucket_hashes: Vec<Hash>,
}

impl PeerCovers {
    /// Does the peer hold `hash`?
    pub fn holds(&self, hash: &Hash) -> bool {
        self.converged || self.bucket_hashes.contains(hash)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipStep {
    pub peer_covers: PeerCovers,
    pub outgoing: Vec<GossipMsg>,
    pub inserted: Vec<Hash>,
    pub refused: Vec<(usize, Refusal)>,
    pub peer_reported_head: Option<Head>,
    pub exchange_valid: bool,
}

fn chunk_objects(root: Hash, mut raws: Vec<Vec<u8>>, out: &mut Vec<GossipMsg>) {
    // An object leaves this device only once it is on its disk: a batched
    // audit record is made durable before it is gossiped.
    if !raws.is_empty() {
        flush_batched_appends();
    }
    // Place safety objects first so rate-limited priority inspection only needs
    // to inspect index 0.
    raws.sort_by_key(|raw| {
        let is_safety = Signed::decode(raw).is_ok_and(|s| is_safety_object(&s.object));
        !is_safety
    });
    // Objects that change a decision go in messages of their own, ahead of
    // the audit records (`objects_msg_type`): those ride the control lane
    // uncapped, these the paced background lane.
    let (deciding, audit): (Vec<Vec<u8>>, Vec<Vec<u8>>) =
        raws.into_iter().partition(|raw| objects_msg_type(std::slice::from_ref(raw)) == GOSSIP_DECIDING_TYPE);
    for part in [deciding, audit] {
        for chunk in gossip_object_chunks(&part) {
            out.push(GossipMsg::Objects { root, objects: chunk.to_vec() });
        }
    }
}

/// The `Hashes` answer to the differing buckets: whole buckets packed into
/// as few messages as hold them (one, unless the store is large), an empty
/// bucket listed with no hashes so the peer sends what it holds there. A
/// bucket larger than a message goes alone, in chunks.
fn plan_hashes(root: Hash, visible: &[Hash], differing: &[usize], out: &mut Vec<GossipMsg>) {
    let (mut buckets, mut hashes): (Vec<u8>, Vec<Hash>) = (Vec::new(), Vec::new());
    for &b in differing {
        let bh = bucket_hashes(visible, b);
        if bh.len() > MAX_GOSSIP_HASHES_PER_MSG {
            for chunk in bh.chunks(MAX_GOSSIP_HASHES_PER_MSG) {
                out.push(GossipMsg::Hashes { root, buckets: vec![b as u8], hashes: chunk.to_vec() });
            }
            continue;
        }
        if hashes.len() + bh.len() > MAX_GOSSIP_HASHES_PER_MSG {
            out.push(GossipMsg::Hashes { root, buckets: std::mem::take(&mut buckets), hashes: std::mem::take(&mut hashes) });
        }
        buckets.push(b as u8);
        hashes.extend(bh);
    }
    if !buckets.is_empty() {
        out.push(GossipMsg::Hashes { root, buckets, hashes });
    }
}

fn chunk_hashes_want(root: Hash, hashes: Vec<Hash>, out: &mut Vec<GossipMsg>) {
    for chunk in hashes.chunks(MAX_GOSSIP_HASHES_PER_MSG) {
        out.push(GossipMsg::Want { root, hashes: chunk.to_vec() });
    }
}

/// Process one incoming gossip message against `store` and produce replies.
pub fn handle_gossip_msg(
    store: &mut Store,
    self_key: Option<&DeviceKey>,
    scope: GossipPeerScope,
    msg: GossipMsg,
    verifier: &dyn Verifier,
    now: u64,
) -> GossipStep {
    let root = *store.root();
    if msg.root() != root {
        return GossipStep::default();
    }

    let mut step = GossipStep { exchange_valid: true, ..GossipStep::default() };

    match msg {
        GossipMsg::Fingerprint { fp, history_head, want_fp, .. } => {
            if scope == GossipPeerScope::OwnerEnrolled {
                step.peer_reported_head = history_head;
            }
            let visible = visible_hashes_at(store, self_key, scope, now);
            let mine = gossip::fingerprint(&visible);
            step.peer_covers.converged = mine == fp;
            if want_fp {
                step.outgoing.push(make_fingerprint_msg(store, self_key, scope, now));
            }
            if mine != fp {
                step.outgoing.push(GossipMsg::Buckets {
                    root,
                    buckets: gossip::buckets(&visible),
                    history_head: own_head_for_scope(store, self_key, scope),
                });
            }
        }
        GossipMsg::Buckets { buckets: theirs, history_head, .. } => {
            if scope == GossipPeerScope::OwnerEnrolled {
                step.peer_reported_head = history_head;
            }
            let visible = visible_hashes_at(store, self_key, scope, now);
            let mine = gossip::buckets(&visible);
            plan_hashes(root, &visible, &gossip::differing(&mine, &theirs), &mut step.outgoing);
        }
        GossipMsg::Hashes { buckets, hashes, .. } => {
            let listed = |h: &Hash| buckets.contains(&(h[0] >> 4));
            let mut their_hashes: Vec<Hash> = hashes.into_iter().filter(listed).collect();
            their_hashes.sort();
            their_hashes.dedup();
            step.peer_covers.bucket_hashes = their_hashes.clone();

            let visible = visible_hashes_at(store, self_key, scope, now);
            let my_bucket: Vec<Hash> = visible.iter().copied().filter(listed).collect();
            let need = gossip::missing(&my_bucket, &their_hashes);
            if !need.is_empty() {
                chunk_hashes_want(root, need, &mut step.outgoing);
            }
            // Only what the peer is shown: `my_bucket` is drawn from it.
            let they_need = gossip::missing(&their_hashes, &my_bucket);
            if !they_need.is_empty() {
                let raws: Vec<Vec<u8>> = they_need.iter().filter_map(|h| store.get(h)).map(Signed::encode).collect();
                chunk_objects(root, raws, &mut step.outgoing);
            }
        }
        GossipMsg::Delta { mut hashes, .. } => {
            hashes.sort_unstable();
            hashes.dedup();
            let need: Vec<Hash> = hashes.into_iter().filter(|h| store.get(h).is_none()).collect();
            if need.is_empty() {
                step.outgoing.push(make_fingerprint_msg(store, self_key, scope, now));
            } else {
                chunk_hashes_want(root, need, &mut step.outgoing);
            }
        }
        GossipMsg::Want { hashes, .. } => {
            let shown = visible_set_at(store, self_key, scope, now);
            let raws: Vec<Vec<u8>> = hashes
                .iter()
                .filter(|h| shown.contains(*h))
                .filter_map(|h| store.get(h))
                .map(Signed::encode)
                .collect();
            chunk_objects(root, raws, &mut step.outgoing);
        }
        GossipMsg::Objects { objects, .. } => {
            let before: BTreeSet<Hash> = store.iter().map(|(h, _)| *h).collect();
            let p1 = filter_gossip_incoming_objects(store, scope, &objects, true, now, verifier);
            let mut refused = if p1.is_empty() {
                Vec::new()
            } else {
                let refs: Vec<&[u8]> = p1.iter().map(|b| b.as_slice()).collect();
                store.insert_many(&refs, verifier)
            };
            let p2 = filter_gossip_incoming_objects(store, scope, &objects, false, now, verifier);
            if !p2.is_empty() {
                let refs: Vec<&[u8]> = p2.iter().map(|b| b.as_slice()).collect();
                refused.extend(store.insert_many(&refs, verifier));
            }
            let inserted: Vec<Hash> = store
                .iter()
                .map(|(h, _)| *h)
                .filter(|h| !before.contains(h))
                .collect();
            // Objects applied here are answered with this store's
            // fingerprint: the sender reads "applied" from it (a waiting
            // `access-sync` confirms any change by it, an `expose`'s share as
            // much as an enrolment), and equal fingerprints end the exchange.
            // A pushed membership object is answered whether it was new here
            // or already held (it came through another device first).
            let pushed_membership = objects
                .iter()
                .any(|raw| Signed::decode(raw).is_ok_and(|s| is_membership_object(&s.object)));
            let answer = !matches!(scope, GossipPeerScope::Outsider(_)) && (pushed_membership || !inserted.is_empty());
            step.inserted = inserted;
            step.refused = refused;
            if answer {
                step.outgoing
                    .push(make_fingerprint_msg(store, self_key, scope, now));
            }
        }
    }

    step
}

/// How far ahead of this device's clock a mesh name's `at` may be. A name
/// dated further out would outrank every later one for good.
pub const MESH_NAME_SKEW: u64 = 600;

/// The mesh name the owner set last: the newest VALID owner-signed mesh-name
/// object, alone or in a batch (ties broken by the larger name, so every
/// device picks the same one). Valid means a usable mesh name
/// ([`crate::dns::mesh_name_problem`]) dated no later than `now` plus
/// [`MESH_NAME_SKEW`]: whatever was signed, nothing else reaches the system
/// resolver, the proxy's PAC or a host string. Only verified objects reach a
/// store.
pub fn current_mesh_name(store: &Store, now: u64) -> Option<String> {
    let single = store.of_kind(Kind::MeshName).map(|(_, s)| &s.object);
    let batched = store.of_kind(Kind::Batch).flat_map(|(_, s)| match &s.object {
        Object::Batch { items } => items.iter().map(|i| &i.object).collect::<Vec<_>>(),
        _ => Vec::new(),
    });
    single
        .chain(batched)
        .filter_map(|o| match o {
            Object::MeshName { name, at } => Some((*at, name.clone())),
            _ => None,
        })
        .filter(|(at, name)| {
            *at <= now.saturating_add(MESH_NAME_SKEW)
                && *name == crate::dns::canonical(name)
                && crate::dns::mesh_name_problem(name).is_none()
        })
        .max()
        .map(|(_, name)| name)
}

/// The mesh label (`dns::mesh_label`) from this device's verified store: its
/// root, the owner fingerprint of the mesh's genesis credential, which every
/// member's store is built on (the owner's at setup, a member's at its
/// join). It never changes for the life of the mesh. `None` until the store
/// holds the genesis (before setup or a join).
pub fn mesh_label_of(store: &Store) -> Option<String> {
    store.of_kind(Kind::Genesis).next()?;
    Some(crate::dns::mesh_label(store.root()))
}

/// This mesh's names for its devices (`<device>.<name>`), read from the access
/// store in `config_dir`: the mesh label, then the owner's optional local mesh
/// name when it differs. The last one is the name devices are shown under.
/// Empty before setup or a join, and when the store cannot be opened.
pub fn mesh_names_in(config_dir: &Path, now: u64) -> Vec<String> {
    if !PersistentAccessStore::exists(config_dir) {
        return Vec::new();
    }
    let Ok(ps) = PersistentAccessStore::open_shared(config_dir) else { return Vec::new() };
    let label = mesh_label_of(ps.store());
    let alias = current_mesh_name(ps.store(), now).filter(|a| Some(a) != label.as_ref());
    label.into_iter().chain(alias).collect()
}

fn is_membership_object(obj: &Object) -> bool {
    match obj {
        Object::Genesis { .. }
        | Object::Mesh { .. }
        | Object::CredAdd { .. }
        | Object::CredRm { .. }
        | Object::Enrol { .. }
        | Object::AuthKey { .. }
        | Object::OwnedKey { .. }
        | Object::Redeem { .. }
        | Object::Unfreeze { .. } => true,
        Object::Batch { items } => items.iter().any(|i| is_membership_object(&i.object)),
        _ => false,
    }
}

fn store_has_enrol(store: &Store, key: &DeviceKey) -> bool {
    store
        .of_kind(Kind::Enrol)
        .any(|(_, s)| matches!(s.object, Object::Enrol { device, .. } if device == *key))
        || store.of_kind(Kind::Batch).any(|(_, s)| {
            matches!(&s.object, Object::Batch { items } if items.iter().any(|i| matches!(i.object, Object::Enrol { device, .. } if device == *key)))
        })
}

fn is_safety_object(obj: &Object) -> bool {
    matches!(
        obj,
        Object::Freeze { .. }
            | Object::Remove { .. }
            | Object::Revoke { .. }
            | Object::KeyRevoke { .. }
            | Object::CredRm { .. }
            | Object::CredAdd { .. }
            | Object::Unfreeze { .. }
    )
}

/// Active owner credential keys and owner-enrolled device keys that may bypass
/// store-size quotas and gossip rate limits for verified safety objects.
pub fn privileged_signers(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> BTreeSet<PublicKey> {
    let eval_now = effective_now(clock_now, store, local_device, local_state);
    let b = bridge_store(
        store,
        local_device,
        local_state,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        eval_now,
    );
    let engine = Engine::new(
        &b.objects,
        &b.local,
        &b.world,
        eval_now.min(i64::MAX as u64) as i64,
    );
    let mut out = BTreeSet::new();
    for (_, s) in store.iter() {
        match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } => {
                if engine.cred_ok(&AccessSigner::Credential(cred_id(&cred.key))) {
                    out.insert(cred.key.clone());
                }
            }
            Object::Enrol { device, .. } => {
                if engine.owner_enrolled(&device_id(device)) {
                    out.insert(PublicKey::ed25519(*device));
                }
            }
            Object::Batch { items } => {
                for it in items {
                    if let Object::Enrol { device, .. } = &it.object {
                        if engine.owner_enrolled(&device_id(device)) {
                            out.insert(PublicKey::ed25519(*device));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn held_hashes_from_store(store: &Store) -> BTreeSet<Hash> {
    store.iter().map(|(h, _)| *h).collect()
}

/// Verify on the store worker thread that a rate-limit-exempt candidate raw
/// object is genuinely unheld, is a safety object, is signed by an active
/// privileged signer, and passes cryptographic signature verification.
pub fn verify_unheld_privileged_safety_on_lane(
    raw: &[u8],
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    now: u64,
    verifier: &dyn Verifier,
) -> bool {
    let Ok(signed) = Signed::decode(raw) else {
        return false;
    };
    if store.get(&signed.hash()).is_some() || !is_safety_object(&signed.object) {
        return false;
    }
    let privs = privileged_signers(store, local_device, local_state, now);
    privs.contains(&signed.signer) && signed.verify_signature(verifier).is_ok()
}

fn is_phase1_gossip_object(obj: &Object) -> bool {
    matches!(
        obj,
        Object::Genesis { .. }
            | Object::Mesh { .. }
            | Object::MeshName { .. }
            | Object::Rename { .. }
            | Object::CredAdd { .. }
            | Object::CredRm { .. }
            | Object::Enrol { .. }
            | Object::Remove { .. }
            | Object::Freeze { .. }
            | Object::Unfreeze { .. }
            | Object::Tag { .. }
            | Object::SvcTag { .. }
            | Object::Link { .. }
            | Object::Never { .. }
            | Object::Exception { .. }
            | Object::AuthKey { .. }
            | Object::OwnedKey { .. }
            | Object::Redeem { .. }
            | Object::KeyRevoke { .. }
            | Object::Batch { .. }
    )
}

pub(crate) fn filter_gossip_incoming_objects<'a>(
    store: &Store,
    scope: GossipPeerScope,
    objects: &'a [Vec<u8>],
    phase1: bool,
    now: u64,
    verifier: &dyn Verifier,
) -> Vec<&'a Vec<u8>> {
    filter_gossip_incoming_objects_with_caps(
        store,
        scope,
        objects,
        phase1,
        now,
        MAX_STORE_OBJECTS,
        MAX_OUTSIDER_OBJECTS_PER_SIGNER,
        verifier,
    )
}

#[allow(clippy::too_many_arguments)]
fn filter_gossip_incoming_objects_with_caps<'a>(
    store: &Store,
    scope: GossipPeerScope,
    objects: &'a [Vec<u8>],
    phase1: bool,
    now: u64,
    max_store_objects: usize,
    max_outsider_per_signer: usize,
    verifier: &dyn Verifier,
) -> Vec<&'a Vec<u8>> {
    let (b, eval_now) = gossip_bridge(store, now);
    let engine = Engine::new(&b.objects, &b.local, &b.world, eval_now.min(i64::MAX as u64) as i64);
    let held_creds = live_creds(store, &engine);

    // Count persisted objects from all non-privileged signers (outsiders AND key-joined
    // members) so neither can bypass the per-signer quota or total store cap.
    let mut non_owner_counts: BTreeMap<DeviceKey, usize> = BTreeMap::new();
    for (_, s) in store.iter() {
        if held_creds.contains(&s.signer) {
            continue;
        }
        if let Some(dk) = s.signer.device_key() {
            let id = device_id(&dk);
            if !engine.owner_enrolled(&id) {
                *non_owner_counts.entry(dk).or_default() += 1;
            }
        }
    }

    let mut accepted = Vec::new();
    let mut current_len = store.len();

    for raw in objects.iter().take(MAX_GOSSIP_OBJECTS_PER_MSG) {
        let Ok(decoded) = Signed::decode(raw) else {
            continue;
        };
        if is_phase1_gossip_object(&decoded.object) != phase1 {
            continue;
        }
        let signer_is_cred = held_creds.contains(&decoded.signer);
        let signer_did = decoded.signer.device_key().map(|dk| (dk, device_id(&dk)));
        let signer_owner_enrolled = signer_did
            .as_ref()
            .is_some_and(|(_, id)| engine.owner_enrolled(id));
        let privileged_candidate = signer_is_cred || signer_owner_enrolled;
        let privileged_verified =
            privileged_candidate && decoded.verify_signature(verifier).is_ok();
        if !privileged_verified {
            if current_len >= max_store_objects {
                continue;
            }
            let over_quota = signer_did
                .as_ref()
                .is_some_and(|(dk, _)| {
                    non_owner_counts.get(dk).copied().unwrap_or(0) >= max_outsider_per_signer
                });
            if over_quota {
                continue;
            }
        }

        let allow = gossip_takes(&engine, &held_creds, &decoded, scope, now, eval_now);

        if allow {
            accepted.push(raw);
            if !privileged_verified {
                current_len += 1;
                if let Some((dk, _)) = signer_did {
                    *non_owner_counts.entry(dk).or_default() += 1;
                }
            }
        }
    }
    accepted
}

// ---- Section D: Imperative Persistent Shell --------------------------------

pub struct AccessLock {
    _file: File,
    #[allow(dead_code)]
    path: PathBuf,
    pl: Arc<PathLock>,
}

/// Where this process stands on one store lock. Threads of this process
/// serialize on it BEFORE the kernel lock, so the kernel lock is only ever
/// contended by other processes, and "this process holds it" is one fact
/// with the lock itself, read and written under the same mutex.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// No thread of this process holds or is taking it.
    Free,
    /// A thread of this process found it held by another process and is
    /// waiting in the kernel for that process to let go.
    Waiting,
    /// A thread of this process holds it.
    Held,
}

struct PathLock {
    phase: std::sync::Mutex<Phase>,
    freed: std::sync::Condvar,
}

/// One `PathLock` per lock path, for the life of the process.
static PATH_LOCKS: std::sync::Mutex<Option<std::collections::HashMap<PathBuf, Arc<PathLock>>>> =
    std::sync::Mutex::new(None);

fn path_lock(path: &Path) -> Arc<PathLock> {
    let mut g = PATH_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(Default::default)
        .entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(PathLock { phase: std::sync::Mutex::new(Phase::Free), freed: std::sync::Condvar::new() }))
        .clone()
}

/// Does another process hold the store lock under `config_dir` now? It may be
/// writing a change the daemon has not been told of yet. False while this
/// process holds it (its own writes), and when the lock is free. A lock that
/// cannot even be tried counts as held. Never waits on the kernel lock.
///
/// Asked under this process's `PathLock`: while a thread here holds it the
/// answer is no; while one waits for another process, yes; with neither, no
/// thread here can take it during the try, so a held kernel lock is another
/// process's.
pub fn held_by_another_process(config_dir: &Path) -> bool {
    let lock_path = config_dir.join(ACCESS_DIR).join(LOCK_FILE);
    let pl = path_lock(&lock_path);
    let phase = pl.phase.lock().unwrap_or_else(|e| e.into_inner());
    match *phase {
        Phase::Held => false,
        Phase::Waiting => true,
        Phase::Free => match open_lock_file(&lock_path) {
            Ok(file) => match os_lock(&file, false) {
                Ok(true) => {
                    os_unlock(&file);
                    false
                }
                _ => true,
            },
            Err(_) => true,
        },
    }
}

fn open_lock_file(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        crate::recv::store::create_private_dir_all(parent)?;
    }
    #[allow(unused_mut)]
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Take the kernel lock on `file`: `Ok(false)` when `block` is false and
/// another holder has it.
fn os_lock(file: &File, block: bool) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let op = if block { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB };
        if unsafe { libc::flock(file.as_raw_fd(), op) } != 0 {
            let e = io::Error::last_os_error();
            if !block && e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Ok(false);
            }
            return Err(e);
        }
        Ok(true)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{
            LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
        };
        use windows_sys::Win32::System::IO::OVERLAPPED;
        let handle = file.as_raw_handle() as HANDLE;
        let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
        let flags = if block { LOCKFILE_EXCLUSIVE_LOCK } else { LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY };
        let ok = unsafe { LockFileEx(handle, flags, 0, u32::MAX, u32::MAX, &mut overlapped) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            // ERROR_LOCK_VIOLATION: another handle holds it.
            if !block && e.raw_os_error() == Some(33) {
                return Ok(false);
            }
            return Err(e);
        }
        Ok(true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, block);
        Ok(true)
    }
}

fn os_unlock(file: &File) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
        use windows_sys::Win32::System::IO::OVERLAPPED;
        let handle = file.as_raw_handle() as HANDLE;
        let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
        unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped) };
    }
    #[cfg(not(any(unix, windows)))]
    let _ = file;
}


/// How long a DECISION waits for the access store (its in-process cache and
/// the cross-process `access.lock`). Decisions run on async threads, the
/// daemon's event loop among them; a lock held by another process (a CLI
/// command, a stopped process) must not hold that thread. Past this the
/// decision fails closed (refused). Writes and gossip off the loop keep
/// waiting for the lock as before.
///
/// Three seconds: another process opening the store holds the lock while it
/// verifies every object (0.6 s for 5k objects on a fast box, a few times
/// that on a small VPS), and a decision should outwait that rather than
/// refuse; well under the loop watchdog (20 s) and a link's silence bound.
pub const DECISION_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

thread_local! {
    /// The deadline the access-store locks taken on this thread must be
    /// acquired by (`SharedAccessStore::with_store_within`); `None` waits.
    static LOCK_DEADLINE: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}

/// Sets this thread's lock deadline for its lifetime, then restores the one
/// before it.
struct DeadlineScope(Option<std::time::Instant>);

impl DeadlineScope {
    fn set(deadline: std::time::Instant) -> Self {
        // An enclosing, earlier deadline still holds.
        let before = LOCK_DEADLINE.with(|d| d.get());
        let next = before.map_or(deadline, |b| b.min(deadline));
        LOCK_DEADLINE.with(|d| d.set(Some(next)));
        DeadlineScope(before)
    }
}

impl Drop for DeadlineScope {
    fn drop(&mut self) {
        LOCK_DEADLINE.with(|d| d.set(self.0));
    }
}

/// The error a lock not acquired by its deadline gives.
fn busy_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "the access store is busy: its lock is held elsewhere (another tunlion process?)",
    )
}

/// fsync, except in deterministic simulations: there durability latency is
/// charged virtually (see sim::SimStore) and a real sync leaks machine load
/// (journal commit waits) into virtual time and wall-clock timeouts. Writes
/// remain visible to a reopen in the same process via page cache, which is
/// all a sim run needs; a simulated crash never needs power-loss durability.
fn sync_all_sim(f: &std::fs::File) -> std::io::Result<()> {
    #[cfg(feature = "sim")]
    {
        let _ = f;
        Ok(())
    }
    #[cfg(not(feature = "sim"))]
    {
        crate::test_hooks::disk_stall();
        #[cfg(test)]
        FSYNCS.with(|n| n.set(n.get() + 1));
        f.sync_all()
    }
}

#[cfg(test)]
thread_local! {
    /// fsyncs of the access store made on this thread.
    static FSYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Appends to an object log that were made durable before returning.
    static LOG_FSYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Whether `e` is a lock not acquired by its deadline: the store is busy, not
/// unreadable. A caller never takes it for a corrupt store.
pub fn is_busy(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<io::Error>().is_some_and(|io| io.kind() == io::ErrorKind::WouldBlock))
}

/// Poll `try_once` until it succeeds or `deadline` passes, sleeping a little
/// longer each time (2 ms up to 25 ms).
fn poll_until<T>(deadline: std::time::Instant, mut try_once: impl FnMut() -> io::Result<Option<T>>) -> io::Result<T> {
    // In a deterministic simulation there is no other thread to release the
    // lock while this thread sleeps: blocking here on a real-clock deadline
    // would freeze virtual time (and burn real seconds) instead of waiting
    // a virtual instant. One attempt, then busy, exactly as a contended
    // decision sees it at that tick.
    #[cfg(feature = "sim")]
    {
        return match try_once()? {
            Some(v) => Ok(v),
            None => Err(busy_error()),
        };
    }
    #[allow(unreachable_code)]
    poll_with(deadline, std::time::Instant::now, std::thread::sleep, try_once)
}

/// The polling loop behind [`poll_until`], with its clock and its sleep
/// passed in so a test can run it on a clock it controls.
#[cfg_attr(feature = "sim", allow(dead_code))]
fn poll_with<T>(
    deadline: std::time::Instant,
    mut now: impl FnMut() -> std::time::Instant,
    mut sleep: impl FnMut(std::time::Duration),
    mut try_once: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<T> {
    let mut nap = std::time::Duration::from_millis(2);
    loop {
        if let Some(v) = try_once()? {
            return Ok(v);
        }
        let now = now();
        if now >= deadline {
            return Err(busy_error());
        }
        sleep(nap.min(deadline - now));
        nap = (nap * 2).min(std::time::Duration::from_millis(25));
    }
}

impl AccessLock {
    /// Take the store's lock. On a thread with a lock deadline
    /// (`SharedAccessStore::with_store_within`) it is tried until then and
    /// fails as busy ([`is_busy`]); otherwise it waits.
    pub fn acquire(path: &Path) -> io::Result<Self> {
        match LOCK_DEADLINE.with(|d| d.get()) {
            Some(deadline) => poll_until(deadline, || Self::acquire_mode(path, false)),
            None => Self::acquire_mode(path, true).map(|l| l.expect("a blocking lock is taken")),
        }
    }

    /// `wait`: block until the lock is free. Otherwise `Ok(None)` when another
    /// holder (a thread here or another process) has it.
    ///
    /// Threads of this process take the `PathLock` first (blocking on its
    /// condvar, never on the kernel), then the kernel lock, which only another
    /// process can then contend.
    fn acquire_mode(path: &Path, wait: bool) -> io::Result<Option<Self>> {
        let pl = path_lock(path);
        let mut phase = pl.phase.lock().unwrap_or_else(|e| e.into_inner());
        while *phase != Phase::Free {
            if !wait {
                return Ok(None);
            }
            phase = pl.freed.wait(phase).unwrap_or_else(|e| e.into_inner());
        }
        let file = open_lock_file(path)?;
        if os_lock(&file, false)? {
            *phase = Phase::Held;
            return Ok(Some(AccessLock { _file: file, path: path.to_path_buf(), pl: pl.clone() }));
        }
        if !wait {
            return Ok(None);
        }
        // Another process holds it: wait for it in the kernel, as `Waiting`,
        // so no other thread here starts a take meanwhile.
        *phase = Phase::Waiting;
        drop(phase);
        let taken = os_lock(&file, true);
        let mut phase = pl.phase.lock().unwrap_or_else(|e| e.into_inner());
        match taken {
            Ok(_) => {
                *phase = Phase::Held;
                Ok(Some(AccessLock { _file: file, path: path.to_path_buf(), pl: pl.clone() }))
            }
            Err(e) => {
                *phase = Phase::Free;
                pl.freed.notify_one();
                Err(e)
            }
        }
    }
}

impl Drop for AccessLock {
    fn drop(&mut self) {
        // Let go of the kernel lock, then of this process's phase, as one
        // step under the phase mutex: a probe never sees the gap.
        let mut phase = self.pl.phase.lock().unwrap_or_else(|e| e.into_inner());
        os_unlock(&self._file);
        *phase = Phase::Free;
        self.pl.freed.notify_one();
    }
}

pub fn now_utc_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn build_gossip_fingerprints(
    ps: &PersistentAccessStore,
    self_key: Option<[u8; 32]>,
    peers: &[(String, [u8; 32])],
    now: u64,
) -> Vec<(String, Value)> {
    gossip_fingerprints(ps, self_key, peers, now, false)
}

/// [`build_gossip_fingerprints`] asking every peer for its fingerprint back:
/// what a membership change being confirmed sends (see `PeerCovers`).
pub fn build_gossip_fingerprints_asking(
    ps: &PersistentAccessStore,
    self_key: Option<[u8; 32]>,
    peers: &[(String, [u8; 32])],
    now: u64,
) -> Vec<(String, Value)> {
    gossip_fingerprints(ps, self_key, peers, now, true)
}

fn gossip_fingerprints(
    ps: &PersistentAccessStore,
    self_key: Option<[u8; 32]>,
    peers: &[(String, [u8; 32])],
    now: u64,
    asking: bool,
) -> Vec<(String, Value)> {
    peers
        .iter()
        .filter_map(|(pid, pk)| {
            let scope = classify_peer_scope(ps.store(), self_key.as_ref(), ps.local_state(), pk, now);
            if matches!(scope, GossipPeerScope::Outsider(_)) {
                return None;
            }
            let msg = if asking {
                make_fingerprint_asking_msg(ps.store(), self_key.as_ref(), scope, now)
            } else {
                make_fingerprint_msg(ps.store(), self_key.as_ref(), scope, now)
            };
            Some((pid.clone(), msg.to_json()))
        })
        .collect()
}

/// Check whether `peer` is admitted (not frozen/removed) by the persisted
/// access store at `config_dir`. Returns `None` when no access store exists,
/// `Some(true)` if admitted, and `Some(false)` if cut or the store is unreadable.
/// The snapshot it reads is the one [`SharedAccessStore::refresh_cut_snapshot`]
/// publishes.
pub fn check_peer_admitted(
    cache: &SharedAccessStore,
    config_dir: &Path,
    self_key: Option<&DeviceKey>,
    peer: &DeviceKey,
    now: u64,
) -> Option<bool> {
    cache
        .refresh_cut_snapshot(config_dir, self_key, now)
        .map(|snap| snap.standing(peer) == PeerStanding::Admitted)
}

/// The signed objects that cut `device`, encoded for a gossip `objs` message:
/// each `Remove` or `Freeze` naming it (alone or inside a batch), and the
/// `Unfreeze` of any of those freezes. What a member tells a cut device before
/// it refuses it, so the device learns its own standing from signed state
/// rather than from a closed link. Pure over the store.
pub fn cut_objects_for(store: &Store, device: &DeviceKey) -> Vec<Vec<u8>> {
    let names = |o: &Object| match o {
        Object::Remove { device: d } | Object::Freeze { device: d } => d == device,
        _ => false,
    };
    let mut hashes: Vec<Hash> = Vec::new();
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (h, s) in store.iter() {
        let hit = names(&s.object)
            || matches!(&s.object, Object::Batch { items } if items.iter().any(|i| names(&i.object)));
        if hit {
            hashes.push(*h);
            out.push(s.encode());
        }
    }
    for (_, s) in store.iter() {
        if matches!(&s.object, Object::Unfreeze { freeze } if hashes.contains(freeze)) {
            out.push(s.encode());
        }
    }
    let first = gossip_object_chunks(&out).first().map_or(0, |c| c.len());
    out.truncate(first);
    out
}

/// What this device takes from a cut notice ([`cert_revoked_frame`]),
/// whoever carried it: only the objects that cut `me` (a `Remove` or
/// `Freeze` naming it, alone or in a batch, and the `Unfreeze` of such a
/// freeze), never a credential. A cut is judged against this device's own
/// credential view: the store's insert refuses one whose signer it holds no
/// credential for, and the engine does not count one whose signer it holds as
/// removed. A notice is a claim by its carrier, and a carrier can leave
/// things out: a credential it hands over may have been removed since (a
/// `cred_rm` voids every cut that credential signed, whenever it signed it),
/// and nothing in the notice can prove it was not. So the notice adds no
/// credential, and a carrier's claim never removes this device. Pure.
pub fn cut_notice_takes<'a>(objects: &'a [Vec<u8>], me: &DeviceKey) -> Vec<&'a Vec<u8>> {
    let read: Vec<(&Vec<u8>, Option<(Hash, Signed)>)> = objects
        .iter()
        .take(MAX_GOSSIP_OBJECTS_PER_MSG)
        .map(|raw| (raw, Signed::decode(raw).ok().map(|s| (s.hash(), s))))
        .collect();
    let names_me = |o: &Object| matches!(o, Object::Remove { device } | Object::Freeze { device } if device == me);
    let cuts: BTreeSet<Hash> = read
        .iter()
        .filter_map(|(_, d)| d.as_ref())
        .filter(|(_, s)| names_me(&s.object) || matches!(&s.object, Object::Batch { items } if items.iter().any(|i| names_me(&i.object))))
        .map(|(h, _)| *h)
        .collect();
    read.iter()
        .filter(|(_, d)| {
            d.as_ref().is_some_and(|(h, s)| {
                cuts.contains(h) || matches!(&s.object, Object::Unfreeze { freeze } if cuts.contains(freeze))
            })
        })
        .map(|(raw, _)| *raw)
        .collect()
}

/// The `link-revoked` refusal a member sends a device it cut: the reason, and
/// (when `device` is known and the store holds objects that cut it) the signed
/// cut objects as a gossip message under `notice`, so the device records them
/// before the link closes. ONE function for every site that refuses a cut
/// device, whether it was cut just now or reconnects later. Reads the
/// published decision snapshot: no lock, no disk.
pub fn cert_revoked_frame(access: &SharedAccessStore, device: Option<&DeviceKey>) -> Value {
    let refusal = crate::refusal::Refusal::new(crate::refusal::Code::CertRevoked, None);
    let mut f = json!({ "type": "link-revoked", "reason": refusal.reason });
    refusal.annotate(&mut f);
    if let Some(notice) = device.and_then(|d| access.cut_notice(d)) {
        f["notice"] = notice;
    }
    f
}

/// The state format this build writes, as a literal (for the version stamp
/// `update` reads from a build it has not run, cli `versions`). Bump it with
/// every change to what the state files hold that an older build would
/// misread; a build then refuses state newer than it knows
/// ([`state_refusal`]).
#[macro_export]
macro_rules! state_format {
    () => {
        1
    };
}

/// The oldest state format this build still reads, as a literal. 0 is state
/// from before the format was numbered (0.9.10 and its pre-releases).
#[macro_export]
macro_rules! oldest_state_format {
    () => {
        0
    };
}

/// The state format this build writes ([`state_format!`]).
pub const STATE_FORMAT: u32 = state_format!();
/// The oldest state format this build reads ([`oldest_state_format!`]).
pub const OLDEST_STATE_FORMAT: u32 = oldest_state_format!();

/// The one sentence for state a newer build wrote, in a format this build
/// does not know. It names the fix ([`state_refusal`]).
pub const NEWER_STATE: &str = "the state on this device was written by a newer tunlion than this one, \
in a format this build cannot read: run the newer tunlion (`tunlion update`), or start over with \
`tunlion down`, `tunlion reset`, then `tunlion setup` (or `tunlion join <code>`)";

/// The state format of the access store at `config_dir`, as its local state
/// file says: `None` when there is no such file, or it does not parse.
/// 0 is state from before the format was numbered.
pub fn state_format_at_blocking(config_dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(config_dir.join(ACCESS_DIR).join(LOCAL_FILE)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    Some(v.get("format").and_then(|f| f.as_u64()).map(|f| u32::try_from(f).unwrap_or(u32::MAX)).unwrap_or(0))
}

/// Whether a build that reads state formats `oldest..=newest` reads state
/// of format `format`. Pure.
pub fn reads_state_format(format: u32, oldest: u32, newest: u32) -> bool {
    (oldest..=newest).contains(&format)
}

/// The one sentence for state on disk this build cannot read: written by an
/// older release (0.9.10 reads no older state, by design) or damaged. It
/// names the fix. Every client that finds such state says this, in these
/// words ([`state_refusal`]).
pub const UNREADABLE_STATE: &str = "the state on this device was written by an older release or is damaged, \
and this build cannot read it: run `tunlion down`, then `tunlion reset`, then `tunlion setup` \
(or `tunlion join <code>`)";

/// THE decision "this build can read the state on disk at `config_dir`":
/// `Some(UNREADABLE_STATE)` when an access store is there whose local state
/// does not parse, whose log has a frame no log of this build has, or whose
/// log holds an object this build cannot decode (what an older release
/// wrote: 0.9.10 reads none of it, and such an object makes the store
/// corrupt whatever its kind). No store (a device not set up yet) is not a
/// refusal. Every reader that must not run on a half-read identity asks this
/// first: the CLI before any command but the ones that fix it, the daemon
/// before it serves, and `update` of the build it is about to install.
/// Before it, the owner's Mac ran a 0.9.10 daemon on 0.9.9 state: its status
/// showed known devices and "names start after setup", it cut its own
/// devices as "device revoked" and it dropped the others every 3 s.
///
/// `depth` says how far it looks ([`StateCheck`]). `Format` is cheap and
/// lock-free, because every command asks it: the files are read once and
/// each object is decoded, never verified (verifying the whole log costs
/// 0.2 s for 5k objects, release build, on build-1). A torn last frame is what
/// an append in progress or a crash leaves, and every open recovers it, so it
/// is not a refusal. A file it is not allowed to read is not this decision's
/// to answer (the reader that needs it says so). `Verified` is that, then
/// the full open every store reader makes (each signature verified, the
/// genesis and mesh an active store needs, the root and log generation
/// parsed): what the daemon asks before it serves, since a store whose
/// objects decode but do not verify would otherwise start a daemon that
/// refuses every link forever. Either way a store another program holds
/// locked is busy, never unreadable, so nothing tells a person to reset a
/// healthy identity.
pub fn state_refusal(config_dir: &Path, depth: StateCheck) -> Option<&'static str> {
    if config_dir.as_os_str().is_empty() || !PersistentAccessStore::exists(config_dir) {
        return None;
    }
    // The format first: state a newer build wrote is refused by version,
    // before any of it is decoded the way this build would.
    if let Some(format) = state_format_at_blocking(config_dir) {
        if !reads_state_format(format, OLDEST_STATE_FORMAT, STATE_FORMAT) {
            return Some(if format > STATE_FORMAT { NEWER_STATE } else { UNREADABLE_STATE });
        }
    }
    if !store_format_readable_blocking(&config_dir.join(ACCESS_DIR)) {
        return Some(UNREADABLE_STATE);
    }
    match depth {
        StateCheck::Format => None,
        StateCheck::Verified => match PersistentAccessStore::open(config_dir) {
            Ok(_) => None,
            Err(e) if is_busy(&e) => None,
            Err(_) => Some(UNREADABLE_STATE),
        },
    }
}

/// How far [`state_refusal`] looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateCheck {
    /// Every object decodes and the local state parses: cheap, for every
    /// command.
    Format,
    /// And the store opens as every reader opens it, each signature
    /// verified: for the daemon before it serves, and `id`, which `update`
    /// asks of the build it is about to install.
    Verified,
}

/// [`state_refusal`]'s reading of the store directory `dir`. Pure over the
/// bytes of its two files.
fn store_format_readable_blocking(dir: &Path) -> bool {
    match fs::read_to_string(dir.join(LOCAL_FILE)) {
        Ok(raw) if serde_json::from_str::<LocalState>(&raw).is_err() => return false,
        _ => {}
    }
    let Ok(buf) = fs::read(dir.join(OBJECTS_LOG)) else { return true };
    // A torn tail is cut off on open, so it is readable; corrupt bytes are not.
    let (frames, _, tail) = scan_log(&buf);
    !matches!(tail, LogTail::Corrupt(_)) && frames.into_iter().all(|r| Signed::decode(&buf[r]).is_ok())
}

/// Non-blocking snapshot of cut device keys published for event-loop reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CutSnapshot {
    #[default]
    Inactive,
    FailClosed,
    Active(BTreeSet<DeviceKey>),
}

impl CutSnapshot {
    /// What this snapshot says of `peer` ([`PeerStanding`]). The one reading
    /// of a snapshot: there is no yes-or-no "is it cut", because a store that
    /// could not be read says neither.
    pub fn standing(&self, peer: &DeviceKey) -> PeerStanding {
        match self {
            CutSnapshot::Inactive => PeerStanding::Admitted,
            CutSnapshot::FailClosed => PeerStanding::Unknown,
            CutSnapshot::Active(set) if set.contains(peer) => PeerStanding::Cut,
            CutSnapshot::Active(_) => PeerStanding::Admitted,
        }
    }
}

/// A peer's standing in the published cut snapshot, with its reason. It
/// replaces a yes-or-no "is the peer cut", which read a store this device
/// could not read (older state, damage, or busy) as a cut: the owner's Mac
/// on 0.9.9 state told build-1 "device revoked", refused joiners as
/// "frozen or removed", and dropped its links as revoked.
///
/// - `Cut`: the owner removed or froze the device. Only this is ever told
///   to a peer as a revocation (`cert_revoked_frame`) or to a joiner as
///   "frozen or removed".
/// - `Unknown`: the store was not read just now. Fail closed: the peer is
///   refused like a cut one (`refuses`), but in words of its own, never as
///   revoked or removed, and nothing is recorded against its key.
/// - `Admitted`: neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerStanding {
    Admitted,
    Cut,
    Unknown,
}

impl PeerStanding {
    /// Is the peer kept out (fail closed: `Cut` or `Unknown`)? For the
    /// decision to refuse. What the refusal SAYS is never decided from this:
    /// match on the standing for that.
    pub fn refuses(self) -> bool {
        !matches!(self, PeerStanding::Admitted)
    }
}

/// The words a log line says of a standing.
impl std::fmt::Display for PeerStanding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PeerStanding::Admitted => "admitted by the access store",
            PeerStanding::Cut => "frozen or removed in access store",
            PeerStanding::Unknown => "the access store was not read just now",
        })
    }
}

/// What a joiner or a peer refused because this device could not read its
/// access store just now is told: no revocation, no remedy (a busy store
/// needs none; state that is truly unreadable is refused with its remedy
/// before the daemon starts, `state_refusal`).
pub const STANDING_UNKNOWN: &str =
    "this device could not read its access store just now, so it admits no device until it can";

pub struct PersistentAccessStore {
    dir: PathBuf,
    lock_path: PathBuf,
    objects_path: PathBuf,
    log_gen_path: PathBuf,
    local_path: PathBuf,
    verifier: Arc<dyn Verifier + Send + Sync>,
    store: Store,
    cached_store: Arc<Store>,
    local_state: LocalState,
    loaded_log_offset: u64,
    loaded_log_gen: u64,
    loaded_log_ino: Option<u64>,
    last_truncated_bytes: u64,
    revision: u64,
    /// What this device last agreed with each peer on, for gossip deltas
    /// ([`delta_since_agreed`]). In memory: a restart begins with a full
    /// exchange.
    gossip_sync: BTreeMap<DeviceKey, PeerSync>,
}

/// One peer's gossip agreement: the set this side showed it when its
/// fingerprint last equalled ours, and our fingerprint the last delta to it
/// covered.
#[derive(Clone, Debug, Default)]
struct PeerSync {
    agreed: Option<BTreeSet<Hash>>,
    delta_for: Option<Hash>,
}

/// THE decision whether gossip answers a peer with what changed since the
/// two last agreed, and which hashes that is. Only while every hash agreed
/// on is still shown (a set that lost one needs the full exchange), only
/// once per state of ours (`delta_for`: fingerprints that still differ after
/// a delta go to the full exchange, so two sides cannot answer each other's
/// deltas forever), and only while it fits one message. `nonempty`: answer
/// only when something is new here (a delta answering a delta).
fn delta_since_agreed(sync: &mut PeerSync, visible: &BTreeSet<Hash>, mine: Hash, nonempty: bool) -> Option<Vec<Hash>> {
    let agreed = sync.agreed.as_ref()?;
    if sync.delta_for == Some(mine) || !agreed.is_subset(visible) {
        return None;
    }
    let added: Vec<Hash> = visible.difference(agreed).copied().collect();
    if added.len() > MAX_GOSSIP_HASHES_PER_MSG || (nonempty && added.is_empty()) {
        return None;
    }
    sync.delta_for = Some(mine);
    Some(added)
}

/// An immutable decision snapshot: the verified store and local state at
/// one revision, published by the store lane after every reload or write
/// that changed the revision. Loop decisions read this and nothing else:
/// no store lock, no file lock, no wait. A simulator supplies one directly
/// (pre-published grant/cut state, revision chosen by the scenario) with
/// no `access.lock` involved.
pub struct DecisionSnapshot {
    pub revision: u64,
    pub store: Store,
    pub local: LocalState,
    /// The object log this snapshot was read from (inode, byte offset,
    /// generation). A mismatch against the files on disk means another
    /// writer appended since publication: the snapshot is stale and
    /// readers fall back to a bounded reload (which republishes).
    pub log_ino: Option<u64>,
    pub log_offset: u64,
    pub log_gen: u64,
}

/// Process-local handle that reuses one verified `PersistentAccessStore` and
/// reloads only appended frames from disk.
#[derive(Clone, Default)]
pub struct SharedAccessStore {
    inner: Arc<Mutex<Option<(PathBuf, PersistentAccessStore)>>>,
    cut_state: Arc<RwLock<CutSnapshot>>,
    privileged: Arc<RwLock<BTreeSet<PublicKey>>>,
    held_hashes: Arc<RwLock<BTreeSet<Hash>>>,
    cut_cache_meta: Arc<Mutex<(u64, u64)>>,
    /// [`mesh_members`], published off the event loop with the cut snapshot;
    /// `None` until published, and whenever the store is inactive or unread.
    mesh_members: Arc<RwLock<Option<BTreeSet<DeviceKey>>>>,
    /// The owner's devices among them ([`owner_enrolled_devices`]): the
    /// members a certificate-free hello may be admitted as one of the owner's
    /// own. Published and cleared together with `mesh_members`.
    owner_devices: Arc<RwLock<Option<BTreeSet<DeviceKey>>>>,
    /// The members a live owner route grant pairs this device with
    /// ([`route_paired_members`]): the router it may route through, or the
    /// device it carries. Published and cleared together with `mesh_members`.
    route_paired: Arc<RwLock<Option<BTreeSet<DeviceKey>>>>,
    /// This device is itself a current, uncut member of its access mesh:
    /// published with `mesh_members`, read off the loop by the fleet
    /// exchange (a group-key joiner has no fleet rendezvous secret but is a
    /// member and still presents its hello).
    self_member: Arc<std::sync::atomic::AtomicBool>,
    /// This device is itself one of the owner's (not only key-joined):
    /// published with `owner_devices`. A key-joined device holds no overlay
    /// routes whoever it is linked to.
    self_owner: Arc<std::sync::atomic::AtomicBool>,
    /// [`owner_user_keys`]: the owner keys a device certificate may chain to
    /// and still be this mesh's. Published and cleared with `owner_devices`.
    owner_keys: Arc<RwLock<Option<BTreeSet<[u8; 32]>>>>,
    /// The latest decision snapshot, published under the store lock after
    /// a reload or write changed the revision. Readers take this briefly
    /// and never touch disk or lock files.
    decision: Arc<RwLock<Option<Arc<DecisionSnapshot>>>>,
    decision_revision: Arc<std::sync::atomic::AtomicU64>,
    /// How many objects the store held at the last publication: the store is
    /// append-only, so a change in it is a change in what a peer may lack.
    objects: Arc<std::sync::atomic::AtomicU64>,
}



impl SharedAccessStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lock-free read: does the last published snapshot count `peer` as a
    /// current, uncut member of this device's access mesh (with this device a
    /// member too)? Never touches the store or its file lock. Unknown is no.
    pub fn mesh_vouches_now(&self, peer: &DeviceKey) -> bool {
        matches!(self.cut_snapshot(), CutSnapshot::Active(_))
            && self.peer_standing(peer) == PeerStanding::Admitted
            && self
                .mesh_members
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .is_some_and(|m| m.contains(peer))
    }

    /// Publish [`mesh_members`] alone. Private: the members and the owner's
    /// devices are published together by [`Self::publish_mesh`], never one
    /// without the other.
    fn set_mesh_members(&self, members: Option<BTreeSet<DeviceKey>>) {
        *self.mesh_members.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = members;
    }

    /// Publish the store's verdicts for the current revision: the members and,
    /// among them, the owner's own devices. One call, so the two never differ.
    pub fn publish_mesh(&self, store: &Store, me: Option<&DeviceKey>, local: &LocalState, now: u64) {
        let (self_member, members) = mesh_members_with_self(store, me, local, now);
        self.set_mesh_members(Some(members));
        self.self_member
            .store(self_member, std::sync::atomic::Ordering::Release);
        let owners: BTreeSet<DeviceKey> =
            owner_enrolled_devices(store, me, local, now).into_iter().collect();
        self.self_owner
            .store(me.is_some_and(|m| owners.contains(m)), std::sync::atomic::Ordering::Release);
        *self.owner_devices.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(owners);
        *self.route_paired.write().unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(route_paired_members(store, me, local, now));
        *self.owner_keys.write().unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(owner_user_keys(store, me, local, now));
    }

    /// Lock-free read: is this device itself a current, uncut member of its
    /// access mesh in the last published snapshot? False when unknown or the
    /// store is inactive. Never touches the store or its file lock.
    pub fn self_member_now(&self) -> bool {
        matches!(self.cut_snapshot(), CutSnapshot::Active(_))
            && self
                .self_member
                .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Lock-free read: is `user_pub` an owner key the last published snapshot
    /// holds ([`owner_user_keys`])? A certificate that chains to one is this
    /// mesh's owner's device. Never touches the store. Unknown is no.
    pub fn owner_key_known_now(&self, user_pub: &[u8; 32]) -> bool {
        matches!(self.cut_snapshot(), CutSnapshot::Active(_))
            && self
                .owner_keys
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .is_some_and(|k| k.contains(user_pub))
    }

    /// Lock-free read: does the last published snapshot count `peer` one of
    /// the owner's own devices (enrolled with owner proof, uncut), this device
    /// being a member? A key-joined member of the mesh is not. Unknown is no.
    pub fn owner_device_now(&self, peer: &DeviceKey) -> bool {
        self.mesh_vouches_now(peer)
            && self
                .owner_devices
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .is_some_and(|m| m.contains(peer))
    }

    /// Lock-free [`crate::access_gate::OverlayAdmission`] of `peer` from the
    /// published snapshot: the same kinds the store answer gives
    /// (`peer_overlay_in`), for the places that must not wait on the store.
    /// Unknown is no.
    pub fn overlay_admission_now(&self, peer: &DeviceKey) -> crate::access_gate::OverlayAdmission {
        let paired = self
            .route_paired
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|m| m.contains(peer));
        crate::access_gate::overlay_admission(
            self.mesh_vouches_now(peer),
            self.owner_device_now(peer) && self.self_owner.load(std::sync::atomic::Ordering::Acquire),
            paired,
        )
    }

    /// Lock-free read of `peer`'s standing in the latest published cut
    /// snapshot (never hits disk or waits on store locks).
    pub fn peer_standing(&self, peer: &DeviceKey) -> PeerStanding {
        self.cut_state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .standing(peer)
    }

    /// Lock-free: does `objects` carry at least one object this store does
    /// not hold (by hash, from the published held set; decoded, not verified)?
    /// A gossip push of new content is never held behind the rate limit.
    pub fn carries_unheld(&self, objects: &[Vec<u8>]) -> bool {
        let held = self.held_hashes.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        objects.iter().any(|raw| Signed::decode(raw).is_ok_and(|s| !held.contains(&s.hash())))
    }

    /// Lock-free loop-side precheck for a rate-limited gossip message: inspects
    /// only index 0 of `GossipMsg::Objects` (no signature check on the loop)
    /// and returns that single candidate object only when it is a safety object
    /// from an active privileged signer whose hash is not already held.
    pub fn unheld_privileged_safety_candidate(&self, msg: &GossipMsg) -> Option<Vec<u8>> {
        let GossipMsg::Objects { objects, .. } = msg else {
            return None;
        };
        let first = objects.first()?;
        let privileged = self
            .privileged
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if privileged.is_empty() {
            return None;
        }
        let signed = Signed::decode(first).ok()?;
        if !is_safety_object(&signed.object) || !privileged.contains(&signed.signer) {
            return None;
        }
        let held = self
            .held_hashes
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if held.contains(&signed.hash()) {
            return None;
        }
        Some(first.clone())
    }

    /// The signed cut objects for `device` as a gossip `objs` message, from the
    /// latest published decision snapshot. None: no snapshot yet, or the store
    /// holds nothing that cuts it.
    pub fn cut_notice(&self, device: &DeviceKey) -> Option<Value> {
        let snap = match self.decision.read() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }?;
        let objects = cut_objects_for(&snap.store, device);
        (!objects.is_empty()).then(|| GossipMsg::Objects { root: *snap.store.root(), objects }.to_json())
    }

    pub fn cut_snapshot(&self) -> CutSnapshot {
        self.cut_state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Tests only: put `snap` as if a publisher had. Production publishes
    /// through [`Self::publish_read`], [`Self::publish_unreadable`] and
    /// [`Self::publish_no_store`] (guard `the_cut_snapshot_has_one_publisher`).
    #[doc(hidden)]
    pub fn set_cut_snapshot(&self, snap: CutSnapshot) {
        self.put_snapshot(snap)
    }

    fn put_snapshot(&self, snap: CutSnapshot) {
        if !matches!(snap, CutSnapshot::Active(_)) {
            self.set_mesh_members(None);
            self.self_member
                .store(false, std::sync::atomic::Ordering::Release);
            *self.owner_devices.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            *self.route_paired.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            *self.owner_keys.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            let mut pguard = self
                .privileged
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pguard.clear();
            let mut hguard = self
                .held_hashes
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            hguard.clear();
            if let Ok(mut meta) = self.cut_cache_meta.lock() {
                *meta = (0, 0);
            }
        }
        let mut guard = self
            .cut_state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = snap;
    }

    fn set_snapshots(
        &self,
        snap: CutSnapshot,
        privileged: BTreeSet<PublicKey>,
        held_hashes: BTreeSet<Hash>,
    ) {
        {
            let mut pguard = self
                .privileged
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *pguard = privileged;
        }
        {
            let mut hguard = self
                .held_hashes
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *hguard = held_hashes;
        }
        if !matches!(snap, CutSnapshot::Active(_)) {
            if let Ok(mut meta) = self.cut_cache_meta.lock() {
                *meta = (0, 0);
            }
        }
        let mut guard = self
            .cut_state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = snap;
    }

    fn set_snapshots_for_rev(
        &self,
        snap: CutSnapshot,
        privileged: BTreeSet<PublicKey>,
        held_hashes: BTreeSet<Hash>,
        rev: u64,
        now: u64,
    ) {
        self.set_snapshots(snap.clone(), privileged, held_hashes);
        if matches!(snap, CutSnapshot::Active(_)) {
            if let Ok(mut meta) = self.cut_cache_meta.lock() {
                *meta = (rev, now);
            }
        }
    }

    /// True if published cuts match `ps.revision()` and are within `max_age_secs` of `now`.
    pub fn cuts_fresh_for(&self, rev: u64, now: u64, max_age_secs: u64) -> bool {
        if !matches!(self.cut_snapshot(), CutSnapshot::Active(_)) {
            return false;
        }
        let Ok(meta) = self.cut_cache_meta.lock() else {
            return false;
        };
        meta.0 == rev && meta.0 != 0 && now.saturating_sub(meta.1) < max_age_secs
    }

    /// Read the store at `config_dir` and publish what it says
    /// ([`Self::publish_read`], [`Self::publish_unreadable`],
    /// [`Self::publish_no_store`]): the snapshot published, or `None` when
    /// there is no store.
    pub fn refresh_cut_snapshot(
        &self,
        config_dir: &Path,
        self_key: Option<&DeviceKey>,
        now: u64,
    ) -> Option<CutSnapshot> {
        if config_dir.as_os_str().is_empty() || !PersistentAccessStore::exists(config_dir) {
            self.publish_no_store();
            return None;
        }
        match self.with_store(config_dir, |ps| {
            self.publish_read(ps.store(), ps.local_state(), ps.revision(), self_key, now);
            Ok(())
        }) {
            Ok(()) => {}
            Err(_) => self.publish_unreadable(),
        }
        Some(self.cut_snapshot())
    }

    /// THE one publisher of the cut snapshot from a store that was read: the
    /// devices it cuts, its privileged signers, the objects it holds and the
    /// mesh it vouches for, all of one read at `rev`. Returns the cut devices.
    /// Every store reader that changes or rereads the store publishes
    /// through this (or, when it could not read the store, through
    /// [`Self::publish_unreadable`]; with no store, [`Self::publish_no_store`]):
    /// one owner, so no reader publishes a snapshot that says something the
    /// others' do not (guard `the_cut_snapshot_has_one_publisher`).
    pub fn publish_read(
        &self,
        store: &Store,
        local: &LocalState,
        rev: u64,
        self_key: Option<&DeviceKey>,
        now: u64,
    ) -> Vec<DeviceKey> {
        let cuts = all_cut_devices(store, self_key, local, now);
        let privs = privileged_signers(store, self_key, local, now);
        let held = held_hashes_from_store(store);
        self.publish_mesh(store, self_key, local, now);
        self.set_snapshots_for_rev(CutSnapshot::Active(cuts.iter().copied().collect()), privs, held, rev, now);
        cuts
    }

    /// Publish that the store is there and could not be read just now (busy
    /// or failed): every standing is `Unknown` ([`PeerStanding`]).
    pub fn publish_unreadable(&self) {
        self.put_snapshot(CutSnapshot::FailClosed);
    }

    /// Publish that there is no access store: nobody is cut.
    pub fn publish_no_store(&self) {
        self.put_snapshot(CutSnapshot::Inactive);
    }

    pub fn with_store<R>(
        &self,
        config_dir: &Path,
        f: impl FnOnce(&mut PersistentAccessStore) -> Result<R>,
    ) -> Result<R> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.with_guard(guard, config_dir, f)
    }

    /// Whether the store lock is free right now (a non-blocking try).
    /// Admission decisions use this to refuse while a writer holds the
    /// lock (its outcome is not yet in any snapshot); rechecks do not.
    pub fn lock_free(&self, config_dir: &Path) -> bool {
        let lock_path = config_dir.join(ACCESS_DIR).join(LOCK_FILE);
        matches!(AccessLock::acquire_mode(&lock_path, false), Ok(Some(_)))
    }

    /// The latest published decision snapshot, if it is still the store
    /// on disk: the object log's inode, length and generation must match
    /// what the snapshot was read from (another process appending makes
    /// it stale, and the caller reloads bounded instead). Taking it
    /// touches no lock file; the stat is the only syscall.
    pub fn decision_snapshot(&self, config_dir: &Path) -> Option<Arc<DecisionSnapshot>> {
        let snap = match self.decision.read() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }?;
        let dir = config_dir.join(ACCESS_DIR);
        let objects = dir.join(OBJECTS_LOG);
        let meta = match std::fs::metadata(&objects) {
            Ok(m) => m,
            // A store that has never been written has no log file yet; an
            // offset-zero snapshot is still the store on disk.
            Err(_) if snap.log_offset == 0 && snap.log_ino.is_none() => return Some(snap),
            Err(_) => return None,
        };
        let gen = read_log_gen(&dir.join(LOG_GEN_FILE)).ok()?;
        if snap.log_ino == file_ino(&objects)
            && snap.log_offset == meta.len()
            && snap.log_gen == gen
        {
            Some(snap)
        } else {
            None
        }
    }

    /// Install a caller-built snapshot (a simulator scenario, or a test
    /// fixture): readers see it exactly as a lane publication.
    pub fn install_decision_snapshot(&self, snapshot: Arc<DecisionSnapshot>) {
        self.decision_revision
            .store(snapshot.revision, std::sync::atomic::Ordering::SeqCst);
        match self.decision.write() {
            Ok(mut g) => *g = Some(snapshot),
            Err(poisoned) => *poisoned.into_inner() = Some(snapshot),
        }
    }

    /// How many objects the store held when it was last read or written
    /// here (0 before that). Lock-free; what link sync compares.
    pub fn objects_now(&self) -> u64 {
        self.objects.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn publish_decision(&self, ps: &PersistentAccessStore) {
        self.objects.store(ps.store.len() as u64, std::sync::atomic::Ordering::SeqCst);
        let revision = ps.revision;
        if self
            .decision_revision
            .swap(revision, std::sync::atomic::Ordering::SeqCst)
            == revision
        {
            return;
        }
        let snapshot = Arc::new(DecisionSnapshot {
            revision,
            store: ps.store.clone(),
            local: ps.local_state.clone(),
            log_ino: ps.loaded_log_ino,
            log_offset: ps.loaded_log_offset,
            log_gen: ps.loaded_log_gen,
        });
        match self.decision.write() {
            Ok(mut g) => *g = Some(snapshot),
            Err(poisoned) => *poisoned.into_inner() = Some(snapshot),
        }
    }

    /// [`with_store`](Self::with_store), giving up as busy ([`is_busy`]) when
    /// the store is not free within `wait`: this cache's lock (another thread
    /// holds it, maybe waiting for the file lock) and the file lock
    /// (`access.lock`, another process). For a caller on an async thread,
    /// which must not be held: decisions (`DECISION_WAIT`), and every caller
    /// on the daemon's event loop. A busy store keeps its cached state.
    pub fn with_store_within<R>(
        &self,
        config_dir: &Path,
        wait: std::time::Duration,
        f: impl FnOnce(&mut PersistentAccessStore) -> Result<R>,
    ) -> Result<R> {
        let _scope = DeadlineScope::set(std::time::Instant::now() + wait);
        let deadline = LOCK_DEADLINE.with(|d| d.get()).expect("set above");
        let guard = poll_until(deadline, || match self.inner.try_lock() {
            Ok(g) => Ok(Some(g)),
            Err(std::sync::TryLockError::Poisoned(p)) => Ok(Some(p.into_inner())),
            Err(std::sync::TryLockError::WouldBlock) => Ok(None),
        })?;
        self.with_guard(guard, config_dir, f)
    }

    fn with_guard<R>(
        &self,
        mut guard: std::sync::MutexGuard<'_, Option<(PathBuf, PersistentAccessStore)>>,
        config_dir: &Path,
        f: impl FnOnce(&mut PersistentAccessStore) -> Result<R>,
    ) -> Result<R> {
        let needs_open = !matches!(&*guard, Some((dir, _)) if dir == config_dir);
        if needs_open {
            match PersistentAccessStore::open(config_dir) {
                Ok(ps) => *guard = Some((config_dir.to_path_buf(), ps)),
                Err(e) => {
                    *guard = None;
                    return Err(e);
                }
            }
        }
        let Some((_, ps)) = guard.as_mut() else {
            unreachable!("store initialized above");
        };
        if let Err(e) = ps.reload_incremental() {
            // Busy is not unreadable: what is cached stays.
            if !is_busy(&e) {
                *guard = None;
            }
            return Err(e);
        }
        // What other processes wrote is published before this write runs,
        // so an admission made while it holds the store decides on it.
        self.publish_decision(ps);
        let before = ps.revision;
        match f(ps) {
            Ok(v) => {
                self.publish_decision(ps);
                // A write made here is in the daemon's facts at once: the
                // next admission or approval decides over it, not over the
                // store as of the last refresh (`loop_facts`).
                if ps.revision != before {
                    crate::recv::store::loop_facts::note_store_written(config_dir, Arc::new(ps.held_copy()));
                }
                Ok(v)
            }
            Err(e) => {
                // Clear cache so any in-memory mutation before a failed write cannot linger.
                *guard = None;
                Err(e)
            }
        }
    }


    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
        if let Ok(mut decision) = self.decision.write() {
            *decision = None;
        }
        self.decision_revision.store(0, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut meta) = self.cut_cache_meta.lock() {
            *meta = (0, 0);
        }
    }
}

impl PersistentAccessStore {
    pub fn exists(config_dir: &Path) -> bool {
        config_dir.join(ACCESS_DIR).join(ACTIVE_MARKER).exists()
    }

    pub fn has_files(config_dir: &Path) -> bool {
        let dir = config_dir.join(ACCESS_DIR);
        dir.join(OBJECTS_LOG).exists()
            || dir.join(LOCAL_FILE).exists()
            || dir.join(ACTIVE_MARKER).exists()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// What this store's decisions are computed from: the objects that change
    /// decisions ([`changes_decisions`]) and the local state, its audit
    /// bookkeeping (history heads held, tamper alerts) left out. Two stores
    /// with the same print decide alike, whatever audit records either holds.
    pub fn decision_print(&self) -> Hash {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        for (hash, signed) in self.store.iter() {
            if changes_decisions(signed.object.kind()) {
                h.update(hash);
            }
        }
        let mut local = self.local_state.clone();
        local.held_heads.clear();
        local.tamper_alerts.clear();
        local.history_full = false;
        h.update(serde_json::to_vec(&local).unwrap_or_default());
        h.finalize().into()
    }

    /// Which object log this store holds: the log's inode, the offset read
    /// up to and its generation. Two stores with the same identity and the
    /// same local state hold the same objects and decide the same.
    pub fn log_identity(&self) -> (Option<u64>, u64, u64) {
        (self.loaded_log_ino, self.loaded_log_offset, self.loaded_log_gen)
    }

    pub fn is_self_enrolled(&self, self_key: &DeviceKey) -> bool {
        store_has_enrol(&self.store, self_key)
    }

    /// Enrolled with owner proof, or holding a recorded auth-key redemption of
    /// its own (a key-joined device). Whether that membership is live is the
    /// engine's question; this is the structural check activation needs.
    pub fn is_self_member(&self, self_key: &DeviceKey) -> bool {
        self.is_self_enrolled(self_key)
            || self.store.of_kind(Kind::Redeem).any(
                |(_, s)| matches!(s.object, Object::Redeem { device, .. } if device == *self_key),
            )
    }

    /// Atomically mark this access store active once genesis, mesh, self-enrol,
    /// and completed setup are all present.
    pub fn activate_for(&self, self_key: &DeviceKey) -> Result<()> {
        if self.store.of_kind(Kind::Genesis).next().is_none()
            || self.store.of_kind(Kind::Mesh).next().is_none()
            || !self.is_self_member(self_key)
        {
            bail!("cannot activate access store before genesis, mesh, and self enrolment exist");
        }
        if !self.local_state.setup_complete {
            bail!("cannot activate access store before setup completes");
        }
        let marker = self.dir.join(ACTIVE_MARKER);
        SecretFile::write(&marker, b"v1\n")
            .with_context(|| format!("write {}", marker.display()))?;
        #[cfg(unix)]
        if let Ok(dir_f) = File::open(&self.dir) {
            let _ = sync_all_sim(&dir_f);
        }
        Ok(())
    }

    /// Persist `setup_complete = true` after verifying core objects and activate for `self_key`.
    pub fn mark_setup_complete_and_activate(&mut self, self_key: &DeviceKey) -> Result<()> {
        if self.store.of_kind(Kind::Genesis).next().is_none()
            || self.store.of_kind(Kind::Mesh).next().is_none()
            || !self.is_self_member(self_key)
        {
            bail!("cannot activate access store before genesis, mesh, and self enrolment exist");
        }
        if !self.local_state.setup_complete {
            self.local_state.setup_complete = true;
            write_local_state(&self.local_path, &self.local_state)?;
            self.revision = self.revision.saturating_add(1);
        }
        self.activate_for(self_key)
    }

    pub fn open(config_dir: &Path) -> Result<Self> {
        Self::open_with_verifier(config_dir, Arc::new(OwnerVerifier::tunlion()))
    }

    /// This store brought up to the files on disk, the verified objects kept:
    /// local state read again, objects appended to the log since this store
    /// read it verified and inserted (only those), and a rewritten log (a
    /// compaction, a new generation, a replaced file) read whole. The one
    /// step `open_shared` takes after any change, so an object already
    /// verified in this process is never verified again.
    /// This store as it is held now, with no read: what the daemon's facts
    /// take after a write made through its cache.
    fn held_copy(&self) -> Self {
        PersistentAccessStore {
            dir: self.dir.clone(),
            lock_path: self.lock_path.clone(),
            objects_path: self.objects_path.clone(),
            log_gen_path: self.log_gen_path.clone(),
            local_path: self.local_path.clone(),
            verifier: self.verifier.clone(),
            store: self.store.clone(),
            cached_store: self.cached_store.clone(),
            local_state: self.local_state.clone(),
            loaded_log_offset: self.loaded_log_offset,
            loaded_log_gen: self.loaded_log_gen,
            loaded_log_ino: self.loaded_log_ino,
            last_truncated_bytes: self.last_truncated_bytes,
            revision: self.revision,
            gossip_sync: self.gossip_sync.clone(),
        }
    }

    fn refreshed(&self) -> Result<Self> {
        let mut next = self.held_copy();
        next.reload_incremental()?;
        Ok(next)
    }

    /// The verified store at `config_dir` for a reader that only reads: opened
    /// and verified once per process, then handed out until a write changes the
    /// files (this process's or another's). The daemon's reads (the mesh
    /// standing of a sibling at each hello, the channel list) come through here,
    /// so a refused or retried link does not read and re-verify the whole log
    /// each time. A change is seen by the files' identity (inode, length,
    /// modification time of the log, its generation and the local state, and the
    /// active marker), never by hashing.
    pub fn open_shared(config_dir: &Path) -> Result<Arc<PersistentAccessStore>> {
        // The daemon's loop reads its facts, never the disk (recv/store/loop_facts.rs).
        if let Some(held) = crate::recv::store::loop_facts::serve_store(config_dir) {
            return Ok(held);
        }
        if let Some(held) = pinned_store(config_dir) {
            return Ok(held);
        }
        // In the daemon, off its loop as on it: the store its decisions use
        // (its loop's facts, holding every write it made and every change
        // another process told it of), read without the store's lock. Only
        // the facts' own refresh reads the disk.
        if !crate::recv::store::loop_facts::refreshing() {
            if let Some(held) = crate::recv::store::loop_facts::decision_store(config_dir) {
                return Ok(held);
            }
        }
        // What the files said at a fingerprint: the store, or its refusal. A
        // refusal is held as an answer too, so a store that does not open is
        // read once per state of its files, not once per reader (each read
        // verifies the whole log: on build-1, 0.7 s, for every hello, every
        // dial plan entry and every pass of the loop).
        type Entry = (SharedFingerprint, std::result::Result<Arc<PersistentAccessStore>, String>, u64);
        static CACHE: std::sync::Mutex<Option<std::collections::HashMap<PathBuf, Entry>>> = std::sync::Mutex::new(None);
        static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let now_tick = TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let print = shared_fingerprint(config_dir);
        let mut cached: Option<Arc<PersistentAccessStore>> = None;
        {
            let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((seen, held, used)) = guard.as_mut().and_then(|m| m.get_mut(config_dir)) {
                if *seen == print {
                    *used = now_tick;
                    return held.clone().map_err(|e| anyhow!(e));
                }
                cached = held.as_ref().ok().cloned();
            }
        }
        // Read after the fingerprint: a write between the two is read here and
        // seen by the next call's fingerprint, never missed. A store this
        // process already verified is brought forward (only what was appended
        // is verified); only a first read, or a refresh the files refuse,
        // opens and verifies the whole log.
        let read = match cached.and_then(|old| old.refreshed().ok()) {
            Some(fresh) => Ok(Arc::new(fresh)),
            // A lock not taken by its deadline says nothing of the files: it
            // is never held as their answer.
            None => match Self::open(config_dir) {
                Ok(ps) => Ok(Arc::new(ps)),
                Err(e) if is_busy(&e) => return Err(e),
                Err(e) => Err(format!("{e:#}")),
            },
        };
        let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let map = guard.get_or_insert_with(Default::default);
        // Room for every store a process reads (a daemon reads one; a test
        // process several): when full, the one used least recently goes.
        if map.len() >= 128 && !map.contains_key(config_dir) {
            if let Some(oldest) = map.iter().min_by_key(|(_, (_, _, used))| *used).map(|(k, _)| k.clone()) {
                map.remove(&oldest);
            }
        }
        map.insert(config_dir.to_path_buf(), (print, read.clone(), now_tick));
        read.map_err(|e| anyhow!(e))
    }

    pub fn open_with_verifier(
        config_dir: &Path,
        verifier: Arc<dyn Verifier + Send + Sync>,
    ) -> Result<Self> {
        OPENS.with(|n| n.set(n.get() + 1));
        // A host with no config directory (a simulated node) has no store: the
        // empty path would put `access/` in the process's working directory.
        anyhow::ensure!(!config_dir.as_os_str().is_empty(), "no config directory, so no access store");
        let dir = config_dir.join(ACCESS_DIR);
        let lock_path = dir.join(LOCK_FILE);
        let objects_path = dir.join(OBJECTS_LOG);
        let log_gen_path = dir.join(LOG_GEN_FILE);
        let local_path = dir.join(LOCAL_FILE);

        // READ under the lock, VERIFY after it. The lock makes the read a
        // consistent snapshot (local state, log generation, the log itself,
        // its torn tail truncated); checking every object's signature is
        // pure work over that snapshot and needs no lock. Held through the
        // check, it kept every other process's access decision waiting for
        // as long as this one verified the whole log (0.6 s for 5k objects
        // on a fast box, a few times that on a small VPS), for every command
        // that opened the store. A change another process makes after the
        // snapshot is read by the next reload, as for any open store: the
        // offset, generation and inode recorded here are the snapshot's.
        let (local_state, loaded_log_gen, raws, loaded_log_offset, last_truncated_bytes, loaded_log_ino) = {
            let _lock = AccessLock::acquire(&lock_path)
                .with_context(|| format!("lock {}", lock_path.display()))?;
            let local_state = read_local_state(&local_path)?;
            let loaded_log_gen = read_log_gen(&log_gen_path)?;
            let (raws, loaded_log_offset, last_truncated_bytes) =
                read_object_log_from(&objects_path, 0, true)?;
            let loaded_log_ino = file_ino(&objects_path);
            (local_state, loaded_log_gen, raws, loaded_log_offset, last_truncated_bytes, loaded_log_ino)
        };
        let root = local_state.root_hash()?.unwrap_or([0u8; 32]);
        let mut store = Store::new(root);
        if let Err((idx, reason)) = load_own_log(&mut store, &raws, verifier.as_ref()) {
            bail!(
                "corrupt access object log {}: object {idx} refused ({})",
                objects_path.display(),
                reason.as_str()
            );
        }
        if dir.join(ACTIVE_MARKER).exists()
            && (store.of_kind(Kind::Genesis).next().is_none()
                || store.of_kind(Kind::Mesh).next().is_none())
        {
            bail!(
                "corrupt active access store {}: missing genesis or mesh",
                objects_path.display()
            );
        }
        let cached_store = Arc::new(store.clone());
        let mut ps = PersistentAccessStore {
            dir,
            lock_path,
            objects_path,
            log_gen_path,
            local_path,
            verifier,
            store,
            cached_store,
            local_state,
            loaded_log_offset,
            loaded_log_gen,
            loaded_log_ino,
            last_truncated_bytes,
            revision: 1,
            gossip_sync: BTreeMap::new(),
        };
        // FIRST-SIGHT: a held redemption whose sight was never written (a
        // crash between the append and the stamp, a salvaged local.json) is
        // stamped now, after every sight already kept, so it can displace no
        // device this one admitted.
        // Their order is kept by the object log, which appends in the order
        // this device first held them: they are stamped one after another in
        // that order, never by a recorder's (signer-chosen) time nor by a
        // hash a signer could grind.
        let mut held: Vec<Hash> = Vec::new();
        for raw in &raws {
            if let Ok(s) = Signed::decode(raw) {
                let h = s.hash();
                if matches!(s.object, Object::Redeem { .. }) && ps.store.get(&h).is_some() && !held.contains(&h) {
                    held.push(h);
                }
            }
        }
        // Stamping writes local state, so it is done under the lock again,
        // against the store as it is NOW (another process may have stamped
        // some of them, or written local state, since the snapshot): only
        // when a sight is missing, which is almost never.
        if ps.sights_missing(&held) {
            let _lock = AccessLock::acquire(&ps.lock_path)
                .with_context(|| format!("lock {}", ps.lock_path.display()))?;
            ps.refresh_unlocked()?;
            ps.note_redeem_sights_in(&held, true)?;
        }
        Ok(ps)
    }

    /// Whether any of these held redemptions has no first-sight stamp. Pure.
    fn sights_missing(&self, hashes: &[Hash]) -> bool {
        hashes.iter().any(|h| match self.store.get(h).map(|s| &s.object) {
            Some(Object::Redeem { key_id, device, .. }) => !self
                .local_state
                .redeem_sight
                .contains_key(&format!("{}/{}", key_id_str(key_id), device_id(device))),
            _ => false,
        })
    }

    /// Reload any changes persisted by sibling processes while holding the store lock.
    pub fn reload_incremental(&mut self) -> Result<bool> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()
    }

    fn refresh_unlocked(&mut self) -> Result<bool> {
        let new_local = read_local_state(&self.local_path)?;
        let new_root = new_local.root_hash()?.unwrap_or([0u8; 32]);
        let disk_gen = read_log_gen(&self.log_gen_path)?;
        let disk_ino = file_ino(&self.objects_path);
        let log_len = match fs::metadata(&self.objects_path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e).with_context(|| format!("stat {}", self.objects_path.display())),
        };

        let mut changed = new_local != self.local_state;
        self.last_truncated_bytes = 0;
        let rewritten = disk_gen != self.loaded_log_gen
            || (self.loaded_log_ino.is_some() && disk_ino != self.loaded_log_ino);
        if new_root != *self.store.root() || rewritten || log_len < self.loaded_log_offset {
            let (raws, new_offset, truncated) = read_object_log_from(&self.objects_path, 0, true)?;
            self.last_truncated_bytes = truncated;
            let mut store = Store::new(new_root);
            if let Err((idx, reason)) = load_own_log(&mut store, &raws, self.verifier.as_ref()) {
                bail!(
                    "corrupt access object log {}: object {idx} refused ({})",
                    self.objects_path.display(),
                    reason.as_str()
                );
            }
            self.store = store;
            self.cached_store = Arc::new(self.store.clone());
            self.loaded_log_offset = new_offset;
            self.loaded_log_gen = disk_gen;
            self.loaded_log_ino = file_ino(&self.objects_path);
            changed = true;
        } else if log_len > self.loaded_log_offset {
            let (raws, new_offset, truncated) =
                read_object_log_from(&self.objects_path, self.loaded_log_offset, true)?;
            self.last_truncated_bytes = truncated;
            if !raws.is_empty() {
                note_verified(raws.len());
                let refs: Vec<&[u8]> = raws.iter().map(|b| b.as_slice()).collect();
                let refused = self.store.insert_many(&refs, self.verifier.as_ref());
                if let Some((idx, reason)) = refused.first() {
                    bail!(
                        "corrupt access object log {}: object {idx} refused ({})",
                        self.objects_path.display(),
                        reason.as_str()
                    );
                }
                self.cached_store = Arc::new(self.store.clone());
                changed = true;
            }
            self.loaded_log_offset = new_offset;
        }
        self.local_state = new_local;
        if changed {
            self.revision = self.revision.saturating_add(1);
        }
        Ok(changed)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn store_arc(&self) -> Arc<Store> {
        self.cached_store.clone()
    }

    pub fn last_truncated_bytes(&self) -> u64 {
        self.last_truncated_bytes
    }

    pub fn local_state(&self) -> &LocalState {
        &self.local_state
    }

    pub fn set_root(&mut self, root: Hash) -> Result<()> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        self.set_root_locked(root)
    }

    /// Set the root only if none is set yet (or the same root is re-set
    /// before setup completes): a different root, or any set after setup
    /// completed, is refused under the access lock. Root writers that
    /// must never take over an existing mesh (bootstrap, adoption, join
    /// bundles) use this instead of the overwriting `set_root`.
    pub fn set_root_cas(&mut self, root: Hash) -> Result<()> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        if self.local_state.setup_complete {
            bail!("access store setup is complete; its root is immutable");
        }
        if let Some(existing) = self.local_state.root_hash()? {
            if existing != root {
                bail!("access store already rooted under a different mesh");
            }
        }
        self.set_root_locked(root)
    }

    fn set_root_locked(&mut self, root: Hash) -> Result<()> {
        // Reload under the NEW root first: only a log that verifies there
        // may persist the root hash, so a failed reload never strands a
        // wrong root on disk.
        let (raws, new_offset, truncated) = read_object_log_from(&self.objects_path, 0, true)?;
        let mut store = Store::new(root);
        if let Err((idx, reason)) = load_own_log(&mut store, &raws, self.verifier.as_ref()) {
            bail!("re-root access store failed at object {idx} ({})", reason.as_str());
        }
        let mut local_state = self.local_state.clone();
        local_state.set_root_hash(root);
        write_local_state(&self.local_path, &local_state)?;
        self.local_state = local_state;
        self.last_truncated_bytes = truncated;
        self.store = store;
        self.cached_store = Arc::new(self.store.clone());
        self.loaded_log_offset = new_offset;
        self.loaded_log_gen = read_log_gen(&self.log_gen_path)?;
        self.loaded_log_ino = file_ino(&self.objects_path);
        self.revision = self.revision.saturating_add(1);
        Ok(())
    }

    pub fn insert_signed(&mut self, signed: &Signed) -> Result<Inserted> {
        self.insert_raw(&signed.encode())
    }

    pub fn insert_raw(&mut self, raw: &[u8]) -> Result<Inserted> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        let ins = self
            .store
            .insert(raw, self.verifier.as_ref())
            .map_err(|r| anyhow!("object refused: {}", r.as_str()))?;
        if let Inserted::New(h) = ins {
            self.loaded_log_offset += append_object_log(&self.objects_path, &[raw])?;
            if self.loaded_log_ino.is_none() {
                self.loaded_log_ino = file_ino(&self.objects_path);
            }
            self.cached_store = Arc::new(self.store.clone());
            self.revision = self.revision.saturating_add(1);
            self.note_redeem_sights(&[h])?;
            self.retire_pairings_of_new_enrols(&[h])?;
        }
        Ok(ins)
    }

    pub fn insert_many_raw(&mut self, raws: &[Vec<u8>]) -> Result<(Vec<Hash>, Vec<(usize, Refusal)>)> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        self.insert_many_locked(raws)
    }

    /// Insert every one of `signed`, or none: ending or extending a device's
    /// access here (a new grant and its old grant's revoke) is one change,
    /// never half of one.
    /// - In memory: under one lock, each is inserted into a copy of the store
    ///   first; a refused one writes nothing.
    /// - On disk: the new objects are appended as ONE group, in the given
    ///   order, durable before this returns; a write torn by power loss is
    ///   cut off whole on the next open ([`scan_log`]), never leaving the
    ///   revoke without the grant that replaced it.
    /// - The copy becomes the store only once the append succeeded: a failed
    ///   write (a full disk) leaves memory as the disk is.
    pub fn insert_all_or_none(&mut self, signed: &[Signed]) -> Result<Vec<Hash>> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        let mut probe = self.store.clone();
        let mut new: Vec<(Hash, Vec<u8>)> = Vec::new();
        for s in signed {
            let raw = s.encode();
            if let Inserted::New(h) = probe.insert(&raw, self.verifier.as_ref()).map_err(|r| anyhow!("object refused: {}", r.as_str()))? {
                new.push((h, raw));
            }
        }
        if new.is_empty() {
            return Ok(Vec::new());
        }
        let frames: Vec<&[u8]> = new.iter().map(|(_, raw)| raw.as_slice()).collect();
        let written = append_object_group(&self.objects_path, &frames)?;
        self.store = probe;
        self.loaded_log_offset += written;
        if self.loaded_log_ino.is_none() {
            self.loaded_log_ino = file_ino(&self.objects_path);
        }
        self.cached_store = Arc::new(self.store.clone());
        self.revision = self.revision.saturating_add(1);
        let inserted: Vec<Hash> = new.into_iter().map(|(h, _)| h).collect();
        self.note_redeem_sights(&inserted)?;
        self.retire_pairings_of_new_enrols(&inserted)?;
        Ok(inserted)
    }

    fn insert_many_locked(&mut self, raws: &[Vec<u8>]) -> Result<(Vec<Hash>, Vec<(usize, Refusal)>)> {
        let before: BTreeSet<Hash> = self.store.iter().map(|(h, _)| *h).collect();
        let refs: Vec<&[u8]> = raws.iter().map(|b| b.as_slice()).collect();
        let refused = self.store.insert_many(&refs, self.verifier.as_ref());
        let mut inserted = Vec::new();
        let mut frames = Vec::new();
        for (h, s) in self.store.iter() {
            if !before.contains(h) {
                inserted.push(*h);
                frames.push(s.encode());
            }
        }
        if !frames.is_empty() {
            let frame_refs: Vec<&[u8]> = frames.iter().map(|b| b.as_slice()).collect();
            self.loaded_log_offset += append_object_log(&self.objects_path, &frame_refs)?;
            if self.loaded_log_ino.is_none() {
                self.loaded_log_ino = file_ino(&self.objects_path);
            }
            self.cached_store = Arc::new(self.store.clone());
            self.revision = self.revision.saturating_add(1);
            self.note_redeem_sights(&inserted)?;
            self.retire_pairings_of_new_enrols(&inserted)?;
        }
        Ok((inserted, refused))
    }

    /// One key, one relationship, at the one place an accepted object becomes
    /// effective here: a device whose `Enrol` was just applied is a member, so
    /// the pairing this device held for its key is retired (the device store
    /// beside this one; a revoked record stays). And removal forgets: a
    /// device whose `Remove` was just applied is dropped from this device's
    /// records (`DeviceStore::forget_removed_keys`). Every write path that
    /// appends objects calls it; a guard keeps a new one from skipping it.
    fn retire_pairings_of_new_enrols(&self, hashes: &[Hash]) -> Result<()> {
        let removes: Vec<[u8; 32]> = hashes.iter().filter_map(|h| self.store.get(h)).flat_map(|s| removed_in(&s.object)).collect();
        if !removes.is_empty() {
            if let Some(config_dir) = self.dir.parent() {
                crate::recv::store::DeviceStore::open(config_dir).forget_removed_keys(self, &removes, now_utc_secs())?;
            }
        }
        let keys: Vec<[u8; 32]> = hashes
            .iter()
            .filter_map(|h| match self.store.get(h).map(|s| &s.object) {
                Some(Object::Enrol { device, .. }) => Some(*device),
                _ => None,
            })
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        let Some(config_dir) = self.dir.parent() else { return Ok(()) };
        let devices = crate::recv::store::DeviceStore::open(config_dir);
        // Only a member reaches members as members: a device that is not one
        // keeps its pairings (the one test, over the store held here).
        if !devices.this_device_is_member_of(self, now_utc_secs()) {
            return Ok(());
        }
        devices.retire_pairings_for_keys(&keys)?;
        Ok(())
    }

    /// FIRST-SIGHT: stamp when this device first held each newly inserted
    /// redemption (never moved later), and persist it. Use counts are settled
    /// in this order, so a redemption held later never displaces a device
    /// already admitted here.
    fn note_redeem_sights(&mut self, hashes: &[Hash]) -> Result<()> {
        self.note_redeem_sights_in(hashes, false)
    }

    /// [`Self::note_redeem_sights`]; with `one_by_one`, each missing sight in
    /// `hashes` order is stamped after the one before it (no ties).
    fn note_redeem_sights_in(&mut self, hashes: &[Hash], one_by_one: bool) -> Result<()> {
        // Strictly after every earlier sight, even within one second: what
        // one call inserts is seen together, and after all held before.
        let mut now = now_utc_secs().max(self.local_state.redeem_sight.values().max().map_or(0, |t| t + 1));
        let keys: Vec<String> = hashes
            .iter()
            .filter_map(|h| match self.store.get(h).map(|s| &s.object) {
                Some(Object::Redeem { key_id, device, .. }) => {
                    Some(format!("{}/{}", key_id_str(key_id), device_id(device)))
                }
                _ => None,
            })
            .collect();
        let mut dirty = false;
        for k in keys {
            if !self.local_state.redeem_sight.contains_key(&k) {
                self.local_state.redeem_sight.insert(k, now);
                dirty = true;
                if one_by_one {
                    now += 1;
                }
            }
        }
        if dirty {
            self.revision = self.revision.saturating_add(1);
            write_local_state(&self.local_path, &self.local_state)?;
        }
        Ok(())
    }

    pub fn record_heard(&mut self, now: u64) -> Result<()> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        // Soft state: moved on disk once per period at most.
        if now < self.local_state.last_heard.saturating_add(crate::recv::store::LIVENESS_PERSIST_SECS) {
            return Ok(());
        }
        self.local_state.last_heard = self.local_state.last_heard.max(now);
        self.revision = self.revision.saturating_add(1);
        write_local_state(&self.local_path, &self.local_state)
    }

    /// Record what this device has heard from each peer. This is the evidence a
    /// departure record is judged against (DEPARTURE): it comes from authenticated
    /// traffic of any kind (a link from that device key, gossip or exec), never
    /// from the peer's own claim, and only advances.
    ///
    /// `seen` holds raw-clock stamps taken at most moments before `raw_now`;
    /// they are kept on this device's effective clock (`effective_now`), the
    /// one clock departures are judged on.
    pub fn record_seen(
        &mut self,
        self_key: Option<&DeviceKey>,
        seen: &BTreeMap<[u8; 32], u64>,
        raw_now: u64,
    ) -> Result<()> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        let (shift, mut dirty) = self.restamp_seen_for_floor(self_key, raw_now);
        for (dk, at) in seen {
            let at = &at.saturating_add(shift);
            let id = device_id(dk);
            // Soft state: a stamp moves on disk once per period at most (a
            // device first seen is written at once).
            if self.local_state.seen.get(&id).is_none_or(|t| *at >= t.saturating_add(crate::recv::store::LIVENESS_PERSIST_SECS)) {
                self.local_state.seen.insert(id, *at);
                dirty = true;
            }
        }
        if !dirty {
            return Ok(());
        }
        self.revision = self.revision.saturating_add(1);
        write_local_state(&self.local_path, &self.local_state)
    }

    /// The effective clock's lead over the raw clock now, and whether kept
    /// `seen` stamps moved. When the trusted floor jumps (a device without a
    /// working clock learns a later credential-signed time), the effective
    /// clock leaps ahead and every stamp kept before would look that much
    /// older: each is moved forward by the jump, so the devices it heard do
    /// not look silent. Only a rise moves them; the lead falling as the raw
    /// clock advances is no jump.
    fn restamp_seen_for_floor(&mut self, self_key: Option<&DeviceKey>, raw_now: u64) -> (u64, bool) {
        let shift = effective_now(raw_now, &self.store, self_key, &self.local_state).saturating_sub(raw_now);
        let jump = shift.saturating_sub(self.local_state.seen_shift);
        let mut dirty = shift != self.local_state.seen_shift;
        self.local_state.seen_shift = shift;
        if jump > 0 {
            for t in self.local_state.seen.values_mut() {
                *t = t.saturating_add(jump);
            }
            dirty = dirty || !self.local_state.seen.is_empty();
        }
        (shift, dirty)
    }

    pub fn update_local_settings(&mut self, f: impl FnOnce(&mut LocalState)) -> Result<()> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        f(&mut self.local_state);
        self.revision = self.revision.saturating_add(1);
        write_local_state(&self.local_path, &self.local_state)
    }

    /// Prune expired own history entries older than `retention_secs`, keeping
    /// the latest head entry so `seq` and `prev` continue monotonically.
    fn compact_expired_history_unlocked(
        &mut self,
        self_key: &DeviceKey,
        now: u64,
        retention_secs: u64,
    ) -> Result<usize> {
        let links = self.store.history(self_key);
        let Some(tip) = links.last() else {
            return Ok(0);
        };
        let tip_hash = tip.hash;
        let self_pk = PublicKey::ed25519(*self_key);
        let mut drop_hashes = BTreeSet::new();
        for (h, s) in self.store.of_kind(Kind::History) {
            if s.signer != self_pk || *h == tip_hash {
                continue;
            }
            if let Object::History { at, .. } = &s.object {
                if at.saturating_add(retention_secs) <= now {
                    drop_hashes.insert(*h);
                }
            }
        }
        if drop_hashes.is_empty() {
            return Ok(0);
        }

        let root = *self.store.root();
        let mut kept_frames: Vec<Vec<u8>> = Vec::with_capacity(self.store.len() - drop_hashes.len());
        let mut new_bytes = Vec::new();
        for (h, s) in self.store.iter() {
            if drop_hashes.contains(h) {
                continue;
            }
            let frame = s.encode();
            let len: u32 = frame
                .len()
                .try_into()
                .map_err(|_| anyhow!("object exceeds u32 length"))?;
            new_bytes.extend_from_slice(&len.to_be_bytes());
            new_bytes.extend_from_slice(&frame);
            kept_frames.push(frame);
        }

        SecretFile::write(&self.objects_path, &new_bytes)
            .with_context(|| format!("compact {}", self.objects_path.display()))?;
        let next_gen = bump_log_gen(&self.log_gen_path, &self.dir)?;
        let mut new_store = Store::new(root);
        if let Err((idx, reason)) = load_own_log(&mut new_store, &kept_frames, self.verifier.as_ref()) {
            bail!("history compaction reload failed at {idx} ({})", reason.as_str());
        }
        self.store = new_store;
        self.cached_store = Arc::new(self.store.clone());
        self.loaded_log_offset = new_bytes.len() as u64;
        self.loaded_log_gen = next_gen;
        self.loaded_log_ino = file_ino(&self.objects_path);
        self.revision = self.revision.saturating_add(1);
        Ok(drop_hashes.len())
    }

    pub fn append_history(
        &mut self,
        self_key: &DeviceKey,
        at: u64,
        subject: DeviceKey,
        verb: &str,
        outcome: &str,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<Option<Hash>> {
        self.append_history_with_caps(
            self_key,
            at,
            subject,
            verb,
            outcome,
            HISTORY_DENIED_CAP,
            MAX_OWN_HISTORY_ENTRIES,
            HISTORY_RETENTION_SECS,
            sign,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_history_with_caps(
        &mut self,
        self_key: &DeviceKey,
        at: u64,
        subject: DeviceKey,
        verb: &str,
        outcome: &str,
        denied_cap: usize,
        max_entries: usize,
        retention_secs: u64,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<Option<Hash>> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        let self_pk = PublicKey::ed25519(*self_key);
        if outcome == "denied" {
            let denied_count = self
                .store
                .of_kind(Kind::History)
                .filter(|(_, s)| {
                    s.signer == self_pk
                        && matches!(&s.object, Object::History { outcome: o, .. } if o == "denied")
                })
                .count();
            if denied_count >= denied_cap {
                return Ok(None);
            }
        }
        if self.store.history(self_key).len() >= max_entries {
            let _ = self.compact_expired_history_unlocked(self_key, at, retention_secs)?;
        }
        if self.store.history(self_key).len() >= max_entries {
            if !self.local_state.history_full {
                self.local_state.history_full = true;
                write_local_state(&self.local_path, &self.local_state)?;
                self.revision = self.revision.saturating_add(1);
            }
            return Ok(None);
        }
        if self.local_state.history_full {
            self.local_state.history_full = false;
            write_local_state(&self.local_path, &self.local_state)?;
            self.revision = self.revision.saturating_add(1);
        }
        let signed = build_history_entry(&self.store, self_key, at, subject, verb, outcome, sign);
        let raw = signed.encode();
        let ins = self
            .store
            .insert(&raw, self.verifier.as_ref())
            .map_err(|r| anyhow!("history entry refused: {}", r.as_str()))?;
        if let Inserted::New(_) = ins {
            // This device's own audit record: durable in the next batch, so
            // neither the exec it records nor the store's lock waits on the
            // disk for it (docs/design/access.md, section 6).
            self.loaded_log_offset +=
                append_object_log_as(&self.objects_path, &[raw.as_slice()], Durability::Batched)?;
            if self.loaded_log_ino.is_none() {
                self.loaded_log_ino = file_ino(&self.objects_path);
            }
            self.cached_store = Arc::new(self.store.clone());
            self.revision = self.revision.saturating_add(1);
        }
        Ok(Some(signed.hash()))
    }

    pub fn audit_and_record_peer_history(
        &mut self,
        peer: &DeviceKey,
        reported: Option<Head>,
        now: u64,
    ) -> Result<HistoryAudit> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        let (audit, changed) = self.audit_and_update_local_unlocked(peer, reported, now);
        if changed {
            write_local_state(&self.local_path, &self.local_state)?;
        }
        Ok(audit)
    }

    fn audit_and_update_local_unlocked(
        &mut self,
        peer: &DeviceKey,
        reported: Option<Head>,
        now: u64,
    ) -> (HistoryAudit, bool) {
        let pid = device_id(peer);
        let stored_head = self.local_state.held_heads.get(&pid);
        let held = stored_head.and_then(|s| s.to_head());
        let held_recorded_at = stored_head.map(|s| s.updated_at);
        let audit = audit_peer_history_at(
            &self.store,
            peer,
            held,
            held_recorded_at,
            reported,
            now,
            HISTORY_RETENTION_SECS,
        );
        let mut changed = match audit {
            HistoryAudit::Unchanged => false,
            HistoryAudit::Advanced(head) => {
                self.local_state
                    .held_heads
                    .insert(pid.clone(), StoredHead::from_head(head, now));
                true
            }
            HistoryAudit::Tampered { seq, kind } => {
                let after_time = self
                    .local_state
                    .held_heads
                    .get(&pid)
                    .map(|h| h.updated_at)
                    .or_else(|| latest_history_time(&self.store, peer));
                self.local_state.tamper_alerts.insert(
                    pid.clone(),
                    TamperAlert {
                        seq,
                        kind: kind.to_string(),
                        detected_at: now,
                        after_time,
                    },
                );
                true
            }
        };
        // An alert is evidence, and evidence can expire. A later audit that
        // finds no tampering, and whose contiguous chain covers the alerted
        // entry under a held head (that head's hash commits to everything
        // below it), shows the alert came from a transient gap (entries
        // arriving out of order), not a rewrite. A real rewrite keeps its
        // alert: the audit stays Tampered at or below the held head. An alert
        // at or above the held head stays too: nothing has verified it yet.
        if !matches!(audit, HistoryAudit::Tampered { .. }) {
            if let Some(alert) = self.local_state.tamper_alerts.get(&pid).map(|a| a.seq) {
                let links = self.store.history(peer);
                let held_now = self.local_state.held_heads.get(&pid).and_then(|s| s.to_head());
                let verified = held_now.is_some_and(|h| {
                    alert < h.len
                        && chain::prefix_head(&links).is_some_and(|tip| {
                            h.len <= tip.len && links.first().is_some_and(|f| f.seq <= alert)
                        })
                });
                if verified {
                    self.local_state.tamper_alerts.remove(&pid);
                    changed = true;
                }
            }
        }
        (audit, changed)
    }

    /// Append objects just inserted into the in-memory store to the log, and
    /// what a new object changes beside it.
    fn persist_inserted(&mut self, inserted: &[Hash]) -> Result<()> {
        if inserted.is_empty() {
            return Ok(());
        }
        let frames: Vec<Vec<u8>> = inserted.iter().filter_map(|h| self.store.get(h).map(|s| s.encode())).collect();
        let frame_refs: Vec<&[u8]> = frames.iter().map(|b| b.as_slice()).collect();
        // Objects that change no decision (another device's audit records,
        // as every served command's gossip brings) are durable in the next
        // batch, like this device's own; anything that can change a decision
        // is durable before the append returns. A gossip apply fsynced every
        // peer's history record, one per exec per device, under the store's
        // lock (docs/design/access.md, section 6).
        let durability = if inserted
            .iter()
            .filter_map(|h| self.store.get(h))
            .all(|s| !changes_decisions(s.object.kind()))
        {
            Durability::Batched
        } else {
            Durability::Now
        };
        self.loaded_log_offset += append_object_log_as(&self.objects_path, &frame_refs, durability)?;
        if self.loaded_log_ino.is_none() {
            self.loaded_log_ino = file_ino(&self.objects_path);
        }
        self.cached_store = Arc::new(self.store.clone());
        self.revision = self.revision.saturating_add(1);
        self.note_redeem_sights(inserted)?;
        self.retire_pairings_of_new_enrols(inserted)?;
        Ok(())
    }

    /// Record what a cut notice gives this device ([`cut_notice_takes`]),
    /// each object checked by the store's insert against what this store
    /// already holds. Nothing is answered: the link that carried it is
    /// closing. Same shape as [`Self::apply_gossip_verified`], so the receive
    /// loop publishes alike.
    pub fn apply_cut_notice(
        &mut self,
        self_key: Option<&DeviceKey>,
        msg: GossipMsg,
    ) -> Result<(GossipStep, Option<HistoryAudit>, bool)> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        let mut step = GossipStep::default();
        let (Some(me), GossipMsg::Objects { root, objects }) = (self_key, msg) else {
            return Ok((step, None, false));
        };
        if root != *self.store.root() {
            return Ok((step, None, false));
        }
        let before: BTreeSet<Hash> = self.store.iter().map(|(h, _)| *h).collect();
        let refs: Vec<&[u8]> = cut_notice_takes(&objects, me).into_iter().map(|b| b.as_slice()).collect();
        step.refused = self.store.insert_many(&refs, self.verifier.as_ref());
        step.inserted = self.store.iter().map(|(h, _)| *h).filter(|h| !before.contains(h)).collect();
        self.persist_inserted(&step.inserted)?;
        Ok((step, None, false))
    }

    fn apply_gossip_unlocked(
        &mut self,
        self_key: Option<&DeviceKey>,
        peer_key: Option<&DeviceKey>,
        scope: GossipPeerScope,
        msg: GossipMsg,
        now: u64,
    ) -> Result<(GossipStep, Option<HistoryAudit>)> {
        let heard = match &msg {
            GossipMsg::Fingerprint { fp, .. } => Some(Some(*fp)),
            GossipMsg::Delta { .. } => Some(None),
            _ => None,
        };
        let mut step = handle_gossip_msg(
            &mut self.store,
            self_key,
            scope,
            msg,
            self.verifier.as_ref(),
            now,
        );
        if let (Some(peer), Some(heard), true) = (peer_key, heard, step.exchange_valid) {
            self.answer_by_delta(self_key, peer, scope, heard, &mut step, now);
        }

        self.persist_inserted(&step.inserted)?;

        let mut audit = None;
        if scope == GossipPeerScope::OwnerEnrolled && step.exchange_valid {
            let mut local_dirty = false;
            // Liveness stamps are soft state: moved on disk once per period
            // at most (`LIVENESS_PERSIST_SECS`), not with every message.
            let period = crate::recv::store::LIVENESS_PERSIST_SECS;
            if now >= self.local_state.last_heard.saturating_add(period) {
                self.local_state.last_heard = now;
                local_dirty = true;
            }
            if let Some(pk) = peer_key {
                let id = device_id(pk);
                // On the effective clock, as every departure is judged.
                let (_, restamped) = self.restamp_seen_for_floor(self_key, now);
                local_dirty |= restamped;
                let heard = effective_now(now, &self.store, self_key, &self.local_state);
                if self.local_state.seen.get(&id).is_none_or(|t| heard >= t.saturating_add(period)) {
                    self.local_state.seen.insert(id, heard);
                    local_dirty = true;
                }
                let (res, audit_dirty) =
                    self.audit_and_update_local_unlocked(pk, step.peer_reported_head, now);
                audit = Some(res);
                local_dirty |= audit_dirty;
            }
            if local_dirty {
                write_local_state(&self.local_path, &self.local_state)?;
            }
        }

        Ok((step, audit))
    }

    /// Apply one incoming gossip message, persist new objects, and (for
    /// verified owner-enrolled peers only) advance `last_heard` and audit history.
    /// Steer a step's answer to `peer` by what the two last agreed on: a
    /// fingerprint equal to ours records the agreement; one that differs is
    /// answered with the delta in place of the buckets, and a delta with our
    /// own change, as [`delta_since_agreed`] decides.
    fn answer_by_delta(
        &mut self,
        self_key: Option<&DeviceKey>,
        peer: &DeviceKey,
        scope: GossipPeerScope,
        heard: Option<Hash>,
        step: &mut GossipStep,
        now: u64,
    ) {
        let visible: BTreeSet<Hash> = visible_hashes_at(&self.store, self_key, scope, now).into_iter().collect();
        let sorted: Vec<Hash> = visible.iter().copied().collect();
        let mine = gossip::fingerprint(&sorted);
        let root = *self.store.root();
        let sync = self.gossip_sync.entry(*peer).or_default();
        match heard {
            Some(fp) if fp == mine => {
                sync.agreed = Some(visible);
                sync.delta_for = None;
            }
            Some(_) => {
                let at = step.outgoing.iter().position(|m| matches!(m, GossipMsg::Buckets { .. }));
                if let Some(at) = at {
                    if let Some(hashes) = delta_since_agreed(sync, &visible, mine, false) {
                        step.outgoing[at] = GossipMsg::Delta { root, hashes };
                    }
                }
            }
            None => {
                // Our own change goes with the answer: in place of the
                // fingerprint, or ahead of the want for the peer's, so the
                // peer's want for ours is answered before the fingerprint
                // our applying its objects sends.
                if let Some(hashes) = delta_since_agreed(sync, &visible, mine, true) {
                    let delta = GossipMsg::Delta { root, hashes };
                    match step.outgoing.iter().position(|m| matches!(m, GossipMsg::Fingerprint { .. })) {
                        Some(at) => step.outgoing[at] = delta,
                        None => step.outgoing.insert(0, delta),
                    }
                }
            }
        }
    }

    pub fn apply_gossip(
        &mut self,
        self_key: Option<&DeviceKey>,
        peer_key: Option<&DeviceKey>,
        scope: GossipPeerScope,
        msg: GossipMsg,
        now: u64,
    ) -> Result<(GossipStep, Option<HistoryAudit>)> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        self.apply_gossip_unlocked(self_key, peer_key, scope, msg, now)
    }

    /// Apply one gossip message with this device's live, authenticated links
    /// recorded as heard now. A departure record carried in the message is
    /// judged on that evidence; without this it can arrive faster than the
    /// periodic `seen` snapshot and end a membership this device can still
    /// reach.
    pub fn apply_gossip_with_live_seen(
        &mut self,
        self_key: Option<&DeviceKey>,
        peer_key: &DeviceKey,
        msg: GossipMsg,
        live: &BTreeMap<[u8; 32], u64>,
        now: u64,
    ) -> Result<(GossipStep, Option<HistoryAudit>, bool)> {
        if msg.carries_left() && msg.root() == *self.store().root() {
            self.record_seen(self_key, live, now)?;
        }
        self.apply_gossip_verified(self_key, peer_key, msg, now)
    }

    /// Apply one incoming gossip message, automatically determining the peer's
    /// scope from the store (`OwnerEnrolled`, `KeyJoined`, or `Outsider`). If the
    /// exchange causes `peer_key` to become newly `OwnerEnrolled`, upgrades
    /// `last_heard`, audits history, and appends an `OwnerEnrolled` fingerprint
    /// message to `step.outgoing` so history syncs immediately.
    pub fn apply_gossip_verified(
        &mut self,
        self_key: Option<&DeviceKey>,
        peer_key: &DeviceKey,
        msg: GossipMsg,
        now: u64,
    ) -> Result<(GossipStep, Option<HistoryAudit>, bool)> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.refresh_unlocked()?;
        let scope = classify_peer_scope(&self.store, self_key, &self.local_state, peer_key, now);
        let was_enrolled = scope == GossipPeerScope::OwnerEnrolled;
        let (mut step, mut audit) =
            self.apply_gossip_unlocked(self_key, Some(peer_key), scope, msg, now)?;
        let mut became_enrolled = false;
        if !was_enrolled
            && !step.inserted.is_empty()
            && is_owner_enrolled(&self.store, self_key, &self.local_state, peer_key, now)
        {
            became_enrolled = true;
            let mut local_dirty = false;
            if now > self.local_state.last_heard {
                self.local_state.last_heard = now;
                local_dirty = true;
            }
            let id = device_id(peer_key);
            if self.local_state.seen.get(&id).is_none_or(|t| now > *t) {
                self.local_state.seen.insert(id, now);
                local_dirty = true;
            }
            let (res, audit_dirty) =
                self.audit_and_update_local_unlocked(peer_key, step.peer_reported_head, now);
            audit = Some(res);
            if local_dirty || audit_dirty {
                write_local_state(&self.local_path, &self.local_state)?;
            }
            if !step
                .outgoing
                .iter()
                .any(|m| matches!(m, GossipMsg::Fingerprint { .. }))
            {
                step.outgoing.push(make_fingerprint_msg(
                    &self.store,
                    self_key,
                    GossipPeerScope::OwnerEnrolled,
                    now,
                ));
            }
        }
        Ok((step, audit, became_enrolled))
    }

    pub fn bridge(
        &self,
        local_device: Option<&DeviceKey>,
        listening: BTreeMap<String, Ports>,
        interfaces: BTreeMap<String, Interfaces>,
        overlays: Vec<AccessPrefix>,
        clock_now: u64,
    ) -> BridgeOutput {
        let now = effective_now(clock_now, &self.store, local_device, &self.local_state);
        bridge_store(
            &self.store,
            local_device,
            &self.local_state,
            listening,
            interfaces,
            overlays,
            now,
        )
    }
}

fn read_local_state(path: &Path) -> Result<LocalState> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("corrupt access local state {}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(LocalState::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// THE writer of the local state file, and so of the state format: every
/// write stamps [`STATE_FORMAT`], whatever the struct held.
fn write_local_state(path: &Path, state: &LocalState) -> Result<()> {
    let stamped = LocalState { format: STATE_FORMAT, ..state.clone() };
    let raw = serde_json::to_string_pretty(&stamped)?;
    SecretFile::write_str(path, &raw)
        .with_context(|| format!("write {}", path.display()))
}

/// What [`PersistentAccessStore::open_shared`] compares: the identity of each
/// file a write changes (`None`: the file is not there).
pub(crate) type SharedFingerprint = [Option<(Option<u64>, u64, Option<std::time::SystemTime>)>; 4];

pub(crate) fn shared_fingerprint(config_dir: &Path) -> SharedFingerprint {
    let dir = config_dir.join(ACCESS_DIR);
    let one = |name: &str| {
        let path = dir.join(name);
        let meta = std::fs::metadata(&path).ok()?;
        Some((file_ino(&path), meta.len(), meta.modified().ok()))
    };
    [one(OBJECTS_LOG), one(LOG_GEN_FILE), one(LOCAL_FILE), one(ACTIVE_MARKER)]
}

/// Load a store's own log into `store`. Any refusal is corruption: the
/// caller bails with the index of the first refused object and its reason.
fn load_own_log<B: AsRef<[u8]>>(
    store: &mut Store,
    raws: &[B],
    verifier: &(dyn Verifier + Send + Sync),
) -> std::result::Result<(), (usize, tunlion_objects::Refusal)> {
    if raws.is_empty() {
        return Ok(());
    }
    note_verified(raws.len());
    let refs: Vec<&[u8]> = raws.iter().map(|b| b.as_ref()).collect();
    match store.insert_many(&refs, verifier).first() {
        Some(first) => Err(*first),
        None => Ok(()),
    }
}

/// The length tag that opens a group of frames in the object log: objects
/// written as one change (`insert_all_or_none`), all of them or none.
/// `[GROUP_TAG][count][count frames][sha256 of those frames' bytes]`.
const GROUP_TAG: u32 = u32::MAX;

/// What a scan of the object log's bytes found after its last whole entry.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LogTail {
    /// Every byte belongs to a whole entry.
    Clean,
    /// A frame or group the write did not finish (power loss): from `end`
    /// on, nothing counts, and a reopen cuts it off.
    Torn,
    /// Bytes that are no torn write: `why`.
    Corrupt(String),
}

/// The object log's entries in `buf`: every frame of every whole entry, in
/// order (a group's frames only when the whole group and its checksum are
/// there), where the whole entries end, and what follows them. One reader of
/// the format for the store, the format check and repair. Pure.
fn scan_log(buf: &[u8]) -> (Vec<std::ops::Range<usize>>, usize, LogTail) {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    // One frame at `at`: its range and where the next entry starts.
    let frame_at = |at: usize| -> Result<(std::ops::Range<usize>, usize), LogTail> {
        let Some(head) = buf.get(at..at + 4) else { return Err(LogTail::Torn) };
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if len == 0 || len > MAX_OBJECT {
            return Err(LogTail::Corrupt(format!("invalid frame length {len}")));
        }
        if buf.len() - (at + 4) < len {
            return Err(LogTail::Torn);
        }
        Ok((at + 4..at + 4 + len, at + 4 + len))
    };
    while pos < buf.len() {
        let Some(head) = buf.get(pos..pos + 4) else { return (frames, pos, LogTail::Torn) };
        if u32::from_be_bytes([head[0], head[1], head[2], head[3]]) != GROUP_TAG {
            match frame_at(pos) {
                Ok((r, next)) => {
                    frames.push(r);
                    pos = next;
                }
                Err(t) => return (frames, pos, t),
            }
            continue;
        }
        let Some(c) = buf.get(pos + 4..pos + 8) else { return (frames, pos, LogTail::Torn) };
        let count = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as usize;
        if count == 0 {
            return (frames, pos, LogTail::Corrupt("empty group".into()));
        }
        let mut at = pos + 8;
        let mut group = Vec::with_capacity(count);
        for _ in 0..count {
            match frame_at(at) {
                Ok((r, next)) => {
                    group.push(r);
                    at = next;
                }
                Err(t) => return (frames, pos, t),
            }
        }
        let Some(sum) = buf.get(at..at + 32) else { return (frames, pos, LogTail::Torn) };
        if digest::digest(&digest::SHA256, &buf[pos + 8..at]).as_ref() != sum {
            return (frames, pos, LogTail::Corrupt("group checksum mismatch".into()));
        }
        frames.extend(group);
        pos = at + 32;
    }
    (frames, pos, LogTail::Clean)
}

fn read_object_log_from(
    path: &Path,
    start_offset: u64,
    truncate_tail: bool,
) -> Result<(Vec<Vec<u8>>, u64, u64)> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(truncate_tail);
    let mut f = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), 0, 0)),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let file_len = f
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    if file_len < start_offset {
        bail!("corrupt access object log {}: log truncated externally", path.display());
    }
    if start_offset > 0 {
        f.seek(SeekFrom::Start(start_offset))?;
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;

    let (frames, end, tail) = scan_log(&buf);
    let mut truncated = 0u64;
    match tail {
        LogTail::Clean => {}
        // A write the process did not finish: cut it off, whole entries
        // stay (a group is one entry: all of it, or none).
        LogTail::Torn if truncate_tail => {
            truncated = (buf.len() - end) as u64;
            f.set_len(start_offset + end as u64)?;
            sync_all_sim(&f)?;
        }
        LogTail::Torn => bail!("corrupt access object log {}: truncated frame", path.display()),
        LogTail::Corrupt(why) => bail!("corrupt access object log {}: {why}", path.display()),
    }
    let out = frames.into_iter().map(|r| buf[r].to_vec()).collect();
    Ok((out, start_offset + end as u64, truncated))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairReport {
    pub kept_objects: usize,
    pub dropped_frames: usize,
    pub refused_objects: usize,
    pub root: Option<Hash>,
    pub active: bool,
    pub quarantine_path: Option<PathBuf>,
    pub local_quarantined: Option<PathBuf>,
    pub local_lost_fields: Vec<String>,
}

fn unique_backup_path(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let ts = now_utc_secs();
    let first = dir.join(format!("{stem}-{ts}.{ext}"));
    if !first.exists() {
        return first;
    }
    for i in 1..10_000 {
        let cand = dir.join(format!("{stem}-{ts}-{i}.{ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    dir.join(format!("{stem}-{ts}-fallback.{ext}"))
}

fn salvage_local_state_from_raw(raw: &[u8]) -> Result<(LocalState, Vec<String>)> {
    let v: Value = serde_json::from_slice(raw)
        .context("local.json is not valid JSON; cannot recover local switches")?;
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("local.json is not a JSON object; cannot recover local switches"))?;

    let mut st = LocalState::default();
    let mut lost = Vec::new();

    // Refuse recovery if any local refusal/exposure policy key (`never`,
    // `local_only`, `explicit_only`) is missing or has an invalid type so
    // repair can never silently turn local protections off.
    let Some(never_val) = obj.get("never") else {
        bail!("local.json is missing `never` field; refusing to clear local switches");
    };
    st.never = serde_json::from_value(never_val.clone())
        .context("local.json has corrupt `never` field; refusing to clear local switches")?;

    let Some(local_only_val) = obj.get("local_only") else {
        bail!("local.json is missing `local_only` field; refusing to clear local switches");
    };
    st.local_only = local_only_val
        .as_bool()
        .ok_or_else(|| anyhow!("local.json has corrupt `local_only` field"))?;

    let Some(explicit_only_val) = obj.get("explicit_only") else {
        bail!("local.json is missing `explicit_only` field; refusing to clear local switches");
    };
    st.explicit_only = serde_json::from_value(explicit_only_val.clone())
        .context("local.json has corrupt `explicit_only` field")?;

    match obj.get("root").and_then(|r| serde_json::from_value::<Option<String>>(r.clone()).ok()) {
        Some(r) => st.root = r,
        None => lost.push("root".to_string()),
    }
    match obj.get("last_heard").and_then(|x| x.as_u64()) {
        Some(ts) => st.last_heard = ts,
        None => lost.push("last_heard".to_string()),
    }
    match obj
        .get("held_heads")
        .and_then(|x| serde_json::from_value::<BTreeMap<String, StoredHead>>(x.clone()).ok())
    {
        Some(h) => st.held_heads = h,
        None => lost.push("held_heads".to_string()),
    }
    match obj
        .get("tamper_alerts")
        .and_then(|x| serde_json::from_value::<BTreeMap<String, TamperAlert>>(x.clone()).ok())
    {
        Some(a) => st.tamper_alerts = a,
        None => lost.push("tamper_alerts".to_string()),
    }
    if let Some(b) = obj.get("setup_complete").and_then(|x| x.as_bool()) {
        st.setup_complete = b;
    }
    Ok((st, lost))
}

fn append_length_prefixed(buf: &mut Vec<u8>, payload: &[u8]) {
    if let Ok(len) = u32::try_from(payload.len()) {
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(payload);
    }
}

/// Scan `<config_dir>/access/objects.log` and rewrite it atomically using only
/// verified, store-accepted objects, quarantining corrupt/refused frames and
/// corrupt `local.json`. Never removes an existing `active` marker and never
/// activates a store that did not already finish setup.
pub fn repair_store(
    config_dir: &Path,
    self_key: &DeviceKey,
    verifier: &dyn Verifier,
) -> Result<RepairReport> {
    let dir = config_dir.join(ACCESS_DIR);
    let lock_path = dir.join(LOCK_FILE);
    let objects_path = dir.join(OBJECTS_LOG);
    let local_path = dir.join(LOCAL_FILE);
    let active_path = dir.join(ACTIVE_MARKER);

    let _lock = AccessLock::acquire(&lock_path)
        .with_context(|| format!("lock {}", lock_path.display()))?;
    let was_active = active_path.exists();

    let mut local_quarantined = None;
    let mut local_lost_fields = Vec::new();
    let mut local_state = match read_local_state(&local_path) {
        Ok(ls) => ls,
        Err(orig_err) => {
            let raw_local = fs::read(&local_path)
                .with_context(|| format!("read corrupt {}", local_path.display()))?;
            let q_path = unique_backup_path(&dir, "local.json.corrupt", "bak");
            SecretFile::write(&q_path, &raw_local)
                .with_context(|| format!("quarantine corrupt local state to {}", q_path.display()))?;
            local_quarantined = Some(q_path.clone());
            match salvage_local_state_from_raw(&raw_local) {
                Ok((salvaged, lost)) => {
                    local_lost_fields = lost;
                    salvaged
                }
                Err(salvage_err) => {
                    bail!(
                        "corrupt local state quarantined at {} ({salvage_err}; orig: {orig_err}); store stays fail-closed",
                        q_path.display()
                    );
                }
            }
        }
    };
    let mut root = local_state.root_hash().ok().flatten();

    let raw_bytes = match fs::read(&objects_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("read {}", objects_path.display())),
    };

    let mut valid_frames: Vec<Vec<u8>> = Vec::new();
    let mut dropped_frames = 0usize;
    let mut quarantined_bytes: Vec<u8> = Vec::new();
    let (frames, end, tail) = scan_log(&raw_bytes);
    if tail != LogTail::Clean {
        // What follows the last whole entry (a torn or corrupt tail, a group
        // that is not whole) is quarantined as one piece.
        dropped_frames += 1;
        append_length_prefixed(&mut quarantined_bytes, &raw_bytes[end..]);
    }
    for r in frames {
        let frame = &raw_bytes[r];
        match Signed::decode(frame) {
            Ok(signed) if signed.verify_signature(verifier).is_ok() => {
                if root.is_none() {
                    if let Object::Genesis { cred } = &signed.object {
                        root = Some(tunlion_objects::owner_fingerprint(&cred.key));
                    }
                }
                valid_frames.push(frame.to_vec());
            }
            _ => {
                dropped_frames += 1;
                append_length_prefixed(&mut quarantined_bytes, frame);
            }
        }
    }

    let root_hash = root.unwrap_or([0u8; 32]);
    let mut store = Store::new(root_hash);
    let mut refused_objects = 0usize;
    if !valid_frames.is_empty() {
        let refs: Vec<&[u8]> = valid_frames.iter().map(|b| b.as_slice()).collect();
        let refused = store.insert_many(&refs, verifier);
        refused_objects = refused.len();
        for (idx, _) in refused {
            if let Some(frame) = valid_frames.get(idx) {
                append_length_prefixed(&mut quarantined_bytes, frame);
            }
        }
        dropped_frames += refused_objects;
    }

    let quarantine_path = if !quarantined_bytes.is_empty() {
        let q_path = unique_backup_path(&dir, "quarantine", "log");
        SecretFile::write(&q_path, &quarantined_bytes)
            .with_context(|| format!("write quarantine log {}", q_path.display()))?;
        Some(q_path)
    } else {
        None
    };

    let valid_store = store.of_kind(Kind::Genesis).next().is_some()
        && store.of_kind(Kind::Mesh).next().is_some()
        && (store_has_enrol(&store, self_key)
            || store.of_kind(Kind::Redeem).any(
                |(_, s)| matches!(s.object, Object::Redeem { device, .. } if device == *self_key),
            ));

    if was_active && !valid_store {
        bail!(
            "cannot recover genesis, mesh, and self enrolment from {} (kept {} quarantined frames); store remains fail-closed. Restore from a mesh peer or run `tunlion reset` then `tunlion setup`",
            objects_path.display(),
            dropped_frames
        );
    }

    if !valid_frames.is_empty() {
        local_state.set_root_hash(root_hash);
    }
    let mut accepted_bytes = Vec::new();
    for (_, s) in store.iter() {
        append_length_prefixed(&mut accepted_bytes, &s.encode());
    }
    SecretFile::write(&objects_path, &accepted_bytes)
        .with_context(|| format!("rewrite {}", objects_path.display()))?;
    bump_log_gen(&dir.join(LOG_GEN_FILE), &dir)?;
    local_state.history_full = false;
    if was_active {
        local_state.setup_complete = true;
    }
    write_local_state(&local_path, &local_state)?;

    #[cfg(unix)]
    if let Ok(dir_f) = File::open(&dir) {
        let _ = sync_all_sim(&dir_f);
    }

    Ok(RepairReport {
        kept_objects: store.len(),
        dropped_frames,
        refused_objects,
        root: valid_store.then_some(root_hash),
        active: was_active,
        quarantine_path,
        local_quarantined,
        local_lost_fields,
    })
}

/// Validate a join bundle for `self_key`. Fails closed with no files
/// written unless Genesis verifies with `owner_fingerprint(cred.key) == expected_root`,
/// Mesh exists, and a self `Enrol` object exists for `self_key`.
fn validate_join_bundle(
    self_key: &DeviceKey,
    expected_root: Hash,
    objects: &[Vec<u8>],
    now: u64,
    verifier: &dyn Verifier,
) -> Result<Store> {
    let mut mem = Store::new(expected_root);
    let capped: Vec<&[u8]> = objects
        .iter()
        .take(MAX_STORE_OBJECTS)
        .map(|b| b.as_slice())
        .collect();
    let _ = mem.insert_many(&capped, verifier);
    let _ = mem.insert_many(&capped, verifier);

    let has_matching_genesis = mem.of_kind(Kind::Genesis).any(|(_, s)| {
        matches!(&s.object, Object::Genesis { cred } if tunlion_objects::owner_fingerprint(&cred.key) == expected_root)
    });
    if !has_matching_genesis {
        bail!("genesis fingerprint does not match join code");
    }
    if mem.of_kind(Kind::Mesh).next().is_none() {
        bail!("mesh object missing from join bundle");
    }
    // Not just an Enrol naming this device: one the engine counts (signed by
    // a live credential of this mesh, within the mesh's lifetime, not cut).
    if !is_owner_enrolled(&mem, Some(self_key), &LocalState::default(), self_key, now) {
        bail!("the join bundle does not enrol this device with owner proof");
    }
    Ok(mem)
}

fn activate_validated_join_bundle(
    config_dir: &Path,
    self_key: &DeviceKey,
    expected_root: Hash,
    mem: &Store,
    now: u64,
) -> Result<PersistentAccessStore> {
    let mut ps = PersistentAccessStore::open_with_verifier(config_dir, Arc::new(OwnerVerifier::tunlion()))?;
    ps.set_root_cas(expected_root)?;
    let frames: Vec<Vec<u8>> = mem.iter().map(|(_, s)| s.encode()).collect();
    let _ = ps.insert_many_raw(&frames)?;
    if now > 0 {
        ps.record_heard(now)?;
    }
    ps.mark_setup_complete_and_activate(self_key)?;
    Ok(ps)
}

/// Validate a join bundle and activate it on disk, replacing any stale
/// non-owner access store files (`objects.log`, `local.json`, `active`) once
/// the new bundle verifies for `self_key`. Refuses if this device holds an
/// owner-device key in `access/`.
pub fn replace_from_join_bundle(
    config_dir: &Path,
    self_key: &DeviceKey,
    expected_root: Hash,
    objects: &[Vec<u8>],
    now: u64,
    verifier: &dyn Verifier,
) -> Result<PersistentAccessStore> {
    let access_dir = config_dir.join(ACCESS_DIR);
    if matches!(
        crate::owner_authority::owner_authority(config_dir),
        crate::owner_authority::OwnerAuthority::OwnerDevice
            | crate::owner_authority::OwnerAuthority::PasskeyHere
    ) {
        bail!("this device holds an owner key; refusing to replace its access store");
    }
    let mem = validate_join_bundle(self_key, expected_root, objects, now, verifier)?;
    for name in [OBJECTS_LOG, LOCAL_FILE, ACTIVE_MARKER] {
        let path = access_dir.join(name);
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
    }
    activate_validated_join_bundle(config_dir, self_key, expected_root, &mem, now)
}

fn read_log_gen(path: &Path) -> Result<u64> {
    match fs::read_to_string(path) {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .with_context(|| format!("corrupt access log generation {}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn bump_log_gen(path: &Path, dir: &Path) -> Result<u64> {
    let next = read_log_gen(path)?.saturating_add(1);
    SecretFile::write_str(path, &format!("{next}\n"))
        .with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    if let Ok(dir_f) = File::open(dir) {
        let _ = sync_all_sim(&dir_f);
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(next)
}

#[cfg(unix)]
fn file_ino(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| m.ino())
}

#[cfg(not(unix))]
fn file_ino(_path: &Path) -> Option<u64> {
    None
}

fn append_object_log(path: &Path, frames: &[&[u8]]) -> Result<u64> {
    append_object_log_as(path, frames, Durability::Now)
}

/// When an append reaches the disk.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Durability {
    /// Before the append returns: an object that can change a decision.
    Now,
    /// In the next batch ([`HISTORY_SYNC_BATCH`]): this device's own audit
    /// records, which nothing waits on.
    Batched,
}

/// How long a batched append may wait to be made durable. The records of a
/// box that loses power within it are lost; a crash of the daemon alone
/// loses nothing (the kernel holds the write). docs/design/access.md, section 6.
pub const HISTORY_SYNC_BATCH: std::time::Duration = std::time::Duration::from_millis(250);

/// Object logs written past their last fsync, made durable by the batch
/// writer ([`flush_batched_appends`]).
static UNSYNCED_LOGS: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Wakes the batch writer.
static BATCH_WRITER: std::sync::OnceLock<std::sync::mpsc::Sender<()>> = std::sync::OnceLock::new();

fn note_batched_append(path: &Path) {
    UNSYNCED_LOGS.lock().unwrap_or_else(|e| e.into_inner()).insert(path.to_path_buf());
    let tx = BATCH_WRITER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let _ = std::thread::Builder::new().name("history-sync".into()).spawn(move || {
            while rx.recv().is_ok() {
                // One fsync for every append of the batch.
                std::thread::sleep(HISTORY_SYNC_BATCH);
                while rx.try_recv().is_ok() {}
                flush_batched_appends();
            }
        });
        tx
    });
    let _ = tx.send(());
}

/// Make every batched append durable now: the batch writer's step, and what
/// a sender of objects runs first, so an object leaves this device only once
/// it is on its disk. Needs no store lock: an fsync of the log covers every
/// write made to it before.
pub fn flush_batched_appends() {
    let paths = std::mem::take(&mut *UNSYNCED_LOGS.lock().unwrap_or_else(|e| e.into_inner()));
    for path in paths {
        if let Ok(f) = File::open(&path) {
            let _ = sync_all_sim(&f);
        }
    }
}

fn append_object_log_as(path: &Path, frames: &[&[u8]], durability: Durability) -> Result<u64> {
    if frames.is_empty() {
        return Ok(0);
    }
    let batch = frame_bytes(frames)?;
    write_log_bytes(path, &batch, durability)
}

/// `frames` as the log writes them: each length-prefixed, in order.
fn frame_bytes(frames: &[&[u8]]) -> Result<Vec<u8>> {
    let total: usize = frames.iter().map(|r| 4 + r.len()).sum();
    let mut batch = Vec::with_capacity(total);
    for raw in frames {
        let len: u32 = raw
            .len()
            .try_into()
            .map_err(|_| anyhow!("object exceeds u32 length"))?;
        batch.extend_from_slice(&len.to_be_bytes());
        batch.extend_from_slice(raw);
    }
    Ok(batch)
}

/// Append `frames` as ONE group ([`GROUP_TAG`]), in the given order, durable
/// before it returns: a reopen reads all of them or, when the write was torn,
/// none ([`scan_log`]).
fn append_object_group(path: &Path, frames: &[&[u8]]) -> Result<u64> {
    if frames.is_empty() {
        return Ok(0);
    }
    let body = frame_bytes(frames)?;
    let count: u32 = frames.len().try_into().map_err(|_| anyhow!("too many objects in one change"))?;
    let mut group = Vec::with_capacity(8 + body.len() + 32);
    group.extend_from_slice(&GROUP_TAG.to_be_bytes());
    group.extend_from_slice(&count.to_be_bytes());
    group.extend_from_slice(&body);
    group.extend_from_slice(digest::digest(&digest::SHA256, &body).as_ref());
    write_log_bytes(path, &group, Durability::Now)
}

#[cfg(test)]
thread_local! {
    /// Tests: the next log write fails, as a full disk makes it.
    static FAIL_NEXT_LOG_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Append `batch` (already framed) to the log at `path`.
fn write_log_bytes(path: &Path, batch: &[u8], durability: Durability) -> Result<u64> {
    if let Some(parent) = path.parent() {
        crate::recv::store::create_private_dir_all(parent)?;
    }
    #[cfg(test)]
    if FAIL_NEXT_LOG_WRITE.with(|f| f.replace(false)) {
        bail!("write {}: no space left on device", path.display());
    }
    let was_new = !path.exists();
    #[allow(unused_mut)]
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).with_context(|| format!("open {}", path.display()))?;
    f.write_all(batch)?;
    f.flush()?;
    // A new log is made durable at once (with its directory entry); after
    // that, a batched append waits for the batch.
    if durability == Durability::Batched && !was_new && !cfg!(feature = "sim") {
        note_batched_append(path);
        return Ok(batch.len() as u64);
    }
    #[cfg(test)]
    LOG_FSYNCS.with(|n| n.set(n.get() + 1));
    sync_all_sim(&f)?;
    #[cfg(unix)]
    if was_new {
        if let Some(parent) = path.parent() {
            if let Ok(dir_f) = File::open(parent) {
                let _ = sync_all_sim(&dir_f);
            }
        }
    }
    Ok(batch.len() as u64)
}

// ---- Tests -----------------------------------------------------------------

#[cfg(test)]
mod release_removed_names_tests {
    use super::*;

    /// A removed device keeps its name while no other device holds it, and
    /// gives it up to a device given the same name since: the name then
    /// resolves to that device alone.
    #[test]
    fn a_removed_device_gives_its_name_up_to_the_device_that_takes_it() {
        let (gone, new, other) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let removed: BTreeSet<DeviceKey> = [gone].into();
        let mut names: BTreeMap<DeviceKey, String> = [(gone, "dev-c".to_string()), (other, "dev-d".to_string())].into();
        release_removed_names(&mut names, &removed);
        assert_eq!(names.get(&gone).map(String::as_str), Some("dev-c"), "kept while no one holds it");
        names.insert(new, "dev-c".to_string());
        release_removed_names(&mut names, &removed);
        assert_eq!(names.get(&gone), None);
        assert_eq!(names.get(&new).map(String::as_str), Some("dev-c"));
        assert_eq!(names.get(&other).map(String::as_str), Some("dev-d"));
    }
}

#[cfg(test)]
mod given_name_tests {
    use super::*;

    fn h(n: u8) -> Hash {
        [n; 32]
    }

    /// The name is the signed state's: the Enrol names the device, a newer
    /// Rename replaces it, the newest wins, and a device the owner has not
    /// enrolled has none, whatever the objects say.
    #[test]
    fn a_device_name_comes_from_its_enrol_and_the_newest_rename() {
        let (a, b, c) = ([0xa1; 32], [0xb2; 32], [0xc3; 32]);
        let enrols = vec![(h(1), a, "dovm".to_string()), (h(2), b, "build-1".to_string()), (h(3), c, "ghost".to_string())];
        let renames = vec![(h(9), a, "server".to_string(), 10), (h(8), a, "older".to_string(), 5)];
        let got = given_names(&[a, b], enrols, renames);
        assert_eq!(got.get(&a).map(String::as_str), Some("server"), "the newest rename holds");
        assert_eq!(got.get(&b).map(String::as_str), Some("build-1"), "the Enrol's name stands with no rename");
        assert_eq!(got.get(&c), None, "a device that is not enrolled has no name");
    }

    /// One name, one device: a name another device holds is made distinct by
    /// the device's key, and a device may keep the name it already holds.
    #[test]
    fn a_name_belongs_to_one_device() {
        let (a, b) = ([0xa1; 32], [0xb2; 32]);
        let mut taken = BTreeMap::new();
        taken.insert(a, "dovm".to_string());
        assert_eq!(unique_device_name(&taken, &a, "dovm"), "dovm");
        assert_eq!(unique_device_name(&taken, &b, "dovm"), "dovm-b2b2");
        assert_eq!(unique_device_name(&taken, &b, "build-1"), "build-1");
    }
}

#[cfg(test)]
mod servable_name_tests {
    use super::*;

    /// Every name the deriver or the clash rule produces is one the mesh serves.
    #[test]
    fn every_derived_name_is_servable() {
        let key = [0x1a; 32];
        for want in ["b", "B", "localhost", "ip6-loopback", "12345", "laptop", "home-box"] {
            let n = servable_name(&want.to_ascii_lowercase(), &key);
            assert!(crate::dns::servable(&n), "{want} -> {n}");
            let u = unique_device_name(&BTreeMap::new(), &key, &want.to_ascii_lowercase());
            assert!(crate::dns::servable(&u), "{want} -> {u}");
        }
        assert_eq!(servable_name("localhost", &key), "localhost-1a1a");
        assert_eq!(servable_name("laptop", &key), "laptop");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_access::{Reason, Service};
    use tunlion_objects::{authkey_seed, owner_fingerprint, CredKind, Credential};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    /// The daemon's own lock holds are never "another process": an admission
    /// refuses while another process holds the store lock, so a false "held"
    /// here refused the daemon's own peers as "this device does not know
    /// yours" (dovm's `exec mac`, 2026-12-19, the Mac on 638fb237). The
    /// probe read the in-process count, then tried the lock: a thread of
    /// this process that took the lock between the two (or still held it
    /// after uncounting itself on release) read as another process.
    #[test]
    fn this_process_holding_the_lock_is_never_another_process() {
        let dir = TempDir::new("lock-probe-race");
        let lock = dir.0.join(ACCESS_DIR).join(LOCK_FILE);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let (lock, stop) = (lock.clone(), stop.clone());
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let held = AccessLock::acquire(&lock).expect("in-process writer");
                        drop(held);
                    }
                })
            })
            .collect();
        let mut false_held = 0;
        for _ in 0..20_000 {
            if held_by_another_process(dir.0.as_path()) {
                false_held += 1;
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for w in writers {
            w.join().unwrap();
        }
        assert_eq!(false_held, 0, "this process's own lock read as another process's {false_held} times");
    }

    /// One verified read serves every reader until a write changes the files:
    /// the second `open_shared` is the same store (no second read), and a write
    /// by anyone makes the next one a fresh read that sees it.
    #[test]
    fn a_shared_read_is_reused_until_a_write_changes_the_files() {
        let dir = TempDir::new("shared-read");
        let mut writer = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        writer.set_root([1u8; 32]).unwrap();

        let before = opens_in_process();
        let first = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap();
        let second = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap();
        assert!(Arc::ptr_eq(&first, &second), "no write between: the same store");
        assert_eq!(opens_in_process() - before, 1, "one read for both");

        writer.set_root([2u8; 32]).unwrap();
        let third = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap();
        assert!(!Arc::ptr_eq(&first, &third), "a write: a new read");
        assert_eq!(opens_in_process() - before, 1, "only the local state changed: the verified objects are kept");
        assert_ne!(first.local_state().root_hash().unwrap(), third.local_state().root_hash().unwrap());
    }

    /// A write by another handle (another process opens the same files) is seen
    /// by the very next `open_shared`, for the object log and for `local.json`:
    /// the shared read validates by the files' identity, so an append in place
    /// (same inode, the log only longer) and a rewrite of the local state both
    /// move it, with no wait and no hashing. Twenty appends, each read
    /// straight after, none stale.

    /// A store that does not open is refused once per state of its files,
    /// never read and verified again by each reader until they change. 0.9.8
    /// on build-1 (2026-12-27) could not open its store and read and verified
    /// the whole log (4245 objects) for every reader: 11 times for one
    /// `tunlion devices` (7.6 s against 0.5 s), a lan dial plan job held the
    /// store lane 37 s, and the loop went 8.6 s between passes.
    #[test]
    fn a_refused_store_is_refused_once_until_its_files_change() {
        let dir = TempDir::new("shared-refused");
        PersistentAccessStore::open(dir.0.as_path()).unwrap().set_root([1u8; 32]).unwrap();
        let log = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        fs::write(&log, [0u8, 0, 0, 0]).unwrap();

        let before = opens_in_process();
        let first = PersistentAccessStore::open_shared(dir.0.as_path()).err().expect("a zero-length frame is corrupt");
        let second = PersistentAccessStore::open_shared(dir.0.as_path()).err().expect("still corrupt");
        assert_eq!(first.to_string(), second.to_string(), "the same refusal");
        assert_eq!(opens_in_process() - before, 1, "one read for both refusals");

        fs::write(&log, b"").unwrap();
        assert!(PersistentAccessStore::open_shared(dir.0.as_path()).is_ok(), "the files changed: read again");
        assert_eq!(opens_in_process() - before, 2);
    }

    #[test]
    fn a_write_by_another_handle_is_seen_by_the_next_shared_read() {
        let dir = TempDir::new("shared-fresh");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let cred = |key| Credential { kind: CredKind::Phrase, key, label: "k".into(), held_on: None };
        let mut other = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        other.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        other.insert_signed(&sign_phrase(&phrase, Object::Genesis { cred: cred(phrase_pk.clone()) })).unwrap();
        other.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 3600, until: None })).unwrap();

        let log = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let inode = file_ino(&log);
        let enrols = |ps: &PersistentAccessStore| ps.store().of_kind(Kind::Enrol).count();
        assert_eq!(enrols(&PersistentAccessStore::open_shared(dir.0.as_path()).unwrap()), 0);

        for n in 1..=20usize {
            let (_, dev) = gen_ed25519();
            other.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev, until: None, name: None })).unwrap();
            assert_eq!(file_ino(&log), inode, "append {n}: the log was appended to in place, not replaced");
            let seen = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap();
            assert_eq!(enrols(&seen), n, "append {n}: the shared read missed a write made just before it");
        }

        // local.json: a rewrite by another handle shows at once, in the same second.
        let before = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap().local_state().departed_at;
        assert_eq!(before, None);
        other.update_local_settings(|l| l.departed_at = Some(1234)).unwrap();
        let after = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap().local_state().departed_at;
        assert_eq!(after, Some(1234), "a local-state write by another handle was not seen");
    }

    /// A change to the object log verifies only what was appended: a store
    /// this process already verified is brought forward, never read and
    /// verified whole again. Twenty appends by another handle, each read
    /// straight after: no second full read, and exactly the twenty new
    /// objects verified. Before, each append made the next shared read open
    /// and verify the whole log (the daemon's idle spin on a fleet whose log
    /// moves).
    #[test]
    fn an_append_verifies_only_the_appended_objects() {
        let dir = TempDir::new("shared-append");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let cred = |key| Credential { kind: CredKind::Phrase, key, label: "k".into(), held_on: None };
        let mut other = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        other.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        other.insert_signed(&sign_phrase(&phrase, Object::Genesis { cred: cred(phrase_pk.clone()) })).unwrap();
        other.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 3600, until: None })).unwrap();
        for _ in 0..10 {
            let (_, dev) = gen_ed25519();
            other.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev, until: None, name: None })).unwrap();
        }
        let first = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap();
        assert_eq!(first.store().of_kind(Kind::Enrol).count(), 10);

        let (opens, verified) = (opens_in_process(), objects_verified_in_process());
        for n in 1..=20usize {
            let (_, dev) = gen_ed25519();
            other.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev, until: None, name: None })).unwrap();
            let seen = PersistentAccessStore::open_shared(dir.0.as_path()).unwrap();
            assert_eq!(seen.store().of_kind(Kind::Enrol).count(), 10 + n, "append {n} not seen");
        }
        assert_eq!(opens_in_process() - opens, 0, "an append made a shared read open the whole store again");
        assert_eq!(objects_verified_in_process() - verified, 20, "only the twenty appended objects are verified");

        // Nothing changed: nothing is read or verified.
        let verified = objects_verified_in_process();
        for _ in 0..50 {
            PersistentAccessStore::open_shared(dir.0.as_path()).unwrap();
        }
        assert_eq!(objects_verified_in_process() - verified, 0, "an unchanged store was verified again");
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n: u64 = {
                let mut b = [0u8; 8];
                getrandom::getrandom(&mut b).unwrap();
                u64::from_le_bytes(b)
            };
            let p = std::env::temp_dir().join(format!("tunlion-access-store-{label}-{n}"));
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn gen_ed25519() -> (Ed25519KeyPair, [u8; 32]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pub_bytes)
    }

    fn sign_ed(kp: &Ed25519KeyPair, obj: Object) -> Signed {
        let pk = PublicKey::ed25519(kp.public_key().as_ref().try_into().unwrap());
        Signed::sign(obj, pk, |m| kp.sign(m).as_ref().to_vec())
    }

    fn sign_phrase(phrase: &RecoveryPhrase, obj: Object) -> Signed {
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        Signed::sign(obj, pk, |m| sk.sign(m).to_vec())
    }

    /// A rename signed after another holds on every device, even in the same
    /// second and whatever order the two hashes fall in. The owner renamed
    /// dev-c to dev-c-r1 and then to dev-c-r2 within one second; both were
    /// dated that second and the tie went by hash, so every device, the owner
    /// included, kept dev-c-r1 (mesh-matrix fuzz, netns/root seed 1061).
    #[test]
    fn a_rename_signed_after_another_holds_within_one_second() {
        let dir = TempDir::new("rename-same-second");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, srv) = gen_ed25519();
        let (_, c) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: srv, until: None, name: Some("srv".into()) },
            Object::Enrol { device: c, until: None, name: Some("dev-c".into()) },
        ] {
            ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
        }
        let rename = |ps: &PersistentAccessStore, want: &str| {
            crate::owner_plan::rename_object(ps.store(), &BTreeMap::new(), c, want, 100).unwrap()
        };
        let at = |o: &Object| match o {
            Object::Rename { at, .. } => *at,
            _ => unreachable!("rename_object makes a Rename"),
        };
        let first = rename(&ps, "dev-c-r1");
        ps.insert_signed(&sign_phrase(&phrase, first.clone())).unwrap();
        let second = rename(&ps, "dev-c-r2");
        for (h1, h2) in [([1u8; 32], [2u8; 32]), ([2u8; 32], [1u8; 32])] {
            let renames = vec![(h1, c, "dev-c-r1".to_string(), at(&first)), (h2, c, "dev-c-r2".to_string(), at(&second))];
            let got = given_names(&[c], Vec::new(), renames);
            assert_eq!(got.get(&c).map(String::as_str), Some("dev-c-r2"), "the later rename holds, hashes {h1:?} {h2:?}");
        }
        ps.insert_signed(&sign_phrase(&phrase, second)).unwrap();
        let names = owner_given_names(ps.store(), Some(&srv), ps.local_state(), 100);
        assert_eq!(names.get(&c).map(String::as_str), Some("dev-c-r2"));
    }

    /// One name per device: the name a device answers as
    /// ([`crate::device_name::my_name`], its `name` setting beside it) is the
    /// name a second device lists it by, before a rename and after one. The
    /// 2027-01-01 fault: the Mac's setting said `mac` while every other device
    /// listed the signed `macs-macbook-pro`; a setting alone never forks the
    /// name, a rename is the signed object both devices read.
    #[test]
    fn the_name_a_device_answers_as_is_the_one_another_lists() {
        let (mac_dir, dovm_dir) = (TempDir::new("own-name-mac"), TempDir::new("own-name-dovm"));
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, mac) = gen_ed25519();
        let (_, dovm) = gen_ed25519();
        let mut on_mac = PersistentAccessStore::open(&mac_dir.0).unwrap();
        let mut on_dovm = PersistentAccessStore::open(&dovm_dir.0).unwrap();
        let both = |a: &mut PersistentAccessStore, b: &mut PersistentAccessStore, signed: &Signed| {
            a.insert_signed(signed).unwrap();
            b.insert_signed(signed).unwrap();
        };
        on_mac.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        on_dovm.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: mac, until: None, name: Some("macs-macbook-pro".into()) },
            Object::Enrol { device: dovm, until: None, name: Some("dovm".into()) },
        ] {
            both(&mut on_mac, &mut on_dovm, &sign_phrase(&phrase, o));
        }
        let answers_as = |ps: &PersistentAccessStore, setting: Option<&str>| {
            let signed = owner_given_names(ps.store(), Some(&mac), ps.local_state(), 100).remove(&mac);
            crate::device_name::my_name(signed.as_deref(), setting, "Macs-MacBook-Pro", Some(&mac))
        };
        let listed = |ps: &PersistentAccessStore| owner_given_names(ps.store(), Some(&dovm), ps.local_state(), 100).remove(&mac);
        // The setting changed on its own: the Mac still answers as the signed name.
        assert_eq!(answers_as(&on_mac, Some("mac")), "macs-macbook-pro");
        assert_eq!(listed(&on_dovm).as_deref(), Some("macs-macbook-pro"));
        // The rename, the one way the name changes, reaches the other device.
        let rename = crate::owner_plan::rename_object(on_mac.store(), &BTreeMap::new(), mac, "mac", 100).unwrap();
        both(&mut on_mac, &mut on_dovm, &sign_phrase(&phrase, rename));
        assert_eq!(answers_as(&on_mac, Some("mac")), "mac");
        assert_eq!(listed(&on_dovm).as_deref(), Some("mac"));
        assert_eq!(answers_as(&on_mac, None), listed(&on_dovm).unwrap(), "one name, whatever the setting holds");
    }

    /// A passkey signature with a touch alone (no user verification) is
    /// refused when the store loads its own log, like any invalid
    /// signature: the store does not open. The same object signed with
    /// verification loads, and a broken signature is corruption too.
    #[test]
    fn a_stored_touch_only_passkey_signature_refuses_the_load() {
        use base64::Engine as _;
        use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        use sha2::{Digest as _, Sha256};
        use tunlion_owner_proof::webauthn::{Assertion, RelyingParty, UserCheck, TUNLION_RP_ID};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let un = kp.public_key().as_ref();
        let mut compressed = vec![if un[64] & 1 == 1 { 0x03 } else { 0x02 }];
        compressed.extend_from_slice(&un[1..33]);
        let passkey = PublicKey { alg: Alg::P256, key: compressed };
        let by_passkey = |obj: Object, flags: u8| {
            let sb = Signed::sign(obj.clone(), passkey.clone(), |_| Vec::new()).signing_bytes();
            let cdj = serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.get",
                "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tunlion_owner_proof::challenge(&sb)),
                "origin": format!("https://{TUNLION_RP_ID}"),
                "crossOrigin": false,
            }))
            .unwrap();
            let mut ad = Sha256::digest(TUNLION_RP_ID.as_bytes()).to_vec();
            ad.push(flags);
            ad.extend_from_slice(&0u32.to_be_bytes());
            let mut m = ad.clone();
            m.extend_from_slice(&Sha256::digest(&cdj));
            let sig = kp.sign(&rng, &m).unwrap().as_ref().to_vec();
            let enc = Assertion { authenticator_data: ad, client_data_json: cdj, signature: sig }.encode().unwrap();
            Signed { object: obj, signer: passkey.clone(), sig: enc }
        };

        let dir = TempDir::new("touch-only");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, dev) = gen_ed25519();
        {
            let mut ps = PersistentAccessStore::open(dir.0.as_path()).unwrap();
            ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
            let cred = |kind, key| Credential { kind, key, label: "k".into(), held_on: None };
            for o in [
                Object::Genesis { cred: cred(CredKind::Phrase, phrase_pk.clone()) },
                Object::Mesh { window: 3600, until: None },
                Object::Enrol { device: dev, until: None, name: None },
                Object::CredAdd { cred: cred(CredKind::Passkey, passkey.clone()) },
            ] {
                ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
            }
            // Touch and verification (UP | UV): the current policy takes it.
            let verified = Object::Tag { device: dev, group: tunlion_objects::test_group("verified"), nonce: [0; 16] };
            ps.insert_signed(&by_passkey(verified, 0x05)).unwrap();
            // A touch alone: the current policy refuses it at insert.
            let touched = Object::Tag { device: dev, group: tunlion_objects::test_group("touched"), nonce: [0; 16] };
            assert!(ps.insert_signed(&by_passkey(touched, 0x01)).is_err(), "a touch alone is refused at insert");
        }
        let log = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let good = fs::read(&log).unwrap();
        assert_eq!(PersistentAccessStore::open(dir.0.as_path()).unwrap().store().len(), 5, "the verified log loads");

        // The same refused signature written into the log by a verifier that
        // took a touch alone: the store does not open.
        {
            let presence = OwnerVerifier { rp: RelyingParty::tunlion(), check: UserCheck::Presence };
            let mut ps = PersistentAccessStore::open_with_verifier(dir.0.as_path(), Arc::new(presence)).unwrap();
            let touched = Object::Tag { device: dev, group: tunlion_objects::test_group("touched"), nonce: [0; 16] };
            ps.insert_signed(&by_passkey(touched, 0x01)).unwrap();
        }
        assert!(fs::read(&log).unwrap().len() > good.len(), "the touch-only object is in the log");
        let e = PersistentAccessStore::open(dir.0.as_path()).err().expect("a touch-only passkey signature does not load");
        assert!(e.to_string().contains("corrupt access object log"), "{e}");

        // A broken signature is corruption too.
        let mut broken = good.clone();
        let n = broken.len();
        broken[n - 3] ^= 1;
        fs::write(&log, &broken).unwrap();
        let e = PersistentAccessStore::open(dir.0.as_path()).err().expect("a broken signature does not load");
        assert!(e.to_string().contains("corrupt access object log"), "{e}");
    }

    /// An object in the log this build cannot read (a validly signed
    /// envelope whose body is in no shape this build has) is corruption,
    /// whatever its kind: the store does not open without it.
    #[test]
    fn an_object_this_build_cannot_read_refuses_the_load() {
        use tunlion_objects::cbor::{encode, Value as C};
        let dir = TempDir::new("unreadable-object");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, dev) = gen_ed25519();
        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
            for o in [
                Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None } },
                Object::Mesh { window: 3600, until: None },
                Object::Enrol { device: dev, until: None, name: None },
            ] {
                ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
            }
            ps.mark_setup_complete_and_activate(&dev).unwrap();
        }
        let log = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let good = fs::read(&log).unwrap();
        let sk = phrase.signing_key();
        for kind in ["authkey", "never"] {
            let mut env = vec![
                ("v".to_string(), C::Uint(tunlion_objects::VERSION)),
                ("kind".to_string(), C::Text(kind.into())),
                ("body".to_string(), C::Map(vec![("groups".into(), C::Array(vec![C::Text("ci".into())]))])),
                ("signer".to_string(), sk.public_key().value()),
            ];
            let mut signing = tunlion_objects::OBJECT_DOMAIN.to_vec();
            signing.extend(encode(&C::Map(env.clone())));
            env.push(("sig".to_string(), C::Bytes(sk.sign(&signing).to_vec())));
            let raw = encode(&C::Map(env));
            assert_eq!(Signed::decode(&raw).err(), Some(Refusal::Malformed), "{kind}: this build does not read it");
            let mut with = good.clone();
            with.extend((raw.len() as u32).to_be_bytes());
            with.extend(&raw);
            fs::write(&log, &with).unwrap();
            let e = PersistentAccessStore::open(&dir.0).err().expect("an unread object does not load");
            assert!(e.to_string().contains("corrupt access object log") && e.to_string().contains("(malformed)"), "{kind}: {e}");
        }
    }

    /// No consumer admits on `Unknown`: whether to refuse or end is asked as
    /// `refuses()` (or `standing_end`, or "is it `Admitted`"), and
    /// `PeerStanding::Cut` is named only where the refusal is already
    /// decided and the words are chosen (what a peer, joiner or terminal is
    /// told). A new `== PeerStanding::Cut` elsewhere is a decision that lets
    /// an unread store through; it fails here. The live shell did: it ended
    /// only on `Cut` while every other consumer refused on `Unknown`.
    #[test]
    fn no_consumer_admits_on_an_unread_store() {
        let allowed: &[(&str, usize, &str)] = &[
            ("crates/filament-peerloop/src/conn.rs", 5, "cut_link picks a cut key and its words; peer_standing_with aggregates"),
            ("crates/filament-peerloop/src/recv/dispatch/phases/store_done.rs", 1, "the Cut branch after the Unknown branch"),
            ("crates/filament-peerloop/src/recv/enrollment.rs", 1, "enroll_refusal's words"),
            ("crates/filament-peerloop/src/liveness.rs", 1, "standing_end: Cut ends as revoked"),
            ("cli/src/l2/pty_session.rs", 1, "the terminal line after standing_end ended the shell"),
        ];
        let needle = ["PeerStanding", "::Cut"].concat();
        let mut found = Vec::new();
        for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
            if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel == "crates/filament-peerloop/src/access_store.rs" {
                continue;
            }
            let code = tunlion_source_scan::production(&text);
            // A lookup compared straight to `Cut` is a decision that admits
            // `Unknown`; only cut_link's choice of which key to name does it.
            if rel != "crates/filament-peerloop/src/conn.rs" {
                for line in code.lines() {
                    assert!(
                        !(line.contains(".peer_standing(") && line.contains(&needle)),
                        "{rel}: decides on a standing lookup == Cut, which keeps a peer on an unread store: {line}"
                    );
                }
            }
            let n = code.matches(&needle).count();
            if n > 0 {
                found.push((rel, n));
            }
        }
        found.sort();
        let mut want: Vec<(String, usize)> = allowed.iter().map(|(f, n, _)| (f.to_string(), *n)).collect();
        want.sort();
        assert_eq!(found, want, "a consumer decides on PeerStanding::Cut: refuse on refuses() so an unread store is refused too");
    }

    /// The cut snapshot has one publisher: `SharedAccessStore::publish_read`
    /// for a store that was read, `publish_unreadable` for one that was not,
    /// `publish_no_store` for none. No production code outside this file
    /// builds a snapshot or puts one (`set_cut_snapshot` is for tests), so
    /// no reader publishes a snapshot whose cuts, signers or mesh disagree
    /// with another's, and none invents `FailClosed` of its own.
    #[test]
    fn the_cut_snapshot_has_one_publisher() {
        let scopes = ["crates", "cli/src", "desktop"];
        let mut seen = 0;
        for (rel, text) in tunlion_source_scan::workspace_sources(&scopes) {
            if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel == "crates/filament-peerloop/src/access_store.rs" {
                continue;
            }
            let code = tunlion_source_scan::production(&text);
            for forbidden in [
                "set_cut_snapshot(",
                "CutSnapshot::FailClosed",
                "CutSnapshot::Active(",
                "CutSnapshot::Inactive",
                "set_snapshots_for_rev(",
            ] {
                assert!(!code.contains(forbidden), "{rel} publishes a cut snapshot itself ({forbidden}); use publish_read / publish_unreadable / publish_no_store");
            }
            seen += code.matches(".publish_read(").count();
        }
        assert!(seen >= 5, "the daemon's readers publish through publish_read ({seen} found)");
        let this = tunlion_source_scan::production(&tunlion_source_scan::source!("access_store.rs"));
        let puts = this.matches("self.put_snapshot(").count();
        assert_eq!(puts, 3, "put_snapshot is called by set_cut_snapshot, publish_unreadable and publish_no_store only");
        assert_eq!(this.matches("self.set_snapshots_for_rev(").count(), 1, "only publish_read publishes a read");
        let refresh = tunlion_source_scan::body_of(&this, "    pub fn refresh_cut_snapshot(", "    }");
        assert!(refresh.contains("self.publish_read(") && refresh.contains("self.publish_unreadable()") && refresh.contains("self.publish_no_store()"));
        let admitted = tunlion_source_scan::body_of(&this, "pub fn check_peer_admitted(", "}");
        assert!(admitted.contains(".refresh_cut_snapshot("), "check_peer_admitted refreshes the snapshot a second way:\n{admitted}");
    }

    /// The cut verdict is a standing with its reason, never a yes-or-no
    /// that reads an unreadable store as a cut: no `is_peer_cut` or
    /// `CutSnapshot::is_cut` anywhere, no bool out of a snapshot, and the
    /// revocation frame is built only where the standing is `Cut` (in
    /// `Conn::cut_link`, after it returns for any other standing) or from a
    /// cut the store itself computed (`retire_cut_devices` of newly cut
    /// devices or of a key whose standing is `Cut`, and the sweep's
    /// `cut_as_revoked`).
    #[test]
    fn no_caller_maps_an_unreadable_store_to_a_revocation() {
        assert_eq!(CutSnapshot::FailClosed.standing(&[1; 32]), PeerStanding::Unknown);
        assert_eq!(CutSnapshot::Inactive.standing(&[1; 32]), PeerStanding::Admitted);
        assert_eq!(CutSnapshot::Active([[1u8; 32]].into_iter().collect()).standing(&[1; 32]), PeerStanding::Cut);
        assert!(PeerStanding::Unknown.refuses() && PeerStanding::Cut.refuses() && !PeerStanding::Admitted.refuses());
        let sources = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src", "cli/src", "crates/tunlion-core/src"]);
        let frame = ["cert_revoked", "_frame("].concat();
        let old = ["is_peer", "_cut"].concat();
        for (rel, text) in &sources {
            if rel.contains("/tests/") || rel.ends_with("tests.rs") {
                continue;
            }
            let code = tunlion_source_scan::production(text);
            assert!(!code.contains(&old), "{rel}: a yes-or-no cut verdict is back; ask peer_standing");
            let calls: Vec<usize> = code.match_indices(&frame).map(|(i, _)| i).filter(|i| !code[..*i].ends_with("fn ")).collect();
            match rel.as_str() {
                "crates/filament-peerloop/src/conn.rs" => {
                    assert_eq!(calls.len(), 1, "{rel}");
                    let body = tunlion_source_scan::body_of(&code, "pub fn cut_link(", "    }");
                    let guard = body.find("if standing != PeerStanding::Cut {").expect("cut_link returns for any standing but Cut");
                    assert!(guard < body.find(&frame).expect("cut_link builds the frame"), "cut_link builds the frame before its standing check");
                }
                "crates/filament-peerloop/src/recv/dispatch/phases/store_done.rs" => {
                    assert_eq!(calls.len(), 2, "{rel}");
                    let retire: Vec<&str> = code
                        .match_indices("retire_cut_devices(\n")
                        .filter(|(i, _)| !code[..*i].ends_with("fn "))
                        .map(|(i, m)| &code[i + m.len()..])
                        .collect();
                    assert!(!retire.is_empty(), "{rel}: no retire_cut_devices call found");
                    for call in retire {
                        let arg = call.trim_start().lines().next().unwrap_or("");
                        assert!(
                            arg == "&newly_cut_devices," || arg == "&[cert.device_pub],",
                            "{rel}: retire_cut_devices is handed keys no cut computed: {arg}"
                        );
                    }
                    let one = code.find("&[cert.device_pub],").expect("the proven-hello retire");
                    let before = &code[..one];
                    let branch = before.rfind("} else if standing == crate::access_store::PeerStanding::Cut {").expect("the Cut branch");
                    assert!(before.rfind("if standing == crate::access_store::PeerStanding::Unknown {").is_some_and(|u| u < branch));
                }
                "crates/filament-peerloop/src/access_store.rs" => assert!(calls.is_empty() || calls.iter().all(|i| code[..*i].contains("pub fn cut_notice"))),
                _ => assert!(calls.is_empty(), "{rel}: builds a revocation frame outside the places that hold a real cut"),
            }
        }
        let this = tunlion_source_scan::production(&tunlion_source_scan::source!("access_store.rs"));
        let snap = tunlion_source_scan::body_of(&this, "impl CutSnapshot {", "}");
        assert!(!snap.contains("-> bool"), "CutSnapshot answers a bool again:\n{snap}");
    }

    /// The state carries its format, stamped by the one writer, and a build
    /// refuses state of a format it does not know by version: newer state in
    /// the newer-build sentence, before any of it is decoded. State from
    /// before the format was numbered (no `format`) is read as format 0.
    #[test]
    fn state_carries_its_format_and_a_newer_one_is_refused_by_version() {
        let dir = TempDir::new("state-format");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, dev) = gen_ed25519();
        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
            for o in [
                Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None } },
                Object::Mesh { window: 3600, until: None },
                Object::Enrol { device: dev, until: None, name: None },
            ] {
                ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
            }
            ps.mark_setup_complete_and_activate(&dev).unwrap();
        }
        assert_eq!(state_format_at_blocking(&dir.0), Some(STATE_FORMAT), "the writer did not stamp the format");
        assert_eq!(state_refusal(&dir.0, StateCheck::Verified), None);
        let local = dir.0.join(ACCESS_DIR).join(LOCAL_FILE);
        let kept = fs::read_to_string(&local).unwrap();
        let with = |format: Option<u64>| {
            let mut v: serde_json::Value = serde_json::from_str(&kept).unwrap();
            match format {
                Some(f) => v["format"] = serde_json::json!(f),
                None => {
                    v.as_object_mut().unwrap().remove("format");
                }
            }
            fs::write(&local, serde_json::to_string(&v).unwrap()).unwrap();
        };
        with(Some(u64::from(STATE_FORMAT) + 1));
        assert_eq!(state_refusal(&dir.0, StateCheck::Format), Some(NEWER_STATE));
        assert_eq!(state_refusal(&dir.0, StateCheck::Verified), Some(NEWER_STATE));
        with(None);
        assert_eq!(state_format_at_blocking(&dir.0), Some(0), "unnumbered state reads as format 0");
        assert_eq!(state_refusal(&dir.0, StateCheck::Verified), None, "0.9.10 state is a format this build reads");
        assert!(reads_state_format(0, OLDEST_STATE_FORMAT, STATE_FORMAT));
        assert!(!reads_state_format(STATE_FORMAT + 1, OLDEST_STATE_FORMAT, STATE_FORMAT));
        // The one writer stamps it, whatever the struct held.
        let body = tunlion_source_scan::production(&tunlion_source_scan::source!("access_store.rs"));
        assert_eq!(body.matches("format: STATE_FORMAT").count(), 1, "the format is stamped somewhere besides write_local_state");
        let writer = body.split("fn write_local_state(").nth(1).unwrap().split("\n}").next().unwrap();
        assert!(writer.contains("format: STATE_FORMAT"), "write_local_state does not stamp the format");
    }

    /// State this build cannot read is refused by the one decision, in the
    /// one sentence that names the fix; no store (not set up) and a store
    /// that reads are not refused. And a store that cannot be read cuts
    /// nobody as revoked: its snapshot is FailClosed, which `Conn::cut_link`
    /// closes without telling the peer "device revoked".
    #[test]
    fn state_this_build_cannot_read_is_refused_in_one_sentence() {
        use tunlion_objects::cbor::{encode, Value as C};
        let dir = TempDir::new("state-refusal");
        let both = |dir: &Path| {
            let f = state_refusal(dir, StateCheck::Format);
            let v = state_refusal(dir, StateCheck::Verified);
            assert!(f.is_none() || v.is_some(), "the verified check passed what the format check refused");
            (f, v)
        };
        assert_eq!(both(&dir.0), (None, None), "a device not set up is not refused");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, dev) = gen_ed25519();
        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
            for o in [
                Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None } },
                Object::Mesh { window: 3600, until: None },
                Object::Enrol { device: dev, until: None, name: None },
            ] {
                ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
            }
            ps.mark_setup_complete_and_activate(&dev).unwrap();
        }
        assert_eq!(both(&dir.0), (None, None), "a store this build reads is not refused");
        // A store another process holds (the daemon mid-write) is busy, never
        // unreadable: the reset advice would wipe a healthy identity.
        {
            let _held = AccessLock::acquire(&dir.0.join(ACCESS_DIR).join(LOCK_FILE)).unwrap();
            assert_eq!(state_refusal(&dir.0, StateCheck::Format), None, "a busy store read as unreadable");
        }
        let log = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let good = fs::read(&log).unwrap();
        // A torn last frame (an append in progress, a crash) is recovered by
        // every open: not a refusal.
        let mut torn = good.clone();
        torn.extend(200u32.to_be_bytes());
        torn.extend([1u8; 10]);
        fs::write(&log, &torn).unwrap();
        assert_eq!(both(&dir.0), (None, None), "a torn tail read as unreadable");
        fs::write(&log, &good).unwrap();
        // Local state this build cannot parse.
        let local = dir.0.join(ACCESS_DIR).join(LOCAL_FILE);
        let kept = fs::read(&local).unwrap();
        fs::write(&local, b"{not json").unwrap();
        assert_eq!(both(&dir.0), (Some(UNREADABLE_STATE), Some(UNREADABLE_STATE)));
        fs::write(&local, &kept).unwrap();
        assert_eq!(both(&dir.0), (None, None));
        // An object that decodes but does not verify (one bit of its
        // signature): the format check passes it, the verified check, the
        // daemon's, refuses it. Started on it, the daemon refused every link
        // forever as a store it "could not read just now".
        let mut bad = good.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        fs::write(&log, &bad).unwrap();
        assert_eq!(both(&dir.0), (None, Some(UNREADABLE_STATE)), "a bad signature");
        fs::write(&log, &good).unwrap();
        assert_eq!(both(&dir.0), (None, None));
        // An active store with no genesis or mesh.
        let bare = TempDir::new("state-refusal-bare");
        fs::create_dir_all(bare.0.join(ACCESS_DIR)).unwrap();
        fs::write(bare.0.join(ACCESS_DIR).join(ACTIVE_MARKER), b"1\n").unwrap();
        assert!(PersistentAccessStore::exists(&bare.0), "fixture: an active store");
        assert_eq!(both(&bare.0), (None, Some(UNREADABLE_STATE)), "active without genesis");
        // The daemon asks the verified check before it serves, so neither
        // store above starts one.
        let recv = tunlion_source_scan::source!("recv/dispatch.rs");
        let body = recv.split("async fn recv_run(").nth(1).unwrap();
        let asked = body.find("crate::access_store::StateCheck::Verified").expect("the daemon's start asks the verified check");
        assert!(asked < body.find("let opened_flow").unwrap(), "the check comes after the daemon started serving");
        // An object an older release wrote, in a shape this build has not.
        let sk = phrase.signing_key();
        let mut env = vec![
            ("v".to_string(), C::Uint(tunlion_objects::VERSION)),
            ("kind".to_string(), C::Text("authkey".into())),
            ("body".to_string(), C::Map(vec![("groups".into(), C::Array(vec![C::Text("ci".into())]))])),
            ("signer".to_string(), sk.public_key().value()),
        ];
        let mut signing = tunlion_objects::OBJECT_DOMAIN.to_vec();
        signing.extend(encode(&C::Map(env.clone())));
        env.push(("sig".to_string(), C::Bytes(sk.sign(&signing).to_vec())));
        let raw = encode(&C::Map(env));
        let mut with = good.clone();
        with.extend((raw.len() as u32).to_be_bytes());
        with.extend(&raw);
        fs::write(&log, &with).unwrap();
        let line = state_refusal(&dir.0, StateCheck::Format).expect("state this build cannot read is refused");
        assert_eq!(state_refusal(&dir.0, StateCheck::Verified), Some(line));
        assert_eq!(line, UNREADABLE_STATE);
        for fix in ["`tunlion down`", "`tunlion reset`", "`tunlion setup`", "`tunlion join"] {
            assert!(line.contains(fix), "the sentence names {fix}: {line}");
        }
        assert!(!line.contains('\u{2014}') && !line.contains("revoked"), "{line}");
        let cache = SharedAccessStore::new();
        assert_eq!(cache.refresh_cut_snapshot(&dir.0, Some(&dev), 100), Some(CutSnapshot::FailClosed));
    }

    /// The snapshot holds the owner keys of this mesh (the live owner
    /// credentials a device certificate may chain to) and no other key.
    #[test]
    fn the_snapshot_knows_this_meshs_owner_keys_and_no_other() {
        let dir = TempDir::new("owner-keys");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, srv) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        let cred = |kind, key| Credential { kind, key, label: "k".into(), held_on: None };
        for o in [
            Object::Genesis { cred: cred(CredKind::Phrase, phrase_pk.clone()) },
            Object::Mesh { window: 3600, until: None },
            Object::Enrol { device: srv, until: None, name: None },
        ] {
            ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
        }
        let owner = phrase_pk.device_key().expect("an ed25519 owner key");
        let cache = SharedAccessStore::new();
        assert!(!cache.owner_key_known_now(&owner), "nothing is known before a publication");
        cache.set_cut_snapshot(CutSnapshot::Active(Default::default()));
        cache.publish_mesh(ps.store(), Some(&srv), ps.local_state(), 2500);
        assert!(cache.owner_key_known_now(&owner), "the mesh owner's key");
        assert!(!cache.owner_key_known_now(&[9u8; 32]), "another owner's key");
        assert!(!cache.owner_key_known_now(&srv), "a device key is no owner key");
        cache.set_cut_snapshot(CutSnapshot::FailClosed);
        assert!(!cache.owner_key_known_now(&owner), "cleared with the snapshot");
    }

    /// A device holding a hardware passkey (rank 2) is an owner device, like
    /// one holding an owner-device key; a shell into it rests on a grant or
    /// an allowance, as on any device.
    #[test]
    fn a_server_holding_a_passkey_is_an_owner_device() {
        let dir = TempDir::new("held-passkey");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, srv) = gen_ed25519();
        let (_, mac) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        let cred = |kind, key, held_on| Credential { kind, key, label: "k".into(), held_on };
        for o in [
            Object::Genesis { cred: cred(CredKind::Phrase, phrase_pk.clone(), None) },
            Object::Mesh { window: 3600, until: None },
            Object::Enrol { device: srv, until: None, name: None },
            Object::Enrol { device: mac, until: None, name: None },
            Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::All,
                verb: GrantVerb::Use(Verb::Shell),
                target: Target::All,
                until: None,
            }),
        ] {
            ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
        }
        let shell = |ps: &PersistentAccessStore| {
            let b = ps.bridge(Some(&srv), BTreeMap::new(), BTreeMap::new(), Vec::new(), 2500);
            Engine::new(&b.objects, &b.local, &b.world, 2500).decide(
                &device_id(&srv),
                &device_id(&mac),
                &Ask::Use(AccessVerb::Shell),
            )
        };
        // Control: a server with no owner key takes the shell grant.
        assert_eq!(shell(&ps), (true, Reason::Grant));
        assert!(!owner_device_here(&ps, &srv, &srv));
        let mut p256 = vec![0x02];
        p256.extend_from_slice(&[7u8; 32]);
        let passkey = PublicKey { alg: Alg::P256, key: p256 };
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd { cred: cred(CredKind::Passkey, passkey, Some(srv)) },
        ))
        .unwrap();
        assert!(owner_device_here(&ps, &srv, &srv), "a server holding a passkey is a primary device");
        assert_eq!(shell(&ps), (true, Reason::Grant), "a primary device takes a shell grant like any device");
        ps.insert_signed(&sign_phrase(&phrase, Object::Tag { device: srv, group: tunlion_objects::test_group("owners"), nonce: [0; 16] })).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Tag { device: mac, group: tunlion_objects::test_group("others"), nonce: [0; 16] })).unwrap();
        let b = ps.bridge(Some(&srv), BTreeMap::new(), BTreeMap::new(), Vec::new(), 2500);
        let engine = Engine::new(&b.objects, &b.local, &b.world, 2500);
        assert!(engine.target_has_owner_device(&tunlion_access::Target::All));
        assert!(engine.target_has_owner_device(&tunlion_access::Target::Group(group_id(&tunlion_objects::test_group("owners")))));
        assert!(!engine.target_has_owner_device(&tunlion_access::Target::Group(group_id(&tunlion_objects::test_group("others")))));
        assert!(!engine.target_has_owner_device(&tunlion_access::Target::Device(device_id(&mac))));
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Exception { device: srv, subject: mac, verb: Verb::Shell, until: None },
        ))
        .unwrap();
        assert_eq!(shell(&ps), (true, Reason::Exception), "an allowance opens it");
    }

    /// A phrase-genesis mesh with `devices` enrolled, a shell grant to all,
    /// and a rank-1 owner-device key held on `devices[0]` (the "Mac").
    fn keydecl_mesh(dir: &TempDir, devices: &[DeviceKey]) -> (PersistentAccessStore, RecoveryPhrase, Ed25519KeyPair) {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let mut ps = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        let (okmac_kp, okmac) = gen_ed25519();
        let mut objs = vec![
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None } },
            Object::Mesh { window: 3600, until: None },
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(okmac), label: "mac".into(), held_on: Some(devices[0]) },
            },
            Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::All,
                verb: GrantVerb::Use(Verb::Shell),
                target: Target::All,
                until: None,
            }),
        ];
        objs.extend(devices.iter().map(|d| Object::Enrol { device: *d, until: None, name: None }));
        for o in objs {
            ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
        }
        (ps, phrase, okmac_kp)
    }

    fn engine_decides(ps: &PersistentAccessStore, me: &DeviceKey, t: &DeviceKey, s: &DeviceKey, verb: AccessVerb) -> (bool, Reason) {
        let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), 2500);
        Engine::new(&b.objects, &b.local, &b.world, 2500).decide(&device_id(t), &device_id(s), &Ask::Use(verb))
    }

    /// Whether `d` is an owner device in `me`'s view.
    fn owner_device_here(ps: &PersistentAccessStore, me: &DeviceKey, d: &DeviceKey) -> bool {
        let b = ps.bridge(Some(me), BTreeMap::new(), BTreeMap::new(), Vec::new(), 2500);
        Engine::new(&b.objects, &b.local, &b.world, 2500).is_owner_device(&device_id(d))
    }

    /// KEYDECL: a key re-declaring itself as held elsewhere does not escape
    /// the phrase's freeze of the device the phrase declared it on.
    #[test]
    fn a_self_redeclared_holder_does_not_escape_a_freeze() {
        let dir = TempDir::new("keydecl-holder");
        let (_, mac) = gen_ed25519();
        let (_, pop) = gen_ed25519();
        let (_, x1) = gen_ed25519();
        let (mut ps, phrase, okmac_kp) = keydecl_mesh(&dir, &[mac, pop]);
        let okmac = PublicKey::ed25519(okmac_kp.public_key().as_ref().try_into().unwrap());
        let redeclare = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: okmac.clone(), label: "elsewhere".into(), held_on: Some(pop) },
        };
        ps.insert_signed(&sign_ed(&okmac_kp, redeclare)).unwrap();
        ps.insert_signed(&sign_ed(&okmac_kp, Object::Enrol { device: x1, until: None, name: None })).unwrap();
        assert_eq!(engine_decides(&ps, &pop, &pop, &x1, AccessVerb::Shell), (true, Reason::Grant), "control: the Mac's key enrols x1");
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: mac })).unwrap();
        assert_ne!(
            engine_decides(&ps, &pop, &pop, &x1, AccessVerb::Shell).0,
            true,
            "the Mac's key still enrols after the freeze: its own re-declaration moved it off the Mac"
        );
    }

    /// KEYDECL: another key's declaration about a key the phrase declared
    /// changes nothing, and only live declarations make an owner device.
    #[test]
    fn foreign_and_dead_declarations_change_nothing() {
        let dir = TempDir::new("keydecl-foreign");
        let (_, mac) = gen_ed25519();
        let (_, pop) = gen_ed25519();
        let (_, phone) = gen_ed25519();
        let (mut ps, phrase, okmac_kp) = keydecl_mesh(&dir, &[mac, pop, phone]);
        // The phone's owner-device key, declared by the phrase.
        let (okphone_kp, okphone) = gen_ed25519();
        let okphone = PublicKey::ed25519(okphone);
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd { cred: Credential { kind: CredKind::Device, key: okphone.clone(), label: "phone".into(), held_on: Some(phone) } },
        ))
        .unwrap();
        // The Mac's key declares the phone's key as held on pop, and a key of
        // its own held on pop.
        let (w_kp, w) = gen_ed25519();
        let w = PublicKey::ed25519(w);
        for o in [
            Object::CredAdd { cred: Credential { kind: CredKind::Device, key: okphone.clone(), label: "x".into(), held_on: Some(pop) } },
            Object::CredAdd { cred: Credential { kind: CredKind::Device, key: w.clone(), label: "w".into(), held_on: Some(pop) } },
        ] {
            ps.insert_signed(&sign_ed(&okmac_kp, o)).unwrap();
        }
        // Declared only by another key, w does not count, so pop is no owner device.
        assert!(!owner_device_here(&ps, &mac, &pop));
        // w declares itself: now it counts, and pop holds an owner key.
        ps.insert_signed(&sign_ed(
            &w_kp,
            Object::CredAdd { cred: Credential { kind: CredKind::Device, key: w, label: "w".into(), held_on: Some(pop) } },
        ))
        .unwrap();
        assert!(owner_device_here(&ps, &mac, &pop));
        // Freeze the Mac with the phone's key: the phrase's declaration holds
        // the phone's key on the phone, so the Mac's declaration did not move it.
        ps.insert_signed(&sign_ed(&okphone_kp, Object::Freeze { device: mac })).unwrap();
        assert_eq!(engine_decides(&ps, &phone, &phone, &mac, AccessVerb::Shell).1, Reason::Freeze);
        // The Mac is cut: its declarations die, w with them, and pop is no
        // owner device again.
        assert!(!owner_device_here(&ps, &phone, &pop));
    }

    /// An allowance confirmed in a batch is revoked by a revoke naming its
    /// item name, as one signed on its own would be.
    #[test]
    fn a_batched_allowance_is_revoked_by_its_item_name() {
        let dir = TempDir::new("batched-allowance");
        let (_, srv) = gen_ed25519();
        let (_, mac) = gen_ed25519();
        let (mut ps, phrase, _okmac_kp) = keydecl_mesh(&dir, &[srv, mac]);
        // srv holds the owner key here (it is the "Mac" of this mesh); the
        // shell grant to all opens it until the allowance does.
        assert!(owner_device_here(&ps, &srv, &srv));
        assert_eq!(engine_decides(&ps, &srv, &srv, &mac, AccessVerb::Shell), (true, Reason::Grant));
        let allowance = Object::Exception { device: srv, subject: mac, verb: Verb::Shell, until: None };
        let batch = Object::Batch { items: vec![BatchItem { queued_by: srv, object: allowance.clone() }] };
        ps.insert_signed(&sign_phrase(&phrase, batch)).unwrap();
        assert_eq!(engine_decides(&ps, &srv, &srv, &mac, AccessVerb::Shell), (true, Reason::Exception));
        let name = Signed::item_name(&allowance, &phrase.signing_key().public_key());
        let revoke = Object::Batch { items: vec![BatchItem { queued_by: srv, object: Object::Revoke { grant: name } }] };
        ps.insert_signed(&sign_phrase(&phrase, revoke)).unwrap();
        assert_eq!(engine_decides(&ps, &srv, &srv, &mac, AccessVerb::Shell), (true, Reason::Grant));
    }

    /// The mesh label is the same on the owner after setup, after a restart,
    /// after a local mesh name is set, and on a member that joined with the mesh ID;
    /// none before the genesis; another mesh gets another label.
    #[test]
    fn the_mesh_label_is_one_per_mesh_and_never_moves() {
        let genesis = |phrase: &RecoveryPhrase| {
            let pk = phrase.signing_key().public_key();
            sign_phrase(
                phrase,
                Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: pk, label: "phrase".into(), held_on: None } },
            )
        };
        let phrase = RecoveryPhrase::generate().unwrap();
        let root = owner_fingerprint(&phrase.signing_key().public_key());
        let owner_dir = TempDir::new("label-owner");
        let mut owner = PersistentAccessStore::open(owner_dir.0.as_path()).unwrap();
        owner.set_root(root).unwrap();
        assert_eq!(mesh_label_of(owner.store()), None, "no genesis yet: no label");
        owner.insert_signed(&genesis(&phrase)).unwrap();
        let label = mesh_label_of(owner.store()).unwrap();
        assert_eq!(label, crate::dns::mesh_label(&root));
        assert_eq!(label.len(), crate::dns::MESH_LABEL_LEN);
        // A local mesh name changes nothing about the label.
        owner.insert_signed(&sign_phrase(&phrase, Object::MeshName { name: "lion".into(), at: 1 })).unwrap();
        assert_eq!(mesh_label_of(owner.store()).as_deref(), Some(label.as_str()));
        drop(owner);
        let reopened = PersistentAccessStore::open(owner_dir.0.as_path()).unwrap();
        assert_eq!(mesh_label_of(reopened.store()).as_deref(), Some(label.as_str()), "after a restart");
        // A member: its root arrives as the mesh ID text, the genesis by gossip.
        let member_dir = TempDir::new("label-member");
        let mut member = PersistentAccessStore::open(member_dir.0.as_path()).unwrap();
        member.set_root(parse_hash_id(&hash_id(&root)).unwrap()).unwrap();
        member.insert_signed(&genesis(&phrase)).unwrap();
        assert_eq!(mesh_label_of(member.store()).as_deref(), Some(label.as_str()), "the same on a member");
        // Denied arm: another mesh, another label.
        let other = RecoveryPhrase::generate().unwrap();
        let other_dir = TempDir::new("label-other");
        let mut ps = PersistentAccessStore::open(other_dir.0.as_path()).unwrap();
        ps.set_root(owner_fingerprint(&other.signing_key().public_key())).unwrap();
        ps.insert_signed(&genesis(&other)).unwrap();
        assert_ne!(mesh_label_of(ps.store()).as_deref(), Some(label.as_str()));
    }

    /// Whatever an owner credential signed, only a usable, not far-future
    /// mesh name is current: the newest VALID one wins.
    #[test]
    fn only_a_valid_mesh_name_is_current() {
        let dir = TempDir::new("meshname");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let mut ps = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "phrase".into(), held_on: None },
            },
        ))
        .unwrap();
        let now = 1_000_000;
        let name = |n: &str, at: u64| sign_phrase(&phrase, Object::MeshName { name: n.into(), at });
        assert_eq!(current_mesh_name(ps.store(), now), None);
        ps.insert_signed(&name("homelab", now - 10)).unwrap();
        assert_eq!(current_mesh_name(ps.store(), now).as_deref(), Some("homelab"));
        // Newer but unusable: each is skipped, the valid one stays current.
        for (i, bad) in ["~.", "a\"b", "com.example", "-lab", "local", "home", "Homelab", "lab.", ""].iter().enumerate() {
            ps.insert_signed(&name(bad, now + i as u64)).unwrap();
            assert_eq!(current_mesh_name(ps.store(), now).as_deref(), Some("homelab"), "{bad:?} took over");
        }
        // Dated far ahead (it would outrank every later name for good): skipped.
        ps.insert_signed(&name("pinned", u64::MAX)).unwrap();
        assert_eq!(current_mesh_name(ps.store(), now).as_deref(), Some("homelab"));
        // Within the clock skew, a newer valid name wins.
        ps.insert_signed(&name("lab", now + MESH_NAME_SKEW)).unwrap();
        assert_eq!(current_mesh_name(ps.store(), now).as_deref(), Some("lab"));
    }

    #[test]
    fn bridge_replays_full_lifecycle_against_access_engine() {
        let dir = TempDir::new("bridge");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);

        let (_mac_kp, mac_dev) = gen_ed25519();
        let (mac_owner_kp, mac_owner_pub) = gen_ed25519();
        let (srv_kp, srv_dev) = gen_ed25519();
        let (_ci_kp, ci_dev) = gen_ed25519();
        let (_guest_kp, guest_dev) = gen_ed25519();

        let mut pstore = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        pstore.set_root(root).unwrap();

        // Genesis (the rank-3 phrase), Mesh window, rank-1 owner-device key on Mac.
        pstore
            .insert_signed(&sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential {
                        kind: CredKind::Phrase,
                        key: phrase_pk.clone(),
                        label: "paper".into(),
                        held_on: None,
                    },
                },
            ))
            .unwrap();
        pstore
            .insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 3600, until: None }))
            .unwrap();
        pstore
            .insert_signed(&sign_phrase(
                &phrase,
                Object::CredAdd {
                    cred: Credential {
                        kind: CredKind::Device,
                        key: PublicKey::ed25519(mac_owner_pub),
                        label: "mac-owner".into(),
                        held_on: Some(mac_dev),
                    },
                },
            ))
            .unwrap();

        // Enrol mac and srv, tag them, grant laptops -> shell on servers.
        pstore
            .insert_signed(&sign_phrase(&phrase, Object::Enrol { device: mac_dev, until: None, name: None }))
            .unwrap();
        pstore
            .insert_signed(&sign_phrase(&phrase, Object::Enrol { device: srv_dev, until: None, name: None }))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(&mac_owner_kp, Object::Tag { device: mac_dev, group: tunlion_objects::test_group("laptops"), nonce: [0; 16] }))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(&mac_owner_kp, Object::Tag { device: srv_dev, group: tunlion_objects::test_group("servers"), nonce: [0; 16] }))
            .unwrap();

        let shell_grant = sign_phrase(
            &phrase,
            Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::Group(tunlion_objects::test_group("laptops")),
                verb: GrantVerb::Use(Verb::Shell),
                target: Target::Group(tunlion_objects::test_group("servers")),
                until: None,
            }),
        );
        let shell_grant_hash = shell_grant.hash();
        pstore.insert_signed(&shell_grant).unwrap();

        // Batch: Publish + Grant connect for guest (Pair + Publish + Connect).
        let guest_pair =
            sign_ed(&srv_kp, Object::Pair { subject: guest_dev, until: Some(20_000), introduced_by: None });
        let guest_pair_hash = guest_pair.hash();
        pstore.insert_signed(&guest_pair).unwrap();
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Publish { service: "jellyfin".into(), port: 8096 },
            ))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Grant(Grant { accounts: None,
                    intro: Some(guest_pair_hash),
                    from: Grantee::Device(guest_dev),
                    verb: GrantVerb::Connect,
                    target: Target::Service(srv_dev, "jellyfin".into()),
                    until: Some(20_000),
                }),
            ))
            .unwrap();

        // AuthKey + real Ed25519 redemption proof.
        let key_id: KeyId = [7u8; 8];
        let secret: [u8; 16] = [9u8; 16];
        let seed = authkey_seed(&key_id, &secret);
        let ak_kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let ak_pub: [u8; 32] = ak_kp.public_key().as_ref().try_into().unwrap();
        pstore
            .insert_signed(&sign_phrase(
                &phrase,
                Object::AuthKey {
                    key_id,
                    public: ak_pub,
                    groups: vec![tunlion_objects::test_group("ci")],
                    uses: Some(1),
                    expires: 10_000,
                    ephemeral: false,
                },
            ))
            .unwrap();
        let msg = redeem_bytes(&key_id, &ci_dev, 42, 1000);
        let proof: [u8; 64] = ak_kp.sign(&msg).as_ref().try_into().unwrap();
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Redeem { key_id, device: ci_dev, nonce: 42, at: 1000, proof },
            ))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Publish { service: "metrics".into(), port: 9100 },
            ))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Grant(Grant { accounts: None,
                    intro: None,
                    from: Grantee::Group(tunlion_objects::test_group("ci")),
                    verb: GrantVerb::Connect,
                    target: Target::Service(srv_dev, "metrics".into()),
                    until: None,
                }),
            ))
            .unwrap();

        // Never + Exception + Batch on Mac.
        pstore.record_heard(2000).unwrap();

        let srv_ports = BTreeMap::from([(device_id(&srv_dev), Ports::Only([22, 8096, 9100].into()))]);
        let b = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        let eng = Engine::new(&b.objects, &b.local, &b.world, 2500);

        // Allowed arms
        assert_eq!(eng.decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (true, Reason::Grant));
        assert_eq!(eng.decide(&device_id(&srv_dev), &device_id(&guest_dev), &Ask::Connect(Service::Named("jellyfin".into()))), (true, Reason::Grant));
        assert_eq!(eng.decide(&device_id(&srv_dev), &device_id(&ci_dev), &Ask::Connect(Service::Named("metrics".into()))), (true, Reason::Grant));
        // Key-joined peer is explicit-only (denied LAN port 22).
        assert_eq!(eng.decide(&device_id(&srv_dev), &device_id(&ci_dev), &Ask::Connect(Service::Port(22))), (false, Reason::Expose));
        // Owner device (mac) refuses a shell no grant allows.
        let b_mac = pstore.bridge(Some(&mac_dev), BTreeMap::new(), BTreeMap::new(), Vec::new(), 2500);
        let eng_mac = Engine::new(&b_mac.objects, &b_mac.local, &b_mac.world, 2500);
        assert_eq!(eng_mac.decide(&device_id(&mac_dev), &device_id(&srv_dev), &Ask::Use(AccessVerb::Shell)), (false, Reason::OwnerShell));

        // Fail-closed for outsiders when last_heard is older than window (3600s).
        let b_stale = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 7000);
        let eng_stale = Engine::new(&b_stale.objects, &b_stale.local, &b_stale.world, 7000);
        assert_eq!(
            eng_stale.decide(&device_id(&srv_dev), &device_id(&guest_dev), &Ask::Connect(Service::Named("jellyfin".into()))),
            (false, Reason::FailClosed)
        );
        // Own devices still allowed even when fail-closed to outsiders.
        assert_eq!(eng_stale.decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (true, Reason::Grant));

        // Never blocks shell, then an allowance overrides it until its end.
        pstore
            .insert_signed(&sign_phrase(&phrase, Object::Never { who: tunlion_objects::Grantee::All, verb: Verb::Shell, on: tunlion_objects::Target::Device(srv_dev) }))
            .unwrap();
        let b2 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        let eng2 = Engine::new(&b2.objects, &b2.local, &b2.world, 2500);
        assert_eq!(eng2.decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (false, Reason::Never));

        pstore
            .insert_signed(&sign_phrase(
                &phrase,
                Object::Exception { device: srv_dev, subject: mac_dev, verb: Verb::Shell, until: Some(3000) },
            ))
            .unwrap();
        let b3 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        let eng3 = Engine::new(&b3.objects, &b3.local, &b3.world, 2500);
        assert_eq!(eng3.decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (true, Reason::Exception));

        // Rank-1 freeze + Unfreeze, then Rank-2 Freeze + cut rank-1 Mesh window check.
        let r1_freeze = sign_ed(&mac_owner_kp, Object::Freeze { device: srv_dev });
        let r1_freeze_hash = r1_freeze.hash();
        pstore.insert_signed(&r1_freeze).unwrap();
        let b4 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        assert_eq!(Engine::new(&b4.objects, &b4.local, &b4.world, 2500).decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (false, Reason::Freeze));

        pstore.insert_signed(&sign_phrase(&phrase, Object::Unfreeze { freeze: r1_freeze_hash })).unwrap();
        let b5 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        assert_eq!(Engine::new(&b5.objects, &b5.local, &b5.world, 2500).decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (true, Reason::Exception));

        // Cut mac_owner_kp by freezing mac_dev with the phrase, and ensure a
        // rank-1 key so cut cannot shrink or alter world.window via Mesh.
        pstore
            .insert_signed(&sign_ed(&mac_owner_kp, Object::Mesh { window: 10, until: None }))
            .unwrap();
        pstore.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: mac_dev })).unwrap();
        let b6 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        assert_eq!(b6.world.window, 3600);
        assert_eq!(Engine::new(&b6.objects, &b6.local, &b6.world, 2500).decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (false, Reason::Freeze));

        // Revoke resolves grant by hash (test on unfrozen peer and Folders verb so neither Never nor Freeze masks it).
        let (_u_kp, u_dev) = gen_ed25519();
        pstore.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: u_dev, until: None, name: None })).unwrap();
        let u_grant = sign_phrase(
            &phrase,
            Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::Device(u_dev),
                verb: GrantVerb::Use(Verb::Folders),
                target: Target::Device(srv_dev),
                until: None,
            }),
        );
        let u_grant_hash = u_grant.hash();
        pstore.insert_signed(&u_grant).unwrap();
        // Control: cut rank-1 key (and non-signer/non-target) must not revoke u_grant.
        pstore.insert_signed(&sign_ed(&mac_owner_kp, Object::Revoke { grant: u_grant_hash })).unwrap();
        let b6_ctrl = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        assert_eq!(
            Engine::new(&b6_ctrl.objects, &b6_ctrl.local, &b6_ctrl.world, 2500)
                .decide(&device_id(&srv_dev), &device_id(&u_dev), &Ask::Use(AccessVerb::Folders)),
            (true, Reason::Grant),
            "cut rank-1 key must not revoke grant"
        );
        // Valid signer revoke flips u_dev folders from Grant to NoGrant.
        pstore.insert_signed(&sign_phrase(&phrase, Object::Revoke { grant: u_grant_hash })).unwrap();
        let b6_rev = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        assert_eq!(
            Engine::new(&b6_rev.objects, &b6_rev.local, &b6_rev.world, 2500)
                .decide(&device_id(&srv_dev), &device_id(&u_dev), &Ask::Use(AccessVerb::Folders)),
            (false, Reason::NoGrant)
        );
        pstore.insert_signed(&sign_phrase(&phrase, Object::Revoke { grant: shell_grant_hash })).unwrap();
        // Also test Batch containing Remove.
        pstore
            .insert_signed(&sign_phrase(
                &phrase,
                Object::Batch {
                    items: vec![BatchItem {
                        queued_by: srv_dev,
                        object: Object::Remove { device: ci_dev },
                    }],
                },
            ))
            .unwrap();
        let b7 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        let eng7 = Engine::new(&b7.objects, &b7.local, &b7.world, 2500);
        assert!(!eng7.device_ok(&device_id(&ci_dev)));
        assert_eq!(
            eng7.decide(&device_id(&srv_dev), &device_id(&ci_dev), &Ask::Connect(Service::Named("metrics".into()))),
            (false, Reason::Freeze)
        );

        // Cascade when Pair expires at 20_000 even if mesh heard recently.
        pstore.record_heard(24_500).unwrap();
        let b8 = pstore.bridge(Some(&srv_dev), srv_ports, BTreeMap::new(), Vec::new(), 25_000);
        let eng8 = Engine::new(&b8.objects, &b8.local, &b8.world, 25_000);
        assert_eq!(
            eng8.decide(&device_id(&srv_dev), &device_id(&guest_dev), &Ask::Connect(Service::Named("jellyfin".into()))),
            (false, Reason::Cascade)
        );
    }

    /// `scope_ab` is the scope `a` gives `b`, `scope_ba` the one `b` gives `a`:
    /// each side shows and takes under its own.
    fn exchange_until_settled(
        a: &mut PersistentAccessStore,
        a_key: &DeviceKey,
        b: &mut PersistentAccessStore,
        b_key: &DeviceKey,
        scope_ab: GossipPeerScope,
        scope_ba: GossipPeerScope,
        now: u64,
    ) -> (Vec<GossipMsg>, Option<HistoryAudit>) {
        let mut queue_ab = vec![make_fingerprint_msg(a.store(), Some(a_key), scope_ab, now)];
        let mut queue_ba = Vec::new();
        let mut seen_msgs = Vec::new();
        let mut last_audit = None;

        for _ in 0..16 {
            if queue_ab.is_empty() && queue_ba.is_empty() {
                break;
            }
            for m in std::mem::take(&mut queue_ab) {
                let wire = m.to_json();
                let decoded = GossipMsg::from_json(&wire).expect("valid gossip json");
                seen_msgs.push(decoded.clone());
                let (step, audit) = b.apply_gossip(Some(b_key), Some(a_key), scope_ba, decoded, now).unwrap();
                if let Some(a_res @ (HistoryAudit::Advanced(_) | HistoryAudit::Tampered { .. })) = audit {
                    last_audit = Some(a_res);
                }
                queue_ba.extend(step.outgoing);
            }
            for m in std::mem::take(&mut queue_ba) {
                let wire = m.to_json();
                let decoded = GossipMsg::from_json(&wire).expect("valid gossip json");
                seen_msgs.push(decoded.clone());
                let (step, _) = a.apply_gossip(Some(a_key), Some(b_key), scope_ab, decoded, now).unwrap();
                queue_ab.extend(step.outgoing);
            }
        }
        assert!(queue_ab.is_empty() && queue_ba.is_empty());
        (seen_msgs, last_audit)
    }

    /// Hash entries on the wire in `msgs`: the hash lists gossip sends.
    fn listed_hashes(msgs: &[GossipMsg]) -> usize {
        msgs.iter()
            .map(|m| match m {
                GossipMsg::Hashes { hashes, .. } | GossipMsg::Delta { hashes, .. } => hashes.len(),
                _ => 0,
            })
            .sum()
    }

    /// Two members that agreed on a set exchange only what changed since:
    /// one new object costs a hash list of one, not the whole bucket it fell
    /// in on both sides. On the relayed slow-link gate at 64 kbit/s (run 22)
    /// each probe exec added a history entry and every exchange after it
    /// sent the differing buckets in full: 135,909 hashes from m1 and 79,598
    /// from m2 in 41 minutes, about 9 MB and 5 MB of a 64 kbit/s link, ahead
    /// of the exec opens on the same control stream. A full list is sent
    /// only when the fingerprints still differ after the delta.
    #[test]
    fn after_agreement_gossip_sends_only_what_changed() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let enrol = |d: DeviceKey| sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None });
        let mut objs = vec![genesis, mesh, enrol(a_dev), enrol(b_dev)];
        for _ in 0..600 {
            objs.push(enrol(gen_ed25519().1));
        }
        let open = |tag: &str| {
            let dir = TempDir::new(tag);
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in &objs {
                ps.insert_signed(o).unwrap();
            }
            (dir, ps)
        };
        let scope = GossipPeerScope::OwnerEnrolled;
        let (_da, mut a) = open("delta-a");
        let (_db, mut b) = open("delta-b");
        // Both sides hear the other's equal fingerprint: they agree.
        exchange_until_settled(&mut a, &a_dev, &mut b, &b_dev, scope, scope, 500);
        exchange_until_settled(&mut b, &b_dev, &mut a, &a_dev, scope, scope, 500);

        // One new object on a, then the next exchange either way.
        a.insert_signed(&enrol(gen_ed25519().1)).unwrap();
        let (msgs, _) = exchange_until_settled(&mut a, &a_dev, &mut b, &b_dev, scope, scope, 500);
        assert!(listed_hashes(&msgs) <= 1, "one change listed {} hashes: {msgs:?}", listed_hashes(&msgs));
        assert_eq!(
            make_fingerprint_msg(a.store(), Some(&a_dev), scope, 500),
            make_fingerprint_msg(b.store(), Some(&a_dev), scope, 500),
            "the change reached b"
        );
        // b hears a's next fingerprint, equal now: the two agree again.
        let (msgs, _) = exchange_until_settled(&mut a, &a_dev, &mut b, &b_dev, scope, scope, 500);
        assert_eq!(msgs.len(), 1, "an equal fingerprint is not answered: {msgs:?}");
        // The change new on the side that hears the fingerprint first.
        b.insert_signed(&enrol(gen_ed25519().1)).unwrap();
        let (msgs, _) = exchange_until_settled(&mut a, &a_dev, &mut b, &b_dev, scope, scope, 500);
        assert!(listed_hashes(&msgs) <= 1, "one change listed {} hashes: {msgs:?}", listed_hashes(&msgs));
        assert_eq!(
            make_fingerprint_msg(a.store(), Some(&a_dev), scope, 500),
            make_fingerprint_msg(b.store(), Some(&a_dev), scope, 500),
            "the change reached a"
        );
        // Both sides changed: each delta carries its own side's change.
        exchange_until_settled(&mut b, &b_dev, &mut a, &a_dev, scope, scope, 500);
        a.insert_signed(&enrol(gen_ed25519().1)).unwrap();
        b.insert_signed(&enrol(gen_ed25519().1)).unwrap();
        let (msgs, _) = exchange_until_settled(&mut a, &a_dev, &mut b, &b_dev, scope, scope, 500);
        assert!(listed_hashes(&msgs) <= 2, "two changes listed {} hashes: {msgs:?}", listed_hashes(&msgs));
        assert_eq!(
            make_fingerprint_msg(a.store(), Some(&a_dev), scope, 500),
            make_fingerprint_msg(b.store(), Some(&a_dev), scope, 500),
            "both changes crossed"
        );
    }

    /// A membership change is CONFIRMED by what the member's own fingerprint
    /// says: it hashes the applied store, and the member sends it after a
    /// pushed membership object whether the object was new to it or already
    /// held (it came through a third device first). The pusher reads the
    /// answer with `PeerCovers`.
    #[test]
    fn a_member_confirms_a_pushed_membership_object_new_or_already_held() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let (_c_kp, c_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let enrol_a = sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None });
        let enrol_b = sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None });
        let enrol_c = sign_phrase(&phrase, Object::Enrol { device: c_dev, until: None, name: None });
        let h_c = enrol_c.hash();
        let open = |tag: &str, objs: &[&Signed]| {
            let dir = TempDir::new(tag);
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in objs {
                ps.insert_signed(o).unwrap();
            }
            (dir, ps)
        };
        let scope = GossipPeerScope::OwnerEnrolled;
        // The owner holds the change (enrolling c); the member lacks it.
        let (_da, mut owner) = open("confirm-owner", &[&genesis, &mesh, &enrol_a, &enrol_b, &enrol_c]);
        let (_db, mut lacking) = open("confirm-lacking", &[&genesis, &mesh, &enrol_a, &enrol_b]);
        let fp_of = |ps: &PersistentAccessStore, key: &DeviceKey| make_fingerprint_msg(ps.store(), Some(key), scope, 500);
        let (step, _) = owner.apply_gossip(Some(&a_dev), Some(&b_dev), scope, fp_of(&lacking, &b_dev), 500).unwrap();
        assert!(!step.peer_covers.holds(&h_c), "a member without the change does not cover it");
        // The owner pushes the object; the member applies it and answers with its fingerprint.
        let push = GossipMsg::Objects { root, objects: vec![enrol_c.encode()] };
        let (applied, _) = lacking.apply_gossip(Some(&b_dev), Some(&a_dev), scope, push.clone(), 500).unwrap();
        let answer = applied.outgoing.into_iter().find(|m| matches!(m, GossipMsg::Fingerprint { .. })).expect("an applied membership object is answered with the fingerprint");
        let (step, _) = owner.apply_gossip(Some(&a_dev), Some(&b_dev), scope, answer, 500).unwrap();
        assert!(step.peer_covers.holds(&h_c), "the answer after applying covers the change");

        // A member that already held it (a third device told it first) is
        // answered the same way: the pusher must not wait for a link death.
        let (_dh, mut holder) = open("confirm-holder", &[&genesis, &mesh, &enrol_a, &enrol_b, &enrol_c]);
        let (held, _) = holder.apply_gossip(Some(&b_dev), Some(&a_dev), scope, push, 500).unwrap();
        assert!(held.inserted.is_empty(), "nothing was new to it");
        let answer = held.outgoing.into_iter().find(|m| matches!(m, GossipMsg::Fingerprint { .. })).expect("an already-held membership object is answered with the fingerprint");
        let (step, _) = owner.apply_gossip(Some(&a_dev), Some(&b_dev), scope, answer, 500).unwrap();
        assert!(step.peer_covers.holds(&h_c));
    }

    /// What any peer is shown is what it can hold: for every scope, a store of
    /// the same mesh holding only what it was shown accepts all of it. The
    /// reference vectors hold every object kind (tunlion-objects
    /// `every_kind_has_a_vector`), so a kind whose insert check needs another
    /// object fails here until `insert_needs` names that object.
    #[test]
    fn every_object_shown_to_a_peer_is_one_it_can_hold() {
        let d: Value = serde_json::from_str(include_str!("../../../proofs/object_vectors.json")).unwrap();
        let root: Hash = hex::decode(d["owner_fp"].as_str().unwrap()).unwrap().try_into().unwrap();
        let raws: Vec<Vec<u8>> = d["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| hex::decode(o["bytes"].as_str().unwrap()).unwrap())
            .collect();
        let verifier = tunlion_objects::Ed25519;
        let mut full = Store::new(root);
        let refs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
        assert!(full.insert_many(&refs, &verifier).is_empty(), "the reference objects make one store");
        for k in Kind::ALL {
            assert!(full.of_kind(*k).next().is_some(), "the fixture holds a {}", k.name());
        }
        // Every device the objects name, as each kind of peer.
        let mut devices: BTreeSet<DeviceKey> = BTreeSet::new();
        for (_, s) in full.iter() {
            devices.extend(s.signer.device_key());
            match &s.object {
                Object::Enrol { device, .. } | Object::Redeem { device, .. } | Object::Freeze { device } | Object::Remove { device } => {
                    devices.insert(*device);
                }
                Object::Pair { subject, .. } => {
                    devices.insert(*subject);
                }
                _ => {}
            }
        }
        let mut scopes = vec![GossipPeerScope::OwnerEnrolled];
        for dk in &devices {
            scopes.push(GossipPeerScope::KeyJoined(*dk));
            scopes.push(GossipPeerScope::Outsider(*dk));
        }
        for scope in scopes {
            let shown = visible_set_at(&full, None, scope, 0);
            let shown_raws: Vec<Vec<u8>> = shown.iter().map(|h| full.get(h).unwrap().encode()).collect();
            let refs: Vec<&[u8]> = shown_raws.iter().map(Vec::as_slice).collect();
            let mut peer = Store::new(root);
            let refused: Vec<String> = peer
                .insert_many(&refs, &verifier)
                .into_iter()
                .map(|(i, r)| format!("{} ({})", full.get(shown.iter().nth(i).unwrap()).unwrap().object.kind().name(), r.as_str()))
                .collect();
            assert!(refused.is_empty(), "{scope:?} is shown objects it must refuse: {refused:?}");
        }
    }

    /// The cross-end invariant behind the grant that never returned (a key
    /// member's own history shown to an owner device that refuses it, so the
    /// two fingerprints never agree and `access-sync` waits forever): what one
    /// device's `visible_set_at` shows a peer, under the scope it gives that
    /// peer, is what the peer's gossip filter takes, under the scope the peer
    /// gives it. Five devices, one of each role: two owner devices, a group
    /// member (auth key), a member by an owned key, and a paired device. Each
    /// starts from what an owner device shows it plus the objects it signs
    /// itself (history, a publish, a device-layer grant, a request); seeded
    /// random pushes between any two of them grow their stores as gossip does,
    /// and after every push every ordered pair is checked.
    #[test]
    fn what_a_device_shows_a_peer_the_peer_accepts_for_every_pair_of_roles() {
        let verifier = OwnerVerifier::tunlion();
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let names = ["owner", "owner2", "group", "owned", "paired"];
        let kps: Vec<(Ed25519KeyPair, [u8; 32])> = names.iter().map(|_| gen_ed25519()).collect();
        let dev = |i: usize| kps[i].1;
        let (grp_kp, grp_pub) = gen_ed25519();
        let (own_kp, own_pub) = gen_ed25519();
        let (grp_id, own_id): (KeyId, KeyId) = ([0x41; 8], [0x42; 8]);
        let redeem = |kp: &Ed25519KeyPair, key_id: KeyId, device: DeviceKey| {
            let proof: [u8; 64] = kp.sign(&redeem_bytes(&key_id, &device, 1, 50)).as_ref().try_into().unwrap();
            sign_ed(&kps[0].0, Object::Redeem { key_id, device, nonce: 1, at: 50, proof })
        };
        let core: Vec<Signed> = vec![
            sign_phrase(&phrase, Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: dev(0), until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: dev(1), until: None, name: None }),
            sign_phrase(&phrase, Object::AuthKey { key_id: grp_id, public: grp_pub, groups: vec![tunlion_objects::test_group("g")], uses: None, expires: 10_000, ephemeral: false }),
            sign_phrase(&phrase, Object::OwnedKey { key_id: own_id, public: own_pub, name: "owned".into(), expires: 10_000 }),
            redeem(&grp_kp, grp_id, dev(2)),
            redeem(&own_kp, own_id, dev(3)),
            sign_ed(&kps[0].0, Object::Pair { subject: dev(4), until: None, introduced_by: None }),
        ];
        // What each device signs itself.
        let own = |i: usize| -> Vec<Signed> {
            let other = dev((i + 1) % names.len());
            let grant = Grant { accounts: None, intro: None, from: Grantee::Device(other), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(dev(i)), until: None };
            vec![
                sign_ed(&kps[i].0, Object::History { seq: 0, at: 100, subject: other, verb: "shell".into(), outcome: "denied".into(), prev: [0; 32] }),
                sign_ed(&kps[i].0, Object::Publish { service: format!("p{i}"), port: 9000 + i as u16 }),
                sign_ed(&kps[i].0, Object::Grant(grant.clone())),
                sign_ed(&kps[i].0, Object::Request { grant, at: 100, note: None }),
            ]
        };
        let now = 500;
        let scope = |s: &Store, me: usize, peer: usize| classify_peer_scope(s, Some(&dev(me)), &LocalState::default(), &dev(peer), now);
        let insert_all = |s: &mut Store, objs: &[Signed]| {
            for o in objs {
                let _ = s.insert(&o.encode(), &verifier);
            }
        };
        let mut full = Store::new(root);
        insert_all(&mut full, &core);
        for (name, i, want) in [("owner2", 1, GossipPeerScope::OwnerEnrolled), ("group", 2, GossipPeerScope::KeyJoined(dev(2))), ("paired", 4, GossipPeerScope::Outsider(dev(4)))] {
            assert_eq!(scope(&full, 0, i), want, "the {name} device has the role it is named for");
        }
        // One push: what `from` shows `to` goes through `to`'s filter (phase 1,
        // inserted, then the rest, as `apply_gossip` takes an objects message).
        // Returns what was shown and refused.
        let push = |stores: &mut Vec<Store>, from: usize, to: usize, keep: bool| -> Vec<String> {
            let shown_scope = scope(&stores[from], from, to);
            let taking_scope = scope(&stores[to], to, from);
            let raws: Vec<Vec<u8>> = visible_set_at(&stores[from], Some(&dev(from)), shown_scope, now)
                .into_iter()
                .filter(|h| stores[to].get(h).is_none())
                .map(|h| stores[from].get(&h).unwrap().encode())
                .collect();
            let mut taker = stores[to].clone();
            let mut taken: BTreeSet<Vec<u8>> = BTreeSet::new();
            for phase1 in [true, false] {
                let scope_now = if phase1 { taking_scope } else { scope(&taker, to, from) };
                let ok: Vec<Vec<u8>> = filter_gossip_incoming_objects(&taker, scope_now, &raws, phase1, now, &verifier).into_iter().cloned().collect();
                for r in ok {
                    let _ = taker.insert(&r, &verifier);
                    taken.insert(r);
                }
            }
            if keep {
                stores[to] = taker;
            }
            raws.iter()
                .filter(|r| !taken.contains(*r))
                .map(|r| {
                    let s = Signed::decode(r).unwrap();
                    let by = s.signer.device_key().and_then(|k| (0..names.len()).find(|&i| dev(i) == k)).map_or("the owner", |i| names[i]);
                    format!("{} -> {}: {} signed by {by} ({shown_scope:?} / {taking_scope:?})", names[from], names[to], s.object.kind().name())
                })
                .collect()
        };
        let mut refused: BTreeSet<String> = BTreeSet::new();
        let mut checks = 0usize;
        for seed in 0..12u64 {
            let mut stores: Vec<Store> = (0..names.len())
                .map(|i| {
                    let mut s = Store::new(root);
                    let shown = visible_set_at(&full, Some(&dev(0)), scope(&full, 0, i), now);
                    let start: Vec<Signed> = core.iter().filter(|o| i == 0 || shown.contains(&o.hash())).cloned().collect();
                    insert_all(&mut s, &start);
                    insert_all(&mut s, &own(i));
                    s
                })
                .collect();
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            for _ in 0..8 {
                for from in 0..names.len() {
                    for to in 0..names.len() {
                        if from != to {
                            checks += 1;
                            refused.extend(push(&mut stores, from, to, false));
                        }
                    }
                }
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let from = (x % names.len() as u64) as usize;
                let to = (from + 1 + ((x >> 8) % (names.len() as u64 - 1)) as usize) % names.len();
                refused.extend(push(&mut stores, from, to, true));
            }
        }
        assert!(refused.is_empty(), "{checks} pair checks; shown and refused:\n{}", refused.into_iter().collect::<Vec<_>>().join("\n"));
    }

    /// One mesh, its owner device and a member, each holding objects the other
    /// lacks: the owner's grants, and the member's own device-signed grants and
    /// publishes (what `expose` signs on a member). One exchange started by one
    /// fingerprint leaves both with the same fingerprint, then stays quiet, and
    /// takes a fixed number of messages however many buckets differ: the
    /// per-link gossip budget (16 per 10 s, `allow_gossip_rate`) must hold a
    /// whole reconciliation from each side with room for the next change.
    #[test]
    fn one_exchange_converges_owner_and_member_in_a_fixed_number_of_messages() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_a_kp, a_dev) = gen_ed25519();
        let (b_kp, b_dev) = gen_ed25519();
        let shared = [
            sign_phrase(
                &phrase,
                Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
            ),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None }),
        ];
        let grant = |from: DeviceKey, target: Target| {
            Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(from), verb: GrantVerb::Use(Verb::Shell), target, until: None })
        };
        // The owner's own changes the member has not heard of.
        let owner_only: Vec<Signed> = (0..3u8)
            .map(|i| sign_phrase(&phrase, grant([i + 1; 32], Target::Device(b_dev))))
            .collect();
        // The member's own device-layer objects, made while it was offline.
        let mut member_only: Vec<Signed> = Vec::new();
        for port in [39555u16, 39557, 39777, 39998, 40001, 40002] {
            member_only.push(sign_ed(&b_kp, Object::Publish { service: format!("p{port}"), port }));
            member_only.push(sign_ed(&b_kp, grant(a_dev, Target::Service(b_dev, format!("p{port}")))));
        }
        let open = |tag: &str, objs: &[&Signed]| {
            let dir = TempDir::new(tag);
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in objs {
                ps.insert_signed(o).unwrap();
            }
            (dir, ps)
        };
        let (_da, mut owner) = open("converge-owner", &shared.iter().chain(&owner_only).collect::<Vec<_>>());
        let (_db, mut member) = open("converge-member", &shared.iter().chain(&member_only).collect::<Vec<_>>());
        let now = 500;
        let fp = |ps: &PersistentAccessStore, me: &DeviceKey, peer: &DeviceKey| {
            let scope = classify_peer_scope(ps.store(), Some(me), ps.local_state(), peer, now);
            make_fingerprint_msg(ps.store(), Some(me), scope, now)
        };
        let differing = {
            let scope = GossipPeerScope::OwnerEnrolled;
            gossip::differing(
                &gossip::buckets(&visible_hashes_at(owner.store(), Some(&a_dev), scope, now)),
                &gossip::buckets(&visible_hashes_at(member.store(), Some(&b_dev), scope, now)),
            )
            .len()
        };
        assert!(differing >= 6, "the fixture differs in many buckets ({differing})");

        // The member's fingerprint reaches the owner; every reply is carried
        // until neither side has anything to say.
        let mut queue: std::collections::VecDeque<(bool, GossipMsg)> = [(true, fp(&member, &b_dev, &a_dev))].into();
        let (mut to_owner, mut to_member) = (0usize, 0usize);
        while let Some((for_owner, msg)) = queue.pop_front() {
            assert!(to_owner + to_member < 200, "the exchange never ends");
            // Over the wire, as the daemons carry it.
            let msg = GossipMsg::from_json(&msg.to_json()).expect("every gossip message reads back");
            let step = if for_owner {
                to_owner += 1;
                owner.apply_gossip_verified(Some(&a_dev), &b_dev, msg, now).unwrap().0
            } else {
                to_member += 1;
                member.apply_gossip_verified(Some(&b_dev), &a_dev, msg, now).unwrap().0
            };
            assert!(step.refused.is_empty(), "nothing either side holds is refused: {:?}", step.refused);
            queue.extend(step.outgoing.into_iter().map(|m| (!for_owner, m)));
        }
        assert_eq!(fp(&owner, &a_dev, &b_dev), fp(&member, &b_dev, &a_dev), "one exchange converges");
        assert_eq!(owner.store().len(), shared.len() + owner_only.len() + member_only.len());
        // fp, hashes, objects and the member's applied fingerprint to the
        // owner; buckets, want, objects and the owner's applied fingerprint
        // to the member.
        assert!(
            to_owner <= 4 && to_member <= 4,
            "one reconciliation is a fixed few messages each way, not a round per differing bucket: \
             {to_owner} messages to the owner, {to_member} to the member, {differing} buckets differed"
        );
        // And quiet after: either fingerprint is answered with nothing.
        let (s, _, _) = owner.apply_gossip_verified(Some(&a_dev), &b_dev, fp(&member, &b_dev, &a_dev), now).unwrap();
        assert!(s.outgoing.is_empty(), "a converged owner answers nothing: {:?}", s.outgoing);
        let (s, _, _) = member.apply_gossip_verified(Some(&b_dev), &a_dev, fp(&owner, &a_dev, &b_dev), now).unwrap();
        assert!(s.outgoing.is_empty(), "a converged member answers nothing: {:?}", s.outgoing);
    }

    /// One key, one relationship, for every way an `Enrol` becomes effective
    /// here: signed on this device (enrol by key, a confirmed pending change),
    /// stored with a join bundle, or applied from a peer's gossip. Each leaves
    /// no pairing for the enrolled key; another device's pairing stays.
    #[test]
    fn an_enrol_retires_the_pairing_for_its_key_whichever_way_it_arrives() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let (_c_kp, c_dev) = gen_ed25519();
        let (_d_kp, d_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let enrol_a = sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None });
        let enrol_b = sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None });
        let enrol_c = sign_phrase(&phrase, Object::Enrol { device: c_dev, until: None, name: None });
        // This device is a_dev, an enrolled member (its certificate record says
        // which device it is): only a member retires a pairing.
        let paired = |dir: &TempDir| {
            let rec = |k: &DeviceKey, l: &str| serde_json::json!({"label": l, "secret": format!("s-{l}"), "deviceKey": hex::encode(k)});
            crate::recv::store::write_devices_json(&dir.0, serde_json::to_vec(&vec![rec(&c_dev, "c"), rec(&d_dev, "d")]).unwrap()).unwrap();
            let cert = filament_id::DeviceCert::certify_with(&a_kp, a_dev, 1, u64::MAX / 2).unwrap();
            crate::recv::store::DeviceStore::open(&dir.0)
                .write_local_device_cert_record(&serde_json::json!({"name": "a", "cert": cert.to_json()}))
                .unwrap();
        };
        let held = |dir: &TempDir| {
            let store = crate::recv::store::DeviceStore::open(&dir.0);
            (store.pairing_for_key(&c_dev).is_some(), store.pairing_for_key(&d_dev).is_some())
        };
        let open = |tag: &str, objs: &[&Signed]| {
            let dir = TempDir::new(tag);
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in objs {
                ps.insert_signed(o).unwrap();
            }
            paired(&dir);
            (dir, ps)
        };

        // Signed here (the owner side of enrol by key or of a confirmed pending change).
        let (dir, mut ps) = open("retire-signed", &[&genesis, &mesh, &enrol_a]);
        assert_eq!(held(&dir), (true, true), "the fixture holds both pairings");
        ps.insert_signed(&enrol_c).unwrap();
        assert_eq!(held(&dir), (false, true), "insert_signed");

        // Stored in a batch (a join bundle, an adoption).
        let (dir, mut ps) = open("retire-batch", &[&genesis, &mesh, &enrol_a]);
        ps.insert_many_raw(&[enrol_c.encode()]).unwrap();
        assert_eq!(held(&dir), (false, true), "insert_many_raw");

        // Applied from a peer's gossip.
        let (dir, mut ps) = open("retire-gossip", &[&genesis, &mesh, &enrol_a, &enrol_b]);
        let push = GossipMsg::Objects { root, objects: vec![enrol_c.encode()] };
        ps.apply_gossip(Some(&b_dev), Some(&a_dev), GossipPeerScope::OwnerEnrolled, push, 500).unwrap();
        assert_eq!(held(&dir), (false, true), "apply_gossip");
    }

    /// Removal forgets: when the owner's `Remove` of a device applies here,
    /// whichever way it arrives (signed here, stored in a batch, applied from
    /// gossip), this device drops every record of it, a pairing and a fleet
    /// index entry alike; the `Remove` stays in the store. Another device's
    /// record stays, and a record left from before is dropped by the sweep.
    #[test]
    fn a_remove_forgets_the_device_whichever_way_it_arrives() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let (_c_kp, c_dev) = gen_ed25519();
        let (_d_kp, d_dev) = gen_ed25519();
        let (_e_kp, e_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let enrol = |d: DeviceKey| sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None });
        let remove = |d: DeviceKey| sign_phrase(&phrase, Object::Remove { device: d });
        // c: a fleet index entry (the owner's certificate, no secret); e: a
        // pairing (a secret); d: another device's pairing, which stays.
        let records = |dir: &TempDir| {
            let cert = filament_id::DeviceCert::certify_with(&a_kp, c_dev, 1, u64::MAX / 2).unwrap();
            let recs = serde_json::json!([
                {"label": "win-test", "deviceKey": hex::encode(c_dev), "deviceCert": cert.to_json()},
                {"label": "e", "secret": "s-e", "deviceKey": hex::encode(e_dev)},
                {"label": "d", "secret": "s-d", "deviceKey": hex::encode(d_dev)},
            ]);
            crate::recv::store::write_devices_json(&dir.0, serde_json::to_vec(&recs).unwrap()).unwrap();
            let me = filament_id::DeviceCert::certify_with(&a_kp, a_dev, 1, u64::MAX / 2).unwrap();
            crate::recv::store::DeviceStore::open(&dir.0)
                .write_local_device_cert_record(&serde_json::json!({"name": "a", "cert": me.to_json()}))
                .unwrap();
        };
        let labels = |dir: &TempDir| {
            let mut l: Vec<String> = crate::recv::store::DeviceStore::open(&dir.0)
                .devices_records_in(None, 1)
                .iter()
                .filter_map(|r| crate::recv::store::record_label(r).map(str::to_string))
                .collect();
            l.sort();
            l
        };
        let open = |tag: &str| {
            let dir = TempDir::new(tag);
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in [&genesis, &mesh, &enrol(a_dev), &enrol(b_dev), &enrol(c_dev), &enrol(e_dev), &enrol(d_dev)] {
                ps.insert_signed(o).unwrap();
            }
            records(&dir);
            (dir, ps)
        };
        let all = ["d", "e", "win-test"].map(String::from).to_vec();
        let kept = ["d".to_string()].to_vec();

        let (dir, mut ps) = open("forget-signed");
        assert_eq!(labels(&dir), all);
        ps.insert_signed(&remove(c_dev)).unwrap();
        ps.insert_signed(&remove(e_dev)).unwrap();
        assert_eq!(labels(&dir), kept, "insert_signed");
        assert_eq!(removed_devices_named(ps.store()).len(), 2, "the Remove objects stay in the store");

        let (dir, mut ps) = open("forget-batch");
        ps.insert_many_raw(&[remove(c_dev).encode(), remove(e_dev).encode()]).unwrap();
        assert_eq!(labels(&dir), kept, "insert_many_raw");

        let (dir, mut ps) = open("forget-gossip");
        let push = GossipMsg::Objects { root, objects: vec![remove(c_dev).encode(), remove(e_dev).encode()] };
        ps.apply_gossip(Some(&b_dev), Some(&a_dev), GossipPeerScope::OwnerEnrolled, push, 500).unwrap();
        assert_eq!(labels(&dir), kept, "apply_gossip");

        // Records left from before removal forgot: the start-up sweep.
        let (dir, mut ps) = open("forget-sweep");
        ps.insert_signed(&remove(c_dev)).unwrap();
        records(&dir);
        assert_eq!(labels(&dir), all);
        let gone = crate::recv::store::DeviceStore::open(&dir.0).forget_all_removed(&ps, 500).unwrap();
        assert_eq!((gone, labels(&dir)), (1, ["d", "e"].map(String::from).to_vec()));
    }

    /// A device that is not itself a member (a runner box that took its owner's
    /// mesh, not enrolled) keeps its pairing to the owner's device when the
    /// mesh's Enrol of that device arrives: only a member reaches members as
    /// members.
    #[test]
    fn a_non_member_box_keeps_its_pairing() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_a_kp, owner_dev) = gen_ed25519();
        let (box_kp, box_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let enrol_owner = sign_phrase(&phrase, Object::Enrol { device: owner_dev, until: None, name: None });
        let dir = TempDir::new("nonmember-box");
        let rec = serde_json::json!([{"label": "owner", "secret": "s-owner", "deviceKey": hex::encode(owner_dev)}]);
        crate::recv::store::write_devices_json(&dir.0, serde_json::to_vec(&rec).unwrap()).unwrap();
        let cert = filament_id::DeviceCert::certify_with(&box_kp, box_dev, 1, u64::MAX / 2).unwrap();
        crate::recv::store::DeviceStore::open(&dir.0)
            .write_local_device_cert_record(&serde_json::json!({"name": "box", "cert": cert.to_json()}))
            .unwrap();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_many_raw(&[genesis.encode(), mesh.encode(), enrol_owner.encode()]).unwrap();
        let store = crate::recv::store::DeviceStore::open(&dir.0);
        assert!(store.pairing_for_key(&owner_dev).is_some(), "a non-member box keeps its pairing to the owner's device");
    }

    /// A fingerprint that ASKS for the receiver's own is answered even when
    /// the two already match (anti-entropy is otherwise silent then), and the
    /// answer is not asking itself: no ping-pong.
    #[test]
    fn an_asking_fingerprint_is_answered_even_when_the_stores_match() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let enrol_a = sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None });
        let enrol_b = sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None });
        let make = |tag: &str| {
            let dir = TempDir::new(tag);
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in [&genesis, &enrol_a, &enrol_b] {
                ps.insert_signed(o).unwrap();
            }
            (dir, ps)
        };
        let scope = GossipPeerScope::OwnerEnrolled;
        let (_da, owner) = make("asking-owner");
        let (_db, mut member) = make("asking-member");
        let plain = make_fingerprint_msg(owner.store(), Some(&a_dev), scope, 500);
        let (quiet, _) = member.apply_gossip(Some(&b_dev), Some(&a_dev), scope, plain, 500).unwrap();
        assert!(quiet.outgoing.is_empty(), "matching stores are silent without the ask");
        let asking = make_fingerprint_asking_msg(owner.store(), Some(&a_dev), scope, 500);
        let (answered, _) = member.apply_gossip(Some(&b_dev), Some(&a_dev), scope, asking, 500).unwrap();
        let [GossipMsg::Fingerprint { want_fp: false, .. }] = answered.outgoing.as_slice() else {
            panic!("one plain fingerprint expected: {:?}", answered.outgoing);
        };
    }

    /// A member through a join key sees the other members of its group,
    /// whichever key admitted them: two runners joined with two keys of the
    /// group `ci` list each other (mesh-matrix fuzz, user lane, seed 1943).
    /// A key of another group, and its members, stay hidden.
    #[test]
    fn a_key_joined_member_sees_its_groups_members_through_other_keys() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (mac_kp, _mac) = gen_ed25519();
        let (_a_kp, a) = gen_ed25519();
        let (_c_kp, c) = gen_ed25519();
        let (_d_kp, d) = gen_ed25519();
        let (k1_kp, k1_pub) = gen_ed25519();
        let (k2_kp, k2_pub) = gen_ed25519();
        let (k3_kp, k3_pub) = gen_ed25519();
        let (k1, k2, k3): (KeyId, KeyId, KeyId) = ([0x41; 8], [0x42; 8], [0x43; 8]);
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let key = |key_id, public, group: &str| {
            sign_phrase(&phrase, Object::AuthKey { key_id, public, uses: None, expires: 10_000, ephemeral: false, groups: vec![tunlion_objects::test_group(group)] })
        };
        let redeem = |kp: &Ed25519KeyPair, key_id: KeyId, device: DeviceKey| {
            let proof: [u8; 64] = kp.sign(&redeem_bytes(&key_id, &device, 1, 50)).as_ref().try_into().unwrap();
            sign_ed(&mac_kp, Object::Redeem { key_id, device, nonce: 1, at: 50, proof })
        };
        let (key1, key2, key3) = (key(k1, k1_pub, "ci"), key(k2, k2_pub, "ci"), key(k3, k3_pub, "other"));
        let (a_in, c_in, d_in) = (redeem(&k1_kp, k1, a), redeem(&k2_kp, k2, c), redeem(&k3_kp, k3, d));
        let mut st = Store::new(owner_fingerprint(&phrase_pk));
        for o in [&genesis, &key1, &key2, &key3, &a_in, &c_in, &d_in] {
            st.insert(&o.encode(), &OwnerVerifier::tunlion()).unwrap();
        }
        let shown = visible_set_at(&st, None, GossipPeerScope::KeyJoined(a), 100);
        for (what, o) in [("its own key", &key1), ("its own redemption", &a_in), ("the group's other key", &key2), ("c's redemption", &c_in)] {
            assert!(shown.contains(&o.hash()), "a member of ci is shown {what}");
        }
        for (what, o) in [("a key of another group", &key3), ("its member's redemption", &d_in)] {
            assert!(!shown.contains(&o.hash()), "a member of ci is not shown {what}");
        }
    }

    /// A key-joined member confirms a membership change like any other: what a
    /// member shows it is exactly what it can hold. Another device's
    /// redemption needs that key's record to be held (the store checks its
    /// proof against it), and a key-joined member sees only the records of
    /// the keys it redeemed itself. Shown the redemption without its record,
    /// it refused it for ever: the two fingerprints never met, the gossip
    /// went round every few seconds, and an `access-sync` (every `expose`
    /// with a share) waited on the member's link for as long as it was up.
    #[test]
    fn a_key_joined_member_confirms_with_another_keys_redemption_held() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (mac_kp, mac) = gen_ed25519();
        let (_out_kp, out) = gen_ed25519();
        let (own_kp, own_pub) = gen_ed25519();
        let (grp_kp, grp_pub) = gen_ed25519();
        let (own_id, grp_id): (KeyId, KeyId) = ([0x31; 8], [0x32; 8]);
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let key = |key_id, public| {
            sign_phrase(&phrase, Object::AuthKey { key_id, public, uses: None, expires: 10_000, ephemeral: false, groups: vec![tunlion_objects::test_group("g")] })
        };
        let redeem = |kp: &Ed25519KeyPair, key_id: KeyId, device: DeviceKey| {
            let proof: [u8; 64] = kp.sign(&redeem_bytes(&key_id, &device, 1, 50)).as_ref().try_into().unwrap();
            sign_ed(&mac_kp, Object::Redeem { key_id, device, nonce: 1, at: 50, proof })
        };
        // This Mac joined with the owner's key and recorded the member's join
        // with the group key; the member holds its own key and redemption.
        let (own_key, grp_key) = (key(own_id, own_pub), key(grp_id, grp_pub));
        let (mac_joined, out_joined) = (redeem(&own_kp, own_id, mac), redeem(&grp_kp, grp_id, out));
        let enrol_mac = sign_phrase(&phrase, Object::Enrol { device: mac, until: None, name: None });
        let dir_m = TempDir::new("kj-confirm-mac");
        let dir_o = TempDir::new("kj-confirm-member");
        let mut m = PersistentAccessStore::open(&dir_m.0).unwrap();
        m.set_root(root).unwrap();
        for o in [&genesis, &mesh, &enrol_mac, &own_key, &grp_key, &mac_joined, &out_joined] {
            m.insert_signed(o).unwrap();
        }
        let mut o = PersistentAccessStore::open(&dir_o.0).unwrap();
        o.set_root(root).unwrap();
        for x in [&genesis, &mesh, &enrol_mac, &grp_key, &out_joined] {
            o.insert_signed(x).unwrap();
        }
        let now = 100;
        let to_member = classify_peer_scope(m.store(), Some(&mac), m.local_state(), &out, now);
        assert_eq!(to_member, GossipPeerScope::KeyJoined(out));
        let to_mac = classify_peer_scope(o.store(), Some(&out), o.local_state(), &mac, now);
        assert_eq!(to_mac, GossipPeerScope::OwnerEnrolled);
        exchange_until_settled(&mut m, &mac, &mut o, &out, to_member, to_mac, now);

        // The `access-sync` ask, and the member's answer read as the wait reads it.
        let ask = make_fingerprint_asking_msg(m.store(), Some(&mac), to_member, now);
        let (asked, _) = o.apply_gossip(Some(&out), Some(&mac), to_mac, ask, now).unwrap();
        let answer = asked
            .outgoing
            .into_iter()
            .find(|x| matches!(x, GossipMsg::Fingerprint { .. }))
            .expect("the member answers the ask with its fingerprint");
        let (read, _) = m.apply_gossip(Some(&mac), Some(&out), to_member, answer, now).unwrap();
        assert!(read.peer_covers.converged, "the key-joined member's fingerprint equals what it was shown");
        assert!(read.outgoing.is_empty(), "nothing is left to send it: {:?}", read.outgoing);
    }

    /// fuzz (rule book, root): setup c, group_join b, exec c>b, grant b>c. The
    /// grant never returned: its `access-sync` waits for b's fingerprint to
    /// equal what c shows b, and it never did. The refused exec left a History
    /// object b signed about itself; b showed it to c (an owner-enrolled peer
    /// sees history), c refused it (history is held only from an
    /// owner-enrolled signer), and every exchange offered it again. What a
    /// peer is shown must be what it accepts, each side scoping the other as
    /// it really does: the member sees the owner device as owner-enrolled, the
    /// owner device sees the member as key-joined.
    #[test]
    fn a_key_member_and_an_owner_device_converge_when_the_member_holds_its_own_history() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_c_kp, c_dev) = gen_ed25519();
        let (b_kp, b_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let enrol_c = sign_phrase(&phrase, Object::Enrol { device: c_dev, until: None, name: None });
        // b joined with a group key, admitted by c: a key member.
        let (gk_kp, gk_pub) = gen_ed25519();
        let gk_id: KeyId = [0x51; 8];
        let group_key = sign_phrase(&phrase, Object::AuthKey { key_id: gk_id, public: gk_pub, groups: vec![tunlion_objects::test_group("g")], uses: None, expires: 10_000, ephemeral: false });
        let proof: [u8; 64] = gk_kp.sign(&redeem_bytes(&gk_id, &b_dev, 1, 50)).as_ref().try_into().unwrap();
        let joined = sign_ed(&_c_kp, Object::Redeem { key_id: gk_id, device: b_dev, nonce: 1, at: 50, proof });
        let open = |tag: &str| {
            let dir = TempDir::new(tag);
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in [&genesis, &mesh, &enrol_c, &group_key, &joined] {
                ps.insert_signed(o).unwrap();
            }
            (dir, ps)
        };
        let (_dc, mut owner) = open("hist-conv-owner");
        let (_db, mut member) = open("hist-conv-member");
        member.append_history(&b_dev, 100, c_dev, "shell", "denied", |m| b_kp.sign(m).as_ref().to_vec()).unwrap();
        let now = 500;
        let to_member = classify_peer_scope(owner.store(), Some(&c_dev), owner.local_state(), &b_dev, now);
        let to_owner = classify_peer_scope(member.store(), Some(&b_dev), member.local_state(), &c_dev, now);
        assert_eq!((to_member, to_owner), (GossipPeerScope::KeyJoined(b_dev), GossipPeerScope::OwnerEnrolled));
        // The owner device asks (a membership change it confirms); the two
        // exchange until neither has anything to send.
        let mut to_b = vec![make_fingerprint_asking_msg(owner.store(), Some(&c_dev), to_member, now)];
        let mut to_c: Vec<GossipMsg> = Vec::new();
        let mut converged = false;
        for _ in 0..16 {
            for m in std::mem::take(&mut to_b) {
                let (step, _) = member.apply_gossip(Some(&b_dev), Some(&c_dev), to_owner, m, now).unwrap();
                to_c.extend(step.outgoing);
            }
            for m in std::mem::take(&mut to_c) {
                let (step, _) = owner.apply_gossip(Some(&c_dev), Some(&b_dev), to_member, m, now).unwrap();
                converged |= step.peer_covers.converged;
                to_b.extend(step.outgoing);
            }
            if to_b.is_empty() && to_c.is_empty() {
                break;
            }
        }
        assert!(converged, "the member's own fingerprint never equalled what the owner device shows it");
        let ask = make_fingerprint_msg(member.store(), Some(&b_dev), to_owner, now);
        let (step, _) = owner.apply_gossip(Some(&c_dev), Some(&b_dev), to_member, ask, now).unwrap();
        assert!(step.peer_covers.converged, "a later round agrees too");
        assert!(step.outgoing.is_empty(), "and leaves nothing to send: {:?}", step.outgoing);
    }

    /// A served command's history entry is appended without waiting for the
    /// disk: no fsync on the thread that records it, the store's lock held
    /// only for the write. It is durable at the next batch, and before it, or
    /// the head that counts it, leaves the device. An object that can change
    /// a decision is still durable before its insert returns.
    /// Not in a simulation build: there every fsync is a no-op
    /// (`sync_all_sim`) and a batched append is durable at once (no
    /// history-sync thread; `append_object_log_as`), so neither the batch nor
    /// a fsync exists to observe.
    #[cfg(not(feature = "sim"))]
    #[test]
    fn a_history_entry_waits_for_no_fsync_and_leaves_only_once_durable() {
        let dir = TempDir::new("history-batched");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let genesis = sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } },
        );
        let mut a = PersistentAccessStore::open(&dir.0).unwrap();
        a.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        a.insert_signed(&genesis).unwrap();
        a.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        a.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None })).unwrap();
        let fsyncs = || FSYNCS.with(|n| n.get());
        let before = fsyncs();
        a.append_history(&a_dev, 100, b_dev, "shell", "allowed", |m| a_kp.sign(m).as_ref().to_vec())
            .unwrap()
            .expect("an entry");
        assert_eq!(fsyncs() - before, 0, "recording a served command waited for the disk");
        let pending = || UNSYNCED_LOGS.lock().unwrap().contains(&a.objects_path);
        assert!(pending(), "the entry waits for the batch");
        // Its head leaves only once it is durable.
        let msg = make_fingerprint_msg(a.store(), Some(&a_dev), GossipPeerScope::OwnerEnrolled, 100);
        assert!(matches!(msg, GossipMsg::Fingerprint { history_head: Some(_), .. }), "{msg:?}");
        assert!(!pending(), "the head left before the entry under it was durable");
        // A decision is durable before its insert returns.
        let before = fsyncs();
        a.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None })).unwrap();
        assert!(fsyncs() - before >= 1, "an enrolment was accepted before it was durable");
    }

    /// A store that gained only an audit record translates as it did: its
    /// translation key is unchanged, so the held translation is used, not a
    /// new one made (the verify mode of tests checks a held translation
    /// against a fresh one of the new store). Compared by key, not by a count
    /// of translations: the held translations are the process's, and tests on
    /// other threads replace them.
    #[test]
    fn an_audit_record_does_not_make_the_store_translate_again() {
        let dir = TempDir::new("translate-history");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let local = LocalState::default();
        let first = classify_peer_scope(ps.store(), Some(&a_dev), &local, &b_dev, 100);
        let key = translation_key(ps.store(), Some(&a_dev), &local, 100);
        let len = ps.store().len();
        ps.append_history(&a_dev, 100, b_dev, "shell", "allowed", |m| a_kp.sign(m).as_ref().to_vec()).unwrap();
        assert_eq!(ps.store().len(), len + 1, "premise: the record was taken");
        let again = classify_peer_scope(ps.store(), Some(&a_dev), &local, &b_dev, 100);
        assert_eq!(first, again);
        assert_eq!(translation_key(ps.store(), Some(&a_dev), &local, 100), key, "an audit record made the store translate again");
    }

    /// An object that changes a decision (a removal, a freeze, a revocation)
    /// goes in an objects message of its own that rides the link's control
    /// lane, uncapped; audit records go on the paced background lane. On one
    /// background message type, a removal queued behind a history burst at
    /// the background cap (about 1.5 KB per round trip on a slow path) and
    /// took effect on the peer seconds late.
    #[test]
    fn an_object_that_changes_a_decision_is_never_paced_behind_audit_records() {
        use filament_transport::lane::{lane_of, Frame, Lane};
        let phrase = RecoveryPhrase::generate().unwrap();
        let (a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let remove = sign_phrase(&phrase, Object::Remove { device: b_dev }).encode();
        let freeze = sign_phrase(&phrase, Object::Freeze { device: b_dev }).encode();
        let history: Vec<Vec<u8>> = (0..40u64)
            .map(|i| {
                sign_ed(&a_kp, Object::History { seq: i, at: 100 + i, subject: b_dev, verb: "shell".into(), outcome: "allowed".into(), prev: [0; 32] }).encode()
            })
            .collect();
        let _ = a_dev;
        let lane = |msg: &GossipMsg| {
            let v = msg.to_json();
            lane_of(Frame::Control { msg_type: v["type"].as_str().unwrap(), wrote_on: None })
        };
        let mut raws = history.clone();
        raws.insert(17, remove.clone());
        raws.push(freeze.clone());
        let mut out = Vec::new();
        chunk_objects([9; 32], raws, &mut out);
        let GossipMsg::Objects { objects, .. } = &out[0] else { panic!("objects first") };
        assert!(objects.contains(&remove) && objects.contains(&freeze), "the deciding objects go first, together");
        assert_eq!(lane(&out[0]), Lane::Control, "a removal rode the paced background lane");
        for m in &out[1..] {
            let GossipMsg::Objects { objects, .. } = m else { panic!("objects") };
            assert!(!objects.contains(&remove) && !objects.contains(&freeze), "a deciding object went with audit records");
            assert_eq!(lane(m), Lane::Background, "audit records are paced");
        }
        // The message type is the one decision, and round-trips.
        let v = out[0].to_json();
        assert_eq!(v["type"], GOSSIP_DECIDING_TYPE);
        assert!(GossipMsg::from_json(&v).is_some(), "a deciding message parses");
        assert_eq!(objects_msg_type(&history), GOSSIP_OBJS_TYPE);
        assert_eq!(objects_msg_type(&[b"not an object".to_vec()]), GOSSIP_DECIDING_TYPE, "what does not decode is not assumed harmless");
    }

    /// Source guard: an objects message's type is set in one place
    /// (`objects_msg_type`); no other production line names the background
    /// objects type when writing a message.
    #[test]
    fn the_objects_message_type_is_decided_once() {
        let text = tunlion_source_scan::production(&tunlion_source_scan::source!("access_store.rs"));
        let writes: Vec<&str> = text.lines().filter(|l| l.contains("\"type\": GOSSIP_OBJS_TYPE") || l.contains("\"type\": GOSSIP_DECIDING_TYPE")).collect();
        assert!(writes.is_empty(), "an objects message names its type outside objects_msg_type: {writes:?}");
        assert!(text.contains("\"type\": objects_msg_type(objects),"));
    }

    /// One change on disk (`insert_all_or_none`: Extend's new grant and the
    /// old grant's revoke) is all or nothing. A write torn by power loss is cut
    /// off whole on the next open (never the revoke kept without its grant);
    /// a write that fails (a full disk) leaves memory as the disk is; and the
    /// objects are written in the order given.
    #[test]
    fn one_change_is_all_or_nothing_on_disk() {
        let dir = TempDir::new("all-or-none");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (kp, me) = gen_ed25519();
        let (_, peer) = gen_ed25519();
        let by_me = |o: Object| Signed::sign(o, PublicKey::ed25519(me), |m| kp.sign(m).as_ref().to_vec());
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: peer, until: None, name: None }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let grant = |until| Object::Grant(Grant { accounts: None, intro: None, from: Grantee::Device(peer), verb: GrantVerb::Use(Verb::Shell), target: Target::Device(me), until: Some(until) });
        let old = by_me(grant(1_000));
        ps.insert_signed(&old).unwrap();
        let log = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let before = fs::metadata(&log).unwrap().len();
        let (new, revoke) = (by_me(grant(2_000)), by_me(Object::Revoke { grant: old.hash() }));

        // A failed write: nothing in memory, nothing on disk.
        FAIL_NEXT_LOG_WRITE.with(|f| f.set(true));
        assert!(ps.insert_all_or_none(&[new.clone(), revoke.clone()]).is_err());
        assert!(ps.store().get(&new.hash()).is_none() && ps.store().get(&revoke.hash()).is_none(), "memory went ahead of the disk");
        assert_eq!(fs::metadata(&log).unwrap().len(), before);

        // Written: in the order given, as one group.
        assert_eq!(ps.insert_all_or_none(&[new.clone(), revoke.clone()]).unwrap(), [new.hash(), revoke.hash()]);
        let bytes = fs::read(&log).unwrap();
        let (frames, _, tail) = scan_log(&bytes);
        assert_eq!(tail, LogTail::Clean);
        let hashes: Vec<Hash> = frames.iter().map(|r| Signed::decode(&bytes[r.clone()]).unwrap().hash()).collect();
        assert_eq!(hashes[hashes.len() - 2..], [new.hash(), revoke.hash()], "the grant before the revoke");
        drop(ps);

        // Torn anywhere inside the group (even with the grant whole and the
        // revoke cut): a reopen keeps neither, and everything before it.
        for cut in [1u64, 20, (bytes.len() as u64 - before) / 2, bytes.len() as u64 - before - 1] {
            fs::write(&log, &bytes[..(bytes.len() as u64 - cut) as usize]).unwrap();
            let ps = PersistentAccessStore::open(&dir.0).unwrap();
            assert!(ps.store().get(&old.hash()).is_some(), "an earlier object was lost (cut {cut})");
            assert!(ps.store().get(&new.hash()).is_none() && ps.store().get(&revoke.hash()).is_none(), "half a change survived (cut {cut})");
            assert_eq!(fs::metadata(&log).unwrap().len(), before, "the torn group was not cut off whole (cut {cut})");
        }
        fs::write(&log, &bytes).unwrap();
        let ps = PersistentAccessStore::open(&dir.0).unwrap();
        assert!(ps.store().get(&new.hash()).is_some() && ps.store().get(&revoke.hash()).is_some(), "a whole group reads back");
    }

    /// A peer's history entries applied from gossip wait for no fsync of the
    /// object log: like
    /// this device's own, they change no decision and are durable in the next
    /// batch. (Each served command's record was fsynced on every device it
    /// reached, under the store's lock; on a CI runner the owner's thread sat
    /// in submit_bio_wait inside a 311 ms IO stall during a warm exec.)
    /// Not in a simulation build: there every fsync is a no-op
    /// (`sync_all_sim`) and a batched append is durable at once (no
    /// history-sync thread; `append_object_log_as`), so neither the batch nor
    /// a fsync exists to observe.
    #[cfg(not(feature = "sim"))]
    #[test]
    fn a_peers_history_from_gossip_waits_for_no_fsync() {
        let dir_a = TempDir::new("gossip-hist-a");
        let dir_b = TempDir::new("gossip-hist-b");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let genesis = sign_phrase(&phrase, Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None } });
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        let enrol_a = sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None });
        let enrol_b = sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None });
        let open = |dir: &TempDir| {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            for o in [&genesis, &mesh, &enrol_a, &enrol_b] {
                ps.insert_signed(o).unwrap();
            }
            ps
        };
        let mut a = open(&dir_a);
        let mut b = open(&dir_b);
        a.append_history(&a_dev, 100, b_dev, "shell", "allowed", |m| a_kp.sign(m).as_ref().to_vec()).unwrap();
        let entry: Vec<u8> = a.store().of_kind(Kind::History).map(|(_, s)| s.encode()).next().expect("the entry");
        let before = LOG_FSYNCS.with(|n| n.get());
        let (step, _, _) = b
            .apply_gossip_verified(Some(&b_dev), &a_dev, GossipMsg::Objects { root, objects: vec![entry] }, 100)
            .unwrap();
        assert_eq!(step.inserted.len(), 1, "the entry was taken");
        assert_eq!(LOG_FSYNCS.with(|n| n.get()) - before, 0, "a peer's history entry waited for the disk");
    }

    #[test]
    fn gossip_converges_and_hides_history_from_non_members() {
        let dir_a = TempDir::new("gossip-a");
        let dir_b = TempDir::new("gossip-b");
        let dir_c = TempDir::new("gossip-c");

        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (a_kp, a_dev) = gen_ed25519();
        let (_b_kp, b_dev) = gen_ed25519();
        let (_c_kp, c_dev) = gen_ed25519();

        let genesis = sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: phrase_pk.clone(),
                    label: "paper".into(),
                    held_on: None,
                },
            },
        );
        let enrol_a = sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None });
        let enrol_b = sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None });
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });

        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        a.set_root(root).unwrap();
        a.insert_signed(&genesis).unwrap();
        a.insert_signed(&mesh).unwrap();
        a.insert_signed(&enrol_a).unwrap();
        a.append_history(&a_dev, 100, b_dev, "shell", "allowed", |m| a_kp.sign(m).as_ref().to_vec())
            .unwrap();

        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        b.set_root(root).unwrap();
        b.insert_signed(&genesis).unwrap();
        b.insert_signed(&mesh).unwrap();
        b.insert_signed(&enrol_b).unwrap();

        // Owner-enrolled A <-> B converges everything including History, updates last_heard & held_heads.
        let (_, audit) = exchange_until_settled(
            &mut a,
            &a_dev,
            &mut b,
            &b_dev,
            GossipPeerScope::OwnerEnrolled,
            GossipPeerScope::OwnerEnrolled,
            500,
        );
        assert_eq!(a.store().fingerprint(), b.store().fingerprint());
        assert_eq!(b.local_state().last_heard, 500);
        assert_eq!(a.local_state().last_heard, 500);
        assert!(matches!(audit, Some(HistoryAudit::Advanced(h)) if h.len == 1));
        assert_eq!(b.local_state().held_heads[&device_id(&a_dev)].len, 1);
        assert_eq!(b.store().history(&a_dev).len(), 1);

        // Key-joined peer C (a group key, admitted by A): receives non-history
        // objects, NEVER history, NEVER receives history_head, and what it
        // says never advances A's last_heard.
        let (gk_kp, gk_pub) = gen_ed25519();
        let gk_id: KeyId = [0x52; 8];
        a.insert_signed(&sign_phrase(&phrase, Object::AuthKey { key_id: gk_id, public: gk_pub, groups: vec![tunlion_objects::test_group("g")], uses: None, expires: 10_000, ephemeral: false }))
            .unwrap();
        let proof: [u8; 64] = gk_kp.sign(&redeem_bytes(&gk_id, &c_dev, 1, 50)).as_ref().try_into().unwrap();
        a.insert_signed(&sign_ed(&a_kp, Object::Redeem { key_id: gk_id, device: c_dev, nonce: 1, at: 50, proof })).unwrap();
        let mut c = PersistentAccessStore::open(&dir_c.0).unwrap();
        c.set_root(root).unwrap();
        c.insert_signed(&genesis).unwrap();
        c.insert_signed(&mesh).unwrap();

        let (msgs, _) = exchange_until_settled(
            &mut a,
            &a_dev,
            &mut c,
            &c_dev,
            GossipPeerScope::KeyJoined(c_dev),
            GossipPeerScope::OwnerEnrolled,
            900,
        );
        // Each side under the scope it really gives the other: C hears an
        // owner device (its last_heard moves), A hears a key member (its own
        // does not: only an owner-enrolled peer's word counts as heard).
        assert_eq!(a.local_state().last_heard, 500, "a key member's word does not advance the owner device's last_heard");
        assert_eq!(c.store().of_kind(Kind::History).count(), 0);
        assert_eq!(c.store().of_kind(Kind::Enrol).count(), 2);
        for m in msgs {
            if let GossipMsg::Fingerprint { history_head, .. } | GossipMsg::Buckets { history_head, .. } = m {
                assert!(history_head.is_none());
            }
        }

        // Different mesh root is refused cleanly.
        let other_root = [0xAAu8; 32];
        let mut wrong = GossipMsg::Fingerprint {
            root: other_root,
            fp: [0u8; 32],
            count: 0,
            history_head: None,
            want_fp: false,
        };
        let (step, _) = b
            .apply_gossip(Some(&b_dev), Some(&a_dev), GossipPeerScope::OwnerEnrolled, wrong.clone(), 999)
            .unwrap();
        assert!(!step.exchange_valid);
        assert!(step.outgoing.is_empty());
        // Ensure `wrong` is exercised.
        wrong = GossipMsg::from_json(&wrong.to_json()).unwrap();
        assert_eq!(wrong.root(), other_root);
    }

    #[test]
    fn history_chain_detects_truncation_and_rewrite_below_held_head() {
        let dir_a = TempDir::new("hist-a");
        let dir_b = TempDir::new("hist-b");

        let (a_kp, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();

        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        for i in 0..3 {
            a.append_history(
                &a_dev,
                100 + i,
                b_dev,
                "shell",
                "allowed",
                |m| a_kp.sign(m).as_ref().to_vec(),
            )
            .unwrap();
        }
        let links = a.store().history(&a_dev);
        let head3 = chain::head(&links).unwrap();
        assert_eq!(head3.len, 3);

        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        for (_, s) in a.store().iter() {
            b.insert_signed(s).unwrap();
        }
        let adv = b.audit_and_record_peer_history(&a_dev, Some(head3), 200).unwrap();
        assert_eq!(adv, HistoryAudit::Advanced(head3));

        // 1. A shorter head on the chain held here is a report built before
        // the newer entries: lagging, not evidence (`reported_head_contradicts`).
        let head2 = Head { len: 2, hash: links[1].hash };
        let lag = b.audit_and_record_peer_history(&a_dev, Some(head2), 210).unwrap();
        assert_eq!(lag, HistoryAudit::Unchanged);
        assert!(b.local_state().tamper_alerts.is_empty());
        // A shorter head off the chain held here is: no honest device built it.
        let off_chain = Head { len: 2, hash: [0x66; 32] };
        let rew = b.audit_and_record_peer_history(&a_dev, Some(off_chain), 215).unwrap();
        assert_eq!(rew, HistoryAudit::Tampered { seq: 1, kind: "rewritten" });

        // 2. Peer reports rewritten head at same length with different hash.
        let fake_head = Head { len: 3, hash: [0x55; 32] };
        let rew = b.audit_and_record_peer_history(&a_dev, Some(fake_head), 220).unwrap();
        assert_eq!(rew, HistoryAudit::Tampered { seq: 2, kind: "rewritten" });

        // 3. Forked history entry in store triggers rewrite detection on chain check.
        let forked = sign_ed(
            &a_kp,
            Object::History {
                seq: 1,
                at: 999,
                subject: b_dev,
                verb: "files".into(),
                outcome: "denied".into(),
                prev: links[0].hash,
            },
        );
        b.insert_signed(&forked).unwrap();
        let fork_audit = b.audit_and_record_peer_history(&a_dev, None, 230).unwrap();
        assert!(matches!(fork_audit, HistoryAudit::Tampered { kind: "rewritten", .. }));
    }

    #[test]
    fn a_gap_above_the_held_head_is_incomplete_and_its_alert_withdraws_when_filled() {
        let dir_a = TempDir::new("hist-gap-a");
        let dir_b = TempDir::new("hist-gap-b");
        let (a_kp, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();

        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        for i in 0..4 {
            a.append_history(&a_dev, 100 + i, b_dev, "shell", "allowed", |m| {
                a_kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let links = a.store().history(&a_dev);
        let head = |i: usize| Head { len: i as u64 + 1, hash: links[i].hash };

        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        for i in 0..2 {
            b.insert_signed(a.store().get(&links[i].hash).unwrap()).unwrap();
        }
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head(1)), 200).unwrap(),
            HistoryAudit::Advanced(head(1))
        );

        // The newer entry 3 arrives before its predecessor 2: a gap above the
        // held head, an incomplete view, not a rewrite.
        b.insert_signed(a.store().get(&links[3].hash).unwrap()).unwrap();
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head(3)), 210).unwrap(),
            HistoryAudit::Unchanged
        );
        assert_eq!(
            b.local_state().held_heads[&device_id(&a_dev)].len,
            2,
            "the held head does not advance"
        );
        assert!(b.local_state().tamper_alerts.is_empty());

        // An alert recorded earlier (as the old rule did at the gap) stays
        // while the gap is unverified...
        b.update_local_settings(|l| {
            l.tamper_alerts.insert(
                device_id(&a_dev),
                TamperAlert { seq: 2, kind: "rewritten".into(), detected_at: 190, after_time: Some(150) },
            );
        })
        .unwrap();
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head(3)), 220).unwrap(),
            HistoryAudit::Unchanged
        );
        assert!(b.local_state().tamper_alerts.contains_key(&device_id(&a_dev)));

        // ...and withdraws once the gap fills and the chain verifies over it.
        b.insert_signed(a.store().get(&links[2].hash).unwrap()).unwrap();
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head(3)), 230).unwrap(),
            HistoryAudit::Advanced(head(3))
        );
        assert!(!b.local_state().tamper_alerts.contains_key(&device_id(&a_dev)));
    }

    #[test]
    fn a_rewrite_below_the_held_head_still_alerts() {
        let dir_a = TempDir::new("hist-rw-a");
        let dir_c = TempDir::new("hist-rw-c");
        let (a_kp, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();

        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        for i in 0..4 {
            a.append_history(&a_dev, 100 + i, b_dev, "shell", "allowed", |m| {
                a_kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let held = chain::head(&a.store().history(&a_dev)).unwrap();

        // The same first two entries, then a re-signed tail: a contiguous chain
        // that no longer holds the held head.
        let mut c = PersistentAccessStore::open(&dir_c.0).unwrap();
        for i in 0..2 {
            c.append_history(&a_dev, 100 + i, b_dev, "shell", "allowed", |m| {
                a_kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        for i in 2..4 {
            c.append_history(&a_dev, 100 + i, b_dev, "files", "denied", |m| {
                a_kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        assert_eq!(
            audit_peer_history_at(c.store(), &a_dev, Some(held), None, None, 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Tampered { seq: 3, kind: "rewritten" }
        );
    }

    #[test]
    fn a_fork_at_one_sequence_number_still_alerts() {
        let dir = TempDir::new("hist-fork");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        for i in 0..3 {
            ps.append_history(&dev, 100 + i, other, "shell", "allowed", |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let links = ps.store().history(&dev);
        let held = Head { len: 2, hash: links[1].hash };
        let forked = sign_ed(
            &kp,
            Object::History {
                seq: 2,
                at: 999,
                subject: other,
                verb: "files".into(),
                outcome: "denied".into(),
                prev: links[1].hash,
            },
        );
        ps.insert_signed(&forked).unwrap();
        let got = audit_peer_history_at(ps.store(), &dev, Some(held), None, None, 500, HISTORY_RETENTION_SECS);
        assert_eq!(
            got,
            HistoryAudit::Tampered { seq: 2, kind: "rewritten" },
            "a fork alerts at the sequence number two entries share"
        );
    }

    #[test]
    fn a_fork_behind_a_gap_still_alerts() {
        let dir = TempDir::new("hist-fork-gap");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.append_history(&dev, 100, other, "shell", "allowed", |m| kp.sign(m).as_ref().to_vec())
            .unwrap();
        let base = ps.store().history(&dev);
        let held = Head { len: 1, hash: base[0].hash };
        // Two entries at seq 2 with seq 1 withheld: a fork behind a gap, with
        // the held head below it.
        for at in [200u64, 201] {
            ps.insert_signed(&sign_ed(
                &kp,
                Object::History {
                    seq: 2,
                    at,
                    subject: other,
                    verb: "files".into(),
                    outcome: "denied".into(),
                    prev: base[0].hash,
                },
            ))
            .unwrap();
        }
        assert_eq!(
            audit_peer_history_at(ps.store(), &dev, Some(held), None, None, 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Tampered { seq: 2, kind: "rewritten" },
            "a duplicate sequence number alerts wherever it sits"
        );
    }

    #[test]
    fn a_fork_above_a_gap_alerts_with_the_held_head_below_it() {
        let dir = TempDir::new("hist-fork-gap-high");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        for i in 0..2 {
            ps.append_history(&dev, 100 + i, other, "shell", "allowed", |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let base = ps.store().history(&dev);
        let held = Head { len: 2, hash: base[1].hash };
        // seq 2 is missing; two entries at seq 3 sit above the gap.
        for at in [300u64, 301] {
            ps.insert_signed(&sign_ed(
                &kp,
                Object::History {
                    seq: 3,
                    at,
                    subject: other,
                    verb: "files".into(),
                    outcome: "denied".into(),
                    prev: base[1].hash,
                },
            ))
            .unwrap();
        }
        assert_eq!(
            audit_peer_history_at(ps.store(), &dev, Some(held), None, None, 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Tampered { seq: 3, kind: "rewritten" },
            "a fork above a gap alerts at its sequence number"
        );
    }

    /// The 2027-01-01 false alarm: a peer's newest entry reached this device
    /// relayed by a third device, a later exchange with the peer advanced the
    /// held head past it, and then a fingerprint the peer built before that
    /// entry arrived. Its head is shorter than the held one only because it is
    /// older: no alert. A report off the chain held here still alerts.
    #[test]
    fn a_fingerprint_built_before_a_relayed_entry_is_not_a_truncation() {
        let dir_a = TempDir::new("hist-stale-a");
        let dir_b = TempDir::new("hist-stale-b");
        let (a_kp, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();
        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        for i in 0..3 {
            a.append_history(&a_dev, 100 + i, b_dev, "shell", "allowed", |m| a_kp.sign(m).as_ref().to_vec())
                .unwrap();
        }
        for (_, s) in a.store().iter() {
            b.insert_signed(s).unwrap();
        }
        let held3 = chain::head(&a.store().history(&a_dev)).unwrap();
        assert_eq!(b.audit_and_record_peer_history(&a_dev, Some(held3), 200).unwrap(), HistoryAudit::Advanced(held3));

        // The peer builds a fingerprint (head 3), then serves a command.
        let stale = make_fingerprint_msg(a.store(), Some(&a_dev), GossipPeerScope::OwnerEnrolled, 201);
        assert!(matches!(stale, GossipMsg::Fingerprint { history_head: Some(h), .. } if h == held3));
        let seq3 = a
            .append_history(&a_dev, 202, b_dev, "shell", "allowed", |m| a_kp.sign(m).as_ref().to_vec())
            .unwrap()
            .unwrap();
        // The new entry reaches this device relayed, and a message from the
        // peer that carries no head moves the held head past it.
        b.insert_signed(a.store().get(&seq3).unwrap()).unwrap();
        let held4 = chain::head(&b.store().history(&a_dev)).unwrap();
        assert_eq!(held4.len, 4);
        assert_eq!(b.audit_and_record_peer_history(&a_dev, None, 203).unwrap(), HistoryAudit::Advanced(held4));

        // The older fingerprint arrives now.
        let (_, audit) = b
            .apply_gossip(Some(&b_dev), Some(&a_dev), GossipPeerScope::OwnerEnrolled, stale, 204)
            .unwrap();
        assert_eq!(audit, Some(HistoryAudit::Unchanged), "an older report read as tampering");
        assert!(b.local_state().tamper_alerts.is_empty(), "{:?}", b.local_state().tamper_alerts);
        assert_eq!(b.local_state().held_heads[&device_id(&a_dev)].to_head(), Some(held4), "the held head moved back");
    }

    /// One decision, one function: a reported head is judged only in
    /// `reported_head_contradicts`. A second comparison of a reported head
    /// against the held one (the rule that raised the false alarm) fails here.
    #[test]
    fn a_reported_head_is_judged_in_one_place() {
        let src = tunlion_source_scan::source!("access_store.rs");
        let src = &src[..src.find(concat!("// ---- Tests ", "---")).expect("tests marker")];
        let callers = src.matches(concat!("reported_head_", "contradicts(")).count();
        assert_eq!(callers, 2, "the definition and its one caller");
        for needle in [concat!("r.len < ", "h.len"), concat!("reported.len < ", "h.len"), concat!("r.len == ", "h.len")] {
            assert!(!src.contains(needle), "a second judgement of a reported head: {needle}");
        }
    }

    #[test]
    fn a_gap_above_the_held_head_still_checks_the_reported_head() {
        let dir = TempDir::new("hist-gap-reported");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        for i in 0..4 {
            ps.append_history(&dev, 100 + i, other, "shell", "allowed", |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let all = ps.store().history(&dev);
        // 0, 1 and 3 arrive: a gap above the held head at seq 1.
        let mut subset = Store::new([0u8; 32]);
        for i in [0usize, 1, 3] {
            subset
                .insert(&ps.store().get(&all[i].hash).unwrap().encode(), &OwnerVerifier::tunlion())
                .unwrap();
        }
        let held = Head { len: 2, hash: all[1].hash };
        assert_eq!(
            audit_peer_history_at(
                &subset,
                &dev,
                Some(held),
                None,
                Some(Head { len: 1, hash: all[0].hash }),
                500,
                HISTORY_RETENTION_SECS,
            ),
            HistoryAudit::Unchanged,
            "a reported shorter head on the held chain is lagging, gap or not"
        );
        assert_eq!(
            audit_peer_history_at(
                &subset,
                &dev,
                Some(held),
                None,
                Some(Head { len: 1, hash: [0x55; 32] }),
                500,
                HISTORY_RETENTION_SECS,
            ),
            HistoryAudit::Tampered { seq: 0, kind: "rewritten" },
            "a reported shorter head off the held chain alerts even with a gap above the held head"
        );
        assert_eq!(
            audit_peer_history_at(
                &subset,
                &dev,
                Some(held),
                None,
                Some(Head { len: 2, hash: [0x55; 32] }),
                500,
                HISTORY_RETENTION_SECS,
            ),
            HistoryAudit::Tampered { seq: 1, kind: "rewritten" },
            "a reported head at the same length with another hash alerts"
        );
        // The same gap with nothing reported is only incomplete.
        assert_eq!(
            audit_peer_history_at(&subset, &dev, Some(held), None, None, 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Unchanged
        );
        // With no held head, a reported head inside the contiguous prefix is
        // still checked against the stored entry.
        assert_eq!(
            audit_peer_history_at(
                &subset,
                &dev,
                None,
                None,
                Some(Head { len: 1, hash: [0x55; 32] }),
                500,
                HISTORY_RETENTION_SECS,
            ),
            HistoryAudit::Tampered { seq: 0, kind: "rewritten" }
        );
    }

    #[test]
    fn a_compacted_gap_above_the_held_head_is_incomplete() {
        let dir = TempDir::new("hist-compacted-gap");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        for i in 0..6u64 {
            ps.append_history(&dev, 1_700_000_000 + i, other, "shell", "allowed", |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let all = ps.store().history(&dev);
        assert_eq!(all.len(), 6);

        // The oldest entries are gone and seq 4 has not arrived: 2, 3, 5.
        let mut above = Store::new([0u8; 32]);
        for i in [2usize, 3, 5] {
            above.insert(&ps.store().get(&all[i].hash).unwrap().encode(), &OwnerVerifier::tunlion()).unwrap();
        }
        let held = Head { len: 4, hash: all[3].hash };
        assert_eq!(
            audit_peer_history_at(&above, &dev, Some(held), None, None, 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Unchanged,
            "a gap above the held head in a compacted prefix is incomplete"
        );

        // A gap below the held head is a rewrite: 2, 4, 5 against a head at 4.
        let mut below = Store::new([0u8; 32]);
        for i in [2usize, 4, 5] {
            below.insert(&ps.store().get(&all[i].hash).unwrap().encode(), &OwnerVerifier::tunlion()).unwrap();
        }
        let held_below = Head { len: 5, hash: all[4].hash };
        assert_eq!(
            audit_peer_history_at(&below, &dev, Some(held_below), None, None, 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Tampered { seq: 4, kind: "rewritten" },
            "a gap at or below the held head in a compacted prefix is a rewrite"
        );
    }

    #[test]
    fn a_partly_filled_gap_stays_incomplete_and_advances_nothing() {
        let dir_a = TempDir::new("hist-partial-a");
        let dir_b = TempDir::new("hist-partial-b");
        let (a_kp, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();
        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        for i in 0..6 {
            a.append_history(&a_dev, 100 + i, b_dev, "shell", "allowed", |m| {
                a_kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let all = a.store().history(&a_dev);
        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        for i in [0usize, 1] {
            b.insert_signed(a.store().get(&all[i].hash).unwrap()).unwrap();
        }
        let head2 = Head { len: 2, hash: all[1].hash };
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head2), 200).unwrap(),
            HistoryAudit::Advanced(head2)
        );

        // 4 and 5 arrive with 2 and 3 missing: a gap above the held head.
        for i in [4usize, 5] {
            b.insert_signed(a.store().get(&all[i].hash).unwrap()).unwrap();
        }
        let head6 = Head { len: 6, hash: all[5].hash };
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head6), 210).unwrap(),
            HistoryAudit::Unchanged
        );
        assert_eq!(b.local_state().held_heads[&device_id(&a_dev)].len, 2);

        // seq 2 arrives: the gap is partly filled, 3 still missing.
        b.insert_signed(a.store().get(&all[2].hash).unwrap()).unwrap();
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head6), 220).unwrap(),
            HistoryAudit::Unchanged
        );
        assert_eq!(
            b.local_state().held_heads[&device_id(&a_dev)].len,
            2,
            "a partly filled gap advances nothing"
        );

        // seq 3 arrives: the chain is contiguous from 0 and the head advances.
        b.insert_signed(a.store().get(&all[3].hash).unwrap()).unwrap();
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, Some(head6), 230).unwrap(),
            HistoryAudit::Advanced(head6)
        );
    }

    #[test]
    fn a_real_rewrite_keeps_its_alert() {
        let dir_a = TempDir::new("hist-keep-a");
        let dir_b = TempDir::new("hist-keep-b");
        let dir_c = TempDir::new("hist-keep-c");
        let (a_kp, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();

        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        for i in 0..4 {
            a.append_history(&a_dev, 100 + i, b_dev, "shell", "allowed", |m| {
                a_kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let honest = a.store().history(&a_dev);
        let held = Head { len: 2, hash: honest[1].hash };

        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        b.update_local_settings(|l| {
            l.held_heads.insert(device_id(&a_dev), StoredHead::from_head(held, 150));
            l.tamper_alerts.insert(
                device_id(&a_dev),
                TamperAlert { seq: 1, kind: "rewritten".into(), detected_at: 160, after_time: Some(90) },
            );
        })
        .unwrap();

        // The device's chain was re-signed from genesis: contiguous, but it no
        // longer holds the head this device recorded.
        let mut c = PersistentAccessStore::open(&dir_c.0).unwrap();
        for i in 0..4 {
            c.append_history(&a_dev, 100 + i, b_dev, "files", "denied", |m| {
                a_kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        for (_, s) in c.store().iter() {
            b.insert_signed(s).unwrap();
        }
        assert_eq!(
            b.audit_and_record_peer_history(&a_dev, None, 300).unwrap(),
            HistoryAudit::Tampered { seq: 1, kind: "rewritten" }
        );
        let alert = &b.local_state().tamper_alerts[&device_id(&a_dev)];
        assert_eq!(alert.seq, 1);
        assert_eq!(alert.kind, "rewritten");
    }

    #[test]
    fn a_contiguous_chain_advances_the_held_head() {
        let dir = TempDir::new("hist-adv");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        for i in 0..4 {
            ps.append_history(&dev, 100 + i, other, "shell", "allowed", |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let links = ps.store().history(&dev);
        let head2 = Head { len: 2, hash: links[1].hash };
        let head4 = chain::head(&links).unwrap();
        assert_eq!(
            audit_peer_history_at(ps.store(), &dev, Some(head2), None, Some(head4), 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Advanced(head4)
        );
        // No held head: the whole contiguous chain is adopted.
        assert_eq!(
            audit_peer_history_at(ps.store(), &dev, None, None, Some(head4), 500, HISTORY_RETENTION_SECS),
            HistoryAudit::Advanced(head4)
        );
    }

    #[test]
    fn persistence_round_trips_and_refuses_corrupt_log_or_local_json() {
        let dir = TempDir::new("persist");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();

        let fp = {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.record_heard(1234).unwrap();
            ps.update_local_settings(|l| {
                l.explicit_only = Some(true);
                l.never.insert("shell".into());
            })
            .unwrap();
            ps.append_history(&dev, 1500, other, "files", "allowed", |m| kp.sign(m).as_ref().to_vec())
                .unwrap();
            ps.store().fingerprint()
        };

        let reopened = PersistentAccessStore::open(&dir.0).unwrap();
        assert_eq!(reopened.store().fingerprint(), fp);
        assert_eq!(reopened.local_state().last_heard, 1234);
        assert_eq!(reopened.local_state().explicit_only, Some(true));
        assert!(reopened.local_state().never.contains("shell"));
        assert_eq!(reopened.store().history(&dev).len(), 1);

        // Corrupt zero-length / invalid frame in objects.log -> must fail loudly.
        let log_path = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let orig = fs::read(&log_path).unwrap();
        let mut bad_zero = orig.clone();
        bad_zero.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        fs::write(&log_path, &bad_zero).unwrap();
        assert!(PersistentAccessStore::open(&dir.0).is_err());

        // Restore log, corrupt local.json -> must fail loudly.
        fs::write(&log_path, orig).unwrap();
        assert!(PersistentAccessStore::open(&dir.0).is_ok());

        fs::write(dir.0.join(ACCESS_DIR).join(LOCAL_FILE), "{not valid json").unwrap();
        assert!(PersistentAccessStore::open(&dir.0).is_err());
    }

    #[test]
    fn time_floor_protects_rtc_less_devices() {
        let dir = TempDir::new("floor");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev, until: Some(2_000_000_000), name: None }))
            .unwrap();
        // A device's own signed time is a claim, not a clock: it moves nothing.
        ps.append_history(&dev, 5000, other, "shell", "allowed", |m| kp.sign(m).as_ref().to_vec())
            .unwrap();
        assert_eq!(trusted_time_floor(ps.store(), Some(&dev), ps.local_state()), 0);
        // A live credential's signed time is the floor.
        ps.insert_signed(&sign_phrase(&phrase, Object::KeyRevoke { key_id: [7u8; 8], at: 5000 })).unwrap();
        assert_eq!(trusted_time_floor(ps.store(), Some(&dev), ps.local_state()), 5000);
        assert_eq!(effective_now(100, ps.store(), Some(&dev), ps.local_state()), 5000);
        assert_eq!(effective_now(6000, ps.store(), Some(&dev), ps.local_state()), 6000);
        // Working RTC >= MIN_TRUSTED_RTC_EPOCH is not overridden even by a later signed time.
        ps.insert_signed(&sign_phrase(&phrase, Object::KeyRevoke { key_id: [8u8; 8], at: 1_800_000_000 }))
            .unwrap();
        assert_eq!(
            effective_now(1_750_000_000, ps.store(), Some(&dev), ps.local_state()),
            1_750_000_000
        );
    }

    #[test]
    fn time_floor_uses_only_trusted_sources() {
        let dir = TempDir::new("floor-sources");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, srv_dev) = gen_ed25519();
        let (_, mac_dev) = gen_ed25519();
        let (other_kp, _) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: phrase_pk,
                    label: "paper".into(),
                    held_on: None,
                },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: srv_dev, until: Some(2_000_000_000), name: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: mac_dev, until: Some(2_000_000_000), name: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::Device(mac_dev),
                verb: GrantVerb::Use(Verb::Shell),
                target: Target::Device(srv_dev),
                until: Some(2_000_000_000),
            }),
        ))
        .unwrap();

        // History { at: u64::MAX } signed by a non-member key does not advance the floor.
        let other_hist = sign_ed(
            &other_kp,
            Object::History {
                seq: 0,
                at: u64::MAX,
                subject: srv_dev,
                verb: "shell".into(),
                outcome: "allowed".into(),
                prev: CHAIN_ZERO,
            },
        );
        let _ = ps.insert_signed(&other_hist);
        assert_eq!(trusted_time_floor(ps.store(), Some(&srv_dev), ps.local_state()), 0);

        // Both a working clock and an RTC-less clock (100) must stay unaffected.
        assert_eq!(
            decide(ps.store(), &srv_dev, ps.local_state(), &mac_dev, &Ask::Use(AccessVerb::Shell), 1_750_000_000),
            (true, Reason::Grant)
        );
        assert_eq!(
            decide(ps.store(), &srv_dev, ps.local_state(), &mac_dev, &Ask::Use(AccessVerb::Shell), 100),
            (true, Reason::Grant)
        );
    }

    #[test]
    fn gossip_last_heard_persists_across_reopen_when_history_unchanged() {
        let dir_a = TempDir::new("heard-a");
        let dir_b = TempDir::new("heard-b");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();

        let genesis = sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        );
        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        a.set_root(root).unwrap();
        a.insert_signed(&genesis).unwrap();
        let mesh = sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None });
        a.insert_signed(&mesh).unwrap();
        a.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None })).unwrap();
        a.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None })).unwrap();

        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        b.set_root(root).unwrap();
        b.insert_signed(&genesis).unwrap();
        b.insert_signed(&mesh).unwrap();
        b.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None })).unwrap();
        b.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None })).unwrap();

        // Gossip Fingerprint with matching store and NO history (HistoryAudit::Unchanged).
        let msg = make_fingerprint_msg(a.store(), Some(&a_dev), GossipPeerScope::OwnerEnrolled, 12_345);
        b.apply_gossip_verified(Some(&b_dev), &a_dev, msg, 12_345).unwrap();
        drop(b);

        let reopened = PersistentAccessStore::open(&dir_b.0).unwrap();
        assert_eq!(reopened.local_state().last_heard, 12_345);
    }

    #[test]
    fn concurrent_handles_merge_history_and_local_state() {
        let dir = TempDir::new("handles-merge");
        let (kp, dev) = gen_ed25519();
        let (_, peer) = gen_ed25519();

        let mut ps1 = PersistentAccessStore::open(&dir.0).unwrap();
        let mut ps2 = PersistentAccessStore::open(&dir.0).unwrap();

        ps1.append_history(&dev, 100, peer, "files", "allowed", |m| kp.sign(m).as_ref().to_vec())
            .unwrap();
        ps1.update_local_settings(|l| {
            l.tamper_alerts.insert(
                device_id(&peer),
                TamperAlert { seq: 1, kind: "rewritten".into(), detected_at: 200, after_time: Some(150) },
            );
        })
        .unwrap();

        // ps2 was opened before ps1 mutated: its own append_history + record_heard must merge, not fork or clobber.
        ps2.append_history(&dev, 101, peer, "shell", "allowed", |m| kp.sign(m).as_ref().to_vec())
            .unwrap();
        ps2.record_heard(300).unwrap();

        let reopened = PersistentAccessStore::open(&dir.0).unwrap();
        let links = reopened.store().history(&dev);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].seq, 0);
        assert_eq!(links[1].seq, 1);
        assert_eq!(links[1].prev, links[0].hash);
        assert!(reopened.local_state().tamper_alerts.contains_key(&device_id(&peer)));
        assert_eq!(reopened.local_state().last_heard, 300);
    }

    #[test]
    fn torn_trailing_frame_recovers_while_middle_corruption_fails_closed() {
        let dir = TempDir::new("torn-tail");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.append_history(&dev, 100, other, "files", "allowed", |m| kp.sign(m).as_ref().to_vec())
            .unwrap();
        ps.append_history(&dev, 101, other, "files", "allowed", |m| kp.sign(m).as_ref().to_vec())
            .unwrap();
        drop(ps);

        let log_path = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let original = fs::read(&log_path).unwrap();

        // Drop last byte of second frame (simulates torn append on crash/OOM).
        let mut torn = original.clone();
        torn.pop();
        fs::write(&log_path, &torn).unwrap();
        let recovered = PersistentAccessStore::open(&dir.0).unwrap();
        assert_eq!(recovered.store().len(), 1);
        drop(recovered);

        // Middle corruption must still fail closed.
        let mut mid = original;
        mid[12] ^= 0xff;
        fs::write(&log_path, &mid).unwrap();
        assert!(PersistentAccessStore::open(&dir.0).is_err());
    }

    #[test]
    fn outsider_gossip_scopes_objects_and_skips_unprompted_fingerprints() {
        let dir = TempDir::new("outsider-scope");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (a_kp, a_dev) = gen_ed25519();
        let (_, outsider_dev) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Tag { device: a_dev, group: tunlion_objects::test_group("servers"), nonce: [0; 16] }))
            .unwrap();
        ps.insert_signed(&sign_ed(&a_kp, Object::Pair { subject: outsider_dev, until: Some(9000), introduced_by: None }))
            .unwrap();

        // No unprompted fingerprint sent to paired outsiders.
        let fps = build_gossip_fingerprints(&ps, Some(a_dev), &[("out".into(), outsider_dev)], 100);
        assert!(fps.is_empty(), "outsiders must not receive mesh fingerprints: {fps:?}");

        // Direct Hashes / Want query in Outsider scope omits Enrol/Tag/Credential/History.
        let mut st = ps.store().clone();
        let mut out_replies = Vec::new();
        for b in 0..gossip::BUCKETS as u8 {
            let step = handle_gossip_msg(
                &mut st,
                Some(&a_dev),
                GossipPeerScope::Outsider(outsider_dev),
                GossipMsg::Hashes { root, buckets: vec![b], hashes: Vec::new() },
                &OwnerVerifier::tunlion(),
                100,
            );
            out_replies.extend(step.outgoing);
        }
        let mut returned_kinds = Vec::new();
        for m in out_replies {
            if let GossipMsg::Objects { objects, .. } = m {
                for raw in objects {
                    let s = Signed::decode(&raw).unwrap();
                    returned_kinds.push(s.object.kind());
                }
            }
        }
        assert!(returned_kinds.contains(&Kind::Pair));
        assert!(!returned_kinds.contains(&Kind::Enrol));
        assert!(!returned_kinds.contains(&Kind::Tag));
        assert!(!returned_kinds.contains(&Kind::Genesis));

        // Direct Want for a non-visible Enrol hash is refused (empty Objects).
        let enrol_hash = ps.store().of_kind(Kind::Enrol).next().unwrap().0.to_owned();
        let want_step = handle_gossip_msg(
            &mut st,
            Some(&a_dev),
            GossipPeerScope::Outsider(outsider_dev),
            GossipMsg::Want { root, hashes: vec![enrol_hash] },
            &OwnerVerifier::tunlion(),
            100,
        );
        assert!(want_step.outgoing.is_empty());

        // History sent by an outsider via Objects is dropped before insertion.
        let (other_kp, _) = gen_ed25519();
        let other_hist = sign_ed(
            &other_kp,
            Object::History {
                seq: 0,
                at: 9999,
                subject: a_dev,
                verb: "shell".into(),
                outcome: "allowed".into(),
                prev: CHAIN_ZERO,
            },
        );
        let drop_step = handle_gossip_msg(
            &mut st,
            Some(&a_dev),
            GossipPeerScope::Outsider(outsider_dev),
            GossipMsg::Objects {
                root,
                objects: vec![other_hist.encode()],
            },
            &OwnerVerifier::tunlion(),
            100,
        );
        assert!(drop_step.inserted.is_empty());
    }

    #[test]
    fn batch_with_unconvertible_item_drops_entire_batch() {
        let dir = TempDir::new("batch-atomic");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();
        let missing_grant = [0x42u8; 32];

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Batch {
                items: vec![
                    BatchItem { queued_by: a_dev, object: Object::Tag { device: a_dev, group: tunlion_objects::test_group("ci"), nonce: [0; 16] } },
                    BatchItem { queued_by: a_dev, object: Object::Revoke { grant: missing_grant } },
                ],
            },
        ))
        .unwrap();

        let b = ps.bridge(Some(&a_dev), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
        assert!(
            !b.world.device_groups.contains("ci"),
            "partial batch must not apply when another item fails conversion"
        );

        // Make the previously missing grant known via an independent grant with same target?
        // Test with a batch referencing a grant we later insert.
        let real_grant = sign_phrase(
            &phrase,
            Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::Device(a_dev),
                verb: GrantVerb::Use(Verb::Files),
                target: Target::Device(a_dev),
                until: None,
            }),
        );
        let grant_hash = real_grant.hash();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Batch {
                items: vec![
                    BatchItem { queued_by: a_dev, object: Object::Tag { device: a_dev, group: tunlion_objects::test_group("late-ci"), nonce: [0; 16] } },
                    BatchItem { queued_by: a_dev, object: Object::Revoke { grant: grant_hash } },
                ],
            },
        ))
        .unwrap();
        assert!(!ps.bridge(Some(&a_dev), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100).world.device_groups.contains(&group_id(&tunlion_objects::test_group("late-ci"))));
        ps.insert_signed(&real_grant).unwrap();
        assert!(ps.bridge(Some(&a_dev), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100).world.device_groups.contains(&group_id(&tunlion_objects::test_group("late-ci"))));
    }

    /// A device enrolled only by an owner key held on a device that is then
    /// frozen stops being a member, so its links close with the freeze,
    /// although no freeze names it. A device the owner enrolled stays.
    /// Listing devices cost dovm's daemon 4 s of a core every 15 s (a local
    /// poller runs `devices --json`): each row derives names and standings
    /// from the store, every derivation bridges the whole store, and every
    /// bridge checked every redeem's Ed25519 proof again, 84% of the burst.
    /// A proof over immutable bytes is checked once per process.
    #[test]
    fn a_redeem_proof_is_checked_once_however_often_the_store_is_bridged() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let root = owner_fingerprint(&phrase.signing_key().public_key());
        let (_, mac) = gen_ed25519();
        let (okmac_kp, okmac_pub) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let (rec_kp, rec) = gen_ed25519();
        let key_id: KeyId = [0x33; 8];
        let dir = TempDir::new("redeem-once");
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase.signing_key().public_key(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: rec, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: mac, until: None, name: None }),
            sign_phrase(&phrase, Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(okmac_pub), label: "mac".into(), held_on: Some(mac) },
            }),
            sign_ed(&okmac_kp, Object::AuthKey {
                key_id, public: ak_pub, uses: None, expires: 10_000, ephemeral: false, groups: vec![tunlion_objects::test_group("ci")],
            }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        const RUNNERS: u64 = 5;
        for n in 0..RUNNERS {
            let (_, runner) = gen_ed25519();
            let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &runner, n, 50)).as_ref().try_into().unwrap();
            ps.insert_signed(&sign_ed(&rec_kp, Object::Redeem { key_id, device: runner, nonce: n, at: 50, proof })).unwrap();
        }
        let bridge = || bridge_store(ps.store(), Some(&rec), ps.local_state(), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
        let before = REDEEM_PROOFS_CHECKED.with(|n| n.get());
        let first = bridge();
        let after_first = REDEEM_PROOFS_CHECKED.with(|n| n.get()) - before;
        assert!(after_first <= RUNNERS, "the first bridge checks each proof at most once ({after_first})");
        for _ in 0..20 {
            let again = bridge();
            assert_eq!(again.objects.len(), first.objects.len());
        }
        let total = REDEEM_PROOFS_CHECKED.with(|n| n.get()) - before;
        assert_eq!(total, after_first, "bridging the same store again re-checked redeem proofs: {total} checks for {RUNNERS} proofs");
    }

    #[test]
    fn links_close_for_every_device_the_engine_cuts() {
        let dir = TempDir::new("sweep-enrolled-by-frozen");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (srv_kp, srv) = gen_ed25519();
        let (_, mac) = gen_ed25519();
        let (okmac_kp, okmac_pub) = gen_ed25519();
        let (_, x1) = gen_ed25519();
        let (_, ci1) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        for d in [srv, mac, ci1] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(okmac_pub), label: "mac".into(), held_on: Some(mac) },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_ed(&okmac_kp, Object::Enrol { device: x1, until: None, name: None })).unwrap();
        let cuts = |ps: &PersistentAccessStore| all_cut_devices(ps.store(), Some(&srv), ps.local_state(), 100);
        assert!(cuts(&ps).is_empty(), "nothing is cut before the freeze");
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: mac })).unwrap();
        let got = cuts(&ps);
        assert!(got.contains(&mac), "the frozen device");
        assert!(got.contains(&x1), "the device only the frozen device's key enrolled");
        assert!(!got.contains(&ci1) && !got.contains(&srv), "devices the owner enrolled stay");
        // a device that joined with an auth key the mac's key made drops too
        let (ak_kp, ak_pub) = gen_ed25519();
        let (_, runner) = gen_ed25519();
        let key_id: KeyId = [0x22; 8];
        let dir2 = TempDir::new("sweep-keyjoined");
        let mut ps2 = PersistentAccessStore::open(&dir2.0).unwrap();
        ps2.set_root(root).unwrap();
        let (rec_kp, rec) = gen_ed25519();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase.signing_key().public_key(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: rec, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: mac, until: None, name: None }),
            sign_phrase(&phrase, Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(okmac_pub), label: "mac".into(), held_on: Some(mac) },
            }),
            sign_ed(&okmac_kp, Object::AuthKey {
                key_id, public: ak_pub, uses: None, expires: 10_000, ephemeral: false, groups: vec![tunlion_objects::test_group("ci")],
            }),
        ] {
            ps2.insert_signed(&o).unwrap();
        }
        let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &runner, 1, 50)).as_ref().try_into().unwrap();
        ps2.insert_signed(&sign_ed(&rec_kp, Object::Redeem { key_id, device: runner, nonce: 1, at: 50, proof })).unwrap();
        let cuts2 = |ps: &PersistentAccessStore| all_cut_devices(ps.store(), Some(&rec), ps.local_state(), 100);
        assert!(cuts2(&ps2).is_empty(), "the key-joined device is a member before the freeze");
        ps2.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: mac })).unwrap();
        assert!(cuts2(&ps2).contains(&runner), "a device joined with a key the frozen device's key made");

        // x1 also paired with srv (a live introduction): it stays linked as an
        // outsider, although it is no longer a member
        ps.insert_signed(&sign_ed(&srv_kp, Object::Pair { subject: x1, until: None, introduced_by: None })).unwrap();
        assert!(!cuts(&ps).contains(&x1), "a live pair keeps an ex-member's link");
        assert!(cuts(&ps).contains(&mac), "a freeze still cuts whatever pairs it holds");

        // the owner keeps x1 by re-signing its enrolment: it is a member again
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: x1, until: None, name: None })).unwrap();
        assert!(!cuts(&ps).contains(&x1));
    }

    /// Expiry is not a cut. A device whose enrolment only ended in time is not
    /// swept as frozen or removed; the engine still refuses it, not as frozen.
    /// A frozen member, and a runner whose redemption a frozen device
    /// recorded, are still cut.
    #[test]
    fn an_expired_membership_is_refused_as_expired_not_cut() {
        let dir = TempDir::new("sweep-expiry-not-cut");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, srv) = gen_ed25519();
        let (_, guest) = gen_ed25519();
        let (_, laptop) = gen_ed25519();
        let (rec_kp, rec) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let (_, runner) = gen_ed25519();
        let key_id: KeyId = [0x33; 8];
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: srv, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: laptop, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: rec, until: None, name: None }),
            // the guest's enrolment ends at 60; the clock below is 100
            sign_phrase(&phrase, Object::Enrol { device: guest, until: Some(60), name: None }),
            sign_phrase(&phrase, Object::AuthKey {
                key_id, public: ak_pub, uses: None, expires: 10_000, ephemeral: false, groups: vec![tunlion_objects::test_group("ci")],
            }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &runner, 1, 50)).as_ref().try_into().unwrap();
        ps.insert_signed(&sign_ed(&rec_kp, Object::Redeem { key_id, device: runner, nonce: 1, at: 50, proof })).unwrap();
        let cuts = |ps: &PersistentAccessStore| all_cut_devices(ps.store(), Some(&srv), ps.local_state(), 100);
        let use_ask = Ask::Use(AccessVerb::Files);

        let got = cuts(&ps);
        assert!(!got.contains(&guest), "an expired enrolment is not a cut: {got:?}");
        let (allowed, reason) = decide(ps.store(), &srv, ps.local_state(), &guest, &use_ask, 100);
        assert!(!allowed, "the expired guest is still refused");
        assert_ne!(reason, Reason::Freeze, "and not as frozen or removed");
        assert!(!got.contains(&runner), "a runner recorded by a live member stays");

        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: laptop })).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: rec })).unwrap();
        let got = cuts(&ps);
        assert!(got.contains(&laptop), "a frozen member is cut");
        assert!(got.contains(&runner), "a runner whose recorder is frozen is cut");
        assert!(!got.contains(&guest), "the expired guest is still not reported as cut");
    }

    /// OWNEDKEY end to end through the store: a device that redeems an owned
    /// key, recorded by a directly enrolled device, is an owner device under
    /// the name the owner signed in the key, with no owner key signing at
    /// admission; a second redemption of the one-use key admits nobody; the
    /// device does not witness a redemption until an owner Enrol names it; an
    /// owner `Rename` outranks the key's name.
    #[test]
    fn an_owned_key_makes_an_owner_device_under_the_signed_name() {
        let dir = TempDir::new("owned-key-store");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, srv) = gen_ed25519();
        let (rec_kp, rec) = gen_ed25519();
        let (box_kp, boxkey) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let key_id: KeyId = [0x44; 8];
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: srv, until: None, name: Some("srv".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: rec, until: None, name: Some("rec".into()) }),
            sign_phrase(&phrase, Object::OwnedKey { key_id, public: ak_pub, name: "build-2".into(), expires: 10_000 }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let redeem = |who: DeviceKey, nonce: u64| {
            let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &who, nonce, 50)).as_ref().try_into().unwrap();
            sign_ed(&rec_kp, Object::Redeem { key_id, device: who, nonce, at: 50, proof })
        };
        let enrolled = |ps: &PersistentAccessStore| owner_enrolled_devices(ps.store(), Some(&srv), ps.local_state(), 100);
        let names = |ps: &PersistentAccessStore| owner_given_names(ps.store(), Some(&srv), ps.local_state(), 100);
        assert!(!enrolled(&ps).contains(&boxkey), "no redemption yet");
        ps.insert_signed(&redeem(boxkey, 1)).unwrap();
        assert!(enrolled(&ps).contains(&boxkey), "the redeemer is an owner device");
        assert_eq!(names(&ps).get(&boxkey).map(String::as_str), Some("build-2"), "under the name the key carries");
        assert!(is_owner_enrolled(ps.store(), Some(&srv), ps.local_state(), &boxkey, 100));
        // One use: the next redeemer is not admitted.
        ps.insert_signed(&redeem(other, 2)).unwrap();
        assert!(!enrolled(&ps).contains(&other), "an owned key admits one device");
        // WITNESS: the admitted device does not witness a redemption yet.
        let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &other, 3, 51)).as_ref().try_into().unwrap();
        let by_box = sign_ed(&box_kp, Object::Redeem { key_id, device: other, nonce: 3, at: 51, proof });
        ps.insert_signed(&by_box).unwrap();
        assert!(!enrolled(&ps).contains(&other), "a key-admitted device is no witness until an owner Enrol");
        // A rename outranks the key's name.
        ps.insert_signed(&sign_phrase(&phrase, Object::Rename { device: boxkey, name: "ci-box".into(), at: 60 })).unwrap();
        assert_eq!(names(&ps).get(&boxkey).map(String::as_str), Some("ci-box"));
    }

    /// ONE NAME RULE: a reset device rejoins by an owned key under the name
    /// its earlier self (still a member) holds. It is listed under the same
    /// suffixed name a code join would sign for it, never as a second dev-c;
    /// the earlier self keeps dev-c.
    #[test]
    fn an_owned_key_for_a_held_name_names_the_device_as_a_code_join_would() {
        let dir = TempDir::new("owned-key-held-name");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (rec_kp, rec) = gen_ed25519();
        let (_, old_c) = gen_ed25519();
        let (_, new_c) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let key_id: KeyId = [0x45; 8];
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: rec, until: None, name: Some("dev-a".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: old_c, until: None, name: Some("dev-c".into()) }),
            sign_phrase(&phrase, Object::OwnedKey { key_id, public: ak_pub, name: "dev-c".into(), expires: 10_000 }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let taken = owner_taken_names(ps.store(), Some(&rec), ps.local_state(), 100);
        let by_code = unique_device_name(&taken, &new_c, "dev-c");
        assert_ne!(by_code, "dev-c", "a code join is named apart from the earlier self");
        let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &new_c, 1, 50)).as_ref().try_into().unwrap();
        ps.insert_signed(&sign_ed(&rec_kp, Object::Redeem { key_id, device: new_c, nonce: 1, at: 50, proof })).unwrap();
        let names = owner_given_names(ps.store(), Some(&rec), ps.local_state(), 100);
        assert_eq!(names.get(&new_c), Some(&by_code), "the owned key names it as the code join would");
        assert_eq!(names.get(&old_c).map(String::as_str), Some("dev-c"), "the earlier self keeps its name");
        // The owner device then signs the device's own Enrol (no prompt): it
        // carries the name the rule gave, so the name does not change.
        let sk = phrase.signing_key();
        let done = crate::authkey_access::enrol_owned_devices(&mut ps, Some(&rec), sk.public_key(), |m| sk.sign(m).to_vec(), 100);
        assert_eq!(done, vec![new_c], "the owned-key device is enrolled");
        let names = owner_given_names(ps.store(), Some(&rec), ps.local_state(), 100);
        assert_eq!(names.get(&new_c), Some(&by_code), "its Enrol carries the name the rule gave");
        assert_eq!(names.get(&old_c).map(String::as_str), Some("dev-c"));
    }

    /// A rename the owner confirmed from the pending queue is signed inside a
    /// batch, and it names the device all the same: the Enrol's name is read
    /// from a batch, and the Rename must be too.
    #[test]
    fn a_rename_signed_inside_a_batch_names_the_device() {
        let dir = TempDir::new("batch-rename");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let (_, a) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: a, until: None, name: Some("laptop".into()) }),
            sign_phrase(&phrase, Object::Batch {
                items: vec![tunlion_objects::BatchItem { queued_by: me, object: Object::Rename { device: a, name: "desk".into(), at: 50 } }],
            }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let names = owner_given_names(ps.store(), Some(&me), ps.local_state(), 100);
        assert_eq!(names.get(&a).map(String::as_str), Some("desk"), "the confirmed rename names the device");
    }

    /// The membership answer names its cause: an enrolled device is in the
    /// mesh, a frozen one is frozen (not removed), a removed one is removed
    /// (not "not granted"), a stranger is outside.
    #[test]
    fn the_standing_of_a_device_names_why_it_is_not_in_the_mesh() {
        let dir = TempDir::new("standing");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, me) = gen_ed25519();
        let (_, a) = gen_ed25519();
        let (_, b) = gen_ed25519();
        let (_, c) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: a, until: None, name: Some("a".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: b, until: None, name: Some("b".into()) }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let at = |ps: &PersistentAccessStore, d: &DeviceKey| standing_of(ps.store(), Some(&me), ps.local_state(), d, 100);
        assert_eq!(at(&ps, &a), Standing::InMesh);
        assert_eq!(at(&ps, &c), Standing::Outside);
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: a })).unwrap();
        assert_eq!(at(&ps, &a), Standing::Frozen);
        ps.insert_signed(&sign_phrase(&phrase, Object::Remove { device: b })).unwrap();
        assert_eq!(at(&ps, &b), Standing::Removed);
    }

    /// A frozen device is still the owner's for a listing
    /// (`is_owner_device_listed`), whether it joined by a code (its own
    /// Enrol) or by a join key (an owned key's admission), read on the
    /// owner's device or on another member; it is never enrolled for access.
    /// A removed device, and a frozen key the owner never enrolled, are not.
    #[test]
    fn a_frozen_owner_device_is_still_listed_as_the_owners() {
        let dir = TempDir::new("frozen-listed");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (rec_kp, rec) = gen_ed25519();
        let (_, member) = gen_ed25519();
        let (_, by_code) = gen_ed25519();
        let (_, by_key) = gen_ed25519();
        let (_, gone) = gen_ed25519();
        let (_, stranger) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let key_id: KeyId = [0x46; 8];
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: rec, until: None, name: Some("owner".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: member, until: None, name: Some("member".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: by_code, until: None, name: Some("laptop".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: gone, until: None, name: Some("old".into()) }),
            sign_phrase(&phrase, Object::OwnedKey { key_id, public: ak_pub, name: "win".into(), expires: 10_000 }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &by_key, 1, 50)).as_ref().try_into().unwrap();
        ps.insert_signed(&sign_ed(&rec_kp, Object::Redeem { key_id, device: by_key, nonce: 1, at: 50, proof })).unwrap();
        for viewer in [rec, member] {
            let listed = |ps: &PersistentAccessStore, d: &DeviceKey| is_owner_device_listed(ps.store(), Some(&viewer), ps.local_state(), d, 100);
            assert!(listed(&ps, &by_code) && listed(&ps, &by_key), "in good standing, both are the owner's");
        }
        for d in [by_code, by_key, stranger] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: d })).unwrap();
        }
        ps.insert_signed(&sign_phrase(&phrase, Object::Remove { device: gone })).unwrap();
        for viewer in [rec, member] {
            let listed = |d: &DeviceKey| is_owner_device_listed(ps.store(), Some(&viewer), ps.local_state(), d, 100);
            let enrolled = |d: &DeviceKey| is_owner_enrolled(ps.store(), Some(&viewer), ps.local_state(), d, 100);
            for (how, d) in [("a code", by_code), ("a join key", by_key)] {
                assert_eq!(standing_of(ps.store(), Some(&viewer), ps.local_state(), &d, 100), Standing::Frozen);
                assert!(listed(&d), "a frozen device joined by {how} left the owner's devices");
                assert!(!enrolled(&d), "a frozen device joined by {how} is enrolled for access");
            }
            assert!(!listed(&gone), "a removed device is listed as the owner's");
            assert!(!listed(&stranger), "a frozen key the owner never enrolled is listed as the owner's");
        }
    }

    /// A sibling is admitted by the access store alone, by the key it proves:
    /// an enrolled device is admitted, a removed one is refused even while a
    /// roster file still lists it (and holds a valid owner-signed certificate),
    /// and a roster that lists a stranger admits nobody.
    #[test]
    fn a_sibling_is_admitted_by_the_store_not_by_a_roster_file() {
        let dir = TempDir::new("sibling-admission");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let (_, a) = gen_ed25519();
        let (_, b) = gen_ed25519();
        let (_, stranger) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: a, until: None, name: Some("a".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: b, until: None, name: Some("b".into()) }),
            sign_phrase(&phrase, Object::Remove { device: b }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        ps.mark_setup_complete_and_activate(&me).unwrap();
        drop(ps);
        // A roster file that lists the removed device and the stranger, and not `a`.
        std::fs::write(
            dir.0.join("roster.json"),
            serde_json::json!({
                "owner_pub": hex::encode(me), "epoch": 1, "valid_until": u64::MAX,
                "devices": [
                    { "device_pub": hex::encode(b), "petname": "b" },
                    { "device_pub": hex::encode(stranger), "petname": "s" },
                ],
            })
            .to_string(),
        )
        .unwrap();
        let cert = serde_json::json!({ "cert": { "devicePub": hex::encode(me), "userPub": hex::encode([7u8; 32]), "expires": u64::MAX, "issued": 1, "sig": hex::encode([0u8; 64]) } });
        let store = crate::recv::store::DeviceStore::open(&dir.0);
        store.write_local_device_cert_record(&cert).unwrap();
        assert!(store.sibling_admissible(&a, crate::access_store::now_utc_secs()), "an enrolled device is admitted by the store");
        assert!(!store.sibling_admissible(&b, crate::access_store::now_utc_secs()), "a removed device is refused though the roster lists it");
        assert!(!store.sibling_admissible(&stranger, crate::access_store::now_utc_secs()), "a roster listing admits nobody");
    }

    /// ONE answer to "is this key one of the owner's devices": the published
    /// snapshot of the store, read by the fleet-hello admission. A device that
    /// joined through the store holds no certificate, and an enrolled device's
    /// certificate may name a key this device never held: neither changes it.
    #[test]
    fn the_snapshot_counts_an_enrolled_device_one_of_the_owners_and_nobody_else() {
        let dir = TempDir::new("owner-device-now");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let (_, mac) = gen_ed25519();
        let (_, gone) = gen_ed25519();
        let (_, stranger) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: mac, until: None, name: Some("mac".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: gone, until: None, name: Some("gone".into()) }),
            sign_phrase(&phrase, Object::Remove { device: gone }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        ps.mark_setup_complete_and_activate(&me).unwrap();
        drop(ps);
        let cache = SharedAccessStore::default();
        assert!(!cache.owner_device_now(&mac), "nothing is published yet: unknown is no");
        cache.refresh_cut_snapshot(&dir.0, Some(&me), 100);
        assert!(cache.owner_device_now(&mac), "an enrolled device is one of the owner's");
        assert!(!cache.owner_device_now(&gone), "a removed device is not");
        assert!(!cache.owner_device_now(&stranger), "a stranger is not");
    }

    /// The hello admission, end to end over a real store: a device that holds
    /// no certificate (it joined through the store) is admitted as the owner's
    /// device by the key its hello proves, and a key the store does not count
    /// is not, certificate or none. The wiring `control_fleet` runs.
    #[cfg(feature = "fleet")]
    #[test]
    fn a_certless_hello_from_an_enrolled_device_is_admitted_by_the_store_alone() {
        let ident = || {
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
            filament_overlay::Identity::from_pkcs8(pkcs8.as_ref()).unwrap()
        };
        let (mac, stranger) = (ident(), ident());
        let dir = TempDir::new("hello-admission");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: mac.public_key_bytes(), until: None, name: Some("mac".into()) }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        ps.mark_setup_complete_and_activate(&me).unwrap();
        drop(ps);
        let cache = SharedAccessStore::default();
        cache.refresh_cut_snapshot(&dir.0, Some(&me), 100);
        let cb = b"this-link".to_vec();
        let hello = |id: &filament_overlay::Identity| filament_fleet::build_hello(&id.announce(1, &cb), None, "peer");
        let (from_mac, from_stranger) = (hello(&mac), hello(&stranger));
        let bindings = [cb.clone()];

        let owned = crate::recv::fleet::hello_store_owned(&from_mac, &bindings, &cache);
        assert!(owned, "the owner's enrolled device is counted by the store");
        // This device has no owner key and no certificate of its own (owner None).
        let verified = crate::recv::fleet::check_hello(&from_mac, &cb, None, owned, 100).unwrap();
        assert_eq!(verified.device_pub, mac.public_key_bytes());

        let not_owned = crate::recv::fleet::hello_store_owned(&from_stranger, &bindings, &cache);
        assert!(!not_owned, "a key the store does not count is not the owner's");
        assert!(crate::recv::fleet::check_hello(&from_stranger, &cb, None, not_owned, 100).is_err());
        assert!(crate::recv::fleet::check_hello(&from_stranger, &cb, Some([9; 32]), not_owned, 100).is_err());
        // A hello replayed onto another link proves nothing, enrolled or not.
        assert!(!crate::recv::fleet::hello_store_owned(&from_mac, &[b"another-link".to_vec()], &cache));
    }

    /// What a member tells a cut device: the signed Remove or Freeze naming it
    /// (alone or in a batch) and nothing about any other device.
    #[test]
    fn the_cut_notice_holds_the_objects_that_cut_that_device_only() {
        let dir = TempDir::new("cut-notice");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let (_, a) = gen_ed25519();
        let (_, b) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: a, until: None, name: None }),
            sign_phrase(&phrase, Object::Enrol { device: b, until: None, name: None }),
            sign_phrase(&phrase, Object::Freeze { device: a }),
            sign_phrase(&phrase, Object::Remove { device: b }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let decode = |v: Vec<Vec<u8>>| v.iter().map(|b| Signed::decode(b).unwrap().object).collect::<Vec<_>>();
        assert_eq!(decode(cut_objects_for(ps.store(), &a)), vec![Object::Freeze { device: a }]);
        assert_eq!(decode(cut_objects_for(ps.store(), &b)), vec![Object::Remove { device: b }]);
        assert!(cut_objects_for(ps.store(), &me).is_empty(), "a device in good standing is told nothing");
    }

    /// A cut notice as a device returning to its mesh receives it: the
    /// mesh b set up, c joined by code, and later objects only the refusing
    /// member holds. `later` is signed while b is away; `b_holds` says which
    /// of them b heard before it left. Returns b's standing after the notice
    /// `carried` (what the carrier chose to send) is applied the way the
    /// receive loop applies one.
    fn standing_after_notice(
        phrase: &RecoveryPhrase,
        b: [u8; 32],
        b_holds: &[Signed],
        carried: &[Signed],
    ) -> Standing {
        let dir = TempDir::new("notice-b");
        let phrase_pk = phrase.signing_key().public_key();
        let mut pb = PersistentAccessStore::open(&dir.0).unwrap();
        pb.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in b_holds {
            pb.insert_signed(o).unwrap();
        }
        let now = 1_000;
        assert_eq!(standing_of(pb.store(), Some(&b), pb.local_state(), &b, now), Standing::InMesh, "b left in good standing");
        let notice = GossipMsg::Objects {
            root: *pb.store().root(),
            objects: carried.iter().map(Signed::encode).collect(),
        };
        pb.apply_cut_notice(Some(&b), notice).unwrap();
        standing_of(pb.store(), Some(&b), pb.local_state(), &b, now)
    }

    fn device_cred(pk: [u8; 32], on: [u8; 32]) -> Credential {
        Credential { kind: CredKind::Device, key: PublicKey::ed25519(pk), label: "x".into(), held_on: Some(on) }
    }

    fn base_mesh(phrase: &RecoveryPhrase, b: [u8; 32], b_owner: [u8; 32], c: [u8; 32]) -> Vec<Signed> {
        let phrase_pk = phrase.signing_key().public_key();
        vec![
            sign_phrase(phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            }),
            sign_phrase(phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(phrase, Object::Enrol { device: b, until: None, name: Some("dev-b".into()) }),
            sign_phrase(phrase, Object::CredAdd { cred: device_cred(b_owner, b) }),
            sign_phrase(phrase, Object::Enrol { device: c, until: None, name: Some("dev-c".into()) }),
        ]
    }

    /// The one cut a notice proves: signed by an owner credential b already
    /// holds live. b takes it from any carrier (a link that reads as an
    /// outsider's included) and reads its own removal.
    #[test]
    fn a_cut_signed_by_a_credential_the_device_holds_is_taken_from_any_carrier() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let ((_, b), (_, b_owner), (_, c)) = (gen_ed25519(), gen_ed25519(), gen_ed25519());
        let (c_owner, c_owner_pub) = gen_ed25519();
        let mut held = base_mesh(&phrase, b, b_owner, c);
        held.push(sign_phrase(&phrase, Object::CredAdd { cred: device_cred(c_owner_pub, c) }));
        let remove = sign_ed(&c_owner, Object::Remove { device: b });
        assert_eq!(standing_after_notice(&phrase, b, &held, &[remove]), Standing::Removed);
    }

    /// A credential revoked after it signed b's removal: a `cred_rm` voids
    /// every cut it signed. A carrier that hands over the credential and the
    /// Remove and leaves the `cred_rm` out must not remove b, though nothing
    /// in the notice says the credential is gone.
    #[test]
    fn a_revoked_credentials_remove_delivered_without_its_revocation_is_not_taken() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let ((_, b), (_, b_owner), (_, c)) = (gen_ed25519(), gen_ed25519(), gen_ed25519());
        let (x, x_pub) = gen_ed25519();
        let held = base_mesh(&phrase, b, b_owner, c);
        let add_x = sign_phrase(&phrase, Object::CredAdd { cred: device_cred(x_pub, c) });
        let remove = sign_ed(&x, Object::Remove { device: b });
        let revoke_x = sign_phrase(&phrase, Object::CredRm { key: PublicKey::ed25519(x_pub), keep: Vec::new() });
        // The refusing member's view: with the revocation, the Remove does not count.
        let mut full = held.clone();
        full.extend([add_x.clone(), remove.clone(), revoke_x.clone()]);
        let dir = TempDir::new("notice-full");
        let mut pc = PersistentAccessStore::open(&dir.0).unwrap();
        pc.set_root(owner_fingerprint(&phrase.signing_key().public_key())).unwrap();
        for o in &full {
            pc.insert_signed(o).unwrap();
        }
        assert_eq!(standing_of(pc.store(), Some(&c), pc.local_state(), &b, 1_000), Standing::InMesh, "a revoked credential cuts nothing");
        // Delivered alone, without the revocation: b stays.
        assert_eq!(standing_after_notice(&phrase, b, &held, &[add_x.clone(), remove.clone()]), Standing::InMesh);
        assert_eq!(standing_after_notice(&phrase, b, &held, &[remove.clone()]), Standing::InMesh);
        // Revoked before it signed: the same, the credential is never b's to trust from a notice.
        assert_eq!(standing_after_notice(&phrase, b, &held, &[add_x, revoke_x, remove]), Standing::InMesh);
    }

    /// A member made an owner key while b was away removes b with it: b has
    /// not seen that credential, so the notice cannot remove b (a credential
    /// it carries could have been revoked since, and nothing proves it was
    /// not). b learns its removal when a credential it holds signs one, or
    /// when that credential reaches it as part of its own mesh's state.
    #[test]
    fn a_cut_signed_by_a_credential_new_to_the_device_is_not_taken_from_a_notice() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let ((_, b), (_, b_owner), (_, c)) = (gen_ed25519(), gen_ed25519(), gen_ed25519());
        let (c_owner, c_owner_pub) = gen_ed25519();
        let held = base_mesh(&phrase, b, b_owner, c);
        let add_c = sign_phrase(&phrase, Object::CredAdd { cred: device_cred(c_owner_pub, c) });
        let remove = sign_ed(&c_owner, Object::Remove { device: b });
        assert_eq!(standing_after_notice(&phrase, b, &held, &[add_c, remove]), Standing::InMesh);
    }

    /// A removed or frozen device keeps the name the owner gave it: the name
    /// still means that device (a replacement is named apart from it), so a
    /// verb naming it says why it is out, never "no such device".
    #[test]
    fn a_removed_or_frozen_device_keeps_its_name() {
        let dir = TempDir::new("kept-names");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let (_, a) = gen_ed25519();
        let (_, b) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: a, until: None, name: Some("a".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: b, until: None, name: Some("b".into()) }),
            sign_phrase(&phrase, Object::Freeze { device: a }),
            sign_phrase(&phrase, Object::Remove { device: b }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let names = owner_given_names(ps.store(), Some(&me), ps.local_state(), 100);
        assert_eq!(names.get(&a).map(String::as_str), Some("a"), "frozen keeps its name");
        assert_eq!(names.get(&b).map(String::as_str), Some("b"), "removed keeps its name");
    }

    /// A removed key releases its name for a NEW name (it keeps it for display
    /// and for a verb that says why it is out); a frozen one keeps it taken.
    #[test]
    fn a_removed_device_releases_its_name_for_a_new_one() {
        let dir = TempDir::new("released-names");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let (_, a) = gen_ed25519();
        let (_, b) = gen_ed25519();
        let (_, fresh) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: a, until: None, name: Some("pixel".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: b, until: None, name: Some("laptop".into()) }),
            sign_phrase(&phrase, Object::Freeze { device: a }),
            sign_phrase(&phrase, Object::Remove { device: b }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let taken = owner_taken_names(ps.store(), Some(&me), ps.local_state(), 100);
        assert_eq!(taken.get(&a).map(String::as_str), Some("pixel"), "a frozen device keeps its name taken");
        assert!(!taken.contains_key(&b), "a removed one releases it");
        assert_eq!(unique_device_name(&taken, &fresh, "laptop"), "laptop", "a new device may take it, unsuffixed");
        assert_ne!(unique_device_name(&taken, &fresh, "pixel"), "pixel", "a frozen device's name is still taken");
        // Display still knows it.
        let all = owner_given_names(ps.store(), Some(&me), ps.local_state(), 100);
        assert_eq!(all.get(&b).map(String::as_str), Some("laptop"));
    }

    /// Re-joining under the same name: the owner's replacement (the old key's
    /// removal, then the newcomer's enrolment, from `owner_plan::replace_objects`)
    /// leaves exactly one member answering to the name, and the old key out.
    #[test]
    fn a_replacement_leaves_one_member_under_the_name_and_the_old_key_out() {
        let dir = TempDir::new("replace-same-name");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, me) = gen_ed25519();
        let (_, old) = gen_ed25519();
        let (_, new) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: old, until: None, name: Some("pixel-6a".into()) }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        let given: Vec<_> = owner_given_names(ps.store(), Some(&me), ps.local_state(), 100).into_iter().collect();
        assert_eq!(crate::owner_plan::same_name_member("pixel-6a", &new, &given).map(|(k, _)| k), Some(old));
        for o in crate::owner_plan::replace_objects(old, new, "pixel-6a") {
            ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
        }
        assert!(matches!(standing_of(ps.store(), Some(&me), ps.local_state(), &old, 100), Standing::Removed));
        assert!(matches!(standing_of(ps.store(), Some(&me), ps.local_state(), &new, 100), Standing::InMesh));
        let names = owner_given_names(ps.store(), Some(&me), ps.local_state(), 100);
        assert_eq!(names.get(&new).map(String::as_str), Some("pixel-6a"));
    }

    /// ONE notion of "one of ours": a device the engine counts (an owner's
    /// device or a key member) is a member for the overlay as for a shell,
    /// whatever its fleet certificate did; a stranger is not. The device here
    /// joined by a code and became a primary later: its registry says who is
    /// enrolled, and that alone decides.
    #[test]
    fn the_engine_alone_says_which_peers_are_members() {
        let dir = TempDir::new("member-notion");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, me) = gen_ed25519();
        let (_, enrolled) = gen_ed25519();
        let (_, stranger) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        for o in [
            sign_phrase(&phrase, Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: me, until: None, name: Some("me".into()) }),
            sign_phrase(&phrase, Object::Enrol { device: enrolled, until: None, name: Some("dovm".into()) }),
        ] {
            ps.insert_signed(&o).unwrap();
        }
        use crate::access_gate::OverlayAdmission::{NotMember, Route};
        let member = |p: &DeviceKey| crate::access_gate::peer_overlay_in(ps.store(), ps.local_state(), &me, p, 100);
        assert_eq!(member(&enrolled), Route, "an enrolled device is a member with a route");
        assert_eq!(member(&stranger), NotMember, "a device the registry does not hold is not");
        // The owner removes THIS device: it has no members to route to, though
        // it still holds links to devices that remain enrolled.
        ps.insert_signed(&sign_phrase(&phrase, Object::Remove { device: me })).unwrap();
        let member = |p: &DeviceKey| crate::access_gate::peer_overlay_in(ps.store(), ps.local_state(), &me, p, 100);
        assert_eq!(member(&enrolled), NotMember, "a removed device counts no one a member, so it holds no overlay routes");
    }

    /// A route is for an owner's device on BOTH ends: a member that joined with
    /// a group key has none, and a device that is itself only key-joined holds
    /// none (the rule book's group_join journey, in the sim and the real mesh).
    #[test]
    fn a_group_key_member_is_a_member_without_an_overlay_route_either_way() {
        use crate::access_gate::{peer_overlay_in, OverlayAdmission::{MemberNoRoute, Route}};
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (a_kp, a_dev) = gen_ed25519();
        let (_, runner_dev) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let key_id: KeyId = [0x11; 8];
        let mut st = Store::new(owner_fingerprint(&phrase_pk));
        for raw in [
            sign_phrase(&phrase, Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None } }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }),
            sign_phrase(&phrase, Object::AuthKey { key_id, public: ak_pub, uses: Some(5), expires: 10_000, ephemeral: true, groups: Vec::new() }),
        ] {
            st.insert(&raw.encode(), &OwnerVerifier::tunlion()).unwrap();
        }
        let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &runner_dev, 1, 50)).as_ref().try_into().unwrap();
        st.insert(&sign_ed(&a_kp, Object::Redeem { key_id, device: runner_dev, nonce: 1, at: 50, proof }).encode(), &OwnerVerifier::tunlion()).unwrap();
        let local = LocalState::default();
        assert_eq!(peer_overlay_in(&st, &local, &a_dev, &runner_dev, 100), MemberNoRoute, "the owner's device gives a group-key member no route");
        assert_eq!(peer_overlay_in(&st, &local, &runner_dev, &a_dev, 100), MemberNoRoute, "a group-key member holds no route to the owner's device");
        let (_, b_dev) = gen_ed25519();
        st.insert(&sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None }).encode(), &OwnerVerifier::tunlion()).unwrap();
        assert_eq!(peer_overlay_in(&st, &local, &a_dev, &b_dev, 100), Route, "two owner devices route");
    }

    /// The owner's route grant pairs a key-joined router with the device that
    /// routes through it: both ends admit the other's announce (the owner's
    /// exit node in the rehearsal, a server joined with a group key), in the
    /// store's answer and in the published snapshot's alike. Another
    /// key-joined member still gets none, and the revoke takes it back.
    #[test]
    fn an_owner_route_grant_gives_a_key_joined_router_and_its_user_an_overlay_route() {
        use crate::access_gate::{peer_overlay_in, OverlayAdmission::{MemberNoRoute, Route}};
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (a_kp, a_dev) = gen_ed25519();
        let (_, router) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let key_id: KeyId = [0x12; 8];
        let mut st = Store::new(owner_fingerprint(&phrase_pk));
        for raw in [
            sign_phrase(&phrase, Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None } }),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }),
            sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }),
            sign_phrase(&phrase, Object::AuthKey { key_id, public: ak_pub, uses: Some(5), expires: 10_000, ephemeral: false, groups: Vec::new() }),
        ] {
            st.insert(&raw.encode(), &OwnerVerifier::tunlion()).unwrap();
        }
        for (dev, nonce) in [(router, 1), (other, 2)] {
            let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &dev, nonce, 50)).as_ref().try_into().unwrap();
            st.insert(&sign_ed(&a_kp, Object::Redeem { key_id, device: dev, nonce, at: 50, proof }).encode(), &OwnerVerifier::tunlion()).unwrap();
        }
        let local = LocalState::default();
        let snapshot = |st: &Store, me: &DeviceKey| {
            let cache = SharedAccessStore::new();
            cache.set_cut_snapshot(CutSnapshot::Active(Default::default()));
            cache.publish_mesh(st, Some(me), &local, 100);
            cache
        };
        assert_eq!(peer_overlay_in(&st, &local, &a_dev, &router, 100), MemberNoRoute, "no grant yet");
        assert_eq!(snapshot(&st, &a_dev).overlay_admission_now(&router), MemberNoRoute, "no grant yet, published");
        let exit = Grant {
            accounts: None,
            intro: None,
            from: Grantee::Device(a_dev),
            verb: GrantVerb::Route(Prefix::new("0.0.0.0".parse().unwrap(), 0).unwrap()),
            target: Target::Device(router),
            until: None,
        };
        let exit = sign_phrase(&phrase, Object::Grant(exit));
        st.insert(&exit.encode(), &OwnerVerifier::tunlion()).unwrap();
        assert_eq!(peer_overlay_in(&st, &local, &a_dev, &router, 100), Route, "the device that routes admits its router");
        assert_eq!(peer_overlay_in(&st, &local, &router, &a_dev, 100), Route, "the router admits the device it carries");
        assert_eq!(snapshot(&st, &a_dev).overlay_admission_now(&router), Route, "the published answer is the store's");
        assert_eq!(snapshot(&st, &router).overlay_admission_now(&a_dev), Route, "on the router too");
        assert_eq!(peer_overlay_in(&st, &local, &a_dev, &other, 100), MemberNoRoute, "a member the grant does not name");
        assert_eq!(snapshot(&st, &a_dev).overlay_admission_now(&other), MemberNoRoute);
        assert_eq!(peer_overlay_in(&st, &local, &other, &router, 100), MemberNoRoute, "two key members, no grant between them");
        st.insert(&sign_phrase(&phrase, Object::Revoke { grant: exit.hash() }).encode(), &OwnerVerifier::tunlion()).unwrap();
        assert_eq!(peer_overlay_in(&st, &local, &a_dev, &router, 100), MemberNoRoute, "the revoke takes the route back");
        assert_eq!(snapshot(&st, &a_dev).overlay_admission_now(&router), MemberNoRoute);
    }

    /// The overlay route is decided by that one notion: the announce handler
    /// does not wait on, or ask, the fleet certificate (`identity_pending`),
    /// which is a second source that left a device whose hello never verified
    /// with no route and no reader for any peer's datagrams.
    #[test]
    fn an_announce_is_not_gated_on_a_second_notion_of_verified() {
        let src = tunlion_source_scan::source!("recv/dispatch/handlers/control_fleet.rs");
        let start = src.find("pub(in crate::recv::dispatch) async fn on_l3_announce").unwrap();
        let end = src[start..].find("/// `Some(\"depart\")`").unwrap();
        let handler = &src[start..start + end];
        assert!(!handler.contains("identity_pending"), "on_l3_announce gates on the fleet certificate");
        assert!(!handler.contains("fleet_verified") && !handler.contains("fleet_pending"), "on_l3_announce reads fleet state");
    }

    /// Grants and freezes confirmed in a batch (every `pending confirm`, and
    /// `freeze` with its key revocations) are named by their item names, so a
    /// revoke or an unfreeze can name them.
    #[test]
    fn revoke_and_unfreeze_name_batch_items() {
        let dir = TempDir::new("batch-item-names");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, srv) = gen_ed25519();
        let (_, laptop) = gen_ed25519();
        let (_, mac) = gen_ed25519();
        let (phone_owner_kp, phone_owner_pub) = gen_ed25519();
        let (_, phone) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        for d in [srv, laptop, mac, phone] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(phone_owner_pub), label: "phone".into(), held_on: Some(phone) },
            },
        ))
        .unwrap();
        let shell = Grant { accounts: None,
            intro: None,
            from: Grantee::Device(laptop),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Device(srv),
            until: None,
        };
        let batch = sign_phrase(
            &phrase,
            Object::Batch {
                items: vec![
                    BatchItem { queued_by: srv, object: Object::Tag { device: laptop, group: tunlion_objects::test_group("laptops"), nonce: [0; 16] } },
                    BatchItem { queued_by: srv, object: Object::Grant(shell.clone()) },
                ],
            },
        );
        ps.insert_signed(&batch).unwrap();
        let shell_ask = Ask::Use(AccessVerb::Shell);
        let allowed = |ps: &PersistentAccessStore| {
            decide(ps.store(), &srv, ps.local_state(), &laptop, &shell_ask, 100).0
        };
        assert!(allowed(&ps), "the batched grant counts");
        let name = Signed::item_name(&Object::Grant(shell), &batch.signer);
        ps.insert_signed(&sign_phrase(&phrase, Object::Revoke { grant: name })).unwrap();
        assert!(!allowed(&ps), "a revoke naming the batch item ends it");

        // A rank-1 freeze in a batch, then an unfreeze naming the item.
        let fb = sign_ed(
            &phone_owner_kp,
            Object::Batch {
                items: vec![
                    BatchItem { queued_by: phone, object: Object::Freeze { device: mac } },
                    BatchItem { queued_by: phone, object: Object::Tag { device: mac, group: tunlion_objects::test_group("x"), nonce: [0; 16] } },
                ],
            },
        );
        ps.insert_signed(&fb).unwrap();
        let ok = |ps: &PersistentAccessStore| {
            let b = ps.bridge(Some(&srv), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
            Engine::new(&b.objects, &b.local, &b.world, 100).device_ok(&device_id(&mac))
        };
        assert!(!ok(&ps), "the batched freeze cuts");
        let fname = Signed::item_name(&Object::Freeze { device: mac }, &fb.signer);
        ps.insert_signed(&sign_phrase(&phrase, Object::Unfreeze { freeze: fname })).unwrap();
        assert!(ok(&ps), "an unfreeze naming the batch item undoes it");
    }

    /// A grant to a device that is then frozen is listed as not counting,
    /// although its signer is live and nothing revoked it.
    #[test]
    fn a_grant_to_a_cut_device_does_not_count_in_the_list() {
        let dir = TempDir::new("grant-rows-cut-subject");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, srv) = gen_ed25519();
        let (_, laptop) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        for d in [srv, laptop] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        let shell = Grant { accounts: None,
            intro: None,
            from: Grantee::Device(laptop),
            verb: GrantVerb::Use(Verb::Shell),
            target: Target::Device(srv),
            until: None,
        };
        ps.insert_signed(&sign_phrase(&phrase, Object::Grant(shell))).unwrap();
        let row = |ps: &PersistentAccessStore| {
            let rows = grant_rows(ps.store(), Some(&srv), ps.local_state(), 100);
            assert_eq!(rows.len(), 1);
            rows[0].clone()
        };
        let before = row(&ps);
        assert!(before.counts() && !before.subject_cut, "{before:?}");
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: laptop })).unwrap();
        let after = row(&ps);
        assert!(after.signer_live && !after.revoked && !after.ended, "{after:?}");
        assert!(after.subject_cut && !after.counts(), "{after:?}");
    }

    /// Owner-run: a reset device's owner credential stays listed live until
    /// the device is removed. Removing the device cuts every credential held
    /// on it, with no CredRm of its own (driven on real binaries too).
    #[test]
    fn removing_a_device_cuts_the_owner_credentials_held_on_it() {
        let dir = TempDir::new("remove-retires-credentials");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, srv_dev) = gen_ed25519();
        let (_, mac_owner_pub) = gen_ed25519();
        let (_, mac_dev) = gen_ed25519();
        let (_, other_owner_pub) = gen_ed25519();
        let (_, other_dev) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None } },
        ))
        .unwrap();
        for d in [srv_dev, mac_dev, other_dev] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        let cred = |pk: [u8; 32], on: [u8; 32]| Credential {
            kind: CredKind::Device,
            key: PublicKey::ed25519(pk),
            label: "x".into(),
            held_on: Some(on),
        };
        ps.insert_signed(&sign_phrase(&phrase, Object::CredAdd { cred: cred(mac_owner_pub, mac_dev) })).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::CredAdd { cred: cred(other_owner_pub, other_dev) })).unwrap();

        ps.insert_signed(&sign_phrase(&phrase, Object::Remove { device: mac_dev })).unwrap();
        let b = ps.bridge(Some(&srv_dev), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
        let e = Engine::new(&b.objects, &b.local, &b.world, 100);
        let (live, _) = e.credential(&cred_id(&PublicKey::ed25519(mac_owner_pub)));
        assert!(!live, "the removed device's credential is cut");
        let (other_live, _) = e.credential(&cred_id(&PublicKey::ed25519(other_owner_pub)));
        assert!(other_live, "another device's credential is untouched");
    }

    /// The rule book's sequence setup c, owned_join a, code_join b, owner_add a,
    /// remove c (mesh-matrix fuzz seed 2739): c set the mesh up and its owner
    /// key enrolled a and b; a then got an owner key of its own and removes c.
    /// Removing c cuts the owner key held on c, and with it the enrolments that
    /// key signed, unless the removal keeps (re-signs) them. The person takes
    /// the screen's defaults: b stays a member, c is removed. Before the
    /// defaults pre-ticked a device's enrolment, b was cut with c, a closed its
    /// link to b as revoked, and the removal never reached b.
    /// The plan has no attended mode: `remove --yes` and a run with no
    /// terminal accept the same defaults the screen pre-ticks.
    #[test]
    fn removing_the_device_that_enrolled_the_others_keeps_them_by_default() {
        let dir = TempDir::new("remove-keeps-enrolled");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (c_owner, c_owner_pub) = gen_ed25519();
        let (a_owner, a_owner_pub) = gen_ed25519();
        let (_, c_dev) = gen_ed25519();
        let (_, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None } },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        let cred = |pk: [u8; 32], on: [u8; 32]| Credential {
            kind: CredKind::Device,
            key: PublicKey::ed25519(pk),
            label: "x".into(),
            held_on: Some(on),
        };
        let enrol = |d: [u8; 32], n: &str| Object::Enrol { device: d, until: None, name: Some(n.into()) };
        // setup c: its owner key, declared by the phrase and by itself
        ps.insert_signed(&sign_phrase(&phrase, enrol(c_dev, "dev-c"))).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::CredAdd { cred: cred(c_owner_pub, c_dev) })).unwrap();
        ps.insert_signed(&sign_ed(&c_owner, Object::CredAdd { cred: cred(c_owner_pub, c_dev) })).unwrap();
        // owned_join a, code_join b: enrolled by c's owner key
        ps.insert_signed(&sign_ed(&c_owner, enrol(a_dev, "dev-a"))).unwrap();
        ps.insert_signed(&sign_ed(&c_owner, enrol(b_dev, "dev-b"))).unwrap();
        // owner_add a: its own owner key, and its own enrolment re-signed with it
        ps.insert_signed(&sign_phrase(&phrase, Object::CredAdd { cred: cred(a_owner_pub, a_dev) })).unwrap();
        ps.insert_signed(&sign_ed(&a_owner, Object::CredAdd { cred: cred(a_owner_pub, a_dev) })).unwrap();
        ps.insert_signed(&sign_ed(&a_owner, enrol(a_dev, "dev-a"))).unwrap();
        let standing = |ps: &PersistentAccessStore, d: &DeviceKey| standing_of(ps.store(), Some(&a_dev), ps.local_state(), d, 100);
        assert_eq!(standing(&ps, &b_dev), Standing::InMesh);
        // remove c on a, taking every default (at the prompt or with --yes)
        let plan = crate::owner_plan::removal_items(&ps, &a_dev, &c_dev, &[]);
        let keeps: Vec<bool> = plan.iter().map(|p| p.keep).collect();
        let objects = crate::owner_plan::removal_objects(c_dev, &plan, &keeps);
        let items = objects.into_iter().map(|object| BatchItem { queued_by: a_dev, object }).collect();
        ps.insert_signed(&sign_ed(&a_owner, Object::Batch { items })).unwrap();
        assert_eq!(standing(&ps, &c_dev), Standing::Removed);
        assert_eq!(standing(&ps, &a_dev), Standing::InMesh);
        assert_eq!(standing(&ps, &b_dev), Standing::InMesh, "b, enrolled by the removed device, stays: plan {plan:?}");
        assert!(!all_cut_devices(ps.store(), Some(&a_dev), ps.local_state(), 100).contains(&b_dev), "b's link is not cut");
    }

    /// Every order of the owner's ledger actions over three devices, to depth 5,
    /// on the real store and engine (not a model of them): after each one, a
    /// credential the engine counts live is held on a device the engine counts
    /// as a member in good standing (enrolled, not removed, not frozen). The
    /// fuzzer reaches this ledger through the CLI by random sequences; this
    /// visits every one of these orders, so "a removed device's credential
    /// stays listed" is answered for all of them, not for the ones drawn.
    /// The check reads only the store, so a store already walked with as many
    /// steps left is not walked again: every order is covered, each distinct
    /// store is judged once.
    #[test]
    fn a_live_credential_is_always_held_on_a_device_in_good_standing() {
        const DEPTH: usize = 5;
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let verifier = OwnerVerifier::tunlion();
        let (_, srv) = gen_ed25519();
        let (_, x) = gen_ed25519();
        let (_, y) = gen_ed25519();
        let (_, kx) = gen_ed25519();
        let (_, ky) = gen_ed25519();
        let cred = |pk: [u8; 32], on: [u8; 32]| Credential {
            kind: CredKind::Device,
            key: PublicKey::ed25519(pk),
            label: "x".into(),
            held_on: Some(on),
        };
        let mut base = Store::new(owner_fingerprint(&phrase_pk));
        for o in [
            Object::Genesis { cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None } },
            Object::Enrol { device: srv, until: None, name: None },
        ] {
            base.insert(&sign_phrase(&phrase, o).encode(), &verifier).unwrap();
        }
        // Signing is deterministic: an unfreeze names the one freeze object.
        let freeze_of = |d: [u8; 32]| sign_phrase(&phrase, Object::Freeze { device: d }).hash();
        let actions: Vec<(&str, Signed)> = vec![
            ("enrol x", Object::Enrol { device: x, until: None, name: None }),
            ("enrol y", Object::Enrol { device: y, until: None, name: None }),
            ("cred on x", Object::CredAdd { cred: cred(kx, x) }),
            ("cred on y", Object::CredAdd { cred: cred(ky, y) }),
            ("remove x", Object::Remove { device: x }),
            ("remove y", Object::Remove { device: y }),
            ("freeze x", Object::Freeze { device: x }),
            ("freeze y", Object::Freeze { device: y }),
            ("unfreeze x", Object::Unfreeze { freeze: freeze_of(x) }),
            ("unfreeze y", Object::Unfreeze { freeze: freeze_of(y) }),
            ("cred x removed", Object::CredRm { key: PublicKey::ed25519(kx), keep: vec![] }),
            ("cred y removed", Object::CredRm { key: PublicKey::ed25519(ky), keep: vec![] }),
        ]
        .into_iter()
        .map(|(l, o)| (l, sign_phrase(&phrase, o)))
        .collect();
        let holders = [(kx, x, "x"), (ky, y, "y")];
        struct Walk<'a> {
            actions: &'a [(&'static str, Signed)],
            verifier: &'a OwnerVerifier,
            holders: &'a [([u8; 32], [u8; 32], &'static str)],
            srv: [u8; 32],
            // store -> the most steps left it was walked with
            walked: std::collections::HashMap<Hash, usize>,
            judged: usize,
            refused: usize,
            violations: Vec<String>,
        }
        impl Walk<'_> {
            fn go(&mut self, store: &Store, path: &mut Vec<&'static str>, left: usize) {
                let fp = store.fingerprint();
                match self.walked.get(&fp) {
                    Some(&had) if had >= left => return,
                    Some(_) => {}
                    None => {
                        self.judged += 1;
                        let b = bridge_store(store, Some(&self.srv), &LocalState::default(), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
                        let e = Engine::new(&b.objects, &b.local, &b.world, 100);
                        for (k, dev, name) in self.holders {
                            let (live, declared) = e.credential(&cred_id(&PublicKey::ed25519(*k)));
                            let held_on = declared.and_then(|(_, h)| h);
                            if live && held_on == Some(device_id(dev)) && !e.device_ok(&device_id(dev)) && self.violations.len() < 6 {
                                self.violations.push(format!("credential on {name} live, its device is not ok, after: {}", path.join(", ")));
                            }
                        }
                    }
                }
                self.walked.insert(fp, left);
                if left == 0 {
                    return;
                }
                for (label, obj) in self.actions {
                    let mut next = store.clone();
                    if next.insert(&obj.encode(), self.verifier).is_err() {
                        self.refused += 1;
                        continue;
                    }
                    path.push(label);
                    self.go(&next, path, left - 1);
                    path.pop();
                }
            }
        }
        let mut w = Walk { actions: &actions, verifier: &verifier, holders: &holders, srv, walked: Default::default(), judged: 0, refused: 0, violations: Vec::new() };
        w.go(&base, &mut Vec::new(), DEPTH);
        let orders: usize = (0..=DEPTH).map(|d| actions.len().pow(d as u32)).sum();
        // The counts the rule book's COVERAGE.md reports (`--nocapture` shows them).
        eprintln!(
            "ledger exploration: depth {DEPTH}, {} actions, {orders} orders, {} distinct stores judged, {} refused inserts",
            actions.len(),
            w.judged,
            w.refused
        );
        assert!(w.judged > 500, "judged only {} stores", w.judged);
        assert!(w.violations.is_empty(), "{} stores judged; first violations:\n{}", w.judged, w.violations.join("\n"));
    }

    #[test]
    fn unfreeze_enforces_rank_and_distinct_device_rules() {
        let dir = TempDir::new("unfreeze-rules");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, srv_dev) = gen_ed25519();
        let (mac_owner_kp, mac_owner_pub) = gen_ed25519();
        let (_, mac_dev) = gen_ed25519();
        let (phone_owner_kp, phone_owner_pub) = gen_ed25519();
        let (_, phone_dev) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: srv_dev, until: None, name: None })).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: mac_dev, until: None, name: None })).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: phone_dev, until: None, name: None })).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(mac_owner_pub), label: "mac".into(), held_on: Some(mac_dev) },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(phone_owner_pub), label: "phone".into(), held_on: Some(phone_dev) },
            },
        ))
        .unwrap();

        // Rank-1 CredRm is refused by Store.
        let r1_rm = sign_ed(&mac_owner_kp, Object::CredRm { key: PublicKey::ed25519(phone_owner_pub), keep: vec![] });
        assert!(ps.insert_signed(&r1_rm).is_err());

        // Rank-1 freeze cannot be unfrozen by a credential held on the frozen device itself.
        let r1_freeze = sign_ed(&phone_owner_kp, Object::Freeze { device: mac_dev });
        ps.insert_signed(&r1_freeze).unwrap();
        ps.insert_signed(&sign_ed(&mac_owner_kp, Object::Unfreeze { freeze: r1_freeze.hash() })).unwrap();
        let b1 = ps.bridge(Some(&srv_dev), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
        assert!(
            !Engine::new(&b1.objects, &b1.local, &b1.world, 100).device_ok(&device_id(&mac_dev)),
            "credential on frozen device must not unfreeze it"
        );

        // Rank-2 freeze of phone_dev is final (cannot be unfrozen even by phrase).
        let r2_freeze = sign_phrase(&phrase, Object::Freeze { device: phone_dev });
        ps.insert_signed(&r2_freeze).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Unfreeze { freeze: r2_freeze.hash() })).unwrap();
        let b2 = ps.bridge(Some(&srv_dev), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
        assert!(
            !Engine::new(&b2.objects, &b2.local, &b2.world, 100).device_ok(&device_id(&phone_dev)),
            "rank-2 freeze must be final"
        );
    }

    #[test]
    fn non_member_signer_quota_preserves_room_for_member_and_owner_objects() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_a_kp, a_dev) = gen_ed25519();
        let (out_kp, out_dev) = gen_ed25519();
        let (_, late_dev) = gen_ed25519();

        let mut st = Store::new(root);
        st.insert(
            &sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential {
                        kind: CredKind::Phrase,
                        key: phrase_pk,
                        label: "p".into(),
                        held_on: None,
                    },
                },
            )
            .encode(),
            &OwnerVerifier::tunlion(),
        )
        .unwrap();
        st.insert(
            &sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }).encode(),
            &OwnerVerifier::tunlion(),
        )
        .unwrap();
        st.insert(
            &sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }).encode(),
            &OwnerVerifier::tunlion(),
        )
        .unwrap();

        let batch: Vec<Vec<u8>> = (1u64..=6)
            .map(|p| {
                sign_ed(
                    &out_kp,
                    Object::Publish { service: format!("svc-{p}"), port: 8000 + p as u16 },
                )
                .encode()
            })
            .collect();
        let filtered = filter_gossip_incoming_objects_with_caps(
            &st,
            GossipPeerScope::Outsider(out_dev),
            &batch,
            false,
            100,
            5,
            2,
            &OwnerVerifier::tunlion(),
        );
        assert_eq!(filtered.len(), 2, "outsider signer should be capped per signer");
        let refs: Vec<&[u8]> = filtered.iter().map(|b| b.as_slice()).collect();
        assert_eq!(st.insert_many(&refs, &OwnerVerifier::tunlion()), vec![]);
        assert_eq!(st.len(), 5);

        // Even once the store is at or above the global non-member cap, owner enrolments still pass.
        let owner_enrol =
            vec![sign_phrase(&phrase, Object::Enrol { device: late_dev, until: None, name: None }).encode()];
        let enrol_filtered = filter_gossip_incoming_objects_with_caps(
            &st,
            GossipPeerScope::OwnerEnrolled,
            &owner_enrol,
            true,
            100,
            5,
            2,
            &OwnerVerifier::tunlion(),
        );
        assert_eq!(enrol_filtered.len(), 1);
    }

    #[test]
    fn denied_history_quota_reserves_room_and_sets_history_full_flag() {
        let dir = TempDir::new("history-cap");
        let (kp, dev) = gen_ed25519();
        let (_, peer) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();

        assert!(ps
            .append_history_with_caps(&dev, 100, peer, "files", "denied", 2, 4, 10_000, |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap()
            .is_some());
        assert!(ps
            .append_history_with_caps(&dev, 101, peer, "files", "denied", 2, 4, 10_000, |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap()
            .is_some());
        assert!(
            ps.append_history_with_caps(&dev, 102, peer, "files", "denied", 2, 4, 10_000, |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap()
            .is_none(),
            "denied history past cap should skip cleanly without erroring"
        );

        // Reserved capacity remains usable for allowed entries up to max_entries.
        assert!(ps
            .append_history_with_caps(&dev, 103, peer, "files", "allowed", 2, 4, 10_000, |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap()
            .is_some());
        assert!(ps
            .append_history_with_caps(&dev, 104, peer, "files", "allowed", 2, 4, 10_000, |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap()
            .is_some());
        assert!(!ps.local_state().history_full);

        assert!(
            ps.append_history_with_caps(&dev, 105, peer, "files", "allowed", 2, 4, 10_000, |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap()
            .is_none()
        );
        assert!(ps.local_state().history_full);

        let reopened = PersistentAccessStore::open(&dir.0).unwrap();
        assert!(reopened.local_state().history_full);
    }

    #[test]
    fn set_root_cas_refuses_a_different_root_and_any_set_after_setup() {
        let dir = TempDir::new("root-cas");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let other_root = owner_fingerprint(&RecoveryPhrase::generate().unwrap().signing_key().public_key());
        let (_, a_dev) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root_cas(root).unwrap();
        ps.set_root_cas(root).unwrap();
        let err = ps.set_root_cas(other_root).unwrap_err();
        assert!(err.to_string().contains("different mesh"), "{err}");
        // Complete the setup, then even the same root refuses.
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: phrase_pk,
                    label: "p".into(),
                    held_on: None,
                },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
            .unwrap();
        ps.mark_setup_complete_and_activate(&a_dev).unwrap();
        let err = ps.set_root_cas(root).unwrap_err();
        assert!(err.to_string().contains("setup is complete"), "{err}");
        assert_eq!(ps.local_state().root_hash().unwrap(), Some(root), "root never moved");
    }

    #[test]
    fn set_root_cas_refuses_a_root_on_a_completed_rootless_store() {
        // Setup-complete with no root set is an inconsistent store: CAS
        // refuses to root it rather than blessing the state.
        let dir = TempDir::new("root-cas-complete");
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.local_state.setup_complete = true;
        write_local_state(&ps.local_path, &ps.local_state).unwrap();
        let root = owner_fingerprint(&RecoveryPhrase::generate().unwrap().signing_key().public_key());
        let err = ps.set_root_cas(root).unwrap_err();
        assert!(err.to_string().contains("setup is complete"), "{err}");
    }

    #[test]
    fn cut_snapshot_activation_cache_invalidation_and_repair_work_together() {
        let dir = TempDir::new("activate-repair");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();
        let (_, b_dev) = gen_ed25519();

        let cache = SharedAccessStore::new();
        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            ps.insert_signed(&sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential {
                        kind: CredKind::Phrase,
                        key: phrase_pk,
                        label: "p".into(),
                        held_on: None,
                    },
                },
            ))
            .unwrap();
            assert!(!PersistentAccessStore::exists(&dir.0));
            assert!(PersistentAccessStore::has_files(&dir.0));
            assert!(ps.activate_for(&a_dev).is_err(), "cannot activate without mesh and enrol");

            ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
                .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
                .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None, name: None }))
                .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: b_dev }))
                .unwrap();
            ps.mark_setup_complete_and_activate(&a_dev).unwrap();
            assert!(PersistentAccessStore::exists(&dir.0));
        }

        let snap = cache.refresh_cut_snapshot(&dir.0, Some(&a_dev), 100);
        assert!(matches!(snap, Some(CutSnapshot::Active(_))));
        assert_eq!(cache.peer_standing(&b_dev), PeerStanding::Cut);
        assert_eq!(cache.peer_standing(&a_dev), PeerStanding::Admitted);

        // Failing closure invalidates the cached handle instead of retaining uncommitted edits.
        let mut stale_gen = sign_phrase(&phrase, Object::Enrol { device: [0x99u8; 32], until: None, name: None });
        stale_gen.sig[0] ^= 0xff;
        let _: anyhow::Result<()> = cache.with_store(&dir.0, |ps| {
            ps.local_state.history_full = true;
            anyhow::bail!("simulated failure after in-memory edit");
        });
        // Cache was dropped cleanly on failure; reopening yields exact persisted state.
        let (count_after_fail, history_full) =
            cache.with_store(&dir.0, |ps| Ok((ps.store().len(), ps.local_state().history_full))).unwrap();
        assert_eq!(count_after_fail, 5);
        assert!(!history_full);

        // Append corrupt invalid-sig frame and recover with repair_store (quarantining the frame).
        let log_path = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let mut raw = fs::read(&log_path).unwrap();
        let bad = stale_gen.encode();
        raw.extend_from_slice(&(bad.len() as u32).to_be_bytes());
        raw.extend_from_slice(&bad);
        fs::write(&log_path, raw).unwrap();
        assert!(PersistentAccessStore::open(&dir.0).is_err());

        let rep = repair_store(&dir.0, &a_dev, &OwnerVerifier::tunlion()).unwrap();
        assert_eq!(rep.kept_objects, 5);
        assert_eq!(rep.dropped_frames, 1);
        assert!(rep.quarantine_path.as_ref().is_some_and(|p| p.exists()));
        assert!(rep.active);
        let reopened = PersistentAccessStore::open(&dir.0).unwrap();
        assert_eq!(reopened.store().len(), 5);
    }

    #[test]
    fn outsider_self_signed_revokes_are_capped_by_quota() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();
        let (out_kp, out_dev) = gen_ed25519();

        let mut st = Store::new(root);
        st.insert(
            &sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
                },
            )
            .encode(),
            &OwnerVerifier::tunlion(),
        )
        .unwrap();
        st.insert(
            &sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }).encode(),
            &OwnerVerifier::tunlion(),
        )
        .unwrap();
        st.insert(
            &sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }).encode(),
            &OwnerVerifier::tunlion(),
        )
        .unwrap();

        let revokes: Vec<Vec<u8>> = (1u8..=8)
            .map(|i| sign_ed(&out_kp, Object::Revoke { grant: [i; 32] }).encode())
            .collect();
        let filtered = filter_gossip_incoming_objects_with_caps(
            &st,
            GossipPeerScope::Outsider(out_dev),
            &revokes,
            false,
            100,
            5,
            2,
            &OwnerVerifier::tunlion(),
        );
        assert_eq!(filtered.len(), 2, "outsider revokes must obey cap and quota");
        let refs: Vec<&[u8]> = filtered.iter().map(|b| b.as_slice()).collect();
        assert_eq!(st.insert_many(&refs, &OwnerVerifier::tunlion()), vec![]);
        assert_eq!(st.len(), 5);

        let more = vec![sign_ed(&out_kp, Object::Revoke { grant: [0xaa; 32] }).encode()];
        let over = filter_gossip_incoming_objects_with_caps(
            &st,
            GossipPeerScope::Outsider(out_dev),
            &more,
            false,
            100,
            5,
            2,
            &OwnerVerifier::tunlion(),
        );
        assert!(over.is_empty(), "store at cap must reject further outsider revokes");
    }

    #[test]
    fn key_joined_runner_objects_are_capped_by_quota() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (a_kp, a_dev) = gen_ed25519();
        let (runner_kp, runner_dev) = gen_ed25519();
        let (ak_kp, ak_pub) = gen_ed25519();
        let key_id: KeyId = [0x11; 8];

        let mut st = Store::new(root);
        for raw in [
            sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
                },
            )
            .encode(),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }).encode(),
            sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }).encode(),
            sign_phrase(
                &phrase,
                Object::AuthKey {
                    key_id,
                    public: ak_pub,
                    uses: Some(5),
                    expires: 10_000,
                    ephemeral: true,
                    groups: Vec::new(),
                },
            )
            .encode(),
        ] {
            st.insert(&raw, &OwnerVerifier::tunlion()).unwrap();
        }
        let proof: [u8; 64] = ak_kp
            .sign(&redeem_bytes(&key_id, &runner_dev, 1, 50))
            .as_ref()
            .try_into()
            .unwrap();
        st.insert(
            &sign_ed(
                &a_kp,
                Object::Redeem { key_id, device: runner_dev, nonce: 1, at: 50, proof },
            )
            .encode(),
            &OwnerVerifier::tunlion(),
        )
        .unwrap();

        let scope = classify_peer_scope(&st, Some(&a_dev), &LocalState::default(), &runner_dev, 100);
        assert_eq!(scope, GossipPeerScope::KeyJoined(runner_dev));

        let runner_objs: Vec<Vec<u8>> = (1u8..=6)
            .map(|i| {
                sign_ed(
                    &runner_kp,
                    Object::Publish { service: format!("r-{i}"), port: 9000 + i as u16 },
                )
                .encode()
            })
            .collect();
        let filtered = filter_gossip_incoming_objects_with_caps(
            &st,
            scope,
            &runner_objs,
            false,
            100,
            16_384,
            2,
            &OwnerVerifier::tunlion(),
        );
        assert_eq!(filtered.len(), 2, "key-joined member must obey per-signer quota");
    }

    #[test]
    fn replayed_held_safety_object_does_not_bypass_rate_limit_and_only_first_candidate_checked() {
        let dir = TempDir::new("safety-rate");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();
        let (out_kp, _) = gen_ed25519();

        let held_freeze = sign_phrase(&phrase, Object::Freeze { device: [0x55; 32] });
        let new_freeze = sign_phrase(&phrase, Object::Freeze { device: [0x77; 32] });

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
            .unwrap();
        ps.insert_signed(&held_freeze).unwrap();
        ps.mark_setup_complete_and_activate(&a_dev).unwrap();
        drop(ps);

        let cache = SharedAccessStore::new();
        cache.refresh_cut_snapshot(&dir.0, Some(&a_dev), 100);
        let verifier = OwnerVerifier::tunlion();

        // Already-held safety object replay does not exempt from rate limit.
        let replay_msg = GossipMsg::Objects {
            root,
            objects: vec![held_freeze.encode()],
        };
        assert!(cache.unheld_privileged_safety_candidate(&replay_msg).is_none());

        // Candidate hidden past index 0 is ignored by loop precheck (checks at most 1).
        let buried_msg = GossipMsg::Objects {
            root,
            objects: vec![held_freeze.encode(), new_freeze.encode()],
        };
        assert!(cache.unheld_privileged_safety_candidate(&buried_msg).is_none());

        // Outsider self-signed Revoke at index 0 is ignored.
        let outsider_msg = GossipMsg::Objects {
            root,
            objects: vec![sign_ed(&out_kp, Object::Revoke { grant: [0x22; 32] }).encode()],
        };
        assert!(cache.unheld_privileged_safety_candidate(&outsider_msg).is_none());

        // Forged owner-claimed Freeze passes loop-side candidate check (no signature work on loop),
        // then is rejected on the store lane.
        let mut forged = new_freeze.clone();
        forged.sig[0] ^= 0xff;
        let forged_msg = GossipMsg::Objects {
            root,
            objects: vec![forged.encode()],
        };
        let cand = cache
            .unheld_privileged_safety_candidate(&forged_msg)
            .expect("forged privileged header reaches lane verifier");
        let lane_ok = cache
            .with_store(&dir.0, |ps| {
                Ok(verify_unheld_privileged_safety_on_lane(
                    &cand,
                    ps.store(),
                    Some(&a_dev),
                    ps.local_state(),
                    100,
                    &verifier,
                ))
            })
            .unwrap();
        assert!(!lane_ok, "lane verification must reject invalid signature");

        // Unheld valid Freeze at index 0 passes both loop precheck and lane verification.
        let valid_msg = GossipMsg::Objects {
            root,
            objects: vec![new_freeze.encode(), held_freeze.encode()],
        };
        let cand = cache
            .unheld_privileged_safety_candidate(&valid_msg)
            .expect("unheld privileged safety candidate at index 0 should pass");
        let lane_ok = cache
            .with_store(&dir.0, |ps| {
                Ok(verify_unheld_privileged_safety_on_lane(
                    &cand,
                    ps.store(),
                    Some(&a_dev),
                    ps.local_state(),
                    100,
                    &verifier,
                ))
            })
            .unwrap();
        assert!(lane_ok);
    }

    #[test]
    fn repair_keeps_active_marker_and_fails_closed_on_corrupt_genesis() {
        let dir = TempDir::new("repair-corrupt-genesis");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();

        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            ps.insert_signed(&sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
                },
            ))
            .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
                .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
                .unwrap();
            ps.mark_setup_complete_and_activate(&a_dev).unwrap();
        }

        // Flip a byte inside the first frame (Genesis) so it refuses to verify.
        let log_path = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let mut raw = fs::read(&log_path).unwrap();
        raw[10] ^= 0xff;
        fs::write(&log_path, &raw).unwrap();

        let err = repair_store(&dir.0, &a_dev, &OwnerVerifier::tunlion()).unwrap_err();
        assert!(err.to_string().contains("fail-closed"), "{err}");
        assert!(PersistentAccessStore::exists(&dir.0), "active marker must never be removed by repair");
    }

    #[test]
    fn repair_quarantines_corrupt_local_json_without_clearing_never_switches() {
        let dir = TempDir::new("repair-corrupt-local");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();

        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(root).unwrap();
            ps.insert_signed(&sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
                },
            ))
            .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
                .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
                .unwrap();
            ps.update_local_settings(|ls| {
                ls.never.insert("shell".into());
                ls.explicit_only = Some(true);
            })
            .unwrap();
            ps.mark_setup_complete_and_activate(&a_dev).unwrap();
        }

        let local_path = dir.0.join(ACCESS_DIR).join(LOCAL_FILE);
        fs::write(&local_path, "{corrupt json").unwrap();
        let err = repair_store(&dir.0, &a_dev, &OwnerVerifier::tunlion()).unwrap_err();
        assert!(err.to_string().contains("corrupt local state quarantined"), "{err}");
        let entries: Vec<_> = fs::read_dir(dir.0.join(ACCESS_DIR))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.iter().any(|n| n.starts_with("local.json.corrupt-")),
            "expected quarantined local.json backup in {entries:?}"
        );

        // Salvageable JSON object with all required local switch keys preserves `never` and reports lost fields.
        fs::write(&local_path, r#"{"never":["shell"],"explicit_only":true,"local_only":false}"#).unwrap();
        let rep = repair_store(&dir.0, &a_dev, &OwnerVerifier::tunlion()).unwrap();
        assert!(rep.local_quarantined.is_some());
        assert!(rep.local_lost_fields.contains(&"last_heard".to_string()));
        let reopened = PersistentAccessStore::open(&dir.0).unwrap();
        assert!(reopened.local_state().never.contains("shell"));
        assert_eq!(reopened.local_state().explicit_only, Some(true));
        assert!(!reopened.local_state().local_only);
    }

    #[test]
    fn repair_refuses_corrupt_local_json_missing_never_or_local_only_keys() {
        let dir = TempDir::new("repair-missing-switches");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, a_dev) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None }))
            .unwrap();
        ps.mark_setup_complete_and_activate(&a_dev).unwrap();
        drop(ps);

        let local_path = dir.0.join(ACCESS_DIR).join(LOCAL_FILE);
        // Valid JSON missing `never` (with extra invalid field to trigger salvage path).
        fs::write(&local_path, r#"{"explicit_only":true,"local_only":true,"last_heard":"bad"}"#).unwrap();
        let err = repair_store(&dir.0, &a_dev, &OwnerVerifier::tunlion()).unwrap_err();
        assert!(err.to_string().contains("never"), "{err}");

        // Valid JSON missing `local_only`.
        fs::write(&local_path, r#"{"explicit_only":true,"never":["shell"],"last_heard":"bad"}"#).unwrap();
        let err = repair_store(&dir.0, &a_dev, &OwnerVerifier::tunlion()).unwrap_err();
        assert!(err.to_string().contains("local_only"), "{err}");
    }

    #[test]
    fn activate_for_requires_self_enrol_and_repair_refuses_half_finished_setup() {
        let dir = TempDir::new("half-setup");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, self_dev) = gen_ed25519();
        let (_, other_dev) = gen_ed25519();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "p".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: other_dev, until: None, name: None }))
            .unwrap();

        // Enrolling only another device cannot activate self.
        assert!(ps.mark_setup_complete_and_activate(&self_dev).is_err());

        // Even with self Enrol written, before marker/setup_complete repair refuses to activate.
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: self_dev, until: None, name: None }))
            .unwrap();
        drop(ps);
        let rep = repair_store(&dir.0, &self_dev, &OwnerVerifier::tunlion()).unwrap();
        assert!(!rep.active, "repair must never activate an unfinished setup");
        assert!(!PersistentAccessStore::exists(&dir.0));
    }

    #[test]
    fn denied_history_cap_counts_only_denied_and_compacts_expired_90_day_entries() {
        let dir = TempDir::new("hist-retention");
        let (kp, dev) = gen_ed25519();
        let (_, peer) = gen_ed25519();
        let cache = SharedAccessStore::new();

        // Add 4 allowed entries first (> denied_cap = 2); next denied entry must STILL record!
        let base_t = 1_700_000_000u64;
        cache
            .with_store(&dir.0, |ps| {
                for i in 0..4u64 {
                    assert!(ps
                        .append_history_with_caps(
                            &dev,
                            base_t + i,
                            peer,
                            "shell",
                            "allowed",
                            2,
                            6,
                            HISTORY_RETENTION_SECS,
                            |m| kp.sign(m).as_ref().to_vec(),
                        )?
                        .is_some());
                }
                assert!(
                    ps.append_history_with_caps(
                        &dev,
                        base_t + 10,
                        peer,
                        "shell",
                        "denied",
                        2,
                        6,
                        HISTORY_RETENTION_SECS,
                        |m| kp.sign(m).as_ref().to_vec(),
                    )?
                    .is_some(),
                    "allowed count >= denied_cap must not block denied entry"
                );
                assert!(ps
                    .append_history_with_caps(
                        &dev,
                        base_t + 11,
                        peer,
                        "shell",
                        "denied",
                        2,
                        6,
                        HISTORY_RETENTION_SECS,
                        |m| kp.sign(m).as_ref().to_vec(),
                    )?
                    .is_some());
                // Now store has 6 entries, all older than 90 days when next event arrives at +91d.
                let next_t = base_t + HISTORY_RETENTION_SECS + 1000;
                let h = ps.append_history_with_caps(
                    &dev,
                    next_t,
                    peer,
                    "files",
                    "allowed",
                    2,
                    6,
                    HISTORY_RETENTION_SECS,
                    |m| kp.sign(m).as_ref().to_vec(),
                )?;
                assert!(h.is_some(), "expired entries older than 90d should compact to make room");
                assert!(!ps.local_state().history_full);
                Ok(())
            })
            .unwrap();

        // Verify cache survived and compacted chain has monotonic seq ending at seq 6.
        let links = cache
            .with_store(&dir.0, |ps| Ok(ps.store().history(&dev)))
            .unwrap();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].seq, 5);
        assert_eq!(links[1].seq, 6);
        assert_eq!(links[1].prev, links[0].hash);

        // Peer audit with previously held head at seq 4 continues cleanly across compacted prefix
        // because THIS device recorded that held head more than retention_secs ago.
        let peer_dir = TempDir::new("hist-audit-compacted");
        let mut peer_ps = PersistentAccessStore::open(&peer_dir.0).unwrap();
        let orig = PersistentAccessStore::open(&dir.0).unwrap();
        for (_, s) in orig.store().iter() {
            peer_ps.insert_signed(s).unwrap();
        }
        let next_t = base_t + HISTORY_RETENTION_SECS + 1000;
        let tip = Head { len: 7, hash: links[1].hash };
        assert_eq!(
            audit_peer_history_at(
                peer_ps.store(),
                &dev,
                Some(Head { len: 5, hash: links[0].prev }),
                Some(base_t + 10),
                Some(tip),
                next_t,
                HISTORY_RETENTION_SECS,
            ),
            HistoryAudit::Advanced(tip)
        );
    }

    #[test]
    fn audit_accepts_compacted_prefix_when_local_held_head_aged_past_90_days() {
        let dir = TempDir::new("hist-audit-aged-local-head");
        let (kp, dev) = gen_ed25519();
        let (_, peer) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        let t0 = 1_700_000_000u64;
        for i in 0..4u64 {
            ps.append_history(&dev, t0 + i, peer, "shell", "allowed", |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let all = ps.store().history(&dev);
        assert_eq!(all.len(), 4);

        // Retain only recent entry seq 3 (its `at` is recent: e.g. 1 day before now), while
        // the audited peer compacted seq 0..=2 and THIS device recorded seq 1 91 days ago.
        let recorded_at = t0 + 1;
        let now = recorded_at + HISTORY_RETENTION_SECS + 86_400;
        let mut subset = Store::new([0u8; 32]);
        let seq3_signed = ps.store().get(&all[3].hash).unwrap().encode();
        subset.insert(&seq3_signed, &OwnerVerifier::tunlion()).unwrap();

        let held = Head { len: 2, hash: all[1].hash };
        let reported = Head { len: 4, hash: all[3].hash };
        assert_eq!(
            audit_peer_history_at(
                &subset,
                &dev,
                Some(held),
                Some(recorded_at),
                Some(reported),
                now,
                HISTORY_RETENTION_SECS,
            ),
            HistoryAudit::Advanced(reported)
        );
    }

    #[test]
    fn audit_flags_compacted_prefix_when_local_held_head_was_recorded_recently() {
        let dir = TempDir::new("hist-audit-recent-local-head");
        let (kp, dev) = gen_ed25519();
        let (_, peer) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        // Peer claims old `at` timestamps (t0 - 120d), while THIS device recorded seq 1 only 1 day ago.
        let now = 1_750_000_000u64;
        let old_peer_at = now - HISTORY_RETENTION_SECS - 30 * 86_400;
        for i in 0..3u64 {
            ps.append_history(&dev, old_peer_at + i, peer, "shell", "allowed", |m| {
                kp.sign(m).as_ref().to_vec()
            })
            .unwrap();
        }
        let all = ps.store().history(&dev);
        assert_eq!(all.len(), 3);

        let mut subset = Store::new([0u8; 32]);
        let seq2_signed = ps.store().get(&all[2].hash).unwrap().encode();
        subset.insert(&seq2_signed, &OwnerVerifier::tunlion()).unwrap();

        let held = Head { len: 2, hash: all[1].hash };
        let reported = Head { len: 3, hash: all[2].hash };
        let recorded_at = now - 86_400;
        assert_eq!(
            audit_peer_history_at(
                &subset,
                &dev,
                Some(held),
                Some(recorded_at),
                Some(reported),
                now,
                HISTORY_RETENTION_SECS,
            ),
            HistoryAudit::Tampered { seq: 1, kind: "truncated" }
        );
    }

    #[test]
    fn rewrite_bumps_log_generation_so_stale_reader_reloads_instead_of_truncating() {
        let dir = TempDir::new("log-gen-reload");
        let (kp, dev) = gen_ed25519();
        let (_, peer) = gen_ed25519();
        let verifier = OwnerVerifier::tunlion();

        let mut writer = PersistentAccessStore::open_with_verifier(&dir.0, Arc::new(verifier)).unwrap();
        let base_t = 1_700_000_000u64;
        for i in 0..6u64 {
            writer
                .append_history_with_caps(
                    &dev,
                    base_t + i,
                    peer,
                    "shell",
                    "allowed",
                    2,
                    6,
                    HISTORY_RETENTION_SECS,
                    |m| kp.sign(m).as_ref().to_vec(),
                )
                .unwrap();
        }

        // Sibling reader opens at current offset before compaction rewrites objects.log.
        let mut reader = PersistentAccessStore::open(&dir.0).unwrap();
        assert_eq!(reader.store().history(&dev).len(), 6);

        // Writer compacts expired entries AND appends enough new objects that file length
        // grows strictly past `reader.loaded_log_offset`.
        let next_t = base_t + HISTORY_RETENTION_SECS + 1000;
        writer
            .append_history_with_caps(
                &dev,
                next_t,
                peer,
                "shell",
                "allowed",
                2,
                6,
                HISTORY_RETENTION_SECS,
                |m| kp.sign(m).as_ref().to_vec(),
            )
            .unwrap();
        for i in 0..8u16 {
            writer
                .insert_signed(&sign_ed(
                    &kp,
                    Object::Publish {
                        service: format!("svc-{i}"),
                        port: 9100 + i,
                    },
                ))
                .unwrap();
        }
        assert!(
            fs::metadata(dir.0.join(ACCESS_DIR).join(OBJECTS_LOG)).unwrap().len()
                > reader.loaded_log_offset
        );

        // Reader reloads cleanly via log.gen without mis-parsing or truncating the file!
        assert!(reader.reload_incremental().unwrap());
        assert_eq!(reader.last_truncated_bytes(), 0);
        assert_eq!(reader.store().history(&dev).len(), writer.store().history(&dev).len());
        assert_eq!(reader.store().len(), writer.store().len());
    }

    #[test]
    fn replace_from_join_bundle_refuses_wrong_genesis_fingerprint_and_activates_on_match() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_, self_dev) = gen_ed25519();
        let (_, other_dev) = gen_ed25519();
        let verifier = OwnerVerifier::tunlion();

        let partial = vec![
            sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
                },
            )
            .encode(),
            sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }).encode(),
            sign_phrase(&phrase, Object::Enrol { device: other_dev, until: None, name: None }).encode(),
        ];

        // Missing self enrol leaves no files on disk.
        let dir = TempDir::new("join-activate");
        let err = replace_from_join_bundle(&dir.0, &self_dev, root, &partial, 200, &verifier)
            .err()
            .expect("missing self enrol must fail");
        assert!(err.to_string().contains("does not enrol this device"), "{err}");
        assert!(!PersistentAccessStore::has_files(&dir.0));

        // An Enrol that names this device but that the engine does not count
        // is refused too: one already ended, or one for a device frozen in
        // the same bundle.
        let mut ended = partial.clone();
        ended.push(sign_phrase(&phrase, Object::Enrol { device: self_dev, until: Some(250), name: None }).encode());
        let err = replace_from_join_bundle(&dir.0, &self_dev, root, &ended, 300, &verifier)
            .err()
            .expect("an ended enrolment must not activate");
        assert!(err.to_string().contains("does not enrol this device"), "{err}");
        let mut frozen = partial.clone();
        frozen.push(sign_phrase(&phrase, Object::Enrol { device: self_dev, until: None, name: None }).encode());
        frozen.push(sign_phrase(&phrase, Object::Freeze { device: self_dev }).encode());
        let err = replace_from_join_bundle(&dir.0, &self_dev, root, &frozen, 300, &verifier)
            .err()
            .expect("a frozen device must not activate");
        assert!(err.to_string().contains("does not enrol this device"), "{err}");
        assert!(!PersistentAccessStore::has_files(&dir.0));

        let mut complete = partial;
        complete.push(sign_phrase(&phrase, Object::Enrol { device: self_dev, until: None, name: None }).encode());
        complete.push(sign_phrase(&phrase, Object::Freeze { device: other_dev }).encode());

        // Mismatched root fingerprint fails closed with no files written.
        let wrong_root = [0x99u8; 32];
        let err = replace_from_join_bundle(&dir.0, &self_dev, wrong_root, &complete, 300, &verifier)
            .err()
            .expect("wrong genesis fingerprint must fail");
        assert!(err.to_string().contains("fingerprint"), "{err}");
        assert!(!PersistentAccessStore::has_files(&dir.0));

        // Matching bundle activates store and sets setup_complete.
        let ps = replace_from_join_bundle(&dir.0, &self_dev, root, &complete, 300, &verifier).unwrap();
        assert!(PersistentAccessStore::exists(&dir.0));
        assert!(ps.local_state().setup_complete);
        assert!(is_device_cut(ps.store(), Some(&self_dev), ps.local_state(), &other_dev, 300));
    }

    /// A phrase-genesis mesh with `devices` enrolled and a mesh window, no
    /// grants: the request model's fixtures.
    fn request_mesh(dir: &TempDir, devices: &[DeviceKey]) -> (PersistentAccessStore, RecoveryPhrase) {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let mut ps = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        let cred = |kind, key, held_on| Credential { kind, key, label: "k".into(), held_on };
        for o in [
            Object::Genesis { cred: cred(CredKind::Phrase, phrase_pk, None) },
            Object::Mesh { window: 3600, until: None },
        ] {
            ps.insert_signed(&sign_phrase(&phrase, o)).unwrap();
        }
        for d in devices {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: *d, until: None, name: None })).unwrap();
        }
        (ps, phrase)
    }

    fn request_noted(
        asker: DeviceKey,
        target: DeviceKey,
        verb: Verb,
        at: u64,
        note: Option<&str>,
    ) -> Object {
        Object::Request {
            grant: Grant { accounts: None,
                intro: None,
                from: Grantee::Device(asker),
                verb: GrantVerb::Use(verb),
                target: Target::Device(target),
                until: Some(at + 3600),
            },
            at,
            note: note.map(str::to_string),
        }
    }

    fn request(asker: DeviceKey, target: DeviceKey, verb: Verb, at: u64) -> Object {
        request_noted(asker, target, verb, at, Some("one line"))
    }

    fn answer_scope(asker: DeviceKey, target: DeviceKey, verb: Verb, until: u64) -> Grant {
        Grant { accounts: None,
            intro: None,
            from: Grantee::Device(asker),
            verb: GrantVerb::Use(verb),
            target: Target::Device(target),
            until: Some(until),
        }
    }

    fn row_of(rows: &[RequestRow], h: Hash) -> &RequestRow {
        rows.iter().find(|r| r.hash == h).expect("a row for the request")
    }

    /// REQ-ONCE and the decline rule, bridge side: an `Answer` becomes a grant
    /// only while its request's state is `Accepted` by it. The counted accept
    /// grants; a later second accept does not, and an accept a decline beats
    /// grants nothing.
    #[test]
    fn an_answer_grants_only_when_its_request_is_accepted() {
        let dir = TempDir::new("answer-gate");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (other_kp, other) = gen_ed25519();
        let (mut ps, phrase) = request_mesh(&dir, &[asker, target, other]);
        let at = now_utc_secs();

        // A second ask to the same target would supersede the first; these
        // are independent requests, so they name different targets.
        let files = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let folders = sign_ed(&asker_kp, request(asker, other, Verb::Folders, at));
        let (files_hash, folders_hash) = (files.hash(), folders.hash());
        ps.insert_signed(&files).unwrap();
        ps.insert_signed(&folders).unwrap();
        let counted = sign_ed(&target_kp, Object::Answer {
            request: files_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, at + 600)),
        });
        let counted_hash = counted.hash();
        ps.insert_signed(&counted).unwrap();
        // The owner answers too, with a later end: the earliest end counts.
        let later = sign_phrase(&phrase, Object::Answer {
            request: files_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, at + 1200)),
        });
        let later_hash = later.hash();
        ps.insert_signed(&later).unwrap();
        // A second request: an accept and a decline both held mean declined.
        let beaten = sign_ed(&other_kp, Object::Answer {
            request: folders_hash,
            scope: Some(answer_scope(asker, other, Verb::Folders, at + 600)),
        });
        let beaten_hash = beaten.hash();
        ps.insert_signed(&beaten).unwrap();
        let declined = sign_phrase(&phrase, Object::Answer { request: folders_hash, scope: None });
        let declined_hash = declined.hash();
        ps.insert_signed(&declined).unwrap();
        let now = at + 30;

        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        let state_of = |h: Hash| rows.iter().find(|r| r.hash == h).map(|r| r.state.clone()).unwrap();
        assert_eq!(
            state_of(files_hash),
            RequestState::Accepted { answer: hash_id(&counted_hash), until: (at + 600) as i64 }
        );
        assert_eq!(state_of(folders_hash), RequestState::Declined { answer: hash_id(&declined_hash) });
        assert_eq!(rows.len(), 2);
        let files_row = rows.iter().find(|r| r.hash == files_hash).unwrap();
        assert_eq!(files_row.note.as_deref(), Some("one line"));
        assert_eq!(files_row.asker, asker);
        assert_eq!(files_row.target, target);

        let grants = grant_rows(ps.store(), Some(&target), ps.local_state(), now);
        let named: Vec<Hash> = grants.iter().map(|g| g.name).collect();
        assert!(named.contains(&counted_hash), "the counted answer's grant: {named:?}");
        assert!(!named.contains(&later_hash), "one answer counts: {named:?}");
        assert!(!named.contains(&beaten_hash), "a declined request's accept grants nothing: {named:?}");
        assert_eq!(grants.iter().filter(|g| g.counts()).count(), 1);

        let b = ps.bridge(Some(&target), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
        let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
        assert_eq!(
            engine.decide(&device_id(&target), &device_id(&asker), &Ask::Use(AccessVerb::Files)),
            (true, Reason::Grant)
        );
        assert!(!engine.decide(&device_id(&other), &device_id(&asker), &Ask::Use(AccessVerb::Folders)).0);
    }

    /// A request to use `router`'s network for `cidr`: a route grant from
    /// the asker on the router, ending in an hour.
    fn route_request(asker: DeviceKey, router: DeviceKey, cidr: &str, at: u64) -> (Object, Grant) {
        let (addr, len) = cidr.split_once('/').unwrap();
        let prefix = Prefix::new(addr.parse().unwrap(), len.parse().unwrap()).unwrap();
        let grant = Grant {
            accounts: None,
            intro: None,
            from: Grantee::Device(asker),
            verb: GrantVerb::Route(prefix),
            target: Target::Device(router),
            until: Some(at + 3600),
        };
        let req = Object::Request { grant: grant.clone(), at, note: Some("ask:route for:1h".into()) };
        (req, grant)
    }

    /// REQ-ROUTER and REQ-EXIT, bridge side: an `Answer` to a route request
    /// becomes the router's route grant only while its request is accepted
    /// by it. The router's own device key approves nothing (its claim about
    /// what it reaches proves nothing); the rank-1 owner key approves a
    /// subnet but never the exit; the phrase (rank 3) approves the exit, and
    /// the receiver then sees a rank-2-or-more owner route grant.
    #[test]
    fn a_route_answer_grants_only_with_owner_proof_and_an_exit_at_rank_2() {
        let dir = TempDir::new("route-answer");
        let (asker_kp, asker) = gen_ed25519();
        let (router_kp, router) = gen_ed25519();
        let (exit_kp, exit) = gen_ed25519();
        let (key_kp, key_pk) = gen_ed25519();
        let (mut ps, phrase) = request_mesh(&dir, &[asker, router, exit]);
        // The owner's rank-1 key, held on the router.
        ps.insert_signed(&sign_phrase(&phrase, Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(key_pk), label: "k".into(), held_on: Some(router) },
        }))
        .unwrap();
        let at = now_utc_secs();
        let (subnet_req, subnet_grant) = route_request(asker, router, "192.168.1.0/24", at);
        let (exit_req, exit_grant) = route_request(asker, exit, "0.0.0.0/0", at);
        let subnet_req = sign_ed(&asker_kp, subnet_req);
        let exit_req = sign_ed(&asker_kp, exit_req);
        ps.insert_signed(&subnet_req).unwrap();
        ps.insert_signed(&exit_req).unwrap();
        let answer = |request: &Signed, g: &Grant| Object::Answer { request: request.hash(), scope: Some(g.clone()) };
        let by_router = sign_ed(&router_kp, answer(&subnet_req, &subnet_grant));
        let by_exit_key = sign_ed(&exit_kp, answer(&exit_req, &exit_grant));
        let exit_by_rank1 = sign_ed(&key_kp, answer(&exit_req, &exit_grant));
        for s in [&by_router, &by_exit_key, &exit_by_rank1] {
            ps.insert_signed(s).unwrap();
        }
        let now = at + 30;
        // The asker's engine: the owner rank behind the router's route
        // grant (0: it does not count).
        let route_on = |ps: &PersistentAccessStore, router: &DeviceKey, p: AccessPrefix| {
            let b = ps.bridge(Some(&asker), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
            let e = Engine::new(&b.objects, &b.local, &b.world, now as i64);
            e.route_prefix_rank(&device_id(router), &device_id(&asker), p)
        };
        let subnet = AccessPrefix::new("192.168.1.0".parse().unwrap(), 24).unwrap();
        let everything = AccessPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap();
        let rows = request_rows(ps.store(), &asker, ps.local_state(), now);
        assert_eq!(row_of(&rows, subnet_req.hash()).state, RequestState::Pending, "the router's key approved its own network");
        assert_eq!(row_of(&rows, exit_req.hash()).state, RequestState::Pending, "a rank-1 key or the router approved the exit");
        assert_eq!(row_of(&rows, exit_req.hash()).held.verb.word(), "exit");
        assert_eq!(route_on(&ps, &router, subnet), 0, "an uncounted answer is a grant");
        assert_eq!(route_on(&ps, &exit, everything), 0, "an uncounted answer is a grant");

        // The rank-1 owner key approves the subnet: the grant counts, at rank 1.
        let subnet_by_rank1 = sign_ed(&key_kp, answer(&subnet_req, &subnet_grant));
        ps.insert_signed(&subnet_by_rank1).unwrap();
        // The phrase approves the exit: rank 3.
        let exit_by_phrase = sign_phrase(&phrase, answer(&exit_req, &exit_grant));
        ps.insert_signed(&exit_by_phrase).unwrap();
        let rows = request_rows(ps.store(), &asker, ps.local_state(), now);
        assert_eq!(
            row_of(&rows, subnet_req.hash()).state,
            RequestState::Accepted { answer: hash_id(&subnet_by_rank1.hash()), until: (at + 3600) as i64 }
        );
        assert_eq!(
            row_of(&rows, exit_req.hash()).state,
            RequestState::Accepted { answer: hash_id(&exit_by_phrase.hash()), until: (at + 3600) as i64 }
        );
        assert_eq!(route_on(&ps, &router, subnet), 1);
        assert_eq!(route_on(&ps, &exit, everything), 3);
        let named: Vec<Hash> = grant_rows(ps.store(), Some(&asker), ps.local_state(), now).iter().map(|g| g.name).collect();
        for (h, what) in [(by_router.hash(), "the router's own"), (by_exit_key.hash(), "the exit's own"), (exit_by_rank1.hash(), "the rank-1 exit")] {
            assert!(!named.contains(&h), "{what} answer is a grant: {named:?}");
        }
        assert!(named.contains(&subnet_by_rank1.hash()) && named.contains(&exit_by_phrase.hash()), "{named:?}");
    }

    /// REQ-WITHDRAW, bridge side: the asker's own `Answer` with no scope is
    /// the withdraw. It closes the request, and the accept it beats becomes no
    /// grant; another request's accept still stands.
    #[test]
    fn a_withdraw_is_the_askers_own_decline() {
        let dir = TempDir::new("withdraw");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (other_kp, other) = gen_ed25519();
        let (mut ps, _phrase) = request_mesh(&dir, &[asker, target, other]);
        let at = now_utc_secs();

        // Independent requests to different targets (a second ask to one
        // target supersedes the first).
        let files = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let folders = sign_ed(&asker_kp, request(asker, other, Verb::Folders, at));
        let (files_hash, folders_hash) = (files.hash(), folders.hash());
        ps.insert_signed(&files).unwrap();
        ps.insert_signed(&folders).unwrap();
        let lost = sign_ed(&target_kp, Object::Answer {
            request: files_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, at + 600)),
        });
        let lost_hash = lost.hash();
        ps.insert_signed(&lost).unwrap();
        ps.insert_signed(&sign_ed(&asker_kp, Object::Answer { request: files_hash, scope: None })).unwrap();
        let kept = sign_ed(&other_kp, Object::Answer {
            request: folders_hash,
            scope: Some(answer_scope(asker, other, Verb::Folders, at + 600)),
        });
        let kept_hash = kept.hash();
        ps.insert_signed(&kept).unwrap();
        let now = at + 30;

        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        let state_of = |h: Hash| rows.iter().find(|r| r.hash == h).map(|r| r.state.clone()).unwrap();
        assert_eq!(state_of(files_hash), RequestState::Withdrawn);
        assert_eq!(
            state_of(folders_hash),
            RequestState::Accepted { answer: hash_id(&kept_hash), until: (at + 600) as i64 }
        );

        let grants = grant_rows(ps.store(), Some(&target), ps.local_state(), now);
        let named: Vec<Hash> = grants.iter().map(|g| g.name).collect();
        assert!(!named.contains(&lost_hash), "a withdrawn request's accept grants nothing: {named:?}");
        assert!(named.contains(&kept_hash), "another request's accept stands: {named:?}");

        let b = ps.bridge(Some(&target), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
        let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
        assert!(!engine.decide(&device_id(&target), &device_id(&asker), &Ask::Use(AccessVerb::Files)).0);
        assert_eq!(
            engine.decide(&device_id(&other), &device_id(&asker), &Ask::Use(AccessVerb::Folders)),
            (true, Reason::Grant)
        );
    }

    /// REQ-WITHDRAW, gossip side: a decline or a withdraw is visible to the
    /// outsider whose request it names, and to no one else.
    #[test]
    fn a_decline_reaches_the_asker() {
        let dir = TempDir::new("decline-visible");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (_, outside) = gen_ed25519();
        // The asker is an outsider: it is paired, not enrolled.
        let (mut ps, _phrase) = request_mesh(&dir, &[target]);
        let at = now_utc_secs();

        let req = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let req_hash = req.hash();
        ps.insert_signed(&req).unwrap();
        let decline = sign_ed(&target_kp, Object::Answer { request: req_hash, scope: None });
        let decline_hash = decline.hash();
        ps.insert_signed(&decline).unwrap();
        let withdraw = sign_ed(&asker_kp, Object::Answer { request: req_hash, scope: None });
        let withdraw_hash = withdraw.hash();
        ps.insert_signed(&withdraw).unwrap();

        for h in [&req_hash, &decline_hash, &withdraw_hash] {
            let s = ps.store().get(h).unwrap();
            assert!(
                object_visible_to_scope(ps.store(), h, s, GossipPeerScope::Outsider(asker), None, &BTreeSet::new()),
                "the asker sees {}",
                hex::encode(h)
            );
            assert!(
                !object_visible_to_scope(ps.store(), h, s, GossipPeerScope::Outsider(outside), None, &BTreeSet::new()),
                "no one else sees {}",
                hex::encode(h)
            );
        }
    }

    /// Expiry never removes a grant: a store of requests answered 30 days
    /// ago, loaded now, still allows each live grant.
    #[test]
    fn an_old_store_keeps_every_grant_in_the_engine() {
        let dir = TempDir::new("old-store");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let now = now_utc_secs();
        let at = now - 30 * 86400;
        let (mut ps, _phrase) = request_mesh(&dir, &[asker, target]);
        let req = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let req_hash = req.hash();
        ps.insert_signed(&req).unwrap();
        // The answer was made then; its grant ends 12 hours from now.
        let accept = sign_ed(&target_kp, Object::Answer {
            request: req_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, now + 12 * 3600)),
        });
        let accept_hash = accept.hash();
        ps.insert_signed(&accept).unwrap();
        drop(ps);

        let reopened = PersistentAccessStore::open(dir.0.as_path()).unwrap();
        let rows = request_rows(reopened.store(), &target, reopened.local_state(), now);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].state,
            RequestState::Accepted { answer: hash_id(&accept_hash), until: (now + 12 * 3600) as i64 }
        );
        let grants = grant_rows(reopened.store(), Some(&target), reopened.local_state(), now);
        assert!(grants.iter().any(|g| g.name == accept_hash && g.counts()), "the old grant counts");

        let b = reopened.bridge(Some(&target), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
        let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
        assert_eq!(
            engine.decide(&device_id(&target), &device_id(&asker), &Ask::Use(AccessVerb::Files)),
            (true, Reason::Grant)
        );
    }

    /// A `RequestRow` carries every routing and card input the CLI needs from
    /// the signed objects: the state, the ask's expiry, the asker's kind, the
    /// owner's primary, the route and its holder, whose card it is, and where
    /// a counted answer came from.
    #[test]
    fn request_rows_carry_the_route_inputs() {
        let dir = TempDir::new("row-inputs");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (_, primary) = gen_ed25519();
        let (guest_kp, guest) = gen_ed25519();
        let (person_kp, person) = gen_ed25519();
        let (_, owner_pk) = gen_ed25519();
        let (mut ps, phrase) = request_mesh(&dir, &[asker, target, primary]);
        // The owner's primary is the device that holds the live owner-device
        // key (rank 1, declared by the phrase).
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Device,
                    key: PublicKey::ed25519(owner_pk),
                    label: "primary".into(),
                    held_on: Some(primary),
                },
            },
        ))
        .unwrap();
        let at = now_utc_secs();
        // The target's introductions: one with an end (a guest), one without.
        ps.insert_signed(&sign_ed(&target_kp, Object::Pair { subject: guest, until: Some(at + 3600), introduced_by: None })).unwrap();
        ps.insert_signed(&sign_ed(&target_kp, Object::Pair { subject: person, until: None, introduced_by: None })).unwrap();
        let mine = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let guest_req = sign_ed(&guest_kp, request(guest, target, Verb::Files, at));
        let person_req = sign_ed(&person_kp, request(person, target, Verb::Files, at));
        let to_person = sign_ed(&asker_kp, request(asker, person, Verb::Files, at));
        for s in [&mine, &guest_req, &person_req, &to_person] {
            ps.insert_signed(s).unwrap();
        }
        let (mine_hash, guest_hash, person_hash, to_person_hash) =
            (mine.hash(), guest_req.hash(), person_req.hash(), to_person.hash());
        let now = at + 30;

        assert_eq!(owner_primary(ps.store(), &target, ps.local_state(), now), Some(primary));

        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        let mine_row = row_of(&rows, mine_hash);
        assert_eq!(mine_row.state, RequestState::Pending);
        assert_eq!(mine_row.expires_at, at + 24 * 3600);
        assert_eq!(mine_row.asker_kind, AskerKind::YourDevice);
        assert_eq!(mine_row.owner_primary, Some(primary));
        assert_eq!(mine_row.route, Route::Primary(device_id(&primary)));
        assert_eq!(mine_row.holder, Some(primary));
        assert!(mine_row.holder_is_mine);
        assert!(mine_row.target_is_here);
        assert!(!mine_row.mine);
        assert_eq!(mine_row.holds_until, None);
        assert_eq!(mine_row.answered_on, None);
        assert_eq!(row_of(&rows, guest_hash).asker_kind, AskerKind::Guest);
        assert_eq!(row_of(&rows, person_hash).asker_kind, AskerKind::Person);

        // The asker's side: it signed the request, the card is elsewhere.
        let asker_rows = request_rows(ps.store(), &asker, ps.local_state(), now);
        let asker_row = asker_rows.iter().find(|r| r.hash == mine_hash).unwrap();
        assert!(asker_row.mine);
        assert!(!asker_row.target_is_here);
        // Asking a paired, non-enrolled device: no owner primary, the card is
        // with the target's person.
        let other = asker_rows.iter().find(|r| r.hash == to_person_hash).unwrap();
        assert_eq!(other.owner_primary, None);
        assert_eq!(other.route, Route::TargetPerson(device_id(&person)));
        assert_eq!(other.holder, Some(person));
        assert!(!other.holder_is_mine);

        // The owner key here (owner_authority's answer) comes first in the
        // order the owner approves with; with none, no rank-1 key is offered.
        let primary_rows = request_rows(ps.store(), &primary, ps.local_state(), now);
        let row = primary_rows.iter().find(|r| r.hash == mine_hash).unwrap();
        let key_here = crate::owner_authority::OwnerKeyHere { device_key: true, passkey: None };
        assert!(matches!(row.approve_with, Some(ApproveWith::OwnerProof { .. })), "{:?}", row.approve_with);
        assert_eq!(approval_order(row, &primary, &key_here, false).first(), Some(&AtHandKind::Primary));
        assert!(!approval_order(row, &primary, &crate::owner_authority::OwnerKeyHere::default(), false).contains(&AtHandKind::Primary));
    }

    /// One ask for files and a shell is two signed requests with one `at`,
    /// each carrying the ask's full verb set in its note (M3 writes it): any
    /// single one gives the ask's 1 h TTL, whichever arrives first. A request
    /// with no valid prefix keeps its own verb's TTL.
    #[test]
    fn a_two_verb_ask_carries_its_ttl_in_the_note() {
        let dir = TempDir::new("two-verb-note");
        let (asker_kp, asker) = gen_ed25519();
        let (_, target) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let (mut ps, _phrase) = request_mesh(&dir, &[asker, target, other]);
        let at = now_utc_secs();
        let note = "ask:files,shell\nfor movie night";
        let row = |ps: &PersistentAccessStore, h: Hash| {
            request_rows(ps.store(), &target, ps.local_state(), at)
                .into_iter()
                .find(|r| r.hash == h)
                .expect("a row for the request")
        };

        // Files first: its note already gives the ask's 1 h, and the human
        // part is what the card shows.
        let files = sign_ed(&asker_kp, request_noted(asker, target, Verb::Files, at, Some(note)));
        let shell = sign_ed(&asker_kp, request_noted(asker, target, Verb::Shell, at, Some(note)));
        let (files_hash, shell_hash) = (files.hash(), shell.hash());
        ps.insert_signed(&files).unwrap();
        let files_row = row(&ps, files_hash);
        assert_eq!(files_row.expires_at, at + 3600);
        assert_eq!(files_row.note.as_deref(), Some("for movie night"));
        ps.insert_signed(&shell).unwrap();
        assert_eq!(row(&ps, files_hash).expires_at, at + 3600);
        assert_eq!(row(&ps, shell_hash).expires_at, at + 3600);

        // The other order: the shell is held first, and the files' note is
        // what carries the 1 h both ways.
        let at2 = at + 100;
        let shell2 = sign_ed(&asker_kp, request_noted(asker, other, Verb::Shell, at2, Some(note)));
        let files2 = sign_ed(&asker_kp, request_noted(asker, other, Verb::Files, at2, Some(note)));
        let (shell2_hash, files2_hash) = (shell2.hash(), files2.hash());
        ps.insert_signed(&shell2).unwrap();
        assert_eq!(row(&ps, shell2_hash).expires_at, at2 + 3600);
        ps.insert_signed(&files2).unwrap();
        assert_eq!(row(&ps, shell2_hash).expires_at, at2 + 3600);
        assert_eq!(row(&ps, files2_hash).expires_at, at2 + 3600);

        // A lone request with no prefix, or a malformed one, is its own 24 h
        // single-verb ask.
        let at3 = at + 200;
        for (i, note) in ["for movie night", "ask:files,", "ask:shell"].into_iter().enumerate() {
            let lone = sign_ed(&asker_kp, request_noted(asker, target, Verb::Files, at3 + i as u64, Some(note)));
            let h = lone.hash();
            ps.insert_signed(&lone).unwrap();
            assert_eq!(row(&ps, h).expires_at, at3 + i as u64 + 24 * 3600, "{note}");
        }
    }

    /// The asker's waiting line reads the row's `mine`, `expires_at` and
    /// state: it lists the request until `expires_at + SKEW`, and for as long
    /// as it is accepted.
    #[test]
    fn the_askers_row_is_pending_to_the_skew_and_accepted_after() {
        let dir = TempDir::new("mine-skew");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (mut ps, _phrase) = request_mesh(&dir, &[asker, target]);
        let at = now_utc_secs();
        let skew = tunlion_access::requests::SKEW as u64;
        let req = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let req_hash = req.hash();
        ps.insert_signed(&req).unwrap();
        let row_at = |ps: &PersistentAccessStore, now: u64| {
            request_rows(ps.store(), &asker, ps.local_state(), now)
                .into_iter()
                .find(|r| r.hash == req_hash)
                .expect("the asker's row")
        };
        let before = row_at(&ps, at + 24 * 3600 + skew - 1);
        assert!(before.mine);
        assert_eq!(before.state, RequestState::Pending);
        assert_eq!(before.expires_at, at + 24 * 3600);
        let after = row_at(&ps, at + 24 * 3600 + skew);
        assert_eq!(after.state, RequestState::Expired);

        let accept = sign_ed(&target_kp, Object::Answer {
            request: req_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, at + 12 * 3600)),
        });
        let accept_hash = accept.hash();
        ps.insert_signed(&accept).unwrap();
        let accepted = row_at(&ps, at + 200 * 86400);
        assert!(accepted.mine);
        assert_eq!(
            accepted.state,
            RequestState::Accepted { answer: hash_id(&accept_hash), until: (at + 12 * 3600) as i64 }
        );
    }

    /// A withdraw is the asker's own scope-None `Answer`; the sender's
    /// outsider filter must not drop it, or the target never learns the ask
    /// was withdrawn. It crosses gossip and the target records it.
    #[test]
    fn a_withdraw_crosses_gossip_to_the_target() {
        let asker_dir = TempDir::new("withdraw-asker");
        let target_dir = TempDir::new("withdraw-target");
        let (asker_kp, asker) = gen_ed25519();
        let (_, target) = gen_ed25519();
        let (ps_target, _phrase) = request_mesh(&target_dir, &[target]);
        let at = now_utc_secs();

        // The asker's store: its signed request and its withdraw.
        let mut ps_asker = PersistentAccessStore::open(asker_dir.0.as_path()).unwrap();
        let req = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let req_hash = req.hash();
        ps_asker.insert_signed(&req).unwrap();
        let withdraw = sign_ed(&asker_kp, Object::Answer { request: req_hash, scope: None });
        let withdraw_hash = withdraw.hash();
        ps_asker.insert_signed(&withdraw).unwrap();

        // What the asker may send the target, who is an outsider in the
        // asker's store (it holds no mesh objects).
        let visible: Vec<Hash> = ps_asker
            .store()
            .iter()
            .filter(|(h, s)| object_visible_to_scope(ps_asker.store(), h, s, GossipPeerScope::Outsider(target), None, &BTreeSet::new()))
            .map(|(h, _)| *h)
            .collect();
        assert!(visible.contains(&withdraw_hash), "the withdraw is sent to the target");
        assert!(visible.contains(&req_hash), "the request is sent with it");
        let raws: Vec<Vec<u8>> = visible
            .iter()
            .filter_map(|h| ps_asker.store().get(h).map(|s| s.encode()))
            .collect();

        let mut target_store = ps_target.store().clone();
        let root = *target_store.root();
        let step = handle_gossip_msg(
            &mut target_store,
            Some(&target),
            GossipPeerScope::Outsider(asker),
            GossipMsg::Objects { root, objects: raws },
            &OwnerVerifier::tunlion(),
            at,
        );
        assert!(step.inserted.contains(&withdraw_hash), "the target records the withdraw: {:?}", step.refused);
        assert!(target_store.get(&withdraw_hash).is_some());

        let rows = request_rows(&target_store, &target, ps_target.local_state(), at + 30);
        assert_eq!(rows.iter().find(|r| r.hash == req_hash).unwrap().state, RequestState::Withdrawn);
    }

    /// REQ-CARD: a 1 h ask + a signed 14 d end is not the card, so it is not
    /// accepted and grants nothing.
    #[test]
    fn a_card_end_must_be_an_offered_length() {
        let dir = TempDir::new("card-lengths");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (mut ps, _phrase) = request_mesh(&dir, &[asker, target]);
        let at = now_utc_secs();
        let req = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let req_hash = req.hash();
        ps.insert_signed(&req).unwrap();
        let accept = sign_ed(&target_kp, Object::Answer {
            request: req_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, at + 14 * 86400)),
        });
        let accept_hash = accept.hash();
        ps.insert_signed(&accept).unwrap();
        let now = at + 60;

        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        assert_eq!(rows[0].state, RequestState::Pending);
        let grants = grant_rows(ps.store(), Some(&target), ps.local_state(), now);
        assert!(!grants.iter().any(|g| g.name == accept_hash), "a non-card end grants nothing");
        let b = ps.bridge(Some(&target), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
        let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
        assert!(!engine.decide(&device_id(&target), &device_id(&asker), &Ask::Use(AccessVerb::Files)).0);
    }

    /// The asked `--for` token rides the signed note, so a "today" ask stays
    /// "today" in the row instead of being rebuilt as a number of hours.
    #[test]
    fn the_today_ask_keeps_its_token_in_the_row() {
        let dir = TempDir::new("today-token");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (mut ps, _phrase) = request_mesh(&dir, &[asker, target]);
        let at = now_utc_secs();
        let end = at + 14 * 3600; // the next local midnight, 14 h away
        let note = "ask:files for:today\nfor movie night";
        let today = sign_ed(&asker_kp, Object::Request {
            grant: Grant { accounts: None,
                intro: None,
                from: Grantee::Device(asker),
                verb: GrantVerb::Use(Verb::Files),
                target: Target::Device(target),
                until: Some(end),
            },
            at,
            note: Some(note.into()),
        });
        let req_hash = today.hash();
        ps.insert_signed(&today).unwrap();
        let row = request_rows(ps.store(), &target, ps.local_state(), at + 30)
            .into_iter()
            .find(|r| r.hash == req_hash)
            .unwrap();
        assert_eq!(row.wants.as_deref(), Some("today"));
        assert_eq!(row.note.as_deref(), Some("for movie night"));

        // The card's today end is accepted and grants.
        let accept = sign_ed(&target_kp, Object::Answer {
            request: req_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, end)),
        });
        let accept_hash = accept.hash();
        ps.insert_signed(&accept).unwrap();
        let now = at + 60;
        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        assert_eq!(
            rows[0].state,
            RequestState::Accepted { answer: hash_id(&accept_hash), until: end as i64 }
        );
        let grants = grant_rows(ps.store(), Some(&target), ps.local_state(), now);
        assert!(grants.iter().any(|g| g.name == accept_hash && g.counts()));
    }

    /// A shell re-ask to the same target supersedes the files request and the
    /// accept on it grants nothing (the model supersedes any newer ask).
    #[test]
    fn a_newer_ask_keeps_an_accepted_grant() {
        let dir = TempDir::new("re-ask");
        let (asker_kp, asker) = gen_ed25519();
        let (target_kp, target) = gen_ed25519();
        let (mut ps, _phrase) = request_mesh(&dir, &[asker, target]);
        let at = now_utc_secs();
        let files = sign_ed(&asker_kp, request(asker, target, Verb::Files, at));
        let files_hash = files.hash();
        ps.insert_signed(&files).unwrap();
        let accept = sign_ed(&target_kp, Object::Answer {
            request: files_hash,
            scope: Some(answer_scope(asker, target, Verb::Files, at + 600)),
        });
        let accept_hash = accept.hash();
        ps.insert_signed(&accept).unwrap();
        let now = at + 30;
        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        assert_eq!(rows[0].state, RequestState::Accepted { answer: hash_id(&accept_hash), until: (at + 600) as i64 });

        // The asker changes its mind to a shell, another verb, same target.
        // The files accept was made before the newer ask, so the model keeps
        // its grant: only an answer arriving after the re-ask is refused.
        let shell = sign_ed(&asker_kp, request(asker, target, Verb::Shell, at + 100));
        let shell_hash = shell.hash();
        ps.insert_signed(&shell).unwrap();
        let now = at + 130;
        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        let files_row = rows.iter().find(|r| r.hash == files_hash).unwrap();
        assert_eq!(files_row.state, RequestState::Accepted { answer: hash_id(&accept_hash), until: (at + 600) as i64 });
        let shell_row = rows.iter().find(|r| r.hash == shell_hash).unwrap();
        assert_eq!(shell_row.state, RequestState::Pending);
        let grants = grant_rows(ps.store(), Some(&target), ps.local_state(), now);
        assert!(grants.iter().any(|g| g.name == accept_hash && g.counts()), "the earlier accept keeps its grant");
        let b = ps.bridge(Some(&target), BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
        let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);
        assert_eq!(
            engine.decide(&device_id(&target), &device_id(&asker), &Ask::Use(AccessVerb::Files)),
            (true, Reason::Grant)
        );

        // An accept on the newer ask does not count for the older request.
        let shell_accept = sign_ed(&target_kp, Object::Answer {
            request: shell_hash,
            scope: Some(answer_scope(asker, target, Verb::Shell, at + 400)),
        });
        ps.insert_signed(&shell_accept).unwrap();
        let rows = request_rows(ps.store(), &target, ps.local_state(), now);
        assert_eq!(
            rows.iter().find(|r| r.hash == files_hash).unwrap().state,
            RequestState::Accepted { answer: hash_id(&accept_hash), until: (at + 600) as i64 }
        );
    }

    /// Opening a store checks every object's signature WITHOUT holding
    /// `access.lock`: another process's decision is never kept waiting for a
    /// whole-log verification. Every signature check here finds the lock free
    /// (taken and let go on a fresh descriptor), and the store still opens
    /// with every object.
    #[cfg(unix)]
    #[test]
    fn opening_a_store_verifies_its_objects_without_holding_the_lock() {
        use std::os::unix::io::AsRawFd;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct LockProbe {
            lock: PathBuf,
            checks: Arc<AtomicUsize>,
            held: Arc<AtomicBool>,
            inner: OwnerVerifier,
        }
        impl Verifier for LockProbe {
            fn verify(&self, key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
                self.checks.fetch_add(1, Ordering::Relaxed);
                let f = File::open(&self.lock).expect("the lock file");
                if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
                } else {
                    self.held.store(true, Ordering::Relaxed);
                }
                self.inner.verify(key, message, signature)
            }
        }

        let dir = TempDir::new("open-unlocked");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_, a_dev) = gen_ed25519();
        {
            let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
            ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
            ps.insert_signed(&sign_phrase(
                &phrase,
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "p".into(), held_on: None },
                },
            ))
            .unwrap();
            ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
            for _ in 0..20 {
                let (_, d) = gen_ed25519();
                ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
            }
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None, name: None })).unwrap();
        }
        let checks = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(AtomicBool::new(false));
        let probe = LockProbe {
            lock: dir.0.join(ACCESS_DIR).join(LOCK_FILE),
            checks: checks.clone(),
            held: held.clone(),
            inner: OwnerVerifier::tunlion(),
        };
        let ps = PersistentAccessStore::open_with_verifier(&dir.0, Arc::new(probe)).expect("opens");
        assert!(checks.load(Ordering::Relaxed) >= 23, "every object was checked: {}", checks.load(Ordering::Relaxed));
        assert!(!held.load(Ordering::Relaxed), "a signature was checked while the lock was held");
        assert_eq!(ps.store().len(), 23);
    }

    /// A lock held elsewhere makes a bounded wait give up as busy and keeps
    /// what is cached; once the lock is free the same call reads the store.
    /// Nothing here reads the wall clock: that the wait is bounded is
    /// `a_bounded_wait_polls_until_its_deadline_then_gives_up`. An unbounded
    /// wait is untouched (it is not run here: it would wait for the lock).
    #[test]
    fn a_held_lock_makes_a_bounded_wait_busy_and_keeps_the_cache() {
        let dir = TempDir::new("busy-lock");
        let cache = SharedAccessStore::new();
        cache.with_store(&dir.0, |_| Ok(())).expect("an empty store opens");
        let held = AccessLock::acquire(&dir.0.join(ACCESS_DIR).join(LOCK_FILE)).expect("held elsewhere");
        let r = cache.with_store_within(&dir.0, std::time::Duration::from_millis(200), |_| Ok(()));
        let e = r.expect_err("busy while the lock is held");
        assert!(is_busy(&e), "{e:#}");
        assert!(cache.inner.lock().unwrap().is_some(), "a busy store keeps what is cached");
        // The deadline ends with the call: a later unbounded lock on this
        // thread waits as before (here it is free).
        drop(held);
        assert!(LOCK_DEADLINE.with(|d| d.get()).is_none());
        cache.with_store_within(&dir.0, std::time::Duration::from_millis(200), |_| Ok(())).expect("free again");
    }

    /// The bound itself, on a clock the test moves: a lock that stays held is
    /// retried with growing naps until the deadline, then given up as busy,
    /// and never slept past the deadline; one freed meanwhile is taken.
    #[test]
    fn a_bounded_wait_polls_until_its_deadline_then_gives_up() {
        use std::cell::Cell;
        use std::time::Duration;
        let start = std::time::Instant::now();
        let deadline = start + Duration::from_millis(200);

        let clock = Cell::new(start);
        let naps = std::cell::RefCell::new(Vec::new());
        let tries = Cell::new(0u32);
        let r: io::Result<()> = poll_with(
            deadline,
            || clock.get(),
            |d| {
                naps.borrow_mut().push(d);
                clock.set(clock.get() + d);
            },
            || {
                tries.set(tries.get() + 1);
                Ok(None)
            },
        );
        let e = r.expect_err("held for the whole wait");
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(clock.get(), deadline, "it waited out the bound, no more");
        let naps = naps.into_inner();
        assert_eq!(naps[..4], [2, 4, 8, 16].map(Duration::from_millis), "naps grow");
        assert!(naps.iter().all(|n| *n <= Duration::from_millis(25)), "{naps:?}");
        assert_eq!(tries.get() as usize, naps.len() + 1, "one try per nap, and one at the deadline");

        // Freed after two naps: taken then, not at the deadline.
        let clock = Cell::new(start);
        let tries = Cell::new(0u32);
        let got = poll_with(
            deadline,
            || clock.get(),
            |d| clock.set(clock.get() + d),
            || {
                tries.set(tries.get() + 1);
                Ok((tries.get() == 3).then_some(7))
            },
        )
        .expect("free in time");
        assert_eq!(got, 7);
        assert!(clock.get() < deadline);
    }

    /// The cache's own lock counts too: a thread holding it (waiting on the
    /// file lock, say) makes a bounded wait busy rather than hold the caller.
    #[test]
    fn a_held_cache_lock_makes_a_bounded_wait_busy() {
        let dir = TempDir::new("busy-cache");
        let cache = SharedAccessStore::new();
        cache.with_store(&dir.0, |_| Ok(())).expect("an empty store opens");
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let other = cache.clone();
        let dir2 = dir.0.clone();
        let t = std::thread::spawn(move || {
            other
                .with_store(&dir2, |_| {
                    held_tx.send(()).unwrap();
                    let _ = go_rx.recv();
                    Ok(())
                })
                .unwrap();
        });
        held_rx.recv().unwrap();
        let e = cache
            .with_store_within(&dir.0, std::time::Duration::from_millis(100), |_| Ok(()))
            .expect_err("busy while another thread holds the cache");
        assert!(is_busy(&e), "{e:#}");
        go_tx.send(()).unwrap();
        t.join().unwrap();
        cache.with_store_within(&dir.0, std::time::Duration::from_millis(100), |_| Ok(())).expect("free again");
    }

    /// The published decision snapshot answers while the cache lock and
    /// the file lock are both held elsewhere: no wait, no busy refusal.
    #[test]
    fn the_decision_snapshot_answers_while_the_store_is_locked() {
        let dir = TempDir::new("decision-snapshot");
        let cache = SharedAccessStore::new();
        let revision = cache
            .with_store(&dir.0, |ps| Ok(ps.revision()))
            .expect("an empty store opens");
        let snap = cache.decision_snapshot(&dir.0).expect("published on open");
        assert_eq!(snap.revision, revision);

        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let other = cache.clone();
        let dir2 = dir.0.clone();
        let t = std::thread::spawn(move || {
            other
                .with_store(&dir2, |_| {
                    held_tx.send(()).unwrap();
                    let _ = go_rx.recv();
                    Ok(())
                })
                .unwrap();
        });
        held_rx.recv().unwrap();
        let at = std::time::Instant::now();
        let snap = cache.decision_snapshot(&dir.0).expect("snapshot reads under both locks");
        assert_eq!(snap.revision, revision);
        assert!(at.elapsed() < std::time::Duration::from_secs(1), "{:?}", at.elapsed());
        go_tx.send(()).unwrap();
        t.join().unwrap();
    }

    /// The words for a device the owner cut are written once, here.
    /// A host with no config directory has no access store: opening one at the
    /// empty path would write `access/` into the process's working directory
    /// (a simulated node's start-up read did, into the crate's source tree).
    #[test]
    fn an_empty_config_dir_has_no_store() {
        assert!(PersistentAccessStore::open(Path::new("")).is_err());
        assert!(PersistentAccessStore::open_shared(Path::new("")).is_err());
    }

    #[test]
    fn a_cut_standing_has_its_one_word_and_its_one_sentence() {
        assert!(Standing::Removed.is_cut() && Standing::Frozen.is_cut());
        assert!(!Standing::InMesh.is_cut() && !Standing::Outside.is_cut());
        assert_eq!(Standing::Removed.word(), Some("removed"));
        assert_eq!(Standing::Frozen.word(), Some("frozen"));
        assert_eq!(Standing::InMesh.word(), None);
        assert_eq!(
            Standing::Removed.said_of("this device").as_deref(),
            Some("this device was removed from this mesh by its owner; it comes back only as a new device")
        );
        assert_eq!(
            Standing::Frozen.said_of("laptop").as_deref(),
            Some("laptop is frozen by its owner; nothing reaches it until it is unfrozen")
        );
        assert_eq!(Standing::Outside.said_of("x"), None);
        // Only a removed device is left out of every list; a frozen one is still the owner's.
        assert!(Standing::Removed.listed_apart());
        assert!(!Standing::Frozen.listed_apart() && !Standing::InMesh.listed_apart() && !Standing::Outside.listed_apart());
    }
}
