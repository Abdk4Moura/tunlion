//! Persistent access object store, engine bridge, anti-entropy gossip codec,
//! and per-device history hash-chain auditing (docs/design-access.md sections 6,
//! 14, and 18).
//!
//! Functional core, imperative shell:
//! - Pure translation from `tunlion_objects::Store` to `tunlion_access::Engine`
//!   inputs (`bridge_store`, `time_floor`, `effective_now`).
//! - Pure per-device history hash-chain builder and tamper audit
//!   (`build_history_entry`, `audit_peer_history`).
//! - Pure anti-entropy gossip messages and step planner (`GossipMsg`,
//!   `handle_gossip_msg`) that hides `History` objects and history heads from
//!   non-owner-enrolled peers and updates `last_heard` only from verified
//!   owner-enrolled members.
//! - Imperative `PersistentAccessStore` persisting canonical CBOR objects in an
//!   append-only log (`<config_dir>/access/objects.log`) and local device state
//!   in `<config_dir>/access/local.json`, serialized by an exclusive lock.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ED25519};
use secret_write::SecretFile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tunlion_access::{
    Ask, Engine, Grant as AccessGrant, GrantVerb as AccessGrantVerb, Grantee as AccessGrantee,
    Interfaces, Local, Object as AccessObject, Ports, Prefix as AccessPrefix, Signer as AccessSigner,
    Target as AccessTarget, Verb as AccessVerb, World, FOREVER,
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

pub const MAX_GOSSIP_OBJECTS_PER_MSG: usize = 64;
pub const MAX_GOSSIP_HASHES_PER_MSG: usize = 256;

const ACCESS_DIR: &str = "access";
const LOCK_FILE: &str = "access.lock";
const OBJECTS_LOG: &str = "objects.log";
const LOCAL_FILE: &str = "local.json";

// ---- Canonical IDs ---------------------------------------------------------

pub fn device_id(key: &DeviceKey) -> String {
    hex::encode(key)
}

pub fn parse_device_id(s: &str) -> Option<DeviceKey> {
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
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
    /// Hex-encoded 32-byte owner fingerprint (mesh ID), if in a mesh.
    pub root: Option<String>,
    /// Last UTC seconds this device heard from an owner-enrolled mesh member.
    pub last_heard: u64,
    /// "Only what I explicitly expose" (`None` defaults to on for owner devices).
    pub explicit_only: Option<bool>,
    /// Admin rights opened this owner device to shell.
    pub admin_shell_open: bool,
    /// "Only accept decisions made on this device".
    pub local_only: bool,
    /// Verbs switched off locally (`"files"`, `"folders"`, `"shell"`).
    pub never: BTreeSet<String>,
    /// Latest history chain head observed per peer device ID.
    pub held_heads: BTreeMap<String, StoredHead>,
    /// History chain rewrite or truncation alerts per peer device ID.
    pub tamper_alerts: BTreeMap<String, TamperAlert>,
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

/// Latest signed timestamp held in `store`, used as a clock floor on devices
/// without a real-time clock (design section 3 rule 7 / A9).
pub fn time_floor(store: &Store) -> u64 {
    fn obj_time(o: &Object) -> u64 {
        match o {
            Object::Redeem { at, .. }
            | Object::KeyRevoke { at, .. }
            | Object::Left { at, .. }
            | Object::History { at, .. }
            | Object::Request { at, .. } => *at,
            Object::Batch { items } => items.iter().map(|i| obj_time(&i.object)).max().unwrap_or(0),
            _ => 0,
        }
    }
    store.iter().map(|(_, s)| obj_time(&s.object)).max().unwrap_or(0)
}

pub fn effective_now(clock_now: u64, store: &Store) -> u64 {
    clock_now.max(time_floor(store))
}

pub struct BridgeOutput {
    pub objects: Vec<AccessObject>,
    pub world: World,
    pub local: BTreeMap<String, Local>,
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
    let mut creds = BTreeSet::new();
    let mut held_on: BTreeMap<String, String> = BTreeMap::new();
    let mut owner_devices: BTreeSet<String> = BTreeSet::new();
    let mut device_groups: BTreeSet<String> = BTreeSet::new();

    for (_, s) in store.iter() {
        if let Object::Genesis { cred } | Object::CredAdd { cred } = &s.object {
            creds.insert(cred.key.clone());
            if let Some(dk) = cred.held_on {
                let dev = device_id(&dk);
                held_on.insert(cred_id(&cred.key), dev.clone());
                owner_devices.insert(dev);
            }
        }
    }

    let mut mesh_windows: Vec<(AccessSigner, Time)> = Vec::new();
    let mut objects = Vec::new();

    for (_, s) in store.iter() {
        if let Some(converted) = convert_object(
            store,
            &s.object,
            &s.signer,
            &creds,
            &mut device_groups,
            &mut mesh_windows,
        ) {
            objects.push(converted);
        }
    }

    let mut local = BTreeMap::new();
    if let Some(dk) = local_device {
        local.insert(
            device_id(dk),
            Local {
                last_heard: local_state.last_heard.min(i64::MAX as u64) as i64,
                never: local_state.never_verbs(),
                explicit_only: local_state.explicit_only,
                admin_shell_open: local_state.admin_shell_open,
                local_only: local_state.local_only,
            },
        );
    }

    let mut world = World {
        own_mesh: hash_id(store.root()),
        owner_devices,
        held_on,
        device_groups,
        listening,
        interfaces,
        overlays,
        window: DEFAULT_FAIL_CLOSED_WINDOW,
    };

    if !mesh_windows.is_empty() {
        let probe = Engine::new(&objects, &local, &world, now.min(i64::MAX as u64) as i64);
        if let Some(w) = mesh_windows
            .into_iter()
            .filter(|(signer, _)| probe.cred_ok(signer))
            .map(|(_, w)| w.min(i64::MAX as u64) as i64)
            .min()
        {
            world.window = w;
        }
    }

    BridgeOutput { objects, world, local }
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

fn convert_verb(v: Verb) -> AccessVerb {
    match v {
        Verb::Files => AccessVerb::Files,
        Verb::Folders => AccessVerb::Folders,
        Verb::Shell => AccessVerb::Shell,
    }
}

fn convert_prefix(p: Prefix) -> Option<AccessPrefix> {
    AccessPrefix::new(p.addr(), p.len())
}

fn convert_grantee(g: &Grantee) -> AccessGrantee {
    match g {
        Grantee::Device(dk) => AccessGrantee::Device(device_id(dk)),
        Grantee::Group(name) => AccessGrantee::Group(name.clone()),
        Grantee::All => AccessGrantee::All,
        Grantee::Mesh(h) => AccessGrantee::Mesh(hash_id(h)),
    }
}

fn convert_target(t: &Target) -> AccessTarget {
    match t {
        Target::Device(dk) => AccessTarget::Device(device_id(dk)),
        Target::All => AccessTarget::All,
        Target::Group(name) => AccessTarget::Group(name.clone()),
        Target::Service(dk, svc) => AccessTarget::Service(device_id(dk), svc.clone()),
        Target::ServiceGroup(name) => AccessTarget::ServiceGroup(name.clone()),
    }
}

fn convert_grant(g: &Grant, signer: AccessSigner) -> Option<AccessGrant> {
    let verb = match g.verb {
        GrantVerb::Use(v) => AccessGrantVerb::Use(convert_verb(v)),
        GrantVerb::Connect => AccessGrantVerb::Connect,
        GrantVerb::Route(p) => AccessGrantVerb::Route(convert_prefix(p)?),
    };
    Some(AccessGrant {
        from: convert_grantee(&g.from),
        verb,
        target: convert_target(&g.target),
        until: to_time(g.until),
        signer,
    })
}

fn resolve_freeze(store: &Store, h: &Hash, creds: &BTreeSet<PublicKey>) -> Option<tunlion_access::Freeze> {
    let s = store.get(h)?;
    let Object::Freeze { device } = &s.object else { return None };
    let signer = signer_for(&s.signer, Kind::Freeze, creds)?;
    Some(tunlion_access::Freeze { device: device_id(device), signer })
}

fn resolve_grant(store: &Store, h: &Hash, creds: &BTreeSet<PublicKey>) -> Option<AccessGrant> {
    let s = store.get(h)?;
    let signer = signer_for(&s.signer, s.object.kind(), creds)?;
    match &s.object {
        Object::Grant(g) => convert_grant(g, signer),
        Object::Answer { scope: Some(g), .. } => convert_grant(g, signer),
        _ => None,
    }
}

fn convert_object(
    store: &Store,
    obj: &Object,
    signer_pk: &PublicKey,
    creds: &BTreeSet<PublicKey>,
    device_groups: &mut BTreeSet<String>,
    mesh_windows: &mut Vec<(AccessSigner, Time)>,
) -> Option<AccessObject> {
    let signer = signer_for(signer_pk, obj.kind(), creds)?;
    match obj {
        Object::Genesis { cred } => Some(AccessObject::Genesis {
            cred: cred_id(&cred.key),
            rank: cred.kind.rank(),
            phrase: cred.kind == CredKind::Phrase,
        }),
        Object::Mesh { window, until } => {
            mesh_windows.push((signer.clone(), *window));
            Some(AccessObject::Mesh { until: to_time(*until), signer })
        }
        Object::CredAdd { cred } => Some(AccessObject::CredAdd {
            cred: cred_id(&cred.key),
            rank: cred.kind.rank(),
            phrase: cred.kind == CredKind::Phrase,
            signer,
        }),
        Object::CredRm { key } => Some(AccessObject::CredRm { cred: cred_id(key), signer }),
        Object::Enrol { device, until } => {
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
        Object::Tag { device, group } => {
            device_groups.insert(group.clone());
            Some(AccessObject::Tag {
                device: device_id(device),
                group: group.clone(),
                signer,
            })
        }
        Object::SvcTag { device, service, group } => Some(AccessObject::SvcTag {
            device: device_id(device),
            service: service.clone(),
            group: group.clone(),
            signer,
        }),
        Object::Link { mesh, until, .. } => Some(AccessObject::Link {
            mesh: hash_id(mesh),
            until: to_time(*until),
            signer,
        }),
        Object::Pair { subject, until, introduced_by } => {
            let target = signer_pk.device_key()?;
            Some(AccessObject::Pair {
                target: device_id(&target),
                subject: device_id(subject),
                until: to_time(*until),
                introduced_by: introduced_by.as_ref().map(device_id),
                signer,
            })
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
        Object::Grant(g) => Some(AccessObject::Grant(convert_grant(g, signer)?)),
        Object::Revoke { grant } => Some(AccessObject::Revoke {
            grant: resolve_grant(store, grant, creds)?,
            signer,
        }),
        Object::Never { device, verb } => Some(AccessObject::Never {
            device: device_id(device),
            verb: convert_verb(*verb),
            signer,
        }),
        Object::Exception { device, subject, verb, until } => Some(AccessObject::Exception {
            device: device_id(device),
            subject: device_id(subject),
            verb: convert_verb(*verb),
            until: to_time(Some(*until)),
            signer,
        }),
        Object::AuthKey { key_id, groups, uses, expires, ephemeral, public } => {
            for g in groups {
                device_groups.insert(g.clone());
            }
            Some(AccessObject::AuthKey {
                key_id: key_id_str(key_id),
                groups: groups.clone(),
                uses: uses.map(|u| u.min(u32::MAX as u64) as u32),
                expires: to_time(Some(*expires)),
                ephemeral: *ephemeral,
                public: hash_id(public),
                signer,
            })
        }
        Object::Redeem { key_id, device, nonce, at, proof } => {
            let recorder = signer_pk.device_key()?;
            let msg = redeem_bytes(key_id, device, *nonce, *at);
            let signed_by = store
                .about(&Ref::AuthKey(*key_id))
                .find_map(|(_, ak)| match &ak.object {
                    Object::AuthKey { public, .. }
                        if UnparsedPublicKey::new(&ED25519, public).verify(&msg, proof).is_ok() =>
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
            let mut converted = Vec::with_capacity(items.len());
            for BatchItem { object: item, .. } in items {
                // Batch items take the batch's signer; credential changes in a
                // batch are refused at Store::insert, and this guards again.
                if matches!(item, Object::Genesis { .. } | Object::CredAdd { .. } | Object::CredRm { .. }) {
                    return None;
                }
                if let Some(c) = convert_object(store, item, signer_pk, creds, device_groups, mesh_windows) {
                    converted.push(c);
                }
            }
            Some(AccessObject::Batch { items: converted, signer })
        }
        Object::Answer { scope: Some(g), .. } => Some(AccessObject::Grant(convert_grant(g, signer)?)),
        Object::Request { .. } | Object::Answer { scope: None, .. } | Object::History { .. } => None,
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
    let now = effective_now(clock_now, store);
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

/// Whether `peer` is currently enrolled with owner proof (and not cut) in `store`.
pub fn is_owner_enrolled(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    peer: &DeviceKey,
    clock_now: u64,
) -> bool {
    let now = effective_now(clock_now, store);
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
    let now = effective_now(clock_now, store);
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

// ---- Section B: Per-Device History Hash Chain ------------------------------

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
    let seq = links.len() as u64;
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
    let links = store.history(peer);
    if let Some(h) = held {
        match chain::check(&h, &links) {
            ChainCheck::Extends => {}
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
    } else if !links.is_empty() {
        // Even with no prior head, verify the chain we hold is self-consistent.
        let empty = Head { len: 0, hash: CHAIN_ZERO };
        if let ChainCheck::Rewritten { seq } = chain::check(&empty, &links) {
            return HistoryAudit::Tampered { seq, kind: "rewritten" };
        }
    }

    if let (Some(h), Some(r)) = (held, reported) {
        if r.len < h.len {
            return HistoryAudit::Tampered { seq: r.len, kind: "truncated" };
        }
        if h.len > 0 && r.len == h.len && r.hash != h.hash {
            return HistoryAudit::Tampered { seq: h.len - 1, kind: "rewritten" };
        }
    }

    if let Some(r) = reported {
        if r.len > 0 {
            if let Some(l) = links.get(r.len as usize - 1) {
                if l.hash != r.hash {
                    return HistoryAudit::Tampered { seq: r.len - 1, kind: "rewritten" };
                }
            }
        }
    }

    match chain::head(&links) {
        Some(new_head) if new_head.len > held.map_or(0, |h| h.len) => {
            HistoryAudit::Advanced(new_head)
        }
        _ => HistoryAudit::Unchanged,
    }
}

// ---- Section C: Pure Anti-Entropy Gossip Codec & Planner -------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipPeerScope {
    /// Enrolled with owner proof (not cut): sees history + advances `last_heard`.
    OwnerEnrolled,
    /// Key-joined or paired peer: never sees history, never advances `last_heard`.
    Other,
}

/// Sorted distinct hashes visible to `scope`.
pub fn visible_hashes(store: &Store, scope: GossipPeerScope) -> Vec<Hash> {
    store
        .iter()
        .filter(|(_, s)| scope == GossipPeerScope::OwnerEnrolled || s.object.kind() != Kind::History)
        .map(|(h, _)| *h)
        .collect()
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
    },
    Buckets {
        root: Hash,
        buckets: [Hash; gossip::BUCKETS],
        history_head: Option<Head>,
    },
    Hashes {
        root: Hash,
        bucket: u8,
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
}

impl GossipMsg {
    pub fn root(&self) -> Hash {
        match self {
            GossipMsg::Fingerprint { root, .. }
            | GossipMsg::Buckets { root, .. }
            | GossipMsg::Hashes { root, .. }
            | GossipMsg::Want { root, .. }
            | GossipMsg::Objects { root, .. } => *root,
        }
    }

    pub fn to_json(&self) -> Value {
        let head_json = |head: Option<Head>| -> Value {
            match head {
                Some(h) => json!({ "len": h.len, "hash": hash_id(&h.hash) }),
                None => Value::Null,
            }
        };
        match self {
            GossipMsg::Fingerprint { root, fp, count, history_head } => json!({
                "type": GOSSIP_FP_TYPE,
                "root": hash_id(root),
                "fp": hash_id(fp),
                "count": count,
                "history_head": head_json(*history_head),
            }),
            GossipMsg::Buckets { root, buckets, history_head } => json!({
                "type": GOSSIP_BUCKETS_TYPE,
                "root": hash_id(root),
                "buckets": buckets.iter().map(hash_id).collect::<Vec<_>>(),
                "history_head": head_json(*history_head),
            }),
            GossipMsg::Hashes { root, bucket, hashes } => json!({
                "type": GOSSIP_HASHES_TYPE,
                "root": hash_id(root),
                "bucket": bucket,
                "hashes": hashes.iter().map(hash_id).collect::<Vec<_>>(),
            }),
            GossipMsg::Want { root, hashes } => json!({
                "type": GOSSIP_WANT_TYPE,
                "root": hash_id(root),
                "hashes": hashes.iter().map(hash_id).collect::<Vec<_>>(),
            }),
            GossipMsg::Objects { root, objects } => json!({
                "type": GOSSIP_OBJS_TYPE,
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
                Some(GossipMsg::Fingerprint { root, fp, count, history_head })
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
                let b = v.get("bucket")?.as_u64()?;
                if b >= gossip::BUCKETS as u64 {
                    return None;
                }
                let hashes = parse_hashes(v.get("hashes")?)?;
                Some(GossipMsg::Hashes { root, bucket: b as u8, hashes })
            }
            GOSSIP_WANT_TYPE => {
                let hashes = parse_hashes(v.get("hashes")?)?;
                Some(GossipMsg::Want { root, hashes })
            }
            GOSSIP_OBJS_TYPE => {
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
    chain::head(&store.history(dk))
}

pub fn make_fingerprint_msg(
    store: &Store,
    self_key: Option<&DeviceKey>,
    scope: GossipPeerScope,
) -> GossipMsg {
    let hashes = visible_hashes(store, scope);
    GossipMsg::Fingerprint {
        root: *store.root(),
        fp: gossip::fingerprint(&hashes),
        count: hashes.len() as u64,
        history_head: own_head_for_scope(store, self_key, scope),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipStep {
    pub outgoing: Vec<GossipMsg>,
    pub inserted: Vec<Hash>,
    pub refused: Vec<(usize, Refusal)>,
    pub peer_reported_head: Option<Head>,
    pub exchange_valid: bool,
}

fn chunk_objects(root: Hash, raws: Vec<Vec<u8>>, out: &mut Vec<GossipMsg>) {
    for chunk in raws.chunks(MAX_GOSSIP_OBJECTS_PER_MSG) {
        out.push(GossipMsg::Objects { root, objects: chunk.to_vec() });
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
) -> GossipStep {
    let root = *store.root();
    if msg.root() != root {
        return GossipStep::default();
    }

    let mut step = GossipStep { exchange_valid: true, ..GossipStep::default() };

    match msg {
        GossipMsg::Fingerprint { fp, history_head, .. } => {
            if scope == GossipPeerScope::OwnerEnrolled {
                step.peer_reported_head = history_head;
            }
            let visible = visible_hashes(store, scope);
            let mine = gossip::fingerprint(&visible);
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
            let visible = visible_hashes(store, scope);
            let mine = gossip::buckets(&visible);
            for b in gossip::differing(&mine, &theirs) {
                let bh = bucket_hashes(&visible, b);
                if bh.is_empty() {
                    // Empty bucket still differs from non-empty peer bucket: send empty list
                    // so the peer discovers what it has that we lack.
                    step.outgoing.push(GossipMsg::Hashes {
                        root,
                        bucket: b as u8,
                        hashes: Vec::new(),
                    });
                } else {
                    for chunk in bh.chunks(MAX_GOSSIP_HASHES_PER_MSG) {
                        step.outgoing.push(GossipMsg::Hashes {
                            root,
                            bucket: b as u8,
                            hashes: chunk.to_vec(),
                        });
                    }
                }
            }
        }
        GossipMsg::Hashes { bucket, hashes, .. } => {
            let mut their_hashes: Vec<Hash> = hashes
                .into_iter()
                .filter(|h| (h[0] >> 4) == bucket)
                .collect();
            their_hashes.sort();
            their_hashes.dedup();

            let visible = visible_hashes(store, scope);
            let my_bucket = bucket_hashes(&visible, bucket as usize);
            let need = gossip::missing(&my_bucket, &their_hashes);
            if !need.is_empty() {
                chunk_hashes_want(root, need, &mut step.outgoing);
            }
            let they_need = gossip::missing(&their_hashes, &my_bucket);
            if !they_need.is_empty() {
                let raws: Vec<Vec<u8>> = they_need
                    .iter()
                    .filter_map(|h| store.get(h))
                    .filter(|s| {
                        scope == GossipPeerScope::OwnerEnrolled || s.object.kind() != Kind::History
                    })
                    .map(|s| s.encode())
                    .collect();
                chunk_objects(root, raws, &mut step.outgoing);
            }
        }
        GossipMsg::Want { hashes, .. } => {
            let raws: Vec<Vec<u8>> = hashes
                .iter()
                .filter_map(|h| store.get(h))
                .filter(|s| {
                    scope == GossipPeerScope::OwnerEnrolled || s.object.kind() != Kind::History
                })
                .map(|s| s.encode())
                .collect();
            chunk_objects(root, raws, &mut step.outgoing);
        }
        GossipMsg::Objects { objects, .. } => {
            let refs: Vec<&[u8]> = objects.iter().map(|b| b.as_slice()).collect();
            let before: BTreeSet<Hash> = store.iter().map(|(h, _)| *h).collect();
            let refused = store.insert_many(&refs, verifier);
            let inserted: Vec<Hash> = store
                .iter()
                .map(|(h, _)| *h)
                .filter(|h| !before.contains(h))
                .collect();
            step.inserted = inserted;
            step.refused = refused;
        }
    }

    step
}

// ---- Section D: Imperative Persistent Shell --------------------------------

struct AccessLock {
    _file: File,
}

impl AccessLock {
    fn acquire(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        #[allow(unused_mut)]
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
            use windows_sys::Win32::System::IO::OVERLAPPED;
            let handle = file.as_raw_handle() as HANDLE;
            let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
            let ok = unsafe {
                LockFileEx(
                    handle,
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(AccessLock { _file: file })
    }
}

impl Drop for AccessLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
            use windows_sys::Win32::System::IO::OVERLAPPED;
            let handle = self._file.as_raw_handle() as HANDLE;
            let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
            unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped) };
        }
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
    peers
        .iter()
        .map(|(pid, pk)| {
            let scope = if is_owner_enrolled(ps.store(), self_key.as_ref(), ps.local_state(), pk, now) {
                GossipPeerScope::OwnerEnrolled
            } else {
                GossipPeerScope::Other
            };
            let msg = make_fingerprint_msg(ps.store(), self_key.as_ref(), scope);
            (pid.clone(), msg.to_json())
        })
        .collect()
}

pub struct PersistentAccessStore {
    dir: PathBuf,
    lock_path: PathBuf,
    objects_path: PathBuf,
    local_path: PathBuf,
    verifier: Arc<dyn Verifier + Send + Sync>,
    store: Store,
    local_state: LocalState,
}

impl PersistentAccessStore {
    pub fn exists(config_dir: &Path) -> bool {
        let dir = config_dir.join(ACCESS_DIR);
        dir.join(OBJECTS_LOG).exists() || dir.join(LOCAL_FILE).exists()
    }

    pub fn open(config_dir: &Path) -> Result<Self> {
        Self::open_with_verifier(config_dir, Arc::new(OwnerVerifier::tunlion()))
    }

    pub fn open_with_verifier(
        config_dir: &Path,
        verifier: Arc<dyn Verifier + Send + Sync>,
    ) -> Result<Self> {
        let dir = config_dir.join(ACCESS_DIR);
        let lock_path = dir.join(LOCK_FILE);
        let objects_path = dir.join(OBJECTS_LOG);
        let local_path = dir.join(LOCAL_FILE);

        let _lock = AccessLock::acquire(&lock_path)
            .with_context(|| format!("lock {}", lock_path.display()))?;
        let local_state = read_local_state(&local_path)?;
        let root = local_state.root_hash()?.unwrap_or([0u8; 32]);
        let raws = read_object_log(&objects_path)?;
        let mut store = Store::new(root);
        if !raws.is_empty() {
            let refs: Vec<&[u8]> = raws.iter().map(|b| b.as_slice()).collect();
            let refused = store.insert_many(&refs, verifier.as_ref());
            if let Some((idx, reason)) = refused.first() {
                bail!(
                    "corrupt access object log {}: object {idx} refused ({})",
                    objects_path.display(),
                    reason.as_str()
                );
            }
        }
        Ok(PersistentAccessStore {
            dir,
            lock_path,
            objects_path,
            local_path,
            verifier,
            store,
            local_state,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn local_state(&self) -> &LocalState {
        &self.local_state
    }

    pub fn set_root(&mut self, root: Hash) -> Result<()> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.local_state.set_root_hash(root);
        write_local_state(&self.local_path, &self.local_state)?;
        let raws = read_object_log(&self.objects_path)?;
        let mut store = Store::new(root);
        if !raws.is_empty() {
            let refs: Vec<&[u8]> = raws.iter().map(|b| b.as_slice()).collect();
            let refused = store.insert_many(&refs, self.verifier.as_ref());
            if let Some((idx, reason)) = refused.first() {
                bail!(
                    "re-root access store failed at object {idx} ({})",
                    reason.as_str()
                );
            }
        }
        self.store = store;
        Ok(())
    }

    pub fn insert_signed(&mut self, signed: &Signed) -> Result<Inserted> {
        self.insert_raw(&signed.encode())
    }

    pub fn insert_raw(&mut self, raw: &[u8]) -> Result<Inserted> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        let ins = self
            .store
            .insert(raw, self.verifier.as_ref())
            .map_err(|r| anyhow!("object refused: {}", r.as_str()))?;
        if let Inserted::New(_) = ins {
            append_object_log(&self.objects_path, &[raw])?;
        }
        Ok(ins)
    }

    pub fn insert_many_raw(&mut self, raws: &[Vec<u8>]) -> Result<(Vec<Hash>, Vec<(usize, Refusal)>)> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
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
            append_object_log(&self.objects_path, &frame_refs)?;
        }
        Ok((inserted, refused))
    }

    pub fn record_heard(&mut self, now: u64) -> Result<()> {
        if now <= self.local_state.last_heard {
            return Ok(());
        }
        let _lock = AccessLock::acquire(&self.lock_path)?;
        self.local_state.last_heard = self.local_state.last_heard.max(now);
        write_local_state(&self.local_path, &self.local_state)
    }

    pub fn update_local_settings(&mut self, f: impl FnOnce(&mut LocalState)) -> Result<()> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        f(&mut self.local_state);
        write_local_state(&self.local_path, &self.local_state)
    }

    pub fn append_history(
        &mut self,
        self_key: &DeviceKey,
        at: u64,
        subject: DeviceKey,
        verb: &str,
        outcome: &str,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<Hash> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        let signed = build_history_entry(&self.store, self_key, at, subject, verb, outcome, sign);
        let raw = signed.encode();
        let ins = self
            .store
            .insert(&raw, self.verifier.as_ref())
            .map_err(|r| anyhow!("history entry refused: {}", r.as_str()))?;
        if let Inserted::New(_) = ins {
            append_object_log(&self.objects_path, &[raw.as_slice()])?;
        }
        Ok(signed.hash())
    }

    pub fn audit_and_record_peer_history(
        &mut self,
        peer: &DeviceKey,
        reported: Option<Head>,
        now: u64,
    ) -> Result<HistoryAudit> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        let audit = self.audit_and_update_local_unlocked(peer, reported, now)?;
        Ok(audit)
    }

    fn audit_and_update_local_unlocked(
        &mut self,
        peer: &DeviceKey,
        reported: Option<Head>,
        now: u64,
    ) -> Result<HistoryAudit> {
        let pid = device_id(peer);
        let held = self
            .local_state
            .held_heads
            .get(&pid)
            .and_then(|s| s.to_head());
        let audit = audit_peer_history(&self.store, peer, held, reported);
        match audit {
            HistoryAudit::Unchanged => {}
            HistoryAudit::Advanced(head) => {
                self.local_state
                    .held_heads
                    .insert(pid, StoredHead::from_head(head, now));
                write_local_state(&self.local_path, &self.local_state)?;
            }
            HistoryAudit::Tampered { seq, kind } => {
                let after_time = self
                    .local_state
                    .held_heads
                    .get(&pid)
                    .map(|h| h.updated_at)
                    .or_else(|| latest_history_time(&self.store, peer));
                self.local_state.tamper_alerts.insert(
                    pid,
                    TamperAlert {
                        seq,
                        kind: kind.to_string(),
                        detected_at: now,
                        after_time,
                    },
                );
                write_local_state(&self.local_path, &self.local_state)?;
            }
        }
        Ok(audit)
    }

    /// Apply one incoming gossip message, persist new objects, and (for
    /// verified owner-enrolled peers only) advance `last_heard` and audit history.
    pub fn apply_gossip(
        &mut self,
        self_key: Option<&DeviceKey>,
        peer_key: Option<&DeviceKey>,
        scope: GossipPeerScope,
        msg: GossipMsg,
        now: u64,
    ) -> Result<(GossipStep, Option<HistoryAudit>)> {
        let _lock = AccessLock::acquire(&self.lock_path)?;
        let step = handle_gossip_msg(&mut self.store, self_key, scope, msg, self.verifier.as_ref());

        if !step.inserted.is_empty() {
            let frames: Vec<Vec<u8>> = step
                .inserted
                .iter()
                .filter_map(|h| self.store.get(h).map(|s| s.encode()))
                .collect();
            let frame_refs: Vec<&[u8]> = frames.iter().map(|b| b.as_slice()).collect();
            append_object_log(&self.objects_path, &frame_refs)?;
        }

        let mut audit = None;
        if scope == GossipPeerScope::OwnerEnrolled && step.exchange_valid {
            let mut local_dirty = false;
            if now > self.local_state.last_heard {
                self.local_state.last_heard = now;
                local_dirty = true;
            }
            if let Some(pk) = peer_key {
                let res = self.audit_and_update_local_unlocked(pk, step.peer_reported_head, now)?;
                audit = Some(res);
                local_dirty = false; // already persisted if changed
            }
            if local_dirty {
                write_local_state(&self.local_path, &self.local_state)?;
            }
        }

        Ok((step, audit))
    }

    /// Apply one incoming gossip message, automatically determining the peer's
    /// scope from the store (`OwnerEnrolled` vs `Other`). If the exchange causes
    /// `peer_key` to become newly `OwnerEnrolled`, upgrades `last_heard`, audits
    /// history, and appends an `OwnerEnrolled` fingerprint message to
    /// `step.outgoing` so history syncs immediately.
    pub fn apply_gossip_verified(
        &mut self,
        self_key: Option<&DeviceKey>,
        peer_key: &DeviceKey,
        msg: GossipMsg,
        now: u64,
    ) -> Result<(GossipStep, Option<HistoryAudit>, bool)> {
        let was_enrolled =
            is_owner_enrolled(&self.store, self_key, &self.local_state, peer_key, now);
        let scope = if was_enrolled {
            GossipPeerScope::OwnerEnrolled
        } else {
            GossipPeerScope::Other
        };
        let (mut step, mut audit) = self.apply_gossip(self_key, Some(peer_key), scope, msg, now)?;
        let mut became_enrolled = false;
        if !was_enrolled
            && !step.inserted.is_empty()
            && is_owner_enrolled(&self.store, self_key, &self.local_state, peer_key, now)
        {
            became_enrolled = true;
            self.record_heard(now)?;
            audit = Some(self.audit_and_record_peer_history(
                peer_key,
                step.peer_reported_head,
                now,
            )?);
            step.outgoing.push(make_fingerprint_msg(
                &self.store,
                self_key,
                GossipPeerScope::OwnerEnrolled,
            ));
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
        let now = effective_now(clock_now, &self.store);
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

fn write_local_state(path: &Path, state: &LocalState) -> Result<()> {
    let raw = serde_json::to_string_pretty(state)?;
    SecretFile::write_str(path, &raw)
        .with_context(|| format!("write {}", path.display()))
}

fn read_object_log(path: &Path) -> Result<Vec<Vec<u8>>> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;

    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        if buf.len() - pos < 4 {
            bail!("corrupt access object log {}: truncated frame length", path.display());
        }
        let len = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if len == 0 || len > MAX_OBJECT || buf.len() - pos < len {
            bail!("corrupt access object log {}: invalid frame length {len}", path.display());
        }
        out.push(buf[pos..pos + len].to_vec());
        pos += len;
    }
    Ok(out)
}

fn append_object_log(path: &Path, frames: &[&[u8]]) -> Result<()> {
    if frames.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[allow(unused_mut)]
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).with_context(|| format!("open {}", path.display()))?;
    for raw in frames {
        let len: u32 = raw
            .len()
            .try_into()
            .map_err(|_| anyhow!("object exceeds u32 length"))?;
        f.write_all(&len.to_be_bytes())?;
        f.write_all(raw)?;
    }
    f.flush()?;
    f.sync_all()?;
    Ok(())
}

// ---- Tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_access::{Reason, Service};
    use tunlion_objects::{authkey_seed, owner_fingerprint, Credential};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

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

        // Genesis (rank 2 phrase), Mesh window, rank-1 owner-device key on Mac.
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
            .insert_signed(&sign_phrase(&phrase, Object::Enrol { device: mac_dev, until: None }))
            .unwrap();
        pstore
            .insert_signed(&sign_phrase(&phrase, Object::Enrol { device: srv_dev, until: None }))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(&mac_owner_kp, Object::Tag { device: mac_dev, group: "laptops".into() }))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(&mac_owner_kp, Object::Tag { device: srv_dev, group: "servers".into() }))
            .unwrap();

        let shell_grant = sign_phrase(
            &phrase,
            Object::Grant(Grant {
                from: Grantee::Group("laptops".into()),
                verb: GrantVerb::Use(Verb::Shell),
                target: Target::Group("servers".into()),
                until: None,
            }),
        );
        let shell_grant_hash = shell_grant.hash();
        pstore.insert_signed(&shell_grant).unwrap();

        // Batch: Publish + Grant connect for guest (Pair + Publish + Connect).
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Pair { subject: guest_dev, until: Some(20_000), introduced_by: None },
            ))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Publish { service: "jellyfin".into(), port: 8096 },
            ))
            .unwrap();
        pstore
            .insert_signed(&sign_ed(
                &srv_kp,
                Object::Grant(Grant {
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
                    groups: vec!["ci".into()],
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
                Object::Grant(Grant {
                    from: Grantee::Group("ci".into()),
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
        // Owner device (mac) is closed to shell by default.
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

        // Never blocks shell, then rank-2 Exception temporarily overrides it.
        pstore
            .insert_signed(&sign_phrase(&phrase, Object::Never { device: srv_dev, verb: Verb::Shell }))
            .unwrap();
        let b2 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        let eng2 = Engine::new(&b2.objects, &b2.local, &b2.world, 2500);
        assert_eq!(eng2.decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (false, Reason::Never));

        pstore
            .insert_signed(&sign_phrase(
                &phrase,
                Object::Exception { device: srv_dev, subject: mac_dev, verb: Verb::Shell, until: 3000 },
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

        // Cut mac_owner_kp by freezing mac_dev at rank 2, and ensure mac_owner_kp's
        // Mesh window cannot inflate world.window.
        pstore
            .insert_signed(&sign_ed(&mac_owner_kp, Object::Mesh { window: 999_999, until: None }))
            .unwrap();
        pstore.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: mac_dev })).unwrap();
        let b6 = pstore.bridge(Some(&srv_dev), srv_ports.clone(), BTreeMap::new(), Vec::new(), 2500);
        assert_eq!(b6.world.window, 3600);
        assert_eq!(Engine::new(&b6.objects, &b6.local, &b6.world, 2500).decide(&device_id(&srv_dev), &device_id(&mac_dev), &Ask::Use(AccessVerb::Shell)), (false, Reason::Freeze));

        // Revoke resolves grant by hash.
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

    fn exchange_until_settled(
        a: &mut PersistentAccessStore,
        a_key: &DeviceKey,
        b: &mut PersistentAccessStore,
        b_key: &DeviceKey,
        scope_ab: GossipPeerScope,
        scope_ba: GossipPeerScope,
        now: u64,
    ) -> (Vec<GossipMsg>, Option<HistoryAudit>) {
        let mut queue_ab = vec![make_fingerprint_msg(a.store(), Some(a_key), scope_ab)];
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
                let (step, audit) = b.apply_gossip(Some(b_key), Some(a_key), scope_ab, decoded, now).unwrap();
                if let Some(a_res @ (HistoryAudit::Advanced(_) | HistoryAudit::Tampered { .. })) = audit {
                    last_audit = Some(a_res);
                }
                queue_ba.extend(step.outgoing);
            }
            for m in std::mem::take(&mut queue_ba) {
                let wire = m.to_json();
                let decoded = GossipMsg::from_json(&wire).expect("valid gossip json");
                seen_msgs.push(decoded.clone());
                let (step, _) = a.apply_gossip(Some(a_key), Some(b_key), scope_ba, decoded, now).unwrap();
                queue_ab.extend(step.outgoing);
            }
        }
        assert!(queue_ab.is_empty() && queue_ba.is_empty());
        (seen_msgs, last_audit)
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
        let enrol_a = sign_phrase(&phrase, Object::Enrol { device: a_dev, until: None });
        let enrol_b = sign_phrase(&phrase, Object::Enrol { device: b_dev, until: None });

        let mut a = PersistentAccessStore::open(&dir_a.0).unwrap();
        a.set_root(root).unwrap();
        a.insert_signed(&genesis).unwrap();
        a.insert_signed(&enrol_a).unwrap();
        a.append_history(&a_dev, 100, b_dev, "shell", "allowed", |m| a_kp.sign(m).as_ref().to_vec())
            .unwrap();

        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        b.set_root(root).unwrap();
        b.insert_signed(&genesis).unwrap();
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

        // Non-owner-enrolled C (key-joined / paired): receives non-history objects, NEVER history,
        // NEVER receives history_head, and NEVER updates last_heard.
        let mut c = PersistentAccessStore::open(&dir_c.0).unwrap();
        c.set_root(root).unwrap();
        c.insert_signed(&genesis).unwrap();

        let (msgs, _) = exchange_until_settled(
            &mut a,
            &a_dev,
            &mut c,
            &c_dev,
            GossipPeerScope::Other,
            GossipPeerScope::Other,
            900,
        );
        assert_eq!(c.local_state().last_heard, 0);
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

        // 1. Peer reports truncated head (len=2 < held len=3).
        let head2 = Head { len: 2, hash: links[1].hash };
        let trunc = b.audit_and_record_peer_history(&a_dev, Some(head2), 210).unwrap();
        assert_eq!(trunc, HistoryAudit::Tampered { seq: 2, kind: "truncated" });
        assert_eq!(b.local_state().tamper_alerts[&device_id(&a_dev)].kind, "truncated");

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

        // Corrupt objects.log with trailing bytes -> must fail loudly.
        let log_path = dir.0.join(ACCESS_DIR).join(OBJECTS_LOG);
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(&[0x00, 0x05]).unwrap();
        drop(f);
        assert!(PersistentAccessStore::open(&dir.0).is_err());

        // Restore log, corrupt local.json -> must fail loudly.
        let mut bytes = fs::read(&log_path).unwrap();
        bytes.truncate(bytes.len() - 2);
        fs::write(&log_path, bytes).unwrap();
        assert!(PersistentAccessStore::open(&dir.0).is_ok());

        fs::write(dir.0.join(ACCESS_DIR).join(LOCAL_FILE), "{not valid json").unwrap();
        assert!(PersistentAccessStore::open(&dir.0).is_err());
    }

    #[test]
    fn time_floor_protects_rtc_less_devices() {
        let dir = TempDir::new("floor");
        let (kp, dev) = gen_ed25519();
        let (_, other) = gen_ed25519();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.append_history(&dev, 5000, other, "shell", "allowed", |m| kp.sign(m).as_ref().to_vec())
            .unwrap();
        assert_eq!(time_floor(ps.store()), 5000);
        assert_eq!(effective_now(100, ps.store()), 5000);
        assert_eq!(effective_now(6000, ps.store()), 6000);
    }
}
