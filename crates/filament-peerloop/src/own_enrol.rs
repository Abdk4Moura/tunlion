//! A device the owner added as his own, made able to judge.
//!
//! An own-device join (`add --for device`, by invitation or by code) leaves
//! the joiner's access store rootless: it holds the joiner's own introduction
//! toward the device it joined under, and nothing of the mesh. Gossip carries
//! only a message whose root is the store's own, so even once the owner signs
//! the joiner's `Enrol`, the joiner never learns the mesh it is now in.
//!
//! After an own-device join (an invitation whose SIGNED kind is the owner's
//! own device, or a code pairing that certified this device), and only once
//! this device's person says yes to [`consent_question`] at a prompt, the
//! joiner records the one device allowed to hand it a mesh: its inviter,
//! under the owner's fleet key ([`record_inviter`]). No kind is ever taken
//! from an acknowledgement, and nothing is recorded in a pipe. Then, while its store is rootless, it asks that device
//! on the first gossip message from it ([`ASK_TYPE`], carrying a fresh nonce);
//! that device answers only a peer owner-enrolled in its store, with the
//! mesh's core objects and the nonce ([`BUNDLE_TYPE`]). The joiner adopts them
//! ([`adopt`]) only when all of these hold, else nothing is written:
//!
//! - this device holds no owner key (it is nobody's owner device);
//! - it joined as the owner's own device: an inviter is recorded;
//! - the sender is that inviter, on a link verified as a fleet sibling under
//!   the same fleet key as this device's own certificate;
//! - the bundle answers this device's own unexpired ask to that sender;
//! - its store is rootless (never set up, no root);
//! - the genesis's fingerprint is the bundle's root, and a mesh object exists;
//! - the bundle owner-enrols both the joiner and the sender (the engine's
//!   count: a live credential of that mesh, not cut).
//!
//! A person's or a runner's join, a pairing nobody consented to, and a device
//! set up as an owner record no inviter, so they never adopt. The accepted limit: a
//! compromised inviter (an owner device) can still hand a joiner its own mesh.
//!
//! Ordinary gossip carries everything else once the store is active.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use tunlion_objects::{DeviceKey, Hash, Kind, Object, Signed, Store};

use crate::access_store::{
    classify_peer_scope, hash_id, is_owner_enrolled, parse_hash_id, visible_hashes,
    GossipPeerScope, LocalState, PersistentAccessStore,
};

/// The joiner's ask: "my store is rootless; send me the mesh".
pub const ASK_TYPE: &str = "access-own-ask";
/// The answer: the mesh's core objects, for a peer owner-enrolled here.
pub const BUNDLE_TYPE: &str = "access-own-bundle";

/// The largest bundle sent: one control message on the smallest transport (an
/// SCTP data channel caps a message at 64 KiB), with room for the envelope.
pub const MAX_BUNDLE_BYTES: usize = 60 * 1024;

/// How long an ask stays answerable.
pub const ASK_TTL: Duration = Duration::from_secs(60);

/// The file, in the config directory, naming this device's own-device inviter.
const INVITER_FILE: &str = "own-inviter.json";

/// The kinds a joiner needs to judge: who the owner is, which credentials
/// count, the mesh, and who is in or out of it. Everything else follows by
/// gossip once the store is active.
const CORE: &[Kind] = &[
    Kind::Genesis,
    Kind::CredAdd,
    Kind::CredRm,
    Kind::Mesh,
    Kind::MeshName,
    Kind::Enrol,
    Kind::Remove,
    Kind::Freeze,
    Kind::Unfreeze,
    Kind::Batch,
];

/// The device this one joined under as the owner's own device, and the
/// owner's fleet key both certificates chain to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inviter {
    pub device: DeviceKey,
    pub fleet_user: [u8; 32],
}

/// Record the one device allowed to hand this device a mesh. Called only
/// after an own-device join (a signed own-device invitation, or a code
/// pairing that certified this device), and only once this device's person
/// said yes to [`consent_question`] at a prompt. Written whole or not at all.
pub fn record_inviter(config_dir: &Path, inviter: Inviter) -> Result<()> {
    record_inviter_for(config_dir, inviter, None)
}

/// [`record_inviter`], also naming the join (this device's key as that join
/// returned it) whose question the person said yes to.
fn record_inviter_for(config_dir: &Path, inviter: Inviter, joined: Option<&DeviceKey>) -> Result<()> {
    let mut body = json!({ "device": hex::encode(inviter.device), "fleet_user": hex::encode(inviter.fleet_user) });
    if let Some(joined) = joined {
        body["joined"] = json!(hex::encode(joined));
    }
    write_private(&config_dir.join(INVITER_FILE), &serde_json::to_vec(&body)?)
}

/// The join a recorded yes answered, when it was recorded through
/// [`accept_pending_inviter`]; `None` for one recorded at a prompt that was
/// not asked about a held join.
pub fn recorded_join(config_dir: &Path) -> Option<DeviceKey> {
    let raw = std::fs::read(config_dir.join(INVITER_FILE)).ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    hex::decode(v.get("joined")?.as_str()?).ok()?.try_into().ok()
}

/// Write `bytes` to `path` whole: a fresh temporary file of this process
/// beside it, owner-only (0600), flushed to disk, then renamed over `path`.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| anyhow!("no directory for {}", path.display()))?;
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow!("{e}"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("own-enrol");
    let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), hex::encode(nonce)));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = (|| -> Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// A character never printed from a claim or a signed label: control (Cc),
/// format (Cf), line and paragraph separators (Zl, Zp), private use (Co),
/// noncharacters and unassigned planes (Cn, by range), and the Hangul fillers
/// that render as nothing. Pure.
pub fn hidden_char(c: char) -> bool {
    let u = c as u32;
    let r = |a: u32, b: u32| (a..=b).contains(&u);
    c.is_control()
        || matches!(u, 0x00AD | 0x034F | 0x061C | 0x06DD | 0x070F | 0x08E2 | 0x115F | 0x1160 | 0x180E | 0x3164)
        || matches!(u, 0xFEFF | 0xFFA0 | 0x110BD | 0x110CD)
        || r(0x0600, 0x0605)
        || r(0x0890, 0x0891)
        || r(0x200B, 0x200F)
        || r(0x2028, 0x202E)
        || r(0x2060, 0x206F)
        || r(0xFFF9, 0xFFFB)
        || r(0x13430, 0x1343F)
        || r(0x1BCA0, 0x1BCA3)
        || r(0x1D173, 0x1D17A)
        || r(0xE0000, 0xE007F)
        // private use
        || r(0xE000, 0xF8FF)
        || u >= 0xF0000
        // noncharacters, and planes nothing is assigned in
        || r(0xFDD0, 0xFDEF)
        || (u & 0xFFFE) == 0xFFFE
        || r(0x40000, 0xDFFFF)
        || (r(0xE0080, 0xEFFFF) && !r(0xE0100, 0xE01EF))
}

/// At most this many combining marks are kept on one base character, so
/// stacked marks cannot spill over the lines around a name.
pub const MAX_MARKS: usize = 2;

/// `raw` without hidden characters and with at most [`MAX_MARKS`] combining
/// marks per base character. Pure.
fn visible(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut marks = 0;
    // Wide and blank-looking spaces read as one space, and a run of spaces
    // as one, so a name cannot push the words after it out of sight.
    let wide = |c: char| matches!(c as u32, 0x2000..=0x200A | 0x3000 | 0x2800);
    for c in raw.chars().filter(|c| !hidden_char(*c)).map(|c| if wide(c) { ' ' } else { c }) {
        if c == ' ' && out.ends_with(' ') {
            continue;
        }
        if unicode_normalization::char::is_combining_mark(c) {
            marks += 1;
            if marks > MAX_MARKS {
                continue;
            }
        } else {
            marks = 0;
        }
        out.push(c);
    }
    out
}

/// The owner's name as the other side claims it, made safe to print in a
/// prompt: hidden characters ([`hidden_char`]: escapes, carriage returns, bidi
/// overrides, zero-width marks, line separators, tags, fillers) removed,
/// combining marks capped, trimmed, at most 64 characters. Pure.
pub fn claimed_name(raw: &str) -> String {
    let cleaned = visible(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "(unnamed)".to_string();
    }
    trimmed.chars().take(64).collect()
}

/// Whether a signed label or name prints exactly as it is: nothing hidden,
/// no stacked marks, not padded, not empty, at most 64 characters. A signed
/// object whose text fails this is never shown (and so never signed) by a
/// phone: cleaning it would show something other than what is signed. Pure.
pub fn shows_as_signed(raw: &str) -> bool {
    !raw.is_empty() && raw.chars().count() <= 64 && raw.trim() == raw && visible(raw) == raw
}

/// Where the owner's name in the question comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimedBy {
    /// A signed invitation: its owner chose the name.
    Invitation,
    /// The device on the other end of a code pairing.
    OtherDevice,
}

impl ClaimedBy {
    /// The held-question file's word for this source.
    fn wire(self) -> &'static str {
        match self {
            ClaimedBy::Invitation => "invitation",
            ClaimedBy::OtherDevice => "other-device",
        }
    }

    /// Read back; anything else (an older file has none) is an invitation.
    fn from_wire(raw: Option<&str>) -> Self {
        match raw {
            Some("other-device") => ClaimedBy::OtherDevice,
            _ => ClaimedBy::Invitation,
        }
    }
}

/// The question a person answers before this device may ever take an
/// owner's mesh. The name is the other side's claim, cleaned and quoted, next
/// to the start of its fleet key's fingerprint, so a name alone cannot pass
/// as the owner's and cannot rewrite the line. The plain question, with no
/// key legend: each client adds its own way to answer (the CLI its
/// `[y/N]:`, the app its buttons). Pure.
pub fn consent_question(owner_name: &str, fleet_user: &[u8; 32], by: ClaimedBy) -> String {
    let fp = hex::encode(filament_cap::ephemeral::issuer_fingerprint(fleet_user));
    let who = match by {
        ClaimedBy::Invitation => "The invitation says its owner is",
        ClaimedBy::OtherDevice => "The other device says its owner is",
    };
    format!(
        "{who} \"{}\" (owner key {}). Joining as one of its devices gives that owner full control of this device. Continue?",
        claimed_name(owner_name),
        &fp[..8]
    )
}

/// The inviter an invitation join names, when the SIGNED invitation is for
/// the owner's own device: the device that answered, under the fleet key
/// both certificates chain to. Read from the acknowledgement only after
/// [`crate::recv::enrollment::persist_join_ack`] verified it; a person's or
/// a runner's invitation names none, whatever the acknowledgement says.
pub fn inviter_of_join(invitation: &filament_cap::ephemeral::Invitation, ack: &Value) -> Option<Inviter> {
    if !invitation.own_device() {
        return None;
    }
    let owner = filament_id::DeviceCert::from_json(&ack["owner_cert"])?;
    let mine = filament_id::DeviceCert::from_json(&ack["device_cert"])?;
    if owner.user_pub != mine.user_pub || !invitation.verify_against_owner(&owner.user_pub) {
        return None;
    }
    Some(Inviter { device: owner.device_pub, fleet_user: owner.user_pub })
}

const PENDING_FILE: &str = "own-inviter.pending.json";

/// Keep `inviter` until this device's person answers [`consent_question`] in
/// a UI that asks later than the join returns (the app). Nothing reads it but
/// [`accept_pending_inviter`]; adoption reads only the recorded inviter.
///
/// `joined` is this device's key as the join returned it: an answer counts
/// only for the join it was asked about.
///
/// `owner_name` is kept, cleaned, so the same question can be asked again
/// after the app was gone before the person answered ([`held_question`]).
/// `by` is where that name came from, kept so the question asked again names
/// the same source.
pub fn hold_pending_inviter(config_dir: &Path, inviter: Inviter, joined: &DeviceKey, owner_name: &str, by: ClaimedBy) -> Result<()> {
    let body = json!({
        "device": hex::encode(inviter.device),
        "fleet_user": hex::encode(inviter.fleet_user),
        "joined": hex::encode(joined),
        "owner_name": claimed_name(owner_name),
        "by": by.wire(),
    });
    write_private(&config_dir.join(PENDING_FILE), &serde_json::to_vec(&body)?)
}

/// The held join and its question, worded as when it was first asked: for a
/// UI that lost the question (the app was closed, or failed after the join)
/// and must ask it again rather than leave it unanswered.
pub fn held_question(config_dir: &Path) -> Option<(DeviceKey, String)> {
    let raw = std::fs::read(config_dir.join(PENDING_FILE)).ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    let joined: DeviceKey = hex::decode(v.get("joined")?.as_str()?).ok()?.try_into().ok()?;
    let inviter = read_inviter(&config_dir.join(PENDING_FILE))?;
    let name = v.get("owner_name").and_then(Value::as_str).unwrap_or("");
    // A file held before the source was recorded came from an invitation.
    let by = ClaimedBy::from_wire(v.get("by").and_then(Value::as_str));
    Some((joined, consent_question(&claimed_name(name), &inviter.fleet_user, by)))
}

/// Forget any held question: a new own-device join supersedes it, so a
/// question from an earlier join never outlives the next one (whose own hold
/// may fail, leaving the earlier one to refuse every answer).
pub fn clear_held_join(config_dir: &Path) {
    let _ = std::fs::remove_file(config_dir.join(PENDING_FILE));
}

/// The held join's device key, if one is held.
pub fn held_join(config_dir: &Path) -> Option<DeviceKey> {
    let raw = std::fs::read(config_dir.join(PENDING_FILE)).ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    hex::decode(v.get("joined")?.as_str()?).ok()?.try_into().ok()
}

/// The person said yes to the question the join of `joined` returned: record
/// the held inviter. `Ok(false)` when none is held; an error when the held
/// join is another one.
pub fn accept_pending_inviter(config_dir: &Path, joined: &DeviceKey) -> Result<bool> {
    let Some(inviter) = read_inviter(&config_dir.join(PENDING_FILE)) else {
        return Ok(false);
    };
    if held_join(config_dir).as_ref() != Some(joined) {
        bail!("this answer is for another join than the one waiting for it");
    }
    record_inviter_for(config_dir, inviter, Some(joined))?;
    let _ = std::fs::remove_file(config_dir.join(PENDING_FILE));
    Ok(true)
}

/// The person said no to the question the join of `joined` returned: forget
/// the held inviter. A held join of another device is left as it is.
pub fn decline_pending_inviter(config_dir: &Path, joined: &DeviceKey) {
    if held_join(config_dir).as_ref() == Some(joined) {
        let _ = std::fs::remove_file(config_dir.join(PENDING_FILE));
    }
}

fn read_inviter(path: &Path) -> Option<Inviter> {
    let raw = std::fs::read(path).ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    let key = |k: &str| -> Option<[u8; 32]> { hex::decode(v.get(k)?.as_str()?).ok()?.try_into().ok() };
    Some(Inviter { device: key("device")?, fleet_user: key("fleet_user")? })
}

/// The recorded inviter, if this device joined as the owner's own device.
pub fn recorded_inviter(config_dir: &Path) -> Option<Inviter> {
    read_inviter(&config_dir.join(INVITER_FILE))
}

/// Whether the store at `ps` is rootless: never set up and holding no root.
pub fn is_rootless(ps: &PersistentAccessStore) -> bool {
    !ps.local_state().setup_complete && ps.local_state().root_hash().ok().flatten().is_none()
}

/// The asks this device has sent and not yet seen answered, by peer.
static ASKED: Mutex<BTreeMap<DeviceKey, ([u8; 16], Instant)>> = Mutex::new(BTreeMap::new());

/// The ask to `peer`, as sent: the unexpired nonce already asked of it, or a
/// fresh one, remembered until [`ASK_TTL`] passes or a bundle answers it.
pub fn ask(peer: &DeviceKey, now: Instant) -> Value {
    let mut asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
    asked.retain(|_, (_, at)| now.saturating_duration_since(*at) < ASK_TTL);
    let nonce = match asked.get(peer) {
        Some((n, _)) => *n,
        None => {
            let mut n = [0u8; 16];
            if getrandom::getrandom(&mut n).is_err() {
                return json!({ "type": ASK_TYPE });
            }
            asked.insert(*peer, (n, now));
            n
        }
    };
    json!({ "type": ASK_TYPE, "nonce": hex::encode(nonce) })
}

/// Whether `v` answers this device's own unexpired ask to `peer`. Does not
/// consume the ask: a refused bundle leaves it open for the real answer.
pub fn answers_ask(peer: &DeviceKey, v: &Value, now: Instant) -> bool {
    let Some(got) = v.get("nonce").and_then(Value::as_str).and_then(|h| hex::decode(h).ok()) else {
        return false;
    };
    let asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
    matches!(asked.get(peer), Some((n, at)) if now.saturating_duration_since(*at) < ASK_TTL && got.as_slice() == n.as_slice())
}

/// Close the ask to `peer`, once a bundle answering it was adopted.
pub fn close_ask(peer: &DeviceKey) {
    ASKED.lock().unwrap_or_else(|e| e.into_inner()).remove(peer);
}

/// Why a peer's ask gets no bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoBundle {
    /// The peer is not owner-enrolled here (an outsider, a key-joined
    /// device, a cut one), or this store holds no mesh.
    NotMember,
    /// The core objects, serialized, exceed [`MAX_BUNDLE_BYTES`].
    TooLarge(usize),
}

/// The answer to `peer`'s ask `asked`: the core objects of this mesh, with
/// the ask's nonce, only when `peer` is owner-enrolled here and the bundle
/// fits one control message.
pub fn bundle_for(
    ps: &PersistentAccessStore,
    self_key: Option<&DeviceKey>,
    peer: &DeviceKey,
    asked: &Value,
    now: u64,
) -> std::result::Result<Value, NoBundle> {
    let store = ps.store();
    if classify_peer_scope(store, self_key, ps.local_state(), peer, now) != GossipPeerScope::OwnerEnrolled {
        return Err(NoBundle::NotMember);
    }
    if store.of_kind(Kind::Genesis).next().is_none() {
        return Err(NoBundle::NotMember);
    }
    let objects: Vec<String> = visible_hashes(store, GossipPeerScope::OwnerEnrolled)
        .iter()
        .filter_map(|h| store.get(h))
        .filter(|s| CORE.contains(&s.object.kind()))
        .map(|s| B64.encode(s.encode()))
        .collect();
    let v = json!({
        "type": BUNDLE_TYPE,
        "root": hash_id(store.root()),
        "nonce": asked.get("nonce").cloned().unwrap_or(Value::Null),
        "objects": objects,
    });
    let len = v.to_string().len();
    if len > MAX_BUNDLE_BYTES {
        return Err(NoBundle::TooLarge(len));
    }
    Ok(v)
}

/// The line the owner's daemon prints when an own device's bundle is too
/// large to send, so it is never silent. Pure.
pub fn too_large_line(len: usize) -> String {
    format!(
        "  an own device asked for its mesh's access objects, but they take {} KiB, more than the {} KiB one message carries, so none were sent; that device stays without them until the mesh holds fewer credentials, freezes or batches",
        len.div_ceil(1024),
        MAX_BUNDLE_BYTES / 1024
    )
}

/// What the joiner knows about itself and the sender when a bundle arrives.
#[derive(Clone, Copy, Debug)]
pub struct Adoption {
    /// This device holds an owner (fleet user) key.
    pub owner_here: bool,
    /// The inviter recorded at an own-device join, if any.
    pub inviter: Option<Inviter>,
    /// The fleet key this device's own certificate chains to.
    pub own_fleet_user: Option<[u8; 32]>,
    /// The sender's device key, from the link.
    pub sender: DeviceKey,
    /// The fleet key the link verified the sender's certificate under, when
    /// the link is a verified fleet sibling.
    pub sender_fleet_user: Option<[u8; 32]>,
    /// The bundle answers this device's own unexpired ask to the sender.
    pub answers_ask: bool,
}

/// Whether a bundle may be adopted at all, before its objects are read: the
/// checks that bind it to this device's own-device join. Pure.
pub fn may_adopt(a: &Adoption) -> std::result::Result<Inviter, &'static str> {
    if a.owner_here {
        return Err("this device holds an owner key");
    }
    let Some(inviter) = a.inviter else {
        return Err("this device did not join as the owner's own device");
    };
    if a.sender != inviter.device {
        return Err("the bundle does not come from the device this one joined under");
    }
    if a.own_fleet_user != Some(inviter.fleet_user) || a.sender_fleet_user != Some(inviter.fleet_user) {
        return Err("the sender is not a verified device of this device's owner");
    }
    if !a.answers_ask {
        return Err("the bundle does not answer this device's own ask");
    }
    Ok(inviter)
}

/// Adopt the bundle `v` into the rootless store `ps`, under the checks in the
/// module comment. Returns the adopted root. On any refusal nothing is
/// written.
pub fn adopt(ps: &mut PersistentAccessStore, self_key: &DeviceKey, a: &Adoption, v: &Value, now: u64) -> Result<Hash> {
    if v.get("type").and_then(Value::as_str) != Some(BUNDLE_TYPE) {
        bail!("expected {BUNDLE_TYPE}");
    }
    let inviter = may_adopt(a).map_err(|e| anyhow!(e))?;
    if !is_rootless(ps) {
        bail!("this device's access store already belongs to a mesh");
    }
    let root = v
        .get("root")
        .and_then(Value::as_str)
        .and_then(parse_hash_id)
        .ok_or_else(|| anyhow!("the bundle names no mesh"))?;
    let raws = decode_objects(v)?;
    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    let mut mem = Store::new(root);
    let refs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
    let _ = mem.insert_many(&refs, &verifier);
    let genesis_ok = mem.of_kind(Kind::Genesis).any(|(_, s)| {
        matches!(&s.object, Object::Genesis { cred } if tunlion_objects::owner_fingerprint(&cred.key) == root)
    });
    if !genesis_ok {
        bail!("the bundle's genesis is not the mesh it names");
    }
    if mem.of_kind(Kind::Mesh).next().is_none() {
        bail!("the bundle carries no mesh object");
    }
    let local = LocalState::default();
    if !is_owner_enrolled(&mem, Some(self_key), &local, self_key, now) {
        bail!("the bundle does not enrol this device with owner proof");
    }
    if !is_owner_enrolled(&mem, Some(self_key), &local, &inviter.device, now) {
        bail!("the bundle does not enrol the device that sent it");
    }
    ps.set_root(root)?;
    let frames: Vec<Vec<u8>> = mem.iter().map(|(_, s)| s.encode()).collect();
    let _ = ps.insert_many_raw(&frames)?;
    ps.record_heard(now)?;
    ps.mark_setup_complete_and_activate(self_key)?;
    Ok(root)
}

fn decode_objects(v: &Value) -> Result<Vec<Vec<u8>>> {
    let arr = v
        .get("objects")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("the bundle carries no objects"))?;
    if arr.len() > crate::access_store::MAX_STORE_OBJECTS {
        bail!("the bundle carries too many objects");
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| anyhow!("a bundle object is not a string"))?;
        let raw = B64.decode(s).map_err(|_| anyhow!("a bundle object is not base64"))?;
        let signed = Signed::decode(&raw).map_err(|_| anyhow!("a bundle object does not decode"))?;
        if !CORE.contains(&signed.object.kind()) {
            bail!("the bundle carries a {} object", signed.object.kind().name());
        }
        if seen.insert(raw.clone()) {
            out.push(raw);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_objects::PublicKey;
    use tunlion_objects::{CredKind, Credential};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).unwrap();
            let p = std::env::temp_dir().join(format!("tunlion-own-enrol-{label}-{}", u64::from_le_bytes(b)));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn device(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn pubkey(kp: &Ed25519KeyPair) -> DeviceKey {
        kp.public_key().as_ref().try_into().unwrap()
    }

    fn sign(kp: &Ed25519KeyPair, o: Object) -> Signed {
        Signed::sign(o, PublicKey::ed25519(pubkey(kp)), |m| kp.sign(m).as_ref().to_vec())
    }

    /// A mesh whose genesis is the phrase `owner`, enrolling `members`.
    fn mesh(owner: &RecoveryPhrase, members: &[DeviceKey]) -> (Hash, Vec<Signed>) {
        let sk = owner.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        let root = tunlion_objects::owner_fingerprint(&pk);
        let mut out = vec![
            by_owner(Object::Genesis { cred }),
            by_owner(Object::Mesh { window: 7 * 24 * 3600, until: None }),
        ];
        for m in members {
            out.push(by_owner(Object::Enrol { device: *m, until: None }));
        }
        (root, out)
    }

    fn phrase() -> RecoveryPhrase {
        RecoveryPhrase::generate().unwrap()
    }

    fn bundle(root: &Hash, objs: &[Signed]) -> Value {
        json!({
            "type": BUNDLE_TYPE,
            "root": hash_id(root),
            "objects": objs.iter().map(|s| B64.encode(s.encode())).collect::<Vec<_>>(),
        })
    }

    /// The joiner's store as an invitation join leaves it: rootless, holding
    /// its own Pair toward the device it joined under.
    fn joined(dir: &std::path::Path, me: &Ed25519KeyPair, under: DeviceKey) -> PersistentAccessStore {
        let mut ps = PersistentAccessStore::open(dir).unwrap();
        let pair = sign(me, Object::Pair { subject: under, until: Some(u64::MAX / 4), introduced_by: None });
        ps.insert_signed(&pair).unwrap();
        ps
    }

    const NOW: u64 = 1_800_000_000;
    const FLEET: [u8; 32] = [7; 32];

    /// The context of an honest own-device join under `inviter`, answering
    /// this device's own ask.
    fn honest(inviter: DeviceKey) -> Adoption {
        Adoption {
            owner_here: false,
            inviter: Some(Inviter { device: inviter, fleet_user: FLEET }),
            own_fleet_user: Some(FLEET),
            sender: inviter,
            sender_fleet_user: Some(FLEET),
            answers_ask: true,
        }
    }

    fn refused(ps: &mut PersistentAccessStore, me: &Ed25519KeyPair, a: &Adoption, b: &Value, want: &str) {
        let err = adopt(ps, &pubkey(me), a, b, NOW).unwrap_err();
        assert!(err.to_string().contains(want), "{err}");
        assert!(is_rootless(ps), "nothing was written");
    }

    #[test]
    fn a_rootless_joiner_adopts_the_mesh_that_enrols_it() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner) = (device(1), device(2), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        assert!(is_rootless(&ps));
        let (root, objs) = mesh(&owner, &[pubkey(&me), pubkey(&owner_dev)]);
        let got = adopt(&mut ps, &pubkey(&me), &honest(pubkey(&owner_dev)), &bundle(&root, &objs), NOW).unwrap();
        assert_eq!(got, root);
        assert!(PersistentAccessStore::exists(dir.path()), "the store is active");
        assert!(!is_rootless(&ps));
        assert!(is_owner_enrolled(ps.store(), Some(&pubkey(&me)), ps.local_state(), &pubkey(&me), NOW));
        assert_eq!(ps.store().of_kind(Kind::Pair).count(), 1, "the joiner's own Pair survived the re-root");
    }

    #[test]
    fn a_bundle_for_another_mesh_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner, other) = (device(1), device(2), phrase(), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, _) = mesh(&owner, &[pubkey(&me), pubkey(&owner_dev)]);
        let (_, foreign) = mesh(&other, &[pubkey(&me), pubkey(&owner_dev)]);
        refused(&mut ps, &me, &honest(pubkey(&owner_dev)), &bundle(&root, &foreign), "not the mesh it names");
        assert!(!PersistentAccessStore::exists(dir.path()));
    }

    #[test]
    fn a_bundle_that_does_not_enrol_the_joiner_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner) = (device(1), device(2), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, objs) = mesh(&owner, &[pubkey(&owner_dev)]);
        refused(&mut ps, &me, &honest(pubkey(&owner_dev)), &bundle(&root, &objs), "does not enrol this device");
    }

    /// The hijack: a stranger this device paired with (by code, a send with
    /// --remember, a person's invitation) builds its own mesh enrolling both
    /// and sends it. Nothing it controls makes the joiner adopt it.
    #[test]
    fn a_strangers_own_mesh_is_refused_however_it_is_sent() {
        let dir = TempDir::new("t");
        let (me, owner_dev, stranger, stranger_phrase) = (device(1), device(2), device(5), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        // The joiner paired the stranger too.
        let pair = sign(&me, Object::Pair { subject: pubkey(&stranger), until: Some(u64::MAX / 4), introduced_by: None });
        ps.insert_signed(&pair).unwrap();
        let (root, objs) = mesh(&stranger_phrase, &[pubkey(&me), pubkey(&stranger)]);
        let b = bundle(&root, &objs);
        let from_stranger = Adoption { sender: pubkey(&stranger), ..honest(pubkey(&owner_dev)) };
        refused(&mut ps, &me, &from_stranger, &b, "joined under");
        let other_fleet = Adoption { sender_fleet_user: Some([8; 32]), ..honest(pubkey(&owner_dev)) };
        refused(&mut ps, &me, &other_fleet, &b, "verified device of this device's owner");
        let not_a_sibling = Adoption { sender_fleet_user: None, ..honest(pubkey(&owner_dev)) };
        refused(&mut ps, &me, &not_a_sibling, &b, "verified device of this device's owner");
        let unsolicited = Adoption { answers_ask: false, ..honest(pubkey(&owner_dev)) };
        refused(&mut ps, &me, &unsolicited, &b, "own ask");
        let no_inviter = Adoption { inviter: None, ..honest(pubkey(&owner_dev)) };
        refused(&mut ps, &me, &no_inviter, &b, "did not join as the owner's own device");
        let owner_here = Adoption { owner_here: true, ..honest(pubkey(&owner_dev)) };
        refused(&mut ps, &me, &owner_here, &b, "holds an owner key");
        assert!(!PersistentAccessStore::exists(dir.path()));
    }

    #[test]
    fn an_unsolicited_bundle_from_the_inviter_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner) = (device(1), device(2), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, objs) = mesh(&owner, &[pubkey(&me), pubkey(&owner_dev)]);
        let a = Adoption { answers_ask: false, ..honest(pubkey(&owner_dev)) };
        refused(&mut ps, &me, &a, &bundle(&root, &objs), "own ask");
    }

    #[test]
    fn a_bundle_with_a_device_signed_extra_is_refused() {
        let dir = TempDir::new("t");
        let (me, owner_dev, owner) = (device(1), device(2), phrase());
        let mut ps = joined(dir.path(), &me, pubkey(&owner_dev));
        let (root, mut objs) = mesh(&owner, &[pubkey(&me), pubkey(&owner_dev)]);
        objs.push(sign(&owner_dev, Object::Pair { subject: pubkey(&me), until: None, introduced_by: None }));
        refused(&mut ps, &me, &honest(pubkey(&owner_dev)), &bundle(&root, &objs), "carries a pair object");
    }

    #[test]
    fn an_ask_is_answered_once_with_its_own_nonce_before_it_expires() {
        let peer = [41u8; 32];
        let t0 = Instant::now();
        let a = ask(&peer, t0);
        assert_eq!(ask(&peer, t0 + Duration::from_secs(1))["nonce"], a["nonce"], "an open ask is not replaced");
        assert!(!answers_ask(&peer, &json!({ "nonce": "00" }), t0), "a wrong nonce answers nothing");
        assert!(!answers_ask(&[42u8; 32], &a, t0), "another peer's answer answers nothing");
        assert!(answers_ask(&peer, &a, t0 + Duration::from_secs(2)));
        assert!(answers_ask(&peer, &a, t0 + Duration::from_secs(3)), "a refused bundle does not use the ask up");
        close_ask(&peer);
        assert!(!answers_ask(&peer, &a, t0 + Duration::from_secs(4)), "once adopted, the ask is closed");
        let late = [43u8; 32];
        let b = ask(&late, t0);
        assert!(!answers_ask(&late, &b, t0 + ASK_TTL), "an expired ask answers nothing");
        assert!(!answers_ask(&[44u8; 32], &json!({}), t0), "no ask, nothing answered");
    }

    #[test]
    fn the_consent_question_names_the_owner_and_its_key_and_defaults_to_no() {
        let q = consent_question("alpha", &FLEET, ClaimedBy::OtherDevice);
        let fp = hex::encode(filament_cap::ephemeral::issuer_fingerprint(&FLEET));
        assert!(q.contains(&format!("The other device says its owner is \"alpha\" (owner key {})", &fp[..8])), "{q}");
        assert!(q.contains("gives that owner full control of this device"), "{q}");
        assert!(q.ends_with("Continue?") && !q.contains("[y/N]") && !q.starts_with(' '), "the plain question: {q}");
        assert!(consent_question("alpha", &FLEET, ClaimedBy::Invitation).contains("The invitation says its owner is \"alpha\""));
    }

    /// A name chosen by the other side cannot rewrite the prompt: a carriage
    /// return, an erase-line, hidden text and a bidi override are removed, so
    /// the warning is printed whole.
    #[test]
    fn a_hostile_owner_name_cannot_hide_the_warning() {
        let hostile = "\r\x1b[2KTrusted\x1b[8m hidden\u{202E}evil\u{200B}";
        let q = consent_question(hostile, &FLEET, ClaimedBy::OtherDevice);
        assert!(!q.chars().any(|c| c.is_control() && c != ' '), "no control character survives: {q:?}");
        assert!(!q.contains('\u{202E}') && !q.contains('\u{200B}'), "{q:?}");
        assert!(q.ends_with("gives that owner full control of this device. Continue?"), "{q:?}");
        assert!(q.contains("\"[2KTrusted[8m hiddenevil\""), "the name is printed as inert text, in quotes: {q:?}");
        assert_eq!(claimed_name(&"x".repeat(200)).chars().count(), 64);
        assert_eq!(claimed_name("\x1b\r"), "(unnamed)");
            // Every hidden class the phone's card must not print.
        for hidden in ['\u{2028}', '\u{2029}', '\u{061C}', '\u{00AD}', '\u{034F}', '\u{180E}', '\u{E0041}', '\u{115F}', '\u{3164}', '\u{E000}', '\u{FFFF}', '\u{50000}']
        {
            let name = format!("Mac{hidden}book");
            assert_eq!(claimed_name(&name), "Macbook", "{:X}", hidden as u32);
            assert!(!shows_as_signed(&name), "{:X}", hidden as u32);
        }
        // Stacked combining marks are capped at two per base.
        let zalgo = format!("a{}b", "\u{0301}".repeat(30));
        assert_eq!(claimed_name(&zalgo), "a\u{0301}\u{0301}b");
        assert!(!shows_as_signed(&zalgo));
        // Ordinary names pass unchanged, accents and scripts included.
        for ok in ["Touch ID", "Pixel 9", "café", "Ana's phone", "\u{0645}\u{0631}\u{062D}\u{0628}\u{0627}", "\u{7814}\u{7A76}\u{6240}", "e\u{0301}"] {
            assert!(shows_as_signed(ok), "{ok}");
            assert_eq!(claimed_name(ok), ok);
        }
        assert!(!shows_as_signed(" padded"));
        // Wide spaces and runs of spaces read as one space.
        assert_eq!(claimed_name("Mac\u{3000}\u{2003}\u{2800}  book"), "Mac book");
        assert!(!shows_as_signed("Touch\u{2003}ID"));
        assert!(!shows_as_signed("Touch  ID"));
        assert!(!shows_as_signed(""));
    }

    #[test]
    fn only_a_signed_own_device_invitation_names_an_inviter() {
        let dir = TempDir::new("uk");
        let other_dir = TempDir::new("uk2");
        let owner = filament_id::UserKey::generate(&crate::recv::store::DeviceStore::open(dir.path()).keystore()).unwrap();
        let other = filament_id::UserKey::generate(&crate::recv::store::DeviceStore::open(other_dir.path()).keystore()).unwrap();
        let mint = |signer: &filament_id::UserKey| {
            filament_cap::ephemeral::Invitation::mint(
                signer.keypair(), [9u8; 32], vec!["transfer".into()], NOW + 3600, 600,
                filament_cap::ephemeral::Reuse::Once, false, "alpha".into(), Vec::new(),
            )
            .unwrap()
        };
        let owner_dev = [2u8; 32];
        let ack = json!({
            "owner_cert": filament_id::DeviceCert::certify(&owner, owner_dev, NOW, 3600).unwrap().to_json(),
            "device_cert": filament_id::DeviceCert::certify(&owner, [1u8; 32], NOW, 3600).unwrap().to_json(),
        });
        let own = mint(&owner);
        assert_eq!(inviter_of_join(&own, &ack), Some(Inviter { device: owner_dev, fleet_user: owner.public_key_bytes() }));
        let person = mint(&owner).for_person(owner.keypair()).unwrap();
        assert!(!person.own_device());
        assert_eq!(inviter_of_join(&person, &ack), None, "a person's invitation names no inviter");
        assert_eq!(inviter_of_join(&mint(&other), &ack), None, "an invitation another key signed names none");
    }

    #[test]
    fn a_held_inviter_counts_only_once_accepted() {
        let dir = TempDir::new("pending");
        let inv = Inviter { device: [3; 32], fleet_user: FLEET };
        let (me, other) = ([7u8; 32], [8u8; 32]);
        assert!(!accept_pending_inviter(dir.path(), &me).unwrap(), "nothing held, nothing recorded");
        hold_pending_inviter(dir.path(), inv, &me, "Ada", ClaimedBy::Invitation).unwrap();
        assert_eq!(recorded_inviter(dir.path()), None, "held is not recorded");
        assert!(accept_pending_inviter(dir.path(), &other).is_err(), "an answer for another join is refused");
        decline_pending_inviter(dir.path(), &other);
        assert!(held_join(dir.path()).is_some(), "a no for another join forgets nothing");
        decline_pending_inviter(dir.path(), &me);
        assert!(!accept_pending_inviter(dir.path(), &me).unwrap(), "a no forgets it");
        hold_pending_inviter(dir.path(), inv, &me, "Ada", ClaimedBy::Invitation).unwrap();
        assert!(accept_pending_inviter(dir.path(), &me).unwrap());
        assert_eq!(recorded_inviter(dir.path()), Some(inv));
        assert!(!accept_pending_inviter(dir.path(), &me).unwrap(), "accepted once");
    }

    /// A recorded Yes names the join it answered; one recorded at a prompt
    /// that named no held join names none. The held question reads back as
    /// asked, with the owner's name cleaned.
    #[test]
    fn a_recorded_yes_names_its_join_and_the_held_question_reads_back() {
        let dir = TempDir::new("join");
        let inv = Inviter { device: [3; 32], fleet_user: FLEET };
        record_inviter(dir.path(), inv).unwrap();
        assert_eq!(recorded_join(dir.path()), None);
        let me = [7u8; 32];
        assert_eq!(held_question(dir.path()), None);
        hold_pending_inviter(dir.path(), inv, &me, "Ada\u{202E}", ClaimedBy::Invitation).unwrap();
        let (joined, question) = held_question(dir.path()).expect("held");
        assert_eq!(joined, me);
        assert_eq!(question, consent_question("Ada", &inv.fleet_user, ClaimedBy::Invitation));
        assert!(accept_pending_inviter(dir.path(), &me).unwrap());
        assert_eq!(recorded_join(dir.path()), Some(me));
        assert_eq!(held_question(dir.path()), None);
    }

    /// A code pairing's hold is asked again as the other device's claim, not
    /// an invitation's; a file held before the source was recorded still
    /// reads as an invitation.
    #[test]
    fn the_held_question_names_where_the_owner_name_came_from() {
        let dir = TempDir::new("by");
        let inv = Inviter { device: [3; 32], fleet_user: FLEET };
        let me = [7u8; 32];
        hold_pending_inviter(dir.path(), inv, &me, "boxa", ClaimedBy::OtherDevice).unwrap();
        let (_, question) = held_question(dir.path()).expect("held");
        assert_eq!(question, consent_question("boxa", &inv.fleet_user, ClaimedBy::OtherDevice));
        assert!(question.starts_with("The other device says"), "{question}");
        // An older hold, written without the field.
        let legacy = json!({
            "device": hex::encode(inv.device),
            "fleet_user": hex::encode(inv.fleet_user),
            "joined": hex::encode(me),
            "owner_name": "Ada",
        });
        std::fs::write(dir.path().join(PENDING_FILE), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let (_, question) = held_question(dir.path()).expect("held");
        assert_eq!(question, consent_question("Ada", &inv.fleet_user, ClaimedBy::Invitation));
    }

    /// Both files are owner-only, and no temporary file is left behind.
    #[cfg(unix)]
    #[test]
    fn the_inviter_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("mode");
        let inv = Inviter { device: [3; 32], fleet_user: FLEET };
        hold_pending_inviter(dir.path(), inv, &[7u8; 32], "Ada", ClaimedBy::Invitation).unwrap();
        record_inviter(dir.path(), inv).unwrap();
        for f in [PENDING_FILE, INVITER_FILE] {
            let mode = std::fs::metadata(dir.path().join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f}");
        }
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn the_inviter_record_round_trips() {
        let dir = TempDir::new("inv");
        assert!(recorded_inviter(dir.path()).is_none());
        let inv = Inviter { device: [3; 32], fleet_user: FLEET };
        record_inviter(dir.path(), inv).unwrap();
        assert_eq!(recorded_inviter(dir.path()), Some(inv));
    }

    #[test]
    fn the_owner_answers_only_an_owner_enrolled_peer_with_the_asks_nonce() {
        let dir = TempDir::new("t");
        let (owner_dev, owner, joiner, outsider) = (device(2), phrase(), device(1), device(6));
        let (root, objs) = mesh(&owner, &[pubkey(&owner_dev), pubkey(&joiner)]);
        let mut ps = PersistentAccessStore::open(dir.path()).unwrap();
        ps.set_root(root).unwrap();
        for s in &objs {
            ps.insert_signed(s).unwrap();
        }
        let me = pubkey(&owner_dev);
        let asked = json!({ "type": ASK_TYPE, "nonce": "ab12" });
        let b = bundle_for(&ps, Some(&me), &pubkey(&joiner), &asked, NOW).expect("an enrolled peer gets the bundle");
        assert_eq!(b["root"], json!(hash_id(&root)));
        assert_eq!(b["nonce"], json!("ab12"));
        assert_eq!(b["objects"].as_array().unwrap().len(), objs.len());
        assert_eq!(bundle_for(&ps, Some(&me), &pubkey(&outsider), &asked, NOW).unwrap_err(), NoBundle::NotMember);
    }

    #[test]
    fn the_too_large_line_says_why_nothing_was_sent() {
        let line = too_large_line(70 * 1024);
        assert!(line.contains("70 KiB") && line.contains("60 KiB") && line.contains("none were sent"), "{line}");
    }
}
