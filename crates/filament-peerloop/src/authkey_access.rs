//! Auth keys (`tlk_` tokens, mesh-held `AuthKey` records, joiner-signed
//! redemptions, use counts settled by recorder time, and ephemeral departures).
//! Design: `docs/design/access.md` section 9 and `CONTRACT.md` A10.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{compiler_fence, Ordering};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tunlion_access::Engine;
use tunlion_objects::{
    authkey_seed, redeem_bytes, DeviceKey, Hash, KeyId, Kind, Object, PublicKey, Signed, Store,
    Time, MAX_OBJECT,
};

use crate::access_store::{
    bridge_store, cred_id, device_id, effective_now, hash_id, is_owner_enrolled, key_id_str,
    parse_device_id, parse_hash_id, LocalState, PersistentAccessStore,
};

pub const TLK_PREFIX: &str = "tlk_";
pub const AUTHKEY_CHANNEL_DOMAIN: &[u8] = b"tunlion/authkey-channel/v2\0";
pub const MESH_CHANNEL_DOMAIN: &[u8] = b"tunlion/mesh-channel/v2\0";
const DEPART_DOMAIN: &[u8] = b"tunlion/authkey-depart/v1\0";
/// The key ID is derived from the mesh fingerprint and the secret, so a joiner
/// can check, before it signs anything, that an admitter speaks for the mesh
/// the key was made in. Copying a record into another mesh cannot pass this
/// without the secret.
const KEY_ID_DOMAIN: &[u8] = b"tunlion/authkey-id/v1\0";
/// What a joiner's device key signs alongside the redemption: possession of
/// the device key being admitted, bound to the admitter's challenge.
const DEVICE_PROOF_DOMAIN: &[u8] = b"tunlion/authkey-device/v1\0";
/// What a joiner's hello is signed over with the token-derived key, so a
/// member spends a challenge slot only on a token holder.
const HELLO_DOMAIN: &[u8] = b"tunlion/authkey-hello/v1\0";

pub const AUTHKEY_HELLO_TYPE: &str = "authkey-redeem-hello";
pub const AUTHKEY_CHALLENGE_TYPE: &str = "authkey-redeem-challenge";
pub const AUTHKEY_PROOF_TYPE: &str = "authkey-redeem-proof";
pub const AUTHKEY_ACK_TYPE: &str = "authkey-redeem-ack";
/// One part of an ack too large for a single control message. A distinct type
/// keeps an older joiner from applying one part as if it were the whole store:
/// it ignores an unknown type and waits out its window.
pub const AUTHKEY_PART_TYPE: &str = "authkey-redeem-part";
pub const AUTHKEY_DENY_TYPE: &str = "authkey-redeem-deny";
pub const AUTHKEY_DEPART_TYPE: &str = "authkey-depart";

/// Ephemeral key-joined devices lapse after 30 minutes unheard by any
/// owner-enrolled member (design section 9).
pub const EPHEMERAL_UNHEARD_SECS: u64 = 30 * 60;

const CHALLENGE_TTL_SECS: u64 = 60;
/// How long members keep answering on a key's channel after it expired, so a
/// joiner hears why instead of timing out. A key that is used up is answered
/// until it expires; a revoked key is not answered at all (revoking is how a
/// leaked token is retired, and its holder learns nothing more).
const EXPIRED_GRACE_SECS: u64 = 86_400;
/// Outstanding challenges one member holds per key, and in all. Each costs a
/// store pass; anyone holding a token could otherwise open links without limit.
pub const MAX_CHALLENGES_PER_KEY: usize = 8;
pub const MAX_CHALLENGES: usize = 64;
/// What a member answers when its slots for a key are taken; a joiner treats
/// it as temporary.
pub const BUSY_REASON: &str = "busy, try again shortly";

/// Whether `store` holds this token's own `AuthKey` record: the token was
/// minted in this mesh, and the record has its key ID and the public key its
/// secret derives. Then the store is the mesh the key belongs to. Pure.
pub fn store_holds_key(store: &Store, token: &AuthKeyToken) -> bool {
    if !token.made_in(store.root()) {
        return false;
    }
    let Ok(public) = token.public_key() else { return false };
    store.items_of_kind(Kind::AuthKey).chain(store.items_of_kind(Kind::OwnedKey)).any(|(_, o)| {
        matches!(o, Object::AuthKey { key_id, public: p, .. } | Object::OwnedKey { key_id, public: p, .. }
            if *key_id == token.key_id && p[..] == public[..])
    })
}

/// Whether `device` is a member now of the mesh in `store`, and the store is
/// this token's mesh: `up` with the key has nothing left to do. A device that
/// holds the store but whose membership ended (removed, cut, or its key
/// lapsed) is not. The key's own record need not be here: a mesh's other
/// primary may have minted it and this store not seen it yet; the token says
/// which mesh it was made in, and that is what is compared.
pub fn already_member_of_key_mesh(
    store: &Store,
    device: &DeviceKey,
    local_state: &LocalState,
    token: &AuthKeyToken,
    now: u64,
) -> bool {
    token.made_in(store.root())
        && crate::access_store::member_keys(store, Some(device), local_state, now).contains(device)
}

const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// ---- Base58 & tlk_ token ---------------------------------------------------

pub fn b58_encode(input: &[u8]) -> String {
    let zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 138 / 100 + 1);
    for &byte in input {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(B58_ALPHABET[d as usize] as char);
    }
    out
}

pub fn b58_decode(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() {
        bail!("empty base58 string");
    }
    let zeros = s.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    for ch in s.bytes() {
        let val = B58_ALPHABET
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| anyhow!("invalid base58 character"))? as u32;
        let mut carry = val;
        for b in &mut bytes {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.into_iter().rev());
    Ok(out)
}

/// A parsed `tlk_` auth key token carrying the 8-byte key ID and 16-byte secret.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthKeyToken {
    pub key_id: KeyId,
    pub secret: [u8; 16],
}

impl fmt::Debug for AuthKeyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthKeyToken")
            .field("key_id", &key_id_str(&self.key_id))
            .field("secret", &"[redacted]")
            .finish()
    }
}

impl Drop for AuthKeyToken {
    fn drop(&mut self) {
        for b in &mut self.secret {
            // SAFETY: `b` is a valid, aligned mutable reference inside `self.secret`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl AuthKeyToken {
    /// A fresh token for the mesh `root`: a random 16-byte secret, and a key ID
    /// derived from the root and the secret (see [`key_id_for`]).
    pub fn generate(root: &Hash) -> Result<Self> {
        let mut secret = [0u8; 16];
        getrandom::getrandom(&mut secret).map_err(|e| anyhow!("random source failed: {e}"))?;
        let key_id = key_id_for(root, &secret);
        Ok(AuthKeyToken { key_id, secret })
    }

    /// Whether this token was made in the mesh `root`.
    pub fn made_in(&self, root: &Hash) -> bool {
        key_id_for(root, &self.secret) == self.key_id
    }

    pub fn from_parts(key_id: KeyId, secret: [u8; 16]) -> Self {
        AuthKeyToken { key_id, secret }
    }

    pub fn encode(&self) -> String {
        let mut raw = [0u8; 24];
        raw[..8].copy_from_slice(&self.key_id);
        raw[8..].copy_from_slice(&self.secret);
        let s = format!("{TLK_PREFIX}{}", b58_encode(&raw));
        for b in &mut raw {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        s
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let body = trimmed
            .strip_prefix(TLK_PREFIX)
            .ok_or_else(|| anyhow!("join key must start with {TLK_PREFIX}"))?;
        let bytes = b58_decode(body).context("decode join key token")?;
        if bytes.len() != 24 {
            bail!("join key payload must be 24 bytes, got {}", bytes.len());
        }
        let mut key_id = [0u8; 8];
        let mut secret = [0u8; 16];
        key_id.copy_from_slice(&bytes[..8]);
        secret.copy_from_slice(&bytes[8..]);
        Ok(AuthKeyToken { key_id, secret })
    }

    pub fn keypair(&self) -> Result<Ed25519KeyPair> {
        let seed = authkey_seed(&self.key_id, &self.secret);
        Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| anyhow!("failed to derive Ed25519 key from join key secret"))
    }

    pub fn public_key(&self) -> Result<[u8; 32]> {
        let kp = self.keypair()?;
        let pk: [u8; 32] = kp
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| anyhow!("unexpected Ed25519 public key length"))?;
        Ok(pk)
    }

    pub fn sign_redemption(&self, device: &DeviceKey, nonce: u64, at: Time) -> Result<[u8; 64]> {
        let kp = self.keypair()?;
        let msg = redeem_bytes(&self.key_id, device, nonce, at);
        let sig: [u8; 64] = kp
            .sign(&msg)
            .as_ref()
            .try_into()
            .map_err(|_| anyhow!("unexpected Ed25519 signature length"))?;
        Ok(sig)
    }
}

/// The 8-byte key ID of a token with `secret` made in the mesh `root`.
pub fn key_id_for(root: &Hash, secret: &[u8; 16]) -> KeyId {
    let mut h = Sha256::new();
    h.update(KEY_ID_DOMAIN);
    h.update(root);
    h.update(secret);
    let d = h.finalize();
    let mut k = [0u8; 8];
    k.copy_from_slice(&d[..8]);
    k
}

/// What the joiner's device key signs to prove it holds the key it asks to
/// admit, bound to the admitter's challenge and the mesh.
pub fn device_proof_bytes(root: &Hash, key_id: &KeyId, device: &DeviceKey, nonce: u64, at: Time) -> Vec<u8> {
    let mut out = DEVICE_PROOF_DOMAIN.to_vec();
    out.extend_from_slice(root);
    out.extend(redeem_bytes(key_id, device, nonce, at));
    out
}

/// Signaling rendezvous channel for an auth key: from its key ID AND the public
/// key derived from its secret. A token holder derives the public key; a
/// member reads it from the record. Someone who only saw the key ID cannot
/// compute the channel, so cannot find the members that answer on it.
pub fn authkey_channel(key_id: &KeyId, public: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(AUTHKEY_CHANNEL_DOMAIN);
    h.update(key_id);
    h.update(public);
    hex::encode(h.finalize())
}

/// Domain of the fleet rendezvous secret a mesh derives ([`fleet_rv_of`]).
pub const FLEET_RV_DOMAIN: &[u8] = b"tunlion/fleet-rv/v1\0";

/// The fleet rendezvous secret of the mesh `store` holds: one value every
/// member computes from the genesis it holds, so every member's daemon meets
/// the others on the same fleet channel and dials them direct (QUIC keyed by
/// it). It was a random file minted at the owner's first enrolment and handed
/// over at some joins only: a device that joined the fresh mesh without it
/// (dovm since 2026-12-25) never joined the fleet channel, met its siblings
/// only on the mesh channel, where a link is WebRTC, and held no direct-QUIC
/// link to any of them. Domain-separated from [`mesh_channel`], which the
/// signaling server sees. Pure.
pub fn fleet_rv_of(store: &Store) -> Option<String> {
    let (_, genesis) = store.of_kind(Kind::Genesis).next()?;
    let mut h = Sha256::new();
    h.update(FLEET_RV_DOMAIN);
    h.update(store.root());
    h.update(&genesis.sig);
    Some(hex::encode(h.finalize()))
}

/// Signaling presence channel shared by the members of an access mesh: from
/// the mesh fingerprint AND the genesis signature, which only devices holding
/// the mesh's objects have (outsiders are never sent the genesis). Knowing the
/// fingerprint alone does not find the members. `None` before a genesis.
pub fn mesh_channel(store: &Store) -> Option<String> {
    let (_, genesis) = store.of_kind(Kind::Genesis).next()?;
    let mut h = Sha256::new();
    h.update(MESH_CHANNEL_DOMAIN);
    h.update(store.root());
    h.update(&genesis.sig);
    Some(hex::encode(h.finalize()))
}

pub fn parse_key_id(s: &str) -> Option<KeyId> {
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
}

// ---- Engine view -------------------------------------------------------------

/// Run `f` against the access engine for `store` at the effective time.
fn with_engine<R>(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
    f: impl FnOnce(&Engine<'_>, u64) -> R,
) -> R {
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
    let engine = b.engine(now);
    f(&engine, now)
}

// ---- Auth key listing & active channels ------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthKeySummary {
    pub key_id: String,
    /// The public key derived from the key's secret.
    pub public: [u8; 32],
    pub groups: Vec<String>,
    pub uses: Option<u64>,
    /// Devices the key admitted (use count settled by recorder time).
    pub used: usize,
    /// Admitted devices that are still members through this key.
    pub devices: Vec<String>,
    pub expires: u64,
    pub ephemeral: bool,
    /// The key's class knob: the devices it admits are the owner's own
    /// (`true`) or temporary members.
    pub own: bool,
    /// The name the owner signed for the device an own key admits, if any.
    pub owned: Option<String>,
    pub revoked: bool,
    /// When a live credential revoked it, if one did.
    pub revoked_at: Option<u64>,
    /// When its last use was taken (the recorder time of the redemption that
    /// reached its use count), for a key with a count that is used up.
    pub used_up_at: Option<u64>,
    pub expired: bool,
    /// The record's signer is a live credential (not cut, not removed).
    pub signer_live: bool,
    pub created_by: String,
    pub created_on: Option<String>,
}

impl AuthKeySummary {
    /// Whether a new device may still redeem this key.
    pub fn open_for_joins(&self) -> bool {
        self.signer_live
            && !self.revoked
            && !self.expired
            && self.uses.is_none_or(|limit| (self.used as u64) < limit)
    }

    /// Whether members still listen on this key's channel at `now`: while it
    /// is not revoked, and for `EXPIRED_GRACE_SECS` after it expired or was
    /// used up (to answer why), not longer.
    pub fn answered_at(&self, now: u64) -> bool {
        self.signer_live
            && self.revoked_at.is_none_or(|r| now < r)
            && now < self.expires.saturating_add(EXPIRED_GRACE_SECS)
            && self.used_up_at.is_none_or(|u| now < u.saturating_add(EXPIRED_GRACE_SECS))
    }

    /// Why a new device may not redeem this key, if it may not.
    pub fn refusal(&self) -> Option<&'static str> {
        if !self.signer_live {
            Some("unknown join key")
        } else if self.revoked {
            Some("this key was revoked")
        } else if self.expired {
            Some("this key has expired")
        } else if self.uses.is_some_and(|limit| (self.used as u64) >= limit) {
            Some("this key was used up")
        } else {
            None
        }
    }
}

fn summarize_keys(store: &Store, engine: &Engine<'_>, now: u64) -> Vec<AuthKeySummary> {
    let mut out = Vec::new();
    let group_names = crate::access_store::group_display_names(store, engine);
    for (s, o) in store.items_of_kind(Kind::AuthKey) {
        let Object::AuthKey { key_id, groups, uses, expires, ephemeral, public, own, name } = o else {
            continue;
        };
        let kid = key_id_str(key_id);
        let creator_id = cred_id(&s.signer);
        let signer_live = engine.cred_ok(&tunlion_access::Signer::Credential(creator_id.clone()));
        let admitted = engine.key_admitted(&kid).unwrap_or_default();
        // Still in the mesh by this key: its own devices while they are the
        // owner's, its temporary members while their admission lasts.
        let mut devices: Vec<String> = admitted
            .iter()
            .filter(|(d, _)| {
                engine.device_ok(d)
                    && if *own { engine.owner_enrolled(d) } else { engine.key_until(d).is_some_and(|until| until > now as i64) }
            })
            .map(|(d, _)| d.clone())
            .collect();
        devices.sort();
        let revoked_at = engine.key_revoked_at(&kid);
        let used_up_at = uses.and_then(|limit| {
            let mut times: Vec<i64> = admitted.iter().map(|(_, t)| *t).collect();
            times.sort_unstable();
            (limit > 0).then(|| times.get(limit as usize - 1).map(|t| (*t).max(0) as u64)).flatten()
        });
        out.push(AuthKeySummary {
            key_id: kid,
            public: *public,
            groups: groups.iter().map(|g| crate::access_store::group_display(&group_names, g)).collect(),
            uses: *uses,
            used: admitted.len(),
            devices,
            expires: *expires,
            ephemeral: *ephemeral,
            own: *own,
            owned: name.clone().filter(|_| *own),
            revoked: revoked_at <= now as i64,
            revoked_at: (revoked_at != tunlion_access::FOREVER).then(|| revoked_at.max(0) as u64),
            used_up_at,
            expired: *expires <= now,
            signer_live,
            created_by: creator_id.clone(),
            created_on: engine.holder_of(&creator_id),
        });
    }
    // Legacy owned keys (made before the one key had its `own` knob): read
    // as the own key they are, one use, no group, the signed name.
    for (s, o) in store.items_of_kind(Kind::OwnedKey) {
        let Object::OwnedKey { key_id, public, name, expires } = o else { continue };
        let kid = key_id_str(key_id);
        let creator_id = cred_id(&s.signer);
        let signer_live = engine.cred_ok(&tunlion_access::Signer::Credential(creator_id.clone()));
        let admitted = engine.owned_key_device(&kid).cloned();
        let revoked_at = engine.key_revoked_at(&kid);
        out.push(AuthKeySummary {
            key_id: kid,
            public: *public,
            groups: Vec::new(),
            uses: Some(1),
            used: usize::from(admitted.is_some()),
            devices: admitted.filter(|d| engine.owner_enrolled(d)).into_iter().collect(),
            expires: *expires,
            ephemeral: false,
            own: true,
            owned: Some(name.clone()),
            revoked: revoked_at <= now as i64,
            revoked_at: (revoked_at != tunlion_access::FOREVER).then(|| revoked_at.max(0) as u64),
            used_up_at: None,
            expired: *expires <= now,
            signer_live,
            created_by: creator_id.clone(),
            created_on: engine.holder_of(&creator_id),
        });
    }
    out
}

/// Every `AuthKey` record in `store`: its admitted devices and use count,
/// revocation and expiry, and the device its creating credential is held on.
/// All membership rules come from the engine.
pub fn list_auth_keys(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> Vec<AuthKeySummary> {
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
    let engine = b.engine(now);
    summarize_keys(store, &engine, now)
}

/// Channels this device listens on to admit auth-key joiners, or to tell them
/// why not (see [`AuthKeySummary::answered_at`]). Empty unless this device is
/// enrolled with owner proof and not cut (only such a device may record a
/// redemption).
pub fn active_authkey_channels(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> Vec<String> {
    let Some(dk) = local_device else {
        return Vec::new();
    };
    let now = effective_now(clock_now, store, Some(dk), local_state);
    // Only a directly enrolled device records a redemption (WITNESS).
    if !with_engine(store, Some(dk), local_state, clock_now, |e, now| e.direct_enrolled_until(&device_id(dk)) > now as i64) {
        return Vec::new();
    }
    list_auth_keys(store, Some(dk), local_state, clock_now)
        .into_iter()
        .filter(|k| k.answered_at(now))
        .filter_map(|k| parse_key_id(&k.key_id).map(|kid| authkey_channel(&kid, &k.public)))
        .collect()
}

// ---- Wire messages ----------------------------------------------------------

pub fn depart_signing_bytes(device: &DeviceKey, at: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(DEPART_DOMAIN.len() + 32 + 8);
    out.extend_from_slice(DEPART_DOMAIN);
    out.extend_from_slice(device);
    out.extend_from_slice(&at.to_be_bytes());
    out
}

pub fn build_depart_msg(
    device: &DeviceKey,
    at: u64,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Value {
    let sig = sign(&depart_signing_bytes(device, at));
    json!({
        "type": AUTHKEY_DEPART_TYPE,
        "device": device_id(device),
        "at": at,
        "sig": B64.encode(sig),
    })
}

/// The device a signed departure is from, when its signature verifies.
pub fn verify_depart_msg(v: &Value) -> Option<(DeviceKey, u64)> {
    if v.get("type")?.as_str()? != AUTHKEY_DEPART_TYPE {
        return None;
    }
    let dk = parse_device_id(v.get("device")?.as_str()?)?;
    let at = v.get("at")?.as_u64()?;
    let sig = B64.decode(v.get("sig")?.as_str()?).ok()?;
    let msg = depart_signing_bytes(&dk, at);
    UnparsedPublicKey::new(&ED25519, &dk).verify(&msg, &sig).ok()?;
    Some((dk, at))
}

/// What a hello's signature covers: the key ID and the device asking.
pub fn hello_signing_bytes(key_id: &KeyId, device: &DeviceKey) -> Vec<u8> {
    let mut out = HELLO_DOMAIN.to_vec();
    out.extend_from_slice(key_id);
    out.extend_from_slice(device);
    out
}

/// A hello signed with the token-derived key.
pub fn make_hello_msg(token: &AuthKeyToken, device: &DeviceKey) -> Result<Value> {
    let kp = token.keypair()?;
    let sig = kp.sign(&hello_signing_bytes(&token.key_id, device));
    Ok(json!({
        "type": AUTHKEY_HELLO_TYPE,
        "key_id": key_id_str(&token.key_id),
        "device": device_id(device),
        "sig": B64.encode(sig.as_ref()),
    }))
}

pub fn make_proof_msg(key_id: &KeyId, nonce: u64, at: u64, proof: &[u8; 64], device_sig: &[u8]) -> Value {
    json!({
        "type": AUTHKEY_PROOF_TYPE,
        "key_id": key_id_str(key_id),
        "nonce": nonce,
        "at": at,
        "proof": B64.encode(proof),
        "device_sig": B64.encode(device_sig),
    })
}

fn make_deny_msg(reason: &str) -> Value {
    json!({
        "type": AUTHKEY_DENY_TYPE,
        "reason": reason,
    })
}

// ---- Admitter ------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct PendingChallenge {
    pub key_id: KeyId,
    pub device: DeviceKey,
    pub nonce: u64,
    pub at: u64,
}

/// Outstanding challenges, one per link, each valid for `CHALLENGE_TTL_SECS`.
#[derive(Default)]
pub struct AdmitterState {
    pending: BTreeMap<String, PendingChallenge>,
}

/// Why this device refuses a hello for `key_id` now, if it does. Only the key's
/// standing: nothing about the device asking, which has proved nothing yet.
/// Devices an owned key admitted that no owner `Enrol` names yet, each with the
/// name its key carries. Until one is signed the device is an owner device
/// everywhere but is no witness of a redemption (WITNESS); an owner device
/// signs it on its own, because the owner already authorised exactly this
/// when it signed the key: this device, this name, no expiry. A cut device, or
/// one the owner has ever enrolled (even to an end), is not due.
pub fn owned_enrols_due(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> Vec<(DeviceKey, Option<String>)> {
    with_engine(store, local_device, local_state, clock_now, |e, _| {
        e.owned_key_admits()
            .iter()
            .filter(|(d, _)| e.device_ok(d) && e.direct_enrolled_until(d) == 0)
            .filter_map(|(d, (name, _))| Some((parse_device_id(d)?, name.clone())))
            .collect()
    })
}

/// Sign and store the `Enrol` of each device [`owned_enrols_due`] names, as the
/// signer given (an owner credential live on this device). Returns the
/// devices enrolled. No prompt: the owned key's own signature is the consent.
pub fn enrol_owned_devices(
    ps: &mut PersistentAccessStore,
    local_device: Option<&DeviceKey>,
    signer: PublicKey,
    sign: impl Fn(&[u8]) -> Vec<u8>,
    clock_now: u64,
) -> Vec<DeviceKey> {
    let due = owned_enrols_due(ps.store(), local_device, ps.local_state(), clock_now);
    // The name the one name rule gave the device (the key's name, suffixed
    // when another device holds it), never the key's raw name: the Enrol
    // outranks the key, so it must not undo the rule.
    let given = crate::access_store::owner_given_names(ps.store(), local_device, ps.local_state(), clock_now);
    let mut done = Vec::new();
    for (device, key_name) in due {
        // A key with no name: the name the device goes by here, if any.
        let name = given.get(&device).cloned().or(key_name);
        let enrol = Object::Enrol { device, until: None, name };
        if ps.insert_signed(&Signed::sign(enrol, signer.clone(), &sign)).is_ok() {
            done.push(device);
        }
    }
    done
}

/// [`enrol_owned_devices`] signed by this device's owner-device key, when it
/// holds one: the one call made wherever a redemption can reach an owner
/// device (it records one, gossip brings one, the access tick), so a device
/// an owned key admitted is enrolled the moment an owner device holds its
/// redemption, not on the next tick. Nothing due, or no owner-device key
/// here: nothing is signed and the key is not read.
pub fn enrol_owned_devices_here(
    config_dir: &Path,
    ps: &mut PersistentAccessStore,
    local_device: Option<&DeviceKey>,
    clock_now: u64,
) -> Vec<DeviceKey> {
    if owned_enrols_due(ps.store(), local_device, ps.local_state(), clock_now).is_empty() {
        return Vec::new();
    }
    let Ok(kp) = crate::owner_authority::load_owner_device_signer_in(config_dir, ps) else {
        return Vec::new();
    };
    let Ok(public) = <[u8; 32]>::try_from(kp.public_key().as_ref()) else {
        return Vec::new();
    };
    enrol_owned_devices(ps, local_device, PublicKey::ed25519(public), |m| kp.sign(m).as_ref().to_vec(), clock_now)
}

/// The line said for each device [`enrol_owned_devices_here`] enrolled.
pub fn owned_enrol_line(device: &DeviceKey) -> String {
    format!("enrolled {}, which joined with an owned key", &device_id(device)[..16])
}

/// What a redemption of `device` made it, now: its groups (any, or none), and
/// whether it is one of the owner's own devices (the key's `own` knob) or a
/// temporary member; or nothing. The class is the key's knob, read through
/// the engine's own admissions, never the key's groups.
fn admitted_by_key(store: &Store, e: &Engine<'_>, device: &str, now: u64) -> Option<(BTreeSet<String>, bool)> {
    let names = crate::access_store::group_display_names(store, e);
    let groups = || e.groups(device).iter().map(|g| crate::access_store::group_display_hex(&names, g)).collect();
    if e.owned_key_admits().contains_key(device) && e.owner_enrolled_until(device) > now as i64 {
        return Some((groups(), true));
    }
    e.key_until(device).filter(|until| *until > now as i64 && e.device_ok(device)).map(|_| (groups(), false))
}

fn key_refusal(
    store: &Store,
    self_key: &DeviceKey,
    local_state: &LocalState,
    key_id: &KeyId,
    clock_now: u64,
) -> Option<&'static str> {
    with_engine(store, Some(self_key), local_state, clock_now, |engine, now| {
        // A witness is directly enrolled (WITNESS): a key-admitted device
        // records nothing until an owner Enrol names it.
        if engine.direct_enrolled_until(&device_id(self_key)) <= now as i64 {
            return Some("this device cannot admit join keys");
        }
        let kid = key_id_str(key_id);
        let summary = summarize_keys(store, engine, now)
            .into_iter()
            .filter(|k| k.key_id == kid)
            .find(|k| k.signer_live);
        match summary {
            None => Some("unknown join key"),
            Some(k) => k.refusal(),
        }
    })
}

/// Why this device refuses to admit `device`, once it proved the token and its
/// device key: the key's standing, then the device's own.
fn admission_refusal(
    store: &Store,
    self_key: &DeviceKey,
    local_state: &LocalState,
    key_id: &KeyId,
    device: &DeviceKey,
    clock_now: u64,
) -> Option<&'static str> {
    if let Some(r) = key_refusal(store, self_key, local_state, key_id, clock_now) {
        return Some(r);
    }
    with_engine(store, Some(self_key), local_state, clock_now, |engine, _| {
        if !engine.device_ok(&device_id(device)) {
            Some("this device was removed from the mesh")
        } else if engine.owner_enrolled(&device_id(device)) {
            Some("this device is already enrolled")
        } else {
            None
        }
    })
}

impl AdmitterState {
    pub fn prune(&mut self, now: u64) {
        self.pending.retain(|_, ch| now.saturating_sub(ch.at) <= CHALLENGE_TTL_SECS);
    }

    /// A joiner on link `pid` asks to redeem: answer with a fresh challenge,
    /// or a refusal.
    pub fn handle_hello(
        &mut self,
        ps: &PersistentAccessStore,
        self_key: &DeviceKey,
        pid: &str,
        v: &Value,
        now: u64,
    ) -> Value {
        self.prune(now);
        let Some(key_id) = v.get("key_id").and_then(Value::as_str).and_then(parse_key_id) else {
            return make_deny_msg("malformed join key request");
        };
        let Some(device) = v.get("device").and_then(Value::as_str).and_then(parse_device_id) else {
            return make_deny_msg("malformed join key request");
        };
        // Only a token holder gets a challenge (and so a slot), or learns
        // anything about the key's standing: the hello must verify against
        // the public key of the record for this key before anything else.
        let sig = v.get("sig").and_then(Value::as_str).and_then(|s| B64.decode(s).ok());
        let signed = sig.is_some_and(|sig| {
            let msg = hello_signing_bytes(&key_id, &device);
            ps.store().items_of_kind(Kind::AuthKey).chain(ps.store().items_of_kind(Kind::OwnedKey)).any(|(_, o)| match o {
                Object::AuthKey { key_id: k, public, .. } | Object::OwnedKey { key_id: k, public, .. } if *k == key_id => {
                    UnparsedPublicKey::new(&ED25519, public).verify(&msg, &sig).is_ok()
                }
                _ => false,
            })
        });
        if !signed {
            return make_deny_msg("this hello is not signed by the key");
        }
        if let Some(reason) = key_refusal(ps.store(), self_key, ps.local_state(), &key_id, now) {
            return make_deny_msg(reason);
        }
        let per_key = self.pending.values().filter(|c| c.key_id == key_id).count();
        if !self.pending.contains_key(pid)
            && (per_key >= MAX_CHALLENGES_PER_KEY || self.pending.len() >= MAX_CHALLENGES)
        {
            return make_deny_msg(BUSY_REASON);
        }
        let mut nb = [0u8; 8];
        if getrandom::getrandom(&mut nb).is_err() {
            return make_deny_msg("random source unavailable");
        }
        let nonce = u64::from_le_bytes(nb);
        self.pending
            .insert(pid.to_string(), PendingChallenge { key_id, device, nonce, at: now });
        json!({
            "type": AUTHKEY_CHALLENGE_TYPE,
            "key_id": key_id_str(&key_id),
            "nonce": nonce,
            "at": now,
            "root": hash_id(ps.store().root()),
            "admitter": device_id(self_key),
        })
    }

    /// The joiner's signed redemption: verify both signatures and the key's
    /// standing again, record the `Redeem` signed by this device, and answer
    /// with the mesh objects (never history).
    pub fn handle_proof(
        &mut self,
        ps: &mut PersistentAccessStore,
        self_key: &DeviceKey,
        pid: &str,
        v: &Value,
        sign_device: impl FnOnce(&[u8]) -> Vec<u8>,
        now: u64,
    ) -> Value {
        self.prune(now);
        let Some(ch) = self.pending.remove(pid) else {
            return make_deny_msg("no pending join key challenge");
        };
        let key_id = v.get("key_id").and_then(Value::as_str).and_then(parse_key_id);
        let nonce = v.get("nonce").and_then(Value::as_u64);
        let at = v.get("at").and_then(Value::as_u64);
        if key_id != Some(ch.key_id) || nonce != Some(ch.nonce) || at != Some(ch.at) {
            return make_deny_msg("redemption challenge mismatch");
        }
        let b64 = |k: &str| v.get(k).and_then(Value::as_str).and_then(|s| B64.decode(s).ok());
        let Some(Ok(proof)) = b64("proof").map(<[u8; 64]>::try_from) else {
            return make_deny_msg("malformed redemption proof");
        };
        let Some(device_sig) = b64("device_sig") else {
            return make_deny_msg("malformed redemption proof");
        };
        let root = *ps.store().root();
        let held = device_proof_bytes(&root, &ch.key_id, &ch.device, ch.nonce, ch.at);
        if UnparsedPublicKey::new(&ED25519, &ch.device).verify(&held, &device_sig).is_err() {
            return make_deny_msg("invalid device proof");
        }
        if let Some(reason) =
            admission_refusal(ps.store(), self_key, ps.local_state(), &ch.key_id, &ch.device, now)
        {
            return make_deny_msg(reason);
        }
        let redeem = Signed::sign(
            Object::Redeem { key_id: ch.key_id, device: ch.device, nonce: ch.nonce, at: ch.at, proof },
            PublicKey::ed25519(*self_key),
            sign_device,
        );
        if ps.insert_signed(&redeem).is_err() {
            return make_deny_msg("invalid redemption proof");
        }
        // Admitted only if the engine now says so (the record is the one
        // whose public key verified the proof, and the use count holds).
        let joined = with_engine(ps.store(), Some(self_key), ps.local_state(), now, |e, now| {
            admitted_by_key(ps.store(), e, &device_id(&ch.device), now)
        });
        let Some((groups, owned)) = joined else {
            return make_deny_msg("this key was used up");
        };
        let ephemeral = list_auth_keys(ps.store(), Some(self_key), ps.local_state(), now)
            .iter()
            .any(|k| k.ephemeral && k.devices.contains(&device_id(&ch.device)));
        // What a key-joined device may hold: no history, and no other key's record.
        // An owned device is one of the owner's devices: it holds what any
        // of them holds.
        let objects: Vec<String> = crate::access_store::visible_hashes(
            ps.store(),
            if owned {
                crate::access_store::GossipPeerScope::OwnerEnrolled
            } else {
                crate::access_store::GossipPeerScope::KeyJoined(ch.device)
            },
        )
        .iter()
        .filter_map(|h| ps.store().get(h))
        .map(|s| B64.encode(s.encode()))
        .collect();
        json!({
            "type": AUTHKEY_ACK_TYPE,
            "root": hash_id(&root),
            "groups": groups.into_iter().collect::<Vec<_>>(),
            "ephemeral": ephemeral,
            "objects": objects,
        })
    }
}

// ---- Joiner --------------------------------------------------------------------

/// The joiner's checks on a challenge before it signs anything: the right key,
/// and an admitter that speaks for the mesh the key was made in. Returns the
/// mesh root, nonce and time to sign over.
pub fn check_challenge(token: &AuthKeyToken, v: &Value) -> Result<(Hash, u64, u64)> {
    let kid = v.get("key_id").and_then(Value::as_str).and_then(parse_key_id);
    if kid != Some(token.key_id) {
        bail!("challenge names another key");
    }
    let root = v
        .get("root")
        .and_then(Value::as_str)
        .and_then(parse_hash_id)
        .ok_or_else(|| anyhow!("challenge carries no mesh"))?;
    if !token.made_in(&root) {
        bail!("the admitting device is not in the mesh this key was made in");
    }
    let nonce = v.get("nonce").and_then(Value::as_u64).ok_or_else(|| anyhow!("challenge has no nonce"))?;
    let at = v.get("at").and_then(Value::as_u64).ok_or_else(|| anyhow!("challenge has no time"))?;
    Ok((root, nonce, at))
}

/// Joiner side: verify the objects in an `authkey-redeem-ack` for the mesh
/// `expected_root` in memory, and write and activate the store only when this
/// device is admitted by an auth key there. Nothing is written on refusal.
pub fn apply_redeem_ack(
    config_dir: &Path,
    self_key: &DeviceKey,
    expected_root: &Hash,
    v: &Value,
    now: u64,
) -> Result<(Vec<String>, bool)> {
    if v.get("type").and_then(Value::as_str) != Some(AUTHKEY_ACK_TYPE) {
        bail!("expected {AUTHKEY_ACK_TYPE}");
    }
    let root = v
        .get("root")
        .and_then(Value::as_str)
        .and_then(parse_hash_id)
        .ok_or_else(|| anyhow!("missing mesh root in ack"))?;
    if root != *expected_root {
        bail!("ack is for another mesh than the challenge");
    }
    if PersistentAccessStore::has_files(config_dir) {
        bail!("an access store already exists here; run `tunlion reset` first");
    }
    let obj_arr = v
        .get("objects")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing objects in ack"))?;
    if obj_arr.len() > crate::access_store::MAX_STORE_OBJECTS {
        bail!("ack carries too many objects");
    }
    let mut raws = Vec::with_capacity(obj_arr.len());
    for item in obj_arr {
        let s = item.as_str().ok_or_else(|| anyhow!("non-string object in ack"))?;
        let raw = B64.decode(s).context("decode object base64")?;
        if raw.len() > MAX_OBJECT {
            bail!("object in ack exceeds MAX_OBJECT");
        }
        // Key-joined devices never hold history (design section 9).
        if Signed::decode(&raw).is_ok_and(|s| s.object.kind() == Kind::History) {
            continue;
        }
        raws.push(raw);
    }

    let verifier = tunlion_owner_proof::OwnerVerifier::tunlion();
    let mut mem = Store::new(root);
    let refs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
    // Twice: an object may arrive before the one that lets it verify.
    let _ = mem.insert_many(&refs, &verifier);
    let _ = mem.insert_many(&refs, &verifier);
    let joined = with_engine(&mem, Some(self_key), &LocalState::default(), now, |e, now| {
        admitted_by_key(&mem, e, &device_id(self_key), now).map(|(g, _)| g)
    });
    let Some(groups) = joined else {
        bail!("the admitting device did not establish a membership for this device");
    };
    let ephemeral = list_auth_keys(&mem, Some(self_key), &LocalState::default(), now)
        .iter()
        .any(|k| k.ephemeral && k.devices.contains(&device_id(self_key)));

    let mut ps = PersistentAccessStore::open(config_dir)?;
    ps.set_root_cas(root)?;
    let frames: Vec<Vec<u8>> = mem.iter().map(|(_, s)| s.encode()).collect();
    let _ = ps.insert_many_raw(&frames)?;
    ps.mark_setup_complete_and_activate(self_key)?;
    Ok((groups.into_iter().collect(), ephemeral))
}

/// Room for the part envelope (type, root, part, of, bytes and JSON
/// punctuation) on top of the base64 payload.
const ACK_PART_ENVELOPE: usize = 512;
/// A reassembled ack may not exceed the mesh join bundle cap: the store it
/// bootstraps cannot be larger than a join bundle. This bounds both the
/// buffer a joiner will accept and the ack an admitter will split.
pub const MAX_ACK_BYTES: usize = crate::access_store::MAX_MESH_JOIN_BUNDLE_BYTES;
/// Upper bound on the part count: the byte cap divided by the smallest part
/// worth sending (1 KiB), so a false `of` cannot keep the buffer growing.
pub const MAX_ACK_PARTS: u64 = (MAX_ACK_BYTES / 1024) as u64;

/// Split a redeem ack so every control message fits `transport_max` bytes.
/// The parts are base64 slices of the ack's serialized JSON, in `part` order;
/// `of` says how many there are. An ack that fits is returned unchanged, so a
/// small store still travels as one normal ack. A non-ack message (a deny) is
/// returned unchanged.
pub fn split_redeem_ack(reply: &Value, transport_max: usize) -> Vec<Value> {
    if reply.get("type").and_then(Value::as_str) != Some(AUTHKEY_ACK_TYPE) {
        return vec![reply.clone()];
    }
    let Ok(full) = serde_json::to_vec(reply) else {
        return vec![reply.clone()];
    };
    if full.len() > MAX_ACK_BYTES {
        return vec![json!({
            "type": AUTHKEY_DENY_TYPE,
            "reason": "the mesh's visible store is larger than a new device can be handed; ask an owner to reduce it, or join with an owner-enrolled device",
        })];
    }
    let budget = transport_max.saturating_sub(ACK_PART_ENVELOPE);
    if budget == 0 || full.len() <= budget {
        return vec![reply.clone()];
    }
    // Base64 inflates by 4/3: slice the raw JSON so the encoded part fits.
    let slice = budget / 4 * 3;
    if slice == 0 {
        return vec![reply.clone()];
    }
    let of = ((full.len() + slice - 1) / slice) as u64;
    if of > MAX_ACK_PARTS {
        return vec![json!({
            "type": AUTHKEY_DENY_TYPE,
            "reason": "this link is too small to hand a new device the mesh's visible store; join over a direct link",
        })];
    }
    full.chunks(slice)
        .enumerate()
        .map(|(i, chunk)| {
            json!({
                "type": AUTHKEY_PART_TYPE,
                "root": reply.get("root").cloned().unwrap_or(Value::Null),
                "part": i as u64,
                "of": of,
                "bytes": B64.encode(chunk),
            })
        })
        .collect()
}

/// Buffer one ack part, refusing a set that is out of range, inconsistent,
/// duplicated or over the byte cap. Returns false when the caller must drop the
/// whole buffer: a part that disagrees with the set cannot be trusted, and a
/// duplicate is never sent by an honest peer.
pub fn accept_redeem_ack_part(parts: &mut BTreeMap<u64, Value>, v: &Value) -> bool {
    let Some(of) = v.get("of").and_then(Value::as_u64) else {
        return false;
    };
    let Some(part) = v.get("part").and_then(Value::as_u64) else {
        return false;
    };
    let Some(encoded) = v.get("bytes").and_then(Value::as_str) else {
        return false;
    };
    if of == 0 || of > MAX_ACK_PARTS || part >= of {
        return false;
    }
    if parts.contains_key(&part) {
        return false;
    }
    if parts
        .values()
        .any(|p| {
            p.get("of").and_then(Value::as_u64) != Some(of) || p.get("root") != v.get("root")
        })
    {
        return false;
    }
    let Ok(decoded) = B64.decode(encoded) else {
        return false;
    };
    let total: usize = parts
        .values()
        .filter_map(|p| p.get("bytes").and_then(Value::as_str))
        .filter_map(|s| B64.decode(s).ok())
        .map(|b| b.len())
        .sum();
    if total.saturating_add(decoded.len()) > MAX_ACK_BYTES {
        return false;
    }
    parts.insert(part, v.clone());
    true
}

/// Assemble the parts of one redeem ack, in `part` order. `None` until every
/// part is present and the set is consistent. The result is the original ack
/// JSON, byte for byte.
pub fn assemble_redeem_ack(parts: &BTreeMap<u64, Value>) -> Option<Value> {
    let first = parts.values().next()?;
    let of = first.get("of")?.as_u64()?;
    let root = first.get("root");
    if of == 0 || of > MAX_ACK_PARTS || parts.len() as u64 != of {
        return None;
    }
    if parts.values().any(|p| {
        p.get("of").and_then(Value::as_u64) != Some(of) || p.get("root") != root
    }) {
        return None;
    }
    let mut raw = Vec::new();
    for i in 0..of {
        let encoded = parts.get(&i)?.get("bytes")?.as_str()?;
        raw.extend_from_slice(&B64.decode(encoded).ok()?);
        if raw.len() > MAX_ACK_BYTES {
            return None;
        }
    }
    serde_json::from_slice(&raw).ok()
}

/// Whether `device` is a member through an ephemeral auth key right now.
fn ephemeral_member(engine: &Engine<'_>, store: &Store, device: &DeviceKey, now: u64) -> bool {
    let did = device_id(device);
    if engine.owner_enrolled(&did) || !engine.device_ok(&did) {
        return false;
    }
    if !engine.key_until(&did).is_some_and(|until| until > now as i64) {
        return false;
    }
    store.items_of_kind(Kind::AuthKey).any(|(_, o)| match o {
        Object::AuthKey { key_id, ephemeral: true, .. } => engine
            .key_admitted(&key_id_str(key_id))
            .is_some_and(|a| a.iter().any(|(d, _)| *d == did)),
        _ => false,
    })
}

/// Whether a departure `member` signed for `device`'s current admission
/// still stands, so signing another would only repeat it. It stands while it
/// is dated after the member last heard the device (`heard`, on this
/// device's effective clock). Once the device is heard again it no longer
/// counts, and a later `tunlion down` or a real departure is recorded anew.
/// The admission is the device's latest by an ephemeral key (per device key
/// and admission, never the earliest over keys).
fn departure_recorded(engine: &Engine<'_>, store: &Store, member: &DeviceKey, device: &DeviceKey, heard: u64) -> bool {
    let did = device_id(device);
    let admitted = store
        .items_of_kind(Kind::AuthKey)
        .filter_map(|(_, o)| match o {
            Object::AuthKey { key_id, ephemeral: true, .. } => engine
                .key_admitted(&key_id_str(key_id))
                .and_then(|a| a.into_iter().find(|(d, _)| *d == did).map(|(_, t)| t)),
            _ => None,
        })
        .max();
    let Some(admitted) = admitted else { return false };
    store.of_kind(Kind::Left).any(|(_, s)| {
        s.signer.device_key().as_ref() == Some(member)
            && matches!(&s.object, Object::Left { device: d, at }
                if d == device && (*at).min(i64::MAX as u64) as i64 >= admitted && *at > heard)
    })
}

/// True when this device is currently a member only through an ephemeral key.
pub fn is_self_ephemeral_key_joined(
    store: &Store,
    self_key: &DeviceKey,
    local_state: &LocalState,
    clock_now: u64,
) -> bool {
    with_engine(store, Some(self_key), local_state, clock_now, |e, now| {
        ephemeral_member(e, store, self_key, now)
    })
}

/// Whether this member should record a departure for `device` now: this
/// device is enrolled with owner proof and not cut, `device` is a live
/// ephemeral key-joined member, and no departure this member signed for it
/// still stands (one dated after `heard`, when this member last heard it, on
/// the effective clock). The record carries this member's effective time.
pub fn should_record_departure(
    store: &Store,
    self_key: &DeviceKey,
    local_state: &LocalState,
    device: &DeviceKey,
    heard: u64,
    clock_now: u64,
) -> bool {
    with_engine(store, Some(self_key), local_state, clock_now, |e, now| {
        e.owner_enrolled(&device_id(self_key))
            && ephemeral_member(e, store, device, now)
            && !departure_recorded(e, store, self_key, device, heard)
    })
}

/// A gap between watch ticks longer than this means the member was not
/// running (asleep or suspended): its watch starts again.
pub const WATCH_GAP_SECS: u64 = 60;

/// When this member's watch for unheard ephemeral devices starts, after a tick
/// at `now`: again from now when it was not running since `last_tick` (a gap
/// longer than [`WATCH_GAP_SECS`], or a clock that went back) or when it
/// `cannot_hear` (its signaling is down, or it has just regained links after
/// having none). SLEEP-SAFE: a member signs a departure only after a whole
/// window awake and online. Pure.
pub fn next_watch_start(watch_start: u64, last_tick: Option<u64>, now: u64, cannot_hear: bool) -> u64 {
    let woke = last_tick.is_some_and(|t| now < t || now - t > WATCH_GAP_SECS);
    if cannot_hear || woke {
        now
    } else {
        watch_start
    }
}

/// Record, at `now`, the contact that link entries here show: an entry whose
/// peer proved possession of its device key on that link (`proved`, the
/// authenticated key of [`crate::access_gate::peer_device_key`]), live or
/// not: a handshake that completed, or one that proved the key and was then
/// refused, failed later or backed off. Only a proved key counts: a key a
/// peer merely names, or a presence name, is a claim and is never contact.
/// These are timestamps kept in `last_seen` after the entry is retired, so
/// retiring a link sooner never erases the evidence that the device was
/// there (REFUSAL is not silence). Coverage limit: an attempt refused before
/// the peer proved any key (a key exchange refusal at the transport) names
/// no key and counts for nothing here. Pure.
pub fn note_attempts(proved: impl IntoIterator<Item = DeviceKey>, now: u64, last_seen: &mut BTreeMap<DeviceKey, u64>) {
    for dk in proved {
        let t = last_seen.entry(dk).or_insert(now);
        *t = (*t).max(now);
    }
}

/// The amount this device's effective clock is ahead of its raw clock now
/// (`effective_now` minus the raw clock; zero with a working clock).
/// Stamps taken on the raw clock are moved by it, so stamping and judging
/// use one clock: the effective one. Moving an older stamp by today's amount
/// can only make it later (the floor never falls), which errs toward
/// "heard". Pure.
fn effective_shift(store: &Store, local_device: Option<&DeviceKey>, local_state: &LocalState, raw_now: u64) -> u64 {
    effective_now(raw_now, store, local_device, local_state).saturating_sub(raw_now)
}

/// Ephemeral key-joined devices this member has not heard from for
/// `EPHEMERAL_UNHEARD_SECS`. "Heard" counts from when this member started
/// watching (`watch_start`), so a member that just came up never declares a
/// device gone that it has had no chance to hear. `last_seen` and
/// `watch_start` are raw-clock stamps (`clock_now` is the raw clock): both
/// are judged on the effective clock. A device for which a departure this
/// member signed still stands is not due again.
pub fn due_ephemeral_departures(
    store: &Store,
    self_key: &DeviceKey,
    local_state: &LocalState,
    last_seen: &BTreeMap<DeviceKey, u64>,
    watch_start: u64,
    clock_now: u64,
) -> Vec<DeviceKey> {
    let shift = effective_shift(store, Some(self_key), local_state, clock_now);
    with_engine(store, Some(self_key), local_state, clock_now, |e, now| {
        if !e.owner_enrolled(&device_id(self_key)) {
            return Vec::new();
        }
        let mut due = Vec::new();
        for (_, o) in store.items_of_kind(Kind::AuthKey) {
            let Object::AuthKey { key_id, ephemeral: true, .. } = o else { continue };
            for (did, first) in e.key_admitted(&key_id_str(key_id)).unwrap_or_default() {
                let Some(dk) = parse_device_id(&did) else { continue };
                let last = last_seen
                    .get(&dk)
                    .map(|t| t.saturating_add(shift))
                    .unwrap_or(0)
                    .max(local_state.seen.get(&did).copied().unwrap_or(0));
                if dk == *self_key
                    || due.contains(&dk)
                    || !ephemeral_member(e, store, &dk, now)
                    || departure_recorded(e, store, self_key, &dk, last)
                {
                    continue;
                }
                let heard = last.max(watch_start.saturating_add(shift)).max(first.max(0) as u64);
                if now.saturating_sub(heard) >= crate::test_hooks::ephemeral_unheard_secs() {
                    due.push(dk);
                }
            }
        }
        due
    })
}

/// Why a key-joined device's membership ended: a surplus use settled by
/// recorder time.
pub const KEY_USED_UP: &str = "this key was used up";
/// Why a key-joined device's membership ended: it left, its key expired or
/// was revoked, or its admission lapsed.
pub const KEY_MEMBERSHIP_ENDED: &str = "this device's membership through its join key ended";
/// Why a key-joined device's membership ended: a member recorded its departure
/// (it left, or it went unheard long enough for a member to record the leave).
pub const KEY_LEFT: &str = "this device left the mesh";

/// A device that is a member of this mesh through an auth key right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyMember {
    pub device: DeviceKey,
    /// The auth key (16 hex) whose redemption admitted it.
    pub key_id: String,
    /// Its groups now, by name (its key's groups as the group records leave them).
    pub groups: Vec<String>,
    /// When its membership ends (engine time; i64::MAX-like for no end).
    pub until: i64,
    pub ephemeral: bool,
}

/// The engine's view of `device` as a key-joined member: live, not cut, not
/// enrolled with owner proof, admitted by a key. `None` otherwise.
fn key_member_in(e: &Engine<'_>, store: &Store, device: &DeviceKey, now: u64) -> Option<KeyMember> {
    let did = device_id(device);
    if e.owner_enrolled(&did) || !e.device_ok(&did) {
        return None;
    }
    let until = e.key_until(&did).filter(|until| *until > now as i64)?;
    // Its groups now: its key's, as the group records leave them.
    let names = crate::access_store::group_display_names(store, e);
    let groups: BTreeSet<String> = e.groups(&did).iter().map(|g| crate::access_store::group_display_hex(&names, g)).collect();
    let (key_id, ephemeral) = store.items_of_kind(Kind::AuthKey).find_map(|(_, o)| match o {
        Object::AuthKey { key_id, ephemeral, .. } => e
            .key_admitted(&key_id_str(key_id))
            .is_some_and(|a| a.iter().any(|(d, _)| *d == did))
            .then(|| (key_id_str(key_id), *ephemeral)),
        _ => None,
    })?;
    Some(KeyMember { device: *device, key_id, groups: groups.into_iter().collect(), until, ephemeral })
}

/// Every device that is a member of this mesh through an auth key right now,
/// in device-key order. What `devices` lists and what a key name addresses.
pub fn key_members(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    clock_now: u64,
) -> Vec<KeyMember> {
    let redeemed: BTreeSet<DeviceKey> = store
        .of_kind(Kind::Redeem)
        .filter_map(|(_, s)| match &s.object {
            Object::Redeem { device, .. } => Some(*device),
            _ => None,
        })
        .collect();
    with_engine(store, local_device, local_state, clock_now, |e, now| {
        redeemed.iter().filter_map(|d| key_member_in(e, store, d, now)).collect()
    })
}

/// This device as a member of its mesh: `Owner` when enrolled with owner
/// proof, `Key` when admitted by an auth key, `None` when it is not a member
/// (no store, removed, frozen, lapsed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfMembership {
    Owner { until: i64 },
    Key(KeyMember),
}

pub fn self_membership(
    store: &Store,
    self_key: &DeviceKey,
    local_state: &LocalState,
    clock_now: u64,
) -> Option<SelfMembership> {
    with_engine(store, Some(self_key), local_state, clock_now, |e, now| {
        let did = device_id(self_key);
        if e.owner_enrolled(&did) && e.in_mesh(&did) {
            return Some(SelfMembership::Owner { until: e.member_until(&did) });
        }
        key_member_in(e, store, self_key, now).map(SelfMembership::Key)
    })
}

/// Was this device ever a member of a mesh in its own store: enrolled with
/// owner proof, admitted by an auth key, or departed? True even after that
/// membership ended; false for a device admitted only by an invitation or a
/// pairing. Pure.
pub fn ever_a_member(store: &Store, self_key: &DeviceKey, local_state: &LocalState) -> bool {
    local_state.departed_at.is_some()
        || store.of_kind(Kind::Redeem).any(|(_, s)| matches!(&s.object, Object::Redeem { device, .. } if device == self_key))
        || store.of_kind(Kind::Enrol).any(|(_, s)| matches!(&s.object, Object::Enrol { device, .. } if device == self_key))
}

/// Connected key-joined peers whose membership has ended: a surplus use
/// settled by recorder time, an ephemeral departure, or a cut recorder or
/// key signer. Owner-enrolled devices and devices that never redeemed are
/// not this function's business (freeze and removal have their own path).
pub fn lapsed_key_joined_devices(
    store: &Store,
    local_device: Option<&DeviceKey>,
    local_state: &LocalState,
    candidates: &[DeviceKey],
    clock_now: u64,
) -> Vec<(DeviceKey, &'static str)> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let redeemed: BTreeSet<DeviceKey> = store
        .of_kind(Kind::Redeem)
        .filter_map(|(_, s)| match &s.object {
            Object::Redeem { device, .. } => Some(*device),
            _ => None,
        })
        .collect();
    with_engine(store, local_device, local_state, clock_now, |e, now| {
        let mut out = Vec::new();
        for dk in candidates {
            let did = device_id(dk);
            if !redeemed.contains(dk) || e.owner_enrolled(&did) || !e.device_ok(&did) {
                continue;
            }
            if e.key_until(&did).is_some_and(|until| until > now as i64) {
                continue;
            }
            let surplus = store.items_of_kind(Kind::AuthKey).any(|(_, o)| match o {
                Object::AuthKey { key_id, .. } => e
                    .key_redemptions(&key_id_str(key_id))
                    .is_some_and(|r| r.iter().any(|(d, _, ok)| *d == did && !ok)),
                _ => false,
            });
            // Say WHY it ended: a departure record is a different event from a
            // membership that lapsed for another reason, and the departing
            // device is told which.
            let departed = store.of_kind(Kind::Left).any(|(_, s)| {
                matches!(&s.object, Object::Left { device, .. } if device == dk)
            });
            out.push((
                *dk,
                if surplus {
                    KEY_USED_UP
                } else if departed {
                    KEY_LEFT
                } else {
                    KEY_MEMBERSHIP_ENDED
                },
            ));
        }
        out
    })
}

// ---- Tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use std::fs;
    use std::path::PathBuf;
    use tunlion_objects::{owner_fingerprint, BatchItem, CredKind, Credential};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).unwrap();
            let p = std::env::temp_dir().join(format!(
                "tunlion-authkey-test-{label}-{}",
                u64::from_le_bytes(b)
            ));
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn gen_ed25519() -> (Ed25519KeyPair, DeviceKey) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let dk: DeviceKey = kp.public_key().as_ref().try_into().unwrap();
        (kp, dk)
    }

    fn sign_ed(kp: &Ed25519KeyPair, obj: Object) -> Signed {
        let pk = PublicKey::ed25519(kp.public_key().as_ref().try_into().unwrap());
        Signed::sign(obj, pk, |m| kp.sign(m).as_ref().to_vec())
    }

    fn sign_phrase(phrase: &RecoveryPhrase, obj: Object) -> Signed {
        let sk = phrase.signing_key();
        Signed::sign(obj, sk.public_key(), |m| sk.sign(m).to_vec())
    }

    /// A mesh with a phrase genesis, a mesh object, and `members` enrolled.
    struct Mesh {
        phrase: RecoveryPhrase,
        root: Hash,
        base: Vec<Signed>,
    }

    impl Mesh {
        fn new(members: &[DeviceKey]) -> Mesh {
            let phrase = RecoveryPhrase::generate().unwrap();
            let pk = phrase.signing_key().public_key();
            let root = owner_fingerprint(&pk);
            let mut base = vec![
                sign_phrase(
                    &phrase,
                    Object::Genesis {
                        cred: Credential { kind: CredKind::Phrase, key: pk, label: "paper".into(), held_on: None },
                    },
                ),
                sign_phrase(&phrase, Object::Mesh { window: 3600, until: None }),
            ];
            for m in members {
                base.push(sign_phrase(&phrase, Object::Enrol { device: *m, until: None, name: None }));
            }
            // The groups the keys name, made with their names.
            for g in ["ci", "build"] {
                base.push(sign_phrase(&phrase, Object::GroupMake { group: tunlion_objects::test_group(g), name: g.into() }));
            }
            Mesh { phrase, root, base }
        }

        fn store(&self, dir: &Path) -> PersistentAccessStore {
            let mut ps = PersistentAccessStore::open(dir).unwrap();
            ps.set_root(self.root).unwrap();
            for s in &self.base {
                ps.insert_signed(s).unwrap();
            }
            ps
        }

        fn key(&self, uses: Option<u64>, expires: u64, ephemeral: bool) -> (AuthKeyToken, Signed) {
            self.key_in("ci", uses, expires, ephemeral)
        }

        fn key_in(&self, group: &str, uses: Option<u64>, expires: u64, ephemeral: bool) -> (AuthKeyToken, Signed) {
            let tok = AuthKeyToken::generate(&self.root).unwrap();
            let rec = sign_phrase(
                &self.phrase,
                Object::AuthKey {
                    key_id: tok.key_id,
                    public: tok.public_key().unwrap(),
                    groups: vec![tunlion_objects::test_group(group)],
                    uses,
                    expires,
                    ephemeral,
                    own: false,
                    name: None,
                },
            );
            (tok, rec)
        }
    }

    /// Run the hello/challenge/proof exchange from the joiner's side with its
    /// real checks; returns the admitter's final answer.
    fn redeem(
        state: &mut AdmitterState,
        ps: &mut PersistentAccessStore,
        adm: (&Ed25519KeyPair, &DeviceKey),
        tok: &AuthKeyToken,
        joiner: (&Ed25519KeyPair, &DeviceKey),
        pid: &str,
        now: u64,
    ) -> (Value, Option<Hash>) {
        let ch = state.handle_hello(ps, adm.1, pid, &make_hello_msg(tok, joiner.1).unwrap(), now);
        if ch["type"] != AUTHKEY_CHALLENGE_TYPE {
            return (ch, None);
        }
        let (root, nonce, at) = check_challenge(tok, &ch).unwrap();
        let proof = tok.sign_redemption(joiner.1, nonce, at).unwrap();
        let dsig = joiner.0.sign(&device_proof_bytes(&root, &tok.key_id, joiner.1, nonce, at));
        let reply = state.handle_proof(
            ps,
            adm.1,
            pid,
            &make_proof_msg(&tok.key_id, nonce, at, &proof, dsig.as_ref()),
            |m| adm.0.sign(m).as_ref().to_vec(),
            now,
        );
        (reply, Some(root))
    }

    #[test]
    fn token_round_trip_length_binding_and_refusals() {
        let root = [7u8; 32];
        for _ in 0..32 {
            let tok = AuthKeyToken::generate(&root).unwrap();
            let enc = tok.encode();
            assert!(enc.starts_with(TLK_PREFIX));
            assert!((32..=38).contains(&enc.len()), "unexpected length {}: {enc}", enc.len());
            let parsed = AuthKeyToken::parse(&format!("  {enc}\n")).unwrap();
            assert_eq!(parsed, tok);
            assert!(parsed.made_in(&root));
            assert!(!parsed.made_in(&[8u8; 32]));
            assert!(!format!("{tok:?}").contains(&hex::encode(tok.secret)));
        }
        let z = AuthKeyToken::from_parts([0, 0, 1, 2, 3, 4, 5, 6], [0; 16]);
        assert_eq!(AuthKeyToken::parse(&z.encode()).unwrap(), z);
        assert!(AuthKeyToken::parse("not_a_key").is_err());
        assert!(AuthKeyToken::parse("tlk_").is_err());
        assert!(AuthKeyToken::parse("tlk_0OIl").is_err());
        assert!(AuthKeyToken::parse(&format!("tlk_{}", b58_encode(&[1u8; 23]))).is_err());
        // One changed character of a real token is a different key: either it
        // fails to parse or it is no longer bound to its mesh.
        let tok = AuthKeyToken::generate(&root).unwrap();
        let enc = tok.encode();
        let last = enc.chars().last().unwrap();
        let swapped = if last == '2' { '3' } else { '2' };
        let tampered = format!("{}{swapped}", &enc[..enc.len() - 1]);
        assert!(AuthKeyToken::parse(&tampered).map_or(true, |t| !t.made_in(&root)));
    }

    /// ONE join key, its class a knob (owner, 2027-01-02): a reusable key
    /// with `own` set and a group admits each device that joins as one of
    /// the owner's own devices, in the key's group, through the same
    /// handshake a temporary key uses; a temporary key of the same shape
    /// admits temporary members. The class is the knob, never the kind.
    #[test]
    fn the_one_join_key_admits_own_or_temporary_by_its_knob() {
        for own in [true, false] {
            let (adm_kp, adm) = gen_ed25519();
            let mesh = Mesh::new(&[adm]);
            let tok = AuthKeyToken::generate(&mesh.root).unwrap();
            let rec = sign_phrase(
                &mesh.phrase,
                Object::AuthKey {
                    key_id: tok.key_id,
                    public: tok.public_key().unwrap(),
                    groups: vec![tunlion_objects::test_group("servers")],
                    uses: None,
                    expires: 10_000,
                    ephemeral: false,
                    own,
                    name: None,
                },
            );
            let d_adm = TempDir::new(&format!("onekey-adm-{own}"));
            let mut ps = mesh.store(&d_adm.0);
            ps.insert_signed(&rec).unwrap();
            let listed = list_auth_keys(ps.store(), Some(&adm), ps.local_state(), 1000);
            assert_eq!((listed.len(), listed[0].own, listed[0].uses), (1, own, None));
            let mut state = AdmitterState::default();
            for (i, tag) in ["a", "b"].iter().enumerate() {
                let (j_kp, j) = gen_ed25519();
                let (ack, root) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j_kp, &j), &format!("p{tag}"), 1000 + i as u64);
                assert_eq!(ack["type"], AUTHKEY_ACK_TYPE, "{ack}");
                assert_eq!(ack["groups"].as_array().map(Vec::len), Some(1), "the key's group, own or not: {ack}");
                let d_j = TempDir::new(&format!("onekey-j{tag}-{own}"));
                apply_redeem_ack(&d_j.0, &j, &root.unwrap(), &ack, 1001 + i as u64).unwrap();
                let js = PersistentAccessStore::open(&d_j.0).unwrap();
                with_engine(js.store(), Some(&j), js.local_state(), 1002 + i as u64, |e, _| {
                    let me = device_id(&j);
                    assert!(e.in_mesh(&me), "own={own}: a member");
                    assert_eq!(e.owner_enrolled(&me), own, "own={own}: the class is the key's knob, in its own view");
                });
                with_engine(ps.store(), Some(&adm), ps.local_state(), 1002 + i as u64, |e, _| {
                    assert_eq!(e.owner_enrolled(&device_id(&j)), own, "own={own}: and in the admitter's");
                });
            }
        }
    }

    /// OWNEDKEY through the whole handshake: the member that admits needs no
    /// owner key (only its own Enrol), the joiner ends up one of the owner's
    /// devices under the name the key carries, a second redeemer is refused,
    /// and the admitted device admits nobody until an owner Enrol names it.
    #[test]
    fn an_owned_key_admits_one_device_as_an_owner_device_with_no_owner_online() {
        let (adm_kp, adm) = gen_ed25519();
        let (j1_kp, j1) = gen_ed25519();
        let (j2_kp, j2) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let tok = AuthKeyToken::generate(&mesh.root).unwrap();
        let rec = sign_phrase(
            &mesh.phrase,
            Object::OwnedKey { key_id: tok.key_id, public: tok.public_key().unwrap(), name: "build-2".into(), expires: 10_000 },
        );
        let d_adm = TempDir::new("owned-adm");
        let mut ps = mesh.store(&d_adm.0);
        ps.insert_signed(&rec).unwrap();
        // The key is listed as an owned key, open, named.
        let listed = list_auth_keys(ps.store(), Some(&adm), ps.local_state(), 1000);
        assert_eq!((listed.len(), listed[0].owned.as_deref(), listed[0].uses), (1, Some("build-2"), Some(1)));
        assert!(listed[0].open_for_joins());
        assert_eq!(active_authkey_channels(ps.store(), Some(&adm), ps.local_state(), 1000).len(), 1);

        let mut state = AdmitterState::default();
        let (ack, root) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j1_kp, &j1), "p1", 1000);
        assert_eq!(ack["type"], AUTHKEY_ACK_TYPE, "{ack}");
        assert_eq!(ack["groups"], serde_json::json!([]), "an owned device joins no group");
        let d_j1 = TempDir::new("owned-j1");
        let (groups, eph) = apply_redeem_ack(&d_j1.0, &j1, &root.unwrap(), &ack, 1001).unwrap();
        assert!(groups.is_empty() && !eph);
        let j1s = PersistentAccessStore::open(&d_j1.0).unwrap();
        with_engine(j1s.store(), Some(&j1), j1s.local_state(), 1001, |e, _| {
            let me = device_id(&j1);
            assert!(e.owner_enrolled(&me) && e.everyone(&me), "an owner device in its own view");
            assert_eq!(e.owned_name(&me).map(String::as_str), Some("build-2"));
        });
        // One use: the key is spent, and says so.
        let deny = state.handle_hello(&ps, &adm, "p2", &make_hello_msg(&tok, &j2).unwrap(), 1002);
        assert_eq!(deny["reason"], "this key was used up", "{deny}");
        let listed = list_auth_keys(ps.store(), Some(&adm), ps.local_state(), 1002);
        assert_eq!((listed[0].used, listed[0].devices.len()), (1, 1));
        // WITNESS: the admitted device is no admitter until an owner Enrol names it.
        let d_member = TempDir::new("owned-j1-as-member");
        let mut j1p = mesh.store(&d_member.0);
        j1p.insert_signed(&rec).unwrap();
        for r in ps.store().of_kind(Kind::Redeem) {
            j1p.insert_signed(r.1).unwrap();
        }
        assert!(active_authkey_channels(j1p.store(), Some(&j1), j1p.local_state(), 1002).is_empty());
        j1p.insert_signed(&sign_phrase(&mesh.phrase, Object::Enrol { device: j1, until: None, name: None })).unwrap();
        assert_eq!(active_authkey_channels(j1p.store(), Some(&j1), j1p.local_state(), 1002).len(), 1);
        let _ = j2_kp;
        // An owner device that sees it signs the Enrol itself: this device,
        // the key's name, no end, once.
        assert_eq!(owned_enrols_due(ps.store(), Some(&adm), ps.local_state(), 1003), vec![(j1, Some("build-2".to_string()))]);
        let sk = mesh.phrase.signing_key();
        let done = enrol_owned_devices(&mut ps, Some(&adm), sk.public_key(), |m| sk.sign(m).to_vec(), 1003);
        assert_eq!(done, vec![j1]);
        assert!(owned_enrols_due(ps.store(), Some(&adm), ps.local_state(), 1004).is_empty(), "signed once");
        let named = crate::access_store::owner_given_names(ps.store(), Some(&adm), ps.local_state(), 1004);
        assert_eq!(named.get(&j1).map(String::as_str), Some("build-2"));
        assert_eq!(active_authkey_channels(ps.store(), Some(&j1), ps.local_state(), 1004).len(), 1, "now it witnesses");
    }

    #[test]
    fn redemption_admits_once_into_the_key_groups_only_and_writes_nothing_on_refusal() {
        let (adm_kp, adm) = gen_ed25519();
        let (j1_kp, j1) = gen_ed25519();
        let (j2_kp, j2) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let (tok, rec) = mesh.key(Some(1), 10_000, true);
        let d_adm = TempDir::new("adm");
        let mut ps = mesh.store(&d_adm.0);
        ps.insert_signed(&rec).unwrap();
        ps.append_history(&adm, 500, adm, "shell", "allowed", |m| adm_kp.sign(m).as_ref().to_vec())
            .unwrap();
        assert_eq!(
            active_authkey_channels(ps.store(), Some(&adm), ps.local_state(), 1000),
            vec![authkey_channel(&tok.key_id, &tok.public_key().unwrap())]
        );
        // Only an owner-enrolled device listens for joiners.
        assert!(active_authkey_channels(ps.store(), Some(&j1), ps.local_state(), 1000).is_empty());

        let mut state = AdmitterState::default();
        // The wrong secret for this key ID: the proof does not verify.
        let wrong = AuthKeyToken::from_parts(tok.key_id, [0x77; 16]);
        let ch = state.handle_hello(&ps, &adm, "w", &make_hello_msg(&tok, &j1).unwrap(), 1000);
        let (nonce, at) = (ch["nonce"].as_u64().unwrap(), ch["at"].as_u64().unwrap());
        let dsig = j1_kp.sign(&device_proof_bytes(&mesh.root, &tok.key_id, &j1, nonce, at));
        let deny = state.handle_proof(
            &mut ps,
            &adm,
            "w",
            &make_proof_msg(&tok.key_id, nonce, at, &wrong.sign_redemption(&j1, nonce, at).unwrap(), dsig.as_ref()),
            |m| adm_kp.sign(m).as_ref().to_vec(),
            1000,
        );
        assert_eq!(deny["reason"], "invalid redemption proof");
        // A device key the joiner does not hold.
        let ch = state.handle_hello(&ps, &adm, "x", &make_hello_msg(&tok, &j2).unwrap(), 1000);
        let (nonce, at) = (ch["nonce"].as_u64().unwrap(), ch["at"].as_u64().unwrap());
        let not_j2 = j1_kp.sign(&device_proof_bytes(&mesh.root, &tok.key_id, &j2, nonce, at));
        let deny = state.handle_proof(
            &mut ps,
            &adm,
            "x",
            &make_proof_msg(&tok.key_id, nonce, at, &tok.sign_redemption(&j2, nonce, at).unwrap(), not_j2.as_ref()),
            |m| adm_kp.sign(m).as_ref().to_vec(),
            1000,
        );
        assert_eq!(deny["reason"], "invalid device proof");
        assert_eq!(ps.store().of_kind(Kind::Redeem).count(), 0, "refusals record nothing");
        // Expired.
        let deny = state.handle_hello(&ps, &adm, "e", &make_hello_msg(&tok, &j1).unwrap(), 10_000);
        assert_eq!(deny["reason"], "this key has expired");

        let (ack, root) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j1_kp, &j1), "p1", 1000);
        assert_eq!(ack["type"], AUTHKEY_ACK_TYPE, "{ack}");
        let root = root.unwrap();
        assert_eq!(root, mesh.root);
        let d_j1 = TempDir::new("j1");
        // An ack checked against another mesh than the challenge is refused,
        // and nothing is written.
        assert!(apply_redeem_ack(&d_j1.0, &j1, &[9u8; 32], &ack, 1001).is_err());
        assert!(!PersistentAccessStore::has_files(&d_j1.0));
        // j2 cannot use j1's ack: it holds no redemption for j2.
        let d_j2 = TempDir::new("j2");
        assert!(apply_redeem_ack(&d_j2.0, &j2, &root, &ack, 1001).is_err());
        assert!(!PersistentAccessStore::has_files(&d_j2.0));

        let (groups, eph) = apply_redeem_ack(&d_j1.0, &j1, &root, &ack, 1001).unwrap();
        assert_eq!(groups, vec!["ci".to_string()]);
        assert!(eph);
        assert!(PersistentAccessStore::exists(&d_j1.0));
        let j1s = PersistentAccessStore::open(&d_j1.0).unwrap();
        assert_eq!(j1s.store().of_kind(Kind::History).count(), 0, "no history for key-joined devices");
        with_engine(j1s.store(), Some(&j1), j1s.local_state(), 1001, |e, _| {
            let me = device_id(&j1);
            assert!(!e.owner_enrolled(&me), "key-joined is not owner-enrolled");
            assert!(!e.everyone(&me), "key-joined is not owner-enrolled");
            assert_eq!(e.groups(&me).into_iter().collect::<Vec<_>>(), vec![crate::access_store::group_id(&tunlion_objects::test_group("ci"))]);
        });
        assert!(is_self_ephemeral_key_joined(j1s.store(), &j1, j1s.local_state(), 1001));
        assert!(!is_self_ephemeral_key_joined(ps.store(), &adm, ps.local_state(), 1001));
        // The joined device knows itself as a key member, and the admitting
        // member lists it (and only it) as one; the admitter is an owner member.
        let me = KeyMember {
            device: j1,
            key_id: key_id_str(&tok.key_id),
            groups: vec!["ci".to_string()],
            until: match self_membership(j1s.store(), &j1, j1s.local_state(), 1001) {
                Some(SelfMembership::Key(k)) => k.until,
                other => panic!("expected a key membership, got {other:?}"),
            },
            ephemeral: true,
        };
        assert_eq!(self_membership(j1s.store(), &j1, j1s.local_state(), 1001), Some(SelfMembership::Key(me.clone())));
        assert!(matches!(self_membership(ps.store(), &adm, ps.local_state(), 1001), Some(SelfMembership::Owner { .. })));
        assert_eq!(key_members(ps.store(), Some(&adm), ps.local_state(), 1001), vec![me.clone()]);
        assert_eq!(self_membership(ps.store(), &j2, ps.local_state(), 1001), None, "never joined");
        // Ever a member: the key-joined device (its redemption), the enrolled
        // admitter (its enrolment), never a device that holds neither.
        assert!(ever_a_member(j1s.store(), &j1, j1s.local_state()));
        assert!(ever_a_member(ps.store(), &adm, ps.local_state()));
        assert!(!ever_a_member(ps.store(), &j2, ps.local_state()), "never joined");
        // `down` records the departure in the device's own store: from then on
        // its own engine holds no membership, though no member's signed
        // record of the departure has reached it.
        let mut gone = PersistentAccessStore::open(&d_j1.0).unwrap();
        gone.update_local_settings(|l| l.departed_at = Some(1002)).unwrap();
        assert!(self_membership(gone.store(), &j1, gone.local_state(), 1001).is_some(), "before it left");
        assert_eq!(self_membership(gone.store(), &j1, gone.local_state(), 1003), None, "after it left");
        assert!(ever_a_member(gone.store(), &j1, gone.local_state()), "a departed device was a member");
        assert!(!is_self_ephemeral_key_joined(gone.store(), &j1, gone.local_state(), 1003));
        assert_eq!(PersistentAccessStore::open(&d_j1.0).unwrap().local_state().departed_at, Some(1002), "kept on disk");
        gone.update_local_settings(|l| l.departed_at = None).unwrap();

        // One use: the next device is refused, and the channel closes.
        let (deny, _) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j2_kp, &j2), "p2", 1010);
        assert_eq!(deny["reason"], "this key was used up");
        // Still answered (with the reason) for a day after its last use was
        // taken (at 1000), then not: a spent token no longer finds members,
        // although the key has not expired.
        assert_eq!(
            active_authkey_channels(ps.store(), Some(&adm), ps.local_state(), 1010),
            vec![authkey_channel(&tok.key_id, &tok.public_key().unwrap())]
        );
        let k = &list_auth_keys(ps.store(), Some(&adm), ps.local_state(), 1010)[0];
        assert_eq!(k.used_up_at, Some(1000));
        assert!(!k.answered_at(1000 + EXPIRED_GRACE_SECS));
        assert!(k.answered_at(1000 + EXPIRED_GRACE_SECS - 1));
        let k = &list_auth_keys(ps.store(), Some(&adm), ps.local_state(), 1010)[0];
        assert_eq!((k.used, k.devices.clone()), (1, vec![device_id(&j1)]));
    }

    /// The 2026-12-08 canary failure: the ack carries the whole visible
    /// store, the SCTP data channel caps a message at 64 KiB, and the send
    /// failed with "outbound packet larger than maximum message size". A real
    /// admitted ack, padded to that field size, splits into parts that each
    /// fit, reassembles to the same objects, and still admits the device.
    /// Revert arm: return the ack unsplit in `split_redeem_ack` and the part
    /// assertions fail.
    /// `join-key create --group <new>` signs the key and the group it makes
    /// in one batch. Such a key is a key like any other: it is listed, its
    /// hello verifies, a redemption against it is recorded and counts, and
    /// the joiner is in the group by its name.
    #[test]
    fn a_key_signed_with_the_group_it_makes_admits_into_that_group() {
        let (adm_kp, adm) = gen_ed25519();
        let (j1_kp, j1) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let tok = AuthKeyToken::generate(&mesh.root).unwrap();
        let fresh = [0x5a; 16];
        let key = Object::AuthKey {
            key_id: tok.key_id,
            public: tok.public_key().unwrap(),
            groups: vec![fresh],
            uses: Some(1),
            expires: 10_000,
            ephemeral: true,
            own: false,
            name: None,
        };
        let batch = Object::Batch {
            items: vec![
                BatchItem { queued_by: adm, object: Object::GroupMake { group: fresh, name: "fresh-ci".into() } },
                BatchItem { queued_by: adm, object: key },
            ],
        };
        let d_adm = TempDir::new("adm-batched-key");
        let mut ps = mesh.store(&d_adm.0);
        ps.insert_signed(&sign_phrase(&mesh.phrase, batch)).unwrap();
        assert!(store_holds_key(ps.store(), &tok), "the batched key is a key this store holds");
        let listed = list_auth_keys(ps.store(), Some(&adm), ps.local_state(), 1000);
        assert_eq!(listed.len(), 1, "the batched key is listed (members answer for it)");
        let mut state = AdmitterState::default();
        let (ack, root) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j1_kp, &j1), "c1", 1000);
        assert_eq!(ack["type"], AUTHKEY_ACK_TYPE, "{ack}");
        let d_j1 = TempDir::new("j1-batched-key");
        let (groups, _) = apply_redeem_ack(&d_j1.0, &j1, &root.unwrap(), &ack, 1001).unwrap();
        assert_eq!(groups, vec!["fresh-ci".to_string()]);
    }

    #[test]
    fn a_redeem_ack_larger_than_a_data_channel_splits_and_still_admits() {
        let (adm_kp, adm) = gen_ed25519();
        let (j1_kp, j1) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let (tok, rec) = mesh.key(Some(1), 10_000, true);
        let d_adm = TempDir::new("adm-chunk");
        let mut ps = mesh.store(&d_adm.0);
        ps.insert_signed(&rec).unwrap();
        let mut state = AdmitterState::default();
        let (ack, root) =
            redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j1_kp, &j1), "c1", 1000);
        assert_eq!(ack["type"], AUTHKEY_ACK_TYPE);
        let base_objects = ack["objects"].as_array().unwrap().clone();
        let mut big = ack.clone();
        let mut objects = base_objects.clone();
        while serde_json::to_vec(&big).unwrap().len() <= 60 * 1024 {
            objects.extend(base_objects.iter().cloned());
            big["objects"] = Value::Array(objects.clone());
        }
        let parts = split_redeem_ack(&big, 60 * 1024);
        assert!(
            parts.len() > 1,
            "a {} byte ack was not split",
            serde_json::to_vec(&big).unwrap().len()
        );
        for p in &parts {
            assert_eq!(p["type"], AUTHKEY_PART_TYPE);
            let n = serde_json::to_vec(p).unwrap().len();
            assert!(n <= 60 * 1024, "a part is {n} bytes");
        }
        let mut map = BTreeMap::new();
        for p in parts {
            assert!(accept_redeem_ack_part(&mut map, &p), "a valid part was refused");
        }
        let full = assemble_redeem_ack(&map).expect("every part is present");
        assert_eq!(full["objects"], big["objects"], "the parts lost or reordered objects");
        let d_j1 = TempDir::new("j1-chunk");
        let (groups, _) =
            apply_redeem_ack(&d_j1.0, &j1, &root.unwrap(), &full, 1001).unwrap();
        assert_eq!(groups, vec!["ci".to_string()]);
    }

    /// The bounds on a reassembled ack: a false `of`, a duplicate, an
    /// out-of-range part, a mixed root, a different `of` and a total over the
    /// join cap are refused before anything is applied. Revert arm: drop the
    /// checks in `accept_redeem_ack_part` and one of these inserts succeeds.
    #[test]
    fn an_inconsistent_or_oversized_ack_part_is_refused() {
        let part = |i: u64, of: u64, root: &str, bytes: &str| json!({
            "type": AUTHKEY_PART_TYPE, "root": root, "part": i, "of": of, "bytes": bytes,
        });
        let ok = B64.encode(b"{}");
        let mut map = BTreeMap::new();
        assert!(accept_redeem_ack_part(&mut map, &part(0, 2, "aa", &ok)));
        assert!(!accept_redeem_ack_part(&mut map, &part(0, 2, "aa", &ok)), "duplicate accepted");
        assert!(!accept_redeem_ack_part(&mut map, &part(1, 3, "aa", &ok)), "different of accepted");
        assert!(!accept_redeem_ack_part(&mut map, &part(1, 2, "bb", &ok)), "different root accepted");
        assert!(!accept_redeem_ack_part(&mut map, &part(2, 2, "aa", &ok)), "out of range accepted");
        // A fresh buffer, so the part-cap check is the one that fires.
        let mut capped = BTreeMap::new();
        assert!(
            !accept_redeem_ack_part(&mut capped, &part(0, MAX_ACK_PARTS + 1, "aa", &ok)),
            "over the part cap accepted"
        );
        // A part whose decoded bytes take the total over the join cap.
        let huge = B64.encode(vec![b'x'; MAX_ACK_BYTES + 1]);
        let mut big = BTreeMap::new();
        assert!(
            !accept_redeem_ack_part(&mut big, &part(0, 2, "aa", &huge)),
            "a part over the byte cap accepted"
        );
        // The assembler refuses a mixed set even if a caller bypassed accept.
        // The two parts join into one valid ack, so the only reason to refuse
        // is the root check; without it the parse would succeed.
        let full = br#"{"type":"authkey-redeem-ack","root":"aa","objects":[]}"#;
        let (a, b) = full.split_at(full.len() / 2);
        let mut mixed = BTreeMap::new();
        mixed.insert(0, part(0, 2, "aa", &B64.encode(a)));
        mixed.insert(1, part(1, 2, "bb", &B64.encode(b)));
        assert!(assemble_redeem_ack(&mixed).is_none(), "the assembler accepted a mixed set");
    }

    /// An ack over the join cap is refused with a reason the joiner can show,
    /// not split into parts the joiner would reject or a message that fails at
    /// the transport.
    #[test]
    fn an_ack_over_the_join_cap_is_refused_with_a_reason() {
        let objects: Vec<String> = (0..2000).map(|_| "x".repeat(300)).collect();
        let ack = json!({
            "type": AUTHKEY_ACK_TYPE,
            "root": "00",
            "groups": [],
            "ephemeral": false,
            "objects": objects,
        });
        assert!(serde_json::to_vec(&ack).unwrap().len() > MAX_ACK_BYTES);
        let parts = split_redeem_ack(&ack, 60 * 1024);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0]["type"], AUTHKEY_DENY_TYPE);
        assert!(parts[0]["reason"].as_str().is_some_and(|r| r.contains("too large") || r.contains("larger")));
    }

    #[test]
    fn revoked_removed_and_cut_recorder_are_refused() {
        let (adm_kp, adm) = gen_ed25519();
        let (j_kp, j) = gen_ed25519();
        let (gone_kp, gone) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let d = TempDir::new("rev");
        let mut ps = mesh.store(&d.0);
        let (tok, rec) = mesh.key(None, 20_000, false);
        ps.insert_signed(&rec).unwrap();
        let mut state = AdmitterState::default();

        // A removed device cannot come back with a key.
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::Remove { device: gone })).unwrap();
        let (deny, _) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&gone_kp, &gone), "g", 1000);
        assert_eq!(deny["reason"], "this device was removed from the mesh");

        // Revoked: no new joins.
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::KeyRevoke { key_id: tok.key_id, at: 1100 }))
            .unwrap();
        let (deny, _) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j_kp, &j), "r", 1200);
        assert_eq!(deny["reason"], "this key was revoked");

        // A frozen member cannot admit.
        let (tok2, rec2) = mesh.key(None, 20_000, false);
        ps.insert_signed(&rec2).unwrap();
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::Freeze { device: adm })).unwrap();
        let (deny, _) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok2, (&j_kp, &j), "f", 1200);
        assert_eq!(deny["reason"], "this device cannot admit join keys");
        assert!(active_authkey_channels(ps.store(), Some(&adm), ps.local_state(), 1200).is_empty());
    }

    #[test]
    fn a_copied_record_in_another_mesh_gets_no_signature_from_the_joiner() {
        // An impostor that learned the key ID and public key (they are mesh
        // records) builds its own mesh around a copy of the record.
        let (imp_kp, imp) = gen_ed25519();
        let (_j_kp, _j) = gen_ed25519();
        let real = Mesh::new(&[]);
        let (tok, _) = real.key(None, 20_000, false);
        let fake = Mesh::new(&[imp]);
        let copied = sign_phrase(
            &fake.phrase,
            Object::AuthKey {
                key_id: tok.key_id,
                public: tok.public_key().unwrap(),
                groups: vec![tunlion_objects::test_group("ci")],
                uses: None,
                expires: 20_000,
                ephemeral: false,
                own: false,
                name: None,
            },
        );
        let d = TempDir::new("imp");
        let mut ps = fake.store(&d.0);
        ps.insert_signed(&copied).unwrap();
        let mut state = AdmitterState::default();
        let ch = state.handle_hello(&ps, &imp, "i", &make_hello_msg(&tok, &_j).unwrap(), 1000);
        assert_eq!(ch["type"], AUTHKEY_CHALLENGE_TYPE, "the impostor itself would admit");
        let e = check_challenge(&tok, &ch).unwrap_err().to_string();
        assert!(e.contains("not in the mesh this key was made in"), "{e}");
        // Control: the same check passes for the real mesh's root.
        let mut real_ch = ch.clone();
        real_ch["root"] = json!(hash_id(&real.root));
        assert!(check_challenge(&tok, &real_ch).is_ok());
        let _ = imp_kp;
    }

    #[test]
    fn surplus_after_partition_and_ephemeral_departure() {
        let (a_kp, a) = gen_ed25519();
        let (b_kp, b) = gen_ed25519();
        let (_j1_kp, j1) = gen_ed25519();
        let (_j2_kp, j2) = gen_ed25519();
        let mesh = Mesh::new(&[a, b]);
        let (tok, rec) = mesh.key(Some(1), 50_000, true);
        let d = TempDir::new("part");
        let mut pa = mesh.store(&d.0);
        pa.insert_signed(&rec).unwrap();
        // Partition: A admits j1 at 1000, B admits j2 at 1050; the records meet.
        let r1 = sign_ed(
            &a_kp,
            Object::Redeem { key_id: tok.key_id, device: j1, nonce: 1, at: 1000, proof: tok.sign_redemption(&j1, 1, 1000).unwrap() },
        );
        let r2 = sign_ed(
            &b_kp,
            Object::Redeem { key_id: tok.key_id, device: j2, nonce: 2, at: 1050, proof: tok.sign_redemption(&j2, 2, 1050).unwrap() },
        );
        pa.insert_signed(&r1).unwrap();
        pa.insert_signed(&r2).unwrap();
        let lapsed = lapsed_key_joined_devices(pa.store(), Some(&a), pa.local_state(), &[j1, j2], 1100);
        assert_eq!(lapsed, vec![(j2, "this key was used up")]);

        // Departure is recorded only by an owner-enrolled member, only for a
        // live ephemeral member, and ends it at the recorder's time.
        assert!(should_record_departure(pa.store(), &a, pa.local_state(), &j1, 0, 1200));
        assert!(!should_record_departure(pa.store(), &a, pa.local_state(), &a, 0, 1200));
        assert!(!should_record_departure(pa.store(), &j1, pa.local_state(), &j1, 0, 1200));
        pa.insert_signed(&sign_ed(&a_kp, Object::Left { device: j1, at: 1200 })).unwrap();
        assert!(!should_record_departure(pa.store(), &a, pa.local_state(), &j1, 0, 1201));
        // A never heard j1: silent since 0, so the record counts from its
        // own time once the window has passed by A's clock.
        let lapsed = lapsed_key_joined_devices(
            pa.store(),
            Some(&a),
            pa.local_state(),
            &[j1],
            1200 + crate::test_hooks::ephemeral_unheard_secs(),
        );
        // The record names a departure, so the device is told it left rather
        // than the generic membership line (fix 3).
        assert_eq!(lapsed, vec![(j1, KEY_LEFT)]);
    }

    #[test]
    fn departure_messages_verify_only_with_the_device_key() {
        let (a_kp, _) = gen_ed25519();
        let (j_kp, j) = gen_ed25519();
        let forged = build_depart_msg(&j, 1200, |m| a_kp.sign(m).as_ref().to_vec());
        assert!(verify_depart_msg(&forged).is_none());
        let good = build_depart_msg(&j, 1200, |m| j_kp.sign(m).as_ref().to_vec());
        assert_eq!(verify_depart_msg(&good), Some((j, 1200)));
    }

    /// A departure that arrives by gossip is judged against a live,
    /// authenticated link this device holds now, not only against the last
    /// periodic `seen` snapshot. The same record counts when that link is
    /// gone: the control.
    #[test]
    fn a_gossiped_departure_is_judged_against_a_live_authenticated_link() {
        let (rec_kp, rec) = gen_ed25519();
        let (_, adm) = gen_ed25519();
        let (_, j) = gen_ed25519();
        let mesh = Mesh::new(&[adm, rec]);
        let (tok, key_rec) = mesh.key(Some(1), 10_000, true);
        let join = |dir: &std::path::Path| {
            let mut ps = mesh.store(dir);
            ps.insert_signed(&key_rec).unwrap();
            ps.insert_signed(&sign_ed(
                &rec_kp,
                Object::Redeem {
                    key_id: tok.key_id,
                    device: j,
                    nonce: 1,
                    at: 1000,
                    proof: tok.sign_redemption(&j, 1, 1000).unwrap(),
                },
            ))
            .unwrap();
            ps
        };
        let member = |ps: &PersistentAccessStore, now: u64| {
            with_engine(ps.store(), Some(&adm), ps.local_state(), now, |e, _| {
                e.key_until(&device_id(&j)).is_some_and(|until| until > now as i64)
            })
        };
        let after_window = 1200 + crate::test_hooks::ephemeral_unheard_secs();
        let departure = |ps: &PersistentAccessStore| crate::access_store::GossipMsg::Objects {
            root: *ps.store().root(),
            objects: vec![sign_ed(&rec_kp, Object::Left { device: j, at: 1200 }).encode()],
        };

        // The judge has a live link to the member and records it while the
        // gossip is applied: the record is contradicted and does not count.
        let live_dir = TempDir::new("left-live");
        let mut live_ps = join(&live_dir.0);
        let live: BTreeMap<[u8; 32], u64> = [(j, 1205u64)].into_iter().collect();
        live_ps
            .apply_gossip_with_live_seen(Some(&adm), &rec, departure(&live_ps), &live, 1210)
            .unwrap();
        assert!(member(&live_ps, 1210), "a live link after the record must keep the membership");
        assert!(member(&live_ps, after_window), "and it never counts there");

        // A judge that has not heard the member since the record counts the
        // same departure.
        let dead_dir = TempDir::new("left-dead");
        let mut dead_ps = join(&dead_dir.0);
        dead_ps
            .apply_gossip_with_live_seen(
                Some(&adm),
                &rec,
                departure(&dead_ps),
                &BTreeMap::new(),
                1210,
            )
            .unwrap();
        assert!(member(&dead_ps, 1210), "not before this judge's own window has passed");
        assert!(!member(&dead_ps, after_window), "a record after the last hearing must end the membership");
    }

    #[test]
    fn unheard_ephemeral_devices_are_due_only_after_this_member_watched_long_enough() {
        let (a_kp, a) = gen_ed25519();
        let (_j_kp, j) = gen_ed25519();
        let mesh = Mesh::new(&[a]);
        let (tok, rec) = mesh.key(None, 1_000_000, true);
        let d = TempDir::new("due");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&rec).unwrap();
        ps.insert_signed(&sign_ed(
            &a_kp,
            Object::Redeem { key_id: tok.key_id, device: j, nonce: 1, at: 1000, proof: tok.sign_redemption(&j, 1, 1000).unwrap() },
        ))
        .unwrap();
        let none = BTreeMap::new();
        let later = 1000 + 10 * EPHEMERAL_UNHEARD_SECS;
        // A member that started watching just now declares nobody gone.
        assert!(due_ephemeral_departures(ps.store(), &a, ps.local_state(), &none, later - 5, later).is_empty());
        // Watching for the whole window without hearing it: due.
        let start = later - EPHEMERAL_UNHEARD_SECS;
        assert_eq!(due_ephemeral_departures(ps.store(), &a, ps.local_state(), &none, start, later), vec![j]);
        // Heard recently: not due.
        let seen = BTreeMap::from([(j, later - 60)]);
        assert!(due_ephemeral_departures(ps.store(), &a, ps.local_state(), &seen, start, later).is_empty());
        // Recorded: not signed again while the record stands (j unheard since).
        ps.insert_signed(&sign_ed(&a_kp, Object::Left { device: j, at: later })).unwrap();
        assert!(due_ephemeral_departures(ps.store(), &a, ps.local_state(), &none, start, later + 60).is_empty());
        assert!(!should_record_departure(ps.store(), &a, ps.local_state(), &j, 0, later + 60));
    }

    /// The record does not use up the device's departure: a member that
    /// signed one while it slept, then heard the device again, records its
    /// `tunlion down`, and a real departure after a new window.
    #[test]
    fn a_device_heard_again_after_a_departure_can_depart_again() {
        let (a_kp, a) = gen_ed25519();
        let (_, j) = gen_ed25519();
        let mesh = Mesh::new(&[a]);
        let (tok, rec) = mesh.key(None, 1_000_000, true);
        let d = TempDir::new("depart-again");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&rec).unwrap();
        ps.insert_signed(&sign_ed(
            &a_kp,
            Object::Redeem { key_id: tok.key_id, device: j, nonce: 1, at: 1000, proof: tok.sign_redemption(&j, 1, 1000).unwrap() },
        ))
        .unwrap();
        let w = EPHEMERAL_UNHEARD_SECS;
        // Asleep for a window: a signs a departure at t1.
        let t1 = 1000 + 2 * w;
        ps.insert_signed(&sign_ed(&a_kp, Object::Left { device: j, at: t1 })).unwrap();
        // a hears j again at t2: the record no longer counts in a's view.
        let t2 = t1 + 60;
        ps.record_seen(Some(&a), &BTreeMap::from([(j, t2)]), t2).unwrap();
        // j says it is leaving at t3 (the link proves its key: heard now).
        let t3 = t2 + 30;
        assert!(should_record_departure(ps.store(), &a, ps.local_state(), &j, t3, t3), "its `down` must be recorded");
        // Or it goes silent: due again a whole window after it was last heard.
        let seen = BTreeMap::from([(j, t2)]);
        assert!(due_ephemeral_departures(ps.store(), &a, ps.local_state(), &seen, t2, t2 + w - 1).is_empty());
        assert_eq!(due_ephemeral_departures(ps.store(), &a, ps.local_state(), &seen, t2, t2 + w), vec![j]);
    }

    /// One clock: a member without a working clock (its raw clock below
    /// MIN_TRUSTED_RTC_EPOCH, its effective clock at a credential's floor)
    /// that holds a live link to a lease neither signs a departure for it nor
    /// counts another member's record against it.
    #[test]
    fn a_member_without_a_working_clock_keeps_a_lease_it_hears() {
        let (a_kp, a) = gen_ed25519();
        let (m_kp, m) = gen_ed25519();
        let (_, j) = gen_ed25519();
        let mesh = Mesh::new(&[a, m]);
        let (tok, rec) = mesh.key(None, 2_000_000_000, true);
        let d = TempDir::new("one-clock");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&rec).unwrap();
        let floor = 1_750_000_000u64;
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::KeyRevoke { key_id: [9u8; 8], at: floor })).unwrap();
        let admitted = floor - 10_000;
        ps.insert_signed(&sign_ed(
            &a_kp,
            Object::Redeem { key_id: tok.key_id, device: j, nonce: 1, at: admitted, proof: tok.sign_redemption(&j, 1, admitted).unwrap() },
        ))
        .unwrap();
        let raw = 5_000u64;
        assert_eq!(crate::access_store::effective_now(raw, ps.store(), Some(&a), ps.local_state()), floor);
        // A live link stamped on the raw clock this very second.
        let live = BTreeMap::from([(j, raw)]);
        assert!(
            due_ephemeral_departures(ps.store(), &a, ps.local_state(), &live, raw - 100, raw).is_empty(),
            "a lease heard this second is not due"
        );
        // Another member's record, judged with the live link recorded.
        let left = crate::access_store::GossipMsg::Objects {
            root: mesh.root,
            objects: vec![sign_ed(&m_kp, Object::Left { device: j, at: floor - 5_000 }).encode()],
        };
        ps.apply_gossip_with_live_seen(Some(&a), &m, left, &live, raw).unwrap();
        assert!(lapsed_key_joined_devices(ps.store(), Some(&a), ps.local_state(), &[j], raw).is_empty(), "lapsed a live lease");
    }

    /// The 2026-12-09 incident: one member that did not hear a lease (asleep,
    /// refused by version, or hostile) signs departure records about it, and
    /// gossip carries them to the lease. The lease keeps its membership in its
    /// own view (NO-SELF-EVICT), the runtime guard refuses the records, and the
    /// lease's clock floor does not move to a member's far-future date
    /// (NO-TIME-WARP). Its own departure and an owner freeze still end it.
    #[test]
    fn a_member_s_departure_records_never_end_this_device_in_its_own_view() {
        let (m_kp, m) = gen_ed25519();
        let (rec_kp, rec) = gen_ed25519();
        let (_, j) = gen_ed25519();
        let mesh = Mesh::new(&[m, rec]);
        let (tok, key_rec) = mesh.key(None, 1_000_000, true);
        let d = TempDir::new("self-left");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&key_rec).unwrap();
        ps.insert_signed(&sign_ed(
            &rec_kp,
            Object::Redeem { key_id: tok.key_id, device: j, nonce: 1, at: 1000, proof: tok.sign_redemption(&j, 1, 1000).unwrap() },
        ))
        .unwrap();
        let is_key_member = |ps: &PersistentAccessStore, now: u64| {
            matches!(self_membership(ps.store(), &j, ps.local_state(), now), Some(SelfMembership::Key(_)))
        };
        assert!(is_key_member(&ps, 1200));
        // Past, a run of seconds, and far-future records, gossiped by the member.
        let lefts = [1000u64, 1199, 1200, 1201, 1202, 5_000_000]
            .iter()
            .map(|at| sign_ed(&m_kp, Object::Left { device: j, at: *at }).encode())
            .collect();
        let msg = crate::access_store::GossipMsg::Objects { root: mesh.root, objects: lefts };
        let (_, refused_before) = crate::self_guard::counts();
        ps.apply_gossip_with_live_seen(Some(&j), &m, msg, &BTreeMap::new(), 1200).unwrap();
        assert_eq!(ps.store().of_kind(Kind::Left).count(), 5, "held (and gossiped on), the far-future one refused");
        // Held some other way, the far-future one moves nothing here either.
        ps.insert_signed(&sign_ed(&m_kp, Object::Left { device: j, at: 5_000_000 })).unwrap();
        for now in [1200, 1300, 10_000, 100_000, 900_000] {
            assert!(is_key_member(&ps, now), "self-evicted at {now}");
        }
        assert!(crate::self_guard::counts().1 > refused_before, "the runtime guard refused them");
        assert!(
            crate::access_store::trusted_time_floor(ps.store(), Some(&j), ps.local_state()) < 5_000_000,
            "a member's date moved this device's clock floor"
        );
        // Another device's view (a judge that never heard j) honours them.
        let later = 1000 + crate::test_hooks::ephemeral_unheard_secs();
        assert!(!lapsed_key_joined_devices(ps.store(), Some(&m), ps.local_state(), &[j], later).is_empty());

        // Its own departure ends it here.
        let d2 = TempDir::new("self-left-own");
        let mut own = mesh.store(&d2.0);
        own.insert_signed(&key_rec).unwrap();
        own.insert_signed(&ps.store().of_kind(Kind::Redeem).next().unwrap().1.clone()).unwrap();
        own.update_local_settings(|l| l.departed_at = Some(1100)).unwrap();
        assert!(!is_key_member(&own, 1200), "its own departure must end it");
        // So does an owner freeze.
        own.update_local_settings(|l| l.departed_at = None).unwrap();
        assert!(is_key_member(&own, 1200));
        own.insert_signed(&sign_phrase(&mesh.phrase, Object::Freeze { device: j })).unwrap();
        assert!(!is_key_member(&own, 1200), "an owner freeze must end it");
    }

    /// FIRST-SIGHT: a one-use key admits the device whose redemption this
    /// device held first; one held later, though its recorder dates it
    /// earlier, is the surplus and displaces nothing.
    #[test]
    fn a_redemption_held_later_never_displaces_an_admitted_device() {
        let (a_kp, a) = gen_ed25519();
        let (b_kp, b) = gen_ed25519();
        let (_, j1) = gen_ed25519();
        let (_, j2) = gen_ed25519();
        let mesh = Mesh::new(&[a, b]);
        let (tok, rec) = mesh.key(Some(1), 50_000, false);
        let d = TempDir::new("first-sight");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&rec).unwrap();
        ps.insert_signed(&sign_ed(
            &a_kp,
            Object::Redeem { key_id: tok.key_id, device: j1, nonce: 1, at: 1050, proof: tok.sign_redemption(&j1, 1, 1050).unwrap() },
        ))
        .unwrap();
        let lapsed = |ps: &PersistentAccessStore| lapsed_key_joined_devices(ps.store(), Some(&a), ps.local_state(), &[j1, j2], 1100);
        assert!(lapsed(&ps).is_empty());
        ps.insert_signed(&sign_ed(
            &b_kp,
            Object::Redeem { key_id: tok.key_id, device: j2, nonce: 2, at: 1000, proof: tok.sign_redemption(&j2, 2, 1000).unwrap() },
        ))
        .unwrap();
        assert_eq!(lapsed(&ps), vec![(j2, KEY_USED_UP)], "the later-held redemption is the surplus");
    }

    /// A lost sight fails safe. A stamp lost between the append and its write
    /// reads as latest and displaces nobody, and reopening stamps it after
    /// every kept one. A salvaged local.json with no sights at all is
    /// restamped on open one by one in the object log's order.
    #[test]
    fn a_missing_sight_never_displaces_an_admitted_device() {
        let (a_kp, a) = gen_ed25519();
        let (b_kp, b) = gen_ed25519();
        let (_, j1) = gen_ed25519();
        let (_, j2) = gen_ed25519();
        let mesh = Mesh::new(&[a, b]);
        let (tok, rec) = mesh.key(Some(1), 50_000, false);
        let d = TempDir::new("lost-sight");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&rec).unwrap();
        for (kp, dev, nonce, at) in [(&a_kp, j1, 1u64, 1050u64), (&b_kp, j2, 2, 1000)] {
            ps.insert_signed(&sign_ed(
                kp,
                Object::Redeem { key_id: tok.key_id, device: dev, nonce, at, proof: tok.sign_redemption(&dev, nonce, at).unwrap() },
            ))
            .unwrap();
        }
        let lapsed = |ps: &PersistentAccessStore| lapsed_key_joined_devices(ps.store(), Some(&a), ps.local_state(), &[j1, j2], 1100);
        assert_eq!(lapsed(&ps), vec![(j2, KEY_USED_UP)]);
        // j2's stamp lost: it reads as latest.
        let j2_id = device_id(&j2);
        ps.update_local_settings(|l| l.redeem_sight.retain(|k, _| !k.ends_with(&j2_id))).unwrap();
        assert_eq!(lapsed(&ps), vec![(j2, KEY_USED_UP)], "a missing sight displaced an admitted device");
        drop(ps);
        let ps = PersistentAccessStore::open(&d.0).unwrap();
        assert_eq!(ps.local_state().redeem_sight.len(), 2, "reopening stamps the missing sight");
        assert_eq!(lapsed(&ps), vec![(j2, KEY_USED_UP)]);
        // A salvaged local.json with no sights: restamped one by one on open,
        // in the order the object log first held them (j1 first, though its
        // recorder dates it later), never by recorder time or hash.
        let mut ps = ps;
        ps.update_local_settings(|l| l.redeem_sight.clear()).unwrap();
        drop(ps);
        let ps = PersistentAccessStore::open(&d.0).unwrap();
        let sights: BTreeSet<u64> = ps.local_state().redeem_sight.values().copied().collect();
        assert_eq!(sights.len(), 2, "no ties");
        assert_eq!(lapsed(&ps), vec![(j2, KEY_USED_UP)], "the order this device first held them decides");
    }

    /// A floor jump (a device without a working clock learns a later
    /// credential-signed time) moves the kept `seen` stamps with it, so a
    /// device heard moments ago does not look silent for the whole jump.
    #[test]
    fn kept_seen_stamps_move_with_a_floor_jump() {
        let (a_kp, a) = gen_ed25519();
        let (_, j) = gen_ed25519();
        let mesh = Mesh::new(&[a]);
        let (tok, rec) = mesh.key(None, 2_000_000_000, true);
        let d = TempDir::new("floor-jump");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&rec).unwrap();
        ps.insert_signed(&sign_ed(
            &a_kp,
            Object::Redeem { key_id: tok.key_id, device: j, nonce: 1, at: 1000, proof: tok.sign_redemption(&j, 1, 1000).unwrap() },
        ))
        .unwrap();
        // No working clock and no floor yet: j heard at raw 5000.
        ps.record_seen(Some(&a), &BTreeMap::from([(j, 5_000)]), 5_000).unwrap();
        assert_eq!(ps.local_state().seen.get(&device_id(&j)), Some(&5_000));
        // A credential-signed time arrives: the effective clock jumps to it.
        let floor = 1_750_000_000u64;
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::KeyRevoke { key_id: [9u8; 8], at: floor })).unwrap();
        ps.record_seen(Some(&a), &BTreeMap::new(), 5_010).unwrap();
        // j was heard 10 s ago on either clock.
        assert_eq!(ps.local_state().seen.get(&device_id(&j)), Some(&(floor - 10)));
        // A member's record about j dated just after the jump does not count.
        ps.insert_signed(&sign_ed(&a_kp, Object::Left { device: j, at: floor - 5 })).unwrap();
        assert!(lapsed_key_joined_devices(ps.store(), Some(&a), ps.local_state(), &[j], 5_010).is_empty());
    }

    /// NO-COLLATERAL, through the real ingest path: a runner holds an owner
    /// shell grant to its key's group. A member's departure records about
    /// another runner of the same key reach it by gossip. Its own membership
    /// and the owner device's shell on it stay exactly as they were.
    #[test]
    fn another_runner_s_departure_changes_nothing_here() {
        let (o_kp, o) = gen_ed25519();
        let (m_kp, m) = gen_ed25519();
        let (_, y) = gen_ed25519();
        let (_, x) = gen_ed25519();
        let mesh = Mesh::new(&[o, m]);
        let (tok, key_rec) = mesh.key(None, 2_000_000_000, true);
        let d = TempDir::new("no-collateral");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&key_rec).unwrap();
        let t0 = 1_800_000_000u64;
        for (dev, nonce) in [(y, 1u64), (x, 2)] {
            ps.insert_signed(&sign_ed(
                &o_kp,
                Object::Redeem { key_id: tok.key_id, device: dev, nonce, at: t0, proof: tok.sign_redemption(&dev, nonce, t0).unwrap() },
            ))
            .unwrap();
        }
        ps.insert_signed(&sign_phrase(
            &mesh.phrase,
            Object::Grant(tunlion_objects::Grant { accounts: None,
                from: tunlion_objects::Grantee::Device(o),
                verb: tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Shell),
                target: tunlion_objects::Target::Group(tunlion_objects::test_group("ci")),
                until: None,
                intro: None,
            }),
        ))
        .unwrap();
        let now = t0 + 10 * EPHEMERAL_UNHEARD_SECS;
        let shell = tunlion_access::Ask::Use(tunlion_access::Verb::Shell);
        let view = |ps: &PersistentAccessStore| {
            let member = self_membership(ps.store(), &y, ps.local_state(), now).map(|m| matches!(m, SelfMembership::Key(_)));
            let v = crate::access_gate::decide_in(ps.store(), ps.local_state(), &y, &o, &shell, now);
            (member, v.allowed, v.reason)
        };
        let before = view(&ps);
        assert_eq!(before, (Some(true), true, tunlion_access::Reason::Grant));
        // Departure records about x: past, now, and a second signer.
        let lefts = [(&m_kp, t0 + 1), (&m_kp, now - 5), (&o_kp, now - 1)]
            .iter()
            .map(|(kp, at)| sign_ed(kp, Object::Left { device: x, at: *at }).encode())
            .collect();
        let msg = crate::access_store::GossipMsg::Objects { root: mesh.root, objects: lefts };
        ps.apply_gossip_with_live_seen(Some(&y), &m, msg, &BTreeMap::new(), now).unwrap();
        assert_eq!(ps.store().of_kind(Kind::Left).count(), 3);
        assert_eq!(view(&ps), before, "a departure of another runner changed this runner's access");
        // The control: x itself has left in this view.
        assert!(!lapsed_key_joined_devices(ps.store(), Some(&y), ps.local_state(), &[x], now).is_empty());
    }

    /// A departure record dated ahead of this device's clock is refused at
    /// ingest; one within the skew is held.
    #[test]
    fn a_future_dated_departure_is_refused_at_ingest() {
        let (m_kp, m) = gen_ed25519();
        let (_, adm) = gen_ed25519();
        let (_, j) = gen_ed25519();
        let mesh = Mesh::new(&[m, adm]);
        let d = TempDir::new("future-left");
        let mut ps = mesh.store(&d.0);
        let now = 1_800_000_000u64;
        let left = |at: u64| sign_ed(&m_kp, Object::Left { device: j, at }).encode();
        let msg = crate::access_store::GossipMsg::Objects {
            root: mesh.root,
            objects: vec![left(now + crate::access_store::LEFT_FUTURE_SKEW_SECS + 1), left(now + 3600), left(now + 10)],
        };
        ps.apply_gossip_with_live_seen(Some(&adm), &m, msg, &BTreeMap::new(), now).unwrap();
        let held: Vec<u64> = ps
            .store()
            .of_kind(Kind::Left)
            .filter_map(|(_, s)| match &s.object {
                Object::Left { at, .. } => Some(*at),
                _ => None,
            })
            .collect();
        assert_eq!(held, vec![now + 10]);
    }

    /// SLEEP-SAFE: the watch starts again after a gap in the ticks (a wake
    /// from sleep), when the clock goes back, and while signaling is down.
    #[test]
    fn the_watch_starts_again_on_waking_and_while_offline() {
        assert_eq!(next_watch_start(100, None, 1000, false), 100, "first tick: the start stands");
        assert_eq!(next_watch_start(100, Some(990), 1000, false), 100, "a normal tick");
        assert_eq!(next_watch_start(100, Some(1000 - WATCH_GAP_SECS - 1), 1000, false), 1000, "woke from sleep");
        assert_eq!(next_watch_start(100, Some(2000), 1000, false), 1000, "the clock went back");
        assert_eq!(next_watch_start(100, Some(990), 1000, true), 1000, "signaling is down");
    }

    /// REFUSAL is not silence: a device that proved its key on a link entry
    /// here, live or not, counts as heard; the stamp outlives the entry.
    #[test]
    fn an_attempting_device_is_not_due_for_departure() {
        let (a_kp, a) = gen_ed25519();
        let (_, j) = gen_ed25519();
        let mesh = Mesh::new(&[a]);
        let (tok, rec) = mesh.key(None, 1_000_000, true);
        let d = TempDir::new("attempt");
        let mut ps = mesh.store(&d.0);
        ps.insert_signed(&rec).unwrap();
        ps.insert_signed(&sign_ed(
            &a_kp,
            Object::Redeem { key_id: tok.key_id, device: j, nonce: 1, at: 1000, proof: tok.sign_redemption(&j, 1, 1000).unwrap() },
        ))
        .unwrap();
        let later = 1000 + 10 * EPHEMERAL_UNHEARD_SECS;
        let start = later - EPHEMERAL_UNHEARD_SECS;
        let none = BTreeMap::new();
        assert_eq!(due_ephemeral_departures(ps.store(), &a, ps.local_state(), &none, start, later), vec![j]);
        // An attempt from j that proved its key, the link retired 15 s
        // later: j still counts as heard for the whole window from then.
        let window = EPHEMERAL_UNHEARD_SECS;
        let mut seen = BTreeMap::new();
        note_attempts([j], later, &mut seen);
        note_attempts(std::iter::empty(), later + 15, &mut seen);
        assert_eq!(seen.get(&j), Some(&later));
        let due_at = |now: u64| due_ephemeral_departures(ps.store(), &a, ps.local_state(), &seen, start, now);
        assert!(due_at(later + 15).is_empty(), "retiring the link erased the attempt");
        assert!(due_at(later + window - 1).is_empty(), "heard for the whole window from the attempt");
        assert_eq!(due_at(later + window), vec![j], "and due once the window from the attempt has passed");
        // A member never records its own departure.
        assert!(due_ephemeral_departures(ps.store(), &j, ps.local_state(), &none, start, later).is_empty());
    }

    #[test]
    fn channels_need_more_than_the_key_id_or_fingerprint() {
        let (_a_kp, a) = gen_ed25519();
        let mesh = Mesh::new(&[a]);
        let (tok, _) = mesh.key(None, 20_000, false);
        let public = tok.public_key().unwrap();
        // The key's channel depends on the public key, not only the key ID.
        assert_ne!(authkey_channel(&tok.key_id, &public), authkey_channel(&tok.key_id, &[0u8; 32]));
        // The mesh channel depends on the genesis signature: a store holding a
        // different genesis for the same root cannot be built without the
        // owner key, and a store with no genesis has no channel.
        let d = TempDir::new("chan");
        let ps = mesh.store(&d.0);
        let ch = mesh_channel(ps.store()).unwrap();
        assert!(mesh_channel(&Store::new(mesh.root)).is_none());
        let mut plain = Sha256::new();
        plain.update(MESH_CHANNEL_DOMAIN);
        plain.update(mesh.root);
        assert_ne!(ch, hex::encode(plain.finalize()), "the channel is not computable from the fingerprint");
    }

    #[test]
    fn revoked_keys_close_their_channel_and_hellos_learn_nothing_about_devices() {
        let (adm_kp, adm) = gen_ed25519();
        let (gone_kp, gone) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let d = TempDir::new("quiet");
        let mut ps = mesh.store(&d.0);
        let (tok, rec) = mesh.key(None, 20_000, false);
        ps.insert_signed(&rec).unwrap();
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::Remove { device: gone })).unwrap();
        let mut state = AdmitterState::default();
        // A hello for a removed device gets an ordinary challenge: the
        // refusal comes only after the device proves the token and its key.
        let ch = state.handle_hello(&ps, &adm, "h", &make_hello_msg(&tok, &gone).unwrap(), 1000);
        assert_eq!(ch["type"], AUTHKEY_CHALLENGE_TYPE);
        let (deny, _) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&gone_kp, &gone), "g", 1000);
        assert_eq!(deny["reason"], "this device was removed from the mesh");
        // Revoked: the channel closes at the revocation time.
        assert_eq!(active_authkey_channels(ps.store(), Some(&adm), ps.local_state(), 1000).len(), 1);
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::KeyRevoke { key_id: tok.key_id, at: 1100 }))
            .unwrap();
        assert!(active_authkey_channels(ps.store(), Some(&adm), ps.local_state(), 1100).is_empty());
        // An unsigned hello learns nothing about the key's standing: it is
        // refused for its signature, not for the revocation; a signed one
        // hears the standing.
        let (_, dk) = gen_ed25519();
        let mut unsigned = make_hello_msg(&tok, &dk).unwrap();
        unsigned.as_object_mut().unwrap().remove("sig");
        let mut state = AdmitterState::default();
        let deny = state.handle_hello(&ps, &adm, "u", &unsigned, 1100);
        assert_eq!(deny["reason"], "this hello is not signed by the key", "{deny}");
        let deny = state.handle_hello(&ps, &adm, "s", &make_hello_msg(&tok, &dk).unwrap(), 1100);
        assert_ne!(deny["reason"], "this hello is not signed by the key", "{deny}");
        assert_ne!(deny["type"], AUTHKEY_CHALLENGE_TYPE, "{deny}");
    }

    #[test]
    fn a_store_holds_a_key_only_with_its_record_and_secret() {
        let (_, adm) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let d = TempDir::new("holds");
        let mut ps = mesh.store(&d.0);
        let (tok, rec) = mesh.key(None, 20_000, false);
        assert!(!store_holds_key(ps.store(), &tok), "no record yet");
        ps.insert_signed(&rec).unwrap();
        assert!(store_holds_key(ps.store(), &tok));
        // The key ID alone, with another secret, is not this key.
        assert!(!store_holds_key(ps.store(), &AuthKeyToken::from_parts(tok.key_id, [0x42; 16])));
        // A record naming another mesh's key (its ID and public key, written
        // here by this mesh's owner) does not make this the key's mesh.
        let other = Mesh::new(&[adm]);
        let foreign = AuthKeyToken::generate(&other.root).unwrap();
        let copy = sign_phrase(
            &mesh.phrase,
            Object::AuthKey {
                key_id: foreign.key_id,
                public: foreign.public_key().unwrap(),
                groups: vec![tunlion_objects::test_group("ci")],
                uses: None,
                expires: 20_000,
                ephemeral: false,
                own: false,
                name: None,
            },
        );
        ps.insert_signed(&copy).unwrap();
        assert!(!store_holds_key(ps.store(), &foreign));
    }

    #[test]
    fn a_removed_device_is_not_already_a_member() {
        let (_adm_kp, adm) = gen_ed25519();
        let (_, gone) = gen_ed25519();
        let mesh = Mesh::new(&[adm, gone]);
        let d = TempDir::new("member");
        let mut ps = mesh.store(&d.0);
        let (tok, rec) = mesh.key(None, 20_000, false);
        ps.insert_signed(&rec).unwrap();
        // The owner device is a member of the key's mesh.
        assert!(already_member_of_key_mesh(ps.store(), &adm, ps.local_state(), &tok, 1000));
        // A device that holds the store but is not enrolled is not.
        let (_, stranger) = gen_ed25519();
        assert!(store_holds_key(ps.store(), &tok));
        assert!(!already_member_of_key_mesh(ps.store(), &stranger, ps.local_state(), &tok, 1000));
        // An enrolled device is, until it is removed.
        assert!(already_member_of_key_mesh(ps.store(), &gone, ps.local_state(), &tok, 1000));
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::Remove { device: gone })).unwrap();
        assert!(!already_member_of_key_mesh(ps.store(), &gone, ps.local_state(), &tok, 1000));
    }

    #[test]
    fn outstanding_challenges_are_bounded_per_key() {
        let (_adm_kp, adm) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let d = TempDir::new("cap");
        let mut ps = mesh.store(&d.0);
        let (tok, rec) = mesh.key(None, 20_000, false);
        ps.insert_signed(&rec).unwrap();
        let mut state = AdmitterState::default();
        for i in 0..MAX_CHALLENGES_PER_KEY {
            let (_, dk) = gen_ed25519();
            let ch = state.handle_hello(&ps, &adm, &format!("p{i}"), &make_hello_msg(&tok, &dk).unwrap(), 1000);
            assert_eq!(ch["type"], AUTHKEY_CHALLENGE_TYPE);
        }
        let (_, dk) = gen_ed25519();
        // Knowing the key ID is not enough to take a slot: an unsigned hello,
        // or one signed with another secret, is refused and holds nothing.
        let mut unsigned = make_hello_msg(&tok, &dk).unwrap();
        unsigned.as_object_mut().unwrap().remove("sig");
        let wrong = AuthKeyToken::from_parts(tok.key_id, [0x42; 16]);
        for (pid, msg) in [("u1", unsigned), ("u2", make_hello_msg(&wrong, &dk).unwrap())] {
            let deny = state.handle_hello(&ps, &adm, pid, &msg, 1000);
            assert_eq!(deny["reason"], "this hello is not signed by the key", "{deny}");
        }
        let busy = state.handle_hello(&ps, &adm, "extra", &make_hello_msg(&tok, &dk).unwrap(), 1000);
        assert_eq!(busy["reason"], BUSY_REASON);
        // They expire with their TTL, and the slot frees.
        let ok = state.handle_hello(&ps, &adm, "extra", &make_hello_msg(&tok, &dk).unwrap(), 1000 + CHALLENGE_TTL_SECS + 1);
        assert_eq!(ok["type"], AUTHKEY_CHALLENGE_TYPE);
    }

    /// A joiner is handed its own key's record and the other keys of its
    /// groups (members of one group see each other, the owner's rule), at the
    /// join and by gossip alike, and no key of another group.
    #[test]
    fn a_key_joined_device_holds_its_keys_record_and_is_shown_only_its_groups_keys() {
        let (adm_kp, adm) = gen_ed25519();
        let (j_kp, j) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let d = TempDir::new("vis");
        let mut ps = mesh.store(&d.0);
        let (tok, rec) = mesh.key(None, 20_000, false);
        let (_mate, mate_rec) = mesh.key(None, 20_000, false);
        let (_other, other_rec) = mesh.key_in("other", None, 20_000, false);
        ps.insert_signed(&rec).unwrap();
        ps.insert_signed(&mate_rec).unwrap();
        ps.insert_signed(&other_rec).unwrap();
        let mut state = AdmitterState::default();
        let (ack, root) = redeem(&mut state, &mut ps, (&adm_kp, &adm), &tok, (&j_kp, &j), "v", 1000);
        assert_eq!(ack["type"], AUTHKEY_ACK_TYPE, "{ack}");
        let dj = TempDir::new("vis-j");
        apply_redeem_ack(&dj.0, &j, &root.unwrap(), &ack, 1001).unwrap();
        let js = PersistentAccessStore::open(&dj.0).unwrap();
        let held: Vec<Hash> = js.store().of_kind(Kind::AuthKey).map(|(h, _)| *h).collect();
        assert!(held.contains(&rec.hash()), "the redeemed key's record");
        assert!(held.contains(&mate_rec.hash()), "its group's other key");
        assert!(!held.contains(&other_rec.hash()), "no key of another group");
        // The same rule holds for gossip to that device.
        let scope = crate::access_store::GossipPeerScope::KeyJoined(j);
        let shown = crate::access_store::visible_hashes(ps.store(), scope);
        assert!(shown.contains(&rec.hash()));
        assert!(shown.contains(&mate_rec.hash()), "another key of its group");
        assert!(!shown.contains(&other_rec.hash()), "a key of another group");
    }

    /// Two members of different groups are hidden from each other until the
    /// owner's grant names both: then each is shown the other's key record
    /// and redemption (so its access mesh counts the other and admits its
    /// link), and no other member of that group. 2027-01-01 agent demo: two
    /// key-joined devices refused each other with an owner grant between
    /// them ("fleet-hello ... refused: another owner's device").
    #[test]
    fn an_owner_grant_shows_two_members_of_different_groups_to_each_other() {
        let (adm_kp, adm) = gen_ed25519();
        let (j_kp, j) = gen_ed25519();
        let (k_kp, k) = gen_ed25519();
        let (x_kp, x) = gen_ed25519();
        let mesh = Mesh::new(&[adm]);
        let d = TempDir::new("vis-grant");
        let mut ps = mesh.store(&d.0);
        let (agents, agents_rec) = mesh.key_in("agents", None, 20_000, false);
        let (servers, servers_rec) = mesh.key_in("servers", None, 20_000, false);
        ps.insert_signed(&agents_rec).unwrap();
        ps.insert_signed(&servers_rec).unwrap();
        let mut state = AdmitterState::default();
        for (tok, (kp, dk), pid) in [(&agents, (&j_kp, &j), "j"), (&servers, (&k_kp, &k), "k"), (&servers, (&x_kp, &x), "x")] {
            let (ack, _) = redeem(&mut state, &mut ps, (&adm_kp, &adm), tok, (kp, dk), pid, 1000);
            assert_eq!(ack["type"], AUTHKEY_ACK_TYPE, "{ack}");
        }
        let redeem_of = |ps: &PersistentAccessStore, dev: &DeviceKey| -> Hash {
            ps.store()
                .iter()
                .find(|(_, s)| matches!(&s.object, Object::Redeem { device, .. } if device == dev))
                .map(|(h, _)| *h)
                .expect("a redemption")
        };
        let (rk, rx) = (redeem_of(&ps, &k), redeem_of(&ps, &x));
        let to_j = crate::access_store::GossipPeerScope::KeyJoined(j);
        let shown = crate::access_store::visible_hashes(ps.store(), to_j);
        assert!(!shown.contains(&servers_rec.hash()) && !shown.contains(&rk), "another group stays hidden");
        // The owner grants j a shell on k.
        let grant = tunlion_objects::Grant {
            from: tunlion_objects::Grantee::Device(j),
            verb: tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Shell),
            target: tunlion_objects::Target::Device(k),
            until: None,
            intro: None,
            accounts: None,
        };
        ps.insert_signed(&sign_phrase(&mesh.phrase, Object::Grant(grant))).unwrap();
        let shown = crate::access_store::visible_hashes(ps.store(), to_j);
        assert!(shown.contains(&servers_rec.hash()) && shown.contains(&rk), "j is shown k's membership");
        assert!(!shown.contains(&rx), "and no other member of k's group");
        let to_k = crate::access_store::GossipPeerScope::KeyJoined(k);
        let shown = crate::access_store::visible_hashes(ps.store(), to_k);
        assert!(shown.contains(&agents_rec.hash()) && shown.contains(&redeem_of(&ps, &j)), "k, the target, is shown j's");
        let to_x = crate::access_store::GossipPeerScope::KeyJoined(x);
        assert!(!crate::access_store::visible_hashes(ps.store(), to_x).contains(&agents_rec.hash()), "x is not named by the grant");
    }

    /// Which grant relates two members of different groups is the engine's
    /// one answer (`Engine::grant_relates`), so gossip shows them to each
    /// other only while that grant counts: an approved answer to the agent's
    /// request relates them as a grant does, and a revoked grant, a
    /// grant past its end, or one whose signing credential the owner removed
    /// relates nobody. (A second, looser reading of "owner grant" missed the
    /// answer and kept revealing after a revoke, an end or a `CredRm`.)
    #[test]
    fn only_a_live_owner_grant_or_approved_answer_shows_two_groups_to_each_other() {
        const NOW: u64 = 5_000;
        let shell = |j: DeviceKey, k: DeviceKey, until: Option<u64>| tunlion_objects::Grant {
            from: tunlion_objects::Grantee::Device(j),
            verb: tunlion_objects::GrantVerb::Use(tunlion_objects::Verb::Shell),
            target: tunlion_objects::Target::Device(k),
            until,
            intro: None,
            accounts: None,
        };
        let sign_kp = |kp: &Ed25519KeyPair, obj: Object| {
            let pk = PublicKey::ed25519(kp.public_key().as_ref().try_into().unwrap());
            Signed::sign(obj, pk, |m| kp.sign(m).as_ref().to_vec())
        };
        // Two members, j (agents) and k (servers), and what j is shown of k.
        struct Two {
            _d: TempDir,
            mesh: Mesh,
            ps: PersistentAccessStore,
            j: DeviceKey,
            j_kp: Ed25519KeyPair,
            k: DeviceKey,
            k_kp: Ed25519KeyPair,
            k_records: [Hash; 2],
        }
        let two = |tag: &str| {
            let (adm_kp, adm) = gen_ed25519();
            let (j_kp, j) = gen_ed25519();
            let (k_kp, k) = gen_ed25519();
            let mesh = Mesh::new(&[adm]);
            let d = TempDir::new(tag);
            let mut ps = mesh.store(&d.0);
            let (agents, agents_rec) = mesh.key_in("agents", None, 20_000, false);
            let (servers, servers_rec) = mesh.key_in("servers", None, 20_000, false);
            ps.insert_signed(&agents_rec).unwrap();
            ps.insert_signed(&servers_rec).unwrap();
            let mut state = AdmitterState::default();
            for (tok, (kp, dk), pid) in [(&agents, (&j_kp, &j), "j"), (&servers, (&k_kp, &k), "k")] {
                let (ack, _) = redeem(&mut state, &mut ps, (&adm_kp, &adm), tok, (kp, dk), pid, 1000);
                assert_eq!(ack["type"], AUTHKEY_ACK_TYPE, "{ack}");
            }
            let rk = ps.store().iter().find(|(_, s)| matches!(&s.object, Object::Redeem { device, .. } if *device == k)).map(|(h, _)| *h).unwrap();
            Two { _d: d, mesh, ps, j, j_kp, k, k_kp, k_records: [servers_rec.hash(), rk] }
        };
        let sees_k = |t: &Two, now: u64| {
            let shown = crate::access_store::visible_hashes_at(t.ps.store(), None, crate::access_store::GossipPeerScope::KeyJoined(t.j), now);
            t.k_records.iter().all(|h| shown.contains(h))
        };

        // A grant past its end relates nobody; before its end it does.
        let mut t = two("vis-end");
        t.ps.insert_signed(&sign_phrase(&t.mesh.phrase, Object::Grant(shell(t.j, t.k, Some(4_000))))).unwrap();
        assert!(sees_k(&t, 3_000), "before its end");
        assert!(!sees_k(&t, NOW), "a grant past its end");

        // A revoked grant relates nobody.
        let mut t = two("vis-revoke");
        let g = sign_phrase(&t.mesh.phrase, Object::Grant(shell(t.j, t.k, None)));
        t.ps.insert_signed(&g).unwrap();
        assert!(sees_k(&t, NOW));
        t.ps.insert_signed(&sign_phrase(&t.mesh.phrase, Object::Revoke { grant: g.hash() })).unwrap();
        assert!(!sees_k(&t, NOW), "a revoked grant");

        // A grant signed by a credential the owner removed relates nobody.
        let mut t = two("vis-credrm");
        let (c_kp, c) = gen_ed25519();
        let key = PublicKey::ed25519(c);
        t.ps.insert_signed(&sign_phrase(&t.mesh.phrase, Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: key.clone(), label: "c".into(), held_on: Some(gen_ed25519().1) },
        }))
        .unwrap();
        t.ps.insert_signed(&sign_kp(&c_kp, Object::Grant(shell(t.j, t.k, None)))).unwrap();
        assert!(sees_k(&t, NOW), "a grant signed by a live owner credential");
        t.ps.insert_signed(&sign_phrase(&t.mesh.phrase, Object::CredRm { key, keep: vec![] })).unwrap();
        assert!(!sees_k(&t, NOW), "its credential removed");

        // The agent asks for a shell on k and it is approved: by k's own key
        // (a key-joined target answers for itself; the owner's answer counts
        // only for one of the owner's own devices, `requests::answer_from`,
        // and such a device is shown to every member anyway). The approved
        // answer relates them as a grant does.
        let mut t = two("vis-answer");
        let req = sign_kp(&t.j_kp, Object::Request { grant: shell(t.j, t.k, Some(NOW + 3_600)), at: NOW - 10, note: None });
        t.ps.insert_signed(&req).unwrap();
        assert!(!sees_k(&t, NOW), "an ask alone relates nobody");
        let answer = Object::Answer { request: req.hash(), scope: Some(shell(t.j, t.k, Some(NOW + 3_600))) };
        t.ps.insert_signed(&sign_phrase(&t.mesh.phrase, answer.clone())).unwrap();
        assert!(!sees_k(&t, NOW), "an answer the request engine does not count relates nobody");
        t.ps.insert_signed(&sign_kp(&t.k_kp, answer)).unwrap();
        let rows = crate::access_store::request_rows(t.ps.store(), &t.j, t.ps.local_state(), NOW);
        assert!(rows.iter().all(|r| matches!(r.state, tunlion_access::requests::RequestState::Accepted { .. })), "the target's own answer counts");
        assert!(sees_k(&t, NOW), "an approved answer relates them");
    }
}
