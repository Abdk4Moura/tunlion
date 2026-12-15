//! Owner-proof CLI: `tunlion setup`, `tunlion owner`, and `tunlion pending`
//! (docs/design-access.md sections 4 and 7, CONTRACT.md A2, A3, and A11).
//!
//! Functional core, imperative shell:
//! - Pure batch decoding, object summary rendering, credential liveness /
//!   phrase-until-passkey checks, and WebAuthn assertion verification.
//! - Imperative I/O isolated to `<config_dir>/access/` (`pending.json`,
//!   `owner-device.pkcs8`, `webauthn-counters.json`) and `PersistentAccessStore`.
//! - The 12-word recovery phrase is never written to `config_dir` and never
//!   logged or printed in `--json`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use filament_peerloop::access_store::{
    AccessLock, DEFAULT_JOIN_CODE_TTL_SECS, HISTORY_DENIED_CAP, MAX_MESH_JOIN_BUNDLE_BYTES,
    MAX_OWN_HISTORY_ENTRIES, MeshJoinCode, PersistentAccessStore, activate_from_join_bundle,
    bridge_store, cred_id, device_id, effective_now, hash_id, mesh_join_bundle_sealed_len,
    mesh_join_ack_mac, mesh_join_challenge_mac, mesh_join_device_signing_bytes, mesh_join_proof_mac,
    now_utc_secs,
    is_owner_enrolled, open_mesh_join_bundle, parse_device_id, repair_store, seal_mesh_join_bundle,
    verify_mesh_join_challenge_mac, verify_mesh_join_proof,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunlion_access::{DeclState, Engine, Signer as AccessSigner};
use tunlion_objects::{
    Alg, BatchItem, CredKind, Credential, DeviceKey, Grant, GrantVerb, Grantee, Hash, Inserted,
    Kind, Object, Prefix, PublicKey, Signed, Store, Target, Verb, cbor, owner_fingerprint,
};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::webauthn::{self, Assertion, RelyingParty, UserCheck};
use tunlion_owner_proof::{OwnerVerifier, batch, challenge};
use zeroize::Zeroizing;

use crate::cli_def::{OwnerAction, OwnerAuthArgs, PendingAction};
use crate::exit_codes::{ExitKind, err};
use crate::net::{self, Ev};
use crate::platform::SecretFile;
use crate::policy::interactive_allowed;
use crate::{bail_usage, ui};

const ACCESS_DIR: &str = "access";
const OWNER_DEVICE_KEY_FILE: &str = "owner-device.pkcs8";
const PENDING_FILE: &str = "pending.json";
const WEBAUTHN_COUNTERS_FILE: &str = "webauthn-counters.json";

const DEFAULT_FAIL_CLOSED_WINDOW_SECS: u64 = 86_400;

/// Shown after `setup --phrase-out`: the file is the root of the mesh.
pub(crate) const PHRASE_OUT_NOTICE: &str = "  Copy the phrase to paper or a password manager now, then delete that file: whoever reads it can sign as you, for every device.";

// ---- Pure Core --------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Posture {
    Files,
    Folders,
    Shell,
}

impl Posture {
    pub(crate) fn parse(s: &str) -> Result<Posture> {
        match s.trim().to_ascii_lowercase().as_str() {
            "files" | "1" => Ok(Posture::Files),
            "folders" | "files-and-folders" | "2" => Ok(Posture::Folders),
            "shell" | "everything" | "3" => Ok(Posture::Shell),
            other => bail_usage!("unknown posture '{other}': choose files, folders, or shell"),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Posture::Files => "files",
            Posture::Folders => "folders",
            Posture::Shell => "shell",
        }
    }

    pub(crate) fn verbs(self) -> Vec<Verb> {
        match self {
            Posture::Files => vec![Verb::Files],
            Posture::Folders => vec![Verb::Files, Verb::Folders],
            Posture::Shell => vec![Verb::Files, Verb::Folders, Verb::Shell],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingEntry {
    pub(crate) queued_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) queued_by_name: Option<String>,
    pub(crate) kind: String,
    pub(crate) body_cbor_hex: String,
    /// Context shown at review, never signed (for example what a joining
    /// device said its name was). Self-declared by whoever queued it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
    /// When it was queued (unix seconds), shown at review as its age.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) queued_at: Option<u64>,
}

/// What a reviewer reads under a pending item: its note, and how long ago it
/// was queued (a join enrolment queued a day ago may name a code long expired).
pub(crate) fn pending_note(e: &PendingEntry, now: u64) -> Option<String> {
    let age = e.queued_at.map(|t| format!("queued {}", format_last_heard_ago(t.max(1), now)));
    match (e.note.as_deref(), age) {
        (Some(n), Some(a)) => Some(format!("{n}; {a}")),
        (Some(n), None) => Some(n.to_string()),
        (None, a) => a,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BatchPlan {
    pub(crate) items: Vec<BatchItem>,
    pub(crate) queuers: Vec<Option<String>>,
    pub(crate) notes: Vec<Option<String>>,
    pub(crate) batch_object: Object,
    pub(crate) needs_review: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WebAuthnAssertionInput {
    /// 33-byte SEC1 compressed P-256 public key in hex (66 hex chars).
    pub(crate) public_key: String,
    /// Base64url (no padding) WebAuthn authenticatorData bytes.
    pub(crate) authenticator_data: String,
    /// Base64url (no padding) WebAuthn clientDataJSON bytes.
    pub(crate) client_data_json: String,
    /// Base64url (no padding) ASN.1 DER ECDSA signature bytes.
    pub(crate) signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CredentialSummary {
    pub(crate) kind: CredKind,
    pub(crate) rank: u8,
    pub(crate) label: String,
    pub(crate) key: PublicKey,
    pub(crate) key_hex: String,
    pub(crate) alg: &'static str,
    pub(crate) held_on: Option<String>,
    pub(crate) live: bool,
    pub(crate) removed: bool,
    /// live, removed, cut, "declarations disagree" or "waiting for its own
    /// declaration".
    pub(crate) state: &'static str,
}

pub(crate) fn decode_hex_32(s: &str, label: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(s.trim()).with_context(|| format!("invalid hex for {label}"))?;
    if raw.len() != 32 {
        bail_usage!("{label} must be 32 bytes (64 hex chars), got {} bytes", raw.len());
    }
    Ok(raw.try_into().expect("checked length 32"))
}

pub(crate) fn decode_p256_compressed_hex(s: &str, label: &str) -> Result<[u8; 33]> {
    let raw = hex::decode(s.trim()).with_context(|| format!("invalid hex for {label}"))?;
    if raw.len() != 33 {
        bail_usage!("{label} must be 33-byte SEC1 compressed P-256 hex (66 hex chars), got {} bytes", raw.len());
    }
    webauthn::public_key(&raw).map_err(|e| err(ExitKind::Usage, format!("{label}: {e}")))?;
    Ok(raw.try_into().expect("checked length 33"))
}

/// The owner credential `input` names among `creds`: its full key hex, its
/// label, or (only when `prefix_ok`: a person is at the prompt, as for
/// `enrol`) a unique prefix of its key, at least 8 hex characters. A removed
/// credential's label does not count. A label or prefix that matches more
/// than one credential is refused, and so is a hex-looking label that is also
/// another credential's prefix: the candidates are listed by label. Pure.
pub(crate) fn resolve_cred(input: &str, creds: &[CredentialSummary], prefix_ok: bool) -> Result<PublicKey> {
    let t = input.trim();
    if t.len() == 64 || t.len() == 66 {
        if let Ok(pk) = decode_cred_public_key_hex(t) {
            return Ok(pk);
        }
    }
    let by_label: Vec<&CredentialSummary> = creds.iter().filter(|c| !c.removed && c.label == t).collect();
    let lower = t.to_ascii_lowercase();
    let hexish = lower.len() >= 8 && lower.chars().all(|c| c.is_ascii_hexdigit());
    let by_prefix: Vec<&CredentialSummary> =
        if hexish { creds.iter().filter(|c| c.key_hex.starts_with(&lower)).collect() } else { Vec::new() };
    if !prefix_ok && by_label.is_empty() && !by_prefix.is_empty() {
        bail_usage!("'{t}' is part of a key: without a person at the prompt, give the credential's label or its full key");
    }
    let mut hits = by_label;
    if prefix_ok || hits.is_empty() {
        for c in by_prefix {
            if !hits.iter().any(|h| h.key == c.key) {
                hits.push(c);
            }
        }
    }
    match hits.as_slice() {
        [one] => Ok(one.key.clone()),
        [] => bail_usage!(
            "no owner credential '{t}' here: give its label, its full key, or at a prompt at least 8 hex characters of it (`tunlion owner list` shows them)"
        ),
        many => bail_usage!(
            "'{t}' matches {} owner credentials: {}; name one of them",
            many.len(),
            crate::access_target::name_candidates(&many.iter().map(|c| (c.label.clone(), c.key_hex.clone())).collect::<Vec<_>>())
        ),
    }
}

/// How a hint names the owner credential with key `key_hex` and label
/// `label` so `owner remove` takes it as typed: its label when no other live
/// credential has that label, else its full key (a prefix needs a person at
/// the prompt). `creds` may or may not include the credential itself. Pure.
pub(crate) fn cred_word(creds: &[CredentialSummary], key_hex: &str, label: &str) -> String {
    if creds.iter().any(|c| !c.removed && c.label == label && c.key_hex != key_hex) {
        key_hex.to_string()
    } else {
        crate::refusal::word(label)
    }
}

pub(crate) fn decode_cred_public_key_hex(s: &str) -> Result<PublicKey> {
    let raw = hex::decode(s.trim()).context("invalid credential public key hex")?;
    match raw.len() {
        32 => Ok(PublicKey { alg: Alg::Ed25519, key: raw }),
        33 => {
            webauthn::public_key(&raw).map_err(|e| err(ExitKind::Usage, format!("invalid P-256 key: {e}")))?;
            Ok(PublicKey { alg: Alg::P256, key: raw })
        }
        other => bail_usage!(
            "credential key must be 32 bytes (Ed25519) or 33 bytes (SEC1 compressed P-256), got {other} bytes"
        ),
    }
}

pub(crate) fn build_pending_entry(
    obj: &Object,
    queued_by: DeviceKey,
    queued_by_name: Option<String>,
) -> Result<PendingEntry> {
    let kind = obj.kind();
    batch::batchable(kind).map_err(|e| err(ExitKind::Denied, e.to_string()))?;
    let body_bytes = cbor::encode(&obj.body());
    Ok(PendingEntry {
        queued_by: device_id(&queued_by),
        queued_by_name,
        kind: kind.name().to_string(),
        body_cbor_hex: hex::encode(body_bytes),
        note: None,
        queued_at: Some(now_utc_secs()),
    })
}

pub(crate) fn decode_pending_entry(entry: &PendingEntry) -> Result<BatchItem> {
    let queued_by = parse_device_id(&entry.queued_by)
        .ok_or_else(|| anyhow!("corrupt pending entry: invalid queued_by '{}'", entry.queued_by))?;
    let kind = Kind::parse(&entry.kind)
        .ok_or_else(|| anyhow!("corrupt pending entry: unknown kind '{}'", entry.kind))?;
    batch::batchable(kind).map_err(|e| err(ExitKind::Denied, e.to_string()))?;
    let raw_body = hex::decode(&entry.body_cbor_hex)
        .with_context(|| format!("corrupt pending entry for kind '{}': bad body hex", entry.kind))?;
    let val = cbor::decode(&raw_body)
        .map_err(|r| anyhow!("corrupt pending entry for kind '{}': {}", entry.kind, r.as_str()))?;
    if cbor::encode(&val) != raw_body {
        bail!("corrupt pending entry for kind '{}': noncanonical CBOR body", entry.kind);
    }
    let object = Object::from_body(kind, &val)
        .map_err(|r| anyhow!("corrupt pending entry for kind '{}': {}", entry.kind, r.as_str()))?;
    Ok(BatchItem { queued_by, object })
}

pub(crate) fn build_batch_plan(
    entries: &[PendingEntry],
    confirming_device: &DeviceKey,
) -> Result<BatchPlan> {
    let mut items = Vec::with_capacity(entries.len());
    let mut queuers = Vec::with_capacity(entries.len());
    let mut notes = Vec::with_capacity(entries.len());
    for e in entries {
        items.push(decode_pending_entry(e)?);
        queuers.push(e.queued_by_name.clone());
        notes.push(pending_note(e, now_utc_secs()));
    }
    let batch_object = batch::batch(&items).map_err(|e| match e {
        tunlion_owner_proof::Error::BatchCredential => err(ExitKind::Denied, e.to_string()),
        tunlion_owner_proof::Error::BatchEmpty | tunlion_owner_proof::Error::BatchDuplicate => {
            err(ExitKind::Usage, e.to_string())
        }
        other => anyhow!(other),
    })?;
    let needs_review = batch::needs_review(&items, confirming_device);
    Ok(BatchPlan { items, queuers, notes, batch_object, needs_review })
}

/// One line for an object on a confirming screen, safe to print (see
/// [`crate::access_target::shown`]).
/// What the Touch ID prompt names for `obj`: the action itself, so one touch
/// never approves something the person did not read. A join key names its
/// groups, uses and end (`auth_keys::key_reason`); every other object its
/// description, cleaned. Pure but for the local time zone.
pub(crate) fn touch_reason(obj: &Object) -> String {
    let name = match obj {
        Object::Enrol { device, until: None, name } => name.clone().or_else(|| crate::access_target::petname_of(device)),
        _ => None,
    };
    touch_reason_named(obj, name.as_deref())
}

/// [`touch_reason`] with the enrolled device's name already looked up.
fn touch_reason_named(obj: &Object, name: Option<&str>) -> String {
    match obj {
        Object::AuthKey { groups, uses, expires, ephemeral, .. } => {
            crate::auth_keys::key_reason(groups, *uses, *expires, *ephemeral)
        }
        // A join ask's approval: the prompt names the device in words, as
        // the card did (one title for every surface).
        Object::Enrol { device, until: None, .. } => crate::join_mine_cmd::title_from(device, name),
        other => describe_object(other),
    }
}

/// Sign `object` with this Mac's Touch ID key, the prompt naming it
/// ([`touch_reason`]).
pub(crate) fn sign_object_named(config_dir: &Path, object: Object, verifier: &OwnerVerifier) -> Result<Signed> {
    let reason = touch_reason(&object);
    crate::touchid::sign_object_for(config_dir, object, verifier, &reason)
}

pub(crate) fn describe_object(obj: &Object) -> String {
    crate::access_target::shown(&describe_object_raw(obj))
}

fn describe_object_raw(obj: &Object) -> String {
    let short_dev = |dk: &DeviceKey| -> String {
        let h = device_id(dk);
        h[..8].to_string()
    };
    let short_hash = |h: &Hash| -> String {
        let s = hash_id(h);
        s[..10].to_string()
    };
    let fmt_grantee = |g: &Grantee| -> String {
        match g {
            Grantee::Device(d) => short_dev(d),
            Grantee::Group(name) => format!("group:{name}"),
            Grantee::All => "everyone".to_string(),
            Grantee::Mesh(m) => format!("mesh:{}", short_hash(m)),
        }
    };
    let fmt_target = |t: &Target| -> String {
        match t {
            Target::Device(d) => short_dev(d),
            Target::All => "all-devices".to_string(),
            Target::Group(name) => format!("group:{name}"),
            Target::Service(d, svc) => format!("{}/{svc}", short_dev(d)),
            Target::ServiceGroup(name) => format!("svcgroup:{name}"),
        }
    };
    let fmt_verb = |v: &GrantVerb| -> String {
        match v {
            GrantVerb::Use(Verb::Files) => "files".to_string(),
            GrantVerb::Use(Verb::Folders) => "folders".to_string(),
            GrantVerb::Use(Verb::Shell) => "shell".to_string(),
            GrantVerb::Connect => "connect".to_string(),
            GrantVerb::Route(p) => format!("route:{}/{}", p.addr(), p.len()),
        }
    };
    let fmt_until = |u: Option<u64>| -> String {
        match u {
            Some(ts) => format!("until {ts}"),
            None => "until revoked".to_string(),
        }
    };
    match obj {
        Object::Genesis { cred } => format!("genesis {} ({})", cred.label, cred_kind_name(cred.kind)),
        Object::Mesh { window, until } => {
            format!("mesh window {window}s ({})", fmt_until(*until))
        }
        Object::MeshName { name, .. } => format!("name this mesh '{name}' (devices answer as <device>.{name})"),
        Object::CredAdd { cred } => format!("add credential {} ({})", cred.label, cred_kind_name(cred.kind)),
        Object::CredRm { key, keep } if keep.is_empty() => format!("remove credential {}", cred_id(key)),
        Object::CredRm { key, keep } => format!(
            "remove credential {}, keeping {}",
            cred_id(key),
            keep.iter().map(cred_id).collect::<Vec<_>>().join(", ")
        ),
        // The full key: the person confirming compares it with the joining
        // device's own screen.
        Object::Enrol { device, until, name } => match name {
            Some(n) => format!("enrol {} as {n} ({})", device_id(device), fmt_until(*until)),
            None => format!("enrol {} ({})", device_id(device), fmt_until(*until)),
        },
        Object::Rename { device, name, .. } => format!("rename {} to {name}", device_id(device)),
        Object::Remove { device } => format!("remove device {} (permanent)", device_id(device)),
        Object::Freeze { device } => format!("freeze {} (its sessions close everywhere)", device_id(device)),
        Object::Unfreeze { freeze } => format!("unfreeze {}", short_hash(freeze)),
        Object::Tag { device, group } => format!("tag {} in {group}", short_dev(device)),
        Object::SvcTag { device, service, group } => {
            format!("tag service {}/{service} in {group}", short_dev(device))
        }
        Object::Link { mesh, petname, until } => {
            format!("link mesh {petname} ({}, {})", short_hash(mesh), fmt_until(*until))
        }
        Object::Grant(g) => format!(
            "allow {} -> {} on {} ({})",
            fmt_grantee(&g.from),
            fmt_verb(&g.verb),
            fmt_target(&g.target),
            fmt_until(g.until)
        ),
        // A revoke names a grant or an allowance by hash; the object alone
        // does not say which.
        Object::Revoke { grant } => format!("revoke grant or allowance {}", short_hash(grant)),
        Object::Never { device, verb } => {
            let v = match verb {
                Verb::Files => "files",
                Verb::Folders => "folders",
                Verb::Shell => "shell",
            };
            format!("never {v} on {}", device_id(device))
        }
        Object::Exception { device, subject, verb, until } => {
            let v = match verb {
                Verb::Files => "files",
                Verb::Folders => "folders",
                Verb::Shell => "shell",
            };
            let end = until.map_or_else(|| "until revoked".to_string(), |t| format!("until {t}"));
            format!("allow {v} on {} for {} {end}", short_dev(device), short_dev(subject))
        }
        Object::AuthKey { key_id, groups, uses, expires, ephemeral, .. } => format!(
            "create join key {} (groups [{}], uses {:?}, expires {expires}, ephemeral={ephemeral})",
            hex::encode(key_id),
            groups.join(","),
            uses
        ),
        Object::KeyRevoke { key_id, at } => {
            format!("revoke join key {} at {at}", hex::encode(key_id))
        }
        Object::Answer { request, scope } => match scope {
            Some(g) => format!("approve request {} ({})", short_hash(request), fmt_verb(&g.verb)),
            None => format!("decline request {}", short_hash(request)),
        },
        other => format!("{}", other.kind().name()),
    }
}

fn cred_kind_name(k: CredKind) -> &'static str {
    match k {
        CredKind::Passkey => "passkey",
        CredKind::Phrase => "phrase",
        CredKind::Device => "device",
    }
}

pub(crate) fn verifier_from_args(auth: &OwnerAuthArgs) -> Result<OwnerVerifier> {
    let mut rp = match &auth.rp_id {
        Some(host) => RelyingParty::new(host.trim())
            .map_err(|e| err(ExitKind::Usage, format!("invalid --rp-id '{}': {e}", host)))?,
        None => RelyingParty::tunlion(),
    };
    if let Some(origin) = &auth.origin {
        rp = rp.with_origin(origin.trim());
    }
    Ok(OwnerVerifier::new(rp))
}

pub(crate) fn verify_and_encode_assertion(
    verifier: &OwnerVerifier,
    signing_bytes: &[u8],
    input: &WebAuthnAssertionInput,
    stored_counter: u32,
) -> Result<(PublicKey, Vec<u8>, u32)> {
    let pub_bytes = decode_p256_compressed_hex(&input.public_key, "assertion public_key")?;
    let authenticator_data = URL_SAFE_NO_PAD
        .decode(input.authenticator_data.trim())
        .context("invalid base64url authenticator_data")?;
    let client_data_json = URL_SAFE_NO_PAD
        .decode(input.client_data_json.trim())
        .context("invalid base64url client_data_json")?;
    let signature = URL_SAFE_NO_PAD
        .decode(input.signature.trim())
        .context("invalid base64url signature")?;

    let assertion = Assertion { authenticator_data, client_data_json, signature };
    let ch = challenge(signing_bytes);
    let auth_data = webauthn::verify_assertion(&verifier.rp, &pub_bytes, &ch, &assertion, verifier.check)
        .map_err(|e| err(ExitKind::Denied, format!("passkey assertion refused: {e}")))?;
    let next_count = webauthn::next_sign_count(stored_counter, auth_data.sign_count)
        .map_err(|e| err(ExitKind::Denied, format!("passkey assertion refused: {e}")))?;
    let encoded = assertion
        .encode()
        .map_err(|e| err(ExitKind::Usage, format!("encode passkey assertion: {e}")))?;
    Ok((PublicKey { alg: Alg::P256, key: pub_bytes.to_vec() }, encoded, next_count))
}

/// [`CredentialSummary::state`] of a key only other keys declared.
pub(crate) const STATE_NEEDS_OWN: &str = "waiting for its own declaration";

/// [`CredentialSummary::state`] of a key whose every adder was removed by a
/// removal that did not keep it.
pub(crate) const STATE_REMOVED_WITH_ADDER: &str = "removed with the key that added it";

pub(crate) fn collect_credentials(
    store: &Store,
    self_key: Option<&DeviceKey>,
    local_state: &filament_peerloop::access_store::LocalState,
    now: u64,
) -> Vec<CredentialSummary> {
    let now = effective_now(now, store, self_key, local_state);
    let b = bridge_store(
        store,
        self_key,
        local_state,
        BTreeMap::new(),
        BTreeMap::new(),
        Vec::new(),
        now,
    );
    let engine = b.engine(now);

    let mut explicitly_removed: BTreeSet<PublicKey> = BTreeSet::new();
    // The keys each removed key's removals keep, by removed key.
    let mut keeps: BTreeMap<PublicKey, Vec<&Vec<PublicKey>>> = BTreeMap::new();
    for (_, s) in store.of_kind(Kind::CredRm) {
        if let Object::CredRm { key, keep } = &s.object {
            explicitly_removed.insert(key.clone());
            keeps.entry(key.clone()).or_default().push(keep);
        }
    }
    // Dropped with its adder: every key that added it was removed, and some
    // removal of each did not keep it.
    let dropped_with_adder = |key: &PublicKey| {
        let adders: Vec<&PublicKey> = store
            .iter()
            .filter_map(|(_, s)| match &s.object {
                Object::CredAdd { cred } if cred.key == *key && s.signer != *key => Some(&s.signer),
                _ => None,
            })
            .collect();
        !adders.is_empty()
            && adders.iter().all(|a| keeps.get(*a).is_some_and(|ks| ks.iter().any(|k| !k.contains(key))))
    };

    // A key may be declared more than once: show a declaration that decides
    // its kind and holder (the first by label, so no store order shows
    // through); one whose declarations disagree shows no holder.
    let mut decls: BTreeMap<PublicKey, Vec<&tunlion_objects::Credential>> = BTreeMap::new();
    let mut order = Vec::new();
    for (_, s) in store.iter() {
        if let Object::Genesis { cred } | Object::CredAdd { cred } = &s.object {
            let v = decls.entry(cred.key.clone()).or_default();
            if v.is_empty() {
                order.push(cred.key.clone());
            }
            v.push(cred);
        }
    }
    let mut out = Vec::new();
    for key in order {
        let ds = &decls[&key];
        let cid = cred_id(&key);
        let (live, declared) = engine.credential(&cid);
        let mut shown: Vec<&tunlion_objects::Credential> = match &declared {
            Some((rank, holder)) => ds
                .iter()
                .copied()
                .filter(|c| c.kind.rank() == *rank && c.held_on.as_ref().map(device_id) == *holder)
                .collect(),
            None => Vec::new(),
        };
        if shown.is_empty() {
            shown = ds.clone();
        }
        // Undecided (its declarations disagree, or none decides): show the
        // highest rank any declaration states, so a removal pre-check asks
        // for the strictest proof, never the lowest.
        shown.sort_by(|a, b| {
            (std::cmp::Reverse(a.kind.rank()), &a.label, a.kind, &a.held_on)
                .cmp(&(std::cmp::Reverse(b.kind.rank()), &b.label, b.kind, &b.held_on))
        });
        let cred = shown[0];
        let removed = !live && explicitly_removed.contains(&cred.key);
        let state = if live {
            "live"
        } else if removed {
            "removed"
        } else if dropped_with_adder(&cred.key) {
            STATE_REMOVED_WITH_ADDER
        } else {
            match engine.declaration_state(&cid) {
                DeclState::NeedsOwn => STATE_NEEDS_OWN,
                DeclState::Disagree => "declarations disagree",
                DeclState::Agreed => "cut",
            }
        };
        out.push(CredentialSummary {
            kind: cred.kind,
            rank: cred.kind.rank(),
            label: cred.label.clone(),
            key_hex: hex::encode(&cred.key.key),
            alg: match cred.key.alg {
                Alg::Ed25519 => "ed25519",
                Alg::P256 => "p256",
            },
            held_on: declared.and_then(|(_, h)| h),
            key: cred.key.clone(),
            live,
            removed,
            state,
        });
    }
    out
}

pub(crate) fn check_cred_removal_allowed(
    store: &Store,
    self_key: Option<&DeviceKey>,
    local_state: &filament_peerloop::access_store::LocalState,
    target_key: &PublicKey,
    signer_key: &PublicKey,
    now: u64,
) -> Result<()> {
    let creds = collect_credentials(store, self_key, local_state, now);
    let Some(target) = creds.iter().find(|c| &c.key == target_key) else {
        bail_usage!("credential {} is not in this mesh store", cred_id(target_key));
    };
    if !target.live {
        return Err(err(
            ExitKind::Denied,
            format!("credential {} is already inactive or removed", target.label),
        ));
    }
    let Some(signer) = creds.iter().find(|c| &c.key == signer_key) else {
        return Err(err(ExitKind::Denied, "signing credential is not in this mesh store"));
    };
    if !signer.live {
        return Err(err(ExitKind::Denied, "signing credential is no longer live"));
    }
    if target.kind == CredKind::Phrase {
        return Err(err(
            ExitKind::Denied,
            "the recovery phrase is never removed: it is how you recover and hand over the owner role",
        ));
    }
    if signer_key == target_key {
        return Err(err(ExitKind::Denied, "a credential cannot remove itself"));
    }
    // Only the phrase (rank 3) removes a passkey or a primary-device key
    // (rank 2); rank 2 or more removes an owner-device key (rank 1). The
    // engine's rule (`may_remove`) decides what counts; this check refuses
    // early. Interim: the passkey family lets a passkey remove another.
    let needs = if target.rank >= 2 { 3 } else { 2 };
    if signer.rank < needs {
        return Err(err(
            ExitKind::Denied,
            if needs == 3 {
                "removing a passkey or a primary-device key needs the recovery phrase"
            } else {
                "an owner key (rank 1) cannot remove owner credentials; sign with a passkey or the recovery phrase"
            },
        ));
    }
    Ok(())
}

/// A key `owner remove` may keep: one the removed key added (signed its
/// `CredAdd` of), as this device's store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AddedKey {
    pub(crate) key: PublicKey,
    pub(crate) label: String,
    pub(crate) held_on: Option<DeviceKey>,
}

/// The keys `target` added that this device's store holds, each once, in key
/// order: what `owner remove` offers to keep. Additions this device has not
/// received are not among them. Pure.
pub(crate) fn keys_added_by(store: &Store, target: &PublicKey) -> Vec<AddedKey> {
    let mut out: BTreeMap<PublicKey, AddedKey> = BTreeMap::new();
    for (_, s) in store.iter() {
        if let Object::CredAdd { cred } = &s.object {
            if s.signer == *target && cred.key != *target {
                out.entry(cred.key.clone()).or_insert_with(|| AddedKey {
                    key: cred.key.clone(),
                    // a label is signed text: made safe to print
                    label: crate::access_target::shown(&cred.label),
                    held_on: cred.held_on,
                });
            }
        }
    }
    out.into_values().collect()
}

/// "a", "a and b", "a, b and c". Pure.
pub(crate) fn and_list(xs: &[String]) -> String {
    match xs {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// How `owner remove` names each key it may keep, in order: by its label;
/// with the device that holds it when two share a label; with the shortest
/// key prefix that tells them apart when that is not enough. `name` names a
/// device. Pure.
pub(crate) fn added_key_names(added: &[AddedKey], name: impl Fn(&DeviceKey) -> String) -> Vec<String> {
    let count = |xs: &[String], x: &String| xs.iter().filter(|y| *y == x).count();
    let labels: Vec<String> = added.iter().map(|k| k.label.clone()).collect();
    let on: Vec<String> = added
        .iter()
        .zip(&labels)
        .map(|(k, l)| match (&k.held_on, count(&labels, l) > 1) {
            (Some(d), true) => format!("{l} on {}", name(d)),
            _ => l.clone(),
        })
        .collect();
    added
        .iter()
        .zip(&on)
        .map(|(k, n)| {
            if count(&on, n) == 1 {
                return n.clone();
            }
            let hex = hex::encode(&k.key.key);
            let twins: Vec<String> =
                added.iter().zip(&on).filter(|(o, m)| *m == n && o.key != k.key).map(|(o, _)| hex::encode(&o.key.key)).collect();
            let len = (4..=hex.len()).find(|l| twins.iter().all(|t| !t.starts_with(&hex[..*l]))).unwrap_or(hex.len());
            format!("{n} ({})", &hex[..len])
        })
        .collect()
}

/// The line `owner remove` lists a key it may keep on: its name, and the
/// device that holds it unless the name says so already. Pure.
pub(crate) fn added_key_line(k: &AddedKey, shown_as: &str, name: impl Fn(&DeviceKey) -> String) -> String {
    match &k.held_on {
        Some(d) if !shown_as.contains(" on ") => format!("{shown_as} on {}", name(d)),
        _ => shown_as.to_string(),
    }
}

/// The one line `owner remove` prints after signing when the removed key had
/// added keys: which still count and what stops them, or that they stop
/// counting. Prose naming keys and devices, no command and no key. `names`
/// are [`added_key_names`] for `added`; `name` names a device. Pure.
pub(crate) fn removed_key_hint(
    added: &[AddedKey],
    names: &[String],
    kept: &[AddedKey],
    name: impl Fn(&DeviceKey) -> String,
) -> Option<String> {
    if added.is_empty() {
        return None;
    }
    if kept.is_empty() {
        return Some(
            "Nothing it added was kept: the keys it added stop counting, and so do the keys they added, unless another key that still counts added them."
                .to_string(),
        );
    }
    let name_of = |k: &AddedKey| added.iter().zip(names).find(|(a, _)| a.key == k.key).map(|(_, n)| n.clone()).unwrap_or_default();
    let kept_names: Vec<String> = kept.iter().map(name_of).collect();
    let (counts, them) = if kept.len() == 1 { ("still counts", "it") } else { ("still count", "them") };
    let mut devices: Vec<String> = kept.iter().filter_map(|k| k.held_on.as_ref().map(&name)).collect();
    devices.sort();
    devices.dedup();
    let unheld: Vec<String> = kept.iter().filter(|k| k.held_on.is_none()).map(name_of).collect();
    let mut ways = Vec::new();
    if !devices.is_empty() {
        ways.push(format!("freeze {}", and_list(&devices)));
    }
    if !unheld.is_empty() {
        ways.push(format!("remove {} with your recovery phrase", and_list(&unheld)));
    }
    let mut line = format!("{} {counts}. To stop {them}, {}.", and_list(&kept_names), ways.join(", or "));
    if kept.len() < added.len() {
        line.push_str(" The other keys it added stop counting.");
    }
    Some(line)
}

/// What lapses when a key is removed: the devices whose freezes and device
/// removals lift, and the credentials whose removals lapse, so they count
/// again (see [`cuts_lapsing_with`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Lapsing {
    pub(crate) devices: Vec<DeviceKey>,
    pub(crate) keys: Vec<PublicKey>,
}

/// What lapses when `target` is removed keeping the keys in `keep`: the
/// freezes and device removals signed by it, or by a key that counts only
/// through it (added by it, or by such a key, by no other key, and not
/// kept), and the credential removals such a passkey signed, whose keys count
/// again. At least these: a key a second adder also added is left out, even
/// when that adder does not count itself, so the list can under-report. What
/// those keys enrolled and granted stops counting too. Pure.
pub(crate) fn cuts_lapsing_with(store: &Store, target: &PublicKey, keep: &BTreeSet<PublicKey>) -> Lapsing {
    let mut through: BTreeSet<PublicKey> = BTreeSet::from([target.clone()]);
    let mut grew = true;
    while grew {
        grew = false;
        let candidates: Vec<PublicKey> = store
            .iter()
            .filter_map(|(_, s)| match &s.object {
                Object::CredAdd { cred }
                    if through.contains(&s.signer) && !through.contains(&cred.key) && !keep.contains(&cred.key) =>
                {
                    Some(cred.key.clone())
                }
                _ => None,
            })
            .collect();
        for k in candidates {
            let other_adder = store.iter().any(|(_, s)| {
                matches!(&s.object, Object::CredAdd { cred } if cred.key == k)
                    && s.signer != k
                    && !through.contains(&s.signer)
            }) || store.iter().any(|(_, s)| matches!(&s.object, Object::Genesis { cred } if cred.key == k));
            if !other_adder && through.insert(k) {
                grew = true;
            }
        }
    }
    let mut devices: Vec<DeviceKey> = store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::Freeze { device } | Object::Remove { device } if through.contains(&s.signer) => Some(*device),
            _ => None,
        })
        .collect();
    devices.sort();
    devices.dedup();
    // Only a passkey's removals of credentials ever counted (RECOVER).
    let passkey = |k: &PublicKey| {
        store.iter().any(|(_, s)| {
            matches!(&s.object, Object::Genesis { cred } | Object::CredAdd { cred } if cred.key == *k && cred.kind == CredKind::Passkey)
        })
    };
    let mut keys: Vec<PublicKey> = store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::CredRm { key, .. } if through.contains(&s.signer) && passkey(&s.signer) && key != target => Some(key.clone()),
            _ => None,
        })
        .collect();
    keys.sort();
    keys.dedup();
    Lapsing { devices, keys }
}

/// A credential's label as the store declares it, made safe to print, or
/// `None` when the store holds no declaration of it. Pure.
fn cred_label(store: &Store, k: &PublicKey) -> Option<String> {
    let mut labels: Vec<&str> = store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } if cred.key == *k => Some(cred.label.as_str()),
            _ => None,
        })
        .collect();
    labels.sort();
    labels.first().map(|l| crate::access_target::shown(l))
}

/// Whether `owner remove` keeps one key the removed key added (owner
/// decision): at a terminal the person's answer, keep by default; with
/// `--yes`, `--json` or no terminal (`ask` false), never, so automation
/// does not quietly keep what a removed key added.
pub(crate) fn keep_answer(ask: bool, answer: impl FnOnce() -> Result<bool>) -> Result<bool> {
    if ask {
        answer()
    } else {
        Ok(false)
    }
}

/// Splits the keys the removed key added into kept and dropped, asking
/// `keep` for each in order. Pure apart from `keep`.
pub(crate) fn choose_keep(
    added: &[AddedKey],
    mut keep: impl FnMut(&AddedKey) -> Result<bool>,
) -> Result<(Vec<AddedKey>, Vec<AddedKey>)> {
    let (mut kept, mut dropped) = (Vec::new(), Vec::new());
    for k in added {
        if keep(k)? {
            kept.push(k.clone());
        } else {
            dropped.push(k.clone());
        }
    }
    Ok((kept, dropped))
}

/// Whether this device's view of the mesh may be missing additions: it has
/// not heard from another device for over a day. Pure.
pub(crate) fn stale_view(last_heard: u64, now: u64) -> bool {
    now.saturating_sub(last_heard) > 86_400
}

pub(crate) fn parse_grant_verb(s: &str) -> Result<GrantVerb> {
    let s = s.trim();
    match s.to_ascii_lowercase().as_str() {
        "files" => Ok(GrantVerb::Use(Verb::Files)),
        "folders" => Ok(GrantVerb::Use(Verb::Folders)),
        "shell" => Ok(GrantVerb::Use(Verb::Shell)),
        "connect" => Ok(GrantVerb::Connect),
        _ if s.starts_with("route:") => {
            let cidr = &s["route:".len()..];
            let (addr_s, len_s) = cidr
                .split_once('/')
                .ok_or_else(|| err(ExitKind::Usage, "route verb needs CIDR: route:<ip>/<len>"))?;
            let addr: IpAddr = addr_s
                .parse()
                .map_err(|_| err(ExitKind::Usage, format!("invalid CIDR address '{addr_s}'")))?;
            let len: u8 = len_s
                .parse()
                .map_err(|_| err(ExitKind::Usage, format!("invalid CIDR prefix length '{len_s}'")))?;
            let p = Prefix::new(addr, len)
                .ok_or_else(|| err(ExitKind::Usage, format!("CIDR prefix '{cidr}' has host bits set or invalid length")))?;
            Ok(GrantVerb::Route(p))
        }
        _ => bail_usage!(
            "unknown verb '{s}': expected files, folders, shell, connect, or route:<ip>/<len>"
        ),
    }
}

pub(crate) fn parse_use_verb(s: &str) -> Result<Verb> {
    match s.trim().to_ascii_lowercase().as_str() {
        "files" => Ok(Verb::Files),
        "folders" => Ok(Verb::Folders),
        "shell" => Ok(Verb::Shell),
        other => bail_usage!("unknown verb '{other}': expected files, folders, or shell"),
    }
}


// ---- Imperative Shell: Paths & Storage Helpers ------------------------------

pub(crate) fn access_dir(config_dir: &Path) -> PathBuf {
    config_dir.join(ACCESS_DIR)
}

fn owner_device_key_path(config_dir: &Path) -> PathBuf {
    access_dir(config_dir).join(OWNER_DEVICE_KEY_FILE)
}

fn pending_path(config_dir: &Path) -> PathBuf {
    access_dir(config_dir).join(PENDING_FILE)
}

fn webauthn_counters_path(config_dir: &Path) -> PathBuf {
    access_dir(config_dir).join(WEBAUTHN_COUNTERS_FILE)
}

pub(crate) fn load_pending_entries(config_dir: &Path) -> Result<Vec<PendingEntry>> {
    let path = pending_path(config_dir);
    match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("corrupt pending queue {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

pub(crate) fn save_pending_entries(config_dir: &Path, entries: &[PendingEntry]) -> Result<()> {
    let path = pending_path(config_dir);
    let raw = serde_json::to_string_pretty(entries)?;
    SecretFile::write_str(&path, &raw)
        .with_context(|| format!("write {}", path.display()))
}

fn load_webauthn_counters(config_dir: &Path) -> Result<BTreeMap<String, u32>> {
    let path = webauthn_counters_path(config_dir);
    match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("corrupt webauthn counters {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn save_webauthn_counters(config_dir: &Path, counters: &BTreeMap<String, u32>) -> Result<()> {
    let path = webauthn_counters_path(config_dir);
    let raw = serde_json::to_string_pretty(counters)?;
    SecretFile::write_str(&path, &raw)
        .with_context(|| format!("write {}", path.display()))
}

/// A fresh owner-device key, in memory only: its PKCS#8 bytes and public key.
/// Nothing is written until the credential naming it is in the store.
fn new_owner_device_key() -> Result<(Zeroizing<Vec<u8>>, [u8; 32])> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("generate owner keypair"))?;
    let pkcs8_bytes = Zeroizing::new(pkcs8.as_ref().to_vec());
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
        .map_err(|_| anyhow!("parse generated owner key"))?;
    let pub_bytes: [u8; 32] = kp
        .public_key()
        .as_ref()
        .try_into()
        .expect("Ed25519 public key is 32 bytes");
    Ok((pkcs8_bytes, pub_bytes))
}

fn write_owner_device_key_file(config_dir: &Path, pkcs8: &[u8]) -> Result<()> {
    let path = owner_device_key_path(config_dir);
    SecretFile::write(&path, pkcs8).with_context(|| format!("write {}", path.display()))
}

/// The owner-device key in its file and its public key, read once; `None`
/// when there is no readable key.
fn read_owner_device_key(config_dir: &Path) -> Option<(Ed25519KeyPair, [u8; 32])> {
    let kp = load_owner_device_key(config_dir).ok()?;
    let public: [u8; 32] = kp.public_key().as_ref().try_into().ok()?;
    Some((kp, public))
}

/// Pure: is `disk_pub` a live owner-device credential held on `self_dev`?
/// Only such a key is offered or used to sign: a key file that is not (yet)
/// a credential, one held elsewhere, or one cut (its device frozen) or
/// removed, would not count.
pub(crate) fn owner_device_key_offerable(
    creds: &[CredentialSummary],
    self_dev: &DeviceKey,
    disk_pub: &[u8; 32],
) -> bool {
    let holder = device_id(self_dev);
    let key = PublicKey::ed25519(*disk_pub);
    creds.iter().any(|c| {
        c.live && c.kind == CredKind::Device && c.key == key && c.held_on.as_deref() == Some(holder.as_str())
    })
}

/// Pure: the credential whose key `disk_pub` is, unless it was removed. Its
/// key file is never overwritten: a live key would be lost, and a frozen one
/// may count again after an unfreeze.
fn owner_device_key_kept<'c>(creds: &'c [CredentialSummary], disk_pub: &[u8; 32]) -> Option<&'c CredentialSummary> {
    let key = PublicKey::ed25519(*disk_pub);
    creds.iter().find(|c| c.key == key && (c.live || !c.removed))
}

/// The on-disk owner-device key, only when it is a live owner-device
/// credential held on this device.
pub(crate) fn offered_owner_device_key(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
) -> Option<Ed25519KeyPair> {
    let self_dev = self_dev?;
    let (kp, disk_pub) = read_owner_device_key(config_dir)?;
    let creds = collect_credentials(ps.store(), Some(self_dev), ps.local_state(), now_utc_secs());
    owner_device_key_offerable(&creds, self_dev, &disk_pub).then_some(kp)
}

/// The owner-device key the interactive prompt may offer: the one
/// [`offered_owner_device_key`] gives, when rank 1 may sign at all.
fn interactive_offer(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    allow_rank1: bool,
) -> Option<Ed25519KeyPair> {
    if !allow_rank1 {
        return None;
    }
    offered_owner_device_key(config_dir, ps, self_dev)
}

/// Pure: is `public` a live passkey credential this device may sign with? A
/// passkey declared as held on another device is not offered here even if a
/// copy of the sealed key exists.
pub(crate) fn touchid_key_offerable(
    creds: &[CredentialSummary],
    self_dev: &DeviceKey,
    public: &[u8; 33],
) -> bool {
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    let holder = device_id(self_dev);
    creds.iter().any(|c| {
        c.live
            && c.kind == CredKind::Passkey
            && c.key == key
            && c.held_on.as_deref().is_none_or(|h| h == holder.as_str())
    })
}

/// Pure: the credential whose key `public` is, unless it was removed. Its
/// sealed key is never overwritten: a live key would be lost, and a frozen one
/// may count again after an unfreeze.
fn touchid_key_kept<'c>(creds: &'c [CredentialSummary], public: &[u8; 33]) -> Option<&'c CredentialSummary> {
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    // Live, or cut but able to count again (a frozen holder). A credential
    // dropped with the key that added it is gone for good and must not block
    // creating a new key: its sealed file is free to be replaced.
    creds.iter().find(|c| {
        c.key == key && (c.live || (!c.removed && c.state != STATE_REMOVED_WITH_ADDER))
    })
}

/// The Touch ID key the interactive prompt may offer: only when the helper is
/// installed, the verifier is the built-in relying party the key was made for,
/// and the stored public key is a live passkey credential this device holds.
pub(crate) fn offered_touchid_key(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    verifier: &OwnerVerifier,
) -> Option<[u8; 33]> {
    if !crate::touchid::available() || verifier.rp != RelyingParty::tunlion() {
        return None;
    }
    let self_dev = self_dev?;
    if !crate::touchid::paths(config_dir).sealed.is_file() {
        return None;
    }
    let public = crate::touchid::stored_public_key(config_dir)?;
    let creds = collect_credentials(ps.store(), Some(self_dev), ps.local_state(), now_utc_secs());
    touchid_key_offerable(&creds, self_dev, &public).then_some(public)
}

/// A credential the interactive prompt may sign with, in the order offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PromptedSigner {
    TouchId,
    /// A roaming key: a security key held on no device.
    Roaming,
    OwnerDevice,
    /// The fallback: the recovery phrase, typed at the prompt.
    Phrase,
}

/// The order the interactive prompt offers credentials: this Mac's Touch ID
/// key first, then a roaming key (a security key, from any device), then an
/// owner-device key, then the recovery phrase. Pure, so the order is tested
/// without a terminal.
pub(crate) fn prompted_signers(touchid: bool, roaming: bool, owner_device: bool) -> Vec<PromptedSigner> {
    let mut out = Vec::new();
    if touchid {
        out.push(PromptedSigner::TouchId);
    }
    if roaming {
        out.push(PromptedSigner::Roaming);
    }
    if owner_device {
        out.push(PromptedSigner::OwnerDevice);
    }
    out.push(PromptedSigner::Phrase);
    out
}

/// The file key's question and its default. After a hardware prompt that was
/// declined, cancelled or failed, Return alone must not sign with the weaker
/// key, so the default is No (ergonomics C11). Pure.
pub(crate) fn owner_device_question(hardware_declined: bool) -> (&'static str, bool) {
    if hardware_declined {
        ("  Sign with this device's owner key instead? [y/N]: ", false)
    } else {
        ("  Sign with this device's owner key? [Y/n]: ", true)
    }
}

/// Whether the owner key held here signs without its own question: only
/// when the person already confirmed this change, and no hardware prompt was
/// declined on the way (then the question returns, defaulting to No). Pure.
pub(crate) fn owner_key_signs_unasked(confirmed: bool, hardware_declined: bool) -> bool {
    confirmed && !hardware_declined
}

type OwnerSigned = (Signed, Option<(String, u32)>);

/// A key added whose holder is not this device cannot sign its own
/// declaration here, so it counts only if the recovery phrase approves its
/// addition (KEYDECL). Refuse, before anything is signed, every way of
/// signing other than the phrase. Pure.
pub(crate) fn foreign_add_needs_phrase(auth: &OwnerAuthArgs, key_hex: &str) -> Result<()> {
    if auth.owner_device || auth.assertion_file.is_some() || auth.challenge {
        return Err(err(
            ExitKind::Denied,
            format!(
                "the new key {} is not on this device, so it cannot sign its own declaration: it counts only if the recovery \
                 phrase approves its addition. Run the same command again without --primary-device, --assertion-file or \
                 --challenge, and confirm with the recovery phrase (at the prompt, or with --phrase-file -)",
                &key_hex[..16.min(key_hex.len())]
            ),
        ));
    }
    Ok(())
}

/// `owner add-passkey` with no key on macOS creates the key here, so it can
/// declare itself; adding it is still a credential add, approved by the
/// recovery phrase as every `owner add-passkey` is. Refuse the other ways of
/// signing before the key is created, so a run that cannot finish leaves
/// nothing behind. Pure.
pub(crate) fn local_add_needs_phrase(auth: &OwnerAuthArgs) -> Result<()> {
    if auth.owner_device || auth.assertion_file.is_some() || auth.challenge {
        return Err(err(
            ExitKind::Denied,
            "adding the Touch ID key needs the recovery phrase: the key is created here and declares itself, and the phrase is \
             what approves its addition. Run the same command again without --primary-device, --assertion-file or --challenge, and \
             confirm with the recovery phrase (at the prompt, or with --phrase-file -)",
        ));
    }
    Ok(())
}

/// The recovery phrase's key: the genesis credential. Pure.
fn phrase_key(store: &Store) -> Option<PublicKey> {
    store.iter().find_map(|(_, s)| match &s.object {
        Object::Genesis { cred } if cred.kind == CredKind::Phrase => Some(cred.key.clone()),
        _ => None,
    })
}

/// After signing a foreign key's addition: only the phrase's signature makes
/// it count, so anything else is refused before it is recorded. Pure.
pub(crate) fn require_phrase_signed(store: &Store, signed: &Signed) -> Result<()> {
    if phrase_key(store).as_ref() == Some(&signed.signer) {
        return Ok(());
    }
    Err(err(
        ExitKind::Denied,
        "this addition was not signed with the recovery phrase, so the new key would not count; nothing was recorded",
    ))
}

/// add-device `--public-key`: add another device's owner-device key. That
/// key cannot sign its own declaration here, so it counts only if the phrase
/// approves it: every other way of signing is refused before `sign` runs
/// (an owner-device key, a passkey assertion, a challenge), and a signature
/// by anything but the phrase is refused before it is recorded.
fn add_remote_owner_device_key(
    ps: &mut PersistentAccessStore,
    label: &str,
    target_dev: DeviceKey,
    pk_hex: &str,
    auth: &OwnerAuthArgs,
    sign: impl FnOnce(&PersistentAccessStore, Object) -> Result<OwnerSigned>,
) -> Result<(OwnerSigned, [u8; 32])> {
    foreign_add_needs_phrase(auth, pk_hex)?;
    let pub_bytes = decode_hex_32(pk_hex, "--public-key")?;
    let obj = Object::CredAdd {
        cred: Credential {
            kind: CredKind::Device,
            key: PublicKey::ed25519(pub_bytes),
            label: label.to_string(),
            held_on: Some(target_dev),
        },
    };
    let signed = sign(ps, obj)?;
    require_phrase_signed(ps.store(), &signed.0)?;
    ps.insert_signed(&signed.0).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    Ok((signed, pub_bytes))
}

/// What a local add-device recorded. `key_file` is the result of writing the
/// key file, which happens only after the credential is recorded: the caller
/// finishes its own bookkeeping first, then reports a failed write.
struct LocalKeyAdd {
    signed: OwnerSigned,
    public: [u8; 32],
    key_file: Result<()>,
}

/// Add an owner-device key for this device: refuse first if the key file
/// holds the key of a credential that was not removed, then generate the key
/// in memory, sign the credential with `sign` (which can therefore never be
/// offered the new key), record it with the new key's own declaration of
/// itself, and only then write the key file.
fn add_local_owner_device_key(
    config_dir: &Path,
    ps: &mut PersistentAccessStore,
    label: &str,
    target_dev: DeviceKey,
    sign: impl FnOnce(&PersistentAccessStore, Object) -> Result<OwnerSigned>,
) -> Result<LocalKeyAdd> {
    let creds = collect_credentials(ps.store(), Some(&target_dev), ps.local_state(), now_utc_secs());
    if let Some((_, disk_pub)) = read_owner_device_key(config_dir) {
        if let Some(kept) = owner_device_key_kept(&creds, &disk_pub) {
            let hex = hex::encode(disk_pub);
            let path = owner_device_key_path(config_dir);
            let msg = if kept.live {
                format!(
                    "the key file {} holds the key of live owner credential '{}' ({}); remove that credential first",
                    path.display(),
                    kept.label,
                    &hex[..16]
                )
            } else {
                format!(
                    "the key file {} holds the key of owner credential '{}' ({}), which is not live (its device is frozen, or a key it rests on was cut) but not removed: it counts again once the freeze is lifted with owner proof, so its key is kept. To replace it instead, move {} aside first",
                    path.display(),
                    kept.label,
                    &hex[..16],
                    path.display()
                )
            };
            return Err(err(ExitKind::Denied, msg));
        }
    }
    let (pkcs8, pub_bytes) = new_owner_device_key()?;
    let obj = Object::CredAdd {
        cred: Credential {
            kind: CredKind::Device,
            key: PublicKey::ed25519(pub_bytes),
            label: label.to_string(),
            held_on: Some(target_dev),
        },
    };
    let signed = sign(&*ps, obj.clone())?;
    ps.insert_signed(&signed.0).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    // The new key declares itself (KEYDECL): a key only other keys declared
    // does not count, unless the phrase declared it.
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| anyhow!("parse generated owner key"))?;
    ps.insert_signed(&self_declaration(obj, &kp)).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    let key_file = write_owner_device_key_file(config_dir, &pkcs8).with_context(|| {
        format!(
            "owner key {} was added but its key file could not be written; remove it with `tunlion owner remove {}`",
            &hex::encode(pub_bytes)[..16],
            cred_word(&creds, &hex::encode(pub_bytes), label)
        )
    });
    Ok(LocalKeyAdd { signed, public: pub_bytes, key_file })
}

/// The key's own declaration: the same credential object, signed by the
/// owner-device key it declares. A key declared only by other keys counts
/// once it has declared itself (KEYDECL).
fn self_declaration(obj: Object, kp: &Ed25519KeyPair) -> Signed {
    let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B");
    Signed::sign(obj, PublicKey::ed25519(pub_bytes), |m| kp.sign(m).as_ref().to_vec())
}

/// [`record_own_declaration`] for this device, at `up` (the daemon's path;
/// owner commands record it when they open the store). Best effort: a store
/// or key that cannot be read declares nothing. Returns whether a
/// declaration was written.
pub(crate) fn declare_own_key_here(config_dir: &Path) -> bool {
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return false };
    declare_own_key_as(config_dir, &me)
}

/// [`declare_own_key_here`] for the device `me`.
fn declare_own_key_as(config_dir: &Path, me: &DeviceKey) -> bool {
    if !PersistentAccessStore::has_files(config_dir) || !owner_device_key_path(config_dir).exists() {
        return false;
    }
    let Ok(mut ps) = open_initialized_store_only(config_dir, OwnerVerifier::tunlion()) else { return false };
    record_own_declaration(config_dir, &mut ps, me)
}

fn load_owner_device_key(config_dir: &Path) -> Result<Ed25519KeyPair> {
    let path = owner_device_key_path(config_dir);
    let raw = Zeroizing::new(
        std::fs::read(&path)
            .with_context(|| format!("owner key not found at {}", path.display()))?,
    );
    Ed25519KeyPair::from_pkcs8(&raw)
        .map_err(|_| anyhow!("corrupt owner key at {}", path.display()))
}

/// The only accepted `--phrase-file` value: `-`, standard input. A path
/// would mean the rank-2 recovery phrase sits in a file, and it is never
/// stored. Used as the clap value parser and again before reading.
pub(crate) fn phrase_source_stdin_only(raw: &str) -> std::result::Result<String, String> {
    if raw == "-" {
        Ok(raw.to_string())
    } else {
        Err(format!(
            "the recovery phrase is read only from standard input: pass `--phrase-file -` and pipe it in (for example from a password manager), not a file path ({raw})"
        ))
    }
}

/// How `--phrase-file -` reads the phrase: one hidden line at a terminal
/// (a person typing ends with Enter, never with end of file), the whole
/// stream from a pipe or a file. Pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PhraseRead {
    HiddenLine,
    ToEnd,
}

pub(crate) fn phrase_read(stdin_is_terminal: bool) -> PhraseRead {
    if stdin_is_terminal { PhraseRead::HiddenLine } else { PhraseRead::ToEnd }
}

fn read_phrase_input(source: &str) -> Result<RecoveryPhrase> {
    use std::io::IsTerminal;
    phrase_source_stdin_only(source).map_err(|e| err(ExitKind::Usage, e))?;
    let raw = match phrase_read(std::io::stdin().is_terminal()) {
        PhraseRead::HiddenLine => Zeroizing::new(crate::prompt_secret("  Enter 12-word recovery phrase: ")?),
        PhraseRead::ToEnd => {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .context("read recovery phrase from stdin")?;
            Zeroizing::new(s)
        }
    };
    RecoveryPhrase::parse(&raw).map_err(|e| err(ExitKind::Usage, format!("{e}")))
}

fn is_inside_dir(candidate: &Path, dir: &Path) -> bool {
    let abs_dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir().map(|c| c.join(dir)).unwrap_or_else(|_| dir.to_path_buf())
    };
    let abs_cand = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir().map(|c| c.join(candidate)).unwrap_or_else(|_| candidate.to_path_buf())
    };
    let norm_dir = std::fs::canonicalize(&abs_dir).unwrap_or(abs_dir);
    let norm_cand = match abs_cand.parent() {
        Some(p) => std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .join(abs_cand.file_name().unwrap_or_default()),
        None => abs_cand,
    };
    norm_cand.starts_with(&norm_dir)
}

pub(crate) fn confirm_yes_no(prompt: &str, default_yes: bool) -> Result<bool> {
    let ans = crate::prompt_line(prompt)?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    match ans.to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        _ => Ok(false),
    }
}

pub(crate) fn signing_bytes_for(object: &Object, signer: &PublicKey) -> Vec<u8> {
    Signed::sign(object.clone(), signer.clone(), |_| Vec::new()).signing_bytes()
}

/// The line the prompt prints when the Touch ID arm signed nothing. Prose
/// only: no command and no key, so the next credential can be offered.
pub(crate) fn touchid_failure_line(error: &anyhow::Error) -> String {
    format!("  Touch ID did not sign: {error:#}. Use another owner credential.")
}

/// The Touch ID arm of the interactive prompt: offer it only when the caller
/// allowed it for this object and a live key is held here, ask once, and sign.
/// A cancel, a missing helper or a signature that does not verify signs
/// nothing and says why, so the next credential is offered. Split out so the
/// arm is tested with a software signer, without a terminal or an enclave.
fn prompt_touchid(
    config_dir: &Path,
    object: &Object,
    verifier: &OwnerVerifier,
    offered: bool,
    confirm: impl FnOnce() -> Result<bool>,
    sign: impl FnOnce(&Path, Object, &OwnerVerifier) -> Result<Signed>,
) -> Result<Option<Signed>> {
    if !offered {
        return Ok(None);
    }
    if !confirm()? {
        return Ok(None);
    }
    match sign(config_dir, object.clone(), verifier) {
        Ok(signed) => Ok(Some(signed)),
        Err(e) => {
            ui::say(&touchid_failure_line(&e));
            Ok(None)
        }
    }
}

pub(crate) fn sign_with_owner_auth(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    object: Object,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
) -> Result<(Signed, Option<(String, u32)>)> {
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    sign_with_owner_auth_for(
        config_dir,
        ps,
        self_dev.as_ref(),
        object,
        auth,
        allow_rank1,
        allow_touchid,
        verifier,
        false,
    )
}

/// [`sign_with_owner_auth`] after the person already said yes to this exact
/// change at the prompt (`pending confirm`'s screen): a key held here signs
/// without asking a second time (Touch ID still asks for the touch). After a
/// hardware prompt that did not sign, the owner key's question comes back,
/// defaulting to No.
pub(crate) fn sign_with_owner_auth_confirmed(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    object: Object,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
) -> Result<(Signed, Option<(String, u32)>)> {
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    sign_with_owner_auth_for(
        config_dir,
        ps,
        self_dev.as_ref(),
        object,
        auth,
        allow_rank1,
        allow_touchid,
        verifier,
        true,
    )
}

/// The line before the phrase prompt when this device holds no owner key:
/// why the phrase is asked for, where the owner keys are, and how to stop
/// needing it here. `holders` names the devices holding owner keys. Pure.
pub(crate) fn no_owner_key_here_line(holders: &[String]) -> String {
    let mut line = "  This device holds no owner key, so confirming here takes your recovery phrase.".to_string();
    match holders {
        [] => {}
        [one] => line.push_str(&format!(" Your owner keys are on {one}.")),
        many => line.push_str(&format!(" Your owner keys are on {}.", and_list(many))),
    }
    line.push_str(
        "\n  To confirm here without the phrase from now on, give this device an owner key once:  tunlion owner add-device",
    );
    line
}

/// Whether the line before the phrase prompt is shown: a routine change
/// (not a key's own add or removal) rank 1 may sign, no key at hand here,
/// and some other device holding one. Pure.
pub(crate) fn no_key_line_shown(object: &Object, allow_rank1: bool, key_here: bool, holders: &[String]) -> bool {
    let routine = !matches!(object, Object::CredAdd { .. } | Object::CredRm { .. });
    routine && allow_rank1 && !key_here && !holders.is_empty()
}

/// The devices holding a live owner key or passkey, by the names this device
/// gave them. Pure apart from `name`.
pub(crate) fn owner_key_holders(creds: &[CredentialSummary], name: impl Fn(&DeviceKey) -> String) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in creds.iter().filter(|c| c.live && c.kind != CredKind::Phrase) {
        let Some(dk) = c.held_on.as_deref().and_then(parse_device_id) else { continue };
        let n = name(&dk);
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// [`sign_with_owner_auth`] for a given device identity (`None`: this
/// device's identity could not be read). The two scopes are separate because
/// they answer different questions: may a rank-1 key sign at all, and may the
/// Touch ID key be offered for this object (a phrase-only removal says no).
#[allow(clippy::too_many_arguments)]
fn sign_with_owner_auth_for(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    object: Object,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
    confirmed: bool,
) -> Result<(Signed, Option<(String, u32)>)> {
    if let Some(ref assertion_path) = auth.assertion_file {
        let raw = std::fs::read_to_string(assertion_path)
            .with_context(|| format!("read passkey assertion {}", assertion_path.display()))?;
        let input: WebAuthnAssertionInput = serde_json::from_str(&raw)
            .with_context(|| format!("parse passkey assertion JSON {}", assertion_path.display()))?;
        let pub_bytes = decode_p256_compressed_hex(&input.public_key, "assertion public_key")?;
        let pk = PublicKey { alg: Alg::P256, key: pub_bytes.to_vec() };
        let signing_bytes = signing_bytes_for(&object, &pk);
        let counters = load_webauthn_counters(config_dir)?;
        let key_hex = hex::encode(pub_bytes);
        let stored = counters.get(&key_hex).copied().unwrap_or(0);
        let (signer_pk, sig, next_count) =
            verify_and_encode_assertion(verifier, &signing_bytes, &input, stored)?;
        return Ok((Signed { object, signer: signer_pk, sig }, Some((key_hex, next_count))));
    }

    if auth.owner_device {
        if !allow_rank1 {
            return Err(err(
                ExitKind::Denied,
                "an owner key (rank 1) cannot authorize this operation; provide a passkey or recovery phrase (rank 2)",
            ));
        }
        if self_dev.is_none() {
            return Err(err(
                ExitKind::Denied,
                "this device's identity could not be read, so its owner key cannot be checked",
            ));
        }
        let kp = offered_owner_device_key(config_dir, ps, self_dev).ok_or_else(|| {
            err(
                ExitKind::Denied,
                format!(
                    "the key at {} is not a live owner key held on this device (see `tunlion owner list`)",
                    owner_device_key_path(config_dir).display()
                ),
            )
        })?;
        let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B");
        let signed = Signed::sign(object, PublicKey::ed25519(pub_bytes), |m| {
            kp.sign(m).as_ref().to_vec()
        });
        return Ok((signed, None));
    }

    if let Some(ref phrase_path) = auth.phrase_file {
        let phrase = read_phrase_input(phrase_path)?;
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let signed = Signed::sign(object, pk, |m| sk.sign(m).to_vec());
        return Ok((signed, None));
    }

    // "Ask my phone" (design spec section 3): first in every owner-proof
    // prompt whose object a passkey may sign, when one of the owner's phones
    // can receive the ask. A served session never asks it (refused first,
    // inside `offer`).
    let phone_core = crate::phone_ask::core(config_dir);
    let phone = crate::phone_ask::offer(
        &*phone_core,
        tunlion_objects::AskPayload::Object(Box::new(object.clone())),
        allow_touchid,
        crate::phone_ask::served_marked(),
        now_utc_secs(),
    );
    if let Some(payload) = &phone {
        let json = crate::exit_codes::json_mode();
        if !json && interactive_allowed() && std::io::IsTerminal::is_terminal(&std::io::stderr()) {
            return phone_first_at_terminal(config_dir, ps, self_dev, object, allow_rank1, allow_touchid, verifier, &*phone_core, payload);
        }
        if json {
            return phone_first_unattended(config_dir, ps, self_dev, object, allow_touchid, verifier, &*phone_core, payload);
        }
        // A pipe: nobody can read the number, so no ask is sent (C8).
        return Err(crate::phone_ask::no_terminal_error());
    }

    if interactive_allowed() {
        // A phrase-only operation must not offer Touch ID: accepting the
        // prompt would sign an object its rank cannot authorize, and the run
        // would fail after the touch. The caller states what the object needs.
        let touchid = if allow_touchid {
            offered_touchid_key(config_dir, ps, self_dev, verifier)
        } else {
            None
        };
        let owner_device = interactive_offer(config_dir, ps, self_dev, allow_rank1);
        // Set once a hardware prompt was offered and did not sign (declined,
        // cancelled or failed): the file key's prompt then defaults to No.
        let mut hardware_declined = false;
        // Roaming keys: rank 2 like Touch ID, so the same scope decides.
        let creds = collect_credentials(ps.store(), self_dev, ps.local_state(), now_utc_secs());
        let roaming = if allow_touchid && crate::roaming::available() {
            crate::roaming::live_roaming_keys(&creds, None)
        } else {
            Vec::new()
        };
        for offered in prompted_signers(touchid.is_some(), !roaming.is_empty(), owner_device.is_some()) {
            match offered {
                PromptedSigner::TouchId => {
                    hardware_declined = true;
                    if let Some(signed) = prompt_touchid(
                        config_dir,
                        &object,
                        verifier,
                        touchid.is_some(),
                        || if confirmed { Ok(true) } else { confirm_yes_no("  Confirm with Touch ID? [Y/n]: ", true) },
                        sign_object_named,
                    )? {
                        return Ok((signed, None));
                    }
                }
                PromptedSigner::Roaming => {
                    hardware_declined = true;
                    let counters = load_webauthn_counters(config_dir)?;
                    let stored = |k: &str| counters.get(k).copied().unwrap_or(0);
                    if let Some(signed) = crate::roaming::sign_offered(&roaming, &object, verifier, &stored)? {
                        return Ok(signed);
                    }
                }
                PromptedSigner::OwnerDevice => {
                    let Some(kp) = owner_device.as_ref() else { continue };
                    if !owner_key_signs_unasked(confirmed, hardware_declined) {
                        let (question, default_yes) = owner_device_question(hardware_declined);
                        if !confirm_yes_no(question, default_yes)? {
                            continue;
                        }
                    }
                    let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B");
                    let signed = Signed::sign(object.clone(), PublicKey::ed25519(pub_bytes), |m| {
                        kp.sign(m).as_ref().to_vec()
                    });
                    return Ok((signed, None));
                }
                PromptedSigner::Phrase => break,
            }
        }
        // A routine change with no key here, while another device holds
        // one: say why the phrase is asked for here and where the keys are.
        // With the phrase as the only owner proof there is nothing to add,
        // and the prompt keeps its own clean first row. Adding or removing a
        // key is itself the place keys come from.
        let holders = owner_key_holders(&creds, crate::access_target::label);
        if no_key_line_shown(&object, allow_rank1, touchid.is_some() || !roaming.is_empty() || owner_device.is_some(), &holders) {
            ui::say(&no_owner_key_here_line(&holders));
        }
        let words = Zeroizing::new(
            crate::prompt_secret("  Enter 12-word recovery phrase: ")?,
        );
        let phrase = RecoveryPhrase::parse(&words)
            .map_err(|e| err(ExitKind::Usage, format!("{e}")))?;
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let signed = Signed::sign(object, pk, |m| sk.sign(m).to_vec());
        return Ok((signed, None));
    }

    if allow_rank1 {
        bail_usage!(
            "owner proof required in non-interactive mode: pipe the phrase to --phrase-file -, or pass --primary-device or --assertion-file <path>"
        );
    } else {
        bail_usage!(
            "rank-2 owner proof required in non-interactive mode: pipe the phrase to --phrase-file -, or pass --assertion-file <path>"
        );
    }
}

/// The prompt at a terminal when the phone may be asked: the ask starts at
/// once (D5); on Esc, expiry or a phone that cannot answer, the shared
/// picker of the other ways, the phone row first. Picking a row is the
/// question: no y/n comes before Touch ID (C11). A decline ends the action.
#[allow(clippy::too_many_arguments)]
fn phone_first_at_terminal(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    object: Object,
    allow_rank1: bool,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
    core: &dyn crate::phone_ask::AskCore,
    payload: &tunlion_objects::AskPayload,
) -> Result<(Signed, Option<(String, u32)>)> {
    use crate::phone_ask::{Approval, Chosen, Way};
    let touchid = if allow_touchid { offered_touchid_key(config_dir, ps, self_dev, verifier) } else { None };
    let owner_device = interactive_offer(config_dir, ps, self_dev, allow_rank1);
    let mut others = Vec::new();
    if touchid.is_some() {
        others.push(Way::Chip);
    }
    if owner_device.is_some() {
        others.push(Way::OwnerKey);
    }
    others.push(Way::Phrase);
    let vet = phone_vet(config_dir, self_dev.copied(), verifier, payload);
    let chosen = crate::phone_ask::interactive(core, config_dir, payload, &others, &mut crate::phone_ask::TermUi, &vet, None)
        .map_err(crate::phone_ask::stop_error)?;
    match chosen {
        Chosen::Phone(Approval::Object(signed)) => Ok((signed, None)),
        Chosen::Phone(Approval::LockdownOff { .. }) => {
            Err(err(ExitKind::Denied, "refused: the phone answered for something else; nothing was signed"))
        }
        Chosen::Way(Way::Chip) => {
            match prompt_touchid(config_dir, &object, verifier, touchid.is_some(), || Ok(true), sign_object_named)? {
                Some(signed) => Ok((signed, None)),
                // The failure line is printed; a cancelled presence prompt is
                // a cancel, never a cue to offer a weaker key (C11).
                None => Err(anyhow::Error::new(crate::exit_codes::Reported(ExitKind::Denied, None))),
            }
        }
        Chosen::Way(Way::OwnerKey) => {
            let kp = owner_device.ok_or_else(|| err(ExitKind::Denied, "this device's owner key is not usable here"))?;
            let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B");
            Ok((Signed::sign(object, PublicKey::ed25519(pub_bytes), |m| kp.sign(m).as_ref().to_vec()), None))
        }
        Chosen::Way(Way::Phrase | Way::Phone) => {
            let words = Zeroizing::new(crate::prompt_secret("  Enter 12-word recovery phrase: ")?);
            let phrase = RecoveryPhrase::parse(&words).map_err(|e| err(ExitKind::Usage, format!("{e}")))?;
            let sk = phrase.signing_key();
            Ok((Signed::sign(object, sk.public_key(), |m| sk.sign(m).to_vec()), None))
        }
    }
}

/// This device's own check of a phone's approval before it is claimed and
/// published (defence in depth; the core checked it too): the exact object,
/// a live rank-2 key held on the phone asked, a signature that verifies with
/// user verification required. The owner credentials are read from disk at
/// the check, after the wait: a key revoked or cut meanwhile does not count.
pub(crate) fn phone_vet<'a>(
    config_dir: &'a Path,
    self_dev: Option<DeviceKey>,
    verifier: &OwnerVerifier,
    payload: &'a tunlion_objects::AskPayload,
) -> impl Fn(&crate::phone_ask::Approval, &[crate::owner_ask_api::AskReceiver]) -> std::result::Result<(), String> + 'a {
    // User verification pinned here, whatever the default becomes.
    let uv = OwnerVerifier { rp: verifier.rp.clone(), check: UserCheck::Verification };
    move |a: &crate::phone_ask::Approval, rx: &[crate::owner_ask_api::AskReceiver]| {
        let ps = PersistentAccessStore::open_with_verifier(config_dir, Arc::new(uv.clone()))
            .map_err(|e| format!("the access store could not be read: {e}"))?;
        let creds = collect_credentials(ps.store(), self_dev.as_ref(), ps.local_state(), now_utc_secs());
        crate::phone_ask::vet_approval(&creds, rx, &uv, payload, a)
    }
}

/// A `--json` run with no proof given (D9, v1.2): the proofs in section 3's
/// order with no picker. The phone first; when its ask expires or someone
/// else withdraws it (`requests deny <ask_id>`), Touch ID or Windows Hello,
/// an OS prompt. Never the recovery phrase (that is `--phrase-file -`). A
/// decline or a wrong number stops the run (exit 4, C11). SIGINT, SIGTERM
/// or a closed stdin withdraw the ask, then exit 130.
#[allow(clippy::too_many_arguments)]
fn phone_first_unattended(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    object: Object,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
    core: &dyn crate::phone_ask::AskCore,
    payload: &tunlion_objects::AskPayload,
) -> Result<(Signed, Option<(String, u32)>)> {
    use crate::phone_ask::{Approval, Unattended};
    let watch = crate::phone_ask::ParentWatch::start();
    let vet = phone_vet(config_dir, self_dev.copied(), verifier, payload);
    let mut announce = |s: &crate::owner_ask_api::AskStarted| crate::ui::json_event(&crate::phone_ask::started_event(s));
    let outcome = match crate::phone_ask::unattended(core, config_dir, payload, std::thread::sleep, &|| watch.stopped(), &|| watch.chose_other(), &vet, &mut announce, None) {
        Ok(o) => o,
        Err(e) => match e.downcast_ref::<crate::phone_ask::Stopped>() {
            Some(crate::phone_ask::Stopped(code)) => crate::exit_codes::interrupted_exit(*code),
            None => return Err(e),
        },
    };
    let failure = match outcome {
        Unattended::Approved(Approval::Object(signed)) => return Ok((signed, None)),
        Unattended::Approved(Approval::LockdownOff { .. }) => {
            return Err(err(ExitKind::Denied, "refused: the phone answered for something else; nothing was signed"))
        }
        Unattended::Next(failure) => failure,
    };
    // The next proof: this device's chip key, an OS prompt that asks a
    // person at every signature.
    if allow_touchid && offered_touchid_key(config_dir, ps, self_dev, verifier).is_some() {
        return sign_object_named(config_dir, object, verifier)
            .map(|signed| (signed, None))
            .map_err(|e| err(ExitKind::Denied, format!("refused: nothing was signed: {e:#}")));
    }
    Err(failure)
}

pub(crate) fn persist_counter_update(config_dir: &Path, update: Option<(String, u32)>) -> Result<()> {
    if let Some((key_hex, next_count)) = update {
        let mut counters = load_webauthn_counters(config_dir)?;
        counters.insert(key_hex, next_count);
        save_webauthn_counters(config_dir, &counters)?;
    }
    Ok(())
}

pub(crate) fn open_initialized_store(config_dir: &Path, verifier: OwnerVerifier) -> Result<PersistentAccessStore> {
    let mut ps = open_initialized_store_only(config_dir, verifier)?;
    if let Ok(self_dev) = crate::overlay::overlay_pubkey_bytes() {
        record_own_declaration(config_dir, &mut ps, &self_dev);
    }
    Ok(ps)
}

/// [`open_initialized_store`] without recording this device's key's own
/// declaration.
fn open_initialized_store_only(config_dir: &Path, verifier: OwnerVerifier) -> Result<PersistentAccessStore> {
    if !PersistentAccessStore::exists(config_dir) {
        return Err(err(
            ExitKind::NoIdentity,
            "access store is not initialized yet; run `tunlion setup` first",
        ));
    }
    let mut ps = PersistentAccessStore::open_with_verifier(config_dir, Arc::new(verifier))?;
    if ps.store().of_kind(Kind::Genesis).next().is_none() {
        return Err(err(
            ExitKind::NoIdentity,
            "access store has no genesis credential yet; run `tunlion setup` first",
        ));
    }
    Ok(ps)
}

/// The owner-device key held here, added by another owner-device key that
/// named this device, counts once it has declared itself (keys added before
/// that was recorded at enrolment have no such declaration). Record it, the
/// same credential its adder declared, signed by the key itself. Best effort:
/// a failure leaves the key waiting, as before. Returns whether a
/// declaration was written.
fn record_own_declaration(config_dir: &Path, ps: &mut PersistentAccessStore, self_dev: &DeviceKey) -> bool {
    let Some((kp, key_pub)) = read_owner_device_key(config_dir) else { return false };
    let Some(obj) = own_declaration_due(ps.store(), ps.local_state(), self_dev, &key_pub, now_utc_secs()) else {
        return false;
    };
    matches!(ps.insert_signed(&self_declaration(obj, &kp)), Ok(Inserted::New(_)))
}

/// Pure: the declaration the owner-device key `key_pub` held on `self_dev`
/// should make of itself, if it is waiting for one: a live key's declaration
/// that names it a device key on this device.
fn own_declaration_due(
    store: &Store,
    local_state: &filament_peerloop::access_store::LocalState,
    self_dev: &DeviceKey,
    key_pub: &[u8; 32],
    now: u64,
) -> Option<Object> {
    let key = PublicKey::ed25519(*key_pub);
    let now = effective_now(now, store, Some(self_dev), local_state);
    let b = bridge_store(store, Some(self_dev), local_state, BTreeMap::new(), BTreeMap::new(), Vec::new(), now);
    let engine = b.engine(now);
    if engine.declaration_state(&cred_id(&key)) != DeclState::NeedsOwn {
        return None;
    }
    let mut found: Vec<&tunlion_objects::Credential> = store
        .iter()
        .filter_map(|(_, s)| match &s.object {
            Object::CredAdd { cred }
                if cred.key == key
                    && s.signer != key
                    && cred.kind == CredKind::Device
                    && cred.held_on.as_ref() == Some(self_dev)
                    && engine.cred_ok(&AccessSigner::Credential(cred_id(&s.signer))) =>
            {
                Some(cred)
            }
            _ => None,
        })
        .collect();
    found.sort_by(|a, b| a.label.cmp(&b.label));
    found.first().map(|c| Object::CredAdd { cred: (*c).clone() })
}

pub(crate) fn print_or_json_challenge(
    object: &Object,
    ps: Option<&PersistentAccessStore>,
    auth: &OwnerAuthArgs,
    verifier: &OwnerVerifier,
    json_out: bool,
    extra_items: Option<&[(&BatchItem, Option<String>)]>,
    needs_review: Option<bool>,
) -> Result<()> {
    let pub_bytes = if let Some(ref hex_str) = auth.passkey {
        decode_p256_compressed_hex(hex_str, "--passkey")?
    } else if let Some(store_ref) = ps {
        let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
        let now = now_utc_secs();
        let creds = collect_credentials(
            store_ref.store(),
            self_dev.as_ref(),
            store_ref.local_state(),
            now,
        );
        let first_passkey = creds
            .into_iter()
            .find(|c| c.live && c.kind == CredKind::Passkey)
            .ok_or_else(|| {
                err(
                    ExitKind::Usage,
                    "no live passkey in store; pass --passkey <66-hex-compressed-p256>",
                )
            })?;
        first_passkey.key.key.try_into().expect("P256 compressed is 33 bytes")
    } else {
        bail_usage!("--challenge requires --passkey <66-hex-compressed-p256> or an initialized store");
    };

    let pk = PublicKey { alg: Alg::P256, key: pub_bytes.to_vec() };
    let signing_bytes = signing_bytes_for(object, &pk);
    let ch = challenge(&signing_bytes);
    let ch_hex = hex::encode(ch);
    let ch_b64 = URL_SAFE_NO_PAD.encode(ch);

    if json_out {
        let mut payload = json!({
            "ok": true,
            "kind": object.kind().name(),
            "public_key": hex::encode(pub_bytes),
            "rp_id": verifier.rp.rp_id(),
            "challenge_hex": ch_hex,
            "challenge_b64url": ch_b64,
            "signing_bytes_hex": hex::encode(&signing_bytes),
        });
        if let Some(items) = extra_items {
            payload["items"] = Value::Array(
                items
                    .iter()
                    .map(|(it, name)| {
                        json!({
                            "kind": it.object.kind().name(),
                            "summary": describe_object(&it.object),
                            "queued_by": device_id(&it.queued_by),
                            "queued_by_name": name,
                        })
                    })
                    .collect(),
            );
        }
        if let Some(nr) = needs_review {
            payload["needs_review"] = json!(nr);
        }
        ui::json_out(&payload);
    } else {
        ui::say(&format!("WebAuthn challenge ({}):", object.kind().name()));
        ui::say(&format!("  rp_id:      {}", verifier.rp.rp_id()));
        ui::say(&format!("  passkey:    {}", hex::encode(pub_bytes)));
        ui::say(&format!("  challenge:  {ch_b64}"));
        ui::say(&format!("  hex:        {ch_hex}"));
    }
    Ok(())
}

// ---- Command Entry Points ---------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MigrationSummary {
    pub(crate) exposed: usize,
    pub(crate) routes: usize,
    pub(crate) skipped_expose_peers: Vec<(u16, String)>,
}

fn record_signed_object(
    ps: &mut PersistentAccessStore,
    signer_pk: &PublicKey,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
    obj: Object,
    inserted_count: &mut usize,
) -> Result<()> {
    let s = Signed::sign(obj, signer_pk.clone(), sign);
    if matches!(ps.insert_signed(&s)?, Inserted::New(_)) {
        *inserted_count += 1;
    }
    Ok(())
}

fn parse_cidr_prefix(s: &str) -> Option<Prefix> {
    let (addr_str, len_str) = s.trim().split_once('/')?;
    let addr: IpAddr = addr_str.trim().parse().ok()?;
    let len: u8 = len_str.trim().parse().ok()?;
    Prefix::new(addr, len)
}

fn format_last_heard_ago(last_heard: u64, now: u64) -> String {
    if last_heard == 0 {
        return "never".to_string();
    }
    if now <= last_heard {
        return "just now".to_string();
    }
    let secs = now - last_heard;
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

/// List existing durable device records from legacy `devices.json` that still need
/// an explicit `tunlion join <code>`. Does NOT inspect legacy keys or enrol any peer.
fn collect_legacy_device_hints(self_dev: [u8; 32], records: &[Value]) -> Vec<(String, String)> {
    let mut hints = Vec::new();
    let mut seen = BTreeSet::new();
    for rec in records {
        if rec["revoked"].as_bool().unwrap_or(false)
            || rec["certRevoked"].as_bool().unwrap_or(false)
            || rec["ephemeral"].as_bool().unwrap_or(false)
            || rec["invitedAs"].as_str() == Some("person")
        {
            continue;
        }
        let dev_pub = crate::identity::DeviceCert::from_json(&rec["deviceCert"])
            .map(|c| c.device_pub)
            .or_else(|| rec["overlayPub"].as_str().and_then(parse_device_id));
        let Some(pk) = dev_pub else {
            continue;
        };
        if pk == self_dev || !seen.insert(pk) {
            continue;
        }
        let id_hex = device_id(&pk);
        let name = rec["name"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| id_hex[..8].to_string());
        hints.push((name, id_hex));
    }
    hints
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct StoredJoinCode {
    id: String,
    code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    created_at: u64,
    expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claimed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claim_token: Option<String>,
    #[serde(default)]
    used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    used_by: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct JoinCodesFile {
    codes: Vec<StoredJoinCode>,
}

fn join_codes_path(config_dir: &Path) -> PathBuf {
    access_dir(config_dir).join("join-codes.json")
}

fn join_codes_lock_path(config_dir: &Path) -> PathBuf {
    access_dir(config_dir).join("join-codes.lock")
}

fn lock_join_codes(config_dir: &Path) -> Result<AccessLock> {
    let lock_path = join_codes_lock_path(config_dir);
    AccessLock::acquire(&lock_path)
        .with_context(|| format!("lock {}", lock_path.display()))
}

fn load_join_codes(config_dir: &Path) -> Result<JoinCodesFile> {
    let path = join_codes_path(config_dir);
    if !path.exists() {
        return Ok(JoinCodesFile::default());
    }
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
}

fn save_join_codes(config_dir: &Path, file: &JoinCodesFile) -> Result<()> {
    let path = join_codes_path(config_dir);
    let raw = serde_json::to_string_pretty(file)?;
    SecretFile::write_str(&path, &raw)
        .with_context(|| format!("write {}", path.display()))
}

fn prune_expired_join_codes(file: &mut JoinCodesFile, now: u64) {
    file.codes.retain(|c| !c.used && c.expires_at > now);
}

fn mint_stored_join_code(
    root: Hash,
    label: Option<String>,
    now: u64,
    ttl_secs: u64,
) -> Result<StoredJoinCode> {
    let code = MeshJoinCode::generate(root)?;
    let mut id_bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut id_bytes)
        .map_err(|_| anyhow!("random failed"))?;
    Ok(StoredJoinCode {
        id: hex::encode(id_bytes),
        code: code.encode(),
        label,
        created_at: now,
        expires_at: now.saturating_add(ttl_secs),
        claimed_by: None,
        claim_token: None,
        used: false,
        used_by: None,
    })
}

fn create_and_store_join_codes(
    config_dir: &Path,
    root: Hash,
    count: usize,
    hints: &[(String, String)],
    now: u64,
    ttl_secs: u64,
) -> Result<Vec<StoredJoinCode>> {
    let _lock = lock_join_codes(config_dir)?;
    let mut file = load_join_codes(config_dir)?;
    prune_expired_join_codes(&mut file, now);
    let mut minted = Vec::with_capacity(count);
    for idx in 0..count {
        let label = hints.get(idx).map(|(name, _)| name.clone());
        let entry = mint_stored_join_code(root, label, now, ttl_secs)?;
        file.codes.push(entry.clone());
        minted.push(entry);
    }
    save_join_codes(config_dir, &file)?;
    Ok(minted)
}

fn active_join_codes(config_dir: &Path, now: u64) -> Result<Vec<StoredJoinCode>> {
    let _lock = lock_join_codes(config_dir)?;
    let mut file = load_join_codes(config_dir)?;
    let before = file.codes.len();
    prune_expired_join_codes(&mut file, now);
    if file.codes.len() != before {
        save_join_codes(config_dir, &file)?;
    }
    Ok(file
        .codes
        .into_iter()
        .filter(|c| c.claimed_by.is_none() || is_queued_claim(c))
        .collect())
}

/// The claim token of a code whose device was verified by an unattended
/// `accept-join` and whose Enrol waits in `pending`. Only that device can
/// use the code (a per-run token is 32 hex characters, never this).
const QUEUED_CLAIM_TOKEN: &str = "queued";

/// How long a queued claim keeps its code usable for the same device, so the
/// device can fetch its bundle after a person confirms the Enrol.
const QUEUED_CLAIM_TTL_SECS: u64 = 24 * 60 * 60;

fn is_queued_claim(c: &StoredJoinCode) -> bool {
    c.claimed_by.is_some() && c.claim_token.as_deref() == Some(QUEUED_CLAIM_TOKEN)
}

/// How often an unacknowledged join bundle is sent again, and how long the
/// owner keeps trying before it reports the device as not delivered.
pub(crate) const BUNDLE_RESEND_EVERY: Duration = Duration::from_secs(2);
pub(crate) const BUNDLE_DELIVERY_DEADLINE: Duration = Duration::from_secs(30);
/// How long a joiner stays after acknowledging, to answer a resent bundle
/// whose first acknowledgement was lost.
pub(crate) const JOIN_ACK_LINGER: Duration = Duration::from_secs(6);

/// A sealed join bundle on its way to one joiner (signaling peer `peer`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BundleDelivery {
    pub(crate) peer: String,
    /// Names this exact bundle; the joiner computes it from the bytes it
    /// received and its acknowledgement repeats it.
    pub(crate) id: String,
    /// The MAC the acknowledgement must carry (hex): under the code's MAC key,
    /// over the joiner's nonce, its device key and `id`.
    pub(crate) ack_mac: [u8; 32],
    pub(crate) acked: bool,
}

/// The name of one sealed bundle: a hash of its nonce and ciphertext. Pure.
pub(crate) fn bundle_id(nonce: &[u8; 12], ct: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"tunlion/mesh-join-bundle-id/v1\0");
    h.update(nonce);
    h.update(ct);
    hex::encode(&h.finalize()[..16])
}

/// Constant-time comparison of two MACs: the time taken does not depend on
/// where they differ.
fn mac_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Mark the delivery an acknowledgement is for: from that joiner, naming that
/// bundle, with the MAC only the joiner can make. Anything else binds
/// nothing. Pure.
pub(crate) fn bind_join_ack(deliveries: &mut [BundleDelivery], from: &str, data: &Value) -> bool {
    if data["type"].as_str() != Some("mesh-join-ack") {
        return false;
    }
    let Some(id) = data["bundle"].as_str() else { return false };
    let Some(mac) = data["mac"].as_str() else { return false };
    let Ok(mac) = decode_hex_fixed::<32>(mac, "mac") else { return false };
    match deliveries
        .iter_mut()
        .find(|d| d.peer == from && d.id == id && mac_eq(&d.ack_mac, &mac))
    {
        Some(d) => {
            d.acked = true;
            true
        }
        None => false,
    }
}

/// Which deliveries to send again when the resend interval has passed. Pure.
pub(crate) fn bundles_to_resend(deliveries: &[BundleDelivery], since_last_send: Duration) -> Vec<usize> {
    if since_last_send < BUNDLE_RESEND_EVERY {
        return Vec::new();
    }
    deliveries.iter().enumerate().filter(|(_, d)| !d.acked).map(|(i, _)| i).collect()
}

/// When a joiner that activated at `activated_at` may leave, given a copy
/// acknowledged at `now`: a quiet spell after the last copy, but never later
/// than the owner's whole resend window plus one spell, however long copies
/// keep coming. Pure.
pub(crate) fn joiner_linger_until(activated_at: Instant, now: Instant) -> Instant {
    (now + JOIN_ACK_LINGER).min(activated_at + BUNDLE_DELIVERY_DEADLINE + JOIN_ACK_LINGER)
}

/// Whether a joiner that activated may stop: only after its linger, so a
/// resent bundle (its acknowledgement lost) is still answered. Pure.
pub(crate) fn joiner_may_leave(activated: bool, linger_until: Option<Instant>, now: Instant) -> bool {
    activated && linger_until.is_some_and(|t| now >= t)
}

/// The owner's last word to a joiner whose acknowledgement it has bound: the
/// bundle arrived, no copy will be sent again. Pure.
pub(crate) fn join_done_signal(peer: &str, channel: &str, bundle: &str) -> Value {
    json!({ "to": peer, "data": { "type": "mesh-join-done", "channel": channel, "bundle": bundle } })
}

/// Whether a `mesh-join-done` is the one that ends this joiner's wait: it comes
/// from the signaling peer the bundle came from and names that bundle. Anything
/// else changes nothing. Pure.
pub(crate) fn is_join_done_for(activated: Option<&(String, String)>, from: &str, data: &Value) -> bool {
    activated.is_some_and(|(peer, id)| peer == from && data["bundle"].as_str() == Some(id.as_str()))
}

/// Turn this run's claims into queued claims: still bound to the same device,
/// no longer released by this run, and usable for up to a day so the device
/// can fetch its bundle once its Enrol is confirmed.
fn queue_join_code_claims(
    config_dir: &Path,
    claimed: &[(String, String)],
    run_token: &str,
    now: u64,
) -> Result<()> {
    if claimed.is_empty() {
        return Ok(());
    }
    let _lock = lock_join_codes(config_dir)?;
    let mut file = load_join_codes(config_dir)?;
    prune_expired_join_codes(&mut file, now);
    for entry in &mut file.codes {
        if !entry.used
            && entry.claim_token.as_deref() == Some(run_token)
            && claimed
                .iter()
                .any(|(id, dev)| id == &entry.id && entry.claimed_by.as_deref() == Some(dev.as_str()))
        {
            entry.claim_token = Some(QUEUED_CLAIM_TOKEN.to_string());
            entry.expires_at = entry.expires_at.max(now.saturating_add(QUEUED_CLAIM_TTL_SECS));
        }
    }
    save_join_codes(config_dir, &file)?;
    Ok(())
}

fn claim_join_code_atomic(
    config_dir: &Path,
    code_id: &str,
    device_hex: &str,
    run_token: &str,
    now: u64,
) -> Result<bool> {
    let _lock = lock_join_codes(config_dir)?;
    let mut file = load_join_codes(config_dir)?;
    let before = file.codes.len();
    prune_expired_join_codes(&mut file, now);
    let mut dirty = file.codes.len() != before;
    let outcome = match file.codes.iter_mut().find(|c| c.id == code_id) {
        None => false,
        Some(entry) => match entry.claimed_by.as_deref() {
            Some(existing) => {
                existing == device_hex && entry.claim_token.as_deref() == Some(run_token)
            }
            None => {
                entry.claimed_by = Some(device_hex.to_string());
                entry.claim_token = Some(run_token.to_string());
                dirty = true;
                true
            }
        },
    };
    if dirty {
        save_join_codes(config_dir, &file)?;
    }
    Ok(outcome)
}

fn release_claimed_join_codes(
    config_dir: &Path,
    claimed: &[(String, String)],
    run_token: &str,
    now: u64,
) -> Result<()> {
    if claimed.is_empty() {
        return Ok(());
    }
    let _lock = lock_join_codes(config_dir)?;
    let mut file = load_join_codes(config_dir)?;
    prune_expired_join_codes(&mut file, now);
    for entry in &mut file.codes {
        if !entry.used
            && entry.claim_token.as_deref() == Some(run_token)
            && claimed
                .iter()
                .any(|(id, dev)| id == &entry.id && entry.claimed_by.as_deref() == Some(dev.as_str()))
        {
            entry.claimed_by = None;
            entry.claim_token = None;
        }
    }
    save_join_codes(config_dir, &file)?;
    Ok(())
}

fn burn_join_codes(config_dir: &Path, used_ids_and_devs: &[(String, String)], now: u64) -> Result<usize> {
    let _lock = lock_join_codes(config_dir)?;
    let mut file = load_join_codes(config_dir)?;
    for entry in &mut file.codes {
        if let Some((_, dev)) = used_ids_and_devs.iter().find(|(id, _)| id == &entry.id) {
            entry.used = true;
            entry.used_by = Some(dev.clone());
        }
    }
    prune_expired_join_codes(&mut file, now);
    let remaining = file.codes.len();
    save_join_codes(config_dir, &file)?;
    Ok(remaining)
}

/// How an `owner accept-join` run may enrol the devices it verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptJoinMode {
    /// A person at this terminal compares the keys and confirms; the run signs
    /// the Enrol(s) itself (a rank-1 owner-device key is allowed).
    Confirm,
    /// No prompt (no TTY, `--json` or `--yes`): the run signs nothing. It
    /// queues the Enrol(s) into `pending` for a person to confirm with
    /// `tunlion pending confirm`, and delivers bundles only to devices whose
    /// Enrol is already in force in the store.
    Queue,
}

/// `--yes` skips only the prompt, never the key comparison: whenever the
/// prompt is not shown, every joining device must be named by `--expect-key`.
fn validate_accept_join_policy(
    can_prompt: bool,
    yes: bool,
    expected_keys: &BTreeSet<[u8; 32]>,
    auth: &OwnerAuthArgs,
) -> Result<AcceptJoinMode> {
    if can_prompt && !yes {
        return Ok(AcceptJoinMode::Confirm);
    }
    if expected_keys.is_empty() {
        bail_usage!(
            "accept-join without its confirmation prompt (no terminal, --json or --yes) must compare keys: pass --expect-key <64-hex> for each joining device (the key `tunlion join` prints there); --yes skips only the prompt"
        );
    }
    if auth.owner_device || auth.phrase_file.is_some() || auth.assertion_file.is_some() {
        bail_usage!(
            "accept-join without its confirmation prompt signs nothing: it queues the enrolment for `tunlion pending confirm`; drop --primary-device, --phrase-file and --assertion-file"
        );
    }
    Ok(AcceptJoinMode::Queue)
}

/// Pure: may `pending confirm` sign with the on-disk rank-1 owner-device key?
/// Only with a person at the prompt, whatever the batch holds: without one (no
/// terminal or `--yes`) the key on disk would sign for whoever runs the
/// command, so it needs a passkey assertion or the phrase.
fn pending_confirm_allows_rank1(items: &[BatchItem], interactive: bool, yes: bool) -> bool {
    let objects: Vec<Object> = items.iter().map(|i| i.object.clone()).collect();
    interactive && !yes && !resigns_cut_narrowing(&objects)
}

/// Pure: may `pending confirm` offer Touch ID for this batch? A removal of a
/// passkey or primary-device key (rank 2) needs the recovery phrase, so a
/// batch holding one does not offer Touch ID; without a person at the prompt
/// (or with `--yes`) nothing is offered either.
fn pending_confirm_allows_touchid(
    items: &[BatchItem],
    creds: &[CredentialSummary],
    interactive: bool,
    yes: bool,
) -> bool {
    interactive && !yes && batch_allows_touchid(items, creds)
}

/// Pure: may a rank-2 credential (the Touch ID key) sign this batch? A
/// removal of a rank-2 credential needs the phrase, and so does an unfreeze
/// (it may lift a freeze made with a passkey, and the batch cannot see the
/// freeze's signer here). A removal whose target this store does not know is
/// refused too: the safe answer when the rank cannot be established.
fn batch_allows_touchid(items: &[BatchItem], creds: &[CredentialSummary]) -> bool {
    !items.iter().any(|it| match &it.object {
        Object::CredRm { key, .. } => creds
            .iter()
            .find(|c| &c.key == key)
            .is_none_or(|c| c.rank >= 2),
        Object::Unfreeze { .. } => true,
        _ => false,
    })
}

/// Pure: may a rank-2 credential sign these objects outside a pending batch?
/// An unfreeze may lift a passkey's freeze, which only the phrase lifts, and
/// the caller does not resolve the freeze's signer here, so it says no and the
/// phrase decides. Everything else that reaches `sign_now` is grant/freeze/
/// enrol work a passkey may sign.
pub(crate) fn objects_allow_touchid(objects: &[Object]) -> bool {
    !objects.iter().any(|o| matches!(o, Object::Unfreeze { .. }))
}

/// A removal that re-signs kept freezes or removals (the removal screen's
/// keep): those are re-signed at rank 2 only (design section 4). Pure.
fn resigns_cut_narrowing(objects: &[Object]) -> bool {
    objects.iter().any(|o| matches!(o, Object::Remove { .. }))
        && objects.iter().filter(|o| matches!(o, Object::Freeze { .. } | Object::Remove { .. })).count() >= 2
}

/// What to do with one verified joiner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinerPlan {
    /// An owner-signed Enrol for this device is already in force: send the bundle.
    Deliver,
    /// Sign the Enrol in this run (Confirm mode only), then send the bundle.
    Sign,
    /// Queue the Enrol into `pending` (Queue mode, not yet queued).
    Queue,
    /// Queued by an earlier run and not confirmed yet: tell the device to wait.
    AwaitConfirmation,
}

/// Pure: the plan for a verified joiner. A bundle is only ever sent when the
/// device is owner-enrolled in the store, or right after this run signs its
/// Enrol with a person confirming at the prompt.
fn plan_joiner(mode: AcceptJoinMode, owner_enrolled: bool, already_queued: bool) -> JoinerPlan {
    if owner_enrolled {
        return JoinerPlan::Deliver;
    }
    if already_queued {
        return JoinerPlan::AwaitConfirmation;
    }
    match mode {
        AcceptJoinMode::Confirm => JoinerPlan::Sign,
        AcceptJoinMode::Queue => JoinerPlan::Queue,
    }
}

/// Pure: add one `Enrol` pending entry per device, sorted by device key,
/// skipping any already queued. Returns the device keys newly queued.
fn queue_enrol_entries(
    entries: &mut Vec<PendingEntry>,
    devices: &[([u8; 32], String)],
    queued_by: DeviceKey,
    queued_by_name: Option<String>,
) -> Result<Vec<[u8; 32]>> {
    let mut sorted: Vec<&([u8; 32], String)> = devices.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut added = Vec::new();
    let mut taken: std::collections::BTreeMap<[u8; 32], String> =
        crate::device_names::given_names_here().into_iter().collect();
    for (dev, name) in sorted {
        let mut entry = build_pending_entry(
            &crate::device_names::enrol_named_among(&mut taken, *dev, None, name),
            queued_by,
            queued_by_name.clone(),
        )?;
        if entries
            .iter()
            .any(|e| e.kind == entry.kind && e.body_cbor_hex == entry.body_cbor_hex)
        {
            continue;
        }
        entry.note = Some(format!("join code; the device calls itself {name}"));
        entries.push(entry);
        added.push(*dev);
    }
    Ok(added)
}

fn sanitize_peer_label(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "(unnamed)".to_string();
    }
    trimmed.chars().take(64).collect()
}

fn random_32() -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| anyhow!("random failed"))?;
    Ok(out)
}

fn mk_join_uid() -> String {
    let mut buf = [0u8; 6];
    let _ = SystemRandom::new().fill(&mut buf);
    format!("mj-{}", hex::encode(buf))
}

fn decode_hex_fixed<const N: usize>(s: &str, what: &str) -> Result<[u8; N]> {
    let raw = hex::decode(s.trim()).with_context(|| format!("invalid hex for {what}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("{what} must be {N} bytes"))
}

pub(crate) fn resolve_expose_peer_device_key(peer: &str) -> Option<[u8; 32]> {
    // `name:<device>` addresses a device whose name is a keyword (`mine`, `all`).
    let trimmed = crate::expose::peer_name(peer);
    if let Some(dk) = parse_device_id(trimmed) {
        return Some(dk);
    }
    crate::device_names::key_named(
        &crate::device_names::known_devices(),
        &crate::device_names::given_names_here(),
        trimmed,
    )
}

/// The live (unrevoked) connect grants on this device's share `svc`.
fn live_share_grants(store: &Store, target: &Target) -> (Vec<(Hash, Grant)>, BTreeSet<Hash>) {
    let revoked: BTreeSet<Hash> = store
        .of_kind(Kind::Revoke)
        .filter_map(|(_, s)| match &s.object {
            Object::Revoke { grant } => Some(*grant),
            _ => None,
        })
        .collect();
    let live = store
        .of_kind(Kind::Grant)
        .filter_map(|(h, s)| match &s.object {
            Object::Grant(g) if g.verb == GrantVerb::Connect && &g.target == target && !revoked.contains(h) => {
                Some((*h, g.clone()))
            }
            _ => None,
        })
        .collect();
    (live, revoked)
}

/// `expose <port>` on a device with an access store: the port is a share.
/// This device publishes `port-<port>` and grants connect on it to exactly
/// `grantees` (every member when `--peer` names none), signing both with its
/// own key; a live grant to anyone else on that share is revoked. Returns the
/// number of objects written.
pub(crate) fn share_port_in_store(
    ps: &mut PersistentAccessStore,
    self_dev: [u8; 32],
    sign_device: impl Fn(&[u8]) -> Vec<u8>,
    port: u16,
    grantees: &[Grantee],
) -> Result<usize> {
    let self_pk = PublicKey::ed25519(self_dev);
    let svc = format!("port-{port}");
    let target = Target::Service(self_dev, svc.clone());
    let (live, revoked) = live_share_grants(ps.store(), &target);
    let mut n = 0usize;
    record_signed_object(ps, &self_pk, &sign_device, Object::Publish { service: svc, port }, &mut n)?;
    for (h, g) in &live {
        if !grantees.contains(&g.from) {
            record_signed_object(ps, &self_pk, &sign_device, Object::Revoke { grant: *h }, &mut n)?;
        }
    }
    for who in grantees {
        if live.iter().any(|(_, g)| &g.from == who) {
            continue;
        }
        // An object's hash leaves out the signature, so the same grant made
        // again (expose, unexpose, expose) is the one its revoke names. The
        // new one gets a distinct end, a century out.
        // A device this one only paired is reached under that pairing (its
        // newest live pair), and no longer than it; a member through its
        // enrolment.
        let now = now_utc_secs();
        let under = match who {
            Grantee::Device(d)
                if !filament_peerloop::access_store::member_keys(ps.store(), Some(&self_dev), ps.local_state(), now)
                    .contains(d) =>
            {
                filament_peerloop::access_gate::live_pair_of(ps.store(), ps.local_state(), self_dev, *d, now)
            }
            _ => None,
        };
        let mut grant = Grant {
            from: who.clone(),
            verb: GrantVerb::Connect,
            target: target.clone(),
            until: under.and_then(|(_, until)| until),
            intro: under.map(|(pair, _)| pair),
        };
        let hash_of = |g: &Grant| Signed::sign(Object::Grant(g.clone()), self_pk.clone(), |_| Vec::new()).hash();
        let mut end = now_utc_secs().saturating_add(100 * 365 * 86_400);
        while revoked.contains(&hash_of(&grant)) {
            grant.until = Some(end);
            end += 1;
        }
        record_signed_object(ps, &self_pk, &sign_device, Object::Grant(grant), &mut n)?;
    }
    Ok(n)
}

/// `unexpose <port>` on a device with an access store: every live connect
/// grant on the share is revoked (this device may revoke any grant on its own
/// service). The publish stays, since no object retracts one; with no grant
/// it opens nothing. Returns the number of grants revoked.
pub(crate) fn unshare_port_in_store(
    ps: &mut PersistentAccessStore,
    self_dev: [u8; 32],
    sign_device: impl Fn(&[u8]) -> Vec<u8>,
    port: u16,
) -> Result<usize> {
    let self_pk = PublicKey::ed25519(self_dev);
    let target = Target::Service(self_dev, format!("port-{port}"));
    let (live, _) = live_share_grants(ps.store(), &target);
    let mut n = 0usize;
    for (h, _) in &live {
        record_signed_object(ps, &self_pk, &sign_device, Object::Revoke { grant: *h }, &mut n)?;
    }
    Ok(n)
}

/// The grantees `expose --peer` names: each name must resolve to a device key
/// (no name is dropped). `all` is everyone; `mine` is each key in `mine`
/// (the owner's own devices); no name means everyone (a binding saved before
/// `--peer` was required).
pub(crate) fn expose_grantees(peers: Option<&[String]>, mine: &[[u8; 32]]) -> Result<Vec<Grantee>> {
    use crate::expose::{is_keyword, PEER_ALL, PEER_MINE};
    let Some(names) = peers.filter(|p| !p.is_empty()) else {
        return Ok(vec![Grantee::All]);
    };
    // `all` is everyone, whatever else is named alongside it.
    if names.iter().any(|n| is_keyword(n, PEER_ALL)) {
        return Ok(vec![Grantee::All]);
    }
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    for name in names {
        if is_keyword(name, PEER_MINE) {
            // `mine`: each of the owner's own devices this one knows now.
            for k in mine {
                if !out.contains(&Grantee::Device(*k)) {
                    out.push(Grantee::Device(*k));
                }
            }
            continue;
        }
        match resolve_expose_peer_device_key(name) {
            Some(k) if !out.contains(&Grantee::Device(k)) => out.push(Grantee::Device(k)),
            Some(_) => {}
            None => unknown.push(name.as_str()),
        }
    }
    if !unknown.is_empty() {
        bail_usage!(
            "expose --peer names no device this one knows the key of: {}. Pair with it first, or name it by its device key",
            unknown.join(", ")
        );
    }
    Ok(out)
}

/// Open this device's access store and its signing key for `expose` and
/// `unexpose`, or `None` when there is no store (then `setup` migrates
/// expose.json).
pub(crate) fn open_store_for_share() -> Result<Option<(PersistentAccessStore, crate::overlay::Identity)>> {
    let config_dir = crate::settings::config_dir();
    if !PersistentAccessStore::has_files(&config_dir) {
        return Ok(None);
    }
    let ps = PersistentAccessStore::open_with_verifier(&config_dir, Arc::new(OwnerVerifier::tunlion()))?;
    let id = crate::overlay::load_identity().context("load the local device key")?;
    Ok(Some((ps, id)))
}

#[allow(clippy::too_many_arguments)]
fn migrate_legacy_config_into_store(
    ps: &mut PersistentAccessStore,
    self_dev: [u8; 32],
    sign_device: impl Fn(&[u8]) -> Vec<u8>,
    owner_pk: &PublicKey,
    sign_owner: impl Fn(&[u8]) -> Vec<u8>,
    expose_bindings: &[crate::expose::Binding],
    advertised_routes: &[String],
    explicit_only_setting: Option<bool>,
    resolve_peer: impl Fn(&str) -> Option<[u8; 32]>,
    inserted_count: &mut usize,
) -> Result<MigrationSummary> {
    let mut summary = MigrationSummary::default();
    let self_pk = PublicKey::ed25519(self_dev);

    for binding in expose_bindings {
        let svc = format!("port-{}", binding.port);
        record_signed_object(
            ps,
            &self_pk,
            &sign_device,
            Object::Publish { service: svc.clone(), port: binding.port },
            inserted_count,
        )?;
        // The `all` keyword is the everyone grant below; `mine` is each own
        // device this one knows, by key.
        let peers: Option<Vec<String>> = binding.peers.as_ref().filter(|p| {
            !p.iter().any(|x| crate::expose::is_keyword(x, crate::expose::PEER_ALL))
        }).map(|p| {
            p.iter()
                .flat_map(|x| {
                    if crate::expose::is_keyword(x, crate::expose::PEER_MINE) {
                        crate::expose::own_keys(&crate::expose::reachers()).iter().map(hex::encode).collect::<Vec<String>>()
                    } else {
                        vec![x.clone()]
                    }
                })
                .collect()
        });
        // Everyone only for a binding that names no one, or names `all`: a
        // `mine` with no own device known grants nothing, never everyone.
        let everyone = binding.peers.as_ref().is_none_or(|p| p.is_empty()) || peers.is_none();
        match &peers {
            Some(peers) if !everyone => {
                // An owner-proof grant counts only for a member of the mesh
                // (enrolled, or joined by key); a peer that is only paired
                // would get a grant that rests on nothing, so it is skipped
                // and said.
                let members = filament_peerloop::access_store::member_keys(
                    ps.store(),
                    Some(&self_dev),
                    ps.local_state(),
                    now_utc_secs(),
                );
                for peer in peers {
                    if let Some(pk) = resolve_peer(peer).filter(|pk| members.contains(pk)) {
                        record_signed_object(
                            ps,
                            owner_pk,
                            &sign_owner,
                            Object::Grant(Grant {
                                intro: None,
                                from: Grantee::Device(pk),
                                verb: GrantVerb::Connect,
                                target: Target::Service(self_dev, svc.clone()),
                                until: None,
                            }),
                            inserted_count,
                        )?;
                    } else {
                        summary.skipped_expose_peers.push((binding.port, peer.clone()));
                    }
                }
            }
            _ => {
                record_signed_object(
                    ps,
                    owner_pk,
                    &sign_owner,
                    Object::Grant(Grant {
                        intro: None,
                        from: Grantee::All,
                        verb: GrantVerb::Connect,
                        target: Target::Service(self_dev, svc),
                        until: None,
                    }),
                    inserted_count,
                )?;
            }
        }
        summary.exposed += 1;
    }

    for cidr in advertised_routes {
        let Some(prefix) = parse_cidr_prefix(cidr) else {
            continue;
        };
        record_signed_object(
            ps,
            owner_pk,
            &sign_owner,
            Object::Grant(Grant {
                intro: None,
                from: Grantee::All,
                verb: GrantVerb::Route(prefix),
                target: Target::Device(self_dev),
                until: None,
            }),
            inserted_count,
        )?;
        summary.routes += 1;
    }

    if let Some(exp) = explicit_only_setting {
        ps.update_local_settings(|ls| {
            if ls.explicit_only.is_none() {
                ls.explicit_only = Some(exp);
            }
        })?;
    }

    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn setup_cmd(
    posture_arg: Option<String>,
    name: Option<String>,
    owner_device: bool,
    window_secs: u64,
    phrase_out: Option<PathBuf>,
    phrase_file: Option<String>,
    add_passkey: Option<String>,
    passkey_label: String,
    join_codes: Option<usize>,
    json_output: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    if window_secs == 0 {
        bail_usage!("--window-secs must be greater than zero");
    }

    if let Some(ref out) = phrase_out {
        if out == Path::new("-") {
            bail_usage!("--phrase-out expects a file path, not '-'");
        }
        if is_inside_dir(out, &config_dir) {
            bail_usage!(
                "--phrase-out cannot point inside {}; the recovery phrase must never be stored in the config directory",
                config_dir.display()
            );
        }
    }

    if PersistentAccessStore::exists(&config_dir) {
        bail_usage!(
            "access mesh is already set up here; run `tunlion owner status` or `tunlion reset` to start over"
        );
    }

    let verifier = Arc::new(OwnerVerifier::tunlion());
    let mut ps = PersistentAccessStore::open_with_verifier(&config_dir, verifier)?;
    let existing_root = ps.store().of_kind(Kind::Genesis).next().and_then(|(_, s)| {
        if let Object::Genesis { cred } = &s.object {
            Some(owner_fingerprint(&cred.key))
        } else {
            None
        }
    });
    let resumed = existing_root.is_some();

    let interactive = interactive_allowed() && !yes;

    if !interactive {
        let mut missing = Vec::new();
        if !yes {
            missing.push("--yes");
        }
        if resumed {
            if phrase_file.is_none() {
                missing.push("--phrase-file - (phrase on stdin)");
            }
        } else if phrase_out.is_none() && phrase_file.is_none() {
            missing.push("--phrase-out <path> (or --phrase-file - with the phrase on stdin)");
        }
        if !missing.is_empty() {
            bail_usage!(
                "non-interactive setup requires {}",
                missing.join(" and ")
            );
        }
    }
    if resumed && phrase_out.is_some() && phrase_file.is_none() {
        bail_usage!(
            "cannot regenerate a new phrase while resuming an incomplete setup; pass `--phrase-file -` with the phrase on stdin"
        );
    }

    let posture = if let Some(ref p) = posture_arg {
        Posture::parse(p)?
    } else if interactive {
        ui::say("");
        ui::say("What should your devices be able to do with each other?");
        ui::say("  1. Send files (recommended)  [default]");
        ui::say("  2. Files and shared folders");
        ui::say("  3. Everything, including shell (homelabs)");
        let ans = crate::prompt_line("  Choice [1]: ")?;
        if ans.is_empty() {
            Posture::Files
        } else {
            Posture::parse(&ans)?
        }
    } else {
        Posture::Files
    };

    let (phrase, generated) = if resumed {
        let p = match phrase_file {
            Some(ref path) => read_phrase_input(path)?,
            None => {
                let words = Zeroizing::new(crate::prompt_secret(
                    "  Resuming incomplete setup; enter your 12-word recovery phrase: ",
                )?);
                RecoveryPhrase::parse(&words)
                    .map_err(|e| err(ExitKind::Usage, format!("{e}")))?
            }
        };
        let got_root = owner_fingerprint(&p.signing_key().public_key());
        if Some(got_root) != existing_root {
            return Err(err(
                ExitKind::Denied,
                "recovery phrase does not match the incomplete setup's genesis credential (or run `tunlion reset` to start over)",
            ));
        }
        (p, false)
    } else {
        match phrase_file {
            Some(ref p) => (read_phrase_input(p)?, false),
            None => (
                RecoveryPhrase::generate().map_err(|e| anyhow!("generate recovery phrase: {e}"))?,
                true,
            ),
        }
    };
    let words_joined = Zeroizing::new(phrase.words().join(" "));

    if let Some(ref out_path) = phrase_out {
        if !resumed {
            crate::write_owner_only_file(out_path, &words_joined)
                .with_context(|| format!("write recovery phrase to {}", out_path.display()))?;
        }
    } else if generated && interactive {
        ui::critical("");
        ui::critical("Recovery phrase (write these 12 words down offline; they are never stored on disk):");
        for (i, row) in phrase.words().chunks(4).enumerate() {
            let line = row
                .iter()
                .enumerate()
                .map(|(j, w)| format!("{:>2}. {:<10}", i * 4 + j + 1, w))
                .collect::<Vec<_>>()
                .join("  ");
            ui::critical(&format!("  {line}"));
        }
        ui::critical("");
        let _ = crate::prompt_line("  Press Enter once you have saved your recovery phrase: ")?;
    }

    if let Some(ref n) = name {
        crate::config_set("name", n)?;
    }

    let overlay_id = crate::overlay::load_identity()
        .context("load or create local overlay device key")?;
    let self_dev = overlay_id.pubkey().as_ref().try_into().unwrap();
    let sk = phrase.signing_key();
    let genesis_pk = sk.public_key();
    let root = owner_fingerprint(&genesis_pk);
    ps.set_root_cas(root)?;

    let mut inserted_count = 0usize;
    let sign_phrase_fn = |m: &[u8]| sk.sign(m).to_vec();

    if !resumed {
        record_signed_object(
            &mut ps,
            &genesis_pk,
            sign_phrase_fn,
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: genesis_pk.clone(),
                    label: "recovery-phrase".to_string(),
                    held_on: None,
                },
            },
            &mut inserted_count,
        )?;
    }
    record_signed_object(
        &mut ps,
        &genesis_pk,
        sign_phrase_fn,
        Object::Mesh { window: window_secs, until: None },
        &mut inserted_count,
    )?;
    record_signed_object(
        &mut ps,
        &genesis_pk,
        sign_phrase_fn,
        crate::device_names::enrol_named_among(&mut Default::default(), self_dev, None, &crate::display_name()),
        &mut inserted_count,
    )?;

    let now = now_utc_secs();
    let fleet_records = crate::devices_store::store().devices_records();
    let legacy_hints = collect_legacy_device_hints(self_dev, &fleet_records);
    let legacy_key_present = false;
    let join_code_count = join_codes.unwrap_or(legacy_hints.len());
    let minted_join_codes = create_and_store_join_codes(
        &config_dir,
        root,
        join_code_count,
        &legacy_hints,
        now,
        DEFAULT_JOIN_CODE_TTL_SECS,
    )?;

    let mut grant_names = Vec::new();
    for v in posture.verbs() {
        grant_names.push(match v {
            Verb::Files => "files",
            Verb::Folders => "folders",
            Verb::Shell => "shell",
        });
        record_signed_object(
            &mut ps,
            &genesis_pk,
            sign_phrase_fn,
            Object::Grant(Grant {
                intro: None,
                from: Grantee::All,
                verb: GrantVerb::Use(v),
                target: Target::All,
                until: None,
            }),
            &mut inserted_count,
        )?;
    }

    let mut owner_device_pub_hex: Option<String> = None;
    if owner_device {
        let kp = if resumed && owner_device_key_path(&config_dir).exists() {
            load_owner_device_key(&config_dir)?
        } else {
            let (pkcs8, _) = new_owner_device_key()?;
            write_owner_device_key_file(&config_dir, &pkcs8)?;
            load_owner_device_key(&config_dir)?
        };
        let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B");
        let pub_hex = hex::encode(pub_bytes);
        owner_device_pub_hex = Some(pub_hex);
        let obj = Object::CredAdd {
            cred: Credential {
                kind: CredKind::Device,
                key: PublicKey::ed25519(pub_bytes),
                label: crate::display_name(),
                held_on: Some(self_dev),
            },
        };
        record_signed_object(&mut ps, &genesis_pk, sign_phrase_fn, obj.clone(), &mut inserted_count)?;
        if matches!(ps.insert_signed(&self_declaration(obj, &kp))?, Inserted::New(_)) {
            inserted_count += 1;
        }
    }

    let mut passkey_hex: Option<String> = None;
    if let Some(ref pk_hex) = add_passkey {
        let pk_bytes = decode_p256_compressed_hex(pk_hex, "--add-passkey")?;
        passkey_hex = Some(hex::encode(pk_bytes));
        record_signed_object(
            &mut ps,
            &genesis_pk,
            sign_phrase_fn,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: PublicKey { alg: Alg::P256, key: pk_bytes.to_vec() },
                    label: passkey_label,
                    held_on: None,
                },
            },
            &mut inserted_count,
        )?;
    }

    let expose_bindings = crate::expose::load();
    let advertised_routes = crate::l3::advertised_prefixes();
    let explicit_only_setting = match crate::settings::get_str("explicit-only", None).as_deref() {
        Some("on") => Some(true),
        Some("off") => Some(false),
        _ => None,
    };
    let migration = migrate_legacy_config_into_store(
        &mut ps,
        self_dev,
        |m| overlay_id.sign(m).to_vec(),
        &genesis_pk,
        sign_phrase_fn,
        &expose_bindings,
        &advertised_routes,
        explicit_only_setting,
        resolve_expose_peer_device_key,
        &mut inserted_count,
    )?;

    if owner_device {
        ps.update_local_settings(|ls| {
            // Owner devices default to explicit exposure (design section 3 rule 6).
            if ls.explicit_only.is_none() {
                ls.explicit_only = Some(true);
            }
        })?;
    }

    ps.record_heard(now)?;
    ps.mark_setup_complete_and_activate(&self_dev)?;
    let _ = crate::ctl::try_access_sync().await;

    let mesh_id = hash_id(&root);
    let dev_hex = device_id(&self_dev);
    let phrase_pub_hex = hex::encode(&genesis_pk.key);

    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "resumed": resumed,
            "mesh_id": mesh_id,
            "device_key": dev_hex,
            "posture": posture.as_str(),
            "grants": grant_names,
            "window_secs": window_secs,
            "owner_device": owner_device,
            "owner_device_key": owner_device_pub_hex,
            "phrase_public_key": phrase_pub_hex,
            "passkey_added": passkey_hex,
            "objects_inserted": inserted_count,
            "join_code_ttl_secs": DEFAULT_JOIN_CODE_TTL_SECS,
            "join_codes": minted_join_codes.iter().map(|c| json!({
                "code": c.code,
                "label": c.label,
                "expires_at": c.expires_at,
            })).collect::<Vec<_>>(),
            "legacy_devices": legacy_hints.iter().map(|(n, id)| json!({
                "name": n,
                "device_key": id,
                "status": "needs_join",
            })).collect::<Vec<_>>(),
            "legacy_key_present": legacy_key_present,
            "phrase_out_notice": (phrase_out.is_some() && !resumed).then_some(PHRASE_OUT_NOTICE.trim()),
            "migrated_exposed": migration.exposed,
            "migrated_routes": migration.routes,
            "skipped_expose_peers": migration.skipped_expose_peers.iter().map(|(p, name)| json!({"port": p, "peer": name})).collect::<Vec<_>>(),
        }));
    } else {
        let heading = if resumed {
            "Mesh setup resumed and initialized"
        } else {
            "Mesh initialized"
        };
        ui::say(&format!("{} {heading} ({})", ui::paint(ui::Tone::Ok, "ok"), &mesh_id[..12]));
        ui::say(&format!("  device:   {}", &dev_hex[..12]));
        ui::say(&format!("  posture:  {} ({})", posture.as_str(), grant_names.join(", ")));
        if let Some(ref out_path) = phrase_out {
            if !resumed {
                ui::say(&format!("  phrase:   written once to {}", out_path.display()));
                ui::say(&ui::paint(ui::Tone::Warn, PHRASE_OUT_NOTICE));
            }
        }
        if let Some(ref od) = owner_device_pub_hex {
            ui::say(&format!("  owner key added: {}", &od[..12]));
        }
        if let Some(ref pk) = passkey_hex {
            ui::say(&format!("  passkey added: {}", &pk[..12]));
        }
        if !legacy_hints.is_empty() {
            ui::say(&format!(
                "  legacy:   {} other device(s) still need `tunlion join <code>`:",
                legacy_hints.len()
            ));
            for (n, _) in &legacy_hints {
                ui::say(&format!("    * {n} -> still needs `tunlion join <code>`"));
            }
        }
        if !minted_join_codes.is_empty() {
            ui::say(&format!(
                "  join codes (single-use, expires in {}m):",
                DEFAULT_JOIN_CODE_TTL_SECS / 60
            ));
            for c in &minted_join_codes {
                if let Some(ref label) = c.label {
                    ui::say(&format!("    * [{label}] tunlion join {}", c.code));
                } else {
                    ui::say(&format!("    * tunlion join {}", c.code));
                }
            }
            ui::say("  accept:   run `tunlion owner accept-join` here while those devices join");
        }
        if legacy_key_present {
                    }
        if migration.exposed > 0 || migration.routes > 0 {
            ui::say(&format!(
                "  migrated: {} exposed port(s), {} advertised route(s)",
                migration.exposed, migration.routes
            ));
        }
        for (port, peer) in &migration.skipped_expose_peers {
            ui::say(&format!(
                "  warning:  skipped expose peer '{peer}' for port {port}: not a member of your mesh"
            ));
        }
        ui::say("  next: tunlion owner list");
    }
    Ok(())
}

/// What a bare `owner add-passkey` adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddChoice {
    Chip,
    SecurityKey,
}

/// The picker's rows for a bare `owner add-passkey`: only what this device
/// can add now, the device's own chip first. Pure.
pub(crate) fn add_passkey_rows(chip: bool, security_key: bool) -> Vec<(AddChoice, &'static str)> {
    let mut rows = Vec::new();
    if chip {
        rows.push((AddChoice::Chip, "This Mac's security chip (Touch ID)"));
    }
    if security_key {
        // Windows's own dialog offers a key (USB or NFC) and a phone alike.
        let label = if cfg!(windows) { "A security key or phone" } else { "A security key (USB)" };
        rows.push((AddChoice::SecurityKey, label));
    }
    rows
}

/// Choose what a bare `owner add-passkey` adds: the picker (the main menu's)
/// when there is a choice and a person at a terminal; the only choice
/// without asking; without a terminal, the Mac's chip as before, or the
/// security key, which needs a person at a terminal anyway.
fn add_passkey_choice(chip: bool, security_key: bool, interactive: bool) -> Result<AddChoice> {
    let rows = add_passkey_rows(chip, security_key);
    match rows.as_slice() {
        [] => Err(err(
            ExitKind::Usage,
            "this device can create no passkey (no Touch ID and no security key support). A passkey made elsewhere is added by \
             giving its public key to this same command",
        )),
        [(only, _)] => Ok(*only),
        _ if !interactive => Ok(rows[0].0),
        _ => {
            let items: Vec<String> = rows.iter().map(|(_, l)| l.to_string()).collect();
            match crate::codeentry::pick("Add an owner key", &items)? {
                Some(i) => Ok(rows[i].0),
                None => Err(err(ExitKind::Denied, "Cancelled. Nothing was added.")),
            }
        }
    }
}

/// `owner add-passkey` with no key on macOS: create this Mac's Touch ID key,
/// add it as a rank-2 passkey held on this device (the recovery phrase approves
/// the addition, as for any passkey), then record the key's own declaration
/// with one Touch ID touch so it counts without the phrase from then on. The
/// sealed key and its public key are written before the credential exists; a
/// run that fails leaves an orphan the prompt never offers (it is not live),
/// and a retry replaces it. A live key is never overwritten.
async fn add_touchid_key_cmd(
    config_dir: &Path,
    ps: &mut PersistentAccessStore,
    label: &str,
    auth: &OwnerAuthArgs,
    verifier: &OwnerVerifier,
    json_output: bool,
) -> Result<()> {
    local_add_needs_phrase(auth)?;
    // A run that cannot finish must not create a sealed key. The key is bound
    // to the hosted relying party, and the add is approved by the phrase:
    // refuse before the key exists, not after the person has touched the
    // sensor and the run fails.
    if auth.rp_id.is_some() || auth.origin.is_some() {
        bail_usage!(
            "a Touch ID key is bound to the hosted relying party; it cannot be created with --rp-id or --origin"
        );
    }
    if auth.phrase_file.is_none() && !interactive_allowed() {
        bail_usage!(
            "adding a Touch ID key needs the recovery phrase: run it at a terminal, or pipe the phrase with --phrase-file -"
        );
    }
    if !crate::touchid::available() {
        bail_usage!(
            "cannot create a Touch ID key on this device: pass the passkey public key as <HEX> (33-byte SEC1 compressed P-256, 66 hex chars)"
        );
    }
    let self_dev = crate::overlay::overlay_pubkey_bytes()?;
    let creds = collect_credentials(ps.store(), Some(&self_dev), ps.local_state(), now_utc_secs());
    if let Some(existing) = crate::touchid::stored_public_key(config_dir) {
        if let Some(kept) = touchid_key_kept(&creds, &existing) {
            let key_hex = hex::encode(existing);
            let sealed = crate::touchid::paths(config_dir).sealed;
            let msg = if kept.live {
                format!(
                    "a Touch ID key is already stored here ({}), and it is live as '{}'; remove that owner key first",
                    &key_hex[..16],
                    kept.label
                )
            } else {
                format!(
                    "a Touch ID key is stored here ({}), and its credential '{}' is not live (its device is frozen, or a key it rests on was cut) but not removed: it counts again once that is lifted, so its key is kept. To replace it instead, move {} aside first",
                    &key_hex[..16],
                    kept.label,
                    sealed.display()
                )
            };
            return Err(err(ExitKind::Denied, msg));
        }
    }
    let public = crate::touchid::create_key(config_dir)?;
    let key_hex = hex::encode(public);
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    let obj = Object::CredAdd {
        cred: Credential {
            kind: CredKind::Passkey,
            key,
            label: label.to_string(),
            held_on: Some(self_dev),
        },
    };
    if !json_output {
        ui::say("  Creating this Mac's Touch ID key: one touch now, then the recovery phrase approves adding it.");
    }
    // KEYDECL: the key's own declaration, signed by the key with one Touch ID
    // touch, made before the phrase is asked for so a refused prompt records
    // nothing. Its adder names this device and the same rank, so it counts.
    let declaration = sign_object_named(config_dir, obj.clone(), verifier)?;
    let (signed, counter_upd) = sign_with_owner_auth(config_dir, ps, obj, auth, false, false, verifier)?;
    require_phrase_signed(ps.store(), &signed)?;
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    ps.insert_signed(&declaration).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    persist_counter_update(config_dir, counter_upd)?;
    // Holding an owner key makes this an owner device: explicit-only by
    // default, as for a local owner-device key.
    ps.update_local_settings(|ls| {
        if ls.explicit_only.is_none() {
            ls.explicit_only = Some(true);
        }
    })?;
    let _ = crate::ctl::try_access_sync().await;
    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "action": "add-passkey",
            "object_hash": hash_id(&signed.hash()),
            "label": label,
            "public_key": key_hex,
            "held_on": device_id(&self_dev),
        }));
    } else {
        ui::say(&format!(
            "{} Added Touch ID key '{}' ({}); owner actions on this Mac now ask for a touch",
            ui::paint(ui::Tone::Ok, "ok"),
            label,
            &key_hex[..16]
        ));
    }
    Ok(())
}

pub(crate) async fn owner_cmd(
    action: Option<OwnerAction>,
    server: &str,
    json_output: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    match action.unwrap_or(OwnerAction::List) {
        OwnerAction::Status => {
            if !PersistentAccessStore::exists(&config_dir) {
                let has_files = PersistentAccessStore::has_files(&config_dir);
                if json_output {
                    ui::json_out(&json!({
                        "ok": true,
                        "active": false,
                        "has_files": has_files,
                    }));
                } else if has_files {
                    ui::say(
                        "Access store: inactive (partial files present; run `tunlion owner repair` or `tunlion setup`)",
                    );
                } else {
                    ui::say("Access store: inactive (run `tunlion setup` to initialize)");
                }
                return Ok(());
            }
            let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
            let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
            let now = now_utc_secs();
            let creds = collect_credentials(ps.store(), self_dev.as_ref(), ps.local_state(), now);
            let live_creds = creds.iter().filter(|c| c.live).count();
            let own_history_count = self_dev
                .as_ref()
                .map(|d| ps.store().history(d).len())
                .unwrap_or(0);
            let ls = ps.local_state();
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "active": true,
                    "mesh_id": ls.root,
                    "object_count": ps.store().len(),
                    "credential_count": creds.len(),
                    "live_credential_count": live_creds,
                    "needs_own_declaration_count": creds.iter().filter(|c| c.state == STATE_NEEDS_OWN).count(),
                    "own_history_count": own_history_count,
                    "own_history_cap": MAX_OWN_HISTORY_ENTRIES,
                    "denied_history_cap": HISTORY_DENIED_CAP,
                    "history_full": ls.history_full,
                    "last_heard": ls.last_heard,
                    "tamper_alerts": ls.tamper_alerts.len(),
                }));
            } else {
                let mesh_short = ls
                    .root
                    .as_deref()
                    .map(|r| &r[..12.min(r.len())])
                    .unwrap_or("-");
                ui::say(&format!("Access store: active (mesh {mesh_short})"));
                ui::say(&format!("  objects:      {}", ps.store().len()));
                let unanchored = creds.iter().filter(|c| c.state == STATE_NEEDS_OWN).count();
                ui::say(&format!(
                    "  credentials:  {}/{} live{}",
                    live_creds,
                    creds.len(),
                    if unanchored > 0 {
                        format!(" ({unanchored} need their own declaration: run `tunlion up` on the device holding each)")
                    } else {
                        String::new()
                    }
                ));
                ui::say(&format!(
                    "  own history:  {own_history_count}/{MAX_OWN_HISTORY_ENTRIES} (denied cap {HISTORY_DENIED_CAP})"
                ));
                ui::say(&format!(
                    "  last heard:   {}",
                    format_last_heard_ago(ls.last_heard, now)
                ));
                if ls.history_full {
                    ui::say("  warning:      own history capacity reached");
                }
                if !ls.tamper_alerts.is_empty() {
                    ui::say(&format!(
                        "  warning:      {} peer history alert(s) recorded",
                        ls.tamper_alerts.len()
                    ));
                }
            }
            Ok(())
        }
        OwnerAction::Repair => {
            if !yes {
                if !interactive_allowed() {
                    bail_usage!(
                        "repairing the access store in non-interactive mode requires --yes"
                    );
                }
                if !confirm_yes_no(
                    "  Scan and rewrite the access object log, quarantining corrupt frames? [y/N]: ",
                    false,
                )? {
                    bail!("cancelled");
                }
            }
            let self_dev = crate::overlay::overlay_pubkey_bytes()?;
            let report = repair_store(&config_dir, &self_dev, &OwnerVerifier::tunlion())?;
            let _ = crate::ctl::try_access_sync().await;
            let mesh_id = report.root.map(|r| hash_id(&r));
            let q_str = report
                .quarantine_path
                .as_ref()
                .map(|p| p.display().to_string());
            let lq_str = report
                .local_quarantined
                .as_ref()
                .map(|p| p.display().to_string());
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "action": "repair",
                    "kept_objects": report.kept_objects,
                    "dropped_frames": report.dropped_frames,
                    "refused_objects": report.refused_objects,
                    "active": report.active,
                    "mesh_id": mesh_id,
                    "quarantine_path": q_str,
                    "local_quarantined": lq_str,
                    "local_lost_fields": report.local_lost_fields,
                }));
            } else {
                ui::say(&format!(
                    "{} Repaired access store ({} objects kept, {} frames quarantined, active={})",
                    ui::paint(ui::Tone::Ok, "ok"),
                    report.kept_objects,
                    report.dropped_frames,
                    report.active
                ));
                if let Some(ref qp) = q_str {
                    ui::say(&format!("  quarantined frames: {qp}"));
                }
                if let Some(ref lqp) = lq_str {
                    ui::say(&format!("  quarantined local.json: {lqp}"));
                }
                if !report.local_lost_fields.is_empty() {
                    ui::say(&format!(
                        "  local.json missing fields reset: {}",
                        report.local_lost_fields.join(", ")
                    ));
                }
            }
            Ok(())
        }
        OwnerAction::List => {
            let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
            let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
            let now = now_utc_secs();
            let creds = collect_credentials(ps.store(), self_dev.as_ref(), ps.local_state(), now);
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "mesh_id": ps.local_state().root,
                    "credentials": creds.iter().map(|c| json!({
                        "kind": cred_kind_name(c.kind),
                        "rank": c.rank,
                        "label": c.label,
                        "alg": c.alg,
                        "public_key": c.key_hex,
                        "held_on": c.held_on,
                        // Held on this device: the app's Fleet page names it.
                        "here": c.held_on.is_some() && c.held_on == self_dev.as_ref().map(device_id),
                        "live": c.live,
                        "removed": c.removed,
                        "state": c.state,
                    })).collect::<Vec<_>>(),
                }));
            } else {
                ui::say(&format!(
                    "Owner keys (mesh {})",
                    ps.local_state().root.as_deref().map(|r| &r[..12.min(r.len())]).unwrap_or("-")
                ));
                for c in &creds {
                    let state = if c.state == STATE_NEEDS_OWN {
                        "waiting for its own declaration (recorded by `tunlion up` on the device holding it)"
                    } else {
                        c.state
                    };
                    let held = c
                        .held_on
                        .as_deref()
                        .map(|d| format!(" [on {}]", &d[..8]))
                        .unwrap_or_default();
                    ui::say(&format!(
                        "  [rank {}] {:<8} {:<18} {} ({}{})",
                        c.rank,
                        cred_kind_name(c.kind),
                        c.label,
                        &c.key_hex[..16],
                        state,
                        held
                    ));
                }
            }
            Ok(())
        }
        OwnerAction::AddPasskey { public_key, label, auth } => {
            let verifier = verifier_from_args(&auth)?;
            let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
            let Some(key_hex) = public_key else {
                return match add_passkey_choice(
                    crate::touchid::available(),
                    crate::roaming::available(),
                    interactive_allowed() && !json_output,
                )? {
                    AddChoice::Chip => {
                        let label = label.as_deref().unwrap_or("Touch ID");
                        add_touchid_key_cmd(&config_dir, &mut ps, label, &auth, &verifier, json_output).await
                    }
                    AddChoice::SecurityKey => {
                        crate::roaming::add_cmd(&config_dir, &mut ps, label.as_deref(), &auth, &verifier, json_output).await
                    }
                };
            };
            let label = label.unwrap_or_else(|| "passkey".to_string());
            let pk_bytes = decode_p256_compressed_hex(&key_hex, "<HEX>")?;
            let obj = Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: PublicKey { alg: Alg::P256, key: pk_bytes.to_vec() },
                    label: label.clone(),
                    held_on: None,
                },
            };
            foreign_add_needs_phrase(&auth, &key_hex)?;
            let (signed, counter_upd) = sign_with_owner_auth(&config_dir, &ps, obj, &auth, false, false, &verifier)?;
            require_phrase_signed(ps.store(), &signed)?;
            ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
            persist_counter_update(&config_dir, counter_upd)?;
            let _ = crate::ctl::try_access_sync().await;
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "action": "add-passkey",
                    "object_hash": hash_id(&signed.hash()),
                    "label": label,
                    "public_key": key_hex,
                }));
            } else {
                ui::say(&format!(
                    "{} Added passkey '{}' ({})",
                    ui::paint(ui::Tone::Ok, "ok"),
                    label,
                    &key_hex[..16]
                ));
            }
            Ok(())
        }
        OwnerAction::AddDevice { label, device_key, public_key, auth } => {
            let verifier = verifier_from_args(&auth)?;
            let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
            let target_dev = match device_key {
                Some(ref h) => decode_hex_32(h, "--device-key")?,
                None => crate::overlay::overlay_pubkey_bytes()?,
            };
            let local_dev = crate::overlay::overlay_pubkey_bytes().ok();
            let is_local = local_dev == Some(target_dev) && public_key.is_none();

            // Another device's key: refused below unless the phrase signs
            // (a passkey challenge would be signed by something else).
            if auth.challenge && public_key.is_none() {
                bail_usage!("add-device on this device signs with owner proof here; it prints no passkey challenge");
            }

            let ((signed, counter_upd), pub_bytes, key_file) = match public_key {
                Some(ref pk_hex) => {
                    let (signed, pub_bytes) =
                        add_remote_owner_device_key(&mut ps, &label, target_dev, pk_hex, &auth, |ps, obj| {
                            sign_with_owner_auth(&config_dir, ps, obj, &auth, false, false, &verifier)
                        })?;
                    (signed, pub_bytes, Ok(()))
                }
                None => {
                    if !is_local {
                        bail_usage!("--public-key <64-hex> is required when adding another device's owner key");
                    }
                    let added = add_local_owner_device_key(&config_dir, &mut ps, &label, target_dev, |ps, obj| {
                        sign_with_owner_auth(&config_dir, ps, obj, &auth, true, true, &verifier)
                    })?;
                    (added.signed, added.public, added.key_file)
                }
            };
            persist_counter_update(&config_dir, counter_upd)?;
            if is_local {
                ps.update_local_settings(|ls| {
                    if ls.explicit_only.is_none() {
                        ls.explicit_only = Some(true);
                    }
                })?;
            }
            let _ = crate::ctl::try_access_sync().await;
            // The credential is recorded and its bookkeeping done; now report a
            // key file that could not be written.
            key_file?;
            let key_hex = hex::encode(pub_bytes);
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "action": "add-device",
                    "object_hash": hash_id(&signed.hash()),
                    "label": label,
                    "public_key": key_hex,
                    "held_on": device_id(&target_dev),
                }));
            } else {
                ui::say(&format!(
                    "{} Added owner key '{}' ({}) on {}",
                    ui::paint(ui::Tone::Ok, "ok"),
                    label,
                    &key_hex[..16],
                    &device_id(&target_dev)[..8]
                ));
            }
            Ok(())
        }
        OwnerAction::Remove { key, auth } => {
            let verifier = verifier_from_args(&auth)?;
            let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
            let creds = collect_credentials(
                ps.store(),
                crate::overlay::overlay_pubkey_bytes().ok().as_ref(),
                ps.local_state(),
                now_utc_secs(),
            );
            // A key prefix only with a person at the prompt (as `enrol`).
            let target_pk = resolve_cred(&key, &creds, !yes && interactive_allowed())?;
            let target_label = creds.iter().find(|c| c.key == target_pk).map(|c| c.label.clone());
            // The keys it added that this device holds keep counting unless
            // the person drops one here: shown, and in a terminal asked per
            // key (keep is the default), before anything is signed.
            let added = keys_added_by(ps.store(), &target_pk);
            let names = added_key_names(&added, crate::access_target::label);
            let ask = !yes && !json_output && interactive_allowed();
            if !added.is_empty() && !json_output {
                ui::say(if ask {
                    "  Keys it added keep counting unless you drop them here:"
                } else {
                    "  Keys it added, which stop counting with it (it keeps them only when you answer at a terminal):"
                });
                for (k, n) in added.iter().zip(&names) {
                    ui::say(&format!("    {}", added_key_line(k, n, crate::access_target::label)));
                }
                if stale_view(ps.local_state().last_heard, now_utc_secs()) {
                    ui::say("  This device has not heard from your other devices for over a day, so keys it added that have not reached this device are not kept.");
                }
            }
            let mut asked = names.iter();
            let (kept, dropped) = choose_keep(&added, |_| {
                let n = asked.next().cloned().unwrap_or_default();
                keep_answer(ask, || confirm_yes_no(&format!("  Keep '{n}'? [Y/n]: "), true))
            })?;
            let keep: BTreeSet<PublicKey> = kept.iter().map(|k| k.key.clone()).collect();
            let obj = Object::CredRm { key: target_pk.clone(), keep: keep.iter().cloned().collect() };
            if auth.challenge {
                return print_or_json_challenge(&obj, Some(&ps), &auth, &verifier, json_output, None, None);
            }

            let lapsing = cuts_lapsing_with(ps.store(), &target_pk, &keep);
            let shown_name =
                target_label.as_deref().map(crate::access_target::shown).unwrap_or_else(|| "this credential".to_string());
            if !json_output {
                if !lapsing.devices.is_empty() {
                    let names: Vec<String> = lapsing.devices.iter().map(crate::access_target::label).collect();
                    ui::say(&format!(
                        "  Removing it also lifts the freezes and device removals that it, or keys that count only through it, made on: {}",
                        names.join(", ")
                    ));
                }
                if !lapsing.keys.is_empty() {
                    let names: Vec<String> = lapsing
                        .keys
                        .iter()
                        .map(|k| cred_label(ps.store(), k).unwrap_or_else(|| "a key this device does not know".to_string()))
                        .collect();
                    ui::say(&format!("  The keys it removed count again: {}.", and_list(&names)));
                }
            }
            if !yes {
                if !interactive_allowed() {
                    bail_usage!("removing an owner credential in non-interactive mode requires --yes");
                }
                if !confirm_yes_no(&format!("  Remove owner credential '{shown_name}'? [y/N]: "), false)? {
                    bail!("cancelled");
                }
            }

            let (signed, counter_upd) = sign_with_owner_auth(&config_dir, &ps, obj, &auth, false, false, &verifier)?;
            let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
            let now = now_utc_secs();
            check_cred_removal_allowed(
                ps.store(),
                self_dev.as_ref(),
                ps.local_state(),
                &target_pk,
                &signed.signer,
                now,
            )?;
            ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
            persist_counter_update(&config_dir, counter_upd)?;
            let _ = crate::ctl::try_access_sync().await;
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "action": "remove",
                    "object_hash": hash_id(&signed.hash()),
                    "removed_key": cred_id(&target_pk),
                    "hint": removed_key_hint(&added, &names, &kept, crate::access_target::label),
                    "kept": kept.iter().map(|k| cred_id(&k.key)).collect::<Vec<_>>(),
                    "dropped": dropped.iter().map(|k| cred_id(&k.key)).collect::<Vec<_>>(),
                    "cuts_lifted": lapsing.devices.iter().map(device_id).collect::<Vec<_>>(),
                    "removals_lifted": lapsing.keys.iter().map(cred_id).collect::<Vec<_>>(),
                }));
            } else {
                ui::say(&format!(
                    "{} Removed owner credential '{shown_name}'",
                    ui::paint(ui::Tone::Ok, "ok"),
                ));
                if let Some(hint) = removed_key_hint(&added, &names, &kept, crate::access_target::label) {
                    ui::say(&format!("  {hint}"));
                }
            }
            Ok(())
        }
        OwnerAction::JoinCode { label, expires_secs } => {
            if expires_secs == 0 {
                bail_usage!("--expires-secs must be greater than zero");
            }
            let ps = open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
            let root = *ps.store().root();
            let entry = {
                let _lock = lock_join_codes(&config_dir)?;
                let now = now_utc_secs();
                let mut file = load_join_codes(&config_dir)?;
                prune_expired_join_codes(&mut file, now);
                let entry = mint_stored_join_code(root, label.clone(), now, expires_secs)?;
                file.codes.push(entry.clone());
                save_join_codes(&config_dir, &file)?;
                entry
            };

            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "action": "join-code",
                    "mesh_id": hash_id(&root),
                    "code": entry.code,
                    "label": entry.label,
                    "expires_at": entry.expires_at,
                    "ttl_secs": expires_secs,
                }));
            } else {
                ui::say(&format!(
                    "{} Generated single-use join code (expires in {}s):",
                    ui::paint(ui::Tone::Ok, "ok"),
                    expires_secs
                ));
                if let Some(ref lbl) = entry.label {
                    ui::say(&format!("  label: {}", lbl));
                }
                ui::say(&format!("  tunlion join {}", entry.code));
                ui::say("  Run `tunlion owner accept-join` here to authorize joining device(s).");
            }
            Ok(())
        }
        OwnerAction::AcceptJoin {
            auth,
            expect,
            expect_keys,
            timeout_secs,
        } => {
            if timeout_secs == 0 {
                bail_usage!("--timeout-secs must be greater than zero");
            }
            let mut parsed_expected_keys = BTreeSet::new();
            for h in &expect_keys {
                let dk = decode_hex_32(h, "--expect-key")?;
                parsed_expected_keys.insert(dk);
            }
            if !expect_keys.is_empty() && parsed_expected_keys.len() != expect_keys.len() {
                bail_usage!("duplicate key passed to --expect-key");
            }
            let can_prompt = !json_output && interactive_allowed();
            let mode = validate_accept_join_policy(can_prompt, yes, &parsed_expected_keys, &auth)?;

            let verifier = verifier_from_args(&auth)?;
            let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
            let root = *ps.store().root();
            let self_dev = crate::overlay::overlay_pubkey_bytes()?;
            let now = now_utc_secs();
            let active = active_join_codes(&config_dir, now)?;
            if active.is_empty() {
                bail_usage!(
                    "no active join codes found; generate one with `tunlion owner join-code`"
                );
            }
            let target_count = match (expect, parsed_expected_keys.is_empty()) {
                (Some(0), _) => bail_usage!("--expect must be greater than zero"),
                (Some(n), false) if n != parsed_expected_keys.len() => {
                    bail_usage!(
                        "--expect {n} does not match {} --expect-key value(s)",
                        parsed_expected_keys.len()
                    );
                }
                (Some(n), _) => n,
                (None, false) => parsed_expected_keys.len(),
                (None, true) => active.len(),
            };
            if target_count > active.len() {
                bail_usage!(
                    "need {target_count} active join code(s), but only {} exist; generate more with `tunlion owner join-code`",
                    active.len()
                );
            }

            let existing_frames: Vec<Vec<u8>> = ps.store().iter().map(|(_, s)| s.encode()).collect();
            if mesh_join_bundle_sealed_len(&existing_frames, 4 + 256 * target_count)
                .is_none_or(|len| len > MAX_MESH_JOIN_BUNDLE_BYTES)
            {
                bail!(
                    "access store exceeds mesh join bundle size limit ({MAX_MESH_JOIN_BUNDLE_BYTES} bytes); cannot enrol new device via join bundle"
                );
            }
            let run_token = hex::encode(&random_32()?[..16]);

            struct PendingSlot {
                entry: StoredJoinCode,
                parsed: MeshJoinCode,
                channel: String,
                owner_nonce: [u8; 32],
                claimed_by: Option<[u8; 32]>,
                /// A queued claim from an earlier unattended run: only this
                /// device may use the code.
                queued_for: Option<[u8; 32]>,
            }
            struct VerifiedJoiner {
                slot_idx: usize,
                peer_id: String,
                channel: String,
                owner_nonce: [u8; 32],
                joiner_nonce: [u8; 32],
                device_pub: [u8; 32],
                name: String,
                already_queued: bool,
            }

            let mut slots = Vec::with_capacity(active.len());
            let mut channels = Vec::with_capacity(active.len());
            let mut channel_to_slot: BTreeMap<String, usize> = BTreeMap::new();
            for entry in active {
                let parsed = MeshJoinCode::parse(&entry.code)?;
                if parsed.root != root {
                    continue;
                }
                let queued_for = if is_queued_claim(&entry) {
                    match entry.claimed_by.as_deref().and_then(parse_device_id) {
                        Some(dk) => Some(dk),
                        None => continue,
                    }
                } else {
                    None
                };
                let channel = parsed.channel();
                channel_to_slot.insert(channel.clone(), slots.len());
                channels.push(channel.clone());
                slots.push(PendingSlot {
                    entry,
                    parsed,
                    channel,
                    owner_nonce: random_32()?,
                    claimed_by: None,
                    queued_for,
                });
            }
            if slots.len() < target_count {
                bail_usage!("fewer than {target_count} matching active join codes available");
            }

            let transport_context = crate::transport_context::for_root(&config_dir)?;
            let my_uid = mk_join_uid();
            let solo_room = format!("mesh-accept-{}", &hash_id(&root)[..12]);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
            let sio = net::connect_signaling(&transport_context, server, tx.clone()).await?;
            let join_payload = json!({
                "room": solo_room,
                "name": crate::display_name(),
                "uid": my_uid,
            });
            sio.emit("join", join_payload.clone()).await.ok();

            if !json_output {
                ui::say(&format!(
                    "Waiting up to {timeout_secs}s for {target_count} device(s) to run `tunlion join <code>`..."
                ));
            }

            let started = Instant::now();
            let deadline = Duration::from_secs(timeout_secs);
            let mut joined = false;
            let mut verified: Vec<VerifiedJoiner> = Vec::new();
            let mut claimed_in_run: Vec<(String, String)> = Vec::new();
            let mut seen_devices: BTreeSet<[u8; 32]> = BTreeSet::new();
            let mut tick = tokio::time::interval(Duration::from_secs(2));

            let send_challenge = |slot: &PendingSlot| {
                let mac = mesh_join_challenge_mac(&slot.parsed, &slot.owner_nonce);
                json!({
                    "type": "mesh-join-challenge",
                    "channel": slot.channel,
                    "owner_nonce": hex::encode(slot.owner_nonce),
                    "challenge_mac": hex::encode(mac),
                })
            };

            while verified.len() < target_count && started.elapsed() < deadline {
                tokio::select! {
                    _ = tick.tick() => {
                        if !joined {
                            sio.emit("join", join_payload.clone()).await.ok();
                        } else {
                            net::subscribe_with_ack(&sio, channels.clone(), tx.clone()).await;
                        }
                    }
                    ev = rx.recv() => {
                        let Some(ev) = ev else { break };
                        match ev {
                            Ev::Welcome(_) => {
                                joined = true;
                                net::subscribe_with_ack(&sio, channels.clone(), tx.clone()).await;
                            }
                            Ev::KnownPeer(v) => {
                                if crate::is_self_uid(&my_uid, v["uid"].as_str()) {
                                    continue;
                                }
                                let pid = v["id"].as_str().unwrap_or_default();
                                let chan = v["channel"].as_str().unwrap_or_default();
                                if pid.is_empty() {
                                    continue;
                                }
                                if let Some(&idx) = channel_to_slot.get(chan) {
                                    if slots[idx].claimed_by.is_none() {
                                        let payload = send_challenge(&slots[idx]);
                                        sio.emit("signal", json!({ "to": pid, "data": payload })).await.ok();
                                    }
                                }
                            }
                            Ev::Signal(v) => {
                                let from = v["from"].as_str().unwrap_or_default().to_string();
                                let data = &v["data"];
                                if from.is_empty() {
                                    continue;
                                }
                                match data["type"].as_str() {
                                    Some("mesh-join-hello") => {
                                        let chan = data["channel"].as_str().unwrap_or_default();
                                        if let Some(&idx) = channel_to_slot.get(chan) {
                                            if slots[idx].claimed_by.is_none() {
                                                let payload = send_challenge(&slots[idx]);
                                                sio.emit("signal", json!({ "to": from, "data": payload })).await.ok();
                                            }
                                        }
                                    }
                                    Some("mesh-join-proof") => {
                                        let chan = data["channel"].as_str().unwrap_or_default();
                                        let Some(&idx) = channel_to_slot.get(chan) else {
                                            continue;
                                        };
                                        let Ok(ononce) = decode_hex_fixed::<32>(
                                            data["owner_nonce"].as_str().unwrap_or_default(),
                                            "owner_nonce",
                                        ) else { continue };
                                        if ononce != slots[idx].owner_nonce {
                                            continue;
                                        }
                                        let Ok(jnonce) = decode_hex_fixed::<32>(
                                            data["joiner_nonce"].as_str().unwrap_or_default(),
                                            "joiner_nonce",
                                        ) else { continue };
                                        let Ok(dev_pub) = decode_hex_fixed::<32>(
                                            data["device_pub"].as_str().unwrap_or_default(),
                                            "device_pub",
                                        ) else { continue };
                                        let Ok(dev_sig) = decode_hex_fixed::<64>(
                                            data["device_sig"].as_str().unwrap_or_default(),
                                            "device_sig",
                                        ) else { continue };
                                        let Ok(pmac) = decode_hex_fixed::<32>(
                                            data["proof_mac"].as_str().unwrap_or_default(),
                                            "proof_mac",
                                        ) else { continue };

                                        if slots[idx].claimed_by == Some(dev_pub) {
                                            if verify_mesh_join_proof(
                                                &slots[idx].parsed,
                                                &ononce,
                                                &jnonce,
                                                &dev_pub,
                                                &dev_sig,
                                                &pmac,
                                            ).is_ok() {
                                                let _ = sio.emit("signal", json!({
                                                    "to": from,
                                                    "data": { "type": "mesh-join-accepted", "channel": chan },
                                                })).await;
                                            }
                                            continue;
                                        }
                                        if slots[idx].claimed_by.is_some()
                                            || slots[idx].queued_for.is_some_and(|q| q != dev_pub)
                                        {
                                            let _ = sio.emit("signal", json!({
                                                "to": from,
                                                "data": { "type": "mesh-join-rejected", "channel": chan, "reason": "join code already used" },
                                            })).await;
                                            continue;
                                        }

                                        if verify_mesh_join_proof(
                                            &slots[idx].parsed,
                                            &ononce,
                                            &jnonce,
                                            &dev_pub,
                                            &dev_sig,
                                            &pmac,
                                        ).is_err() {
                                            let _ = sio.emit("signal", json!({
                                                "to": from,
                                                "data": { "type": "mesh-join-rejected", "channel": chan, "reason": "invalid join proof" },
                                            })).await;
                                            continue;
                                        }
                                        let dev_hex = device_id(&dev_pub);
                                        if !parsed_expected_keys.is_empty()
                                            && !parsed_expected_keys.contains(&dev_pub)
                                        {
                                            let _ = sio.emit("signal", json!({
                                                "to": from,
                                                "data": { "type": "mesh-join-rejected", "channel": chan, "reason": "device key does not match --expect-key" },
                                            })).await;
                                            continue;
                                        }
                                        let already_queued = slots[idx].queued_for == Some(dev_pub);
                                        if !already_queued {
                                            if !claim_join_code_atomic(
                                                &config_dir,
                                                &slots[idx].entry.id,
                                                &dev_hex,
                                                &run_token,
                                                now_utc_secs(),
                                            )? {
                                                let _ = sio.emit("signal", json!({
                                                    "to": from,
                                                    "data": { "type": "mesh-join-rejected", "channel": chan, "reason": "join code already used" },
                                                })).await;
                                                continue;
                                            }
                                        }
                                        if !seen_devices.insert(dev_pub) {
                                            if !already_queued {
                                                let _ = release_claimed_join_codes(
                                                    &config_dir,
                                                    &[(slots[idx].entry.id.clone(), dev_hex)],
                                                    &run_token,
                                                    now_utc_secs(),
                                                );
                                            }
                                            continue;
                                        }
                                        slots[idx].claimed_by = Some(dev_pub);
                                        if !already_queued {
                                            claimed_in_run.push((slots[idx].entry.id.clone(), dev_hex.clone()));
                                        }
                                        let peer_name = sanitize_peer_label(data["name"].as_str());
                                        if !json_output {
                                            ui::say(&format!(
                                                "  verified device ({}/{target_count}): {peer_name}",
                                                verified.len() + 1,
                                            ));
                                            ui::say(&format!("    device {}", crate::pending_view::fingerprint_long(&dev_pub)));
                                        }
                                        let _ = sio.emit("signal", json!({
                                            "to": from,
                                            "data": { "type": "mesh-join-accepted", "channel": chan },
                                        })).await;
                                        verified.push(VerifiedJoiner {
                                            slot_idx: idx,
                                            peer_id: from,
                                            channel: slots[idx].channel.clone(),
                                            owner_nonce: ononce,
                                            joiner_nonce: jnonce,
                                            device_pub: dev_pub,
                                            name: peer_name,
                                            already_queued,
                                        });
                                    }
                                    _ => {}
                                }
                            }
                            Ev::SignalingDown(reason, _) => {
                                let _ = release_claimed_join_codes(&config_dir, &claimed_in_run, &run_token, now_utc_secs());
                                bail!("signaling disconnected while accepting join: {reason}");
                            }
                            Ev::Interrupted => {
                                let _ = release_claimed_join_codes(&config_dir, &claimed_in_run, &run_token, now_utc_secs());
                                bail!("interrupted");
                            }
                            _ => {}
                        }
                    }
                }
            }

            if verified.is_empty() {
                bail!("timed out waiting for devices to join");
            }
            if (expect.is_some() || !parsed_expected_keys.is_empty()) && verified.len() < target_count {
                let _ = release_claimed_join_codes(&config_dir, &claimed_in_run, &run_token, now_utc_secs());
                bail!(
                    "timed out with {}/{target_count} verified joiner(s); aborting without enrolling",
                    verified.len()
                );
            }

            // Re-read the store: a person may have confirmed queued
            // enrolments (`tunlion pending confirm`) while this run waited.
            ps = open_initialized_store(&config_dir, verifier.clone())?;
            let plan_now = now_utc_secs();
            let plans: Vec<JoinerPlan> = verified
                .iter()
                .map(|j| {
                    let enrolled = is_owner_enrolled(
                        ps.store(),
                        Some(&self_dev),
                        ps.local_state(),
                        &j.device_pub,
                        plan_now,
                    );
                    plan_joiner(mode, enrolled, j.already_queued)
                })
                .collect();
            let of_plan = |want: JoinerPlan| -> Vec<&VerifiedJoiner> {
                verified
                    .iter()
                    .zip(&plans)
                    .filter(|(_, p)| **p == want)
                    .map(|(j, _)| j)
                    .collect()
            };
            let to_sign = of_plan(JoinerPlan::Sign);
            let to_queue = of_plan(JoinerPlan::Queue);
            let to_wait = of_plan(JoinerPlan::AwaitConfirmation);
            let mut to_deliver = of_plan(JoinerPlan::Deliver);

            if !to_sign.is_empty() {
                // Confirm mode only: a person compares and confirms here.
                ui::say(&format!(
                    "Ready to enrol {} device(s) (mesh {}):",
                    to_sign.len(),
                    &hash_id(&root)[..12]
                ));
                for j in &to_sign {
                    ui::say(&format!("  * {}  ({})", j.name, crate::pending_view::fingerprint_long(&j.device_pub)));
                }
                if !confirm_yes_no(
                    "  Compare each name and key with the joining device's screen. Enrol? [y/N]: ",
                    false,
                )? {
                    let _ = release_claimed_join_codes(&config_dir, &claimed_in_run, &run_token, now_utc_secs());
                    bail!("enrolment cancelled");
                }

                // The name the owner confirmed on this screen goes into the signed
                // Enrol: every device then shows the device by it.
                let mut taken: std::collections::BTreeMap<[u8; 32], String> =
                    crate::device_names::given_names_here().into_iter().collect();
                let mut enrols: Vec<Object> = to_sign
                    .iter()
                    .map(|j| crate::device_names::enrol_named_among(&mut taken, j.device_pub, None, &j.name))
                    .collect();
                let sign_obj = if enrols.len() == 1 {
                    enrols.remove(0)
                } else {
                    Object::Batch {
                        items: enrols.into_iter().map(|object| BatchItem { queued_by: self_dev, object }).collect(),
                    }
                };

                let dummy_signed = Signed::sign(sign_obj.clone(), PublicKey::ed25519([0u8; 32]), |_| {
                    vec![0u8; 512]
                });
                let projected_extra = 4usize.saturating_add(dummy_signed.encode().len());
                if mesh_join_bundle_sealed_len(&existing_frames, projected_extra)
                    .is_none_or(|len| len > MAX_MESH_JOIN_BUNDLE_BYTES)
                {
                    let _ = release_claimed_join_codes(&config_dir, &claimed_in_run, &run_token, now_utc_secs());
                    bail!(
                        "mesh join bundle would exceed maximum size of {MAX_MESH_JOIN_BUNDLE_BYTES} bytes; aborting before signing"
                    );
                }

                let (signed, counter_update) = match sign_with_owner_auth(
                    &config_dir,
                    &ps,
                    sign_obj,
                    &auth,
                    true,
                    true,
                    &verifier,
                ) {
                    Ok(res) => res,
                    Err(e) => {
                        let _ = release_claimed_join_codes(&config_dir, &claimed_in_run, &run_token, now_utc_secs());
                        return Err(e);
                    }
                };
                persist_counter_update(&config_dir, counter_update)?;
                ps.insert_signed(&signed)?;
                // Deliver only what the store now holds as enrolled.
                let check_now = now_utc_secs();
                for j in &to_sign {
                    if is_owner_enrolled(ps.store(), Some(&self_dev), ps.local_state(), &j.device_pub, check_now) {
                        to_deliver.push(*j);
                    }
                }
            }

            let mut queued_now: Vec<[u8; 32]> = Vec::new();
            if !to_queue.is_empty() {
                let mut entries = load_pending_entries(&config_dir)?;
                let devices: Vec<([u8; 32], String)> =
                    to_queue.iter().map(|j| (j.device_pub, j.name.clone())).collect();
                queued_now = queue_enrol_entries(
                    &mut entries,
                    &devices,
                    self_dev,
                    Some(crate::display_name()),
                )?;
                // The queue as a whole must still make a valid batch.
                build_batch_plan(&entries, &self_dev)?;
                save_pending_entries(&config_dir, &entries)?;
                let queued_claims: Vec<(String, String)> = to_queue
                    .iter()
                    .map(|j| (slots[j.slot_idx].entry.id.clone(), device_id(&j.device_pub)))
                    .collect();
                queue_join_code_claims(&config_dir, &queued_claims, &run_token, now_utc_secs())?;
            }
            for j in to_queue.iter().chain(to_wait.iter()) {
                sio.emit(
                    "signal",
                    json!({
                        "to": j.peer_id,
                        "data": { "type": "mesh-join-pending", "channel": j.channel },
                    }),
                )
                .await
                .ok();
            }

            // Seal each bundle once; send it, and send it again until the
            // joiner acknowledges THAT bundle or the deadline passes.
            let all_frames: Vec<Vec<u8>> = ps.store().iter().map(|(_, s)| s.encode()).collect();
            let mut deliveries: Vec<BundleDelivery> = Vec::with_capacity(to_deliver.len());
            let mut messages: Vec<Value> = Vec::with_capacity(to_deliver.len());
            for j in &to_deliver {
                let (nonce, ct) = seal_mesh_join_bundle(
                    &slots[j.slot_idx].parsed,
                    &j.owner_nonce,
                    &j.joiner_nonce,
                    &j.device_pub,
                    &all_frames,
                )?;
                let id = bundle_id(&nonce, &ct);
                messages.push(json!({
                    "to": j.peer_id,
                    "data": {
                        "type": "mesh-join-bundle",
                        "channel": j.channel,
                        "nonce": hex::encode(nonce),
                        "bundle": URL_SAFE_NO_PAD.encode(&ct),
                    }
                }));
                let ack_mac = mesh_join_ack_mac(
                    &slots[j.slot_idx].parsed,
                    &j.joiner_nonce,
                    &j.device_pub,
                    &id,
                );
                deliveries.push(BundleDelivery { peer: j.peer_id.clone(), id, ack_mac, acked: false });
            }
            for m in &messages {
                sio.emit("signal", m.clone()).await.ok();
            }
            let delivery_deadline = Instant::now() + BUNDLE_DELIVERY_DEADLINE;
            let mut last_send = Instant::now();
            while deliveries.iter().any(|d| !d.acked) && Instant::now() < delivery_deadline {
                let wait = BUNDLE_RESEND_EVERY
                    .min(delivery_deadline.saturating_duration_since(Instant::now()));
                match tokio::time::timeout(wait, rx.recv()).await {
                    Ok(Some(Ev::Signal(v))) => {
                        if let Some(from) = v["from"].as_str() {
                            if bind_join_ack(&mut deliveries, from, &v["data"]) {
                                if let (Some(channel), Some(bundle)) =
                                    (v["data"]["channel"].as_str(), v["data"]["bundle"].as_str())
                                {
                                    sio.emit("signal", join_done_signal(from, channel, bundle)).await.ok();
                                }
                            }
                        }
                    }
                    Ok(Some(_)) | Err(_) => {}
                    Ok(None) => break,
                }
                let resend = bundles_to_resend(&deliveries, last_send.elapsed());
                if !resend.is_empty() {
                    for i in resend {
                        sio.emit("signal", messages[i].clone()).await.ok();
                    }
                    last_send = Instant::now();
                }
            }
            let delivered: Vec<&VerifiedJoiner> = to_deliver
                .iter()
                .zip(&deliveries)
                .filter(|(_, d)| d.acked)
                .map(|(j, _)| *j)
                .collect();
            let undelivered: Vec<&VerifiedJoiner> = to_deliver
                .iter()
                .zip(&deliveries)
                .filter(|(_, d)| !d.acked)
                .map(|(j, _)| *j)
                .collect();
            // A delivered code is spent. An undelivered one stays reserved for
            // its device: its Enrol is signed, so a rerun of `tunlion join`
            // gets the bundle without signing again.
            let reserve: Vec<(String, String)> = undelivered
                .iter()
                .map(|j| (slots[j.slot_idx].entry.id.clone(), device_id(&j.device_pub)))
                .collect();
            queue_join_code_claims(&config_dir, &reserve, &run_token, now_utc_secs())?;
            let remaining_codes = if delivered.is_empty() {
                active_join_codes(&config_dir, now_utc_secs())?.len()
            } else {
                let used_list: Vec<(String, String)> = delivered
                    .iter()
                    .map(|j| (slots[j.slot_idx].entry.id.clone(), device_id(&j.device_pub)))
                    .collect();
                burn_join_codes(&config_dir, &used_list, now_utc_secs())?
            };
            if !to_deliver.is_empty() {
                let _ = crate::ctl::try_access_sync().await;
            }

            let details = |js: &[&VerifiedJoiner]| -> Vec<Value> {
                js.iter()
                    .map(|j| json!({ "name": j.name, "device_key": device_id(&j.device_pub) }))
                    .collect()
            };
            let awaiting: Vec<&VerifiedJoiner> =
                to_queue.iter().chain(to_wait.iter()).copied().collect();
            if json_output {
                ui::json_out(&json!({
                    "ok": undelivered.is_empty(),
                    "action": "accept-join",
                    "mesh_id": hash_id(&root),
                    "enrolled_devices": delivered.iter().map(|j| device_id(&j.device_pub)).collect::<Vec<_>>(),
                    "enrolled_details": details(&delivered),
                    "undelivered_details": details(&undelivered),
                    "queued_details": details(&awaiting),
                    "newly_queued": queued_now.iter().map(device_id).collect::<Vec<_>>(),
                    "remaining_join_codes": remaining_codes,
                }));
            } else {
                if !delivered.is_empty() {
                    ui::say(&format!(
                        "{} Enrolled {} device(s)",
                        ui::paint(ui::Tone::Ok, "ok"),
                        delivered.len()
                    ));
                    for j in &delivered {
                        ui::say(&format!("  enrolled: {} ({})", j.name, crate::pending_view::fingerprint(&j.device_pub)));
                    }
                }
                if !undelivered.is_empty() {
                    ui::say(&format!(
                        "{} {} device(s) did not confirm their bundle; they may not have received it:",
                        ui::paint(ui::Tone::Warn, "unconfirmed"),
                        undelivered.len()
                    ));
                    for j in &undelivered {
                        ui::say(&format!("  {} ({})", j.name, crate::pending_view::fingerprint(&j.device_pub)));
                    }
                    ui::say("  Each is already enrolled in your mesh. If one did not join, run `tunlion join <code>`");
                    ui::say("  on it again with `tunlion owner accept-join` running here (its code stays reserved");
                    ui::say("  for it); if it joined, nothing is left to do. If it should not be a member, remove it.");
                }
                if !awaiting.is_empty() {
                    ui::say(&format!(
                        "{} device(s) wait for owner confirmation:",
                        awaiting.len()
                    ));
                    for j in &awaiting {
                        ui::say(&format!("  queued:   {} ({})", j.name, crate::pending_view::fingerprint(&j.device_pub)));
                    }
                    ui::say("  Confirm with `tunlion pending confirm` (passkey or typed phrase), then run");
                    ui::say("  `tunlion join <code>` again on each device with this command running here.");
                }
                if remaining_codes > 0 {
                    ui::say(&format!(
                        "  pending:  {remaining_codes} join code(s) still open"
                    ));
                }
            }
            if !undelivered.is_empty() {
                // Said above (or in the JSON): exit as a delivery that did not land.
                return Err(crate::exit_codes::reported(ExitKind::Network));
            }
            Ok(())
        }
    }
}

pub(crate) async fn join_mesh_cmd(
    server: &str,
    code_str: &str,
    name: Option<String>,
    timeout_secs: u64,
    json_output: bool,
) -> Result<()> {
    if timeout_secs == 0 {
        bail_usage!("--timeout-secs must be greater than zero");
    }
    let config_dir = crate::settings::config_dir();
    if PersistentAccessStore::exists(&config_dir) || PersistentAccessStore::has_files(&config_dir) {
        bail_usage!("access mesh is already initialized here; run `tunlion reset` first");
    }

    let code = MeshJoinCode::parse(code_str).map_err(|e| err(ExitKind::Usage, format!("{e}")))?;
    let channel = code.channel();
    let overlay_id = crate::overlay::load_identity()?;
    let self_dev = overlay_id.pubkey().as_ref().try_into().unwrap();
    let joiner_nonce = random_32()?;
    let joiner_name = sanitize_peer_label(name.as_deref().or(Some(&crate::display_name())));
    let mesh_id = hash_id(&code.root);
    let dev_hex = device_id(&self_dev);

    if !json_output {
        ui::say(&format!("Joining mesh {}", &mesh_id[..12]));
        ui::say(&format!("  device name: {joiner_name}"));
        ui::say(&format!("  device:      {}", crate::pending_view::fingerprint_long(&self_dev)));
        ui::say("  Compare this name and key with what the primary device shows before it confirms.");
    }

    let transport_context = crate::transport_context::for_root(&config_dir)?;
    let my_uid = mk_join_uid();
    let solo_room = format!("mesh-join-{}", &channel[..12]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Ev>();
    let sio = net::connect_signaling(&transport_context, server, tx.clone()).await?;
    let join_payload = json!({
        "room": solo_room,
        "name": &joiner_name,
        "uid": my_uid,
    });
    sio.emit("join", join_payload.clone()).await.ok();

    let started = Instant::now();
    let deadline = Duration::from_secs(timeout_secs);
    let mut joined = false;
    let mut sent_proof_to: BTreeSet<String> = BTreeSet::new();
    let mut owner_nonce_for_peer: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut activated_frames_len = 0usize;
    let mut enrolled_by_owner = false;
    // The bundle we activated from, and when we may leave: we stay a few
    // seconds to acknowledge it again if the owner resends (the first
    // acknowledgement can be lost).
    let mut activated_bundle: Option<(String, String)> = None;
    let mut linger_until: Option<Instant> = None;
    let mut activated_at: Option<Instant> = None;
    // Why the last bundle received was not taken, if one was refused.
    let mut last_bundle_refusal: Option<String> = None;

    while (started.elapsed() < deadline || enrolled_by_owner)
        && !joiner_may_leave(enrolled_by_owner, linger_until, Instant::now())
    {
        tokio::select! {
            _ = tick.tick() => {
                if !joined {
                    sio.emit("join", join_payload.clone()).await.ok();
                } else if sent_proof_to.is_empty() {
                    net::subscribe_with_ack(&sio, vec![channel.clone()], tx.clone()).await;
                }
            }
            ev = rx.recv() => {
                let Some(ev) = ev else { break };
                match ev {
                    Ev::Welcome(_) => {
                        joined = true;
                        net::subscribe_with_ack(&sio, vec![channel.clone()], tx.clone()).await;
                    }
                    Ev::KnownPeer(v) => {
                        if crate::is_self_uid(&my_uid, v["uid"].as_str()) {
                            continue;
                        }
                        let pid = v["id"].as_str().unwrap_or_default();
                        if !pid.is_empty() && !sent_proof_to.contains(pid) {
                            let _ = sio.emit("signal", json!({
                                "to": pid,
                                "data": { "type": "mesh-join-hello", "channel": channel },
                            })).await;
                        }
                    }
                    Ev::Signal(v) => {
                        let from = v["from"].as_str().unwrap_or_default().to_string();
                        let data = &v["data"];
                        if from.is_empty() || data["channel"].as_str() != Some(channel.as_str()) {
                            continue;
                        }
                        match data["type"].as_str() {
                            Some("mesh-join-challenge") => {
                                if sent_proof_to.contains(&from) {
                                    continue;
                                }
                                let ononce = decode_hex_fixed::<32>(
                                    data["owner_nonce"].as_str().unwrap_or_default(),
                                    "owner_nonce",
                                )?;
                                let cmac = decode_hex_fixed::<32>(
                                    data["challenge_mac"].as_str().unwrap_or_default(),
                                    "challenge_mac",
                                )?;
                                if !verify_mesh_join_challenge_mac(&code, &ononce, &cmac) {
                                    return Err(err(
                                        ExitKind::Denied,
                                        "join challenge failed: wrong mesh fingerprint or secret",
                                    ));
                                }
                                let sign_msg = mesh_join_device_signing_bytes(
                                    &code.root,
                                    &ononce,
                                    &joiner_nonce,
                                    &self_dev,
                                );
                                let dev_sig = overlay_id.sign(&sign_msg);
                                let pmac = mesh_join_proof_mac(
                                    &code,
                                    &ononce,
                                    &joiner_nonce,
                                    &self_dev,
                                    &dev_sig,
                                );
                                owner_nonce_for_peer.insert(from.clone(), ononce);
                                sent_proof_to.insert(from.clone());
                                sio.emit(
                                    "signal",
                                    json!({
                                        "to": from,
                                        "data": {
                                            "type": "mesh-join-proof",
                                            "channel": channel,
                                            "name": &joiner_name,
                                            "owner_nonce": hex::encode(ononce),
                                            "joiner_nonce": hex::encode(joiner_nonce),
                                            "device_pub": hex::encode(self_dev),
                                            "device_sig": hex::encode(dev_sig),
                                            "proof_mac": hex::encode(pmac),
                                        }
                                    }),
                                )
                                .await
                                .ok();
                            }
                            Some("mesh-join-rejected") => {
                                let reason = data["reason"].as_str().unwrap_or("join rejected");
                                return Err(err(ExitKind::Denied, reason));
                            }
                            Some("mesh-join-pending") => {
                                // Only the owner run we sent a proof to may say so.
                                if !sent_proof_to.contains(&from) {
                                    continue;
                                }
                                return Err(err(
                                    ExitKind::Denied,
                                    "the owner queued this device's enrolment for confirmation; once they run `tunlion pending confirm` and `tunlion owner accept-join` again, run this same `tunlion join <code>` (the code stays reserved for this device for 24 hours)",
                                ));
                            }
                            Some("mesh-join-bundle") => {
                                // A frame that does not decode, open or verify
                                // is dropped unacknowledged and the wait goes
                                // on: whoever sent it, it changes nothing.
                                // The reason is kept for the timeout message.
                                let opened = (|| -> Result<(String, [u8; 12], Vec<u8>)> {
                                    let nonce = decode_hex_fixed::<12>(
                                        data["nonce"].as_str().unwrap_or_default(),
                                        "nonce",
                                    )?;
                                    let ct_b64 = data["bundle"].as_str().unwrap_or_default();
                                    let max_b64_len = (MAX_MESH_JOIN_BUNDLE_BYTES / 3 + 1) * 4;
                                    if ct_b64.len() > max_b64_len {
                                        bail!("mesh join bundle exceeds maximum size of {MAX_MESH_JOIN_BUNDLE_BYTES} bytes");
                                    }
                                    let ct = URL_SAFE_NO_PAD
                                        .decode(ct_b64)
                                        .context("decode mesh join bundle")?;
                                    // Named here from the bytes received,
                                    // never by the sender.
                                    Ok((bundle_id(&nonce, &ct), nonce, ct))
                                })();
                                let (id, nonce, ct) = match opened {
                                    Ok(v) => v,
                                    Err(e) => {
                                        // Only a frame from the device that
                                        // showed the code says why the join
                                        // ended; a stranger's is just dropped.
                                        if owner_nonce_for_peer.contains_key(&from) {
                                            last_bundle_refusal = Some(format!("{e:#}"));
                                        }
                                        continue;
                                    }
                                };
                                let ack = json!({
                                    "to": from,
                                    "data": {
                                        "type": "mesh-join-ack",
                                        "channel": channel,
                                        "bundle": id,
                                        "mac": hex::encode(mesh_join_ack_mac(&code, &joiner_nonce, &self_dev, &id)),
                                    },
                                });
                                if let Some((ref peer, ref got)) = activated_bundle {
                                    // A resend of the bundle we already hold:
                                    // acknowledge it again and stay until the
                                    // copies stop for a quiet spell.
                                    if *peer == from && *got == id {
                                        let _ = sio.emit("signal", ack).await;
                                        if let Some(at) = activated_at {
                                            linger_until = Some(joiner_linger_until(at, Instant::now()));
                                        }
                                    }
                                    continue;
                                }
                                let Some(ononce) = owner_nonce_for_peer.get(&from).copied() else {
                                    continue;
                                };
                                let activated = open_mesh_join_bundle(
                                    &code,
                                    &ononce,
                                    &joiner_nonce,
                                    &self_dev,
                                    &nonce,
                                    &ct,
                                )
                                .and_then(|frames| {
                                    let verifier = OwnerVerifier::tunlion();
                                    activate_from_join_bundle(
                                        &config_dir,
                                        &self_dev,
                                        code.root,
                                        &frames,
                                        now_utc_secs(),
                                        &verifier,
                                    )?;
                                    Ok(frames.len())
                                });
                                match activated {
                                    Ok(n) => activated_frames_len = n,
                                    Err(e) => {
                                        last_bundle_refusal = Some(format!("{e:#}"));
                                        continue;
                                    }
                                }
                                enrolled_by_owner = true;
                                let _ = sio.emit("signal", ack).await;
                                activated_bundle = Some((from.clone(), id));
                                let now = Instant::now();
                                activated_at = Some(now);
                                linger_until = Some(joiner_linger_until(now, now));
                            }
                            // The owner holds our acknowledgement: no copy will come, so
                            // there is nothing left to wait for. (The linger stays as the
                            // bound for an owner that never says this.)
                            Some("mesh-join-done") if is_join_done_for(activated_bundle.as_ref(), &from, &data) => {
                                linger_until = Some(Instant::now());
                            }
                            _ => {}
                        }
                    }
                    Ev::SignalingDown(reason, _) => {
                        bail!("signaling disconnected while joining: {reason}");
                    }
                    Ev::Interrupted => bail!("interrupted"),
                    _ => {}
                }
            }
        }
    }

    if !enrolled_by_owner {
        if let Some(why) = last_bundle_refusal {
            return Err(err(
                ExitKind::Denied,
                &format!("a join bundle arrived but was not taken ({why}); nothing was joined"),
            ));
        }
        return Err(err(
            ExitKind::Network,
            "timed out waiting for owner to accept join code; check that `tunlion owner accept-join` is running with matching code",
        ));
    }

    // The name this device joined as is the name it keeps: the owner enrolled
    // it under that name and every device shows it, so a daemon started later
    // must announce it, however `--name-as` reached this process (the global
    // flag arrives as the environment, not as `name`).
    crate::config_set("name", &joiner_name)?;
    let _ = crate::ctl::try_access_sync().await;

    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "mesh_id": mesh_id,
            "device_key": dev_hex,
            "device_name": joiner_name,
            "objects_imported": activated_frames_len,
        }));
    } else {
        ui::say(&format!(
            "{} Joined mesh {} as {joiner_name} ({})",
            ui::paint(ui::Tone::Ok, "ok"),
            &mesh_id[..12],
            crate::pending_view::fingerprint(&self_dev),
        ));
    }
    Ok(())
}

/// Who queued a pending item, as a person reads it: `from dovm`, or for an
/// item another device queued, `from build-1, as it names itself`. Pure.
pub(crate) fn queued_from(it: &BatchItem, queuer: Option<&str>, self_dev: &DeviceKey) -> String {
    let who = queuer
        .map(crate::access_target::shown)
        .unwrap_or_else(|| format!("a device with no name ({})", crate::pending_view::fingerprint(&it.queued_by)));
    if it.queued_by != *self_dev { format!("from {who}, as it names itself") } else { format!("from {who}") }
}

/// The lines a person reads for pending items: one sentence each, then who
/// queued it and when. Pure apart from `names`.
pub(crate) fn pending_lines(
    items: &[BatchItem],
    queuers: &[Option<String>],
    notes: &[Option<String>],
    self_dev: &DeviceKey,
    names: &crate::pending_view::Names,
    now: u64,
    tz: &chrono::FixedOffset,
) -> Vec<String> {
    let mut out = Vec::new();
    for (i, it) in items.iter().enumerate() {
        out.push(format!("  * {}", crate::pending_view::sentence(&it.object, names, now, tz)));
        let from = queued_from(it, queuers.get(i).cloned().flatten().as_deref(), self_dev);
        match notes.get(i).cloned().flatten() {
            Some(n) => out.push(format!("      {from}; {n}")),
            None => out.push(format!("      {from}")),
        }
    }
    out
}

/// The names this device gave the devices in `items`.
/// One `pending --json` item. `summary` is the short machine description
/// (it can hold a whole device key); `sentence` is the words a person reads:
/// names, no whole key. Pure apart from `names`.
fn pending_item_json(it: &BatchItem, queued_by_name: Option<&str>, note: Option<&str>, names: &crate::pending_view::Names, now: u64, tz: &chrono::FixedOffset) -> Value {
    json!({
        "kind": it.object.kind().name(),
        "summary": describe_object(&it.object),
        "sentence": crate::pending_view::sentence(&it.object, names, now, tz),
        "queued_by": device_id(&it.queued_by),
        "queued_by_name": queued_by_name,
        "note": note,
    })
}

fn pending_names(items: &[BatchItem]) -> crate::pending_view::Names {
    crate::pending_view::Names::for_objects(items.iter().map(|i| &i.object), crate::access_target::petname_of)
}

/// [`pending_lines`] with this device's names, clock and time zone.
fn pending_lines_here(
    items: &[BatchItem],
    queuers: &[Option<String>],
    notes: &[Option<String>],
    self_dev: &DeviceKey,
) -> Vec<String> {
    let names = pending_names(items);
    pending_lines(items, queuers, notes, self_dev, &names, now_utc_secs(), &crate::pending_view::local_tz())
}

/// What `pending` says when nothing is queued here: the own devices not yet
/// enrolled, where their enrolment waits, and how to enrol them with the
/// owner key. Empty when every own device is enrolled.
fn nothing_queued_here(config_dir: &Path) -> Vec<String> {
    let unenrolled = crate::own_device::unenrolled_own_here(config_dir);
    if unenrolled.is_empty() {
        return Vec::new();
    }
    let key = filament_peerloop::owner_authority::owner_authority(config_dir);
    crate::own_device::nothing_queued_lines(&unenrolled, &key)
}

/// Queue one owner-proof object for `tunlion pending confirm` to sign.
pub(crate) fn queue_pending(config_dir: &Path, obj: &Object, json_output: bool) -> Result<()> {
    let qb = crate::overlay::overlay_pubkey_bytes()?;
    let entry = build_pending_entry(obj, qb, Some(crate::display_name()))?;
    let mut entries = load_pending_entries(config_dir)?;
    entries.push(entry.clone());
    // One enrolment per device: a second one for the same device is merged
    // into the first here, at the source, rather than shown twice later.
    let (entries, _) = crate::pending_view::coalesce(entries);
    let plan = build_batch_plan(&entries, &qb)?;
    save_pending_entries(config_dir, &entries)?;
    let summary = describe_object(obj);
    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "action": "queued",
            "kind": entry.kind,
            "summary": summary,
            "count": entries.len(),
            "needs_review": plan.needs_review,
        }));
    } else {
        let names = crate::pending_view::Names::for_objects([obj], crate::access_target::petname_of);
        let said = crate::pending_view::sentence(obj, &names, now_utc_secs(), &crate::pending_view::local_tz());
        ui::say(&format!("{} Queued: {} ({} pending)", ui::paint(ui::Tone::Ok, "ok"), said, entries.len()));
    }
    Ok(())
}

/// Pure: is a queued `Enrol` with limit `queued` already in force? The
/// device is owner-enrolled now, and an `Enrol` for it in the store ends no
/// earlier (no end beats every end; a narrower one does not cover a wider).
pub(crate) fn enrol_covered(queued: Option<u64>, in_store: &[Option<u64>], enrolled_now: bool) -> bool {
    enrolled_now
        && in_store.iter().any(|u| match (u, queued) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(have), Some(want)) => *have >= want,
        })
}

/// The limits of every `Enrol` for `dev` in `store`, batches included. Pure.
pub(crate) fn enrol_limits(store: &Store, dev: &DeviceKey) -> Vec<Option<u64>> {
    fn walk(o: &Object, dev: &DeviceKey, out: &mut Vec<Option<u64>>) {
        match o {
            Object::Enrol { device, until, .. } if device == dev => out.push(*until),
            Object::Batch { items } => items.iter().for_each(|i| walk(&i.object, dev, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (_, s) in store.iter() {
        walk(&s.object, dev, &mut out);
    }
    out
}

/// Drop queued `Enrol`s the store already holds in force. Returns the
/// devices whose entries went.
fn prune_applied_enrols(config_dir: &Path) -> Result<Vec<DeviceKey>> {
    let entries = load_pending_entries(config_dir)?;
    if entries.is_empty() || !PersistentAccessStore::exists(config_dir) {
        return Ok(Vec::new());
    }
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let ps = open_initialized_store(config_dir, OwnerVerifier::tunlion())?;
    let now = now_utc_secs();
    let mut gone = Vec::new();
    let kept: Vec<PendingEntry> = entries
        .iter()
        .filter(|e| match decode_pending_entry(e).map(|i| i.object) {
            Ok(Object::Enrol { device, until, .. }) => {
                let enrolled = is_owner_enrolled(ps.store(), Some(&me), ps.local_state(), &device, now);
                let applied = enrol_covered(until, &enrol_limits(ps.store(), &device), enrolled);
                if applied {
                    gone.push(device);
                }
                !applied
            }
            _ => true,
        })
        .cloned()
        .collect();
    if !gone.is_empty() {
        save_pending_entries(config_dir, &kept)?;
    }
    Ok(gone)
}

/// The line for a queued enrolment that was already applied. Pure.
pub(crate) fn applied_line(name: &str) -> String {
    format!("{} is enrolled in your mesh already, so its queued enrolment is done and was removed.", crate::access_target::shown(name))
}

pub(crate) async fn pending_cmd(
    action: Option<PendingAction>,
    json_output: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    // Your own devices added without owner proof wait here, offered once,
    // and only to a person at the prompt: a script's `--json` or `--yes`
    // confirm signs what it queued, never an Enrol it did not ask for.
    let offer = crate::own_device::backfill_runs(json_output, yes, interactive_allowed());
    match if offer { crate::own_device::backfill(&config_dir) } else { Ok(Vec::new()) } {
        Ok(names) if !names.is_empty() => ui::say(&format!(
            "Your own {} not enrolled in your mesh yet; {} queued below.",
            if names.len() == 1 { format!("device {} is", names[0]) } else { format!("devices {} are", names.join(", ")) },
            if names.len() == 1 { "its enrolment is" } else { "their enrolments are" },
        )),
        Ok(_) => {}
        Err(e) => ui::debug(&format!("own devices: {e:#}")),
    }
    // A queued enrolment already applied, by whichever route (this device's
    // confirm, `tunlion enrol` on the device holding the owner key, a phone's
    // approval), leaves the queue.
    match prune_applied_enrols(&config_dir) {
        Ok(gone) if !json_output => {
            for dev in gone {
                ui::say(&applied_line(&crate::access_target::label(&dev)));
            }
        }
        Ok(_) => {}
        Err(e) => ui::debug(&format!("pending prune: {e:#}")),
    }
    // The same device queued for enrolment twice (an add, then an `enrol`,
    // with different limits) is kept once, and the person is told which.
    if let Ok(entries) = load_pending_entries(&config_dir) {
        let (kept, merged) = crate::pending_view::coalesce(entries);
        if !merged.is_empty() {
            save_pending_entries(&config_dir, &kept)?;
            if !json_output {
                let objects: Vec<Object> = kept.iter().filter_map(|e| decode_pending_entry(e).ok()).map(|i| i.object).collect();
                let names = crate::pending_view::Names::for_objects(objects.iter(), crate::access_target::petname_of);
                let (now, tz) = (now_utc_secs(), crate::pending_view::local_tz());
                for m in &merged {
                    ui::say(&crate::pending_view::merged_line(m, &names, now, &tz));
                }
            }
        }
    }
    match action.unwrap_or(PendingAction::List) {
        PendingAction::List => {
            let entries = load_pending_entries(&config_dir)?;
            let self_dev = crate::overlay::overlay_pubkey_bytes()?;
            let items: Vec<(BatchItem, Option<String>)> = entries
                .iter()
                .map(|e| Ok((decode_pending_entry(e)?, e.queued_by_name.clone())))
                .collect::<Result<_>>()?;
            let now = now_utc_secs();
            let notes: Vec<Option<String>> = entries.iter().map(|e| pending_note(e, now)).collect();
            let raw_items: Vec<BatchItem> = items.iter().map(|(i, _)| i.clone()).collect();
            let needs_review = !items.is_empty() && batch::needs_review(&raw_items, &self_dev);

            if json_output {
                let names = pending_names(&raw_items);
                let (now_s, tz) = (now_utc_secs(), crate::pending_view::local_tz());
                let item_rows: Vec<Value> = items.iter().zip(&notes).map(|((it, name), note)| pending_item_json(it, name.as_deref(), note.as_deref(), &names, now_s, &tz)).collect();
                ui::json_out(&json!({
                    "ok": true,
                    "count": items.len(),
                    "needs_review": needs_review,
                    "items": item_rows,
                }));
            } else if items.is_empty() {
                let lines = nothing_queued_here(&config_dir);
                if lines.is_empty() {
                    ui::say("No pending changes.");
                }
                for line in lines {
                    ui::say(&line);
                }
            } else {
                ui::say(&format!("Pending changes ({}):", items.len()));
                let queuers: Vec<Option<String>> = items.iter().map(|(_, n)| n.clone()).collect();
                for line in pending_lines_here(&raw_items, &queuers, &notes, &self_dev) {
                    ui::say(&line);
                }
                if needs_review {
                    ui::say("  Default action on confirm: Review (another device queued changes).");
                }
                ui::say("  Run `tunlion pending confirm` to review and sign.");
            }
            Ok(())
        }
        PendingAction::Confirm { auth, review } => {
            let entries = load_pending_entries(&config_dir)?;
            if entries.is_empty() {
                if !json_output {
                    for line in nothing_queued_here(&config_dir) {
                        ui::say(&line);
                    }
                }
                bail_usage!("no pending changes to confirm");
            }
            let self_dev = crate::overlay::overlay_pubkey_bytes()?;
            let plan = build_batch_plan(&entries, &self_dev)?;
            let verifier = verifier_from_args(&auth)?;
            let ps_opt = open_initialized_store(&config_dir, verifier.clone()).ok();

            if auth.challenge {
                let paired: Vec<(&BatchItem, Option<String>)> =
                    plan.items.iter().zip(plan.queuers.iter().cloned()).collect();
                return print_or_json_challenge(
                    &plan.batch_object,
                    ps_opt.as_ref(),
                    &auth,
                    &verifier,
                    json_output,
                    Some(&paired),
                    Some(plan.needs_review),
                );
            }

            let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
            let interactive = interactive_allowed();

            if !yes && !interactive {
                bail_usage!("confirming pending changes in non-interactive mode requires --yes");
            }

            if !yes && interactive {
                ui::say(&format!("Pending changes ({}):", plan.items.len()));
                for line in pending_lines_here(&plan.items, &plan.queuers, &plan.notes, &self_dev) {
                    ui::say(&line);
                }
                let do_review = if review || plan.needs_review {
                    // Design section 4 / A11: when any item came from another device,
                    // Review is the default action; pressing Enter inspects items.
                    confirm_yes_no("  [Review] Inspect each item before signing? [Y/n]: ", true)?
                } else {
                    false
                };
                if do_review {
                    let names = pending_names(&plan.items);
                    let (now, tz) = (now_utc_secs(), crate::pending_view::local_tz());
                    for (idx, (it, qname)) in plan.items.iter().zip(&plan.queuers).enumerate() {
                        ui::say(&format!(
                            "  [{}/{}] {} ({})",
                            idx + 1,
                            plan.items.len(),
                            crate::pending_view::sentence(&it.object, &names, now, &tz),
                            queued_from(it, qname.as_deref(), &self_dev),
                        ));
                    }
                    if !confirm_yes_no("  Sign and apply this batch? [y/N]: ", false)? {
                        bail!("cancelled");
                    }
                } else if !confirm_yes_no("  Confirm and apply these changes? [Y/n]: ", true)? {
                    bail!("cancelled");
                }
            }

            let creds_now =
                collect_credentials(ps.store(), Some(&self_dev), ps.local_state(), now_utc_secs());
            let touchid_ok =
                pending_confirm_allows_touchid(&plan.items, &creds_now, interactive, yes);
            // The person said yes to this batch above, so a key held here
            // signs it without a second question.
            type SignFn = fn(&Path, &PersistentAccessStore, Object, &OwnerAuthArgs, bool, bool, &OwnerVerifier) -> Result<OwnerSigned>;
            let sign: SignFn = if interactive && !yes { sign_with_owner_auth_confirmed } else { sign_with_owner_auth };
            let (signed, counter_upd) = sign(
                &config_dir,
                &ps,
                plan.batch_object.clone(),
                &auth,
                pending_confirm_allows_rank1(&plan.items, interactive, yes) && touchid_ok,
                touchid_ok,
                &verifier,
            )?;
            ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
            persist_counter_update(&config_dir, counter_upd)?;
            save_pending_entries(&config_dir, &[])?;
            let _ = crate::ctl::try_access_sync().await;
            let bhash = hash_id(&signed.hash());
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "batch_hash": bhash,
                    "items_confirmed": plan.items.len(),
                    // Each item's name: what `revoke` and `unfreeze` name it by.
                    "items": plan.items.iter().map(|it| json!({
                        "kind": it.object.kind().name(),
                        "summary": describe_object(&it.object),
                        "name": hash_id(&Signed::item_name(&it.object, &signed.signer)),
                    })).collect::<Vec<_>>(),
                    "needs_review": plan.needs_review,
                    "signer_alg": match signed.signer.alg {
                        Alg::Ed25519 => "ed25519",
                        Alg::P256 => "p256",
                    },
                }));
            } else {
                ui::say(&format!(
                    "{} Applied batch ({} items, hash {})",
                    ui::paint(ui::Tone::Ok, "ok"),
                    plan.items.len(),
                    &bhash[..12]
                ));
            }
            Ok(())
        }
        PendingAction::Clear => {
            if !yes {
                if !interactive_allowed() {
                    bail_usage!("clearing pending changes in non-interactive mode requires --yes");
                }
                if !confirm_yes_no("  Discard all pending changes? [y/N]: ", false)? {
                    bail!("cancelled");
                }
            }
            save_pending_entries(&config_dir, &[])?;
            if json_output {
                ui::json_out(&json!({ "ok": true, "cleared": true }));
            } else {
                ui::say("Pending changes cleared.");
            }
            Ok(())
        }
    }
}

/// The passkey test signers, for lockdown_off's tests.
#[cfg(test)]
pub(crate) use tests::{gen_p256, sign_webauthn_assertion};

#[cfg(test)]
mod tests {
    use super::*;

    /// `owner remove` takes a credential by its label, a unique prefix of its
    /// key, or its full key; an ambiguous label or prefix is refused with the
    /// candidates listed by label.
    #[test]
    fn owner_remove_names_a_credential_by_label_or_prefix() {
        let cred = |label: &str, b: u8| {
            let key = PublicKey::ed25519([b; 32]);
            CredentialSummary {
                kind: CredKind::Device,
                rank: CredKind::Device.rank(),
                label: label.into(),
                key_hex: hex::encode(&key.key),
                key,
                alg: "ed25519",
                held_on: None,
                live: true,
                removed: false,
                state: "live",
            }
        };
        let mut c2 = cred("laptop", 0xab);
        c2.key = PublicKey::ed25519({ let mut k = [0xab; 32]; k[31] = 0; k });
        c2.key_hex = hex::encode(&c2.key.key);
        c2.label = "spare".into();
        let creds = vec![cred("laptop", 0xab), cred("phone", 0xcd), c2.clone(), cred("twin", 0x11), cred("twin", 0x22)];
        let at_prompt = true;
        assert_eq!(resolve_cred("phone", &creds, at_prompt).unwrap(), PublicKey::ed25519([0xcd; 32]));
        assert_eq!(resolve_cred("cdcdcdcd", &creds, at_prompt).unwrap(), PublicKey::ed25519([0xcd; 32]));
        assert_eq!(resolve_cred(&hex::encode([0xcd; 32]), &creds, false).unwrap(), PublicKey::ed25519([0xcd; 32]));
        // Without a person at the prompt (`--yes`, a script) a bare prefix
        // is refused, as for `enrol`; a label and the full key still work.
        let e = resolve_cred("cdcdcdcd", &creds, false).unwrap_err().to_string();
        assert!(e.contains("part of a key"), "{e}");
        assert_eq!(resolve_cred("phone", &creds, false).unwrap(), PublicKey::ed25519([0xcd; 32]));
        // Ambiguous: listed by label; two that share a label are told apart
        // by the shortest key prefix that does it, and the line says why.
        let e = resolve_cred("twin", &creds, at_prompt).unwrap_err().to_string();
        assert!(e.contains("matches 2") && e.contains("twin (key 11111111)") && e.contains("twin (key 22222222)"), "{e}");
        assert!(e.contains("two share a name"), "{e}");
        let e = resolve_cred("abababab", &creds, at_prompt).unwrap_err().to_string();
        assert!(e.contains("laptop, spare;") && !e.contains("abababababab"), "distinct labels, no key fragments: {e}");
        assert!(resolve_cred("nobody", &creds, at_prompt).is_err());
        // A removed credential's label does not count.
        let mut gone = cred("phone", 0x33);
        gone.removed = true;
        gone.live = false;
        let with_gone = [creds.clone(), vec![gone]].concat();
        assert_eq!(resolve_cred("phone", &with_gone, false).unwrap(), PublicKey::ed25519([0xcd; 32]));
        // A hex-looking label that is also another credential's key prefix
        // is refused as ambiguous, not taken silently.
        let hexy = [creds.clone(), vec![cred("cdcdcdcd", 0x44)]].concat();
        let e = resolve_cred("cdcdcdcd", &hexy, at_prompt).unwrap_err().to_string();
        assert!(e.contains("matches 2"), "{e}");
        // The hint names it by its label when no other credential has it,
        // else by its full key, and either resolves as printed.
        assert_eq!(cred_word(&creds, &creds[1].key_hex, "phone"), "phone");
        assert_eq!(cred_word(&creds, &creds[3].key_hex, "twin"), "1".repeat(64));
        assert_eq!(cred_word(&creds, &hex::encode([0x55; 32]), "fresh"), "fresh", "a new key's unique label");
        for (k, l) in [(&creds[1].key_hex, "phone"), (&creds[3].key_hex, "twin")] {
            let printed = cred_word(&creds, k, l);
            assert_eq!(hex::encode(&resolve_cred(&printed, &creds, false).unwrap().key), *k, "{printed}");
        }
    }
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
    use sha2::{Digest, Sha256};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b).unwrap();
            let p = std::env::temp_dir()
                .join(format!("tunlion-owner-proof-cli-{label}-{}", u64::from_le_bytes(b)));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn gen_ed() -> (Ed25519KeyPair, [u8; 32]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    pub(crate) fn gen_p256() -> (EcdsaKeyPair, [u8; 33]) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let uncomp = kp.public_key().as_ref();
        assert_eq!(uncomp.len(), 65);
        assert_eq!(uncomp[0], 0x04);
        let mut comp = [0u8; 33];
        comp[0] = if uncomp[64] & 1 == 1 { 0x03 } else { 0x02 };
        comp[1..33].copy_from_slice(&uncomp[1..33]);
        (kp, comp)
    }

    pub(crate) fn sign_webauthn_assertion(
        kp: &EcdsaKeyPair,
        pub_comp: &[u8; 33],
        rp_id: &str,
        origin: &str,
        challenge_bytes: &[u8; 32],
        flags: u8,
        sign_count: u32,
    ) -> WebAuthnAssertionInput {
        let rng = SystemRandom::new();
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(challenge_bytes),
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();
        let mut msg = Vec::with_capacity(auth_data.len() + 32);
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(&Sha256::digest(&cdj));
        let sig = kp.sign(&rng, &msg).unwrap();
        WebAuthnAssertionInput {
            public_key: hex::encode(pub_comp),
            authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data),
            client_data_json: URL_SAFE_NO_PAD.encode(&cdj),
            signature: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        }
    }

    /// A phone's approval is checked here before it is claimed: a chip key
    /// held on the phone asked, signing the exact object, with user
    /// verification (a touch alone is refused).
    #[test]
    fn a_phone_approval_needs_user_verification() {
        use crate::owner_ask_api::AskReceiver;
        use crate::phone_ask::{vet_approval, Approval};
        let (kp, comp) = gen_p256();
        let key = PublicKey { alg: Alg::P256, key: comp.to_vec() };
        let phone: DeviceKey = [9; 32];
        let creds = vec![CredentialSummary {
            kind: CredKind::Passkey,
            rank: 2,
            label: "Phone security chip".into(),
            key: key.clone(),
            key_hex: hex::encode(comp),
            alg: "p256",
            held_on: Some(device_id(&phone)),
            live: true,
            removed: false,
            state: "live",
        }];
        let rx = [AskReceiver { device: phone, name: "Pixel".into(), online: true }];
        let obj = Object::KeyRevoke { key_id: [1; 8], at: 7 };
        let asked = tunlion_objects::AskPayload::Object(Box::new(obj.clone()));
        let sb = signing_bytes_for(&obj, &key);
        let approval = |flags: u8| {
            let a = sign_webauthn_assertion(&kp, &comp, "tunlion.autumated.com", "https://tunlion.autumated.com", &challenge(&sb), flags, 3);
            let (signer, sig, _) = verify_and_encode_assertion(&OwnerVerifier { rp: RelyingParty::tunlion(), check: UserCheck::Presence }, &sb, &a, 0).unwrap();
            Approval::Object(Signed { object: obj.clone(), signer, sig })
        };
        let uv = OwnerVerifier { rp: RelyingParty::tunlion(), check: UserCheck::Verification };
        assert!(vet_approval(&creds, &rx, &uv, &asked, &approval(0x05)).is_ok(), "presence and verification");
        assert!(vet_approval(&creds, &rx, &uv, &asked, &approval(0x01)).is_err(), "a touch alone");
        let other_phone = [AskReceiver { device: [8; 32], name: "Fold".into(), online: true }];
        assert!(vet_approval(&creds, &other_phone, &uv, &asked, &approval(0x05)).is_err(), "a key on a phone not asked");
    }

    /// The phone's approval is checked against the owner credentials as
    /// they are when it arrives, not as they were when the ask went out: a
    /// chip key removed during the wait no longer counts.
    #[test]
    fn a_key_removed_during_the_wait_fails_the_check() {
        use crate::owner_ask_api::AskReceiver;
        use crate::phone_ask::Approval;
        let dir = TempDir::new("phone-vet-revoke");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (_pk, phone) = gen_ed();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: phone, until: None, name: None })).unwrap();
        let (kp, comp) = gen_p256();
        let key = PublicKey { alg: Alg::P256, key: comp.to_vec() };
        let p256_sign = |obj: &Object, flags: u8, count: u32| {
            let sb = signing_bytes_for(obj, &key);
            let a = sign_webauthn_assertion(&kp, &comp, "tunlion.autumated.com", "https://tunlion.autumated.com", &challenge(&sb), flags, count);
            let (signer, sig, _) = verify_and_encode_assertion(&OwnerVerifier { rp: RelyingParty::tunlion(), check: UserCheck::Presence }, &sb, &a, 0).unwrap();
            Signed { object: obj.clone(), signer, sig }
        };
        let add = Object::CredAdd {
            cred: Credential { kind: CredKind::Passkey, key: key.clone(), label: "Phone security chip".into(), held_on: Some(phone) },
        };
        ps.insert_signed(&sign_phrase(&phrase, add.clone())).unwrap();
        // The chip key declares itself (KEYDECL).
        ps.insert_signed(&p256_sign(&add, 0x05, 1)).unwrap();
        let live = collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        assert!(live.iter().any(|c| c.key == key && c.live), "setup: the chip key counts: {:?}", live.iter().map(|c| (c.label.clone(), c.state)).collect::<Vec<_>>());

        drop(ps);
        let obj = Object::KeyRevoke { key_id: [2; 8], at: 9 };
        let asked = tunlion_objects::AskPayload::Object(Box::new(obj.clone()));
        let rx = [AskReceiver { device: phone, name: "Pixel".into(), online: true }];
        let vet = phone_vet(&dir.0, Some(dev), &OwnerVerifier::tunlion(), &asked);
        let approval = Approval::Object(p256_sign(&obj, 0x05, 2));
        assert_eq!(vet(&approval, &rx), Ok(()));
        // Removed on disk while the ask waited (another process, the daemon).
        let mut other = PersistentAccessStore::open(&dir.0).unwrap();
        other.insert_signed(&sign_phrase(&phrase, Object::CredRm { key: key.clone(), keep: vec![] })).unwrap();
        drop(other);
        assert!(vet(&approval, &rx).is_err(), "a key removed during the wait still counted");
    }

    /// `pending --json` items carry `summary` (machine, may hold a whole
    /// key) and `sentence` (words, names, no whole key).
    #[test]
    fn a_pending_item_has_a_sentence_without_the_whole_key() {
        let dev: DeviceKey = [3; 32];
        let obj = Object::Enrol { device: dev, until: None, name: None };
        let e = build_pending_entry(&obj, [7; 32], Some("dovm".into())).unwrap();
        let item = decode_pending_entry(&e).unwrap();
        let names = crate::pending_view::Names::for_objects([&obj], |_| Some("pixel".to_string()));
        let v = pending_item_json(&item, Some("dovm"), None, &names, 1_000_000, &crate::pending_view::utc());
        let key = device_id(&dev);
        assert!(v["summary"].as_str().unwrap().contains(&key), "the machine summary keeps the key");
        let said = v["sentence"].as_str().unwrap();
        assert!(said.contains("pixel"), "{said}");
        assert!(!said.contains(&key), "{said}");
        assert_eq!(v["queued_by_name"], "dovm");
    }

    /// Every Touch ID prompt names the action it approves: a join key its
    /// groups, uses and end; any other object its description. No owner
    /// proof path raises the unnamed prompt.
    #[test]
    fn every_touch_id_prompt_names_the_action() {
        let key = Object::AuthKey { key_id: [1; 8], public: [2; 32], groups: vec!["ci".into()], uses: None, expires: 1_800_000_000, ephemeral: false };
        let r = touch_reason(&key);
        assert!(r.starts_with("make a join key for ci: any number of devices, until "), "{r}");
        let enrol = Object::Enrol { device: [3; 32], until: None, name: None };
        // An enrolment's prompt names the device in words, never key digits.
        assert_eq!(touch_reason_named(&enrol, None), "Make the new device one of your devices");
        assert_eq!(touch_reason_named(&enrol, Some("jane-laptop")), "Make \"jane-laptop\" one of your devices");
        let src = include_str!("owner_proof.rs").replace("\r\n", "\n");
        let code = &src[..src.find(concat!("#[cfg(test)]\n", "mod tests")).unwrap()];
        assert!(!code.contains(concat!("touchid::", "sign_object(")) && !code.contains(concat!("touchid::", "sign_object,")), "an unnamed Touch ID prompt");
    }

    fn sign_phrase(phrase: &RecoveryPhrase, obj: Object) -> Signed {
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        Signed::sign(obj, pk, |m| sk.sign(m).to_vec())
    }

    #[test]
    fn phrase_is_never_removed_and_ranks_are_enforced() {
        let dir = TempDir::new("rank");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_dev_kp, dev_key) = gen_ed();
        let (owner_kp, owner_pub) = gen_ed();
        let owner_pk = PublicKey::ed25519(owner_pub);
        let (_pk_kp, passkey_comp) = gen_p256();
        let passkey_pk = PublicKey { alg: Alg::P256, key: passkey_comp.to_vec() };

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None, name: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Device,
                    key: owner_pk.clone(),
                    label: "laptop".into(),
                    held_on: Some(dev_key),
                },
            },
        ))
        .unwrap();

        // Denied: rank-1 owner device cannot add a rank-2 passkey.
        let add_pk_by_r1 = Signed::sign(
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: passkey_pk.clone(),
                    label: "yubikey".into(),
                    held_on: None,
                },
            },
            owner_pk.clone(),
            |m| owner_kp.sign(m).as_ref().to_vec(),
        );
        assert!(ps.insert_signed(&add_pk_by_r1).is_err());

        // Allowed: the phrase (rank 3) adds a passkey.
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: passkey_pk.clone(),
                    label: "yubikey".into(),
                    held_on: None,
                },
            },
        ))
        .unwrap();

        let removal = |target: &PublicKey, signer: &PublicKey| {
            check_cred_removal_allowed(ps.store(), Some(&dev_key), ps.local_state(), target, signer, 100)
        };
        // Denied: nothing removes the phrase, not even the phrase or a passkey.
        for signer in [&phrase_pk, &passkey_pk, &owner_pk] {
            let e = removal(&phrase_pk, signer).unwrap_err();
            assert!(e.to_string().contains("never removed"), "{e}");
        }
        // Denied: a passkey (rank 2) does not remove a passkey; the phrase does.
        let (_pk2_kp, passkey2_comp) = gen_p256();
        let passkey2_pk = PublicKey { alg: Alg::P256, key: passkey2_comp.to_vec() };
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Passkey, key: passkey2_pk.clone(), label: "phone".into(), held_on: None },
            },
        ))
        .unwrap();
        let removal = |target: &PublicKey, signer: &PublicKey| {
            check_cred_removal_allowed(ps.store(), Some(&dev_key), ps.local_state(), target, signer, 100)
        };
        let e = removal(&passkey2_pk, &passkey_pk).unwrap_err();
        assert!(e.to_string().contains("needs the recovery phrase"), "{e}");
        removal(&passkey2_pk, &phrase_pk).unwrap();
        // A rank-1 key removes nothing; a passkey removes an owner-device key.
        let e = removal(&passkey_pk, &owner_pk).unwrap_err();
        assert!(e.to_string().contains("needs the recovery phrase"), "{e}");
        removal(&owner_pk, &passkey_pk).unwrap();
        // Denied: a credential cannot remove itself.
        let e = removal(&passkey_pk, &passkey_pk).unwrap_err();
        assert!(e.to_string().contains("cannot remove itself"), "{e}");
    }

    #[test]
    fn webauthn_passkey_assertion_verifies_up_and_refuses_bad_proofs() {
        let dir = TempDir::new("webauthn");
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&phrase_pk);
        let (_dev_kp, dev_key) = gen_ed();
        let (_other_kp, other_key) = gen_ed();
        let (pk_kp, passkey_comp) = gen_p256();
        let passkey_pk = PublicKey { alg: Alg::P256, key: passkey_comp.to_vec() };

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
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: passkey_pk.clone(),
                    label: "touch-id".into(),
                    held_on: None,
                },
            },
        ))
        .unwrap();

        let tag_obj = Object::Tag { device: other_key, group: "servers".into() };
        let entry = build_pending_entry(&tag_obj, other_key, Some("remote".into())).unwrap();
        let plan = build_batch_plan(&[entry], &dev_key).unwrap();
        assert!(plan.needs_review, "item queued by another device needs review");

        let sb = signing_bytes_for(&plan.batch_object, &passkey_pk);
        let ch = challenge(&sb);

        // UP and UV (0x05): accepted by the default OwnerVerifier::tunlion().
        let assertion_up = sign_webauthn_assertion(
            &pk_kp,
            &passkey_comp,
            "tunlion.autumated.com",
            "https://tunlion.autumated.com",
            &ch,
            0x05,
            5,
        );
        let default_v = OwnerVerifier::tunlion();
        let (signer, sig_bytes, next_cnt) =
            verify_and_encode_assertion(&default_v, &sb, &assertion_up, 0).unwrap();
        assert_eq!(next_cnt, 5);
        assert!(matches!(
            ps.insert_signed(&Signed {
                object: plan.batch_object.clone(),
                signer,
                sig: sig_bytes,
            })
            .unwrap(),
            Inserted::New(_)
        ));

        // Denied arm 1: a touch without the PIN (UP only) is refused by the
        // default verifier, which every device runs.
        let touch_only = sign_webauthn_assertion(
            &pk_kp,
            &passkey_comp,
            "tunlion.autumated.com",
            "https://tunlion.autumated.com",
            &ch,
            0x01,
            6,
        );
        assert!(verify_and_encode_assertion(&default_v, &sb, &touch_only, 0).is_err());

        // Denied arm 2: regressed counter is refused.
        assert!(verify_and_encode_assertion(&default_v, &sb, &assertion_up, 5).is_err());

        // Denied arm 3: wrong origin is refused.
        let bad_origin = sign_webauthn_assertion(
            &pk_kp,
            &passkey_comp,
            "tunlion.autumated.com",
            "https://evil.example",
            &ch,
            0x05,
            6,
        );
        assert!(verify_and_encode_assertion(&default_v, &sb, &bad_origin, 5).is_err());
    }

    #[test]
    fn pending_queue_rejects_credential_changes_and_duplicates() {
        let (_kp, dev) = gen_ed();
        let phrase = RecoveryPhrase::generate().unwrap();
        let pk = phrase.signing_key().public_key();
        let cred_add = Object::CredAdd {
            cred: Credential { kind: CredKind::Passkey, key: pk, label: "x".into(), held_on: None },
        };
        let e = build_pending_entry(&cred_add, dev, None).unwrap_err();
        assert!(e.to_string().contains("never batched"), "{e}");

        let tag = Object::Tag { device: dev, group: "ci".into() };
        let e1 = build_pending_entry(&tag, dev, Some("mac".into())).unwrap();
        let dup_err = build_batch_plan(&[e1.clone(), e1.clone()], &dev).unwrap_err();
        assert!(dup_err.to_string().contains("twice"), "{dup_err}");

        let plan = build_batch_plan(&[e1], &dev).unwrap();
        assert!(!plan.needs_review);
    }

    #[test]
    fn atomic_activation_requires_genesis_mesh_enrol_and_marker() {
        let dir = TempDir::new("activate");
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let root = owner_fingerprint(&pk);
        let (_dev_kp, dev_key) = gen_ed();

        assert!(!PersistentAccessStore::exists(&dir.0));
        assert!(!PersistentAccessStore::has_files(&dir.0));

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        assert!(PersistentAccessStore::has_files(&dir.0));
        assert!(!PersistentAccessStore::exists(&dir.0));

        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: pk.clone(),
                    label: "phrase".into(),
                    held_on: None,
                },
            },
        ))
        .unwrap();
        // Missing Mesh + Enrol -> activate_for() must refuse.
        assert!(ps.activate_for(&dev_key).is_err());
        assert!(!PersistentAccessStore::exists(&dir.0));

        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None, name: None }))
            .unwrap();
        ps.mark_setup_complete_and_activate(&dev_key).unwrap();
        assert!(PersistentAccessStore::exists(&dir.0));
    }

    #[test]
    fn legacy_expose_and_routes_migrate_into_signed_store_objects() {
        let dir = TempDir::new("migrate");
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let owner_pk = sk.public_key();
        let root = owner_fingerprint(&owner_pk);
        let (self_kp, self_dev) = gen_ed();
        let (_peer_kp, peer_ok) = gen_ed();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: owner_pk.clone(),
                    label: "phrase".into(),
                    held_on: None,
                },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: self_dev, until: None, name: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: peer_ok, until: None, name: None }))
            .unwrap();

        let bindings = vec![
            crate::expose::Binding {
                port: 8080,
                target: "127.0.0.1:8080".into(),
                peers: None,
            },
            crate::expose::Binding {
                port: 9090,
                target: "127.0.0.1:9090".into(),
                peers: Some(vec!["nas".into(), "missing-peer".into()]),
            },
        ];
        let routes = vec!["10.42.0.0/24".to_string()];
        let mut inserted = 0usize;
        let summary = migrate_legacy_config_into_store(
            &mut ps,
            self_dev,
            |m| self_kp.sign(m).as_ref().to_vec(),
            &owner_pk,
            |m| sk.sign(m).to_vec(),
            &bindings,
            &routes,
            Some(true),
            |name| (name == "nas").then_some(peer_ok),
            &mut inserted,
        )
        .unwrap();

        assert_eq!(summary.exposed, 2);
        assert_eq!(summary.routes, 1);
        assert_eq!(summary.skipped_expose_peers, vec![(9090, "missing-peer".to_string())]);
        assert!(inserted >= 5);

        ps.record_heard(100).unwrap();
        ps.mark_setup_complete_and_activate(&self_dev).unwrap();

        let self_id = device_id(&self_dev);
        let peer_id = device_id(&peer_ok);
        let mut listening = BTreeMap::new();
        listening.insert(
            self_id.clone(),
            tunlion_access::Ports::Only([8080, 9090].into_iter().collect()),
        );
        let mut interfaces = BTreeMap::new();
        interfaces.insert(
            self_id.clone(),
            tunlion_access::Interfaces {
                addrs: vec!["100.64.0.1".parse().unwrap()],
                subnets: vec!["10.42.0.0/24".parse().unwrap()],
            },
        );
        let overlays = vec!["100.64.0.0/10".parse().unwrap()];

        let bridged = bridge_store(
            ps.store(),
            Some(&self_dev),
            ps.local_state(),
            listening.clone(),
            interfaces.clone(),
            overlays.clone(),
            100,
        );
        let eng = Engine::new(&bridged.objects, &bridged.local, &bridged.world, 100);
        let (_other_kp, other_dev) = gen_ed();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: other_dev, until: None, name: None }))
            .unwrap();
        let bridged2 = bridge_store(
            ps.store(),
            Some(&self_dev),
            ps.local_state(),
            listening,
            interfaces,
            overlays,
            100,
        );
        let eng2 = Engine::new(&bridged2.objects, &bridged2.local, &bridged2.world, 100);
        let other_id = device_id(&other_dev);

        assert!(eng.port_allowed(&self_id, &peer_id, 8080).0);
        assert!(eng.port_allowed(&self_id, &peer_id, 9090).0);
        assert!(!eng2.port_allowed(&self_id, &other_id, 9090).0);
        assert!(eng.decide(&self_id, &peer_id, &tunlion_access::Ask::Route("10.42.0.5".parse().unwrap())).0);
    }

    #[test]
    fn expose_on_a_store_shares_the_port_with_exactly_the_named_peers() {
        let dir = TempDir::new("share");
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let owner_pk = sk.public_key();
        let (self_kp, self_dev) = gen_ed();
        let (_a, alice) = gen_ed();
        let (_b, bob) = gen_ed();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&owner_pk)).unwrap();
        let genesis = Object::Genesis {
            cred: Credential { kind: CredKind::Phrase, key: owner_pk.clone(), label: "phrase".into(), held_on: None },
        };
        ps.insert_signed(&sign_phrase(&phrase, genesis)).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        for d in [self_dev, alice, bob] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        ps.record_heard(100).unwrap();
        ps.mark_setup_complete_and_activate(&self_dev).unwrap();
        // Not explicit-only: the LAN rule would admit every member to a port
        // on the overlay address. A relayed port is asked as localhost.
        ps.update_local_settings(|ls| ls.explicit_only = Some(false)).unwrap();
        let sign = |m: &[u8]| self_kp.sign(m).as_ref().to_vec();
        let reach = |ps: &PersistentAccessStore, who: [u8; 32]| {
            let me = device_id(&self_dev);
            let listening = [(me.clone(), tunlion_access::Ports::Any)].into_iter().collect();
            let b = bridge_store(ps.store(), Some(&self_dev), ps.local_state(), listening, BTreeMap::new(), Vec::new(), 100);
            let eng = Engine::new(&b.objects, &b.local, &b.world, 100);
            eng.decide(&me, &device_id(&who), &tunlion_access::Ask::Connect(tunlion_access::Service::Loopback(9090))).0
        };
        let alice_only = [Grantee::Device(alice)];

        share_port_in_store(&mut ps, self_dev, sign, 9090, &alice_only).unwrap();
        assert!(reach(&ps, alice), "the named peer reaches the share");
        assert!(!reach(&ps, bob), "a member it does not name does not");

        share_port_in_store(&mut ps, self_dev, sign, 9090, &[Grantee::All]).unwrap();
        assert!(reach(&ps, alice) && reach(&ps, bob), "no --peer shares with every member");

        share_port_in_store(&mut ps, self_dev, sign, 9090, &alice_only).unwrap();
        assert!(reach(&ps, alice));
        assert!(!reach(&ps, bob), "narrowing the share revokes the wider grant");

        assert_eq!(unshare_port_in_store(&mut ps, self_dev, sign, 9090).unwrap(), 1);
        assert!(!reach(&ps, alice), "unexpose revokes the share");

        share_port_in_store(&mut ps, self_dev, sign, 9090, &alice_only).unwrap();
        assert!(reach(&ps, alice), "exposing again after unexpose shares again");
        assert!(!reach(&ps, bob));
    }

    #[test]
    fn repair_store_recovers_valid_objects_and_restores_active_marker() {
        let _cfg = crate::tests::scratch_config_dir("repair_store_recovers_valid_objects_and_");
        let dir = TempDir::new("repair");
        let phrase = RecoveryPhrase::generate().unwrap();
        let pk = phrase.signing_key().public_key();
        let root = owner_fingerprint(&pk);
        let (_dev_kp, dev_key) = gen_ed();

        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(root).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: pk,
                    label: "phrase".into(),
                    held_on: None,
                },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None, name: None }))
            .unwrap();
        ps.mark_setup_complete_and_activate(&dev_key).unwrap();
        drop(ps);

        let log_path = dir.0.join("access").join("objects.log");
        let mut raw = std::fs::read(&log_path).unwrap();
        // Append a malformed frame with non-zero length that fails CBOR decode.
        raw.extend_from_slice(&5u32.to_be_bytes());
        raw.extend_from_slice(&[0xff, 0x00, 0x01, 0x02, 0x03]);
        std::fs::write(&log_path, raw).unwrap();

        let verifier = OwnerVerifier::tunlion();
        assert!(PersistentAccessStore::open_with_verifier(&dir.0, Arc::new(verifier.clone())).is_err());

        let report = repair_store(&dir.0, &dev_key, &verifier).unwrap();
        assert_eq!(report.kept_objects, 3);
        assert!(report.dropped_frames >= 1);
        assert!(report.active);
        assert!(report.quarantine_path.as_ref().is_some_and(|p| p.exists()));
        assert!(PersistentAccessStore::exists(&dir.0));
        let reopened = open_initialized_store(&dir.0, verifier).unwrap();
        assert_eq!(reopened.store().len(), 3);
    }

    #[test]
    fn collect_legacy_device_hints_lists_non_self_durable_peers() {
        let now = now_utc_secs();
        let owner = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x31; 32]).unwrap();
        let (_, self_dev) = gen_ed();
        let (_, sibling_ok) = gen_ed();
        let (_, guest_dev) = gen_ed();
        let (_, revoked_dev) = gen_ed();
        let (_, eph_dev) = gen_ed();

        let make_cert = |dev: [u8; 32]| {
            crate::identity::DeviceCert::certify_with(&owner, dev, now.saturating_sub(10), 3600)
                .unwrap()
                .to_json()
        };
        let records = vec![
            json!({"name": "self-box", "deviceCert": make_cert(self_dev)}),
            json!({"name": "sibling", "deviceCert": make_cert(sibling_ok)}),
            json!({"name": "alice-laptop", "invitedAs": "person", "deviceCert": make_cert(guest_dev)}),
            json!({"name": "revoked-sibling", "revoked": true, "deviceCert": make_cert(revoked_dev)}),
            json!({"name": "runner", "ephemeral": true, "deviceCert": make_cert(eph_dev)}),
        ];
        let hints = collect_legacy_device_hints(self_dev, &records);
        assert_eq!(hints, vec![("sibling".to_string(), device_id(&sibling_ok))]);
    }

    #[test]
    fn join_codes_store_enforces_expiry_and_single_use() {
        let dir = TempDir::new("join-codes");
        let root = [0x44u8; 32];
        let now = 1_700_000_000u64;
        let hints = vec![("laptop".to_string(), "aa".repeat(32))];
        let minted = create_and_store_join_codes(&dir.0, root, 2, &hints, now, 300).unwrap();
        assert_eq!(minted.len(), 2);
        assert_eq!(minted[0].label.as_deref(), Some("laptop"));
        assert_eq!(minted[1].label, None);
        assert_eq!(active_join_codes(&dir.0, now + 10).unwrap().len(), 2);

        let dev_a = "aa".repeat(32);
        let dev_b = "bb".repeat(32);
        assert!(claim_join_code_atomic(&dir.0, &minted[0].id, &dev_a, "run-1", now + 15).unwrap());
        // Idempotent for same device AND same run token; rejected for other device or other run.
        assert!(claim_join_code_atomic(&dir.0, &minted[0].id, &dev_a, "run-1", now + 16).unwrap());
        assert!(!claim_join_code_atomic(&dir.0, &minted[0].id, &dev_a, "run-2", now + 16).unwrap());
        assert!(!claim_join_code_atomic(&dir.0, &minted[0].id, &dev_b, "run-2", now + 16).unwrap());
        // Losing run release cannot clear run-1's claim; winning run-1 release does.
        release_claimed_join_codes(&dir.0, &[(minted[0].id.clone(), dev_a.clone())], "run-2", now + 17).unwrap();
        assert_eq!(active_join_codes(&dir.0, now + 17).unwrap().len(), 1);
        release_claimed_join_codes(&dir.0, &[(minted[0].id.clone(), dev_a.clone())], "run-1", now + 18).unwrap();
        assert_eq!(active_join_codes(&dir.0, now + 18).unwrap().len(), 2);

        assert!(claim_join_code_atomic(&dir.0, &minted[0].id, &dev_a, "run-3", now + 19).unwrap());
        let active = active_join_codes(&dir.0, now + 19).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, minted[1].id);

        let rem = burn_join_codes(
            &dir.0,
            &[(minted[0].id.clone(), dev_a)],
            now + 20,
        )
        .unwrap();
        assert_eq!(rem, 1);
        assert!(active_join_codes(&dir.0, now + 301).unwrap().is_empty());
    }

    #[test]
    fn accept_join_yes_or_no_prompt_still_requires_expect_key() {
        let no_keys = BTreeSet::new();
        let empty_auth = OwnerAuthArgs::default();
        for (can_prompt, yes) in [(true, true), (false, false), (false, true)] {
            let e = validate_accept_join_policy(can_prompt, yes, &no_keys, &empty_auth)
                .err()
                .expect("skipping the comparison must fail");
            let msg = e.to_string();
            assert!(msg.contains("--expect-key"), "{msg}");
        }
    }

    #[test]
    fn accept_join_without_prompt_signs_nothing_and_refuses_owner_proof_flags() {
        let mut with_key = BTreeSet::new();
        with_key.insert([0x11u8; 32]);
        let mut phrase_auth = OwnerAuthArgs::default();
        phrase_auth.phrase_file = Some("-".to_string());
        let mut dev_auth = OwnerAuthArgs::default();
        dev_auth.owner_device = true;
        let mut assert_auth = OwnerAuthArgs::default();
        assert_auth.assertion_file = Some(PathBuf::from("a.json"));
        for auth in [&phrase_auth, &dev_auth, &assert_auth] {
            assert!(validate_accept_join_policy(false, false, &with_key, auth).is_err());
            assert!(validate_accept_join_policy(true, true, &with_key, auth).is_err());
        }
        let empty_auth = OwnerAuthArgs::default();
        assert_eq!(
            validate_accept_join_policy(false, false, &with_key, &empty_auth).unwrap(),
            AcceptJoinMode::Queue
        );
        assert_eq!(
            validate_accept_join_policy(true, true, &with_key, &empty_auth).unwrap(),
            AcceptJoinMode::Queue
        );
        // A person at the prompt confirms and signs, with or without keys named.
        assert_eq!(
            validate_accept_join_policy(true, false, &BTreeSet::new(), &dev_auth).unwrap(),
            AcceptJoinMode::Confirm
        );
    }

    #[test]
    fn joiner_plan_delivers_only_to_enrolled_devices() {
        use AcceptJoinMode::{Confirm, Queue as QueueMode};
        use JoinerPlan::{AwaitConfirmation, Deliver, Queue, Sign};
        assert_eq!(plan_joiner(QueueMode, false, false), Queue);
        assert_eq!(plan_joiner(QueueMode, false, true), AwaitConfirmation);
        assert_eq!(plan_joiner(QueueMode, true, true), Deliver);
        assert_eq!(plan_joiner(QueueMode, true, false), Deliver);
        assert_eq!(plan_joiner(Confirm, false, false), Sign);
        assert_eq!(plan_joiner(Confirm, false, true), AwaitConfirmation);
        assert_eq!(plan_joiner(Confirm, true, false), Deliver);
    }

    #[test]
    fn queued_enrolments_are_sorted_by_device_key_deduped_and_batchable() {
        let (_kp, me) = gen_ed();
        let mut entries = Vec::new();
        let devs = vec![([0x30u8; 32], "c".to_string()), ([0x10u8; 32], "a".to_string())];
        let added = queue_enrol_entries(&mut entries, &devs, me, Some("owner".into())).unwrap();
        assert_eq!(added, vec![[0x10u8; 32], [0x30u8; 32]]);
        let again = queue_enrol_entries(
            &mut entries,
            &[([0x30u8; 32], "c".to_string()), ([0x20u8; 32], "b".to_string())],
            me,
            None,
        )
        .unwrap();
        assert_eq!(again, vec![[0x20u8; 32]]);
        assert_eq!(entries.len(), 3);
        let plan = build_batch_plan(&entries, &me).unwrap();
        let enrolled: Vec<[u8; 32]> = plan
            .items
            .iter()
            .map(|i| match i.object {
                Object::Enrol { device, .. } => device,
                _ => panic!("only Enrol is queued"),
            })
            .collect();
        assert_eq!(enrolled, vec![[0x10u8; 32], [0x30u8; 32], [0x20u8; 32]]);
        assert!(plan.notes.iter().all(|n| n.as_deref().is_some_and(|n| n.contains("join code"))));
    }

    #[test]
    fn queued_claim_survives_release_extends_life_and_binds_the_device() {
        let dir = TempDir::new("queued-claim");
        let root = [7u8; 32];
        let now = 1_000_000u64;
        let minted = create_and_store_join_codes(&dir.0, root, 2, &[], now, 300).unwrap();
        let dev_a = device_id(&[0xaa; 32]);
        let dev_b = device_id(&[0xbb; 32]);
        let tok = "11".repeat(16);
        assert!(claim_join_code_atomic(&dir.0, &minted[0].id, &dev_a, &tok, now + 1).unwrap());
        queue_join_code_claims(&dir.0, &[(minted[0].id.clone(), dev_a.clone())], &tok, now + 2)
            .unwrap();
        // This run's release no longer frees a queued claim.
        release_claimed_join_codes(&dir.0, &[(minted[0].id.clone(), dev_a.clone())], &tok, now + 3)
            .unwrap();
        // Long after the 5-minute code life, the queued code is still listed.
        let later = now + 3600;
        let active = active_join_codes(&dir.0, later).unwrap();
        assert_eq!(active.len(), 1, "unclaimed code expired, queued one kept");
        assert!(is_queued_claim(&active[0]));
        assert_eq!(active[0].claimed_by.as_deref(), Some(dev_a.as_str()));
        // No other device, and no other run token, can claim it.
        assert!(!claim_join_code_atomic(&dir.0, &minted[0].id, &dev_b, &"22".repeat(16), later).unwrap());
        assert!(!claim_join_code_atomic(&dir.0, &minted[0].id, &dev_a, &"22".repeat(16), later).unwrap());
        // Burned once delivered; gone afterwards; and it ends after a day.
        burn_join_codes(&dir.0, &[(minted[0].id.clone(), dev_a.clone())], later).unwrap();
        assert!(active_join_codes(&dir.0, later).unwrap().is_empty());

        let minted2 = create_and_store_join_codes(&dir.0, root, 1, &[], now, 300).unwrap();
        assert!(claim_join_code_atomic(&dir.0, &minted2[0].id, &dev_b, &tok, now + 1).unwrap());
        queue_join_code_claims(&dir.0, &[(minted2[0].id.clone(), dev_b)], &tok, now + 2).unwrap();
        assert!(active_join_codes(&dir.0, now + 2 + QUEUED_CLAIM_TTL_SECS + 1).unwrap().is_empty());
    }

    #[test]
    fn pending_confirm_without_prompt_never_signs_with_the_owner_device_key() {
        // Every batch kind: the on-disk rank-1 key signs only with a person at
        // the prompt. Unattended, only a passkey assertion or the phrase on
        // stdin can confirm.
        let (_kp, me) = gen_ed();
        let tag = vec![BatchItem { queued_by: me, object: Object::Tag { device: [1; 32], group: "g".into() } }];
        assert!(pending_confirm_allows_rank1(&tag, true, false));
        assert!(!pending_confirm_allows_rank1(&tag, true, true));
        assert!(!pending_confirm_allows_rank1(&tag, false, false));
        assert!(!pending_confirm_allows_rank1(&tag, false, true));
        // a removal that re-signs a kept freeze needs rank 2, even at the prompt
        let keep = vec![
            BatchItem { queued_by: me, object: Object::Remove { device: [1; 32] } },
            BatchItem { queued_by: me, object: Object::Freeze { device: [2; 32] } },
        ];
        assert!(!pending_confirm_allows_rank1(&keep, true, false));
        assert!(pending_confirm_allows_rank1(&keep[..1], true, false));
    }

    #[test]
    fn phrase_is_read_only_from_stdin() {
        assert!(phrase_source_stdin_only("-").is_ok());
        for p in ["/tmp/phrase.txt", "phrase.txt", "", "--"] {
            let e = phrase_source_stdin_only(p).expect_err("a path must be refused");
            assert!(e.contains("--phrase-file -"), "{e}");
        }
        let e = read_phrase_input("/nonexistent/phrase.txt").err().expect("path refused");
        assert!(e.to_string().contains("standard input"), "{e}");
    }

    #[test]
    fn phrase_file_flag_accepts_only_stdin_at_parse_time() {
        use clap::Parser;
        for argv in [
            vec!["tunlion", "setup", "--phrase-file", "/tmp/p.txt"],
            vec!["tunlion", "owner", "accept-join", "--phrase-file", "/tmp/p.txt"],
            vec!["tunlion", "pending", "confirm", "--phrase-file", "/tmp/p.txt"],
        ] {
            assert!(crate::Cli::try_parse_from(argv.iter().copied()).is_err(), "{argv:?} must be refused");
        }
        for argv in [
            vec!["tunlion", "setup", "--phrase-file", "-"],
            vec!["tunlion", "pending", "confirm", "--phrase-file", "-"],
        ] {
            assert!(crate::Cli::try_parse_from(argv.iter().copied()).is_ok(), "{argv:?} must parse");
        }
    }

    #[test]
    fn sanitize_peer_label_strips_control_chars_and_defaults_blank() {
        assert_eq!(sanitize_peer_label(None), "(unnamed)");
        assert_eq!(sanitize_peer_label(Some(" \n\t ")), "(unnamed)");
        assert_eq!(sanitize_peer_label(Some("work\nstation\x1b[31m")), "workstation[31m");
    }

    #[test]
    #[ignore = "subprocess helper invoked by concurrent_process_join_code_claim_allows_only_one_device"]
    fn join_code_claim_child() {
        let dir = PathBuf::from(std::env::var("TUNLION_JOIN_CLAIM_DIR").unwrap());
        let code_id = std::env::var("TUNLION_JOIN_CLAIM_CODE_ID").unwrap();
        let dev_hex = std::env::var("TUNLION_JOIN_CLAIM_DEV").unwrap();
        let token = std::env::var("TUNLION_JOIN_CLAIM_TOKEN").unwrap();
        let ready = PathBuf::from(std::env::var("TUNLION_JOIN_CLAIM_READY").unwrap());
        let out = PathBuf::from(std::env::var("TUNLION_JOIN_CLAIM_OUT").unwrap());
        std::fs::write(&ready, b"ready").unwrap();
        let claimed = claim_join_code_atomic(&dir, &code_id, &dev_hex, &token, 1_700_000_010).unwrap();
        std::fs::write(&out, if claimed { "claimed" } else { "rejected" }).unwrap();
    }

    #[test]
    fn concurrent_process_join_code_claim_allows_only_one_device() {
        let same_dev = "11".repeat(32);
        for (mode, pairs) in [
            ("distinct-devices", vec![("a", "11".repeat(32), "run-a"), ("b", "22".repeat(32), "run-b")]),
            ("same-device-two-runs", vec![("sa", same_dev.clone(), "run-sa"), ("sb", same_dev, "run-sb")]),
        ] {
            let dir = TempDir::new(&format!("join-code-race-{mode}"));
            let root = [0x55u8; 32];
            let now = 1_700_000_000u64;
            let minted = create_and_store_join_codes(&dir.0, root, 1, &[], now, 300).unwrap();
            let code_id = minted[0].id.clone();

            // Hold the join-codes lock while both child processes start and reach the lock boundary.
            let lock = lock_join_codes(&dir.0).unwrap();
            let mut children = Vec::new();
            for (tag, dev_hex, token) in pairs {
                let ready = dir.0.join(format!("ready-{tag}"));
                let out = dir.0.join(format!("out-{tag}"));
                let child = crate::platform::command(std::env::current_exe().unwrap())
                    .args([
                        "--ignored",
                        "--exact",
                        "owner_proof::tests::join_code_claim_child",
                    ])
                    .env("TUNLION_JOIN_CLAIM_DIR", &dir.0)
                    .env("TUNLION_JOIN_CLAIM_CODE_ID", &code_id)
                    .env("TUNLION_JOIN_CLAIM_DEV", &dev_hex)
                    .env("TUNLION_JOIN_CLAIM_TOKEN", token)
                    .env("TUNLION_JOIN_CLAIM_READY", &ready)
                    .env("TUNLION_JOIN_CLAIM_OUT", &out)
                    .spawn()
                    .unwrap();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !ready.exists() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "claim child {tag} never became ready"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                children.push((child, out));
            }

            // Release the lock so both child processes race concurrently.
            drop(lock);
            let mut outcomes = Vec::new();
            for (mut child, out) in children {
                let status = child.wait().unwrap();
                assert!(status.success(), "claim child failed: {status}");
                outcomes.push(std::fs::read_to_string(out).unwrap());
            }
            outcomes.sort();
            assert_eq!(outcomes, vec!["claimed".to_string(), "rejected".to_string()], "mode={mode}");
        }
    }

    #[test]
    fn format_last_heard_ago_renders_human_durations() {
        assert_eq!(format_last_heard_ago(0, 1000), "never");
        assert_eq!(format_last_heard_ago(1000, 1000), "just now");
        assert_eq!(format_last_heard_ago(950, 1000), "50s ago");
        assert_eq!(format_last_heard_ago(700, 1000), "5m ago");
        assert_eq!(format_last_heard_ago(1000, 8200), "2h ago");
        assert_eq!(format_last_heard_ago(1000, 1000 + 3 * 86_400), "3d ago");
    }

    /// Golden: the screen the owner saw on 2026-12-10, after the fix. No raw
    /// key, no Unix time, one line per device.
    #[test]
    fn golden_pending_screen_reads_as_sentences() {
        use crate::pending_view::{Names, coalesce, utc};
        let now: u64 = 1_796_925_600; // Thu 10 Dec 2026 18:00 UTC
        let dovm = [0xa8; 32];
        let other = [0x17; 32];
        let pixel = [0x81; 32];
        let build = [0xc4; 32];
        let mut entries = Vec::new();
        for (dev, until, at) in [
            (pixel, None, now - 3 * 3600),
            (build, Some(now + 29 * 86_400), now - 3 * 3600),
            (pixel, Some(now + 30 * 86_400), now - 2 * 3600),
        ] {
            let mut e = build_pending_entry(&Object::Enrol { device: dev, until, name: None }, dovm, Some("dovm".into())).unwrap();
            e.queued_at = Some(at);
            entries.push(e);
        }
        let mut grant = build_pending_entry(&Object::Freeze { device: build }, other, Some("pop-os".into())).unwrap();
        grant.queued_at = Some(now - 60);
        entries.push(grant);
        let (entries, merged) = coalesce(entries);
        assert_eq!(merged.len(), 1, "pixel was queued twice");
        let items: Vec<BatchItem> = entries.iter().map(|e| decode_pending_entry(e).unwrap()).collect();
        let queuers: Vec<Option<String>> = entries.iter().map(|e| e.queued_by_name.clone()).collect();
        let notes: Vec<Option<String>> = entries.iter().map(|e| pending_note(e, now)).collect();
        let names = Names::for_objects(items.iter().map(|i| &i.object), |dk: &DeviceKey| {
            [(pixel, "pixel"), (build, "build-1")].iter().find(|(k, _)| k == dk).map(|(_, n)| n.to_string())
        });
        let got = pending_lines(&items, &queuers, &notes, &dovm, &names, now, &utc());
        let want = [
            "  * Make build-1 one of your devices, for 29 days, until Fri 8 Jan 2027 18:00",
            "      from dovm; queued 3h ago",
            "  * Make pixel one of your devices, for 30 days, until Sat 9 Jan 2027 18:00",
            "      from dovm; queued 2h ago",
            "  * Freeze build-1: its sessions close everywhere",
            "      from pop-os, as it names itself; queued 1m ago",
        ];
        assert_eq!(got, want);
        let hex = regex_free_hex_run(&got.join("\n"));
        assert!(hex < 16, "a long hex run reached the screen: {got:?}");
    }

    /// The longest run of hex digits in `s`.
    fn regex_free_hex_run(s: &str) -> usize {
        let (mut best, mut run) = (0, 0);
        for c in s.chars() {
            if c.is_ascii_hexdigit() { run += 1; best = best.max(run) } else { run = 0 }
        }
        best
    }

    #[test]
    fn golden_no_owner_key_here_says_why_and_how_to_stop_it() {
        assert_eq!(
            no_owner_key_here_line(&["macs-macbook-pro".into()]),
            "  This device holds no owner key, so confirming here takes your recovery phrase. Your owner keys are on macs-macbook-pro.\n  To confirm here without the phrase from now on, give this device an owner key once:  tunlion owner add-device"
        );
        assert!(no_owner_key_here_line(&[]).starts_with("  This device holds no owner key, so confirming here takes your recovery phrase.\n"));
    }

    #[test]
    fn the_no_key_line_shows_only_when_a_key_is_elsewhere() {
        let enrol = Object::Enrol { device: [1; 32], until: None, name: None };
        let mac = vec!["macs-macbook-pro".to_string()];
        assert!(no_key_line_shown(&enrol, true, false, &mac));
        assert!(!no_key_line_shown(&enrol, true, false, &[]), "phrase only: the prompt keeps its clean first row");
        assert!(!no_key_line_shown(&enrol, true, true, &mac), "a key here signs");
        assert!(!no_key_line_shown(&enrol, false, false, &mac), "a phrase-only change");
        let add = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519([2; 32]), label: "k".into(), held_on: None },
        };
        assert!(!no_key_line_shown(&add, true, false, &mac), "adding a key is where keys come from");
    }

    #[test]
    fn a_confirmed_batch_signs_with_the_key_here_without_asking_again() {
        assert!(owner_key_signs_unasked(true, false), "confirmed on the screen: no second question");
        assert!(!owner_key_signs_unasked(true, true), "after a declined touch the question returns");
        assert!(!owner_key_signs_unasked(false, false), "elsewhere the key's own question stays");
    }

    #[test]
    fn owner_key_holders_name_each_device_once_and_skip_the_phrase() {
        let mac = [0x17; 32];
        let c = |kind: CredKind, held: Option<DeviceKey>, live: bool| CredentialSummary {
            kind,
            rank: 1,
            label: "k".into(),
            key: PublicKey::ed25519([1; 32]),
            key_hex: String::new(),
            alg: "ed25519",
            held_on: held.as_ref().map(device_id),
            live,
            removed: false,
            state: "live",
        };
        let creds = vec![
            c(CredKind::Phrase, None, true),
            c(CredKind::Device, Some(mac), true),
            c(CredKind::Passkey, Some(mac), true),
            c(CredKind::Device, Some([0x22; 32]), false),
        ];
        let got = owner_key_holders(&creds, |dk| if *dk == mac { "macs-macbook-pro".into() } else { "other".into() });
        assert_eq!(got, ["macs-macbook-pro"]);
    }

    #[test]
    fn a_queued_enrolment_is_done_only_when_one_as_wide_is_in_force() {
        assert!(enrol_covered(Some(100), &[None], true), "no end covers any end");
        assert!(enrol_covered(Some(100), &[Some(50), Some(100)], true));
        assert!(!enrol_covered(Some(100), &[Some(50)], true), "a narrower one does not cover a wider ask");
        assert!(!enrol_covered(None, &[Some(500)], true), "an end does not cover no end");
        assert!(enrol_covered(None, &[None], true));
        assert!(!enrol_covered(Some(100), &[None], false), "removed or frozen since: it stays queued");
        assert!(!enrol_covered(Some(100), &[], true));
        assert_eq!(
            applied_line("pixel"),
            "pixel is enrolled in your mesh already, so its queued enrolment is done and was removed."
        );
    }

    #[test]
    fn enrol_limits_read_batches_too() {
        let dir = TempDir::new("enrol-limits");
        let (mut ps, phrase, me) = phrase_store(&dir);
        let dev = [0x44; 32];
        let one = sign_phrase(&phrase, Object::Enrol { device: dev, until: Some(9_999_999_999), name: None });
        ps.insert_signed(&one).unwrap();
        let batch = batch::batch(&[
            BatchItem { queued_by: me, object: Object::Enrol { device: dev, until: None, name: None } },
            BatchItem { queued_by: me, object: Object::Freeze { device: [0x55; 32] } },
        ])
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, batch)).unwrap();
        let mut got = enrol_limits(ps.store(), &dev);
        got.sort();
        assert_eq!(got, [None, Some(9_999_999_999)]);
        assert!(enrol_limits(ps.store(), &[0x66; 32]).is_empty());
    }

    #[test]
    fn pending_review_shows_full_enrol_keys_and_entry_age() {
        let dev = [0x5a; 32];
        assert!(describe_object(&Object::Enrol { device: dev, until: None, name: None }).contains(&device_id(&dev)));
        let mut e = build_pending_entry(&Object::Enrol { device: dev, until: None, name: None }, dev, None).unwrap();
        e.note = Some("join code; the device calls itself ci".into());
        e.queued_at = Some(1_000);
        assert_eq!(
            pending_note(&e, 1_000 + 2 * 86_400).as_deref(),
            Some("join code; the device calls itself ci; queued 2d ago")
        );
        e.note = None;
        assert_eq!(pending_note(&e, 1_000 + 7200).as_deref(), Some("queued 2h ago"));
        e.queued_at = None;
        assert_eq!(pending_note(&e, 5), None);
    }

    #[test]
    fn joiner_drops_a_bundle_it_cannot_take_and_keeps_waiting() {
        // identity_expose_model: a frame that fails the receiver's check is
        // dropped unacknowledged (P5). The joiner's bundle arm records the
        // reason and continues; it does not return on open or activate.
        // A Windows checkout has CRLF line endings.
        let src = include_str!("owner_proof.rs").replace("\r\n", "\n");
        let code = &src[..src.find(concat!("#[cfg(test)]\n", "mod tests")).unwrap()];
        let start = code.find(concat!("let opened = (|| -> Result<(String, [u8; 12], ", "Vec<u8>)>")).unwrap();
        let end = start + code[start..].find("activated_bundle = Some((from.clone(), id));").unwrap();
        let arm = &code[start..end];
        let after_closure = &arm[arm.find("})();").unwrap()..];
        assert_eq!(after_closure.matches("last_bundle_refusal = Some").count(), 2);
        assert!(!after_closure.contains(")?;\n                                let verifier"));
        assert!(!after_closure.contains("bail!("));
        let open_at = after_closure.find("open_mesh_join_bundle(").unwrap();
        assert!(after_closure[open_at..].starts_with("open_mesh_join_bundle(") && !after_closure[open_at..after_closure.find(".and_then(").unwrap()].contains("?"));
        // A re-acknowledged copy extends the stay.
        let r = after_closure.find("A resend of the bundle we already hold").unwrap();
        let reack = &after_closure[r..r + after_closure[r..].find("continue;").unwrap()];
        assert!(reack.contains("linger_until = Some(joiner_linger_until(at, Instant::now()))"));
        // A refusal from a stranger is not recorded: the first is guarded.
        let first = &after_closure[..after_closure.find("last_bundle_refusal = Some").unwrap()];
        assert!(first.trim_end().ends_with("if owner_nonce_for_peer.contains_key(&from) {"));
    }

    #[test]
    fn join_bundle_delivery_needs_a_bound_ack_resends_and_lingers() {
        let code = MeshJoinCode { root: [1; 32], secret: [2; 16] };
        let (jn1, jn2) = ([3u8; 32], [4u8; 32]);
        let (dev1, dev2) = ([5u8; 32], [6u8; 32]);
        let raw = |jn: &[u8; 32], dev: &[u8; 32], id: &str| mesh_join_ack_mac(&code, jn, dev, id);
        let mac = |jn: &[u8; 32], dev: &[u8; 32], id: &str| hex::encode(raw(jn, dev, id));
        let mut ds = vec![
            BundleDelivery { peer: "p1".into(), id: "b1".into(), ack_mac: raw(&jn1, &dev1, "b1"), acked: false },
            BundleDelivery { peer: "p2".into(), id: "b2".into(), ack_mac: raw(&jn2, &dev2, "b2"), acked: false },
        ];
        // A MAC that is not 32 bytes of hex binds nothing.
        assert!(!bind_join_ack(&mut ds, "p1", &json!({"type": "mesh-join-ack", "bundle": "b1", "mac": "zz"})));
        assert!(!bind_join_ack(&mut ds, "p1", &json!({"type": "mesh-join-ack", "bundle": "b1", "mac": &mac(&jn1, &dev1, "b1")[..62]})));
        assert!(mac_eq(&raw(&jn1, &dev1, "b1"), &raw(&jn1, &dev1, "b1")));
        assert!(!mac_eq(&raw(&jn1, &dev1, "b1"), &raw(&jn1, &dev1, "b2")));
        let ack = |id: &str, m: &str| json!({"type": "mesh-join-ack", "bundle": id, "mac": m});
        // Unbound acknowledgements bind nothing: no id, no MAC, another
        // bundle's id, the right id from another peer, a MAC made by another
        // joiner or over another id, or another message type.
        assert!(!bind_join_ack(&mut ds, "p1", &json!({"type": "mesh-join-ack", "mac": mac(&jn1, &dev1, "b1")})));
        assert!(!bind_join_ack(&mut ds, "p1", &json!({"type": "mesh-join-ack", "bundle": "b1"})));
        assert!(!bind_join_ack(&mut ds, "p1", &ack("b2", &mac(&jn2, &dev2, "b2"))));
        assert!(!bind_join_ack(&mut ds, "p2", &ack("b1", &mac(&jn1, &dev1, "b1"))));
        assert!(!bind_join_ack(&mut ds, "p1", &ack("b1", &mac(&jn2, &dev2, "b1"))));
        assert!(!bind_join_ack(&mut ds, "p1", &ack("b1", &mac(&jn1, &dev1, "b2"))));
        assert!(!bind_join_ack(
            &mut ds,
            "p1",
            &json!({"type": "mesh-join-pending", "bundle": "b1", "mac": mac(&jn1, &dev1, "b1")})
        ));
        assert!(ds.iter().all(|d| !d.acked), "nothing reported delivered without its ack");
        // Unacked bundles are sent again once the interval passed, not before.
        assert!(bundles_to_resend(&ds, BUNDLE_RESEND_EVERY / 2).is_empty());
        assert_eq!(bundles_to_resend(&ds, BUNDLE_RESEND_EVERY), vec![0, 1]);
        assert!(bind_join_ack(&mut ds, "p1", &ack("b1", &mac(&jn1, &dev1, "b1"))));
        assert_eq!(bundles_to_resend(&ds, BUNDLE_RESEND_EVERY), vec![1]);
        // A joiner that activated stays until its linger passes.
        let now = Instant::now();
        assert!(!joiner_may_leave(false, None, now));
        assert!(!joiner_may_leave(true, Some(now + JOIN_ACK_LINGER), now));
        assert!(joiner_may_leave(true, Some(now), now));
        // Each copy moves the stay a quiet spell on, up to a hard cap.
        assert_eq!(joiner_linger_until(now, now), now + JOIN_ACK_LINGER);
        let late = now + BUNDLE_DELIVERY_DEADLINE;
        assert_eq!(joiner_linger_until(now, late), now + BUNDLE_DELIVERY_DEADLINE + JOIN_ACK_LINGER);
        let later = now + Duration::from_secs(3600);
        assert_eq!(joiner_linger_until(now, later), now + BUNDLE_DELIVERY_DEADLINE + JOIN_ACK_LINGER);
        // The owner's completion signal ends the wait only for the bundle held, from its sender.
        let held = ("peer-a".to_string(), "id-1".to_string());
        let done = join_done_signal("peer-a", "chan", "id-1");
        assert!(is_join_done_for(Some(&held), "peer-a", &done["data"]));
        assert!(!is_join_done_for(Some(&held), "peer-b", &done["data"]), "not from a stranger");
        assert!(!is_join_done_for(Some(&held), "peer-a", &join_done_signal("peer-a", "chan", "id-2")["data"]), "not for another bundle");
        assert!(!is_join_done_for(None, "peer-a", &done["data"]), "nothing to end before the bundle is held");
        // Bundle ids name the exact bytes.
        assert_ne!(bundle_id(&[0; 12], b"a"), bundle_id(&[0; 12], b"b"));
        assert_ne!(bundle_id(&[0; 12], b"a"), bundle_id(&[1; 12], b"a"));
    }

    /// A phrase-genesis store with this device enrolled, as `tunlion setup`
    /// leaves it without an owner-device key.
    fn phrase_store(dir: &TempDir) -> (PersistentAccessStore, RecoveryPhrase, DeviceKey) {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_pk = phrase.signing_key().public_key();
        let (_dev_kp, dev_key) = gen_ed();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: phrase_pk, label: "paper".into(), held_on: None },
            },
        ))
        .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None, name: None })).unwrap();
        (ps, phrase, dev_key)
    }

    fn live_device_keys(ps: &PersistentAccessStore, dev: &DeviceKey) -> Vec<PublicKey> {
        collect_credentials(ps.store(), Some(dev), ps.local_state(), now_utc_secs())
            .into_iter()
            .filter(|c| c.live && c.kind == CredKind::Device)
            .map(|c| c.key)
            .collect()
    }

    /// add-device with the phrase as the signer; the recorded key's public half.
    fn add_with_phrase(dir: &TempDir, ps: &mut PersistentAccessStore, phrase: &RecoveryPhrase, dev: DeviceKey) -> [u8; 32] {
        let added =
            add_local_owner_device_key(&dir.0, ps, "laptop", dev, |_ps, obj| Ok((sign_phrase(phrase, obj), None))).unwrap();
        added.key_file.unwrap();
        added.public
    }

    /// `owner remove` offers the keys the removed key added, and lists the
    /// freezes and device removals that lift with the keys it does not keep:
    /// a kept key's, and a key another adder also added, are not listed.
    #[test]
    fn removing_a_key_offers_what_it_added_and_lists_what_lifts() {
        let dir = TempDir::new("remove-hint");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let first = add_with_phrase(&dir, &mut ps, &phrase, dev);
        let (first_kp, _) = read_owner_device_key(&dir.0).expect("key file");
        let none = BTreeSet::new();
        assert!(keys_added_by(ps.store(), &PublicKey::ed25519(first)).is_empty());
        let (_z_kp, z_pub) = gen_ed();
        let (_d2, dev2) = gen_ed();
        let z = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(z_pub), label: "z".into(), held_on: Some(dev2) },
        };
        ps.insert_signed(&Signed::sign(z, PublicKey::ed25519(first), |m| first_kp.sign(m).as_ref().to_vec())).unwrap();
        let added = keys_added_by(ps.store(), &PublicKey::ed25519(first));
        assert_eq!(added, vec![AddedKey { key: PublicKey::ed25519(z_pub), label: "z".into(), held_on: Some(dev2) }]);
        // freezes by the key, or by a key that counts only through it, lift with it
        assert_eq!(cuts_lapsing_with(ps.store(), &PublicKey::ed25519(first), &none), Lapsing::default());
        let (_d3, frozen_dev) = gen_ed();
        let z_kp = _z_kp;
        ps.insert_signed(&Signed::sign(Object::Freeze { device: frozen_dev }, PublicKey::ed25519(z_pub), |m| {
            z_kp.sign(m).as_ref().to_vec()
        }))
        .unwrap();
        assert_eq!(cuts_lapsing_with(ps.store(), &PublicKey::ed25519(first), &none).devices, vec![frozen_dev]);
        // a grandchild's device removal lapses too
        let (y_kp, y_pub) = gen_ed();
        let (_d4, removed_dev) = gen_ed();
        let y = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(y_pub), label: "y".into(), held_on: Some(dev2) },
        };
        ps.insert_signed(&Signed::sign(y, PublicKey::ed25519(z_pub), |m| z_kp.sign(m).as_ref().to_vec())).unwrap();
        ps.insert_signed(&Signed::sign(Object::Remove { device: removed_dev }, PublicKey::ed25519(y_pub), |m| {
            y_kp.sign(m).as_ref().to_vec()
        }))
        .unwrap();
        let mut want = vec![frozen_dev, removed_dev];
        want.sort();
        assert_eq!(cuts_lapsing_with(ps.store(), &PublicKey::ed25519(first), &none).devices, want);
        // a key that a second adder (the phrase) also added counts through it,
        // so its freeze is not listed
        let (w_kp, w_pub) = gen_ed();
        let (_d5, w_frozen) = gen_ed();
        let w = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(w_pub), label: "w".into(), held_on: Some(dev2) },
        };
        ps.insert_signed(&Signed::sign(w.clone(), PublicKey::ed25519(first), |m| first_kp.sign(m).as_ref().to_vec())).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, w)).unwrap();
        ps.insert_signed(&Signed::sign(Object::Freeze { device: w_frozen }, PublicKey::ed25519(w_pub), |m| {
            w_kp.sign(m).as_ref().to_vec()
        }))
        .unwrap();
        assert!(!cuts_lapsing_with(ps.store(), &PublicKey::ed25519(first), &none).devices.contains(&w_frozen));
        // keeping z keeps what z and the keys it added did
        let keep_z = BTreeSet::from([PublicKey::ed25519(z_pub)]);
        assert_eq!(cuts_lapsing_with(ps.store(), &PublicKey::ed25519(first), &keep_z), Lapsing::default());
        // every key it added is offered, each once
        let offered: Vec<PublicKey> = keys_added_by(ps.store(), &PublicKey::ed25519(first)).into_iter().map(|k| k.key).collect();
        let mut want: Vec<PublicKey> = vec![PublicKey::ed25519(z_pub), PublicKey::ed25519(w_pub)];
        want.sort();
        assert_eq!(offered, want);
        // owner list: a key dropped with its removed adder says so
        let rm = Object::CredRm { key: PublicKey::ed25519(first), keep: vec![PublicKey::ed25519(w_pub)] };
        ps.insert_signed(&sign_phrase(&phrase, rm)).unwrap();
        let creds = collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        let state = |k: [u8; 32]| creds.iter().find(|c| c.key == PublicKey::ed25519(k)).map(|c| c.state);
        assert_eq!(state(z_pub), Some(STATE_REMOVED_WITH_ADDER));
        assert_eq!(state(first), Some("removed"));
    }

    fn file_key(dir: &TempDir) -> [u8; 32] {
        read_owner_device_key(&dir.0).expect("key file").1
    }

    #[test]
    fn add_device_never_offers_the_key_being_added() {
        let dir = TempDir::new("adddev-offer");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let added = add_local_owner_device_key(&dir.0, &mut ps, "laptop", dev, |ps, obj| {
            // What the prompt would offer while the credential is being signed.
            assert!(!owner_device_key_path(&dir.0).exists(), "key file written before the credential exists");
            assert!(offered_owner_device_key(&dir.0, ps, Some(&dev)).is_none());
            Ok((sign_phrase(&phrase, obj), None))
        })
        .unwrap();
        added.key_file.unwrap();
        assert_eq!(added.signed.0.signer, phrase.signing_key().public_key());
        assert_eq!(live_device_keys(&ps, &dev), vec![PublicKey::ed25519(added.public)]);
        let offered = offered_owner_device_key(&dir.0, &ps, Some(&dev)).expect("live key offered");
        assert_eq!(offered.public_key().as_ref(), &added.public[..]);
        // Held on another device, the same file is not offered here.
        let (_kp, other) = gen_ed();
        assert!(offered_owner_device_key(&dir.0, &ps, Some(&other)).is_none());
    }

    #[test]
    fn failed_add_device_writes_no_key_file_and_an_orphan_is_never_offered() {
        let dir = TempDir::new("adddev-fail");
        let (mut ps, _phrase, dev) = phrase_store(&dir);
        let (stranger, _) = gen_ed();
        let res = add_local_owner_device_key(&dir.0, &mut ps, "laptop", dev, |_ps, obj| {
            let pk = PublicKey::ed25519(stranger.public_key().as_ref().try_into().unwrap());
            Ok((Signed::sign(obj, pk, |m| stranger.sign(m).as_ref().to_vec()), None))
        });
        assert!(res.is_err(), "the store must refuse an unknown signer");
        assert!(!owner_device_key_path(&dir.0).exists(), "a failed add left a key file behind");
        assert!(live_device_keys(&ps, &dev).is_empty());

        // An orphan file (from an older run) is never offered.
        let (pkcs8, _orphan_pub) = new_owner_device_key().unwrap();
        write_owner_device_key_file(&dir.0, &pkcs8).unwrap();
        assert!(offered_owner_device_key(&dir.0, &ps, Some(&dev)).is_none());
    }

    /// add-device signed by another device's owner-device key (rank 1): the
    /// new key declares itself too, so it counts.
    #[test]
    fn add_device_by_an_owner_device_key_records_the_keys_own_declaration() {
        let dir = TempDir::new("adddev-rank1");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        add_with_phrase(&dir, &mut ps, &phrase, dev);
        let (first_kp, first_pub) = read_owner_device_key(&dir.0).expect("key file");
        let dir2 = TempDir::new("adddev-rank1-other");
        let (_kp, dev2) = gen_ed();
        let added = add_local_owner_device_key(&dir2.0, &mut ps, "desk", dev2, |_ps, obj| {
            Ok((Signed::sign(obj, PublicKey::ed25519(first_pub), |m| first_kp.sign(m).as_ref().to_vec()), None))
        })
        .unwrap();
        added.key_file.unwrap();
        assert_eq!(added.signed.0.signer, PublicKey::ed25519(first_pub));
        let creds = collect_credentials(ps.store(), Some(&dev2), ps.local_state(), now_utc_secs());
        let new = creds.iter().find(|c| c.key == PublicKey::ed25519(added.public)).expect("recorded");
        assert!(new.live, "the new key counts once it has declared itself");
        assert_eq!(new.held_on, Some(device_id(&dev2)));
    }

    /// A key another owner-device key added before keys declared themselves
    /// at enrolment waits for its own declaration; the device holding it
    /// records one, agreeing with its adder, and the key counts again. A key
    /// held elsewhere is not declared from here.
    #[test]
    fn a_key_waiting_for_its_own_declaration_gets_it_from_its_device() {
        let dir = TempDir::new("own-decl-upgrade");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        add_with_phrase(&dir, &mut ps, &phrase, dev);
        let (first_kp, first_pub) = read_owner_device_key(&dir.0).expect("key file");
        let (_kp, dev2) = gen_ed();
        let (new_kp, new_pub) = gen_ed();
        let cred = Credential {
            kind: CredKind::Device,
            key: PublicKey::ed25519(new_pub),
            label: "desk".into(),
            held_on: Some(dev2),
        };
        // as recorded before: the adder's declaration only
        ps.insert_signed(&Signed::sign(Object::CredAdd { cred: cred.clone() }, PublicKey::ed25519(first_pub), |m| {
            first_kp.sign(m).as_ref().to_vec()
        }))
        .unwrap();
        let state = |ps: &PersistentAccessStore| {
            let creds = collect_credentials(ps.store(), Some(&dev2), ps.local_state(), now_utc_secs());
            let c = creds.into_iter().find(|c| c.key == PublicKey::ed25519(new_pub)).expect("listed");
            (c.live, c.state)
        };
        assert_eq!(state(&ps), (false, "waiting for its own declaration"));
        assert!(own_declaration_due(ps.store(), ps.local_state(), &dev, &new_pub, now_utc_secs()).is_none());
        let obj = own_declaration_due(ps.store(), ps.local_state(), &dev2, &new_pub, now_utc_secs()).expect("due");
        assert_eq!(obj, Object::CredAdd { cred });
        ps.insert_signed(&self_declaration(obj, &new_kp)).unwrap();
        assert_eq!(state(&ps), (true, "live"));
        assert!(own_declaration_due(ps.store(), ps.local_state(), &dev2, &new_pub, now_utc_secs()).is_none());
    }

    /// add-device `--public-key` end to end, through the command's branch
    /// with a real store and a live owner-device key file here: an
    /// owner-device signer, a passkey assertion and a challenge are refused
    /// before anything is signed, with the phrase message; a signature by
    /// another key is refused before it is recorded; the phrase is accepted,
    /// and the key it adds counts without declaring itself.
    #[test]
    fn add_device_of_a_remote_key_needs_the_phrase_end_to_end() {
        let dir = TempDir::new("adddev-remote");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        add_with_phrase(&dir, &mut ps, &phrase, dev);
        let (_remote_kp, remote_pub) = gen_ed();
        let (_kp2, dev2) = gen_ed();
        let pk_hex = hex::encode(remote_pub);
        let remote = PublicKey::ed25519(remote_pub);
        let verifier = OwnerVerifier::tunlion();
        let before = ps.store().len();
        let refusals = [
            OwnerAuthArgs { owner_device: true, ..OwnerAuthArgs::default() },
            OwnerAuthArgs { assertion_file: Some(dir.0.join("assertion.json")), ..OwnerAuthArgs::default() },
            OwnerAuthArgs { challenge: true, ..OwnerAuthArgs::default() },
        ];
        for auth in refusals {
            let mut signed_anything = false;
            let e = add_remote_owner_device_key(&mut ps, "desk", dev2, &pk_hex, &auth, |ps, obj| {
                signed_anything = true;
                sign_with_owner_auth_for(&dir.0, ps, Some(&dev), obj, &auth, false, false, &verifier, false)
            })
            .unwrap_err();
            assert!(e.to_string().contains("counts only if the recovery phrase approves its addition"), "{e}");
            assert!(!signed_anything, "signed before refusing");
            assert_eq!(ps.store().len(), before, "recorded a refused addition");
        }
        // signed by another key (as a passkey would): refused, not recorded
        let (other_kp, other_pub) = gen_ed();
        let e = add_remote_owner_device_key(&mut ps, "desk", dev2, &pk_hex, &OwnerAuthArgs::default(), |_ps, obj| {
            Ok((Signed::sign(obj, PublicKey::ed25519(other_pub), |m| other_kp.sign(m).as_ref().to_vec()), None))
        })
        .unwrap_err();
        assert!(e.to_string().contains("not signed with the recovery phrase"), "{e}");
        assert_eq!(ps.store().len(), before);
        // the phrase: recorded, and the key counts on the device it names
        let auth = OwnerAuthArgs { phrase_file: Some("-".into()), ..OwnerAuthArgs::default() };
        let (signed, public) =
            add_remote_owner_device_key(&mut ps, "desk", dev2, &pk_hex, &auth, |_ps, obj| Ok((sign_phrase(&phrase, obj), None)))
                .unwrap();
        assert_eq!(public, remote_pub);
        assert_eq!(signed.0.signer, phrase.signing_key().public_key());
        let creds = collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        let c = creds.iter().find(|c| c.key == remote).expect("recorded");
        assert!(c.live, "{}", c.state);
        assert_eq!(c.held_on, Some(device_id(&dev2)));
    }

    #[test]
    fn second_add_device_keeps_the_live_key_file() {
        let dir = TempDir::new("adddev-twice");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let first = add_with_phrase(&dir, &mut ps, &phrase, dev);
        let before = std::fs::read(owner_device_key_path(&dir.0)).unwrap();
        let mut signed_again = false;
        let res = add_local_owner_device_key(&dir.0, &mut ps, "laptop", dev, |_ps, obj| {
            signed_again = true;
            Ok((sign_phrase(&phrase, obj), None))
        });
        assert!(res.is_err(), "a second add must refuse while the first key is live");
        assert!(!signed_again, "asked for a signature before refusing");
        assert_eq!(std::fs::read(owner_device_key_path(&dir.0)).unwrap(), before, "live key file overwritten");
        assert_eq!(live_device_keys(&ps, &dev), vec![PublicKey::ed25519(first)]);
    }

    #[test]
    fn a_frozen_holders_key_is_neither_offered_nor_overwritten() {
        let dir = TempDir::new("adddev-frozen");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let first = add_with_phrase(&dir, &mut ps, &phrase, dev);
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: dev })).unwrap();
        assert!(offered_owner_device_key(&dir.0, &ps, Some(&dev)).is_none(), "a frozen holder's key was offered");
        // The credential may count again after an unfreeze: its file stays.
        let before = std::fs::read(owner_device_key_path(&dir.0)).unwrap();
        let res = add_local_owner_device_key(&dir.0, &mut ps, "laptop", dev, |_ps, obj| {
            Ok((sign_phrase(&phrase, obj), None))
        });
        let msg = format!("{:#}", res.err().expect("add-device overwrote a frozen key's file"));
        assert!(msg.contains("move") && msg.contains("aside") && !msg.contains("owner remove"), "{msg}");
        assert_eq!(std::fs::read(owner_device_key_path(&dir.0)).unwrap(), before);
        assert_eq!(file_key(&dir), first);
    }

    #[test]
    fn a_removed_key_is_not_offered_and_its_file_may_be_replaced() {
        let dir = TempDir::new("adddev-removed");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let first = add_with_phrase(&dir, &mut ps, &phrase, dev);
        ps.insert_signed(&sign_phrase(&phrase, Object::CredRm { key: PublicKey::ed25519(first), keep: vec![] })).unwrap();
        assert!(offered_owner_device_key(&dir.0, &ps, Some(&dev)).is_none(), "a removed key was offered");
        let second = add_with_phrase(&dir, &mut ps, &phrase, dev);
        assert_eq!(file_key(&dir), second);
        assert_eq!(live_device_keys(&ps, &dev), vec![PublicKey::ed25519(second)]);
    }

    /// KEYDECL: a key enrolled by another key (not the phrase) counts only
    /// once it declared itself; add-device has the new key sign its own
    /// declaration, so it counts.
    #[test]
    fn a_key_added_by_another_key_counts_only_once_it_declared_itself() {
        let dir = TempDir::new("adddev-selfdecl");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (adder_kp, adder_pub) = gen_ed();
        let adder = PublicKey::ed25519(adder_pub);
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: adder.clone(), label: "adder".into(), held_on: Some(dev) },
            },
        ))
        .unwrap();
        let by_adder = |obj: Object| Signed::sign(obj, adder.clone(), |m| adder_kp.sign(m).as_ref().to_vec());
        // Control: declared only by the adder, the key does not count.
        let (_lone_kp, lone_pub) = gen_ed();
        let lone = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(lone_pub), label: "lone".into(), held_on: Some(dev) },
        };
        ps.insert_signed(&by_adder(lone)).unwrap();
        assert!(!live_device_keys(&ps, &dev).contains(&PublicKey::ed25519(lone_pub)), "a key that never declared itself counts");
        // add-device signs the new key's own declaration too.
        let added = add_local_owner_device_key(&dir.0, &mut ps, "laptop", dev, |_ps, obj| Ok((by_adder(obj), None))).unwrap();
        added.key_file.unwrap();
        assert!(live_device_keys(&ps, &dev).contains(&PublicKey::ed25519(added.public)), "the self-declared key does not count");
        let own = ps
            .store()
            .iter()
            .filter(|(_, s)| matches!(&s.object, Object::CredAdd { cred } if cred.key == PublicKey::ed25519(added.public)))
            .filter(|(_, s)| s.signer == PublicKey::ed25519(added.public))
            .count();
        assert_eq!(own, 1, "add-device recorded the key's own declaration");
    }

    /// A key added from elsewhere (add-passkey HEX, add-device
    /// --public-key) cannot sign its own declaration, so only the phrase may
    /// approve it: every other signer is refused before anything is signed,
    /// and a signature by anything but the phrase is not recorded.
    #[test]
    fn a_key_that_cannot_declare_itself_needs_the_phrase() {
        let hex = "ab".repeat(32);
        let mut a = OwnerAuthArgs::default();
        assert!(foreign_add_needs_phrase(&a, &hex).is_ok(), "the phrase prompt");
        a.phrase_file = Some("-".into());
        assert!(foreign_add_needs_phrase(&a, &hex).is_ok(), "the piped phrase");
        for (owner_device, assertion, challenge) in [(true, false, false), (false, true, false), (false, false, true)] {
            let a = OwnerAuthArgs {
                owner_device,
                assertion_file: assertion.then(|| PathBuf::from("a.json")),
                challenge,
                ..OwnerAuthArgs::default()
            };
            let e = foreign_add_needs_phrase(&a, &hex).unwrap_err();
            assert!(e.to_string().contains("counts only if the recovery phrase approves its addition"), "{e}");
        }
        let dir = TempDir::new("foreign-add");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (other_kp, other_pub) = gen_ed();
        let obj = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519([5; 32]), label: "x".into(), held_on: Some(dev) },
        };
        assert!(require_phrase_signed(ps.store(), &sign_phrase(&phrase, obj.clone())).is_ok());
        let by_other = Signed::sign(obj, PublicKey::ed25519(other_pub), |m| other_kp.sign(m).as_ref().to_vec());
        assert!(require_phrase_signed(ps.store(), &by_other).is_err());
        let _ = &mut ps;
    }

    /// Upgrade, end to end: a key an owner-device key added before keys
    /// declared themselves counts once the device holding it records its own
    /// declaration from its key file (at store open and at `up`), and that
    /// survives reopening the store; nothing is written for a key the phrase
    /// declared.
    /// `up`'s wrapper: an initialized store and a waiting key file here make
    /// it write the key's own declaration once; with no key file, or before
    /// setup finished, it writes nothing.
    #[test]
    fn up_wrapper_declares_once_and_only_when_set_up() {
        let dir = TempDir::new("up-wrapper");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        assert!(!declare_own_key_as(&dir.0, &dev), "no key file: nothing to declare");
        let (adder_kp, adder_pub) = gen_ed();
        let adder = PublicKey::ed25519(adder_pub);
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: adder.clone(), label: "adder".into(), held_on: Some(dev) },
            },
        ))
        .unwrap();
        let (pkcs8, pub_bytes) = new_owner_device_key().unwrap();
        write_owner_device_key_file(&dir.0, &pkcs8).unwrap();
        let old = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(pub_bytes), label: "old".into(), held_on: Some(dev) },
        };
        ps.insert_signed(&Signed::sign(old, adder, |m| adder_kp.sign(m).as_ref().to_vec())).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        assert!(!declare_own_key_as(&dir.0, &dev), "before setup finished nothing is written");
        ps.mark_setup_complete_and_activate(&dev).unwrap();
        drop(ps);
        assert!(declare_own_key_as(&dir.0, &dev));
        assert!(!declare_own_key_as(&dir.0, &dev), "declared twice");
        let ps = PersistentAccessStore::open(&dir.0).unwrap();
        assert!(live_device_keys(&ps, &dev).contains(&PublicKey::ed25519(pub_bytes)));
    }

    /// After `owner remove`, one line: the keys it kept and how to cut them,
    /// or that the keys it added stop counting; nothing for a key that added
    /// none. The person's answers decide what is kept, in the order shown.
    #[test]
    fn removing_a_key_says_what_it_kept() {
        let name = |_: &DeviceKey| "laptop".to_string();
        let (_d, dev2) = gen_ed();
        let z = AddedKey { key: PublicKey::ed25519(gen_ed().1), label: "z".into(), held_on: Some(dev2) };
        let p = AddedKey { key: PublicKey::ed25519(gen_ed().1), label: "yubikey".into(), held_on: None };
        assert_eq!(removed_key_hint(&[], &[], &[], name), None);
        let added = vec![z.clone(), p.clone()];
        let names = added_key_names(&added, name);
        assert_eq!(names, ["z", "yubikey"]);
        assert_eq!(
            removed_key_hint(&added, &names, &[], name).as_deref(),
            Some("Nothing it added was kept: the keys it added stop counting, and so do the keys they added, unless another key that still counts added them.")
        );
        assert_eq!(
            removed_key_hint(&added, &names, &added, name).as_deref(),
            Some("z and yubikey still count. To stop them, freeze laptop, or remove yubikey with your recovery phrase.")
        );
        assert_eq!(
            removed_key_hint(&added, &names, std::slice::from_ref(&z), name).as_deref(),
            Some("z still counts. To stop it, freeze laptop. The other keys it added stop counting.")
        );
        let mut asked = Vec::new();
        let (kept, dropped) = choose_keep(&added, |k| {
            asked.push(k.label.clone());
            Ok(k.label == "z")
        })
        .unwrap();
        assert_eq!(asked, ["z", "yubikey"]);
        assert_eq!((kept, dropped), (vec![z.clone()], vec![p.clone()]));
        let (kept, dropped) = choose_keep(&added, |_| Ok(true)).unwrap();
        assert_eq!((kept, dropped.len()), (added.clone(), 0));
        // owner decision: at a terminal the answer decides, keep by default;
        // with --yes, --json or no terminal nothing is kept, and nothing asked
        assert!(keep_answer(true, || Ok(true)).unwrap());
        assert!(!keep_answer(true, || Ok(false)).unwrap());
        let (kept, dropped) = choose_keep(&added, |_| keep_answer(false, || panic!("asked without a terminal"))).unwrap();
        assert_eq!((kept.len(), dropped), (0, added.clone()));
        assert_eq!(added_key_line(&z, "z", name), "z on laptop");
        assert_eq!(added_key_line(&p, "yubikey", name), "yubikey");
        assert!(stale_view(0, 86_401) && !stale_view(10, 86_410));
        // two keys of one label are told apart by device, then by the
        // shortest key prefix; no line or prompt carries a key otherwise
        let z2 = AddedKey { key: PublicKey::ed25519([0xab; 32]), label: "z".into(), held_on: Some(dev2) };
        let z3 = AddedKey { key: PublicKey::ed25519([0xac; 32]), label: "z".into(), held_on: Some(dev2) };
        let dev = |d: &DeviceKey| if *d == dev2 { "laptop".to_string() } else { "server".to_string() };
        let (_d3, dev3) = gen_ed();
        let z4 = AddedKey { held_on: Some(dev3), ..z2.clone() };
        assert_eq!(added_key_names(&[z4, z3.clone()], dev), ["z on server", "z on laptop"]);
        assert_eq!(added_key_names(&[z2, z3], dev), ["z on laptop (abab)", "z on laptop (acac)"]);
    }

    /// Removing a passkey with the phrase lapses what it removed: those keys
    /// count again, and `owner remove` lists them before signing.
    #[test]
    fn removing_a_passkey_lists_the_keys_it_removed() {
        let dir = TempDir::new("remove-lapses-removals");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let first = add_with_phrase(&dir, &mut ps, &phrase, dev);
        let (p_kp, p_pub) = gen_ed();
        let p = Object::CredAdd {
            cred: Credential { kind: CredKind::Passkey, key: PublicKey::ed25519(p_pub), label: "yubikey".into(), held_on: None },
        };
        ps.insert_signed(&sign_phrase(&phrase, p)).unwrap();
        let none = BTreeSet::new();
        assert!(cuts_lapsing_with(ps.store(), &PublicKey::ed25519(p_pub), &none).keys.is_empty());
        let rm = Object::CredRm { key: PublicKey::ed25519(first), keep: vec![] };
        ps.insert_signed(&Signed::sign(rm, PublicKey::ed25519(p_pub), |m| p_kp.sign(m).as_ref().to_vec())).unwrap();
        let lapsing = cuts_lapsing_with(ps.store(), &PublicKey::ed25519(p_pub), &none);
        assert_eq!(lapsing.keys, vec![PublicKey::ed25519(first)]);
        assert_eq!(cred_label(ps.store(), &PublicKey::ed25519(first)).as_deref(), Some("laptop"));
        // an owner-device key's removals never counted: nothing to list
        assert!(cuts_lapsing_with(ps.store(), &PublicKey::ed25519(first), &none).keys.is_empty());
    }

    #[test]
    fn up_declares_the_key_this_device_holds() {
        let dir = TempDir::new("declare-own");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (adder_kp, adder_pub) = gen_ed();
        let adder = PublicKey::ed25519(adder_pub);
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Device, key: adder.clone(), label: "adder".into(), held_on: Some(dev) },
            },
        ))
        .unwrap();
        // The old local add-device: only the adder's declaration, and the key file.
        let (pkcs8, pub_bytes) = new_owner_device_key().unwrap();
        write_owner_device_key_file(&dir.0, &pkcs8).unwrap();
        let old = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(pub_bytes), label: "old".into(), held_on: Some(dev) },
        };
        ps.insert_signed(&Signed::sign(old, adder, |m| adder_kp.sign(m).as_ref().to_vec())).unwrap();
        assert!(!live_device_keys(&ps, &dev).contains(&PublicKey::ed25519(pub_bytes)));
        let state = |ps: &PersistentAccessStore| {
            collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs())
                .into_iter()
                .find(|c| c.key == PublicKey::ed25519(pub_bytes))
                .map(|c| c.state)
        };
        assert_eq!(state(&ps), Some(STATE_NEEDS_OWN), "owner list does not say it waits for its own declaration");
        let (_other_kp, other_dev) = gen_ed();
        assert!(!record_own_declaration(&dir.0, &mut ps, &other_dev), "declared from a device it is not held on");
        assert!(record_own_declaration(&dir.0, &mut ps, &dev));
        assert_eq!(state(&ps), Some("live"));
        assert!(!record_own_declaration(&dir.0, &mut ps, &dev), "declared twice");
        drop(ps);
        let ps = PersistentAccessStore::open(&dir.0).unwrap();
        assert!(live_device_keys(&ps, &dev).contains(&PublicKey::ed25519(pub_bytes)), "the upgraded key does not count");
        // A key the phrase declared needs nothing.
        let dir2 = TempDir::new("declare-own-phrase");
        let (mut ps2, phrase2, dev2) = phrase_store(&dir2);
        let _ = add_with_phrase(&dir2, &mut ps2, &phrase2, dev2);
        let before = ps2.store().len();
        assert!(!record_own_declaration(&dir2.0, &mut ps2, &dev2));
        assert_eq!(ps2.store().len(), before);
    }

    #[test]
    fn owner_device_flag_signs_only_with_a_live_key_held_here() {
        let dir = TempDir::new("adddev-flag");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let auth = OwnerAuthArgs { owner_device: true, ..OwnerAuthArgs::default() };
        let obj = || Object::Enrol { device: [9; 32], until: None, name: None };
        let sign = |ps: &PersistentAccessStore, self_dev: Option<&DeviceKey>| {
            sign_with_owner_auth_for(&dir.0, ps, self_dev, obj(), &auth, true, true, &OwnerVerifier::tunlion(), false)
        };
        // An unrecorded key file is not used.
        let (pkcs8, _) = new_owner_device_key().unwrap();
        write_owner_device_key_file(&dir.0, &pkcs8).unwrap();
        assert!(sign(&ps, Some(&dev)).is_err(), "--primary-device signed with an unrecorded key file");
        std::fs::remove_file(owner_device_key_path(&dir.0)).unwrap();
        // A live key held here signs; held on another device, or with no identity, it does not.
        let public = add_with_phrase(&dir, &mut ps, &phrase, dev);
        let (signed, _) = sign(&ps, Some(&dev)).unwrap();
        assert_eq!(signed.signer, PublicKey::ed25519(public));
        let (_kp, other) = gen_ed();
        assert!(sign(&ps, Some(&other)).is_err());
        assert!(sign(&ps, None).is_err());
    }

    #[test]
    fn the_prompt_offers_only_a_live_key_held_here() {
        let dir = TempDir::new("adddev-prompt");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (pkcs8, _) = new_owner_device_key().unwrap();
        write_owner_device_key_file(&dir.0, &pkcs8).unwrap();
        assert!(interactive_offer(&dir.0, &ps, Some(&dev), true).is_none(), "the prompt offered an unrecorded key file");
        std::fs::remove_file(owner_device_key_path(&dir.0)).unwrap();
        let public = add_with_phrase(&dir, &mut ps, &phrase, dev);
        let kp = interactive_offer(&dir.0, &ps, Some(&dev), true).expect("live key offered");
        assert_eq!(kp.public_key().as_ref(), &public[..]);
        assert!(interactive_offer(&dir.0, &ps, Some(&dev), false).is_none(), "offered where rank 1 may not sign");
    }

    // ---- The macOS Touch ID owner key (Secure Enclave) ----

    /// The software stand-in for the helper: the same message, signed with a
    /// P-256 key held in memory.
    fn touchid_signer(kp: &EcdsaKeyPair) -> impl FnMut(&[u8]) -> Result<Vec<u8>> + '_ {
        let rng = SystemRandom::new();
        move |message: &[u8]| Ok(kp.sign(&rng, message).unwrap().as_ref().to_vec())
    }

    fn touchid_credential(public: &[u8; 33], label: &str, held_on: DeviceKey) -> Object {
        Object::CredAdd {
            cred: Credential {
                kind: CredKind::Passkey,
                key: PublicKey { alg: Alg::P256, key: public.to_vec() },
                label: label.into(),
                held_on: Some(held_on),
            },
        }
    }

    /// The assertion is built and verified with the verifier every device
    /// runs; a signature from another key is refused; a cancel signs nothing.
    #[test]
    fn a_touchid_assertion_verifies_like_a_passkey_and_never_on_trust() {
        use tunlion_objects::Verifier as _;
        let (kp, public) = gen_p256();
        let obj = Object::Enrol { device: [7u8; 32], until: None, name: None };
        let verifier = OwnerVerifier::tunlion();
        let mut sign = touchid_signer(&kp);
        let signed = crate::touchid::signed_object_with(&public, obj.clone(), &verifier, &mut sign).unwrap();
        assert_eq!(signed.signer, PublicKey { alg: Alg::P256, key: public.to_vec() });
        assert_eq!(signed.object, obj);
        assert!(verifier.verify(&signed.signer, &signed.signing_bytes(), &signed.sig), "the object's own signature does not verify");

        // The public key names another key: the signature cannot verify for it.
        let (_other_kp, other) = gen_p256();
        let mut sign = touchid_signer(&kp);
        let e = crate::touchid::signed_object_with(&other, obj.clone(), &verifier, &mut sign).unwrap_err();
        assert!(format!("{e:#}").contains("refused"), "{e}");

        // Cancel: the helper returns nothing, so no object is signed.
        let mut cancel = |_: &[u8]| -> Result<Vec<u8>> { Err(crate::policy::cancelled()) };
        let e = crate::touchid::signed_object_with(&public, obj, &verifier, &mut cancel).unwrap_err();
        assert!(format!("{e:#}").contains("cancelled"), "{e}");
    }

    /// Sets the process-global non-interactive flag for one test and restores
    /// the previous value when it drops, so one test cannot leak the mode into
    /// another that runs after it.
    struct NoInteractiveGuard(bool);

    impl NoInteractiveGuard {
        fn on() -> Self {
            Self(crate::NO_INTERACTIVE.swap(true, std::sync::atomic::Ordering::Relaxed))
        }
    }

    impl Drop for NoInteractiveGuard {
        fn drop(&mut self) {
            crate::NO_INTERACTIVE.store(self.0, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The bare add offers only what this device can add, its own chip
    /// first, and needs no picker for a single choice.
    #[test]
    fn the_add_picker_offers_only_what_this_device_can_add() {
        let names = |c, k| add_passkey_rows(c, k).into_iter().map(|(_, l)| l).collect::<Vec<_>>();
        let key = if cfg!(windows) { "A security key or phone" } else { "A security key (USB)" };
        assert_eq!(names(true, true), ["This Mac's security chip (Touch ID)", key]);
        assert_eq!(names(false, true), [key]);
        assert!(names(false, false).is_empty());
        assert_eq!(add_passkey_choice(false, true, true).unwrap(), AddChoice::SecurityKey);
        assert_eq!(add_passkey_choice(true, false, true).unwrap(), AddChoice::Chip);
        assert_eq!(add_passkey_choice(true, true, false).unwrap(), AddChoice::Chip, "no terminal: the Mac's chip, as before");
        assert!(add_passkey_choice(false, false, true).is_err());
    }

    /// After a hardware prompt that did not sign, the file key's question
    /// defaults to No; with no hardware prompt before it, today's default
    /// stands.
    #[test]
    fn the_file_key_defaults_to_no_after_a_hardware_prompt() {
        let (q, yes) = owner_device_question(true);
        assert!(!yes);
        assert!(q.contains("[y/N]"), "{q}");
        let (q, yes) = owner_device_question(false);
        assert!(yes);
        assert!(q.contains("[Y/n]"), "{q}");
    }

    /// The prompt asks for Touch ID first, then an owner-device key, then the
    /// phrase; a non-interactive run is unchanged (no prompt, the same error).
    #[test]
    fn the_prompt_asks_touchid_then_owner_device_then_the_phrase() {
        use PromptedSigner::{OwnerDevice, Phrase, TouchId};
        assert_eq!(prompted_signers(true, false, true), vec![TouchId, OwnerDevice, Phrase]);
        assert_eq!(prompted_signers(true, false, false), vec![TouchId, Phrase]);
        assert_eq!(prompted_signers(false, false, true), vec![OwnerDevice, Phrase]);
        assert_eq!(prompted_signers(false, false, false), vec![Phrase]);
        // A roaming key comes after this device's hardware key and before
        // the file key, and is offered on a device with neither.
        assert_eq!(prompted_signers(true, true, true), vec![TouchId, PromptedSigner::Roaming, OwnerDevice, Phrase]);
        assert_eq!(prompted_signers(false, true, false), vec![PromptedSigner::Roaming, Phrase]);

        let dir = TempDir::new("touchid-noninteractive");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (_, public) = gen_p256();
        ps.insert_signed(&sign_phrase(&phrase, touchid_credential(&public, "Touch ID", dev))).unwrap();
        std::fs::write(crate::touchid::paths(&dir.0).public, hex::encode(public)).unwrap();
        let before = ps.store().len();
        let _no_interactive = NoInteractiveGuard::on();
        let e = sign_with_owner_auth_for(
            &dir.0,
            &ps,
            Some(&dev),
            Object::Enrol { device: [8u8; 32], until: None, name: None },
            &OwnerAuthArgs::default(),
            true,
            true,
            &OwnerVerifier::tunlion(),
            false,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("owner proof required in non-interactive mode"), "{e}");
        assert_eq!(ps.store().len(), before, "a non-interactive run signed something");

        // With the phrase piped in, the same run signs and records nothing new
        // by itself, as before.
        let auth = OwnerAuthArgs { phrase_file: Some("-".into()), ..OwnerAuthArgs::default() };
        assert!(local_add_needs_phrase(&auth).is_ok());
    }

    fn cred_summary(
        key: PublicKey,
        rank: u8,
        live: bool,
        removed: bool,
        state: &'static str,
    ) -> CredentialSummary {
        CredentialSummary {
            kind: if rank >= 2 { CredKind::Passkey } else { CredKind::Device },
            rank,
            label: format!("k{rank}"),
            key_hex: hex::encode(&key.key),
            alg: match key.alg {
                Alg::P256 => "p256",
                Alg::Ed25519 => "ed25519",
            },
            held_on: None,
            live,
            removed,
            state,
            key,
        }
    }

    /// The Touch ID arm of the prompt: it signs with the held key when the
    /// person confirms, asks nothing and signs nothing when the operation is
    /// phrase-only, and a signer that fails closed signs nothing and lets the
    /// next credential be offered. The software signer stands in for the
    /// helper, so this runs without a terminal, an enclave or hardware.
    #[test]
    fn the_touchid_prompt_arm_signs_only_when_offered_and_confirmed() {
        use tunlion_objects::Verifier as _;
        let dir = TempDir::new("touchid-arm");
        let (kp, public) = gen_p256();
        let verifier = OwnerVerifier::tunlion();
        let obj = Object::Enrol { device: [9u8; 32], until: None, name: None };

        let mut asked = false;
        let mut sign = touchid_signer(&kp);
        let signed = prompt_touchid(
            &dir.0,
            &obj,
            &verifier,
            true,
            || {
                asked = true;
                Ok(true)
            },
            |_, o, v| crate::touchid::signed_object_with(&public, o, v, &mut sign),
        )
        .unwrap()
        .expect("a confirmed Touch ID prompt signs");
        assert!(asked, "the prompt was not asked");
        assert_eq!(signed.signer, PublicKey { alg: Alg::P256, key: public.to_vec() });
        assert!(verifier.verify(&signed.signer, &signed.signing_bytes(), &signed.sig));

        // The person declines: nothing is signed.
        let mut called = false;
        let declined = prompt_touchid(
            &dir.0,
            &obj,
            &verifier,
            true,
            || Ok(false),
            |_, _, _| {
                called = true;
                panic!("a declined prompt signed")
            },
        )
        .unwrap();
        assert!(declined.is_none() && !called);

        // Phrase-only: not offered, so not even asked.
        let mut prompted = false;
        let phrase_only = prompt_touchid(
            &dir.0,
            &obj,
            &verifier,
            false,
            || {
                prompted = true;
                Ok(true)
            },
            |_, _, _| panic!("a phrase-only operation signed with Touch ID"),
        )
        .unwrap();
        assert!(phrase_only.is_none() && !prompted);

        // The signer fails closed (here a cancel): nothing is signed and the
        // caller falls through to the phrase.
        let failed = prompt_touchid(
            &dir.0,
            &obj,
            &verifier,
            true,
            || Ok(true),
            |_, _, _| Err(anyhow::anyhow!("cancelled, nothing signed")),
        )
        .unwrap();
        assert!(failed.is_none());
    }

    /// A pending batch that holds a removal of a passkey or primary-device key
    /// does not offer Touch ID: only the phrase may sign it. A batch that
    /// removes an owner-device key (rank 1) still may.
    #[test]
    fn a_phrase_only_batch_does_not_offer_touchid() {
        let p256 = PublicKey { alg: Alg::P256, key: vec![2u8; 33] };
        let ed = PublicKey::ed25519([3u8; 32]);
        let creds = vec![
            cred_summary(p256.clone(), 2, true, false, "live"),
            cred_summary(ed.clone(), 1, true, false, "live"),
        ];
        let queued_by = [7u8; 32];
        let remove_passkey =
            BatchItem { queued_by, object: Object::CredRm { key: p256, keep: vec![] } };
        let remove_device =
            BatchItem { queued_by, object: Object::CredRm { key: ed, keep: vec![] } };
        assert!(
            !batch_allows_touchid(&[remove_passkey.clone()], &creds),
            "a rank-2 removal offered Touch ID"
        );
        assert!(
            !pending_confirm_allows_touchid(&[remove_passkey], &creds, true, false),
            "the pending gate offered Touch ID for a rank-2 removal"
        );
        assert!(batch_allows_touchid(&[remove_device.clone()], &creds));
        assert!(pending_confirm_allows_touchid(&[remove_device], &creds, true, false));
        // A removal whose target this store does not know is refused: the
        // rank cannot be established, so the safe answer is no.
        let unknown = BatchItem {
            queued_by,
            object: Object::CredRm { key: PublicKey::ed25519([4u8; 32]), keep: vec![] },
        };
        assert!(!batch_allows_touchid(&[unknown], &creds));
        // An unfreeze may lift a passkey's freeze: only the phrase, never a
        // rank-2 credential, and the objects helper agrees outside a batch.
        let unfreeze = Object::Unfreeze { freeze: [6u8; 32] };
        let item = BatchItem { queued_by, object: unfreeze.clone() };
        assert!(!batch_allows_touchid(&[item.clone()], &creds));
        assert!(!pending_confirm_allows_touchid(&[item], &creds, true, false));
        assert!(!objects_allow_touchid(&[unfreeze]));
        assert!(objects_allow_touchid(&[Object::Freeze { device: [2u8; 32] }]));
        // No person at the prompt, or --yes: nothing is offered either.
        let other = BatchItem { queued_by, object: Object::Enrol { device: [8u8; 32], until: None, name: None } };
        assert!(!pending_confirm_allows_touchid(&[other.clone()], &creds, false, false));
        assert!(!pending_confirm_allows_touchid(&[other], &creds, true, true));
    }

    /// A Touch ID credential dropped with the key that added it is gone for
    /// good: it must not block creating a new key, unlike a cut holder, which
    /// counts again when the cut is lifted.
    #[test]
    fn a_touchid_key_dropped_with_its_adder_does_not_block_a_new_one() {
        let public = [5u8; 33];
        let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
        let mk = |live: bool, removed: bool, state: &'static str| {
            cred_summary(key.clone(), 2, live, removed, state)
        };
        assert!(touchid_key_kept(&[mk(true, false, "live")], &public).is_some());
        assert!(
            touchid_key_kept(&[mk(false, false, "cut")], &public).is_some(),
            "a cut holder counts again when the cut is lifted"
        );
        assert!(touchid_key_kept(&[mk(false, true, "removed")], &public).is_none());
        assert!(
            touchid_key_kept(&[mk(false, false, STATE_REMOVED_WITH_ADDER)], &public).is_none(),
            "a key dropped with its adder blocked a new key"
        );
    }

    /// A run that cannot finish must not create a sealed key: the relying
    /// party is fixed at creation and the add needs the phrase.
    #[tokio::test]
    async fn a_touchid_key_refuses_a_custom_relying_party_before_creating_one() {
        let dir = TempDir::new("touchid-rp");
        let (mut ps, _phrase, _dev) = phrase_store(&dir);
        let verifier = OwnerVerifier::tunlion();
        let auth =
            OwnerAuthArgs { rp_id: Some("example.internal".into()), ..OwnerAuthArgs::default() };
        let e = add_touchid_key_cmd(&dir.0, &mut ps, "Touch ID", &auth, &verifier, false)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("--rp-id"), "{e}");
        assert!(
            !crate::touchid::paths(&dir.0).sealed.exists(),
            "a refused run created a sealed key"
        );
    }

    /// Without a terminal and without a piped phrase, the add cannot finish,
    /// so it refuses before the key exists.
    #[tokio::test]
    async fn a_touchid_key_needs_a_way_to_supply_the_phrase_before_creating_one() {
        let dir = TempDir::new("touchid-phrase");
        let (mut ps, _phrase, _dev) = phrase_store(&dir);
        let verifier = OwnerVerifier::tunlion();
        let auth = OwnerAuthArgs::default();
        let _no_interactive = NoInteractiveGuard::on();
        let e = add_touchid_key_cmd(&dir.0, &mut ps, "Touch ID", &auth, &verifier, false)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("recovery phrase"), "{e}");
        assert!(
            !crate::touchid::paths(&dir.0).sealed.exists(),
            "a run that could not finish created a sealed key"
        );
    }

    /// A stored Touch ID key is offered only while it is a live passkey
    /// credential this device holds; a live key is never overwritten.
    #[test]
    fn a_touchid_key_is_offered_only_while_it_is_live_here() {
        let dir = TempDir::new("touchid-offer");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (_, public) = gen_p256();
        let creds = |ps: &PersistentAccessStore| collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        assert!(!touchid_key_offerable(&creds(&ps), &dev, &public), "offered before it is a credential");
        ps.insert_signed(&sign_phrase(&phrase, touchid_credential(&public, "Touch ID", dev))).unwrap();
        assert!(touchid_key_offerable(&creds(&ps), &dev, &public));
        assert!(touchid_key_kept(&creds(&ps), &public).is_some_and(|c| c.live));
        // The same key declared held on another device is not offered here.
        let (_k, other) = gen_ed();
        let (_, other_public) = gen_p256();
        ps.insert_signed(&sign_phrase(&phrase, touchid_credential(&other_public, "elsewhere", other))).unwrap();
        assert!(!touchid_key_offerable(&creds(&ps), &dev, &other_public), "offered a key held elsewhere");
        // A frozen holder's key counts again after an unfreeze: kept, not live.
        let (_k2, frozen) = gen_ed();
        let (_, frozen_public) = gen_p256();
        ps.insert_signed(&sign_phrase(&phrase, touchid_credential(&frozen_public, "frozen", frozen))).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: frozen })).unwrap();
        assert!(touchid_key_kept(&creds(&ps), &frozen_public).is_some_and(|c| !c.live && !c.removed));
        // A removed key may be replaced.
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredRm { key: PublicKey { alg: Alg::P256, key: public.to_vec() }, keep: vec![] },
        ))
        .unwrap();
        assert!(touchid_key_kept(&creds(&ps), &public).is_none());
        assert!(!touchid_key_offerable(&creds(&ps), &dev, &public));
    }

    /// The enrolment's own declaration and a batch signed with Touch ID are
    /// accepted by a second store opened with the default verifier, the way
    /// another device receives them.
    #[test]
    fn a_touchid_signed_declaration_and_batch_survive_a_reopen() {
        let dir = TempDir::new("touchid-store");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let (kp, public) = gen_p256();
        let cred = touchid_credential(&public, "Touch ID", dev);
        ps.insert_signed(&sign_phrase(&phrase, cred.clone())).unwrap();
        let mut sign = touchid_signer(&kp);
        let declaration = crate::touchid::signed_object_with(&public, cred, &OwnerVerifier::tunlion(), &mut sign).unwrap();
        ps.insert_signed(&declaration).unwrap();
        let batch = Object::Batch {
            items: vec![BatchItem { queued_by: dev, object: Object::Enrol { device: [11u8; 32], until: None, name: None } }],
        };
        let batch_signed = crate::touchid::signed_object_with(&public, batch.clone(), &OwnerVerifier::tunlion(), &mut sign).unwrap();
        ps.insert_signed(&batch_signed).unwrap();
        drop(ps);

        let ps = PersistentAccessStore::open(&dir.0).unwrap();
        let creds = collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        let c = creds.iter().find(|c| c.key == PublicKey { alg: Alg::P256, key: public.to_vec() }).expect("credential");
        assert!(c.live, "{}", c.state);
        assert_eq!(c.kind, CredKind::Passkey);
        assert_eq!(c.held_on, Some(device_id(&dev)));
        assert!(ps.store().iter().any(|(_, s)| s.object == batch), "the Touch ID-signed batch did not survive reopen");
        assert!(touchid_key_offerable(&creds, &dev, &public));
    }

    /// Creating a key here is a credential add: the phrase is what approves it,
    /// and the other ways of signing are refused before anything is created.
    #[test]
    fn adding_the_touchid_key_needs_the_phrase() {
        assert!(local_add_needs_phrase(&OwnerAuthArgs::default()).is_ok());
        assert!(local_add_needs_phrase(&OwnerAuthArgs { phrase_file: Some("-".into()), ..OwnerAuthArgs::default() }).is_ok());
        for (owner_device, assertion, challenge) in [(true, false, false), (false, true, false), (false, false, true)] {
            let auth = OwnerAuthArgs {
                owner_device,
                assertion_file: assertion.then(|| PathBuf::from("a.json")),
                challenge,
                ..OwnerAuthArgs::default()
            };
            let e = local_add_needs_phrase(&auth).unwrap_err();
            assert!(e.to_string().contains("needs the recovery phrase"), "{e}");
        }
    }
}

#[cfg(test)]
mod phrase_read_tests {
    use super::{PhraseRead, phrase_read};

    /// A person at a terminal ends the phrase with Enter, which is not the end
    /// of the stream: reading to the end there waited forever. A pipe or a
    /// file still reads to the end.
    #[test]
    fn a_terminal_reads_one_hidden_line_and_a_pipe_reads_to_the_end() {
        assert_eq!(phrase_read(true), PhraseRead::HiddenLine);
        assert_eq!(phrase_read(false), PhraseRead::ToEnd);
    }
}


#[cfg(test)]
mod join_name_tests {
    /// A join keeps the name it joined as, however the name was given: the
    /// global `--name-as` reaches the join through the environment (`name` is
    /// None there), and a daemon started afterwards announces the config name.
    /// Persisting only an explicit `name` kept the hostname for every device
    /// joined as `tunlion --name-as X join <code>` or `join <code> --name-as X`.
    #[test]
    fn a_join_persists_the_name_it_joined_as_not_only_an_explicit_argument() {
        let src = include_str!("owner_proof.rs");
        let join = &src[src.find("pub(crate) async fn join_mesh_cmd(").unwrap()..];
        let join = &join[..join.find("\n}\n").unwrap()];
        assert!(join.contains("config_set(\"name\", &joiner_name)"), "the join must persist the name it joined as");
        assert!(!join.contains("if let Some(ref n) = name"), "persisting must not depend on the argument alone");
    }
}
