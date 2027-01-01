//! Owner-proof CLI: `tunlion setup`, `tunlion owner`, and `tunlion pending`
//! (docs/design/access.md sections 4 and 7, CONTRACT.md A2, A3, and A11).
//!
//! Functional core, imperative shell:
//! - Pure batch decoding, object summary rendering, credential liveness /
//!   phrase-until-passkey checks, and WebAuthn assertion verification.
//! - Imperative I/O isolated to `<config_dir>/access/` (`pending.json`,
//!   `owner-device.pkcs8`, `webauthn-counters.json`) and `PersistentAccessStore`.
//! - The 12-word recovery phrase is never written to `config_dir` and never
//!   logged or printed in `--json`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use filament_peerloop::access_store::{
    HISTORY_DENIED_CAP, MAX_OWN_HISTORY_ENTRIES, PersistentAccessStore, bridge_store, cred_id, device_id,
    effective_now, hash_id, is_owner_enrolled, now_utc_secs, parse_device_id, repair_store,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tunlion_access::{DeclState, Signer as AccessSigner};
use tunlion_objects::{
    Alg, BatchItem, CredKind, Credential, DeviceKey, Grant, GrantVerb, Grantee, Hash, Inserted,
    Kind, Object, Prefix, PublicKey, Signed, Store, Target, Verb, cbor, owner_fingerprint,
};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::webauthn::{self, Assertion, RelyingParty, UserCheck};
use tunlion_owner_proof::{OwnerVerifier, batch, challenge};
use zeroize::Zeroizing;

pub(crate) use filament_peerloop::owner_words::{cred_kind_name, describe_object};
use crate::cli_def::{OwnerAction, OwnerAuthArgs, PendingAction};
use crate::exit_codes::{ExitKind, err};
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
    /// The queued changes this plan leaves queued (confirming one of several).
    pub(crate) rest: Vec<PendingEntry>,
}

/// A queued change's name: what `pending confirm <name>`, `pending discard
/// <name>` and a queued row of `tunlion rules` call it. The hash of its kind
/// and body, so it is the same on every listing until it is signed. Pure.
pub(crate) fn pending_name(e: &PendingEntry) -> String {
    filament_peerloop::access_contract::pending_name(&e.kind, &e.body_cbor_hex)
}

/// The one queued change `name` (or its first characters, at least 6)
/// names. Pure.
pub(crate) fn find_pending(entries: &[PendingEntry], name: &str) -> Result<usize> {
    let want = name.trim().to_ascii_lowercase();
    if want.len() < 6 || !want.chars().all(|c| c.is_ascii_hexdigit()) {
        bail_usage!("name a queued change by its name or its first 6 or more characters (`tunlion pending`)");
    }
    let hits: Vec<usize> = (0..entries.len()).filter(|i| pending_name(&entries[*i]).starts_with(&want)).collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        [] => bail_usage!("no queued change named {want} (`tunlion pending` lists them)"),
        _ => bail_usage!("{want} names {} queued changes: give more of the name", hits.len()),
    }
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
    Ok(BatchPlan { items, queuers, notes, batch_object, needs_review, rest: Vec::new() })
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

/// The prompt for an `Enrol` of one device, from the name already looked up.
/// A name the prompt cleaning changed (a '?' where a look-alike or invisible
/// character was) shows the short key beside it, so the person can recognise
/// the actual device behind the cleaned spelling. Pure.
fn enrol_prompt_title(dev: &[u8; 32], name: Option<&str>) -> String {
    match name.map(crate::access_target::prompt_name).filter(|n| !n.is_empty()) {
        Some(n) if name.is_some_and(|orig| orig != n) => {
            format!("Make \"{n}\" ({}) one of your devices", &filament_peerloop::access_store::device_id(dev)[..8])
        }
        Some(n) => format!("Make \"{n}\" one of your devices"),
        None => "Make the new device one of your devices".to_string(),
    }
}

/// [`touch_reason`] with the enrolled device's name already looked up.
fn touch_reason_named(obj: &Object, name: Option<&str>) -> String {
    match obj {
        Object::AuthKey { groups, uses, expires, ephemeral, .. } => {
            let names: Vec<String> = groups.iter().map(crate::access_target::group_label).collect();
            crate::auth_keys::key_reason(&names, *uses, *expires, *ephemeral)
        }
        Object::OwnedKey { name, expires, .. } => crate::auth_keys::owned_key_reason(name, *expires),
        // An enrolment's prompt names the device in words, never key digits.
        Object::Enrol { device, until: None, .. } => enrol_prompt_title(device, name),
        Object::Freeze { device } => format!(
            "Freeze {}: its sessions close everywhere",
            crate::access_target::prompt_name(&crate::access_target::label(device))
        ),
        Object::Remove { device } => format!(
            "Remove {} from your mesh for good",
            crate::access_target::prompt_name(&crate::access_target::label(device))
        ),
        Object::Batch { items } => items.iter().map(|i| touch_reason_named(&i.object, None)).collect::<Vec<_>>().join("; "),
        other => describe_object(other),
    }
}

/// Sign `object` with this Mac's Touch ID key, the prompt naming it
/// ([`touch_reason`]).
pub(crate) fn sign_object_named(config_dir: &Path, object: Object, verifier: &OwnerVerifier, consent: &crate::consent::Consent) -> Result<Signed> {
    consent.require(crate::consent::Way::OsUnlock)?;
    let reason = touch_reason(&object);
    crate::touchid::sign_object_for(config_dir, object, verifier, &reason, consent)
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

/// [`CredentialSummary::state`] of a key whose device was removed.
pub(crate) const STATE_DEVICE_REMOVED: &str = "removed with its device";

/// [`CredentialSummary::state`] of a key whose device was frozen with the
/// recovery phrase.
pub(crate) const STATE_FROZEN_FOR_GOOD: &str = "frozen for good with its device";

/// Pure: the state of a key whose declarations agree but that is not live,
/// from how the device holding it stands. The one place a removal and a
/// freeze are told apart for a key: a removal is permanent and a freeze signed
/// with the phrase is never lifted, so neither key counts again; any other cut
/// (a freeze another key may lift, or a cut key it rests on) may end.
pub(crate) fn cut_key_state(holder_removed: bool, holder_frozen_for_good: bool) -> &'static str {
    if holder_removed {
        STATE_DEVICE_REMOVED
    } else if holder_frozen_for_good {
        STATE_FROZEN_FOR_GOOD
    } else {
        "cut"
    }
}

/// Pure: why a kept key that is not live is not live, as a refusal says it
/// ([`cut_key_state`] decides which).
fn kept_key_reason(state: &str) -> &'static str {
    match state {
        STATE_DEVICE_REMOVED => "which was removed for good with its device: a removal is permanent, so it no longer counts",
        STATE_FROZEN_FOR_GOOD => {
            "which is frozen for good with its device: a freeze signed with the recovery phrase is never lifted, so it no longer counts"
        }
        _ => {
            "which is not live (its device is frozen, or a key it rests on was cut) but not removed: it counts again once the freeze is lifted with owner proof, so its key is kept"
        }
    }
}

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
                DeclState::Agreed => {
                    let holder = declared.as_ref().and_then(|(_, h)| h.as_deref());
                    cut_key_state(
                        holder.is_some_and(|h| engine.is_removed(h)),
                        holder.is_some_and(|h| engine.is_cut_final(h)),
                    )
                }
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
    match filament_peerloop::owner_plan::use_verb(s) {
        Some(v) => Ok(v),
        None => bail_usage!("unknown verb '{}': expected files, folders, or shell", s.trim().to_ascii_lowercase()),
    }
}


// ---- Imperative Shell: Paths & Storage Helpers ------------------------------

pub(crate) fn access_dir(config_dir: &Path) -> PathBuf {
    config_dir.join(ACCESS_DIR)
}

pub(crate) fn owner_device_key_path(config_dir: &Path) -> PathBuf {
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
    let (key, pkcs8) = crate::consent::new_file_key()?;
    let pub_bytes: [u8; 32] = key.public().key.as_slice().try_into().expect("Ed25519 public key is 32 bytes");
    Ok((pkcs8, pub_bytes))
}

fn write_owner_device_key_file(config_dir: &Path, pkcs8: &[u8]) -> Result<()> {
    let path = owner_device_key_path(config_dir);
    SecretFile::write(&path, pkcs8).with_context(|| format!("write {}", path.display()))
}

/// The owner-device key in its file and its public key, read once; `None`
/// when there is no readable key.
fn read_owner_device_key(config_dir: &Path) -> Option<(crate::consent::OwnerKey, [u8; 32])> {
    let kp = crate::consent::file_key_on_disk_blocking(config_dir).ok()?;
    let public: [u8; 32] = kp.public().key.as_slice().try_into().ok()?;
    Some((kp, public))
}

/// Pure: the credential whose key `disk_pub` is, unless it was removed. Its
/// key file is never overwritten: a live key would be lost, and a frozen one
/// may count again after an unfreeze.
fn owner_device_key_kept<'c>(creds: &'c [CredentialSummary], disk_pub: &[u8; 32]) -> Option<&'c CredentialSummary> {
    let key = PublicKey::ed25519(*disk_pub);
    creds.iter().find(|c| c.key == key && (c.live || !c.removed))
}

/// The on-disk owner-device key, only when it is the owner key this device
/// signs with (`owner_authority::owner_key_here_for`'s `device_key`).
pub(crate) fn offered_owner_device_key(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
) -> Option<crate::consent::OwnerKey> {
    crate::consent::file_key_here(config_dir, ps, self_dev)
}

/// The owner-device key the interactive prompt may offer: the one
/// [`offered_owner_device_key`] gives, when rank 1 may sign at all.
fn interactive_offer(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    allow_rank1: bool,
) -> Option<crate::consent::OwnerKey> {
    if !allow_rank1 {
        return None;
    }
    offered_owner_device_key(config_dir, ps, self_dev)
}

/// Whether `public` is a live passkey credential held on `self_dev`, by
/// the owner's one holder rule (`owner_authority::keys_held_here`). A
/// passkey held on another device, or on none, is not held here.
fn touchid_key_held(ps: &PersistentAccessStore, self_dev: &DeviceKey, public: &[u8; 33]) -> bool {
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    filament_peerloop::owner_authority::keys_held_here(ps, self_dev)
        .iter()
        .any(|h| h.live && h.kind == CredKind::Passkey && h.key == key)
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

/// The Touch ID key the interactive prompt may offer: the passkey this
/// device signs with (`owner_authority::owner_key_here_for`: held here, the
/// helper this build pins ready), when the verifier is the built-in relying
/// party the key was made for.
pub(crate) fn offered_touchid_key(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    verifier: &OwnerVerifier,
) -> Option<[u8; 33]> {
    if verifier.rp != RelyingParty::tunlion() {
        return None;
    }
    let key = filament_peerloop::owner_authority::owner_key_here_for(config_dir, ps, self_dev?).passkey?;
    (key.alg == Alg::P256).then(|| key.key.try_into().ok()).flatten()
}

/// The CLI's passkey signer (`owner_authority::register_passkey_signer`):
/// this Mac's Touch ID key, when its files here are `key` and the helper
/// this build pins is ready (`touchid::readiness`).
pub(crate) fn touchid_signs(dir: &Path, key: &PublicKey) -> bool {
    crate::touchid::readiness().is_ok() && filament_peerloop::owner_authority::touchid_files_match(dir, key)
}

/// `owner list --json`'s `owner_key_here`: whether this device holds an
/// owner key it can sign with now, `owner_authority`'s one answer. The app
/// shows Fleet and join keys by it, and never decides it itself.
pub(crate) fn owner_key_here(config_dir: &Path, ps: &PersistentAccessStore) -> bool {
    filament_peerloop::owner_authority::owner_key_here_in(config_dir, Some(ps)).any()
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

/// `owner add --passkey` with no key on macOS creates the key here, so it can
/// declare itself; adding it is still a credential add, approved by a signer
/// that may add a passkey ([`tunlion_access::may_add`]): a passkey or the
/// recovery phrase, never the owner key in a file. Refuse that way of signing
/// before the key is created, so a run that cannot finish leaves nothing
/// behind. Pure.
pub(crate) fn local_passkey_add_signer(auth: &OwnerAuthArgs) -> Result<()> {
    if auth.owner_device && !tunlion_access::may_add(CredKind::Device.rank(), CredKind::Passkey.rank()) {
        return Err(err(
            ExitKind::Denied,
            "adding the Touch ID key needs a passkey or the recovery phrase: an owner key (rank 1) adds owner keys only. Run the \
             same command again without --primary-device, and confirm with a passkey or the recovery phrase (at the prompt, or \
             with --phrase-file -)",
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

/// After signing a credential add here: the signer must be one that may add
/// a credential of the `declared` kind ([`tunlion_access::may_add`]), judged
/// on its rank now (the phrase 3, a live credential its kind's, anything else
/// 0), the rule every device's engine and store judge the add by. Anything
/// else is refused before it is recorded.
pub(crate) fn require_may_add(ps: &PersistentAccessStore, signed: &Signed, declared: CredKind) -> Result<()> {
    let rank = if phrase_key(ps.store()).as_ref() == Some(&signed.signer) {
        CredKind::Phrase.rank()
    } else {
        collect_credentials(ps.store(), None, ps.local_state(), now_utc_secs())
            .iter()
            .find(|c| c.key == signed.signer && c.live)
            .map_or(0, |c| c.rank)
    };
    if tunlion_access::may_add(rank, declared.rank()) {
        return Ok(());
    }
    let who = match declared {
        CredKind::Device => "the recovery phrase, a passkey or an owner key",
        _ => "the recovery phrase or a passkey",
    };
    Err(err(
        ExitKind::Denied,
        format!("this addition was not signed by a live key that may add it ({who}), so the new key would not count; nothing was recorded"),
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
    // Written here, not by the daemon: tell it (cli/tests/access_sync_guard.rs).
    if let Some(dir) = ps.dir().parent() {
        let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::DoNotWait);
    }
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

/// The name carried by `device`'s existing `Enrol` in `store`. Refuses when
/// there is none, it has no name, or existing enrolments disagree on the name.
fn existing_enrolment_name(store: &Store, device: &DeviceKey) -> Result<String, String> {
    let mut seen = false;
    let mut names: BTreeSet<Option<String>> = BTreeSet::new();
    let mut note = |object: &Object| {
        if let Object::Enrol { device: d, name, .. } = object {
            if d == device {
                seen = true;
                names.insert(name.as_ref().filter(|n| !n.trim().is_empty()).cloned());
            }
        }
    };
    for (_, signed) in store.iter() {
        match &signed.object {
            Object::Batch { items } => {
                for item in items {
                    note(&item.object);
                }
            }
            object => note(object),
        }
    }
    if !seen {
        return Err("cannot add an owner key: this device has no enrolment to carry its name".into());
    }
    if names.len() == 1 {
        if let Some(Some(name)) = names.iter().next() {
            return Ok(name.clone());
        }
        return Err("cannot add an owner key: this device's enrolment has no name".into());
    }
    let listed: Vec<String> = names.iter().map(|name| name.clone().unwrap_or_else(|| "(no name)".into())).collect();
    Err(format!(
        "cannot add an owner key: this device's enrolment names are ambiguous ({})",
        listed.join(", ")
    ))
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
                    "the key file {} holds the key of owner credential '{}' ({}), {}. To replace it instead, move {} aside first",
                    path.display(),
                    kept.label,
                    &hex[..16],
                    kept_key_reason(kept.state),
                    path.display()
                )
            };
            return Err(err(ExitKind::Denied, msg));
        }
    }
    let enrol_name = existing_enrolment_name(ps.store(), &target_dev).map_err(|msg| err(ExitKind::Denied, msg))?;
    let (kp, pkcs8) = crate::consent::new_file_key()?;
    let pub_bytes: [u8; 32] = kp.public().key.as_slice().try_into().expect("Ed25519 public key is 32 bytes");
    let cred = Credential { kind: CredKind::Device, key: kp.public(), label: label.to_string(), held_on: Some(target_dev) };
    let obj = Object::CredAdd { cred: cred.clone() };
    let signed = sign(&*ps, obj.clone())?;
    ps.insert_signed(&signed.0).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    // The new key declares itself (KEYDECL): a key only other keys declared
    // does not count, unless the phrase declared it.
    ps.insert_signed(&self_declaration(obj, &kp)?).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    // The device holding the new key is one of the owner's devices by this
    // credential: enrol it under the key with the name it already has, so its
    // membership does not depend on the older owner credential that signed its
    // earlier Enrol and promotion never renames it.
    let signed_enrol = kp.enrol_holder(&cred, enrol_name).ok_or_else(|| anyhow!("the new owner key could not enrol its device"))?;
    ps.insert_signed(&signed_enrol).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    // Written here, not by the daemon: tell it (cli/tests/access_sync_guard.rs).
    let _ = tunlion_client::tell_daemon_access_changed(config_dir, tunlion_client::Confirm::DoNotWait);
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
fn self_declaration(obj: Object, kp: &crate::consent::OwnerKey) -> Result<Signed> {
    kp.declare_self(obj).ok_or_else(|| anyhow!("an owner key declares only its own credential"))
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

/// The only accepted `--phrase-file` value: `-`, standard input. A path
/// would mean the rank-3 recovery phrase sits in a file, and it is never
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
    sign: impl FnOnce(&Path, Object, &OwnerVerifier, &crate::consent::Consent) -> Result<Signed>,
) -> Result<Option<Signed>> {
    if !offered {
        return Ok(None);
    }
    if !confirm()? {
        return Ok(None);
    }
    // The touch itself is the person's consent: the OS asks at the signature.
    let consent = crate::consent::os_unlock()?;
    match sign(config_dir, object.clone(), verifier, &consent) {
        Ok(signed) => Ok(Some(signed)),
        Err(e) => {
            ui::say(&touchid_failure_line(&e));
            Ok(None)
        }
    }
}

/// `given`: the person already said yes to this exact change (a command's
/// screen, `pending confirm`'s, a code join's "Add it?"), so a key held here
/// signs without asking a second time (Touch ID still asks for the touch).
/// After a hardware prompt that did not sign, the owner key's question comes
/// back, defaulting to No. `None`: the signer's own prompt is the consent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_with_owner_auth(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    object: Object,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
    given: Option<crate::consent::Consent>,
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
        given,
    )
}

/// Why an unattended owner action with no owner unlock at hand is refused:
/// never queued, never the phrase, never the rank-1 key in a file.
pub(crate) const OWNER_UNLOCK_NEEDED: &str =
    "refused: without a terminal, this owner action needs the owner key on this device (Touch ID, Windows Hello, or the OS password), and this device holds none that counts here; run the command at its terminal";

/// Sign `object` without a terminal: the owner's phone when one can answer,
/// then this device's owner key (Touch ID or the OS password). Never the
/// recovery phrase, never the key held in a file. Refuses when neither is
/// available; a decline or cancel signs nothing. The phone ask is announced
/// and can be withdrawn by closing stdin as in [`phone_first_unattended`].
pub(crate) fn sign_with_owner_auth_unattended(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    object: Object,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
) -> Result<(Signed, Option<(String, u32)>)> {
    let phone_core = crate::phone_ask::core(config_dir);
    match unattended_way(config_dir, &*phone_core, ps, self_dev, &object, allow_touchid, verifier) {
        UnattendedWay::Phone(payload) => {
            phone_first_unattended(config_dir, ps, self_dev, object, allow_touchid, verifier, &*phone_core, &payload, &crate::consent::phone()?)
        }
        UnattendedWay::TouchId => sign_object_named(config_dir, object, verifier, &crate::consent::os_unlock()?)
            .map(|signed| (signed, None))
            .map_err(|e| err(ExitKind::Denied, format!("refused: nothing was signed: {e:#}"))),
        UnattendedWay::None => Err(err(ExitKind::Denied, OWNER_UNLOCK_NEEDED)),
    }
}

/// The owner proof an unattended run can get here, in the order it is tried.
pub(crate) enum UnattendedWay {
    /// The owner's phone can answer this ask.
    Phone(tunlion_objects::AskPayload),
    /// This device holds a Touch ID (or Windows Hello, OS password) owner key.
    TouchId,
    /// Neither: nothing held in a file and no phrase is ever offered here.
    None,
}

/// The one reading of what an unattended owner unlock can use for `object`:
/// the signer above, and a caller that queues instead when there is nothing
/// ([`unattended_unlock_reachable`]), both ask here.
pub(crate) fn unattended_way(
    config_dir: &Path,
    phone_core: &dyn crate::phone_ask::AskCore,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    object: &Object,
    allow_touchid: bool,
    verifier: &OwnerVerifier,
) -> UnattendedWay {
    if let Some(payload) = crate::phone_ask::offer(
        phone_core,
        tunlion_objects::AskPayload::Object(Box::new(object.clone())),
        allow_touchid,
        crate::consent::remote_session(),
        now_utc_secs(),
    ) {
        return UnattendedWay::Phone(payload);
    }
    if allow_touchid && offered_touchid_key(config_dir, ps, self_dev, verifier).is_some() {
        return UnattendedWay::TouchId;
    }
    UnattendedWay::None
}

/// Whether an unattended owner unlock could sign `object` here (a phone to
/// ask, or a Touch ID key), read as the signer reads it.
pub(crate) fn unattended_unlock_reachable(config_dir: &Path, ps: &PersistentAccessStore, self_dev: &DeviceKey, object: &Object) -> bool {
    let core = crate::phone_ask::core(config_dir);
    !matches!(
        unattended_way(config_dir, &*core, ps, Some(self_dev), object, objects_allow_touchid(std::slice::from_ref(object)), &OwnerVerifier::tunlion()),
        UnattendedWay::None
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
        "\n  To confirm here without the phrase from now on, give this device an owner key once:  tunlion owner add",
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
    mut given: Option<crate::consent::Consent>,
) -> Result<(Signed, Option<(String, u32)>)> {
    if let Some(ref assertion_path) = auth.assertion_file {
        // The passkey asked its person when it made the assertion.
        crate::consent::os_unlock()?.require(crate::consent::Way::OsUnlock)?;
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
                "an owner key (rank 1) cannot authorize this operation; provide a passkey (rank 2) or the recovery phrase (rank 3)",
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
        // The person's yes on this run's screen, else the flag itself.
        let consent = match given.take() {
            Some(c) => c,
            None => crate::consent::primary_device_flag(auth)?.ok_or_else(|| err(ExitKind::Denied, "refused: no consent; nothing was signed"))?,
        };
        return Ok((kp.sign(object, &consent)?, None));
    }

    if let Some(ref phrase_path) = auth.phrase_file {
        let (key, consent) = crate::consent::piped_phrase(phrase_path)?;
        return Ok((key.sign(object, &consent)?, None));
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
        crate::consent::remote_session(),
        now_utc_secs(),
    );
    if let Some(payload) = &phone {
        let json = crate::exit_codes::json_mode();
        if !json && interactive_allowed() && std::io::IsTerminal::is_terminal(&std::io::stderr()) {
            return phone_first_at_terminal(config_dir, ps, self_dev, object, allow_rank1, allow_touchid, verifier, &*phone_core, payload, &crate::consent::phone()?);
        }
        if json {
            return phone_first_unattended(config_dir, ps, self_dev, object, allow_touchid, verifier, &*phone_core, payload, &crate::consent::phone()?);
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
                        || if given.is_some() { Ok(true) } else { confirm_yes_no("  Confirm with Touch ID? [Y/n]: ", true) },
                        sign_object_named,
                    )? {
                        return Ok((signed, None));
                    }
                }
                PromptedSigner::Roaming => {
                    hardware_declined = true;
                    let counters = load_webauthn_counters(config_dir)?;
                    let stored = |k: &str| counters.get(k).copied().unwrap_or(0);
                    if let Some(signed) = crate::roaming::sign_offered(&roaming, &object, verifier, &stored, &crate::consent::os_unlock()?)? {
                        return Ok(signed);
                    }
                }
                PromptedSigner::OwnerDevice => {
                    let Some(kp) = owner_device.as_ref() else { continue };
                    let consent = match given.take() {
                        Some(c) if owner_key_signs_unasked(true, hardware_declined) => c,
                        _ => {
                            let (question, default_yes) = owner_device_question(hardware_declined);
                            match crate::consent::at_terminal(question, default_yes)? {
                                Some(c) => c,
                                None => continue,
                            }
                        }
                    };
                    return Ok((kp.sign(object.clone(), &consent)?, None));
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
        let (key, consent) = crate::consent::typed_phrase("  Enter 12-word recovery phrase: ")?;
        return Ok((key.sign(object, &consent)?, None));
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
    phone: &crate::consent::Consent,
) -> Result<(Signed, Option<(String, u32)>)> {
    use crate::phone_ask::{Approval, Chosen, Way};
    phone.require(crate::consent::Way::Phone)?;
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
    // The row the person picks at this terminal is their consent.
    let (chosen, picked) = crate::consent::terminal_pick(|| {
        crate::phone_ask::interactive(core, config_dir, payload, &others, &mut crate::phone_ask::TermUi, &vet, None).map_err(crate::phone_ask::stop_error)
    })?;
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
            Ok((kp.sign(object, &picked)?, None))
        }
        Chosen::Way(Way::Phrase | Way::Phone) => {
            let (key, consent) = crate::consent::typed_phrase("  Enter 12-word recovery phrase: ")?;
            Ok((key.sign(object, &consent)?, None))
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
    phone: &crate::consent::Consent,
) -> Result<(Signed, Option<(String, u32)>)> {
    use crate::phone_ask::{Approval, Unattended};
    phone.require(crate::consent::Way::Phone)?;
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
        return sign_object_named(config_dir, object, verifier, &crate::consent::os_unlock()?)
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
    let Ok(declaration) = self_declaration(obj, &kp) else { return false };
    let new = matches!(ps.insert_signed(&declaration), Ok(Inserted::New(_)));
    if new {
        // Written here, not by the daemon: tell it (cli/tests/access_sync_guard.rs).
        let _ = tunlion_client::tell_daemon_access_changed(config_dir, tunlion_client::Confirm::DoNotWait);
    }
    new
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
    let pub_bytes = if let Some(ref hex_str) = auth.signing_passkey {
        decode_p256_compressed_hex(hex_str, "--signing-passkey")?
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
                    "no live passkey in store; pass --signing-passkey <66-hex-compressed-p256>",
                )
            })?;
        first_passkey.key.key.try_into().expect("P256 compressed is 33 bytes")
    } else {
        bail_usage!("--challenge requires --signing-passkey <66-hex-compressed-p256> or an initialized store");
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

fn record_signed_object(ps: &mut PersistentAccessStore, s: Signed, inserted_count: &mut usize) -> Result<()> {
    if matches!(ps.insert_signed(&s)?, Inserted::New(_)) {
        *inserted_count += 1;
        // Written here, not by the daemon: tell it (cli/tests/access_sync_guard.rs).
        if let Some(dir) = ps.dir().parent() {
            let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::DoNotWait);
        }
    }
    Ok(())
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

/// Pure: may `pending confirm` sign with the on-disk rank-1 owner-device key?
/// Only with a person at the prompt, whatever the batch holds: without one (no
/// terminal or `--yes`) the key on disk would sign for whoever runs the
/// command, so it needs a passkey assertion or the phrase.
pub(crate) fn pending_confirm_allows_rank1(items: &[BatchItem], interactive: bool, yes: bool) -> bool {
    let objects: Vec<Object> = items.iter().map(|i| i.object.clone()).collect();
    interactive && !yes && !resigns_cut_narrowing(&objects) && !filament_peerloop::owner_plan::needs_rank2_signer(&objects)
}

/// Pure: may `pending confirm` offer Touch ID for this batch? A removal of a
/// passkey or primary-device key (rank 2) needs the recovery phrase, so a
/// batch holding one does not offer Touch ID; without a person at the prompt
/// (or with `--yes`) nothing is offered either.
pub(crate) fn pending_confirm_allows_touchid(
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
pub(crate) fn batch_allows_touchid(items: &[BatchItem], creds: &[CredentialSummary]) -> bool {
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

/// The connect grants on this device's share `target` that count now, and
/// the names of those a counting revoke ended (a grant made again must not
/// carry one of those names). Whether a revoke counts is the engine's rule
/// (`access_store::grant_rows`): its signer must be the grant's signer, the
/// target device or owner proof. A revoke anyone else signed changes nothing,
/// here as in every decision.
fn live_share_grants(ps: &PersistentAccessStore, self_dev: &[u8; 32], target: &Target) -> (Vec<(Hash, Grant)>, BTreeSet<Hash>) {
    let rows = filament_peerloop::access_store::grant_rows(ps.store(), Some(self_dev), ps.local_state(), now_utc_secs());
    let mut live = Vec::new();
    let mut revoked = BTreeSet::new();
    for r in rows {
        if r.grant.verb != GrantVerb::Connect || &r.grant.target != target {
            continue;
        }
        if r.revoked {
            revoked.insert(r.name);
        } else {
            live.push((r.name, r.grant));
        }
    }
    (live, revoked)
}

/// This device's publishes that count now, with their names (the objects a
/// rename or a stop retracts), and the names of those a counting revoke
/// retracted. Whether a revoke counts is the engine's rule
/// (`access_store::publish_rows`); what is SERVED is `access_gate::services_in`.
fn own_live_publishes(ps: &PersistentAccessStore, self_dev: &[u8; 32]) -> (Vec<(Hash, String, u16)>, BTreeSet<Hash>) {
    let mut live = Vec::new();
    let mut revoked = BTreeSet::new();
    for r in filament_peerloop::access_store::publish_rows(ps.store(), Some(self_dev), ps.local_state(), now_utc_secs()) {
        if r.device != *self_dev {
            continue;
        }
        if r.revoked {
            revoked.insert(r.name);
        } else {
            live.push((r.name, r.service, r.port));
        }
    }
    (live, revoked)
}

/// The name this device shares `port` under now, if it shares it.
pub(crate) fn shared_name_of(ps: &PersistentAccessStore, self_dev: &[u8; 32], port: u16) -> Option<String> {
    own_live_publishes(ps, self_dev).0.into_iter().filter(|(_, _, p)| *p == port).map(|(_, n, _)| n).min()
}

/// Who holds a live connect grant on this device's share of `port` now:
/// the audience a rename keeps.
pub(crate) fn share_audience(ps: &PersistentAccessStore, self_dev: &[u8; 32], port: u16) -> Vec<Grantee> {
    let mut out: Vec<Grantee> = Vec::new();
    for (_, name, p) in own_live_publishes(ps, self_dev).0 {
        if p != port {
            continue;
        }
        for (_, g) in live_share_grants(ps, self_dev, &Target::Service(*self_dev, name)).0 {
            if !out.contains(&g.from) {
                out.push(g.from);
            }
        }
    }
    out
}

/// THE share writer. `expose <port> [name]` on a device with an access
/// store: this device publishes `port` as `name` and grants connect on it to
/// exactly `grantees` (every member when `--peer` names none), signing it
/// all with its own key. A rename retracts the old publish and moves every
/// live grant to the new name (same grantee, end and introduction), so
/// grants follow renames. A live grant to anyone not named is revoked. A
/// name another port of this device already uses is refused. Returns the
/// number of objects written.
pub(crate) fn share_in_store(
    ps: &mut PersistentAccessStore,
    self_dev: [u8; 32],
    sign_device: impl Fn(&[u8]) -> Vec<u8>,
    port: u16,
    name: &str,
    grantees: &[Grantee],
) -> Result<usize> {
    if let Some(why) = filament_peerloop::share_name::problem(name) {
        bail_usage!("{why}");
    }
    let name = filament_peerloop::dns::canonical(name);
    let self_pk = PublicKey::ed25519(self_dev);
    let (live_pubs, revoked_pubs) = own_live_publishes(ps, &self_dev);
    if let Some((_, _, other)) = live_pubs.iter().find(|(_, n, p)| *n == name && *p != port) {
        bail_usage!("This device already shares port {other} as {name}: pick another name for port {port}.");
    }
    let target = Target::Service(self_dev, name.clone());
    let mut n = 0usize;
    // The old names of this port: their publishes are retracted and their
    // grants move to the new name.
    let old: Vec<(Hash, String)> =
        live_pubs.iter().filter(|(_, nm, p)| *p == port && *nm != name).map(|(h, nm, _)| (*h, nm.clone())).collect();
    let mut moved: Vec<Grant> = Vec::new();
    for (_, old_name) in &old {
        let (grants, _) = live_share_grants(ps, &self_dev, &Target::Service(self_dev, old_name.clone()));
        for (h, g) in grants {
            record_signed_object(ps, Signed::sign(Object::Revoke { grant: h }, self_pk.clone(), &sign_device), &mut n)?;
            moved.push(Grant { target: target.clone(), ..g });
        }
    }
    if !live_pubs.iter().any(|(_, nm, p)| *p == port && *nm == name) {
        // Stamped, so a share made again after a stop is a new object, never
        // the revoked one.
        let revoked = &revoked_pubs;
        let mut at = now_utc_secs();
        let publish = |at| Object::Publish { service: name.clone(), port, at: Some(at) };
        while revoked.contains(&Signed::sign(publish(at), self_pk.clone(), |_| Vec::new()).hash()) {
            at += 1;
        }
        record_signed_object(ps, Signed::sign(publish(at), self_pk.clone(), &sign_device), &mut n)?;
    }
    for (h, _) in &old {
        record_signed_object(ps, Signed::sign(Object::Revoke { grant: *h }, self_pk.clone(), &sign_device), &mut n)?;
    }
    let hash_of = |g: &Grant| Signed::sign(Object::Grant(g.clone()), self_pk.clone(), |_| Vec::new()).hash();
    let mut end = now_utc_secs().saturating_add(100 * 365 * 86_400);
    for mut g in moved {
        if !grantees.contains(&g.from) {
            continue;
        }
        // A name used before (a rename back) may hold this very grant revoked.
        let (_, revoked) = live_share_grants(ps, &self_dev, &target);
        while revoked.contains(&hash_of(&g)) {
            g.until = Some(end);
            end += 1;
        }
        record_signed_object(ps, Signed::sign(Object::Grant(g), self_pk.clone(), &sign_device), &mut n)?;
    }
    let (live, revoked) = live_share_grants(ps, &self_dev, &target);
    for (h, g) in &live {
        if !grantees.contains(&g.from) {
            record_signed_object(ps, Signed::sign(Object::Revoke { grant: *h }, self_pk.clone(), &sign_device), &mut n)?;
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
        let mut grant = Grant { accounts: None,
            from: who.clone(),
            verb: GrantVerb::Connect,
            target: target.clone(),
            until: under.and_then(|(_, until)| until),
            intro: under.map(|(pair, _)| pair),
        };
        while revoked.contains(&hash_of(&grant)) {
            grant.until = Some(end);
            end += 1;
        }
        record_signed_object(ps, Signed::sign(Object::Grant(grant), self_pk.clone(), &sign_device), &mut n)?;
    }
    Ok(n)
}

/// `expose <port> --off` on a device with an access store: the share stops.
/// Every publish of the port is retracted and every live connect grant on it
/// revoked (this device may revoke any grant on its own service), so its
/// name resolves nowhere. Returns the number of objects written.
pub(crate) fn unshare_in_store(
    ps: &mut PersistentAccessStore,
    self_dev: [u8; 32],
    sign_device: impl Fn(&[u8]) -> Vec<u8>,
    port: u16,
) -> Result<usize> {
    let self_pk = PublicKey::ed25519(self_dev);
    let mut n = 0usize;
    for (h, name, p) in own_live_publishes(ps, &self_dev).0 {
        if p != port {
            continue;
        }
        let (live, _) = live_share_grants(ps, &self_dev, &Target::Service(self_dev, name));
        for (g, _) in &live {
            record_signed_object(ps, Signed::sign(Object::Revoke { grant: *g }, self_pk.clone(), &sign_device), &mut n)?;
        }
        record_signed_object(ps, Signed::sign(Object::Revoke { grant: h }, self_pk.clone(), &sign_device), &mut n)?;
    }
    Ok(n)
}

/// The grantees `expose --peer` names: each name must resolve to a device key
/// (no name is dropped). `mine` is `Grantee::All`, which the engine decides
/// when a packet arrives (every live mesh member, owner-enrolled or
/// key-joined, not cut), so a device that joins after the expose reaches it;
/// no name is `mine` too (a binding saved before `--peer` was required).
pub(crate) fn expose_grantees(peers: Option<&[String]>) -> Result<Vec<Grantee>> {
    use crate::expose::{is_keyword, PEER_MINE};
    let Some(names) = peers.filter(|p| !p.is_empty()) else {
        return Ok(vec![Grantee::All]);
    };
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    for name in names {
        if is_keyword(name, PEER_MINE) {
            if !out.contains(&Grantee::All) {
                out.push(Grantee::All);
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

/// Write the `explicit-only` setting into the access store's local state at
/// `config_dir`, where the gates read it (`None`: an owner device's default
/// decides). The store is opened with the owner-proof verifier, as every
/// other write here is.
pub(crate) fn set_explicit_only_in_store(config_dir: &Path, want: Option<bool>) -> Result<()> {
    PersistentAccessStore::open_with_verifier(config_dir, Arc::new(OwnerVerifier::tunlion()))?.update_local_settings(|l| l.explicit_only = want)?;
    Ok(())
}

/// Open this device's access store and its signing key for `expose` and
/// `unexpose`. An exposed port is a share the store records; with no store
/// this refuses, and nothing is written anywhere.
pub(crate) fn open_store_for_share() -> Result<(PersistentAccessStore, crate::overlay::Identity)> {
    let config_dir = crate::settings::config_dir();
    if !PersistentAccessStore::has_files(&config_dir) {
        return Err(err(
            ExitKind::NoIdentity,
            "an exposed port is a share this device's access store records, and it has none yet: run `tunlion setup`, or join a mesh, first",
        ));
    }
    let ps = PersistentAccessStore::open_with_verifier(&config_dir, Arc::new(OwnerVerifier::tunlion()))?;
    let id = crate::overlay::load_identity().context("load the local device key")?;
    Ok((ps, id))
}

/// One owner credential `tunlion setup` creates (docs/design/access.md
/// section 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SetupKey {
    /// This Mac's Touch ID key: a Secure Enclave passkey held here. The
    /// primary-device key.
    TouchId,
    /// An owner key in a file on this device (`--primary-device` where no
    /// Touch ID key can be made).
    OwnerKeyFile,
    /// A passkey made elsewhere (`--add-passkey HEX`): held on no device.
    GivenPasskey,
}

/// Who signs a declaration of a key setup creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Declarer {
    /// The recovery phrase setup made or was given: rank 3.
    Phrase,
    /// The new key itself (KEYDECL), for a key held on this device.
    Itself,
}

/// Why setup made no hardware key on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoHardwareKey {
    /// No Touch ID key can be made here, for the cause the one check names
    /// (`touchid::readiness`).
    NoTouchId(crate::touchid::Unready),
    /// The chip is here, but nobody is at the terminal to touch it.
    NoPerson,
}

impl NoHardwareKey {
    /// Its `--json` name.
    pub(crate) fn code(self) -> &'static str {
        match self {
            NoHardwareKey::NoTouchId(u) => u.code(),
            NoHardwareKey::NoPerson => "no_person",
        }
    }
}

/// The owner keys a setup makes, in the order it makes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetupKeys {
    pub(crate) keys: Vec<SetupKey>,
    /// Set when no Touch ID key is planned, with the reason.
    pub(crate) no_hardware: Option<NoHardwareKey>,
}

impl SetupKey {
    /// The declared kind, so the rank: rank is the kind's (object.rs).
    pub(crate) fn kind(self) -> CredKind {
        match self {
            SetupKey::TouchId | SetupKey::GivenPasskey => CredKind::Passkey,
            SetupKey::OwnerKeyFile => CredKind::Device,
        }
    }

    /// Whether the key is held on this device.
    pub(crate) fn held_here(self) -> bool {
        !matches!(self, SetupKey::GivenPasskey)
    }

    /// Who declares it: always the phrase (rank 3, above every key setup
    /// makes), and a key held here also declares itself.
    pub(crate) fn declared_by(self) -> &'static [Declarer] {
        if self.held_here() { &[Declarer::Phrase, Declarer::Itself] } else { &[Declarer::Phrase] }
    }
}

/// Which owner keys `tunlion setup` makes, at which rank, declared by whom.
/// `touchid`: whether a Touch ID key can be made here, and if not why
/// (`touchid::readiness`); `person`: someone is at the
/// terminal to touch it; `primary_device`: `--primary-device`;
/// `given_passkey`: `--add-passkey`. Pure.
///
/// The primary-device key is this Mac's Touch ID key (design section 4):
/// with the chip and a person to touch it, setup makes it, rank 2, while the
/// new phrase is in hand to declare it, whether or not `--primary-device` was
/// given, and no owner key file beside it (a file is what malware or a
/// backup copies). Without either, `--primary-device` adds a rank-1 owner key
/// in a file, and setup says that no hardware key was made.
pub(crate) fn setup_keys(
    touchid: Result<(), crate::touchid::Unready>,
    person: bool,
    primary_device: bool,
    given_passkey: bool,
) -> SetupKeys {
    let mut keys = Vec::new();
    let no_hardware = if touchid.is_ok() && person {
        keys.push(SetupKey::TouchId);
        None
    } else {
        if primary_device {
            keys.push(SetupKey::OwnerKeyFile);
        }
        Some(match touchid {
            Ok(()) => NoHardwareKey::NoPerson,
            Err(why) => NoHardwareKey::NoTouchId(why),
        })
    };
    if given_passkey {
        keys.push(SetupKey::GivenPasskey);
    }
    SetupKeys { keys, no_hardware }
}

/// The chip setup makes this Mac's key with: create it, and sign with it
/// (one touch). The Secure Enclave on a Mac; a software key in tests.
pub(crate) trait SetupChip {
    fn create(&mut self) -> Result<[u8; 33]>;
    fn sign(&mut self, object: Object, verifier: &OwnerVerifier) -> Result<Signed>;
}

/// The Secure Enclave, through the Touch ID helper.
struct MacChip<'a>(&'a Path);

impl SetupChip for MacChip<'_> {
    fn create(&mut self) -> Result<[u8; 33]> {
        crate::touchid::create_key(self.0)
    }
    fn sign(&mut self, object: Object, verifier: &OwnerVerifier) -> Result<Signed> {
        sign_object_named(self.0, object, verifier, &crate::consent::os_unlock()?)
    }
}

/// What a setup recorded of the keys it planned.
#[derive(Debug, Default)]
pub(crate) struct SetupKeysRecorded {
    pub(crate) touchid: Option<[u8; 33]>,
    /// Why the planned Touch ID key was not made (a cancelled touch, a Mac
    /// whose chip cannot make it). Setup still finishes.
    pub(crate) touchid_failed: Option<String>,
    pub(crate) owner_device: Option<[u8; 32]>,
    pub(crate) passkey: Option<[u8; 33]>,
}

impl SetupKeysRecorded {
    /// This device holds an owner key now, so it is a primary device.
    pub(crate) fn holds_owner_key(&self) -> bool {
        self.touchid.is_some() || self.owner_device.is_some()
    }
}

/// The label of this Mac's Touch ID key, as `owner add --passkey` names it.
pub(crate) const TOUCHID_LABEL: &str = "Touch ID";

/// Record this Mac's Touch ID key: create it, sign its own declaration with
/// the one touch (before anything is recorded, so a cancel records nothing),
/// then record the phrase's declaration of it, rank 2 held here, and the
/// key's own. The same two objects `owner add --passkey` records.
fn record_touchid_key(
    ps: &mut PersistentAccessStore,
    sign_owner: &dyn Fn(Object) -> Result<Signed>,
    self_dev: DeviceKey,
    chip: &mut dyn SetupChip,
    verifier: &OwnerVerifier,
    inserted_count: &mut usize,
) -> Result<[u8; 33]> {
    let public = chip.create()?;
    let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
    let obj = Object::CredAdd {
        cred: Credential { kind: CredKind::Passkey, key: key.clone(), label: TOUCHID_LABEL.to_string(), held_on: Some(self_dev) },
    };
    let declaration = chip.sign(obj.clone(), verifier)?;
    if declaration.signer != key || declaration.object != obj {
        bail!("the Touch ID key signed something other than its own declaration; nothing was recorded");
    }
    record_signed_object(ps, sign_owner(obj)?, inserted_count)?;
    if matches!(ps.insert_signed(&declaration)?, Inserted::New(_)) {
        *inserted_count += 1;
    }
    Ok(public)
}

/// Record the owner keys `keys` plans, each declared by the phrase
/// (`sign_phrase`, in hand) and, held here, by itself.
#[allow(clippy::too_many_arguments)]
fn record_setup_keys(
    config_dir: &Path,
    ps: &mut PersistentAccessStore,
    sign_owner: &dyn Fn(Object) -> Result<Signed>,
    self_dev: DeviceKey,
    keys: &SetupKeys,
    resumed: bool,
    given_passkey: Option<([u8; 33], String)>,
    chip: &mut dyn SetupChip,
    verifier: &OwnerVerifier,
    say: bool,
    inserted_count: &mut usize,
) -> Result<SetupKeysRecorded> {
    let mut out = SetupKeysRecorded::default();
    for key in &keys.keys {
        match key {
            SetupKey::TouchId => {
                // A resumed setup that already recorded this Mac's key keeps it.
                if let Some(held) = crate::touchid::stored_public_key(config_dir).filter(|k| touchid_key_held(ps, &self_dev, k)) {
                    out.touchid = Some(held);
                    continue;
                }
                if say {
                    ui::say("  Creating this Mac's Touch ID key: touch the sensor once. The recovery phrase approves it; there is nothing to type.");
                }
                match record_touchid_key(ps, sign_owner, self_dev, chip, verifier, inserted_count) {
                    Ok(public) => out.touchid = Some(public),
                    // Never a weaker key instead: setup finishes and says how
                    // to add it.
                    Err(e) => out.touchid_failed = Some(format!("{e:#}")),
                }
            }
            SetupKey::OwnerKeyFile => {
                let kp = if resumed && owner_device_key_path(config_dir).exists() {
                    crate::consent::file_key_on_disk_blocking(config_dir)?
                } else {
                    let (pkcs8, _) = new_owner_device_key()?;
                    write_owner_device_key_file(config_dir, &pkcs8)?;
                    crate::consent::file_key_on_disk_blocking(config_dir)?
                };
                let pub_bytes: [u8; 32] = kp.public().key.as_slice().try_into().expect("Ed25519 pubkey 32B");
                let obj = Object::CredAdd {
                    cred: Credential {
                        kind: CredKind::Device,
                        key: PublicKey::ed25519(pub_bytes),
                        label: crate::display_name(),
                        held_on: Some(self_dev),
                    },
                };
                record_signed_object(ps, sign_owner(obj.clone())?, inserted_count)?;
                if matches!(ps.insert_signed(&self_declaration(obj, &kp)?)?, Inserted::New(_)) {
                    *inserted_count += 1;
                }
                out.owner_device = Some(pub_bytes);
            }
            SetupKey::GivenPasskey => {
                let Some((pk_bytes, ref label)) = given_passkey else { continue };
                record_signed_object(
                    ps,
                    sign_owner(Object::CredAdd {
                        cred: Credential {
                            kind: CredKind::Passkey,
                            key: PublicKey { alg: Alg::P256, key: pk_bytes.to_vec() },
                            label: label.clone(),
                            held_on: None,
                        },
                    })?,
                    inserted_count,
                )?;
                out.passkey = Some(pk_bytes);
            }
        }
    }
    Ok(out)
}

/// The lines setup prints about the owner keys it made, and plainly when it
/// made no hardware key. Pure.
pub(crate) fn setup_key_lines(keys: &SetupKeys, recorded: &SetupKeysRecorded) -> Vec<String> {
    let mut out = Vec::new();
    let short = |b: &[u8]| hex::encode(b)[..12].to_string();
    if let Some(k) = recorded.touchid {
        out.push(format!("  Touch ID key added: {} (rank 2, held on this Mac; owner actions here ask for a touch)", short(&k)));
    }
    if let Some(why) = &recorded.touchid_failed {
        out.push(format!(
            "  warning:  no Touch ID key was made ({why}); add it with `tunlion owner add --passkey` (one touch and the recovery phrase)"
        ));
    }
    match keys.no_hardware {
        Some(NoHardwareKey::NoTouchId(why)) => out.push(format!("  no Touch ID key was made: {}", why.why())),
        Some(NoHardwareKey::NoPerson) => out.push(
            "  no Touch ID key was made: nobody was at the terminal to touch it; add it with `tunlion owner add --passkey`".to_string(),
        ),
        None => {}
    }
    if let Some(k) = recorded.owner_device {
        out.push(format!("  owner key added: {} (rank 1, a file on this device)", short(&k)));
    }
    if let Some(k) = recorded.passkey {
        out.push(format!("  passkey added: {} (rank 2)", short(&k)));
    }
    out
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
    json_output: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    crate::consent::refuse_remote()?;
    if window_secs == 0 {
        bail_usage!("--window-secs must be greater than zero");
    }
    // No inbox can be chosen: refuse before any key is written.
    if crate::config_get("dir").is_none() {
        crate::identity_flow::setup_inbox(
            crate::platform::Paths::home_dir_known().is_some(),
            std::env::var_os("HOME").is_none().then(|| config_dir.clone()),
        )?;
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
            "access mesh is already set up here; run `tunlion owner list` or `tunlion reset` to start over"
        );
    }
    // A joined device holds no mesh store of its own, only its owner's
    // certificate: the store check above does not see it.
    let role = crate::identity_role::Role::current();
    if role.is_joined() {
        bail_usage!("{}", crate::identity_flow::setup_refusal_already_joined(role.fingerprint().as_deref()));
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
    // Telemetry (default yes) and the STUN list (Google, default yes),
    // asked once at a terminal; non-interactive setup keeps the defaults.
    crate::settings::ask_privacy_once(interactive && !json_output)?;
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
    // Which owner keys this setup makes, decided once, before the phrase is
    // shown: a bad --add-passkey stops here with nothing written.
    let keys = setup_keys(crate::touchid::readiness(), interactive, owner_device, add_passkey.is_some());
    let given_passkey = match add_passkey {
        Some(ref h) => Some((decode_p256_compressed_hex(h, "--add-passkey")?, passkey_label.clone())),
        None => None,
    };

    let (phrase, generated) = if resumed {
        let p = match phrase_file {
            Some(ref path) => crate::consent::read_phrase_input(path)?,
            None => {
                let words = Zeroizing::new(crate::prompt_secret(
                    "  Resuming incomplete setup; enter your 12-word recovery phrase: ",
                )?);
                RecoveryPhrase::parse(&words)
                    .map_err(|e| err(ExitKind::Usage, format!("{e}")))?
            }
        };
        let got_root = owner_fingerprint(&crate::consent::phrase_public(&p));
        if Some(got_root) != existing_root {
            return Err(err(
                ExitKind::Denied,
                "recovery phrase does not match the incomplete setup's genesis credential (or run `tunlion reset` to start over)",
            ));
        }
        (p, false)
    } else {
        match phrase_file {
            Some(ref p) => (crate::consent::read_phrase_input(p)?, false),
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
    // The inbox is recorded, absolute, once: the daemon started from any
    // directory, with or without HOME, saves where setup said.
    if crate::config_get("dir").is_none() {
        let inbox = crate::identity_flow::setup_inbox(
            crate::platform::Paths::home_dir_known().is_some(),
            std::env::var_os("HOME").is_none().then(|| config_dir.clone()),
        )?;
        crate::config_set("dir", &inbox.display().to_string())?;
        crate::platform::create_inbox_dir(&inbox)
            .with_context(|| format!("create the inbox {}", inbox.display()))?;
    }

    let overlay_id = crate::overlay::load_identity()
        .context("load or create local overlay device key")?;
    let self_dev = overlay_id.pubkey().as_ref().try_into().unwrap();
    // The phrase in hand is setup's consent: every object below is signed
    // with it, through the one signer.
    let (phrase_key, phrase_consent) = crate::consent::phrase_in_hand(&phrase)?;
    let genesis_pk = phrase_key.public();
    let root = owner_fingerprint(&genesis_pk);
    ps.set_root_cas(root)?;

    let mut inserted_count = 0usize;
    let sign_phrase_fn = |o: Object| phrase_key.sign(o, &phrase_consent);

    if !resumed {
        record_signed_object(
            &mut ps,
            sign_phrase_fn(
            Object::Genesis {
                cred: Credential {
                    kind: CredKind::Phrase,
                    key: genesis_pk.clone(),
                    label: "recovery-phrase".to_string(),
                    held_on: None,
                },
            })?,
            &mut inserted_count,
        )?;
    }
    record_signed_object(
        &mut ps,
        sign_phrase_fn(
        Object::Mesh { window: window_secs, until: None })?,
        &mut inserted_count,
    )?;
    record_signed_object(
        &mut ps,
        sign_phrase_fn(
        crate::device_names::enrol_named_among(&mut Default::default(), self_dev, None, &crate::display_name()))?,
        &mut inserted_count,
    )?;

    let now = now_utc_secs();
    let mut grant_names = Vec::new();
    for v in posture.verbs() {
        grant_names.push(match v {
            Verb::Files => "files",
            Verb::Folders => "folders",
            Verb::Shell => "shell",
        });
        record_signed_object(
            &mut ps,
            sign_phrase_fn(
            Object::Grant(Grant { accounts: None,
                intro: None,
                from: Grantee::All,
                verb: GrantVerb::Use(v),
                target: Target::All,
                until: None,
            }))?,
            &mut inserted_count,
        )?;
    }

    let recorded = record_setup_keys(
        &config_dir,
        &mut ps,
        &sign_phrase_fn,
        self_dev,
        &keys,
        resumed,
        given_passkey,
        &mut MacChip(&config_dir),
        &OwnerVerifier::tunlion(),
        !json_output,
        &mut inserted_count,
    )?;

    if recorded.holds_owner_key() {
        ps.update_local_settings(|ls| {
            // Owner devices default to explicit exposure (design section 3 rule 6).
            if ls.explicit_only.is_none() {
                ls.explicit_only = Some(true);
            }
        })?;
    }

    ps.record_heard(now)?;
    ps.mark_setup_complete_and_activate(&self_dev)?;
    crate::membership_confirm::after_change().await;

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
            "owner_device": recorded.owner_device.is_some(),
            "owner_device_key": recorded.owner_device.map(hex::encode),
            "touchid_key": recorded.touchid.map(hex::encode),
            "touchid_failed": recorded.touchid_failed,
            "no_hardware_key": keys.no_hardware.map(NoHardwareKey::code),
            "phrase_public_key": phrase_pub_hex,
            "passkey_added": recorded.passkey.map(hex::encode),
            "objects_inserted": inserted_count,
            "phrase_out_notice": (phrase_out.is_some() && !resumed).then_some(PHRASE_OUT_NOTICE.trim()),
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
        for line in setup_key_lines(&keys, &recorded) {
            ui::say(&line);
        }
        ui::say("  next: tunlion owner list");
    }
    Ok(())
}

/// What a bare `owner add --passkey` adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddChoice {
    Chip,
    SecurityKey,
}

/// The picker's rows for a bare `owner add --passkey`: only what this device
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

/// Choose what a bare `owner add --passkey` adds: the picker (the main menu's)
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

/// `owner add --passkey` with no key on macOS: create this Mac's Touch ID key,
/// add it as a rank-2 passkey held on this device (a passkey or the recovery
/// phrase approves the addition, as for any passkey), then record the key's own declaration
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
    local_passkey_add_signer(auth)?;
    // A run that cannot finish must not create a sealed key. The key is bound
    // to the hosted relying party, and the add needs a passkey or the phrase:
    // refuse before the key exists, not after the person has touched the
    // sensor and the run fails.
    if auth.rp_id.is_some() || auth.origin.is_some() {
        bail_usage!(
            "a Touch ID key is bound to the hosted relying party; it cannot be created with --rp-id or --origin"
        );
    }
    if auth.phrase_file.is_none() && auth.assertion_file.is_none() && !auth.challenge && !interactive_allowed() {
        bail_usage!(
            "adding a Touch ID key needs a passkey or the recovery phrase to approve it: run it at a terminal, pass \
             --assertion-file or --challenge, or pipe the phrase with --phrase-file -"
        );
    }
    if let Err(why) = crate::touchid::readiness() {
        bail_usage!(
            "cannot create a Touch ID key here: {}. Pass the passkey public key as <HEX> (33-byte SEC1 compressed P-256, 66 hex chars)",
            why.why()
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
                    "a Touch ID key is stored here ({}) for credential '{}', {}. To replace it instead, move {} aside first",
                    &key_hex[..16],
                    kept.label,
                    kept_key_reason(kept.state),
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
        ui::say("  Creating this Mac's Touch ID key: one touch now, then a passkey or the recovery phrase approves adding it.");
    }
    // KEYDECL: the key's own declaration, signed by the key with one Touch ID
    // touch, made before the approval is asked for so a refused prompt records
    // nothing. Its adder names this device and the same rank, so it counts.
    let declaration = sign_object_named(config_dir, obj.clone(), verifier, &crate::consent::os_unlock()?)?;
    // Approved by a passkey (a security key, the phone, an assertion) or the
    // phrase; never the owner key in a file (`tunlion_access::may_add`).
    let (signed, counter_upd) = crate::owner_ceremony::sign_blocking(config_dir, ps, obj, auth, crate::owner_ceremony::Proof { given: None, owner_key: false, touchid: true }, verifier)?;
    require_may_add(ps, &signed, CredKind::Passkey)?;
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
    crate::membership_confirm::after_change().await;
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
    json_output: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    match action.unwrap_or(OwnerAction::List) {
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
            crate::membership_confirm::after_change().await;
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
            if !PersistentAccessStore::exists(&config_dir) {
                let has_files = PersistentAccessStore::has_files(&config_dir);
                if json_output {
                    ui::json_out(&json!({
                        "ok": true,
                        "active": false,
                        "has_files": has_files,
                        "owner_key_here": false,
                        "own_device_refused": crate::dispatch::own_device_choice_for_authority(
                            &filament_peerloop::owner_authority::owner_authority(&config_dir),
                        )
                        .err(),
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
            let own_history_count = self_dev.as_ref().map(|d| ps.store().history(d).len()).unwrap_or(0);
            let ls = ps.local_state();
            // Held here, by the owner's one holder rule.
            let held_here = self_dev.as_ref().map(|me| filament_peerloop::owner_authority::keys_held_here(&ps, me)).unwrap_or_default();
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "active": true,
                    "mesh_id": ps.local_state().root,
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
                    // The Touch ID key a run without a terminal signs with
                    // here (join-key create --json): the app says before the
                    // click whether its Make a join key can.
                    "touchid_offered": offered_touchid_key(&config_dir, &ps, self_dev.as_ref(), &OwnerVerifier::tunlion()).is_some(),
                    // An owner key this device signs with now: the app's
                    // Fleet and join keys follow it.
                    "owner_key_here": owner_key_here(&config_dir, &ps),
                    // Why `add --for device` would refuse here, in its own
                    // words; null where it makes the device yours. The app
                    // shows this, never a guess of its own.
                    "own_device_refused": crate::dispatch::own_device_choice_for_authority(
                        &filament_peerloop::owner_authority::owner_authority_in(&config_dir, Some(&ps)),
                    )
                    .err(),
                    "credentials": creds.iter().map(|c| json!({
                        "kind": cred_kind_name(c.kind),
                        "rank": c.rank,
                        "label": c.label,
                        "alg": c.alg,
                        "public_key": c.key_hex,
                        "held_on": c.held_on,
                        // Held on this device: the app's Fleet page names it.
                        "here": held_here.iter().any(|h| h.key == c.key),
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
                let unanchored = creds.iter().filter(|c| c.state == STATE_NEEDS_OWN).count();
                ui::say(&format!("  objects:      {}", ps.store().len()));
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
                ui::say(&format!("  own history:  {own_history_count}/{MAX_OWN_HISTORY_ENTRIES} (denied cap {HISTORY_DENIED_CAP})"));
                ui::say(&format!("  last heard:   {}", format_last_heard_ago(ls.last_heard, now)));
                if ls.history_full {
                    ui::say("  warning:      own history capacity reached");
                }
                if !ls.tamper_alerts.is_empty() {
                    ui::say(&format!("  warning:      {} peer history alert(s) recorded", ls.tamper_alerts.len()));
                }
            }
            Ok(())
        }
        OwnerAction::Add { passkey: Some(passkey_hex), label, auth, .. } => {
            let public_key = (!passkey_hex.is_empty()).then_some(passkey_hex);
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
            let (signed, counter_upd) = crate::owner_ceremony::sign_blocking(&config_dir, &ps, obj, &auth, crate::owner_ceremony::Proof { given: None, owner_key: false, touchid: false }, &verifier)?;
            require_phrase_signed(ps.store(), &signed)?;
            ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
            persist_counter_update(&config_dir, counter_upd)?;
            crate::membership_confirm::after_change().await;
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
        OwnerAction::Add { passkey: None, label, device_key, public_key, auth } => {
            let label = label.unwrap_or_else(|| "primary-device".to_string());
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
                bail_usage!("owner add on this device signs with owner proof here; it prints no passkey challenge");
            }

            let ((signed, counter_upd), pub_bytes, key_file) = match public_key {
                Some(ref pk_hex) => {
                    let (signed, pub_bytes) =
                        add_remote_owner_device_key(&mut ps, &label, target_dev, pk_hex, &auth, |ps, obj| {
                            crate::owner_ceremony::sign_blocking(&config_dir, ps, obj, &auth, crate::owner_ceremony::Proof { given: None, owner_key: false, touchid: false }, &verifier)
                        })?;
                    (signed, pub_bytes, Ok(()))
                }
                None => {
                    if !is_local {
                        bail_usage!("--public-key <64-hex> is required when adding another device's owner key");
                    }
                    let added = add_local_owner_device_key(&config_dir, &mut ps, &label, target_dev, |ps, obj| {
                        crate::owner_ceremony::sign_blocking(&config_dir, ps, obj, &auth, crate::owner_ceremony::Proof { given: None, owner_key: true, touchid: true }, &verifier)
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
            crate::membership_confirm::after_change().await;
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

            let (signed, counter_upd) = crate::owner_ceremony::sign_blocking(&config_dir, &ps, obj, &auth, crate::owner_ceremony::Proof { given: None, owner_key: false, touchid: false }, &verifier)?;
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
            crate::membership_confirm::after_change().await;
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
    }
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

pub(crate) fn pending_names(items: &[BatchItem]) -> crate::pending_view::Names {
    crate::pending_view::Names::for_objects(items.iter().map(|i| &i.object), crate::access_target::petname_of)
}

/// [`pending_lines`] with this device's names, clock and time zone.
pub(crate) fn pending_lines_here(
    items: &[BatchItem],
    queuers: &[Option<String>],
    notes: &[Option<String>],
    self_dev: &DeviceKey,
) -> Vec<String> {
    let names = pending_names(items);
    pending_lines(items, queuers, notes, self_dev, &names, now_utc_secs(), &crate::pending_view::local_tz())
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
                let item_rows: Vec<Value> = items
                    .iter()
                    .zip(&notes)
                    .zip(&entries)
                    .map(|(((it, name), note), e)| {
                        let mut row = pending_item_json(it, name.as_deref(), note.as_deref(), &names, now_s, &tz);
                        row["name"] = json!(pending_name(e));
                        row
                    })
                    .collect();
                ui::json_out(&json!({
                    "ok": true,
                    "count": items.len(),
                    "needs_review": needs_review,
                    "items": item_rows,
                }));
            } else if items.is_empty() {
                ui::say("No pending changes.");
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
        PendingAction::Confirm { name, auth, review } => {
            crate::consent::refuse_remote()?;
            let entries = load_pending_entries(&config_dir)?;
            if entries.is_empty() {
                bail_usage!("no pending changes to confirm");
            }
            let self_dev = crate::overlay::overlay_pubkey_bytes()?;
            let plan = match name {
                None => build_batch_plan(&entries, &self_dev)?,
                Some(n) => {
                    let i = find_pending(&entries, &n)?;
                    let mut rest = entries.clone();
                    let one = rest.remove(i);
                    BatchPlan { rest, ..build_batch_plan(std::slice::from_ref(&one), &self_dev)? }
                }
            };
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

            let interactive = interactive_allowed();
            let signed = crate::owner_ceremony::confirm_queue(&config_dir, &plan, &auth, &verifier, yes, interactive, self_dev).await?;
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
        PendingAction::Discard { name } => {
            let mut entries = load_pending_entries(&config_dir)?;
            let i = find_pending(&entries, &name)?;
            let gone = entries.remove(i);
            save_pending_entries(&config_dir, &entries)?;
            let summary = decode_pending_entry(&gone).map(|it| describe_object(&it.object)).unwrap_or_default();
            if json_output {
                ui::json_out(&json!({ "ok": true, "discarded": pending_name(&gone), "summary": summary, "pending": entries.len() }));
            } else {
                ui::say(&format!("{} discarded: {summary}", ui::paint(ui::Tone::Ok, "ok")));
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
    use tunlion_access::Engine;
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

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
        crate::access_target::put_group_label(tunlion_objects::test_group("ci"), "ci");
        let key = Object::AuthKey { key_id: [1; 8], public: [2; 32], groups: vec![tunlion_objects::test_group("ci")], uses: None, expires: 1_800_000_000, ephemeral: false };
        let r = touch_reason(&key);
        assert!(r.starts_with("make a join key for ci: any number of devices, until "), "{r}");
        let enrol = Object::Enrol { device: [3; 32], until: None, name: None };
        // An enrolment's prompt names the device in words, never key digits.
        assert_eq!(touch_reason_named(&enrol, None), "Make the new device one of your devices");
        assert_eq!(touch_reason_named(&enrol, Some("jane-laptop")), "Make \"jane-laptop\" one of your devices");
        let src = tunlion_source_scan::source!("owner_proof.rs");
        let code = tunlion_source_scan::production(&src);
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

        let tag_obj = Object::Tag { device: other_key, group: tunlion_objects::test_group("servers"), nonce: [0; 16] };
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

        let tag = Object::Tag { device: dev, group: tunlion_objects::test_group("ci"), nonce: [0; 16] };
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
    fn pending_confirm_without_prompt_never_signs_with_the_owner_device_key() {
        // Every batch kind: the on-disk rank-1 key signs only with a person at
        // the prompt. Unattended, only a passkey assertion or the phrase on
        // stdin can confirm.
        let (_kp, me) = gen_ed();
        let tag = vec![BatchItem { queued_by: me, object: Object::Tag { device: [1; 32], group: tunlion_objects::test_group("g"), nonce: [0; 16] } }];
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
        // an exit route grant needs rank 2, even at the prompt
        let exit = vec![BatchItem {
            queued_by: me,
            object: Object::Grant(tunlion_objects::Grant {
                accounts: None,
                intro: None,
                from: tunlion_objects::Grantee::All,
                verb: tunlion_objects::GrantVerb::Route(tunlion_objects::Prefix::new("0.0.0.0".parse().unwrap(), 0).unwrap()),
                target: tunlion_objects::Target::Device([1; 32]),
                until: None,
            }),
        }];
        assert!(!pending_confirm_allows_rank1(&exit, true, false));
    }

    #[test]
    fn phrase_is_read_only_from_stdin() {
        assert!(phrase_source_stdin_only("-").is_ok());
        for p in ["/tmp/phrase.txt", "phrase.txt", "", "--"] {
            let e = phrase_source_stdin_only(p).expect_err("a path must be refused");
            assert!(e.contains("--phrase-file -"), "{e}");
        }
        let e = crate::consent::read_phrase_input("/nonexistent/phrase.txt").err().expect("path refused");
        assert!(e.to_string().contains("standard input"), "{e}");
    }

    #[test]
    fn phrase_file_flag_accepts_only_stdin_at_parse_time() {
        use clap::Parser;
        for argv in [
            vec!["tunlion", "setup", "--phrase-file", "/tmp/p.txt"],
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
            "  This device holds no owner key, so confirming here takes your recovery phrase. Your owner keys are on macs-macbook-pro.\n  To confirm here without the phrase from now on, give this device an owner key once:  tunlion owner add"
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



    /// A phrase-genesis store with this device enrolled, as `tunlion setup`
    /// leaves it without an owner-device key.
    fn phrase_store(dir: &TempDir) -> (PersistentAccessStore, RecoveryPhrase, DeviceKey) {
        phrase_store_enrols(dir, &[Some("laptop")])
    }

    fn phrase_store_enrols(dir: &TempDir, enrol_names: &[Option<&str>]) -> (PersistentAccessStore, RecoveryPhrase, DeviceKey) {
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
        for name in enrol_names {
            ps.insert_signed(&sign_phrase(
                &phrase,
                Object::Enrol { device: dev_key, until: None, name: name.map(str::to_string) },
            ))
            .unwrap();
        }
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

    /// `owner add` on a device whose owner key is kept but not live says why:
    /// a removal of its device is for good, a freeze counts again once lifted.
    #[test]
    fn a_kept_owner_key_refusal_tells_a_removal_from_a_freeze() {
        let refusal = |dir: &TempDir, ps: &mut PersistentAccessStore, phrase: &RecoveryPhrase, dev: DeviceKey| {
            match add_local_owner_device_key(&dir.0, ps, "again", dev, |_ps, obj| Ok((sign_phrase(phrase, obj), None))) {
                Ok(_) => panic!("a kept key was replaced"),
                Err(e) => format!("{e:#}"),
            }
        };
        // Frozen with a passkey: the phrase may lift that freeze.
        let dir = TempDir::new("kept-frozen");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        add_with_phrase(&dir, &mut ps, &phrase, dev);
        let (pk_kp, pk_pub) = gen_p256();
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential { kind: CredKind::Passkey, key: PublicKey { alg: Alg::P256, key: pk_pub.to_vec() }, label: "phone".into(), held_on: None },
            },
        ))
        .unwrap();
        let mut sign_pk = touchid_signer(&pk_kp);
        let freeze = crate::touchid::signed_object_with(&pk_pub, Object::Freeze { device: dev }, &OwnerVerifier::tunlion(), &mut sign_pk).unwrap();
        ps.insert_signed(&freeze).unwrap();
        let e = refusal(&dir, &mut ps, &phrase, dev);
        assert!(e.contains("counts again once the freeze is lifted"), "{e}");
        // Removed: for good, and never "once the freeze is lifted".
        let dir = TempDir::new("kept-removed");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        add_with_phrase(&dir, &mut ps, &phrase, dev);
        ps.insert_signed(&sign_phrase(&phrase, Object::Remove { device: dev })).unwrap();
        let e = refusal(&dir, &mut ps, &phrase, dev);
        assert!(e.contains("removed for good") && !e.contains("counts again"), "{e}");
        // Frozen with the phrase: never lifted either.
        let dir = TempDir::new("kept-frozen-final");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        add_with_phrase(&dir, &mut ps, &phrase, dev);
        ps.insert_signed(&sign_phrase(&phrase, Object::Freeze { device: dev })).unwrap();
        let e = refusal(&dir, &mut ps, &phrase, dev);
        assert!(e.contains("never lifted") && !e.contains("counts again"), "{e}");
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
        ps.insert_signed(&first_kp.sign(z, &crate::consent::test_support::consent(crate::consent::Way::Terminal)).unwrap()).unwrap();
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
        ps.insert_signed(&first_kp.sign(w.clone(), &crate::consent::test_support::consent(crate::consent::Way::Terminal)).unwrap()).unwrap();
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
    fn add_local_owner_device_key_enrols_this_device_under_the_new_key_with_its_existing_name() {
        let dir = TempDir::new("adddev-enrol");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let added = add_local_owner_device_key(&dir.0, &mut ps, "laptop", dev, |_ps, obj| Ok((sign_phrase(&phrase, obj), None))).unwrap();
        added.key_file.unwrap();
        let promoted_names: Vec<Option<String>> = ps
            .store()
            .of_kind(Kind::Enrol)
            .filter(|(_, s)| s.signer == PublicKey::ed25519(added.public))
            .filter_map(|(_, s)| match &s.object {
                Object::Enrol { device, name, .. } if *device == dev => Some(name.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            promoted_names,
            vec![Some("laptop".to_string())],
            "adding an owner key on this device must enrol it under that key with exactly its existing name"
        );
    }

    #[test]
    fn add_local_owner_device_key_refuses_without_an_existing_enrolment_or_name_or_with_conflicting_names() {
        for (tag, names, expected) in [
            ("adddev-no-enrol", &[][..], "no enrolment"),
            ("adddev-no-name", &[None][..], "has no name"),
            ("adddev-two-names", &[Some("laptop"), Some("desk")][..], "ambiguous"),
        ] {
            let dir = TempDir::new(tag);
            let (mut ps, _phrase, dev) = phrase_store_enrols(&dir, names);
            let res = add_local_owner_device_key(&dir.0, &mut ps, "laptop", dev, |_ps, _obj| {
                panic!("must refuse before signing")
            });
            let err = match res {
                Err(e) => e.to_string(),
                Ok(_) => panic!("{tag}: owner add succeeded"),
            };
            assert!(err.contains(expected), "{tag}: {err}");
            assert!(!owner_device_key_path(&dir.0).exists(), "{tag}: wrote a key file");
            assert!(!ps.store().of_kind(Kind::CredAdd).any(|(_, s)| matches!(&s.object, Object::CredAdd { cred } if cred.held_on == Some(dev))), "{tag}: recorded a credential");
        }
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
        assert_eq!(offered.public().key.as_slice(), &added.public[..]);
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev2, until: None, name: Some("desk".into()) })).unwrap();
        let added = add_local_owner_device_key(&dir2.0, &mut ps, "desk", dev2, |_ps, obj| {
            Ok((first_kp.sign(obj, &crate::consent::test_support::consent(crate::consent::Way::Terminal))?, None))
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
        ps.insert_signed(&first_kp.sign(Object::CredAdd { cred: cred.clone() }, &crate::consent::test_support::consent(crate::consent::Way::Terminal)).unwrap()).unwrap();
        let state = |ps: &PersistentAccessStore| {
            let creds = collect_credentials(ps.store(), Some(&dev2), ps.local_state(), now_utc_secs());
            let c = creds.into_iter().find(|c| c.key == PublicKey::ed25519(new_pub)).expect("listed");
            (c.live, c.state)
        };
        assert_eq!(state(&ps), (false, "waiting for its own declaration"));
        assert!(own_declaration_due(ps.store(), ps.local_state(), &dev, &new_pub, now_utc_secs()).is_none());
        let obj = own_declaration_due(ps.store(), ps.local_state(), &dev2, &new_pub, now_utc_secs()).expect("due");
        assert_eq!(obj, Object::CredAdd { cred });
        ps.insert_signed(&Signed::sign(obj, PublicKey::ed25519(new_pub), |m| new_kp.sign(m).as_ref().to_vec())).unwrap();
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
                sign_with_owner_auth_for(&dir.0, ps, Some(&dev), obj, &auth, false, false, &verifier, None)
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
            sign_with_owner_auth_for(&dir.0, ps, self_dev, obj(), &auth, true, true, &OwnerVerifier::tunlion(), None)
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
        assert_eq!(kp.public().key.as_slice(), &public[..]);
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

    // ---- What `tunlion setup` makes: the primary-device key ----

    /// Which owner keys setup makes, over every input: this Mac's Touch ID
    /// key (rank 2) exactly where the chip and a person to touch it are,
    /// never a file key beside it, a file key (rank 1) only where asked and
    /// no Touch ID key is made, and each declared by the phrase (rank 3,
    /// above all of them) and, held here, by itself. No escalation: setup
    /// never makes a phrase, and nothing is declared above its declarer.
    #[test]
    fn setup_makes_the_touchid_key_and_never_a_file_key_beside_it() {
        use SetupKey::{GivenPasskey, OwnerKeyFile, TouchId};
        for chip in [false, true] {
            for person in [false, true] {
                for primary in [false, true] {
                    for given in [false, true] {
                        let at = format!("chip={chip} person={person} --primary-device={primary} --add-passkey={given}");
                        let ready = if chip { Ok(()) } else { Err(crate::touchid::Unready::NoHelperInBuild) };
                        let p = setup_keys(ready, person, primary, given);
                        let has = |k| p.keys.contains(&k);
                        assert_eq!(has(TouchId), chip && person, "{at}");
                        assert_eq!(has(OwnerKeyFile), primary && !(chip && person), "{at}");
                        assert!(!(has(TouchId) && has(OwnerKeyFile)), "a file key beside the Touch ID key: {at}");
                        assert_eq!(has(GivenPasskey), given, "{at}");
                        let want_none = match (chip, person) {
                            (true, true) => None,
                            (true, false) => Some(NoHardwareKey::NoPerson),
                            (false, _) => Some(NoHardwareKey::NoTouchId(crate::touchid::Unready::NoHelperInBuild)),
                        };
                        assert_eq!(p.no_hardware, want_none, "{at}");
                        let mut seen = p.keys.clone();
                        seen.dedup();
                        assert_eq!(seen.len(), p.keys.len(), "a key twice: {at}");
                        for k in &p.keys {
                            let rank = k.kind().rank();
                            assert_eq!(rank, if *k == OwnerKeyFile { 1 } else { 2 }, "{k:?} {at}");
                            assert_eq!(k.declared_by().first(), Some(&Declarer::Phrase), "{k:?} {at}");
                            assert!(CredKind::Phrase.rank() > rank, "declared above its declarer: {k:?} {at}");
                            assert_eq!(k.declared_by().contains(&Declarer::Itself), k.held_here(), "{k:?} {at}");
                            assert_eq!(k.held_here(), *k != GivenPasskey, "{k:?} {at}");
                        }
                    }
                }
            }
        }
    }

    /// A software P-256 key standing in for the Secure Enclave: the same
    /// signature path the helper's output goes through.
    struct SoftChip {
        kp: EcdsaKeyPair,
        public: [u8; 33],
        touches: usize,
        cancel: bool,
    }

    impl SoftChip {
        fn new(cancel: bool) -> SoftChip {
            let (kp, public) = gen_p256();
            SoftChip { kp, public, touches: 0, cancel }
        }
    }

    impl SetupChip for SoftChip {
        fn create(&mut self) -> Result<[u8; 33]> {
            Ok(self.public)
        }
        fn sign(&mut self, object: Object, verifier: &OwnerVerifier) -> Result<Signed> {
            self.touches += 1;
            if self.cancel {
                return Err(crate::policy::cancelled());
            }
            let public = self.public;
            crate::touchid::signed_object_with(&public, object, verifier, &mut touchid_signer(&self.kp))
        }
    }

    /// The owner's Mac at setup, as the fleet reset ran it (`setup
    /// --primary-device` at a terminal): the store ends with the phrase at
    /// rank 3 and this Mac's Touch ID key live at rank 2, held here, declared
    /// by the phrase and by itself, after one touch; no file key exists, and
    /// routine owner actions here are offered Touch ID. A cancelled touch
    /// records nothing and never falls back to a file key.
    #[test]
    fn setup_records_the_touchid_key_at_rank_2_with_one_touch() {
        let _cfg = crate::tests::scratch_config_dir("setup-touchid-one-touch");
        let dir = TempDir::new("setup-touchid");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let sk = phrase.signing_key();
        let genesis = sk.public_key();
        let sign = |m: &[u8]| sk.sign(m).to_vec();
        let mut chip = SoftChip::new(false);
        let public = chip.public;
        let plan = setup_keys(Ok(()), true, true, false);
        let mut n = 0;
        let rec = record_setup_keys(&dir.0, &mut ps, &|o| Ok(Signed::sign(o, genesis.clone(), &sign)), dev, &plan, false, None, &mut chip, &OwnerVerifier::tunlion(), false, &mut n)
            .unwrap();
        assert_eq!(rec.touchid, Some(public), "{rec:?}");
        assert!(rec.owner_device.is_none() && rec.touchid_failed.is_none(), "{rec:?}");
        assert_eq!(chip.touches, 1, "one touch");
        assert_eq!(n, 2, "the phrase's declaration and the key's own");

        let key = PublicKey { alg: Alg::P256, key: public.to_vec() };
        let creds = collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        let t = creds.iter().find(|c| c.key == key).expect("the Touch ID credential");
        assert_eq!((t.kind, t.rank, t.live, t.label.as_str()), (CredKind::Passkey, 2, true, "Touch ID"), "{}", t.state);
        assert_eq!(t.held_on.as_deref(), Some(device_id(&dev).as_str()));
        let p = creds.iter().find(|c| c.kind == CredKind::Phrase).expect("the phrase");
        assert_eq!((p.rank, p.live), (3, true));
        assert!(!creds.iter().any(|c| c.kind == CredKind::Device), "a file key beside the Touch ID key");
        assert!(!owner_device_key_path(&dir.0).exists(), "a key file was written");
        assert!(touchid_key_held(&ps, &dev, &public), "routine owner actions are not offered Touch ID");
        let declared_by = |signer: &PublicKey| {
            ps.store().iter().any(|(_, s)| matches!(&s.object, Object::CredAdd { cred } if cred.key == key) && &s.signer == signer)
        };
        assert!(declared_by(&genesis), "not declared by the phrase");
        assert!(declared_by(&key), "not declared by itself");
        assert!(rec.holds_owner_key());
        let lines = setup_key_lines(&plan, &rec).join("\n");
        assert!(lines.contains("Touch ID key added: ") && lines.contains("(rank 2, held on this Mac"), "{lines}");
        assert!(!lines.contains("owner key added") && !lines.contains("no Touch ID key was made"), "{lines}");

        // A cancelled touch: nothing recorded, no file key instead, and setup
        // says how to add the key.
        let dir = TempDir::new("setup-touchid-cancel");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let sk = phrase.signing_key();
        let sign = |m: &[u8]| sk.sign(m).to_vec();
        let before = ps.store().len();
        let mut chip = SoftChip::new(true);
        let mut n = 0;
        let rec = record_setup_keys(&dir.0, &mut ps, &|o| Ok(Signed::sign(o, sk.public_key(), &sign)), dev, &plan, false, None, &mut chip, &OwnerVerifier::tunlion(), false, &mut n)
            .unwrap();
        assert!(rec.touchid.is_none() && rec.owner_device.is_none(), "{rec:?}");
        assert!(rec.touchid_failed.as_deref().is_some_and(|w| w.contains("cancel")), "{rec:?}");
        assert_eq!((ps.store().len(), n), (before, 0), "a cancelled touch recorded something");
        assert!(!owner_device_key_path(&dir.0).exists());
        let lines = setup_key_lines(&plan, &rec).join("\n");
        assert!(lines.contains("no Touch ID key was made") && lines.contains("tunlion owner add --passkey"), "{lines}");
    }

    /// Where no Touch ID key can be made, `--primary-device` keeps its
    /// rank-1 file key, the chip is never touched, and setup says plainly
    /// that no hardware key was made.
    #[test]
    fn setup_without_a_chip_makes_the_file_key_and_says_no_hardware_key() {
        let _cfg = crate::tests::scratch_config_dir("setup-nochip-file-key");
        let dir = TempDir::new("setup-nochip");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let sk = phrase.signing_key();
        let sign = |m: &[u8]| sk.sign(m).to_vec();
        let mut chip = SoftChip::new(false);
        let plan = setup_keys(Err(crate::touchid::Unready::NoHelperInBuild), true, true, false);
        let mut n = 0;
        let rec = record_setup_keys(&dir.0, &mut ps, &|o| Ok(Signed::sign(o, sk.public_key(), &sign)), dev, &plan, false, None, &mut chip, &OwnerVerifier::tunlion(), false, &mut n)
            .unwrap();
        assert_eq!(chip.touches, 0);
        let file = rec.owner_device.expect("the file key");
        let creds = collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        let c = creds.iter().find(|c| c.key == PublicKey::ed25519(file)).unwrap();
        assert_eq!((c.kind, c.rank, c.live), (CredKind::Device, 1, true));
        assert!(!creds.iter().any(|c| c.kind == CredKind::Passkey));
        let lines = setup_key_lines(&plan, &rec).join("\n");
        assert!(
            lines.contains("no Touch ID key was made: this build carries no Touch ID helper")
                && lines.contains("(rank 1, a file on this device)"),
            "{lines}"
        );
        assert!(!lines.contains("chip"), "the check never looked at the hardware: {lines}");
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
            None,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("owner proof required in non-interactive mode"), "{e}");
        assert_eq!(ps.store().len(), before, "a non-interactive run signed something");

        // With the phrase piped in, the same run signs and records nothing new
        // by itself, as before.
        let auth = OwnerAuthArgs { phrase_file: Some("-".into()), ..OwnerAuthArgs::default() };
        assert!(local_passkey_add_signer(&auth).is_ok());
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
            |_, o, v, _c| crate::touchid::signed_object_with(&public, o, v, &mut sign),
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
            |_, _, _, _| {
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
            |_, _, _, _| panic!("a phrase-only operation signed with Touch ID"),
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
            |_, _, _, _| Err(anyhow::anyhow!("cancelled, nothing signed")),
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
    /// `pending confirm --json` from the desktop window (no terminal, no
    /// `--yes`) takes the owner unlock instead of refusing for want of
    /// `--yes`; on a device whose only owner key is the rank-1 file, the
    /// unlock refuses and signs nothing: the file key is never unlocked into
    /// a rank-2 confirmation. The queue and the store stay as they were.
    #[tokio::test]
    async fn pending_confirm_unattended_unlocks_rank_2_only_never_the_file_key() {
        let _cfg = crate::tests::scratch_config_dir("confirm-unlock-rank2");
        let dir = TempDir::new("confirm-unlock");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let file = add_with_phrase(&dir, &mut ps, &phrase, dev);
        let creds = collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs());
        assert!(creds.iter().any(|c| c.live && c.rank == 1 && c.key == PublicKey::ed25519(file)), "a live rank-1 file key here");
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        ps.mark_setup_complete_and_activate(&dev).unwrap();
        let before = ps.store().len();
        drop(ps);
        let entry = build_pending_entry(&Object::Enrol { device: [5u8; 32], until: None, name: Some("box".into()) }, dev, Some("laptop".into())).unwrap();
        save_pending_entries(&dir.0, std::slice::from_ref(&entry)).unwrap();
        let plan = build_batch_plan(std::slice::from_ref(&entry), &dev).unwrap();

        let e = crate::owner_ceremony::confirm_queue(&dir.0, &plan, &OwnerAuthArgs::default(), &OwnerVerifier::tunlion(), false, false, dev)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains(OWNER_UNLOCK_NEEDED), "{e:#}");
        let ps = PersistentAccessStore::open(&dir.0).unwrap();
        assert_eq!(ps.store().len(), before, "the file key signed a confirmation");
        assert_eq!(load_pending_entries(&dir.0).unwrap().len(), 1, "the queue changed");
    }

    /// `devices rename` and `set name` without a terminal and without
    /// `--yes` (the desktop) take the owner unlock; on a device whose only
    /// owner key is the rank-1 file, with no phone to ask, there is nothing
    /// for the unlock to use, so the rename queues for `pending confirm` at
    /// the terminal and signs nothing: the file key never signs unattended.
    /// `--yes` queues as every owner action does; a terminal signs.
    #[test]
    fn a_rename_without_a_terminal_unlocks_or_queues_never_the_file_key() {
        use crate::owner_sign::{mode_unlock, unlock_or_queue, Mode};
        let _cfg = crate::tests::scratch_config_dir("rename-unlock");
        let dir = TempDir::new("rename-unlock");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        add_with_phrase(&dir, &mut ps, &phrase, dev);
        let object = filament_peerloop::owner_plan::rename_object(ps.store(), &Default::default(), dev, "mac", now_utc_secs()).unwrap();
        let reachable = unattended_unlock_reachable(&dir.0, &ps, &dev, &object);
        assert!(!reachable, "no phone and no Touch ID key here, only the file key");
        let auth = OwnerAuthArgs::default();
        let rename = |can_prompt: bool, yes: bool, reachable: bool| unlock_or_queue(mode_unlock(can_prompt, yes, &auth).unwrap(), reachable);
        assert_eq!(rename(false, false, true), Mode::Unlock, "the desktop asks the phone, then Touch ID");
        assert_eq!(rename(false, false, reachable), Mode::Queue, "nothing to unlock here: queued, not signed");
        assert_eq!(rename(true, false, reachable), Mode::Sign, "a person at the terminal signs");
        for (can_prompt, r) in [(false, true), (false, false), (true, true), (true, false)] {
            assert_eq!(rename(can_prompt, true, r), Mode::Queue, "--yes never signs (set name --yes and devices rename --yes alike)");
        }
    }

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
        assert!(!touchid_key_held(&ps, &dev, &public), "offered before it is a credential");
        ps.insert_signed(&sign_phrase(&phrase, touchid_credential(&public, "Touch ID", dev))).unwrap();
        assert!(touchid_key_held(&ps, &dev, &public));
        assert!(touchid_key_kept(&creds(&ps), &public).is_some_and(|c| c.live));
        // The same key declared held on another device is not offered here.
        let (_k, other) = gen_ed();
        let (_, other_public) = gen_p256();
        ps.insert_signed(&sign_phrase(&phrase, touchid_credential(&other_public, "elsewhere", other))).unwrap();
        assert!(!touchid_key_held(&ps, &dev, &other_public), "offered a key held elsewhere");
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
        assert!(!touchid_key_held(&ps, &dev, &public));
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
        assert!(touchid_key_held(&ps, &dev, &public));
    }

    /// A passkey approves adding another passkey here exactly as every
    /// device's engine and store accept it (one rule,
    /// `tunlion_access::may_add`); the owner key in a file approves owner keys
    /// only, and the store refuses what the CLI refuses.
    #[test]
    fn a_passkey_approves_adding_a_passkey_as_every_verifier_accepts() {
        let dir = TempDir::new("passkey-adds-passkey");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let verifier = OwnerVerifier::tunlion();
        let p256 = |public: &[u8; 33]| PublicKey { alg: Alg::P256, key: public.to_vec() };
        let live = |ps: &PersistentAccessStore, key: &PublicKey| {
            collect_credentials(ps.store(), Some(&dev), ps.local_state(), now_utc_secs()).iter().any(|c| c.key == *key && c.live)
        };
        // The first passkey: approved by the phrase, declared by itself.
        let (a_kp, a_pub) = gen_p256();
        let a_add = touchid_credential(&a_pub, "first", dev);
        ps.insert_signed(&sign_phrase(&phrase, a_add.clone())).unwrap();
        let mut sign_a = touchid_signer(&a_kp);
        ps.insert_signed(&crate::touchid::signed_object_with(&a_pub, a_add, &verifier, &mut sign_a).unwrap()).unwrap();
        assert!(live(&ps, &p256(&a_pub)));
        // The second passkey, approved by the first.
        let (n_kp, n_pub) = gen_p256();
        let n_add = touchid_credential(&n_pub, "second", dev);
        let by_a = crate::touchid::signed_object_with(&a_pub, n_add.clone(), &verifier, &mut sign_a).unwrap();
        assert!(require_may_add(&ps, &by_a, CredKind::Passkey).is_ok(), "the CLI refuses a passkey add every verifier accepts");
        ps.insert_signed(&by_a).unwrap();
        let mut sign_n = touchid_signer(&n_kp);
        ps.insert_signed(&crate::touchid::signed_object_with(&n_pub, n_add, &verifier, &mut sign_n).unwrap()).unwrap();
        assert!(live(&ps, &p256(&n_pub)), "the engine does not count the passkey a passkey added");
        // The owner key in a file adds owner keys, never a passkey.
        let (ok_kp, ok_pub) = gen_ed();
        let ok_add = Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(ok_pub), label: "file".into(), held_on: Some(dev) },
        };
        ps.insert_signed(&sign_phrase(&phrase, ok_add.clone())).unwrap();
        let by_ok = |obj: Object| Signed::sign(obj, PublicKey::ed25519(ok_pub), |m| ok_kp.sign(m).as_ref().to_vec());
        ps.insert_signed(&by_ok(ok_add)).unwrap();
        assert!(live(&ps, &PublicKey::ed25519(ok_pub)));
        let (_t_kp, t_pub) = gen_p256();
        let passkey_by_ok = by_ok(touchid_credential(&t_pub, "third", dev));
        assert!(require_may_add(&ps, &passkey_by_ok, CredKind::Passkey).is_err(), "an owner key approved a passkey");
        assert!(ps.insert_signed(&passkey_by_ok).is_err(), "the store took a passkey an owner key added");
        let (_d_kp, d_pub) = gen_ed();
        let device_by_ok = by_ok(Object::CredAdd {
            cred: Credential { kind: CredKind::Device, key: PublicKey::ed25519(d_pub), label: "d".into(), held_on: Some(dev) },
        });
        assert!(require_may_add(&ps, &device_by_ok, CredKind::Device).is_ok(), "an owner key may add an owner key");
        // A signer that is not live approves nothing.
        ps.insert_signed(&sign_phrase(&phrase, Object::CredRm { key: p256(&a_pub), keep: vec![] })).unwrap();
        let (_u_kp, u_pub) = gen_p256();
        let by_removed = crate::touchid::signed_object_with(&a_pub, touchid_credential(&u_pub, "u", dev), &verifier, &mut sign_a).unwrap();
        assert!(require_may_add(&ps, &by_removed, CredKind::Passkey).is_err(), "a removed passkey approved an add");
    }

    /// Creating a key here is a credential add: a signer that may add a
    /// passkey approves it (a passkey or the phrase), and the owner key in a
    /// file is refused before anything is created.
    #[test]
    fn adding_the_touchid_key_takes_a_signer_that_may_add_a_passkey() {
        assert!(local_passkey_add_signer(&OwnerAuthArgs::default()).is_ok());
        assert!(local_passkey_add_signer(&OwnerAuthArgs { phrase_file: Some("-".into()), ..OwnerAuthArgs::default() }).is_ok());
        for (assertion, challenge) in [(true, false), (false, true)] {
            let auth = OwnerAuthArgs {
                assertion_file: assertion.then(|| PathBuf::from("a.json")),
                challenge,
                ..OwnerAuthArgs::default()
            };
            assert!(local_passkey_add_signer(&auth).is_ok(), "a passkey may approve a passkey");
        }
        let e = local_passkey_add_signer(&OwnerAuthArgs { owner_device: true, ..OwnerAuthArgs::default() }).unwrap_err();
        assert!(e.to_string().contains("needs a passkey or the recovery phrase"), "{e}");
    }

    /// What the engine serves from this store: `(name, port)` of `dev`.
    fn served_of(ps: &PersistentAccessStore, dev: &[u8; 32]) -> Vec<(String, u16)> {
        filament_peerloop::access_gate::services_in(ps.store(), ps.local_state(), dev, now_utc_secs())
            .into_iter()
            .filter(|s| s.device == *dev)
            .map(|s| (s.name, s.port))
            .collect()
    }

    fn reach_named(ps: &PersistentAccessStore, dev: &[u8; 32], who: [u8; 32], name: &str) -> bool {
        let ask = tunlion_access::Ask::Connect(tunlion_access::Service::Named(name.into()));
        filament_peerloop::access_gate::decide_in(ps.store(), ps.local_state(), dev, &who, &ask, now_utc_secs()).allowed
    }

    /// A mesh of this device, alice and bob, set up and explicit-only.
    fn share_store(tag: &str) -> (TempDir, PersistentAccessStore, Ed25519KeyPair, [u8; 32], [u8; 32], [u8; 32]) {
        let dir = TempDir::new(tag);
        let phrase = RecoveryPhrase::generate().unwrap();
        let owner_pk = phrase.signing_key().public_key();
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
        ps.record_heard(now_utc_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&self_dev).unwrap();
        ps.update_local_settings(|ls| ls.explicit_only = Some(true)).unwrap();
        (dir, ps, self_kp, self_dev, alice, bob)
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
        let served = |ps: &PersistentAccessStore| {
            let me = device_id(&self_dev);
            let b = bridge_store(ps.store(), Some(&self_dev), ps.local_state(), BTreeMap::new(), BTreeMap::new(), Vec::new(), 100);
            let eng = Engine::new(&b.objects, &b.local, &b.world, 100);
            eng.services().iter().filter(|(d, _, _)| *d == me).map(|(_, n, p)| (n.clone(), *p)).collect::<Vec<_>>()
        };

        share_in_store(&mut ps, self_dev, sign, 9090, "metrics", &alice_only).unwrap();
        assert!(reach(&ps, alice), "the named peer reaches the share");
        assert!(!reach(&ps, bob), "a member it does not name does not");

        share_in_store(&mut ps, self_dev, sign, 9090, "metrics", &[Grantee::All]).unwrap();
        assert!(reach(&ps, alice) && reach(&ps, bob), "no --peer shares with every member");

        share_in_store(&mut ps, self_dev, sign, 9090, "metrics", &alice_only).unwrap();
        assert!(reach(&ps, alice));
        assert!(!reach(&ps, bob), "narrowing the share revokes the wider grant");

        assert!(unshare_in_store(&mut ps, self_dev, sign, 9090).unwrap() >= 2);
        assert!(!reach(&ps, alice), "unexpose revokes the share");
        assert_eq!(served(&ps), vec![], "and its name resolves nowhere");

        share_in_store(&mut ps, self_dev, sign, 9090, "metrics", &alice_only).unwrap();
        assert!(reach(&ps, alice), "exposing again after unexpose shares again");
        assert!(!reach(&ps, bob));
        assert_eq!(served(&ps), vec![("metrics".to_string(), 9090)]);
    }

    /// A revoke from a device with no say over a share (here its grantee,
    /// who sees the publish and the grant) changes nothing the share writer
    /// reads: a stop still retracts the publish and the grant, and the name
    /// stops being served.
    #[test]
    fn a_grantees_revokes_do_not_stop_a_stop() {
        let dir = TempDir::new("share-foreign-revoke");
        let phrase = RecoveryPhrase::generate().unwrap();
        let owner_pk = phrase.signing_key().public_key();
        let (self_kp, self_dev) = gen_ed();
        let (alice_kp, alice) = gen_ed();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&owner_pk)).unwrap();
        let genesis = Object::Genesis {
            cred: Credential { kind: CredKind::Phrase, key: owner_pk.clone(), label: "phrase".into(), held_on: None },
        };
        ps.insert_signed(&sign_phrase(&phrase, genesis)).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        for d in [self_dev, alice] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        ps.record_heard(now_utc_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&self_dev).unwrap();
        ps.update_local_settings(|ls| ls.explicit_only = Some(true)).unwrap();
        let sign = |m: &[u8]| self_kp.sign(m).as_ref().to_vec();
        share_in_store(&mut ps, self_dev, sign, 8096, "jellyfin", &[Grantee::Device(alice)]).unwrap();
        let named: Vec<Hash> = ps
            .store()
            .iter()
            .filter(|(_, s)| matches!(&s.object, Object::Publish { .. } | Object::Grant(_)))
            .map(|(h, _)| *h)
            .collect();
        assert_eq!(named.len(), 2);
        for h in named {
            let by_alice = Signed::sign(Object::Revoke { grant: h }, PublicKey::ed25519(alice), |m| alice_kp.sign(m).as_ref().to_vec());
            ps.insert_signed(&by_alice).unwrap();
        }
        assert_eq!(served_of(&ps, &self_dev), vec![("jellyfin".to_string(), 8096)], "her revokes count for nothing");
        assert!(reach_named(&ps, &self_dev, alice, "jellyfin"));
        assert_eq!(unshare_in_store(&mut ps, self_dev, sign, 8096).unwrap(), 2, "the stop retracts the publish and the grant");
        assert!(served_of(&ps, &self_dev).is_empty(), "the name is no longer served");
        assert!(!reach_named(&ps, &self_dev, alice, "jellyfin"));
    }

    /// A rename moves the share: the new name is served on the port, the old
    /// one nowhere, and every grant follows it (a rename back too).
    #[test]
    fn a_rename_keeps_the_port_and_its_grants() {
        let (_dir, mut ps, self_kp, self_dev, alice, bob) = share_store("rename");
        let sign = |m: &[u8]| self_kp.sign(m).as_ref().to_vec();
        let alice_only = [Grantee::Device(alice)];
        share_in_store(&mut ps, self_dev, sign, 8096, "port-8096", &alice_only).unwrap();
        for name in ["jellyfin", "media", "jellyfin"] {
            let keep = share_audience(&ps, &self_dev, 8096);
            assert_eq!(keep, alice_only.to_vec());
            share_in_store(&mut ps, self_dev, sign, 8096, name, &keep).unwrap();
            assert_eq!(served_of(&ps, &self_dev), vec![(name.to_string(), 8096)], "{name}");
            assert!(reach_named(&ps, &self_dev, alice, name), "the grant followed the rename to {name}");
            assert!(!reach_named(&ps, &self_dev, bob, name));
        }
        // One name per port, one port per name on a device.
        let e = share_in_store(&mut ps, self_dev, sign, 9000, "jellyfin", &alice_only).unwrap_err().to_string();
        assert_eq!(e, "This device already shares port 8096 as jellyfin: pick another name for port 9000.");
    }

    /// A revoke signed by a device with no say over a grant counts nowhere:
    /// the grantee revoking its own grant does not stop `unexpose` from
    /// ending it (the engine's rule for whose revoke counts, here too).
    #[test]
    fn a_revoke_by_the_grantee_does_not_stop_unexpose() {
        let dir = TempDir::new("share-foreign-revoke");
        let phrase = RecoveryPhrase::generate().unwrap();
        let owner_pk = phrase.signing_key().public_key();
        let (self_kp, self_dev) = gen_ed();
        let (alice_kp, alice) = gen_ed();
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&owner_pk)).unwrap();
        let genesis = Object::Genesis {
            cred: Credential { kind: CredKind::Phrase, key: owner_pk.clone(), label: "phrase".into(), held_on: None },
        };
        ps.insert_signed(&sign_phrase(&phrase, genesis)).unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Mesh { window: 86_400, until: None })).unwrap();
        for d in [self_dev, alice] {
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None, name: None })).unwrap();
        }
        ps.record_heard(100).unwrap();
        ps.mark_setup_complete_and_activate(&self_dev).unwrap();
        ps.update_local_settings(|ls| ls.explicit_only = Some(true)).unwrap();
        let sign = |m: &[u8]| self_kp.sign(m).as_ref().to_vec();
        let reach = |ps: &PersistentAccessStore| {
            let me = device_id(&self_dev);
            let listening = [(me.clone(), tunlion_access::Ports::Any)].into_iter().collect();
            let b = bridge_store(ps.store(), Some(&self_dev), ps.local_state(), listening, BTreeMap::new(), Vec::new(), 100);
            let eng = Engine::new(&b.objects, &b.local, &b.world, 100);
            eng.decide(&me, &device_id(&alice), &tunlion_access::Ask::Connect(tunlion_access::Service::Loopback(9090))).0
        };
        share_in_store(&mut ps, self_dev, sign, 9090, "port-9090", &[Grantee::Device(alice)]).unwrap();
        assert!(reach(&ps));
        // Alice signs a revoke of her own grant: it counts for nothing.
        let grant = ps
            .store()
            .of_kind(Kind::Grant)
            .find_map(|(h, s)| matches!(&s.object, Object::Grant(g) if g.from == Grantee::Device(alice)).then_some(*h))
            .unwrap();
        let by_alice = Signed::sign(Object::Revoke { grant }, PublicKey::ed25519(alice), |m| alice_kp.sign(m).as_ref().to_vec());
        ps.insert_signed(&by_alice).unwrap();
        assert!(reach(&ps), "a grantee's revoke does not end the grant");
        assert_eq!(unshare_in_store(&mut ps, self_dev, sign, 9090).unwrap(), 2, "unexpose still revokes it (the grant and the publish)");
        assert!(!reach(&ps), "and the share ends");
    }

}

#[cfg(test)]
mod no_legacy_migration_tests {
    /// `expose` and `unexpose` write the share to the access store, or refuse:
    /// with no store there is no later `setup` that reads expose.json.
    #[test]
    fn a_share_without_an_access_store_is_refused() {
        let _cfg = crate::tests::scratch_config_dir("share_without_store");
        let e = match super::open_store_for_share() {
            Ok(_) => panic!("a share opened with no access store"),
            Err(e) => e.to_string(),
        };
        assert!(e.contains("tunlion setup"), "{e}");
    }

    /// `setup` reads no legacy config: no expose.json, no advertised routes
    /// turned into grants, no explicit-only setting.
    #[test]
    fn setup_migrates_no_legacy_config() {
        let prod = tunlion_source_scan::production(&tunlion_source_scan::source!("owner_proof.rs"));
        for needle in ["expose::load(", "advertised_prefixes(", "\"explicit-only\"", "fn migrate_legacy_config_into_store", "struct MigrationSummary"] {
            assert!(!prod.contains(needle), "setup still carries {needle}");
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
