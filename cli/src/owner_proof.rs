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
use tunlion_access::{Engine, Signer as AccessSigner};
use tunlion_objects::{
    Alg, BatchItem, CredKind, Credential, DeviceKey, Grant, GrantVerb, Grantee, Hash, Inserted,
    Kind, Object, Prefix, PublicKey, Signed, Store, Target, Verb, cbor, owner_fingerprint,
};
use tunlion_owner_proof::phrase::RecoveryPhrase;
use tunlion_owner_proof::webauthn::{self, Assertion, RelyingParty, UserCheck};
use tunlion_owner_proof::{OwnerVerifier, batch, challenge};
use zeroize::Zeroizing;

use crate::cli_def::{OwnerAction, OwnerAuthArgs, PendingAction, PendingAddAction};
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

pub(crate) fn describe_object(obj: &Object) -> String {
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
        Object::CredRm { key } => format!("remove credential {}", cred_id(key)),
        // The full key: the person confirming compares it with the joining
        // device's own screen.
        Object::Enrol { device, until } => format!("enrol {} ({})", device_id(device), fmt_until(*until)),
        Object::Remove { device } => format!("remove device {}", short_dev(device)),
        Object::Freeze { device } => format!("freeze {}", short_dev(device)),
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
        Object::Revoke { grant } => format!("revoke grant {}", short_hash(grant)),
        Object::Never { device, verb } => {
            let v = match verb {
                Verb::Files => "files",
                Verb::Folders => "folders",
                Verb::Shell => "shell",
            };
            format!("never {v} on {}", short_dev(device))
        }
        Object::Exception { device, subject, verb, until } => {
            let v = match verb {
                Verb::Files => "files",
                Verb::Folders => "folders",
                Verb::Shell => "shell",
            };
            format!(
                "exception {v} on {} for {} until {until}",
                short_dev(device),
                short_dev(subject)
            )
        }
        Object::AuthKey { key_id, groups, uses, expires, ephemeral, .. } => format!(
            "create auth key {} (groups [{}], uses {:?}, expires {expires}, ephemeral={ephemeral})",
            hex::encode(key_id),
            groups.join(","),
            uses
        ),
        Object::KeyRevoke { key_id, at } => {
            format!("revoke auth key {} at {at}", hex::encode(key_id))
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
    Ok(if auth.require_uv {
        OwnerVerifier::requiring_verification(rp)
    } else {
        OwnerVerifier::new(rp)
    })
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
    let engine = Engine::new(&b.objects, &b.local, &b.world, now.min(i64::MAX as u64) as i64);

    let mut explicitly_removed: BTreeSet<PublicKey> = BTreeSet::new();
    for (_, s) in store.of_kind(Kind::CredRm) {
        if let Object::CredRm { key } = &s.object {
            explicitly_removed.insert(key.clone());
        }
    }

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (_, s) in store.iter() {
        let cred = match &s.object {
            Object::Genesis { cred } | Object::CredAdd { cred } => cred,
            _ => continue,
        };
        if !seen.insert(cred.key.clone()) {
            continue;
        }
        let cid = cred_id(&cred.key);
        let live = engine.cred_ok(&AccessSigner::Credential(cid));
        let removed = !live && explicitly_removed.contains(&cred.key);
        out.push(CredentialSummary {
            kind: cred.kind,
            rank: cred.kind.rank(),
            label: cred.label.clone(),
            key_hex: hex::encode(&cred.key.key),
            alg: match cred.key.alg {
                Alg::Ed25519 => "ed25519",
                Alg::P256 => "p256",
            },
            held_on: cred.held_on.as_ref().map(device_id),
            key: cred.key.clone(),
            live,
            removed,
        });
    }
    out
}

pub(crate) fn phrase_removal_allowed(creds: &[CredentialSummary]) -> bool {
    creds.iter().any(|c| c.live && c.kind == CredKind::Passkey)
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
    if signer.rank < 2 {
        return Err(err(
            ExitKind::Denied,
            "an owner-device key (rank 1) cannot remove owner credentials; sign with a passkey or recovery phrase (rank 2)",
        ));
    }
    if signer_key == target_key {
        return Err(err(
            ExitKind::Denied,
            "a credential cannot remove itself; sign with another rank-2 owner key",
        ));
    }
    if target.kind == CredKind::Phrase && !phrase_removal_allowed(&creds) {
        return Err(err(
            ExitKind::Denied,
            "cannot remove the recovery phrase until at least one passkey exists",
        ));
    }
    if target.rank == 2 {
        let remaining_rank2 = creds
            .iter()
            .filter(|c| c.live && c.rank == 2 && &c.key != target_key)
            .count();
        if remaining_rank2 == 0 {
            return Err(err(
                ExitKind::Denied,
                "cannot remove the last rank-2 owner credential",
            ));
        }
    }
    Ok(())
}

fn parse_grantee(s: &str) -> Result<Grantee> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("all") || s.eq_ignore_ascii_case("everyone") {
        return Ok(Grantee::All);
    }
    if let Some(name) = s.strip_prefix("group:") {
        if name.is_empty() {
            bail_usage!("group grantee needs a name: group:<name>");
        }
        return Ok(Grantee::Group(name.to_string()));
    }
    if let Some(h) = s.strip_prefix("mesh:") {
        return Ok(Grantee::Mesh(decode_hex_32(h, "mesh hash")?));
    }
    let hex_part = s.strip_prefix("device:").unwrap_or(s);
    Ok(Grantee::Device(decode_hex_32(hex_part, "grantee device_key")?))
}

fn parse_grant_verb(s: &str) -> Result<GrantVerb> {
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

fn parse_target(s: &str) -> Result<Target> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("all") {
        return Ok(Target::All);
    }
    if let Some(name) = s.strip_prefix("group:") {
        if name.is_empty() {
            bail_usage!("group target needs a name: group:<name>");
        }
        return Ok(Target::Group(name.to_string()));
    }
    if let Some(name) = s.strip_prefix("svcgroup:") {
        if name.is_empty() {
            bail_usage!("service group target needs a name: svcgroup:<name>");
        }
        return Ok(Target::ServiceGroup(name.to_string()));
    }
    if let Some(rest) = s.strip_prefix("service:") {
        let (dk_s, svc) = rest
            .split_once(':')
            .ok_or_else(|| err(ExitKind::Usage, "service target needs service:<device_hex>:<service>"))?;
        if svc.is_empty() {
            bail_usage!("service target needs a service name");
        }
        return Ok(Target::Service(decode_hex_32(dk_s, "target device_key")?, svc.to_string()));
    }
    let hex_part = s.strip_prefix("device:").unwrap_or(s);
    Ok(Target::Device(decode_hex_32(hex_part, "target device_key")?))
}

fn parse_use_verb(s: &str) -> Result<Verb> {
    match s.trim().to_ascii_lowercase().as_str() {
        "files" => Ok(Verb::Files),
        "folders" => Ok(Verb::Folders),
        "shell" => Ok(Verb::Shell),
        other => bail_usage!("unknown verb '{other}': expected files, folders, or shell"),
    }
}

pub(crate) fn build_pending_object(action: &PendingAddAction) -> Result<Object> {
    match action {
        PendingAddAction::Grant { from, verb, target, until } => Ok(Object::Grant(Grant {
            intro: None,
            from: parse_grantee(from)?,
            verb: parse_grant_verb(verb)?,
            target: parse_target(target)?,
            until: *until,
        })),
        PendingAddAction::Tag { device_key, group } => {
            if group.trim().is_empty() {
                bail_usage!("group name cannot be empty");
            }
            Ok(Object::Tag {
                device: decode_hex_32(device_key, "device_key")?,
                group: group.trim().to_string(),
            })
        }
        PendingAddAction::Enrol { device_key, until } => Ok(Object::Enrol {
            device: decode_hex_32(device_key, "device_key")?,
            until: *until,
        }),
        PendingAddAction::Freeze { device_key } => {
            Ok(Object::Freeze { device: decode_hex_32(device_key, "device_key")? })
        }
        PendingAddAction::Never { device_key, verb } => Ok(Object::Never {
            device: decode_hex_32(device_key, "device_key")?,
            verb: parse_use_verb(verb)?,
        }),
        PendingAddAction::Revoke { grant_hash } => {
            Ok(Object::Revoke { grant: decode_hex_32(grant_hash, "grant_hash")? })
        }
        PendingAddAction::Object { kind, body_cbor_hex } => {
            let k = Kind::parse(kind.trim())
                .ok_or_else(|| err(ExitKind::Usage, format!("unknown object kind '{}'", kind)))?;
            batch::batchable(k).map_err(|e| err(ExitKind::Denied, e.to_string()))?;
            let raw = hex::decode(body_cbor_hex.trim()).context("invalid body CBOR hex")?;
            let val = cbor::decode(&raw)
                .map_err(|r| err(ExitKind::Usage, format!("invalid CBOR body: {}", r.as_str())))?;
            if cbor::encode(&val) != raw {
                bail_usage!("body CBOR is not canonical");
            }
            Object::from_body(k, &val)
                .map_err(|r| err(ExitKind::Usage, format!("invalid {} body: {}", k.name(), r.as_str())))
        }
    }
}

// ---- Imperative Shell: Paths & Storage Helpers ------------------------------

fn access_dir(config_dir: &Path) -> PathBuf {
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

/// An owner-proof grant names its subject's key and no introduction, so it
/// counts only for a member of the mesh (enrolled, or joined by key). Refuse
/// one for any other device before it is queued, with the paths that do work:
/// the device asks and the request is approved here (which grants under its
/// pairing), or it is paired again with what it may do. An enrolment queued
/// in the same batch makes it a member.
fn refuse_grant_to_outsider(config_dir: &Path, subject: &[u8; 32]) -> Result<()> {
    let enrolled_pending = load_pending_entries(config_dir)?.iter().any(|e| {
        e.kind == "enrol"
            && hex::decode(&e.body_cbor_hex)
                .ok()
                .and_then(|raw| cbor::decode(&raw).ok())
                .and_then(|v| Object::from_body(Kind::Enrol, &v).ok())
                .is_some_and(|o| matches!(o, Object::Enrol { device, .. } if device == *subject))
    });
    if enrolled_pending {
        return Ok(());
    }
    let member = PersistentAccessStore::has_files(config_dir)
        && PersistentAccessStore::open(config_dir).is_ok_and(|ps| {
            let me = crate::overlay::overlay_pubkey_bytes().ok();
            filament_peerloop::access_store::member_keys(ps.store(), me.as_ref(), ps.local_state(), crate::identity::now_secs())
                .contains(subject)
        });
    if member {
        return Ok(());
    }
    Err(err(
        ExitKind::Denied,
        format!(
            "device:{} is not a member of this mesh, so an owner-proof grant to it would rest on no introduction and allow nothing. \
             For a device paired with this one (a browser, or someone else's device), have it ask and approve the request here \
             (`tunlion requests approve <id>`), or pair it again with what it may do (`tunlion add --for person --allow transfer,shell`). \
             To make it one of your devices, queue `tunlion pending add enrol {}` first.",
            hex::encode(subject),
            hex::encode(subject)
        ),
    ))
}

fn load_pending_entries(config_dir: &Path) -> Result<Vec<PendingEntry>> {
    let path = pending_path(config_dir);
    match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("corrupt pending queue {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn save_pending_entries(config_dir: &Path, entries: &[PendingEntry]) -> Result<()> {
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
        .map_err(|_| anyhow!("generate owner-device keypair"))?;
    let pkcs8_bytes = Zeroizing::new(pkcs8.as_ref().to_vec());
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
        .map_err(|_| anyhow!("parse generated owner-device key"))?;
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

type OwnerSigned = (Signed, Option<(String, u32)>);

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
/// offered the new key), record it, and only then write the key file.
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
                    "the key file {} holds the key of live owner credential '{}' ({}); remove that credential first with `tunlion owner remove {hex}`",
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
    let signed = sign(&*ps, obj)?;
    ps.insert_signed(&signed.0).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    let key_file = write_owner_device_key_file(config_dir, &pkcs8).with_context(|| {
        format!(
            "owner-device key {} was added but its key file could not be written; remove it with `tunlion owner remove {}`",
            &hex::encode(pub_bytes)[..16],
            hex::encode(pub_bytes)
        )
    });
    Ok(LocalKeyAdd { signed, public: pub_bytes, key_file })
}

fn load_owner_device_key(config_dir: &Path) -> Result<Ed25519KeyPair> {
    let path = owner_device_key_path(config_dir);
    let raw = Zeroizing::new(
        std::fs::read(&path)
            .with_context(|| format!("owner-device key not found at {}", path.display()))?,
    );
    Ed25519KeyPair::from_pkcs8(&raw)
        .map_err(|_| anyhow!("corrupt owner-device key at {}", path.display()))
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

fn read_phrase_input(source: &str) -> Result<RecoveryPhrase> {
    phrase_source_stdin_only(source).map_err(|e| err(ExitKind::Usage, e))?;
    let mut s = String::new();
    std::io::stdin()
        .read_to_string(&mut s)
        .context("read recovery phrase from stdin")?;
    let raw = Zeroizing::new(s);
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

fn confirm_yes_no(prompt: &str, default_yes: bool) -> Result<bool> {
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

fn signing_bytes_for(object: &Object, signer: &PublicKey) -> Vec<u8> {
    Signed::sign(object.clone(), signer.clone(), |_| Vec::new()).signing_bytes()
}

/// `tunlion owner add-passkey` with no key, on a Mac: create this Mac's
/// Touch ID key, prove it signs here (one Touch ID), write its file, then
/// add it as a rank-2 passkey with rank-2 proof. The key file is written
/// before the credential exists; until then it is never offered.
async fn add_touchid_key(
    config_dir: &Path,
    mut ps: PersistentAccessStore,
    label: Option<String>,
    auth: &OwnerAuthArgs,
    verifier: &OwnerVerifier,
    json_output: bool,
) -> Result<()> {
    use crate::touchid::Outcome;
    let helper = crate::touchid::system_helper().map_err(|why| {
        err(
            ExitKind::Usage,
            format!("cannot create a Touch ID key here: {why}. To add a passkey or security key, pass its public key: `tunlion owner add-passkey <HEX>`"),
        )
    })?;
    let existing = load_touchid_key_or_set_aside(config_dir)?;
    if let Some(existing) = &existing {
        if crate::touchid::offerable(Some(existing), &live_passkey_keys(&ps)).is_some() {
            return Err(err(
                ExitKind::Denied,
                format!(
                    "this Mac already has a Touch ID owner key ({}); remove it first with `tunlion owner remove {}`",
                    &existing.public_key[..16],
                    existing.public_key
                ),
            ));
        }
    }
    if auth.challenge {
        bail_usage!("--challenge needs the passkey's public key: `tunlion owner add-passkey <HEX> --challenge`");
    }
    ui::say("  Creating this Mac's Touch ID key; confirm with Touch ID once to check it works.");
    let key = match crate::touchid::create_key(&helper, now_utc_secs(), "add this Mac's Touch ID owner key")? {
        Outcome::Done(k) => k,
        Outcome::Cancelled => bail!("cancelled; no key was added"),
        Outcome::Unusable(why) => return Err(err(ExitKind::Denied, format!("cannot create a Touch ID key here: {why}"))),
    };
    if let Some(old) = &existing {
        let kept = crate::touchid::set_aside(config_dir, &old.created.to_string())?;
        ui::say(&format!("  The earlier Touch ID key file is kept as {}", kept.display()));
    }
    crate::touchid::save_key(config_dir, &key)?;
    let pk_bytes = key.public_key_bytes()?;
    let label = label.unwrap_or_else(|| format!("{} (Touch ID)", crate::display_name()));
    let obj = Object::CredAdd {
        cred: Credential {
            kind: CredKind::Passkey,
            key: PublicKey { alg: Alg::P256, key: pk_bytes.to_vec() },
            label: label.clone(),
            held_on: None,
        },
    };
    let (signed, counter_upd) = sign_with_owner_auth(config_dir, &ps, obj, auth, false, verifier)?;
    ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
    persist_counter_update(config_dir, counter_upd)?;
    let _ = crate::ctl::try_access_sync().await;
    if json_output {
        ui::json_out(&json!({
            "ok": true,
            "action": "add-passkey",
            "object_hash": hash_id(&signed.hash()),
            "label": label,
            "public_key": key.public_key,
            "touch_id": true,
        }));
    } else {
        ui::say(&format!(
            "{} Added this Mac's Touch ID key '{}' ({})",
            ui::paint(ui::Tone::Ok, "ok"),
            label,
            &key.public_key[..16]
        ));
    }
    Ok(())
}

/// The ways an interactive owner prompt offers, in order: this device's
/// Touch ID key (rank 2), its owner-device key (rank 1, where allowed), and
/// the recovery phrase last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerAuthMethod {
    TouchId,
    OwnerDevice,
    Phrase,
}

pub(crate) fn interactive_methods(touchid_live: bool, owner_device_offered: bool) -> Vec<OwnerAuthMethod> {
    let mut out = Vec::new();
    if touchid_live {
        out.push(OwnerAuthMethod::TouchId);
    }
    if owner_device_offered {
        out.push(OwnerAuthMethod::OwnerDevice);
    }
    out.push(OwnerAuthMethod::Phrase);
    out
}

/// The live passkey credentials' keys, as stored (SEC1 compressed).
pub(crate) fn live_passkey_keys(ps: &PersistentAccessStore) -> Vec<[u8; 33]> {
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    live_passkey_keys_at(ps, self_dev.as_ref(), now_utc_secs())
}

pub(crate) fn live_passkey_keys_at(ps: &PersistentAccessStore, self_dev: Option<&DeviceKey>, now: u64) -> Vec<[u8; 33]> {
    collect_credentials(ps.store(), self_dev, ps.local_state(), now)
        .into_iter()
        .filter(|c| c.live && c.kind == CredKind::Passkey)
        .filter_map(|c| c.key.key.as_slice().try_into().ok())
        .collect()
}

/// This device's Touch ID key, when it is a live passkey credential.
fn touchid_key_to_offer(config_dir: &Path, ps: &PersistentAccessStore) -> Option<crate::touchid::KeyFile> {
    let key = match crate::touchid::load_key(config_dir) {
        Ok(k) => k?,
        Err(e) => {
            ui::say(&format!("  Touch ID key not offered: {e}"));
            return None;
        }
    };
    crate::touchid::offerable(Some(&key), &live_passkey_keys(ps)).cloned()
}

/// What the interactive owner prompt needs from outside: the Touch ID
/// enclave, the two terminal questions, and somewhere to say things.
pub(crate) trait OwnerPrompter {
    /// The Touch ID enclave (the checked helper), or why there is none.
    fn enclave(&self) -> std::result::Result<&dyn crate::touchid::Enclave, String>;
    fn confirm_owner_device(&self) -> Result<bool>;
    fn phrase(&self) -> Result<RecoveryPhrase>;
    fn say(&self, line: &str);
}

/// The terminal, and the helper beside this binary.
#[derive(Default)]
struct TerminalPrompter {
    helper: std::cell::OnceCell<std::result::Result<crate::touchid::Helper, String>>,
}

impl OwnerPrompter for TerminalPrompter {
    fn enclave(&self) -> std::result::Result<&dyn crate::touchid::Enclave, String> {
        match self.helper.get_or_init(crate::touchid::system_helper) {
            Ok(h) => Ok(h),
            Err(why) => Err(why.clone()),
        }
    }
    fn confirm_owner_device(&self) -> Result<bool> {
        confirm_yes_no("  Sign with this device's owner-device key? [Y/n]: ", true)
    }
    fn phrase(&self) -> Result<RecoveryPhrase> {
        let words = Zeroizing::new(crate::prompt_secret("  Enter 12-word recovery phrase: ")?);
        RecoveryPhrase::parse(&words).map_err(|e| err(ExitKind::Usage, format!("{e}")))
    }
    fn say(&self, line: &str) {
        ui::say(line);
    }
}

/// Sign with Touch ID. `None` when nothing was signed and the next way may
/// be offered (cancelled, or the key cannot sign here); an error when the
/// signature failed its own check, which stops the command.
fn sign_with_touchid(
    key: &crate::touchid::KeyFile,
    object: &Object,
    p: &dyn OwnerPrompter,
) -> Result<Option<Signed>> {
    use crate::touchid::Outcome;
    let enclave = match p.enclave() {
        Ok(e) => e,
        Err(why) => {
            p.say(&format!("  Touch ID unavailable: {why}"));
            return Ok(None);
        }
    };
    p.say("  Confirm with Touch ID (Cancel to use another way)");
    let reason = crate::touchid::reason_for(&describe_object(object));
    match crate::touchid::sign_object(enclave, key, object.clone(), &reason)? {
        Outcome::Done(s) => Ok(Some(s)),
        Outcome::Cancelled => {
            p.say("  Touch ID cancelled; nothing was signed with it.");
            Ok(None)
        }
        Outcome::Unusable(why) => {
            p.say(&format!("  Touch ID could not sign: {why}"));
            Ok(None)
        }
    }
}

/// The interactive owner prompt: each offered way in order until one signs.
/// `touchid_key` is this device's Touch ID key when it is a live passkey
/// ([`touchid_key_to_offer`]); `owner_device_key` is its owner-device key
/// when it may be offered ([`interactive_offer`]: rank 1 allowed, and a live
/// credential held on this device).
fn sign_interactively(
    object: Object,
    touchid_key: Option<&crate::touchid::KeyFile>,
    owner_device_key: Option<&Ed25519KeyPair>,
    p: &dyn OwnerPrompter,
) -> Result<Signed> {
    for method in interactive_methods(touchid_key.is_some(), owner_device_key.is_some()) {
        match method {
            OwnerAuthMethod::TouchId => {
                if let Some(key) = touchid_key {
                    if let Some(signed) = sign_with_touchid(key, &object, p)? {
                        return Ok(signed);
                    }
                }
            }
            OwnerAuthMethod::OwnerDevice => {
                if let Some(kp) = owner_device_key {
                    if !p.confirm_owner_device()? {
                        continue;
                    }
                    let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B");
                    return Ok(Signed::sign(object, PublicKey::ed25519(pub_bytes), |m| kp.sign(m).as_ref().to_vec()));
                }
            }
            OwnerAuthMethod::Phrase => {
                let phrase = p.phrase()?;
                let sk = phrase.signing_key();
                let pk = sk.public_key();
                return Ok(Signed::sign(object, pk, |m| sk.sign(m).to_vec()));
            }
        }
    }
    bail!("no owner proof was offered");
}

pub(crate) fn sign_with_owner_auth(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    object: Object,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    verifier: &OwnerVerifier,
) -> Result<(Signed, Option<(String, u32)>)> {
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    sign_with_owner_auth_for(config_dir, ps, self_dev.as_ref(), object, auth, allow_rank1, verifier)
}

/// [`sign_with_owner_auth`] for a given device identity (`None`: this
/// device's identity could not be read).
fn sign_with_owner_auth_for(
    config_dir: &Path,
    ps: &PersistentAccessStore,
    self_dev: Option<&DeviceKey>,
    object: Object,
    auth: &OwnerAuthArgs,
    allow_rank1: bool,
    verifier: &OwnerVerifier,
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
                "an owner-device key (rank 1) cannot authorize this operation; provide a passkey or recovery phrase (rank 2)",
            ));
        }
        if self_dev.is_none() {
            return Err(err(
                ExitKind::Denied,
                "this device's identity could not be read, so its owner-device key cannot be checked",
            ));
        }
        let kp = offered_owner_device_key(config_dir, ps, self_dev).ok_or_else(|| {
            err(
                ExitKind::Denied,
                format!(
                    "the key at {} is not a live owner-device credential held on this device (see `tunlion owner list`)",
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

    if interactive_allowed() {
        let touchid_key = touchid_key_to_offer(config_dir, ps);
        let owner_device_key = interactive_offer(config_dir, ps, self_dev, allow_rank1);
        let signed = sign_interactively(
            object,
            touchid_key.as_ref(),
            owner_device_key.as_ref(),
            &TerminalPrompter::default(),
        )?;
        return Ok((signed, None));
    }

    if allow_rank1 {
        bail_usage!(
            "owner proof required in non-interactive mode: pipe the phrase to --phrase-file -, or pass --owner-device or --assertion-file <path>"
        );
    } else {
        bail_usage!(
            "rank-2 owner proof required in non-interactive mode: pipe the phrase to --phrase-file -, or pass --assertion-file <path>"
        );
    }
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
    if !PersistentAccessStore::exists(config_dir) {
        return Err(err(
            ExitKind::NoIdentity,
            "access store is not initialized yet; run `tunlion setup` first",
        ));
    }
    let ps = PersistentAccessStore::open_with_verifier(config_dir, Arc::new(verifier))?;
    if ps.store().of_kind(Kind::Genesis).next().is_none() {
        return Err(err(
            ExitKind::NoIdentity,
            "access store has no genesis credential yet; run `tunlion setup` first",
        ));
    }
    Ok(ps)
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

/// This device's Touch ID key file. An unreadable one is moved aside
/// (`touchid-key.json.unreadable.<now>`), said once, and treated as absent:
/// it can neither be offered nor overwritten.
///
/// A live key file that is only briefly unreadable (a read error, not
/// corruption) is moved aside the same way, and `add-passkey` then makes a
/// second key. Nothing is lost: renaming the moved file back to
/// `touchid-key.json` (and removing the second key's credential) recovers it.
fn load_touchid_key_or_set_aside(config_dir: &Path) -> Result<Option<crate::touchid::KeyFile>> {
    match crate::touchid::load_key(config_dir) {
        Ok(k) => Ok(k),
        Err(e) => {
            let kept = crate::touchid::set_aside(config_dir, &format!("unreadable.{}", now_utc_secs()))?;
            ui::say(&format!("  The Touch ID key file could not be read ({e}); it is kept as {}", kept.display()));
            Ok(None)
        }
    }
}

/// `setup` on a Mac: create this Mac's Touch ID key and add it, signed by
/// the phrase. Skipped, with one line saying how to add it later, when the
/// Mac or this build cannot, or the person cancels. Off macOS: nothing.
fn setup_touchid_key(
    config_dir: &Path,
    ps: &mut PersistentAccessStore,
    genesis_pk: &PublicKey,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
    inserted_count: &mut usize,
) -> Result<Option<String>> {
    use crate::touchid::Outcome;
    // Off macOS, and in a build that carries no helper: nothing to offer.
    if !crate::touchid::build_has_helper() {
        return Ok(None);
    }
    let existing = load_touchid_key_or_set_aside(config_dir)?;
    if let Some(existing) = &existing {
        if crate::touchid::offerable(Some(existing), &live_passkey_keys(ps)).is_some() {
            return Ok(Some(existing.public_key.clone()));
        }
    }
    let later = "add one later with `tunlion owner add-passkey`";
    let helper = match crate::touchid::system_helper() {
        Ok(h) => h,
        Err(why) => {
            ui::say(&format!("  Touch ID key: skipped ({why}); {later}"));
            return Ok(None);
        }
    };
    ui::say("  Creating this Mac's Touch ID owner key; confirm with Touch ID once.");
    let key = match crate::touchid::create_key(&helper, now_utc_secs(), "add this Mac's Touch ID owner key")? {
        Outcome::Done(k) => k,
        Outcome::Cancelled => {
            ui::say(&format!("  Touch ID key: skipped (cancelled); {later}"));
            return Ok(None);
        }
        Outcome::Unusable(why) => {
            ui::say(&format!("  Touch ID key: skipped ({why}); {later}"));
            return Ok(None);
        }
    };
    if let Some(old) = &existing {
        let kept = crate::touchid::set_aside(config_dir, &old.created.to_string())?;
        ui::say(&format!("  The earlier Touch ID key file is kept as {}", kept.display()));
    }
    crate::touchid::save_key(config_dir, &key)?;
    record_signed_object(
        ps,
        genesis_pk,
        sign,
        Object::CredAdd {
            cred: Credential {
                kind: CredKind::Passkey,
                key: PublicKey { alg: Alg::P256, key: key.public_key_bytes()?.to_vec() },
                label: format!("{} (Touch ID)", crate::display_name()),
                held_on: None,
            },
        },
        inserted_count,
    )?;
    Ok(Some(key.public_key))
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
            "accept-join without its confirmation prompt signs nothing: it queues the enrolment for `tunlion pending confirm`; drop --owner-device, --phrase-file and --assertion-file"
        );
    }
    Ok(AcceptJoinMode::Queue)
}

/// Pure: may `pending confirm` sign with the on-disk rank-1 owner-device key?
/// Not for an enrolment confirmed without its prompt (no terminal or `--yes`):
/// that is the path an unattended `accept-join` queues for a person, so it
/// needs a passkey assertion or the phrase.
fn pending_confirm_allows_rank1(items: &[BatchItem], interactive: bool, yes: bool) -> bool {
    let prompted = interactive && !yes;
    prompted || !items.iter().any(|i| matches!(i.object, Object::Enrol { .. }))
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
    for (dev, name) in sorted {
        let mut entry = build_pending_entry(
            &Object::Enrol { device: *dev, until: None },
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

fn resolve_expose_peer_device_key(peer: &str) -> Option<[u8; 32]> {
    let trimmed = peer.trim();
    if let Some(dk) = parse_device_id(trimmed) {
        return Some(dk);
    }
    let records = crate::devices_store::store().devices_records();
    let norm = crate::sanitize_device_name(trimmed);
    let found = records
        .iter()
        .find(|d| d["name"].as_str() == Some(trimmed))
        .or_else(|| {
            records.iter().find(|d| {
                d["name"]
                    .as_str()
                    .is_some_and(|n| crate::sanitize_device_name(n) == norm)
            })
        });
    found.and_then(|d| {
        d["deviceCert"]["devicePub"]
            .as_str()
            .and_then(parse_device_id)
            .or_else(|| d["devicePub"].as_str().and_then(parse_device_id))
    })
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
/// (no name is dropped), and no name means every member.
pub(crate) fn expose_grantees(peers: Option<&[String]>) -> Result<Vec<Grantee>> {
    let Some(names) = peers.filter(|p| !p.is_empty()) else {
        return Ok(vec![Grantee::All]);
    };
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    for name in names {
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
        match &binding.peers {
            Some(peers) if !peers.is_empty() => {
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
    let self_dev = overlay_id.public_key_bytes();
    let sk = phrase.signing_key();
    let genesis_pk = sk.public_key();
    let root = owner_fingerprint(&genesis_pk);
    ps.set_root(root)?;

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
        Object::Enrol { device: self_dev, until: None },
        &mut inserted_count,
    )?;

    let now = now_utc_secs();
    let fleet_records = crate::devices_store::store().devices_records();
    let legacy_hints = collect_legacy_device_hints(self_dev, &fleet_records);
    let legacy_key_present = crate::identity::user_key_path(&crate::platform::PlatformKeyStore).exists();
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
        let pub_bytes: [u8; 32] = if resumed && owner_device_key_path(&config_dir).exists() {
            let kp = load_owner_device_key(&config_dir)?;
            kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B")
        } else {
            let (pkcs8, pub_bytes) = new_owner_device_key()?;
            write_owner_device_key_file(&config_dir, &pkcs8)?;
            pub_bytes
        };
        let pub_hex = hex::encode(pub_bytes);
        owner_device_pub_hex = Some(pub_hex);
        record_signed_object(
            &mut ps,
            &genesis_pk,
            sign_phrase_fn,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Device,
                    key: PublicKey::ed25519(pub_bytes),
                    label: crate::display_name(),
                    held_on: Some(self_dev),
                },
            },
            &mut inserted_count,
        )?;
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

    // On a Mac, the first device's owner key is its Touch ID key, signed in
    // here with the phrase already entered (no second phrase entry).
    let touchid_hex = if interactive && add_passkey.is_none() {
        setup_touchid_key(&config_dir, &mut ps, &genesis_pk, sign_phrase_fn, &mut inserted_count)?
    } else {
        None
    };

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
            "touchid_key": touchid_hex,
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
            ui::say(&format!("  owner device key added: {}", &od[..12]));
        }
        if let Some(ref pk) = passkey_hex {
            ui::say(&format!("  passkey added: {}", &pk[..12]));
        }
        if let Some(ref pk) = touchid_hex {
            ui::say(&format!("  Touch ID key: {}", &pk[..12]));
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
            ui::say("  note:     legacy identity.ed25519 is kept untouched while legacy services remain active");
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
            let phrase_removable = phrase_removal_allowed(&creds);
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
                    "phrase_removable": phrase_removable,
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
                ui::say(&format!(
                    "  credentials:  {}/{} live (phrase {})",
                    live_creds,
                    creds.len(),
                    if phrase_removable { "removable" } else { "required" }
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
            let phrase_removable = phrase_removal_allowed(&creds);
            if json_output {
                ui::json_out(&json!({
                    "ok": true,
                    "mesh_id": ps.local_state().root,
                    "phrase_removable": phrase_removable,
                    "credentials": creds.iter().map(|c| json!({
                        "kind": cred_kind_name(c.kind),
                        "rank": c.rank,
                        "label": c.label,
                        "alg": c.alg,
                        "public_key": c.key_hex,
                        "held_on": c.held_on,
                        "live": c.live,
                        "removed": c.removed,
                    })).collect::<Vec<_>>(),
                }));
            } else {
                ui::say(&format!(
                    "Owner keys (mesh {})",
                    ps.local_state().root.as_deref().map(|r| &r[..12.min(r.len())]).unwrap_or("-")
                ));
                for c in &creds {
                    let state = if c.live {
                        "live"
                    } else if c.removed {
                        "removed"
                    } else {
                        "cut"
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
                if !phrase_removable {
                    ui::say("  recovery phrase stays required until at least one passkey exists");
                }
            }
            Ok(())
        }
        OwnerAction::AddPasskey { public_key, label, auth } => {
            let verifier = verifier_from_args(&auth)?;
            let mut ps = open_initialized_store(&config_dir, verifier.clone())?;
            let Some(public_key) = public_key else {
                return add_touchid_key(&config_dir, ps, label, &auth, &verifier, json_output).await;
            };
            let label = label.unwrap_or_else(|| "passkey".to_string());
            let pk_bytes = decode_p256_compressed_hex(&public_key, "<HEX>")?;
            let obj = Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: PublicKey { alg: Alg::P256, key: pk_bytes.to_vec() },
                    label: label.clone(),
                    held_on: None,
                },
            };
            if auth.challenge {
                return print_or_json_challenge(&obj, Some(&ps), &auth, &verifier, json_output, None, None);
            }
            let (signed, counter_upd) = sign_with_owner_auth(&config_dir, &ps, obj, &auth, false, &verifier)?;
            ps.insert_signed(&signed).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
            persist_counter_update(&config_dir, counter_upd)?;
            let _ = crate::ctl::try_access_sync().await;
            let key_hex = hex::encode(pk_bytes);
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

            if auth.challenge {
                let pk_hex = public_key.as_deref().ok_or_else(|| {
                    err(
                        ExitKind::Usage,
                        "--challenge with add-device requires --public-key <64-hex>",
                    )
                })?;
                let pub_bytes = decode_hex_32(pk_hex, "--public-key")?;
                let obj = Object::CredAdd {
                    cred: Credential {
                        kind: CredKind::Device,
                        key: PublicKey::ed25519(pub_bytes),
                        label: label.clone(),
                        held_on: Some(target_dev),
                    },
                };
                return print_or_json_challenge(&obj, Some(&ps), &auth, &verifier, json_output, None, None);
            }

            let ((signed, counter_upd), pub_bytes, key_file) = match public_key {
                Some(ref pk_hex) => {
                    let pub_bytes = decode_hex_32(pk_hex, "--public-key")?;
                    let obj = Object::CredAdd {
                        cred: Credential {
                            kind: CredKind::Device,
                            key: PublicKey::ed25519(pub_bytes),
                            label: label.clone(),
                            held_on: Some(target_dev),
                        },
                    };
                    let signed = sign_with_owner_auth(&config_dir, &ps, obj, &auth, true, &verifier)?;
                    ps.insert_signed(&signed.0).map_err(|e| err(ExitKind::Denied, format!("{e}")))?;
                    (signed, pub_bytes, Ok(()))
                }
                None => {
                    if !is_local {
                        bail_usage!("--public-key <64-hex> is required when adding another device's owner key");
                    }
                    let added = add_local_owner_device_key(&config_dir, &mut ps, &label, target_dev, |ps, obj| {
                        sign_with_owner_auth(&config_dir, ps, obj, &auth, true, &verifier)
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
                    "{} Added owner-device key '{}' ({}) on {}",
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
            let target_pk = decode_cred_public_key_hex(&key)?;
            let obj = Object::CredRm { key: target_pk.clone() };
            if auth.challenge {
                return print_or_json_challenge(&obj, Some(&ps), &auth, &verifier, json_output, None, None);
            }

            if !yes {
                if !interactive_allowed() {
                    bail_usage!("removing an owner credential in non-interactive mode requires --yes");
                }
                if !confirm_yes_no(&format!("  Remove owner credential {}? [y/N]: ", cred_id(&target_pk)), false)? {
                    bail!("cancelled");
                }
            }

            let (signed, counter_upd) = sign_with_owner_auth(&config_dir, &ps, obj, &auth, false, &verifier)?;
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
                }));
            } else {
                ui::say(&format!(
                    "{} Removed owner credential {}",
                    ui::paint(ui::Tone::Ok, "ok"),
                    cred_id(&target_pk)
                ));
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
                                            ui::say(&format!("    device key: {dev_hex}"));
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
                    hash_id(&root)
                ));
                for j in &to_sign {
                    ui::say(&format!("  * {}  {}", j.name, device_id(&j.device_pub)));
                }
                if !confirm_yes_no(
                    "  Compare the device name(s) and full key fingerprint(s) above. Enrol? [y/N]: ",
                    false,
                )? {
                    let _ = release_claimed_join_codes(&config_dir, &claimed_in_run, &run_token, now_utc_secs());
                    bail!("enrolment cancelled");
                }

                let sign_obj = if to_sign.len() == 1 {
                    Object::Enrol {
                        device: to_sign[0].device_pub,
                        until: None,
                    }
                } else {
                    Object::Batch {
                        items: to_sign
                            .iter()
                            .map(|j| BatchItem {
                                queued_by: self_dev,
                                object: Object::Enrol {
                                    device: j.device_pub,
                                    until: None,
                                },
                            })
                            .collect(),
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
                            bind_join_ack(&mut deliveries, from, &v["data"]);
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
                        ui::say(&format!("  enrolled: {} ({})", j.name, device_id(&j.device_pub)));
                    }
                }
                if !undelivered.is_empty() {
                    ui::say(&format!(
                        "{} {} device(s) did not confirm their bundle; they may not have received it:",
                        ui::paint(ui::Tone::Warn, "unconfirmed"),
                        undelivered.len()
                    ));
                    for j in &undelivered {
                        ui::say(&format!("  {} ({})", j.name, device_id(&j.device_pub)));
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
                        ui::say(&format!("  queued:   {} ({})", j.name, device_id(&j.device_pub)));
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
    let self_dev = overlay_id.public_key_bytes();
    let joiner_nonce = random_32()?;
    let joiner_name = sanitize_peer_label(name.as_deref().or(Some(&crate::display_name())));
    let mesh_id = hash_id(&code.root);
    let dev_hex = device_id(&self_dev);

    if !json_output {
        ui::say(&format!("Joining mesh {mesh_id}"));
        ui::say(&format!("  device name: {joiner_name}"));
        ui::say(&format!("  device key:  {dev_hex}"));
        ui::say("  Compare this device name and full key fingerprint on the owner device before confirming.");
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

    if let Some(ref n) = name {
        crate::config_set("name", n)?;
    }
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
            "{} Joined mesh {mesh_id} as {joiner_name} ({dev_hex})",
            ui::paint(ui::Tone::Ok, "ok"),
        ));
    }
    Ok(())
}

/// Queue one owner-proof object for `tunlion pending confirm` to sign.
pub(crate) fn queue_pending(config_dir: &Path, obj: &Object, json_output: bool) -> Result<()> {
    let qb = crate::overlay::overlay_pubkey_bytes()?;
    let entry = build_pending_entry(obj, qb, Some(crate::display_name()))?;
    let mut entries = load_pending_entries(config_dir)?;
    entries.push(entry.clone());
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
        ui::say(&format!("{} Queued: {} ({} pending)", ui::paint(ui::Tone::Ok, "ok"), summary, entries.len()));
    }
    Ok(())
}

pub(crate) async fn pending_cmd(
    action: Option<PendingAction>,
    json_output: bool,
    yes: bool,
) -> Result<()> {
    let config_dir = crate::settings::config_dir();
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
                ui::json_out(&json!({
                    "ok": true,
                    "count": items.len(),
                    "needs_review": needs_review,
                    "items": items.iter().zip(&notes).map(|((it, name), note)| json!({
                        "kind": it.object.kind().name(),
                        "summary": describe_object(&it.object),
                        "queued_by": device_id(&it.queued_by),
                        "queued_by_name": name,
                        "note": note,
                    })).collect::<Vec<_>>(),
                }));
            } else if items.is_empty() {
                ui::say("No pending changes.");
            } else {
                ui::say(&format!("Pending changes ({}):", items.len()));
                for ((it, name), note) in items.iter().zip(&notes) {
                    let who = name
                        .as_deref()
                        .map(str::to_string)
                        .unwrap_or_else(|| device_id(&it.queued_by)[..8].to_string());
                    let decl = if it.queued_by != self_dev {
                        " (self-declared)"
                    } else {
                        ""
                    };
                    ui::say(&format!("  * {:<48} from {who}{decl}", describe_object(&it.object)));
                    if let Some(n) = note {
                        ui::say(&format!("      ({n})"));
                    }
                }
                if needs_review {
                    ui::say("  Default action on confirm: Review (another device queued changes).");
                }
                ui::say("  Run `tunlion pending confirm` to review and sign.");
            }
            Ok(())
        }
        PendingAction::Add { action } => {
            let obj = build_pending_object(&action)?;
            if let Object::Grant(Grant { from: Grantee::Device(subject), .. }) = &obj {
                refuse_grant_to_outsider(&config_dir, subject)?;
            }
            queue_pending(&config_dir, &obj, json_output)
        }
        PendingAction::Confirm { auth, review } => {
            let entries = load_pending_entries(&config_dir)?;
            if entries.is_empty() {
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
                for ((it, qname), note) in plan.items.iter().zip(&plan.queuers).zip(&plan.notes) {
                    let who = qname
                        .as_deref()
                        .map(str::to_string)
                        .unwrap_or_else(|| device_id(&it.queued_by)[..8].to_string());
                    let decl = if it.queued_by != self_dev {
                        " (self-declared)"
                    } else {
                        ""
                    };
                    ui::say(&format!("  * {:<48} from {who}{decl}", describe_object(&it.object)));
                    if let Some(n) = note {
                        ui::say(&format!("      ({n})"));
                    }
                }
                let do_review = if review || plan.needs_review {
                    // Design section 4 / A11: when any item came from another device,
                    // Review is the default action; pressing Enter inspects items.
                    confirm_yes_no("  [Review] Inspect each item before signing? [Y/n]: ", true)?
                } else {
                    false
                };
                if do_review {
                    for (idx, (it, qname)) in plan.items.iter().zip(&plan.queuers).enumerate() {
                        let who = qname
                            .as_deref()
                            .map(str::to_string)
                            .unwrap_or_else(|| device_id(&it.queued_by)[..8].to_string());
                        let decl = if it.queued_by != self_dev {
                            " (self-declared)"
                        } else {
                            ""
                        };
                        ui::say(&format!(
                            "  [{}/{}] {} (from {who}{decl})",
                            idx + 1,
                            plan.items.len(),
                            describe_object(&it.object)
                        ));
                    }
                    if !confirm_yes_no("  Sign and apply this batch? [y/N]: ", false)? {
                        bail!("cancelled");
                    }
                } else if !confirm_yes_no("  Confirm and apply these changes? [Y/n]: ", true)? {
                    bail!("cancelled");
                }
            }

            let (signed, counter_upd) =
                sign_with_owner_auth(
                    &config_dir,
                    &ps,
                    plan.batch_object.clone(),
                    &auth,
                    pending_confirm_allows_rank1(&plan.items, interactive, yes),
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

#[cfg(test)]
mod tests {
    use super::*;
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

    fn gen_p256() -> (EcdsaKeyPair, [u8; 33]) {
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

    fn sign_webauthn_assertion(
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

    fn sign_phrase(phrase: &RecoveryPhrase, obj: Object) -> Signed {
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        Signed::sign(obj, pk, |m| sk.sign(m).to_vec())
    }

    #[test]
    fn phrase_until_passkey_and_rank_enforcement() {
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None }))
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

        // Denied: cannot remove phrase while no passkey exists.
        let creds = collect_credentials(ps.store(), Some(&dev_key), ps.local_state(), 100);
        assert!(!phrase_removal_allowed(&creds));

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

        // Allowed: rank-2 phrase adds passkey.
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

        // Denied: phrase cannot remove itself.
        let err_self = check_cred_removal_allowed(
            ps.store(),
            Some(&dev_key),
            ps.local_state(),
            &phrase_pk,
            &phrase_pk,
            100,
        )
        .unwrap_err();
        assert!(err_self.to_string().contains("cannot remove itself"));

        // Denied: rank-1 cannot remove phrase either.
        let err_r1 = check_cred_removal_allowed(
            ps.store(),
            Some(&dev_key),
            ps.local_state(),
            &phrase_pk,
            &owner_pk,
            100,
        )
        .unwrap_err();
        assert!(err_r1.to_string().contains("rank 1"));

        // Allowed: passkey (another rank-2 key) removes phrase once passkey exists.
        check_cred_removal_allowed(
            ps.store(),
            Some(&dev_key),
            ps.local_state(),
            &phrase_pk,
            &passkey_pk,
            100,
        )
        .unwrap();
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

        // UP only (0x01): accepted by default OwnerVerifier::tunlion().
        let assertion_up = sign_webauthn_assertion(
            &pk_kp,
            &passkey_comp,
            "tunlion.autumated.com",
            "https://tunlion.autumated.com",
            &ch,
            0x01,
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

        // Denied arm 1: UV required refuses UP-only assertion.
        let strict_v = OwnerVerifier::requiring_verification(RelyingParty::tunlion());
        assert!(verify_and_encode_assertion(&strict_v, &sb, &assertion_up, 0).is_err());

        // Denied arm 2: regressed counter is refused.
        assert!(verify_and_encode_assertion(&default_v, &sb, &assertion_up, 5).is_err());

        // Denied arm 3: wrong origin is refused.
        let bad_origin = sign_webauthn_assertion(
            &pk_kp,
            &passkey_comp,
            "tunlion.autumated.com",
            "https://evil.example",
            &ch,
            0x01,
            6,
        );
        assert!(verify_and_encode_assertion(&default_v, &sb, &bad_origin, 5).is_err());
    }

    #[test]
    fn interactive_prompt_offers_touch_id_then_owner_device_then_phrase() {
        use OwnerAuthMethod::*;
        assert_eq!(interactive_methods(true, true), vec![TouchId, OwnerDevice, Phrase]);
        // Touch ID is rank 2: offered where no owner-device key is (rank 1
        // not allowed, or no live key held here).
        assert_eq!(interactive_methods(true, false), vec![TouchId, Phrase]);
        assert_eq!(interactive_methods(false, true), vec![OwnerDevice, Phrase]);
        assert_eq!(interactive_methods(false, false), vec![Phrase]);
    }

    fn touchid_owner_store(
        dir: &TempDir,
        phrase: &RecoveryPhrase,
        enclave: &crate::touchid::tests::SoftEnclave,
        devices: &[DeviceKey],
    ) -> (PersistentAccessStore, crate::touchid::KeyFile, Vec<Signed>) {
        let phrase_pk = phrase.signing_key().public_key();
        let mut base = vec![
            sign_phrase(
                phrase,
                Object::Genesis {
                    cred: Credential { kind: CredKind::Phrase, key: phrase_pk.clone(), label: "paper".into(), held_on: None },
                },
            ),
            sign_phrase(phrase, Object::Mesh { window: 86_400, until: None }),
        ];
        for d in devices {
            base.push(sign_phrase(phrase, Object::Enrol { device: *d, until: None }));
        }
        let key = crate::touchid::tests::new_key(enclave);
        let mut ps = PersistentAccessStore::open(&dir.0).unwrap();
        ps.set_root(owner_fingerprint(&phrase_pk)).unwrap();
        for s in &base {
            ps.insert_signed(s).unwrap();
        }
        (ps, key, base)
    }

    fn touchid_cred(key: &crate::touchid::KeyFile, label: &str) -> Object {
        Object::CredAdd {
            cred: Credential {
                kind: CredKind::Passkey,
                key: PublicKey { alg: Alg::P256, key: key.public_key_bytes().unwrap().to_vec() },
                label: label.into(),
                held_on: None,
            },
        }
    }

    fn touchid_sign(enclave: &crate::touchid::tests::SoftEnclave, key: &crate::touchid::KeyFile, obj: Object) -> Signed {
        match crate::touchid::sign_object(enclave, key, obj, "approve").unwrap() {
            crate::touchid::Outcome::Done(s) => s,
            other => panic!("not signed: {other:?}"),
        }
    }

    #[test]
    fn touch_id_signed_objects_gossip_to_a_second_store() {
        use filament_peerloop::access_store::{GossipMsg, GossipPeerScope, make_fingerprint_msg};
        let (dir_a, dir_b) = (TempDir::new("touchid-a"), TempDir::new("touchid-b"));
        let phrase = RecoveryPhrase::generate().unwrap();
        let (_ak, a_dev) = gen_ed();
        let (_bk, b_dev) = gen_ed();
        let mac = crate::touchid::tests::SoftEnclave::new(1);
        let (mut a, key, base) = touchid_owner_store(&dir_a, &phrase, &mac, &[a_dev, b_dev]);

        // Registered with the phrase, then used for a batch and for adding
        // another passkey (a rank-2 action).
        a.insert_signed(&sign_phrase(&phrase, touchid_cred(&key, "mac (Touch ID)"))).unwrap();
        let tag = Object::Tag { device: b_dev, group: "servers".into() };
        let entry = build_pending_entry(&tag, a_dev, Some("mac".into())).unwrap();
        let plan = build_batch_plan(&[entry], &a_dev).unwrap();
        let batch = touchid_sign(&mac, &key, plan.batch_object.clone());
        assert!(matches!(a.insert_signed(&batch).unwrap(), Inserted::New(_)));
        let (_k2, yubikey) = gen_p256();
        let add_second = touchid_sign(
            &mac,
            &key,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Passkey,
                    key: PublicKey { alg: Alg::P256, key: yubikey.to_vec() },
                    label: "yubikey".into(),
                    held_on: None,
                },
            },
        );
        assert!(matches!(a.insert_signed(&add_second).unwrap(), Inserted::New(_)));

        // B knows only the base objects; it is opened with the default
        // verifier, as every device's store is, and learns the rest by gossip.
        let mut b = PersistentAccessStore::open(&dir_b.0).unwrap();
        b.set_root(*a.store().root()).unwrap();
        for s in &base {
            b.insert_signed(s).unwrap();
        }
        let scope = GossipPeerScope::OwnerEnrolled;
        let mut to_b = vec![make_fingerprint_msg(a.store(), Some(&a_dev), scope, 500)];
        let mut to_a: Vec<GossipMsg> = Vec::new();
        for _ in 0..16 {
            if to_b.is_empty() && to_a.is_empty() {
                break;
            }
            for m in std::mem::take(&mut to_b) {
                let m = GossipMsg::from_json(&m.to_json()).unwrap();
                let (step, _) = b.apply_gossip(Some(&b_dev), Some(&a_dev), scope, m, 500).unwrap();
                to_a.extend(step.outgoing);
            }
            for m in std::mem::take(&mut to_a) {
                let m = GossipMsg::from_json(&m.to_json()).unwrap();
                let (step, _) = a.apply_gossip(Some(&a_dev), Some(&b_dev), scope, m, 500).unwrap();
                to_b.extend(step.outgoing);
            }
        }
        assert_eq!(a.store().fingerprint(), b.store().fingerprint());
        assert!(b.store().get(&batch.hash()).is_some());
        assert!(b.store().get(&add_second.hash()).is_some());
        let creds = collect_credentials(b.store(), Some(&b_dev), b.local_state(), 500);
        let live = |k: &[u8]| creds.iter().any(|c| c.live && c.kind == CredKind::Passkey && c.key.key == k);
        assert!(live(&key.public_key_bytes().unwrap()[..]));
        assert!(live(&yubikey[..]));

        // Denied arms on B, for an object B does not hold yet: one changed
        // byte in the assertion, and the object signed by a Touch ID key that
        // was never registered.
        let (_k3, other) = gen_p256();
        let obj = Object::CredAdd {
            cred: Credential { kind: CredKind::Passkey, key: PublicKey { alg: Alg::P256, key: other.to_vec() }, label: "x".into(), held_on: None },
        };
        let good = touchid_sign(&mac, &key, obj.clone());
        let mut bent = good.clone();
        let n = bent.sig.len();
        bent.sig[n - 3] ^= 1;
        assert!(b.insert_signed(&bent).is_err());
        let orphan = crate::touchid::tests::new_key(&mac);
        assert!(b.insert_signed(&touchid_sign(&mac, &orphan, obj)).is_err());
        // Control: the same object, signed by the registered key, is taken.
        assert!(matches!(b.insert_signed(&good).unwrap(), Inserted::New(_)));
    }

    #[test]
    fn touch_id_key_is_offered_only_once_registered_and_live() {
        let dir = TempDir::new("touchid-offer");
        let phrase = RecoveryPhrase::generate().unwrap();
        let (_dk, dev) = gen_ed();
        let mac = crate::touchid::tests::SoftEnclave::new(1);
        let (mut ps, key, _) = touchid_owner_store(&dir, &phrase, &mac, &[dev]);
        let live = |ps: &PersistentAccessStore| live_passkey_keys_at(ps, Some(&dev), 500);
        // Written but not registered (a failed or cancelled add): not offered.
        assert!(crate::touchid::offerable(Some(&key), &live(&ps)).is_none());
        ps.insert_signed(&sign_phrase(&phrase, touchid_cred(&key, "mac"))).unwrap();
        assert!(crate::touchid::offerable(Some(&key), &live(&ps)).is_some());
        // Removed: not offered again.
        let pk = PublicKey { alg: Alg::P256, key: key.public_key_bytes().unwrap().to_vec() };
        ps.insert_signed(&sign_phrase(&phrase, Object::CredRm { key: pk })).unwrap();
        assert!(crate::touchid::offerable(Some(&key), &live(&ps)).is_none());
    }

    #[test]
    fn an_unreadable_touch_id_key_file_is_moved_aside_not_fatal() {
        let dir = TempDir::new("touchid-unreadable");
        let path = crate::touchid::key_path(&dir.0);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{not json").unwrap();
        assert!(load_touchid_key_or_set_aside(&dir.0).unwrap().is_none());
        assert!(!path.exists());
        let kept: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("touchid-key.json.unreadable."))
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(std::fs::read_to_string(kept[0].path()).unwrap(), "{not json");
    }

    /// The interactive prompt with scripted answers and a stand-in enclave;
    /// it records what was asked, in order.
    struct ScriptedPrompter<'a> {
        enclave: Option<&'a dyn crate::touchid::Enclave>,
        confirm: bool,
        words: String,
        asked: std::cell::RefCell<Vec<&'static str>>,
    }

    fn scripted<'a>(enclave: Option<&'a dyn crate::touchid::Enclave>, confirm: bool, words: &str) -> ScriptedPrompter<'a> {
        ScriptedPrompter { enclave, confirm, words: words.to_string(), asked: Default::default() }
    }

    impl OwnerPrompter for ScriptedPrompter<'_> {
        fn enclave(&self) -> std::result::Result<&dyn crate::touchid::Enclave, String> {
            self.asked.borrow_mut().push("touch-id");
            self.enclave.ok_or_else(|| "no helper".to_string())
        }
        fn confirm_owner_device(&self) -> Result<bool> {
            self.asked.borrow_mut().push("owner-device");
            Ok(self.confirm)
        }
        fn phrase(&self) -> Result<RecoveryPhrase> {
            self.asked.borrow_mut().push("phrase");
            Ok(RecoveryPhrase::parse(&self.words).unwrap())
        }
        fn say(&self, _line: &str) {}
    }

    #[test]
    fn the_prompt_loop_falls_through_on_cancel_and_stops_on_a_failed_check() {
        use crate::touchid::HelperError;
        use crate::touchid::tests::{SoftEnclave, WrongMessage, new_key};
        let dir = TempDir::new("touchid-loop");
        let phrase = RecoveryPhrase::generate().unwrap();
        let words = phrase.words().join(" ");
        let (_dk, dev) = gen_ed();
        let mac = SoftEnclave::new(1);
        let (mut ps, key, _) = touchid_owner_store(&dir, &phrase, &mac, &[dev]);
        let wrong = WrongMessage(SoftEnclave::new(2));
        let wkey = new_key(&wrong.0);
        let mac_e: &dyn crate::touchid::Enclave = &mac;
        let wrong_e: &dyn crate::touchid::Enclave = &wrong;
        let obj = Object::Tag { device: [9; 32], group: "g".into() };

        // An owner-device key file that was never recorded as a credential
        // is not offered, rank 1 allowed or not.
        let (pkcs8, dev_pub) = new_owner_device_key().unwrap();
        write_owner_device_key_file(&dir.0, &pkcs8).unwrap();
        assert!(interactive_offer(&dir.0, &ps, Some(&dev), true).is_none());
        let p = scripted(None, true, &words);
        let none = interactive_offer(&dir.0, &ps, Some(&dev), true);
        sign_interactively(obj.clone(), None, none.as_ref(), &p).unwrap();
        assert_eq!(*p.asked.borrow(), vec!["phrase"]);

        // Recorded as a live credential held on this device: offered when
        // rank 1 may sign, not otherwise.
        ps.insert_signed(&sign_phrase(
            &phrase,
            Object::CredAdd {
                cred: Credential {
                    kind: CredKind::Device,
                    key: PublicKey::ed25519(dev_pub),
                    label: "this device".into(),
                    held_on: Some(dev),
                },
            },
        ))
        .unwrap();
        assert!(interactive_offer(&dir.0, &ps, Some(&dev), false).is_none());
        let dev_key = interactive_offer(&dir.0, &ps, Some(&dev), true).expect("a live key held here is offered");
        let dev_key = Some(&dev_key);

        // Touch ID signs: nothing else is asked.
        let p = scripted(Some(mac_e), true, &words);
        let s = sign_interactively(obj.clone(), Some(&key), dev_key, &p).unwrap();
        assert_eq!(s.signer.key, key.public_key_bytes().unwrap().to_vec());
        assert_eq!(*p.asked.borrow(), vec!["touch-id"]);

        // Cancel: the owner-device key is offered next, then the phrase.
        mac.next.borrow_mut().push(HelperError::Cancelled);
        let p = scripted(Some(mac_e), false, &words);
        let s = sign_interactively(obj.clone(), Some(&key), dev_key, &p).unwrap();
        assert_eq!(*p.asked.borrow(), vec!["touch-id", "owner-device", "phrase"]);
        assert_eq!(s.signer, phrase.signing_key().public_key());

        // Cancel, then yes to the owner-device key: it signs, with the
        // recorded key.
        mac.next.borrow_mut().push(HelperError::Cancelled);
        let p = scripted(Some(mac_e), true, &words);
        let s = sign_interactively(obj.clone(), Some(&key), dev_key, &p).unwrap();
        assert_eq!(*p.asked.borrow(), vec!["touch-id", "owner-device"]);
        assert_eq!(s.signer, PublicKey::ed25519(dev_pub));

        // Cancel where no owner-device key is offered: straight to the phrase.
        mac.next.borrow_mut().push(HelperError::Cancelled);
        let p = scripted(Some(mac_e), true, &words);
        sign_interactively(obj.clone(), Some(&key), None, &p).unwrap();
        assert_eq!(*p.asked.borrow(), vec!["touch-id", "phrase"]);

        // No helper: the next way, with nothing signed by Touch ID.
        let p = scripted(None, true, &words);
        let s = sign_interactively(obj.clone(), Some(&key), dev_key, &p).unwrap();
        assert_eq!(*p.asked.borrow(), vec!["touch-id", "owner-device"]);
        assert_eq!(s.signer, PublicKey::ed25519(dev_pub));

        // A signature that fails its own check stops everything.
        let p = scripted(Some(wrong_e), true, &words);
        let e = sign_interactively(obj.clone(), Some(&wkey), dev_key, &p).unwrap_err();
        assert!(e.to_string().contains("failed its own check"), "{e}");
        assert_eq!(*p.asked.borrow(), vec!["touch-id"]);

        // No live Touch ID key: Touch ID is not offered at all.
        let p = scripted(Some(mac_e), false, &words);
        sign_interactively(obj, None, dev_key, &p).unwrap();
        assert_eq!(*p.asked.borrow(), vec!["owner-device", "phrase"]);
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None }))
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: self_dev, until: None }))
            .unwrap();
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: peer_ok, until: None }))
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: other_dev, until: None }))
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
            ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: d, until: None })).unwrap();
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None }))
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
        let owner = crate::identity::UserKey::from_seed(&[0x31; 32]).unwrap();
        let (_, self_dev) = gen_ed();
        let (_, sibling_ok) = gen_ed();
        let (_, guest_dev) = gen_ed();
        let (_, revoked_dev) = gen_ed();
        let (_, eph_dev) = gen_ed();

        let make_cert = |dev: [u8; 32]| {
            crate::identity::DeviceCert::certify(&owner, dev, now.saturating_sub(10), 3600)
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
    fn pending_confirm_without_prompt_needs_rank2_for_enrolments() {
        let (_kp, me) = gen_ed();
        let enrol = vec![BatchItem { queued_by: me, object: Object::Enrol { device: [1; 32], until: None } }];
        let tag = vec![BatchItem {
            queued_by: me,
            object: Object::Tag { device: [1; 32], group: "g".into() },
        }];
        assert!(pending_confirm_allows_rank1(&enrol, true, false));
        assert!(!pending_confirm_allows_rank1(&enrol, true, true));
        assert!(!pending_confirm_allows_rank1(&enrol, false, true));
        assert!(pending_confirm_allows_rank1(&tag, false, true));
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

    #[test]
    fn pending_review_shows_full_enrol_keys_and_entry_age() {
        let dev = [0x5a; 32];
        assert!(describe_object(&Object::Enrol { device: dev, until: None }).contains(&device_id(&dev)));
        let mut e = build_pending_entry(&Object::Enrol { device: dev, until: None }, dev, None).unwrap();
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
        ps.insert_signed(&sign_phrase(&phrase, Object::Enrol { device: dev_key, until: None })).unwrap();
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
        ps.insert_signed(&sign_phrase(&phrase, Object::CredRm { key: PublicKey::ed25519(first) })).unwrap();
        assert!(offered_owner_device_key(&dir.0, &ps, Some(&dev)).is_none(), "a removed key was offered");
        let second = add_with_phrase(&dir, &mut ps, &phrase, dev);
        assert_eq!(file_key(&dir), second);
        assert_eq!(live_device_keys(&ps, &dev), vec![PublicKey::ed25519(second)]);
    }

    #[test]
    fn owner_device_flag_signs_only_with_a_live_key_held_here() {
        let dir = TempDir::new("adddev-flag");
        let (mut ps, phrase, dev) = phrase_store(&dir);
        let auth = OwnerAuthArgs { owner_device: true, ..OwnerAuthArgs::default() };
        let obj = || Object::Enrol { device: [9; 32], until: None };
        let sign = |ps: &PersistentAccessStore, self_dev: Option<&DeviceKey>| {
            sign_with_owner_auth_for(&dir.0, ps, self_dev, obj(), &auth, true, &OwnerVerifier::tunlion())
        };
        // An unrecorded key file is not used.
        let (pkcs8, _) = new_owner_device_key().unwrap();
        write_owner_device_key_file(&dir.0, &pkcs8).unwrap();
        assert!(sign(&ps, Some(&dev)).is_err(), "--owner-device signed with an unrecorded key file");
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
}
