//! Pure device-record merge, sweep, principal-resolution, and naming rules.

use super::{
    DeadlineClock, PRINCIPAL_STATE_LAPSED, PRINCIPAL_STATE_REVOKED, PROVISIONAL_TTL_SECS,
};
use anyhow::Result;
use filament_cap::capability::PrincipalKind;
use filament_id::{now_secs, DeviceCert};
use serde_json::{json, Value};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Strip terminal escape sequences and control characters from a device
/// petname before it is stored. A name shaped like a device key name (20 to
/// 64 hex characters, [`crate::petname::is_key_name`]) gets `-device`
/// appended: a key name addresses the device holding that key, so no record
/// may go by one. Pure.
pub fn sanitize_device_name(name: &str) -> String {
    let clean = strip_device_name(name);
    if crate::device_ref::DeviceRef::is_key_name(&clean) {
        format!("{clean}-device")
    } else {
        clean
    }
}

fn strip_device_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if !c.is_control() {
            out.push(c);
        }
    }
    out.trim().to_string()
}

/// The single moment a delegated device stops being recognized:
/// `min(cert_expiry, not_after, last_seen + max_offline)`.
pub fn effective_principal_deadline(
    cert_expires: u64,
    not_after: Option<u64>,
    last_seen: Option<u64>,
    max_offline: Option<u64>,
) -> (u64, DeadlineClock) {
    let mut deadline = cert_expires;
    let mut clock = DeadlineClock::CertExpiry;
    if let Some(na) = not_after {
        if na < deadline {
            deadline = na;
            clock = DeadlineClock::AbsoluteStop;
        }
    }
    if let (Some(ls), Some(mo)) = (last_seen, max_offline) {
        if ls > 0 {
            let budget_deadline = ls.saturating_add(mo);
            if budget_deadline < deadline {
                deadline = budget_deadline;
                clock = DeadlineClock::LivenessBudget;
            }
        }
    }
    (deadline, clock)
}

/// Resolve the persisted principal record for a device cert. A missing or
/// malformed record FAILS CLOSED as a ceiling-less delegated principal.
pub fn principal_from_records(
    records: &[Value],
    cert: &DeviceCert,
    own_user_pub: Option<&[u8; 32]>,
) -> (PrincipalKind, Option<u64>, Option<u64>, Option<u64>) {
    let is_same_owner = own_user_pub
        .map(|owner| *owner == cert.user_pub)
        .unwrap_or(false);
    // The record of this device: by its certificate, or, for another owner's
    // device, by its key (the code ceremony records a paired device's key and
    // no certificate). A same-owner certificate is found by its certificate
    // only, as before.
    let record = records
        .iter()
        .find(|record| {
            DeviceCert::from_json(&record["deviceCert"])
                .map(|stored| stored.device_pub == cert.device_pub)
                .unwrap_or(false)
        })
        .or_else(|| {
            (!is_same_owner)
                .then(|| records.iter().find(|record| record_key(record) == Some(cert.device_pub)))
                .flatten()
        });
    if let Some(record) = record {
        if record["principalKind"].is_null() {
            return (PrincipalKind::OwnerDevice, None, None, None);
        }
        if record["principalKind"].as_str() == Some("delegated") {
            let caps = delegated_ceiling(record).unwrap_or_default();
            let expires = record["principalExpires"].as_u64().unwrap_or(0);
            let max_offline = record["principalMaxOffline"].as_u64();
            let last_seen = record["lastSeen"].as_u64();
            return (
                PrincipalKind::Delegated { caps },
                Some(expires),
                max_offline,
                last_seen,
            );
        }
        return (
            PrincipalKind::Delegated { caps: Vec::new() },
            Some(0),
            None,
            None,
        );
    }
    // No record holds it: a stranger, whoever issued its certificate. A
    // certificate proves who the peer is, not that it is anyone of this
    // device's; another owner's certificate is no owner device here.
    (
        PrincipalKind::Delegated { caps: Vec::new() },
        Some(0),
        None,
        None,
    )
}

/// What a device record says of its device: when it was last seen (0 when
/// never) and the overlay addresses it recorded. Read from the record itself:
/// a caller holds the record it is about (found by the device's key, or by
/// the label of a record no link has proven a key for), never a name to look
/// one up by. Pure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordFacts {
    pub last_seen: u64,
    pub v6: Option<String>,
    pub v4: Option<String>,
}

/// [`RecordFacts`] of `record`. Pure.
pub fn record_facts(record: &Value) -> RecordFacts {
    RecordFacts {
        last_seen: record["lastSeen"].as_u64().unwrap_or(0),
        v6: record["overlayV6"].as_str().map(str::to_string),
        v4: record["overlayV4"].as_str().map(str::to_string),
    }
}

/// Every record holding a pair secret, with its label and recorded overlay
/// addresses: what the local-discovery circular-route guard treats as carried
/// by that device's link. Each record is read itself, so two records under
/// one label each count. Pure.
pub fn recorded_overlays(records: &[Value]) -> Vec<(String, Option<String>, Option<String>)> {
    records
        .iter()
        .filter(|r| r["secret"].as_str().is_some())
        .filter_map(|r| {
            let facts = record_facts(r);
            Some((record_label(r)?.to_string(), facts.v6, facts.v4))
        })
        .collect()
}

/// The capability ceiling of a device record: `Some(words)` for a delegated
/// (joined) device, `None` for every other record (an owner's device, a plain
/// pair), which is not ceiling-restricted. A delegated record whose ceiling
/// cannot be read is `Some(empty)`, which fails closed for every capability.
/// The ONE reader of `principalCeiling`; a guard fails on a second. Pure.
pub fn delegated_ceiling(record: &Value) -> Option<Vec<String>> {
    if record["principalKind"].as_str() != Some("delegated") {
        return None;
    }
    Some(
        record["principalCeiling"]
            .as_array()
            .map(|items| items.iter().filter_map(|i| i.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
    )
}

/// Does a ceiling name the capability? Exact words (the writers only ever
/// store the lowercase ones); the one containment test, beside the one reader.
/// A `None` ceiling (not delegated) names everything: it is not restricted.
pub fn ceiling_covers(ceiling: Option<&[String]>, capability: &str) -> bool {
    ceiling.map_or(true, |c| c.iter().any(|x| x == capability))
}

/// What to re-invite an expired delegated device with: the ceiling it was
/// admitted with and the lifetime its invitation granted (`principalIssued`,
/// stamped at enrolment, to `principalExpires`). Pure.
pub fn reinvite_from_record(record: &Value) -> Option<crate::refusal::Reinvite> {
    let ceiling: Vec<String> = delegated_ceiling(record)?
        .into_iter()
        .filter(|c| !c.starts_with("route:"))
        .collect();
    let end = record["principalExpires"].as_u64()?;
    let start = record["principalIssued"]
        .as_u64()
        .or_else(|| record["addedAt"].as_u64())
        .unwrap_or(end);
    // An invitation no longer carries authority, so an empty ceiling still
    // re-invites with the same lifetime.
    Some(crate::refusal::Reinvite {
        ceiling,
        lifetime: end.saturating_sub(start).max(1),
    })
}

/// Sweep the device records for lapsed delegated records. Pure.
pub fn sweep_lapsed(records: &mut Vec<Value>, now: u64) -> usize {
    let mut changed = 0;
    for record in records.iter_mut() {
        if record["principalKind"].as_str() != Some("delegated") {
            continue;
        }
        if record_is_revoked(record) || record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED) {
            continue;
        }
        let Some(cert) = DeviceCert::from_json(&record["deviceCert"]) else {
            continue;
        };
        let not_after = record["principalExpires"].as_u64();
        let last_seen = record["lastSeen"].as_u64();
        let max_offline = record["principalMaxOffline"].as_u64();
        let (deadline, _clock) =
            effective_principal_deadline(cert.expires, not_after, last_seen, max_offline);
        if deadline <= now {
            record["principalState"] = json!(PRINCIPAL_STATE_LAPSED);
            record["lapsedAt"] = json!(now);
            changed += 1;
        }
    }
    changed
}

/// Is this record an ephemeral device (enrolled with a runner invitation)?
/// Pure.
pub fn record_is_ephemeral(record: &Value) -> bool {
    record["ephemeral"].as_bool() == Some(true)
}

/// Whether a record names a runner for a device list (a CI lease, a
/// borrowed box): it says ephemeral, or it was invited as a runner. The one
/// test every list files a temporary device by. Pure.
pub fn record_is_temporary(record: &Value) -> bool {
    record_is_ephemeral(record) || record["invitedAs"].as_str() == Some("runner")
}

/// Has this ephemeral record ended: lapsed (offline past its budget, or
/// departed), or past its lease or certificate end? A revoked ephemeral record
/// is kept, because revoking is the owner's own explicit decision. Pure.
pub fn ephemeral_record_ended(record: &Value, now: u64) -> bool {
    if record_is_revoked(record) {
        return false;
    }
    if record["principalState"].as_str() == Some(PRINCIPAL_STATE_LAPSED) {
        return true;
    }
    let Some(cert) = DeviceCert::from_json(&record["deviceCert"]) else {
        return true;
    };
    let (deadline, _) = effective_principal_deadline(
        cert.expires,
        record["principalExpires"].as_u64(),
        record["lastSeen"].as_u64(),
        record["principalMaxOffline"].as_u64(),
    );
    deadline <= now
}

/// On a joined device: has this fleet-sibling index record ended? A sibling
/// record is one we hold no pair secret for, certified by `owner`. It ends when
/// its certificate expired or `delisted` says the access store no longer holds it as a member. A
/// record carrying a local revoke is kept (that is this device's own decision),
/// and so is anything we paired with ourselves. Pure but for `delisted`.
pub fn sibling_record_ended(
    record: &Value,
    owner: &[u8; 32],
    now: u64,
    delisted: impl Fn(&[u8; 32]) -> bool,
) -> bool {
    if record["secret"].as_str().is_some_and(|s| !s.is_empty()) || record_is_revoked(record) {
        return false;
    }
    let Some(cert) = DeviceCert::from_json(&record["deviceCert"]) else {
        return false;
    };
    if cert.user_pub != *owner {
        return false;
    }
    cert.expires <= now || delisted(&cert.device_pub)
}

/// Is this device record revoked (the certificate marker, or a durable device
/// revoke)? Pure.
pub fn record_is_revoked(record: &Value) -> bool {
    record["certRevoked"].as_bool() == Some(true) || principal_revoked(record)
}

/// The durable half of [`record_is_revoked`]: the terminal revoke marker on
/// the principal, alone. For the readers and writers of that marker itself (a
/// restore clearing it, a deadline it zeroes); a verdict on the device asks
/// [`record_is_revoked`]. Pure.
pub fn principal_revoked(record: &Value) -> bool {
    record["principalState"].as_str() == Some(PRINCIPAL_STATE_REVOKED)
}


/// Upsert the (secret, cert, caps, scope) fields for `name` into `arr` as ONE
/// record, returning the final stored name (auto-suffixed on a new-name
/// collision). Pure.
pub fn upsert_peer_record(
    arr: &mut Vec<Value>,
    name: &str,
    secret: Option<&str>,
    cert: Option<&DeviceCert>,
    caps: Option<&[String]>,
    scope: Option<u8>,
    user_key_hex: Option<&str>,
    delegated: Option<(&[String], u64, u64, u64)>,
) -> String {
    // For existing name, update in place preserving other fields.
    if let Some(existing) = arr.iter_mut().find(|d| record_label(&d) == Some(name)) {
        if let Some(s) = secret {
            existing["secret"] = json!(s);
        }
        if let Some(c) = cert {
            existing["userKey"] = json!(hex::encode(c.user_pub));
            existing["deviceCert"] = c.to_json();
            existing["deviceKey"] = json!(hex::encode(c.device_pub));
            if let Some(o) = existing.as_object_mut() {
                // A bound record is no longer pending.
                o.remove("pendingSince");
            }
        } else if let Some(uk) = user_key_hex {
            existing["userKey"] = json!(uk);
        }
        if let Some(caps) = caps {
            existing["caps"] = json!(caps);
            existing["v"] = json!(2);
            // A capability listed again starts without the end an older
            // grant left on it: this write carries no per-capability end, so
            // a leftover one would cut the new listing short. An end this
            // write does carry (an invitation's, below) still applies.
            if let Some(obj) = existing.as_object_mut() {
                for key in ["capExpires", "capSources"] {
                    if let Some(map) = obj.get_mut(key).and_then(|v| v.as_object_mut()) {
                        for c in caps {
                            map.remove(c);
                        }
                    }
                }
            }
        }
        if let Some(sc) = scope {
            existing["identityScope"] = json!(sc);
        }
        if let Some((ceiling, expires, max_offline, max_offline_ceiling)) = delegated {
            existing["principalKind"] = json!("delegated");
            existing["principalCeiling"] = json!(ceiling);
            existing["principalExpires"] = json!(expires);
            existing["principalMaxOffline"] = json!(max_offline);
            existing["principalMaxOfflineCeiling"] = json!(max_offline_ceiling);
            existing["principalIssued"] = json!(now_secs());
            existing["principalState"] = Value::Null;
            if let Some(map) = existing.as_object_mut() {
                map.remove("lapsedAt");
            }
        }
        return record_label(&existing).unwrap_or(name).to_string();
    }

    // New device: auto-suffix if collision. Case-insensitive, as the store's
    // naming rule always was.
    let mut final_name = name.to_string();
    let taken = |a: &Vec<Value>, n: &str| {
        a.iter().any(|d| {
            record_label(d)
                .is_some_and(|e| e.eq_ignore_ascii_case(n))
        })
    };
    if taken(arr, name) {
        let mut suffix = 2;
        let mut new_name = format!("{name}-{suffix}");
        while taken(arr, &new_name) {
            suffix += 1;
            new_name = format!("{name}-{suffix}");
        }
        eprintln!("  note: '{name}' already exists, pairing as '{new_name}'");
        final_name = new_name;
    }

    let mut obj = serde_json::Map::new();
    obj.insert(LABEL_FIELD.to_string(), json!(&final_name));
    if let Some(s) = secret {
        obj.insert("secret".to_string(), json!(s));
        if cert.is_none() {
            // A secret with no proven key is pending until a link proves one.
            obj.insert("pendingSince".to_string(), json!(now_secs()));
        }
    }
    if let Some(c) = cert {
        obj.insert("userKey".to_string(), json!(hex::encode(c.user_pub)));
        obj.insert("deviceCert".to_string(), c.to_json());
        obj.insert("deviceKey".to_string(), json!(hex::encode(c.device_pub)));
    } else if let Some(uk) = user_key_hex {
        obj.insert("userKey".to_string(), json!(uk));
    }
    obj.insert("v".to_string(), json!(2));
    if let Some(caps) = caps {
        obj.insert("caps".to_string(), json!(caps));
    }
    if let Some(sc) = scope {
        obj.insert("identityScope".to_string(), json!(sc));
    }
    if let Some((ceiling, expires, max_offline, max_offline_ceiling)) = delegated {
        obj.insert("principalKind".to_string(), json!("delegated"));
        obj.insert("principalCeiling".to_string(), json!(ceiling));
        obj.insert("principalExpires".to_string(), json!(expires));
        obj.insert("principalMaxOffline".to_string(), json!(max_offline));
        obj.insert(
            "principalMaxOfflineCeiling".to_string(),
            json!(max_offline_ceiling),
        );
        obj.insert("principalIssued".to_string(), json!(now_secs()));
    }
    obj.insert(
        "addedAt".to_string(),
        json!(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)),
    );
    arr.push(Value::Object(obj));
    final_name
}

/// The writer's ownership guard: a cert under an existing name must match the
/// pinned key, and a secret under an existing name must be the same secret,
/// unless the caller holds the owner-decision opt-out. Pure.
pub fn refuse_unowned_rewrite(
    arr: &[Value],
    name: &str,
    secret: Option<&str>,
    cert: Option<&DeviceCert>,
    allow_reanchor: bool,
) -> Result<()> {
    if allow_reanchor {
        return Ok(());
    }
    let Some(existing) = arr.iter().find(|d| record_label(&d) == Some(name)) else {
        return Ok(());
    };
    if let Some(c) = cert {
        let incoming = hex::encode(c.device_pub);
        let pinned_matches = existing["deviceKey"]
            .as_str()
            .is_some_and(|pinned| pinned == incoming.as_str());
        if !pinned_matches {
            anyhow::bail!(
                "refusing to re-anchor record '{name}': presented key {incoming} is not the pinned identity"
            );
        }
    }
    if let Some(s) = secret {
        if existing["secret"].as_str() != Some(s) {
            anyhow::bail!(
                "refusing to re-key record '{name}': a new pair secret for an existing device needs an owner re-pair (`tunlion add {name}` on the primary device)"
            );
        }
    }
    Ok(())
}

/// A name no record holds, compared case-insensitively. Pure.
pub fn free_device_name(arr: &[Value], name: &str) -> String {
    let taken = |n: &str| {
        arr.iter().any(|d| {
            record_label(d)
                .is_some_and(|e| e.eq_ignore_ascii_case(n))
        })
    };
    if !taken(name) {
        return name.to_string();
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{name}-{suffix}");
        if !taken(&candidate) {
            return candidate;
        }
        suffix += 1;
    }
}

/// Insert a NEW secret-only record and never touch an existing one. Pure.
pub fn insert_new_peer_record(
    arr: &mut Vec<Value>,
    name: &str,
    secret: &str,
    introduced_by: Option<&str>,
) -> Result<String> {
    if arr.iter().any(|d| d["secret"].as_str() == Some(secret)) {
        anyhow::bail!("refusing to store a pair secret another device record already holds");
    }
    let free = free_device_name(arr, name);
    let stored = upsert_peer_record(arr, &free, Some(secret), None, None, None, None, None);
    if let Some(hub) = introduced_by {
        if let Some(rec) = arr
            .iter_mut()
            .find(|d| record_label(&d) == Some(stored.as_str()))
        {
            rec["introducedBy"] = json!(hub);
        }
    }
    Ok(stored)
}

/// Record the fleet owner a join acknowledgement certified, without re-keying
/// anything that is not provably that owner. Pure.
pub fn place_joined_owner(
    arr: &mut Vec<Value>,
    owner_name: &str,
    secret: &str,
    owner_cert: &DeviceCert,
    caps: &[String],
    scope: u8,
) -> Result<String> {
    let incoming = hex::encode(owner_cert.device_pub);
    let pinned_to = |d: &Value| d["deviceKey"].as_str().map(str::to_string);
    if let Some(same) = arr
        .iter()
        .find(|d| pinned_to(d).as_deref() == Some(incoming.as_str()))
        .and_then(|d| record_label(&d).map(str::to_string))
    {
        return Ok(upsert_peer_record(
            arr,
            &same,
            Some(secret),
            Some(owner_cert),
            Some(caps),
            Some(scope),
            None,
            None,
        ));
    }
    if arr
        .iter()
        .any(|d| record_label(&d) == Some(owner_name) && pinned_to(d).is_some())
    {
        anyhow::bail!(
            "already have a different fleet owner recorded as '{owner_name}': forget it first, then join"
        );
    }
    if arr.iter().any(|d| d["secret"].as_str() == Some(secret)) {
        anyhow::bail!("refusing to store a pair secret another device record already holds");
    }
    let free = free_device_name(arr, owner_name);
    Ok(upsert_peer_record(
        arr,
        &free,
        Some(secret),
        Some(owner_cert),
        Some(caps),
        Some(scope),
        None,
        None,
    ))
}

/// Remove provisional identity records under `dir` older than
/// [`PROVISIONAL_TTL_SECS`] (by their `storedAt`, or the file's mtime when that
/// is unreadable). Returns how many were removed.
pub fn sweep_stale_provisional(dir: &Path, now: u64) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in rd.flatten() {
        let path = entry.path();
        let is_provisional = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("provisional_") && n.ends_with(".json"));
        if !is_provisional {
            continue;
        }
        let stored_at = super::loop_facts::fs_read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v["storedAt"].as_u64())
            .or_else(|| {
                entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
            })
            .unwrap_or(0);
        if now.saturating_sub(stored_at) >= PROVISIONAL_TTL_SECS
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}


/// The device key a record is bound to, from the record's one stored key. The
/// only reader of that field: every other module asks the store.
/// The device key a record is about: its stored key, else its
/// certificate's device key. Pure.
pub fn record_bound_key(record: &Value) -> Option<[u8; 32]> {
    record_key(record).or_else(|| record_cert(record).map(|c| c.device_pub))
}

pub fn record_key(record: &Value) -> Option<[u8; 32]> {
    hex::decode(record["deviceKey"].as_str()?).ok()?.try_into().ok()
}

/// The same key as the hex the record stores it as.
pub fn record_key_hex(record: &Value) -> Option<&str> {
    record["deviceKey"].as_str()
}

/// The certificate a record holds for its device, if it holds one. For expiry,
/// scope and standing; the key itself is [`record_key`].
pub fn record_cert(record: &Value) -> Option<DeviceCert> {
    DeviceCert::from_json(&record["deviceCert"])
}

/// The owner (user) key a record's certificate names, as hex.
pub fn record_user_key_hex(record: &Value) -> Option<&str> {
    record["deviceCert"]["userPub"].as_str()
}

/// The label shown for a record. Display only: nothing matches against it
/// except the one resolver.
pub fn record_label(record: &Value) -> Option<&str> {
    record[LABEL_FIELD].as_str()
}

/// The record's label field. The one place its name is spelled.
pub const LABEL_FIELD: &str = filament_id::RECORD_LABEL_FIELD;

/// Give a record its label (a rename, or a new record's first label).
pub fn set_record_label(record: &mut Value, label: &str) {
    record[LABEL_FIELD] = json!(label);
}

/// Give a record the device key it is bound to: its one stored key
/// ([`record_key`]).
pub fn set_record_key(record: &mut Value, key: &[u8; 32]) {
    record["deviceKey"] = json!(hex::encode(key));
}

/// The name `record` holds, under the key it is bound to. ONE NAME RULE: a
/// name is held by a device, never by a device the owner removed (`removed`,
/// its key's standing in the access store): a removed device's leftover
/// record keeps its label but holds no name, so a device that joins under
/// that name keeps it. None for a record bound to no key. The one answer for
/// whether a record's label is taken, read by the naming of a new device
/// (`device_names::taken_names_here`). Pure.
pub fn record_held_name<'a>(record: &'a Value, removed: &std::collections::HashSet<[u8; 32]>) -> Option<([u8; 32], &'a str)> {
    let key = record_key(record)?;
    let label = record_label(record)?;
    (!removed.contains(&key)).then_some((key, label))
}

/// Drop the leftover record bound to `key`, a device the owner removed
/// (`removed`): it holds no name ([`record_held_name`]), so the device
/// recorded under its old label next gets a record of its own instead of the
/// removed one's being rewritten. The removed key stays refused by the
/// owner's signed `Remove`, which the record never carried. A key in good
/// standing keeps its record. Found by key: the caller found the record by
/// its address. Pure.
pub fn release_removed_record(arr: &mut Vec<Value>, key: &[u8; 32], removed: &std::collections::HashSet<[u8; 32]>) {
    if removed.contains(key) {
        arr.retain(|r| record_key(r).as_ref() != Some(key));
    }
}

/// Bind the record `name`, stored with `secret` by an enrolling ceremony, to
/// the device key that ceremony enrolled: the record's one stored key
/// ([`record_key`]), with no certificate (the store's signed `Enrol` is what
/// makes the device a member; the record only names the key its pair secret
/// stands for). Refused when `name` holds another secret, already holds a
/// different key, or another record holds this key (one key, one pairing).
/// A bound record is no longer pending. Pure.
pub fn bind_enrolled_key(arr: &mut [Value], name: &str, secret: &str, key: &[u8; 32]) -> anyhow::Result<()> {
    let incoming = hex::encode(key);
    if arr.iter().any(|d| record_label(d) != Some(name) && record_key_hex(d) == Some(incoming.as_str())) {
        anyhow::bail!("another record already holds that device key");
    }
    let Some(existing) = arr.iter_mut().find(|d| record_label(d) == Some(name)) else {
        anyhow::bail!("no record '{name}'");
    };
    if existing["secret"].as_str() != Some(secret) {
        anyhow::bail!("'{name}' is not the record this ceremony stored");
    }
    if record_key_hex(existing).is_some_and(|k| k != incoming) {
        anyhow::bail!("'{name}' already holds another device key");
    }
    set_record_key(existing, key);
    if let Some(o) = existing.as_object_mut() {
        o.remove("pendingSince");
    }
    Ok(())
}

#[cfg(test)]
mod bind_enrolled_key_tests {
    use super::*;

    /// ONE NAME RULE: a removed device's leftover record holds no name. Its
    /// label is let go when another device is recorded under it, and the
    /// joining device's record is then bound to its own key; a record bound to
    /// no key, or to a key in good standing, keeps its name.
    #[test]
    fn a_removed_devices_record_holds_no_name_and_gives_it_up() {
        let (gone, live, new) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let removed: std::collections::HashSet<[u8; 32]> = [gone].into();
        let old = json!({"label": "dev-c", "deviceKey": hex::encode(gone)});
        assert_eq!(record_held_name(&old, &removed), None);
        assert_eq!(record_held_name(&old, &Default::default()), Some((gone, "dev-c")));
        assert_eq!(record_held_name(&json!({"label": "dev-c"}), &removed), None, "an unbound record names no key");
        let mut arr = vec![old, json!({"label": "dev-d", "deviceKey": hex::encode(live)}), json!({"label": "dev-e", "secret": "s0"})];
        // A live device's record is kept.
        let before = arr.clone();
        release_removed_record(&mut arr, &live, &removed);
        assert_eq!(arr, before);
        release_removed_record(&mut arr, &gone, &removed);
        assert_eq!(arr.len(), 2, "{arr:?}");
        assert!(arr.iter().all(|r| record_key(r) != Some(gone)), "{arr:?}");
        upsert_peer_record(&mut arr, "dev-c", Some("s1"), None, None, None, None, None);
        bind_enrolled_key(&mut arr, "dev-c", "s1", &new).unwrap();
    }

    #[test]
    fn an_enrolled_record_is_bound_to_its_key_and_no_other() {
        let k = [0x42u8; 32];
        let mut arr = vec![json!({"label": "spoke", "secret": "s1", "pendingSince": 1})];
        bind_enrolled_key(&mut arr, "spoke", "s1", &k).unwrap();
        assert_eq!(record_key(&arr[0]), Some(k));
        assert!(arr[0].get("pendingSince").is_none(), "a bound record is no longer pending");
        assert!(arr[0].get("deviceCert").is_none(), "no certificate is written");
        // Idempotent for the same key; another key is refused.
        bind_enrolled_key(&mut arr, "spoke", "s1", &k).unwrap();
        assert!(bind_enrolled_key(&mut arr, "spoke", "s1", &[7; 32]).is_err());
        // Another secret: not this ceremony's record.
        assert!(bind_enrolled_key(&mut arr, "spoke", "other", &k).is_err());
        // One key, one pairing.
        arr.push(json!({"label": "twin", "secret": "s2"}));
        assert!(bind_enrolled_key(&mut arr, "twin", "s2", &k).is_err());
    }
}

#[cfg(test)]
mod principal_default_tests {
    use super::*;

    fn cert(device: u8, user: u8) -> DeviceCert {
        DeviceCert { device_pub: [device; 32], user_pub: [user; 32], expires: u64::MAX, issued: 0, sig: [0; 64] }
    }

    /// A certificate of another owner that no record holds is a stranger: it
    /// proves who the peer is, not that it is anyone of this device's. Its
    /// principal is the empty ceiling, never an owner device.
    #[test]
    fn another_owners_certificate_with_no_record_is_a_stranger() {
        let own = [1u8; 32];
        let foreign = cert(9, 2);
        let (kind, not_after, _, _) = principal_from_records(&[], &foreign, Some(&own));
        assert_eq!(kind, PrincipalKind::Delegated { caps: Vec::new() }, "a stranger is not an owner device");
        assert_eq!(not_after, Some(0), "a stranger's ceiling has already ended");
        // A record of some other device does not make it anyone of this device's.
        let unrelated = vec![json!({"label": "laptop", "deviceKey": hex::encode([7u8; 32])})];
        let (kind, _, _, _) = principal_from_records(&unrelated, &foreign, Some(&own));
        assert_eq!(kind, PrincipalKind::Delegated { caps: Vec::new() });
        // With no owner key here at all, an unknown certificate is a stranger too.
        let (kind, _, _, _) = principal_from_records(&[], &foreign, None);
        assert_eq!(kind, PrincipalKind::Delegated { caps: Vec::new() });
    }

    /// The paired device of another owner keeps what its pairing gives: a
    /// record holding its key (the code ceremony stores the key, not a
    /// certificate) or its certificate.
    #[test]
    fn another_owners_paired_device_keeps_its_record() {
        let own = [1u8; 32];
        let paired = cert(9, 2);
        let by_key = vec![json!({"label": "dave", "deviceKey": hex::encode([9u8; 32])})];
        assert_eq!(principal_from_records(&by_key, &paired, Some(&own)).0, PrincipalKind::OwnerDevice);
        let by_cert = vec![json!({"label": "dave", "deviceCert": paired.to_json()})];
        assert_eq!(principal_from_records(&by_cert, &paired, Some(&own)).0, PrincipalKind::OwnerDevice);
    }
}
