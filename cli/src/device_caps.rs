//! Device-capability store and evaluation, lifted out of `main.rs`.
//!
//! What a known device is allowed to do, and how a grant is written: read the
//! granted capabilities (`device_caps`, `device_caps_at`, `device_caps_at_time`,
//! `device_allows`, `device_allows_at`), the single decision surface the
//! enforcement points share (`device_capability_denied`), the effective set
//! after the enrollment ceiling is applied (`effective_device_caps`, which
//! consults `principal_ceiling_for` where it still lives in the crate root),
//! and the two writers (`device_set_cap`, `mark_bounded_cap_source`,
//! `issue_signed_bounded_grant`) plus device removal (`devices_remove`).
//!
//! Every function takes its inputs explicitly (a device name, a capability,
//! `&mut Vec<Value>` through `with_devices_mut`), so the move is a relocation:
//! no context struct, no closure capture, no ownership change. No cfg or
//! feature branches, no test hooks and no spawned tasks in this block.
use crate::{
    device_cert_for, devices_path, load_owner_key, principal_ceiling_for, with_devices_mut,
};
use anyhow::Result;
use serde_json::{Value, json};
use std::path::Path;

/// L1-a (spec §8): read a device's granted capabilities. v1 records (no `caps`)
#[allow(dead_code)] // enforcement hook (gate 5); exercised by the capability gate
/// read as `["transfer"]` for backward compatibility; deny-by-default otherwise.
/// Returns None if the device isn't known.
pub(crate) fn device_caps(name: &str) -> Option<Vec<String>> {
    device_caps_at(&devices_path(), name)
}

/// The capabilities enforcement actually honours for this device: the enrollment
/// ceiling for a delegated device (grant writes never widen it), or the grant
/// store for a non-delegated device. The devices display renders from this, and
/// `grant`/`revoke` consult the same `principal_ceiling_for` source, so none of
/// the three surfaces hand-writes the delegated/ceiling verdict and drifts.
pub(crate) fn effective_device_caps(name: &str) -> Vec<String> {
    match principal_ceiling_for(name) {
        Some(ceiling) => ceiling,
        None => device_caps(name).unwrap_or_else(|| vec!["transfer".to_string()]),
    }
}

/// A device's access as the gate enforces it NOW, for `devices --json`:
/// `(state, effective caps, cert expiry, access deadline)`. `state` is
/// `revoked`, `expired` (its invitation ended), `lapsed` (marked lapsed by the
/// sweep or a depart), or `active`; the effective caps are empty for any but
/// `active`, because past those states the gate refuses every action. `caps`
/// beside it used to list the ceiling forever, so an owner read
/// ["transfer","shell"] for a guest the gate had stopped serving.
pub(crate) fn device_access_json(record: &Value, now: u64) -> Value {
    let name = record["name"].as_str().unwrap_or("");
    let granted = effective_device_caps(name);
    let cert = crate::identity::DeviceCert::from_json(&record["deviceCert"]);
    let delegated = crate::identity_state::delegated_access_from_record(record);
    let revoked = record["certRevoked"].as_bool() == Some(true)
        || record["principalState"].as_str() == Some(crate::PRINCIPAL_STATE_REVOKED);
    let lapsed = record["principalState"].as_str() == Some(crate::PRINCIPAL_STATE_LAPSED);
    let state = if revoked {
        "revoked"
    } else if delegated.as_ref().is_some_and(|a| a.expired(now)) {
        if lapsed && record["principalExpires"].as_u64().is_some_and(|e| e > now) {
            "lapsed"
        } else {
            "expired"
        }
    } else if lapsed {
        "lapsed"
    } else {
        "active"
    };
    let effective: Vec<String> = if state == "active" { granted.clone() } else { Vec::new() };
    json!({
        "state": state,
        "effectiveCaps": effective,
        "grantedCaps": granted,
        "certExpires": cert.as_ref().map(|c| c.expires),
        "accessUntil": delegated.as_ref().map(|a| a.deadline),
        "invitationEnds": record["principalExpires"].as_u64(),
    })
}

/// Path-explicit core of `device_caps` (testable without touching the global
/// config-dir env var).
#[allow(dead_code)]
pub(crate) fn device_caps_at(path: &Path, name: &str) -> Option<Vec<String>> {
    device_caps_at_time(path, name, crate::capability::now_secs())
}

pub(crate) fn device_caps_at_time(path: &Path, name: &str, now: u64) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(path).ok()?;
    let arr = serde_json::from_str::<Value>(&raw).ok()?;
    for d in arr.as_array()? {
        if d["name"].as_str() == Some(name) {
            let mut caps = match d.get("caps").and_then(|c| c.as_array()) {
                Some(list) => list
                    .iter()
                    .filter_map(|c| c.as_str().map(String::from))
                    .collect(),
                None => vec!["transfer".to_string()], // v1 record
            };
            if let Some(expiries) = d.get("capExpires").and_then(|v| v.as_object()) {
                caps.retain(|cap| {
                    expiries
                        .get(cap)
                        .and_then(|v| v.as_u64())
                        .map(|expiry| crate::capability::grant_active(expiry, now))
                        .unwrap_or(true)
                });
            }
            // A bounded capability the record says a signed grant backs is in
            // force only while that grant is: the earliest end applies.
            // Narrow on purpose: it drops the capability only when the signed
            // store HOLDS a grant for this device key and capability and every
            // such grant has ended. No grant there at all (a store without it,
            // a key that changed, an entry replaced by another grant) leaves
            // the record as the only end, as before.
            if let Some(sources) = d.get("capSources").and_then(|v| v.as_object()) {
                let signed: Vec<String> = caps
                    .iter()
                    .filter(|c| sources.get(c.as_str()).and_then(|v| v.as_str()) == Some("signed"))
                    .cloned()
                    .collect();
                if !signed.is_empty() {
                    if let Some(cert) = crate::identity::DeviceCert::from_json(&d["deviceCert"]) {
                        let dir = path.parent().unwrap_or_else(|| Path::new("."));
                        let store = crate::capability::load_cap_store(dir);
                        caps.retain(|c| {
                            !signed.contains(c)
                                || !crate::capability::device_grant_ended(&store, &cert.device_pub, c, now)
                        });
                    }
                }
            }
            return Some(caps);
        }
    }
    None
}

/// The end of the access `name` holds for `capability` at `now`: None when
/// it holds none (or it is denied), Some(None) when it has no end, Some(Some(t))
/// until `t`. The record grant decides when it holds the capability (it is
/// what the pair gate reads; its end is `capExpires`, already clamped by the
/// signed store under the earliest-end rule); otherwise the latest live
/// owner-signed grant naming the device key, as the gates evaluate the store.
pub(crate) fn existing_cap_end(name: &str, capability: &str, now: u64) -> Option<Option<u64>> {
    if device_capability_denied(name, capability) {
        return None;
    }
    let path = devices_path();
    let arr: Vec<Value> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let record = arr.iter().find(|d| d["name"].as_str() == Some(name))?;
    if device_caps_at_time(&path, name, now).is_some_and(|c| c.iter().any(|g| g == capability)) {
        // The end the gates hold it to: the record's own end, the earlier of
        // that and the signed grants' when the record says they back it, and
        // the invitation's for an invited device.
        let earliest = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let mut end = record["capExpires"][capability].as_u64();
        if record["capSources"][capability].as_str() == Some("signed") {
            if let Some(cert) = crate::identity::DeviceCert::from_json(&record["deviceCert"]) {
                let dir = path.parent().unwrap_or_else(|| Path::new("."));
                let store = crate::capability::load_cap_store(dir);
                end = earliest(end, latest_live_device_end(&store, &cert.device_pub, capability, now));
            }
        }
        let invitation = crate::identity_state::delegated_access_from_record(record).map(|a| a.deadline);
        return Some(earliest(end, invitation));
    }
    let cert = crate::identity::DeviceCert::from_json(&record["deviceCert"])?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let store = crate::capability::evaluation_cap_store(dir);
    if !crate::capability::fleet_inputs_in(&store, "self", capability, Some(&cert.device_pub), Some(&cert.user_pub), None, now).1 {
        return None;
    }
    latest_live_device_end(&store, &cert.device_pub, capability, now).map(Some)
}

/// When `name`'s bounded grant for `capability` here reached its end on
/// schedule, that end ([`cap_ended_at_in`] over this device's stores).
pub(crate) fn cap_ended_at(name: &str, capability: &str, now: u64) -> Option<u64> {
    let path = devices_path();
    let records: Vec<Value> =
        std::fs::read_to_string(&path).ok().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_default();
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let store = crate::capability::load_cap_store(dir);
    // An owner fleet grant for this key and capability, held now or ended
    // (each end is told by its own path): then the record grant was not the
    // only source, and its end is not why access stopped.
    let fleet = |key: &[u8; 32]| {
        let s = crate::devices_store::store();
        s.fleet_grant_applies(key, capability, now) || s.fleet_grant_ended_at(key, capability, now).is_some()
    };
    cap_ended_at_in(&records, &store, name, capability, now, &fleet)
}

/// The end a bounded grant for `cap` held by `name` reached, when it has
/// passed AND that grant was the only source of the capability: the record's
/// own end (`capExpires`, what an approved ask or `grant --for` writes), else
/// the latest end among the owner-signed grants for the device's key that
/// carry it, when every one has ended. None while it lasts, when it never had
/// an end, when the capability was revoked (`deniedCaps`, or a revoke in the
/// signed store), and when another source held it too: a signed grant that
/// outlasts the record's end, or an owner fleet grant (`other_source`, held
/// or ended). The CALLER also checks the end is recent enough to be the
/// cause (refusal::lapse_is_cause): a stale end on the record never
/// relabels a later withdrawal. Pure over its inputs.
pub(crate) fn cap_ended_at_in(
    records: &[Value],
    store: &[Value],
    name: &str,
    cap: &str,
    now: u64,
    other_source: &dyn Fn(&[u8; 32]) -> bool,
) -> Option<u64> {
    let record = records.iter().find(|d| d["name"].as_str() == Some(name))?;
    let listed = |key: &str| record[key].as_array().is_some_and(|l| l.iter().any(|c| c.as_str() == Some(cap)));
    if listed("deniedCaps") {
        return None;
    }
    let cert = crate::identity::DeviceCert::from_json(&record["deviceCert"]);
    let target = cert.as_ref().map(|c| hex::encode(c.device_pub));
    let names_key = |e: &Value| target.as_deref().is_some_and(|t| e["targetKind"].as_u64() == Some(0x01) && e["target"].as_str() == Some(t));
    let carries = |e: &Value| e["permissions"].as_array().is_some_and(|p| p.iter().any(|c| c.as_str() == Some(cap)));
    // A revoke of a signed grant of `cap` for this key (or of all it held:
    // a tombstone with no permissions) that is NEWER than every grant of
    // `cap` for it: a decision, not an end. An older revoke, followed by a
    // newer grant that then lapsed, is an end (tombstones stay beside later
    // grants).
    let version = |e: &Value| e["version"].as_u64().unwrap_or(0);
    let newest_grant = store
        .iter()
        .filter(|e| e.get("type").and_then(|v| v.as_str()) == Some("cap_grant") && names_key(e) && carries(e))
        .map(version)
        .max();
    let covers = |e: &Value| carries(e) || e["permissions"].as_array().is_none_or(|p| p.is_empty());
    if store.iter().any(|e| {
        e.get("type").and_then(|v| v.as_str()) == Some(crate::capability::CAP_TOMBSTONE_TYPE)
            && names_key(e)
            && covers(e)
            && newest_grant.is_none_or(|g| version(e) > g)
    }) {
        return None;
    }
    if cert.as_ref().is_some_and(|c| other_source(&c.device_pub)) {
        return None;
    }
    let signed_ends: Vec<Option<u64>> = store
        .iter()
        .filter(|e| e.get("type").and_then(|v| v.as_str()) == Some("cap_grant") && names_key(e) && carries(e))
        .map(|e| e["expires"].as_u64())
        .collect();
    if listed("caps") {
        if let Some(t) = record["capExpires"][cap].as_u64() {
            if crate::capability::grant_active(t, now) {
                return None;
            }
            // A signed grant that runs past this end (or has none) was
            // another source; the one written WITH this end ends with it.
            if signed_ends.iter().any(|e| e.is_none_or(|e| e > t)) {
                return None;
            }
            return Some(t);
        }
    }
    let key = cert?.device_pub;
    if !crate::capability::device_grant_ended(store, &key, cap, now) {
        return None;
    }
    signed_ends.into_iter().flatten().max()
}

/// The bounded record grants whose end falls in `(after, now]`, as (device
/// name, capability, end), revoked capabilities left out. Pure.
pub(crate) fn grant_ends_between(records: &[Value], after: u64, now: u64) -> Vec<(String, String, u64)> {
    let mut out = Vec::new();
    for r in records {
        let Some(name) = r["name"].as_str() else { continue };
        let has = |key: &str, cap: &str| r[key].as_array().is_some_and(|l| l.iter().any(|c| c.as_str() == Some(cap)));
        let Some(ends) = r["capExpires"].as_object() else { continue };
        for (cap, t) in ends {
            let Some(t) = t.as_u64() else { continue };
            if t > after && t <= now && has("caps", cap) && !has("deniedCaps", cap) {
                out.push((name.to_string(), cap.clone(), t));
            }
        }
    }
    out.sort_by_key(|(_, _, t)| *t);
    out
}

/// The bounded grants that ended since the previous call (the daemon's ~2 s
/// devices scan), for its "dovm shell ended" line. The first call only starts
/// the clock, so a restart does not replay old ends.
pub(crate) fn grant_ends_passed(now: u64) -> Vec<(String, String, u64)> {
    static LAST: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    // A store that cannot be read leaves the clock where it was, so the ends
    // in between are logged by the next scan that reads it.
    let records: Option<Vec<Value>> =
        std::fs::read_to_string(devices_path()).ok().and_then(|raw| serde_json::from_str(&raw).ok());
    let Some(records) = records else { return Vec::new() };
    grant_ends_step(&mut last, &records, now)
}

/// One step of [`grant_ends_passed`] over a store that was read: the first
/// call starts the clock; each later one returns the ends since the last.
/// Pure over `last`.
pub(crate) fn grant_ends_step(last: &mut Option<u64>, records: &[Value], now: u64) -> Vec<(String, String, u64)> {
    let Some(after) = last.replace(now) else { return Vec::new() };
    if now <= after {
        return Vec::new();
    }
    grant_ends_between(records, after, now)
}

/// The latest end among live grants naming this device key that carry `cap`.
fn latest_live_device_end(store: &[Value], device_pub: &[u8; 32], cap: &str, now: u64) -> Option<u64> {
    let target = hex::encode(device_pub);
    store
        .iter()
        .filter(|e| {
            e.get("type").and_then(|v| v.as_str()) == Some("cap_grant")
                && e["targetKind"].as_u64() == Some(0x01)
                && e["target"].as_str() == Some(target.as_str())
                && e["permissions"].as_array().is_some_and(|p| p.iter().any(|c| c.as_str() == Some(cap)))
                && crate::capability::grant_active(e["expires"].as_u64().unwrap_or(0), now)
        })
        .filter_map(|e| e["expires"].as_u64())
        .max()
}

/// Path-explicit deny-by-default check (testable).
#[allow(dead_code)]
pub(crate) fn device_allows_at(path: &Path, name: &str, capability: &str) -> bool {
    if capability == "transfer" {
        return true; // L0 baseline, never gated (spec §8)
    }
    device_caps_at_time(path, name, crate::capability::now_secs())
        .map(|c| c.iter().any(|g| g == capability))
        .unwrap_or(false)
}

/// L1-a (spec §8 / gate 5): deny-by-default capability enforcement hook. A
/// gated action is allowed only if the device's record grants the capability.
/// "transfer" is the L0 baseline (always allowed, even for empty caps) so this
/// never regresses existing send/recv. Wired now; future L-layers add caps.
#[allow(dead_code)] // enforcement hook (gate 5); exercised by the capability gate
pub(crate) fn device_allows(name: &str, capability: &str) -> bool {
    if capability == "transfer" {
        return true; // L0 baseline, never gated (spec §8)
    }
    device_caps(name)
        .map(|c| c.iter().any(|g| g == capability))
        .unwrap_or(false)
}

/// Grant or revoke a capability on an EXISTING known device, preserving its
/// secret and any other caps. Promotes a v1 record (no `caps`) to v2 with the
/// back-compat baseline `["transfer"]` first, so granting `shell` never silently
/// drops `transfer`. Deny-by-default consent for `tunlion grant`/`revoke`.
/// Returns Err if the device is unknown (you can't grant a stranger a shell).
/// Has the owner explicitly revoked this capability from this device?
///
/// #244: `revoke <device> shell` wrote caps, and the blanket `up --shell`
/// policy never read caps: `ShellPolicy::All => true`, name and caps ignored.
/// So the command printed "revoked 'shell' from 'X'" and the shell kept
/// working. Worse for a vouched record, which has no certificate, so
/// the certificate revoke bailed too and NEITHER verb could reach it. The
/// operator ran the security verb, got a success line, and lost nothing.
///
/// A grant is a capability. A revoke is a DECISION, and a decision has to
/// outrank a policy default or it is not a decision. This is the durable record
/// of that decision, and the blanket policy is now subordinate to it.
pub(crate) fn device_capability_denied(name: &str, capability: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(devices_path()) else {
        return false;
    };
    let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) else {
        return false;
    };
    arr.iter()
        .find(|d| d["name"].as_str() == Some(name))
        .and_then(|d| d["deniedCaps"].as_array())
        .is_some_and(|list| list.iter().any(|c| c.as_str() == Some(capability)))
}

pub(crate) fn device_set_cap(
    name: &str,
    capability: &str,
    grant: bool,
    expires: Option<u64>,
) -> Result<()> {
    let capability = crate::capability::canonical_capability(capability)?;
    let mut found = false;
    with_devices_mut(|arr| {
        for d in arr.iter_mut() {
            if d["name"].as_str() != Some(name) {
                continue;
            }
            found = true;
            // #244: a revoke is a decision, not just the absence of a grant, so
            // record it durably where the blanket shell policy can see it.
            // Without this, `revoke <dev> shell` under `up --shell` printed
            // success and changed nothing, because auto_allows reads no caps.
            {
                let mut denied: Vec<String> = d
                    .get("deniedCaps")
                    .and_then(|c| c.as_array())
                    .map(|l| {
                        l.iter()
                            .filter_map(|c| c.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                denied.retain(|c| c != &capability);
                if !grant {
                    denied.push(capability.clone());
                }
                denied.sort();
                denied.dedup();
                d["deniedCaps"] = json!(denied);
            }
            // Current caps: v1 (absent) reads as the transfer baseline.
            let mut caps: Vec<String> = match d.get("caps").and_then(|c| c.as_array()) {
                Some(list) => list
                    .iter()
                    .filter_map(|c| c.as_str().map(String::from))
                    .collect(),
                None => vec!["transfer".to_string()],
            };
            caps.retain(|c| c != &capability);
            if grant {
                caps.push(capability.to_string());
            }
            if let Some(obj) = d.as_object_mut() {
                obj.insert("v".into(), json!(2));
                obj.insert("caps".into(), json!(caps));
                let mut cap_expires = obj
                    .get("capExpires")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                if grant {
                    if let Some(expiry) = expires {
                        cap_expires.insert(capability.to_string(), json!(expiry));
                    } else {
                        cap_expires.remove(&capability);
                    }
                } else {
                    cap_expires.remove(&capability);
                }
                obj.insert("capExpires".into(), json!(cap_expires));
                let mut sources = obj
                    .get("capSources")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                if grant && expires.is_some() {
                    sources.insert(capability.to_string(), json!("legacy"));
                } else {
                    sources.remove(&capability);
                }
                obj.insert("capSources".into(), json!(sources));
            }
        }
        if !found {
            return Err(anyhow::anyhow!(
                "no known device named '{name}', run `tunlion devices` to see who you've paired"
            ));
        }
        Ok(())
    })
}

pub(crate) fn mark_bounded_cap_source(name: &str, capability: &str, source: &str) -> Result<()> {
    crate::devices_store::store().mark_bounded_cap_source(name, capability, source)
}

/// Which key an owner-signed grant names.
///
/// `Device` is the default and the only scope `tunlion grant <device>` used to
/// MEAN: the grant names the device's own key (target kind 0x01), so it reaches
/// exactly the device the operator typed. The writers used to sign every grant
/// to the peer's USER key (0x00), and a user-targeted grant matches every device
/// that user has certified. For a device of my own fleet that user key is MINE,
/// so `grant laptop shell` granted shell to the whole fleet under authoritative
/// evaluation and `revoke laptop shell` took it from all of them.
///
/// `User` is the documented per-person wildcard (docs/design-groups-tags-caps.md
/// 4.1: grant `User(Alice)` and every device Alice owns inherits it). It stays
/// available, but only when asked for by name (`--user`), never as the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantScope {
    Device,
    User,
}

impl GrantScope {
    /// The (target kind, target key) an op for this certified peer names.
    pub(crate) fn target(self, cert: &crate::identity::DeviceCert) -> (u8, [u8; 32]) {
        let t = match self {
            GrantScope::Device => crate::capability::CapTarget::Device(cert.device_pub),
            GrantScope::User => crate::capability::CapTarget::User(cert.user_pub),
        };
        (t.kind_byte(), t.target_bytes())
    }
}

/// Make sure the owner's "self" header exists, creating the genesis header when
/// it does not, and return it.
pub(crate) fn ensure_self_header(
    store: &mut Vec<Value>,
    user_key: &crate::identity::UserKey,
) -> Result<crate::capability::CapHeader> {
    let pk = user_key.public_key_bytes();
    let existing = store
        .iter()
        .find(|e| {
            e.get("type").and_then(|v| v.as_str()) == Some("cap_header")
                && e["resource"].as_str() == Some("self")
        })
        .and_then(crate::capability::CapHeader::from_json);
    if let Some(h) = existing {
        return Ok(h);
    }
    let mut hdr = crate::capability::CapHeader {
        resource: crate::capability::self_resource_id(&pk),
        epoch: 0,
        owner_pub: pk,
        nonce: crate::capability::self_resource_nonce(),
        floors: vec![],
        issued_at: crate::capability::now_secs(),
        prev_owner_pub: None,
        prev_header_hash: None,
        sig: [0; 64],
    };
    hdr.sig = crate::capability::sign_cap_header(&hdr, user_key.keypair());
    let mut value = hdr.to_json();
    value["resource"] = json!("self");
    store.push(value);
    crate::capability::CapHeader::from_json(store.last().expect("just pushed"))
        .ok_or_else(|| anyhow::anyhow!("capability store header did not round-trip"))
}

/// Mint one owner-signed op for (target, resource) at a version strictly above
/// everything the store has recorded for that key, revoke tombstones included,
/// so a regrant after a revoke lands above the tombstone instead of being
/// refused by it.
pub(crate) fn sign_next_cap_op(
    store: &[Value],
    user_key: &crate::identity::UserKey,
    kind: crate::capability::CapOpKind,
    (target_kind, target): (u8, [u8; 32]),
    resource: &str,
    permissions: Vec<String>,
    expires: u64,
) -> crate::capability::CapOp {
    let pk = user_key.public_key_bytes();
    let latest = crate::capability::latest_op_version(store, &pk, resource, target_kind, &target);
    let mut op = crate::capability::CapOp {
        op: kind,
        grantor: pk,
        target_kind,
        target,
        resource: resource.to_string(),
        permissions,
        expires,
        issued_at: crate::capability::now_secs(),
        version: crate::capability::hlc_next(latest, crate::capability::now_ms()),
        sig: [0; 64],
    };
    op.sig = crate::capability::sign_cap_op(&op, user_key.keypair());
    op
}

/// Does a live user-wide grant (target kind 0x00, the peer's user key) from
/// `grantor` carry `capability` for this peer? Such a grant authorizes the
/// device whatever happens to its own device-targeted grant, so a per-device
/// revoke has to know about it.
pub(crate) fn user_wide_grant_covers(
    store: &[Value],
    grantor: &[u8; 32],
    cert: &crate::identity::DeviceCert,
    capability: &str,
) -> bool {
    let (kind, target) = GrantScope::User.target(cert);
    let (grantor_hex, target_hex) = (hex::encode(grantor), hex::encode(target));
    let now = crate::capability::now_secs();
    store.iter().any(|e| {
        e.get("type").and_then(|v| v.as_str()) == Some("cap_grant")
            && e["grantor"].as_str() == Some(grantor_hex.as_str())
            && e["resource"].as_str() == Some("self")
            && e["targetKind"].as_u64().unwrap_or(0) == kind as u64
            && e["target"].as_str() == Some(target_hex.as_str())
            && crate::capability::grant_active(e["expires"].as_u64().unwrap_or(0), now)
            && e["permissions"]
                .as_array()
                .is_some_and(|p| p.iter().any(|c| c.as_str() == Some(capability)))
    })
}

/// The owner-signed Revoke ops `tunlion revoke <device> <cap>` applies, and
/// whether a user-wide grant had to be taken with it.
///
/// The first op names the same key the grant named (`scope`). When revoking a
/// DEVICE grant and a live user-wide grant still carries the capability for
/// this peer, a second op revokes that too: otherwise the device keeps the
/// capability through its user key and the revoke reports success while
/// changing nothing. A revoke errs toward removing access.
pub(crate) fn signed_revoke_ops(
    store: &[Value],
    user_key: &crate::identity::UserKey,
    cert: &crate::identity::DeviceCert,
    capability: &str,
    scope: GrantScope,
) -> (Vec<crate::capability::CapOp>, bool) {
    let expires = crate::capability::now_secs().saturating_add(90 * 24 * 3600);
    let revoke = |target| {
        sign_next_cap_op(
            store,
            user_key,
            crate::capability::CapOpKind::Revoke,
            target,
            "self",
            vec![capability.to_string()],
            expires,
        )
    };
    let mut ops = vec![revoke(scope.target(cert))];
    let also_user_wide = scope == GrantScope::Device
        && user_wide_grant_covers(store, &user_key.public_key_bytes(), cert, capability);
    if also_user_wide {
        ops.push(revoke(GrantScope::User.target(cert)));
    }
    (ops, also_user_wide)
}

/// Add the authoritative owner-signed bounded grant when the peer is certified.
/// Uncertified peers intentionally retain the legacy `capExpires` fallback.
///
/// The grant names the DEVICE key (see `GrantScope`): approving one device's
/// request must not hand the capability to every device its user certified.
pub(crate) fn issue_signed_bounded_grant(
    device: &str,
    capability: &str,
    expires: u64,
) -> Result<bool> {
    let Some(user_key) = load_owner_key() else {
        return Ok(false);
    };
    let Some(peer_cert) = device_cert_for(device) else {
        return Ok(false);
    };
    peer_cert.verify(crate::identity::now_secs()).map_err(|_| {
        anyhow::anyhow!("peer identity cert for '{device}' is expired; re-pair to refresh it")
    })?;
    let config_dir = crate::settings::config_dir();
    let mut store = crate::capability::load_cap_store(&config_dir);
    let pk = user_key.public_key_bytes();
    ensure_self_header(&mut store, &user_key)?;
    let op = sign_next_cap_op(
        &store,
        &user_key,
        crate::capability::CapOpKind::Grant,
        GrantScope::Device.target(&peer_cert),
        "self",
        vec![capability.into()],
        expires,
    );
    let mut value = op.to_json();
    value["type"] = json!("cap_grant");
    store.push(value);
    crate::capability::update_ratchet(&mut store, &pk, op.issued_at)?;
    crate::capability::save_and_list_revoked(&store, &config_dir)?;
    Ok(true)
}

pub(crate) fn devices_remove(name: &str) -> Result<()> {
    crate::devices_store::store().devices_remove(name)
}

#[cfg(test)]
mod ended_tests {
    use super::{cap_ended_at_in, grant_ends_between, grant_ends_step};
    use serde_json::{Value, json};

    const NOW: u64 = 1_796_032_800;
    const KEY: [u8; 32] = [0xa2; 32];
    fn no_other(_: &[u8; 32]) -> bool { false }
    const NONE: &dyn Fn(&[u8; 32]) -> bool = &no_other;

    fn cert() -> Value {
        json!({"devicePub": hex::encode(KEY), "userPub": hex::encode([0x22u8; 32]), "expires": NOW + 86400, "issued": 1u64, "sig": hex::encode([0u8; 64])})
    }
    fn signed(kind: &str, perms: &[&str], expires: Option<u64>) -> Value {
        signed_v(kind, perms, expires, 1)
    }
    fn signed_v(kind: &str, perms: &[&str], expires: Option<u64>, version: u64) -> Value {
        json!({"type": kind, "targetKind": 1, "target": hex::encode(KEY), "permissions": perms, "expires": expires, "version": version})
    }

    /// #881: a bounded grant whose end passed is "ended at", one still
    /// running or never bounded is not, and a revoked one never is (a revoke
    /// is a decision, and its refusal says so).
    #[test]
    fn an_ended_grant_is_told_apart_from_a_revoke_and_from_never_granted() {
        let records = vec![
            json!({"name": "dovm", "caps": ["transfer", "shell"], "capExpires": {"shell": NOW - 60}}),
            json!({"name": "running", "caps": ["shell"], "capExpires": {"shell": NOW + 60}}),
            json!({"name": "open", "caps": ["shell"]}),
            json!({"name": "revoked", "caps": ["transfer"], "deniedCaps": ["shell"], "capExpires": {"shell": NOW - 60}}),
            json!({"name": "never", "caps": ["transfer"]}),
        ];
        assert_eq!(cap_ended_at_in(&records, &[], "dovm", "shell", NOW, NONE), Some(NOW - 60));
        assert_eq!(cap_ended_at_in(&records, &[], "dovm", "transfer", NOW, NONE), None);
        assert_eq!(cap_ended_at_in(&records, &[], "running", "shell", NOW, NONE), None);
        assert_eq!(cap_ended_at_in(&records, &[], "open", "shell", NOW, NONE), None);
        assert_eq!(cap_ended_at_in(&records, &[], "revoked", "shell", NOW, NONE), None);
        assert_eq!(cap_ended_at_in(&records, &[], "never", "shell", NOW, NONE), None);
        assert_eq!(cap_ended_at_in(&records, &[], "unknown", "shell", NOW, NONE), None);
    }

    /// #881 review: an end is the cause only when the record grant was the
    /// only source. A stale end (an approval last week) next to an owner
    /// fleet grant, a signed grant that outlasts it, or a signed revoke is
    /// not "ended at": the withdrawal reads as what it was.
    #[test]
    fn a_stale_end_beside_another_source_is_not_called_an_end() {
        let week = NOW - 7 * 86400;
        let records = vec![json!({"name": "dovm", "caps": ["shell"], "capExpires": {"shell": week}, "deviceCert": cert()})];
        assert_eq!(cap_ended_at_in(&records, &[], "dovm", "shell", NOW, NONE), Some(week), "alone, it is the end");
        let fleet: &dyn Fn(&[u8; 32]) -> bool = &|k| *k == KEY;
        assert_eq!(cap_ended_at_in(&records, &[], "dovm", "shell", NOW, fleet), None, "an owner fleet grant held it too");
        let later = vec![signed("cap_grant", &["shell"], Some(NOW - 10))];
        assert_eq!(cap_ended_at_in(&records, &later, "dovm", "shell", NOW, NONE), None, "a signed grant outlasted it");
        let open = vec![signed("cap_grant", &["shell"], None)];
        assert_eq!(cap_ended_at_in(&records, &open, "dovm", "shell", NOW, NONE), None);
        let tomb = vec![signed(crate::capability::CAP_TOMBSTONE_TYPE, &[], None)];
        assert_eq!(cap_ended_at_in(&records, &tomb, "dovm", "shell", NOW, NONE), None, "a signed revoke is a revoke");
        // The signed grant written WITH the approval ends with it: still an end.
        let same = vec![signed("cap_grant", &["shell"], Some(week))];
        assert_eq!(cap_ended_at_in(&records, &same, "dovm", "shell", NOW, NONE), Some(week));
    }

    /// #881 re-review: a revoke counts only when it carries this capability
    /// (or all of the key's) and is NEWER than the newest grant of it.
    /// Tombstones stay beside later grants: an old `revoke dovm shell`, then
    /// an approved hour that lapsed, is an end, not a revoke.
    #[test]
    fn only_a_revoke_newer_than_the_grant_is_a_revoke() {
        let end = NOW - 60;
        let records = vec![json!({"name": "dovm", "caps": ["shell"], "capExpires": {"shell": end}, "deviceCert": cert()})];
        let at = |store: Vec<Value>| cap_ended_at_in(&records, &store, "dovm", "shell", NOW, NONE);
        let old_revoke = signed_v(crate::capability::CAP_TOMBSTONE_TYPE, &["shell"], None, 3);
        let grant = signed_v("cap_grant", &["shell"], Some(end), 4);
        assert_eq!(at(vec![old_revoke.clone(), grant.clone()]), Some(end), "an old revoke, then a newer grant that lapsed: ended");
        let new_revoke = signed_v(crate::capability::CAP_TOMBSTONE_TYPE, &["shell"], None, 5);
        assert_eq!(at(vec![grant.clone(), new_revoke]), None, "a revoke newer than the grant: revoked");
        let whole_key = signed_v(crate::capability::CAP_TOMBSTONE_TYPE, &[], None, 5);
        assert_eq!(at(vec![grant.clone(), whole_key]), None, "a newer revoke of all the key held");
        let other_cap = signed_v(crate::capability::CAP_TOMBSTONE_TYPE, &["mount"], None, 5);
        assert_eq!(at(vec![grant, other_cap]), Some(end), "a revoke of another capability is not this one");
    }

    /// The daemon log's "dovm shell ended" comes from the ends that fall
    /// between two scans: each end once, none before the clock started, and
    /// never a revoked capability.
    #[test]
    fn each_end_is_logged_once_between_scans() {
        let records = vec![
            json!({"name": "dovm", "caps": ["shell", "mount"], "capExpires": {"shell": NOW, "mount": NOW + 100}}),
            json!({"name": "pop-os", "caps": ["transfer"], "deniedCaps": ["shell"], "capExpires": {"shell": NOW}}),
        ];
        assert_eq!(grant_ends_between(&records, NOW - 2, NOW), vec![("dovm".into(), "shell".into(), NOW)]);
        assert!(grant_ends_between(&records, NOW, NOW + 2).is_empty(), "already logged");
        assert_eq!(grant_ends_between(&records, NOW + 98, NOW + 100), vec![("dovm".into(), "mount".into(), NOW + 100)]);
        // The clock: the first step starts it, the next reports what passed.
        // (A store that cannot be read never reaches a step, so it never
        // moves the clock past an end.)
        let mut last = None;
        assert!(grant_ends_step(&mut last, &records, NOW - 5).is_empty());
        assert_eq!(grant_ends_step(&mut last, &records, NOW + 1), vec![("dovm".into(), "shell".into(), NOW)]);
        assert_eq!(last, Some(NOW + 1));
    }
}
