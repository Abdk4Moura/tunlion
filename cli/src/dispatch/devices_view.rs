//! The `devices --json` rows and envelope, and the daemon's answering links
//! that decide each row's online state. Shared with `requests --json`.

use super::*;

/// `devices --json`: the rows in the shared `--json` envelope. Pure.
pub(crate) fn devices_json_envelope(rows: Vec<Value>, l3: Value) -> Value {
    // `data.l3` is the LOCAL endpoint's live state, shared by every row: a
    // stored overlay address does not become reachable because it is listed.
    json!({
        "ok": true,
        "verb": "devices",
        "schema": 2,
        "data": { "devices": rows, "l3": l3 }
    })
}


pub(super) async fn answering_links(warm: Option<Value>) -> Option<Value> {
    let warm = warm?;
    // Each warm link is pinged under its identity: its key (as the key name a
    // request goes under) when it proved one, else its name. Two devices that
    // go by one name are two links with two answers.
    let links: Vec<(String, String)> = warm["links"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|l| l["warm"].as_bool() == Some(true))
        .filter_map(|l| Some((link_id(l)?, link_address(l)?)))
        .collect();
    let verdicts: Vec<(String, Result<(), String>)> = futures_util::future::join_all(links.into_iter().map(|(id, addr)| async move {
        let v = ctl::try_ping_verdict(&addr).await.map(|_| ());
        (id, v)
    }))
    .await;
    Some(split_by_ping(warm, &verdicts))
}

/// A warm link's key, when it proved one.
fn link_key(l: &Value) -> Option<[u8; 32]> {
    l["key"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
}

/// What a link is known by in a ping verdict: its key in hex, else its name.
pub(crate) fn link_id(l: &Value) -> Option<String> {
    link_key(l).map(hex::encode).or_else(|| l["name"].as_str().map(str::to_string))
}

/// What a ping for this link is addressed to: its key name, else its name.
fn link_address(l: &Value) -> Option<String> {
    link_key(l)
        .map(|k| filament_peerloop::device_ref::DeviceRef::for_key(&k, None).key_name)
        .or_else(|| l["name"].as_str().map(str::to_string))
}

/// The daemon's answer when it holds no link to a device's DAEMON.
const NO_DAEMON_LINK: &str = "no warm link";

/// What `list-warm` listed, sorted by what each ping said. Pure.
///
/// - The daemon link answered: the device is there.
/// - `no warm link`: the daemon holds no link to that device's daemon, so the
///   listed link reaches one of its command processes (the owner's `tunlion
///   shell` from a laptop). list-warm lists only a link whose peer is present
///   (`peer_present`), so the device is there.
/// - Anything else (the daemon link stayed silent, or our daemon did not
///   reply in time): the device is not shown there. A frozen or powered-off
///   peer keeps a direct link "alive" until the QUIC idle timeout and the
///   daemon stamps `lastSeen` for it meanwhile; a fresh stamp must not undo
///   the failed ping, so the name is listed in `silent`.
pub(crate) fn split_by_ping(mut warm: Value, verdicts: &[(String, Result<(), String>)]) -> Value {
    let present = |r: &Result<(), String>| match r {
        Ok(()) => true,
        Err(e) => e == NO_DAEMON_LINK,
    };
    // Verdicts are by link identity (`link_id`): key, else name.
    let here: std::collections::HashSet<&str> =
        verdicts.iter().filter(|(_, r)| present(r)).map(|(n, _)| n.as_str()).collect();
    let silent_ids: std::collections::HashSet<&str> =
        verdicts.iter().filter(|(_, r)| !present(r)).map(|(n, _)| n.as_str()).collect();
    let mut silent: Vec<String> = Vec::new();
    if let Some(links) = warm.get_mut("links").and_then(Value::as_array_mut) {
        for l in links.iter() {
            if link_id(l).is_some_and(|id| silent_ids.contains(id.as_str())) {
                if let Some(n) = l["name"].as_str() {
                    silent.push(n.to_string());
                }
            }
        }
        links.retain(|l| link_id(l).is_some_and(|id| here.contains(id.as_str())));
    }
    warm["silent"] = json!(silent);
    warm
}

/// The names [`split_by_ping`] found silent. Empty for a reply without them.
pub(crate) fn silent_names(warm: Option<&Value>) -> std::collections::HashSet<String> {
    warm.and_then(|w| w["silent"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(str::to_string))
        .collect()
}

/// The rows of `devices --json` (`data.devices`), one per stored device: what
/// the gate enforces now, liveness from the daemon's answering links, and the
/// address. Shared by `devices --json` and `requests --json` so both say the
/// same. Read through `listing`'s snapshot of the stores.
pub(crate) async fn devices_json_rows_in(
    all: &[(String, String)],
    listing: &crate::listing_snapshot::Listing,
) -> Vec<Value> {
    let warm = answering_links(ctl::try_list_warm().await).await;
    listing.run(|| devices_json_rows_from(all, warm.as_ref()))
}

/// [`devices_json_rows_in`] once the daemon's answering links are known.
/// Every device's row reads the stores through one snapshot
/// (`listing_snapshot`): a store open and an engine per answer made the
/// listing take seconds to minutes on a mesh with many devices.
pub(crate) fn devices_json_rows_from(all: &[(String, String)], warm: Option<&Value>) -> Vec<Value> {
    let entries = device_entries(warm);
    // A row is about a KEY: two devices can go by one name (a reset device
    // and its replacement), so liveness, the record and every fix-up below
    // are read by key whenever the entry has one.
    let online_by_key: std::collections::HashMap<[u8; 32], Option<bool>> =
        entries.iter().filter_map(|e| e.key.map(|k| (k, e.online))).collect();
    let online: std::collections::HashMap<String, Option<bool>> =
        entries.iter().filter(|e| e.key.is_none()).map(|e| (e.name.clone(), e.online)).collect();
    let records: Vec<Value> = crate::listing_snapshot::device_records();
    let record_keys: std::collections::HashSet<[u8; 32]> = records
        .iter()
        .filter_map(|r| r["deviceCert"]["devicePub"].as_str())
        .filter_map(|h| hex::decode(h).ok())
        .filter_map(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .collect();
    let now = identity::now_secs();
    let mesh_name = crate::l3::mesh_name();
    // The first pair secret and the first record under each name, as a
    // lookup by name finds them, indexed once rather than scanned per row.
    let mut secrets: std::collections::HashMap<&str, &String> = std::collections::HashMap::new();
    for (n, s) in all {
        secrets.entry(n.as_str()).or_insert(s);
    }
    let mut by_name: std::collections::HashMap<&str, &Value> = std::collections::HashMap::new();
    for r in &records {
        if let Some(n) = r["name"].as_str() {
            by_name.entry(n).or_insert(r);
        }
    }
    // Every device the human list shows, not only the ones holding a pair
    // secret: a fleet sibling is indexed without one, and one known only from
    // the owner's roster has no record here at all. Listing `all` alone made a
    // Mac with four sibling devices count "1 of 1" (`requests --json`).
    let rows: Vec<(String, Option<String>, crate::fleet_ui::devices::DeviceTier, Option<[u8; 32]>)> = entries
        .iter()
        .map(|e| {
            // Only a row about a stored record reads that record's secret.
            let is_record = e.key.is_none_or(|k| record_keys.contains(&k));
            let secret = is_record.then(|| secrets.get(e.name.as_str()).map(|s| (*s).clone())).flatten();
            (e.name.clone(), secret, e.tier, e.key)
        })
        .collect();
    let keys: Vec<Option<[u8; 32]>> = rows.iter().map(|r| r.3).collect();
    let arr: Vec<Value> = rows
        .iter()
        .map(|(n, s, tier, key)| {
            // A row whose key no record holds (an owner's device known by its
            // signed Enrol) is not the record that happens to share its name.
            let is_record = key.is_none_or(|k| record_keys.contains(&k));
            if *tier == crate::fleet_ui::devices::DeviceTier::MeshRoster {
                // Known by name and key from the owner's roster, never in
                // contact here: nothing is granted here and liveness is
                // unknown (#217).
                return json!({
                    "name": n,
                    "tier": tier_word(*tier),
                    "ephemeral": false,
                    "channel": Value::Null,
                    "caps": [],
                    "state": "active",
                    "lastSeen": Value::Null,
                    "address": "",
                    "mesh": crate::l3::device_host(n, mesh_name.as_deref()),
                    "online": Value::Null,
                    "route": Value::Null,
                    "status": Value::Null,
                });
            }
            let (last_seen, v6, v4) = if is_record { devices_info(n).unwrap_or((0, None, None)) } else { (0, None, None) };
            let addr = v6.clone().or_else(|| v4.clone()).unwrap_or_default();
            let mesh = crate::l3::device_host(n, mesh_name.as_deref());
            // What the gate enforces now: state, effective
            // caps, cert expiry and the access deadline.
            let record = if is_record { by_name.get(n.as_str()).copied() } else { None };
            let access = record
                .map(|r| crate::device_access::device_access_json(r, now))
                .unwrap_or_else(|| json!({ "state": "active", "effectiveCaps": effective_device_caps(n) }));
            // `caps` IS the effective set: empty once the
            // device expired, lapsed or was revoked.
            let caps = access["effectiveCaps"].clone();
            let ephemeral = record.is_some_and(filament_peerloop::recv::store::record_is_ephemeral);
            json!({
                "name": n,
                "tier": tier_word(*tier),
                "ephemeral": ephemeral,
                // A fleet sibling has no pair secret, so no pair channel.
                "channel": s.as_deref().map_or(Value::Null, |s| json!(channel_of(s))),
                "caps": caps,
                "grantedCaps": access["grantedCaps"].clone(),
                "state": access["state"].clone(),
                "certExpires": access["certExpires"].clone(),
                // The end of ALL its access here (an invitation's deadline);
                // null when there is none. A capability can end sooner:
                // `capEnds` names each one that has its own end (#881).
                "accessUntil": access["accessUntil"].clone(),
                "capEnds": cap_ends_json(n, &caps, now),
                "invitationEnds": access["invitationEnds"].clone(),
                // null when never seen, not 0 (which read as 1970).
                "lastSeen": (last_seen > 0).then_some(last_seen),
                "address": addr,
                "mesh": mesh,
                // Live, not remembered: the daemon's link
                // to it answered a liveness ping just now,
                // or a link from any process here saw it
                // within PRESENCE_FRESH_SECS
                // (device_view::presence).
                "online": key.and_then(|k| online_by_key.get(&k).copied()).or_else(|| online.get(n).copied()).flatten(),
                // The held link's route: `lan`, `direct` or `relay`
                // (null with no held link).
                "route": crate::warm_route_kind(warm, n),
                // What this own device last said of its lockdown (true,
                // false, or null when it said nothing): information only.
                "lockdown": crate::sibling_lockdown(warm, n),
                // The human row's word for the same
                // value, not a second opinion.
                "status": match key.and_then(|k| online_by_key.get(&k).copied()).or_else(|| online.get(n).copied()).flatten() {
                    Some(true) => json!("online"),
                    Some(false) => json!("offline"),
                    None => Value::Null,
                },
            })
        })
        .collect();
    let mut arr = arr;
    // The owner's devices known only by their signed Enrol (no record): the
    // row names its key, and how it is a member.
    // Its row is shown by its label ([`member_labels_here`]); everything
    // read by name is read by its key name, the name that addresses it.
    let enrolled = crate::device_names::enrolled_members_here();
    let labels = member_labels_here(warm);
    for (row, key) in arr.iter_mut().zip(&keys) {
        let (Some(k), Some(n)) = (key, row["name"].as_str().map(str::to_string)) else { continue };
        // A row about a stored record is built from it; only a device known by
        // its signed Enrol alone is filled here, by its KEY, never by a name
        // another device may share.
        if record_keys.contains(k) || !enrolled.contains(k) {
            continue;
        }
        let device = DeviceRef::resolve(k, &labels);
        row["key"] = json!(device.key_hex());
        row["keyName"] = json!(device.key_name);
        row["membership"] = json!({ "by": "owner" });
        // The host is the row's own name (the owner-signed one), the label
        // the zone serves; its key name is only the fallback label.
        row["mesh"] = json!(crate::l3::device_host(&n, mesh_name.as_deref()));
        row["address"] = json!(filament_overlay::addr_from_pubkey(&device.key).to_string());
        row["route"] = json!(crate::warm_route_kind(warm, &device.key_name));
        row["lockdown"] = json!(crate::sibling_lockdown(warm, &device.key_name));
    }
    // The owner's signed name is the device's name, even where its pairing
    // record still holds the name it paired under: by the row's key.
    let given = crate::device_names::given_names_here();
    for (row, key) in arr.iter_mut().zip(&keys) {
        let Some(k) = key else { continue };
        if !record_keys.contains(k) {
            continue;
        }
        if let Some(g) = given.get(k) {
            if row["name"].as_str() != Some(g.as_str()) {
                row["recordName"] = row["name"].clone();
                row["name"] = json!(g);
            }
        }
    }
    let known = crate::device_names::known_devices();
    for (row, key) in arr.iter_mut().zip(&keys) {
        if row["address"].as_str().is_some_and(str::is_empty) {
            let a = match key {
                Some(k) => Some(filament_overlay::addr_from_pubkey(k).to_string()),
                None => row["name"].as_str().and_then(|n| address_of_row(n, &known, &given)),
            };
            if let Some(a) = a {
                row["address"] = json!(a);
            }
        }
    }
    for (row, key) in arr.iter_mut().zip(&keys) {
        let key = key.or_else(|| row["name"].as_str().and_then(|n| crate::device_names::key_named(&known, &given, n)));
        complete_row(row, key);
    }
    arr.extend(key_member_rows(&records, warm, &labels));
    arr
}

#[cfg(test)]
mod row_fields_tests {
    use super::*;

    /// A row from a pair record (the shape the builder gives a paired device)
    /// carries every field a roster-only row does.
    #[test]
    fn every_row_carries_the_full_field_set() {
        let a = [7u8; 32];
        let mut paired = json!({ "name": "pixel", "tier": "paired", "address": "", "online": true });
        complete_row(&mut paired, Some(a));
        for f in ROW_FIELDS {
            assert!(paired.get(f).is_some_and(|v| !v.is_null() && v != ""), "row lacks {f}: {paired}");
        }
        assert_eq!(paired["key"], json!(hex::encode(a)));
        assert_eq!(paired["membership"]["by"], json!("pair"));
        assert_eq!(paired["address"], json!(filament_overlay::addr_from_pubkey(&a).to_string()));
        // A row that already says how it is a member keeps it.
        let mut owned = json!({ "name": "mac", "membership": { "by": "owner" }, "key": hex::encode(a) });
        complete_row(&mut owned, Some(a));
        assert_eq!(owned["membership"]["by"], json!("owner"));
    }
}

/// The fields every `devices --json` row carries, whichever record the row
/// came from (pair record, fleet sibling, owner roster, signed enrolment, join
/// key). Consumers read these without asking which builder made the row.
pub(crate) const ROW_FIELDS: [&str; 5] = ["name", "key", "keyName", "address", "membership"];

/// Fill what a row lacks from the device key its name resolves to. A row built
/// from a pair record had no `key` while a roster-only row had one: two
/// builders, two field sets. Pure.
pub(crate) fn complete_row(row: &mut Value, key: Option<DeviceKey>) {
    let Some(key) = key else { return };
    let missing = |row: &Value, f: &str| row.get(f).is_none_or(|v| v.is_null() || v == "");
    if missing(row, "key") {
        row["key"] = json!(hex::encode(key));
    }
    if missing(row, "keyName") {
        row["keyName"] = json!(filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name);
    }
    if missing(row, "address") {
        row["address"] = json!(filament_overlay::addr_from_pubkey(&key).to_string());
    }
    if missing(row, "membership") {
        row["membership"] = json!({ "by": "pair" });
    }
}

/// The overlay address a listed device has: derived from its device key by
/// one rule, whoever lists it and however it came to be known (pair record,
/// fleet sibling, owner roster, signed enrolment). A device the list can name
/// has its key in the store, so the list never prints an address-less row for
/// a member: the row says where the device is, as its own record would.
pub(crate) fn address_of_row(
    name: &str,
    known: &[crate::device_names::Known],
    given: &std::collections::HashMap<[u8; 32], String>,
) -> Option<String> {
    crate::device_names::key_named(known, given, name).map(|k| filament_overlay::addr_from_pubkey(&k).to_string())
}

/// The names this device's own non-key names take: every device it knows by
/// a name, and its own.
fn taken_names() -> Vec<String> {
    let mut taken: Vec<String> = crate::device_names::known_devices()
        .into_iter()
        .map(|k| k.name)
        .filter(|n| !filament_peerloop::device_ref::DeviceRef::is_key_name(n))
        .collect();
    taken.push(crate::display_name());
    taken
}

/// The labels for the devices known here only by their key: members through
/// a join key, and the owner's devices known only by their Enrol. Each by
/// [`key_member_labels`] over the name its link gives ([`name_by_link`]),
/// all at once, so two of them saying one name are both labelled.
pub(crate) fn member_labels_here(warm: Option<&Value>) -> std::collections::HashMap<DeviceKey, String> {
    let enrolled = crate::device_names::enrolled_members_here();
    let mut devices = enrolled.clone();
    for m in crate::device_names::key_members_here() {
        if !devices.contains(&m.device) {
            devices.push(m.device);
        }
    }
    // The name the owner signed for it. Only a member through a join key, which
    // no owner object names, goes by the name its live link says; an enrolled
    // device never does.
    let given = crate::device_names::given_names_here();
    let by_link: std::collections::HashMap<DeviceKey, Option<String>> = devices
        .iter()
        .filter(|d| !given.contains_key(*d) && !enrolled.contains(*d))
        .map(|d| (*d, name_by_link(warm, d)))
        .collect();
    labels_for(&devices, &given, &by_link, &taken_names())
}

/// The label of each member: the owner's signed name outright (it is not a
/// claim the device makes, and it is among `taken` by definition: it must not
/// clash with itself), else what its link says, labelled with its key where
/// that name is taken or shared ([`key_member_labels`]). Pure.
pub(crate) fn labels_for(
    devices: &[DeviceKey],
    given: &std::collections::HashMap<DeviceKey, String>,
    by_link: &std::collections::HashMap<DeviceKey, Option<String>>,
    taken: &[String],
) -> std::collections::HashMap<DeviceKey, String> {
    let mut out: std::collections::HashMap<DeviceKey, String> =
        devices.iter().filter_map(|d| given.get(d).map(|n| (*d, n.clone()))).collect();
    let said: Vec<(DeviceKey, Option<String>)> = devices
        .iter()
        .filter(|d| !given.contains_key(*d))
        .map(|d| (*d, by_link.get(d).cloned().flatten()))
        .collect();
    let labels = key_member_labels(&said, taken);
    out.extend(said.into_iter().map(|(d, _)| d).zip(labels));
    out
}

/// The rows for devices that are members of this mesh through a join key and
/// have no record here (a record's row already lists its device). Shown by
/// the name the device's live link says it has, labelled with its key where
/// that name is taken ([`key_member_labels`]); addressed by key name only.
fn key_member_rows(
    records: &[Value],
    warm: Option<&Value>,
    labels: &std::collections::HashMap<DeviceKey, String>,
) -> Vec<Value> {
    let members: Vec<_> = crate::device_names::key_members_here()
        .into_iter()
        .filter(|m| {
            let hex = hex::encode(m.device);
            !records.iter().any(|r| r["deviceCert"]["devicePub"].as_str() == Some(hex.as_str()))
        })
        .collect();
    members
        .iter()
        .map(|m| {
            let device = DeviceRef::resolve(&m.device, labels);
            let online = crate::device_view::presence(warm, &device.key_name, Some(device.key));
            let mut row = key_member_row(
                m,
                &device.key_name,
                online,
                crate::warm_device_route(warm, &device.key_name),
            );
            row["name"] = json!(device.label);
            row
        })
        .collect()
}

type DeviceKey = [u8; 32];

/// The name the daemon's link to `device` gives it: the name the link
/// proved (its certificate's), else what the device's presence said of
/// itself (`said` in `list-warm`). Never its key name. Pure.
fn name_by_link(warm: Option<&Value>, device: &DeviceKey) -> Option<String> {
    let hex = hex::encode(device);
    let link = warm?
        .get("links")?
        .as_array()?
        .iter()
        .find(|l| l["key"].as_str() == Some(hex.as_str()))?;
    match link["name"].as_str() {
        Some(n) if !n.is_empty() && !DeviceRef::is_key_name(n) => Some(n.to_string()),
        _ => link["said"].as_str().map(str::to_string),
    }
}

pub(crate) use filament_peerloop::device_ref::{short_key, DeviceRef};

/// One device as every surface names it, resolved through `DeviceRef`.

/// The name a key member says it has, as it may be shown: the label rule
/// for typed names (letters, digits and dashes), and never a run of 20 or
/// more hex characters (which reads as a key). Pure.
fn usable_said(said: &str) -> Option<String> {
    let label = crate::device_names::user_label(said)?;
    let mut run = 0usize;
    for b in label.bytes() {
        run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= filament_peerloop::petname::KEY_NAME_HEX {
            return None;
        }
    }
    Some(label)
}

/// The labels for key members, in order: the name each says it has (a
/// claim about itself, display only), with its short key added where that
/// name is one of `taken` (this owner's own device names) or another key
/// member says the same name; "key 55f0 0019" when it says no usable name.
/// Never a key name. Pure.
pub(crate) fn key_member_labels(said: &[(DeviceKey, Option<String>)], taken: &[String]) -> Vec<String> {
    use crate::device_names::match_key;
    let names: Vec<Option<String>> = said.iter().map(|(_, s)| s.as_deref().and_then(usable_said)).collect();
    said.iter()
        .zip(&names)
        .map(|((key, _), name)| match name {
            None => short_key(key),
            Some(n) => {
                let mk = match_key(n);
                let clash = taken.iter().any(|t| match_key(t) == mk)
                    || names.iter().flatten().filter(|o| match_key(o) == mk).count() > 1;
                if clash { format!("{n} ({})", short_key(key)) } else { n.clone() }
            }
        })
        .collect()
}

/// The `--json` rows for members through a join key that have no record
/// here, for the human `devices` block. Temporary ones are counted there,
/// not listed; `devices --json` lists each one.
pub(crate) fn key_member_rows_here(warm: Option<&Value>) -> Vec<Value> {
    let records: Vec<Value> = crate::listing_snapshot::device_records();
    key_member_rows(&records, warm, &member_labels_here(warm))
}

fn key_member_groups(r: &Value) -> Vec<&str> {
    r["membership"]["groups"].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

/// The text of that block, from the `--json` rows. Temporary members (CI
/// runners, which come and go by the dozen under one key) are one line per
/// group, "6 runners (temporary, group ci), 2 online"; `devices --json`
/// lists each one (a `-v` view would mix debug logging into the list). Pure.
pub(crate) fn key_members_text(rows: &[Value], w: usize) -> String {
    use crate::fleet_ui::devices::{name_cell, status_cell};
    let mut out = vec![format!(
        "  {}  {}",
        ui::paint(ui::Tone::Bold, "KEY-JOINED"),
        ui::paint(ui::Tone::Dim, "members through a join key")
    )];
    let mut temporary: std::collections::BTreeMap<String, (usize, usize)> = std::collections::BTreeMap::new();
    for r in rows {
        let groups = key_member_groups(r);
        if r["ephemeral"].as_bool() == Some(true) {
            let e = temporary.entry(groups.join(",")).or_default();
            e.0 += 1;
            e.1 += usize::from(r["status"].as_str() == Some("online"));
            continue;
        }
        // `doctor`'s shape: name, one status word (the only colour), a
        // short detail. Its key and membership are in `devices --json`.
        let (word, tone) = match r["status"].as_str() {
            Some("online") => ("online", ui::Tone::Ok),
            Some("offline") => ("offline", ui::Tone::Dim),
            _ => ("unknown", ui::Tone::Dim),
        };
        out.push(format!(
            "    {} {}{}",
            name_cell(r["name"].as_str().unwrap_or(""), w),
            status_cell(word, tone),
            ui::paint(ui::Tone::Dim, &format!("group {}", groups.join(", "))),
        ));
    }
    for (groups, (n, online)) in &temporary {
        let what = if *n == 1 { "runner" } else { "runners" };
        let group = match groups.as_str() {
            "" => String::new(),
            g if g.contains(',') => format!(", groups {g}"),
            g => format!(", group {g}"),
        };
        out.push(format!("    {n} {what} (temporary{group}), {online} online"));
    }
    if !temporary.is_empty() {
        out.push(ui::paint(ui::Tone::Dim, "    each one: tunlion devices --json"));
    }
    out.join("\n")
}

/// One `devices --json` row for a member through a join key. What it may do
/// is the engine's call per request, so no caps are claimed here. Pure.
pub(crate) fn key_member_row(
    m: &filament_peerloop::authkey_access::KeyMember,
    name: &str,
    online: Option<bool>,
    route: Option<String>,
) -> Value {
    let addr = filament_overlay::addr_from_pubkey(&m.device).to_string();
    json!({
        "name": name,
        "tier": "KEY",
        "key": hex::encode(m.device),
        "keyName": DeviceRef::for_key(&m.device, None).key_name,
        "membership": {
            "by": "key",
            "keyId": m.key_id,
            "groups": m.groups,
            // null: no end of its own (the key and recorders do not end).
            "until": (m.until != tunlion_access::FOREVER).then_some(m.until),
            "ephemeral": m.ephemeral,
        },
        "ephemeral": m.ephemeral,
        "channel": Value::Null,
        "caps": [],
        "state": "active",
        "lastSeen": Value::Null,
        "address": addr,
        "mesh": format!("{name}.mesh"),
        "online": online,
        "route": route,
        "status": match online {
            Some(true) => json!("online"),
            Some(false) => json!("offline"),
            None => Value::Null,
        },
    })
}

/// The row's tier in the words the window's rows use. `MESH` is one of
/// your devices known only from your owner's roster.
/// `capEnds` for a `devices --json` row: each capability in `caps` that ends
/// on its own, with the end the gates hold it to (the earliest end applies),
/// e.g. `{"shell": 1796036400}`. A grant from an approved ask has one; it
/// used to show only in `requests --json` (#881).
fn cap_ends_json(name: &str, caps: &Value, now: u64) -> Value {
    let mut out = serde_json::Map::new();
    for cap in caps.as_array().into_iter().flatten().filter_map(|c| c.as_str()) {
        if let Some(Some(t)) = crate::access_held_until(name, cap, now) {
            out.insert(cap.to_string(), json!(t));
        }
    }
    Value::Object(out)
}

pub(crate) fn tier_word(t: crate::fleet_ui::devices::DeviceTier) -> &'static str {
    use crate::fleet_ui::devices::DeviceTier as T;
    match t {
        T::Fleet => "FLEET",
        T::External => "EXTERNAL",
        T::NeedsReview => "NEEDS REVIEW",
        T::MeshRoster => "MESH",
        T::Paired => "PAIRED",
        T::Ephemeral => "EPHEMERAL",
    }
}

#[cfg(test)]
mod split_by_ping_tests {
    use super::*;

    /// A key member's row: named as given (petname or key name), its key and
    /// membership, and nothing it may do claimed.
    #[test]
    fn a_key_member_row_names_its_key_and_membership() {
        let m = filament_peerloop::authkey_access::KeyMember {
            device: [0xab; 32],
            key_id: "79f5a8270fccf810".into(),
            groups: vec!["ci".into()],
            until: 1_900_000_000,
            ephemeral: true,
        };
        let r = key_member_row(&m, "abababababababababab", Some(true), None);
        assert_eq!(r["name"], json!("abababababababababab"));
        assert_eq!(r["key"], json!(hex::encode([0xab; 32])));
        assert_eq!(r["membership"]["by"], json!("key"));
        assert_eq!(r["membership"]["groups"], json!(["ci"]));
        assert_eq!(r["caps"], json!([]));
        assert_eq!(r["status"], json!("online"));
        // One online rule for every row (`device_view::presence`).
        let up = json!({"links": [{"name": "k", "key": "", "warm": true}]});
        let none = json!({"links": []});
        assert_eq!(crate::device_view::presence(Some(&up), "k", None), Some(true));
        assert_eq!(crate::device_view::presence(Some(&none), "k", None), Some(false));
        assert_eq!(crate::device_view::presence(None, "k", None), None);
    }

    /// Temporary key members are counted per group, not listed one by one:
    /// the owner's list held a line per CI runner. `--json` lists each.
    #[test]
    fn temporary_key_members_are_one_line_per_group() {
        let member = |b: u8, groups: &[&str], ephemeral: bool| filament_peerloop::authkey_access::KeyMember {
            device: [b; 32],
            key_id: "79f5a8270fccf810".into(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            until: 1_900_000_000,
            ephemeral,
        };
        let mut rows: Vec<Value> = (1..=6u8)
            .map(|b| key_member_row(&member(b, &["ci"], true), &format!("runner{b}"), Some(b <= 2), None))
            .collect();
        rows.push(key_member_row(&member(9, &["lab"], false), "lab-box", Some(true), None));
        let s = ui::strip_ansi(&key_members_text(&rows, 20));
        assert!(s.contains("6 runners (temporary, group ci), 2 online"), "{s}");
        assert!(!s.contains("runner1"), "no per-runner line: {s}");
        assert!(s.contains("lab-box"), "a standing member keeps its line: {s}");
        assert!(s.contains("tunlion devices --json"), "{s}");
        // The JSON rows still carry every runner, one row each.
        assert_eq!(rows.iter().filter(|r| r["ephemeral"] == json!(true)).count(), 6);
    }

    fn warm(names: &[&str]) -> Value {
        json!({ "ok": true, "links": names.iter().map(|n| json!({ "name": n, "warm": true })).collect::<Vec<_>>() })
    }

    fn kept(v: &Value) -> Vec<String> {
        crate::warm_device_names(Some(v)).into_iter().collect::<std::collections::BTreeSet<_>>().into_iter().collect()
    }

    /// An answered ping keeps the link; a link to a device's command process
    /// (the daemon holds no link to its daemon: "no warm link") is kept too,
    /// since list-warm lists only a present peer.
    #[test]
    fn answered_and_command_process_links_are_kept() {
        let v = split_by_ping(
            warm(&["studio", "mac"]),
            &[("studio".into(), Ok(())), ("mac".into(), Err("no warm link".into()))],
        );
        assert_eq!(kept(&v), vec!["mac".to_string(), "studio".to_string()]);
        assert!(silent_names(Some(&v)).is_empty());
    }

    /// The daemon link stayed silent (a frozen peer), or our daemon gave no
    /// reply: the link is dropped and the name is reported silent, so a fresh
    /// stamp cannot bring it back (device_view::presence).
    #[test]
    fn a_silent_link_is_dropped_and_named() {
        let v = split_by_ping(
            warm(&["frozen", "late", "ok"]),
            &[
                ("frozen".into(), Err("warm link did not answer".into())),
                ("late".into(), Err("no reply".into())),
                ("ok".into(), Ok(())),
            ],
        );
        assert_eq!(kept(&v), vec!["ok".to_string()]);
        let silent = silent_names(Some(&v));
        assert!(silent.contains("frozen") && silent.contains("late") && silent.len() == 2);
    }

    /// Two devices that go by one name are two links with two answers: the one
    /// that answered does not make the silent one present.
    #[test]
    fn two_links_under_one_name_do_not_share_an_answer() {
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let w = json!({"links": [
            {"name": "b", "key": hex::encode(k1), "warm": true},
            {"name": "b", "key": hex::encode(k2), "warm": true},
        ]});
        let v = split_by_ping(w, &[(hex::encode(k1), Ok(())), (hex::encode(k2), Err("warm link did not answer".into()))]);
        let kept: Vec<String> = v["links"].as_array().unwrap().iter().map(|l| l["key"].as_str().unwrap().to_string()).collect();
        assert_eq!(kept, vec![hex::encode(k1)]);
        assert_eq!(v["silent"], json!(["b"]));
    }

    /// The review case, end to end through both steps: the daemon holds a
    /// link, its ping failed, and the device was stamped a second ago. Offline.
    #[test]
    fn daemon_link_present_ping_failed_fresh_stamp_is_offline() {
        let now = 1_800_000_000;
        let v = split_by_ping(warm(&["mac"]), &[("mac".into(), Err("warm link did not answer".into()))]);
        assert_eq!(crate::device_view::presence(Some(&v), "mac", None), Some(false));
    }

    #[test]
    fn no_reply_at_all_names_nothing_silent() {
        assert!(silent_names(None).is_empty());
        assert!(silent_names(Some(&json!({ "ok": true, "links": [] }))).is_empty());
    }
}

#[cfg(test)]
mod l3_envelope_tests {
    use super::*;

    /// `devices --json` must carry the live endpoint state beside the rows:
    /// an address in a row is not evidence of a route.
    #[test]
    fn devices_envelope_carries_the_l3_state() {
        let l3 = json!({"state": "down", "mode": "none", "reason": "no daemon"});
        let v = devices_json_envelope(vec![json!({"name": "bob"})], l3.clone());
        assert_eq!(v["verb"], "devices");
        assert_eq!(v["schema"], 2);
        assert_eq!(v["data"]["devices"][0]["name"], "bob");
        assert_eq!(v["data"]["l3"], l3);
    }

    #[test]
    fn devices_envelope_carries_ready_and_mode() {
        let l3 = json!({"state": "ready", "mode": "userspace"});
        let v = devices_json_envelope(vec![], l3);
        assert_eq!(v["data"]["l3"]["state"], "ready");
        assert_eq!(v["data"]["l3"]["mode"], "userspace");
    }
}

#[cfg(test)]
mod key_member_label_tests {
    use super::*;

    fn key(first: [u8; 4]) -> DeviceKey {
        let mut k = [0x11; 32];
        k[..4].copy_from_slice(&first);
        k
    }

    /// A device the owner named is shown by that name, whatever the owner's own
    /// names hold (they hold it): "b", never "b (key 2180 c722)". Only a name a
    /// device claims for itself can clash.
    #[test]
    fn an_owner_given_name_never_clashes_with_itself() {
        let (b, c) = (key([0x21, 0x80, 0xc7, 0x22]), key([0x0c, 0x4f, 0x1a, 0x9e]));
        let given: std::collections::HashMap<DeviceKey, String> = [(b, "b".to_string())].into();
        let by_link: std::collections::HashMap<DeviceKey, Option<String>> = [(c, Some("b".to_string()))].into();
        let got = labels_for(&[b, c], &given, &by_link, &["b".to_string()]);
        assert_eq!(got[&b], "b");
        assert_eq!(got[&c], "b (key 0c4f 1a9e)", "a claimed name that the owner's device holds is labelled");
    }

    /// A key member is shown by the name it says it has; where that name is
    /// taken by one of the owner's devices or by another key member, its
    /// short key is added; with no usable name, its short key alone. Never
    /// a key name.
    #[test]
    fn a_key_member_is_shown_by_its_said_name_labelled_where_taken() {
        let a = key([0x55, 0xf0, 0x00, 0x19]);
        let b = key([0x0c, 0x4f, 0x1a, 0x9e]);
        let c = key([0xde, 0xad, 0xbe, 0xef]);
        let taken = vec!["nas".to_string(), "studio".to_string()];
        let said = |v: &[(DeviceKey, Option<&str>)]| -> Vec<(DeviceKey, Option<String>)> {
            v.iter().map(|(k, s)| (*k, s.map(str::to_string))).collect()
        };
        assert_eq!(key_member_labels(&said(&[(a, Some("runner"))]), &taken), ["runner"]);
        assert_eq!(key_member_labels(&said(&[(a, None)]), &taken), ["key 55f0 0019"]);
        // One of the owner's names, in any spelling the lookup forgives.
        assert_eq!(key_member_labels(&said(&[(a, Some("NAS"))]), &taken), ["nas (key 55f0 0019)"]);
        assert_eq!(key_member_labels(&said(&[(a, Some("stu-dio"))]), &taken), ["stu-dio (key 55f0 0019)"]);
        // Two members saying one name: each labelled; a third is not.
        assert_eq!(
            key_member_labels(&said(&[(a, Some("runner")), (b, Some("Runner")), (c, Some("lab"))]), &taken),
            ["runner (key 55f0 0019)", "runner (key 0c4f 1a9e)", "lab"]
        );
        // A name that reads as a key, or nothing usable, falls back.
        let hexname = hex::encode(c);
        assert_eq!(key_member_labels(&said(&[(a, Some(&hexname[..20]))]), &taken), ["key 55f0 0019"]);
        assert_eq!(key_member_labels(&said(&[(a, Some(&hexname))]), &taken), ["key 55f0 0019"]);
        assert_eq!(key_member_labels(&said(&[(a, Some("!!!"))]), &taken), ["key 55f0 0019"]);
        // Control characters never reach the screen.
        assert_eq!(key_member_labels(&said(&[(a, Some("run\u{1b}[2Jner"))]), &taken), ["run-2jner"]);
    }

    /// The name comes from the link to that very key, and only from `said`.
    #[test]
    fn the_name_is_read_from_the_link_that_proved_the_key() {
        let a = key([1, 2, 3, 4]);
        let warm = json!({"links": [
            {"name": "x", "key": hex::encode([9u8; 32]), "said": "other"},
            {"name": filament_peerloop::device_ref::DeviceRef::for_key(&a, None).key_name, "key": hex::encode(a), "said": "runner"},
        ]});
        assert_eq!(name_by_link(Some(&warm), &a).as_deref(), Some("runner"));
        assert_eq!(name_by_link(Some(&json!({"links": [{"key": hex::encode(a)}]})), &a), None);
        assert_eq!(name_by_link(None, &a), None);
        // A name the link proved (its certificate's) comes first.
        let proved = json!({"links": [{"name": "lab", "key": hex::encode(a), "said": "other"}]});
        assert_eq!(name_by_link(Some(&proved), &a).as_deref(), Some("lab"));
    }

    /// The resolver is the one place a display label is chosen: a resolved
    /// label, else the short key form, never the key name itself. The JSON
    /// form carries the full key only in its `key` field.
    #[test]
    fn device_ref_resolves_one_label_and_never_a_key_name() {
        let a = key([1, 2, 3, 4]);
        let bare = DeviceRef::resolve(&a, &std::collections::HashMap::new());
        assert_eq!(bare.label, short_key(&a));
        assert_ne!(bare.label, bare.key_name);
        assert_eq!(bare.key_name, filament_peerloop::device_ref::DeviceRef::for_key(&a, None).key_name);

        let mut labels = std::collections::HashMap::new();
        labels.insert(a, "runner".to_string());
        let named = DeviceRef::resolve(&a, &labels);
        assert_eq!(named.label, "runner");
        assert_eq!(named.short_key(), short_key(&a));

        let json = named.to_json();
        assert_eq!(json["label"], "runner");
        assert_eq!(json["shortKey"], short_key(&a));
        assert_eq!(json["key"], hex::encode(a));
        assert_eq!(json["keyName"], filament_peerloop::device_ref::DeviceRef::for_key(&a, None).key_name);
        for field in ["label", "shortKey"] {
            let text = json[field].as_str().expect("string field");
            assert!(
                !filament_peerloop::device_ref::DeviceRef::is_key_name(text),
                "{field} must never be a key name: {text}"
            );
        }
    }

    /// A member the owner enrolled and this device never paired with is listed
    /// WITH its overlay address, the one every other row carries and every
    /// consumer (reach by address, the oracle, the apps) reads: a roster-only
    /// row printed `address ""` while the same device's L3 peer was live.
    #[test]
    fn a_listed_member_always_has_the_address_its_key_derives() {
        use crate::device_names::Known;
        let key = [7u8; 32];
        let known = vec![Known { name: "b".into(), key: Some(key), addr: None, is_self: false }];
        let given = std::collections::HashMap::new();
        assert_eq!(
            address_of_row("b", &known, &given),
            Some(filament_overlay::addr_from_pubkey(&key).to_string())
        );
        assert_eq!(address_of_row("nobody", &known, &given), None);
    }
}
