//! The `devices --json` rows and envelope, and the daemon's answering links
//! that decide each row's online state. Shared with `requests --json`.

use super::*;

/// `devices --json`: the rows in the shared `--json` envelope. Pure.
pub(crate) fn devices_json_envelope(mut rows: Vec<Value>, l3: Value) -> Value {
    // `data.l3` is the LOCAL endpoint's live state, shared by every row: a
    // stored overlay address does not become reachable because it is listed.
    attach_routes(&mut rows, &l3);
    json!({
        "ok": true,
        "verb": "devices",
        "schema": 2,
        "data": { "devices": rows, "l3": l3 }
    })
}


/// Each row's `routes`: the prefixes that device serves (its signed
/// announce, as the daemon holds it in `l3.routes`), each `{cidr, exit}`
/// with the core's exit rule (`access_gate::is_exit_cidr`), and
/// `routesInstalled`, those this device routes through it now (an owner
/// grant covers them); and what the device says about itself, `networks`
/// (the networks it is on, each `{cidr, iface, exit}`, as the daemon reports
/// them) and `forwards` (it can carry for peers).
/// Matched by key; a device that serves nothing has no `routes`, one that
/// said nothing no `networks`. Pure.
pub(crate) fn attach_routes(rows: &mut [Value], l3: &Value) {
    let Some(claims) = l3.get("routes").and_then(Value::as_array) else { return };
    for row in rows.iter_mut() {
        let Some(key) = row.get("key").and_then(Value::as_str).map(str::to_string) else { continue };
        if let Some(c) = claims.iter().find(|c| c.get("key").and_then(Value::as_str) == Some(key.as_str())) {
            if c.get("networks").and_then(Value::as_array).is_some_and(|n| !n.is_empty()) || c["forwards"].as_bool() == Some(true) {
                row["networks"] = c.get("networks").cloned().unwrap_or_else(|| json!([]));
                row["forwards"] = json!(c["forwards"].as_bool() == Some(true));
            }
            let advertised: Vec<Value> = c["advertised"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|cidr| json!({"cidr": cidr, "exit": filament_peerloop::access_gate::is_exit_cidr(cidr)}))
                .collect();
            if !advertised.is_empty() {
                row["routes"] = Value::Array(advertised);
                row["routesInstalled"] = c.get("installed").cloned().unwrap_or_else(|| json!([]));
            }
        }
    }
}

/// The rows of `devices --json` (`data.devices`), one per stored device: what
/// the gate enforces now, liveness from the daemon's answering links, and the
/// address. Shared by `devices --json` and `requests --json` so both say the
/// same. Read through `listing`'s snapshot of the stores.
pub(crate) async fn devices_json_rows_in(
    listing: &crate::listing_snapshot::Listing,
) -> Vec<Value> {
    // list-warm lists only the links the registry holds Up (a peer daemon
    // that answered within the window): that is the whole of "online".
    let warm = ctl::try_list_warm().await;
    let signaling = match &warm {
        ctl::DaemonReply::Answered(_) => crate::daemon_health::signaling().await,
        ctl::DaemonReply::Refused(_) | ctl::DaemonReply::NoAnswer(_) => None,
    };
    let mut rows = listing.run(|| devices_json_rows_from(warm.answered()));
    set_offline_why(&mut rows, &warm, signaling.as_ref());
    rows
}

/// The line the human `devices` screen adds when the daemon's links are not
/// known: it refused to list them, or it runs and gave no answer. None when
/// it answered, or when nothing runs (the screen says so itself). Pure.
pub(crate) fn links_unknown(warm: &ctl::DaemonReply<Value>) -> Option<String> {
    match warm {
        ctl::DaemonReply::Answered(_) | ctl::DaemonReply::NoAnswer(ctl::NoAnswer::NotRunning) => None,
        ctl::DaemonReply::Refused(why) => Some(format!("online is not known: the daemon did not list its links ({why})")),
        ctl::DaemonReply::NoAnswer(why) => Some(format!("online is not known: {why}")),
    }
}

/// Why a device that is not online here is offline, as far as this device
/// knows: the first known failure, in this order: tunlion is not running
/// here (`not_running`), the daemon runs but gave no answer (`no_answer`,
/// with its `reason` sentence), this device is off the tunlion server
/// (`off_server`, with the signaling `state`), the device refused its last
/// link with this one (`refused`, with its `reason` and `at`), its access
/// here is not active (`access`, with its `state`). None: no failure is
/// known. The one order every surface renders (`devices --json`
/// `offlineWhy`). Pure.
/// `daemon` is how the daemon answered the listing of its links.
pub(crate) fn offline_why(daemon: ctl::DaemonReply<(), &str>, signaling: Option<&str>, refused: Option<&Value>, state: &str) -> Option<Value> {
    match daemon {
        ctl::DaemonReply::Answered(()) => {}
        ctl::DaemonReply::NoAnswer(ctl::NoAnswer::NotRunning) => return Some(json!({ "kind": "not_running" })),
        ctl::DaemonReply::NoAnswer(why) => return Some(json!({ "kind": "no_answer", "reason": why.sentence() })),
        ctl::DaemonReply::Refused(words) => return Some(json!({ "kind": "no_answer", "reason": words })),
    }
    if let Some(s) = signaling.filter(|s| *s != "connected") {
        return Some(json!({ "kind": "off_server", "state": s }));
    }
    if let Some(r) = refused {
        return Some(json!({ "kind": "refused", "reason": r["reason"].as_str().unwrap_or_default(), "at": r["at"].as_u64().filter(|t| *t > 0) }));
    }
    if !state.is_empty() && state != "active" {
        return Some(json!({ "kind": "access", "state": state }));
    }
    None
}

/// [`offline_why`] as each row's `offlineWhy`, for the rows not online
/// here, from the daemon's `list-warm` (`warm`) and `cap-status`
/// `signaling`.
pub(crate) fn set_offline_why(rows: &mut [Value], warm: &ctl::DaemonReply<Value>, signaling: Option<&Value>) {
    let daemon = warm.as_ref().map(|_| ()).map_refusal(String::as_str);
    let warm = warm.answered();
    let sig = signaling.and_then(|s| s["state"].as_str());
    for row in rows.iter_mut().filter(|r| r["online"].as_bool() != Some(true)) {
        let key = row["key"].as_str().and_then(|k| <[u8; 32]>::try_from(hex::decode(k).ok()?).ok());
        let addr = row["keyName"].as_str().filter(|k| !k.is_empty()).or_else(|| row["name"].as_str()).unwrap_or_default().to_string();
        let refused = crate::daemon_health::refused_entry(warm, &crate::device_names::DeviceAddr::new(addr), key.as_ref());
        let why = offline_why(daemon.clone(), sig, refused, row["state"].as_str().unwrap_or_default());
        if let Some(why) = why {
            row["offlineWhy"] = why;
        }
    }
}

/// [`devices_json_rows_in`] once the daemon's answering links are known.
/// Every device's row reads the stores through one snapshot
/// (`listing_snapshot`): a store open and an engine per answer made the
/// listing take seconds to minutes on a mesh with many devices.
pub(crate) fn devices_json_rows_from(warm: Option<&Value>) -> Vec<Value> {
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
        .filter_map(filament_peerloop::recv::store::record_key)
        .collect();
    let now = identity::now_secs();
    let mesh_name = crate::l3::mesh_name();
    // The record each row is about: by its key when the row has one; an
    // entry with no key (a record no link has proven yet) is found by the
    // label it was paired under. Indexed once rather than scanned per row.
    let mut by_key: std::collections::HashMap<[u8; 32], &Value> = std::collections::HashMap::new();
    let mut by_name: std::collections::HashMap<&str, &Value> = std::collections::HashMap::new();
    for r in &records {
        if let Some(k) = filament_peerloop::recv::store::record_key(r) {
            by_key.entry(k).or_insert(r);
        }
        if let Some(n) = filament_peerloop::recv::store::record_label(&r) {
            by_name.entry(n).or_insert(r);
        }
    }
    let record_of = |name: &str, key: Option<[u8; 32]>| -> Option<&Value> {
        match key {
            Some(k) => by_key.get(&k).copied(),
            None => by_name.get(name).copied(),
        }
    };
    // Every device the human list shows, not only the ones holding a pair
    // secret: a fleet sibling is indexed without one, and one known only from
    // the owner's roster has no record here at all. Listing `all` alone made a
    // Mac with four sibling devices count "1 of 1" (`requests --json`).
    let rows: Vec<(String, Option<String>, crate::fleet_ui::devices::DeviceTier, Option<[u8; 32]>)> = entries
        .iter()
        .map(|e| {
            // Only a row about a stored record reads that record's secret.
            let secret = record_of(e.name.as_str(), e.key)
                .and_then(|r| r["secret"].as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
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
            // The row's own record (by its key when it has one): two records
            // can go by one label.
            let filament_peerloop::recv::store::RecordFacts { last_seen, v6, v4 } = if is_record {
                record_of(n.as_str(), *key).map(filament_peerloop::recv::store::record_facts).unwrap_or_default()
            } else {
                Default::default()
            };
            let addr = v6.clone().or_else(|| v4.clone()).unwrap_or_default();
            let mesh = crate::l3::device_host(n, mesh_name.as_deref());
            // What the gate enforces now: state, effective
            // caps, cert expiry and the access deadline.
            let record = if is_record { record_of(n.as_str(), *key) } else { None };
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
                // How it is a member: the same decision as the tier its text
                // row files under (`device_view::membership_by`), so the JSON
                // and the text never disagree on whose device this is.
                "membership": { "by": crate::device_view::membership_by(*tier) },
                "ephemeral": ephemeral,
                // Whether Forget is offered for it (`device_view::forget_applies`):
                // the CLI decides, a client only renders it.
                "canForget": crate::device_view::forget_applies(*tier, record.is_some()),
                // The rows its Details show: decided here (`device_section`),
                // rendered by clients.
                "details": details_json(&crate::device_section::DetailFacts {
                    section: Some(*tier),
                    invitation_allows: record
                        .and_then(filament_peerloop::recv::store::delegated_ceiling)
                        .unwrap_or_default(),
                    state: access["state"].as_str().filter(|s| *s != "active").map(str::to_string),
                    access_ends: access["accessUntil"].as_u64(),
                    ..Default::default()
                }),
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
                "route": crate::warm_route_kind(warm, *key),
                // The same route in the words every surface shows.
                "routeShown": crate::warm_route_shown(warm, *key),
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
        // The host is the row's own name (the owner-signed one), the label
        // the zone serves; its key name is only the fallback label.
        row["mesh"] = json!(crate::l3::device_host(&n, mesh_name.as_deref()));
        row["address"] = json!(filament_overlay::addr_from_pubkey(&device.key).to_string());
        row["route"] = json!(crate::warm_route_kind(warm, Some(device.key)));
        row["routeShown"] = json!(crate::warm_route_shown(warm, Some(device.key)));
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
        let record = row["name"].as_str().unwrap_or_default().to_string();
        let shown = filament_peerloop::device_name::signed_over_record(&record, given.get(k).map(String::as_str)).to_string();
        if shown != record {
            row["recordName"] = row["name"].clone();
            row["name"] = json!(shown);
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
    crate::device_names::set_command_names(&mut arr, warm);
    arr
}

#[cfg(test)]
mod row_fields_tests {
    use super::*;

    /// Why an offline device is offline: the first known failure, in one
    /// order (not running here, off the server, a refused link, access not
    /// active), and nothing when none is known. Each row's `offlineWhy`.
    #[test]
    fn an_offline_rows_reason_is_the_first_known_failure() {
        let refused = json!({"name": "pixel", "reason": "it did not run the link key exchange", "at": 5});
        assert_eq!(offline_why(ctl::DaemonReply::NoAnswer(ctl::NoAnswer::NotRunning), Some("reconnecting"), Some(&refused), "revoked"), Some(json!({"kind": "not_running"})));
        assert_eq!(offline_why(ctl::DaemonReply::Answered(()), Some("reconnecting"), Some(&refused), "revoked"), Some(json!({"kind": "off_server", "state": "reconnecting"})));
        // A daemon that runs and timed out is not "not running": it says so.
        assert_eq!(
            offline_why(ctl::DaemonReply::NoAnswer(ctl::NoAnswer::TimedOut), Some("connected"), None, "active"),
            Some(json!({"kind": "no_answer", "reason": ctl::NoAnswer::TimedOut.sentence()}))
        );
        assert_eq!(
            offline_why(ctl::DaemonReply::Answered(()), Some("connected"), Some(&refused), "revoked"),
            Some(json!({"kind": "refused", "reason": "it did not run the link key exchange", "at": 5}))
        );
        assert_eq!(offline_why(ctl::DaemonReply::Answered(()), None, None, "revoked"), Some(json!({"kind": "access", "state": "revoked"})));
        assert_eq!(offline_why(ctl::DaemonReply::Answered(()), Some("connected"), None, "active"), None);
        assert_eq!(offline_why(ctl::DaemonReply::Answered(()), None, None, ""), None, "an older daemon with no signaling word claims nothing");
        // Only rows not online carry it, matched to the refusal by key.
        let k = [9u8; 32];
        let warm = json!({"ok": true, "links": [], "refused": [{"key": hex::encode(k), "name": "x", "reason": "no", "at": 0}]});
        let mut rows = vec![json!({"name": "pixel", "key": hex::encode(k), "online": false}), json!({"name": "mac", "online": true})];
        set_offline_why(&mut rows, &ctl::DaemonReply::Answered(warm.clone()), Some(&json!({"state": "connected"})));
        assert_eq!(rows[0]["offlineWhy"], json!({"kind": "refused", "reason": "no", "at": null}));
        assert!(rows[1].get("offlineWhy").is_none());
    }

    /// A row from a pair record (the shape the builder gives a paired device)
    /// carries every field a roster-only row does.
    #[test]
    fn every_row_carries_the_full_field_set() {
        let a = [7u8; 32];
        let mut paired = json!({
            "name": "pixel",
            "tier": "paired",
            "address": "",
            "online": true,
            "membership": { "by": crate::device_view::membership_by(crate::fleet_ui::devices::DeviceTier::Paired) },
        });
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
/// builders, two field sets. Its `membership` is the builder's (see the end).
/// Pure.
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
    // `membership` is not filled here: every builder sets it, a stored or
    // enrolled device's from its tier (`device_view::membership_by`), a key
    // member's as "key". A default here was a second producer of "whose
    // device is this", and said "pair" for the owner's own devices.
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
    // Naming this device makes no key: a look at the names (the error edge
    // of a cancelled command runs this) never creates the device key.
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
    let removed: std::collections::HashSet<DeviceKey> = devices
        .iter()
        .filter(|d| crate::device_names::standing_here(d) == filament_peerloop::access_store::Standing::Removed)
        .copied()
        .collect();
    labels_for(&devices, &given, &by_link, &removed, &taken_names())
}

/// The label of each member: the owner's signed name outright (it is not a
/// claim the device makes, and it is among `taken` by definition: it must not
/// clash with itself), else what its link says, labelled with its key where
/// that name is taken or shared ([`key_member_labels`]). Pure.
pub(crate) fn labels_for(
    devices: &[DeviceKey],
    given: &std::collections::HashMap<DeviceKey, String>,
    by_link: &std::collections::HashMap<DeviceKey, Option<String>>,
    removed: &std::collections::HashSet<DeviceKey>,
    taken: &[String],
) -> std::collections::HashMap<DeviceKey, String> {
    let facts: Vec<filament_peerloop::device_name::NameFacts> = devices
        .iter()
        .map(|d| filament_peerloop::device_name::NameFacts {
            key: *d,
            signed: given.get(d).cloned(),
            record: None,
            link_said: by_link.get(d).cloned().flatten(),
            membership: filament_peerloop::device_name::Membership::KeyJoined,
            removed: removed.contains(d),
        })
        .collect();
    filament_peerloop::device_name::display_names(&facts, taken)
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
    if crate::device_view::own_listing_empty() {
        return Vec::new();
    }
    let members: Vec<_> = crate::device_names::key_members_here()
        .into_iter()
        .filter(|m| {
            let hex = hex::encode(m.device);
            !records.iter().any(|r| filament_peerloop::recv::store::record_key_hex(r) == Some(hex.as_str()))
        })
        .collect();
    let mut rows = members
        .iter()
        .map(|m| {
            let device = DeviceRef::resolve(&m.device, labels);
            let online = crate::device_view::presence(warm, Some(device.key));
            let mut row = key_member_row(
                m,
                &device.key_name,
                online,
                crate::warm_device_route(warm, Some(device.key)),
            );
            row["name"] = json!(device.label);
            row
        })
        .collect::<Vec<_>>();
    stamp_group_counts(&mut rows);
    rows
}

/// Give each join-key member row the count of its own group: `groupTotal`
/// and `groupOnline` (null when no member's presence is known). The count is
/// `tunlion_core::tally`, the one that makes every online number, over the
/// members that share a group (temporary or lasting, same sorted groups);
/// readers (the text, the popover) show it and count nothing. Pure.
pub(crate) fn stamp_group_counts(rows: &mut [Value]) {
    let group = |r: &Value| {
        let mut g: Vec<&str> = key_member_groups(r);
        g.sort_unstable();
        (r["ephemeral"].as_bool() == Some(true), g.join(","))
    };
    let tallies: std::collections::HashMap<(bool, String), tunlion_core::Tally> = {
        let mut by: std::collections::HashMap<(bool, String), Vec<Option<bool>>> = Default::default();
        for r in rows.iter() {
            by.entry(group(r)).or_default().push(r["online"].as_bool());
        }
        by.into_iter().map(|(k, v)| (k, tunlion_core::tally(v))).collect()
    };
    for r in rows.iter_mut() {
        let t = tallies[&group(r)];
        r["groupTotal"] = json!(t.total);
        r["groupOnline"] = json!(t.online);
    }
}

type DeviceKey = [u8; 32];

/// The name the daemon's link to `device` gives it: the name the link
/// proved (its certificate's), else what the device's presence said of
/// itself (`said` in `list-warm`). Never its key name. Pure.
fn name_by_link(warm: Option<&Value>, device: &DeviceKey) -> Option<String> {
    let view = filament_peerloop::warm_view::WarmView::parse(warm?);
    let (name, said) = view.names_of(device)?;
    if !name.is_empty() && !DeviceRef::is_key_name(name) {
        Some(name.to_string())
    } else {
        said.map(str::to_string)
    }
}

pub(crate) use filament_peerloop::device_ref::{short_key, DeviceRef};

/// One device as every surface names it, resolved through `DeviceRef`.

pub(crate) use filament_peerloop::device_name::key_member_labels;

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
        ui::paint(ui::Tone::Bold, "TEMPORARY MEMBERS"),
        ui::paint(ui::Tone::Dim, "members of your mesh that are not one of your devices")
    )];
    // One line per group; the group's numbers are the rows' own
    // (`stamp_group_counts`), read here and never counted again.
    let mut temporary: std::collections::BTreeMap<String, (u64, Option<u64>)> = std::collections::BTreeMap::new();
    for r in rows {
        let groups = key_member_groups(r);
        if r["ephemeral"].as_bool() == Some(true) {
            temporary.entry(groups.join(",")).or_insert_with(|| (r["groupTotal"].as_u64().unwrap_or(0), r["groupOnline"].as_u64()));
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
        let online = online.map_or("presence unknown".to_string(), |o| format!("{o} online"));
        out.push(format!("    {n} {what} (temporary{group}), {online}"));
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
        "details": details_json(&crate::device_section::DetailFacts {
            temporary_member: true,
            groups: m.groups.clone(),
            ..Default::default()
        }),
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

/// The row's tier in the words the window's rows use: its section's word
/// (`device_section::Section::word`).
pub(crate) fn tier_word(t: crate::fleet_ui::devices::DeviceTier) -> &'static str {
    t.word()
}

/// A row's detail rows (`details` in `devices --json`), as the shared
/// `device_section::detail_rows` says them: the window shows these and adds
/// none. Pure.
pub(crate) fn details_json(f: &crate::device_section::DetailFacts) -> Value {
    Value::Array(
        crate::device_section::detail_rows(f)
            .into_iter()
            .map(|r| json!({"label": r.label, "value": r.value, "at": r.at}))
            .collect(),
    )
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
        let k = [0xab; 32];
        let up = json!({"links": [{"name": "k", "key": hex::encode(k), "warm": true}]});
        let none = json!({"links": []});
        assert_eq!(crate::device_view::presence(Some(&up), Some(k)), Some(true));
        assert_eq!(crate::device_view::presence(Some(&none), Some(k)), Some(false));
        assert_eq!(crate::device_view::presence(None, Some(k)), None);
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
        stamp_group_counts(&mut rows);
        let s = ui::strip_ansi(&key_members_text(&rows, 20));
        assert!(s.contains("6 runners (temporary, group ci), 2 online"), "{s}");
        assert!(!s.contains("runner1"), "no per-runner line: {s}");
        assert!(s.contains("lab-box"), "a standing member keeps its line: {s}");
        assert!(s.contains("tunlion devices --json"), "{s}");
        // Each row carries its group's count; the text read it, it did not count.
        assert!(rows.iter().filter(|r| r["ephemeral"] == json!(true)).all(|r| r["groupTotal"] == json!(6) && r["groupOnline"] == json!(2)));
        assert_eq!(rows.last().unwrap()["groupTotal"], json!(1));
        // The JSON rows still carry every runner, one row each.
        assert_eq!(rows.iter().filter(|r| r["ephemeral"] == json!(true)).count(), 6);
    }

    fn warm(keys: &[[u8; 32]]) -> Value {
        json!({ "ok": true, "links": keys.iter().map(|k| json!({ "name": "x", "key": hex::encode(k), "warm": true })).collect::<Vec<_>>() })
    }

    /// One verdict per device: what list-warm lists (the registry's Up links)
    /// is what every row reads. No second probe of its own.
    #[test]
    fn a_listed_link_is_online_and_an_unlisted_one_is_not_with_no_second_probe() {
        let w = warm(&[[1; 32], [2; 32]]);
        assert_eq!(crate::device_view::presence(Some(&w), Some([2; 32])), Some(true));
        assert_eq!(crate::device_view::presence(Some(&w), Some([3; 32])), Some(false));
        assert_eq!(crate::device_view::presence(None, Some([2; 32])), None);
    }

    /// One verdict for a link: the registry's (`conn.link_liveness`, fed by
    /// the heartbeat a transport answers only while its peer's loop makes
    /// passes). No consumer probes a peer on its own: not the listing, not
    /// `reach`'s reply, not the warm send's preflight.
    #[test]
    fn no_consumer_probes_a_peer_on_its_own() {
        let strip = |s: String| tunlion_source_scan::production(&s);
        let listing = strip(tunlion_source_scan::source!("devices_view.rs"));
        assert!(!listing.contains(concat!("try_ping", "_verdict")), "the device listing probes a peer on its own");
        let dispatch = strip(tunlion_source_scan::source!("../dispatch.rs"));
        assert!(!dispatch.contains(concat!("answering", "_links")), "a listing still asks for the ping-split links");
        let send = strip(tunlion_source_scan::source!("../../../crates/filament-peerloop/src/l2/warm_send.rs"));
        for needle in [concat!("link", "_answers"), concat!("liveness", "_ping(")] {
            assert!(!send.contains(needle), "the warm send probes the peer itself ({needle})");
        }
        let ctl = strip(tunlion_source_scan::source!("../../../crates/filament-peerloop/src/daemon_ctl.rs"));
        let reply = &ctl[ctl.find("pub async fn handle_warm_ping").expect("the reach reply")..];
        let reply = &reply[..reply.find("\n}\n").expect("its end")];
        for needle in [concat!("probes", ".register"), concat!("liveness", "_ping(")] {
            assert!(!reply.contains(needle), "the reach reply probes the peer itself ({needle})");
        }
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
        let l3 = json!({"state": "ready", "mode": "userspace", "routes": [
            {"key": "aa", "advertised": ["192.168.1.0/24", "0.0.0.0/0"], "installed": ["192.168.1.0/24"]},
            {"key": "bb", "advertised": [], "installed": []}
        ]});
        let v = devices_json_envelope(vec![json!({"name": "studio", "key": "aa"}), json!({"name": "nas", "key": "bb"}), json!({"name": "x"})], l3.clone());
        let d = &v["data"]["devices"];
        assert_eq!(
            d[0]["routes"],
            json!([{"cidr": "192.168.1.0/24", "exit": false}, {"cidr": "0.0.0.0/0", "exit": true}]),
            "a router's row carries its advertised networks, each with the core's exit rule"
        );
        assert_eq!(d[0]["routesInstalled"], json!(["192.168.1.0/24"]));
        assert!(d[1].get("routes").is_none() && d[2].get("routes").is_none(), "nothing advertised, no routes");
        let facts_l3 = json!({"routes": [
            {"key": "aa", "advertised": [], "installed": [], "forwards": true, "networks": [{"cidr": "192.168.1.0/24", "iface": "eth0"}]},
            {"key": "bb", "advertised": [], "installed": [], "forwards": false, "networks": []}
        ]});
        let v = devices_json_envelope(vec![json!({"name": "studio", "key": "aa"}), json!({"name": "nas", "key": "bb"})], facts_l3);
        let d = &v["data"]["devices"];
        assert_eq!(d[0]["networks"], json!([{"cidr": "192.168.1.0/24", "iface": "eth0"}]), "what a device says it is on");
        assert_eq!(d[0]["forwards"], json!(true));
        assert!(d[0].get("routes").is_none(), "on a network is not serving it");
        assert!(d[1].get("networks").is_none(), "nothing said, nothing shown");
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
        let got = labels_for(&[b, c], &given, &by_link, &Default::default(), &["b".to_string()]);
        assert_eq!(got[&b], "b");
        assert_eq!(got[&c], "b (key 0c4f 1a9e)", "a claimed name that the owner's device holds is labelled");
    }

    /// The owner removed `b` and signed `c` the name "b": `c` is "b", and `b`
    /// reads as a key, never under the live device's name.
    #[test]
    fn a_removed_key_is_never_labelled_with_a_live_devices_name() {
        let (b, c) = (key([0x21, 0x80, 0xc7, 0x22]), key([0x0c, 0x4f, 0x1a, 0x9e]));
        let given: std::collections::HashMap<DeviceKey, String> = [(b, "b".to_string()), (c, "b".to_string())].into();
        let removed: std::collections::HashSet<DeviceKey> = [b].into();
        let got = labels_for(&[b, c], &given, &Default::default(), &removed, &[]);
        assert_eq!(got[&c], "b");
        assert_ne!(got[&b], "b", "a removed key does not carry the name a live device does: {got:?}");
        // Not removed, the two would both read "b".
        let both = labels_for(&[b, c], &given, &Default::default(), &Default::default(), &[]);
        assert_eq!(both[&b], "b");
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
