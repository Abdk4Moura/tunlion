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
    let names: Vec<String> = crate::warm_device_names(Some(&warm)).into_iter().collect();
    let verdicts: Vec<(String, Result<(), String>)> = futures_util::future::join_all(names.into_iter().map(|n| async move {
        let v = ctl::try_ping_verdict(&n).await.map(|_| ());
        (n, v)
    }))
    .await;
    Some(split_by_ping(warm, &verdicts))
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
    let here: std::collections::HashSet<&str> =
        verdicts.iter().filter(|(_, r)| present(r)).map(|(n, _)| n.as_str()).collect();
    let silent: Vec<&str> = verdicts.iter().filter(|(_, r)| !present(r)).map(|(n, _)| n.as_str()).collect();
    if let Some(links) = warm.get_mut("links").and_then(Value::as_array_mut) {
        links.retain(|l| l["name"].as_str().is_some_and(|n| here.contains(n)));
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
    let online: std::collections::HashMap<String, Option<bool>> =
        entries.iter().map(|e| (e.name.clone(), e.online)).collect();
    let records: Vec<Value> = crate::listing_snapshot::device_records();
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
    let rows: Vec<(String, Option<String>, crate::fleet_ui::devices::DeviceTier)> = entries
        .iter()
        .map(|e| {
            let secret = secrets.get(e.name.as_str()).map(|s| (*s).clone());
            (e.name.clone(), secret, e.tier)
        })
        .collect();
    let arr: Vec<Value> = rows
        .iter()
        .map(|(n, s, tier)| {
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
            let (last_seen, v6, v4) =
                devices_info(n).unwrap_or((0, None, None));
            let addr = v6.clone().or_else(|| v4.clone()).unwrap_or_default();
            let mesh = crate::l3::device_host(n, mesh_name.as_deref());
            // What the gate enforces now: state, effective
            // caps, cert expiry and the access deadline.
            let record = by_name.get(n.as_str()).copied();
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
                "online": online.get(n).copied().flatten(),
                // The held link's route: `lan`, `direct` or `relay`
                // (null with no held link).
                "route": crate::warm_route_kind(warm, n),
                // What this own device last said of its lockdown (true,
                // false, or null when it said nothing): information only.
                "lockdown": crate::sibling_lockdown(warm, n),
                // The human row's word for the same
                // value, not a second opinion.
                "status": match online.get(n).copied().flatten() {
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
    let enrolled = crate::device_names::enrolled_members_here();
    for row in arr.iter_mut() {
        let Some(n) = row["name"].as_str().map(str::to_string) else { continue };
        if by_name.contains_key(n.as_str()) {
            continue;
        }
        if let Some(d) = enrolled.iter().find(|d| filament_peerloop::petname::key_name(d) == n) {
            row["key"] = json!(hex::encode(d));
            row["membership"] = json!({ "by": "owner" });
        }
    }
    arr.extend(key_member_rows(&records, warm));
    arr
}

/// The rows for devices that are members of this mesh through an auth key and
/// have no record here (a record's row already lists its device). Named by
/// key name, never by a name the device chose.
fn key_member_rows(records: &[Value], warm: Option<&Value>) -> Vec<Value> {
    let here = crate::warm_device_names(warm);
    let silent = silent_names(warm);
    crate::device_names::key_members_here()
        .iter()
        .filter(|m| {
            let hex = hex::encode(m.device);
            !records.iter().any(|r| r["deviceCert"]["devicePub"].as_str() == Some(hex.as_str()))
        })
        .map(|m| {
            let name = filament_peerloop::petname::key_name(&m.device);
            let online = key_member_online(&name, warm.is_some(), &here, &silent);
            key_member_row(m, &name, online, crate::warm_device_route(warm, &name))
        })
        .collect()
}

/// The `--json` rows for members through an auth key that have no record
/// here, for the human `devices` block. Temporary ones are counted there,
/// not listed; `devices --json` lists each one.
pub(crate) fn key_member_rows_here(warm: Option<&Value>) -> Vec<Value> {
    let records: Vec<Value> = crate::listing_snapshot::device_records();
    key_member_rows(&records, warm)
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
        ui::paint(ui::Tone::Dim, "members through an auth key")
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

/// Online for a key member: its daemon link answered (true); the daemon
/// answered and holds no answering link to it (false); no daemon (null). Pure.
pub(crate) fn key_member_online(
    name: &str,
    daemon_answered: bool,
    here: &std::collections::HashSet<String>,
    silent: &std::collections::HashSet<String>,
) -> Option<bool> {
    if here.contains(name) {
        Some(true)
    } else if daemon_answered || silent.contains(name) {
        Some(false)
    } else {
        None
    }
}

/// One `devices --json` row for a member through an auth key. What it may do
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
        "keyName": filament_peerloop::petname::key_name(&m.device),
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
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<std::collections::HashSet<_>>();
        assert_eq!(key_member_online("k", true, &set(&["k"]), &set(&[])), Some(true));
        assert_eq!(key_member_online("k", true, &set(&[]), &set(&[])), Some(false));
        assert_eq!(key_member_online("k", true, &set(&[]), &set(&["k"])), Some(false));
        assert_eq!(key_member_online("k", false, &set(&[]), &set(&[])), None);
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

    /// The review case, end to end through both steps: the daemon holds a
    /// link, its ping failed, and the device was stamped a second ago. Offline.
    #[test]
    fn daemon_link_present_ping_failed_fresh_stamp_is_offline() {
        let now = 1_800_000_000;
        let v = split_by_ping(warm(&["mac"]), &[("mac".into(), Err("warm link did not answer".into()))]);
        let here = crate::warm_device_names(Some(&v));
        let silent = silent_names(Some(&v));
        assert_eq!(crate::device_view::presence(Some(&here), &silent, "mac", now - 1, now), Some(false));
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
