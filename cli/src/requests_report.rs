//! `tunlion requests --json`: what waits on this device, in one line.
//!
//! The asks the daemon's `list-pending` answer gives, plus
//! the device counts and whose access ends soon, read straight from this
//! device's stores (requests.json, the device store, the capability store).
//! No control socket, so it answers on Windows and with no daemon, and it
//! writes nothing: an expired or barred ask is left out of the answer, not
//! rewritten in the store.

use std::collections::BTreeMap;

use serde_json::Value;

use filament_peerloop::access_store::{request_rows, PersistentAccessStore, RequestRow};

use crate::api_types as api;
use crate::request_flow;

/// Access that ends within this window is "ending soon".
const SOON_SECS: u64 = 7 * 86400;

/// How long ago, in the words `tunlion requests` uses.
fn ago(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        format!("{s}s ago")
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else {
        format!("{}h ago", s / 3600)
    }
}

/// The devices the counts are about: your own (tier FLEET), never a
/// temporary box (a CI lease, a borrowed machine). "3 devices online" counted
/// three CI leases and read on the owner's Mac as "it only finds one device".
/// A device that holds no devices of its own (paired by code only) counts what
/// it has paired, temporary boxes still left out. Pure.
pub(crate) fn own_devices<'a>(active: &[&'a Value], perms: &[Value]) -> Vec<&'a Value> {
    // The row's own tier (`devices --json` `tier`), else the perms row's.
    let tier = |d: &Value| {
        d["tier"]
            .as_str()
            .or_else(|| perms.iter().find(|p| p["name"] == d["name"]).and_then(|p| p["tier"].as_str()))
            .unwrap_or("")
            .to_string()
    };
    let temporary = |d: &Value| d["ephemeral"].as_bool() == Some(true) || tier(d) == "EPHEMERAL";
    // MESH: one of your devices known from your owner's roster, not yet in
    // contact here. Still yours.
    let mine: Vec<&Value> =
        active.iter().copied().filter(|d| !temporary(d) && matches!(tier(d).as_str(), "FLEET" | "MESH")).collect();
    if !mine.is_empty() {
        return mine;
    }
    active.iter().copied().filter(|d| !temporary(d)).collect()
}

/// Each capability `name` holds here that ends, with its end, from its
/// `device_perms` rows (`caps[].{action, resource, valid_until, effective}`).
/// A capability held twice ends at the LATER end, and not at all when any
/// live row has no end; an end already past is no end here. Pure.
pub(crate) fn cap_ends(perms: &[Value], name: &str, now: u64) -> Vec<(String, u64)> {
    let Some(rows) = perms.iter().find(|p| p["name"].as_str() == Some(name)).and_then(|p| p["caps"].as_array()) else {
        return Vec::new();
    };
    let live: Vec<&Value> = rows
        .iter()
        .filter(|c| c["resource"].as_str() == Some("self") && c["effective"].as_bool() != Some(false))
        .filter(|c| c["valid_until"].as_u64().is_none_or(|t| t > now))
        .collect();
    let mut out: Vec<(String, u64)> = Vec::new();
    for action in live.iter().filter_map(|c| c["action"].as_str()) {
        if out.iter().any(|(a, _)| a == action) {
            continue;
        }
        let ends: Vec<Option<u64>> =
            live.iter().filter(|c| c["action"].as_str() == Some(action)).map(|c| c["valid_until"].as_u64()).collect();
        if ends.iter().all(Option::is_some) {
            if let Some(t) = ends.iter().flatten().max() {
                out.push((action.to_string(), *t));
            }
        }
    }
    out
}

/// The report from already-read stores. Pure, so it is tested with no files.
///
/// - `requests`: requests.json as stored.
/// - `store`: the device store's records (None when unreadable: then no ask is
///   judged barred, as the daemon does).
/// - `devices`: `devices --json` rows (`name`, `state`, `online`, `caps`,
///   `accessUntil`).
/// - `perms`: device_perms rows (`name`, `caps[].{resource, valid_until, effective}`).
pub(crate) fn report(
    requests: &[crate::PendingRequest],
    store: Option<&[Value]>,
    devices: &[Value],
    perms: &[Value],
    now: u64,
    access_requests: Vec<api::AccessRequest>,
) -> api::RequestsReport {
    let asks = requests
        .iter()
        .filter(|r| r.status == "pending")
        .filter(|r| now.saturating_sub(r.timestamp) <= crate::REQUEST_TTL_SECS)
        .filter(|r| store.and_then(|s| crate::request_bar_in(s, &r.peer, now)).is_none())
        .map(|r| api::Ask::new(ago(now, r.timestamp), r.capability.clone(), r.id, r.peer.clone(), r.ask().map(crate::ask_window::wire_word)))
        .collect();

    let active: Vec<&Value> = devices.iter().filter(|d| d["state"].as_str().unwrap_or("active") == "active").collect();
    let counted = own_devices(&active, perms);
    // Online is known only when the daemon answered for at least one device.
    let known = counted.iter().any(|d| d["online"].is_boolean());
    let online = known.then(|| counted.iter().filter(|d| d["online"].as_bool() == Some(true)).count() as u32);

    let mut ending_soon: Vec<api::EndingSoon> = active
        .iter()
        .filter_map(|d| {
            let name = d["name"].as_str()?;
            // The earliest end: the end of all its access (an invitation's
            // deadline) or a capability's own end, whichever comes first.
            // It used to be the invitation's deadline when there was one,
            // which hid a 1 hour grant behind a deadline months away (#881).
            let all = d["accessUntil"].as_u64().filter(|t| *t > now).map(|t| (t, None));
            let caps = cap_ends(perms, name, now).into_iter().map(|(c, t)| (t, Some(c)));
            let (until, cap) = all.into_iter().chain(caps).min_by_key(|(t, _)| *t)?;
            (until - now < SOON_SECS).then(|| api::EndingSoon {
                cap,
                caps: d["caps"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect()).unwrap_or_default(),
                ends: until,
                name: name.to_string(),
            })
        })
        .collect();
    ending_soon.sort_by_key(|e| e.ends);

    api::RequestsReport {
        access_requests,
        api_version: api::API_VERSION,
        asks,
        devices: api::DeviceCounts { online, total: counted.len() as u32 },
        ending_soon,
        ok: true,
        verb: "requests".to_string(),
    }
}

/// Read the stores and print the report as one line on stdout.
pub(crate) async fn requests_json() -> anyhow::Result<()> {
    let now = crate::capability::now_secs();
    let all = crate::devices_store::devices_load();
    let devices = crate::dispatch::devices_json_rows(&all).await;
    let perms = crate::device_access::perms_json(&crate::device_access::row_names(&devices));
    // An ask the device's access already covers is settled, not waiting
    // (read-only here: left in the store, out of the answer).
    let requests: Vec<crate::PendingRequest> =
        crate::load_requests().into_iter().filter(|r| r.status != "pending" || !crate::request_covered(r, now)).collect();
    let signed = signed_rows_here(now)
        .into_iter()
        .filter(|r| wire_listed(r, now))
        .map(|r| r.request)
        .collect();
    let r = report(&requests, crate::devices_store_snapshot().as_deref(), &devices, &perms, now, signed);
    crate::ui::json_out(&serde_json::to_value(&r)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// The signed requests (docs/requests-contract.md section 4)

/// The names and owners this device knows, by device key: what a request's
/// `asker` and `target` read as (P6: names, never keys).
#[derive(Clone, Debug, Default)]
pub(crate) struct Names {
    pub by_key: BTreeMap<[u8; 32], String>,
    pub owner_of: BTreeMap<[u8; 32], [u8; 32]>,
}

impl Names {
    /// The name for a device key. A key this device cannot name yet reads as
    /// `a device`, never as hex.
    pub(crate) fn name(&self, key: &[u8; 32]) -> String {
        self.by_key.get(key).cloned().unwrap_or_else(|| "a device".to_string())
    }

    /// The owner fingerprint of a device, when a certificate here says.
    pub(crate) fn owner(&self, key: &[u8; 32]) -> Option<[u8; 32]> {
        self.owner_of.get(key).copied()
    }
}

/// The local name and owner, added to a map (this device need not be paired
/// with itself).
pub(crate) fn add_here(names: &mut Names, me: &[u8; 32], owner: Option<[u8; 32]>) {
    names.by_key.entry(*me).or_insert_with(crate::display_name);
    if let Some(o) = owner {
        names.owner_of.entry(*me).or_insert(o);
    }
}

/// Every device name and owner known here, by key. Reads the same stores
/// `devices` does; writes nothing.
pub(crate) fn names_here() -> Names {
    let mut names = Names::default();
    for known in crate::device_names::known_devices() {
        let Some(key) = known.key else { continue };
        names.by_key.entry(key).or_insert(known.name.clone());
        if let Some(cert) = crate::device_view::device_cert_for(&known.name) {
            names.owner_of.entry(key).or_insert(cert.user_pub);
        }
    }
    if let Ok(me) = crate::overlay::overlay_pubkey_bytes() {
        add_here(&mut names, &me, request_flow::local_owner());
    }
    names
}

/// One signed request with what the CLI needs to answer it: the wire shape it
/// reports, its two device keys and its state.
#[derive(Clone, Debug)]
pub(crate) struct SignedRow {
    pub request: api::AccessRequest,
    pub asker_key: [u8; 32],
    pub target_key: [u8; 32],
    /// Who asks, as the card says it: a device of the owner, or a person.
    pub asker_kind: crate::request_flow::AskKind,
}

/// The contract's listing rule over a named row (4): a request this device or
/// one of its owner's devices can answer while it is open, and every request
/// this device asked until it expires, in any state. Pure.
pub(crate) fn wire_listed(row: &SignedRow, now: u64) -> bool {
    let answerable = row.request.answer_here || row.request.owner_here;
    (answerable && row.request.state == "open") || (row.request.mine && now <= row.request.expires)
}

/// The cards `tunlion requests` shows: the open requests waiting on this
/// device (its own person, or the owner). Pure.
pub(crate) fn live_answerable(row: &SignedRow) -> bool {
    (row.request.answer_here || row.request.owner_here) && row.request.state == "open"
}

/// One row in the wire shape (4). Pure.
pub(crate) fn access_request(
    row: &RequestRow,
    names: &Names,
    local: &[u8; 32],
    local_owner: Option<[u8; 32]>,
    owner_cred: bool,
) -> SignedRow {
    let asked = row.held.asked().filter(|s| *s > 0).map(|s| s as u64);
    let wants = match row.held.until {
        None => Some("never".to_string()),
        Some(_) => asked.map(request_flow::wire_word),
    };
    let accept = api::accept_window(wants.as_deref());
    let answer_here = row.target == *local;
    let target_is_ours = names.owner(&row.target) == local_owner;
    let owner_here = !answer_here && target_is_ours && owner_cred;
    let mine = row.asker == *local;
    let target = names.name(&row.target);
    let holder = if owner_here { names.name(local) } else { target.clone() };
    let to = if owner_here { "primary" } else { "target_person" };
    let asker_kind = if names.owner(&row.asker) == local_owner {
        crate::request_flow::AskKind::YourDevice
    } else {
        crate::request_flow::AskKind::Person
    };
    SignedRow {
        request: api::AccessRequest {
            accept,
            answer_here,
            asker: names.name(&row.asker),
            expires: u64::try_from(row.held.expires()).unwrap_or(0),
            id: request_flow::hash_hex(&row.hash),
            made: u64::try_from(row.held.made()).unwrap_or(0),
            mine,
            note: row.note.clone(),
            owner_here,
            route: api::RouteTo { device: Some(holder), to: to.to_string() },
            state: row.state.word().to_string(),
            target,
            until: row.held.until.and_then(|u| u64::try_from(u).ok()),
            verb: match row.held.verb {
                tunlion_access::Verb::Shell => "shell",
                tunlion_access::Verb::Folders => "folders",
                tunlion_access::Verb::Files => "files",
            }
            .to_string(),
            wants,
        },
        asker_key: row.asker,
        target_key: row.target,
        asker_kind,
    }
}

/// Every signed request this device can see, in the wire order (contract 4):
/// read through `request_rows` only.
pub(crate) fn signed_rows_here(now: u64) -> Vec<SignedRow> {
    let dir = crate::settings::config_dir();
    if !PersistentAccessStore::has_files(&dir) {
        return Vec::new();
    }
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return Vec::new() };
    let Ok(ps) = PersistentAccessStore::open(&dir) else { return Vec::new() };
    let rows = request_rows(ps.store(), &me, ps.local_state(), now);
    let names = names_here();
    let creds = request_flow::credentials_here();
    let owner_cred = !creds.is_empty();
    let owner = request_flow::local_owner();
    rows.iter()
        .map(|r| access_request(r, &names, &me, owner, owner_cred))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn req(id: u64, peer: &str, cap: &str, at: u64, status: &str) -> crate::PendingRequest {
        crate::PendingRequest { id, peer: peer.into(), capability: cap.into(), timestamp: at, status: status.into(), granted_at: None, wants_secs: None, wants_no_end: None, device: None }
    }

    /// The contract's wire shape for a signed request: `wants` from
    /// `until - at`, one-click `accept`, a shell request living an hour, and
    /// the listing rule (4).
    #[test]
    fn signed_requests_carry_route_state_and_lengths() {
        use tunlion_access::objects::Verb;
        use tunlion_access::requests::{HeldRequest, RequestState};
        let me: [u8; 32] = [1; 32];
        let peer: [u8; 32] = [2; 32];
        let owner: [u8; 32] = [3; 32];
        let at = NOW as i64 - 120;
        let row = RequestRow {
            hash: [4; 32],
            asker: peer,
            target: me,
            note: Some("deploy".into()),
            held: HeldRequest {
                id: hex::encode(peer),
                asker: hex::encode(peer),
                target: hex::encode(me),
                verb: Verb::Shell,
                at,
                until: Some(at + 3 * 86400),
                held_at: at,
            },
            state: RequestState::Open,
        };
        let mut names = Names::default();
        names.by_key.insert(peer, "jane-phone".into());
        names.by_key.insert(me, "studio".into());
        names.owner_of.insert(peer, owner);
        names.owner_of.insert(me, owner);
        let r = access_request(&row, &names, &me, Some(owner), false);
        assert_eq!(r.request.asker, "jane-phone");
        assert_eq!(r.request.target, "studio");
        assert_eq!(r.request.verb, "shell");
        assert_eq!(r.request.wants.as_deref(), Some("3d"));
        assert_eq!(r.request.accept.as_deref(), Some("3d"));
        assert_eq!(r.request.made, at as u64);
        assert_eq!(r.request.expires, (at + 3600) as u64, "a shell ask lives an hour");
        assert!(r.request.answer_here);
        assert!(!r.request.mine);
        assert_eq!(r.request.route.to, "target_person");
        assert_eq!(r.request.route.device.as_deref(), Some("studio"));
        assert_eq!(r.request.state, "open");
        assert_eq!(r.request.until, Some((at + 3 * 86400) as u64));
        let named = access_request(&row, &names, &me, Some(owner), false);
        assert!(wire_listed(&named, NOW));
        assert!(live_answerable(&named));
        // A request for another device of the same owner is answerable as the
        // owner (kind 2), and the route names this device as the holder.
        let mut other = row.clone();
        other.target = peer;
        other.asker = me;
        let r = access_request(&other, &names, &me, Some(owner), true);
        assert!(r.request.owner_here);
        assert!(r.request.mine);
        assert_eq!(r.request.route.to, "primary");
        // Not mine, not my device: not listed.
        let mut far = row.clone();
        far.target = [9; 32];
        far.asker = [8; 32];
        names.by_key.insert([8; 32], "dana".into());
        let far = access_request(&far, &names, &me, Some(owner), false);
        assert!(!live_answerable(&far));
        assert!(!wire_listed(&far, NOW));
    }

    #[test]
    fn golden() {
        let requests = vec![
            req(1, "jane-phone", "shell", NOW - 120, "pending"),
            req(2, "web-vps", "mount", NOW - 30, "denied"),
            req(3, "old", "transfer", NOW - crate::REQUEST_TTL_SECS - 1, "pending"),
        ];
        let devices = vec![
            json!({"name": "web-vps", "state": "active", "online": true, "caps": ["shell", "transfer"], "accessUntil": null}),
            json!({"name": "jane-phone", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": NOW + 2 * 86400}),
            json!({"name": "dana", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": null}),
            json!({"name": "far", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": NOW + 30 * 86400}),
            json!({"name": "gone", "state": "revoked", "online": null, "caps": [], "accessUntil": NOW + 86400}),
        ];
        let perms = vec![json!({"name": "dana", "caps": [
            {"action": "transfer", "resource": "self", "valid_until": NOW + 3600, "effective": true},
            {"action": "route", "resource": "net-1", "valid_until": NOW + 60, "effective": true}]})];
        let r = report(&requests, None, &devices, &perms, NOW, vec![]);
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            format!(
                r#"{{"api_version":1,"asks":[{{"accept":"1h","ago":"2m ago","capability":"shell","id":1,"peer":"jane-phone"}}],"devices":{{"online":1,"total":4}},"ending_soon":[{{"cap":"transfer","caps":["transfer"],"ends":{},"name":"dana"}},{{"caps":["transfer"],"ends":{},"name":"jane-phone"}}],"ok":true,"verb":"requests"}}"#,
                NOW + 3600,
                NOW + 2 * 86400
            )
        );
    }

    /// #881: a 1 hour grant from an approved ask on a device whose invitation
    /// runs for months is ending soon, named by its capability. It was hidden
    /// behind the invitation's deadline. A capability also held with no end,
    /// or held again for longer, does not end at the shorter row.
    #[test]
    fn a_capability_end_is_not_hidden_behind_the_invitation_deadline() {
        let devices = vec![
            json!({"name": "dvps", "state": "active", "online": true, "caps": ["mount", "shell", "transfer"], "accessUntil": NOW + 60 * 86400}),
            json!({"name": "mac", "state": "active", "online": true, "caps": ["shell"], "accessUntil": null}),
        ];
        let perms = vec![
            json!({"name": "dvps", "caps": [
                {"action": "mount", "resource": "self", "valid_until": NOW + 600, "effective": true},
                {"action": "transfer", "resource": "self", "valid_until": null, "effective": true}]}),
            json!({"name": "mac", "caps": [
                {"action": "shell", "resource": "self", "valid_until": NOW + 600, "effective": true},
                {"action": "shell", "resource": "self", "valid_until": null, "effective": true},
                {"action": "mount", "resource": "self", "valid_until": NOW + 300, "effective": true},
                {"action": "mount", "resource": "self", "valid_until": NOW + 7200, "effective": true},
                {"action": "transfer", "resource": "self", "valid_until": NOW - 5, "effective": true}]}),
        ];
        let r = report(&[], None, &devices, &perms, NOW, vec![]);
        let got: Vec<(String, Option<String>, u64)> = r.ending_soon.iter().map(|e| (e.name.clone(), e.cap.clone(), e.ends)).collect();
        assert_eq!(
            got,
            vec![("dvps".into(), Some("mount".into()), NOW + 600), ("mac".into(), Some("mount".into()), NOW + 7200)]
        );
        assert!(r.ending_soon[0].heads_up(NOW));
        assert!(!r.ending_soon[1].heads_up(NOW));
    }

    /// The counts are your own devices: three online CI leases and a
    /// remembered peer do not make "4 of 6 online".
    #[test]
    fn counts_your_devices_not_temporary_boxes() {
        let devices = vec![
            json!({"name": "mac", "state": "active", "online": true, "ephemeral": false, "caps": []}),
            json!({"name": "studio", "state": "active", "online": false, "ephemeral": false, "caps": []}),
            json!({"name": "ci-1", "state": "active", "online": true, "ephemeral": true, "caps": []}),
            json!({"name": "ci-2", "state": "active", "online": true, "ephemeral": false, "caps": []}),
            json!({"name": "devbox", "state": "active", "online": true, "ephemeral": false, "caps": []}),
            json!({"name": "old", "state": "expired", "online": false, "ephemeral": false, "caps": []}),
        ];
        let perms = vec![
            json!({"name": "mac", "tier": "FLEET", "caps": []}),
            json!({"name": "studio", "tier": "FLEET", "caps": []}),
            json!({"name": "ci-1", "tier": "EPHEMERAL", "caps": []}),
            json!({"name": "ci-2", "tier": "EPHEMERAL", "caps": []}),
            json!({"name": "devbox", "tier": "NEEDS REVIEW", "caps": []}),
            json!({"name": "old", "tier": "FLEET", "caps": []}),
        ];
        let r = report(&[], None, &devices, &perms, NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: Some(1), total: 2 });
    }

    /// On a joined device (a Mac): the owner it paired with, a fleet sibling
    /// indexed without a pair secret, and one known only from the owner's
    /// roster are all yours. The rows carry their own tier; there are no
    /// perms rows for the last one. It counted "1 of 1".
    #[test]
    fn a_joined_device_counts_its_siblings_and_roster_devices() {
        let devices = vec![
            json!({"name": "dvps", "tier": "FLEET", "state": "active", "online": true, "caps": []}),
            json!({"name": "studio", "tier": "FLEET", "state": "active", "online": false, "caps": []}),
            json!({"name": "laptop", "tier": "MESH", "state": "active", "online": null, "caps": []}),
            json!({"name": "friend", "tier": "EXTERNAL", "state": "active", "online": true, "caps": []}),
        ];
        let r = report(&[], None, &devices, &[], NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: Some(1), total: 3 });
    }

    /// A device with none of its own counts what it paired, leases still out.
    #[test]
    fn with_no_devices_of_its_own_counts_what_it_paired() {
        let devices = vec![
            json!({"name": "a", "state": "active", "online": true, "caps": []}),
            json!({"name": "b", "state": "active", "online": false, "caps": []}),
            json!({"name": "ci", "state": "active", "online": true, "ephemeral": true, "caps": []}),
        ];
        let r = report(&[], None, &devices, &[], NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: Some(1), total: 2 });
    }

    #[test]
    fn with_no_daemon_online_is_unknown_not_zero() {
        let devices = vec![json!({"name": "a", "state": "active", "online": null, "caps": []})];
        let r = report(&[], None, &devices, &[], NOW, vec![]);
        assert_eq!(r.devices, api::DeviceCounts { online: None, total: 1 });
        assert!(r.asks.is_empty() && r.ending_soon.is_empty());
    }
}
