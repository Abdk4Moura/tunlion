//! `tunlion requests --json`: what waits on this device, in one line.
//!
//! The asks the daemon's `list-pending` answer gives, plus
//! the device counts and whose access ends soon, read straight from this
//! device's stores (requests.json, the device store, the capability store).
//! No control socket, so it answers on Windows and with no daemon, and it
//! writes nothing: an expired or barred ask is left out of the answer, not
//! rewritten in the store.

use serde_json::Value;
use crate::api_types as api;

/// Access that ends within this window is "ending soon".
const SOON_SECS: u64 = 7 * 86400;

/// How long ago, in the words `tunlion requests` uses.
pub(crate) fn ago(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        format!("{s}s ago")
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else {
        format!("{}h ago", s / 3600)
    }
}

/// The kind of a `devices --json` row for counting: the row's own tier (else
/// the perms row's), and whether it is a temporary box (a lease, a runner).
pub(crate) fn counted_kind(d: &Value, perms: &[Value]) -> tunlion_core::DeviceRelationship {
    use tunlion_core::DeviceRelationship as R;
    let tier = d["tier"]
        .as_str()
        .or_else(|| perms.iter().find(|p| p["name"] == d["name"]).and_then(|p| p["tier"].as_str()))
        .unwrap_or("");
    if d["ephemeral"].as_bool() == Some(true) || tier == "EPHEMERAL" {
        R::Temporary
    } else if tier == "FLEET" {
        R::Fleet
    } else {
        R::Paired
    }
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
) -> api::RequestsReport {
    let asks = requests
        .iter()
        .filter(|r| r.status == "pending")
        .filter(|r| now.saturating_sub(r.timestamp) <= crate::REQUEST_TTL_SECS)
        .filter(|r| store.and_then(|s| crate::request_bar_in(s, &r.peer, r.device_key().as_ref(), now)).is_none())
        .map(|r| api::Ask::new(ago(now, r.timestamp), r.capability.clone(), r.id, r.peer.clone(), r.ask().map(crate::ask_window::wire_word)))
        .collect();

    let active: Vec<&Value> = devices.iter().filter(|d| d["state"].as_str().unwrap_or("active") == "active").collect();
    // The one count (`tunlion_core::tally_devices`): the owner's own devices
    // are the headline, whatever else is listed.
    let rows: Vec<_> = active.iter().map(|d| (counted_kind(d, perms), d["online"].as_bool())).collect();
    let counts = tunlion_core::tally_devices(&rows);

    let mut ending_soon: Vec<api::EndingSoon> = active
        .iter()
        .filter_map(|d| {
            let name = d["name"].as_str()?;
            // The earliest end: the end of all its access (an invitation's
            // deadline) or a capability's own end, whichever comes first.
            // It used to be the invitation's deadline when there was one,
            // which hid a 1 hour grant behind a deadline months away (#881).
            let all = d["accessUntil"].as_u64().filter(|t| *t > now).map(|t| (t, None));
            // A capability's own end, from the capability store's rows and
            // from the row's `capEnds` (the access engine's answer, which is
            // the only place a member's approved window lives: a member has
            // no device record to hold one). `devices --json` shows that same
            // `capEnds`, so both listings name one end.
            let row_ends = d["capEnds"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(c, t)| t.as_u64().filter(|t| *t > now).map(|t| (c.clone(), t)));
            let caps = cap_ends(perms, name, now).into_iter().chain(row_ends).map(|(c, t)| (t, Some(c)));
            let (until, cap) = all.into_iter().chain(caps).min_by_key(|(t, _)| *t)?;
            (until - now < SOON_SECS).then(|| api::EndingSoon {
                cap,
                caps: d["caps"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect()).unwrap_or_default(),
                ends: until,
                name: name.to_string(),
                key: d["key"].as_str().map(str::to_string),
                extends_to: None,
            })
        })
        .collect();
    ending_soon.sort_by_key(|e| e.ends);

    api::RequestsReport {
        access_requests: vec![],
        api_version: api::API_VERSION,
        asks,
        devices: api::DeviceCounts {
            online: counts.online,
            paired: api::Tally { online: counts.paired.online, total: counts.paired.total },
            temporary: api::Tally { online: counts.temporary.online, total: counts.temporary.total },
            total: counts.total,
        },
        ending_soon,
        ok: true,
        owner_asks: vec![],
        phone_available: false,
        verb: "requests".to_string(),
    }
}

/// Read the stores and print the report as one line on stdout.
pub(crate) async fn requests_json() -> anyhow::Result<()> {
    let now = crate::capability::now_secs();
    // The rows, the perms and the settled asks all read the device and
    // access stores through one snapshot (`listing_snapshot`).
    let listing = crate::listing_snapshot::Listing::new();
    let devices = crate::dispatch::devices_json_rows_in(&listing).await;
    let (perms, requests) = listing.run(|| {
        let perms = crate::device_access::perms_json(&crate::device_access::row_names(&devices));
        // An ask the device's access already covers is settled, not waiting
        // (read-only here: left in the store, out of the answer).
        let requests: Vec<crate::PendingRequest> =
            crate::load_requests().into_iter().filter(|r| r.status != "pending" || !crate::request_covered(r, now)).collect();
        (perms, requests)
    });
    let mut r = report(&requests, crate::devices_store_snapshot().as_deref(), &devices, &perms, now);
    // Each asker by the one naming and the core's one relationship decision,
    // as a signed request's row carries them.
    let me = crate::overlay::existing_pubkey_bytes();
    for a in &mut r.asks {
        a.asker_name = Some(crate::device_names::shown(&a.peer));
        let key = requests.iter().find(|q| q.id == a.id).and_then(|q| q.device_key());
        a.asker_kind = key.zip(me).and_then(|(k, me)| {
            crate::access_book::read_active(|ps| {
                filament_peerloop::access_store::asker_kind_here(ps.store(), &me, ps.local_state(), &k, now).word().to_string()
            })
        });
    }
    // Where Extend takes each end: the one decision, over the grants.
    crate::grant_cmd::fill_extends_to(&mut r.ending_soon, now);
    // "Ask my phone": this device's own asks, and whether a phone can
    // receive one (design spec 10.5, 10.9).
    let dir = crate::settings::config_dir();
    r.owner_asks = crate::phone_ask::rows::report_for(&dir, now, crate::phone_ask::served_marked());
    r.phone_available = crate::phone_ask::phone_can_receive(&dir);
    // The signed requests (the one request model): route asks among them. A
    // request this device approves with owner proof lists the phone first
    // when a phone can receive the ask (10.5).
    r.access_requests = crate::signed_requests::access_requests_here(r.phone_available);
    crate::ui::json_out(&serde_json::to_value(&r)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn req(id: u64, peer: &str, cap: &str, at: u64, status: &str) -> crate::PendingRequest {
        crate::PendingRequest { id, peer: peer.into(), capability: cap.into(), timestamp: at, status: status.into(), granted_at: None, wants_secs: None, wants_no_end: None, device: None }
    }

    #[test]
    fn golden() {
        let requests = vec![
            req(1, "jane-phone", "shell", NOW - 120, "pending"),
            req(2, "web-vps", "mount", NOW - 30, "denied"),
            req(3, "old", "transfer", NOW - crate::REQUEST_TTL_SECS - 1, "pending"),
        ];
        let devices = vec![
            json!({"name": "web-vps", "tier": "FLEET", "state": "active", "online": true, "caps": ["shell", "transfer"], "accessUntil": null}),
            json!({"name": "jane-phone", "tier": "FLEET", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": NOW + 2 * 86400}),
            json!({"name": "dana", "tier": "FLEET", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": null}),
            json!({"name": "far", "tier": "FLEET", "state": "active", "online": false, "caps": ["transfer"], "accessUntil": NOW + 30 * 86400}),
            json!({"name": "gone", "state": "revoked", "online": null, "caps": [], "accessUntil": NOW + 86400}),
        ];
        let perms = vec![json!({"name": "dana", "caps": [
            {"action": "transfer", "resource": "self", "valid_until": NOW + 3600, "effective": true},
            {"action": "route", "resource": "net-1", "valid_until": NOW + 60, "effective": true}]})];
        let r = report(&requests, None, &devices, &perms, NOW);
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            format!(
                r#"{{"api_version":1,"asks":[{{"accept":"1h","ago":"2m ago","capability":"shell","id":1,"peer":"jane-phone"}}],"devices":{{"online":1,"paired":{{"online":null,"total":0}},"temporary":{{"online":null,"total":0}},"total":4}},"ending_soon":[{{"cap":"transfer","caps":["transfer"],"ends":{},"name":"dana"}},{{"caps":["transfer"],"ends":{},"name":"jane-phone"}}],"ok":true,"verb":"requests"}}"#,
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
        let r = report(&[], None, &devices, &perms, NOW);
        let got: Vec<(String, Option<String>, u64)> = r.ending_soon.iter().map(|e| (e.name.clone(), e.cap.clone(), e.ends)).collect();
        assert_eq!(
            got,
            vec![("dvps".into(), Some("mount".into()), NOW + 600), ("mac".into(), Some("mount".into()), NOW + 7200)]
        );
        assert!(r.ending_soon[0].heads_up(NOW));
        assert!(!r.ending_soon[1].heads_up(NOW));
    }

    /// A member's approved window is an engine grant: it is in the row's
    /// `capEnds` (as `devices --json` shows it) and in no capability-store
    /// row. `requests --json` names the same end.
    #[test]
    fn a_member_window_in_cap_ends_is_ending_soon() {
        let devices = vec![json!({"name": "charlie", "state": "active", "caps": ["shell"], "capEnds": {"shell": NOW + 120}})];
        let r = report(&[], None, &devices, &[], NOW);
        let got: Vec<(String, Option<String>, u64)> = r.ending_soon.iter().map(|e| (e.name.clone(), e.cap.clone(), e.ends)).collect();
        assert_eq!(got, vec![("charlie".into(), Some("shell".into()), NOW + 120)]);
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
        let r = report(&[], None, &devices, &perms, NOW);
        assert_eq!((r.devices.online, r.devices.total), (Some(1), 2));
    }

    /// On a joined device (a Mac): the owner it paired with, a fleet sibling
    /// indexed without a pair secret are yours. The rows carry their own
    /// tier.
    #[test]
    fn a_joined_device_counts_its_siblings() {
        let devices = vec![
            json!({"name": "dvps", "tier": "FLEET", "state": "active", "online": true, "caps": []}),
            json!({"name": "studio", "tier": "FLEET", "state": "active", "online": false, "caps": []}),
            json!({"name": "laptop", "tier": "FLEET", "state": "active", "online": null, "caps": []}),
            json!({"name": "friend", "tier": "EXTERNAL", "state": "active", "online": true, "caps": []}),
        ];
        let r = report(&[], None, &devices, &[], NOW);
        assert_eq!((r.devices.online, r.devices.total), (Some(1), 3));
    }

    /// A device with none of its own says so: the headline is 0, never filled
    /// from the devices it paired or the leases out.
    #[test]
    fn with_no_devices_of_its_own_the_headline_is_zero() {
        let devices = vec![
            json!({"name": "a", "state": "active", "online": true, "caps": []}),
            json!({"name": "b", "state": "active", "online": false, "caps": []}),
            json!({"name": "ci", "state": "active", "online": true, "ephemeral": true, "caps": []}),
        ];
        let r = report(&[], None, &devices, &[], NOW);
        assert_eq!((r.devices.online, r.devices.total), (None, 0));
    }

    #[test]
    fn with_no_daemon_online_is_unknown_not_zero() {
        let devices = vec![json!({"name": "a", "state": "active", "tier": "FLEET", "online": null, "caps": []})];
        let r = report(&[], None, &devices, &[], NOW);
        assert_eq!((r.devices.online, r.devices.total), (None, 1));
        assert!(r.asks.is_empty() && r.ending_soon.is_empty());
    }
}
