//! `tunlion requests --json`: what waits on this device, in one line.
//!
//! The same data the daemon's `list-pending` answer gives the dashboard, plus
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
        .filter(|r| store.and_then(|s| crate::request_bar_in(s, &r.peer, now)).is_none())
        .map(|r| api::Ask { ago: ago(now, r.timestamp), capability: r.capability.clone(), id: r.id, peer: r.peer.clone(), wants: r.ask().map(crate::ask_window::wire_word) })
        .collect();

    let active: Vec<&Value> = devices.iter().filter(|d| d["state"].as_str().unwrap_or("active") == "active").collect();
    // Online is known only when the daemon answered for at least one device.
    let known = active.iter().any(|d| d["online"].is_boolean());
    let online = known.then(|| active.iter().filter(|d| d["online"].as_bool() == Some(true)).count() as u32);

    let mut ending_soon: Vec<api::EndingSoon> = active
        .iter()
        .filter_map(|d| {
            let name = d["name"].as_str()?;
            let until = d["accessUntil"].as_u64().or_else(|| {
                perms
                    .iter()
                    .find(|p| p["name"].as_str() == Some(name))?["caps"]
                    .as_array()?
                    .iter()
                    .filter(|c| c["resource"].as_str() == Some("self") && c["effective"].as_bool() != Some(false))
                    .filter_map(|c| c["valid_until"].as_u64())
                    .min()
            })?;
            (until > now && until - now < SOON_SECS).then(|| api::EndingSoon {
                caps: d["caps"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(str::to_string)).collect()).unwrap_or_default(),
                ends: until,
                name: name.to_string(),
            })
        })
        .collect();
    ending_soon.sort_by_key(|e| e.ends);

    api::RequestsReport {
        api_version: api::API_VERSION,
        asks,
        devices: api::DeviceCounts { online, total: active.len() as u32 },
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
    let perms: Vec<Value> = crate::device_perms::all_device_perms(now).iter().map(crate::device_perms::to_json).collect();
    // An ask the device's access already covers is settled, not waiting
    // (read-only here: left in the store, out of the answer).
    let requests: Vec<crate::PendingRequest> =
        crate::load_requests().into_iter().filter(|r| r.status != "pending" || !crate::request_covered(r, now)).collect();
    let r = report(&requests, crate::devices_store_snapshot().as_deref(), &devices, &perms, now);
    crate::ui::json_out(&serde_json::to_value(&r)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn req(id: u64, peer: &str, cap: &str, at: u64, status: &str) -> crate::PendingRequest {
        crate::PendingRequest { id, peer: peer.into(), capability: cap.into(), timestamp: at, status: status.into(), granted_at: None, wants_secs: None, wants_no_end: None }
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
        let r = report(&requests, None, &devices, &perms, NOW);
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            format!(
                r#"{{"api_version":1,"asks":[{{"ago":"2m ago","capability":"shell","id":1,"peer":"jane-phone"}}],"devices":{{"online":1,"total":4}},"ending_soon":[{{"caps":["transfer"],"ends":{},"name":"dana"}},{{"caps":["transfer"],"ends":{},"name":"jane-phone"}}],"ok":true,"verb":"requests"}}"#,
                NOW + 3600,
                NOW + 2 * 86400
            )
        );
    }

    #[test]
    fn with_no_daemon_online_is_unknown_not_zero() {
        let devices = vec![json!({"name": "a", "state": "active", "online": null, "caps": []})];
        let r = report(&[], None, &devices, &[], NOW);
        assert_eq!(r.devices, api::DeviceCounts { online: None, total: 1 });
        assert!(r.asks.is_empty() && r.ending_soon.is_empty());
    }
}
