//! The `devices --json` rows and envelope, and the daemon's answering links
//! that decide each row's online state. Shared with the dashboard.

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

/// The daemon's warm-link reply with only the links whose device answered a
/// liveness ping just now (bounded, in parallel; never establishes anything).
/// `None` stays `None`: no daemon means the rows assert nothing (#217).
/// The answering links right now, for screens that show online state.
pub(crate) async fn answering_links_now() -> Option<Value> {
    answering_links(ctl::try_list_warm().await).await
}

pub(super) async fn answering_links(warm: Option<Value>) -> Option<Value> {
    let mut warm = warm?;
    let names: Vec<String> = crate::warm_device_names(Some(&warm)).into_iter().collect();
    let live: std::collections::HashSet<String> = futures_util::future::join_all(
        names
            .into_iter()
            .map(|n| async move { ctl::try_ping(&n).await.is_some().then_some(n) }),
    )
    .await
    .into_iter()
    .flatten()
    .collect();
    if let Some(links) = warm.get_mut("links").and_then(Value::as_array_mut) {
        links.retain(|l| {
            l["name"]
                .as_str()
                .is_some_and(|n| live.iter().any(|x| x.eq_ignore_ascii_case(n)))
        });
    }
    Some(warm)
}

/// The rows of `devices --json` (`data.devices`), one per stored device: what
/// the gate enforces now, liveness from the daemon's answering links, and the
/// address. Shared by `devices --json` and the dashboard so both say the same.
pub(crate) async fn devices_json_rows(all: &[(String, String)]) -> Vec<Value> {
    let warm = answering_links(ctl::try_list_warm().await).await;
    let entries = device_entries(warm.as_ref());
    let online: std::collections::HashMap<String, Option<bool>> =
        entries.iter().map(|e| (e.name.clone(), e.online)).collect();
    let records: Vec<Value> = std::fs::read_to_string(crate::devices_store::devices_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let now = identity::now_secs();
    // Every device the human list shows, not only the ones holding a pair
    // secret: a fleet sibling is indexed without one, and one known only from
    // the owner's roster has no record here at all. Listing `all` alone made a
    // Mac with four sibling devices count "1 of 1" (`requests --json`).
    let rows: Vec<(String, Option<String>, crate::fleet_ui::devices::DeviceTier)> = entries
        .iter()
        .map(|e| {
            let secret = all.iter().find(|(n, _)| *n == e.name).map(|(_, s)| s.clone());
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
                    "lastSeen": 0,
                    "address": "",
                    "mesh": format!("{n}.mesh"),
                    "online": Value::Null,
                    "route": Value::Null,
                    "status": Value::Null,
                });
            }
            let (last_seen, v6, v4) =
                devices_info(n).unwrap_or((0, None, None));
            let addr = v6.clone().or_else(|| v4.clone()).unwrap_or_default();
            let mesh = format!("{n}.mesh");
            // What the gate enforces now: state, effective
            // caps, cert expiry and the access deadline.
            let access = records
                .iter()
                .find(|r| r["name"].as_str() == Some(n.as_str()))
                .map(|r| crate::device_caps::device_access_json(r, now))
                .unwrap_or_else(|| json!({ "state": "active", "effectiveCaps": effective_device_caps(n) }));
            // `caps` IS the effective set: empty once the
            // device expired, lapsed or was revoked.
            let caps = access["effectiveCaps"].clone();
            let ephemeral = records
                .iter()
                .find(|r| r["name"].as_str() == Some(n.as_str()))
                .is_some_and(filament_peerloop::recv::store::record_is_ephemeral);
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
                "accessUntil": access["accessUntil"].clone(),
                "invitationEnds": access["invitationEnds"].clone(),
                "lastSeen": last_seen,
                "address": addr,
                "mesh": mesh,
                // Live, not remembered: the daemon's link
                // to it answered a liveness ping just now,
                // or a link from any process here saw it
                // within PRESENCE_FRESH_SECS
                // (device_view::presence).
                "online": online.get(n).copied().flatten(),
                // `lan` when the held link met by local discovery.
                "route": crate::warm_device_route(warm.as_ref(), n),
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
    arr
}

/// The row's tier in the words `devices --caps` and the dashboard's perms
/// use. `MESH` is one of your devices known only from your owner's roster.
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
