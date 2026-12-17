//! What a known device may do here, as the access engine answers it now: the
//! views `devices`, `devices --json` and `requests --json` render. Read-only; the
//! engine (`filament_peerloop::access_gate`) is the only place it is decided.
use serde_json::{Value, json};

/// The request-queue words for what a device can be allowed here.
const WORDS: [&str; 3] = ["transfer", "mount", "shell"];

/// What the device named `name` may do here right now (`transfer`, `mount`,
/// `shell`), in that order. Empty when it holds no device key or this device
/// holds no access store.
pub(crate) fn effective_device_caps(name: &str) -> Vec<String> {
    let now = crate::capability::now_secs();
    WORDS
        .iter()
        .filter(|w| crate::access_held_until(name, w, now).is_some())
        .map(|w| w.to_string())
        .collect()
}

/// A device's access for `devices --json`: `state` from its record (`revoked`,
/// `expired`, `lapsed` or `active`), and what the engine allows it now. Past
/// `active` nothing is effective.
pub(crate) fn device_access_json(record: &Value, now: u64) -> Value {
    let name = filament_peerloop::recv::store::record_label(&record).unwrap_or("");
    let cert = filament_peerloop::recv::store::record_cert(&record);
    let delegated = crate::identity_state::delegated_access_from_record(record);
    let revoked = record["certRevoked"].as_bool() == Some(true)
        || record["principalState"].as_str() == Some(crate::PRINCIPAL_STATE_REVOKED);
    let lapsed = record["principalState"].as_str() == Some(crate::PRINCIPAL_STATE_LAPSED);
    // The owner's signed objects first: a device they removed or froze is that,
    // whatever its pairing record still says.
    let standing = cert.as_ref().map(|c| crate::device_names::standing_here(&c.device_pub));
    let state = if standing == Some(filament_peerloop::access_store::Standing::Removed) {
        "removed"
    } else if standing == Some(filament_peerloop::access_store::Standing::Frozen) {
        "frozen"
    } else if revoked {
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
    let effective: Vec<String> = if state == "active" { effective_device_caps(name) } else { Vec::new() };
    json!({
        "state": state,
        "effectiveCaps": effective,
        "certExpires": cert.as_ref().map(|c| c.expires),
        "accessUntil": delegated.as_ref().map(|a| a.deadline),
        "invitationEnds": record["principalExpires"].as_u64(),
    })
}

/// One row per known device with what the engine allows it here now, for
/// `requests --json`:
/// `{name, caps: [{action, source, effective, resource, valid_until}]}`, where
/// `valid_until` is when the access ends (absent when it does not).
///
/// `names` are the names `devices --json` lists ([`row_names`]), which
/// include devices known only from the owner's roster, so every row it shows
/// an end for has a perms row with that end.
pub(crate) fn perms_json(names: &[&str]) -> Vec<Value> {
    let now = crate::capability::now_secs();
    names
        .iter()
        .map(|name| {
            let caps: Vec<Value> = WORDS
                .iter()
                .filter_map(|w| Some((w, crate::access_held_until(name, w, now)?)))
                .map(|(action, until)| {
                    let mut row = json!({ "action": action, "source": "grant", "effective": true, "resource": "self" });
                    if let Some(t) = until {
                        row["valid_until"] = json!(t);
                    }
                    row
                })
                .collect();
            json!({ "name": name, "caps": caps })
        })
        .collect()
}

/// The names a set of `devices --json` rows lists. Pure.
pub(crate) fn row_names(rows: &[Value]) -> Vec<&str> {
    rows.iter().filter_map(|d| filament_peerloop::recv::store::record_label(&d)).collect()
}

#[cfg(test)]
mod row_names_tests {
    use super::row_names;
    use serde_json::json;

    /// The perms rows follow the rows `devices --json` shows, roster-only
    /// devices included: `requests --json` named no end for a sibling known
    /// only from the roster although `devices --json` showed one (access-length
    /// A1).
    #[test]
    fn every_listed_row_gets_a_perms_name() {
        let rows = vec![json!({"label": "bravo", "tier": "MESH"}), json!({"label": "pop"}), json!({"tier": "FLEET"})];
        assert_eq!(row_names(&rows), vec!["bravo", "pop"]);
    }
}
