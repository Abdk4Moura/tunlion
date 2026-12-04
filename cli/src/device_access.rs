//! What a known device may do here, as the access engine answers it now: the
//! views `devices`, `devices --json` and the dashboard render. Read-only; the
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
    let name = record["name"].as_str().unwrap_or("");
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
    let effective: Vec<String> = if state == "active" { effective_device_caps(name) } else { Vec::new() };
    json!({
        "state": state,
        "effectiveCaps": effective,
        "certExpires": cert.as_ref().map(|c| c.expires),
        "accessUntil": delegated.as_ref().map(|a| a.deadline),
        "invitationEnds": record["principalExpires"].as_u64(),
    })
}

/// One row per known device with what the engine allows it here now, for the
/// dashboard and `requests --json`: `{name, caps: [{action, source, effective}]}`.
pub(crate) fn perms_json(all: &[(String, String)]) -> Vec<Value> {
    all.iter()
        .map(|(name, _)| {
            let caps: Vec<Value> = effective_device_caps(name)
                .into_iter()
                .map(|action| json!({ "action": action, "source": "grant", "effective": true }))
                .collect();
            json!({ "name": name, "caps": caps })
        })
        .collect()
}
