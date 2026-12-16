//! The `l2-open` (forward) policy that needs no live link.
//!
//! Which non-loopback `host:port` the operator's per-device allowlist
//! permits. Whether the open may proceed at all is the access engine's.
//! The receive handler still owns the live inputs (link trust, the peer's verified name and grants,
//! the expose bound, parking and the wire refusal). This module is pure: it
//! takes the already-resolved booleans and the already-loaded allowlist
//! document, and reads no file, environment or clock.
//!
//! One home for these rules matters because this is the forward SSRF boundary:
//! a second copy is how loopback-only and the per-device grant drift apart.

use serde_json::Value;

/// True if `allow` lists `host:port` (or `host:*`) for `device` or for "*".
/// Pure, so the matching logic is unit-testable without the filesystem. Host
/// match is case-insensitive; the device key must match the proven
/// `verified_name` exactly (or be "*").
///
/// `port` is already a `u16`: the caller denies an out-of-range wire port
/// before asking, rather than truncating it into a different (possibly listed)
/// port. An entry whose port does not parse as `u16` matches nothing.
///
/// The document is the parsed `{config_dir}/l2-allow.json`, whose shape is:
///   { "<64 hex: the device key>": ["10.0.0.5:5432", "192.168.1.10:*"], "*": ["db.internal:5432"] }
/// A device is named by its KEY (`tunlion devices --json` shows it), never by
/// the name it goes by: a name is display and two devices can share one. A "*" device key applies to any authorized device; "host:*" allows any port.
/// Absent or malformed input is `Value::Null`, which matches nothing, keeping
/// the default loopback-only posture.
///
/// Only NON-loopback targets are asked about here. Loopback stays always
/// allowed, as before; that check and the trusted-link requirement live in the
/// mux and the receive handler, not in this rule.
pub fn l2_target_allowed_in(allow: &Value, device: &str, host: &str, port: u16) -> bool {
    let matches = |list: &Value| -> bool {
        list.as_array()
            .map(|a| {
                a.iter().any(|e| {
                    let s = e.as_str().unwrap_or("");
                    match s.rsplit_once(':') {
                        Some((h, "*")) => h.eq_ignore_ascii_case(host),
                        Some((h, p)) => {
                            h.eq_ignore_ascii_case(host) && p.parse::<u16>().ok() == Some(port)
                        }
                        None => false,
                    }
                })
            })
            .unwrap_or(false)
    };
    allow.get(device).map(&matches).unwrap_or(false)
        || allow.get("*").map(&matches).unwrap_or(false)
}

/// [`l2_target_allowed_in`] for the device whose authenticated key is `key`.
/// A link with no authenticated key is covered only by the "*" entry.
pub fn l2_target_allowed_for(allow: &Value, key: Option<&[u8; 32]>, host: &str, port: u16) -> bool {
    let subject = key.map(hex::encode).unwrap_or_default();
    l2_target_allowed_in(allow, &subject, host, port)
}

#[cfg(test)]
mod key_tests {
    use super::l2_target_allowed_for;
    use serde_json::json;

    /// The list names a device by its KEY. A name is display: a second device
    /// that goes by the same name gets no path the first was allowed, and an
    /// entry written under a name matches nobody.
    #[test]
    fn the_allowlist_is_keyed_by_device_key_never_by_name() {
        let first = [0x11u8; 32];
        let second = [0x22u8; 32];
        let allow = json!({
            hex::encode(first): ["10.0.0.5:5432"],
            "laptop": ["10.0.0.6:22"],
            "*": ["db.internal:5432"]
        });
        assert!(l2_target_allowed_for(&allow, Some(&first), "10.0.0.5", 5432));
        assert!(!l2_target_allowed_for(&allow, Some(&second), "10.0.0.5", 5432), "same name, other key");
        assert!(!l2_target_allowed_for(&allow, Some(&first), "10.0.0.6", 22), "a name entry matches nobody");
        assert!(!l2_target_allowed_for(&allow, None, "10.0.0.5", 5432), "no key, no entry of its own");
        for k in [Some(&first), Some(&second), None] {
            assert!(l2_target_allowed_for(&allow, k, "db.internal", 5432), "* is for any authorized device");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::l2_target_allowed_in;
    use serde_json::{Value, json};

    #[test]
    fn l2_target_allowlist_matches() {
        let allow = json!({
            "laptop": ["10.0.0.5:5432", "192.168.1.10:*"],
            "*": ["db.internal:5432"]
        });
        // Exact host:port for the named device.
        assert!(l2_target_allowed_in(&allow, "laptop", "10.0.0.5", 5432));
        // host:* allows any port for that host.
        assert!(l2_target_allowed_in(&allow, "laptop", "192.168.1.10", 9999));
        // "*" device entry applies to any device.
        assert!(l2_target_allowed_in(&allow, "phone", "db.internal", 5432));
        // The "*" entry is additive: a device with its own list still inherits
        // it, rather than its list replacing the wildcard.
        assert!(l2_target_allowed_in(&allow, "laptop", "db.internal", 5432));
        // Wrong port (no wildcard) is denied.
        assert!(!l2_target_allowed_in(&allow, "laptop", "10.0.0.5", 22));
        // Host not listed is denied.
        assert!(!l2_target_allowed_in(&allow, "laptop", "10.0.0.9", 5432));
        // A device with no entry (and not matching "*") is denied.
        assert!(!l2_target_allowed_in(&allow, "phone", "10.0.0.5", 5432));
        // No allowlist at all (null) denies everything (loopback-only default).
        assert!(!l2_target_allowed_in(
            &Value::Null,
            "laptop",
            "10.0.0.5",
            5432
        ));
        // Host match is case-insensitive.
        assert!(l2_target_allowed_in(&allow, "phone", "DB.INTERNAL", 5432));
    }

    #[test]
    fn l2_target_allowlist_device_key_is_exact() {
        let allow = json!({ "laptop": ["10.0.0.5:5432"] });
        // The key is the proven name, not a name-shaped wildcard: a different
        // case is a different device and inherits no permission.
        assert!(!l2_target_allowed_in(&allow, "LAPTOP", "10.0.0.5", 5432));
        assert!(!l2_target_allowed_in(&allow, "laptop ", "10.0.0.5", 5432));
    }

    #[test]
    fn l2_target_allowlist_pins_u16_port_boundaries() {
        let allow = json!({
            "laptop": ["low:0", "high:65535", "wide:*"],
            "over": ["low:65536"],
            "negative": ["low:-1"],
            "blank": ["low:"],
            "no_colon": ["low"],
            "not_a_number": ["low:http"],
            "not_a_list": "low:80",
            "mixed": [80, "low:80"],
            "numbers_only": [80, 443]
        });

        // Both ends of u16 are addressable and match exactly.
        assert!(l2_target_allowed_in(&allow, "laptop", "low", 0));
        assert!(l2_target_allowed_in(&allow, "laptop", "high", 65535));
        assert!(!l2_target_allowed_in(&allow, "laptop", "high", 65534));
        // host:* covers both boundaries too.
        assert!(l2_target_allowed_in(&allow, "laptop", "wide", 0));
        assert!(l2_target_allowed_in(&allow, "laptop", "wide", 65535));

        // A wire port that cannot be a u16 is denied by the caller before this
        // rule; an entry outside u16 must never wrap into a listed port.
        assert!(!l2_target_allowed_in(&allow, "over", "low", 0));
        assert!(!l2_target_allowed_in(&allow, "negative", "low", 65535));
        assert!(!l2_target_allowed_in(&allow, "blank", "low", 0));
        assert!(!l2_target_allowed_in(&allow, "not_a_number", "low", 80));

        // Malformed list shapes and entries match nothing. A non-string entry
        // is skipped, but it does not poison a valid string beside it.
        assert!(!l2_target_allowed_in(&allow, "no_colon", "low", 80));
        assert!(!l2_target_allowed_in(&allow, "not_a_list", "low", 80));
        assert!(l2_target_allowed_in(&allow, "mixed", "low", 80));
        assert!(!l2_target_allowed_in(&allow, "numbers_only", "low", 80));
    }
}
