//! A device's own name, and the one rule that turns text into a name.
//!
//! Before this module the rule was written six times (the CLI and the mesh
//! each had `short_host_label`, the access agreement `dns_label`, the owner plan
//! `user_label`) and the name a device gives itself was made in a dozen places,
//! each with its own fallback (the OS host name on `join` and `addr`, the word
//! "device" in the core). A device now has one maker of its own name
//! ([`own_name`]) and one label rule ([`label`]).
//!
//! Which name another device is shown under is `device_ref` and the owner's
//! signed names, not this module.

use crate::access_store::{device_id, servable_name};

type DeviceKey = [u8; 32];

/// The longest a DNS label may be.
const MAX_LABEL: usize = 63;

/// The word a device is called when nothing else is known about it.
pub const NO_NAME: &str = "device";

/// The one label rule: lowercase, anything outside `[a-z0-9-]` becomes `-`, runs
/// of `-` collapse, no `-` at either end, at most 63 characters, so the name
/// works as a DNS label (`<name>.<mesh name>`) and reads the same on every peer.
/// `None` when nothing usable is left (`"!!!"`): the caller says so rather than
/// storing a made-up name. Pure.
pub fn label(input: &str) -> Option<String> {
    let mut out = String::new();
    for c in input.trim().chars() {
        let c = c.to_ascii_lowercase();
        let c = if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' };
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    let out: String = out.trim_end_matches('-').chars().take(MAX_LABEL).collect();
    let out = out.trim_end_matches('-').to_string();
    (!out.is_empty()).then_some(out)
}

/// A host name as a label: its first DNS label (`Robin-MacBook.local` gives
/// `robin-macbook`, `robin@laptop.home.lan` gives `robin-laptop`). `None` when
/// the host has nothing usable. Pure.
pub fn host_label(host: &str) -> Option<String> {
    label(host.trim().split('.').next().unwrap_or(""))
}

/// A host name as a label for display and matching, `device` when it has none:
/// the machine's short name (MagicDNS, the forward-to-self check). Pure.
pub fn host_name(host: &str) -> String {
    host_label(host).unwrap_or_else(|| NO_NAME.to_string())
}

/// The name a device gives itself, the ONE maker. In order:
/// 1. the configured name (`TUNLION_NAME`, `set name`), as the person wrote it;
/// 2. the host's label, and the key's suffix when the mesh cannot serve the bare
///    one (`localhost`, `b`);
/// 3. with no usable host (a phone, a container), `device-<4 hex of the key>`, so
///    two such devices never share a name; with no key either, `device`.
///
/// Every surface that needs "my name" calls this: `join`, `addr`, `id`, the
/// core. Pure over what it is given.
pub fn own_name(configured: Option<&str>, host: &str, key: Option<&DeviceKey>) -> String {
    if let Some(name) = configured.map(str::trim).filter(|n| !n.is_empty()) {
        return name.to_string();
    }
    match (host_label(host), key) {
        (Some(label), Some(key)) => servable_name(&label, key),
        (Some(label), None) => label,
        (None, Some(key)) => format!("{NO_NAME}-{}", &device_id(key)[..4]),
        (None, None) => NO_NAME.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: DeviceKey = [7; 32];

    #[test]
    fn a_label_is_a_dns_label() {
        assert_eq!(label("  A_B..C!  ").as_deref(), Some("a-b-c"));
        assert_eq!(label("home.box").as_deref(), Some("home-box"));
        assert_eq!(label("!!!"), None);
        assert_eq!(label("💻"), None);
        assert_eq!(label(&"x".repeat(80)).unwrap().len(), 63);
        assert_eq!(label(&format!("{}-y", "x".repeat(62))).as_deref(), Some(&*"x".repeat(62)), "no dash left at the cut");
    }

    #[test]
    fn a_host_is_its_first_dns_label() {
        assert_eq!(host_label("Robin-MacBook.local").as_deref(), Some("robin-macbook"));
        assert_eq!(host_label("robin@laptop.home.lan").as_deref(), Some("robin-laptop"));
        assert_eq!(host_label(""), None);
    }

    #[test]
    fn a_configured_name_wins_over_the_host() {
        assert_eq!(own_name(Some("Studio Mac"), "laptop", Some(&KEY)), "Studio Mac");
        assert_eq!(own_name(Some("  "), "laptop", None), "laptop", "a blank name is no name");
    }

    #[test]
    fn a_host_the_mesh_cannot_serve_takes_the_key_suffix() {
        let n = own_name(None, "localhost", Some(&KEY));
        assert!(n.starts_with("localhost-") && n.len() == "localhost-".len() + 4, "{n}");
    }

    #[test]
    fn a_device_with_no_host_is_made_distinct_by_its_key() {
        let a = own_name(None, "", Some(&[1; 32]));
        let b = own_name(None, "", Some(&[2; 32]));
        assert!(a.starts_with("device-") && b.starts_with("device-"), "{a} {b}");
        assert_ne!(a, b, "two phones are not both called device");
        assert_eq!(own_name(None, "", None), "device");
    }
}
