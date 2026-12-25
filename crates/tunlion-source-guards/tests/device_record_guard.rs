//! A device has two names: the label its record was paired under and the key
//! name the resolver hands every verb (`canonicalize_cmd_with` turns `dovm`
//! into `faa5bb4f8746192f8c24` before the verb runs). A record looked up by a
//! plain name string answers for one of them only, and misses silently on the
//! other: `addr` printed "last seen: never", the ssh/shell/exec/mount
//! ceiling pre-check never ran, `add --name` lost the last-seen note, and a
//! `devices` row or a request read the first record with a shared label
//! instead of its own.
//!
//! So a device's record is found from the DEVICE, through one function:
//! `device_names::record_in` (and `device_record` over the store), which
//! takes a `DeviceAddr` and goes by the key a key name names, by a label only
//! for an address that is a label. A caller that already holds the record
//! reads its facts from it (`record_facts`), never looks it up again.
//!
//! This file pins that: the one lookup takes a `DeviceAddr`; the by-name
//! readers are gone; and a record matched against a plain name string
//! (`record_label(..) == Some(name)`) appears only at the machine boundary
//! below, each a place whose name is a record's own label by construction
//! (the receive loop's link label, a record verb the resolver handed the
//! record name, the store's own writers).

/// The machine boundary: (file, fn) where a record may be matched against a
/// name by its label. Each takes a record's OWN label (the link's label in the
/// receive loop, the store's writers keyed by it, a record verb the resolver
/// handed the record's name), never a name a person typed or the key name a
/// verb was handed. A new site fails here; adding one is a decision that its
/// name is a label by construction.
const RECORD_BY_LABEL: &[(&str, &str)] = &[
    // The one lookup: an address that is not a key name is a label.
    ("cli/src/device_names.rs", "record_in"),
    // Record verbs: `devices forget` and `devices rename` are handed the
    // record's own name by the resolver (`resolve_row_in`, `rename_target_in`).
    ("cli/src/fleet_support.rs", "forget_device_as"),
    ("cli/src/fleet_support.rs", "rename_device"),
    // The store's writers and readers keyed by a record's label: the receive
    // loop's link label, a pairing's own label, a name a joining device claims.
    ("cli/src/devices_store.rs", "name_pinned_by_other"),
    ("cli/src/identity_state.rs", "set_device_cert_revoked"),
    ("cli/src/identity_state.rs", "set_device_revoked"),
    // Handed the one record it judges, by the listing that holds it.
    ("cli/src/status_cmd.rs", "delegated_device_state"),
    ("crates/filament-peerloop/src/consent.rs", "intro_hub_is_same_owner"),
    ("crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs", "claimed_name_taken"),
    ("crates/filament-peerloop/src/recv/enrollment.rs", "handle_auth_key_enroll_response"),
    ("crates/filament-peerloop/src/recv/store.rs", "device_cert_for"),
    ("crates/filament-peerloop/src/recv/store.rs", "device_record_revoked"),
    ("crates/filament-peerloop/src/recv/store.rs", "device_was_introduced"),
    ("crates/filament-peerloop/src/recv/store.rs", "devices_bind_enrolled_key"),
    ("crates/filament-peerloop/src/recv/store.rs", "devices_mark_ephemeral"),
    ("crates/filament-peerloop/src/recv/store.rs", "devices_mark_invited_as_person"),
    ("crates/filament-peerloop/src/recv/store.rs", "devices_mark_proves_key"),
    ("crates/filament-peerloop/src/recv/store.rs", "devices_remove"),
    ("crates/filament-peerloop/src/recv/store.rs", "devices_set_remembered_cert"),
    ("crates/filament-peerloop/src/recv/store.rs", "devices_touch_at"),
    ("crates/filament-peerloop/src/recv/store.rs", "mark_lapsed_now"),
    ("crates/filament-peerloop/src/recv/store.rs", "name_pinned_by_other"),
    ("crates/filament-peerloop/src/recv/store/records.rs", "bind_enrolled_key"),
    ("crates/filament-peerloop/src/recv/store/records.rs", "insert_new_peer_record"),
    ("crates/filament-peerloop/src/recv/store/records.rs", "place_joined_owner"),
    ("crates/filament-peerloop/src/recv/store/records.rs", "refuse_unowned_rewrite"),
    ("crates/filament-peerloop/src/recv/store/records.rs", "upsert_peer_record"),
    // A removal plan names the record it removes by the record's own label.
    ("crates/filament-peerloop/src/removal.rs", "apply_removal_with"),
    ("crates/filament-peerloop/src/removal.rs", "remove_record_last"),
    ("crates/filament-peerloop/src/removal.rs", "set_record_revocation"),
];

const SCOPES: &[&str] = &["cli/src", "crates/filament-peerloop/src"];

fn is_test_file(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name == "tests.rs" || name.ends_with("_tests.rs") || rel.contains("/tests/") || rel.contains("/store/tests")
}

/// Does `line` match a record's label against a name?
fn matches_a_label(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or("");
    code.contains("record_label(")
        && ["== Some(", "!= Some(", "== record_label(", "== crate::recv::store::record_label(", "== filament_peerloop::recv::store::record_label("]
            .iter()
            .any(|p| code.contains(p))
}

/// Every (file, fn) in production code that matches a record's label against
/// a name, with the line it does it on.
fn label_matches() -> Vec<(String, String, usize)> {
    let mut out = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(SCOPES) {
        if is_test_file(&rel) {
            continue;
        }
        let prod = tunlion_source_scan::production_keeping_lines(&text);
        let spans = tunlion_source_scan::fn_spans(&prod);
        for (i, line) in prod.lines().enumerate() {
            if line.trim_start().starts_with("//") || !matches_a_label(line) {
                continue;
            }
            let f = tunlion_source_scan::enclosing_fn(&spans, i).map(|s| s.name.clone()).unwrap_or_default();
            out.push((rel.clone(), f, i + 1));
        }
    }
    out.sort();
    out
}

#[test]
fn a_record_is_matched_against_a_name_only_at_the_machine_boundary() {
    let found = label_matches();
    let strays: Vec<String> = found
        .iter()
        .filter(|(f, n, _)| !RECORD_BY_LABEL.iter().any(|(bf, bn)| bf == f && bn == n))
        .map(|(f, n, l)| format!("{f}:{l}: fn {n}"))
        .collect();
    assert!(
        strays.is_empty(),
        "these find a device record by a plain name; take a DeviceAddr and find it through device_names::record_in \
         (or read the record you already hold with record_facts):\n{}",
        strays.join("\n")
    );
    let gone: Vec<String> = RECORD_BY_LABEL
        .iter()
        .filter(|(f, n)| !found.iter().any(|(ff, fnn, _)| ff == f && fnn == n))
        .map(|(f, n)| format!("{f}: fn {n}"))
        .collect();
    assert!(gone.is_empty(), "no longer match a record by label (drop them from the list):\n{}", gone.join("\n"));
}

/// The one lookup takes the resolved device, and the by-name readers it
/// replaced stay gone.
#[test]
fn a_record_lookup_takes_a_device_not_a_name() {
    let names = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/device_names.rs"));
    for head in [
        "pub(crate) fn record_in<'a>(records: &'a [serde_json::Value], device: &DeviceAddr)",
        "pub(crate) fn device_record(device: &DeviceAddr)",
    ] {
        assert!(names.contains(head), "cli/src/device_names.rs: `{head}` is gone");
    }
    let identity = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/identity_state.rs"));
    assert!(
        identity.contains("pub(crate) fn principal_ceiling_for(device: &crate::device_names::DeviceAddr)"),
        "principal_ceiling_for takes a plain name again"
    );
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates", "desktop"]) {
        if rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for gone in ["fn devices_info(", "fn devices_overlay("] {
            assert!(!prod.contains(gone), "{rel}: `{gone}` is back: a device's facts looked up by a name");
        }
        if rel == "cli/src/listing_snapshot.rs" {
            assert!(!prod.contains("fn record(&self, name: &str)") && !prod.contains("fn record(name: &str)"), "{rel}: a record looked up by name");
        }
    }
}

#[test]
fn the_matcher_sees_a_label_match_and_skips_comments() {
    assert!(matches_a_label(".find(|d| record_label(&d) == Some(name))"));
    assert!(matches_a_label("arr.retain(|d| record_label(&d) != Some(name));"));
    assert!(!matches_a_label("// .find(|d| record_label(&d) == Some(name))"));
    assert!(!matches_a_label("let n = record_label(&d)?;"));
}
