//! One membership function (the groups-and-rules brief, section 4): which
//! devices a selector (a group, @all, @default, a pattern) selects is worked
//! out only by `tunlion_access::selector` from the group records, and the
//! engine hands it those records in exactly one function. Every decision,
//! listing and preview asks `Engine::members` / `Engine::groups`.
//!
//! The scan fails when production code anywhere else reads a group record's
//! contents (`Object::Tag {` / `Object::Untag {` with its fields bound),
//! evaluates a pattern, builds a `Membership`, or asks a `Membership` for a
//! device's groups directly.

/// (file, function or `*` for the whole file, why it may).
const ALLOWED: &[(&str, &str, &str)] = &[
    ("crates/tunlion-access/src/selector.rs", "*", "the membership function itself"),
    ("crates/tunlion-access/src/engine.rs", "membership_facts", "hands the records that count to the selector"),
    ("crates/tunlion-access/src/engine.rs", "groups", "Engine::groups is Membership::groups_of"),
    ("crates/tunlion-access/src/engine.rs", "membership", "builds the Membership once per engine"),
    ("crates/tunlion-access/src/objects.rs", "signed_by", "sets a signer; reads no field"),
    ("crates/tunlion-objects/src/object.rs", "*", "the wire format"),
    ("crates/tunlion-objects/src/store.rs", "refs", "the device an object is about, for the store's index"),
    ("crates/filament-peerloop/src/access_store.rs", "convert_object", "the bridge: wire object to engine object"),
    ("crates/filament-peerloop/src/owner_words.rs", "devices_in", "the devices an object names, for display"),
    ("crates/filament-peerloop/src/owner_words.rs", "sentence", "an object in words"),
    ("crates/filament-peerloop/src/owner_words.rs", "describe_object_raw", "an object in words"),
    // The desktop window reads groups from `join-keys --json` where a device
    // has no view of its own; the access UI (feat/access-ui) replaces that
    // with `tunlion groups --json`. Until it lands this is the one known
    // second reading, named here so it cannot spread.
    ("desktop/popover/src/window.rs", "render_device", "join-key groups until the access UI reads `tunlion groups --json`"),
    ("crates/filament-peerloop/src/rules_view.rs", "group_kinds", "which names are groups of devices or of services"),
    ("crates/filament-peerloop/src/rules_view.rs", "device_groups", "asks the engine's Membership for each live member"),
    ("crates/filament-peerloop/src/rules_view.rs", "preview", "which devices a group change moves (the pairs to decide)"),
    ("cli/src/access_target.rs", "store_devices", "every device key the store mentions, for name resolution"),
    ("cli/src/pair_cmd.rs", "group_records", "makes the Tags an enrolment signs"),
    ("crates/filament-peerloop/src/access_contract.rs", "rules_naming", "which rules' patterns name a group's name (rules, not devices)"),
    ("crates/filament-peerloop/src/access_contract.rs", "plan_members", "makes the Tags and Untags it signs (an Untag names what Membership::because says)"),
];

const NEEDLES: &[&str] = &["Object::Tag {", "Object::Untag {", "pattern_matches(", "Membership::new(", ".groups_of("];

#[test]
fn only_the_selector_computes_membership() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        let rel = rel.as_str();
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") {
            continue;
        }
        scanned += 1;
        let prod = tunlion_source_scan::production_keeping_lines(&text);
        let spans = tunlion_source_scan::fn_spans(&prod);
        for (i, line) in prod.lines().enumerate() {
            // A record matched by kind alone (`Object::Tag { .. }`) reads nothing.
            let reads = line.replace("Object::Tag { .. }", "").replace("Object::Untag { .. }", "");
            let Some(needle) = NEEDLES.iter().find(|n| reads.contains(**n)) else { continue };
            let func = tunlion_source_scan::enclosing_fn(&spans, i).map(|f| f.name.as_str()).unwrap_or("");
            let ok = ALLOWED.iter().any(|(f, g, _)| *f == rel && (*g == "*" || *g == func));
            if !ok {
                hits.push(format!("{rel}:{} in fn {func}: {needle}", i + 1));
            }
        }
    }
    assert!(scanned > 100, "guard scanned only {scanned} files");
    assert!(
        hits.is_empty(),
        "membership is computed only by tunlion_access::selector (ask Engine::members or Engine::groups):\n{}",
        hits.join("\n")
    );
}

/// Not vacuous: the scan sees the one function and a planted second one.
#[test]
fn the_guard_sees_a_second_membership_computation() {
    let planted = "fn rogue(objs: &[Object]) -> usize {\n    objs.iter().filter(|o| matches!(o, Object::Tag { group, .. } if group == \"x\")).count()\n}\n";
    let spans = tunlion_source_scan::fn_spans(planted);
    let (i, line) = planted.lines().enumerate().find(|(_, l)| l.contains("Object::Tag {")).unwrap();
    let func = tunlion_source_scan::enclosing_fn(&spans, i).map(|f| f.name.as_str()).unwrap_or("");
    assert_eq!(func, "rogue");
    assert!(NEEDLES.iter().any(|n| line.contains(*n)));
    assert!(!ALLOWED.iter().any(|(_, g, _)| *g == func));
    let sel = tunlion_source_scan::workspace_read("crates/tunlion-access/src/selector.rs");
    assert!(sel.contains("pub fn members(&self, sel: Selector<'_>)"), "the one function is where the guard says");
}
