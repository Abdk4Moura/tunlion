//! A listed device's section is decided in one place per list: the CLI's
//! `device_view::row_tier` (so `devices`, its `--json` and the desktop, which
//! renders that `tier` word) and the core's `devices::relationship_of` (so the
//! phone). Both ask `Standing::listed_apart` whether the owner removed it, and
//! nothing else asks. A removed device was filed under EXTERNAL ("other
//! people") on the owner's Mac and PAIRED ("you can send each other files")
//! on a spoke, because the tier was read from its leftover record alone.
//!
//! The guard fails when a second place decides: another caller of the tier
//! helpers, another asker of `listed_apart`, another constructor of the core's
//! `DeviceRelationship::Removed`, or a desktop that files a row by anything
//! but the CLI's word.

/// Production files allowed to ask `listed_apart()`, and why.
const LISTED_APART: &[&str] = &[
    // Its definition.
    "crates/filament-peerloop/src/access_store.rs",
    // The CLI's one section decision (`row_tier`).
    "cli/src/device_view.rs",
    // The core's one relationship decision (`relationship_of`).
    "crates/tunlion-core/src/devices.rs",
    // `devices forget` of an already removed device: no second Remove.
    "cli/src/dispatch.rs",
];

/// The production lines, trimmed, comments left out.
fn production_lines(text: &str) -> Vec<String> {
    tunlion_source_scan::production(text)
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with("//"))
        .map(str::to_string)
        .collect()
}

/// The lines of the top-level item that starts with `start`, up to its
/// closing brace in the first column, trimmed.
fn body_of(text: &str, start: &str) -> Vec<String> {
    let production = tunlion_source_scan::production(text);
    let lines: Vec<&str> = production.lines().collect();
    let at = lines.iter().position(|l| l.starts_with(start)).unwrap_or_else(|| panic!("{start} is gone"));
    let end = lines[at + 1..].iter().position(|l| *l == "}").map_or(lines.len() - 1, |e| at + 1 + e);
    lines[at..=end].iter().map(|l| l.trim_start().to_string()).filter(|l| !l.starts_with("//")).collect()
}

#[test]
fn the_section_is_decided_in_one_place() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        let rel = rel.as_str();
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") {
            continue;
        }
        scanned += 1;
        for (i, t) in production_lines(&text).iter().enumerate() {
            let at = format!("{rel}:{}: {}", i + 1, t.chars().take(100).collect::<String>());
            if t.contains(".listed_apart()") && !LISTED_APART.contains(&rel) {
                hits.push(at.clone());
            }
            // The CLI's tier is made by `row_tier`, in device_view.rs only.
            if (t.contains("row_tier(") || t.contains("list_tier(") || t.contains("tier_for(")) && rel != "cli/src/device_view.rs" {
                hits.push(at.clone());
            }
            // The core's relationship is made by `relationship_of` only.
            if t.contains("DeviceRelationship::Removed") && rel != "crates/tunlion-core/src/devices.rs" {
                hits.push(at.clone());
            }
            // The desktop files a row by the CLI's word: REMOVED is matched
            // in the window model and nowhere else.
            if rel.starts_with("desktop/") && t.contains("\"REMOVED\"") && rel != "desktop/popover/src/window_model.rs" {
                hits.push(at);
            }
        }
    }
    assert!(scanned > 100, "the guard scanned only {scanned} files");
    assert!(hits.is_empty(), "a second place decides a device's section: {hits:#?}");

    // Inside device_view.rs: the rows get their tier from `row_tier` alone,
    // and only `row_tier` calls the helper under it.
    let view_text = tunlion_source_scan::workspace_read("cli/src/device_view.rs");
    let view = production_lines(&view_text);
    // Every tier made in device_view.rs is row_tier's, but the one
    // `list_tier` starts from (`tier_for`), which only row_tier reaches.
    let list_tier = body_of(&view_text, "fn list_tier(");
    let lets: Vec<&String> = view.iter().filter(|l| l.starts_with("let tier =") && !list_tier.contains(*l)).collect();
    assert_eq!(lets.len(), 1, "one `let tier =` outside list_tier in device_view.rs: {lets:#?}");
    assert!(lets[0].contains("row_tier("), "the row's tier is not row_tier's: {}", lets[0]);
    let row_tier = body_of(&view_text, "pub(crate) fn row_tier(");
    assert!(row_tier.iter().any(|l| l.contains("listed_apart()")), "row_tier no longer asks listed_apart");
    let callers = view.iter().filter(|l| l.contains("list_tier(") && !l.starts_with("fn list_tier(")).count();
    assert_eq!(callers, 1, "list_tier is called outside row_tier");
    assert!(row_tier.iter().any(|l| l.contains("list_tier(")), "row_tier no longer reads list_tier");

    // In the core, the relationship is `relationship_of`'s.
    let core_text = tunlion_source_scan::workspace_read("crates/tunlion-core/src/devices.rs");
    let core = production_lines(&core_text);
    let removed: Vec<&String> = core.iter().filter(|l| l.contains("DeviceRelationship::Removed")).collect();
    let of = body_of(&core_text, "pub(crate) fn relationship_of(");
    assert!(of.iter().any(|l| l.contains("listed_apart()")), "relationship_of no longer asks listed_apart");
    for l in removed {
        let constructs = !l.contains("=>") && !l.contains("==") && !l.contains('|');
        assert!(!constructs || of.contains(l), "DeviceRelationship::Removed made outside relationship_of: {l}");
    }

    // The desktop's sidebar files a REMOVED row under Removed, never People.
    let model = tunlion_source_scan::workspace_read("desktop/popover/src/window_model.rs");
    let side = body_of(&model, "pub fn sidebar(");
    assert!(side.iter().any(|l| l.contains("\"REMOVED\" => sb.removed.push(")), "the sidebar no longer files REMOVED apart");
}
