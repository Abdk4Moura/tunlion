//! The link-end words belong to `link_end.rs`: nobody reads a link end from a
//! sentence and nobody else spells it. A workspace scan, so it lives with the
//! other whole-tree guards and not in a crate's own tests.

/// Nobody learns that a link ended by reading a sentence: the readers
/// use the typed `end` field (`link_died_in`), not a substring test.
#[test]
fn no_reader_recognises_a_link_end_by_its_words() {
    let mut stray = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["crates/filament-peerloop/src", "cli/src", "crates/tunlion-core/src"]) {
        let name = rel.rsplit('/').next().unwrap_or("");
        if name == "link_end.rs" || name.contains("test") {
            continue;
        }
        let src = tunlion_source_scan::read(path);
        let prod = tunlion_source_scan::production(&src);
        if prod.lines().any(|l| !l.trim_start().starts_with("//") && (l.contains("is_warm_link_died") || l.contains("WARM_LINK_DIED") || l.contains(".contains(\"control channel closed\")"))) {
            stray.push(rel);
        }
    }
    assert!(stray.is_empty(), "these read a link end from its words: {stray:?}");
}

/// No other file builds the words: the daemon's exec and send and the
/// CLI's reader all go through this module.
#[test]
fn no_other_file_spells_the_link_ended_words() {
    let mut stray = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["crates/filament-peerloop/src", "cli/src"]) {
        let name = rel.rsplit('/').next().unwrap_or("");
        if name == "link_end.rs" || name.contains("test") {
            continue;
        }
        let src = tunlion_source_scan::read(path);
        let prod = tunlion_source_scan::production(&src);
        if prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains("warm link died")) {
            stray.push(rel);
        }
    }
    assert!(stray.is_empty(), "these spell the link-ended words themselves: {stray:?}");
}
