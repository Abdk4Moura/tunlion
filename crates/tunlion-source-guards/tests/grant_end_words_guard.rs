//! How long a grant's access lasts is worded in one place:
//! `filament_peerloop::consent::access_end_words`, which leads with the end
//! that applies (`effective_end`). A confirmation that spells its own end
//! sentence could say "no end" while the device's own access ends sooner.

/// No other file spells the end sentence, or the clamp line it replaced.
#[test]
fn no_other_file_spells_the_access_end_words() {
    let mut stray = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["crates/filament-peerloop/src", "cli/src", "desktop", "crates/tunlion-core/src"]) {
        if rel == "crates/filament-peerloop/src/consent.rs" || !rel.ends_with(".rs") {
            continue;
        }
        let src = tunlion_source_scan::read(path);
        let prod = tunlion_source_scan::production(&src);
        if prod.lines().any(|l| {
            !l.trim_start().starts_with("//")
                && (l.contains("own access here ends") || l.contains("Your grant itself") || l.contains("revoke it (NO END)") || l.contains("It ends earlier"))
        }) {
            stray.push(rel);
        }
    }
    assert!(stray.is_empty(), "these word how long a grant lasts themselves; use consent::access_end_words: {stray:?}");
}
