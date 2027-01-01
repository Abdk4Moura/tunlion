//! When temporary access ends is decided in one place:
//! `cli/src/access_ui.rs` `TimeLimit::starting`, which turns a chosen limit
//! (the picker's, or `--expires` on `add --allow shell`) into the signed end.
//! A second place that adds to `now` (a claim window, a grace) would sign an
//! end later than the one asked for, and every guest would be shown it.

/// No other production line builds a `Lifetime::ExpiresAt` by adding to a time.
#[test]
fn only_time_limit_starting_builds_a_temporary_end() {
    let mut hits = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["cli/src", "crates/filament-peerloop/src", "crates/tunlion-core/src", "desktop"]) {
        if !rel.ends_with(".rs") {
            continue;
        }
        let src = tunlion_source_scan::read(path);
        let prod = tunlion_source_scan::production(&src);
        for line in prod.lines().filter(|l| !l.trim_start().starts_with("//")) {
            if line.contains("ExpiresAt(") && (line.contains("saturating_add") || line.contains(" + ")) {
                hits.push(format!("{rel}: {}", line.trim()));
            }
        }
    }
    assert_eq!(
        hits,
        vec!["cli/src/access_ui.rs: Self::For(secs) => Lifetime::ExpiresAt(now.saturating_add(secs)),".to_string()],
        "a temporary end is built only by TimeLimit::starting"
    );
}
