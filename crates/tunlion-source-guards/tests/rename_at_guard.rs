//! A device `Rename` is made in one place: `owner_plan::rename_object`, which
//! dates it with `access_store::next_rename_at` (past every rename of the
//! device the signer holds). A rename made anywhere else with the bare clock
//! ties a rename signed in the same second and loses it by hash (mesh-matrix
//! fuzz, netns/root seed 1061). The simulator writes store states directly at
//! its fixed clock and is not a signer.

#[test]
fn only_rename_object_makes_a_device_rename() {
    let mut bad = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates", "desktop"]) {
        if rel.ends_with("filament-peerloop/src/owner_plan.rs")
            || rel.contains("/sim/")
            || rel.ends_with("tests.rs")
            || rel.contains("/tests/")
        {
            continue;
        }
        let text = tunlion_source_scan::production_keeping_lines(&text);
        for (i, l) in text.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") || !t.contains("Object::Rename {") {
                continue;
            }
            // A pattern (a match arm, `let`/`if let` or `..`) reads one; a
            // struct expression with an `at:` field makes one.
            if t.contains("at:") && !t.contains("=>") && !t.contains("..") && !t.contains("let ") {
                bad.push(format!("{rel}:{}: {t}", i + 1));
            }
        }
    }
    assert!(bad.is_empty(), "make a device rename with owner_plan::rename_object:\n{}", bad.join("\n"));
}

#[test]
fn rename_object_dates_the_rename_past_every_one_held() {
    let src = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/owner_plan.rs");
    let body = tunlion_source_scan::body_of(&src, "pub fn rename_object(", "}");
    assert!(body.contains("next_rename_at("), "rename_object must date the rename with access_store::next_rename_at");
    let store = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/access_store.rs");
    assert_eq!(store.matches("fn next_rename_at(").count(), 1, "one rule for a rename's date");
}
