//! A device's display name is assembled in one place: `device_name`
//! (`display_names`, `signed_over_record`, `key_member_labels`). No other
//! function defines the said-name rule or builds a name from a key as a
//! fallback; the surfaces call it.

#[test]
fn only_device_name_assembles_a_display_name() {
    let mut bad = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates", "desktop"]) {
        if rel.ends_with("filament-peerloop/src/device_name.rs") || rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        // Production code: the file without its test modules.
        let text = tunlion_source_scan::production(&text);
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let defines = ["fn usable_said", "fn key_member_labels", "fn display_names", "fn signed_over_record"]
                .iter()
                .any(|p| t.contains(p));
            // A name made from a key as the fallback of a missing name.
            let key_fallback = t.contains("unwrap_or_else(") && t.contains("for_key(") && t.contains(".key_name");
            if defines || key_fallback {
                bad.push(format!("{rel}:{}: {}", i + 1, t));
            }
        }
    }
    assert!(bad.is_empty(), "build display names with filament_peerloop::device_name:\n{}", bad.join("\n"));
}
