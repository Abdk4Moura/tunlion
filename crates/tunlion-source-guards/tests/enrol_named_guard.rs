//! An `Enrol` the product signs always carries the device's name: the owner's
//! signed objects are the one place a device name is read from, so a nameless
//! `Enrol` leaves a device shown by its key (`key 1bec 8e21`). Old nameless
//! objects still decode (the wire field is optional); nothing new makes one.

#[test]
fn no_production_code_builds_an_enrol_without_a_name() {
    let mut bad = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates"]) {
        if rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") || rel.contains("/tests/") {
            continue;
        }
        // Production code: the file without its test modules.
        let text = tunlion_source_scan::production(&text);
        let lines: Vec<&str> = text.lines().collect();
        for i in 0..lines.len() {
            let l = lines[i];
            if l.contains("Enrol {")
                && !l.contains("=>")
                && !l.contains("matches!")
                && !l.contains("if let")
                && !l.contains("..")
                && !l.trim_start().starts_with("//")
                && lines[i..(i + 4).min(lines.len())].join(" ").contains("name: None")
            {
                bad.push(format!("{rel}:{}: {}", i + 1, l.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "an Enrol must carry a name:\n{}", bad.join("\n"));
}
