//! "N of M online" is counted once, by `tunlion_core::tally_devices`. A surface
//! that counts online devices itself (the CLI's report, the core's list) can
//! disagree with the others on the same fleet.

#[test]
fn nothing_counts_online_devices_beside_the_one_tally() {
    let mut seen = 0;
    let mut offenders = Vec::new();
    for (file, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates/tunlion-core/src"]) {
        if file.contains("tests") {
            continue;
        }
        seen += 1;
        for (n, line) in tunlion_source_scan::production_keeping_lines(&text).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            let compact: String = code.split_whitespace().collect();
            if compact.contains("DevicePresence::Live).count()") || compact.contains("[\"online\"].as_bool()==Some(true)).count()") {
                offenders.push(format!("{file}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(seen > 100, "the scan saw {seen} files: it is not looking");
    assert!(offenders.is_empty(), "count online devices through tally_devices:\n{}", offenders.join("\n"));
}
