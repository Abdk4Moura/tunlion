//! Whether device names resolve system-wide is decided in one place,
//! `crates/filament-peerloop/src/names_reach.rs`. The daemon's startup line
//! once said "`<device>` ... resolve on this host" while `status` and
//! `doctor` said bare names never reached the host's lookups: two readings of
//! the same fact. So no other production file reads the host's lookup path
//! (resolved's stub file, nsswitch's hosts line), and the three outputs reach
//! the verdict through `names_reach::reach`.

const OWNER: &str = "crates/filament-peerloop/src/names_reach.rs";

/// The file paths only the owner reads. A hint that tells a person to link
/// the stub file names it in a string, which is not a read: those lines pass.
const READS: &[&str] = &["\"/run/systemd/resolve/stub-resolv.conf\"", "\"/etc/nsswitch.conf\""];

#[test]
fn only_names_reach_reads_the_host_lookup_path() {
    let mut found = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates"]) {
        if rel == OWNER || rel.contains("tunlion-source-guards") {
            continue;
        }
        let prod = tunlion_source_scan::production_keeping_lines(&text);
        for (n, line) in prod.lines().enumerate() {
            if READS.iter().any(|r| line.contains(r)) {
                found.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(found.is_empty(), "the host's lookup path is read outside {OWNER}:\n{}", found.join("\n"));
}

#[test]
fn every_names_output_reads_the_one_verdict() {
    let sources: std::collections::BTreeMap<String, String> =
        tunlion_source_scan::workspace_sources(&["cli/src", "crates/filament-peerloop/src"]).into_iter().collect();
    for (file, needle) in [
        ("cli/src/names_doctor.rs", "names_reach::reach("),
        ("crates/filament-peerloop/src/l3/names_svc.rs", "names_reach::reach("),
    ] {
        let text = sources.get(file).unwrap_or_else(|| panic!("{file} is missing"));
        let prod = tunlion_source_scan::production(text);
        assert!(prod.contains(needle), "{file} must take its verdict from {needle}");
    }
    // The stand-alone checks it replaced are gone.
    let doctor = tunlion_source_scan::production(&sources["cli/src/names_doctor.rs"]);
    assert!(!doctor.contains("!r.in_path") && !doctor.contains("!r.resolved"), "names_doctor decides again");
}
