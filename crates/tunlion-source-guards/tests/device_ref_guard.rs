//! Device identity and name formatting/matching has one owner:
//! `filament_peerloop::device_ref::DeviceRef`.
//! Nothing outside `device_ref.rs` and `petname.rs` may call
//! `petname::key_name`, `petname::key_name_matches`, or `petname::is_key_name`,
//! or define a duplicate `struct DeviceRef` / `fn short_key`.

const NEEDLES: &[&str] = &[
    "petname::key_name(",
    "petname::key_name_matches(",
    "petname::is_key_name(",
    "struct DeviceRef",
    "fn short_key(",
];

const ALLOWED: &[&str] = &[
    "crates/filament-peerloop/src/device_ref.rs",
    "crates/filament-peerloop/src/petname.rs",
    "crates/filament-peerloop/tests/device_ref_guard.rs",
];

#[test]
fn device_ref_guard() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop", "pake"]) {
        let rel = rel.as_str();
        // This guard names the needles; it is not a use of them.
        if ALLOWED.contains(&rel) || rel.starts_with("crates/tunlion-source-guards/tests/") {
            continue;
        }
        scanned += 1;
        for (i, line) in text.lines().enumerate() {
            for n in NEEDLES {
                if line.contains(n) {
                    hits.push(format!("{rel}:{}: {n}", i + 1));
                }
            }
        }
    }
    assert!(scanned > 100, "guard scanned only {scanned} files");
    assert!(
        hits.is_empty(),
        "use filament_peerloop::device_ref::DeviceRef instead:\n{}",
        hits.join("\n")
    );
}
