//! Device identity and name formatting/matching has one owner:
//! `filament_peerloop::device_ref::DeviceRef`.
//! Nothing outside `device_ref.rs` and `petname.rs` may call
//! `petname::key_name`, `petname::key_name_matches`, or `petname::is_key_name`,
//! or define a duplicate `struct DeviceRef` / `fn short_key`.
use std::path::Path;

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
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let out = std::process::Command::new("git")
        .args(["ls-files", "crates", "cli/src", "desktop", "pake"])
        .current_dir(root)
        .output()
        .expect("git ls-files");
    assert!(out.status.success());
    let listing = String::from_utf8(out.stdout).unwrap();
    let mut scanned = 0;
    let mut hits = Vec::new();
    for rel in listing.lines() {
        if !rel.ends_with(".rs") || ALLOWED.contains(&rel) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else { continue };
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
