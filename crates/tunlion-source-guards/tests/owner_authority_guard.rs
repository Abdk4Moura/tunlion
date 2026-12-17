//! Owner authority has one owner: `filament_peerloop::owner_authority`.
//! Nothing else may read the owner signing key files or re-derive "is the
//! owner key here" from them. Test modules are excluded (fixtures write the
//! files); every other site that names the key files is listed below with the
//! reason it may.

const NEEDLES: &[&str] = &[
    "owner-device.pkcs8",
    "touchid-key.bin",
    "touchid-key.pub",
    "owner_pub_from_registry",
    "OwnerKeyAt",
    "owner_key_at(",
];

/// Files allowed to name the key files, and why.
const ALLOWED: &[(&str, &str)] = &[
    ("crates/filament-peerloop/src/owner_authority.rs", "the owner"),
    ("crates/filament-peerloop/tests/owner_authority_guard.rs", "this guard"),
    // Setup and recovery create the key; they are the write side of the owner.
    ("crates/tunlion-core/src/owner_key.rs", "bootstrap and recovery write the signer"),
    // Signing ceremony: Touch ID helper paths and the rank-1 signer offer.
    ("cli/src/owner_proof.rs", "OPEN: offered_owner_device_key re-validates the signer"),
    ("cli/src/touchid.rs", "Touch ID helper file names"),
    ("cli/src/platform/touchid.rs", "Touch ID helper sealing"),
];

#[test]
fn owner_authority_guard() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop", "pake"]) {
        let rel = rel.as_str();
        if rel.contains("/tests/")
            || rel.ends_with("tests.rs")
            || rel.ends_with("_tests.rs")
            || ALLOWED.iter().any(|(f, _)| *f == rel)
        {
            continue;
        }
        scanned += 1;
        for (i, line) in tunlion_source_scan::production(&text).lines().enumerate() {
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
        "ask filament_peerloop::owner_authority instead:\n{}",
        hits.join("\n")
    );
}
