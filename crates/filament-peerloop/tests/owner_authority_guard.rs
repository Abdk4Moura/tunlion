//! Owner authority has one owner: `filament_peerloop::owner_authority`.
//! Nothing else may read the owner signing key files or re-derive "is the
//! owner key here" from them. Test modules are excluded (fixtures write the
//! files); every other site that names the key files is listed below with the
//! reason it may.
use std::path::Path;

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
    ("crates/filament-peerloop/src/access_store.rs", "OPEN: join refuses to replace an owner store"),
];

fn production_text(text: &str) -> String {
    // Drop inline `#[cfg(test)] mod ... { ... }` blocks: from the attribute to EOF
    // is the convention in this tree (test modules sit at the end of a file).
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]" {
            if let Some(next) = lines.peek() {
                if next.trim_start().starts_with("mod ") {
                    break;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[test]
fn owner_authority_guard() {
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
        if !rel.ends_with(".rs")
            || rel.contains("/tests/")
            || rel.ends_with("tests.rs")
            || rel.ends_with("_tests.rs")
            || ALLOWED.iter().any(|(f, _)| *f == rel)
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else { continue };
        scanned += 1;
        for (i, line) in production_text(&text).lines().enumerate() {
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
