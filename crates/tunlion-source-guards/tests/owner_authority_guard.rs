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
    ("cli/src/owner_proof.rs", "setup and owner add write the signer; which key signs is owner_authority's answer"),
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

/// "Does this device hold an owner key it can sign with" has one decider:
/// `owner_authority::owner_key_here` (over `keys_held_here`, the one holder
/// rule). No other production line compares a credential's holder with this
/// device, and the retired deciders stay gone: the CLI's pure offer checks,
/// the request rows' Device-only copy, and the desktop's pairing guess.
#[test]
fn owner_key_here_has_one_decider() {
    const RETIRED: &[&str] = &[
        "fn touchid_key_offerable",
        "fn owner_device_key_offerable",
        "fn owner_key_held_here",
        "OwnJoin::Paired",
        "touchid::available() && crate::touchid::stored_public_key",
    ];
    // Tokens that name this device where a holder is compared.
    const THIS_DEVICE: &[&str] = &["Some(me)", "Some(&me)", "Some(local)", "Some(self_dev)", "self_dev.as_ref()", "me_id", "holder.as_str()"];
    const COMPARES: &[&str] = &["==", "is_some_and", "is_none_or"];
    /// Lines that compare a holder with this device for another question.
    const ALLOWED: &[(&str, &str, &str)] = &[(
        "cli/src/owner_proof.rs",
        "&& cred.held_on.as_ref() == Some(self_dev)",
        "finds the CredAdd this device's new key must declare itself (tunlion up), not whether a key is held",
    )];
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop", "pake"]) {
        let rel = rel.as_str();
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") || rel == "crates/filament-peerloop/src/owner_authority.rs" {
            continue;
        }
        scanned += 1;
        for (i, line) in tunlion_source_scan::production(&text).lines().enumerate() {
            let retired = RETIRED.iter().any(|n| line.contains(n));
            let holder = (line.contains("held_on") || line.contains("holder") || line.contains("declared"))
                && COMPARES.iter().any(|c| line.contains(c))
                && THIS_DEVICE.iter().any(|t| line.contains(t));
            let allowed = ALLOWED.iter().any(|(f, l, _)| *f == rel && line.trim() == *l);
            if retired || holder && !allowed {
                hits.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(scanned > 100, "guard scanned only {scanned} files");
    assert!(hits.is_empty(), "ask filament_peerloop::owner_authority::owner_key_here instead:\n{}", hits.join("\n"));
}
