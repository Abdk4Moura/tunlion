//! Who may add an owner credential is one decision with one function:
//! `tunlion_access::may_add`. The engine admits declarations by it, the store
//! takes `CredAdd` objects by it, and the CLI refuses a signer by it, so a
//! verifier never accepts what the signer refuses. Each of those sites must
//! call it, and nothing else may define its own copy of the rule.

/// The sites that decide a credential add, and why each must ask the rule.
const CALLERS: &[(&str, &str)] = &[
    ("crates/tunlion-access/src/engine.rs", "the engine admits declarations"),
    ("crates/tunlion-objects/src/store.rs", "the store takes CredAdd objects"),
    ("cli/src/owner_proof.rs", "the CLI refuses a signer before and after signing"),
];

/// A call of the rule: `may_add(` that is neither its definition nor part of
/// another name (`require_may_add(`).
fn calls_the_rule(line: &str) -> bool {
    line.match_indices("may_add(").any(|(i, _)| {
        let before = &line[..i];
        !before.ends_with("fn ") && !before.ends_with(|c: char| c.is_alphanumeric() || c == '_')
    })
}

#[test]
fn every_credential_add_decision_asks_the_one_rule() {
    let mut missing = Vec::new();
    for (rel, why) in CALLERS {
        let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel));
        if !text.lines().any(calls_the_rule) {
            missing.push(format!("{rel} ({why})"));
        }
    }
    assert!(missing.is_empty(), "call tunlion_access::may_add here:\n{}", missing.join("\n"));
}

#[test]
fn nothing_else_defines_the_add_rule() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop", "pake"]) {
        if rel == "crates/tunlion-access/src/engine.rs" || rel.contains("/tests/") {
            continue;
        }
        scanned += 1;
        for (i, line) in tunlion_source_scan::production(&text).lines().enumerate() {
            if line.contains("fn may_add") {
                hits.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert!(scanned > 100, "guard scanned only {scanned} files");
    assert!(hits.is_empty(), "a second copy of the add rule:\n{}", hits.join("\n"));
}
