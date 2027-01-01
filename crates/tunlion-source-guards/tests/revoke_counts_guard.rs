//! Whether a revoke counts is the engine's rule alone: a revoke counts only
//! from a signer with a say over what it names (a grant's signer, its target
//! device or owner proof; a publish's own device or owner proof). Every other
//! reader asks the engine (`access_store::grant_rows`,
//! `access_store::counting_revokers`, `Engine::services`), never reads the
//! `Revoke` objects in the store to decide what was undone: a revoke anyone may
//! sign and gossip must change nothing they decide, write or show.
//!
//! The scan covers every production source outside the engine itself
//! (`tunlion-access`) and the object definitions (`tunlion-objects`). It flags
//! any `Object::Revoke { .. }` in a pattern position (a match arm, `if let`,
//! `matches!`), except the reads listed in `ALLOWED`, each with why it decides
//! nothing about whether a revoke counts.

use tunlion_source_scan::{production, workspace_sources};

/// (file, the trimmed line) of pattern matches on `Object::Revoke` that are
/// not liveness decisions.
const ALLOWED: &[(&str, &str, &str)] = &[
    // The conversion layer that hands revokes to the engine (which decides),
    // and the gossip/visibility and reference plumbing beside it.
    ("crates/filament-peerloop/src/access_store.rs", "*", "converts objects for the engine; the engine decides"),
    // Words for one object, shown to a person.
    ("crates/filament-peerloop/src/owner_words.rs", "Object::Revoke { grant } => format!(", "describes an object"),
    // The kinds of objects a rules listing skips.
    ("crates/filament-peerloop/src/rules_view.rs", "Object::GroupMake { .. } | Object::GroupRename { .. } | Object::Revoke { .. } => {", "skips a kind"),
    // An item that is itself a revoke, undone when its object is gone.
    (
        "crates/filament-peerloop/src/owner_plan.rs",
        "Object::Revoke { grant: h } | Object::Unfreeze { freeze: h } => store.named(h).is_none(),",
        "an item that is a revoke, not a revoke read to decide",
    ),
    // A pending owner prompt's words.
    ("crates/tunlion-core/src/owner_key.rs", "Object::Revoke { grant } => Some(OwnerPrompt {", "words for a prompt"),
];

fn pattern_position(line: &str) -> bool {
    let Some((before, after)) = line.split_once("Object::Revoke") else { return false };
    let after = after.trim_start();
    if !after.starts_with('{') {
        return false;
    }
    after.contains("=>")
        || after.contains(" if ")
        || before.contains("matches!(")
        || before.contains("if let")
}

#[test]
fn no_reader_decides_which_revokes_count() {
    let mut found = Vec::new();
    for (rel, text) in workspace_sources(&["cli/src", "crates", "desktop"]) {
        if rel.contains("/target")
            || rel.contains("/tests/")
            || rel.ends_with("tests.rs")
            || rel.starts_with("crates/tunlion-access/")
            || rel.starts_with("crates/tunlion-objects/")
            || rel.starts_with("crates/tunlion-source-guards/")
            || rel.starts_with("crates/tunlion-source-scan/")
        {
            continue;
        }
        let prod = production(&text);
        for (i, line) in prod.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") || !pattern_position(t) {
                continue;
            }
            let allowed = ALLOWED.iter().any(|(f, l, _)| *f == rel && (*l == "*" || (!l.is_empty() && t.starts_with(l))));
            if !allowed {
                found.push(format!("{rel}:{}: {t}", i + 1));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a reader decides which revokes count itself; ask the engine (grant_rows / counting_revokers / services):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_scan_sees_the_shapes_a_revoke_read_takes() {
    for l in [
        "Object::Revoke { grant } => Some(*grant),",
        "(Object::Revoke { grant }, Kind::Revoke) => *grant == it.name,",
        "Object::Revoke { grant } if grant == name => {",
        "if let Object::Revoke { grant } = &s.object {",
        "x.iter().any(|i| matches!(&i.object, Object::Revoke { grant } if grant == name))",
    ] {
        assert!(pattern_position(l), "{l}");
    }
    for l in [
        "let objects = vec![Object::Revoke { grant: row.name }];",
        "sign(Object::Revoke { grant: *h })",
        ".map(|(h, _)| Object::Revoke { grant: *h }).collect();",
    ] {
        assert!(!pattern_position(l), "a constructor is not a read: {l}");
    }
}
