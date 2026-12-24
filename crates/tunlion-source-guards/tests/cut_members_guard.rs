//! A device the owner cut stays known by the name it went by, so a verb naming
//! it says it was removed (or frozen) instead of "no such device": one rule,
//! `access_store::cut_members`, on every device that holds the cut. Before it,
//! the rule lived inside `owner_given_names` and read `Enrol` objects only: a
//! member through a join key (a `Redeem`, no owner-given name) was forgotten
//! by every device but the remover, and an exec to it said "not a member".
//!
//! This file pins the two readers to the rule and keeps a second derivation
//! of "a cut device stays known" out of the production sources.

fn production(rel: &str) -> String {
    tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel))
}

/// The names the owner gave and the CLI's resolution of a typed name both read
/// the one rule.
#[test]
fn a_cut_device_stays_known_by_one_rule() {
    let store = production("crates/filament-peerloop/src/access_store.rs");
    let given = tunlion_source_scan::body_of(&store, "pub fn owner_given_names(", "}");
    assert!(given.contains("cut_members("), "owner_given_names reads the cut devices from cut_members:\n{given}");
    let names = production("cli/src/device_names.rs");
    let refusal = tunlion_source_scan::body_of(&names, "pub(crate) fn named_standing_refusal(", "}");
    assert!(
        refusal.contains("cut_members_here()"),
        "a typed name is resolved over the cut devices too (cut_members_here):\n{refusal}"
    );
    let here = tunlion_source_scan::body_of(&names, "pub(crate) fn cut_members_here(", "}");
    assert!(here.contains("cut_members("), "cut_members_here asks access_store::cut_members:\n{here}");
}

/// No production source outside the rule derives the cut devices from the
/// admission objects itself: a standing of Removed or Frozen tested against the
/// devices an `Enrol` names is a second copy of `cut_members`.
#[test]
fn no_second_copy_of_the_cut_members_rule() {
    let mut bad = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates"]) {
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.iter().any(|d| *d == "tests") || rel.ends_with("_tests.rs") || rel.ends_with("/tests.rs") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for span in tunlion_source_scan::fn_spans(&prod) {
            if span.name == "cut_members" {
                continue;
            }
            let body: String = prod.lines().skip(span.head).take(span.end - span.head + 1).collect::<Vec<_>>().join("\n");
            let reads_admissions = body.contains("Kind::Enrol") || body.contains("Object::Enrol {") || body.contains("Object::Redeem {");
            let tests_cut = body.contains("Standing::Removed | Standing::Frozen") || body.contains("Standing::Frozen | Standing::Removed");
            if reads_admissions && tests_cut {
                bad.push(format!("{rel}: fn {}", span.name));
            }
        }
    }
    assert!(bad.is_empty(), "which cut devices stay known is decided by access_store::cut_members only: {bad:#?}");
}
