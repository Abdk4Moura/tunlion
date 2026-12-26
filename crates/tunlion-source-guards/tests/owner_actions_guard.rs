//! Which owner actions apply to a device, and how an owner object is signed,
//! each have one owner. An allow-list per fact: a file not listed may not name
//! the needle; a listed file says why it may. Test modules are excluded.
fn production_text(text: &str) -> String {
    let mut out = String::new();
    for line in tunlion_source_scan::production(text).lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn sources() -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["cli/src", "crates"]) {
        let parts: Vec<&str> = rel.split('/').collect();
        let name = parts[parts.len() - 1];
        if parts[..parts.len() - 1].iter().any(|d| *d == "tests" || *d == "bin") || name.ends_with("_tests.rs") || name == "tests.rs" {
            continue;
        }
        found.push((rel, production_text(&tunlion_source_scan::read(path))));
    }
    found
}

fn offenders(needles: &[&str], allowed: &[(&str, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, text) in sources() {
        if allowed.iter().any(|(f, _)| file.ends_with(f)) {
            continue;
        }
        for n in needles {
            if text.contains(n) {
                out.push(format!("{file}: {n}"));
            }
        }
    }
    out
}

/// Why an owner action does not apply is said once, in `owner_actions.rs`.
#[test]
fn the_owner_actions_rule_has_one_owner() {
    let bad = offenders(
        &["is already frozen", "is not frozen", "cannot be renamed from here", "is already removed", "nothing lifts that"],
        &[("crates/filament-peerloop/src/owner_actions.rs", "the rule")],
    );
    assert!(bad.is_empty(), "owner action refusals are said by filament_peerloop::owner_actions only: {bad:#?}");
}

/// What a removal keeps by default is decided once, in `owner_plan.rs`: a
/// client that pre-ticked items by a rule of its own would drop the devices
/// the removed device enrolled on one screen and keep them on another.
#[test]
fn the_removal_keep_rule_has_one_owner() {
    let bad = offenders(
        &["fn default_keep", "fn plan_keep", "default_keep(", "plan_keep("],
        &[("crates/filament-peerloop/src/owner_plan.rs", "the rule")],
    );
    assert!(bad.is_empty(), "what a removal keeps is filament_peerloop::owner_plan's only: {bad:#?}");
}

/// The chip key signs an owner object through `sign_owner_object` only.
#[test]
fn the_phone_signs_owner_objects_through_one_door() {
    let bad = offenders(
        &["chip_sign(", "chip_assert("],
        &[
            ("crates/tunlion-core/src/owner_key.rs", "the door"),
            ("crates/tunlion-core/src/owner_ask.rs", "OPEN: signs a lockdown-off assertion, not an object"),
        ],
    );
    assert!(bad.is_empty(), "sign through owner_key::sign_owner_object: {bad:#?}");
}

/// The terminal's signer, queue and challenge are called from the ceremony and
/// the places listed, each with its reason.
#[test]
fn the_terminal_signs_and_queues_through_the_ceremony() {
    let bad = offenders(
        &["sign_blocking(", "sign_object_named(", "queue_only(", "sign_with_owner_auth(", "sign_with_owner_auth_confirmed("],
        &[
            ("cli/src/owner_ceremony.rs", "the ceremony"),
            ("cli/src/owner_proof.rs", "defines the signer"),
            ("cli/src/owner_sign.rs", "the signer and queue"),
            ("cli/src/pair_cmd.rs", "the EnrolSigner implementation, and the queue of an unattended enrol"),
            ("cli/src/own_device.rs", "OPEN: queues the owner-enrol objects"),
            ("cli/src/auth_keys.rs", "OPEN: join keys sign through sign_blocking"),
            ("cli/src/roaming.rs", "OPEN: a roaming credential signs through sign_blocking"),
        ],
    );
    assert!(bad.is_empty(), "owner objects are signed and queued through owner_ceremony: {bad:#?}");
}
