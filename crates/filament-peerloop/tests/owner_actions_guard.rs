//! Which owner actions apply to a device, and how an owner object is signed,
//! each have one owner. An allow-list per fact: a file not listed may not name
//! the needle; a listed file says why it may. Test modules are excluded.
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn production_text(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]" && lines.peek().is_some_and(|n| n.trim_start().starts_with("mod ")) {
            break;
        }
        let t = line.trim_start();
        if t.starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn sources() -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut stack = vec![root().join("cli/src"), root().join("crates")];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if p.is_dir() {
                if name != "tests" && name != "target" && name != "bin" {
                    stack.push(p);
                }
            } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
                let rel = p.strip_prefix(root()).unwrap().to_string_lossy().replace("../", "");
                found.push((rel, production_text(&std::fs::read_to_string(&p).unwrap())));
            }
        }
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
