//! This device's name has one owner: `filament_peerloop::device_name::this_device`.
//!
//! The name other devices list a device by is the one the owner signed (its
//! `Enrol`, or the newest `Rename`). Before enrolment it is the proposed name
//! (the `name` setting, `TUNLION_NAME`, the host's, the key's). The CLI, the
//! daemon and the core (Android) each used to put that together themselves:
//! the core never read the signed name (2027-01-01 root-cause pass, bug 5 and
//! D item 8), and the CLI kept the signed name copied into its `name` setting
//! with a marker key saying whether the copy was current. Now every surface
//! asks `this_device`, nothing caches the answer, and a second decider fails
//! here.
//!
//! - `my_name(` (signed first) is called only in device_name.rs.
//! - `own_name(` with a configured name (this device's proposal) is called
//!   only in device_name.rs; `own_name(None, ..)` names another device by its
//!   key and is not this decision.
//! - The CLI (`display_name`, `own_signed_name`), the core (`own_device_name`,
//!   `Core::device_name`) and the daemon's own answer name ask `this_device(`.
//! - No cache: no marker key, and the `name` setting is written only as the
//!   proposal (setup, `set name` before enrolment, the core's chosen name).
//!
//! The model side (a rename on one device is what a second device lists) is
//! `access_store::tests::the_name_a_device_answers_as_is_the_one_another_lists`.

use tunlion_source_scan::{body_of, production, workspace_read, workspace_sources};

const HOME: &str = "crates/filament-peerloop/src/device_name.rs";

fn production_sources() -> Vec<(String, String)> {
    workspace_sources(&["cli/src", "crates/tunlion-core/src", "crates/filament-peerloop/src", "desktop"])
        .into_iter()
        .filter(|(rel, _)| {
            !rel.ends_with("tests.rs") && !rel.contains("/tests/") && !rel.contains("/sim/") && !rel.contains("/target")
        })
        .map(|(rel, text)| (rel, production(&text)))
        .collect()
}

fn calls(needle: &str, skip: impl Fn(&str) -> bool) -> Vec<String> {
    let mut at = Vec::new();
    for (rel, text) in production_sources() {
        if rel == HOME {
            continue;
        }
        for (i, l) in text.lines().enumerate() {
            let t = l.trim_start();
            if t.starts_with("//") {
                continue;
            }
            let mut rest = l;
            while let Some(p) = rest.find(needle) {
                let after = &rest[p + needle.len()..];
                // A whole name: `set_own_name(` and `shown_name(` are others.
                let whole = !rest[..p].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_');
                if whole && !skip(after) {
                    at.push(format!("{rel}:{}: {}", i + 1, t));
                }
                rest = after;
            }
        }
    }
    at
}

#[test]
fn one_function_decides_this_devices_name() {
    let signed_first = calls("my_name(", |_| false);
    assert!(signed_first.is_empty(), "name this device with device_name::this_device, not my_name:\n{}", signed_first.join("\n"));
    let proposals = calls("own_name(", |after| after.trim_start().starts_with("None"));
    assert!(proposals.is_empty(), "name this device with device_name::this_device, not own_name(configured, ..):\n{}", proposals.join("\n"));

    let main = production(&workspace_read("cli/src/main.rs"));
    assert!(body_of(&main, "pub(crate) fn display_name(", "}").contains("this_device()"), "the CLI's name asks this_device");
    assert!(body_of(&main, "pub(crate) fn this_device(", "}").contains("device_name::this_device("), "the CLI's this_device is the core one");
    assert!(body_of(&main, "pub(crate) fn own_signed_name(", "}").contains("this_device()"), "`set name` reads the same owner");
    let lib = production(&workspace_read("crates/tunlion-core/src/lib.rs"));
    assert!(body_of(&lib, "    pub(crate) fn own_device_name(", "    }").contains("this_device("), "the core's name asks this_device");
    let enrollment = production(&workspace_read("crates/tunlion-core/src/enrollment.rs"));
    assert!(body_of(&enrollment, "    pub fn device_name(", "    }").contains("this_device("), "Core::device_name asks this_device");
    let dispatch = production(&workspace_read("crates/filament-peerloop/src/recv/dispatch.rs"));
    assert!(dispatch.contains("device_name::this_device_at("), "the daemon's own name asks this_device");
}

/// The scan names whole functions and skips another device's name.
#[test]
fn the_decider_scan_sees_a_second_copy_and_nothing_else() {
    let hit = |line: &str, needle: &str| {
        let p = line.find(needle).unwrap();
        !line[..p].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_')
    };
    assert!(hit("let n = device_name::own_name(cfg, host, key);", "own_name("));
    assert!(hit("my_name(signed, cfg, host, key)", "my_name("));
    assert!(!hit("set_own_name(new, json, yes)", "own_name("));
    assert!(!hit("shown_name(dir, key)", "own_name("));
}

#[test]
fn nothing_caches_this_devices_name() {
    for (rel, text) in production_sources() {
        for gone in ["SIGNED_NAME_MARK", "\"name-signed\"", "fn signed_name_held", "fn signed_name_of_self"] {
            assert!(!text.contains(gone), "{rel}: {gone}: this device's name is asked from device_name::this_device, never cached");
        }
    }
    // The `name` setting is the proposal only: written by setup, and by
    // `set name` before the owner names the device (the registry's plain
    // write), never as a copy of the signed name.
    let mut writers = Vec::new();
    for (rel, text) in production_sources() {
        for (i, l) in text.lines().enumerate() {
            if l.contains("config_set(\"name\"") {
                writers.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    let files: Vec<&str> = writers.iter().map(|w| w.split(':').next().unwrap()).collect();
    assert_eq!(files, ["cli/src/owner_proof.rs"], "the name setting's writers: {writers:?}");
}

#[test]
fn a_name_change_on_an_owners_device_is_the_signed_rename() {
    let settings = production(&workspace_read("cli/src/settings.rs"));
    let run_set = body_of(&settings, "pub async fn run_set(", "}");
    let (own, write) = (run_set.find("set_own_name(").expect("run_set routes `name` through set_own_name"), run_set.find("set_with(").expect("set_with"));
    assert!(own < write, "set_own_name must come before the plain store write");
    let own = body_of(&settings, "pub(crate) async fn set_own_name(", "}");
    assert!(own.contains("own_signed_name()") && own.contains("freeze_cmd::rename_self("), "{own}");

    let freeze = production(&workspace_read("cli/src/freeze_cmd.rs"));
    for head in ["pub(crate) async fn rename_cmd(", "pub(crate) async fn rename_self("] {
        assert!(body_of(&freeze, head, "}").contains("rename_as("), "{head} must run the one rename");
    }
    let run = body_of(&freeze, "async fn rename_as(", "}");
    assert!(run.contains("begin_owner_unlock("), "an unattended rename asks for the owner unlock, as freeze and remove do");
}

#[test]
fn the_name_setting_says_what_happens() {
    let settings = production(&workspace_read("cli/src/settings.rs"));
    let help = settings
        .lines()
        .find(|l| l.contains("pub(crate) const NAME_HELP"))
        .expect("NAME_HELP");
    for needed in ["other devices list it by", "signed rename", "owner proof", "devices rename", "this host's name", "TUNLION_NAME sets it only until the owner names this device"] {
        assert!(help.contains(needed), "NAME_HELP must say {needed:?}: {help}");
    }
    assert!(!help.contains('\u{2014}'), "no em dash in user text");
    assert!(!settings.contains("Display name other devices see"), "the old, false help text");
    let registry = body_of(&settings, "pub fn registry(", "}");
    assert!(registry.contains("help: NAME_HELP"), "the `name` setting shows NAME_HELP");
}
