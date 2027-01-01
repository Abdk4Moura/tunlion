//! This device's name is one notion (2027-01-01: the Mac's `name` setting
//! said `mac` while every other device listed the owner-signed
//! `macs-macbook-pro`, and `exec mac` failed on them).
//!
//! - Read: `display_name_of` (cli/src/main.rs) is the one place the CLI names
//!   this device, through `device_name::my_name`: the owner-signed name
//!   first, the one other devices list it by.
//! - Write: `set name` on one of the owner's devices is the signed rename of
//!   this device (`settings::set_own_name` -> `freeze_cmd::rename_self`), the
//!   same run as `devices rename`, and that run keeps the setting in step. The
//!   setting is otherwise written only by setup, before any name is signed,
//!   and by the signed read (`signed_name_read`), so the setting is the last
//!   signed name known and a silent store never changes the name.
//! - Cost: `display_name_of` reads the signed name only from what the
//!   process holds (`signed_name_held`), never opening the store.
//! - The setting's help says so.
//!
//! The model side (a rename on one device is what a second device lists) is
//! `access_store::tests::the_name_a_device_answers_as_is_the_one_another_lists`.

use tunlion_source_scan::{body_of, production, workspace_read, workspace_sources};

fn cli_production() -> Vec<(String, String)> {
    workspace_sources(&["cli/src"])
        .into_iter()
        .filter(|(rel, _)| !rel.ends_with("tests.rs") && !rel.contains("/tests/"))
        .map(|(rel, text)| (rel, production(&text)))
        .collect()
}

#[test]
fn the_cli_names_this_device_in_one_place() {
    let main = production(&workspace_read("cli/src/main.rs"));
    let body = body_of(&main, "pub(crate) fn display_name_of(", "}");
    assert!(body.contains("device_name::my_name("), "display_name_of must name this device with device_name::my_name");
    assert!(body.contains("signed_name_held"), "display_name_of must read the owner-signed name");
    let held = body_of(&main, "fn signed_name_held(", "}");
    assert!(held.contains("held_active_now(") && !held.contains("given_names_here") && !held.contains("access_book::read"), "the cheap read never opens the store: {held}");
    let mut makers = Vec::new();
    for (rel, text) in cli_production() {
        for (i, l) in text.lines().enumerate() {
            if l.contains("device_name::my_name(") {
                makers.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert_eq!(makers.len(), 1, "one caller of my_name in the CLI (display_name_of): {makers:?}");
    // The setting's read answers the same name.
    let settings = production(&workspace_read("cli/src/settings.rs"));
    let resolve = body_of(&settings, "pub fn resolve(", "}");
    assert!(resolve.contains("own_signed_name()"), "`set name` must read the owner-signed name first");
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
    assert!(run.contains("if dev == me") && run.contains("config_set(\"name\""), "a signed rename of this device keeps the setting in step");

    let mut writers = Vec::new();
    for (rel, text) in cli_production() {
        for (i, l) in text.lines().enumerate() {
            if l.contains("config_set(\"name\"") {
                writers.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    writers.sort();
    let files: Vec<&str> = writers.iter().map(|w| w.split(':').next().unwrap()).collect();
    // Setup (before any name is signed), the signed rename of this device,
    // and the signed read that keeps the setting in step (`signed_name_read`).
    assert_eq!(files, ["cli/src/freeze_cmd.rs", "cli/src/main.rs", "cli/src/owner_proof.rs"], "the name setting's writers: {writers:?}");
    let main = production(&workspace_read("cli/src/main.rs"));
    assert!(body_of(&main, "pub(crate) fn signed_name_read(", "}").contains("config_set(\"name\""), "the signed read keeps the setting in step");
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
