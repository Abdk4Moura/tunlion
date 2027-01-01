//! The Rules page acts on a rule as the CLI lists it when the action runs:
//! a fresh `rules --json`, then the rule itself, or the one rule that
//! replaced it (as Extend replaces a rule by a new one). The owner's
//! rehearsal found End now, pressed on a rule Extend had just replaced,
//! revoking the replaced rule's id while the new one kept counting.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::{ComponentHandle, Model};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../common/access-contract");

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
c="$CONTRACT_DIR"
echo "$*" >> "$d/argv.log"
case "$1" in
  rules) cat "$d/rules.json" ;;
  groups) cat "$c/groups.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  revoke) echo '{"ok":true,"action":"revoke","summary":"s","hash":"h","signed_by":"this device"}' ;;
  grant) echo '{"ok":true,"action":"grant","summary":"s","hash":"h","signed_by":"this device"}' ;;
  *) exit 2 ;;
esac
"#;

thread_local! {
    static WORKERS: std::cell::RefCell<Option<std::sync::mpsc::Receiver<()>>> = const { std::cell::RefCell::new(None) };
}

fn until(what: &str, f: impl Fn() -> bool) {
    loop {
        for _ in 0..20 {
            if f() {
                return;
            }
            i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
        }
        if f() {
            return;
        }
        let next = WORKERS.with(|w| w.borrow().as_ref().expect("watch_workers first").recv_timeout(std::time::Duration::from_secs(30)));
        next.unwrap_or_else(|_| panic!("timed out waiting for {what}: no worker finished in 30 s"));
    }
}

fn fake() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-rules-current-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
        std::fs::write(dir.join(f), v[k].to_string()).unwrap();
    }
    std::fs::copy(format!("{CONTRACT}/rules.json"), dir.join("rules.json")).unwrap();
    let exe = dir.join("tunlion");
    std::fs::write(&exe, FAKE).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    // SAFETY: set before any thread of this test reads the environment.
    unsafe {
        std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
        std::env::set_var("FAKE_DIR", &dir);
        std::env::set_var("CONTRACT_DIR", CONTRACT);
    }
    dir
}

fn revokes(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("revoke ")).map(str::to_string).collect()
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    find(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}


/// The rule's own sentence, as the CLI says it.
fn sentence(name: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{CONTRACT}/rules.json")).unwrap()).unwrap();
    v["rules"].as_array().unwrap().iter().find(|r| r["name"] == name).and_then(|r| r["sentence"].as_str()).unwrap().to_string()
}

/// The CLI's rules now: `old` revoked and, when `new` is given, a rule with
/// its who, verb and on under that name, counting.
fn replace(dir: &Path, old: &str, new: Option<&str>) {
    let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("rules.json")).unwrap()).unwrap();
    let rules = v["rules"].as_array_mut().unwrap();
    let i = rules.iter().position(|r| r["name"] == old).unwrap();
    let mut next = rules[i].clone();
    rules[i]["state"] = "revoked".into();
    if let Some(n) = new {
        next["name"] = n.into();
        rules.push(next);
    }
    std::fs::write(dir.join("rules.json"), v.to_string()).unwrap();
}

#[test]
fn end_now_acts_on_the_rule_the_cli_lists_now() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();

    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/rules", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    let g = ui.global::<pop::Access>();

    // End now is asked on the rule; before it is answered, the rule is
    // replaced (Extend elsewhere, or from this page): the asked End ends the
    // replacement, never the replaced id.
    let laptops = g.get_rules().row_data(3).unwrap();
    let words = sentence(&laptops.key);
    btn(&ui, &format!("End now: {}", laptops.spoken)).invoke_accessible_default_action();
    let new = "f".repeat(64);
    replace(&dir, &laptops.key, Some(&new));
    btn(&ui, &format!("End {words} now")).invoke_accessible_default_action();
    until("the end", || g.get_said_kind() != 3 && !g.get_busy());
    assert_eq!(revokes(&dir), [format!("revoke {new} --json")], "End now revoked a replaced rule's id");

    // A rule that is gone, replaced by nothing: nothing runs, and the page
    // says so.
    let _ = std::fs::remove_file(dir.join("argv.log"));
    std::fs::copy(format!("{CONTRACT}/rules.json"), dir.join("rules.json")).unwrap();
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/rules", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    let g = ui.global::<pop::Access>();
    let laptops = g.get_rules().row_data(3).unwrap();
    btn(&ui, &format!("End now: {}", laptops.spoken)).invoke_accessible_default_action();
    replace(&dir, &laptops.key, None);
    btn(&ui, &format!("End {words} now")).invoke_accessible_default_action();
    until("the answer", || g.get_said_kind() == 2);
    assert!(revokes(&dir).is_empty(), "a revoke ran for a rule the CLI no longer lists: {:?}", revokes(&dir));
    assert!(g.get_said().contains("no longer listed"), "{}", g.get_said());
    let _ = std::fs::remove_dir_all(&dir);
}
