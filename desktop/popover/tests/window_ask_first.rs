//! Revoke and End now ask first. Each takes access away, so a press asks
//! "Revoke <the rule>?" (or "End <the rule> now?") with Cancel as the
//! default: Cancel, Return and Escape run nothing; only the asked action
//! runs the CLI's `grants end-rule NAME`. One component asks for both.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::WindowEvent;
use slint::{ComponentHandle, Model, SharedString};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../common/access-contract");

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
c="$CONTRACT_DIR"
echo "$*" >> "$d/argv.log"
case "$1" in
  rules) cat "$c/rules.json" ;;
  groups) cat "$c/groups.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  grants) echo '{"ok":true,"action":"revoke","summary":"s","hash":"h","signed_by":"this device"}' ;;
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
    let dir = std::env::temp_dir().join(format!("tl-window-ask-first-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
        std::fs::write(dir.join(f), v[k].to_string()).unwrap();
    }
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
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("grants end-rule ")).map(str::to_string).collect()
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    find(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}

fn key(ui: &pop::AppWindow, k: &str) {
    let text: SharedString = k.into();
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text });
}

/// The rule's own sentence, as the CLI says it.
fn sentence(name: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{CONTRACT}/rules.json")).unwrap()).unwrap();
    v["rules"].as_array().unwrap().iter().find(|r| r["name"] == name).and_then(|r| r["sentence"].as_str()).unwrap().to_string()
}

#[test]
fn revoke_and_end_now_ask_first_with_cancel_the_default() {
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

    // End now: a press asks; nothing runs before the answer.
    let laptops = g.get_rules().row_data(3).unwrap();
    let words = sentence(&laptops.key);
    let ask = format!("End {words} now?");
    btn(&ui, &format!("End now: {}", laptops.spoken)).invoke_accessible_default_action();
    assert!(!g.get_busy(), "End now acted on one press");
    assert!(find(&ui, &ask, AccessibleRole::Groupbox).is_some(), "End now did not ask {ask:?}");
    // Cancel runs nothing and closes the question.
    btn(&ui, "Cancel").invoke_accessible_default_action();
    assert!(find(&ui, &ask, AccessibleRole::Groupbox).is_none(), "Cancel left the question open");
    assert!(!g.get_busy());
    // Escape does the same.
    btn(&ui, &format!("End now: {}", laptops.spoken)).invoke_accessible_default_action();
    assert!(find(&ui, &ask, AccessibleRole::Groupbox).is_some());
    key(&ui, "\u{1b}");
    assert!(find(&ui, &ask, AccessibleRole::Groupbox).is_none(), "Escape left the question open");
    assert!(!g.get_busy());
    // The asked action runs the revoke of that rule, once.
    btn(&ui, &format!("End now: {}", laptops.spoken)).invoke_accessible_default_action();
    btn(&ui, &format!("End {words} now")).invoke_accessible_default_action();
    until("the end", || g.get_said_kind() == 1);
    assert_eq!(revokes(&dir), [format!("grants end-rule {} --json", laptops.key)]);
    assert_eq!(g.get_said().as_str(), format!("Ended now: {words}."));
    assert!(find(&ui, &ask, AccessibleRole::Groupbox).is_none(), "the question stayed after its answer");

    // Revoke, on an open rule: the same question, the same component.
    let _ = std::fs::remove_file(dir.join("argv.log"));
    let first = g.get_rules().row_data(0).unwrap();
    let words = sentence(&first.key);
    let ask = format!("Revoke {words}?");
    g.set_open_rule(first.key.clone());
    btn(&ui, &format!("Revoke: {}", first.spoken)).invoke_accessible_default_action();
    assert!(!g.get_busy(), "Revoke acted on one press");
    assert!(find(&ui, &ask, AccessibleRole::Groupbox).is_some(), "Revoke did not ask {ask:?}");
    // Return presses the default, Cancel.
    key(&ui, "\n");
    assert!(find(&ui, &ask, AccessibleRole::Groupbox).is_none(), "Return did not cancel");
    assert!(!g.get_busy());
    assert!(revokes(&dir).is_empty());
    btn(&ui, &format!("Revoke: {}", first.spoken)).invoke_accessible_default_action();
    btn(&ui, &format!("Revoke {words}")).invoke_accessible_default_action();
    until("the revoke", || g.get_said_kind() == 1);
    assert_eq!(revokes(&dir), [format!("grants end-rule {} --json", first.key)]);
    assert_eq!(g.get_said().as_str(), format!("Revoked: {words}."));
    let _ = std::fs::remove_dir_all(&dir);
}
