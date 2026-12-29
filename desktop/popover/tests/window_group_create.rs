//! Create a group (the access brief, 7.4), driven as a person would: a
//! click on "Create a group", keys typed into its name, a first device, then
//! Save or Cancel. The form must stay open while it is used: every key
//! typed redraws the page from the window's state, and so does every poll,
//! so the window's state must be what says the form is open.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::{PointerEventButton, WindowEvent};
use slint::{ComponentHandle, Model, SharedString};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../common/access-contract");

// Answers the reads from the contract, a group preview with its example,
// and a change as signed.
const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
c="$CONTRACT_DIR"
echo "$*" >> "$d/argv.log"
case " $* " in *" --preview "*) cat "$c/preview-group-add.json"; exit 0 ;; esac
case "$1" in
  rules) cat "$c/rules.json" ;;
  groups) cat "$c/groups.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  group) echo '{"ok":true,"action":"x","summary":"s","hash":"h","signed_by":"this device"}' ;;
  *) exit 2 ;;
esac
"#;

thread_local! {
    static WORKERS: std::cell::RefCell<Option<std::sync::mpsc::Receiver<()>>> = const { std::cell::RefCell::new(None) };
}

/// Run the window's timers until `f` holds; when they alone do not get
/// there, wait for the next worker's result (an event, never a sleep).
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
    let dir = std::env::temp_dir().join(format!("tl-window-group-create-{}", std::process::id()));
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

fn changes(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("group ")).map(str::to_string).collect()
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    find(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}

/// The form on screen, as its group box.
fn form_shown(ui: &pop::AppWindow) -> bool {
    find(ui, "Create a group", AccessibleRole::Groupbox).is_some()
}

/// Type into the focused field, one key at a time, as a keyboard does.
fn type_text(ui: &pop::AppWindow, s: &str) {
    for ch in s.chars() {
        let text: SharedString = ch.to_string().into();
        ui.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        ui.window().dispatch_event(WindowEvent::KeyReleased { text });
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
    }
}

fn page() -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/groups", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    ui
}

#[test]
fn create_a_group_stays_open_while_it_is_used() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();
    let proof = |ui: &pop::AppWindow| ui.global::<pop::Words>().get_proof().to_string();

    // Open the form with a click, then type its name: the form stays.
    let ui = page();
    let g = ui.global::<pop::Access>();
    assert!(!form_shown(&ui));
    btn(&ui, "Create a group").mock_single_click(PointerEventButton::Left);
    assert!(form_shown(&ui), "the click opens the form");
    find(&ui, "Group name", AccessibleRole::TextInput).expect("the name field").mock_single_click(PointerEventButton::Left);
    type_text(&ui, "lab");
    assert!(form_shown(&ui), "typing the name closed the form");
    assert_eq!(g.get_new_name().as_str(), "lab");

    // A first device: its effect before Save, then one create by Save.
    let devices: Vec<_> = g.get_new_choices().iter().map(|c| c.label.to_string()).collect();
    let i = devices.iter().position(|d| d == "build-1").expect("build-1 among the first devices");
    g.invoke_new_device(i as i32);
    until("the create's effect", || g.get_change_state() == 2);
    assert!(form_shown(&ui), "the effect closed the form");
    assert_eq!(g.get_change_at().as_str(), "create");
    assert_eq!(changes(&dir), ["group lab add build-1 --preview --json"]);
    btn(&ui, &format!("Save with {}", proof(&ui))).invoke_accessible_default_action();
    until("the create", || g.get_said_kind() == 1);
    assert_eq!(changes(&dir).last().unwrap(), "group lab add build-1 --json");
    assert!(!form_shown(&ui), "a saved group closes the form");

    // Opened again: a fresh form, not the last group's name.
    btn(&ui, "Create a group").mock_single_click(PointerEventButton::Left);
    assert!(form_shown(&ui));
    assert_eq!(g.get_new_name().as_str(), "", "the saved name is still in the field");
    assert_eq!(g.get_new_pick(), -1);

    // A waiting create's Cancel drops the change and keeps the form; the
    // form's own Cancel closes it, and the next open starts empty. Neither
    // runs anything.
    find(&ui, "Group name", AccessibleRole::TextInput).unwrap().mock_single_click(PointerEventButton::Left);
    type_text(&ui, "lab2");
    g.invoke_new_device(i as i32);
    until("the create's effect", || g.get_change_state() == 2);
    let before = changes(&dir).len();
    btn(&ui, "Cancel").invoke_accessible_default_action();
    assert_eq!(g.get_change_at().as_str(), "");
    assert!(form_shown(&ui), "the change's Cancel closed the whole form");
    btn(&ui, "Cancel").invoke_accessible_default_action();
    assert!(!form_shown(&ui), "the form's Cancel left it open");
    btn(&ui, "Create a group").mock_single_click(PointerEventButton::Left);
    assert!(form_shown(&ui));
    assert_eq!(g.get_new_name().as_str(), "", "the cancelled name came back");
    assert_eq!(g.get_new_pick(), -1, "the cancelled first device came back");
    assert_eq!(g.get_change_at().as_str(), "");
    assert_eq!(changes(&dir).len(), before, "Cancel ran nothing");
    let _ = std::fs::remove_dir_all(&dir);
}
