//! What a closed or left form leaves behind (the access brief, 7): a rule
//! composer opened again starts a new sentence, a rename opened again has no
//! old complaint, and a change waiting for Save on one page never shows,
//! or saves, on another page.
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

// Answers the reads from the contract, each preview with its example, and
// a change as signed.
const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
c="$CONTRACT_DIR"
echo "$*" >> "$d/argv.log"
case " $* " in *" --preview "*)
  case "$1" in group) cat "$c/preview-group-add.json" ;; *) cat "$c/preview-grant.json" ;; esac; exit 0 ;;
esac
case "$1" in
  rules) cat "$c/rules.json" ;;
  groups) cat "$c/groups.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  grant|group) echo '{"ok":true,"action":"x","summary":"s","hash":"h","signed_by":"this device"}' ;;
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
    let dir = std::env::temp_dir().join(format!("tl-window-access-left-{}", std::process::id()));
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
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("group ") || l.starts_with("grant ")).map(str::to_string).collect()
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    find(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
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

fn page(state: &str) -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, state, true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    ui
}

fn pick(ui: &pop::AppWindow, slot: i32, label: &str) {
    let g = ui.global::<pop::Access>();
    let list = match slot {
        0 => g.get_who_choices(),
        2 => g.get_verb_choices(),
        _ => g.get_on_choices(),
    };
    let i = list.iter().position(|c| c.label == label).unwrap_or_else(|| panic!("no choice {label:?} in slot {slot}"));
    g.invoke_pick(slot, i as i32);
}

#[test]
fn closed_and_left_forms_leave_nothing_behind() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();
    let proof = |ui: &pop::AppWindow| ui.global::<pop::Words>().get_proof().to_string();

    // The composer, cancelled or saved, opens again on a new sentence: never
    // on the old one with no effect and a Save that cannot be pressed.
    for end in ["Cancel", "Save"] {
        let ui = page("R/rules");
        let g = ui.global::<pop::Access>();
        g.invoke_compose(true);
        pick(&ui, 0, "@all (everyone)");
        pick(&ui, 2, "open a shell");
        pick(&ui, 3, "servers (group)");
        until("the effect", || g.get_effect_state() == 2);
        if end == "Cancel" {
            btn(&ui, "Cancel").invoke_accessible_default_action();
        } else {
            btn(&ui, &format!("Confirm with {}", proof(&ui))).invoke_accessible_default_action();
            until("the save", || g.get_said_kind() == 1);
        }
        assert!(!g.get_composing());
        btn(&ui, "+ Add a rule").invoke_accessible_default_action();
        assert!(g.get_composing());
        assert!(!g.get_who_picked() && !g.get_on_picked(), "after {end}, the composer opened on the old sentence");
        assert_eq!(g.get_effect_state(), 0);
    }

    // A rename's complaint goes with its field.
    let ui = page("R/groups");
    let g = ui.global::<pop::Access>();
    g.invoke_pick_group(2);
    btn(&ui, "Rename servers").invoke_accessible_default_action();
    find(&ui, "New name for servers", AccessibleRole::TextInput).unwrap().mock_single_click(PointerEventButton::Left);
    type_text(&ui, "laptops");
    assert_eq!(g.get_rename_problem().as_str(), "laptops already exists: open it to add devices.");
    btn(&ui, "Cancel renaming servers").invoke_accessible_default_action();
    btn(&ui, "Rename servers").invoke_accessible_default_action();
    assert_eq!(find(&ui, "New name for servers", AccessibleRole::TextInput).unwrap().accessible_value().unwrap_or_default().as_str(), "");
    assert_eq!(g.get_rename_problem().as_str(), "", "the cancelled name's complaint is still shown");

    // A device's waiting group change stays on its page: another device's
    // page has no Save for it, and nothing is changed.
    let ui = page("R/device");
    let g = ui.global::<pop::Access>();
    assert_eq!(g.get_dev_name().as_str(), "studio");
    btn(&ui, "Add studio to a group").invoke_accessible_default_action();
    assert!(g.get_joining());
    g.invoke_join(0);
    until("the join's effect", || g.get_change_state() == 2);
    assert_eq!(g.get_change_at().as_str(), "device");
    let before = changes(&dir).len();
    ui.invoke_select("dvps".into());
    assert_eq!(g.get_dev_name().as_str(), "dvps");
    assert_eq!(g.get_change_at().as_str(), "", "studio's waiting change is on dvps's page");
    assert!(find(&ui, &format!("Save with {}", proof(&ui)), AccessibleRole::Button).is_none(), "a Save on dvps's page would add studio");
    btn(&ui, "Add dvps to a group").invoke_accessible_default_action();
    assert!(g.get_joining(), "the group list opens on dvps's page");
    ui.invoke_select("studio".into());
    assert!(!g.get_joining(), "dvps's open group list followed to studio's page");
    assert_eq!(changes(&dir).len(), before, "leaving a page changed something");
    let _ = std::fs::remove_dir_all(&dir);
}
