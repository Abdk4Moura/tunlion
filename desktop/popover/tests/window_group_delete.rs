//! Delete group (the access brief, 7.4), driven as a person would: "Delete
//! group" on a group's page asks the CLI what the delete removes (its
//! members, and each rule that names the group, revoked) and shows that and
//! who loses what before anything is signed; "Delete with" the owner proof
//! runs exactly that delete, by the group's id; once signed, the group is
//! gone from the Groups list and the sidebar's count, with no restart. A
//! queued delete is not said done; @default and @all offer no delete.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::PointerEventButton;
use slint::{ComponentHandle, Model};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../common/access-contract");

// Reads from the contract; `groups` from $d/groups.json once a delete is
// signed (the groups as the CLI lists them after it); a delete's preview
// from its contract example; a change signed or queued, as armed.
const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
c="$CONTRACT_DIR"
echo "$*" >> "$d/argv.log"
case " $* " in *" --preview "*)
  case " $* " in *" delete "*) cat "$c/preview-group-delete.json" ;; *) cat "$c/preview-group-add.json" ;; esac; exit 0 ;;
esac
case "$1" in
  rules) cat "$c/rules.json" ;;
  groups) if [ -f "$d/groups.json" ]; then cat "$d/groups.json"; else cat "$c/groups.json"; fi ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  pending) echo '{"ok":true,"needs_review":false,"items":[]}' ;;
  group)
    case "$(cat "$d/mode")" in
      queued) cat "$c/queued.json"; exit 17 ;;
      *) cp "$d/after.json" "$d/groups.json"; echo '{"ok":true,"action":"group delete","summary":"s","hash":"h","signed_by":"owner proof"}' ;;
    esac ;;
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

fn contract(f: &str) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{CONTRACT}/{f}")).unwrap()).unwrap()
}

fn fake() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-group-delete-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
        std::fs::write(dir.join(f), v[k].to_string()).unwrap();
    }
    // The groups after servers is deleted: it is not listed, and its
    // members are in @default.
    let mut after = contract("groups.json");
    let groups = after["groups"].as_array_mut().unwrap();
    groups.retain(|g| g["name"] != "servers");
    for g in groups.iter_mut().filter(|g| g["name"] == "@default") {
        g["members"] = serde_json::json!(["build-1", "dovm", "pixel", "pop-os"]);
    }
    std::fs::write(dir.join("after.json"), after.to_string()).unwrap();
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

fn arm(d: &Path, mode: &str) {
    std::fs::write(d.join("mode"), mode).unwrap();
    let _ = std::fs::remove_file(d.join("argv.log"));
    let _ = std::fs::remove_file(d.join("groups.json"));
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

fn page() -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/groups", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    ui
}

fn tabs(g: &pop::Access) -> Vec<String> {
    g.get_group_tabs().iter().map(|c| c.label.to_string()).collect()
}

#[test]
fn delete_group_shows_what_it_removes_then_the_group_is_gone() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();
    let servers = contract("groups.json")["groups"].as_array().unwrap().iter().find(|g| g["name"] == "servers").unwrap()["id"].as_str().unwrap().to_string();
    let effect = "Delete servers: build-1, dovm leave it; the 2 rules that name it are revoked: \"everyone may open a shell on servers\", \"guests never open a shell on servers\". mac loses open a shell on build-1, dovm.";

    // Asked first: the confirmation lists the members and the rules it
    // removes, and who loses what; Cancel runs nothing.
    arm(&dir, "signed");
    let ui = page();
    let g = ui.global::<pop::Access>();
    let proof = ui.global::<pop::Words>().get_proof().to_string();
    assert_eq!(tabs(&g), ["guests", "laptops", "servers", "web", "web-services", "@default", "@all"]);
    assert_eq!(g.get_group_count(), 5);
    g.invoke_pick_group(2);
    assert_eq!(g.get_group_name().as_str(), "servers");
    btn(&ui, "Delete servers").mock_single_click(PointerEventButton::Left);
    until("the delete's effect", || g.get_change_state() == 2);
    assert_eq!(g.get_change_at().as_str(), "delete");
    assert_eq!(g.get_change_effect().as_str(), effect);
    assert!(find(&ui, "Delete servers?", AccessibleRole::Groupbox).is_some(), "the confirmation names the group");
    assert_eq!(changes(&dir), [format!("group {servers} delete --preview --json")], "asked by the group's id, nothing signed");
    btn(&ui, "Cancel").invoke_accessible_default_action();
    assert_eq!(g.get_change_at().as_str(), "");
    assert_eq!(changes(&dir).len(), 1, "Cancel runs nothing");

    // Queued for owner proof: not said done, and the group stays.
    arm(&dir, "queued");
    btn(&ui, "Delete servers").invoke_accessible_default_action();
    until("the delete's effect", || g.get_change_state() == 2);
    btn(&ui, &format!("Delete with {proof}")).invoke_accessible_default_action();
    until("the queued line", || g.get_said().starts_with("Waiting for your primary device to confirm"));
    assert!(tabs(&g).contains(&"servers".to_string()));
    assert!(!g.get_said().starts_with("Deleted"));

    // Signed: exactly that delete, once; then the group is gone from the
    // list and the sidebar's count, without a restart.
    arm(&dir, "signed");
    let ui = page();
    let g = ui.global::<pop::Access>();
    g.invoke_pick_group(2);
    btn(&ui, "Delete servers").invoke_accessible_default_action();
    until("the delete's effect", || g.get_change_state() == 2);
    let save = btn(&ui, &format!("Delete with {proof}"));
    save.invoke_accessible_default_action();
    save.invoke_accessible_default_action();
    until("the delete", || g.get_said_kind() == 1);
    assert_eq!(changes(&dir)[1..], [format!("group {servers} delete --json")], "one delete for a double press, by the group's id");
    assert_eq!(g.get_said().as_str(), "Deleted servers.");
    assert_eq!(tabs(&g), ["guests", "laptops", "web", "web-services", "@default", "@all"]);
    assert_eq!(g.get_group_count(), 4, "the sidebar's count");
    assert_eq!(g.get_group_name().as_str(), "guests", "the page shows the first group");
    assert_eq!(g.get_change_at().as_str(), "");

    // @default and @all: read-only, no delete offered.
    let ui = page();
    let g = ui.global::<pop::Access>();
    for i in [5, 6] {
        g.invoke_pick_group(i);
        assert!(g.get_group_fixed());
        assert!(find(&ui, &format!("Delete {}", g.get_group_name()), AccessibleRole::Button).is_none(), "{}", g.get_group_name());
    }
    let _ = std::fs::remove_dir_all(&dir);
}
