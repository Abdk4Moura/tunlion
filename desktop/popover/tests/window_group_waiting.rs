//! Group changes waiting for owner proof. On a device without primary-device
//! proof a group create, add, remove or rename is queued (`tunlion pending
//! list --json` shows it). The Groups page shows each one where it applies,
//! with the Rules page's Confirm and Discard, which run `pending confirm` and
//! `pending discard` by name. A create waits as one change (its group and its
//! first device), and Create again with its name queues no second one: the
//! form shows the waiting one instead.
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

// Reads from the contract; `pending` from the queue file, as the CLI keeps
// it; a group change queued (exit 17) the way the CLI queues it, a create as
// its group and its first device's tag; `pending confirm|discard NAME` takes
// that one item out of the queue.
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
  pending)
    case "$2" in
      list) printf '{"ok":true,"needs_review":false,"items":[%s]}\n' "$(paste -sd, "$d/queue")" ;;
      confirm|discard)
        [ "$(cat "$d/mode")" = denied ] && { cat "$c/error.json"; exit 4; }
        grep -v "\"name\":\"$3\"" "$d/queue" > "$d/queue.new"; mv "$d/queue.new" "$d/queue"
        echo '{"ok":true}' ;;
    esac ;;
  group)
    n=$(($(cat "$d/count" 2>/dev/null || echo 0) + 1)); echo "$n" > "$d/count"
    case "$2" in
      ????????????????????????????????) gid=$2 ;;
      *) gid=$(printf 'feed%028x' "$n")
         printf '{"kind":"groupmake","name":"%064x","summary":"make group %s named %s","sentence":"Make the group %s"}\n' $((n * 2)) "$gid" "$2" "$2" >> "$d/queue" ;;
    esac
    key=$(grep "^$4 " "$d/keys" | cut -d' ' -f2)
    printf '{"kind":"tag","name":"%064x","summary":"tag %.8s in group %s","sentence":"Put %s in group %.8s"}\n' $((n * 2 + 1)) "$key" "$gid" "$4" "$gid" >> "$d/queue"
    cat "$c/queued.json"; exit 17 ;;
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
    let dir = std::env::temp_dir().join(format!("tl-window-group-waiting-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
        std::fs::write(dir.join(f), v[k].to_string()).unwrap();
    }
    // The device keys the CLI names a queued tag by (its first 8 digits).
    let keys: Vec<String> = contract("groups.json")["devices"].as_array().unwrap().iter().map(|d| format!("{} {}", d["name"].as_str().unwrap(), d["key"].as_str().unwrap())).collect();
    std::fs::write(dir.join("keys"), keys.join("\n") + "\n").unwrap();
    // Waiting from before: the contract's queue (a create of media with
    // pixel, pixel into laptops, build-1 out of servers, servers renamed
    // hosts, and a grant, which is not a group change).
    let items: Vec<String> = contract("pending-groups.json")["items"].as_array().unwrap().iter().map(|i| i.to_string()).collect();
    std::fs::write(dir.join("queue"), items.join("\n") + "\n").unwrap();
    std::fs::write(dir.join("mode"), "signed").unwrap();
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
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("group ") || l.starts_with("pending confirm") || l.starts_with("pending discard")).map(str::to_string).collect()
}

fn clear(d: &Path) {
    let _ = std::fs::remove_file(d.join("argv.log"));
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn shown(ui: &pop::AppWindow, label: &str) -> bool {
    find(ui, label, AccessibleRole::Button).is_some()
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    find(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}

fn form_shown(ui: &pop::AppWindow) -> bool {
    find(ui, "Create a group", AccessibleRole::Groupbox).is_some()
}

fn type_text(ui: &pop::AppWindow, s: &str) {
    for ch in s.chars() {
        let text: SharedString = ch.to_string().into();
        ui.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        ui.window().dispatch_event(WindowEvent::KeyReleased { text });
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
    }
}

#[test]
fn waiting_group_changes_show_where_they_apply_and_a_create_waits_once() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();

    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/groups", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    let g = ui.global::<pop::Access>();
    let proof = ui.global::<pop::Words>().get_proof().to_string();
    let confirm = |w: &str| format!("Confirm with {proof}: {w}");
    let discard = |w: &str| format!("Discard queued change: {w}");

    // A read of the page: every waiting group change is on it.
    g.invoke_reload();
    until("the read", || g.get_said().is_empty());
    assert!(shown(&ui, &confirm("Create media with pixel")), "a waiting create is not on the Groups page");
    assert!(shown(&ui, &discard("Create media with pixel")));
    let tab = |name: &str| g.get_group_tabs().iter().position(|t| t.label == name).unwrap() as i32;
    g.invoke_pick_group(tab("laptops"));
    assert!(shown(&ui, &confirm("pixel joins laptops")), "a waiting add is not in its group's view");
    assert!(!shown(&ui, &confirm("build-1 leaves servers")), "another group's change shows in laptops");
    g.invoke_pick_group(tab("servers"));
    assert!(shown(&ui, &confirm("build-1 leaves servers")), "a waiting remove is not in its group's view");
    assert!(shown(&ui, &confirm("servers becomes hosts")), "a waiting rename is not in its group's view");
    assert!(!shown(&ui, &confirm("pixel joins laptops")));

    // Discard: that one item, by its name; then it is gone from the page.
    clear(&dir);
    g.invoke_pick_group(tab("laptops"));
    btn(&ui, &discard("pixel joins laptops")).invoke_accessible_default_action();
    until("the discard", || g.get_said_kind() == 1);
    assert_eq!(changes(&dir), [format!("pending discard {} --json", "3c".repeat(32))]);
    assert_eq!(g.get_said().as_str(), "Discarded: pixel joins laptops.");
    assert!(!shown(&ui, &confirm("pixel joins laptops")), "a discarded change still shows");

    // Confirm a create: its group first, then its first device, each by
    // its name, with the owner proof.
    clear(&dir);
    btn(&ui, &confirm("Create media with pixel")).invoke_accessible_default_action();
    until("the confirm", || g.get_said_kind() == 1);
    assert_eq!(changes(&dir), [format!("pending confirm {} --json", "1a".repeat(32)), format!("pending confirm {} --json", "2b".repeat(32))]);
    assert_eq!(g.get_said().as_str(), "Confirmed: Create media with pixel.");
    assert!(!shown(&ui, &confirm("Create media with pixel")));

    // Create lab with build-1, queued: it shows as waiting at once.
    clear(&dir);
    btn(&ui, "Create a group").mock_single_click(PointerEventButton::Left);
    find(&ui, "Group name", AccessibleRole::TextInput).expect("the name field").mock_single_click(PointerEventButton::Left);
    type_text(&ui, "lab");
    let devices: Vec<_> = g.get_new_choices().iter().map(|c| c.label.to_string()).collect();
    let build1 = devices.iter().position(|d| d == "build-1").unwrap() as i32;
    g.invoke_new_device(build1);
    until("the create's effect", || g.get_change_state() == 2);
    btn(&ui, &format!("Save with {proof}")).invoke_accessible_default_action();
    until("the queued line", || g.get_said().starts_with("Waiting for your primary device to confirm"));
    assert_eq!(changes(&dir), ["group lab add build-1 --preview --json", "group lab add build-1 --json"]);
    assert!(shown(&ui, &confirm("Create lab with build-1")), "the create just queued is not on the page");

    // Create again with that name: the form shows the waiting one and
    // offers no Save, so no second create is queued.
    btn(&ui, "Create a group").mock_single_click(PointerEventButton::Left);
    assert!(form_shown(&ui));
    find(&ui, "Group name", AccessibleRole::TextInput).unwrap().mock_single_click(PointerEventButton::Left);
    type_text(&ui, "lab");
    assert!(find(&ui, "lab is waiting for owner proof", AccessibleRole::Groupbox).is_some(), "the form does not show the waiting create");
    assert!(shown(&ui, &confirm("Create lab with build-1")));
    g.invoke_new_device(build1);
    assert_eq!(g.get_change_at().as_str(), "", "a second create of lab is offered for Save");
    assert!(!shown(&ui, &format!("Save with {proof}")));
    assert_eq!(changes(&dir).iter().filter(|c| c.starts_with("group lab add")).count(), 2, "{:?}", changes(&dir));

    // Its Discard, from the form: both of its items, and the name is free.
    clear(&dir);
    btn(&ui, &discard("Create lab with build-1")).invoke_accessible_default_action();
    until("the discard", || g.get_said_kind() == 1);
    let c = changes(&dir);
    assert_eq!(c.len(), 2, "{c:?}");
    assert!(c.iter().all(|x| x.starts_with("pending discard ") && x.ends_with(" --json")), "{c:?}");
    assert!(find(&ui, "lab is waiting for owner proof", AccessibleRole::Groupbox).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
