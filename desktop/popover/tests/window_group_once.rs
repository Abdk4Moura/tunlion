//! Create a group twice with one name, on a device without primary-device
//! proof: the first create is queued, and the second must not queue another
//! (two groups named lab, each waiting). A person presses Save whenever the
//! form offers it.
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
    let dir = std::env::temp_dir().join(format!("tl-window-group-once-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
        std::fs::write(dir.join(f), v[k].to_string()).unwrap();
    }
    // The device keys the CLI names a queued tag by (its first 8 digits).
    let keys: Vec<String> = contract("groups.json")["devices"].as_array().unwrap().iter().map(|d| format!("{} {}", d["name"].as_str().unwrap(), d["key"].as_str().unwrap())).collect();
    std::fs::write(dir.join("keys"), keys.join("\n") + "\n").unwrap();
    std::fs::write(dir.join("queue"), "").unwrap();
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

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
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
fn create_lab_twice_queues_one_create() {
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
    for _ in 0..2 {
        btn(&ui, "Create a group").mock_single_click(PointerEventButton::Left);
        assert!(form_shown(&ui));
        find(&ui, "Group name", AccessibleRole::TextInput).expect("the name field").mock_single_click(PointerEventButton::Left);
        type_text(&ui, "lab");
        let devices: Vec<_> = g.get_new_choices().iter().map(|c| c.label.to_string()).collect();
        g.invoke_new_device(devices.iter().position(|d| d == "build-1").unwrap() as i32);
        if g.get_change_at() == "create" {
            until("the create's effect", || g.get_change_state() == 2);
            btn(&ui, &format!("Save with {proof}")).invoke_accessible_default_action();
            until("the queued line", || g.get_said().starts_with("Waiting for your primary device to confirm"));
        }
    }
    let creates = changes(&dir).into_iter().filter(|c| c == "group lab add build-1 --json").count();
    let queued = std::fs::read_to_string(dir.join("queue")).unwrap().lines().filter(|l| l.contains("\"groupmake\"")).count();
    assert_eq!((creates, queued), (1, 1), "Create lab twice: {creates} creates run, {queued} groups named lab waiting");
    let _ = std::fs::remove_dir_all(&dir);
}
