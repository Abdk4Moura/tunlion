//! Make a code with no name typed, driven as a person would: the name is
//! optional, as it is for `tunlion add`. Show pairing code is enabled on an
//! empty field and runs `add --for device --via code --json` with no
//! `--name`; Enter in the empty field does the same; and the result is said
//! under the name the CLI saved (the one the device or person gave itself).
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::{PointerEventButton, WindowEvent};
use slint::{ComponentHandle, SharedString};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tunlion_popover as pop;

// `add` prints the code, then the result line the real CLI prints: the name
// it saved the other side under is `label`.
const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1" in
  add) echo '{"event":"code","code":"brave-otter-1234"}'; echo '{"ok":true,"verb":"add","label":"pixel","outcome":"member"}'; exit 0 ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  *) exit 2 ;;
esac
"#;

/// Run the window's timers until `f` holds: the code's reader is a thread
/// of its own, so the mock clock moves while it reads, yielding to it, with
/// no sleep standing in for readiness.
fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if f() {
            return;
        }
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
        std::thread::yield_now();
    }
    panic!("timed out waiting for {what}");
}

fn fake() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-code-no-name-{}", std::process::id()));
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
        std::env::set_var("TUNLION_DESKTOP_STATE", dir.join("state"));
    }
    dir
}

fn adds(d: &std::path::Path) -> Vec<String> {
    let all = std::fs::read_to_string(d.join("argv.log")).unwrap_or_default();
    let _ = std::fs::remove_file(d.join("argv.log"));
    all.lines().filter(|l| l.starts_with("add ")).map(str::to_string).collect()
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

/// Let someone in > My own new device, its form open and its name field
/// empty.
fn make_form() -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/this", false).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    ui.invoke_connect_device();
    assert_eq!(ui.get_sheet().as_str(), "make");
    assert_eq!(ui.get_make_name().as_str(), "", "the form opens with an empty name");
    ui
}

#[test]
fn make_a_code_runs_with_no_name_typed() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = fake();

    // A device of mine, no name: Show code is enabled and a click runs `add`
    // with no --name.
    let ui = make_form();
    let show = find(&ui, "Show pairing code", AccessibleRole::Button).expect("the Show pairing code button");
    assert_eq!(show.accessible_enabled(), Some(true), "Show pairing code is disabled until a name is typed");
    show.mock_single_click(PointerEventButton::Left);
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(adds(&dir), ["add --for device --via code --json"]);
    assert_eq!(ui.get_make_tone(), 1);
    assert_eq!(ui.get_make_line().as_str(), "They used the code. pixel is one of your devices now.");

    // No name: Enter in the empty field makes the code.
    let ui = make_form();
    find(&ui, "What the device is called", AccessibleRole::TextInput).expect("the name field").mock_single_click(PointerEventButton::Left);
    let enter: SharedString = "\n".into();
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: enter.clone() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: enter });
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(adds(&dir), ["add --for device --via code --json"]);

    // A name typed still names it.
    let ui = make_form();
    ui.set_make_name("phone".into());
    find(&ui, "Show pairing code", AccessibleRole::Button).unwrap().mock_single_click(PointerEventButton::Left);
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(adds(&dir), ["add --for device --name phone --via code --json"]);
    let _ = std::fs::remove_dir_all(&dir);
}
