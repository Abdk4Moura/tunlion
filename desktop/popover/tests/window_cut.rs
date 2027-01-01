//! A lost device's page runs the CLI's own `freeze <device> --json -- NAME`
//! and `remove <device> --json -- NAME` and nothing else. Without the owner
//! unlock the CLI refuses; the window says so and claims nothing changed.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::ComponentHandle;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use tunlion_popover as pop;

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1" in
  devices)
    if [ "$2" = "--json" ]; then cat "$d/devices.json"; else echo '{"lines":[]}'; fi ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  set) cat "$d/settings.json" ;;
  grants) cat "$d/grants.json" ;;
  owner|pending|join-keys) echo '{"ok":true}' ;;
  freeze|remove)
    case "$(cat "$d/mode")" in
      refused)
        echo '{"ok":false,"error":{"code":"denied","exit":4,"message":"refused: without a terminal, a lost device is cut only with Touch ID or your Mac password, through an owner key this device does not hold"}}'
        exit 4 ;;
      signed)
        if [ "$1" = freeze ]; then
          echo '{"ok":true,"action":"freeze","device":"aa","freeze":"f","revoked_keys":[]}'
        else
          echo '{"ok":true,"action":"remove","device":"aa","hash":"h","items":[]}'
        fi ;;
    esac ;;
  *) exit 2 ;;
esac
"#;

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, label)
        .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .unwrap_or_else(|| panic!("no button {label:?}"))
}

/// Wait for the CLI result, then advance Slint's mock clock to the window's
/// result timer.
fn wait_result(rx: &Receiver<()>) {
    rx.recv_timeout(std::time::Duration::from_secs(30)).expect("the CLI result");
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(1000));
}

fn argv(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("freeze ") || l.starts_with("remove "))
        .map(str::to_string)
        .collect()
}

struct Fake {
    dir: PathBuf,
}

impl Fake {
    fn new() -> Fake {
        let dir = std::env::temp_dir().join(format!("tl-window-cut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
        for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status"), ("settings.json", "settings")] {
            std::fs::write(dir.join(f), v[k].to_string()).unwrap();
        }
        std::fs::write(dir.join("grants.json"), r#"{"ok":true,"grants":[]}"#).unwrap();
        let exe = dir.join("tunlion");
        std::fs::write(&exe, FAKE).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: set before any thread of this test reads the environment.
        unsafe {
            std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
            std::env::set_var("FAKE_DIR", &dir);
            std::env::set_var("TUNLION_DESKTOP_STATE", dir.join("state"));
        }
        Fake { dir }
    }

    fn arm(&self, mode: &str) {
        std::fs::write(self.dir.join("mode"), mode).unwrap();
        let _ = std::fs::remove_file(self.dir.join("argv.log"));
    }
}

fn studio_page() -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/pop", false).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 2400.0));
    ui.show().unwrap();
    assert_eq!(ui.get_device().name.as_str(), "studio");
    ui
}

#[test]
fn freeze_and_remove_run_the_cli_and_refuse_without_the_owner_unlock() {
    i_slint_backend_testing::init_no_event_loop();
    let fake = Fake::new();
    let (tx, rx) = mpsc::channel();
    pop::bridge::owner_ask::watch_results(tx);

    // No owner unlock: the CLI refuses, and the window says what it said.
    fake.arm("refused");
    let ui = studio_page();
    btn(&ui, "Freeze studio because it is lost or stolen").invoke_accessible_default_action();
    wait_result(&rx);
    assert_eq!(ui.get_status(), 2);
    assert!(ui.get_status_text().contains("Touch ID"), "{}", ui.get_status_text());
    assert_eq!(argv(&fake.dir), ["freeze --json -- studio"]);
    assert!(ui.get_status_text().contains("through an owner key this device does not hold"), "{}", ui.get_status_text());

    fake.arm("refused");
    let ui = studio_page();
    btn(&ui, "Remove studio from your mesh for good").invoke_accessible_default_action();
    wait_result(&rx);
    assert_eq!(ui.get_status(), 2);
    assert!(ui.get_status_text().contains("Touch ID"), "{}", ui.get_status_text());
    assert_eq!(argv(&fake.dir), ["remove --json -- studio"]);

    // Approved by the CLI: the window claims only what the result line says.
    fake.arm("signed");
    let ui = studio_page();
    btn(&ui, "Freeze studio because it is lost or stolen").invoke_accessible_default_action();
    wait_result(&rx);
    assert_eq!(ui.get_status(), 1);
    assert_eq!(ui.get_status_text().as_str(), "studio is frozen.");
    assert_eq!(argv(&fake.dir), ["freeze --json -- studio"]);

    fake.arm("signed");
    let ui = studio_page();
    btn(&ui, "Remove studio from your mesh for good").invoke_accessible_default_action();
    wait_result(&rx);
    assert_eq!(ui.get_status(), 1);
    assert_eq!(ui.get_status_text().as_str(), "studio is removed.");
    assert_eq!(argv(&fake.dir), ["remove --json -- studio"]);

    // The device menu carries the same two actions.
    fake.arm("refused");
    let ui = studio_page();
    ui.invoke_menu_item("Lost or stolen…".into());
    wait_result(&rx);
    assert_eq!(ui.get_status(), 2);
    assert!(ui.get_status_text().contains("Touch ID"), "{}", ui.get_status_text());
    assert_eq!(argv(&fake.dir), ["freeze --json -- studio"]);

    // A device the CLI addresses by its key name (`keyName`) is still named
    // by its name: "key 9b25 0fdc is removed." named nothing.
    const KEY_NAME: &str = "9b250fdc2c970810309d";
    let mut v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    for d in v["devices"]["data"]["devices"].as_array_mut().unwrap() {
        if d["name"] == "studio" {
            d["keyName"] = serde_json::json!(KEY_NAME);
        }
    }
    std::fs::write(fake.dir.join("devices.json"), v["devices"].to_string()).unwrap();
    fake.arm("signed");
    let ui = pop::AppWindow::new().unwrap();
    pop::window::live(&ui, &format!("device={KEY_NAME}"), "").unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 2400.0));
    ui.show().unwrap();
    btn(&ui, "Remove studio from your mesh for good").invoke_accessible_default_action();
    wait_result(&rx);
    assert_eq!(ui.get_status_text().as_str(), "studio is removed.");
    assert_eq!(argv(&fake.dir), [format!("remove --json -- {KEY_NAME}")]);
}
