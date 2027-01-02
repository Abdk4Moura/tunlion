//! End now, Extend and Undo on a person's page are the CLI's actions, by the
//! device's key (`grants end|extend|restore KEY --json`), run through a fake
//! `tunlion` that answers each way the CLI can: done, queued for owner
//! approval (exit 17), refused (exit 4). The window runs exactly that one
//! command, shows the CLI's own words and nothing else: a queued change is
//! not done, a refusal is said in full, Undo is offered only when the CLI
//! said it can bring the grants back, and a second press while one runs
//! starts nothing.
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

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1 $2" in
  "grants --json") [ -f "$d/no-grants" ] && exit 2; cat "$d/grants.json" ;;
  "grants end"|"grants extend"|"grants restore")
    case "$(cat "$d/mode")" in
      done)
        case "$2" in
          end) cat "$d/end.json"; cp "$d/grants-after-end.json" "$d/grants.json"; cp "$d/devices-after-revoke.json" "$d/devices.json" ;;
          extend) echo '{"ok":true,"action":"extend","device":"sam","until":1796401800,"message":"Extended sam\u0027s access to Fri 4 Dec 16:30 UTC."}' ;;
          restore) echo '{"ok":true,"action":"restore","device":"sam","message":"sam\u0027s access here is back as it was (files)."}'; cp "$d/grants-before.json" "$d/grants.json"; cp "$d/devices-before.json" "$d/devices.json" ;;
        esac ;;
      queued) echo '{"ok":false,"queued":true,"error":{"code":"queued","exit":17,"message":"queued"}}'; exit 17 ;;
      denied) echo 'warning: the store is behind'; echo '{"ok":false,"error":{"code":"denied","exit":4,"message":"refused: that grant was signed by another device and needs owner proof (tunlion pending confirm)"}}'; exit 4 ;;
    esac ;;
  devices*) cat "$d/devices.json" ;;
  requests*) cat "$d/requests.json" ;;
  status*) cat "$d/status.json" ;;
  *) exit 2 ;;
esac
"#;

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(AccessibleRole::Button)).unwrap_or_else(|| panic!("no button {label:?}"))
}

/// Let timers and the worker threads run until `f` holds.
fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..600 {
        if f() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
    }
    panic!("timed out waiting for {what}");
}

/// The changes the window asked the CLI for (every line but the reads).
fn argv(d: &Path) -> Vec<String> {
    let change = |l: &&str| ["grants end ", "grants extend ", "grants restore ", "grant ", "revoke "].iter().any(|p| l.starts_with(p));
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(change).map(str::to_string).collect()
}

const SAM: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

struct Fake {
    dir: PathBuf,
    grants: String,
    devices: String,
}

impl Fake {
    fn new() -> Fake {
        let dir = std::env::temp_dir().join(format!("tl-window-grants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
        for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
            std::fs::write(dir.join(f), v[k].to_string()).unwrap();
        }
        let grants = v["preview"]["grants"].to_string();
        // The engine's effective caps after a revoke: sam holds nothing here.
        let mut after = v["devices"].clone();
        for d in after.pointer_mut("/data/devices").and_then(serde_json::Value::as_array_mut).unwrap() {
            if d["name"] == "sam" {
                d["caps"] = serde_json::json!([]);
                d["capEnds"] = serde_json::json!({});
            }
        }
        std::fs::write(dir.join("devices-after-revoke.json"), after.to_string()).unwrap();
        std::fs::write(dir.join("devices-before.json"), v["devices"].to_string()).unwrap();
        std::fs::write(dir.join("grants-before.json"), &grants).unwrap();
        // The CLI's rows after End: sam's own grant here, revoked.
        let mut after_end: serde_json::Value = serde_json::from_str(&grants).unwrap();
        for g in after_end["grants"].as_array_mut().unwrap() {
            if g["access"]["device"] == SAM {
                g["state"] = "revoked".into();
                g["counts"] = false.into();
                g["of_device"] = SAM.into();
                g["access"] = serde_json::Value::Null;
            }
        }
        std::fs::write(dir.join("grants-after-end.json"), after_end.to_string()).unwrap();
        let exe = dir.join("tunlion");
        std::fs::write(&exe, FAKE).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: set before any thread of this test reads the environment.
        unsafe {
            std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
            std::env::set_var("FAKE_DIR", &dir);
        }
        Fake { dir, grants, devices: v["devices"].to_string() }
    }

    /// Reset the fake: `mode` for its answers, the grants it lists, and
    /// whether its End says Undo can bring them back.
    fn arm(&self, mode: &str, undo: bool) {
        std::fs::write(self.dir.join("mode"), mode).unwrap();
        std::fs::write(self.dir.join("grants.json"), &self.grants).unwrap();
        // The fake CLI's `devices --json` answer, not a device store: plain JSON.
        std::fs::write(self.dir.join("devices.json"), &self.devices).unwrap();
        let _ = std::fs::remove_file(self.dir.join("no-grants"));
        let end = serde_json::json!({"ok": true, "action": "end", "device": "sam", "key": SAM,
            "ended": [{"grant": "5a1c000000000000000000000000000000000000000000000000000000000000", "verb": "files"}],
            "undo": undo, "message": "Ended sam's access here (files)."});
        std::fs::write(self.dir.join("end.json"), end.to_string()).unwrap();
        let _ = std::fs::remove_file(self.dir.join("argv.log"));
    }
}

fn sam_page() -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    // sam: files on this Mac until 15:30, and #1002's grants (preview data).
    pop::window::fixture(&ui, "A/sam", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    ui
}

#[test]
fn end_now_extend_and_undo_show_what_the_cli_did() {
    i_slint_backend_testing::init_no_event_loop();
    let fake = Fake::new();
    let sam_grant = "5a1c000000000000000000000000000000000000000000000000000000000000";

    // Done: End now runs the CLI's End for sam, by key, once for a double
    // press; the toast is the CLI's sentence and offers Undo, which it said
    // it can do; Undo runs the CLI's restore with the grants it named.
    fake.arm("done", true);
    let ui = sam_page();
    let end = btn(&ui, "End sam's access now");
    assert_eq!(end.accessible_enabled(), Some(true));
    end.invoke_accessible_default_action();
    end.invoke_accessible_default_action();
    until("the toast", || ui.get_toast_action() == "Undo");
    assert_eq!(argv(&fake.dir), [format!("grants end {SAM} --json")], "one End, by key, for a double press");
    assert_eq!(ui.get_toast().as_str(), "Ended sam's access here (files).", "the CLI's words");
    // The read after it shows it everywhere at once: the sidebar row and the
    // page's line, never the old grant beside the toast.
    let sam_row = ui.get_side().iter().map(|i| i.device).find(|d| d.name == "sam").expect("sam in the sidebar");
    assert_eq!((sam_row.line.as_str(), sam_row.chip.as_str()), ("nothing here", ""), "the sidebar still shows the grant");
    let line = ui.get_device_lines().row_data(0).unwrap();
    assert_eq!(line.caps.as_str(), "nothing", "the page still shows the grant");
    assert_eq!(line.extra.as_str(), "ended", "the line says ended from the CLI's rows (a revoke names no time)");
    assert_eq!(ui.get_grant_line(), -1, "End now and Extend stayed for an ended grant");
    ui.invoke_toast_press();
    ui.invoke_toast_press();
    until("Undo's answer", || ui.get_status_text().starts_with("sam's access here is back"));
    assert_eq!(argv(&fake.dir)[1..], [format!("grants restore {SAM} {sam_grant} --json")], "the CLI's Undo, once");

    // The CLI says Undo cannot bring them back: no Undo is offered.
    fake.arm("done", false);
    let ui = sam_page();
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the toast", || ui.get_toast().starts_with("Ended sam's access"));
    assert_eq!(ui.get_toast_action().as_str(), "", "Undo offered where the CLI said it cannot");

    // Queued: owner approval is needed; nothing happened, no Undo.
    fake.arm("queued", true);
    let ui = sam_page();
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the queued line", || ui.get_status_text().starts_with("Waiting for your primary device to confirm"));
    assert_eq!(ui.get_toast().as_str(), "", "a queued End offered Undo");

    // Refused: the CLI's whole message, no toast, nothing made up here.
    fake.arm("denied", true);
    let ui = sam_page();
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the refusal", || ui.get_status().eq(&2));
    let said = ui.get_status_text();
    assert!(said.contains("needs owner proof (tunlion pending confirm)"), "cut off: {said}");
    assert_eq!(ui.get_toast().as_str(), "");

    // Extend: the CLI's Extend, by key; the line is its sentence.
    fake.arm("done", true);
    let ui = sam_page();
    btn(&ui, "Extend 1 hour").invoke_accessible_default_action();
    until("the extension", || ui.get_status_text().starts_with("Extended sam's access"));
    assert_eq!(argv(&fake.dir), [format!("grants extend {SAM} --json")]);

    // A live render has the grants (#1002 is on main): End now and Extend
    // are ready there too, as the mockup draws them.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/sam", false).unwrap();
    ui.show().unwrap();
    assert_eq!(btn(&ui, "End sam's access now").accessible_enabled(), Some(true));
    assert_eq!(btn(&ui, "Extend 1 hour").accessible_enabled(), Some(true));

    // When `grants --json` stops answering, the buttons wait: nothing is
    // offered that the window cannot do.
    fake.arm("denied", true);
    let ui = sam_page();
    std::fs::write(fake.dir.join("no-grants"), "").unwrap();
    btn(&ui, "Extend 1 hour").invoke_accessible_default_action();
    until("the read after the refusal", || !ui.get_grants_live());
    assert_eq!(btn(&ui, "End sam's access now").accessible_enabled(), Some(false));
    let _ = std::fs::remove_dir_all(&fake.dir);
}
