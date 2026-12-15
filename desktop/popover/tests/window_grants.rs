//! End now, Extend and Undo on a person's page run the engine's object
//! commands (`revoke NAME --json`, `grant FROM VERB --until WHEN --json`)
//! through a fake `tunlion` that answers each way the CLI can: signed,
//! queued for owner approval (exit 17), refused (exit 4). The window must
//! show what happened and nothing else: a queued change is not done, a
//! refusal is said in full, an Undo that did not bring the grant back says
//! so, and a second press while one runs starts nothing.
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
case "$1" in
  grants) [ -f "$d/no-grants" ] && exit 2; cat "$d/grants.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  grant|revoke)
    case "$(cat "$d/mode")" in
      signed)
        echo "{\"ok\":true,\"action\":\"$1\",\"summary\":\"s\",\"hash\":\"h\",\"signed_by\":\"this device\"}"
        if [ "$1" = revoke ]; then echo '{"ok":true,"grants":[]}' > "$d/grants.json"; cp "$d/devices-after-revoke.json" "$d/devices.json"; else cp "$d/after-grant.json" "$d/grants.json"; cp "$d/devices-before.json" "$d/devices.json"; fi ;;
      queued) echo '{"ok":true,"queued":true,"added":1,"pending":1,"needs_review":false}'; exit 17 ;;
      denied) echo 'warning: the store is behind'; echo '{"ok":false,"error":{"code":"denied","exit":4,"message":"refused: that grant was signed by another device and needs owner proof (tunlion pending confirm)"}}'; exit 4 ;;
    esac ;;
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

fn argv(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("grant ") || l.starts_with("revoke ")).map(str::to_string).collect()
}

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
                // The core's view of the same row after the revoke.
                d["view"]["capsLine"] = serde_json::json!("nothing here");
                d["view"]["endChip"] = serde_json::json!("");
                d["view"]["holds"] = serde_json::json!(false);
                d["view"]["plain"] = serde_json::json!({"caps": "nothing", "extra": "", "chip": ""});
                d["view"]["may"] = serde_json::json!({"transfer": false, "mount": false, "shell": false, "connect": false});
                d["view"]["ends"] = serde_json::json!({});
            }
        }
        std::fs::write(dir.join("devices-after-revoke.json"), after.to_string()).unwrap();
        std::fs::write(dir.join("devices-before.json"), v["devices"].to_string()).unwrap();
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

    /// Reset the fake: `mode` for grant and revoke, the grants it lists, and
    /// what a grant brings back.
    fn arm(&self, mode: &str, after_grant_counts: bool) {
        std::fs::write(self.dir.join("mode"), mode).unwrap();
        std::fs::write(self.dir.join("grants.json"), &self.grants).unwrap();
        std::fs::write(self.dir.join("devices.json"), &self.devices).unwrap();
        let _ = std::fs::remove_file(self.dir.join("no-grants"));
        let state = if after_grant_counts { ("counts", true) } else { ("revoked", false) };
        let after = self.grants.replace("\"state\":\"counts\"", &format!("\"state\":\"{}\"", state.0)).replace("\"counts\":true", &format!("\"counts\":{}", state.1));
        std::fs::write(self.dir.join("after-grant.json"), after).unwrap();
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

    // Signed: End now revokes exactly sam's grant here, once, even pressed
    // twice; the toast offers Undo; Undo re-grants with the end it had.
    fake.arm("signed", true);
    let ui = sam_page();
    let end = btn(&ui, "End sam's access now");
    assert_eq!(end.accessible_enabled(), Some(true));
    end.invoke_accessible_default_action();
    end.invoke_accessible_default_action();
    until("the toast", || ui.get_toast_action() == "Undo");
    assert_eq!(argv(&fake.dir), [format!("revoke {sam_grant} --json")], "one revoke, by name, for a double press");
    assert_eq!(ui.get_toast().as_str(), "Ended sam's access to this Mac.");
    // The read after the revoke shows it everywhere at once: the sidebar row
    // and the page's line, never the old grant beside the toast.
    let sam_row = ui.get_side().iter().map(|i| i.device).find(|d| d.name == "sam").expect("sam in the sidebar");
    assert_eq!((sam_row.line.as_str(), sam_row.chip.as_str()), ("nothing here", ""), "the sidebar still shows the grant");
    let line = ui.get_device_lines().row_data(0).unwrap();
    assert_eq!(line.caps.as_str(), "nothing", "the page still shows the grant");
    assert!(line.extra.starts_with("ended "), "{:?}", line.extra);
    assert_eq!(ui.get_grant_line(), -1, "End now and Extend stayed for an ended grant");
    ui.invoke_toast_press();
    ui.invoke_toast_press();
    until("Undo's answer", || ui.get_status_text().starts_with("Undone"));
    assert_eq!(argv(&fake.dir)[1..], ["grant sam files --until 1796398200 --json".to_string()], "the same end, once");

    // Undo that the CLI kept revoked (a re-grant with identical terms):
    // said plainly, never a silent success.
    fake.arm("signed", false);
    let ui = sam_page();
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the toast", || ui.get_toast_action() == "Undo");
    ui.invoke_toast_press();
    until("Undo's answer", || ui.get_status_text().starts_with("Undo didn't bring back"));

    // A grant whose end the CLI does not say (no `until` in `grants
    // --json`): End now still ends it, but no Undo is offered, so nothing
    // can come back with no end. A refused Extend first brings that read in.
    fake.arm("denied", true);
    let mut g: serde_json::Value = serde_json::from_str(&fake.grants).unwrap();
    for x in g["grants"].as_array_mut().unwrap() {
        x.as_object_mut().unwrap().remove("until");
    }
    std::fs::write(fake.dir.join("grants.json"), g.to_string()).unwrap();
    let ui = sam_page();
    btn(&ui, "Extend 1 hour").invoke_accessible_default_action();
    until("the read after the refusal", || ui.get_status().eq(&2));
    std::fs::write(fake.dir.join("mode"), "signed").unwrap();
    let _ = std::fs::remove_file(fake.dir.join("argv.log"));
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the toast", || ui.get_toast().starts_with("Ended sam's access"));
    assert_eq!(ui.get_toast_action().as_str(), "", "Undo offered for an end tunlion did not say");
    ui.invoke_toast_press();
    for _ in 0..50 {
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(argv(&fake.dir), [format!("revoke {sam_grant} --json")], "nothing re-granted");

    // A grant whose verb Undo cannot name (here a route): End now ends it
    // with the rest, but no Undo is offered, as it would not come back.
    fake.arm("denied", true);
    let mut g: serde_json::Value = serde_json::from_str(&fake.grants).unwrap();
    g["grants"].as_array_mut().unwrap().push(serde_json::json!({
        "name": "6b2f000000000000000000000000000000000000000000000000000000000000",
        "sentence": "from sam may use the route lab-net on work-macbook-pro until revoked",
        "until": null, "state": "counts", "counts": true, "signed_by_this_device": true, "signer": "device"
    }));
    std::fs::write(fake.dir.join("grants.json"), g.to_string()).unwrap();
    let ui = sam_page();
    btn(&ui, "Extend 1 hour").invoke_accessible_default_action();
    until("the read after the refusal", || ui.get_status().eq(&2));
    std::fs::write(fake.dir.join("mode"), "signed").unwrap();
    let _ = std::fs::remove_file(fake.dir.join("argv.log"));
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the toast", || ui.get_toast().starts_with("Ended sam's access"));
    assert_eq!(ui.get_toast_action().as_str(), "", "Undo offered though the route grant would not come back");
    assert_eq!(argv(&fake.dir).len(), 2, "both of sam's grants here ended: {:?}", argv(&fake.dir));

    // Queued: owner approval is needed; nothing happened, no Undo.
    fake.arm("queued", true);
    let ui = sam_page();
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the queued line", || ui.get_status_text().starts_with("Waiting for your primary device to confirm"));
    assert_eq!(ui.get_toast().as_str(), "", "a queued revoke offered Undo");

    // Refused: the CLI's whole message, no toast.
    fake.arm("denied", true);
    let ui = sam_page();
    btn(&ui, "End sam's access now").invoke_accessible_default_action();
    until("the refusal", || ui.get_status().eq(&2));
    let said = ui.get_status_text();
    assert!(said.contains("needs owner proof (tunlion pending confirm)"), "cut off: {said}");
    assert_eq!(ui.get_toast().as_str(), "");

    // Extend: a new grant an hour past the old end, then the old one
    // revoked by name; queued stops before the revoke.
    fake.arm("signed", true);
    let ui = sam_page();
    btn(&ui, "Extend 1 hour").invoke_accessible_default_action();
    until("the extension", || ui.get_status_text().starts_with("Extended sam's access"));
    assert_eq!(argv(&fake.dir), [format!("grant sam files --until {} --json", 1796398200 + 3600), format!("revoke {sam_grant} --json")]);
    fake.arm("queued", true);
    let ui = sam_page();
    btn(&ui, "Extend 1 hour").invoke_accessible_default_action();
    until("the queued line", || ui.get_status_text().starts_with("Waiting for your primary device to confirm"));
    assert_eq!(argv(&fake.dir).len(), 1, "the old grant is kept while the new one waits");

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
