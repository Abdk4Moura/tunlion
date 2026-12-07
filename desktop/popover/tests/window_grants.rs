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

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::ComponentHandle;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1" in
  grants) cat "$d/grants.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  grant|revoke)
    case "$(cat "$d/mode")" in
      signed)
        echo "{\"ok\":true,\"action\":\"$1\",\"summary\":\"s\",\"hash\":\"h\",\"signed_by\":\"this device\"}"
        if [ "$1" = revoke ]; then echo '{"ok":true,"grants":[]}' > "$d/grants.json"; else cp "$d/after-grant.json" "$d/grants.json"; fi ;;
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
        let exe = dir.join("tunlion");
        std::fs::write(&exe, FAKE).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: set before any thread of this test reads the environment.
        unsafe {
            std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
            std::env::set_var("FAKE_DIR", &dir);
        }
        Fake { dir, grants }
    }

    /// Reset the fake: `mode` for grant and revoke, the grants it lists, and
    /// what a grant brings back.
    fn arm(&self, mode: &str, after_grant_counts: bool) {
        std::fs::write(self.dir.join("mode"), mode).unwrap();
        std::fs::write(self.dir.join("grants.json"), &self.grants).unwrap();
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

    // Without access grants in the CLI (main before #1002) the buttons wait.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/sam", false).unwrap();
    ui.show().unwrap();
    assert_eq!(btn(&ui, "End sam's access now").accessible_enabled(), Some(false));
    let _ = std::fs::remove_dir_all(&fake.dir);
}
