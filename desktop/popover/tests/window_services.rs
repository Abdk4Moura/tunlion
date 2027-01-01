//! Named services in the window: what the CLI lists, and the CLI's own verbs.
//!
//! - A device's page lists its services (`status --json` `services`), each
//!   in the CLI's words; one this device may use offers Open, one it may not
//!   does not.
//! - This device's page lists its own shares with Rename and Stop sharing,
//!   and what `expose --list --json` found listening here, each with Share
//!   under the suggested name: one click runs `expose PORT NAME --peer mine`.
//! - Rename runs `expose PORT NEWNAME`, Stop sharing `expose PORT --off
//!   --yes`; a refusal is the CLI's own sentence.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::{ComponentHandle, Model};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tunlion_popover as pop;

const NAS: &str = "4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e";
const ME: &str = "1111111111111111111111111111111111111111111111111111111111111111";

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1 $2" in
  "devices --json") cat "$d/devices.json" ;;
  "grants --json") echo '{"ok":true,"grants":[]}' ;;
  "requests --json") echo '{"api_version":1,"ok":true,"verb":"requests","asks":[],"ending_soon":[],"devices":{"online":1,"total":1}}' ;;
  "status --json") cat "$d/status.json" ;;
  "set --json") echo '[]' ;;
  "expose --list") echo '{"services":[],"found":[{"port":3000,"name":"grafana"}]}' ;;
  "expose 3000") echo "  open it by name: http://grafana" ;;
  "expose 8096")
    if [ "$3" = "--off" ]; then echo "stopped exposing :8096"; exit 0; fi
    if [ "$3" = "plex" ]; then echo "error: This device already shares port 9000 as plex. Pick another name, or rename that one first:  tunlion expose 9000 <name>" >&2; exit 2; fi
    echo "  open it by name: http://$3" ;;
  *) exit 2 ;;
esac
"#;

fn status() -> serde_json::Value {
    serde_json::json!({"ok": true, "verb": "status", "running": true, "recent": [], "services": [
        {"name": "jellyfin", "device": "here", "device_key": ME, "port": 8096, "mine": true, "usable": true, "said": "port 8096, for all your devices"},
        {"name": "photos", "device": "nas", "device_key": NAS, "port": 2283, "mine": false, "usable": true, "said": "on nas, port 2283"},
        {"name": "grafana.nas", "device": "nas", "device_key": NAS, "port": 3000, "mine": false, "usable": false, "said": "on nas, not shared with this device"}
    ]})
}

fn fake() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-services-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let nas = serde_json::json!({
        "name": "nas", "key": NAS, "commandName": "nas", "tier": "FLEET", "membership": {"by": "owner"},
        "online": true, "lastSeen": null, "route": "direct", "routeShown": "direct", "caps": [], "capEnds": {},
        "accessUntil": null, "state": "active", "address": "", "mesh": "", "lockdown": null, "status": "online", "canForget": false,
    });
    let devices = serde_json::json!({"ok": true, "verb": "devices", "schema": 2, "data": {"devices": [nas]}});
    std::fs::write(dir.join("devices.json"), devices.to_string()).unwrap();
    std::fs::write(dir.join("status.json"), status().to_string()).unwrap();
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

fn buttons(ui: &pop::AppWindow, label: &str) -> Vec<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).filter(|e| e.accessible_role() == Some(AccessibleRole::Button)).collect()
}

fn ran(d: &Path, prefix: &str) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with(prefix)).map(str::to_string).collect()
}

thread_local! {
    static WORKERS: std::cell::RefCell<Option<std::sync::mpsc::Receiver<()>>> = const { std::cell::RefCell::new(None) };
}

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

#[test]
fn services_are_listed_opened_shared_renamed_and_stopped_by_the_clis_verbs() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();
    let ui = pop::AppWindow::new().unwrap();
    pop::window::live(&ui, "device=nas", "").unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1600.0));
    ui.show().unwrap();
    until("nas's services", || ui.get_device_services().row_count() == 2);

    // A device's page: its services in the CLI's words.
    let rows: Vec<(String, String, bool)> =
        ui.get_device_services().iter().map(|s| (s.name.to_string(), s.said.to_string(), s.usable)).collect();
    assert_eq!(
        rows,
        [
            ("photos".to_string(), "on nas, port 2283".to_string(), true),
            ("grafana.nas".to_string(), "on nas, not shared with this device".to_string(), false)
        ]
    );
    assert_eq!(buttons(&ui, "Open photos in the browser").len(), 1);
    assert!(buttons(&ui, "Open grafana.nas in the browser").is_empty(), "Open offered for a service not shared with this device");
    assert!(buttons(&ui, "Rename photos").is_empty(), "another device's service renamed from here");

    // This device's page: its own share; what could be shared is looked for
    // only when asked.
    ui.invoke_select("this".into());
    until("this device's services", || ui.get_here_services().row_count() == 1);
    assert_eq!(ui.get_here_found().row_count(), 0, "no look before it is asked for");
    assert!(ran(&dir, "expose --list").is_empty(), "a read looked for listeners unasked");
    buttons(&ui, "Find services listening on this computer that you could share")[0].invoke_accessible_default_action();
    until("the found ports", || ui.get_here_found().row_count() == 1);
    assert_eq!(ui.get_here_services().iter().map(|s| s.name.to_string()).collect::<Vec<_>>(), ["jellyfin"]);
    assert_eq!(buttons(&ui, "Rename jellyfin").len(), 1);
    assert_eq!(buttons(&ui, "Stop sharing jellyfin").len(), 1);

    // One click shares a found port under the suggested name.
    buttons(&ui, "Share port 3000 as grafana with all your devices")[0].invoke_accessible_default_action();
    until("the share's answer", || ui.get_status_text().contains("grafana"));
    assert_eq!(ui.get_status_text().as_str(), "Shared as http://grafana with all your devices.");
    assert_eq!(ran(&dir, "expose 3000"), ["expose 3000 grafana --peer mine"]);

    // Rename in place: the CLI's refusal is its own sentence.
    buttons(&ui, "Rename jellyfin")[0].invoke_accessible_default_action();
    assert_eq!(ui.get_renaming_port(), 8096);
    assert!(buttons(&ui, "Stop sharing jellyfin").is_empty(), "the row is a name field while renaming");
    buttons(&ui, "Cancel")[0].invoke_accessible_default_action();
    assert_eq!(ui.get_renaming_port(), -1);
    ui.invoke_rename_service(8096, "plex".into());
    until("the rename's refusal", || ui.get_status_text().contains("Couldn't rename"));
    assert!(ui.get_status_text().contains("already shares port 9000 as plex"), "{}", ui.get_status_text());
    ui.invoke_rename_service(8096, "media".into());
    until("the rename's answer", || ui.get_status_text().contains("Renamed"));
    assert_eq!(ui.get_status_text().as_str(), "Renamed: open it as http://media");

    // Stop sharing.
    buttons(&ui, "Stop sharing jellyfin")[0].invoke_accessible_default_action();
    until("the stop's answer", || ui.get_status_text().contains("no longer shared"));
    assert_eq!(ran(&dir, "expose 8096"), ["expose 8096 plex", "expose 8096 media", "expose 8096 --off --yes"]);
    let _ = std::fs::remove_dir_all(&dir);
}
