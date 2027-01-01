//! Forget on the desktop, and the sections as the CLI files them:
//!
//! - A person's device (`tier` EXTERNAL, `canForget`) is under People; its
//!   page offers Forget, which asks first in one line saying what it does.
//! - Forget runs the CLI's own `devices forget -y -- NAME`, once, and the row
//!   goes on the read after it, without a restart.
//! - A frozen device of yours stays under Your devices, its row saying
//!   frozen; there is no Removed section (a removed device is not listed).
//! - A device of yours is not offered Forget (the CLI says `canForget` false).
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

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1 $2" in
  "devices --json") cat "$d/devices.json" ;;
  "devices forget")
    echo "forgot jane-laptop"
    cp "$d/devices-after.json" "$d/devices.json" ;;
  "grants --json") echo '{"ok":true,"grants":[]}' ;;
  "requests --json") echo '{"api_version":1,"ok":true,"verb":"requests","asks":[],"ending_soon":[],"devices":{"online":1,"total":1}}' ;;
  "status --json") echo '{"ok":true,"verb":"status","running":true,"recent":[]}' ;;
  *) exit 2 ;;
esac
"#;

fn row(name: &str, tier: &str, online: bool, can_forget: bool, state: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name, "commandName": name, "tier": tier, "membership": {"by": if tier == "FLEET" { "owner" } else { "pair" }},
        "online": online, "lastSeen": null, "route": null, "routeShown": null, "caps": [], "capEnds": {},
        "accessUntil": null, "state": state, "address": "", "mesh": "", "lockdown": null,
        "status": if online { "online" } else { "offline" }, "canForget": can_forget,
    })
}

fn devices(with_person: bool) -> serde_json::Value {
    // pi: one of yours the owner froze; the CLI keeps it under FLEET.
    let mut list = vec![row("studio", "FLEET", true, false, "active"), row("pi", "FLEET", false, false, "frozen")];
    if with_person {
        list.push(row("jane-laptop", "EXTERNAL", false, true, "active"));
    }
    serde_json::json!({"ok": true, "verb": "devices", "schema": 2, "data": {"devices": list}})
}

fn fake() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-forget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("devices.json"), devices(true).to_string()).unwrap();
    std::fs::write(dir.join("devices-after.json"), devices(false).to_string()).unwrap();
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

fn forgets(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("devices forget")).map(str::to_string).collect()
}

thread_local! {
    static WORKERS: std::cell::RefCell<Option<std::sync::mpsc::Receiver<()>>> = const { std::cell::RefCell::new(None) };
}

/// Advance Slint's mock clock to the window's poll timer; between rounds,
/// wait for the next worker to report its result (`pop::watch_workers`).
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

/// The sidebar's section headings and device rows, in order.
fn side(ui: &pop::AppWindow) -> Vec<(i32, String)> {
    ui.get_side()
        .iter()
        .map(|i| if i.kind == 2 { (2, i.device.key.to_string()) } else { (i.kind, i.text.to_string()) })
        .collect()
}

#[test]
fn forget_drops_a_persons_device_and_a_frozen_one_of_yours_stays_yours() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();
    let ui = pop::AppWindow::new().unwrap();
    // "off": the offline ones of yours unfolded, so pi is a row.
    pop::window::live(&ui, "device=jane-laptop", "off").unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    until("the devices read", || ui.get_side().iter().any(|i| i.device.key.as_str() == "jane-laptop"));

    // The sidebar: People holds the person; no Removed section exists.
    let items = side(&ui);
    let heads: Vec<&str> = items.iter().filter(|(k, _)| *k == 0).map(|(_, t)| t.as_str()).collect();
    assert!(!heads.contains(&"Removed"), "{items:?}");
    let at = items.iter().position(|(k, t)| *k == 2 && t == "jane-laptop").unwrap();
    let head = items[..at].iter().rev().find(|(k, _)| *k == 0).map(|(_, t)| t.clone());
    assert_eq!(head.as_deref(), Some("People"), "{items:?}");
    // A frozen device of yours stays among yours, marked frozen.
    let pi = ui.get_side().iter().map(|i| i.device).find(|d| d.key.as_str() == "pi").expect("pi in the sidebar");
    assert!(!pi.person && pi.kind == 0, "a frozen device of yours left your devices");
    assert_eq!(pi.right.as_str(), "frozen");
    let at_pi = items.iter().position(|(k, t)| *k == 2 && t == "pi").unwrap();
    let head = items[..at_pi].iter().rev().find(|(k, _)| *k == 0).map(|(_, t)| t.clone());
    assert_eq!(head.as_deref(), Some("Your devices"), "{items:?}");

    // Its page offers Forget.
    assert_eq!(ui.get_device().name.as_str(), "jane-laptop");
    let ask = buttons(&ui, "Forget jane-laptop on this device: asks first");
    assert_eq!(ask.len(), 1);

    // Forget asks first, in one line; nothing runs before the answer.
    ask[0].invoke_accessible_default_action();
    assert!(ui.get_forget_confirm());
    let line = ui.get_forget_line().to_string();
    assert!(line.contains("drops its record") && line.contains("Nothing is revoked or removed anywhere else"), "{line}");
    assert!(forgets(&dir).is_empty(), "forget ran before the confirmation");

    // Forget: the CLI's own verb, once; the row goes on the next read.
    buttons(&ui, "Forget jane-laptop now")[0].invoke_accessible_default_action();
    until("the forget's answer", || ui.get_status_text().contains("forgotten"));
    assert_eq!(ui.get_status_text().as_str(), "jane-laptop is forgotten on this device.");
    assert_eq!(forgets(&dir), ["devices forget -y -- jane-laptop"]);
    until("the row to go", || !ui.get_side().iter().any(|i| i.device.key.as_str() == "jane-laptop"));
    assert!(!side(&ui).iter().any(|(k, t)| *k == 0 && t == "People"), "the People section outlived its last row");

    // A device of yours: the CLI does not offer Forget, so neither does the page.
    ui.invoke_select("studio".into());
    assert_eq!(ui.get_device().name.as_str(), "studio");
    assert!(!ui.get_device_can_forget());
    assert!(buttons(&ui, "Forget studio on this device: asks first").is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
