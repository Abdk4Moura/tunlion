//! A person connected with a code, as `tunlion` 0.9.10 lists them: their
//! `devices --json` row is addressed by its key name (`keyName`), and their
//! access here is the grant their code pairing made (`grants --json` says so
//! in `access`: whose it is, made by a pairing, and that Extend cannot move
//! it past the pairing).
//!
//! - The page offers End now and no Extend; End now runs the CLI's End for
//!   that device, by its key (`grants end KEY`), and the line with its
//!   buttons goes away.
//! - Nothing the window says names the device by a key fragment.
//! - The sidebar's People row draws the name, never a bare "…": the name
//!   keeps its room beside "14 hours ago" and the end chip.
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

const KEY: &str = "557a24a3c0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b";
const GRANT: &str = "c0de000000000000000000000000000000000000000000000000000000000001";

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1 $2" in
  "devices --json") cat "$d/devices.json" ;;
  "grants --json") cat "$d/grants.json" ;;
  "requests --json") echo '{"api_version":1,"ok":true,"verb":"requests","asks":[],"ending_soon":[],"devices":{"online":0,"total":1}}' ;;
  "status --json") echo '{"ok":true,"verb":"status","running":true,"recent":[]}' ;;
  "grants end")
    [ "$3" = "$KEY" ] || exit 2
    echo '{"ok":true,"action":"end","device":"device-557a","key":"'"$3"'","ended":[{"grant":"'"$GRANT_NAME"'","verb":"files"}],"undo":false,"message":"Ended device-557a\u0027s access here (files)."}'
    cp "$d/devices-after.json" "$d/devices.json"; cp "$d/grants-after.json" "$d/grants.json" ;;
  *) exit 2 ;;
esac
"#;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn devices(now: u64, caps: &[&str], ends: Option<u64>) -> serde_json::Value {
    let cap_ends = match ends {
        Some(t) => serde_json::json!({"transfer": t}),
        None => serde_json::json!({}),
    };
    serde_json::json!({"ok": true, "verb": "devices", "schema": 2, "data": {"devices": [{
        "name": "device-557a", "key": KEY, "keyName": &KEY[..20], "commandName": "device-557a", "tier": "EXTERNAL",
        "membership": {"by": "pair"}, "online": false, "lastSeen": now - 14 * 3600, "route": null, "routeShown": null,
        "caps": caps, "capEnds": cap_ends, "accessUntil": null, "state": "active", "address": "fd7a:115c:a1e0::57",
        "mesh": "", "lockdown": null, "status": "offline",
    }]}})
}

fn grants(until: u64, counts: bool) -> serde_json::Value {
    serde_json::json!({"ok": true, "grants": [{
        "name": GRANT, "summary": "from device-557a may send files on mac until tomorrow", "until": until,
        "state": if counts { "counts" } else { "revoked" }, "counts": counts, "signed_by_this_device": true, "signer": "device",
        "verb": "files",
        "access": {"device": KEY, "by": "pairing", "ends_by": "this device", "extends_to": null},
    }]})
}

fn fake(now: u64) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-end-paired-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let end = now + 18 * 3600;
    for (f, v) in [
        ("devices.json", devices(now, &["transfer"], Some(end))),
        ("devices-after.json", devices(now, &[], None)),
        ("grants.json", grants(end, true)),
        ("grants-after.json", grants(end, false)),
    ] {
        std::fs::write(dir.join(f), v.to_string()).unwrap();
    }
    let exe = dir.join("tunlion");
    std::fs::write(&exe, FAKE.replace("$GRANT_NAME", GRANT).replace("$KEY", KEY)).unwrap();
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

/// The access changes the window asked the CLI for.
fn revokes(d: &Path) -> Vec<String> {
    let change = |l: &&str| ["grants end ", "grants extend ", "grants restore ", "grant ", "revoke "].iter().any(|p| l.starts_with(p));
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(change).map(str::to_string).collect()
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

#[test]
fn end_now_ends_a_code_pairing_and_the_row_goes() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let now = now();
    let dir = fake(now);
    let ui = pop::AppWindow::new().unwrap();
    pop::window::live(&ui, &format!("device={}", &KEY[..20]), "").unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();

    // The People row: the name, with room to be read.
    let row = ui.get_side().iter().map(|i| i.device).find(|d| d.key.as_str() == &KEY[..20]).expect("device-557a in the sidebar");
    assert_eq!(row.name.as_str(), "device-557a");
    assert!(row.person);
    assert!(!row.chip.contains("tomorrow") && row.chip.len() <= 5, "the chip is the time alone: {:?}", row.chip);
    let names = ElementHandle::find_by_element_id(&ui, "DeviceRow::name-text").collect::<Vec<_>>();
    assert!(!names.is_empty(), "no sidebar name text found");
    for n in &names {
        assert!(n.size().width >= 96.0, "a sidebar name was squeezed to {} px (drawn as \u{2026})", n.size().width);
    }

    // The page: the line with End now, and no Extend (the grant ends with
    // its code pairing; the CLI cannot move it).
    assert_eq!(ui.get_grant_line(), 0, "End now is offered for the code pairing's access");
    assert!(!ui.get_grant_extend(), "Extend offered for access that cannot outlast its code");
    assert!(buttons(&ui, "Extend 1 hour").is_empty(), "an Extend button is drawn");
    let end = buttons(&ui, "End device-557a's access now");
    assert_eq!(end.len(), 1);
    assert_eq!(end[0].accessible_enabled(), Some(true));

    // End now: the CLI's End for that device, by key, once; the line and its
    // buttons go; nothing said names a key.
    end[0].invoke_accessible_default_action();
    until("the toast", || ui.get_toast().starts_with("Ended device-557a's access"));
    assert!(ui.get_toast().ends_with("(files)."), "it says what it ended: {}", ui.get_toast());
    assert_eq!(revokes(&dir), [format!("grants end {KEY} --json")]);
    assert_eq!(ui.get_grant_line(), -1, "End now stayed after the access ended");
    assert!(buttons(&ui, "End device-557a's access now").is_empty(), "the End now button is still drawn");
    let line = ui.get_device_lines().row_data(0).unwrap();
    assert_eq!(line.caps.as_str(), "nothing");
    for said in [ui.get_toast().to_string(), ui.get_status_text().to_string()] {
        assert!(!said.contains("key ") && !said.contains(&KEY[..8]), "a key fragment in {said:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
