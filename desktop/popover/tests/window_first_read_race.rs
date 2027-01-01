//! The window's first read (the name, the Fleet) can end after a newer read
//! that did not ask for them (a focus read): that newer read must not make
//! the first one's name and Fleet go missing for good. The fake CLI holds
//! `set name` (the first read's name) until the second read was applied,
//! so the two reads end in the wrong order every time.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use std::os::unix::fs::PermissionsExt;
use tunlion_popover as pop;

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
case "$1 $2" in
  "set name") i=0; while [ ! -f "$d/release" ] && [ $i -lt 300 ]; do sleep 0.05; i=$((i+1)); done
              echo '{"ok":true,"key":"name","value":"studio"}' ;;
  "owner list") echo '{"ok":true,"owner_key_here":true,"credentials":[]}' ;;
  "devices --json") cat "$d/devices.json" ;;
  "requests --json") cat "$d/requests.json" ;;
  "status --json") cat "$d/status.json" ;;
  *) echo '{"ok":true}' ;;
esac
"#;

/// Run the window's timers until `f` holds (the reads are threads of their
/// own: the mock clock moves while they run).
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

#[test]
fn a_read_overtaken_by_a_newer_one_still_gives_the_name_and_fleet() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = std::env::temp_dir().join(format!("tl-window-first-read-race-{}", std::process::id()));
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
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::unread(&ui);
    assert_eq!(ui.get_me().as_str(), "this device");
    assert!(!ui.get_fleet_here());
    // The first read asks for the name and the Fleet; its name is held.
    pop::window::start_read(&ui, &st, true, true);
    // A focus read starts after it, asks for neither, and is applied first.
    pop::window::start_read(&ui, &st, false, false);
    until("the newer read applied", || !ui.get_loading());
    assert_eq!(ui.get_me().as_str(), "this device", "the first read is still held");
    assert!(!ui.get_fleet_here(), "the newer read did not ask for the Fleet");
    // Now the first read ends: its name is still the window's to take.
    std::fs::write(dir.join("release"), b"").unwrap();
    until("the first read's name", || ui.get_me() == "studio");
    assert!(ui.get_fleet_here(), "the first read's Fleet too");
    let _ = std::fs::remove_dir_all(&dir);
}
