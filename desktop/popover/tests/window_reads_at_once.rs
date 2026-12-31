//! The window's read runs its `tunlion` processes at once: the Requests page
//! has its data after the slowest read, not after the sum of nine. The fake
//! CLI's `devices` and `requests` each wait (bounded) for the other to have
//! started: run one after the other, the first one waits out its bound and
//! says so; run together, they meet.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use std::os::unix::fs::PermissionsExt;
use tunlion_popover as pop;

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
meet() {
  : > "$d/started-$1"
  i=0
  while [ ! -e "$d/started-$2" ]; do
    i=$((i + 1))
    [ "$i" -gt 60 ] && { echo "$1 waited" >> "$d/meet.log"; return; }
    sleep 0.05
  done
  echo "$1 met" >> "$d/meet.log"
}
case "$1 $2" in
  "devices --json") meet devices requests; cat "$d/devices.json" ;;
  "requests --json") meet requests devices; cat "$d/requests.json" ;;
  "status --json") cat "$d/status.json" ;;
  *) exit 2 ;;
esac
"#;

#[test]
fn the_reads_run_at_once() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = std::env::temp_dir().join(format!("tl-window-reads-at-once-{}", std::process::id()));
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
    pop::window::live(&ui, "requests", "").unwrap();
    let mut met: Vec<String> = std::fs::read_to_string(dir.join("meet.log")).unwrap().lines().map(str::to_string).collect();
    met.sort();
    assert_eq!(met, ["devices met", "requests met"], "devices and requests ran at the same time");
    let _ = std::fs::remove_dir_all(&dir);
}
