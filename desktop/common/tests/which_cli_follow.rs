//! A window or popover process runs the binary the tray chose NOW, for every
//! command: a window that opened before the tray's first decision (or under
//! an older one) must not keep the binary it saw at its first command, while
//! a window opened later runs another. One rule decides, every time.
//!
//! One test in its own process: it sets the state directory.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use tunlion_desktop_common as common;

fn exe(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p.canonicalize().unwrap()
}

fn tray_chose(state: &std::path::Path, cli: Option<&std::path::Path>) {
    let shared = common::Shared { mode: "cli".into(), cli: cli.map(|p| p.display().to_string()), ..Default::default() };
    common::write_json(&state.join("state.json"), &shared).unwrap();
}

#[test]
fn every_command_follows_the_trays_current_choice() {
    let dir = std::env::temp_dir().join(format!("tl-which-cli-follow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let bins = dir.join("bin");
    std::fs::create_dir_all(&bins).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&bins, std::fs::Permissions::from_mode(0o755)).unwrap();
    // SAFETY: set before any other thread of this test reads the environment.
    unsafe {
        std::env::remove_var("TUNLION_DESKTOP_CLI");
        std::env::set_var("TUNLION_DESKTOP_STATE", &dir);
    }
    let sidecar = common::cli_exe();

    // Before the tray decided: the sidecar.
    assert_eq!(common::which_cli::command_exe(), sidecar);
    // The tray chose the daemon's binary: the next command runs it.
    let daemons = exe(&bins, "tunlion-daemons");
    tray_chose(&dir, Some(&daemons));
    assert_eq!(common::which_cli::command_exe(), daemons, "the choice made after this process's first command");
    // The tray went back to the sidecar: so does the next command.
    tray_chose(&dir, None);
    assert_eq!(common::which_cli::command_exe(), sidecar);
    let _ = std::fs::remove_dir_all(&dir);
}
