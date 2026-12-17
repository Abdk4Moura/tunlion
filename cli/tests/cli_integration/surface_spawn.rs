//! Every child process is built through `platform::command` /
//! `platform::tokio_command`, never with a bare `Command::new`.
//!
//! Why: on Windows a process without a console of its own (the daemon after
//! `up --detach`, or one started at logon) gives each console child (netsh,
//! icacls, whoami, reg, schtasks, ssh, ...) a new console window that flashes
//! on screen. The helpers add CREATE_NO_WINDOW in exactly that case. One bare
//! `Command::new` in a path the daemon reaches brings the flashing back, and
//! nobody notices on Linux, where CI and most of us run.
//!
//! The library crates under crates/ cannot reach the cli helper; a crate file
//! that spawns must set CREATE_NO_WINDOW itself.

fn spawn_lines(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| l.contains("Command::new(") && !l.trim_start().starts_with("//"))
        .map(|(i, l)| (i + 1, l.trim().to_string()))
        .collect()
}

#[test]
fn cli_spawns_only_through_the_platform_helper() {
    let helper = "cli/src/platform/mod.rs";
    let mut bad = Vec::new();
    let mut helpers = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        for (n, l) in spawn_lines(&text) {
            if rel == helper && l.contains("// spawn-helper") {
                helpers += 1;
            } else {
                bad.push(format!("{rel}:{n}: {l}"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "bare Command::new in cli/src; use crate::platform::command (or tokio_command) so a Windows \
         daemon does not flash a console window:\n  {}",
        bad.join("\n  ")
    );
    assert_eq!(helpers, 2, "platform::command and platform::tokio_command should be the only two spawn sites");
}

#[test]
fn crate_spawns_set_create_no_window() {
    let mut bad = Vec::new();
    // Each crate's own source: `crates/<name>/src/...`.
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates"]) {
        if rel.split('/').nth(2) != Some("src") {
            continue;
        }
        if !spawn_lines(&text).is_empty() && !text.contains("CREATE_NO_WINDOW") {
            bad.push(rel);
        }
    }
    assert!(
        bad.is_empty(),
        "these crate files spawn a process without CREATE_NO_WINDOW on Windows:\n  {}",
        bad.join("\n  ")
    );
}
