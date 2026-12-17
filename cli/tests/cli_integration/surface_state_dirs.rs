//! The directories that hold tunlion state (the config dir and everything
//! under it: `access/`, `identity/`, the ssh pin dir, the DNS cache dir, the
//! proxy token dir) are made by ONE function, `secret_write::create_private_dir_all`
//! (owner-only 0700 under any umask). A bare `create_dir_all` asks for 0777 and
//! lets the umask decide: 775 under the common umask 002, and the config dir
//! holds the identity key, so other local accounts could list it.
//!
//! Production code has no bare `create_dir_all` except in the files below, each
//! of which makes a directory that is NOT state under the config dir.


/// File (relative to the repository root) -> why a bare `create_dir_all` there
/// is not a state directory.
const NOT_STATE: &[(&str, &str)] = &[
    ("cli/src/mount_cmd.rs", "the user's mount point"),
    ("cli/src/mount.rs", "the user's mount point"),
    ("cli/src/settings.rs", "the extraction target the user named for a settings archive"),
    ("cli/src/skill.rs", "the agent's skills directory, outside the config dir"),
    ("cli/src/platform/utun_helper.rs", "the macOS helper's system install path"),
    ("crates/tunlion-core/src/host.rs", "a receive inbox the embedder named"),
    ("crates/filament-peerloop/src/host.rs", "a receive inbox (the default HostServices body)"),
    ("crates/filament-peerloop/src/mount/daemon.rs", "the user's mount point"),
    ("crates/filament-transfer/src/path_bounds.rs", "paths inside a receive root, bounded by the caller"),
    ("crates/secret-write/src/lib.rs", "the non-unix arm of the creator itself"),
    ("cli/src/platform/service.rs", "the user's service-manager unit and agent directories"),
    // Test-only code outside a `#[cfg(test)]` module.
    ("cli/src/lan_pair_faults.rs", "test fixtures"),
    ("cli/src/send_warm.rs", "test fixtures"),
    ("cli/src/platform/touchid.rs", "test fixtures"),
    ("crates/filament-peerloop/src/fs_at.rs", "test fixtures"),
    ("crates/filament-peerloop/src/sim/corpus.rs", "the simulator's corpus dir"),
    ("crates/filament-peerloop/src/sim/world.rs", "the simulator's scratch dir"),
    ("crates/tunlion-client/src/lib.rs", "test fixtures"),
    ("cli/src/platform/service.rs", "the OS user-service directories (systemd units, LaunchAgents), not tunlion state"),
];

/// Production lines with a bare `create_dir_all(`, per file, `file:line`.
/// Test files (`tests/` directories, `tests.rs`, `*_tests.rs`) are not state.
fn bare_sites() -> Vec<(String, usize)> {
    let mut found = Vec::new();
    for (rel, raw) in tunlion_source_scan::workspace_sources(&["cli/src", "crates"]) {
        let (dirs, file) = rel.rsplit_once('/').unwrap_or(("", &rel));
        if dirs.split('/').any(|d| d == "tests") || file == "tests.rs" || file.ends_with("_tests.rs") {
            continue;
        }
        let text = tunlion_source_scan::production_keeping_lines(&raw);
        for (i, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") || t.contains("fn create_private_dir_all") {
                continue;
            }
            if t.contains("create_dir_all(") {
                found.push((rel.clone(), i + 1));
            }
        }
    }
    found
}

#[test]
fn state_directories_are_made_only_by_the_private_creator() {
    let allowed: Vec<&str> = NOT_STATE.iter().map(|(f, _)| *f).collect();
    let bad: Vec<String> = bare_sites()
        .into_iter()
        .filter(|(f, _)| !allowed.contains(&f.as_str()))
        .map(|(f, l)| format!("{f}:{l}"))
        .collect();
    assert!(
        bad.is_empty(),
        "bare create_dir_all makes a state directory 0777-minus-umask; use secret_write::create_private_dir_all: {bad:?}"
    );
}
