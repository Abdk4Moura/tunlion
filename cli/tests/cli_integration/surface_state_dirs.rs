//! The directories that hold tunlion state (the config dir and everything
//! under it: `access/`, `identity/`, the ssh pin dir, the DNS cache dir, the
//! proxy token dir) are made by ONE function, `secret_write::create_private_dir_all`
//! (owner-only 0700 under any umask). A bare `create_dir_all` asks for 0777 and
//! lets the umask decide: 775 under the common umask 002, and the config dir
//! holds the identity key, so other local accounts could list it.
//!
//! Production code has no bare `create_dir_all` except in the files below, each
//! of which makes a directory that is NOT state under the config dir.

use std::path::{Path, PathBuf};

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

/// (file, function) -> why a bare `create_dir_all` in that ONE function is
/// not a state directory. Narrower than [`NOT_STATE`]: the rest of the file
/// stays guarded.
const NOT_STATE_FNS: &[(&str, &str, &str)] = &[(
    "cli/src/platform/overlay_service.rs",
    "install_elevated_blocking",
    "the Windows overlay service's own folder under Program Files",
)];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "tests" || n == "target") {
                continue;
            }
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let n = p.file_name().unwrap().to_string_lossy();
            if !n.ends_with("_tests.rs") && n != "tests.rs" {
                out.push(p);
            }
        }
    }
}

/// The function a line sits in: the name after the last `fn ` seen. Pure.
fn fn_name(line: &str) -> Option<String> {
    let rest = line.split("fn ").nth(1)?;
    let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
    (!name.is_empty() && rest[name.len()..].trim_start().starts_with(['(', '<'])).then_some(name)
}

/// Production lines with a bare `create_dir_all(`: file, line, and the
/// function it is in.
fn bare_sites(root: &Path) -> Vec<(String, usize, String)> {
    let mut files = Vec::new();
    walk(&root.join("cli/src"), &mut files);
    walk(&root.join("crates"), &mut files);
    let mut found = Vec::new();
    for f in files {
        let rel = f.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
        let text = tunlion_source_scan::production_keeping_lines(&tunlion_source_scan::read_to_string(&f).unwrap_or_default());
        let mut in_fn = String::new();
        for (i, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") || t.contains("fn create_private_dir_all") {
                continue;
            }
            if let Some(name) = fn_name(t) {
                in_fn = name;
            }
            if t.contains("create_dir_all(") {
                found.push((rel.clone(), i + 1, in_fn.clone()));
            }
        }
    }
    found
}

#[test]
fn state_directories_are_made_only_by_the_private_creator() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let allowed: Vec<&str> = NOT_STATE.iter().map(|(f, _)| *f).collect();
    let bad: Vec<String> = bare_sites(root)
        .into_iter()
        .filter(|(f, _, _)| !allowed.contains(&f.as_str()))
        .filter(|(f, _, func)| !NOT_STATE_FNS.iter().any(|(nf, nfun, _)| nf == f && nfun == func))
        .map(|(f, l, func)| format!("{f}:{l} (in fn {func})"))
        .collect();
    assert!(
        bad.is_empty(),
        "bare create_dir_all makes a state directory 0777-minus-umask; use secret_write::create_private_dir_all: {bad:?}"
    );
}

/// The function scope is read from the source, so the overlay service's one
/// exemption covers its install step and nothing else in that file.
#[test]
fn a_function_exemption_covers_only_that_function() {
    assert_eq!(fn_name("fn install_elevated_blocking(o: &ServiceOptions) -> Result<()> {").as_deref(), Some("install_elevated_blocking"));
    assert_eq!(fn_name("pub(crate) fn offer<T>(caps: T) {").as_deref(), Some("offer"));
    assert_eq!(fn_name("let f = \"fn x\";"), None);
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let sites: Vec<_> = bare_sites(root).into_iter().filter(|(f, _, _)| f == "cli/src/platform/overlay_service.rs").collect();
    assert!(!sites.is_empty(), "the install step still makes its folder: this test no longer proves anything");
    assert!(sites.iter().all(|(_, _, func)| func == "install_elevated_blocking"), "{sites:?}");
}
