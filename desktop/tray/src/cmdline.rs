//! "Add tunlion to the command line": put the BUNDLED tunlion, and its `tl`
//! shortcut, on PATH without making a second copy. [`NAMES`] is the one list.
//! - .deb and .rpm: /usr/bin/tunlion is already this app's, and the package
//!   scripts link /usr/bin/tl to it when no tl is there. Nothing to do.
//! - macOS: symlinks, ~/.local/bin/{tunlion,tl} -> tunlion.app/Contents/MacOS/tunlion.
//! - AppImage: its mount point changes on every run, so ~/.local/bin/{tunlion,tl}
//!   are two-line shims that run `<AppImage> --cli ARGS`.
//! - Windows: the install dir holds tunlion.exe and the tl.cmd shim
//!   (packaging/windows/tl.cmd, the CLI release's); the installer adds the dir
//!   to the user PATH by default, and this does the same for an install that
//!   opted out.
//!
//! A tunlion or tl that something else installed (install.sh, a package,
//! Homebrew, another program's `tl`) is never overwritten. It is reported, so
//! two copies are never on PATH without the person knowing.

use crate::app::{home, is_ours};
use crate::model::PathState;
use std::path::{Path, PathBuf};
use tunlion_desktop_common as common;

/// The names the desktop puts on the command line: the CLI, then its `tl`
/// shortcut. Every platform's add and report goes through this list.
pub const NAMES: [&str; 2] = ["tunlion", "tl"];

const SHIM_MARK: &str = "# tunlion-desktop shim";

/// The one Windows PATH editor, installed beside tunlion.exe
/// (desktop/packaging/user-path.ps1); the NSIS hooks run it too.
#[cfg_attr(not(windows), allow(dead_code))]
const USER_PATH_SCRIPT: &str = "user-path.ps1";

/// powershell's arguments to run [`USER_PATH_SCRIPT`]: the folder is its own
/// argument, never spliced into a command line the shell parses. Pure.
#[cfg_attr(not(windows), allow(dead_code))]
fn user_path_args(script: &str, action: &str, dir: &str) -> Vec<String> {
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, action, dir]
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// What is at one name now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Absent,
    /// This app's (a symlink to its tunlion, its shim, or its install dir).
    Ours,
    /// Something else's, at this path.
    Other { path: String, from: Option<String> },
}

/// What `add` does with one name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Install,
    Keep,
    LeaveAlone(String),
}

/// The one decision per name: install only where nothing is; never touch
/// another's. Pure.
pub fn plan(found: &Found) -> Step {
    match found {
        Found::Absent => Step::Install,
        Found::Ours => Step::Keep,
        Found::Other { path, .. } => Step::LeaveAlone(path.clone()),
    }
}

/// The tray's menu state from what is at each name (in [`NAMES`] order): the
/// action is offered while any name could still be installed, and hidden when
/// another tunlion already serves the command line. Pure.
pub fn path_state(found: &[(&str, Found)]) -> PathState {
    let tunlion = found.iter().find(|(n, _)| *n == NAMES[0]).map(|(_, f)| f.clone()).unwrap_or(Found::Absent);
    match tunlion {
        Found::Other { path, from } => PathState::Other { path, from },
        Found::Absent => PathState::Absent,
        Found::Ours if found.iter().any(|(_, f)| plan(f) == Step::Install) => PathState::Absent,
        Found::Ours => PathState::Ours,
    }
}

/// The one line `add` reports for every name. `done` pairs each name with
/// what happened to it. Pure.
pub fn report(done: &[(&str, Result<Step, String>)], where_: &str) -> String {
    let mut put = Vec::new();
    let mut notes = Vec::new();
    for (name, r) in done {
        match r {
            Ok(Step::Install) | Ok(Step::Keep) => put.push(*name),
            Ok(Step::LeaveAlone(path)) => notes.push(format!("another {name} is at {path}; it was left alone")),
            Err(e) => notes.push(format!("{name} could not be added: {e}")),
        }
    }
    let mut out = match put.as_slice() {
        [] => String::new(),
        [one] => format!("{one} is {where_}"),
        many => format!("{} are {where_}", many.join(" and ")),
    };
    for n in notes {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&n);
    }
    out
}

fn is_our_shim(p: &Path) -> bool {
    std::fs::read_to_string(p).map(|s| s.contains(SHIM_MARK)).unwrap_or(false)
}

/// Who installed a copy, from its install receipt (#853's format).
fn installed_by(p: &Path) -> Option<String> {
    let mut cands = vec![];
    if let Some(dir) = p.parent() {
        cands.push(dir.join("install.json"));
        cands.push(dir.join("..").join("share").join("tunlion").join("install.json"));
    }
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        cands.push(PathBuf::from(x).join("tunlion").join("install.json"));
    }
    cands.push(home().join(".local").join("share").join("tunlion").join("install.json"));
    for c in cands {
        if let Some(v) = common::read_json::<serde_json::Value>(&c) {
            let bin_ok = match v.get("bin").and_then(|b| b.as_str()) {
                Some(b) => Path::new(b) == p || Path::new(b).canonicalize().ok() == p.canonicalize().ok(),
                None => true,
            };
            if bin_ok {
                if let Some(s) = v.get("source").and_then(|s| s.as_str()) {
                    return Some(match s {
                        "install-sh" => "from install.sh".to_string(),
                        "desktop" => "from tunlion desktop".to_string(),
                        other => format!("from {other}"),
                    });
                }
            }
        }
    }
    None
}

/// The first `name` on PATH (on Windows: name.exe, name.cmd or name.bat).
fn on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let files: Vec<String> = if cfg!(windows) {
        ["exe", "cmd", "bat"].iter().map(|x| format!("{name}.{x}")).collect()
    } else {
        vec![name.to_string()]
    };
    std::env::split_paths(&path).find_map(|d| files.iter().map(|f| d.join(f)).find(|p| p.is_file()))
}

fn local_bin(name: &str) -> PathBuf {
    home().join(".local").join("bin").join(name)
}

fn other(p: &Path) -> Found {
    Found::Other { from: installed_by(p), path: p.display().to_string() }
}

/// What is at `name` now.
fn find(name: &str) -> Found {
    if cfg!(windows) {
        // Ours when the first match on PATH lives in this app's install dir
        // (tunlion.exe, or the tl.cmd shipped beside it).
        return match on_path(name) {
            Some(p) if p.parent().and_then(|d| d.canonicalize().ok()) == common::exe_dir().canonicalize().ok() => Found::Ours,
            Some(p) => other(&p),
            None => Found::Absent,
        };
    }
    // The ~/.local/bin copy is what install.sh writes. Check it first, even
    // when ~/.local/bin is not on this process's PATH (a login item often has
    // a short PATH).
    let lb = local_bin(name);
    if lb.exists() || lb.is_symlink() {
        return if is_ours(&lb) || is_our_shim(&lb) { Found::Ours } else { other(&lb) };
    }
    match on_path(name) {
        Some(p) if is_ours(&p) => Found::Ours,
        Some(p) => other(&p),
        None => Found::Absent,
    }
}

fn found_all() -> Vec<(&'static str, Found)> {
    NAMES.iter().map(|n| (*n, find(n))).collect()
}

pub fn state() -> PathState {
    if common::is_system_package() && is_ours(Path::new("/usr/bin/tunlion")) {
        return PathState::Packaged;
    }
    path_state(&found_all())
}

pub fn add() -> Result<String, String> {
    if common::is_system_package() && is_ours(Path::new("/usr/bin/tunlion")) {
        return Ok("tunlion is already on the command line (the package put it in /usr/bin)".into());
    }
    let found = found_all();
    if let Some((_, Found::Other { path, .. })) = found.iter().find(|(n, _)| *n == NAMES[0]) {
        return Err(format!("another tunlion is at {path}; it was left alone"));
    }
    #[cfg(windows)]
    {
        // One PATH entry gives every name: they all live in the install dir.
        let dir = common::exe_dir();
        let missing: Vec<&str> = NAMES.iter().copied().filter(|n| {
            let ext = if *n == NAMES[0] { "exe" } else { "cmd" };
            !dir.join(format!("{n}.{ext}")).is_file()
        }).collect();
        if found.iter().any(|(_, f)| plan(f) == Step::Install) {
            let script = dir.join(USER_PATH_SCRIPT);
            if !script.is_file() {
                return Err(format!("{USER_PATH_SCRIPT} is not in {}; reinstall tunlion", dir.display()));
            }
            let mut c = std::process::Command::new("powershell");
            c.args(user_path_args(&script.display().to_string(), "add", &dir.display().to_string()));
            common::no_window(&mut c);
            if !c.status().map(|s| s.success()).unwrap_or(false) {
                return Err("PowerShell refused".into());
            }
        }
        let done: Vec<(&str, Result<Step, String>)> = found
            .iter()
            .map(|(n, f)| (*n, if missing.contains(n) { Err(format!("it is not in {}", dir.display())) } else { Ok(plan(f)) }))
            .collect();
        return Ok(report(&done, &format!("on the user PATH ({}); a new terminal sees it", dir.display())));
    }
    #[cfg(not(windows))]
    {
        let mut done = Vec::new();
        for (name, f) in &found {
            let step = plan(f);
            let r = match step {
                Step::Install => install(name).map(|()| step),
                s => Ok(s),
            };
            done.push((*name, r));
        }
        let bin = local_bin(NAMES[0]);
        let dir = bin.parent().map(Path::to_path_buf).unwrap_or_default();
        let on = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d == dir)).unwrap_or(false);
        let where_ = if on {
            format!("in {}", dir.display())
        } else {
            format!("in {}; add ~/.local/bin to PATH in your shell profile", dir.display())
        };
        let msg = report(&done, &where_);
        if done.iter().any(|(n, r)| *n == NAMES[0] && r.is_err()) {
            return Err(msg);
        }
        Ok(msg)
    }
}

/// Put one name in ~/.local/bin: a symlink to the bundled tunlion, or on an
/// AppImage a shim. Only called for a name [`plan`] said to install.
#[cfg(not(windows))]
fn install(name: &str) -> Result<(), String> {
    let lb = local_bin(name);
    if let Some(d) = lb.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    if common::is_appimage() {
        let img = std::env::var("APPIMAGE").map_err(|e| e.to_string())?;
        let body = format!("#!/bin/sh\n{SHIM_MARK}: runs the tunlion inside this AppImage\nexec '{}' --cli \"$@\"\n", img.replace('\'', "'\\''"));
        std::fs::write(&lb, body).map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lb, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
    } else {
        std::os::unix::fs::symlink(common::cli_exe(), &lb).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn other(p: &str) -> Found {
        Found::Other { path: p.into(), from: None }
    }

    #[test]
    fn the_names_are_tunlion_then_tl() {
        assert_eq!(NAMES, ["tunlion", "tl"]);
    }

    /// Install only where nothing is; another program's file is never touched.
    #[test]
    fn plan_never_replaces_another_copy() {
        assert_eq!(plan(&Found::Absent), Step::Install);
        assert_eq!(plan(&Found::Ours), Step::Keep);
        assert_eq!(plan(&other("/usr/local/bin/tl")), Step::LeaveAlone("/usr/local/bin/tl".into()));
    }

    /// The action shows while a name can still be added; another tunlion
    /// hides it; another tl alone does not make tunlion "other".
    #[test]
    fn path_state_offers_the_action_while_a_name_is_missing() {
        use Found::*;
        assert_eq!(path_state(&[("tunlion", Absent), ("tl", Absent)]), PathState::Absent);
        assert_eq!(path_state(&[("tunlion", Ours), ("tl", Absent)]), PathState::Absent);
        assert_eq!(path_state(&[("tunlion", Ours), ("tl", Ours)]), PathState::Ours);
        assert_eq!(path_state(&[("tunlion", Ours), ("tl", other("/opt/x/tl"))]), PathState::Ours);
        assert_eq!(
            path_state(&[("tunlion", other("/usr/local/bin/tunlion")), ("tl", Absent)]),
            PathState::Other { path: "/usr/local/bin/tunlion".into(), from: None }
        );
    }

    /// The folder reaches user-path.ps1 as one argument, whatever it holds.
    #[test]
    fn the_path_folder_is_an_argument_not_code() {
        let dir = r"C:\Users\O'Brien\AppData\Local\tunlion";
        let args = user_path_args(r"C:\x\user-path.ps1", "add", dir);
        assert_eq!(args.iter().filter(|a| a.as_str() == "-Command").count(), 0, "{args:?}");
        assert_eq!(&args[args.len() - 3..], [r"C:\x\user-path.ps1", "add", dir]);
    }

    /// One line names both, and says what was left alone and why.
    #[test]
    fn report_names_both_and_what_was_left_alone() {
        let both = report(&[("tunlion", Ok(Step::Install)), ("tl", Ok(Step::Install))], "in /h/.local/bin");
        assert_eq!(both, "tunlion and tl are in /h/.local/bin");
        let kept = report(&[("tunlion", Ok(Step::Keep)), ("tl", Ok(Step::LeaveAlone("/usr/bin/tl".into())))], "in /h/.local/bin");
        assert_eq!(kept, "tunlion is in /h/.local/bin; another tl is at /usr/bin/tl; it was left alone");
        let failed = report(&[("tunlion", Ok(Step::Install)), ("tl", Err("denied".into()))], "in /b");
        assert!(failed.starts_with("tunlion is in /b") && failed.contains("tl could not be added: denied"), "{failed}");
    }
}
