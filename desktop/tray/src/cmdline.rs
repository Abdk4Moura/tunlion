//! "Add tunlion to the command line": put the BUNDLED tunlion on PATH without
//! making a second copy.
//! - .deb and .rpm: /usr/bin/tunlion is already this app's. Nothing to do.
//! - macOS: a symlink, ~/.local/bin/tunlion -> tunlion.app/Contents/MacOS/tunlion.
//! - AppImage: its mount point changes on every run, so ~/.local/bin/tunlion is a
//!   two-line shim that runs `<AppImage> --cli ARGS`.
//! - Windows: the installer's option adds the install dir to the user PATH,
//!   and this does the same for an install that skipped it.
//!
//! A tunlion that something else installed (install.sh, a package, Homebrew)
//! is never overwritten. It is named in the menu, so two copies are never on
//! PATH without the person knowing.

use crate::app::{home, is_ours};
use crate::model::PathState;
use std::path::{Path, PathBuf};
use tunlion_desktop_common as common;

const SHIM_MARK: &str = "# tunlion-desktop shim";

fn local_bin() -> PathBuf {
    home().join(".local").join("bin").join("tunlion")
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

/// The first `tunlion` on PATH.
fn on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let name = if cfg!(windows) { "tunlion.exe" } else { "tunlion" };
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file())
}

pub fn state() -> PathState {
    if common::is_system_package() && is_ours(Path::new("/usr/bin/tunlion")) {
        return PathState::Packaged;
    }
    // The ~/.local/bin copy is what install.sh writes. Check it first, even
    // when ~/.local/bin is not on this process's PATH (a login item often has
    // a short PATH).
    let lb = local_bin();
    if !cfg!(windows) && (lb.exists() || lb.is_symlink()) {
        if is_ours(&lb) || is_our_shim(&lb) {
            return PathState::Ours;
        }
        return PathState::Other { from: installed_by(&lb), path: lb.display().to_string() };
    }
    match on_path() {
        Some(p) if is_ours(&p) => PathState::Ours,
        Some(p) => PathState::Other { from: installed_by(&p), path: p.display().to_string() },
        None => PathState::Absent,
    }
}

pub fn add() -> Result<String, String> {
    match state() {
        PathState::Absent => {}
        PathState::Ours | PathState::Packaged => return Ok("tunlion is already on the command line".into()),
        PathState::Other { path, .. } => return Err(format!("another tunlion is at {path}; it was left alone")),
    }
    #[cfg(windows)]
    {
        let dir = common::exe_dir();
        let script = format!(
            "$d='{}'; $p=[Environment]::GetEnvironmentVariable('Path','User'); if (-not (($p -split ';') -contains $d)) {{ [Environment]::SetEnvironmentVariable('Path', ($(if ($p) {{ $p + ';' }} else {{ '' }}) + $d), 'User') }}",
            dir.display().to_string().replace('\'', "''")
        );
        let mut c = std::process::Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        common::no_window(&mut c);
        let ok = c.status().map(|s| s.success()).unwrap_or(false);
        return if ok { Ok(format!("added {} to the user PATH", dir.display())) } else { Err("PowerShell refused".into()) };
    }
    #[cfg(not(windows))]
    {
        let lb = local_bin();
        if let Some(d) = lb.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        if common::is_appimage() {
            let img = std::env::var("APPIMAGE").map_err(|e| e.to_string())?;
            let body = format!("#!/bin/sh\n{SHIM_MARK}: runs the tunlion inside this AppImage\nexec '{}' --cli \"$@\"\n", img.replace('\'', "'\\''"));
            std::fs::write(&lb, body).map_err(|e| e.to_string())?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&lb, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        } else {
            std::os::unix::fs::symlink(common::cli_exe(), &lb).map_err(|e| e.to_string())?;
        }
        let on = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|d| Some(d.as_path()) == lb.parent()))
            .unwrap_or(false);
        Ok(if on {
            format!("tunlion is at {}", lb.display())
        } else {
            format!("tunlion is at {}; add ~/.local/bin to PATH in your shell profile", lb.display())
        })
    }
}
