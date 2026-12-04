//! Installing and removing the macOS network helper, and its entry point.
//!
//! macOS only; `platform` exposes it through portable functions.
//!
//! The helper (`filament_peerloop::l3::tun::utun_helper`) is this same binary,
//! copied to a root-owned path and run by launchd as
//! `<BINARY> utun-helper serve --owner-uid <uid>`. `main.rs` routes
//! `utun-helper` here before any other start-up, so the root process reads no
//! config, no keys and no environment-driven settings.
//!
//! `up --install` offers it ([`offer`]) and `tunlion uninstall` removes it
//! ([`remove`]); both elevate once with sudo and say exactly what runs as root.

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::ExitCode;

use filament_peerloop::l3::tun::utun_helper::{installed, BINARY, LABEL, PLIST, SOCKET};

use crate::{ui, UiCapability};

/// `tunlion utun-helper serve|install --owner-uid <uid>` and `utun-helper uninstall`.
pub(crate) fn main(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let owner = |v: &str| v.parse::<u32>().ok().filter(|u| *u != 0);
    let r = match args.as_slice() {
        ["serve", "--owner-uid", u] => match owner(u) {
            Some(u) => filament_peerloop::l3::tun::utun_helper::serve(u),
            None => Err(anyhow::anyhow!("--owner-uid must be a non-root uid")),
        },
        ["install", "--owner-uid", u] => match owner(u) {
            Some(u) => install(u),
            None => Err(anyhow::anyhow!("--owner-uid must be a non-root uid")),
        },
        ["uninstall"] => uninstall(),
        _ => Err(anyhow::anyhow!(
            "usage: tunlion utun-helper serve|install --owner-uid <uid> | uninstall"
        )),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui::critical(&format!("utun-helper: {e:#}"));
            ExitCode::FAILURE
        }
    }
}

/// The LaunchDaemon. Pure, so the exact text is tested.
pub(crate) fn plist(owner: u32) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{BINARY}</string><string>utun-helper</string><string>serve</string><string>--owner-uid</string><string>{owner}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/{LABEL}.log</string>
</dict>
</plist>
"#
    )
}

/// The command a person (or CI) runs to install it by hand.
fn install_command(exe: &Path, owner: u32) -> String {
    format!("sudo {} utun-helper install --owner-uid {owner}", exe.display())
}

/// Exactly what installing does, for the prompt and for non-interactive runs.
fn plan(exe: &Path, owner: u32) -> Vec<String> {
    vec![
        "The network helper gives this Mac a kernel overlay (every app reaches .mesh addresses) \
         while the daemon runs as you. Installing it runs, as root:"
            .into(),
        format!(
            "  1. copy {} to {BINARY} (root:wheel, 0755) and sign it ad-hoc (codesign --sign -)",
            exe.display()
        ),
        format!("  2. write {PLIST} and load it (launchctl bootstrap system)"),
        format!(
            "It listens on {SOCKET} for uid {owner} only, creates the utun, sets its overlay \
             addresses and routes, and holds no keys. `tunlion uninstall` removes it."
        ),
        format!("Command: {}", install_command(exe, owner)),
    ]
}

fn require_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("needs root (run it with sudo)");
    }
    Ok(())
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let out = crate::platform::command(program)
        .args(args)
        .output()
        .with_context(|| format!("exec {program}"))?;
    if !out.status.success() {
        bail!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

fn chown_root(path: &str) -> Result<()> {
    let c = std::ffi::CString::new(path)?;
    if unsafe { libc::chown(c.as_ptr(), 0, 0) } != 0 {
        bail!("chown {path}: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Root: copy this binary into place, sign it, write the plist and load it.
fn install(owner: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    require_root()?;
    let exe = std::env::current_exe()?;
    let dir = Path::new(BINARY).parent().expect("absolute path");
    std::fs::create_dir_all(dir)?;
    let tmp = format!("{BINARY}.new");
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(&exe, &tmp).with_context(|| format!("copy {} to {tmp}", exe.display()))?;
    chown_root(&tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    run("/usr/bin/codesign", &["--force", "--sign", "-", &tmp])?;
    std::fs::rename(&tmp, BINARY)?;
    std::fs::write(PLIST, plist(owner))?;
    chown_root(PLIST)?;
    std::fs::set_permissions(PLIST, std::fs::Permissions::from_mode(0o644))?;
    let _ = run("/bin/launchctl", &["bootout", &format!("system/{LABEL}")]);
    run("/bin/launchctl", &["bootstrap", "system", PLIST])?;
    for _ in 0..50 {
        if Path::new(SOCKET).exists() {
            ui::say(&format!("network helper installed: {BINARY}, serving uid {owner} on {SOCKET}"));
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    bail!("loaded {PLIST}, but {SOCKET} did not appear; see /var/log/{LABEL}.log")
}

/// Root: unload and delete everything `install` created.
fn uninstall() -> Result<()> {
    require_root()?;
    let _ = run("/bin/launchctl", &["bootout", &format!("system/{LABEL}")]);
    for p in [PLIST, BINARY, SOCKET] {
        match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => bail!("remove {p}: {e}"),
            _ => {}
        }
    }
    ui::say("network helper removed");
    Ok(())
}

/// Run `exe utun-helper <args>` through sudo: prompting at a terminal, and
/// with `-n` (never prompting) otherwise.
fn sudo(caps: &UiCapability, args: &[&str]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let mut c = crate::platform::command("/usr/bin/sudo");
    if !caps.interactive {
        c.arg("-n");
    }
    let status = c.arg(&exe).arg("utun-helper").args(args).status().context("exec sudo")?;
    if !status.success() {
        bail!("sudo {} utun-helper {} failed", exe.display(), args.join(" "));
    }
    Ok(())
}

/// Should this run go ahead? Asked at a terminal; `--yes` answers it; a
/// non-interactive run without `--yes` only reports.
fn agreed(caps: &UiCapability, action: &str) -> bool {
    caps.yes || (caps.interactive && caps.confirm(action).is_ok())
}

/// `up --install`: offer the helper when the daemon will not be root.
pub(crate) fn offer(caps: &UiCapability) {
    if unsafe { libc::geteuid() } == 0 {
        return; // a root daemon creates its own utun
    }
    if installed() {
        ui::say("  network helper: installed (kernel overlay)");
        return;
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "tunlion".into());
    let owner = unsafe { libc::getuid() };
    for line in plan(&exe, owner) {
        ui::say(&format!("  {line}"));
    }
    if !agreed(caps, "install the network helper") {
        ui::say(&format!(
            "  {} network helper not installed{}: the overlay stays userspace-only. To add it later: {}",
            ui::paint(ui::Tone::Dim, "·"),
            if caps.interactive { "" } else { " (non-interactive; pass --yes to install it with sudo -n)" },
            install_command(&exe, owner)
        ));
        return;
    }
    let owner_arg = owner.to_string();
    match sudo(caps, &["install", "--owner-uid", &owner_arg]) {
        Ok(()) => ui::say(&format!(
            "  {} network helper installed: the daemon gets a kernel overlay",
            ui::paint(ui::Tone::Ok, ui::glyph_ok())
        )),
        Err(e) => ui::say(&format!(
            "  {} network helper not installed: {e:#}. The overlay stays userspace-only. To retry: {}",
            ui::paint(ui::Tone::Warn, "!"),
            install_command(&exe, owner)
        )),
    }
}

/// `tunlion uninstall`: remove the helper when it is installed.
pub(crate) fn remove(caps: &UiCapability) -> Result<()> {
    if !installed() {
        return Ok(());
    }
    if unsafe { libc::geteuid() } == 0 {
        return uninstall();
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "tunlion".into());
    ui::say(&format!(
        "  Removing the network helper runs, as root: launchctl bootout system/{LABEL}, then deletes \
         {PLIST}, {BINARY} and {SOCKET}."
    ));
    if !agreed(caps, "remove the network helper") {
        bail!(
            "the network helper was not removed{}. Run: sudo {} utun-helper uninstall",
            if caps.interactive { "" } else { " (non-interactive; pass --yes)" },
            exe.display()
        );
    }
    sudo(caps, &["uninstall"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plist_runs_the_root_copy_for_one_uid() {
        let p = plist(501);
        let args = p.split("<array>").nth(1).unwrap().split("</array>").next().unwrap();
        assert_eq!(
            args,
            format!(
                "<string>{BINARY}</string><string>utun-helper</string><string>serve</string>\
                 <string>--owner-uid</string><string>501</string>"
            )
        );
        assert!(p.contains(&format!("<key>Label</key><string>{LABEL}</string>")));
        assert!(BINARY.starts_with("/Library/PrivilegedHelperTools/"));
        assert!(PLIST.starts_with("/Library/LaunchDaemons/"));
    }

    #[test]
    fn the_plan_names_every_root_step_and_the_command() {
        let plan = plan(Path::new("/opt/tunlion"), 501).join("\n");
        for needle in [BINARY, PLIST, SOCKET, "codesign --sign -", "launchctl bootstrap system", "uid 501 only"] {
            assert!(plan.contains(needle), "{needle} missing from:\n{plan}");
        }
        assert!(plan.contains("sudo /opt/tunlion utun-helper install --owner-uid 501"), "{plan}");
    }
}
