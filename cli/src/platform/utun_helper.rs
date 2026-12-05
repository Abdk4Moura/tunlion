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
use tunlion_access::Prefix;

/// The helper's stderr, written by launchd.
const LOG: &str = "/var/log/autumated.tunlion.utun-helper.log";

use crate::{ui, UiCapability};

/// `tunlion utun-helper serve|install --owner-uid <uid> [--protocol <n>]
/// [--allow-route <prefix>]...` and `utun-helper uninstall`.
pub(crate) fn main(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args.as_slice() {
        ["serve", rest @ ..] => {
            options(rest).and_then(|o| filament_peerloop::l3::tun::utun_helper::serve(o.owner, o.allow))
        }
        ["install", rest @ ..] => options(rest).and_then(|o| install(o.owner, &o.allow)),
        ["uninstall"] => uninstall(),
        _ => Err(anyhow::anyhow!(
            "usage: tunlion utun-helper serve|install --owner-uid <uid> [--allow-route <prefix>]... | uninstall"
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

struct Options {
    owner: u32,
    allow: Vec<Prefix>,
}

/// `--owner-uid <uid>` (required, not root), `--allow-route <prefix>`
/// (repeatable: public prefixes the helper may route), `--protocol <n>` (the
/// helper protocol it was installed with, recorded for staleness checks).
/// Strict: nothing else.
fn options(args: &[&str]) -> Result<Options> {
    let (mut owner, mut allow) = (None, Vec::new());
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let v = it.next().ok_or_else(|| anyhow::anyhow!("{flag} needs a value"))?;
        match *flag {
            "--owner-uid" => owner = Some(v.parse::<u32>().ok().filter(|u| *u != 0).ok_or_else(|| anyhow::anyhow!("--owner-uid must be a non-root uid"))?),
            "--allow-route" => {
                let p: Prefix = v.parse().map_err(|e: String| anyhow::anyhow!(e))?;
                let min = if p.addr.is_ipv4() { 8 } else { 16 };
                if p.len < min {
                    bail!("--allow-route {p}: wider than /{min}");
                }
                allow.push(p);
            }
            "--protocol" => {
                v.parse::<u32>().map_err(|_| anyhow::anyhow!("--protocol must be a number"))?;
            }
            other => bail!("unknown option {other}"),
        }
    }
    Ok(Options { owner: owner.ok_or_else(|| anyhow::anyhow!("--owner-uid is required"))?, allow })
}

use filament_peerloop::l3::tun::utun_helper::PROTOCOL;

/// The helper protocol recorded in a plist, if any (a helper installed before
/// protocols were recorded has none). Pure.
fn protocol_in(plist_text: &str) -> Option<u32> {
    let rest = plist_text.split("<string>--protocol</string><string>").nth(1)?;
    rest.split("</string>").next()?.parse().ok()
}

/// The `--allow-route` prefixes in the installed plist.
fn installed_allow() -> Vec<String> {
    let text = std::fs::read_to_string(PLIST).unwrap_or_default();
    text.split("<string>--allow-route</string><string>")
        .skip(1)
        .filter_map(|r| r.split("</string>").next().map(str::to_string))
        .collect()
}

/// What to tell the person about an installed helper's protocol: nothing when
/// it is ours, whatever build installed it; a refresh when it differs. Pure.
fn protocol_note(installed: Option<u32>) -> Option<String> {
    match installed {
        Some(p) if p == PROTOCOL => None,
        Some(p) => Some(format!("the network helper speaks protocol {p}, this tunlion needs {PROTOCOL}; refresh it: tunlion up --install")),
        None => Some(format!("the network helper predates protocol {PROTOCOL}; refresh it: tunlion up --install")),
    }
}

/// When the installed helper speaks another protocol: what to tell the person.
pub(crate) fn stale_note() -> Option<String> {
    if !installed() {
        return None;
    }
    protocol_note(std::fs::read_to_string(PLIST).ok().as_deref().and_then(protocol_in))
}

/// The LaunchDaemon. Pure, so the exact text is tested.
pub(crate) fn plist(owner: u32, protocol: u32, allow: &[Prefix]) -> String {
    let mut args = format!(
        "<string>{BINARY}</string><string>utun-helper</string><string>serve</string>\
         <string>--owner-uid</string><string>{owner}</string><string>--protocol</string><string>{protocol}</string>"
    );
    for p in allow {
        args.push_str(&format!("<string>--allow-route</string><string>{p}</string>"));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>{args}</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>{LOG}</string>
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
        "The network helper gives this Mac a kernel overlay (every app reaches devices by name) \
         while the daemon runs as you. Installing it runs, as root:"
            .into(),
        format!(
            "  1. copy {} to {BINARY} (root:wheel, 0755) and sign it ad-hoc (codesign --sign -)",
            exe.display()
        ),
        format!("  2. write {PLIST} and load it (launchctl bootstrap system)"),
        format!(
            "It listens on {SOCKET} for uid {owner} only (any process of that uid can use it), \
             serves one session at a time, creates the utun, sets its overlay addresses, and \
             routes only the overlay and private space (10/8, 172.16/12, 192.168/16, 100.64/10, \
             fc00::/7) that no other route already covers. Public prefixes need \
             --allow-route <prefix> at install. It holds no keys. `tunlion uninstall` removes it."
        ),
        "The kernel overlay is machine-wide, as on Linux: other local users' apps reach the mesh \
         as this device. If this account is deleted, uninstall the helper first, or a new \
         account given the same uid inherits it."
            .into(),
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
fn install(owner: u32, allow: &[Prefix]) -> Result<()> {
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
    std::fs::write(PLIST, plist(owner, PROTOCOL, allow))?;
    chown_root(PLIST)?;
    std::fs::set_permissions(PLIST, std::fs::Permissions::from_mode(0o644))?;
    let _ = run("/bin/launchctl", &["bootout", &format!("system/{LABEL}")]);
    // A socket left by the previous helper must not count as the new one up.
    let _ = std::fs::remove_file(SOCKET);
    run("/bin/launchctl", &["bootstrap", "system", PLIST])?;
    for _ in 0..50 {
        if Path::new(SOCKET).exists() {
            ui::say(&format!("network helper installed: {BINARY}, serving uid {owner} on {SOCKET}"));
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    bail!("loaded {PLIST}, but {SOCKET} did not appear; see {LOG}")
}

/// Root: unload and delete everything `install` created.
fn uninstall() -> Result<()> {
    require_root()?;
    let _ = run("/bin/launchctl", &["bootout", &format!("system/{LABEL}")]);
    // The helper removes its DNS keys on SIGTERM; remove them here as well
    // (removing an absent key is not an error), so none outlives it.
    if let Err(e) = filament_peerloop::l3::tun::utun_helper::apply_dns(None) {
        ui::say(&format!("  could not remove the helper's DNS keys: {e:#}"));
    }
    let stale = format!("{BINARY}.new");
    for p in [PLIST, BINARY, SOCKET, LOG, stale.as_str()] {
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
        match stale_note() {
            None => {
                ui::say("  network helper: installed (kernel overlay)");
                return;
            }
            Some(note) => ui::say(&format!("  {} {note}", ui::paint(ui::Tone::Warn, "!"))),
        }
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "tunlion".into());
    let owner = unsafe { libc::getuid() };
    for line in plan(&exe, owner) {
        ui::say(&format!("  {line}"));
    }
    // A reinstall keeps the allowlist the installer chose last time.
    let kept = installed_allow();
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
    let mut args = vec!["install".to_string(), "--owner-uid".into(), owner_arg];
    for p in kept {
        args.push("--allow-route".into());
        args.push(p);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match sudo(caps, &args) {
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
         {PLIST}, {BINARY}, {SOCKET} and {LOG}."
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

    /// Another build on the same protocol: no refresh asked. Another
    /// protocol, or a helper from before protocols were recorded: refresh.
    #[test]
    fn only_a_protocol_change_asks_for_a_refresh() {
        let ours = plist(501, PROTOCOL, &[]);
        assert_eq!(protocol_in(&ours), Some(PROTOCOL));
        assert_eq!(protocol_note(protocol_in(&ours)), None, "same protocol, any build: no nag");
        let older = plist(501, PROTOCOL - 1, &[]);
        let note = protocol_note(protocol_in(&older)).unwrap();
        assert!(note.contains(&format!("protocol {}", PROTOCOL - 1)) && note.contains("tunlion up --install"), "{note}");
        // A helper installed with a build stamp instead of a protocol.
        let stamped = ours.replace("--protocol</string><string>2", "--build</string><string>0.9.4+abc1234");
        assert_eq!(protocol_in(&stamped), None);
        assert!(protocol_note(None).unwrap().contains("predates"));
        // `serve` takes the recorded protocol and nothing malformed.
        assert!(options(&["--owner-uid", "501", "--protocol", "2"]).is_ok());
        assert!(options(&["--owner-uid", "501", "--protocol", "two"]).is_err());
        assert!(options(&["--owner-uid", "501", "--build", "0.9.4+abc"]).is_err());
    }

    #[test]
    fn the_plist_runs_the_root_copy_for_one_uid() {
        let allow = [p("203.0.113.0/24")];
        let text = plist(501, 2, &allow);
        let args = text.split("<array>").nth(1).unwrap().split("</array>").next().unwrap();
        assert_eq!(
            args,
            format!(
                "<string>{BINARY}</string><string>utun-helper</string><string>serve</string>\
                 <string>--owner-uid</string><string>501</string><string>--protocol</string>\
                 <string>2</string><string>--allow-route</string><string>203.0.113.0/24</string>"
            )
        );
        assert!(text.contains(&format!("<key>Label</key><string>{LABEL}</string>")));
        assert!(BINARY.starts_with("/Library/PrivilegedHelperTools/"));
        assert!(PLIST.starts_with("/Library/LaunchDaemons/"));
        // What `serve` is started with parses back to the same policy.
        let words: Vec<&str> = args
            .split("<string>")
            .filter_map(|w| w.split("</string>").next())
            .filter(|w| !w.is_empty())
            .skip(3)
            .collect();
        let o = options(&words).expect("the plist's own arguments parse");
        assert_eq!((o.owner, o.allow), (501, allow.to_vec()));
    }

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn options_are_strict() {
        assert!(options(&["--owner-uid", "0"]).is_err(), "never root");
        assert!(options(&[]).is_err(), "owner required");
        assert!(options(&["--owner-uid", "501", "--allow-route", "0.0.0.0/0"]).is_err());
        assert!(options(&["--owner-uid", "501", "--allow-route", "1.0.0.0/7"]).is_err());
        assert!(options(&["--owner-uid", "501", "--allow-route"]).is_err());
        assert!(options(&["--owner-uid", "501", "--interface", "en0"]).is_err());
        assert!(options(&["--owner-uid", "501", "--allow-route", "2001:db8::/32"]).is_ok());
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
