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
use std::time::Instant;

use super::helper_serves::{installed_helper_serves, LoadedHelper};

use filament_peerloop::l3::tun::utun_helper::{installed, launchd_sockets, BINARY, LABEL, PLIST, SOCKET};
use tunlion_access::Prefix;

/// The helper's stderr, written by launchd.
const LOG: &str = "/var/log/autumated.tunlion.utun-helper.log";

use crate::{ui, UiCapability};

/// `tunlion utun-helper serve|install --owner-uid <uid> [--protocol <n>]
/// [--allow-route <prefix>]... [--allow-exit]` and `utun-helper uninstall`.
pub(crate) fn main(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args.as_slice() {
        ["serve", rest @ ..] => {
            options(rest).and_then(|o| filament_peerloop::l3::tun::utun_helper::serve(o.owner, o.allow, o.exits))
        }
        ["install", rest @ ..] => options(rest).and_then(|o| install(o.owner, &o.allow, o.exits)),
        ["uninstall"] => uninstall(),
        _ => Err(anyhow::anyhow!(
            "usage: tunlion utun-helper serve|install --owner-uid <uid> [--allow-route <prefix>]... [--allow-exit] | uninstall"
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
    /// The installer allowed exit nodes: the helper may send all internet
    /// traffic into a session's utun (`exit on`). Root-owned, in the plist.
    exits: bool,
}

/// `--owner-uid <uid>` (required, not root), `--allow-route <prefix>`
/// (repeatable: public prefixes the helper may route), `--protocol <n>` (the
/// helper protocol it was installed with, recorded for staleness checks),
/// `--allow-exit` (no value: exit nodes are allowed). Strict: nothing else.
fn options(args: &[&str]) -> Result<Options> {
    let (mut owner, mut allow, mut exits) = (None, Vec::new(), false);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if *flag == "--allow-exit" {
            exits = true;
            continue;
        }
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
    Ok(Options { owner: owner.ok_or_else(|| anyhow::anyhow!("--owner-uid is required"))?, allow, exits })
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

/// What to tell the person about an installed helper's plist: its protocol
/// ([`protocol_note`]), else a refresh when it was installed without exit
/// nodes allowed (a hand-run install, or a protocol 5 build before the
/// opt-in), which `up --install` then reinstalls with them. Pure.
fn plist_note(plist_text: Option<&str>) -> Option<String> {
    protocol_note(plist_text.and_then(protocol_in)).or_else(|| {
        (!plist_text.is_some_and(|t| t.contains("<string>--allow-exit</string>"))).then(|| {
            "the network helper was installed without exit nodes allowed; refresh it: tunlion up --install".to_string()
        })
    })
}

/// When the installed helper needs a refresh: what to tell the person.
pub(crate) fn stale_note() -> Option<String> {
    if !installed() {
        return None;
    }
    plist_note(std::fs::read_to_string(PLIST).ok().as_deref())
}

/// The LaunchDaemon. Pure, so the exact text is tested.
pub(crate) fn plist(owner: u32, protocol: u32, allow: &[Prefix], exits: bool) -> String {
    let mut args = format!(
        "<string>{BINARY}</string><string>utun-helper</string><string>serve</string>\
         <string>--owner-uid</string><string>{owner}</string><string>--protocol</string><string>{protocol}</string>"
    );
    for p in allow {
        args.push_str(&format!("<string>--allow-route</string><string>{p}</string>"));
    }
    if exits {
        args.push_str("<string>--allow-exit</string>");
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
{sockets}  <key>StandardErrorPath</key><string>{LOG}</string>
</dict>
</plist>
"#,
        sockets = launchd_sockets(owner)
    )
}

/// The command a person (or CI) runs to install it by hand.
/// With exit nodes allowed, as `up --install` installs it ([`plan`] says so).
fn install_command(exe: &Path, owner: u32) -> String {
    format!("sudo {} utun-helper install --owner-uid {owner} --allow-exit", exe.display())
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
             --allow-route <prefix> at install. It is installed with exit nodes allowed \
             (--allow-exit): while this Mac uses an exit node its owner granted, the helper \
             sends all internet traffic into the utun (0.0.0.0/1 and 128.0.0.0/1, and the \
             IPv6 halves when the exit serves IPv6) and keeps the addresses the daemon itself \
             needs on your gateway, until the session ends. It holds no keys. `tunlion uninstall` removes it."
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
fn install(owner: u32, allow: &[Prefix], exits: bool) -> Result<()> {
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
    std::fs::write(PLIST, plist(owner, PROTOCOL, allow, exits))?;
    chown_root(PLIST)?;
    std::fs::set_permissions(PLIST, std::fs::Permissions::from_mode(0o644))?;
    // A socket a protocol 3 helper bound itself must not stand where launchd
    // binds the new one.
    let _ = std::fs::remove_file(SOCKET);
    // Listen for the helper's word before loading it, so no post is missed.
    let mut loaded = Loaded::expect()?;
    crate::platform::launchd::replace("system", LABEL, PLIST).map_err(anyhow::Error::msg)?;
    // `bootstrap` returns before launchd creates the socket: the helper
    // answering on it decides, within launchd's own bound.
    let deadline = Instant::now() + crate::platform::launchd::GONE_WITHIN;
    installed_helper_serves(&mut loaded, deadline).map_err(|why| anyhow::anyhow!("loaded {PLIST}, but {why}; see {LOG}"))?;
    crate::render::utun_helper_installed(BINARY, owner, SOCKET);
    Ok(())
}

/// The helper launchd just loaded, on this Mac: the posts of
/// [`filament_peerloop::l3::tun::utun_helper::SERVING_NOTE`], its socket and
/// its log.
struct Loaded {
    posts: std::sync::mpsc::Receiver<()>,
    /// The log's length before the load: what the helper writes after it is
    /// this helper's.
    log_from: u64,
}

impl Loaded {
    fn expect() -> Result<Self> {
        let (tx, posts) = std::sync::mpsc::channel();
        filament_peerloop::l3::tun::utun_helper::watch_serving(move || tx.send(()).is_ok())?;
        let log_from = std::fs::metadata(LOG).map(|m| m.len()).unwrap_or(0);
        Ok(Self { posts, log_from })
    }
}

impl LoadedHelper for Loaded {
    fn posted(&mut self, deadline: Instant) -> bool {
        self.posts.recv_timeout(deadline.saturating_duration_since(Instant::now())).is_ok()
    }

    fn answer(&mut self, deadline: Instant) -> std::result::Result<String, String> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the install bound passed".into());
        }
        filament_peerloop::l3::tun::utun_helper::first_answer(left)
    }

    fn last_words(&mut self) -> Option<String> {
        let text = std::fs::read(LOG).ok()?;
        // A log shorter than before was replaced: all of it is this helper's.
        let new = text.get(self.log_from as usize..).unwrap_or(&text[..]);
        String::from_utf8_lossy(new).lines().rev().map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
    }
}

/// Root: unload and delete everything `install` created.
fn uninstall() -> Result<()> {
    require_root()?;
    crate::platform::launchd::unload(&format!("system/{LABEL}")).map_err(anyhow::Error::msg)?;
    // The helper removes its DNS keys on SIGTERM; remove them here as well
    // (removing an absent key is not an error), so none outlives it.
    if let Err(e) = filament_peerloop::l3::tun::utun_helper::apply_dns(None) {
        crate::render::utun_helper_dns_cleanup_failed(&e);
    }
    let stale = format!("{BINARY}.new");
    for p in [PLIST, BINARY, SOCKET, LOG, stale.as_str()] {
        match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => bail!("remove {p}: {e}"),
            _ => {}
        }
    }
    crate::render::line("network helper removed");
    Ok(())
}

/// Run `exe utun-helper <args>` through sudo (see [`sudo_status`]).
fn sudo(caps: &UiCapability, args: &[&str]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let mut all: Vec<&std::ffi::OsStr> = vec![exe.as_os_str(), "utun-helper".as_ref()];
    all.extend(args.iter().map(std::ffi::OsStr::new));
    let status = sudo_status(caps, &all)?;
    if !status.success() {
        bail!("sudo {} utun-helper {} failed", exe.display(), args.join(" "));
    }
    Ok(())
}

/// The one privileged runner on macOS: `argv` through sudo, prompting at a
/// terminal and with `-n` (never prompting) otherwise. Returns the exit
/// status so a caller can tell which answers it accepts.
pub(super) fn sudo_status(caps: &UiCapability, argv: &[&std::ffi::OsStr]) -> Result<std::process::ExitStatus> {
    let (sudo, flags) = sudo_prefix(caps).split_first().expect("sudo");
    crate::platform::command(sudo).args(flags).args(argv).status().context("exec sudo")
}

/// The command prefix [`sudo_status`] runs under, for a caller that runs its
/// own command through it (`launchd::unload_elevated`).
pub(super) fn sudo_prefix(caps: &UiCapability) -> &'static [&'static str] {
    if caps.interactive { &["/usr/bin/sudo"] } else { &["/usr/bin/sudo", "-n"] }
}

/// Should this run go ahead? Asked at a terminal; `--yes` answers it; a
/// non-interactive run without `--yes` only reports.
pub(super) fn agreed(caps: &UiCapability, action: &str) -> bool {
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
                crate::render::line("  network helper: installed (kernel overlay)");
                return;
            }
            Some(note) => crate::render::utun_helper_warn_note(&note),
        }
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "tunlion".into());
    let owner = unsafe { libc::getuid() };
    for line in plan(&exe, owner) {
        crate::render::indented_line(&line);
    }
    // A reinstall keeps the allowlist the installer chose last time.
    let kept = installed_allow();
    if !agreed(caps, "install the network helper") {
        crate::render::utun_helper_not_installed(caps.interactive, &install_command(&exe, owner));
        return;
    }
    let owner_arg = owner.to_string();
    // `up --install` installs with exit nodes allowed (the plan says so).
    let mut args = vec!["install".to_string(), "--owner-uid".into(), owner_arg, "--allow-exit".into()];
    for p in kept {
        args.push("--allow-route".into());
        args.push(p);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match sudo(caps, &args) {
        Ok(()) => crate::render::utun_helper_offer_installed(),
        Err(e) => crate::render::utun_helper_offer_failed(&e, &install_command(&exe, owner)),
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
    crate::render::utun_helper_removing(LABEL, PLIST, BINARY, SOCKET, LOG);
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
        let ours = plist(501, PROTOCOL, &[], true);
        assert_eq!(protocol_in(&ours), Some(PROTOCOL));
        assert_eq!(protocol_note(protocol_in(&ours)), None, "same protocol, any build: no nag");
        let older = plist(501, PROTOCOL - 1, &[], true);
        let note = protocol_note(protocol_in(&older)).unwrap();
        assert!(note.contains(&format!("protocol {}", PROTOCOL - 1)) && note.contains("tunlion up --install"), "{note}");
        // A helper installed with a build stamp instead of a protocol.
        let stamped = ours.replace(&format!("--protocol</string><string>{PROTOCOL}"), "--build</string><string>0.9.4+abc1234");
        assert_eq!(protocol_in(&stamped), None);
        assert!(protocol_note(None).unwrap().contains("predates"));
        // `serve` takes the recorded protocol and nothing malformed.
        assert!(options(&["--owner-uid", "501", "--protocol", "2"]).is_ok());
        assert!(options(&["--owner-uid", "501", "--protocol", "two"]).is_err());
        assert!(options(&["--owner-uid", "501", "--build", "0.9.4+abc"]).is_err());
    }

    /// A current-protocol helper installed without `--allow-exit` is stale,
    /// so `up --install` reinstalls it rather than saying it is installed
    /// while the helper refuses every exit with "refresh it".
    #[test]
    fn a_helper_without_exit_nodes_asks_for_a_refresh() {
        assert_eq!(plist_note(Some(&plist(501, PROTOCOL, &[], true))), None);
        let without = plist_note(Some(&plist(501, PROTOCOL, &[], false))).expect("stale without exits");
        assert!(without.contains("without exit nodes") && without.contains("tunlion up --install"), "{without}");
        let older = plist_note(Some(&plist(501, PROTOCOL - 1, &[], false))).unwrap();
        assert!(older.contains(&format!("protocol {}", PROTOCOL - 1)), "the protocol note comes first: {older}");
        assert!(plist_note(None).is_some(), "an unreadable plist asks for a refresh");
    }

    #[test]
    fn the_plist_runs_the_root_copy_for_one_uid() {
        let allow = [p("203.0.113.0/24")];
        let text = plist(501, 2, &allow, true);
        let args = text.split("<array>").nth(1).unwrap().split("</array>").next().unwrap();
        assert_eq!(
            args,
            format!(
                "<string>{BINARY}</string><string>utun-helper</string><string>serve</string>\
                 <string>--owner-uid</string><string>501</string><string>--protocol</string>\
                 <string>2</string><string>--allow-route</string><string>203.0.113.0/24</string>\
                 <string>--allow-exit</string>"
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
        assert_eq!((o.owner, o.allow, o.exits), (501, allow.to_vec(), true));
        let without = plist(501, 2, &allow, false);
        assert!(!without.contains("--allow-exit"), "exits are recorded only when allowed");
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
        assert!(!options(&["--owner-uid", "501"]).unwrap().exits, "exit nodes are off unless the installer allows them");
        assert!(options(&["--allow-exit", "--owner-uid", "501"]).unwrap().exits);
    }

    #[test]
    fn the_plan_names_every_root_step_and_the_command() {
        let plan = plan(Path::new("/opt/tunlion"), 501).join("\n");
        for needle in [BINARY, PLIST, SOCKET, "codesign --sign -", "launchctl bootstrap system", "uid 501 only", "--allow-exit", "all internet traffic"] {
            assert!(plan.contains(needle), "{needle} missing from:\n{plan}");
        }
        assert!(plan.contains("sudo /opt/tunlion utun-helper install --owner-uid 501 --allow-exit"), "{plan}");
        // The printed command installs what `up --install` does: its options
        // parse to exit nodes allowed.
        let cmd = install_command(Path::new("/opt/tunlion"), 501);
        let words: Vec<&str> = cmd.split(' ').skip(4).collect();
        assert!(options(&words).unwrap().exits, "{cmd}");
    }
}
