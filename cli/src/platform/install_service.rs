//! Installing tunlion as a managed service. It lives in `platform/`: the
//! branch between systemd and the rest is a platform fact, not a caller's.
//!
//! Two platform halves of one function, both present so the CLI compiles
//! everywhere: the Linux half writes and enables a systemd unit (and refuses
//! loudly rather than guessing when it cannot elevate), and the non-Linux half
//! is a stub that prints the commands to run by hand. The `#[cfg]` attributes
//! and both doc comments travelled with their functions unchanged.
//!
//! No test hooks beyond the one unit test, no spawned tasks, and no back-edges
//! into `main.rs`.
#[cfg(not(target_os = "linux"))]
use super as platform;
#[cfg(target_os = "linux")]
use crate::ui;
use anyhow::Result;
#[cfg(not(target_os = "linux"))]
use anyhow::bail;

/// Write `content` to `path` as root: piped to `tee` under sudo (or directly
/// when already root), with no staging file another user could swap.
#[cfg(target_os = "linux")]
fn write_root_file(am_root: bool, path: &str, content: &str) -> bool {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = if am_root {
        crate::platform::command("tee")
    } else {
        let mut c = crate::platform::command("sudo");
        c.arg("tee");
        c
    };
    match cmd.arg(path).stdin(Stdio::piped()).stdout(Stdio::null()).spawn() {
        Ok(mut child) => {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(content.as_bytes());
                // si drops here, closing stdin so tee finalizes the file.
            }
            child.wait().map(|s| s.success()).unwrap_or(false)
        }
        Err(_) => false,
    }
}

/// May this run write a root file now? Root may. A run whose sudo has
/// already been answered (the system installer, right after it wrote the unit
/// file through sudo) may. Otherwise only with a terminal for sudo's prompt:
/// plain `up` never waits on a prompt nobody can answer. Pure.
#[cfg(target_os = "linux")]
pub(crate) fn may_write_as_root(am_root: bool, terminal: bool, sudo_answered: bool) -> bool {
    am_root || sudo_answered || terminal
}

/// The systemd-resolved polkit rule for `user`, written through the same
/// root-file path as the system installer. Returns true when the rule is in
/// place. `sudo_answered`: this run already wrote a root file through sudo
/// ([`may_write_as_root`]).
#[cfg(target_os = "linux")]
pub(crate) fn ensure_resolved_polkit_rule_for(user: &str, sudo_answered: bool) -> bool {
    use std::io::IsTerminal as _;
    let path = crate::platform::POLKIT_RESOLVED_RULE_PATH;
    let want = crate::platform::polkit_resolved_rule(user);
    if std::fs::read_to_string(path).ok().as_deref() == Some(want.as_str()) {
        return true;
    }
    if !std::path::Path::new(path).parent().is_some_and(std::path::Path::is_dir) {
        return false;
    }
    let am_root = unsafe { libc::geteuid() } == 0;
    if !may_write_as_root(am_root, std::io::stdin().is_terminal(), sudo_answered) {
        return false;
    }
    if !write_root_file(am_root, path, &want) {
        return false;
    }
    let mut cmd = if am_root {
        crate::platform::command("chmod")
    } else {
        let mut c = crate::platform::command("sudo");
        c.arg("chmod");
        c
    };
    let _ = cmd
        .args(["644", path])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    true
}

/// The polkit rule for the current user, or true when root needs none.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_resolved_polkit_rule() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    crate::platform::current_username().is_some_and(|u| ensure_resolved_polkit_rule_for(&u, false))
}

/// The steps that put an installed unit into effect, in order. The last is a
/// `restart`, not `enable --now`: `enable --now` leaves a unit that is already
/// running on the config it started with, so an upgrade would keep the old
/// unit and the old polkit state until the next reboot. Restart also starts a
/// stopped unit.
#[cfg(target_os = "linux")]
pub(crate) const SYSTEM_ACTIVATE: [&[&str]; 3] = [
    &["systemctl", "daemon-reload"],
    &["systemctl", "enable", crate::platform::SYSTEMD_UNIT],
    &["systemctl", "restart", crate::platform::SYSTEMD_UNIT],
];

/// Install a SYSTEM systemd unit that receives CAP_NET_ADMIN from systemd
/// (`AmbientCapabilities`), so the overlay's kernel TUN needs NO file capability on
/// the binary. That is what kills the recurring sudo: a file cap is lost when
/// `tunlion update` replaces the binary, but an ambient cap is granted afresh by
/// systemd on every (re)start, so updates never need `setcap` (hence never a
/// password). Writes `/etc/systemd/system/tunlion.service`, drops any stale file
/// cap, retires a pre-existing --user service, and enables it, using ONE `sudo` for
/// the privileged steps (a single interactive prompt, NOT a per-update one). If it
/// cannot elevate, it prints the exact unit + commands to run by hand.
///
/// `argv` is the daemon's argument list (`["up", ...]`, built by
/// `up_logs::DaemonOpts::daemon_argv`), so every `up` flag the user gave
/// reaches the unit, quoted for systemd, not just the shell posture.
#[cfg(target_os = "linux")]
pub(crate) fn install_system_service(argv: &[String]) -> Result<()> {
    let exe_path = std::env::current_exe()?;
    let exe = exe_path.display().to_string();
    let user = crate::platform::current_username().unwrap_or_else(|| "root".into());
    let lend = crate::platform::lend_from_argv(argv);
    let posture = crate::platform::service_posture(&user, &lend);
    let home = match &posture {
        crate::platform::Posture::Account(a) if *a == user => std::env::var("HOME").unwrap_or_else(|_| format!("/home/{user}")),
        crate::platform::Posture::Account(a) => format!("/home/{a}"),
        crate::platform::Posture::Root => "/root".to_string(),
    };
    ui::say(&format!("  {}", crate::platform::posture_words(&posture, &lend)));

    let exec_start = crate::platform::systemd_exec_start(&exe_path, argv);

    let unit = crate::platform::systemd_system_unit(&posture, &home, &exec_start);
    // The unit file, and every systemctl/journalctl/sudoers reference below,
    // name crate::platform::SYSTEMD_UNIT (`tunlion`).
    let unit_path = "/etc/systemd/system/tunlion.service";
    let am_root = unsafe { libc::geteuid() } == 0;
    // Run a privileged command, using sudo only when not already root.
    let run_priv = |args: &[&str]| -> bool {
        let mut cmd = if am_root {
            crate::platform::command(args[0])
        } else {
            let mut c = crate::platform::command("sudo");
            c.arg(args[0]);
            c
        };
        cmd.args(&args[1..])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };

    crate::render::service_installing(unit_path, am_root);
    // Write the unit as root by PIPING it to `tee` under the privileged runner.
    // Deliberately NO on-disk staging: a predictable, world-writable temp file
    // (e.g. /tmp/tunlion.service.tmp) is a TOCTOU - another local user could
    // swap or symlink it between our write and the privileged copy, yielding an
    // attacker-controlled ROOT-owned systemd unit (root code execution). Piping to
    // `tee` has no intermediary to race; sudo still reads its password from the tty,
    // not our stdin, so the small unit content flows to tee uncontended.
    let wrote = write_root_file(am_root, unit_path, &unit);
    if wrote {
        // tee creates with the (root) umask; pin the mode explicitly.
        let _ = run_priv(&["chmod", "644", unit_path]);
    }
    if !wrote {
        crate::render::service_manual_install(unit_path, &unit, &exe);
        anyhow::bail!("the system service was not installed (could not write {unit_path})");
    }
    // Drop any stale file cap (ambient replaces it; keeps updates clean); retire a
    // pre-existing --user service so the two don't fight over the mesh. Best-effort.
    let _ = run_priv(&["setcap", "-r", &exe]);
    let _ = crate::platform::command("systemctl")
        .args(["--user", "disable", "--now", crate::platform::SYSTEMD_UNIT])
        .status();
    // systemd-resolved takes link DNS changes from a non-root caller only with
    // polkit's say-so: the one rule that gives THIS user the four resolve1
    // actions, so the unit that runs as the user can register device names.
    // Written BEFORE the unit (re)starts, so the daemon's first registration
    // already finds it.
    // (A root service needs no rule.)
    let runs_as = match &posture {
        crate::platform::Posture::Account(a) => Some(a.clone()),
        crate::platform::Posture::Root => None,
    };
    let wrote_polkit = match &runs_as {
        // The unit file just went in through the same sudo: no terminal is
        // needed to answer it again (a non-interactive install wrote the unit
        // and then skipped the rule, so the service could not register names).
        Some(a) => ensure_resolved_polkit_rule_for(a, wrote),
        None => true,
    };
    if !wrote_polkit {
        ui::say(&format!("  (could not write {}: device names will not resolve system-wide)", crate::platform::POLKIT_RESOLVED_RULE_PATH));
    }
    let enabled = SYSTEM_ACTIVATE.iter().all(|step| run_priv(step));
    if enabled {
        crate::render::service_enabled();
    } else {
        // Not "installed": the unit is on disk but nothing runs it. Say what
        // failed and stop, so the exit code tells a script the same thing.
        crate::render::service_enable_failed();
        anyhow::bail!(
            "the system service is not running; enable it by hand: sudo systemctl daemon-reload && sudo systemctl enable --now tunlion"
        );
    }

    // Belt-and-suspenders: a NOPASSWD sudoers drop-in scoped to JUST restarting this
    // one service, so any fallback `sudo systemctl restart tunlion` (e.g. when the
    // reload op is unavailable) is password-free too. Written the same TOCTOU-safe
    // way (piped to tee, no world-writable staging), mode 0440, and validated with
    // visudo - a malformed sudoers drop-in must NEVER be left in place, so it is
    // removed if it does not parse.
    let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .copied()
        .unwrap_or("/usr/bin/systemctl");
    // Named after the unit, so it never collides with another tool's drop-in.
    let sudoers_path = "/etc/sudoers.d/tunlion";
    let sudoers = format!(
        "{user} ALL=(root) NOPASSWD: {systemctl} restart {unit}, {systemctl} daemon-reload\n",
        unit = crate::platform::SYSTEMD_UNIT,
    );
    let wrote_sudoers = write_root_file(am_root, sudoers_path, &sudoers);
    if wrote_sudoers {
        let _ = run_priv(&["chmod", "0440", sudoers_path]);
        if run_priv(&["visudo", "-cf", sudoers_path]) {
            crate::render::service_sudoers_ok(&user);
        } else {
            let _ = run_priv(&["rm", "-f", sudoers_path]);
            crate::render::service_sudoers_skipped();
        }
    }
    Ok(())
}

/// No system tier off Linux: refused before asking for elevation. macOS needs
/// none (a root LaunchDaemon would be a second identity, and the user service
/// already has the kernel overlay through the network helper); elsewhere
/// there is no working one yet. [`platform::ServiceHost::system_tier`] decides.
#[cfg(not(target_os = "linux"))]
pub(crate) fn install_system_service(argv: &[String]) -> Result<()> {
    let _ = argv;
    let host = platform::ServiceHost::detect();
    if host.system_tier() == platform::SystemTier::NotNeeded {
        bail!("{}", crate::render::system_tier_not_needed());
    }
    let hint = host.install_instructions();
    bail!("--install --system is not supported on this platform. {hint}");
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn install_ends_in_a_restart_so_a_running_unit_takes_the_new_config() {
        let last = SYSTEM_ACTIVATE.last().unwrap();
        assert_eq!(last[1], "restart");
        assert!(SYSTEM_ACTIVATE.iter().all(|s| !s.contains(&"--now")), "enable --now leaves a running unit on the old config");
        assert_eq!(SYSTEM_ACTIVATE[0][1], "daemon-reload");
    }

    /// `up --install --system` with no terminal (CI, a provisioning script)
    /// wrote the unit through sudo and then skipped the resolved polkit rule,
    /// so the service could never register device names. The rule follows the
    /// unit: an answered sudo is enough. Plain `up` still never prompts blind.
    #[test]
    fn an_install_that_wrote_the_unit_also_writes_the_rule_without_a_terminal() {
        assert!(may_write_as_root(false, false, true), "the installer's sudo is already answered");
        assert!(!may_write_as_root(false, false, false), "plain up with no terminal never prompts");
        assert!(may_write_as_root(false, true, false) && may_write_as_root(true, false, false));
    }
}
