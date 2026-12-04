//! Installing tunlion as a managed service, lifted out of `main.rs`.
//!
//! Two platform halves of one function, both present so the CLI compiles
//! everywhere: the Linux half writes and enables a systemd unit (and refuses
//! loudly rather than guessing when it cannot elevate), and the non-Linux half
//! is a stub that prints the commands to run by hand. The `#[cfg]` attributes
//! and both doc comments travelled with their functions unchanged.
//!
//! Measured: no cfg beyond that pair, no test hooks, no spawned tasks, and no
//! back-edges into `main.rs` -- this module depends only on `ui`, `platform`,
//! `anyhow` and std.
#[cfg(not(target_os = "linux"))]
use crate::platform;
#[cfg(target_os = "linux")]
use crate::ui;
use anyhow::Result;
#[cfg(not(target_os = "linux"))]
use anyhow::bail;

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
    let home = std::env::var("HOME").unwrap_or_else(|_| format!("/home/{user}"));

    let exec_start = crate::platform::systemd_exec_start(&exe_path, argv);

    let unit = crate::platform::systemd_system_unit(&user, &home, &exec_start);
    // The unit file, and every systemctl/journalctl/sudoers reference below,
    // name crate::platform::SYSTEMD_UNIT (`tunlion`).
    let unit_path = "/etc/systemd/system/tunlion.service";
    let am_root = unsafe { libc::geteuid() } == 0;
    let run_priv = |args: &[&str]| run_priv(am_root, args);
    let write_priv = |path: &str, content: &str| write_priv(am_root, path, content);

    ui::say(&format!(
        "tunlion: installing system service at {unit_path}"
    ));
    if !am_root {
        ui::say("  (one-time sudo for the system unit; updates afterward need none)");
    }
    let wrote = write_priv(unit_path, &unit);
    if wrote {
        // tee creates with the (root) umask; pin the mode explicitly.
        let _ = run_priv(&["chmod", "644", unit_path]);
    }
    if !wrote {
        ui::say("tunlion: could not elevate; install the system unit by hand:");
        ui::say(&format!(
            "  sudo tee {unit_path} >/dev/null <<'UNIT'\n{unit}UNIT"
        ));
        ui::say(&format!("  sudo setcap -r {exe} 2>/dev/null || true"));
        ui::say("  sudo systemctl daemon-reload && sudo systemctl enable --now tunlion");
        anyhow::bail!("the system service was not installed (could not write {unit_path})");
    }
    // Drop any stale file cap (ambient replaces it; keeps updates clean); retire a
    // pre-existing --user service so the two don't fight over the mesh. Best-effort.
    let _ = run_priv(&["setcap", "-r", &exe]);
    let _ = crate::platform::command("systemctl")
        .args(["--user", "disable", "--now", crate::platform::SYSTEMD_UNIT])
        .status();
    // Device names, before the service starts: systemd-resolved takes link
    // DNS settings only from root or through polkit.
    install_names_grant(&user, am_root);
    let enabled = run_priv(&["systemctl", "daemon-reload"])
        && run_priv(&["systemctl", "enable", "--now", crate::platform::SYSTEMD_UNIT]);
    if enabled {
        ui::say(&format!(
            "  {} system service enabled; CAP_NET_ADMIN comes from systemd, so no setcap on update",
            ui::paint(ui::Tone::Ok, ui::glyph_ok())
        ));
        ui::say("  logs: journalctl -u tunlion");
    } else {
        // Not "installed": the unit is on disk but nothing runs it. Say what
        // failed and stop, so the exit code tells a script the same thing.
        ui::say("  wrote the unit, but `systemctl daemon-reload` / `enable --now tunlion` failed");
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
    let wrote_sudoers = write_priv(sudoers_path, &sudoers);
    if wrote_sudoers {
        let _ = run_priv(&["chmod", "0440", sudoers_path]);
        if run_priv(&["visudo", "-cf", sudoers_path]) {
            ui::say(&format!(
                "  {} passwordless `systemctl restart tunlion` for {user}",
                ui::paint(ui::Tone::Ok, ui::glyph_ok())
            ));
        } else {
            let _ = run_priv(&["rm", "-f", sudoers_path]);
            ui::say("  (skipped the restart sudoers rule: visudo validation failed)");
        }
    }

    Ok(())
}

/// Run a privileged command, using sudo only when not already root.
#[cfg(target_os = "linux")]
fn run_priv(am_root: bool, args: &[&str]) -> bool {
    let mut cmd = if am_root {
        crate::platform::command(args[0])
    } else {
        let mut c = crate::platform::command("sudo");
        c.arg(args[0]);
        c
    };
    cmd.args(&args[1..]).status().map(|s| s.success()).unwrap_or(false)
}

/// Write a root-owned file by PIPING it to `tee` under the privileged
/// runner. Deliberately NO on-disk staging: a predictable, world-writable
/// temp file (e.g. /tmp/tunlion.service.tmp) is a TOCTOU - another local user
/// could swap or symlink it between our write and the privileged copy,
/// yielding an attacker-controlled ROOT-owned file (for the unit, root code
/// execution). Piping to `tee` has no intermediary to race; sudo still reads
/// its password from the tty, not our stdin, so the content flows to tee
/// uncontended.
#[cfg(target_os = "linux")]
fn write_priv(am_root: bool, path: &str, content: &str) -> bool {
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

/// Device names for a daemon running as `user` (the system service's user,
/// or the user service's): a polkit rule letting `user` set DNS on tunlion0
/// and no other link. Root needs none, and a rule already in place is kept.
/// One sudo prompt when not root.
#[cfg(target_os = "linux")]
pub(crate) fn install_names_grant(user: &str, am_root: bool) {
    if user == "root" {
        return;
    }
    let rule = match polkit_rule_plan(user, std::path::Path::new(POLKIT_RULES_DIR).is_dir()) {
        Ok(r) => r,
        Err(why) => return ui::say(&format!("  (device names are not registered system-wide: {why})")),
    };
    if std::fs::read_to_string(POLKIT_RULE_PATH).ok().as_deref() == Some(rule.as_str()) {
        return;
    }
    if !am_root {
        ui::say("  (one sudo to let this daemon set DNS on tunlion0 only, for device names)");
    }
    if write_priv(am_root, POLKIT_RULE_PATH, &rule) && run_priv(am_root, &["chmod", "644", POLKIT_RULE_PATH]) {
        ui::say(&format!(
            "  {} device names: {user} may set DNS on {} only ({POLKIT_RULE_PATH})",
            ui::paint(ui::Tone::Ok, ui::glyph_ok()),
            filament_peerloop::mesh::IFNAME
        ));
    } else {
        ui::say(&format!("  device names are not registered system-wide: could not write {POLKIT_RULE_PATH}. By hand:"));
        ui::say(&format!("  sudo tee {POLKIT_RULE_PATH} >/dev/null <<'RULE'\n{rule}RULE"));
    }
}

/// Where the device-names polkit rule lives (polkit 0.106 and later read
/// JavaScript rules from here; older polkit has no per-link scoping).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const POLKIT_RULES_DIR: &str = "/etc/polkit-1/rules.d";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const POLKIT_RULE_PATH: &str = "/etc/polkit-1/rules.d/50-tunlion-resolved.rules";

/// The polkit rule to install for `user`, or why none can be. Pure.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn polkit_rule_plan(user: &str, rules_dir_exists: bool) -> std::result::Result<String, String> {
    if !rules_dir_exists {
        return Err(format!("{POLKIT_RULES_DIR} is missing (polkit 0.106 or later is needed); names work through `tunlion ssh` and the proxy"));
    }
    filament_peerloop::l3::polkit_rule(user, filament_peerloop::mesh::IFNAME)
        .ok_or_else(|| format!("the user name '{user}' cannot be written into a polkit rule"))
}

/// `tunlion uninstall`: remove the device-names polkit rule, with sudo when
/// not root (one prompt at a terminal), or print the command.
#[cfg(target_os = "linux")]
pub(crate) fn remove_polkit_rule() {
    if !std::path::Path::new(POLKIT_RULE_PATH).exists() {
        return;
    }
    let am_root = unsafe { libc::geteuid() } == 0;
    let ok = if am_root {
        std::fs::remove_file(POLKIT_RULE_PATH).is_ok()
    } else {
        crate::platform::command("sudo").args(["rm", "-f", POLKIT_RULE_PATH]).status().map(|s| s.success()).unwrap_or(false)
    };
    if ok {
        ui::say(&format!("  removed the device-names polkit rule ({POLKIT_RULE_PATH})"));
    } else {
        ui::say(&format!("  the device-names polkit rule is still there; remove it: sudo rm -f {POLKIT_RULE_PATH}"));
    }
}

/// macOS: a LaunchDaemon, elevating through the administrator prompt.
/// Elsewhere there is no working system tier yet, so refuse before asking for
/// elevation rather than after.
#[cfg(not(target_os = "linux"))]
pub(crate) fn install_system_service(argv: &[String]) -> Result<()> {
    let host = platform::ServiceHost::detect();
    if host != platform::ServiceHost::Launchd {
        let hint = host.install_instructions();
        bail!("--install --system is not supported on this platform. {hint}");
    }
    let exe = std::env::current_exe()?;
    host.install_system(&exe, argv)?;
    crate::ui::say(&format!(
        "  {} installed as a system service (autostart at boot)",
        crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_polkit_plan_needs_js_rules_and_a_plain_user() {
        let rule = polkit_rule_plan("alice", true).unwrap();
        assert!(rule.contains(r#"subject.user == "alice""#) && rule.contains(r#""interface") == "tunlion0""#));
        assert!(polkit_rule_plan("alice", false).unwrap_err().contains("0.106"));
        assert!(polkit_rule_plan("a\"b", true).unwrap_err().contains("cannot be written"));
    }
}
