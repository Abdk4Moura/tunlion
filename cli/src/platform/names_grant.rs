//! Device names on Linux: the polkit rule that lets a non-root tunlion daemon
//! set DNS on its own link (`tunlion0`) and no other, and the privileged
//! helpers that write and remove it. Both arms of every platform branch are
//! here; elsewhere `install` and `remove` do nothing (no polkit).

#[cfg(target_os = "linux")]
use crate::ui;

/// Run a privileged command, using sudo only when not already root.
#[cfg(target_os = "linux")]
pub(crate) fn run_priv(am_root: bool, args: &[&str]) -> bool {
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
pub(crate) fn write_priv(am_root: bool, path: &str, content: &str) -> bool {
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
pub(crate) fn install(user: &str) {
    let am_root = unsafe { libc::geteuid() } == 0;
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
        return Err(format!("{POLKIT_RULES_DIR} is missing (polkit 0.106 or later is needed); names work through `tunlion shell` and the proxy"));
    }
    filament_peerloop::l3::polkit_rule(user, filament_peerloop::mesh::IFNAME)
        .ok_or_else(|| format!("the user name '{user}' cannot be written into a polkit rule"))
}

/// `tunlion uninstall`: remove the device-names polkit rule, with sudo when
/// not root (one prompt at a terminal), or print the command.
#[cfg(target_os = "linux")]
pub(crate) fn remove() {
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

#[cfg(not(target_os = "linux"))]
pub(crate) fn install(_user: &str) {}

#[cfg(not(target_os = "linux"))]
pub(crate) fn remove() {}

/// What decides whether device names reach the system resolver here
/// (`tunlion doctor`): systemd-resolved runs, the host's lookups go through
/// it, and the running daemon may register (root, or the polkit rule).
/// Elsewhere these do not apply: `(true, true, true)`.
pub(crate) fn resolver_facts() -> (bool, bool, bool) {
    #[cfg(target_os = "linux")]
    {
        let resolved = std::path::Path::new("/run/systemd/resolve/resolv.conf").exists();
        let stub = std::fs::read_to_string("/etc/resolv.conf")
            .map(|t| t.lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["nameserver", "127.0.0.53"]))
            .unwrap_or(false);
        let nss = std::fs::read_to_string("/etc/nsswitch.conf")
            .map(|t| t.lines().any(|l| l.trim_start().starts_with("hosts:") && l.split_whitespace().any(|w| w == "resolve")))
            .unwrap_or(false);
        let root_daemon = crate::daemon_alive()
            .and_then(|pid| std::fs::read_to_string(format!("/proc/{pid}/status")).ok())
            .map(|s| s.lines().any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(2) == Some("0")))
            .unwrap_or(false);
        let rule = std::path::Path::new(POLKIT_RULE_PATH).exists();
        (resolved, stub || nss, root_daemon || rule)
    }
    #[cfg(not(target_os = "linux"))]
    (true, true, true)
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
