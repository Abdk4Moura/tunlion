//! Shell serving helpers and the daemon/service probes.
//!
//! The shell half is what an allowed shell runs as: the argv and the root
//! warning. Who may open one is the access engine's decision.
//!
//! The probe half answers questions about this machine's daemon and its service
//! manager: is it running, is it alive, and which manager owns a given pid/cgroup.
//!
//! NO member is definition-gated. Three statement-level cfg attributes travel with
//! their bodies (one in shell_root_note, two in service_manager_for_pid). The
//! pre-check confirmed no member holds a `tunlion <command>` instruction line, so
//! the two hardcoded-file-list tests are unaffected by this move.
use crate::file_io::pidfile;
use crate::shared_defs::ServiceManager;
use crate::{platform, same_executable, settings};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};






/// True when an `up` daemon is currently running (drives the "takes effect on
/// next up" hint after a settings change).
pub(crate) fn daemon_running() -> bool {
    daemon_alive().is_some()
}

pub(crate) fn daemon_alive() -> Option<u32> {
    daemon_alive_in(&pidfile(), &platform::Paths::config_path("up.lock"))
}

/// The daemon serving the config dir whose pidfile and instance lock are
/// these, or None. SCOPED TO THAT CONFIG DIR: the pid must be the process the
/// kernel says holds THIS dir's `up.lock`. A pidfile alone is a claim anyone
/// can copy (a config dir copied or migrated with its `up.pid` made `up`,
/// `status` and `down` act on ANOTHER config's daemon), and reading
/// `/proc/<pid>/exe` fails for a daemon whose binary carries a file capability
/// (it is not dumpable), so a healthy kernel-TUN daemon read as dead.
///
/// Where the platform cannot name the lock holder (no /proc/locks, or a lock
/// file from before the lock existed), the executable check stands in: the
/// recorded executable must be what the live pid runs.
pub(crate) fn daemon_alive_in(pidfile: &Path, lock: &Path) -> Option<u32> {
    let raw = std::fs::read_to_string(pidfile).ok()?;
    // `up.pid` is the pid alone; the executable the daemon recorded is in
    // `up.exe` beside it.
    let pid = crate::file_io::parse_pidfile(&raw)?;
    match platform::instance_lock_holder(lock) {
        // Held by the process the pidfile names: that is this config's daemon.
        platform::LockHolder::Held(Some(holder)) => (holder == pid).then_some(pid),
        // Nobody holds this config's lock, so no daemon serves it, whatever
        // the pidfile says and whatever process now has that pid.
        platform::LockHolder::Free => None,
        // Held, holder unnamed; or the platform cannot say. The executable
        // check, as before.
        platform::LockHolder::Held(None) | platform::LockHolder::Unknown => {
            let recorded = std::fs::read_to_string(pidfile.with_file_name("up.exe"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            // With neither, the daemon and this CLI are the same installed
            // binary.
            let expected = recorded.or_else(|| std::env::current_exe().ok())?;
            // Identify the process by its executable path, never by matching
            // a name. None for a dead or recycled pid.
            let live = platform::process_exe_path(pid)?;
            same_executable(&live, &expected).then_some(pid)
        }
    }
}

/// The argv for a web-shell PTY.
///
/// M-1 (owner-equivalence gate): when `--shell-user <name>` is set, drop the PTY
/// to that account via `runuser -l <user>`. Without it, the PTY runs as the
/// up-process user and is owner-equivalent at any uid; root also makes the
/// shell machine-wide. See docs/security/web-shell-review.md.
pub(crate) fn shell_argv(
    shell_program: Option<&str>,
    shell_user: Option<&str>,
) -> (Vec<String>, bool) {
    let shell_config = settings::get_str("shell-program", None);
    platform::Paths::shell_argv(shell_program, shell_config.as_deref(), shell_user)
}

/// The one admission fact for an account switch (the PTY and the web shell
/// ask it through `PtyBackend::user_drop_available`, which is named for the
/// opposite and answers this): a switch is asked for and this daemon cannot
/// make it.
pub(crate) fn user_drop_unavailable(drop_to: &Option<String>) -> bool {
    switch_unavailable(
        drop_to.is_some(),
        !shell_root_note().is_empty(),
        shell_argv(None, drop_to.as_deref()).1,
    )
}

/// A switch that was `asked` for cannot be made when this process is not
/// root, OR when the platform has no way to switch (Windows: its shell argv
/// is the daemon's own shell). Either one alone is enough to refuse. Pure.
pub(crate) fn switch_unavailable(asked: bool, root: bool, platform_switches: bool) -> bool {
    asked && (!root || !platform_switches)
}

pub(crate) fn shell_root_note() -> &'static str {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } == 0 {
            return " This process is root, so the shell can control the whole machine.";
        }
    }
    ""
}



pub(crate) fn service_manager_for_cgroup(cg: &str) -> Option<ServiceManager> {
    // The unit name is matched as a cgroup segment (`/tunlion.service`), never
    // as a substring, so a neighbouring unit (`my-tunlion.service`) cannot
    // collide. The scope decides which manager.
    if cg.contains("/system.slice/tunlion.service") {
        return Some(ServiceManager::SystemdSystem);
    }
    if cg.contains("/app.slice/tunlion.service") && cg.contains("/user.slice/") {
        return Some(ServiceManager::SystemdUser);
    }
    None
}

pub(crate) fn service_manager_for_pid(pid: u32) -> Option<ServiceManager> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|cg| service_manager_for_cgroup(&cg))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod account_switch_admission_tests {
    use super::switch_unavailable;

    /// Every row of the admission table. The Windows rows (no platform
    /// switch) refuse whether or not the process is privileged: a shell that
    /// cannot be started as the asked account must never start as the
    /// daemon's.
    #[test]
    fn a_switch_is_refused_unless_root_on_a_platform_that_can_switch() {
        // (asked, root, platform can switch) -> unavailable
        let table = [
            (false, false, false, false),
            (false, false, true, false),
            (false, true, false, false),
            (false, true, true, false),
            (true, false, true, true),   // unix, not root
            (true, true, true, false),   // unix, root: the one row that switches
            (true, false, false, true),  // Windows, ordinary user
            (true, true, false, true),   // Windows, privileged: still no switch
        ];
        for (asked, root, switches, want) in table {
            assert_eq!(switch_unavailable(asked, root, switches), want, "asked={asked} root={root} switches={switches}");
        }
    }

    /// On this platform, a switch that the shell argv cannot carry is
    /// refused (on Windows that is every switch).
    #[test]
    fn this_platform_refuses_a_switch_its_shell_cannot_carry() {
        // The platform fact itself (no settings read): the shell argv for
        // another account, and whether it carries the switch.
        let carries = crate::platform::Paths::shell_argv(None, None, Some("someone-else")).1;
        if cfg!(windows) {
            assert!(!carries, "Windows has no account switch in a shell argv");
        }
        if !carries {
            for root in [false, true] {
                assert!(switch_unavailable(true, root, carries), "no switch here, so it is unavailable (root={root})");
            }
        }
    }
}

