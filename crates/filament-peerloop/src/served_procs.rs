//! Every process a served shell or exec started, so lockdown ends them all,
//! including ones that left the session's process group or session (`setsid`,
//! `nohup`, a double fork).
//!
//! A served shell or exec carries [`REMOTE_SESSION_ENV`] from its start, and
//! its children inherit it. Lockdown ends: every process that started with it
//! (read from `/proc/<pid>/environ`, which a later `unset` does not change),
//! every process descended from one of those while it is still running, and
//! every member of a session or process group one of them leads.
//!
//! Limits, stated: this reads `/proc`, so it runs on Linux only; elsewhere the
//! served session's own process group ends and nothing else. A process that
//! clears its environment AND is reparented away from a marked process (its
//! parent exited) before lockdown is not found. Only processes this daemon
//! may signal (its own account, or any as root) are ended.
//!
//! [`REMOTE_SESSION_ENV`]: crate::shell::user_env::REMOTE_SESSION_ENV

/// The processes to end now, found before any of them is signalled (ending a
/// parent first would orphan its children out of reach). Never this process
/// or one of its ancestors.
pub fn sweep_targets() -> Vec<i32> {
    #[cfg(target_os = "linux")]
    {
        linux::targets()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Send SIGKILL to each of `pids`. Returns how many were signalled.
pub fn kill(pids: &[i32]) -> usize {
    #[cfg(unix)]
    {
        pids.iter()
            // SAFETY: kill(2) with a positive pid and a constant signal.
            .filter(|&&p| p > 1 && unsafe { libc::kill(p, libc::SIGKILL) } == 0)
            .count()
    }
    #[cfg(not(unix))]
    {
        let _ = pids;
        0
    }
}

/// One row of the process table: pid, parent, process group, session, and
/// whether it started with the served-session marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub marked: bool,
}

/// Which of `table` to end, given this process and its ancestors (`keep`).
/// Pure.
pub fn select(table: &[Proc], keep: &[i32]) -> Vec<i32> {
    use std::collections::BTreeSet;
    let mut out: BTreeSet<i32> = table.iter().filter(|p| p.marked).map(|p| p.pid).collect();
    // Members of a session or process group a marked process leads.
    let leaders: BTreeSet<i32> = out.clone();
    for p in table {
        if leaders.contains(&p.session) || leaders.contains(&p.pgrp) {
            out.insert(p.pid);
        }
    }
    // Descendants, to a fixed point.
    loop {
        let before = out.len();
        for p in table {
            if out.contains(&p.ppid) {
                out.insert(p.pid);
            }
        }
        if out.len() == before {
            break;
        }
    }
    out.into_iter().filter(|p| !keep.contains(p) && *p > 1).collect()
}

/// Parse `/proc/<pid>/stat`: (ppid, pgrp, session). The command name may
/// hold spaces and parentheses, so fields are read after the last `)`.
pub fn parse_stat(stat: &str) -> Option<(i32, i32, i32)> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut f = rest.split_whitespace();
    let _state = f.next()?;
    let ppid = f.next()?.parse().ok()?;
    let pgrp = f.next()?.parse().ok()?;
    let session = f.next()?.parse().ok()?;
    Some((ppid, pgrp, session))
}

/// Whether a `/proc/<pid>/environ` block carries the served-session marker.
pub fn environ_marked(environ: &[u8]) -> bool {
    let key = format!("{}=", crate::shell::user_env::REMOTE_SESSION_ENV);
    environ.split(|b| *b == 0).any(|e| e.starts_with(key.as_bytes()))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub(super) fn targets() -> Vec<i32> {
        let me = std::process::id() as i32;
        let mut table = Vec::new();
        let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
        for e in dir.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
            let Some((ppid, pgrp, session)) = parse_stat(&stat) else { continue };
            let marked = std::fs::read(format!("/proc/{pid}/environ")).is_ok_and(|env| environ_marked(&env));
            table.push(Proc { pid, ppid, pgrp, session, marked });
        }
        // This process and its ancestors are never ended.
        let mut keep = vec![me];
        let mut cur = me;
        while let Some(p) = table.iter().find(|p| p.pid == cur) {
            if p.ppid <= 1 || keep.contains(&p.ppid) {
                break;
            }
            keep.push(p.ppid);
            cur = p.ppid;
        }
        select(&table, &keep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: i32, ppid: i32, pgrp: i32, session: i32, marked: bool) -> Proc {
        Proc { pid, ppid, pgrp, session, marked }
    }

    /// A served shell (marked), its child, a `setsid` escapee that kept the
    /// marker after its parent exited, and one that cleared it but still
    /// descends from the shell: all ended. The daemon, its other children and
    /// an unrelated process are not.
    #[test]
    fn lockdown_ends_the_whole_served_tree_and_nothing_else() {
        let table = [
            p(100, 1, 100, 100, false),  // the daemon
            p(101, 100, 101, 101, true), // a served shell, its own session
            p(102, 101, 101, 101, true), // its child
            p(103, 1, 103, 103, true),   // setsid'd, parent gone, marker kept
            p(104, 101, 104, 104, false), // setsid'd with a cleared env, parent alive
            p(105, 104, 104, 104, false), // its child
            p(106, 100, 106, 100, false), // the daemon's own helper
            p(200, 1, 200, 200, false),  // unrelated
        ];
        assert_eq!(select(&table, &[100]), vec![101, 102, 103, 104, 105]);
    }

    #[test]
    fn stat_and_environ_parse() {
        assert_eq!(parse_stat("42 (a (b) c) S 7 42 40 0 0"), Some((7, 42, 40)));
        assert!(environ_marked(b"PATH=/bin\0TUNLION_REMOTE_SESSION=1\0"));
        assert!(!environ_marked(b"PATH=/bin\0XTUNLION_REMOTE_SESSION=1\0"));
    }
}
