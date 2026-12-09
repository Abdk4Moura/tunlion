//! Every process a served shell or exec started, so lockdown ends them all,
//! including ones that left the session's process group or session (`setsid`,
//! `nohup`, a double fork).
//!
//! Each served session's root is recorded at spawn ([`record_root`]): its pid,
//! process group and session id. At lockdown the process table is read
//! (Linux: `/proc`; macOS: libproc) and this ends every process whose session
//! or process group is a recorded one, every recorded root, and every process
//! descended from any of those, found by walking parent pids. On Linux a
//! process that started with [`REMOTE_SESSION_ENV`] in its environment counts
//! too (a `setsid` escapee whose parent already exited keeps it).
//!
//! Limits, stated: a process that left the session's id AND process group
//! (`setsid`), was orphaned (its parent exited) and, on Linux, cleared its
//! environment before lockdown is not found. Other systems than Linux and
//! macOS end only the session's own process group. Only processes this daemon
//! may signal are ended. A pid recorded at lockdown is signalled within a
//! couple of seconds of being found, a small window for pid reuse.
//!
//! [`REMOTE_SESSION_ENV`]: crate::shell::user_env::REMOTE_SESSION_ENV

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

/// A served session's root at spawn: pid, process group, session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub pid: i32,
    pub pgid: i32,
    pub sid: i32,
}

/// At most this many roots are remembered; the oldest go first.
const MAX_ROOTS: usize = 4096;

static ROOTS: std::sync::Mutex<Vec<Root>> = std::sync::Mutex::new(Vec::new());

/// Record a served session's root (a shell or an exec leader) right after it
/// was spawned.
pub fn record_root(pid: u32) {
    let Ok(pid) = i32::try_from(pid) else { return };
    #[cfg(unix)]
    // SAFETY: getpgid(2)/getsid(2) only read the process table.
    let (pgid, sid) = unsafe { (libc::getpgid(pid), libc::getsid(pid)) };
    #[cfg(not(unix))]
    let (pgid, sid) = (-1, -1);
    let mut roots = ROOTS.lock().unwrap_or_else(|p| p.into_inner());
    if roots.len() >= MAX_ROOTS {
        roots.remove(0);
    }
    roots.push(Root { pid, pgid, sid });
}

/// One row of the process table: pid, parent, process group, session, and
/// (Linux) whether it started with the served-session marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub marked: bool,
}

/// The processes to end now, found before any of them is signalled (ending a
/// parent first would orphan its children out of reach). Never this process,
/// one of its ancestors, or a member of its own process group or session by
/// that membership alone.
pub fn sweep_targets() -> Vec<i32> {
    let table = process_table();
    let roots = ROOTS.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let me = std::process::id() as i32;
    #[cfg(unix)]
    // SAFETY: getpgid(2)/getsid(2) on this process only read the table.
    let own = unsafe { (libc::getpgid(0), libc::getsid(0)) };
    #[cfg(not(unix))]
    let own = (-1, -1);
    let keep = ancestors(&table, me);
    select(&table, &roots, own, &keep)
}

/// The process table, or empty where it cannot be read here.
pub fn process_table() -> Vec<Proc> {
    #[cfg(target_os = "linux")]
    {
        linux::table()
    }
    #[cfg(target_os = "macos")]
    {
        macos::table()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Send SIGKILL to each of `pids`, then forget the roots that are gone.
/// Returns how many were signalled.
pub fn kill(pids: &[i32]) -> usize {
    #[cfg(unix)]
    {
        let n = pids
            .iter()
            // SAFETY: kill(2) with a pid above init and a constant signal.
            .filter(|&&p| p > 1 && unsafe { libc::kill(p, libc::SIGKILL) } == 0)
            .count();
        ROOTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            // SAFETY: kill(2) with signal 0 only checks that the pid exists.
            .retain(|r| unsafe { libc::kill(r.pid, 0) } == 0);
        n
    }
    #[cfg(not(unix))]
    {
        let _ = pids;
        0
    }
}

/// `me` and its ancestors in `table`.
fn ancestors(table: &[Proc], me: i32) -> Vec<i32> {
    let mut keep = vec![me];
    let mut cur = me;
    while let Some(p) = table.iter().find(|p| p.pid == cur) {
        if p.ppid <= 1 || keep.contains(&p.ppid) {
            break;
        }
        keep.push(p.ppid);
        cur = p.ppid;
    }
    keep
}

/// Which of `table` to end, given the recorded roots, this process's own
/// process group and session (`own`, never matched as a group or session) and
/// the pids to keep. Pure.
pub fn select(table: &[Proc], roots: &[Root], own: (i32, i32), keep: &[i32]) -> Vec<i32> {
    use std::collections::BTreeSet;
    let usable = |id: i32| id > 1 && id != own.0 && id != own.1;
    let mut ids: BTreeSet<i32> = BTreeSet::new();
    for r in roots {
        for id in [r.pgid, r.sid] {
            if usable(id) {
                ids.insert(id);
            }
        }
    }
    // A marked process (Linux) that leads a group or session of its own.
    for p in table.iter().filter(|p| p.marked && usable(p.pid)) {
        ids.insert(p.pid);
    }
    let mut out: BTreeSet<i32> = BTreeSet::new();
    for p in table {
        let root = roots.iter().any(|r| r.pid == p.pid);
        if p.marked || root || ids.contains(&p.pgrp) || ids.contains(&p.session) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: i32, ppid: i32, pgrp: i32, session: i32, marked: bool) -> Proc {
        Proc { pid, ppid, pgrp, session, marked }
    }

    /// A served shell (recorded root, its own session), its child, a process
    /// still in the shell's session after its parent exited, one that left the
    /// session with setsid while the shell lives, and (Linux) a marked
    /// escapee whose parent is gone: all ended. The daemon, its own helper and
    /// an unrelated process are not.
    #[test]
    fn lockdown_ends_the_whole_served_tree_and_nothing_else() {
        let table = [
            p(100, 1, 100, 100, false),   // the daemon
            p(101, 100, 101, 101, false), // a served shell, recorded root
            p(102, 101, 101, 101, false), // its child
            p(103, 1, 107, 101, false),   // orphaned, still in the shell's session
            p(104, 101, 104, 104, false), // setsid'd, parent alive
            p(105, 104, 104, 104, false), // its child
            p(106, 100, 106, 100, false), // the daemon's own helper
            p(108, 1, 108, 108, true),    // setsid'd and orphaned, marker kept
            p(200, 1, 200, 200, false),   // unrelated
        ];
        let roots = [Root { pid: 101, pgid: 101, sid: 101 }];
        assert_eq!(select(&table, &roots, (100, 100), &[100]), vec![101, 102, 103, 104, 105, 108]);
    }

    /// A root recorded in the daemon's own group or session (a spawn that did
    /// not get its own) never takes the daemon's group with it.
    #[test]
    fn the_daemons_own_group_and_session_are_never_matched() {
        let table = [p(100, 1, 100, 100, false), p(106, 100, 100, 100, false), p(101, 100, 100, 100, false)];
        let roots = [Root { pid: 101, pgid: 100, sid: 100 }];
        assert_eq!(select(&table, &roots, (100, 100), &[100]), vec![101]);
    }

    #[test]
    fn stat_and_environ_parse() {
        assert_eq!(parse_stat("42 (a (b) c) S 7 42 40 0 0"), Some((7, 42, 40)));
        assert!(environ_marked(b"PATH=/bin\0TUNLION_REMOTE_SESSION=1\0"));
        assert!(!environ_marked(b"PATH=/bin\0XTUNLION_REMOTE_SESSION=1\0"));
    }

    /// The real process table, on Linux and macOS (CI's macOS test is the
    /// witness there): a session root started with setsid, and a child it
    /// left running, are both found from the recorded root; a process outside
    /// it is not.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_sweep_finds_a_setsid_session_and_its_child_on_this_system() {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        let mut root = std::process::Command::new("/bin/sh");
        root.args(["-c", "sleep 30 & echo $!; wait"]).stdout(std::process::Stdio::piped());
        // SAFETY: setsid(2) between fork and exec is async-signal-safe.
        unsafe {
            root.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut root = root.spawn().expect("spawn the session root");
        let mut line = String::new();
        std::io::BufReader::new(root.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let child: i32 = line.trim().parse().expect("the child's pid");
        let mut outsider = std::process::Command::new("sleep")
            .arg("30")
            .env_remove(crate::shell::user_env::REMOTE_SESSION_ENV)
            .spawn()
            .expect("spawn an outsider");
        record_root(root.id());
        let found = sweep_targets();
        kill(&[root.id() as i32, child]);
        let _ = outsider.kill();
        let _ = root.wait();
        let _ = outsider.wait();
        assert!(found.contains(&(root.id() as i32)), "the recorded root: {found:?}");
        assert!(found.contains(&child), "the child it left running: {found:?}");
        assert!(!found.contains(&(outsider.id() as i32)), "never a process outside it");
    }
}
