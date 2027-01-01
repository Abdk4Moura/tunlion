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

/// A served session's root at spawn: pid, process group, session, and its
/// start time (so a reused pid is never taken for it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub pid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub start: u64,
}

/// At most this many roots are remembered; the oldest go first.
const MAX_ROOTS: usize = 4096;

static ROOTS: std::sync::Mutex<Vec<Root>> = std::sync::Mutex::new(Vec::new());

/// Record a served session's root (a shell or an exec leader) right after it
/// was spawned. The root counts while the returned guard lives: the session
/// holds it and drops it when it ends, so a finished session's ids (which the
/// system may hand to the owner's own processes later) are never matched.
#[must_use = "the root counts only while its guard lives"]
pub fn record_root(pid: u32) -> RootGuard {
    let Ok(pid) = i32::try_from(pid) else { return RootGuard(None) };
    #[cfg(unix)]
    // SAFETY: getpgid(2)/getsid(2) only read the process table.
    let (pgid, sid) = unsafe { (libc::getpgid(pid), libc::getsid(pid)) };
    #[cfg(not(unix))]
    let (pgid, sid) = (-1, -1);
    let Some(start) = start_time(pid) else { return RootGuard(None) };
    let root = Root { pid, pgid, sid, start };
    let mut roots = ROOTS.lock().unwrap_or_else(|p| p.into_inner());
    if roots.len() >= MAX_ROOTS {
        roots.remove(0);
    }
    roots.push(root);
    persist_blocking(&roots);
    RootGuard(Some(root))
}

/// Keeps a recorded root counting; dropping it forgets the root.
pub struct RootGuard(Option<Root>);

impl Drop for RootGuard {
    fn drop(&mut self) {
        if let Some(root) = self.0 {
            let mut roots = ROOTS.lock().unwrap_or_else(|p| p.into_inner());
            roots.retain(|r| *r != root);
            persist_blocking(&roots);
        }
    }
}

// ------------------------------------------------- the served-session record --

/// The directory, in the config directory, where every process that serves
/// sessions (the daemon; a foreground `pair` serving temporary access) keeps
/// its served roots, one file named by its pid, for the CLI to read
/// ([`in_served_session`]). The CLI that reads it resolves the same config
/// directory, and so the same owner key, as the server that wrote it.
pub const ROOTS_DIR: &str = "served";

static ROOTS_AT: std::sync::OnceLock<fn() -> std::path::PathBuf> = std::sync::OnceLock::new();

/// The program's one call at start: where [`ROOTS_DIR`] is, resolved when a
/// root is recorded or forgotten (the config directory may be set later in
/// start-up). Nothing is written until this process serves a session.
pub fn record_roots_in(dir: fn() -> std::path::PathBuf) {
    let _ = ROOTS_AT.set(dir);
}

/// The daemon that wrote a record: its pid (the value of the served-session
/// marker it gives its children, [`session_marker`]) and its own process
/// group and session, which are never matched by membership alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Daemon {
    pub pid: i32,
    pub pgid: i32,
    pub sid: i32,
}

/// What the record says: its daemon and the roots it serves now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub daemon: Option<Daemon>,
    pub roots: Vec<Root>,
}

/// The record as text: `daemon <pid> <pgid> <sid>`, then one
/// `root <pid> <pgid> <sid> <start>` line per root. Pure.
pub fn render_record(daemon: Daemon, roots: &[Root]) -> String {
    let mut s = format!("daemon {} {} {}\n", daemon.pid, daemon.pgid, daemon.sid);
    for r in roots {
        s.push_str(&format!("root {} {} {} {}\n", r.pid, r.pgid, r.sid, r.start));
    }
    s
}

/// [`render_record`]'s text read back; lines that do not parse are skipped.
/// Pure.
pub fn parse_record(text: &str) -> Record {
    let mut out = Record::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["daemon", pid, pgid, sid] => {
                if let (Ok(pid), Ok(pgid), Ok(sid)) = (pid.parse(), pgid.parse(), sid.parse()) {
                    out.daemon = Some(Daemon { pid, pgid, sid });
                }
            }
            ["root", pid, pgid, sid, start] => {
                if let (Ok(pid), Ok(pgid), Ok(sid), Ok(start)) = (pid.parse(), pgid.parse(), sid.parse(), start.parse()) {
                    out.roots.push(Root { pid, pgid, sid, start });
                }
            }
            _ => {}
        }
    }
    out
}

/// This daemon as a record names it.
fn this_daemon() -> Daemon {
    #[cfg(unix)]
    // SAFETY: getpgid(2)/getsid(2) on this process only read the table.
    let (pgid, sid) = unsafe { (libc::getpgid(0), libc::getsid(0)) };
    #[cfg(not(unix))]
    let (pgid, sid) = (-1, -1);
    Daemon { pid: std::process::id() as i32, pgid, sid }
}

/// Rewrite this process's record (a temporary file renamed over it, so a
/// reader never sees half of it). It stays while this process lives, with
/// no roots when none is served now: a served child's marker names this
/// process whether or not a root was recorded (Windows records none). The
/// first write removes the records of servers no longer running (Unix).
/// Nothing before [`record_roots_in`]; a write that fails leaves the record
/// as it was.
fn persist_blocking(roots: &[Root]) {
    static SWEPT: std::sync::Once = std::sync::Once::new();
    let Some(dir) = ROOTS_AT.get().map(|f| f()) else { return };
    let _ = crate::recv::store::create_private_dir_all(&dir);
    SWEPT.call_once(|| sweep_records_blocking(&dir));
    let path = dir.join(std::process::id().to_string());
    let tmp = dir.join(format!(".{}.tmp", std::process::id()));
    if std::fs::write(&tmp, render_record(this_daemon(), roots)).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Remove the records of servers that no longer run. Unix only: elsewhere a
/// stale record names a pid only a served child's marker can carry.
fn sweep_records_blocking(dir: &std::path::Path) {
    #[cfg(unix)]
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        // SAFETY: kill(2) with signal 0 only checks that the pid exists.
        if pid > 1 && unsafe { libc::kill(pid, 0) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// THE rule for "this process runs in a session a tunlion daemon serves to
/// another device" (a remote `exec`, `shell` or the web shell), for the
/// server whose record this is:
///
/// - Where the process table is read (`tree`: Linux, macOS), `me` is in a
///   served session while it is in a live recorded root's tree: the root
///   still running as recorded, a process in its group or session, or a
///   descendant of one ([`select`], with no marker column). The marker is
///   not read there: a program started in a session that outlives it (tmux,
///   screen, `nohup`) keeps the marker and is used later at the device's
///   own keyboard, where it must not be refused.
/// - Elsewhere (Windows) the served-session marker (`marker`, this
///   process's [`REMOTE_SESSION_ENV`]) naming the record's server is the
///   answer.
///
/// A marker naming another server (a test daemon under a CI lease's exec,
/// with a config directory of its own) is not this record's.
///
/// An accident guard, not a boundary: it stops an owner action being taken,
/// or an owner prompt being raised, from a session served to another device
/// by mistake or by a casual peer. Code running as the account can get
/// around it (remove the record, leave the tree with `setsid` and an orphan,
/// start the command through `systemd-run`, `at`, cron or `tmux send-keys`,
/// clear the marker on Windows), as it can read the owner key file. Pure.
///
/// [`REMOTE_SESSION_ENV`]: crate::shell::user_env::REMOTE_SESSION_ENV
pub fn in_served_session(record: &Record, marker: Option<&str>, me: i32, tree: Option<&[Proc]>) -> bool {
    let Some(daemon) = record.daemon else { return false };
    match tree {
        Some(table) => select(table, &record.roots, (daemon.pgid, daemon.sid), &[daemon.pid]).contains(&me),
        None => marker.is_some_and(|m| m.trim() == daemon.pid.to_string()),
    }
}

/// Whether this platform reads the process table for the served-session
/// rule ([`in_served_session`]'s `tree`).
pub const READS_THE_TREE: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// [`in_served_session`] for this process, against every record in `dir`
/// ([`ROOTS_DIR`] in the config directory this process uses).
pub fn this_process_served_blocking(dir: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else { return false };
    let marker = std::env::var(crate::shell::user_env::REMOTE_SESSION_ENV).ok();
    let me = std::process::id() as i32;
    let records: Vec<Record> = entries
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.parse::<u32>().is_ok()))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .map(|text| parse_record(&text))
        .collect();
    if !READS_THE_TREE {
        return records.iter().any(|r| in_served_session(r, marker.as_deref(), me, None));
    }
    // No root served now: nothing to be in, no table is read.
    if records.iter().all(|r| r.roots.is_empty()) {
        return false;
    }
    let table = process_table_marked(None);
    records.iter().any(|r| in_served_session(r, marker.as_deref(), me, Some(&table)))
}

/// When `pid` started, in the platform's own units, or `None` where unknown.
pub fn start_time(pid: i32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux::start_time(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::start_time(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

/// One row of the process table: pid, parent, process group, session, and
/// (Linux) whether it started with the served-session marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub start: u64,
    pub marked: bool,
}

/// The processes to end now, found before any of them is signalled (ending a
/// parent first would orphan its children out of reach). Never this process,
/// one of its ancestors, or a member of its own process group or session by
/// that membership alone.
pub fn sweep_targets() -> Vec<i32> {
    let table = process_table_marked(Some(&session_marker()));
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
    process_table_marked(Some(&session_marker()))
}

/// [`process_table`], its `marked` column testing for `marker` (the serving
/// daemon's own marker at lockdown); `None` reads no environment and marks
/// nothing (the CLI's served-session rule).
pub fn process_table_marked(marker: Option<&str>) -> Vec<Proc> {
    #[cfg(target_os = "linux")]
    {
        linux::table(marker)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = marker;
        macos::table()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Send SIGKILL to each of `pids`. Returns how many were signalled.
pub fn kill(pids: &[i32]) -> usize {
    #[cfg(unix)]
    {
        pids.iter()
            // SAFETY: kill(2) with a pid above init and a constant signal.
            .filter(|&&p| p > 1 && unsafe { libc::kill(p, libc::SIGKILL) } == 0)
            .count()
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
    // Only a root still running as the process recorded (same pid, same
    // start time): a pid the system reused names someone else.
    let roots: Vec<&Root> =
        roots.iter().filter(|r| table.iter().any(|p| p.pid == r.pid && p.start == r.start)).collect();
    let mut ids: BTreeSet<i32> = BTreeSet::new();
    for r in &roots {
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

/// Parse `/proc/<pid>/stat`: (ppid, pgrp, session, starttime). The command
/// name may hold spaces and parentheses, so fields are read after the last
/// `)`.
pub fn parse_stat(stat: &str) -> Option<(i32, i32, i32, u64)> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt
    // cmajflt utime stime cutime cstime priority nice num_threads
    // itrealvalue starttime
    let ppid = f.get(1)?.parse().ok()?;
    let pgrp = f.get(2)?.parse().ok()?;
    let session = f.get(3)?.parse().ok()?;
    let start = f.get(19)?.parse().ok()?;
    Some((ppid, pgrp, session, start))
}

/// The served-session marker's value in a session THIS daemon serves: its own
/// pid. A marker that only said "served" made every daemon on the host end
/// every other daemon's sessions at lockdown (two daemons of one account, or
/// a test daemon beside another), since each could signal the other's.
pub fn session_marker() -> String {
    std::process::id().to_string()
}

/// [`session_marker`] for a child about to be served: this server announces
/// itself first (its record in [`ROOTS_DIR`]), so the marker the child
/// carries names a recorded server. Every served spawn takes its marker
/// here; a process that only reads the table never writes a record.
pub fn hand_out_marker() -> String {
    static RECORDED: std::sync::Once = std::sync::Once::new();
    RECORDED.call_once(|| persist_blocking(&ROOTS.lock().unwrap_or_else(|p| p.into_inner())));
    session_marker()
}

/// Whether a `/proc/<pid>/environ` block carries the served-session marker
/// of this daemon.
pub fn environ_marked(environ: &[u8]) -> bool {
    environ_marked_by(environ, &session_marker())
}

/// Whether `environ` carries the served-session marker set to `marker`. Pure.
pub fn environ_marked_by(environ: &[u8], marker: &str) -> bool {
    let want = format!("{}={marker}", crate::shell::user_env::REMOTE_SESSION_ENV);
    environ.split(|b| *b == 0).any(|e| e == want.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: i32, ppid: i32, pgrp: i32, session: i32, marked: bool) -> Proc {
        Proc { pid, ppid, pgrp, session, start: 7, marked }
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
        let roots = [Root { pid: 101, pgid: 101, sid: 101, start: 7 }];
        assert_eq!(select(&table, &roots, (100, 100), &[100]), vec![101, 102, 103, 104, 105, 108]);
        // The same pid started at another time is someone else: its old ids
        // match nothing (only the marked escapee remains).
        let reused = [Root { pid: 101, pgid: 101, sid: 101, start: 6 }];
        assert_eq!(select(&table, &reused, (100, 100), &[100]), vec![108]);
    }

    /// A root counts only while its session holds the guard: a finished
    /// session's ids, which the system may give the owner's own processes
    /// later, are forgotten.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_root_is_forgotten_when_its_session_ends() {
        let mut child = std::process::Command::new("sleep").arg("5").spawn().expect("spawn");
        let pid = child.id() as i32;
        let guard = record_root(child.id());
        let held = ROOTS.lock().unwrap().iter().any(|r| r.pid == pid);
        drop(guard);
        let after = ROOTS.lock().unwrap().iter().any(|r| r.pid == pid);
        let _ = child.kill();
        let _ = child.wait();
        assert!(held && !after, "held {held}, after the guard {after}");
    }

    /// A root recorded in the daemon's own group or session (a spawn that did
    /// not get its own) never takes the daemon's group with it.
    #[test]
    fn the_daemons_own_group_and_session_are_never_matched() {
        let table = [p(100, 1, 100, 100, false), p(106, 100, 100, 100, false), p(101, 100, 100, 100, false)];
        let roots = [Root { pid: 101, pgid: 100, sid: 100, start: 7 }];
        assert_eq!(select(&table, &roots, (100, 100), &[100]), vec![101]);
    }

    /// The served-session rule: a process in a recorded root's tree is
    /// served with or without the marker; the marker alone counts when it
    /// names the record's daemon; a marker naming another daemon, no record,
    /// and a process outside every tree are not served.
    #[test]
    fn a_served_session_is_found_by_its_tree_or_its_daemons_marker() {
        let table = [
            p(100, 1, 100, 100, false),   // the daemon
            p(101, 100, 101, 101, false), // a served shell
            p(102, 101, 101, 101, false), // a CLI run in it, marker dropped
            p(104, 101, 104, 104, false), // setsid'd, parent alive
            p(105, 104, 104, 104, false), // a CLI under it
            p(106, 100, 100, 100, false), // the daemon's own helper
            p(300, 1, 300, 300, false),   // the owner's own terminal
        ];
        let daemon = Daemon { pid: 100, pgid: 100, sid: 100 };
        let rec = Record { daemon: Some(daemon), roots: vec![Root { pid: 101, pgid: 101, sid: 101, start: 7 }] };
        for me in [101, 102, 104, 105] {
            assert!(in_served_session(&rec, None, me, Some(&table)), "{me} is in the served tree");
        }
        assert!(!in_served_session(&rec, None, 300, Some(&table)), "the owner's terminal");
        assert!(!in_served_session(&rec, None, 106, Some(&table)), "the daemon's own group is never matched by membership");
        assert!(in_served_session(&rec, Some("100"), 300, None), "the marker of this daemon, no table (Windows)");
        assert!(!in_served_session(&rec, Some("99"), 300, None), "another daemon's marker");
        assert!(!in_served_session(&Record::default(), Some("100"), 102, Some(&table)), "no record: no daemon serves this config");
        // Where the table is read, the marker alone counts for nothing: a
        // tmux or nohup app started in a session that has ended (its root
        // gone) is used at the device's own keyboard.
        assert!(!in_served_session(&rec, Some("100"), 300, Some(&table)), "a marker outside every live tree");
        let ended = Record { daemon: Some(daemon), roots: vec![] };
        assert!(!in_served_session(&ended, Some("100"), 102, Some(&table)), "the session ended");
        // The marker is tested against each record's own server.
        let other = Record { daemon: Some(Daemon { pid: 200, pgid: 200, sid: 200 }), roots: vec![] };
        assert!(in_served_session(&other, Some("200"), 300, None) && !in_served_session(&rec, Some("200"), 300, None));
        let text = render_record(daemon, &rec.roots);
        assert_eq!(parse_record(&text), rec);
        assert_eq!(parse_record("garbage\nroot x 1 2 3\n"), Record::default());
    }

    #[test]
    fn stat_and_environ_parse() {
        assert_eq!(
            parse_stat("42 (a (b) c) S 7 42 40 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0"),
            Some((7, 42, 40, 12345))
        );
        assert!(environ_marked_by(b"PATH=/bin\0TUNLION_REMOTE_SESSION=41\0", "41"));
        assert!(!environ_marked_by(b"PATH=/bin\0XTUNLION_REMOTE_SESSION=41\0", "41"));
        // A session another daemon on this host serves is not this one's.
        assert!(!environ_marked_by(b"PATH=/bin\0TUNLION_REMOTE_SESSION=42\0", "41"));
        assert!(!environ_marked_by(b"PATH=/bin\0TUNLION_REMOTE_SESSION=410\0", "41"));
        let own = format!("TUNLION_REMOTE_SESSION={}\0", session_marker());
        assert!(environ_marked(own.as_bytes()));
    }

    /// The real process table, on Linux and macOS (CI's macOS test is the
    /// witness there). These spawns are test processes on Unix only, where no
    /// console exists, so CREATE_NO_WINDOW does not apply: a session root started with setsid, and a child it
    /// left running, are both found from the recorded root; a process outside
    /// it is not.
    ///
    /// Hermetic against the caller: this test binary may itself run inside
    /// a served session (a CI lease through `tunlion exec`), carrying
    /// `TUNLION_REMOTE_SESSION` and the exec leader's group and session.
    /// The sweep then, correctly for a daemon, ends every descendant of
    /// this process, so a direct-child outsider would be found through
    /// this process alone. The spawns here therefore build their own
    /// environment: neither carries the marker (the root is found through
    /// the recorded root alone), and the outsider is orphaned (its `sh`
    /// parent exits, reparenting it outside this process's tree) while
    /// staying in this process's group and session, which the sweep never
    /// matches by membership alone.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_sweep_finds_a_setsid_session_and_its_child_on_this_system() {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        let mut root = std::process::Command::new("/bin/sh");
        root.args(["-c", "sleep 30 & echo $!; wait"])
            .env_remove(crate::shell::user_env::REMOTE_SESSION_ENV)
            .stdout(std::process::Stdio::piped());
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
        // The outsider: an unmarked `sleep` in this process's group and
        // session, orphaned before the sweep so its parent chain does not
        // run through this (possibly marked) test process.
        let mut outsider_parent = std::process::Command::new("/bin/sh");
        outsider_parent
            .args(["-c", "sleep 30 & echo $!"])
            .env_remove(crate::shell::user_env::REMOTE_SESSION_ENV)
            .stdout(std::process::Stdio::piped());
        let mut outsider_parent = outsider_parent.spawn().expect("spawn the outsider's parent");
        let mut line = String::new();
        std::io::BufReader::new(outsider_parent.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let outsider: i32 = line.trim().parse().expect("the outsider's pid");
        let _ = outsider_parent.wait();
        let _guard = record_root(root.id());
        let found = sweep_targets();
        kill(&[root.id() as i32, child, outsider]);
        let _ = root.wait();
        assert!(found.contains(&(root.id() as i32)), "the recorded root: {found:?}");
        assert!(found.contains(&child), "the child it left running: {found:?}");
        assert!(!found.contains(&outsider), "never a process outside it");
    }
}
