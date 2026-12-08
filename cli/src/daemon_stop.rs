//! Stopping the daemon, and telling the truth about who holds it.
//!
//! WHY THIS EXISTS. A blind test stopped a daemon with SIGSTOP and ran
//! `tunlion down --yes`: it printed "stopped (pid 2219)" and exited 0 in 6 ms
//! while the process still existed (state T). `down` sent SIGTERM, which a
//! stopped process cannot act on, deleted the pidfile and declared success. The
//! stopped daemon still held the single-instance lock, so `up --detach` then
//! said "daemon already running (starting); nothing to do", and `status` said
//! "not running". The same happened to a daemon busy in a reconnect loop: `down`
//! returned before it exited, the next `up` lost the election to it, and when it
//! finally exited nothing was running at all.
//!
//! Two rules close it:
//! - `down` says stopped only after the process is GONE ([`await_exit`]): it
//!   resumes a stopped daemon so it can act on SIGTERM, waits a bounded time,
//!   then SIGKILLs, and says which of those it had to do.
//! - `up` names the process that holds the election ([`lock_holder`]) and
//!   refuses to call a stopped one "running". The lock itself cannot be stale
//!   (the kernel drops it when the holder exits); what was stale was the claim.
//!
//! It also leaves a stop marker, so an `up --detach` whose new daemon died
//! during startup can say that a `tunlion down` stopped it ([`stopped_by_down_since`]).

use crate::platform::{self, Escalate};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// How long a daemon gets to exit after SIGTERM before it is killed. Its own
/// shutdown force-exits after `shutdown::DEFAULT_GRACE_MS` (3 s), so this only
/// runs out for a daemon that cannot run at all.
pub(crate) const TERM_GRACE: Duration = Duration::from_secs(10);

/// How long to wait for the kernel to reap a SIGKILLed daemon.
pub(crate) const KILL_GRACE: Duration = Duration::from_secs(3);

/// What `down` had to do beyond asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// It exited on SIGTERM (or its service manager stopped it).
    Asked,
    /// It was stopped (SIGSTOP); it was resumed so it could exit.
    Resumed,
    /// It did not exit within [`TERM_GRACE`] and was killed.
    Killed,
}

impl Stopped {
    /// The words `down` appends to "stopped (pid N)".
    pub(crate) fn note(self) -> &'static str {
        match self {
            Stopped::Asked => "",
            Stopped::Resumed => "; it was suspended (SIGSTOP), so it was resumed to let it exit",
            Stopped::Killed => platform::FORCED_STOP_NOTE,
        }
    }
}

/// Only claim `Killed` when a force attempt actually happened.
fn stopped_after(forced: bool, politely: Stopped) -> Stopped {
    if forced {
        Stopped::Killed
    } else {
        politely
    }
}

/// One pid can name three different things after the daemon was signalled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identity {
    /// Still the exact process we recorded.
    Ours,
    /// The process is gone.
    Gone,
    /// The pid now names a DIFFERENT incarnation/executable.
    Replaced,
    /// The process exists but we cannot verify the recorded start token. Never
    /// treat this as gone: fail closed and keep the pidfile.
    Unknown,
}

/// Pure identity decision, testable without processes.
fn classify_identity(
    exists: bool,
    want_token: Option<&str>,
    live_token: Option<&str>,
    exe_matches: bool,
) -> Identity {
    if !exists {
        return Identity::Gone;
    }
    if let Some(want) = want_token {
        match live_token {
            Some(live) if live == want => {}
            Some(_) => return Identity::Replaced,
            None => return Identity::Unknown,
        }
    }
    if !exe_matches {
        return Identity::Replaced;
    }
    Identity::Ours
}

/// Is `pid` still the daemon whose executable was `exe` and whose process start
/// token was `start`? A pid that died and was reused is NOT ours, so `down`
/// never kills a stranger.
fn identity_of(pid: u32, exe: Option<&Path>, start: Option<&str>) -> Identity {
    let exists = platform::process_exists(pid);
    let live_token = if start.is_some() {
        platform::process_start_token(pid)
    } else {
        None
    };
    let exe_matches = match (platform::process_exe_path(pid), exe) {
        (Some(live), Some(exe)) => crate::same_executable(&live, exe),
        _ => true,
    };
    classify_identity(exists, start, live_token.as_deref(), exe_matches)
}

/// Identity for the DESTRUCTIVE path: without a recorded start token, a live
/// same-pid process is never assumed to be ours (Unknown), even if the
/// executable matches. Non-destructive lock-holder checks keep exe-only
/// semantics via [`still_ours`].
fn identity_for_exit(pid: u32, exe: Option<&Path>, start: Option<&str>) -> Identity {
    let id = identity_of(pid, exe, start);
    if start.is_none() && id == Identity::Ours {
        Identity::Unknown
    } else {
        id
    }
}

/// May `down` force-terminate `pid` right now? Only when the recorded start
/// token is present and the pid is still that exact incarnation. Used where a
/// daemon cannot be asked at all (a Windows daemon with no stop event): the
/// same rule as the force step in [`await_exit`], so no path terminates a
/// recycled pid or one whose identity cannot be read.
pub(crate) fn safe_to_force(pid: u32, exe: Option<&Path>, start: Option<&str>) -> bool {
    start.is_some() && identity_for_exit(pid, exe, start) == Identity::Ours
}

fn still_ours(pid: u32, exe: Option<&Path>, start: Option<&str>) -> bool {
    identity_of(pid, exe, start) == Identity::Ours
}

/// Wait until the original process is gone OR its pid was replaced. `Unknown`
/// keeps waiting (never success).
fn wait_identity(pid: u32, exe: Option<&Path>, start: Option<&str>, within: Duration) -> Identity {
    let until = Instant::now() + within;
    loop {
        match identity_for_exit(pid, exe, start) {
            Identity::Ours | Identity::Unknown => {}
            other => return other,
        }
        if Instant::now() >= until {
            return identity_for_exit(pid, exe, start);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// After SIGTERM (or a service-manager stop) went to `pid`: make sure it exits,
/// and only return Ok once it has. Resumes it first if it is stopped, kills it
/// after [`TERM_GRACE`], and errors if even force-termination does not end it.
/// The bool says the pid now names a DIFFERENT process (so the pidfile belongs
/// to that one and must not be deleted).
pub(crate) fn await_exit(
    pid: u32,
    exe: Option<&Path>,
    start: Option<&str>,
) -> Result<(Stopped, bool)> {
    let was_stopped = platform::process_stopped(pid) == Some(true);
    let _ = platform::escalate(pid, Escalate::Continue);
    let politely = if was_stopped { Stopped::Resumed } else { Stopped::Asked };
    match wait_identity(pid, exe, start, TERM_GRACE) {
        Identity::Gone => return Ok((politely, false)),
        Identity::Replaced => return Ok((politely, true)),
        Identity::Unknown => {
            bail!(
                "the daemon (pid {pid}) is still running but its process start token cannot be read, so it cannot be safely verified or force-terminated. The pidfile is kept."
            );
        }
        Identity::Ours => {}
    }
    // Without an incarnation token we cannot distinguish a same-pid replacement
    // from the daemon, so never force-terminate on executable path alone.
    if start.is_none() {
        bail!(
            "the daemon (pid {pid}) did not exit within {}s and this platform cannot provide a process start token, so force-termination cannot be made safe. The pidfile is kept.",
            TERM_GRACE.as_secs()
        );
    }
    // Forced termination only if this is STILL the exact daemon we recorded.
    let mut forced = false;
    if identity_for_exit(pid, exe, start) == Identity::Ours {
        match platform::escalate(pid, Escalate::Kill) {
            Ok(()) => forced = true,
            Err(e) => {
                if identity_for_exit(pid, exe, start) == Identity::Ours {
                    bail!(
                        "the daemon (pid {pid}) did not exit within {}s, and force-termination failed ({e}); it is still running. The pidfile is kept.",
                        TERM_GRACE.as_secs()
                    );
                }
            }
        }
    }
    let stopped = stopped_after(forced, politely);
    match wait_identity(pid, exe, start, KILL_GRACE) {
        Identity::Gone => Ok((stopped, false)),
        Identity::Replaced => Ok((stopped, true)),
        Identity::Unknown => bail!(
            "the daemon (pid {pid}) is still running but its process start token cannot be read after force-termination. The pidfile is kept."
        ),
        Identity::Ours => bail!(
            "the daemon (pid {pid}) is still running {}s after force-termination{}. The pidfile is kept so `tunlion status` still sees it.",
            KILL_GRACE.as_secs(),
            match platform::process_stopped(pid) {
                Some(true) => " (it is stopped by a debugger or tracer)",
                _ => "",
            }
        ),
    }
}

/// Does `pidfile` still name the daemon we stopped? A replacement that wrote
/// its own pid (or reused the same pid as a new incarnation) must keep it.
pub(crate) fn pidfile_names_stopped(
    pidfile: &Path,
    stopped_pid: u32,
    stopped_start: Option<&str>,
) -> bool {
    let Ok(raw) = std::fs::read_to_string(pidfile) else { return false };
    let named = raw
        .lines()
        .next()
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<u32>().ok());
    if named != Some(stopped_pid) {
        return false;
    }
    match stopped_start {
        Some(want) => match platform::process_start_token(stopped_pid) {
            // Still the old incarnation (a zombie not yet reaped): keeping the
            // file is harmless; the caller only removes after exit.
            Some(live) => live == want,
            // Gone: the pidfile names the daemon we stopped.
            None => true,
        },
        None => true,
    }
}

/// Atomically remove the pidfile only if it still names the stopped daemon,
/// serialized against a replacement's `up` by the same instance lock `up` takes
/// before `write_pidfile`. Returns true only when the file was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PidfileRemoval {
    Removed,
    Missing,
    /// Another process (a serving daemon or a starting replacement) holds the
    /// election lock.
    LockBusy,
    /// The lock could not even be opened/queried.
    LockError(String),
    /// The file names another pid/incarnation.
    NotOurs,
    /// The file was ours but the unlink failed.
    RemoveFailed(String),
}

fn remove_pidfile_with<F>(
    pidfile: &Path,
    lock_path: &Path,
    stopped_pid: u32,
    stopped_start: Option<&str>,
    remove: F,
) -> PidfileRemoval
where
    F: FnOnce(&Path) -> std::io::Result<()>,
{
    if !pidfile.exists() {
        return PidfileRemoval::Missing;
    }
    match platform::InstanceLock::try_acquire(lock_path) {
        Ok(Some(_lock)) => {}
        Ok(None) => return PidfileRemoval::LockBusy,
        Err(e) => return PidfileRemoval::LockError(e.to_string()),
    }
    if !pidfile_names_stopped(pidfile, stopped_pid, stopped_start) {
        return PidfileRemoval::NotOurs;
    }
    match remove(pidfile) {
        Ok(()) => PidfileRemoval::Removed,
        Err(e) => PidfileRemoval::RemoveFailed(e.to_string()),
    }
}

pub(crate) fn remove_pidfile_if_stopped(
    pidfile: &Path,
    lock_path: &Path,
    stopped_pid: u32,
    stopped_start: Option<&str>,
) -> PidfileRemoval {
    remove_pidfile_with(pidfile, lock_path, stopped_pid, stopped_start, |p| {
        std::fs::remove_file(p)
    })
}

fn marker_path() -> PathBuf {
    platform::Paths::config_path("down.marker")
}

/// `down` is about to stop the daemon. Best effort: a read-only config dir
/// only costs the startup message its hint.
pub(crate) fn mark_down(pid: u32) {
    // Owner-only like everything else in the config dir: under umask 0000 a
    // plain write left it 0666 (hostile-env gate U).
    let _ = platform::SecretFile::write_str(&marker_path(), &format!("{pid}\n"));
}

/// Did a `tunlion down` run at or after `since`? An `up --detach` asks this
/// when the daemon it just spawned died during startup.
pub(crate) fn stopped_by_down_since(since: SystemTime) -> bool {
    std::fs::metadata(marker_path())
        .and_then(|m| m.modified())
        .map(|t| t >= since)
        .unwrap_or(false)
}

/// Who holds the daemon's single-instance election.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    /// A daemon is up and wrote its pidfile.
    Serving(u32),
    /// A daemon holds the election and has not written its pidfile yet.
    Starting(u32),
    /// The holder exists but is stopped (SIGSTOP): it serves nothing.
    Stopped(u32),
    /// The lock is held but no process could be named.
    Unknown,
}

/// The pure decision behind [`lock_holder`], so every combination is testable.
/// `pidfile` is the daemon the pidfile names (if alive and ours); `recorded` is
/// the pid the lock holder wrote into the lock (if alive and ours); `stopped`
/// says whether a pid is stopped.
pub(crate) fn classify(
    pidfile: Option<u32>,
    recorded: Option<u32>,
    stopped: impl Fn(u32) -> bool,
) -> Holder {
    match (pidfile, recorded) {
        (Some(p), _) if stopped(p) => Holder::Stopped(p),
        (Some(p), _) => Holder::Serving(p),
        (None, Some(r)) if stopped(r) => Holder::Stopped(r),
        (None, Some(r)) => Holder::Starting(r),
        (None, None) => Holder::Unknown,
    }
}

/// The process holding this config dir's daemon election, read WITHOUT
/// taking the lock: `status` runs at any moment, and taking the lock even for
/// an instant could make a daemon starting at that instant lose its own
/// election. The kernel's answer where there is one (Linux); elsewhere the
/// pid the holder recorded in the lock, while that pid still runs this
/// executable (a daemon that exited leaves its pid in the file).
pub(crate) fn election_holder() -> Option<u32> {
    let lock = platform::Paths::config_path("up.lock");
    match platform::instance_lock_holder(&lock) {
        platform::LockHolder::Held(Some(pid)) => Some(pid),
        platform::LockHolder::Free => None,
        // The lock file keeps a dead daemon's pid, and a pid can be reused:
        // only a live process whose executable is READ and is this one
        // counts. An unreadable executable is not taken as a match here (it
        // is in `still_ours`), so a reused pid never reads as starting.
        platform::LockHolder::Held(None) | platform::LockHolder::Unknown => {
            let exe = std::env::current_exe().ok()?;
            platform::InstanceLock::recorded_owner(&lock).filter(|p| {
                platform::process_exists(*p)
                    && platform::process_exe_path(*p).is_some_and(|live| crate::same_executable(&live, &exe))
            })
        }
    }
}

/// Name the process holding the election at `lock_path`, waiting briefly for a
/// winner that has just taken the lock to record itself.
pub(crate) fn lock_holder(lock_path: &Path) -> Holder {
    let exe = std::env::current_exe().ok();
    let ours = |pid: u32| still_ours(pid, exe.as_deref(), None);
    let stopped = |pid: u32| platform::process_stopped(pid) == Some(true);
    let mut last = Holder::Unknown;
    for _ in 0..20 {
        let recorded = holder_pid(lock_path).filter(|p| ours(*p));
        last = classify(crate::daemon_alive(), recorded, stopped);
        if matches!(last, Holder::Serving(_) | Holder::Stopped(_)) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    last
}

/// The daemon holding the election when the pidfile names nobody: the state an
/// older `down` left behind when it deleted the pidfile of a daemon that never
/// exited. Only a holder that recorded its pid, and is still this executable,
/// is returned; `down` stops it like any other.
pub(crate) fn orphaned_lock_holder() -> Option<u32> {
    let lock_path = platform::Paths::config_path("up.lock");
    let exe = std::env::current_exe().ok();
    holder_pid(&lock_path).filter(|p| still_ours(*p, exe.as_deref(), None))
}

/// The pid holding the election lock at `lock_path`, read without taking it.
/// The kernel's answer (/proc/locks) where there is one; elsewhere the pid the
/// holder recorded in the lock file, trusted only while the lock is held.
fn holder_pid(lock_path: &Path) -> Option<u32> {
    match platform::instance_lock_holder(lock_path) {
        platform::LockHolder::Held(Some(pid)) => Some(pid),
        platform::LockHolder::Free => None,
        platform::LockHolder::Held(None) => platform::InstanceLock::recorded_owner(lock_path),
        // The platform cannot say who holds it. Ask the lock itself: if it can
        // be taken nobody holds it (we drop it at once); if not, the holder's
        // own record names it.
        platform::LockHolder::Unknown => match platform::InstanceLock::try_acquire(lock_path) {
            Ok(None) => platform::InstanceLock::recorded_owner(lock_path),
            _ => None,
        },
    }
}

/// What `up` says when it lost the election. Ok only when a daemon that can
/// serve holds it; a stopped holder or an unnamed one is an error, because
/// "already running" would be false.
pub(crate) fn report_holder(h: Holder, lock_path: &Path) -> Result<()> {
    match h {
        Holder::Serving(pid) => {
            crate::up_logs::already_running(Some(pid));
            Ok(())
        }
        Holder::Starting(pid) => {
            crate::ui::say(&format!(
                "  {} daemon already running (pid {pid}, still starting); nothing to do",
                crate::ui::paint(crate::ui::Tone::Ok, crate::ui::glyph_ok())
            ));
            Ok(())
        }
        Holder::Stopped(pid) => bail!(
            "a daemon (pid {pid}) holds the lock but is suspended (SIGSTOP), so nothing is serving. `tunlion down` stops it (or `kill -CONT {pid}` resumes it); then `tunlion up`."
        ),
        Holder::Unknown => bail!(
            "another process holds the daemon lock {} but no running daemon could be identified. If `tunlion status` says not running, find the holder with `fuser {}` and stop it, then `tunlion up`.",
            lock_path.display(),
            lock_path.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stopped_holder_is_never_called_running() {
        assert_eq!(classify(Some(7), None, |_| true), Holder::Stopped(7));
        assert_eq!(classify(None, Some(9), |p| p == 9), Holder::Stopped(9));
    }

    #[test]
    fn holders_are_named_not_guessed() {
        assert_eq!(classify(Some(7), Some(7), |_| false), Holder::Serving(7));
        assert_eq!(classify(None, Some(9), |_| false), Holder::Starting(9));
        // The defect: no pidfile and no recorded owner used to print
        // "already running (starting)". Now it is Unknown, which `up` refuses.
        assert_eq!(classify(None, None, |_| false), Holder::Unknown);
    }

    #[test]
    fn only_serving_or_starting_is_success() {
        let p = Path::new("/x/up.lock");
        assert!(report_holder(Holder::Stopped(3), p).unwrap_err().to_string().contains("suspended"));
        assert!(report_holder(Holder::Unknown, p).unwrap_err().to_string().contains("/x/up.lock"));
    }

    #[test]
    fn stop_notes_say_what_was_done() {
        assert_eq!(Stopped::Asked.note(), "");
        assert!(Stopped::Resumed.note().contains("resumed"));
        // The wording per platform is pinned in platform's own test.
        assert_eq!(Stopped::Killed.note(), platform::FORCED_STOP_NOTE);
    }

    /// The forced path must require the recorded process incarnation, not only
    /// the executable path: a recycled pid running the same tunlion binary is
    /// a different process.
    #[test]
    fn a_reused_pid_is_not_ours_even_with_the_same_executable() {
        let pid = std::process::id();
        if let Some(token) = platform::process_start_token(pid) {
            assert!(still_ours(pid, None, Some(&token)), "this incarnation is ours");
            assert!(
                !still_ours(pid, None, Some("0")),
                "same pid, different start token must never be ours"
            );
        }
    }

    /// The no-listener path (an older Windows daemon) terminates without asking
    /// first, so it must hold the same incarnation rule as the forced step.
    #[test]
    fn force_without_asking_requires_this_exact_incarnation() {
        let pid = std::process::id();
        assert!(!safe_to_force(pid, None, None), "no token, no force");
        assert!(!safe_to_force(pid, None, Some("0")), "a different incarnation is never forced");
        assert!(!safe_to_force(u32::MAX - 1, None, Some("0")), "a gone pid is not forced");
        if let Some(token) = platform::process_start_token(pid) {
            assert!(safe_to_force(pid, None, Some(&token)), "this exact incarnation may be");
        }
    }

    #[test]
    fn token_absent_is_not_ours_for_the_destructive_path() {
        assert_eq!(
            identity_for_exit(std::process::id(), None, None),
            Identity::Unknown,
            "no token => never assume a live same-pid process is ours"
        );
        assert_eq!(
            identity_for_exit(u32::MAX - 1, None, None),
            Identity::Gone,
            "a dead pid is still gone"
        );
    }

    #[test]
    fn killed_is_only_claimed_when_a_force_was_attempted() {
        assert_eq!(stopped_after(false, Stopped::Asked), Stopped::Asked);
        assert_eq!(stopped_after(false, Stopped::Resumed), Stopped::Resumed);
        assert_eq!(stopped_after(true, Stopped::Asked), Stopped::Killed);
    }

    #[test]
    fn identity_distinguishes_gone_replaced_and_unreadable_token() {
        assert_eq!(classify_identity(false, None, None, true), Identity::Gone);
        assert_eq!(
            classify_identity(true, Some("a"), Some("b"), true),
            Identity::Replaced
        );
        assert_eq!(
            classify_identity(true, Some("a"), None, true),
            Identity::Unknown,
            "an unreadable token must fail closed, not look gone"
        );
        assert_eq!(
            classify_identity(true, Some("a"), Some("a"), false),
            Identity::Replaced
        );
        assert_eq!(
            classify_identity(true, Some("a"), Some("a"), true),
            Identity::Ours
        );
    }

    /// `down` must not delete a pidfile that a replacement wrote while the old
    /// daemon exited.
    #[test]
    fn a_replacement_pidfile_is_not_removed() {
        let dir = std::env::temp_dir().join(format!("tunlion-pidfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("up.pid");
        std::fs::write(&p, "4242\n").unwrap();
        assert!(pidfile_names_stopped(&p, 4242, None), "old pid still named");
        assert!(!pidfile_names_stopped(&p, 4243, None), "replacement pid differs");
        // Same pid but a different incarnation: process_start_token(current) is
        // not the recorded token.
        std::fs::write(&p, format!("{}\n", std::process::id())).unwrap();
        if let Some(t) = platform::process_start_token(std::process::id()) {
            assert!(!pidfile_names_stopped(&p, std::process::id(), Some("0")));
            assert!(pidfile_names_stopped(&p, std::process::id(), Some(&t)));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pidfile_removal_outcomes_are_distinct_and_truthful() {
        let dir = std::env::temp_dir().join(format!("tunlion-pidfile-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("up.pid");
        let lock = dir.join("up.lock");
        std::fs::write(&pidfile, "4242\n").unwrap();

        // Busy: a live holder keeps the file.
        let held = platform::InstanceLock::try_acquire(&lock).unwrap().expect("lock");
        assert_eq!(
            remove_pidfile_if_stopped(&pidfile, &lock, 4242, None),
            PidfileRemoval::LockBusy
        );
        drop(held);

        // Not ours: free lock, different pid.
        assert_eq!(
            remove_pidfile_if_stopped(&pidfile, &lock, 4243, None),
            PidfileRemoval::NotOurs
        );

        // Ours but unlink fails: distinct from NotOurs.
        std::fs::write(&pidfile, "4242\n").unwrap();
        let failed = remove_pidfile_with(&pidfile, &lock, 4242, None, |_| {
            Err(std::io::Error::other("simulated unlink failure"))
        });
        assert!(matches!(failed, PidfileRemoval::RemoveFailed(_)), "{failed:?}");
        assert!(pidfile.exists(), "a failed unlink keeps the file");

        // Lock open/query failure is its own outcome, not "busy".
        let bad_lock = dir.join("not-a-dir").join("up.lock");
        std::fs::write(dir.join("not-a-dir"), b"x").unwrap();
        assert!(matches!(
            remove_pidfile_if_stopped(&pidfile, &bad_lock, 4242, None),
            PidfileRemoval::LockError(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A replacement that takes the election lock and writes its own pidfile
    /// must not have that file removed by the old `down`.
    #[test]
    fn a_concurrent_replacement_pidfile_survives_remove() {
        let dir = std::env::temp_dir().join(format!("tunlion-pidfile-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("up.pid");
        let lock = dir.join("up.lock");

        // The replacement is starting: it holds the election lock.
        let replacement = platform::InstanceLock::try_acquire(&lock)
            .unwrap()
            .expect("replacement lock");
        std::fs::write(&pidfile, "777777\n").unwrap();
        assert_eq!(
            remove_pidfile_if_stopped(&pidfile, &lock, 777777, None),
            PidfileRemoval::LockBusy,
            "old down must not remove a replacement's pidfile"
        );
        assert!(pidfile.exists());
        drop(replacement);

        // The lock is free and the file still names the stopped daemon: remove.
        std::fs::write(&pidfile, format!("{}\n", u32::MAX - 1)).unwrap();
        assert_eq!(
            remove_pidfile_if_stopped(&pidfile, &lock, u32::MAX - 1, None),
            PidfileRemoval::Removed
        );
        assert!(!pidfile.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pid with no process behind it is gone, whatever executable we expected.
    #[test]
    fn a_dead_pid_is_not_ours() {
        // pid_max on Linux is at most 2^22; this one cannot exist.
        assert!(!still_ours(u32::MAX - 1, None, None));
        assert_eq!(
            wait_identity(u32::MAX - 1, None, None, Duration::from_millis(1)),
            Identity::Gone
        );
    }
}
