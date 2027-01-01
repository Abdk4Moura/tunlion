//! Which `tunlion` binary runs the app's commands (#899).
//!
//! The app ships its own `tunlion` (the sidecar, [`crate::cli_exe`]). When it
//! attaches to a daemon someone else started, that daemon may be a newer
//! build than the sidecar: then reads such as `requests --json` and
//! `devices --json` through the sidecar show an older view than the daemon
//! has, and writes go through code older than the daemon they talk to.
//!
//! So, in attach mode, the app runs its commands through the attached
//! daemon's own binary when it is newer than the sidecar, and through the
//! sidecar otherwise. The daemon's binary is used only when:
//! - its path comes from the OS for the daemon's pid (`/proc/PID/exe` on
//!   Linux, `proc_pidpath` on macOS), never from anything the process says
//!   about itself;
//! - that pid is the one `status --json` names (and the daemon record, when
//!   there is one), and the process runs as this user;
//! - the file is a regular executable owned by this user or root and not
//!   world-writable, in a directory owned by this user or root and not
//!   world-writable;
//! - its `--version` is newer than the sidecar's (or the same version from
//!   another commit, which no date can order: then the daemon's own build is
//!   the one that matches what it runs).
//!
//! Anything else (no such file, unreadable, foreign, older, Windows, where
//! the app cannot ask the OS for another user's binary safely) leaves the
//! sidecar in place. If the sidecar is then older than the running daemon,
//! the tray says so in its menu.
//!
//! The tray decides; the popover and the window process follow the tray's
//! choice through `state.json`, and check the file again before running it.

use crate::DaemonStatus;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// A `tunlion --version` line, parsed:
/// `tunlion 0.9.4 (9f067fa 2026-12-02 profile=release)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    /// Read and ordered by `version_order`, the one place that does.
    pub version: crate::version_order::Version,
    /// The short commit, or `dev`.
    pub sha: String,
    /// The build date (`YYYY-MM-DD`), when stamped.
    pub date: Option<String>,
}

impl Build {
    /// From `tunlion --version`. None when it is not that shape.
    pub fn parse(line: &str) -> Option<Build> {
        let line = line.lines().find(|l| !l.trim().is_empty())?.trim();
        let line = line.strip_prefix("tunlion").unwrap_or(line).trim_start();
        let (ver, rest) = line.split_once(' ').unwrap_or((line, ""));
        let version = crate::version_order::Version::parse(ver)?;
        let inner = rest.trim().strip_prefix('(').and_then(|r| r.split(')').next()).unwrap_or("");
        let mut words = inner.split_whitespace();
        let sha = words.next().filter(|s| !s.contains('=')).unwrap_or("dev").to_string();
        let date = words.next().filter(|d| is_date(d)).map(str::to_string);
        Some(Build { version, sha, date })
    }

    /// From the daemon record `status --json` reports (version and commit;
    /// no date).
    pub fn from_info(i: &crate::api_types::DaemonInfo) -> Option<Build> {
        let version = crate::version_order::Version::parse(&i.version)?;
        Some(Build { version, sha: i.sha.clone(), date: None })
    }

    /// `0.9.4 9f067fa`, for logs.
    pub fn short(&self) -> String {
        format!("{} {}", self.version.short(), self.sha)
    }
}

fn is_date(d: &str) -> bool {
    let b = d.as_bytes();
    b.len() == 10 && b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// How build `a` relates to build `b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Newer,
    Same,
    Older,
    /// The same version from different commits, with no date to order them.
    Unordered,
}

/// Compare `a` with `b`: version first (a pre-release before its release),
/// then the build date when both have one. Pure.
pub fn compare(a: &Build, b: &Build) -> Order {
    use std::cmp::Ordering::*;
    match a.version.cmp(&b.version) {
        Greater => return Order::Newer,
        Less => return Order::Older,
        Equal => {}
    }
    if a.sha == b.sha && a.sha != "dev" {
        return Order::Same;
    }
    match (&a.date, &b.date) {
        (Some(x), Some(y)) if x > y => Order::Newer,
        (Some(x), Some(y)) if x < y => Order::Older,
        _ => Order::Unordered,
    }
}

/// Why a file may not be run. Pure: `owner` and `mode` are the file's,
/// `me` this process's effective uid.
pub fn owner_mode_ok(owner: u32, mode: u32, me: u32) -> Result<(), &'static str> {
    if owner != me && owner != 0 {
        return Err("owned by another user");
    }
    if mode & 0o002 != 0 {
        return Err("world-writable");
    }
    Ok(())
}

/// Check a binary before the app runs it: a regular, executable file owned
/// by this user or root, not world-writable, in a directory with the same
/// properties. Returns its canonical path (symlinks resolved, so the checks
/// are about the file that runs).
#[cfg(unix)]
pub fn validate_exe(p: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let me = unsafe { libc::geteuid() };
    let c = p.canonicalize().map_err(|e| format!("{}: {e}", p.display()))?;
    let m = std::fs::metadata(&c).map_err(|e| format!("{}: {e}", c.display()))?;
    if !m.is_file() {
        return Err(format!("{}: not a file", c.display()));
    }
    if m.mode() & 0o111 == 0 {
        return Err(format!("{}: not executable", c.display()));
    }
    owner_mode_ok(m.uid(), m.mode(), me).map_err(|why| format!("{}: {why}", c.display()))?;
    let dir = c.parent().ok_or_else(|| format!("{}: no directory", c.display()))?;
    let d = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    owner_mode_ok(d.uid(), d.mode(), me).map_err(|why| format!("{}: directory {why}", dir.display()))?;
    Ok(c)
}

/// Windows: the app does not run another binary than its own.
#[cfg(not(unix))]
pub fn validate_exe(p: &Path) -> Result<PathBuf, String> {
    Err(format!("{}: only the bundled tunlion runs on this OS", p.display()))
}

/// The OS's word on which file process `pid` runs, and that it runs as this
/// user. Never what the process says about itself.
#[cfg(target_os = "linux")]
pub fn process_exe(pid: u32) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let me = unsafe { libc::geteuid() };
    let owner = std::fs::metadata(format!("/proc/{pid}")).map_err(|e| format!("pid {pid}: {e}"))?.uid();
    if owner != me {
        return Err(format!("pid {pid} runs as another user"));
    }
    let p = std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|e| format!("pid {pid}: {e}"))?;
    if p.to_string_lossy().ends_with(" (deleted)") {
        return Err(format!("pid {pid}: its binary was replaced or removed"));
    }
    Ok(p)
}

#[cfg(target_os = "macos")]
pub fn process_exe(pid: u32) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStrExt;
    let me = unsafe { libc::geteuid() };
    let ipid = i32::try_from(pid).map_err(|_| format!("pid {pid}: out of range"))?;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let n = unsafe { libc::proc_pidinfo(ipid, libc::PROC_PIDTBSDINFO, 0, &mut info as *mut _ as *mut libc::c_void, size) };
    if n != size {
        return Err(format!("pid {pid}: no such process of this user"));
    }
    if info.pbi_uid != me {
        return Err(format!("pid {pid} runs as another user"));
    }
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most `buf.len()` bytes and returns the length.
    let n = unsafe { libc::proc_pidpath(ipid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n <= 0 {
        return Err(format!("pid {pid}: no path"));
    }
    buf.truncate(n as usize);
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&buf)))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn process_exe(pid: u32) -> Result<PathBuf, String> {
    Err(format!("pid {pid}: not looked up on this OS"))
}

/// What the app runs its commands with, and what the menu says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choice {
    /// The attached daemon's binary, checked; None: the sidecar.
    pub cli: Option<PathBuf>,
    /// The sidecar is older than the running daemon and the daemon's binary
    /// cannot be used: one plain menu line.
    pub skew: Option<String>,
}

/// The menu line for a sidecar older than the daemon. Short: a menu is as
/// wide as its longest line.
pub const SKEW_LINE: &str = "This app's tunlion is older than the running one";

/// Decide. `sidecar`: the bundled binary's build (None: unknown). `exe`: the
/// daemon's binary, checked, with its build, or why it cannot be used.
/// `running`: the build the daemon record says runs. Pure.
pub fn choose(sidecar: Option<&Build>, exe: Result<(PathBuf, Build), String>, running: Option<&Build>) -> (Choice, String) {
    let exe_why = match exe {
        Ok((p, b)) => {
            let order = sidecar.map(|s| compare(&b, s));
            match order {
                // Unknown sidecar: the checked daemon binary is the one
                // known to speak to this daemon.
                None | Some(Order::Newer) | Some(Order::Unordered) => {
                    let why = format!("using the daemon's tunlion {} at {}", b.short(), p.display());
                    return (Choice { cli: Some(p), skew: None }, why);
                }
                Some(Order::Older) => format!("the daemon's tunlion {} is older than the app's", b.short()),
                Some(Order::Same) => format!("the daemon's tunlion {} is the app's build", b.short()),
            }
        }
        Err(e) => e,
    };
    // The sidecar runs everything. Is it behind the daemon?
    let behind = matches!((running, sidecar), (Some(r), Some(s)) if compare(r, s) == Order::Newer);
    let skew = behind.then(|| SKEW_LINE.to_string());
    (Choice { cli: None, skew }, format!("using the app's tunlion ({exe_why})"))
}

/// Run `exe --version` (bounded). None when it does not answer like tunlion:
/// a candidate that refuses, says nothing or cannot run is never used.
pub fn build_of(exe: &Path) -> Option<Build> {
    match crate::run_exe(exe, &["--version"], Duration::from_secs(5)) {
        crate::DaemonReply::Answered(out) => Build::parse(&out),
        crate::DaemonReply::Refused(_) | crate::DaemonReply::NoAnswer(_) => None,
    }
}

// ---------------------------------------------------------------------------
// The process-wide choice

/// The tray's own decision: None in every other process (the popover and
/// the window follow the tray). Some(None): the sidecar. Some(Some(p)): p.
static CHOSEN: Mutex<Option<Option<PathBuf>>> = Mutex::new(None);

/// The binary commands run with in this process: the chosen daemon binary,
/// else the sidecar. TUNLION_DESKTOP_CLI always wins (development and the
/// weight harness name their binary explicitly).
///
/// One rule, every time: the tray decides, and a window or popover process
/// reads the tray's current choice for each command (state.json, the file
/// checked again before it runs). A choice kept from the process's first
/// command made a window opened before the tray's first decision run the
/// sidecar for its whole life, and the next window the daemon's binary.
pub fn command_exe() -> PathBuf {
    if std::env::var_os("TUNLION_DESKTOP_CLI").is_some() {
        return crate::cli_exe();
    }
    let tray = CHOSEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let chosen = match tray {
        Some(c) => c,
        None => {
            let shared: crate::Shared = crate::read_json(&crate::state_file("state.json")).unwrap_or_default();
            shared.cli.and_then(|p| validate_exe(Path::new(&p)).ok())
        }
    };
    chosen.unwrap_or_else(crate::cli_exe)
}

/// Set this process's choice (the tray, after each status).
pub fn set_chosen(p: Option<PathBuf>) {
    *CHOSEN.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
}

/// The chosen daemon binary, if any (not the sidecar).
pub fn chosen() -> Option<PathBuf> {
    if std::env::var_os("TUNLION_DESKTOP_CLI").is_some() {
        return None;
    }
    CHOSEN.lock().unwrap_or_else(|e| e.into_inner()).clone().flatten()
}

/// The tray's resolver: it looks again only when the daemon (its pid) or
/// its binary on disk changes, so a steady state costs a readlink and a
/// stat per poll and no process.
#[derive(Default)]
pub struct Resolver {
    /// What the last decision was made for: pid and the binary's identity.
    key: Option<(u32, PathBuf, u64, i64)>,
    sidecar: Option<Option<Build>>,
    last: Choice,
    last_why: Option<String>,
}

impl Resolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// The decision for this status, applied to the process (set_chosen).
    /// Returns it, and a log line when the reason changed.
    pub fn update(&mut self, st: &crate::DaemonReply<DaemonStatus>) -> (Choice, Option<String>) {
        // Only a status that answered names a daemon to run commands with;
        // a refusal or no answer leaves the app's own tunlion.
        let st = match st {
            crate::DaemonReply::Answered(s) => Some(s),
            crate::DaemonReply::Refused(_) | crate::DaemonReply::NoAnswer(_) => None,
        };
        let (choice, why) = self.decide(st);
        set_chosen(choice.cli.clone());
        self.last = choice.clone();
        // Each reason is said once, not on every poll.
        let why = why.filter(|w| self.last_why.as_ref() != Some(w));
        if why.is_some() {
            self.last_why = why.clone();
        }
        (choice, why)
    }

    fn decide(&mut self, st: Option<&DaemonStatus>) -> (Choice, Option<String>) {
        if std::env::var_os("TUNLION_DESKTOP_CLI").is_some() {
            self.key = None;
            return (Choice::default(), None);
        }
        let Some(st) = st.filter(|s| s.running) else {
            self.key = None;
            return (Choice::default(), None);
        };
        let Some(pid) = st.pid else {
            self.key = None;
            return (Choice::default(), None);
        };
        // The daemon record, when there is one, must name the same pid.
        if st.info.as_ref().is_some_and(|i| i.pid != pid) {
            self.key = None;
            return (Choice::default(), Some(format!("status names pid {pid} but the daemon record another; using the app's tunlion")));
        }
        let running = st.info.as_ref().and_then(Build::from_info);
        let exe = process_exe(pid).and_then(|p| validate_exe(&p));
        // The daemon runs the sidecar itself (the app started it): nothing
        // to decide, and nothing to run.
        let sidecar_path = crate::cli_exe().canonicalize().ok();
        if sidecar_path.is_some() && exe.as_ref().ok() == sidecar_path.as_ref() {
            self.key = None;
            return (Choice::default(), None);
        }
        let key = exe.as_ref().ok().and_then(|p| file_key(p).map(|(len, mtime)| (pid, p.clone(), len, mtime)));
        if key.is_some() && key == self.key {
            return (self.last.clone(), None);
        }
        let sidecar = self.sidecar.get_or_insert_with(|| build_of(&crate::cli_exe())).clone();
        let exe = exe.and_then(|p| match build_of(&p) {
            Some(b) => Ok((p, b)),
            None => Err(format!("{}: did not report a tunlion version", p.display())),
        });
        let (choice, why) = choose(sidecar.as_ref(), exe, running.as_ref());
        self.key = key;
        (choice, Some(why))
    }
}

#[cfg(unix)]
fn file_key(p: &Path) -> Option<(u64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some((m.len() ^ (m.ino() << 20), m.mtime()))
}

#[cfg(not(unix))]
fn file_key(p: &Path) -> Option<(u64, i64)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.len(), 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(s: &str) -> Build {
        Build::parse(s).unwrap()
    }

    #[test]
    fn version_lines_parse() {
        let x = b("tunlion 0.9.4 (9f067fa 2026-12-02 profile=release)\n");
        assert_eq!(x, Build { version: crate::version_order::Version::parse("0.9.4").unwrap(), sha: "9f067fa".into(), date: Some("2026-12-02".into()) });
        let d = b("tunlion 0.9.4 (dev unstamped profile=debug)");
        assert_eq!((d.sha.as_str(), d.date), ("dev", None));
        assert!(b("tunlion 0.9.5-beta.2 (abc 2026-01-01 profile=release)").version.is_pre());
        assert_eq!(b("0.10.0").version.core, (0, 10, 0));
        assert_eq!(Build::parse("tunlion-desktop 1.0"), None);
        assert_eq!(Build::parse(""), None);
        assert_eq!(Build::parse("sh: not found"), None);
    }

    /// #899: the owner's Mac. The daemon is 9eca779, the sidecar 1ab512c,
    /// both 0.9.4, built on different days.
    #[test]
    fn skew_is_detected_by_version_then_date() {
        let side = b("tunlion 0.9.4 (1ab512c 2026-11-28 profile=release)");
        let daemon = b("tunlion 0.9.4 (9eca779 2026-12-01 profile=release)");
        assert_eq!(compare(&daemon, &side), Order::Newer);
        assert_eq!(compare(&side, &daemon), Order::Older);
        assert_eq!(compare(&side, &side.clone()), Order::Same);
        assert_eq!(compare(&b("tunlion 0.9.5 (a 2026-01-01 profile=release)"), &side), Order::Newer);
        assert_eq!(compare(&b("tunlion 0.10.0 (a 2026-01-01 profile=release)"), &b("tunlion 0.9.9 (b 2026-12-01 profile=release)")), Order::Newer);
        assert_eq!(compare(&b("tunlion 0.9.4-beta.1 (a 2026-12-30 profile=release)"), &side), Order::Older);
        // Same day, different commits: no date orders them.
        let same_day = b("tunlion 0.9.4 (ffff000 2026-11-28 profile=release)");
        assert_eq!(compare(&same_day, &side), Order::Unordered);
        // The daemon record has no date.
        let rec = Build { version: crate::version_order::Version::parse("0.9.4").unwrap(), sha: "9eca779".into(), date: None };
        assert_eq!(compare(&rec, &side), Order::Unordered);
    }

    #[test]
    fn a_newer_checked_daemon_binary_runs_the_commands() {
        let side = b("tunlion 0.9.4 (1ab512c 2026-11-28 profile=release)");
        let daemon = b("tunlion 0.9.4 (9eca779 2026-12-01 profile=release)");
        let p = PathBuf::from("/Users/x/.local/bin/tunlion");
        let (c, _) = choose(Some(&side), Ok((p.clone(), daemon.clone())), Some(&daemon));
        assert_eq!(c, Choice { cli: Some(p.clone()), skew: None });
        // Same version, unordered commits: the daemon's own build.
        let same_day = b("tunlion 0.9.4 (ffff000 2026-11-28 profile=release)");
        assert_eq!(choose(Some(&side), Ok((p.clone(), same_day)), None).0.cli, Some(p.clone()));
        // The very same build: the sidecar, no line.
        assert_eq!(choose(Some(&side), Ok((p.clone(), side.clone())), Some(&side)).0, Choice::default());
    }

    #[test]
    fn an_older_missing_or_refused_daemon_binary_falls_back_to_the_sidecar() {
        let side = b("tunlion 0.9.5 (2222222 2026-12-01 profile=release)");
        let old = b("tunlion 0.9.4 (1111111 2026-11-01 profile=release)");
        let p = PathBuf::from("/opt/tunlion");
        // Older: the sidecar, and no line (the outdated-daemon line covers it).
        let (c, why) = choose(Some(&side), Ok((p, old.clone())), Some(&old));
        assert_eq!(c, Choice::default());
        assert!(why.starts_with("using the app's tunlion"), "{why}");
        // Missing or refused, with the daemon newer: the sidecar and the line.
        let newer = b("tunlion 0.9.6 (3333333 2026-12-02 profile=release)");
        let (c, why) = choose(Some(&side), Err("/x/tunlion: world-writable".into()), Some(&newer));
        assert_eq!(c, Choice { cli: None, skew: Some(SKEW_LINE.into()) });
        assert!(why.contains("world-writable"), "{why}");
        // Refused, daemon not newer: no line.
        assert_eq!(choose(Some(&side), Err("gone".into()), Some(&old)).0, Choice::default());
        // Refused, nothing known about the daemon: no line.
        assert_eq!(choose(Some(&side), Err("gone".into()), None).0, Choice::default());
        assert!(SKEW_LINE.chars().count() <= 56, "a menu is as wide as its longest line");
    }

    #[test]
    fn a_foreign_owned_or_world_writable_file_is_refused() {
        let me = 501;
        assert_eq!(owner_mode_ok(501, 0o100755, me), Ok(()));
        assert_eq!(owner_mode_ok(0, 0o100755, me), Ok(()), "root's binary");
        assert_eq!(owner_mode_ok(502, 0o100755, me), Err("owned by another user"));
        assert_eq!(owner_mode_ok(501, 0o100757, me), Err("world-writable"));
        assert_eq!(owner_mode_ok(0, 0o100777, me), Err("world-writable"));
        assert_eq!(owner_mode_ok(0, 0o040777, 0), Err("world-writable"), "a /tmp-like directory");
    }

    #[cfg(unix)]
    #[test]
    fn validate_exe_checks_the_real_file_and_its_directory() {
        use std::os::unix::fs::PermissionsExt;
        let set = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let dir = std::env::temp_dir().join(format!("tl-which-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set(&dir, 0o755);
        let exe = dir.join("tunlion");
        // Written by a child process, never through a write handle of this
        // one: a child another test spawns between its fork and its exec
        // holds a copy of every open handle, and running a file that a handle
        // still has open for writing fails ("text file busy").
        let wrote = std::process::Command::new("/bin/sh")
            .args(["-c", "printf '%s\\n' '#!/bin/sh' \"$2\" > \"$1\"", "sh"])
            .arg(&exe)
            .arg("echo 'tunlion 0.9.9 (abc1234 2026-12-02 profile=release)'")
            .status()
            .unwrap();
        assert!(wrote.success(), "the fixture was not written");
        set(&exe, 0o755);
        assert_eq!(validate_exe(&exe).unwrap(), exe.canonicalize().unwrap());
        // Through a symlink: the target is what is checked and returned.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&exe, &link).unwrap();
        assert_eq!(validate_exe(&link).unwrap(), exe.canonicalize().unwrap());
        // World-writable file.
        set(&exe, 0o777);
        assert!(validate_exe(&exe).unwrap_err().contains("world-writable"));
        // Not executable.
        set(&exe, 0o644);
        assert!(validate_exe(&exe).unwrap_err().contains("not executable"));
        set(&exe, 0o755);
        // World-writable directory.
        set(&dir, 0o777);
        assert!(validate_exe(&exe).unwrap_err().contains("directory world-writable"));
        set(&dir, 0o755);
        // Missing.
        assert!(validate_exe(&dir.join("nope")).is_err());
        // The fixture answers --version like tunlion.
        assert_eq!(build_of(&exe).map(|b| b.sha), Some("abc1234".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// End to end on Linux: a daemon pid whose binary is checked and run,
    /// but does not answer like tunlion, leaves the sidecar in place; a
    /// status whose record names another pid is not followed at all. The
    /// "daemon" is this test process: its binary is ours, it stays alive,
    /// and `--version` makes the test harness exit non-zero.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_resolver_falls_back_to_the_sidecar() {
        let pid = std::process::id();
        let info = |p: u32| crate::api_types::DaemonInfo {
            api_version: crate::API_VERSION,
            installed_version: None,
            pid: p,
            sha: "9eca779".into(),
            stale_binary: false,
            supervised: None,
            version: "99.0.0".into(),
        };
        let st = DaemonStatus { running: true, responding: true, pid: Some(pid), health: Some("serving".into()), info: Some(info(pid)) };
        let mut r = Resolver::new();
        let (c, why) = r.update(&crate::DaemonReply::Answered(st.clone()));
        assert_eq!(c.cli, None, "{why:?}");
        assert!(why.unwrap_or_default().contains("did not report a tunlion version"));
        assert_eq!(chosen(), None);
        // Steady state: nothing new to say, nothing run again.
        assert_eq!(r.update(&crate::DaemonReply::Answered(st.clone())).1, None);
        // The record names another pid: never followed.
        let other = DaemonStatus { info: Some(info(pid + 1)), ..st.clone() };
        let (c, why) = r.update(&crate::DaemonReply::Answered(other.clone()));
        assert_eq!(c, Choice::default());
        assert!(why.unwrap_or_default().contains("another"));
        // No daemon: the sidecar.
        assert_eq!(r.update(&crate::DaemonReply::NoAnswer(crate::NoAnswer::TimedOut)).0, Choice::default());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_os_names_this_process_binary() {
        let me = process_exe(std::process::id()).unwrap();
        assert_eq!(me, std::env::current_exe().unwrap().canonicalize().unwrap());
        // pid 1 runs as root; refused unless the tests run as root.
        if unsafe { libc::geteuid() } != 0 {
            assert!(process_exe(1).unwrap_err().contains("another user"));
        }
    }
}
