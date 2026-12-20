//! Which build the running daemon is, and whether it is older than the binary
//! now installed where it started from.
//!
//! `tunlion up` writes `up.version` (a [`api::DaemonRecord`]) beside `up.pid`
//! when it starts, and removes it when it stops cleanly. `status`, `status
//! --json` and `doctor` read it back, but only for the daemon that is running
//! now: a record whose pid `daemon_alive` does not confirm is stale and says
//! nothing.
//!
//! A replaced binary (`tunlion update`, a package upgrade, a rebuild) leaves
//! the daemon running the old code. The record holds the executable's identity
//! (device, inode, creation time, size, mtime) from when the daemon started; a different file
//! at that path now, or (Linux) `/proc/<pid>/exe` reading "(deleted)", means
//! the daemon is stale. Nothing restarts it: the person is told how.

use std::path::{Path, PathBuf};
use crate::api_types as api;

pub(crate) fn version_path() -> PathBuf {
    crate::file_io::pidfile().with_file_name("up.version")
}

/// The commit this binary was built from, out of `TUNLION_BUILD_INFO`
/// (`0.9.4 (abc1234 2026-11-29 profile=release)`), or `dev`.
pub(crate) fn build_sha() -> String {
    sha_of(env!("TUNLION_BUILD_INFO"))
}

fn sha_of(info: &str) -> String {
    info.split_once('(')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .filter(|s| !s.is_empty())
        .unwrap_or("dev")
        .to_string()
}

/// A file's identity, or None when it cannot be read.
pub(crate) fn exe_id(path: &Path) -> Option<api::ExeId> {
    let m = std::fs::metadata(path).ok()?;
    let secs = |t: std::io::Result<std::time::SystemTime>| t.ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
    // A file renamed over the path by an installer or `update` is a new file:
    // a new inode on unix, a new file index on Windows
    // (platform::fs_at::file_dev_ino), and its own creation time where the
    // filesystem keeps one, mtime and size otherwise.
    let (dev, ino) = crate::platform::fs_at::file_dev_ino(path).unzip();
    Some(api::ExeId { created: secs(m.created()), dev, ino, len: m.len(), mtime: secs(m.modified()).unwrap_or(0) })
}

/// Whether two identities name the same file. Each field counts only when
/// both sides have it: a record written by an older build carries no
/// dev/inode, and that alone must not read as a replaced binary.
pub(crate) fn same_file(a: &api::ExeId, b: &api::ExeId) -> bool {
    fn agree<T: PartialEq>(x: &Option<T>, y: &Option<T>) -> bool {
        match (x, y) {
            (Some(x), Some(y)) => x == y,
            _ => true,
        }
    }
    a.len == b.len && a.mtime == b.mtime && agree(&a.created, &b.created) && agree(&a.dev, &b.dev) && agree(&a.ino, &b.ino)
}

/// The record for this process, as `up` starts.
fn this_record() -> Option<api::DaemonRecord> {
    let exe = std::env::current_exe().ok()?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    Some(api::DaemonRecord {
        api_version: api::API_VERSION,
        exe_id: exe_id(&exe),
        exe: exe.display().to_string(),
        pid: std::process::id(),
        sha: build_sha(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

/// Write `up.version` for this process: owner-only, through a temporary file
/// in the same directory renamed over the old one, so a reader never sees half
/// a record. Best-effort: a daemon that cannot write it still runs, and
/// `status` then reports no version.
pub(crate) fn write() {
    let Some(rec) = this_record() else { return };
    let Ok(text) = serde_json::to_string(&rec) else { return };
    let _ = write_atomic(&version_path(), &format!("{text}\n"));
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_file_name(format!(".up.version.{}.tmp", std::process::id()));
    crate::platform::SecretFile::write_str(&tmp, text)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

pub(crate) fn remove() {
    let _ = std::fs::remove_file(version_path());
}

fn read(path: &Path) -> Option<api::DaemonRecord> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// Is the daemon that wrote `rec` running an older binary than the one at its
/// path now? `on_disk` is that path's identity now (None: the file is gone);
/// `deleted` is the kernel saying the process's executable was unlinked.
pub(crate) fn is_stale(rec: &api::DaemonRecord, on_disk: Option<&api::ExeId>, deleted: bool) -> bool {
    if deleted {
        return true;
    }
    match (&rec.exe_id, on_disk) {
        // Unknown at start: nothing to compare against.
        (None, _) => false,
        (Some(_), None) => true,
        (Some(then), Some(now)) => !same_file(then, now),
    }
}

/// The `daemon` field of `status --json`, from a record and what is true now.
/// None unless `alive` (what `daemon_alive` confirmed) is the record's pid.
pub(crate) fn info(
    rec: Option<api::DaemonRecord>,
    alive: Option<u32>,
    on_disk: Option<&api::ExeId>,
    deleted: bool,
    supervised: Option<String>,
    installed_version: Option<String>,
) -> Option<api::DaemonInfo> {
    let rec = rec?;
    if alive != Some(rec.pid) {
        return None;
    }
    let stale = is_stale(&rec, on_disk, deleted);
    Some(api::DaemonInfo {
        api_version: rec.api_version,
        // Only worth saying when it differs from what runs.
        installed_version: if stale { installed_version } else { Some(rec.version.clone()) },
        pid: rec.pid,
        sha: rec.sha,
        stale_binary: stale,
        supervised,
        version: rec.version,
    })
}

/// Linux: `/proc/<pid>/exe` names a file that was unlinked. Where there is
/// no procfs, or it cannot be read (a daemon with a file capability is not
/// dumpable), this is false and the identity comparison decides alone.
fn exe_deleted(pid: u32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p.to_string_lossy().ends_with(" (deleted)"))
}

/// What restarts the daemon: `update_cmd::supervisor_of`, the one reader.
fn supervisor(pid: u32) -> crate::update_cmd::Supervisor {
    crate::update_cmd::supervisor_of(pid)
}

/// The HKCU Run value `up --install` writes on Windows. Asked only where the
/// platform's service host is Windows; false everywhere else.
fn windows_logon_installed() -> bool {
    crate::platform::ServiceHost::detect() == crate::platform::ServiceHost::WindowsService
        && crate::platform::command("reg")
            .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "Tunlion"])
            .output()
            .is_ok_and(|o| o.status.success())
}

fn supervised_word(s: &crate::update_cmd::Supervisor) -> Option<String> {
    use crate::update_cmd::Supervisor;
    match s {
        Supervisor::SystemdSystem | Supervisor::SystemdUser => Some("systemd".into()),
        Supervisor::Launchd(_) => Some("launchd".into()),
        Supervisor::None => windows_logon_installed().then(|| "windows-logon".into()),
    }
}

/// The running daemon's version and staleness, or None when no daemon runs or
/// its record does not name it.
pub(crate) fn current() -> Option<(api::DaemonInfo, crate::update_cmd::Supervisor)> {
    let rec = read(&version_path())?;
    let alive = crate::daemon_alive();
    if alive != Some(rec.pid) {
        return None;
    }
    let path = PathBuf::from(&rec.exe);
    let on_disk = exe_id(&path);
    // The installed version is known when this very process is that file.
    let installed = std::env::current_exe()
        .ok()
        .and_then(|e| std::fs::canonicalize(e).ok())
        .filter(|e| *e == path)
        .map(|_| env!("CARGO_PKG_VERSION").to_string());
    let sup = supervisor(rec.pid);
    let word = supervised_word(&sup);
    let deleted = exe_deleted(rec.pid);
    info(Some(rec), alive, on_disk.as_ref(), deleted, word, installed).map(|i| (i, sup))
}

/// The sentence `tunlion restart` prints once the replacement is serving: its
/// new pid and the version it recorded in `up.version`. Missing or mismatched
/// records are a failure, never a guessed version.
pub(crate) fn restarted_line(pid: u32) -> anyhow::Result<String> {
    let Some((info, _)) = current() else {
        anyhow::bail!(
            "the daemon (pid {pid}) is running but did not write its version record"
        );
    };
    if info.pid != pid {
        anyhow::bail!(
            "the daemon answering is pid {}, not the restarted pid {pid}",
            info.pid
        );
    }
    Ok(format!(
        "restarted and serving (pid {pid}, version {})",
        info.version
    ))
}

/// The sentence `status` and `doctor` print for a stale daemon, with the
/// restart command for how it runs (update_cmd's advice).
pub(crate) fn stale_advice(i: &api::DaemonInfo, sup: crate::update_cmd::Supervisor) -> String {
    let installed = i.installed_version.clone().unwrap_or_else(|| "a newer build".into());
    let mut out = format!(
        "the daemon is running an older binary ({} {}); the installed one is {installed}.",
        i.version, i.sha
    );
    let old = crate::update_cmd::OldDaemon {
        pid: i.pid,
        supervisor: sup,
        up_flags: crate::platform::process_argv(i.pid).and_then(|a| crate::update_cmd::up_flags_from_argv(&a)),
    };
    if let Some(advice) = crate::update_cmd::restart_advice(Some(&old), true, &installed) {
        out.push_str("\n    ");
        out.push_str(&advice.replace('\n', "\n  "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(pid: u32, id: Option<api::ExeId>) -> api::DaemonRecord {
        api::DaemonRecord { api_version: api::API_VERSION, exe: "/x/tunlion".into(), exe_id: id, pid, sha: "abc1234".into(), version: "0.9.4".into() }
    }

    #[test]
    fn the_sha_comes_from_the_build_info() {
        assert_eq!(sha_of("0.9.4 (abc1234 2026-11-29 profile=release)"), "abc1234");
        assert_eq!(sha_of("0.9.4 (dev unstamped profile=debug)"), "dev");
        assert_eq!(sha_of("0.9.4"), "dev");
        assert!(!build_sha().is_empty());
    }

    #[test]
    fn golden_for_the_running_daemon() {
        let id = api::ExeId { created: Some(2), dev: Some(5), ino: Some(6), len: 3, mtime: 4 };
        let i = info(Some(rec(42, Some(id.clone()))), Some(42), Some(&id), false, Some("systemd".into()), None).unwrap();
        assert_eq!(
            serde_json::to_string(&i).unwrap(),
            r#"{"api_version":1,"installed_version":"0.9.4","pid":42,"sha":"abc1234","stale_binary":false,"supervised":"systemd","version":"0.9.4"}"#
        );
    }

    /// A record left by a daemon that is gone (or a pid reused by another
    /// process) says nothing: every field is absent, not guessed.
    #[test]
    fn a_stale_pid_reports_nothing() {
        let id = api::ExeId { created: Some(2), dev: Some(5), ino: Some(6), len: 3, mtime: 4 };
        assert!(info(Some(rec(42, Some(id.clone()))), None, Some(&id), false, None, None).is_none());
        assert!(info(Some(rec(42, Some(id.clone()))), Some(43), Some(&id), false, None, None).is_none());
        assert!(info(None, Some(42), Some(&id), false, None, None).is_none());
    }

    /// Replace the binary at the recorded path: the record's identity no
    /// longer matches, so the daemon is stale. Removing it is stale too.
    #[test]
    fn a_replaced_binary_makes_it_stale() {
        let dir = std::env::temp_dir().join(format!("tl-daemon-version-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tunlion");
        std::fs::write(&exe, b"old build").unwrap();
        let then = exe_id(&exe).unwrap();
        let r = rec(42, Some(then.clone()));
        assert!(!is_stale(&r, exe_id(&exe).as_ref(), false));
        // As an installer does it: a new file renamed over the old path.
        let new = dir.join("tunlion.new");
        std::fs::write(&new, b"the new build, longer").unwrap();
        std::fs::rename(&new, &exe).unwrap();
        let now = exe_id(&exe).unwrap();
        assert_ne!(then, now);
        let i = info(Some(r.clone()), Some(42), Some(&now), false, None, Some("0.9.5".into())).unwrap();
        assert!(i.stale_binary);
        assert_eq!(i.installed_version.as_deref(), Some("0.9.5"));
        std::fs::remove_file(&exe).unwrap();
        assert!(is_stale(&r, exe_id(&exe).as_ref(), false));
        // The kernel's word alone is enough.
        assert!(is_stale(&r, Some(&then), true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_advice_names_both_versions_and_the_restart() {
        let i = api::DaemonInfo { api_version: 1, installed_version: Some("0.9.5".into()), pid: 999_999, sha: "abc1234".into(), stale_binary: true, supervised: None, version: "0.9.4".into() };
        let s = stale_advice(&i, crate::update_cmd::Supervisor::None);
        assert!(s.starts_with("the daemon is running an older binary (0.9.4 abc1234); the installed one is 0.9.5."), "{s}");
        assert!(s.contains("tunlion down --yes") && s.contains("tunlion up --detach"), "{s}");
        let s = stale_advice(&i, crate::update_cmd::Supervisor::SystemdUser);
        assert!(s.contains("systemctl --user restart tunlion"), "{s}");
    }

    /// A record from an older build has no dev/inode: comparing it with a
    /// reading that has them must not call the daemon stale.
    #[test]
    fn a_record_without_an_inode_is_not_stale_by_that_alone() {
        let old = api::ExeId { created: Some(2), dev: None, ino: None, len: 3, mtime: 4 };
        let now = api::ExeId { created: Some(2), dev: Some(5), ino: Some(6), len: 3, mtime: 4 };
        assert!(!is_stale(&rec(42, Some(old)), Some(&now), false));
        // An older record also reads back from JSON with no dev/ino at all.
        let r: api::ExeId = serde_json::from_str(r#"{"created":2,"len":3,"mtime":4}"#).unwrap();
        assert_eq!((r.dev, r.ino), (None, None));
        // The same size and times on another inode is another file.
        let moved = api::ExeId { ino: Some(7), ..now.clone() };
        assert!(is_stale(&rec(42, Some(now)), Some(&moved), false));
    }

    /// A same-size binary renamed over the path with the old mtime: size and
    /// times cannot tell it apart, the inode can (where the platform has one).
    #[test]
    fn a_same_size_replacement_is_caught_by_its_inode() {
        let dir = std::env::temp_dir().join(format!("tl-daemon-inode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tunlion");
        std::fs::write(&exe, b"build one").unwrap();
        let then = exe_id(&exe).unwrap();
        let new = dir.join("tunlion.new");
        std::fs::write(&new, b"build two").unwrap();
        let mtime = std::fs::metadata(&exe).unwrap().modified().unwrap();
        std::fs::File::options().write(true).open(&new).unwrap().set_modified(mtime).unwrap();
        std::fs::rename(&new, &exe).unwrap();
        let now = exe_id(&exe).unwrap();
        assert_eq!((then.len, then.mtime), (now.len, now.mtime));
        if crate::platform::fs_at::file_dev_ino(&exe).is_some() {
            assert_ne!(then.ino, now.ino);
            assert!(is_stale(&rec(42, Some(then)), Some(&now), false));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_record_is_written_whole_and_read_back() {
        let dir = std::env::temp_dir().join(format!("tl-daemon-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("up.version");
        let r = this_record().unwrap();
        write_atomic(&p, &serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(read(&p), Some(r));
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
        assert_eq!(left.len(), 1, "a temporary file was left: {left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
