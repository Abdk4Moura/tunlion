//! Where a config directory's daemon serves its control socket, computed the
//! same way by the daemon, the CLI and the app's core, so they meet; and the
//! one blocking call a writer of the access store makes to tell that daemon.

use crate::{Client, DaemonReply, NoAnswer};
use std::path::{Path, PathBuf};

/// The longest control-socket path we bind. `sun_path` holds 108 bytes on
/// Linux and 104 on macOS, NUL included; the margin keeps us clear of both.
pub const SOCKET_PATH_MAX: usize = 100;

/// Where the control socket lives: `preferred` (in the config directory) when it
/// fits in `sun_path`, otherwise a short per-user directory, `$XDG_RUNTIME_DIR/
/// tunlion-<uid>/` or `/tmp/tunlion-<uid>/`, with a name derived from the config
/// directory so two configs never share a socket.
///
/// A deep HOME used to leave the daemon with no socket at all while `up` and
/// `status` reported "ok"; only daemon.log said "control socket unavailable".
/// The daemon and every client compute this the same way, so they meet.
///
/// A short directory that exists but is not private to this user (another
/// owner, writable by others, a symlink) is never used: `preferred` comes back
/// instead, which cannot bind, so the daemon fails loudly rather than serve or
/// be reached through a directory someone else controls.
pub fn control_socket_path(preferred: &Path, config_dir: &Path) -> PathBuf {
    if preferred.as_os_str().len() < SOCKET_PATH_MAX {
        return preferred.to_path_buf();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let key = config_dir_key(config_dir);
        let uid = unsafe { libc::geteuid() };
        // Every short directory the socket may live in, in order of preference.
        // `/run/user/<uid>` is listed even when XDG_RUNTIME_DIR is not set,
        // because it is where XDG_RUNTIME_DIR points for a daemon started from
        // a login session or a user service, while `sudo`, cron and a bare ssh
        // command run without the variable.
        let mut bases: Vec<PathBuf> = Vec::new();
        if let Some(x) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
            if x.is_absolute() && x.is_dir() {
                bases.push(x);
            }
        }
        let run_user = PathBuf::from(format!("/run/user/{uid}"));
        if run_user.is_dir() && !bases.contains(&run_user) {
            bases.push(run_user);
        }
        bases.push(PathBuf::from("/tmp"));
        let candidates: Vec<PathBuf> = bases
            .into_iter()
            .map(|base| base.join(format!("tunlion-{uid}")).join(format!("{key}.sock")))
            .filter(|sock| sock.as_os_str().len() < SOCKET_PATH_MAX)
            .filter(|sock| {
                let dir = sock.parent().unwrap_or(Path::new("/"));
                !dir.exists() || private_dir_check(dir).is_ok()
            })
            .collect();
        // The daemon and its clients must MEET. A client whose environment
        // differs from the daemon's (XDG_RUNTIME_DIR set for one and not the
        // other) used to compute a different directory and report a healthy
        // daemon as "not responding" at a path that never existed. A socket
        // that already exists for THIS config (the name is this config dir's
        // key, so another config's socket can never match) is the one a daemon
        // bound; the newest wins when an old one lingers. With none, the first
        // candidate, which is where a starting daemon binds and creates it.
        let existing = candidates
            .iter()
            .filter_map(|sock| {
                let md = std::fs::symlink_metadata(sock).ok()?;
                md.file_type().is_socket().then(|| (md.modified().ok(), sock))
            })
            .max_by_key(|(mtime, _)| *mtime)
            .map(|(_, sock)| sock.clone());
        existing
            .or_else(|| candidates.first().cloned())
            .unwrap_or_else(|| preferred.to_path_buf())
    }
    #[cfg(not(unix))]
    {
        let _ = config_dir;
        preferred.to_path_buf()
    }
}

/// Err unless `dir` is a directory (not a symlink) owned by this user and not
/// writable by group or others. Root may use a directory another user owns: a
/// daemon run with sudo against that user's TUNLION_CONFIG_DIR (the
/// `--shell-user` setup) binds its socket there, and root can already do
/// anything that user can.
#[cfg(unix)]
pub fn private_dir_check(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir)?;
    let uid = unsafe { libc::geteuid() };
    let owner_ok = meta.uid() == uid || uid == 0;
    if !meta.is_dir() || !owner_ok || meta.mode() & 0o022 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a private directory owned by this user (owner uid {}, mode {:o}); refusing to put the control socket there",
                dir.display(),
                meta.uid(),
                meta.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

/// A short stable name for a config directory (FNV-1a over its path bytes).
#[cfg(unix)]
pub fn config_dir_key(dir: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in dir.as_os_str().as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}


/// Whether the writer waits for the members to confirm a change it told the
/// daemon about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirm {
    /// Wait for the daemon's answer, which comes once every member it told has
    /// confirmed or is gone: a command that reports who was told.
    Wait,
    /// Return once the request is written: a writer with more to do (the
    /// `add --for device` ceremony signs the Enrol, then waits for the
    /// device). The daemon starts the fanout on the request either way.
    DoNotWait,
}

/// THE way a process other than the daemon tells it that the access store
/// changed: every production `insert_signed` outside the daemon reaches this,
/// in the same function or a direct callee (cli/tests/access_sync_guard.rs).
/// It sends `access-sync` to the daemon serving `config_dir`'s control socket;
/// the daemon rebuilds what it decides on and starts the members' fanout on
/// that request. With [`Confirm::Wait`] it returns the daemon's answer; with
/// [`Confirm::DoNotWait`], `Answered` once the request is written.
/// Blocking, on a thread of its own, so it may be called from inside a runtime
/// or from a blocking signing thread. No daemon running is
/// `NoAnswer(NotRunning)`: the change is in the store either way, and a daemon
/// started later reads it.
pub fn tell_daemon_access_changed(config_dir: &Path, confirm: Confirm) -> DaemonReply<serde_json::Value> {
    let preferred = config_dir.join("control.sock");
    let sock = control_socket_path(&preferred, config_dir);
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            return DaemonReply::NoAnswer(NoAnswer::CouldNotStart);
        };
        let client = Client::at(sock);
        match confirm {
            Confirm::Wait => rt.block_on(client.try_access_sync()),
            Confirm::DoNotWait => rt.block_on(client.notify_access_sync()).map(|()| serde_json::json!({ "ok": true })),
        }
    })
    .join()
    .unwrap_or(DaemonReply::NoAnswer(NoAnswer::CouldNotStart))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A writer outside the daemon's process tells it through the config
    /// directory's socket and gets its answer; with no daemon it is a no-op.
    #[test]
    fn a_writer_tells_the_daemon_serving_its_config_directory() {
        let dir = std::path::PathBuf::from("/tmp").join(format!("tdc-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let not_running = DaemonReply::NoAnswer(NoAnswer::NotRunning);
        assert_eq!(tell_daemon_access_changed(&dir, Confirm::Wait), not_running, "no daemon: not running");
        assert_eq!(tell_daemon_access_changed(&dir, Confirm::DoNotWait), not_running, "no daemon: not running");

        let sock = control_socket_path(&dir.join("control.sock"), &dir);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut listener = crate::ControlListener::bind(&sock, crate::Access::Owner).unwrap();
                ready_tx.send(()).unwrap();
                let mut s = listener.accept().await.unwrap();
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while s.read(&mut b).await.unwrap_or(0) == 1 && b[0] != b'\n' {
                    line.push(b[0]);
                }
                let asked: serde_json::Value = serde_json::from_slice(&line).unwrap();
                s.write_all(b"{\"ok\":true,\"confirmed\":[]}\n").await.unwrap();
                s.flush().await.unwrap();
                asked["op"].as_str().map(str::to_string)
            })
        });
        ready_rx.recv().unwrap();
        let got = tell_daemon_access_changed(&dir, Confirm::Wait);
        let DaemonReply::Answered(got) = got else { panic!("answered: {got:?}") };
        assert_eq!(got["ok"], true);
        assert_eq!(server.join().unwrap().as_deref(), Some("access-sync"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
