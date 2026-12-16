use super::{command, create_private_dir_all, process_exe_path};
use anyhow::Result;
use std::path::{Path, PathBuf};

// ----------------------------------------------------------- control socket --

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

/// The system service's runtime directory (systemd `RuntimeDirectory=tunlion`)
/// and the read socket in it: the one place another local account looks.
pub const SYSTEM_READ_SOCKET: &str = "/run/tunlion/read.sock";

/// Where the read-only socket is bound: in the service's runtime directory
/// when systemd gave it one, else beside the control socket. Pure.
pub fn read_socket_path(control: &Path, runtime_dir: Option<&std::ffi::OsStr>) -> PathBuf {
    match runtime_dir {
        Some(d) if !d.is_empty() => Path::new(d).join("read.sock"),
        _ => control.with_file_name("read.sock"),
    }
}

/// Bind and serve this build's control socket, forwarding each parsed request
/// to `tx` and firing `ready` once accepting.
///
/// PLATFORM BOUND: the control socket is a Unix-domain socket, so the server is
/// unix-only (see `ctl`). This portable wrapper is the one place host glue can
/// call; the non-unix arm refuses with the same sentence the host trait's inert
/// default uses.
#[cfg(unix)]
pub(crate) async fn serve_control(
    tx: tokio::sync::mpsc::UnboundedSender<filament_peerloop::control::Req>,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    // The read-only socket beside it. A daemon that cannot bind it still
    // serves its control socket; it says so and the other accounts get no read.
    tokio::spawn(async {
        if let Err(e) = crate::ctl::serve_read_at(crate::ctl::read_sock_path(), None).await {
            crate::ui::trace(&format!("tunlion: {e}"));
        }
    });
    crate::ctl::serve_at(crate::ctl::control_sock_path(), tx, ready).await
}
#[cfg(not(unix))]
pub(crate) async fn serve_control(
    _tx: tokio::sync::mpsc::UnboundedSender<filament_peerloop::control::Req>,
    _ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    anyhow::bail!("this platform has no control socket")
}

/// The control socket this build serves, or `None` where the platform has no
/// Unix-domain socket server.
///
/// PLATFORM BOUND: the cfg lives HERE by design. Host glue calls this portable
/// function and carries no platform branch. `None` is honest, not a disabled
/// path: no server exists to bind.
#[cfg(unix)]
pub(crate) fn control_sock_path_if_served() -> Option<PathBuf> {
    Some(crate::ctl::control_sock_path())
}
#[cfg(not(unix))]
pub(crate) fn control_sock_path_if_served() -> Option<PathBuf> {
    None
}

/// Prepare the directory a socket is about to be bound in: create it 0700 when
/// missing, then insist it is a real directory owned by this user that nobody
/// else can write. A directory of ours that is group- or world-writable (a
/// config dir made under `umask 0000` by an older build) is tightened rather
/// than refused; one owned by someone else is refused.
pub fn prepare_socket_dir(sock: &Path) -> std::io::Result<()> {
    let Some(dir) = sock.parent() else {
        return Ok(());
    };
    create_private_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(dir)?;
        let uid = unsafe { libc::geteuid() };
        if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        private_dir_check(dir)
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// Err unless `dir` is a directory (not a symlink) owned by this user and not
/// writable by group or others. Root may use a directory another user owns: a
/// daemon run with sudo against that user's TUNLION_CONFIG_DIR (the
/// `--shell-user` setup) binds its socket there, and root can already do
/// anything that user can.
#[cfg(unix)]
pub(super) fn private_dir_check(dir: &Path) -> std::io::Result<()> {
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
pub(super) fn config_dir_key(dir: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in dir.as_os_str().as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

// ------------------------------------------------------------ serving user --

/// Whether no warm daemon is here to carry a stream; a proxy says so in its
/// banner. Windows has no warm path to miss, so it never says it.
pub async fn warm_daemon_missing() -> bool {
    #[cfg(unix)]
    {
        !crate::ctl::daemon_present().await
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The login name of the user this process runs as, from the password database
/// (`getpwuid_r(geteuid())`), falling back to `$USER` / `$LOGNAME`. The
/// environment is the fallback, not the source: a daemon started from cron, a
/// container or `env -i` has no `$USER`, and the ssh CA refused to arm with
/// "cannot determine serving user" while `getent passwd` knew the answer.
/// Windows: `%USERNAME%`.
pub fn current_username() -> Option<String> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0 as libc::c_char; 4096];
        let rc = unsafe {
            libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result)
        };
        if rc == 0 && !result.is_null() && !pwd.pw_name.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
                .to_string_lossy()
                .into_owned();
            if !name.is_empty() {
                return Some(name);
            }
        }
        std::env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("LOGNAME").ok().filter(|s| !s.is_empty()))
    }
    #[cfg(not(unix))]
    {
        std::env::var("USERNAME").ok().filter(|s| !s.is_empty())
    }
}

// ------------------------------------------------------- stale temp files --

/// Remove `<file>.tmp.<pid>` leftovers of the atomic writer in `dir` whose
/// writing process is gone. A write that died part way (ENOSPC, a kill) used to
/// leave them forever: config.tmp.*, armed.json.tmp.*, devices.json.tmp.*.
/// Called when the daemon starts. Returns how many were removed.
pub fn sweep_stale_temp_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let me = std::process::id();
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = stale_temp_pid(&name.to_string_lossy()) else {
            continue;
        };
        if pid == me || process_exe_path(pid).is_some() {
            continue;
        }
        if std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// The writer pid in an atomic-writer temp name (`<file>.tmp.<pid>`), if it is one.
pub fn stale_temp_pid(name: &str) -> Option<u32> {
    let (stem, pid) = name.rsplit_once(".tmp.")?;
    if stem.is_empty() || pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

