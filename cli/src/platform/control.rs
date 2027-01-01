use super::{command, create_private_dir_all, process_exe_path};
use anyhow::Result;
use std::path::{Path, PathBuf};

// ----------------------------------------------------------- control socket --

pub use tunlion_client::socket_path::{control_socket_path, SOCKET_PATH_MAX};
#[cfg(unix)]
pub(super) use tunlion_client::socket_path::private_dir_check;

/// The system service's runtime directory (systemd `RuntimeDirectory=tunlion`)
/// and the read socket in it: the one place another local account looks.
pub const SYSTEM_READ_SOCKET: &str = "/run/tunlion/read.sock";

/// The sockets a read request tries in order: this config directory's control
/// socket (owner only), its read socket, and, only without an explicit config
/// directory, the system service's read socket. An explicit `TUNLION_CONFIG_DIR`
/// reads that config or nothing, never another daemon's stores.
pub fn read_sockets(
    control: &Path,
    runtime_dir: Option<&std::ffi::OsStr>,
    explicit_config: bool,
) -> Vec<(PathBuf, tunlion_client::Peer)> {
    use tunlion_client::Peer;
    let read = read_socket_path(control, if explicit_config { None } else { runtime_dir });
    let mut sockets = vec![
        (control.to_path_buf(), Peer::SameUser),
        (read.clone(), Peer::AnyUser),
    ];
    if !explicit_config && read != Path::new(SYSTEM_READ_SOCKET) {
        sockets.push((PathBuf::from(SYSTEM_READ_SOCKET), Peer::AnyUser));
    }
    sockets
}

/// Where the read-only socket is bound: in the service's runtime directory
/// when systemd gave it one, else beside the control socket. Pure.
pub fn read_socket_path(control: &Path, runtime_dir: Option<&std::ffi::OsStr>) -> PathBuf {
    match runtime_dir {
        Some(d) if !d.is_empty() => Path::new(d).join("read.sock"),
        _ => control.with_file_name("read.sock"),
    }
}

/// Bind and serve this build's control socket, forwarding each parsed request
/// to `tx` and firing `ready` once accepting. The same on every platform: the
/// transport (a unix socket, a Windows named pipe) is `tunlion_client`'s.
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
/// The control socket this build serves: every build serves one.
pub(crate) fn control_sock_path_if_served() -> Option<PathBuf> {
    Some(crate::ctl::control_sock_path())
}

/// Prepare the directory a socket is about to be bound in: create it 0700 when
/// missing, then insist it is a real directory owned by this user that nobody
/// else can write. A directory of ours that is group- or world-writable (one
/// this build did not create, e.g. a `TUNLION_CONFIG_DIR` made under a loose
/// umask) is tightened rather than refused; one owned by someone else is
/// refused.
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

// ------------------------------------------------------------ serving user --

/// Whether no warm daemon is here to carry a stream; a proxy says so in its
/// banner.
pub async fn warm_daemon_missing() -> bool {
    !crate::ctl::daemon_present().await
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

