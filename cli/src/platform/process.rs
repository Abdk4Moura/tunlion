use super::{command, process_exe_path};
pub use filament_peerloop::l2::mux::TreeSignal;
use std::path::{Path, PathBuf};

// ------------------------------------------------- remote process trees --

/// Start a spawned command as the leader of a process group of its own, so the
/// whole tree it forks (a shell's children, a pipeline) can be signalled as one
/// and nothing it started survives the session that asked for it. Without this
/// a remote `sh -c 'a | b'` could only be ended one pid at a time, and the
/// grandchildren kept running as children of the daemon. A no-op where there
/// are no process groups; there the leader alone is ended.
pub fn own_process_group(cmd: &mut tokio::process::Command) {
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

/// The signals a served remote command can be sent as a whole tree.
///
/// It moved with `Mux`'s `exec_ctl` channel (its only carrier across the
/// mux) and is re-exported here under its old path. The wire names are frozen.

/// Signal every process in the group `pgid` leads (see [`own_process_group`]).
/// Ok(false) when no process of that group exists any more. On Windows the
/// tree is ended with taskkill /T (forcefully for `Kill`); the gentler signals
/// have no console-less equivalent, so they ask without /F.
pub fn signal_process_group(pgid: u32, sig: TreeSignal) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        let s = match sig {
            TreeSignal::Hangup => libc::SIGHUP,
            TreeSignal::Interrupt => libc::SIGINT,
            TreeSignal::Terminate => libc::SIGTERM,
            TreeSignal::Kill => libc::SIGKILL,
        };
        if pgid == 0 || pgid > i32::MAX as u32 {
            return Ok(false);
        }
        if unsafe { libc::kill(-(pgid as libc::pid_t), s) } == 0 {
            return Ok(true);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ESRCH) {
            Ok(false)
        } else {
            Err(e)
        }
    }
    #[cfg(windows)]
    {
        let pid = pgid.to_string();
        let mut args = vec!["/T", "/PID", pid.as_str()];
        if sig == TreeSignal::Kill {
            args.insert(0, "/F");
        }
        let st = crate::platform::command("taskkill")
            .args(&args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        Ok(st.success())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pgid, sig);
        Err(std::io::Error::other("cannot signal processes on this platform"))
    }
}

/// Does any process of group `pgid` still exist? Unix asks the kernel (signal
/// 0); elsewhere there is no group to ask about, so the answer is no and the
/// caller relies on the leader's own exit. A zombie leader counts as present
/// until it is reaped, so callers reap before asking.
pub fn process_group_alive(pgid: u32) -> bool {
    #[cfg(unix)]
    {
        if pgid == 0 || pgid > i32::MAX as u32 {
            return false;
        }
        let exists = unsafe { libc::kill(-(pgid as libc::pid_t), 0) } == 0;
        exists || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        false
    }
}

/// Tie a served command to the life of this daemon, so it cannot outlive a
/// daemon that crashed or was killed with SIGKILL (nothing runs in the daemon
/// then, so its own cleanup never fires). Observed on the launch candidate: a
/// remote `sleep 304` kept running with PPID 1 after `kill -9` of the serving
/// daemon, and survived a fresh `up --detach`.
///
/// Linux: the child asks for SIGKILL when its parent dies (PR_SET_PDEATHSIG),
/// set after the process group is made (std applies `process_group` before
/// `pre_exec` callbacks), then re-checks that the parent is still the daemon:
/// a daemon that died between fork and prctl would otherwise never deliver the
/// signal. Only the leader carries it (the kernel clears it for children it
/// forks, and for a setuid exec or a credential change such as runuser's), so
/// the recorded groups swept at the next start are the backstop for the rest
/// of the tree. Elsewhere this is a no-op; Windows gets
/// [`contain_with_daemon`] after the spawn instead, macOS only the sweep.
///
/// The signal follows the THREAD that forked, not the process: served
/// commands are spawned from runtime worker threads, which live as long as
/// the runtime (the tree uses no `block_in_place`, which could retire one).
pub fn die_with_daemon(cmd: &mut tokio::process::Command) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let daemon = unsafe { libc::getpid() };
        // SAFETY: only async-signal-safe calls (prctl, getppid) run between
        // fork and exec, and nothing is allocated.
        unsafe {
            cmd.pre_exec(move || {
                let zero: libc::c_ulong = 0;
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, zero, zero, zero) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != daemon {
                    // The daemon is already gone: do not start an orphan.
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = cmd;
    }
}

/// Windows half of [`die_with_daemon`]: put the served child in one job object
/// that kills every process in it when its last handle closes. The daemon
/// holds that handle for its whole life and never closes it, so the kernel
/// closes it when the daemon exits by any means, crash included, and the tree
/// goes with it. Best effort: a grandchild started before the assignment
/// stays outside the job. A no-op elsewhere.
pub fn contain_with_daemon(child: &tokio::process::Child) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        static JOB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let job = *JOB.get_or_init(|| unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return 0;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if set == 0 {
                return 0;
            }
            h as usize
        });
        if job != 0 {
            if let Some(h) = child.raw_handle() {
                unsafe {
                    AssignProcessToJobObject(job as _, h as _);
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = child;
    }
}

/// The daemon's runtime directory: what is true only while it runs (the
/// process groups it is serving), never config. It sits on the account's
/// runtime filesystem (tmpfs on Linux), so a write there never waits on the
/// config filesystem's journal (a served command waits for its record before
/// it runs), and a reboot clears it with the processes it names. One per
/// config directory (a short digest of its path), so two daemons of one
/// account never share it.
///
/// Where: systemd's `$RUNTIME_DIRECTORY` for the system service, else
/// `$XDG_RUNTIME_DIR/tunlion`, else `/run/tunlion` as root (Linux); else the
/// per-user temp dir (`$TMPDIR` on macOS, `%TEMP%` on Windows), as
/// `tunlion-<uid>` where the temp dir is shared (Linux). A shared-temp
/// directory another account holds is never used: the config directory is.
pub fn daemon_runtime_dir() -> PathBuf {
    let cfg = crate::settings::config_dir();
    #[cfg(unix)]
    // SAFETY: geteuid(2) only reads the process's credentials.
    let uid = Some(unsafe { libc::geteuid() });
    #[cfg(not(unix))]
    let uid = None;
    let base = runtime_base(
        std::env::var_os("RUNTIME_DIRECTORY").as_deref(),
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        uid,
        &std::env::temp_dir(),
    );
    match base {
        RuntimeBase::Own(base) => base.join(config_digest(&cfg)),
        RuntimeBase::Shared(base) if shared_dir_is_ours_blocking(&base) => base.join(config_digest(&cfg)),
        RuntimeBase::Shared(_) => cfg,
    }
}

/// Where the runtime directories of this account's daemons go.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RuntimeBase {
    /// A directory only this account can create entries in.
    Own(PathBuf),
    /// A per-account directory inside a directory every account shares,
    /// used only once it is checked to be this account's.
    Shared(PathBuf),
}

/// Pure: [`daemon_runtime_dir`]'s choice of base from its inputs.
pub(crate) fn runtime_base(
    runtime_directory: Option<&std::ffi::OsStr>,
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    uid: Option<u32>,
    temp: &Path,
) -> RuntimeBase {
    let absolute = |v: Option<&std::ffi::OsStr>| v.map(Path::new).filter(|p| p.is_absolute()).map(Path::to_path_buf);
    if let Some(dir) = absolute(runtime_directory) {
        return RuntimeBase::Own(dir);
    }
    if cfg!(target_os = "linux") {
        if let Some(dir) = absolute(xdg_runtime_dir) {
            return RuntimeBase::Own(dir.join("tunlion"));
        }
        if uid == Some(0) {
            return RuntimeBase::Own(PathBuf::from("/run/tunlion"));
        }
        return RuntimeBase::Shared(temp.join(format!("tunlion-{}", uid.unwrap_or(0))));
    }
    // macOS and Windows: the temp dir is the account's own.
    RuntimeBase::Own(temp.join("tunlion"))
}

/// A short digest of a config directory's path: one runtime directory per
/// daemon. Pure.
pub(crate) fn config_digest(cfg: &Path) -> String {
    use sha2::Digest as _;
    let d = sha2::Sha256::digest(cfg.to_string_lossy().as_bytes());
    hex::encode(&d[..8])
}

/// A per-account directory in a shared temp dir is this account's: absent
/// (it will be made owner-only), or a real directory it owns, not a link.
fn shared_dir_is_ours_blocking(dir: &Path) -> bool {
    match std::fs::symlink_metadata(dir) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                // SAFETY: geteuid(2) only reads the process's credentials.
                m.is_dir() && m.uid() == unsafe { libc::geteuid() }
            }
            #[cfg(not(unix))]
            {
                m.is_dir()
            }
        }
    }
}

/// Spawn `cmd` so that `record` runs with the child's pid BEFORE the child can
/// run a single instruction of the program, and return what it produced.
///
/// Why: the daemon records each served process group (`exec.groups`) so the
/// next daemon can end what a SIGKILLed one left behind. Recorded after
/// `spawn()` returned, the child was already running user code while the
/// record did not name it yet: a `kill -9` of the daemon inside that window
/// left a group no later daemon could find (and exec-gates gateQ1, which reads
/// the record as soon as the child shows in `ps`, once saw too few groups).
///
/// Unix: the child, last thing before exec (after the process group and the
/// parent-death signal are set up, so register this after
/// [`die_with_daemon`]), writes its pid to a pipe and blocks on a second one.
/// A helper thread reads the pid, runs `record` (which writes the record, in
/// the daemon's runtime directory), and only then releases the child. std's `spawn` blocks until the
/// child has exec'd, which is why the release cannot come from the spawning
/// thread; the fork itself stays on the calling thread, which is the thread
/// the parent-death signal follows. A child that is not released (the record
/// panicked, the pipe broke) refuses to exec, so nothing unrecorded ever runs.
/// Elsewhere the record follows the spawn; Windows ties the tree to the
/// daemon with a job object instead ([`contain_with_daemon`]).
pub fn spawn_recorded<R: Send>(
    cmd: &mut tokio::process::Command,
    record: impl FnOnce(u32) -> R + Send,
) -> std::io::Result<(tokio::process::Child, Option<R>)> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        const GO: u8 = b'g';
        let (report_r, report_w) = cloexec_pipe()?;
        let (release_r, release_w) = cloexec_pipe()?;
        let (rr, rw) = (report_r.as_raw_fd(), report_w.as_raw_fd());
        let (lr, lw) = (release_r.as_raw_fd(), release_w.as_raw_fd());
        // SAFETY: only async-signal-safe calls (close, getpid, write, read)
        // run between fork and exec, and nothing is allocated.
        unsafe {
            cmd.pre_exec(move || {
                // The parent's ends: holding them would keep this child from
                // ever seeing the pipe close.
                libc::close(rr);
                libc::close(lw);
                let pid = (libc::getpid() as u32).to_ne_bytes();
                if !fd_write_all(rw, &pid) {
                    return Err(std::io::Error::from_raw_os_error(libc::EPIPE));
                }
                let mut go = [0u8; 1];
                if !fd_read_exact(lr, &mut go) || go[0] != GO {
                    // Not released: the record does not name us, so do not run.
                    return Err(std::io::Error::from_raw_os_error(libc::ECANCELED));
                }
                Ok(())
            });
        }
        std::thread::scope(|s| {
            let recorder = s.spawn(|| {
                let mut pid = [0u8; 4];
                if !fd_read_exact(report_r.as_raw_fd(), &mut pid) {
                    return None;
                }
                let pid = u32::from_ne_bytes(pid);
                if pid == 0 {
                    // The spawn ended without reaching the gate.
                    return None;
                }
                let r = record(pid);
                fd_write_all(release_w.as_raw_fd(), &[GO]);
                Some(r)
            });
            let spawned = cmd.spawn();
            // Wake the recorder if no child ever reached the gate (spawn failed
            // before it). Harmless otherwise: it has already read the real pid,
            // and the read end stays open until this function returns.
            fd_write_all(report_w.as_raw_fd(), &0u32.to_ne_bytes());
            let recorded = recorder.join().unwrap_or(None);
            drop(release_r);
            spawned.map(|child| (child, recorded))
        })
    }
    #[cfg(not(unix))]
    {
        let child = cmd.spawn()?;
        let recorded = child.id().map(record);
        Ok((child, recorded))
    }
}

/// A pipe whose ends close on exec, so no other spawned program inherits them.
#[cfg(unix)]
fn cloexec_pipe() -> std::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
    let rc = unsafe {
        let rc = libc::pipe(fds.as_mut_ptr());
        if rc == 0 {
            libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        rc
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: pipe just returned these two fresh descriptors, owned by no one.
    Ok(unsafe {
        (
            std::os::fd::OwnedFd::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        )
    })
}

/// Write all of `buf` to `fd`, retrying on EINTR. Async-signal-safe (no
/// allocation), so the spawn gate can call it between fork and exec.
#[cfg(unix)]
fn fd_write_all(fd: libc::c_int, buf: &[u8]) -> bool {
    let mut off = 0;
    while off < buf.len() {
        let n = unsafe { libc::write(fd, buf[off..].as_ptr().cast(), buf.len() - off) };
        if n > 0 {
            off += n as usize;
        } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else {
            return false;
        }
    }
    true
}

/// Fill `buf` from `fd`, retrying on EINTR; false on EOF or error.
/// Async-signal-safe, like [`fd_write_all`].
#[cfg(unix)]
fn fd_read_exact(fd: libc::c_int, buf: &mut [u8]) -> bool {
    let mut off = 0;
    while off < buf.len() {
        let n = unsafe { libc::read(fd, buf[off..].as_mut_ptr().cast(), buf.len() - off) };
        if n > 0 {
            off += n as usize;
        } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else {
            return false;
        }
    }
    true
}

/// Names this boot, so a process group recorded before a reboot is never
/// mistaken for one that is still ours (after a reboot its number belongs to
/// whatever happens to hold it now). None where the platform cannot say,
/// which makes the startup sweep a no-op there.
pub fn boot_token() -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::timeval>();
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.boottime".as_ptr(),
                &mut tv as *mut _ as *mut libc::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && tv.tv_sec > 0).then(|| format!("{}.{}", tv.tv_sec, tv.tv_usec))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        None
    }
}

/// When process `pid` started, in the kernel's own units, so a recorded leader
/// can be told from an unrelated process that later got the same pid. None
/// when the process does not exist or the platform cannot say.
pub fn process_start_token(pid: u32) -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The command name sits in parentheses and may hold spaces; the fields
        // after its closing paren are fixed. starttime is field 22 overall, the
        // 20th after the paren (state is the 1st).
        let rest = &stat[stat.rfind(')')? + 1..];
        rest.split_whitespace().nth(19).map(str::to_string)
    }
    #[cfg(windows)]
    {
        unsafe {
            unsafe extern "system" {
                fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
                fn GetProcessTimes(
                    h: isize,
                    creation: *mut u64,
                    exit: *mut u64,
                    kernel: *mut u64,
                    user: *mut u64,
                ) -> i32;
                fn CloseHandle(h: isize) -> i32;
            }
            const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 {
                return None;
            }
            let (mut creation, mut exit, mut kernel, mut user) = (0u64, 0u64, 0u64, 0u64);
            let ok = GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user);
            CloseHandle(h);
            (ok != 0).then(|| creation.to_string())
        }
    }
    #[cfg(target_os = "macos")]
    {
        // proc_pidinfo(PROC_PIDTBSDINFO) has the kernel's microsecond start
        // time, so this is both cheap enough for a 100ms poll and distinguishes
        // a same-second pid replacement (unlike `ps -o lstart=`).
        #[repr(C)]
        struct ProcBsdInfo {
            pbi_flags: u32,
            pbi_status: u32,
            pbi_xstatus: u32,
            pbi_pid: u32,
            pbi_ppid: u32,
            pbi_uid: u32,
            pbi_gid: u32,
            pbi_ruid: u32,
            pbi_rgid: u32,
            pbi_svuid: u32,
            pbi_svgid: u32,
            rfu_1: u32,
            pbi_comm: [u8; 16],
            pbi_name: [u8; 32],
            pbi_nfiles: u32,
            pbi_pgid: u32,
            pbi_pjobc: u32,
            e_tdev: u32,
            e_tpgid: u32,
            pbi_nice: i32,
            pbi_start_tvsec: u64,
            pbi_start_tvusec: u64,
        }
        unsafe extern "C" {
            fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut u8, size: i32) -> i32;
        }
        const PROC_PIDTBSDINFO: i32 = 3;
        let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
        let want = std::mem::size_of::<ProcBsdInfo>() as i32;
        let got = unsafe {
            proc_pidinfo(
                pid as i32,
                PROC_PIDTBSDINFO,
                0,
                &mut info as *mut ProcBsdInfo as *mut u8,
                want,
            )
        };
        if got != want {
            return None;
        }
        Some(format!("{}.{}", info.pbi_start_tvsec, info.pbi_start_tvusec))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", windows, target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}


// --------------------------------------------------------- process control --

/// Is `pid` a detached `up` child rather than one attached to a terminal?
/// `up --detach` starts the child in its own session (`setsid`), so the child
/// leads a session and an attached `up` started by a shell does not. A service
/// manager's own session is decided first by `supervisor_of`.
pub fn process_is_detached(pid: u32) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(rest) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
            return false;
        };
        // After the command name: state, ppid, pgrp, session.
        rest.split_whitespace().nth(3).is_some_and(|s| s.parse::<u32>().ok() == Some(pid))
    }
    #[cfg(target_os = "macos")]
    {
        unsafe { libc::getsid(pid as libc::pid_t) == pid as libc::pid_t }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = pid;
        false
    }
}

/// What asking a Windows daemon to stop achieved. Windows has no SIGTERM and
/// no `kill` program, so a `down` there used to fail with "program not found"
/// and leave the daemon running (incident: a Windows device). The daemon instead waits on
/// a named event keyed by its pid, and `down` sets it: the same graceful
/// shutdown a ctrl-c gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))] // only Windows constructs the event outcomes
pub enum StopAsk {
    /// This platform stops a daemon with signals (SIGTERM via `kill`, or the
    /// service manager); there is no stop event to set.
    UseSignals,
    /// The daemon's stop event was set; it shuts down on its own.
    Sent,
    /// No stop event for that pid: an older tunlion, or one whose event name
    /// was already taken when it started, so there is no graceful path.
    NoListener,
    /// The event exists but this process may not set it: the daemon runs
    /// elevated and this `down` does not.
    Denied,
}

/// The stop event names for `pid`, tried in order. `Global\` first: only an
/// administrator or service can create a global object, so a standard user
/// cannot squat the name ahead of an elevated daemon; `Local\` (this logon
/// session) for a daemon that is not elevated.
#[cfg(any(windows, test))]
pub(crate) fn stop_event_names(pid: u32) -> [String; 2] {
    [format!("Global\\tunlion-stop-{pid}"), format!("Local\\tunlion-stop-{pid}")]
}

#[cfg(windows)]
pub(super) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Daemon side: create this process's stop event and return a receiver that
/// fires when a `down` sets it. None when no event could be created, or when
/// the name already existed (someone else's object: never listen on it, so
/// whoever created it cannot stop us, and `down` falls back to terminating).
#[cfg(windows)]
pub(crate) fn listen_for_stop_request() -> Option<tokio::sync::oneshot::Receiver<()>> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
    const WAIT_OBJECT_0: u32 = 0;
    for name in stop_event_names(std::process::id()) {
        let w = wide(&name);
        // SAFETY: a null security descriptor means the default DACL of this
        // process's token (no widening); `w` is NUL-terminated and outlives
        // the call. The returned handle is owned below.
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, w.as_ptr()) };
        if h.is_null() {
            continue; // Global\ needs SeCreateGlobalPrivilege; try Local\
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(h) };
            return None;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let raw = h as usize;
        // A plain thread, not spawn_blocking: it waits for the life of the
        // process and must never hold up runtime shutdown.
        std::thread::Builder::new()
            .name("tunlion-stop-event".into())
            .spawn(move || {
                let h = raw as windows_sys::Win32::Foundation::HANDLE;
                // SAFETY: `h` is a live event handle this thread owns.
                if unsafe { WaitForSingleObject(h, INFINITE) } == WAIT_OBJECT_0 {
                    let _ = tx.send(());
                }
            })
            .ok()?;
        return Some(rx);
    }
    None
}

/// `down` side: signals do the job here.
#[cfg(not(windows))]
pub fn ask_daemon_to_stop(_pid: u32) -> std::io::Result<StopAsk> {
    Ok(StopAsk::UseSignals)
}

/// What `down` says when the daemon had to be ended forcibly after its grace.
#[cfg(not(windows))]
pub const FORCED_STOP_NOTE: &str = "; it did not exit within 10s of SIGTERM, so it was killed (SIGKILL)";
/// Windows has no signals: name the stop request and the termination.
#[cfg(windows)]
pub const FORCED_STOP_NOTE: &str = "; it did not exit within 10s of the stop request, so it was terminated";

/// `down` side: set the daemon's stop event.
#[cfg(windows)]
pub fn ask_daemon_to_stop(pid: u32) -> std::io::Result<StopAsk> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    let mut denied = false;
    for name in stop_event_names(pid) {
        let w = wide(&name);
        // SAFETY: `w` is NUL-terminated; the handle is closed below.
        let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, w.as_ptr()) };
        if h.is_null() {
            match unsafe { GetLastError() } {
                ERROR_FILE_NOT_FOUND => continue,
                ERROR_ACCESS_DENIED => {
                    denied = true;
                    continue;
                }
                e => return Err(std::io::Error::from_raw_os_error(e as i32)),
            }
        }
        // SAFETY: `h` is a live event handle opened with EVENT_MODIFY_STATE.
        let ok = unsafe { SetEvent(h) } != 0;
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(h) };
        return if ok { Ok(StopAsk::Sent) } else { Err(err) };
    }
    Ok(if denied { StopAsk::Denied } else { StopAsk::NoListener })
}

/// The signals `down` uses beyond its first polite request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escalate {
    /// Resume a stopped (SIGSTOP) process so it can act on the request to exit
    /// it already has pending. A no-op where processes cannot be stopped.
    Continue,
    /// End it now (SIGKILL; TerminateProcess on Windows).
    Kill,
}

#[cfg(unix)]
pub fn escalate(pid: u32, how: Escalate) -> std::io::Result<()> {
    let sig = match how {
        Escalate::Continue => libc::SIGCONT,
        Escalate::Kill => libc::SIGKILL,
    };
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub fn escalate(pid: u32, how: Escalate) -> std::io::Result<()> {
    match how {
        Escalate::Continue => Ok(()),
        // Native forced termination, not a spawned `taskkill`. The caller checks
        // that this PID is still the daemon it recorded before reaching here.
        Escalate::Kill => unsafe {
            unsafe extern "system" {
                fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
                fn TerminateProcess(h: isize, code: u32) -> i32;
                fn WaitForSingleObject(h: isize, ms: u32) -> u32;
                fn CloseHandle(h: isize) -> i32;
            }
            const PROCESS_TERMINATE: u32 = 0x0001;
            const SYNCHRONIZE: u32 = 0x0010_0000;
            let h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
            if h == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if TerminateProcess(h, 1) == 0 {
                let e = std::io::Error::last_os_error();
                CloseHandle(h);
                return Err(e);
            }
            // Bounded wait so `await_exit` observes the exit promptly instead of
            // spinning for its whole grace window.
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
            Ok(())
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub fn escalate(_pid: u32, _how: Escalate) -> std::io::Result<()> {
    Err(std::io::Error::other("cannot signal processes on this platform"))
}

/// Is `pid` stopped (SIGSTOP, a debugger, a terminal stop)? Some(true/false)
/// where the kernel says, None where this platform cannot tell. A stopped
/// process keeps its pid and its locks but runs nothing: it neither serves nor
/// exits when asked, which is why `status` and `up` must not call it running.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn process_stopped(pid: u32) -> Option<bool> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The state is the first field after the parenthesised command name, which
    // may itself contain spaces or parentheses, so split at the LAST ')'.
    let state = stat.rsplit_once(')')?.1.split_whitespace().next()?;
    Some(matches!(state, "T" | "t"))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn process_stopped(_pid: u32) -> Option<bool> {
    None
}

/// Does `pid` name a process that has not exited? A zombie (exited, waiting to
/// be reaped) has exited. Unlike `process_exe_path` this works for a daemon
/// whose executable cannot be read (one run from a setcap'd binary is not
/// dumpable), which `down` must not mistake for gone.
#[cfg(target_os = "linux")]
pub fn process_exists(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !matches!(
            stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().next()),
            Some("Z" | "X") | None
        ),
        Err(_) => false,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn process_exists(pid: u32) -> bool {
    // Signal 0 checks existence and permission without delivering anything;
    // EPERM still means the process exists.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
pub fn process_exists(pid: u32) -> bool {
    process_exe_path(pid).is_some()
}

/// Make `opts` create the file owner-only (0600), whatever the umask. A no-op
/// on Windows, where the profile ACL already restricts it.
pub fn owner_only_mode(opts: &mut std::fs::OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    {
        let _ = opts;
    }
}

/// True when this process's stdout or stderr IS the file at `path` (same device
/// and inode). A detached daemon's console is daemon.log, so a process whose
/// output already goes there must never follow that log: every line it read it
/// would write back, which is the feedback loop that filled a disk.
/// Windows has no inode to compare; it returns false there, and the detached
/// child is recognised by the marker its parent sets instead (see `up_cmd`).
pub fn stdio_is_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        for fd in [1, 2] {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } == 0
                && st.st_dev as u64 == meta.dev()
                && st.st_ino as u64 == meta.ino()
            {
                return true;
            }
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// True when stdout is a pipe whose reader has gone (`logs -f | head -2` once
/// `head` exits). A follow with nothing new to print never writes, so it never
/// meets the EPIPE that would end it; this asks the kernel instead, without
/// writing. Unix: a pipe's write end polls POLLERR (macOS: POLLHUP) once the
/// last reader closes. Elsewhere it cannot be asked cheaply and says false.
pub fn stdout_reader_gone() -> bool {
    #[cfg(unix)]
    {
        let mut p = libc::pollfd { fd: 1, events: 0, revents: 0 };
        let n = unsafe { libc::poll(&mut p, 1, 0) };
        n > 0 && (p.revents & (libc::POLLERR | libc::POLLHUP)) != 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Stop this process where it stands, sending nothing and closing nothing
/// (gate 18's vanished sender). Unix: SIGSTOP to itself, as a power loss
/// leaves the peer.
#[cfg(unix)]
pub fn stop_self() {
    // SAFETY: raise signals only this process.
    unsafe {
        libc::raise(libc::SIGSTOP);
    }
}

/// Stop this process where it stands. Without job control the calling
/// thread parks for good, so nothing it would have sent or closed happens.
#[cfg(not(unix))]
pub fn stop_self() {
    loop {
        std::thread::park();
    }
}
