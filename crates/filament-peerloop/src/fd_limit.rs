//! The open-file limit of a long-running process, and the one its children get.
//!
//! macOS starts every process, launchd agents included, with a soft
//! RLIMIT_NOFILE of 256. A daemon holds a socket per interface for every peer
//! connection, the pipes of every served command, its stores and its control
//! socket, so 256 is a low ceiling: once it is reached every spawn fails with
//! EMFILE ("Too many open files") and every remote exec is refused.
//!
//! So a serving process raises its SOFT limit at start, as far as the system
//! allows: on macOS to min(hard, kern.maxfilesperproc), falling back to
//! OPEN_MAX (10240) when setrlimit refuses more; elsewhere to min(hard, 2^20).
//! The hard limit is never touched, and a failure only leaves the old limit.
//!
//! The programs it starts for people (served shells and commands, and every
//! other child) get the ORIGINAL soft limit back: some break on a huge one
//! (a `select()` loop past FD_SETSIZE, a daemon that closes every possible
//! descriptor at start). Go's runtime does the same since 1.19.

#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// macOS's `OPEN_MAX`: the most `setrlimit` accepts for the soft limit on
/// releases that refuse anything above it, whatever the hard limit says.
pub const MACOS_OPEN_MAX: u64 = 10240;
/// The Linux ceiling: the kernel's default `fs.nr_open`.
pub const LINUX_CAP: u64 = 1 << 20;

/// What [`raise`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Raise {
    /// The soft limit went from `from` to `to`.
    Raised { from: u64, to: u64, hard: u64 },
    /// It was already at least what this would ask for.
    Enough { soft: u64, hard: u64 },
    /// setrlimit refused every value tried; the limit is unchanged.
    Refused { soft: u64, hard: u64, errno: i32 },
    /// No such limit here (Windows), or it could not be read.
    Unsupported,
}

impl Raise {
    /// One line for the debug log.
    pub fn describe(&self) -> String {
        fn n(v: u64) -> String {
            if v == u64::MAX { "unlimited".into() } else { v.to_string() }
        }
        match *self {
            Raise::Raised { from, to, hard } => {
                format!("tunlion: open-file limit raised from {} to {} (hard {})", n(from), n(to), n(hard))
            }
            Raise::Enough { soft, hard } => {
                format!("tunlion: open-file limit {} kept (hard {})", n(soft), n(hard))
            }
            Raise::Refused { soft, hard, errno } => format!(
                "tunlion: open-file limit {} could not be raised (hard {}, errno {errno})",
                n(soft),
                n(hard)
            ),
            Raise::Unsupported => "tunlion: open-file limit not adjustable here".into(),
        }
    }
}

/// The soft limits to try, best first, each above `soft`. Pure, so both
/// platforms' rules are tested everywhere.
pub fn candidates(soft: u64, hard: u64, per_proc: Option<u64>, macos: bool) -> Vec<u64> {
    let mut out = Vec::new();
    if macos {
        let first = hard.min(per_proc.unwrap_or(MACOS_OPEN_MAX));
        out.push(first);
        out.push(first.min(MACOS_OPEN_MAX));
    } else {
        out.push(hard.min(LINUX_CAP));
    }
    out.dedup();
    out.retain(|&v| v > soft);
    out
}

static RESULT: OnceLock<Raise> = OnceLock::new();
/// The soft limit this process started with, once [`raise`] changed it; 0
/// while it has not (no process runs with a soft limit of 0).
#[cfg(unix)]
static ORIGINAL_SOFT: AtomicU64 = AtomicU64::new(0);

/// Raise this process's soft open-file limit. Once per process; later calls
/// return the first result. Call it early, before threads start spawning.
pub fn raise() -> Raise {
    *RESULT.get_or_init(raise_now)
}

/// What [`raise`] did, if it ran.
pub fn result() -> Option<Raise> {
    RESULT.get().copied()
}

/// The soft limit a child should run with: the one this process started
/// with, when [`raise`] changed it.
pub fn child_soft_limit() -> Option<u64> {
    #[cfg(unix)]
    {
        match ORIGINAL_SOFT.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        }
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(unix)]
fn rlimit_to_u64(v: libc::rlim_t) -> u64 {
    if v == libc::RLIM_INFINITY { u64::MAX } else { v as u64 }
}

#[cfg(unix)]
fn raise_now() -> Raise {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit writes the struct it is handed.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return Raise::Unsupported;
    }
    let (soft, hard) = (rlimit_to_u64(rl.rlim_cur), rlimit_to_u64(rl.rlim_max));
    let tries = candidates(soft, hard, max_files_per_proc(), cfg!(target_os = "macos"));
    if tries.is_empty() {
        return Raise::Enough { soft, hard };
    }
    let mut errno = 0;
    for want in tries {
        let next = libc::rlimit { rlim_cur: want as libc::rlim_t, rlim_max: rl.rlim_max };
        // SAFETY: setrlimit reads the struct; only the soft value changes.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } == 0 {
            ORIGINAL_SOFT.store(soft, Ordering::Relaxed);
            return Raise::Raised { from: soft, to: want, hard };
        }
        errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    }
    Raise::Refused { soft, hard, errno }
}

#[cfg(not(unix))]
fn raise_now() -> Raise {
    Raise::Unsupported
}

/// `kern.maxfilesperproc`: the per-process ceiling macOS enforces above the
/// hard limit (which launchd reports as unlimited).
#[cfg(target_os = "macos")]
fn max_files_per_proc() -> Option<u64> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated and the output buffer is an int of
    // the length given.
    let rc = unsafe {
        libc::sysctlbyname(
            b"kern.maxfilesperproc\0".as_ptr() as *const libc::c_char,
            &mut v as *mut libc::c_int as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && v > 0).then_some(v as u64)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn max_files_per_proc() -> Option<u64> {
    None
}

/// Put the original soft limit back, between fork and exec. Only
/// async-signal-safe calls; a failure leaves the child on the raised limit
/// rather than failing its start.
#[cfg(unix)]
fn reset_soft(soft: u64) {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit/setrlimit are async-signal-safe and touch only the
    // struct on this stack.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            rl.rlim_cur = soft as libc::rlim_t;
            libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        }
    }
}

/// Make `cmd`'s child start with this process's original soft limit. A no-op
/// when [`raise`] changed nothing, so such spawns keep std's fast path.
pub fn restore_in_child(cmd: &mut std::process::Command) {
    #[cfg(unix)]
    {
        if let Some(soft) = child_soft_limit() {
            use std::os::unix::process::CommandExt;
            // SAFETY: reset_soft only makes async-signal-safe calls.
            unsafe {
                cmd.pre_exec(move || {
                    reset_soft(soft);
                    Ok(())
                });
            }
        }
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// [`restore_in_child`] for tokio's `Command`.
pub fn restore_in_tokio_child(cmd: &mut tokio::process::Command) {
    #[cfg(unix)]
    {
        if let Some(soft) = child_soft_limit() {
            // SAFETY: reset_soft only makes async-signal-safe calls.
            unsafe {
                cmd.pre_exec(move || {
                    reset_soft(soft);
                    Ok(())
                });
            }
        }
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// The argv that runs `argv` with the soft limit set back to `soft`, for a
/// spawner that takes no pre-exec hook (portable-pty's): `/bin/sh` sets it and
/// `exec`s the program, so the program keeps the process (and the terminal).
pub fn argv_with_soft_limit(soft: u64, argv: &[String]) -> Vec<String> {
    let mut out = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!("ulimit -S -n {soft} 2>/dev/null; exec \"$@\""),
        "sh".to_string(),
    ];
    out.extend(argv.iter().cloned());
    out
}

/// `argv`, wrapped by [`argv_with_soft_limit`] when this process raised its
/// limit, unchanged otherwise.
pub fn argv_restoring_limit(argv: &[String]) -> Vec<String> {
    match child_soft_limit() {
        Some(soft) if cfg!(unix) && !argv.is_empty() => argv_with_soft_limit(soft, argv),
        _ => argv.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_takes_the_per_process_ceiling_then_open_max() {
        // launchd: 256 soft, unlimited hard, maxfilesperproc above OPEN_MAX.
        assert_eq!(candidates(256, u64::MAX, Some(61440), true), vec![61440, MACOS_OPEN_MAX]);
        // A per-process ceiling below OPEN_MAX is the only try.
        assert_eq!(candidates(256, u64::MAX, Some(4096), true), vec![4096]);
        // No sysctl answer: OPEN_MAX.
        assert_eq!(candidates(256, u64::MAX, None, true), vec![MACOS_OPEN_MAX]);
        // A finite hard limit bounds it.
        assert_eq!(candidates(256, 1024, Some(61440), true), vec![1024]);
    }

    #[test]
    fn linux_takes_the_hard_limit_up_to_nr_open() {
        assert_eq!(candidates(1024, 524288, None, false), vec![524288]);
        assert_eq!(candidates(1024, u64::MAX, None, false), vec![LINUX_CAP]);
    }

    #[test]
    fn never_lowers_a_limit_already_high_enough() {
        assert!(candidates(LINUX_CAP, u64::MAX, None, false).is_empty());
        assert!(candidates(70000, u64::MAX, Some(61440), true).is_empty());
        assert_eq!(candidates(20000, u64::MAX, Some(61440), true), vec![61440]);
        assert!(candidates(1024, 1024, None, false).is_empty());
    }

    #[test]
    fn the_wrapped_argv_execs_the_program_unchanged() {
        let argv = vec!["/bin/zsh".to_string(), "-l".to_string()];
        let w = argv_with_soft_limit(256, &argv);
        assert_eq!(&w[..4], ["/bin/sh", "-c", "ulimit -S -n 256 2>/dev/null; exec \"$@\"", "sh"]);
        assert_eq!(&w[4..], &argv[..]);
    }

    /// The wrapper really sets the soft limit and runs the program with its
    /// arguments intact, under the system's own /bin/sh.
    #[cfg(unix)]
    #[test]
    fn the_wrapper_sets_the_limit_under_the_system_shell() {
        let argv = vec!["/bin/sh".to_string(), "-c".to_string(), "ulimit -S -n; echo \"$0\"".to_string(), "a b".to_string()];
        let w = argv_with_soft_limit(200, &argv);
        let out = crate::process::command(&w[0]).args(&w[1..]).output().expect("sh runs");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "200\na b\n");
    }

    /// The pre-exec reset gives a child the soft limit it is told, whatever
    /// this process runs with. (Run in a child so the test process's own
    /// limit is never changed under the other tests.)
    #[cfg(unix)]
    #[test]
    fn reset_soft_applies_between_fork_and_exec() {
        use std::os::unix::process::CommandExt;
        let mut cmd = crate::process::command("/bin/sh");
        cmd.args(["-c", "ulimit -S -n"]);
        // SAFETY: reset_soft only makes async-signal-safe calls.
        unsafe {
            cmd.pre_exec(|| {
                reset_soft(123);
                Ok(())
            });
        }
        let out = cmd.output().expect("sh runs");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "123");
    }

    /// End to end, the way a daemon starts under launchd: from a soft limit
    /// of 256, `raise` lifts it, and children (a plain spawn and the shell
    /// wrapper) still start with 256. In a process of its own (this test
    /// binary again, for this one test), since the limit is process-wide.
    #[cfg(unix)]
    #[test]
    fn raise_lifts_the_limit_and_children_get_the_original_back() {
        const CHILD: &str = "TUNLION_TEST_FD_LIMIT_CHILD";
        const NAME: &str = "fd_limit::tests::raise_lifts_the_limit_and_children_get_the_original_back";
        if std::env::var_os(CHILD).is_none() {
            let out = crate::process::command(std::env::current_exe().unwrap())
                .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "{text}");
            assert!(text.contains("1 passed"), "the isolated run did not run: {text}");
            return;
        }
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
        rl.rlim_cur = 256;
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) }, 0, "start from macOS's 256");
        let r = raise();
        eprintln!("{}", r.describe());
        let to = match r {
            Raise::Raised { from: 256, to, .. } => to,
            Raise::Enough { .. } if rlimit_to_u64(rl.rlim_max) <= 256 => return,
            other => panic!("not raised from 256: {other:?}"),
        };
        assert!(to > 256);
        assert_eq!(raise(), r, "once per process");
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) }, 0);
        assert_eq!(rlimit_to_u64(rl.rlim_cur), to, "this process runs with the raised limit");
        assert_eq!(child_soft_limit(), Some(256));
        let soft_in = |argv: Vec<String>| {
            let out = crate::process::command(&argv[0]).args(&argv[1..]).output().expect("spawn");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let probe = vec!["/bin/sh".to_string(), "-c".to_string(), "ulimit -S -n".to_string()];
        assert_eq!(soft_in(probe.clone()), "256", "a spawned child gets the original back");
        // The pty path: the wrapper is applied, naming the original limit
        // (that it sets it is the_wrapper_sets_the_limit_under_the_system_shell).
        assert_eq!(argv_restoring_limit(&probe), argv_with_soft_limit(256, &probe));
    }
}
