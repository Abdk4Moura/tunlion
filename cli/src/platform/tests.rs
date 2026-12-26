use super::locks::lock_holder_in;
use super::*;
use filament_peerloop::shell::ShellHost;

/// The UI must offer Download exactly where the pinned publisher exists.
/// Linux and Windows both do; a reduced build without `mount-server` or a
/// platform without a publisher must not advertise an action it cannot finish.
#[test]
fn folder_download_capability_matches_the_publisher_platforms() {
    let expected = cfg!(feature = "mount-server")
        && (cfg!(target_os = "linux") || cfg!(target_os = "windows"));
    assert_eq!(super::folder_download_supported(), expected);
    #[cfg(all(target_os = "windows", feature = "mount-server"))]
    assert!(super::folder_download_supported(), "Windows must expose the validated download publisher");
    #[cfg(all(target_os = "linux", feature = "mount-server"))]
    assert!(super::folder_download_supported(), "Linux must expose the validated download publisher");
}

// The record is in place before the child runs any of the program: the
// child itself checks for what `record` wrote, so a record that landed
// after the program started would fail the run. Repeated, because the
// ungated version lost this race only sometimes.
#[cfg(unix)]
#[test]
fn spawn_recorded_records_before_the_program_runs() {
    let dir = mode_tmp("spawn-recorded");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _rt = rt.enter();
    for i in 0..20 {
        let marker = dir.join(format!("rec-{i}"));
        let mut cmd = crate::platform::tokio_command("/bin/sh");
        cmd.arg("-c").arg(r#"test "$(cat "$1")" = "$$""#).arg("sh").arg(&marker);
        own_process_group(&mut cmd);
        die_with_daemon(&mut cmd);
        let m = marker.clone();
        let (mut child, recorded) = spawn_recorded(&mut cmd, move |pid| {
            // A slow record must still win: the child waits for it.
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::write(&m, pid.to_string()).unwrap();
            pid
        })
        .expect("spawn");
        assert_eq!(recorded, child.id(), "recorded pid is the child's");
        let st = rt.block_on(child.wait()).unwrap();
        assert!(st.success(), "run {i}: the program ran before its record existed");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// A spawn whose exec fails returns the error (whatever was recorded is
// handed back to be dropped with it) instead of hanging the recorder.
#[cfg(unix)]
#[test]
fn spawn_recorded_failed_spawn_returns_the_error() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _rt = rt.enter();
    let mut cmd = crate::platform::tokio_command("/definitely/not/a/tunlion/program");
    let r = spawn_recorded(&mut cmd, |pid| pid);
    assert!(r.is_err());
}

fn mode_tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tunlion-mode-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The read sockets a request tries: an explicit config directory never falls
/// back to the system service's socket, while the default directory does.
#[test]
fn read_sockets_with_an_explicit_config_never_falls_back_to_the_system_socket() {
    use tunlion_client::Peer;
    let control = Path::new("/tmp/cfg/control.sock");
    let runtime = std::ffi::OsStr::new("/run/tunlion");

    let explicit = read_sockets(control, Some(runtime), true);
    assert_eq!(
        explicit,
        vec![
            (PathBuf::from("/tmp/cfg/control.sock"), Peer::SameUser),
            (PathBuf::from("/tmp/cfg/read.sock"), Peer::AnyUser),
        ],
        "an explicit config directory reads only its own sockets"
    );

    let default = read_sockets(control, None, false);
    assert_eq!(
        default.iter().map(|(p, _)| p.as_path()).collect::<Vec<_>>(),
        vec![
            control,
            Path::new("/tmp/cfg/read.sock"),
            Path::new(crate::platform::control::SYSTEM_READ_SOCKET),
        ],
        "the default config directory also tries the system read socket"
    );
}

/// The inbox peers write into is owner-only, and content directories are
/// never world-writable, whatever the umask (it can only remove bits from
/// the explicit modes, so these hold under umask 0 as well).
#[test]
fn inbox_is_owner_only_and_content_dirs_are_not_world_writable() {
    let d = mode_tmp("inbox");
    let inbox = d.join("Tunlion");
    let sub = inbox.join("synced").join("deep");
    create_content_dirs(&inbox, &sub).unwrap();
    assert!(sub.is_dir());
    if let Some(m) = file_mode(&inbox) {
        assert_eq!(m & 0o077, 0, "the inbox must be owner-only, got {m:o}");
    }
    for p in [inbox.join("synced"), sub.clone()] {
        if let Some(m) = file_mode(&p) {
            assert_eq!(m & 0o022, 0, "{} must not be group/world-writable, got {m:o}", p.display());
        }
    }
    // An existing inbox is left alone, and creating it again is not an error.
    create_inbox_dir(&inbox).unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// The partial-receive sidecars are created through this; it must be
/// owner-only at creation, never umask-dependent.
#[test]
fn create_new_private_is_owner_only() {
    let d = mode_tmp("private");
    let p = d.join("x.part.meta");
    drop(create_new_private(&p).unwrap());
    if let Some(m) = file_mode(&p) {
        assert_eq!(m & 0o777, 0o600, "a new private file must be 0600, got {m:o}");
    }
    // create_new: it never reuses (or writes through) what is already there.
    assert!(create_new_private(&p).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn restrict_open_file_tightens_a_loose_file() {
    let d = mode_tmp("restrict");
    let p = d.join("old.part");
    let f = std::fs::File::create(&p).unwrap();
    fs_at::set_mode_via_handle(&f, 0o666).unwrap();
    restrict_open_file(&f).unwrap();
    drop(f);
    if let Some(m) = file_mode(&p) {
        assert_eq!(m & 0o777, 0o600, "a resumed partial must end up 0600, got {m:o}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A finished receive gets the ordinary create mode back: 0644 under the
/// process umask, never more than that and never executable.
#[test]
fn publish_received_file_restores_the_umask_mode() {
    let d = mode_tmp("publish");
    let p = d.join("done.bin");
    let f = create_new_private(&p).unwrap();
    filament_peerloop::recv::publish_received_file(&f).unwrap();
    drop(f);
    if let Some(m) = file_mode(&p) {
        assert_eq!(m & 0o777, 0o644 & !filament_peerloop::recv::process_umask(), "got {m:o}");
        assert_eq!(m & 0o133, 0, "never group/other writable nor executable, got {m:o}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// `mount` without FUSE is refused up front, naming the missing piece,
/// and only then: a machine that has /dev/fuse is never refused by it.
#[test]
fn mount_prerequisite_tracks_the_fuse_device() {
    let has_fuse = !cfg!(target_os = "linux") || Path::new("/dev/fuse").exists();
    match mount_prerequisite() {
        Ok(()) => assert!(has_fuse, "no /dev/fuse here, yet the mount was allowed"),
        Err(m) => {
            assert!(!has_fuse, "refused although FUSE is present: {m}");
            assert!(m.contains("/dev/fuse"), "{m}");
        }
    }
}

/// The /proc/locks parser: the holder, never a waiter, device numbers in
/// hex, inode in decimal, and an OFD lock's -1 is "held, pid unknown".
#[test]
fn the_lock_holder_is_read_from_proc_locks_text() {
    let text = "1: FLOCK  ADVISORY  WRITE 4242 fd:01:131087 0 EOF\n\
                1: -> FLOCK  ADVISORY  WRITE 5151 fd:01:131087 0 EOF\n\
                2: POSIX  ADVISORY  WRITE 777 08:02:99 0 EOF\n\
                3: OFDLCK ADVISORY  READ  -1 08:02:1234 0 EOF\n";
    assert_eq!(lock_holder_in(text, 0xfd, 0x01, 131087), LockHolder::Held(Some(4242)));
    assert_eq!(lock_holder_in(text, 0x08, 0x02, 99), LockHolder::Held(Some(777)));
    assert_eq!(lock_holder_in(text, 0x08, 0x02, 1234), LockHolder::Held(None));
    // Same inode number on another device, and a free inode.
    assert_eq!(lock_holder_in(text, 0x08, 0x03, 99), LockHolder::Free);
    assert_eq!(lock_holder_in(text, 0xfd, 0x01, 5), LockHolder::Free);
    assert_eq!(lock_holder_in("", 0xfd, 0x01, 5), LockHolder::Free);
}

/// The setcap'd daemon: a process that is NOT dumpable (what a file
/// capability makes it) holding the instance lock. Its /proc/<pid>/exe is
/// unreadable to its own user, which the old executable check read as
/// "dead", so `status` said "not running" for everyone on kernel TUN. The
/// lock names it anyway, the daemon check accepts it, and once it dies the
/// lock is free and the same pidfile no longer counts.
#[cfg(target_os = "linux")]
#[test]
fn a_non_dumpable_daemon_is_found_by_its_lock_not_its_exe() {
    use std::os::unix::ffi::OsStrExt;
    let dir = std::env::temp_dir().join(format!("tl-lockholder-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let lock = dir.join("up.lock");
    let pidfile = dir.join("up.pid");
    std::fs::write(&lock, b"").unwrap();
    let c_lock = std::ffi::CString::new(lock.as_os_str().as_bytes()).unwrap();
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // The child does only async-signal-safe syscalls: it opens the lock
    // file ITSELF (a lock taken through an fd inherited from this process
    // would outlive the child), drops dumpability, locks, reports, waits.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            let fd = libc::open(c_lock.as_ptr(), libc::O_RDWR);
            if fd < 0 || libc::flock(fd, libc::LOCK_EX) != 0 {
                libc::_exit(3);
            }
            libc::write(fds[1], b"k".as_ptr() as *const libc::c_void, 1);
            loop {
                libc::pause();
            }
        }
    }
    let mut b = [0u8; 1];
    let n = unsafe { libc::read(fds[0], b.as_mut_ptr() as *mut libc::c_void, 1) };
    let child = child as u32;
    let outcome = std::panic::catch_unwind(|| {
        assert_eq!(n, 1, "the child never took the lock");
        if unsafe { libc::geteuid() } != 0 {
            // The precondition the bug needs (root may read it anyway).
            assert_eq!(process_exe_path(child), None, "the child should be non-dumpable");
        }
        assert_eq!(instance_lock_holder(&lock), LockHolder::Held(Some(child)));
        std::fs::write(&pidfile, format!("{child}\n")).unwrap();
        assert_eq!(crate::shell_support::daemon_alive_in(&pidfile, &lock), Some(child));
        // A pidfile naming any other live process is not this config's daemon.
        std::fs::write(&pidfile, format!("{}\n", std::process::id())).unwrap();
        assert_eq!(crate::shell_support::daemon_alive_in(&pidfile, &lock), None);
    });
    unsafe {
        libc::kill(child as i32, libc::SIGKILL);
        libc::waitpid(child as i32, std::ptr::null_mut(), 0);
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
    // Dead: the lock is free, and the pidfile naming it is nobody.
    assert_eq!(instance_lock_holder(&lock), LockHolder::Free);
    std::fs::write(&pidfile, format!("{child}\n")).unwrap();
    assert_eq!(crate::shell_support::daemon_alive_in(&pidfile, &lock), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The copied-config case without a fork: this process holds the lock on
/// one config dir; the other dir's `up.lock` and `up.pid` are byte-for-byte
/// copies (pid included), and the other dir still has no daemon.
#[cfg(target_os = "linux")]
#[test]
fn a_copied_config_dir_does_not_inherit_the_daemon() {
    let base = std::env::temp_dir().join(format!("tl-cfgcopy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (a, b) = (base.join("a"), base.join("b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    let held = InstanceLock::try_acquire(&a.join("up.lock")).unwrap().expect("lock");
    let me = std::process::id();
    std::fs::write(a.join("up.pid"), format!("{me}\n")).unwrap();
    std::fs::copy(a.join("up.lock"), b.join("up.lock")).unwrap();
    std::fs::copy(a.join("up.pid"), b.join("up.pid")).unwrap();
    assert_eq!(instance_lock_holder(&a.join("up.lock")), LockHolder::Held(Some(me)));
    assert_eq!(instance_lock_holder(&b.join("up.lock")), LockHolder::Free);
    assert_eq!(
        crate::shell_support::daemon_alive_in(&a.join("up.pid"), &a.join("up.lock")),
        Some(me)
    );
    assert_eq!(
        crate::shell_support::daemon_alive_in(&b.join("up.pid"), &b.join("up.lock")),
        None,
        "a copied config dir must not see the original's daemon"
    );
    drop(held);
    let _ = std::fs::remove_dir_all(&base);
}

/// #917 for the daemon's election lock: a child forked while the lock is held
/// (another thread's spawn, before its exec) keeps a copy of the descriptor.
/// The guard's drop must still free the lock at once. The child only blocks
/// in `pause` (async-signal-safe), the fork-to-exec window held open.
#[cfg(unix)]
#[test]
fn a_dropped_instance_lock_is_free_while_a_forked_child_holds_its_descriptor() {
    let dir = std::env::temp_dir().join(format!("tl-lockfork-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let lock = dir.join("up.lock");
    let held = InstanceLock::try_acquire(&lock).unwrap().expect("lock");
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        loop {
            unsafe { libc::pause() };
        }
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert!(InstanceLock::try_acquire(&lock).unwrap().is_none(), "the lock is held");
        drop(held);
        assert!(
            InstanceLock::try_acquire(&lock).unwrap().is_some(),
            "a dropped lock must be free although a forked child still holds a copy of its descriptor"
        );
    }));
    unsafe {
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, std::ptr::null_mut(), 0);
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = outcome {
        std::panic::resume_unwind(e);
    }
}

/// A held instance lock must be found while OTHER locks on the machine come
/// and go. /proc/locks re-walks the kernel's list from an index on every
/// read(); `read_to_string` read it 32 bytes at a time, so a lock released
/// anywhere between two reads made the next read skip a record, and under
/// 36 chaos daemons a held `up.lock` read as free about 1 time in 5. The
/// elected daemon then judged itself "not the daemon" and never served its
/// control socket. The lock here is taken with a bare flock, not an
/// `InstanceLock`, so only the /proc/locks reading is under test.
#[cfg(target_os = "linux")]
#[test]
fn a_held_lock_is_found_while_other_locks_churn() {
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = std::env::temp_dir().join(format!("tl-lockchurn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let lock = dir.join("up.lock");
    let held = std::fs::File::create(&lock).unwrap();
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let churn: Vec<_> = (0..4)
        .map(|t| {
            let stop = stop.clone();
            let files: Vec<std::fs::File> = (0..4)
                .map(|k| std::fs::File::create(dir.join(format!("churn-{t}-{k}"))).unwrap())
                .collect();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    for f in &files {
                        unsafe {
                            libc::flock(f.as_raw_fd(), libc::LOCK_EX);
                            libc::flock(f.as_raw_fd(), libc::LOCK_UN);
                        }
                    }
                }
            })
        })
        .collect();
    let me = std::process::id();
    let mut missed = 0;
    for _ in 0..400 {
        if instance_lock_holder(&lock) != LockHolder::Held(Some(me)) {
            missed += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    for c in churn {
        c.join().unwrap();
    }
    drop(held);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(missed, 0, "a held lock read as not held {missed} times in 400");
}

#[test]
fn tree_signal_wire_names_round_trip() {
    for s in [
        TreeSignal::Hangup,
        TreeSignal::Interrupt,
        TreeSignal::Terminate,
        TreeSignal::Kill,
    ] {
        assert_eq!(TreeSignal::from_wire(s.wire()), Some(s), "{s:?}");
    }
    assert_eq!(TreeSignal::from_wire("STOP"), None);
    assert_eq!(TreeSignal::from_wire(""), None);
}

/// The property E1 rests on: a command started in its own group can be
/// ended as a whole, its forked children included. Before, only the
/// leader was killed and a `sh -c 'sleep & ...'` child kept running as a
/// child of the daemon.
#[cfg(unix)]
#[test]
fn a_process_group_ends_as_a_whole() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut cmd = crate::platform::tokio_command("/bin/sh");
        cmd.arg("-c").arg("sleep 300 & sleep 300; wait");
        own_process_group(&mut cmd);
        let mut child = cmd.spawn().expect("spawn sh");
        let pgid = child.id().expect("pid");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(process_group_alive(pgid), "the group exists while it runs");
        assert!(signal_process_group(pgid, TreeSignal::Hangup).unwrap());
        let _ = child.wait().await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while process_group_alive(pgid) && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // Backgrounded sleeps are reparented to init and reaped there, so
        // a group that still answers after 5 s is a real survivor.
        let survived = process_group_alive(pgid);
        if survived {
            let _ = signal_process_group(pgid, TreeSignal::Kill);
        }
        assert!(!survived, "a member of the group outlived the hangup");
        assert!(!signal_process_group(pgid, TreeSignal::Kill).unwrap());
    });
}

/// die_with_daemon's mechanism, observed: the parent-death signal follows
/// the thread that forked, so a child spawned from a thread that then
/// exits must be SIGKILLed, the same thing a `kill -9` of the daemon does
/// to a served command. Without the prctl the sleep runs for 300 s.
#[cfg(target_os = "linux")]
#[test]
fn a_served_child_dies_with_its_spawner() {
    let pid = std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut cmd = crate::platform::tokio_command("/bin/sleep");
            cmd.arg("300");
            own_process_group(&mut cmd);
            die_with_daemon(&mut cmd);
            let child = cmd.spawn().expect("spawn sleep");
            let pid = child.id().expect("pid");
            assert!(process_start_token(pid).is_some(), "the leader's start is readable");
            std::mem::forget(child);
            pid
        })
    })
    .join()
    .unwrap();
    // Gone, or a zombie nobody has reaped yet: either way, not running.
    let running = |pid: u32| {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| s.rfind(')').map(|i| s[i + 1..].trim_start().starts_with('Z')).map(|z| !z))
            .unwrap_or(false)
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while running(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let survived = running(pid);
    if survived {
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }
    assert!(!survived, "the child outlived the thread that spawned it");
    assert!(boot_token().is_some(), "Linux names its boot");
}

#[test]
fn detect_returns_a_valid_variant() {
    let host = ServiceHost::detect();
    // On Linux with systemd this is Systemd; on other platforms it's
    // whatever the detection says. The key property: it never panics,
    // and supports_install is consistent.
    assert!(
        matches!(
            host,
            ServiceHost::Systemd
                | ServiceHost::Launchd
                | ServiceHost::WindowsService
                | ServiceHost::None
        ),
        "detect returned a valid variant: {host:?}"
    );
}

#[test]
fn all_detected_hosts_support_install() {
    assert!(ServiceHost::Systemd.supports_install());
    assert!(ServiceHost::Launchd.supports_install());
    assert!(ServiceHost::WindowsService.supports_install());
    assert!(!ServiceHost::None.supports_install());
}

#[test]
fn install_instructions_non_empty_when_no_backend() {
    assert!(!ServiceHost::Launchd.install_instructions().is_empty());
    assert!(!ServiceHost::WindowsService.install_instructions().is_empty());
    assert!(!ServiceHost::None.install_instructions().is_empty());
    // Systemd has a backend, so instructions should be empty.
    assert!(ServiceHost::Systemd.install_instructions().is_empty());
}

#[test]
fn install_source_classify_brew() {
    let p = Path::new("/opt/homebrew/Cellar/tunlion/0.4.1/bin/tunlion");
    assert_eq!(InstallSource::classify(p), InstallSource::Homebrew);
    let p2 = Path::new("/home/linuxbrew/.linuxbrew/bin/tunlion");
    assert_eq!(InstallSource::classify(p2), InstallSource::Homebrew);
    let p3 = Path::new("/usr/local/Cellar/tunlion/0.3.1/bin/tunlion");
    assert_eq!(InstallSource::classify(p3), InstallSource::Homebrew);
}

#[test]
fn install_source_classify_winget() {
    let p = Path::new("C:\\Users\\robin\\AppData\\Local\\Microsoft\\WinGet\\Packages\\Abdk4Moura.Tunlion_tunlion\\tunlion.exe");
    assert_eq!(InstallSource::classify(p), InstallSource::Winget);
}

#[test]
fn install_source_classify_scoop() {
    let p = Path::new("C:\\Users\\robin\\scoop\\apps\\tunlion\\0.4.1\\tunlion.exe");
    assert_eq!(InstallSource::classify(p), InstallSource::Scoop);
}

#[test]
fn install_source_classify_cargo() {
    let p = Path::new("/home/robin/.cargo/bin/tunlion");
    assert_eq!(InstallSource::classify(p), InstallSource::Cargo);
}

#[test]
fn install_source_classify_self_installed() {
    let p = Path::new("/home/robin/.local/bin/tunlion");
    assert_eq!(InstallSource::classify(p), InstallSource::SelfInstalled);
}

#[test]
fn install_source_upgrade_hints() {
    assert_eq!(InstallSource::Homebrew.upgrade_hint(), "brew upgrade tunlion");
    assert_eq!(InstallSource::Winget.upgrade_hint(), "winget upgrade Abdk4Moura.Tunlion");
    let cargo_hint = if cfg!(windows) {
        "cargo uninstall tunlion; irm https://tunlion.autumated.com/install.ps1 | iex"
    } else {
        "cargo uninstall tunlion && curl -fsSL https://tunlion.autumated.com/install | sh"
    };
    assert_eq!(InstallSource::Cargo.upgrade_hint(), cargo_hint);
    assert_eq!(InstallSource::SelfInstalled.upgrade_hint(), "");
}

#[test]
fn exec_as_user_argv_without_user_is_the_direct_argv() {
    let argv = Paths::exec_as_user_argv("/bin/echo", &["a b".into()], None).unwrap();
    assert_eq!(argv, vec!["/bin/echo", "a b"]);
}

#[cfg(unix)]
#[test]
fn exec_as_user_argv_drops_through_runuser_on_unix() {
    let argv = Paths::exec_as_user_argv("/usr/bin/id", &["-un".into()], Some("nobody")).unwrap();
    assert_eq!(
        argv,
        vec![
            "runuser",
            "-p",
            "-u",
            "nobody",
            "--",
            "/usr/bin/id",
            "-un"
        ]
    );
    // Same tool as the PTY drop: one mechanism, not two.
    let (pty, _) = Paths::shell_argv(Some("bash"), None, Some("nobody"));
    assert_eq!(pty[0], argv[0]);
}

/// The PTY drop reads the account as a name, never an option: `--` precedes it.
#[cfg(unix)]
#[test]
fn the_pty_drop_puts_the_account_after_double_dash() {
    let (pty, _) = Paths::shell_argv(Some("bash"), None, Some("nobody"));
    assert_eq!(pty, vec!["runuser", "-l", "--", "nobody"]);
}

/// A shell program path with a space in it (every Windows default under
/// `C:\Program Files`) stays one argv element; a value with arguments is
/// still split.
#[test]
fn a_shell_path_with_a_space_is_one_program() {
    let dir = std::env::temp_dir().join(format!("tl shell {}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("pwsh.exe");
    std::fs::write(&program, b"").unwrap();
    let whole = program.to_string_lossy().into_owned();
    assert_eq!(super::split_shell_setting(&whole), vec![whole.clone()]);
    let (argv, _) = Paths::shell_argv(Some(&whole), None, None);
    assert_eq!(argv, vec![whole.clone()]);
    assert_eq!(super::split_shell_setting("pwsh -NoLogo"), vec!["pwsh", "-NoLogo"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// OpenSSH's `DefaultShell` as `reg query` prints it.
#[test]
fn reg_query_output_names_the_default_shell() {
    let out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\OpenSSH\r\n    DefaultShell    REG_SZ    C:\\Program Files\\PowerShell\\7\\pwsh.exe\r\n\r\n";
    assert_eq!(
        parse_reg_sz(out, "DefaultShell").as_deref(),
        Some(r"C:\Program Files\PowerShell\7\pwsh.exe")
    );
    assert_eq!(parse_reg_sz(out, "DefaultShellCommandOption"), None);
    assert_eq!(parse_reg_sz("    DefaultShell    REG_SZ    \r\n", "DefaultShell"), None);
}

#[cfg(unix)]
#[test]
fn exec_user_context_uses_passwd_and_refuses_unknown_targets() {
    let daemon = Paths::exec_user_context(None).expect("daemon account resolves");
    assert!(!daemon.name.is_empty());
    assert!(daemon.home.is_absolute(), "{:?}", daemon.home);

    let err = Paths::exec_user_context(Some("tunlion-no-such-account-570"))
        .expect_err("an unknown target must fail closed");
    assert!(err.contains("not a resolvable local account"), "{err}");
    assert!(err.contains("--shell-user"), "{err}");
}

#[cfg(not(unix))]
#[test]
fn exec_as_user_argv_refuses_where_no_drop_exists() {
    let err = Paths::exec_as_user_argv("cmd", &[], Some("nobody")).unwrap_err();
    assert!(err.contains("--shell-user"), "{err}");
}

#[cfg(not(unix))]
#[test]
fn exec_user_context_never_copies_the_daemon_profile_to_a_target() {
    let err = Paths::exec_user_context(Some("nobody"))
        .expect_err("a target account has no token environment here");
    assert!(err.contains("--shell-user nobody"), "{err}");
    assert!(err.contains("daemon's profile"), "{err}");
}

#[test]
fn shell_host_preserves_shell_argv_prefix() {
    let sh = ShellHost::new(&["bash".into(), "-l".into(), "-i".into()]);
    let args = sh.exec_cmd_args("echo x");
    assert_eq!(args[0], "bash");
    assert_eq!(args[1], "-c");
    assert_eq!(args[2], "echo x");
}

#[cfg(unix)]
#[test]
fn repairs_preexisting_world_readable_caps_store() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("filament-perm-repair-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let caps = dir.join(crate::state_files::CAPS_FILE);
    std::fs::write(&caps, "[]").unwrap();
    std::fs::set_permissions(&caps, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(std::fs::metadata(&caps).unwrap().permissions().mode() & 0o777, 0o644);

    let repaired = repair_sensitive_permissions_in(&dir).unwrap();

    assert_eq!(repaired, 1);
    assert_eq!(std::fs::metadata(&caps).unwrap().permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

/// tunlion and filament can be installed side by side, so tunlion must
/// never resolve its config dir to filament's, even when filament's dir is
/// the only one that exists. A populated `$HOME/.config/filament` is
/// ignored: the resolved dir is named `tunlion` and no path component is
/// `filament`.
#[test]
fn the_config_dir_is_tunlion_and_never_the_filament_dir() {
    let uid = format!(
        "{}-cfgname-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    );
    let work = std::env::temp_dir().join(format!("tl-cfg-{uid}"));
    let home = work.join("home");
    let other = home.join(".config").join("filament");
    std::fs::create_dir_all(other.join("access")).unwrap();
    std::fs::write(other.join("access/owner-device.pkcs8"), b"filament's key").unwrap();

    let _guard = crate::tests::lock_test_config();
    let old_home = std::env::var_os("HOME");
    let old_override = std::env::var_os("TUNLION_CONFIG_DIR");
    let old_xdg = std::env::var_os("XDG_CONFIG_HOME");
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::remove_var("TUNLION_CONFIG_DIR");
        std::env::remove_var("XDG_CONFIG_HOME");
    }
    let dir = Paths::config_dir();
    let restore = |k: &str, v: Option<std::ffi::OsString>| match v {
        Some(v) => unsafe { std::env::set_var(k, v) },
        None => unsafe { std::env::remove_var(k) },
    };
    restore("HOME", old_home);
    restore("TUNLION_CONFIG_DIR", old_override);
    restore("XDG_CONFIG_HOME", old_xdg);

    let names: Vec<String> =
        dir.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    assert!(names.iter().any(|n| n == "tunlion"), "config dir is not tunlion's: {dir:?}");
    assert!(!names.iter().any(|n| n == "filament"), "config dir is filament's: {dir:?}");
    assert_ne!(dir, other);
    assert_eq!(
        std::fs::read(other.join("access/owner-device.pkcs8")).unwrap(),
        b"filament's key",
        "filament's config must be left exactly as it was"
    );
    let _ = std::fs::remove_dir_all(&work);
}

/// `env -u HOME`: the home still comes from the password database, and
/// whatever answer there is is absolute (never `.`).
#[cfg(unix)]
#[test]
fn with_home_unset_the_home_dir_is_the_password_databases_and_absolute() {
    let _guard = crate::tests::lock_test_config();
    let old_home = std::env::var_os("HOME");
    unsafe { std::env::remove_var("HOME") };
    let known = Paths::home_dir_known();
    let fallback = Paths::home_dir();
    match old_home {
        Some(h) => unsafe { std::env::set_var("HOME", h) },
        None => unsafe { std::env::remove_var("HOME") },
    }
    assert_eq!(known, super::passwd_home().filter(|p| p.is_absolute()));
    if let Some(h) = known {
        assert!(h.is_absolute(), "{h:?}");
        assert_eq!(fallback, h);
    }
}

#[cfg(test)]
mod hostile_env_tests {
    use super::super::control::stale_temp_pid;
    use super::super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tl-hostile-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn the_instance_lock_elects_exactly_one_holder() {
        let d = scratch("lock");
        let path = d.join("cfg").join("up.lock");
        let first = InstanceLock::try_acquire(&path).unwrap();
        assert!(first.is_some(), "the first taker wins");
        // A second open file description conflicts even inside one process,
        // which is exactly the concurrent-`up` race.
        assert!(InstanceLock::try_acquire(&path).unwrap().is_none(), "a second taker loses");
        drop(first);
        assert!(
            InstanceLock::try_acquire(&path).unwrap().is_some(),
            "released on drop, so a dead daemon never blocks the next one"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn private_dirs_are_owner_only_whatever_the_umask() {
        let d = scratch("dirs");
        let deep = d.join("a").join("b").join("identity");
        create_private_dir_all(&deep).unwrap();
        assert!(deep.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [d.join("a"), d.join("a").join("b"), deep.clone()] {
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "{} is {mode:o}", p.display());
            }
        }
        // Idempotent on an existing directory.
        create_private_dir_all(&deep).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_secret_file_and_its_new_directory_are_owner_only() {
        let d = scratch("secret");
        let f = d.join("identity").join("device-cert.json");
        SecretFile::write_str(&f, "{}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fm = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
            let dm = std::fs::metadata(f.parent().unwrap()).unwrap().permissions().mode() & 0o777;
            assert_eq!((fm, dm), (0o600, 0o700));
        }
        // No temp left behind by a successful write.
        let leftovers: Vec<_> = std::fs::read_dir(f.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn stale_temp_files_of_dead_writers_are_swept_and_live_ones_kept() {
        assert_eq!(stale_temp_pid("config.tmp.1234"), Some(1234));
        assert_eq!(stale_temp_pid(&format!("{}.tmp.99", filament_peerloop::recv::store::DEVICES_FILE)), Some(99));
        assert_eq!(stale_temp_pid("config.tmp."), None);
        assert_eq!(stale_temp_pid(".tmp.12"), None);
        assert_eq!(stale_temp_pid("notes.tmp.txt"), None);
        assert_eq!(stale_temp_pid("config"), None);
        let d = scratch("sweep");
        std::fs::create_dir_all(&d).unwrap();
        // A pid that cannot be running: above any real pid_max.
        let dead = d.join("config.tmp.4194999");
        let mine = d.join(format!("{}.tmp.{}", filament_peerloop::recv::store::ARMED_FILE, std::process::id()));
        let unrelated = d.join("config");
        for p in [&dead, &mine, &unrelated] {
            std::fs::write(p, "x").unwrap();
        }
        assert_eq!(sweep_stale_temp_files(&d), 1);
        assert!(!dead.exists(), "a dead writer's temp is removed");
        assert!(mine.exists(), "a live writer's temp is never touched");
        assert!(unrelated.exists(), "only temp names are candidates");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn storage_failures_are_classified_for_the_typed_refusal() {
        use std::io::{Error, ErrorKind};
        assert_eq!(storage_failure(&Error::from(ErrorKind::StorageFull)), Some(StorageFailure::NoSpace));
        assert_eq!(storage_failure(&Error::from(ErrorKind::QuotaExceeded)), Some(StorageFailure::NoSpace));
        assert_eq!(storage_failure(&Error::from(ErrorKind::InvalidFilename)), Some(StorageFailure::NameTooLong));
        assert_eq!(storage_failure(&Error::from(ErrorKind::ReadOnlyFilesystem)), Some(StorageFailure::ReadOnly));
        assert_eq!(storage_failure(&Error::from(ErrorKind::PermissionDenied)), Some(StorageFailure::Permission));
        assert_eq!(storage_failure(&Error::from(ErrorKind::ConnectionReset)), None);
        #[cfg(unix)]
        {
            assert_eq!(storage_failure(&Error::from_raw_os_error(libc::ENOSPC)), Some(StorageFailure::NoSpace));
            assert_eq!(
                storage_failure(&Error::from_raw_os_error(libc::ENAMETOOLONG)),
                Some(StorageFailure::NameTooLong)
            );
            // Re-wrapped with context the OS code is gone, but the kind survives.
            let wrapped = Error::new(Error::from_raw_os_error(libc::ENOSPC).kind(), "safe create .part: x");
            assert_eq!(storage_failure(&wrapped), Some(StorageFailure::NoSpace));
        }
    }

    #[test]
    fn free_space_is_known_for_a_real_directory() {
        let d = std::env::temp_dir();
        assert!(free_space(&d).is_some(), "no free-space answer for {}", d.display());
    }

    #[test]
    fn a_plain_file_is_not_our_console() {
        let d = scratch("stdio");
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("daemon.log");
        std::fs::write(&f, "x").unwrap();
        assert!(!stdio_is_file(&f));
        assert!(!stdio_is_file(&d.join("missing.log")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn the_serving_user_resolves_from_the_password_database() {
        // The CI runner account always has a passwd entry; $USER is not consulted
        // first, so an unset $USER cannot make this None.
        let name = current_username();
        assert!(name.as_deref().is_some_and(|n| !n.is_empty()), "{name:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_dir_owned_by_us_and_writable_by_others_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("sockdir");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        prepare_socket_dir(&d.join("control.sock")).unwrap();
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(&d);
    }
}


/// A child killed by a signal has no exit code; a shell's `kill` is only a
/// signal exit on Unix (on Windows it is an ordinary exit status), so the
/// check lives here, in the adapter.
#[cfg(unix)]
#[test]
fn a_child_killed_by_a_signal_has_no_exit_code() {
    let mut child = super::command("sh")
        .args(["-c", "kill -9 $$"])
        .spawn()
        .unwrap();
    assert_eq!(crate::status_cmd::exit_code_of(&mut child), None);
}
