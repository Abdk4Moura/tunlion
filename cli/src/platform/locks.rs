use super::{Paths, owner_only_mode, tighten_new_dir};
use std::path::Path;

// --------------------------------------------------------- DevicesFileLock --

/// An exclusive advisory lock on the `devices.json.lock` sidecar, held for the
/// lifetime of the guard. Coordinates the read-modify-write of `devices.json`
/// across processes (#238): the store itself is written by atomic replace
/// (temp + rename), so a lock on the store inode would be replaced out from
/// under a holder. The sidecar is never replaced.
///
/// Unix: flock(LOCK_EX). Windows: LockFileEx. Other platforms: the file is
/// opened but not locked (tunlion targets unix + windows).
pub struct DevicesFileLock {
    _file: std::fs::File,
}

impl DevicesFileLock {
    /// Acquire the lock, blocking until it is available.
    pub fn acquire() -> anyhow::Result<Self> {
        Self::acquire_at(&Paths::config_dir().join("devices.json.lock"))
    }

    /// The same exclusive lock on an arbitrary sidecar (the identity mint in
    /// `identity_flow::bootstrap_registry_with_phrase` uses `identity.lock`).
    pub fn acquire_at(path: &Path) -> anyhow::Result<Self> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        owner_only_mode(&mut opts);
        let file = opts.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc != 0 {
                return Err(anyhow::anyhow!(
                    "flock {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::LockFileEx;
            let handle = file.as_raw_handle() as HANDLE;
            // Lock the first u32::MAX bytes at offset 0 (a zeroed OVERLAPPED).
            // Blocking (no LOCKFILE_FAIL_IMMEDIATELY).
            let mut overlapped =
                std::mem::MaybeUninit::<windows_sys::Win32::System::IO::OVERLAPPED>::zeroed();
            let ok = unsafe {
                LockFileEx(
                    handle,
                    windows_sys::Win32::Storage::FileSystem::LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    u32::MAX,
                    u32::MAX,
                    overlapped.as_mut_ptr(),
                )
            };
            if ok == 0 {
                return Err(anyhow::anyhow!(
                    "LockFileEx {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(DevicesFileLock { _file: file })
    }
}

impl Drop for DevicesFileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = self._file.as_raw_fd();
            unsafe { libc::flock(fd, libc::LOCK_UN) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
            let handle = self._file.as_raw_handle() as HANDLE;
            let mut overlapped =
                std::mem::MaybeUninit::<windows_sys::Win32::System::IO::OVERLAPPED>::zeroed();
            unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, overlapped.as_mut_ptr()) };
        }
    }
}


// ------------------------------------------------------- private state dirs --

/// Create `dir` and every missing parent owner-only (0700), whatever the umask.
///
/// `create_dir_all` asks for 0777 and lets the umask decide, so under `umask
/// 0000` the config directory and `identity/` came out world-writable: anyone on
/// the machine could swap the files in them. Every directory that holds tunlion
/// state is created through here instead. The mode is set explicitly after the
/// create because a umask can still strip bits from a DirBuilder mode. A
/// directory that already existed is left alone: its mode is the user's choice,
/// and `repair_sensitive_permissions` is the path that reports on legacy modes.
/// Windows: the profile ACL is already owner-only, so a plain create is right.
pub fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // Walk up to the deepest existing ancestor, then create downwards, so
        // each directory WE create is tightened and nothing pre-existing is.
        let mut missing = Vec::new();
        let mut cur = Some(dir);
        while let Some(p) = cur {
            if p.as_os_str().is_empty() || p.exists() {
                break;
            }
            missing.push(p.to_path_buf());
            cur = p.parent();
        }
        for p in missing.iter().rev() {
            match std::fs::DirBuilder::new().mode(0o700).create(p) {
                Ok(()) => tighten_new_dir(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && p.is_dir() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

// ------------------------------------------------------- instance lock holder --

/// Who holds a daemon's single-instance lock (`{config}/up.lock`), as the
/// kernel reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockHolder {
    /// Held, by this pid when the kernel names it (None: it is held by a
    /// process this one cannot name, e.g. in another pid namespace).
    Held(Option<u32>),
    /// The lock file exists and nobody holds it: no daemon serves this config.
    Free,
    /// This platform (or this box: no /proc/locks, no lock file yet) cannot
    /// say. The caller falls back to the pidfile and the executable check.
    Unknown,
}

/// Who holds the instance lock at `path`, read WITHOUT taking it.
///
/// WHY THE LOCK AND NOT THE PIDFILE. The pidfile is only a claim: a copied or
/// migrated config dir carries another config's `up.pid`, and that config's
/// live daemon then passed every check, so `up` there said "already running",
/// `status` probed a socket nobody served, and `down` killed the other config's
/// daemon. The lock is held by exactly the process serving THIS config dir: a
/// copy of `up.lock` is a different inode that nobody holds.
///
/// WHY NOT /proc/<pid>/exe EITHER. A daemon run from a binary given
/// CAP_NET_ADMIN by `setcap` (the kernel-TUN setup `init` recommends) is not
/// dumpable, so its `/proc/<pid>/exe` cannot be read by its own user and the
/// old check called a healthy daemon dead. /proc/locks is world-readable and
/// names the holder of every lock by device and inode.
///
/// Read-only on purpose: probing by TAKING the lock would make a concurrent
/// `up` lose the election to a `status` that happened to look at that instant.
pub fn instance_lock_holder(path: &Path) -> LockHolder {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return LockHolder::Unknown;
        };
        let dev = meta.dev();
        // This process holds it: say so from what it knows, not from a list
        // other processes are changing while it is read (see below).
        if own_instance_lock_held(dev, meta.ino()) {
            return LockHolder::Held(Some(std::process::id()));
        }
        // glibc/musl dev_t encoding (what `major(3)`/`minor(3)` decode).
        let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0fff);
        let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0x00ff);
        // /proc/locks is a seq_file over the kernel's live lock list: every
        // read() restarts the walk at a record INDEX, so a lock released
        // between two reads (any process's, anywhere on the box) shifts the
        // list and the next read skips a record. `std::fs::read_to_string`
        // reads it 32 bytes at a time, one restart per read, and under the
        // lock churn of 36 daemons on one machine the held `up.lock` was
        // missing from about 1 read in 5: the elected daemon then read
        // itself as "not the daemon" and never served its control socket
        // (the chaos fuzzer's "noanswer" baseline refusals, 2026-11-26).
        // Read with a large buffer (one restart per page, not per 32 bytes),
        // and believe "free" only when repeated reads agree: a skip is
        // transient, a free lock is absent from every read. A held lock is
        // never invented, so one sighting is enough.
        let mut found = LockHolder::Free;
        for attempt in 0..LOCKS_FREE_CONFIRM_READS {
            if attempt > 0 {
                // Misses come in bursts (a burst of other processes taking and
                // dropping locks), so back-to-back reads miss together; reads a
                // moment apart do not (see LOCKS_FREE_CONFIRM_READS).
                std::thread::sleep(LOCKS_FREE_CONFIRM_GAP);
            }
            let Ok(locks) = read_proc_file(Path::new("/proc/locks")) else {
                return LockHolder::Unknown;
            };
            found = lock_holder_in(&locks, major, minor, meta.ino());
            if found != LockHolder::Free {
                return found;
            }
        }
        found
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = path;
        LockHolder::Unknown
    }
}

/// How many whole reads of /proc/locks must agree, spaced `LOCKS_FREE_CONFIRM_GAP`
/// apart, before a lock counts as free (see `instance_lock_holder`). One read()
/// returns about a page of the list, so a pass over a long list is several
/// reads, and a lock released between two of them skips one record. The misses
/// are not independent: they come in bursts while other processes take and drop
/// locks, so reads made back to back fail together. Measured with the real
/// churn test on a loaded build box (about 160 locks): 3 reads back to back
/// called a held lock free in about 1 run in 4 (3 of 12), 8 back to back in
/// 3 of 20 runs, 8 spaced 2 ms apart in 0 of 90. A free lock pays about 14 ms.
#[cfg(any(target_os = "linux", target_os = "android"))]
const LOCKS_FREE_CONFIRM_READS: usize = 8;

/// The pause between confirming reads of /proc/locks.
#[cfg(any(target_os = "linux", target_os = "android"))]
const LOCKS_FREE_CONFIRM_GAP: std::time::Duration = std::time::Duration::from_millis(2);

/// The whole of a /proc file, read with a buffer large enough that a seq_file
/// fills a page per read() instead of the 32-byte probe `read_to_string`
/// starts with. Each read() of a seq_file re-walks its list from an index, so
/// fewer reads means fewer chances for a concurrent change to skip a record.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn read_proc_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut len = 0;
    loop {
        if len == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
        match f.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(len);
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// The (device, inode) of every instance lock this process holds now. The
/// elected daemon asks "am I the daemon?" (it serves its control socket only
/// if so); it knows the answer, and must not take it from a kernel list that
/// other processes change while it is being read.
#[cfg(any(target_os = "linux", target_os = "android"))]
static OWN_INSTANCE_LOCKS: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());

#[cfg(any(target_os = "linux", target_os = "android"))]
fn own_instance_lock_held(dev: u64, ino: u64) -> bool {
    OWN_INSTANCE_LOCKS.lock().map(|v| v.contains(&(dev, ino))).unwrap_or(false)
}

/// Test-only invariant for the graceful-exit path: when the gate arms it,
/// no instance lock this process took may still be recorded held at exit.
/// Holds are released by `InstanceLock`'s drop, which `process::exit`
/// skips, so a caller that exits directly would trip this.
#[cfg(all(feature = "test-hooks", any(target_os = "linux", target_os = "android")))]
pub(crate) fn assert_no_instance_lock_at_exit() {
    if std::env::var("TUNLION_TEST_ASSERT_EXIT_UNLOCKED").as_deref() == Ok("1") {
        assert!(
            OWN_INSTANCE_LOCKS.lock().unwrap().is_empty(),
            "graceful exit reached with an instance lock still held"
        );
    }
}

#[cfg(not(all(
    feature = "test-hooks",
    any(target_os = "linux", target_os = "android")
)))]
pub(crate) fn assert_no_instance_lock_at_exit() {}

/// The holder of the lock on inode (`major`:`minor`, `ino`) in the text of
/// /proc/locks, whose lines read
/// `1: FLOCK  ADVISORY  WRITE 1234 08:02:131087 0 EOF`
/// (device numbers in hex, inode in decimal; `-> ` marks a waiter, not a
/// holder; an OFD lock has pid -1). Any lock type counts: on NFS a flock is
/// carried as a POSIX lock. Pure.
pub fn lock_holder_in(locks: &str, major: u64, minor: u64, ino: u64) -> LockHolder {
    for line in locks.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[1] == "->" {
            continue;
        }
        let mut id = fields[5].split(':');
        let (Some(ma), Some(mi), Some(ino_s)) = (id.next(), id.next(), id.next()) else {
            continue;
        };
        let same = u64::from_str_radix(ma, 16).ok() == Some(major)
            && u64::from_str_radix(mi, 16).ok() == Some(minor)
            && ino_s.parse::<u64>().ok() == Some(ino);
        if same {
            let pid = fields[4].parse::<i64>().ok().filter(|p| *p > 0).map(|p| p as u32);
            return LockHolder::Held(pid);
        }
    }
    LockHolder::Free
}

// ------------------------------------------------------------ InstanceLock --

/// The daemon's single-instance election: an exclusive lock on `{config}/up.lock`,
/// taken WITHOUT blocking and held for the daemon's whole life.
///
/// The pidfile cannot elect anything. Three `up --detach` started together all
/// read "no pidfile", all spawned a daemon, and the two losers then found the
/// winner's pidfile and settled into "following its log" with their own stdout
/// pointed INTO that log, so every line they read they appended again: daemon.log
/// went from 0 to 22 MB in under two seconds and filled the home directory. A lock
/// is atomic where read-then-write is not, and the kernel releases it when the
/// holder dies, so a crashed daemon never leaves a stale election behind.
///
/// Unix: `flock(LOCK_EX | LOCK_NB)`. Windows: `LockFileEx` with
/// `LOCKFILE_FAIL_IMMEDIATELY`. The descriptor is close-on-exec (std opens every
/// file that way), so a shell or helper the daemon spawns does not inherit the
/// lock and keep it after the daemon is gone.
pub struct InstanceLock {
    _file: std::fs::File,
    /// (device, inode) recorded in `OWN_INSTANCE_LOCKS` while held.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    id: (u64, u64),
}

/// Unlocks before the close for the reason `DevicesFileLock` does: the lock
/// belongs to the open file description, and a child forked by any thread
/// while it was held keeps a copy until that child execs. A probe that takes
/// and drops the lock (`up --detach`, `down`) must leave it free at once, not
/// when some other thread's spawn gets around to its exec (#917).
impl Drop for InstanceLock {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Ok(mut v) = OWN_INSTANCE_LOCKS.lock() {
            if let Some(i) = v.iter().position(|x| *x == self.id) {
                v.swap_remove(i);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
            let handle = self._file.as_raw_handle() as HANDLE;
            let mut overlapped =
                std::mem::MaybeUninit::<windows_sys::Win32::System::IO::OVERLAPPED>::zeroed();
            unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, overlapped.as_mut_ptr()) };
        }
    }
}

impl InstanceLock {
    /// `Ok(Some(lock))`: this process won and holds it until the guard drops (or
    /// the process exits). `Ok(None)`: another live process holds it.
    pub fn try_acquire(path: &Path) -> std::io::Result<Option<InstanceLock>> {
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    return Ok(None);
                }
                return Err(e);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::{
                LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
            };
            let handle = file.as_raw_handle() as HANDLE;
            let mut overlapped =
                std::mem::MaybeUninit::<windows_sys::Win32::System::IO::OVERLAPPED>::zeroed();
            let ok = unsafe {
                LockFileEx(
                    handle,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    u32::MAX,
                    u32::MAX,
                    overlapped.as_mut_ptr(),
                )
            };
            if ok == 0 {
                let e = std::io::Error::last_os_error();
                // ERROR_LOCK_VIOLATION: someone else holds it.
                if e.raw_os_error() == Some(33) {
                    return Ok(None);
                }
                return Err(e);
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata()?;
            let id = (meta.dev(), meta.ino());
            if let Ok(mut v) = OWN_INSTANCE_LOCKS.lock() {
                v.push(id);
            }
            Ok(Some(InstanceLock { _file: file, id }))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Ok(Some(InstanceLock { _file: file }))
        }
    }

    /// Write this process's pid into the lock file, so a loser can say WHICH
    /// process holds the election. Holding the lock already proves the holder is
    /// alive (the kernel drops it on exit); the pid is what turns "already running
    /// (starting)" into a claim that can be checked. Best effort.
    pub fn record_owner(&self) {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = &self._file;
        let _ = f.set_len(0);
        let _ = f.seek(SeekFrom::Start(0));
        let _ = writeln!(f, "{}", std::process::id());
        let _ = f.flush();
    }

    /// The pid the current holder recorded in `path`, if any. On Windows a held
    /// lock blocks the read, so this is None there and callers fall back to the
    /// pidfile alone.
    pub fn recorded_owner(path: &Path) -> Option<u32> {
        std::fs::read_to_string(path).ok()?.trim().parse().ok()
    }
}
