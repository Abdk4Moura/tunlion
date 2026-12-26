//! Change events for the daemon's state files: the one reader
//! ([`crate::recv::store::read_state_bytes`]) answers a file from memory
//! while no change was seen, instead of asking the disk (a stat, and a read
//! after a change) on every call.
//!
//! The daemon read its settings, device records, keys and certificate from
//! disk on every question: 20 warm execs read the settings file 611 times on
//! one member. On a disk whose journal is behind each of those waits, and two
//! reads in one decision can see different files. With watching on (the
//! daemon turns it on at start), a file is read once, then served from
//! memory until a change event: a write by this process (the writer bumps
//! the file's generation before it returns) or a change by another process
//! (the CLI) seen by the watcher. Linux watches with inotify; elsewhere a
//! thread compares the files' identity once a second. Off (any other
//! process), every read asks the disk as before.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static ON: AtomicBool = AtomicBool::new(false);

struct Watched {
    /// Bumped by every change event: a held read is trusted only while the
    /// generation it was read at is still the file's.
    generation: HashMap<PathBuf, u64>,
    /// Directories the watcher reports on.
    dirs: HashSet<PathBuf>,
    /// The watcher is running: an unwatched file is never trusted.
    running: bool,
    /// Bumped when the watcher lost events: no read held before is trusted.
    epoch: u64,
}

static WATCHED: Mutex<Option<Watched>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut Watched) -> R) -> R {
    let mut g = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
    let w = g.get_or_insert_with(|| Watched { generation: HashMap::new(), dirs: HashSet::new(), running: false, epoch: 0 });
    f(w)
}

/// The daemon turns change events on, once, at start.
pub fn enable() {
    if ON.swap(true, Ordering::SeqCst) {
        return;
    }
    let started = start_watcher();
    with(|w| w.running = started);
}

/// The file's generation now (0 before any change event).
pub fn generation(path: &Path) -> u64 {
    with(|w| gen_of(w, path))
}

fn gen_of(w: &Watched, path: &Path) -> u64 {
    (w.epoch << 32) + w.generation.get(path).copied().unwrap_or(0)
}

/// Whether a read of `path` made at `generation` may be served without
/// asking the disk: watching is on, the file's directory is watched, and no
/// change was seen since.
pub fn trusted(path: &Path, generation: u64) -> bool {
    if !ON.load(Ordering::Relaxed) {
        return false;
    }
    with(|w| {
        w.running
            && path.parent().is_some_and(|d| w.dirs.contains(d))
            && gen_of(w, path) == generation
    })
}

/// A change to `path`: this process wrote it, or the watcher saw it change.
/// The next read asks the disk.
pub fn changed(path: &Path) {
    with(|w| *w.generation.entry(path.to_path_buf()).or_insert(0) += 1);
}

/// Every watched file changed (the watcher lost events).
fn changed_all() {
    with(|w| w.epoch += 1);
}

/// Watch the directory of `path` (idempotent). Without a running watcher
/// nothing is watched, and nothing is trusted.
pub fn watch(path: &Path) {
    if !ON.load(Ordering::Relaxed) {
        return;
    }
    let Some(dir) = path.parent().map(Path::to_path_buf) else { return };
    let new = with(|w| w.running && w.dirs.insert(dir.clone()));
    if new && !add_dir(&dir) {
        with(|w| w.dirs.remove(&dir));
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    pub(super) static FD: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    pub(super) static WDS: Mutex<Option<HashMap<i32, PathBuf>>> = Mutex::new(None);

    pub(super) fn start() -> bool {
        // SAFETY: plain syscall, no pointers.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
        if fd < 0 || FD.set(fd).is_err() {
            return false;
        }
        std::thread::Builder::new()
            .name("state-watch".into())
            .spawn(move || run(fd))
            .is_ok()
    }

    pub(super) fn add(dir: &Path) -> bool {
        let Some(fd) = FD.get().copied() else { return false };
        let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return false };
        let mask = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM | libc::IN_DELETE | libc::IN_CREATE | libc::IN_MODIFY;
        // SAFETY: a valid fd and a NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), mask) };
        if wd < 0 {
            return false;
        }
        WDS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(wd, dir.to_path_buf());
        true
    }

    fn run(fd: i32) {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: reading into an owned buffer of the length given.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                // The watcher is gone: trust nothing from here on.
                with(|w| w.running = false);
                changed_all();
                return;
            }
            let mut i = 0usize;
            let n = n as usize;
            let head = std::mem::size_of::<libc::inotify_event>();
            while i + head <= n {
                // SAFETY: the kernel wrote whole events; read one unaligned.
                let ev: libc::inotify_event = unsafe { std::ptr::read_unaligned(buf[i..].as_ptr().cast()) };
                let name_end = i + head + ev.len as usize;
                if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                    changed_all();
                } else if name_end <= n {
                    let raw = &buf[i + head..name_end];
                    let name = &raw[..raw.iter().position(|b| *b == 0).unwrap_or(raw.len())];
                    let dir = WDS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&ev.wd).cloned());
                    if let Some(dir) = dir {
                        changed(&dir.join(std::ffi::OsStr::from_bytes(name)));
                    }
                }
                i = name_end;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub(super) static DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(super) fn start() -> bool {
        std::thread::Builder::new()
            .name("state-watch".into())
            .spawn(|| {
                let mut seen: HashMap<PathBuf, Option<(u64, Option<std::time::SystemTime>)>> = HashMap::new();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    let files: Vec<PathBuf> = with(|w| w.generation.keys().cloned().collect());
                    for f in files {
                        let print = std::fs::metadata(&f).ok().map(|m| (m.len(), m.modified().ok()));
                        if seen.insert(f.clone(), print).is_some_and(|old| old != print) {
                            changed(&f);
                        }
                    }
                }
            })
            .is_ok()
    }

    pub(super) fn add(dir: &Path) -> bool {
        DIRS.lock().unwrap_or_else(|e| e.into_inner()).push(dir.to_path_buf());
        true
    }
}

fn start_watcher() -> bool {
    imp::start()
}

fn add_dir(dir: &Path) -> bool {
    imp::add(dir)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// A file another process replaces is seen as changed, so the read held
    /// for it is not trusted any more; this process's own write is a change
    /// at once, before the writer returns.
    #[test]
    fn a_change_by_anyone_ends_the_trust_in_a_held_read() {
        enable();
        let dir = std::env::temp_dir().join(format!("state-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config");
        std::fs::write(&file, "a 1\n").unwrap();
        watch(&file);
        let at = generation(&file);
        assert!(trusted(&file, at), "a watched file nothing changed is trusted");
        // Another process's write: a new file renamed over it.
        let tmp = dir.join("config.tmp");
        std::fs::write(&tmp, "a 2\n").unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while trusted(&file, at) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!trusted(&file, at), "a replaced file was still trusted");
        let at = generation(&file);
        changed(&file);
        assert!(!trusted(&file, at), "this process's own write ends the trust at once");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
