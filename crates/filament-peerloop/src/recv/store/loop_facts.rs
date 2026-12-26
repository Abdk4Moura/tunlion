//! What the daemon's loop knows of the store, owned off the loop.
//!
//! The loop used to read the store itself: `devices.json`, the certificate,
//! the revocations, the fleet secret, the access store. Each read is a file
//! (and, for the access store, a lock and a verification) on the one task that
//! must never wait, and under a loaded disk or a contended lock it parked the
//! loop for seconds (handler/Control:fleet-hello 2.6 s, signaling-arm-gate
//! 2.7 s: the daemon panicked on its loop budget and its peers lost it).
//!
//! The loop's task now runs inside [`scope`] with one [`LoopFacts`]. While it
//! does, the process's readers of state files (`read_state_bytes`) and of the
//! access store (`open_shared`) answer from the facts, never the disk. The
//! facts are rebuilt by [`LoopFacts::refresh`] on the store lane, through the
//! same readers (a refresh with nothing changed is a few stats). A path the
//! facts do not hold is a miss: it is counted, remembered for the next
//! refresh, and read from disk as before, so nothing is wrong, only reported.
//!
//! This is a switch by TASK, not by call (`read_state_bytes` is the same
//! function everywhere): see `a_task_the_loop_spawns_reads_the_disk`.
//!
//! Only the loop's task sees the facts: a task it spawns (the store lane's
//! jobs, the CLI's own commands) does not inherit a task-local, and reads the
//! disk.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::access_store::PersistentAccessStore;

tokio::task_local! {
    static LOOP_FACTS: Arc<LoopFacts>;
}

#[derive(Default)]
struct Facts {
    files: HashMap<PathBuf, Result<Arc<Vec<u8>>, io::ErrorKind>>,
    access: HashMap<PathBuf, Option<Arc<PersistentAccessStore>>>,
}

impl Facts {
    /// Do these facts hold what `other` holds: the same bytes of every file,
    /// and stores with the same decisions (an audit record appended is not
    /// a change of what is derived from the facts)?
    fn holds_the_same_as(&self, other: &Facts) -> bool {
        let same_file = |a: &Result<Arc<Vec<u8>>, io::ErrorKind>, b: &Result<Arc<Vec<u8>>, io::ErrorKind>| match (a, b) {
            (Ok(a), Ok(b)) => Arc::ptr_eq(a, b) || a == b,
            (Err(a), Err(b)) => a == b,
            _ => false,
        };
        let same_store = |a: &Option<Arc<PersistentAccessStore>>, b: &Option<Arc<PersistentAccessStore>>| match (a, b) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a.decision_print() == b.decision_print(),
            (None, None) => true,
            _ => false,
        };
        self.files.len() == other.files.len()
            && self.access.len() == other.access.len()
            && self.files.iter().all(|(p, a)| other.files.get(p).is_some_and(|b| same_file(a, b)))
            && self.access.iter().all(|(d, a)| other.access.get(d).is_some_and(|b| same_store(a, b)))
    }
}

thread_local! {
    static REFRESHING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// This thread is building the facts from the disk: every read it makes
/// goes to the disk, never to the facts it is replacing.
pub(crate) fn refreshing() -> bool {
    REFRESHING.with(|r| r.get())
}

struct Refreshing(bool);

impl Refreshing {
    fn begin() -> Self {
        Refreshing(REFRESHING.with(|r| r.replace(true)))
    }
}

impl Drop for Refreshing {
    fn drop(&mut self) {
        let was = self.0;
        REFRESHING.with(|r| r.set(was));
    }
}

/// The store facts one daemon loop reads.
#[derive(Default)]
pub struct LoopFacts {
    facts: RwLock<Arc<Facts>>,
    files: Mutex<BTreeSet<PathBuf>>,
    stores: Mutex<BTreeSet<PathBuf>>,
    misses: AtomicU64,
    /// Bumped each time the facts are published: anything derived from them
    /// is current while it was derived at this generation.
    generation: AtomicU64,
}

impl LoopFacts {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Hold these state files in the facts from the next refresh.
    pub fn want_files(&self, paths: impl IntoIterator<Item = PathBuf>) {
        self.files.lock().unwrap_or_else(|e| e.into_inner()).extend(paths);
    }

    /// Hold the access store under this config directory from the next refresh.
    pub fn want_store(&self, dir: &Path) {
        self.stores.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_path_buf());
    }

    /// Hold the access store under this config directory, and answer the
    /// admissions this process makes for it from these facts, on any task
    /// (`decision_store`): the daemon's one way to decide.
    pub fn serve_decisions(self: &Arc<Self>, dir: &Path) {
        self.want_store(dir);
        DECIDERS.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_path_buf(), Arc::downgrade(self));
    }

    /// Read everything wanted, through the process's readers, and publish it.
    /// Blocking: call it off the loop. With nothing changed since the last
    /// refresh it is a few stats.
    pub fn refresh(&self) {
        crate::test_hooks::latmark("FACTS-REFRESH");
        let _reading = Refreshing::begin();
        let files: Vec<PathBuf> = self.files.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect();
        let stores: Vec<PathBuf> = self.stores.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect();
        let mut next = Facts::default();
        for path in files {
            next.files.insert(path.clone(), read_for_facts(&path));
        }
        for dir in stores {
            let opened = PersistentAccessStore::open_shared(&dir).ok();
            next.access.insert(dir, opened);
        }
        let mut held = self.facts.write().unwrap_or_else(|e| e.into_inner());
        let changed = !next.holds_the_same_as(&held);
        *held = Arc::new(next);
        if changed {
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A file the loop's own task just wrote: its facts hold what is on disk
    /// now, so the loop reads what it wrote.
    fn rewritten(&self, path: &Path) {
        let mut held = self.facts.write().unwrap_or_else(|e| e.into_inner());
        if !held.files.contains_key(path) {
            return;
        }
        let read = read_for_facts(path);
        let mut next = Facts { files: held.files.clone(), access: held.access.clone() };
        next.files.insert(path.to_path_buf(), read);
        *held = Arc::new(next);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// The access store under `dir` was just written through the daemon's
    /// cache: the facts take it as written (`store`), so a decision after the
    /// write sees it. A dir the facts do not hold is left to the next refresh.
    fn store_rewritten(&self, dir: &Path, store: Arc<PersistentAccessStore>) {
        let mut held = self.facts.write().unwrap_or_else(|e| e.into_inner());
        if !held.access.contains_key(dir) {
            return;
        }
        let mut next = Facts { files: held.files.clone(), access: held.access.clone() };
        next.access.insert(dir.to_path_buf(), Some(store));
        *held = Arc::new(next);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// How many times the facts were published ([`LoopFacts::refresh`], a
    /// file the loop wrote): what was derived from them at the same
    /// generation is derived from what they hold now.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Reads the loop made that the facts did not hold.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    fn current(&self) -> Arc<Facts> {
        self.facts.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn bytes(&self, path: &Path) -> Option<io::Result<Arc<Vec<u8>>>> {
        match self.current().files.get(path) {
            Some(held) => Some(held.clone().map_err(io::Error::from)),
            None => {
                self.note_miss(path);
                self.want_files([path.to_path_buf()]);
                None
            }
        }
    }

    fn store(&self, dir: &Path) -> Option<Arc<PersistentAccessStore>> {
        match self.current().access.get(dir) {
            Some(Some(held)) => Some(held.clone()),
            Some(None) => None,
            None => {
                self.note_miss(dir);
                self.want_store(dir);
                None
            }
        }
    }

    fn note_miss(&self, what: &Path) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        crate::test_hooks::trace_store_read(&format!("MISS {}", what.display()));
    }
}

/// Run `fut` (the loop) with `facts` answering the store reads made on its task.
pub fn scope<F: std::future::Future>(facts: Arc<LoopFacts>, fut: F) -> impl std::future::Future<Output = F::Output> {
    LOOP_FACTS.scope(facts, fut)
}

/// A read of a store file that is not one of the facts' state files (a
/// per-name record, a log of used invitations): the disk answers, and on the
/// loop it is reported as a miss. The ONE way store code reads a file
/// directly (`tests/loop_store_guard.rs`).
pub(crate) fn fs_read(path: &Path) -> io::Result<Vec<u8>> {
    note_direct(path);
    std::fs::read(path)
}

/// A file the facts hold, as the facts hold it on the loop, else read from
/// the disk (never through the shared reader's cache by file identity): for
/// the owner-authority files.
pub(crate) fn held_or_disk(path: &Path) -> io::Result<Vec<u8>> {
    match serve_bytes(path) {
        Some(held) => held.map(|bytes| bytes.as_ref().clone()),
        None => fs_read(path),
    }
}

/// [`held_or_disk`] as text.
pub(crate) fn held_or_disk_text(path: &Path) -> io::Result<String> {
    held_or_disk(path).and_then(|b| String::from_utf8(b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)))
}

/// [`fs_read`] as text.
pub(crate) fn fs_read_to_string(path: &Path) -> io::Result<String> {
    note_direct(path);
    std::fs::read_to_string(path)
}

fn note_direct(path: &Path) {
    let _ = LOOP_FACTS.try_with(|f| f.note_miss(path));
}

/// A state file was just written (an atomic rename) by this task: on the
/// loop, its facts take the new content at once, so a read after the write
/// sees it. A write by any other task is seen at the next refresh.
pub(crate) fn note_written(path: &Path) {
    let _ = LOOP_FACTS.try_with(|f| f.rewritten(path));
}

/// A state file's text from the disk (the shared reader's cache by file
/// identity), never the loop's facts: for a writer reading under the file's
/// lock, which must start from what is on disk. On the loop it is reported as
/// a miss.
pub(crate) fn disk_text(path: &Path) -> io::Result<String> {
    note_direct(path);
    let bytes = super::read_state_disk(path)?;
    String::from_utf8(bytes.as_ref().clone()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// A wanted file as the facts hold it: through the shared reader, except the
/// owner-authority files, which are read from the disk each time (their
/// writers do not all rename).
fn read_for_facts(path: &Path) -> Result<Arc<Vec<u8>>, io::ErrorKind> {
    if crate::owner_authority::is_authority_file(path) {
        std::fs::read(path).map(Arc::new).map_err(|e| e.kind())
    } else {
        super::read_state_disk(path).map_err(|e| e.kind())
    }
}

/// Is the caller on the loop's task, reading its facts?
pub(crate) fn active() -> bool {
    LOOP_FACTS.try_with(|_| ()).is_ok()
}

/// A state file's bytes from the loop's facts: `None` off the loop, or for a
/// path the facts do not hold.
pub(crate) fn serve_bytes(path: &Path) -> Option<io::Result<Arc<Vec<u8>>>> {
    LOOP_FACTS.try_with(|f| f.bytes(path)).ok().flatten()
}

/// The access store under `dir` from the loop's facts: `None` off the loop, or
/// when the facts hold none for it.
pub(crate) fn serve_store(dir: &Path) -> Option<Arc<PersistentAccessStore>> {
    LOOP_FACTS.try_with(|f| f.store(dir)).ok().flatten()
}

/// The access store under `dir` was written through the daemon's cache
/// (`SharedAccessStore::with_store_within`), on whatever task: the facts that
/// decide for `dir`, and the loop's own on its task, take `store` at once, as
/// [`note_written`] does for a state file. Outside a daemon nothing holds it.
pub(crate) fn note_store_written(dir: &Path, store: Arc<PersistentAccessStore>) {
    let _ = LOOP_FACTS.try_with(|f| f.store_rewritten(dir, store.clone()));
    let decider = DECIDERS.lock().unwrap_or_else(|e| e.into_inner()).get(dir).and_then(|w| w.upgrade());
    if let Some(f) = decider {
        f.store_rewritten(dir, store);
    }
}

/// The loops that answer this process's admissions, by config directory
/// (`LoopFacts::serve_decisions`).
static DECIDERS: Mutex<std::collections::BTreeMap<PathBuf, std::sync::Weak<LoopFacts>>> =
    Mutex::new(std::collections::BTreeMap::new());

/// The access store an admission for `dir` decides over: the facts of the
/// loop that serves `dir`'s decisions, from any task. `None` with no such
/// loop running (a CLI command, a test), or before its first refresh.
pub(crate) fn decision_store(dir: &Path) -> Option<Arc<PersistentAccessStore>> {
    if let Some(ps) = serve_store(dir) {
        return Some(ps);
    }
    let facts = DECIDERS.lock().unwrap_or_else(|e| e.into_inner()).get(dir).and_then(|w| w.upgrade())?;
    facts.current().access.get(dir).cloned().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recv::store::DeviceStore;

    /// A writer's way: a new file renamed over the old (a new inode), which
    /// is what the shared reader's cache keys on.
    fn put(path: &Path, text: &str) {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, path).unwrap();
    }

    fn rv(c: char) -> String {
        std::iter::repeat(c).take(64).collect()
    }

    /// On the loop the store answers from the facts: a file changed on disk
    /// since the refresh is not seen until the next refresh, a file the facts
    /// do not hold is a counted miss, and off the loop nothing is held back.
    /// What is derived from the facts (the store view warm-link requests are
    /// served against) is derived again only when they changed: a refresh
    /// that found everything as it was is the same generation. Each periodic
    /// refresh was a new one, so the view was read again for nearly every
    /// warm exec.
    #[test]
    fn a_refresh_that_changed_nothing_is_the_same_generation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DeviceStore::open(dir.path());
        put(&dir.path().join("fleet.rv"), &rv('a'));
        let facts = LoopFacts::new();
        facts.want_files(store.read_snapshot_paths());
        facts.refresh();
        let first = facts.generation();
        facts.refresh();
        facts.refresh();
        assert_eq!(facts.generation(), first, "nothing changed, yet a new generation");
        put(&dir.path().join("fleet.rv"), &rv('b'));
        facts.refresh();
        assert_ne!(facts.generation(), first, "a changed file is a new generation");
    }

    #[tokio::test]
    async fn the_loop_reads_the_facts_not_the_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DeviceStore::open(dir.path());
        put(&dir.path().join("fleet.rv"), &rv('a'));
        let facts = LoopFacts::new();
        facts.want_files(store.read_snapshot_paths());
        facts.refresh();
        put(&dir.path().join("fleet.rv"), &rv('b'));

        let on_loop = scope(facts.clone(), async { store.fleet_rv() }).await;
        assert_eq!(on_loop, Some(rv('a')), "the loop read the disk, not its facts");
        assert_eq!(facts.misses(), 0, "a held file was a miss");
        assert_eq!(store.fleet_rv(), Some(rv('b')), "off the loop the disk answers");

        std::fs::write(dir.path().join("config"), "x").unwrap();
        let missed = scope(facts.clone(), async { crate::recv::store::read_state_bytes(&dir.path().join("elsewhere")).is_err() }).await;
        assert!(missed);
        assert_eq!(facts.misses(), 1, "a read the facts do not hold is counted");

        facts.refresh();
        let after = scope(facts.clone(), async { store.fleet_rv() }).await;
        assert_eq!(after, Some(rv('b')), "a refresh brings the facts forward");
    }

    /// A key an operator edits by hand and the daemon reads when it acts (the
    /// share root of a mount) is read from the disk at that moment: the file
    /// has no writer that tells the daemon, so the facts' copy is a refresh old.
    #[tokio::test]
    async fn a_hand_edited_config_key_is_read_fresh_on_the_loop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DeviceStore::open(dir.path());
        std::fs::write(dir.path().join("config"), "name x\n").unwrap();
        let facts = LoopFacts::new();
        facts.want_files(store.read_snapshot_paths());
        facts.refresh();
        std::fs::write(dir.path().join("config"), "name x\nshare /srv/share\n").unwrap();
        let (held, now) = scope(facts.clone(), async { (store.config_value("share"), store.config_value_now("share")) }).await;
        assert_eq!(held, None, "premise: the facts hold the file as it was");
        assert_eq!(now.as_deref(), Some("/srv/share"), "the share root was read from a held copy");
    }

    /// A file the loop's own task writes is read back as written, without
    /// waiting for a refresh; a write by another task waits for one.
    #[tokio::test]
    async fn the_loop_reads_what_it_wrote() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DeviceStore::open(dir.path());
        put(&dir.path().join("fleet.rv"), &rv('a'));
        let facts = LoopFacts::new();
        facts.want_files(store.read_snapshot_paths());
        facts.refresh();

        let (wrote, other) = scope(facts.clone(), async {
            store.store_fleet_rv(&rv('c')).expect("write");
            let wrote = store.fleet_rv();
            // Another task's write: the loop does not see it until a refresh.
            let (path, text) = (dir.path().join("fleet.rv"), rv('d'));
            tokio::task::spawn_blocking(move || put(&path, &text)).await.unwrap();
            (wrote, store.fleet_rv())
        })
        .await;
        assert_eq!(wrote, Some(rv('c')), "the loop did not read what it wrote");
        assert_eq!(other, Some(rv('c')), "another task's write reached the loop before a refresh");
        facts.refresh();
        assert_eq!(scope(facts.clone(), async { store.fleet_rv() }).await, Some(rv('d')));
    }

    /// The switch is by task, not by thread or call: a task the loop spawns
    /// does not inherit the facts and reads the disk, so a job on the store
    /// lane sees the files as they are.
    #[tokio::test]
    async fn a_task_the_loop_spawns_reads_the_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DeviceStore::open(dir.path());
        put(&dir.path().join("fleet.rv"), &rv('a'));
        let facts = LoopFacts::new();
        facts.want_files(store.read_snapshot_paths());
        facts.refresh();
        put(&dir.path().join("fleet.rv"), &rv('b'));

        let (on_loop, spawned, blocking) = scope(facts.clone(), async {
            let s = store.clone();
            let spawned = tokio::spawn(async move { s.fleet_rv() }).await.unwrap();
            let s = store.clone();
            let blocking = tokio::task::spawn_blocking(move || s.fleet_rv()).await.unwrap();
            (store.fleet_rv(), spawned, blocking)
        })
        .await;
        assert_eq!(on_loop, Some(rv('a')), "the loop's own task reads its facts");
        assert_eq!(spawned, Some(rv('b')), "a spawned task read the loop's facts, not the disk");
        assert_eq!(blocking, Some(rv('b')), "a blocking job read the loop's facts, not the disk");
        assert_eq!(facts.misses(), 0);
    }
}
