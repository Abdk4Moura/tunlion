//! The one read of this device's access store for a command.
//!
//! Opening the store reads the whole object log and verifies every signature
//! in it (about 30 ms on a log of a few hundred objects, 0.6 s on 5k). A verb
//! that names a device asks the store a dozen questions on its way (the
//! device's name, its standing, the names the owner gave, the members through
//! a key), and each question used to open the store for itself: 22 to 32
//! opens, about a second of a plain `exec dev -- true`, before a byte left
//! the machine.
//!
//! Here the store is opened once and kept for the process. It is the same
//! store as the files hold, not a copy that can age: every read first looks at
//! the files' length, modification time and inode, and opens again when any of
//! them moved. So a command that writes the store (a grant, a rename) and then
//! reads it sees its own write, with no call to make in between, and a
//! long-running verb never answers from a log that has since grown.
//!
//! Only readers come through here. A writer opens the store itself, under
//! the access lock, as it always did.
//!
//! In the daemon nothing is held here: its loop's facts are the store, and
//! they lag the files by the moment between a write and the facts taking it,
//! so a stamp of the files says nothing of them.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use filament_peerloop::access_store::PersistentAccessStore;

/// The files the opened store is read from.
const STORE_FILES: [&str; 4] =
    ["access/objects.log", "access/local.json", "access/log.gen", "access/active"];

/// The files the device records are read from: the records themselves, and
/// what decides which of them are listed (the access store, this device's
/// key and certificate, the owner signer it may hold).
const RECORD_FILES: [&str; 6] = {
    let a = filament_peerloop::owner_authority::AUTHORITY_FILES;
    [
        filament_peerloop::recv::store::DEVICES_FILE,
        "identity/device-cert.json",
        filament_peerloop::recv::store::OVERLAY_KEY_FILE,
        a[0],
        a[1],
        a[2],
    ]
};

/// What on disk the opened store was read from.
#[derive(Clone, PartialEq, Eq)]
struct Stamp(Vec<Option<(u64, Option<std::time::SystemTime>, u64)>>);

impl Stamp {
    fn of(dir: &Path, files: &[&str]) -> Stamp {
        Stamp(
            files
                .iter()
                .map(|f| {
                    std::fs::metadata(dir.join(f))
                        .ok()
                        .map(|m| (m.len(), m.modified().ok(), crate::platform::file_inode(&m)))
                })
                .collect(),
        )
    }
}

struct Held {
    dir: PathBuf,
    stamp: Stamp,
    store: Option<Arc<PersistentAccessStore>>,
}

static BOOK: Mutex<Option<Held>> = Mutex::new(None);

thread_local! {
    static BOOK_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many times the calling thread asked for the access store (cached or
/// not): what a guard counts to hold a command the daemon answered to none.
pub(crate) fn reads_in_thread() -> u64 {
    BOOK_READS.with(|n| n.get())
}

/// The store as the files hold it now: `None` when this device has no access
/// store files, or they do not open. Opened at most once while the files stay
/// as they are.
pub(crate) fn current() -> Option<Arc<PersistentAccessStore>> {
    BOOK_READS.with(|n| n.set(n.get() + 1));
    let dir = crate::settings::config_dir();
    // In the daemon the store is its loop's facts, which take a write only
    // after it is on the files (the writer's `note_store_written`, or the next
    // refresh). Held here under the files' stamp, a read in that moment kept
    // the store from before the write for as long as the files then stood.
    // The facts are the daemon's one store and cost no open: asked each time.
    if let Some(held) = filament_peerloop::access_store::daemon_store(&dir) {
        return Some(held);
    }
    let stamp = Stamp::of(&dir, &STORE_FILES);
    {
        let book = BOOK.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(held) = book.as_ref() {
            if held.dir == dir && held.stamp == stamp {
                return held.store.clone();
            }
        }
    }
    // Opened with the book unlocked: an open can wait on the store's file
    // lock behind another process's write, and in the daemon the event loop
    // asks here too, so it must never wait for a reader on another thread.
    let store = PersistentAccessStore::has_files(&dir)
        .then(|| PersistentAccessStore::open_shared(&dir).ok())
        .flatten();
    // Stamped before the open could have raced a writer: a write that lands
    // while the store is read moves the stamp, and the next read opens again.
    *BOOK.lock().unwrap_or_else(|p| p.into_inner()) = Some(Held { dir, stamp, store: store.clone() });
    store
}

/// Run `f` on the opened store, whatever its marker says. `None` when there
/// is no store to read.
pub(crate) fn read<R>(f: impl FnOnce(&PersistentAccessStore) -> R) -> Option<R> {
    current().map(|ps| f(&ps))
}

/// Run `f` on the store this process already holds for the files as they
/// stand, when it is active: never an open (a fresh command would pay for the
/// whole log's verification). `None`: no store held now, or none active.
pub(crate) fn held_active_now<R>(f: impl FnOnce(&PersistentAccessStore) -> R) -> Option<R> {
    let dir = crate::settings::config_dir();
    if !PersistentAccessStore::exists(&dir) {
        return None;
    }
    if let Some(held) = filament_peerloop::access_store::daemon_store(&dir) {
        return Some(f(&held));
    }
    let stamp = Stamp::of(&dir, &STORE_FILES);
    let store = {
        let book = BOOK.lock().unwrap_or_else(|p| p.into_inner());
        book.as_ref().filter(|h| h.dir == dir && h.stamp == stamp).and_then(|h| h.store.clone())
    };
    store.map(|ps| f(&ps))
}

/// [`read_active`] that tells "no active store" from "a store that did not
/// answer". With no active store `f` is not run and the answer is
/// `Some(R::default())`; `None` only when the store is active and did not
/// open (busy, unreadable).
pub(crate) fn answer_active<R: Default>(f: impl FnOnce(&PersistentAccessStore) -> R) -> Option<R> {
    if !PersistentAccessStore::exists(&crate::settings::config_dir()) {
        return Some(R::default());
    }
    read(f)
}

/// Run `f` on the opened store when it is active (setup finished), as the
/// readers that ask `PersistentAccessStore::exists` first see it. `None`
/// otherwise.
pub(crate) fn read_active<R>(f: impl FnOnce(&PersistentAccessStore) -> R) -> Option<R> {
    if !PersistentAccessStore::exists(&crate::settings::config_dir()) {
        return None;
    }
    read(f)
}

#[cfg(test)]
#[path = "access_book_tests.rs"]
mod tests;

struct HeldRecords {
    dir: PathBuf,
    stamp: Stamp,
    /// The access store's decisions the listing was judged on
    /// (`decision_print`): an audit record appended to the log is not one.
    decisions: Option<tunlion_objects::Hash>,
    /// Until when time alone leaves the listing as it is: the earliest end
    /// of an enrolment among the listed devices (`None`: no end).
    until: Option<u64>,
    records: Vec<serde_json::Value>,
}

static RECORDS: Mutex<Option<HeldRecords>> = Mutex::new(None);

/// The device records a reader sees ([`DeviceStore::devices_records`]), read
/// once while the files they come from stand. Listing them opens the access
/// store (to know which sibling records the mesh still lists), so a verb that
/// asks for them in several steps paid that open in each.
pub(crate) fn records() -> Vec<serde_json::Value> {
    records_at(filament_peerloop::access_store::now_utc_secs())
}

/// [`records`] as listed at `now` (unix seconds).
pub(crate) fn records_at(now: u64) -> Vec<serde_json::Value> {
    let dir = crate::settings::config_dir();
    let stamp = Stamp::of(&dir, &RECORD_FILES);
    let store = current();
    let decisions = store.as_ref().map(|ps| ps.decision_print());
    {
        let held = RECORDS.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = held.as_ref() {
            if h.dir == dir && h.stamp == stamp && h.decisions == decisions && h.until.is_none_or(|u| now < u) {
                return h.records.clone();
            }
        }
    }
    // Listed with the lock released, for the reason `current` gives.
    let records = crate::devices_store::store().devices_records_in(store.as_deref(), now);
    let until = store.as_deref().and_then(|ps| {
        let keys: Vec<[u8; 32]> = records
            .iter()
            .filter_map(|r| filament_peerloop::recv::store::record_key_hex(r))
            .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
            .collect();
        let me = crate::overlay::existing_pubkey_bytes();
        filament_peerloop::access_store::standings_until(ps.store(), me.as_ref(), ps.local_state(), &keys, now).1
    });
    *RECORDS.lock().unwrap_or_else(|p| p.into_inner()) =
        Some(HeldRecords { dir, stamp, decisions, until, records: records.clone() });
    records
}

