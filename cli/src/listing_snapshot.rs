//! One read of the device store and the access store for a device listing.
//!
//! `devices`, `devices --json` and `requests --json` answer, for every device
//! they list, what the access engine allows it, its certificate and its
//! address. Each answer used to open the access store on its own (lock it,
//! read the whole object log and verify every signature in it), build the
//! engine over it, and parse `devices.json` again: with a few thousand
//! objects in the log that is a fifth of a second per answer, six or more
//! answers per device, all under the access lock the daemon also takes.
//!
//! Inside a [`Listing`] those reads happen once and every answer is computed
//! from that one snapshot: the same functions, the same answers, read from
//! the store as it was when the listing began. Outside a scope nothing here
//! is consulted and every reader goes to disk as before. A run is
//! per thread and synchronous (like `recv::store::with_read_snapshot`), so
//! it never outlives the listing that set it and never reaches a decision
//! the daemon makes.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use filament_peerloop::access_store::PersistentAccessStore;
use filament_peerloop::authkey_access::KeyMember;
use serde_json::Value;
use tunlion_access::Verb;

#[derive(Default)]
struct Snapshot {
    /// The raw device records, and the index of the first record per name
    /// (the one every by-name reader of the store answers from).
    records: OnceLock<(Vec<Value>, HashMap<String, usize>)>,
    /// This device's overlay key, `None` when it has none.
    me: OnceLock<Option<[u8; 32]>>,
    /// The opened access store, `None` when there is none or it did not open.
    access: OnceLock<Option<std::sync::Arc<PersistentAccessStore>>>,
    /// Whether the access store is active (`PersistentAccessStore::exists`).
    active: OnceLock<bool>,
    /// The engine's answers for every recorded device and verb at one `now`.
    held: Mutex<Option<(u64, HashMap<([u8; 32], Verb), Option<Option<u64>>>)>>,
    /// The key members at one `now`.
    key_members: Mutex<Option<(u64, Vec<KeyMember>)>>,
}

thread_local! {
    static SNAPSHOT: RefCell<Option<Arc<Snapshot>>> = const { RefCell::new(None) };
}

/// One listing's snapshot. Every [`Listing::run`] of the same listing reads
/// the stores it read first, so a verb that lists in two steps with an
/// `await` between them (the daemon's links) still reads them once.
#[derive(Clone, Default)]
pub(crate) struct Listing(Arc<Snapshot>);

impl Listing {
    pub(crate) fn new() -> Listing {
        Listing::default()
    }

    /// Run `f` with this snapshot answering every listing read inside it.
    /// Inside another run, `f` keeps the outer snapshot.
    pub(crate) fn run<R>(&self, f: impl FnOnce() -> R) -> R {
        if current().is_some() {
            return f();
        }
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                SNAPSHOT.with(|s| *s.borrow_mut() = None);
            }
        }
        SNAPSHOT.with(|s| *s.borrow_mut() = Some(self.0.clone()));
        let _clear = Clear;
        // One translation of the store for the whole listing, not one per
        // answer (`access_store::with_bridge_memo`).
        filament_peerloop::access_store::with_bridge_memo(f)
    }
}

fn current() -> Option<Arc<Snapshot>> {
    SNAPSHOT.with(|s| s.borrow().clone())
}

impl Snapshot {
    fn records(&self) -> &(Vec<Value>, HashMap<String, usize>) {
        self.records.get_or_init(|| {
            let records = crate::access_book::records();
            let mut index = HashMap::new();
            for (i, r) in records.iter().enumerate() {
                if let Some(name) = filament_peerloop::recv::store::record_label(&r) {
                    index.entry(name.to_string()).or_insert(i);
                }
            }
            (records, index)
        })
    }

    fn record(&self, name: &str) -> Option<&Value> {
        let (records, index) = self.records();
        index.get(name).map(|&i| &records[i])
    }

    fn record_for_key(&self, key: &[u8; 32]) -> Option<&Value> {
        let (records, _) = self.records();
        records.iter().find(|r| filament_peerloop::recv::store::record_key(r).as_ref() == Some(key))
    }

    fn me(&self) -> Option<[u8; 32]> {
        *self.me.get_or_init(|| crate::overlay::existing_pubkey_bytes())
    }

    fn access(&self) -> Option<&PersistentAccessStore> {
        self.access
            .get_or_init(|| {
                let dir = crate::settings::config_dir();
                if !PersistentAccessStore::has_files(&dir) {
                    return None;
                }
                PersistentAccessStore::open_shared(&dir).ok()
            })
            .as_deref()
    }

    /// The opened store when it is active, as the readers that ask
    /// `PersistentAccessStore::exists` first see it.
    fn active_access(&self) -> Option<&PersistentAccessStore> {
        let active = *self.active.get_or_init(|| PersistentAccessStore::exists(&crate::settings::config_dir()));
        if active { self.access() } else { None }
    }
}

/// The record `name` is stored under, as `DeviceStore` finds it (the first
/// with that name). `None` outside a scope: the caller reads the store.
pub(crate) fn record(name: &str) -> Option<Option<Value>> {
    let snap = current()?;
    Some(snap.record(name).cloned())
}

/// The record bound to `key`. `None` outside a scope: the caller reads the
/// store.
pub(crate) fn record_for_key(key: &[u8; 32]) -> Option<Option<Value>> {
    let snap = current()?;
    Some(snap.record_for_key(key).cloned())
}

/// The raw device records, tolerating a missing or malformed store: from
/// the snapshot inside a scope, else read now.
pub(crate) fn device_records() -> Vec<Value> {
    match current() {
        Some(snap) => snap.records().0.clone(),
        None => match crate::daemon_view::get() {
            Some(view) => view.records.clone(),
            None => crate::access_book::records(),
        },
    }
}

/// [`crate::access_held_until`]'s answer from the snapshot: what `subject`
/// holds here for `verb` at `now`. `None` outside a scope, and when this
/// device has no overlay key (the caller answers that as it always did).
/// The engine is built once per `now` and answers every recorded device and
/// verb at once.
pub(crate) fn held_until(subject: [u8; 32], verb: Verb, now: u64) -> Option<Option<Option<u64>>> {
    let snap = current()?;
    let me = snap.me()?;
    let Some(ps) = snap.access() else {
        // No store (or none that opens): `held_until_in_dir` says None.
        return Some(None);
    };
    let mut held = snap.held.lock().unwrap_or_else(|p| p.into_inner());
    let fresh = held.as_ref().is_some_and(|(at, table)| *at == now && table.contains_key(&(subject, verb)));
    if !fresh {
        let mut subjects: Vec<[u8; 32]> = snap
            .records()
            .0
            .iter()
            .filter_map(filament_peerloop::recv::store::record_key)
            .collect();
        subjects.push(subject);
        subjects.sort_unstable();
        subjects.dedup();
        let verbs = [Verb::Files, Verb::Folders, Verb::Shell];
        let mut queries: Vec<([u8; 32], Verb)> =
            subjects.iter().flat_map(|s| verbs.iter().map(move |v| (*s, *v))).collect();
        if !verbs.contains(&verb) {
            queries.push((subject, verb));
        }
        let answers = filament_peerloop::access_gate::held_until_many(ps, me, &queries, now);
        *held = Some((now, queries.into_iter().zip(answers).collect()));
    }
    held.as_ref().and_then(|(_, table)| table.get(&(subject, verb)).copied())
}

/// [`crate::device_names::key_members_here`]'s answer from the snapshot at
/// `now`: the members through an auth key other than this device. `None`
/// outside a scope.
pub(crate) fn key_members_but_me(now: u64) -> Option<Vec<KeyMember>> {
    let snap = current()?;
    let mut memo = snap.key_members.lock().unwrap_or_else(|p| p.into_inner());
    if !memo.as_ref().is_some_and(|(at, _)| *at == now) {
        let me = snap.me();
        let mut members = match snap.active_access() {
            Some(ps) => filament_peerloop::authkey_access::key_members(ps.store(), me.as_ref(), ps.local_state(), now),
            None => Vec::new(),
        };
        members.retain(|m| Some(m.device) != me);
        *memo = Some((now, members));
    }
    memo.as_ref().map(|(_, m)| m.clone())
}

/// Run `f` on the snapshot's opened access store when it is active. `None`
/// outside a scope; `Some(None)` when there is no active store.
pub(crate) fn with_active_access<R>(f: impl FnOnce(&PersistentAccessStore) -> R) -> Option<Option<R>> {
    let snap = current()?;
    Some(snap.active_access().map(f))
}

#[cfg(test)]
#[path = "listing_snapshot_tests.rs"]
pub(crate) mod tests;
