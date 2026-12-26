//! What the running daemon already knows of this device's access store,
//! answered to a command instead of the command reading the store itself.
//!
//! A command that names a device asks the access store for this device's own
//! standing, the names the owner gave, the members and the device records.
//! A fresh process could only answer that by reading the whole object log and
//! verifying every signature in it: 70-90 ms of a warm `exec` with a few
//! hundred objects, more on a loaded box, before anything was sent. The
//! daemon holds that store verified already (`open_shared`), so its
//! `list-warm` reply (the round trip every such command makes to resolve the
//! device's name) carries these answers as `view`, computed by the same
//! functions over the daemon's store. With no daemon, or a view for another
//! device's key, the command reads the store as before.

use std::collections::HashMap;
use std::sync::OnceLock;

use filament_peerloop::access_store::Standing;
use serde_json::{json, Value};

/// The daemon's answers, as one command uses them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct View {
    /// The device key the answers are about (the daemon's own).
    pub me: [u8; 32],
    /// The standing of every key the answers name (this device's included).
    pub standings: HashMap<[u8; 32], Standing>,
    /// The names the owner gave, by key.
    pub given_names: HashMap<[u8; 32], String>,
    /// The owner's other devices this device's store enrols.
    pub enrolled_members: Vec<[u8; 32]>,
    /// The members through a join key (other than this device).
    pub key_member_keys: Vec<[u8; 32]>,
    /// Those members as the store answers them (key, groups, end).
    pub key_members: Vec<filament_peerloop::authkey_access::KeyMember>,
    /// The device records as a reader lists them.
    pub records: Vec<Value>,
}

const STANDINGS: [Standing; 4] = [Standing::InMesh, Standing::Frozen, Standing::Removed, Standing::Outside];

/// The wire word of a standing: a cut one by its one word
/// ([`Standing::word`]), the two uncut ones by theirs.
fn word(s: Standing) -> &'static str {
    s.word().unwrap_or(if matches!(s, Standing::InMesh) { "in-mesh" } else { "outside" })
}

fn standing_of_word(w: &str) -> Option<Standing> {
    STANDINGS.into_iter().find(|s| word(*s) == w)
}

fn key_of(hex_key: &str) -> Option<[u8; 32]> {
    hex::decode(hex_key).ok()?.try_into().ok()
}

impl View {
    /// The answers over this process's own store (the daemon's). `None` when
    /// this device has no key or no active access store: nothing to answer.
    pub(crate) fn compute() -> Option<View> {
        Self::compute_at(crate::identity::now_secs())
    }

    /// [`compute`](Self::compute) as of `now` (unix seconds).
    pub(crate) fn compute_at(now: u64) -> Option<View> {
        use filament_peerloop::access_store::PersistentAccessStore;
        let me = crate::overlay::existing_pubkey_bytes()?;
        let dir = crate::settings::config_dir();
        if !PersistentAccessStore::exists(&dir) {
            return None;
        }
        // Computed once per change of what it is drawn from (the store's
        // decisions, an audit record appended for every served command not
        // being one, the device records and this device's key), and again
        // when time alone changes an answer: the earliest end of a standing
        // or of a join-key membership it holds.
        type Key = ([u8; 32], tunlion_objects::Hash, Option<filament_peerloop::recv::store::StatePrint>);
        static LAST: std::sync::Mutex<Option<(Key, Option<u64>, View)>> = std::sync::Mutex::new(None);
        // In the daemon, its decisions' store, read without the store's lock:
        // a read from the disk waited behind any write in progress (a gossip
        // apply holds the lock through its fsyncs), and every warm exec's
        // name lookup waited with it (link-latency L3 spikes of 140-180 ms
        // in the list-warm answer). The answers are the daemon's, so they
        // are drawn from what it decides on.
        let opened = match filament_peerloop::access_store::daemon_store(&dir) {
            Some(held) => held,
            None => PersistentAccessStore::open_shared(&dir).ok()?,
        };
        let key: Key = (me, opened.decision_print(), filament_peerloop::recv::store::DeviceStore::open(&dir).records_print());
        if let Some((seen, until, view)) = LAST.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            if *seen == key && until.is_none_or(|u| now < u) {
                return Some(view.clone());
            }
        }
        VIEWS_COMPUTED.with(|n| n.set(n.get() + 1));
        filament_peerloop::test_latmark("exec view-compute");
        // One listing: every answer below is read from one snapshot of the
        // stores and one translation of the access store for the engine,
        // not one translation per question (nine, before).
        let (view, until) = filament_peerloop::access_store::with_store_pinned(&dir, opened.clone(), || {
            crate::listing_snapshot::Listing::new().run(|| Self::computed(me, &opened, now))
        });
        filament_peerloop::test_latmark("exec view-computed");
        *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some((key, until, view.clone()));
        Some(view)
    }

    /// The answers at `now`, and until when time alone leaves them as they
    /// are (`None`: no end).
    fn computed(
        me: [u8; 32],
        opened: &filament_peerloop::access_store::PersistentAccessStore,
        now: u64,
    ) -> (View, Option<u64>) {
        let records = crate::access_book::records_at(now);
        let given_names = crate::device_names::given_names_here();
        let enrolled_members = crate::device_names::enrolled_members_here();
        let key_members = crate::device_names::key_members_here();
        let key_member_keys: Vec<[u8; 32]> = key_members.iter().map(|m| m.device).collect();
        let mut keys: Vec<[u8; 32]> = vec![me];
        keys.extend(enrolled_members.iter().copied());
        keys.extend(key_member_keys.iter().copied());
        keys.extend(given_names.keys().copied());
        keys.extend(
            records
                .iter()
                .filter_map(|r| filament_peerloop::recv::store::record_key_hex(r).and_then(key_of)),
        );
        keys.sort();
        keys.dedup();
        let (words, standings_end) =
            filament_peerloop::access_store::standings_until(opened.store(), Some(&me), opened.local_state(), &keys, now);
        let members_end = key_members
            .iter()
            .filter(|m| m.until > now as i64 && m.until != i64::MAX)
            .map(|m| m.until as u64)
            .min();
        let until = [standings_end, members_end].into_iter().flatten().min();
        let standings = keys.into_iter().zip(words).collect();
        (View { me, standings, given_names, enrolled_members, key_member_keys, key_members, records }, until)
    }

    pub(crate) fn to_json(&self) -> Value {
        let hexes = |ks: &[[u8; 32]]| ks.iter().map(hex::encode).collect::<Vec<_>>();
        json!({
            "me": hex::encode(self.me),
            "standings": self.standings.iter().map(|(k, s)| (hex::encode(k), json!(word(*s)))).collect::<serde_json::Map<_, _>>(),
            "given_names": self.given_names.iter().map(|(k, n)| (hex::encode(k), json!(n))).collect::<serde_json::Map<_, _>>(),
            "enrolled_members": hexes(&self.enrolled_members),
            "key_members": hexes(&self.key_member_keys),
            "key_member_terms": self.key_members.iter().map(|m| json!({
                "device": hex::encode(m.device),
                "key_id": m.key_id,
                "groups": m.groups,
                "until": m.until,
                "ephemeral": m.ephemeral,
            })).collect::<Vec<_>>(),
            "records": self.records,
        })
    }

    /// The view a daemon sent, or `None` when any part does not read (an
    /// older daemon sends none; a partial view is not used at all).
    pub(crate) fn from_json(v: &Value) -> Option<View> {
        let keys = |v: &Value| -> Option<Vec<[u8; 32]>> {
            v.as_array()?.iter().map(|k| k.as_str().and_then(key_of)).collect()
        };
        let standings = v["standings"]
            .as_object()?
            .iter()
            .map(|(k, s)| Some((key_of(k)?, standing_of_word(s.as_str()?)?)))
            .collect::<Option<HashMap<_, _>>>()?;
        let given_names = v["given_names"]
            .as_object()?
            .iter()
            .map(|(k, n)| Some((key_of(k)?, n.as_str()?.to_string())))
            .collect::<Option<HashMap<_, _>>>()?;
        Some(View {
            me: key_of(v["me"].as_str()?)?,
            standings,
            given_names,
            enrolled_members: keys(&v["enrolled_members"])?,
            key_member_keys: keys(&v["key_members"])?,
            key_members: v["key_member_terms"]
                .as_array()?
                .iter()
                .map(|m| {
                    Some(filament_peerloop::authkey_access::KeyMember {
                        device: key_of(m["device"].as_str()?)?,
                        key_id: m["key_id"].as_str()?.to_string(),
                        groups: m["groups"].as_array()?.iter().map(|g| g.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?,
                        until: m["until"].as_i64()?,
                        ephemeral: m["ephemeral"].as_bool()?,
                    })
                })
                .collect::<Option<Vec<_>>>()?,
            records: v["records"].as_array()?.clone(),
        })
    }

    /// The standing of `key` by these answers: a key they do not name is
    /// outside the mesh (the store answers the same for a key it holds
    /// nothing about).
    pub(crate) fn standing(&self, key: &[u8; 32]) -> Standing {
        self.standings.get(key).copied().unwrap_or(Standing::Outside)
    }
}

static VIEW: OnceLock<View> = OnceLock::new();

thread_local! {
    static VIEWS_COMPUTED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many views the calling thread computed rather than remembered.
#[cfg(test)]
pub(crate) fn views_computed_in_thread() -> u64 {
    VIEWS_COMPUTED.with(|n| n.get())
}

#[cfg(test)]
thread_local! {
    // A test's answers stay on its own thread: tests share the process.
    static TEST_VIEW: std::cell::RefCell<Option<&'static View>> = const { std::cell::RefCell::new(None) };
}

/// Take the daemon's answers for this command: once, from its `list-warm`
/// reply. Ignored unless they are about this device's own key.
pub(crate) fn install(reply: Option<&Value>) {
    let Some(view) = reply.and_then(|r| r.get("view")).and_then(View::from_json) else { return };
    if crate::overlay::existing_pubkey_bytes() != Some(view.me) {
        return;
    }
    let _ = VIEW.set(view);
}

/// The daemon's answers this command took, if any.
pub(crate) fn get() -> Option<&'static View> {
    #[cfg(test)]
    {
        if let Some(v) = TEST_VIEW.with(|t| *t.borrow()) {
            return Some(v);
        }
        return None;
    }
    #[cfg(not(test))]
    VIEW.get()
}

/// Install answers for the calling test's thread only.
#[cfg(test)]
pub(crate) fn install_for_test(view: View) {
    let leaked: &'static View = Box::leak(Box::new(view));
    TEST_VIEW.with(|t| *t.borrow_mut() = Some(leaked));
}
