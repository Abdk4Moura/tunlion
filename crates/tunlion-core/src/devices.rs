//! Read-only receiver facts. Presence and remote application are not inferred
//! from a stored relationship or a successful owner-side write.
use crate::{Core, CoreError};
use filament_cap::capability::{CAP_MOUNT, CAP_SHELL, CAP_TRANSFER};
use filament_id::DeviceCert;
use filament_peerloop::access_gate::Verdict;
use filament_peerloop::device_verdict::{decide, By, RecordFacts, Why};
use filament_peerloop::recv::store::DeviceStore;
use filament_peerloop::access_store::Standing;
use filament_peerloop::refusal::Refusal;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceRelationship {
    Paired,
    Fleet,
    Temporary,
}

/// One row of a device's folded Details: a fact the core knows and that
/// applies (`device_section::detail_rows`). Clients render these and add none.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DetailRow {
    pub label: String,
    /// The words; empty for a row that is only a time.
    pub value: String,
    /// A time the client writes after the words, in its own time words.
    pub at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DevicePresence { Unknown, Live }

/// What a stored fact says about one action right now.
///
/// `Available` is an authenticated observation, not a stored permission. This
/// build does not produce it from a record, a grant or an invitation: those
/// facts are `Pending` or `Unknown` until a live link proves the action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AccessState {
    Available,
    /// A local policy fact exists (a grant, an admitted ceiling) but delivery
    /// to the peer or a live check has not been observed. Never read this as
    /// working access.
    Pending,
    Blocked,
    Unsupported,
    Unknown,
}

/// The stable direction/kind of one effective action. Clients switch on this
/// enum, never on the display string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ActionKind { Send, ReceiveInbox, Terminal, Folder }

impl ActionKind {
    /// Stable wire/display token. CLI text may use this; policy and client
    /// logic must match the enum variant instead.
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::Send => "send",
            ActionKind::ReceiveInbox => "receive-inbox",
            ActionKind::Terminal => "terminal",
            ActionKind::Folder => "folder",
        }
    }

    /// The enforcement capability this action names. `transfer` covers both
    /// directions; the CLI refuses the bare `send`/`inbox` names for the same
    /// reason. Terminal and folder use the same `shell` and `mount` names the
    /// gate enforces.
    /// The action's name as a person reads it: what every client shows.
    pub fn label(self) -> &'static str {
        match self {
            ActionKind::Send => "Send",
            ActionKind::ReceiveInbox => "Receive inbox",
            ActionKind::Terminal => "Terminal",
            ActionKind::Folder => "Folders",
        }
    }

    pub fn capability(self) -> &'static str {
        match self {
            ActionKind::Send | ActionKind::ReceiveInbox => CAP_TRANSFER,
            ActionKind::Terminal => CAP_SHELL,
            ActionKind::Folder => CAP_MOUNT,
        }
    }
}

impl std::fmt::Display for ActionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where the state in an [`ActionPolicy`] came from. This is a fact about the
/// local store, not a claim that the peer applied anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PolicySource {
    /// The stored device record: relationship, expiry, local revocation.
    Record,
    /// The local capability policy (the per-device caps/deniedCaps record) or
    /// an owner-signed grant in the capability store.
    GrantStore,
    /// The enrollment ceiling carried by a delegated record.
    EnrollmentCeiling,
    /// An explicit deny recorded on this phone.
    Denied,
    /// This core profile does not serve the action.
    Profile,
    /// The answer needs authenticated link facts this snapshot does not have.
    LinkFacts,
    /// A local key-revocation block refuses the device.
    KeyBlock,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EffectiveAction {
    /// Direction is explicit: `send` is outbound; `receive-inbox` is local.
    pub action: ActionKind,
    pub state: AccessState,
    pub reason: String,
}

/// One action with the source of its state and the same stable order clients
/// already use.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActionPolicy {
    pub action: ActionKind,
    /// The action's name as a person reads it (`ActionKind::label`).
    pub label: String,
    pub state: AccessState,
    pub source: PolicySource,
    pub reason: String,
}

/// How this device was admitted, as far as the stored record says. This is a
/// typed fact, not an assertion that the invitation path is linked in this
/// build; `CoreSession::enrollment_status` reports that separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnrollmentKind {
    /// A plain pair or owner device with no admission facts recorded.
    NotRecorded,
    /// This owner's own certified device.
    OwnerDevice,
    /// Admitted by an invitation. The ceiling is the admission bound, never a
    /// claim that the peer is reachable now.
    Delegated,
    /// An ephemeral/runner record admitted for a bounded time.
    Temporary,
    /// A plain pair with no certificate or admission facts.
    Paired,
    /// The record names an admission shape this core version does not know.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnrollmentState {
    pub kind: EnrollmentKind,
    /// Empty unless `kind` is `Delegated`.
    pub ceiling: Vec<String>,
    /// Present only for `Unsupported`, naming the shape this version cannot
    /// read. Never a substitute for an empty ceiling.
    pub reason: Option<String>,
}

/// Whether a local policy change has reached the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeliveryKind {
    /// This build keeps no outbox or acknowledgment record.
    NotTracked,
    /// A local policy change is waiting for the peer to connect.
    Pending,
    /// The peer acknowledged the change.
    Delivered,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeliveryState {
    pub kind: DeliveryKind,
    /// Present only when `kind` is `Delivered`.
    pub at: Option<u64>,
}

/// One device's full local policy: relationship, admission facts, delivery
/// state, and one row per action.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DevicePolicy {
    pub name: String,
    pub device_key: Option<String>,
    pub relationship: DeviceRelationship,
    pub expires_at: Option<u64>,
    pub revoked: bool,
    /// Why the owner cut it: "removed" or "frozen" (`Standing::word`, the one
    /// list of those words); none while it is in good standing. `revoked` says
    /// that it is cut, this says which, so no client picks the word itself.
    pub cut: Option<String>,
    pub presence: DevicePresence,
    pub enrollment: EnrollmentState,
    pub delivery: DeliveryState,
    pub actions: Vec<ActionPolicy>,
    /// The heading of the section it lists under (`device_section`); None
    /// for a device that is not listed (the owner removed it).
    pub section_heading: Option<String>,
    /// Listed as one of the owner's own (no person mark).
    pub own: bool,
    /// Forget is offered for it (`Section::forgettable`).
    pub may_forget: bool,
    /// Its folded Details, as the core says them.
    pub details: Vec<DetailRow>,
}

/// A device counts as live when the engine's link snapshot names its key, or,
/// for a record without a key, its name. Pure.
pub(crate) fn is_live(access: &DeviceAccess, live: &crate::link::LiveLinks) -> bool {
    // A device is its key; a name is never matched against a link.
    access.device_key.as_ref().is_some_and(|k| live.keys.contains(&k.to_ascii_lowercase()))
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceAccess {
    pub name: String,
    pub device_key: Option<String>,
    pub relationship: DeviceRelationship,
    pub expires_at: Option<u64>,
    pub revoked: bool,
    /// The owner's word for why it is cut ("removed" or "frozen"); see `DevicePolicy::cut`.
    pub cut: Option<String>,
    pub presence: DevicePresence,
    pub actions: Vec<EffectiveAction>,
    /// This phone offers to send to the device: the send action is allowed or
    /// left to the receiver, and not blocked. Clients render it; none decides.
    pub may_send: bool,
    /// The terminal is effective for this device here.
    pub may_shell: bool,
    /// The heading of the section it lists under (`device_section`).
    pub section_heading: String,
    /// Listed as one of the owner's own (no person mark).
    pub own: bool,
    /// Forget is offered for it: a person's or a paired device
    /// (`Section::forgettable`). Forgetting one of yours would be removing it.
    pub may_forget: bool,
}

fn action(action: ActionKind, state: AccessState, source: PolicySource, reason: &str) -> ActionPolicy {
    ActionPolicy { action, label: action.label().into(), state, source, reason: reason.into() }
}

/// Which receiver endpoints this profile actually serves. The reduced Core
/// profile serves neither, and a test can construct a serving profile to pin
/// the `Pending` projection without claiming the production build serves it.
struct ProfileFacts {
    serves_terminal: bool,
    serves_folder: bool,
    delivery: DeliveryState,
}

impl ProfileFacts {
    fn reduced() -> Self {
        Self {
            serves_terminal: false,
            serves_folder: false,
            delivery: DeliveryState { kind: DeliveryKind::NotTracked, at: None },
        }
    }
}

impl Core {
    /// Inspect stored relationships without creating keys, probing a peer or
    /// taking an engine lease. An unreadable/corrupt store is an error, not an
    /// empty fleet. These facts never acknowledge a remote grant or removal.
    ///
    /// What a device holds here is the access engine's answer over this
    /// device's access store; no store means nothing is held.
    pub fn devices(&self) -> Result<Vec<DeviceAccess>, CoreError> {
        let store = DeviceStore::open(&self.dir);
        let live = self.live_links();
        let entries = device_entries(&self.dir, &store, &live.said)?;
        let (granted, enrolled, cut, enrol_end) = engine_access(&self.dir);
        let owner = store.owner_pub_for_resources(None);
        let now = filament_id::now_secs();
        let profile = ProfileFacts::reduced();
        // `live`: which devices the running engine holds a present link to
        // now, the engine's passive snapshot, never a probe. No engine: all
        // unknown.
        // A device that is not listed (the owner removed it) is left out.
        entries
            .iter()
            .filter_map(|entry| {
                project_with(&entry.record, &store, owner, &granted, &enrolled, &cut, &enrol_end, now, &profile, entry.member_key)
                    .map(|p| p.section_heading.is_some().then_some(p))
                    .transpose()
            })
            .map(|policy| {
                policy
                    .map(access_from_policy)
                    .map(|mut access| {
                        if is_live(&access, &live) {
                            access.presence = DevicePresence::Live;
                        }
                        access
                    })
            })
            .collect()
    }

    /// One device's typed policy. Strict: a corrupt devices store is an error,
    /// not a silent "no policy". Read-only and local; no network
    /// work and no identity bootstrap. `name` is the name the device list
    /// shows, or the name its stored record carries.
    pub fn device_policy(&self, name: &str) -> Result<DevicePolicy, CoreError> {
        let store = DeviceStore::open(&self.dir);
        let entries = device_entries(&self.dir, &store, &self.live_links().said)?;
        let entry = entries
            .iter()
            .find(|entry| filament_peerloop::recv::store::record_label(&entry.record) == Some(name))
            .or_else(|| entries.iter().find(|entry| entry.record["recordName"].as_str() == Some(name)))
            .ok_or_else(|| CoreError::Usage(format!("no known device named '{name}'")))?;
        let (granted, enrolled, cut, enrol_end) = engine_access(&self.dir);
        let owner = store.owner_pub_for_resources(None);
        project_with(
            &entry.record,
            &store,
            owner,
            &granted,
            &enrolled,
            &cut,
            &enrol_end,
            filament_id::now_secs(),
            &ProfileFacts::reduced(),
            entry.member_key,
        )
        // A device that is not listed (the owner removed it) has no page.
        .and_then(|p| if p.section_heading.is_some() { Ok(p) } else { Err(CoreError::Usage(format!("no known device named '{name}'"))) })
    }
}

/// Devices of one kind: how many, and how many are live now. `online` is None
/// when presence is unknown (no engine answered): unknown, never zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Tally {
    pub total: u32,
    pub online: Option<u32>,
}

/// The one count behind every "N of M online". `total` and `online` are the
/// headline: the owner's OWN devices (the fleet), and nothing else, so a
/// temporary guest or a paired friend never makes "4 of 6 online". Paired
/// devices and temporary guests are counted beside it, each under its own
/// label, and a device with none of its own says so (`total == 0`) instead of
/// borrowing another kind's count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DeviceCounts {
    pub total: u32,
    pub online: Option<u32>,
    pub paired: Tally,
    pub temporary: Tally,
}

/// Count devices by whether each is online now (`None`: not known). The one
/// place an online number is made: the headline and every group below it.
pub fn tally(onlines: impl IntoIterator<Item = Option<bool>>) -> Tally {
    let mine: Vec<Option<bool>> = onlines.into_iter().collect();
    let known = mine.iter().any(Option::is_some);
    Tally { total: mine.len() as u32, online: known.then(|| mine.iter().filter(|on| **on == Some(true)).count() as u32) }
}

/// Count `rows` (each device's relationship and whether it is online now,
/// `None` when that is not known). Pure; every surface counts through it.
pub fn tally_devices(rows: &[(DeviceRelationship, Option<bool>)]) -> DeviceCounts {
    let tally = |wanted: &dyn Fn(DeviceRelationship) -> bool| {
        tally(rows.iter().filter(|(r, _)| wanted(*r)).map(|(_, on)| *on))
    };
    let own = tally(&|r| r == DeviceRelationship::Fleet);
    DeviceCounts {
        total: own.total,
        online: own.online,
        paired: tally(&|r| r == DeviceRelationship::Paired),
        temporary: tally(&|r| r == DeviceRelationship::Temporary),
    }
}

impl Core {
    /// The counts of the one device list the clients draw, so the two cannot
    /// disagree.
    pub fn device_counts(&self) -> Result<DeviceCounts, CoreError> {
        let list = self.devices()?;
        let running = self.engine_state()? == crate::EngineState::Running;
        let rows: Vec<_> = list
            .iter()
            .map(|d| (d.relationship, running.then(|| d.presence == DevicePresence::Live)))
            .collect();
        Ok(tally_devices(&rows))
    }
}

#[cfg(test)]
mod tally_tests {
    use super::*;
    use DeviceRelationship::*;

    /// One fleet, one answer. Own devices make the headline; a guest online
    /// and a paired friend do not.
    #[test]
    fn the_headline_counts_only_the_owners_own_devices() {
        let rows = [(Fleet, Some(true)), (Fleet, Some(false)), (Temporary, Some(true)), (Temporary, Some(true)), (Paired, Some(true))];
        let c = tally_devices(&rows);
        assert_eq!((c.total, c.online), (2, Some(1)), "own devices only");
        assert_eq!(c.temporary, Tally { total: 2, online: Some(2) });
        assert_eq!(c.paired, Tally { total: 1, online: Some(1) });
    }

    /// No devices of its own is said (0), never filled from another kind; and
    /// presence nobody answered is unknown, not zero.
    #[test]
    fn no_own_devices_is_zero_not_a_borrowed_count_and_unknown_is_not_zero() {
        let c = tally_devices(&[(Paired, Some(true)), (Temporary, Some(true))]);
        assert_eq!((c.total, c.online), (0, None));
        let c = tally_devices(&[(Fleet, None)]);
        assert_eq!((c.total, c.online), (1, None));
    }
}

/// One row of the device list before projection: a stored record, or a member
/// the access engine counts that no record holds.
pub(crate) struct DeviceEntry {
    pub(crate) record: Value,
    pub(crate) member_key: Option<[u8; 32]>,
}

/// The one device list: every stored record, plus every device the access
/// engine counts a member of this mesh (an owner's enrolled device, a device
/// admitted by a key) that no record holds, each under the name its owner
/// signed. The CLI's `devices` reads the same stores through the same
/// engine functions; a client renders this and keeps no list of its own.
pub(crate) fn device_entries(
    dir: &std::path::Path,
    store: &DeviceStore,
    link_said: &std::collections::HashMap<[u8; 32], String>,
) -> Result<Vec<DeviceEntry>, CoreError> {
    use filament_peerloop::access_store::{is_owner_enrolled, owner_enrolled_devices, owner_given_names, PersistentAccessStore};
    use filament_peerloop::authkey_access::key_members;
    use filament_peerloop::device_name::{display_names, Membership, NameFacts};
    let records = store.devices_snapshot().map_err(crate::store_err)?;
    let opened = PersistentAccessStore::has_files(dir).then(|| PersistentAccessStore::open_shared(dir).ok()).flatten();
    let me = opened.as_ref().and_then(|_| {
        crate::host::existing_device_key(filament_peerloop::recv::store::OverlayKey::in_dir(dir).path())
            .and_then(|k| k.public_key_bytes().ok())
    });
    let now = filament_id::now_secs();
    let (given, enrolled, keyed) = match (opened.as_ref(), me.as_ref()) {
        (Some(ps), Some(me)) => {
            let given = owner_given_names(ps.store(), Some(me), ps.local_state(), now);
            // A device lists the owner's devices only when it is one of them
            // itself: a temporary member is not shown them as its own.
            let enrolled = if is_owner_enrolled(ps.store(), Some(me), ps.local_state(), me, now) {
                owner_enrolled_devices(ps.store(), Some(me), ps.local_state(), now)
            } else {
                Vec::new()
            };
            let keyed = key_members(ps.store(), Some(me), ps.local_state(), now);
            (given, enrolled, keyed)
        }
        _ => Default::default(),
    };
    let key_of = |record: &Value| -> Option<[u8; 32]> { filament_peerloop::recv::store::record_key(record) };
    // The members no record holds, and how each is a member.
    let mut extra: Vec<([u8; 32], bool)> = enrolled.into_iter().map(|k| (k, false)).collect();
    extra.extend(keyed.iter().map(|m| (m.device, m.ephemeral)));
    let mut facts: Vec<NameFacts> = Vec::new();
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for record in &records {
        if let Some(key) = key_of(record) {
            seen.push(key);
            facts.push(NameFacts {
                key,
                signed: given.get(&key).cloned(),
                record: filament_peerloop::recv::store::record_label(&record).map(str::to_string),
                link_said: None,
                membership: Membership::Owned,
                removed: opened.as_ref().zip(me.as_ref()).is_some_and(|(ps, me)| {
                    matches!(
                        filament_peerloop::access_store::standing_of(ps.store(), Some(me), ps.local_state(), &key, now),
                        filament_peerloop::access_store::Standing::Removed
                    )
                }),
            });
        }
    }
    let keyjoined: std::collections::HashSet<[u8; 32]> = keyed.iter().map(|m| m.device).collect();
    for (key, _) in &extra {
        if Some(*key) == me || seen.contains(key) {
            continue;
        }
        seen.push(*key);
        facts.push(NameFacts {
            key: *key,
            signed: given.get(key).cloned(),
            record: None,
            link_said: link_said.get(key).cloned(),
            membership: if keyjoined.contains(key) { Membership::KeyJoined } else { Membership::Owned },
            removed: false,
        });
    }
    let shown = display_names(&facts, &given.values().cloned().collect::<Vec<_>>());
    let mut out = Vec::new();
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for record in records {
        let mut record = record;
        if let Some(key) = key_of(&record) {
            seen.push(key);
            if let (Some(name), Some(old)) = (shown.get(&key), filament_peerloop::recv::store::record_label(&record).map(str::to_string)) {
                if *name != old {
                    record["recordName"] = Value::String(old);
                    filament_peerloop::recv::store::set_record_label(&mut record, name);
                }
            }
        }
        out.push(DeviceEntry { record, member_key: None });
    }
    for (key, ephemeral) in extra {
        if Some(key) == me || seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let mut record = serde_json::json!({});
        filament_peerloop::recv::store::set_record_label(&mut record, &shown.get(&key).cloned().unwrap_or_default());
        if ephemeral {
            record["ephemeral"] = Value::Bool(true);
        }
        out.push(DeviceEntry { record, member_key: Some(key) });
    }
    Ok(out)
}

#[cfg(test)]
fn project(record: &Value, store: &DeviceStore, now: u64) -> Result<DeviceAccess, CoreError> {
    project_with(
        record,
        store,
        None,
        &|_: &[u8; 32], _: &str| Verdict::refused(tunlion_access::Reason::NoGrant),
        &|_: &[u8; 32]| false,
        &|_: &[u8; 32]| Some(Standing::Outside),
        &|_: &[u8; 32]| None,
        now,
        &ProfileFacts::reduced(),
        None,
    )
    .map(access_from_policy)
}

fn project_with(
    record: &Value,
    store: &DeviceStore,
    owner: Option<[u8; 32]>,
    granted: &dyn Fn(&[u8; 32], &str) -> Verdict,
    enrolled: &dyn Fn(&[u8; 32]) -> bool,
    // What the owner's signed objects say this device is to the mesh: a cut
    // one (frozen, or removed for good) the list says so.
    // None: the access store exists and could not be read (no verdict).
    standing: &dyn Fn(&[u8; 32]) -> Option<Standing>,
    // When the engine ends this owner device's Enrol (None: no end, or none).
    enrol_end: &dyn Fn(&[u8; 32]) -> Option<u64>,
    now: u64,
    profile: &ProfileFacts,
    member_key: Option<[u8; 32]>,
) -> Result<DevicePolicy, CoreError> {
    let name = filament_peerloop::recv::store::record_label(record)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| CoreError::Config("device record has no name".into()))?;
    let cert = filament_peerloop::recv::store::record_cert(&record);
    // The key the record is about, read as every list reads it
    // (`device_listing::listed_key`): its stored key, its certificate's, else
    // the member key it is known by.
    let key = filament_peerloop::device_listing::listed_key(record, member_key);
    let key_blocked = key
        .as_ref()
        .is_some_and(|key| store.device_cert_revoked(key, filament_peerloop::access_store::now_utc_secs()));
    let standing_read = standing;
    let standing = key.as_ref().map_or(Some(Standing::Outside), |key| standing_read(key)).unwrap_or(Standing::Outside);
    let cut_word = standing.word();
    let engine_cut = cut_word.is_some();
    // The record's facts, read once (`device_verdict`), and composed with the
    // engine's verdict for each action by the one `decide`.
    let enrol_until = key.as_ref().and_then(|k| enrol_end(k));
    let facts = RecordFacts::from_record(record, cert.as_ref().map(|c| c.expires), key_blocked, engine_cut, enrol_until, now);
    let revoked = facts.revoked || facts.engine_cut;
    let revoked_source = if key_blocked || engine_cut { PolicySource::KeyBlock } else { PolicySource::Record };
    // THE section, the one the CLI lists it under: the one rule over the one
    // reading of its facts (`device_listing::section_facts`). Whose device
    // this is, is the access store's answer (a frozen owner device is still
    // the owner's); a removed one, or one whose standing was not read, is
    // not listed; a member key is not a certificate.
    let section = crate::device_section::section_of(&filament_peerloop::device_listing::section_facts(
        record,
        member_key,
        owner.is_some(),
        standing_read,
        enrolled,
    ));
    let relationship = match section {
        Some(crate::device_section::Section::Fleet) => DeviceRelationship::Fleet,
        Some(crate::device_section::Section::Ephemeral) => DeviceRelationship::Temporary,
        _ => DeviceRelationship::Paired,
    };
    // What the access engine says about this device's key for `cap` here.
    let engine_says = |capability: &str| match key.as_ref() {
        Some(k) => granted(k, capability),
        None => Verdict::refused(tunlion_access::Reason::NoGrant),
    };
    let gated = |kind: ActionKind, capability: &str, label: &str, what: &str| -> ActionPolicy {
        // A receive question is not the engine's (the receiver's gate asks
        // authenticated link facts): only the record's facts apply to it.
        let engine = if kind == ActionKind::ReceiveInbox {
            Verdict { allowed: true, reason: tunlion_access::Reason::Grant, until: None, ended: None, ended_on: None, rule: None }
        } else {
            engine_says(capability)
        };
        match decide(&facts, &engine, capability) {
            Err(Why::Revoked) | Err(Why::Cut) => {
                action(kind, AccessState::Blocked, revoked_source, "Device access is revoked on this receiver")
            }
            Err(Why::Expired) => action(kind, AccessState::Blocked, PolicySource::Record, "Device access has expired"),
            Err(Why::Denied) => action(
                kind,
                AccessState::Blocked,
                PolicySource::Denied,
                &format!("{label} is explicitly denied on this receiver"),
            ),
            Err(Why::OutsideCeiling) => action(
                kind,
                AccessState::Blocked,
                PolicySource::EnrollmentCeiling,
                &format!("The enrollment ceiling for this device does not include {capability}"),
            ),
            Err(Why::Engine(reason)) => action(
                kind,
                AccessState::Blocked,
                PolicySource::GrantStore,
                &Refusal::from_verdict(Verdict::refused(reason), what, None).reason,
            ),
            Ok(By::Ceiling) if kind == ActionKind::ReceiveInbox => action(
                kind,
                AccessState::Unknown,
                PolicySource::LinkFacts,
                "Stored relationship only; the receive gate requires authenticated link facts",
            ),
            Ok(By::Grant) if kind == ActionKind::ReceiveInbox => action(
                kind,
                AccessState::Unknown,
                PolicySource::LinkFacts,
                "Stored relationship only; the receive gate requires authenticated link facts",
            ),
            Ok(By::Ceiling) => action(
                kind,
                AccessState::Pending,
                PolicySource::EnrollmentCeiling,
                "Admitted by the invitation ceiling; delivery to the device is not confirmed",
            ),
            Ok(By::Grant) => action(
                kind,
                AccessState::Pending,
                PolicySource::GrantStore,
                "Granted on this phone; the peer has not acknowledged delivery",
            ),
        }
    };

    let send = if revoked {
        action(
            ActionKind::Send,
            AccessState::Blocked,
            revoked_source,
            "This device is revoked on this phone",
        )
    } else {
        action(
            ActionKind::Send,
            AccessState::Unknown,
            PolicySource::LinkFacts,
            "Remote receiver authorization and reachability are not observed",
        )
    };
    // When access actually ends: the earlier of the device's own end (its
    // principal deadline, or its Enrol's) and the end of the grant the engine
    // allows each action by.
    let grant_ends = [CAP_SHELL, CAP_MOUNT]
        .into_iter()
        .filter_map(|c| {
            let v = engine_says(c);
            (decide(&facts, &v, c) == Ok(By::Grant)).then_some(v.until).flatten()
        })
        .min();
    let expires_at = [facts.ends_at, grant_ends].into_iter().flatten().min();
    let receive = gated(ActionKind::ReceiveInbox, CAP_TRANSFER, "Transfer", "files");
    let terminal = if !profile.serves_terminal {
        action(
            ActionKind::Terminal,
            AccessState::Unsupported,
            PolicySource::Profile,
            "This core profile does not serve terminals",
        )
    } else {
        gated(ActionKind::Terminal, CAP_SHELL, "Terminal", "shell")
    };
    let folder = if !profile.serves_folder {
        action(
            ActionKind::Folder,
            AccessState::Unsupported,
            PolicySource::Profile,
            "This core profile does not serve folder mounts",
        )
    } else {
        gated(ActionKind::Folder, CAP_MOUNT, "Folder access", "folders")
    };

    Ok(DevicePolicy {
        name: name.into(),
        device_key: key.map(hex::encode),
        relationship,
        expires_at,
        revoked,
        cut: cut_word.map(String::from),
        presence: DevicePresence::Unknown,
        enrollment: enrollment_state(record, relationship),
        delivery: profile.delivery.clone(),
        details: crate::device_section::detail_rows(&crate::device_section::DetailFacts {
            section,
            temporary_member: member_key.is_some() && !key.as_ref().is_some_and(enrolled),
            invitation_allows: filament_peerloop::recv::store::delegated_ceiling(record).unwrap_or_default(),
            on_its_way: [&send, &receive, &terminal, &folder]
                .into_iter()
                .filter(|a| a.state == AccessState::Pending)
                .map(|a| a.action.label().to_string())
                .collect(),
            state: cut_word.map(str::to_string).or_else(|| facts.revoked.then(|| "revoked".to_string())).or_else(|| facts.expired.then(|| "expired".to_string())),
            access_ends: expires_at,
            last_change: match profile.delivery.kind {
                DeliveryKind::Pending => Some(crate::device_section::LastChange::OnItsWay),
                DeliveryKind::Delivered => Some(crate::device_section::LastChange::Delivered(profile.delivery.at)),
                DeliveryKind::NotTracked => None,
            },
            ..Default::default()
        })
        .into_iter()
        .map(|r| DetailRow { label: r.label.to_string(), value: r.value, at: r.at })
        .collect(),
        section_heading: section.map(|s| s.heading().to_string()),
        own: section.is_some_and(|s| s.is_own()),
        may_forget: section.is_some_and(|s| s.forgettable()),
        actions: vec![send, receive, terminal, folder],
    })
}

fn access_from_policy(policy: DevicePolicy) -> DeviceAccess {
    let state_of = |kind: ActionKind| policy.actions.iter().find(|a| a.action == kind).map(|a| a.state);
    let may_send = matches!(state_of(ActionKind::Send), Some(AccessState::Available | AccessState::Unknown));
    let may_shell = state_of(ActionKind::Terminal) == Some(AccessState::Available);
    DeviceAccess {
        may_send,
        may_shell,
        section_heading: policy.section_heading.unwrap_or_default(),
        own: policy.own,
        may_forget: policy.may_forget,
        name: policy.name,
        device_key: policy.device_key,
        relationship: policy.relationship,
        expires_at: policy.expires_at,
        revoked: policy.revoked,
        cut: policy.cut,
        presence: policy.presence,
        actions: policy
            .actions
            .into_iter()
            .map(|action| EffectiveAction {
                action: action.action,
                state: action.state,
                reason: action.reason,
            })
            .collect(),
    }
}

fn enrollment_state(record: &Value, relationship: DeviceRelationship) -> EnrollmentState {
    if record["ephemeral"].as_bool() == Some(true)
        || record["invitedAs"].as_str() == Some("runner")
    {
        return EnrollmentState {
            kind: EnrollmentKind::Temporary,
            ceiling: Vec::new(),
            reason: None,
        };
    }
    if let Some(kind) = record["principalKind"].as_str() {
        if kind == "delegated" {
            return EnrollmentState {
                kind: EnrollmentKind::Delegated,
                ceiling: delegated_ceiling(record),
                reason: None,
            };
        }
        return EnrollmentState {
            kind: EnrollmentKind::Unsupported,
            ceiling: Vec::new(),
            reason: Some(format!(
                "principalKind '{kind}' is not understood by this core version"
            )),
        };
    }
    let kind = match relationship {
        DeviceRelationship::Fleet => EnrollmentKind::OwnerDevice,
        DeviceRelationship::Paired => EnrollmentKind::Paired,
        DeviceRelationship::Temporary => EnrollmentKind::Temporary,
    };
    EnrollmentState { kind, ceiling: Vec::new(), reason: None }
}

/// The persisted capability ceiling of a delegated record. Empty for every
/// other record shape. A delegated record with no readable ceiling is empty,
/// which fails closed for every capability.
pub(crate) fn delegated_ceiling(record: &Value) -> Vec<String> {
    filament_peerloop::recv::store::delegated_ceiling(record).unwrap_or_default()
}

/// The record's stored caps at `now`: the `caps` list (a v1 record with no
/// `caps` reads as the transfer baseline), less any lapsed `capExpires` entry.
/// Shared with `CoreHost::device_record_grants` so the projection and the
/// gate read one source.
/// The access engine's "may this key do this here" over the store in `dir`.
/// No store, no device key, or an unreadable store: nothing is held.
fn engine_access(
    dir: &std::path::Path,
) -> (impl Fn(&[u8; 32], &str) -> Verdict, impl Fn(&[u8; 32]) -> bool, impl Fn(&[u8; 32]) -> Option<Standing>, impl Fn(&[u8; 32]) -> Option<u64>) {
    use filament_peerloop::access_store::PersistentAccessStore;
    use std::sync::Arc;
    let has_store = PersistentAccessStore::has_files(dir);
    let opened = Arc::new(has_store.then(|| PersistentAccessStore::open_shared(dir).ok()).flatten());
    // A store on disk that did not open gives no verdict (see `cut` below).
    let unread = has_store && opened.is_none();
    // Read the key only when there is a store to ask: inspection must never
    // create this device's identity.
    let self_key = opened
        .as_ref()
        .as_ref()
        .and_then(|_| crate::host::existing_device_key(filament_peerloop::recv::store::OverlayKey::in_dir(dir).path()))
        .and_then(|k| k.public_key_bytes().ok());
    let opened_for_cut = Arc::clone(&opened);
    let opened_for_end = Arc::clone(&opened);
    let self_for_cut = self_key;
    let opened_for_grants = Arc::clone(&opened);
    let grants = move |subject: &[u8; 32], capability: &str| -> Verdict {
        let (Some(ps), Some(me), Some(verb)) = (
            opened_for_grants.as_ref().as_ref(),
            self_key.as_ref(),
            filament_peerloop::access_gate::verb_of_request(capability),
        ) else {
            return Verdict::refused(tunlion_access::Reason::NoGrant);
        };
        filament_peerloop::access_gate::decide_in(
            ps.store(),
            ps.local_state(),
            me,
            subject,
            &filament_peerloop::access_gate::use_ask(verb),
            filament_id::now_secs(),
        )
    };
    // One of the owner's devices for the list: enrolled, or enrolled and
    // frozen (still the owner's; `is_owner_device_listed`).
    let enrolled = move |subject: &[u8; 32]| {
        let Some(ps) = opened.as_ref().as_ref() else {
            return false;
        };
        filament_peerloop::access_store::is_owner_device_listed(
            ps.store(),
            self_key.as_ref(),
            ps.local_state(),
            subject,
            filament_id::now_secs(),
        )
    };
    // A store on disk that did not open gives no verdict (None): nothing is
    // listed as if it were outside. No store: no opinion (Outside).
    let cut = move |subject: &[u8; 32]| {
        if unread {
            return None;
        }
        let (Some(ps), Some(me)) = (opened_for_cut.as_ref().as_ref(), self_for_cut.as_ref()) else {
            return Some(Standing::Outside);
        };
        // The one standing answer; its word is the cause a client shows.
        Some(filament_peerloop::access_store::standing_of(ps.store(), Some(me), ps.local_state(), subject, filament_id::now_secs()))
    };
    let enrol_end = move |subject: &[u8; 32]| {
        let (Some(ps), Some(me)) = (opened_for_end.as_ref().as_ref(), self_key.as_ref()) else {
            return None;
        };
        filament_peerloop::access_store::owner_enrol_end(ps.store(), Some(me), ps.local_state(), subject, filament_id::now_secs())
    };
    (grants, enrolled, cut, enrol_end)
}



#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Which link is which device is the key and nothing else: a device that
    /// carries no key is not "live" because a link elsewhere is listed under
    /// its name (two devices share names; a case differs).
    #[test]
    fn a_device_is_live_by_its_key_and_never_by_a_name() {
        let k = |b: u8| hex::encode([b; 32]);
        let reply = format!(
            r#"{{"ok":true,"links":[{{"label":"Mac","warm":true,"key":"{}"}}]}}"#,
            k(1)
        );
        let live = crate::link::live_links_from_reply(&reply);
        let device = |name: &str, key: Option<String>| DeviceAccess {
            name: name.into(),
            device_key: key,
            relationship: DeviceRelationship::Paired,
            expires_at: None,
            revoked: false,
            cut: None,
            presence: DevicePresence::Unknown,
            actions: vec![],
            may_send: false,
            may_shell: false,
            section_heading: String::new(),
            own: false,
            may_forget: false,
        };
        assert!(is_live(&device("mac", Some(k(1).to_uppercase())), &live), "its key, in any case");
        assert!(!is_live(&device("mac", Some(k(2))), &live), "a same-named device with another key");
        assert!(!is_live(&device("Mac", None), &live), "a name alone matches no link");
    }

    #[test]
    fn inspection_never_bootstraps_identity_or_claims_remote_access() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert!(core.devices().unwrap().is_empty());
        filament_peerloop::recv::store::write_devices_json(&root.path(), json!([
            {"label":"external", "secret":"must-not-cross-ffi", "caps":["shell"]},
            {"label":"worker", "ephemeral":true, "principalExpires":1},
        ]).to_string()).unwrap();
        let devices = core.devices().unwrap();
        assert_eq!(devices[0].relationship, DeviceRelationship::Paired);
        assert_eq!(devices[0].actions.iter().map(|a| a.action).collect::<Vec<_>>(),
            vec![ActionKind::Send, ActionKind::ReceiveInbox, ActionKind::Terminal, ActionKind::Folder]);
        assert_eq!(ActionKind::ReceiveInbox.to_string(), "receive-inbox");
        assert_eq!(devices[0].actions[0].state, AccessState::Unknown);
        assert_eq!(devices[0].actions[2].state, AccessState::Unsupported);
        assert_eq!(devices[1].relationship, DeviceRelationship::Temporary);
        assert_eq!(devices[1].actions[1].state, AccessState::Blocked);
        assert!(!format!("{devices:?}").contains("must-not-cross-ffi"));
        assert!(!root.path().join("access").exists());
        assert!(!root.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE).exists());
    }

    #[test]
    fn malformed_store_is_not_reported_as_an_empty_fleet() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        filament_peerloop::recv::store::write_devices_json(&root.path(), "[").unwrap();
        assert!(core.devices().is_err());
    }

    /// Whose device this is, is the access store's answer: a certificate
    /// naming the owner does not make a device the owner's.
    fn access_with(record: &Value, store: &DeviceStore, enrolled: bool, member_key: Option<[u8; 32]>) -> DeviceAccess {
        project_with(
            record,
            store,
            None,
            &|_: &[u8; 32], _: &str| Verdict::refused(tunlion_access::Reason::NoGrant),
            &move |_: &[u8; 32]| enrolled,
            &|_: &[u8; 32]| Some(Standing::Outside),
            &|_: &[u8; 32]| None,
            3,
            &ProfileFacts::reduced(),
            member_key,
        )
        .map(access_from_policy)
        .unwrap()
    }

    fn relationship_with(record: &Value, store: &DeviceStore, enrolled: bool) -> DeviceRelationship {
        access_with(record, store, enrolled, None).relationship
    }

    #[test]
    fn a_lapsed_certificate_blocks_an_invited_device_but_never_an_owner_device() {
        let root = tempfile::tempdir().unwrap();
        let store = DeviceStore::open(root.path());
        crate::owner_key::bootstrap_registry(root.path()).unwrap();
        let owner = filament_peerloop::owner_authority::load_owner_device_signer(root.path()).unwrap();
        let cert = DeviceCert::certify_with(&owner, [7; 32], 1, 1).unwrap();
        let record = json!({"label":"old-laptop", "deviceCert":cert.to_json()});
        let device = access_with(&record, &store, true, None);
        assert_eq!(device.relationship, DeviceRelationship::Fleet);
        // An owner device is not expired by a certificate lapse (its Enrol decides,
        // and owner devices may hold no certificate): the receive question stays
        // the receiver's gate's.
        assert_eq!(device.actions[1].state, AccessState::Unknown);
        assert!(device.expires_at.is_none());
        // Personal and external invitations both have delegated bounds; those
        // bounds are not a relationship classification.
        let personal = json!({"label":"personal", "deviceCert":cert.to_json(), "principalKind":"delegated", "secret":"pair"});
        assert_eq!(relationship_with(&personal, &store, true), DeviceRelationship::Fleet);
        // ...while an invited (delegated) device does expire with its certificate.
        assert_eq!(project(&personal, &store, 3).unwrap().actions[1].state, AccessState::Blocked);
        let external = json!({"label":"external", "deviceCert":cert.to_json(), "principalKind":"delegated", "invitedAs":"person", "secret":"pair"});
        assert_eq!(relationship_with(&external, &store, true), DeviceRelationship::Paired);
    }

    #[test]
    fn a_certificate_naming_the_owner_does_not_make_a_device_the_owners() {
        let root = tempfile::tempdir().unwrap();
        let store = DeviceStore::open(root.path());
        crate::owner_key::bootstrap_registry(root.path()).unwrap();
        let owner = filament_peerloop::owner_authority::load_owner_device_signer(root.path()).unwrap();
        let cert = DeviceCert::certify_with(&owner, [7; 32], 1, 1).unwrap();
        let certified = json!({"label":"laptop", "deviceCert":cert.to_json(), "secret":"pair"});
        // The owner signed its certificate and the store never enrolled it.
        assert_eq!(relationship_with(&certified, &store, false), DeviceRelationship::Paired);
        // The store enrolled it: it is the owner's.
        assert_eq!(relationship_with(&certified, &store, true), DeviceRelationship::Fleet);
        // A key the owner enrolled with no certificate at all is the owner's too.
        let keyed = json!({"label":"keyless", "secret":"pair"});
        assert_eq!(access_with(&keyed, &store, true, Some([9; 32])).relationship, DeviceRelationship::Fleet);
        assert_eq!(access_with(&keyed, &store, false, Some([9; 32])).relationship, DeviceRelationship::Paired);
    }

    #[test]
    fn a_served_grant_is_pending_not_working_access() {
        let root = tempfile::tempdir().unwrap();
        let store = DeviceStore::open(root.path());
        let record = json!({"label":"alpha", "secret":"s".repeat(64), "deviceCert": {
            "devicePub": hex::encode([7u8; 32]), "userPub": hex::encode([8u8; 32]),
            "expires": u64::MAX, "issued": 1, "sig": hex::encode([0u8; 64]),
        }});
        let profile = ProfileFacts {
            serves_terminal: true,
            serves_folder: false,
            delivery: DeliveryState { kind: DeliveryKind::NotTracked, at: None },
        };
        // The access engine allows this key a shell here.
        let granted = |k: &[u8; 32], c: &str| {
            if *k == [7u8; 32] && c == "shell" {
                Verdict { allowed: true, reason: tunlion_access::Reason::Grant, until: None, ended: None, ended_on: None, rule: None }
            } else {
                Verdict::refused(tunlion_access::Reason::NoGrant)
            }
        };
        let policy = project_with(&record, &store, None, &granted, &|_: &[u8; 32]| false, &|_: &[u8; 32]| Some(Standing::Outside), &|_: &[u8; 32]| None, 10, &profile, None).unwrap();
        let terminal = &policy.actions[2];
        assert_eq!(terminal.action, ActionKind::Terminal);
        assert_eq!(terminal.state, AccessState::Pending);
        assert_eq!(terminal.source, PolicySource::GrantStore);
        assert_ne!(terminal.state, AccessState::Available);
        assert!(terminal.reason.contains("not acknowledged"));
        // Folder is not served, so its grant state stays out of the way.
        assert_eq!(policy.actions[3].state, AccessState::Unsupported);
    }

    #[test]
    fn a_delegated_ceiling_is_reported_and_blocks_uncovered_receive() {
        let root = tempfile::tempdir().unwrap();
        let store = DeviceStore::open(root.path());
        let record = json!({
            "label":"guest",
            "secret":"s".repeat(64),
            "principalKind":"delegated",
            "principalCeiling":["shell"],
            "principalExpires":50,
        });
        let policy = project_with(
            &record,
            &store,
            None,
            &|_: &[u8; 32], _: &str| Verdict::refused(tunlion_access::Reason::NoGrant),
            &|_: &[u8; 32]| false,
            &|_: &[u8; 32]| Some(Standing::Outside),
            &|_: &[u8; 32]| None,
            10,
            &ProfileFacts::reduced(),
            None,
        )
        .unwrap();
        assert_eq!(
            policy.enrollment,
            EnrollmentState {
                kind: EnrollmentKind::Delegated,
                ceiling: vec!["shell".to_string()],
                reason: None,
            }
        );
        assert_eq!(policy.actions[1].state, AccessState::Blocked);
        assert_eq!(policy.actions[1].source, PolicySource::EnrollmentCeiling);
        assert_eq!(policy.delivery.kind, DeliveryKind::NotTracked);
    }

    /// The list said "Admitted by the invitation ceiling" for a delegated
    /// device whose ceiling covers shell even while the engine refused it (lockdown,
    /// a `never`, a freeze). The engine's ending reasons win now, in the engine's
    /// words; a missing grant is still no refusal for an invited device.
    #[test]
    fn a_delegated_device_the_engine_refuses_outright_is_not_pending() {
        let root = tempfile::tempdir().unwrap();
        let store = DeviceStore::open(root.path());
        let record = json!({
            "label":"guest",
            "secret":"s".repeat(64),
            "principalKind":"delegated",
            "principalCeiling":["shell","mount"],
            "principalExpires": 1_000_000u64,
        });
        let serving = ProfileFacts { serves_terminal: true, serves_folder: true, ..ProfileFacts::reduced() };
        let with = |reason: tunlion_access::Reason| {
            project_with(
                &record,
                &store,
                None,
                &move |_: &[u8; 32], _: &str| Verdict::refused(reason),
                &|_: &[u8; 32]| false,
                &|_: &[u8; 32]| Some(Standing::Outside),
                &|_: &[u8; 32]| None,
                10,
                &serving,
                Some([7u8; 32]),
            )
            .unwrap()
        };
        let locked = with(tunlion_access::Reason::Lockdown);
        assert_eq!(locked.actions[2].state, AccessState::Blocked, "{:?}", locked.actions[2]);
        assert!(locked.actions[2].reason.to_lowercase().contains("lockdown"), "{}", locked.actions[2].reason);
        let no_grant = with(tunlion_access::Reason::NoGrant);
        assert_eq!(no_grant.actions[2].state, AccessState::Pending, "admitted by the ceiling, not a grant");
        assert_eq!(no_grant.actions[2].source, PolicySource::EnrollmentCeiling);
    }

    #[test]
    fn a_key_blocked_record_reports_the_key_block_source() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        let now = filament_id::now_secs();
        let cert = DeviceCert {
            device_pub: [9; 32],
            user_pub: [8; 32],
            expires: now + 10_000,
            issued: 0,
            sig: [0; 64],
        };
        filament_peerloop::recv::store::write_devices_json(&root.path(), json!([{"label":"beta", "secret":"s".repeat(64), "deviceCert":cert.to_json()}]).to_string())
        .unwrap();
        std::fs::write(
            root.path().join(filament_peerloop::recv::store::KEY_REVOCATIONS_FILE),
            json!([{
                "devicePub": hex::encode(cert.device_pub),
                "certExpires": now + 1_000,
                "label": "beta",
                "revokedAt": now,
            }])
            .to_string(),
        )
        .unwrap();
        let policy = core.device_policy("beta").unwrap();
        assert!(policy.revoked);
        assert_eq!(policy.actions[1].source, PolicySource::KeyBlock);
        assert_eq!(policy.actions[1].state, AccessState::Blocked);
    }

    #[test]
    fn an_unknown_name_is_not_a_device_policy() {
        let root = tempfile::tempdir().unwrap();
        let core = Core::open(root.path()).unwrap();
        assert!(matches!(core.device_policy("ghost"), Err(CoreError::Usage(_))));
    }

    /// The Pixel showed two of its four devices: members the owner enrolled
    /// that no record on this phone holds were missing from the list. The
    /// list is the access engine's, under the names the owner signed.
    #[test]
    fn the_list_holds_every_enrolled_member_under_its_signed_name() {
        use tunlion_objects::{CredKind, Credential, Object, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let dir = tempfile::tempdir().unwrap();
        let me = filament_peerloop::recv::store::OverlayKey::new(
            dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE),
        )
        .public_key_bytes()
        .unwrap();
        let (dovm, build1) = ([0xd0u8; 32], [0xb1u8; 32]);
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(dir.path()).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        for o in [
            Object::Genesis { cred },
            Object::Mesh { window: 7 * 24 * 3600, until: None },
            Object::Enrol { device: me, until: None, name: Some("pixel".into()) },
            Object::Enrol { device: dovm, until: None, name: Some("dovm".into()) },
            Object::Enrol { device: build1, until: None, name: None },
            Object::Rename { device: build1, name: "peer-one".into(), at: filament_peerloop::access_store::now_utc_secs() },
        ] {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        ps.record_heard(filament_peerloop::access_store::now_utc_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
        drop(ps);
        // This phone also holds a pairing record for build1 under the name it joined with.
        let cert = DeviceCert { device_pub: build1, user_pub: [1; 32], expires: u64::MAX / 2, issued: 1, sig: [0; 64] };
        filament_peerloop::recv::store::write_devices_json(
            dir.path(),
            json!([{"label": "build-1", "deviceCert": cert.to_json()}]).to_string(),
        )
        .unwrap();
        let core = Core::open(dir.path()).unwrap();
        let list = core.devices().unwrap();
        // The signed rename wins over the pairing record's name, and the device is one row.
        assert!(list.iter().any(|d| d.name == "peer-one"), "{:?}", list.iter().map(|d| &d.name).collect::<Vec<_>>());
        assert!(!list.iter().any(|d| d.name == "build-1"));
        let mut names: Vec<&str> = list.iter().map(|d| d.name.as_str()).collect();
        names.sort();
        assert_eq!(list.len(), 2, "this device is not its own row: {names:?}");
        assert!(names.contains(&"dovm"), "{names:?}");
        // Every member here carries a signed name (build1's is the rename above),
        // so the list shows exactly those: the key name is shown only for a
        // member the owner signed no name (one rule, `device_name::display_names`).
        assert_eq!(names, vec!["dovm", "peer-one"], "{names:?}");
        assert!(list.iter().all(|d| d.relationship == DeviceRelationship::Fleet), "{list:?}");
        assert!(list.iter().all(|d| d.device_key.is_some()));
        let policy = core.device_policy("dovm").unwrap();
        assert_eq!(policy.device_key.as_deref(), Some(hex::encode(dovm).as_str()));
        // The device goes by the name its owner signed, not a local one, in
        // every answer the core gives: the listing's, and the name it sends,
        // joins and redeems under (`own_device_name`), even over a proposal.
        DeviceStore::open(dir.path()).set_device_name("my-phone").unwrap();
        assert_eq!(core.device_name().as_deref(), Some("pixel"));
        assert_eq!(Core::own_device_name(dir.path()), "pixel", "the core named itself apart from the signed name");
        // One count, from the same list: no engine runs, so presence is unknown, not zero.
        let counts = core.device_counts().unwrap();
        assert_eq!((counts.total, counts.online), (2, None));
        // A member no record holds resolves through the same list and is refused
        // with the reason: only the owner's key removes it.
        match core.forget_device("dovm") {
            Err(CoreError::Usage(m)) => assert!(m.contains("owner") && m.contains("dovm"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    /// A joined spoke holds a certified sibling's record before its synced
    /// store enrols that sibling. Until the enrolment arrives the sibling is
    /// the pairing it was (not one of the owner's devices); once the store
    /// holds the `Enrol` it reads Fleet, with no change to the record. The
    /// enrolment reaching a spoke is the sync's work (dst_l3
    /// `an_announce_before_membership_is_judged_again_and_a_removed_device_never_routes`
    /// runs it through the simulator); this is the label reading it.
    #[test]
    fn a_certified_sibling_reads_fleet_once_the_synced_store_enrols_it() {
        use tunlion_objects::{CredKind, Credential, Object, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let dir = tempfile::tempdir().unwrap();
        let me = filament_peerloop::recv::store::OverlayKey::new(
            dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE),
        )
        .public_key_bytes()
        .unwrap();
        let sibling = [0x5bu8; 32];
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let insert = |objects: Vec<Object>| {
            let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(dir.path()).unwrap();
            for o in objects {
                ps.insert_signed(&by_owner(o)).unwrap();
            }
            ps.record_heard(filament_peerloop::access_store::now_utc_secs()).unwrap();
        };
        {
            let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(dir.path()).unwrap();
            ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        }
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        insert(vec![
            Object::Genesis { cred },
            Object::Mesh { window: 7 * 24 * 3600, until: None },
            Object::Enrol { device: me, until: None, name: Some("spoke".into()) },
        ]);
        {
            let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(dir.path()).unwrap();
            ps.mark_setup_complete_and_activate(&me).unwrap();
        }
        // The spoke holds the sibling's record and the owner's certificate on it.
        let cert = DeviceCert { device_pub: sibling, user_pub: [1; 32], expires: u64::MAX / 2, issued: 1, sig: [0; 64] };
        DeviceStore::open(dir.path())
            .with_devices_mut(|records| {
                records.push(json!({"label": "sibling", "secret": "pair", "deviceKey": hex::encode(sibling), "deviceCert": cert.to_json()}));
                Ok(())
            })
            .unwrap();
        let core = Core::open(dir.path()).unwrap();
        let key = hex::encode(sibling);
        let relationship = |core: &Core| {
            core.devices()
                .unwrap()
                .into_iter()
                .find(|d| d.device_key.as_deref() == Some(key.as_str()))
                .map(|d| d.relationship)
        };
        // Before the sync: certified, not enrolled, so not the owner's device.
        assert_eq!(relationship(&core), Some(DeviceRelationship::Paired));
        // The sync brings the enrolment into the store.
        insert(vec![Object::Enrol { device: sibling, until: None, name: Some("sibling".into()) }]);
        assert_eq!(relationship(&core), Some(DeviceRelationship::Fleet));
    }

    /// An owner's Freeze cuts a device in the access engine; the list says
    /// "revoked" for it whatever kind of row it is (here a legacy pairing
    /// record no Enrol names), so no client shows a cut device as fine.
    #[test]
    fn a_frozen_device_is_listed_as_revoked_even_when_only_a_pairing_record_holds_it() {
        listed_cut_by(|device| tunlion_objects::Object::Freeze { device }, "frozen");
    }

    /// Removal forgets: once the owner's Remove of a device applies here, its
    /// record goes and the list holds no row for it, not a paired one, not
    /// an unknown one; it has no page.
    #[test]
    fn a_removed_device_is_not_listed() {
        let (dir, core, mut ps, by_owner, legacy) = cut_fixture(false);
        assert_eq!(core.devices().unwrap().len(), 1);
        ps.insert_signed(&by_owner(tunlion_objects::Object::Remove { device: legacy })).unwrap();
        drop(ps);
        assert!(core.devices().unwrap().is_empty(), "a removed device is listed");
        assert!(core.device_policy("build-1").is_err(), "a removed device has a page");
        drop(dir);
    }

    /// The phone reads a record as the CLI does (`device_listing`): a removed
    /// device's record with no certificate, only its stored key, is not
    /// listed (it was filed under Needs review, with Forget); and a store on
    /// disk that does not open lists nothing as if it were outside.
    #[test]
    fn a_certless_removed_record_and_an_unread_store_list_nothing() {
        let (dir, core, mut ps, by_owner, legacy) = cut_fixture(false);
        ps.insert_signed(&by_owner(tunlion_objects::Object::Remove { device: legacy })).unwrap();
        drop(ps);
        // A record left by another writer: its stored key, no certificate.
        filament_peerloop::recv::store::write_devices_json(
            dir.path(),
            json!([{"label": "win-test", "secret": "s", "deviceKey": hex::encode(legacy)}]).to_string(),
        )
        .unwrap();
        assert!(core.devices().unwrap().is_empty(), "a removed device's certless record is listed");
        // The store is on disk and does not open: no verdict, nothing listed.
        let (dir, core, ps, _, _) = cut_fixture(false);
        drop(ps);
        let log = dir.path().join("access").join("objects.log");
        assert!(log.exists(), "the fixture's object log is at {}", log.display());
        std::fs::write(&log, b"not an object log").unwrap();
        assert!(core.devices().map(|l| l.is_empty()).unwrap_or(true), "a device was listed on a store nobody could read");
    }

    /// A frozen device of the owner's stays one of the owner's (never Paired),
    /// its Details saying frozen; enrolled by a code (its Enrol) and read on
    /// the owner's device.
    #[test]
    fn a_frozen_owner_device_stays_yours() {
        let (dir, core, mut ps, by_owner, legacy) = cut_fixture(true);
        let before = core.devices().unwrap();
        assert_eq!((before[0].relationship, before[0].own), (DeviceRelationship::Fleet, true), "{before:?}");
        ps.insert_signed(&by_owner(tunlion_objects::Object::Freeze { device: legacy })).unwrap();
        drop(ps);
        let list = core.devices().unwrap();
        assert_eq!((list[0].relationship, list[0].own, list[0].section_heading.as_str()), (DeviceRelationship::Fleet, true, "Your devices"), "{list:?}");
        assert!(list[0].revoked && list[0].cut.as_deref() == Some("frozen"), "{list:?}");
        let page = core.device_policy("build-1").unwrap();
        assert!(page.details.iter().any(|r| r.label == "State" && r.value == "Frozen by your owner"), "{:?}", page.details);
        assert!(page.details.iter().all(|r| !r.value.to_lowercase().contains("unknown")), "{:?}", page.details);
        drop(dir);
    }

    /// An owner store holding this device and `build-1` (a record whose
    /// certificate names `legacy`), enrolled by the owner when `enrolled`.
    #[allow(clippy::type_complexity)]
    fn cut_fixture(
        enrolled: bool,
    ) -> (
        tempfile::TempDir,
        Core,
        filament_peerloop::access_store::PersistentAccessStore,
        Box<dyn Fn(tunlion_objects::Object) -> tunlion_objects::Signed>,
        [u8; 32],
    ) {
        use tunlion_objects::{CredKind, Credential, Object, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let dir = tempfile::tempdir().unwrap();
        let me = filament_peerloop::recv::store::OverlayKey::new(dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE))
            .public_key_bytes()
            .unwrap();
        let legacy = [0xb1u8; 32];
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let signer_pk = pk.clone();
        let by_owner: Box<dyn Fn(Object) -> Signed> = Box::new(move |o: Object| Signed::sign(o, signer_pk.clone(), |m| sk.sign(m).to_vec()));
        let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(dir.path()).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        let mut objs = vec![
            Object::Genesis { cred },
            Object::Mesh { window: 7 * 24 * 3600, until: None },
            Object::Enrol { device: me, until: None, name: Some("pixel".into()) },
        ];
        if enrolled {
            objs.push(Object::Enrol { device: legacy, until: None, name: Some("build-1".into()) });
        }
        for o in objs {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        ps.record_heard(filament_peerloop::access_store::now_utc_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
        let cert = DeviceCert { device_pub: legacy, user_pub: [1; 32], expires: u64::MAX / 2, issued: 1, sig: [0; 64] };
        filament_peerloop::recv::store::write_devices_json(dir.path(), json!([{"label": "build-1", "deviceCert": cert.to_json()}]).to_string())
            .unwrap();
        let core = Core::open(dir.path()).unwrap();
        (dir, core, ps, by_owner, legacy)
    }

    fn listed_cut_by(cut_object: impl Fn([u8; 32]) -> tunlion_objects::Object, word: &str) {
        use tunlion_objects::{CredKind, Credential, Object, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let dir = tempfile::tempdir().unwrap();
        let me = filament_peerloop::recv::store::OverlayKey::new(
            dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE),
        )
        .public_key_bytes()
        .unwrap();
        let legacy = [0xb1u8; 32];
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(dir.path()).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        for o in [
            Object::Genesis { cred },
            Object::Mesh { window: 7 * 24 * 3600, until: None },
            Object::Enrol { device: me, until: None, name: Some("pixel".into()) },
        ] {
            ps.insert_signed(&by_owner(o)).unwrap();
        }
        ps.record_heard(filament_peerloop::access_store::now_utc_secs()).unwrap();
        ps.mark_setup_complete_and_activate(&me).unwrap();
        let cert = DeviceCert { device_pub: legacy, user_pub: [1; 32], expires: u64::MAX / 2, issued: 1, sig: [0; 64] };
        filament_peerloop::recv::store::write_devices_json(
            dir.path(),
            json!([{"label": "build-1", "deviceCert": cert.to_json()}]).to_string(),
        )
        .unwrap();
        let core = Core::open(dir.path()).unwrap();
        assert!(!core.devices().unwrap()[0].revoked, "not frozen yet");
        ps.insert_signed(&by_owner(cut_object(legacy))).unwrap();
        drop(ps);
        let list = core.devices().unwrap();
        assert!(list[0].revoked, "the engine cut it, the list says so: {:?}", list[0]);
        assert!(core.device_policy("build-1").unwrap().revoked);
        // The cause is the owner's word for it (`Standing::word`), never a client's.
        assert_eq!(list[0].cut.as_deref(), Some(word), "{:?}", list[0]);
        assert_eq!(core.device_policy("build-1").unwrap().cut.as_deref(), Some(word));
    }

}
