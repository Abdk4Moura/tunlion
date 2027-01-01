//! Device names: one spelling rule, and a forgiving lookup.
//!
//! The hostname default already goes through `device_name::host_label` (lowercase,
//! `[a-z0-9-]`, everything else to `-`, dashes collapsed and trimmed), so it
//! works as a DNS label (`<name>.<mesh name>`). A name the person TYPES (`add "home box"`,
//! `--name`, `devices rename`) used to keep its spaces, which made a name that
//! could never be a mesh label and could only be typed back with quotes. Every
//! user-supplied name now takes the same rule, and the person is told the final
//! name when it changed.
//!
//! Lookups are forgiving the other way round: an exact match first, else a
//! match after normalizing and ignoring dashes and case (`homebox`, `HomeBox` and
//! `"home box"` all find `home-box`), but only when exactly ONE device matches. Two
//! candidates is a question for the person, never a guess, so it is refused
//! with the list and the unknown-device exit code.

use crate::cli_def::{Cmd, DevicesAction};
use crate::ui;
use anyhow::Result;


pub(crate) use filament_peerloop::device_name::{match_key, resolve, Resolution};

/// The refusal for an ambiguous name. Pure.
pub(crate) fn ambiguous_msg(input: &str, hits: &[String]) -> String {
    format!(
        "no device named '{input}' exactly, and several devices match it: {}. Use the exact name\n  tunlion devices   to see them",
        hits.join(", ")
    )
}

pub(crate) use filament_peerloop::device_name::Known;

/// The access store's members through a join key, other than this device;
/// empty when this device holds no access store.
pub(crate) fn key_members_here() -> Vec<filament_peerloop::authkey_access::KeyMember> {
    use filament_peerloop::access_store::PersistentAccessStore;
    if let Some(view) = crate::daemon_view::get() {
        return view.key_members.clone();
    }
    if let Some(members) = crate::listing_snapshot::key_members_but_me(crate::identity::now_secs()) {
        return members;
    }
    let me = crate::overlay::existing_pubkey_bytes();
    crate::access_book::read_active(|ps| {
        let mut members = filament_peerloop::authkey_access::key_members(
            ps.store(),
            me.as_ref(),
            ps.local_state(),
            crate::identity::now_secs(),
        );
        members.retain(|m| Some(m.device) != me);
        members
    })
    .unwrap_or_default()
}

/// The owner's devices by the access store's signed `Enrol`s, other than
/// this device, listed only when this device is one of them itself (a
/// temporary member is not shown the owner's devices as its own). Empty when
/// this device holds no active access store.
pub(crate) fn enrolled_members_here() -> Vec<[u8; 32]> {
    use filament_peerloop::access_store::{is_owner_enrolled, owner_enrolled_devices, PersistentAccessStore};
    if let Some(view) = crate::daemon_view::get() {
        return view.enrolled_members.clone();
    }
    let now = crate::identity::now_secs();
    // A look never makes this device's key: no key, no owner devices to list.
    let Some(me) = crate::overlay::existing_pubkey_bytes() else { return Vec::new() };
    let read = |ps: &PersistentAccessStore| {
        if !is_owner_enrolled(ps.store(), Some(&me), ps.local_state(), &me, now) {
            return Vec::new();
        }
        let mut all = owner_enrolled_devices(ps.store(), Some(&me), ps.local_state(), now);
        all.retain(|d| *d != me);
        all
    };
    if let Some(got) = crate::listing_snapshot::with_active_access(read) {
        return got.unwrap_or_default();
    }
    crate::access_book::read_active(read).unwrap_or_default()
}

/// What the owner's signed objects say `key` is to this mesh ([`Standing`]):
/// the one membership answer every surface reads (the listing's `state`, the
/// refusal an initiator prints before it dials). `Outside` when this device
/// holds no access store: it has no opinion. `None` when it holds one that
/// did not open: no verdict, so a listing never reads it as outside
/// (`device_listing::section_facts` lists nothing on it).
pub(crate) fn standing_read_here(key: &[u8; 32]) -> Option<filament_peerloop::access_store::Standing> {
    use filament_peerloop::access_store::{standing_of, PersistentAccessStore, Standing};
    if let Some(view) = crate::daemon_view::get() {
        return Some(view.standing(key));
    }
    if !PersistentAccessStore::exists(&crate::settings::config_dir()) {
        return Some(Standing::Outside);
    }
    let now = crate::identity::now_secs();
    let me = crate::overlay::existing_pubkey_bytes();
    let read = |ps: &PersistentAccessStore| standing_of(ps.store(), me.as_ref(), ps.local_state(), key, now);
    if let Some(got) = crate::listing_snapshot::with_active_access(read) {
        return got;
    }
    crate::access_book::read_active(read)
}

/// [`standing_read_here`] for a refusal or a state word: an access store
/// that did not open says nothing (`Outside`), as the state gate refuses
/// such a store before any command runs. A listing reads
/// [`standing_read_here`], never this.
pub(crate) fn standing_here(key: &[u8; 32]) -> filament_peerloop::access_store::Standing {
    standing_read_here(key).unwrap_or(filament_peerloop::access_store::Standing::Outside)
}

/// Is the device `key` one of this device's own owner's devices: enrolled with
/// owner proof and not cut, by the access store ([`GossipPeerScope::OwnerEnrolled`]),
/// whatever certificate or pairing record it does or does not carry. `false`
/// when this device holds no access store: it has no opinion.
pub(crate) fn owner_device_here(key: &[u8; 32]) -> bool {
    use filament_peerloop::access_store::{classify_peer_scope, GossipPeerScope, PersistentAccessStore};
    let now = crate::identity::now_secs();
    let me = crate::overlay::existing_pubkey_bytes();
    let read = |ps: &PersistentAccessStore| {
        classify_peer_scope(ps.store(), me.as_ref(), ps.local_state(), key, now) == GossipPeerScope::OwnerEnrolled
    };
    if let Some(got) = crate::listing_snapshot::with_active_access(read) {
        return got.unwrap_or(false);
    }
    crate::access_book::read_active(read).unwrap_or(false)
}

/// Is the device `key` one of the owner's devices for a LISTING: enrolled,
/// or enrolled and frozen (`access_store::is_owner_device_listed`). The fact
/// `device_view::record_section` files a device by. `false` when this device
/// holds no access store.
pub(crate) fn owner_device_listed_here(key: &[u8; 32]) -> bool {
    use filament_peerloop::access_store::{is_owner_device_listed, PersistentAccessStore};
    let now = crate::identity::now_secs();
    let me = crate::overlay::existing_pubkey_bytes();
    let read = |ps: &PersistentAccessStore| is_owner_device_listed(ps.store(), me.as_ref(), ps.local_state(), key, now);
    if let Some(got) = crate::listing_snapshot::with_active_access(read) {
        return got.unwrap_or(false);
    }
    crate::access_book::read_active(read).unwrap_or(false)
}

/// The key of the device a person calls `name` (as the CLI resolves names: the
/// paired name, the owner's given name, a key name).
pub(crate) fn key_called(name: &str) -> Option<[u8; 32]> {
    key_named(&known_devices(), &given_names_here(), name)
}

/// [`owner_device_here`] for the device a person calls `name`.
pub(crate) fn owner_device_named(name: &str) -> bool {
    key_called(name).is_some_and(|key| owner_device_here(&key))
}

/// How a picker labels a device: the word of the section `devices` files it
/// under (`Section::picker_word`, by `device_view::record_section`), so the
/// picker and the list never disagree. Empty for a device no list shows.
pub(crate) fn device_relation(name: &str) -> &'static str {
    let records = crate::devices_store::store().devices_records();
    let record = record_in(&records, &DeviceAddr::new(name));
    crate::device_view::record_section(record.unwrap_or(&serde_json::Value::Null), key_called(name)).map_or("", |s| s.picker_word())
}

/// The refusal for a command aimed at a device the owner removed or froze, in
/// the cause's own words, before anything is dialled: the device would answer
/// "not granted" about a mesh it no longer belongs to. None for any other
/// standing. Pure.
pub(crate) fn standing_refusal(name: &str, standing: filament_peerloop::access_store::Standing) -> Option<String> {
    standing.said_of(name)
}

/// Why an invitation cannot be made under `name`: a device of this mesh
/// already goes by it, so the new device would share its name. Says how the
/// device is in (a group key, or the owner's own) and the way forward. Pure.
pub(crate) fn name_in_use_by_a_member(name: &str, by_owner_key: bool) -> String {
    if by_owner_key {
        format!("{name} is already one of your devices; give the new device another name")
    } else {
        format!(
            "{name} is already in your mesh through a group key; to make it your device, run `tunlion add --for device` here and `tunlion join <code>` on {name}"
        )
    }
}

/// What the daemon's held links add to the known devices: a device that
/// joined with a group key has no owner-given name, so the name it goes by is
/// the one it announced on its link. Read by the one resolver, [`key_named`].
fn warm_link_known(warm: Option<&serde_json::Value>) -> Vec<Known> {
    warm.map(|w| filament_peerloop::warm_view::WarmView::parse(w).as_known()).unwrap_or_default()
}

/// [`name_in_use_by_a_member`] for `name` typed on the command line: Some when
/// it names a device in good standing here, whether the owner named it or only
/// its link does (`warm` is the daemon's `list-warm`). A removed or frozen
/// device keeps its name but is not a member, so a replacement may be named
/// so (the owner's rename rule makes the names distinct).
pub(crate) fn member_named_refusal(name: &str, warm: Option<&serde_json::Value>) -> Option<String> {
    use filament_peerloop::access_store::Standing;
    let given = given_names_here();
    let mut known = known_devices();
    known.extend(warm_link_known(warm));
    let key = key_named(&known, &given, name)?;
    // A member in good standing: the owner's own device, or one that joined
    // with a group key (its standing reads Outside: no owner enrolment).
    let member = !standing_here(&key).is_cut()
        && member_keys_here().contains(&key);
    member.then(|| name_in_use_by_a_member(name, given.contains_key(&key)))
}

/// What THIS device says of its own standing when the owner cut it: the same
/// sentence every verb says of any removed or frozen device, with "this
/// device" as the subject. `status`, `devices` and the refusals all read it.
/// None while it is in good standing (or outside any mesh). Pure.
pub(crate) fn own_standing_sentence(standing: filament_peerloop::access_store::Standing) -> Option<String> {
    standing_refusal("this device", standing)
}

/// This device's own standing, read from its access store. None when it has
/// no device key yet.
pub(crate) fn own_standing_state_here() -> Option<filament_peerloop::access_store::Standing> {
    crate::overlay::existing_pubkey_bytes().map(|me| standing_here(&me))
}

/// [`own_standing_sentence`] for this device now, from its own store.
pub(crate) fn own_standing_here() -> Option<(&'static str, String)> {
    use filament_peerloop::access_store::Standing;
    let standing = own_standing_state_here()?;
    let state = standing.word()?;
    own_standing_sentence(standing).map(|text| (state, text))
}

/// [`standing_refusal`] for a device named on the command line, by the key its
/// name resolves to. None when the name is no known device or it is in good
/// standing.
pub(crate) fn named_standing_refusal(name: &str) -> Option<String> {
    let known = known_devices();
    let key = key_named(&known, &given_names_here(), name)?;
    standing_refusal(name, standing_here(&key))
}

/// The names the owner gave their devices, by key, read from the owner-signed
/// `Enrol` and `Rename` objects ([`filament_peerloop::access_store::owner_given_names`]):
/// the same on every device, whether or not the device is online. Empty when
/// this device holds no access store. The one reader: the listing, every verb
/// that takes a device, and the owner commands that sign all ask here; a name
/// a device announces about itself over a link is never one.
pub(crate) fn given_names_here() -> std::collections::HashMap<[u8; 32], String> {
    use filament_peerloop::access_store::{owner_given_names, PersistentAccessStore};
    if let Some(view) = crate::daemon_view::get() {
        return view.given_names.clone();
    }
    let now = crate::identity::now_secs();
    let me = crate::overlay::existing_pubkey_bytes();
    let read = |ps: &PersistentAccessStore| -> std::collections::HashMap<[u8; 32], String> {
        owner_given_names(ps.store(), me.as_ref(), ps.local_state(), now).into_iter().collect()
    };
    if let Some(got) = crate::listing_snapshot::with_active_access(read) {
        return got.unwrap_or_default();
    }
    crate::access_book::read_active(read).unwrap_or_default()
}

/// Of `enrolled`, the ones no row lists yet: no record holds their key (as
/// `deviceCert.devicePub`) and no record's row resolved to it (`listed`: the
/// key each record's row is about, a certless pairing's included). A device
/// is its key, so one device is one row. Pure.
pub(crate) fn enrolled_unlisted(enrolled: &[[u8; 32]], records: &[serde_json::Value], listed: &[[u8; 32]]) -> Vec<[u8; 32]> {
    enrolled
        .iter()
        .filter(|d| {
            let hex = hex::encode(d);
            !listed.contains(d) && !records.iter().any(|r| filament_peerloop::recv::store::record_key_hex(r) == Some(hex.as_str()))
        })
        .copied()
        .collect()
}

/// Every device this machine knows, from `records` (the device store), the
/// names of paired devices and the key members.
/// A key member with a record is known once, by the record's name. Pure.
pub(crate) fn known_from(
    records: &[serde_json::Value],
    paired: &[String],
    key_members: &[[u8; 32]],
) -> Vec<Known> {
    let mut known: Vec<Known> = records
        .iter()
        .filter_map(|r| {
            let name = filament_peerloop::recv::store::record_label(&r)?.to_string();
            Some(Known { name, key: record_key(r), addr: None, is_self: false })
        })
        .collect();
    for n in paired {
        if !known.iter().any(|k| &k.name == n) {
            known.push(Known::named(n));
        }
    }
    for key in key_members {
        if !known.iter().any(|k| k.key.as_ref() == Some(key)) {
            known.push(Known { name: filament_peerloop::device_ref::DeviceRef::for_key(key, None).key_name, key: Some(*key), addr: None, is_self: false });
        }
    }
    addressed_by_key(known)
}

/// A request names the device by its KEY, whatever name it is shown by: two
/// devices can go by one name (a reset device and its replacement), a key
/// never repeats. Pure.
pub(crate) fn addressed_by_key(mut known: Vec<Known>) -> Vec<Known> {
    for k in &mut known {
        if let Some(key) = k.key {
            let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
            if k.name != key_name {
                k.addr = Some(key_name);
            }
        }
    }
    known
}

/// The names a NEW name must not take: the given names minus those of devices
/// the owner removed (a removed key releases its name; a frozen one keeps it
/// taken). [`filament_peerloop::access_store::owner_taken_names`]. Display and
/// lookup keep reading [`given_names_here`].
pub(crate) fn taken_names_here() -> std::collections::HashMap<[u8; 32], String> {
    use filament_peerloop::access_store::{owner_taken_names, PersistentAccessStore};
    let now = crate::identity::now_secs();
    let me = crate::overlay::existing_pubkey_bytes();
    let read = |ps: &PersistentAccessStore| -> std::collections::HashMap<[u8; 32], String> {
        owner_taken_names(ps.store(), me.as_ref(), ps.local_state(), now).into_iter().collect()
    };
    let mut taken = match crate::listing_snapshot::with_active_access(read) {
        Some(got) => got.unwrap_or_default(),
        None => crate::access_book::read_active(read).unwrap_or_default(),
    };
    // A pairing record bound to a key holds its label for that key: a new
    // device (a reset one re-joining under its old name included) is named
    // apart from it, or its record would collide with the old key's. A
    // removed device's record holds none, as its signed name does not
    // (`record_held_name`).
    let store = crate::devices_store::store();
    if let Ok(records) = store.devices_snapshot() {
        let removed = store.removed_record_keys_where(now, |_| true);
        add_record_names(&mut taken, &records, &removed);
    }
    taken
}

/// Before a device is recorded under `name`: the leftover record of a
/// removed device that still goes by it is dropped, as it holds no name
/// ([`filament_peerloop::recv::store::record_held_name`]). The record is
/// found by its address ([`record_in`]) and dropped by its key. Without this
/// the new device's pair secret was written onto the removed device's record
/// and binding its own key to it was refused.
pub(crate) fn release_removed_name(name: &str) -> anyhow::Result<()> {
    let store = crate::devices_store::store();
    let records = store.devices_snapshot()?;
    let Some(key) = record_in(&records, &DeviceAddr::new(name)).and_then(record_key) else { return Ok(()) };
    store.devices_release_removed(&key, crate::identity::now_secs())?;
    Ok(())
}

/// Add the name every record holds ([`filament_peerloop::recv::store::record_held_name`]),
/// under the key it is bound to, to `taken`; a key the access store already
/// names keeps that name, and a key in `removed` holds none. Pure.
pub(crate) fn add_record_names(
    taken: &mut std::collections::HashMap<[u8; 32], String>,
    records: &[serde_json::Value],
    removed: &std::collections::HashSet<[u8; 32]>,
) {
    for r in records {
        if let Some((key, label)) = filament_peerloop::recv::store::record_held_name(r, removed) {
            taken.entry(key).or_insert_with(|| label.to_string());
        }
    }
}

/// The name a device or person joining by code gets: the name given when
/// the code was made (`add NAME`, `--name`, the window's field), else the
/// name the joiner announces for itself (`set name`, `TUNLION_NAME`, else
/// its host's). A name is optional when making a code. The bool is true for
/// the joiner's own name, so the success line says how to rename it. The
/// one name rule ([`enrol_named`]) then keeps it apart from a name another
/// device holds. Pure.
pub(crate) fn joiner_name(given: Option<&str>, announced: &str) -> (String, bool) {
    match given.map(str::trim).filter(|g| !g.is_empty()) {
        Some(g) => (g.to_string(), false),
        None => (announced.to_string(), true),
    }
}

/// The `Enrol` the owner signs for `device`: with the name the owner confirmed
/// (`want`, cleaned to a label), made distinct from every name already given
/// ([`filament_peerloop::access_store::unique_device_name`]). With no usable
/// name it takes the one the device would give itself (`device-1bec`), never
/// none. Reads the names given so far itself.
pub(crate) fn enrol_named(device: [u8; 32], until: Option<u64>, want: &str) -> tunlion_objects::Object {
    let mut taken: std::collections::BTreeMap<[u8; 32], String> = taken_names_here().into_iter().collect();
    let held = held_name_line(&taken, Some(&device), &enrol_label(&device, want));
    let enrol = enrol_named_among(&mut taken, device, until, want);
    if let Some(line) = held {
        ui::say(&format!("  {line}"));
    }
    enrol
}

/// The one line the name rule says when `want` is held by another device in
/// `taken` (ONE NAME RULE, [`filament_peerloop::access_store::name_holder`]):
/// the name the new device is listed under and the `tunlion remove` that
/// frees it. `device` is None while the device's key is not known (an owned
/// key being signed). None when the name is free. Pure.
pub(crate) fn held_name_line(taken: &std::collections::BTreeMap<[u8; 32], String>, device: Option<&[u8; 32]>, want: &str) -> Option<String> {
    use filament_peerloop::access_store::{name_holder, unique_device_name};
    let holder = name_holder(taken, device, want)?;
    let given = device.map(|d| unique_device_name(taken, d, want));
    Some(filament_pair::pair_words::name_held(want, &taken[&holder], given.as_deref()))
}

/// The label an `Enrol` asks for `device`: `want` cleaned, else the name the
/// device would give itself (`device-1bec`). Pure.
fn enrol_label(device: &[u8; 32], want: &str) -> String {
    filament_peerloop::device_name::label(want).unwrap_or_else(|| filament_peerloop::device_name::own_name(None, "", Some(device)))
}

/// [`enrol_named`] among the `taken` names, which it extends (one batch of
/// devices is named one after another). Pure.
pub(crate) fn enrol_named_among(
    taken: &mut std::collections::BTreeMap<[u8; 32], String>,
    device: [u8; 32],
    until: Option<u64>,
    want: &str,
) -> tunlion_objects::Object {
    // An `Enrol` always carries a name: what was asked for, else the name the
    // device would give itself with nothing else to go on (`device-1bec`).
    let wanted = enrol_label(&device, want);
    let name = filament_peerloop::access_store::unique_device_name(taken, &device, &wanted);
    taken.insert(device, name.clone());
    tunlion_objects::Object::Enrol { device, until, name: Some(name) }
}

/// The keys of every device that is a member of this mesh without a pairing
/// record: the owner's devices by their signed `Enrol`, and the members through
/// a join key. The one place that unites the two, so no verb can see one kind
/// and miss the other. Pure over the two reads.
pub(crate) fn union_member_keys(enrolled: &[[u8; 32]], key_members: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut all = enrolled.to_vec();
    for k in key_members {
        if !all.contains(k) {
            all.push(*k);
        }
    }
    all
}

/// Is `key` a device the owner made (an enrolled device or a join-key member)?
pub(crate) fn is_mesh_member_key(key: &[u8; 32]) -> bool {
    member_keys_here().contains(key)
}

fn member_keys_here() -> Vec<[u8; 32]> {
    if let Some(view) = crate::daemon_view::get() {
        return union_member_keys(&view.enrolled_members, &view.key_member_keys);
    }
    let keys: Vec<[u8; 32]> = key_members_here().iter().map(|m| m.device).collect();
    union_member_keys(&enrolled_members_here(), &keys)
}

pub(crate) use filament_peerloop::device_name::key_named;

/// The certificate stored for the device `name` addresses (a name the owner
/// gave, a label, a key name): the one name step ([`key_named`]), then the
/// store read by key. Valid or not; callers that need validity verify it.
pub(crate) fn cert_named(name: &str) -> Option<filament_id::DeviceCert> {
    let key = key_named(&known_devices(), &given_names_here(), name)?;
    crate::device_view::cert_for_key(&key)
}

/// Is the record of the device `name` addresses revoked? False when no device
/// answers to the name.
pub(crate) fn revoked_named(name: &str) -> bool {
    let Some(key) = key_named(&known_devices(), &given_names_here(), name) else { return false };
    crate::devices_store::store().pairing_revoked(&key, filament_peerloop::access_store::now_utc_secs())
}

/// The key of the paired device `name` addresses: the name its owner gave it, or
/// the label it was paired under. The one step from a typed name to a pairing.
pub(crate) fn pairing_key_for(name: &str) -> Option<[u8; 32]> {
    filament_peerloop::device_name::pairing_key_named(&crate::devices_store::store().pairings(), &given_names_here(), name)
}

/// When the engine ends an owner device's `Enrol` here: the active listing
/// snapshot's store, else the one on disk; `None` when it has no end, no
/// enrolment, or this device holds no access store. The same reader the core's
/// device list uses (`access_store::owner_enrol_end`).
pub(crate) fn owner_enrol_end_here(peer: &[u8; 32]) -> Option<u64> {
    use filament_peerloop::access_store::{owner_enrol_end, PersistentAccessStore};
    let now = crate::identity::now_secs();
    let me = crate::overlay::existing_pubkey_bytes();
    let read = |ps: &PersistentAccessStore| owner_enrol_end(ps.store(), me.as_ref(), ps.local_state(), peer, now);
    if let Some(got) = crate::listing_snapshot::with_active_access(read) {
        return got.flatten();
    }
    let dir = crate::platform::Paths::config_dir();
    if !PersistentAccessStore::exists(&dir) {
        return None;
    }
    PersistentAccessStore::open_shared(&dir).ok().and_then(|ps| read(&ps))
}

/// Every device this machine knows: each stored record (with or without a
/// pair secret) and each device
/// that is a member of this mesh through a join key.
pub(crate) fn known_devices() -> Vec<Known> {
    // One read of the records (the listing's snapshot inside a scope): the
    // paired names are the records holding a secret, as `devices_load` says.
    let records = crate::listing_snapshot::device_records();
    let paired: Vec<String> = records
        .iter()
        .filter(|d| d["secret"].as_str().is_some())
        .filter_map(|d| filament_peerloop::recv::store::record_label(&d).map(str::to_string))
        .collect();
    let known = known_from(&records, &paired, &member_keys_here());
    let given = given_names_here();
    let known = match crate::overlay::existing_pubkey_bytes() {
        Some(me) => with_this_device(known, me, given.get(&me).cloned().unwrap_or_else(crate::display_name)),
        None => known,
    };
    with_given_names(known, &given)
}

/// This device's name in the one device list ([`known_devices`]): the name the
/// owner signed for it, else the name it goes by here. What another of the
/// owner's devices lists it under, so a command to run there names it so.
pub(crate) fn this_device_name() -> String {
    known_devices().into_iter().find(|k| k.is_self).map_or_else(crate::display_name, |k| k.name)
}

/// A device the owner named goes by that name everywhere, even where a pairing
/// record still holds the name it had when it paired: the signed name is the
/// name, and requests still go under the record's name (`addr`). Pure.
pub(crate) fn with_given_names(mut known: Vec<Known>, given: &std::collections::HashMap<[u8; 32], String>) -> Vec<Known> {
    for k in &mut known {
        let signed = k.key.and_then(|key| given.get(&key)).map(String::as_str);
        let shown = filament_peerloop::device_name::signed_over_record(&k.name, signed).to_string();
        if shown != k.name {
            k.addr.get_or_insert_with(|| k.name.clone());
            k.name = shown;
        }
    }
    known
}

/// The pairing record names a listing row would show where the owner has signed
/// a different name for the same device: record name to signed name. Pure.
pub(crate) fn given_over_record_names(
    records: &[serde_json::Value],
    given: &std::collections::HashMap<[u8; 32], String>,
) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for r in records {
        let Some(name) = filament_peerloop::recv::store::record_label(&r) else { continue };
        let key = filament_peerloop::recv::store::record_key(r);
        let signed = key.and_then(|k| given.get(&k)).map(String::as_str);
        let shown = filament_peerloop::device_name::signed_over_record(name, signed);
        if shown != name {
            out.insert(name.to_string(), shown.to_string());
        }
    }
    out
}

/// The one device list includes THIS device, so every verb that takes a device
/// (the owner naming the machine it is on included) can address it by its
/// name, key, key name or `self`. Pure.
pub(crate) fn with_this_device(mut known: Vec<Known>, me: [u8; 32], name: String) -> Vec<Known> {
    match known.iter_mut().find(|k| k.key == Some(me)) {
        Some(k) => k.is_self = true,
        None => known.push(Known { name, key: Some(me), addr: None, is_self: true }),
    }
    known
}

/// A member known only by its key (no record) goes by the name its live link
/// says, as `devices` shows it: requests still go under its key name. `labels`
/// is the listing's own map (`devices_view::member_labels_here`), so a verb and
/// the listing can never disagree about what a device is called. A device whose
/// link says nothing usable keeps its key name. Pure.
pub(crate) fn with_member_labels(mut known: Vec<Known>, labels: &std::collections::HashMap<[u8; 32], String>) -> Vec<Known> {
    use filament_peerloop::device_ref::{short_key, DeviceRef};
    for k in &mut known {
        let Some(key) = k.key else { continue };
        let Some(label) = labels.get(&key) else { continue };
        let key_name = DeviceRef::for_key(&key, None).key_name;
        if k.name == key_name && *label != short_key(&key) {
            k.name = label.clone();
            k.addr = Some(key_name);
        }
    }
    known
}

/// Does this verb take a device by name? Only then is the daemon asked what its
/// links call their devices.
pub(crate) fn takes_device(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Shell { .. } | Cmd::Ssh { .. } | Cmd::Exec { .. } | Cmd::Reach { .. } | Cmd::Forward { .. } | Cmd::Nc { .. }
            | Cmd::Doctor { .. } | Cmd::Backup { .. } | Cmd::Sync { .. } | Cmd::Addr { .. } | Cmd::Expose { .. }
            | Cmd::Devices { .. } | Cmd::Set { .. } | Cmd::Send { .. } | Cmd::Add { .. }
            // The owner commands resolve a device through `access_target`,
            // by the same labelled list (a join-key member by its link name).
            | Cmd::Grant { .. } | Cmd::Grants { action: Some(_) } | Cmd::Never { .. } | Cmd::Freeze { .. } | Cmd::Unfreeze { .. } | Cmd::Remove { .. }
            // The owner's views name each device as `devices` lists it (a
            // join-key member by its link name, never its key).
            | Cmd::Rules | Cmd::Grants { action: None } | Cmd::Requests { .. } | Cmd::History { .. }
    )
}

/// What the daemon's links call their devices, asked only for a verb that
/// takes a device (a stalled daemon must not slow `setup` or `join`).
pub(crate) async fn links_for(cmd: &Cmd) -> Option<serde_json::Value> {
    if !takes_device(cmd) {
        return None;
    }
    // Data only: what the daemon answered; with no answer the command
    // resolves names from this device's own records.
    let warm = crate::ctl::try_list_warm().await.answered().cloned();
    // The daemon's answers about this device's access store, so this command
    // reads none of it itself (daemon_view.rs).
    crate::daemon_view::install(warm.as_ref());
    // The names the verb's device was resolved with are the names it is shown
    // with ([`known_shown`]).
    let _ = LINKS.set(warm.clone());
    warm
}

/// What the daemon's links called their devices when this command resolved
/// its device names ([`links_for`]).
static LINKS: std::sync::OnceLock<Option<serde_json::Value>> = std::sync::OnceLock::new();

/// The device list every sentence and result names devices from: the same
/// labelled list a typed name was resolved against, so an address (the key
/// name a request goes under) is shown as the name it was resolved from,
/// a member known only by its key included.
pub(crate) fn known_shown() -> Vec<Known> {
    known_labelled(LINKS.get().and_then(|w| w.as_ref()))
}

/// The sentence for an unknown device `name` when the device of that name
/// refused this one: this device may have been removed, which is not the same
/// as a typo. Another device's refusal says nothing about `name`. Pure; empty
/// when there is nothing to say.
pub(crate) fn refusal_note(name: &str, refused: Option<&crate::daemon_health::Held>) -> String {
    match refused {
        None => String::new(),
        Some(h) => format!(
            "\n  {who} refused this device: {why}. If its owner removed this device from the mesh it must join again (`tunlion join <code>`)",
            who = crate::daemon_health::refused_by(&DeviceAddr::new(name), h.claimed),
            why = h.refused.reason
        ),
    }
}

/// [`refusal_note`] for `name`, from the refusals this command's daemon held
/// when the command resolved its device names ([`links_for`]), through the
/// one keyed decision (`l2::refusal_of`).
pub(crate) fn daemon_refusal_note(name: &str) -> String {
    let warm = LINKS.get().and_then(|w| w.as_ref());
    refusal_note(name, crate::l2::refusal_of(warm, &DeviceAddr::new(name)).as_ref())
}

/// The name a printed command (`tunlion shell NAME`) calls the device that
/// `address` (its key name, the address a request goes under) names: its
/// listed `label` when that is one plain word and typing it resolves, exactly,
/// to the same device; else `address`. This resolver decides, so a command a
/// surface prints (`devices --json` `commandName`) resolves as printed. Pure.
pub(crate) fn command_name_in(label: &str, address: &str, known: &[Known]) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    let plain = !label.is_empty() && !label.starts_with('-') && label.chars().all(word);
    match (resolve_known(label, known), resolve_known(address, known)) {
        (Resolution::Exact(a), Resolution::Exact(b) | Resolution::Unique(b)) if plain && a == b => label.to_string(),
        _ => address.to_string(),
    }
}

/// [`command_name_in`] for every `devices --json` row, as `commandName`.
pub(crate) fn set_command_names(rows: &mut [serde_json::Value], warm: Option<&serde_json::Value>) {
    let known = known_labelled(warm);
    for row in rows {
        let Some(label) = row["name"].as_str().map(str::to_string) else { continue };
        let address = row["keyName"].as_str().filter(|k| !k.is_empty()).unwrap_or(&label).to_string();
        row["commandName"] = serde_json::json!(command_name_in(&label, &address, &known));
    }
}

/// The one device list, labelled the way the listing labels it.
fn known_labelled(warm: Option<&serde_json::Value>) -> Vec<Known> {
    with_member_labels(known_devices(), &crate::dispatch::devices_view::member_labels_here(warm))
}

/// Resolve `input` against `known`: a name first (exact, then forgiving, as
/// [`resolve`]), else a key a person typed in any form the listing shows it
/// (`key 3d0d 9df3`, `key3d0d9df3`, or a hex prefix of at least 4) that
/// names exactly one known device key. A prefix of two devices' keys is
/// ambiguous, never a guess. Pure.
pub(crate) fn resolve_known(input: &str, known: &[Known]) -> Resolution {
    let names: Vec<String> = known.iter().map(|k| k.name.clone()).collect();
    if matches!(input.trim().to_ascii_lowercase().as_str(), "self" | "this")
        && !known.iter().any(|k| filament_peerloop::device_name::name_matches(&k.name, input.trim()))
    {
        if let Some(me) = known.iter().find(|k| k.is_self) {
            return Resolution::Unique(me.addr.clone().unwrap_or_else(|| me.name.clone()));
        }
    }
    let addr_of = |n: &str| known.iter().find(|k| k.name == n).map(|k| k.addr.clone().unwrap_or_else(|| k.name.clone())).unwrap_or_else(|| n.to_string());
    match resolve(input, &names) {
        Resolution::NoMatch => {}
        Resolution::Exact(n) | Resolution::Unique(n) if names_two_keys(&n, known) => {
            return Resolution::Ambiguous(vec![n.clone(), n]);
        }
        Resolution::Exact(n) => return Resolution::Exact(addr_of(&n)),
        Resolution::Unique(n) => return Resolution::Unique(addr_of(&n)),
        r => return r,
    }
    // The address itself (a key name a verb already resolved, handed on to
    // the `tunlion nc` an ssh ProxyCommand runs) is that device, exactly: it
    // is not a key prefix that happened to match one.
    if let Some(addr) = known.iter().filter_map(|k| k.addr.as_deref()).find(|a| filament_peerloop::device_name::name_matches(a, input.trim())) {
        return Resolution::Exact(addr.to_string());
    }
    let mut hits: Vec<&Known> = Vec::new();
    for k in known {
        let Some(key) = k.key else { continue };
        if filament_peerloop::device_ref::DeviceRef::typed_matches_key(input, &key) && !hits.iter().any(|h| h.key == Some(key)) {
            hits.push(k);
        }
    }
    match hits.len() {
        0 => Resolution::NoMatch,
        1 => Resolution::Unique(hits[0].addr.clone().unwrap_or_else(|| hits[0].name.clone())),
        _ => Resolution::Ambiguous(hits.iter().map(|h| h.name.clone()).collect()),
    }
}

/// The name a person knows a device by, for a request's address: requests go
/// by key, sentences go by name. An address no known device holds is shown as
/// it is. Pure.
pub(crate) fn address_shown_in(address: &str, known: &[Known]) -> String {
    known
        .iter()
        .find(|k| k.addr.as_deref() == Some(address))
        .map(|k| k.name.clone())
        .unwrap_or_else(|| address.to_string())
}

/// `text` with every device address (the key name a request went under) shown
/// as the device's name: the one display edge for sentences that carry the
/// address a verb used. Pure.
pub(crate) fn named_for_display(text: &str, known: &[Known]) -> String {
    let mut out = text.to_string();
    for k in known {
        if let Some(addr) = k.addr.as_deref().filter(|a| a != &k.name) {
            out = out.replace(addr, &k.name);
        }
    }
    out
}

/// [`address_shown_in`] over the list names were resolved against ([`known_shown`]).
pub(crate) fn address_shown(address: &str) -> String {
    address_shown_in(address, &known_shown())
}

/// The device key a record holds in its certificate, if it has one. A record
/// is a device's own: its key is read from it, never looked up by its name
/// (two devices can go by one name). Pure.
pub(crate) fn record_key(r: &serde_json::Value) -> Option<[u8; 32]> {
    filament_peerloop::recv::store::record_key(r)
}

use filament_peerloop::device_name::names_two_keys;

/// An `expose --peer` value, resolved ONCE to the device key it names and
/// carried as that key from here on: a grant is written for the key and never
/// looks a name up again. Keywords (`mine`, `name:<kw>`) stay as they
/// are; a value that names nothing is left for `expose` to refuse in its own
/// words; an ambiguous one is refused here. Pure.
pub(crate) fn peer_as_key(
    input: &str,
    known: &[Known],
    given: &std::collections::HashMap<[u8; 32], String>,
) -> Result<String> {
    use crate::expose::{is_keyword, PEER_MINE};
    let v = input.trim();
    if is_keyword(v, PEER_MINE) || v.starts_with(crate::expose::NAME_PREFIX) {
        return Ok(input.to_string());
    }
    if filament_peerloop::access_store::parse_device_id(v).is_some() {
        return Ok(v.to_string());
    }
    if let Resolution::Ambiguous(hits) = resolve_known(v, known) {
        return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::UnknownDevice, ambiguous_msg(v, &hits)));
    }
    Ok(key_named(known, given, v).map(hex::encode).unwrap_or_else(|| input.to_string()))
}

/// Resolve one device argument against `known`: the canonical name for an
/// exact or unique match, the input unchanged when nothing matches (so each
/// verb keeps its own unknown-device answer), and exit 3 when it is ambiguous.
pub(crate) fn resolve_arg_in(input: &str, known: &[Known]) -> Result<String> {
    match resolve_known(input, known) {
        Resolution::Exact(n) => Ok(n),
        Resolution::Unique(n) => {
            if let Some(note) = resolved_note(input, &n, known) {
                ui::say(&ui::paint(ui::Tone::Dim, &note));
            }
            Ok(n)
        }
        Resolution::Ambiguous(hits) => Err(crate::exit_codes::err(
            crate::exit_codes::ExitKind::UnknownDevice,
            ambiguous_msg(input, &hits),
        )),
        Resolution::NoMatch => Ok(input.to_string()),
    }
}

/// The line that tells a person which device a partial name they typed
/// resolved to (`  bui \u{2192} build-1`): THE one wording for it. The device is
/// named as a person knows it ([`address_shown_in`]), never by the key name a
/// request goes under; a name that already says exactly that gets no line.
/// Pure.
pub(crate) fn resolved_note(input: &str, address: &str, known: &[Known]) -> Option<String> {
    let name = address_shown_in(address, known);
    let typed = input.trim();
    let said = |n: &str| filament_peerloop::device_name::name_matches(n, typed);
    (!said(&name) && !said(address)).then(|| format!("  {typed} \u{2192} {name}"))
}

/// [`resolve_arg_in`] for a verb that acts on this device's own record of a
/// device (`devices forget`, `devices rename`): the record's name, not the
/// address a request goes under. A device whose record holds a certificate is
/// addressed by its key name, and the record verbs then looked that key name
/// up as a record name and answered "no device named" for a row `devices`
/// lists. `record_for_key` is the record named by a certificate key. Pure over
/// its inputs.
pub(crate) fn resolve_row_in(
    input: &str,
    known: &[Known],
    record_for_key: impl Fn(&[u8; 32]) -> Option<String>,
) -> Result<String> {
    let address = resolve_arg_in(input, known)?;
    Ok(known
        .iter()
        .find(|k| k.addr.as_deref() == Some(address.as_str()))
        .and_then(|k| k.key.and_then(|key| record_for_key(&key)).or_else(|| Some(k.name.clone())))
        .unwrap_or(address))
}

/// The `old` that `devices rename` acts on, as typed `input`. One of the
/// owner's devices (`owners`, by the key the one resolver gives) is renamed
/// by a signed `Rename`, so it keeps the address that resolves back to it:
/// its pairing record's label does not, once a signed name replaced it in
/// every listing (a second rename then made a local alias of the record). A
/// record that is no member is renamed as a local alias, under its record's
/// label ([`resolve_row_in`]). Pure.
pub(crate) fn rename_target_in(
    input: &str,
    known: &[Known],
    given: &std::collections::HashMap<[u8; 32], String>,
    owners: impl Fn(&[u8; 32]) -> bool,
    record_for_key: impl Fn(&[u8; 32]) -> Option<String>,
) -> Result<String> {
    let address = resolve_arg_in(input, known)?;
    match key_named(known, given, &address) {
        Some(key) if owners(&key) => Ok(address),
        _ => resolve_row_in(input, known, record_for_key),
    }
}

/// Is `name` (as resolved) a device known here only as a member through an
/// join key: no pair secret, no roster entry? Such a device is reached only
/// over the link the daemon holds with it.
pub(crate) fn is_key_member_only(name: &str) -> bool {
    let paired: Vec<String> = crate::devices_store::paired_labels();
    member_only_in(&paired, &known_devices(), &given_names_here(), &member_keys_here(), name)
}

/// [`is_key_member_only`] over its facts: the paired names, the known devices
/// and the owner's given names (the one resolver, [`key_named`]) and the
/// member keys. A name the resolver turns into a member's key, with no pairing
/// of that name. Pure.
pub(crate) fn member_only_in(
    paired: &[String],
    known: &[Known],
    given: &std::collections::HashMap<[u8; 32], String>,
    members: &[[u8; 32]],
    name: &str,
) -> bool {
    if paired.iter().any(|n| filament_peerloop::device_name::name_matches(n, name)) {
        return false;
    }
    key_named(known, given, name).is_some_and(|k| members.contains(&k))
}

/// A name the one resolver turns into one of the owner's devices the store
/// counts in the mesh, with no pairing of that name: a device this one met
/// and knows by its signed name, reached only over the link the daemon holds
/// with it. A device that joined with a join key holds no fleet secret to
/// dial it cold, so when there is no such link that is what it is told, never
/// that the name is unknown.
pub(crate) fn is_unpaired_owner_device(name: &str) -> bool {
    let paired: Vec<String> = crate::devices_store::paired_labels();
    unpaired_owner_device_in(&paired, &known_devices(), &given_names_here(), &standing_here, name)
}

/// [`is_unpaired_owner_device`] over its facts. Pure.
pub(crate) fn unpaired_owner_device_in(
    paired: &[String],
    known: &[Known],
    given: &std::collections::HashMap<[u8; 32], String>,
    standing: &dyn Fn(&[u8; 32]) -> filament_peerloop::access_store::Standing,
    name: &str,
) -> bool {
    if paired.iter().any(|n| filament_peerloop::device_name::name_matches(n, name)) {
        return false;
    }
    key_named(known, given, name).is_some_and(|k| standing(&k) == filament_peerloop::access_store::Standing::InMesh)
}

/// The pairing record of the device called `name` (its name and pair secret),
/// if there is one: the one place a verb reads a pairing by name. A member the
/// owner made has none (it is reached over the daemon's link). Pure over the
/// store.
pub(crate) fn pairing_of(name: &str) -> Option<(String, String)> {
    let store = crate::devices_store::store();
    pairing_in(&store.pairings(), &store.pending_records(), &given_names_here(), name)
}

/// [`pairing_of`] over its facts. The name may be the pairing's own or the key
/// name every verb now addresses the device by (the resolver turns a paired
/// device's name into its key name): both reach the same pairing. Pure.
pub(crate) fn pairing_in(
    pairings: &[filament_peerloop::recv::store::Pairing],
    pending: &[(String, String)],
    given: &std::collections::HashMap<[u8; 32], String>,
    name: &str,
) -> Option<(String, String)> {
    if let Some(key) = filament_peerloop::device_name::pairing_key_named(pairings, given, name) {
        return pairings.iter().find(|p| p.key() == key).map(|p| (p.label.clone(), p.secret.clone()));
    }
    // A record whose key no link has proven yet has no key to resolve to: the
    // first dial reaches it by its label and its secret, and the link that
    // proves the key binds it.
    pending.iter().find(|(n, _)| filament_peerloop::device_name::name_matches(n, name)).cloned()
}

/// How this device reaches the device a name names: THE one answer to "may I
/// dial this device by name, and how" that every verb reads (exec, shell,
/// ssh, forward, the SOCKS proxy, send, mount, sync, ping), through
/// [`reach_of`]. Two deciders used to answer it: forward and the proxy asked
/// "a pairing or a key member", which missed an owner device a key member met
/// (`exec studio` ran while `forward studio:11434` said "no known device",
/// agent demo 2027-01-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// A pairing of that name: dialled with its pair secret.
    Paired,
    /// One of the owner's devices this device holds the fleet secret and an
    /// indexed record for: dialled on the fleet rendezvous.
    Fleet,
    /// A member reached only over the link this device's daemon holds with
    /// it: a join-key member (or any member this device knows by its signed
    /// `Enrol` only), or an owner device this device met but holds no fleet
    /// secret to dial cold.
    DaemonLink,
    /// No device by that name here.
    Unknown,
}

/// [`Reach`] over its facts, in the order that decides: a pairing first, then
/// a member known only by its key, then a cold fleet path, then an owner
/// device met with no cold path. Pure.
pub(crate) fn reach_in(paired: bool, key_member_only: bool, fleet_dialable: bool, unpaired_owner_device: bool) -> Reach {
    if paired {
        Reach::Paired
    } else if key_member_only {
        Reach::DaemonLink
    } else if fleet_dialable {
        Reach::Fleet
    } else if unpaired_owner_device {
        Reach::DaemonLink
    } else {
        Reach::Unknown
    }
}

/// [`Reach`] for `name` (an address a verb resolved), over the stores now.
pub(crate) fn reach_of(name: &str) -> Reach {
    reach_in(
        pairing_of(name).is_some(),
        is_key_member_only(name),
        crate::fleet_indexed_name(name) && crate::fleet::rv().is_some(),
        is_unpaired_owner_device(name),
    )
}

/// Does `name` reach a device here at all ([`reach_of`])? For a verb that
/// checks its target before it binds or dials (forward, the proxy).
pub(crate) fn is_reachable_name(name: &str) -> bool {
    reach_of(name) != Reach::Unknown
}

/// Normalize a name the person is GIVING a device. Says the final name when it
/// changed; refuses a name with nothing usable in it (exit 2).
pub(crate) fn normalize_new_name(input: &str) -> Result<String> {
    // Blank keeps its existing meaning at each verb ("not given").
    if input.trim().is_empty() {
        return Ok(input.to_string());
    }
    let Some(label) = filament_peerloop::device_name::label(input) else {
        crate::bail_usage!(
            "'{input}' has no letters or digits to name a device with; use letters, digits and dashes, e.g. home-box"
        );
    };
    if filament_peerloop::device_ref::DeviceRef::is_key_name(&label) {
        crate::bail_usage!(
            "'{label}' is shaped like a device key name (20 to 64 hex characters), which always means the device holding that key; give it a name with other letters, e.g. home-box"
        );
    }
    if !filament_peerloop::dns::servable(&label) {
        crate::bail_usage!(
            "'{label}' cannot be a device name: the mesh uses it itself (the search label `b`, a name every host file holds) or it is only digits, so no device could be reached by it. Choose another, e.g. home-box"
        );
    }
    if label != input {
        ui::say(&ui::paint(ui::Tone::Dim, &format!("  named {label}")));
    }
    Ok(label)
}

/// `device:rest` targets (`forward laptop:5432`, `sync dir laptop:dir`):
/// resolve the device part, keep the rest byte for byte.
fn resolve_prefixed(target: &str, known: &[Known], split_last: bool) -> Result<String> {
    let at = if split_last { target.rfind(':') } else { target.find(':') };
    match at {
        Some(i) if i > 0 => {
            let (dev, rest) = target.split_at(i);
            Ok(format!("{}{rest}", resolve_arg_in(dev, known)?))
        }
        _ => Ok(target.to_string()),
    }
}

/// The words `add` reads as WHO KIND rather than a device name.
fn is_add_kind(who: &str) -> bool {
    matches!(who.trim().to_ascii_lowercase().as_str(), "" | "device" | "person" | "runner")
}

/// `nc` accepts the host ssh hands it through `%n`, including a `<device>.tl`
/// suffix. Pure.
fn nc_device_arg(arg: &str) -> &str {
    arg.strip_suffix(".tl").filter(|s| !s.is_empty()).unwrap_or(arg)
}

/// `account@device` on a verb that opens a shell: the account is kept for the
/// request, the device goes on to name resolution.
fn account_split(arg: Option<String>) -> Result<Option<String>> {
    let Some(arg) = arg else { return Ok(None) };
    match crate::login_target::split(&arg) {
        Ok((Some(account), device)) => {
            crate::login_target::set_requested(account);
            Ok(Some(device.to_string()))
        }
        Ok((None, _)) => Ok(Some(arg)),
        Err(e) => crate::bail_usage!("{e}"),
    }
}

/// Apply both rules to a parsed command, once, before it runs: names the
/// person gives a device are normalized, and names that select an existing
/// device are resolved to the stored spelling.
pub(crate) fn canonicalize_cmd(cmd: Cmd) -> Result<Cmd> {
    canonicalize_cmd_with(cmd, None)
}

/// [`canonicalize_cmd`] with the daemon's link list (see [`links_for`]). The
/// store is read lazily: most verbs name no device.
/// The device `mount` was given, resolved the way every verb resolves one:
/// `device:/path` (when no remote path was given apart) or a bare device.
/// Pure over the known devices.
pub(crate) fn mount_peer_in(peer: &str, remote_given: bool, known: &[Known]) -> Result<String> {
    if !remote_given && peer.contains(':') {
        resolve_prefixed(peer, known, false)
    } else {
        resolve_arg_in(peer, known)
    }
}

/// Does `cmd` reach another device by name? The verbs a cut device is
/// refused before any name is resolved. Pure.
pub(crate) fn reaches_a_device(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Shell { peer, .. } | Cmd::Exec { peer, .. } => peer.is_some(),
        Cmd::Reach { dev, .. } => dev.is_some(),
        Cmd::Mount { peer, .. } => peer.is_some(),
        Cmd::Send { to, .. } => to.is_some(),
        Cmd::Ssh { .. } | Cmd::Forward { .. } | Cmd::Nc { .. } | Cmd::Backup { .. } | Cmd::Sync { .. } => true,
        _ => false,
    }
}

/// The refusal a command that reaches another device gets on a device its
/// owner froze or removed: this device's own standing, in the one sentence
/// (`Standing::said_of`), read before any name is resolved: a cut device
/// knows no other device, so "no known device named X" was the wrong reason.
/// None for any other command or standing. Pure.
pub(crate) fn own_cut_refusal(cmd: &Cmd, own: Option<(&'static str, String)>) -> Option<String> {
    reaches_a_device(cmd).then_some(own).flatten().map(|(_, text)| text)
}

pub(crate) fn canonicalize_cmd_with(cmd: Cmd, warm: Option<serde_json::Value>) -> Result<Cmd> {
    if reaches_a_device(&cmd) {
        if let Some(text) = own_cut_refusal(&cmd, own_standing_here()) {
            return Err(crate::exit_codes::err(crate::exit_codes::ExitKind::Denied, text));
        }
    }
    let mut cache: Option<Vec<Known>> = None;
    let mut known = || -> Vec<Known> { cache.get_or_insert_with(|| known_labelled(warm.as_ref())).clone() };
    let opt = |v: Option<String>, known: &mut dyn FnMut() -> Vec<Known>| -> Result<Option<String>> {
        v.map(|d| resolve_arg_in(&d, &known())).transpose()
    };
    let mut cmd = cmd;
    if let Cmd::Mount { peer: Some(p), remote, .. } = &mut cmd {
        *p = mount_peer_in(p, remote.is_some(), &known())?;
    }
    Ok(match cmd {
        Cmd::Shell { peer, request, for_, args } => {
            Cmd::Shell { peer: opt(account_split(peer)?, &mut known)?, request, for_, args }
        }
        Cmd::Ssh { peer, args } => {
            let peer = account_split(Some(peer))?.unwrap_or_else(|| unreachable!("ssh names a device"));
            Cmd::Ssh { peer: resolve_arg_in(&peer, &known())?, args }
        }
        Cmd::Exec { peer, shell, tty, cwd, env, request, for_, argv } => {
            Cmd::Exec { peer: opt(account_split(peer)?, &mut known)?, shell, tty, cwd, env, request, for_, argv }
        }
        Cmd::Reach { dev, until_direct, timeout, json, socks } => {
            // `reach dev:port` is refused by the verb itself with a pointer to
            // `forward`; leave that spelling alone so the message is unchanged.
            let dev = match dev {
                Some(d) if !d.contains(':') => Some(resolve_arg_in(&d, &known())?),
                other => other,
            };
            Cmd::Reach { dev, until_direct, timeout, json, socks }
        }
        Cmd::Forward { target, lport, socks, port, bind, http_port, allow_remote } => Cmd::Forward {
            target: resolve_prefixed(&target, &known(), true)?,
            lport,
            socks,
            port,
            bind,
            http_port,
            allow_remote,
        },
        Cmd::Nc { peer, port } => Cmd::Nc { peer: resolve_arg_in(nc_device_arg(&peer), &known())?, port },
        Cmd::Doctor { device, watch, repeat, timeout, json } => {
            Cmd::Doctor { device: opt(device, &mut known)?, watch, repeat, timeout, json }
        }
        Cmd::Backup { peer, source, dest, exclude, dry_run, delete, options } => {
            let peer = resolve_arg_in(&peer, &known())?;
            Cmd::Backup { peer, source, dest, exclude, dry_run, delete, options }
        }
        Cmd::Sync { local, dest, delete, dry_run, json_lines } => {
            Cmd::Sync { local, dest: resolve_prefixed(&dest, &known(), false)?, delete, dry_run, json_lines }
        }
        Cmd::Addr { device, v4 } => Cmd::Addr { device: opt(device, &mut known)?, v4 },
        Cmd::Expose { port, to, peer, list, off } => {
            let (known, given) = (known(), given_names_here());
            let peer = peer.into_iter().map(|p| peer_as_key(&p, &known, &given)).collect::<Result<Vec<_>>>()?;
            Cmd::Expose { port, to, peer, list, off }
        }
        Cmd::Devices { action, json } => {
            let action = match action {
                Some(DevicesAction::Forget { name }) => Some(DevicesAction::Forget {
                    name: resolve_row_in(&name, &known(), crate::device_view::device_name_for_pub)?,
                }),
                Some(DevicesAction::Rename { old, new }) => Some(DevicesAction::Rename {
                    old: rename_target_in(
                        &old,
                        &known(),
                        &given_names_here(),
                        |k| crate::freeze_cmd::is_owners_device(k),
                        crate::device_view::device_name_for_pub,
                    )?,
                    new: normalize_new_name(&new)?,
                }),
                Some(DevicesAction::Vouch { a, b }) => Some(DevicesAction::Vouch {
                    a: resolve_arg_in(&a, &known())?,
                    b: resolve_arg_in(&b, &known())?,
                }),
                None => None,
            };
            Cmd::Devices { action, json }
        }
        Cmd::Set { key, value, peer, dry_run, reset, unset, hard, soft, device } => {
            let peer = peer.into_iter().map(|p| resolve_arg_in(&p, &known())).collect::<Result<Vec<_>>>()?;
            let device = device.map(|d| resolve_arg_in(&d, &known())).transpose()?;
            // This device's own name is the name every peer files it under by
            // default, so it takes the same rule.
            let value = match (key.as_deref(), value) {
                (Some("name"), Some(v)) => Some(normalize_new_name(&v)?),
                (_, v) => v,
            };
            Cmd::Set { key, value, peer, dry_run, reset, unset, hard, soft, device }
        }
        Cmd::Setup {
            posture,
            name,
            owner_device,
            window_secs,
            phrase_out,
            phrase_file,
            add_passkey,
            passkey_label,
        } => Cmd::Setup {
            posture,
            name: name.map(|n| normalize_new_name(&n)).transpose()?,
            owner_device,
            window_secs,
            phrase_out,
            phrase_file,
            add_passkey,
            passkey_label,
        },
        Cmd::Send { paths, code, word, remember, room, to, name, timeout, auth_key } => {
            let to = opt(to, &mut known)?;
            let remember = remember.map(|r| normalize_new_name(&r)).transpose()?;
            Cmd::Send { paths, code, word, remember, room, to, name, timeout, auth_key }
        }
        Cmd::Add { who, name, word, for_, allow, expires, reuse, out, via, withdraw, nearby, expect_key, groups } => {
            // `add <who>` names a device of yours, or is a kind word. A name is
            // normalized, then matched to an existing device so `add homebox`
            // re-adds the `home-box` you already have instead of a second row.
            let norm_select = |v: String, known: &[Known]| -> Result<String> {
                if is_add_kind(&v) {
                    return Ok(v);
                }
                let known_list = known;
                let known: Vec<String> = known.iter().map(|k| k.name.clone()).collect();
                match resolve(&v, &known) {
                    Resolution::Exact(n) => Ok(n),
                    Resolution::Unique(n) => {
                        if let Some(note) = resolved_note(&v, &n, &known_list) {
                            ui::say(&ui::paint(ui::Tone::Dim, &note));
                        }
                        Ok(n)
                    }
                    Resolution::Ambiguous(hits) => Err(crate::exit_codes::err(
                        crate::exit_codes::ExitKind::UnknownDevice,
                        ambiguous_msg(&v, &hits),
                    )),
                    Resolution::NoMatch => normalize_new_name(&v),
                }
            };
            let who = who.map(|w| norm_select(w, &known())).transpose()?;
            let for_ = for_.map(|f| norm_select(f, &known())).transpose()?;
            let name = name.map(|n| norm_select(n, &known())).transpose()?;
            // `--withdraw` names an INVITATION, not a device: it is matched
            // against the outstanding invitations, never resolved to a device
            // record (a joined device often carries the same name).
            Cmd::Add { who, name, word, for_, allow, expires, reuse, out, via, withdraw, nearby, expect_key, groups }
        }
        Cmd::Join { code, invite_file, invite_fd, name, to, nearby } => {
            let name = name.map(|n| normalize_new_name(&n)).transpose()?;
            Cmd::Join { code, invite_file, invite_fd, name, to, nearby }
        }
        other => other,
    })
}

#[cfg(test)]
mod tests {
    /// One reach decision for every verb: a pairing, then a member known
    /// only by its key, then a cold fleet path, then an owner device met with
    /// no cold path (the agent demo's `studio`, seen from a key member: `exec`
    /// reached it, `forward` called it unknown), else no device.
    #[test]
    fn one_reach_decides_every_verb() {
        use super::{reach_in, Reach};
        assert_eq!(reach_in(true, true, true, true), Reach::Paired);
        assert_eq!(reach_in(false, true, true, false), Reach::DaemonLink, "a join-key member");
        assert_eq!(reach_in(false, false, false, true), Reach::DaemonLink, "an owner device a key member met");
        assert_eq!(reach_in(false, false, true, true), Reach::Fleet, "a fleet-dialable owner device");
        assert_eq!(reach_in(false, false, false, false), Reach::Unknown);
    }

    /// A device that joined with a join key met the owner device dev-a (its
    /// record names it) and the store counts dev-a in the mesh: with dev-a
    /// offline, an exec is told dev-a is reached over the daemon's link,
    /// not that dev-a is unknown (mesh-matrix fuzz, fresh-mesh 2b9f53e9:
    /// setup a, group_join b, offline a, exec b>a).
    #[test]
    fn an_owner_device_met_by_a_key_member_is_a_member_reached_over_the_link() {
        use filament_peerloop::access_store::Standing;
        let a = [7u8; 32];
        let known = vec![Known { name: "dev-a".into(), key: Some(a), addr: None, is_self: false }];
        let given = std::collections::HashMap::new();
        let in_mesh = |k: &[u8; 32]| if *k == a { Standing::InMesh } else { Standing::Outside };
        assert!(unpaired_owner_device_in(&[], &known, &given, &in_mesh, "dev-a"));
        assert!(!unpaired_owner_device_in(&[], &known, &given, &in_mesh, "dev-z"), "an unknown name stays unknown");
        assert!(!unpaired_owner_device_in(&[], &known, &given, &|_| Standing::Removed, "dev-a"), "a removed device is not reached");
        assert!(!unpaired_owner_device_in(&["dev-a".into()], &known, &given, &in_mesh, "dev-a"), "a paired device dials cold");
    }

    use super::*;

    #[test]
    fn a_removed_or_frozen_device_is_refused_in_its_own_words() {
        use filament_peerloop::access_store::Standing;
        let removed = standing_refusal("b", Standing::Removed).unwrap();
        assert!(removed.contains("removed") && !removed.contains("not granted"), "{removed}");
        let frozen = standing_refusal("b", Standing::Frozen).unwrap();
        assert!(frozen.contains("frozen"), "{frozen}");
        assert_eq!(standing_refusal("b", Standing::InMesh), None);
        assert_eq!(standing_refusal("b", Standing::Outside), None);
    }


    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_typed_name_takes_the_hostname_rule() {
        assert_eq!(filament_peerloop::device_name::label("home box").as_deref(), Some("home-box"));
        assert_eq!(filament_peerloop::device_name::label("Home Box").as_deref(), Some("home-box"));
        assert_eq!(filament_peerloop::device_name::label("  Robin's  MacBook!! ").as_deref(), Some("robin-s-macbook"));
        assert_eq!(filament_peerloop::device_name::label("home.box").as_deref(), Some("home-box"));
        assert_eq!(filament_peerloop::device_name::label("--a__b--").as_deref(), Some("a-b"));
        assert_eq!(filament_peerloop::device_name::label("home-box").as_deref(), Some("home-box"));
        assert_eq!(filament_peerloop::device_name::label("!!!"), None);
        assert_eq!(filament_peerloop::device_name::label(""), None);
        // Same characters as the hostname default for a single label.
        for h in ["home-box", "Robin-MacBook", "desk_1", "Ünïcode box"] {
            assert_eq!(filament_peerloop::device_name::label(h).unwrap(), filament_peerloop::device_name::host_name(h), "{h}");
        }
        // A mesh label is at most 63 characters.
        assert!(filament_peerloop::device_name::label(&"a".repeat(80)).unwrap().len() <= 63);
    }

    #[test]
    fn exact_match_wins_even_when_a_fuzzy_one_exists() {
        let known = names(&["home-box", "homebox"]);
        assert_eq!(resolve("homebox", &known), Resolution::Exact("homebox".into()));
        assert_eq!(resolve("home-box", &known), Resolution::Exact("home-box".into()));
    }

    #[test]
    fn forgiving_lookup_finds_the_one_device() {
        let known = names(&["home-box", "desk", "pixel-7"]);
        for typed in ["homebox", "HomeBox", "home box", "HOME-BOX", "home_box"] {
            assert_eq!(resolve(typed, &known), Resolution::Unique("home-box".into()), "{typed}");
        }
        assert_eq!(resolve("Pixel 7", &known), Resolution::Unique("pixel-7".into()));
        assert_eq!(resolve("laptop", &known), Resolution::NoMatch);
        assert_eq!(resolve("!!!", &known), Resolution::NoMatch);
    }

    #[test]
    fn two_candidates_are_never_guessed() {
        let known = names(&["home-box", "homebox-2", "home-b-ox"]);
        match resolve("HomeBox", &known) {
            Resolution::Ambiguous(hits) => {
                assert_eq!(hits, names(&["home-box", "home-b-ox"]));
                let msg = ambiguous_msg("HomeBox", &hits);
                assert!(msg.contains("home-box") && msg.contains("home-b-ox"), "{msg}");
                // Classified as an unknown device (exit 3) by its text too.
                assert!(msg.starts_with("no device named"), "{msg}");
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
        let known: Vec<Known> = known.iter().map(|n| Known::named(n)).collect();
        let err = resolve_arg_in("HomeBox", &known).unwrap_err();
        assert_eq!(crate::exit_codes::classify(&err), crate::exit_codes::ExitKind::UnknownDevice);
    }

    #[test]
    fn device_prefixed_targets_keep_their_tail() {
        let known = vec![Known::named("home-box")];
        assert_eq!(resolve_prefixed("HomeBox:5432", &known, true).unwrap(), "home-box:5432");
        assert_eq!(resolve_prefixed("homebox:dir/a:b", &known, false).unwrap(), "home-box:dir/a:b");
        assert_eq!(resolve_prefixed("nobody:22", &known, true).unwrap(), "nobody:22");
        assert_eq!(resolve_prefixed("5432", &known, true).unwrap(), "5432");
    }

    fn rec(name: &str, key: [u8; 32]) -> serde_json::Value {
        serde_json::json!({ "label": name, "deviceKey": hex::encode(key), "deviceCert": { "devicePub": hex::encode(key) } })
    }

    /// A key-joined device is known by its key name, or by the petname of a
    /// record that carries its key; never twice, and never by a name it chose.
    /// `send --to dovm` answered "no known device by that name" for a device
    /// `devices` lists: the verb was left out of the set that resolves a typed
    /// name against the link-labelled list.
    #[test]
    fn send_to_resolves_the_name_a_link_says() {
        let send = Cmd::Send {
            paths: vec![], code: false, word: None, remember: None, room: None,
            to: Some("dovm".into()), name: None, timeout: None, auth_key: None,
        };
        assert!(takes_device(&send));
    }

    #[test]
    fn an_unknown_device_says_so_when_this_device_was_refused() {
        assert_eq!(refusal_note("dovm", None), "");
        let revoked = crate::daemon_health::Held { refused: filament_peerloop::refusal::Refused::plain("device revoked"), claimed: false };
        let said = refusal_note("dovm", Some(&revoked));
        assert!(said.contains("refused this device: device revoked") && said.contains("join again"), "{said}");
    }

    /// The address a verb resolved (a key name) handed on to another
    /// tunlion (the `tunlion nc` of an ssh ProxyCommand) is that device
    /// exactly: no line. A partial name gets the one line, naming the device
    /// by its name, never by its key name (`ssh build-1` printed
    /// "dee14e84c0c69ce039d3 \u{2192} dee14e84c0c69ce039d3", 2027-01-01).
    #[test]
    fn an_address_resolves_exactly_and_the_note_names_the_device() {
        use filament_peerloop::device_ref::DeviceRef;
        let key = [0xde; 32];
        let addr = DeviceRef::for_key(&key, None).key_name;
        let known = vec![Known { name: "build-1".into(), key: Some(key), addr: Some(addr.clone()), is_self: false }];
        assert_eq!(resolve_known(&addr, &known), Resolution::Exact(addr.clone()));
        assert_eq!(resolve_known(&addr.to_ascii_uppercase(), &known), Resolution::Exact(addr.clone()));
        assert_eq!(resolved_note(&addr, &addr, &known), None);
        assert_eq!(resolved_note("build-1", &addr, &known), None);
        assert_eq!(resolved_note("bui", &addr, &known).as_deref(), Some("  bui \u{2192} build-1"));
        assert_eq!(resolve_known(&hex::encode(key), &known), Resolution::Unique(addr.clone()), "the full key is a key match");
        assert_eq!(resolved_note(&hex::encode(key), &addr, &known).as_deref(), Some(format!("  {} \u{2192} build-1", hex::encode(key)).as_str()));
    }

    #[test]
    fn an_enrolled_device_is_addressed_by_the_name_its_link_says() {
        use filament_peerloop::device_ref::{short_key, DeviceRef};
        let (a, b) = ([0xa1; 32], [0xb2; 32]);
        let known = known_from(&[], &[], &union_member_keys(&[a], &[a, b]));
        assert_eq!(known.len(), 2, "one device is known once, whichever way it is a member");
        let labels: std::collections::HashMap<[u8; 32], String> =
            [(a, "dovm".to_string()), (b, short_key(&b))].into();
        let known = with_member_labels(known, &labels);
        assert_eq!(resolve_arg_in("dovm", &known).unwrap(), DeviceRef::for_key(&a, None).key_name);
        // A device whose link says nothing usable keeps its key name.
        let kb = DeviceRef::for_key(&b, None).key_name;
        assert_eq!(resolve_arg_in(&kb, &known).unwrap(), kb);
    }

    #[test]
    fn a_key_member_is_known_by_its_petname_else_its_key_name() {
        let (a, b) = ([0xa1; 32], [0xb2; 32]);
        let known = known_from(&[rec("runner-1", b)], &names(&["home-box"]), &[a, b]);
        let names_of: Vec<&str> = known.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names_of, vec!["runner-1", "home-box", "a1a1a1a1a1a1a1a1a1a1"]);
        assert_eq!(known[2].key, Some(a));
        assert_eq!(known.iter().filter(|k| k.key == Some(b)).count(), 1);
    }

    #[test]
    fn a_key_name_or_unique_key_prefix_resolves_to_the_device() {
        let (a, b) = ([0xa1; 32], [0xb2; 32]);
        let known = known_from(&[rec("runner-1", b)], &names(&["home-box"]), &[a, b]);
        let full_a = hex::encode(a);
        for typed in ["a1a1a1a1a1a1a1a1a1a1"] {
            assert_eq!(resolve_known(typed, &known), Resolution::Exact("a1a1a1a1a1a1a1a1a1a1".into()));
        }
        for typed in [full_a.as_str(), &full_a[..30], &full_a.to_ascii_uppercase()[..24]] {
            assert_eq!(resolve_known(typed, &known), Resolution::Unique("a1a1a1a1a1a1a1a1a1a1".into()), "{typed}");
        }
        // A key member a record names without a pairing goes by its key name.
        assert_eq!(resolve_known(&hex::encode(b), &known), Resolution::Unique("b2b2b2b2b2b2b2b2b2b2".into()));
        assert_eq!(resolve_known("runner-1", &known), Resolution::Exact("b2b2b2b2b2b2b2b2b2b2".into()));
        // A key prefix of 4 or more characters is enough; fewer, or a prefix of nothing: no match.
        assert_eq!(resolve_known(&full_a[..16], &known), Resolution::Unique("a1a1a1a1a1a1a1a1a1a1".into()));
        assert_eq!(resolve_known(&full_a[..3], &known), Resolution::NoMatch);
        assert_eq!(resolve_known("cccccccccccccccccccc", &known), Resolution::NoMatch);
    }

    /// A key member a local record names without a pairing is resolved by
    /// that petname, and requests go by its key name (the daemon places an
    /// unproved link by its key, never by a petname).
    #[test]
    fn a_petnamed_key_member_is_addressed_by_its_key_name() {
        let (a, b) = ([0xa1; 32], [0xb2; 32]);
        let known = known_from(&[rec("runner-1", a), rec("laptop", b)], &names(&["laptop"]), &[a, b]);
        assert_eq!(resolve_known("runner-1", &known), Resolution::Exact("a1a1a1a1a1a1a1a1a1a1".into()));
        assert_eq!(resolve_known("Runner 1", &known), Resolution::Unique("a1a1a1a1a1a1a1a1a1a1".into()));
        assert_eq!(resolve_known(&hex::encode(a), &known), Resolution::Unique("a1a1a1a1a1a1a1a1a1a1".into()));
        // A paired device is shown by its petname and addressed by its key too.
        assert_eq!(resolve_known("laptop", &known), Resolution::Exact("b2b2b2b2b2b2b2b2b2b2".into()));
        assert_eq!(resolve_known(&hex::encode(b), &known), Resolution::Unique("b2b2b2b2b2b2b2b2b2b2".into()));
    }

    #[test]
    fn a_key_prefix_of_two_devices_is_refused() {
        let mut a = [0x11; 32];
        let mut b = [0x11; 32];
        a[31] = 1;
        b[31] = 2;
        let known = known_from(&[], &[], &[a, b]);
        // Both have the same key name, so the key name alone is ambiguous too.
        let kn = filament_peerloop::device_ref::DeviceRef::for_key(&a, None).key_name;
        assert!(matches!(resolve_known(&kn, &known), Resolution::Ambiguous(_)), "one name, two keys");
        let err = resolve_arg_in(&hex::encode(a)[..40], &known).unwrap_err();
        assert_eq!(crate::exit_codes::classify(&err), crate::exit_codes::ExitKind::UnknownDevice);
        // The full key is unique.
        assert!(matches!(resolve_known(&hex::encode(b), &known), Resolution::Unique(_)));
    }

    /// A name the mesh cannot serve (the search label `b`, a host-file name,
    /// all digits) is refused when it is chosen: a device so named would have
    /// no DNS name anywhere, silently.
    #[test]
    fn a_sentence_names_the_device_a_request_addressed_by_key() {
        let key = [0x22; 32];
        let known = addressed_by_key(vec![Known { name: "laptop".into(), key: Some(key), addr: None, is_self: false }]);
        let kn = known[0].addr.clone().unwrap();
        assert_eq!(address_shown_in(&kn, &known), "laptop");
        assert_eq!(address_shown_in("nobody", &known), "nobody");
    }

    #[test]
    fn a_sentence_that_carries_an_address_names_the_device() {
        let known = addressed_by_key(vec![Known { name: "laptop".into(), key: Some([0x22; 32]), addr: None, is_self: false }]);
        let kn = known[0].addr.clone().unwrap();
        assert_eq!(named_for_display(&format!("link to '{kn}' died during exec"), &known), "link to 'laptop' died during exec");
        assert_eq!(named_for_display("nothing to change", &known), "nothing to change");
    }

    /// B2: a printed command names a device by its label only when this
    /// resolver takes the label, exactly, to that device; else by its key
    /// name. Two devices drawn alike, a label with a space, or a label that
    /// is another device's name all print the key name.
    #[test]
    fn a_printed_command_names_what_the_resolver_resolves() {
        let (a, b, c) = ([0x41; 32], [0x42; 32], [0x43; 32]);
        let kn = |k: &[u8; 32]| filament_peerloop::device_ref::DeviceRef::for_key(k, None).key_name;
        let known = addressed_by_key(vec![
            Known { name: "dovm".into(), key: Some(a), addr: None, is_self: false },
            Known { name: "my mac".into(), key: Some(b), addr: None, is_self: false },
            Known { name: "pixel".into(), key: Some(c), addr: None, is_self: false },
        ]);
        assert_eq!(command_name_in("dovm", &kn(&a), &known), "dovm");
        assert_eq!(command_name_in("my mac", &kn(&b), &known), kn(&b), "not one word");
        assert_eq!(command_name_in("pixel", &kn(&a), &known), kn(&a), "the label is another device's name");
        assert_eq!(command_name_in("DOVM", &kn(&a), &known), kn(&a), "only an exact name");
        let twice = addressed_by_key(vec![
            Known { name: "dovm".into(), key: Some(a), addr: None, is_self: false },
            Known { name: "dovm".into(), key: Some(c), addr: None, is_self: false },
        ]);
        assert_eq!(command_name_in("dovm", &kn(&a), &twice), kn(&a), "two devices go by it");
    }

    #[test]
    fn a_record_holds_its_own_key() {
        let key = [0x33; 32];
        let r = serde_json::json!({"label": "b", "deviceKey": hex::encode(key), "deviceCert": {"devicePub": hex::encode(key)}});
        assert_eq!(record_key(&r), Some(key));
        assert_eq!(record_key(&serde_json::json!({"label": "b"})), None);
    }

    #[test]
    fn a_name_the_mesh_cannot_serve_is_refused_when_chosen() {
        for bad in ["b", "B", "localhost", "12345"] {
            let err = normalize_new_name(bad).unwrap_err();
            assert_eq!(crate::exit_codes::classify(&err), crate::exit_codes::ExitKind::Usage, "{bad}");
        }
        assert_eq!(normalize_new_name("bee").unwrap(), "bee");
    }

    #[test]
    fn a_name_with_nothing_usable_is_refused() {
        let err = normalize_new_name("!!!").unwrap_err();
        assert_eq!(crate::exit_codes::classify(&err), crate::exit_codes::ExitKind::Usage);
        assert_eq!(normalize_new_name("Home Box").unwrap(), "home-box");
        // A key-name-shaped name is refused: it would shadow `exec <key name>`.
        assert!(normalize_new_name("04531072c5bb18c0a89e").is_err());
        assert!(normalize_new_name(&"ab".repeat(32)).is_err());
        assert_eq!(normalize_new_name("04531072c5bb18c0a89").unwrap(), "04531072c5bb18c0a89");
    }

    #[test]
    fn add_kind_words_are_not_names() {
        for k in ["device", "person", "runner", "", "Device"] {
            assert!(is_add_kind(k), "{k}");
        }
        assert!(!is_add_kind("home-box"));
    }
}

/// The overlay addresses `addr` shows for a device: the v6 derived from its
/// key when the resolver knows one (an address is the hash of the key, so no
/// pairing record is needed), else the record's stored one; the v4 only when
/// the key holds it as the daemon decides (`held`, `l3::v4_owner`), since a v4
/// address can be shared and then routes to its holder. When it was last seen
/// and how it is reached are not here: they are the `devices` row's. Pure.
pub(crate) fn addr_facts(
    key: Option<[u8; 32]>,
    stored: Option<(Option<String>, Option<String>)>,
    held: &filament_peerloop::l3::v4_owner::Held,
) -> (Option<String>, Option<String>) {
    match key {
        Some(k) => (Some(filament_overlay::addr_from_pubkey(&k).to_string()), held.held_by(&k).map(|a| a.to_string())),
        None => (stored.and_then(|(v6, _)| v6), None),
    }
}

#[cfg(test)]
mod one_row_tests {
    use super::*;

    /// A pairing made by a code holds no certificate, so the record's own key
    /// is empty; the device is still the owner's `mac` (an Enrol). `devices`
    /// listed it twice ("mac unknown", "mac online"): the record's row and the
    /// enrolled device's row. A row the records already resolved to that key
    /// leaves nothing unlisted.
    #[test]
    fn a_certless_pairing_and_the_enrolled_device_it_is_are_one_row() {
        let mac = [5u8; 32];
        let other = [6u8; 32];
        let record = serde_json::json!({ "name": "mac", "secret": "s" });
        assert_eq!(enrolled_unlisted(&[mac, other], &[record.clone()], &[mac]), vec![other]);
        assert_eq!(enrolled_unlisted(&[mac], &[record], &[]), vec![mac], "nothing claimed it: it is listed");
    }
}

#[cfg(test)]
mod pairing_lookup_tests {
    use super::*;

    /// A paired device is reached by its key name too: the resolver hands
    /// verbs the key name, and the pairing is filed under the device's name.
    #[test]
    fn a_pairing_is_found_by_the_key_name_the_resolver_hands_out() {
        let key = [9u8; 32];
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        let paired = vec![filament_peerloop::recv::store::Pairing::bind(key, "sec".to_string(), "alpha".to_string())];
        let pending = vec![("fresh".to_string(), "psec".to_string())];
        let given = std::collections::HashMap::new();
        assert_eq!(pairing_in(&paired, &pending, &given, "alpha").unwrap().1, "sec");
        assert_eq!(pairing_in(&paired, &pending, &given, &key_name).unwrap().1, "sec");
        assert!(pairing_in(&[], &[], &given, &key_name).is_none());
        assert_eq!(pairing_in(&paired, &pending, &given, "fresh").unwrap().1, "psec", "a pending record is dialed by its label");
    }
}

#[cfg(test)]
mod mount_target_tests {
    use super::*;

    /// `mount boxb:/dir` and `mount boxb /dir` name the device the way every
    /// other verb does: the member's key name, which is what the daemon places
    /// its link by. Before, mount passed the typed name through and the daemon
    /// found no link under it.
    #[test]
    fn mount_addresses_a_member_by_the_name_every_verb_resolves_to() {
        let key = [5u8; 32];
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        let known = vec![Known { name: "boxb".into(), key: Some(key), addr: Some(key_name.clone()), is_self: false }];
        assert_eq!(mount_peer_in("boxb:/srv", false, &known).unwrap(), format!("{key_name}:/srv"));
        assert_eq!(mount_peer_in("boxb", true, &known).unwrap(), key_name);
        assert_eq!(mount_peer_in("nobody:/x", false, &known).unwrap(), "nobody:/x");
    }
}

#[cfg(test)]
mod member_only_tests {
    use super::*;

    /// A member the owner named `boxb` (no pairing here) is a member-only
    /// device by the name the owner gave it, not only by its key name: every
    /// verb asks the one resolver (`key_named`), so `mount boxb` and `sync boxb`
    /// meet the same answer `exec boxb` does.
    #[test]
    fn a_member_is_known_by_the_name_the_owner_gave_it() {
        let (member, other) = ([7u8; 32], [8u8; 32]);
        let known = vec![
            Known { name: "boxb".into(), key: Some(member), addr: None, is_self: false },
            Known { name: "paired".into(), key: Some(other), addr: None, is_self: false },
        ];
        let given: std::collections::HashMap<[u8; 32], String> = [(member, "boxb".to_string())].into();
        let members = vec![member, other];
        let paired = vec!["paired".to_string()];
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&member, None).key_name;
        assert!(member_only_in(&paired, &known, &given, &members, "boxb"));
        assert!(member_only_in(&paired, &known, &given, &members, &key_name));
        assert!(!member_only_in(&paired, &known, &given, &members, "paired"), "a pairing is not member-only");
        assert!(!member_only_in(&paired, &known, &given, &members, "nobody"));
    }
}

#[cfg(test)]
mod addr_tests {
    use super::*;

    /// `addr` for a device with an owner Enrol and no pairing record used to
    /// say "no device named": the one resolver knows it by key.
    fn held(claims: &[([u8; 32], u64)]) -> filament_peerloop::l3::v4_owner::Held {
        use filament_peerloop::l3::v4_owner::{decide, Claim, Rank};
        let cs: Vec<_> = claims
            .iter()
            .map(|(k, n)| (filament_overlay::addr_v4_from_pubkey(k), Claim { key: *k, rank: Rank::Outside, first: Some(*n) }))
            .collect();
        decide(&cs)
    }

    #[test]
    fn a_device_known_only_by_key_has_an_address() {
        let key = [9u8; 32];
        let (v6, v4) = addr_facts(Some(key), None, &held(&[(key, 0)]));
        assert_eq!(v6.unwrap(), filament_overlay::addr_from_pubkey(&key).to_string());
        assert!(v4.is_some());
        // A v4 address is shown only for the key that holds it: one nobody
        // decided, or a stored one from a record, is never printed.
        assert_eq!(addr_facts(Some(key), None, &held(&[])).1, None);
        let stored = Some((Some("fdf1::9".to_string()), Some("198.18.0.9".to_string())));
        assert_eq!(addr_facts(None, stored, &held(&[])), (Some("fdf1::9".to_string()), None));
        // And the name it is asked by resolves to that key: its signed name,
        // or the key name the listing prints.
        let known = vec![Known { name: "dovm".into(), key: Some(key), addr: None, is_self: false }];
        let given: std::collections::HashMap<[u8; 32], String> = [(key, "dovm".to_string())].into();
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        for asked in ["dovm", key_name.as_str()] {
            assert_eq!(key_named(&known, &given, asked), Some(key), "{asked}");
        }
    }

    /// Two keys that derive one v4 address: `addr` prints it for the key
    /// that holds it and for no other, as the daemon routes it.
    #[test]
    fn addr_shows_a_shared_v4_address_only_for_its_holder() {
        let mut seen = std::collections::HashMap::new();
        let (a, b) = (0u64..)
            .find_map(|i| {
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&i.to_le_bytes());
                seen.insert(filament_overlay::addr_v4_from_pubkey(&k), k).map(|j| (j, k))
            })
            .unwrap();
        let h = held(&[(a, 0), (b, 1)]);
        assert!(addr_facts(Some(a), None, &h).1.is_some());
        assert_eq!(addr_facts(Some(b), None, &h).1, None);
    }
}

/// How a device is NAMED ON A SCREEN: its owner-signed name when `name` is the
/// key name a verb was handed (name resolution turns `dovm` into the key name
/// that addresses it), else `name` as given. Display only: what is sent or
/// matched stays the key name.
pub(crate) fn shown(name: &str) -> String {
    // Only a key name is ever shown otherwise: a name is not read against the
    // store at all.
    if !filament_peerloop::device_ref::DeviceRef::is_key_name(name) {
        return name.to_string();
    }
    // The name the device list gives the address (`known_shown`: a pairing's
    // record name, a member's label, the owner's signed name), else the
    // owner's signed name for the key. Given names alone are not the whole
    // list: a device this one knows by its pairing or its label has no signed
    // name, and the forward lines named it by its key (forward-refusal gates
    // E and F, "ca97221c8a8375d5e8eb:39998 refused").
    shown_known(name, &known_shown(), &given_names_here())
}

/// [`shown`] over the device list and the given names. Pure.
pub(crate) fn shown_known(name: &str, known: &[Known], given: &std::collections::HashMap<[u8; 32], String>) -> String {
    let listed = address_shown_in(name, known);
    if listed != name {
        return listed;
    }
    shown_in(name, given)
}

/// The address a verb was handed for a device: its key name for a member,
/// else the name it resolved to. It does NOT implement `Display` (nor
/// `Debug`, nor `Deref`), and its field is private to this module, so it
/// reaches output only through [`DeviceAddr::shown`] (a sentence: the name a
/// person knows the device by) or [`DeviceAddr::address_form`] (a request,
/// an argument, a file name: the address itself). The compiler is the guard
/// for every variable that holds one, whatever it is called.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DeviceAddr(String);

impl DeviceAddr {
    /// The address a verb was handed (already resolved by the verb's entry).
    pub(crate) fn new(address: impl Into<String>) -> DeviceAddr {
        DeviceAddr(address.into())
    }

    /// The device as a sentence names it ([`shown`]).
    pub(crate) fn shown(&self) -> String {
        shown(&self.0)
    }

    /// The address itself, for what a program reads ([`address_form`]).
    pub(crate) fn address_form(&self) -> &str {
        address_form(&self.0)
    }

    /// The address of the device with `key`: its key name.
    pub(crate) fn for_key(key: &[u8; 32]) -> DeviceAddr {
        DeviceAddr(filament_peerloop::device_ref::DeviceRef::for_key(key, None).key_name)
    }
}

/// The stored record of `device`, from `records`: THE way from a device to its
/// record. A device the resolver addresses by its key name is found by the
/// key its record holds, never by a label (two records can go by one label,
/// and a key name is no record's label); an address that is not a key name
/// is the label of a record (one no link has proven a key for, or one picked
/// from the pairing list), found by that label. A record lookup takes a
/// `DeviceAddr`, so a name-shaped string cannot reach one
/// (`crates/tunlion-source-guards/tests/device_record_guard.rs`). Pure.
pub(crate) fn record_in<'a>(records: &'a [serde_json::Value], device: &DeviceAddr) -> Option<&'a serde_json::Value> {
    let address = device.0.as_str();
    if filament_peerloop::device_ref::DeviceRef::is_key_name(address) {
        return records.iter().find(|r| {
            record_key(r).is_some_and(|k| filament_peerloop::device_ref::DeviceRef::for_key(&k, None).key_name == address)
        });
    }
    records.iter().find(|r| filament_peerloop::recv::store::record_label(r) == Some(address))
}

/// [`record_in`] over the records as every reader lists them (the listing's
/// snapshot inside a scope, else the store).
pub(crate) fn device_record(device: &DeviceAddr) -> Option<serde_json::Value> {
    record_in(&crate::listing_snapshot::device_records(), device).cloned()
}

/// The ADDRESS a device goes by in something a program reads, not a person:
/// an argument a command line passes on (`forward <address>:<port>`, an ssh
/// host alias), a file name, a prefix matched against names. The explicit
/// counterpart of [`shown`]: a sentence names a device with `shown`, a
/// machine string carries its address with this, and the names guard
/// (`crates/tunlion-source-guards/tests/route_words_guard.rs`) accepts no
/// third way. Pure (the address as it is).
pub(crate) fn address_form(address: &str) -> &str {
    address
}

/// [`shown`] over the given names. Pure.
pub(crate) fn shown_in(name: &str, given: &std::collections::HashMap<[u8; 32], String>) -> String {
    if !filament_peerloop::device_ref::DeviceRef::is_key_name(name) {
        return name.to_string();
    }
    let mut hits = given.iter().filter(|(k, _)| filament_peerloop::device_ref::DeviceRef::typed_matches_key(name, k));
    match (hits.next(), hits.next()) {
        (Some((_, n)), None) => n.clone(),
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod shown_tests {
    use super::*;

    /// A device known by its pairing or label (no signed name) is shown by
    /// that name, not its key: the device list is the first source.
    #[test]
    fn a_device_known_by_its_listing_is_shown_by_that_name_not_its_key() {
        let key = [0xca; 32];
        let kn = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        let known = vec![Known { name: "bravo".into(), key: Some(key), addr: Some(kn.clone()), is_self: false }];
        let none = std::collections::HashMap::new();
        assert_eq!(shown_known(&kn, &known, &none), "bravo", "listed by its pairing name");
        let given: std::collections::HashMap<[u8; 32], String> = [(key, "studio".to_string())].into();
        assert_eq!(shown_known(&kn, &[], &given), "studio", "else the owner's signed name");
        assert_eq!(shown_known(&kn, &[], &none), kn, "else the key name, as it is");
    }

    /// No screen prints a key name for a device that has a signed name.
    #[test]
fn an_enrol_always_carries_a_name() {
    let mut taken = std::collections::BTreeMap::new();
    for (dev, want) in [([0x1b; 32], ""), ([0x2c; 32], "!!!"), ([0x3d; 32], "home box")] {
        let o = enrol_named_among(&mut taken, dev, None, want);
        let tunlion_objects::Object::Enrol { name, .. } = o else { panic!("an Enrol") };
        let name = name.unwrap_or_else(|| panic!("{want:?}: the Enrol carries no name"));
        assert!(!name.is_empty());
        if want == "home box" {
            assert_eq!(name, "home-box");
        } else {
            assert!(name.starts_with("device-"), "{want:?}: {name}");
        }
    }
    let names: std::collections::BTreeSet<_> = taken.values().collect();
    assert_eq!(names.len(), 3, "each its own name: {taken:?}");
}

#[test]
    fn a_key_name_is_shown_as_the_signed_name() {
        let key = [7u8; 32];
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        let given: std::collections::HashMap<[u8; 32], String> = [(key, "dovm".to_string())].into();
        assert_eq!(shown_in(&key_name, &given), "dovm");
        assert_eq!(shown_in("dovm", &given), "dovm", "a name is shown as it is");
        assert_eq!(shown_in(&key_name, &Default::default()), key_name, "no signed name: the key name stays");
    }
}

#[cfg(test)]
mod row_resolver_tests {
    use super::*;

    /// A record holding a certificate is addressed by its key name; the record
    /// verbs must still get the record's own name (revocation-live IB).
    #[test]
    fn a_certified_record_resolves_to_its_record_name_for_record_verbs() {
        let key = [0xcdu8; 32];
        let known = addressed_by_key(vec![Known { name: "gamma".into(), key: Some(key), addr: None, is_self: false }]);
        let key_name = filament_peerloop::device_ref::DeviceRef::for_key(&key, None).key_name;
        assert_eq!(resolve_arg_in("gamma", &known).unwrap(), key_name, "a request goes by key");
        let rec = |k: &[u8; 32]| (*k == key).then(|| "gamma".to_string());
        assert_eq!(resolve_row_in("gamma", &known, rec).unwrap(), "gamma");
        assert_eq!(resolve_row_in(&key_name, &known, rec).unwrap(), "gamma");
        // A name no record holds is left for the verb to refuse in its words.
        assert_eq!(resolve_row_in("nobody", &known, rec).unwrap(), "nobody");
    }

    /// mesh-matrix fuzz (user, 2): the owner renamed b twice. After the first
    /// signed rename the listing shows dev-b-r1 while b's fleet record keeps
    /// its label dev-b. The second `devices rename dev-b-r1 dev-b-r2` was
    /// turned into the record label dev-b, which the one resolver no longer
    /// maps to b (the signed name replaced it), so it made a local alias of
    /// the record instead of a signed rename. The device a rename addresses
    /// must be the device the person named, by every name the listing shows.
    #[test]
    fn a_second_rename_of_a_renamed_device_addresses_that_device() {
        let b = [0xb0u8; 32];
        let given: std::collections::HashMap<[u8; 32], String> = [(b, "dev-b-r1".to_string())].into();
        let known = with_given_names(
            addressed_by_key(vec![Known { name: "dev-b".into(), key: Some(b), addr: None, is_self: false }]),
            &given,
        );
        let rec = |k: &[u8; 32]| (*k == b).then(|| "dev-b".to_string());
        let owners = |k: &[u8; 32]| given.contains_key(k);
        let old = rename_target_in("dev-b-r1", &known, &given, owners, rec).unwrap();
        assert_eq!(key_named(&known, &given, &old), Some(b), "the rename addresses b, not a record label: {old}");
        // A record that is no member is still renamed by its record label.
        let r = [0x77u8; 32];
        let known = addressed_by_key(vec![Known { name: "printer".into(), key: Some(r), addr: None, is_self: false }]);
        let rec = |k: &[u8; 32]| (*k == r).then(|| "printer".to_string());
        assert_eq!(rename_target_in("printer", &known, &given, |_| false, rec).unwrap(), "printer");
    }
}

#[cfg(test)]
mod own_cut_tests {
    use super::*;
    use clap::Parser;
    use filament_peerloop::access_store::Standing;

    fn exec_to(peer: &str) -> Cmd {
        crate::Cli::try_parse_from(["tunlion", "exec", peer, "--", "true"]).unwrap().cmd.unwrap()
    }

    /// A frozen device that reaches for another is told it is frozen, not that
    /// the device it named is unknown (fleet-cert C, D, E).
    #[test]
    fn a_frozen_device_is_told_it_is_frozen_before_any_name_is_resolved() {
        let frozen = Standing::Frozen.word().map(|w| (w, own_standing_sentence(Standing::Frozen).unwrap()));
        let text = own_cut_refusal(&exec_to("alpha"), frozen.clone()).unwrap();
        assert!(text.contains("this device is frozen"), "{text}");
        assert!(!text.contains("no known device"), "{text}");
        // In good standing, or a command that reaches no device: nothing.
        assert_eq!(own_cut_refusal(&exec_to("alpha"), None), None);
        let status = crate::Cli::try_parse_from(["tunlion", "status"]).unwrap().cmd.unwrap();
        assert_eq!(own_cut_refusal(&status, frozen), None);
    }
}

#[cfg(test)]
mod record_names_tests {
    use super::{add_record_names, enrol_named_among, held_name_line};
    use serde_json::json;

    /// ONE NAME RULE: a code join under a held name is signed the suffixed
    /// name, and says the same line an owned key for that name says, with the
    /// name it was given and the command that frees the held one.
    #[test]
    fn a_held_name_is_given_suffixed_with_one_line_naming_the_remedy() {
        let (old, new) = ([0x11u8; 32], [0x22u8; 32]);
        let mut taken: std::collections::BTreeMap<[u8; 32], String> = [(old, "dev-c".to_string())].into();
        let line = held_name_line(&taken, Some(&new), "dev-c").expect("held");
        let obj = enrol_named_among(&mut taken, new, None, "dev-c");
        let tunlion_objects::Object::Enrol { name: Some(given), .. } = &obj else { panic!("{obj:?}") };
        assert_ne!(given, "dev-c");
        assert_eq!(line, filament_pair::pair_words::name_held("dev-c", "dev-c", Some(given)));
        assert!(line.contains("`tunlion remove dev-c`"), "{line}");
        assert_eq!(held_name_line(&taken, Some(&old), "dev-c"), None, "a device holds its own name");
    }

    /// A reset device re-joining under its old name, while a pairing record
    /// still holds that name for the old key, is named apart from it: the
    /// record for the new key cannot collide with the old one.
    #[test]
    fn a_name_a_pairing_holds_for_another_key_is_taken() {
        let (old, new) = ([0x11u8; 32], [0x22u8; 32]);
        let records = vec![json!({"label": "boxa", "secret": "s", "deviceKey": hex::encode(old)})];
        let mut taken = std::collections::HashMap::new();
        add_record_names(&mut taken, &records, &Default::default());
        let mut among: std::collections::BTreeMap<[u8; 32], String> = taken.into_iter().collect();
        let obj = enrol_named_among(&mut among, new, None, "boxa");
        assert!(matches!(&obj, tunlion_objects::Object::Enrol { name: Some(n), .. } if n != "boxa"), "{obj:?}");
        // The same key keeps its own name (its pairing is retired, not clashed with).
        let obj = enrol_named_among(&mut among, old, None, "boxa");
        assert!(matches!(&obj, tunlion_objects::Object::Enrol { name: Some(n), .. } if n == "boxa"), "{obj:?}");
        // An unbound record (no key yet) holds no name for anyone.
        let mut taken = std::collections::HashMap::new();
        add_record_names(&mut taken, &[json!({"label": "boxc", "secret": "s"})], &Default::default());
        assert!(taken.is_empty());
    }

    /// ONE NAME RULE: a removed device holds no name, its leftover pairing
    /// record included. A device joining under that name (no name given, so
    /// the one it announces) is signed it as it is, with no suffix and no
    /// line about a held name.
    #[test]
    fn a_removed_devices_record_holds_no_name() {
        let (old, new) = ([0x11u8; 32], [0x22u8; 32]);
        let records = vec![json!({"label": "dev-c", "deviceKey": hex::encode(old)})];
        let removed: std::collections::HashSet<[u8; 32]> = [old].into();
        let mut taken = std::collections::HashMap::new();
        add_record_names(&mut taken, &records, &removed);
        assert!(taken.is_empty(), "{taken:?}");
        let mut among: std::collections::BTreeMap<[u8; 32], String> = taken.into_iter().collect();
        let (want, _) = super::joiner_name(None, "dev-c");
        assert_eq!(held_name_line(&among, Some(&new), &want), None);
        let obj = enrol_named_among(&mut among, new, None, &want);
        assert!(matches!(&obj, tunlion_objects::Object::Enrol { name: Some(n), .. } if n == "dev-c"), "{obj:?}");
    }
}

#[cfg(test)]
mod joiner_name_tests {
    use super::{enrol_named_among, joiner_name};

    /// A code made without a name: the joiner gets the name it announced for
    /// itself, said as a default (the success line names `devices rename`).
    /// A name given when the code was made wins; a blank one is no name.
    #[test]
    fn a_joiner_without_a_given_name_takes_its_own() {
        assert_eq!(joiner_name(None, "named-joiner"), ("named-joiner".to_string(), true));
        assert_eq!(joiner_name(Some(""), "named-joiner"), ("named-joiner".to_string(), true));
        assert_eq!(joiner_name(Some("  "), "named-joiner"), ("named-joiner".to_string(), true));
        assert_eq!(joiner_name(Some(" phone "), "named-joiner"), ("phone".to_string(), false));
    }

    /// Two devices announcing the same name keep the one name rule: the
    /// second is given the suffixed name, as a given name would be.
    #[test]
    fn an_announced_name_already_held_is_suffixed_like_a_given_one() {
        let (old, new) = ([0x11u8; 32], [0x22u8; 32]);
        let mut taken: std::collections::BTreeMap<[u8; 32], String> = [(old, "laptop".to_string())].into();
        let (want, _) = joiner_name(None, "laptop");
        let obj = enrol_named_among(&mut taken, new, None, &want);
        let tunlion_objects::Object::Enrol { name: Some(given), .. } = &obj else { panic!("{obj:?}") };
        assert!(given.starts_with("laptop-") && given != "laptop", "{given}");
    }
}
