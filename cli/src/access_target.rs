//! Naming devices, grantees and targets for the access commands (`grant`,
//! `revoke`, `never`, `freeze`, `unfreeze`, `remove`, `history`).
//!
//! A device is named by its full 64-hex key, by a unique hex prefix (at least
//! 8 characters) of a key the store knows, or by a name this device gave it
//! (a name the owner gave it), or this device's own name. A name another device
//! announced for itself is never used. Every screen that signs shows the full key next to the name.

pub(crate) use filament_peerloop::owner_words::{shown, MAX_SHOWN};
use std::collections::BTreeSet;

use anyhow::Result;
use filament_peerloop::access_store::{device_id, parse_device_id};
use std::collections::BTreeMap;

use filament_peerloop::access_store::GroupLabel;
use tunlion_objects::{DeviceKey, Grantee, GroupId, Object, Store, Target};

use crate::bail_usage;

/// Shortest hex prefix accepted for a device key.
const MIN_PREFIX: usize = 8;

/// Every device key the store mentions. Pure.
pub(crate) fn store_devices(store: &Store) -> BTreeSet<DeviceKey> {
    let mut out = BTreeSet::new();
    let mut add = |o: &Object| match o {
        Object::Enrol { device, .. }
        | Object::Remove { device }
        | Object::Freeze { device }
        | Object::Tag { device, .. }
        | Object::Untag { device, .. }
        | Object::SvcTag { device, .. }
        | Object::Redeem { device, .. }
        | Object::Left { device, .. } => {
            out.insert(*device);
        }
        Object::Pair { subject, .. } => {
            out.insert(*subject);
        }
        _ => {}
    };
    let mut signers = Vec::new();
    for (_, s) in store.iter() {
        match &s.object {
            Object::Batch { items } => items.iter().for_each(|i| add(&i.object)),
            o => add(o),
        }
        if matches!(s.object, Object::History { .. } | Object::Pair { .. } | Object::Publish { .. }) {
            signers.extend(s.signer.device_key());
        }
    }
    out.extend(signers);
    out
}

/// The candidates of an ambiguous match, for a person: by name only when
/// every name is distinct; where two share a name, each of those gets the
/// shortest key prefix (at least 8 characters) that tells it from the
/// others, and the line says why. `items` is (name, key hex). Pure.
pub(crate) fn name_candidates(items: &[(String, String)]) -> String {
    let shared = |n: &str| items.iter().filter(|(m, _)| m == n).count() > 1;
    let prefix = |hex: &str| {
        (8..=hex.len())
            .map(|l| &hex[..l])
            .find(|p| items.iter().filter(|(_, h)| h.starts_with(p)).count() == 1)
            .unwrap_or(hex)
            .to_string()
    };
    let list: Vec<String> = items
        .iter()
        .map(|(n, h)| if shared(n) { format!("{n} (key {})", prefix(h)) } else { n.clone() })
        .collect();
    let why = if items.iter().any(|(n, _)| shared(n)) { "; two share a name, so those are told apart by key" } else { "" };
    format!("{}{why}", list.join(", "))
}

/// The name this device gave `dk`, if it gave one.
pub(crate) fn petname_of(dk: &DeviceKey) -> Option<String> {
    if let Some(given) = crate::device_names::given_names_here().get(dk) {
        return Some(shown(given));
    }
    let id = device_id(dk);
    crate::devices_store::store()
        .devices_records()
        .iter()
        .find(|d| filament_peerloop::recv::store::record_key_hex(d) == Some(id.as_str()))
        .and_then(|d| filament_peerloop::recv::store::record_label(&d).map(shown))
}

/// Resolve a device argument against the store's keys and the owner-given names.
/// A key prefix is taken only when `prefix_ok`: the store's content decides
/// which keys a prefix can reach, so a run nobody watches names the full key.
/// A typed name is read by `device_names::resolve`, the one name-to-device rule
/// every verb shares. Pure: `names` are the names this device knows, and
/// `expose_peer` the one lookup that cannot be listed.
pub(crate) fn resolve_device_in(
    input: &str,
    known: &BTreeSet<DeviceKey>,
    names: &[(String, DeviceKey)],
    expose_peer: impl Fn(&str) -> Option<DeviceKey>,
    name_of: impl Fn(&DeviceKey) -> String,
    prefix_ok: bool,
) -> Result<DeviceKey> {
    let t = input.trim();
    if t.is_empty() {
        bail_usage!("name a device: its name here, or its key (see `tunlion grants` or `tunlion pending`)");
    }
    if let Some(dk) = parse_device_id(t) {
        return Ok(dk);
    }
    {
        use crate::device_names::{ambiguous_msg, resolve, Resolution};
        let listed: Vec<String> = names.iter().map(|(n, _)| n.clone()).collect();
        match resolve(t, &listed) {
            Resolution::Exact(n) | Resolution::Unique(n) => {
                if let Some((_, dk)) = names.iter().find(|(m, _)| *m == n) {
                    return Ok(*dk);
                }
            }
            Resolution::Ambiguous(hits) => bail_usage!("{}", ambiguous_msg(t, &hits)),
            Resolution::NoMatch => {}
        }
    }
    if let Some(dk) = expose_peer(t) {
        return Ok(dk);
    }
    let lower = t.to_ascii_lowercase();
    let hex = lower.chars().all(|c| c.is_ascii_hexdigit());
    if !prefix_ok && hex && lower.len() >= MIN_PREFIX {
        bail_usage!("'{t}' is part of a key: without a person at the prompt, give the device's full key or a name you gave it");
    }
    if lower.len() >= MIN_PREFIX && lower.chars().all(|c| c.is_ascii_hexdigit()) {
        let hits: Vec<&DeviceKey> = known.iter().filter(|k| device_id(k).starts_with(&lower)).collect();
        match hits.as_slice() {
            [one] => return Ok(**one),
            [] => {}
            many => bail_usage!(
                "'{t}' matches {} devices here: {}; name one of them",
                many.len(),
                name_candidates(&many.iter().map(|k| (name_of(k), device_id(k))).collect::<Vec<_>>())
            ),
        }
    }
    bail_usage!("no device '{t}' here: use a name you gave it, or its key (at least {MIN_PREFIX} hex characters)")
}

/// Resolve a device argument against the store and the owner-given names.
/// This device's own name means this device.
pub(crate) fn resolve_device(input: &str, store: &Store) -> Result<DeviceKey> {
    resolve_device_as(input, store, true)
}

/// `resolve_device` for freeze, unfreeze and remove: a key prefix only when a
/// person is at the prompt (`at_prompt`), who then sees the full key.
pub(crate) fn resolve_device_as(input: &str, store: &Store, at_prompt: bool) -> Result<DeviceKey> {
    // The one resolver every verb that takes a device asks (exec, reach,
    // devices), over the same labelled list: a device `devices` lists is
    // found by the name it is listed by (a join-key member by the name its
    // link says, a local record's name), never refused here while `exec`
    // takes it.
    if let Some(key) = crate::device_names::key_named(&crate::device_names::known_shown(), &crate::device_names::given_names_here(), input.trim()) {
        return Ok(key);
    }
    let mut names: Vec<(String, DeviceKey)> = crate::device_names::given_names_here()
        .into_iter()
        .map(|(key, name)| (name, key))
        .collect();
    if let Some(me) = crate::overlay::existing_pubkey_bytes() {
        names.push((crate::display_name(), me));
    }
    resolve_device_in(
        input,
        &store_devices(store),
        &names,
        crate::owner_proof::resolve_expose_peer_device_key,
        label,
        at_prompt,
    )
}

/// The name a rule, an ask or a grant sentence gives `dk`: the name the
/// device list gives it ([`crate::device_names::shown`]: the owner's signed
/// name, a record's name, a join-key member's link name, as `devices` lists
/// it), else the name this device gave it, else its short key. 2027-01-01
/// agent demo: `rules` said "0af3c3868855 may open a shell" of the device
/// `devices` listed as "agent".
pub(crate) fn label(dk: &DeviceKey) -> String {
    let key_name = filament_peerloop::device_ref::DeviceRef::for_key(dk, None).key_name;
    let listed = crate::device_names::shown(&key_name);
    if listed != key_name {
        return shown(&listed);
    }
    petname_of(dk).unwrap_or_else(|| device_id(dk)[..12].to_string())
}


/// Is `c` allowed in a name inside an approval prompt? An allowlist, not a
/// denylist: letters and digits (any script), spaces, and a short list of
/// plain punctuation. Everything else (quote look-alikes, format and
/// bidi controls, invisible fillers, symbols, emoji) is outside by
/// construction, including code points assigned after this list was
/// written -- a denylist gains a hole with each one.
fn prompt_char_allowed(c: char) -> bool {
    // Modifier letters that draw as prime marks (U+02B9/U+02BA) and the
    // Hangul filler letters that draw as blanks: letters by category,
    // quotes or nothing by eye, so they stay out explicitly.
    !matches!(c, '\u{02b9}' | '\u{02ba}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
        && (c.is_alphanumeric()
            || c == ' '
            || matches!(c, '\'' | '-' | '_' | '.' | ',' | '(' | ')' | '/' | '&' | ':' | '+' | '#' | '@' | '?'))
}

/// The prompt cleaning of one character: itself when allowed, else the one
/// visible replacement mark. A changed name is visible as changed (the
/// '?'s where the exotic characters were), never silently reshaped.
fn cleaned_prompt_char(c: char) -> char {
    if prompt_char_allowed(c) { c } else { '?' }
}

/// A name inside a prompt a person approves on: every character allowlisted
/// ([`prompt_char_allowed`]), the rest one visible mark, capped like
/// [`shown`]. It cannot close its own quotes, draw invisible words, or
/// smuggle a look-alike no denylist has met yet. Pure.
pub(crate) fn prompt_name(s: &str) -> String {
    let mut out: String = s.chars().map(cleaned_prompt_char).take(MAX_SHOWN).collect();
    if s.chars().count() > MAX_SHOWN {
        out.push_str("...");
    }
    out
}

/// What a rule's selector words are read against: each group's name (every
/// disputed name too) to its ids, by kind; whether a word is a file in this
/// directory; and the groups a command makes as it names them (`makes`, to
/// sign with it).
pub(crate) struct Words {
    pub(crate) device_groups: BTreeMap<String, Vec<GroupId>>,
    pub(crate) service_groups: BTreeMap<String, Vec<GroupId>>,
    pub(crate) is_file: fn(&str) -> bool,
    pub(crate) makes: std::cell::RefCell<Vec<Object>>,
}

impl Words {
    pub(crate) fn of(store: &Store) -> Words {
        let (_, svc_ids) = filament_peerloop::rules_view::group_kinds(store);
        let book = filament_peerloop::rules_view::group_book(
            store,
            None,
            &filament_peerloop::access_store::LocalState::default(),
            filament_peerloop::access_store::now_utc_secs(),
        );
        // A deleted group (nothing holds it) answers to no name: its name is
        // free, and `group:<name>` makes a new group, never the old one again.
        let held = filament_peerloop::rules_view::held_groups(
            store,
            None,
            &filament_peerloop::access_store::LocalState::default(),
            filament_peerloop::access_store::now_utc_secs(),
        );
        let (mut device_groups, mut service_groups): (BTreeMap<String, Vec<GroupId>>, BTreeMap<String, Vec<GroupId>>) =
            Default::default();
        for (g, (label, _)) in book.iter().filter(|(g, _)| held.contains(*g)) {
            let names = match label {
                GroupLabel::Named(n) => vec![n.clone()],
                GroupLabel::Disputed(ns) => ns.clone(),
            };
            let map = if svc_ids.contains(g) { &mut service_groups } else { &mut device_groups };
            for n in names {
                map.entry(n).or_default().push(*g);
            }
        }
        Words { device_groups, service_groups, is_file: file_here, makes: Default::default() }
    }

    /// The group of devices named `name`, if one is; two of that name are
    /// refused (a rename, or its id, tells them apart).
    fn group(&self, name: &str) -> Result<Option<GroupId>> {
        one_group(&self.device_groups, name)
    }

    fn service_group(&self, name: &str) -> Result<Option<GroupId>> {
        one_group(&self.service_groups, name)
    }

    /// `group:<name>`: the group of that name, or a new group made by this
    /// command (a `GroupMake` it signs with it); `group:<32 hex>` names a
    /// group by its id.
    pub(crate) fn group_or_new(&self, word: &str) -> Result<GroupId> {
        if let Some(id) = filament_peerloop::access_store::parse_group_id(word) {
            return Ok(id);
        }
        let name = group_name(word)?;
        if let Some(g) = self.group(&name)? {
            return Ok(g);
        }
        if self.service_group(&name)?.is_some() {
            bail_usage!("{name} is a group of services; a rule about devices names a group of devices");
        }
        let mut makes = self.makes.borrow_mut();
        if let Some(Object::GroupMake { group, .. }) =
            makes.iter().find(|o| matches!(o, Object::GroupMake { name: n, .. } if *n == name))
        {
            return Ok(*group);
        }
        let group = new_group_id();
        makes.push(Object::GroupMake { group, name });
        Ok(group)
    }
}

fn one_group(map: &BTreeMap<String, Vec<GroupId>>, name: &str) -> Result<Option<GroupId>> {
    match map.get(name).map(Vec::as_slice) {
        None | Some([]) => Ok(None),
        Some([one]) => Ok(Some(*one)),
        Some(many) => bail_usage!(
            "{} groups are named {}: rename one (`tunlion groups` shows them with their ids), or name one as group:<id>",
            many.len(),
            shown(name)
        ),
    }
}

/// A new group's id: random, so no two makers pick the same one.
pub(crate) fn new_group_id() -> GroupId {
    let mut id = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id).expect("system random");
    id
}

/// A fresh nonce for a `Tag`: what its `Untag` names.
pub(crate) fn new_nonce() -> [u8; 16] {
    new_group_id()
}

thread_local! {
    /// Each group's name for what this command prints, set once the store is
    /// open ([`set_group_labels`]).
    static LABELS: std::cell::RefCell<BTreeMap<GroupId, String>> = Default::default();
    /// The own mesh (the store's root), set with the labels: the grantee
    /// `expose --peer mine` signs is named "your own devices" by it.
    static OWN_MESH: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

/// The own mesh as [`set_group_labels`] read it, if a store was opened.
pub(crate) fn own_mesh() -> Option<[u8; 32]> {
    OWN_MESH.with(|m| m.get())
}

/// Read each group's name from `store` for what this command prints.
pub(crate) fn set_group_labels(store: &Store) {
    let book = filament_peerloop::rules_view::group_book(
        store,
        None,
        &filament_peerloop::access_store::LocalState::default(),
        filament_peerloop::access_store::now_utc_secs(),
    );
    let names = book
        .into_iter()
        .map(|(g, (l, _))| {
            (g, match l {
                GroupLabel::Named(n) => n,
                GroupLabel::Disputed(ns) => ns.join(" / "),
            })
        })
        .collect();
    LABELS.with(|l| *l.borrow_mut() = names);
    OWN_MESH.with(|m| m.set(Some(*store.root())));
}

/// Name a group for what this command prints (tests: a group made outside a
/// store).
#[cfg(test)]
pub(crate) fn put_group_label(g: GroupId, name: &str) {
    LABELS.with(|l| l.borrow_mut().insert(g, name.to_string()));
}

/// A group as this command prints it: its name, else its short id.
pub(crate) fn group_label(g: &GroupId) -> String {
    LABELS.with(|l| filament_peerloop::access_store::group_display(&l.borrow(), g))
}

/// Every group name this command knows, by id.
pub(crate) fn group_labels() -> BTreeMap<GroupId, String> {
    LABELS.with(|l| l.borrow().clone())
}

/// Is `w` the name of a file or directory in the current directory (what an
/// unquoted `*` expands to)?
pub(crate) fn file_here(w: &str) -> bool {
    !w.is_empty() && !w.contains('/') && std::path::Path::new(w).symlink_metadata().is_ok()
}

/// The refusal for words a shell made of an unquoted `*`: every word is a
/// file here and none names a device or a group. `None` when they are not
/// that. Pure but for `is_file` and `known`.
pub(crate) fn star_refusal(words: &[String], is_file: impl Fn(&str) -> bool, known: impl Fn(&str) -> bool) -> Option<String> {
    if words.is_empty() || !words.iter().all(|w| is_file(w) && !known(w)) {
        return None;
    }
    let shown: Vec<String> = words.iter().take(3).map(|w| shown(w)).collect();
    let more = if words.len() > 3 { ", ..." } else { "" };
    Some(format!(
        "your shell turned an unquoted * into the file names here ({}{more}): write '*' in quotes, or @all",
        shown.join(", ")
    ))
}

/// Is `g` a name a group may have: 1 to 64 characters, no space, and none of
/// `@` first (tunlion's computed sets), `*` (patterns), `:` or `/`.
pub(crate) fn group_name(g: &str) -> Result<String> {
    let g = g.trim();
    if g.starts_with('@') {
        bail_usage!("'{}': names starting with @ are the computed sets (@all, @default); a group's name never starts with @", shown(g));
    }
    if g.is_empty() || g.len() > 64 || g.chars().any(|c| c.is_whitespace() || matches!(c, '*' | ':' | '/')) {
        bail_usage!("invalid group name '{}': up to 64 characters, no spaces, no * : or /", shown(g));
    }
    Ok(g.to_string())
}

/// A word naming a computed set or a pattern, read the same on both sides.
enum Common {
    All,
    Default,
    Pattern(String),
}

fn common(t: &str) -> Result<Option<Common>> {
    if t == "*" || t == "@all" || t.eq_ignore_ascii_case("everyone") || t.eq_ignore_ascii_case("all") {
        return Ok(Some(Common::All));
    }
    if t == "@default" {
        return Ok(Some(Common::Default));
    }
    if t.starts_with('@') {
        bail_usage!("'{}' is not one of the computed sets: write @all (or '*') or @default", shown(t));
    }
    if t.contains('*') {
        if !tunlion_objects::pattern_ok(t) {
            bail_usage!("'{}' is not a pattern: letters, digits, - _ . and * (any run of characters), at most 64", shown(t));
        }
        return Ok(Some(Common::Pattern(t.to_string())));
    }
    Ok(None)
}

/// A bare name: a device, a group of devices or a group of services, or
/// none. A name that is a device and a group is refused: `group:<name>` says
/// which.
enum Bare {
    Device(DeviceKey),
    Group(GroupId),
    Services(GroupId),
}

fn bare(t: &str, store: &Store, words: &Words) -> Result<Bare> {
    let dgroup = words.group(t)?;
    let sgroup = if dgroup.is_none() { words.service_group(t)? } else { None };
    match resolve_device(t, store) {
        Ok(_) if dgroup.is_some() || sgroup.is_some() => bail_usage!(
            "'{}' is both a device and a group: write group:{} for the group, or the device's key",
            shown(t),
            shown(t)
        ),
        Ok(d) => Ok(Bare::Device(d)),
        Err(_) if dgroup.is_some() => Ok(Bare::Group(dgroup.unwrap_or_default())),
        Err(_) if sgroup.is_some() => Ok(Bare::Services(sgroup.unwrap_or_default())),
        Err(e) => {
            if let Some(why) = star_refusal(&[t.to_string()], words.is_file, |_| false) {
                bail_usage!("{why}");
            }
            if e.to_string().starts_with("no device") {
                bail_usage!(
                    "no device or group '{}' here: use a name you gave a device, a group's name (group:{} for a group with no members yet), @all or @default",
                    shown(t),
                    shown(t)
                );
            }
            Err(e)
        }
    }
}

/// Who a rule is about: a device, a group (`group:<name>` for one with no
/// members yet), `@all` or `*` (`everyone` too), `@default`, a pattern, or
/// `mesh:<hex>`. A group of services is refused: who is always devices.
pub(crate) fn parse_who(input: &str, store: &Store, words: &Words) -> Result<Grantee> {
    let t = input.trim();
    match common(t)? {
        Some(Common::All) => return Ok(Grantee::All),
        Some(Common::Default) => return Ok(Grantee::Default),
        Some(Common::Pattern(p)) => return Ok(Grantee::Pattern(p)),
        None => {}
    }
    if let Some(g) = t.strip_prefix("group:") {
        return Ok(Grantee::Group(words.group_or_new(g)?));
    }
    if let Some(m) = t.strip_prefix("mesh:") {
        return Ok(Grantee::Mesh(crate::owner_proof::decode_hex_32(m, "mesh id")?));
    }
    match bare(t, store, words)? {
        Bare::Device(d) => Ok(Grantee::Device(d)),
        Bare::Group(g) => Ok(Grantee::Group(g)),
        Bare::Services(_) => bail_usage!("{} is a group of services; who a rule is about is always devices", shown(t)),
    }
}

/// What a rule is on: a device, `<device>/<service>`, a group, a group of
/// services (`svcgroup:<name>`, or its bare name), `@all` or `*`,
/// `@default`, or a pattern. `None` is this device.
pub(crate) fn parse_on(input: Option<&str>, self_dev: DeviceKey, store: &Store, words: &Words) -> Result<Target> {
    let Some(t) = input.map(str::trim) else { return Ok(Target::Device(self_dev)) };
    match common(t)? {
        Some(Common::All) => return Ok(Target::All),
        Some(Common::Default) => return Ok(Target::Default),
        Some(Common::Pattern(p)) => return Ok(Target::Pattern(p)),
        None => {}
    }
    if let Some(g) = t.strip_prefix("group:") {
        return Ok(Target::Group(words.group_or_new(g)?));
    }
    if let Some(g) = t.strip_prefix("svcgroup:") {
        let name = group_name(g)?;
        return match words.service_group(&name)? {
            Some(id) => Ok(Target::ServiceGroup(id)),
            None => bail_usage!("no group of services named {} here", shown(&name)),
        };
    }
    if let Some((dev, svc)) = t.split_once('/') {
        if svc.is_empty() || svc.contains('/') {
            bail_usage!("a service is <device>/<service>, for example studio/jellyfin");
        }
        return Ok(Target::Service(resolve_device(dev, store)?, svc.to_string()));
    }
    Ok(match bare(t, store, words)? {
        Bare::Device(d) => Target::Device(d),
        Bare::Group(g) => Target::Group(g),
        Bare::Services(g) => Target::ServiceGroup(g),
    })
}

/// A rule's kinds must agree (typed groups): a service or a group of
/// services takes only `connect`, and connect is only to services (one
/// device's, a group of them, or a device's published ones). `None` when they
/// agree, else the sentence. Pure.
pub(crate) fn kind_refusal(verb: &tunlion_objects::GrantVerb, on: &Target) -> Option<String> {
    use tunlion_objects::GrantVerb;
    match (verb, on) {
        (GrantVerb::Connect, Target::Service(..) | Target::ServiceGroup(_) | Target::Device(_)) => None,
        (GrantVerb::Connect, _) => Some(
            "connect is to a service: --on <device>/<service>, a device, or a group of services (svcgroup:<name>)".into(),
        ),
        (_, Target::ServiceGroup(g)) => Some(format!("{} is a group of services: only connect is granted on it", group_label(g))),
        (GrantVerb::Use(_), Target::Service(..)) => Some("a service takes connect, not files, folders or shell".into()),
        _ => None,
    }
}

/// A never is on devices, not on a service: `None` when `on` may carry
/// one, else the sentence. Pure.
pub(crate) fn never_on_refusal(on: &Target) -> Option<String> {
    matches!(on, Target::Service(..) | Target::ServiceGroup(_))
        .then(|| "a never is on devices (a device, a group, @all, @default or a pattern), not on a service".to_string())
}

/// The kinds of `on` a rule form names, in the words `rules --json` gives a
/// side's `type`, each with a target of that kind.
fn on_kinds() -> Vec<(&'static str, Target)> {
    vec![
        ("device", Target::Device([0; 32])),
        ("all", Target::All),
        ("default", Target::Default),
        ("group", Target::Group([0; 16])),
        ("pattern", Target::Pattern("x*".into())),
        ("service", Target::Service([0; 32], "s".into())),
        ("service_group", Target::ServiceGroup([0; 16])),
    ]
}

/// What a rule form may offer, from the same checks `grant` and `never`
/// run, so a client never offers a sentence the CLI refuses: for a grant,
/// each verb (`route` for any `route:CIDR`) with the kinds of `on` it takes
/// ([`kind_refusal`]); for a never, the verbs it takes (`parse_use_verb`)
/// and the kinds of `on` ([`never_on_refusal`]). For `rules --json`
/// (`forms`). Pure.
pub(crate) fn rule_forms() -> serde_json::Value {
    let kinds = on_kinds();
    let mut grant = serde_json::Map::new();
    for (key, word) in [("shell", "shell"), ("files", "files"), ("folders", "folders"), ("connect", "connect"), ("route", "route:10.0.0.0/8")] {
        let Ok(verb) = crate::owner_proof::parse_grant_verb(word) else { continue };
        let on: Vec<&str> = kinds.iter().filter(|(_, t)| kind_refusal(&verb, t).is_none()).map(|(k, _)| *k).collect();
        grant.insert(key.into(), serde_json::json!(on));
    }
    let never_verbs: Vec<&str> = ["shell", "files", "folders", "connect"].into_iter().filter(|v| crate::owner_proof::parse_use_verb(v).is_ok()).collect();
    let never_on: Vec<&str> = kinds.iter().filter(|(_, t)| never_on_refusal(t).is_none()).map(|(k, _)| *k).collect();
    serde_json::json!({ "grant": grant, "never": { "verbs": never_verbs, "on": never_on } })
}

/// Who a grant is from, as [`parse_who`] reads it.
pub(crate) fn parse_grantee(input: &str, store: &Store) -> Result<Grantee> {
    parse_who(input, store, &Words::of(store))
}

/// What a grant is on, as [`parse_on`] reads it. `None` is this device.
pub(crate) fn parse_target(input: Option<&str>, self_dev: DeviceKey, store: &Store) -> Result<Target> {
    parse_on(input, self_dev, store, &Words::of(store))
}

/// Whether a grant on `target` is this device's own to sign (device layer):
/// this device, or one of its services. Anything else needs owner proof. Pure.
pub(crate) fn is_device_layer(target: &Target, self_dev: &DeviceKey) -> bool {
    matches!(target, Target::Device(d) | Target::Service(d, _) if d == self_dev)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_prompt_name_cannot_draw_its_own_quotes_or_blanks() {
        let n = prompt_name("a\u{02ba}b\u{2033}c\u{3003}d\u{301d}e\u{301e}f\u{201e}g\u{201f}h\u{05f4}i\u{ab}j\u{bb}k\"l");
        assert_eq!(n, "a?b?c?d?e?f?g?h?i?j?k?l", "quote look-alikes become the visible mark, never a quote");
        assert_eq!(prompt_name("x\u{fe0f}y\u{3164}z\u{115f}w\u{2800}v"), "x?y?z?w?v", "invisible fillers become the visible mark");
        assert_eq!(prompt_name("Alice's iPad (2) - studio.local"), "Alice's iPad (2) - studio.local", "plain names pass through unchanged");
        assert_eq!(prompt_name("caf\u{e9} \u{1f600}"), "caf\u{e9} ?", "letters stay; a symbol becomes the mark");
    }

    /// The allowlist itself: no cleaned name, over every Unicode scalar,
    /// contains a character outside letters, digits, spaces, the plain
    /// punctuation list, or the replacement mark. A denylist gains a hole
    /// with every code point the Unicode consortium assigns; an allowlist
    /// cannot.
    #[test]
    fn no_cleaned_prompt_char_leaves_the_allowlist() {
        for cp in 0..=0x10ffffu32 {
            let Some(c) = char::from_u32(cp) else { continue };
            let out = cleaned_prompt_char(c);
            assert!(
                prompt_char_allowed(out),
                "U+{cp:04X} cleaned to {out:?}, outside the allowlist"
            );
        }
        // End to end on the same scalar the loop just proved: a one-char
        // name cleans to its mapped char or the truncation ellipsis.
        for cp in [0u32, 0x22, 0x202e, 0x1f600, 0x41, 0x300, 0xfffd] {
            let c = char::from_u32(cp).unwrap();
            let cleaned = prompt_name(&c.to_string());
            assert!(
                cleaned.chars().all(|o| prompt_char_allowed(o)),
                "U+{cp:04X} -> {cleaned:?}"
            );
        }
    }

    use super::*;

    /// The form's choices are the CLI's own checks: every combination
    /// `rule_forms` offers passes them, every other is refused.
    #[test]
    fn the_rule_form_offers_exactly_what_grant_and_never_accept() {
        let f = rule_forms();
        for (key, word) in [("shell", "shell"), ("files", "files"), ("folders", "folders"), ("connect", "connect"), ("route", "route:192.168.1.0/24")] {
            let verb = crate::owner_proof::parse_grant_verb(word).unwrap();
            for (kind, t) in on_kinds() {
                let offered = f["grant"][key].as_array().unwrap().iter().any(|k| k == kind);
                assert_eq!(offered, kind_refusal(&verb, &t).is_none(), "grant {word} on {kind}");
            }
        }
        for v in ["shell", "files", "folders", "connect", "route:10.0.0.0/8"] {
            let offered = f["never"]["verbs"].as_array().unwrap().iter().any(|x| x == v);
            assert_eq!(offered, crate::owner_proof::parse_use_verb(v).is_ok(), "never {v}");
        }
        for (kind, t) in on_kinds() {
            let offered = f["never"]["on"].as_array().unwrap().iter().any(|k| k == kind);
            assert_eq!(offered, never_on_refusal(&t).is_none(), "never on {kind}");
        }
        // The two the form offered and the CLI refused (QA sweep).
        assert!(!f["grant"]["connect"].as_array().unwrap().iter().any(|k| k == "all" || k == "default"));
        assert!(!f["never"]["verbs"].as_array().unwrap().iter().any(|v| v == "connect"));
    }

    /// One name means one device for every verb: what `exec` takes for a name
    /// (case and dashes forgiven), `freeze` and `remove` take too.
    #[test]
    fn an_owner_command_reads_a_name_the_way_exec_does() {
        let (a, b) = ([0xab; 32], [0xac; 32]);
        let known: BTreeSet<DeviceKey> = [a, b].into();
        let names = vec![("home-box".to_string(), a), ("laptop".to_string(), b)];
        let nm = |k: &DeviceKey| device_id(k)[..12].to_string();
        for typed in ["home-box", "HomeBox", "home box", "Home-Box"] {
            assert_eq!(resolve_device_in(typed, &known, &names, |_| None, nm, true).unwrap(), a, "{typed}");
        }
        // Two names that differ only by dashes: the person must say which.
        let twins = vec![("home-box".to_string(), a), ("homebox".to_string(), b)];
        let e = resolve_device_in("HomeBox", &known, &twins, |_| None, nm, true).unwrap_err().to_string();
        assert!(e.contains("home-box") && e.contains("homebox"), "{e}");
        assert_eq!(resolve_device_in("homebox", &known, &twins, |_| None, nm, true).unwrap(), b, "exact wins");
    }

    #[test]
    fn devices_resolve_by_key_petname_or_unique_prefix() {
        let a = [0xab; 32];
        let b = [0xac; 32];
        let known: BTreeSet<DeviceKey> = [a, b].into();
        let pets = vec![("laptop".to_string(), b)];
        let nopet = |_: &str| None;
        let nm = |k: &DeviceKey| if *k == b { "laptop".to_string() } else { device_id(k)[..12].to_string() };
        assert_eq!(resolve_device_in(&device_id(&a), &known, &pets, nopet, nm, true).unwrap(), a);
        assert_eq!(resolve_device_in("laptop", &known, &pets, nopet, nm, true).unwrap(), b);
        assert_eq!(resolve_device_in("abababab", &known, &pets, nopet, nm, true).unwrap(), a);
        // too short, unknown, or empty
        assert!(resolve_device_in("abab", &known, &pets, nopet, nm, true).is_err());
        assert!(resolve_device_in("ffffffff", &known, &pets, nopet, nm, true).is_err());
        assert!(resolve_device_in("  ", &known, &pets, nopet, nm, true).is_err());
        // a prefix shared by two keys is refused, not guessed
        let c = {
            let mut c = a;
            c[31] = 0;
            c
        };
        let known2: BTreeSet<DeviceKey> = [a, c].into();
        // Refused, not guessed, and the candidates are listed by name: only
        // names when they are distinct, no key fragments.
        let named = |k: &DeviceKey| if *k == a { "laptop".to_string() } else { "spare".to_string() };
        let e = resolve_device_in("abababab", &known2, &[], nopet, named, true).unwrap_err().to_string();
        // In key order: spare's key sorts first.
        assert!(e.contains("matches 2 devices here: spare, laptop; name one of them"), "{e}");
        assert!(!e.contains("abababababab"), "no key fragments when the names tell them apart: {e}");
        // Two that share a name are told apart by the shortest prefix that
        // does it, and the line says why.
        let same = |_: &DeviceKey| "laptop".to_string();
        let e = resolve_device_in("abababab", &known2, &[], nopet, same, true).unwrap_err().to_string();
        assert!(e.contains("two share a name"), "{e}");
        let p_a = &device_id(&a)[..63];
        let p_c = &device_id(&c)[..63];
        assert!(e.contains(&format!("laptop (key {p_a})")) && e.contains(&format!("laptop (key {p_c})")), "{e}");
        // with nobody at the prompt a prefix is refused; the full key and a
        // local name still resolve
        let e = resolve_device_in("abababab", &known, &pets, nopet, nm, false).unwrap_err().to_string();
        assert!(e.contains("full key"), "{e}");
        assert_eq!(resolve_device_in(&device_id(&a), &known, &pets, nopet, nm, false).unwrap(), a);
        assert_eq!(resolve_device_in("laptop", &known, &pets, nopet, nm, false).unwrap(), b);
    }

    #[test]
    fn shown_text_carries_no_terminal_controls() {
        for evil in [
            "ci\u{1b}[2K\u{1b}[1Aok chain verified",
            "x\u{1b}]52;c;aGVsbG8=\u{7}y",
            "a\u{9b}31mb",
            "safe\u{202e}txt.exe",
            "tab\tnew\nline\u{7f}",
        ] {
            let s = shown(evil);
            assert!(!s.chars().any(|c| c.is_control()), "{s:?}");
            assert!(!s.contains('\u{202e}'), "{s:?}");
        }
        assert_eq!(shown("x\u{1b}]52;c;aGVsbG8=\u{7}y"), "x]52;c;aGVsbG8=y");
        assert_eq!(shown("studio"), "studio");
        let long = "a".repeat(500);
        assert_eq!(shown(&long).len(), MAX_SHOWN + 3);
    }

    #[test]
    fn only_this_devices_own_targets_are_device_layer() {
        let me = [1; 32];
        let other = [2; 32];
        assert!(is_device_layer(&Target::Device(me), &me));
        assert!(is_device_layer(&Target::Service(me, "jellyfin".into()), &me));
        assert!(!is_device_layer(&Target::Device(other), &me));
        assert!(!is_device_layer(&Target::All, &me));
        assert!(!is_device_layer(&Target::Group(tunlion_objects::test_group("servers")), &me));
        assert!(!is_device_layer(&Target::ServiceGroup(tunlion_objects::test_group("media")), &me));
    }
}
