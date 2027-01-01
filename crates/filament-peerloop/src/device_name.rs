//! A device's own name, and the one rule that turns text into a name.
//!
//! Before this module the rule was written six times (the CLI and the mesh
//! each had `short_host_label`, the access agreement `dns_label`, the owner plan
//! `user_label`) and the name a device gives itself was made in a dozen places,
//! each with its own fallback (the OS host name on `join` and `addr`, the word
//! "device" in the core). A device now has one maker of its own name
//! ([`own_name`]) and one label rule ([`label`]), and one owner of "this
//! device's name" that every surface asks ([`this_device`]): the owner-signed
//! name first.
//!
//! Which name another device is shown under is `device_ref` and the owner's
//! signed names, not this module.

use crate::access_store::{device_id, servable_name};

type DeviceKey = [u8; 32];

use std::collections::HashMap;

/// The longest a DNS label may be.
const MAX_LABEL: usize = 63;

/// The word a device is called when nothing else is known about it.
pub const NO_NAME: &str = "device";

/// The one label rule: lowercase, anything outside `[a-z0-9-]` becomes `-`, runs
/// of `-` collapse, no `-` at either end, at most 63 characters, so the name
/// works as a DNS label (`<name>.<mesh name>`) and reads the same on every peer.
/// `None` when nothing usable is left (`"!!!"`): the caller says so rather than
/// storing a made-up name. Pure.
pub fn label(input: &str) -> Option<String> {
    let mut out = String::new();
    for c in input.trim().chars() {
        let c = c.to_ascii_lowercase();
        let c = if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' };
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    let out: String = out.trim_end_matches('-').chars().take(MAX_LABEL).collect();
    let out = out.trim_end_matches('-').to_string();
    (!out.is_empty()).then_some(out)
}

/// A host name as a label: its first DNS label (`Robin-MacBook.local` gives
/// `robin-macbook`, `robin@laptop.home.lan` gives `robin-laptop`). `None` when
/// the host has nothing usable. Pure.
pub fn host_label(host: &str) -> Option<String> {
    label(host.trim().split('.').next().unwrap_or(""))
}

/// A host name as a label for display and matching, `device` when it has none:
/// the machine's short name (MagicDNS, the forward-to-self check). Pure.
pub fn host_name(host: &str) -> String {
    host_label(host).unwrap_or_else(|| NO_NAME.to_string())
}

/// The name a device gives itself, the ONE maker. In order:
/// 1. the configured name (`TUNLION_NAME`, `set name`), as the person wrote it;
/// 2. the host's label, and the key's suffix when the mesh cannot serve the bare
///    one (`localhost`, `b`);
/// 3. with no usable host (a phone, a container), `device-<4 hex of the key>`, so
///    two such devices never share a name; with no key either, `device`.
///
/// Every surface that needs "my name" calls this: `join`, `addr`, `id`, the
/// core. Pure over what it is given.
pub fn own_name(configured: Option<&str>, host: &str, key: Option<&DeviceKey>) -> String {
    if let Some(name) = configured.map(str::trim).filter(|n| !n.is_empty()) {
        return name.to_string();
    }
    match (host_label(host), key) {
        (Some(label), Some(key)) => servable_name(&label, key),
        (Some(label), None) => label,
        (None, Some(key)) => format!("{NO_NAME}-{}", &device_id(key)[..4]),
        (None, None) => NO_NAME.to_string(),
    }
}

/// The name this device answers as: the one the owner signed for it (its
/// Enrol, or a Rename) when it is one of the owner's devices, else
/// [`own_name`]. The one maker for every surface that says "this machine is
/// called". Pure over what it is given.
pub fn my_name(signed: Option<&str>, configured: Option<&str>, host: &str, key: Option<&DeviceKey>) -> String {
    match signed.map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => name.to_string(),
        None => own_name(configured, host, key),
    }
}

/// What a read of this device's owner-signed name came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedName {
    /// The owner named it (its `Enrol`, or the newest `Rename`).
    Named(String),
    /// The store answered: the owner has not named it, or there is no mesh.
    Unnamed,
    /// The access store is there but did not open: whether the owner named
    /// this device is not known, which is not "unnamed".
    NoAnswer,
}

impl SignedName {
    /// The signed name, when there is one.
    pub fn name(&self) -> Option<&str> {
        match self {
            SignedName::Named(n) => Some(n),
            _ => None,
        }
    }
}

/// This device's name as its config directory holds it: the owner-signed
/// name, the proposal before it (the `name` setting, `TUNLION_NAME`), and the
/// key. Asked, never copied: [`this_device`] reads it each time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThisDevice {
    pub signed: SignedName,
    /// The name this device proposes for itself until the owner names it.
    pub proposed: Option<String>,
    pub key: Option<DeviceKey>,
}

impl ThisDevice {
    /// The name this device goes by: the signed one, else the proposal, else
    /// the host's label (`host`: the platform's word for the machine, empty
    /// where there is none, such as a phone), else `device-<4 hex of the key>`.
    pub fn name(&self, host: &str) -> String {
        my_name(self.signed.name(), self.proposed.as_deref(), host, self.key.as_ref())
    }

    /// The name chosen for this device, signed or proposed, with nothing
    /// derived: `None` before anyone chose one (a phone asks its person then).
    pub fn chosen(&self) -> Option<String> {
        self.signed.name().map(str::to_string).or_else(|| self.proposed.clone())
    }

    /// The name this device would take with nothing chosen: the host's, else
    /// the key's. What the `name` setting's readout calls its default.
    pub fn unchosen(&self, host: &str) -> String {
        own_name(None, host, self.key.as_ref())
    }
}

/// THE owner of "this device's name": every surface (the CLI, the daemon,
/// the core behind Android, the desktop through the CLI) asks here and
/// renders [`ThisDevice::name`]. The signed name is read from the access
/// store each time (`open_shared`: in the daemon its loop's facts, in a
/// command the store it opens once per process), never from a copy; the
/// proposal is `TUNLION_NAME`, else `proposed` (the `name` setting as the
/// caller's config holds it).
///
/// An active store that does not open is [`SignedName::NoAnswer`], and the
/// name falls to the proposal for that read. That is the honest answer with
/// nothing cached: a store this build cannot read is refused before any
/// command or daemon runs on it (`access_store::state_refusal`), and a
/// command's read waits on the store's lock rather than failing.
pub fn this_device(dir: &std::path::Path, proposed: Option<String>) -> ThisDevice {
    let key = crate::recv::store::OverlayKey::in_dir(dir).existing_public_key_bytes();
    this_device_at(dir, proposed, key, crate::access_store::now_utc_secs())
}

/// [`this_device`] for a caller that holds its key and clock (the daemon,
/// on its host's clock).
pub fn this_device_at(dir: &std::path::Path, proposed: Option<String>, key: Option<DeviceKey>, now: u64) -> ThisDevice {
    use crate::access_store::{owner_given_names, PersistentAccessStore};
    let signed = match key {
        None => SignedName::Unnamed,
        Some(_) if !PersistentAccessStore::exists(dir) => SignedName::Unnamed,
        Some(k) => match PersistentAccessStore::open_shared(dir) {
            Ok(ps) => owner_given_names(ps.store(), Some(&k), ps.local_state(), now)
                .remove(&k)
                .map_or(SignedName::Unnamed, SignedName::Named),
            Err(_) => SignedName::NoAnswer,
        },
    };
    let env = std::env::var("TUNLION_NAME").ok().filter(|n| !n.trim().is_empty());
    let proposed = env.or(proposed).filter(|n| !n.trim().is_empty());
    ThisDevice { signed, proposed, key }
}

/// The comparison key for the forgiving name match: the label with its dashes
/// dropped, so `home-box`, `homebox` and `HomeBox` share one. Pure.
pub fn match_key(name: &str) -> String {
    label(name).unwrap_or_default().replace('-', "")
}

/// What a typed device name resolves to among the known names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Typed exactly as stored.
    Exact(String),
    /// Not exact, but exactly one known name has the same key.
    Unique(String),
    /// Several known names share the key: the person must say which.
    Ambiguous(Vec<String>),
    /// Nothing matches; the verb's own unknown-device answer applies.
    NoMatch,
}

/// Resolve `input` against `known`. Pure.
pub fn resolve(input: &str, known: &[String]) -> Resolution {
    if let Some(n) = known.iter().find(|n| n.as_str() == input) {
        return Resolution::Exact(n.clone());
    }
    let key = match_key(input);
    if key.is_empty() {
        return Resolution::NoMatch;
    }
    let mut hits: Vec<String> = Vec::new();
    for n in known {
        if match_key(n) == key && !hits.contains(n) {
            hits.push(n.clone());
        }
    }
    match hits.len() {
        0 => Resolution::NoMatch,
        1 => Resolution::Unique(hits.remove(0)),
        _ => Resolution::Ambiguous(hits),
    }
}

/// Do two known devices with different keys go by `name`? (Two key members
/// whose keys share their first 80 bits.) Pure.
pub fn names_two_keys(name: &str, known: &[Known]) -> bool {
    let mut keys = known.iter().filter(|k| k.name == name).filter_map(|k| k.key);
    match keys.next() {
        Some(first) => keys.any(|k| k != first),
        None => false,
    }
}

/// A name a join-key member says of itself, as it may be shown: the label
/// rule, and never a run of 20 or more hex characters (which reads as a key).
/// Pure.
pub fn usable_said(said: &str) -> Option<String> {
    let label = label(said)?;
    let mut run = 0usize;
    for b in label.bytes() {
        run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= crate::petname::KEY_NAME_HEX {
            return None;
        }
    }
    Some(label)
}

/// The labels for members known by a said name, in order: the name each says
/// it has (a claim about itself, display only), with its short key added
/// where that name is one of `taken` (this owner's own device names) or
/// another says the same name; "key 55f0 0019" when it says no usable name.
/// Never a key name. Pure.
pub fn key_member_labels(said: &[(DeviceKey, Option<String>)], taken: &[String]) -> Vec<String> {
    let names: Vec<Option<String>> = said.iter().map(|(_, s)| s.as_deref().and_then(usable_said)).collect();
    said.iter()
        .zip(&names)
        .map(|((key, _), name)| match name {
            None => crate::device_ref::short_key(key),
            Some(n) => {
                let mk = match_key(n);
                let clash = taken.iter().any(|t| match_key(t) == mk)
                    || names.iter().flatten().filter(|o| match_key(o) == mk).count() > 1;
                if clash { format!("{n} ({})", crate::device_ref::short_key(key)) } else { n.clone() }
            }
        })
        .collect()
}

/// How a device is a member, for the one display rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    /// One of the owner's devices, or a paired record's device: a name it says
    /// of itself is never shown for it.
    Owned,
    /// A member through a join key: no owner object names it, so the name its
    /// link says (display only) stands in.
    KeyJoined,
}

/// What is known about one device's name.
#[derive(Clone, Debug)]
pub struct NameFacts {
    pub key: DeviceKey,
    /// The name the owner signed for it (`Rename`, else its `Enrol`'s).
    pub signed: Option<String>,
    /// The name of its pairing record here.
    pub record: Option<String>,
    /// The name its live link says of itself.
    pub link_said: Option<String>,
    pub membership: Membership,
    /// The owner removed it: its name is released, so no listing shows it under
    /// a name a live device carries.
    pub removed: bool,
}

/// The first step of the one rule, for a device that has a record: the
/// owner's signed name when there is one, else the record's. Pure.
pub fn signed_over_record<'a>(record: &'a str, signed: Option<&'a str>) -> &'a str {
    signed.unwrap_or(record)
}

/// THE rule for the name a device is shown under: the owner's signed name, else
/// its pairing record's name, else (join-key members only) the name its link
/// says, else its short key. Every surface (the CLI list, the core's list, `id`)
/// takes its names from here and assembles none itself. All at once, so two
/// devices saying one name are both labelled with their keys, and a said name
/// that clashes with one of `taken` is too. Pure.
pub fn display_names(devices: &[NameFacts], taken: &[String]) -> HashMap<DeviceKey, String> {
    let mut out: HashMap<DeviceKey, String> = HashMap::new();
    let mut said: Vec<(DeviceKey, Option<String>)> = Vec::new();
    let live_names: Vec<String> = devices
        .iter()
        .filter(|d| !d.removed)
        .filter_map(|d| d.record.as_deref().map(|r| signed_over_record(r, d.signed.as_deref())).or(d.signed.as_deref()))
        .map(match_key)
        .collect();
    for d in devices {
        let shown = d.record.as_deref().map(|r| signed_over_record(r, d.signed.as_deref())).or(d.signed.as_deref());
        // A removed key never reads as a live device: its name was released.
        if d.removed && shown.is_some_and(|n| live_names.contains(&match_key(n))) {
            out.insert(d.key, crate::device_ref::short_key(&d.key));
            continue;
        }
        if let Some(n) = d.record.as_deref().map(|r| signed_over_record(r, d.signed.as_deref())).or(d.signed.as_deref()) {
            out.insert(d.key, n.to_string());
        } else {
            let link = (d.membership == Membership::KeyJoined).then(|| d.link_said.clone()).flatten();
            said.push((d.key, link));
        }
    }
    let labels = key_member_labels(&said, taken);
    out.extend(said.into_iter().map(|(k, _)| k).zip(labels));
    out
}

/// The names the routers this device holds route claims from go by, for
/// what the person reads (status `routes[].name`, `exits.labels`, the
/// unusable rows): [`display_names`] over each router's facts, with the
/// owner-given names as `taken`, so a key-joined router is shown by the name
/// its link says unless that clashes, never by its overlay label
/// (`mesh::l3_peer_name`, a hex key for an unproved link). `routers`: key,
/// the name its link proved (a pairing record's), the name its link says,
/// and whether it is a member only through a join key. Pure.
pub fn router_names(
    routers: &[(DeviceKey, Option<String>, Option<String>, bool)],
    given: &std::collections::BTreeMap<DeviceKey, String>,
) -> HashMap<DeviceKey, String> {
    let facts: Vec<NameFacts> = routers
        .iter()
        .map(|(key, proved, said, key_joined)| NameFacts {
            key: *key,
            signed: given.get(key).cloned(),
            record: proved.clone(),
            link_said: said.clone(),
            membership: if *key_joined { Membership::KeyJoined } else { Membership::Owned },
            removed: false,
        })
        .collect();
    display_names(&facts, &given.values().cloned().collect::<Vec<_>>())
}

/// A device this machine can address: the name it goes by here and, when
/// known, its device key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub name: String,
    pub key: Option<[u8; 32]>,
    /// The name a request for this device is sent under, when it is not
    /// `name`: the key name of a member through a join key that a local
    /// record names but no pairing proves (the daemon places it by its key).
    pub addr: Option<String>,
    /// This device itself: addressable by its name, key, key name and `self`.
    pub is_self: bool,
}

impl Known {
    pub fn named(name: &str) -> Known {
        Known { name: name.to_string(), key: None, addr: None, is_self: false }
    }
}

/// Does the device name `device` answer the typed `typed`? The one comparison
/// of a name against a device's name: equal, or equal once cleaned the way a
/// stored name is. Names are DNS-like, so the case a name is typed in never
/// decides it. [`key_named`] is built on it, and a place that has only one
/// device's name in hand (a link's proven name) asks it here rather than
/// comparing itself.
pub fn name_matches(device: &str, typed: &str) -> bool {
    device.eq_ignore_ascii_case(typed)
        || crate::recv::store::sanitize_device_name(device)
            .eq_ignore_ascii_case(&crate::recv::store::sanitize_device_name(typed))
}

/// The device key `name` addresses: a name the owner gave, or a
/// known device's own name or key name. A name that is not a known device's is
/// None. Pure over the two lists, so `expose --peer`, owner commands and every
/// verb turn a name into a key the same way.
pub fn key_named(
    known: &[Known],
    given: &std::collections::HashMap<[u8; 32], String>,
    name: &str,
) -> Option<[u8; 32]> {
    let same = |n: &str| name_matches(n, name);
    let mut named: Vec<([u8; 32], &String)> = given.iter().map(|(k, n)| (*k, n)).collect();
    named.sort();
    named
        .into_iter()
        .find(|(_, n)| same(n))
        .map(|(k, _)| k)
        .or_else(|| {
            // A name two different devices answer is no device's: the clash is
            // refused here, not first-match.
            let mut keys = known
                .iter()
                .filter(|k| same(&k.name) || k.addr.as_deref().is_some_and(|a| same(a)))
                .map(|k| k.key);
            let first = keys.next()?;
            keys.all(|k| k == first).then_some(first).flatten()
        })
        .or_else(|| {
            // Every form the listing prints for a device resolves back to it:
            // its key name, the spaced label, any hex prefix (one device only).
            let mut hits = known
                .iter()
                .filter_map(|k| k.key)
                .filter(|key| crate::device_ref::DeviceRef::typed_matches_key(name, key));
            let first = hits.next()?;
            hits.all(|k| k == first).then_some(first)
        })
}

/// The key of the pairing `name` addresses: the name the owner gave a paired
/// device, or the label it was paired under, or its key name. A name that is
/// not a pairing's is None. This is [`key_named`] over the pairings only.
pub fn pairing_key_named(
    pairings: &[crate::recv::store::Pairing],
    given: &std::collections::HashMap<[u8; 32], String>,
    name: &str,
) -> Option<[u8; 32]> {
    let known: Vec<Known> = pairings
        .iter()
        .map(|p| Known { name: p.label.clone(), key: Some(p.key()), addr: None, is_self: false })
        .collect();
    let held: std::collections::HashMap<[u8; 32], String> =
        given.iter().filter(|(k, _)| pairings.iter().any(|p| &p.key() == *k)).map(|(k, n)| (*k, n.clone())).collect();
    key_named(&known, &held, name)
}

#[cfg(test)]
mod tests {

    /// One matcher for a typed name: the case a person types a name in does
    /// not decide whether it names the device. `expose --peer HomeBox` and
    /// `send --to HomeBox` reach the device every other verb calls `homebox`.
    #[test]
    fn a_name_two_devices_answer_names_neither() {
        let known = [
            Known { name: "box".into(), key: Some([1; 32]), addr: None, is_self: false },
            Known { name: "Box".into(), key: Some([2; 32]), addr: None, is_self: false },
        ];
        assert_eq!(key_named(&known, &std::collections::HashMap::new(), "box"), None);
    }

    #[test]
    fn a_typed_name_matches_whatever_its_case() {
        let known = [Known { name: "homebox".into(), key: Some([5; 32]), addr: None, is_self: false }];
        let given: std::collections::HashMap<[u8; 32], String> = [([6; 32], "Desk".to_string())].into();
        let none = std::collections::HashMap::new();
        assert_eq!(key_named(&known, &none, "HomeBox"), Some([5; 32]), "a known name, typed with capitals");
        assert_eq!(key_named(&known, &none, "HOMEBOX"), Some([5; 32]));
        assert_eq!(key_named(&[], &given, "desk"), Some([6; 32]), "a name the owner gave, typed in lower case");
        assert_eq!(key_named(&known, &none, "homeboxes"), None, "a different name stays unmatched");
    }

    #[test]
    fn a_name_the_owner_gave_finds_the_pairing_by_its_key() {
        use crate::recv::store::Pairing;
        let laptop = Pairing::bind([1; 32], "s1".into(), "laptop".into());
        let box_ = Pairing::bind([2; 32], "s2".into(), "box".into());
        let pairings = [laptop.clone(), box_.clone()];
        let given: std::collections::HashMap<[u8; 32], String> = [([1; 32], "desk".to_string())].into();
        assert_eq!(pairing_key_named(&pairings, &given, "desk"), Some([1; 32]), "the name the owner gave");
        assert_eq!(pairing_key_named(&pairings, &given, "laptop"), Some([1; 32]), "the label it was paired under");
        assert_eq!(pairing_key_named(&pairings, &given, "box"), Some([2; 32]));
        assert_eq!(pairing_key_named(&pairings, &given, "nobody"), None);
        // A device the owner named is not a pairing unless it holds one.
        let stranger: std::collections::HashMap<[u8; 32], String> = [([9; 32], "ghost".to_string())].into();
        assert_eq!(pairing_key_named(&pairings, &stranger, "ghost"), None, "a name is not a pairing");
    }
    use super::*;

    const KEY: DeviceKey = [7; 32];

    #[test]
    fn a_label_is_a_dns_label() {
        assert_eq!(label("  A_B..C!  ").as_deref(), Some("a-b-c"));
        assert_eq!(label("home.box").as_deref(), Some("home-box"));
        assert_eq!(label("!!!"), None);
        assert_eq!(label("💻"), None);
        assert_eq!(label(&"x".repeat(80)).unwrap().len(), 63);
        assert_eq!(label(&format!("{}-y", "x".repeat(62))).as_deref(), Some(&*"x".repeat(62)), "no dash left at the cut");
    }

    #[test]
    fn a_host_is_its_first_dns_label() {
        assert_eq!(host_label("Robin-MacBook.local").as_deref(), Some("robin-macbook"));
        assert_eq!(host_label("robin@laptop.home.lan").as_deref(), Some("robin-laptop"));
        assert_eq!(host_label(""), None);
    }

    #[test]
    fn a_configured_name_wins_over_the_host() {
        assert_eq!(own_name(Some("Studio Mac"), "laptop", Some(&KEY)), "Studio Mac");
        // An owner device answers as the name the owner signed, over a local
        // name and the host (the Mac joined with a key naming it mac-utun).
        assert_eq!(my_name(Some("mac-utun"), None, "runner-host", Some(&KEY)), "mac-utun");
        assert_eq!(my_name(Some("mac-utun"), Some("local"), "runner-host", Some(&KEY)), "mac-utun");
        assert_eq!(my_name(None, None, "laptop", Some(&KEY)), own_name(None, "laptop", Some(&KEY)));
        assert_eq!(own_name(Some("  "), "laptop", None), "laptop", "a blank name is no name");
    }

    #[test]
    fn a_host_the_mesh_cannot_serve_takes_the_key_suffix() {
        let n = own_name(None, "localhost", Some(&KEY));
        assert!(n.starts_with("localhost-") && n.len() == "localhost-".len() + 4, "{n}");
    }

    #[test]
    fn a_device_with_no_host_is_made_distinct_by_its_key() {
        let a = own_name(None, "", Some(&[1; 32]));
        let b = own_name(None, "", Some(&[2; 32]));
        assert!(a.starts_with("device-") && b.starts_with("device-"), "{a} {b}");
        assert_ne!(a, b, "two phones are not both called device");
        assert_eq!(own_name(None, "", None), "device");
    }

    fn facts(key: u8, signed: Option<&str>, record: Option<&str>, said: Option<&str>, m: Membership) -> NameFacts {
        NameFacts {
            key: [key; 32],
            signed: signed.map(Into::into),
            record: record.map(Into::into),
            link_said: said.map(Into::into),
            membership: m,
            removed: false,
        }
    }

    #[test]
    fn one_rule_names_a_device_signed_then_record_then_said_then_key() {
        use Membership::*;
        let d = [
            facts(1, Some("pixel"), Some("old-pixel"), Some("lies"), Owned),
            facts(2, None, Some("laptop"), Some("lies"), Owned),
            facts(3, None, None, Some("runner"), KeyJoined),
            facts(4, None, None, Some("runner"), Owned),
            facts(5, None, None, None, KeyJoined),
        ];
        let got = display_names(&d, &[]);
        assert_eq!(got[&[1; 32]], "pixel", "the signed name wins over the record");
        assert_eq!(got[&[2; 32]], "laptop", "the record, never what the link says");
        assert_eq!(got[&[3; 32]], "runner", "a join-key member goes by what its link says");
        assert_eq!(got[&[4; 32]], "key 0404 0404", "an owned device never does");
        assert_eq!(got[&[5; 32]], "key 0505 0505");
    }

    #[test]
    fn a_said_name_that_clashes_is_told_apart_by_key() {
        use Membership::*;
        let d = [facts(3, None, None, Some("runner"), KeyJoined), facts(6, None, None, Some("Runner"), KeyJoined)];
        let got = display_names(&d, &[]);
        assert_eq!(got[&[3; 32]], "runner (key 0303 0303)");
        let one = display_names(&d[..1], &["Runner".to_string()]);
        assert_eq!(one[&[3; 32]], "runner (key 0303 0303)", "clashes with an owned name");
    }

    #[test]
    fn a_removed_key_is_never_listed_under_a_live_devices_name() {
        use Membership::*;
        let mut old = facts(1, Some("pixel"), None, None, Owned);
        old.removed = true;
        let live = facts(2, Some("pixel"), None, None, Owned);
        let got = display_names(&[old.clone(), live], &[]);
        assert_eq!(got[&[2; 32]], "pixel");
        assert_eq!(got[&[1; 32]], "key 0101 0101", "the removed key reads as a key");
        // Alone, a removed device keeps its name.
        assert_eq!(display_names(&[old], &[])[&[1; 32]], "pixel");
    }

    /// A router's name for the person is THE naming rule's: the owner's
    /// signed name, else the proved record's, else (a key-joined router) what
    /// its link says, labelled with its key when that clashes with an owner
    /// name; never its overlay label, a hex key.
    #[test]
    fn a_router_is_named_by_the_one_rule_not_by_its_overlay_label() {
        let given: std::collections::BTreeMap<DeviceKey, String> = [([1; 32], "studio".to_string())].into();
        let got = router_names(
            &[
                ([1; 32], None, Some("whatever".into()), false),
                ([2; 32], Some("nas".into()), None, false),
                ([3; 32], None, Some("rehearsal-router".into()), true),
                ([4; 32], None, Some("studio".into()), true),
            ],
            &given,
        );
        assert_eq!(got[&[1; 32]], "studio", "the owner's name");
        assert_eq!(got[&[2; 32]], "nas", "the proved record's");
        assert_eq!(got[&[3; 32]], "rehearsal-router", "a key member by what its link says");
        assert_ne!(got[&[4; 32]], "studio", "never an owner device's name");
    }
}
