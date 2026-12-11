//! Naming devices, grantees and targets for the access commands (`grant`,
//! `revoke`, `never`, `freeze`, `unfreeze`, `remove`, `history`).
//!
//! A device is named by its full 64-hex key, by a unique hex prefix (at least
//! 8 characters) of a key the store knows, or by a name this device gave it
//! (a local petname), or this device's own name. A name another device
//! announced for itself is never used. Every screen that signs shows the full key next to the name.

use std::collections::BTreeSet;

use anyhow::Result;
use filament_peerloop::access_store::{device_id, parse_device_id};
use tunlion_objects::{DeviceKey, Grantee, Object, Store, Target};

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
        | Object::SvcTag { device, .. }
        | Object::Never { device, .. }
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
    let id = device_id(dk);
    crate::devices_store::store()
        .devices_records()
        .iter()
        .find(|d| d["deviceCert"]["devicePub"].as_str().or_else(|| d["devicePub"].as_str()) == Some(id.as_str()))
        .and_then(|d| d["name"].as_str().map(shown))
}

/// Resolve a device argument against the store's keys and local petnames.
/// A key prefix is taken only when `prefix_ok`: the store's content decides
/// which keys a prefix can reach, so a run nobody watches names the full key.
/// Pure: `petname` is the local lookup.
pub(crate) fn resolve_device_in(
    input: &str,
    known: &BTreeSet<DeviceKey>,
    petname: impl Fn(&str) -> Option<DeviceKey>,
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
    if let Some(dk) = petname(t) {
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

/// Resolve a device argument against the store and this device's petnames.
/// This device's own name means this device.
pub(crate) fn resolve_device(input: &str, store: &Store) -> Result<DeviceKey> {
    resolve_device_as(input, store, true)
}

/// `resolve_device` for freeze, unfreeze and remove: a key prefix only when a
/// person is at the prompt (`at_prompt`), who then sees the full key.
pub(crate) fn resolve_device_as(input: &str, store: &Store, at_prompt: bool) -> Result<DeviceKey> {
    resolve_device_in(
        input,
        &store_devices(store),
        |n| {
            if n == crate::display_name() {
                return crate::overlay::overlay_pubkey_bytes().ok();
            }
            crate::owner_proof::resolve_expose_peer_device_key(n)
        },
        label,
        at_prompt,
    )
}

/// The name this device gave `dk`, else its short key.
pub(crate) fn label(dk: &DeviceKey) -> String {
    petname_of(dk).unwrap_or_else(|| device_id(dk)[..12].to_string())
}

/// Longest text from an object or a record shown on a screen.
const MAX_SHOWN: usize = 120;

/// Text from a signed object or a record, made safe to print: control
/// characters (C0, DEL, C1, so ESC and every CSI or OSC sequence) and
/// bidirectional controls are dropped, and the length is capped. Every string
/// an access screen prints from the store goes through this, because the
/// device or key that signed it may be the one being frozen. Pure.
pub(crate) fn shown(s: &str) -> String {
    let bidi = |c: char| matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let mut out: String = s.chars().filter(|c| !c.is_control() && !bidi(*c)).take(MAX_SHOWN).collect();
    if s.chars().filter(|c| !c.is_control() && !bidi(*c)).count() > MAX_SHOWN {
        out.push_str("...");
    }
    out
}

/// A Unicode format character (category Cf, the ones that print nothing):
/// zero-width space and joiners, the word joiner, invisible operators, the
/// byte order mark, the soft hyphen, the interlinear marks and the tag
/// characters. Bidirectional controls are dropped by [`shown`] already.
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}' | '\u{08e2}' | '\u{180e}'
        | '\u{200b}'..='\u{200d}' | '\u{2060}'..='\u{2064}' | '\u{206a}'..='\u{206f}'
        | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
        // Variation selectors and the fillers that draw as blanks.
        | '\u{fe00}'..='\u{fe0f}' | '\u{3164}' | '\u{115f}' | '\u{2800}')
}

/// A mark that draws as a double quote: the plain one, the curly, low and
/// full-width ones, the double prime and ditto marks, the Hebrew gershayim and
/// the guillemets.
fn is_quote_like(c: char) -> bool {
    matches!(c, '"' | '\u{201c}' | '\u{201d}' | '\u{201e}' | '\u{201f}' | '\u{ff02}' | '\u{02ba}' | '\u{2033}' | '\u{3003}' | '\u{301d}' | '\u{301e}' | '\u{05f4}' | '\u{ab}' | '\u{bb}')
}

/// A name inside a prompt a person approves on: [`shown`], then no format
/// characters and no quote marks, so it cannot close its own quotes and add
/// words of its own. Pure.
pub(crate) fn prompt_name(s: &str) -> String {
    let cleaned: String = s.chars().filter(|c| !is_format_char(*c)).map(|c| if is_quote_like(c) { '\'' } else { c }).collect();
    shown(&cleaned)
}

/// Who a grant is from: `everyone` (or `all`), `group:<name>`, `mesh:<hex>`,
/// or a device.
pub(crate) fn parse_grantee(input: &str, store: &Store) -> Result<Grantee> {
    let t = input.trim();
    if t.eq_ignore_ascii_case("everyone") || t.eq_ignore_ascii_case("all") {
        return Ok(Grantee::All);
    }
    if let Some(g) = t.strip_prefix("group:") {
        return Ok(Grantee::Group(group_name(g)?));
    }
    if let Some(m) = t.strip_prefix("mesh:") {
        return Ok(Grantee::Mesh(crate::owner_proof::decode_hex_32(m, "mesh id")?));
    }
    Ok(Grantee::Device(resolve_device(t, store)?))
}

/// What a grant is on: `all`, `group:<name>`, `svcgroup:<name>`,
/// `<device>/<service>`, or a device. `None` is this device.
pub(crate) fn parse_target(input: Option<&str>, self_dev: DeviceKey, store: &Store) -> Result<Target> {
    let Some(t) = input.map(str::trim) else { return Ok(Target::Device(self_dev)) };
    if t.eq_ignore_ascii_case("all") {
        return Ok(Target::All);
    }
    if let Some(g) = t.strip_prefix("group:") {
        return Ok(Target::Group(group_name(g)?));
    }
    if let Some(g) = t.strip_prefix("svcgroup:") {
        return Ok(Target::ServiceGroup(group_name(g)?));
    }
    if let Some((dev, svc)) = t.split_once('/') {
        if svc.is_empty() || svc.contains('/') {
            bail_usage!("a service is <device>/<service>, for example studio/jellyfin");
        }
        return Ok(Target::Service(resolve_device(dev, store)?, svc.to_string()));
    }
    Ok(Target::Device(resolve_device(t, store)?))
}

fn group_name(g: &str) -> Result<String> {
    let g = g.trim();
    if g.is_empty() || g.len() > 64 || g.chars().any(char::is_whitespace) {
        bail_usage!("invalid group name '{g}'");
    }
    Ok(g.to_string())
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
        assert_eq!(n, "a'b'c'd'e'f'g'h'i'j'k'l");
        assert_eq!(prompt_name("x\u{fe0f}y\u{3164}z\u{115f}w\u{2800}v"), "xyzwv");
    }

    use super::*;

    #[test]
    fn devices_resolve_by_key_petname_or_unique_prefix() {
        let a = [0xab; 32];
        let b = [0xac; 32];
        let known: BTreeSet<DeviceKey> = [a, b].into();
        let pet = |n: &str| (n == "laptop").then_some(b);
        let nm = |k: &DeviceKey| if *k == b { "laptop".to_string() } else { device_id(k)[..12].to_string() };
        assert_eq!(resolve_device_in(&device_id(&a), &known, pet, nm, true).unwrap(), a);
        assert_eq!(resolve_device_in("laptop", &known, pet, nm, true).unwrap(), b);
        assert_eq!(resolve_device_in("abababab", &known, pet, nm, true).unwrap(), a);
        // too short, unknown, or empty
        assert!(resolve_device_in("abab", &known, pet, nm, true).is_err());
        assert!(resolve_device_in("ffffffff", &known, pet, nm, true).is_err());
        assert!(resolve_device_in("  ", &known, pet, nm, true).is_err());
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
        let e = resolve_device_in("abababab", &known2, |_| None, named, true).unwrap_err().to_string();
        // In key order: spare's key sorts first.
        assert!(e.contains("matches 2 devices here: spare, laptop; name one of them"), "{e}");
        assert!(!e.contains("abababababab"), "no key fragments when the names tell them apart: {e}");
        // Two that share a name are told apart by the shortest prefix that
        // does it, and the line says why.
        let same = |_: &DeviceKey| "laptop".to_string();
        let e = resolve_device_in("abababab", &known2, |_| None, same, true).unwrap_err().to_string();
        assert!(e.contains("two share a name"), "{e}");
        let p_a = &device_id(&a)[..63];
        let p_c = &device_id(&c)[..63];
        assert!(e.contains(&format!("laptop (key {p_a})")) && e.contains(&format!("laptop (key {p_c})")), "{e}");
        // with nobody at the prompt a prefix is refused; the full key and a
        // local name still resolve
        let e = resolve_device_in("abababab", &known, pet, nm, false).unwrap_err().to_string();
        assert!(e.contains("full key"), "{e}");
        assert_eq!(resolve_device_in(&device_id(&a), &known, pet, nm, false).unwrap(), a);
        assert_eq!(resolve_device_in("laptop", &known, pet, nm, false).unwrap(), b);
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
        assert!(!is_device_layer(&Target::Group("servers".into()), &me));
        assert!(!is_device_layer(&Target::ServiceGroup("media".into()), &me));
    }
}
