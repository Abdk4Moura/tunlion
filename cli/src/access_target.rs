//! Naming devices, grantees and targets for the access commands (`grant`,
//! `revoke`, `never`, `freeze`, `unfreeze`, `remove`, `history`).
//!
//! A device is named by its full 64-hex key, by a unique hex prefix (at least
//! 8 characters) of a key the store knows, or by a name this device gave it
//! (a name the owner gave it), or this device's own name. A name another device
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
    if let Some(given) = crate::device_names::given_names_here().get(dk) {
        return Some(shown(given));
    }
    let id = device_id(dk);
    crate::devices_store::store()
        .devices_records()
        .iter()
        .find(|d| d["deviceCert"]["devicePub"].as_str().or_else(|| d["devicePub"].as_str()) == Some(id.as_str()))
        .and_then(|d| d["name"].as_str().map(shown))
}

/// Resolve a device argument against the store's keys and the owner-given names.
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

/// Resolve a device argument against the store and the owner-given names.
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
            crate::device_names::given_names_here()
                .into_iter()
                .find(|(_, name)| name == n)
                .map(|(key, _)| key)
                .or_else(|| crate::owner_proof::resolve_expose_peer_device_key(n))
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
