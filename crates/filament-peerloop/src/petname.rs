//! The petname rule: which name a device lookup joins on.
//!
//! LOAD-BEARING. A device is identified by the petname a link PROVED it reaches
//! (`Link::verified_name`, the devices.json key), or, before proof, by the
//! petname whose pair secret the link carries (`Link::expected_secret`). A lookup
//! joins on THAT, never on `Link::name`, the broadcast display string a peer
//! announces. The two differ in the normal case (petname `x`, display `user@x`),
//! and joining on the display name is the shape of the ~95s re-dial cycle: a
//! healthy direct link named by petname was never recognised, a fresh establish
//! replaced it every tick, and the peer ignored the new offers.
//!
//! `Link` stays in the CLI: it also carries a live transport, a WebRTC peer and
//! an identity binding, and reads this rule out through the two fields below. The
//! blanket impl in the CLI is the whole adapter, so `link_petname(&link)` keeps
//! working at every call site while the RULE lives here.

/// The device record a link may update (its stored overlay address and
/// last-seen): only the record named by the name the link PROVED. A link with
/// no proved name updates no record, whatever its presence says. Not gated on
/// any feature: the liveness pass uses it in every build.
pub fn overlay_record_name(verified_name: Option<&str>) -> Option<String> {
    verified_name.map(str::to_string)
}

/// How many hex characters of a device key make its key name: 20 (80 bits,
/// as strong as the overlay address the key also derives).
pub const KEY_NAME_HEX: usize = 20;

/// A device's key name: the first [`KEY_NAME_HEX`] hex characters of its key.
/// The name a device has where nobody gave it a petname and nothing proved
/// one; never a name the device chose for itself. Pure.
pub fn key_name(key: &[u8; 32]) -> String {
    hex::encode(&key[..KEY_NAME_HEX / 2])
}

/// Is `name` a key name or a longer key prefix: 20 to 64 hex characters? Pure.
pub fn is_key_name(name: &str) -> bool {
    (KEY_NAME_HEX..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Does the key name (or longer prefix) `name` name `key`? False for anything
/// that is not a key name. Case-insensitive, as hex is. Pure.
pub fn key_name_matches(name: &str, key: &[u8; 32]) -> bool {
    is_key_name(name) && hex::encode(key).starts_with(&name.to_ascii_lowercase())
}

/// The fewest hex characters a person may type as a key prefix.
pub const MIN_TYPED_KEY_HEX: usize = 4;

/// The hex a person typed for a key, in any form the listing shows or a
/// person would type: `key 3d0d 9df3` (the listing's label), `key3d0d9df3`,
/// `3d0d 9df3`, or bare hex, at least [`MIN_TYPED_KEY_HEX`] characters and at
/// most 64. Lower-cased. None for anything else. Pure.
pub fn typed_key_hex(input: &str) -> Option<String> {
    let t = input.trim();
    let rest = match t.get(..3) {
        Some(p) if p.eq_ignore_ascii_case("key") => &t[3..],
        _ => t,
    };
    let hex: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
    ((MIN_TYPED_KEY_HEX..=64).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// Does what a person typed (see [`typed_key_hex`]) begin `key`? Pure.
pub fn typed_key_matches(input: &str, key: &[u8; 32]) -> bool {
    typed_key_hex(input).is_some_and(|h| hex::encode(key).starts_with(&h))
}

/// The two names the petname rule reads, so it can be stated without `Link`.
pub trait LinkPetname {
    /// The devices.json petname this link PROVED as (`Link::verified_name`).
    /// `None` until a verified `pair-proof` (or a direct link born identity
    /// bound).
    fn proven_petname(&self) -> Option<&str>;
    /// The petname whose pair secret this link carries, not yet proven
    /// (`Link::expected_secret`). This is a hypothesis and must not be written
    /// into a device record.
    fn dialed_petname(&self) -> Option<&str>;
}

/// The device petname a link belongs to: the one it proved as, else the one
/// whose pair secret it carries. `None` for an unproven, secretless link.
pub fn link_petname<L: LinkPetname>(l: &L) -> Option<&str> {
    l.proven_petname().or_else(|| l.dialed_petname())
}

#[cfg(test)]
mod typed_key_tests {
    use super::*;

    #[test]
    fn a_person_may_type_a_key_in_every_form_the_listing_shows() {
        let mut key = [0u8; 32];
        key[..6].copy_from_slice(&[0x3d, 0x0d, 0x9d, 0xf3, 0xf6, 0xe1]);
        for typed in ["key 3d0d 9df3", "key3d0d9df3", "Key 3D0D 9DF3", "3d0d", "3d0d9df3", "3d0d 9df3", "3d0d9df3f6e1", &hex::encode(key)] {
            assert!(typed_key_matches(typed, &key), "{typed}");
        }
        for typed in ["3d0", "key 3d0", "3d0e", "key", "", "key 3d0d 9df3 zz", "3d0d9df3f6e1ff"] {
            assert!(!typed_key_matches(typed, &key), "{typed}");
        }
    }
}
