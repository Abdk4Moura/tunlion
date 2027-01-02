//! ONE join key type (owner, 2027-01-02: "one join key, with different
//! knobs"; "there is nothing like group-key members"). A device's class, one
//! of the owner's own or a temporary member, is the key's `own` knob or the
//! choice made at a code pairing, never the kind of credential it joined with.
//!
//! - The access engine (`tunlion-access`) knows one key type: the legacy
//!   owned key kind never reaches it (the store bridge reads it as the own
//!   key it was), so no decision can tell the two kinds apart.
//! - The legacy kind is read only where a stored object is decoded, indexed,
//!   shown, or converted for the engine; nothing new reads it, and nothing
//!   makes one.

/// Production text (test modules cut, lines kept) of every non-test Rust file
/// under `scopes`.
fn shipped(scopes: &[&str]) -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(scopes)
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs") && !f.contains("/tests/") && !f.contains("/target"))
        .map(|(f, t)| (f, tunlion_source_scan::production_keeping_lines(&t)))
        .collect()
}

/// The files whose code (before a `//`) names `needle`.
fn files_naming(files: &[(String, String)], needle: &str) -> Vec<String> {
    let mut out: Vec<String> = files
        .iter()
        .filter(|(_, t)| t.lines().any(|l| l.split("//").next().unwrap_or_default().contains(needle)))
        .map(|(f, _)| f.clone())
        .collect();
    out.sort();
    out
}

#[test]
fn the_access_engine_knows_one_join_key_type() {
    let files = shipped(&["crates/tunlion-access/src"]);
    assert!(!files.is_empty(), "the engine's sources are scanned");
    assert_eq!(files_naming(&files, "OwnedKey"), Vec::<String>::new(), "a second key kind in the engine lets a decision read the credential's kind");
}

/// Where the legacy kind is read: decoding and indexing the store, the
/// bridge that reads it as the own key, the key listing, and the words a
/// person is shown for a stored one. A new reader is a new place that could
/// derive a class from the credential's kind: read the engine instead.
const LEGACY_READERS: &[&str] = &[
    "cli/src/owner_proof.rs",
    "crates/filament-peerloop/src/access_store.rs",
    "crates/filament-peerloop/src/authkey_access.rs",
    "crates/filament-peerloop/src/owner_ask/card.rs",
    "crates/filament-peerloop/src/owner_ask/mod.rs",
    "crates/filament-peerloop/src/owner_plan.rs",
    "crates/filament-peerloop/src/owner_words.rs",
    "crates/tunlion-objects/src/object.rs",
    "crates/tunlion-objects/src/store.rs",
];

#[test]
fn the_legacy_owned_key_kind_is_read_only_where_a_stored_one_is_decoded_or_shown() {
    let files = shipped(&["cli/src", "crates", "desktop"]);
    let readers = files_naming(&files, "OwnedKey");
    let extra: Vec<&String> = readers.iter().filter(|f| !LEGACY_READERS.contains(&f.as_str())).collect();
    assert!(extra.is_empty(), "new readers of the legacy owned key kind (read the engine's class instead): {extra:?}");
    // Nothing makes one: `join-key create` signs the one key with its knob.
    let makers: Vec<String> = files
        .iter()
        .filter(|(f, _)| f.starts_with("cli/src/") || f.starts_with("crates/tunlion-core/") || f.starts_with("desktop/"))
        .filter(|(_, t)| t.contains("Object::OwnedKey {") && t.contains("key_id: token"))
        .map(|(f, _)| f.clone())
        .collect();
    assert!(makers.is_empty(), "a legacy owned key is made in {makers:?}");
}
