//! Which key channels a member answers on, and so which devices can admit a
//! key join, is decided once: `active_authkey_channels` in
//! `filament-peerloop/src/authkey_access.rs` (the rule book's `key_listeners`,
//! proofs/rulebook/MAPPING.json). No other production code derives a key's
//! channel, except the joiner, which computes the one channel of the key it
//! holds (`join_with_authkey`).

const MAKERS: &[&str] = &[
    "crates/filament-peerloop/src/authkey_access.rs::active_authkey_channels",
    "crates/filament-peerloop/src/recv/join_authkey.rs::join_with_authkey",
];

#[test]
fn only_active_authkey_channels_decides_which_key_channels_a_member_answers() {
    let mut makers = Vec::new();
    for (rel, src) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        // This guard names the needle itself.
        if rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        let prod = tunlion_source_scan::production(&src);
        for (at, _) in prod.match_indices("authkey_channel(") {
            let before = &prod[..at];
            if before.ends_with("fn ") {
                continue;
            }
            let func = before
                .rfind("fn ")
                .map(|f| prod[f + 3..].split('(').next().unwrap_or("").to_string())
                .unwrap_or_default();
            makers.push(format!("{rel}::{func}"));
        }
    }
    makers.sort();
    makers.dedup();
    assert_eq!(makers, MAKERS, "a second place decides which key channels are answered");
}
