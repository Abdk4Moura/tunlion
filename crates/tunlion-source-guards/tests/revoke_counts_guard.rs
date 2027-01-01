//! Whether a revoke counts is the engine's rule alone: a revoke counts only
//! from a signer with a say over what it names (a grant's signer, its target
//! device or owner proof; a publish's own device or owner proof). Clients and
//! the share writer read liveness from the engine (`access_store::grant_rows`,
//! `Engine::services`), never by collecting every `Revoke` in the store: a
//! revoke anyone may sign and gossip must change nothing they write or show.

use tunlion_source_scan::{production, workspace_sources};

#[test]
fn no_client_decides_which_revokes_count() {
    let mut found = Vec::new();
    for (rel, text) in workspace_sources(&["cli/src", "crates/tunlion-core/src", "desktop", "crates/filament-peerloop/src/services_view.rs", "crates/filament-peerloop/src/l3/service_door.rs"]) {
        if rel.contains("/target") || rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        let prod = production(&text);
        for (i, line) in prod.lines().enumerate() {
            // Collecting the names revokes point at, to filter with.
            if line.contains("Object::Revoke { grant } => Some(*grant)") {
                found.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(found.is_empty(), "a client filters revokes itself; ask the engine (grant_rows / services):\n{}", found.join("\n"));
}
