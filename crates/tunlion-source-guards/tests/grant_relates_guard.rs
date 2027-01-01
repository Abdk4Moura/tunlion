//! Whether a live owner-authorised grant relates two devices is ONE engine
//! answer, `tunlion_access::Engine::grant_relates` (grants and accepted
//! answers, with revokes, ends, `CredRm` and ranks counted). Gossip reads it
//! to show two join-key members of different groups to each other
//! (`access_store::grant_related`, `key_record_visible`).
//!
//! 2027-01-01: the first version read the store's grants itself, a second,
//! looser "owner grant" that ignored revokes, ends and `CredRm` and never
//! read an approved answer, so the agent demo's bug came back when the owner
//! approved from the phone, and a revoked grant kept revealing.

#[test]
fn gossip_reads_the_one_grant_relates_answer() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let store = tunlion_source_scan::production(&tunlion_source_scan::read(root.join("crates/filament-peerloop/src/access_store.rs")));
    let related = tunlion_source_scan::body_of(&store, "fn grant_related(", "}");
    assert!(related.contains("engine.grant_relates("), "grant_related asks the engine: {related}");
    let visible = tunlion_source_scan::body_of(&store, "fn key_record_visible(", "}");
    for own in ["Object::Grant", "Object::Answer", "Grantee::", "Target::", "Revoke"] {
        assert!(!visible.contains(own), "key_record_visible reads `{own}` itself; ask Engine::grant_relates through grant_related");
    }
    assert!(!store.contains("fn owner_grant_relates("), "a second reading of an owner grant is back");
    let engine = tunlion_source_scan::read(root.join("crates/tunlion-access/src/engine.rs"));
    assert_eq!(engine.matches("pub fn grant_relates(").count(), 1);
}
