//! Access decisions have one evaluator over an immutable snapshot
//! (`filament_peerloop::access_store::BridgeOutput::engine` / `engine_from_parts`).
//! Production code outside `access_store.rs` must not construct
//! `tunlion_access::Engine::new` directly.

const ALLOWED: &[&str] = &[
    "crates/filament-peerloop/src/access_store.rs",
    "crates/tunlion-access/src/lib.rs",
    // Its `Engine` is the LAN discovery engine (`tunlion_lan::engine`), not the
    // access engine. (A test module near the top of the file used to end this
    // guard's view of it early.)
    "crates/filament-transport/src/lan.rs",
];

#[test]
fn access_decision_guard() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        let rel = rel.as_str();
        if rel.contains("/tests/")
            || rel.ends_with("tests.rs")
            || rel.ends_with("_tests.rs")
            || ALLOWED.contains(&rel)
        {
            continue;
        }
        scanned += 1;
        for (i, line) in tunlion_source_scan::production(&text).lines().enumerate() {
            if line.contains("Engine::new(")
                && !line.contains("AgreementEngine::new(")
            {
                hits.push(format!("{rel}:{}: Engine::new(", i + 1));
            }
        }
    }
    assert!(scanned > 100, "guard scanned only {scanned} files");
    assert!(
        hits.is_empty(),
        "use access_store::BridgeOutput::engine / engine_from_parts instead:\n{}",
        hits.join("\n")
    );
}
