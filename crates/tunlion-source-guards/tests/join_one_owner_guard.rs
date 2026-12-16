//! A decision the join ceremonies make has one definition. Each needle may be
//! defined only in the file listed for it.

#[test]
fn who_may_run_a_code_ceremony_is_decided_once() {
    let mut defs = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["cli/src", "crates"]) {
        if rel.split('/').any(|d| d == "tests") {
            continue;
        }
        let text = tunlion_source_scan::read(path);
        for needle in ["fn pake_partner(", "fn code_partner(", "enum PakePartner", "enum Partner {"] {
            if text.contains(needle) {
                defs.push(format!("{rel}: {needle}"));
            }
        }
    }
    defs.sort();
    // `recv/ceremony.rs` keeps the daemon's own pairing-partner twin (OPEN: fresh-mesh owns recv).
    let expect = [
        "crates/filament-peerloop/src/recv/ceremony.rs: enum Partner {",
        "crates/filament-peerloop/src/send/ceremony.rs: enum PakePartner",
        "crates/filament-peerloop/src/send/ceremony.rs: enum Partner {",
        "crates/filament-peerloop/src/send/ceremony.rs: fn pake_partner(",
    ];
    assert_eq!(defs, expect, "one definition of the code-ceremony partner rule");
}
