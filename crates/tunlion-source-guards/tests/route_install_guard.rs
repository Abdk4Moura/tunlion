//! Only `derive` installs or moves a host route. A workspace scan, so it lives
//! with the other whole-tree guards and not in the peerloop crate's own tests
//! (a scan there makes every crate a peerloop CI-shard input).

/// Nothing but `derive` installs or moves a host route: every
/// production call of `route_host` in the crate is in this file, and the
/// route table's `insert_host` is reached only from `L3::route_host`.
#[test]
fn only_derive_installs_or_moves_a_host_route() {
    let files = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]);
    let mut callers = Vec::new();
    let mut inserts = Vec::new();
    for (rel, text) in &files {
        let prod = tunlion_source_scan::production(text);
        for (n, line) in prod.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(concat!(".route_", "host(")) {
                callers.push(format!("{rel}:{}", n + 1));
            }
            if code.contains(concat!("insert_", "host(")) && !code.contains("fn insert_host") {
                inserts.push(format!("{rel}:{}", n + 1));
            }
            assert!(
                !code.contains(concat!(".add_", "peer(")),
                "{rel}:{}: add_peer installs a route as a side effect; attach the link and let derive route it",
                n + 1
            );
        }
    }
    assert!(
        callers.iter().all(|c| c.starts_with("crates/filament-peerloop/src/recv/l3_route.rs")
            || c.starts_with("crates/filament-peerloop/src/l3/mod.rs")),
        "route_host called outside derive: {callers:?}"
    );
    assert!(
        callers.iter().any(|c| c.starts_with("crates/filament-peerloop/src/recv/l3_route.rs")),
        "derive no longer routes: {callers:?}"
    );
    assert_eq!(inserts.len(), 1, "insert_host reached from more than L3::route_host: {inserts:?}");
    let l3 = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(
        "crates/filament-peerloop/src/l3/mod.rs",
    ));
    let body = tunlion_source_scan::body_of(&l3, "pub async fn route_host(", "    }");
    assert!(body.contains(concat!("insert_", "host(")), "the one insert_host is not in L3::route_host");
    let l3_callers: Vec<_> = callers.iter().filter(|c| c.contains("l3/mod.rs")).collect();
    assert!(l3_callers.len() <= 1, "L3 calls route_host from more than its trait impl: {l3_callers:?}");
}
