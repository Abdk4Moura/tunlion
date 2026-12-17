//! A pairing is bound to a device key where a record that holds the key is read
//! (the store) or by the simulator's store. Nothing else in production code may
//! make a `Pairing` or a `BoundKey`: a bound key is never inferred from a name.

const NEEDLES: &[&str] = &["Pairing::bind(", "BoundKey("];

const ALLOWED: &[&str] = &["crates/filament-peerloop/src/recv/store.rs", "crates/filament-peerloop/src/sim/world.rs"];

#[test]
fn only_the_store_binds_a_pairing_to_a_key() {
    let mut hits = Vec::new();
    let mut scanned = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        let file = rel.rsplit('/').next().unwrap_or(&rel);
        // A whole file that a `#[cfg(test)] mod x;` elsewhere declares is test code.
        let test_file = file == "tests.rs" || file.ends_with("_tests.rs") || rel.contains("/tests/");
        if ALLOWED.contains(&rel.as_str()) || test_file || rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        scanned += 1;
        let body = tunlion_source_scan::production_keeping_lines(&text);
        for (i, line) in body.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for n in NEEDLES {
                if line.contains(n) {
                    hits.push(format!("{rel}:{}: {n}", i + 1));
                }
            }
        }
    }
    assert!(scanned > 100, "the scan saw {scanned} files");
    assert!(hits.is_empty(), "a pairing is bound to a key only by the store: {hits:?}");
}

#[test]
fn the_guard_sees_a_binding_outside_the_store() {
    let src = "fn f() { let p = Pairing::bind(k, s, l); }\n";
    let body = tunlion_source_scan::production_keeping_lines(src);
    assert!(NEEDLES.iter().any(|n| body.contains(n)));
}
