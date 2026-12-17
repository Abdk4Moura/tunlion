//! A device record's key is one fact with one reader. Only the store reads
//! `deviceKey` or the certificate's `devicePub` out of a record; everything
//! else asks `record_key`, `record_key_hex` or `record_cert`.

const NEEDLES: &[&str] = &["[\"deviceKey\"]", "[\"deviceCert\"]", "\"deviceKey\":"];

/// Files that own the record's shape, or whose JSON is another fact (the
/// certificate's own wire form).
const ALLOWED: &[&str] = &[
    "crates/filament-peerloop/src/recv/store.rs",
    "crates/filament-peerloop/src/recv/store/records.rs",
    "crates/filament-peerloop/src/recv/store/invitations.rs",
    "crates/filament-id/src/lib.rs",
];

fn is_test_file(rel: &str) -> bool {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    file == "tests.rs" || file.ends_with("_tests.rs") || file.ends_with("_faults.rs") || rel.contains("/tests/")
}

fn hits_in(rel: &str, text: &str) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let mut hits = Vec::new();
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
    hits
}

#[test]
fn only_the_store_reads_a_records_key() {
    let mut hits = Vec::new();
    let mut scanned = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if ALLOWED.contains(&rel.as_str()) || is_test_file(&rel) || rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        scanned += 1;
        hits.extend(hits_in(&rel, &text));
    }
    assert!(scanned > 100, "the scan saw {scanned} files");
    assert!(hits.is_empty(), "a record's key is read only by the store: {hits:#?}");
}

#[test]
fn the_guard_sees_a_key_read_outside_the_store() {
    let src = "fn f(r: &Value) { let k = r[\"deviceKey\"].as_str(); }\n";
    assert!(!hits_in("cli/src/x.rs", src).is_empty());
}
