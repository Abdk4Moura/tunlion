//! The daemon's receive path reads the access store through
//! `PersistentAccessStore::open_shared`, which verifies the log once and hands
//! the same store out until a write changes the files. A reader there that
//! calls `PersistentAccessStore::open(` reads and re-verifies the whole object
//! log on every call (once per hello, once per refused attempt).

const DAEMON_PATH: &str = "crates/filament-peerloop/src/recv/";

#[test]
fn the_receive_path_does_not_reopen_the_access_store() {
    let mut hits = Vec::new();
    let mut scanned = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates"]) {
        let file = rel.rsplit('/').next().unwrap_or(&rel);
        let test_file = file == "tests.rs" || file.ends_with("_tests.rs") || rel.contains("/tests/");
        if !rel.starts_with(DAEMON_PATH) || test_file {
            continue;
        }
        scanned += 1;
        let body = tunlion_source_scan::production_keeping_lines(&text);
        for (i, line) in body.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if t.contains("PersistentAccessStore::open(") || t.contains("PersistentAccessStore::open_with_verifier(") {
                hits.push(format!("{rel}:{}: {t}", i + 1));
            }
        }
    }
    assert!(scanned > 20, "the scan saw {scanned} receive-path files");
    assert!(hits.is_empty(), "read the store through open_shared: {hits:#?}");
}

#[test]
fn the_guard_sees_a_reopen() {
    let src = "fn f(d: &Path) { let ps = PersistentAccessStore::open(d); }\n";
    assert!(tunlion_source_scan::production_keeping_lines(src).contains("PersistentAccessStore::open("));
}
