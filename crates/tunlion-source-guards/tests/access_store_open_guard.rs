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

/// Where production code may still open the access store on its own, and why.
/// Every other reader asks `open_shared`, so one verified read answers them
/// all and a change is seen by the files' identity: a reader that opens for
/// itself decides on its own copy, re-verifies the log on every call, and can
/// disagree with the daemon's. A file is listed only for a WRITE (it appends
/// objects or edits local state through the opened store), for a verifier
/// other than the default (the owner-proof paths), or because it is the
/// definition itself. A new reader does not belong here: use `open_shared`.
const MAY_OPEN: &[(&str, &str)] = &[
    ("crates/filament-peerloop/src/access_store.rs", "the definition of open and open_shared"),
    ("crates/filament-peerloop/src/authkey_access.rs", "writes the join-key root"),
    ("crates/filament-peerloop/src/owner_authority.rs", "the owner signer opens the store it signs into"),
    ("crates/filament-peerloop/src/owner_ask/mod.rs", "open_store hands a store to the ask writers"),
    ("crates/filament-peerloop/src/sim/world.rs", "the simulator builds its own nodes"),
    ("crates/tunlion-core/src/lifecycle.rs", "writes a grant or revoke"),
    ("crates/tunlion-core/src/owner_ask.rs", "writes the owner's answer"),
    ("crates/tunlion-core/src/join_codes.rs", "writes the redeemed code"),
    ("crates/filament-peerloop/src/access_gate.rs", "introduces a device through the store it writes"),
    ("crates/tunlion-core/src/owner_key.rs", "the owner-key exchange writes the root and the key"),
    ("cli/src/pair_cmd.rs", "writes the pairing's enrol"),
    ("cli/src/auth_keys.rs", "writes departed_at and auth keys"),
    ("cli/src/lockdown_off.rs", "opens with the owner-proof verifier"),
    ("cli/src/owner_proof.rs", "opens with the owner-proof verifier and writes"),
    ("crates/filament-peerloop/src/own_enrol.rs", "a runner box adopts its owner's mesh into its own store (a write, run from the join, outside the receive path)"),
];

fn opens_in(text: &str) -> usize {
    tunlion_source_scan::production_keeping_lines(text)
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .filter(|l| l.contains("PersistentAccessStore::open(") || l.contains("PersistentAccessStore::open_with_verifier("))
        .count()
}

#[test]
fn only_a_writer_opens_the_access_store_for_itself() {
    let mut stray = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        let file = rel.rsplit('/').next().unwrap_or(&rel);
        let test_file = file == "tests.rs" || file.ends_with("_tests.rs") || rel.contains("/tests/");
        if test_file || rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        let n = opens_in(&text);
        if n == 0 {
            continue;
        }
        if MAY_OPEN.iter().any(|(f, _)| *f == rel) {
            seen.insert(rel);
        } else {
            stray.push(format!("{rel}: {n} open(s)"));
        }
    }
    assert!(stray.is_empty(), "read the store through open_shared, or list the file in MAY_OPEN with its reason: {stray:#?}");
    let unused: Vec<&str> = MAY_OPEN.iter().map(|(f, _)| *f).filter(|f| !seen.contains(*f)).collect();
    assert!(unused.is_empty(), "MAY_OPEN lists files that no longer open the store: {unused:?}");
}

#[test]
fn the_open_list_sees_a_stray_reader() {
    let src = "fn f(d: &Path) {\n    let ps = PersistentAccessStore::open(d).ok();\n}\n// PersistentAccessStore::open(d)\n";
    assert_eq!(opens_in(src), 1);
}
