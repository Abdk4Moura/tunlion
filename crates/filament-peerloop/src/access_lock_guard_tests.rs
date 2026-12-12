//! No new caller waits on the access store without a bound.
//!
//! `SharedAccessStore::with_store` waits for the store's in-process cache and
//! its cross-process lock (`access.lock`) for as long as they are held. A
//! caller on an async thread then holds that thread: on the daemon's event
//! loop, a CLI command holding the lock stopped the loop and its links died
//! (dovm, 2026-12-10; reproduced by holding the lock for 40 s). A caller on an
//! async thread uses `with_store_within` (decisions: `access_gate::decide_for`,
//! `DECISION_WAIT`). The unbounded form is kept only where the caller runs off
//! the async threads, each listed below with where it runs; a new one fails
//! here until it is placed, and listed, the same way.

/// File, unbounded calls in it (outside its tests), and where they run.
const UNBOUNDED: &[(&str, usize, &str)] = &[
    ("access_store.rs", 2, "refresh_cut_snapshot and check_peer_admitted, called only below"),
    ("recv/dispatch.rs", 1, "the daemon's start, before the event loop runs"),
    ("recv/dispatch/phases/upkeep.rs", 1, "the access tick, on a store lane (spawn_blocking)"),
    ("recv/dispatch/phases/ctl.rs", 1, "access-sync, on a store lane (spawn_blocking)"),
    ("recv/dispatch/handlers/control_links.rs", 9, "gossip and auth-key work, on the store lane (spawn_blocking)"),
];

/// Callers of the two unbounded helpers in access_store.rs.
const UNBOUNDED_HELPERS: &[(&str, usize, &str)] = &[
    ("recv/dispatch.rs", 1, "refresh_cut_snapshot at the daemon's start, before the event loop runs"),
];

fn production_text(path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(path).expect("readable source");
    // Only the code: a file's own test module names the calls freely.
    match text.find(concat!("\n#[cfg(test)]\n", "mod ")) {
        Some(at) => text[..at].to_string(),
        None => text,
    }
}

fn count_in_sources(needles: &[&str]) -> Vec<(String, usize)> {
    // Cargo runs a crate's tests from the crate's own directory: `src` is
    // this crate's sources and nothing outside it (no path that could make
    // the crate read the rest of the repository, scripts/ci_impact.py).
    let root = std::path::PathBuf::from("src");
    assert!(root.join("access_store.rs").is_file(), "run from the crate directory (cargo test does)");
    let mut out = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("src dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path.strip_prefix(&root).expect("under src").to_string_lossy().replace('\\', "/");
            if path.extension().is_none_or(|e| e != "rs") || rel.contains("tests") || rel.ends_with("_tests.rs") {
                continue;
            }
            let text = production_text(&path);
            let n: usize = needles.iter().map(|needle| text.matches(needle).count()).sum();
            if n > 0 {
                out.push((rel, n));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn every_unbounded_access_store_wait_runs_off_the_async_threads() {
    let found = count_in_sources(&[concat!(".with_", "store(")]);
    let mut listed: Vec<(String, usize)> = UNBOUNDED.iter().map(|(f, n, _)| (f.to_string(), *n)).collect();
    listed.sort();
    assert_eq!(
        found, listed,
        "an unbounded access-store wait was added or moved: on an async thread use with_store_within; off them, list it in UNBOUNDED with where it runs"
    );
}

#[test]
fn the_unbounded_helpers_are_called_only_off_the_async_threads() {
    let found = count_in_sources(&[concat!("refresh_cut_", "snapshot("), concat!("check_peer_", "admitted(")]);
    // The helpers' own definitions are in access_store.rs.
    let found: Vec<(String, usize)> = found
        .into_iter()
        .map(|(f, n)| if f == "access_store.rs" { (f, n - 2) } else { (f, n) })
        .filter(|(_, n)| *n > 0)
        .collect();
    let mut listed: Vec<(String, usize)> = UNBOUNDED_HELPERS.iter().map(|(f, n, _)| (f.to_string(), *n)).collect();
    listed.sort();
    assert_eq!(found, listed, "a new caller of an unbounded access-store helper: place it off the async threads and list it");
}

/// A live session's recheck (l2, mount, sync, terminal) waits for the store
/// on a blocking thread: the synchronous `withdrawn` is called only from its
/// off-thread wrapper, never from a session loop.
#[test]
fn live_rechecks_wait_for_the_store_off_the_async_threads() {
    let found = count_in_sources(&[concat!(".with", "drawn(")]);
    // l2/mux.rs: `me.withdrawn(` inside `withdrawn_off_thread`.
    assert_eq!(found, vec![("l2/mux.rs".to_string(), 1)], "a recheck calls the synchronous withdrawn: use withdrawn_off_thread");
}

/// The view publisher reads only in-memory copies: no store loads, no
/// unbounded store waits, no device-store access from its module.
/// (The requests copy it publishes is refreshed by the store lane's
/// consumers and the control arms that already loaded the queue.)
#[test]
fn view_publisher_does_no_store_io() {
    let text = production_text(&std::path::PathBuf::from("src/view_publisher.rs"));
    for needle in ["requests_load(", "requests_save(", "with_store(", "PersistentAccessStore::open(", "devices_store"] {
        assert_eq!(text.matches(needle).count(), 0, "publisher must not call {needle}");
    }
    // The global unbounded-caller counts are held by
    // `unbounded_calls_are_placed`; the publisher adds none.
}
