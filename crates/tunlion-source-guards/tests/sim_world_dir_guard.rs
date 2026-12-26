//! A simulated world keeps nothing on the real disk outside its own
//! directory (`sim::world::WorldDir`). The real disk is outside the
//! simulation: a fixed path is shared by every run that names it, in this
//! test process and in any other on the host, and what one run leaves there
//! (a partial file, an inbox removed at start) changes what another logs, so
//! a world stops replaying whenever two test runs overlap. A fixed `/tmp`
//! path in the sim or a dst test, or a temp directory made anywhere but
//! `WorldDir::new`, is that input coming back.

const SCOPES: &[&str] = &["crates/filament-peerloop/src/sim", "crates/filament-peerloop/tests"];
/// (file, fn, why) allowed to make a temp directory.
const ALLOWED: &[(&str, &str, &str)] = &[
    ("crates/filament-peerloop/src/sim/world.rs", "fn new(", "WorldDir: the one directory of a world run"),
    ("crates/filament-peerloop/tests/dst_sim.rs", "fn sim_store_wait_is_busy_at_once_not_a_real_sleep(", "no world: a store lock probe, per process"),
    ("crates/filament-peerloop/tests/dst_fuzz_bench.rs", "fn test_disk_corpus_persistence_minimize_and_regression_replay(", "no world: the corpus files, per process"),
];

fn in_scope(rel: &str) -> bool {
    rel.contains("/src/sim/") || rel.contains("/tests/dst_")
}

fn hits_in(rel: &str, text: &str) -> Vec<String> {
    let mut current_fn = "";
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        if code.contains("fn ") && code.contains('(') {
            current_fn = code;
        }
        if code.contains("\"/tmp") {
            hits.push(format!("{rel}:{}: a fixed /tmp path: {code}", i + 1));
        }
        if code.contains("temp_dir()") && !ALLOWED.iter().any(|(f, func, _)| *f == rel && current_fn.contains(func)) {
            hits.push(format!("{rel}:{}: a temp directory outside WorldDir: {code}", i + 1));
        }
    }
    hits
}

#[test]
fn a_simulated_world_keeps_the_real_disk_in_its_own_directory() {
    let sources = tunlion_source_scan::workspace_sources(SCOPES);
    let scanned: Vec<_> = sources.iter().filter(|(rel, _)| in_scope(rel)).collect();
    assert!(scanned.len() > 5, "guard scanned only {} files", scanned.len());
    let hits: Vec<String> = scanned.iter().flat_map(|(rel, text)| hits_in(rel, text)).collect();
    assert!(hits.is_empty(), "keep a world's files under its WorldDir: {hits:#?}");
}

#[test]
fn the_guard_sees_a_shared_path() {
    let fixed = "fn sim_inbox(node: &str) -> PathBuf {\n    PathBuf::from(format!(\"/tmp/sim-send-inbox-{node}\"))\n}\n";
    assert_eq!(hits_in("crates/filament-peerloop/src/sim/world.rs", fixed).len(), 1);
    let made = "fn access_dir(&self) {\n    let dir = std::env::temp_dir().join(\"x\");\n}\n";
    assert_eq!(hits_in("crates/filament-peerloop/src/sim/world.rs", made).len(), 1);
    let world = "    fn new() -> Self {\n        let path = std::env::temp_dir().join(\"x\");\n";
    assert!(hits_in("crates/filament-peerloop/src/sim/world.rs", world).is_empty());
}
