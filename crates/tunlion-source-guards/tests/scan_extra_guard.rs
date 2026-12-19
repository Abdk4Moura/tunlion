//! Whole-tree source guards that used to sit in `filament-peerloop`'s own
//! tests. They read crates other than peerloop, so they live here, in the
//! crate whose job is reading source: a change to another crate then runs this
//! shard, not peerloop's.

/// The guard: nothing in the tree spawns the resolver's command-line tool. A
/// mention in a comment is fine; any other line is a spawn (or parse of its
/// output) and fails here.
#[test]
fn no_code_spawns_the_resolver_cli() {
    let needle = concat!("resolve", "ctl");
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        for (n, l) in text.lines().enumerate() {
            if l.contains(needle) && !l.trim_start().starts_with("//") {
                hits.push(format!("{rel}:{}", n + 1));
            }
        }
    }
    assert!(hits.is_empty(), "{needle} is spawned or parsed at: {hits:#?}");
}
