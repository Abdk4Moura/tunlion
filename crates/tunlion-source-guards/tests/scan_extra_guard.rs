//! Whole-tree source guards that used to sit in `filament-peerloop`'s own
//! tests. They read crates other than peerloop, so they live here, in the
//! crate whose job is reading source: a change to another crate then runs this
//! shard, not peerloop's.

/// One rule decides whether a link reaches a peer: placement's. No host
/// matches a pong by the link's proven name (a second spelling that missed
/// whenever the probe was placed by key name). Source guard over the three
/// hosts' `reach_pong`, plus the detector run on the old shape.
#[test]
fn every_host_matches_a_pong_by_the_placement_rule() {
    fn reach_pong_body(src: &str) -> String {
        let at = src.find("async fn reach_pong").expect("a reach_pong");
        let rest = &src[at..];
        rest[..rest.find("\n    }\n").map_or(rest.len(), |e| e + 7)].to_string()
    }
    fn uses_name(body: &str) -> bool {
        body.contains("link_peer_name")
    }
    assert!(uses_name("let peer = conn.link_peer_name(pid);\n self.liveness.answered(peer.as_deref(), pid, v);"), "the detector sees the old shape");
    for f in [
        "crates/filament-peerloop/src/sim/world.rs",
        "crates/tunlion-core/src/host.rs",
        "cli/src/recv_ports.rs",
    ] {
        let src = tunlion_source_scan::workspace_read(f);
        assert!(!uses_name(&reach_pong_body(&src)), "{f}: reach_pong matches by the link's name, not link_reaches");
    }
}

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
