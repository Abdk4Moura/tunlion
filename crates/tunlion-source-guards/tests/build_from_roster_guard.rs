//! Two decisions about links this loop builds on its own, each in one place:
//!
//! - What a loop-initiated build toward a pid is made from:
//!   `Conn::roster_info_to_build` (conn.rs), the roster entry or no build. A
//!   bare `{id, name}` stand-in built a link toward a sid that had left, which
//!   could never verify and held its peer connection until shutdown.
//! - What a stuck link's retry rung does when its rebuild is declined: it ends
//!   the ladder (`on_retry_due`, builds.rs). A rung either rebuilds or ends.

/// The bare stand-in for a roster entry that the relay-committed rebuild was
/// made from (that rebuild is gone, owner decision 7). Adopting a direct transport that already answered
/// (`adopt_direct`) is not a build toward an absent sid, and keeps its form.
const BARE_BUILD_INFO: &str = "json!({ \"id\": pid, \"name\": name })";

/// The body of `fn name` in `text`: from its signature to the next item at
/// the same indent.
fn body<'a>(text: &'a str, sig: &str) -> &'a str {
    let at = text.find(sig).unwrap_or_else(|| panic!("{sig} is gone"));
    let rest = &text[at + sig.len()..];
    let end = ["\n    pub ", "\n    fn ", "\n    async fn ", "\n    pub(super) ", "\n    pub(crate) "]
        .iter()
        .filter_map(|n| rest.find(n))
        .min()
        .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn loop_builds_come_from_the_roster_and_a_declined_rung_ends_its_ladder() {
    let mut defined = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        for (i, line) in text.lines().enumerate() {
            if line.contains("fn roster_info_to_build(") {
                defined.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert_eq!(defined.len(), 1, "roster_info_to_build must be defined once: {defined:?}");

    let direct = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/conn/direct.rs");
    let start = body(&direct, "async fn start_direct_inner(");
    assert!(
        !start.contains(BARE_BUILD_INFO),
        "start_direct_inner builds from a bare {{id, name}}: use Conn::roster_info_to_build"
    );
    // The relay-committed rebuild that built a WebRTC link from
    // start_direct_inner is gone (owner decision 7: a relayed path is never
    // a new link), so a direct dial builds no link toward a pid at all, from
    // any entry.
    assert!(
        !start.contains("self.establish_as("),
        "start_direct_inner builds a link itself: a build toward a pid takes its entry from roster_info_to_build"
    );
    let conn = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/conn.rs");
    assert!(
        conn.contains("let Some(info) = self.roster_info_to_build(&pid) else {"),
        "the warm-hold dial must take its entry from roster_info_to_build"
    );

    let builds = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/conn/builds.rs");
    let at = builds
        .find("STALL-REBUILD-DECLINED")
        .expect("the declined rung's log line is gone");
    let rest = &builds[at..];
    // The branch closes at its own indent (the log's `{pid}` is not it).
    let block = &rest[..rest.find("\n        }").expect("the declined branch closes")];
    assert!(
        block.contains("self.end_stuck_ladder(pid, false, \"declined\");")
            && block.contains("return Ok(was_active);"),
        "a declined rebuild must end the stuck ladder and return, in its own branch"
    );
}
