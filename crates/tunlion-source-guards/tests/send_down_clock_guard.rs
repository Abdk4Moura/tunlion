//! "The link to the receiver is lost" has one meaning for exec and for send:
//! `Liveness::usable_for_continuity` (only Down is lost), read through
//! `send::liveness::link_reads_down`. The send loop never tests the verdict
//! for Up itself: a room or code link has no key to prove and never reaches Up,
//! so that read ended every long send at the link-down window.

const FILE: &str = "cli/src/send_cmd.rs";

/// The lines of the down clock's inputs: from `let (transport_down, silent)`
/// for the next 30 lines. (Other places in the loop ask other questions of the
/// verdict: whether a named peer is already linked, which link is the target.)
fn hits_in(text: &str) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let mut hits = Vec::new();
    let start = body.lines().position(|l| l.contains("let (transport_down, silent)")).unwrap_or(usize::MAX);
    for (i, line) in body.lines().enumerate().skip(start.min(body.lines().count())).take(30) {
        if line.trim_start().starts_with("//") {
            continue;
        }
        if line.contains("Liveness::Up") || line.contains("link_liveness(") && line.contains("matches!") {
            hits.push(format!("{FILE}:{}: {}", i + 1, line.trim()));
        }
    }
    hits
}

#[test]
fn the_send_loop_does_not_read_the_verdict_for_up_itself() {
    let text = tunlion_source_scan::workspace_sources(&["cli/src"])
        .into_iter()
        .find(|(rel, _)| rel == FILE)
        .expect("send_cmd.rs moved: the guard must follow it")
        .1;
    let hits = hits_in(&text);
    assert!(hits.is_empty(), "the send loop decides 'lost' through link_reads_down only: {hits:#?}");
}

#[test]
fn the_guard_sees_a_verdict_up_test() {
    let src = "let (transport_down, silent) = match x {\n  Some(p) => { let up = matches!(conn.link_liveness(p), filament_peerloop::link_manager::liveness::Liveness::Up { .. }); }\n};\n";
    assert!(!hits_in(src).is_empty());
}
