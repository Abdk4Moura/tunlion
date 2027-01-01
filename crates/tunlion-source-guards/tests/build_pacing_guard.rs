//! Whether and when a link to a peer may be built or adopted has one owner,
//! `Conn::may_build` (filament-peerloop/src/conn/pacing.rs), and no path
//! builds or files a link without asking it:
//!
//! - a WebRTC build or responder is planned only by `prepare_build`, which
//!   asks, and started only from that plan (`establish_as_inner`);
//! - a direct attempt exists only as a `DirectPending`, created by the dial
//!   (`start_direct_inner`, which asks; the answer to the peer's direct dial
//!   needs that pending) or by a LAN link's seed, which only `on_linked`
//!   calls after asking;
//! - the retry ladder's next rung takes its delay from the decision;
//! - the peer signalling us (`note_sid_contact`) does not touch it.
//!
//! 2027-01-01: the owner's Mac and dovm rebuilt a link that could not prove
//! every 15 to 20 s from both ends for twelve minutes; each side's offers
//! lifted the other's sid retirement and restarted its builds.

fn shipped(scopes: &[&str]) -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(scopes)
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs") && !f.contains("/tests/") && !f.contains("/target"))
        .map(|(f, t)| (f, tunlion_source_scan::production_keeping_lines(&t)))
        .collect()
}

fn file<'a>(files: &'a [(String, String)], rel: &str) -> &'a str {
    &files.iter().find(|(f, _)| f == rel).unwrap_or_else(|| panic!("{rel} is scanned")).1
}

/// `file:enclosing fn` of every code line containing `needle`.
fn sites(files: &[(String, String)], needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (f, text) in files {
        let spans = tunlion_source_scan::fn_spans(text);
        for (i, line) in text.lines().enumerate() {
            if line.split("//").next().unwrap_or_default().contains(needle) {
                let fun = tunlion_source_scan::enclosing_fn(&spans, i).map_or("<top>".to_string(), |s| s.name.clone());
                out.push(format!("{f}:{fun}"));
            }
        }
    }
    out.sort();
    out
}

const PEERLOOP: &str = "crates/filament-peerloop/src";

#[test]
fn every_build_and_adoption_asks_the_one_pacing_decision() {
    let files = shipped(&[PEERLOOP, "cli/src"]);
    let askers = sites(&files, "may_build(");
    let want = [
        "crates/filament-peerloop/src/conn/builds.rs:on_stuck",
        "crates/filament-peerloop/src/conn/builds.rs:prepare_build",
        "crates/filament-peerloop/src/conn/direct.rs:start_direct_inner",
        "crates/filament-peerloop/src/conn/pacing.rs:may_build",
        "crates/filament-peerloop/src/lan_glue.rs:on_linked",
    ];
    let mut got: Vec<String> = askers.clone();
    got.dedup();
    assert_eq!(got, want, "the paths that ask may_build changed: {askers:?}");

    // A WebRTC build is planned only by prepare_build and started only from it.
    assert_eq!(sites(&files, ".prepare_build("), vec![format!("{PEERLOOP}/conn/builds.rs:establish_as_inner")]);
    assert_eq!(sites(&files, ".start_build("), vec![format!("{PEERLOOP}/conn/builds.rs:establish_as_inner")]);
    // A direct attempt is created only by the dial or a LAN seed, and the seed
    // only after on_linked asked.
    assert_eq!(
        sites(&files, "direct_pending.insert("),
        vec![format!("{PEERLOOP}/conn/direct.rs:start_direct_inner"), format!("{PEERLOOP}/lan_glue.rs:seed_lan")]
    );
    assert_eq!(sites(&files, ".seed_lan("), vec![format!("{PEERLOOP}/lan_glue.rs:on_linked")]);
    let lan = file(&files, &format!("{PEERLOOP}/lan_glue.rs"));
    let linked = tunlion_source_scan::body_of(lan, "pub fn on_linked(", "}");
    assert!(
        linked.find("conn.may_build(").expect("on_linked asks") < linked.find("conn.seed_lan(").expect("on_linked seeds"),
        "a LAN link is seeded only after the pacing decision"
    );
    // The ladder's next rung is timed by the decision, not a clock of its own.
    let builds = file(&files, &format!("{PEERLOOP}/conn/builds.rs"));
    let stuck = tunlion_source_scan::body_of(builds, "pub async fn on_stuck(", "    }");
    assert!(stuck.contains("self.note_build_unproven(pid, generation);") && stuck.contains("match self.may_build(pid, super::BuildRole::Start)"));
    assert!(!files.iter().any(|(_, t)| t.contains("fn stuck_backoff(")), "a second ladder backoff");
}

#[test]
fn the_peers_contact_does_not_make_a_build_due() {
    let files = shipped(&[PEERLOOP]);
    let conn = file(&files, &format!("{PEERLOOP}/conn.rs"));
    let contact = tunlion_source_scan::body_of(conn, "pub fn note_sid_contact(", "    }");
    assert!(!contact.contains("pacing") && !contact.contains("note_link_proved"), "contact resets the build pacing");
    let resets = sites(&files, "forget_build_pacing(");
    assert_eq!(
        resets,
        vec![format!("{PEERLOOP}/conn/pacing.rs:forget_build_pacing"), format!("{PEERLOOP}/conn/stall.rs:note_network_change")],
        "only a local network change clears the pacing"
    );
    let cleared = sites(&files, "note_link_proved(");
    assert_eq!(
        cleared,
        vec![format!("{PEERLOOP}/conn/heartbeat.rs:say_verdict_changes"), format!("{PEERLOOP}/conn/pacing.rs:note_link_proved")],
        "only a link's verdict reading Up counts as proof"
    );
}

/// Only the side that starts a build is paced; an answer to the peer's
/// attempt never is (review of merge/0910-roots, M6). The answering paths are
/// named, and nothing else calls them: the answer to the peer's direct dial
/// (`answer_direct`, `answer_direct_fleet`) only from the transport-offer
/// handlers, a WebRTC responder (`force_polite` answering) only from
/// `ensure_responder`, and a LAN link is an answer only when the peer dialed.
#[test]
fn only_the_side_that_starts_a_build_is_paced() {
    let files = shipped(&[PEERLOOP, "cli/src"]);
    let pacing = file(&files, &format!("{PEERLOOP}/conn/pacing.rs"));
    let pace = tunlion_source_scan::body_of(pacing, "pub fn pace(", "}");
    assert!(pace.contains("if role == BuildRole::Answer {\n        return Pace::Now;"), "an answer is paced");
    let mut answers = sites(&files, ".answer_direct(");
    answers.extend(sites(&files, ".answer_direct_fleet("));
    assert!(
        !answers.is_empty() && answers.iter().all(|s| s.starts_with(&format!("{PEERLOOP}/recv/dispatch/handlers/signaling.rs:"))),
        "the answer to a peer's direct dial comes only from its transport-offer: {answers:?}"
    );
    let mut responders = sites(&files, "Some(true)).await");
    responders.dedup();
    assert_eq!(responders, vec![format!("{PEERLOOP}/conn.rs:ensure_responder")], "an answering WebRTC build outside ensure_responder");
    let builds = file(&files, &format!("{PEERLOOP}/conn/builds.rs"));
    let prepare = tunlion_source_scan::body_of(builds, "pub(super) fn prepare_build(", "    }");
    assert!(prepare.contains("if force_polite == Some(true) { super::BuildRole::Answer } else { super::BuildRole::Start }"));
    let lan = file(&files, &format!("{PEERLOOP}/lan_glue.rs"));
    assert!(lan.contains("if dialer { crate::conn::BuildRole::Start } else { crate::conn::BuildRole::Answer }"));
}
