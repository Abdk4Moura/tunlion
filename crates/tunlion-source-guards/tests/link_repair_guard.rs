//! Two link decisions, each made in one place.
//!
//! What a link's Suspect or Down verdict does to it is
//! `link_manager::verdict_repair`: the verdict's own action
//! (`redial_for_verdict`) and the upkeep sweep (`down_retires_link`) both ask
//! it through `verdict_repair_for`, and nothing else calls it. A second
//! reading of "Down on an open transport" is how a silent WebRTC link was
//! kept for good with only a direct candidate beside it.
//!
//! Whether a link's path is direct, for the direct-flap memory, is
//! `Link::on_direct_path`: the relay leg of the direct race is a QUIC link
//! (`direct` set) on a relay server, and reading `direct` alone put a device
//! in an hour's DIRECT-COOLDOWN on dying TURN legs.

const HEARTBEAT: &str = "crates/filament-peerloop/src/conn/heartbeat.rs";
const STALL: &str = "crates/filament-peerloop/src/conn/stall.rs";

#[test]
fn every_verdict_repair_is_the_one_decision() {
    let src = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(HEARTBEAT));
    for head in ["async fn redial_for_verdict(", "pub(crate) fn down_retires_link("] {
        let body = tunlion_source_scan::body_of(&src, head, "    }");
        assert!(body.contains("self.verdict_repair_for("), "`{head}` decides without `verdict_repair_for`");
        assert!(!body.contains("link_ended(pid) {") && !body.contains("if self.link_ended("), "`{head}` reads the transport's end itself");
    }
    let mut callers = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates", "desktop"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for needle in ["link_manager::verdict_repair(", "verdict_repair_for("] {
            if prod.contains(needle) && rel != HEARTBEAT {
                callers.push(format!("{rel}: {needle}"));
            }
        }
    }
    assert!(callers.is_empty(), "the verdict's repair is decided outside heartbeat.rs:\n{}", callers.join("\n"));
}

#[test]
fn the_flap_memory_reads_a_direct_path_through_one_predicate() {
    let src = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(STALL));
    for head in ["pub fn note_sid_departed(", "pub(super) fn note_direct_link_end("] {
        let body = tunlion_source_scan::body_of(&src, head, "    }");
        assert!(body.contains(".on_direct_path()"), "`{head}` does not ask `Link::on_direct_path`");
        let raw: Vec<&str> = body
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//") && (t.contains("l.direct ") || t.contains("l.direct)") || t.contains("l.direct\n") || t.contains(".direct ||") || t.contains("!l.direct"))
            })
            .collect();
        assert!(raw.is_empty(), "`{head}` reads `direct` raw: {raw:?}");
    }
}
