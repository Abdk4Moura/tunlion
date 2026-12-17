//! A link's route is read in one place and shown in one place: the daemon's
//! free label becomes `lan`, `direct` or `relay` in
//! `filament-peerloop/src/route_kind.rs`, and that kind becomes "local
//! network", "direct" or "relayed" in `cli/src/api_types.rs::route_shown`
//! (the tray, the popover and the window ask it). No other Rust file reads a
//! route label by its prefix or spells the shown words as a table.

const PARSER: &str = "crates/filament-peerloop/src/route_kind.rs";
const SHOWN: &str = "cli/src/api_types.rs";

fn strays(needles: &[&str], home: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if home.contains(&rel.as_str()) || rel.contains("source-guards") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for needle in needles {
            if prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains(needle)) {
                out.push(format!("{rel}: {needle}"));
            }
        }
    }
    out
}

#[test]
fn only_route_kind_reads_a_route_label() {
    let s = strays(&["\"holepunched\" =>", "starts_with(\"direct\")", "fn route_kind_of", "fn is_relay_route", "\"relay\" | \"relayed\""], &[PARSER, SHOWN]);
    assert!(s.is_empty(), "these read a route label themselves: {s:?}");
}

#[test]
fn only_route_shown_says_the_route_in_words() {
    let s = strays(&["=> \"local network\"", "\"local network\".to_string()"], &[SHOWN]);
    // The tray keeps its own framing around the one words, and says the one
    // word for the local network back; nothing else builds the table.
    let s: Vec<_> = s.into_iter().filter(|x| !x.starts_with("desktop/tray/src/model.rs")).collect();
    assert!(s.is_empty(), "these build the route words themselves: {s:?}");
}
