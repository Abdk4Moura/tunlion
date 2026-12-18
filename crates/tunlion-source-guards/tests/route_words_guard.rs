//! A link's route is read in one place and shown in one place: the daemon's
//! free label becomes `lan`, `direct` or `relay` in
//! `filament-peerloop/src/route_kind.rs`, which also says the kind as "local
//! network", "direct" or "relayed" (`RouteKind::shown`). The CLI sends those
//! words in `devices --json` (`routeShown`) and the core gives them to the
//! phone; the desktop shows them and makes none. No other Rust file reads a
//! route label by its prefix or spells the shown words as a table.

const PARSER: &str = "crates/filament-peerloop/src/route_kind.rs";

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
    let s = strays(&["\"holepunched\" =>", "starts_with(\"direct\")", "fn route_kind_of", "fn is_relay_route", "\"relay\" | \"relayed\""], &[PARSER]);
    assert!(s.is_empty(), "these read a route label themselves: {s:?}");
}

#[test]
fn only_route_kind_says_the_route_in_words() {
    let s = strays(&["=> \"local network\"", "\"local network\".to_string()"], &[PARSER]);
    assert!(s.is_empty(), "these build the route words themselves: {s:?}");
}

/// `reach` shows a device by the name the owner gave it: the warm line's
/// verified name goes through `verified_mark` (the one shown-name step), never
/// printed as the daemon sent it (a key name for a device with no pairing name).
#[test]
fn the_warm_line_shows_the_given_name() {
    let ping = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/ping.rs"));
    assert!(ping.contains("verified_mark(name,"), "print_warm_line must show the verified name through verified_mark");
    assert!(!ping.contains("format!(\"✓ {name}\")"), "the verified name is printed raw");
}
