//! A link's route is read in one place and shown in one place: the daemon's
//! free label becomes `lan`, `direct` or `relay` in
//! `filament-peerloop/src/route_kind.rs`, and that kind becomes "local
//! network", "direct" or "relayed" in `cli/src/api_types.rs::route_shown`
//! (the tray, the popover and the window ask it); the phone's words are
//! `RouteKind::shown`, held equal to it by the last test here. No other Rust file reads a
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
    let s = strays(&["=> \"local network\"", "\"local network\".to_string()"], &[SHOWN, PARSER]);
    // The tray keeps its own framing around the one words, and says the one
    // word for the local network back; nothing else builds the table.
    let s: Vec<_> = s.into_iter().filter(|x| !x.starts_with("desktop/tray/src/model.rs")).collect();
    assert!(s.is_empty(), "these build the route words themselves: {s:?}");
}

#[allow(dead_code)]
#[path = "../../../cli/src/api_types.rs"]
mod api_types;

/// The desktop says a route kind in words from `api_types::route_shown` (that
/// file depends on nothing else); the phone gets the same words from
/// `RouteKind::shown` through the core. Two homes forced by the desktop's
/// boundary, held equal here for every kind.
#[test]
fn the_desktops_words_and_the_phones_words_are_the_same() {
    use filament_peerloop::route_kind::RouteKind;
    for kind in [RouteKind::Lan, RouteKind::Direct, RouteKind::Relay] {
        assert_eq!(api_types::route_shown(kind.word()), Some(kind.shown()), "{kind:?}");
    }
    assert_eq!(api_types::route_shown("unknown"), None);
    assert_eq!(api_types::route_shown(""), None);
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
