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

/// `reach` and `doctor` name a device the way a person knows it. A verb is
/// handed the device's ADDRESS (the key name a member is addressed by), so
/// every sentence in them goes through the one shown-name step
/// (`device_names::shown`, or `ping::shown_text` for a lower layer's
/// sentence): no format string in either file interpolates the address
/// variables `peer` or `device`.
#[test]
fn reach_and_doctor_never_print_a_device_address() {
    for rel in ["cli/src/ping.rs", "cli/src/doctor.rs"] {
        let prod = tunlion_source_scan::production(&tunlion_source_scan::workspace_read(rel));
        let raw: Vec<&str> = prod
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .filter(|l| ["{peer}", "{device}", "{peer:", "{device:"].iter().any(|n| l.contains(n)))
            .collect();
        assert!(raw.is_empty(), "{rel} prints a device's address, not its shown name: {raw:?}");
    }
}

/// `doctor <device>` and `reach <device>` decide how the device is reached
/// with the ONE function (`ping::how_reached`): the daemon's link, else a cold
/// dial only where a pairing gives one. The doctor's cold probe runs only after
/// that decision said Cold, so it can no longer report a member it cannot
/// dial as FAILED while reach rides the daemon's link to it.
#[test]
fn doctor_and_reach_take_the_same_reach_decision() {
    let doctor = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/doctor.rs"));
    let probe = tunlion_source_scan::body_of(&doctor, "async fn probe_mode(", "}");
    let decided = probe.find("crate::ping::how_reached(").expect("doctor probe_mode decides with ping::how_reached");
    let cold = probe.find("establish_probe_within(").expect("doctor still probes cold where a pairing allows");
    assert!(decided < cold, "doctor probes cold before asking how the device is reached");
    assert!(probe.contains("Reached::Daemon(v) => return daemon_link_mode("), "a daemon link is what doctor reports");
    assert!(probe.contains("Reached::MemberNoLink =>"), "a member with no link is said, never probed cold");

    let ping = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/ping.rs"));
    let reach = tunlion_source_scan::body_of(&ping, "pub async fn ping_cmd(", "}");
    assert!(reach.contains("how_reached(peer, relay)"), "reach decides with how_reached");
    assert!(!reach.contains("try_ping("), "reach reads the daemon's link outside the one decision");
    let decision = tunlion_source_scan::body_of(&ping, "pub(crate) fn reached_from(", "}");
    assert!(decision.contains("crate::l2::dials_cold("), "the cold path is the gate every verb's own dial passes");
}
