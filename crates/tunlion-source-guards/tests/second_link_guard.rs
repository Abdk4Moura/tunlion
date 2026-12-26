//! A CLI peer has one link, its session (owner decisions 1 and 7,
//! docs/design/durable-peer-session.md 6.1, 6.2, 6.5): nothing builds a
//! relayed link, an upgrade probe or a repair dial beside a live one. Whether
//! a build may start is decided in one function,
//! `resilience::may_build_link`, asked through `Conn::may_build_link` by the
//! two places every link starts: `prepare_build` (a WebRTC build) and
//! `start_direct_inner` (a direct dial). The mechanisms that built a second
//! link toward a peer this end holds one with are gone, and stay gone.

const RESILIENCE: &str = "crates/filament-peerloop/src/resilience.rs";
const STALL: &str = "crates/filament-peerloop/src/conn/stall.rs";
const BUILDS: &str = "crates/filament-peerloop/src/conn/builds.rs";
const DIRECT: &str = "crates/filament-peerloop/src/conn/direct.rs";

/// Lines of `text` that contain `needle` outside the functions `allowed`.
fn outside(rel: &str, text: &str, needle: &str, allowed: &[&str]) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let spans = tunlion_source_scan::fn_spans(&body);
    body.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//") && l.contains(needle))
        .filter(|(i, _)| {
            !tunlion_source_scan::enclosing_fn(&spans, *i).is_some_and(|f| allowed.contains(&f.name.as_str()))
        })
        .map(|(i, l)| format!("{rel}:{}: {}", i + 1, l.trim()))
        .collect()
}

/// The production body of the function `name` in `text`.
fn body(text: &str, name: &str) -> String {
    let prod = tunlion_source_scan::production_keeping_lines(text);
    let spans = tunlion_source_scan::fn_spans(&prod);
    let lines: Vec<&str> = prod.lines().collect();
    let span = spans.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no fn {name}"));
    lines[span.head..=span.end].join("\n")
}

/// Both places a link starts ask the one decision before building anything.
#[test]
fn every_build_asks_the_one_decision() {
    let builds = tunlion_source_scan::workspace_read(BUILDS);
    let direct = tunlion_source_scan::workspace_read(DIRECT);
    assert!(
        body(&builds, "prepare_build").contains("self.may_build_link("),
        "prepare_build must ask `may_build_link` before a WebRTC build"
    );
    assert!(
        body(&direct, "start_direct_inner").contains("self.may_build_link("),
        "start_direct_inner must ask `may_build_link` before a direct dial"
    );
    // A WebRTC build starts only from a plan `prepare_build` made.
    let mut hits = outside(BUILDS, &builds, "self.prepare_build(", &["establish_as_inner"]);
    hits.extend(outside(BUILDS, &builds, "self.start_build(", &["establish_as_inner"]));
    // A direct dial is armed only by `start_direct_inner`, or as a LAN
    // reservation (`lan_glue`, keyed by its own local id).
    hits.extend(outside(DIRECT, &direct, "self.direct_pending.insert(", &["start_direct_inner"]));
    assert!(hits.is_empty(), "a link started outside the decision's two entry points: {hits:#?}");
}

/// A LAN link asks the decision by device: its local id names nothing yet,
/// so `on_linked` asks `may_build_link_keyed` with the pair secret it was
/// keyed by, and which device a link is has one answer,
/// `identity::device_of`, defined once.
#[test]
fn a_lan_link_asks_the_decision_by_device() {
    let lan = tunlion_source_scan::workspace_read("crates/filament-peerloop/src/lan_glue.rs");
    assert!(
        body(&lan, "on_linked").contains("conn.may_build_link_keyed("),
        "on_linked must ask `may_build_link_keyed` before seeding a LAN link"
    );
    let defs: Vec<String> = tunlion_source_scan::workspace_sources(&["crates", "cli/src"])
        .into_iter()
        .filter(|(rel, _)| !rel.contains("/tests/") && !rel.ends_with("tests.rs"))
        .filter(|(_, text)| {
            tunlion_source_scan::fn_spans(&tunlion_source_scan::production_keeping_lines(text)).iter().any(|f| f.name == "device_of")
        })
        .map(|(rel, _)| rel)
        .collect();
    assert_eq!(defs, ["crates/filament-peerloop/src/identity.rs".to_string()], "`device_of` is defined once");
}

/// The decision is made once: `resilience::may_build_link` is read only by
/// `Conn::may_build_link_to`, and the stall ladder's choice of a rung only by
/// `correct_stall`.
#[test]
fn the_decision_is_made_once() {
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel == RESILIENCE {
            continue;
        }
        let allowed_build: &[&str] = if rel == STALL { &["may_build_link_to"] } else { &[] };
        hits.extend(outside(&rel, &text, "resilience::may_build_link(", allowed_build));
        let allowed_rung: &[&str] = if rel == STALL { &["correct_stall"] } else { &[] };
        hits.extend(outside(&rel, &text, "decide_stall_action(", allowed_rung));
    }
    assert!(hits.is_empty(), "the build or stall decision read outside its one caller: {hits:#?}");
}

/// The relay as a second link, the upgrade prober, the relay handoff and the
/// direct flap memory (with the path-life plumbing that fed it) are deleted,
/// not disabled: none of their names may come back.
#[test]
fn the_second_link_mechanisms_are_gone() {
    const GONE: &[&str] = &[
        "upgrade_probe",
        "UpgradeProbe",
        "relay_committed",
        "warm_standby",
        "warm_cutover",
        "WarmCutover",
        "DirectUpgradeReady",
        "escalate_to_quic_relay",
        "arm_relay_rescue",
        "rescue_hold",
        "rescue_parked",
        "RescueParked",
        "TUNLION_UPGRADE_PROBE",
        "TUNLION_WARM_STANDBY",
        "hand_off_sessions",
        "answer_upgrade_handoff",
        "on_upgrade_path_promote",
        "flap_committed",
        "commit_flap_cooldown",
        "cooldown_hinted",
        "judge_upgrade_standby",
        "perform_upgrade",
        "finish_upgrade_switch",
        "RELAY-OFFER-BESIDE-DIRECT",
        "FlapParams",
        "DirectFlap",
        "flap_keys",
        "sim_flap_params",
        "SIM_FLAP_PARAMS",
        "flap_params",
        "PathLife",
        "path_life",
        "lost_at_ms",
        "mark_path_lost",
        "prefers_webrtc",
        "note_direct_end",
        "classify_direct_end",
        "DIRECT_PROVEN_MS",
        "DIRECT_FLAP_STRIKES",
        "DIRECT_FLAP_STRIKE_WINDOW_MS",
        "DIRECT_COOLDOWN_BASE_MS",
        "DIRECT_COOLDOWN_CAP_MS",
        "DIRECT_EARLY_DEATH_MS",
    ];
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.ends_with("second_link_guard.rs") {
            continue;
        }
        for (i, l) in text.lines().enumerate() {
            if let Some(name) = GONE.iter().find(|n| l.contains(*n)) {
                hits.push(format!("{rel}:{}: {name}", i + 1));
            }
        }
    }
    assert!(hits.is_empty(), "a deleted second-link mechanism is back: {hits:#?}");
}

/// Design step 6 (owner decision 7): a known CLI device's session is QUIC,
/// direct or over the relay inside the session. A WebRTC build starts only
/// from `prepare_build`, which asks `webrtc_build_allowed` (the one decision,
/// `resilience::webrtc_build_allowed`, read by nothing else), and an expired
/// direct dial falls back only through `direct_fallback`.
#[test]
fn no_webrtc_build_toward_a_known_cli_device() {
    let builds = tunlion_source_scan::workspace_read(BUILDS);
    let direct = tunlion_source_scan::workspace_read(DIRECT);
    assert!(
        body(&builds, "prepare_build").contains("self.webrtc_build_allowed("),
        "prepare_build must ask `webrtc_build_allowed` before a WebRTC build"
    );
    assert!(
        body(&direct, "direct_fallback").contains("self.webrtc_build_allowed("),
        "direct_fallback must ask `webrtc_build_allowed` before falling back to WebRTC"
    );
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel == RESILIENCE {
            continue;
        }
        let allowed: &[&str] = if rel == BUILDS { &["webrtc_build_allowed"] } else { &[] };
        hits.extend(outside(&rel, &text, "resilience::webrtc_build_allowed(", allowed));
    }
    assert!(hits.is_empty(), "the WebRTC build decision read outside its one caller: {hits:#?}");
    // Each expired direct dial's caller hands it to `direct_fallback`.
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        let prod = tunlion_source_scan::production_keeping_lines(&text);
        if let Some(at) = prod.find(".expired_direct()") {
            let rest = &prod[at..];
            let end = rest.find("\n        }\n").unwrap_or(rest.len());
            assert!(rest[..end].contains("direct_fallback("), "{rel}: an expired direct dial falls back without direct_fallback");
        }
    }
}
