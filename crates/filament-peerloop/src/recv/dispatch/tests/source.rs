//! The source text of `recv::dispatch`, for the tests that hold its call
//! sites and its test inventory to a rule. The module spans `dispatch.rs`
//! and the files under `dispatch/`, so a scan of one file alone would miss a
//! site or a test that moved; these read every file, and
//! `every_dispatch_file_is_scanned` fails when a module is added without
//! being listed here.

use std::sync::OnceLock;

/// The production files: the loop and its submodules. No test file is in it,
/// so a scan over it cannot match its own needles, test names or messages.
// The tables name each file with `include_str!` (a const cannot call `lf`):
// every reader below normalises through `tunlion_source_scan::lf`.
const PRODUCTION: &[(&str, &str)] = &[
    ("dispatch.rs", include_str!("../../dispatch.rs")),
    ("dispatch/announce_gate.rs", include_str!("../announce_gate.rs")),
    ("dispatch/binding.rs", include_str!("../binding.rs")),
    ("dispatch/code_stream.rs", include_str!("../code_stream.rs")),
    ("dispatch/completion.rs", include_str!("../completion.rs")),
    ("dispatch/devices_scan.rs", include_str!("../devices_scan.rs")),
    ("dispatch/fleet_link.rs", include_str!("../fleet_link.rs")),
    ("dispatch/gates.rs", include_str!("../gates.rs")),
    ("dispatch/held_reads.rs", include_str!("../held_reads.rs")),
    ("dispatch/offers.rs", include_str!("../offers.rs")),
    ("dispatch/outcome.rs", include_str!("../outcome.rs")),
    ("dispatch/park.rs", include_str!("../park.rs")),
    ("dispatch/phases.rs", include_str!("../phases.rs")),
    // The phases in the order a pass runs them, so a scan that reads one
    // site before another reads them in the order the loop reaches them.
    ("dispatch/phases/prelude.rs", include_str!("../phases/prelude.rs")),
    ("dispatch/phases/ctl.rs", include_str!("../phases/ctl.rs")),
    ("dispatch/phases/store_done.rs", include_str!("../phases/store_done.rs")),
    ("dispatch/phases/parked.rs", include_str!("../phases/parked.rs")),
    ("dispatch/phases/session.rs", include_str!("../phases/session.rs")),
    ("dispatch/phases/signaling.rs", include_str!("../phases/signaling.rs")),
    ("dispatch/phases/upkeep.rs", include_str!("../phases/upkeep.rs")),
    ("dispatch/phases/completion.rs", include_str!("../phases/completion.rs")),
    ("dispatch/phases/exit.rs", include_str!("../phases/exit.rs")),
    ("dispatch/phases/fleet_gates.rs", include_str!("../phases/fleet_gates.rs")),
    ("dispatch/phases/handle.rs", include_str!("../phases/handle.rs")),
    // The handler's arms, in the order of its match.
    ("dispatch/handlers.rs", include_str!("../handlers.rs")),
    ("dispatch/handlers/signaling.rs", include_str!("../handlers/signaling.rs")),
    ("dispatch/handlers/links.rs", include_str!("../handlers/links.rs")),
    ("dispatch/handlers/channel_ready.rs", include_str!("../handlers/channel_ready.rs")),
    ("dispatch/handlers/control.rs", include_str!("../handlers/control.rs")),
    ("dispatch/handlers/control_links.rs", include_str!("../handlers/control_links.rs")),
    ("dispatch/handlers/control_fleet.rs", include_str!("../handlers/control_fleet.rs")),
    ("dispatch/handlers/control_identity.rs", include_str!("../handlers/control_identity.rs")),
    ("dispatch/handlers/control_shell.rs", include_str!("../handlers/control_shell.rs")),
    ("dispatch/handlers/control_pair.rs", include_str!("../handlers/control_pair.rs")),
    ("dispatch/handlers/control_files.rs", include_str!("../handlers/control_files.rs")),
    ("dispatch/handlers/transfer.rs", include_str!("../handlers/transfer.rs")),
    ("dispatch/handlers/stdin.rs", include_str!("../handlers/stdin.rs")),
    ("dispatch/recv_loop.rs", include_str!("../recv_loop.rs")),
    ("dispatch/state.rs", include_str!("../state.rs")),
    ("dispatch/store_lane.rs", include_str!("../store_lane.rs")),
    ("dispatch/tasks.rs", include_str!("../tasks.rs")),
];

/// The test files.
const TESTS: &[(&str, &str)] = &[
    ("dispatch/tests/caps_reannounce_tests.rs", include_str!("caps_reannounce_tests.rs")),
    ("dispatch/tests/code_stream_tests.rs", include_str!("code_stream_tests.rs")),
    ("dispatch/tests/devices_scan_tests.rs", include_str!("devices_scan_tests.rs")),
    ("dispatch/tests/expiry_redrive_tests.rs", include_str!("expiry_redrive_tests.rs")),
    ("dispatch/tests/fleet_arm_wiring_tests.rs", include_str!("fleet_arm_wiring_tests.rs")),
    ("dispatch/tests/held_reads_tests.rs", include_str!("held_reads_tests.rs")),
    ("dispatch/tests/front_question_tests.rs", include_str!("front_question_tests.rs")),
    ("dispatch/tests/inventory.rs", include_str!("inventory.rs")),
    ("dispatch/tests/l3_start_state_tests.rs", include_str!("l3_start_state_tests.rs")),
    ("dispatch/tests/lifecycle_tests.rs", include_str!("lifecycle_tests.rs")),
    ("dispatch/tests/linked_fleet_offer_tests.rs", include_str!("linked_fleet_offer_tests.rs")),
    ("dispatch/tests/offer_consent_tests.rs", include_str!("offer_consent_tests.rs")),
    ("dispatch/tests/pake_expired_tests.rs", include_str!("pake_expired_tests.rs")),
    ("dispatch/tests/peer_step_tests.rs", include_str!("peer_step_tests.rs")),
    ("dispatch/tests/proven_hold_tests.rs", include_str!("proven_hold_tests.rs")),
    ("dispatch/tests/quiet_exit_tests.rs", include_str!("quiet_exit_tests.rs")),
    ("dispatch/tests/redial_offer_tests.rs", include_str!("redial_offer_tests.rs")),
    ("dispatch/tests/receive_expected_sha256_tests.rs", include_str!("receive_expected_sha256_tests.rs")),
    ("dispatch/tests/receive_timeout_tests.rs", include_str!("receive_timeout_tests.rs")),
    ("dispatch/tests/resume_own_stream_tests.rs", include_str!("resume_own_stream_tests.rs")),
    ("dispatch/tests/settle_tests.rs", include_str!("settle_tests.rs")),
    ("dispatch/tests/signing_call_sites.rs", include_str!("signing_call_sites.rs")),
    ("dispatch/tests/source.rs", include_str!("source.rs")),
    ("dispatch/tests/state_ping_off_loop_tests.rs", include_str!("state_ping_off_loop_tests.rs")),
    ("dispatch/tests/announce_store_check_tests.rs", include_str!("announce_store_check_tests.rs")),
];

/// Every production file, concatenated.
pub(super) fn production() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| PRODUCTION.iter().map(|(_, text)| tunlion_source_scan::lf(text)).collect())
}

/// Every file of the module, production and tests, concatenated.
pub(super) fn everything() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| PRODUCTION.iter().chain(TESTS).map(|(_, text)| tunlion_source_scan::lf(text)).collect())
}

/// The lists above are the whole module: every `mod name;` declared in a
/// listed file is a listed file, and every listed file but `dispatch.rs` is
/// declared. A module added and left out would be a blind spot for every
/// scan. Read from the text, not the directory, so the crate names no path
/// outside its sources.
#[test]
fn every_dispatch_file_is_scanned() {
    let listed: Vec<&str> = PRODUCTION.iter().chain(TESTS).map(|(path, _)| *path).collect();
    let mut declared = Vec::new();
    for (path, text) in PRODUCTION.iter().chain(TESTS) {
        let children = path.strip_suffix(".rs").expect("a .rs file");
        let parent = path.rsplit_once('/').map(|(dir, _)| dir);
        let mut explicit: Option<&str> = None;
        for line in text.lines().map(str::trim) {
            let bare = line
                .strip_prefix("pub(super) ")
                .or_else(|| line.strip_prefix("pub(crate) "))
                .or_else(|| line.strip_prefix("pub "))
                .unwrap_or(line);
            if let Some(file) = line.strip_prefix("#[path = \"").and_then(|r| r.strip_suffix("\"]")) {
                explicit = Some(file);
            } else if let Some(name) = bare.strip_prefix("mod ").and_then(|r| r.strip_suffix(';')) {
                let file = match (explicit.take(), parent) {
                    (Some(file), Some(dir)) => format!("{dir}/{file}"),
                    (Some(file), None) => file.to_string(),
                    (None, _) => format!("{children}/{name}.rs"),
                };
                assert!(listed.contains(&file.as_str()), "{path} declares `mod {name}` ({file}), which no scan reads");
                declared.push(file);
            } else if !line.starts_with("#[") {
                explicit = None;
            }
        }
    }
    declared.sort();
    declared.dedup();
    let mut expected: Vec<&str> = listed.iter().copied().filter(|p| *p != "dispatch.rs").collect();
    expected.sort();
    assert_eq!(declared, expected, "a listed file is not a module of recv::dispatch");
    assert!(PRODUCTION.len() >= 40 && TESTS.len() >= 22, "the scanned set is not the whole module");
}

/// No event-loop handler touches disk directly. A store read or write, an
/// `fsync`, or a filesystem call in a handler parks the loop for as long as
/// the disk takes (the `l3-announce` promotion write held it 1.2-12 s under
/// load). That work belongs on the store lane or a blocking worker: the two
/// files that are that machinery are excluded, and every remaining site is
/// pinned below by file and enclosing function, so a new one needs an
/// explicit edit here. Sites inside a lane job or a `run_blocking` closure
/// are listed too (the scan is textual); each entry names where it runs.
#[test]
fn no_handler_touches_disk_outside_the_allowlist() {
    let needles = [
        "std::fs::",
        "read_to_string",
        ".sync_all(",
        ".sync_data(",
        "promote_provisional_identity(",
        "load_provisional_identity(",
        "clear_provisional_identity(",
        "store_provisional_identity(",
        "devices_touch(",
        "devices_remove(",
        "devices_upsert_atomic(",
        "devices_store(",
        "devices_store_new(",
        "devices_store_remembered(",
    ];
    let mut sites: std::collections::BTreeSet<(String, String, String)> =
        std::collections::BTreeSet::new();
    for (path, text) in PRODUCTION {
        // The lane machinery and the off-loop workers are the allowlist.
        if matches!(*path, "dispatch/store_lane.rs" | "dispatch/tasks.rs") {
            continue;
        }
        let mut enclosing = String::new();
        for raw in tunlion_source_scan::production(text).lines() {
            let line = raw.trim();
            let line = match line.find(" //") {
                Some(i) => line[..i].trim_end(),
                None => line,
            };
            if line.starts_with("//") {
                continue;
            }
            if let Some(at) = line.find("fn ") {
                let name: String = line[at + 3..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    enclosing = name;
                }
            }
            for needle in needles {
                if line.contains(needle) {
                    sites.insert((path.to_string(), enclosing.clone(), needle.to_string()));
                }
            }
        }
    }
    // Every site the scan may find today, by where it runs:
    // - dispatch/code_stream.rs apply_code_stream_action sync_all: inside
    //   a run_blocking closure retiring a stream.
    // - dispatch/fleet_link.rs fleet_trace_append std::fs:: the opt-in
    //   fleet trace append (a debug sink file, capped appends).
    // - handlers on_channel_ready / phases store_lane / upkeep liveness
    //   devices_touch: inside run_blocking closures.
    // - handlers/control_fleet.rs announce_store_check: the off-loop
    //   helper itself, called only from the priority lane job.
    // - handlers/control_files.rs std::fs::: partial-file metadata and
    //   removal on the offer path (inside run_blocking closures), and the
    //   cancel path's remove_part_blocking, called only from them.
    // - handlers/control_fleet.rs on_fleet_hello: upsert inside its StoreLane job.
    // - handlers/control_pair.rs: provisional load on pair-keep, devices
    //   store-new on pair-intro.
    // - handlers/stdin.rs on_stdin_line devices_remove: a local command.
    // Class A (snapshot decisions) removes the store reads behind these
    // entries; until then a new site fails here instead of spreading.
    let allowlist: [(&str, &str, &str); 14] = [
        ("dispatch/code_stream.rs", "apply_code_stream_action", ".sync_all("),
        ("dispatch/fleet_link.rs", "fleet_trace_append", "std::fs::"),
        ("dispatch/handlers/channel_ready.rs", "on_channel_ready", "devices_touch("),
        ("dispatch/handlers/control_files.rs", "on_file_offer", "std::fs::"),
        ("dispatch/handlers/control_files.rs", "remove_part_blocking", "std::fs::"),
        (
            "dispatch/handlers/control_fleet.rs",
            "announce_store_check",
            "clear_provisional_identity(",
        ),
        (
            "dispatch/handlers/control_fleet.rs",
            "announce_store_check",
            "load_provisional_identity(",
        ),
        (
            "dispatch/handlers/control_fleet.rs",
            "announce_store_check",
            "promote_provisional_identity(",
        ),
        (
            "dispatch/handlers/control_fleet.rs",
            "write_sibling_record",
            "devices_upsert_atomic(",
        ),
        ("dispatch/handlers/control_pair.rs", "on_pair_intro", "devices_store_new("),
        ("dispatch/handlers/control_pair.rs", "on_pair_keep", "load_provisional_identity("),
        ("dispatch/handlers/stdin.rs", "on_stdin_line", "devices_remove("),
        ("dispatch/phases/store_done.rs", "store_lane", "devices_touch("),
        ("dispatch/phases/upkeep.rs", "liveness", "devices_touch("),
    ];
    let allowed: std::collections::BTreeSet<(String, String, String)> = allowlist
        .iter()
        .map(|(f, fun, n)| (f.to_string(), fun.to_string(), n.to_string()))
        .collect();
    assert_eq!(
        sites, allowed,
        "direct disk/store sites in dispatch handlers changed; new ones belong on the store lane"
    );
}

/// The access-sync and the periodic access tick judge the store at the host's
/// clock (`HostServices::now_secs`): the daemon's is the wall clock, the
/// simulator's its own, so a replay judges every object's window at the same
/// instant. A read of the process clock in either is a replay that differs.
#[test]
fn the_access_sync_and_tick_read_the_hosts_clock_not_the_process_clock() {
    for (path, text) in PRODUCTION {
        if matches!(*path, "dispatch/phases/ctl.rs" | "dispatch/phases/upkeep.rs") {
            let code = tunlion_source_scan::production(text);
            assert!(!code.contains(concat!("now_utc", "_secs(")), "{path} reads the process clock");
        }
    }
}

/// A device the owner removed or froze is kept out by ONE verdict, whichever
/// step reaches it first: the cut before its hello (the link's named keys
/// asked of the store, `Conn::cut_link`), or the refusal of its hello
/// (`check_peer_cut` in the fleet-hello arm). Both ask the access store's
/// `peer_standing`; neither judges the standing from a record field or a
/// `Standing` pair of its own, so the two steps cannot disagree about who is
/// out (the dst_sim removed-member test accepts either step's refusal).
#[test]
fn the_cut_before_hello_and_the_hello_refusal_take_one_verdict() {
    let fleet = PRODUCTION.iter().find(|(p, _)| *p == "dispatch/handlers/control_fleet.rs").expect("control_fleet.rs is listed");
    let links = PRODUCTION.iter().find(|(p, _)| *p == "dispatch/handlers/control_links.rs").expect("control_links.rs is listed");
    let fleet = tunlion_source_scan::production(fleet.1);
    let links = tunlion_source_scan::production(links.1);
    let decision = fleet.matches("crate::recv::fleet::verified_hello(").count();
    assert_eq!(decision, 1, "the verified hello has one decision");
    for (needle, why) in [
        ("super::control_links::check_peer_cut(access_cache, &ok.device_pub).refuses()", "the decision asks the access store's cut verdict"),
        ("ports.identity.device_cert_revoked(&ok.device_pub)", "the decision asks the broader revoked verdict"),
        ("ports.identity.sibling_admissible(&ok.device_pub, host.now_secs())", "the decision asks the store membership"),
    ] {
        assert!(fleet.contains(needle), "{why}: missing {needle}");
    }
    // One emitter writes the refused verdict for every refusal reason, so a
    // cut device is seen as evaluated (fhello-verdict) just like a revoked one.
    let verdict = tunlion_source_scan::body_of(&fleet, "fn refused_verdict(", "}");
    assert!(
        verdict.contains("fhello-verdict") && verdict.contains("outcome=refused"),
        "refused_verdict emits the one refused verdict:\n{verdict}"
    );
    assert_eq!(fleet.matches("outcome=refused").count(), 1, "only refused_verdict emits a refused verdict");
    let refusal = tunlion_source_scan::body_of(&fleet, "fn refuse_hello(", "}");
    assert!(
        refusal.contains("refused_verdict(") && refusal.contains("fleet_step("),
        "refuse_hello writes the verdict and its fleet step:\n{refusal}"
    );
    // A cut or revoked key's hello is refused by the one decision on a cut
    // key: the cut (`Conn::cut_link`, told with the signed cut objects) or,
    // for a revoked key, the same record (`Conn::refuse_key`), each carrying
    // the hello's key and claimed name. The arm says no fleet step and no
    // transplant line of its own: `say_key_refusals` says both, once,
    // whichever step refused the key.
    let cut_arm = fleet.find("VerifiedHello::CutInStore | VerifiedHello::Revoked").expect("the one refusal arm");
    let after = &fleet[cut_arm..];
    let arm = &after[..after.find("Ok(ok) => {").expect("the admit arm follows")];
    for needle in [
        "refused_verdict(",
        "conn.cut_link(&pid, Some((&ok.device_pub, &ok.claimed_name)))",
        "conn.refuse_key(&pid, Some(ok.device_pub), Some(&ok.claimed_name))",
    ] {
        assert!(arm.contains(needle), "the refusal arm must keep {needle}:\n{arm}");
    }
    for said_elsewhere in ["name_taken_line(", "fleet_step(", "refuse_hello(", "cert_revoked_frame(", "drop_link_after_refusal("] {
        assert!(!arm.contains(said_elsewhere), "the refusal arm must not say {said_elsewhere} itself:\n{arm}");
    }
    let said = tunlion_source_scan::body_of(&fleet, "fn say_key_refusals(", "}");
    assert!(
        said.contains("name_taken_line(") && said.contains("claimed_name_taken(") && said.contains("\"device-revoked\""),
        "say_key_refusals says the refused key's step and its transplant refusal:\n{said}"
    );
    let check = tunlion_source_scan::body_of(&links, "fn check_peer_cut(", "}");
    assert!(check.contains("access_cache.peer_standing(peer_key)"), "check_peer_cut is the store's peer_standing and nothing else:\n{check}");
    let conn_rs = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"])
        .into_iter()
        .find(|(rel, _)| rel.ends_with("filament-peerloop/src/conn.rs"))
        .map(|(_, t)| tunlion_source_scan::production(&t))
        .expect("conn.rs is scanned");
    let bind = tunlion_source_scan::body_of(&conn_rs, "pub fn cut_link(", "    }");
    assert!(bind.contains("access.peer_standing(k)"), "the cut before hello must ask the store's peer_standing:\n{bind}");
    for (path, text) in PRODUCTION {
        if matches!(*path, "dispatch/handlers/control_fleet.rs" | "dispatch/handlers/control_links.rs") {
            let code = tunlion_source_scan::production(text);
            assert!(
                !code.contains("Standing::Removed") && !code.contains("Standing::Frozen") && !code.contains(".is_cut()"),
                "{path} judges a cut from a standing of its own; ask peer_standing"
            );
        }
    }
}
