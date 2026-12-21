//! Link closes are counted, site by site (link arbitration audit 4.5). A link
//! is closed by its device's arbiter (`close_duplicate`), by the peer's
//! `link-close` (`on_link_close`), or by one of the close paths listed in
//! `SITES` below, each a known site with a count. A new `force_close`,
//! `unlink_inner`, `drop_link`, `retire_link`, `pc.close` or raw QUIC handle
//! anywhere else turns this red: a close outside the arbiter is a decision
//! the peer may not share, and it has to be argued for here, not slipped in.
//! A count that falls is lowered here too, so the table stays the truth and
//! only ever shrinks toward the arbiter's token (`Link::close(&CloseToken)`).

const SCOPES: &[&str] = &["cli/src", "crates/filament-peerloop/src"];

/// The close entry points outside the arbiter and the transport crate.
const CLOSES: &[&str] = &[
    ".force_close(",
    "close_dropped_link(",
    "unlink_inner(",
    "release_retiring(",
    "retire_serving_link(",
    ".drop_link(",
    ".retire_link(",
    "pc.close(",
    "quic_connection(",
];

/// (file, close, count) for every production site today.
const SITES: &[(&str, &str, usize)] = &[
    ("cli/src/l2.rs", ".force_close(", 3),
    ("cli/src/l2/proxy.rs", "quic_connection(", 1),
    ("cli/src/membership.rs", ".retire_link(", 1),
    ("cli/src/send_cmd.rs", ".force_close(", 2),
    ("cli/src/send_cmd.rs", ".retire_link(", 9),
    ("crates/filament-peerloop/src/conn.rs", ".drop_link(", 6),
    ("crates/filament-peerloop/src/conn.rs", ".force_close(", 3),
    ("crates/filament-peerloop/src/conn.rs", "close_dropped_link(", 3),
    ("crates/filament-peerloop/src/conn.rs", "unlink_inner(", 1),
    ("crates/filament-peerloop/src/conn/arbiter_glue.rs", ".retire_link(", 2),
    ("crates/filament-peerloop/src/conn/builds.rs", ".force_close(", 1),
    ("crates/filament-peerloop/src/conn/builds.rs", ".retire_link(", 5),
    ("crates/filament-peerloop/src/conn/builds.rs", "close_dropped_link(", 1),
    ("crates/filament-peerloop/src/conn/builds.rs", "unlink_inner(", 1),
    ("crates/filament-peerloop/src/conn/direct.rs", ".force_close(", 5),
    ("crates/filament-peerloop/src/conn/direct.rs", ".retire_link(", 2),
    ("crates/filament-peerloop/src/conn/direct.rs", "retire_serving_link(", 1),
    ("crates/filament-peerloop/src/conn/heartbeat.rs", ".drop_link(", 1),
    ("crates/filament-peerloop/src/conn/promote.rs", ".force_close(", 15),
    ("crates/filament-peerloop/src/conn/promote.rs", ".retire_link(", 2),
    ("crates/filament-peerloop/src/conn/source_routing.rs", ".force_close(", 4),
    ("crates/filament-peerloop/src/conn/stall.rs", ".force_close(", 19),
    ("crates/filament-peerloop/src/conn/stall.rs", ".retire_link(", 2),
    ("crates/filament-peerloop/src/conn/stall.rs", "close_dropped_link(", 1),
    ("crates/filament-peerloop/src/conn/stall.rs", "release_retiring(", 2),
    ("crates/filament-peerloop/src/handoff.rs", ".force_close(", 1),
    ("crates/filament-peerloop/src/handoff.rs", "quic_connection(", 1),
    ("crates/filament-peerloop/src/lan_glue.rs", ".force_close(", 1),
    ("crates/filament-peerloop/src/lan_glue.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/recv/dispatch/fleet_link.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs", ".retire_link(", 3),
    ("crates/filament-peerloop/src/recv/dispatch/handlers/links.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/recv/dispatch/handlers/signaling.rs", ".retire_link(", 2),
    ("crates/filament-peerloop/src/recv/dispatch/phases/fleet_gates.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/recv/dispatch/phases/parked.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/recv/dispatch/phases/prelude.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/recv/dispatch/phases/store_done.rs", ".retire_link(", 2),
    ("crates/filament-peerloop/src/recv/dispatch/phases/upkeep.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/send/engine.rs", ".retire_link(", 1),
    ("crates/filament-peerloop/src/shell/exec_server.rs", ".force_close(", 1),
    ("crates/filament-peerloop/src/sim/net.rs", ".force_close(", 1),
    ("crates/filament-peerloop/src/sim/oneshot.rs", ".force_close(", 1),
    ("crates/filament-peerloop/src/wg_exchange.rs", "quic_connection(", 1),
];

fn is_test_file(rel: &str) -> bool {
    rel.ends_with("/tests.rs") || rel.ends_with("_tests.rs") || rel.contains("/tests/")
}

fn sites_in(text: &str) -> std::collections::BTreeMap<&'static str, usize> {
    let mut out = std::collections::BTreeMap::new();
    for line in tunlion_source_scan::production_keeping_lines(text).lines() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        for close in CLOSES {
            let def = format!("fn {}", close.trim_start_matches('.'));
            if code.contains(close) && !code.contains(&def) {
                *out.entry(*close).or_insert(0) += 1;
            }
        }
    }
    out
}

fn table() -> Vec<(String, &'static str, usize)> {
    let mut rows = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(SCOPES) {
        if is_test_file(&rel) {
            continue;
        }
        for (close, n) in sites_in(&text) {
            rows.push((rel.clone(), close, n));
        }
    }
    rows.sort();
    rows
}

#[test]
fn every_link_close_outside_the_arbiter_is_a_known_site() {
    let seen = table();
    assert!(seen.len() > 10, "the scan found too few close sites (vacuous): {}", seen.len());
    let want: Vec<(String, &str, usize)> =
        SITES.iter().map(|(f, c, n)| (f.to_string(), *c, *n)).collect();
    if seen != want {
        let rows: String = seen
            .iter()
            .map(|(f, c, n)| format!("    ({f:?}, {c:?}, {n}),\n"))
            .collect();
        panic!(
            "the link close sites changed. A new close outside the arbiter is a \
             decision the peer may not share: route it through the arbiter \
             (close_duplicate / on_link_close). A site that went away is \
             removed from SITES. Today's table:\n{rows}"
        );
    }
}

#[test]
fn the_guard_sees_a_new_close() {
    let src = "fn tidy(&mut self) {\n    t.force_close();\n    self.retire_link(p, DropReason::Refused);\n}\n";
    let got = sites_in(src);
    assert_eq!(got.get(".force_close("), Some(&1));
    assert_eq!(got.get(".retire_link("), Some(&1));
    let defs = "fn force_close(&self) {}\npub fn retire_link(&mut self) {}\n// t.force_close();\n";
    assert!(sites_in(defs).is_empty());
}
