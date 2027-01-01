//! The cut verdict across the tree (the store side is in
//! crates/filament-peerloop/src/access_store.rs): an unreadable access store
//! reads as `PeerStanding::Unknown`, which refuses like `Cut`, so no consumer
//! may decide on `== Cut` alone, no code but the store publishes a cut
//! snapshot, and the revocation frame is built only where a real cut was
//! computed. These read every crate, the CLI and the desktop app, so they
//! live here and not in peerloop, whose shard would otherwise run for a
//! change to any crate (scripts/ci_impact.py).

/// No consumer admits on `Unknown`: whether to refuse or end is asked as
/// `refuses()` (or `standing_end`, or "is it `Admitted`"), and
/// `PeerStanding::Cut` is named only where the refusal is already
/// decided and the words are chosen (what a peer, joiner or terminal is
/// told). A new `== PeerStanding::Cut` elsewhere is a decision that lets
/// an unread store through; it fails here. The live shell did: it ended
/// only on `Cut` while every other consumer refused on `Unknown`.
#[test]
fn no_consumer_admits_on_an_unread_store() {
    let allowed: &[(&str, usize, &str)] = &[
        ("crates/filament-peerloop/src/conn.rs", 5, "cut_link picks a cut key and its words; peer_standing_with aggregates"),
        ("crates/filament-peerloop/src/recv/dispatch/phases/store_done.rs", 1, "the Cut branch after the Unknown branch"),
        ("crates/filament-peerloop/src/recv/enrollment.rs", 1, "enroll_refusal's words"),
        ("crates/filament-peerloop/src/liveness.rs", 1, "standing_end: Cut ends as revoked"),
        ("cli/src/l2/pty_session.rs", 1, "the terminal line after standing_end ended the shell"),
    ];
    let needle = ["PeerStanding", "::Cut"].concat();
    let mut found = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel == "crates/filament-peerloop/src/access_store.rs" {
            continue;
        }
        let code = tunlion_source_scan::production(&text);
        // A lookup compared straight to `Cut` is a decision that admits
        // `Unknown`; only cut_link's choice of which key to name does it.
        if rel != "crates/filament-peerloop/src/conn.rs" {
            for line in code.lines() {
                assert!(
                    !(line.contains(".peer_standing(") && line.contains(&needle)),
                    "{rel}: decides on a standing lookup == Cut, which keeps a peer on an unread store: {line}"
                );
            }
        }
        let n = code.matches(&needle).count();
        if n > 0 {
            found.push((rel, n));
        }
    }
    found.sort();
    let mut want: Vec<(String, usize)> = allowed.iter().map(|(f, n, _)| (f.to_string(), *n)).collect();
    want.sort();
    assert_eq!(found, want, "a consumer decides on PeerStanding::Cut: refuse on refuses() so an unread store is refused too");
}

/// The cut snapshot has one publisher: `SharedAccessStore::publish_read`
/// for a store that was read, `publish_unreadable` for one that was not,
/// `publish_no_store` for none. No production code outside access_store.rs
/// builds a snapshot or puts one (`set_cut_snapshot` is for tests), so no
/// reader publishes a snapshot whose cuts, signers or mesh disagree with
/// another's, and none invents `FailClosed` of its own.
#[test]
fn no_code_outside_the_store_publishes_a_cut_snapshot() {
    let mut seen = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") || rel == "crates/filament-peerloop/src/access_store.rs" {
            continue;
        }
        let code = tunlion_source_scan::production(&text);
        for forbidden in [
            "set_cut_snapshot(",
            "CutSnapshot::FailClosed",
            "CutSnapshot::Active(",
            "CutSnapshot::Inactive",
            "set_snapshots_for_rev(",
        ] {
            assert!(!code.contains(forbidden), "{rel} publishes a cut snapshot itself ({forbidden}); use publish_read / publish_unreadable / publish_no_store");
        }
        seen += code.matches(".publish_read(").count();
    }
    assert!(seen >= 5, "the daemon's readers publish through publish_read ({seen} found)");
}

/// The revocation frame is built only where the standing is `Cut` (in
/// `Conn::cut_link`, after it returns for any other standing) or from a
/// cut the store itself computed (`retire_cut_devices` of newly cut
/// devices or of a key whose standing is `Cut`, and the sweep's
/// `cut_as_revoked`), and no yes-or-no `is_peer_cut` verdict exists.
#[test]
fn only_a_real_cut_builds_a_revocation_frame() {
    let sources = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src", "cli/src", "crates/tunlion-core/src"]);
    let frame = ["cert_revoked", "_frame("].concat();
    let old = ["is_peer", "_cut"].concat();
    for (rel, text) in &sources {
        if rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        let code = tunlion_source_scan::production(text);
        assert!(!code.contains(&old), "{rel}: a yes-or-no cut verdict is back; ask peer_standing");
        let calls: Vec<usize> = code.match_indices(&frame).map(|(i, _)| i).filter(|i| !code[..*i].ends_with("fn ")).collect();
        match rel.as_str() {
            "crates/filament-peerloop/src/conn.rs" => {
                assert_eq!(calls.len(), 1, "{rel}");
                let body = tunlion_source_scan::body_of(&code, "pub fn cut_link(", "    }");
                let guard = body.find("if standing != PeerStanding::Cut {").expect("cut_link returns for any standing but Cut");
                assert!(guard < body.find(&frame).expect("cut_link builds the frame"), "cut_link builds the frame before its standing check");
            }
            "crates/filament-peerloop/src/recv/dispatch/phases/store_done.rs" => {
                assert_eq!(calls.len(), 2, "{rel}");
                let retire: Vec<&str> = code
                    .match_indices("retire_cut_devices(\n")
                    .filter(|(i, _)| !code[..*i].ends_with("fn "))
                    .map(|(i, m)| &code[i + m.len()..])
                    .collect();
                assert!(!retire.is_empty(), "{rel}: no retire_cut_devices call found");
                for call in retire {
                    let arg = call.trim_start().lines().next().unwrap_or("");
                    assert!(
                        arg == "&newly_cut_devices," || arg == "&[cert.device_pub],",
                        "{rel}: retire_cut_devices is handed keys no cut computed: {arg}"
                    );
                }
                let one = code.find("&[cert.device_pub],").expect("the proven-hello retire");
                let before = &code[..one];
                let branch = before.rfind("} else if standing == crate::access_store::PeerStanding::Cut {").expect("the Cut branch");
                assert!(before.rfind("if standing == crate::access_store::PeerStanding::Unknown {").is_some_and(|u| u < branch));
            }
            "crates/filament-peerloop/src/access_store.rs" => assert!(calls.is_empty() || calls.iter().all(|i| code[..*i].contains("pub fn cut_notice"))),
            _ => assert!(calls.is_empty(), "{rel}: builds a revocation frame outside the places that hold a real cut"),
        }
    }
}
