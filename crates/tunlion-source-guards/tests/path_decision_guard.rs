//! A peer's path is decided in one place, the path socket under a link's
//! quinn endpoint (docs/design/durable-peer-session.md 6.2, owner decision 5):
//! which peer a datagram from an address belongs to (`datagram_peer`), when a new
//! address becomes the peer's path (`validated`), where a send goes
//! (`send_to`, on the route `best_path` picks from each path's state,
//! `path_state`: trusted, suspect or failed, from its trust, `path_trusted`,
//! its owed challenges and the connection's evidence, `evidence`), how long
//! a challenge is, so what a path's trust proves
//! it carries (`proving_len`), and the local address it leaves from
//! (`send_source`).
//! Nothing else moves a peer's path, and every peer-link endpoint the
//! transport builds rides a path socket, so the peer may change address under
//! a live link without the link noticing.

const PATH: &str = "crates/filament-transport/src/direct/path_socket.rs";
/// The relay allocation's socket, whose views share one allocation.
const RELAY: &str = "crates/filament-transport/src/relay/socket.rs";

/// Endpoints the transport builds over a socket the path socket does not
/// wrap, each with why.
const UNWRAPPED: &[(&str, &str)] = &[(
    "crates/filament-transport/src/lan.rs",
    "the local-discovery listener (LAN links): not yet a path socket",
)];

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

/// The path decisions, each one function of the path socket.
const DECISIONS: [&str; 12] = [
    "round_probes",
    "announce_through_signaling",
    "best_path",
    "path_trusted",
    "send_to",
    "datagram_peer",
    "validated",
    "send_source",
    "proving_len",
    "learn_direct",
    "path_state",
    "evidence",
];

fn path_socket() -> String {
    tunlion_source_scan::workspace_read(PATH)
}

#[test]
fn only_a_validated_answer_moves_a_peers_path() {
    let text = path_socket();
    let mut hits = outside(PATH, &text, ".current = ", &["validated"]);
    hits.extend(outside(PATH, &text, ".candidate = Some(", &["arrived"]));
    // A direct address is learned only from the peer's MACed announce.
    hits.extend(outside(PATH, &text, ".learned.push(", &["learn_direct"]));
    assert!(hits.is_empty(), "a peer's path moves only in `validated`, a candidate is made only in `arrived`: {hits:#?}");
}

/// A session moves between its direct and its relay path in one place:
/// `rerouted` records the route `best_path` picks (through `route_now`),
/// from each path's state, decided only by `path_state`, over trust only an
/// answer sets (`proven`) and only the connection's evidence takes away or
/// puts in doubt (`evidence`); relay views are made only where the relay
/// paths are reconciled.
#[test]
fn only_the_route_decision_moves_a_session_between_paths() {
    let text = path_socket();
    let mut hits = outside(PATH, &text, ".route = ", &["rerouted"]);
    hits.extend(outside(PATH, &text, "best_path(", &["best_path", "route_now"]));
    hits.extend(outside(PATH, &text, ".until = ", &["proven", "failed"]));
    // A path's state is read only through `path_states` (for routing, by
    // `route_now`; for the signaling announce, by `round`), and its
    // suspicion by time only by `path_state` and the prober's wake.
    hits.extend(outside(PATH, &text, ".path_state(", &["path_states"]));
    hits.extend(outside(PATH, &text, ".suspect_at()", &["path_state", "next_lapse"]));
    hits.extend(outside(PATH, &text, ".overdue = ", &["answered", "failed"]));
    // Trust fails early, or is put in doubt, only on the connection's
    // evidence (or the peer's, about its direct path to us).
    hits.extend(outside(PATH, &text, ".failed()", &["evidence"]));
    hits.extend(outside(PATH, &text, ".suspected(", &["evidence"]));
    hits.extend(outside(PATH, &text, ".evidence(", &["evidence_of", "probed"]));
    hits.extend(outside(PATH, &text, ".view(Some(", &["reconcile_relays"]));
    // The connection hears its path changed only from a switch of route.
    hits.extend(outside(PATH, &text, ".changed.notify", &["rerouted"]));
    let direct = tunlion_source_scan::workspace_read("crates/filament-transport/src/direct.rs");
    hits.extend(outside("crates/filament-transport/src/direct.rs", &direct, ".evidence_of(", &["arm_path_probes"]));
    hits.extend(outside("crates/filament-transport/src/direct.rs", &direct, ".path_changed()", &["arm_path_probes"]));
    assert!(
        hits.is_empty(),
        "a session's route changes only in `rerouted`, from `best_path` via `route_now` over each path's `path_state`, over trust set only by `proven` and taken or doubted only by `evidence`; relay views only in `reconcile_relays`: {hits:#?}"
    );
}

/// One owner per (allocation, peer address): a relay view claims an address
/// only through `claim`, which never takes it from its owner, and a
/// datagram goes to a view only by `view_for` (by connection ID first, the
/// address alone only for its owner). `view_for` is defined once.
#[test]
fn a_relay_address_has_one_owner_and_datagrams_follow_view_for() {
    let text = tunlion_source_scan::workspace_read(RELAY);
    // `Channels::bound` inserts into the channel table's own `by_peer`.
    let mut hits = outside(RELAY, &text, "by_peer.insert(", &["drop", "bound"]);
    hits.extend(outside(RELAY, &text, "by_peer.entry(", &["claim"]));
    hits.extend(outside(RELAY, &text, "tx.try_send((", &["deliver"]));
    hits.extend(outside(RELAY, &text, "view_for(", &["view_for", "deliver"]));
    assert!(
        hits.is_empty(),
        "a peer address is owned through `claim` (passed on only when its owner's view drops), and a datagram reaches a view only through `view_for`: {hits:#?}"
    );
    let defs = tunlion_source_scan::workspace_sources(&["crates", "cli/src"])
        .into_iter()
        .filter(|(rel, _)| !rel.ends_with("tests.rs") && !rel.contains("/tests/"))
        .filter(|(_, text)| {
            tunlion_source_scan::fn_spans(&tunlion_source_scan::production_keeping_lines(text))
                .iter()
                .any(|f| f.name == "view_for")
        })
        .map(|(rel, _)| rel)
        .collect::<Vec<_>>();
    assert_eq!(defs, [RELAY.to_string()], "`view_for` is defined once, in the relay socket");
}

/// A path is trusted only for what it is proven to carry: every function
/// that makes a challenge sizes it by `proving_len` (a candidate's
/// validation) or by the path's own decision, `Trust::challenge` through
/// `Trust::probe_len` (a bare liveness probe, or a size proof), and an
/// answer is made only in `probed`, as long as the challenge it answers.
#[test]
fn every_challenge_is_sized_by_the_session() {
    let text = path_socket();
    let body = tunlion_source_scan::production_keeping_lines(&text);
    let lines: Vec<&str> = body.lines().collect();
    let mut hits = Vec::new();
    for f in tunlion_source_scan::fn_spans(&body) {
        let span = lines[f.head..=f.end.min(lines.len() - 1)].join("\n");
        if span.contains("probe(CHALLENGE,") && !span.contains("proving_len(") && !span.contains(".challenge(now, size)") {
            hits.push(format!("{PATH}: `{}` makes a challenge not sized by `proving_len` or `Trust::challenge`", f.name));
        }
    }
    hits.extend(outside(PATH, &text, "probe(ANSWER,", &["probed"]));
    assert!(hits.is_empty(), "challenges are sized by the path's size decision, answers as long as their challenge: {hits:#?}");
}

/// A rotation of our allocation is a path change, never a session end: a
/// relay path's view is replaced or removed only where the relay paths are
/// reconciled with the pool (`reconcile_relays`), and dropped only there
/// and at the session's end (`disarm`); the peer's relayed address moves
/// only by its MACed announce (`announced`) or a validated answer
/// (`validated`). A session never holds the allocation it was born on
/// outside its relay path, so the old allocation is let go of.
#[test]
fn a_rotation_moves_the_relay_path_and_nothing_else_holds_the_old_allocation() {
    let text = path_socket();
    let mut hits = outside(PATH, &text, "] = None", &["reconcile_relays", "disarm"]);
    hits.extend(outside(PATH, &text, ".theirs = ", &["announced", "validated"]));
    hits.extend(outside(PATH, &text, "relay.view = Some(", &["reconcile_relays"]));
    let direct = tunlion_source_scan::workspace_read("crates/filament-transport/src/direct.rs");
    hits.extend(outside("crates/filament-transport/src/direct.rs", &direct, "Arc<crate::relay::socket::RelaySocket>>,", &[]));
    assert!(
        hits.is_empty(),
        "relay paths move only in `reconcile_relays`, the peer's relayed address only in `announced` or `validated`, and no link holds an allocation beside its path socket: {hits:#?}"
    );
}

#[test]
fn each_path_decision_is_one_function() {
    let mut defs: Vec<(String, String)> = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let body = tunlion_source_scan::production_keeping_lines(&text);
        for f in tunlion_source_scan::fn_spans(&body) {
            if DECISIONS.contains(&f.name.as_str()) {
                defs.push((f.name.clone(), rel.clone()));
            }
        }
    }
    for name in DECISIONS {
        let at: Vec<&String> = defs.iter().filter(|(n, _)| n == name).map(|(_, r)| r).collect();
        assert_eq!(at, [&PATH.to_string()], "`{name}` is defined once, in the path socket: {at:?}");
    }
}

#[test]
fn every_peer_link_endpoint_rides_a_path_socket() {
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates/filament-transport/src"]) {
        if UNWRAPPED.iter().any(|(f, _)| *f == rel) || rel.ends_with("tests.rs") {
            continue;
        }
        // `counted_endpoint` makes the endpoints that are not peer links'
        // own (the socket census wraps their socket): the ones below.
        let allowed: &[&str] =
            if rel == "crates/filament-transport/src/direct/handshake.rs" { &["endpoint_over", "counted_endpoint"] } else { &[] };
        hits.extend(outside(&rel, &text, "Endpoint::new_with_abstract_socket(", allowed));
    }
    assert!(hits.is_empty(), "a peer-link endpoint is made by `direct::endpoint_over`, over a path socket: {hits:#?}");
    // The endpoints off the path socket, each by `counted_endpoint`: the
    // local-discovery listener (UNWRAPPED), serve-tun's listener and dialer,
    // and a hole punch's socket. No peer link's endpoint is among them.
    let mut callers = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        if rel.ends_with("tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let body = tunlion_source_scan::production_keeping_lines(&text);
        let spans = tunlion_source_scan::fn_spans(&body);
        for (i, l) in body.lines().enumerate() {
            if l.contains("counted_endpoint(") && !l.contains("fn counted_endpoint(") && !l.trim_start().starts_with("//") {
                let f = tunlion_source_scan::enclosing_fn(&spans, i).map(|f| f.name.clone()).unwrap_or_default();
                callers.push(format!("{rel}::{f}"));
            }
        }
    }
    callers.sort();
    assert_eq!(
        callers,
        [
            "crates/filament-peerloop/src/holepunch.rs::endpoint_from_socket",
            "crates/filament-transport/src/direct.rs::serve_tun_connect",
            "crates/filament-transport/src/direct.rs::serve_tun_listen",
            "crates/filament-transport/src/lan.rs::bind_with",
        ],
        "an endpoint made off the path socket"
    );
}

#[test]
fn the_guard_sees_a_path_moved_elsewhere() {
    let src = "impl Paths {\n    fn validated(&mut self) {\n        peer.current = from;\n    }\n    fn sneaky(&mut self) {\n        peer.current = from;\n    }\n}\n";
    let hits = outside("x.rs", src, ".current = ", &["validated"]);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("x.rs:6"));
}
