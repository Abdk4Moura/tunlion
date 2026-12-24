//! A peer's path is decided in one place, the path socket under a link's
//! quinn endpoint (docs/design/durable-peer-session.md 6.2, owner decision 5):
//! which peer a datagram from an address belongs to (`datagram_peer`), when a new
//! address becomes the peer's path (`validated`), where a send goes
//! (`best_path`) and the local address it leaves from (`send_source`).
//! Nothing else moves a peer's path, and every peer-link endpoint the
//! transport builds rides a path socket, so the peer may change address under
//! a live link without the link noticing.

const PATH: &str = "crates/filament-transport/src/direct/path_socket.rs";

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

fn path_socket() -> String {
    tunlion_source_scan::workspace_read(PATH)
}

#[test]
fn only_a_validated_answer_moves_a_peers_path() {
    let text = path_socket();
    let mut hits = outside(PATH, &text, ".current = ", &["validated"]);
    hits.extend(outside(PATH, &text, ".candidate = Some(", &["arrived"]));
    assert!(hits.is_empty(), "a peer's path moves only in `validated`, a candidate is made only in `arrived`: {hits:#?}");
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
            if ["best_path", "datagram_peer", "validated", "send_source"].contains(&f.name.as_str()) {
                defs.push((f.name.clone(), rel.clone()));
            }
        }
    }
    for name in ["best_path", "datagram_peer", "validated", "send_source"] {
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
        let allowed: &[&str] = if rel == "crates/filament-transport/src/direct/handshake.rs" { &["endpoint_over"] } else { &[] };
        hits.extend(outside(&rel, &text, "Endpoint::new_with_abstract_socket(", allowed));
    }
    assert!(hits.is_empty(), "a peer-link endpoint is made by `direct::endpoint_over`, over a path socket: {hits:#?}");
}

#[test]
fn the_guard_sees_a_path_moved_elsewhere() {
    let src = "impl Paths {\n    fn validated(&mut self) {\n        peer.current = from;\n    }\n    fn sneaky(&mut self) {\n        peer.current = from;\n    }\n}\n";
    let hits = outside("x.rs", src, ".current = ", &["validated"]);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("x.rs:6"));
}
