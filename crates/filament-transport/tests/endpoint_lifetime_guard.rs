//! A direct link's endpoint ends in one place: `keep_endpoint_alive` holds it
//! for the connection it was bound for and closes it, with every other
//! connection on it, when that connection closes. Dropping an endpoint handle
//! does not end it (it stays while any connection on it is open), and that
//! drop was how a rebuilt link's endpoint and socket outlived the link.

/// Production source of the transport crate, by file.
fn production_sources() -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(&["crates/filament-transport/src"])
        .into_iter()
        .filter(|(rel, _)| !rel.ends_with("/tests.rs") && !rel.contains("/tests/"))
        .map(|(rel, text)| (rel, tunlion_source_scan::production(&text)))
        .collect()
}

#[test]
fn an_endpoint_ends_only_through_keep_endpoint_alive() {
    let mut defs = Vec::new();
    let mut drops = Vec::new();
    for (rel, text) in production_sources() {
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("fn keep_endpoint_alive(") {
                defs.push(format!("{rel}:{}", i + 1));
            }
            if code.contains("drop(ep)") || code.contains("drop(endpoint)") {
                drops.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert_eq!(defs.len(), 1, "keep_endpoint_alive must be the one place an endpoint's life is decided: {defs:?}");
    assert!(
        drops.is_empty(),
        "an endpoint dropped to end it stays open while any connection on it is; hand it to keep_endpoint_alive:\n{}",
        drops.join("\n")
    );
}

/// Every direct QUIC endpoint gets its UDP socket through
/// `direct::counted_endpoint`, so the socket carries the census token
/// (`live::SocketToken`) whose bound and freed lines a gate counts. A quinn
/// endpoint is built with an `EndpointConfig` (or by `Endpoint::server` and
/// `Endpoint::client`, which bind their own socket); the only other place is
/// a relay view, which has no UDP socket of its own.
#[test]
fn every_direct_udp_socket_carries_the_census_token() {
    const OWNERS: &[&str] = &["crates/filament-transport/src/direct/handshake.rs"];
    const RELAY_VIEW: &str = "crates/filament-transport/src/relay/path.rs";
    let mut bad = Vec::new();
    let sources = tunlion_source_scan::workspace_sources(&["crates/filament-transport/src", "crates/filament-peerloop/src", "cli/src"]);
    for (rel, text) in sources {
        if rel.ends_with("/tests.rs") || rel.contains("/tests/") || rel.ends_with("_tests.rs") {
            continue;
        }
        let text = tunlion_source_scan::production(&text);
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            let own_socket = code.contains("Endpoint::server(") || code.contains("Endpoint::client(");
            let wraps = code.contains("wrap_udp_socket(") && !OWNERS.contains(&rel.as_str());
            let builds = code.contains("EndpointConfig") && !OWNERS.contains(&rel.as_str()) && rel != RELAY_VIEW;
            if own_socket || wraps || builds {
                bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "a direct endpoint built here binds a socket the census never sees; use direct::counted_endpoint:\n{}",
        bad.join("\n")
    );
}

/// A daemon's direct attempts get their endpoint from
/// `direct::bind_endpoint_with_context`, which hands them the direct
/// listener's fixed port (`direct-port`). A direct endpoint bound anywhere
/// else in the daemon's crates takes an ephemeral port that no firewall rule
/// can name; and the listener's port is bound only through the one port
/// decision (`direct::port::choose`, in `listener.rs`).
#[test]
fn a_daemon_direct_endpoint_comes_only_from_the_port_decision() {
    let mut bad = Vec::new();
    let sources = tunlion_source_scan::workspace_sources(&["crates/filament-transport/src", "crates/filament-peerloop/src"]);
    for (rel, text) in sources {
        if rel.ends_with("/tests.rs") || rel.contains("/tests/") || rel.ends_with("_tests.rs") {
            continue;
        }
        let text = tunlion_source_scan::production(&text);
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            let own = code.contains("bind_endpoint()") && !rel.ends_with("direct/handshake.rs");
            let on = code.contains("bind_endpoint_on(")
                && !rel.ends_with("direct/handshake.rs")
                && !rel.ends_with("direct/listener.rs");
            if own || on {
                bad.push(format!("{rel}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "a direct endpoint bound outside the port decision (use direct::bind_endpoint_with_context):\n{}",
        bad.join("\n")
    );
}
