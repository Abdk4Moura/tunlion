//! A transport-offer that arrives on the wire is read in one place,
//! `Conn::wire_offer` (crates/filament-peerloop/src/conn/direct.rs): it
//! records what the offer says beyond its candidates (the attempt nonce the
//! race's auth tags bind, whether its port is fixed) and returns the
//! candidates. A handler that parsed the candidates itself and raced them
//! left the nonce unrecorded: that end bound no nonce while the peer bound
//! both, and every direct link between them failed authentication (`tunlion
//! send --to <device>` to a daemon, review H1).

/// Production text of every Rust file under `scopes` that is not a test file.
fn shipped(scopes: &[&str]) -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(scopes)
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs") && !f.contains("/tests/") && !f.contains("/target"))
        .map(|(f, t)| (f, tunlion_source_scan::production_keeping_lines(&t)))
        .collect()
}

/// The conn module itself: it defines the two entry points and replays
/// offers it already recorded (a buffered offer, an offer stashed while
/// gathering), never a wire offer.
fn inside_conn(f: &str) -> bool {
    f == "crates/filament-peerloop/src/conn.rs" || f.starts_with("crates/filament-peerloop/src/conn/")
}

fn code_of(text: &str) -> String {
    text.lines().map(|l| l.split("//").next().unwrap_or_default()).collect::<Vec<_>>().join("\n")
}

#[test]
fn every_wire_offer_is_read_through_wire_offer() {
    let mut bad = Vec::new();
    for (f, text) in shipped(&["cli/src", "crates/filament-peerloop/src"]) {
        if inside_conn(&f) {
            continue;
        }
        let code = code_of(&text);
        let races = code.contains(".on_transport_offer(") || code.contains(".buffer_offer(");
        if !races {
            continue;
        }
        if !code.contains(".wire_offer(") {
            bad.push(format!("{f}: races or buffers a transport-offer but never reads one through Conn::wire_offer"));
        }
        if code.contains("[\"addrs\"]") {
            bad.push(format!("{f}: parses an offer's candidates itself; use Conn::wire_offer"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Every transport-offer is built by `direct::protocol::offer`, which states
/// this build's protocol version (`"v"`): a sender that wrote its own head
/// stated a stale one (`"v": 1` under four protocol changes).
#[test]
fn every_transport_offer_is_built_by_the_protocol() {
    let mut bad = Vec::new();
    for (f, text) in shipped(&["cli/src", "crates/filament-peerloop/src", "crates/filament-transport/src"]) {
        if f == "crates/filament-transport/src/direct/protocol.rs" {
            continue;
        }
        for (i, l) in code_of(&text).lines().enumerate() {
            if l.contains("\"type\": \"transport-offer\"") {
                bad.push(format!("{f}:{}: builds a transport-offer itself; use direct::protocol::offer", i + 1));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
