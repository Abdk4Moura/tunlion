//! Every kind of link reports a channel binding: the one fact both ends of a
//! connection derive alike, which the rule that decides which of two links
//! to one device stays reads instead of anything local (a pid, who dialed).
//! A link kind without one put that rule back on a local fact.

/// The transports a link to a device rides, by file and type.
const LINK_KINDS: &[(&str, &str)] = &[
    ("crates/filament-transport/src/direct.rs", "DirectTransport"),
    ("crates/filament-transport/src/net.rs", "DataChannelTransport"),
    ("crates/filament-peerloop/src/handoff.rs", "HandoffTransport"),
    ("crates/filament-peerloop/src/sim/net.rs", "SimTransport"),
];

#[test]
fn every_link_kind_reports_a_channel_binding() {
    let mut missing = Vec::new();
    for (file, ty) in LINK_KINDS {
        let path = tunlion_source_scan::workspace_root().join(file);
        let src = tunlion_source_scan::read(path);
        let head = format!("impl Transport for {ty} {{");
        let Some(start) = src.find(&head) else {
            missing.push(format!("{file}: no `{head}`"));
            continue;
        };
        // The impl block runs to the next item at column 0.
        let body = &src[start + head.len()..];
        let end = body.find("\n}\n").map(|i| i + 3).unwrap_or(body.len());
        if !body[..end].contains("fn channel_binding(") {
            missing.push(format!("{file}: {ty}"));
        }
    }
    assert!(missing.is_empty(), "these link kinds report no channel binding: {missing:?}");
}
