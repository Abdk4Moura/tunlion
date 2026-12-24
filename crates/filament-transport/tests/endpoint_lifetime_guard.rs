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
