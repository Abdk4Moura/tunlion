//! A link is paired by the secret of a pairing the store holds, read through
//! `recv::fleet::secret_is_pairing`. The two places that admit an overlay route
//! (the live announce and its replay on channel-ready) never infer "paired"
//! from a link merely having a bound secret: it may be the fleet rendezvous
//! secret, which is no pairing.

const ADMISSION: &[&str] = &[
    "crates/filament-peerloop/src/recv/dispatch/handlers/control_fleet.rs",
    "crates/filament-peerloop/src/recv/dispatch/handlers/channel_ready.rs",
    // "Is this link proven or fleet-shaped" is `fleet::link_is_shaped` and
    // nothing else: the file-offer wait (`identity_pending`) asks it too.
    "crates/filament-peerloop/src/recv/fleet.rs",
    "crates/filament-peerloop/src/recv/dispatch/handlers/control_files.rs",
];

const OLD_RULES: &[&str] = &[
    "fleet::pair_link(",
    "fn pair_link(",
    // The CLI copies, deleted: a second answer to "is this link fleet-shaped".
    "fn fleet_shaped_link(",
    "fn fleet_identity_pending(",
    "fn fleet_route_ok(",
];

fn production_lines(text: &str) -> Vec<String> {
    tunlion_source_scan::production_keeping_lines(text)
        .lines()
        .map(|l| l.to_string())
        .collect()
}

#[test]
fn an_overlay_admission_asks_the_store_for_the_pairing() {
    let mut hits = Vec::new();
    let mut scanned = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.starts_with("crates/tunlion-source-guards/") {
            continue;
        }
        scanned += 1;
        for (i, line) in production_lines(&text).iter().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if ADMISSION.contains(&rel.as_str()) {
                if t.contains("expected_secret.is_some()") || t.contains("expected_secret.is_none()") {
                    hits.push(format!("{rel}:{}: an admission takes a bound secret for a pairing", i + 1));
                }
                if t.contains("let paired") && !t.contains("secret_is_pairing") {
                    hits.push(format!("{rel}:{}: `paired` is not read through secret_is_pairing", i + 1));
                }
            }
            if t.contains("shaped_link(") && !t.contains("fn shaped_link") && (t.contains("rv") || t.contains("fleet_rv")) {
                hits.push(format!("{rel}:{}: shaped_link takes the store's pairings, not the rendezvous secret", i + 1));
            }
            for old in OLD_RULES {
                if t.contains(old) {
                    hits.push(format!("{rel}:{}: {old} infers a pairing from a bound secret", i + 1));
                }
            }
        }
    }
    assert!(scanned > 100, "the scan saw {scanned} files");
    assert!(hits.is_empty(), "paired must come from the store: {hits:#?}");
}

#[test]
fn the_guard_sees_paired_inferred_from_a_bound_secret() {
    let src = "fn f(l: &Link) { let paired = l.expected_secret.is_some(); }\n";
    let body = production_lines(src).join("\n");
    assert!(body.contains("expected_secret.is_some()") && !body.contains("secret_is_pairing"));
    assert!(OLD_RULES.iter().any(|o| "let p = crate::recv::fleet::pair_link(&c, &p, rv);".contains(o)));
}
