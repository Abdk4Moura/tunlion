//! "Is this link usable?" has one answer, and "does its peer answer now?" has
//! one name.
//!
//! A verdict of Suspect (a missed heartbeat: a busy box, a Wi-Fi blip) keeps
//! going; only Down or a missing link is lost. Code that compared the verdict
//! to `Up` to decide whether a link may still be used refused a warm exec,
//! ended a temporary-access exchange as "disconnected" and re-dialled a link
//! that was about to answer. Every decision now asks the verdict one of two
//! questions (`Liveness::usable_for_continuity`, `Liveness::answering`), and
//! nothing outside the verdict's own modules matches on `Up`.

/// Files that may name the `Up` variant: the verdict and its registry.
const MAY_NAME_UP: &[&str] = &[
    "crates/filament-proto/src/link_liveness.rs",
    "crates/filament-peerloop/src/link_manager/liveness.rs",
    "crates/filament-peerloop/src/link_manager/liveness/registry.rs",
];

#[test]
fn nothing_outside_the_verdict_matches_on_up() {
    let mut seen = 0;
    let mut offenders = Vec::new();
    for (file, text) in tunlion_source_scan::workspace_sources(&["cli/src", "crates"]) {
        if file.contains("tests") || MAY_NAME_UP.contains(&file.as_str()) {
            continue;
        }
        seen += 1;
        for (n, line) in tunlion_source_scan::production_keeping_lines(&text).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("Liveness::Up") || code.contains("Up { .. }") {
                offenders.push(format!("{file}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    assert!(seen > 100, "the scan saw {seen} files: it is not looking");
    assert!(
        offenders.is_empty(),
        "ask the verdict (usable_for_continuity to use a link, answering for 'its peer answers now'), do not match on Up:\n{}",
        offenders.join("\n")
    );
}
