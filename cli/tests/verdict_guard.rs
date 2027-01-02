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
            if names_the_verdicts_up(code) {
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

/// Whether `code` names the verdict's `Up`: `Liveness::Up` in any form, or an
/// `Up { .. }` pattern that is the verdict's (written bare, as an imported
/// variant, or through `Self`). An `Up { .. }` qualified by another type
/// (`Cmd::Up { .. }`, the `tunlion up` command) is that type's variant, not
/// the link verdict, and is not this guard's business.
fn names_the_verdicts_up(code: &str) -> bool {
    if code.contains("Liveness::Up") {
        return true;
    }
    code.match_indices("Up { .. }").any(|(at, _)| {
        let before = &code[..at];
        if before.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            return false; // a longer name ending in Up (`SetUp { .. }`)
        }
        let Some(path) = before.strip_suffix("::") else {
            return true; // bare: an imported verdict variant
        };
        let owner = path.rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).next().unwrap_or("");
        owner == "Self" || owner == "Liveness"
    })
}

/// The guard's own rule, on the forms it must and must not flag.
#[test]
fn the_guard_flags_the_verdicts_up_and_no_other_types() {
    for flagged in [
        "if matches!(v, Liveness::Up { .. }) {",
        "Some(Liveness::Up { rtt_ms }) => {",
        "filament_proto::link_liveness::Liveness::Up { .. } => true,",
        "matches!(self, Self::Up { .. })",
        "Up { .. } => true,",
        "(Up { .. }, _) => 1,",
    ] {
        assert!(names_the_verdicts_up(flagged), "must flag: {flagged}");
    }
    for clean in ["Cmd::Up { .. } | Cmd::Id { .. } => StateCheck::Verified,", "Some(crate::Cmd::Up { .. })", "SetUp { .. }"] {
        assert!(!names_the_verdicts_up(clean), "another type's variant: {clean}");
    }
}
