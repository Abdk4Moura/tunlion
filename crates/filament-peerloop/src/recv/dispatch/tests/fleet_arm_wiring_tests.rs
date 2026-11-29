//! Every fleet direct arm in the serving loop goes through the pair-link
//! rule. Checking the rule alone proved nothing about the call sites: a site
//! that computed its own inputs (or skipped the check) could arm a fleet
//! direct over a live pair link while the unit tests stayed green.

/// The production source: the loop and its helpers, and no test file, so no
/// needle can match this module's own text.
fn src() -> &'static str {
    super::source::production()
}

#[test]
fn every_fleet_arm_checks_the_pair_link_first() {
    let arm = concat!(".start_direct", "_fleet(");
    let guard = concat!("fleet_arm_blocked_by", "_pair_link(&conn, ");
    let src = src();
    let sites: Vec<usize> = src.match_indices(arm).map(|(i, _)| i).collect();
    assert_eq!(sites.len(), 3, "the fleet arm sites changed; re-check this rule");
    for at in sites {
        // Back up to a char boundary: the source is not all ASCII.
        let mut lo = at.saturating_sub(2500);
        while !src.is_char_boundary(lo) {
            lo += 1;
        }
        let before = &src[lo..at];
        let g = before.rfind(guard).unwrap_or_else(|| {
            panic!("a fleet arm at byte {at} is not behind the pair-link rule")
        });
        assert!(
            !before[g..].contains(arm),
            "a fleet arm at byte {at} borrows another site's pair-link check"
        );
    }
    // The rule's inputs are read in exactly one place: the helper.
    assert_eq!(
        src.matches(concat!("fleet_arm_skips", "_pair_link(trusted")).count(),
        1,
        "a site reads the link for the pair-link rule on its own"
    );
}
