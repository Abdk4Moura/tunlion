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
    // A fleet arm starts this end's dial or answers the peer's (the same
    // dial, not paced: `Conn::answer_direct_fleet`); both are arms.
    let arm = concat!(".start_direct", "_fleet(");
    let answer = concat!(".answer_direct", "_fleet(");
    let guard = concat!("fleet_arm_blocked_by", "_pair_link(&conn, ");
    // The owed arm (upkeep) fires only through `owed_arm_step`, which drops it
    // while ANY live link carries the device: stricter than the pair-link
    // rule, and it reads no store on the loop.
    let owed_guard = concat!("match owed_arm", "_step(");
    let src = src();
    let mut sites: Vec<usize> = src.match_indices(arm).chain(src.match_indices(answer)).map(|(i, _)| i).collect();
    sites.sort_unstable();
    assert_eq!(sites.len(), 4, "the fleet arm sites changed; re-check this rule");
    for at in sites {
        // Back up to a char boundary: the source is not all ASCII.
        let mut lo = at.saturating_sub(2500);
        while !src.is_char_boundary(lo) {
            lo += 1;
        }
        let before = &src[lo..at];
        if let Some(o) = before.rfind(owed_guard) {
            assert!(before[o..].contains("link_live,"), "the owed arm no longer drops over a live link");
            assert!(!before[o..].contains(arm) && !before[o..].contains(answer), "a fleet arm at byte {at} borrows the owed arm's check");
            continue;
        }
        let g = before.rfind(guard).unwrap_or_else(|| {
            panic!("a fleet arm at byte {at} is not behind the pair-link rule")
        });
        assert!(
            !before[g..].contains(arm) && !before[g..].contains(answer),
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

/// The fleet dial and arm decisions consult the access store's cut state:
/// a frozen or removed device is never dialled on presence, an offer from it
/// never arms, an owed arm is dropped, and the direct/establish gates refuse.
#[test]
fn every_fleet_redial_decision_consults_the_access_store_cut() {
    let src = src();
    let fleet = tunlion_source_scan::body_of(src, "fn linked_fleet_offer_action(", "}");
    assert!(
        fleet.contains(concat!("if peer", "_is_cut {")),
        "the fleet offer decision ignores the cut state:\n{fleet}"
    );
    let owed = tunlion_source_scan::body_of(src, "fn owed_arm_step(", "}");
    assert!(
        owed.contains(concat!("if peer", "_is_cut ||")),
        "the owed arm rule can fire for a cut device:\n{owed}"
    );
    let presence = tunlion_source_scan::body_of(src, "fn fleet_presence_allowed(", "}");
    assert!(
        presence.contains(concat!("&& !peer", "_is_cut")),
        "the fleet presence decision ignores the cut state:\n{presence}"
    );
    assert!(
        src.contains(concat!("conn.peer_standing_with(&pid, Some(&v))")),
        "fleet presence does not ask the cut store before dialling"
    );
    assert!(
        src.contains(concat!("let standing = conn.peer_standing_of(&from);")),
        "transport-offer arming does not ask the cut store"
    );
    let direct = tunlion_source_scan::source!("../../../conn/direct.rs");
    assert!(
        direct.contains(concat!("let standing = self.peer_standing_of(pid);")),
        "the direct dial gate does not ask the cut store"
    );
    let builds = tunlion_source_scan::source!("../../../conn/builds.rs");
    assert!(
        builds.contains(concat!("self.peer_standing_of(pid)")),
        "the establish gate does not ask the cut store"
    );
}
