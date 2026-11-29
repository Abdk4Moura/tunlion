use super::*;

#[test]
fn park_budget_bounds() {
    // Empty: park.
    assert!(park_budget_ok(0, 0));
    // Room: park.
    assert!(park_budget_ok(1, 31));
    // Per-link cap (2): third concurrent open on the same link denies.
    assert!(!park_budget_ok(2, 2));
    // Per-daemon cap (32): the 33rd concurrent open denies.
    assert!(!park_budget_ok(0, 32));
    assert!(!park_budget_ok(1, 32));
}

/// Every sweep arm: the release condition, and each way a hold goes
/// stale. Pure, so these are exhaustive and clock-free. The record is
/// what stops a later edit from widening "fire" (e.g. dropping the
/// generation check) without noticing.
#[test]
fn sweep_arms_cover_fire_and_each_stale_way() {
    use cap::BindingStrength as B;
    let now = Instant::now();
    let past = now + Duration::from_secs(3);
    let deadline = now + Duration::from_secs(2);
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    // Same link generation, same key, Proven -> release.
    assert!(matches!(
        sweep_arm(key_a, 7, Some((B::Proven, Some(key_a), 7)), now, deadline),
        SweepArm::Fire
    ));
    // Not proven yet, deadline ahead -> keep waiting.
    assert!(matches!(
        sweep_arm(key_a, 7, Some((B::Inferred, Some(key_a), 7)), now, deadline),
        SweepArm::Keep
    ));
    assert!(matches!(
        sweep_arm(key_a, 7, Some((B::None, None, 7)), now, deadline),
        SweepArm::Keep
    ));
    // Deadline passed -> expire (denied at the bound).
    assert!(matches!(
        sweep_arm(
            key_a,
            7,
            Some((B::Inferred, Some(key_a), 7)),
            past,
            deadline
        ),
        SweepArm::Expired
    ));
    // A different key on the link -> the peer re-keyed.
    assert!(matches!(
        sweep_arm(key_a, 7, Some((B::Proven, Some(key_b), 7)), now, deadline),
        SweepArm::IdentityChanged
    ));
    // Same key, NEWER generation -> replaced. This is the case a
    // pid+key-only hold got wrong: it would have fired into a transport
    // that never carried the challenge, or closed a stranger's sid.
    assert!(matches!(
        sweep_arm(key_a, 7, Some((B::Proven, Some(key_a), 8)), now, deadline),
        SweepArm::Replaced
    ));
    // No link -> dropped.
    assert!(matches!(
        sweep_arm(key_a, 7, None, now, deadline),
        SweepArm::Dropped
    ));
}

/// A hold must expire on its own deadline: the settle re-drive installs
/// one and spawns a removal timer, and the pure rule behind both is this.
#[test]
fn challenge_hold_expires_at_its_deadline() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(20);
    assert!(!hold_expired(deadline, now));
    assert!(!hold_expired(deadline, now + Duration::from_secs(19)));
    assert!(hold_expired(deadline, deadline));
    assert!(hold_expired(deadline, deadline + Duration::from_secs(1)));
}

#[test]
fn settle_timeout_reason_names_the_bound() {
    let r = settle_timeout_reason(2000);
    assert!(r.contains("2000"), "reason must name the bound: {r}");
    assert!(r.contains("retry"), "reason must offer the retry: {r}");
}
