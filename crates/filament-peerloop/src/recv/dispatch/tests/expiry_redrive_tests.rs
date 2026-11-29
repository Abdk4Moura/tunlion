use super::{deny_is_proof_attributable, policy_decline_msg};
use filament_cap::capability as cap;

/// The lab defect: an exec denied because the guest's invitation had ended
/// was parked "for identity proof", then RE-DRIVEN and run once the peer
/// proved its key. A proof can only supply proof; a decision it cannot
/// change must keep its verdict.
#[test]
fn the_redrive_never_overturns_a_final_deny() {
    for reason in [
        crate::refusal::expired_reason(1_760_000_000),
        crate::refusal::CEILING_REASON.to_string(),
        cap::REVOKED_REASON.to_string(),
        "device revoked".to_string(),
        "shell revoked for 'b' here".to_string(),
        "explicitly denied by owner (deniedCaps)".to_string(),
        crate::refusal::UNRECOGNIZED_REASON.to_string(),
    ] {
        assert!(
            !deny_is_proof_attributable(&reason),
            "parked a final deny: {reason}"
        );
    }
}

/// The settle path still exists for what it was built for: a deny that is
/// about the binding not being proven yet.
#[test]
fn a_deny_about_missing_proof_still_parks() {
    for reason in [
        "identity not proven",
        "fleet device: action needs an explicit grant (deliberate tier or out of scope)",
        "device not granted shell",
        "no shell cap / untrusted",
    ] {
        assert!(
            deny_is_proof_attributable(reason),
            "refused to park: {reason}"
        );
    }
}

/// A send refused for a known cause carries it, so the sender can say
/// "access expired at ..." instead of a bare "declined".
#[test]
fn a_policy_decline_carries_its_reason() {
    let r = crate::refusal::expired_reason(1_760_000_000);
    let m = policy_decline_msg("x", Some(&r));
    assert_eq!(m["type"], "file-decline");
    assert_eq!(m["reason"], "expired");
    assert!(m["error"]
        .as_str()
        .unwrap()
        .starts_with("access expired at"));
    let rv = policy_decline_msg("x", Some("device revoked"));
    assert_eq!(rv["reason"], "cert-revoked");
    // A person's plain no (or an unknown reason) stays a plain decline.
    assert!(policy_decline_msg("x", None).get("reason").is_none());
    assert!(policy_decline_msg("x", Some("unverified peer"))
        .get("reason")
        .is_none());
}
