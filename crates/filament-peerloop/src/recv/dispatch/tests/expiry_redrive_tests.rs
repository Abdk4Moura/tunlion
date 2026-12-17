use super::{deny_is_proof_attributable, refused_decline_msg};
use filament_cap::capability as cap;

/// The lab defect: an exec denied because the guest's access had ended was
/// parked "for identity proof", then RE-DRIVEN and run once the peer proved
/// its key. A proof can only supply proof; a decision it cannot change must
/// keep its verdict. Every engine refusal but NoChain is such a decision, and
/// so is a deny that is not the engine's.
#[test]
fn the_redrive_never_overturns_a_final_deny() {
    use tunlion_access::Reason;
    for reason in [
        Reason::NoGrant,
        Reason::Freeze,
        Reason::Never,
        Reason::Cascade,
        Reason::Outsider,
        Reason::FailClosed,
        Reason::Expose,
        Reason::OwnerShell,
        Reason::Lockdown,
    ] {
        assert!(!deny_is_proof_attributable(Some(reason)), "parked a final deny: {reason:?}");
    }
    assert!(!deny_is_proof_attributable(None), "a deny that is not the engine's is final");
}

/// The settle path still exists for what it was built for: the engine could
/// name no device for the link, which a proof of possession can change.
/// Matched on the reason, never on its sentence.
#[test]
fn a_deny_about_missing_proof_still_parks() {
    assert!(deny_is_proof_attributable(Some(tunlion_access::Reason::NoChain)));
}

/// A send refused for a known cause carries it, so the sender can say
/// "access expired at ..." instead of a bare "declined".
#[test]
fn a_policy_decline_carries_its_reason() {
    use crate::refusal::{Code, Refusal};
    let m = refused_decline_msg("x", &Refusal::expired(1_760_000_000, None, None));
    assert_eq!(m["type"], "file-decline");
    assert_eq!(m["reason"], "expired");
    assert!(m["error"].as_str().unwrap().starts_with("access expired at"));
    let rv = refused_decline_msg("x", &Refusal::new(Code::CertRevoked, None));
    assert_eq!(rv["reason"], "cert-revoked");
    // A person's plain no stays a plain decline.
    assert!(filament_proto::decline_msg("x").get("reason").is_none());
}
