use super::offer_has_consent;

/// Eval item 6: `receive <code>` asked `accept? [y/N]` at a terminal while
/// its help says a code never asks. The code's own sender is accepted.
#[test]
fn a_code_is_consent_and_nothing_else_is() {
    assert!(offer_has_consent(false, false, false, false, true));
    // A room offer from an unproven stranger still asks.
    assert!(!offer_has_consent(false, false, false, false, false));
    // A daemon has no person to consent: only the access engine admits an
    // offer there, whatever the frame or the link claims.
    assert!(!offer_has_consent(true, true, true, true, true));
}

#[test]
fn the_receive_help_promises_what_the_code_path_does() {
    let help = tunlion_source_scan::source!("../../../../../../cli/src/cli_def.rs");
    assert!(help.contains("`receive <code>` never asks"));
}
