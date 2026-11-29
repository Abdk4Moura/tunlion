use super::offer_has_consent;

/// Eval item 6: `receive <code>` asked `accept? [y/N]` at a terminal while
/// its help says a code never asks. The code's own sender is accepted.
#[test]
fn a_code_is_consent_and_nothing_else_is() {
    assert!(offer_has_consent(false, false, false, false, false, true));
    // A room offer from an unproven stranger still asks.
    assert!(!offer_has_consent(false, false, false, false, false, false));
    // The daemon never treats a code as consent: it holds no code.
    assert!(!offer_has_consent(true, false, false, false, false, true));
    assert!(offer_has_consent(true, false, false, true, false, false));
}

#[test]
fn the_receive_help_promises_what_the_code_path_does() {
    let help = include_str!("../../../../../../cli/src/cli_def.rs");
    assert!(help.contains("`receive <code>` never asks"));
}
