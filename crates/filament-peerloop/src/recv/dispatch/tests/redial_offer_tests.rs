//! A re-dial offer for a device this end wants a link to is answered at once.
//! The rule (`redial_offer_binding`) and its one call site.

use super::*;

fn pair(name: &str) -> Option<(String, String)> {
    Some((name.to_string(), format!("secret-{name}")))
}

#[test]
fn a_live_links_own_binding_answers_the_offer() {
    assert_eq!(redial_offer_binding(pair("boxb"), None, |_| false), pair("boxb"));
}

#[test]
fn a_dropped_link_is_answered_from_the_roster_when_warm_hold_wants_the_device() {
    // The one-sided loss: the link is gone, so only the roster names it.
    assert_eq!(redial_offer_binding(None, pair("boxb"), |n| n == "boxb"), pair("boxb"));
}

#[test]
fn a_device_this_end_does_not_want_is_buffered() {
    assert_eq!(redial_offer_binding(None, pair("boxb"), |_| false), None);
    assert_eq!(redial_offer_binding(None, None, |_| true), None);
}

/// The production source, so a needle cannot match this file.
fn src() -> &'static str {
    super::source::production()
}

#[test]
fn the_buffer_branch_decides_through_the_rule_only() {
    let src = src();
    let buffered = concat!("buffering re-dial transport", "-offer from");
    let rule = concat!("redial_offer", "_binding(");
    assert_eq!(src.matches(buffered).count(), 1, "the re-dial buffer branch moved; re-check this rule");
    assert_eq!(src.matches(rule).count(), 2, "one definition and one call site");
    let at = src.find(buffered).unwrap();
    // The binding the branch arms on is `known`, computed once, by the rule.
    let known = concat!("let known", " = ");
    let k = src[..at].rfind(known).expect("the buffer branch computes no binding");
    assert!(src[k + known.len()..].starts_with(rule), "the buffer branch's binding is not the rule's");
    assert_eq!(src[k + 1..at].matches(known).count(), 0, "a second binding is computed before the buffer");
}
