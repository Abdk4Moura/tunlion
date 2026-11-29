use super::caps_reannounce;

#[test]
fn a_grant_or_last_revoke_is_announced_on_live_links() {
    assert_eq!(caps_reannounce(false, true).unwrap()["shell"], true);
    assert_eq!(caps_reannounce(true, false).unwrap()["shell"], false);
    assert_eq!(caps_reannounce(true, false).unwrap()["type"], "caps");
    assert!(caps_reannounce(true, true).is_none());
    assert!(caps_reannounce(false, false).is_none());
}
