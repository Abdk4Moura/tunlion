use super::{caps_message, caps_reannounce};

#[test]
fn a_grant_or_last_revoke_is_announced_on_live_links() {
    assert_eq!(caps_reannounce(false, true, true).unwrap()["shell"], true);
    assert_eq!(caps_reannounce(true, false, true).unwrap()["shell"], false);
    assert_eq!(caps_reannounce(true, false, true).unwrap()["type"], "caps");
    assert!(caps_reannounce(true, true, true).is_none());
    assert!(caps_reannounce(false, false, true).is_none());
}

#[test]
fn caps_say_whether_this_process_is_the_daemon() {
    // The daemon's caps, at link-ready and on a re-announce, name it as the
    // daemon, so a peer daemon may place requests on the link.
    assert_eq!(caps_message(false, true)["daemon"], true);
    assert_eq!(caps_reannounce(false, true, true).unwrap()["daemon"], true);
    // A one-shot `recv` is not a daemon: nothing is routed at it.
    assert_eq!(caps_message(true, false)["daemon"], false);
    assert_eq!(caps_reannounce(true, false, false).unwrap()["daemon"], false);
    let m = caps_message(true, true);
    assert_eq!((m["type"].as_str(), m["shell"].as_bool()), (Some("caps"), Some(true)));
}
