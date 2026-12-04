use super::caps_message;

#[test]
fn caps_say_whether_this_process_is_the_daemon() {
    // The daemon's caps at link-ready name it as the daemon, so a peer daemon
    // may place requests on the link.
    assert_eq!(caps_message(false, true)["daemon"], true);
    // A one-shot `recv` is not a daemon: nothing is routed at it.
    assert_eq!(caps_message(true, false)["daemon"], false);
    let m = caps_message(true, true);
    assert_eq!((m["type"].as_str(), m["shell"].as_bool()), (Some("caps"), Some(true)));
}
