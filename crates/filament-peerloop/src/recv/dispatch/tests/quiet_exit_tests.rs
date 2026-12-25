use super::quiet_exit_reason;

#[test]
fn a_code_receive_ends_after_its_files_even_while_the_browser_stays_connected() {
    // The B03 case: files done, idle, the browser's link still healthy.
    assert!(quiet_exit_reason(1, false, true, false, true).is_some());
    // Not before anything arrived, not mid-transfer, not with --keep-open.
    assert!(quiet_exit_reason(0, false, true, false, true).is_none());
    assert!(quiet_exit_reason(1, false, false, false, true).is_none());
    assert!(quiet_exit_reason(1, true, true, false, true).is_none());
    // A non-code receive keeps waiting while a healthy link is up (gate 6:
    // a bystander between two human-paced sends), and quiet-exits once clear.
    assert!(quiet_exit_reason(1, false, true, false, false).is_none());
    assert!(quiet_exit_reason(1, false, true, true, false).is_some());
}

/// The quiet exit's two lines. A peer that went silent holds its link: while
/// the link still answers, a code receive ends on the "still connected" line
/// (gate 18, a 3 s window). A silent peer's link stops answering at the
/// liveness verdict (not Up within about 6 s) long before its transport ends
/// (the 21 s QUIC idle timeout), so once it has stopped answering, the default
/// 10 s window ends any receive, code or not, on the links-clear line. The end
/// of a transport is no longer this path's: it retires the link at once.
#[test]
fn a_receive_whose_silent_peer_stopped_answering_says_peer_left_never_arrived() {
    let held = "  (the sender is still connected but sent nothing more; a code receive ends here, add --keep-open to wait for more files)";
    let clear = "  (peer-left never arrived, exiting on quiet)";
    assert_eq!(quiet_exit_reason(1, false, true, false, true), Some(held));
    assert_eq!(quiet_exit_reason(1, false, true, true, true), Some(clear));
    assert_eq!(quiet_exit_reason(1, false, true, true, false), Some(clear));
}
