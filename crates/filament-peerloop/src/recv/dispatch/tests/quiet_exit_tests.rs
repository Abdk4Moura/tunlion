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
