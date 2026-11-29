use super::receive_timed_out;
use std::time::Duration;

#[test]
fn nothing_arrived_at_the_deadline_is_a_timeout() {
    assert!(receive_timed_out(
        Duration::from_secs(30),
        Some(Duration::from_secs(30)),
        0
    ));
    assert!(receive_timed_out(
        Duration::from_secs(31),
        Some(Duration::from_secs(30)),
        0
    ));
    assert!(!receive_timed_out(
        Duration::from_secs(29),
        Some(Duration::from_secs(30)),
        0
    ));
}

#[test]
fn a_received_file_beats_the_deadline() {
    // The transfer happened; the clock must not turn a success into a
    // timeout because the sender stayed connected afterwards.
    assert!(!receive_timed_out(
        Duration::from_secs(99),
        Some(Duration::from_secs(30)),
        1
    ));
}

#[test]
fn no_deadline_means_no_deadline() {
    assert!(!receive_timed_out(Duration::from_secs(86_400), None, 0));
    // 0 is the documented "wait without limit" value.
    assert!(!receive_timed_out(
        Duration::from_secs(86_400),
        Some(Duration::ZERO),
        0
    ));
}
