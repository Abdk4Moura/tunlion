//! Events that dial on a held secret wait for a store read made off the loop
//! after they arrived (held_reads.rs). These hold its ordering rules: such an
//! event never meets a read queued before it, a peer's later signaling waits
//! behind it, and everything comes back in arrival order.

use super::*;

fn known(pid: &str, n: u32) -> Ev {
    Ev::KnownPeer(json!({ "id": pid, "channel": "c", "n": n }))
}

fn view() -> Arc<crate::conn::StoreView> {
    Arc::new(crate::conn::StoreView::default())
}

fn n_of(ev: &Ev) -> Option<u64> {
    match ev {
        Ev::KnownPeer(v) => v["n"].as_u64(),
        _ => None,
    }
}

/// A known device's arrival waits for a read; an unrelated event does not.
#[test]
fn a_known_peer_waits_and_an_unrelated_event_does_not() {
    let mut held = held_reads::HeldReads::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.intercept(Ev::BuildWake, false).is_some());
    assert!(held.intercept(Ev::PeerLeft(json!({ "id": "b" })), false).is_some());
}

/// A peer's later signaling waits behind its held arrival, and comes back
/// after it.
#[test]
fn a_peers_later_events_wait_behind_its_arrival() {
    let mut held = held_reads::HeldReads::default();
    let mut seqs = held_reads::ReadSeqs::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.intercept(Ev::KnownPeerLeft(json!({ "id": "a" })), false).is_none());
    let r = held.start_read(&mut seqs).expect("a read");
    assert!(held.read_done(r, view()));
    let (first, view) = held.next_ready().expect("the arrival");
    assert_eq!(n_of(&first), Some(1));
    assert!(view.is_some(), "the arrival is handled against the read");
    // The departure only waited: it reads the store as it always did.
    assert!(matches!(held.next_ready(), Some((Ev::KnownPeerLeft(_), None))));
    assert!(held.next_ready().is_none());
}

/// An event that arrives while a read is in flight is not handed back by
/// that read: it waits for a read queued after it.
#[test]
fn an_event_never_meets_a_read_queued_before_it() {
    let mut held = held_reads::HeldReads::default();
    let mut seqs = held_reads::ReadSeqs::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    let r = held.start_read(&mut seqs).expect("a read");
    assert!(held.intercept(known("b", 2), false).is_none());
    assert_eq!(held.start_read(&mut seqs), None, "one read in flight");
    assert!(held.read_done(r, view()));
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(1)));
    assert!(held.next_ready().is_none(), "b waits for its own read");
    let r = held.start_read(&mut seqs).expect("a read");
    assert!(held.read_done(r, view()));
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(2)));
}

/// A repeated announcement with nothing of the peer's in between keeps only
/// the newer one; one handed back is never held again.
#[test]
fn a_repeated_announcement_keeps_the_newer_and_a_handed_back_event_passes() {
    let mut held = held_reads::HeldReads::default();
    let mut seqs = held_reads::ReadSeqs::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.intercept(known("a", 2), false).is_none());
    let r = held.start_read(&mut seqs).expect("a read");
    assert!(held.read_done(r, view()));
    let (e, _) = held.next_ready().expect("one");
    assert_eq!(n_of(&e), Some(2));
    assert!(held.next_ready().is_none());
    assert!(held.intercept(e, true).is_some(), "an event handed back is handled");
}

/// One sid is announced once per channel it is on (a pair channel and the
/// fleet channel): both announcements are kept, in order.
#[test]
fn announcements_on_different_channels_are_both_kept() {
    let mut held = held_reads::HeldReads::default();
    let mut seqs = held_reads::ReadSeqs::default();
    assert!(held.intercept(Ev::KnownPeer(json!({ "id": "a", "channel": "pair", "n": 1 })), false).is_none());
    assert!(held.intercept(Ev::KnownPeer(json!({ "id": "a", "channel": "fleet", "n": 2 })), false).is_none());
    let r = held.start_read(&mut seqs).expect("a read");
    assert!(held.read_done(r, view()));
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(1)));
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(2)));
}

/// A digest's re-adoption is about every peer it would dial: their later
/// events wait behind it.
#[test]
fn a_digest_readoption_holds_the_peers_it_dials() {
    let mut held = held_reads::HeldReads::default();
    held.push(Ev::Synced(json!({ held_reads::DIGEST_ADOPT: [{ "id": "a" }] })));
    assert!(held.intercept(Ev::PeerLeft(json!({ "id": "a" })), false).is_none());
    assert!(held.intercept(Ev::PeerLeft(json!({ "id": "b" })), false).is_some());
}

// ---- reads are tied to the requests that queued them ----

fn view_n(n: usize) -> Arc<crate::conn::StoreView> {
    Arc::new(crate::conn::StoreView { devices: vec![(format!("v{n}"), String::new()); n], ..Default::default() })
}

fn view_of(v: &Option<Arc<crate::conn::StoreView>>) -> Option<usize> {
    v.as_ref().map(|v| v.devices.len())
}

/// Time passing while a read is in flight: with `slow`, on the sim's paused
/// clock, more than a minute (what the loop once took for a lost read).
async fn pass(slow: bool) {
    #[cfg(feature = "sim")]
    if slow {
        tokio::time::advance(Duration::from_secs(61)).await;
    }
    let _ = slow;
}

/// A slow held read (the lane still running it) is never replaced: an event
/// that arrives meanwhile waits for a read of its own, queued after the slow
/// one comes back, and is never handed the slow read's (older) view.
async fn slow_held_read_keeps_its_events(slow: bool) {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut held = held_reads::HeldReads::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    let r1 = held.start_read(&mut seqs).expect("a read for E1");
    pass(slow).await;
    // E2 arrives after a store write the slow read R1 may predate.
    assert!(held.intercept(known("b", 2), false).is_none());
    assert_eq!(held.start_read(&mut seqs), None, "R1 is still in flight: never replaced");
    pass(slow).await;
    assert!(held.read_done(r1, view_n(1)));
    let (e, v) = held.next_ready().expect("E1");
    assert_eq!((n_of(&e), view_of(&v)), (Some(1), Some(1)));
    assert!(held.next_ready().is_none(), "E2 is not handed R1's view");
    let r2 = held.start_read(&mut seqs).expect("E2's own read");
    assert!(r2 > r1);
    assert!(held.read_done(r2, view_n(2)));
    let (e, v) = held.next_ready().expect("E2");
    assert_eq!((n_of(&e), view_of(&v)), (Some(2), Some(2)));
}

#[tokio::test]
async fn a_slow_held_read_hands_its_view_only_to_the_events_that_queued_it() {
    slow_held_read_keeps_its_events(false).await;
}

#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_held_read_slower_than_a_minute_is_not_replaced() {
    slow_held_read_keeps_its_events(true).await;
}

/// A result naming a read that is not the one in flight is dropped whole;
/// the read in flight still waits for its own.
#[test]
fn a_held_result_for_another_read_is_dropped() {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut held = held_reads::HeldReads::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    let r1 = held.start_read(&mut seqs).expect("a read");
    assert!(!held.inflight_is(r1 + 1));
    assert!(!held.read_done(r1 + 1, view_n(9)), "not the read in flight");
    assert!(held.next_ready().is_none());
    assert!(!held.read_lost(r1 + 1));
    assert!(held.read_done(r1, view_n(1)));
    assert_eq!(held.next_ready().map(|(e, v)| (n_of(&e), view_of(&v))), Some((Some(1), Some(1))));
}

/// A held read whose job panicked is reported lost: only then are its events
/// read again, first, together with any that arrived meanwhile.
#[test]
fn a_lost_held_read_reads_its_events_again_first() {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut held = held_reads::HeldReads::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    let r1 = held.start_read(&mut seqs).expect("a read");
    assert!(held.intercept(known("b", 2), false).is_none());
    assert!(held.read_lost(r1));
    let r2 = held.start_read(&mut seqs).expect("read again");
    assert!(!held.read_done(r1, view_n(1)), "the lost read is never applied");
    assert!(held.read_done(r2, view_n(2)));
    assert_eq!(held.next_ready().map(|(e, v)| (n_of(&e), view_of(&v))), Some((Some(1), Some(2))));
    assert_eq!(held.next_ready().map(|(e, v)| (n_of(&e), view_of(&v))), Some((Some(2), Some(2))));
}

/// The same for warm-link control requests: a slow read answers only the
/// requests that queued it; one that arrived later waits for its own.
async fn slow_control_read_keeps_its_requests(slow: bool) {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut ctl = held_reads::ReadBatch::<u32>::default();
    ctl.push(1);
    let r1 = ctl.start_read(&mut seqs).expect("a read");
    pass(slow).await;
    ctl.push(2);
    assert_eq!(ctl.start_read(&mut seqs), None, "never replaced while in flight");
    pass(slow).await;
    assert!(!ctl.read_done(r1 + 7, view_n(9)), "another read's result is dropped");
    assert!(ctl.read_done(r1, view_n(1)));
    assert_eq!(ctl.next_ready().map(|(r, v)| (r, v.devices.len())), Some((1, 1)));
    assert!(ctl.next_ready().is_none(), "request 2 is not served on R1");
    let r2 = ctl.start_read(&mut seqs).expect("its own read");
    assert!(ctl.read_done(r2, view_n(2)));
    assert_eq!(ctl.next_ready().map(|(r, v)| (r, v.devices.len())), Some((2, 2)));
    // A lost read: its requests are read again, never served on another.
    ctl.push(3);
    let r3 = ctl.start_read(&mut seqs).expect("a read");
    assert!(ctl.read_lost(r3));
    assert!(ctl.next_ready().is_none());
    let r4 = ctl.start_read(&mut seqs).expect("read again");
    assert!(ctl.read_done(r4, view_n(4)));
    assert_eq!(ctl.next_ready().map(|(r, v)| (r, v.devices.len())), Some((3, 4)));
}

#[tokio::test]
async fn a_slow_control_read_serves_only_the_requests_that_queued_it() {
    slow_control_read_keeps_its_requests(false).await;
}

#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn a_control_read_slower_than_a_minute_is_not_replaced() {
    slow_control_read_keeps_its_requests(true).await;
}

/// A devices scan in flight is never replaced: a second scan (and the
/// waiter it would answer) is queued only once the first is back, and the
/// first's result goes to the first scan's waiters, never the second's.
#[test]
fn a_slow_scan_answers_only_its_own_waiters() {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut scan = held_reads::ReadSlot::<(bool, Vec<&str>)>::default();
    let s1 = scan.start(&mut seqs, (false, vec![]));
    assert!(scan.is_busy(), "S2 (with the revoke's waiter W2) waits");
    assert_eq!(scan.take_for(s1 + 1), None, "a result for another scan is dropped");
    assert!(scan.is_busy(), "S1 still waits for its own result");
    assert_eq!(scan.take_for(s1), Some((false, vec![])), "S1's result answers no one");
    let s2 = scan.start(&mut seqs, (true, vec!["W2"]));
    assert!(s2 > s1);
    assert_eq!(scan.take_for(s1), None, "S1 can never answer W2");
    assert_eq!(scan.take_for(s2), Some((true, vec!["W2"])), "S2 is still a forced sweep");
    assert!(!scan.is_busy());
}

/// A revocation-sync answer waits until every held event and warm-link
/// request read before its scan has been handled; reads queued after the
/// scan (on the post-write store) do not hold it.
#[test]
fn a_revocation_answer_waits_for_what_was_read_before_its_scan() {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut held = held_reads::HeldReads::default();
    let mut ctl = held_reads::ReadBatch::<u32>::default();
    let mut answers = held_reads::AfterReads::<&str>::default();
    let oldest = |h: &held_reads::HeldReads, c: &held_reads::ReadBatch<u32>| {
        [h.oldest_read(), c.oldest_read()].into_iter().flatten().min()
    };
    // E1 and a warm exec are read before the revoke...
    assert!(held.intercept(known("a", 1), false).is_none());
    let r1 = held.start_read(&mut seqs).expect("E1's read");
    ctl.push(7);
    let c1 = ctl.start_read(&mut seqs).expect("the exec's read");
    // ...the revoke's scan after them, and all three come back together.
    let mut scan = held_reads::ReadSlot::<()>::default();
    let s = scan.start(&mut seqs, ());
    assert!(held.read_done(r1, view_n(1)));
    assert!(ctl.read_done(c1, view_n(1)));
    assert_eq!(scan.take_for(s), Some(()));
    answers.defer(s, "applied");
    assert!(answers.release(oldest(&held, &ctl)).is_empty(), "E1 and the exec are not decided yet");
    assert!(ctl.next_ready().is_some());
    assert!(answers.release(oldest(&held, &ctl)).is_empty(), "E1 is not decided yet");
    // An event that arrives now is read after the scan: it does not hold it.
    assert!(held.intercept(known("b", 2), false).is_none());
    assert!(held.next_ready().is_some());
    let r2 = held.start_read(&mut seqs).expect("E2's read");
    assert!(r2 > s);
    assert_eq!(answers.release(oldest(&held, &ctl)), vec!["applied"]);
}

/// The loop's wiring of the above: every read something waits for is queued
/// with its number and a loss report (`StoreLane::read`), none is retried on
/// a clock, and the handler's store view is set only through its scope,
/// dropped right after the handler.
#[test]
fn the_loop_ties_each_read_to_what_queued_it() {
    let text = super::source::production();
    for timer in ["HELD_READ_STALE", "DEVICES_SCAN_STALE", "at.elapsed() >= Duration::from_secs(60)"] {
        assert!(!text.contains(timer), "a read in flight is replaced on a timer ({timer})");
    }
    for queued in ["read_lane.read(ReadLost::Scan(seq)", "read_lane.read(ReadLost::Ctl(seq)", "store_lane.read(ReadLost::Held(seq)"] {
        assert!(text.contains(queued), "not queued as a numbered read: {queued}");
    }
    assert!(!text.contains("conn.store_view ="), "a store view set outside its scope");
    let handler = text.find("let store_scope = conn.scope_store_view(").expect("the handler's scope");
    let end = text[handler..].find("drop(store_scope);").expect("dropped after the handler");
    assert!(text[handler..handler + end].contains("match ev {"));
    assert!(text.contains("revocation_answers.release(oldest_read)"), "revocation answers wait for earlier reads");
}
