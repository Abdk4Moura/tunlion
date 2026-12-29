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

fn keystroke(pid: &str) -> Ev {
    Ev::Sourced {
        pid: pid.into(),
        source: filament_transport::net::SourceId::next(),
        inner: Box::new(Ev::Chunk(pid.into(), 7, None, bytes::Bytes::from_static(b"x"))),
    }
}

/// A keystroke typed into a peer's open shell while the peer's announcement
/// waits for a store read is handled now: a session's bytes do not depend on
/// the read, and an announcement opens no session. (Behind the disk, a
/// re-announcement held every keystroke of the peer's shells for the read.)
#[test]
fn a_keystroke_does_not_wait_behind_a_held_announcement() {
    let mut held = held_reads::HeldReads::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.intercept(Ev::Signal(json!({ "from": "a" })), false).is_none(), "signaling still waits");
    assert!(held.intercept(keystroke("a"), false).is_some(), "the keystroke waited for the read");
}

/// Behind a held link event (a file offer, a new link) a data frame still
/// waits, and so does every later frame: a session's bytes follow what
/// opened it.
#[test]
fn a_data_frame_waits_behind_a_held_link_event() {
    let mut held = held_reads::HeldReads::default();
    let offer = Ev::Sourced {
        pid: "a".into(),
        source: filament_transport::net::SourceId::next(),
        inner: Box::new(Ev::Control("a".into(), json!({ "type": "file-offer", "sid": 7 }))),
    };
    assert!(held.intercept(offer, false).is_none(), "a file offer waits for its read");
    assert!(held.intercept(keystroke("a"), false).is_none(), "its bytes wait behind it");
    assert!(held.intercept(keystroke("b"), false).is_some(), "another peer's do not");
}

/// The decision itself: only a link's data frame is let past, and only past
/// an event that is not a link's.
#[test]
fn which_events_a_held_read_gates() {
    let data = keystroke("a");
    for (h, gated) in [
        (known("a", 1), false),
        (Ev::KnownPeerLeft(json!({ "id": "a" })), false),
        (Ev::Signal(json!({ "from": "a" })), false),
        (Ev::Synced(json!({ held_reads::DIGEST_ADOPT: [{ "id": "a" }] })), false),
        (keystroke("a"), true),
        (Ev::Control("a".into(), json!({ "type": "exec-open" })), true),
    ] {
        assert_eq!(held_reads::waits_behind(&h, &data), gated, "{}", h.kind());
        assert!(held_reads::waits_behind(&h, &Ev::Signal(json!({ "from": "a" }))), "non-data always waits: {}", h.kind());
    }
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
    for queued in [
        "read_lane.read(ReadLost::Scan(seq)",
        "read_lane.read(ReadLost::Ctl(seq)",
        "store_lane.read(ReadLost::Held(seq)",
        "read_lane.read(ReadLost::Warm(seq)",
    ] {
        assert!(text.contains(queued), "not queued as a numbered read: {queued}");
    }
    assert!(!text.contains("conn.store_view ="), "a store view set outside its scope");
    let handler = text.find("let store_scope = self.conn.scope_store_view(").expect("the handler's scope");
    let end = text[handler..].find("drop(store_scope);").expect("dropped after the handler");
    assert!(text[handler..handler + end].contains("let step = match ev {"));
    // The arms run inside the scope: the match is the handler, its arms call
    // their methods, and the scope is dropped before the pass goes on.
    assert!(text[handler..handler + end].contains("self.on_control(pid, v, event_source)"));
    assert!(text[handler + end..].starts_with("drop(store_scope);\n        Ok(step)\n"));
    assert_eq!(
        text.matches("scope_store_view(").count(),
        4,
        "a store view is set only by the handler, by each warm-link request served on arrival (from the loop's facts) or after its read, and by the warm-hold tick"
    );
    assert!(text.contains("revocation_answers.release(oldest_read)"), "revocation answers wait for earlier reads");
}

// ---- a read that always panics does not spin the loop ----

/// The backoff after lost reads: 100 ms, doubling, capped at 30 s; a log
/// line for each step up (the cap once), none at the cap; reset by a read
/// that comes back.
#[test]
fn lost_reads_back_off_and_log_once_per_step() {
    let t0 = Instant::now();
    let mut l = held_reads::LossLadder::default();
    assert!(l.may_start(t0));
    let mut at = t0;
    let mut said = 0;
    let mut waits = Vec::new();
    for _ in 0..16 {
        if l.lost(at, "held-event", "boom").is_some() {
            said += 1;
        }
        let n = waits.len() as u32 + 1;
        let wait = held_reads::LossLadder::delay(n);
        waits.push(wait);
        assert!(!l.may_start(at + wait - Duration::from_millis(1)), "loss {n} waits its whole backoff");
        assert!(l.may_start(at + wait));
        at += wait;
    }
    assert_eq!(waits[0], held_reads::LOSS_BASE);
    assert_eq!(waits[1], Duration::from_millis(200));
    assert_eq!(waits[2], Duration::from_millis(400));
    assert_eq!(*waits.last().unwrap(), held_reads::LOSS_CAP);
    assert!(waits.windows(2).all(|w| w[1] >= w[0]));
    // 100 ms .. 25.6 s is nine steps, then the cap: ten lines, then silence.
    assert_eq!(said, 10, "one line per step up the backoff, not one per loss");
    assert_eq!(l.json()["lost"], 16);
    assert_eq!(l.json()["last_error"], "boom");
    assert!(l.ok("held-event").is_some(), "the end of a run of losses is said");
    assert!(l.may_start(at), "a read that came back resets the backoff");
    assert!(l.ok("held-event").is_none());
    assert!(l.lost(at, "held-event", "boom").is_some());
    assert!(!l.may_start(at) && l.may_start(at + held_reads::LOSS_BASE));
}

/// The loop's handling of a held read that always panics, on a 100 ms tick
/// for a minute: reads are queued only as the backoff allows (about ten, not
/// one per pass), and the event that waits is never handed back without a
/// read of its own.
#[test]
fn a_held_read_that_always_panics_is_retried_on_a_backoff_not_a_spin() {
    let t0 = Instant::now();
    let mut seqs = held_reads::ReadSeqs::default();
    let mut held = held_reads::HeldReads::default();
    let mut losses = held_reads::ReadLosses::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    let mut reads = 0;
    let mut tick = Duration::ZERO;
    while tick <= Duration::from_secs(60) {
        let now = t0 + tick;
        // Each pass: start_held_read's gate, then the lane loses the read.
        if losses.held.may_start(now) {
            if let Some(r) = held.start_read(&mut seqs) {
                reads += 1;
                assert!(held.read_lost(r));
                losses.held.lost(now, "held-event", "boom");
            }
        }
        assert!(held.next_ready().is_none(), "never served without a read");
        tick += Duration::from_millis(100);
    }
    assert!((9..=13).contains(&reads), "{reads} reads in a minute");
    // The store recovers: the next read is applied and the event served.
    let now = t0 + Duration::from_secs(120);
    assert!(losses.held.may_start(now) && !losses.backing_off(now));
    let r = held.start_read(&mut seqs).expect("a read");
    assert!(held.read_done(r, view_n(1)));
    assert!(losses.held.ok("held-event").is_some());
    assert_eq!(held.next_ready().map(|(e, v)| (n_of(&e), view_of(&v))), Some((Some(1), Some(1))));
}

/// A read job that panics on the lane comes back as `ReadLost` with its
/// panic's message (what the backoff's log line says).
#[tokio::test]
async fn a_panicking_read_comes_back_lost_with_its_message() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let lane = StoreLane::start(tx);
    lane.read(ReadLost::Held(7), || panic!("store read exploded"));
    let _ = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("woken");
    let done = lane.take_done();
    assert!(
        matches!(done.as_slice(), [StoreDone::ReadLost(ReadLost::Held(7), why)] if why.contains("store read exploded")),
        "{} results",
        done.len()
    );
}

/// The loop's wiring: every read site is gated by its kind's backoff, a lost
/// read climbs its ladder (and logs only what the ladder says), a read that
/// comes back resets it, and the loop ticks fast while a read waits.
#[test]
fn the_loop_backs_off_after_a_lost_read() {
    let text = super::source::production();
    for gate in [
        "    // After a lost read the next waits out its backoff (held_reads.rs).\n    if !losses.may_start(Instant::now()) {\n        return;\n    }\n    let Some(seq) = ctl.start_read(seqs)",
        "    if !losses.may_start(Instant::now()) {\n        return;\n    }\n    let Some(seq) = held.start_read(seqs)",
        "&& read_losses.scan.may_start(Instant::now())",
        "&& !read_losses.backing_off(Instant::now())",
        "match ladder.lost(Instant::now(), lost.kind(), &why) {",
        "read_losses.held.ok(\"held-event\")",
        "read_losses.ctl.ok(\"warm-link request\")",
        "read_losses.scan.ok(\"devices scan\")",
        "&& read_losses.warm.may_start(Instant::now())",
        "read_losses.warm.ok(\"warm-hold\")",
        "ReadLost::Warm(_) => &mut read_losses.warm,",
    ] {
        assert!(text.contains(gate), "missing: {gate}");
    }
    for bare in [
        "start_held_read(&mut held, &mut read_seqs, &read_lane, &host, &ports.store, &revocation_reads, &devices);",
        "start_ctl_read(&mut ctl_reads, &mut read_seqs, &read_lane, &host);",
        // The same calls as the phases spell them, through their bindings.
        "start_held_read(&mut *held, &mut *read_seqs, &read_lane, &host, &ports.store, &revocation_reads, &devices);",
        "start_ctl_read(&mut *ctl_reads, &mut *read_seqs, &read_lane, &host);",
    ] {
        assert!(!text.contains(bare), "a read queued without its backoff: {bare}");
    }
    // Each read is queued with its loss ladder, at every site, however the
    // site spells its other arguments.
    for (call, ladder, n) in [("start_held_read(", "&read_losses.held", 5), ("start_ctl_read(", "&read_losses.ctl", 3)] {
        let mut sites = 0;
        for (at, _) in text.match_indices(call) {
            if text[..at].ends_with("fn ") {
                continue;
            }
            let args = &text[at + call.len()..];
            let args = &args[..args.find(')').expect("call end")];
            assert!(args.trim_end().ends_with(ladder), "a read queued without its backoff: {call}{args})");
            sites += 1;
        }
        assert_eq!(sites, n, "the {call} sites changed; re-check this rule");
    }
}

// ---- a held event's read goes to that event only ----

/// The loop handles a staged event against the held read only when staging
/// handed back the event that read was for (conn: `stage_event_swapped`).
#[test]
fn the_loop_drops_the_read_when_staging_hands_back_another_event() {
    let text = super::source::production();
    let at = text.find("let (staged, swapped) = conn.stage_event_swapped(ev);").expect("staged with the swap reported");
    let rest = &text[at..at + 300];
    assert!(rest.contains("if swapped || staged.is_none() {\n                    ready_view = None;"), "{rest}");
    let scope = text.find("let store_scope = self.conn.scope_store_view(ready_view.take());").expect("the scope");
    assert!(scope > at, "the read is dropped before the handler's scope is set");
    // And in the pass itself: the event is staged before its handler runs.
    let pass = text.find("pub(super) async fn pass(&mut self)").expect("the pass");
    let staged = pass + text[pass..].find("self.admit_event(ev, from_ready, ready_view);").expect("staged in the pass");
    let handled = pass + text[pass..].find("self.handle(ev, event_source, ready_view)").expect("handled in the pass");
    assert!(staged < handled, "the pass handles the event before staging it");
    assert!(!text.contains("Some(ev) => conn.stage_event(ev),"), "staged without the swap reported");
}

// ---- a read that never comes back is reported, and held work is bounded ----

/// A lane job past `LANE_STUCK` is said once, and again when it is over;
/// `cap-status` reports it stuck. Nothing else is done about it.
#[test]
fn a_stuck_lane_read_is_reported_once_and_when_it_ends() {
    let mut w = held_reads::LaneWatch::default();
    let losses = held_reads::ReadLosses::default();
    assert!(w.observe(None, 0).is_none());
    assert!(w.observe(Some(("devices scan", Duration::from_secs(29))), 3).is_none());
    assert_eq!(held_reads::lane_health(&w, Some(("devices scan", Duration::from_secs(29))), &losses, 3)["state"], "ok");
    let line = w.observe(Some(("devices scan", Duration::from_secs(31))), 3).expect("said");
    assert!(line.contains("devices scan") && line.contains("31s") && line.contains("3 held"), "{line}");
    assert!(w.observe(Some(("devices scan", Duration::from_secs(300))), 9).is_none(), "said once");
    let h = held_reads::lane_health(&w, Some(("devices scan", Duration::from_secs(300))), &losses, 9);
    assert_eq!(
        (h["state"].as_str(), h["job"].as_str(), h["for_secs"].as_u64(), h["held"].as_u64()),
        (Some("stuck"), Some("devices scan"), Some(300), Some(9))
    );
    assert!(w.observe(None, 0).expect("the end is said").contains("over"));
    assert_eq!(held_reads::lane_health(&w, None, &losses, 0)["state"], "ok");
    let mut failing = held_reads::ReadLosses::default();
    failing.ctl.lost(Instant::now(), "warm-link request", "boom");
    assert_eq!(held_reads::lane_health(&w, None, &failing, 0)["state"], "failing");
    let mut warm = held_reads::ReadLosses::default();
    warm.warm.lost(Instant::now(), "warm-hold", "boom");
    let h = held_reads::lane_health(&w, None, &warm, 0);
    assert_eq!((h["state"].as_str(), h["lost"]["warm"]["lost"].as_u64()), (Some("failing"), Some(1)));
    assert!(warm.backing_off(Instant::now()), "a lost warm-hold read backs off and ticks the loop fast");
}

// ---- the warm-hold tick reads the store off the loop ----

/// The warm-hold tick read the paired devices and the warm settings, and its
/// dials checked bindings against the store, inline in the loop (O11,
/// warm-hold/BuildWake 2251 ms under a 250 ms store read). Now: one read at
/// a time on the read lane, numbered; the tick runs on the read it queued
/// (and on nothing else), inside a store-view scope dropped right after it;
/// and the inline tick (`Conn::warm_hold_tick`) is never called by the loop.
#[test]
fn the_warm_hold_tick_runs_on_a_read_made_off_the_loop() {
    let text = super::source::production();
    assert!(!text.contains("warm_hold_tick("), "the loop calls the warm-hold tick that reads the store inline");
    let at = text.find("loop_budget.enter(\"warm-hold\");").expect("the warm-hold phase");
    let end = at + text[at..].find("\n    }\n").expect("the phase ends");
    let phase = &text[at..end];
    for banned in ["settings_get_bool(", "settings_get_str(", "devices_load(", "StoreView::read(host.as_ref())\n"] {
        let inline = phase.find(banned).filter(|i| !phase[..*i].contains("read_lane.read(ReadLost::Warm(seq)"));
        assert!(inline.is_none(), "the warm-hold phase reads the store inline: {banned}");
    }
    let scope = phase.find("let warm_scope = conn.scope_store_view(Some(Arc::new(view)));").expect("the tick's scope");
    let tick = phase.find("conn.warm_hold_tick_with(&settings).await;").expect("the tick");
    let dropped = phase.find("drop(warm_scope);").expect("the scope dropped");
    assert!(scope < tick && tick < dropped, "the tick runs inside its read's scope");
    assert!(phase[..scope].contains("if let Some((_, view, settings)) = warm_ready.take() {"), "the tick runs only on a read that came back");
    let queued = phase.find("read_lane.read(ReadLost::Warm(seq)").expect("queued on the read lane");
    let gate = &phase[dropped..queued];
    assert!(gate.contains("&& !warm_in_flight.is_busy()"), "a second warm-hold read is queued over one in flight");
    assert!(gate.contains("let seq = warm_in_flight.start(&mut *read_seqs, ());"), "the read is not numbered");
    // Applied only to the read in flight; a loss frees the slot for the next.
    assert!(text.contains("if warm_in_flight.take_for(seq).is_none() {"), "a warm-hold result applied to another read");
    assert!(text.contains("ReadLost::Warm(seq) => warm_in_flight.take_for(seq).is_some(),"));
    // A revocation-sync answer waits for a tick read before its scan.
    let oldest = text.find("let oldest_read = [").expect("the oldest read");
    let oldest = &text[oldest..oldest + 300];
    assert!(oldest.contains("warm_in_flight.inflight_seq()") && oldest.contains("warm_ready.as_ref()"), "{oldest}");
}

/// A warm-hold read slot: one at a time, its number reported while in
/// flight, and only its own result or loss frees it.
#[test]
fn a_warm_hold_read_is_one_at_a_time_and_tied_to_its_number() {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut warm = held_reads::ReadSlot::<()>::default();
    assert_eq!(warm.inflight_seq(), None);
    let w1 = warm.start(&mut seqs, ());
    assert_eq!(warm.inflight_seq(), Some(w1));
    assert_eq!(warm.take_for(w1 + 1), None, "another read's result is dropped");
    assert!(warm.is_busy());
    assert_eq!(warm.take_for(w1), Some(()));
    assert_eq!(warm.inflight_seq(), None);
    assert!(warm.start(&mut seqs, ()) > w1);
}

/// The lane reports the job it is running and for how long (on the sim's
/// paused clock, past `LANE_STUCK`), and nothing once it is done.
async fn lane_reports_its_running_job(paused: bool) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let lane = StoreLane::start(tx);
    assert!(lane.running_for().is_none());
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    lane.run("job", async move {
        let _ = wait.await;
        StoreDone::CertAdopted
    });
    for _ in 0..100 {
        if lane.running_for().is_some() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(lane.running_for().map(|(l, _)| l), Some("job"));
    #[cfg(feature = "sim")]
    if paused {
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(lane.running_for().is_some_and(|(_, age)| age >= held_reads::LANE_STUCK));
    }
    let _ = paused;
    let _ = go.send(());
    let _ = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("woken");
    assert!(lane.running_for().is_none());
}

#[tokio::test]
async fn the_lane_reports_the_job_it_runs() {
    lane_reports_its_running_job(false).await;
}

#[cfg(feature = "sim")]
#[tokio::test(start_paused = true)]
async fn the_lane_reports_a_job_running_past_the_stuck_bound() {
    lane_reports_its_running_job(true).await;
}

/// Behind a read that does not come back, a peer's events pile up: past
/// `PEER_HELD_MAX` the peer loses every waiting event (none is handed back
/// with a gap) and is named for its link to be dropped, once; another
/// peer's events and the read in flight are untouched.
#[test]
fn a_peers_held_backlog_is_bounded_by_count() {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut held = held_reads::HeldReads::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.intercept(known("b", 2), false).is_none());
    let r = held.start_read(&mut seqs).expect("the read that will not come back");
    assert!(held.intercept(Ev::Signal(json!({ "from": "b", "n": 0 })), false).is_none());
    for n in 0..held_reads::PEER_HELD_MAX {
        assert!(held.intercept(Ev::Signal(json!({ "from": "a", "n": n })), false).is_none());
    }
    assert!(held.take_overflowed().is_empty(), "at the bound, nothing is dropped");
    assert!(held.intercept(Ev::Signal(json!({ "from": "a", "n": "over" })), false).is_none());
    assert_eq!(held.take_overflowed(), vec!["a".to_string()]);
    assert!(held.take_overflowed().is_empty(), "named once");
    // What is left: the read in flight (a, b) and b's signal.
    assert_eq!(held.len(), 3);
    assert!(held.read_done(r, view_n(1)));
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(1)));
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(2)));
    assert!(held.next_ready().is_none());
    let r2 = held.start_read(&mut seqs).expect("b's signal waits for its own read");
    assert!(held.read_done(r2, view_n(2)));
    assert!(matches!(held.next_ready(), Some((Ev::Signal(v), _)) if v["from"] == "b"));
    assert!(held.next_ready().is_none(), "none of a's dropped events comes back");
}

/// The same bound in bytes: chunks held behind a read that does not come
/// back (behind a file offer, a link event: a data frame waits behind those).
#[test]
fn a_peers_held_backlog_is_bounded_by_bytes() {
    let mut seqs = held_reads::ReadSeqs::default();
    let mut held = held_reads::HeldReads::default();
    let offer = Ev::Sourced {
        pid: "a".into(),
        source: filament_transport::net::SourceId::next(),
        inner: Box::new(Ev::Control("a".into(), json!({ "type": "file-offer", "sid": 1 }))),
    };
    assert!(held.intercept(offer, false).is_none());
    let _r = held.start_read(&mut seqs).expect("a read");
    let mib = bytes::Bytes::from(vec![0u8; 1024 * 1024]);
    for _ in 0..held_reads::PEER_HELD_BYTES / (1024 * 1024) {
        assert!(held.intercept(Ev::Chunk("a".into(), 1, None, mib.clone()), false).is_none());
    }
    assert!(held.take_overflowed().is_empty());
    assert!(held.intercept(Ev::Chunk("a".into(), 1, None, mib.clone()), false).is_none());
    assert_eq!(held.take_overflowed(), vec!["a".to_string()]);
    assert_eq!(held.len(), 1, "only the read in flight is left");
}

/// The loop drops the link of a peer whose held backlog ran over, saying why,
/// and reports the lane's running job; neither re-queues nor applies a read.
#[test]
fn the_loop_drops_an_overflowed_peer_and_watches_the_lane() {
    let text = super::source::production();
    let at = text.find("for pid in held.take_overflowed() {").expect("overflow handled");
    let body = &text[at..at + 600];
    assert!(body.contains("conn.retire_link(&pid, crate::conn::DropReason::WedgedLink);") && body.contains("dropping the link to"), "{body}");
    assert!(text.contains("lane_watch.observe(read_lane.running_for(), held.len())"));
    assert!(text.contains("\"read_lane\": held_reads::lane_health("));
}

/// A link to a key-joined device is usable by its key only once its
/// identity proof is applied. The proof is recorded on the priority lane: a
/// store-lane job that does not come back (a backlog of access gossip after
/// a reconnect, 2026-12-10) does not hold it, and the proof is applied on
/// the next pass while that job is still running.
#[tokio::test]
async fn an_identity_proof_is_not_held_behind_a_stuck_store_lane_job() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let store_lane = StoreLane::start(tx.clone());
    let priority_lane = StoreLane::start(tx);
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    store_lane.run("job", async move {
        let _ = wait.await;
        StoreDone::CertAdopted
    });
    priority_lane.write("test", || StoreDone::Departed { pid: "p".into(), name: None });
    let _ = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("the priority lane woke the loop");
    assert!(store_lane.running_for().is_some(), "the store lane job is still running");
    let done = priority_lane.take_done();
    assert!(matches!(done.as_slice(), [StoreDone::Departed { .. }]), "the proof came back while the store lane is held");
    assert!(store_lane.take_done().is_empty());
    let _ = go.send(());
}

fn proof_cert(device: [u8; 32]) -> identity::DeviceCert {
    identity::DeviceCert { device_pub: device, user_pub: [7u8; 32], expires: u64::MAX, issued: 0, sig: [0u8; 64] }
}

/// A cut that lands after a proof, while the store lane is stuck, still
/// reaches the link the proof made: the two come back from the priority
/// lane in the order they were queued, and the cut's sweep closes the link
/// that is now proven as the cut device (it named no key before the proof).
#[tokio::test]
async fn a_cut_after_a_proof_closes_the_proven_link_while_the_store_lane_is_stuck() {
    use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};
    let device = [0x42u8; 32];
    let (tx, mut rx) = mpsc::unbounded_channel();
    let store_lane = StoreLane::start(tx.clone());
    let priority_lane = StoreLane::start(tx);
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    store_lane.run("job", async move {
        let _ = wait.await;
        StoreDone::CertAdopted
    });
    let record = crate::recv::identity::ExposeRecord { principal_kind: PrincipalKind::Delegated { caps: Vec::new() }, deadline: 0, recognized: false };
    let rec = record.clone();
    priority_lane.write("identity proof", move || StoreDone::IdentityExposed {
        pid: "lease".into(),
        nonce: None,
        cert: proof_cert(device),
        record: rec,
        fps: None,
    });
    // The cut (here, a departure write) is queued after the proof.
    priority_lane.write("test", || StoreDone::Departed { name: None, pid: "p".into() });
    let mut done = Vec::new();
    while done.len() < 2 {
        let _ = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("the priority lane woke the loop");
        done.extend(priority_lane.take_done());
    }
    assert!(store_lane.running_for().is_some(), "the store lane job is still running");
    assert!(matches!(done[0], StoreDone::IdentityExposed { .. }), "the proof first");
    assert!(matches!(done[1], StoreDone::Departed { .. }), "then the cut");

    let host: Arc<dyn crate::host::HostServices> = Arc::new(crate::host::NoHost);
    let mut link = crate::shell_gate::link_fixture::link(host, None, None);
    link.identity_binding = BindingStrength::None;
    link.identity_state = IdentityState::Pending;
    link.verified_name = None;
    let mut links: HashMap<String, crate::conn::Link> = HashMap::new();
    links.insert("lease".into(), link);
    assert!(phases::cut_links(links.iter(), &[device]).is_empty(), "before its proof the link names no key");
    crate::recv::identity::mark_link_proven(links.get_mut("lease").unwrap(), &proof_cert(device), &record);
    assert_eq!(phases::cut_links(links.iter(), &[device]), vec!["lease".to_string()], "the cut's sweep closes it");
    assert!(phases::cut_links(links.iter(), &[[0x43u8; 32]]).is_empty(), "another device's cut does not");
    let _ = go.send(());
}

/// A priority-lane job past the stuck bound is named once, with what waits
/// behind it, and again when it is over; the status entry says `stuck`.
#[test]
fn a_stuck_priority_lane_job_is_reported_once_and_when_it_ends() {
    let mut w = held_reads::WriteLaneWatch::default();
    let young = Some(("write", Duration::from_secs(1)));
    let old = Some(("write", held_reads::LANE_STUCK + Duration::from_secs(1)));
    assert_eq!(w.observe("priority", "proofs", young), None);
    assert_eq!(w.health(young)["state"], "ok");
    let line = w.observe("priority", "proofs", old).expect("reported");
    assert!(line.contains("write job on the priority lane") && line.contains("proofs wait behind it"), "{line}");
    assert_eq!(w.observe("priority", "proofs", old), None, "once");
    assert_eq!(w.health(old)["state"], "stuck");
    assert_eq!(w.health(old)["job"], "write");
    let over = w.observe("priority", "proofs", None).expect("said when over");
    assert!(over.contains("is over"), "{over}");
    assert_eq!(w.health(None)["state"], "ok");
}

/// The handler records a verified `identity-expose` on the priority lane,
/// never on the store lane; the owner's access changes and rosters go there
/// too; the store-lane phase applies what the priority lane finished, and the
/// lane is watched and reported.
#[test]
fn proofs_and_cuts_are_written_on_the_priority_lane() {
    let text = super::source::production();
    let at = text.find("async fn on_identity_expose(").expect("the identity-expose handler");
    let end = text[at..].find("Ok(Step::Proceed)\n    }").expect("its end");
    let body = &text[at..at + end];
    assert!(body.contains("priority_lane.write(\"identity proof\", move || {"), "{body}");
    assert!(!body.contains("store_lane"), "the proof queued behind the store lane: {body}");
    let sync = text.find("matches!(&req.kind, ReqKind::AccessSync)").expect("the access-sync request");
    assert!(text[sync..sync + 1200].contains("priority_lane.write(\"access sync\", move || {"), "access changes behind the store lane");
    assert!(text.contains(".chain(priority_lane.take_done())"), "the priority lane is never drained");
    assert!(text.contains("priority_watch.observe("), "the priority lane is not watched");
    assert!(text.contains("\"priority_lane\": priority_watch.health("), "the priority lane is not reported");
}

/// A store-lane job that does not come back names itself: the lane reports
/// the label it was queued with, and the watch's line carries it with what
/// waits behind it (the 2026-12-10 lane held proofs for five minutes and said
/// nothing about why).
#[tokio::test]
async fn a_stuck_store_lane_job_names_itself() {
    let (tx, _rx) = mpsc::unbounded_channel();
    let lane = StoreLane::start(tx);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    lane.write("access gossip apply", move || {
        let _ = wait.recv();
        StoreDone::CertAdopted
    });
    let mut running = None;
    for _ in 0..200 {
        running = lane.running_for();
        if running.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (label, _) = running.expect("the job runs");
    assert_eq!(label, "access gossip apply");
    let mut watch = held_reads::WriteLaneWatch::default();
    let line = watch
        .observe("store", "access gossip, LAN, fleet-index and auth-key writes", Some((label, held_reads::LANE_STUCK)))
        .expect("reported");
    assert!(line.contains("access gossip apply job on the store lane"), "{line}");
    assert_eq!(watch.health(Some((label, held_reads::LANE_STUCK)))["job"], "access gossip apply");
    let _ = go.send(());
}

/// Every production lane job is queued under its own name, never a generic
/// one, and the store lane is watched and reported like the priority lane.
#[test]
fn every_lane_job_is_named_and_the_store_lane_is_watched() {
    let text = super::source::production();
    for generic in ["write(\"write\"", "run(\"job\"", "write(\"test\"", "write(move ||", "run(async move {"] {
        let hits: Vec<&str> = text.lines().filter(|l| l.contains("_lane.") || l.trim_start().starts_with("lane.")).filter(|l| l.contains(generic)).collect();
        assert!(hits.is_empty(), "a lane job without a name ({generic}): {hits:?}");
    }
    assert!(text.contains("store_watch.observe("), "the store lane is not watched");
    assert!(text.contains("\"store_lane\": store_watch.health("), "the store lane is not reported");
}

/// Two-party path switch: the receiver's inbound-stall handler parks the
/// partial and stays put. It must never run the correction ladder
/// unilaterally (no re-dial, no relay escalate of its own): the sender
/// holds the transfer state and proposes the switch; this side answers as
/// responder and accepts the resume when identity proves on the new path.
#[test]
fn inbound_stall_parks_without_unilateral_ladder() {
    let text = super::source::production();
    let start = text
        .find("async fn on_transfer_stalled")
        .expect("on_transfer_stalled handler");
    let tail = &text[start..];
    let end = tail
        .find("\n    pub(in crate::recv::dispatch) async fn")
        .unwrap_or(tail.len());
    let body = &tail[..end];
    assert!(body.contains("st.park("), "inbound stall no longer parks: {body}");
    // The ladder may run only on the sender side (no inbound in flight),
    // after the park: receiver-side stalls stay put.
    let park_at = body.find("st.park(").expect("park call");
    let guard_at = body.find("if !had_inbound").expect("sender-side guard");
    let ladder_at = body.find("correct_stall").expect("sender-side ladder call");
    assert!(
        park_at < guard_at && guard_at < ladder_at,
        "ladder reachable on the receiver path: {body}"
    );
}

// ---- the arm gate reads the owner key and the armed set off the loop ----

/// The arm gate ran on every loop pass and read the owner key (the access
/// store, opened from disk) and the armed set (a file) inline: a loaded CI
/// disk held the loop 2 to 2.7 s (signaling-arm-gate/BuildWake, the
/// direct-flap gate's boxa and boxb panicking on the loop budget). Now the
/// reads are queued on the store lane, one at a time and no more often than
/// the cadence, and the subscribe or goodbye is decided on the pass that
/// applies them.
#[test]
fn the_arm_gate_reads_the_owner_key_and_the_armed_set_off_the_loop() {
    let text = super::source::production();
    let at = text.find("loop_budget.enter(\"signaling-arm-gate\");").expect("the arm-gate stretch");
    let end = at + text[at..].find("\n    }\n").expect("the stretch ends");
    let stretch = &text[at..end];
    for banned in ["host.owner_pub()", ".is_armed()", ".enroll_channel("] {
        let inline = stretch.find(banned).filter(|i| !stretch[..*i].contains("store_lane.write(\"arm-gate read\""));
        assert!(inline.is_none(), "the arm gate reads inline on the loop: {banned}");
    }
    assert!(stretch.contains("store_lane.write(\"arm-gate read\""), "the arm gate's reads are not queued on the store lane");
    assert!(stretch.contains("arm_gate_read.is_none_or(|t| t.elapsed() >= ARM_GATE_EVERY)"), "a read is queued over one in flight, or every pass");
    assert!(text.contains("StoreDone::ArmGateRead { channel, armed } => {"), "the result is not applied on a later pass");
}

// ---- the loop's store facts are rebuilt after a write the lanes finished ----

/// A write finished on a store lane changes what the loop's facts hold. The
/// facts are rebuilt on the next pass, not within their cadence: every
/// finished item sets the rebuild due (`StoreDone::marks_facts_due`), except
/// the reads (which change nothing), the rebuild itself (which would then
/// never rest), and a record whose kind changes no decision (the History
/// record every served command appends).
#[test]
fn a_write_the_lanes_finished_makes_the_loop_facts_due() {
    let text = super::source::production();
    assert!(
        text.contains("if done.marks_facts_due() {\n                *facts_read = None;"),
        "a finished write does not make the facts due"
    );
    let at = text.find("pub(super) fn marks_facts_due(&self) -> bool {").expect("the rule");
    let end = at + text[at..].find("\n    }\n").expect("its end");
    let rule = &text[at..end];
    assert!(
        rule.contains("StoreDone::Recorded { kind, .. }") && rule.contains("crate::access_store::changes_decisions(*kind)"),
        "a record is not judged by whether its kind changes decisions"
    );
    for read in ["FactsRefreshed", "ReconfigureSynced", "ArmGateRead", "HeldRead", "CtlRead", "WarmRead", "DevicesScanned", "LanDialPlanned", "ReadLost"] {
        assert!(rule.contains(&format!("StoreDone::{read}")), "{read} is not excluded: it would rebuild the facts on every read");
    }
}

/// An access change another process made (`remove`, `revoke`, `freeze`,
/// `lockdown`) reaches the daemon as an access-sync request, and the CLI
/// returns when it is answered. The loop's store facts are rebuilt by the job
/// that request queues, before the reply, so nothing the loop decides after
/// the CLI returned reads the store as it was before the change.
#[test]
fn an_access_sync_rebuilds_the_loop_facts_before_it_answers() {
    let text = super::source::production();
    let sync = text.find("matches!(&req.kind, ReqKind::AccessSync)").expect("the access-sync request");
    let job = &text[sync..];
    let at = job.find("priority_lane.write(\"access sync\", move || {").expect("the access-sync job");
    let body = &job[at..at + 400];
    assert!(body.lines().any(|l| l.trim() == "facts.refresh();"), "the access-sync job does not rebuild the loop facts first: {body}");
}

/// A revocation sync (`devices forget`, `revoke`) is answered by the devices
/// scan its request forced. That scan rebuilds the loop's store facts first
/// when it was forced, so the reply means the loop already holds the change.
#[test]
fn a_forced_devices_scan_rebuilds_the_loop_facts_before_it_reads() {
    let text = super::source::production();
    let at = text.find("let seq = scan_in_flight.start(").expect("the scan queue");
    let body = &text[at..at + 700];
    assert!(
        body.lines().any(|l| l.trim() == "if forced { facts.refresh(); }"),
        "a forced devices scan does not rebuild the loop facts: {body}"
    );
}

/// `tunlion set <key>` writes the config file in the CLI's process and asks
/// the daemon to take it live. The daemon reads config through the loop's
/// facts, so it rebuilds them first, off the loop, and only then applies the
/// key and answers: otherwise the key is applied against, and every later
/// read (a mount's share root, say) answers from, the config as it was.
#[test]
fn a_reconfigure_rebuilds_the_loop_facts_before_it_applies() {
    let text = super::source::production();
    let at = text.find("} else if let ReqKind::Reconfigure { .. } = &req.kind {").expect("the reconfigure request");
    let branch = &text[at..at + 700];
    assert!(branch.contains("priority_lane.write(\"reconfigure sync\""), "a reconfigure is not queued behind a facts rebuild: {branch}");
    assert!(branch.lines().any(|l| l.trim() == "facts.refresh();"), "the reconfigure job does not rebuild the loop facts: {branch}");
    assert!(!branch.contains("apply_reconfigure("), "the key is applied before the facts are rebuilt: {branch}");
    let done = text.find("StoreDone::ReconfigureSynced { req } => {").expect("the synced handler");
    assert!(text[done..done + 700].contains("apply_reconfigure("), "the key is not applied once the facts are rebuilt");
}

/// A file offer deferred for its link's identity is decided on that link's
/// identity proof, not at the end of its grace: a stranger's send waited the
/// whole grace (8 s) on every transfer with its proof applied 2 ms in.
#[test]
fn a_deferred_offer_is_decided_on_the_identity_proof() {
    let text = super::source::production();
    let at = text.find("StoreDone::IdentityExposed { pid, nonce, cert, record, fps } => {").expect("the proof applied");
    let end = text[at..].find("StoreDone::Swept {").expect("its end");
    let body = &text[at..at + end];
    assert!(body.contains("crate::recv::fleet::take_deferred_for(fleet_deferred_offers, &pid)"), "{body}");
}

/// An access-sync asked while a link is still proving tells the Up links at
/// once and waits, for its reply only, on the proving ones: they are not left
/// out of both confirmed and lost.
#[test]
fn an_access_sync_reply_waits_for_a_proving_link() {
    let text = super::source::production();
    let at = text.find("let waiter = AccessSyncWaiter {").expect("the waiter is built");
    let before = &text[at.saturating_sub(800)..at];
    assert!(before.contains("crate::conn::access_sync_proving_until(conn, pid, now)"), "{before}");
    assert!(text.contains("w.note_proofs("), "the proving links are never resolved");
}

/// The links an access-sync tells and the told links its reply waits on are
/// decided by one function: a sync that told only Up links while waiting on
/// Suspect ones named a linked member as one that gets the change "when it
/// reconnects".
#[test]
fn an_access_sync_tells_the_links_its_reply_waits_on() {
    let text = super::source::production();
    let at = text.find("} else if matches!(&req.kind, ReqKind::AccessSync) {").expect("the access-sync request");
    let end = text[at..].find("priority_lane.write(\"access sync\"").expect("its job");
    let branch = &text[at..at + end];
    assert!(branch.contains("crate::conn::access_sync_carries(conn.link_liveness(pid))"), "{branch}");
    assert!(!branch.contains(".answering()") && !branch.contains("usable_for_continuity"), "a second answer for which links are told: {branch}");
    let verdicts = text.find("fn note_verdicts(").expect("the waiter's verdicts");
    let body = &text[verdicts..verdicts + 900];
    assert!(body.contains("!crate::conn::access_sync_carries(verdict(p))"), "{body}");
    assert!(!body.contains("usable_for_continuity") && !body.contains("Liveness::Dialing"), "a second answer for which waits end: {body}");
}

/// The daemon derives the mesh's fleet secret before it builds its first
/// subscription from it: a daemon that subscribed without the fleet channel
/// never met a sibling there and never dialled one direct.
#[test]
fn the_fleet_secret_is_synced_before_the_first_subscription() {
    let text = super::source::production();
    let sync = text.find(".sync_mesh_fleet_rv()").expect("the daemon syncs the mesh's fleet secret");
    let sub = text.find("sess.channels = crate::session::subscription_order(").expect("the first subscription");
    assert!(sync < sub, "the fleet secret is synced after the subscription is built");
}
