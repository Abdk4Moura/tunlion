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
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.intercept(Ev::KnownPeerLeft(json!({ "id": "a" })), false).is_none());
    assert!(held.start_read());
    held.read_done(view());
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
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.start_read());
    assert!(held.intercept(known("b", 2), false).is_none());
    assert!(!held.start_read(), "one read in flight");
    held.read_done(view());
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(1)));
    assert!(held.next_ready().is_none(), "b waits for its own read");
    assert!(held.start_read());
    held.read_done(view());
    assert_eq!(held.next_ready().map(|(e, _)| n_of(&e)), Some(Some(2)));
}

/// A repeated announcement with nothing of the peer's in between keeps only
/// the newer one; one handed back is never held again.
#[test]
fn a_repeated_announcement_keeps_the_newer_and_a_handed_back_event_passes() {
    let mut held = held_reads::HeldReads::default();
    assert!(held.intercept(known("a", 1), false).is_none());
    assert!(held.intercept(known("a", 2), false).is_none());
    assert!(held.start_read());
    held.read_done(view());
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
    assert!(held.intercept(Ev::KnownPeer(json!({ "id": "a", "channel": "pair", "n": 1 })), false).is_none());
    assert!(held.intercept(Ev::KnownPeer(json!({ "id": "a", "channel": "fleet", "n": 2 })), false).is_none());
    assert!(held.start_read());
    held.read_done(view());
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
