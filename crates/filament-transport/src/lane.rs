//! Which lane a frame rides on a link, for every transport, decided in one
//! place (`lane_of`).
//!
//! A direct QUIC link gives each lane a stream of its own, and quinn sends a
//! lower-priority stream only when no higher one has bytes, so the lanes are
//! sent in this order:
//!
//! 1. control: opens, acks, hellos, the key exchange, liveness;
//! 2. interactive: a session's bytes (a shell's keystrokes and its output,
//!    an exec's input and output, a forwarded port, a mount's reads);
//! 3. background: access gossip, the store's own synchronization, which no
//!    one waits on;
//! 4. bulk: a file transfer's bytes.
//!
//! Bytes within one stream are in order whatever the priorities, so each
//! class has its own stream: a keystroke is never queued behind file bytes or
//! a gossip burst written before it, and while the congestion window is full
//! the next packet carries the highest lane with bytes waiting. (On one data
//! stream below control, a keystroke written before a burst of gossip waited
//! for the whole burst: the link-latency echo gate, a keystroke 130 to 390 ms
//! over a 100 ms path right after twenty warm execs.)
//!
//! A WebRTC link's channels all share one SCTP association send queue, so
//! there bulk data is held to a share of that queue (`bulk_has_room`) and
//! control and the heartbeat lane always find room in it.

/// The stream or class a frame rides, highest priority first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Control frames, and every frame of a one-shot worker stream.
    Control,
    /// A session's bytes, and the end of a session that wrote on it.
    Interactive,
    /// Access gossip.
    Background,
    /// A file transfer's bytes, and the end of a transfer that wrote on it.
    Bulk,
}

impl Lane {
    /// The lane's QUIC stream priority (quinn: higher is sent first; the
    /// control stream keeps the default 0).
    pub fn priority(self) -> i32 {
        match self {
            Lane::Control => 0,
            Lane::Interactive => -1,
            Lane::Background => -2,
            Lane::Bulk => -3,
        }
    }

    /// The lane's name in marks and logs.
    pub fn name(self) -> &'static str {
        match self {
            Lane::Control => "control",
            Lane::Interactive => "interactive",
            Lane::Background => "background",
            Lane::Bulk => "bulk",
        }
    }
}

/// What a data frame carries, as its sender says: a session's bytes, or a
/// transfer's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataClass {
    Interactive,
    Bulk,
}

/// A frame, as far as its lane depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// A control message of this type. `wrote_on`: the lane its stream's
    /// data went on, for a message that ends a stream (or must reach the
    /// peer before that end); `None` when the stream wrote nothing.
    Control { msg_type: &'a str, wrote_on: Option<Lane> },
    /// A data frame of this class.
    Data(DataClass),
}

/// Does a link carry lanes beside its control stream? Every primary link
/// does: the direct protocol (`filament-direct/3`) has no one-stream mode,
/// and a build of an older protocol is refused at the handshake
/// (`direct::version_refusal`), never linked. A worker carries data only, on
/// a stream of its own. Pure.
pub fn has_data_lane(primary: bool) -> bool {
    primary
}

/// The one decision of which lane a frame rides. On a link without lanes,
/// everything is control. A message that ends a stream (its close, an exec's
/// exit, a file's end) follows that stream's data on the lane the data went
/// on, because the peer drops a closed stream's pipe and data arriving after
/// its close is lost; so does a message the peer must handle before that end
/// (`ordered_with_a_stream_end`); with no data written it rides the
/// interactive lane, where a session's end goes. Access gossip is background.
/// Every other control message is control. Pure.
pub fn lane_of(frame: Frame<'_>, lanes: bool) -> Lane {
    if !lanes {
        return Lane::Control;
    }
    match frame {
        Frame::Data(DataClass::Interactive) => Lane::Interactive,
        Frame::Data(DataClass::Bulk) => Lane::Bulk,
        Frame::Control { msg_type, wrote_on } => {
            if ends_a_stream(msg_type) || ordered_with_a_stream_end(msg_type) {
                wrote_on.unwrap_or(Lane::Interactive)
            } else if is_gossip(msg_type) {
                Lane::Background
            } else {
                Lane::Control
            }
        }
    }
}

/// Does a control message of `msg_type` end a stream whose data it follows?
pub fn ends_a_stream(msg_type: &str) -> bool {
    matches!(msg_type, "l2-close" | "exec-close" | "pty-close" | "file-end")
}

/// Is a control message of `msg_type` ordered with the end of its stream
/// (it rides that stream's lane)?
pub fn follows_its_stream(msg_type: &str) -> bool {
    ends_a_stream(msg_type) || ordered_with_a_stream_end(msg_type)
}

/// The access gossip message that carries objects which change a decision
/// (a removal, a freeze, a revocation, a cut, a grant: every kind the access
/// store's `changes_decisions` holds true for). It rides the control lane,
/// uncapped: such an object takes effect on the peer as fast as the link
/// allows, never queued behind audit records on the paced background lane.
pub const DECIDING_GOSSIP_TYPE: &str = "obj-gossip-deciding";

/// Is a control message of `msg_type` background access gossip: the
/// anti-entropy listings and the objects that change no decision (the
/// `obj-gossip-*` messages but `DECIDING_GOSSIP_TYPE`)?
fn is_gossip(msg_type: &str) -> bool {
    msg_type.starts_with("obj-gossip-") && msg_type != DECIDING_GOSSIP_TYPE
}

/// Does a control message of `msg_type` have to reach the peer before the end
/// of its stream that is sent after it? The lanes are separate streams, read
/// by separate tasks, so nothing orders a frame on one against a frame on
/// another. A forwarded signal is followed at once by the session's close
/// (Ctrl-C: `exec-signal`, then `l2-close`), and the acceptor ends a tree
/// whose close came with no signal queued by SIGHUP: when the close overtook
/// the signal, a remote `trap ... INT` never ran (exec-gates gateO, "Ctrl-C
/// not forwarded (rc=130 gone=0 trap=no)", about one run in three).
fn ordered_with_a_stream_end(msg_type: &str) -> bool {
    matches!(msg_type, "exec-signal")
}

/// The lanes a link-wide barrier rides, one copy on each: a message that
/// says this end sent everything it will on the path (`path-done`) must
/// follow the data of every lane, not overtake it on the control stream.
/// Each copy names its lane and how many there are (`lane`, `of`), and the
/// receiver acts once it has read them all. A link without lanes sends one,
/// on its one stream. Pure.
pub fn barrier_lanes(msg_type: &str, lanes: bool) -> &'static [Lane] {
    if lanes && msg_type == "path-done" {
        &[Lane::Interactive, Lane::Background, Lane::Bulk]
    } else {
        &[]
    }
}

/// How long a keystroke may wait behind background bytes already sent.
///
/// Priority orders only the bytes still queued: background bytes already on
/// the wire hold the congestion window and the pacer until they are
/// acknowledged, and a keystroke sent then waits for them. So a direct
/// link's background lane never has more than `background_cap` bytes written
/// within one round trip: the link's rate (its congestion window over its
/// round trip) times this wait, at least one datagram (a frame always
/// moves), at most `BACKGROUND_CEILING`. A keystroke then waits at most
/// `BACKGROUND_WAIT` behind gossip (one datagram's worth more on a link
/// slower than a datagram per `BACKGROUND_WAIT`), and its echo is bounded by
/// the round trip plus that wait plus the two ends' handling: the bound the
/// link-latency echo gate (L4) asserts.
pub const BACKGROUND_WAIT: std::time::Duration = std::time::Duration::from_millis(10);
/// The most background bytes one round trip may carry, however fast the link.
pub const BACKGROUND_CEILING: usize = 64 * 1024;
/// The least: one QUIC datagram, so a background frame always moves.
pub const BACKGROUND_FLOOR: usize = 1200;

/// The background bytes one round trip may carry on a link whose congestion
/// window is `cwnd` bytes over a round trip of `rtt` (`BACKGROUND_WAIT`).
/// Pure.
pub fn background_cap(cwnd: u64, rtt: std::time::Duration) -> usize {
    let rtt_us = rtt.as_micros().max(1);
    let wait_us = BACKGROUND_WAIT.as_micros();
    let cap = (u128::from(cwnd) * wait_us / rtt_us).min(BACKGROUND_CEILING as u128) as usize;
    cap.max(BACKGROUND_FLOOR)
}

/// The background bytes written within the last round trip, and how many
/// more may go now. Pure: the caller passes the clock.
#[derive(Debug, Default)]
pub struct BackgroundWindow {
    sent: std::collections::VecDeque<(std::time::Duration, usize)>,
    /// The most bytes ever written within one window (tests read it).
    pub peak: usize,
}

impl BackgroundWindow {
    /// Of `want` bytes, how many may be written at `now` (a monotonic time
    /// since any fixed origin) under `cap` per `window`: `Ok(n)`, n >= 1, and
    /// they are counted as written; or `Err(at)`, the time the oldest write
    /// leaves the window and room opens.
    pub fn take(&mut self, now: std::time::Duration, window: std::time::Duration, cap: usize, want: usize) -> Result<usize, std::time::Duration> {
        while self.sent.front().is_some_and(|(at, _)| *at + window <= now) {
            self.sent.pop_front();
        }
        let in_window: usize = self.sent.iter().map(|(_, n)| n).sum();
        if in_window >= cap {
            let oldest = self.sent.front().map_or(now, |(at, _)| *at);
            return Err(oldest + window);
        }
        let n = want.min(cap - in_window).max(1).min(want.max(1));
        self.sent.push_back((now, n));
        self.peak = self.peak.max(in_window + n);
        Ok(n)
    }
}

/// The share of a WebRTC association's send queue bulk data may hold: half of
/// webrtc-sctp's 128 KiB pending queue. A bulk write that does not fit waits
/// for acknowledgements instead of blocking inside the association's queue,
/// where it held the queue's lock and every control and heartbeat write of
/// every channel waited behind it.
pub const BULK_QUEUE_SHARE: usize = 64 * 1024;

/// The largest data frame a link whose lanes share one association queue
/// carries, sealed: a quarter of the bulk share, so four pipeline within it.
/// A frame nearly the size of the share could go only once the previous was
/// almost acknowledged, one frame per round trip.
pub const BULK_FRAME: usize = BULK_QUEUE_SHARE / 4;

/// May a bulk write of `len` bytes go now, with `buffered` bytes of this
/// channel still unacknowledged? Pure.
pub fn bulk_has_room(buffered: usize, len: usize) -> bool {
    buffered.saturating_add(len) <= BULK_QUEUE_SHARE
}

#[cfg(test)]
fn ctl(msg_type: &str) -> Frame<'_> {
    Frame::Control { msg_type, wrote_on: None }
}

#[cfg(test)]
#[test]
fn each_class_rides_its_own_lane_in_priority_order() {
    assert_eq!(lane_of(Frame::Data(DataClass::Interactive), true), Lane::Interactive);
    assert_eq!(lane_of(Frame::Data(DataClass::Bulk), true), Lane::Bulk);
    assert_eq!(lane_of(ctl("exec-open"), true), Lane::Control);
    assert_eq!(lane_of(ctl("obj-gossip-objs"), true), Lane::Background);
    assert_eq!(lane_of(ctl("obj-gossip-fp"), true), Lane::Background);
    assert_eq!(lane_of(ctl(DECIDING_GOSSIP_TYPE), true), Lane::Control, "an object that changes a decision is never paced");
    let order = [Lane::Control, Lane::Interactive, Lane::Background, Lane::Bulk];
    for w in order.windows(2) {
        assert!(w[0].priority() > w[1].priority(), "{:?} must be sent before {:?}", w[0], w[1]);
    }
    for f in [Frame::Data(DataClass::Interactive), Frame::Data(DataClass::Bulk), ctl("obj-gossip-objs"), ctl("l2-close")] {
        assert_eq!(lane_of(f, false), Lane::Control, "a link without lanes has one stream");
    }
    assert!(bulk_has_room(0, BULK_QUEUE_SHARE));
    assert!(!bulk_has_room(1, BULK_QUEUE_SHARE));
    assert!(!bulk_has_room(BULK_QUEUE_SHARE, 1));
}

/// A stream's end follows its data on the lane the data went on, and with no
/// data written rides the interactive lane.
#[cfg(test)]
#[test]
fn a_close_follows_its_streams_data() {
    for t in ["l2-close", "exec-close", "pty-close", "file-end"] {
        assert_eq!(lane_of(Frame::Control { msg_type: t, wrote_on: Some(Lane::Bulk) }, true), Lane::Bulk, "{t}");
        assert_eq!(lane_of(Frame::Control { msg_type: t, wrote_on: Some(Lane::Interactive) }, true), Lane::Interactive, "{t}");
        assert_eq!(lane_of(ctl(t), true), Lane::Interactive, "{t}");
    }
}

/// A forwarded signal and the close sent right after it ride one lane, so the
/// close can never reach the peer first. On two lanes the acceptor sometimes
/// handled the close with no signal queued and ended the tree with SIGHUP: the
/// remote INT trap never ran (exec-gates gateO, Gate Suite core-a, about one
/// run in three).
#[cfg(test)]
#[test]
fn a_path_done_follows_every_data_lane_and_one_stream_needs_one() {
    let on = barrier_lanes("path-done", true);
    for lane in [Lane::Interactive, Lane::Background, Lane::Bulk] {
        assert!(on.contains(&lane), "path-done does not follow the {} lane", lane.name());
    }
    assert!(!on.contains(&Lane::Control), "the control stream may overtake data");
    assert!(barrier_lanes("path-done", false).is_empty(), "one stream: the ordinary send");
    assert!(barrier_lanes("path-promote", true).is_empty());
}

#[cfg(test)]
#[test]
fn a_forwarded_signal_rides_the_lane_of_the_close_that_follows_it() {
    for wrote_on in [None, Some(Lane::Interactive), Some(Lane::Bulk)] {
        assert_eq!(
            lane_of(Frame::Control { msg_type: "exec-signal", wrote_on }, true),
            lane_of(Frame::Control { msg_type: "l2-close", wrote_on }, true),
            "a signal and its session's close must not ride two independently read streams"
        );
    }
    assert_eq!(lane_of(ctl("exec-signal"), false), Lane::Control, "one stream: one lane");
    assert_eq!(lane_of(ctl("exec-alive"), true), Lane::Control, "a heartbeat is not ordered with an end");
}

/// The cap is the link's rate times `BACKGROUND_WAIT`, within its floor and
/// ceiling; and the window never lets more than the cap be written within
/// one round trip, so a keystroke waits at most the cap over the rate.
#[cfg(test)]
#[test]
fn background_bytes_in_one_round_trip_are_bounded_by_the_links_rate() {
    use std::time::Duration;
    let rtt = Duration::from_millis(100);
    // 14 720 bytes per 100 ms: 1 472 bytes in 10 ms.
    assert_eq!(background_cap(14_720, rtt), 1_472);
    assert_eq!(background_cap(10, rtt), BACKGROUND_FLOOR, "a frame always moves");
    assert_eq!(background_cap(u64::MAX / 2, rtt), BACKGROUND_CEILING);
    let cap = background_cap(14_720, rtt);
    let mut w = BackgroundWindow::default();
    let mut now = Duration::ZERO;
    let mut left = 40_000usize;
    while left > 0 {
        match w.take(now, rtt, cap, left.min(4_096)) {
            Ok(n) => left -= n,
            Err(at) => {
                assert!(at > now);
                now = at;
            }
        }
    }
    assert!(w.peak <= cap, "{} bytes went within one round trip, cap {cap}", w.peak);
    let wait = Duration::from_secs_f64(cap as f64 / (14_720.0 / 0.1));
    assert!(wait <= BACKGROUND_WAIT, "a keystroke behind the cap waits {wait:?}");
}

#[cfg(test)]
#[test]
fn every_primary_link_has_a_data_lane_and_a_worker_none() {
    assert!(has_data_lane(true));
    assert!(!has_data_lane(false), "a worker has one stream");
}
