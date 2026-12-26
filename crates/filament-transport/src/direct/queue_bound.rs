//! The link's congestion window: CUBIC's, bounded by the queue it makes.
//!
//! A link carries its own bulk and its own control (liveness probes, an
//! exec's open, a keystroke's echo) through the same bottleneck. quinn sends
//! control ahead of bulk, but only ahead of what it has not yet sent: whatever
//! the window already put in flight sits in the bottleneck's queue ahead of the
//! next control message. CUBIC backs off only on loss, so behind a deep queue
//! (a home router, the slow-link gate's 8 s tbf) it grows the window until the
//! queue is full, and every control message then waits the whole queue: 8.1 s
//! on a 100 ms path, measured (`control_does_not_wait_behind_the_links_own_bulk_in_a_deep_queue`).
//!
//! The bound keeps the link's own standing queue near one round trip: when the
//! lowest RTT over the last base RTT (`RecentMin`) shows more queueing delay
//! than the path's base RTT (`allowed_queue`), the window drains to one bandwidth-delay product of the
//! rate the path delivered over the last round trip, and it grows back while
//! the queue stays within the allowance. A path with no queue (a fast or a shallow-buffered
//! path, where loss comes first) never engages it, and CUBIC alone decides,
//! as before. Loss still cuts the window through CUBIC. A delay the drained
//! window does not take away (`unanswered_drain`: an end's own processing, not
//! a queue, or the serialization of full-sized packets on a slow link that
//! the smallest packets' RTT never showed) is the path's real base from then
//! on, and the bound grows back.
//!
//! The signal is a windowed minimum, never one sample or the smoothed RTT: a
//! standing queue delays every packet, so it raises the lowest RTT of a window,
//! while jitter delays only some, so it raises the variance and the mean and
//! leaves the minimum. Judged by the smoothed RTT, the gate's +-30 ms legs read
//! as queue and the window sat at about 30 KB on an empty 1 Mbit/s path. The
//! base is likewise the lowest sample of a window (`BaseRtt`), not of the
//! connection's life: a path whose RTT rose (the handshake crossed an idle
//! path in 0.6 ms, the transfer a 200 ms one) is judged by the RTT it has.
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics, Cubic, CubicConfig};
use quinn_proto::RttEstimator;


/// The queueing delay below which a sample is the receiver's ACK delay
/// (quinn's default `max_ack_delay`), not queue.
const ACK_DELAY_FLOOR: Duration = Duration::from_millis(25);

/// How far the bound grows per byte acknowledged while the queue is within
/// its allowance: a quarter, so about a quarter of the window per round trip.
const GROWTH_DIVISOR: u64 = 4;

/// The lowest RTT sample over a sliding window: a monotonic queue, each
/// sample kept only while no later one is lower.
#[derive(Clone, Debug, Default)]
pub(crate) struct RecentMin {
    samples: VecDeque<(Instant, Duration)>,
}

impl RecentMin {
    pub(crate) fn push(&mut self, now: Instant, sample: Duration) {
        while self.samples.back().is_some_and(|(_, s)| *s >= sample) {
            self.samples.pop_back();
        }
        self.samples.push_back((now, sample));
    }

    /// The lowest sample taken within `window` of `now`.
    pub(crate) fn min(&mut self, now: Instant, window: Duration) -> Option<Duration> {
        while self.samples.front().is_some_and(|(at, _)| now.saturating_duration_since(*at) > window) {
            self.samples.pop_front();
        }
        self.samples.front().map(|(_, s)| *s)
    }
}

/// The path's base RTT: the lowest sample, until a drain the RTT did not
/// answer (`unanswered_drain`) shows the path is slower than that now (it got
/// longer, or the sample came from before it was slow). Never a time window:
/// a drain leaves part of the allowance standing, so samples at the base do
/// not come back, and a base that expired would rise by the queue left.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BaseRtt {
    value: Option<Duration>,
}

impl BaseRtt {
    pub(crate) fn note(&mut self, sample: Duration) {
        if self.value.is_none_or(|v| sample < v) {
            self.value = Some(sample);
        }
    }

    fn set(&mut self, base: Duration) {
        self.value = Some(base);
    }

    pub(crate) fn get(&self) -> Option<Duration> {
        self.value
    }
}

/// What the path delivered over (about) one round trip: the bytes
/// acknowledged after the round's first acknowledgement, and the time since it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Delivered {
    pub(crate) acked: u64,
    pub(crate) elapsed: Duration,
}

/// What the bound does after a batch of acknowledgements.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Verdict {
    /// The queue is within its allowance: the bound, if any, may grow.
    Within,
    /// The queue is over its allowance: the window drains to this many bytes,
    /// one bandwidth-delay product of the delivered rate.
    Drain(u64),
}

/// The queueing delay a link may keep standing at its bottleneck: one base
/// RTT (a standing queue near one bandwidth-delay product), never less than
/// a delayed ACK adds without any queue.
pub(crate) fn allowed_queue(base: Duration) -> Duration {
    base.max(ACK_DELAY_FLOOR)
}

/// THE decision of how much of the bottleneck's queue the link's own traffic
/// may hold: from the lowest RTT over the last base RTT (`recent_min`, what a
/// standing queue raises and jitter does not), the base RTT, and what the path
/// delivered over the last round trip, keep the window or drain it to one
/// bandwidth-delay product (never under `min_window`).
pub(crate) fn queue_verdict(recent_min: Duration, base: Duration, delivered: Delivered, min_window: u64) -> Verdict {
    if recent_min.saturating_sub(base) <= allowed_queue(base) || delivered.elapsed.is_zero() {
        return Verdict::Within;
    }
    let bdp = (u128::from(delivered.acked) * base.as_nanos() / delivered.elapsed.as_nanos()) as u64;
    Verdict::Drain((bdp + bdp / 2).max(min_window))
}

/// Did a drain answer to the window? The window drained below what was in
/// flight, so the link sends again only once the bytes it had in the queue
/// have left it: a packet sent since the drain meets the queue the link made
/// already gone. If even the lowest RTT of those packets shows more queueing
/// delay than the base allows, the delay is not the link's queue (an end's
/// own processing on a loaded host or a loopback, a path whose RTT rose since
/// the base was measured, or the serialization of full-sized packets on a slow
/// link that the smallest packets' RTT never showed): that RTT is the path's
/// real base, and the result says so. None: no such packet acknowledged yet,
/// or the drain answered.
pub(crate) fn unanswered_drain(base: Duration, min_since_drain: Option<Duration>) -> Option<Duration> {
    min_since_drain.filter(|m| m.saturating_sub(base) > allowed_queue(base))
}

/// A drain under way: when it began, the window it drained from, and the
/// lowest RTT sample of a packet sent since.
#[derive(Clone, Copy, Debug)]
struct Draining {
    since: Instant,
    from_window: u64,
    min_sample: Option<Duration>,
}

/// The controller: CUBIC, and the queue measurement and bound beside it.
///
/// quinn keeps a copy of the controller from before a loss cut and puts it
/// back when the loss proves to be reordering (the fork's undo), comparing
/// the two copies' windows. So the window is each copy's own: CUBIC and the
/// bound (`Window`), and a loss while the bound holds the window cuts the
/// bound, which is the window then (CUBIC's cut would not show in it, so the
/// fork could neither see the cut nor undo it: measured, one spurious loss at
/// a drained start left CUBIC cut and growing linearly for five seconds).
/// What the link has learned of its path (`Queue`) is shared by every copy:
/// an undo puts back the window, not a stale base or drain.
pub(crate) struct QueueBounded {
    cubic: Box<dyn Controller>,
    window: Window,
    queue: Arc<std::sync::Mutex<Queue>>,
}

/// The bound on CUBIC's window.
#[derive(Clone, Copy, Debug, Default)]
struct Window {
    /// The window the queue allows; None while it bounds nothing.
    bound: Option<u64>,
    /// The last verdict was `Within`: the bound may grow.
    growing: bool,
    /// When the window was last cut for a loss (the bound's cut or
    /// CUBIC's): a loss of a packet sent before it is part of that loss.
    recovery: Option<Instant>,
}

/// CUBIC's loss response (its beta), for a loss while the bound is the window.
const LOSS_BETA_NUM: u64 = 7;
const LOSS_BETA_DEN: u64 = 10;

impl Window {
    /// The bound holds the window below CUBIC's (`cubic`).
    fn binding(&self, cubic: u64) -> bool {
        self.bound.is_some_and(|b| b < cubic)
    }

    /// A bound at or above CUBIC's window bounds nothing: drop it, so a path
    /// whose queue cleared is CUBIC's alone again.
    fn release_if_loose(&mut self, cubic: u64) {
        if self.bound.is_some_and(|b| b >= cubic) {
            self.bound = None;
        }
    }

    fn get(&self, cubic: u64) -> u64 {
        self.bound.map_or(cubic, |b| b.min(cubic))
    }
}

struct Queue {
    /// The round trip being measured: its first acknowledgement, and what
    /// was delivered since.
    round_start: Option<Instant>,
    round: Delivered,
    /// The last whole round trip's delivery.
    delivered: Delivered,
    /// The path's smoothed RTT as of the last acknowledgement (quinn's, per
    /// path): a round trip's length.
    srtt: Option<Duration>,
    /// Every acknowledged packet's RTT sample, over the recent window and as
    /// the base.
    recent: RecentMin,
    base: BaseRtt,
    mtu: u16,
    /// The drain under way, until the RTT answers it.
    draining: Option<Draining>,
    /// How many times the queue was over its allowance and the window
    /// drained (`Verdict::Drain`).
    drains: u64,
}

impl Queue {
    fn min_window(&self) -> u64 {
        2 * u64::from(self.mtu)
    }

    /// The delivery to judge by: the last whole round trip, or the one under
    /// way before any has finished.
    fn delivery(&self) -> Delivered {
        if self.delivered.elapsed.is_zero() {
            self.round
        } else {
            self.delivered
        }
    }

    /// `limited`: the bound held the window and the sender had more to send.
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, limited: bool, srtt: Duration, w: &mut Window) {
        self.srtt = Some(srtt);
        let sample = now.saturating_duration_since(sent);
        self.recent.push(now, sample);
        self.base.note(sample);
        match self.round_start {
            None => self.round_start = Some(now),
            Some(start) if now > start => {
                self.round.acked += bytes;
                self.round.elapsed = now - start;
            }
            Some(_) => {}
        }
        if let Some(d) = self.draining.as_mut().filter(|d| sent >= d.since) {
            d.min_sample = Some(d.min_sample.map_or(sample, |m| m.min(sample)));
        }
        if let Some(b) = w.bound.as_mut().filter(|_| w.growing && limited) {
            *b += bytes / GROWTH_DIVISOR;
        }
    }

    fn on_end_acks(&mut self, now: Instant, cubic: u64, w: &mut Window) {
        let (Some(srtt), Some(base)) = (self.srtt, self.base.get()) else { return };
        // The window: one base RTT, so a standing queue shows within a
        // round trip and a window holds many samples of a jittery one.
        let Some(recent) = self.recent.min(now, allowed_queue(base)) else { return };
        match (queue_verdict(recent, base, self.delivery(), self.min_window()), self.draining) {
            (Verdict::Within, _) => {
                w.growing = true;
                self.draining = None;
            }
            (Verdict::Drain(window), None) => {
                let from_window = w.get(cubic);
                w.bound = Some(window);
                w.growing = false;
                self.draining = Some(Draining { since: now, from_window, min_sample: None });
                self.drains += 1;
            }
            // Draining: one drain at a time, so a delay the window does not
            // make never drains it again and again towards nothing.
            (Verdict::Drain(_), Some(d)) => {
                // Unanswered: the drain was judged by a base the path does
                // not have. Judge by the one it measured from now on, and
                // give back the window it drained from (not CUBIC's, held
                // while bounded, which would come back as one burst).
                if let Some(base) = unanswered_drain(base, d.min_sample) {
                    self.base.set(base);
                    w.bound = Some(d.from_window);
                    self.draining = None;
                    w.growing = true;
                }
            }
        }
        w.release_if_loose(cubic);
        if self.round.elapsed >= srtt {
            self.delivered = self.round;
            self.round = Delivered::default();
            self.round_start = None;
        }
    }
}

impl QueueBounded {
    fn new(cubic: Box<dyn Controller>, mtu: u16) -> Self {
        let queue = Queue {
            round_start: None,
            round: Delivered::default(),
            delivered: Delivered::default(),
            srtt: None,
            recent: RecentMin::default(),
            base: BaseRtt::default(),
            mtu,
            draining: None,
            drains: 0,
        };
        Self { cubic, window: Window::default(), queue: Arc::new(std::sync::Mutex::new(queue)) }
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, Queue> {
        // A panic while holding it left the measurement as it was; keep it.
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many times the window drained.
    #[cfg(test)]
    pub(crate) fn drains(&self) -> u64 {
        self.queue().drains
    }
}

impl Controller for QueueBounded {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.cubic.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {
        let binding = self.window.binding(self.cubic.window());
        // While the bound holds the window, CUBIC is not what limits the
        // sender: it must not grow as if it were (it would come back far
        // above the path once the bound lets go).
        self.cubic.on_ack(now, sent, bytes, app_limited || binding, rtt);
        let mut w = self.window;
        self.queue().on_ack(now, sent, bytes, binding && !app_limited, rtt.get(), &mut w);
        self.window = w;
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest_packet_num_acked: Option<u64>) {
        self.cubic.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        let cubic = self.cubic.window();
        let mut w = self.window;
        self.queue().on_end_acks(now, cubic, &mut w);
        self.window = w;
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, is_persistent_congestion: bool, lost_bytes: u64) {
        // While the bound is the window, the loss cuts the bound: that is
        // the window the loss answers, and the cut shows in it. CUBIC, held
        // while bounded, is not what sent too much.
        let cubic = self.cubic.window();
        let min_window = self.queue().min_window();
        if let Some(b) = self.window.bound.as_mut().filter(|b| **b < cubic && !is_persistent_congestion) {
            // One response per recovery, as CUBIC's (RFC 9002 7.3.2): a
            // packet sent before the last cut was in the flight that cut
            // answered.
            if self.window.recovery.is_some_and(|r| sent <= r) {
                return;
            }
            *b = (*b * LOSS_BETA_NUM / LOSS_BETA_DEN).max(min_window);
            self.window.recovery = Some(now);
            return;
        }
        self.cubic.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        let after = self.cubic.window();
        if after < cubic {
            self.window.recovery = Some(now);
        }
        self.window.release_if_loose(after);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.queue().mtu = new_mtu;
        self.cubic.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.window.get(self.cubic.window())
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = self.cubic.metrics();
        m.congestion_window = self.window();
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self { cubic: self.cubic.clone_box(), window: self.window, queue: self.queue.clone() })
    }

    fn initial_window(&self) -> u64 {
        self.cubic.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// Builds [`QueueBounded`] over CUBIC.
#[derive(Default)]
pub(crate) struct QueueBoundedConfig {
    cubic: Arc<CubicConfig>,
}

impl ControllerFactory for QueueBoundedConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(QueueBounded::new(Box::new(Cubic::new(self.cubic.clone(), now, current_mtu)), current_mtu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn delivered(acked: u64, ms: u64) -> Delivered {
        Delivered { acked, elapsed: MS(ms) }
    }

    #[test]
    fn a_queue_within_one_base_rtt_keeps_the_window() {
        // 200 ms base, 390 ms lowest of late: 190 ms of queue, under one base RTT.
        assert_eq!(queue_verdict(MS(390), MS(200), delivered(125_000, 1_000), 2_400), Verdict::Within);
    }

    #[test]
    fn a_queue_over_one_base_rtt_drains_to_one_bdp_of_the_delivered_rate() {
        // 125 kB/s delivered, 200 ms base: one BDP is 25 kB, and the drain
        // leaves half the allowance (37.5 kB), whatever the queue was.
        assert_eq!(queue_verdict(MS(410), MS(200), delivered(125_000, 1_000), 2_400), Verdict::Drain(37_500));
        assert_eq!(queue_verdict(MS(8_200), MS(200), delivered(125_000, 1_000), 2_400), Verdict::Drain(37_500));
    }

    #[test]
    fn a_short_path_tolerates_an_acks_delay() {
        // 1 ms base: up to the ACK delay floor is not queue.
        assert_eq!(queue_verdict(MS(26), MS(1), delivered(1_000_000, 10), 2_400), Verdict::Within);
        assert!(matches!(queue_verdict(MS(27), MS(1), delivered(1_000_000, 10), 2_400), Verdict::Drain(_)));
    }

    #[test]
    fn a_drain_never_goes_under_the_minimum_window() {
        assert_eq!(queue_verdict(MS(2_000), MS(300), delivered(100, 1_000), 2_400), Verdict::Drain(2_400));
    }

    #[test]
    fn a_drain_the_rtt_does_not_answer_names_the_real_base() {
        // A 200 ms base allows 200 ms of queue: a packet sent after the drain
        // that took 380 ms answered it; one that took 410 ms did not.
        assert_eq!(unanswered_drain(MS(200), Some(MS(380))), None);
        assert_eq!(unanswered_drain(MS(200), Some(MS(410))), Some(MS(410)));
        assert_eq!(unanswered_drain(MS(200), None), None);
        // A base from the handshake, before the path was slow: 0.5 ms.
        assert_eq!(unanswered_drain(Duration::from_micros(500), Some(MS(205))), Some(MS(205)));
    }

    #[test]
    fn jitter_leaves_the_recent_minimum_and_a_standing_queue_raises_it() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + MS(ms);
        // 200 ms +- 60 ms of jitter, a sample every 10 ms: the mean and the
        // spread move, the lowest of any 200 ms stays near the bottom.
        let mut jitter = RecentMin::default();
        for i in 0..200u64 {
            jitter.push(at(i * 10), MS(140 + (i * 37) % 120));
            if i >= 20 {
                let low = jitter.min(at(i * 10), MS(200)).expect("a sample");
                assert!(low <= MS(160), "jitter alone raised the recent minimum to {low:?} at sample {i}");
            }
        }
        // The same path with 300 ms standing in its queue: every sample is late.
        let mut queued = RecentMin::default();
        for i in 0..200u64 {
            queued.push(at(i * 10), MS(440 + (i * 37) % 120));
        }
        let low = queued.min(at(1_990), MS(200)).expect("a sample");
        assert!(low >= MS(440), "{low:?}");
        assert!(matches!(queue_verdict(low, MS(140), delivered(125_000, 1_000), 2_400), Verdict::Drain(_)));
    }

    #[test]
    fn the_base_is_the_lowest_sample_until_a_drain_names_another() {
        let mut base = BaseRtt::default();
        base.note(Duration::from_micros(600));
        base.note(MS(200));
        assert_eq!(base.get(), Some(Duration::from_micros(600)));
        base.set(MS(205));
        base.note(MS(210));
        assert_eq!(base.get(), Some(MS(205)));
        base.note(MS(190));
        assert_eq!(base.get(), Some(MS(190)));
    }

    /// One loss response per recovery, as CUBIC's (RFC 9002 7.3.2): while
    /// the bound is the window, a loss of a packet sent before the bound's
    /// last cut belongs to the loss that cut it and cuts nothing more. A
    /// second cut for it replaced the copy quinn keeps to undo the first,
    /// and when the losses proved to be reordering the first cut stood
    /// (relay::throughput_tests, the reordering legs: 6 cuts, 5 undone).
    #[test]
    fn a_loss_sent_before_the_bounds_last_cut_cuts_nothing_more() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + MS(ms);
        let mut c = QueueBounded::new(Box::new(Cubic::new(Arc::new(CubicConfig::default()), t0, 1200)), 1200);
        c.window.bound = Some(10_000);
        assert!(c.window.binding(c.cubic.window()), "the bound is the window");
        // Two packets of one flight, sent 5 and 6 ms in, declared lost apart.
        c.on_congestion_event(at(300), at(5), false, 1200);
        assert_eq!(c.window(), 7_000, "the first loss cuts the bound");
        c.on_congestion_event(at(320), at(6), false, 1200);
        assert_eq!(c.window(), 7_000, "a loss sent before that cut is part of it");
        // A packet sent after the cut, lost: a new loss, a new cut.
        c.on_congestion_event(at(600), at(310), false, 1200);
        assert_eq!(c.window(), 4_900);
    }

    #[test]
    fn no_delivery_yet_is_no_verdict() {
        assert_eq!(queue_verdict(MS(2_000), MS(200), Delivered::default(), 2_400), Verdict::Within);
    }
}
