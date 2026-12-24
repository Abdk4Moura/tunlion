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
//! smoothed RTT shows more queueing delay than the path's base RTT
//! (`allowed_queue`), the window drains to one bandwidth-delay product of the
//! rate the path delivered over the last round trip, and it grows back while
//! the queue stays within the allowance. A path with no queue (a fast or a shallow-buffered
//! path, where loss comes first) never engages it, and CUBIC alone decides,
//! as before. Loss still cuts the window through CUBIC. A delay the drained
//! window does not take away (`unanswered_drain`: an end's own processing, not
//! a queue, or the serialization of full-sized packets on a slow link that
//! the smallest packets' RTT never showed) is the path's real base from then
//! on, and the bound grows back.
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
/// may hold: from the smoothed and the base RTT, and what the path delivered
/// over the last round trip, keep the window or drain it to one
/// bandwidth-delay product (never under `min_window`).
pub(crate) fn queue_verdict(smoothed: Duration, base: Duration, delivered: Delivered, min_window: u64) -> Verdict {
    if smoothed.saturating_sub(base) <= allowed_queue(base) || delivered.elapsed.is_zero() {
        return Verdict::Within;
    }
    let bdp = (u128::from(delivered.acked) * base.as_nanos() / delivered.elapsed.as_nanos()) as u64;
    Verdict::Drain(bdp.max(min_window))
}

/// The queueing delay a drain is judged by: did it answer to the window?
/// A queue the link made itself empties within one round trip of the window
/// draining to one bandwidth-delay product (it sent less than the path
/// delivers), so within two of the round trips it was draining from, the RTT
/// is back within its allowance. A delay that stays is not the link's queue
/// (an end's own processing, on a loaded host or a loopback): the lowest RTT
/// the link saw with its window drained is that path's real base, and the
/// result says so. None: still draining, or the drain answered.
pub(crate) fn unanswered_drain(drained_for: Duration, drain_rtt: Duration, min_while_drained: Option<Duration>) -> Option<Duration> {
    if drained_for < 2 * drain_rtt {
        return None;
    }
    min_while_drained
}

/// A drain under way: when it began, the RTT it drained from, and the lowest
/// RTT sample of a packet sent since.
#[derive(Clone, Copy, Debug)]
struct Draining {
    since: Instant,
    from_rtt: Duration,
    min_sample: Option<Duration>,
}

pub(crate) struct QueueBounded {
    cubic: Box<dyn Controller>,
    /// The window the queue allows; None while it bounds nothing.
    bound: Option<u64>,
    /// The last verdict was `Within`: the bound may grow.
    growing: bool,
    /// The round trip being measured: its first acknowledgement, and what
    /// was delivered since.
    round_start: Option<Instant>,
    round: Delivered,
    /// The last whole round trip's delivery.
    delivered: Delivered,
    /// The path's RTT as of the last acknowledgement (quinn's, per path).
    rtt: Option<RttEstimator>,
    mtu: u16,
    /// The drain under way, until the RTT answers it.
    draining: Option<Draining>,
    /// The base RTT a drain that went unanswered measured
    /// (`unanswered_drain`); quinn's lowest sample until then.
    learned_base: Option<Duration>,
    /// How many times the queue was over its allowance and the window
    /// drained (`Verdict::Drain`).
    pub(crate) drains: u64,
}

impl QueueBounded {
    fn new(cubic: Box<dyn Controller>, mtu: u16) -> Self {
        Self {
            cubic,
            bound: None,
            growing: false,
            round_start: None,
            round: Delivered::default(),
            delivered: Delivered::default(),
            rtt: None,
            mtu,
            draining: None,
            learned_base: None,
            drains: 0,
        }
    }

    /// The path's base RTT: quinn's lowest sample, or what an unanswered
    /// drain measured, whichever is higher.
    fn base(&self, rtt: &RttEstimator) -> Duration {
        self.learned_base.map_or(rtt.min(), |b| b.max(rtt.min()))
    }

    fn min_window(&self) -> u64 {
        2 * u64::from(self.mtu)
    }

    /// The bound holds the window below CUBIC's.
    fn binding(&self) -> bool {
        self.bound.is_some_and(|b| b < self.cubic.window())
    }

    /// A bound at or above CUBIC's window bounds nothing: drop it, so a path
    /// whose queue cleared is CUBIC's alone again.
    fn release_if_loose(&mut self) {
        if self.bound.is_some_and(|b| b >= self.cubic.window()) {
            self.bound = None;
        }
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
}

impl Controller for QueueBounded {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.cubic.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {
        let binding = self.binding();
        // While the bound holds the window, CUBIC is not what limits the
        // sender: it must not grow as if it were (it would come back far
        // above the path once the bound lets go).
        self.cubic.on_ack(now, sent, bytes, app_limited || binding, rtt);
        self.rtt = Some(*rtt);
        match self.round_start {
            None => self.round_start = Some(now),
            Some(start) if now > start => {
                self.round.acked += bytes;
                self.round.elapsed = now - start;
            }
            Some(_) => {}
        }
        if let Some(d) = self.draining.as_mut().filter(|d| sent >= d.since) {
            let sample = now.saturating_duration_since(sent);
            d.min_sample = Some(d.min_sample.map_or(sample, |m| m.min(sample)));
        }
        if let Some(b) = self.bound.as_mut().filter(|_| self.growing && binding && !app_limited) {
            *b += bytes / GROWTH_DIVISOR;
        }
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest_packet_num_acked: Option<u64>) {
        self.cubic.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        let Some(rtt) = self.rtt else { return };
        match (queue_verdict(rtt.conservative(), self.base(&rtt), self.delivery(), self.min_window()), self.draining) {
            (Verdict::Within, _) => {
                self.growing = true;
                self.draining = None;
            }
            (Verdict::Drain(window), None) => {
                self.bound = Some(window);
                self.growing = false;
                self.draining = Some(Draining { since: now, from_rtt: rtt.conservative(), min_sample: None });
                self.drains += 1;
            }
            // Draining: one drain at a time, so a delay the window does not
            // make never drains it again and again towards nothing.
            (Verdict::Drain(_), Some(d)) => {
                // Unanswered: judge by the base it measured from now on, and
                // let the bound grow back from where it is (CUBIC's window,
                // held while bounded, would come back as one burst).
                if let Some(base) = unanswered_drain(now.saturating_duration_since(d.since), d.from_rtt, d.min_sample) {
                    self.learned_base = Some(base);
                    self.draining = None;
                    self.growing = true;
                }
            }
        }
        self.release_if_loose();
        if self.round.elapsed >= rtt.get() {
            self.delivered = self.round;
            self.round = Delivered::default();
            self.round_start = None;
        }
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, is_persistent_congestion: bool, lost_bytes: u64) {
        self.cubic.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        self.release_if_loose();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.cubic.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let cubic = self.cubic.window();
        self.bound.map_or(cubic, |b| b.min(cubic))
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = self.cubic.metrics();
        m.congestion_window = self.window();
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self { cubic: self.cubic.clone_box(), ..*self })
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
        // 200 ms base, 390 ms smoothed: 190 ms of queue, under one base RTT.
        assert_eq!(queue_verdict(MS(390), MS(200), delivered(125_000, 1_000), 2_400), Verdict::Within);
    }

    #[test]
    fn a_queue_over_one_base_rtt_drains_to_one_bdp_of_the_delivered_rate() {
        // 125 kB/s delivered, 200 ms base: one BDP is 25 kB, whatever the queue.
        assert_eq!(queue_verdict(MS(410), MS(200), delivered(125_000, 1_000), 2_400), Verdict::Drain(25_000));
        assert_eq!(queue_verdict(MS(8_200), MS(200), delivered(125_000, 1_000), 2_400), Verdict::Drain(25_000));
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
        // Drained from 300 ms: within 600 ms a queue of the link's own is gone.
        assert_eq!(unanswered_drain(MS(599), MS(300), Some(MS(280))), None);
        assert_eq!(unanswered_drain(MS(600), MS(300), Some(MS(280))), Some(MS(280)));
        assert_eq!(unanswered_drain(MS(900), MS(300), None), None);
    }

    #[test]
    fn no_delivery_yet_is_no_verdict() {
        assert_eq!(queue_verdict(MS(2_000), MS(200), Delivered::default(), 2_400), Verdict::Within);
    }
}
