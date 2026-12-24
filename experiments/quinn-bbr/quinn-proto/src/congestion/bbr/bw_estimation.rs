use std::fmt::{Debug, Display, Formatter};

use super::min_max::MinMax;
use crate::{Duration, Instant};

/// The delivery state a packet carried when it was sent, keyed by its send
/// time (the controller hears only that, on ack).
#[derive(Clone, Copy, Debug)]
struct SendSnapshot {
    sent: Instant,
    delivered: u64,
    delivered_time: Instant,
    first_sent: Instant,
}

/// Delivery-rate estimation (draft-cheng-iccrg-delivery-rate-estimation):
/// each acked packet yields one sample, the data delivered between its send
/// and its ack over the longer of the send and ack intervals, measured from
/// the state stamped on it when it was sent. The previous estimator took the
/// rate between consecutive ACK events and between the two most recent sends,
/// neither tied to the acked packet: bunched ACKs and back-to-back sends gave
/// rates far above the path's, and the max filter kept them.
#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    total_acked: u64,
    delivered: u64,
    delivered_time: Option<Instant>,
    first_sent_time: Option<Instant>,
    in_flight: std::collections::VecDeque<SendSnapshot>,
    max_filter: MinMax,
    acked_at_last_window: u64,
}

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, now: Instant, _bytes: u64) {
        // Nothing in flight: the next interval starts now.
        if self.in_flight.is_empty() {
            self.first_sent_time = Some(now);
            self.delivered_time = Some(now);
        }
        self.in_flight.push_back(SendSnapshot {
            sent: now,
            delivered: self.delivered,
            delivered_time: self.delivered_time.unwrap_or(now),
            first_sent: self.first_sent_time.unwrap_or(now),
        });
    }

    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        round: u64,
        app_limited: bool,
    ) {
        self.total_acked += bytes;
        self.delivered += bytes;
        self.delivered_time = Some(now);
        // Packets sent before this one are acked or lost by now.
        while self.in_flight.front().is_some_and(|s| s.sent < sent) {
            self.in_flight.pop_front();
        }
        let Some(snap) = self.in_flight.front().copied().filter(|s| s.sent == sent) else {
            return;
        };
        if self.in_flight.iter().filter(|s| s.sent == sent).count() == 1 {
            self.in_flight.pop_front();
        }
        self.first_sent_time = Some(sent);
        let send_elapsed = sent.saturating_duration_since(snap.first_sent);
        let ack_elapsed = now.saturating_duration_since(snap.delivered_time);
        let interval = send_elapsed.max(ack_elapsed);
        let Some(bandwidth) = Self::bw_from_delta(self.delivered - snap.delivered, interval) else {
            return;
        };
        if !app_limited || bandwidth > self.max_filter.get() {
            self.max_filter.update_max(round, bandwidth);
        }
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    pub(crate) fn end_acks(&mut self, _current_round: u64, _app_limited: bool) {
        self.acked_at_last_window = self.total_acked;
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let window_duration_ns = delta.as_nanos();
        if window_duration_ns == 0 {
            return None;
        }
        let b_ns = bytes * 1_000_000_000;
        let bytes_per_second = b_ns / (window_duration_ns as u64);
        Some(bytes_per_second)
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}
