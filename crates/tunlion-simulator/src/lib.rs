//! Virtual-time driver for production decision code. No executor, sockets or disk.

use std::collections::{BTreeMap, BTreeSet};

pub mod link;

/// Ordering at a shared tick. Deliver observations before expiring deadlines.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Phase {
    External,
    Arrival,
    Dispatch,
    Deadline,
}

/// A pending event is ordered by virtual tick, phase, then insertion order.
pub struct Schedule<E> {
    seed: u64,
    now: (u64, Phase),
    horizon: u64,
    sequence: u64,
    pending: BTreeMap<(u64, Phase, u64), E>,
}

impl<E> Schedule<E> {
    pub fn new(seed: u64, horizon: u64) -> Self {
        Self {
            seed,
            now: (0, Phase::External),
            horizon,
            sequence: 0,
            pending: BTreeMap::new(),
        }
    }

    pub fn push(&mut self, ms: u64, phase: Phase, event: E) {
        assert!(
            (ms, phase) >= self.now,
            "seed {}: cannot schedule a past event at {ms} {phase:?}; now {:?}",
            self.seed,
            self.now
        );
        if ms <= self.horizon {
            let seq = self.sequence;
            self.sequence = seq.checked_add(1).expect("event ordinal overflow");
            self.pending.insert((ms, phase, seq), event);
        }
    }

    pub fn step(&mut self) -> Option<(u64, E)> {
        let ((ms, phase, _), event) = self.pending.pop_first()?;
        self.now = (ms, phase);
        Some((ms, event))
    }
}

/// SplitMix64 for repeatable test choices. Not for cryptographic use.
pub struct ReplayRng(u64);

impl ReplayRng {
    pub fn new(seed: u64, stream: u64) -> Self {
        Self(seed.rotate_left(17) ^ stream)
    }

    pub fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

pub type Device = u32;

/// A directional delivery schedule. Lost packets consume the same random
/// draws as delivered packets, including across a partition.
pub struct Network {
    rng: ReplayRng,
    blocked: BTreeSet<(Device, Device)>,
    baseline_ms: u64,
    jitter_ms: u64,
    loss_per_mille: u16,
}

impl Network {
    pub fn new(seed: u64, baseline_ms: u64, jitter_ms: u64, loss_per_mille: u16) -> Self {
        assert!(baseline_ms > 0 && jitter_ms < u64::MAX && loss_per_mille <= 1000);
        Self {
            rng: ReplayRng::new(seed, 0),
            blocked: BTreeSet::new(),
            baseline_ms,
            jitter_ms,
            loss_per_mille,
        }
    }

    pub fn partition(&mut self, from: Device, to: Device, partitioned: bool) {
        if partitioned {
            self.blocked.insert((from, to));
        } else {
            self.blocked.remove(&(from, to));
        }
    }

    pub fn arrival(&mut self, now: u64, from: Device, to: Device) -> Option<u64> {
        let drop = self.rng.draw() % 1000 < u64::from(self.loss_per_mille);
        let jitter = self.rng.draw() % (self.jitter_ms + 1);
        if drop || self.blocked.contains(&(from, to)) {
            return None;
        }
        Some(
            now.checked_add(self.baseline_ms)
                .and_then(|ms| ms.checked_add(jitter))
                .expect("network arrival outside virtual clock range"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_tick_dispatches_arrivals_before_deadlines() {
        let mut q = Schedule::new(1, 25);
        q.push(20, Phase::Deadline, "deadline");
        q.push(20, Phase::Arrival, "first");
        q.push(20, Phase::Arrival, "second");
        q.push(26, Phase::External, "outside horizon");
        let trace: Vec<_> = std::iter::from_fn(|| q.step()).collect();
        assert_eq!(trace, [(20, "first"), (20, "second"), (20, "deadline")]);
    }
}
