use std::collections::BTreeMap;

use filament_proto::link_liveness::{LinkLiveness, Liveness, Transition};

use crate::{Device, ReplayRng};

/// Identifies one direction of one established transport incarnation. The
/// fixture assigns generations at establishment, not from presence messages.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Link {
    pub local: Device,
    pub peer: Device,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub link: Link,
    pub nonce: u64,
}

/// This driver feeds production liveness. It owns no liveness thresholds
/// and cannot resolve an ACK against a different generation.
pub struct Driver {
    nonce: ReplayRng,
    links: BTreeMap<Link, LinkLiveness>,
}

impl Driver {
    pub fn new(seed: u64) -> Self {
        Self {
            nonce: ReplayRng::new(seed, 1),
            links: BTreeMap::new(),
        }
    }

    pub fn ready(&mut self, link: Link, now: u64) {
        let mut machine = LinkLiveness::default();
        machine.heartbeat_supported();
        machine.transport_ready(now);
        assert!(self.links.insert(link, machine).is_none());
    }

    pub fn identity(&mut self, link: Link, now: u64) {
        if let Some(machine) = self.links.get_mut(&link) {
            machine.identity_changed(true, now);
        }
    }

    pub fn close(&mut self, link: Link) {
        if let Some(machine) = self.links.get_mut(&link) {
            machine.transport_closed();
        }
    }

    pub fn ack_arrived(&mut self, challenge: Challenge, arrival: u64, now: u64) {
        if let Some(machine) = self.links.get_mut(&challenge.link) {
            machine.record_ack(challenge.nonce, arrival, now);
        }
    }

    pub fn tick(&mut self, now: u64) -> (Vec<Challenge>, Vec<Link>) {
        let mut probes = Vec::new();
        let mut redials = Vec::new();
        for (&link, machine) in &mut self.links {
            if machine.advance(now) == Transition::Redial {
                redials.push(link);
            }
            if machine.probe_due(now) {
                let nonce = self.nonce.draw();
                assert!(machine.try_probe(nonce, now));
                probes.push(Challenge { link, nonce });
            }
        }
        (probes, redials)
    }

    pub fn verdict(&self, link: Link) -> Option<Liveness> {
        self.links.get(&link).map(LinkLiveness::verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Network, Phase, Schedule};

    #[test]
    fn production_matches_model_trace() {
        let rows = include_str!("../../../proofs/link_liveness_vectors.tsv");
        let mut current = "";
        let mut machine = LinkLiveness::default();
        for row in rows.lines().skip(1) {
            let fields: Vec<_> = row.split('\t').collect();
            let [case, at, event, arg, phase, rtt, redial] = fields[..] else {
                panic!("malformed liveness vector: {row}");
            };
            let ms = at.parse::<u64>().unwrap() * 1000;
            if case != current {
                current = case;
                machine = LinkLiveness::default();
                machine.heartbeat_supported();
                machine.transport_ready(ms);
            }
            let transition = match event {
                "probe" => {
                    assert!(machine.try_probe(ms, ms), "{row}");
                    machine.advance(ms)
                }
                "ack" => {
                    let nonce = arg
                        .strip_prefix('x')
                        .map_or_else(|| arg.parse::<u64>().unwrap() * 1000, |_| u64::MAX);
                    machine.record_ack(nonce, ms, ms);
                    machine.advance(ms)
                }
                "prove" => machine.identity_changed(true, ms),
                "close" => {
                    machine.transport_closed();
                    machine.advance(ms)
                }
                "tick" => machine.advance(ms),
                _ => panic!("unknown liveness vector event: {row}"),
            };
            let expected = match phase {
                "proving" => Liveness::Proving,
                "up" => Liveness::Up {
                    rtt_ms: rtt.parse().unwrap(),
                },
                "suspect" => Liveness::Suspect,
                "down" => Liveness::Down,
                _ => panic!("unknown liveness vector state: {row}"),
            };
            assert_eq!(machine.verdict(), expected, "{row}");
            assert_eq!(transition == Transition::Redial, redial == "1", "{row}");
        }
    }

    #[test]
    fn a_late_ack_cannot_keep_a_replacement_online() {
        let seed = 12091;
        let mut d = Driver::new(seed);
        let old = Link {
            local: 1,
            peer: 2,
            generation: 1,
        };
        let new = Link {
            generation: 2,
            ..old
        };
        d.ready(old, 0);
        d.identity(old, 0);
        let (old_probes, _) = d.tick(0);
        d.close(old);
        d.ready(new, 1);
        d.identity(new, 1);
        let (new_probes, _) = d.tick(1);
        d.ack_arrived(old_probes[0], 20, 20);
        d.tick(20);
        assert_eq!(d.verdict(new), Some(Liveness::Proving), "seed {seed}");
        d.ack_arrived(new_probes[0], 21, 21);
        d.tick(21);
        assert_eq!(
            d.verdict(new),
            Some(Liveness::Up { rtt_ms: 20 }),
            "seed {seed}"
        );
        d.close(old);
        assert_eq!(
            d.verdict(new),
            Some(Liveness::Up { rtt_ms: 20 }),
            "seed {seed}"
        );
    }

    #[test]
    fn a_partition_redials_one_peer_without_disturbing_its_sibling() {
        enum Event {
            Tick,
            Partition,
            Probe(Challenge),
            Ack(Challenge),
        }

        let seed = 892;
        let cut = Link {
            local: 1,
            peer: 2,
            generation: 1,
        };
        let held = Link { peer: 3, ..cut };
        let mut d = Driver::new(seed);
        let mut net = Network::new(seed, 10, 30, 0);
        let mut q = Schedule::new(seed, 12_000);
        for link in [cut, held] {
            d.ready(link, 0);
            d.identity(link, 0);
        }
        q.push(1_000, Phase::External, Event::Partition);
        q.push(0, Phase::Dispatch, Event::Tick);
        let mut redials = Vec::new();
        while let Some((now, event)) = q.step() {
            match event {
                Event::Tick => {
                    let (probes, intents) = d.tick(now);
                    redials.extend(intents);
                    for probe in probes {
                        if let Some(at) = net.arrival(now, probe.link.local, probe.link.peer) {
                            q.push(at, Phase::Arrival, Event::Probe(probe));
                        }
                    }
                    q.push(now + 100, Phase::Dispatch, Event::Tick);
                }
                Event::Partition => net.partition(cut.peer, cut.local, true),
                Event::Probe(probe) => {
                    if let Some(at) = net.arrival(now, probe.link.peer, probe.link.local) {
                        q.push(at, Phase::Arrival, Event::Ack(probe));
                    }
                }
                Event::Ack(probe) => d.ack_arrived(probe, now, now),
            }
        }
        assert_eq!(redials, [cut], "seed {seed}");
        assert_eq!(d.verdict(cut), Some(Liveness::Down), "seed {seed}");
        assert!(
            matches!(d.verdict(held), Some(Liveness::Up { .. })),
            "seed {seed}"
        );
    }
}
