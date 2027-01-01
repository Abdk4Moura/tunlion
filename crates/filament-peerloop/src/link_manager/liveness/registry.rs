use std::collections::BTreeMap;

use filament_transport::net::{SourceId, Transport};

use super::{LinkLiveness, Liveness, Transition};

type Generation = (u64, Option<SourceId>);

/// One link's liveness state and the clock pair at its last observation: the
/// logical time the loop observed it at, and the real clock then. A query at
/// real time `now` evaluates the pure verdict at the same elapsed offset, so a
/// process frozen past the ACK windows reads stale without waiting for the next
/// observation pass, while tests that drive synthetic times keep working.
struct Entry {
    generation: Generation,
    state: LinkLiveness,
    logical_now: u64,
    real_now: u64,
    /// This generation's transport ending was reported as its retire edge.
    ended: bool,
    /// When (the loop's clock, as `logical_now`) this generation last became
    /// able to deliver (its start, or the end of an ICE restart): the
    /// session channel's silence is counted from no earlier than this.
    carrying_since: Option<u64>,
    /// This generation was given up because its session channel went
    /// silent while the heartbeat lane still answered.
    silent: bool,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            generation: (0, None),
            state: LinkLiveness::default(),
            logical_now: 0,
            real_now: filament_transport::clock::now_ms(),
            ended: false,
            carrying_since: None,
            silent: false,
        }
    }
}

impl Entry {
    fn effective_now(&self) -> u64 {
        self.logical_now.saturating_add(
            filament_transport::clock::now_ms().saturating_sub(self.real_now),
        )
    }
}

/// A recovery request is scoped to the transport generation that lost ACKs.
/// Check it again before starting delayed work, including any fallback.
#[derive(Debug, PartialEq, Eq)]
pub struct RedialIntent {
    pid: String,
    generation: Generation,
}

impl RedialIntent {
    pub(crate) fn pid(&self) -> &str {
        &self.pid
    }
}

#[derive(Default)]
pub(crate) struct Registry {
    links: BTreeMap<String, Entry>,
    /// The verdict last said aloud for each link, so a change is said once.
    told: BTreeMap<String, (Generation, &'static str)>,
}

impl Registry {
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&String, &mut Generation, &mut LinkLiveness) -> bool) {
        self.links.retain(|pid, entry| keep(pid, &mut entry.generation, &mut entry.state));
        let links = &self.links;
        self.told.retain(|pid, _| links.contains_key(pid));
    }

    /// Record that `pid`'s verdict is now `kind`; the kind it was last said
    /// to be, when that differs (None the first time too, as `Proving`).
    pub(crate) fn tell(&mut self, pid: &str, generation_of: Option<Generation>, kind: &'static str) -> Option<&'static str> {
        let generation = generation_of.or_else(|| self.links.get(pid).map(|e| e.generation))?;
        let prev = self.told.insert(pid.to_owned(), (generation, kind));
        match prev {
            Some((g, k)) if g == generation && k == kind => None,
            Some((g, k)) if g == generation => Some(k),
            _ => Some("new"),
        }
    }

    pub(crate) fn observe(
        &mut self,
        pid: &str,
        transport_id: u64,
        transport: &dyn Transport,
        verified: bool,
        now_ms: u64,
    ) -> Option<RedialIntent> {
        let current = (transport_id, transport.source_id());
        let entry = self.links.entry(pid.to_owned()).or_default();
        if entry.generation != current {
            entry.generation = current;
            entry.state = LinkLiveness::default();
            entry.ended = false;
            entry.carrying_since = None;
            entry.silent = false;
        }
        entry.logical_now = now_ms;
        entry.real_now = filament_transport::clock::now_ms();
        if transport.is_gathering() {
            entry.carrying_since = Some(now_ms);
        }
        let carrying_since = *entry.carrying_since.get_or_insert(now_ms);
        if !entry.silent && carries(transport) && session_channel_silent(transport, now_ms, carrying_since) {
            entry.silent = true;
        }
        if !carries(transport) || entry.silent {
            entry.state.transport_closed();
            // The transport ending is this generation's retire edge, at once
            // and once: nothing can cross the link again, so the redial
            // intent retires it (`redial_for_verdict` at Down, where
            // `down_retires_link` holds because the transport ended) instead
            // of leaving it to a replacement proving the device or to the
            // upkeep sweep.
            let edge = !std::mem::replace(&mut entry.ended, true) && !crate::test_hooks::disable_end_retire();
            return edge.then(|| RedialIntent {
                pid: pid.to_owned(),
                generation: current,
            });
        }
        let state = &mut entry.state;
        if transport.is_gathering() {
            // Restart in flight on this generation: ack-age deadlines must
            // not retire a transport that is still being rebuilt (gathering
            // can stall well past Down). Hold at Dialing; no ack can land
            // and no probe is owed until gathering completes.
            state.transport_restarting();
            return None;
        }
        state.transport_ready(now_ms);
        if transport.heartbeat_ready() {
            state.heartbeat_supported();
        }
        // ACKs can queue since the last pass. Record them before advancing
        // deadlines; an ACK that arrived in time must not trigger a retry.
        // The carrier queue is bounded; don't service an unbounded stream of
        // invalid input ahead of another link's timer.
        for _ in 0..8 {
            let Some(ack) = transport.take_heartbeat_ack() else {
                break;
            };
            state.record_ack(ack.nonce, ack.received_ms, now_ms);
        }
        if let Some(at) = transport.data_received_at_ms() {
            state.data_received(at, now_ms);
        }
        let edge = state.identity_changed(verified, now_ms);
        if state.probe_due(now_ms) {
            let mut nonce = [0; 8];
            if getrandom::getrandom(&mut nonce).is_ok() {
                let nonce = u64::from_ne_bytes(nonce);
                if state.try_probe(nonce, now_ms) {
                    let _ = transport.send_heartbeat(nonce);
                }
            }
        }
        (edge == Transition::Redial).then(|| RedialIntent {
            pid: pid.to_owned(),
            generation: current,
        })
    }

    pub(crate) fn redial_is_current(
        &self,
        intent: &RedialIntent,
        transport_id: u64,
        transport: &dyn Transport,
    ) -> bool {
        intent.generation == (transport_id, transport.source_id())
            && self
                .links
                .get(intent.pid())
                .is_some_and(|entry| {
                    entry.generation == intent.generation
                        && matches!(
                            entry.state.verdict_at(entry.effective_now()),
                            Liveness::Suspect | Liveness::Down
                        )
                })
    }

    /// Was `pid`'s current generation given up because its session channel
    /// went silent ([`session_channel_silent`])? For the words that say why.
    pub(crate) fn session_channel_gave_up(&self, pid: &str, transport_id: u64, transport: &dyn Transport) -> bool {
        self.links
            .get(pid)
            .is_some_and(|e| e.silent && e.generation == (transport_id, transport.source_id()))
    }

    /// The name of a verdict, without its fields.
    pub(crate) fn kind(verdict: &Liveness) -> &'static str {
        match verdict {
            Liveness::Proving => "Proving",
            Liveness::Dialing => "Dialing",
            Liveness::Up { .. } => "Up",
            Liveness::Suspect => "Suspect",
            Liveness::Down => "Down",
        }
    }

    pub(crate) fn verdict(
        &self,
        pid: &str,
        transport_id: u64,
        transport: &dyn Transport,
    ) -> Liveness {
        self.links
            .get(pid)
            .filter(|entry| entry.generation == (transport_id, transport.source_id()))
            .map_or(Liveness::Proving, |entry| {
                entry.state.verdict_at(entry.effective_now())
            })
    }
}

/// Can `transport` carry bytes both ways now, as the transport itself reads
/// it: THE one reading of a transport's own flags (`is_alive`, `is_dead`).
/// Every other reader asks here, or asks the link's verdict
/// (`Conn::link_liveness`) where it holds a link
/// (`crates/tunlion-source-guards/tests/liveness_owner_guard.rs`). A
/// transport the registry gave up while it still read carrying (its session
/// channel silent) is severed at that edge (`Conn::observe_heartbeats`), so
/// this and the verdict agree on it.
pub fn carries(transport: &(impl TransportRef + ?Sized)) -> bool {
    let t = transport.transport_ref();
    t.is_alive() && !t.is_dead()
}

/// Can writes still leave through `transport`: it carries, or it is a direct
/// link whose peer ended only its send half (`DirectTransport::is_alive`, a
/// half-closed primary whose write half works). For the callers that keep
/// using such a link for what they send; every other question is
/// [`carries`].
pub fn writable(transport: &(impl TransportRef + ?Sized)) -> bool {
    transport.transport_ref().is_alive()
}

/// How a transport that no longer carries ended, in the words the verdict
/// line says it with; None while it carries.
pub fn ended_how(transport: &(impl TransportRef + ?Sized)) -> Option<&'static str> {
    let t = transport.transport_ref();
    if t.is_dead() {
        Some("transport dead")
    } else if !t.is_alive() {
        Some("transport closed")
    } else {
        None
    }
}

/// A transport, however a caller holds it (`&dyn Transport`, an `Arc` of
/// one, a concrete transport): what [`carries`] and [`writable`] read.
pub trait TransportRef {
    fn transport_ref(&self) -> &dyn Transport;
}

impl<'a> TransportRef for dyn Transport + 'a {
    fn transport_ref(&self) -> &dyn Transport {
        self
    }
}

impl<T: TransportRef + ?Sized> TransportRef for std::sync::Arc<T> {
    fn transport_ref(&self) -> &dyn Transport {
        (**self).transport_ref()
    }
}

impl<T: TransportRef + ?Sized> TransportRef for &T {
    fn transport_ref(&self) -> &dyn Transport {
        (**self).transport_ref()
    }
}

/// THE rule that a link whose session channel carries nothing is not Up,
/// whatever its heartbeat lane says. The heartbeat rides its own lane (a
/// WebRTC link's `tunlion-heartbeat-v1` channel), so it proves the peer's
/// loop answers, not that the channel sessions ride delivers. A peer that
/// sends the 5 s keepalive on that channel and has been silent on it past
/// `DC_PEER_SILENT` (counted from no earlier than `carrying_since`, the last
/// time the path could deliver) is not delivering to this end: every shell,
/// exec and send opened on the link would wait for an answer that never
/// comes. 2027-01-01: after the Mac woke on a new network, its shell to dovm
/// reattached every 2.5 s for five minutes and execs failed, while both
/// verdicts stayed Up on answered heartbeats. Loss heavy enough to delay the
/// keepalive this long would have starved the heartbeat lane (same
/// association) into Down already, so this changes only the case where the
/// heartbeat passes and the sessions do not. Pure but for reading the
/// transport's counters.
pub(crate) fn session_channel_silent(transport: &dyn Transport, now_ms: u64, carrying_since: u64) -> bool {
    let since_ready = now_ms.saturating_sub(carrying_since);
    filament_transport::net::peer_silent(transport.keepalive_silence_ms().map(|heard| heard.min(since_ready)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use filament_transport::heartbeat::HeartbeatAck;
    use std::sync::Mutex;

    struct Carrier {
        sent: Mutex<Option<u64>>,
        incoming: Mutex<Option<HeartbeatAck>>,
        gathering: Mutex<bool>,
        ended: Mutex<bool>,
        /// The peer's keepalive silence on the session channel, when it sends one.
        silence: Mutex<Option<u64>>,
    }

    #[async_trait::async_trait]
    impl Transport for Carrier {
        async fn send_control(&self, _: &serde_json::Value) -> anyhow::Result<()> {
            unreachable!()
        }
        async fn send_frame(&self, _: u32, _: u64, _: &[u8]) -> anyhow::Result<()> {
            unreachable!()
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            0
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn heartbeat_ready(&self) -> bool {
            true
        }
        fn is_gathering(&self) -> bool {
            *self.gathering.lock().unwrap()
        }
        fn is_dead(&self) -> bool {
            *self.ended.lock().unwrap()
        }
        fn send_heartbeat(&self, nonce: u64) -> anyhow::Result<()> {
            *self.sent.lock().unwrap() = Some(nonce);
            Ok(())
        }
        fn take_heartbeat_ack(&self) -> Option<HeartbeatAck> {
            self.incoming.lock().unwrap().take()
        }
        fn keepalive_silence_ms(&self) -> Option<u64> {
            *self.silence.lock().unwrap()
        }
    }

    /// A link whose heartbeat lane answers while its session channel has
    /// carried nothing from a keepalive-sending peer for `DC_PEER_SILENT` is
    /// Down, at once and as one retire edge (2027-01-01: every shell and exec
    /// died on the Mac link for five minutes while its verdict stayed Up).
    /// Silence under the bound, a peer that sends no keepalive, and an ICE
    /// restart (silence counts only from when the path could deliver again)
    /// keep it Up.
    #[test]
    fn heartbeats_answering_do_not_keep_a_silent_session_channel_up() {
        let bound = filament_transport::net::DC_PEER_SILENT.as_millis() as u64;
        let carrier = Carrier {
            sent: Mutex::new(None),
            incoming: Mutex::new(None),
            gathering: Mutex::new(false),
            ended: Mutex::new(false),
            silence: Mutex::new(Some(0)),
        };
        // One pass that probes, the peer's answer to it, and the pass that
        // reads the answer: a heartbeat lane that keeps answering.
        let beat = |registry: &mut Registry, at: u64| {
            let a = registry.observe("p", 1, &carrier, true, at);
            *carrier.incoming.lock().unwrap() = Some(HeartbeatAck {
                nonce: carrier.sent.lock().unwrap().unwrap(),
                received_ms: at,
            });
            let b = registry.observe("p", 1, &carrier, true, at);
            a.or(b)
        };
        let mut registry = Registry::default();
        assert!(beat(&mut registry, 0).is_none());
        assert!(registry.verdict("p", 1, &carrier).answering());

        // A peer that sends no keepalive (a browser): its silence says nothing.
        *carrier.silence.lock().unwrap() = None;
        for at in (2_000..=2 * bound).step_by(2_000) {
            assert!(beat(&mut registry, at).is_none(), "t={at}");
        }
        assert!(registry.verdict("p", 1, &carrier).answering());

        // A keepalive peer heard just under the bound: still Up.
        *carrier.silence.lock().unwrap() = Some(bound - 1);
        let at = 2 * bound + 2_000;
        assert!(beat(&mut registry, at).is_none());
        assert!(registry.verdict("p", 1, &carrier).answering());

        // An ICE restart: silence counts only from when the path can deliver
        // again, so a peer silent since before it is not judged at its end.
        *carrier.silence.lock().unwrap() = Some(10 * bound);
        *carrier.gathering.lock().unwrap() = true;
        let restart = at + 2_000;
        assert!(registry.observe("p", 1, &carrier, true, restart).is_none());
        *carrier.gathering.lock().unwrap() = false;
        let mut at = restart;
        while at + 2_000 < restart + bound {
            at += 2_000;
            assert!(beat(&mut registry, at).is_none(), "t={at}: silence counted across the restart");
            assert!(registry.verdict("p", 1, &carrier).answering(), "t={at}");
        }
        assert!(!registry.session_channel_gave_up("p", 1, &carrier));

        // The heartbeat keeps answering; the session channel stays silent
        // past the bound: Down, as one retire edge.
        let intent = beat(&mut registry, restart + bound).expect("a silent session channel is a retire edge");
        assert_eq!(registry.verdict("p", 1, &carrier), Liveness::Down, "answered heartbeats kept it Up");
        assert!(registry.session_channel_gave_up("p", 1, &carrier));
        assert!(registry.redial_is_current(&intent, 1, &carrier));
        assert!(registry.observe("p", 1, &carrier, true, restart + bound + 2_000).is_none(), "one edge per generation");
        assert_eq!(registry.verdict("p", 1, &carrier), Liveness::Down);

        // A new generation starts carrying afresh.
        *carrier.silence.lock().unwrap() = Some(0);
        assert!(registry.observe("p", 2, &carrier, true, restart + bound + 4_000).is_none());
        assert!(!registry.session_channel_gave_up("p", 2, &carrier));
    }

    /// A transport that ends is a retire edge at once, once per generation:
    /// the verdict is Down and nothing can cross the link again, so the loop
    /// retires it through the same redial intent as a missed heartbeat
    /// (`redial_for_verdict`, `down_retires_link`), instead of leaving it, and
    /// the socket of a direct link, until a replacement proves the device or
    /// the upkeep sweep finds it (8 s).
    #[test]
    fn an_ended_transport_is_a_retire_edge_once() {
        let carrier = Carrier {
            sent: Mutex::new(None),
            incoming: Mutex::new(None),
            gathering: Mutex::new(false),
            ended: Mutex::new(false),
            silence: Mutex::new(None),
        };
        let mut registry = Registry::default();
        assert!(registry.observe("p", 1, &carrier, true, 0).is_none());
        *carrier.incoming.lock().unwrap() = Some(HeartbeatAck {
            nonce: carrier.sent.lock().unwrap().unwrap(),
            received_ms: 20,
        });
        assert!(registry.observe("p", 1, &carrier, true, 20).is_none());
        *carrier.ended.lock().unwrap() = true;
        let intent = registry
            .observe("p", 1, &carrier, true, 30)
            .expect("the transport ending is a retire edge");
        assert!(registry.redial_is_current(&intent, 1, &carrier));
        assert!(registry.observe("p", 1, &carrier, true, 40).is_none(), "one edge per generation");
        assert!(registry.observe("p", 2, &carrier, true, 50).is_some(), "a new generation that ends is an edge again");
    }

    #[test]
    fn observed_incumbent_ack_is_not_evidence_for_replacement() {
        let carrier = Carrier {
            sent: Mutex::new(None),
            incoming: Mutex::new(None),
            gathering: Mutex::new(false),
            ended: Mutex::new(false),
            silence: Mutex::new(None),
        };
        let mut registry = Registry::default();
        assert!(registry.observe("p", 1, &carrier, true, 0).is_none());
        let old_nonce = carrier.sent.lock().unwrap().unwrap();
        let ack = HeartbeatAck {
            nonce: old_nonce,
            received_ms: 20,
        };
        *carrier.incoming.lock().unwrap() = Some(ack);
        assert!(registry.observe("p", 1, &carrier, true, 100).is_none());
        assert_eq!(
            registry.verdict("p", 1, &carrier),
            Liveness::Up { rtt_ms: 20 }
        );
        assert_eq!(registry.verdict("p", 2, &carrier), Liveness::Proving);
        *carrier.incoming.lock().unwrap() = Some(ack);
        assert!(registry.observe("p", 2, &carrier, true, 101).is_none());
        assert_eq!(registry.verdict("p", 2, &carrier), Liveness::Proving);
    }

    #[test]
    fn a_frozen_ack_reads_down_at_query_time() {
        let carrier = Carrier {
            sent: Mutex::new(None),
            incoming: Mutex::new(None),
            gathering: Mutex::new(false),
            ended: Mutex::new(false),
            silence: Mutex::new(None),
        };
        let mut registry = Registry::default();
        assert!(registry.observe("p", 1, &carrier, true, 0).is_none());
        *carrier.incoming.lock().unwrap() = Some(HeartbeatAck {
            nonce: carrier.sent.lock().unwrap().unwrap(),
            received_ms: 20,
        });
        assert!(registry.observe("p", 1, &carrier, true, 20).is_none());
        assert_eq!(registry.verdict("p", 1, &carrier), Liveness::Up { rtt_ms: 20 });
        // Simulate 35s of freeze after the last observation: the stored state
        // is still Up, but a query 35s later must read Down.
        let entry = registry.links.get_mut("p").unwrap();
        entry.logical_now = entry.logical_now.saturating_add(35_000);
        assert_eq!(registry.verdict("p", 1, &carrier), Liveness::Down);
    }

    #[test]
    fn queued_redial_cannot_target_a_replacement_or_retired_generation() {
        let carrier = Carrier {
            sent: Mutex::new(None),
            incoming: Mutex::new(None),
            gathering: Mutex::new(false),
            ended: Mutex::new(false),
            silence: Mutex::new(None),
        };
        let mut registry = Registry::default();
        assert!(registry.observe("p", 1, &carrier, true, 0).is_none());
        *carrier.incoming.lock().unwrap() = Some(HeartbeatAck {
            nonce: carrier.sent.lock().unwrap().unwrap(),
            received_ms: 20,
        });
        assert!(registry.observe("p", 1, &carrier, true, 20).is_none());
        // Suspect 6 s after the answer received at 20 ms.
        let intent = registry
            .observe("p", 1, &carrier, true, 6020)
            .expect("first miss edge");
        assert!(registry.redial_is_current(&intent, 1, &carrier));
        assert!(!registry.redial_is_current(&intent, 2, &carrier));
        registry.retain(|_, _, _| false);
        assert!(!registry.redial_is_current(&intent, 1, &carrier));
    }

    /// A restart re-establishes the SAME generation: gathering can stall
    /// frames well past the Down deadline (field evidence ~11s), and the
    /// verdict must hold at Dialing through it - no Suspect/Down edges, no
    /// retire - then prove Up again on the first fresh ack afterwards.
    /// Before the registry honored gathering, the ack-age deadlines fired
    /// mid-gathering and the incumbent was retired under its live restart.
    #[test]
    fn gathering_holds_the_verdict_until_proven_again() {
        let carrier = Carrier {
            sent: Mutex::new(None),
            incoming: Mutex::new(None),
            gathering: Mutex::new(false),
            ended: Mutex::new(false),
            silence: Mutex::new(None),
        };
        let mut registry = Registry::default();
        assert!(registry.observe("p", 1, &carrier, true, 0).is_none());
        *carrier.incoming.lock().unwrap() = Some(HeartbeatAck {
            nonce: carrier.sent.lock().unwrap().unwrap(),
            received_ms: 20,
        });
        assert!(registry.observe("p", 1, &carrier, true, 20).is_none());
        assert_eq!(registry.verdict("p", 1, &carrier), Liveness::Up { rtt_ms: 20 });

        *carrier.gathering.lock().unwrap() = true;
        for now in (1000..=12_000).step_by(1000) {
            assert!(
                registry.observe("p", 1, &carrier, true, now).is_none(),
                "no retire edge while gathering (t={now}ms)"
            );
            assert_eq!(
                registry.verdict("p", 1, &carrier),
                Liveness::Dialing,
                "verdict holds at Dialing while gathering (t={now}ms)"
            );
        }

        *carrier.gathering.lock().unwrap() = false;
        assert!(registry.observe("p", 1, &carrier, true, 12_000).is_none());
        assert_eq!(
            registry.verdict("p", 1, &carrier),
            Liveness::Proving,
            "gathering end alone is not Down off the pre-restart ack"
        );
        *carrier.incoming.lock().unwrap() = Some(HeartbeatAck {
            nonce: carrier.sent.lock().unwrap().unwrap(),
            received_ms: 12_020,
        });
        assert!(registry.observe("p", 1, &carrier, true, 12_020).is_none());
        assert_eq!(registry.verdict("p", 1, &carrier), Liveness::Up { rtt_ms: 20 });
    }
}
