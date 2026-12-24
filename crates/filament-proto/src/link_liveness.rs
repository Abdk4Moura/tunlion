//! End-to-end reachability for one transport generation. The owner supplies
//! monotonic time and I/O observations. Reading the verdict does not run a
//! timer, send a packet, or consult a transport.

const BEAT_MS: u64 = 2_000;
/// Silence, measured from the last answer received: three beats unanswered.
const SUSPECT_MS: u64 = 3 * BEAT_MS;
const DOWN_MS: u64 = 9_000;
/// The challenges kept for an answer. One is sent per beat and an answer
/// retires every older one, so this many cover a path that delays answers
/// by a minute; a path slower than that reads Down.
const OUTSTANDING: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Dialing,
    Proving,
    Up { rtt_ms: u64 },
    Suspect,
    /// A durable session (a CLI peer's QUIC session, `durable_session`)
    /// whose peer said nothing for the Down window: paused, never ended
    /// (docs/design/durable-peer-session.md 6.4, owner decision 1). Only its
    /// transport closing ends it.
    Unreachable,
    Down,
}

impl Liveness {
    /// May a route over this link be kept? Everything short of Down: a silent
    /// (Suspect) or still-proving link keeps the routes its peer's repair will
    /// swap a fresh transport under, so a live session is not reset across a
    /// repair; only Down gives them up. The one answer for "keep it for
    /// continuity" (a route's own question; whether the peer answers NOW is
    /// `Up`).
    pub fn usable_for_continuity(self) -> bool {
        !matches!(self, Self::Down)
    }

    /// Does the peer answer NOW: identity proven and a heartbeat answered on
    /// this generation (Up)? For what is shown or announced (who is online, a
    /// verified route, a presence) and for "freshly proven". Never for "may
    /// this link still be used": that is [`Self::usable_for_continuity`].
    pub fn answering(self) -> bool {
        matches!(self, Self::Up { .. })
    }

    pub fn rtt_ms(self) -> Option<u64> {
        match self {
            Self::Up { rtt_ms } => Some(rtt_ms),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    None,
    Redial,
}

#[derive(Debug, Clone, Copy)]
struct Challenge {
    nonce: u64,
    sent_ms: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
enum TransportStage {
    #[default]
    Dialing,
    Ready,
    Closed,
}

/// A separate instance is required for every transport generation. The I/O
/// adapter must dispatch acknowledgments using that generation, not a peer's
/// signaling ID. Nonces must be fresh within and across generations.
#[derive(Debug)]
pub struct LinkLiveness {
    verdict: Liveness,
    transport: TransportStage,
    verified: bool,
    heartbeat_supported: bool,
    /// A durable session: silence pauses it (Unreachable), only a closed
    /// transport ends it (Down).
    durable: bool,
    /// When the peer's latest answer was received, and that answer's round trip.
    last_ack: Option<(u64, u64)>,
    next_beat_ms: u64,
    /// The challenges sent since the newest answered one, oldest first.
    pending: std::collections::VecDeque<Challenge>,
}

impl Default for LinkLiveness {
    fn default() -> Self {
        Self {
            verdict: Liveness::Dialing,
            transport: TransportStage::Dialing,
            verified: false,
            heartbeat_supported: false,
            durable: false,
            last_ack: None,
            next_beat_ms: 0,
            pending: std::collections::VecDeque::new(),
        }
    }
}

impl LinkLiveness {
    /// The verdict at `now_ms`: a pure function of the time since the last
    /// answer was received and the
    /// transport/identity state. Callers never read the stored verdict, which
    /// is only the last value `advance` published for transition edges; a
    /// process frozen past the windows would otherwise keep serving a stale Up.
    pub fn verdict_at(&self, now_ms: u64) -> Liveness {
        match (&self.transport, self.verified, self.last_ack) {
            (TransportStage::Closed, _, _) => Liveness::Down,
            (TransportStage::Dialing, _, _) => Liveness::Dialing,
            (TransportStage::Ready, true, Some((sent, rtt_ms))) => {
                match now_ms.saturating_sub(sent) {
                    DOWN_MS.. if self.durable => Liveness::Unreachable,
                    DOWN_MS.. => Liveness::Down,
                    SUSPECT_MS.. => Liveness::Suspect,
                    _ => Liveness::Up { rtt_ms },
                }
            }
            _ => Liveness::Proving,
        }
    }

    pub fn transport_ready(&mut self, now_ms: u64) {
        if self.transport != TransportStage::Dialing {
            return;
        }
        self.transport = TransportStage::Ready;
        self.advance(now_ms);
    }

    pub fn transport_closed(&mut self) {
        self.transport = TransportStage::Closed;
        self.verdict = Liveness::Down;
        self.last_ack = None;
        self.pending.clear();
    }

    /// The transport is re-establishing on the same generation (ICE restart
    /// gathering): alive, but no ack can land until gathering completes.
    /// Back to Dialing: ack-age deadlines do not run against a path that is
    /// being rebuilt, and pre-restart challenges/acks are dead evidence, so
    /// they are dropped. Verified identity and heartbeat support survive -
    /// they are generation facts; the fresh ack after gathering ends is
    /// what proves Up again.
    pub fn transport_restarting(&mut self) {
        self.transport = TransportStage::Dialing;
        self.verdict = Liveness::Dialing;
        self.last_ack = None;
        self.pending.clear();
    }

    /// True only when the link owner has verified the identity bound to
    /// this generation. This does not grant authorization to use the link.
    pub fn identity_changed(&mut self, verified: bool, now_ms: u64) -> Transition {
        self.verified = verified;
        self.advance(now_ms)
    }

    pub fn heartbeat_supported(&mut self) {
        self.heartbeat_supported = true;
    }

    /// This generation is a durable session: its peer's silence pauses it,
    /// and only its transport closing ends it.
    pub fn durable_session(&mut self) {
        self.durable = true;
    }

    /// Returns true when the adapter should immediately send this challenge.
    /// A failed local send is not reachability evidence. Do not retry a busy
    /// carrier in a tight loop or count a local write as an ACK.
    pub fn try_probe(&mut self, nonce: u64, now_ms: u64) -> bool {
        if !self.probe_due(now_ms) {
            return false;
        }
        self.next_beat_ms = now_ms.saturating_add(BEAT_MS);
        if self.pending.len() == OUTSTANDING {
            self.pending.pop_front();
        }
        self.pending.push_back(Challenge {
            nonce,
            sent_ms: now_ms,
        });
        true
    }

    pub fn probe_due(&self, now_ms: u64) -> bool {
        self.transport == TransportStage::Ready
            && self.heartbeat_supported
            && now_ms >= self.next_beat_ms
    }

    /// Stamp the arrival at the carrier. The answer counts from when it was
    /// received, however long it took: a slow path is not a silent one. A
    /// queued answer is still dated at its arrival, never at dispatch.
    pub fn acknowledge(&mut self, nonce: u64, received_ms: u64, now_ms: u64) -> Transition {
        if self.record_ack(nonce, received_ms, now_ms) {
            self.advance(now_ms)
        } else {
            Transition::None
        }
    }

    /// The peer delivered stream data that arrived at `at_ms`. A link carrying
    /// the peer's bytes is alive whatever its heartbeats meet: a full
    /// bottleneck queue tail-drops heartbeat datagrams while the streams'
    /// retransmissions still deliver (slow-link gate, 64 kbit/s, an 8 s
    /// queue). It counts as an answer for silence, never for the round trip,
    /// and only on a link that answered once (Up needs a measured RTT).
    pub fn data_received(&mut self, at_ms: u64, now_ms: u64) {
        if at_ms > now_ms {
            return;
        }
        if let Some((heard, rtt)) = self.last_ack {
            if at_ms > heard {
                self.last_ack = Some((at_ms, rtt));
            }
        }
    }

    /// Record one carrier result without publishing an intermediate verdict.
    /// An owner draining multiple ACKs calls `advance` once after the batch.
    pub fn record_ack(&mut self, nonce: u64, received_ms: u64, now_ms: u64) -> bool {
        let Some(at) = self.pending.iter().position(|probe| probe.nonce == nonce) else {
            return false;
        };
        let challenge = self.pending[at];
        self.pending.drain(..=at);
        if let Some(rtt) = received_ms
            .checked_sub(challenge.sent_ms)
            .filter(|_| received_ms <= now_ms)
        {
            if self.last_ack.is_none_or(|(heard, _)| received_ms > heard) {
                self.last_ack = Some((received_ms, rtt));
            }
        }
        true
    }

    /// Process due deadlines even on a silent link. The returned intent is
    /// an edge, not a level: it fires entering Suspect (build a candidate
    /// alongside) and again entering Down (the incumbent may be retired).
    /// This state machine itself never closes a transport.
    pub fn advance(&mut self, now_ms: u64) -> Transition {
        let before = self.verdict;
        self.verdict = self.verdict_at(now_ms);
        // A durable session's silence is a path's to repair, under it: no
        // new link is built for it (docs/design/durable-peer-session.md 6.5).
        if self.durable {
            return Transition::None;
        }
        let entered_suspect = matches!(before, Liveness::Up { .. })
            && matches!(self.verdict, Liveness::Suspect | Liveness::Down);
        let entered_down = before == Liveness::Suspect && self.verdict == Liveness::Down;
        if entered_suspect || entered_down {
            Transition::Redial
        } else {
            Transition::None
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_down_gives_up_a_route() {
        use super::Liveness::*;
        for v in [Dialing, Proving, Up { rtt_ms: 5 }, Suspect] {
            assert!(v.usable_for_continuity(), "{v:?} keeps its routes");
        }
        assert!(!Down.usable_for_continuity());
    }

    use super::*;

    fn ready() -> LinkLiveness {
        let mut link = LinkLiveness::default();
        link.transport_ready(0);
        link.heartbeat_supported();
        link
    }

    #[test]
    fn neither_transport_nor_heartbeat_can_supply_identity() {
        let mut link = LinkLiveness::default();
        assert_eq!(link.verdict_at(0), Liveness::Dialing);
        link.transport_ready(0);
        assert_eq!(link.verdict_at(0), Liveness::Proving);
        assert!(!link.try_probe(1, 0), "no probes to a legacy peer");
        link.heartbeat_supported();
        assert!(link.try_probe(2, 0));
        link.acknowledge(2, 12, 12);
        assert_eq!(link.verdict_at(12), Liveness::Proving);
        link.identity_changed(true, 13);
        assert_eq!(link.verdict_at(13), Liveness::Up { rtt_ms: 12 });
        link.identity_changed(false, 14);
        assert_eq!(link.verdict_at(14), Liveness::Proving);
        link.transport_closed();
        link.transport_ready(15);
        assert_eq!(link.verdict_at(15), Liveness::Down);
        assert!(!link.try_probe(3, 2_000));
    }

    #[test]
    fn idle_link_stays_up_for_a_minute_on_heartbeats_alone() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert_eq!(link.verdict_at(0), Liveness::Proving);
        for now in 0..=60_000 {
            if now % BEAT_MS == 0 {
                assert!(link.try_probe(now, now));
            }
            // Delayed ACKs and one dropped heartbeat do not cause a flap.
            if now % BEAT_MS == 50 && now != 20_050 {
                assert_eq!(link.acknowledge(now - 50, now, now), Transition::None);
            }
            assert_eq!(link.advance(now), Transition::None);
            if now >= 50 {
                assert_eq!(link.verdict_at(now), Liveness::Up { rtt_ms: 50 });
            }
        }
    }

    /// A slow path is not a silent one. Every probe is answered: 200 ms after
    /// it was sent for the first 10 s, then 4.2 s after it (the overlay round
    /// trip measured to a Mac on battery Wi-Fi while it uploaded 400 KB over
    /// its link). The peer never stops answering, so the link reads Up
    /// throughout and asks for no redial.
    #[test]
    fn a_slow_path_that_answers_every_probe_stays_up() {
        let rtt = |sent: u64| if sent < 10_000 { 200 } else { 4_200 };
        let mut link = ready();
        link.identity_changed(true, 0);
        let mut sent = Vec::new();
        for now in (0..=60_000).step_by(50) {
            if link.try_probe(now, now) {
                sent.push(now);
            }
            for &s in sent.iter().filter(|&&s| s + rtt(s) == now) {
                link.record_ack(s, now, now);
            }
            assert_eq!(link.advance(now), Transition::None, "redial requested at {now} ms");
            if now >= 200 {
                assert!(
                    link.verdict_at(now).answering(),
                    "at {now} ms the link reads {:?} while every probe is answered",
                    link.verdict_at(now)
                );
            }
        }
    }

    /// Heartbeats lost, data delivered: the link stays Up while the peer's
    /// bytes keep arriving, and goes Suspect once they stop too.
    #[test]
    fn data_from_the_peer_keeps_a_link_up_whose_heartbeats_are_lost() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        link.acknowledge(1, 100, 100);
        for now in (BEAT_MS..=30_000).step_by(500) {
            link.try_probe(now, now);
            link.data_received(now, now);
            assert_eq!(link.advance(now), Transition::None, "redial at {now} ms with data flowing");
            assert_eq!(link.verdict_at(now), Liveness::Up { rtt_ms: 100 });
        }
        assert_eq!(link.verdict_at(30_000 + SUSPECT_MS), Liveness::Suspect);
        let mut fresh = ready();
        fresh.identity_changed(true, 0);
        fresh.data_received(10, 10);
        assert_eq!(fresh.verdict_at(10), Liveness::Proving, "data alone never measures a round trip");
    }

    #[test]
    fn silence_requests_one_redial_then_goes_down_without_severing() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        let heard = 80;
        link.acknowledge(1, heard, heard);
        for seq in 1..=3 {
            let now = seq * BEAT_MS;
            assert!(link.try_probe(seq + 1, now));
            assert_eq!(link.advance(now), Transition::None);
        }
        assert_eq!(link.advance(heard + SUSPECT_MS - 1), Transition::None);
        assert_eq!(link.advance(heard + SUSPECT_MS), Transition::Redial);
        assert_eq!(link.verdict_at(heard + SUSPECT_MS), Liveness::Suspect);
        assert_eq!(link.advance(heard + DOWN_MS), Transition::Redial);
        assert_eq!(link.verdict_at(heard + DOWN_MS), Liveness::Down);
        assert!(
            link.try_probe(6, 10_000),
            "deadline did not close the transport"
        );
        link.acknowledge(6, 10_024, 10_024);
        assert_eq!(link.verdict_at(10_024), Liveness::Up { rtt_ms: 24 });
    }

    #[test]
    fn duplicate_and_unknown_ack_cannot_extend_lifetime() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        link.acknowledge(99, 40, 40);
        assert_eq!(link.verdict_at(40), Liveness::Proving);
        link.acknowledge(1, 80, 80);
        link.acknowledge(1, 100, 100);
        assert_eq!(link.verdict_at(100), Liveness::Up { rtt_ms: 80 });
        assert_eq!(link.advance(80 + SUSPECT_MS), Transition::Redial, "the duplicate counted as an answer");
        assert_eq!(link.verdict_at(80 + SUSPECT_MS), Liveness::Suspect);
    }

    /// An answer older challenges never got retires them: one answered
    /// late, after a newer challenge was answered, is not a new answer.
    #[test]
    fn an_answer_retires_every_older_challenge() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        assert!(link.try_probe(2, BEAT_MS));
        link.acknowledge(2, 2_100, 2_100);
        assert!(!link.record_ack(1, 7_000, 7_000), "a retired challenge was answered");
        assert_eq!(link.verdict_at(2_100 + SUSPECT_MS), Liveness::Suspect);
    }

    /// A path that holds every answer longer than a beat still matches each
    /// answer to its challenge: none of the outstanding ones is forgotten.
    #[test]
    fn every_outstanding_challenge_can_still_be_answered() {
        let mut link = ready();
        link.identity_changed(true, 0);
        for seq in 0..OUTSTANDING as u64 {
            assert!(link.try_probe(seq, seq * BEAT_MS));
        }
        let now = OUTSTANDING as u64 * BEAT_MS;
        assert!(link.record_ack(0, now, now), "the oldest outstanding challenge was dropped");
        assert!(link.try_probe(99, now));
        assert!(!link.record_ack(1_000, now, now));
    }

    #[test]
    fn a_stale_ack_after_a_freeze_reads_down_at_query_time() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        link.acknowledge(1, 80, 80);
        assert_eq!(link.verdict_at(80), Liveness::Up { rtt_ms: 80 });
        // The process was frozen past the ack windows: no observe/advance ran,
        // so a stored verdict would still say Up. Query time must see Down.
        assert_eq!(link.verdict_at(80 + SUSPECT_MS), Liveness::Suspect);
        assert_eq!(link.verdict_at(35_000), Liveness::Down);
    }

    #[test]
    fn a_queued_ack_cannot_roll_back_dispatch_time() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        link.acknowledge(1, 80, 100);
        assert_eq!(link.verdict_at(100), Liveness::Up { rtt_ms: 80 });
        assert!(link.try_probe(2, 2_000));
        link.advance(80 + DOWN_MS);
        assert_eq!(link.verdict_at(80 + DOWN_MS), Liveness::Down);
        // Received at 2.5 s, dispatched 8.6 s later: dated at its arrival, so
        // it proves the peer answered 8.6 s ago, which is silence, not Up.
        let dispatched = 80 + DOWN_MS + 2_000;
        link.acknowledge(2, 2_500, dispatched);
        assert_eq!(link.verdict_at(dispatched), Liveness::Suspect);
    }
}

#[cfg(test)]
mod durable_session_tests {
    use super::*;

    fn answered(durable: bool) -> LinkLiveness {
        let mut link = LinkLiveness::default();
        if durable {
            link.durable_session();
        }
        link.transport_ready(0);
        link.heartbeat_supported();
        assert!(link.try_probe(1, 0));
        link.acknowledge(1, 10, 10);
        link.identity_changed(true, 10);
        link
    }

    /// A durable session whose peer goes silent is paused, not ended: past
    /// the Down window it reads Unreachable, which keeps everything riding it
    /// (`usable_for_continuity`), and the silence asks for no redial. Only
    /// its transport closing ends it. A browser's link keeps the old rule.
    #[test]
    fn a_durable_session_that_goes_silent_is_unreachable_and_never_ended_by_silence() {
        let mut link = answered(true);
        let mut edges = 0;
        for now in (10..600_000).step_by(1_000) {
            if link.advance(now) == Transition::Redial {
                edges += 1;
            }
        }
        assert_eq!(link.verdict_at(600_000), Liveness::Unreachable, "ten minutes of silence");
        assert!(link.verdict_at(600_000).usable_for_continuity());
        assert!(!link.verdict_at(600_000).answering());
        assert_eq!(edges, 0, "a durable session's silence asks for no new link");
        link.transport_closed();
        assert_eq!(link.verdict_at(600_001), Liveness::Down, "a closed transport ends it");

        let mut browser = answered(false);
        assert_eq!(browser.verdict_at(DOWN_MS + 10), Liveness::Down);
        assert_eq!(browser.advance(SUSPECT_MS + 10), Transition::Redial);
    }
}
