//! End-to-end reachability for one transport generation. The owner supplies
//! monotonic time and I/O observations. Reading the verdict does not run a
//! timer, send a packet, or consult a transport.

const BEAT_MS: u64 = 2_000;
const ACK_WINDOW_MS: u64 = 2_000;
const SUSPECT_MS: u64 = 2 * BEAT_MS + ACK_WINDOW_MS;
const DOWN_MS: u64 = 9_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Dialing,
    Proving,
    Up { rtt_ms: u64 },
    Suspect,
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
    last_ack: Option<(u64, u64)>,
    next_beat_ms: u64,
    // At most two challenges overlap at the inclusive deadline. An ACK for
    // the previous challenge can arrive in the same dispatch as the next send.
    pending: [Option<Challenge>; 2],
}

impl Default for LinkLiveness {
    fn default() -> Self {
        Self {
            verdict: Liveness::Dialing,
            transport: TransportStage::Dialing,
            verified: false,
            heartbeat_supported: false,
            last_ack: None,
            next_beat_ms: 0,
            pending: [None; 2],
        }
    }
}

impl LinkLiveness {
    /// The verdict at `now_ms`: a pure function of the last ACK age and the
    /// transport/identity state. Callers never read the stored verdict, which
    /// is only the last value `advance` published for transition edges; a
    /// process frozen past the windows would otherwise keep serving a stale Up.
    pub fn verdict_at(&self, now_ms: u64) -> Liveness {
        match (&self.transport, self.verified, self.last_ack) {
            (TransportStage::Closed, _, _) => Liveness::Down,
            (TransportStage::Dialing, _, _) => Liveness::Dialing,
            (TransportStage::Ready, true, Some((sent, rtt_ms))) => {
                match now_ms.saturating_sub(sent) {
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
        self.pending = [None; 2];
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
        self.pending = [None; 2];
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

    /// Returns true when the adapter should immediately send this challenge.
    /// A failed local send is not reachability evidence. Do not retry a busy
    /// carrier in a tight loop or count a local write as an ACK.
    pub fn try_probe(&mut self, nonce: u64, now_ms: u64) -> bool {
        if !self.probe_due(now_ms) {
            return false;
        }
        self.next_beat_ms = now_ms.saturating_add(BEAT_MS);
        self.pending[1] = self.pending[0].take();
        self.pending[0] = Some(Challenge {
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

    /// Stamp the arrival at the carrier. RTT excludes time queued before
    /// manager dispatch, but the availability decision uses dispatch time.
    pub fn acknowledge(&mut self, nonce: u64, received_ms: u64, now_ms: u64) -> Transition {
        if self.record_ack(nonce, received_ms, now_ms) {
            self.advance(now_ms)
        } else {
            Transition::None
        }
    }

    /// Record one carrier result without publishing an intermediate verdict.
    /// An owner draining multiple ACKs calls `advance` once after the batch.
    pub fn record_ack(&mut self, nonce: u64, received_ms: u64, now_ms: u64) -> bool {
        let Some(challenge) = self
            .pending
            .iter_mut()
            .find(|slot| slot.is_some_and(|probe| probe.nonce == nonce))
            .and_then(Option::take)
        else {
            return false;
        };
        if let Some(rtt) = received_ms
            .checked_sub(challenge.sent_ms)
            .filter(|_| received_ms <= now_ms)
        {
            if rtt <= ACK_WINDOW_MS
                && self
                    .last_ack
                    .is_none_or(|(last, _)| challenge.sent_ms > last)
            {
                self.last_ack = Some((challenge.sent_ms, rtt));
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

    #[test]
    fn silence_requests_one_redial_then_goes_down_without_severing() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        link.acknowledge(1, 80, 80);
        for seq in 1..=4 {
            let now = seq * BEAT_MS;
            assert!(link.try_probe(seq + 1, now));
            let want = if now == SUSPECT_MS {
                Transition::Redial
            } else {
                Transition::None
            };
            assert_eq!(link.advance(now), want);
        }
        assert_eq!(link.verdict_at(SUSPECT_MS), Liveness::Suspect);
        assert_eq!(link.advance(DOWN_MS), Transition::Redial);
        assert_eq!(link.verdict_at(DOWN_MS), Liveness::Down);
        assert!(
            link.try_probe(6, 10_000),
            "deadline did not close the transport"
        );
        link.acknowledge(6, 10_024, 10_024);
        assert_eq!(link.verdict_at(10_024), Liveness::Up { rtt_ms: 24 });
    }

    #[test]
    fn expired_duplicate_and_unknown_ack_cannot_extend_lifetime() {
        let mut link = ready();
        link.identity_changed(true, 0);
        assert!(link.try_probe(1, 0));
        link.acknowledge(99, 40, 40);
        assert_eq!(link.verdict_at(40), Liveness::Proving);
        link.acknowledge(1, 80, 80);
        link.acknowledge(1, 100, 100);
        assert_eq!(link.verdict_at(100), Liveness::Up { rtt_ms: 80 });
        assert!(link.try_probe(2, 2_000));
        link.acknowledge(2, 4_001, 4_001);
        assert_eq!(link.advance(SUSPECT_MS), Transition::Redial);
        assert_eq!(link.verdict_at(SUSPECT_MS), Liveness::Suspect);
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
        assert_eq!(link.verdict_at(SUSPECT_MS), Liveness::Suspect);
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
        link.advance(DOWN_MS);
        assert_eq!(link.verdict_at(DOWN_MS), Liveness::Down);
        link.acknowledge(2, 2_500, DOWN_MS + 2_000);
        assert_eq!(link.verdict_at(DOWN_MS + 2_000), Liveness::Down);
    }
}
