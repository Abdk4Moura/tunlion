//! RESILIENCE: keeping a hostile link alive (the Rust mirror of the JS
//! `net/resilience` layer). This module holds the timer-free POLICY of the stall
//! correction ladder; `Conn::correct_stall` in `main.rs` owns the state + I/O
//! (the repair/escalate side effects) and calls in here to classify each tick.
//!
//! Discipline (docs/archive/plans/consolidation-GOAL-2026-06-16.md §3): if it has a timer/retry/reconnect it is
//! RESILIENCE, but the *decision* of which rung to take is pure, so it lives here
//! and is unit-tested directly. Mirrors `frontend/src/net/resilience/stall.js`
//! (`nextStallRung`) + `net/app/recovery.js` (`decideStallEscalation`).

/// What a link toward a peer is, for the decisions that may build or move a
/// link. A CLI peer's direct link is its session (design 6.1, a durable QUIC
/// session); a CLI peer may still be on a WebRTC link (born over WebRTC, or a
/// pairing ceremony); a browser only ever has a WebRTC link (`webrtc_only`,
/// design 6.8).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum LinkKind {
    Session,
    CliWebRtc,
    Browser,
}

/// Why this end would build a link toward a peer.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BuildIntent {
    /// Any dial, establish, repair or rebuild.
    Establish,
    /// The post-PAKE promotion of a pairing ceremony's WebRTC link to direct
    /// QUIC (`Conn::start_direct_promote`): the one build beside a live link
    /// toward a CLI peer, until design step 6 removes WebRTC for CLI peers.
    Promote,
}

/// Whether this end may start building a link toward a peer. `held` is the
/// kind of the live link this end already holds with it, if any.
///
/// The rule (owner decisions 1 and 7): a CLI peer has one link, its session;
/// no relayed link, no upgrade probe and no repair dial is built beside a
/// live one. The session's paths (direct and the warm relay, design 6.2)
/// change under it instead. A browser keeps its own repair (design 6.8).
pub fn may_build_link(peer_is_browser: bool, held: Option<LinkKind>, intent: BuildIntent) -> bool {
    match held {
        None => true,
        Some(_) if peer_is_browser => true,
        Some(LinkKind::CliWebRtc) => intent == BuildIntent::Promote,
        Some(LinkKind::Session) | Some(LinkKind::Browser) => false,
    }
}

/// Whether a WebRTC build may start toward a peer (design step 6, owner
/// decision 7): a known CLI device's session is QUIC, direct or over the
/// relay inside the session, never a WebRTC link. WebRTC stays for a browser
/// (`peer_is_browser`: its own `direct:false` hint), for an end that cannot
/// dial direct (`this_end_dials_direct` false), and for a peer that is no
/// known device yet (a code ceremony's partner, whose kind the PAKE has not
/// told).
pub fn webrtc_build_allowed(peer_is_browser: bool, this_end_dials_direct: bool, known_device: bool) -> bool {
    peer_is_browser || !this_end_dials_direct || !known_device
}

#[cfg(test)]
#[test]
fn only_a_browser_an_end_without_direct_or_an_unknown_peer_gets_webrtc() {
    assert!(!webrtc_build_allowed(false, true, true), "a known CLI device");
    assert!(webrtc_build_allowed(true, true, true), "a browser");
    assert!(webrtc_build_allowed(false, false, true), "an end that cannot dial direct");
    assert!(webrtc_build_allowed(false, true, false), "a peer no device is known as yet");
}

/// What became of the device's new presence when a session's sid left
/// signaling (`session_end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Successor {
    /// No new presence of the device: a reconnect to it fails at once.
    None,
    /// A new presence, a session toward it being dialled or built.
    Dialing,
    /// No new presence yet, after a departure by silence (the server's
    /// pings to the old socket timed out: a network change or a cut, not a
    /// closed socket): the device may be reconnecting, so the session waits
    /// for its new presence and the one reconnect attempt to it.
    Awaited,
    /// A new presence, and the one reconnect attempt toward it failed.
    Failed,
    /// A new presence that answers on a session of its own (its proof
    /// supersedes the old session).
    Up,
}

/// Does a CLI session end? The one decision (owner, 2026-12-26): a session
/// never expires while both daemons run (decision 1). It ends here only when
/// the server has said the peer's sid left signaling (`sid_left`), the
/// session answers on no path (`verdict` Unreachable: paused, not merely
/// slow), and one reconnect attempt to the device's new presence failed, or
/// there is none to make. A frozen daemon keeps its sid (paused, resumes);
/// a slow one answers (never ends); a killed one leaves at once with no new
/// presence (ends once Unreachable); a long cut ends only after the server's
/// departure and a failed reconnect. The end says the device is
/// unreachable, never that its daemon is gone: a cut looks the same.
pub fn session_end(
    sid_left: bool,
    verdict: filament_proto::link_liveness::Liveness,
    successor: Successor,
) -> bool {
    sid_left
        && verdict == filament_proto::link_liveness::Liveness::Unreachable
        && matches!(successor, Successor::None | Successor::Failed)
}

#[cfg(test)]
#[test]
fn a_session_ends_only_when_its_sid_left_it_answers_nowhere_and_a_reconnect_failed() {
    use filament_proto::link_liveness::Liveness;
    // Killed: the sid left at once, no new presence, and it went silent.
    assert!(session_end(true, Liveness::Unreachable, Successor::None), "killed");
    // Frozen: still on signaling (the server keeps its socket): paused.
    assert!(!session_end(false, Liveness::Unreachable, Successor::None), "frozen");
    // Long cut: the server's departure, a reconnect still being tried, then failed.
    assert!(!session_end(true, Liveness::Unreachable, Successor::Dialing), "cut, reconnecting");
    assert!(session_end(true, Liveness::Unreachable, Successor::Failed), "cut, reconnect failed");
    // A new presence that answers supersedes it instead.
    assert!(!session_end(true, Liveness::Unreachable, Successor::Up));
    // Silent departure, no new presence yet: a reconnecting device, awaited.
    assert!(!session_end(true, Liveness::Unreachable, Successor::Awaited), "silent, awaited");
    // Slow: it answers, late or not.
    for v in [Liveness::Up { rtt_ms: 4000 }, Liveness::Suspect, Liveness::Proving] {
        assert!(!session_end(true, v, Successor::None), "{v:?}");
    }
}

/// Which correction action the stall ladder should take this tick. Pure
/// classification of `Conn::correct_stall`'s nested branches; the caller performs
/// the matching side effect and maps it to the public `Rung`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum StallAction {
    /// re-offer unfinished transfers on the SAME transport (rung a).
    Resume,
    /// 0 < attempt < max → repair the transport IN PLACE (rung c).
    Repair,
    /// attempt >= max, relay permitted, a browser's link → re-establish over
    /// the TURN relay (rung d).
    RelayEscalate,
    /// attempt >= max but `--no-relay` → fail clean (partial kept).
    ExhaustedRelayForbidden,
    /// attempt >= max and already on relay, or a CLI peer's WebRTC link (its
    /// ICE already holds the relay's candidates) → fail clean.
    ExhaustedAlreadyRelay,
}

/// Decide the stall-correction action for this attempt. Pure.
///
/// `attempt` is the 0-based count BEFORE this one (rung a is attempt 0).
///
///   attempt          0-based correction attempt for this episode
///   max_repairs      STALL_MAX_REPAIRS (the in-place-repair ceiling)
///   link             what carries the stalled transfer
///   relay_forbidden  the `--no-relay` hard direct-only promise
///   already_relayed  this link is ALREADY the relay (relay_only)
///
/// A session is never repaired, rebuilt or moved to a second link: its
/// paths change under it and silence pauses it (owner decision 1), so a
/// stalled transfer on it resumes on it, every time.
pub fn decide_stall_action(
    attempt: u32,
    max_repairs: u32,
    link: LinkKind,
    relay_forbidden: bool,
    already_relayed: bool,
) -> StallAction {
    if link == LinkKind::Session || attempt == 0 {
        return StallAction::Resume;
    }
    if attempt >= max_repairs {
        if relay_forbidden {
            return StallAction::ExhaustedRelayForbidden;
        }
        if already_relayed || link == LinkKind::CliWebRtc {
            return StallAction::ExhaustedAlreadyRelay;
        }
        return StallAction::RelayEscalate;
    }
    StallAction::Repair
}

// ============================================================================
// LIVENESS state machine: the data-flow phase of ONE link carrying an in-flight
// transfer, as seen by the bytes-moved stall watchdog.
//
// Why a machine: the watchdog's job is "no data for too long -> correct", but
// "too long" is NOT one number. A link that is still ESTABLISHING (TURN alloc +
// ICE + DTLS/SCTP + first chunk, which over a high-RTT relay routinely takes
// 10-30 s) has not earned the tight flowing-transfer threshold yet; charging it
// that threshold tore the link down and rebuilt it, and the rebuild re-exceeded
// the threshold -> an infinite repair loop that delivered ZERO bytes (the exact
// hang the watchdog exists to prevent). The fix is to make the timeout a
// property OF THE PHASE: this enum names the phases, and `classify` is the ONLY
// place a phase is paired with a clock, so "judge an establishing link by the
// flowing threshold" is unrepresentable.
//
// The phases and their allowed transitions (driven each watchdog tick by the
// observation `LiveObs` = in-flight? transport-up? first-byte-flowed? idle-ms):
//
//        no transfer in flight
//   ┌───────────────────────────────► Idle ◄───────────────────────────┐
//   │                                   │ transfer starts               │
//   │                                   ▼                               │
//   │                 (no transport yet, OR transport up but            │ transfer
//   │                  no first DATA byte) & idle < GRACE               │ ends /
//   │            ┌────────────────► Establishing ─────────┐            │ completes
//   │ first byte │                      │ idle ≥ GRACE     │ first byte │
//   │  + idle    │                      ▼                  │  flows     │
//   │  < STALL   │                   Stalled ◄─────────────┘            │
//   │            │                      │ (caller runs the ladder:      │
//   │            │                      │  decide_stall_action)         │
//   │            │   idle < STALL       ▼                               │
//   └─────────── Flowing ◄──── (repair re-establishes; the fresh        │
//                   │   ▲       transport has no first byte, so it       │
//                   │   │       re-enters Establishing -> GRACE again,   │
//                   └───┘       which is what BREAKS the repair loop)    │
//              idle ≥ STALL → Stalled ──────────────────────────────────┘
//
// Establishing can ONLY be judged by GRACE; Flowing/Stalled by STALL. There is
// no path that judges a not-yet-flowed link by STALL. After a repair, the new
// transport reports flowed=false, so the machine re-enters Establishing and the
// generous grace applies again, structurally preventing the loop.

/// The data-flow phase of one link carrying an in-flight transfer.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Liveness {
    /// No transfer in flight on this link, nothing for the watchdog to judge.
    Idle,
    /// A transfer is in flight but the link has not moved its first DATA byte yet
    /// (no transport, or a transport that has not yet delivered a chunk). Judged
    /// ONLY against the establishment grace, NEVER the flowing-stall threshold.
    Establishing,
    /// A data byte moved within the flowing-stall window. Healthy.
    Flowing,
    /// No progress past this phase's threshold: the watchdog must drive the
    /// correction ladder (`decide_stall_action`).
    Stalled,
}

/// One watchdog-tick observation of a link. The ONLY inputs the phase depends on.
#[derive(Debug, Clone, Copy)]
pub struct LiveObs {
    /// A transfer is in flight on this link (something to watch).
    pub in_flight: bool,
    /// A transport (data channel / QUIC) exists for this link.
    pub transport_up: bool,
    /// The link HAD a transport and every one of them (primary and workers)
    /// is severed (`Conn::transport_severed`: latched dead or not alive). Not the same as `!transport_up`: no transport yet is
    /// an establishment, a dead one is a link that will never move another
    /// byte and that nothing but this watchdog repairs while its peer
    /// connection still reads connected.
    pub transport_dead: bool,
    /// The transport exposes a tracked idle clock for current activity.
    pub flowed: bool,
    /// Ms since the last tracked data byte (`u64::MAX` if unavailable).
    pub idle_ms: u64,
    /// Before-first-byte establishment grace (`net::establish_grace_ms`).
    pub grace_ms: u64,
    /// Flowing-transfer no-progress threshold (`net::stall_ms`).
    pub stall_ms: u64,
}

/// The no-progress timeout a phase is judged against. The SINGLE place a phase
/// maps to its clock: an untracked link gets the grace, a tracked one the
/// tight threshold. Centralizing this is what makes the wrong-threshold bug
/// unrepresentable, callers ask `classify`, they never pick a threshold.
pub fn phase_threshold(flowed: bool, grace_ms: u64, stall_ms: u64) -> u64 {
    if flowed {
        stall_ms
    } else {
        grace_ms
    }
}

/// Classify a link's liveness phase from this tick's observation. Pure and
/// memoryless: the phase is a function of the observation, so there is no stored
/// state that can drift into an illegal combination.
pub fn classify(o: &LiveObs) -> Liveness {
    if !o.in_flight {
        return Liveness::Idle;
    }
    // A transport that existed and died is not establishing. A WebRTC data
    // channel declares itself dead on a write or flush the association never
    // acknowledges (heavy loss), while its peer connection stays connected, so
    // the establishment watchdog (which keys on the peer connection) never
    // fires either. Judged Establishing, the transfer waited on a channel that
    // could never carry a byte again, forever.
    if o.transport_dead {
        return Liveness::Stalled;
    }
    // No transport at all yet: ESTABLISHING, unconditionally. There is no
    // transport-open clock for the bytes watchdog to measure, and a link that
    // never gets a transport is the ESTABLISHMENT watchdog's job (C3 / Ev::Stuck),
    // not this one. Firing the correction ladder here would repair a link that
    // has nothing to repair.
    if !o.transport_up {
        return Liveness::Establishing;
    }
    // Transport up but no tracked activity clock: ESTABLISHING, judged against
    // the grace. Such a link can NEVER be Flowing.
    if !o.flowed {
        let grace = phase_threshold(false, o.grace_ms, o.stall_ms);
        return if o.idle_ms >= grace {
            Liveness::Stalled
        } else {
            Liveness::Establishing
        };
    }
    // A tracked activity clock is available: judged against the tight threshold.
    let thr = phase_threshold(true, o.grace_ms, o.stall_ms);
    if o.idle_ms >= thr {
        Liveness::Stalled
    } else {
        Liveness::Flowing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MAX: u32 = 5;

    use LinkKind::{Browser, CliWebRtc, Session};

    #[test]
    fn attempt0_resumes() {
        for link in [Session, CliWebRtc, Browser] {
            assert_eq!(decide_stall_action(0, MAX, link, false, false), StallAction::Resume);
        }
    }

    #[test]
    fn middle_attempts_repair_in_place() {
        for a in 1..MAX {
            assert_eq!(decide_stall_action(a, MAX, Browser, false, false), StallAction::Repair);
            assert_eq!(decide_stall_action(a, MAX, CliWebRtc, false, false), StallAction::Repair);
        }
    }

    #[test]
    fn a_session_always_resumes_on_itself() {
        for a in 0..MAX + 3 {
            for (forbidden, relayed) in [(false, false), (true, false), (false, true), (true, true)] {
                assert_eq!(decide_stall_action(a, MAX, Session, forbidden, relayed), StallAction::Resume);
            }
        }
    }

    #[test]
    fn only_a_browser_escalates_to_a_relay_link() {
        assert_eq!(decide_stall_action(MAX, MAX, Browser, false, false), StallAction::RelayEscalate);
        assert_eq!(decide_stall_action(MAX + 3, MAX, Browser, false, false), StallAction::RelayEscalate);
        assert_eq!(decide_stall_action(MAX, MAX, CliWebRtc, false, false), StallAction::ExhaustedAlreadyRelay);
    }

    #[test]
    fn exhausted_with_no_relay_fails_clean() {
        assert_eq!(decide_stall_action(MAX, MAX, Browser, true, false), StallAction::ExhaustedRelayForbidden);
    }

    #[test]
    fn exhausted_already_on_relay_fails_clean() {
        assert_eq!(decide_stall_action(MAX, MAX, Browser, false, true), StallAction::ExhaustedAlreadyRelay);
    }

    #[test]
    fn no_relay_takes_priority_over_already_relayed_at_exhaustion() {
        // Mirrors correct_stall: the relay_forbidden branch is checked first.
        assert_eq!(decide_stall_action(MAX, MAX, Browser, true, true), StallAction::ExhaustedRelayForbidden);
    }

    #[test]
    fn nothing_is_built_beside_a_cli_peers_session() {
        for intent in [BuildIntent::Establish, BuildIntent::Promote] {
            assert!(!may_build_link(false, Some(Session), intent), "{intent:?} beside a session");
        }
    }

    #[test]
    fn beside_a_cli_peers_webrtc_link_only_the_pairing_promotion_builds() {
        assert!(!may_build_link(false, Some(CliWebRtc), BuildIntent::Establish));
        assert!(may_build_link(false, Some(CliWebRtc), BuildIntent::Promote));
    }

    #[test]
    fn a_peer_with_no_live_link_may_be_dialled() {
        for browser in [false, true] {
            for intent in [BuildIntent::Establish, BuildIntent::Promote] {
                assert!(may_build_link(browser, None, intent));
            }
        }
    }

    #[test]
    fn a_browser_keeps_its_own_repair() {
        for held in [Session, CliWebRtc, Browser] {
            assert!(may_build_link(true, Some(held), BuildIntent::Establish));
        }
    }

    // ---- LIVENESS state machine -------------------------------------------
    const GRACE: u64 = 45_000;
    const STALL: u64 = 6_000;

    fn obs(in_flight: bool, transport_up: bool, flowed: bool, idle_ms: u64) -> LiveObs {
        LiveObs { in_flight, transport_up, transport_dead: false, flowed, idle_ms, grace_ms: GRACE, stall_ms: STALL }
    }

    #[test]
    fn no_transfer_is_idle_regardless_of_anything() {
        // !in_flight short-circuits before any threshold is consulted.
        assert_eq!(classify(&obs(false, true, true, u64::MAX)), Liveness::Idle);
        assert_eq!(classify(&obs(false, false, false, 0)), Liveness::Idle);
    }

    #[test]
    fn no_transport_is_always_establishing() {
        // No transport at all: the ESTABLISHMENT watchdog (C3 / Ev::Stuck) owns
        // "never connects", not the bytes watchdog. So this is Establishing
        // regardless of idle, the bytes watchdog must never declare a link with
        // nothing to repair Stalled (firing the ladder would repair nothing).
        for idle in [0u64, STALL + 1, GRACE, u64::MAX] {
            assert_eq!(classify(&obs(true, false, false, idle)), Liveness::Establishing);
        }
    }

    #[test]
    fn pre_first_byte_is_judged_by_grace_not_stall() {
        // THE REGRESSION: a transport that is up but has not delivered its first
        // byte, idle PAST the flowing threshold but WITHIN the grace, MUST be
        // Establishing, never Stalled. The old code declared this Stalled and
        // looped the repair forever, delivering zero bytes.
        let o = obs(true, true, /*flowed*/ false, STALL + 1);
        assert_eq!(classify(&o), Liveness::Establishing);
        // ...and is only Stalled once the (much larger) grace elapses.
        assert_eq!(classify(&obs(true, true, false, GRACE - 1)), Liveness::Establishing);
        assert_eq!(classify(&obs(true, true, false, GRACE)), Liveness::Stalled);
    }

    #[test]
    fn flowing_link_uses_the_tight_threshold() {
        // Once a byte has flowed, the tight STALL threshold applies.
        assert_eq!(classify(&obs(true, true, true, 0)), Liveness::Flowing);
        assert_eq!(classify(&obs(true, true, true, STALL - 1)), Liveness::Flowing);
        assert_eq!(classify(&obs(true, true, true, STALL)), Liveness::Stalled);
    }

    #[test]
    fn dead_transport_idle_max_is_stalled_when_flowed() {
        // A flowed transport reporting idle == u64::MAX (dead) is Stalled.
        assert_eq!(classify(&obs(true, true, true, u64::MAX)), Liveness::Stalled);
        // ...and a not-yet-flowed dead transport is Stalled too (idle >= grace).
        assert_eq!(classify(&obs(true, true, false, u64::MAX)), Liveness::Stalled);
    }

    /// The shape `stall_observation` really reports for a dead data channel:
    /// NOT up (a dead transport is not observed as up), no activity clock.
    /// Classified Establishing, the stall ladder never fired and a send whose
    /// channel died under loss waited on it until its rejoin window ran out,
    /// long after the network healed. Dead is a stall at once, whatever the
    /// clock says; no transport at all is still an establishment.
    #[test]
    fn a_dead_transport_is_stalled_not_establishing() {
        for idle in [0u64, STALL + 1, u64::MAX] {
            let dead = LiveObs { transport_dead: true, ..obs(true, false, false, idle) };
            assert_eq!(classify(&dead), Liveness::Stalled, "idle={idle}");
        }
        let idle_dead = LiveObs { transport_dead: true, ..obs(false, false, false, u64::MAX) };
        assert_eq!(classify(&idle_dead), Liveness::Idle, "nothing in flight, nothing to repair");
        assert_eq!(classify(&obs(true, false, false, u64::MAX)), Liveness::Establishing);
    }

    #[test]
    fn phase_threshold_is_grace_before_first_byte_stall_after() {
        assert_eq!(phase_threshold(false, GRACE, STALL), GRACE);
        assert_eq!(phase_threshold(true, GRACE, STALL), STALL);
    }

    #[test]
    fn repair_re_enters_establishing_grace_breaking_the_loop() {
        // The loop-breaker, as a state sequence: a flowing link stalls; the repair
        // brings up a FRESH transport (flowed=false), which the machine judges by
        // GRACE again (Establishing), not STALL, so a high-RTT relay re-establish
        // that takes > STALL but < GRACE is NOT re-declared Stalled.
        assert_eq!(classify(&obs(true, true, true, STALL)), Liveness::Stalled); // stalls
        // fresh transport after repair, mid-establish over a slow relay:
        assert_eq!(classify(&obs(true, true, false, STALL * 3)), Liveness::Establishing);
        // first byte over the new path -> back to Flowing:
        assert_eq!(classify(&obs(true, true, true, 0)), Liveness::Flowing);
    }

    #[test]
    fn grace_never_below_stall_via_classify_inputs() {
        // Even if a caller passed a grace smaller than stall (misconfig), a
        // not-yet-flowed link is judged by whatever grace was given, net::
        // establish_grace_ms() enforces grace >= stall, so this documents the
        // contract the classifier relies on.
        let weird = LiveObs { in_flight: true, transport_up: true, transport_dead: false, flowed: false, idle_ms: 5_000, grace_ms: 1_000, stall_ms: 6_000 };
        // idle 5000 >= grace 1000 -> Stalled (classifier honors the inputs).
        assert_eq!(classify(&weird), Liveness::Stalled);
    }
}
