use super::direct::DirectReadyCheck;
use super::{Conn, DirectAdoption, DirectAuth, DropReason, Link, MAX_ATTEMPTS, PendingSource, Presence};
use crate::host::Tone;
use crate::limits::{STALL_MAX_REPAIRS, VERIFY_PROBE_SID};
use crate::resilience;
use crate::sim_rt::{SimHashMap, SimHashSet};
use filament_cap::capability::{BindingStrength, IdentityState, PrincipalKind};
use filament_transport::clock::Instant;
use filament_transport::direct;
use filament_transport::net::{self, Ev, Transport};
use serde_json::json;
use std::sync::{Arc, Weak};
use std::time::Duration;

/// The longest the event loop waits on a best-effort control send to one link
/// (the periodic `state` ping, the stall probe). Those sends run inline, so an
/// unbounded one hands the whole loop to whichever peer stopped acknowledging.
pub const CONTROL_PROBE_BUDGET: Duration = Duration::from_secs(2);

/// RESILIENCE state, split out of the `Conn` god-struct so the stall/relay/
/// warm-standby/upgrade-probe bookkeeping is one named bag, not mixed in with
/// signaling + protocol state. The pure decisions live in `resilience.rs`.
#[derive(Default)]
pub struct ResilienceState {
    /// P0 (GAP-1): per-peer stall-repair bookkeeping for the bytes-moved
    /// watchdog. Tracks how many correction-ladder repairs we've already run for
    /// the current stall episode (bounded by MAX_ATTEMPTS) and whether a repair
    /// is in flight, so a single stall can't re-fire the ladder every tick while
    /// a repair is converging. Reset once the link starts flowing again.
    pub stall_repairs: SimHashMap<String, StallState>,
    /// Direct links displaced by a relay rescue, held open until the relay
    /// link is Up (see `RescueHold`, `settle_rescue_holds`).
    pub rescue_hold: SimHashMap<String, RescueHold>,
    /// Relay-rescue candidates kept as standbys (see `settle_rescue_holds`).
    pub rescue_parked: SimHashMap<String, (super::builds::BuiltPeer, Instant, bool)>,
    /// Earlier daemon links a proven replacement superseded, by pid: the
    /// exact links (`recv::dispatch::supersede`, `Conn::is_superseded`).
    pub superseded: SimHashMap<String, crate::conn::Supersession>,
    /// P1 (GAP-4): peers this session has COMMITTED to the relay route after the
    /// direct ladder exhausted (rung d). Once a pid is in here, we stop dialing /
    /// answering direct-QUIC for it (the direct path is what just failed and would
    /// only re-freeze, racing the relay link); all (re)establishment for it goes
    /// over relay-only WebRTC. Survives link drops (keyed by pid, not stored on the
    /// Link), so a re-establish never bounces back to the known-bad direct path.
    pub relay_committed: SimHashSet<String>,
    /// Replaced paths an upgraded link is still draining, by source, until
    /// released: what the peer sent on the old transport before the link
    /// moved is still this link's (`source_current`), and so is the binding
    /// it arrived on. The flag is set when the path is released.
    pub draining: SimHashMap<net::SourceId, DrainingPath>,
    /// A peer's `path-done` for a path this end has not replaced yet (it
    /// moved first): kept by source until this end's own adoption drains that
    /// path, which then starts with the peer's word already given.
    pub peer_done_early: SimHashMap<net::SourceId, String>,
    /// The lanes a peer's `path-done` has arrived on so far, by the path it
    /// names: it is sent once per lane (`lane::barrier_lanes`) and counts
    /// only when every copy is in.
    pub peer_done_lanes: SimHashMap<net::SourceId, SimHashSet<String>>,
    /// The device key a link had PROVEN on the path an in-place adoption just
    /// replaced, by pid, with the generation that adoption gave the link. The
    /// new path proves identity again from nothing, and an open arriving in
    /// that window (one the peer placed on the old path, which still drains)
    /// is held for the proof bound to this key (`park_on_deny`) instead of
    /// refused "does not know yours". It grants nothing: only the proof does.
    pub reproving: SimHashMap<String, ([u8; 32], u32)>,
    /// Peers whose warm-send session asked to move onto a direct path this end
    /// was still adopting; answered once the adoption lands or the attempt ends.
    pub deferred_handoff: SimHashSet<String>,
    /// P3 (GAP-3): the WARM-REDUNDANCY selectivity gate. TRUE only for long-lived
    /// / interactive sessions (the `up`/`up --shell` daemon acceptor; a transfer
    /// flagged interactive via `TUNLION_WARM_STANDBY=1` standing in for a tunnel),
    /// the sessions §2.4 says a mid-session drop is intolerable for. When set,
    /// `correct_stall` keeps the relay path as a pre-designated WARM standby and
    /// CUTS OVER to it on the FIRST stall (rung b) instead of grinding through the
    /// slow direct-repair rung (c)'s up-to-MAX_ATTEMPTS cold re-dials, so the
    /// failover is near-instant rather than a perceptible gap. FALSE for one-shot
    /// file `send` (the 90% case): the on-disk partial + C7 resume make the cold
    /// repair ladder correct and bounded, and a warm standby isn't worth a second
    /// socket / NAT mapping / keepalive for a single transfer (the honest cost
    /// tradeoff, §2.4 / §6). Defaulted by session kind at construction, overridable
    /// by `net::warm_standby_override()` (`TUNLION_WARM_STANDBY`).
    pub warm_standby: bool,
    /// P3: per-peer warm-standby bookkeeping, peers whose relay standby has
    /// already been cut over to in the current stall episode, so a flapping relay
    /// path can't re-fire the instant cutover every tick (it falls through to the
    /// bounded relay-stalled `Exhausted` honesty instead). Cleared by
    /// `note_progress` once bytes move again.
    pub warm_cutover: SimHashSet<String>,
    /// P5 (GAP-6): per-peer relay->direct UPGRADE-PROBE bookkeeping. Present only
    /// for peers currently committed to relay (`relay_committed`) on a session
    /// where the prober is eligible (warm_standby/daemon, relay permitted). Drives
    /// the backoff schedule (probe soon, then steady cadence) and the
    /// verify-before-upgrade window for a connected direct standby. Removed on a
    /// successful upgrade (cutover) or when the peer leaves.
    pub upgrade_probe: SimHashMap<String, UpgradeProbe>,
    /// P5: a snapshot of the local interface set (sorted IP strings) at the last
    /// probe schedule. A change (new/removed interface, wifi<->cellular,
    /// default-route move surfacing a new local IP) is the "walked home onto wifi"
    /// signal, we re-probe IMMEDIATELY. Polled cheaply each tick (no platform
    /// netlink dependency); the portable best-effort trigger the plan asks for.
    pub iface_snapshot: Vec<String>,
    /// When the local interface set last changed (`note_network_change`): the
    /// one local network-change signal, read by the upgrade prober and by the
    /// member redial (`Conn::member_redial_due`).
    pub net_changed_at: Option<Instant>,
    /// When each peer's current inbound/outbound transfer became in flight, so
    /// the bytes-moved watchdog measures silence since the transfer began, not
    /// since the link was opened. See `detect_stall`.
    pub in_flight_since: SimHashMap<String, Instant>,
    /// #892: per-DEVICE direct flap memory (`link_manager::DirectFlap`), keyed
    /// by `link_manager::flap_key`. Early losses of the direct path to a
    /// device's daemon put it in a cooldown during which its links are built
    /// on WebRTC (`start_direct_inner`); the upgrade prober brings it back to
    /// direct after the cooldown, through the verify window. Daemon memory
    /// only: a restart forgets it, which costs at most two more flaps.
    pub direct_flap: SimHashMap<String, crate::link_manager::DirectFlap>,
    /// The flap memory's tunables (`direct_flap_params`).
    pub flap_params: crate::link_manager::FlapParams,
    /// The subset of `relay_committed` that a flap COOLDOWN committed (as
    /// opposed to a stall-ladder escalation). Only these are lifted when the
    /// cooldown ends with no prober left (`lift_expired_flap_commitments`).
    pub flap_committed: SimHashSet<String>,
    /// Sids that left signaling while a direct link to them was up
    /// (`Conn::note_sid_departed`): the link's end is not counted as a strike.
    pub departed: SimHashSet<String>,
    /// The device key a link proved, by the presence name its peer announced
    /// (lowercased). A HINT for choosing WebRTC over direct when a dial has no
    /// proved key yet: a restarted peer comes back as a new sid with a new
    /// install uid, and a fleet sibling's dial has no pairing (the fleet
    /// rendezvous secret keys it), so the name is all that carries across.
    /// Written only from a proved key, read only to cool the dial to that
    /// sid, never to admit, address or authorize: a peer announcing someone
    /// else's name can only steer its own dial to WebRTC.
    pub name_devices: SimHashMap<String, [u8; 32]>,
}

/// The flap memory's tunables: `FlapParams::DEFAULT`. A `--features
/// test-hooks` build (the gates' binary) also reads
/// `TUNLION_DIRECT_COOLDOWN_MS` (the first cooldown; the cap is never below
/// it) and `TUNLION_DIRECT_EARLY_DEATH_MS`, so a gate need not wait 30
/// minutes. A release build has no knob: the constants in `link_manager`
/// are the rule.
#[cfg(not(feature = "test-hooks"))]
pub fn direct_flap_params() -> crate::link_manager::FlapParams {
    #[cfg(feature = "sim")]
    if let Some(p) = crate::sim_rt::sim_flap_params() {
        return p;
    }
    crate::link_manager::FlapParams::DEFAULT
}

/// See the release-build twin above.
#[cfg(feature = "test-hooks")]
pub fn direct_flap_params() -> crate::link_manager::FlapParams {
    #[cfg(feature = "sim")]
    if let Some(p) = crate::sim_rt::sim_flap_params() {
        return p;
    }
    let env_ms = |k: &str| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| *n > 0)
    };
    let mut p = crate::link_manager::FlapParams::DEFAULT;
    if let Some(base) = env_ms("TUNLION_DIRECT_COOLDOWN_MS") {
        p.base_ms = base;
        p.cap_ms = p.cap_ms.max(base);
    }
    if let Some(early) = env_ms("TUNLION_DIRECT_EARLY_DEATH_MS") {
        p.early_ms = early;
        p.proven_ms = p.proven_ms.max(early);
    }
    p
}

/// P0: one peer's stall-repair episode state.
#[derive(Default)]
pub struct StallState {
    /// Repairs attempted in the current episode (rung a is the first).
    pub attempts: u32,
    /// `true` between firing the ladder and the next observed byte of progress,
    /// so the per-tick watchdog doesn't re-arm while a repair is converging.
    pub pending: bool,
    /// P1 (GAP-4): `true` once this episode escalated to relay (rung d) and a
    /// FRESH relay WebRTC link is establishing (no transport yet). The new link
    /// isn't tracked by `direct_pending`, so without this latch `detect_stall`
    /// would keep seeing the (transport-less) link idle and re-fire the ladder
    /// into a premature `Exhausted` before relay even connects. Cleared by
    /// `note_progress` on the first byte over the relay path.
    pub relayed: bool,
}

/// A direct link a relay rescue displaced, kept open until the relay link
/// proves itself. Make before break: the rescue installs the relay link under
/// the peer's id, but closing the direct link at that moment makes this end
/// tear it down alone. The peer then sees a lost connection before its own
/// ladder has cut over, takes the repair path, and never answers the relay.
pub struct RescueHold {
    pub link: Link,
    pub since: Instant,
}

/// P5 (GAP-6): one peer's relay->direct UPGRADE-PROBE state. Lifecycle:
///   IDLE  : armed (relay-committed); `next_at` is when the next probe fires,
///            `attempt` drives the exponential backoff (first_ms → steady_ms).
///   PROBING: a direct dial is in flight (a `DirectPending{probe:true}` exists);
///            we don't re-fire until it resolves (win → VERIFYING, or expiry →
///            back to IDLE with a longer backoff).
///   VERIFYING: a direct standby CONNECTED (`standby` set). It must move data
///            CONTINUOUSLY for `verify_ms` before we cut over; `verify_started`
///            marks when it connected. If it goes idle past `verify_idle_ms` or
///            never reaches `verify_ms` of sustained progress, it is DISCARDED
///            and we go back to IDLE (stay on relay, the no-flap guard).
pub struct UpgradeProbe {
    /// failed-probe count; each failure backs the cadence off toward steady_ms.
    pub attempt: u32,
    /// when the next probe may fire (None ⇒ probe ASAP, e.g. just armed or a
    /// network-change re-probe).
    pub next_at: Option<Instant>,
    /// the connected-but-unverified direct standby transport (VERIFYING state).
    pub standby: Option<Arc<dyn Transport>>,
    /// the route label of the standby (`direct-quic` / `holepunched`).
    pub standby_route: &'static str,
    /// when the standby connected, the start of the verify window.
    pub verify_started: Option<Instant>,
    /// the standby's `idle_ms()` floor observed so far in the verify window, used
    /// to require SUSTAINED progress (it must keep moving, not just connect).
    pub verify_last_idle: u64,
    /// successful verify beats accumulated in the current window; the
    /// cutover requires MIN_VERIFY_BEATS sustained samples, not elapsed
    /// time alone (elapsed races loop cadence and upgrades a standby that
    /// dies after its first few KB before the freeze is ever sampled).
    pub verify_beats: u32,
    /// Authorization token of the current standby, captured at readiness.
    pub token: Option<net::AttemptId>,
    /// Immutable authorization snapshot copied from the probe's DirectPending.
    pub auth: Option<DirectAuth>,
    /// The follower end of a pair has pushed its due probe back once
    /// (`tick_upgrade_prober`'s leader rule); cleared when it fires.
    pub deferred: bool,
    /// This end committed only to answer the peer's probe (UPGRADE-JOIN);
    /// a failed probe un-commits it (`mark_probe_failed`).
    pub joined: bool,
    /// The pre-upgrade relay transport+peer, held alive while the adopted
    /// direct link proves itself (authenticated identity + verdict Up). The relay
    /// is released only once the switch is announced on that proof; if the
    /// direct dies first, these fields restore the relay link as it was.
    pub retiring: Option<RetiringLink>,
    /// What a probe dials with when the link carries no pair binding: the
    /// fleet name and rendezvous secret of the fleet dial this commitment
    /// came from. Never written onto the link (that would read as a pairing).
    pub fleet_dial: Option<(String, String)>,
    /// The peer asked to move a send onto the new path (`path-promote`)
    /// before this end adopted it: answered `path-promoted` at the adoption
    /// (`perform_upgrade`), `path-declined` if the upgrade fails first.
    pub handoff_asked: bool,
    /// Rung (d) over QUIC: this probe races only the relay, to move a wedged
    /// direct link onto relayed QUIC (`Conn::escalate_to_quic_relay`).
    pub relay_only: bool,
}

/// A replaced path whose already-read frames the link still admits, by
/// source: the link's old transport and WebRTC peer, held weakly because the
/// retiring task owns them until release.
pub struct DrainingPath {
    pub pid: String,
    pub released: Arc<std::sync::atomic::AtomicBool>,
    pub transport: Option<Weak<dyn Transport>>,
    pub peer: Option<Weak<net::Peer>>,
    /// The peer said it is done with this path (`path-done`): it sends nothing
    /// more on it and no session of its rides it.
    pub peer_done: Arc<std::sync::atomic::AtomicBool>,
    /// The peer has read this end's `path-done` (`path-done-ack`), so it has
    /// read everything this end sent on the path before it: only then may
    /// this end close it. Closed on the peer's word alone, the path dropped
    /// this end's own frames still queued on it (relay-quic-gates U1: the
    /// relay closed two seconds after the move with a file's last bytes
    /// still on it, "TRUNCATED").
    pub done_acked: Arc<std::sync::atomic::AtomicBool>,
}

/// The relay link as it was before the direct adoption, kept so the switch
/// can complete (release) or roll back (restore) on the proven edge.
pub struct RetiringLink {
    pub transport: Option<Arc<dyn Transport>>,
    pub peer: Option<Arc<net::Peer>>,
    pub direct: bool,
    pub direct_route: String,
    pub transport_id: u64,
    pub generation: u32,
    pub source: net::SourceId,
    pub attempt: Option<net::AttemptId>,
    pub identity_binding: filament_cap::capability::BindingStrength,
    pub identity_state: filament_cap::capability::IdentityState,
}

impl UpgradeProbe {
    pub fn armed() -> Self {
        UpgradeProbe {
            attempt: 0,
            next_at: None, // first probe is scheduled by the prober tick
            standby: None,
            standby_route: "direct-quic",
            verify_started: None,
            verify_last_idle: u64::MAX,
            verify_beats: 0,
            token: None,
            auth: None,
            deferred: false,
            joined: false,
            retiring: None,
            fleet_dial: None,
            handoff_asked: false,
            relay_only: false,
        }
    }
}

/// P0: which correction rung the stall ladder took (see `Conn::correct_stall`).
#[derive(Debug, PartialEq)]
pub enum Rung {
    /// (a) re-offer unfinished transfers on the SAME transport (resume:true).
    Resume,
    /// (c) the transport was repaired in place (fresh direct dial / ICE-restart).
    Repaired,
    /// (d) P1: direct rungs a→c spent → the link was RE-ESTABLISHED over the TURN
    /// relay (relay-only ICE), preserving the on-disk partial. The fresh relay
    /// transport's ChannelReady re-offers the unfinished transfers (resume:true)
    /// and prints the honest relay banner.
    Relayed,
    /// rungs a→d unavailable: direct rungs spent AND relay is forbidden
    /// (`--no-relay`) or we were already on relay. The caller FAILS CLEANLY, a
    /// kept partial, a clear error, never a hang.
    Exhausted,
}

/// What principal a relay->direct upgrade's rebuilt Link should carry.
///
/// Extracted as a PURE fn so the invariant is testable: `Conn::for_command`
/// needs a live socket.io client, so the calling method cannot be unit-tested,
/// and before this the only check on the rule was reading it.
///
/// The rule: carry the pre-upgrade principal. `adopt_direct_transport` used to
/// hardcode `(true, OwnerDevice)`, so an upgrade PROMOTED any link to
/// owner-equivalence, the escalation `adopt_direct` fail-safes against and whose
/// comment records a REVOKED device delivering a file. `None` keeps the old
/// default, since it means the link vanished and that is a separate question.
pub fn upgrade_principal(
    carried: &Option<(bool, PrincipalKind)>,
) -> (bool, PrincipalKind) {
    match carried {
        Some((trusted, kind)) => (*trusted, kind.clone()),
        None => (true, PrincipalKind::OwnerDevice),
    }
}

/// The serving link's identity facts, carried onto the upgrade's rebuilt
/// link. The standby was dialed with the pair secret for this pid and passed
/// `check_direct_ready` validation, so it is the same authenticated peer the
/// relay link resolved; resetting identity to Pending/None (the old adopt)
/// made `peer_device_key` read `None` on the new link, and the receiver's
/// daemon gate then declined the sender's resume re-offer with NOCHAIN
/// before identity re-resolved on the new transport, abandoning the file
/// mid-upgrade. The binding is downgraded to Inferred: a Proven proof was
/// made over the OLD transport's fingerprints and must not read as proven
/// possession on the new one; the key itself is the same peer's either way.
#[derive(Clone, Copy)]
pub(super) struct CarriedIdentity {
    device_pub: Option<[u8; 32]>,
    announced_pub: Option<[u8; 32]>,
    state: IdentityState,
    binding: BindingStrength,
    cert_expires: Option<u64>,
}

impl CarriedIdentity {
    fn from_link(link: &Link) -> Self {
        Self {
            device_pub: link.identity_device_pub,
            announced_pub: link.announced_device_pub,
            state: link.identity_state,
            binding: match link.identity_binding {
                BindingStrength::Proven => BindingStrength::Inferred,
                other => other,
            },
            cert_expires: link.identity_cert_expires,
        }
    }
}

impl Conn {
    // --- P0 (GAP-1): the bytes-moved STALL watchdog + correction ladder ------
    //
    // The single byte-flow primitive `Transport::idle_ms()` already exists
    // (net.rs) and is stamped at the unambiguous "a data byte moved" point on
    // both send and receive. #28 wired it ONLY to the supersede decision; this
    // is the second consumer the audit calls the core gap: a watchdog that
    // declares an OPEN, ALIVE link bad when an in-flight transfer moves zero
    // bytes, the "stuck at 0%" hang, and drives the least-disruptive
    // correction. Run from the main event loop's tick (no new concurrency: F8).

    /// Build the detector's transport observation without treating presence or
    /// an idle sentinel as proof of liveness. Dead transports are excluded from
    /// the activity sample, and the maximum idle age prevents a worker from
    /// masking a stalled primary.
    /// Whether a transport can never carry another byte: latched dead, or
    /// reporting itself not alive. A WebRTC data channel answers both the same
    /// way (its `is_dead` is the latch `is_alive` reads). Both are still asked
    /// because a direct QUIC link disagrees for a moment: quinn has closed the
    /// connection (`is_alive() == false`) before the reader latched `dead`, and
    /// a link in that window is just as gone.
    pub fn transport_severed(t: &dyn Transport) -> bool {
        t.is_dead() || !t.is_alive()
    }

    pub fn stall_observation(
        transport: Option<&dyn Transport>,
        workers: &[Arc<dyn Transport>],
    ) -> (bool, bool, u64) {
        let mut transport_up = false;
        let mut flowed = false;
        let mut idle_ms: Option<u64> = None;

        let mut observe = |t: &dyn Transport| {
            if !t.is_alive() {
                return;
            }
            transport_up = true;
            if let Some(idle) = t.idle_ms_tracked() {
                flowed = true;
                idle_ms = Some(idle_ms.map_or(idle, |current| current.max(idle)));
            }
        };
        if let Some(t) = transport {
            observe(t);
        }
        for worker in workers {
            observe(worker.as_ref());
        }

        (transport_up, flowed, idle_ms.unwrap_or(u64::MAX))
    }

    /// Per-tick check: if a transfer is in flight (`in_flight`) on a link whose
    /// `idle_ms()` has crossed the stall threshold, return its (pid, idle_ms) so
    /// the loop can emit `Ev::TransferStalled`. Returns `None` for a flowing or
    /// idle-but-empty link. Resetting bookkeeping on observed progress lives in
    /// `note_progress`, so a slow-but-MOVING link (which keeps advancing
    /// idle_ms's baseline) never trips, the threshold is on time-since-last-byte,
    /// never on throughput.
    ///
    /// `dead_is_stall`: whether a transport that latched dead counts as a stall.
    /// The SENDER passes true: it owns the offer, so it owns re-establishing a
    /// link whose channel died, and nothing else does while the peer connection
    /// still reads connected. The receiver passes false: it answers the
    /// sender's re-dial, and parking its partials plus dropping the link on its
    /// own would let a one-shot receive with one file done and one mid-transfer
    /// quiet-exit as "done".
    pub fn detect_stall(&mut self, pid: &str, in_flight: bool, dead_is_stall: bool) -> Option<u64> {
        let in_episode = self
            .resil
            .stall_repairs
            .get(pid)
            .map(|s| s.pending)
            .unwrap_or(false);
        // The liveness PHASE is the single source of truth (resilience::classify):
        // it pairs each phase with its own clock, so an ESTABLISHING link (no first
        // byte yet) is judged by the generous grace and a FLOWING one by the tight
        // stall threshold. This makes "judge a still-establishing link by the 6 s
        // flowing threshold" - the high-RTT relay repair loop - unrepresentable.
        // See docs/transfer-state-machine.md.
        // Aggregate across primary + worker transports: during multi-stream
        // transfers data rides the workers, so the primary can appear idle.
        // Do not infer liveness from presence or idle sentinels.
        let link = self.links.get(pid);
        let transport = link.and_then(|l| l.transport.as_ref());
        let workers: Vec<Arc<dyn Transport>> = link.map(|l| l.workers.clone()).unwrap_or_default();
        let (transport_up, flowed, idle_ms) =
            Self::stall_observation(transport.map(|t| t.as_ref()), &workers);
        // A severed primary with no live worker beside it: the link
        // had a transport and lost it. The send loop already routes a dead
        // transport to the ladder (`transport_dead || link_alive`); without
        // this the classifier read it as an establishment and never got there.
        let transport_dead = dead_is_stall
            && transport.is_some_and(|t| Self::transport_severed(t.as_ref()))
            && workers.iter().all(|w| Self::transport_severed(w.as_ref()));
        // The stall clock starts when THIS transfer did. A link's idle time
        // counts from when it opened (or last moved bytes), so a link that sat
        // idle before a transfer was offered on it read as stalled the moment
        // the transfer began: measured in CI (gate 14b at -vv), a restarted
        // daemon's link idle 16.98 s accepted a resume and declared "inbound
        // stall: 16983ms" in the same second, tearing down the link it had just
        // accepted on, before one byte could move.
        let idle_ms = if in_flight {
            let since = *self
                .resil
                .in_flight_since
                .entry(pid.to_string())
                .or_insert_with(Instant::now);
            idle_ms.min(u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX))
        } else {
            self.resil.in_flight_since.remove(pid);
            idle_ms
        };
        // Through the log sink (debug level), never a direct write to stderr
        // from the loop: the host writes its log off the loop, and a write to
        // a log file can wait on the filesystem's journal for tens of ms.
        #[cfg(debug_assertions)]
        self.log.debug(&format!(
            "[STALL] pid={pid} in_flight={in_flight} transport_up={transport_up} flowed={flowed} idle_ms={idle_ms} workers={} cluster={:?}",
            workers.len(),
            transport
                .map(|t| t.idle_ms())
                .into_iter()
                .chain(workers.iter().map(|w| w.idle_ms()))
                .collect::<Vec<_>>()
        ));
        let obs = resilience::LiveObs {
            in_flight,
            transport_up,
            transport_dead,
            flowed,
            idle_ms,
            grace_ms: net::establish_grace_ms(),
            stall_ms: net::stall_ms(),
        };
        match resilience::classify(&obs) {
            resilience::Liveness::Flowing => {
                self.note_progress(pid);
                None
            }
            resilience::Liveness::Establishing => {
                // During an active repair cycle (new transport not yet
                // established), the episode must survive so the next stall
                // picks up at the correct rung instead of restarting from
                // Resume (which fails because the link was dropped).
                let in_repair = self
                    .resil
                    .stall_repairs
                    .get(pid)
                    .map(|s| s.pending)
                    .unwrap_or(false);
                if !in_repair {
                    self.note_progress(pid);
                }
                None
            }
            // Nothing in flight: drop stray bookkeeping.
            resilience::Liveness::Idle => {
                self.resil.stall_repairs.remove(pid);
                None
            }
            // No progress past the phase threshold. Open a new episode, or (if one
            // is already open) re-fire the ladder UNLESS a repair is converging -
            // re-emitting every tick would thrash while the replacement transport
            // is still establishing.
            resilience::Liveness::Stalled => {
                if in_episode && self.repair_in_flight(pid) {
                    None
                } else {
                    Some(obs.idle_ms)
                }
            }
        }
    }

    /// Is a repair for this peer's stall episode currently converging (a re-dial
    /// in flight or the ladder mid-step)? Used to avoid re-firing every tick.
    pub(super) fn repair_in_flight(&self, pid: &str) -> bool {
        // A direct re-dial is pending, OR the ladder just acted and we're waiting
        // on the next observation. We treat `direct_pending` as the convergence
        // signal for rung (c)'s fresh dial. P1: a relay escalation (rung d) builds
        // a fresh WebRTC link NOT tracked by `direct_pending`, so the per-episode
        // `relayed` latch is its convergence signal, both keep the watchdog from
        // re-firing while the replacement transport is still establishing.
        if self.direct_pending.contains_key(pid) {
            return true;
        }
        self.resil
            .stall_repairs
            .get(pid)
            .map(|s| s.relayed)
            .unwrap_or(false)
    }

    /// Clear a peer's stall episode, called when bytes are observed moving
    /// again (the link recovered) or nothing is in flight.
    pub fn note_progress(&mut self, pid: &str) {
        self.resil.stall_repairs.remove(pid);
        // P3: a fresh byte means the (warm-cut-over) path is healthy again, let a
        // FUTURE episode warm-cut-over once more if it too stalls.
        self.resil.warm_cutover.remove(pid);
    }

    /// Decide the correction RUNG for the current stall episode and (for rung c)
    /// repair the transport in place WITHOUT tearing the session down. Returns:
    ///   `Rung::Resume`: rung (a): caller re-offers unfinished transfers with
    ///                     resume:true on the SAME transport (cheapest).
    ///   `Rung::Repaired`: rung (c): the transport was repaired in place
    ///                     (direct: fresh QUIC dial of the known device;
    ///                     WebRTC: restart_ice), caller re-offers once it's back.
    ///   `Rung::Relayed`, rung (b)/(d): re-established over the TURN relay. P3
    ///                     reaches this on the FIRST stall for a warm-standby
    ///                     (interactive) session, instant failover to the
    ///                     pre-designated warm alternate; P1 reaches it at the
    ///                     ladder ceiling for a one-shot transfer.
    ///   `Rung::Exhausted`: rungs a→c spent (MAX_ATTEMPTS) AND relay unavailable
    ///                     (forbidden / already on relay), fail clean, kept partial.
    /// Bounds the episode by MAX_ATTEMPTS, reusing the same ceiling as on_stuck.
    pub async fn correct_stall(&mut self, pid: &str) -> Rung {
        // P3 (GAP-3): once this episode has CUT OVER to the warm relay standby, a
        // SECOND Ev::TransferStalled that was already QUEUED before the cutover ran
        // (the loops emit one per tick while the stall holds) must NOT re-enter the
        // ladder and run a COLD in-place repair on top of the converging cutover,
        // that tore the fresh relay link down ("ICE Agent can not be restarted when
        // gathering"). Swallow it as a no-op (`Repaired` is the benign "in flight,
        // nothing to do" for both handlers). This guard is keyed on `warm_cutover`,
        // which is ONLY ever set on the warm path, so the COLD ladder (P0/P1) is
        // byte-for-byte unchanged and still climbs rung a→c→d normally. Cleared by
        // `note_progress` when the relay path moves a byte.
        if self.resil.warm_cutover.contains(pid) {
            return Rung::Repaired;
        }
        // The send loop measures a stall on every pass and the event that
        // carries it is handled later, so several are queued before the first
        // one repairs anything. Once a repair is converging (a re-dial pending,
        // or the link rebuilding with no transport yet), the rest were measured
        // on the link that repair already replaced. Counting them climbed the
        // ladder from attempt 1 to the relay escalation in one second, and with
        // no TURN server that relay-only re-dial could never connect.
        if self.resil.stall_repairs.get(pid).is_some_and(|s| s.pending)
            && (self.direct_pending.contains_key(pid) || self.transport_of(pid).is_none())
        {
            return Rung::Repaired;
        }
        // Check transport dead BEFORE the mutable borrow so the borrow-split
        // is unambiguous. When the transport is structurally dead (I/O error,
        // not a vanished peer), rung (a) Resume (re-offer on the same transport)
        // is guaranteed wasted — send_frame checks the dead flag and errors
        // immediately. Skip ahead to rung (c) Repair (re-dial direct QUIC) on
        // the first ladder tick, collapsing a wasted stall cycle.
        let dead_on_entry = self
            .transport_of(pid)
            .is_some_and(|t| Self::transport_severed(t.as_ref()));
        let st = self.resil.stall_repairs.entry(pid.to_string()).or_default();
        st.pending = true;
        if dead_on_entry && st.attempts == 0 {
            st.attempts = 1;
        }
        let attempt = st.attempts;
        st.attempts += 1;

        // P3 (GAP-3): WARM-REDUNDANCY instant failover (rung b). For a long-lived
        // / interactive session (`warm_standby`), the relay is a PRE-DESIGNATED
        // WARM standby kept ready alongside the primary direct path. On the FIRST
        // detected stall we CUT OVER to it IMMEDIATELY rather than grinding through
        // the slow direct-repair rungs, rung (a)'s resume-and-wait-another-stall,
        // then rung (c)'s up-to-MAX_ATTEMPTS cold re-dials, each of which costs a
        // full stall threshold before it gives up. Those rungs are correct for a
        // one-shot file (the on-disk partial makes a cold repair fine), but for an
        // interactive session every one of those windows is a visible, intolerable
        // gap. Cutting straight to the warm relay collapses N×stall_ms of cold
        // re-establish into a single relay cutover (rung d's machinery, but reached
        // on stall #1 instead of stall #~6), preserving the on-disk partial / PTY
        // stream / tunnel state via the same C7 resume seam.
        //
        // Gated tightly so we never pay this on the wrong session:
        //   - `warm_standby` (session-kind selectivity) must be on;
        //   - relay must be PERMITTED (`--no-relay` keeps the hard direct-only
        //     promise → fall through to the normal ladder, which fails clean);
        //   - we must not be ON relay already (`relay_only`), then relay is the
        //     PRIMARY that stalled, so there's no warmer alternate; fall through to
        //     the ladder, which lands on the honest "still stalled on relay" exit;
        //   - we cut over at most ONCE per episode (`warm_cutover`), a flapping
        //     relay can't re-fire instant cutover every tick; the second stall on
        //     the relay path falls through to the bounded relay-stalled honesty.
        let warm_eligible = self.resil.warm_standby
            && !self.host.relay_forbidden()
            && !self.relay_only
            && !self.resil.warm_cutover.contains(pid);
        // The ladder DECISION (which rung) is pure and lives in resilience.rs; this
        // method owns the state mutation + the rung's side effect.
        match resilience::decide_stall_action(
            attempt,
            STALL_MAX_REPAIRS,
            warm_eligible,
            self.host.relay_forbidden(),
            self.relay_only,
        ) {
            resilience::StallAction::WarmCutover => {
                // P3 (GAP-3) WARM-REDUNDANCY instant failover (rung b): cut straight
                // to the pre-designated warm relay standby instead of grinding the
                // slow direct-repair rungs (intolerable for an interactive session).
                // DEBUG, resilience internal; visible at -v / TUNLION_LOG=debug.
                self.log.debug(&self.log.paint(
                    Tone::Warn,
                    "  transfer stalled, cutting over to the warm relay standby (instant failover)",
                ));
                self.resil.warm_cutover.insert(pid.to_string());
                // Latch the episode as relaying so detect_stall waits for the fresh
                // relay path to move a byte (clearing the episode) instead of
                // re-firing the ladder while the cutover converges.
                if let Some(st) = self.resil.stall_repairs.get_mut(pid) {
                    st.relayed = true;
                }
                self.escalate_to_relay(pid).await;
                Rung::Relayed
            }
            resilience::StallAction::Resume => {
                // Rung (a): cheapest, re-issue on the same transport. The caller
                // owns `outgoing` and does the actual re-offer; we just classify.
                // DEBUG, resilience internal (rung (a) resume on the same link).
                self.log.debug(&self.log.paint(
                    Tone::Warn,
                    "  transfer stalled, resuming on the same link",
                ));
                Rung::Resume
            }
            resilience::StallAction::ExhaustedRelayForbidden => {
                // The hard direct-only promise: never silently fall to a relay.
                // CRITICAL, a clean fatal path-decision the user must see (-q too).
                self.log.critical(&self.log.paint(
                    Tone::Warn,
                    "  couldn't establish a direct path; relay disabled (--no-relay), \
                    partial kept on disk. Re-run to resume, or drop --no-relay to \
                     allow relay fallback.",
                ));
                Rung::Exhausted
            }
            resilience::StallAction::ExhaustedAlreadyRelay => {
                // We already re-established over relay and it ALSO stalled: no harder
                // rung. Stop honestly with the partial preserved.
                // CRITICAL, a terminal honesty line the user must see (-q too).
                self.log.critical(&self.log.paint(
                    Tone::Warn,
                    "  transfer still stalled on the relay route, partial kept on disk. \
                     Re-run to resume.",
                ));
                Rung::Exhausted
            }
            resilience::StallAction::RelayEscalate => {
                // Rung (d): re-establish over the TURN relay, preserving the on-disk
                // partial (C7 resume). Bounded: one escalation per episode.
                // CRITICAL, P1's value-prop: the never-flaky promise kicking in.
                self.log.critical(&self.log.paint(
                    Tone::Warn,
                    "  direct paths exhausted, falling back to the TURN relay",
                ));
                if let Some(st) = self.resil.stall_repairs.get_mut(pid) {
                    st.relayed = true;
                }
                self.escalate_to_relay(pid).await;
                Rung::Relayed
            }
            resilience::StallAction::Repair => {
                // Rung (c): repair the transport IN PLACE under the live session.
                // DEBUG, resilience internal (in-place repair).
                self.log.debug(&self.log.paint(
                    Tone::Warn,
                    &format!(
                        "  transfer stalled, repairing the link in place (attempt {}/{})",
                        attempt, STALL_MAX_REPAIRS
                    ),
                ));
                self.repair_link_in_place(pid).await;
                Rung::Repaired
            }
        }
    }

    /// Rung (c): rebuild a path under the LIVE session, preserving the on-disk
    /// partial (C7 resume re-offers from the saved offset on the new transport).
    /// - direct-QUIC link: drop the wedged transport and re-arm the known-device
    ///   direct dial (`start_direct`), which re-advertises candidates; the peer's
    ///   matching re-dial (it runs the same watchdog) completes a FRESH
    ///   authenticated QUIC connection → `Ev::DirectReady` → `adopt_direct` swaps
    ///   in the new transport → ChannelReady re-offers the unfinished transfers.
    /// - WebRTC link: `restart_ice()`, keeps the RTCPeerConnection + DTLS keys;
    ///   only ICE re-gathers, so transfers resume on the same channel once ICE
    ///   re-converges (no re-key, the preferred repair when available). Not for
    ///   a channel that already latched dead: that one is rebuilt like a direct
    ///   link, since no ICE restart revives it.
    async fn repair_link_in_place(&mut self, pid: &str) {
        let Some(l) = self.links.get(pid) else { return };
        // An ICE restart renews the PATH under a data channel; it cannot revive
        // a channel that already latched dead (a write or flush the association
        // never acknowledged). That transport stays dead whatever ICE does, so
        // a dead WebRTC link is rebuilt the way a wedged direct one is.
        let dead = l.transport.as_ref().is_some_and(|t| Self::transport_severed(t.as_ref()))
            && l.workers.iter().all(|w| Self::transport_severed(w.as_ref()));
        if l.direct || dead {
            // Fresh QUIC dial of the known device. Pull the (name,secret) the
            // link was born with so the re-dial re-authenticates to the SAME pair
            // secret (session identity is stable across the swap; only the wire
            // keys rotate, documented in §2.5).
            let known = l.expected_secret.clone();
            let info = l.info.clone();
            let was_active = self.is_active(pid);
            self.retire_link(pid, DropReason::StallTeardown); // gate-refused while verdict Up: candidate then builds alongside
            if let Some(binding) = known {
                self.redial_direct(pid, &binding).await;
                if was_active {
                    // start_direct creates no Link yet; keep the slot pointed here
                    // so adopt_direct's ChannelReady re-offers to the right target.
                    self.active = Some(pid.to_string());
                }
            } else {
                // No stored secret to re-dial direct, fall back to a WebRTC
                // re-establish under the session (still preserves the partial).
                // This IS the fallback: swallowing its failure is how a lost
                // direct race became a transfer with no link and no diagnostic.
                if was_active {
                    self.note_active(pid);
                }
                if let Err(e) = self.establish_as(info, Some(false)).await {
                    self.log.debug(&format!("  WebRTC fallback for {pid} failed: {e}"));
                }
            }
        } else if let Some(p) = l.peer.clone() {
            // WebRTC: ICE-restart in place, no teardown, no re-key.
            p.restart_ice();
        }
    }

    /// Rung (d), P1 (GAP-4): the direct/in-place ladder is exhausted, so
    /// RE-ESTABLISH this transfer over the TURN relay (relay-only ICE), the
    /// automatic version of the manual `--relay` the Pixel delivery and the runner
    /// both had to perform by hand. The on-disk partial is preserved at the seam:
    /// we re-establish a fresh WebRTC link with `RTCIceTransportPolicy::Relay`, and
    /// its ChannelReady re-offers the unfinished transfers with `resume:true` from
    /// the saved `.part` offset (no restart-from-zero, C7). Flipping the
    /// connection-wide `relay_only` flag also makes any subsequent repair on this
    /// session relay-only, so we don't bounce back to a known-bad direct path.
    /// Session identity (the pair secret / verified petname) is stable across the
    /// swap, only the wire keys rotate (§2.5). Bounded: one escalation per stall
    /// episode (the caller returns `Rung::Relayed` and the `stall_repairs` counter
    /// is already at the ceiling, so the ladder can't re-fire until progress
    /// resumes and resets it).
    pub(super) async fn escalate_to_relay(&mut self, pid: &str) {
        if self.escalate_to_quic_relay(pid).await {
            return;
        }
        // Latch the whole connection onto relay-only ICE: the re-establish below
        // and every later (re)establish for this session now forces TURN.
        self.relay_only = true;
        // Commit THIS peer to relay: stop dialing/answering direct-QUIC for it, so
        // the known-bad direct path can't keep winning the race and re-freezing
        // while the relay link tries to form (the exact thrash the sim exposed).
        self.resil.relay_committed.insert(pid.to_string());
        // From here it is an escalation, not a cooldown commitment: it must
        // not be lifted when a flap cooldown ends.
        self.resil.flap_committed.remove(pid);
        let Some(l) = self.links.get(pid) else { return };
        let info = l.info.clone();
        let known = l.expected_secret.clone();
        let was_active = self.is_active(pid);
        // Retire the wedged incumbent through the manager gate, then
        // re-establish over WebRTC relay-only. StallTeardown is not immediate
        // any more: against a verdict-Up link the retire is refused and the
        // relay builds alongside as a candidate, switching only when it
        // installs proven. We deliberately do NOT re-arm the direct-QUIC dial
        // here even if a secret is known: direct is what just failed, and
        // relay is a WebRTC path, so we go straight to `establish`
        // (relay-only ICE).
        self.retire_link(pid, DropReason::StallTeardown);
        if let Some((name, secret)) = &known {
            self.note_binding(pid, (name.clone(), secret.clone()));
        }
        if was_active {
            self.note_active(pid);
        }
        // Clear any stray pending direct attempt so `establish` (which early-
        // returns while a direct attempt owns the peer, to keep the ladder
        // sequential) is never suppressed for the relay re-establish.
        let _ = self.take_direct_pending(pid);
        // Carry the proven identity into the fresh relay link so the post-channel
        // pair-proof still binds to the same device (set after establish creates
        // the Link below).
        if let Err(e) = self.establish_relay_rescue(info, None).await {
            self.log.debug(&format!("  relay-only re-establish for {pid} failed: {e}"));
        }
        // Honest, loud: the user must know this session is now on a relay.
        // CRITICAL, the value-prop path label; shown even under -q.
        self.log.critical(&format!("  {}", self.host.relay_banner()));
        // P5 (GAP-6): ARM the relay->direct upgrade prober for this peer. Relay is
        // a way-station, not a destination: while we serve on relay we keep probing
        // for a direct path and upgrade back the moment one is confirmed stable.
        // Eligibility mirrors warm redundancy (long-lived/interactive sessions +
        // the daemon, a one-shot send that already completed doesn't need it) and
        // requires relay to be PERMITTED. The kill switch (`TUNLION_UPGRADE_PROBE=0`)
        // and `--no-relay` both make this a no-op.
        if self.upgrade_eligible() {
            self.resil
                .upgrade_probe
                .entry(pid.to_string())
                .or_insert_with(UpgradeProbe::armed);
            self.log.say(&self.log.paint(
                Tone::Dim,
                "  on relay, will keep trying for a direct path and upgrade automatically",
            ));
        }
    }

    /// P5 (GAP-6): is this session eligible to run the relay->direct prober?
    /// Selective like P3's warm redundancy: ON for long-lived / interactive
    /// sessions (the `up`/`up --shell` daemon acceptor; a transfer flagged
    /// interactive via `TUNLION_WARM_STANDBY=1`). Gated off by the kill switch
    /// and by `--no-relay` (which never reaches relay anyway).
    pub(super) fn upgrade_eligible(&self) -> bool {
        self.resil.warm_standby && net::upgrade_prober_enabled() && !self.host.relay_forbidden()
    }

    /// THE question the upgrade prober asks of a pid: is it served over a
    /// relay, so a direct path should be looked for or a switch to one
    /// finished? Either the pid is committed to WebRTC's relay (a
    /// stall-ladder escalation, a flap cooldown, a joined upgrade), or its
    /// link is a QUIC link over a TURN allocation (the relay leg won the race,
    /// design 4.4), or an adopted direct link still holds the relay it
    /// replaced until the proven edge (`switch_pending`). A relayed QUIC
    /// link needs no commitment: a re-dial of that pid races direct first as
    /// any dial does, so without the third case the adopted link already
    /// reads as direct and the prober dropped the held relay with the entry
    /// before `finish_upgrade_switch` released it. Read by the prober tick
    /// and by the answer to a peer's probe.
    pub(super) fn served_on_relay(&self, pid: &str) -> bool {
        self.resil.relay_committed.contains(pid)
            || self.on_relayed_quic(pid)
            || self.switch_pending(pid)
            || self.resil.upgrade_probe.get(pid).is_some_and(|u| u.relay_only)
    }

    /// The pid's link is a QUIC link over a TURN allocation.
    fn on_relayed_quic(&self, pid: &str) -> bool {
        self.links
            .get(pid)
            .is_some_and(|l| l.direct && l.transport.as_ref().is_some_and(|t| t.relayed()))
    }

    /// Arm the upgrade prober for a pid whose link is a relayed QUIC link,
    /// on a session that can run it (`upgrade_eligible`): the link moves to
    /// direct, make before break, through the same verify window and switch
    /// as a WebRTC relay link (`judge_upgrade_standby`,
    /// `finish_upgrade_switch`). Idempotent.
    /// `source` is a held relay link `pid` is still draining (see
    /// `ResilienceState::draining`).
    pub(super) fn draining_for(&self, pid: &str, source: net::SourceId) -> bool {
        self.resil
            .draining
            .get(&source)
            .is_some_and(|d| d.pid == pid && !d.released.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Whether link `pid` is still draining any replaced path.
    pub(super) fn draining_path(&self, pid: &str) -> bool {
        self.resil
            .draining
            .values()
            .any(|d| d.pid == pid && !d.released.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Rung (d) for a CLI-to-CLI link (design step 3): move the wedged direct
    /// link onto the same QUIC link relayed through TURN, and build no WebRTC
    /// link. Taken when the link is a direct (QUIC) one to a peer that is not
    /// WebRTC-only, its pair binding is known, and this process holds a relay
    /// allocation. It is the upgrade's make-before-break with the legs
    /// reversed: a probe that races only the relay dials beside the wedged
    /// link (which its heartbeat may keep Up), the peer answers with one of
    /// its own (the offer says `relay_only`), and the winner is verified,
    /// adopted, gets the sends moved onto it at a frame boundary, and the
    /// wedged link is released once quiet. False when not taken: the WebRTC
    /// escalation runs as before.
    async fn escalate_to_quic_relay(&mut self, pid: &str) -> bool {
        if self.direct.webrtc_only.contains(pid)
            || self.host.relay_forbidden()
            || !net::upgrade_prober_enabled()
        {
            return false;
        }
        let Some(l) = self.links.get(pid) else { return false };
        let Some(binding) = l.expected_secret.clone().filter(|_| l.direct) else {
            return false;
        };
        // An allocation ready now (the pool keeps one ahead of time): with
        // none (no TURN server configured, or none answered) there is no relay
        // to race on, and the WebRTC escalation runs.
        if !self.relay_pool_for(false).is_some_and(|p| p.current().is_some()) {
            return false;
        }
        self.log.debug(&format!(
            "tunlion: RELAY-QUIC-ESCALATE peer={pid}: racing only the relay beside the wedged link"
        ));
        self.arm_relay_rescue(pid);
        let _ = self.take_direct_pending(pid);
        self.fire_upgrade_probe(pid, &binding).await;
        true
    }

    /// Design 4.6, 4.7 (step 4): every link riding an allocation of ours that
    /// is no longer the pool's current one (rotated before its credential
    /// expires) moves to the current one, make before break: a relay-only
    /// probe races on the current allocation beside it, and the switch moves
    /// the sends at a frame boundary and releases the old link once quiet.
    /// The pool releases the old allocation once nothing rides it.
    fn move_links_off_rotated_allocations(&mut self) {
        let Some(current) = self.direct.relay_pool.current().map(|p| p.relayed()) else {
            return;
        };
        let stale: Vec<String> = self
            .links
            .iter()
            .filter(|(_, l)| {
                l.transport
                    .as_ref()
                    .and_then(|t| t.relay_allocation())
                    .is_some_and(|ours| ours != current)
            })
            .map(|(pid, _)| pid.clone())
            .filter(|pid| !self.resil.upgrade_probe.get(pid).is_some_and(|u| u.relay_only))
            .collect();
        for pid in stale {
            self.log.debug(&format!(
                "tunlion: RELAY-ROTATE peer={pid}: moving the link onto the current allocation"
            ));
            self.arm_relay_rescue(&pid);
        }
    }

    /// Arm (or re-arm) the relay-only probe of rung (d) over QUIC for `pid`,
    /// to fire now. A probe for direct still in flight (the upgrade prober
    /// of a relayed link) is withdrawn: left to run out its budget, its
    /// failure backed the relay-only probe off by a whole probe interval.
    pub(super) fn arm_relay_rescue(&mut self, pid: &str) {
        let up = self
            .resil
            .upgrade_probe
            .entry(pid.to_string())
            .or_insert_with(UpgradeProbe::armed);
        if up.standby.is_some() || up.retiring.is_some() {
            return;
        }
        let was_relay_only = std::mem::replace(&mut up.relay_only, true);
        up.next_at = Some(Instant::now());
        if !was_relay_only && self.direct_pending.get(pid).is_some_and(|p| p.probe && !p.relay_only) {
            let _ = self.take_direct_pending(pid);
        }
    }

    /// The peer asked to move a send on link `pid` onto its new path
    /// (`path-promote`, with no post-PAKE promotion for that link: a link
    /// switching paths, to direct, onto the relay, or onto a fresh
    /// allocation). Answer `path-promoted` once this end reads the new path,
    /// that is once it has adopted it and is draining the old one
    /// (`draining`): every frame the old path carried before the ask was
    /// processed first, because the ask rode that path after them. While
    /// this end's own switch is still verifying, the answer waits for the
    /// adoption (or its failure). With no switch under way, `path-declined`.
    pub(super) async fn on_upgrade_path_promote(&mut self, pid: &str) {
        let moved = self.draining_path(pid);
        self.log.debug(&format!(
            "tunlion: UPGRADE-HANDOFF peer={pid}: asked to move a send (this end moved: {moved})"
        ));
        if !moved {
            if let Some(up) = self.resil.upgrade_probe.get_mut(pid) {
                up.handoff_asked = true;
                return;
            }
            if self.direct_pending.contains_key(pid) {
                self.resil.deferred_handoff.insert(pid.to_string());
                return;
            }
        }
        // Answered before the next event is handled, as a promotion's is.
        if let Some(t) = self.transport_of(pid) {
            let msg = Self::upgrade_handoff_answer(pid, moved, self.log.as_ref());
            let _ = tokio::time::timeout(Duration::from_secs(2), t.send_control(&msg)).await;
        }
    }

    fn upgrade_handoff_answer(pid: &str, moved: bool, log: &dyn crate::host::LogSink) -> serde_json::Value {
        let kind = if moved { crate::handoff::PATH_PROMOTED } else { crate::handoff::PATH_DECLINED };
        log.debug(&format!("tunlion: UPGRADE-HANDOFF peer={pid}: answering {kind}"));
        crate::handoff::message(kind)
    }

    /// Answer a waiting `path-promote` for link `pid`, if one waits.
    pub(super) fn answer_upgrade_handoff(&mut self, pid: &str, moved: bool) {
        let probe_asked = self
            .resil
            .upgrade_probe
            .get_mut(pid)
            .is_some_and(|up| std::mem::take(&mut up.handoff_asked));
        let cold_asked = self.resil.deferred_handoff.remove(pid);
        if probe_asked || cold_asked {
            self.answer_upgrade_handoff_now(pid, moved);
        }
    }

    /// The deferred answer (`answer_upgrade_handoff`), sent off the loop.
    fn answer_upgrade_handoff_now(&self, pid: &str, moved: bool) {
        let Some(t) = self.transport_of(pid) else { return };
        let msg = Self::upgrade_handoff_answer(pid, moved, self.log.as_ref());
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), t.send_control(&msg)).await;
        });
    }

    pub(super) fn arm_relayed_upgrade(&mut self, pid: &str) {
        if self.upgrade_eligible() && self.on_relayed_quic(pid) {
            self.resil
                .upgrade_probe
                .entry(pid.to_string())
                .or_insert_with(UpgradeProbe::armed);
        }
    }

    /// P5 (GAP-6): a portable network-change-ish event fired (a signaling
    /// reconnect / fresh welcome). Re-probe every relay-committed peer IMMEDIATELY
    /// (reset its backoff to fire now), unless it's already mid-verify on a standby.
    /// Cheap and idempotent, the prober tick does the actual dialing.
    pub fn reprobe_on_network_event(&mut self) {
        if !net::upgrade_prober_enabled() || self.host.relay_forbidden() {
            return;
        }
        for up in self.resil.upgrade_probe.values_mut() {
            if up.standby.is_none() {
                up.next_at = Some(Instant::now());
            }
        }
    }

    /// P5 (GAP-6): record a failed/expired probe and back the cadence off toward
    /// the steady cadence (exponential, capped at steady_ms). Also clears any
    /// stale standby/verify state so the next probe starts clean.
    pub(super) fn mark_probe_failed(&mut self, pid: &str) {
        self.answer_upgrade_handoff(pid, false);
        let Some(up) = self.resil.upgrade_probe.get_mut(pid) else {
            return;
        };
        if up.joined {
            // We committed only to answer the peer's probe (UPGRADE-JOIN).
            // That upgrade failed: go back to how this end was before the
            // join, an uncommitted WebRTC link, rather than stay committed
            // to a relay this end never chose.
            self.resil.upgrade_probe.remove(pid);
            self.resil.relay_committed.remove(pid);
            self.log.debug(&format!(
                "tunlion: UPGRADE-JOIN peer={pid}: the joined upgrade failed, uncommitted again"
            ));
            return;
        }
        up.attempt = up.attempt.saturating_add(1);
        up.standby = None;
        up.verify_started = None;
        up.verify_last_idle = u64::MAX;
        up.verify_beats = 0;
        // Backoff: first failure → first_ms; then double toward steady_ms (cap).
        let first = net::upgrade_first_ms();
        let steady = net::upgrade_steady_ms();
        let backoff = first.saturating_mul(1u64 << up.attempt.min(8)).min(steady);
        up.next_at = Some(Instant::now() + Duration::from_millis(backoff));
    }

    /// P5 (GAP-6): the per-tick prober. Run from each live-session event loop's
    /// tick (no new concurrency, F8). For every peer currently committed to relay
    /// with an armed `UpgradeProbe`: (1) if a direct standby is mid-VERIFY, judge
    /// it (cut over if it has sustained progress for verify_ms; discard + back off
    /// if it regressed); (2) else if a probe is due (`next_at`), fire a fresh
    /// direct dial ALONGSIDE the relay link (warm direct standby) without
    /// disturbing it. Also detects a local interface change (`iface_snapshot`) and
    /// re-probes IMMEDIATELY, the "walked home onto wifi" trigger.
    /// The one local network-change signal: the interface set (`getifaddrs`,
    /// the addresses the OS has, overlay excluded) differs from the last
    /// tick's. A change (wifi to cellular, a new route surfacing a new local
    /// IP, an interface coming back) is when a path that was gone may exist
    /// NOW: the upgrade prober re-probes and the member redial dials members
    /// with no link at once. Records `net_changed_at`; true on a change (the
    /// first reading is not one).
    pub fn note_network_change(&mut self) -> bool {
        let snap = direct::local_ip_snapshot_with_context(&self.transport_context);
        if snap == self.resil.iface_snapshot {
            return false;
        }
        let changed = !self.resil.iface_snapshot.is_empty();
        self.resil.iface_snapshot = snap;
        if changed {
            self.resil.net_changed_at = Some(Instant::now());
        }
        changed
    }

    /// Returns whether the local interface set changed since the last tick.
    pub async fn tick_upgrade_prober(&mut self) -> bool {
        // Observe verdicts here, not only in the receive loop: processes
        // without one (the one-shot CLI sender) never advance a registry
        // verdict otherwise, and finish_upgrade_switch's Up edge could
        // never fire for a link this process adopted. Intents are acted on
        // AFTER the finish loop below: a Down intent must not drop an
        // adopted link out from under a pending rollback to the held relay
        // (act_on_redial revalidates generation currency, so intents a
        // rollback just superseded are skipped there).
        let intents = self.observe_heartbeats();
        self.tick_path_prober().await;
        // Before the prober's own gates: a cooldown commitment must end even
        // in a session where the prober cannot run.
        self.lift_expired_flap_commitments();
        // Adopted-but-unannounced upgrades complete or roll back on the
        // proven edge here, ahead of every prober gate: the relay is held
        // in the probe and must be released or restored regardless of
        // whether further probing is enabled.
        self.settle_rescue_holds();
        let pending_switches: Vec<String> = self
            .resil
            .upgrade_probe
            .iter()
            .filter(|(_, u)| u.retiring.is_some())
            .map(|(p, _)| p.clone())
            .collect();
        for pid in pending_switches {
            self.finish_upgrade_switch(&pid).await;
        }
        for intent in intents {
            self.act_on_redial(&intent).await;
        }
        // Read on every tick, ahead of the prober's gates: the member redial
        // reads it too.
        let net_changed = self.note_network_change();
        if !net::upgrade_prober_enabled() || self.host.relay_forbidden() {
            return net_changed;
        }
        self.move_links_off_rotated_allocations();
        if self.resil.upgrade_probe.is_empty() {
            return net_changed;
        }
        if net_changed {
            // DEBUG, resilience internal (upgrade-probe trigger).
            self.log.debug(&self.log.paint(
                Tone::Dim,
                "  network changed, re-probing for a direct path now",
            ));
            for up in self.resil.upgrade_probe.values_mut() {
                if up.standby.is_none() {
                    up.next_at = Some(Instant::now()); // fire ASAP
                }
            }
        }

        let now = Instant::now();
        let pids: Vec<String> = self.resil.upgrade_probe.keys().cloned().collect();
        for pid in pids {
            // A peer that is no longer relay-committed (already upgraded or gone)
            // shouldn't be probed; drop its entry.
            // A WebRTC build still in flight for a committed peer is not
            // "gone": the relay link is born when it installs (builds run off
            // the loop), and disarming here left a #892 cooldown's link with
            // no prober at all, so it never went back to direct.
            let building = self.builds.builds.contains_key(&pid);
            if !self.served_on_relay(&pid) || (!self.links.contains_key(&pid) && !building) {
                self.resil.upgrade_probe.remove(&pid);
                let _ = self.take_direct_pending(&pid);
                continue;
            }
            if !self.links.contains_key(&pid) {
                continue; // the relay link is still being built
            }
            if self.resil.upgrade_probe.get(&pid).is_some_and(|u| u.retiring.is_some()) {
                continue; // switch adopted, awaiting the proven edge (finish_upgrade_switch ran above)
            }
            // VERIFYING: a standby connected, judge it before scheduling anything.
            let verifying = self
                .resil
                .upgrade_probe
                .get(&pid)
                .map(|u| u.standby.is_some())
                .unwrap_or(false);
            if verifying {
                self.judge_upgrade_standby(&pid).await;
                continue;
            }
            // PROBING: a direct dial is in flight (its DirectPending), wait for it
            // to win (→ DirectUpgradeReady) or expire (→ expired_direct backoff).
            if self.direct_pending.contains_key(&pid) {
                continue;
            }
            // IDLE: schedule / fire the next probe per the backoff.
            let due = match self.resil.upgrade_probe.get(&pid).and_then(|u| u.next_at) {
                None => true,          // armed but unscheduled → schedule first probe
                Some(at) => now >= at, // due
            };
            if let Some(up) = self.resil.upgrade_probe.get_mut(&pid) {
                if up.next_at.is_none() {
                    // First scheduling after arming: probe after first_ms.
                    up.next_at = Some(now + Duration::from_millis(net::upgrade_first_ms()));
                    continue;
                }
            }
            if !due {
                continue;
            }
            // #892: a device cooling down after direct flaps stays on WebRTC
            // until its cooldown ends; the probe is pushed to that moment.
            if let Some(until) = self.direct_cooldown_for(&pid, None) {
                if let Some(up) = self.resil.upgrade_probe.get_mut(&pid) {
                    up.next_at = Some(until);
                }
                continue;
            }
            // When BOTH ends are committed (a #892 cooldown cools both ends at
            // the same deaths, so their probes come due together), two probes
            // fired at once race two QUIC connections, each end keeps a
            // different one and closes the other's standby, and the answers
            // re-arm each other in a loop (measured in the gate: a probe every
            // 0.5 s, none held). So the end with the smaller signaling id
            // leads; the other answers the leader's probes
            // (`answer_upgrade_probe`) and fires its own only a steady interval
            // after it came due, which still covers a leader that never
            // committed (it joins, see `answer_upgrade_probe`).
            if !self.my_id.is_empty() && self.my_id.as_str() > pid.as_str() {
                if let Some(up) = self.resil.upgrade_probe.get_mut(&pid) {
                    if !up.deferred {
                        up.deferred = true;
                        up.next_at = Some(now + Duration::from_millis(net::upgrade_steady_ms()));
                        continue;
                    }
                    up.deferred = false;
                }
            }
            // Fire a probe: dial direct ALONGSIDE the relay link.
            let known = self
                .links
                .get(&pid)
                .and_then(|l| l.expected_secret.clone())
                .or_else(|| self.resil.upgrade_probe.get(&pid).and_then(|u| u.fleet_dial.clone()));
            let Some(binding) = known else {
                // No stored secret to authenticate a direct dial, can't probe;
                // disarm so we don't spin.
                self.resil.upgrade_probe.remove(&pid);
                continue;
            };
            // DEBUG, resilience internal (upgrade probe attempt).
            self.log.debug(&self.log.paint(
                Tone::Dim,
                "  probing for a direct path (alongside the relay)...",
            ));
            // A probe that arms nothing backs off here (`fire_upgrade_probe`);
            // one that arms and then expires backs off in `expired_direct`.
            self.fire_upgrade_probe(&pid, &binding).await;
        }
        net_changed
    }

    /// P5 (GAP-6): VERIFY-before-upgrade. A direct standby has connected for
    /// `pid`. Decide whether it is STABLE enough to cut over to:
    ///   - if it has been moving data (idle_ms stays low) CONTINUOUSLY for
    ///     `verify_ms`, perform the upgrade (clear relay_committed/relay_only, cut
    ///     over to the direct transport, tear down relay, re-offer transfers);
    ///   - if it goes idle past `verify_idle_ms` before that, DISCARD it and stay
    ///     on relay (back off), the mandatory no-flap guard against a flaky direct
    ///     path that connects then immediately re-stalls.
    /// We drive a tiny VERIFY heartbeat over the standby (a control ping) so a
    /// healthy path keeps stamping its `idle_ms()` low even before the session's
    /// real transfer bytes are re-routed onto it.
    pub async fn judge_upgrade_standby(&mut self, pid: &str) {
        let verify_ms = net::upgrade_verify_ms();
        let verify_idle_ms = net::upgrade_verify_idle_ms();
        // Heartbeat the standby with a real DATA frame (reserved verify sid) so a
        // healthy path advances its activity clock (`idle_ms()` stays low) while a
        // stalled/flaky standby, which black-holes the DATA path, not the control
        // path, either errors here or lets idle climb. A control ping would wrongly
        // pass on a flaky standby (whose control path stays alive), so we MUST probe
        // the data path. The peer drops the unknown-sid chunk harmlessly but stamps
        // its inbound activity, so its side's idle drops too (symmetric verify).
        let standby = self
            .resil
            .upgrade_probe
            .get(pid)
            .and_then(|u| u.standby.clone());
        let Some(standby) = standby else { return };
        // BOUND the heartbeat (F8: never block the event loop on something a remote
        // / a wedged path controls). A flaky standby's data path black-holes, the
        // send_frame would park forever, so a timeout reads as "didn't hold".
        let beat_ok = matches!(
            tokio::time::timeout(
                Duration::from_millis(500),
                standby.send_frame(VERIFY_PROBE_SID, 0, b"upgrade-verify"),
            )
            .await,
            Ok(Ok(()))
        );
        let idle = standby.idle_ms();
        let Some(up) = self.resil.upgrade_probe.get_mut(pid) else {
            return;
        };
        use crate::link_manager::{VerifyAction, decide_upgrade_verify, MIN_VERIFY_BEATS};
        let elapsed_ms = up.verify_started.map(|t| t.elapsed().as_millis() as u64);
        if beat_ok && elapsed_ms.is_some() {
            up.verify_beats = up.verify_beats.saturating_add(1);
        }
        let beats_ok = up.verify_beats;
        match decide_upgrade_verify(
            elapsed_ms,
            beat_ok,
            idle,
            verify_idle_ms,
            verify_ms,
            beats_ok,
            MIN_VERIFY_BEATS,
        ) {
            VerifyAction::StartWindow => {
                up.verify_started = Some(Instant::now());
                up.verify_last_idle = idle;
                up.verify_beats = u32::from(beat_ok);
                self.log.debug(&format!(
                    "tunlion: UPGRADE-VERIFY peer={pid}: direct standby connected, \
                     it must hold {verify_ms} ms before the cutover"
                ));
                return;
            }
            // Regressed: control send failed OR the path went idle past the guard.
            // Discard the standby, stay on relay, back off (the no-flap guard).
            VerifyAction::Discard => {
                // DEBUG, resilience internal (no-flap guard rejecting a standby).
                self.log.debug(&self.log.paint(
                    Tone::Warn,
                    "  direct path connected but didn't hold, staying on relay (no flap)",
                ));
                self.log.debug(&format!(
                    "tunlion: UPGRADE-DISCARD peer={pid} beat_ok={beat_ok} idle_ms={idle} dead={}",
                    standby.is_dead()
                ));
                self.take_direct_pending(pid);
                self.mark_probe_failed(pid);
                return;
            }
            VerifyAction::Wait | VerifyAction::Upgrade => {}
        }
        up.verify_last_idle = up.verify_last_idle.min(idle);
        // Sustained: moved data continuously for the whole verify window → upgrade.
        if decide_upgrade_verify(
            elapsed_ms,
            beat_ok,
            idle,
            verify_idle_ms,
            verify_ms,
            beats_ok,
            MIN_VERIFY_BEATS,
        ) == VerifyAction::Upgrade
        {
            let t = standby;
            let route = self
                .resil
                .upgrade_probe
                .get(pid)
                .map(|u| u.standby_route)
                .unwrap_or("direct-quic");
            self.perform_upgrade(pid, t, route).await;
        }
    }

    /// P5 (GAP-6): the upgrade cutover. The direct standby is CONFIRMED stable,
    /// commit it as the session's transport, preserving the session (the same
    /// cutover seam P1/P3 use): clear `relay_committed` + `relay_only` so direct
    /// may win again, swap the verified direct transport into the link (the relay
    /// link/transport is dropped), and re-offer any unfinished transfers
    /// (resume:true) on the new direct path. Honest + loud, mirroring the relay
    /// banner: the user is told they're back on a direct path.
/// How much longer than the peer's verify window a send's move may wait for
/// the peer's answer: its own upgrade may still be verifying when we ask.
const UPGRADE_HANDOFF_SLACK: Duration = Duration::from_secs(5);
/// A held relay is released at this bound, whatever still rides it.
const RELEASE_BOUND: Duration = Duration::from_secs(30);

/// The one decision that closes a replaced path, the same on both ends: it is
/// closed once no live session stream of this end rides it
/// (`retiring_path_ridden`) AND the peer has said it is done with it
/// (`path-done`); otherwise when its transport dies, or at `RELEASE_BOUND`.
/// This end says `path-done` on the path itself once nothing of its own rides
/// it, so the word follows everything it sent there.
///
/// Each end used to decide alone, on its own sessions. An end with nothing
/// riding released the path at once while the peer was still sending on it:
/// a warm exec placed on the WebRTC path just before the direct upgrade
/// landed lost its `exec-open` (and then its `path-promote`) at the source
/// gate on the far end, the path closed two seconds later, and the exec died
/// (Capability CI, warm_exec_rides_the_daemon_link_over_the_control_channel,
/// run 51944262866: "WARM-HANDOFF ...: 0 session(s)" on the acceptor).
async fn release_retiring_when_quiet(
    pid: &str,
    retiring: RetiringLink,
    peer_done: Arc<std::sync::atomic::AtomicBool>,
    done_acked: Arc<std::sync::atomic::AtomicBool>,
) {
    if let Some(t) = retiring.transport.clone() {
        let until = Instant::now() + Self::RELEASE_BOUND;
        while Instant::now() < until && !t.is_dead() && Self::retiring_path_ridden(pid, &t).await {
            // allowance: time (a poll of session state; RELEASE_BOUND is the stated bound)
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !t.is_dead() {
            let done = crate::handoff::message(crate::handoff::PATH_DONE);
            let _ = tokio::time::timeout(Duration::from_secs(2), t.send_control(&done)).await;
        }
        // The peer is done with the path, and has read all of ours.
        let both = || {
            peer_done.load(std::sync::atomic::Ordering::Relaxed)
                && done_acked.load(std::sync::atomic::Ordering::Relaxed)
        };
        while Instant::now() < until && !t.is_dead() && !both() {
            // allowance: time (a poll of the peer's word; RELEASE_BOUND is the stated bound)
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    Self::release_retiring(retiring);
}

/// The drain entry for a replaced path, made once: the same entry whichever
/// switch replaced it, with the peer's `path-done` if it already came.
pub(super) fn drain_path(&mut self, pid: &str, source: net::SourceId, transport: Option<&Arc<dyn Transport>>, peer: Option<&Arc<net::Peer>>) -> &DrainingPath {
    self.resil
        .draining
        .retain(|_, d| !d.released.load(std::sync::atomic::Ordering::Relaxed));
    let early = self.resil.peer_done_early.remove(&source).is_some_and(|p| p == pid);
    self.resil.draining.entry(source).or_insert_with(|| DrainingPath {
        pid: pid.to_string(),
        released: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        transport: transport.map(Arc::downgrade),
        peer: peer.map(Arc::downgrade),
        peer_done: Arc::new(std::sync::atomic::AtomicBool::new(early)),
        done_acked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    })
}

/// The peer read this end's `path-done` for the path `source` of link `pid`.
pub(crate) fn note_path_done_acked(&mut self, pid: &str, source: net::SourceId) {
    if let Some(d) = self.resil.draining.get(&source).filter(|d| d.pid == pid) {
        d.done_acked.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The key link `pid` proved on the path its current generation replaced,
/// while it proves its identity again (`ResilienceState::reproving`).
pub fn reproving_key(&self, pid: &str, generation: u32) -> Option<[u8; 32]> {
    self.resil
        .reproving
        .get(pid)
        .filter(|(_, g)| *g == generation)
        .map(|(k, _)| *k)
}

/// The peer's `path-done` for the path `source` of link `pid`: recorded on
/// that path's drain, or kept until this end replaces it.
pub(crate) fn note_peer_path_done(&mut self, pid: &str, source: net::SourceId) {
    self.note_peer_path_done_on(pid, source, "control", 1);
}

/// One copy of the peer's `path-done` for path `source`, read on `lane`, of
/// `of`: the peer is done with the path once every copy has arrived, each
/// behind all the data it sent on that lane.
pub(crate) fn note_peer_path_done_on(&mut self, pid: &str, source: net::SourceId, lane: &str, of: usize) {
    if of > 1 {
        if self.resil.peer_done_lanes.len() >= 256 && !self.resil.peer_done_lanes.contains_key(&source) {
            return;
        }
        let seen = self.resil.peer_done_lanes.entry(source).or_default();
        if seen.len() < 8 {
            seen.insert(lane.to_string());
        }
        if seen.len() < of {
            return;
        }
        self.resil.peer_done_lanes.remove(&source);
    }
    // Every copy is in, so everything the peer sent on the path has been
    // read: say so on that path, so the peer may close it
    // (`DrainingPath::done_acked`).
    let on_path = self
        .resil
        .draining
        .get(&source)
        .filter(|d| d.pid == pid)
        .and_then(|d| d.transport.as_ref().and_then(Weak::upgrade))
        .or_else(|| {
            self.links
                .get(pid)
                .filter(|l| l.source == source)
                .and_then(|l| l.transport.clone())
        });
    if let Some(t) = on_path {
        tokio::spawn(async move {
            let ack = crate::handoff::message(crate::handoff::PATH_DONE_ACK);
            let _ = tokio::time::timeout(Duration::from_secs(2), t.send_control(&ack)).await;
        });
    }
    match self.resil.draining.get(&source) {
        Some(d) if d.pid == pid => d.peer_done.store(true, std::sync::atomic::Ordering::Relaxed),
        Some(_) => {}
        None => {
            if self.resil.peer_done_early.len() >= 256 {
                let links = &self.links;
                self.resil.peer_done_early.retain(|_, p| links.contains_key(p));
            }
            if self.resil.peer_done_early.len() < 256 {
                self.resil.peer_done_early.insert(source, pid.to_string());
            }
        }
    }
}

/// Does a live session stream of THIS end still ride the replaced path `t`
/// of link `pid`? A gated one that stayed on it (a warm send or exec whose
/// gate still serves on `t`), or any stream on a mux over `t` (exec, forward,
/// pty, mount, sync, or an open still waiting for its answer). The peer's
/// sessions are the peer's to count: its `path-done` says none is left.
/// Heartbeats and keepalives are no session: read as traffic in general they
/// kept the path from ever being idle, and every replaced path was held to
/// RELEASE_BOUND.
async fn retiring_path_ridden(pid: &str, t: &Arc<dyn Transport>) -> bool {
    crate::l2::warm_send::rides(pid, t) || crate::l2::streams_ride(t).await
}

/// Release a held relay transport+peer after the switch was acknowledged:
/// mark the peer closed and close both after the usual drop grace, so
/// frames already queued on the relay are read, never discarded mid-flight.
fn release_retiring(retiring: RetiringLink) {
    if let Some(p) = retiring.peer {
        p.mark_closed();
        tokio::spawn(async move {
            tokio::time::sleep(crate::conn::DROP_CLOSE_GRACE).await;
            p.close().await;
        });
    }
    if let Some(t) = retiring.transport {
        tokio::spawn(async move {
            tokio::time::sleep(crate::conn::DROP_CLOSE_GRACE).await;
            t.force_close();
        });
    }
}

/// Retire the live path a cold direct adoption just replaced: keep reading it
/// while it drains (`source_current`), move every gated warm send onto `next`
/// at a frame boundary, then close the old path once it is quiet.
pub(super) fn retire_replaced_path(
    &mut self,
    pid: &str,
    retiring: RetiringLink,
    next: Arc<dyn Transport>,
) {
    let drain = self.drain_path(pid, retiring.source, retiring.transport.as_ref(), retiring.peer.as_ref());
    let (released, peer_done, done_acked) = (drain.released.clone(), drain.peer_done.clone(), drain.done_acked.clone());
    let (who, log) = (pid.to_string(), self.log.clone());
    tokio::spawn(async move {
        let backstop = Duration::from_millis(net::upgrade_verify_ms()) + Self::UPGRADE_HANDOFF_SLACK;
        crate::l2::warm_send::hand_off_sessions(&who, &next, backstop, log.as_ref()).await;
        // The new path belongs to its link: this waiter is done with it once
        // the sessions moved, and holding it through the quiet wait below
        // kept a link that ended meanwhile, with its socket, for up to
        // RELEASE_BOUND.
        drop(next);
        Self::release_retiring_when_quiet(&who, retiring, peer_done, done_acked).await;
        released.store(true, std::sync::atomic::Ordering::Relaxed);
    });
}

    pub(super) async fn perform_upgrade(&mut self, pid: &str, t: Arc<dyn Transport>, route: &'static str) {
        let was_active = self.is_active(pid);
        let known = self.links.get(pid).and_then(|l| l.expected_secret.clone());
        // CARRY the pre-upgrade principal across the swap. `drop_link` below
        // destroys the old link, and `adopt_direct_transport` rebuilt it with a
        // hardcoded `trusted: true` + OwnerDevice, so a relay->direct upgrade
        // PROMOTED whatever the link was into owner-equivalence.
        //
        // That is the same escalation `adopt_direct` fail-safes against a
        // thousand lines up, where the comment records it being caught live: "a
        // device whose transfer grant had been REVOKED still delivered a file,
        // because the acceptor had granted it owner-equivalence at link birth."
        // The fix landed there and not in this sibling.
        //
        // It also contradicts this function's own contract, which says it reuses
        // the known identity so only the wire path changes.
        let carried = self
            .links
            .get(pid)
            .map(|l| (l.trusted, l.principal_kind.clone()));
        // Validate ownership BEFORE clearing relay state or dropping the serving
        // link. A rejected/stale standby must leave the relay path intact.
        let Some(expected_attempt) = self
            .resil
            .upgrade_probe
            .get(pid)
            .and_then(|probe| probe.token)
        else {
            t.force_close();
            return;
        };
        let auth = self
            .resil
            .upgrade_probe
            .get(pid)
            .and_then(|probe| probe.auth.clone());
        match self.check_direct_ready(pid, &t, expected_attempt, auth.as_ref(), None) {
            DirectReadyCheck::Duplicate => return,
            DirectReadyCheck::Reject => {
                self.log.debug(&format!(
                    "tunlion: UPGRADE-REFUSED peer={pid}: standby failed validation"
                ));
                t.force_close();
                return;
            }
            DirectReadyCheck::Accept { .. } => {}
        }
        if self
            .direct_pending
            .get(pid)
            .is_some_and(|pending| pending.attempt != expected_attempt)
        {
            t.force_close();
            return;
        }
        // The relay commitment clears only at RELEASE (the proven edge in
        // finish_upgrade_switch): until then this session is still relay's,
        // and the commitment is what keeps the tick loop from treating the
        // adopted link as already switched. The flap commitment and
        // relay-only gate clear now so the adopted direct path is not
        // treated as a known-bad path and a future stall escalates cleanly.
        self.resil.flap_committed.remove(pid);
        self.relay_only = false;
        // Transfer the matching producer; never raw-remove another pending.
        let _ = self.take_pending_for_adoption(pid, expected_attempt);
        // Swap the verified direct transport into the link WITHOUT tearing
        // down the relay yet: the relay transport+peer are taken out of the
        // link and held in the probe until the direct link proves itself
        // (authenticated identity + verdict Up, see finish_upgrade_switch). Only
        // then is the switch announced (ChannelReady re-offer) and the relay
        // released; if the direct dies first, the tick restores this
        // snapshot and the session stays on relay. Same pid, same far-end
        // process: what it said it is (its daemon caps) and its install uid
        // stay true across the swap. Captured BEFORE the take:
        // `adopt_direct_transport` reads `peer_daemon` off the link it is
        // replacing, which `drop_link` used to remove first, so an upgraded
        // daemon link used to come back as a command link (no warm
        // placement, no warm-hold hold, no flap accounting, #892).
        let carried_far_end = self.links.get(pid).map(|l| (l.peer_daemon, l.uid.clone()));
        // Same reason, identity edition: capture BEFORE the take destroys the
        // serving link's fields, or the adopted link is born Pending/None and
        // every gate keyed on `peer_device_key` refuses this peer until
        // identity re-resolves on the new transport.
        let carried_identity = self.links.get(pid).map(CarriedIdentity::from_link);
        let retiring = self.links.get_mut(pid).map(|l| RetiringLink {
            transport: l.transport.take(),
            peer: l.peer.take(),
            direct: l.direct,
            direct_route: l.direct_route.clone(),
            transport_id: l.transport_id,
            generation: l.generation,
            source: l.source,
            attempt: l.attempt,
            identity_binding: l.identity_binding,
            identity_state: l.identity_state,
        });
        let adopted = self.adopt_direct_transport(
            pid,
            t.clone(),
            route,
            expected_attempt,
            known,
            carried,
            auth,
            carried_identity,
        );
        let tkey = match adopted {
            DirectAdoption::Adopted { tkey, .. } => tkey,
            DirectAdoption::Duplicate | DirectAdoption::Rejected => {
                if let (Some(ret), Some(l)) = (retiring, self.links.get_mut(pid)) {
                    l.transport = ret.transport;
                    l.peer = ret.peer;
                    l.direct = ret.direct;
                    l.direct_route = ret.direct_route;
                    l.transport_id = ret.transport_id;
                    l.generation = ret.generation;
                    l.source = ret.source;
                    l.attempt = ret.attempt;
                    l.identity_binding = ret.identity_binding;
                    l.identity_state = ret.identity_state;
                }
                return;
            }
        };
        // From here the relay is no longer the link's source, but what the
        // peer sent on it before it moved is still this link's: it drains
        // until released (`draining_for`).
        if let Some(r) = &retiring {
            self.drain_path(pid, r.source, r.transport.as_ref(), r.peer.as_ref());
        }
        if let Some(up) = self.resil.upgrade_probe.get_mut(pid) {
            up.standby = None;
            up.retiring = retiring;
        }
        if let (Some((daemon, uid)), Some(l)) = (carried_far_end, self.links.get_mut(pid)) {
            l.peer_daemon |= daemon;
            if l.uid.is_none() {
                l.uid = uid;
            }
        }
        if let Some(k) = tkey {
            self.spawn_direct_workers(pid, &t, k);
        }
        if was_active {
            self.active = Some(pid.to_string());
        }
        // ChannelReady NOW, as before: the loop's ready handling is what
        // drives identity proof on the adopted link, and the send loop
        // already gates any re-offer on that proof (proven_send by epoch).
        // What changes is only the relay's lifetime: it stays held in the
        // probe until the proven edge (finish_upgrade_switch), never torn
        // down at adoption with unacked data in flight.
        self.log.debug(&format!(
            "tunlion: UPGRADE-ADOPTED peer={pid}: direct standby adopted, relay held until proven edge"
        ));
        // The peer's sends waiting to move here may move now.
        self.answer_upgrade_handoff(pid, true);
        let _ = self.tx.send(Ev::sourced_channel_ready(pid.to_string(), t));
    }

    /// Complete or roll back an adopted upgrade whose direct link has not
    /// yet been announced. Runs on the prober tick before any probe gates:
    ///   - direct dead OR verdict Down before proving: restore the relay
    ///     snapshot into the link, re-emit ChannelReady on it, back off
    ///     (`mark_probe_failed`). A frozen-but-alive adopted link (flaky
    ///     standby) is not transport-dead, but the manager verdict Down is
    ///     the authority that the path is gone: waiting on death alone
    ///     strands the transfer on the frozen link with the relay held.
    ///   - authenticated identity present and verdict Up: announce the switch
    ///     (ChannelReady drives the resume re-offer at the receiver-acked
    ///     offset), then release the relay;
    ///   - otherwise keep waiting (no timer anywhere in this path).
    /// Whether an adopted upgrade is pending its finish decision. The
    /// receive loop's redial-intent acting skips these pids: the prober
    /// tick's finish step owns them this pass (rollback or release),
    /// ahead of any redial action on the same verdict edge.
    pub(crate) fn switch_pending(&self, pid: &str) -> bool {
        self.resil
            .upgrade_probe
            .get(pid)
            .is_some_and(|u| u.retiring.is_some())
    }

    /// How long a displaced direct link is held for the relay to prove itself:
    /// a few stall thresholds, never under 10 s (a relay build gathers ICE and
    /// dials TURN). Derived from the configured threshold, in one place.
    pub(super) fn rescue_hold_bound() -> Duration {
        Duration::from_millis(net::stall_ms().saturating_mul(4).max(10_000))
    }

    /// May a relay rescue displace `pid`'s incumbent link? Only on evidence it
    /// is broken: its liveness verdict failed (it does not answer), or this
    /// end's own stall ladder fired on it (data in flight that made no
    /// progress past the stall threshold: sent and not acknowledged, or
    /// awaited and not arriving). "No recent flow" is not such evidence: an
    /// idle direct link is a healthy one, and replacing it with a relay that
    /// never connected took a device offline (mesh-matrix fleet_mixed step
    /// 18). The one decision for parking and for installing a rescue.
    pub(super) fn rescue_may_displace(&self, pid: &str) -> bool {
        !self.link_answers(pid) || self.resil.stall_repairs.get(pid).is_some_and(|s| s.pending)
    }

    /// Close each held direct link once the relay link that replaced it is Up,
    /// or when the bound passes. Called every loop tick.
    pub(super) fn settle_rescue_holds(&mut self) {
        // Parked relay candidates: install once this end has evidence the
        // incumbent is broken (`rescue_may_displace`); discard at the bound,
        // or when the build they belong to is gone.
        let parked: Vec<String> = self.resil.rescue_parked.keys().cloned().collect();
        for pid in parked {
            let working = !self.rescue_may_displace(&pid);
            let expired = self
                .resil
                .rescue_parked
                .get(&pid)
                .is_some_and(|(_, since, _)| since.elapsed() >= Self::rescue_hold_bound());
            let build_gone = !self.builds.builds.contains_key(&pid);
            if working && !expired && !build_gone {
                self.notify_parked_rescue(&pid);
                continue;
            }
            let Some((built, _, _)) = self.resil.rescue_parked.remove(&pid) else { continue };
            if build_gone {
                super::builds::discard_built(built);
            } else if working {
                self.log.debug(&format!(
                    "tunlion: RESCUE-DISCARDED peer={pid}: this end never saw the direct link broken"
                ));
                if let Some(state) = self.builds.builds.remove(&pid) {
                    super::builds::refuse_built_candidate(self.log.clone(), state, built, super::PathRefusal::IncumbentUp);
                }
            } else {
                self.apply_built_peer(built);
            }
        }
        let pids: Vec<String> = self.resil.rescue_hold.keys().cloned().collect();
        for pid in pids {
            let relay_up = self.links.get(&pid).is_some_and(|l| !l.direct)
                && self.link_liveness(&pid).answering();
            let expired = self
                .resil
                .rescue_hold
                .get(&pid)
                .is_some_and(|h| h.since.elapsed() >= Self::rescue_hold_bound());
            if !(relay_up || expired) {
                continue;
            }
            if let Some(held) = self.resil.rescue_hold.remove(&pid) {
                self.log.debug(&format!(
                    "tunlion: RESCUE-RELEASE peer={pid}: {}, closing the displaced direct link",
                    if relay_up { "the relay link is up" } else { "the hold bound passed" }
                ));
                super::close_dropped_link(held.link);
            }
        }
    }

    pub(super) async fn finish_upgrade_switch(&mut self, pid: &str) {
        let Some(retiring) = self
            .resil
            .upgrade_probe
            .get_mut(pid)
            .and_then(|up| up.retiring.take())
        else {
            return;
        };
        let Some(link) = self.links.get(pid) else {
            self.resil.draining.remove(&retiring.source);
            Self::release_retiring(retiring);
            self.resil.upgrade_probe.remove(pid);
            return;
        };
        let direct_t = link.transport.clone();
        let direct_dead = direct_t
            .as_ref()
            .is_none_or(|t| t.is_dead() || !t.is_alive());
        let verdict_down = matches!(
            self.link_liveness(pid),
            crate::link_manager::liveness::Liveness::Down
        );
        if direct_dead || verdict_down {
            // Rolled back: the relay is the link's source again.
            self.resil.draining.remove(&retiring.source);
            if let Some(l) = self.links.get_mut(pid) {
                l.transport = retiring.transport.clone();
                l.peer = retiring.peer.clone();
                l.direct = retiring.direct;
                l.direct_route = retiring.direct_route.clone();
                l.transport_id = retiring.transport_id;
                l.generation = retiring.generation;
                l.source = retiring.source;
                l.attempt = retiring.attempt;
                l.identity_binding = retiring.identity_binding;
                l.identity_state = retiring.identity_state;
            }
            if let Some(t) = &retiring.transport {
                let _ = self.tx.send(Ev::sourced_channel_ready(pid.to_string(), t.clone()));
            }
            self.mark_probe_failed(pid);
            return;
        }
        // The release edge is the adopted link's authenticated identity plus
        // verdict Up, NOT `BindingStrength::Proven`: the carry downgrades the
        // relay link's proof to Inferred by design (the proof was made over
        // the old transport), and record resolution at adopt is likewise
        // Inferred. Requiring Proven here would never fire on a real upgrade,
        // leaving the relay held forever. `authenticated_device_key` is the
        // one rule every gate reads (proven here, or inferred from the pair
        // record on this pair-trusted transport), and verdict Up additionally
        // requires fresh heartbeat ACKs on the new transport.
        let identity_present = self.authenticated_device_key(pid).is_some();
        let up = self.link_liveness(pid).answering();
        if !(identity_present && up) {
            if let Some(u) = self.resil.upgrade_probe.get_mut(pid) {
                u.retiring = Some(retiring);
            }
            return;
        }
        let route = link.direct_route.clone();
        let old_route = retiring.direct_route.clone();
        self.resil.relay_committed.remove(pid);
        // Make before break for the sends too: every send riding the relay
        // moves onto the direct link at a frame boundary (the peer answers
        // once it reads the direct link), and the relay is released only
        // once nothing crosses it, so neither end cuts a send in flight.
        let (who, log) = (pid.to_string(), self.log.clone());
        let drain = self.drain_path(pid, retiring.source, retiring.transport.as_ref(), retiring.peer.as_ref());
        let (released, peer_done, done_acked) = (drain.released.clone(), drain.peer_done.clone(), drain.done_acked.clone());
        tokio::spawn(async move {
            if let Some(next) = direct_t {
                let backstop = Duration::from_millis(net::upgrade_verify_ms()) + Self::UPGRADE_HANDOFF_SLACK;
                crate::l2::warm_send::hand_off_sessions(&who, &next, backstop, log.as_ref()).await;
            }
            Self::release_retiring_when_quiet(&who, retiring, peer_done, done_acked).await;
            released.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        if crate::route_kind::RouteKind::is_relay(&route) && crate::route_kind::RouteKind::is_relay(&old_route) {
            // A rotated allocation (step 4): the link moved onto the current one.
            self.log.critical(&self.log.paint(
                Tone::Dim,
                &format!("  moved onto a fresh relay allocation (route: {route}), the old one released once nothing rides it"),
            ));
        } else if crate::route_kind::RouteKind::is_relay(&route) {
            // Rung (d) over QUIC: the wedged direct link moved onto the relay.
            self.log.critical(&self.log.paint(
                Tone::Warn,
                &format!("  moved to the relay (route: {route}), the stalled direct link released once nothing rides it"),
            ));
        } else {
            self.log.critical(&self.log.paint(
                Tone::Ok,
                &format!("  upgraded back to a direct path (route: {route}), relay released once nothing rides it"),
            ));
        }
        self.resil.upgrade_probe.remove(pid);
        // Now on relayed QUIC: look for the way back to direct.
        self.arm_relayed_upgrade(pid);
    }

    /// P5 (GAP-6): build the post-upgrade DIRECT link from a verified standby
    /// transport, reusing the known identity (so the session/petname is stable
    /// across the relay->direct swap, only the wire path changes). Mirrors
    /// `adopt_direct` but takes an already-connected transport and a carried
    /// (name,secret) instead of consuming a `DirectPending`.
    pub(super) fn adopt_direct_transport(
        &mut self,
        pid: &str,
        t: Arc<dyn Transport>,
        route: &'static str,
        expected_attempt: net::AttemptId,
        known: Option<(String, String)>,
        // (trusted, principal_kind) carried from the pre-upgrade link. None only
        // if the link vanished, where the previous defaults are kept so this
        // change stays scoped to the escalation it fixes.
        carried: Option<(bool, PrincipalKind)>,
        // Immutable authorization captured before the probe was consumed.
        auth: Option<DirectAuth>,
        // The serving link's identity facts (see `CarriedIdentity`): `None`
        // keeps the fresh Pending/None birth, for callers with no serving
        // link to carry from.
        carried_identity: Option<CarriedIdentity>,
    ) -> DirectAdoption {
        let attempt = expected_attempt;
        let tkey = auth.as_ref().and_then(DirectAuth::transport_key);
        let source = match self.check_direct_ready(pid, &t, attempt, auth.as_ref(), None) {
            DirectReadyCheck::Duplicate => return DirectAdoption::Duplicate,
            DirectReadyCheck::Reject => {
                self.log.debug(&format!(
                    "tunlion: DIRECT-ADOPT-REFUSED peer={pid}: upgrade failed validation"
                ));
                return self.refuse_direct_adoption(pid, t);
            }
            DirectReadyCheck::Accept { source, .. } => source,
        };
        let info = self
            .roster
            .get(pid)
            .cloned()
            .unwrap_or_else(|| json!({ "id": pid, "name": known.as_ref().and_then(|(n, _)| crate::conn::peer_name_of_binding(n)).unwrap_or("peer") }));
        let name = known
            .as_ref()
            .and_then(|(n, _)| crate::conn::peer_name_of_binding(n))
            .map(str::to_string)
            .or_else(|| info["name"].as_str().map(String::from))
            .unwrap_or_else(|| "peer".into());
        let uid = info["uid"].as_str().map(|s| s.to_string());
        self.next_gen += 1;
        let generation = self.next_gen;
        let mut link = Link {
                peer: None,
                info,
                name,
                uid,
                transport: Some(t),
                workers: vec![],
                generation,
                source,
                attempt: Some(attempt),
                worker_sources: SimHashSet::default(),
                attempts: 0,
                trusted: upgrade_principal(&carried).0,
                // The binding names the peer only when it is a pairing's
                // (`peer_name_of_binding`); an upgrade on the fleet binding
                // is named by its verified hello, as any fleet link.
                verified_name: known.as_ref().and_then(|(n, _)| crate::conn::peer_name_of_binding(n)).map(str::to_string),
                expected_secret: known,
                lan_binding: None,
                presence: Presence::Ready,
                direct: true,
                direct_route: route.to_string(),
                established_at: Some(Instant::now()),
                // Same pid, same far-end process: what it said it is stays true.
                peer_daemon: self.links.get(pid).is_some_and(|l| l.peer_daemon),
                identity_device_pub: carried_identity.as_ref().and_then(|c| c.device_pub),
                announced_device_pub: carried_identity.as_ref().and_then(|c| c.announced_pub),
                transport_id: crate::conn::next_transport_id(),
                pair_proof_answered_epoch: None,
                identity_user_pub: None,
                identity_binding: carried_identity
                    .as_ref()
                    .map(|c| c.binding)
                    .unwrap_or(BindingStrength::None),
                identity_state: carried_identity
                    .as_ref()
                    .map(|c| c.state)
                    .unwrap_or(IdentityState::Pending),
                identity_cert_expires: carried_identity.as_ref().and_then(|c| c.cert_expires),
                identity_proven_fps: None,
                principal_kind: upgrade_principal(&carried).1,
                host: self.host.clone(),
            };
        // Resolve identity from the pair record NOW, at adopt time, when the
        // carry brought none (a serving relay link that never completed its
        // identity exchange stands Pending/None). Every other adoption path
        // resolves in its ChannelReady handler; doing it there loses the
        // race against frames already arriving on the new transport (the
        // sender's resume re-offer is dequeued before this link's
        // ChannelReady, reads `peer_device_key == None`, and the daemon gate
        // declines it NOCHAIN). The adopted link's verified_name is the
        // pair-secret-authenticated name for this pid (the standby passed
        // `check_direct_ready` above), which is exactly the name record
        // resolution keys on; the result is Inferred, never Proven.
        // Resolution also reads the record's principal; re-apply the upgrade
        // carry afterwards, which is the authority for principal/trusted on
        // this swap (the same rule the literal above applies).
        if link.identity_device_pub.is_none() && link.identity_state == IdentityState::Pending {
            crate::identity::resolve_peer_identity(&mut link);
            let (_trusted, principal_kind) = upgrade_principal(&carried);
            link.principal_kind = principal_kind;
        }
        // A resolved device key on this link (carried from the serving link
        // or just resolved from the record) makes the link pair-trusted: the
        // standby was dialed with this pid's pair secret and passed
        // `check_direct_ready` validation, which is exactly the condition a
        // fresh direct link to the same device is born trusted under. The
        // serving relay link stands `trusted=false` (its identity rides
        // cert/proof), and `peer_device_key`'s inferred path requires the
        // trust flag, so without this the resolved key still reads `None`
        // and the daemon gate declines the resume offer NOCHAIN. Principal
        // kind stays the carried one either way: trust here names the
        // pair-secret authentication of THIS transport, not owner standing.
        if link.identity_device_pub.is_some() && link.identity_state == IdentityState::Resolved {
            link.trusted = true;
        }
        self.links.insert(pid.to_string(), link);
        self.note_link_open(pid, "direct path adopted");
        self.flush_pending_source(source);
        self.discard_held(pid, "the direct path was adopted");
        DirectAdoption::Adopted { attempt, tkey }
    }

    /// P5 (GAP-6): a relay->direct upgrade probe's direct standby CONNECTED. Stash
    /// it on the peer's `UpgradeProbe` and START the verify window. Crucially, do
    /// NOT touch `links`, the relay link keeps serving until the standby is proven
    /// stable. If we have no armed probe for this peer (it upgraded/left while the
    /// race was in flight), just drop the transport (it closes on drop). Idempotent:
    /// a second DirectUpgradeReady for an already-stashed standby is ignored.
    pub fn stash_upgrade_standby(
        &mut self,
        pid: &str,
        t: Arc<dyn Transport>,
        route: &'static str,
    ) {
        let Some(source) = t.source_id() else {
            self.log.debug(&format!(
                "tunlion: STANDBY-REFUSED peer={pid}: transport has no source identity"
            ));
            t.force_close();
            return;
        };
        let Some(attempt) = t.attempt_id() else {
            self.log.debug(&format!(
                "tunlion: STANDBY-REFUSED peer={pid}: transport has no attempt identity"
            ));
            t.force_close();
            return;
        };
        // A post-PAKE promotion's winner rides this event too (it must not
        // clobber the serving link any more than a probe's may). Validate its
        // ownership BEFORE inserting a pending source or consuming pending state.
        let promotion_branch = self.promote.entries.contains_key(pid)
            || self.direct_pending.get(pid).is_some_and(|p| p.ephemeral && !p.probe);
        if promotion_branch {
            let (expected, auth, held, handed) = {
                let Some(st) = self.promote.entries.get(pid) else {
                    t.force_close();
                    return;
                };
                (
                    st.attempt,
                    st.auth.clone(),
                    st.standby.as_ref().map(|(held, _)| held.clone()),
                    st.handed,
                )
            };
            if handed {
                if held.as_ref().is_some_and(|held| Arc::ptr_eq(held, &t)) {
                    return;
                }
                t.force_close();
                return;
            }
            let Some(expected) = expected else {
                t.force_close();
                return;
            };
            if self
                .direct_pending
                .get(pid)
                .is_some_and(|pending| pending.attempt != expected)
            {
                t.force_close();
                return;
            }
            match self.check_direct_ready(pid, &t, expected, auth.as_ref(), held.as_ref()) {
                DirectReadyCheck::Duplicate => return,
                DirectReadyCheck::Reject => {
                    self.log.debug(&format!(
                        "tunlion: STANDBY-REFUSED peer={pid}: promotion failed validation"
                    ));
                    t.force_close();
                    return;
                }
                DirectReadyCheck::Accept { .. } => {}
            }
            self.sources.pending_sources.insert(
                source,
                PendingSource {
                    pid: pid.to_string(),
                    attempt: Some(attempt),
                    at: Instant::now(),
                    events: std::collections::VecDeque::new(),
                    bytes: 0,
                },
            );
            self.on_promote_standby(pid, t, route);
            return;
        }
        // Probe branch: require an armed probe and matching token BEFORE taking
        // any pending or inserting a source entry. Validation is shared with the
        // promotion/adoption paths and uses the stored pending authorization.
        let (probe_token, held) = match self.resil.upgrade_probe.get(pid) {
            Some(up) => (
                up.token,
                up.standby.clone(),
            ),
            None => {
                t.force_close();
                return;
            }
        };
        let Some(probe_token) = probe_token else {
            t.force_close();
            return;
        };
        let Some(pending) = self.direct_pending.get(pid) else {
            t.force_close();
            return;
        };
        if pending.attempt != attempt || probe_token != attempt {
            self.log.debug(&format!(
                "tunlion: STANDBY-REFUSED peer={pid}: standby attempt does not match pending"
            ));
            t.force_close();
            return;
        }
        let auth = pending.auth.clone();
        match self.check_direct_ready(pid, &t, attempt, Some(&auth), held.as_ref()) {
            DirectReadyCheck::Duplicate => return,
            DirectReadyCheck::Reject => {
                self.log.debug(&format!(
                    "tunlion: STANDBY-REFUSED peer={pid}: probe failed validation"
                ));
                t.force_close();
                return;
            }
            DirectReadyCheck::Accept { .. } => {}
        }
        self.sources.pending_sources.insert(
            source,
            PendingSource {
                pid: pid.to_string(),
                attempt: Some(attempt),
                at: Instant::now(),
                events: std::collections::VecDeque::new(),
                bytes: 0,
            },
        );
        let _ = self.take_pending_for_adoption(pid, attempt);
        let Some(up) = self.resil.upgrade_probe.get_mut(pid) else {
            t.force_close();
            return;
        };
        if up.token.is_some_and(|token| token != attempt) {
            t.force_close();
            return;
        }
        if let Some(held) = &up.standby {
            if !Arc::ptr_eq(held, &t) {
                t.force_close();
            }
            return; // already verifying a standby; ignore the duplicate.
        }
        up.token = Some(attempt);
        up.standby = Some(t);
        up.standby_route = route;
        up.verify_started = None; // judge_upgrade_standby stamps it on first look
        up.verify_last_idle = u64::MAX;
        up.verify_beats = 0;
        // DEBUG, resilience internal (upgrade verify window opening).
        self.log.debug(&self.log.paint(
            Tone::Dim,
            "  direct path connected, verifying it holds before upgrading...",
        ));
    }
}

// ============================================================================
// #892 DIRECT FLAP MEMORY: the Conn half. The rule is pure, in
// `link_manager` (`classify_direct_end`, `note_direct_end`, `prefers_webrtc`);
// this records what the links show and applies the answer through the
// existing relay commitment and upgrade prober.
// ============================================================================
impl Conn {
    /// The presence name `pid` announced, lowercased: its roster entry's, else
    /// its link's own.
    fn shown_name_of(&self, pid: &str) -> Option<String> {
        self.roster_name(pid)
            .map(str::to_string)
            .or_else(|| self.links.get(pid).map(|l| l.name.clone()))
            .filter(|n| !n.is_empty())
            .map(|n| n.to_ascii_lowercase())
    }

    /// The flap-memory key of the device behind `pid` (`link_manager::flap_keys`):
    /// the device key the link to `pid` resolved to; for a dial that has no
    /// link yet, the key of the pairing that holds pair secret `secret`.
    /// The name hint (`name_devices`) only cools a dial.
    pub(super) fn flap_keys_for(&self, pid: &str, secret: Option<&str>) -> Vec<String> {
        let link = self.links.get(pid);
        let device = link
            .and_then(|l| l.identity_device_pub.or(l.announced_device_pub))
            .or_else(|| self.shown_name_of(pid).and_then(|n| self.resil.name_devices.get(&n).copied()))
            .or_else(|| {
            let secret = secret.or_else(|| link.and_then(|l| l.pair_secret()))?;
            self.host.pairing_by_secret(secret).map(|p| p.key())
        });
        crate::link_manager::flap_keys(device.as_ref())
    }

    /// If the device behind `pid` is cooling down after direct flaps (under
    /// any of its keys), when its cooldown ends.
    pub(super) fn direct_cooldown_for(&self, pid: &str, secret: Option<&str>) -> Option<Instant> {
        let now = filament_transport::clock::now_ms();
        let until = self
            .flap_keys_for(pid, secret)
            .iter()
            .filter_map(|k| self.resil.direct_flap.get(k))
            .filter(|st| crate::link_manager::prefers_webrtc(st, now))
            .filter_map(|st| st.cooled_until_ms)
            .max()?;
        Some(Instant::now() + Duration::from_millis(until.saturating_sub(now)))
    }

    /// The sid `pid` left signaling (`known-peer-left` / `peer-left`) while
    /// a direct link to it was up. Its process went away on purpose or the
    /// signaling server saw its socket close (a restart, a crash the kernel
    /// reset), so the link's end that follows is not the PATH failing: it is
    /// recorded as a chosen end, not a strike (#892 review: a restarted
    /// daemon sends no QUIC close, so our side reads a lost path).
    pub fn note_sid_departed(&mut self, pid: &str) {
        if self.links.get(pid).is_some_and(|l| l.direct) {
            self.resil.departed.insert(pid.to_string());
        }
    }

    /// A direct link to `pid` is going away (`unlink`): fold how its path
    /// ended into the device's flap record. Called for every unlink; only a
    /// direct link whose transport tracks its path (`Transport::path_life`)
    /// says anything.
    pub(super) fn note_direct_link_end(&mut self, pid: &str) {
        use crate::link_manager::{DirectEnd, classify_direct_end, note_direct_end};
        let departed = self.resil.departed.remove(pid);
        let Some(l) = self.links.get(pid) else { return };
        // Only the path `start_direct_inner` chooses is remembered: a LAN
        // link rides the local network, which an internet path's NAT says
        // nothing about, and it is adopted by the LAN listener, not chosen.
        if !l.direct || l.lan_binding.is_some() {
            return;
        }
        let Some(life) = l.transport.as_ref().and_then(|t| t.path_life()) else {
            return;
        };
        let to_daemon = l.peer_daemon;
        let p = self.resil.flap_params;
        let mut end = classify_direct_end(life.lived_ms, life.lost, to_daemon, &p);
        self.log.debug(&format!(
            "tunlion: direct-flap end peer={pid} lived={}ms lost={} to_daemon={to_daemon} class={end:?} departed={departed}",
            life.lived_ms, life.lost
        ));
        if departed && end == DirectEnd::EarlyLoss {
            self.log.debug(&format!(
                "tunlion: direct-flap peer={pid}: the peer left signaling first, not a strike"
            ));
            end = DirectEnd::Neutral;
        }
        let now = filament_transport::clock::now_ms();
        if let Some(device) = l.identity_device_pub.or(l.announced_device_pub) {
            let shown = self
                .roster
                .get(pid)
                .and_then(|v| v["name"].as_str().map(str::to_string))
                .unwrap_or_else(|| l.name.clone())
                .to_ascii_lowercase();
            if !shown.is_empty() {
                if self.resil.name_devices.len() >= 512 && !self.resil.name_devices.contains_key(&shown) {
                    self.resil.name_devices.clear();
                }
                self.resil.name_devices.insert(shown, device);
            }
        }
        for key in self.flap_keys_for(pid, None) {
            let st = self.resil.direct_flap.get(&key).copied().unwrap_or_default();
            let (next, entered) = note_direct_end(st, end, now, &p);
            if next == crate::link_manager::DirectFlap::default() {
                self.resil.direct_flap.remove(&key);
            } else {
                self.resil.direct_flap.insert(key.clone(), next);
            }
            match (end, entered) {
                (_, Some(cooldown)) => self.log.say(&format!(
                    "tunlion: DIRECT-COOLDOWN peer={pid} device={key} level={} for {}s: \
                     the direct path was lost {}s after setup; new links use WebRTC, \
                     and direct comes back only through the upgrade verify window",
                    next.level,
                    cooldown / 1000,
                    life.lived_ms / 1000
                )),
                (DirectEnd::EarlyLoss, None) => self.log.debug(&format!(
                    "tunlion: direct-flap strike peer={pid} device={key} strikes={} lived={}ms",
                    next.strikes, life.lived_ms
                )),
                _ => {}
            }
        }
    }

    /// `start_direct_inner` met a device in its flap cooldown: commit this
    /// pid to WebRTC as a ladder escalation does (`relay_committed`; the
    /// session's ICE policy is NOT forced to TURN, `relay_only` is left
    /// alone), mark it as a COOLDOWN commitment (`flap_committed`, lifted by
    /// `lift_expired_flap_commitments`), arm the upgrade prober to first
    /// look for direct when the cooldown ends, and tell the peer now
    /// (`send_cooldown_hint`). The hint is part of the commitment, not of
    /// the dial that follows it: the peer's re-dial may already have built
    /// the WebRTC link for this sid, and a fresh peer that never hears the
    /// hint keeps a normal direct pending alive, answers our later upgrade
    /// probe with that pending instead of a probe standby, and adopts
    /// direct over the serving link, so the upgrade never happens (#892
    /// gate F6). The caller then takes the relay-committed branch.
    ///
    /// Returns false, committing nothing, when this session cannot run the
    /// prober (`upgrade_eligible`: `relay never`, `TUNLION_UPGRADE_PROBE=0`,
    /// a one-shot command): with no way back to direct, a commitment would
    /// pin the sid to WebRTC for its life, so the dial stays direct-first as
    /// before the flap memory.
    pub(super) async fn commit_flap_cooldown(&mut self, pid: &str, until: Instant) -> bool {
        if !self.upgrade_eligible() {
            self.log.debug(&format!(
                "tunlion: direct-flap peer={pid}: cooling, but this session has no upgrade prober; staying direct-first"
            ));
            return false;
        }
        let newly = self.resil.relay_committed.insert(pid.to_string());
        if newly {
            self.resil.flap_committed.insert(pid.to_string());
            self.log.debug(&format!(
                "tunlion: DIRECT-COOLDOWN-SKIP peer={pid}: direct flapped for this device, using WebRTC"
            ));
        }
        self.rearm_committed_prober(pid, Some(until));
        if newly {
            self.send_cooldown_hint(pid).await;
        }
        newly
    }

    /// Tell the peer this end will not race direct to it now, with the
    /// transport hint a WebRTC-only peer sends (`{type:"transport-hint",
    /// direct:false}`; CONTRACT.md "Transport eligibility": a native peer may
    /// run without direct). Without it a peer that is not cooling (a fresh
    /// daemon, an older build) waits out its whole direct budget, falls back,
    /// and rebuilds the WebRTC link this end already built, and the
    /// pair-proof on the replaced connection fails (#892 gate F6). The peer
    /// still answers our later upgrade probe (`start_direct_inner`). Bounded:
    /// the event loop never waits on signaling.
    pub(super) async fn send_cooldown_hint(&mut self, pid: &str) {
        // `cooldown: true` tells the peer this end will probe for direct
        // later, so its own `direct:false` handling still lets that upgrade
        // probe through (unlike a browser's hint). Advisory, like the hint.
        let hint = json!({
            "type": "transport-hint", "v": 1, "direct": false, "cooldown": true, "uid": self.my_uid
        });
        let _ = tokio::time::timeout(
            CONTROL_PROBE_BUDGET,
            self.sio.emit("signal", json!({ "to": pid, "data": hint })),
        )
        .await;
    }

    /// Make sure a relay-committed `pid` has an upgrade prober, first firing
    /// no earlier than `not_before` (a flap cooldown's end). The prober tick
    /// removes the entry when the pid has no link and no build, so a WebRTC
    /// link rebuilt for a committed pid (a dropped link re-dialled during the
    /// cooldown) used to come back with no prober and never returned to
    /// direct. Called where that rebuild starts (`start_direct_inner`).
    pub(super) fn rearm_committed_prober(&mut self, pid: &str, not_before: Option<Instant>) {
        if !self.upgrade_eligible() || !self.resil.relay_committed.contains(pid) {
            return;
        }
        let up = self
            .resil
            .upgrade_probe
            .entry(pid.to_string())
            .or_insert_with(UpgradeProbe::armed);
        if let (None, Some(until)) = (&up.standby, not_before) {
            up.next_at = Some(up.next_at.map_or(until, |at| at.max(until)));
        }
    }

    /// Lift every cooldown commitment whose cooldown has ended and that has
    /// no prober left to bring the pid back (no `upgrade_probe` entry): the
    /// next dial to it is ordinary again (direct first, on probation). A
    /// commitment that still has its prober is left to it: that is the way
    /// back through the verify window. Escalation commitments are never
    /// touched here.
    pub(super) fn lift_expired_flap_commitments(&mut self) {
        let pids: Vec<String> = self.resil.flap_committed.iter().cloned().collect();
        for pid in pids {
            if self.direct_cooldown_for(&pid, None).is_some()
                || self.resil.upgrade_probe.contains_key(&pid)
            {
                continue;
            }
            self.resil.flap_committed.remove(&pid);
            self.resil.relay_committed.remove(&pid);
            self.log.debug(&format!(
                "tunlion: direct-flap peer={pid}: cooldown over with no prober, direct-first again"
            ));
        }
    }
}
