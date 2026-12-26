use super::{Conn, DropReason};
use crate::host::Tone;
use crate::limits::STALL_MAX_REPAIRS;
use crate::resilience;
use crate::sim_rt::SimHashMap;
use filament_transport::clock::Instant;
use filament_transport::direct;
use filament_transport::net::{self, Transport};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// The longest the event loop waits on a best-effort control send to one link
/// (the periodic `state` ping, the stall probe). Those sends run inline, so an
/// unbounded one hands the whole loop to whichever peer stopped acknowledging.
pub const CONTROL_PROBE_BUDGET: Duration = Duration::from_secs(2);

/// RESILIENCE state, split out of the `Conn` god-struct so the stall
/// bookkeeping is one named bag, not mixed in with signaling + protocol state.
/// The pure decisions live in `resilience.rs`.
#[derive(Default)]
pub struct ResilienceState {
    /// P0 (GAP-1): per-peer stall-repair bookkeeping for the bytes-moved
    /// watchdog. Tracks how many correction-ladder repairs we've already run for
    /// the current stall episode (bounded by MAX_ATTEMPTS) and whether a repair
    /// is in flight, so a single stall can't re-fire the ladder every tick while
    /// a repair is converging. Reset once the link starts flowing again.
    pub stall_repairs: SimHashMap<String, StallState>,
    /// Earlier daemon links a proven replacement superseded, by pid: the
    /// exact links (`recv::dispatch::supersede`, `Conn::is_superseded`).
    pub superseded: SimHashMap<String, crate::conn::Supersession>,
    /// Links whose last path probe the dial path refused, by pid, with the
    /// link generation it was refused for (`Conn::path_probe_binding`).
    pub path_probe_refused: SimHashMap<String, u32>,
    /// Replaced paths a link is still draining, by source, until released:
    /// what the peer sent on the old transport before the link moved is still
    /// this link's (`source_current`), and so is the binding it arrived on.
    /// The flag is set when the path is released.
    pub draining: SimHashMap<net::SourceId, DrainingPath>,
    /// A snapshot of the local interface set (sorted IP strings) at the last
    /// tick. A change (new/removed interface, wifi<->cellular, default-route
    /// move surfacing a new local IP) is the local network-change signal.
    pub iface_snapshot: Vec<String>,
    /// When the local interface set last changed (`note_network_change`): the
    /// one local network-change signal, read by the member redial
    /// (`Conn::member_redial_due`).
    pub net_changed_at: Option<Instant>,
    /// When each peer's current inbound/outbound transfer became in flight, so
    /// the bytes-moved watchdog measures silence since the transfer began, not
    /// since the link was opened. See `detect_stall`.
    pub in_flight_since: SimHashMap<String, Instant>,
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
    /// The stalled inbound transfer rides a live session (`LinkKind::Session`):
    /// the session is paused, not ended, so the stream waits on it and moves
    /// again with the next byte (owner decision 1; design 6.4). Latched so
    /// the watchdog does not re-fire while it waits; cleared by
    /// `note_progress`.
    pub waiting: bool,
}

/// A replaced path whose already-read frames the link still admits, by
/// source: the link's old transport and WebRTC peer, held weakly because the
/// retiring task owns them until release.
pub struct DrainingPath {
    pub pid: String,
    pub released: Arc<std::sync::atomic::AtomicBool>,
    pub transport: Option<Weak<dyn Transport>>,
    pub peer: Option<Weak<net::Peer>>,
}

/// The path a cold direct adoption replaced, kept readable until it is
/// released (`retire_replaced_path`).
pub struct RetiringLink {
    pub transport: Option<Arc<dyn Transport>>,
    pub peer: Option<Arc<net::Peer>>,
    pub source: net::SourceId,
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
        #[cfg(debug_assertions)]
        eprintln!(
            "[STALL] pid={pid} in_flight={in_flight} transport_up={transport_up} flowed={flowed} idle_ms={idle_ms} workers={} cluster={:?}",
            workers.len(),
            transport
                .map(|t| t.idle_ms())
                .into_iter()
                .chain(workers.iter().map(|w| w.idle_ms()))
                .collect::<Vec<_>>()
        );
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
            .is_some_and(|s| s.relayed || s.waiting)
    }

    /// An inbound transfer stalled on `pid`'s link: true when that link is a
    /// live session, whose paused stream waits on it instead of being parked
    /// (the episode is latched as waiting). A WebRTC link's stream is parked
    /// for a resume, as before.
    pub fn inbound_waits_on_session(&mut self, pid: &str) -> bool {
        if self.live_link_kind(pid) != Some(resilience::LinkKind::Session) {
            return false;
        }
        let st = self.resil.stall_repairs.entry(pid.to_string()).or_default();
        st.pending = true;
        st.waiting = true;
        true
    }

    /// Clear a peer's stall episode, called when bytes are observed moving
    /// again (the link recovered) or nothing is in flight.
    pub fn note_progress(&mut self, pid: &str) {
        self.resil.stall_repairs.remove(pid);
    }

    /// The kind of the live link this end holds with `pid`, if any: the
    /// input of `resilience::may_build_link` and `decide_stall_action`. A
    /// link whose transport ended is not live (its peer has its own end), so
    /// it is rebuilt like no link at all; a paused session (silent on every
    /// path) is live.
    pub(crate) fn live_link_kind(&self, pid: &str) -> Option<resilience::LinkKind> {
        let l = self.links.get(pid)?;
        // Connected: a transport or a worker that can still carry a byte. A
        // WebRTC attempt still connecting is a build, not a live link: its
        // own ladder may replace it.
        let connected = l.transport.as_ref().is_some_and(|t| !Self::transport_severed(t.as_ref()))
            || l.workers.iter().any(|w| !Self::transport_severed(w.as_ref()));
        if !connected {
            return None;
        }
        Some(if self.direct.webrtc_only.contains(pid) {
            resilience::LinkKind::Browser
        } else if l.transport.as_ref().is_some_and(|t| t.durable_session()) {
            resilience::LinkKind::Session
        } else {
            resilience::LinkKind::CliWebRtc
        })
    }

    /// Whether this end may start building a link toward `pid` now: the one
    /// place every build asks (`resilience::may_build_link`).
    pub(crate) fn may_build_link(&self, pid: &str, intent: resilience::BuildIntent) -> bool {
        self.may_build_link_to(pid, None, intent)
    }

    /// [`Conn::may_build_link`] for a link keyed by the pair secret `secret`
    /// before it is a link (a LAN link, under a local id that names nothing
    /// yet): asked by device ([`crate::identity::device_of`], the device-key
    /// rule every proof is checked by), so a device that holds a session
    /// under another local id gets nothing built beside it.
    pub(crate) fn may_build_link_keyed(&self, secret: &str, pid: &str, intent: resilience::BuildIntent) -> bool {
        self.may_build_link_to(pid, Some(crate::identity::DeviceOf::Secret(secret)), intent)
    }

    fn may_build_link_to(&self, pid: &str, of: Option<crate::identity::DeviceOf<'_>>, intent: resilience::BuildIntent) -> bool {
        let device = of.and_then(|of| crate::identity::device_of(self, of));
        // The live link held: under `pid`, or to the same device under any
        // other local id.
        let held = std::iter::once(pid)
            .chain(self.links.keys().map(String::as_str).filter(|other| {
                device.is_some() && crate::identity::device_of(self, crate::identity::DeviceOf::Link(other)) == device
            }))
            .filter_map(|p| self.live_link_kind(p).map(|k| (p, k)))
            .max_by_key(|(_, k)| matches!(k, resilience::LinkKind::Session));
        let browser = self.direct.webrtc_only.contains(held.map_or(pid, |(p, _)| p));
        let allowed = resilience::may_build_link(browser, held.map(|(_, k)| k), intent);
        if !allowed {
            self.log.debug(&format!(
                "tunlion: BUILD-REFUSED peer={pid}: a live link to it is held; nothing is built beside it ({intent:?})"
            ));
        }
        allowed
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

        // The ladder DECISION (which rung) is pure and lives in resilience.rs; this
        // method owns the state mutation + the rung's side effect.
        let link = self.live_link_kind(pid).unwrap_or(resilience::LinkKind::CliWebRtc);
        match resilience::decide_stall_action(
            attempt,
            STALL_MAX_REPAIRS,
            link,
            self.host.relay_forbidden(),
            self.relay_only,
        ) {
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
    /// resumes and resets it). Reached only for a browser's link: a CLI
    /// peer gets no relayed link beside its own (`resilience::may_build_link`).
    pub(super) async fn escalate_to_relay(&mut self, pid: &str) {
        // Latch the whole connection onto relay-only ICE: the re-establish below
        // and every later (re)establish for this session now forces TURN.
        self.relay_only = true;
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
    }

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

    /// The per-tick link upkeep, run from each live-session event loop's tick
    /// (no new concurrency, F8): observe heartbeat verdicts, run the path
    /// prober, act on redial intents (a WebRTC link's; a session is never
    /// redialled), and read the local interface set. Returns whether the
    /// local interface set changed since the last tick.
    pub async fn tick_links(&mut self) -> bool {
        // Observe verdicts here, not only in the receive loop: processes
        // without one (the one-shot CLI sender) never advance a registry
        // verdict otherwise.
        let intents = self.observe_heartbeats();
        self.tick_path_prober().await;
        for intent in intents {
            self.act_on_redial(&intent).await;
        }
        self.end_departed_sessions().await;
        // Read on every tick: the member redial reads it.
        self.note_network_change()
    }

/// A replaced path is released at this bound, whatever still rides it.
const RELEASE_BOUND: Duration = Duration::from_secs(30);

/// Release a replaced path once no session rides it, or at `RELEASE_BOUND`:
/// what the peer queued on it before the replacement is still read
/// (`draining`), and releasing it while a send still rode it cut that send
/// (`retiring_path_ridden`).
async fn release_retiring_when_quiet(pid: &str, retiring: RetiringLink) {
    if let Some(t) = retiring.transport.clone() {
        let until = Instant::now() + Self::RELEASE_BOUND;
        while Instant::now() < until && !t.is_dead() && Self::retiring_path_ridden(pid, &t) {
            // allowance: time (a session riding the replaced path is read each pass)
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    Self::release_retiring(retiring);
}

/// Does a session still ride the replaced path `t` of link `pid`? One of
/// ours that started on it and still runs (`warm_send::rides`), or the
/// peer's: its stream data arrived on `t` within the last second (a round
/// trip's second, as the quiet wait read it). Heartbeats and keepalives are
/// no session: read as traffic in general they kept the path from ever being
/// idle, and every replaced path was held to RELEASE_BOUND.
fn retiring_path_ridden(pid: &str, t: &Arc<dyn Transport>) -> bool {
    let window = Duration::from_secs(1);
    crate::l2::warm_send::rides(pid, t)
        || t.data_received_at_ms().is_some_and(|at| {
            filament_transport::clock::now_ms().saturating_sub(at) < window.as_millis() as u64
        })
}

/// Release a replaced transport+peer: mark the peer closed and close both
/// after the usual drop grace, so frames already queued on it are read,
/// never discarded mid-flight.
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

/// Retire the live path a cold direct adoption just replaced (two sessions
/// dialled at once, `link_arbiter`): keep reading it while it drains
/// (`source_current`), then close it once no session rides it. The new path
/// belongs to its link: nothing here holds it.
pub(super) fn retire_replaced_path(&mut self, pid: &str, retiring: RetiringLink) {
    let who = pid.to_string();
    self.resil
        .draining
        .retain(|_, d| !d.released.load(std::sync::atomic::Ordering::Relaxed));
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    self.resil.draining.insert(
        retiring.source,
        DrainingPath {
            pid: pid.to_string(),
            released: released.clone(),
            transport: retiring.transport.as_ref().map(Arc::downgrade),
            peer: retiring.peer.as_ref().map(Arc::downgrade),
        },
    );
    tokio::spawn(async move {
        Self::release_retiring_when_quiet(&who, retiring).await;
        released.store(true, std::sync::atomic::Ordering::Relaxed);
    });
}

}
