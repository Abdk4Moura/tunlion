use filament_transport::clock::now_ms;

use super::{Conn, DropReason, Link};

/// How long a window the loop's longest gap is reported over.
const GAP_WINDOW_MS: u64 = 60_000;

/// The longest gap between two passes of the receive loop, per window. The
/// gap is what a transport's heartbeat gate sees (`LOOP_ANSWER_BOUND_MS`), so
/// this is the number to read against it: if it nears the bound, healthy
/// peers start reading Suspect. One value per window, said once.
#[derive(Debug, Default)]
pub(crate) struct PassGap {
    last: Option<u64>,
    longest: u64,
    since: Option<u64>,
}

impl PassGap {
    /// A pass at `now_ms`. Returns `(longest gap in ms, window length in s)`
    /// once a window has run its length, and starts the next one.
    pub(crate) fn pass(&mut self, now_ms: u64) -> Option<(u64, u64)> {
        let since = *self.since.get_or_insert(now_ms);
        if let Some(last) = self.last {
            self.longest = self.longest.max(now_ms.saturating_sub(last));
        }
        self.last = Some(now_ms);
        if now_ms.saturating_sub(since) < GAP_WINDOW_MS {
            return None;
        }
        let said = (self.longest, now_ms.saturating_sub(since) / 1000);
        self.longest = 0;
        self.since = Some(now_ms);
        Some(said)
    }
}

/// The link verdicts as the receive loop last said them, for the tasks that
/// ride a link detached from the loop (a warm exec session). One writer (the
/// loop, each pass), many readers; a reader never judges liveness by a timer
/// of its own.
#[derive(Debug, Clone, Default)]
pub struct VerdictBoard(std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, filament_proto::link_liveness::Liveness>>>);

impl VerdictBoard {
    /// Replace the board with the loop's verdicts now. A link not in `now` is
    /// gone and reads as lost.
    pub fn publish(&self, now: Vec<(String, filament_proto::link_liveness::Liveness)>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = now.into_iter().collect();
    }

    /// Record one link's verdict (at placement, before the loop's next pass).
    pub fn note(&self, pid: &str, v: filament_proto::link_liveness::Liveness) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(pid.to_string(), v);
    }

    /// The round trip the link's last answered heartbeat measured, while Up.
    pub fn rtt_ms(&self, pid: &str) -> Option<u64> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).get(pid).and_then(|v| v.rtt_ms())
    }

    /// Has the registry given `pid` up (Down), or has the link gone from the
    /// loop's set since it was noted? Suspect and Proving keep the session:
    /// the peer's repair swaps a transport under it.
    pub fn lost(&self, pid: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(pid)
            .is_none_or(|v| !v.usable_for_continuity())
    }
}

#[cfg(test)]
mod pass_gap_tests {
    use super::*;

    #[test]
    fn the_longest_gap_is_said_once_per_window_and_then_starts_over() {
        let mut g = PassGap::default();
        assert_eq!(g.pass(0), None);
        assert_eq!(g.pass(1_500), None);
        assert_eq!(g.pass(5_500), None, "a 4 s gap is the longest so far");
        assert_eq!(g.pass(7_000), None);
        assert_eq!(g.pass(60_000), Some((53_000, 60)), "the window closes with its longest gap");
        assert_eq!(g.pass(61_000), None);
        assert_eq!(g.pass(120_000), Some((59_000, 60)), "the next window starts over");
    }
}
use crate::link_manager::liveness::{Liveness, RedialIntent};
use crate::link_manager::{VerdictRepair, VerdictRepairObs};

impl Conn {
    /// Gather a generation-consistent snapshot. The registry owns the
    /// deadlines and returns any edges to the caller; this observer never
    /// replaces or tears down a primary transport.
    pub fn observe_heartbeats(&mut self) -> Vec<RedialIntent> {
        let links = &self.links;
        self.heartbeat
            .retain(|pid, _, _| links.get(pid).is_some_and(|l| l.transport.is_some()));
        let now = now_ms();
        if let Some((longest_ms, secs)) = self.pass_gap.pass(now) {
            self.log.say(&format!(
                "loop: longest gap between passes {longest_ms} ms in the last {secs} s (a peer's heartbeat is withheld past {} ms)",
                filament_transport::heartbeat::LOOP_ANSWER_BOUND_MS
            ));
        }
        // LAN device reservations authenticate against the current store;
        // read it once per pass, and only when such a link is present.
        let lan_devices: Vec<(String, String)> =
            if links.values().any(|l| l.lan_binding.is_some()) {
                self.store_devices()
            } else {
                Vec::new()
            };
        let mut suspect = Vec::new();
        for (pid, link) in links {
            let Some(t) = link.transport.as_deref() else {
                continue;
            };
            // This loop is making a pass: its transports may answer the
            // peers' heartbeats (see `LOOP_ANSWER_BOUND_MS`).
            t.note_loop_progress();
            if let Some(intent) = self.heartbeat.observe(
                pid,
                link.transport_id,
                t,
                verified_identity(self, pid, link, &lan_devices),
                now,
            ) {
                suspect.push(intent);
            }
        }
        self.say_verdict_changes();
        self.sever_silent(&suspect);
        suspect
    }

    /// The link registry gave up these links' current generations
    /// ([`RedialIntent`]); each one whose session channel went silent while
    /// its transport still reads carrying is severed now, after telling the
    /// peer ([`Conn::sever_after_notice`]): from here every reader of the
    /// transport ([`crate::link_manager::liveness::carries`]) agrees with the
    /// verdict, and no session is handed to a link the registry called Down.
    /// A transport that ended on its own needs nothing: it already reads so.
    pub(crate) fn sever_silent(&self, intents: &[RedialIntent]) -> Vec<tokio::task::JoinHandle<()>> {
        intents
            .iter()
            .filter_map(|intent| {
                let pid = intent.pid();
                let link = self.links.get(pid)?;
                let t = link.transport.as_deref()?;
                (self.heartbeat.session_channel_gave_up(pid, link.transport_id, t)
                    && crate::link_manager::liveness::carries(t))
                .then(|| self.sever_after_notice(pid))
                .flatten()
            })
            .collect()
    }

    /// A link's verdict changing is said once, at info, with the link's
    /// identity and what caused it: the transport ending, or its heartbeat
    /// going unanswered. Without it a link can go from Up to gone with
    /// nothing in the journal.
    fn say_verdict_changes(&mut self) {
        let mut lines = Vec::new();
        let mut proved = Vec::new();
        let pids: Vec<String> = self.links.keys().cloned().collect();
        for pid in pids {
            let Some(link) = self.links.get(&pid) else { continue };
            let Some(t) = link.transport.as_deref() else { continue };
            let verdict = self.heartbeat.verdict(&pid, link.transport_id, t);
            let kind = crate::link_manager::liveness::Registry::kind(&verdict);
            let generation = Some((link.transport_id, t.source_id()));
            let cause = if self.heartbeat.session_channel_gave_up(&pid, link.transport_id, t) {
                "session channel silent while heartbeats answered"
            } else if let Some(how) = crate::link_manager::liveness::ended_how(t) {
                how
            } else if matches!(kind, "Suspect" | "Down") {
                "no heartbeat answer"
            } else {
                "heartbeat"
            };
            let facts = self.link_facts(&pid, link);
            if let Some(prev) = self.heartbeat.tell(&pid, generation, kind) {
                if kind == "Up" {
                    proved.push((pid.clone(), link.generation));
                }
                lines.push(format!("link verdict {prev} -> {kind} ({cause}): {facts}"));
                // A relay server never says it dropped an allocation: a link
                // going quiet asks it (design 4.7), so a lost allocation is a
                // dead link now, not at Down.
                if kind == "Suspect" {
                    t.check_path();
                }
            }
        }
        if !lines.is_empty() {
            self.bump_link_epoch();
        }
        for (pid, generation) in proved {
            self.note_link_proved(&pid, generation);
        }
        for l in lines {
            self.log.note(&l);
        }
    }

    pub(crate) fn heartbeat_redial_is_current(&self, intent: &RedialIntent) -> bool {
        if self.sid_retired(intent.pid()) {
            return false;
        }
        self.links.get(intent.pid()).is_some_and(|link| {
            link.transport.as_deref().is_some_and(|t| {
                self.heartbeat
                    .redial_is_current(intent, link.transport_id, t)
            })
        })
    }

    /// Act on one redial intent, revalidated against the current
    /// generation at dispatch: Suspect builds a direct candidate alongside
    /// the incumbent (never the generic rebuild, never a teardown);
    /// Down may retire the incumbent first, then dials direct. A peer with
    /// no pair binding gets no dial from here: roster and warm-hold events
    /// own its return, and no fallback may target a retired generation.
    pub(crate) async fn act_on_redial(&mut self, intent: &RedialIntent) {
        if !self.heartbeat_redial_is_current(intent) {
            return;
        }
        let pid = intent.pid().to_string();
        let verdict = self.link_liveness(&pid);
        self.redial_for_verdict(&pid, verdict).await;
    }

    /// The same action for a caller that observed the verdict itself (the
    /// L3 tick on a route miss): re-reads nothing, acts on the verdict the
    /// registry just published for this generation.
    pub(crate) async fn redial_pid(&mut self, pid: &str) {
        let verdict = self.link_liveness(pid);
        self.redial_for_verdict(pid, verdict).await;
    }

    async fn redial_for_verdict(&mut self, pid: &str, verdict: Liveness) {
        let binding = self.redial_binding(pid);
        match self.verdict_repair_for(pid, verdict, binding.is_some()) {
            VerdictRepair::Keep => {}
            VerdictRepair::BuildDirectBeside => {
                if let Some(binding) = binding {
                    self.log.debug(&format!(
                        "heartbeat: link {pid} {verdict:?}; building a direct candidate alongside"
                    ));
                    self.fire_upgrade_probe(pid, &binding).await;
                }
            }
            // A sid whose leave was deferred while its link still flowed has
            // left: the link's end completes that departure, through the
            // deferred-leave reaper and the peer-left handler (a transfer's
            // partial parked for its resume, the rejoin window), not through
            // a retire and a redial.
            VerdictRepair::ReapDeferredLeave => self.reap_deferred(),
            VerdictRepair::Retire { redial, back_off } => {
                // A sid that already left (`on_known_peer_left` marked its
                // link) is retired and not redialled: its signals are refused,
                // so a dial could only fall back to a build toward it.
                let ended = self.link_ended(pid);
                self.log.debug(&format!(
                    "heartbeat: link {pid} down ({}); retiring it{}",
                    if ended { "its transport ended" } else { "silent on a carrier that never ends on its own" },
                    if redial { " and redialling" } else { "" }
                ));
                self.retire_down_link(pid, back_off);
                // The Suspect verdict's probe for direct was built alongside
                // this link and has nothing left to upgrade. Kept, it held
                // the peer's pending: the redial below started nothing, the
                // peer's re-dial offers fed the probe, and the link came back
                // only after the probe ran out its budget (gate L1). A
                // relay-only probe (rung d) stays: it is the dial that
                // replaces a link on a lost allocation (gate R5).
                if self.direct_pending.get(pid).is_some_and(|p| p.probe && !p.relay_only) {
                    let _ = self.take_direct_pending(pid);
                }
                if let Some(binding) = binding.filter(|_| redial) {
                    self.redial_direct(pid, &binding).await;
                }
            }
        }
    }

    /// The binding a verdict's redial or candidate dials `pid` over: the one
    /// its link was born with, else the stored pairing of its proven name.
    fn redial_binding(&self, pid: &str) -> Option<(String, String)> {
        self.links
            .get(pid)
            .and_then(|l| l.expected_secret.clone())
            .or_else(|| {
                let name = self.links.get(pid)?.verified_name.clone()?;
                self.store_devices()
                    .into_iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&name))
            })
    }

    /// The one decision for what `pid`'s verdict does to its link
    /// (`link_manager::verdict_repair`), with its inputs read here.
    fn verdict_repair_for(&self, pid: &str, verdict: Liveness, bound: bool) -> VerdictRepair {
        crate::link_manager::verdict_repair(VerdictRepairObs {
            verdict,
            transport_ended: self.link_ended(pid),
            carrier_ends_on_silence: self.links.get(pid).is_some_and(|l| l.carrier_ends_on_silence()),
            bound,
            deferred_leave: self.digest.deferred_left.contains_key(pid),
            sid_departed: self.builds.departed.contains(pid),
            unadmitted: self.link_unadmitted(pid),
        })
    }

    /// Does a Down verdict retire `pid`'s link (`link_manager::verdict_repair`)?
    /// When its transport has ended, nothing can cross it again. On an open
    /// transport only when nothing bounded would end or replace it: a bound
    /// link whose carrier never ends on silence (WebRTC). A silent QUIC link
    /// is kept with a candidate built beside it, since retiring it there
    /// drops every session it carries for a rebuild over the same path, and
    /// its idle timeout ends it if the path is gone.
    pub(crate) fn down_retires_link(&self, pid: &str) -> bool {
        let bound = self.redial_binding(pid).is_some();
        matches!(
            self.verdict_repair_for(pid, Liveness::Down, bound),
            VerdictRepair::Retire { .. } | VerdictRepair::ReapDeferredLeave
        )
    }

    pub fn link_liveness(&self, pid: &str) -> Liveness {
        let Some(link) = self.links.get(pid) else {
            return Liveness::Down;
        };
        let Some(t) = link.transport.as_deref() else {
            return Liveness::Dialing;
        };
        let verdict = self.heartbeat.verdict(pid, link.transport_id, t);
        #[cfg(feature = "sim")]
        if verdict.answering() && !crate::link_manager::liveness::carries(t) {
            crate::sim::link_trace::record(crate::sim::LinkEvent::UpAfterClosed {
                at_ms: filament_transport::clock::now_ms(),
                uid: self.my_uid.clone(),
                pid: pid.to_string(),
                transport_id: link.transport_id,
            });
        }
        verdict
    }

    /// Is the peer at the other end of `pid`'s link answering? The registry's
    /// Up verdict, never a probe of this caller's own: a connected transport
    /// whose peer's loop wedged would still accept a control ping.
    pub fn link_answers(&self, pid: &str) -> bool {
        self.link_liveness(pid).answering()
    }

    /// Every link's verdict now (for the planes that carry traffic over a
    /// link and have no registry of their own).
    pub fn link_verdicts(&self) -> Vec<(String, Liveness)> {
        self.links.keys().map(|pid| (pid.clone(), self.link_liveness(pid))).collect()
    }

    /// Has the link's transport itself ended (closed, or latched dead)? True
    /// for a link that is gone, which is repairable by a re-dial, where a
    /// silent peer on a live transport is not. One place reads it; callers
    /// ask this.
    pub fn link_ended(&self, pid: &str) -> bool {
        self.links.get(pid).and_then(|l| l.transport.as_deref()).is_none_or(|t| !crate::link_manager::liveness::carries(t))
    }
}

fn verified_identity(
    conn: &Conn,
    pid: &str,
    link: &Link,
    lan_devices: &[(String, String)],
) -> bool {
    (link.trusted && link.verified_name.is_some())
        || crate::access_gate::peer_device_key(link).is_some()
        // A temporary-access link has no device identity: the code ceremony
        // authenticated its session, which is the same standing for judging
        // that it answers (never Proving for its whole life).
        || conn.code_session.as_ref().is_some_and(|c| c.sid() == pid)
        || link
            .authenticated_device_name(
                lan_devices,
                &conn.builds.revoked_bindings,
                &|secret| conn.store_secret_revoked(secret),
            )
            .is_some()
}

#[cfg(test)]
mod verdict_board_tests {
    use super::*;
    use filament_proto::link_liveness::Liveness;

    #[test]
    fn the_board_says_lost_for_down_and_for_a_link_that_left_and_keeps_the_rest() {
        let b = VerdictBoard::default();
        b.note("a", Liveness::Up { rtt_ms: 3 });
        assert!(!b.lost("a"));
        for kept in [Liveness::Suspect, Liveness::Proving, Liveness::Dialing] {
            b.publish(vec![("a".into(), kept)]);
            assert!(!b.lost("a"), "{kept:?} keeps the session");
        }
        b.publish(vec![("a".into(), Liveness::Down)]);
        assert!(b.lost("a"));
        b.publish(vec![]);
        assert!(b.lost("a"), "a link that left the loop's set is lost");
    }
}
