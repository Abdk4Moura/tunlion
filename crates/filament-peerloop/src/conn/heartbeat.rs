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

/// THE decision whether a link verdict asks for a new link: Suspect and
/// Down do on a browser's link (a candidate beside it, then a redial); a CLI
/// peer's durable session never does, its paths are repaired under it by
/// the path socket (docs/design/durable-peer-session.md 6.5: no
/// redial_for_verdict for CLI peers).
pub(crate) fn verdict_redials(verdict: Liveness, durable: bool) -> bool {
    !durable && matches!(verdict, Liveness::Suspect | Liveness::Down)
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
        suspect
    }

    /// A link's verdict changing is said once, at info, with the link's
    /// identity and what caused it: the transport ending, or its heartbeat
    /// going unanswered. Without it a link can go from Up to gone with
    /// nothing in the journal.
    fn say_verdict_changes(&mut self) {
        let mut lines = Vec::new();
        let pids: Vec<String> = self.links.keys().cloned().collect();
        for pid in pids {
            let Some(link) = self.links.get(&pid) else { continue };
            let Some(t) = link.transport.as_deref() else { continue };
            let verdict = self.heartbeat.verdict(&pid, link.transport_id, t);
            let kind = crate::link_manager::liveness::Registry::kind(&verdict);
            let generation = Some((link.transport_id, t.source_id()));
            let cause = if t.is_dead() {
                "transport dead"
            } else if !t.is_alive() {
                "transport closed"
            } else if matches!(kind, "Suspect" | "Down") {
                "no heartbeat answer"
            } else {
                "heartbeat"
            };
            let facts = self.link_facts(&pid, link);
            if let Some(prev) = self.heartbeat.tell(&pid, generation, kind) {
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
    /// generation at dispatch: Down retires a link whose transport ended,
    /// then dials direct; nothing is built beside a live link. A peer with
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
        let durable = self.links.get(pid).and_then(|l| l.transport.as_deref()).is_some_and(|t| t.durable_session());
        if !verdict_redials(verdict, durable) {
            return;
        }
        let binding = self
            .links
            .get(pid)
            .and_then(|l| l.expected_secret.clone())
            .or_else(|| {
                let name = self.links.get(pid)?.verified_name.clone()?;
                self.store_devices()
                    .into_iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&name))
            });
        match verdict {
            // A link that stops answering keeps its transport while it is
            // open (`down_retires_link`): nothing is built beside it
            // (`resilience::may_build_link`).
            Liveness::Down if self.down_retires_link(pid) => {
                // A sid whose leave was deferred while its link still flowed
                // has left: the transport's end completes that departure,
                // through the deferred-leave reaper and the peer-left handler
                // (a transfer's partial parked for its resume, the rejoin
                // window), not through a retire and a redial.
                if self.digest.deferred_left.contains_key(pid) {
                    self.reap_deferred();
                    return;
                }
                // A sid that already left (`on_known_peer_left` marked its
                // link) is retired and not redialled: its signals are refused,
                // so a dial could only fall back to a build toward it.
                let departed = self.builds.departed.contains(pid);
                self.log.debug(&format!(
                    "heartbeat: link {pid} down; retiring it{}",
                    if departed { " (its sid left)" } else { " and redialling direct" }
                ));
                self.drop_link(pid, DropReason::VerdictDown);
                // A path probe in flight for the dropped link has nothing
                // left to serve; kept, it would hold the peer's pending and
                // the redial below would start nothing.
                if self.direct_pending.get(pid).is_some_and(|p| p.probe) {
                    let _ = self.take_direct_pending(pid);
                }
                if let Some(binding) = binding.filter(|_| !departed) {
                    self.redial_direct(pid, &binding).await;
                }
            }
            _ => {}
        }
    }

    /// Does a Down verdict retire `pid`'s link? Only when its transport has
    /// ended: nothing can cross it again. A peer that stopped answering on an
    /// open transport may be behind a slow path, and retiring the link there
    /// drops every session it carries for a rebuild over that same path; its
    /// replacement is built beside it, and a proven replacement or the
    /// transport ending removes it.
    pub(crate) fn down_retires_link(&self, pid: &str) -> bool {
        self.link_ended(pid)
    }

    /// What became of the device's new presence after `pid`'s sid left
    /// (`resilience::Successor`): another sid of the same device (its uid) in
    /// the roster that answers, one being dialled, or one the single
    /// reconnect attempt failed toward. Pure over the link table.
    pub(crate) fn session_successor(&self, pid: &str) -> crate::resilience::Successor {
        use crate::resilience::Successor;
        let Some(uid) = self.links.get(pid).and_then(|l| l.uid.clone()) else {
            return Successor::None;
        };
        let others: Vec<&String> = self
            .roster
            .iter()
            .filter(|(p, v)| p.as_str() != pid && v["uid"].as_str() == Some(uid.as_str()))
            .map(|(p, _)| p)
            .collect();
        if others.is_empty() {
            // A sid that went silent may be its device reconnecting from a
            // new address: its new presence is awaited, never taken as gone.
            return if self.builds.left_silent.contains(pid) { Successor::Awaited } else { Successor::None };
        }
        if others.iter().any(|o| self.link_answers(o)) {
            return Successor::Up;
        }
        let in_flight = |o: &str| {
            self.direct_pending.contains_key(o)
                || self.builds.builds.contains_key(o)
                || self.links.get(o).is_some_and(|l| l.transport.as_ref().is_some_and(|t| !t.is_dead()))
        };
        if others.iter().any(|o| in_flight(o) || !self.builds.reconnects_tried.contains(o.as_str())) {
            return Successor::Dialing;
        }
        Successor::Failed
    }

    /// End each CLI session `resilience::session_end` says has ended: its sid
    /// left signaling, it answers on no path, and the one reconnect attempt
    /// to the device's new presence failed or there was none. Makes that one
    /// attempt toward each new presence not yet tried. The end is the
    /// device's unreachability (`DropReason::PeerGone`), never a claim that
    /// its daemon is gone: a long network cut ends the same way.
    pub(crate) async fn end_departed_sessions(&mut self) {
        let links = &self.links;
        self.builds.left_sids.retain(|p| links.contains_key(p));
        let left_sids = &self.builds.left_sids;
        self.builds.left_silent.retain(|p| left_sids.contains(p));
        let left: Vec<String> = self.builds.left_sids.iter().cloned().collect();
        for pid in left {
            if self.live_link_kind(&pid) != Some(crate::resilience::LinkKind::Session) {
                continue;
            }
            let verdict = self.link_liveness(&pid);
            if verdict != Liveness::Unreachable {
                continue;
            }
            let successor = self.session_successor(&pid);
            if successor == crate::resilience::Successor::Dialing {
                self.reconnect_once(&pid).await;
                continue;
            }
            if crate::resilience::session_end(true, verdict, successor) {
                let name = self.links.get(&pid).map(|l| l.name.clone()).unwrap_or_default();
                self.log.say(&format!(
                    "the session to '{name}' ended: it left the server, answers on no path, and did not come back; the device is unreachable"
                ));
                self.builds.left_sids.remove(&pid);
                self.builds.left_silent.remove(&pid);
                self.drop_link(&pid, DropReason::PeerGone);
            }
        }
    }

    /// The one reconnect attempt toward each new presence of `pid`'s device
    /// not yet tried: a direct dial with the session's binding, the way the
    /// session was made (`redial_direct`: a pairing's secret, or a fleet
    /// member's rendezvous secret, which no pairing record holds).
    pub(crate) async fn reconnect_once(&mut self, pid: &str) {
        let Some(uid) = self.links.get(pid).and_then(|l| l.uid.clone()) else { return };
        let binding = self.links.get(pid).and_then(|l| l.expected_secret.clone());
        let untried: Vec<String> = self
            .roster
            .iter()
            .filter(|(p, v)| p.as_str() != pid && v["uid"].as_str() == Some(uid.as_str()))
            .map(|(p, _)| p.clone())
            .filter(|p| !self.builds.reconnects_tried.contains(p))
            .collect();
        for other in untried {
            self.builds.reconnects_tried.insert(other.clone());
            if let Some(binding) = binding.clone() {
                self.note_binding(&other, binding.clone());
                self.redial_direct(&other, &binding).await;
            }
        }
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
        if verdict.answering() && t.is_dead() {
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

    /// THE decision whether a link may take a new request (placement, and
    /// "a link reaches this device" for dedup): it answers now, or it is a
    /// durable peer session whose transport lives and whose verdict has not
    /// given it up. A durable session's Suspect or Unreachable is heartbeats
    /// late behind a queue, not evidence the session is gone (owner decision
    /// 1); the request's own wait ends on the verdict going Down. Who is
    /// online (`devices`) stays [`Self::link_answers`].
    pub fn link_takes_requests(&self, pid: &str) -> bool {
        if self.link_answers(pid) {
            return true;
        }
        let durable = self.links.get(pid).and_then(|l| l.transport.as_deref()).is_some_and(|t| t.durable_session());
        durable && !self.link_ended(pid) && self.link_liveness(pid).usable_for_continuity()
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
        self.links.get(pid).and_then(|l| l.transport.as_deref()).is_none_or(|t| Self::transport_severed(t))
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
mod verdict_redial_tests {
    use super::*;

    /// A browser's silent link is answered with a new link; a CLI peer's
    /// durable session never is, whatever its verdict (design 6.5).
    #[test]
    fn only_a_browser_link_is_redialled_for_its_verdict() {
        for v in [Liveness::Suspect, Liveness::Down] {
            assert!(verdict_redials(v, false), "{v:?} on a browser link");
        }
        for v in [Liveness::Suspect, Liveness::Unreachable, Liveness::Down, Liveness::Up { rtt_ms: 5 }, Liveness::Proving] {
            assert!(!verdict_redials(v, true), "{v:?} on a CLI session built a new link");
        }
    }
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
