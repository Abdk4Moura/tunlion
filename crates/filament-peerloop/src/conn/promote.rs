use super::direct::DirectReadyCheck;
use super::{
    Conn, DROP_CLOSE_GRACE, DirectAdoption, DirectAuth, DirectIntent, DropReason, PendingSource,
};
use crate::handoff::{self, HandoffTransport};
use crate::sim_rt::SimHashMap;
use filament_transport::clock::Instant;
use filament_transport::direct;
use filament_transport::net::{self, Ev, Transport};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

/// What a promotion leaves behind: the serving WebRTC link, always.
///
/// A promotion used to have two outcomes. `Replaced` tore the authenticated
/// WebRTC link down and waited for direct QUIC to bring a successor (Option A),
/// so the transfer could not start until QUIC was up, 1.35 to 1.5 s after
/// `authenticated` on every cross-network code transfer, and a lost race meant
/// rebuilding WebRTC from scratch. `Retained` was the case where direct was off.
///
/// Promotion is now make-before-break (see `handoff`): the WebRTC link keeps
/// serving, the transfer starts on it, and a direct link that wins its race
/// takes over at a frame boundary through an explicit round trip. So the link
/// is retained and must be announced, which is what this token is for. The one
/// exception is a peer that does not advertise `handoff` (an older CLI, which
/// tears its own side down at confirm): against it the promotion still
/// replaces the link, exactly as before, and reports `Replaced`.
///
/// The `#[must_use]` is the point, and so is taking this by value in
/// `rearm_channel_ready`: it keeps re-announcement unreachable from a `Normal`
/// or `Probe` start_direct, whose winners adopt or verify on their own. A
/// promotion's winner never clobbers the serving link (it is routed to the
/// handoff as a standby), so announcing the retained link is always right.
/// Same argument that made `DirectIntent` an enum rather than two bools.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use = "a promotion RETAINS the serving link and leaves its transport \
              unannounced, and nothing else will announce it. Pass this to \
              `rearm_channel_ready`, or explain in a comment why this command \
              does not need the retained link announced."]
pub enum Promotion {
    /// Only against a peer that does not run make-before-break (an older
    /// CLI): the link was torn down at confirm, as that peer does on its own
    /// side, and the direct link will announce itself.
    Replaced,
    Retained,
}

/// Which end of a make-before-break promotion this is. The end that sends the
/// data leads, because only it can stop its frames at a boundary.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PromoteRole {
    /// Sends the file: asks the peer to move once its own direct link is up.
    Lead,
    /// Receives it: moves when asked, and only then.
    Follow,
}

/// One post-PAKE promotion in progress. Exists from `start_direct_promote`
/// until the direct link is adopted, the race is lost, or the link goes away.
pub struct PromoteState {
    pub role: PromoteRole,
    /// The direct transport, once our race won (authenticated QUIC). Held
    /// beside the serving link, which it does not touch, until the handoff.
    pub(super) standby: Option<(Arc<dyn Transport>, &'static str)>,
    /// Lead: the wrapper around the serving transport whose frame gate is the
    /// boundary.
    pub(super) gate: Option<Arc<HandoffTransport>>,
    /// Lead: resolves the barrier with the peer's answer.
    pub(super) answer: Option<oneshot::Sender<Option<Arc<dyn Transport>>>>,
    /// Follow: the peer asked before our own race finished.
    pub(super) asked: bool,
    /// The handoff completed; the next `adopt_direct` for this peer retires
    /// the serving WebRTC link and installs the direct one in its place.
    pub(super) handed: bool,
    /// Authorization token of the held direct standby.
    pub(super) attempt: Option<net::AttemptId>,
    /// Immutable authorization snapshot copied from the pending that armed it.
    pub(super) auth: Option<DirectAuth>,
}

impl PromoteState {
    pub(super) fn new(role: PromoteRole) -> Self {
        PromoteState {
            role,
            standby: None,
            gate: None,
            answer: None,
            asked: false,
            handed: false,
            attempt: None,
            auth: None,
        }
    }

    pub(super) fn has_standby(&self) -> bool {
        self.standby.is_some()
    }
}

/// How long a retired WebRTC link keeps delivering what the peer queued on it
/// before the handoff, before it is closed.
const RETIRE_GRACE: Duration = DROP_CLOSE_GRACE;

/// Active post-PAKE make-before-break promotions owned by `Conn`.
#[derive(Default)]
pub struct PromotionController {
    /// Post-PAKE promotions in progress (make-before-break; see `handoff`),
    /// keyed by peer sid. Each pairs with an ephemeral `direct_pending` entry
    /// that must survive beside the serving link until the handoff resolves.
    pub(super) entries: SimHashMap<String, PromoteState>,
}

impl PromotionController {
    pub(super) fn is_handed(&self, pid: &str) -> bool {
        self.entries.get(pid).is_some_and(|s| s.handed)
    }

    pub(super) fn unhanded_attempt(&self, pid: &str) -> Option<net::AttemptId> {
        if self.is_handed(pid) {
            None
        } else {
            self.entries.get(pid).and_then(|s| s.attempt)
        }
    }

    pub(super) fn close_standbys(&self) -> usize {
        let mut n = 0;
        for (t, _) in self.entries.values().filter_map(|p| p.standby.as_ref()) {
            t.force_close();
            n += 1;
        }
        n
    }
}

impl Conn {
    /// Post-PAKE promotion, make-before-break. Dials direct QUIC with the
    /// ceremony secret while the authenticated WebRTC link keeps serving: the
    /// caller announces the retained link (`rearm_channel_ready`) and the
    /// transfer starts on it at once. When the race wins, the direct link is
    /// held as a standby and the two ends move to it at a frame boundary (see
    /// `handoff`); a race that never wins leaves WebRTC serving with nothing to
    /// rebuild. `role` says which end this is: the sender leads the handoff.
    ///
    /// This used to tear the WebRTC link down here ("Option A") and make the
    /// transfer wait for QUIC, 1.35 to 1.5 s after `authenticated` on every
    /// cross-network code transfer (and a full WebRTC rebuild when QUIC lost).
    pub async fn start_direct_promote(
        &mut self,
        pid: &str,
        name: &str,
        secret: &str,
        role: PromoteRole,
        peer_handoff: bool,
    ) -> Promotion {
        self.start_direct_inner(pid, name, secret, DirectIntent::Promote)
            .await;
        // An armed promotion is exactly an ephemeral pending: every early return
        // in start_direct_inner (direct off, browser peer, bind failure) leaves
        // none, and then there is nothing to hand off and nothing to track.
        let armed = self.direct_pending.get(pid).is_some_and(|p| p.ephemeral);
        if armed && !peer_handoff {
            // The peer is an older CLI (no `handoff` in its ceremony): it tears
            // its own WebRTC link down at confirm and adopts direct QUIC the
            // moment its race wins, and it would never answer `path-promote`.
            // Keeping our side of a link it is closing, or gating frames on an
            // answer it cannot give, only adds a stall. So do exactly what it
            // does: replace the link now (the pending is registered, so the
            // fallback reaper still has an attempt to expire).
            self.retire_link(pid, DropReason::PeerGone);
            return Promotion::Replaced;
        }
        if armed {
            self.abandon_promotion(pid);
            let pending = self.direct_pending.get(pid);
            let attempt = pending.map(|pending| pending.attempt);
            let auth = pending.map(|pending| pending.auth.clone());
            let mut state = PromoteState::new(role);
            state.attempt = attempt;
            state.auth = auth;
            self.promote.entries.insert(pid.to_string(), state);
            self.gate_for_promotion(pid);
        }
        Promotion::Retained
    }

    /// Lead end: put the frame gate around the serving WebRTC transport, so a
    /// transfer that starts on it can be moved at a boundary. Idempotent; a
    /// no-op until the link has a transport (the channel may open after the
    /// ceremony; `mark_ready` calls this again when it does).
    pub(super) fn gate_for_promotion(&mut self, pid: &str) {
        let Some(st) = self.promote.entries.get_mut(pid) else {
            return;
        };
        if st.role != PromoteRole::Lead || st.handed {
            return;
        }
        let Some(l) = self.links.get_mut(pid) else {
            return;
        };
        if l.direct {
            return;
        }
        let Some(t) = l.transport.clone() else {
            return;
        };
        if handoff::as_handoff(&t).is_some() {
            return; // already gated
        }
        let gate = HandoffTransport::wrap(t);
        let wrapped: Arc<dyn Transport> = gate.clone();
        l.transport = Some(wrapped);
        st.gate = Some(gate);
    }

    /// Forget a promotion: release a barrier still waiting on the peer onto the
    /// serving path, and close a standby nothing will adopt.
    pub(super) fn abandon_promotion(&mut self, pid: &str) {
        if let Some(st) = self.promote.entries.remove(pid) {
            if let Some(answer) = st.answer {
                let _ = answer.send(None);
            }
            if let Some((t, _)) = st.standby {
                t.force_close();
            }
            if let Some(attempt) = st.attempt {
                self.sources.pending_sources
                    .retain(|_, pending| !(pending.pid == pid && pending.attempt == Some(attempt)));
            }
        }
    }


    // --- POST-PAKE PROMOTION: the make-before-break handoff (see `handoff`) ---

    /// A post-PAKE promotion's direct race won (`Ev::DirectPromoteReady`):
    /// validate the winner against the promotion that armed it and hand it to
    /// the make-before-break handoff as a standby. It never touches `links`:
    /// the serving WebRTC link keeps serving until the handoff resolves.
    pub fn stash_promote_standby(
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
        // Validate its ownership BEFORE inserting a pending source or
        // consuming pending state.
        {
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
        }
    }


    /// Our promotion race won: an authenticated direct link is up beside the
    /// serving WebRTC link, which keeps carrying the transfer. The lead end
    /// asks the peer to move now; a follower that was already asked moves now.
    /// With nothing serving (the WebRTC link died while the race ran) there is
    /// nothing to hand off from, and the direct link is adopted at once, as the
    /// promotion always did.
    pub(super) fn on_promote_standby(&mut self, pid: &str, t: Arc<dyn Transport>, route: &'static str) {
        let serving = self
            .links
            .get(pid)
            .and_then(|l| l.transport.as_ref())
            .is_some_and(|tr| !tr.is_dead());
        if !serving || !self.promote.entries.contains_key(pid) {
            self.promote_adopt_now(pid, t, route);
            return;
        }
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
                return; // duplicate held standby
            }
            t.force_close();
            return;
        }
        let Some(expected) = expected else {
            t.force_close();
            return;
        };
        match self.check_direct_ready(pid, &t, expected, auth.as_ref(), held.as_ref()) {
            DirectReadyCheck::Duplicate => return,
            DirectReadyCheck::Reject => {
                t.force_close();
                return;
            }
            DirectReadyCheck::Accept { .. } => {}
        }
        let Some(st) = self.promote.entries.get_mut(pid) else {
            t.force_close();
            return;
        };
        if st.handed {
            return;
        }
        st.attempt = Some(expected);
        st.standby = Some((t, route));
        let role = st.role;
        let asked = st.asked;
        self.log.debug(&format!(
            "tunlion: PROMOTE-STANDBY peer={pid} route={route}: direct link up beside the serving link"
        ));
        match role {
            PromoteRole::Lead => self.begin_handoff(pid),
            PromoteRole::Follow if asked => self.follow_moves(pid),
            PromoteRole::Follow => {}
        }
    }

    /// Adopt a promotion's direct link with nothing to hand off from. It goes to
    /// the loop as a plain `DirectReady`, whose arm adopts it exactly as before
    /// make-before-break. The entry stays (`handed`) until that adoption so the
    /// ephemeral pending it needs cannot be reaped in between: adopting with no
    /// pending would be born trusted.
    pub(super) fn promote_adopt_now(&mut self, pid: &str, t: Arc<dyn Transport>, route: &'static str) {
        let expected = self
            .promote.entries
            .get(pid)
            .and_then(|state| state.attempt)
            .or_else(|| self.direct_pending.get(pid).map(|pending| pending.attempt));
        let Some(expected) = expected else {
            t.force_close();
            return;
        };
        let auth = self
            .promote.entries
            .get(pid)
            .and_then(|s| s.auth.clone())
            .or_else(|| self.direct_pending.get(pid).map(|p| p.auth.clone()));
        let held = self
            .promote.entries
            .get(pid)
            .and_then(|s| s.standby.as_ref().map(|(held, _)| held.clone()));
        match self.check_direct_ready(pid, &t, expected, auth.as_ref(), held.as_ref()) {
            DirectReadyCheck::Duplicate => return,
            DirectReadyCheck::Reject => {
                self.log.debug(&format!(
                    "tunlion: PROMOTE-REFUSED peer={pid}: standby failed validation"
                ));
                t.force_close();
                return;
            }
            DirectReadyCheck::Accept { .. } => {}
        }
        if self
            .direct_pending
            .get(pid)
            .is_some_and(|pending| pending.attempt != expected)
        {
            t.force_close();
            return;
        }
        let attempt = expected;
        let role = self
            .promote.entries
            .get(pid)
            .map(|s| s.role)
            .unwrap_or(PromoteRole::Follow);
        if let Some(st) = self.promote.entries.remove(pid) {
            if let Some(answer) = st.answer {
                let _ = answer.send(None);
            }
            if let Some((held, _)) = st.standby {
                if !Arc::ptr_eq(&held, &t) {
                    held.force_close();
                }
            }
        }
        let mut st = PromoteState::new(role);
        st.handed = true;
        st.attempt = Some(attempt);
        st.auth = auth;
        self.promote.entries.insert(pid.to_string(), st);
        self.log.debug(&format!(
            "tunlion: PROMOTE-ADOPT peer={pid} route={route}: no serving link to hand off from"
        ));
        let _ = self.tx.send(Ev::DirectReady(pid.to_string(), t, route));
    }

    /// Lead end: close the frame gate and ask the peer to move. Runs off the
    /// event loop; the loop's only part is delivering the answer
    /// (`on_promote_control`). A transfer that does not ride the gate (its
    /// channel was re-announced with a raw transport) cannot be stopped at a
    /// boundary, so then the promotion stays on WebRTC instead.
    pub(super) fn begin_handoff(&mut self, pid: &str) {
        let serving = self.links.get(pid).and_then(|l| l.transport.clone());
        let gate = self
            .promote.entries
            .get(pid)
            .and_then(|st| st.gate.clone())
            .filter(|g| {
                serving
                    .as_ref()
                    .and_then(handoff::as_handoff)
                    .is_some_and(|h| std::ptr::eq(h, g.as_ref()))
            });
        let Some(gate) = gate else {
            self.promotion_stays(pid, "the serving transport is not gated");
            if let Some(s) = serving {
                // The follower may already hold a standby; it must not move.
                tokio::spawn(async move {
                    let msg = handoff::message(handoff::PATH_STAY);
                    let _ = tokio::time::timeout(Duration::from_secs(2), s.send_control(&msg)).await;
                });
            }
            return;
        };
        let (answer, rx) = oneshot::channel();
        if let Some(st) = self.promote.entries.get_mut(pid) {
            st.answer = Some(answer);
        }
        let log = self.log.clone();
        let who = pid.to_string();
        // Longer than the follower's own race can run, so it has always answered
        // (moved or declined) before this gives up and withdraws the ask. The
        // hole-punch races inside that budget (`direct_ladder_budget`).
        let backstop = super::direct::direct_ladder_budget() + Duration::from_secs(2);
        tokio::spawn(async move {
            let ask = handoff::message(handoff::PATH_PROMOTE);
            let stay = handoff::message(handoff::PATH_STAY);
            let outcome = gate.hand_off(&ask, &stay, rx, backstop).await;
            log.debug(&format!("tunlion: PROMOTE-HANDOFF peer={who} outcome={outcome:?}"));
        });
    }

    /// Follow end: asked to move with our direct link up. Answer on the serving
    /// channel, then hand the direct link to the loop's `DirectReady` arm; its
    /// `adopt_direct` retires the WebRTC link (still read for `RETIRE_GRACE`,
    /// so nothing the lead queued on it is lost) and installs the direct one in
    /// the same step, so the peer is never without a link.
    pub(super) fn follow_moves(&mut self, pid: &str) {
        let serving = self.links.get(pid).and_then(|l| l.transport.clone());
        let Some(st) = self.promote.entries.get_mut(pid) else {
            return;
        };
        let Some((t, route)) = st.standby.clone() else {
            return;
        };
        let Some(attempt) = t.attempt_id() else {
            t.force_close();
            return;
        };
        if t.source_id().is_none() || st.attempt != Some(attempt) {
            t.force_close();
            return;
        }
        if self.links.get(pid).is_some_and(|link| {
            link.attempt == Some(attempt)
                && link
                    .transport
                    .as_ref()
                    .is_some_and(|live| Arc::ptr_eq(live, &t))
        }) {
            return; // duplicate of the already-active link
        }
        st.handed = true;
        if let Some(s) = serving {
            tokio::spawn(async move {
                let msg = handoff::message(handoff::PATH_PROMOTED);
                let _ = tokio::time::timeout(Duration::from_secs(2), s.send_control(&msg)).await;
            });
        }
        self.log.debug(&format!(
            "tunlion: PROMOTED peer={pid} route={route}: moving to the direct link at the lead's boundary"
        ));
        let _ = self.tx.send(Ev::DirectReady(pid.to_string(), t, route));
    }

    /// Lead end: the peer moved. Open the gate onto the direct link (frames
    /// resume there from the next chunk), then retire the WebRTC link and
    /// install the direct one, exactly as the promotion's adoption always built
    /// it. Nothing is re-offered: what was offered on WebRTC is answered on
    /// whichever path the peer is using.
    pub(super) fn lead_moves(&mut self, pid: &str) {
        let Some(st) = self.promote.entries.get_mut(pid) else {
            return;
        };
        if st.handed || st.gate.as_ref().is_none_or(|g| !g.asked()) {
            return; // not an answer to anything we asked
        }
        let Some((t, route)) = st.standby.clone() else {
            return;
        };
        let Some(attempt) = t.attempt_id() else {
            t.force_close();
            return;
        };
        if t.source_id().is_none() || st.attempt != Some(attempt) {
            t.force_close();
            return;
        }
        if self.links.get(pid).is_some_and(|link| {
            link.attempt == Some(attempt)
                && link
                    .transport
                    .as_ref()
                    .is_some_and(|live| Arc::ptr_eq(live, &t))
        }) {
            return; // duplicate of the already-active link
        }
        match st.answer.take() {
            Some(answer) if !answer.is_closed() => {
                let _ = answer.send(Some(t.clone()));
            }
            _ => {
                // Our barrier already gave up (the answer crossed our
                // `path-stay`), but the peer has moved and will close the old
                // path, so follow it rather than strand the transfer there.
                if let Some(g) = &st.gate {
                    g.force_switch(t.clone());
                }
            }
        }
        st.handed = true;
        let verdict = self.adopt_direct(pid, t.clone(), route);
        let tkey = match verdict {
            DirectAdoption::Adopted { tkey, .. } => tkey,
            _ => return,
        };
        if let Some(k) = tkey {
            self.spawn_direct_workers(pid, &t, k);
        }
        self.log.debug(&format!(
            "tunlion: PROMOTED peer={pid} route={route}: the transfer moved to the direct link at a frame boundary"
        ));
        // A handoff REPLACES the serving link's source, so the re-armed
        // ChannelReady queued at PAKE confirm is rejected by the exact-source
        // gate (the `begin_handoff` ask and the offer cross the same boundary).
        // Re-announce the link just installed, exactly as the relay->direct
        // upgrade does: without it a sender whose offer was dropped in that
        // window has no second chance ("Nothing is re-offered" below), and the
        // receiver waits forever for a first byte after "authenticated,
        // sending". The handler offers only the transfers still unfinished.
        let _ = self.tx.send(Ev::sourced_channel_ready(pid.to_string(), t));
    }

    /// The promotion ends with the WebRTC link still serving.
    pub(super) fn promotion_stays(&mut self, pid: &str, why: &str) {
        self.abandon_promotion(pid);
        let _ = self.take_direct_pending(pid);
        self.log.debug(&format!(
            "tunlion: PROMOTE-STAY peer={pid} ({why}): the WebRTC link keeps serving"
        ));
    }

    /// Take the serving WebRTC link out of `links` without cutting off what it
    /// is still delivering: the peer may have queued messages on it before it
    /// moved, so its channel keeps being read for `RETIRE_GRACE`, then closes.
    /// The active slot stays with the peer; the caller installs the successor.
    pub(super) fn retire_serving_link(&mut self, pid: &str) {
        let peer = self.links.get_mut(pid).and_then(|l| {
            // On the lead end this is the handoff gate, which now forwards to
            // the direct link: closing it with the link would close that.
            l.transport = None;
            l.peer.take()
        });
        let was_active = self.is_active(pid);
        self.retire_link(pid, DropReason::ReplacementProven);
        if was_active {
            self.active = Some(pid.to_string());
        }
        if let Some(p) = peer {
            tokio::spawn(async move {
                tokio::time::sleep(RETIRE_GRACE).await;
                p.mark_closed();
                p.close().await;
            });
        }
    }

    /// The handoff's control messages (`handoff::PATH_*`). Returns true when
    /// `v` was one of them, so the loop does not dispatch it further.
    pub async fn on_promote_control(&mut self, pid: &str, v: &Value) -> bool {
        let Some(kind) = v["type"].as_str() else {
            return false;
        };
        let role = self.promote.entries.get(pid).map(|s| s.role);
        match kind {
            handoff::PATH_PROMOTE => {
                if role == Some(PromoteRole::Follow) {
                    let Some(st) = self.promote.entries.get_mut(pid) else {
                        return true;
                    };
                    if st.handed {
                        return true;
                    }
                    if st.has_standby() {
                        self.follow_moves(pid);
                    } else {
                        // Our race is still running; answer when it resolves
                        // (moved on a win, declined at its deadline).
                        st.asked = true;
                    }
                } else if let Some(t) = self.transport_of(pid) {
                    // No promotion's direct link is coming at this end.
                    let msg = handoff::message(handoff::PATH_DECLINED);
                    let _ = tokio::time::timeout(Duration::from_secs(2), t.send_control(&msg)).await;
                }
            }
            handoff::PATH_PROMOTED => {
                if role == Some(PromoteRole::Lead) {
                    self.lead_moves(pid);
                }
            }
            handoff::PATH_DECLINED => {
                if role == Some(PromoteRole::Lead)
                    && !self.promote.entries.get(pid).is_some_and(|s| s.handed)
                {
                    self.promotion_stays(pid, "the peer has no direct link");
                }
            }
            handoff::PATH_STAY => {
                if role == Some(PromoteRole::Follow)
                    && !self.promote.entries.get(pid).is_some_and(|s| s.handed)
                {
                    self.promotion_stays(pid, "the lead withdrew the handoff");
                }
            }
            _ => return false,
        }
        true
    }

    /// Per tick: settle promotions whose race did not end in a handoff. A won
    /// race whose serving link has since died is adopted directly; one whose
    /// lead barrier gave up stays; a race past its deadline with no winner
    /// leaves WebRTC serving (a follower that was asked says so), with no
    /// rebuild because nothing was torn down.
    pub(super) fn settle_promotions(&mut self, now: Instant) {
        let pids: Vec<String> = self.promote.entries.keys().cloned().collect();
        for pid in pids {
            let serving = self
                .links
                .get(&pid)
                .and_then(|l| l.transport.as_ref())
                .is_some_and(|t| !t.is_dead());
            let Some(st) = self.promote.entries.get(&pid) else {
                continue;
            };
            if st.handed {
                continue; // its adoption is already queued
            }
            if let Some((t, route)) = st.standby.clone() {
                if !serving {
                    self.promote_adopt_now(&pid, t, route);
                } else if st.answer.as_ref().is_some_and(|a| a.is_closed()) {
                    self.promotion_stays(&pid, "the peer never answered the handoff");
                }
                continue;
            }
            let expired = self
                .direct_pending
                .get(&pid)
                .is_none_or(|p| now >= p.deadline);
            if !expired {
                continue;
            }
            if serving {
                let decline = (st.role == PromoteRole::Follow && st.asked)
                    .then(|| self.transport_of(&pid))
                    .flatten();
                self.promotion_stays(&pid, "no direct path in budget");
                if let Some(t) = decline {
                    tokio::spawn(async move {
                        let msg = handoff::message(handoff::PATH_DECLINED);
                        let _ = tokio::time::timeout(Duration::from_secs(2), t.send_control(&msg)).await;
                    });
                }
            } else {
                // No live link: the pending's own expiry rebuilds WebRTC, as
                // it always has. Only the promotion's bookkeeping goes.
                self.abandon_promotion(&pid);
            }
        }
    }

}
