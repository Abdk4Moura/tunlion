use crate::link_manager::liveness::{carries, writable};
use super::Conn;
use crate::host::Tone;
use crate::link_manager::liveness::Liveness;
use crate::sim_rt::{SimHashMap, SimHashSet};
use filament_transport::clock::Instant;
use filament_transport::net::Ev;
use serde_json::{Value, json};
use filament_transport::net::Transport;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A link absent from a channel/room digest is retired only after its transport
/// has been quiet this long. Presence is best-effort and a signaling reconnect
/// gives the peer a new sid, so the old sid vanishes from the digest while its
/// data channel is still the one carrying a shell. The grace is for the
/// transport shapes where "quiet" can still mean a peer that is there (a relay
/// path between keepalives) or where no transport exists yet.
///
/// It is NOT the bound for a DIRECT link. Direct QUIC has no `heard_ms` and its
/// `idle_ms` includes our own writes, but `is_alive`/`is_dead` are the
/// transport's own verdict (7 s keepalive, 21 s idle timeout). An idle shell is
/// a healthy direct link, so it is kept for as long as the connection is alive;
/// the grace must not retire it 30 s after a signaling reconnect. When QUIC
/// reports the connection dead/closed, retirement is immediate. That path is
/// transport-bounded, not grace-bounded.
///
/// `Conn::digest_link_active` is the decision: direct -> transport liveness;
/// relay/DataChannel -> peer-originated `heard_ms`; anything else -> idle.
pub(super) const DIGEST_ABSENT_IDLE_GRACE: Duration = Duration::from_secs(30);

/// Which signaling surface owns a link, and therefore which digest may judge
/// its absence. A channel-introduced link is room-independent: only
/// `channel_peers` speaks about it. A room-sourced link is the converse.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DigestSurface {
    Channel,
    Room,
}

/// Digest reconciliation and deferred-departure tracking owned by `Conn`.
#[derive(Default)]
pub struct DigestTracker {
    /// #28 (deferred drop): sids that got a peer-left while their data channel
    /// was still FLOWING. The signaling socket left the room, but the WebRTC
    /// link is independent and may be a cosmetic reconnect mid-transfer. We do
    /// NOT drop immediately (that kills a live transfer) and do NOT drop never
    /// (a hard-killed peer reads flowing for a beat and would strand the
    /// sender). Instead we stash the original peer-left payload here and
    /// re-check on every main-loop tick: once the link goes idle past the
    /// flowing threshold (or its channel is dead), we re-inject the stored
    /// peer-left so the normal handler runs verbatim, now dropping it. A live
    /// reconnect never goes idle (the transfer completes on it), so its entry
    /// is reaped harmlessly once done. Cleared in drop_link so a supersede of a
    /// deferred sid can't leave a stale blocker.
    pub(super) deferred_left: SimHashMap<String, Value>,
    /// Digest reconcile deferral: sid -> when its live transport was first seen
    /// absent from a digest while it could not yet be called departed. A
    /// signaling reconnect gives the peer a fresh sid, so the old sid disappears
    /// from `channel_peers` while its direct link still serves a shell; dropping
    /// it there is the PR512 tear-down. A live direct link is deferred for as
    /// long as QUIC says the connection is alive; a relay link while it still
    /// hears the peer, then for `DIGEST_ABSENT_IDLE_GRACE` after that stops.
    /// Cleared when the sid reappears, when the link is dropped, and on a fresh
    /// signaling sid. Not used by `on_peer_left`, which keeps its own payload
    /// (`deferred_left`) because a peer-left is a real roster departure.
    pub(super) digest_deferred: SimHashMap<String, Instant>,
    /// Per-surface digest hysteresis, kept with `digest_deferred` so a link is
    /// always judged by the digest that OWNS it. A channel-introduced link must
    /// never be ticked by the room surface (and vice versa): the other surface
    /// is legitimately missing it, and clearing its clock there turned the
    /// bounded deferral into an eternal one. Values are consecutive misses.
    pub(super) channel_digest_absent: SimHashMap<String, u8>,
    pub(super) room_digest_absent: SimHashMap<String, u8>,
    /// Roster sids absent from consecutive channel/room digests, for the
    /// two-tick hysteresis in `prune_roster_absent`.
    pub(super) roster_absent: SimHashMap<String, u8>,
    /// Peer IDs whose exhausted stall ladder deliberately gave up. Contact
    /// clears these; digest reconciliation skips them.
    pub(super) suppressed_digest_adoptions: SimHashSet<String>,
    /// When each sid in `suppressed_digest_adoptions` was retired by the
    /// ladder or the link cap (`Conn::retire_sid`), and how many times it was
    /// retired before (the window doubles, `conn::retired_sid_ttl`).
    pub(super) retired_at: SimHashMap<String, (Instant, u32)>,
    /// Sids whose retiring link had been live (not still Connecting): only
    /// those are healed on `MEMBER_HEAL_BOUND`; a sid that never answered
    /// keeps its full retirement window.
    pub(super) retired_from_live: SimHashSet<String>,
    /// How many times each sid's link ended while its device was not a
    /// member (`Conn::retire_sid_unadmitted`). Kept apart from `retired_at`:
    /// a sid's signal lifts its retirement (`note_sid_contact`), and a
    /// stranger's offers must not also wipe the count of its refusals.
    pub(super) unadmitted_ends: SimHashMap<String, u32>,
    /// Sids whose latest fleet-hello was held as "not a member"
    /// (`Conn::note_fleet_hello`).
    pub(super) hello_not_member: SimHashSet<String>,
}

impl DigestTracker {
    pub(super) fn clear_peer(&mut self, pid: &str) {
        self.deferred_left.remove(pid);
        self.digest_deferred.remove(pid);
        self.channel_digest_absent.remove(pid);
        self.room_digest_absent.remove(pid);
    }

    pub(super) fn clear_surfaces(&mut self) {
        self.digest_deferred.clear();
        self.channel_digest_absent.clear();
        self.room_digest_absent.clear();
    }

    pub(super) fn clear_surface_absent(&mut self, surface: DigestSurface, pid: &str) {
        match surface {
            DigestSurface::Channel => {
                self.channel_digest_absent.remove(pid);
            }
            DigestSurface::Room => {
                self.room_digest_absent.remove(pid);
            }
        }
    }

    pub(super) fn is_deferred_left(&self, pid: &str) -> bool {
        self.deferred_left.contains_key(pid)
    }
}

impl Conn {
    pub fn is_deferred_left(&self, pid: &str) -> bool {
        self.digest.is_deferred_left(pid)
    }

    pub fn clear_digest_absent(&mut self, surface: DigestSurface, pid: &str) {
        self.digest.clear_surface_absent(surface, pid);
    }

    /// Digest reconcile for the ROSTER (links have their own reapers): a sid
    /// absent from two consecutive digests, with no live link, is forgotten.
    /// A channel-introduced entry (it carries `channel`) is judged against the
    /// channel digest, anything else against the room digest. The backstop for
    /// a `known-peer-left` that never arrived. Returns the sids forgotten.
    pub fn prune_roster_absent(
        &mut self,
        channel_present: &HashSet<String>,
        room_present: &HashSet<String>,
    ) -> Vec<String> {
        let mut gone = Vec::new();
        let pids: Vec<String> = self.roster.keys().cloned().collect();
        for pid in pids {
            let via_channel = self.roster[&pid]["channel"].as_str().is_some();
            let present = if via_channel {
                channel_present.contains(&pid)
            } else {
                room_present.contains(&pid)
            };
            // Present, or reached over a link that carries traffic. An attempt
            // in flight is neither: a retry ladder that is mid-attempt at every
            // digest used to reset this count each time, so the entry of a
            // departed sid outlived it and warm-hold kept dialling it.
            if present || self.link_liveness(&pid).answering() {
                self.digest.roster_absent.remove(&pid);
                continue;
            }
            let count = self.digest.roster_absent.entry(pid.clone()).or_insert(0);
            *count += 1;
            if *count >= 2 {
                gone.push(pid);
            }
        }
        for pid in &gone {
            self.roster.remove(pid);
            self.direct.webrtc_only.remove(pid);
            self.digest.roster_absent.remove(pid);
            if self.links.contains_key(pid) {
                self.builds.departed.insert(pid.clone());
            }
            self.log.debug(&format!("roster: forgot {pid} (absent from two digests)"));
        }
        let roster = &self.roster;
        self.digest.roster_absent.retain(|pid, _| roster.contains_key(pid));
        // The ladder's per-sid facts outlive no link: keep them bounded.
        let links = &self.links;
        let pending = &self.direct_pending;
        self.builds.departed.retain(|pid| links.contains_key(pid));
        self.builds.no_offer_once.retain(|pid| links.contains_key(pid));
        self.builds
            .detour_attempts
            .retain(|pid, _| links.contains_key(pid) || pending.contains_key(pid));
        self.builds
            .sdp_heard
            .retain(|pid| links.contains_key(pid) || roster.contains_key(pid));
        gone
    }

    /// #28: re-check every deferred peer-left. Called on every main-loop tick
    /// (idempotent, cheap). A deferred sid is discharged when its transport
    /// is DEAD (or gone), when the link manager's verdict is Down, or when
    /// the link is no longer flowing: flow-idle alone at the old 3s threshold
    /// never discharges while gathering, because an ICE restart's gathering
    /// stalls frames for seconds on a live pc and the old reap tore such
    /// transfers down mid-restart (C9). The Down verdict bounds the
    /// blackhole case (peer vanished with no close, transport never dies)
    /// instead of leaking the deferral forever. We then re-inject the
    /// ORIGINAL peer-left payload (flagged force) so the normal handler
    /// runs verbatim, same
    /// loop-side flush/messaging/rejoin behaviour as a non-deferred leave, with
    /// the link now correctly dropped. A sid that vanished from `links` (e.g. a
    /// supersede dropped it; drop_link already cleared its entry, but belt-and-
    /// braces) is forgotten silently. A still-flowing sid is left to keep
    /// flowing, the reconnect case, where the transfer completes on the live
    /// channel and the all-done exit reaps it.
    pub fn reap_deferred(&mut self) {
        if self.digest.deferred_left.is_empty() {
            return;
        }
        let ready: Vec<(String, Value)> = self
            .digest
            .deferred_left
            .iter()
            .filter(|(sid, _)| {
                !self.links.contains_key(*sid)
                    || self.transport_of(sid).is_none_or(|t| {
                        // Gathering dominates: a restarting pc keeps its
                        // deferral whatever its flow/dead flags say, until
                        // gathering ends (then dead/idle discharges apply).
                        !t.is_gathering()
                            && (!carries(&t)
                                || self.link_liveness(sid) == Liveness::Down
                                || !self.link_flowing(sid))
                    })
            })
            .map(|(sid, v)| (sid.clone(), v.clone()))
            .collect();
        for (sid, mut payload) in ready {
            self.digest.deferred_left.remove(&sid);
            if !self.links.contains_key(&sid) {
                continue; // link already gone (superseded); nothing to drop
            }
            // Force the drop this time (the transport is dead).
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("__fil_force_drop".into(), Value::Bool(true));
            }
            let name = self
                .link(&sid)
                .map(|l| l.name.clone())
                .unwrap_or_else(|| "peer".into());
            // DEBUG, resilience internal (deferred-leave reap).
            self.log.debug(&format!(
                "{name} transport dead after deferred leave, dropping now"
            ));
            // Re-inject so the loop's own peer-left branch handles partials,
            // messaging and the rejoin window exactly as a fresh leave would.
            let _ = self.tx.send(Ev::PeerLeft(payload));
        }
    }

    /// Digest reconcile decision for ONE link on the surface that owns it.
    ///
    /// The digest describes SIGNALING presence, but the data channel is
    /// independent. A signaling reconnect gives the peer a new sid, so the old
    /// sid legitimately drops out of `channel_peers` while the direct link is
    /// still the one carrying a shell. `on_peer_left` already defers that case
    /// (`deferred_left` + `reap_deferred`); digest reconcile did not, and tore
    /// those links down (PR512, `cli/src/recv_cmd.rs` reconcile loop).
    ///
    /// Hysteresis and deferral stay on `surface`: a link is offered to exactly
    /// one digest. Presence there (or a fresh signaling sid) clears both its
    /// miss count and its clock; absence counts two consecutive misses, then
    /// defers while the link is alive and active (see
    /// `digest_absent_retirable_at`). Returns true when the caller may retire
    /// the link now.
    pub fn digest_note(
        &mut self,
        pid: &str,
        surface: DigestSurface,
        present: bool,
        fresh: bool,
    ) -> bool {
        self.digest_note_at(pid, surface, present, fresh, Instant::now())
    }

    pub(super) fn digest_note_at(
        &mut self,
        pid: &str,
        surface: DigestSurface,
        present: bool,
        fresh: bool,
        now: Instant,
    ) -> bool {
        let candidate = {
            let counts = match surface {
                DigestSurface::Channel => &mut self.digest.channel_digest_absent,
                DigestSurface::Room => &mut self.digest.room_digest_absent,
            };
            if present || fresh {
                counts.remove(pid);
                false
            } else {
                let count = counts.entry(pid.to_string()).or_insert(0);
                *count += 1;
                *count >= 2
            }
        };
        if present || fresh {
            // Only the owning surface may clear this link's clock.
            self.digest.digest_deferred.remove(pid);
            return false;
        }
        candidate && self.digest_absent_retirable_at(pid, now)
    }

    /// May the caller retire a link that missed two digests? Dead/closed
    /// transport: yes, at once. A live DIRECT link: no, for as long as its QUIC
    /// connection is alive (an idle shell is not a departed peer; the transport
    /// idle/dead verdict is the bound). A live relay: no while it is still
    /// hearing the peer, then `DIGEST_ABSENT_IDLE_GRACE` from when that stopped.
    /// A transport-less/peer-only link still gets the bounded grace.
    ///
    /// `has_live_transport` deliberately counts an in-progress WebRTC peer
    /// (#246) even before a transport exists, so a dead primary beside a still
    /// live peer model gets this bounded grace rather than an immediate drop.
    /// That is a delay, not an exemption: the grace still runs.
    pub fn digest_absent_retirable(&mut self, pid: &str) -> bool {
        self.digest_absent_retirable_at(pid, Instant::now())
    }

    pub(super) fn digest_absent_retirable_at(&mut self, pid: &str, now: Instant) -> bool {
        if !self.has_live_transport(pid) {
            self.digest.digest_deferred.remove(pid);
            return true;
        }
        // A direct link whose QUIC connection has closed is gone NOW, even if
        // the transport's `dead` flag has not latched yet. `has_live_transport`
        // asks the weaker `!is_dead()`; for a direct primary it is the stricter
        // `is_alive()` that says whether the shell can still be served. Without
        // this, a closed-but-not-yet-dead QUIC link would sit out the 30 s grace.
        if self.links.get(pid).is_some_and(|l| {
            l.direct && l.transport.as_ref().is_some_and(|t| !writable(t))
        }) {
            self.digest.digest_deferred.remove(pid);
            return true;
        }
        // Transport-bounded, never grace-bounded: an alive direct link
        // survives digest absence regardless of its heartbeat verdict
        // (unproven, a missed ack sample, or a feature set without the
        // heartbeat lanes). Retirement waits for the transport itself to
        // report closed, handled above.
        if self.links.get(pid).is_some_and(|l| {
            l.direct && l.transport.as_ref().is_some_and(|t| writable(t))
        }) {
            self.digest.digest_deferred.insert(pid.to_string(), now);
            return false;
        }
        if self.digest_link_active(pid) {
            // A live transport outranks a missing presence entry. Refresh the
            // clock so the grace starts if/when the link really goes quiet.
            self.digest.digest_deferred.insert(pid.to_string(), now);
            return false;
        }
        let first = *self.digest.digest_deferred.entry(pid.to_string()).or_insert(now);
        if now.saturating_duration_since(first) >= DIGEST_ABSENT_IDLE_GRACE {
            self.digest.digest_deferred.remove(pid);
            return true;
        }
        false
    }

    /// Is the PEER demonstrably active on this link right now? The manager
    /// verdict only: identity proven and heartbeat answering. This is
    /// intentionally not `link_flowing` (which backs supersede/peer-left
    /// and must keep its byte-movement meaning).
    pub(super) fn digest_link_active(&self, pid: &str) -> bool {
        // The one verdict: a link is active for roster purposes only while
        // its identity is proven and its heartbeat is answering.
        self.link_liveness(pid).answering()
    }

    /// The sid is present again in a digest: nothing is deferred for it. The
    /// next absence starts a fresh grace window.
    pub fn digest_present(&mut self, pid: &str) {
        self.digest.digest_deferred.remove(pid);
    }

    /// A fresh signaling sid invalidates the previous digest window. The peer is
    /// re-subscribing on its own new sid at the same time, so an absence window
    /// that started before the reconnect (or the first digest after it) must not
    /// carry over and retire a link that never stopped flowing.
    pub fn reset_digest_reconcile(&mut self) {
        self.digest.clear_surfaces();
    }

    /// #28 exit reconciliation: true when every remaining link is one we're only
    /// holding open for its deferred-drop reap (vacuously true with no links). A
    /// link in `deferred_left` is a peer whose signaling already left; once all
    /// transfers are complete it protects nothing, so it must not delay exit by
    /// the full deferral window.
    ///
    /// `digest_deferred` is deliberately NOT counted here. Unlike a peer-left,
    /// a digest miss can be a presence gap while the peer is still active on the
    /// data channel; a one-shot receiver that already completed a file must not
    /// exit out from under a sender that may offer another. The bounded grace
    /// and the normal quiet/Mode-B exits retire it.
    pub fn only_deferred_links(&self) -> bool {
        self.links
            .keys()
            .all(|k| self.digest.deferred_left.contains_key(k))
    }
}
