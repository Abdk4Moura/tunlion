//! Events whose store reads run off the loop.
//!
//! A known device appearing (`Ev::KnownPeer`) and a channel digest's
//! re-adoption are dials on a held pair secret, and dialing on a held secret
//! is admitting it: each checked the device store as it is NOW (the prune,
//! then the binding checks `Conn` makes while it dials and adopts), inline.
//! Under a slow disk that held the loop (O11, `handler/KnownPeer` 750 ms and
//! more under a 250 ms store read).
//!
//! Such an event now waits here. A read of the store is queued on the
//! StoreLane AFTER it arrived (the prune of the held pairs and a
//! `conn::StoreView`); the pass that applies the read prunes `devices` and
//! hands the event back, and the loop handles it with `Conn::store_view` set
//! to that read. So the decision is the one an inline read made after the
//! event arrived would have made, and never one made on a read from before
//! it: an event that arrives while a read is in flight waits for the next.
//! The StoreLane applies reads in order, and the loop state the event meets
//! (`devices`, `revoked_secrets`) already holds every read applied before.
//!
//! Every later event about a peer that has an event waiting here (its
//! signaling, and its links' events: a dial it made meanwhile, their frames)
//! waits behind it, so a peer's events are still handled in the order they
//! arrived. A link event is held before it is staged, and staged when it is
//! handed back, so the source checks run against the links as they are then.

use super::*;
use std::collections::VecDeque;

/// A read in flight that has not come back after this long (its lane job
/// panicked) is queued again.
const HELD_READ_STALE: Duration = Duration::from_secs(60);

/// Past this many waiting events, the oldest known-peer announcement is
/// dropped for each new one.
const HELD_MAX: usize = 1024;

#[derive(Default)]
pub(super) struct HeldReads {
    waiting: VecDeque<Ev>,
    inflight: Option<(Instant, Vec<Ev>)>,
    ready: VecDeque<(Ev, Option<Arc<crate::conn::StoreView>>)>,
}

/// Does `ev` itself need the store read (it dials or adopts on a held
/// secret)? Only such an event is handled against the read; an event that
/// only waited behind one reads the store as it always did, so a handler
/// that writes the store and reads it back sees its own write.
fn needs_read(ev: &Ev) -> bool {
    match ev {
        Ev::KnownPeer(_) | Ev::DirectReady(..) => true,
        Ev::Synced(v) => v.get(DIGEST_ADOPT).is_some(),
        _ => is_file_offer(ev),
    }
}

/// A file offer from a link (before staging, so still `Sourced`): its
/// transfer gate decides on the store (held_reads.rs, `ReadSnapshot`).
fn is_file_offer(ev: &Ev) -> bool {
    match ev {
        Ev::Sourced { inner, .. } => {
            matches!(inner.as_ref(), Ev::Control(_, v) if v["type"].as_str() == Some("file-offer"))
        }
        _ => false,
    }
}

/// The key of a loop-made `Ev::Synced` carrying a digest's re-adoption (the
/// channel peers to dial), handed back by `next_ready`. A digest from the
/// server is never handed back, so it can never be taken for one.
pub(super) const DIGEST_ADOPT: &str = "__digest_adopt";

/// The peer an event is about: a signaling event's sid, or the pid a link
/// event names (the same id: links are keyed by the peer's sid).
fn signal_pid(ev: &Ev) -> Option<&str> {
    match ev {
        Ev::KnownPeer(v) | Ev::KnownPeerLeft(v) | Ev::PeerLeft(v) | Ev::PeerJoined(v) => v["id"].as_str(),
        Ev::Signal(v) => v["from"].as_str(),
        Ev::ChannelReady(pid, ..)
        | Ev::DirectReady(pid, ..)
        | Ev::DirectUpgradeReady(pid, ..)
        | Ev::DirectWorkersReady(pid, ..)
        | Ev::ReplayDeparture(pid, ..)
        | Ev::Control(pid, _)
        | Ev::Sourced { pid, .. }
        | Ev::LocalControl(pid, _)
        | Ev::LocalPcState(pid, _)
        | Ev::Chunk(pid, ..)
        | Ev::PcState(pid, _)
        | Ev::MaybeComplete(pid, _)
        | Ev::Stuck(pid, _)
        | Ev::TransferStalled(pid, _)
        | Ev::GraceExpired(pid, _)
        | Ev::RetryLink(pid, _)
        | Ev::DropLink(pid) => Some(pid.as_str()),
        _ => None,
    }
}

/// Is `ev` (held) about `pid`? A digest's re-adoption is about each peer it
/// would dial.
fn mentions(ev: &Ev, pid: &str) -> bool {
    match ev {
        Ev::Synced(v) => v[DIGEST_ADOPT]
            .as_array()
            .is_some_and(|peers| peers.iter().any(|p| p["id"].as_str() == Some(pid))),
        _ => signal_pid(ev) == Some(pid),
    }
}

impl HeldReads {
    fn holds_pid(&self, pid: &str) -> bool {
        self.waiting
            .iter()
            .chain(self.inflight.iter().flat_map(|(_, evs)| evs.iter()))
            .chain(self.ready.iter().map(|(e, _)| e))
            .any(|e| mentions(e, pid))
    }

    /// Hold `ev` until a store read queued after it is applied, when it needs
    /// one (`needs_read`) or a peer's earlier event is held; otherwise hand
    /// it back to be handled now. An event handed back by `next_ready` is
    /// never held again.
    pub(super) fn intercept(&mut self, ev: Ev, from_ready: bool) -> Option<Ev> {
        if from_ready {
            return Some(ev);
        }
        // A digest from the server is never held for its own sake.
        let needs = matches!(ev, Ev::KnownPeer(_) | Ev::DirectReady(..)) || is_file_offer(&ev);
        let behind = signal_pid(&ev).is_some_and(|p| self.holds_pid(p));
        if !(needs || behind) {
            return Some(ev);
        }
        self.push(ev);
        None
    }

    /// Queue work that needs a store read and is not an event (a digest's
    /// re-adoption, carried as a loop-made `Ev::Synced`).
    pub(super) fn push(&mut self, ev: Ev) {
        // A peer re-announced on the same channel with nothing of its own in
        // between: the newer announcement subsumes the older. (One sid is
        // announced once per channel it is on, a pair channel and the fleet
        // channel say; those are different events and both stay.)
        if let Ev::KnownPeer(v) = &ev {
            let pid = v["id"].as_str();
            if let Some(last) = self.waiting.iter().rposition(|e| signal_pid(e) == pid) {
                if matches!(&self.waiting[last], Ev::KnownPeer(old) if old["channel"] == v["channel"]) {
                    self.waiting.remove(last);
                }
            }
        }
        // Bounded: past HELD_MAX the oldest known-peer announcement goes (the
        // server announces again on its next sync); any other event is kept.
        if self.waiting.len() >= HELD_MAX {
            if let Some(i) = self.waiting.iter().position(|e| matches!(e, Ev::KnownPeer(_))) {
                self.waiting.remove(i);
            }
        }
        self.waiting.push_back(ev);
    }

    /// When no read is in flight and events wait: take them into a read and
    /// return true (the caller queues it). A read that never came back is
    /// retried with its events first.
    pub(super) fn start_read(&mut self) -> bool {
        if self.inflight.as_ref().is_some_and(|(at, _)| at.elapsed() >= HELD_READ_STALE) {
            if let Some((_, evs)) = self.inflight.take() {
                for e in evs.into_iter().rev() {
                    self.waiting.push_front(e);
                }
            }
        }
        if self.inflight.is_some() || self.waiting.is_empty() {
            return false;
        }
        self.inflight = Some((Instant::now(), self.waiting.drain(..).collect()));
        true
    }

    /// Does the read in flight hand back a file offer (so it must read the
    /// store files too)?
    pub(super) fn inflight_offers(&self) -> bool {
        self.inflight.as_ref().is_some_and(|(_, evs)| evs.iter().any(is_file_offer))
    }

    /// Does the read in flight hand back an event that adopts a link (so it
    /// must read identity facts too)?
    pub(super) fn inflight_adopts(&self) -> bool {
        self.inflight
            .as_ref()
            .is_some_and(|(_, evs)| evs.iter().any(|e| matches!(e, Ev::DirectReady(..))))
    }

    /// The read is applied: its events are ready, in arrival order.
    pub(super) fn read_done(&mut self, view: Arc<crate::conn::StoreView>) {
        if let Some((_, evs)) = self.inflight.take() {
            for e in evs {
                let v = needs_read(&e).then(|| view.clone());
                self.ready.push_back((e, v));
            }
        }
    }

    /// The next event to handle, with the read it is handled against (none
    /// for an event that only waited behind one).
    pub(super) fn next_ready(&mut self) -> Option<(Ev, Option<Arc<crate::conn::StoreView>>)> {
        self.ready.pop_front()
    }
}
