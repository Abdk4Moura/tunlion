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
//!
//! Each read carries the sequence number it was queued with (`ReadSeq`), and
//! its result is applied only to the requests that queued it: a result that
//! names another read is dropped, and those requests keep waiting for their
//! own. Nothing is ever re-queued on a timer while a read can still come
//! back (the lane runs one job at a time, so a slow read is not a lost one):
//! a read whose job panicked comes back as `StoreDone::ReadLost`, and only
//! then are its requests taken into a new read.

use super::*;
use std::collections::VecDeque;

/// The sequence number of a read queued on the read lane. The lane runs its
/// jobs one at a time, in order, so a lower number is a read queued, and
/// applied, before a higher one.
pub(super) type ReadSeq = u64;

/// The loop's counter of read-lane reads (held events, warm-link control
/// requests, devices scans share it, so their order is the lane's).
#[derive(Default)]
pub(super) struct ReadSeqs(ReadSeq);

impl ReadSeqs {
    pub(super) fn next(&mut self) -> ReadSeq {
        self.0 += 1;
        self.0
    }
}

/// Past this many waiting events, the oldest known-peer announcement is
/// dropped for each new one.
const HELD_MAX: usize = 1024;

#[derive(Default)]
pub(super) struct HeldReads {
    waiting: VecDeque<Ev>,
    inflight: Option<(ReadSeq, Vec<Ev>)>,
    ready: VecDeque<(ReadSeq, Ev, Option<Arc<crate::conn::StoreView>>)>,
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
            .chain(self.ready.iter().map(|(_, e, _)| e))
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
    /// return its number (the caller queues it with that number). A read in
    /// flight is never replaced, however long it takes: only its own result
    /// (`read_done`) or its loss (`read_lost`) ends it.
    pub(super) fn start_read(&mut self, seqs: &mut ReadSeqs) -> Option<ReadSeq> {
        if self.inflight.is_some() || self.waiting.is_empty() {
            return None;
        }
        let seq = seqs.next();
        self.inflight = Some((seq, self.waiting.drain(..).collect()));
        Some(seq)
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

    /// Is read `seq` the one in flight?
    pub(super) fn inflight_is(&self, seq: ReadSeq) -> bool {
        self.inflight.as_ref().is_some_and(|(s, _)| *s == seq)
    }

    /// Read `seq` is applied: when it is the read in flight, its events are
    /// ready, in arrival order, and true. A result for any other read is
    /// dropped (false): it was not read for the events waiting now.
    pub(super) fn read_done(&mut self, seq: ReadSeq, view: Arc<crate::conn::StoreView>) -> bool {
        if self.inflight.as_ref().map(|(s, _)| *s) != Some(seq) {
            return false;
        }
        let Some((_, evs)) = self.inflight.take() else { return false };
        for e in evs {
            let v = needs_read(&e).then(|| view.clone());
            self.ready.push_back((seq, e, v));
        }
        true
    }

    /// Read `seq` will never come back (its job panicked): when it is the
    /// read in flight, its events wait again, first, for a new read.
    pub(super) fn read_lost(&mut self, seq: ReadSeq) -> bool {
        if self.inflight.as_ref().map(|(s, _)| *s) != Some(seq) {
            return false;
        }
        if let Some((_, evs)) = self.inflight.take() {
            for e in evs.into_iter().rev() {
                self.waiting.push_front(e);
            }
        }
        true
    }

    /// The oldest read whose events are not all handled yet (in flight, or
    /// back and waiting to be handled).
    pub(super) fn oldest_read(&self) -> Option<ReadSeq> {
        self.inflight.iter().map(|(s, _)| *s).chain(self.ready.iter().map(|(s, _, _)| *s)).min()
    }

    /// The next event to handle, with the read it is handled against (none
    /// for an event that only waited behind one).
    pub(super) fn next_ready(&mut self) -> Option<(Ev, Option<Arc<crate::conn::StoreView>>)> {
        self.ready.pop_front().map(|(_, e, v)| (e, v))
    }
}

/// Requests that wait for a store read made after they arrived and are then
/// served against it, with none of the event ordering `HeldReads` keeps (the
/// warm-link control requests). The same rules: one read in flight, never
/// replaced on a timer, a result applied only to the requests that queued it.
pub(super) struct ReadBatch<T> {
    waiting: Vec<T>,
    inflight: Option<(ReadSeq, Vec<T>)>,
    ready: VecDeque<(ReadSeq, T, Arc<crate::conn::StoreView>)>,
}

impl<T> Default for ReadBatch<T> {
    fn default() -> Self {
        Self { waiting: Vec::new(), inflight: None, ready: VecDeque::new() }
    }
}

impl<T> ReadBatch<T> {
    pub(super) fn push(&mut self, t: T) {
        self.waiting.push(t);
    }

    /// As `HeldReads::start_read`.
    pub(super) fn start_read(&mut self, seqs: &mut ReadSeqs) -> Option<ReadSeq> {
        if self.inflight.is_some() || self.waiting.is_empty() {
            return None;
        }
        let seq = seqs.next();
        self.inflight = Some((seq, std::mem::take(&mut self.waiting)));
        Some(seq)
    }

    /// As `HeldReads::read_done`.
    pub(super) fn read_done(&mut self, seq: ReadSeq, view: Arc<crate::conn::StoreView>) -> bool {
        if self.inflight.as_ref().map(|(s, _)| *s) != Some(seq) {
            return false;
        }
        let Some((_, reqs)) = self.inflight.take() else { return false };
        self.ready.extend(reqs.into_iter().map(|r| (seq, r, view.clone())));
        true
    }

    /// As `HeldReads::read_lost`.
    pub(super) fn read_lost(&mut self, seq: ReadSeq) -> bool {
        if self.inflight.as_ref().map(|(s, _)| *s) != Some(seq) {
            return false;
        }
        if let Some((_, reqs)) = self.inflight.take() {
            self.waiting.splice(0..0, reqs);
        }
        true
    }

    pub(super) fn oldest_read(&self) -> Option<ReadSeq> {
        self.inflight.iter().map(|(s, _)| *s).chain(self.ready.iter().map(|(s, _, _)| *s)).min()
    }

    pub(super) fn next_ready(&mut self) -> Option<(T, Arc<crate::conn::StoreView>)> {
        self.ready.pop_front().map(|(_, t, v)| (t, v))
    }
}

/// One read at a time, for something that is not a queue of requests (the
/// devices scan and the waiters it answers): started with a number, ended
/// only by the result or the loss that names that number.
pub(super) struct ReadSlot<T> {
    inflight: Option<(ReadSeq, T)>,
}

impl<T> Default for ReadSlot<T> {
    fn default() -> Self {
        Self { inflight: None }
    }
}

impl<T> ReadSlot<T> {
    pub(super) fn is_busy(&self) -> bool {
        self.inflight.is_some()
    }

    /// Start a read (none may be in flight): its number.
    pub(super) fn start(&mut self, seqs: &mut ReadSeqs, t: T) -> ReadSeq {
        debug_assert!(self.inflight.is_none(), "a read started over one in flight");
        let seq = seqs.next();
        self.inflight = Some((seq, t));
        seq
    }

    /// Read `seq` came back (or was lost): what it was started with, when it
    /// is the read in flight. `None` for any other read: its result is
    /// dropped, and the read in flight still waits for its own.
    pub(super) fn take_for(&mut self, seq: ReadSeq) -> Option<T> {
        if self.inflight.as_ref().map(|(s, _)| *s) != Some(seq) {
            return None;
        }
        self.inflight.take().map(|(_, t)| t)
    }
}

/// Answers that wait for the requests read before them to be decided. A
/// `revocation-sync` is answered by the devices scan read after it, and its
/// answer means the store is applied: so it waits until every held event and
/// warm-link request whose read was queued before that scan has been handled
/// (each was decided on a read from before the write the answer reports).
pub(super) struct AfterReads<T> {
    pending: Vec<(ReadSeq, T)>,
}

impl<T> Default for AfterReads<T> {
    fn default() -> Self {
        Self { pending: Vec::new() }
    }
}

impl<T> AfterReads<T> {
    /// Hold `t` until no read before `seq` has anything left to handle.
    pub(super) fn defer(&mut self, seq: ReadSeq, t: T) {
        self.pending.push((seq, t));
    }

    /// The answers free to go, given the oldest read with something left to
    /// handle (`None`: nothing is left).
    pub(super) fn release(&mut self, oldest: Option<ReadSeq>) -> Vec<T> {
        let free = |seq: ReadSeq| oldest.is_none_or(|o| o > seq);
        let (go, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending).into_iter().partition(|(s, _)| free(*s));
        self.pending = keep;
        go.into_iter().map(|(_, t)| t).collect()
    }
}
