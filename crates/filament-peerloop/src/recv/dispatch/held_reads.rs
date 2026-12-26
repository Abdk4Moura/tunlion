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
//! arrived. One exception, decided in one place (`waits_behind`): a data
//! frame of a link (a session's bytes: a keystroke, an exec's output) waits
//! only behind its peer's held LINK events. Its meaning does not depend on a
//! read of the store, and a peer's announcement or signaling held for a read
//! opens and orders no session, so a shell's keystrokes never wait for the
//! disk behind a re-announcement. Behind a held link event (a file offer, a
//! new link, a frame held before it) it waits as before, so a session's
//! bytes still follow what opened it. A link event is held before it is staged, and staged when it is
//! handed back, so the source checks run against the links as they are then.
//!
//! Each read carries the sequence number it was queued with (`ReadSeq`), and
//! its result is applied only to the requests that queued it: a result that
//! names another read is dropped, and those requests keep waiting for their
//! own. Nothing is ever re-queued on a timer while a read can still come
//! back (the lane runs one job at a time, so a slow read is not a lost one):
//! a read whose job panicked comes back as `StoreDone::ReadLost`, and only
//! then are its requests taken into a new read.
//!
//! A read that panics every time must not spin the loop: after a loss the
//! next read of that kind waits out a backoff (`LossLadder`: 100 ms,
//! doubling, at most 30 s), reset by the next read of that kind that comes
//! back. Its waiters keep waiting meanwhile; nothing is ever served without
//! a read of its own.
//!
//! A read that never comes back at all stalls everything behind it, so the
//! lane's running job is watched (`LaneWatch`): past `LANE_STUCK` it is
//! reported (the log, and `read_lane` in the `cap-status` reply), never
//! replaced or applied to anything. And a peer's events held behind a read
//! are bounded (`PEER_HELD_MAX`, `PEER_HELD_BYTES`): past that, its held
//! events are dropped and its link with them (`take_overflowed`), so no
//! event of it is ever handled out of order or against another read.
//!
//! A held event is handled against its read only when staging hands back
//! that very event. A link whose source is replaying swaps an arrival
//! behind its oldest buffered event (`Conn::stage_event_swapped`): the
//! event handed back then is another one, and is handled without the read;
//! the held event, re-delivered later by its replay, reads the live store
//! (a read made after it arrived, like any inline one).

use super::*;
use std::collections::VecDeque;

/// The first wait after a lost read, doubled for each further loss in a row.
pub(super) const LOSS_BASE: Duration = Duration::from_millis(100);
/// The longest wait after lost reads.
pub(super) const LOSS_CAP: Duration = Duration::from_secs(30);

/// One kind of read's consecutive losses (its job panicked): when the next
/// read of that kind may be queued. Pure; the loop passes the clock.
#[derive(Default, Debug)]
pub(super) struct LossLadder {
    lost: u32,
    retry_at: Option<Instant>,
    why: Option<String>,
}

impl LossLadder {
    /// The wait after `n` losses in a row (n >= 1).
    pub(super) fn delay(n: u32) -> Duration {
        let shift = n.saturating_sub(1).min(20);
        LOSS_BASE.saturating_mul(1u32 << shift).min(LOSS_CAP)
    }

    /// A read of this kind was lost (`why`: its panic). The next waits out
    /// the backoff. Returns the line to log when the wait grew (each step up
    /// the ladder, the cap included, once), `None` once at the cap.
    pub(super) fn lost(&mut self, now: Instant, kind: &str, why: &str) -> Option<String> {
        let before = (self.lost > 0).then(|| Self::delay(self.lost));
        self.lost = self.lost.saturating_add(1);
        let wait = Self::delay(self.lost);
        self.retry_at = Some(now + wait);
        self.why = Some(why.to_string());
        (before != Some(wait)).then(|| {
            format!(
                "tunlion: a {kind} store read failed ({why}); {} in a row, the next waits {} ms",
                self.lost,
                wait.as_millis()
            )
        })
    }

    /// A read of this kind came back. Returns the line to log when it ends a
    /// run of losses.
    pub(super) fn ok(&mut self, kind: &str) -> Option<String> {
        let n = std::mem::take(&mut self.lost);
        self.retry_at = None;
        self.why = None;
        (n > 0).then(|| format!("tunlion: a {kind} store read came back after {n} failed"))
    }

    /// May a read of this kind be queued now?
    pub(super) fn may_start(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|t| now >= t)
    }

    pub(super) fn json(&self) -> Value {
        json!({ "lost": self.lost, "last_error": self.why })
    }
}

/// The ladders of the four kinds of read.
#[derive(Default, Debug)]
pub(super) struct ReadLosses {
    pub(super) held: LossLadder,
    pub(super) ctl: LossLadder,
    pub(super) scan: LossLadder,
    pub(super) warm: LossLadder,
}

impl ReadLosses {
    fn all(&self) -> [&LossLadder; 4] {
        [&self.held, &self.ctl, &self.scan, &self.warm]
    }

    /// Does a read wait out a backoff (so the loop should tick soon)?
    pub(super) fn backing_off(&self, now: Instant) -> bool {
        self.all().iter().any(|l| !l.may_start(now))
    }
}

/// A read-lane job running longer than this is reported stuck.
pub(super) const LANE_STUCK: Duration = Duration::from_secs(30);

/// Watches the read lane's running job. It only reports: a stuck read is
/// never replaced, re-queued or applied to anything (only its own result or
/// loss ends it).
#[derive(Default, Debug)]
pub(super) struct LaneWatch {
    stuck: Option<&'static str>,
}

impl LaneWatch {
    /// The job running now (its label and how long it has run), if any, and
    /// how many events are held. Returns the line to log on a change: newly
    /// stuck, or no longer.
    pub(super) fn observe(&mut self, running: Option<(&'static str, Duration)>, held: usize) -> Option<String> {
        match (running.filter(|(_, age)| *age >= LANE_STUCK), self.stuck) {
            (Some((label, age)), None) => {
                self.stuck = Some(label);
                Some(format!(
                    "tunlion: a {label} store read has run {}s and has not come back; {held} held events, warm-link requests, the devices scan and the warm-hold tick wait behind it",
                    age.as_secs()
                ))
            }
            (None, Some(label)) => {
                self.stuck = None;
                Some(format!("tunlion: the stuck {label} store read is over"))
            }
            _ => None,
        }
    }

    pub(super) fn is_stuck(&self) -> bool {
        self.stuck.is_some()
    }
}

/// Watches a write lane's running job (the priority lane). Like
/// [`LaneWatch`], it only reports: past `LANE_STUCK` the job is named once,
/// and again when it is over; nothing is replaced or re-queued.
#[derive(Default, Debug)]
pub(super) struct WriteLaneWatch {
    stuck: Option<&'static str>,
}

impl WriteLaneWatch {
    /// The `lane`'s running job (its label and age), if any. `waits` says what
    /// waits behind it. Returns the line to log on a change.
    pub(super) fn observe(&mut self, lane: &str, waits: &str, running: Option<(&'static str, Duration)>) -> Option<String> {
        match (running.filter(|(_, age)| *age >= LANE_STUCK), self.stuck) {
            (Some((label, age)), None) => {
                self.stuck = Some(label);
                Some(format!(
                    "tunlion: a {label} job on the {lane} lane has run {}s and has not come back; {waits} wait behind it",
                    age.as_secs()
                ))
            }
            (None, Some(label)) => {
                self.stuck = None;
                Some(format!("tunlion: the stuck {label} job on the {lane} lane is over"))
            }
            _ => None,
        }
    }

    /// The lane as `cap-status` reports it: `stuck` while its running job is
    /// past `LANE_STUCK`, else `ok`. Pure.
    pub(super) fn health(&self, running: Option<(&'static str, Duration)>) -> Value {
        let stuck = self.stuck.is_some() || running.is_some_and(|(_, age)| age >= LANE_STUCK);
        json!({
            "state": if stuck { "stuck" } else { "ok" },
            "job": running.map(|(label, _)| label),
            "for_secs": running.map(|(_, age)| age.as_secs()),
        })
    }
}

/// The read lane as `cap-status` reports it (`read_lane`): `stuck` while its
/// running job is past `LANE_STUCK`, `failing` while a kind of read is lost
/// in a row, else `ok`. Pure.
pub(super) fn lane_health(
    watch: &LaneWatch,
    running: Option<(&'static str, Duration)>,
    losses: &ReadLosses,
    held: usize,
) -> Value {
    let failing = losses.all().iter().any(|l| l.lost > 0);
    let stuck = watch.is_stuck() || running.is_some_and(|(_, age)| age >= LANE_STUCK);
    let state = if stuck {
        "stuck"
    } else if failing {
        "failing"
    } else {
        "ok"
    };
    json!({
        "state": state,
        "job": running.map(|(label, _)| label),
        "for_secs": running.map(|(_, age)| age.as_secs()),
        "held": held,
        "lost": {
            "held": losses.held.json(),
            "ctl": losses.ctl.json(),
            "scan": losses.scan.json(),
            "warm": losses.warm.json(),
        },
    })
}

/// A peer may have this many events held behind a read...
pub(super) const PEER_HELD_MAX: usize = 8192;
/// ...and this many bytes of them (chunks, control frames).
pub(super) const PEER_HELD_BYTES: usize = 64 * 1024 * 1024;

/// What a held event weighs against its peer's byte bound.
fn held_weight(ev: &Ev) -> usize {
    match ev {
        Ev::Sourced { inner, .. } => held_weight(inner),
        Ev::Chunk(_, _, _, bytes) => bytes.len().max(1),
        Ev::Control(_, v) | Ev::LocalControl(_, v) | Ev::Signal(v) => v.to_string().len().max(1),
        _ => 1,
    }
}

/// The sequence number of a read queued on the read lane. The lane runs its
/// jobs one at a time, in order, so a lower number is a read queued, and
/// applied, before a higher one.
pub(super) type ReadSeq = u64;

/// The loop's counter of read-lane reads (held events, warm-link control
/// requests, devices scans and warm-hold ticks share it, so their order is
/// the lane's).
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
    /// Per peer: how many of its events wait (in `waiting`) and their bytes.
    backlog: HashMap<String, (usize, usize)>,
    /// Peers whose backlog ran over, their held events dropped: the loop
    /// drops their links (`take_overflowed`).
    overflowed: Vec<String>,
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

/// A data frame of a link: a session's bytes (a keystroke, an exec's
/// output), as a link delivers it (`Sourced`) or untagged.
pub(super) fn is_link_data(ev: &Ev) -> bool {
    match ev {
        Ev::Sourced { inner, .. } => matches!(inner.as_ref(), Ev::Chunk(..)),
        Ev::Chunk(..) => true,
        _ => false,
    }
}

/// Whether `later`, an event about the same peer as `held`, waits behind it.
/// The one decision of which events a held read gates beside its own: every
/// later event of the peer waits (its order is kept), except a link's data
/// frame behind an event that is not a link's (an announcement, signaling,
/// a digest's re-adoption). Those open no session and order none of its
/// bytes; the frame's meaning does not depend on the read.
pub(super) fn waits_behind(held: &Ev, later: &Ev) -> bool {
    if !is_link_data(later) {
        return true;
    }
    !matches!(
        held,
        Ev::KnownPeer(_) | Ev::KnownPeerLeft(_) | Ev::PeerLeft(_) | Ev::PeerJoined(_) | Ev::Signal(_) | Ev::Synced(_)
    )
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
    fn tally(&mut self, ev: &Ev, add: bool) {
        let Some(pid) = signal_pid(ev) else { return };
        let w = held_weight(ev);
        if add {
            let e = self.backlog.entry(pid.to_string()).or_default();
            e.0 += 1;
            e.1 = e.1.saturating_add(w);
        } else if let Some(e) = self.backlog.get_mut(pid) {
            e.0 = e.0.saturating_sub(1);
            e.1 = e.1.saturating_sub(w);
            if e.0 == 0 {
                self.backlog.remove(pid);
            }
        }
    }

    fn retally(&mut self) {
        self.backlog.clear();
        let evs = std::mem::take(&mut self.waiting);
        for e in &evs {
            self.tally(e, true);
        }
        self.waiting = evs;
    }

    /// How many events wait for a read, in all.
    pub(super) fn len(&self) -> usize {
        self.waiting.len() + self.inflight.as_ref().map_or(0, |(_, evs)| evs.len()) + self.ready.len()
    }

    /// Peers whose held backlog ran over its bound since last asked: their
    /// held events were dropped, and the loop drops their links.
    pub(super) fn take_overflowed(&mut self) -> Vec<String> {
        std::mem::take(&mut self.overflowed)
    }

    /// Every event held now: waiting, in a read, or ready to hand back.
    fn held(&self) -> impl Iterator<Item = &Ev> {
        self.waiting
            .iter()
            .chain(self.inflight.iter().flat_map(|(_, evs)| evs.iter()))
            .chain(self.ready.iter().map(|(_, e, _)| e))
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
        let behind = signal_pid(&ev).is_some_and(|p| self.held().any(|h| mentions(h, p) && waits_behind(h, &ev)));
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
                    if let Some(old) = self.waiting.remove(last) {
                        self.tally(&old, false);
                    }
                }
            }
        }
        // Bounded: past HELD_MAX the oldest known-peer announcement goes (the
        // server announces again on its next sync); any other event is kept.
        if self.waiting.len() >= HELD_MAX {
            if let Some(i) = self.waiting.iter().position(|e| matches!(e, Ev::KnownPeer(_))) {
                if let Some(old) = self.waiting.remove(i) {
                    self.tally(&old, false);
                }
            }
        }
        let pid = signal_pid(&ev).map(str::to_string);
        self.tally(&ev, true);
        self.waiting.push_back(ev);
        // Bounded per peer too. Every later event of a peer waits behind its
        // first held one, so behind a read that does not come back they pile
        // up without end. Past the bound the peer loses all its waiting
        // events and its link (the loop drops it, `take_overflowed`): dropping
        // only some would hand the rest over with a gap, and the dropped link
        // makes the peer start over on a new one. A digest's re-adoption
        // names several peers and is kept (its dials are checked when it is
        // handled); what is in flight or ready is bounded by the read.
        if let Some(pid) = pid {
            let over = self.backlog.get(&pid).is_some_and(|(n, b)| *n > PEER_HELD_MAX || *b > PEER_HELD_BYTES);
            if over {
                self.waiting.retain(|e| signal_pid(e) != Some(pid.as_str()));
                self.backlog.remove(&pid);
                if !self.overflowed.contains(&pid) {
                    self.overflowed.push(pid);
                }
            }
        }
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
        self.backlog.clear();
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
            self.retally();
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
/// devices scan and the waiters it answers, the warm-hold tick): started
/// with a number, ended only by the result or the loss that names that
/// number.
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

    /// The number of the read in flight, if any.
    pub(super) fn inflight_seq(&self) -> Option<ReadSeq> {
        self.inflight.as_ref().map(|(s, _)| *s)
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
