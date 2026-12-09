//! The local book of owner asks: this device's own asks (`mine`) and the asks
//! it received as a phone (`to_me`), with their replies, in
//! `<config>/access/owner-asks.json`. Local only: never gossiped, never read
//! by any access decision. Everything here is bounded: an ask leaves the book
//! once it is past its lifetime plus [`SKEW`], and the history keeps 30 days.
//!
//! The rules on the book are pure functions over [`Book`] (tested without a
//! disk); [`update`] applies one under the book's lock.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tunlion_objects::{DeviceKey, Hash};

use super::{ASK_TTL, FLOOD_WINDOW, MAX_OPEN_PER_PHONE, MAX_SHOWN_PER_WINDOW, SKEW};
use crate::access_store::AccessLock;

/// A flood row counts at most this many arrivals (the line says the count).
pub const FLOOD_ROW_MAX: usize = 999;

/// History rows are kept this long.
pub const HISTORY_SECS: u64 = 30 * 24 * 3600;
/// And at most this many.
pub const HISTORY_MAX: usize = 500;

fn ttl() -> u64 {
    ASK_TTL as u64
}
fn skew() -> u64 {
    SKEW as u64
}

/// Where this device's own ask stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MineState {
    Open,
    Withdrawn,
    Declined,
    Expired,
    Published,
}

/// What a receiver said back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyKind {
    Seen,
    Approve,
    Decline,
}

/// One reply held by the asker, already checked by the link layer: an
/// approval verified and on the exact object, a decline signed by the
/// replying device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    /// The replying device, 64 hex.
    pub from: String,
    pub at: u64,
    pub kind: ReplyKind,
    /// The approval: an encoded signed object (hex), or for lockdown off the
    /// approval frame's JSON as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
    /// The phone's own word for why it declined: display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mine {
    /// The ask's hash, 64 hex.
    pub id: String,
    /// The encoded signed ask, hex.
    pub ask: String,
    pub started: u64,
    pub expires_at: u64,
    /// The receivers it was sent to, 64 hex each.
    pub receivers: Vec<String>,
    /// The receivers a push reached lately (the daemon's word), 64 hex each.
    #[serde(default)]
    pub reached: Vec<String>,
    pub state: MineState,
    #[serde(default)]
    pub replies: Vec<Reply>,
    /// The signed withdraw (hex), once withdrawn, so the daemon can tell the phones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdraw: Option<String>,
}

/// Where an ask this phone received stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToMeState {
    Open,
    Replaced,
    Withdrawn,
    Expired,
    Accepted,
    Declined,
    /// Accepted, but the asker stopped waiting before it got the approval:
    /// the approval was deleted.
    AcceptedUndelivered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToMe {
    pub id: String,
    pub ask: String,
    /// The asking device, 64 hex: the link peer it came from, and its signer.
    pub asker: String,
    /// This device's clock when the ask first arrived.
    pub received: u64,
    #[serde(default)]
    pub shown: bool,
    /// When the card was first on screen, UTC milliseconds.
    #[serde(default)]
    pub shown_at_ms: u64,
    pub state: ToMeState,
    /// The reply frame still to deliver to the asker, until it acks or the
    /// ask closes. Holds the approval only until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbox: Option<serde_json::Value>,
    /// The asker acknowledged the reply.
    #[serde(default)]
    pub delivered: bool,
    /// The card's title, kept for the history row.
    #[serde(default)]
    pub title: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub title: String,
    /// `accepted`, `declined`, `expired`, `withdrawn`, or `not_shown:<reason>`.
    pub outcome: String,
    pub at: u64,
}

/// Asks this phone counted as a flood from one asker, for the collapsed row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flood {
    pub asker: String,
    /// When each ask from it arrived, within the window.
    pub arrivals: Vec<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    #[serde(default)]
    pub mine: Vec<Mine>,
    #[serde(default)]
    pub to_me: Vec<ToMe>,
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
    #[serde(default)]
    pub floods: Vec<Flood>,
    /// Moves on every change, for a cheap "anything new" poll.
    #[serde(default)]
    pub generation: u64,
    /// The sibling devices the daemon had a link to (64 hex), and when.
    #[serde(default)]
    pub linked: Vec<String>,
    #[serde(default)]
    pub linked_at: u64,
    /// The phone's UTC offset as its app last asked for the cards: the card,
    /// its notification and its fingerprint prompt render with this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset_minutes: Option<i32>,
}

/// What a phone did with an ask that arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// A new card.
    Card,
    /// Already held: a re-push, or one already answered (ASK-ONCE).
    Duplicate,
    /// Beyond the per-asker bound: counted in the flood row, no card.
    RateLimited,
    /// Beyond the per-phone bound.
    Full,
}

/// UTC milliseconds now.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// A pick within this long of a card replacing another from the same asker
/// is refused: it may have been meant for the card it replaced.
pub const REPLACED_GRACE_MS: u64 = 2_000;

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

impl Book {
    /// The devices the daemon had a link to lately; none when it has not
    /// said so for a minute (no daemon runs, or it stopped).
    pub fn linked_now(&self, now: u64) -> Vec<String> {
        if now.saturating_sub(self.linked_at) > 60 {
            return Vec::new();
        }
        self.linked.clone()
    }

    /// Close what time closed, and drop what is past its lifetime plus SKEW.
    pub fn tick(&mut self, now: u64) {
        let mut ended = Vec::new();
        for m in &mut self.mine {
            if m.state == MineState::Open && now >= m.expires_at {
                m.state = MineState::Expired;
            }
        }
        for t in &mut self.to_me {
            if now < t.received.saturating_add(ttl()) {
                continue;
            }
            match t.state {
                ToMeState::Open => {
                    t.state = ToMeState::Expired;
                    ended.push((t.id.clone(), t.title.clone(), "expired"));
                }
                ToMeState::Accepted if !t.delivered => {
                    t.state = ToMeState::AcceptedUndelivered;
                    t.outbox = None;
                }
                _ => {}
            }
            if t.state != ToMeState::Accepted || t.delivered {
                // An approval nobody took is deleted; a decline's frame stops.
                t.outbox = None;
            }
        }
        for (id, title, outcome) in ended {
            self.note(&id, &title, outcome, now);
        }
        let keep = |at: u64| now.saturating_sub(at) <= ttl() + skew();
        self.mine.retain(|m| keep(m.started) || m.expires_at.saturating_add(skew()) > now);
        self.to_me.retain(|t| keep(t.received));
        self.history.retain(|h| now.saturating_sub(h.at) <= HISTORY_SECS);
        // Past the bound, the rows of asks never shown go first, oldest
        // first, so a flood of them never pushes out an answer.
        while self.history.len() > HISTORY_MAX {
            let i = self.history.iter().position(|h| h.outcome.starts_with("not_shown:")).unwrap_or(0);
            self.history.remove(i);
        }
        for f in &mut self.floods {
            f.arrivals.retain(|a| now.saturating_sub(*a) < FLOOD_WINDOW as u64);
        }
        self.floods.retain(|f| !f.arrivals.is_empty());
    }

    fn note(&mut self, id: &str, title: &str, outcome: &str, at: u64) {
        if let Some(h) = self.history.iter_mut().find(|h| h.id == id) {
            h.outcome = outcome.to_string();
            h.at = at;
        } else {
            self.history.push(HistoryEntry { id: id.into(), title: title.into(), outcome: outcome.into(), at });
        }
    }

    /// ASK-ONCE and ASK-FLOOD: take an ask that arrived from `asker`, already
    /// decoded, checked and routed. One open ask per asker (a newer one
    /// replaces it), at most [`MAX_SHOWN_PER_WINDOW`] shown per asker in
    /// [`FLOOD_WINDOW`], at most [`MAX_OPEN_PER_PHONE`] open in all.
    pub fn receive(&mut self, id: &Hash, raw: &[u8], asker: &DeviceKey, title: &str, now: u64) -> Received {
        let (id, asker) = (hx(id), hx(asker));
        if self.to_me.iter().any(|t| t.id == id) || self.history.iter().any(|h| h.id == id) {
            return Received::Duplicate;
        }
        let window = FLOOD_WINDOW as u64;
        let recent = self
            .to_me
            .iter()
            .filter(|t| t.asker == asker && now.saturating_sub(t.received) < window)
            .count();
        if recent >= MAX_SHOWN_PER_WINDOW {
            // Counted for the flood row only: no history row per ask.
            self.flood_add(&asker, 1, now);
            return Received::RateLimited;
        }
        let mut replaced = Vec::new();
        for t in &mut self.to_me {
            if t.asker == asker && t.state == ToMeState::Open {
                t.state = ToMeState::Replaced;
                replaced.push((t.id.clone(), t.title.clone()));
            }
        }
        for (rid, rtitle) in replaced {
            self.note(&rid, &rtitle, "withdrawn", now);
        }
        if self.to_me.iter().filter(|t| t.state == ToMeState::Open).count() >= MAX_OPEN_PER_PHONE {
            self.note(&id, title, "not_shown:too_many", now);
            return Received::Full;
        }
        self.to_me.push(ToMe {
            id,
            ask: hx(raw),
            asker,
            received: now,
            shown: false,
            shown_at_ms: 0,
            state: ToMeState::Open,
            outbox: None,
            delivered: false,
            title: title.into(),
        });
        Received::Card
    }

    fn flood_add(&mut self, asker: &str, n: usize, now: u64) {
        let f = match self.floods.iter_mut().position(|f| f.asker == asker) {
            Some(i) => &mut self.floods[i],
            None => {
                self.floods.push(Flood { asker: asker.to_string(), arrivals: Vec::new() });
                self.floods.last_mut().expect("just pushed")
            }
        };
        let room = FLOOD_ROW_MAX.saturating_sub(f.arrivals.len());
        f.arrivals.extend(std::iter::repeat_n(now, n.min(room)));
    }

    /// `n` more asks from `asker` past the bound, counted by the link gate.
    pub fn flooded(&mut self, asker: &DeviceKey, n: usize, now: u64) {
        self.flood_add(&hx(asker), n, now);
    }

    /// Record a phone's answer to an open ask, with the reply frame to
    /// deliver. False when the ask is not open (answered, withdrawn, expired
    /// or replaced): nothing is recorded, and the caller signs nothing more.
    pub fn answer(&mut self, id: &Hash, accepted: bool, frame: serde_json::Value, now: u64) -> bool {
        let id = hx(id);
        let Some(t) = self.to_me.iter_mut().find(|t| t.id == id) else { return false };
        if t.state != ToMeState::Open || now >= t.received.saturating_add(ttl()) {
            return false;
        }
        t.state = if accepted { ToMeState::Accepted } else { ToMeState::Declined };
        t.outbox = Some(frame);
        let title = t.title.clone();
        self.note(&id, &title, if accepted { "accepted" } else { "declined" }, now);
        true
    }

    /// Whether a pick now on the ask `id` comes too soon after its card
    /// replaced an open one from the same asker.
    pub fn just_replaced(&self, id: &Hash, now_ms: u64) -> bool {
        let id = hx(id);
        let Some(t) = self.to_me.iter().find(|t| t.id == id) else { return false };
        let replaced = self.to_me.iter().any(|o| o.asker == t.asker && o.state == ToMeState::Replaced);
        replaced && now_ms.saturating_sub(t.shown_at_ms) < REPLACED_GRACE_MS
    }

    /// Whether the ask `id` is open on this phone now (it may still be answered).
    pub fn open_to_me(&self, id: &Hash, now: u64) -> bool {
        let id = hx(id);
        self.to_me
            .iter()
            .any(|t| t.id == id && t.state == ToMeState::Open && now < t.received.saturating_add(ttl()))
    }

    /// The asker withdrew `id` (its signature checked by the caller).
    pub fn withdrawn_to_me(&mut self, id: &Hash, asker: &DeviceKey, now: u64) {
        let (id, asker) = (hx(id), hx(asker));
        let mut title = None;
        for t in &mut self.to_me {
            if t.id == id && t.asker == asker && t.state == ToMeState::Open {
                t.state = ToMeState::Withdrawn;
                title = Some(t.title.clone());
            }
        }
        if let Some(title) = title {
            self.note(&id, &title, "withdrawn", now);
        }
    }

    /// The asker took the reply: an approval leaves the outbox.
    pub fn delivered(&mut self, id: &Hash, asker: &DeviceKey) {
        let (id, asker) = (hx(id), hx(asker));
        for t in &mut self.to_me {
            if t.id == id && t.asker == asker && t.outbox.is_some() {
                t.delivered = true;
                t.outbox = None;
            }
        }
    }

    pub fn mark_shown(&mut self, id: &Hash) -> bool {
        let id = hx(id);
        match self.to_me.iter_mut().find(|t| t.id == id && !t.shown) {
            Some(t) => {
                t.shown = true;
                t.shown_at_ms = now_ms();
                true
            }
            None => false,
        }
    }

    /// The asker's side: a new ask of this device.
    pub fn start(&mut self, id: &Hash, raw: &[u8], receivers: &[DeviceKey], now: u64) {
        // One open ask per asker: a new one withdraws the one before. The
        // caller sends that one's withdraw.
        self.mine.push(Mine {
            id: hx(id),
            ask: hx(raw),
            started: now,
            expires_at: now + ttl(),
            receivers: receivers.iter().map(|r| hx(r)).collect(),
            reached: Vec::new(),
            state: MineState::Open,
            replies: Vec::new(),
            withdraw: None,
        });
    }

    pub fn mine(&self, id: &Hash) -> Option<&Mine> {
        let id = hx(id);
        self.mine.iter().find(|m| m.id == id)
    }

    /// Hold a checked reply from a receiver. A decline closes an open ask
    /// (ASK-SILENCE: only a held decline does); an approval is held, and the
    /// caller publishes it only while the ask is open (ASK-CLOSE).
    pub fn reply(&mut self, id: &Hash, r: Reply) -> bool {
        let id = hx(id);
        let Some(m) = self.mine.iter_mut().find(|m| m.id == id) else { return false };
        if !m.receivers.contains(&r.from) {
            return false;
        }
        if m.replies.iter().any(|x| x.from == r.from && x.kind == r.kind) {
            return true;
        }
        if r.kind == ReplyKind::Decline && m.state == MineState::Open {
            m.state = MineState::Declined;
        }
        m.replies.push(r);
        true
    }

    /// Close an open ask of this device: withdrawn (with its signed withdraw)
    /// or published.
    pub fn close_mine(&mut self, id: &Hash, state: MineState, withdraw: Option<String>) -> bool {
        let id = hx(id);
        match self.mine.iter_mut().find(|m| m.id == id && m.state == MineState::Open) {
            Some(m) => {
                m.state = state;
                m.withdraw = withdraw;
                true
            }
            None => false,
        }
    }
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join("access").join("owner-asks.json")
}

fn lock_path(dir: &Path) -> PathBuf {
    dir.join("access").join("owner-asks.lock")
}

/// The book as it is on disk; empty when there is none or it does not read
/// (a book that does not read holds nothing that may be published).
pub fn load(dir: &Path) -> Book {
    fs::read(path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Apply `f` to the book under its lock, after closing what time closed, and
/// write it back atomically when it changed.
pub fn update<R>(dir: &Path, now: u64, f: impl FnOnce(&mut Book) -> R) -> io::Result<R> {
    let _lock = AccessLock::acquire(&lock_path(dir))?;
    let mut book = load(dir);
    let before = book.clone();
    book.tick(now);
    let out = f(&mut book);
    if book != before {
        book.generation = before.generation.wrapping_add(1);
        let p = path(dir);
        let tmp = p.with_extension("json.tmp");
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        io::Write::write_all(&mut f, &serde_json::to_vec(&book).map_err(io::Error::other)?)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &p)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> Hash {
        [n; 32]
    }
    const A: DeviceKey = [0xa; 32];
    const B: DeviceKey = [0xb; 32];

    #[test]
    fn an_ask_is_taken_once() {
        let mut b = Book::default();
        assert_eq!(b.receive(&h(1), b"x", &A, "t", 100), Received::Card);
        assert_eq!(b.receive(&h(1), b"x", &A, "t", 101), Received::Duplicate);
        assert!(b.answer(&h(1), false, serde_json::json!({}), 102));
        assert!(!b.answer(&h(1), true, serde_json::json!({}), 103), "one answer per ask");
        assert_eq!(b.receive(&h(1), b"x", &A, "t", 104), Received::Duplicate, "an answered ask is not shown again");
    }

    #[test]
    fn a_newer_ask_replaces_the_open_one() {
        let mut b = Book::default();
        b.receive(&h(1), b"x", &A, "t", 100);
        b.receive(&h(2), b"y", &A, "t", 110);
        b.receive(&h(3), b"z", &B, "t", 110);
        let open: Vec<_> = b.to_me.iter().filter(|t| t.state == ToMeState::Open).map(|t| t.id.clone()).collect();
        assert_eq!(open, vec![hx(&h(2)), hx(&h(3))]);
        assert!(!b.answer(&h(1), true, serde_json::json!({}), 111), "a replaced ask is not answered");
    }

    #[test]
    fn a_pick_right_after_a_replacement_is_too_soon() {
        let mut b = Book::default();
        b.receive(&h(1), b"x", &A, "t", 100);
        b.mark_shown(&h(1));
        assert!(!b.just_replaced(&h(1), now_ms()), "nothing was replaced");
        b.receive(&h(2), b"y", &A, "t", 110);
        b.mark_shown(&h(2));
        assert!(b.just_replaced(&h(2), now_ms()));
        assert!(!b.just_replaced(&h(2), now_ms() + REPLACED_GRACE_MS));
    }

    #[test]
    fn a_flood_shows_five_then_collapses() {
        let mut b = Book::default();
        let got: Vec<_> = (1..=8).map(|i| b.receive(&h(i), b"x", &A, "t", 100 + i as u64)).collect();
        assert_eq!(got.iter().filter(|r| **r == Received::Card).count(), 5);
        assert_eq!(b.floods[0].arrivals.len(), 3);
        assert!(b.history.iter().all(|h| !h.outcome.contains("rate_limited")), "no history row per flooded ask");
        // a new window shows again
        let later = 100 + FLOOD_WINDOW as u64 + 50;
        b.tick(later);
        assert_eq!(b.receive(&h(20), b"x", &A, "t", later), Received::Card);
    }

    #[test]
    fn a_flood_of_unshown_rows_never_evicts_an_answer() {
        let mut b = Book::default();
        b.receive(&h(1), b"x", &A, "Add x", 100);
        assert!(b.answer(&h(1), true, serde_json::json!({}), 101));
        for i in 0..(HISTORY_MAX as u32 + 50) {
            let id = hx(&{
                let mut k = [0u8; 32];
                k[..4].copy_from_slice(&i.to_be_bytes());
                k[31] = 9;
                k
            });
            b.note(&id, "", "not_shown:too_many", 200);
        }
        b.tick(300);
        assert_eq!(b.history.len(), HISTORY_MAX);
        assert!(b.history.iter().any(|h| h.outcome == "accepted"), "the answer stays");
    }

    #[test]
    fn at_most_twenty_open_on_a_phone() {
        let mut b = Book::default();
        let got: Vec<_> = (0..25u8).map(|i| b.receive(&h(i), b"x", &[i; 32], "t", 100)).collect();
        assert_eq!(got.iter().filter(|r| **r == Received::Card).count(), MAX_OPEN_PER_PHONE);
        assert_eq!(got.last(), Some(&Received::Full));
    }

    #[test]
    fn an_unanswered_ask_expires_and_an_undelivered_approval_is_deleted() {
        let mut b = Book::default();
        b.receive(&h(1), b"x", &A, "t", 100);
        b.receive(&h(2), b"y", &B, "t", 100);
        assert!(b.answer(&h(2), true, serde_json::json!({"approval": "sig"}), 101));
        b.tick(100 + ttl());
        assert_eq!(b.to_me[0].state, ToMeState::Expired);
        assert_eq!(b.to_me[1].state, ToMeState::AcceptedUndelivered);
        assert_eq!(b.to_me[1].outbox, None, "the signature is deleted");
        assert!(!b.answer(&h(1), true, serde_json::json!({}), 100 + ttl()), "no answer after expiry");
    }

    /// Skew: the phone's clock 20 minutes ahead of the asker's changes nothing
    /// here, since a phone counts from its own receipt.
    #[test]
    fn expiry_counts_from_the_phones_own_receipt() {
        let mut b = Book::default();
        let phone_now = 100 + 20 * 60;
        b.receive(&h(1), b"x", &A, "t", phone_now);
        assert!(b.open_to_me(&h(1), phone_now + ttl() - 1));
        assert!(!b.open_to_me(&h(1), phone_now + ttl()));
    }

    #[test]
    fn the_asker_holds_a_decline_only_from_a_receiver() {
        let mut b = Book::default();
        b.start(&h(1), b"x", &[A], 100);
        let decline = |from: &DeviceKey| Reply {
            from: hx(from),
            at: 101,
            kind: ReplyKind::Decline,
            approval: None,
            reason: None,
        };
        assert!(!b.reply(&h(1), decline(&B)), "not a receiver");
        assert_eq!(b.mine[0].state, MineState::Open);
        assert!(b.reply(&h(1), decline(&A)));
        assert_eq!(b.mine[0].state, MineState::Declined);
        assert!(!b.close_mine(&h(1), MineState::Published, None), "nothing is published after a decline");
    }

    #[test]
    fn silence_is_expiry_never_a_decline() {
        let mut b = Book::default();
        b.start(&h(1), b"x", &[A], 100);
        b.tick(100 + ttl());
        assert_eq!(b.mine[0].state, MineState::Expired);
        assert!(b.mine[0].replies.is_empty());
    }

    #[test]
    fn the_book_round_trips_and_an_old_one_reads() {
        let mut b = Book::default();
        b.start(&h(1), b"x", &[A], 100);
        b.receive(&h(2), b"y", &B, "Add x", 100);
        let s = serde_json::to_string(&b).unwrap();
        assert_eq!(serde_json::from_str::<Book>(&s).unwrap(), b);
        assert_eq!(serde_json::from_str::<Book>("{}").unwrap(), Book::default());
    }
}
