//! Owner asks over a direct link: the frames, what each side does with one,
//! and the push that carries asks and replies while they are open.
//!
//! Frames (JSON control messages, between proven same-owner siblings only):
//! - `owner-ask` `{ask}`: the asker's signed ask (hex), pushed to a receiver;
//! - `owner-ask-withdraw` `{answer}`: the asker's signed withdraw (hex);
//! - `owner-ask-reply` `{id, seen}` or `{id, decline, reason}` or
//!   `{id, approval}`: a receiver's reply. `decline` is its signed `Answer`
//!   (hex); `reason` is its own word for why, display only; `approval` is the
//!   signed object (hex), or for lockdown off `{key, sig}` (hex);
//! - `owner-ask-ack` `{id}`: the asker took the reply.
//!
//! Every frame is checked against the link it came on: an ask or a withdraw
//! counts only when signed by the link's proven device key, a reply only when
//! it comes from a receiver of that ask.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use filament_transport::clock::Instant;

use serde_json::{json, Value};
use tunlion_objects::{AskPayload, DeviceKey, Hash, Object, PublicKey, Signed, Verifier};
use tunlion_owner_proof::webauthn::RelyingParty;
use tunlion_owner_proof::OwnerVerifier;

use super::book::{self, MineState, Received, Reply, ReplyKind};
use super::{bridged, chip_keys, decode_ask, engine_of, payload, payload_offered, receivers_in, stale};
use crate::access_store::{now_utc_secs, PersistentAccessStore};

pub const ASK: &str = "owner-ask";
pub const WITHDRAW: &str = "owner-ask-withdraw";
pub const REPLY: &str = "owner-ask-reply";
pub const ACK: &str = "owner-ask-ack";

/// How often an open ask or an undelivered reply is pushed again on a link.
const REPUSH: Duration = Duration::from_secs(20);

/// The verifier an approval must pass: the fleet's, user verification required
/// (a chip key signs only after a strong biometric).
pub fn approval_verifier() -> OwnerVerifier {
    OwnerVerifier::new(RelyingParty::tunlion())
}

/// Why a receiver declined, on the wire.
pub fn reason_word(r: super::DeclineReason) -> &'static str {
    use super::DeclineReason::*;
    match r {
        Declined => "declined",
        WrongNumber => "wrong_number",
        CannotShow => "cannot_show",
        KeyNotCounting => "key_not_counting",
        KeyUnusable => "key_unusable",
    }
}

pub fn reason_from(w: Option<&str>) -> super::DeclineReason {
    use super::DeclineReason::*;
    match w {
        Some("wrong_number") => WrongNumber,
        Some("cannot_show") => CannotShow,
        Some("key_not_counting") => KeyNotCounting,
        Some("key_unusable") => KeyUnusable,
        _ => Declined,
    }
}

/// The asker's and a receiver's withdraw or decline: `Answer { request: id,
/// scope: None }` signed by `who`'s device key. Pure but for the signature.
pub fn decline_object(id: &Hash) -> Object {
    Object::Answer { request: *id, scope: None }
}

/// Whether `raw` is `who`'s signed `Answer { request: id, scope: None }`.
pub fn is_signed_decline(raw: &[u8], id: &Hash, who: &DeviceKey) -> bool {
    Signed::decode(raw).is_ok_and(|s| {
        s.signer.device_key().as_ref() == Some(who)
            && s.object == decline_object(id)
            && s.verify_signature(&tunlion_objects::Ed25519).is_ok()
    })
}

/// What a phone does with an `owner-ask` frame from the proven sibling
/// `peer`: decode and check it, route it in its own view, then take it into
/// the book. Returns the frame to send back at once (a signed decline when it
/// cannot show the ask), and the outcome for the log (`card`, or why not).
pub fn on_ask(
    dir: &Path,
    me: &DeviceKey,
    peer: &DeviceKey,
    frame: &Value,
    sign: &dyn Fn(&[u8]) -> Option<[u8; 64]>,
    title: &dyn Fn(&Signed) -> Option<String>,
) -> (Option<Value>, &'static str) {
    let Some(raw) = frame["ask"].as_str().and_then(|h| hex::decode(h).ok()) else { return (None, "malformed") };
    let Some(ask) = decode_ask(&raw, peer) else { return (None, "malformed") };
    let Ok(ps) = PersistentAccessStore::open_shared(dir) else { return (None, "no_mesh") };
    let (b, now) = bridged(ps.store(), Some(me), ps.local_state(), now_utc_secs());
    let engine = engine_of(&b, now);
    let Object::OwnerAsk { at, .. } = &ask.object else { return (None, "malformed") };
    // ASK-ROUTE: from one of the owner's uncut devices, to this device as a
    // receiver in its own view; anything else is dropped before a card.
    if stale(*at, now) {
        return (None, "stale");
    }
    if !receivers_in(ps.store(), &engine, peer).iter().any(|(d, _)| d == me) {
        return (None, "unknown_asker");
    }
    let id = ask.hash();
    let shown = payload(&ask).is_some_and(|p| payload_offered(p, peer)).then(|| title(&ask)).flatten();
    let Some(shown) = shown else {
        // The phone never signs what it cannot show: a signed decline, once.
        match book::update(dir, now, |b| b.receive(&id, &raw, peer, "", now)) {
            Ok(Received::Card) => {}
            Ok(_) => return (None, "duplicate"),
            Err(_) => return (None, "not_recorded"),
        }
        let reply = sign_decline(&id, me, sign).map(|d| decline_frame(&id, &d, super::DeclineReason::CannotShow));
        if let Some(r) = &reply {
            let _ = book::update(dir, now, |b| b.answer(&id, false, r.clone(), now));
        }
        return (reply, "unsupported");
    };
    let got = book::update(dir, now, |b| b.receive(&id, &raw, peer, &shown, now)).ok();
    let outcome = match got {
        Some(Received::Card) => "card",
        Some(Received::Duplicate) => "duplicate",
        Some(Received::RateLimited) => "rate_limited",
        Some(Received::Full) => "too_many",
        None => "not_recorded",
    };
    (None, outcome)
}

fn sign_decline(id: &Hash, me: &DeviceKey, sign: &dyn Fn(&[u8]) -> Option<[u8; 64]>) -> Option<Signed> {
    let unsigned = Signed::sign(decline_object(id), PublicKey::ed25519(*me), |_| Vec::new());
    let sig = sign(&unsigned.signing_bytes())?;
    Some(Signed { sig: sig.to_vec(), ..unsigned })
}

pub fn decline_frame(id: &Hash, decline: &Signed, reason: super::DeclineReason) -> Value {
    json!({ "type": REPLY, "id": hex::encode(id), "decline": hex::encode(decline.encode()), "reason": reason_word(reason) })
}

pub fn seen_frame(id: &Hash) -> Value {
    json!({ "type": REPLY, "id": hex::encode(id), "seen": true })
}

pub fn approval_frame(id: &Hash, approval: &super::Approval) -> Value {
    let a = match approval {
        super::Approval::Object(s) => json!(hex::encode(s.encode())),
        super::Approval::LockdownOff { key, sig } => json!({ "key": hex::encode(&key.key), "sig": hex::encode(sig) }),
    };
    json!({ "type": REPLY, "id": hex::encode(id), "approval": a })
}

/// What a phone does with the asker's `owner-ask-withdraw` from `peer`.
pub fn on_withdraw(dir: &Path, peer: &DeviceKey, frame: &Value) {
    let Some(raw) = frame["answer"].as_str().and_then(|h| hex::decode(h).ok()) else { return };
    let Ok(s) = Signed::decode(&raw) else { return };
    let Object::Answer { request, scope: None } = s.object else { return };
    if !is_signed_decline(&raw, &request, peer) {
        return;
    }
    let now = now_utc_secs();
    let _ = book::update(dir, now, |b| b.withdrawn_to_me(&request, peer, now));
}

/// What a phone does with the asker's `owner-ask-ack` from `peer`.
pub fn on_ack(dir: &Path, peer: &DeviceKey, frame: &Value) {
    let Some(id) = frame["id"].as_str().and_then(crate::access_store::parse_hash_id) else { return };
    let now = now_utc_secs();
    let _ = book::update(dir, now, |b| b.delivered(&id, peer));
}

/// What the asker does with a receiver's `owner-ask-reply` from `peer`:
/// check it against its own ask and its own view, then hold it. Returns the
/// ack to send back when it was held.
pub fn on_reply(dir: &Path, me: &DeviceKey, peer: &DeviceKey, frame: &Value) -> Option<Value> {
    let id = frame["id"].as_str().and_then(crate::access_store::parse_hash_id)?;
    let now = now_utc_secs();
    let mine = book::load(dir).mine(&id).cloned()?;
    let ask = Signed::decode(&hex::decode(&mine.ask).ok()?).ok()?;
    let from = hex::encode(peer);
    let reply = if frame["seen"] == true {
        Reply { from, at: now, kind: ReplyKind::Seen, approval: None, reason: None }
    } else if let Some(d) = frame["decline"].as_str() {
        let raw = hex::decode(d).ok()?;
        if !is_signed_decline(&raw, &id, peer) {
            return None;
        }
        let reason = reason_word(reason_from(frame["reason"].as_str())).to_string();
        Reply { from, at: now, kind: ReplyKind::Decline, approval: None, reason: Some(reason) }
    } else {
        let approval = check_approval(dir, me, peer, &ask, &frame["approval"])?;
        Reply { from, at: now, kind: ReplyKind::Approve, approval: Some(approval), reason: None }
    };
    let ack = reply.kind != ReplyKind::Seen;
    let held = book::update(dir, now, |b| b.reply(&id, reply)).ok()?;
    (held && ack).then(|| json!({ "type": ACK, "id": hex::encode(id) }))
}

/// ASK-BIND, the asker's check before it holds an approval: signed by a phone
/// chip key held on the replying device and live in this device's own view,
/// verified by the fleet verifier (user verification required), on exactly the
/// object asked for. Returns the approval as the book keeps it.
pub fn check_approval(dir: &Path, me: &DeviceKey, peer: &DeviceKey, ask: &Signed, a: &Value) -> Option<String> {
    let ps = PersistentAccessStore::open_shared(dir).ok()?;
    let (b, now_e) = bridged(ps.store(), Some(me), ps.local_state(), now_utc_secs());
    let engine = engine_of(&b, now_e);
    let keys: Vec<PublicKey> = chip_keys(ps.store(), &engine).into_iter().filter(|(d, _)| d == peer).map(|(_, k)| k).collect();
    match payload(ask)? {
        AskPayload::Object(o) => {
            let raw = hex::decode(a.as_str()?).ok()?;
            let s = Signed::decode(&raw).ok()?;
            let exact = s.object == **o && keys.contains(&s.signer);
            (exact && s.verify_signature(&approval_verifier()).is_ok()).then(|| hex::encode(raw))
        }
        AskPayload::LockdownOff { challenge, device } => {
            let key = PublicKey { alg: tunlion_objects::Alg::P256, key: hex::decode(a["key"].as_str()?).ok()? };
            let sig = hex::decode(a["sig"].as_str()?).ok()?;
            let message = crate::access_gate::lockdown_off_message(challenge, device);
            let ok = device == me && keys.contains(&key) && approval_verifier().verify(&key, &message, &sig);
            ok.then(|| a.to_string())
        }
    }
}

/// Owner-ask frames one link may send: a burst of [`BURST`], then one every
/// [`REFILL`]. Checked in memory before anything is decoded or opened, so a
/// compromised sibling cannot make the receive loop do store work at will.
const BURST: f64 = 12.0;
const REFILL: Duration = Duration::from_secs(3);
/// How often the in-memory flood count of one asker is written to the book.
const FLOOD_FLUSH: Duration = Duration::from_secs(30);
/// Bounds on the in-memory gate.
const GATE_MAX: usize = 4096;

#[derive(Default)]
struct Gate {
    buckets: HashMap<DeviceKey, (f64, Instant)>,
    seen: HashMap<(DeviceKey, Hash), Instant>,
    recent: HashMap<DeviceKey, Vec<(Instant, Hash)>>,
    flood: HashMap<DeviceKey, (usize, Option<Instant>)>,
}

static GATE: std::sync::OnceLock<Mutex<Gate>> = std::sync::OnceLock::new();

fn gate() -> &'static Mutex<Gate> {
    GATE.get_or_init(|| Mutex::new(Gate::default()))
}

/// The token bucket for every owner-ask frame, kept per authenticated peer
/// key (so a reconnect gets no fresh burst). False: drop it.
pub fn admit_frame(peer: &DeviceKey) -> bool {
    let mut g = gate().lock().unwrap_or_else(|e| e.into_inner());
    // A bucket idle long enough to have refilled is the same as none.
    let full = REFILL.mul_f64(BURST);
    g.buckets.retain(|_, (_, at)| at.elapsed() < full);
    if g.buckets.len() >= GATE_MAX && !g.buckets.contains_key(peer) {
        return false;
    }
    let (tokens, at) = g.buckets.entry(*peer).or_insert((BURST, Instant::now()));
    *tokens = (*tokens + at.elapsed().as_secs_f64() / REFILL.as_secs_f64()).min(BURST);
    *at = Instant::now();
    if *tokens < 1.0 {
        return false;
    }
    *tokens -= 1.0;
    true
}

/// What the receive loop does with an `owner-ask` frame, decided in memory.
#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    /// New: take it (off the receive loop), then [`settle_ask`] its outcome.
    Go(Hash),
    /// Drop it: a repeat, malformed, or counted in the flood row.
    Drop(&'static str),
    /// Over the per-asker bound: write these many more to the flood row.
    Flood(usize),
}

/// The cheap check before any store work: a repeat of an ask this link
/// already sent is dropped; past [`MAX_SHOWN_PER_WINDOW`] new asks from one
/// asker in [`super::FLOOD_WINDOW`], each is only counted, and the count is
/// written to the book at most every [`FLOOD_FLUSH`].
pub fn admit_ask(peer: &DeviceKey, frame: &Value) -> Admit {
    let Some(id) = frame["ask"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|raw| Signed::decode(&raw).ok()).map(|s| s.hash())
    else {
        return Admit::Drop("malformed");
    };
    let now = Instant::now();
    let window = Duration::from_secs(super::FLOOD_WINDOW as u64);
    let life = Duration::from_secs((super::ASK_TTL + super::SKEW) as u64);
    let mut g = gate().lock().unwrap_or_else(|e| e.into_inner());
    g.seen.retain(|_, at| at.elapsed() < life);
    if g.seen.contains_key(&(*peer, id)) {
        return Admit::Drop("duplicate");
    }
    if g.seen.len() >= GATE_MAX {
        return Admit::Drop("rate_limited");
    }
    g.recent.retain(|_, v| v.iter().any(|(at, _)| at.elapsed() < window));
    let recent = g.recent.entry(*peer).or_default();
    recent.retain(|(at, _)| at.elapsed() < window);
    let known = recent.iter().any(|(_, h)| *h == id);
    if !known && recent.len() >= super::MAX_SHOWN_PER_WINDOW {
        let (count, flushed) = g.flood.entry(*peer).or_insert((0, None));
        *count += 1;
        if flushed.is_none_or(|at| at.elapsed() >= FLOOD_FLUSH) {
            let n = std::mem::take(count);
            *flushed = Some(now);
            return Admit::Flood(n);
        }
        return Admit::Drop("rate_limited");
    }
    if !known {
        recent.push((now, id));
    }
    Admit::Go(id)
}

/// Remember the ask `id` from `peer` as settled once `on_ask` reached a
/// definitive outcome, so its re-pushes are dropped in memory. A transient
/// failure (no store, the book not written) is not remembered: the next
/// re-push tries again.
pub fn settle_ask(peer: &DeviceKey, id: &Hash, outcome: &str) {
    if matches!(outcome, "no_mesh" | "not_recorded") {
        return;
    }
    let mut g = gate().lock().unwrap_or_else(|e| e.into_inner());
    if g.seen.len() < GATE_MAX {
        g.seen.insert((*peer, *id), Instant::now());
    }
}

/// Write `n` more rate-limited asks from `asker` to the flood row. Blocking.
pub fn note_flood(dir: &Path, asker: &DeviceKey, n: usize) {
    let now = now_utc_secs();
    let _ = book::update(dir, now, |b| b.flooded(asker, n, now));
}

static PUSH_LAST: Mutex<Option<Instant>> = Mutex::new(None);

/// True at most every 2 s: the daemon's push runs then.
pub fn push_tick() -> bool {
    let mut last = PUSH_LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
        return false;
    }
    *last = Some(Instant::now());
    true
}

static PUSHED: std::sync::OnceLock<Mutex<HashMap<(String, String), Instant>>> =
    std::sync::OnceLock::new();

fn pushed() -> &'static Mutex<HashMap<(String, String), Instant>> {
    PUSHED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Reset the in-memory owner-ask state between simulated worlds so a replay
/// starts from the same clocks and rate buckets as the first run.
#[cfg(feature = "sim")]
pub fn reset_sim_state() {
    if let Some(g) = GATE.get() {
        *g.lock().unwrap_or_else(|e| e.into_inner()) = Gate::default();
    }
    if let Some(p) = PUSHED.get() {
        p.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    *PUSH_LAST.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Whether `(what, link)` is due for a push now, and note it pushed.
fn due(what: &str, link: &str) -> bool {
    let mut p = pushed().lock().unwrap_or_else(|e| e.into_inner());
    p.retain(|_, at| at.elapsed() < Duration::from_secs(3600));
    let k = (what.to_string(), link.to_string());
    if p.get(&k).is_some_and(|at| at.elapsed() < REPUSH) {
        return false;
    }
    p.insert(k, Instant::now());
    true
}

/// The frames due on the sibling links now: each open ask to its receivers,
/// each withdraw to them while the ask would have lived, and each phone's
/// undelivered reply to its asker. `links` maps a proven sibling's device key
/// to its link id. Records which receivers a push reached.
pub fn due_frames(dir: &Path, links: &[(DeviceKey, String)]) -> Vec<(String, Value)> {
    if links.is_empty() || !book::path(dir).exists() {
        return Vec::new();
    }
    let now = now_utc_secs();
    let Ok(book) = book::update(dir, now, |b| {
        let linked: Vec<String> = links.iter().map(|(d, _)| hex::encode(d)).collect();
        if b.linked != linked || now.saturating_sub(b.linked_at) > 20 {
            b.linked = linked;
            b.linked_at = now;
        }
        let lk = b.linked.clone();
        for m in &mut b.mine {
            m.reached = m.receivers.iter().filter(|r| lk.contains(r)).cloned().collect();
        }
        b.clone()
    }) else {
        return Vec::new();
    };
    let link_of = |dev: &str| links.iter().find(|(d, _)| hex::encode(d) == dev).map(|(_, l)| l.clone());
    let mut out = Vec::new();
    for m in &book.mine {
        for r in &m.receivers {
            let Some(l) = link_of(r) else { continue };
            match (m.state, &m.withdraw) {
                (MineState::Open, _) if due(&m.id, &l) => out.push((l, json!({ "type": ASK, "ask": m.ask }))),
                (MineState::Withdrawn, Some(w)) if due(&format!("w{}", m.id), &l) => {
                    out.push((l, json!({ "type": WITHDRAW, "answer": w })))
                }
                _ => {}
            }
        }
    }
    for t in &book.to_me {
        // "seen": the card or its notification is on screen, while it is open.
        if t.shown && t.state == book::ToMeState::Open {
            if let (Some(l), Some(id)) = (link_of(&t.asker), crate::access_store::parse_hash_id(&t.id)) {
                if due(&format!("s{}", t.id), &l) {
                    out.push((l, seen_frame(&id)));
                }
            }
        }
        if let (Some(frame), Some(l)) = (&t.outbox, link_of(&t.asker)) {
            if due(&format!("r{}", t.id), &l) {
                out.push((l, frame.clone()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn kp(seed: u8) -> (Ed25519KeyPair, DeviceKey) {
        let k = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let p = k.public_key().as_ref().try_into().unwrap();
        (k, p)
    }

    #[test]
    fn only_the_named_device_withdraws_or_declines() {
        let (k, me) = kp(1);
        let (_, other) = kp(2);
        let id = [7; 32];
        let s = Signed::sign(decline_object(&id), PublicKey::ed25519(me), |m| k.sign(m).as_ref().to_vec());
        let raw = s.encode();
        assert!(is_signed_decline(&raw, &id, &me));
        assert!(!is_signed_decline(&raw, &id, &other), "signed by another device");
        assert!(!is_signed_decline(&raw, &[8; 32], &me), "names another ask");
        let accept = Object::Answer { request: id, scope: None };
        assert_eq!(accept, decline_object(&id));
        let mut forged = s.clone();
        forged.sig[0] ^= 1;
        assert!(!is_signed_decline(&forged.encode(), &id, &me), "a bad signature");
    }

    #[test]
    fn a_reason_is_a_word_and_an_unknown_one_reads_as_declined() {
        use super::super::DeclineReason::*;
        for r in [Declined, WrongNumber, CannotShow, KeyNotCounting, KeyUnusable] {
            assert_eq!(reason_from(Some(reason_word(r))), r);
        }
        assert_eq!(reason_from(Some("please approve")), Declined);
        assert_eq!(reason_from(None), Declined);
    }

    fn ask_frame(seed: u8, n: u8) -> (DeviceKey, Value) {
        let (k, me) = kp(seed);
        let ask = Signed::sign(
            Object::OwnerAsk { at: 1, nonce: [n; 16], ask: AskPayload::LockdownOff { challenge: [0; 32], device: me } },
            PublicKey::ed25519(me),
            |m| k.sign(m).as_ref().to_vec(),
        );
        (me, json!({ "type": ASK, "ask": hex::encode(ask.encode()) }))
    }

    /// B1: repeats and a flood are settled in memory; the book hears of a
    /// flood at most every 30 s, as one count.
    #[test]
    fn a_flood_is_counted_in_memory_before_any_store_work() {
        let (me, first) = ask_frame(40, 0);
        let Admit::Go(id) = admit_ask(&me, &first) else { panic!("a new ask") };
        // Not settled (a transient failure): the re-push is taken again.
        assert!(matches!(admit_ask(&me, &first), Admit::Go(_)));
        settle_ask(&me, &id, "card");
        assert_eq!(admit_ask(&me, &first), Admit::Drop("duplicate"));
        for n in 1..super::super::MAX_SHOWN_PER_WINDOW as u8 {
            assert!(matches!(admit_ask(&me, &ask_frame(40, n).1), Admit::Go(_)));
        }
        assert_eq!(admit_ask(&me, &ask_frame(40, 50).1), Admit::Flood(1), "the first over the bound is written");
        for n in 51..80 {
            assert_eq!(admit_ask(&me, &ask_frame(40, n).1), Admit::Drop("rate_limited"));
        }
        assert_eq!(admit_ask(&me, &json!({ "ask": "zz" })), Admit::Drop("malformed"));
        // another asker is not held back
        let (other, f) = ask_frame(41, 0);
        assert!(matches!(admit_ask(&other, &f), Admit::Go(_)));
    }

    #[test]
    fn a_transient_failure_is_not_remembered() {
        let (me, f) = ask_frame(42, 0);
        let Admit::Go(id) = admit_ask(&me, &f) else { panic!() };
        settle_ask(&me, &id, "no_mesh");
        assert!(matches!(admit_ask(&me, &f), Admit::Go(_)), "tried again");
        settle_ask(&me, &id, "unknown_asker");
        assert_eq!(admit_ask(&me, &f), Admit::Drop("duplicate"));
    }

    /// The budget follows the peer's key, not the link: a reconnect starts
    /// with what is left.
    #[test]
    fn a_peer_gets_a_burst_then_a_trickle_across_reconnects() {
        let peer = [0x5a; 32];
        let n = (0..100).filter(|_| admit_frame(&peer)).count();
        assert_eq!(n, BURST as usize);
        assert!(!admit_frame(&peer), "a new link for the same key gets nothing new");
        assert!(admit_frame(&[0x5b; 32]));
    }

    #[test]
    fn a_frame_is_pushed_again_only_after_the_interval() {
        assert!(due("ask-x", "link-1"));
        assert!(!due("ask-x", "link-1"));
        assert!(due("ask-x", "link-2"));
    }
}
