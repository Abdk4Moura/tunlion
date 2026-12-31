//! "Ask my phone": the bridge for owner asks (`docs/requests-contract.md`
//! section 7, `proofs/access_model.py` ASK-*).
//!
//! One of the owner's devices that needs owner proof signs an
//! [`Object::OwnerAsk`] carrying the exact object it will publish. Every
//! device holding a live rank-2 key held on itself (the owner's phones)
//! receives it, by gossip filtered to the asker and the receivers and by a
//! push over a direct link. The phone shows the card [`card::card_text`]
//! builds from the object and its own store; the person picks the asker's
//! number and touches the sensor; the chip key signs. A decline is the
//! phone's signed `Answer`; an approval goes back over the direct link only,
//! and the asker publishes it only while its ask is open.

pub mod book;
pub mod card;
pub mod link;

use std::path::Path;

use tunlion_access::Engine;
use tunlion_objects::{Alg, AskPayload, CredKind, DeviceKey, GrantVerb, Grantee, Hash, Kind, Object, PublicKey, Signed, Store};

use crate::access_store::{bridge_store, cred_id, device_id, effective_now, BridgeOutput, LocalState};

pub use tunlion_access::owner_ask::{choices, matches, number, ASK_TTL, FLOOD_WINDOW, MAX_OPEN_PER_PHONE, MAX_SHOWN_PER_WINDOW};
pub use tunlion_access::requests::SKEW;

/// The label every device's owner list shows for a phone's chip key
/// (tunlion-core `owner_key::PHONE_CHIP_LABEL`). Only a key declared with it,
/// by the recovery phrase, held on a device, makes that device a receiver
/// (owner decision D7: phones only).
pub const PHONE_CHIP_LABEL: &str = "Phone security chip";

pub use card::{asker_line, card_text, prompt_detail, AskCardText, AskerLine, NotShown, NO_TERMINAL_LINE, PROMPT_LINES};

/// A phone's own view of an ask: its store, its names and its clock. Opened by
/// the core; nothing in it comes from the asker.
pub struct AskView<'a> {
    pub store: &'a Store,
    /// This device's key.
    pub me: DeviceKey,
    /// This device's own name for a device (its records), if it has one.
    pub names: &'a dyn Fn(&DeviceKey) -> Option<String>,
    /// The name a device claims for itself, shown in quotes when `names` has
    /// none: a device is believed only about itself.
    pub claimed: &'a dyn Fn(&DeviceKey) -> Option<String>,
    /// When this device first received the ask named by the hash.
    pub received: &'a dyn Fn(&Hash) -> Option<u64>,
    /// This device's effective now, UTC seconds.
    pub now: u64,
}

/// This device's view at `clock_now`, bridged for the engine, and its
/// effective now. Build the engine with [`engine_of`].
pub fn bridged(store: &Store, me: Option<&DeviceKey>, local: &LocalState, clock_now: u64) -> (BridgeOutput, u64) {
    let now = effective_now(clock_now, store, me, local);
    (bridge_store(store, me, local, Default::default(), Default::default(), Vec::new(), now), now)
}

pub fn engine_of(b: &BridgeOutput, now: u64) -> Engine<'_> {
    b.engine(now)
}

/// ASK-ROUTE, the asker's half: a device may ask only while it is owner-enrolled
/// and uncut in this view.
pub fn may_ask(engine: &Engine, asker: &DeviceKey) -> bool {
    engine.owner_enrolled(&device_id(asker))
}

/// The phone chip keys in this view: a live rank-2 key whose deciding
/// declaration holds it on a device, declared by the recovery phrase with the
/// phone label. Returns (holder, key) pairs, holders owner-enrolled and uncut.
pub fn chip_keys(store: &Store, engine: &Engine) -> Vec<(DeviceKey, PublicKey)> {
    let phrase = store.iter().find_map(|(_, s)| match &s.object {
        Object::Genesis { cred } if cred.kind == CredKind::Phrase => Some(cred.key.clone()),
        _ => None,
    });
    let mut out: Vec<(DeviceKey, PublicKey)> = Vec::new();
    for (_, s) in store.of_kind(Kind::CredAdd) {
        let Object::CredAdd { cred } = &s.object else { continue };
        let Some(holder) = cred.held_on else { continue };
        if cred.kind != CredKind::Passkey || cred.key.alg != Alg::P256 || cred.label != PHONE_CHIP_LABEL {
            continue;
        }
        if phrase.as_ref() != Some(&s.signer) || out.iter().any(|(_, k)| *k == cred.key) {
            continue;
        }
        let (live, declared) = engine.credential(&cred_id(&cred.key));
        let held_here = declared.as_ref().is_some_and(|(rank, h)| *rank == 2 && h.as_deref() == Some(device_id(&holder).as_str()));
        if live && held_here && engine.owner_enrolled(&device_id(&holder)) {
            out.push((holder, cred.key.clone()));
        }
    }
    out.sort();
    out
}

/// ASK-ROUTE, the receivers: every device holding a phone chip key, but the
/// asker. Empty when the asker may not ask.
pub fn receivers_in(store: &Store, engine: &Engine, asker: &DeviceKey) -> Vec<(DeviceKey, PublicKey)> {
    if !may_ask(engine, asker) {
        return Vec::new();
    }
    chip_keys(store, engine).into_iter().filter(|(d, _)| d != asker).collect()
}

/// ASK-RANK and table 2: whether a phone may be asked for `ask` at all, for an
/// ask from `asker`: only the kinds a phone's card shows, each of which rank 2
/// may sign. A key added on the phone's approval must be held on the
/// asking device (D8); anything the phrase alone may sign never routes.
pub fn payload_offered(ask: &AskPayload, asker: &DeviceKey) -> bool {
    match ask {
        AskPayload::LockdownOff { device, .. } => device == asker,
        AskPayload::Object(o) => object_offered(o, asker),
    }
}

fn object_offered(o: &Object, asker: &DeviceKey) -> bool {
    match o {
        Object::Enrol { .. }
        | Object::Freeze { .. }
        | Object::Remove { .. }
        | Object::Grant(_)
        | Object::Exception { .. }
        | Object::AuthKey { .. }
        | Object::OwnedKey { .. } => true,
        // D8: only a key held on the asker, and never a phrase or a key held
        // elsewhere (those need the phrase).
        Object::CredAdd { cred } => cred.kind != CredKind::Phrase && cred.held_on.as_ref() == Some(asker),
        // One run, asked by the asker itself. No other answer goes to a
        // phone this way.
        Object::Answer { scope: Some(g), .. } => {
            matches!(g.verb, GrantVerb::Run { .. }) && g.from == Grantee::Device(*asker)
        }
        // A rank-2 freeze is lifted only by the phrase; a lower one by rank 2.
        Object::Unfreeze { .. } => false,
        Object::Batch { items } => {
            items.iter().all(|i| !matches!(i.object, Object::Answer { .. }) && object_offered(&i.object, asker))
        }
        _ => false,
    }
}

/// Decode and check an ask that arrived from the link peer `peer`: an
/// `OwnerAsk` signed by that very device (a device is believed only about
/// itself), its signature good. Nothing else is believed of it here.
pub fn decode_ask(raw: &[u8], peer: &DeviceKey) -> Option<Signed> {
    let s = Signed::decode(raw).ok()?;
    if s.object.kind() != Kind::OwnerAsk || s.signer.device_key().as_ref() != Some(peer) {
        return None;
    }
    s.verify_signature(&tunlion_objects::Ed25519).ok()?;
    Some(s)
}

/// The asked payload of a decoded ask.
pub fn payload(ask: &Signed) -> Option<&AskPayload> {
    match &ask.object {
        Object::OwnerAsk { ask, .. } => Some(ask),
        _ => None,
    }
}

/// When an ask dated `at` is too old or too far ahead for this clock (the
/// phone drops it: ASK_TTL plus SKEW behind, or SKEW ahead).
pub fn stale(at: u64, now: u64) -> bool {
    at > now.saturating_add(SKEW as u64) || now.saturating_sub(at) > (ASK_TTL + SKEW) as u64
}

/// This device's own name for `key`, from its device records.
pub fn record_name(dir: &Path, key: &DeviceKey) -> Option<String> {
    crate::recv::store::DeviceStore::open(dir).devices_snapshot().ok()?.iter().find_map(|r| {
        let cert = crate::recv::store::record_cert(&r)?;
        (cert.device_pub == *key).then(|| crate::recv::store::record_label(&r).map(crate::own_enrol::claimed_name))?
    })
}

/// A device an ask goes to: one holding a live rank-2 key held on itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskReceiver {
    pub device: DeviceKey,
    /// This device's name for it.
    pub name: String,
    /// A direct link to it is up now.
    pub online: bool,
}

/// Why a phone declined, as it said over the direct link: display only, a
/// claim the phone makes about itself. The signed `Answer` is the decline;
/// with no link, the reason is [`DeclineReason::Declined`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclineReason {
    Declined,
    WrongNumber,
    CannotShow,
    KeyNotCounting,
    KeyUnusable,
}

/// Where one of this device's asks stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskEvent {
    /// Sent; `offline` names the receivers with no link up now.
    Waiting { offline: Vec<String> },
    /// A phone is showing it.
    Seen { phone: String },
    /// Verified (the fleet verifier, a live key in this view, the exact
    /// object): claim it with [`published`], then publish it.
    Accepted { phone: String, approval: Approval },
    Declined { phone: String, reason: DeclineReason },
    Expired,
    Withdrawn,
}

/// A phone's approval, as the asker holds it after checking it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Approval {
    /// The asked object, signed by the phone's chip key.
    Object(Signed),
    /// The chip key's signature over this device's lockdown-off message.
    LockdownOff { key: PublicKey, sig: Vec<u8> },
}

/// Why an ask was not started or changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskError {
    /// This device has no device key, or its mesh is not readable here.
    NotReady(String),
    /// No phone receives asks from this device now.
    NoReceiver,
    /// A phone cannot show this change (table 2), or rank 2 cannot sign it.
    NotOffered,
    /// The ask is not open: withdrawn, declined, expired, or already published.
    NotOpen,
    Io(String),
}

impl std::fmt::Display for AskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AskError::NotReady(why) => write!(f, "{why}"),
            AskError::NoReceiver => write!(f, "no phone of yours takes requests from this device now"),
            AskError::NotOffered => write!(f, "your phone can't show this change"),
            AskError::NotOpen => write!(f, "that request is no longer open"),
            AskError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AskError {}

fn io(e: std::io::Error) -> AskError {
    AskError::Io(e.to_string())
}

fn own_key(dir: &Path) -> Result<(crate::recv::store::OverlayKey, DeviceKey), AskError> {
    let key = crate::recv::store::OverlayKey::in_dir(dir);
    let me = key.public_key_bytes().map_err(|_| AskError::NotReady("this device has no device key yet".into()))?;
    Ok((key, me))
}

fn open_store(dir: &Path) -> Result<crate::access_store::PersistentAccessStore, AskError> {
    if !crate::access_store::PersistentAccessStore::has_files(dir) {
        return Err(AskError::NotReady("this device holds no mesh yet".into()));
    }
    crate::access_store::PersistentAccessStore::open(dir).map_err(|e| AskError::NotReady(e.to_string()))
}

/// This device's name for `key`, or `a device` (never a key: P6).
pub fn shown_name(dir: &Path, key: &DeviceKey) -> String {
    record_name(dir, key).unwrap_or_else(|| "a device".into())
}

/// The phones that would receive an ask from this device now, by this
/// device's names; `online` when the daemon has a link to one up. Empty: no
/// "Ask my phone" row.
pub fn ask_receivers(dir: &Path, now: u64) -> Vec<AskReceiver> {
    let (Ok((_, me)), Ok(ps)) = (own_key(dir), open_store(dir)) else { return Vec::new() };
    let (b, now_e) = bridged(ps.store(), Some(&me), ps.local_state(), now);
    let engine = engine_of(&b, now_e);
    let linked = book::load(dir).linked_now(now);
    receivers_in(ps.store(), &engine, &me)
        .into_iter()
        .map(|(d, _)| AskReceiver { device: d, name: shown_name(dir, &d), online: linked.contains(&hex::encode(d)) })
        .collect()
}

/// Whether a phone may be asked for `ask` from this device: table 2 and the
/// rank gate (spec D8 for a key added on the phone's approval).
pub fn ask_offered(dir: &Path, ask: &AskPayload) -> bool {
    own_key(dir).is_ok_and(|(_, me)| payload_offered(ask, &me))
}

/// What [`start_ask`] sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskStarted {
    pub ask_id: Hash,
    /// The number this device shows; the phone offers it among three.
    pub number: u8,
    pub receivers: Vec<AskReceiver>,
    pub expires_at: u64,
}

/// Sign an ask for `ask` with this device's key and hand it to the daemon,
/// which pushes it to every receiver while it is open. One open ask per
/// device: an open one is withdrawn first (signed), as a newer ask replaces it
/// on the phone too.
pub fn start_ask(dir: &Path, ask: AskPayload, now: u64) -> Result<AskStarted, AskError> {
    let (key, me) = own_key(dir)?;
    let ps = open_store(dir)?;
    let (b, now_e) = bridged(ps.store(), Some(&me), ps.local_state(), now);
    let engine = engine_of(&b, now_e);
    let receivers: Vec<DeviceKey> = receivers_in(ps.store(), &engine, &me).into_iter().map(|(d, _)| d).collect();
    if receivers.is_empty() {
        return Err(AskError::NoReceiver);
    }
    if !payload_offered(&ask, &me) {
        return Err(AskError::NotOffered);
    }
    let mut nonce = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
        .map_err(|_| AskError::Io("no randomness for the request".into()))?;
    let sign = |m: &[u8]| key.sign(m).map(|s| s.to_vec()).unwrap_or_default();
    let signed = Signed::sign(Object::OwnerAsk { at: now, nonce, ask }, PublicKey::ed25519(me), sign);
    if signed.sig.is_empty() {
        return Err(AskError::NotReady("this device's key did not sign".into()));
    }
    let id = signed.hash();
    let open: Vec<Hash> = book::load(dir)
        .mine
        .iter()
        .filter(|m| m.state == book::MineState::Open)
        .filter_map(|m| crate::access_store::parse_hash_id(&m.id))
        .collect();
    let withdraws: Vec<(Hash, String)> = open
        .iter()
        .map(|o| (*o, hex::encode(Signed::sign(link::decline_object(o), PublicKey::ed25519(me), sign).encode())))
        .collect();
    let raw = signed.encode();
    book::update(dir, now, |b| {
        for (o, w) in withdraws {
            b.close_mine(&o, book::MineState::Withdrawn, Some(w));
        }
        b.start(&id, &raw, &receivers, now);
    })
    .map_err(io)?;
    let linked = book::load(dir).linked_now(now);
    Ok(AskStarted {
        ask_id: id,
        number: number(&id),
        receivers: receivers
            .iter()
            .map(|d| AskReceiver { device: *d, name: shown_name(dir, d), online: linked.contains(&hex::encode(d)) })
            .collect(),
        expires_at: now + ASK_TTL as u64,
    })
}

/// Where this device's ask `ask_id` stands now. An approval is reported only
/// while the ask is open (ASK-CLOSE); a held decline beats it (two phones: a
/// decline held before publishing stops the asker).
pub fn poll_ask(dir: &Path, ask_id: &Hash, now: u64) -> AskEvent {
    let book = book::load(dir);
    let Some(m) = book.mine(ask_id) else { return AskEvent::Expired };
    let name = |hexkey: &str| {
        let key: Option<DeviceKey> = hex::decode(hexkey).ok().and_then(|b| b.try_into().ok());
        key.map(|k| shown_name(dir, &k)).unwrap_or_else(|| "a device".into())
    };
    match m.state {
        book::MineState::Withdrawn => return AskEvent::Withdrawn,
        book::MineState::Expired => return AskEvent::Expired,
        book::MineState::Open | book::MineState::Published | book::MineState::Declined => {}
    }
    if let Some(d) = m.replies.iter().find(|r| r.kind == book::ReplyKind::Decline) {
        return AskEvent::Declined { phone: name(&d.from), reason: link::reason_from(d.reason.as_deref()) };
    }
    if m.state == book::MineState::Open && now >= m.expires_at {
        return AskEvent::Expired;
    }
    if let Some(a) = m.replies.iter().find(|r| r.kind == book::ReplyKind::Approve) {
        if let Some(approval) = a.approval.as_deref().and_then(|t| approval_from_book(m, t)) {
            return AskEvent::Accepted { phone: name(&a.from), approval };
        }
    }
    if let Some(s) = m.replies.iter().find(|r| r.kind == book::ReplyKind::Seen) {
        return AskEvent::Seen { phone: name(&s.from) };
    }
    let linked = book.linked_now(now);
    let offline = m.receivers.iter().filter(|r| !linked.contains(*r)).map(|r| name(r)).collect();
    AskEvent::Waiting { offline }
}

fn approval_from_book(m: &book::Mine, text: &str) -> Option<Approval> {
    let ask = Signed::decode(&hex::decode(&m.ask).ok()?).ok()?;
    match payload(&ask)? {
        AskPayload::Object(_) => Some(Approval::Object(Signed::decode(&hex::decode(text).ok()?).ok()?)),
        AskPayload::LockdownOff { .. } => {
            let v: serde_json::Value = serde_json::from_str(text).ok()?;
            let key = PublicKey { alg: Alg::P256, key: hex::decode(v["key"].as_str()?).ok()? };
            Some(Approval::LockdownOff { key, sig: hex::decode(v["sig"].as_str()?).ok()? })
        }
    }
}

/// Withdraw this device's open ask (Esc, Cancel, Ctrl-C): signed, and told to
/// the phones by the daemon.
pub fn withdraw_ask(dir: &Path, ask_id: &Hash) -> Result<(), AskError> {
    let (key, me) = own_key(dir)?;
    let w = Signed::sign(link::decline_object(ask_id), PublicKey::ed25519(me), |m| {
        key.sign(m).map(|s| s.to_vec()).unwrap_or_default()
    });
    let now = crate::access_store::now_utc_secs();
    let closed =
        book::update(dir, now, |b| b.close_mine(ask_id, book::MineState::Withdrawn, Some(hex::encode(w.encode())))).map_err(io)?;
    if closed {
        Ok(())
    } else {
        Err(AskError::NotOpen)
    }
}

/// Claim the approval of `ask_id` for publishing: Ok only while the ask is
/// open, and then it is closed as published. The caller publishes the object
/// only after an Ok (ASK-CLOSE: nothing after a withdraw, a decline or expiry).
pub fn published(dir: &Path, ask_id: &Hash) -> Result<(), AskError> {
    let now = crate::access_store::now_utc_secs();
    let ok = book::update(dir, now, |b| {
        let declined = b.mine(ask_id).is_some_and(|m| m.replies.iter().any(|r| r.kind == book::ReplyKind::Decline));
        !declined && b.close_mine(ask_id, book::MineState::Published, None)
    })
    .map_err(io)?;
    if ok {
        Ok(())
    } else {
        Err(AskError::NotOpen)
    }
}

/// The card for `ask` on this phone, from its own store, names and clock
/// (spec 10.2). `utc_offset_minutes` gives local time for the ends shown.
pub fn phone_card(dir: &Path, me: &DeviceKey, ask: &Signed, utc_offset_minutes: i32) -> Result<AskCardText, NotShown> {
    phone_card_at(dir, me, ask, utc_offset_minutes, false)
}

/// [`phone_card`] for a card that is no longer open (withdrawn, expired,
/// answered): drawn as it was while it lived, so it keeps its words beside
/// its state line instead of vanishing.
pub fn phone_card_closed(dir: &Path, me: &DeviceKey, ask: &Signed, utc_offset_minutes: i32) -> Result<AskCardText, NotShown> {
    phone_card_at(dir, me, ask, utc_offset_minutes, true)
}

fn phone_card_at(
    dir: &Path,
    me: &DeviceKey,
    ask: &Signed,
    utc_offset_minutes: i32,
    closed: bool,
) -> Result<AskCardText, NotShown> {
    let ps = open_store(dir).map_err(|_| NotShown::UnknownAsker)?;
    let book = book::load(dir);
    let id = hex::encode(ask.hash());
    let received = book.to_me.iter().find(|t| t.id == id).map(|t| t.received);
    let (_, mut now) = bridged(ps.store(), Some(me), ps.local_state(), crate::access_store::now_utc_secs());
    if let (true, Some(r)) = (closed, received) {
        now = now.min(r + ASK_TTL as u64 - 1);
    }
    let names = |k: &DeviceKey| record_name(dir, k);
    let claimed = |_: &DeviceKey| None;
    let got = |_: &Hash| Some(received.unwrap_or(now));
    let view = AskView { store: ps.store(), me: *me, names: &names, claimed: &claimed, received: &got, now };
    card_text(&view, ask, utc_offset_minutes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_objects::{owner_fingerprint, BatchItem, Credential, Ed25519 as Ed};

    const NOW: u64 = 1_800_000_000;

    fn kp(seed: u8) -> (Ed25519KeyPair, DeviceKey) {
        let k = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let p = k.public_key().as_ref().try_into().unwrap();
        (k, p)
    }

    /// A P-256 key's encoding: the store checks its length, nothing here
    /// verifies with it.
    fn p256(seed: u8) -> PublicKey {
        let mut key = vec![seed; 33];
        key[0] = 0x02;
        PublicKey { alg: Alg::P256, key }
    }

    struct World {
        store: Store,
        local: LocalState,
        mac: DeviceKey,
        phone: DeviceKey,
        tablet: DeviceKey,
        pc: DeviceKey,
        stranger: DeviceKey,
    }

    /// The owner's mesh: a Mac with a Touch ID key, a phone and a tablet with
    /// phone chip keys (the tablet's removed later where a test says), a PC
    /// with a rank-1 owner key, and a stranger nobody enrolled.
    fn world(extra: impl FnOnce(&dyn Fn(Object) -> Signed) -> Vec<Signed>) -> World {
        let (phrase, phrase_pub) = kp(1);
        let (_, mac) = kp(10);
        let (_, phone) = kp(11);
        let (_, tablet) = kp(12);
        let (_, pc) = kp(13);
        let (_, stranger) = kp(14);
        let by_phrase = |o: Object| Signed::sign(o, PublicKey::ed25519(phrase_pub), |m| phrase.sign(m).as_ref().to_vec());
        let cred = |kind, key: PublicKey, label: &str, held_on| {
            Object::CredAdd { cred: Credential { kind, key, label: label.into(), held_on } }
        };
        let mut objs = vec![
            by_phrase(Object::Genesis {
                cred: Credential { kind: CredKind::Phrase, key: PublicKey::ed25519(phrase_pub), label: "recovery phrase".into(), held_on: None },
            }),
            by_phrase(Object::Mesh { window: 86_400, until: None }),
        ];
        for d in [mac, phone, tablet, pc] {
            objs.push(by_phrase(Object::Enrol { device: d, until: None, name: None }));
        }
        objs.push(by_phrase(cred(CredKind::Passkey, p256(2), "Mac security chip", Some(mac))));
        objs.push(by_phrase(cred(CredKind::Passkey, p256(3), PHONE_CHIP_LABEL, Some(phone))));
        objs.push(by_phrase(cred(CredKind::Passkey, p256(4), PHONE_CHIP_LABEL, Some(tablet))));
        objs.push(by_phrase(cred(CredKind::Device, PublicKey::ed25519(kp(20).1), "pc key", Some(pc))));
        objs.extend(extra(&by_phrase));
        let mut store = Store::new(owner_fingerprint(&PublicKey::ed25519(phrase_pub)));
        for s in &objs {
            store.insert(&s.encode(), &Ed).unwrap();
        }
        let mut local = LocalState::default();
        local.set_root_hash(*store.root());
        local.last_heard = NOW;
        local.explicit_only = Some(false);
        World { store, local, mac, phone, tablet, pc, stranger }
    }

    fn receivers(w: &World, asker: &DeviceKey) -> Vec<DeviceKey> {
        let (b, now_e) = bridged(&w.store, Some(&w.phone), &w.local, NOW);
        let engine = engine_of(&b, now_e);
        receivers_in(&w.store, &engine, asker).into_iter().map(|(d, _)| d).collect()
    }

    #[test]
    fn only_phones_receive_and_only_the_owners_devices_ask() {
        let w = world(|_| vec![]);
        let mut both = vec![w.phone, w.tablet];
        both.sort();
        assert_eq!(receivers(&w, &w.mac), both, "the phones, not the Mac's own chip key nor the rank-1 key");
        assert_eq!(receivers(&w, &w.pc), both);
        assert_eq!(receivers(&w, &w.phone), vec![w.tablet], "never the asker itself");
        assert!(receivers(&w, &w.stranger).is_empty(), "a device that is not the owner's asks nobody");
    }

    #[test]
    fn a_frozen_asker_asks_nobody_and_a_frozen_phone_receives_nothing() {
        let w = world(|p| vec![p(Object::Freeze { device: [0; 32] })]);
        assert_eq!(receivers(&w, &w.mac).len(), 2, "a freeze of another device changes nothing");
        let (_, mac) = kp(10);
        let (_, tablet) = kp(12);
        let w = world(|p| vec![p(Object::Freeze { device: mac }), p(Object::Freeze { device: tablet })]);
        assert!(receivers(&w, &w.mac).is_empty(), "a cut asker");
        assert_eq!(receivers(&w, &w.pc), vec![w.phone], "a cut phone receives nothing");
    }

    #[test]
    fn a_removed_chip_key_receives_nothing() {
        let w = world(|p| vec![p(Object::CredRm { key: p256(4), keep: vec![] })]);
        assert_eq!(receivers(&w, &w.mac), vec![w.phone]);
    }

    #[test]
    fn a_chip_label_not_declared_by_the_phrase_does_not_make_a_phone() {
        // the Mac's chip key re-declared with the phone label by itself: only
        // the phrase's declaration names a phone
        let w = world(|_| vec![]);
        let (b, now_e) = bridged(&w.store, Some(&w.phone), &w.local, NOW);
        let engine = engine_of(&b, now_e);
        let keys = chip_keys(&w.store, &engine);
        assert!(keys.iter().all(|(d, _)| *d != w.mac));
    }

    #[test]
    fn the_table_decides_what_a_phone_is_asked() {
        let mac = kp(10).1;
        let other = kp(13).1;
        let key = |held_on| Object::CredAdd {
            cred: Credential { kind: CredKind::Passkey, key: p256(9), label: "Touch ID".into(), held_on },
        };
        let offered = |o: Object| payload_offered(&AskPayload::Object(Box::new(o)), &mac);
        assert!(offered(Object::Enrol { device: other, until: None, name: None }));
        assert!(offered(Object::Freeze { device: other }));
        assert!(offered(Object::Remove { device: other }));
        assert!(offered(key(Some(mac))), "D8: a key held on the asker");
        assert!(!offered(key(Some(other))), "a key held elsewhere needs the phrase");
        assert!(!offered(key(None)), "a roaming key needs the phrase");
        assert!(!offered(Object::CredRm { key: p256(9), keep: vec![] }), "removing a key needs the phrase");
        assert!(!offered(Object::Unfreeze { freeze: [0; 32] }));
        assert!(!offered(Object::MeshName { name: "x".into(), at: 1 }));
        assert!(offered(Object::Batch {
            items: vec![BatchItem { queued_by: mac, object: Object::Freeze { device: other } }]
        }));
        assert!(!offered(Object::Batch {
            items: vec![BatchItem { queued_by: mac, object: Object::Unfreeze { freeze: [0; 32] } }]
        }));
        let lock = |device| payload_offered(&AskPayload::LockdownOff { challenge: [0; 32], device }, &mac);
        assert!(lock(mac));
        assert!(!lock(other), "lockdown off only on the asking device");
    }

    #[test]
    fn an_ask_counts_only_from_the_link_it_names() {
        let (k, mac) = kp(10);
        let other = kp(11).1;
        let ask = Signed::sign(
            Object::OwnerAsk { at: NOW, nonce: [1; 16], ask: AskPayload::LockdownOff { challenge: [0; 32], device: mac } },
            PublicKey::ed25519(mac),
            |m| k.sign(m).as_ref().to_vec(),
        );
        assert!(decode_ask(&ask.encode(), &mac).is_some());
        assert!(decode_ask(&ask.encode(), &other).is_none(), "relayed by another device");
        let mut bad = ask.clone();
        bad.sig[0] ^= 1;
        assert!(decode_ask(&bad.encode(), &mac).is_none());
    }

    #[test]
    fn an_ask_too_old_or_from_the_future_is_stale() {
        assert!(!stale(NOW, NOW));
        assert!(!stale(NOW - (ASK_TTL + SKEW) as u64, NOW));
        assert!(stale(NOW - (ASK_TTL + SKEW) as u64 - 1, NOW));
        assert!(!stale(NOW + SKEW as u64, NOW));
        assert!(stale(NOW + SKEW as u64 + 1, NOW));
        // the phone's clock 20 minutes ahead of the asker's: the ask is
        // dated 20 minutes back, within ASK_TTL plus SKEW
        assert!(!stale(NOW, NOW + 20 * 60));
    }
}
