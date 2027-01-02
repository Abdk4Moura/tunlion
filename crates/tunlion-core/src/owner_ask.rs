//! "Ask my phone", the phone's side over the FFI: the cards, the answer
//! through this phone's chip key, the local history, and the flood row's
//! freeze. Every sentence the app shows comes from here or from
//! `filament_peerloop::owner_ask::card` (P3): the app writes none of its own.

use std::path::Path;

use filament_peerloop::owner_ask::{self as oa, book, link, Approval, DeclineReason};
use tunlion_objects::{AskPayload, DeviceKey, Hash, Object, PublicKey, Signed};

use crate::owner_key::{self, OwnerPrompt, OwnerSigner};
use crate::CoreError;

/// Where a card stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerAskState {
    Open,
    Replaced,
    Withdrawn,
    Expired,
    AnsweredElsewhere,
    Accepted,
    Declined,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerAskCard {
    pub ask_id: String,
    pub title: String,
    pub sub: String,
    pub detail: Vec<String>,
    pub warn: Option<String>,
    pub caution: String,
    pub question: String,
    pub choices: Vec<u8>,
    pub state: OwnerAskState,
    pub state_line: Option<String>,
    pub expires_at: u64,
    pub asker_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerAskFlood {
    pub asker_key: String,
    pub line: String,
    pub freeze_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerAskNotice {
    pub tag: String,
    pub title: String,
    pub body: String,
    pub public_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerAsks {
    pub cards: Vec<OwnerAskCard>,
    pub floods: Vec<OwnerAskFlood>,
    pub notices: Vec<OwnerAskNotice>,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OwnerAskResult {
    Accepted,
    Declined,
    WrongNumber,
    Cancelled,
    Gone,
    KeyNotCounting,
    KeyUnusable,
    AcceptedUndelivered,
    /// The chip did not sign this time; the card stays open to try again.
    ChipFailed,
    /// The card changed (a newer request replaced it) a moment ago, or it
    /// was never on screen: nothing was signed; check it and choose again.
    NotYet,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerAskAnswer {
    pub result: OwnerAskResult,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnerAskHistoryRow {
    pub title: String,
    pub outcome: String,
    pub at: u64,
    pub at_text: String,
}

/// The lock screen's words: no names (android 9.2).
pub const PUBLIC_TEXT: &str = "A request is waiting";

/// The phone's result lines (spec section 4, and 10.11 for the rows section 4 leaves open).
pub mod lines {
    pub fn accepted(asker: &str) -> String {
        format!("Accepted. Sent to {asker}.")
    }
    pub fn undelivered(asker: &str) -> String {
        format!("Accepted, but {asker} stopped waiting. Nothing was used.")
    }
    pub const DECLINED: &str = "Declined. Nothing was signed.";
    pub fn wrong_number(asker: &str) -> String {
        format!("That isn't the number on {asker}. Nothing was signed.")
    }
    pub const CANCELLED: &str = "Fingerprint was cancelled. Nothing was signed.";
    pub const GONE: &str = "No longer waiting";
    pub const KEY_NOT_COUNTING: &str = "This phone's owner key doesn't count now. Nothing was signed.";
    pub const KEY_UNUSABLE: &str = "This phone's owner key needs setting up again.";
    pub const NOT_YET: &str = "This request just changed. Check it, then choose again.";
    pub const CHIP_FAILED: &str = "This phone's security chip didn't sign. Nothing was signed. Try again.";
    pub const REPLACED: &str = "Replaced by a newer request";
    pub const WITHDRAWN: &str = "Withdrawn";
    pub const EXPIRED: &str = "Expired";
    pub fn flood(asker: &str, n: usize) -> String {
        format!("{asker} asked {n} times in 10 minutes. If that wasn't you, {asker} may not be in your hands.")
    }
    pub fn freeze_label(asker: &str) -> String {
        format!("Freeze {asker}\u{2026}")
    }
    pub fn frozen(device: &str) -> String {
        format!("{device} is frozen. Its sessions are closing now.")
    }
    pub fn freeze_cancelled() -> String {
        "Fingerprint was cancelled. Nothing was frozen.".into()
    }
    pub fn not_shown(reason: &str) -> String {
        let why = match reason {
            "rate_limited" => "asked too often",
            "too_many" => "too many waiting",
            "unsupported" => "this phone can't show that change",
            _ => "not one of your devices",
        };
        format!("Not shown: {why}")
    }
    pub fn outcome(word: &str) -> String {
        match word {
            "accepted" => "Accepted".into(),
            "declined" => "Declined".into(),
            "expired" => "Expired".into(),
            "withdrawn" => "Withdrawn".into(),
            w => not_shown(w.strip_prefix("not_shown:").unwrap_or(w)),
        }
    }
}

fn me(dir: &Path) -> Result<(filament_peerloop::recv::store::OverlayKey, DeviceKey), CoreError> {
    let key = filament_peerloop::recv::store::OverlayKey::in_dir(dir);
    let me = key.public_key_bytes().map_err(|_| CoreError::Identity("this phone has no device key yet".into()))?;
    Ok((key, me))
}

fn parse_id(id: &str) -> Result<Hash, CoreError> {
    filament_peerloop::access_store::parse_hash_id(id.trim())
        .ok_or_else(|| CoreError::Usage("the ask id must be 64 hex characters".into()))
}

fn key_of(hexkey: &str) -> Option<DeviceKey> {
    hex::decode(hexkey).ok()?.try_into().ok()
}

/// This phone's name for a device: its own record, else `a device (fp8)`.
fn name(dir: &Path, key: &DeviceKey) -> String {
    let short = &filament_peerloop::access_store::device_id(key)[..8];
    match oa::record_name(dir, key) {
        Some(n) => oa::card::isolate(&n),
        None => format!("a device ({short})"),
    }
}

/// W7 local time for a history row, from the card module's formatter.
fn at_text(at: u64, now: u64, utc_offset_minutes: i32) -> String {
    oa::card::local_time(at, now, utc_offset_minutes).unwrap_or_default()
}

/// Every ask on this phone now, its cards, flood rows and notices.
/// An offset of a day or more is a caller's mistake, never a time zone.
fn check_offset(utc_offset_minutes: i32) -> Result<(), CoreError> {
    if utc_offset_minutes.unsigned_abs() >= 24 * 60 {
        return Err(CoreError::Usage("the UTC offset must be less than 24 hours".into()));
    }
    Ok(())
}

pub(crate) fn asks(dir: &Path, utc_offset_minutes: i32) -> Result<OwnerAsks, CoreError> {
    check_offset(utc_offset_minutes)?;
    let (_, me) = me(dir)?;
    let now = filament_peerloop::access_store::now_utc_secs();
    let b = book::update(dir, now, |b| {
        if b.offset_minutes != Some(utc_offset_minutes) {
            b.offset_minutes = Some(utc_offset_minutes);
        }
        b.clone()
    })
    .map_err(|e| CoreError::Io(e.to_string()))?;
    let mut cards = Vec::new();
    let mut notices = Vec::new();
    for t in &b.to_me {
        let (Some(asker), Ok(raw)) = (key_of(&t.asker), hex::decode(&t.ask)) else { continue };
        let Ok(ask) = Signed::decode(&raw) else { continue };
        let card = if t.state == book::ToMeState::Open {
            oa::phone_card(dir, &me, &ask, utc_offset_minutes)
        } else {
            oa::phone_card_closed(dir, &me, &ask, utc_offset_minutes)
        };
        let Ok(card) = card else { continue };
        let id = ask.hash();
        let who = name(dir, &asker);
        let (state, state_line) = match t.state {
            book::ToMeState::Open => (OwnerAskState::Open, None),
            book::ToMeState::Replaced => (OwnerAskState::Replaced, Some(lines::REPLACED.to_string())),
            book::ToMeState::Withdrawn => (OwnerAskState::Withdrawn, Some(lines::WITHDRAWN.to_string())),
            book::ToMeState::Expired => (OwnerAskState::Expired, Some(lines::EXPIRED.to_string())),
            book::ToMeState::Accepted => (OwnerAskState::Accepted, Some(lines::accepted(&who))),
            book::ToMeState::Declined => (OwnerAskState::Declined, Some(lines::DECLINED.to_string())),
            book::ToMeState::AcceptedUndelivered => (OwnerAskState::Accepted, Some(lines::undelivered(&who))),
        };
        if state == OwnerAskState::Open {
            notices.push(OwnerAskNotice {
                tag: t.asker.clone(),
                title: card.title.clone(),
                body: card.sub.clone(),
                public_text: PUBLIC_TEXT.into(),
            });
        }
        cards.push(OwnerAskCard {
            ask_id: hex::encode(id),
            title: card.title,
            sub: card.sub,
            detail: card.detail,
            warn: card.warn,
            caution: card.caution,
            question: card.question,
            choices: oa::choices(&id).to_vec(),
            state,
            state_line,
            expires_at: t.received + oa::ASK_TTL as u64,
            asker_key: t.asker.clone(),
        });
    }
    // One notification per asker: the newest open card's.
    notices.reverse();
    let mut seen = std::collections::BTreeSet::new();
    notices.retain(|n| seen.insert(n.tag.clone()));
    let floods = b
        .floods
        .iter()
        .filter_map(|f| {
            let asker = key_of(&f.asker)?;
            let who = name(dir, &asker);
            let shown = b.to_me.iter().filter(|t| t.asker == f.asker).count();
            Some(OwnerAskFlood {
                asker_key: f.asker.clone(),
                line: lines::flood(&who, shown + f.arrivals.len()),
                freeze_label: lines::freeze_label(&who),
            })
        })
        .collect();
    Ok(OwnerAsks { cards, floods, notices, generation: b.generation })
}

pub(crate) fn generation(dir: &Path) -> u64 {
    book::load(dir).generation
}

/// The card or its notification is on screen: tell the asker "seen".
pub(crate) fn mark_shown(dir: &Path, ask_id: &str) -> Result<(), CoreError> {
    let id = parse_id(ask_id)?;
    let now = filament_peerloop::access_store::now_utc_secs();
    book::update(dir, now, |b| b.mark_shown(&id)).map_err(|e| CoreError::Io(e.to_string()))?;
    Ok(())
}

/// Sign this phone's decline of `id` with its device key and record it.
fn decline(dir: &Path, id: &Hash, reason: DeclineReason, now: u64) -> Result<bool, CoreError> {
    let (key, me) = me(dir)?;
    let d = Signed::sign(link::decline_object(id), PublicKey::ed25519(me), |m| {
        key.sign(m).map(|s| s.to_vec()).unwrap_or_default()
    });
    if d.sig.is_empty() {
        return Err(CoreError::Identity("this phone's device key did not sign".into()));
    }
    let frame = link::decline_frame(id, &d, reason);
    book::update(dir, now, |b| b.answer(id, false, frame, now)).map_err(|e| CoreError::Io(e.to_string()))
}

/// The person's answer to the card `ask_id`. `accept` with the right number:
/// the chip key signs exactly the asked object (or this device's lockdown-off
/// message) after the prompt built from the card. A wrong number or a decline:
/// a signed decline by this phone's device key, no prompt.
pub(crate) fn answer(
    dir: &Path,
    ask_id: &str,
    number: u8,
    accept: bool,
    signer: &dyn OwnerSigner,
) -> Result<OwnerAskAnswer, CoreError> {
    answer_at(dir, ask_id, number, accept, signer, book::now_ms())
}

/// `answer` for a pick made at `picked_ms` (UTC milliseconds), the instant
/// the replacement grace is measured against.
fn answer_at(
    dir: &Path,
    ask_id: &str,
    number: u8,
    accept: bool,
    signer: &dyn OwnerSigner,
    picked_ms: u64,
) -> Result<OwnerAskAnswer, CoreError> {
    let id = parse_id(ask_id)?;
    let (_, me) = me(dir)?;
    let now = filament_peerloop::access_store::now_utc_secs();
    let b = book::load(dir);
    let Some(t) = b.to_me.iter().find(|t| t.id == hex::encode(id)).cloned() else {
        return Ok(OwnerAskAnswer { result: OwnerAskResult::Gone, line: lines::GONE.into() });
    };
    if !b.open_to_me(&id, now) {
        return Ok(OwnerAskAnswer { result: OwnerAskResult::Gone, line: lines::GONE.into() });
    }
    // Only a card that is on screen is answered, and not in the moment after
    // it replaced another: a pick meant for the old card never applies here.
    if !t.shown || b.just_replaced(&id, picked_ms) {
        return Ok(OwnerAskAnswer { result: OwnerAskResult::NotYet, line: lines::NOT_YET.into() });
    }
    let asker = key_of(&t.asker).ok_or_else(|| CoreError::Io("the book names no asker".into()))?;
    let who = name(dir, &asker);
    let done = |result, line: String| Ok(OwnerAskAnswer { result, line });
    if !accept {
        return if decline(dir, &id, DeclineReason::Declined, now)? {
            done(OwnerAskResult::Declined, lines::DECLINED.into())
        } else {
            done(OwnerAskResult::Gone, lines::GONE.into())
        };
    }
    if !oa::matches(&id, number) {
        return if decline(dir, &id, DeclineReason::WrongNumber, now)? {
            done(OwnerAskResult::WrongNumber, lines::wrong_number(&who))
        } else {
            done(OwnerAskResult::Gone, lines::GONE.into())
        };
    }
    // The chip key must count in this phone's own view before any prompt.
    let Ok(public) = owner_key::ready_key(dir) else {
        decline(dir, &id, DeclineReason::KeyNotCounting, now)?;
        return done(OwnerAskResult::KeyNotCounting, lines::KEY_NOT_COUNTING.into());
    };
    // The asker must still be one of the owner's uncut devices, and this
    // phone still its receiver, in this phone's own view at signing time.
    if !still_routed(dir, &me, &asker) {
        return done(OwnerAskResult::Gone, lines::GONE.into());
    }
    let ask = Signed::decode(&hex::decode(&t.ask).map_err(|e| CoreError::Io(e.to_string()))?)
        .map_err(|_| CoreError::Io("the held ask does not decode".into()))?;
    // The prompt is the card as shown: the same function and the same offset.
    let offset = b.offset_minutes.unwrap_or(0);
    let card = oa::phone_card(dir, &me, &ask, offset).map_err(|_| CoreError::Refused("this phone can't show that change".into()))?;
    // The last screen before signing carries the warning and the caution
    // first, then the detail, within the prompt's line cap.
    let mut lines_shown: Vec<String> = card.warn.iter().cloned().collect();
    lines_shown.push(card.caution.clone());
    lines_shown.extend(card.detail.iter().cloned());
    let prompt = OwnerPrompt { title: card.title, detail: oa::prompt_detail(&lines_shown), subtitle: card.sub };
    let signer = Recording { inner: signer, last: std::sync::Mutex::new(None) };
    let signer = &signer;
    let key = PublicKey { alg: tunlion_objects::Alg::P256, key: public.to_vec() };
    let signed = match oa::payload(&ask) {
        Some(AskPayload::Object(o)) => owner_key::sign_owner_object(dir, (**o).clone(), signer, prompt).map(Approval::Object),
        Some(AskPayload::LockdownOff { challenge, device }) => {
            let message = filament_peerloop::access_gate::lockdown_off_message(challenge, device);
            owner_key::chip_assert(&public, &message, signer, prompt).map(|sig| Approval::LockdownOff { key, sig })
        }
        None => return Err(CoreError::Refused("not an ask".into())),
    };
    let approval = match signed {
        Ok(a) => a,
        Err(CoreError::Cancelled) => return done(OwnerAskResult::Cancelled, lines::CANCELLED.into()),
        // Only a key the platform says is gone ends the ask; anything else
        // leaves the card open to try again.
        Err(_) if signer.invalidated() => {
            decline(dir, &id, DeclineReason::KeyUnusable, now)?;
            return done(OwnerAskResult::KeyUnusable, lines::KEY_UNUSABLE.into());
        }
        Err(_) => return done(OwnerAskResult::ChipFailed, lines::CHIP_FAILED.into()),
    };
    // ASK-BIND: what was signed is exactly what was asked.
    if let (Approval::Object(s), Some(AskPayload::Object(o))) = (&approval, oa::payload(&ask)) {
        if s.object != **o {
            return Err(CoreError::Refused("the signed object differs from the ask; nothing was sent".into()));
        }
    }
    // The prompt may have been up for minutes: the asker must still ask and
    // this phone still receive now, or the signature is dropped unsent.
    if !still_routed(dir, &me, &asker) {
        return done(OwnerAskResult::Gone, lines::GONE.into());
    }
    let frame = link::approval_frame(&id, &approval);
    let after = filament_peerloop::access_store::now_utc_secs();
    let recorded = book::update(dir, after, |b| b.answer(&id, true, frame, after)).map_err(|e| CoreError::Io(e.to_string()))?;
    if recorded {
        done(OwnerAskResult::Accepted, lines::accepted(&who))
    } else {
        // Closed while the prompt was up (withdrawn, replaced or expired):
        // the signature is dropped here, never sent.
        done(OwnerAskResult::AcceptedUndelivered, lines::undelivered(&who))
    }
}

/// Whether `asker` still asks and this phone still receives, in this phone's
/// own view now.
fn still_routed(dir: &Path, me: &DeviceKey, asker: &DeviceKey) -> bool {
    let Ok(ps) = filament_peerloop::access_store::PersistentAccessStore::open_shared(dir) else { return false };
    let (b, now) = oa::bridged(ps.store(), Some(me), ps.local_state(), filament_peerloop::access_store::now_utc_secs());
    let engine = oa::engine_of(&b, now);
    oa::receivers_in(ps.store(), &engine, asker).iter().any(|(d, _)| d == me)
}

/// The app's signer, noting whether the platform said the key is gone.
struct Recording<'a> {
    inner: &'a dyn OwnerSigner,
    last: std::sync::Mutex<Option<bool>>,
}

impl Recording<'_> {
    fn invalidated(&self) -> bool {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) == Some(true)
    }
}

impl OwnerSigner for Recording<'_> {
    fn sign(&self, message: Vec<u8>, prompt: OwnerPrompt) -> Result<Vec<u8>, crate::owner_key::OwnerSignError> {
        let r = self.inner.sign(message, prompt);
        let gone = matches!(r, Err(crate::owner_key::OwnerSignError::KeyInvalidated));
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(gone);
        r
    }
}

/// The last 30 days of asks on this phone, newest first.
pub(crate) fn history(dir: &Path, utc_offset_minutes: i32) -> Result<Vec<OwnerAskHistoryRow>, CoreError> {
    check_offset(utc_offset_minutes)?;
    let now = filament_peerloop::access_store::now_utc_secs();
    let mut rows: Vec<OwnerAskHistoryRow> = book::load(dir)
        .history
        .iter()
        .map(|h| OwnerAskHistoryRow {
            title: if h.title.is_empty() { "A change this phone can't show".into() } else { h.title.clone() },
            outcome: lines::outcome(&h.outcome),
            at: h.at,
            at_text: at_text(h.at, now, utc_offset_minutes),
        })
        .collect();
    rows.sort_by(|a, b| b.at.cmp(&a.at));
    Ok(rows)
}

/// The flood row's freeze: this phone's chip key signs `Freeze { device }`
/// after its prompt, and it is recorded here for gossip to carry.
pub(crate) fn freeze_device(dir: &Path, device_key: &str, signer: &dyn OwnerSigner) -> Result<String, CoreError> {
    let device = key_of(device_key.trim()).ok_or_else(|| CoreError::Usage("the device key must be 64 hex characters".into()))?;
    let who = name(dir, &device);
    let prompt = OwnerPrompt {
        title: format!("Freeze {who}"),
        detail: "Its sessions close everywhere now, and nothing it signs counts.".into(),
        subtitle: String::new(),
    };
    let signed = match owner_key::sign_owner_object(dir, Object::Freeze { device }, signer, prompt) {
        Ok(s) => s,
        Err(CoreError::Cancelled) => return Ok(lines::freeze_cancelled()),
        Err(e) => return Err(e),
    };
    let mut ps = filament_peerloop::access_store::PersistentAccessStore::open(dir).map_err(|e| CoreError::Io(e.to_string()))?;
    ps.insert_signed(&signed).map_err(|e| CoreError::Refused(format!("the freeze was not recorded: {e}")))?;
    // The daemon running here decides on the store: tell it what changed.
    let _ = tunlion_client::tell_daemon_access_changed(dir, tunlion_client::Confirm::Wait);
    Ok(lines::frozen(&who))
}

#[cfg(test)]
mod tests {
    use super::*;
    use filament_peerloop::access_store::PersistentAccessStore;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use std::sync::Mutex;
    use tunlion_objects::{CredKind, Credential};
    use tunlion_owner_proof::phrase::RecoveryPhrase;

    struct SoftChip {
        key: SigningKey,
        prompts: Mutex<Vec<OwnerPrompt>>,
        fail: Mutex<Option<crate::owner_key::OwnerSignError>>,
    }

    impl SoftChip {
        fn new(seed: u8) -> SoftChip {
            SoftChip { key: SigningKey::from_bytes(&[seed; 32].into()).unwrap(), prompts: Mutex::new(Vec::new()), fail: Mutex::new(None) }
        }
        fn public(&self) -> [u8; 33] {
            self.key.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
        }
    }

    impl OwnerSigner for SoftChip {
        fn sign(&self, message: Vec<u8>, prompt: OwnerPrompt) -> Result<Vec<u8>, crate::owner_key::OwnerSignError> {
            self.prompts.lock().unwrap().push(prompt);
            if let Some(e) = self.fail.lock().unwrap().take() {
                return Err(e);
            }
            let sig: Signature = self.key.sign(&message);
            Ok(sig.to_der().as_bytes().to_vec())
        }
    }

    /// A phone with its chip key set up and a Mac, both the owner's devices,
    /// each with its own directory and store.
    fn pair() -> (tempfile::TempDir, DeviceKey, tempfile::TempDir, DeviceKey, SoftChip) {
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let pk = sk.public_key();
        let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
        let dev = |dir: &Path| {
            filament_peerloop::recv::store::OverlayKey::new(dir.join(filament_peerloop::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap()
        };
        let (phone_dir, mac_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (phone, mac) = (dev(phone_dir.path()), dev(mac_dir.path()));
        let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
        let base = [
            Object::Genesis { cred },
            Object::Mesh { window: 7 * 24 * 3600, until: None },
            Object::Enrol { device: phone, until: None, name: None },
            Object::Enrol { device: mac, until: None, name: None },
        ];
        for d in [phone_dir.path(), mac_dir.path()] {
            let mut ps = PersistentAccessStore::open(d).unwrap();
            ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
            for o in base.clone() {
                ps.insert_signed(&by_owner(o)).unwrap();
            }
        }
        let chip = SoftChip::new(9);
        let words = phrase.words().join(" ");
        owner_key::enrol(phone_dir.path(), &chip.public(), &words, &chip).unwrap();
        // The Mac hears of the phone's chip key as gossip would carry it.
        let objs: Vec<Signed> = PersistentAccessStore::open(phone_dir.path()).unwrap().store().iter().map(|(_, s)| s.clone()).collect();
        let mut ps = PersistentAccessStore::open(mac_dir.path()).unwrap();
        for s in objs {
            let _ = ps.insert_signed(&s);
        }
        chip.prompts.lock().unwrap().clear();
        (phone_dir, phone, mac_dir, mac, chip)
    }

    fn device_sign(dir: &Path) -> impl Fn(&[u8]) -> Option<[u8; 64]> + '_ {
        move |m: &[u8]| filament_peerloop::recv::store::OverlayKey::new(dir.join(filament_peerloop::recv::store::OVERLAY_KEY_FILE)).sign(m).ok()
    }

    /// One trip: the Mac's daemon pushes its open ask, the phone takes it.
    fn deliver_ask(mac_dir: &Path, mac: DeviceKey, phone_dir: &Path, phone: DeviceKey) -> &'static str {
        let frames = link::due_frames(mac_dir, &[(phone, format!("p{}", rand_tag()))]);
        let frame = frames.iter().map(|(_, f)| f).find(|f| f["type"] == link::ASK).expect("an ask frame").clone();
        let title = |a: &Signed| oa::phone_card(phone_dir, &phone, a, 0).ok().map(|c| c.title);
        let out = link::on_ask(phone_dir, &phone, &mac, &frame, &device_sign(phone_dir), &title).1;
        // The app puts the card on screen; past the replacement grace.
        show_all(phone_dir);
        out
    }

    fn show_all(p: &Path) {
        for c in asks(p, 0).unwrap().cards {
            mark_shown(p, &c.ask_id).unwrap();
        }
        book::update(p, 0, |b| b.to_me.iter_mut().for_each(|t| t.shown_at_ms = t.shown_at_ms.saturating_sub(book::REPLACED_GRACE_MS))).unwrap();
    }

    /// The prompt's description for a card: warn, caution, then detail.
    fn prompt_of(c: &OwnerAskCard) -> String {
        let mut l: Vec<String> = c.warn.iter().cloned().collect();
        l.push(c.caution.clone());
        l.extend(c.detail.iter().cloned());
        oa::prompt_detail(&l)
    }

    fn deliver_reply(phone_dir: &Path, phone: DeviceKey, mac_dir: &Path, mac: DeviceKey) {
        let frames = link::due_frames(phone_dir, &[(mac, format!("m{}", rand_tag()))]);
        for (_, f) in frames.iter().filter(|(_, f)| f["type"] == link::REPLY) {
            if let Some(ack) = link::on_reply(mac_dir, &mac, &phone, f) {
                link::on_ack(phone_dir, &mac, &ack);
            }
        }
    }

    /// A fresh link id per trip, so the push interval never holds a frame back.
    fn rand_tag() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }

    /// P5 and ASK-BIND end to end: the Mac asks to add a laptop; the phone's
    /// card, its prompt and the signed object agree; the Mac holds the
    /// approval only as the exact object, publishes it once, and never after.
    #[test]
    fn the_signed_object_is_the_card_and_the_asker_takes_it_once() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let laptop: DeviceKey = [2; 32];
        let now = filament_peerloop::access_store::now_utc_secs();
        assert_eq!(oa::ask_receivers(m, now).iter().map(|r| r.device).collect::<Vec<_>>(), vec![phone]);
        let started = oa::start_ask(m, AskPayload::Object(Box::new(Object::Enrol { device: laptop, until: None, name: None })), now).unwrap();
        assert_eq!(deliver_ask(m, mac, p, phone), "card");
        assert_eq!(deliver_ask(m, mac, p, phone), "duplicate", "a re-push shows nothing new");

        // The app's offset (UTC+2): the card, its notification and the
        // prompt all render with it.
        let asks = asks(p, 120).unwrap();
        let card = &asks.cards[0];
        assert_eq!(card.title, "Add a device (02020202) to your devices");
        assert_eq!((asks.notices[0].title.as_str(), asks.notices[0].body.as_str()), (card.title.as_str(), card.sub.as_str()));
        assert!(card.choices.contains(&started.number) && card.choices.len() == 3);
        assert_eq!(asks.notices[0].public_text, PUBLIC_TEXT);

        let a = answer(p, &card.ask_id, started.number, true, &chip).unwrap();
        assert_eq!(a.result, OwnerAskResult::Accepted, "{}", a.line);
        let prompts = chip.prompts.lock().unwrap().clone();
        assert_eq!(prompts.len(), 1, "one touch");
        assert_eq!((prompts[0].title.as_str(), prompts[0].subtitle.as_str()), (card.title.as_str(), card.sub.as_str()));
        assert_eq!(prompts[0].detail, prompt_of(card));

        deliver_reply(p, phone, m, mac);
        match oa::poll_ask(m, &started.ask_id, now) {
            oa::AskEvent::Accepted { approval: oa::Approval::Object(s), .. } => {
                assert_eq!(s.object, Object::Enrol { device: laptop, until: None, name: None }, "the exact object");
                assert_eq!(s.signer.key, chip.public().to_vec());
            }
            e => panic!("{e:?}"),
        }
        assert!(oa::published(m, &started.ask_id).is_ok());
        assert!(oa::published(m, &started.ask_id).is_err(), "once");
        // The approval left the phone's outbox once the Mac took it.
        assert!(book::load(p).to_me.iter().all(|t| t.outbox.is_none()));
        // Answered: a second answer signs nothing.
        assert_eq!(answer(p, &card.ask_id, started.number, true, &chip).unwrap().result, OwnerAskResult::Gone);
        assert_eq!(chip.prompts.lock().unwrap().len(), 1);
    }

    /// A wrong number declines with no prompt, and the asker can publish nothing.
    #[test]
    fn a_wrong_number_declines_without_a_prompt() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let started = oa::start_ask(m, AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })), now).unwrap();
        deliver_ask(m, mac, p, phone);
        let card = asks(p, 0).unwrap().cards.remove(0);
        let wrong = *card.choices.iter().find(|n| **n != started.number).unwrap();
        let a = answer(p, &card.ask_id, wrong, true, &chip).unwrap();
        assert_eq!(a.result, OwnerAskResult::WrongNumber);
        assert!(chip.prompts.lock().unwrap().is_empty(), "no fingerprint for a wrong number");
        deliver_reply(p, phone, m, mac);
        assert!(matches!(
            oa::poll_ask(m, &started.ask_id, now),
            oa::AskEvent::Declined { reason: oa::DeclineReason::WrongNumber, .. }
        ));
        assert!(oa::published(m, &started.ask_id).is_err(), "nothing after a decline");
    }

    /// A cancelled fingerprint leaves the card live; a withdraw closes it, and
    /// the phone signs nothing after.
    #[test]
    fn a_cancel_keeps_the_card_and_a_withdraw_closes_it() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let started = oa::start_ask(m, AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })), now).unwrap();
        deliver_ask(m, mac, p, phone);
        let id = asks(p, 0).unwrap().cards[0].ask_id.clone();
        *chip.fail.lock().unwrap() = Some(crate::owner_key::OwnerSignError::Cancelled);
        assert_eq!(answer(p, &id, started.number, true, &chip).unwrap().result, OwnerAskResult::Cancelled);
        assert_eq!(asks(p, 0).unwrap().cards[0].state, OwnerAskState::Open);
        oa::withdraw_ask(m, &started.ask_id).unwrap();
        let frames = link::due_frames(m, &[(phone, "w".into())]);
        let w = frames.iter().find(|(_, f)| f["type"] == link::WITHDRAW).expect("a withdraw frame");
        link::on_withdraw(p, &mac, &w.1);
        assert_eq!(asks(p, 0).unwrap().cards[0].state, OwnerAskState::Withdrawn);
        assert_eq!(answer(p, &id, started.number, true, &chip).unwrap().result, OwnerAskResult::Gone);
        assert_eq!(chip.prompts.lock().unwrap().len(), 1, "only the cancelled prompt");
    }

    /// Lockdown off: the chip key signs this Mac's lockdown-off message, and
    /// the Mac holds it only as a signature its own view verifies.
    #[test]
    fn lockdown_off_through_the_phone() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let challenge = [7; 32];
        let started = oa::start_ask(m, AskPayload::LockdownOff { challenge, device: mac }, now).unwrap();
        deliver_ask(m, mac, p, phone);
        let card = asks(p, 0).unwrap().cards.remove(0);
        assert!(card.title.starts_with("Turn lockdown off on "), "{}", card.title);
        assert_eq!(answer(p, &card.ask_id, started.number, true, &chip).unwrap().result, OwnerAskResult::Accepted);
        deliver_reply(p, phone, m, mac);
        match oa::poll_ask(m, &started.ask_id, now) {
            oa::AskEvent::Accepted { approval: oa::Approval::LockdownOff { key, sig }, .. } => {
                use tunlion_objects::Verifier as _;
                let msg = filament_peerloop::access_gate::lockdown_off_message(&challenge, &mac);
                assert!(link::approval_verifier().verify(&key, &msg, &sig));
                let other = filament_peerloop::access_gate::lockdown_off_message(&challenge, &phone);
                assert!(!link::approval_verifier().verify(&key, &other, &sig), "good for this device only");
            }
            e => panic!("{e:?}"),
        }
    }

    /// C1: an end on the card and in the prompt is the same local time.
    #[test]
    fn the_prompt_uses_the_cards_offset() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let until = now + 3 * 86_400;
        let started = oa::start_ask(m, AskPayload::Object(Box::new(Object::Enrol { device: [5; 32], until: Some(until), name: None })), now).unwrap();
        deliver_ask(m, mac, p, phone);
        let card = asks(p, 330).unwrap().cards.remove(0);
        answer(p, &card.ask_id, started.number, true, &chip).unwrap();
        let prompt = chip.prompts.lock().unwrap()[0].clone();
        assert_eq!(prompt.detail, prompt_of(&card), "same words, same offset");
        let utc = asks(p, 0).unwrap();
        assert_ne!(utc.cards[0].detail, card.detail, "the offset is really applied");
    }

    /// A transient chip error leaves the card open; only an invalidated key
    /// ends the ask with key_unusable.
    #[test]
    fn only_an_invalidated_key_ends_the_ask() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let started = oa::start_ask(m, AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })), now).unwrap();
        deliver_ask(m, mac, p, phone);
        let id = asks(p, 0).unwrap().cards[0].ask_id.clone();
        *chip.fail.lock().unwrap() = Some(crate::owner_key::OwnerSignError::Failed { reason: "busy".into() });
        assert_eq!(answer(p, &id, started.number, true, &chip).unwrap().result, OwnerAskResult::ChipFailed);
        assert_eq!(asks(p, 0).unwrap().cards[0].state, OwnerAskState::Open, "try again");
        *chip.fail.lock().unwrap() = Some(crate::owner_key::OwnerSignError::KeyInvalidated);
        assert_eq!(answer(p, &id, started.number, true, &chip).unwrap().result, OwnerAskResult::KeyUnusable);
        assert_eq!(asks(p, 0).unwrap().cards[0].state, OwnerAskState::Declined);
        deliver_reply(p, phone, m, mac);
        assert!(matches!(
            oa::poll_ask(m, &started.ask_id, now),
            oa::AskEvent::Declined { reason: oa::DeclineReason::KeyUnusable, .. }
        ));
    }

    /// The asker cut after the card appeared: the phone signs nothing.
    #[test]
    fn a_cut_asker_gets_no_signature() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let started = oa::start_ask(m, AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })), now).unwrap();
        deliver_ask(m, mac, p, phone);
        let id = asks(p, 0).unwrap().cards[0].ask_id.clone();
        // the owner freezes the Mac with the phone's own key, from the flood row
        freeze_device(p, &hex::encode(mac), &chip).unwrap();
        let before = chip.prompts.lock().unwrap().len();
        assert_eq!(answer(p, &id, started.number, true, &chip).unwrap().result, OwnerAskResult::Gone);
        assert_eq!(chip.prompts.lock().unwrap().len(), before, "no prompt");
    }

    #[test]
    fn an_offset_of_a_day_or_more_is_refused() {
        let (phone_dir, ..) = pair();
        assert!(matches!(asks(phone_dir.path(), 24 * 60), Err(CoreError::Usage(_))));
        assert!(matches!(asks(phone_dir.path(), -24 * 60), Err(CoreError::Usage(_))));
        assert!(matches!(history(phone_dir.path(), 9000), Err(CoreError::Usage(_))));
        assert!(asks(phone_dir.path(), -(23 * 60 + 59)).is_ok());
    }

    /// The asker cut while the prompt was up: the signature is dropped.
    #[test]
    fn a_cut_during_the_prompt_drops_the_signature() {
        struct CutDuring<'a> {
            chip: &'a SoftChip,
            dir: &'a Path,
            mac: DeviceKey,
            phrase_cut: &'a (dyn Fn(&Path, DeviceKey) + Sync),
        }
        impl OwnerSigner for CutDuring<'_> {
            fn sign(&self, message: Vec<u8>, prompt: OwnerPrompt) -> Result<Vec<u8>, crate::owner_key::OwnerSignError> {
                (self.phrase_cut)(self.dir, self.mac);
                self.chip.sign(message, prompt)
            }
        }
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let started = oa::start_ask(m, AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })), now).unwrap();
        deliver_ask(m, mac, p, phone);
        let id = asks(p, 0).unwrap().cards[0].ask_id.clone();
        // While the prompt is up, a freeze of the Mac arrives (signed by the
        // phone's own key here, as gossip would carry the owner's).
        let cut = |dir: &Path, mac: DeviceKey| {
            let other = SoftChip::new(9);
            let public = owner_key::ready_key(dir).unwrap();
            let f = owner_key::chip_sign_as(&public, Object::Freeze { device: mac }, &other, OwnerPrompt { title: String::new(), detail: String::new(), subtitle: String::new() }).unwrap();
            filament_peerloop::access_store::PersistentAccessStore::open(dir).unwrap().insert_signed(&f).unwrap();
        };
        let signer = CutDuring { chip: &chip, dir: p, mac, phrase_cut: &cut };
        assert_eq!(answer(p, &id, started.number, true, &signer).unwrap().result, OwnerAskResult::Gone);
        assert!(book::load(p).to_me.iter().all(|t| t.outbox.is_none()), "nothing to send");
    }

    /// Savant: no answer without the card on screen, none in the moment after
    /// a newer ask replaced it, and the prompt carries the warning first.
    #[test]
    fn a_card_is_answered_only_once_shown_and_settled() {
        let (phone_dir, phone, mac_dir, mac, chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        let key = Object::CredAdd {
            cred: tunlion_objects::Credential {
                kind: CredKind::Passkey,
                key: PublicKey { alg: tunlion_objects::Alg::P256, key: chip.public().to_vec() },
                label: "Touch ID".into(),
                held_on: Some(mac),
            },
        };
        let first = oa::start_ask(m, AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })), now).unwrap();
        let frames = link::due_frames(m, &[(phone, "g1".into())]);
        let title = |a: &Signed| oa::phone_card(p, &phone, a, 0).ok().map(|c| c.title);
        link::on_ask(p, &phone, &mac, &frames[0].1, &device_sign(p), &title);
        let id1 = asks(p, 0).unwrap().cards[0].ask_id.clone();
        assert_eq!(answer(p, &id1, first.number, true, &chip).unwrap().result, OwnerAskResult::NotYet, "never shown");
        mark_shown(p, &id1).unwrap();
        // A newer ask from the same Mac replaces it.
        let second = oa::start_ask(m, AskPayload::Object(Box::new(key)), now).unwrap();
        let frames = link::due_frames(m, &[(phone, "g2".into())]);
        let f = frames.iter().find(|(_, f)| f["type"] == link::ASK).unwrap();
        link::on_ask(p, &phone, &mac, &f.1, &device_sign(p), &title);
        let cards = asks(p, 0).unwrap().cards;
        let new = cards.iter().find(|c| c.state == OwnerAskState::Open).unwrap().clone();
        assert_eq!(answer(p, &id1, first.number, true, &chip).unwrap().result, OwnerAskResult::Gone, "the old card");
        mark_shown(p, &new.ask_id).unwrap();
        // The pick's instant is given, not read off the clock: a slow run
        // never carries "too soon" past the grace.
        let shown = book::load(p).to_me.iter().find(|t| t.id == new.ask_id).unwrap().shown_at_ms;
        let last_moment = shown + book::REPLACED_GRACE_MS - 1;
        assert_eq!(answer_at(p, &new.ask_id, second.number, true, &chip, last_moment).unwrap().result, OwnerAskResult::NotYet, "too soon");
        assert!(chip.prompts.lock().unwrap().is_empty());
        let settled = shown + book::REPLACED_GRACE_MS;
        assert_eq!(answer_at(p, &new.ask_id, second.number, true, &chip, settled).unwrap().result, OwnerAskResult::Accepted);
        let prompt = chip.prompts.lock().unwrap()[0].clone();
        assert!(prompt.detail.starts_with("An owner key can approve changes to all your devices.\nOnly accept what you just started on"), "{}", prompt.detail);
    }

    /// An expired card stays, reading Expired, instead of vanishing.
    #[test]
    fn an_expired_card_reads_expired() {
        let (phone_dir, phone, mac_dir, mac, _chip) = pair();
        let (p, m) = (phone_dir.path(), mac_dir.path());
        let now = filament_peerloop::access_store::now_utc_secs();
        oa::start_ask(m, AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })), now).unwrap();
        deliver_ask(m, mac, p, phone);
        book::update(p, now, |b| b.to_me[0].received -= oa::ASK_TTL as u64).unwrap();
        let cards = asks(p, 0).unwrap().cards;
        assert_eq!(cards.len(), 1);
        assert_eq!((cards[0].state, cards[0].state_line.as_deref()), (OwnerAskState::Expired, Some(lines::EXPIRED)));
    }

    /// Only the owner's devices ask: a device the phone's store does not hold
    /// as owner-enrolled gets no card.
    #[test]
    fn a_stranger_gets_no_card() {
        let (phone_dir, phone, _mac_dir, _mac, _chip) = pair();
        let stranger_dir = tempfile::tempdir().unwrap();
        let k = filament_peerloop::recv::store::OverlayKey::new(stranger_dir.path().join(filament_peerloop::recv::store::OVERLAY_KEY_FILE));
        let stranger = k.public_key_bytes().unwrap();
        let ask = Signed::sign(
            Object::OwnerAsk { at: filament_peerloop::access_store::now_utc_secs(), nonce: [1; 16], ask: AskPayload::Object(Box::new(Object::Freeze { device: [4; 32] })) },
            PublicKey::ed25519(stranger),
            |m| k.sign(m).unwrap().to_vec(),
        );
        let frame = serde_json::json!({ "type": link::ASK, "ask": hex::encode(ask.encode()) });
        let title = |_: &Signed| Some("t".to_string());
        let out = link::on_ask(phone_dir.path(), &phone, &stranger, &frame, &device_sign(phone_dir.path()), &title);
        assert_eq!(out, (None, "unknown_asker"));
        assert!(asks(phone_dir.path(), 0).unwrap().cards.is_empty());
    }

    #[test]
    fn every_phone_line_is_plain() {
        let all = [
            lines::accepted("Mac"),
            lines::undelivered("Mac"),
            lines::DECLINED.into(),
            lines::wrong_number("Mac"),
            lines::CANCELLED.into(),
            lines::GONE.into(),
            lines::KEY_NOT_COUNTING.into(),
            lines::KEY_UNUSABLE.into(),
            lines::REPLACED.into(),
            lines::flood("Mac", 7),
            lines::freeze_label("Mac"),
            lines::frozen("Mac"),
            lines::freeze_cancelled(),
            lines::outcome("not_shown:rate_limited"),
            lines::outcome("accepted"),
            PUBLIC_TEXT.into(),
        ];
        for l in all {
            assert!(!l.contains('\u{2014}') && !l.contains(" \u{2013} "), "{l}");
            assert!(!l.contains("UTC"), "{l}");
        }
        assert_eq!(lines::wrong_number("Mac"), "That isn't the number on Mac. Nothing was signed.");
        assert_eq!(lines::outcome("not_shown:rate_limited"), "Not shown: asked too often");
        assert_eq!(lines::flood("Mac", 7), "Mac asked 7 times in 10 minutes. If that wasn't you, Mac may not be in your hands.");
    }

    /// TEST-ONLY: the phone's person, for the two-daemon gate
    /// (cli/tests/ask-phone-daemons.sh). Never shipped: it is an ignored test
    /// the gate runs from the test binary, with a software chip key in place
    /// of the phone's Keystore key. `TL_ASK_HARNESS` picks what it does:
    /// - `seed`: one owner store for the asker and the phone
    ///   (`TL_ASKER_DIR`, `TL_PHONE_DIR`): the phrase, both devices enrolled,
    ///   the phone's chip key enrolled through the core as the app does;
    /// - `answer`: wait for an open card on `TL_PHONE_DIR` (up to `TL_WAIT`
    ///   seconds), put it on screen, and answer it: `TL_ACTION` = accept,
    ///   decline or wrong (a wrong number);
    /// - `cards`: print each card's id and state.
    #[test]
    #[ignore = "driven by cli/tests/ask-phone-daemons.sh"]
    fn two_daemon_harness() {
        use std::path::PathBuf;
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let chip = SoftChip::new(9);
        match env("TL_ASK_HARNESS").as_str() {
            "seed" => {
                let (asker_dir, phone_dir) = (PathBuf::from(env("TL_ASKER_DIR")), PathBuf::from(env("TL_PHONE_DIR")));
                let dev = |dir: &Path| {
                    filament_peerloop::recv::store::OverlayKey::new(dir.join(filament_peerloop::recv::store::OVERLAY_KEY_FILE)).public_key_bytes().unwrap()
                };
                let (asker, phone) = (dev(&asker_dir), dev(&phone_dir));
                let phrase = RecoveryPhrase::generate().unwrap();
                let sk = phrase.signing_key();
                let pk = sk.public_key();
                let by_owner = |o: Object| Signed::sign(o, pk.clone(), |m| sk.sign(m).to_vec());
                let cred = Credential { kind: CredKind::Phrase, key: pk.clone(), label: "phrase".into(), held_on: None };
                let base = [
                    Object::Genesis { cred },
                    Object::Mesh { window: 7 * 24 * 3600, until: None },
                    Object::Enrol { device: phone, until: None, name: None },
                    Object::Enrol { device: asker, until: None, name: None },
                ];
                for d in [&phone_dir, &asker_dir] {
                    let mut ps = PersistentAccessStore::open(d).unwrap();
                    ps.set_root(tunlion_objects::owner_fingerprint(&pk)).unwrap();
                    for o in base.clone() {
                        ps.insert_signed(&by_owner(o)).unwrap();
                    }
                }
                owner_key::enrol(&phone_dir, &chip.public(), &phrase.words().join(" "), &chip).unwrap();
                let objs: Vec<Signed> = PersistentAccessStore::open(&phone_dir).unwrap().store().iter().map(|(_, s)| s.clone()).collect();
                let mut ps = PersistentAccessStore::open(&asker_dir).unwrap();
                for s in objs {
                    let _ = ps.insert_signed(&s);
                }
                for (d, me) in [(&phone_dir, phone), (&asker_dir, asker)] {
                    let mut ps = PersistentAccessStore::open(d).unwrap();
                    ps.record_heard(filament_peerloop::access_store::now_utc_secs()).unwrap();
                    // As `setup` leaves a device's store: in force.
                    ps.mark_setup_complete_and_activate(&me).unwrap();
                }
                println!("seeded asker={} phone={}", hex::encode(asker), hex::encode(phone));
            }
            "answer" => {
                let dir = PathBuf::from(env("TL_PHONE_DIR"));
                let wait: u64 = env("TL_WAIT").parse().unwrap();
                let action = env("TL_ACTION");
                let until = std::time::Instant::now() + std::time::Duration::from_secs(wait);
                let card = loop {
                    if let Some(c) = asks(&dir, 0).unwrap().cards.into_iter().find(|c| c.state == OwnerAskState::Open) {
                        break c;
                    }
                    assert!(std::time::Instant::now() < until, "no open card on the phone within {wait} s");
                    std::thread::sleep(std::time::Duration::from_millis(200));
                };
                // The card is on screen (the asker hears "seen"), past the
                // replacement grace, as a person reads it before they pick.
                mark_shown(&dir, &card.ask_id).unwrap();
                book::update(&dir, 0, |b| {
                    b.to_me.iter_mut().for_each(|t| t.shown_at_ms = t.shown_at_ms.saturating_sub(book::REPLACED_GRACE_MS))
                })
                .unwrap();
                std::thread::sleep(std::time::Duration::from_secs(3));
                let id = parse_id(&card.ask_id).unwrap();
                let right = tunlion_access::owner_ask::number(&id);
                let pick = if action == "wrong" { *card.choices.iter().find(|n| **n != right).unwrap() } else { right };
                let a = answer(&dir, &card.ask_id, pick, action != "decline", &chip).unwrap();
                println!("answered {} {:?}: {}", card.ask_id, a.result, a.line);
            }
            "cards" => {
                let dir = PathBuf::from(env("TL_PHONE_DIR"));
                for c in asks(&dir, 0).unwrap().cards {
                    println!("card {} {:?}", c.ask_id, c.state);
                }
            }
            other => panic!("unknown TL_ASK_HARNESS {other}"),
        }
    }
}
