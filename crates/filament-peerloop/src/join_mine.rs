//! Join key, my device (option B): a device that joined with a join key asks
//! the owner to make it one of the owner's own devices.
//!
//! A join key alone only ever makes a temporary member (`Redeem`). When the
//! person at the joining device chooses "one of my devices", the device joins
//! as a temporary member first, as always, then signs one
//! [`Object::OwnerAsk`] with its own device key carrying exactly
//! `Enrol { device: itself, until: None }`. That is the whole request: no
//! display text, no new object kind. The owner answers on one of their own
//! devices with the usual owner proof (Touch ID, the phone's chip key, the
//! recovery phrase): the approval IS the owner-signed `Enrol`, published like
//! any other. A decline is an owner device's signed `Answer { request: the
//! ask, scope: None }`. Silence is neither: the ask expires and the device
//! stays temporary.
//!
//! Binding: an ask counts only when its payload enrols its own signer
//! ([`subject`]), so a device asks only about itself (a device is believed
//! only about itself), and the approval names that exact key. The owner's
//! screen names the key's short form and the number both sides derive from
//! the ask's hash, so the person compares them with the joining device.
//!
//! Fail closed: the request grants nothing. Only an `Enrol` signed by a live
//! owner credential makes an own device (the engine's `owner_enrolled`), and
//! [`approval`] refuses unless the ask is open, unexpired, undeclined, and
//! its signer is a current, uncut, temporary (key-joined) member.
//!
//! Carrier: the access store's gossip, only between members. A key-joined
//! device sends its own join ask to owner-enrolled peers; owner-enrolled
//! devices pass it on among themselves; nobody else ever sees one
//! (`access_store::object_visible_to_scope`).

use std::path::Path;

use anyhow::{anyhow, bail, Result};
use tunlion_access::Engine;
use tunlion_objects::{AskPayload, DeviceKey, Hash, Kind, Object, PublicKey, Signed, Store};

use crate::access_store::{device_id, PersistentAccessStore};
use crate::owner_ask::{bridged, engine_of};

/// How long a join ask stays answerable: one hour from when it was made, as
/// a shell request (it yields more than a shell would).
pub const TTL: u64 = tunlion_access::requests::SHELL_TTL as u64;

/// Clock slack: an ask dated further ahead than this is not shown.
pub const SKEW: u64 = tunlion_access::requests::SKEW as u64;

/// The device a join ask asks to make one of the owner's devices: `Some`
/// only for an `OwnerAsk` whose payload is exactly `Enrol { device, until:
/// None }` and whose signer is that device's own key.
pub fn subject(s: &Signed) -> Option<DeviceKey> {
    let Object::OwnerAsk { ask: AskPayload::Object(o), .. } = &s.object else { return None };
    let Object::Enrol { device, until: None } = o.as_ref() else { return None };
    (s.signer.device_key().as_ref() == Some(device)).then_some(*device)
}

/// When a join ask was made, by the asker's clock.
fn made_at(s: &Signed) -> u64 {
    match &s.object {
        Object::OwnerAsk { at, .. } => *at,
        _ => 0,
    }
}

/// The number both sides show for an ask (10 to 99): the joining device
/// prints it, the owner's screen asks for it.
pub fn number(ask: &Hash) -> u8 {
    tunlion_access::owner_ask::number(ask)
}

/// Three numbers for a phone card, the right one among them.
pub fn choices(ask: &Hash) -> [u8; 3] {
    tunlion_access::owner_ask::choices(ask)
}

/// The short form of a device key every screen shows (8 hex).
pub fn short(key: &DeviceKey) -> String {
    device_id(key)[..8].to_string()
}

/// [`short`] in two groups of four, as sentences show it: "81eb 37bf".
pub fn short_spaced(key: &DeviceKey) -> String {
    let k = short(key);
    format!("{} {}", &k[..4], &k[4..])
}

/// Where one join ask stands, in one device's view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskState {
    /// Open: the owner has not answered.
    Waiting,
    /// The device is one of the owner's devices now (an owner-signed `Enrol`).
    Approved,
    /// An owner device declined it. The device stays temporary.
    Declined,
    /// Nobody answered within [`TTL`]. The device stays temporary.
    Expired,
    /// Withdrawn, replaced by a newer ask, or its device is no longer a
    /// temporary member (its key membership ended, or it was frozen or
    /// removed). Nothing can approve it.
    Closed,
}

/// Whether `engine` counts `d` as a current temporary member: admitted by a
/// key, in the mesh, not cut, and not already one of the owner's devices.
fn temporary_member(engine: &Engine, d: &DeviceKey) -> bool {
    let id = device_id(d);
    engine.device_ok(&id) && !engine.owner_enrolled(&id) && engine.key_join(&id).is_some() && engine.in_mesh(&id)
}

/// The answers naming `ask`: (declined by an owner device, withdrawn by its asker).
fn answers(store: &Store, engine: &Engine, ask: &Hash, asker: &DeviceKey) -> (bool, bool) {
    let mut declined = false;
    let mut withdrawn = false;
    for (_, s) in store.of_kind(Kind::Answer) {
        let Object::Answer { request, scope: None } = &s.object else { continue };
        if request != ask {
            continue;
        }
        match s.signer.device_key() {
            Some(d) if d == *asker => withdrawn = true,
            Some(d) if engine.owner_enrolled(&device_id(&d)) => declined = true,
            _ => {}
        }
    }
    (declined, withdrawn)
}

/// When `dev`'s current key membership began: its latest redemption's time.
fn joined_at(store: &Store, dev: &DeviceKey) -> u64 {
    store
        .of_kind(Kind::Redeem)
        .filter_map(|(_, s)| match &s.object {
            Object::Redeem { device, at, .. } if device == dev => Some(*at),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

/// Whether an owner device declined an ask `dev` made during its current
/// membership. A decline sticks to the device, not to one ask: no later ask
/// from it is shown or approved until its membership ends and it joins
/// again (a newer redemption), or the owner enrols it directly (`tunlion
/// enrol`, which needs no ask).
pub fn declined_device(store: &Store, engine: &Engine, dev: &DeviceKey) -> bool {
    let since = joined_at(store, dev);
    store.of_kind(Kind::OwnerAsk).any(|(h, s)| {
        subject(s) == Some(*dev) && made_at(s) >= since && answers(store, engine, h, dev).0
    })
}

/// The state of the join ask `ask` in this store at `now` (this device's
/// effective clock). `None` when `ask` is not a held join ask.
///
/// Precedence: a live owner-signed `Enrol` of the device is `Approved` even
/// when a decline is also held (the owner's signed yes, and `tunlion enrol`,
/// stand). That is sound only because both approval paths check the ask
/// against a freshly read store after the person's answer and again after
/// the owner proof returns, just before publishing: an approval signed while
/// a decline was already held here is never published by this device.
pub fn state(store: &Store, engine: &Engine, ask: &Hash, now: u64) -> Option<AskState> {
    let s = store.get(ask)?;
    let dev = subject(s)?;
    let id = device_id(&dev);
    if engine.owner_enrolled(&id) {
        return Some(AskState::Approved);
    }
    let (declined, withdrawn) = answers(store, engine, ask, &dev);
    if declined || declined_device(store, engine, &dev) {
        return Some(AskState::Declined);
    }
    let at = made_at(s);
    let newer = store
        .of_kind(Kind::OwnerAsk)
        .any(|(h, o)| h != ask && subject(o) == Some(dev) && (made_at(o), *h) > (at, *ask));
    if withdrawn || newer || !temporary_member(engine, &dev) {
        return Some(AskState::Closed);
    }
    if now > at.saturating_add(TTL) {
        return Some(AskState::Expired);
    }
    Some(AskState::Waiting)
}

/// An open join ask, as an owner's device shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAsk {
    pub ask: Hash,
    pub device: DeviceKey,
    /// The key's groups the device joined into.
    pub groups: Vec<String>,
    pub made_at: u64,
    pub expires_at: u64,
    pub number: u8,
}

/// Every open join ask in this store, oldest first, one per device: what an
/// owner's device lists. Never one dated more than [`SKEW`] ahead of `now`.
pub fn open_asks(store: &Store, engine: &Engine, now: u64) -> Vec<OpenAsk> {
    let mut out: Vec<OpenAsk> = store
        .of_kind(Kind::OwnerAsk)
        .filter_map(|(h, s)| {
            let dev = subject(s)?;
            let at = made_at(s);
            if at > now.saturating_add(SKEW) || state(store, engine, h, now)? != AskState::Waiting {
                return None;
            }
            let groups = engine.key_join(&device_id(&dev)).map(|(_, g)| g.into_iter().collect()).unwrap_or_default();
            Some(OpenAsk { ask: *h, device: dev, groups, made_at: at, expires_at: at.saturating_add(TTL), number: number(h) })
        })
        .collect();
    out.sort_by_key(|a| (a.made_at, a.ask));
    out
}

/// What the owner signs to approve `ask`: exactly the asked `Enrol`, and
/// only while the ask is open. Everything else is refused with the reason.
pub fn approval(store: &Store, engine: &Engine, ask: &Hash, now: u64) -> Result<(DeviceKey, Object)> {
    let s = store.get(ask).ok_or_else(|| anyhow!("no such request to be one of your devices"))?;
    let dev = subject(s).ok_or_else(|| anyhow!("that is not a request to be one of your devices"))?;
    match state(store, engine, ask, now) {
        Some(AskState::Waiting) => {}
        Some(AskState::Approved) => bail!("{} is already one of your devices", short(&dev)),
        Some(AskState::Declined) => bail!("that request was declined; nothing was signed"),
        Some(AskState::Expired) => bail!("that request expired; nothing was signed"),
        Some(AskState::Closed) | None => bail!("that request is closed; nothing was signed"),
    }
    if made_at(s) > now.saturating_add(SKEW) {
        bail!("that request is dated ahead of this device's clock; nothing was signed");
    }
    Ok((dev, Object::Enrol { device: dev, until: None }))
}

/// Whether `picked` is the number the joining device shows for `ask`: the
/// one matching rule every approving surface uses (phone and terminal).
pub fn number_matches(ask: &Hash, picked: u8) -> bool {
    tunlion_access::owner_ask::matches(ask, picked)
}

/// Find the held join ask an id names: its full 64-hex hash, or a unique
/// prefix of at least 8 hex characters. Closed ones are found too, so an
/// answer to one says why it is closed.
pub fn resolve(store: &Store, engine: &Engine, id: &str, now: u64) -> Option<Hash> {
    let id = id.trim().to_ascii_lowercase();
    if id.len() < 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if let Some(h) = crate::access_store::parse_hash_id(&id) {
        return store.get(&h).and_then(subject).map(|_| h);
    }
    let _ = (engine, now);
    let mut hits = store
        .of_kind(Kind::OwnerAsk)
        .filter(|(h, s)| subject(s).is_some() && hex::encode(h).starts_with(&id))
        .map(|(h, _)| *h);
    let first = hits.next()?;
    hits.next().is_none().then_some(first)
}

/// The signed join ask for `me` at `now`.
pub fn sign_ask(me: DeviceKey, now: u64, sign: &dyn Fn(&[u8]) -> Vec<u8>) -> Result<Signed> {
    let mut nonce = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
        .map_err(|_| anyhow!("no randomness for the request"))?;
    let ask = AskPayload::Object(Box::new(Object::Enrol { device: me, until: None }));
    let signed = Signed::sign(Object::OwnerAsk { at: now, nonce, ask }, PublicKey::ed25519(me), sign);
    if signed.sig.is_empty() {
        bail!("this device's key did not sign");
    }
    Ok(signed)
}

/// What [`file`] filed: the ask and what the joining device shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filed {
    pub ask: Hash,
    pub number: u8,
    /// This device's short key.
    pub device: String,
    pub expires_at: u64,
}

fn self_key(dir: &Path) -> Result<(crate::recv::store::OverlayKey, DeviceKey)> {
    let key = crate::recv::store::OverlayKey::new(dir.join("overlay.ed25519"));
    let me = key.public_key_bytes().map_err(|e| anyhow!("this device's key: {e}"))?;
    Ok((key, me))
}

/// On the joining device, after a key join and the person's "one of my
/// devices": sign the ask and record it for gossip to carry. Refused unless
/// this device is a temporary member now (an ephemeral key's member is
/// refused too: it leaves, it is never one of the owner's devices). An open
/// ask is returned as it is, never filed twice.
pub fn file(dir: &Path, clock_now: u64) -> Result<Filed> {
    let (key, me) = self_key(dir)?;
    let mut ps = PersistentAccessStore::open(dir)?;
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), clock_now);
    let engine = engine_of(&b, now);
    if !temporary_member(&engine, &me) {
        bail!("this device is not a temporary member of a mesh, so there is nothing to ask");
    }
    if crate::authkey_access::is_self_ephemeral_key_joined(ps.store(), &me, ps.local_state(), clock_now) {
        bail!("this join key makes temporary devices only, so it cannot make one of your devices");
    }
    if declined_device(ps.store(), &engine, &me) {
        bail!("the owner declined this device, so it does not ask again until it joins again");
    }
    if let Some((h, at)) = latest_open(ps.store(), &engine, &me, now) {
        return Ok(Filed { ask: h, number: number(&h), device: short(&me), expires_at: at.saturating_add(TTL) });
    }
    drop(engine);
    let sign = |m: &[u8]| key.sign(m).map(|s| s.to_vec()).unwrap_or_default();
    let signed = sign_ask(me, now, &sign)?;
    ps.insert_signed(&signed)?;
    let h = signed.hash();
    Ok(Filed { ask: h, number: number(&h), device: short(&me), expires_at: now.saturating_add(TTL) })
}

fn latest_open(store: &Store, engine: &Engine, me: &DeviceKey, now: u64) -> Option<(Hash, u64)> {
    store
        .of_kind(Kind::OwnerAsk)
        .filter(|(_, s)| subject(s) == Some(*me))
        .filter(|(h, _)| state(store, engine, h, now) == Some(AskState::Waiting))
        .map(|(h, s)| (*h, made_at(s)))
        .max_by_key(|(h, at)| (*at, *h))
}

/// This device's own latest join ask and where it stands, for the joining
/// device's "waiting for your approval" state. `None` when it never asked.
pub fn mine(dir: &Path, clock_now: u64) -> Option<(Filed, AskState)> {
    let (_, me) = self_key(dir).ok()?;
    let ps = PersistentAccessStore::open(dir).ok()?;
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), clock_now);
    let engine = engine_of(&b, now);
    let (h, at) = ps
        .store()
        .of_kind(Kind::OwnerAsk)
        .filter(|(_, s)| subject(s) == Some(me))
        .map(|(h, s)| (*h, made_at(s)))
        .max_by_key(|(h, at)| (*at, *h))?;
    let st = state(ps.store(), &engine, &h, now)?;
    Some((Filed { ask: h, number: number(&h), device: short(&me), expires_at: at.saturating_add(TTL) }, st))
}

/// On one of the owner's devices: decline `ask` with this device's signed
/// `Answer { request: ask, scope: None }`. Only an owner-enrolled device
/// declines; the asker's own answer would be a withdraw.
pub fn decline(dir: &Path, ask: &Hash, clock_now: u64) -> Result<DeviceKey> {
    let (key, me) = self_key(dir)?;
    let mut ps = PersistentAccessStore::open(dir)?;
    let (b, now) = bridged(ps.store(), Some(&me), ps.local_state(), clock_now);
    let engine = engine_of(&b, now);
    if !engine.owner_enrolled(&device_id(&me)) {
        bail!("only one of the owner's devices can decline it");
    }
    let dev = ps.store().get(ask).and_then(subject).ok_or_else(|| anyhow!("no such request to be one of your devices"))?;
    if state(ps.store(), &engine, ask, now) != Some(AskState::Waiting) {
        bail!("that request is no longer waiting");
    }
    drop(engine);
    let sign = |m: &[u8]| key.sign(m).map(|s| s.to_vec()).unwrap_or_default();
    let signed = Signed::sign(Object::Answer { request: *ask, scope: None }, PublicKey::ed25519(me), sign);
    if signed.sig.is_empty() {
        bail!("this device's key did not sign");
    }
    ps.insert_signed(&signed)?;
    Ok(dev)
}

/// Gossip: whether a join ask arriving from a member peer is taken. Only a
/// join ask ([`subject`]) whose device is a temporary member in this view,
/// dated no more than [`SKEW`] past `now`, sent by that device itself or by
/// one of the owner's devices passing it on.
pub fn gossip_takes(
    s: &Signed,
    engine: &Engine,
    now: u64,
    from_owner_device: bool,
    from_key_member: Option<&DeviceKey>,
) -> bool {
    let Some(dev) = subject(s) else { return false };
    // The joiner chooses `at`: never one dated beyond this device's clock.
    if (now > 0 && made_at(s) > now.saturating_add(SKEW)) || !temporary_member(engine, &dev) {
        return false;
    }
    from_owner_device || from_key_member == Some(&dev)
}

/// The words, one source for every surface (P3).
pub mod words {
    use super::*;

    /// The join-time question on the joining device. Enter is temporary.
    pub const QUESTION: &str =
        "Make this one of your own devices? The mesh owner approves that on one of their devices; until then it is temporary.";

    /// The joining device's waiting line.
    pub fn waiting(f: &Filed) -> String {
        format!(
            "Waiting for your approval. On one of your devices, approve {} with the number {}:  tunlion requests",
            f.device, f.number
        )
    }

    /// The joining device's line for each state.
    pub fn joiner_line(f: &Filed, st: AskState) -> String {
        match st {
            AskState::Waiting => waiting(f),
            AskState::Approved => "This is one of your devices now.".into(),
            AskState::Declined => "The owner declined. This device stays temporary and does not ask again.".into(),
            AskState::Expired => "Nobody approved it within an hour. This device stays temporary.".into(),
            AskState::Closed => "The request closed. This device stays temporary.".into(),
        }
    }

    /// The question above the number on every owner surface.
    pub const NUMBER_QUESTION: &str = "Which number does it show?";

    /// A wrong number: the ask is declined, nothing signed.
    pub const WRONG_NUMBER: &str = "That isn't the number on that device. Nothing was signed, and it stays temporary.";

    /// The owner's card title.
    pub fn title(name: &str) -> String {
        format!("Make {name} one of your devices")
    }

    /// The owner's card detail: which device, how it joined, what it becomes.
    /// `name` is how the card names it, as for [`title`] (`"lab"`, or `a
    /// device`): words, never key digits. Its key is the one the device
    /// itself shows, as the caution line names it.
    pub fn detail(a: &OpenAsk, name: &str) -> Vec<String> {
        let groups = if a.groups.is_empty() { "no groups".to_string() } else { a.groups.join(", ") };
        let mut subject = name.to_string();
        if let Some(c) = subject.get(..1) {
            subject.replace_range(..1, &c.to_uppercase());
        }
        vec![
            format!("{subject} joined with a join key for {groups} and is temporary now. It shows the key {}.", short(&a.device)),
            "As one of your devices it reaches what your devices reach, until you remove it.".into(),
        ]
    }

    /// The caution every owner screen shows.
    pub fn caution(a: &OpenAsk) -> String {
        format!(
            "Only accept a device you are setting up now, that shows {} and the number {}.",
            short(&a.device),
            a.number
        )
    }
}

#[cfg(test)]
mod tests;
