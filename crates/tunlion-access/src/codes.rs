//! Long codes: a temporary connection from any device (design sections 2 and
//! 8). Mirrors `mint` and `redeem` in `proofs/access_model.py`.
//!
//! Any device mints a long code with its own device key; no owner proof. The
//! code carries what the guest is shown before it accepts: the minter and its
//! device-key fingerprint, what the guest may do on the minter, what the
//! minter asks to do on the guest, the lifetime, and when the code stops
//! working.
//!
//! - The guest checks the key its PAKE transcript ended with against the
//!   code's minter key, so whoever learns the code cannot play the minter.
//! - The minter keeps its codes in memory only (the PAKE secret never enters
//!   the store or the disk; a restart ends them) in a [`CodeState`] table. A
//!   redemption marks the code before anything is signed, so a second or
//!   concurrent attempt finds it used, and the minter shows who redeemed it.
//! - The code is a bearer secret: whoever completes the PAKE first redeems it.
//!   It does not name the guest's key.
//!
//! Redeeming it makes, on each side, a pair for the other and that side's
//! grants on itself, until the end, signed with that side's device key. A
//! service the guest opens for the code is published under the code's own ID
//! (`<minter key>/<code id>/<service>`), which no other minter can pick, and
//! the guest refuses a code whose ID it already publishes, so the code never
//! ends, renames, revives or opens another share of that service. Nothing
//! here is about a third device, and nothing is signed with owner proof.
//!
//! A new pair also lets apply every grant the engine would match for that
//! pair, whoever signed it ([`activated`]); the redemption screen shows them.

use crate::engine::Engine;
use crate::objects::*;

/// The longest a long code may wait to be used.
pub const LONG_CODE_MAX: Time = 7 * 24;

/// What a code's offer or ask names: a verb, or `connect` to a service (by id).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Item {
    Use(Verb),
    Connect(Id),
}

/// When the connection ends: a duration from redemption, an absolute time,
/// or "until revoked" ("Keep", chosen at introduction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    For(Time),
    Until(Time),
    Keep,
}

impl Life {
    pub fn end(self, at: Time) -> Time {
        match self {
            Life::For(d) => at.saturating_add(d),
            Life::Until(t) => t,
            Life::Keep => FOREVER,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code {
    pub id: Id,
    pub minter: Id,
    /// The minter's device-key fingerprint, checked against the PAKE transcript.
    pub minter_key: Id,
    /// What the guest may do on the minter: (item, device). The device is
    /// always the minter; it is carried so a code that names another device
    /// is refused, not silently narrowed.
    pub offer: Vec<(Item, Id)>,
    /// What the minter asks to do on whoever redeems.
    pub ask: Vec<Item>,
    pub life: Life,
    pub expires: Time,
}

/// The minter's state for one code. Held in memory only; a code the minter
/// does not hold (after a restart) is refused like a used one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeState {
    Fresh,
    /// Redeemed by the device with this key fingerprint.
    Redeemed(Id),
}

/// Why minting or redeeming is refused. The names are the model's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The minter is frozen or removed.
    Frozen,
    /// The code would expire now or before, or later than [`LONG_CODE_MAX`].
    Expires,
    /// The connection would end before it starts.
    Life,
    /// The offer names a device other than the minter.
    Scope,
    /// The offer names a service the minter does not publish.
    Unpublished,
    /// The guest's PAKE ended with a key that is not the code's minter key.
    Impostor,
    /// The code was used, or the minter does not hold it.
    Used,
    /// The code expired.
    Expired,
    /// The minter redeemed its own code.
    SelfRedeem,
    /// The guest accepted something it was not asked.
    Unshown,
    /// The guest already publishes a service under the code's service ID.
    Taken,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Frozen => "FROZEN",
            Refusal::Expires => "EXPIRES",
            Refusal::Life => "LIFE",
            Refusal::Scope => "SCOPE",
            Refusal::Unpublished => "UNPUBLISHED",
            Refusal::Impostor => "IMPOSTOR",
            Refusal::Used => "USED",
            Refusal::Expired => "EXPIRED",
            Refusal::SelfRedeem => "SELF",
            Refusal::Unshown => "UNSHOWN",
            Refusal::Taken => "TAKEN",
        }
    }
}

/// Mint `draft` on its minter, judged by the minter's own engine `e` at its
/// time: the code as drafted, or why it is refused. The caller holds the
/// result as [`CodeState::Fresh`].
pub fn mint(e: &Engine, draft: Code) -> Result<Code, Refusal> {
    let now = e.now();
    let minter = &draft.minter;
    if !e.device_ok(minter) {
        return Err(Refusal::Frozen);
    }
    if draft.expires <= now || draft.expires - now > LONG_CODE_MAX {
        return Err(Refusal::Expires);
    }
    if matches!(draft.life, Life::Until(t) if t <= now) || matches!(draft.life, Life::For(d) if d <= 0) {
        return Err(Refusal::Life);
    }
    for (item, dev) in &draft.offer {
        if dev != minter {
            return Err(Refusal::Scope);
        }
        if let Item::Connect(svc) = item {
            if !e.services(dev).iter().any(|(sid, _, _)| sid == svc) {
                return Err(Refusal::Unpublished);
            }
        }
    }
    Ok(draft)
}

/// The ID a code's service is published under on the guest: the minter's
/// key, the code and the service, so no other minter can pick an ID that
/// collides with it.
pub fn code_service(minter_key: &str, code_id: &str, svc: &str) -> Id {
    format!("{minter_key}/{code_id}/{svc}")
}

/// What the new pair lets apply on `t` for `s`: every live, unrevoked grant
/// the engine would match for that pair, whoever signed it (`t`'s own grants
/// to `s`, to a group `s` is in or on all, and owner-proof grants). The
/// redemption screen shows them on each side.
pub fn activated(e: &Engine, t: &str, s: &str) -> Vec<Grant> {
    e.pair_grants(t, s)
}

/// What one redemption gives: what the minter signs and what the guest signs.
pub type Signed = (Vec<Object>, Vec<Object>);

/// One attempt to redeem a code, as the guest's side sees it.
#[derive(Clone, Debug)]
pub struct Redemption<'a> {
    pub at: Time,
    pub guest: &'a str,
    /// The guest's device-key fingerprint, which the minter shows.
    pub guest_key: &'a str,
    /// The key the guest's PAKE transcript ended with.
    pub peer_key: &'a str,
    /// What the guest accepted of the ask it was shown.
    pub accepted: &'a [Item],
    /// The service IDs the guest already publishes.
    pub published: &'a [Id],
}

/// Redeem `code`. `state` is the minter's entry for it (`None`: not held); on
/// success it is marked redeemed before anything is signed. `port_of` gives
/// the guest's port for a service it is asked to open.
pub fn redeem(
    state: &mut Option<CodeState>,
    code: &Code,
    r: &Redemption,
    port_of: &dyn Fn(&str) -> u16,
) -> Result<Signed, Refusal> {
    let (at, guest, accepted) = (r.at, r.guest, r.accepted);
    if r.peer_key != code.minter_key {
        return Err(Refusal::Impostor);
    }
    if *state != Some(CodeState::Fresh) {
        return Err(Refusal::Used);
    }
    if at >= code.expires {
        return Err(Refusal::Expired);
    }
    if guest == code.minter {
        return Err(Refusal::SelfRedeem);
    }
    if !accepted.iter().all(|a| code.ask.contains(a)) {
        return Err(Refusal::Unshown);
    }
    let until = code.life.end(at);
    if until <= at {
        return Err(Refusal::Life);
    }
    let taken = accepted.iter().any(|a| {
        matches!(a, Item::Connect(svc) if r.published.contains(&code_service(&code.minter_key, &code.id, svc)))
    });
    if taken {
        return Err(Refusal::Taken);
    }
    *state = Some(CodeState::Redeemed(r.guest_key.to_string()));
    let m = &code.minter;
    let pair = |target: &str, subject: &str| Object::Pair {
        target: target.into(),
        subject: subject.into(),
        until,
        introduced_by: None,
        signer: Signer::device(target),
    };
    let grant = |subject: &str, verb: GrantVerb, target: Target, on: &str| {
        Object::Grant(Grant { from: Grantee::Device(subject.into()), verb, target, until, signer: Signer::device(on) })
    };
    let mut mine = vec![pair(m, guest)];
    for (item, _) in &code.offer {
        mine.push(match item {
            Item::Use(v) => grant(guest, GrantVerb::Use(*v), Target::Device(m.clone()), m),
            Item::Connect(svc) => grant(guest, GrantVerb::Connect, Target::Service(m.clone(), svc.clone()), m),
        });
    }
    let mut theirs = vec![pair(guest, m)];
    let mut acc: Vec<&Item> = accepted.iter().collect();
    acc.sort();
    acc.dedup();
    for item in acc {
        match item {
            Item::Use(v) => theirs.push(grant(m, GrantVerb::Use(*v), Target::Device(guest.into()), guest)),
            Item::Connect(svc) => {
                let sid = code_service(&code.minter_key, &code.id, svc);
                theirs.push(Object::Publish {
                    device: guest.into(),
                    service: sid.clone(),
                    name: svc.clone(),
                    port: port_of(svc),
                    until,
                    at,
                    signer: Signer::device(guest),
                });
                theirs.push(grant(m, GrantVerb::Connect, Target::Service(guest.into(), sid), guest));
            }
        }
    }
    Ok((mine, theirs))
}
