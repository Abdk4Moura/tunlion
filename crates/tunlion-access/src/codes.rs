//! Long codes: a temporary connection from any device (design sections 2 and
//! 8). Mirrors `mint` and `redeem` in `proofs/access_model.py`.
//!
//! Any device mints a long code with its own device key; no owner proof. The
//! minter keeps the code (its PAKE secret never enters the store). The code
//! carries what the guest is shown before it accepts: the minter, what the
//! guest may do on the minter, what the minter asks to do on the guest, the
//! lifetime, and when the code stops working. It is used once.
//!
//! Redeeming it (the PAKE) makes, on each side, a pair for the other and that
//! side's grants on itself, until the end, signed with that side's device key.
//! Nothing here is about a third device, and nothing is signed with owner
//! proof, so a code pairs the guest with the minter only.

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
    /// What the guest may do on the minter: (item, device). The device is
    /// always the minter; it is carried so a code that names another device
    /// is refused, not silently narrowed.
    pub offer: Vec<(Item, Id)>,
    /// What the minter asks to do on whoever redeems.
    pub ask: Vec<Item>,
    pub life: Life,
    pub expires: Time,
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
    /// The code was used.
    Used,
    /// The code expired.
    Expired,
    /// The minter redeemed its own code.
    SelfRedeem,
    /// The guest accepted something it was not asked.
    Unshown,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Frozen => "FROZEN",
            Refusal::Expires => "EXPIRES",
            Refusal::Life => "LIFE",
            Refusal::Scope => "SCOPE",
            Refusal::Unpublished => "UNPUBLISHED",
            Refusal::Used => "USED",
            Refusal::Expired => "EXPIRED",
            Refusal::SelfRedeem => "SELF",
            Refusal::Unshown => "UNSHOWN",
        }
    }
}

/// Mint `draft` on its minter at `now`, judged by the minter's own engine
/// `e`: the code as drafted, or why it is refused.
pub fn mint(e: &Engine, draft: Code, now: Time) -> Result<Code, Refusal> {
    let minter = &draft.minter;
    if !e.device_ok(minter) {
        return Err(Refusal::Frozen);
    }
    if draft.expires <= now || draft.expires - now > LONG_CODE_MAX {
        return Err(Refusal::Expires);
    }
    if matches!(draft.life, Life::Until(t) if t <= now)
        || matches!(draft.life, Life::For(d) if d <= 0)
    {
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

/// What each side signs when `guest` redeems `code` at `at`, having accepted
/// `accepted` of the ask it was shown. `port_of` gives the guest's port for a
/// service it is asked to open; the guest publishes it for the connection's
/// lifetime.
pub fn redeem(
    code: &Code,
    used: bool,
    at: Time,
    guest: &str,
    accepted: &[Item],
    port_of: &dyn Fn(&str) -> u16,
) -> Result<(Vec<Object>, Vec<Object>), Refusal> {
    if used {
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
    let m = &code.minter;
    let pair = |target: &str, subject: &str| Object::Pair {
        target: target.into(),
        subject: subject.into(),
        until,
        introduced_by: None,
        signer: Signer::device(target),
    };
    let grant = |subject: &str, item: &Item, on: &str| {
        let (verb, target) = match item {
            Item::Use(v) => (GrantVerb::Use(*v), Target::Device(on.into())),
            Item::Connect(svc) => (GrantVerb::Connect, Target::Service(on.into(), svc.clone())),
        };
        Object::Grant(Grant {
            from: Grantee::Device(subject.into()),
            verb,
            target,
            until,
            signer: Signer::device(on),
        })
    };
    let mut mine = vec![pair(m, guest)];
    mine.extend(code.offer.iter().map(|(item, _)| grant(guest, item, m)));
    let mut theirs = vec![pair(guest, m)];
    let mut acc: Vec<&Item> = accepted.iter().collect();
    acc.sort();
    acc.dedup();
    for item in acc {
        if let Item::Connect(svc) = item {
            theirs.push(Object::Publish {
                device: guest.into(),
                service: svc.clone(),
                name: svc.clone(),
                port: port_of(svc),
                until,
                at,
                signer: Signer::device(guest),
            });
        }
        theirs.push(grant(m, item, guest));
    }
    Ok((mine, theirs))
}
