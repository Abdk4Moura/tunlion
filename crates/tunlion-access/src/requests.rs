//! The one request model, engine half: where a refused ask goes (routing),
//! and the life of a signed request (open, accepted, declined, withdrawn,
//! expired, stale). Pure, like the rest of this crate: the bridge passes in
//! the held requests and answers, the times it first held them, and the
//! time now.
//!
//! The spec is `proofs/access_model.py` (`route`, `req_answer`, the REQ-*
//! invariants) and CONTRACT.md "Requests: one model". `route` must give the
//! model's answer for every row of `proofs/request_route_vectors.json`
//! (`tests/request_route.rs`), and `state` must hold the rows of
//! `tests/request_life.rs`. Who fills in what, and the tests that define
//! done, are in docs/requests-contract.md.
//!
//! Objects: a request is the signed `Request` (one verb, the asker's device
//! key); an answer is the signed `Answer` naming the request's hash, with
//! the scope it grants or `None`. The asker's own `Answer` with scope `None`
//! is the WITHDRAW (Esc on the waiting line): it is told apart from a
//! decline by its signer, the asker's device key, which never answers.
//! No other object and no new field is used.
//!
//! Order: an `Answer` carries no time, and gossip delivers in any order, so
//! "before" means before on THIS device: each held request and answer comes
//! with the time this device first held it (`held_at`, kept by the bridge
//! in the device's own state). Within that order the rules are the model's,
//! step for step: the first of withdraw, a newer request, a decline or a
//! counted accept decides the request, and what comes after it changes
//! nothing.

use crate::engine::Engine;
use crate::objects::{Id, Local, Signer, Time, Verb};

/// A request for files or folders lives 24 hours from when it was made
/// (CONTRACT A12, REQ-TTL). Seconds, as the bridge passes time.
pub const TTL: Time = 24 * 3600;

/// A request for a shell lives 1 hour (REQ-TTL).
pub const SHELL_TTL: Time = 3600;

/// The longest one click grants, and the longest of the card's usual
/// lengths: 30 days (REQ-ONE-CLICK, REQ-LENGTH; `MAX_ONE_CLICK_SECS` in
/// cli/src/api_types.rs).
pub const ONE_CLICK_MAX: Time = 30 * 86400;

/// The longest asked length a card offers: a year (`MAX_ASKED_SECS` in
/// desktop/common/src/length.rs).
pub const ASKED_MAX: Time = 365 * 86400;

/// How long a request for `verb` lives (REQ-TTL).
pub fn ttl(verb: Verb) -> Time {
    match verb {
        Verb::Shell => SHELL_TTL,
        Verb::Files | Verb::Folders => TTL,
    }
}

// --- routing (REQ-ROUTE, REQ-AT-HAND, REQ-LOCK, REQ-SIGN) -------------------

/// A credential the asker can sign with at once. The recovery phrase is
/// never at hand (it is typed only after an explicit prompt), so it has no
/// variant here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CredKind {
    /// A person's primary-device key: at hand only on that primary.
    Primary,
    /// A passkey: at hand on any device.
    Passkey,
}

/// One credential the asking client holds right now: whose, and which kind.
/// The client finds these without asking anyone (the primary key held on
/// this device; a passkey the platform offers); the model's
/// `asker_creds_at_hand`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AtHand {
    /// The person the credential is the owner proof of.
    pub person: Id,
    pub kind: CredKind,
}

/// Whether the target has a live acceptance UI (a window or tray that shows
/// the card). The model's `target_headless`: `Live` is False, `Headless` is
/// True, `Unknown` is None, and unknown counts as headless.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetUi {
    Live,
    Headless,
    Unknown,
}

/// The inputs of [`route`], the model's `route(asker_creds_at_hand,
/// asker_device, target, target_owner, target_headless, lockdown, verb)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteQuery<'a> {
    pub at_hand: &'a [AtHand],
    pub asker: &'a str,
    pub target: &'a str,
    /// The person who owns the target.
    pub target_owner: &'a str,
    /// That person's primary device; `None` when they have none (or none is
    /// known here). The model's `REQ_PRIMARY[target_owner]`.
    pub owner_primary: Option<&'a str>,
    pub target_ui: TargetUi,
    /// The target's own lockdown ([`lockdown`]).
    pub lockdown: bool,
    pub verb: Verb,
}

/// Where a refused ask goes. The model's four results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// ("one_touch", asker): the asker holds the target owner's credential
    /// at hand. The card shows at once on the asker's device and one touch
    /// signs it.
    OneTouch(Id),
    /// ("target_person", target): the target's own person gets the card.
    TargetPerson(Id),
    /// ("primary", primary): a headless target; its owner's primary gets
    /// the card.
    Primary(Id),
    /// ("refused", "lockdown"): no card. Only shell and folders; files are
    /// never refused by lockdown.
    Refused(Refusal),
}

/// Why a route gives no card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Lockdown,
}

impl Route {
    /// The model's first word: `one_touch`, `target_person`, `primary` or
    /// `refused`. The `route.to` of `requests --json`.
    pub fn word(&self) -> &'static str {
        match self {
            Route::OneTouch(_) => "one_touch",
            Route::TargetPerson(_) => "target_person",
            Route::Primary(_) => "primary",
            Route::Refused(_) => "refused",
        }
    }

    /// The device that has the card; `None` when refused.
    pub fn device(&self) -> Option<&str> {
        match self {
            Route::OneTouch(d) | Route::TargetPerson(d) | Route::Primary(d) => Some(d.as_str()),
            Route::Refused(_) => None,
        }
    }
}

/// Where a refused ask goes: the model's `route`, row for row. Pure; it
/// authorizes nothing. In order: lockdown refuses every verb but files;
/// a credential of the target's owner at hand on the asker's device
/// (a passkey anywhere, the primary key only on that primary) is one touch;
/// a target whose UI is not `Live` goes to its owner's primary when the
/// owner has one; everything else goes to the target's person.
pub fn route(_q: &RouteQuery) -> Route {
    todo!("M2: the model's route(); tests/request_route.rs replays every vector row")
}

/// The one touch's signing order (REQ-SIGN): the target owner's
/// credentials at hand on the asker's device, the primary key first, then
/// the passkeys. Empty unless [`route`] is `OneTouch`. A client tries them
/// in order; one that fails or is cancelled is dropped from `at_hand`, and
/// the ask is routed again (the model's `sign_route`).
pub fn one_touch_order(_q: &RouteQuery) -> Vec<AtHand> {
    todo!("M2: the model's sign_route order")
}

/// Whether the target is locked down. Lockdown is the target's own state
/// and is W6's: until W6 lands this is always false. W6 changes only this
/// body (and what it reads); every caller already passes it to [`route`]
/// and to the decision.
pub fn lockdown(_local: &Local) -> bool {
    false
}

/// Whether `target` shows the card itself. No signal for a live acceptance
/// UI exists yet, so this is `Unknown`, which routes as headless (the
/// model's rule for unknown liveness). The signal that replaces it is an
/// open question for the orchestrator (docs/requests-contract.md).
pub fn target_ui(_target: &str) -> TargetUi {
    TargetUi::Unknown
}

// --- the request's life (REQ-WITHDRAW, REQ-ONCE, REQ-STALE, REQ-EXPIRY, ----
// --- REQ-CARD, REQ-OWNER) ----------------------------------------------------

/// A held signed `Request`, as the bridge passes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRequest {
    /// The request's hash, hex: the id every client shows and answers.
    pub id: Id,
    /// The device that signed it.
    pub asker: Id,
    /// The device it asks about.
    pub target: Id,
    /// A request asks one verb (the object carries one grant verb).
    pub verb: Verb,
    /// The `at` the asker signed.
    pub at: Time,
    /// The asked end; `None` for an ask with no end.
    pub until: Option<Time>,
    /// When this device first held it.
    pub held_at: Time,
}

impl HeldRequest {
    /// When it was made: the signed `at`, but never later than this device
    /// first held it (an asker cannot stretch its own TTL by a future `at`).
    pub fn made(&self) -> Time {
        self.at.min(self.held_at)
    }

    /// When it stops being answerable: made + [`ttl`].
    pub fn expires(&self) -> Time {
        self.made().saturating_add(ttl(self.verb))
    }

    /// The asked length in seconds (`until - at`); `None` for no end.
    pub fn asked(&self) -> Option<Time> {
        self.until.map(|u| u.saturating_sub(self.at))
    }

    /// The same thing asked again: the same asker, target and verb.
    pub fn same_thing(&self, other: &HeldRequest) -> bool {
        self.asker == other.asker && self.target == other.target && self.verb == other.verb
    }
}

/// Who signed an answer, against the request it names ([`answer_from`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerFrom {
    /// The asker's own device key. With scope `None` it is the withdraw;
    /// with a scope it counts for nothing.
    Asker,
    /// The target's device key (its local person accepted on it), the device
    /// not cut.
    Target,
    /// A live owner credential of this mesh, and the target is one of this
    /// mesh's owner-enrolled devices (the owner answers for the owner's own
    /// devices only).
    TargetOwner,
    /// Anyone else: counts for nothing.
    Other,
}

/// The grant an accepting answer shows, against its request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// The grantee device; must be the request's asker.
    pub from: Id,
    /// The target device; must be the request's target.
    pub target: Id,
    /// Must be the request's verb.
    pub verb: Verb,
    /// The end it signs. `None` (no end) is never offered, so it never counts.
    pub until: Option<Time>,
}

/// A held signed `Answer`, as the bridge passes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldAnswer {
    /// The answer's hash, hex: a counted accept's grant is named by it.
    pub id: Id,
    /// The request it names (its hash, hex).
    pub request: Id,
    pub from: AnswerFrom,
    /// The grant it shows; `None` declines (or, from the asker, withdraws).
    pub scope: Option<Scope>,
    /// When this device first held it.
    pub held_at: Time,
}

/// What a held request is now, on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestState {
    /// Waiting for an answer, and still answerable.
    Open,
    /// An accept counted; its grant is named by this answer's id.
    Accepted { answer: Id },
    /// The target or its owner declined.
    Declined { answer: Id },
    /// The asker withdrew it (Esc).
    Withdrawn,
    /// Its TTL passed with nothing counted.
    Expired,
    /// The asker asked the same thing again; `by` is the newer request.
    Stale { by: Id },
}

impl RequestState {
    /// The `state` of `requests --json`: `open`, `accepted`, `declined`,
    /// `withdrawn`, `expired` or `stale`.
    pub fn word(&self) -> &'static str {
        match self {
            RequestState::Open => "open",
            RequestState::Accepted { .. } => "accepted",
            RequestState::Declined { .. } => "declined",
            RequestState::Withdrawn => "withdrawn",
            RequestState::Expired => "expired",
            RequestState::Stale { .. } => "stale",
        }
    }
}

/// The latest end an accept may sign, for an answer first held at
/// `held_at`: the longest length the card offers (30 days, or the asked
/// length when it is at most a year). The engine cannot see which length
/// was pressed, so this is a bound; the client test holds the exact card.
pub fn card_max_end(asked: Option<Time>, held_at: Time) -> Time {
    let longest = match asked {
        Some(a) if a <= ASKED_MAX => a.max(ONE_CLICK_MAX),
        _ => ONE_CLICK_MAX,
    };
    held_at.saturating_add(longest)
}

/// Whether an accept's scope is the card of `req` (REQ-CARD): the same
/// asker, target and verb, an end, after it was held and no later than
/// [`card_max_end`].
pub fn scope_fits(_req: &HeldRequest, _scope: &Scope, _held_at: Time) -> bool {
    todo!("M2: REQ-CARD, engine side")
}

/// Who signed an answer to `req` ([`AnswerFrom`]), from the engine's view of
/// devices and credentials.
pub fn answer_from(_engine: &Engine, _req: &HeldRequest, _signer: &Signer) -> AnswerFrom {
    todo!("M2: REQ-OWNER: the target's device key, or a live owner credential for an owner device")
}

/// The state of `req` on this device at `now`. `requests` is every held
/// request (it may include `req`); `answers` is every held answer (those
/// naming other requests are ignored).
///
/// In `held_at` order, the first of these decides, and nothing after it
/// changes the state:
/// - a withdraw (the asker's answer with scope `None`): `Withdrawn`;
/// - a newer request for the same thing (a later `at`, or the same `at` and
///   a greater id): `Stale`;
/// - a decline from the target or its owner: `Declined`;
/// - an accept from the target or its owner whose scope fits the card:
///   `Accepted`.
///
/// Answers from anyone else, an accept that does not fit, and anything held
/// at or after [`HeldRequest::expires`] count for nothing. Events held at
/// the same moment are taken in that list's order (withdraw first), then by
/// id. With nothing decided: `Expired` from `expires` on, else `Open`.
pub fn state(_req: &HeldRequest, _requests: &[HeldRequest], _answers: &[HeldAnswer], _now: Time) -> RequestState {
    todo!("M2: the model's req_answer, in held_at order; tests/request_life.rs")
}
