//! The one request model, engine half: where a refused ask goes (routing),
//! and the life of a signed request (pending, accepted, declined,
//! withdrawn, expired, superseded). Pure, like the rest of this crate: the
//! bridge passes in the held requests and answers and the time now.
//!
//! The spec is `proofs/access_model.py` (`route`, `req_answer`, the REQ-*
//! invariants) and CONTRACT.md "Requests: one model". `route` must give the
//! model's answer for every row of `proofs/request_route_vectors.json`
//! (`tests/request_route.rs`), and `state` must hold the rows of
//! `tests/request_life.rs`. Who fills in what, and the tests that define
//! done, are in docs/protocol/requests.md.
//!
//! Objects: a request is the signed `Request` (one thing asked, [`Asked`]:
//! a device verb, or the use of the target's network as its router, signed by
//! the asker's device key); an answer is the signed `Answer` naming the
//! request's hash, with the scope it grants or `None`. The asker's own `Answer` with scope `None`
//! is the WITHDRAW (Esc on the waiting line): it is told apart from a
//! decline by its signer, the asker's device key, which never answers.
//! No other object and no new field is used.
//!
//! Order: an `Answer` carries no time and gossip delivers in any order, so
//! the state is decided from the SET of held signed objects, never from the
//! order they arrived in: the asker, the target and the owner's primary
//! compute the same state from the same objects. The target's view is the
//! one that decides access. Expiry never removes an answered request's
//! grant; it only closes a request nobody answered.

use crate::engine::Engine;
use crate::net::Prefix;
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

/// Clock slack between the asker, the answerer and the target: 15 minutes.
/// Every bound on a signed time allows it.
pub const SKEW: Time = 15 * 60;

/// How long a request for `verb` alone lives (REQ-TTL). An ask for several
/// verbs at once lives as long as its shortest ([`ask_ttl`]).
pub fn ttl(verb: Verb) -> Time {
    match verb {
        Verb::Shell => SHELL_TTL,
        Verb::Files | Verb::Folders => TTL,
    }
}

/// What one request asks for: a device verb on the target, or the use of the
/// target's network with the target as its router (the model's `route` for a
/// subnet, `exit` for `0.0.0.0/0` or `::/0`). A route request's grant is the
/// route grant from the asker on the router with exactly this prefix, the
/// same `GrantVerb::Route` the owner signs with `tunlion grant`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Asked {
    Use(Verb),
    Route(Prefix),
}

impl From<Verb> for Asked {
    fn from(v: Verb) -> Asked {
        Asked::Use(v)
    }
}

impl Asked {
    /// The device verb, for a `Use` ask.
    pub fn verb(&self) -> Option<Verb> {
        match self {
            Asked::Use(v) => Some(*v),
            Asked::Route(_) => None,
        }
    }

    /// An exit: a route ask whose prefix is an exit ([`Prefix::is_exit`]).
    /// Who may approve one is [`min_rank`]'s.
    pub fn is_exit(&self) -> bool {
        matches!(self, Asked::Route(p) if p.is_exit())
    }

    /// The model's word: `files`, `folders`, `shell`, `route` or `exit`.
    pub fn word(&self) -> &'static str {
        match self {
            Asked::Use(Verb::Files) => "files",
            Asked::Use(Verb::Folders) => "folders",
            Asked::Use(Verb::Shell) => "shell",
            Asked::Route(_) if self.is_exit() => "exit",
            Asked::Route(_) => "route",
        }
    }

    /// How long a request for this alone lives (REQ-TTL): a route or an exit
    /// ask lives 24 hours, as files do.
    pub fn ttl(&self) -> Time {
        match self {
            Asked::Use(v) => ttl(*v),
            Asked::Route(_) => TTL,
        }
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

impl CredKind {
    /// The rank an answer it signs counts at (`HeldAnswer::rank`): 1 the
    /// primary-device key (the owner key held in a file), 2 a passkey or
    /// Touch ID.
    pub fn rank(self) -> u8 {
        match self {
            CredKind::Primary => 1,
            CredKind::Passkey => 2,
        }
    }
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
    pub verb: Asked,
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
    /// The `route` of `requests --json`: `one_touch`, `target_person`,
    /// `primary` or `refused_lockdown`. The model's ("refused", "lockdown")
    /// maps to `refused_lockdown` here and nowhere else.
    pub fn word(&self) -> &'static str {
        match self {
            Route::OneTouch(_) => "one_touch",
            Route::TargetPerson(_) => "target_person",
            Route::Primary(_) => "primary",
            Route::Refused(Refusal::Lockdown) => "refused_lockdown",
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
pub fn route(q: &RouteQuery) -> Route {
    // Lockdown first: the target's own state, checked before any card
    // (REQ-LOCK). Files are the one verb it leaves alone.
    if q.lockdown && q.verb != Asked::Use(Verb::Files) {
        return Route::Refused(Refusal::Lockdown);
    }
    // The asker can authorize right there (REQ-ROUTE, REQ-OWNER): a
    // credential of the TARGET'S OWNER at hand on the asker's device. Only
    // that owner's credentials count, and only via the at-hand rule of
    // [`credential_at_hand`].
    if q.at_hand.iter().any(|c| signs_at_once(c, q)) {
        return Route::OneTouch(q.asker.to_string());
    }
    // Headless (or liveness unknown, which counts as headless): the owner's
    // primary gets the card, unless the owner has none (REQ-TARGET-OWNER).
    if q.target_ui != TargetUi::Live {
        if let Some(primary) = q.owner_primary {
            return Route::Primary(primary.to_string());
        }
    }
    Route::TargetPerson(q.target.to_string())
}

/// The at-hand rule (REQ-AT-HAND) for one credential of the target's owner:
/// the primary-device key counts only on that person's primary device (the
/// `owner_primary` the query names); a passkey counts on any device.
fn credential_at_hand(cred: &AtHand, q: &RouteQuery) -> bool {
    match cred.kind {
        CredKind::Primary => q.owner_primary == Some(q.asker),
        CredKind::Passkey => true,
    }
}

/// A credential that signs this ask's answer at once (the model's
/// `one_touch_creds`): the target owner's, at hand, and of a rank the answer
/// counts at. The primary-device key is the rank-1 owner key, so it is never
/// an exit ask's one touch (REQ-EXIT).
fn signs_at_once(cred: &AtHand, q: &RouteQuery) -> bool {
    cred.person == q.target_owner
        && credential_at_hand(cred, q)
        && min_rank(q.verb, AnswerFrom::TargetOwner).is_some_and(|r| cred.kind.rank() >= r)
}

/// The one touch's signing order (REQ-SIGN): the target owner's
/// credentials at hand on the asker's device, the primary key first, then
/// the passkeys. Empty unless [`route`] is `OneTouch`. A client tries them
/// in order; one that fails or is cancelled is dropped from `at_hand`, and
/// the ask is routed again (the model's `sign_route`).
pub fn one_touch_order(q: &RouteQuery) -> Vec<AtHand> {
    if !matches!(route(q), Route::OneTouch(_)) {
        return Vec::new();
    }
    let mut order: Vec<AtHand> = q
        .at_hand
        .iter()
        .filter(|c| signs_at_once(c, q))
        .cloned()
        .collect();
    // `AtHand` orders by person then kind, and `CredKind` puts `Primary`
    // before `Passkey`: exactly the model's primary-first order (REQ-SIGN).
    order.sort();
    order.dedup();
    order
}

/// Whether the target is locked down: its own local setting (`tunlion set
/// lockdown`), which no object sets or clears. Every caller passes it to
/// [`route`] and to the decision. The bridged `Local` carries no lockdown of
/// its own: a caller on the target first applies it with
/// `filament_peerloop::access_gate::apply_lockdown` (as every engine there
/// does), or this reads false.
pub fn lockdown(local: &Local) -> bool {
    local.lockdown
}

/// Whether `target` shows the card itself. No signal for a live acceptance
/// UI exists yet, so this is `Unknown`, which routes as headless (the
/// model's rule for unknown liveness). The signal that replaces it is an
/// open question for the orchestrator (docs/protocol/requests.md).
pub fn target_ui(_target: &str) -> TargetUi {
    TargetUi::Unknown
}

// --- the request's life (REQ-WITHDRAW, REQ-ONCE, REQ-STALE, REQ-EXPIRY, ----
// --- REQ-CARD, REQ-OWNER), from the set of signed objects ----------------------

/// A held signed `Request`, as the bridge passes it. Only signed values: no
/// local time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRequest {
    /// The request's hash, hex: the id every client shows and answers.
    pub id: Id,
    /// The device that signed it.
    pub asker: Id,
    /// The device it asks about.
    pub target: Id,
    /// What the `Request` object's grant asks for: one device verb, or a
    /// route through the target ([`Asked`]). An ask for several verbs is one
    /// request per verb, all with the same asker, target and `at`
    /// ([`HeldRequest::same_ask`]); each carries the ask's full verb set in
    /// its signed note ([`ask_verbs`]), so any one of them gives the ask's
    /// TTL ([`ask_ttl`]). A route ask is always one request on its own.
    pub verb: Asked,
    /// The `at` the asker signed: when it was made.
    pub at: Time,
    /// The asked end; `None` for an ask with no end.
    pub until: Option<Time>,
    /// The signed note, verbatim. Its machine prefix (`ask:<verb>[,...]`, then
    /// a newline and any human note) is the ask's verb set; without a valid
    /// prefix the note is only the person's text ([`note_text`]).
    pub note: Option<String>,
}

impl HeldRequest {
    /// The asked length in seconds (`until - at`); `None` for no end.
    pub fn asked(&self) -> Option<Time> {
        self.until.map(|u| u.saturating_sub(self.at))
    }

    /// The ask's own length when it is a plain `--for` length: a whole number
    /// of minutes, hours, days or weeks (1 to 5 digits, no leading zero), at
    /// most a year. The card offers only plain lengths, so a raw seconds
    /// value that no `--for` word names is not one of the card's.
    pub fn plain_asked(&self) -> Option<Time> {
        let asked = self.asked()?;
        (asked > 0
            && asked <= ASKED_MAX
            && [60, 3600, 86400, 604800]
                .iter()
                .any(|unit| asked % unit == 0 && asked / unit <= 99999))
            .then_some(asked)
    }

    /// The same thing asked again: the same asker, target and verb.
    pub fn same_thing(&self, other: &HeldRequest) -> bool {
        self.asker == other.asker && self.target == other.target && self.verb == other.verb
    }

    /// Part of the same ask: the same asker, target and signed `at` (the
    /// requests one refusal files for several verbs). The ask's TTL itself
    /// comes from each request's signed note ([`ask_ttl`]), not from grouping.
    pub fn same_ask(&self, other: &HeldRequest) -> bool {
        self.asker == other.asker && self.target == other.target && self.at == other.at
    }

    /// The two requests of one multi-verb ask: the same asker, target and
    /// signed `at`, different verbs, and each note naming the other's verb
    /// ([`ask_verbs`]). They are one ask, so neither supersedes the other.
    pub fn siblings(&self, other: &HeldRequest) -> bool {
        self.asker == other.asker
            && self.target == other.target
            && self.at == other.at
            && self.verb != other.verb
            && noted(self.note.as_deref(), other.verb)
            && noted(other.note.as_deref(), self.verb)
    }
}

/// Whether the note's verb set names `asked` (a route ask is never in one).
fn noted(note: Option<&str>, asked: Asked) -> bool {
    match asked.verb() {
        Some(v) => ask_verbs(note).is_some_and(|verbs| verbs.contains(&v)),
        None => false,
    }
}

/// The TTL of the ask `req` belongs to: the shortest [`ttl`] among the verbs
/// its signed note names ([`ask_verbs`]), so a files and shell ask lives 1
/// hour, as in the model (`req_ttl`). A note with no valid prefix, or one
/// that does not name this request's own verb, gives this request's verb's
/// TTL. One held request is enough: nothing is grouped by arrival.
pub fn ask_ttl(req: &HeldRequest, _requests: &[HeldRequest]) -> Time {
    if !noted(req.note.as_deref(), req.verb) {
        return req.verb.ttl();
    }
    match ask_verbs(req.note.as_deref()) {
        Some(verbs) => verbs.into_iter().map(ttl).min().unwrap_or_else(|| req.verb.ttl()),
        None => req.verb.ttl(),
    }
}

/// The machine form M3 writes at the start of a `Request` note: `ask:` and
/// the ask's verbs, comma separated, then a newline and the person's note
/// (`ask:files,shell\nfor movie night`). `None` when the note has no such
/// prefix, or the prefix is malformed (empty, an unknown verb, a duplicate,
/// an empty field, anything before `ask:`), so the request's own verb's TTL
/// applies.
pub fn ask_verbs(note: Option<&str>) -> Option<Vec<Verb>> {
    parse_verb_list(note_list(note?)?)
}

/// The list word of a note's machine line: what follows `ask:` up to the
/// first space or line end. `None` when the note has no `ask:` prefix.
fn note_list(note: &str) -> Option<&str> {
    let rest = note.strip_prefix("ask:")?;
    Some(rest.split([' ', '\n', '\r']).next().unwrap_or(""))
}

/// A valid machine list: a device verb list ([`ask_verbs`]), or `route` or
/// `exit` alone (a route ask is one request; its TTL is its own).
fn list_ok(list: &str) -> bool {
    list == "route" || list == "exit" || parse_verb_list(list).is_some()
}

/// A comma-separated verb list with no empty or repeated field.
fn parse_verb_list(list: &str) -> Option<Vec<Verb>> {
    let mut verbs: Vec<Verb> = Vec::new();
    if list.is_empty() {
        return None;
    }
    for word in list.split(',') {
        let verb = match word {
            "files" => Verb::Files,
            "folders" => Verb::Folders,
            "shell" => Verb::Shell,
            _ => return None,
        };
        if verbs.contains(&verb) {
            return None;
        }
        verbs.push(verb);
    }
    Some(verbs)
}

/// The asked length token M3 writes after the verbs on the same machine line:
/// `ask:<verb>[,...] for:<token>`, where `token` is the `--for` word the
/// person asked for (`today`, `1h`, `30m`, `3d`, `2w`, `never`). Carrying the
/// token keeps `today` a day, not a number of hours, when `until - at` is
/// rebuilt for the card. `None` when the note has no valid ask line, no
/// `for:` field, or a token that is not a `--for` word of at most a year.
pub fn asked_token(note: Option<&str>) -> Option<String> {
    let rest = note?.strip_prefix("ask:")?;
    let line = rest.split_once('\n').map_or(rest, |(line, _)| line);
    // A CRLF note leaves the carriage return at the line's end.
    let line = line.strip_suffix('\r').unwrap_or(line);
    let (list, tail) = line.split_once(' ')?;
    if !list_ok(list) {
        return None;
    }
    let token = tail.strip_prefix("for:")?;
    valid_for_token(token).then(|| token.to_string())
}

/// A `--for` word: `today`, `never`, or 1 to 5 digits with no leading zero
/// and a unit, at most a year ([`ASKED_MAX`]).
fn valid_for_token(token: &str) -> bool {
    if token == "today" || token == "never" {
        return true;
    }
    // The split below indexes by bytes; a note is untrusted text.
    if !token.is_ascii() {
        return false;
    }
    let (num, unit) = token.split_at(token.len().saturating_sub(1));
    !num.is_empty()
        && num.len() <= 5
        && !num.starts_with('0')
        && num.bytes().all(|b| b.is_ascii_digit())
        && matches!(unit, "m" | "h" | "d" | "w")
        && for_secs(token).is_some_and(|secs| secs <= ASKED_MAX)
}

/// A plain `--for` length in seconds; `None` for anything else.
fn for_secs(token: &str) -> Option<Time> {
    let (num, unit) = token.split_at(token.len().saturating_sub(1));
    let mul = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 7 * 86400,
        _ => return None,
    };
    num.parse::<Time>().ok()?.checked_mul(mul)
}

/// The person's part of a note: after the machine prefix and its newline, or
/// the whole note when there is no valid prefix. `None` when the note is
/// absent, or is only the machine prefix.
pub fn note_text(note: Option<&str>) -> Option<String> {
    let note = note?;
    match note_list(note).filter(|l| list_ok(l)) {
        Some(_) => note
            .split_once('\n')
            .map(|(_, text)| text)
            .filter(|text| !text.is_empty())
            .map(str::to_string),
        None => (!note.is_empty()).then(|| note.to_string()),
    }
}

/// When `req` stops being answerable: its signed `at` + [`ask_ttl`]. Only
/// an unanswered request expires; an accepted one keeps its grant to the
/// grant's own end.
pub fn expires_at(req: &HeldRequest, requests: &[HeldRequest]) -> Time {
    req.at.saturating_add(ask_ttl(req, requests))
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
    /// Must be the request's ask, exactly (a route's prefix included).
    pub verb: Asked,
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
    /// The signer's live rank when it is an owner credential (1 the
    /// owner-device key, 2 a passkey or Touch ID, 3 the phrase); 0 for a
    /// device key. Only an exit ask reads it (REQ-EXIT).
    pub rank: u8,
    /// The grant it shows; `None` declines (or, from the asker, withdraws).
    pub scope: Option<Scope>,
}

/// Whether `answer`'s signer may APPROVE `req` (a decline needs only
/// [`AnswerFrom::Target`] or [`AnswerFrom::TargetOwner`]). A device verb: the
/// target or its owner. A route: the owner only, never the router's own
/// device key, whose claim about what it reaches proves nothing (REQ-ROUTER);
/// an exit only at rank 2 or more, never the rank-1 owner key held in a file
/// (REQ-EXIT).
pub fn may_approve(req: &HeldRequest, answer: &HeldAnswer) -> bool {
    min_rank(req.verb, answer.from).is_some_and(|r| answer.rank >= r)
}

/// THE approval rule: the least rank an answer from `from` needs to approve
/// an ask for `verb`, or `None` when that signer never approves it. A device
/// verb: the target's device key (rank 0) or its owner. A route: the owner
/// only, never the router's own key (REQ-ROUTER); an exit at
/// [`crate::net::EXIT_MIN_RANK`] or more (REQ-EXIT). [`may_approve`],
/// [`approve_with`] and the one-touch order all read it.
pub fn min_rank(verb: Asked, from: AnswerFrom) -> Option<u8> {
    match (verb, from) {
        (Asked::Use(_), AnswerFrom::Target | AnswerFrom::TargetOwner) => Some(0),
        (Asked::Route(p), AnswerFrom::TargetOwner) if p.is_exit() => Some(crate::net::EXIT_MIN_RANK),
        (Asked::Route(_), AnswerFrom::TargetOwner) => Some(0),
        _ => None,
    }
}

/// How a device may approve a request ([`approve_with`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApproveWith {
    /// Its own device key: it is the target, and the target's key approves.
    DeviceKey,
    /// Owner proof of at least `min_rank` (1: any owner credential; 2: a
    /// passkey, Touch ID or the phrase).
    OwnerProof { min_rank: u8 },
}

impl ApproveWith {
    /// The `approve_with` of `requests --json`: `device_key`, `owner_proof`
    /// or `owner_proof_rank2`.
    pub fn word(&self) -> &'static str {
        match self {
            ApproveWith::DeviceKey => "device_key",
            ApproveWith::OwnerProof { min_rank } if *min_rank >= crate::net::EXIT_MIN_RANK => "owner_proof_rank2",
            ApproveWith::OwnerProof { .. } => "owner_proof",
        }
    }
}

/// How the device reading the request may approve an ask for `verb`, from
/// [`min_rank`]: its own key when it is the target (`target_is_here`) and the
/// target approves; else owner proof when the target's owner answers for it
/// here (`owner_answers`, an owner-enrolled target); else `None`, it cannot
/// approve. Every client renders this, never the verb.
pub fn approve_with(verb: Asked, target_is_here: bool, owner_answers: bool) -> Option<ApproveWith> {
    if target_is_here && min_rank(verb, AnswerFrom::Target).is_some() {
        return Some(ApproveWith::DeviceKey);
    }
    if !owner_answers {
        return None;
    }
    min_rank(verb, AnswerFrom::TargetOwner).map(|r| ApproveWith::OwnerProof { min_rank: r.max(1) })
}

/// How the device reading a request may decline it: its own key when it is the
/// target, else owner proof of any rank when the target's owner answers for it
/// here, else `None`. A decline needs no rank and no verb ([`may_approve`]'s
/// note): only the signer must be the target or its owner.
pub fn decline_with(target_is_here: bool, owner_answers: bool) -> Option<ApproveWith> {
    if target_is_here {
        return Some(ApproveWith::DeviceKey);
    }
    owner_answers.then_some(ApproveWith::OwnerProof { min_rank: 1 })
}

/// What a held request is, from the signed objects held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestState {
    /// Waiting for an answer, and still answerable.
    Pending,
    /// An accept counted: its grant is named by `answer` and ends at `until`.
    Accepted { answer: Id, until: Time },
    /// The target or its owner declined.
    Declined { answer: Id },
    /// The asker withdrew it (Esc). Any grant made on it counts for nothing.
    Withdrawn,
    /// Nobody answered before its TTL.
    Expired,
    /// The asker asked the same thing again, and nobody answered this one;
    /// `by` is the newer request.
    Superseded { by: Id },
}

impl RequestState {
    /// The `status` of `requests --json`: `pending`, `accepted`, `declined`,
    /// `withdrawn`, `expired` or `superseded` (the UX spec's words; the
    /// model's open and stale map here and nowhere else).
    pub fn word(&self) -> &'static str {
        match self {
            RequestState::Pending => "pending",
            RequestState::Accepted { .. } => "accepted",
            RequestState::Declined { .. } => "declined",
            RequestState::Withdrawn => "withdrawn",
            RequestState::Expired => "expired",
            RequestState::Superseded { .. } => "superseded",
        }
    }
}

/// The latest end an accept of `req` may sign: an honest card is pressed
/// before the request expires and offers at most its longest length (30
/// days, or the asked length up to a year), so the end is at most
/// `expires_at + longest + SKEW`. A bound from signed times only; the
/// client test holds the exact card.
pub fn card_max_end(req: &HeldRequest, requests: &[HeldRequest]) -> Time {
    let longest = match req.plain_asked() {
        Some(a) => a.max(ONE_CLICK_MAX),
        None => ONE_CLICK_MAX,
    };
    expires_at(req, requests).saturating_add(longest).saturating_add(SKEW)
}

/// The card's usual lengths in seconds: 1 hour, 7 days, 30 days. "today" is
/// a local-midnight end the engine cannot compute (see [`card_end_fits`]).
const CARD_USUAL_SECS: [Time; 3] = [3600, 7 * 86400, 30 * 86400];

/// A day, for the "today" length: its end is the next local midnight, so an
/// honest end is within a day of the press.
const DAY: Time = 86400;

/// Whether an accept's signed end could be the card of `req` (REQ-CARD): one
/// of the lengths the card offers, pressed anywhere between `at - SKEW` and
/// `expires_at + SKEW`. The offered lengths are the usual three (1 hour, 7
/// days, 30 days) and the ask's own length when it is at most a year. "today"
/// ends at the next local midnight, which the engine cannot see, so any end
/// within a day of the press counts for it. An end that no offered length can
/// give from any allowed press is not the card.
fn card_end_fits(req: &HeldRequest, requests: &[HeldRequest], until: Time) -> bool {
    let first = req.at.saturating_sub(SKEW);
    let last = expires_at(req, requests).saturating_add(SKEW);
    if until > first && until <= last.saturating_add(DAY) {
        return true;
    }
    let asked = req.plain_asked();
    CARD_USUAL_SECS.iter().copied().chain(asked).any(|len| {
        let pressed = until.saturating_sub(len);
        pressed >= first && pressed <= last
    })
}

/// Whether an accept's scope is the card of `req` (REQ-CARD, engine side):
/// the same asker, target and verb, and an end one of the card's offered
/// lengths gives ([`card_end_fits`]), no later than [`card_max_end`].
pub fn scope_fits(req: &HeldRequest, requests: &[HeldRequest], scope: &Scope) -> bool {
    scope.from == req.asker
        && scope.target == req.target
        && scope.verb == req.verb
        && scope
            .until
            .is_some_and(|until| until <= card_max_end(req, requests) && card_end_fits(req, requests, until))
}

/// Who signed an answer to `req` ([`AnswerFrom`]), from the engine's view of
/// devices and credentials.
///
/// - the target's own device key, while the target is not cut: the local
///   person accepted on it ([`AnswerFrom::Target`]);
/// - the asker's device key: the withdraw's signer, and never an answer
///   ([`AnswerFrom::Asker`]);
/// - a live owner credential, on a target enrolled with owner proof: the
///   owner answers for the owner's own devices, from anywhere
///   ([`AnswerFrom::TargetOwner`], REQ-OWNER);
/// - anything else counts for nothing ([`AnswerFrom::Other`]).
pub fn answer_from(engine: &Engine, req: &HeldRequest, signer: &Signer) -> AnswerFrom {
    match signer {
        Signer::Device(d) if *d == req.target => match engine.device_ok(d) {
            true => AnswerFrom::Target,
            false => AnswerFrom::Other,
        },
        Signer::Device(d) if *d == req.asker => AnswerFrom::Asker,
        Signer::Credential(_) if engine.cred_ok(signer) && engine.owner_enrolled(&req.target) => {
            AnswerFrom::TargetOwner
        }
        _ => AnswerFrom::Other,
    }
}

/// The state of `req` at `now`, from the held signed objects only.
/// `requests` is every held request (it may include `req`); `answers` is
/// every held answer (those naming other requests are ignored). Answers
/// from `Other`, the asker's answers with a scope, and accepts that do not
/// [`scope_fits`] count for nothing. The first rule that applies decides:
///
/// 1. a withdraw (the asker's answer with scope `None`): `Withdrawn`;
/// 2. a decline from the target or its owner: `Declined` (the smallest id).
///    A withdraw or a decline beats any accept held on the same request
///    (REQ-PRECEDENCE): its grant counts for nothing;
/// 3. accepts that fit the card from a signer that may approve it
///    ([`may_approve`]: for a route ask the owner only, at rank 2 for an
///    exit): `Accepted` by the one with the earliest end, then the smallest id. An accept on a
///    request the asker later re-asked keeps its grant (the model carries
///    grants forward; only an answer arriving after the newer ask is
///    refused, and an accept does not carry the time it arrived);
/// 4. a newer request to the same target by the same asker, of any verb (a
///    later `at`, or the same `at` and a greater id; the requests of one
///    multi-verb ask are not newer asks of each other): `Superseded` for a
///    request nobody answered (the newest is the one named);
/// 5. `now >= expires_at + SKEW`: `Expired`;
/// 6. else `Pending`.
///
/// Time never turns an accepted request back: an old store keeps every
/// grant it holds. It only closes a request nobody answered, and only once
/// the clock slack [`SKEW`] has passed.
pub fn state(req: &HeldRequest, requests: &[HeldRequest], answers: &[HeldAnswer], now: Time) -> RequestState {
    let ours: Vec<&HeldAnswer> = answers.iter().filter(|a| a.request == req.id).collect();
    // 1. A withdraw beats every answer on every side.
    if ours.iter().any(|a| a.from == AnswerFrom::Asker && a.scope.is_none()) {
        return RequestState::Withdrawn;
    }
    // 2. A decline from the target or its owner; two declines: the smaller id.
    if let Some(answer) = ours
        .iter()
        .filter(|a| matches!(a.from, AnswerFrom::Target | AnswerFrom::TargetOwner) && a.scope.is_none())
        .map(|a| a.id.as_str())
        .min()
    {
        return RequestState::Declined { answer: answer.to_string() };
    }
    // 4's request: a newer ask of any verb to the same target (the model's ask
    // supersedes the one before); the requests of one ask are not newer asks
    // of each other. It decides only a request nobody answered: the model
    // keeps a grant accepted before the re-ask, and only refuses answers that
    // arrive after it, so an accept below is not gated on this.
    let newer = requests
        .iter()
        .filter(|s| s.id != req.id && s.asker == req.asker && s.target == req.target && !s.siblings(req))
        .filter(|s| s.at > req.at || (s.at == req.at && s.id > req.id))
        .max_by(|a, b| (a.at, &a.id).cmp(&(b.at, &b.id)));
    // 3. Accepts from the target or its owner that fit the card: the one with
    // the earliest end, then the smallest id. An accept on a request the
    // asker later re-asked keeps its grant (the model carries grants forward;
    // a later ask only stops answers arriving after it).
    let mut accepted: Vec<(Time, &str)> = ours
        .iter()
        .filter_map(|a| match &a.scope {
            Some(scope) if may_approve(req, a) && scope_fits(req, requests, scope) => {
                scope.until.map(|until| (until, a.id.as_str()))
            }
            _ => None,
        })
        .collect();
    accepted.sort();
    if let Some((until, answer)) = accepted.first() {
        return RequestState::Accepted { answer: (*answer).to_string(), until: *until };
    }
    // 4. A newer request for the same thing, for a request nobody answered:
    // the newest is the one named.
    if let Some(by) = newer {
        return RequestState::Superseded { by: by.id.clone() };
    }
    // 5. Time only closes a request nobody answered, after the clock slack.
    if now >= expires_at(req, requests).saturating_add(SKEW) {
        return RequestState::Expired;
    }
    // 6.
    RequestState::Pending
}

/// The asker's relation to the target's owner: the spec's `asker_kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskerKind {
    /// One of the owner's own devices (owner-enrolled in this mesh).
    YourDevice,
    /// Another person's device (paired or linked).
    Person,
    /// A device with temporary access (it joined with an ephemeral key, or
    /// its introduction ends).
    Guest,
}

impl AskerKind {
    /// `your_device`, `person` or `guest`.
    pub fn word(self) -> &'static str {
        match self {
            AskerKind::YourDevice => "your_device",
            AskerKind::Person => "person",
            AskerKind::Guest => "guest",
        }
    }
}
