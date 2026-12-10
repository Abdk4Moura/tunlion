//! Asking a device's owner for access, from the side that was refused: the
//! one request model's CLI half.
//!
//! A refused `exec` or `shell` an approval could lift is never a dead end and
//! never a menu of routes. The engine decides where the ask goes; the CLI draws
//! the one shape that route gives:
//!
//! - **one touch** (this device holds the target owner's credential): the card
//!   of requests-ux-spec 3.2, one Space signs the answer, and the refused
//!   command runs again;
//! - **filed** (the target's person, or their owner's primary): the signed
//!   request is filed at once, one waiting line names who has it, Esc withdraws
//!   it, and the command runs again the moment it is accepted (3.3);
//! - **lockdown**: the 2.6 refusal, and no request.
//!
//! In a pipe or under `--json` nothing waits: the request is filed (or, for a
//! one touch, routed again without this device's credential), said once, and
//! the command exits 4 (3.5, C8). A device with no running background service
//! cannot gossip the request to its target, so it says that plainly and names
//! the command that starts one (C4). The strings, the card, the length chooser and
//! the signed objects live in [`crate::request_flow`]; this file is the wiring.
//!
//! The request and its answer are the existing signed objects: no new verb,
//! flag, setting or object field. A withdraw is the asker's own `Answer` with
//! no scope (docs/requests-contract.md section 1).

use std::future::Future;
use std::path::Path;
use std::sync::Mutex;

use anyhow::Result;
use filament_peerloop::consent::Ask;
use filament_peerloop::access_store::{request_rows, PersistentAccessStore};
use serde_json::json;
use tunlion_access::objects::Local;
use tunlion_access::requests::{self, RequestState, Route, RouteQuery, TargetUi};
use tunlion_objects::{DeviceKey, Hash, Object};

use crate::exit_codes::{self, ExitKind, err};
use crate::refusal::Code;
use crate::request_flow::{
    self as flow, AnswerDone, Card, Facts, Kind, Offer, Outcome, Proof, ScreenCard, ScreenEnd, WaitEnd,
};
use crate::ui;

static PTY_ASK: Mutex<Option<Ask>> = Mutex::new(None);

/// The ask the next PTY open carries, if the person chose to ask. The signed
/// request is the model now, so nothing sets this; the control socket's
/// reader still asks, so a build without it keeps compiling.
pub(crate) fn pty_ask() -> Option<Ask> {
    PTY_ASK.lock().ok().and_then(|g| *g)
}

/// A shell-class refusal an approval could lift, kept typed so the command
/// can offer to ask instead of only printing it.
#[derive(Debug)]
pub(crate) struct Refused {
    pub peer: String,
    /// The name the peer files this device under (for the grant line).
    pub me: String,
    /// `'peer' refused exec: <reason>`.
    pub head: String,
    /// The request the peer reports for this device, if any (an older peer's
    /// consent ask, which the prose fallback still names).
    pub request: Option<filament_peerloop::consent::AskState>,
    /// The full explanation as before (head plus remedy).
    pub text: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Refused {}

/// Is this refusal reason one an approval could lift? Pure.
pub(crate) fn is_askable_reason(reason: &str) -> bool {
    crate::refusal::code_from_reason(reason).is_some_and(filament_peerloop::refusal::askable)
}

fn build(verb: &str, peer: &str, reason: &str, code: Option<Code>, as_name: Option<String>) -> anyhow::Error {
    let request = filament_peerloop::refusal::request_from_reason(reason);
    let reason = filament_peerloop::refusal::strip_request_suffix(reason).to_string();
    let text = crate::refusal::explain(verb, peer, &reason, code, as_name.as_deref());
    let code = code.or_else(|| crate::refusal::code_from_reason(&reason));
    match code {
        Some(c) if filament_peerloop::refusal::askable(c) => {
            let head = text.lines().next().unwrap_or_default().to_string();
            let me = as_name
                .or_else(|| crate::refusal::name_from_reason(&reason))
                .unwrap_or_else(crate::display_name);
            Refused { peer: peer.to_string(), me, head, request, text }.into()
        }
        _ => anyhow::anyhow!(text),
    }
}

/// The error for a refusal frame: [`Refused`] when an approval could lift it,
/// else the plain explanation.
pub(crate) fn refused_from_frame(verb: &str, peer: &str, v: &serde_json::Value, reason_key: &str) -> anyhow::Error {
    let (code, as_name) = crate::refusal::from_frame(v, reason_key);
    let reason = v[reason_key].as_str().unwrap_or("closed").to_string();
    let reason = match filament_peerloop::refusal::request_from_frame(v) {
        Some(a) if filament_peerloop::refusal::request_from_reason(&reason).is_none() => {
            format!("{reason}{}", filament_peerloop::refusal::request_suffix(&a))
        }
        _ => reason,
    };
    build(verb, peer, &reason, code, as_name)
}

/// The error for a refusal known only by its reason string (a warm PTY).
pub(crate) fn refused_from_reason(verb: &str, peer: &str, reason: &str) -> anyhow::Error {
    build(verb, peer, reason, None, None)
}

/// What the refused command was.
pub(crate) struct AskCtx {
    pub peer: String,
    /// `exec` or `shell`.
    pub verb: &'static str,
    /// The length `--for` named, if any: what the request asks for (the card
    /// preselects one hour when it is None).
    pub asked: Option<AskedLength>,
    /// A person is at a terminal to answer the card.
    pub interactive: bool,
}

/// The command that asks `peer`'s owner for shell access, which `exec` rides
/// too: running the command files the ask and offers the card (a pipe files
/// it and exits 4). Kept for an ended grant's sentence and the prose fallback.
/// It never carries the refused command's own words (a script reading both
/// streams for its output must not find them in the refusal). Pure.
pub(crate) fn ask_cmd(peer: &str) -> String {
    format!("tunlion shell {}", crate::refusal::word(peer))
}

/// The prose fallback when no signed request can be filed: how to ask, and
/// (because the owner may be the same person) the direct grant, where one can
/// count. `verb` is the refused command.
pub(crate) fn not_asked_text(r: &Refused, verb: &str) -> String {
    if let Some(a) = r.request.as_ref().filter(|a| a.status == "pending") {
        return format!("{}\n  {}", r.head, queued_text(&r.peer, a.id));
    }
    let f = crate::refusal::peer_facts(&r.peer);
    let grant = if f.in_mesh {
        format!("\n  Or its owner can grant it: {}", crate::refusal::owner_grant_shell_text(&r.peer, &f))
    } else {
        format!("\n  Or its owner runs on '{}': {}", r.peer, crate::refusal::grant_there_cmd(&r.me))
    };
    let ask = if verb == "exec" {
        format!("run the same exec again, or:\n    {}", ask_cmd(&r.peer))
    } else {
        format!("run the same command again:\n    {}", ask_cmd(&r.peer))
    };
    format!("{}\n  No shell access on '{peer}'. {ask}{grant}", r.head, peer = r.peer)
}

/// What the owner runs to answer request `id`. Kept for the prose fallback on
/// an older peer's consent ask. Pure.
pub(crate) fn queued_text(peer: &str, id: u64) -> String {
    format!(
        "Request {id} is waiting on '{peer}'. On '{peer}':  tunlion requests approve {id}   (or run `tunlion requests`)"
    )
}

enum Step<T> {
    Done(Result<T>),
    Refused(Box<Refused>),
}

fn step<T>(r: Result<T>) -> Step<T> {
    match r {
        Err(e) => match e.downcast::<Refused>() {
            Ok(r) => Step::Refused(Box::new(r)),
            Err(e) => Step::Done(Err(e)),
        },
        ok => Step::Done(ok),
    }
}

/// The card's verb for the refused command: `exec` rides the shell grant.
fn verb_tag(verb: &str) -> flow::VerbTag {
    match verb {
        "mount" => flow::VerbTag::Folders,
        "send" => flow::VerbTag::Files,
        _ => flow::VerbTag::Shell,
    }
}

/// The peer's device key as this device knows it: from the certificate a
/// pairing or an enrolment recorded, or from a key-joined member's record.
fn target_key(peer: &str) -> Option<DeviceKey> {
    if let Some(c) = crate::device_view::device_cert_for(peer) {
        return Some(c.device_pub);
    }
    crate::device_names::key_members_here()
        .into_iter()
        .find(|m| filament_peerloop::petname::key_name_matches(peer, &m.device))
        .map(|m| m.device)
}

/// The target's owner fingerprint, when the peer has a certificate.
fn target_owner(peer: &str) -> Option<[u8; 32]> {
    crate::device_view::device_cert_for(peer).map(|c| c.user_pub)
}

/// The route the model gives for this refusal, from what this device knows:
/// its own owner credentials at hand, the target, its owner and (no roster of
/// primaries exists here yet) no owner primary. Pure but for the stores the
/// credentials were read from.
fn route_here(
    ctx: &AskCtx,
    at_hand: &[tunlion_access::requests::AtHand],
    peer_key: &DeviceKey,
    owner: Option<[u8; 32]>,
) -> Result<Route> {
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let target = flow::device_hex(peer_key);
    let asker = flow::device_hex(&me);
    let owner_id = owner.map(|o| flow::owner_id(&o)).unwrap_or_default();
    let verb = match verb_tag(ctx.verb) {
        flow::VerbTag::Shell => tunlion_access::Verb::Shell,
        flow::VerbTag::Folders => tunlion_access::Verb::Folders,
        flow::VerbTag::Files => tunlion_access::Verb::Files,
    };
    let q = RouteQuery {
        at_hand,
        asker: &asker,
        target: &target,
        target_owner: &owner_id,
        owner_primary: None,
        target_ui: TargetUi::Unknown,
        lockdown: requests::lockdown(&Local::default()),
        verb,
    };
    Ok(requests::route(&q))
}

/// The holder's name for the waiting line, from the route (2.5). Pure but for
/// this device's own name.
fn holder_of(route: &Route, target: &str) -> String {
    // The route names devices by key (the engine's ids). A waiting line names
    // people and devices (P6), so map back to the name this device knows; the
    // target's own name is the fallback and is always known here.
    let name = |id: &str| -> String {
        hex::decode(id)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .map(|k| crate::requests_report::names_here().device(&k))
            .filter(|n| n != "a device")
            .unwrap_or_else(|| target.to_string())
    };
    match route {
        Route::OneTouch(_) => target.to_string(),
        Route::TargetPerson(device) => flow::holder_name(&name(device), false, true, None, target),
        Route::Primary(device) => {
            let mine = crate::overlay::overlay_pubkey_bytes().is_ok_and(|me| flow::device_hex(&me) == *device);
            flow::holder_name(&name(device), true, mine, None, target)
        }
        Route::Refused(_) => target.to_string(),
    }
}

/// The refusal's card, for the asker's one touch: who (this device), what,
/// which device, until (2.3, P5).
fn one_touch_facts(ctx: &AskCtx, target: &str, proof: Proof) -> Facts {
    let now = crate::capability::now_secs();
    Facts {
        asker: crate::display_name(),
        asker_kind: flow::AskKind::YourDevice,
        target: target.to_string(),
        target_is_here: false,
        verb: verb_tag(ctx.verb),
        as_root: false,
        wants: asked_words(ctx.asked.as_ref()),
        made: now,
        note: None,
        holds_until: None,
        lockdown: false,
        target_headless: false,
        kind: Kind::Proof,
        proof: Some(proof),
        one_touch: true,
    }
}

/// File one ask (one Request per verb, all with the same signed `at`) in one
/// store append, and return its first request's hash. A refusal today asks
/// for one verb; the two-verb case is the same builder with a longer slice.
fn file_ask(asker: &DeviceKey, target: &DeviceKey, verb: flow::VerbTag, until: Option<u64>, at: u64) -> Result<Hash> {
    let objects = flow::ask_objects(asker, target, &[verb], until, at, None);
    let signed: Vec<_> = objects
        .into_iter()
        .map(flow::sign_this_device)
        .collect::<Result<Vec<_>>>()?;
    flow::record_all(&signed)?;
    Ok(signed[0].hash())
}

/// The length `--for` named: the card's `today` (its own end, local
/// midnight), or any `ask_window` form (a duration, `never`, an `until ...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AskedLength {
    Today,
    Ask(Ask),
}

/// Parse `--for` for an ask. `today` is the card's length (next local
/// midnight), kept as its own token so the card and the row show "today"
/// rather than a rebuilt number of hours. Pure but for the clock.
pub(crate) fn parse_asked(for_: Option<&str>) -> Result<Option<AskedLength>> {
    match for_ {
        None => Ok(None),
        Some(w) if w.trim().eq_ignore_ascii_case("today") => Ok(Some(AskedLength::Today)),
        Some(w) => crate::ask_window::parse_window(w, crate::capability::now_secs(), true)
            .map(|a| Some(AskedLength::Ask(a)))
            .map_err(|e| err(ExitKind::Usage, format!("--for: {e}"))),
    }
}

/// The end a request asked for, from `--for`: no flag names no end. Pure.
pub(crate) fn asked_until(ask: Option<&AskedLength>, now: u64) -> Option<u64> {
    match ask {
        Some(AskedLength::Today) => Some(flow::today_end(now)),
        Some(AskedLength::Ask(Ask::For(s))) => Some(now.saturating_add(*s)),
        _ => None,
    }
}

/// The asked token as the card words it. Pure.
pub(crate) fn asked_words(ask: Option<&AskedLength>) -> Option<String> {
    match ask? {
        AskedLength::Today => Some("today".to_string()),
        AskedLength::Ask(Ask::For(s)) => Some(crate::ask_window::short(Ask::For(*s))),
        AskedLength::Ask(Ask::NoEnd) => Some("never".to_string()),
    }
}

/// Run `attempt` (one open) with the one request model around it. Returns the
/// attempt's own result once it opens.
pub(crate) async fn with_ask<T, F, Fut>(ctx: &AskCtx, mut attempt: F) -> Result<T>
where
    F: FnMut(Option<Ask>) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let refused = match step(attempt(None).await) {
        Step::Done(r) => return r,
        Step::Refused(r) => r,
    };
    let peer = refused.peer.clone();
    // A signed request needs the peer's device key and this device's access
    // store. Without them (a pairing with no certificate, or no mesh here),
    // the refusal keeps its prose and its one working command (C4).
    let (Some(peer_key), true) = (
        target_key(&peer),
        PersistentAccessStore::has_files(&crate::settings::config_dir()),
    ) else {
        return Err(err(ExitKind::Denied, not_asked_text(&refused, ctx.verb)));
    };
    let owner = target_owner(&peer);
    let creds = flow::credentials_here();
    let route = route_here(ctx, &flow::at_hand_here(), &peer_key, owner)?;
    let json = exit_codes::json_mode();
    let tty = ctx.interactive && !json && ui::caps().live;
    let verb = verb_tag(ctx.verb);

    if let Route::Refused(_) = &route {
        // W6 supplies the lockdown-off command; until then lockdown() is false
        // and this branch cannot run.
        let lines = flow::lockdown_lines(&peer, None);
        let text = lines.join("\n");
        if json {
            ui::json_out(&exit_codes::json_error(ExitKind::Denied, &text, None));
        } else {
            for l in &lines {
                ui::say(l);
            }
        }
        return Err(exit_codes::reported(ExitKind::Denied));
    }

    // The signed request and its answer travel by gossip through this
    // device's background service. With none running, nothing can reach the
    // target: say so in prose and name the command that starts one (C4).
    if crate::daemon_alive().is_none() {
        let line = flow::no_service_line(&peer);
        if exit_codes::json_mode() {
            ui::json_out(&exit_codes::json_error(ExitKind::Denied, &line, None));
        } else {
            ui::say(&line);
        }
        return Err(exit_codes::reported(ExitKind::Denied));
    }
    // A pipe has nobody to touch, so the model routes again without this
    // device's credential and the request is filed.
    let mut route = route;
    if let Route::OneTouch(_) = &route {
        if !tty {
            route = route_here(ctx, &[], &peer_key, owner)?;
        }
    }

    let holder = holder_of(&route, &peer);
    let offer = flow::offer_for(route.word(), Some(holder.as_str()), &peer);
    match offer {
        Offer::Card => one_touch(ctx, &peer, &peer_key, &creds, verb).await?,
        Offer::Filed { holder } => filed(ctx, &peer, &peer_key, &holder, route.word(), verb, tty, json).await?,
        // Handled above; kept total rather than panicking on a router change.
        Offer::Lockdown => {
            for l in flow::lockdown_lines(&peer, None) {
                ui::say(&l);
            }
            return Err(exit_codes::reported(ExitKind::Denied));
        }
    }
    resume(&mut attempt).await
}

/// Run the refused action again after the answer: the grant may take a moment
/// to reach the peer over gossip, so a still-askable refusal is retried for a
/// few seconds, hushed (one waiting line was the whole wait). Any other
/// outcome is returned as it is.
async fn resume<T, F, Fut>(attempt: &mut F) -> Result<T>
where
    F: FnMut(Option<Ask>) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let quiet = ui::hush();
    let mut last: Option<Box<Refused>> = None;
    // Up to 30 s: the answer was signed here, and the target sees it once the
    // daemons gossip it; the same open then goes through.
    for round in 0..60 {
        match step(attempt(None).await) {
            Step::Done(r) => {
                ui::restore_verbosity(quiet);
                return r;
            }
            Step::Refused(r) => {
                last = Some(r);
                if round < 59 {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        }
    }
    ui::restore_verbosity(quiet);
    Err(err(ExitKind::Denied, last.map(|r| r.text.clone()).unwrap_or_default()))
}

/// Draw the asker's one-touch card and sign with it. Returns once the answer
/// is signed, or with the cancel's exit kind.
async fn one_touch(ctx: &AskCtx, peer: &str, peer_key: &DeviceKey, creds: &[flow::HereProof], verb: flow::VerbTag) -> Result<()> {
    let proof = creds
        .first()
        .map(|c| c.proof)
        .ok_or_else(|| err(ExitKind::Denied, not_asked_text_default(peer)))?;
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let now = crate::capability::now_secs();
    let today = flow::today_end(now);
    let facts = one_touch_facts(ctx, peer, proof);
    let card = Card::build(&facts, now, today);
    let lengths = card.lengths.clone();
    let holder = peer.to_string();
    let mut screen = vec![ScreenCard::new(card)];
    let mut signed = false;
    let mut current = proof;
    let mut answer = |_ci: usize, accept: bool, pick: &str| -> Result<AnswerDone> {
        if !accept {
            return Ok(AnswerDone::Cancelled);
        }
        let end = flow::pick_end(pick, now, today);
        let len = lengths
            .iter()
            .find(|(v, _)| v.as_str() == pick)
            .map(|(_, l)| flow::len_label(l))
            .unwrap_or_default();
        // The signed Request and its Answer, both built before either is
        // written: a cancelled prompt leaves nothing behind (3.2).
        let request = flow::request_object(&me, peer_key, verb, Some(end), now, None);
        let request = flow::sign_this_device(request)?;
        let answer = flow::answer_object(request.hash(), &me, peer_key, verb, end);
        match flow::sign_here(current, answer) {
            Ok(signed_answer) => {
                let dir = crate::settings::config_dir();
                let mut ps = PersistentAccessStore::open(&dir)?;
                ps.insert_signed(&request)?;
                ps.insert_signed(&signed_answer)?;
                signed = true;
                Ok(AnswerDone::Signed { done: flow::allowed_line(&len, end, now), result: None, ok: true })
            }
            Err(e) => {
                let notice = if flow::was_cancelled(&e) {
                    current.cancelled_line()
                } else {
                    current.failed_line()
                };
                match notice {
                    Some(notice) => {
                        // The next credential at hand, else the next route.
                        let next = creds.iter().map(|c| c.proof).find(|p| *p != current);
                        if let Some(next) = next {
                            current = next;
                        }
                        Ok(AnswerDone::NotSigned { notice, ask: next.is_none().then(|| holder.clone()), next })
                    }
                    // The owner key file has no prompt: a failure is a real
                    // error, not a card state.
                    None => Err(e),
                }
            }
        }
    };
    let end = flow::run_screen(&mut screen, true, None, flow::CARD_LEGEND, &mut answer)?;
    if signed {
        return Ok(());
    }
    ui::say(&format!("  {}", flow::NOTHING_SIGNED_OR_ASKED));
    if end == ScreenEnd::Interrupted {
        std::process::exit(130);
    }
    Err(exit_codes::reported(ExitKind::Denied))
}

/// The prose fallback with no typed refusal (only reachable if the card was
/// offered with no credential, which cannot happen: the route needs one).
fn not_asked_text_default(peer: &str) -> String {
    format!("No shell access on '{peer}'. Its owner can grant it there; nothing on this device needs to change.")
}

/// File the request and wait on one line, or say it once in a pipe (3.3,
/// 3.5). Returns when the request is accepted (the caller retries the action)
/// or with the outcome's exit kind.
async fn filed(
    ctx: &AskCtx,
    peer: &str,
    peer_key: &DeviceKey,
    holder: &str,
    route_word: &str,
    verb: flow::VerbTag,
    tty: bool,
    json: bool,
) -> Result<()> {
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let now = crate::capability::now_secs();
    let until = asked_until(ctx.asked.as_ref(), now);
    let lead = flow::lead_line(verb, peer, false);
    let hash = file_ask(&me, peer_key, verb, until, now)?;
    let expires = now.saturating_add(match verb {
        flow::VerbTag::Shell => 3600,
        _ => 86400,
    });

    if json {
        let text = format!("{lead}\n{}", flow::asked_line(holder, verb));
        let mut v = exit_codes::json_error(ExitKind::Denied, &text, None);
        v["request"] = json!({
            "id": flow::hash_hex(&hash),
            "status": "pending",
            "route": route_word,
            "holder": holder,
            "expires_at": expires,
        });
        ui::json_out(&v);
        return Err(exit_codes::reported(ExitKind::Denied));
    }
    if !tty {
        ui::say(&lead);
        ui::say(&flow::asked_line(holder, verb));
        return Err(exit_codes::reported(ExitKind::Denied));
    }

    ui::say(&format!("  {lead}"));
    let dir = crate::settings::config_dir();
    let mut poll = || -> Option<WaitEnd> {
        // The request's own end, even if it never reaches the store's view
        // (an empty read must not wait forever).
        if crate::capability::now_secs() >= expires {
            return Some(WaitEnd::Expired);
        }
        let ps = PersistentAccessStore::open(&dir).ok()?;
        let rows = request_rows(ps.store(), &me, ps.local_state(), crate::capability::now_secs());
        let row = rows.iter().find(|r| r.hash == hash)?;
        match &row.state {
            RequestState::Pending => None,
            RequestState::Accepted { .. } => Some(WaitEnd::Accepted),
            RequestState::Declined { .. } => Some(WaitEnd::Declined),
            RequestState::Withdrawn => Some(WaitEnd::Withdrawn),
            RequestState::Expired => Some(WaitEnd::Expired),
            RequestState::Superseded { .. } => Some(WaitEnd::Superseded),
        }
    };
    let end = flow::run_wait(flow::waiting_line(holder), None, &mut poll).await?;
    match end {
        // Accepted is shown only as this line until the retried action passes
        // (contract section 2); the caller retries and the action is the proof.
        WaitEnd::Accepted => {
            ui::say(&format!("  {}", flow::accepted_waiting_line(peer)));
            Ok(())
        }
        WaitEnd::Declined => {
            let text = Outcome::Declined { holder: holder.to_string() }.text(verb, peer, now);
            ui::say(&format!("  {text}"));
            Err(exit_codes::reported(ExitKind::Denied))
        }
        WaitEnd::Withdrawn => {
            let text = Outcome::Withdrawn.text(verb, peer, now);
            ui::say(&format!("  {text}"));
            Err(exit_codes::reported(ExitKind::Denied))
        }
        WaitEnd::Expired => {
            let text = Outcome::Expired { holder: holder.to_string(), ttl: verb.ttl_words() }.text(verb, peer, now);
            ui::say(&format!("  {text}"));
            Err(exit_codes::reported(ExitKind::Denied))
        }
        WaitEnd::Superseded => {
            let text = Outcome::Superseded.text(verb, peer, now);
            ui::say(&format!("  {text}"));
            Err(exit_codes::reported(ExitKind::Denied))
        }
        WaitEnd::Escaped | WaitEnd::Interrupted => {
            withdraw(flow::withdraw_object(hash))?;
            let text = Outcome::Withdrawn.text(verb, peer, now);
            ui::say(&format!("  {text}"));
            if end == WaitEnd::Interrupted {
                std::process::exit(130);
            }
            Err(exit_codes::reported(ExitKind::Denied))
        }
    }
}

/// Sign the withdraw (the asker's own answer, no scope) and record it.
fn withdraw(object: Object) -> Result<()> {
    let signed = flow::sign_this_device(object)?;
    flow::record(&signed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ask_command_names_a_device_and_parses() {
        use clap::Parser;
        assert_eq!(ask_cmd("mac"), "tunlion shell mac");
        assert_eq!(ask_cmd("my mac"), "tunlion shell 'my mac'");
        let cmd = ask_cmd("mac");
        let argv: Vec<&str> = cmd.split_whitespace().collect();
        assert!(crate::Cli::try_parse_from(&argv).is_ok());
    }

    #[test]
    fn a_refusal_with_nothing_filed_prints_the_command_that_asks() {
        let e = refused_from_reason("exec", "mac", filament_peerloop::refusal::SHELL_OFF_REASON);
        let r = e.downcast::<Refused>().expect("serving off is askable");
        let t = not_asked_text(&r, "exec");
        assert!(t.contains("tunlion shell mac") && t.contains("same exec again"), "{t}");
        assert!(!t.contains('<'), "nothing to fill in: {t}");
        assert!(!t.contains("EXEC-MARK") && !t.contains("echo"), "{t}");
        let reason = format!(
            "{}{}",
            filament_peerloop::refusal::SHELL_OFF_REASON,
            filament_peerloop::refusal::request_suffix(&filament_peerloop::consent::AskState {
                id: 7,
                status: "pending".into()
            })
        );
        let r = refused_from_reason("exec", "mac", &reason).downcast::<Refused>().unwrap();
        assert_eq!(r.request.as_ref().map(|a| a.id), Some(7));
        let t = not_asked_text(&r, "shell");
        assert!(t.contains("tunlion requests approve 7") && !t.contains("tunlion shell"), "{t}");
        assert!(!r.head.contains("[request"), "the suffix is not shown: {}", r.head);
        let e = refused_from_reason("exec", "mac", filament_peerloop::refusal::CEILING_REASON);
        assert!(e.downcast_ref::<Refused>().is_none());
    }

    #[test]
    fn the_asked_until_is_the_for_flag_and_never_no_end_by_default() {
        let now = 1_796_032_800;
        assert_eq!(asked_until(None, now), None);
        assert_eq!(asked_until(Some(&AskedLength::Ask(Ask::For(3600))), now), Some(now + 3600));
        assert_eq!(asked_until(Some(&AskedLength::Ask(Ask::NoEnd)), now), None);
        // `today` is the card's own length: next local midnight, not hours.
        assert_eq!(asked_until(Some(&AskedLength::Today), now), Some(flow::today_end(now)));
        assert_eq!(parse_asked(None).unwrap(), None);
        assert_eq!(parse_asked(Some("today")).unwrap(), Some(AskedLength::Today));
        assert_eq!(parse_asked(Some("Today")).unwrap(), Some(AskedLength::Today));
        assert_eq!(
            parse_asked(Some("3d")).unwrap(),
            Some(AskedLength::Ask(Ask::For(3 * 86400)))
        );
        assert!(parse_asked(Some("whenever")).is_err());
        assert_eq!(asked_words(Some(&AskedLength::Today)).as_deref(), Some("today"));
        assert_eq!(asked_words(Some(&AskedLength::Ask(Ask::For(7 * 86400)))).as_deref(), Some("7d"));
        assert_eq!(asked_words(Some(&AskedLength::Ask(Ask::NoEnd))).as_deref(), Some("never"));
    }

    #[test]
    fn the_verb_tag_follows_the_refused_command() {
        assert_eq!(verb_tag("exec"), flow::VerbTag::Shell);
        assert_eq!(verb_tag("shell"), flow::VerbTag::Shell);
        assert_eq!(verb_tag("mount"), flow::VerbTag::Folders);
        assert_eq!(verb_tag("send"), flow::VerbTag::Files);
    }

    #[test]
    fn the_offer_is_never_a_menu() {
        assert_eq!(flow::offer_for("one_touch", Some("studio"), "build-server"), Offer::Card);
        assert!(matches!(flow::offer_for("target_person", Some("build-server"), "build-server"), Offer::Filed { .. }));
    }
}
