//! Signed requests in `tunlion requests`: listing, approving and declining a
//! `Request` object (the one request model, `tunlion_access::requests`), and
//! filing one to ask to use another device's network.
//!
//! A route ask is a `Request` whose grant is the route grant from the asker
//! on the router (`GrantVerb::Route(prefix)`): "phone asks to use studio's
//! network 192.168.1.0/24", or "phone asks to use studio as exit node" for
//! `0.0.0.0/0` or `::/0`. Its approval is the owner's signed `Answer` showing
//! that grant with the picked end, made through the owner-proof ceremony
//! from any device: the router's own device key never approves it
//! (REQ-ROUTER), and an exit only at rank 2 or more (REQ-EXIT: a passkey,
//! Touch ID or the phrase, never the owner key in a file; the question
//! defaults to no). The engine counts an answer only by those rules
//! (`requests::may_approve`), so a client that skips them grants nothing.
//!
//! No new verb or flag: `requests` lists them, `requests approve <id>
//! [--for <len>]` and `requests deny <id>` answer them, the ids being the
//! request's hash (a hex prefix of at least 8 digits).

use anyhow::Result;
use filament_peerloop::access_store::{hash_id, now_utc_secs, request_rows, PersistentAccessStore, RequestRow};
use filament_peerloop::owner_words::{run_warning, script_digest_words, script_lines};
use tunlion_access::requests::{Asked, RequestState};
use tunlion_objects::{DeviceKey, Grant, Hash, Object, Prefix};
use tunlion_owner_proof::OwnerVerifier;

use crate::api_types as api;
use crate::exit_codes::{err, ExitKind};
use crate::ui::{self, Tone};

/// The fewest hex digits a request id may be given by.
const MIN_ID_DIGITS: usize = 8;

/// A device's name here; `a device` when it has none (never a key).
fn name_of(d: &DeviceKey, me: &DeviceKey) -> String {
    if d == me {
        return crate::display_name();
    }
    crate::access_target::petname_of(d).unwrap_or_else(|| "a device".into())
}

pub(crate) use filament_peerloop::request_words::{ask_words, exit_warning, row_words};

/// What an approver reads under a run ask: the digest, the whole script and,
/// for root, what that means. Pure.
fn run_detail(r: &RequestRow, target: &str) -> Vec<String> {
    let Some((account, script)) = &r.run else { return Vec::new() };
    let mut out = vec![script_digest_words(script)];
    out.extend(script_lines(script));
    out.push(run_warning(account, target));
    out
}

/// The `Request` a device signs to ask to use `router`'s network for
/// `prefix`, asked for `wants` (a `--for` word; `None` asks for 1 hour).
/// Pure.
pub(crate) fn route_request(me: DeviceKey, router: DeviceKey, prefix: Prefix, wants: Option<&str>, now: u64) -> Object {
    let wants = wants.filter(|w| api::valid_length(w)).unwrap_or("1h");
    let secs = api::length_secs(wants).unwrap_or(3600);
    filament_peerloop::request_words::route_request(me, router, prefix, wants, secs, now)
}

/// File a route ask: this device signs the `Request` with its own key and
/// records it; the daemon carries it to the owner's devices, where it waits
/// in `tunlion requests`. Returns the request's id. The entry point that
/// calls this (a refused `grant ... --on`, or `set exit-node` with no grant)
/// is the asker's existing command.
pub(crate) async fn file_route_ask(router: DeviceKey, prefix: Prefix, wants: Option<&str>) -> Result<Hash> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = crate::owner_proof::open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let signed = crate::owner_sign::sign_as_device(&mut ps, route_request(me, router, prefix, wants, now_utc_secs())).await?;
    Ok(signed.hash())
}

/// The rows `tunlion requests` shows here, while they wait: every signed
/// request this device can answer (the target is this device, or one of the
/// owner's devices: the owner answers from anywhere), and every request this
/// device asked (its waiting line; `deny` withdraws it). Pure over the rows.
pub(crate) fn shown(rows: Vec<RequestRow>) -> Vec<RequestRow> {
    rows.into_iter()
        .filter(|r| r.state == RequestState::Pending && (r.mine || r.target_is_here || r.target_owner_enrolled))
        .collect()
}

/// What `deny` can answer: the rows shown, and an approved run whose approval
/// has not ended (a decline or withdraw beats the approval, so it stops a run
/// that has not started). Pure.
fn deniable(rows: Vec<RequestRow>, now: u64) -> Vec<RequestRow> {
    let (approved, rest): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|r| r.run.is_some() && matches!(r.state, RequestState::Accepted { until, .. } if until > now as i64));
    let mut out = shown(rest);
    out.extend(approved.into_iter().filter(|r| r.mine || r.target_is_here || r.target_owner_enrolled));
    out
}

/// This device's signed request rows, now.
pub(crate) fn rows_here() -> Vec<RequestRow> {
    let config_dir = crate::settings::config_dir();
    let (Ok(me), Ok(ps)) = (crate::overlay::overlay_pubkey_bytes(), PersistentAccessStore::open_shared(&config_dir)) else {
        return Vec::new();
    };
    shown(request_rows(ps.store(), &me, ps.local_state(), now_utc_secs()))
}

/// The id `tunlion requests` prints: 12 hex digits, more while they are all
/// decimal (so it never reads as a consent id). Pure.
pub(crate) fn short_id(h: &Hash) -> String {
    let full = hash_id(h);
    let mut n = 12;
    while n < 21 && full[..n].bytes().all(|b| b.is_ascii_digit()) {
        n += 1;
    }
    full[..n].to_string()
}

/// Whether `id` names a signed request rather than a consent ask: anything
/// that is not 1 to 20 decimal digits. Pure.
pub(crate) fn is_signed_id(id: &str) -> bool {
    let id = id.trim();
    !(1..=20).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_digit())
}

/// The one held request `id` names: a hex prefix of at least 8 digits that
/// matches exactly one. Pure over `rows`.
pub(crate) fn find<'a>(rows: &'a [RequestRow], id: &str) -> Result<&'a RequestRow> {
    let id = id.trim().to_ascii_lowercase();
    if id.len() < MIN_ID_DIGITS || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err(ExitKind::Usage, format!("no request {}: `tunlion requests` lists the ones waiting", crate::access_target::shown(&id))));
    }
    let mut hits = rows.iter().filter(|r| hash_id(&r.hash).starts_with(&id));
    match (hits.next(), hits.next()) {
        (Some(r), None) => Ok(r),
        (Some(_), Some(_)) => Err(err(ExitKind::Usage, format!("{id} names more than one request; give more of its id"))),
        _ => Err(err(ExitKind::Usage, format!("no request {id} is waiting: `tunlion requests` lists the ones waiting"))),
    }
}

/// The asked length's words (`for 3 days`), from the row's signed token.
fn asked_line(r: &RequestRow) -> String {
    match r.wants.as_deref() {
        Some("today") => "for today".into(),
        Some(w) if api::valid_duration(w) => format!("for {}", api::dur_words(w)),
        _ => "for 1 hour".into(),
    }
}

fn ago(now: u64, at: i64) -> String {
    let s = now.saturating_sub(at.max(0) as u64);
    match s {
        0..=59 => format!("{s}s ago"),
        60..=3599 => format!("{}m ago", s / 60),
        _ => format!("{}h ago", s / 3600),
    }
}

/// The lines `tunlion requests` prints for the signed requests. Pure.
pub(crate) fn render(rows: &[RequestRow], now: u64, name: impl Fn(&DeviceKey) -> String) -> Vec<String> {
    let mut lines = Vec::new();
    for r in rows {
        let id = short_id(&r.hash);
        let (asker, target) = (name(&r.asker), name(&r.target));
        let words = row_words(&asker, &target, r);
        lines.push(format!("  {id}   {} {}", ui::paint(Tone::Warn, ui::glyph_extern()), ui::paint(Tone::Warn, &words)));
        match r.run {
            Some(_) => {
                lines.push(format!("         asked {} · runs once", ago(now, r.held.at)));
                lines.extend(run_detail(r, &target).iter().map(|l| format!("         {l}")));
            }
            None => lines.push(format!("         asked {} · {}", ago(now, r.held.at), asked_line(r))),
        }
        if r.held.verb.is_exit() && !r.mine {
            lines.push(format!("         {} {}", ui::paint(Tone::Warn, ui::glyph_warn()), exit_warning(&asker, &target)));
        }
        if r.mine {
            lines.push(format!("         {}", ui::paint(Tone::Dim, "waiting for the owner; to withdraw it:")));
            lines.push(format!("         [ {} ]", ui::paint(Tone::Dim, &format!("tunlion requests deny {id}"))));
        } else {
            lines.push(format!(
                "         [ {} ]   [ {} ]",
                ui::paint(Tone::Bold, &format!("tunlion requests approve {id}")),
                ui::paint(Tone::Dim, &format!("tunlion requests deny {id}")),
            ));
        }
        lines.push(String::new());
    }
    lines
}

/// The signed requests' lines for `tunlion requests`, read here now.
pub(crate) fn render_here() -> Vec<String> {
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return Vec::new() };
    render(&rows_here(), now_utc_secs(), |d| name_of(d, &me))
}

/// The local midnight after `now`: the end "today" gives.
fn today_end(now: u64) -> u64 {
    use chrono::{Duration, Local, TimeZone};
    let Some(t) = Local.timestamp_opt(now.min(i64::MAX as u64) as i64, 0).single() else { return now + 86400 };
    let next = (t.date_naive() + Duration::days(1)).and_hms_opt(0, 0, 0).expect("midnight");
    Local.from_local_datetime(&next).earliest().map(|m| m.timestamp().max(0) as u64).unwrap_or(now + 86400)
}

/// The end an approval signs: `--for` when it is one of the card's lengths
/// (`api_types::card_lengths`; `today` is local midnight, and the desktop's
/// minutes to midnight within a day count as today), else the one-click
/// length (`accept_window`), else the person must pick. No end is never
/// offered for a signed request. Pure.
pub(crate) fn picked_end(duration: Option<&str>, wants: Option<&str>, now: u64, midnight: u64) -> Result<u64, String> {
    let offered = api::card_lengths(wants);
    let pick = match duration.map(str::trim) {
        Some(d) => d.to_string(),
        None => api::accept_window(wants).ok_or_else(|| {
            let lens: Vec<String> = offered.iter().map(|(v, _)| v.clone()).collect();
            format!("pick a length: --for {}", lens.join(", --for "))
        })?,
    };
    if pick == "today" {
        return Ok(midnight);
    }
    if offered.iter().any(|(v, _)| *v == pick) {
        return api::length_secs(&pick).map(|s| now.saturating_add(s)).ok_or_else(|| format!("'{pick}' is not a length"));
    }
    match api::length_secs(&pick) {
        Some(s) if pick.ends_with('m') && s <= 86400 => Ok(now.saturating_add(s)),
        _ => {
            let lens: Vec<String> = offered.iter().map(|(v, _)| v.clone()).collect();
            Err(format!("a signed request is approved for one of: {} (no end is never offered)", lens.join(", ")))
        }
    }
}

/// The end an approval of `row` signs. A run is approved as asked or not at
/// all, so there is no other end to pick (and a surface that cannot show the
/// script, which always passes `--for`, approves none). Pure.
fn approval_end(row: &RequestRow, grant: &Grant, duration: Option<&str>, now: u64, midnight: u64) -> Result<u64, String> {
    match (&row.run, duration, grant.until) {
        (Some(_), None, Some(asked)) => Ok(asked),
        (Some(_), ..) => Err("a script is approved to run once, before its ask ends: drop --for".into()),
        (None, ..) => picked_end(duration, row.wants.as_deref(), now, midnight),
    }
}

/// The `Answer` an approval signs: the request's own grant, with the picked
/// end. Pure.
pub(crate) fn approval(request: Hash, grant: &Grant, until: u64) -> Object {
    Object::Answer { request, scope: Some(Grant { until: Some(until), ..grant.clone() }) }
}

/// The request's signed grant, from the store.
fn grant_of(ps: &PersistentAccessStore, h: &Hash) -> Result<Grant> {
    match ps.store().get(h).map(|s| &s.object) {
        Some(Object::Request { grant, .. }) => Ok(grant.clone()),
        _ => Err(err(ExitKind::Usage, "that request is no longer held here")),
    }
}

/// `tunlion requests approve <id>` for a signed request.
pub(crate) async fn approve(id: &str, duration: Option<&str>, json: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = crate::owner_proof::open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let now = now_utc_secs();
    let rows = shown(request_rows(ps.store(), &me, ps.local_state(), now));
    let row = find(&rows, id)?.clone();
    if row.mine {
        return Err(err(ExitKind::Usage, "this device asked it: the owner approves it, here or from any of their devices"));
    }
    let grant = grant_of(&ps, &row.hash)?;
    let until = approval_end(&row, &grant, duration, now, today_end(now)).map_err(|e| err(ExitKind::Usage, e))?;
    let answer = approval(row.hash, &grant, until);
    let name = |d: &DeviceKey| name_of(d, &me);
    let (asker, target) = (name(&row.asker), name(&row.target));
    let words = row_words(&asker, &target, &row);
    let end = crate::ask_window::end_text(until);
    let route = matches!(row.held.verb, Asked::Route(_));
    // A device verb on this device is its own access: its key answers. A
    // route is never the router's to approve (REQ-ROUTER), nor a run the
    // target's (RUN-OWNER): owner proof only.
    if row.target_is_here && matches!(row.held.verb, Asked::Use(_)) {
        let signed = crate::owner_sign::sign_as_device(&mut ps, answer).await?;
        return report("approved", &words, &end, &signed.hash(), json);
    }
    let mut say = vec![match row.run {
        Some(_) => format!("Approve: {words}, once, before {end}?"),
        None => format!("Approve: {words}, until {end}?"),
    }];
    say.extend(run_detail(&row, &target).into_iter().map(|l| format!("  {l}")));
    if row.held.verb.is_exit() {
        say.push(format!("  {} {}.", ui::glyph_warn(), exit_warning(&asker, &target)));
    } else if route {
        say.push("  The devices that use a route trust only an owner signature, so this needs owner proof.".into());
    }
    let auth = crate::cli_def::OwnerAuthArgs::default();
    if let Some(signed) =
        crate::grant_cmd::through_the_ceremony(&mut ps, vec![answer], me, &auth, json, yes, "approve", &words, say, "  Approve it?").await?
    {
        report("approved", &words, &end, &signed.hash(), json)?;
    }
    Ok(())
}

/// `tunlion requests deny <id>` for a signed request: the asker's own is the
/// withdraw (its device key); the target declines with its device key; the
/// owner declines with owner proof from anywhere.
pub(crate) async fn deny(id: &str, json: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = crate::owner_proof::open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let now = now_utc_secs();
    let rows = deniable(request_rows(ps.store(), &me, ps.local_state(), now), now);
    let row = find(&rows, id)?.clone();
    let name = |d: &DeviceKey| name_of(d, &me);
    let words = row_words(&name(&row.asker), &name(&row.target), &row);
    let answer = Object::Answer { request: row.hash, scope: None };
    if row.mine || row.target_is_here {
        let signed = crate::owner_sign::sign_as_device(&mut ps, answer).await?;
        let what = if row.mine { "withdrawn" } else { "declined" };
        return report(what, &words, "", &signed.hash(), json);
    }
    let auth = crate::cli_def::OwnerAuthArgs::default();
    let say = vec![format!("Decline: {words}?")];
    if let Some(signed) =
        crate::grant_cmd::through_the_ceremony(&mut ps, vec![answer], me, &auth, json, yes, "decline", &words, say, "  Decline it?").await?
    {
        report("declined", &words, "", &signed.hash(), json)?;
    }
    Ok(())
}

fn report(what: &str, words: &str, end: &str, h: &Hash, json: bool) -> Result<()> {
    if json {
        ui::json_out(&serde_json::json!({ "ok": true, "verb": "requests", "action": what, "summary": words, "until": if end.is_empty() { None } else { Some(end) }, "hash": hash_id(h) }));
    } else if end.is_empty() {
        ui::say(&format!("{} {what}: {words}", ui::paint(Tone::Ok, ui::glyph_ok())));
    } else {
        ui::say(&format!("{} {what}: {words}, until {end}", ui::paint(Tone::Ok, ui::glyph_ok())));
    }
    Ok(())
}

/// One row as `requests --json` lists it (`api_types::AccessRequest`).
pub(crate) fn access_request(r: &RequestRow, me: &DeviceKey, name: impl Fn(&DeviceKey) -> String) -> api::AccessRequest {
    let (capability, network) = match r.held.verb {
        Asked::Route(p) => (r.held.verb.word().to_string(), Some(p.to_string())),
        Asked::Use(_) | Asked::Run { .. } => (r.held.verb.word().to_string(), None),
    };
    let run = r.run.as_ref();
    // The owner key held in a file is rank 1: never a proof for an exit.
    let needs_rank2 = r.held.verb.is_exit() || matches!(r.held.verb, Asked::Run { root: true, .. });
    let proofs = if r.owner_key_here && !needs_rank2 { vec!["owner_key_file".to_string()] } else { Vec::new() };
    let wants = r.wants.clone();
    api::AccessRequest {
        accept: api::accept_window(wants.as_deref()),
        answered_on: r.answered_on.as_ref().map(&name),
        as_root: matches!(r.held.verb, Asked::Run { root: true, .. }),
        account: run.map(|(account, _)| account.clone()),
        script: run.map(|(_, script)| script.clone()),
        script_sha256: run.map(|(_, script)| hex::encode(tunlion_objects::script_sha256(script))),
        asked_at: r.held.at.max(0) as u64,
        asker_device: name(&r.asker),
        asker_kind: r.asker_kind.word().to_string(),
        asker_name: name(&r.asker),
        capability,
        expires_at: r.expires_at,
        granted_until: match r.state {
            RequestState::Accepted { until, .. } => Some(until.max(0) as u64),
            _ => None,
        },
        holder_device: r.holder.as_ref().map(&name),
        holder_is_mine: r.holder_is_mine,
        holder_online: None,
        holder_owner_name: None,
        holds_until: r.holds_until,
        mine: r.mine,
        network,
        note: r.note.clone(),
        proof_unavailable: None,
        proofs,
        request_id: hash_id(&r.hash),
        route: r.route.word().to_string(),
        status: r.state.word().to_string(),
        target: name(&r.target),
        target_headless: None,
        target_is_here: r.target == *me,
        target_lockdown: false,
        wants,
    }
}

/// Every signed request row here, as `requests --json` lists them.
pub(crate) fn access_requests_here() -> Vec<api::AccessRequest> {
    let Ok(me) = crate::overlay::overlay_pubkey_bytes() else { return Vec::new() };
    rows_here().iter().map(|r| access_request(r, &me, |d| name_of(d, &me))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_objects::{GrantVerb, Grantee, Target};

    fn p(s: &str) -> Prefix {
        let (a, l) = s.split_once('/').unwrap();
        Prefix::new(a.parse().unwrap(), l.parse().unwrap()).unwrap()
    }

    fn asked(s: &str) -> Asked {
        let (a, l) = s.split_once('/').unwrap();
        Asked::Route(tunlion_access::Prefix::new(a.parse().unwrap(), l.parse().unwrap()).unwrap())
    }

    /// The list says what the asker would get: a router's network by its
    /// prefix, or the router as its exit node.
    #[test]
    fn a_route_ask_reads_as_the_network_or_the_exit() {
        assert_eq!(ask_words("phone", "studio", &asked("192.168.1.0/24")), "phone asks to use studio's network 192.168.1.0/24");
        assert_eq!(ask_words("phone", "studio", &asked("0.0.0.0/0")), "phone asks to use studio as exit node");
        assert_eq!(ask_words("phone", "studio", &asked("::/0")), "phone asks to use studio as exit node");
        assert_eq!(ask_words("phone", "studio", &Asked::Use(tunlion_access::Verb::Shell)), "phone asks to open a shell on studio");
        assert_eq!(
            exit_warning("phone", "studio"),
            "all of phone's internet traffic would go out through studio; approving needs a passkey, Touch ID or the recovery phrase"
        );
        let hints = format!("  tunlion requests approve {id}\n  tunlion requests deny {id}", id = short_id(&[0xab; 32]));
        assert!(crate::tests::hint_problems(&hints).is_empty(), "{:?}", crate::tests::hint_problems(&hints));
    }

    /// The asker's `Request` is the route grant from it on the router with
    /// the asked prefix exactly, its end the asked length, and the note the
    /// machine line the card reads (`ask:route for:3d`).
    #[test]
    fn the_route_request_is_the_route_grant_asked() {
        let now = 1_800_000_000;
        let Object::Request { grant, at, note } = route_request([1; 32], [2; 32], p("192.168.1.0/24"), Some("3d"), now) else { unreachable!() };
        assert_eq!(at, now);
        assert_eq!(grant.from, Grantee::Device([1; 32]));
        assert_eq!(grant.target, Target::Device([2; 32]));
        assert_eq!(grant.verb, GrantVerb::Route(p("192.168.1.0/24")));
        assert_eq!(grant.until, Some(now + 3 * 86400));
        assert_eq!(note.as_deref(), Some("ask:route for:3d"));
        assert_eq!(tunlion_access::requests::asked_token(note.as_deref()).as_deref(), Some("3d"));
        let Object::Request { grant, note, .. } = route_request([1; 32], [2; 32], p("::/0"), None, now) else { unreachable!() };
        assert_eq!(grant.until, Some(now + 3600));
        assert_eq!(note.as_deref(), Some("ask:exit for:1h"));
    }

    /// An approval signs one of the card's lengths and never no end; with
    /// no `--for` it takes the one-click length, and a length past 30 days
    /// with none must be picked.
    #[test]
    fn an_approval_signs_a_length_the_card_offers() {
        let now = 1_800_000_000;
        let midnight = now + 5000;
        assert_eq!(picked_end(None, Some("3d"), now, midnight), Ok(now + 3 * 86400));
        assert_eq!(picked_end(None, None, now, midnight), Ok(now + 3600));
        assert_eq!(picked_end(Some("7d"), Some("3d"), now, midnight), Ok(now + 7 * 86400));
        assert_eq!(picked_end(Some("today"), Some("3d"), now, midnight), Ok(midnight));
        assert_eq!(picked_end(Some("437m"), None, now, midnight), Ok(now + 437 * 60), "the desktop's today");
        assert!(picked_end(Some("never"), Some("never"), now, midnight).is_err());
        assert!(picked_end(Some("2h"), Some("3d"), now, midnight).is_err(), "not on the card");
        assert!(picked_end(None, Some("45d"), now, midnight).is_err(), "must be picked");
        assert_eq!(picked_end(Some("45d"), Some("45d"), now, midnight), Ok(now + 45 * 86400));
    }

    /// The approval is the asked grant, the end the picked one.
    #[test]
    fn the_approval_is_the_asked_grant_with_the_picked_end() {
        let Object::Request { grant, .. } = route_request([1; 32], [2; 32], p("0.0.0.0/0"), Some("1h"), 100) else { unreachable!() };
        let Object::Answer { request, scope: Some(g) } = approval([9; 32], &grant, 7200) else { unreachable!() };
        assert_eq!(request, [9; 32]);
        assert_eq!(g, Grant { until: Some(7200), ..grant });
        assert!(filament_peerloop::owner_plan::needs_rank2_signer(&[approval([9; 32], &g, 7200)]), "an exit approval is signed at rank 2");
    }

    fn run_row(account: &str, state: RequestState) -> (RequestRow, Grant) {
        let grant = Grant {
            accounts: None,
            intro: None,
            from: Grantee::Device([1; 32]),
            verb: GrantVerb::Run { account: account.into(), script: "apt-get update\nid\n".into() },
            target: Target::Device([2; 32]),
            until: Some(4600),
        };
        let row = RequestRow {
            approver_rank: 0,
            run: Some((account.into(), "apt-get update\nid\n".into())),
            hash: [0xab; 32],
            asker: [1; 32],
            target: [2; 32],
            note: None,
            wants: None,
            held: tunlion_access::requests::HeldRequest {
                id: "ab".repeat(32),
                asker: "a".into(),
                target: "t".into(),
                verb: Asked::Run { digest: [3; 32], root: account == "root" },
                at: 1000,
                until: Some(4600),
                note: None,
            },
            state,
            expires_at: 4600,
            asker_kind: tunlion_access::requests::AskerKind::YourDevice,
            owner_primary: None,
            route: tunlion_access::requests::Route::Primary("t".into()),
            holder: None,
            holder_is_mine: false,
            target_is_here: false,
            target_owner_enrolled: true,
            owner_key_here: true,
            mine: false,
            holds_until: None,
            answered_on: None,
        };
        (row, grant)
    }

    /// The approver reads the whole script, its digest and what root means;
    /// `--json` carries the same, and offers no rank-1 proof for root.
    #[test]
    fn a_run_is_listed_with_the_whole_script() {
        let (row, _) = run_row("root", RequestState::Pending);
        let name = |d: &DeviceKey| if d[0] == 1 { "agent".to_string() } else { "vps".to_string() };
        let text = crate::ui::strip_ansi(&render(std::slice::from_ref(&row), 1000, name).join("\n"));
        for part in ["agent asks to run a script as root on vps", "| apt-get update", "| id", "it runs as root", &script_digest_words("apt-get update\nid\n")] {
            assert!(text.contains(part), "{part}: {text}");
        }
        let json = access_request(&row, &[9; 32], name);
        assert_eq!((json.capability.as_str(), json.as_root, json.account.as_deref()), ("run", true, Some("root")));
        assert_eq!(json.script.as_deref(), Some("apt-get update\nid\n"));
        assert!(json.proofs.is_empty(), "the owner key in a file never approves root");
        assert!(!json.fits_a_card(), "a surface without the script offers no approval");
        let (user, _) = run_row("deploy", RequestState::Pending);
        let json = access_request(&user, &[9; 32], name);
        assert!(!json.as_root && json.proofs == ["owner_key_file"]);
    }

    /// No end is picked for a run, a root run is signed at rank 2, and an
    /// approved one can still be declined until its end.
    #[test]
    fn a_run_is_approved_as_asked_and_can_be_stopped() {
        let (row, grant) = run_row("root", RequestState::Pending);
        assert_eq!(approval_end(&row, &grant, None, 1000, 0), Ok(4600));
        assert!(approval_end(&row, &grant, Some("1h"), 1000, 0).is_err());
        assert!(filament_peerloop::owner_plan::needs_rank2_signer(&[approval(row.hash, &grant, 4600)]));
        let (_, user) = run_row("deploy", RequestState::Pending);
        assert!(!filament_peerloop::owner_plan::needs_rank2_signer(&[approval(row.hash, &user, 4600)]));
        let accepted = RequestState::Accepted { answer: String::new(), until: 4600 };
        let (row, _) = run_row("root", accepted);
        assert_eq!(deniable(vec![row.clone()], 2000).len(), 1);
        assert!(deniable(vec![row.clone()], 4600).is_empty());
        assert!(shown(vec![row]).is_empty(), "approved: no longer waiting");
    }

    /// Ids: 1 to 20 decimal digits are the consent store's; anything else is
    /// a signed request's hash prefix, at least 8 hex digits, matching one.
    #[test]
    fn a_signed_id_is_a_hex_prefix_and_a_consent_id_is_decimal() {
        assert!(!is_signed_id("12345"));
        assert!(is_signed_id("0123abcd"));
        assert!(is_signed_id(&"ab".repeat(32)));
        assert!(is_signed_id("123456789012345678901"));
        assert_eq!(short_id(&[0xab; 32]), "abababababab");
        let mut decimal = [0x12; 32];
        decimal[6] = 0xab;
        assert_eq!(short_id(&decimal), "121212121212a", "past the decimal run: never read as a consent id");
    }
}
