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
use filament_peerloop::access_store::{approval_order, hash_id, listed_requests as shown, now_utc_secs, request_rows, PersistentAccessStore, RequestRow};
use tunlion_access::requests::{ApproveWith, Asked, CredKind, RequestState};
use filament_peerloop::request_words::OWNER_APPROVES_ONLY;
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

pub(crate) use filament_peerloop::request_words::{ask_words, exit_warning};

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

/// The listed rows still waiting for an answer: what `approve` and `deny`
/// take. Pure.
fn waiting(rows: Vec<RequestRow>, now: u64) -> Vec<RequestRow> {
    shown(rows, now).into_iter().filter(|r| r.state == RequestState::Pending).collect()
}

/// This device's signed request rows, now, with the store they came from.
fn rows_and_store() -> Option<(DeviceKey, std::sync::Arc<PersistentAccessStore>, Vec<RequestRow>)> {
    let config_dir = crate::settings::config_dir();
    let (Ok(me), Ok(ps)) = (crate::overlay::overlay_pubkey_bytes(), PersistentAccessStore::open_shared(&config_dir)) else {
        return None;
    };
    let now = now_utc_secs();
    let rows = shown(request_rows(ps.store(), &me, ps.local_state(), now), now);
    Some((me, ps, rows))
}

/// This device's signed request rows, now.
pub(crate) fn rows_here() -> Vec<RequestRow> {
    rows_and_store().map(|(_, _, rows)| rows).unwrap_or_default()
}

/// What signs an owner approval at hand here: the owner key this device
/// holds (`owner_authority`'s one answer: the owner-device key, this Mac's
/// Touch ID key) and a security key (`roaming`, held on no device).
#[derive(Debug, Clone, Default)]
pub(crate) struct AtHand {
    pub(crate) here: filament_peerloop::owner_authority::OwnerKeyHere,
    pub(crate) roaming: bool,
}

impl AtHand {
    /// What is at hand on this device now.
    fn now(ps: &PersistentAccessStore, me: &DeviceKey) -> AtHand {
        let config_dir = crate::settings::config_dir();
        let creds = crate::owner_proof::collect_credentials(ps.store(), Some(me), ps.local_state(), now_utc_secs());
        AtHand {
            here: filament_peerloop::owner_authority::owner_key_here_in(&config_dir, Some(ps)),
            roaming: !crate::roaming::live_roaming_keys(&creds, None).is_empty() && crate::roaming::available(),
        }
    }

    /// The passkeys as `proofs` words, in the interactive prompt's order
    /// (`owner_proof::prompted_signers`): this Mac's Touch ID key
    /// (`owner_key_touchid`), then a security key (`passkey`).
    fn passkey_words(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.here.passkey.is_some() {
            out.push("owner_key_touchid");
        }
        if self.roaming {
            out.push("passkey");
        }
        out
    }
}

/// `proofs`: the credentials at hand here that sign an approval of `r`, in
/// the core's one-touch order (`access_store::approval_order`):
/// `owner_key_file` for the owner-device key held here, each passkey word
/// for a passkey; with `phone` (one of the owner's phones can receive an
/// ask, which it signs at rank 2), `phone` first wherever owner proof
/// approves it (10.5). Pure.
pub(crate) fn proofs(r: &RequestRow, me: &DeviceKey, at: &AtHand, phone: bool) -> Vec<String> {
    let here: Vec<String> = approval_order(r, me, &at.here, at.roaming)
        .into_iter()
        .flat_map(|k| match k {
            CredKind::Primary => vec!["owner_key_file".to_string()],
            CredKind::Passkey => at.passkey_words().into_iter().map(str::to_string).collect(),
        })
        .collect();
    let owner_proof = matches!(r.approve_with, Some(ApproveWith::OwnerProof { .. }));
    crate::phone_ask::proofs_with_phone(here, phone && owner_proof)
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

/// Which of the two kinds of request `requests approve/deny <id>` answers
/// (CONTRACT.md "Requests"): a signed request when `id` has a signed id's
/// shape and names one of `rows`, else the consent store's numbered ask.
/// `--allow` picks the capability only for a consent ask; a signed request
/// grants what it asked for (its length is picked with `--for`), so
/// `--allow` with one is refused, never dropped. Pure over `rows`.
pub(crate) fn answers_signed(id: &str, allow: Option<&str>, rows: &[RequestRow]) -> Result<bool> {
    if !is_signed_id(id) || find(rows, id).is_err() {
        return Ok(false);
    }
    match allow {
        Some(a) => Err(err(
            ExitKind::Usage,
            format!(
                "--allow {a} applies to a numbered consent ask; {} is a signed request, which grants what it asked for. \
                 Approve it without --allow (--for picks how long).",
                crate::access_target::shown(id.trim())
            ),
        )),
        None => Ok(true),
    }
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

/// The lines `tunlion requests` prints for the signed requests. Pure.
pub(crate) fn render(rows: &[RequestRow], now: u64, name: impl Fn(&DeviceKey) -> String) -> Vec<String> {
    let mut lines = Vec::new();
    for r in rows {
        let id = short_id(&r.hash);
        let (asker, target) = (name(&r.asker), name(&r.target));
        let words = ask_words(&asker, &target, &r.held.verb);
        lines.push(format!("  {id}   {} {}", ui::paint(Tone::Warn, ui::glyph_extern()), ui::paint(Tone::Warn, &words)));
        let ago = crate::requests_report::ago(now, r.held.at.max(0) as u64);
        lines.push(format!("         asked {ago} · {}", asked_line(r)));
        if r.held.verb.is_exit() && !r.mine {
            lines.push(format!("         {} {}", ui::paint(Tone::Warn, ui::glyph_warn()), exit_warning(&asker, &target)));
        }
        if r.mine && r.state != RequestState::Pending {
            lines.push(format!("         {}", ui::paint(Tone::Dim, r.state.word())));
        } else if r.mine {
            lines.push(format!("         {}", ui::paint(Tone::Dim, "waiting for the owner; to withdraw it:")));
            lines.push(format!("         [ {} ]", ui::paint(Tone::Dim, &format!("tunlion requests deny {id}"))));
        } else if r.approve_with.is_none() {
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
    let rows = waiting(request_rows(ps.store(), &me, ps.local_state(), now), now);
    let row = find(&rows, id)?.clone();
    if row.mine {
        return Err(err(ExitKind::Usage, "this device asked it: the owner approves it, here or from any of their devices"));
    }
    let Some(with) = row.approve_with else {
        return Err(err(ExitKind::Denied, OWNER_APPROVES_ONLY));
    };
    let until = picked_end(duration, row.wants.as_deref(), now, today_end(now)).map_err(|e| err(ExitKind::Usage, e))?;
    let grant = grant_of(&ps, &row.hash)?;
    let answer = approval(row.hash, &grant, until);
    let name = |d: &DeviceKey| name_of(d, &me);
    let (asker, target) = (name(&row.asker), name(&row.target));
    let words = ask_words(&asker, &target, &row.held.verb);
    let end = crate::ask_window::end_text(until);
    // How this device approves is the core's (`RequestRow::approve_with`):
    // its own key, or owner proof (a route always, REQ-ROUTER).
    if with == ApproveWith::DeviceKey {
        let signed = crate::owner_sign::sign_as_device(&mut ps, answer).await?;
        return report("approved", &words, &end, &approved_end_words(&ps, &row, &me, until), &signed.hash(), json);
    }
    let mut say = vec![format!("Approve: {words}, until {end}?")];
    if row.held.verb.is_exit() {
        say.push(format!("  {} {}.", ui::glyph_warn(), exit_warning(&asker, &target)));
    } else if matches!(row.held.verb, Asked::Route(_)) {
        say.push("  The devices that use a route trust only an owner signature, so this needs owner proof.".into());
    }
    let auth = crate::cli_def::OwnerAuthArgs::default();
    if let Some(signed) =
        crate::grant_cmd::through_the_ceremony(&mut ps, vec![answer], me, &auth, json, yes, "approve", &words, say, "  Approve it?").await?
    {
        report("approved", &words, &end, &approved_end_words(&ps, &row, &me, until), &signed.hash(), json)?;
    }
    Ok(())
}

/// How long an approval just written to `ps` lets the asker in
/// ([`filament_peerloop::consent::access_end_words`]): on this device the
/// end the engine holds it to leads (a grant never outlasts the asker's own
/// access here); on another device, the approval's own end.
fn approved_end_words(ps: &PersistentAccessStore, row: &RequestRow, me: &DeviceKey, until: u64) -> String {
    let held = match (row.target_is_here, row.held.verb.verb()) {
        (true, Some(v)) => filament_peerloop::access_gate::held_until_in(ps, *me, row.asker, v, now_utc_secs()),
        _ => None,
    };
    filament_peerloop::consent::access_end_words(Some(until), held)
}

/// `tunlion requests deny <id>` for a signed request: the asker's own is the
/// withdraw (its device key); the target declines with its device key; the
/// owner declines with owner proof from anywhere.
pub(crate) async fn deny(id: &str, json: bool, yes: bool) -> Result<()> {
    let config_dir = crate::settings::config_dir();
    let me = crate::overlay::overlay_pubkey_bytes()?;
    let mut ps = crate::owner_proof::open_initialized_store(&config_dir, OwnerVerifier::tunlion())?;
    let now = now_utc_secs();
    let rows = waiting(request_rows(ps.store(), &me, ps.local_state(), now), now);
    let row = find(&rows, id)?.clone();
    let name = |d: &DeviceKey| name_of(d, &me);
    let words = ask_words(&name(&row.asker), &name(&row.target), &row.held.verb);
    let answer = Object::Answer { request: row.hash, scope: None };
    if row.mine || row.decline_with == Some(ApproveWith::DeviceKey) {
        let signed = crate::owner_sign::sign_as_device(&mut ps, answer).await?;
        let what = if row.mine { "withdrawn" } else { "declined" };
        return report(what, &words, "", "", &signed.hash(), json);
    }
    let auth = crate::cli_def::OwnerAuthArgs::default();
    let say = vec![format!("Decline: {words}?")];
    if let Some(signed) =
        crate::grant_cmd::through_the_ceremony(&mut ps, vec![answer], me, &auth, json, yes, "decline", &words, say, "  Decline it?").await?
    {
        report("declined", &words, "", "", &signed.hash(), json)?;
    }
    Ok(())
}

/// `end`: the approval's own end, for `--json`; `end_words`: how long it
/// lasts as a person reads it ([`approved_end_words`]). Both empty for a
/// decline or a withdraw.
fn report(what: &str, words: &str, end: &str, end_words: &str, h: &Hash, json: bool) -> Result<()> {
    if json {
        ui::json_out(&serde_json::json!({ "ok": true, "verb": "requests", "action": what, "summary": words, "until": if end.is_empty() { None } else { Some(end) }, "hash": hash_id(h) }));
    } else if end_words.is_empty() {
        ui::say(&format!("{} {what}: {words}", ui::paint(Tone::Ok, ui::glyph_ok())));
    } else {
        ui::say(&format!("{} {what}: {words}, {end_words}", ui::paint(Tone::Ok, ui::glyph_ok())));
    }
    Ok(())
}

/// One row as `requests --json` lists it (`api_types::AccessRequest`).
/// `at` is what signs an owner approval here now ([`AtHand`]); `phone`,
/// whether a phone can receive an ask.
pub(crate) fn access_request(r: &RequestRow, me: &DeviceKey, at: &AtHand, phone: bool, name: impl Fn(&DeviceKey) -> String) -> api::AccessRequest {
    let (capability, network) = match r.held.verb {
        Asked::Route(p) => (r.held.verb.word().to_string(), Some(p.to_string())),
        Asked::Use(_) => (r.held.verb.word().to_string(), None),
    };
    let wants = r.wants.clone();
    api::AccessRequest {
        accept: api::accept_window(wants.as_deref()),
        answered_on: r.answered_on.as_ref().map(&name),
        approve_with: r.approve_with.map(|w| w.word().to_string()),
        as_root: false,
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
        proofs: proofs(r, me, at, phone),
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
pub(crate) fn access_requests_here(phone: bool) -> Vec<api::AccessRequest> {
    let Some((me, ps, rows)) = rows_and_store() else { return Vec::new() };
    // Asked of the platform only when some row can take owner proof here.
    let at = if rows.iter().any(|r| matches!(r.approve_with, Some(ApproveWith::OwnerProof { .. }))) {
        AtHand::now(&ps, &me)
    } else {
        AtHand::default()
    };
    rows.iter().map(|r| access_request(r, &me, &at, phone, |d| name_of(d, &me))).collect()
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

    /// A mesh with this device (`laptop`, holding the owner key: rank 1),
    /// an asker (`phone`) and two routers (`nas`, `studio`), all
    /// owner-enrolled, and the phone's subnet ask to `nas` and exit ask to
    /// `studio`, signed at `AT`.
    /// Keys are from fixed seeds, so the rows (and their ids) are the same on
    /// every run. Returns the store's dir, the store, the three keys, the
    /// phone's signer and the two requests' hashes.
    struct RouteMesh {
        _dir: std::path::PathBuf,
        ps: PersistentAccessStore,
        me: DeviceKey,
        phone: DeviceKey,
        studio: DeviceKey,
        nas: DeviceKey,
        phone_kp: ring::signature::Ed25519KeyPair,
        subnet: Hash,
        exit: Hash,
    }

    const AT: u64 = 1_800_000_000;

    fn route_mesh(tag: &str) -> RouteMesh {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tunlion_objects::{CredKind as ObjCred, Credential, PublicKey, Signed};
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        let key = |seed: u8| {
            let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
            let pk: DeviceKey = kp.public_key().as_ref().try_into().unwrap();
            (kp, pk)
        };
        let dir = std::env::temp_dir().join(format!("tl-signed-req-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let sk = phrase.signing_key();
        let ppk = sk.public_key();
        let by_phrase = |o: Object| Signed::sign(o, ppk.clone(), |m| sk.sign(m).to_vec());
        let (_, me) = key(1);
        let (phone_kp, phone) = key(2);
        let (_, studio) = key(3);
        let (_, owner_key) = key(4);
        let (_, nas) = key(5);
        let mut ps = PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&ppk)).unwrap();
        for o in [
            Object::Genesis { cred: Credential { kind: ObjCred::Phrase, key: ppk.clone(), label: "p".into(), held_on: None } },
            Object::Mesh { window: 86_400, until: None },
            Object::Enrol { device: me, until: None, name: None },
            Object::Enrol { device: phone, until: None, name: None },
            Object::Enrol { device: studio, until: None, name: None },
            Object::Enrol { device: nas, until: None, name: None },
            Object::CredAdd { cred: Credential { kind: ObjCred::Device, key: PublicKey::ed25519(owner_key), label: "k".into(), held_on: Some(me) } },
        ] {
            ps.insert_signed(&by_phrase(o)).unwrap();
        }
        ps.record_heard(AT).unwrap();
        let by_phone = |o: Object| Signed::sign(o, PublicKey::ed25519(phone), |m| phone_kp.sign(m).as_ref().to_vec());
        // Two routers: a newer ask to the same router supersedes the older.
        let subnet = by_phone(route_request(phone, nas, p("192.168.1.0/24"), Some("3d"), AT));
        let exit = by_phone(route_request(phone, studio, p("0.0.0.0/0"), None, AT + 1));
        ps.insert_signed(&subnet).unwrap();
        ps.insert_signed(&exit).unwrap();
        RouteMesh { _dir: dir, ps, me, phone, studio, nas, phone_kp, subnet: subnet.hash(), exit: exit.hash() }
    }

    impl RouteMesh {
        fn rows(&self, now: u64) -> Vec<RequestRow> {
            shown(request_rows(self.ps.store(), &self.me, self.ps.local_state(), now), now)
        }

        fn name(&self, d: &DeviceKey) -> String {
            if *d == self.me {
                "laptop".into()
            } else if *d == self.phone {
                "phone".into()
            } else if *d == self.studio {
                "studio".into()
            } else if *d == self.nas {
                "nas".into()
            } else {
                "a device".into()
            }
        }

        /// `requests --json`'s `access_requests`, as the CLI builds them,
        /// on the primary (its owner-device key here) with `passkeys` at
        /// hand too.
        fn listed(&self, now: u64, passkeys: &[&str], phone: bool) -> Vec<api::AccessRequest> {
            let at = AtHand {
                here: filament_peerloop::owner_authority::OwnerKeyHere {
                    device_key: true,
                    passkey: passkeys.contains(&"owner_key_touchid").then(|| tunlion_objects::PublicKey { alg: tunlion_objects::Alg::P256, key: vec![2; 33] }),
                },
                roaming: passkeys.contains(&"passkey"),
            };
            self.rows(now).iter().map(|r| access_request(r, &self.me, &at, phone, |d| self.name(d))).collect()
        }
    }

    fn by_id<'a>(rows: &'a [api::AccessRequest], h: &Hash) -> &'a api::AccessRequest {
        rows.iter().find(|r| r.request_id == hash_id(h)).expect("listed")
    }

    /// A1/A2: `proofs` is the core's one-touch order over what is at hand
    /// here, and `approve_with` the core's rule: on the owner's primary, a
    /// subnet ask takes the owner key held here, then the passkey; an exit
    /// ask never the rank-1 key, so only the passkey (and the phone, which
    /// signs at rank 2); with no passkey here an exit has no proof here, but
    /// the phone is still offered. The rows are the real producer's, and the
    /// desktop reads the same document (`desktop/popover/fixtures/real/route-asks.json`,
    /// `window_model::tests::the_real_route_asks_show_the_owners_card`).
    #[test]
    fn route_ask_proofs_and_approver_are_the_cores() {
        let m = route_mesh("proofs");
        let now = AT + 60;
        let rows = m.listed(now, &["owner_key_touchid", "passkey"], false);
        let (subnet, exit) = (by_id(&rows, &m.subnet), by_id(&rows, &m.exit));
        assert_eq!(subnet.capability, "route");
        assert_eq!(subnet.approve_with.as_deref(), Some("owner_proof"));
        assert_eq!(subnet.proofs, vec!["owner_key_file", "owner_key_touchid", "passkey"]);
        assert_eq!(exit.capability, "exit");
        assert_eq!(exit.approve_with.as_deref(), Some("owner_proof_rank2"));
        assert_eq!(exit.proofs, vec!["owner_key_touchid", "passkey"], "an exit never takes the rank-1 key");

        let rows = m.listed(now, &[], true);
        assert_eq!(by_id(&rows, &m.subnet).proofs, vec!["phone", "owner_key_file"]);
        assert_eq!(by_id(&rows, &m.exit).proofs, vec!["phone"], "the phone signs an exit at rank 2");
        let rows = m.listed(now, &[], false);
        assert!(by_id(&rows, &m.exit).proofs.is_empty());

        // The document the desktop test reads: the producer's own output.
        let rows = m.listed(now, &["passkey"], false);
        let doc = serde_json::to_string_pretty(&serde_json::json!({ "access_requests": rows })).unwrap() + "\n";
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../desktop/popover/fixtures/real/route-asks.json");
        if std::env::var_os("TUNLION_BLESS").is_some() {
            std::fs::write(&fixture, &doc).unwrap();
        }
        assert_eq!(tunlion_source_scan::read_to_string(&fixture).unwrap_or_default(), doc, "rerun with TUNLION_BLESS=1 to write {}", fixture.display());
    }

    /// A2: who approves comes from the row (`approve_with`), never from the
    /// verb and `target_is_here` in this file: the router approves a device
    /// verb on itself with its key, never the use of its network.
    #[test]
    fn no_client_code_here_decides_who_approves() {
        let src = tunlion_source_scan::source!("signed_requests.rs");
        let src = tunlion_source_scan::production(&src);
        for l in src.lines().filter(|l| l.contains("target_is_here")) {
            for n in ["is_route", "Asked::Route", "is_exit", "Asked::Use"] {
                assert!(!l.contains(n), "who approves is decided here again: {l}");
            }
        }
    }

    /// A7: `tunlion requests` says how long ago in one function, the
    /// consent asks' (`requests_report::ago`); this file keeps no copy.
    #[test]
    fn the_listing_has_one_ago() {
        let src = tunlion_source_scan::source!("signed_requests.rs");
        let src = tunlion_source_scan::production(&src);
        assert!(!src.contains("fn ago("), "a second `ago`");
        assert!(src.contains("requests_report::ago("));
    }

    /// A4: the listing rule (docs/protocol/requests.md section 4). The asker
    /// keeps its own requests in any status until `expires_at + SKEW`, and an
    /// accepted one for as long as it is accepted; another's request is
    /// listed only while pending.
    #[test]
    fn the_askers_answered_requests_stay_listed() {
        use tunlion_objects::{PublicKey, Signed};
        let mut m = route_mesh("listing");
        // The phone's own view: it withdraws its exit ask.
        let withdraw = Signed::sign(Object::Answer { request: m.exit, scope: None }, PublicKey::ed25519(m.phone), |x| m.phone_kp.sign(x).as_ref().to_vec());
        m.ps.insert_signed(&withdraw).unwrap();
        let phone_rows = |m: &RouteMesh, now: u64| shown(request_rows(m.ps.store(), &m.phone, m.ps.local_state(), now), now);
        let now = AT + 60;
        let rows = phone_rows(&m, now);
        let exit = rows.iter().find(|r| r.hash == m.exit).expect("the asker's withdrawn ask is listed");
        assert_eq!(exit.state, RequestState::Withdrawn);
        assert!(exit.mine);
        let expired = exit.expires_at + tunlion_access::requests::SKEW as u64 + 1;
        assert!(phone_rows(&m, expired).iter().all(|r| r.hash != m.exit), "listed past expires_at + SKEW");
        // This device (not the asker) lists another's request only while pending.
        assert!(m.rows(now).iter().all(|r| r.hash != m.exit), "a withdrawn request of another device is listed");
        assert!(m.rows(now).iter().any(|r| r.hash == m.subnet));
    }

    /// `requests approve <signed id> --allow <cap>` is refused with a usage
    /// error naming the flag: a signed request grants what it asked for, and
    /// the flag was silently dropped before (audit 0.9.10 #11). Without the
    /// flag the signed request answers; a numbered id, or a hex id no held
    /// request has, goes to the consent store.
    #[test]
    fn allow_on_a_signed_request_is_refused_not_dropped() {
        let m = route_mesh("allow");
        let rows = m.rows(AT + 60);
        let id = hash_id(&m.subnet);
        assert!(answers_signed(&id, None, &rows).unwrap(), "a signed request answers");
        let e = answers_signed(&id, Some("shell"), &rows).unwrap_err();
        assert_eq!(crate::exit_codes::classify(&e), ExitKind::Usage, "{e}");
        assert!(e.to_string().contains("--allow shell") && e.to_string().contains("signed request"), "{e}");
        assert!(!answers_signed("12", Some("shell"), &rows).unwrap(), "a consent ask takes --allow");
        assert!(!answers_signed("0123abcd", Some("shell"), &rows).unwrap(), "no such signed request: the consent store says so");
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
