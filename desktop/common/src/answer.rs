//! An answer the popover hands to the tray. The popover is short-lived: it
//! closes on Escape, on focus loss, or when the tray opens it afresh. So it
//! never runs `requests approve` or `requests deny` itself. It writes an
//! [`AnswerRequest`] as one JSON line on its stdout, a pipe only the tray
//! that started it holds, so nothing else (a file dropped in the state dir,
//! another program) can ask the tray to grant. (Files the tray does act on,
//! START_REQUEST and TRAY_SET_REQUEST, start the daemon or flip login and
//! browser mode; none grants anything.) The tray, which outlives the
//! popover, reads the asks again, runs the CLI, and writes the
//! [`AnswerResult`] back as one JSON line on the popover's stdin; when that
//! popover is gone, it shows the outcome as a notification instead. The
//! outcome is always shown.
//!
//! The rules here are pure, so they are tested here:
//! - act only on the same ask (id, peer, capability, asked length), still
//!   pending in a fresh read; a signed request is acted on only while the
//!   read lists it `open`, with the same asker, verb and asked length;
//! - a length is one the card offers (`length::lengths`), or `today`; never
//!   no end;
//! - say what happened, and never "Nothing changed" when something may have.

use crate::api_types::RequestsReport;
use crate::request_ux as ux;
use serde::{Deserialize, Serialize};

/// Files an earlier version used for this; the tray removes them at start
/// and never reads them.
pub const OLD_FILES: [&str; 2] = ["popover-answer.request", "popover-answer.result"];
/// An older request is not acted on (a clock jump, a stuck pipe).
pub const MAX_AGE_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerRequest {
    /// Matches the result to the press.
    pub nonce: String,
    /// When it was pressed, Unix seconds.
    pub at: u64,
    /// The consent store's numeric ask (0 when the answer names `request`).
    pub id: u64,
    pub peer: String,
    pub capability: String,
    /// What the ask asked for, as the card saw it.
    pub wants: Option<String>,
    pub accept: bool,
    /// The length picked: a `--for` value or `today`. Ignored for Decline.
    pub pick: String,
    /// This device's name, for the confirmation.
    pub me: String,
    /// The signed request's id, hex (the one request model): the answer is
    /// `requests approve|deny <id> -y`, and `id` above is 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// The signed request asks for a root shell (never a different ask).
    #[serde(default)]
    pub as_root: bool,
    /// The signed request is this device's own: deny is the withdraw.
    #[serde(default)]
    pub mine: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// Accepted: the CLI says what it granted.
    Applied,
    /// Declined.
    Declined,
    /// Nothing was run: the ask is gone or changed.
    Gone,
    /// Nothing was run: the background service did not answer the read.
    NoAnswer,
    /// The command ran but did not say it worked (a timeout, an error).
    Unconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerResult {
    pub nonce: String,
    pub id: u64,
    pub outcome: Outcome,
    /// The line to show.
    pub text: String,
}

impl AnswerRequest {
    fn result(&self, outcome: Outcome, text: String) -> AnswerResult {
        AnswerResult { nonce: self.nonce.clone(), id: self.id, outcome, text }
    }
}

/// Is a pick one the cards offer for this ask (`length::lengths`): never
/// more than they offer, and never no end.
pub fn pick_ok(wants: Option<&str>, pick: &str) -> bool {
    crate::length::lengths(wants).iter().any(|(v, _)| v == pick)
}

/// Is `id` a signed request's id as `requests approve|deny` takes it: 64
/// hex digits. A shorter, longer or non-hex string is never passed to the
/// CLI (a `-` in it would read as a flag).
pub fn request_id_ok(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Does a fresh read still list this signed request, pending, as the card
/// saw it? The one request model's rule: `request_id`, `asker_device`,
/// `capability`, `as_root`, `mine` and the asked length, and still
/// `pending`; anything else counts for nothing (REQ-STALE).
fn same_signed(req: &AnswerRequest, id: &str, fresh: &RequestsReport) -> bool {
    if !request_id_ok(id) {
        return false;
    }
    let Some(cap) = ux::Verb::of(&req.capability) else { return false };
    fresh.access_requests.iter().any(|r| {
        r.request_id == id
            && r.asker_device == req.peer
            && ux::Verb::of(&r.capability).map(ux::Verb::wire) == Some(cap.wire())
            && r.as_root == req.as_root
            && r.mine == req.mine
            && r.wants == req.wants
            && r.status == "pending"
    })
}

/// What to run for `req`, given a fresh read of the requests (None: the CLI
/// did not answer) and, for `today`, the minutes until local midnight.
/// Either the CLI's arguments or the result to report without running
/// anything. A signed request answers with `requests approve <id> --for
/// <len> -y` or `requests deny <id> -y`; on the asker's own request `deny`
/// is the withdraw. No end is never offered, so `plan` refuses `never` like
/// any length not on the card.
pub fn plan(req: &AnswerRequest, fresh: Option<&RequestsReport>, now: u64, today_minutes: u64) -> Result<Vec<String>, AnswerResult> {
    if now.saturating_sub(req.at) > MAX_AGE_SECS || req.at > now + MAX_AGE_SECS {
        return Err(req.result(Outcome::Gone, format!("That press on {}'s request is too old to act on. Nothing was done.", ux::shown(&req.peer))));
    }
    let Some(fresh) = fresh else {
        return Err(req.result(Outcome::NoAnswer, ux::SERVICE_RESULT.into()));
    };
    if let Some(id) = req.request.as_deref().filter(|s| !s.is_empty()) {
        if !same_signed(req, id, fresh) {
            return Err(req.result(Outcome::Gone, ux::gone_result(&req.peer)));
        }
        if req.mine && req.accept {
            // The asker's own request has no accept: deny is the withdraw.
            return Err(req.result(Outcome::Gone, ux::gone_result(&req.peer)));
        }
        if !req.accept {
            return Ok(vec!["requests".into(), "deny".into(), id.to_string(), "-y".into()]);
        }
        if !pick_ok(req.wants.as_deref(), &req.pick) || req.pick == "never" {
            return Err(req.result(Outcome::Gone, format!("That length can't be granted. Nothing changed for {}.", ux::shown(&req.peer))));
        }
        let dur = if req.pick == "today" { format!("{}m", today_minutes.max(1)) } else { req.pick.clone() };
        return Ok(vec!["requests".into(), "approve".into(), id.to_string(), "--for".into(), dur, "-y".into()]);
    }
    let same = fresh.asks.iter().any(|a| a.id == req.id && a.peer == req.peer && a.capability == req.capability && a.wants == req.wants);
    if !same {
        return Err(req.result(Outcome::Gone, gone_line(&req.peer)));
    }
    let id = req.id.to_string();
    if !req.accept {
        return Ok(vec!["requests".into(), "deny".into(), id]);
    }
    if !pick_ok(req.wants.as_deref(), &req.pick) {
        return Err(req.result(Outcome::Gone, format!("That length can't be granted. Nothing changed for {}.", req.peer)));
    }
    let dur = if req.pick == "today" { format!("{}m", today_minutes.max(1)) } else { req.pick.clone() };
    Ok(vec!["requests".into(), "approve".into(), id, "--allow".into(), req.capability.clone(), "--for".into(), dur])
}

/// "Extend 1 hour" under the popover's Ending soon, handed to the tray on
/// the same pipe as an answer. It names only what to extend: the tray reads
/// the asks again and moves that end an hour past where it is now, through
/// its own Extend (`grant`, then `revoke` of the old grant by name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendRequest {
    /// When it was pressed, Unix seconds.
    pub at: u64,
    /// The device whose access here ends soon.
    pub extend: String,
    /// Its capability that ends, in the CLI's names (`transfer`).
    pub capability: String,
    /// The device's key (hex), as `requests --json` names it: how the tray
    /// finds that end and its grants again, never by the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// The device key `grants extend` takes for `req`, from a fresh read: the
/// end it names is still coming and the CLI can move it. None when the press
/// is too old, it names no key (a device is never found by its name), or
/// that end is gone or cannot move. Pure.
pub fn extend_key(req: &ExtendRequest, fresh: Option<&RequestsReport>, now: u64) -> Option<String> {
    if now.saturating_sub(req.at) > MAX_AGE_SECS || req.at > now + MAX_AGE_SECS {
        return None;
    }
    let key = req.key.as_deref()?;
    let e = fresh?.ending_soon.iter().find(|e| {
        e.key.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(key)) && (e.cap.as_deref() == Some(req.capability.as_str()) || (e.cap.is_none() && e.caps.contains(&req.capability)))
    })?;
    (e.ends > now && e.extends_to.is_some()).then(|| key.to_string())
}

/// What the CLI's reply means: how its run ended ([`crate::run_cli_said`]).
pub fn outcome(req: &AnswerRequest, cli: crate::Ran) -> AnswerResult {
    use crate::DaemonReply;
    match cli {
        DaemonReply::Answered(said) if req.accept => {
            // The CLI's own result line names the real end, also when the
            // device already held it longer and nothing changed.
            let said = result_line(&said);
            let text = if said.is_empty() { applied_line(&req.me, &req.peer, &req.capability, &req.pick) } else { said };
            req.result(Outcome::Applied, text)
        }
        DaemonReply::Answered(_) => req.result(Outcome::Declined, DECLINED_LINE.into()),
        DaemonReply::Refused(_) => req.result(Outcome::Unconfirmed, ux::unconfirmed_result(&req.peer, req.accept)),
        // No answer: unconfirmed, and why, never a guessed outcome.
        DaemonReply::NoAnswer(n) => req.result(Outcome::Unconfirmed, ux::unconfirmed_because(&req.peer, req.accept, n)),
    }
}

/// The result line of `requests approve` (`jane can ... until 2026-12-08
/// 19:00.`, or `jane already has ... until ...; nothing changed`), without
/// colour codes, its check mark, the dim reason after it, or any warning
/// lines around it. Empty when there is none.
pub fn result_line(out: &str) -> String {
    plain(out)
        .lines()
        .map(|l| l.trim().trim_start_matches(|c: char| !c.is_alphanumeric()).trim())
        .map(|l| l.strip_prefix("ok ").unwrap_or(l))
        .find(|l| (l.contains(" can ") && l.contains(" until ")) || l.contains(" already has "))
        .map(|l| match l.find(". (") {
            Some(i) => l[..=i].to_string(),
            None => l.to_string(),
        })
        .unwrap_or_default()
}

/// `out` without terminal colour codes.
pub fn plain(out: &str) -> String {
    let mut clean = String::with_capacity(out.len());
    let mut it = out.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            // ESC [ ... final byte
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if ('@'..='~').contains(&d) {
                        break;
                    }
                }
            }
            continue;
        }
        clean.push(c);
    }
    clean
}

/// The capability in the words people use.
pub fn cap_word(c: &str) -> String {
    match c {
        "transfer" => "files".into(),
        "mount" => "folders".into(),
        "" => "access".into(),
        _ if c.starts_with("route") => c.replacen(':', " ", 1),
        _ => c.into(),
    }
}

/// The confirmation when the CLI said nothing: what was asked for.
pub fn applied_line(me: &str, peer: &str, cap: &str, pick: &str) -> String {
    let how = if pick == "today" { "until midnight".to_string() } else { format!("for {}", crate::length::window_words(pick)) };
    format!("Applied on {}. {} can use {} {how}.", ux::shown(me), ux::shown(peer), cap_word(cap))
}

pub const DECLINED_LINE: &str = ux::DECLINED_RESULT;

pub fn gone_line(peer: &str) -> String {
    ux::gone_result(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No end is never offered: a press that names it is refused like any
    /// length not on the card, whatever arrives on the tray's pipe.
    #[test]
    fn no_end_is_never_granted() {
        let fresh: RequestsReport = serde_json::from_value(serde_json::json!({
            "api_version": 1, "ok": true, "verb": "requests", "devices": {"online": 1, "total": 1}, "ending_soon": [],
            "asks": [{"ago": "1m ago", "capability": "transfer", "id": 7, "peer": "phone", "wants": "3d"}]
        }))
        .unwrap();
        let mut r = AnswerRequest { id: 7, at: 1000, ..req(true, "never") };
        r.wants = Some("3d".into());
        let e = plan(&r, Some(&fresh), 1000, 60).unwrap_err();
        assert!(e.text.contains("can't be granted"), "no end was granted: {}", e.text);
        r.pick = "3d".into();
        assert_eq!(plan(&r, Some(&fresh), 1000, 60).unwrap()[6], "3d");
    }

    /// A signed request (the one request model) is answered with its own
    /// id, and only while the fresh read still lists it pending, as the card
    /// saw it. On the asker's own request, deny is the withdraw.
    #[test]
    fn a_signed_request_is_answered_only_while_pending() {
        let report = |status: &str, capability: &str, wants: Option<&str>| -> RequestsReport {
            serde_json::from_value(serde_json::json!({
                "api_version": 1, "ok": true, "verb": "requests", "asks": [], "devices": {"online": 1, "total": 1}, "ending_soon": [],
                "access_requests": [{
                    "request_id": "9f2c0a1b7e000000000000000000000000000000000000000000000000000000", "asker_name": "dvps", "asker_device": "dvps",
                    "asker_kind": "your_device", "capability": capability, "target": "build-server",
                    "target_is_here": false, "wants": wants, "asked_at": 900, "expires_at": 9000,
                    "note": null, "mine": false, "route": "primary", "holder_device": "dvps",
                    "holder_is_mine": true, "approve_with": "owner_proof", "proofs": ["owner_key_touchid"], "status": status,
                    "accept": null
                }]
            }))
            .unwrap()
        };
        let pending = report("pending", "shell", Some("1h"));
        let mut r = req(true, "1h");
        r.id = 0;
        r.request = Some("9f2c0a1b7e000000000000000000000000000000000000000000000000000000".into());
        r.capability = "shell".into();
        r.wants = Some("1h".into());
        r.peer = "dvps".into();
        assert_eq!(plan(&r, Some(&pending), 1001, 60).unwrap(), ["requests", "approve", "9f2c0a1b7e000000000000000000000000000000000000000000000000000000", "--for", "1h", "-y"]);
        assert_eq!(plan(&req(false, "1h"), Some(&pending), 1001, 60).unwrap_err().outcome, Outcome::Gone, "the unsigned shape names no ask");
        r.accept = false;
        assert_eq!(plan(&r, Some(&pending), 1001, 60).unwrap(), ["requests", "deny", "9f2c0a1b7e000000000000000000000000000000000000000000000000000000", "-y"]);
        // Answered, withdrawn or superseded elsewhere: nothing runs.
        for status in ["accepted", "declined", "withdrawn", "expired", "superseded"] {
            let e = plan(&req_with(&r, true), Some(&report(status, "shell", Some("1h"))), 1001, 60).unwrap_err();
            assert_eq!(e.outcome, Outcome::Gone, "{status}");
            assert_eq!(e.text, "dvps's request is no longer waiting. Nothing was granted.");
        }
        // Another capability, another asker, another asked length: not the card.
        for (cap, wants) in [("folders", Some("1h")), ("shell", Some("3d"))] {
            assert!(plan(&req_with(&r, true), Some(&report("pending", cap, wants)), 1001, 60).is_err());
        }
        let mut other = req_with(&r, true);
        other.peer = "studio".into();
        assert!(plan(&other, Some(&pending), 1001, 60).is_err(), "another asker's device");
        // No end is refused for a signed request too.
        let mut never = req_with(&r, true);
        never.pick = "never".into();
        assert!(plan(&never, Some(&pending), 1001, 60).is_err());
        assert!(plan(&r, None, 1001, 60).is_err(), "no read, nothing run");
    }

    /// The same id, asker and capability is not the same ask when it is for
    /// a root shell or when it is this device's own: nothing runs.
    #[test]
    fn root_and_mine_are_part_of_the_same_ask() {
        let report = |root: bool, mine: bool| -> RequestsReport {
            serde_json::from_value(serde_json::json!({
                "api_version": 1, "ok": true, "verb": "requests", "asks": [], "devices": {"online": 1, "total": 1}, "ending_soon": [],
                "access_requests": [{
                    "request_id": "9f2c0a1b7e000000000000000000000000000000000000000000000000000000",
                    "asker_name": "dvps", "asker_device": "dvps", "asker_kind": "your_device",
                    "capability": "shell", "target": "build-server", "target_is_here": false,
                    "wants": "1h", "asked_at": 900, "expires_at": 9000, "note": null,
                    "as_root": root, "mine": mine, "route": "primary",
                    "holder_device": "dvps", "holder_is_mine": true, "approve_with": "owner_proof", "proofs": ["owner_key_touchid"],
                    "status": "pending", "accept": null
                }]
            }))
            .unwrap()
        };
        let mut r = req(true, "1h");
        r.id = 0;
        r.request = Some("9f2c0a1b7e000000000000000000000000000000000000000000000000000000".into());
        r.capability = "shell".into();
        r.wants = Some("1h".into());
        r.peer = "dvps".into();
        assert!(plan(&r, Some(&report(false, false)), 1001, 60).is_ok());
        let mut root = req_with(&r, true);
        root.as_root = true;
        assert_eq!(plan(&root, Some(&report(false, false)), 1001, 60).unwrap_err().outcome, Outcome::Gone, "not the root ask");
        root.as_root = false;
        root.mine = true;
        assert_eq!(plan(&root, Some(&report(false, false)), 1001, 60).unwrap_err().outcome, Outcome::Gone, "not this device's own ask");
        assert!(plan(&root, Some(&report(false, true)), 1001, 60).is_err(), "the asker does not accept their own request");
        root.accept = false;
        assert_eq!(plan(&root, Some(&report(false, true)), 1001, 60).unwrap(), ["requests", "deny", "9f2c0a1b7e000000000000000000000000000000000000000000000000000000", "-y"]);
        // A short or non-hex id is never a request id the CLI takes.
        for bad in ["9f2c0a1b7e", "9f2c0a1b7e000000000000000000000000000000000000000000000000000000z", "-1"] {
            let mut b = req_with(&r, true);
            b.request = Some(bad.into());
            assert_eq!(plan(&b, Some(&report(false, false)), 1001, 60).unwrap_err().outcome, Outcome::Gone, "{bad}");
        }
    }

    fn req_with(r: &AnswerRequest, accept: bool) -> AnswerRequest {
        AnswerRequest { accept, ..r.clone() }
    }

    #[test]
    fn extend_moves_only_an_end_still_coming_by_an_hour() {
        let fresh: RequestsReport = serde_json::from_value(serde_json::json!({
            "api_version": 1, "ok": true, "verb": "requests", "devices": {"online": 1, "total": 1}, "asks": [],
            "ending_soon": [{"name": "sam", "cap": "transfer", "caps": ["transfer"], "ends": 1000 + 25 * 60, "key": "bb22", "extends_to": 1000 + 85 * 60}]
        }))
        .unwrap();
        let r = ExtendRequest { at: 1000, extend: "sam".into(), capability: "transfer".into(), key: Some("bb22".into()) };
        assert_eq!(extend_key(&r, Some(&fresh), 1000).as_deref(), Some("bb22"));
        // An answer line is not an extend line, and the other way round.
        assert!(serde_json::from_str::<ExtendRequest>(&serde_json::to_string(&req(true, "1h")).unwrap()).is_err());
        assert!(serde_json::from_str::<AnswerRequest>(&serde_json::to_string(&r).unwrap()).is_err());
        assert_eq!(extend_key(&ExtendRequest { capability: "shell".into(), ..r.clone() }, Some(&fresh), 1000), None, "not what ends");
        assert_eq!(extend_key(&r, Some(&fresh), 1000 + MAX_AGE_SECS + 1), None, "a stale press");
        assert_eq!(extend_key(&r, None, 1000), None, "no read, nothing run");
        assert_eq!(extend_key(&ExtendRequest { at: 3000, ..r.clone() }, Some(&fresh), 3000), None, "already ended");
        // By the key alone: the same name with another key, or no key at all,
        // is not it (a device is never found by its name).
        assert_eq!(extend_key(&ExtendRequest { key: Some("aa11".into()), ..r.clone() }, Some(&fresh), 1000), None, "same name, another device");
        assert_eq!(extend_key(&ExtendRequest { key: None, ..r.clone() }, Some(&fresh), 1000), None, "no key, no guess by name");
        // An end the CLI cannot move is not extended.
        let fixed: RequestsReport = serde_json::from_value(serde_json::json!({
            "api_version": 1, "ok": true, "verb": "requests", "devices": {"online": 1, "total": 1}, "asks": [],
            "ending_soon": [{"name": "sam", "cap": "transfer", "caps": ["transfer"], "ends": 1000 + 25 * 60, "key": "bb22"}]
        }))
        .unwrap();
        assert_eq!(extend_key(&r, Some(&fixed), 1000), None);
    }

    fn req(accept: bool, pick: &str) -> AnswerRequest {
        AnswerRequest {
            nonce: "n1".into(),
            at: 1000,
            id: 4,
            peer: "phone".into(),
            capability: "transfer".into(),
            wants: Some("3d".into()),
            accept,
            pick: pick.into(),
            me: "dvps".into(),
            request: None,
            as_root: false,
            mine: false,
        }
    }

    fn report(asks: serde_json::Value) -> RequestsReport {
        serde_json::from_value(serde_json::json!({"api_version": 1, "asks": asks, "devices": {"online": 1, "total": 2}, "ending_soon": [], "ok": true, "verb": "requests"})).unwrap()
    }

    fn pending() -> RequestsReport {
        report(serde_json::json!([
            {"ago": "1m ago", "capability": "shell", "id": 3, "peer": "jane"},
            {"ago": "4m ago", "capability": "transfer", "id": 4, "peer": "phone", "wants": "3d"},
            {"ago": "9m ago", "capability": "mount", "id": 5, "peer": "web", "wants": "never"}
        ]))
    }

    #[test]
    fn it_acts_only_on_the_same_ask_still_pending() {
        let args = plan(&req(true, "7d"), Some(&pending()), 1001, 60).unwrap();
        assert_eq!(args, ["requests", "approve", "4", "--allow", "transfer", "--for", "7d"]);
        assert_eq!(plan(&req(false, "7d"), Some(&pending()), 1001, 60).unwrap(), ["requests", "deny", "4"]);
        // Gone, or changed under the same id: nothing runs.
        let gone = report(serde_json::json!([{"ago": "1m ago", "capability": "shell", "id": 3, "peer": "jane"}]));
        assert_eq!(plan(&req(true, "7d"), Some(&gone), 1001, 60).unwrap_err().outcome, Outcome::Gone);
        let changed = report(serde_json::json!([{"ago": "1m ago", "capability": "transfer", "id": 4, "peer": "phone", "wants": "30d"}]));
        assert_eq!(plan(&req(true, "7d"), Some(&changed), 1001, 60).unwrap_err().outcome, Outcome::Gone);
        // No read: the service did not answer, and it says so.
        let e = plan(&req(true, "7d"), None, 1001, 60).unwrap_err();
        assert_eq!(e.outcome, Outcome::NoAnswer);
        assert!(e.text.contains("didn't answer"), "{}", e.text);
        // A stale press is not acted on.
        assert_eq!(plan(&req(true, "7d"), Some(&pending()), 1000 + MAX_AGE_SECS + 1, 60).unwrap_err().outcome, Outcome::Gone);
        // Only a length the popover offers for this ask: never more, never
        // no end.
        for bad in ["never", "90s", "0h", "1y", "--version", "", "99999w", "45d", "8w"] {
            let e = plan(&req(true, bad), Some(&pending()), 1001, 60).unwrap_err();
            assert!(e.text.contains("can't be granted"), "{bad}: {}", e.text);
        }
        assert!(plan(&req(true, "3d"), Some(&pending()), 1001, 60).is_ok());
        assert!(plan(&req(true, "30d"), Some(&pending()), 1001, 60).is_ok());
    }

    #[test]
    fn today_is_the_minutes_given_at_the_press() {
        assert_eq!(plan(&req(true, "today"), Some(&pending()), 1001, 95).unwrap()[6], "95m");
        assert_eq!(plan(&req(true, "today"), Some(&pending()), 1001, 0).unwrap()[6], "1m");
    }

    #[test]
    fn the_line_says_what_happened() {
        // The CLI's words, also when nothing changed.
        let said = "warning: the daemon is older than this CLI\n\u{1b}[32m✓\u{1b}[0m phone can transfer until 2026-12-08 19:00. \u{1b}[2m(the length you picked)\u{1b}[0m\nnote: something else\n";
        let ok = |s: &str| crate::DaemonReply::Answered(s.to_string());
        let r = outcome(&req(true, "7d"), ok(said));
        assert_eq!((r.outcome, r.text.as_str()), (Outcome::Applied, "phone can transfer until 2026-12-08 19:00."));
        let r = outcome(&req(true, "1h"), ok("  phone already has transfer until 2026-12-30 10:00; nothing changed\n"));
        assert_eq!(r.text, "phone already has transfer until 2026-12-30 10:00; nothing changed");
        // Silent success: what was picked.
        assert_eq!(outcome(&req(true, "7d"), ok("")).text, "Applied on dvps. phone can use files for 7 days.");
        assert_eq!(outcome(&req(true, "today"), ok("")).text, "Applied on dvps. phone can use files until midnight.");
        assert_eq!(outcome(&req(false, "7d"), ok("")).text, DECLINED_LINE);
        // A timeout or a failure after the command started never says
        // "Nothing changed".
        let r = outcome(&req(true, "7d"), crate::DaemonReply::Refused(crate::Exited { code: 1, out: "error".into() }));
        assert_eq!(r.outcome, Outcome::Unconfirmed);
        assert_eq!(r.text, "Couldn't confirm that phone's request was accepted. Check the Requests page.");
        // No answer says why, not a guessed outcome.
        let r = outcome(&req(true, "7d"), crate::DaemonReply::NoAnswer(crate::NoAnswer::TimedOut));
        assert_eq!(r.outcome, Outcome::Unconfirmed);
        assert_eq!(r.text, "Couldn't confirm that phone's request was accepted: tunlion did not answer in time. Check the Requests page.");
        assert!(!outcome(&req(false, "7d"), crate::DaemonReply::NoAnswer(crate::NoAnswer::TimedOut)).text.contains("Nothing changed"));
        assert_eq!(DECLINED_LINE, "Declined. Nothing was granted.");
    }
}
