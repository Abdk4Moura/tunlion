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
//!   pending in a fresh read;
//! - a length is one the CLI takes, or `today`;
//! - say what happened, and never "Nothing changed" when something may have.

use crate::api_types::RequestsReport;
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
    pub id: u64,
    pub peer: String,
    pub capability: String,
    /// What the ask asked for, as the popover saw it.
    pub wants: Option<String>,
    pub accept: bool,
    /// The length picked: a `--for` value or `today`. Ignored for Decline.
    pub pick: String,
    /// This device's name, for the confirmation.
    pub me: String,
    /// "Yes, no end" was pressed: the second, explicit press of the no-end
    /// two-step. Only then is `pick` "never" granted.
    #[serde(default)]
    pub no_end_confirmed: bool,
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
/// more than they offer. No end is not a pick: see [`plan`].
pub fn pick_ok(wants: Option<&str>, pick: &str) -> bool {
    crate::length::lengths(wants).iter().any(|(v, _)| v == pick)
}

/// What to run for `req`, given a fresh read of the asks (None: the CLI did
/// not answer) and, for `today`, the minutes until local midnight. Either
/// the CLI's arguments or the result to report without running anything.
/// The popover (through the tray) and the window both offer "No end" as two
/// steps in place: `never` is granted only with `no_end_confirmed`, set by
/// the second, explicit press ("Yes, no end"), never by a single press.
pub fn plan(req: &AnswerRequest, fresh: Option<&RequestsReport>, now: u64, today_minutes: u64) -> Result<Vec<String>, AnswerResult> {
    if now.saturating_sub(req.at) > MAX_AGE_SECS || req.at > now + MAX_AGE_SECS {
        return Err(req.result(Outcome::Gone, format!("That press on {}'s ask is too old to act on. Nothing changed.", req.peer)));
    }
    let Some(fresh) = fresh else {
        return Err(req.result(Outcome::NoAnswer, "The background service didn't answer, so nothing was done. Try again.".into()));
    };
    let same = fresh.asks.iter().any(|a| a.id == req.id && a.peer == req.peer && a.capability == req.capability && a.wants == req.wants);
    if !same {
        return Err(req.result(Outcome::Gone, gone_line(&req.peer)));
    }
    let id = req.id.to_string();
    if !req.accept {
        return Ok(vec!["requests".into(), "deny".into(), id]);
    }
    if !(pick_ok(req.wants.as_deref(), &req.pick) || (req.no_end_confirmed && req.pick == "never")) {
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
}

/// The `--for` window that moves `req`'s end an hour past where it is,
/// from a fresh read; None when the press is too old or nothing of that
/// device and capability ends soon any more. Pure.
pub fn extend_window(req: &ExtendRequest, fresh: Option<&RequestsReport>, now: u64) -> Option<String> {
    if now.saturating_sub(req.at) > MAX_AGE_SECS || req.at > now + MAX_AGE_SECS {
        return None;
    }
    let e = fresh?.ending_soon.iter().find(|e| e.name == req.extend && (e.cap.as_deref() == Some(req.capability.as_str()) || (e.cap.is_none() && e.caps.contains(&req.capability))))?;
    let mins = e.ends.checked_sub(now)?.div_ceil(60);
    Some(format!("{}m", mins + 60))
}

/// What the CLI's reply means. `cli` is its exit code and what it printed
/// (None: it did not finish in time).
pub fn outcome(req: &AnswerRequest, cli: Option<(i32, String)>) -> AnswerResult {
    match cli {
        Some((0, said)) if req.accept => {
            // The CLI's own result line names the real end, also when the
            // device already held it longer and nothing changed.
            let said = result_line(&said);
            let text = if said.is_empty() { applied_line(&req.me, &req.peer, &req.capability, &req.pick) } else { said };
            req.result(Outcome::Applied, text)
        }
        Some((0, _)) => req.result(Outcome::Declined, DECLINED_LINE.into()),
        _ => req.result(
            Outcome::Unconfirmed,
            format!("Couldn't confirm that {}'s ask was {}; check tunlion.", req.peer, if req.accept { "accepted" } else { "declined" }),
        ),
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
fn plain(out: &str) -> String {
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
        _ if c.starts_with("route") => c.replacen(':', " ", 1),
        _ => c.into(),
    }
}

/// The confirmation when the CLI said nothing: what was asked for.
pub fn applied_line(me: &str, peer: &str, cap: &str, pick: &str) -> String {
    let how = if pick == "today" { "until midnight".to_string() } else { format!("for {}", crate::length::window_words(pick)) };
    format!("Applied on {me}. {peer} can use {} {how}.", cap_word(cap))
}

pub const DECLINED_LINE: &str = "Declined. Nothing changed.";

pub fn gone_line(peer: &str) -> String {
    format!("{peer}'s ask is no longer waiting. Nothing changed.")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No end is two steps on every surface: a single press (a pick of
    /// "never" without the second, explicit "Yes, no end") never grants it,
    /// whatever arrives on the tray's pipe; the confirmed second press does.
    #[test]
    fn no_end_is_granted_only_by_the_second_press() {
        let fresh: RequestsReport = serde_json::from_value(serde_json::json!({
            "api_version": 1, "ok": true, "verb": "requests", "devices": {"online": 1, "total": 1}, "ending_soon": [],
            "asks": [{"ago": "1m ago", "capability": "transfer", "id": 7, "peer": "phone", "wants": "3d"}]
        }))
        .unwrap();
        let r = req(true, "never");
        let mut r = AnswerRequest { id: 7, at: 1000, ..r };
        r.wants = Some("3d".into());
        let e = plan(&r, Some(&fresh), 1000, 60).unwrap_err();
        assert!(e.text.contains("can't be granted"), "a single press granted no end: {}", e.text);
        // An old popover's line, without the field: a single press.
        let line = serde_json::to_string(&r).unwrap().replace(",\"no_end_confirmed\":false", "");
        assert!(!line.contains("no_end_confirmed"));
        assert!(plan(&serde_json::from_str(&line).unwrap(), Some(&fresh), 1000, 60).is_err());
        r.no_end_confirmed = true;
        assert_eq!(plan(&r, Some(&fresh), 1000, 60).unwrap(), ["requests", "approve", "7", "--allow", "transfer", "--for", "never"]);
        // The flag widens nothing else: a length past the offer stays refused.
        r.pick = "45d".into();
        assert!(plan(&r, Some(&fresh), 1000, 60).is_err());
        r.pick = "3d".into();
        r.no_end_confirmed = false;
        assert_eq!(plan(&r, Some(&fresh), 1000, 60).unwrap()[6], "3d");
    }

    #[test]
    fn extend_moves_only_an_end_still_coming_by_an_hour() {
        let fresh: RequestsReport = serde_json::from_value(serde_json::json!({
            "api_version": 1, "ok": true, "verb": "requests", "devices": {"online": 1, "total": 1}, "asks": [],
            "ending_soon": [{"name": "sam", "cap": "transfer", "caps": ["transfer"], "ends": 1000 + 25 * 60}]
        }))
        .unwrap();
        let r = ExtendRequest { at: 1000, extend: "sam".into(), capability: "transfer".into() };
        assert_eq!(extend_window(&r, Some(&fresh), 1000).as_deref(), Some("85m"));
        // An answer line is not an extend line, and the other way round.
        assert!(serde_json::from_str::<ExtendRequest>(&serde_json::to_string(&req(true, "1h")).unwrap()).is_err());
        assert!(serde_json::from_str::<AnswerRequest>(&serde_json::to_string(&r).unwrap()).is_err());
        assert_eq!(extend_window(&ExtendRequest { capability: "shell".into(), ..r.clone() }, Some(&fresh), 1000), None, "not what ends");
        assert_eq!(extend_window(&ExtendRequest { extend: "jane".into(), ..r.clone() }, Some(&fresh), 1000), None);
        assert_eq!(extend_window(&r, Some(&fresh), 1000 + MAX_AGE_SECS + 1), None, "a stale press");
        assert_eq!(extend_window(&r, None, 1000), None, "no read, nothing run");
        assert_eq!(extend_window(&ExtendRequest { at: 3000, ..r }, Some(&fresh), 3000), None, "already ended");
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
            no_end_confirmed: false,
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
        let r = outcome(&req(true, "7d"), Some((0, said.into())));
        assert_eq!((r.outcome, r.text.as_str()), (Outcome::Applied, "phone can transfer until 2026-12-08 19:00."));
        let r = outcome(&req(true, "1h"), Some((0, "  phone already has transfer until 2026-12-30 10:00; nothing changed\n".into())));
        assert_eq!(r.text, "phone already has transfer until 2026-12-30 10:00; nothing changed");
        // Silent success: what was picked.
        assert_eq!(outcome(&req(true, "7d"), Some((0, String::new()))).text, "Applied on dvps. phone can use files for 7 days.");
        assert_eq!(outcome(&req(true, "today"), Some((0, String::new()))).text, "Applied on dvps. phone can use files until midnight.");
        assert_eq!(outcome(&req(false, "7d"), Some((0, String::new()))).text, DECLINED_LINE);
        // A timeout or a failure after the command started never says
        // "Nothing changed".
        for cli in [None, Some((1, "error".to_string()))] {
            let r = outcome(&req(true, "7d"), cli);
            assert_eq!(r.outcome, Outcome::Unconfirmed);
            assert_eq!(r.text, "Couldn't confirm that phone's ask was accepted; check tunlion.");
        }
        assert!(!outcome(&req(false, "7d"), None).text.contains("Nothing changed"));
    }
}
