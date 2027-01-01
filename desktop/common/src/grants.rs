//! Access grants on this device, through the CLI: `grants --json` (the
//! grants, each with the CLI's decision of whose own access here it is), and
//! one device's own access ended, extended or restored by the CLI as one
//! change: `grants end|extend|restore KEY --json`. The app window's End now,
//! Extend and Undo and the tray's Extend run these and render the answer;
//! they never compose grants and revokes themselves.
//!
//! - A grant on this device is signed by this device (exit 0, `signed_by`).
//! - One that needs owner proof, with no person at a prompt, is queued (exit
//!   17, `queued`): it has not happened, and is never reported as done.
//! - A refusal is `{"ok":false,"error":{code,exit,message}}`, said in full.
//!
//! Pure, so it is tested here.

use serde_json::Value;

/// One grant from `grants --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The name `revoke` takes (64 hex).
    pub name: String,
    /// "from sam may send files on macbook until 4 Dec 15:30".
    pub summary: String,
    /// counts, revoked, ended, signer cut.
    pub state: String,
    pub counts: bool,
    /// Its own end: Some(Some(t)) ends at t, Some(None) has no end (until
    /// revoked), None when the CLI did not say.
    pub until: Option<Option<u64>>,
    /// The verb `grant` takes for it (`files`, `folders`, `shell`).
    pub verb: String,
    /// When it ends as the engine applies it (`ends_at`); None: nothing
    /// ends it, or the CLI did not say.
    pub ends_at: Option<u64>,
    /// The device (key, hex) whose own grant here it is, whatever its state.
    pub of_device: Option<String>,
    /// The CLI's decision (`grant_cmd::access_here`): whose own access on
    /// this device the grant is and how it is ended and extended. None: it
    /// is no one device's own access here.
    pub access: Option<Access>,
}

/// `grants --json` `access`: a grant that is one device's own access here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// The device's key, lowercase hex (a `devices --json` row's `key`).
    pub device: String,
    /// Made under a code pairing.
    pub by_pairing: bool,
    /// The end "Extend 1 hour" gives it, as the engine will apply it; None:
    /// Extend cannot move it (no end, or it already ends with the code
    /// pairing or enrolment it rests on).
    pub extends_to: Option<u64>,
}

/// `grants --json`. None when the CLI has no such command (main before
/// #1002) or did not answer: the window's grant buttons are then not
/// available.
pub fn parse(v: &Value) -> Option<Vec<Grant>> {
    if v["ok"].as_bool() != Some(true) {
        return None;
    }
    let rows = v["grants"].as_array()?;
    Some(
        rows.iter()
            .filter_map(|g| {
                Some(Grant {
                    name: g["name"].as_str()?.to_string(),
                    summary: crate::plain_keys(g["summary"].as_str().unwrap_or_default()),
                    state: g["state"].as_str().unwrap_or_default().to_string(),
                    counts: g["counts"].as_bool().unwrap_or(false),
                    until: match g.get("until") {
                        Some(Value::Null) => Some(None),
                        Some(t) => t.as_u64().map(Some),
                        None => None,
                    },
                    verb: g["verb"].as_str().unwrap_or_default().to_string(),
                    ends_at: g["ends_at"].as_u64(),
                    of_device: g["of_device"].as_str().map(str::to_ascii_lowercase),
                    access: g["access"]["device"].as_str().map(|d| Access {
                        device: d.to_ascii_lowercase(),
                        by_pairing: g["access"]["by"].as_str() == Some("pairing"),
                        extends_to: g["access"]["extends_to"].as_u64(),
                    }),
                })
            })
            .collect(),
    )
}

/// The grants that are the device with key `key` (hex)'s own access on this
/// device, as the CLI decided them (`access.device`): the ones its line
/// offers End now and Extend for, and exactly what End now revokes. A grant
/// to a group or to everyone is no one device's own and is left alone.
pub fn of_device<'a>(all: &'a [Grant], key: &str) -> Vec<&'a Grant> {
    all.iter().filter(|g| g.counts && !key.is_empty() && g.access.as_ref().is_some_and(|a| a.device.eq_ignore_ascii_case(key))).collect()
}

/// Whether the device with key `key` had its own access here and it ended
/// (revoked or past the end the CLI says applies), with nothing of its own
/// counting now: Some(Some(t)) ended at t, Some(None) ended (a revoke says
/// no time), None: not ended. From the CLI's rows, never a memory of the
/// window's own (a rename kept no "ended" keyed by a name).
pub fn ended(all: &[Grant], key: &str) -> Option<Option<u64>> {
    let own: Vec<&Grant> = all.iter().filter(|g| !key.is_empty() && g.of_device.as_deref().is_some_and(|d| d.eq_ignore_ascii_case(key))).collect();
    if own.is_empty() || own.iter().any(|g| g.counts) {
        return None;
    }
    let over: Vec<&&Grant> = own.iter().filter(|g| g.state == "ended" || g.state == "revoked").collect();
    if over.is_empty() {
        return None;
    }
    Some(over.iter().filter(|g| g.state == "ended").filter_map(|g| g.ends_at).max())
}

/// `grants end KEY --json`: the CLI ends every grant that is that device's
/// own access here, as one change.
pub fn end_args(key: &str) -> Vec<String> {
    ["grants", "end", key, "--json"].map(String::from).to_vec()
}

/// `grants extend KEY [--cap CAP] --json`: the CLI moves the end of that
/// device's own access here (one capability's, when `cap` is given) by an
/// hour, to what the engine allows, as one change.
pub fn extend_args(key: &str, cap: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = ["grants", "extend", key].map(String::from).to_vec();
    if let Some(cap) = cap {
        a.extend(["--cap".into(), cap.into()]);
    }
    a.push("--json".into());
    a
}

/// `grants restore KEY GRANT... --json`: Undo, the grants `grants end`
/// ended, brought back by the CLI.
pub fn restore_args(key: &str, grants: &[String]) -> Vec<String> {
    let mut a: Vec<String> = ["grants", "restore", key].map(String::from).to_vec();
    a.extend(grants.iter().cloned());
    a.push("--json".into());
    a
}

/// What `grants end|extend|restore` did, in the CLI's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// The sentence to show, as the CLI said it.
    pub message: String,
    /// Extend: the new end (the earliest, when several moved).
    pub until: Option<u64>,
    /// End: the grants `grants restore` takes to undo it, when the CLI said
    /// it can bring them back; None: no Undo.
    pub undo: Option<Vec<String>>,
}

/// The answer of a `grants end|extend|restore` that succeeded (its last JSON
/// line). None when it printed none.
pub fn done(out: &str) -> Option<Done> {
    let v = out.lines().rev().find_map(|l| serde_json::from_str::<Value>(l.trim()).ok().filter(|v| v["ok"].as_bool() == Some(true)))?;
    Some(Done {
        message: crate::plain_keys(v["message"].as_str()?),
        until: v["until"].as_u64(),
        undo: (v["undo"].as_bool() == Some(true))
            .then(|| v["ended"].as_array().map(|a| a.iter().filter_map(|e| e["grant"].as_str().map(str::to_string)).collect()))
            .flatten(),
    })
}

/// What a `grant` or `revoke` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Signed (by this device or with owner proof): it happened.
    Signed,
    /// Waiting for owner approval: nothing happened yet.
    Queued,
    /// Refused or failed, with the CLI's own message in full.
    Refused(String),
    /// No answer came: whether it happened is not known.
    NoAnswer(crate::NoAnswer),
}

/// The line for a change whose command gave no answer: `done` is what
/// would have happened ("sam's access was extended"). Whether it did is
/// not known, so it is never said as a no.
pub fn no_answer_line(done: &str, why: crate::NoAnswer) -> String {
    format!("Couldn't confirm that {done}: {}. Check `tunlion grants`.", why.sentence())
}

/// `grants --json`, read now: the grants, the CLI's refusal, or why no
/// answer came.
pub fn read(limit: std::time::Duration) -> crate::DaemonReply<Vec<Grant>> {
    match crate::run_json(&["grants", "--json"], limit) {
        crate::DaemonReply::Answered(v) => match parse(&v) {
            Some(all) => crate::DaemonReply::Answered(all),
            None => crate::DaemonReply::NoAnswer(crate::NoAnswer::Mismatch),
        },
        crate::DaemonReply::Refused(why) => crate::DaemonReply::Refused(why),
        crate::DaemonReply::NoAnswer(n) => crate::DaemonReply::NoAnswer(n),
    }
}

/// The exit code a queued change returns.
pub const QUEUED_EXIT: i32 = 17;

/// Read how a command ended (its JSON is the last JSON line of its output).
pub fn outcome(ran: &crate::Ran) -> Outcome {
    let (code, out) = match ran {
        crate::DaemonReply::Answered(out) => (0, out.as_str()),
        crate::DaemonReply::Refused(e) => (e.code, e.out.as_str()),
        crate::DaemonReply::NoAnswer(n) => return Outcome::NoAnswer(*n),
    };
    let json = out.lines().rev().find_map(|l| serde_json::from_str::<Value>(l.trim()).ok().filter(Value::is_object));
    match (&json, code) {
        (Some(v), _) if v["queued"].as_bool() == Some(true) => Outcome::Queued,
        (_, QUEUED_EXIT) => Outcome::Queued,
        (Some(v), 0) if v["ok"].as_bool() == Some(true) => Outcome::Signed,
        (Some(v), _) => Outcome::Refused(crate::cli_error(v).unwrap_or_else(|| format!("tunlion said no (exit {code})."))),
        (None, _) => {
            let said = out.trim();
            Outcome::Refused(if said.is_empty() { format!("tunlion said no (exit {code}).") } else { said.to_string() })
        }
    }
}

/// Where a queued change is confirmed, as the CLI said it
/// (`confirm_here`): the argv to run in a terminal on this device, when this
/// device holds the owner key but no prompt could reach it here; None when
/// the owner's primary device confirms it. Never decided here. Pure.
pub fn confirm_here(out: &str) -> Option<Vec<String>> {
    let v = out.lines().rev().find_map(|l| serde_json::from_str::<Value>(l.trim()).ok().filter(Value::is_object))?;
    if v["queued"].as_bool() != Some(true) {
        return None;
    }
    let argv: Vec<String> = v["confirm_here"].as_array()?.iter().filter_map(|a| a.as_str().map(str::to_string)).collect();
    (!argv.is_empty()).then_some(argv)
}

/// What the window says when the CLI queued a change that this device
/// confirms itself: no prompt could reach the owner here, so a terminal.
pub const NO_PROMPT_HERE: &str = "No Touch ID, Windows Hello or password prompt can approve this change here. Approve it in a terminal, where you confirm it with this device's owner key.";

/// The line a queued change shows: it has not happened.
pub const QUEUED_LINE: &str = "Waiting for your primary device to confirm. Nothing has changed yet.";

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A refusal is read from the CLI's real `--json` failure envelope
    /// (`exit_codes::json_error`) through `cli_error`: the message, cleaned,
    /// and the exit fallback when it carries none.
    fn exit(code: i32, out: &str) -> Outcome {
        outcome(&match code {
            0 => crate::DaemonReply::Answered(out.to_string()),
            code => crate::DaemonReply::Refused(crate::Exited { code, out: out.to_string() }),
        })
    }

    #[test]
    fn a_refusal_reads_the_cli_failure_envelope() {
        let env = r#"{"ok":false,"verb":"grant","error":{"code":"denied","exit":4,"message":"phone is not a member of your mesh\u001b[31m"}}"#;
        assert_eq!(exit(4, env), Outcome::Refused("phone is not a member of your mesh[31m".into()));
        let none = r#"{"ok":false,"verb":"grant","error":{"code":"denied","exit":4,"message":""}}"#;
        assert_eq!(exit(4, none), Outcome::Refused("tunlion said no (exit 4).".into()));
    }

    const SAM: &str = "5a1c0000000000000000000000000000000000000000000000000000000000aa";

    fn rows() -> Vec<Grant> {
        let access = |by: &str, to: Value| json!({"device": SAM, "by": by, "ends_by": "this device", "extends_to": to});
        parse(&json!({"ok": true, "grants": [
            {"name": "aa11", "summary": "from sam may send files on macbook until 4 Dec 15:30", "state": "counts", "counts": true, "verb": "files", "access": access("pairing", Value::Null)},
            {"name": "bb22", "summary": "from sam may open a shell on dvps until revoked", "state": "counts", "counts": true, "verb": "shell", "access": null},
            {"name": "cc33", "summary": "from group home may send files on macbook until revoked", "state": "counts", "counts": true, "verb": "files", "access": null},
            {"name": "dd44", "summary": "from sam may open folders on macbook until revoked", "state": "revoked", "counts": false, "verb": "folders", "access": access("grant", Value::Null)},
            {"name": "ee55", "summary": "from sam may open folders on macbook until 4 Dec 15:00", "state": "counts", "counts": true, "verb": "folders", "access": access("grant", json!(1800003600u64))}
        ]}))
        .unwrap()
    }

    /// The device's grants are the ones the CLI says are its own access here,
    /// found by its key: never by matching a name in the summary (a device
    /// addressed by its key name matched none, and End now said "No grant").
    #[test]
    fn end_now_names_exactly_the_devices_own_grants_here() {
        let r = rows();
        let mine: Vec<&str> = of_device(&r, SAM).iter().map(|g| g.name.as_str()).collect();
        assert_eq!(mine, ["aa11", "ee55"], "not on another device, not a group's, not revoked");
        assert_eq!(of_device(&r, &SAM.to_ascii_uppercase()).len(), 2, "hex in any case");
        assert!(of_device(&r, "").is_empty());
        assert_eq!(r[0].access.as_ref().map(|a| a.by_pairing), Some(true));
        assert_eq!(parse(&json!({"ok": false})), None, "no grants command: not available");
    }

    /// End, Extend and Undo are one CLI action each, by the device's key:
    /// the client names the device and the capability, never a grant to sign
    /// or revoke.
    /// "ended" comes from the CLI's rows by the device's key: an end past
    /// with its time, a revoke without one, nothing while a grant counts.
    #[test]
    fn ended_is_the_clis_by_key() {
        let rows = |state: &str, counts: bool| {
            parse(&json!({"ok": true, "grants": [
                {"name": "aa", "summary": "s", "state": state, "counts": counts, "verb": "files", "ends_at": 1800000000u64, "of_device": SAM}
            ]}))
            .unwrap()
        };
        assert_eq!(ended(&rows("ended", false), SAM), Some(Some(1800000000)));
        assert_eq!(ended(&rows("revoked", false), SAM), Some(None));
        assert_eq!(ended(&rows("counts", true), SAM), None);
        assert_eq!(ended(&rows("ended", false), "other"), None);
    }

    #[test]
    fn end_extend_and_undo_are_the_clis_actions_by_key() {
        assert_eq!(end_args(SAM), ["grants", "end", SAM, "--json"]);
        assert_eq!(extend_args(SAM, None), ["grants", "extend", SAM, "--json"]);
        assert_eq!(extend_args(SAM, Some("transfer")), ["grants", "extend", SAM, "--cap", "transfer", "--json"]);
        assert_eq!(restore_args(SAM, &["aa".into(), "bb".into()]), ["grants", "restore", SAM, "aa", "bb", "--json"]);
    }

    /// The answer is the CLI's: its sentence, the new end, and Undo only when
    /// it said Undo can bring the grants back.
    #[test]
    fn the_answer_is_the_clis_words() {
        let end = r#"{"ok":true,"action":"end","device":"sam","key":"5a","ended":[{"grant":"aa","verb":"files"}],"undo":true,"message":"Ended sam's access here (files)."}"#;
        assert_eq!(done(&format!("warn: x\n{end}")), Some(Done { message: "Ended sam's access here (files).".into(), until: None, undo: Some(vec!["aa".into()]) }));
        let no_undo = end.replace("\"undo\":true", "\"undo\":false");
        assert_eq!(done(&no_undo).unwrap().undo, None);
        let ext = r#"{"ok":true,"action":"extend","until":1800003600,"message":"Extended sam's access to Fri 1 Jan 16:00 UTC."}"#;
        assert_eq!(done(ext).unwrap().until, Some(1800003600));
        assert_eq!(done(r#"{"ok":false,"error":{"message":"no"}}"#), None);
    }

    /// A grant's own end, for Undo: a time, no end (null), or not said
    /// (absent), which is never read as no end.
    #[test]
    fn a_grants_end_is_read_and_absent_is_not_no_end() {
        let g = parse(&json!({"ok": true, "grants": [
            {"name": "aa", "summary": "s", "counts": true, "until": 1800000000},
            {"name": "bb", "summary": "s", "counts": true, "until": null},
            {"name": "cc", "summary": "s", "counts": true}
        ]}))
        .unwrap();
        assert_eq!(g.iter().map(|x| x.until).collect::<Vec<_>>(), [Some(Some(1800000000)), Some(None), None]);
    }

    /// The CLI says where a queued change is confirmed; the window only
    /// reads it.
    #[test]
    fn a_queued_change_says_where_it_is_confirmed() {
        let here = r#"{"ok":false,"queued":true,"error":{"code":"queued","exit":17,"message":"queued"},"confirm_here":["pending","confirm"]}"#;
        assert_eq!(confirm_here(&format!("warn\n{here}")), Some(vec!["pending".to_string(), "confirm".to_string()]));
        assert_eq!(confirm_here(r#"{"ok":false,"queued":true}"#), None, "the primary confirms it");
        assert_eq!(confirm_here(r#"{"ok":true,"confirm_here":["x"]}"#), None, "not queued");
    }

    #[test]
    fn a_queued_change_is_not_done_and_a_refusal_is_said_in_full() {
        assert_eq!(exit(0, "{\"ok\":true,\"action\":\"revoke\",\"hash\":\"x\",\"signed_by\":\"this device\"}\n"), Outcome::Signed);
        assert_eq!(exit(17, "{\"ok\":true,\"queued\":true,\"added\":1,\"pending\":1,\"needs_review\":false}"), Outcome::Queued);
        let long = "no grant abc123 here (see `tunlion grants --all`); and a warning that must not be cut off";
        assert_eq!(exit(2, &format!("warn: x\n{{\"ok\":false,\"error\":{{\"code\":\"usage\",\"exit\":2,\"message\":\"{long}\"}}}}")), Outcome::Refused(long.into()));
        assert!(matches!(exit(4, "plain text"), Outcome::Refused(s) if s == "plain text"));
        // No answer is its own outcome, never a refusal.
        let silent = outcome(&crate::DaemonReply::NoAnswer(crate::NoAnswer::TimedOut));
        assert_eq!(silent, Outcome::NoAnswer(crate::NoAnswer::TimedOut));
        assert_eq!(
            no_answer_line("sam's access was extended", crate::NoAnswer::TimedOut),
            "Couldn't confirm that sam's access was extended: tunlion did not answer in time. Check `tunlion grants`."
        );
    }
}
