//! Access grants on this device, through the CLI's engine-backed object
//! commands (#1002): `grants --json`, `grant FROM VERB --until WHEN --json`
//! and `revoke NAME --json`. The app window's End now, Extend and Undo and
//! the tray's Extend run these and nothing else; nothing here writes a
//! capability store.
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
    /// `grant --on` that makes the same grant again (its accounts, or its
    /// service); None: this device, the default.
    pub on: Option<String>,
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
                    access: g["access"]["device"].as_str().map(|d| Access {
                        device: d.to_ascii_lowercase(),
                        by_pairing: g["access"]["by"].as_str() == Some("pairing"),
                        extends_to: g["access"]["extends_to"].as_u64(),
                        on: g["access"]["on"].as_str().map(str::to_string),
                    }),
                })
            })
            .collect(),
    )
}

/// The verb word `grant` takes for a capability as `devices --json` names
/// it.
pub fn verb(cap: &str) -> &str {
    match cap {
        "transfer" | "files" => "files",
        "mount" | "folders" => "folders",
        other => other,
    }
}

/// The grants that are the device with key `key` (hex)'s own access on this
/// device, as the CLI decided them (`access.device`): the ones its line
/// offers End now and Extend for, and exactly what End now revokes. A grant
/// to a group or to everyone is no one device's own and is left alone.
pub fn of_device<'a>(all: &'a [Grant], key: &str) -> Vec<&'a Grant> {
    all.iter().filter(|g| g.counts && !key.is_empty() && g.access.as_ref().is_some_and(|a| a.device.eq_ignore_ascii_case(key))).collect()
}

/// The grant for the device with key `key` and `cap` on this device, if one
/// counts.
pub fn for_cap<'a>(all: &'a [Grant], key: &str, cap: &str) -> Option<&'a Grant> {
    of_device(all, key).into_iter().find(|g| g.verb == verb(cap))
}

/// What End now ends, in words, each once in this order: "files, folders,
/// shell, services". The CLI never lists a route as a device's own access
/// here (it is the owner's), so none is said ended.
pub fn ended_words(grants: &[&Grant]) -> String {
    let has = |v: &str| grants.iter().any(|g| g.verb == v);
    [("files", "files"), ("folders", "folders"), ("shell", "shell"), ("connect", "services")]
        .into_iter()
        .filter(|(v, _)| has(v))
        .map(|(_, w)| w)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The steps "Extend 1 hour" runs for these grants: for each the CLI can
/// extend, a new grant to `device` (the name commands take) ending where the
/// CLI said, then the old one revoked. Empty: nothing can be extended.
pub fn extend_args(grants: &[&Grant], device: &str) -> Vec<Vec<String>> {
    let mut steps = vec![];
    for g in grants {
        let Some(to) = g.access.as_ref().and_then(|a| a.extends_to) else { continue };
        steps.push(regrant_args(g, device, Some(to)));
        steps.push(revoke_args(&g.name));
    }
    steps
}

/// `grant DEVICE VERB [--on ON] --until WHEN --json`: WHEN is Unix seconds
/// (an exact end, as Undo needs), or `never`; ON names the accounts or the
/// service when the grant has them.
pub fn grant_args(device: &str, cap: &str, until: Option<u64>, on: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = vec!["grant".into(), device.into(), verb(cap).into()];
    if let Some(on) = on {
        a.extend(["--on".into(), on.into()]);
    }
    a.extend(["--until".into(), until.map_or_else(|| "never".to_string(), |t| t.to_string()), "--json".into()]);
    a
}

/// `grant` for the same grant `g` again to `device`, ending at `until`: its
/// verb and `--on` exactly as the CLI said them, so a shell keeps its
/// accounts and a connect its service.
pub fn regrant_args(g: &Grant, device: &str, until: Option<u64>) -> Vec<String> {
    grant_args(device, &g.verb, until, g.access.as_ref().and_then(|a| a.on.as_deref()))
}

/// `revoke NAME --json`.
pub fn revoke_args(name: &str) -> Vec<String> {
    vec!["revoke".into(), name.into(), "--json".into()]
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
        assert_eq!(for_cap(&r, SAM, "transfer").map(|g| g.name.as_str()), Some("aa11"));
        assert_eq!(for_cap(&r, SAM, "shell"), None);
        assert_eq!(r[0].access.as_ref().map(|a| a.by_pairing), Some(true));
        assert_eq!(parse(&json!({"ok": false})), None, "no grants command: not available");
    }

    #[test]
    fn end_now_says_what_it_ended() {
        let r = rows();
        assert_eq!(ended_words(&of_device(&r, SAM)), "files, folders");
        assert_eq!(ended_words(&[]), "");
    }

    /// A shell as alice is granted again as alice, a connect to a service
    /// again to that service: Extend and Undo pass the CLI's `--on`.
    #[test]
    fn a_regrant_keeps_accounts_and_service() {
        let all = parse(&json!({"ok": true, "grants": [
            {"name": "aa", "summary": "s", "counts": true, "verb": "shell", "until": 1800000000u64,
             "access": {"device": SAM, "by": "grant", "ends_by": "this device", "extends_to": 1800003600u64, "on": "alice@me00"}},
            {"name": "bb", "summary": "s", "counts": true, "verb": "connect", "until": null,
             "access": {"device": SAM, "by": "grant", "ends_by": "this device", "extends_to": null, "on": "me00/web"}}
        ]}))
        .unwrap();
        assert_eq!(extend_args(&of_device(&all, SAM), "sam"), [
            vec!["grant", "sam", "shell", "--on", "alice@me00", "--until", "1800003600", "--json"].into_iter().map(String::from).collect::<Vec<_>>(),
            revoke_args("aa"),
        ]);
        assert_eq!(regrant_args(&all[1], "sam", None), ["grant", "sam", "connect", "--on", "me00/web", "--until", "never", "--json"]);
    }

    /// Extend runs only what the CLI said it can extend, to the end it said:
    /// a code pairing's grant that ends with the pairing is left out.
    #[test]
    fn extend_runs_only_what_the_cli_can_extend() {
        let r = rows();
        assert_eq!(
            extend_args(&of_device(&r, SAM), "5a1c00000000000000aa"),
            [grant_args("5a1c00000000000000aa", "folders", Some(1800003600), None), revoke_args("ee55")]
        );
        assert!(extend_args(&[&r[0]], "sam").is_empty(), "the code pairing's grant cannot outlast it");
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

    /// No window or tray command writes the capability store: grants and
    /// revokes are the engine's object commands, never `grant D CAP --for`
    /// or `revoke D CAP`.
    #[test]
    fn no_old_cap_writing_argv() {
        let g = grant_args("sam", "transfer", Some(1800000000), None);
        assert_eq!(g, ["grant", "sam", "files", "--until", "1800000000", "--json"]);
        assert_eq!(grant_args("sam", "shell", None, None)[4], "never");
        assert_eq!(revoke_args("aa11"), ["revoke", "aa11", "--json"]);
        for a in [g, revoke_args("aa11")] {
            assert!(!a.iter().any(|x| x == "--for" || x == "-y" || x == "transfer"), "{a:?}");
        }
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
