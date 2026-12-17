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
    /// `files`, `folders`, `shell`, `connect` or `route:<cidr>`; None when
    /// the CLI did not say (older than the field), which matches nothing.
    pub verb: Option<String>,
    /// The device it is for, by the name tunlion knows it by; None for a
    /// group, everyone, or a CLI that did not say.
    pub grantee_device: Option<String>,
    /// The grant is on this device (`target.this_device`).
    pub on_this_device: bool,
    /// Its own end: Some(Some(t)) ends at t, Some(None) has no end (until
    /// revoked), None when the CLI did not say.
    pub until: Option<Option<u64>>,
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
                    verb: g["verb"].as_str().map(str::to_string),
                    grantee_device: (g.pointer("/grantee/kind").and_then(Value::as_str) == Some("device"))
                        .then(|| g.pointer("/grantee/name").and_then(Value::as_str).map(str::to_string))
                        .flatten(),
                    on_this_device: g.pointer("/target/this_device").and_then(Value::as_bool) == Some(true),
                    until: match g.get("until") {
                        Some(Value::Null) => Some(None),
                        Some(t) => t.as_u64().map(Some),
                        None => None,
                    },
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

/// The grants that count for `device` on this device: the ones the window
/// shows on that device's line, and exactly what End now revokes. A grant to
/// a group or to everyone is not this device's alone and is left alone. Read
/// from the fields `grants --json` carries, never from its sentence.
pub fn of_device<'a>(all: &'a [Grant], device: &str) -> Vec<&'a Grant> {
    all.iter()
        .filter(|g| g.counts && g.on_this_device && g.grantee_device.as_deref() == Some(device))
        .collect()
}

/// The grant for `device` and `cap` on this device, if one counts.
pub fn for_cap<'a>(all: &'a [Grant], device: &str, cap: &str) -> Option<&'a Grant> {
    let v = verb(cap);
    of_device(all, device).into_iter().find(|g| g.verb.as_deref() == Some(v))
}

/// The cap a grant is for (for Undo): files, folders, shell, connect. None
/// for a verb Undo cannot name (a route).
pub fn cap_of(g: &Grant) -> Option<&'static str> {
    ["files", "folders", "shell", "connect"].into_iter().find(|v| g.verb.as_deref() == Some(*v))
}

/// `grant DEVICE VERB --until WHEN --json`: WHEN is Unix seconds (an exact
/// end, as Undo needs), or `never`.
pub fn grant_args(device: &str, cap: &str, until: Option<u64>) -> Vec<String> {
    vec![
        "grant".into(),
        device.into(),
        verb(cap).into(),
        "--until".into(),
        until.map_or_else(|| "never".to_string(), |t| t.to_string()),
        "--json".into(),
    ]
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
}

/// The exit code a queued change returns.
pub const QUEUED_EXIT: i32 = 17;

/// Read a command's exit and output (its JSON is the last JSON line).
/// None for the exit: it did not finish in time.
pub fn outcome(exit: Option<i32>, out: &str) -> Outcome {
    let Some(code) = exit else { return Outcome::Refused("tunlion did not answer in time; check `tunlion grants`.".into()) };
    let json = out.lines().rev().find_map(|l| serde_json::from_str::<Value>(l.trim()).ok().filter(Value::is_object));
    match (&json, code) {
        (Some(v), _) if v["queued"].as_bool() == Some(true) => Outcome::Queued,
        (_, QUEUED_EXIT) => Outcome::Queued,
        (Some(v), 0) if v["ok"].as_bool() == Some(true) => Outcome::Signed,
        (Some(v), _) => Outcome::Refused(
            v.pointer("/error/message").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("tunlion said no (exit {code}).")),
        ),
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

    fn row(name: &str, who: serde_json::Value, verb: &str, here: bool, state: &str) -> serde_json::Value {
        json!({"name": name, "summary": "words the app never reads", "state": state, "counts": state == "counts",
               "verb": verb, "grantee": who, "target": {"kind": "device", "this_device": here}})
    }

    fn rows() -> Vec<Grant> {
        let sam = json!({"kind": "device", "name": "sam"});
        parse(&json!({"ok": true, "grants": [
            row("aa11", sam.clone(), "files", true, "counts"),
            row("bb22", sam.clone(), "shell", false, "counts"),
            row("cc33", json!({"kind": "group", "name": "home"}), "files", true, "counts"),
            row("dd44", sam.clone(), "folders", true, "revoked"),
            row("ee55", json!({"kind": "device", "name": "samuel"}), "files", true, "counts"),
            row("ff66", json!({"kind": "group", "name": "sam"}), "shell", true, "counts")
        ]}))
        .unwrap()
    }

    #[test]
    fn end_now_names_exactly_the_devices_own_grants_here() {
        let r = rows();
        let mine: Vec<&str> = of_device(&r, "sam").iter().map(|g| g.name.as_str()).collect();
        assert_eq!(mine, ["aa11"], "not on another device, not a group's (even one called sam), not revoked, not a longer name");
        assert_eq!(for_cap(&r, "sam", "transfer").map(|g| g.name.as_str()), Some("aa11"));
        assert_eq!(for_cap(&r, "sam", "shell"), None);
        assert_eq!(cap_of(&r[0]), Some("files"));
        assert_eq!(parse(&json!({"ok": false})), None, "no grants command: not available");
        // A CLI that did not say the fields matches nothing: no button acts on a guess.
        let old = parse(&json!({"ok": true, "grants": [
            {"name": "aa11", "summary": "from sam may send files on macbook until revoked", "state": "counts", "counts": true}
        ]}))
        .unwrap();
        assert!(of_device(&old, "sam").is_empty());
        assert_eq!(cap_of(&old[0]), None);
    }

    /// The grant buttons read `grants --json` fields and never the sentence:
    /// no desktop source matches words of a grant's summary. The scan cuts
    /// this test module out of this file, so its own needles do not count.
    #[test]
    fn no_desktop_source_parses_a_grant_sentence() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let needles = [".summary.contains(", ".summary.starts_with(", ".summary.find(", ".summary.split", " may {", "\" may \"", "from {device} may"];
        let mut hits = Vec::new();
        let mut stack = vec![root.clone()];
        let mut seen = 0;
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = e.path();
                let skip = p.file_name().is_some_and(|n| n == "target" || n == "node_modules" || n.to_string_lossy().starts_with('.'));
                if skip {
                    continue;
                }
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let mut src = std::fs::read_to_string(&p).unwrap();
                    if p.ends_with("common/src/grants.rs") {
                        src.truncate(src.find("#[cfg(test)]").expect("this file has its test module"));
                    }
                    seen += 1;
                    for n in needles {
                        if src.contains(n) {
                            hits.push(format!("{}: {n}", p.display()));
                        }
                    }
                }
            }
        }
        assert!(seen > 10, "the scan read {seen} files under {}", root.display());
        assert!(hits.is_empty(), "grant sentences parsed: {hits:#?}");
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
        let g = grant_args("sam", "transfer", Some(1800000000));
        assert_eq!(g, ["grant", "sam", "files", "--until", "1800000000", "--json"]);
        assert_eq!(grant_args("sam", "shell", None)[4], "never");
        assert_eq!(revoke_args("aa11"), ["revoke", "aa11", "--json"]);
        for a in [g, revoke_args("aa11")] {
            assert!(!a.iter().any(|x| x == "--for" || x == "-y" || x == "transfer"), "{a:?}");
        }
    }

    #[test]
    fn a_queued_change_is_not_done_and_a_refusal_is_said_in_full() {
        assert_eq!(outcome(Some(0), "{\"ok\":true,\"action\":\"revoke\",\"hash\":\"x\",\"signed_by\":\"this device\"}\n"), Outcome::Signed);
        assert_eq!(outcome(Some(17), "{\"ok\":true,\"queued\":true,\"added\":1,\"pending\":1,\"needs_review\":false}"), Outcome::Queued);
        let long = "no grant abc123 here (see `tunlion grants --all`); and a warning that must not be cut off";
        assert_eq!(outcome(Some(2), &format!("warn: x\n{{\"ok\":false,\"error\":{{\"code\":\"usage\",\"exit\":2,\"message\":\"{long}\"}}}}")), Outcome::Refused(long.into()));
        assert!(matches!(outcome(Some(4), "plain text"), Outcome::Refused(s) if s == "plain text"));
        assert!(matches!(outcome(None, ""), Outcome::Refused(_)));
    }
}
