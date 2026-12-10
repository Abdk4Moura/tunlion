//! The window's and the popover's calls to tunlion, one small adapter per
//! view, each with typed results. Today every call runs the CLI and reads its
//! `--json`; the typed `tunlion-client` crate replaces the bodies here, view
//! by view, without the views changing. Nothing outside this module builds
//! an argv for these verbs.

use std::time::Duration;

use serde_json::Value;
use tunlion_desktop_common as common;

/// `devices`: every device this one knows, with its tier, liveness, route,
/// last seen, mesh name, address, lockdown and join-key groups.
pub mod devices {
    use super::*;
    pub use crate::window_model::Device;

    pub const ARGV: [&str; 2] = ["devices", "--json"];

    /// The typed list from `devices --json`. Pure.
    pub fn parse(v: &Value) -> Vec<Device> {
        crate::window_model::devices(v)
    }

    /// Read them now (None: tunlion did not answer in `limit`).
    pub fn read(limit: Duration) -> Option<Vec<Device>> {
        common::run_json(&ARGV, limit).map(|v| parse(&v))
    }
}

/// `reach`: one look at the link to a device.
pub mod reach {
    use super::*;

    /// What a look found.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Reach {
        pub ok: bool,
        pub direct: bool,
        pub rtt_ms: Option<u64>,
    }

    pub fn argv(name: &str, secs: u64) -> Vec<String> {
        // `--` before the name: a name is never read as an option.
        vec!["reach".into(), "--json".into(), "--timeout".into(), secs.to_string(), "--".into(), name.into()]
    }

    /// Pure.
    pub fn parse(v: &Value) -> Reach {
        Reach {
            ok: v["ok"].as_bool() == Some(true),
            direct: v["data"]["direct"].as_bool() == Some(true),
            rtt_ms: crate::window_model::reach_rtt(Some(v)),
        }
    }

    /// The raw answer too, for the sentence the window already words.
    pub fn read(name: &str, secs: u64) -> Option<Value> {
        let a = argv(name, secs);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        common::run_json(&a, Duration::from_secs(secs + 5))
    }
}

/// `set lockdown`: this device's own lockdown, and turning it off on this
/// device or another of yours with the owner's approval (the CLI raises
/// Touch ID itself without a terminal; lockdown_off.rs).
pub mod lockdown {
    /// How a "turn lockdown off" ended.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Off {
        Done,
        /// Only a person at a terminal can approve here (no Touch ID key).
        NeedsTerminal,
        /// The person cancelled the Touch ID prompt: nothing was signed.
        Cancelled,
        Refused(String),
        /// No answer in time.
        Unknown,
    }

    pub fn on_argv() -> Vec<String> {
        ["set", "lockdown", "on", "--json"].map(String::from).to_vec()
    }

    /// `device`: None for this device.
    pub fn off_argv(device: Option<&str>) -> Vec<String> {
        let mut a: Vec<String> = ["set", "lockdown", "off"].map(String::from).to_vec();
        // `--device=NAME`: one argument, never read as an option.
        if let Some(d) = device {
            a.push(format!("--device={d}"));
        }
        a.push("--json".into());
        a
    }

    /// From the CLI's exit and what it said. Pure.
    pub fn off_outcome(r: Option<(i32, String)>) -> Off {
        match r {
            Some((0, _)) => Off::Done,
            Some((_, said)) if said.contains("without a terminal") || said.contains("from a person at this device") => Off::NeedsTerminal,
            Some((_, said)) if said.to_lowercase().contains("cancel") => Off::Cancelled,
            Some((_, said)) => Off::Refused(crate::window_model::said_line(&said)),
            None => Off::Unknown,
        }
    }
}

/// `key create`: a join key, made with the owner's Touch ID (the CLI asks
/// for it without a terminal; #1112). The key is a secret: it is shown once,
/// behind a reveal, and copied on a press.
///
/// Never log, print or `say` this command's stdout: it carries the key. It
/// runs through `common::run_cli` (stdout only, never written anywhere), is
/// parsed here at once, and only a `JoinKey` (whose Debug hides the key)
/// leaves this module. A failure returns the CLI's prose `error` field
/// only: a failed run made no key.
pub mod join_key {
    use super::*;

    pub struct JoinKey {
        pub key_id: String,
        pub groups: Vec<String>,
        pub expires: Option<u64>,
        pub temporary: bool,
        token: String,
    }

    impl JoinKey {
        /// The key itself, for the reveal and the copy only.
        pub fn secret(&self) -> &str {
            &self.token
        }
    }

    impl std::fmt::Debug for JoinKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("JoinKey").field("key_id", &self.key_id).field("groups", &self.groups).field("token", &"(hidden)").finish()
        }
    }

    impl Drop for JoinKey {
        fn drop(&mut self) {
            // Overwrite the key's bytes before the memory is freed.
            // SAFETY: zero bytes are valid UTF-8.
            unsafe { self.token.as_mut_vec().fill(0) };
        }
    }

    /// `temporary`: runners, removed when they end (`--ephemeral`).
    /// `reusable`: any number of devices (else one). `expires`: `30d`.
    pub fn argv(group: &str, temporary: bool, reusable: bool, expires: &str) -> Vec<String> {
        let mut a: Vec<String> = vec!["key".into(), "create".into(), format!("--group={group}"), format!("--expires={expires}")];
        if reusable {
            a.push("--reusable".into());
        }
        if temporary {
            a.push("--ephemeral".into());
        }
        a.push("--json".into());
        a
    }

    /// From the CLI's stdout. The key moves out of the parsed JSON into the
    /// JoinKey (no copy); the rest of the JSON holds no secret. Pure.
    pub fn parse(out: &str) -> Result<JoinKey, String> {
        let mut v: Value = serde_json::from_str(out.trim())
            .ok()
            .or_else(|| out.lines().rev().find_map(|l| serde_json::from_str(l.trim()).ok()))
            .ok_or_else(|| "tunlion gave no answer".to_string())?;
        let ok = v["ok"].as_bool() == Some(true);
        match v.get_mut("token").map(Value::take) {
            Some(Value::String(token)) if ok => Ok(JoinKey {
                key_id: v["key_id"].as_str().unwrap_or_default().to_string(),
                groups: v["groups"].as_array().into_iter().flatten().filter_map(|g| g.as_str().map(str::to_string)).collect(),
                expires: v["expires"].as_u64(),
                temporary: v["ephemeral"].as_bool() == Some(true),
                token,
            }),
            Some(Value::String(mut t)) => {
                // SAFETY: zero bytes are valid UTF-8.
                unsafe { t.as_mut_vec().fill(0) };
                Err("no join key was made".into())
            }
            _ => Err(v["error"].as_str().or_else(|| v["message"].as_str()).unwrap_or("no join key was made").to_string()),
        }
    }

    /// Make one; waits for the Touch ID prompt (up to `limit`). The CLI's
    /// stdout is zeroed once parsed. Residual, stated: the pipe reader's
    /// earlier buffers (read_to_string growing) are freed, not zeroed.
    pub fn create(argv: &[String], limit: Duration) -> Result<JoinKey, String> {
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        match common::run_cli(&a, limit) {
            Some((_, mut out)) => {
                let r = parse(&out);
                // SAFETY: zero bytes are valid UTF-8.
                unsafe { out.as_mut_vec().fill(0) };
                r
            }
            None => Err("tunlion didn't answer in time".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_adapters_speak_the_clis_json() {
        assert_eq!(lockdown::off_argv(Some("studio")), ["set", "lockdown", "off", "--device=studio", "--json"]);
        assert_eq!(reach::argv("-x", 10), ["reach", "--json", "--timeout", "10", "--", "-x"], "a name is never an option");
        assert_eq!(lockdown::off_argv(None), ["set", "lockdown", "off", "--json"]);
        assert_eq!(lockdown::off_outcome(Some((0, String::new()))), lockdown::Off::Done);
        assert_eq!(
            lockdown::off_outcome(Some((4, "refused: without a terminal, turning lockdown off is approved only with Touch ID".into()))),
            lockdown::Off::NeedsTerminal
        );
        assert_eq!(lockdown::off_outcome(Some((4, "Touch ID: cancelled".into()))), lockdown::Off::Cancelled);
        assert_eq!(lockdown::off_outcome(None), lockdown::Off::Unknown);
        let r = reach::parse(&json!({"ok": true, "data": {"direct": true, "rtt_ms": 14}}));
        assert_eq!(r, reach::Reach { ok: true, direct: true, rtt_ms: Some(14) });
        assert_eq!(devices::parse(&json!({"data": {"devices": [{"name": "a", "tier": "FLEET", "lockdown": true}]}}))[0].lockdown, Some(true));
    }

    /// The join key never shows in a Debug line (logs, panics), and a
    /// failure carries only the CLI's prose.
    #[test]
    fn the_join_key_stays_out_of_every_log_line() {
        let out = r#"{"ok":true,"action":"key-create","key_id":"0011223344556677","token":"tlk_SECRET","groups":["ci"],"expires":1800000000,"ephemeral":true}"#;
        let k = join_key::parse(out).unwrap();
        assert_eq!(k.secret(), "tlk_SECRET");
        assert_eq!((k.key_id.as_str(), k.temporary), ("0011223344556677", true));
        let shown = format!("{k:?}");
        assert!(!shown.contains("tlk_") && !shown.contains("SECRET"), "{shown}");
        let e = join_key::parse(r#"{"ok":false,"error":"refused: without a terminal, a join key is made only with Touch ID"}"#).unwrap_err();
        assert!(e.contains("only with Touch ID"));
        assert_eq!(join_key::argv("ci", true, true, "30d"), ["key", "create", "--group=ci", "--expires=30d", "--reusable", "--ephemeral", "--json"]);
    }
}
