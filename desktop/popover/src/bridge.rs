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

/// `join-key create`: a join key, made with the owner's Touch ID (the CLI asks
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

    /// `temporary`: each device is removed when it ends (`--ephemeral`).
    /// `reusable`: any number of devices (else one). `expires`: `30d`.
    pub fn argv(group: &str, temporary: bool, reusable: bool, expires: &str) -> Vec<String> {
        let mut a: Vec<String> = vec!["join-key".into(), "create".into(), format!("--group={group}"), format!("--expires={expires}")];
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

/// Asking your phone (ask-my-phone-spec 10.5, D9). An owner action run
/// with `--json` and no proof sends the ask to the owner's phone and waits;
/// it prints one JSON document when the ask closes. Meanwhile
/// `requests --json` carries this device's own asks (`owner_asks`): the
/// number to match, the phones, the state, and the core's words for it. The
/// window shows those words and composes none.
/// A device that joined with a join key and asks to be one of this owner's
/// devices (`requests --json` `join_asks`). The number it shows is never in
/// the report: the person reads it there and types it here.
pub mod join_ask {
    use serde_json::Value;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct JoinAsk {
        /// The ask's first 12 hex digits.
        pub id: String,
        /// The CLI's title: key first, then the name this device has for it.
        pub title: String,
        /// The CLI's sentences, joined.
        pub detail: String,
        /// How a sentence names it afterwards: its name, else its key.
        pub label: String,
    }

    /// From `requests --json` (absent when there are none). Pure.
    pub fn rows(report: &Value) -> Vec<JoinAsk> {
        report["join_asks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let id = r["id"].as_str().filter(|i| is_id(i))?.to_string();
                let key = r["key"].as_str().unwrap_or_default();
                let key = if key.len() == 8 { format!("{} {}", &key[..4], &key[4..]) } else { key.to_string() };
                Some(JoinAsk {
                    id,
                    title: r["title"].as_str()?.to_string(),
                    detail: r["detail"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
                    label: r["device"].as_str().filter(|d| !d.is_empty()).map(str::to_string).unwrap_or_else(|| format!("The device with key {key}")),
                })
            })
            .collect()
    }

    /// An ask id as the CLI prints it: 12 to 64 hex digits.
    pub fn is_id(id: &str) -> bool {
        (12..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// `requests approve <id> --json`: it reads `answer_line` on stdin.
    pub fn approve_argv(id: &str) -> Option<Vec<String>> {
        is_id(id).then(|| vec!["requests".into(), "approve".into(), id.into(), "--json".into()])
    }

    /// `requests deny <id>`: this device's signed decline.
    pub fn decline_argv(id: &str) -> Option<Vec<String>> {
        is_id(id).then(|| vec!["requests".into(), "deny".into(), "--".into(), id.into()])
    }

    /// The one stdin line the CLI reads: the ask's id and the typed number
    /// (10 to 99). `None` for anything else. Pure.
    pub fn answer_line(id: &str, typed: &str) -> Option<String> {
        let n: u8 = typed.trim().parse().ok().filter(|n| (10..=99).contains(n))?;
        is_id(id).then(|| format!("{id} {n}\n"))
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Outcome {
        Done,
        /// The CLI's own words: a wrong number, a declined or closed ask, a
        /// refusal.
        Said(String),
        /// No phone and no Touch ID here: only a terminal can approve.
        NeedsTerminal,
    }

    /// What the approval run ended with. Pure.
    pub fn outcome(code: Option<i32>, said: &str) -> Outcome {
        let v: Option<Value> = said.lines().rev().find_map(|l| serde_json::from_str(l.trim()).ok());
        if code == Some(0) && v.as_ref().is_some_and(|v| v["ok"].as_bool() == Some(true)) {
            return Outcome::Done;
        }
        let msg = v
            .as_ref()
            .and_then(|v| v["error"]["message"].as_str().or_else(|| v["error"].as_str()))
            .map(str::to_string)
            .unwrap_or_else(|| said.trim().lines().last().unwrap_or_default().to_string());
        if msg.contains("owner proof required") || msg.contains("needs a person") {
            return Outcome::NeedsTerminal;
        }
        Outcome::Said(msg)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::json;

        #[test]
        fn rows_come_from_the_report_without_a_number() {
            let r = json!({"join_asks": [{"id": "abababababab", "device": null, "key": "81eb37bf", "title": "Make device key 81eb 37bf one of your devices", "detail": ["A device joined with a join key.", "It reaches what yours reach."], "expires_at": 9}, {"id": "zz"}]});
            let got = rows(&r);
            assert_eq!(got.len(), 1, "a row with no good id is skipped");
            assert_eq!(got[0].label, "The device with key 81eb 37bf");
            assert_eq!(got[0].detail, "A device joined with a join key. It reaches what yours reach.");
            assert!(rows(&json!({})).is_empty());
        }

        #[test]
        fn the_answer_is_one_line_of_id_and_a_two_digit_number() {
            assert_eq!(answer_line("abababababab", " 42 ").as_deref(), Some("abababababab 42\n"));
            for no in ["", "9", "100", "4 2", "ab", "-42"] {
                assert_eq!(answer_line("abababababab", no), None, "{no:?}");
            }
            assert_eq!(answer_line("--force", "42"), None, "an id is hex, never a flag");
            assert_eq!(approve_argv("abababababab").unwrap(), ["requests", "approve", "abababababab", "--json"]);
            assert_eq!(decline_argv("abababababab").unwrap(), ["requests", "deny", "--", "abababababab"]);
            assert!(approve_argv("-x").is_none() && decline_argv("-x").is_none());
        }

        #[test]
        fn the_outcome_is_the_clis_words_or_a_terminal() {
            assert_eq!(outcome(Some(0), r#"{"ok":true,"action":"join-approve","id":"ab"}"#), Outcome::Done);
            let wrong = r#"{"error":{"code":"denied","exit":4,"message":"That isn't the number on that device. Nothing was signed, and it stays temporary."},"ok":false}"#;
            assert_eq!(outcome(Some(4), wrong), Outcome::Said("That isn't the number on that device. Nothing was signed, and it stays temporary.".into()));
            let none = r#"{"error":{"code":"usage","exit":2,"message":"owner proof required in non-interactive mode: pipe the phrase"},"ok":false}"#;
            assert_eq!(outcome(Some(2), none), Outcome::NeedsTerminal);
            assert_eq!(outcome(Some(1), "boom"), Outcome::Said("boom".into()));
        }
    }
}

pub mod owner_ask {
    use super::*;

    /// One of this device's own asks, open or just closed.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OwnerAskRow {
        pub ask_id: String,
        pub number: u8,
        pub phones: Vec<String>,
        /// waiting, seen, accepted, declined, expired, withdrawn.
        pub state: String,
        /// declined, wrong_number, cannot_show, key_not_counting,
        /// key_unusable, or "" (none).
        pub reason: String,
        pub line: String,
        pub second_line: String,
        pub expires_at: u64,
    }

    impl OwnerAskRow {
        pub fn open(&self) -> bool {
            matches!(self.state.as_str(), "waiting" | "seen")
        }
        /// The phones as the waiting line names them.
        pub fn phone(&self) -> String {
            self.phones.join(", ")
        }
    }

    /// From `requests --json` (absent when there are none). Pure.
    pub fn rows(report: &Value) -> Vec<OwnerAskRow> {
        report["owner_asks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                Some(OwnerAskRow {
                    ask_id: r["ask_id"].as_str()?.to_string(),
                    number: r["number"].as_u64().and_then(|n| u8::try_from(n).ok())?,
                    phones: r["phones"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(str::to_string)).collect(),
                    state: r["state"].as_str()?.to_string(),
                    reason: r["reason"].as_str().unwrap_or_default().to_string(),
                    // The card's words (v1.2 `_ui`: no keyboard hint); `line`
                    // is the terminal's and is never shown here.
                    line: r["line_ui"].as_str().unwrap_or_default().to_string(),
                    second_line: r["second_line_ui"].as_str().unwrap_or_default().to_string(),
                    expires_at: r["expires_at"].as_u64().unwrap_or(0),
                })
            })
            .collect()
    }

    /// The ask a run started, as the run itself announced it on stdout
    /// (`{"event":"owner_ask","ask_id":..,"number":..}`) before it waited.
    /// Only this, never a row read from a file another process could
    /// write, says which ask is the window's own.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Asked {
        pub ask_id: String,
        pub number: u8,
    }

    /// The run's announcement, from one stdout line. Pure.
    pub fn asked_event(line: &str) -> Option<Asked> {
        let v: Value = serde_json::from_str(line.trim()).ok()?;
        (v["event"] == "owner_ask").then_some(())?;
        let ask_id = v["ask_id"].as_str()?.to_string();
        (ask_id.len() == 64 && ask_id.chars().all(|c| c.is_ascii_hexdigit())).then_some(())?;
        let number = v["number"].as_u64().and_then(|n| u8::try_from(n).ok())?;
        Some(Asked { ask_id, number })
    }

    /// This run's own row: the one with the announced id, nothing before
    /// the announcement. Pure.
    pub fn mine<'a>(rows: &'a [OwnerAskRow], asked: Option<&Asked>) -> Option<&'a OwnerAskRow> {
        let asked = asked?;
        rows.iter().find(|r| r.ask_id == asked.ask_id)
    }

    /// Another ask from this device is open besides the run's own: then the
    /// window shows no number at all (the person reads it in the terminal or
    /// declines on the phone). Pure.
    pub fn others_open(rows: &[OwnerAskRow], asked: Option<&Asked>) -> bool {
        rows.iter().any(|r| r.open() && asked.is_none_or(|a| r.ask_id != a.ask_id))
    }

    /// The window's words when it shows no number.
    pub const NO_NUMBER_LINE: &str =
        "Another request from this device is open on your phone, so no number is shown here. Decline on your phone, or use a terminal.";

    /// A phone can be asked here (v1.2 `phone_available`, true when the core
    /// has receivers, with or without a request waiting).
    pub fn phone_offered(report: &Value) -> bool {
        report["phone_available"].as_bool() == Some(true)
    }

    /// An owner action that may wait on the phone: running, cancellable.
    /// Cancel closes the CLI's stdin first (on every OS the CLI then
    /// withdraws its ask and exits, v1.2, 4), and ends it only if it is still
    /// there after `common::STOP_GRACE`.
    pub struct ProofRun {
        child: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
        /// Held open while the run waits; closing it is the Cancel every OS
        /// carries (the CLI withdraws its ask, then exits).
        stdin: std::sync::Arc<std::sync::Mutex<Option<std::process::ChildStdin>>>,
        asked: std::sync::Arc<std::sync::Mutex<Option<Asked>>>,
        rx: std::sync::mpsc::Receiver<(Option<i32>, String)>,
    }

    impl ProofRun {
        pub fn start(argv: &[String]) -> std::io::Result<ProofRun> {
            let a: Vec<&str> = argv.iter().map(String::as_str).collect();
            let mut cmd = common::cli_command(&a);
            cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            let mut child = common::spawn_tied(cmd)?;
            let out = child.stdout.take();
            let err = child.stderr.take();
            let stdin = std::sync::Arc::new(std::sync::Mutex::new(child.stdin.take()));
            let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(child)));
            let asked = std::sync::Arc::new(std::sync::Mutex::new(None));
            let (tx, rx) = std::sync::mpsc::channel();
            let (s2, a2) = (slot.clone(), asked.clone());
            std::thread::spawn(move || {
                use std::io::{BufRead, Read};
                let e = std::thread::spawn(move || {
                    let mut s = String::new();
                    if let Some(mut e) = err {
                        let _ = e.read_to_string(&mut s);
                    }
                    s
                });
                // Line by line: the run's own ask is announced before it
                // waits, and only the first announcement counts.
                let mut said = String::new();
                if let Some(o) = out {
                    let mut r = std::io::BufReader::new(o);
                    let mut line = String::new();
                    while matches!(r.read_line(&mut line), Ok(n) if n > 0) {
                        if let Some(a) = asked_event(&line) {
                            let mut g = a2.lock().unwrap_or_else(|p| p.into_inner());
                            if g.is_none() {
                                *g = Some(a);
                            }
                        }
                        said.push_str(&line);
                        line.clear();
                    }
                }
                said.push_str(&e.join().unwrap_or_default());
                let code = loop {
                    let mut g = s2.lock().unwrap_or_else(|p| p.into_inner());
                    match g.as_mut().map(|c| c.try_wait()) {
                        Some(Ok(Some(st))) => {
                            g.take();
                            break st.code();
                        }
                        Some(Ok(None)) => {}
                        _ => {
                            g.take();
                            break None;
                        }
                    }
                    drop(g);
                    std::thread::sleep(Duration::from_millis(50));
                };
                let _ = tx.send((code, said));
            });
            Ok(ProofRun { child: slot, stdin, asked, rx })
        }

        /// The ask this run announced, once it did.
        pub fn asked(&self) -> Option<Asked> {
            self.asked.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }

        /// Its exit and everything it said, once it ended.
        pub fn done(&self) -> Option<(Option<i32>, String)> {
            self.rx.try_recv().ok()
        }

        /// One line on the run's stdin (a join approval's `<id> <number>`).
        pub fn send_line(&self, line: &str) {
            use std::io::Write;
            if let Some(w) = self.stdin.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
                let _ = w.write_all(line.as_bytes()).and_then(|_| w.flush());
            }
        }

        /// The person chose the next proof (Touch ID or Windows Hello) over
        /// the phone: one line on the run's stdin, which the CLI takes as the
        /// person's own choice (never a withdraw over the wire, which ends the
        /// run). The run withdraws its ask and goes on to the OS prompt.
        pub fn choose_next_proof(&self) {
            use std::io::Write;
            if let Some(w) = self.stdin.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
                let _ = w.write_all(b"next-proof\n").and_then(|_| w.flush());
            }
        }

        /// Close the run's stdin first (the CLI withdraws its ask and exits,
        /// on every OS), then, off this thread, end it if it is still there.
        pub fn cancel(&self) {
            drop(self.stdin.lock().unwrap_or_else(|p| p.into_inner()).take());
            let child = self.child.clone();
            std::thread::spawn(move || {
                let until = std::time::Instant::now() + common::STOP_GRACE;
                while std::time::Instant::now() < until {
                    let ended = child.lock().unwrap_or_else(|p| p.into_inner()).as_mut().is_none_or(|c| matches!(c.try_wait(), Ok(Some(_))));
                    if ended {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                if let Some(c) = child.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
                    common::stop(c);
                }
            });
        }
    }

    impl Drop for ProofRun {
        fn drop(&mut self) {
            self.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// F1: the window shows the number of its own run's ask only, as the run
    /// announced it; another open ask from this device (any process can
    /// start one) means no number at all.
    #[test]
    fn only_the_runs_own_ask_shows_a_number() {
        let id = |c: char| c.to_string().repeat(64);
        let line = format!(r#"{{"event":"owner_ask","ask_id":"{}","number":42,"phones":["Pixel"],"expires_at":1}}"#, id('a'));
        let asked = owner_ask::asked_event(&line).unwrap();
        assert_eq!(asked, owner_ask::Asked { ask_id: id('a'), number: 42 });
        assert!(owner_ask::asked_event(r#"{"ok":true}"#).is_none());
        assert!(owner_ask::asked_event(r#"{"event":"owner_ask","ask_id":"-x","number":42}"#).is_none());
        let row = |i: char, n: u64, state: &str| json!({"ask_id": id(i), "number": n, "phones": ["Pixel"], "state": state, "line_ui": format!("Asking Pixel. Choose {n} on your phone."), "expires_at": 1});
        // An attacker's ask, newer, its row written to the same file.
        let rows = owner_ask::rows(&json!({"owner_asks": [row('a', 42, "waiting"), row('b', 77, "waiting")]}));
        assert_eq!(owner_ask::mine(&rows, Some(&asked)).unwrap().number, 42, "never the other ask's number");
        assert!(owner_ask::others_open(&rows, Some(&asked)), "two open: show no number");
        assert!(owner_ask::mine(&rows, None).is_none(), "nothing before the announcement");
        let alone = owner_ask::rows(&json!({"owner_asks": [row('a', 42, "seen"), row('b', 77, "withdrawn")]}));
        assert!(!owner_ask::others_open(&alone, Some(&asked)));
        assert!(owner_ask::NO_NUMBER_LINE.contains("no number is shown"));
        assert!(!owner_ask::NO_NUMBER_LINE.chars().any(|c| c.is_ascii_digit()));
    }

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
        let out = r#"{"ok":true,"action":"join-key-create","key_id":"0011223344556677","token":"tlk_SECRET","groups":["ci"],"expires":1800000000,"ephemeral":true}"#;
        let k = join_key::parse(out).unwrap();
        assert_eq!(k.secret(), "tlk_SECRET");
        assert_eq!((k.key_id.as_str(), k.temporary), ("0011223344556677", true));
        let shown = format!("{k:?}");
        assert!(!shown.contains("tlk_") && !shown.contains("SECRET"), "{shown}");
        let e = join_key::parse(r#"{"ok":false,"error":"refused: without a terminal, a join key is made only with Touch ID"}"#).unwrap_err();
        assert!(e.contains("only with Touch ID"));
        let report = json!({"owner_asks": [
            {"ask_id": "a1", "number": 42, "phones": ["phone"], "state": "seen", "reason": null, "line": "phone is showing it. Choose 42 on your phone. Esc for other ways.", "line_ui": "phone is showing it. Choose 42 on your phone.", "second_line": null, "second_line_ui": null, "expires_at": 1600},
            {"ask_id": "a0", "number": 17, "phones": ["phone"], "state": "withdrawn", "reason": null, "line_ui": "Withdrawn. Nothing was signed.", "expires_at": 900}
        ], "phone_available": true});
        let rows = owner_ask::rows(&report);
        assert_eq!(rows.len(), 2);
        let asked = owner_ask::Asked { ask_id: "a1".into(), number: 42 };
        let cur = owner_ask::mine(&rows, Some(&asked)).unwrap();
        assert_eq!((cur.number, cur.open(), cur.second_line.as_str()), (42, true, ""));
        assert!(!cur.line.contains("Esc"), "the card's words, never the terminal's: {}", cur.line);
        assert!(owner_ask::mine(&rows, None).is_none(), "no row before the run announced its ask");
        assert!(owner_ask::phone_offered(&report));
        assert!(!owner_ask::phone_offered(&json!({})));
        assert_eq!(join_key::argv("ci", true, true, "30d"), ["join-key", "create", "--group=ci", "--expires=30d", "--reusable", "--ephemeral", "--json"]);
    }
}
