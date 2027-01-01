//! "Ask my phone" driven through a real terminal and through pipes, with a
//! scripted phone (`TUNLION_TEST_PHONE_ASK`, compiled in only under the
//! `test-hooks` feature):
//!
//!   cargo test --features test-hooks --test phone_ask_pty -- --nocapture
//!
//! Each case sets up an owner store offline (`init`, `setup`), then runs
//! `tunlion join-key create`, an owner-proof action a passkey may sign, so the
//! phone is asked first. The scripted phone logs each call (start NN,
//! withdraw, published) to a file the test reads.
//!
//!   T1  the number is shown, the state moves (asking, showing), an accept
//!       is claimed, then published: exit 0
//!   T2  Esc withdraws, then the picker with "Ask my phone" first and the
//!       recovery phrase last; Esc there cancels: exit 4
//!   T3  a decline is final: its line, no picker, no other way: exit 4
//!   T4  expiry: its line, then the picker; the recovery phrase signs
//!   T5  `--json` (D9): the run's own ask announced first (an `owner_ask`
//!       event with its id and number), then one result document when the
//!       ask closes, on accept, decline and expiry; nothing else on stdout
//!   T6  a pipe without `--json`: no ask, one line, prose plus the command
//!   T7  `--json` cancelled by its parent (stdin closed, SIGTERM): the ask
//!       is withdrawn before the exit
//!   T8  a served session never asks the phone
//!   T9  NO_COLOR and a 60-column terminal: the same words, no colour codes
//!   T10 SIGTERM at a terminal withdraws the ask first, then exit 143
//!   T11 `pending confirm NAME --json` with no `--yes` (the desktop window's
//!       Confirm): the owner unlock asks the phone, and its accept signs the
//!       queued change and empties the queue
#![cfg(feature = "test-hooks")]

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_tunlion");
const KC: [&str; 6] = ["join-key", "create", "--group", "ci", "--expires", "1d"];

struct Owner {
    dir: PathBuf,
    phrase: String,
}

fn owner(tag: &str) -> Owner {
    let dir = std::env::temp_dir().join(format!("tl-phone-pty-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let cfg = dir.join("cfg");
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .args(args)
            .env("HOME", dir.join("home"))
            .env("TUNLION_CONFIG_DIR", &cfg)
            .env_remove("TUNLION_TEST_PHONE_ASK")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    let rec = dir.join("rec");
    let phrase_file = dir.join("phrase");
    let _ = &rec;
    run(&["setup", "--name", "pt-laptop", "--posture", "files", "--phrase-out", phrase_file.to_str().unwrap(), "--yes", "--json"]);
    let phrase = std::fs::read_to_string(&phrase_file).unwrap().split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(phrase.split(' ').count(), 12);
    Owner { dir, phrase }
}

impl Owner {
    fn cfg(&self) -> PathBuf {
        self.dir.join("cfg")
    }
    fn log(&self) -> PathBuf {
        self.dir.join("phone.log")
    }
    /// A phone named Pixel playing `asks` (one list of events per ask).
    fn script(&self, asks: serde_json::Value) -> PathBuf {
        let _ = std::fs::remove_file(self.log());
        let p = self.dir.join("script.json");
        let s = serde_json::json!({
            "receivers": [{"name": "Pixel", "online": true}],
            "asks": asks,
            "phrase": self.phrase,
            "log": self.log(),
        });
        std::fs::write(&p, s.to_string()).unwrap();
        p
    }
    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.log()).unwrap_or_default().lines().map(str::to_string).collect()
    }
    fn number(&self) -> String {
        self.calls().iter().find_map(|c| c.strip_prefix("start ").map(str::to_string)).expect("no ask was started")
    }
    fn command(&self, args: &[&str], script: &Path) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("HOME", self.dir.join("home"))
            .env("TUNLION_CONFIG_DIR", self.cfg())
            .env("TUNLION_TEST_PHONE_ASK", script)
            .env_remove("TUNLION_REMOTE_SESSION");
        c
    }
}

/// tunlion in a pty, its whole output kept.
struct Term {
    writer: Box<dyn Write + Send>,
    out: Arc<Mutex<Vec<u8>>>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    _master: Box<dyn portable_pty::MasterPty + Send>,
}

impl Term {
    fn start(o: &Owner, script: &Path, args: &[&str], cols: u16, env: &[(&str, &str)]) -> Term {
        let pair = native_pty_system().openpty(PtySize { rows: 30, cols, pixel_width: 0, pixel_height: 0 }).unwrap();
        let mut cmd = CommandBuilder::new(BIN);
        cmd.args(args);
        cmd.env("HOME", o.dir.join("home"));
        cmd.env("TUNLION_CONFIG_DIR", o.cfg());
        cmd.env("TUNLION_TEST_PHONE_ASK", script);
        cmd.env("TERM", "xterm-256color");
        // A run under a served session (a CI exec) carries the marker; the
        // phone is never asked there (T8), so the other cases drop it.
        cmd.env_remove("TUNLION_REMOTE_SESSION");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let child = pair.slave.spawn_command(cmd).unwrap();
        drop(pair.slave);
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut reader = pair.master.try_clone_reader().unwrap();
        let sink = Arc::clone(&out);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        let writer = pair.master.take_writer().unwrap();
        Term { writer, out, child, _master: pair.master }
    }
    fn raw(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).to_string()
    }
    /// The output with escape sequences removed.
    fn text(&self) -> String {
        strip(&self.raw())
    }
    fn wait_for(&self, needle: &str, secs: u64) -> bool {
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            if self.text().contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
    fn send(&mut self, s: &str) {
        self.writer.write_all(s.as_bytes()).unwrap();
        self.writer.flush().unwrap();
    }
    fn exit(&mut self, secs: u64) -> Option<u32> {
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            if let Ok(Some(st)) = self.child.try_wait() {
                std::thread::sleep(Duration::from_millis(100));
                return Some(st.exit_code());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        None
    }
    /// Evidence: the plain output, the phrase redacted.
    fn show(&self, case: &str, o: &Owner) {
        let mut t = self.text();
        for w in o.phrase.split(' ') {
            t = t.replace(&format!(" {w} "), " <w> ");
        }
        println!("----- {case} -----\n{t}\n-----");
    }
}

fn strip(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            match it.peek() {
                Some('[') => {
                    it.next();
                    while let Some(&d) = it.peek() {
                        it.next();
                        if ('@'..='~').contains(&d) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    while let Some(d) = it.next() {
                        if d == '\u{7}' {
                            break;
                        }
                    }
                }
                _ => {
                    it.next();
                }
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

/// Whether `s` holds a colour (SGR) sequence: ESC [ params m.
fn sgr(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == 0x1b && b[i + 1] == b'[' {
            let mut j = i + 2;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b';' || b[j] == b'?') {
                j += 1;
            }
            if j < b.len() && b[j] == b'm' {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

/// A `--json` asking run's stdout: the `owner_ask` event, then exactly one
/// result document, nothing else.
fn event_then_result(stdout: &str) -> (serde_json::Value, serde_json::Value) {
    let docs: Vec<serde_json::Value> =
        serde_json::Deserializer::from_str(stdout).into_iter().collect::<Result<_, _>>().expect("JSON on stdout");
    assert_eq!(docs.len(), 2, "an event and one result: {stdout}");
    assert_eq!(docs[0]["event"], "owner_ask", "{stdout}");
    assert!(docs[1].get("event").is_none(), "{stdout}");
    (docs[0].clone(), docs[1].clone())
}

fn asks(v: serde_json::Value) -> serde_json::Value {
    v
}

#[test]
fn t1_the_number_is_shown_and_an_accept_publishes() {
    let o = owner("t1");
    let s = o.script(asks(serde_json::json!([[{"at_poll": 4, "kind": "seen"}, {"at_poll": 8, "kind": "accepted"}]])));
    let mut t = Term::start(&o, &s, &KC, 100, &[]);
    assert!(t.wait_for("Choose", 20), "{}", t.text());
    let n = o.number();
    assert_eq!(n.len(), 2);
    assert!(t.wait_for(&format!("Asking Pixel. Choose {n} on your phone. Esc for other ways."), 5), "{}", t.text());
    assert!(t.wait_for(&format!("Pixel is showing it. Choose {n} on your phone. Esc for other ways."), 5), "{}", t.text());
    assert!(t.wait_for("Accepted on Pixel.", 5), "{}", t.text());
    assert_eq!(t.exit(20), Some(0), "{}", t.text());
    t.show("T1 accepted", &o);
    let calls = o.calls();
    assert_eq!(calls.last().map(String::as_str), Some("published"), "{calls:?}");
    assert!(!t.text().contains("recovery phrase"), "no other way was asked for");
}

#[test]
fn t2_esc_withdraws_and_opens_the_picker() {
    let o = owner("t2");
    let s = o.script(asks(serde_json::json!([[{"at_poll": 1, "kind": "waiting"}]])));
    let mut t = Term::start(&o, &s, &KC, 100, &[]);
    assert!(t.wait_for("Esc for other ways.", 20), "{}", t.text());
    std::thread::sleep(Duration::from_millis(400));
    t.send("\x1b");
    assert!(t.wait_for("Withdrawn. Nothing was signed.", 5), "{}", t.text());
    assert!(t.wait_for("Recovery phrase", 5), "{}", t.text());
    let text = t.text();
    let after = &text[text.find("Withdrawn.").unwrap()..];
    let phone = after.find("Ask my phone").expect("the phone row");
    assert!(phone < after.find("Recovery phrase").unwrap(), "the phone row is first: {after}");
    t.show("T2 Esc, then the picker", &o);
    std::thread::sleep(Duration::from_millis(200));
    t.send("\x1b");
    assert!(t.wait_for("Cancelled. Nothing was signed.", 5), "{}", t.text());
    assert_eq!(t.exit(10), Some(4));
    assert!(o.calls().contains(&"withdraw".to_string()), "{:?}", o.calls());
}

#[test]
fn t3_a_decline_is_final() {
    for (reason, words) in [
        ("declined", "Declined on Pixel. Nothing was signed."),
        ("wrong_number", "The number chosen on Pixel didn't match. Nothing was signed."),
    ] {
        let o = owner(&format!("t3-{reason}"));
        let s = o.script(asks(serde_json::json!([[{"at_poll": 4, "kind": "declined", "reason": reason}]])));
        let mut t = Term::start(&o, &s, &KC, 100, &[]);
        assert!(t.wait_for(words, 20), "{}", t.text());
        assert_eq!(t.exit(10), Some(4), "{}", t.text());
        t.show(&format!("T3 {reason}"), &o);
        let text = t.text();
        assert!(!text.contains("Recovery phrase") && !text.contains("recovery phrase"), "a way after a decline: {text}");
        assert!(!o.calls().contains(&"published".to_string()));
    }
}

#[test]
fn t4_expiry_then_the_phrase_signs() {
    let o = owner("t4");
    let s = o.script(asks(serde_json::json!([[{"at_poll": 1, "kind": "waiting", "offline": ["Pixel"]}, {"at_poll": 6, "kind": "expired"}]])));
    let mut t = Term::start(&o, &s, &KC, 100, &[]);
    assert!(t.wait_for("Pixel is offline. It sees this when it is back, until ", 20), "{}", t.text());
    assert!(t.wait_for("Pixel didn't answer within 10 minutes. Nothing was signed.", 10), "{}", t.text());
    assert!(t.wait_for("Recovery phrase", 5), "{}", t.text());
    std::thread::sleep(Duration::from_millis(200));
    t.send("2");
    assert!(t.wait_for("Enter 12-word recovery phrase:", 5), "{}", t.text());
    let phrase = o.phrase.clone();
    t.send(&format!("{phrase}\r"));
    assert_eq!(t.exit(20), Some(0), "{}", t.text());
    t.show("T4 expired, then the phrase", &o);
    assert!(!t.raw().contains(&phrase), "the phrase was echoed");
}

#[test]
fn t5_json_prints_one_document_when_the_ask_closes() {
    let o = owner("t5");
    let mut args = KC.to_vec();
    args.push("--json");
    for (events, code, ok) in [
        (serde_json::json!([[{"at_poll": 3, "kind": "seen"}, {"at_poll": 6, "kind": "accepted"}]]), 0, true),
        (serde_json::json!([[{"at_poll": 3, "kind": "declined", "reason": "declined"}]]), 4, false),
        (serde_json::json!([[{"at_poll": 3, "kind": "expired"}]]), 6, false),
    ] {
        let s = o.script(events);
        let out = o.command(&args, &s).stdin(Stdio::null()).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        println!("----- T5 --json, exit {:?} -----\n{stdout}-----", out.status.code());
        assert_eq!(out.status.code(), Some(code), "{stdout} {}", String::from_utf8_lossy(&out.stderr));
        let (event, result) = event_then_result(&stdout);
        assert_eq!(result["ok"].as_bool(), Some(ok), "{stdout}");
        // The run's own ask, announced before it waited: the number the
        // desktop shows comes from here, never from a file.
        assert_eq!(format!("{:02}", event["number"].as_u64().unwrap()), o.number(), "{stdout}");
        assert_eq!(event["ask_id"].as_str().unwrap().len(), 64);
        assert!(!stdout.contains('\r'));
    }
}

#[test]
fn t6_a_pipe_sends_no_ask_and_prints_one_line() {
    let o = owner("t6");
    let s = o.script(asks(serde_json::json!([[{"at_poll": 1, "kind": "accepted"}]])));
    let out = o.command(&KC, &s).stdin(Stdio::null()).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!("----- T6 piped -----\n{stderr}-----");
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(o.calls().is_empty(), "an ask was sent from a pipe: {:?}", o.calls());
    let line = "This needs your approval, and nobody is at this terminal to ask your phone. Run it in a terminal:  tunlion join-key create --group ci --expires 1d";
    assert_eq!(stderr.matches(line).count(), 1, "{stderr}");
    assert!(!stderr.contains('\u{1b}') && !stderr.contains('\r'), "{stderr:?}");
}

#[test]
fn t7_json_cancelled_by_its_parent_withdraws_the_ask() {
    let o = owner("t7");
    let mut args = KC.to_vec();
    args.push("--json");
    for how in ["stdin", "sigterm", "sigint"] {
        let s = o.script(serde_json::json!([[{"at_poll": 1, "kind": "waiting"}]]));
        let mut child = o.command(&args, &s).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        while o.calls().is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!o.calls().is_empty(), "{how}: no ask started");
        std::thread::sleep(Duration::from_millis(300));
        match how {
            "stdin" => drop(child.stdin.take()),
            "sigterm" => {
                Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
            }
            _ => {
                Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap();
            }
        }
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        println!("----- T7 {how}: exit {:?} -----\n{stdout}-----", out.status.code());
        assert!(o.calls().contains(&"withdraw".to_string()), "{how}: not withdrawn: {:?}", o.calls());
        assert!(matches!(out.status.code(), Some(130) | Some(143)), "{how}: {:?}", out.status);
        let (_, result) = event_then_result(&stdout);
        assert_eq!(result["ok"].as_bool(), Some(false), "{how}: {stdout}");
    }
}

#[test]
fn t8_a_served_session_never_asks_the_phone() {
    let o = owner("t8");
    let s = o.script(serde_json::json!([[{"at_poll": 1, "kind": "accepted"}]]));
    let mut args = KC.to_vec();
    args.push("--json");
    // A served session: the server's record (served_procs::ROOTS_DIR) lists
    // this test as a session root, so every tunlion it starts is inside it.
    // (Windows reads no table: the marker naming the server is the answer.)
    #[cfg(unix)]
    let root = {
        let me = std::process::id() as i32;
        // SAFETY: getpgid(2)/getsid(2) only read the process table.
        let (pgid, sid) = unsafe { (libc::getpgid(0), libc::getsid(0)) };
        let start = filament_peerloop::served_procs::start_time(me).expect("start time");
        format!("root {me} {pgid} {sid} {start}\n")
    };
    #[cfg(not(unix))]
    let root = String::new();
    std::fs::create_dir_all(o.cfg().join("served")).unwrap();
    std::fs::write(o.cfg().join("served").join("1"), format!("daemon 1 -1 -1\n{root}")).unwrap();
    let out = o.command(&args, &s).env("TUNLION_REMOTE_SESSION", "1").stdin(Stdio::null()).output().unwrap();
    assert_ne!(out.status.code(), Some(0));
    assert!(o.calls().is_empty(), "a served session asked the phone: {:?}", o.calls());
    // At a terminal too: `join-key create` refuses a served session before any
    // prompt (#1112), so the phone is never reached.
    let mut t = Term::start(&o, &s, &KC, 100, &[("TUNLION_REMOTE_SESSION", "1")]);
    assert!(t.wait_for("never from a remote session", 20), "{}", t.text());
    let _ = t.exit(10);
    assert!(o.calls().is_empty(), "a served session asked the phone: {:?}", o.calls());
    assert!(!t.text().contains("Ask my phone"));
}

#[test]
fn t9_no_color_and_a_narrow_terminal() {
    let o = owner("t9");
    let s = o.script(serde_json::json!([[{"at_poll": 1, "kind": "seen"}]]));
    let mut t = Term::start(&o, &s, &KC, 60, &[("NO_COLOR", "1")]);
    assert!(t.wait_for("is showing it.", 20), "{}", t.text());
    std::thread::sleep(Duration::from_millis(400));
    t.send("\x03");
    assert!(t.wait_for("Withdrawn. Nothing was signed.", 5), "{}", t.text());
    assert_eq!(t.exit(10), Some(130));
    t.show("T9 NO_COLOR at 60 columns, then Ctrl-C", &o);
    assert!(!sgr(&t.raw()), "colour codes under NO_COLOR");
    assert!(o.calls().contains(&"withdraw".to_string()));
}

#[test]
fn t10_sigterm_at_the_terminal_withdraws_the_ask() {
    let o = owner("t10");
    let s = o.script(serde_json::json!([[{"at_poll": 1, "kind": "seen"}]]));
    let mut t = Term::start(&o, &s, &KC, 100, &[]);
    assert!(t.wait_for("is showing it.", 20), "{}", t.text());
    let pid = t.child.process_id().expect("pid");
    Command::new("kill").args(["-TERM", &pid.to_string()]).status().unwrap();
    assert!(t.wait_for("Withdrawn. Nothing was signed.", 5), "{}", t.text());
    assert_eq!(t.exit(10), Some(143), "{}", t.text());
    t.show("T10 SIGTERM at the terminal", &o);
    assert!(o.calls().contains(&"withdraw".to_string()), "{:?}", o.calls());
}

#[test]
fn t11_pending_confirm_json_takes_the_owner_unlock() {
    let o = owner("t11");
    let quiet = o.script(serde_json::json!([]));
    // Queued with `--yes`: an owner action run as `--json` alone takes the
    // owner unlock where one is reachable (the phone here), as freeze,
    // remove and rename do (the window's owner actions, a967744d4); `--yes`
    // with no proof named is the queue, which is what this case needs first.
    let out = o.command(&["grant", "@all", "folders", "--on", "all", "--yes", "--json"], &quiet).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(17), "queued: {}", String::from_utf8_lossy(&out.stdout));
    assert!(o.calls().is_empty(), "queueing asked the phone: {:?}", o.calls());
    let list = |o: &Owner| -> serde_json::Value {
        let out = o.command(&["pending", "--json"], &quiet).stdin(Stdio::null()).output().unwrap();
        serde_json::from_slice(&out.stdout).expect("pending --json")
    };
    let name = list(&o)["items"][0]["name"].as_str().expect("the queued change's name").to_string();

    let s = o.script(serde_json::json!([[{"at_poll": 3, "kind": "seen"}, {"at_poll": 6, "kind": "accepted"}]]));
    let out = o.command(&["pending", "confirm", &name, "--json"], &s).stdin(Stdio::null()).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("----- T11 pending confirm --json, exit {:?} -----\n{stdout}-----", out.status.code());
    assert_eq!(out.status.code(), Some(0), "{stdout} {}", String::from_utf8_lossy(&out.stderr));
    let (event, result) = event_then_result(&stdout);
    assert_eq!(format!("{:02}", event["number"].as_u64().unwrap()), o.number(), "{stdout}");
    assert_eq!(result["ok"].as_bool(), Some(true), "{stdout}");
    assert_eq!(result["items_confirmed"].as_u64(), Some(1), "{stdout}");
    assert_eq!(o.calls().last().map(String::as_str), Some("published"), "{:?}", o.calls());
    assert_eq!(list(&o)["count"].as_u64(), Some(0), "the confirmed change is still queued");
}
