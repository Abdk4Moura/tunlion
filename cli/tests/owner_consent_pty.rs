//! An owner signature needs a person's consent (`cli/src/consent.rs`), and no
//! owner action is taken from a remote session. Driven through a real
//! terminal and through pipes, against an owner store made offline with a
//! rank-1 owner key file (the Linux primary):
//!
//!   cargo test --test owner_consent_pty -- --nocapture
//!
//!   C1  at a terminal, the owner key's own question: yes signs, no signs
//!       nothing
//!   C2  `--primary-device` at a terminal signs with no question
//!   C3  the recovery phrase piped to `--phrase-file -` signs without a
//!       terminal
//!   C4  without a terminal and without a proof, nothing is signed
//!   R1  a served exec (pipes, the serving daemon's marker): every owner
//!       action is refused in one sentence, also with `--yes`,
//!       `--primary-device` and the phrase
//!   R2  a served shell or web shell (a terminal, the marker): refused the
//!       same, before any question
//!   R3  a process in a served tree that dropped the marker (`env -u`) is
//!       refused (Linux: the process table)
//!   R4  a marker naming another daemon (a CI lease's exec around a test with
//!       a config directory of its own) is not this config's remote session
#![cfg(unix)]

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_tunlion");
const REFUSAL: &str = "Owner actions are not taken from a remote session; approve on one of your devices.";
/// An owner action every case runs: a join key, signed by the owner.
const KC: [&str; 6] = ["join-key", "create", "--group", "ci", "--expires", "1d"];

struct Owner {
    dir: PathBuf,
    phrase: String,
}

fn owner(tag: &str) -> Owner {
    let dir = std::env::temp_dir().join(format!("tl-consent-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    let phrase_file = dir.join("phrase");
    let o = Owner { dir, phrase: String::new() };
    let out = o
        .command(&["setup", "--name", "ct-laptop", "--posture", "files", "--primary-device", "--phrase-out", phrase_file.to_str().unwrap(), "--yes", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "setup: {}", String::from_utf8_lossy(&out.stderr));
    let phrase = std::fs::read_to_string(&phrase_file).unwrap().split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(phrase.split(' ').count(), 12);
    Owner { phrase, ..o }
}

impl Owner {
    fn cfg(&self) -> PathBuf {
        self.dir.join("cfg")
    }
    /// tunlion with this owner's config, no served-session marker of the
    /// caller's (a test run inside a CI exec carries one).
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("HOME", self.dir.join("home"))
            .env("TUNLION_CONFIG_DIR", self.cfg())
            .env_remove("TUNLION_REMOTE_SESSION");
        c
    }
    /// The join keys this store holds, as `join-keys --json` shows them.
    fn keys(&self) -> usize {
        let out = self.command(&["join-keys", "--json"]).stdin(Stdio::null()).output().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        v["keys"].as_array().map(Vec::len).unwrap_or(0)
    }
    /// Record a server of this config directory, as a serving daemon does
    /// (`served_procs::ROOTS_DIR`), with `roots` (`root pid pgid sid start`
    /// lines). Returns the marker its served children carry.
    fn record_server(&self, pid: i32, roots: &str) -> String {
        let dir = self.cfg().join("served");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(pid.to_string()), format!("daemon {pid} -1 -1\n{roots}")).unwrap();
        pid.to_string()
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
    fn start(o: &Owner, args: &[&str], env: &[(&str, &str)]) -> Term {
        let pair = native_pty_system().openpty(PtySize { rows: 30, cols: 120, pixel_width: 0, pixel_height: 0 }).unwrap();
        let mut cmd = CommandBuilder::new(BIN);
        cmd.args(args);
        cmd.env("HOME", o.dir.join("home"));
        cmd.env("TUNLION_CONFIG_DIR", o.cfg());
        cmd.env("TERM", "xterm-256color");
        cmd.env("NO_COLOR", "1");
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
    fn text(&self) -> String {
        strip(&String::from_utf8_lossy(&self.out.lock().unwrap()))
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
}

fn strip(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                while let Some(&d) = it.peek() {
                    it.next();
                    if d.is_ascii_alphabetic() || d == '~' {
                        break;
                    }
                }
            } else {
                it.next();
            }
            continue;
        }
        if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn piped(o: &Owner, args: &[&str], env: &[(&str, &str)], stdin: Option<&str>) -> (Option<i32>, String) {
    let mut c = o.command(args);
    for (k, v) in env {
        c.env(k, v);
    }
    let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut w = child.stdin.take().unwrap();
    if let Some(s) = stdin {
        w.write_all(s.as_bytes()).unwrap();
    }
    drop(w);
    let out = child.wait_with_output().unwrap();
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn with(args: &[&str], more: &[&'static str]) -> Vec<String> {
    args.iter().chain(more.iter()).map(|s| s.to_string()).collect()
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

#[test]
fn c1_the_owner_keys_question_at_a_terminal_is_the_consent() {
    let o = owner("c1");
    let mut t = Term::start(&o, &KC, &[]);
    assert!(t.wait_for("Sign with this device's owner key?", 20), "{}", t.text());
    t.send("n\r");
    let _ = t.exit(20);
    println!("----- C1 no -----\n{}\n-----", t.text());
    assert_eq!(o.keys(), 0, "a no signed a join key");
    let mut t = Term::start(&o, &KC, &[]);
    assert!(t.wait_for("Sign with this device's owner key?", 20), "{}", t.text());
    t.send("y\r");
    assert_eq!(t.exit(20), Some(0), "{}", t.text());
    println!("----- C1 yes -----\n{}\n-----", t.text());
    assert_eq!(o.keys(), 1, "a yes signed nothing");
}

#[test]
fn c2_the_primary_device_flag_at_a_terminal_signs_without_a_question() {
    let o = owner("c2");
    let args = with(&KC, &["--primary-device"]);
    let mut t = Term::start(&o, &strs(&args), &[]);
    assert_eq!(t.exit(20), Some(0), "{}", t.text());
    assert!(!t.text().contains("Sign with this device's owner key?"), "{}", t.text());
    assert_eq!(o.keys(), 1);
}

#[test]
fn c3_the_phrase_on_stdin_signs_without_a_terminal() {
    let o = owner("c3");
    let args = with(&KC, &["--phrase-file", "-", "--json"]);
    let (rc, out) = piped(&o, &strs(&args), &[], Some(&o.phrase));
    assert_eq!(rc, Some(0), "{out}");
    assert_eq!(o.keys(), 1);
}

#[test]
fn c4_without_a_terminal_or_a_proof_nothing_is_signed() {
    let o = owner("c4");
    let args = with(&KC, &["--json"]);
    let (rc, out) = piped(&o, &strs(&args), &[], None);
    assert_ne!(rc, Some(0), "{out}");
    assert_eq!(o.keys(), 0);
}

/// Every owner action the case runs, refused in the one sentence.
fn assert_refused(case: &str, rc: Option<i32>, out: &str) {
    println!("----- {case}: exit {rc:?} -----\n{out}\n-----");
    assert_eq!(rc, Some(4), "{case}: {out}");
    assert!(out.contains(REFUSAL), "{case}: {out}");
}

#[test]
fn r1_a_served_exec_is_refused_whatever_the_flags_or_the_phrase() {
    let o = owner("r1");
    let marker = o.record_server(std::process::id() as i32, "");
    let env = [("TUNLION_REMOTE_SESSION", marker.as_str())];
    for (case, args, stdin) in [
        ("freeze --yes", vec!["freeze", "nosuch", "--yes"], None),
        ("freeze --json", vec!["freeze", "nosuch", "--json"], None),
        ("remove --primary-device --yes", vec!["remove", "nosuch", "--primary-device", "--yes"], None),
        ("freeze with the phrase", vec!["freeze", "nosuch", "--phrase-file", "-", "--yes"], Some(o.phrase.as_str())),
        ("devices rename of this device", vec!["devices", "rename", "ct-laptop", "other"], None),
        ("pending confirm --yes with the phrase", vec!["pending", "confirm", "--yes", "--phrase-file", "-"], Some(o.phrase.as_str())),
        ("setup", vec!["setup", "--name", "x", "--yes", "--json"], None),
    ] {
        let (rc, out) = piped(&o, &args, &env, stdin);
        assert_refused(case, rc, &out);
    }
    // The ceremony's own door refuses too: a join key signed with the phrase.
    let args = with(&KC, &["--phrase-file", "-", "--json"]);
    let (rc, out) = piped(&o, &strs(&args), &env, Some(&o.phrase));
    println!("----- join-key with the phrase: exit {rc:?} -----\n{out}\n-----");
    assert_eq!(rc, Some(4), "{out}");
    assert_eq!(o.keys(), 0, "a served exec made a join key");
}

#[test]
fn r2_a_served_shell_or_web_shell_is_refused_before_any_question() {
    let o = owner("r2");
    let marker = o.record_server(std::process::id() as i32, "");
    for args in [vec!["freeze", "nosuch"], vec!["freeze", "nosuch", "--primary-device"], vec!["devices", "rename", "ct-laptop", "other"]] {
        let mut t = Term::start(&o, &args, &[("TUNLION_REMOTE_SESSION", marker.as_str())]);
        let rc = t.exit(20);
        let text = t.text();
        println!("----- R2 {args:?}: exit {rc:?} -----\n{text}\n-----");
        assert_eq!(rc, Some(4), "{text}");
        assert!(text.contains(REFUSAL), "{text}");
        assert!(!text.contains("[y/N]") && !text.contains("[Y/n]") && !text.contains("recovery phrase:"), "asked before refusing: {text}");
    }
    let mut t = Term::start(&o, &KC, &[("TUNLION_REMOTE_SESSION", marker.as_str())]);
    let _ = t.exit(20);
    assert!(!t.text().contains("Sign with this device's owner key?"), "{}", t.text());
    assert_eq!(o.keys(), 0);
}

/// Linux reads the process table: a CLI in a served tree that dropped the
/// marker is still in the session.
#[cfg(target_os = "linux")]
#[test]
fn r3_dropping_the_marker_does_not_leave_the_served_session() {
    use std::os::unix::process::CommandExt;
    let o = owner("r3");
    // The served session's root: a shell in a session of its own that waits
    // for a line, then runs the owner action with the marker removed.
    let mut root = Command::new("/bin/sh");
    root.args(["-c", &format!("read go; exec env -u TUNLION_REMOTE_SESSION {BIN} freeze nosuch --yes")])
        .env("HOME", o.dir.join("home"))
        .env("TUNLION_CONFIG_DIR", o.cfg())
        .env_remove("TUNLION_REMOTE_SESSION")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setsid(2) between fork and exec is async-signal-safe.
    unsafe {
        root.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut root = root.spawn().unwrap();
    let pid = root.id() as i32;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let (_, pgrp, session, start) = filament_peerloop::served_procs::parse_stat(&stat).unwrap();
    // A server that is not this test (its pid is the test's parent), so the
    // test's own group and session are not the one recorded.
    o.record_server(std::os::unix::process::parent_id() as i32, &format!("root {pid} {pgrp} {session} {start}\n"));
    root.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let out = root.wait_with_output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_refused("R3 env -u in a served tree", out.status.code(), &text);
}

#[test]
fn r4_another_daemons_marker_is_not_this_configs_remote_session() {
    let o = owner("r4");
    let _ = o.record_server(std::process::id() as i32, "");
    let (rc, out) = piped(&o, &["freeze", "nosuch", "--yes"], &[("TUNLION_REMOTE_SESSION", "1")], None);
    println!("----- R4: exit {rc:?} -----\n{out}\n-----");
    assert!(!out.contains(REFUSAL), "{out}");
    let args = with(&KC, &["--phrase-file", "-", "--json"]);
    let (rc, out) = piped(&o, &strs(&args), &[("TUNLION_REMOTE_SESSION", "1")], Some(&o.phrase));
    assert_eq!(rc, Some(0), "{out}");
    assert_eq!(o.keys(), 1);
    let _ = std::fs::remove_dir_all(Path::new(&o.dir));
}
