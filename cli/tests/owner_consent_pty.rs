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
//!   R1  a served exec (pipes, a recorded session root, the server's
//!       marker): every owner action is refused in one sentence, also with
//!       `--yes`, `--primary-device` and the phrase
//!   R2  a served shell or web shell (a terminal, a recorded root, the
//!       marker): refused the same, before any question
//!   R3  a process in a served tree that dropped the marker (`env -u`) is
//!       refused
//!   R4  the marker alone counts for nothing where the process table is
//!       read: a tmux or nohup app started in a session and used later at
//!       the device's own keyboard, after that session ended, is not
//!       refused; nor is a marker naming another server (a CI lease's exec
//!       around a test with a config directory of its own)
//!   R5  a plain run writes no served record of its own
#![cfg(unix)]

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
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

/// What the pty's reader thread has read, and whether the pty has closed.
#[derive(Default)]
struct Seen {
    bytes: Vec<u8>,
    closed: bool,
}

/// tunlion in a pty, its whole output kept. The reader thread signals `out`'s
/// condvar on every read and when the pty closes, so a wait is on that event.
struct Term {
    writer: Box<dyn Write + Send>,
    out: Arc<(Mutex<Seen>, Condvar)>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    _master: Box<dyn portable_pty::MasterPty + Send>,
}

impl Term {
    fn start(o: &Owner, args: &[&str], env: &[(&str, &str)]) -> Term {
        Term::spawn(o, CommandBuilder::new(BIN), args, env)
    }
    fn spawn(o: &Owner, mut cmd: CommandBuilder, args: &[&str], env: &[(&str, &str)]) -> Term {
        let pair = native_pty_system().openpty(PtySize { rows: 30, cols: 120, pixel_width: 0, pixel_height: 0 }).unwrap();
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
        let out = Arc::new((Mutex::new(Seen::default()), Condvar::new()));
        let mut reader = pair.master.try_clone_reader().unwrap();
        let sink = Arc::clone(&out);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.0.lock().unwrap().bytes.extend_from_slice(&buf[..n]);
                sink.1.notify_all();
            }
            sink.0.lock().unwrap().closed = true;
            sink.1.notify_all();
        });
        let writer = pair.master.take_writer().unwrap();
        Term { writer, out, child, _master: pair.master }
    }
    /// `/bin/sh -c script` in a pty, with this owner's config.
    fn start_sh(o: &Owner, script: &str, env: &[(&str, &str)]) -> Term {
        Term::spawn(o, CommandBuilder::new("/bin/sh"), &["-c", script], env)
    }
    fn text(&self) -> String {
        strip(&String::from_utf8_lossy(&self.out.0.lock().unwrap().bytes))
    }
    /// Wait, up to `secs`, until `ready` holds of what was read so far.
    fn wait_seen(&self, secs: u64, ready: impl Fn(&Seen) -> bool) -> bool {
        let until = Instant::now() + Duration::from_secs(secs);
        let (lock, cv) = &*self.out;
        let mut seen = lock.lock().unwrap();
        while !ready(&seen) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            seen = cv.wait_timeout(seen, left).unwrap().0;
        }
        true
    }
    fn wait_for(&self, needle: &str, secs: u64) -> bool {
        self.wait_seen(secs, |s| strip(&String::from_utf8_lossy(&s.bytes)).contains(needle))
    }
    fn send(&mut self, s: &str) {
        self.writer.write_all(s.as_bytes()).unwrap();
        self.writer.flush().unwrap();
    }
    /// The exit code, once the pty closed (so all its output was read), or
    /// `None` when it did not close within `secs` (the process is killed).
    fn exit(&mut self, secs: u64) -> Option<u32> {
        if self.wait_seen(secs, |s| s.closed) {
            return self.child.wait().ok().map(|st| st.exit_code());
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

/// A stand-in for the serving daemon: a live pid that is not this test (so
/// the test's own group and session are not the server's).
fn server_pid() -> i32 {
    std::os::unix::process::parent_id() as i32
}

/// `root pid pgid sid start` for a live process, as `record_root` writes it.
fn root_line(pid: i32) -> String {
    // SAFETY: getpgid(2)/getsid(2) only read the process table.
    let (pgid, sid) = unsafe { (libc::getpgid(pid), libc::getsid(pid)) };
    let start = filament_peerloop::served_procs::start_time(pid).expect("start time");
    format!("root {pid} {pgid} {sid} {start}\n")
}

/// The shell line a served session's root runs: wait for the record to be
/// written, then run tunlion with `args`, optionally dropping the marker.
fn root_script(args: &[&str], drop_marker: bool) -> String {
    let quoted: Vec<String> = args.iter().map(|a| format!("'{a}'")).collect();
    let env = if drop_marker { "env -u TUNLION_REMOTE_SESSION " } else { "" };
    format!("read go; exec {env}{BIN} {}", quoted.join(" "))
}

/// Run `args` as a served exec runs it: on pipes, in a session of its own
/// whose root the server recorded, carrying the server's marker unless
/// `drop_marker`. `stdin` follows the line that starts it.
fn served_exec(o: &Owner, args: &[&str], stdin: Option<&str>, drop_marker: bool) -> (Option<i32>, String) {
    use std::os::unix::process::CommandExt;
    let server = server_pid();
    let mut root = Command::new("/bin/sh");
    root.args(["-c", &root_script(args, drop_marker)])
        .env("HOME", o.dir.join("home"))
        .env("TUNLION_CONFIG_DIR", o.cfg())
        .env("TUNLION_REMOTE_SESSION", server.to_string())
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
    o.record_server(server, &root_line(root.id() as i32));
    let mut w = root.stdin.take().unwrap();
    w.write_all(b"go\n").unwrap();
    if let Some(s) = stdin {
        w.write_all(s.as_bytes()).unwrap();
    }
    drop(w);
    let out = root.wait_with_output().unwrap();
    o.record_server(server, "");
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// Start `args` as a served shell or the web shell runs it: in a pty (its
/// own session), the root recorded, the server's marker set.
fn served_term(o: &Owner, args: &[&str]) -> Term {
    let server = server_pid();
    let mut t = Term::start_sh(o, &root_script(args, false), &[("TUNLION_REMOTE_SESSION", &server.to_string())]);
    let pid = t.child.process_id().expect("pid") as i32;
    o.record_server(server, &root_line(pid));
    t.send("go\r");
    t
}

#[test]
fn r1_a_served_exec_is_refused_whatever_the_flags_or_the_phrase() {
    let o = owner("r1");
    for (case, args, stdin) in [
        ("freeze --yes", vec!["freeze", "nosuch", "--yes"], None),
        ("freeze --json", vec!["freeze", "nosuch", "--json"], None),
        ("remove --primary-device --yes", vec!["remove", "nosuch", "--primary-device", "--yes"], None),
        ("freeze with the phrase", vec!["freeze", "nosuch", "--phrase-file", "-", "--yes"], Some(o.phrase.as_str())),
        ("devices rename of this device", vec!["devices", "rename", "ct-laptop", "other"], None),
        ("pending confirm --yes with the phrase", vec!["pending", "confirm", "--yes", "--phrase-file", "-"], Some(o.phrase.as_str())),
        ("setup", vec!["setup", "--name", "x", "--yes", "--json"], None),
    ] {
        let (rc, out) = served_exec(&o, &args, stdin, false);
        assert_refused(case, rc, &out);
    }
    // The ceremony's own door refuses too: a join key signed with the phrase.
    let args = with(&KC, &["--phrase-file", "-", "--json"]);
    let (rc, out) = served_exec(&o, &strs(&args), Some(&o.phrase), false);
    println!("----- join-key with the phrase: exit {rc:?} -----\n{out}\n-----");
    assert_eq!(rc, Some(4), "{out}");
    assert_eq!(o.keys(), 0, "a served exec made a join key");
}

#[test]
fn r2_a_served_shell_or_web_shell_is_refused_before_any_question() {
    let o = owner("r2");
    for args in [vec!["freeze", "nosuch"], vec!["freeze", "nosuch", "--primary-device"], vec!["devices", "rename", "ct-laptop", "other"]] {
        let mut t = served_term(&o, &args);
        let rc = t.exit(20);
        let text = t.text();
        println!("----- R2 {args:?}: exit {rc:?} -----\n{text}\n-----");
        assert_eq!(rc, Some(4), "{text}");
        assert!(text.contains(REFUSAL), "{text}");
        assert!(!text.contains("[y/N]") && !text.contains("[Y/n]") && !text.contains("recovery phrase:"), "asked before refusing: {text}");
    }
    let mut t = served_term(&o, &KC);
    let _ = t.exit(20);
    assert!(!t.text().contains("Sign with this device's owner key?"), "{}", t.text());
    assert_eq!(o.keys(), 0);
}

#[test]
fn r3_dropping_the_marker_does_not_leave_the_served_session() {
    let o = owner("r3");
    let (rc, out) = served_exec(&o, &["freeze", "nosuch", "--yes"], None, true);
    assert_refused("R3 env -u in a served tree", rc, &out);
}

/// A live process in a session of its own: another served session's root.
fn other_session() -> std::process::Child {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new("sleep");
    c.arg("30");
    // SAFETY: setsid(2) between fork and exec is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    c.spawn().unwrap()
}

/// The lockout this must never be: the owner started tmux (or `nohup` an
/// app) inside a served shell; that session ended; he now uses it at the
/// device's own keyboard. It carries the live server's marker, and is in no
/// live recorded tree.
#[test]
fn r4_a_marker_outside_every_live_session_is_not_refused() {
    let o = owner("r4");
    let server = server_pid();
    let marker = server.to_string();
    // The session ended: the server's record lists no root.
    o.record_server(server, "");
    let mut t = Term::start(&o, &KC, &[("TUNLION_REMOTE_SESSION", marker.as_str())]);
    assert!(t.wait_for("Sign with this device's owner key?", 20), "refused at the keyboard after the session ended: {}", t.text());
    t.send("y\r");
    assert_eq!(t.exit(20), Some(0), "{}", t.text());
    assert_eq!(o.keys(), 1);
    // Another session still served (a live recorded root that is not this
    // process's) changes nothing for it.
    let mut other = other_session();
    o.record_server(server, &root_line(other.id() as i32));
    let (rc, out) = piped(&o, &["freeze", "nosuch", "--yes"], &[("TUNLION_REMOTE_SESSION", marker.as_str())], None);
    let _ = other.kill();
    let _ = other.wait();
    println!("----- R4 outside a live tree: exit {rc:?} -----\n{out}\n-----");
    assert!(!out.contains(REFUSAL), "{out}");
    // A marker naming another server is not this config's either.
    let args = with(&KC, &["--phrase-file", "-", "--json"]);
    let (rc, out) = piped(&o, &strs(&args), &[("TUNLION_REMOTE_SESSION", "1")], Some(&o.phrase));
    assert_eq!(rc, Some(0), "{out}");
    assert_eq!(o.keys(), 2);
}

/// Reading the rule writes nothing: only a server handing out its marker
/// records itself.
#[test]
fn r5_a_plain_run_writes_no_served_record() {
    let o = owner("r5");
    let mut other = other_session();
    o.record_server(server_pid(), &root_line(other.id() as i32));
    let (_, out) = piped(&o, &["freeze", "nosuch", "--yes"], &[], None);
    let _ = other.kill();
    let _ = other.wait();
    let names: Vec<String> = std::fs::read_dir(o.cfg().join("served")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    assert_eq!(names, vec![server_pid().to_string()], "{out}");
    let _ = std::fs::remove_dir_all(Path::new(&o.dir));
}
