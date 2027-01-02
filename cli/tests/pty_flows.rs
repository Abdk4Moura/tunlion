//! Interactive flows driven through a real terminal.
//!
//! Everything else we test drives tunlion as a program: arguments in, exit
//! code and bytes out. That cannot see the class of bug the owner keeps hitting
//! on Windows, because those bugs are about what the *terminal* is left looking
//! like after tunlion has finished with it. #197 was the example that started
//! this layer: a report that after Ctrl-C out of the picker, PowerShell drew its
//! prompt twice.
//!
//! So these tests open a pty, start a real shell inside it, run tunlion from
//! that shell the way a person does, and then read what the terminal shows.
//! portable-pty gives the same interface on ConPTY, so the identical test runs
//! on Windows in CI, which is the only reason this layer is worth building.
//!
//! The two picker cells run in the default suite on every OS. They used to be
//! ignored while #197 was open, but the Windows evidence does not show a double
//! prompt. Five Windows runs failed a picker cell (2026-12-08, 12-09, 12-13,
//! 12-18, 12-28), and every one counted 0 prompts, never 2: ConPTY had sent
//! the prompt "PMARKQ7> " without its trailing blank, and the old needle
//! required the blank (see PROMPT). With the needle fixed, five dispatches of
//! the pty flows job on Windows passed both cells, 1 prompt each.
//!
//!   cargo test --test pty_flows out_of_the_picker -- --nocapture
//!
//! Read the two cells together. They differ in one thing only: Esc leaves the
//! picker through the same teardown as Ctrl-C but sends no console signal. So
//! if BOTH double, the fault is our teardown and the fix belongs in the raw
//! mode guard. If ONLY Ctrl-C doubles, Windows is delivering the interrupt
//! twice, once as a key event to the raw-mode reader and once as a CTRL_C_EVENT
//! to the console group, and the fix belongs in signal handling. Those are
//! different repairs, and running one cell alone cannot tell them apart.

// portable-pty is already a normal dependency (src/l2.rs uses it for `shell`),
// and integration tests link the crate's [dependencies] as well as its
// dev-dependencies, so there is nothing to add. Adding it as a dev-dependency
// at a different 0.x range is what produced E0464 "multiple candidates for
// rlib dependency portable_pty": 0.8 and 0.9 are separate compatibility
// ranges, so cargo built both and rustc refused to choose.
//
// No `PtySystem` import: openpty is called on a trait object, whose methods
// resolve through the vtable, so importing the trait would be an unused import
// and the warning ratchet would reject it. src/l2.rs does the same.
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The prompt every shell here is given, and the only string any cell waits
/// for or counts. Deliberately not a shell metacharacter and not a word
/// tunlion prints, so nothing else can appear and change the count. It ends in a visible glyph on purpose. ConPTY does not pass
/// the shell's writes through: it renders the console screen buffer and sends
/// the cells that changed, and a blank cell at the end of a row is sent as an
/// erase or a cursor move, not as a space. With a prompt of "PMARKQ7> " the
/// space reached the pty on some frames and not on others, so a needle that
/// included it counted 0 prompts on a screen that showed exactly one. That was
/// every Windows red in the picker cells (Ctrl-C on 2026-12-08, 12-09, 12-28;
/// Esc on 12-08, 12-13, 12-18): the tail always read "PMARKQ7>" with no space.
const PROMPT: &str = "PMARKQ7>";

// The guard: a prompt that ends in whitespace is a prompt ConPTY may not send.
const _: () = assert!(!PROMPT.as_bytes()[PROMPT.len() - 1].is_ascii_whitespace());

/// How many prompts a stretch of terminal output drew. Every count of prompts
/// goes through here, so what counts as "a prompt on screen" is decided once.
fn prompts_in(output: &str) -> usize {
    output.matches(PROMPT).count()
}

struct Term {
    writer: Box<dyn Write + Send>,
    out: Arc<Mutex<Vec<u8>>>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    _master: Box<dyn portable_pty::MasterPty + Send>,
}

impl Term {
    /// A shell in a pty, with a prompt we can count.
    fn shell(cfg_dir: &std::path::Path) -> Term {
        let pty = native_pty_system();
        let pair = pty
            .openpty(PtySize { rows: 30, cols: 100, pixel_width: 0, pixel_height: 0 })
            .expect("openpty");

        let mut cmd = if cfg!(windows) {
            let mut c = CommandBuilder::new("pwsh");
            c.arg("-NoLogo");
            c.arg("-NoProfile");
            c.arg("-NoExit");
            // -NoExit keeps the session interactive after -Command runs, which
            // is what makes the prompt observable at all.
            c.arg("-Command");
            c.arg(format!("function prompt {{ '{PROMPT}' }}"));
            c
        } else {
            let mut c = CommandBuilder::new("bash");
            c.arg("--norc");
            c.arg("--noprofile");
            c.arg("-i");
            c.env("PS1", PROMPT);
            c
        };
        // Never touch a real store.
        cmd.env("TUNLION_CONFIG_DIR", cfg_dir);
        cmd.env("HOME", cfg_dir);
        cmd.env("USERPROFILE", cfg_dir);
        cmd.cwd(cfg_dir);

        let child = pair.slave.spawn_command(cmd).expect("spawn shell");
        drop(pair.slave);

        let out = Arc::new(Mutex::new(Vec::new()));
        let mut reader = pair.master.try_clone_reader().expect("reader");
        let sink = Arc::clone(&out);
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });

        let writer = pair.master.take_writer().expect("writer");
        Term { writer, out, child, _master: pair.master }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).to_string()
    }

    fn send(&mut self, s: &str) {
        self.writer.write_all(s.as_bytes()).expect("write");
        self.writer.flush().expect("flush");
    }

    fn resize(&mut self, cols: u16, rows: u16) {
        self._master
            .resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 })
            .expect("resize");
    }

    /// Wait for `needle`, returning false on timeout rather than panicking, so
    /// a caller can report what it did see. A bare unwrap here would turn "the
    /// picker never drew" into a stack trace that hides the actual screen.
    /// Wait for `needle` to appear in output produced AFTER byte offset `from`.
    /// Searching the whole buffer would match the prompt that was already on
    /// screen before the keypress and return instantly.
    fn wait_for_from(&self, from: usize, needle: &str, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            let t = self.text();
            if t.len() > from && t[from.min(t.len())..].contains(needle) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn wait_for(&self, needle: &str, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if self.text().contains(needle) {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// Let output settle: return once nothing new has arrived for `quiet_ms`.
    /// A fixed sleep would either race the second prompt or hide it.
    fn settle(&self, quiet_ms: u64, max_secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(max_secs);
        let mut last = self.out.lock().unwrap().len();
        let mut stable = Instant::now();
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
            let now = self.out.lock().unwrap().len();
            if now != last {
                last = now;
                stable = Instant::now();
            } else if stable.elapsed() >= Duration::from_millis(quiet_ms) {
                return;
            }
        }
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Drive `tunlion add --for` to the picker, then leave it with `leave_key`.
/// Returns how many prompts were drawn after the picker was dismissed.
fn prompts_after_leaving_picker(leave_key: &str, label: &str) -> usize {
    let dir = std::env::temp_dir().join(format!("filament-pty-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("cfg dir");
    let mut t = Term::shell(&dir);

    assert!(t.wait_for(PROMPT, 20), "shell never prompted:\n{}", t.text());

    let exe = env!("CARGO_BIN_EXE_tunlion");
    // The call operator is required on PowerShell. A line that STARTS with a
    // quoted string is parsed as a string expression, not a command, so
    //   "C:\...\tunlion.exe" add --for
    // fails with "Unexpected token 'add' in expression or statement" and the
    // program never runs. That, not any product bug, is why the Windows cell
    // reported "picker never drew" three runs in a row.
    let invoke = if cfg!(windows) { format!("& \"{exe}\" add --for\r") } else { format!("\"{exe}\" add --for\r") };
    t.send(&invoke);

    // The picker's own heading. If this never appears the test has not reached
    // the thing it claims to measure, and saying so beats asserting on a
    // prompt count from a screen that never happened.
    if !t.wait_for("WHO IS IT FOR", 30) {
        panic!("picker never drew for {label}; screen was:\n{}", t.text());
    }

    // Everything from here is what the interrupt produced.
    let before = t.text().len();
    t.send(leave_key);

    // Wait for the shell to come back BEFORE settling. The first version
    // settled on 1.2s of quiet and then counted, which returned ~1.25s after
    // the keypress with nothing on screen yet: tunlion had not finished
    // exiting, so every platform reported 0 prompts and the two cells could not
    // be told apart. A quiet terminal is not the same as a finished one.
    let returned = t.wait_for_from(before, PROMPT, 25);
    // Only now let a possible SECOND prompt land.
    t.settle(1500, 15);

    let full = t.text();
    let after = &full[before.min(full.len())..];
    let count = prompts_in(after);
    if !returned {
        eprintln!("--- {label}: shell never returned within 25s; screen tail:\n{}\n---", tail(after));
    }
    eprintln!("--- {label}: {count} prompt(s) after leaving the picker ---\n{}\n---", tail(after));
    // The escape-stripped tail cannot show how a prompt was rendered, which is
    // exactly what a miscount turns on, so show the last raw bytes as well.
    let mut raw_start = after.len().saturating_sub(400);
    while !after.is_char_boundary(raw_start) { raw_start += 1; }
    eprintln!("--- {label}: last raw bytes: {:?}", &after[raw_start..]);
    count
}

/// What ConPTY sends when a shell prints "PMARKQ7> " after a program exits:
/// the row's glyphs, then an erase for the rest of the row, with no space.
/// Built from the escape-stripped tails of the failing Windows runs, which
/// read "PMARKQ7>" followed directly by the next control sequence.
const CONPTY_ONE_PROMPT: &str = "\u{1b}[?25lError: cancelled\u{1b}[K\r\nPMARKQ7>\u{1b}[K\u{1b}[?25h";

#[test]
fn a_prompt_rendered_without_its_trailing_blank_still_counts_once() {
    assert_eq!(prompts_in(CONPTY_ONE_PROMPT), 1, "one prompt on screen must count as one");
    assert_eq!(prompts_in("PMARKQ7> \r\n"), 1, "a prompt sent with its space is still one");
    assert_eq!(prompts_in(&format!("{CONPTY_ONE_PROMPT}\r\n{PROMPT}")), 2, "two prompts must count as two (#197)");
    assert_eq!(prompts_in("Error: cancelled\u{1b}[K\r\n"), 0, "no prompt must count as none");
}

/// Bounded, escape-stripped view. A raw pty dump is mostly control bytes and
/// gets truncated by the log viewer, which is how the first Windows failure
/// told me the picker never drew without letting me see what did.
fn tail(s: &str) -> String {
    let stripped: String = {
        let mut out = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                // Drop CSI/OSC sequences up to a plausible terminator.
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n.is_ascii_alphabetic() || n == '\u{7}' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    let mut start = stripped.len().saturating_sub(2500);
    while !stripped.is_char_boundary(start) { start += 1; }
    stripped[start..].to_string()
}

/// The composer rows (cli/src/access_ui.rs `composer_rows`): number keys pick
/// a row directly, which is what a person sees on screen next to each row.
#[cfg(unix)]
const ROW_FOLDERS: &str = "1";
#[cfg(unix)]
const ROW_SERVICES: &str = "2";
#[cfg(unix)]
const ROW_SHELL: &str = "3";
#[cfg(unix)]
const ROW_FINISH: &str = "4";

/// `add` -> "Temporary access", then wait for the one-screen composer.
#[cfg(unix)]
fn open_temporary_composer(host: &mut Term, exe: &str, server: &str) {
    let at = host.text().len();
    host.send(&format!("\"{exe}\" --server {server} add\r"));
    assert!(host.wait_for_from(at, "Temporary access (folders", 30), "{}", tail(&host.text()));
    host.settle(200, 3);
    let at = host.text().len();
    host.send("3");
    assert!(host.wait_for_from(at, "Folders  \u{b7} none", 20), "composer never drew:\n{}", tail(&host.text()));
    host.settle(200, 3);
}

/// From the composer (or the change screen), share one more TCP service.
/// `existing` is how many services are already shared.
#[cfg(unix)]
fn composer_add_service(host: &mut Term, target: &str, existing: usize) {
    let at = host.text().len();
    host.send(ROW_SERVICES);
    if existing > 0 {
        assert!(host.wait_for_from(at, "Add another port", 20), "{}", tail(&host.text()));
        host.settle(200, 3);
        host.send(&(existing + 1).to_string());
    }
    assert!(host.wait_for_from(at, "port to share, e.g. 3000:", 20), "{}", tail(&host.text()));
    // Mark the offset BEFORE the keys go out. Taken after the send, a loaded
    // runner can deschedule this thread until the redrawn SERVICES list has
    // already arrived, and the wait below then looks past it and times out.
    let back = host.text().len();
    host.send(&format!("{target}\r"));
    if existing > 0 {
        assert!(host.wait_for_from(back, "Add another port", 20), "{}", tail(&host.text()));
        host.settle(200, 3);
        host.send(&(existing + 3).to_string()); // Done: after the ports and "Add another port".
    }
    assert!(host.wait_for_from(at, "Services \u{b7} ", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
}

/// From the change screen, stop sharing service row `index` (1-based) of `total`.
#[cfg(unix)]
fn composer_remove_service(host: &mut Term, index: usize, total: usize) {
    let at = host.text().len();
    host.send(ROW_SERVICES);
    assert!(host.wait_for_from(at, "Add another port", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
    let at = host.text().len();
    host.send(&index.to_string());
    assert!(host.wait_for_from(at, "Stop sharing this port", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
    let at = host.text().len();
    host.send("2");
    if total > 1 {
        assert!(host.wait_for_from(at, "Add another port", 20), "{}", tail(&host.text()));
        host.settle(200, 3);
        host.send(&(total - 1 + 2).to_string()); // Done.
    }
    assert!(host.wait_for_from(at, "Services \u{b7} ", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
}

/// Finish the composer ("Create code") and return the real PAKE code shown.
#[cfg(unix)]
fn composer_create_code(host: &mut Term) -> String {
    let at = host.text().len();
    host.send(ROW_FINISH);
    assert!(host.wait_for_from(at, "On the other device: tunlion join", 60), "host never created a real code:\n{}", tail(&host.text()));
    host.text()[at..].split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'))
        .find(|token| token.rsplit_once('-').is_some_and(|(words, number)|
            !words.is_empty() && words.contains('-') && number.len() == 4 && number.bytes().all(|b| b.is_ascii_digit())))
        .expect("actual PAKE code").to_ascii_lowercase()
}

/// Running-access menu rows (spawn_host_controls).
#[cfg(unix)]
const RUN_CHANGE: &str = "1";
#[cfg(unix)]
const RUN_TIME_LIMIT: &str = "2";
#[cfg(unix)]
const RUN_END: &str = "3";

/// Open "Change what's shared" from the running menu.
#[cfg(unix)]
fn host_open_change(host: &mut Term) {
    host.settle(300, 5);
    let at = host.text().len();
    host.send(RUN_CHANGE);
    assert!(host.wait_for_from(at, "CHANGE WHAT'S SHARED", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
}

#[test]
fn ctrl_c_out_of_the_picker_draws_one_prompt() {
    let n = prompts_after_leaving_picker("\u{3}", "ctrl-c");
    assert_eq!(n, 1, "Ctrl-C out of the picker drew {n} prompts, expected 1 (#197)");
}

#[test]
fn esc_out_of_the_picker_draws_one_prompt() {
    let n = prompts_after_leaving_picker("\u{1b}", "esc");
    assert_eq!(n, 1, "Esc out of the picker drew {n} prompts, expected 1");
}

// ---------------------------------------------------------------------------
// Eval item 1: a fresh device holding a pairing code, driven the way a person
// drives it. These are regressions, and they run wherever a bash pty exists. They stop at the first line that
// proves which ceremony was chosen, before any network, then Ctrl-C out.
// ---------------------------------------------------------------------------

/// A shell in a pty over a fresh config dir, with tunlion's path.
#[cfg(unix)]
fn fresh_term(label: &str) -> (Term, String) {
    let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("cfg dir");
    let t = Term::shell(&dir);
    assert!(t.wait_for(PROMPT, 20), "shell never prompted:\n{}", t.text());
    (t, env!("CARGO_BIN_EXE_tunlion").to_string())
}

/// The guided menu's accept entry takes a CODE and runs the join path. It
/// used to be "Pair with a code I was given", which ran `add` and minted a
/// second code from the typed one ("press enter to create comic-otter-NNNN").
#[cfg(unix)]
#[test]
fn the_menu_accept_entry_takes_a_code_and_joins_with_it() {
    let (mut t, exe) = fresh_term("menu-accept");
    // The menu is the BARE form (no arguments at all), so no --server here:
    // the test stops at the line that names the ceremony, before any network.
    let before = t.text().len();
    t.send(&format!("\"{exe}\"\r"));
    assert!(
        t.wait_for_from(before, "I have a code or an invitation", 30),
        "the fresh-device menu has no single accept entry; screen:\n{}",
        tail(&t.text())
    );
    let screen = t.text();
    assert!(!screen.contains("Pair with a code I was given"), "the old offering entry is back:\n{}", tail(&screen));
    // Entry 0 offers add/temporary access; the accept entry is next.
    t.send("\u{1b}[B");
    t.settle(300, 3);
    t.send("\r");
    assert!(
        t.wait_for_from(before, "code or invitation:", 20),
        "the accept entry did not open the accept prompt; screen:\n{}",
        tail(&t.text())
    );
    let typed_at = t.text().len();
    t.send("comic-otter-1950\r");
    assert!(
        t.wait_for_from(typed_at, "tunlion join comic-otter-1950", 20),
        "a code typed at the accept prompt was not accepted as a code; screen:\n{}",
        tail(&t.text())
    );
    let after = t.text()[typed_at..].to_string();
    assert!(!after.contains("unknown format"), "answered a code as a bad invitation:\n{}", tail(&after));
    assert!(!after.contains("press enter to create"), "minted a new code:\n{}", tail(&after));
    t.send("\u{3}");
}

/// The OFFERING entry (`tunlion add`) given a code someone read out: it
/// recognizes the code and accepts it, instead of minting
/// `<their words>-<our number>` that nobody is waiting on.
#[cfg(unix)]
#[test]
fn a_code_typed_into_add_is_accepted_not_reminted() {
    let (mut t, exe) = fresh_term("add-code");
    let before = t.text().len();
    // The relationship menu goes straight to a code, so the word entry this
    // cell protects is reached the way a scripted ordinary pair reaches it.
    t.send(&format!("\"{exe}\" --server http://127.0.0.1:9 add --via code\r"));
    assert!(
        t.wait_for_from(before, "press Enter for a generated pair", 30),
        "add never opened its word entry; screen:\n{}",
        tail(&t.text())
    );
    t.send("comic otter 1950");
    assert!(
        t.wait_for_from(before, "code you were given", 10),
        "the entry did not recognize a received code; screen:\n{}",
        tail(&t.text())
    );
    let at = t.text().len();
    t.send("\r");
    assert!(
        t.wait_for_from(at, "accepting the code you were given:  tunlion join comic-otter-1950", 20),
        "Enter on a received code did not accept it; screen:\n{}",
        tail(&t.text())
    );
    assert!(!t.text()[at..].contains("comic-otter-1950-"), "a second code was minted:\n{}", tail(&t.text()));
    t.send("\u{3}");
}

// Temporary drafting runs before pairing, key generation, and any network use.
#[cfg(unix)]
#[test]
fn temporary_access_cancel_and_failed_connect_do_not_remember_device() {
    for activate in [false, true] {
        let label = if activate { "access-unavailable" } else { "access-cancel" };
        let (mut t, exe) = fresh_term(label);
        open_temporary_composer(&mut t, &exe, "http://127.0.0.1:9");
        // Share the current folder, read-only by default: Enter alone takes it.
        let at = t.text().len();
        t.send(ROW_FOLDERS);
        assert!(t.wait_for_from(at, "folder to share [", 20), "{}", tail(&t.text()));
        t.send("\r");
        assert!(t.wait_for_from(at, "(read-only)", 20), "{}", tail(&t.text()));
        t.settle(200, 3);
        // A service, added and then removed and added again, exercises the
        // services editor rather than only menu navigation.
        composer_add_service(&mut t, "3000", 0);
        assert!(t.text().contains("Services \u{b7} port 3000"), "{}", tail(&t.text()));
        composer_remove_service(&mut t, 1, 1);
        assert!(t.text().contains("Services \u{b7} none"), "{}", tail(&t.text()));
        composer_add_service(&mut t, "3000", 0);
        let at = t.text().len();
        // Finish (cannot connect: the server is unreachable) or back out.
        t.send(if activate { ROW_FINISH } else { "\x1b" });
        assert!(t.wait_for_from(at, PROMPT, 20), "{}", tail(&t.text()));
        let screen = t.text();
        if activate {
            // The one host review, printed once the composer is finished.
            assert!(screen[at..].contains("Sharing until you end it"), "{}", tail(&screen));
            assert!(screen[at..].contains("Service port 3000"), "{}", tail(&screen));
        } else {
            assert!(!screen[at..].contains("Sharing until you end it"), "backing out still reviewed:\n{}", tail(&screen));
        }
        assert!(!screen.contains("pair-create"));
        assert!(!screen.contains("On the other device"));
        assert!(!screen.contains("\x1b[?1049h"), "temporary access used alternate screen");
        assert!(!screen.contains("mutually remembered"));
        // No agreement may become active: the host's running status line is
        // the activation marker on this side.
        assert!(!screen.contains("Sharing with"), "drafting reached running access:\n{}", tail(&screen));
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        for entry in ["access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::DEVICES_FILE, "capabilities.json"] {
            assert!(!dir.join(entry).exists(), "drafting wrote {entry}");
        }
        if !activate { assert!(!dir.join("overlay.ed25519").exists(), "cancel created transport keys"); }
    }
}

// ---------------------------------------------------------------------------
// RC lab item 1: `tunlion receive <code>` in a real terminal printed
// "done (1 file)." and then never exited. Its terminal reader was tokio's
// stdin, an uncancellable read on the runtime's blocking pool, and dropping
// the runtime waits for every blocking task; the signal tasks had died with
// the runtime, so Ctrl-C and SIGTERM were caught and ignored. Only Enter (or
// SIGKILL) ended it. Non-TTY runs never showed it: their stdin hits EOF.
//
// These run against a real signaling backend (../backend, the one every gate
// uses). CI installs its Python deps for this job; elsewhere, without them,
// the cells print SKIPPED on stderr and pass, but under CI (or with
// TUNLION_PTY_REQUIRE_BACKEND=1, for a lease) a missing backend is a failure,
// so a green run cannot mean "never ran".
// ---------------------------------------------------------------------------

/// A local signaling backend, killed on drop.
#[cfg(unix)]
struct Backend {
    child: std::process::Child,
    url: String,
}

#[cfg(unix)]
impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn health_ok(port: u16) -> bool {
    use std::net::TcpStream;
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    if s.write_all(b"GET /api/health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").is_err() {
        return false;
    }
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).contains(" 200 ")
}

/// True where a backend cell must run rather than skip: under CI (GitHub
/// sets `CI=true`) or when `TUNLION_PTY_REQUIRE_BACKEND` is set, for a lease or
/// a local run that wants the same guarantee.
#[cfg(unix)]
fn backend_required() -> bool {
    ["CI", "TUNLION_PTY_REQUIRE_BACKEND"].iter().any(|name| {
        std::env::var(name).is_ok_and(|v| !matches!(v.trim(), "" | "0" | "false"))
    })
}

/// The backend cannot run here. Where it is required that is a failure, so a
/// green run cannot mean "never ran". Elsewhere the cell skips and says so on
/// the real stderr: libtest captures `eprintln!` from a passing test, which is
/// how a missing venv turned every backend cell into a silent 0.2 s pass (#894).
#[cfg(unix)]
fn backend_unavailable(why: &str) -> Option<Backend> {
    let fix = "install backend/requirements.txt into a venv and set TUNLION_TEST_VENV to its python";
    assert!(!backend_required(), "{why}\nthis backend pty cell must run under CI or TUNLION_PTY_REQUIRE_BACKEND: {fix}");
    let cell = thread::current().name().unwrap_or("a pty_flows cell").to_string();
    let first = why.lines().next().unwrap_or(why);
    let _ = writeln!(std::io::stderr(), "SKIPPED (not run) {cell}: {first}; {fix}");
    None
}

/// Start ../backend on a free port, or None (skipped, loudly) when it cannot
/// run here. Where `backend_required`, it must run.
#[cfg(unix)]
fn backend() -> Option<Backend> {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("free port");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../backend");
    let python = std::env::var("TUNLION_TEST_VENV").unwrap_or_else(|_| "python3".to_string());
    let log_path = std::env::temp_dir().join(format!("tunlion-pty-backend-{}-{port}.log", std::process::id()));
    let log = std::fs::File::create(&log_path).expect("backend diagnostic log");
    eprintln!("PTY backend log: {}", log_path.display());
    let spawned = std::process::Command::new(&python)
        .arg("app.py")
        .current_dir(&dir)
        .env("PORT", port.to_string())
        .env("FIL_ASYNC_MODE", "eventlet")
        .env("FIL_SELF_MONKEYPATCH", "1")
        .env("FIL_CLAIM_LIMIT", "1000000")
        .env("FIL_PING_TIMEOUT", "120")
        .env("FIL_PING_INTERVAL", "25")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log.try_clone().expect("backend stdout log")))
        .stderr(std::process::Stdio::from(log))
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => return backend_unavailable(&format!("cannot start the backend with {python} ({e})")),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if health_ok(port) {
            return Some(Backend { child, url: format!("http://127.0.0.1:{port}") });
        }
        if let Ok(Some(st)) = child.try_wait() {
            let diagnostic = std::fs::read_to_string(&log_path).unwrap_or_default();
            return backend_unavailable(&format!("the backend exited ({st}) under {python}\n{}\n{diagnostic}", log_path.display()));
        }
        thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    panic!("the backend never answered /api/health on port {port}");
}

/// Two real CLI processes, existing signaling/PAKE/DataChannel and scoped Mux.
/// No installed daemon, production account, permanent contact or mock invitation.
#[cfg(unix)]
#[test]
fn temporary_service_pairing_uses_real_transport_and_end_closes_the_socket() {
    let Some(backend) = backend() else { return; };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_stop = stop.clone();
    let echo = thread::spawn(move || {
        while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
                    let mut data = [0; 1024];
                    while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                        match socket.read(&mut data) {
                            Ok(0) => break,
                            Ok(n) => { if socket.write_all(&data[..n]).is_err() { break; } }
                            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                            Err(_) => break,
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                Err(_) => break,
            }
        }
    });
    struct StopEcho(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for StopEcho { fn drop(&mut self) { self.0.store(true, std::sync::atomic::Ordering::Release); } }
    let echo_guard = StopEcho(stop);
    let (mut host, exe) = fresh_term("temporary-live-host");
    let (mut recipient, _) = fresh_term("temporary-live-recipient");
    open_temporary_composer(&mut host, &exe, &backend.url);
    composer_add_service(&mut host, &target.to_string(), 0);
    let code = composer_create_code(&mut host);
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "authenticated scope review missing:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(!recipient.text().contains(" is now at "), "listener activated before acceptance");
    recipient.send("\r");
    assert!(recipient.wait_for(&format!("port {} is now at ", target.port()), 60), "real endpoint missing:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for("Sharing with", 30), "{}", tail(&host.text()));
    let text = recipient.text();
    let address = text.split(&format!("port {} is now at ", target.port())).nth(1).unwrap().split_whitespace().next().unwrap();
    let mut socket = std::net::TcpStream::connect(address).unwrap_or_else(|error| panic!(
        "temporary endpoint connect failed: {error}\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text())));
    socket.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    socket.write_all(b"temporary-service-real-payload").unwrap_or_else(|error| panic!(
        "temporary endpoint write failed: {error}\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text())));
    let mut reply = [0; 30];
    let expected = b"temporary-service-real-payload";
    socket.read_exact(&mut reply[..expected.len()]).unwrap_or_else(|error| panic!(
        "temporary service echo failed before End: {error}\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text())));
    assert_eq!(&reply[..expected.len()], expected);
    let at = host.text().len();
    host.send(RUN_END); // End sharing, without a shell/daemon/config operation.
    assert!(recipient.wait_for("Temporary access ended", 30), "end did not reach recipient:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    let mut byte = [0];
    match socket.read(&mut byte) {
        Ok(0) => {},
        Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::BrokenPipe) => {},
        outcome => panic!("revocation did not close the active service socket: {outcome:?}"),
    }
    assert!(host.wait_for_from(at, PROMPT, 30), "host did not exit:\n{}", tail(&host.text()));
    assert!(host.text()[at..].contains("peer acknowledged"), "host exited without an End receipt:\n{}", tail(&host.text()));
    for label in ["temporary-live-host", "temporary-live-recipient"] {
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        assert!(dir.join("overlay.ed25519").exists(), "confirmed mutation did not persist the internal device key");
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE, "capabilities.json", "up.pid"] {
            assert!(!dir.join(file).exists(), "temporary access wrote standing state: {file}");
        }
    }
    eprintln!("REAL TEMPORARY E2E PASS: PAKE -> authenticated scope -> explicit accept -> TCP echo -> End -> socket closed; no permanent records");
    drop(echo_guard);
    echo.join().unwrap();
}

/// `tunlion` over `dir` alone: its config, home and working directory.
#[cfg(unix)]
fn tl_in(dir: &std::path::Path) -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_tunlion"));
    c.env("TUNLION_CONFIG_DIR", dir).env("HOME", dir).current_dir(dir);
    c
}

/// Wait for `child` on a thread, up to `secs`: its stdout and exit code.
#[cfg(unix)]
fn finished(child: std::process::Child, secs: u64) -> Option<(Option<i32>, String)> {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let out = child.wait_with_output();
        let _ = tx.send(out.map(|o| (o.status.code(), String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr))));
    });
    rx.recv_timeout(Duration::from_secs(secs)).ok().and_then(Result::ok)
}

/// A code made with no name, the way the desktop window makes one (`add
/// --for device|person --via code --json`, a program holding its stdin),
/// pairs, and the owner lists the joiner under the name the joiner gave
/// itself. The name is optional when making a code.
#[cfg(unix)]
#[test]
fn a_code_made_without_a_name_lists_the_joiner_under_its_own_name() {
    use std::io::BufRead;
    let Some(backend) = backend() else { return; };
    let root = std::env::temp_dir().join(format!("tunlion-code-no-name-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let owner = root.join("owner");
    std::fs::create_dir_all(&owner).unwrap();
    let setup = tl_in(&owner)
        .args(["setup", "--name", "owner-a", "--posture", "files", "--primary-device", "--phrase-out"])
        .arg(root.join("owner.phrase"))
        .arg("--yes")
        .output()
        .expect("setup");
    assert!(setup.status.success(), "setup: {}", String::from_utf8_lossy(&setup.stderr));
    for (kind, joiner_name) in [("device", "joiner-dev"), ("person", "joiner-per")] {
        let mut offer = tl_in(&owner)
            .args(["--server", &backend.url, "--json", "add", "--for", kind, "--via", "code"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("add");
        let held = offer.stdin.take();
        let out = offer.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        thread::spawn(move || {
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let code = loop {
            let line = rx.recv_timeout(Duration::from_secs(60)).unwrap_or_else(|_| panic!("add --for {kind} with no name minted no code"));
            let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
            if v["event"] == "code" {
                break v["code"].as_str().unwrap().to_string();
            }
        };
        let jdir = root.join(joiner_name);
        std::fs::create_dir_all(&jdir).unwrap();
        let join = tl_in(&jdir)
            .env("TUNLION_NAME", joiner_name)
            .args(["--server", &backend.url, "join", &code, "--yes"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("join");
        let (jrc, jsaid) = finished(join, 90).unwrap_or_else(|| panic!("join of a {kind} code did not end in 90 s"));
        let (arc, asaid) = finished(offer, 60).unwrap_or_else(|| panic!("add --for {kind} did not end in 60 s"));
        drop(held);
        // The reader ends with the output, so this ends once it is all read.
        let result: serde_json::Value = std::iter::from_fn(|| rx.recv_timeout(Duration::from_secs(30)).ok())
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(&l).ok())
            .find(|v| v.get("event").is_none())
            .unwrap_or_else(|| panic!("no result line from add --for {kind}:\n{asaid}\njoin:\n{jsaid}"));
        assert_eq!((arc, jrc), (Some(0), Some(0)), "add --for {kind}: {result}\n{asaid}\njoin:\n{jsaid}");
        assert_eq!(result["label"].as_str(), Some(joiner_name), "add --for {kind} saved the joiner under another name: {result}");
        let devices = tl_in(&owner).args(["devices", "--json"]).output().expect("devices");
        let v: serde_json::Value = serde_json::from_slice(&devices.stdout).expect("devices --json");
        let names: Vec<&str> = v["data"]["devices"].as_array().into_iter().flatten().filter_map(|r| r["name"].as_str()).collect();
        assert!(names.contains(&joiner_name), "the owner does not list {joiner_name} after a {kind} code with no name: {names:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
struct EchoService {
    address: std::net::SocketAddr,
    stop: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl EchoService {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || {
            let mut streams = Vec::new();
            while !worker_stop.load(std::sync::atomic::Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let stop = worker_stop.clone();
                        streams.push(thread::spawn(move || {
                            socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
                            let mut data = [0;1024];
                            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                                match socket.read(&mut data) {
                                    Ok(0) => break,
                                    Ok(n) => if socket.write_all(&data[..n]).is_err() { break; },
                                    Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {},
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                    Err(_) => break,
                }
            }
            for stream in streams { stream.join().unwrap(); }
        });
        Self { address, stop, worker: Some(worker) }
    }
}

#[cfg(unix)]
impl Drop for EchoService {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

#[cfg(unix)]
fn offer_temporary_services(host: &mut Term, exe: &str, server: &str, targets: &[std::net::SocketAddr]) -> String {
    open_temporary_composer(host, exe, server);
    for (index, target) in targets.iter().enumerate() {
        composer_add_service(host, &target.to_string(), index);
    }
    composer_create_code(host)
}

#[cfg(unix)]
fn offer_temporary_shell(host: &mut Term, exe: &str, server: &str) -> String {
    open_temporary_composer(host, exe, server);
    let at = host.text().len();
    host.send(ROW_SHELL);
    assert!(host.wait_for_from(at, "Shell    \u{b7} on", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
    let at = host.text().len();
    let code = composer_create_code(host);
    assert!(host.text()[at..].contains("Shell on this device, as your account"), "{}", tail(&host.text()));
    code
}

#[cfg(unix)]
fn temporary_endpoint(recipient: &Term, port: u16) -> std::net::SocketAddr {
    // The recipient announces each activated service by the port it reaches
    // ("port 5432 is now at 127.0.0.1:61234"). A port removed and added again
    // is announced twice, so the LATEST announcement is the live endpoint.
    let marker = format!("port {port} is now at ");
    recipient.text().rsplit(marker.as_str()).next()
        .filter(|_| recipient.text().contains(marker.as_str()))
        .and_then(|rest| rest.split_whitespace().next()).and_then(|text| text.parse().ok())
        .unwrap_or_else(|| panic!("missing activated {marker}:\n{}", tail(&recipient.text())))
}

#[cfg(unix)]
fn assert_echo(socket: &mut std::net::TcpStream, text: &[u8], host: &Term, recipient: &Term) {
    socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    socket.write_all(text).unwrap_or_else(|error| panic!("service write failed: {error}\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text())));
    let mut reply = vec![0;text.len()];
    socket.read_exact(&mut reply).unwrap_or_else(|error| panic!("service read failed: {error}\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text())));
    assert_eq!(reply, text);
}

#[cfg(unix)]
#[test]
fn temporary_service_revisions_remove_only_the_selected_resource_and_require_acceptance_for_additions() {
    let Some(backend) = backend() else { return; };
    let first = EchoService::start();
    let retained = EchoService::start();
    let (mut host, exe) = fresh_term("temporary-revision-host");
    let (mut recipient, _) = fresh_term("temporary-revision-recipient");
    let code = offer_temporary_services(&mut host, &exe, &backend.url, &[first.address, retained.address]);
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(!recipient.text().contains(" is now at "));
    recipient.send("\r");
    assert!(recipient.wait_for(&format!("port {} is now at ", retained.address.port()), 60), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for("Sharing with", 30), "{}", tail(&host.text()));
    let removed_address = temporary_endpoint(&recipient, first.address.port());
    let retained_address = temporary_endpoint(&recipient, retained.address.port());
    let mut removed_socket = std::net::TcpStream::connect(removed_address).unwrap();
    let mut retained_socket = std::net::TcpStream::connect(retained_address).unwrap();
    assert_echo(&mut removed_socket, b"first-port", &host, &recipient);
    assert_echo(&mut retained_socket, b"second-port", &host, &recipient);

    // Remove service-0 through the actual host controls; keep service-1 live.
    let host_at = host.text().len();
    let recipient_at = recipient.text().len();
    let _ = host_at;
    host_open_change(&mut host);
    composer_remove_service(&mut host, 1, 2);
    host.send(ROW_FINISH); // Apply changes: this screen is the host's review.
    assert!(recipient.wait_for_from(recipient_at, "being offered access", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(recipient.wait_for_from(recipient_at, "being offered access", 20), "{}", tail(&recipient.text()));
    assert_echo(&mut retained_socket, b"same-live-stream-during-narrowing-review", &host, &recipient);
    removed_socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut byte = [0];
    match removed_socket.read(&mut byte) {
        Ok(0) => {},
        Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::BrokenPipe) => {},
        result => panic!("removed stream remained usable: {result:?}\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text())),
    }
    assert!(std::net::TcpStream::connect(removed_address).is_err(), "removed resource still has a local listener");
    let at = recipient.text().len();
    recipient.send("\r");
    assert!(recipient.wait_for_from(at, "\u{2713} Connected \u{b7}", 30), "{}", tail(&recipient.text()));
    assert_eq!(temporary_endpoint(&recipient, retained.address.port()), retained_address, "unchanged resource moved endpoint");
    assert_echo(&mut retained_socket, b"same-live-stream-after-narrowing", &host, &recipient);

    // Add the first port back as a NEW resource revision, without a new code.
    host_open_change(&mut host);
    composer_add_service(&mut host, &first.address.to_string(), 1);
    let recipient_at = recipient.text().len();
    let applied_at = host.text().len();
    host.send(ROW_FINISH);
    assert!(recipient.wait_for_from(recipient_at, "being offered access", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(recipient.wait_for_from(recipient_at, "being offered access", 20), "{}", tail(&recipient.text()));
    assert!(!recipient.text()[recipient_at..].contains(&format!("port {} is now at ", first.address.port())), "addition activated without recipient acceptance");
    recipient.send("\r");
    assert!(recipient.wait_for_from(recipient_at, &format!("port {} is now at ", first.address.port()), 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    let added_address = temporary_endpoint(&recipient, first.address.port());
    assert_ne!(added_address, removed_address, "the re-added resource must be a new endpoint, not the removed one");
    let mut added_socket = std::net::TcpStream::connect(added_address).unwrap();
    assert_echo(&mut added_socket, b"accepted-added-resource", &host, &recipient);
    let mut new_retained_socket = std::net::TcpStream::connect(retained_address).unwrap();
    assert_echo(&mut new_retained_socket, b"retained-resource-new-revision", &host, &recipient);
    // Close the test's service sockets before End. The host still revokes
    // first, but no aborted stream is mid-write, so the bounded receipt has a
    // quiet control path to travel on. (A receipt that cannot arrive is a
    // defined timeout outcome; this cell asserts the normal one.)
    drop(added_socket);
    drop(new_retained_socket);
    drop(retained_socket);
    // The control thread reprints its status line for the new revision
    // asynchronously; End must be typed into the running menu, not the change
    // screen the previous revision just left.
    assert!(host.wait_for_from(applied_at, "Sharing with", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    host.settle(500, 5);
    let at = recipient.text().len();
    host.send(RUN_END);
    assert!(recipient.wait_for_from(at, "Temporary access ended", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for("peer acknowledged", 15), "host did not receive the teardown receipt:\n{}", tail(&host.text()));
    for label in ["temporary-revision-host", "temporary-revision-recipient"] {
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE] { assert!(!dir.join(file).exists(), "temporary revision wrote {file}"); }
    }
    eprintln!("REAL MULTI-SERVICE REVISION PASS: both ports used; removal closes one while retained stream lives; addition waits for signed review acceptance; End received");
}

#[cfg(unix)]
#[test]
fn declining_a_temporary_service_offer_never_activates_a_listener_or_contact() {
    let Some(backend) = backend() else { return; };
    let service = EchoService::start();
    let (mut host, exe) = fresh_term("temporary-decline-host");
    let (mut recipient, _) = fresh_term("temporary-decline-recipient");
    let code = offer_temporary_services(&mut host, &exe, &backend.url, &[service.address]);
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    let at = recipient.text().len();
    recipient.send("\x1b[B\r");
    assert!(recipient.wait_for_from(at, PROMPT, 30), "{}", tail(&recipient.text()));
    assert!(host.wait_for("Temporary access declined", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(!recipient.text().contains(" is now at "));
    assert!(!recipient.text().contains("\u{2713} Connected \u{b7}"));
    for label in ["temporary-decline-host", "temporary-decline-recipient"] {
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE] { assert!(!dir.join(file).exists(), "decline wrote {file}"); }
    }
}

#[cfg(unix)]
#[test]
fn ending_while_a_revised_scope_is_being_reviewed_cancels_the_review_and_closes_endpoints() {
    let Some(backend) = backend() else { return; };
    let original = EchoService::start();
    let addition = EchoService::start();
    let (mut host, exe) = fresh_term("temporary-review-end-host");
    let (mut recipient, _) = fresh_term("temporary-review-end-recipient");
    let code = offer_temporary_services(&mut host, &exe, &backend.url, &[original.address]);
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    recipient.send("\r");
    assert!(recipient.wait_for(&format!("port {} is now at ", original.address.port()), 30), "{}", tail(&recipient.text()));
    assert!(host.wait_for("Sharing with", 30), "{}", tail(&host.text()));
    let address = temporary_endpoint(&recipient, original.address.port());
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    assert_echo(&mut socket, b"before-revision", &host, &recipient);
    host_open_change(&mut host);
    composer_add_service(&mut host, &addition.address.to_string(), 1);
    let recipient_at = recipient.text().len();
    let applied_at = host.text().len();
    host.send(ROW_FINISH);
    assert!(recipient.wait_for_from(recipient_at, "being offered access", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(recipient.wait_for_from(recipient_at, "being offered access", 20), "{}", tail(&recipient.text()));
    assert!(host.wait_for_from(applied_at, "Sharing with", 30), "{}", tail(&host.text()));
    host.settle(300, 5);
    let end_at = host.text().len();
    host.send(RUN_END); // End wins while the recipient has not accepted.
    assert!(recipient.wait_for_from(recipient_at, "Temporary access ended", 15), "End blocked behind the review:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for_from(end_at, "peer acknowledged", 15), "{}", tail(&host.text()));
    assert!(!recipient.text()[recipient_at..].contains(&format!("port {} is now at ", addition.address.port())), "unaccepted resource activated");
    assert!(std::net::TcpStream::connect(address).is_err(), "End left the old listener open");
    assert!(recipient.wait_for_from(recipient_at, PROMPT, 15), "recipient review thread survived End:\n{}", tail(&recipient.text()));
    let after_end = recipient.text().len();
    recipient.send("\r"); // Late Enter belongs to the shell, never the cancelled review.
    recipient.settle(200, 2);
    assert!(!recipient.text()[after_end..].contains("\u{2713} Connected \u{b7}"));
    for label in ["temporary-review-end-host", "temporary-review-end-recipient"] {
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE] {
            assert!(!dir.join(file).exists(), "review/End race wrote standing state: {file}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn temporary_folder_browse_binary_read_and_download_use_the_scoped_real_endpoint_without_fake_mounts() {
    use sha2::Digest;
    let Some(backend) = backend() else { return; };
    let (mut host, exe) = fresh_term("temporary-folder-host");
    let (mut recipient, _) = fresh_term("temporary-folder-recipient");
    let host_dir = std::env::temp_dir().join(format!("tunlion-pty-temporary-folder-host-{}", std::process::id()));
    let share = host_dir.join("share");
    std::fs::create_dir(&share).unwrap();
    let binary = (0..65549).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    std::fs::write(share.join("binary.bin"), &binary).unwrap();
    std::fs::write(share.join("empty.bin"), []).unwrap();
    std::fs::write(host_dir.join("outside.bin"), b"outside-secret-payload").unwrap();
    std::os::unix::fs::symlink(host_dir.join("outside.bin"), share.join("evil-link")).unwrap();

    open_temporary_composer(&mut host, &exe, &backend.url);
    let at = host.text().len();
    host.send(ROW_FOLDERS);
    assert!(host.wait_for_from(at, "folder to share [", 20), "{}", tail(&host.text()));
    host.send("share\r");
    assert!(host.wait_for_from(at, "(read-only)", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
    let code = composer_create_code(&mut host);
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(!recipient.text().contains("\u{2713} Folder share \u{b7}"));
    recipient.send("\r");
    assert!(recipient.wait_for("FOLDERS · endpoint checked on use", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    let at = recipient.text().len();
    recipient.send("\r");
    assert!(recipient.wait_for_from(at, "FOLDER ACTION", 20), "{}", tail(&recipient.text()));
    recipient.send("\r");
    assert!(recipient.wait_for_from(at, "relative path", 20), "{}", tail(&recipient.text()));
    recipient.send(".\r");
    assert!(recipient.wait_for_from(at, "Folder entries (3)", 30), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(recipient.text()[at..].contains("binary.bin"));
    assert!(recipient.text()[at..].contains("empty.bin"));
    assert!(recipient.text()[at..].contains("\u{2713} Folder share \u{b7} read-only"));

    for (name, count, total, expected) in [
        ("binary.bin", 4096, binary.len(), hex::encode(sha2::Sha256::digest(&binary[..4096]))),
        ("empty.bin", 0, 0, hex::encode(sha2::Sha256::digest([]))),
    ] {
        let at = recipient.text().len();
        recipient.send("\r");
        assert!(recipient.wait_for_from(at, "FOLDER ACTION", 20), "{}", tail(&recipient.text()));
        recipient.send("\x1b[B\r");
        assert!(recipient.wait_for_from(at, "relative path", 20), "{}", tail(&recipient.text()));
        recipient.send(&format!("{name}\r"));
        assert!(recipient.wait_for_from(at, &format!("Read preview: {count} of {total} bytes"), 30),
            "byte-preserving read failed:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
        assert!(recipient.text()[at..].contains(&expected), "preview hash missing: {}", tail(&recipient.text()));
    }
    let recipient_dir = std::env::temp_dir().join(format!("tunlion-pty-temporary-folder-recipient-{}", std::process::id()));
    assert!(!recipient_dir.join("binary.bin").exists(), "preview fabricated a downloaded local file");
    std::fs::write(recipient_dir.join("binary.bin"), b"preserve-existing-file").unwrap();
    for (remote, saved, expected) in [("binary.bin", "binary.bin-1", binary.as_slice()), ("empty.bin", "empty.bin", &[][..])] {
        let at = recipient.text().len();
        recipient.send("\r");
        assert!(recipient.wait_for_from(at, "FOLDER ACTION", 20), "{}", tail(&recipient.text()));
        recipient.send("\x1b[B\x1b[B\r");
        assert!(recipient.wait_for_from(at, "relative path", 20), "{}", tail(&recipient.text()));
        recipient.send(&format!("{remote}\r"));
        assert!(recipient.wait_for_from(at, "existing local destination directory", 20), "{}", tail(&recipient.text()));
        recipient.send(".\r");
        assert!(recipient.wait_for_from(at, "local filename", 20), "{}", tail(&recipient.text()));
        assert!(!recipient.text()[at..].contains("Download complete"), "download reported complete before destination confirmation");
        recipient.send("\r");
        let published = recipient_dir.join(saved);
        assert!(recipient.wait_for_from(at, &format!("Download complete: {}", published.display()), 30),
            "owned publication failed:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
        assert!(recipient.text()[at..].contains(&format!("{} bytes", expected.len())), "download byte count missing: {}", tail(&recipient.text()));
        assert_eq!(std::fs::read(&published).unwrap(), expected, "download lost or changed binary bytes");
        assert!(recipient.text()[at..].contains(&hex::encode(sha2::Sha256::digest(expected))));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&published).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(std::fs::read(recipient_dir.join("binary.bin")).unwrap(), b"preserve-existing-file", "download overwrote an existing destination");
    assert!(!std::fs::read_dir(&recipient_dir).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".tunlion-download-")), "successful download left private staging");
    let at = recipient.text().len();
    recipient.send("\r");
    assert!(recipient.wait_for_from(at, "FOLDER ACTION", 20), "{}", tail(&recipient.text()));
    recipient.send("\x1b[B\r");
    assert!(recipient.wait_for_from(at, "relative path", 20), "{}", tail(&recipient.text()));
    recipient.send("evil-link\r");
    assert!(recipient.wait_for_from(at, "Folder unavailable:", 30), "{}", tail(&recipient.text()));
    assert!(!recipient.text().contains("outside-secret-payload"));
    assert!(!recipient.text().contains("Mounted at"));
    assert!(!recipient.text().contains("mount ready"));
    let at = recipient.text().len();
    assert!(host.wait_for("Sharing with", 20));
    host.settle(200, 5);
    host.send(RUN_END);
    assert!(recipient.wait_for_from(at, "Temporary access ended", 15), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for("peer acknowledged", 15), "{}", tail(&host.text()));
    for dir in [&host_dir, &recipient_dir] {
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE] { assert!(!dir.join(file).exists(), "folder access wrote standing state: {file}"); }
    }
    eprintln!("REAL FOLDER DOWNLOAD PASS: authenticated RO browse, binary/empty reads and exact private no-clobber publication, symlink escape refused, acknowledged End; no mount claim");
}

/// A fresh scratch dir for one cell.
#[cfg(unix)]
#[test]
fn temporary_shell_pty_io_resize_and_end_teardown_are_scoped_and_never_use_standing_shell() {
    let Some(backend) = backend() else { return; };
    let (mut host, exe) = fresh_term("temporary-shell-host");
    let (mut recipient, _) = fresh_term("temporary-shell-recipient");
    let code = offer_temporary_shell(&mut host, &exe, &backend.url);
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "HOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(recipient.wait_for("Open a shell on", 30), "shell scope was not offered:\n{}", tail(&recipient.text()));
    assert!(!recipient.text().contains(" is now at "), "a service listener appeared for a shell-only scope");
    recipient.send("\r");
    assert!(recipient.wait_for("SHELL · shared terminal", 60), "recipient shell menu missing:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    let at = recipient.text().len();
    recipient.send("\r");
    assert!(recipient.wait_for_from(at, "Shared terminal · host accepted revision", 30), "terminal did not activate:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    let at = recipient.text().len();
    recipient.send("echo REMOTE_PTY_$((6*7))\r");
    assert!(recipient.wait_for_from(at, "REMOTE_PTY_42", 30), "remote shell did not execute:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    recipient.resize(120, 40);
    thread::sleep(Duration::from_millis(600));
    let at = recipient.text().len();
    recipient.send("stty size\r");
    assert!(recipient.wait_for_from(at, "40 120", 20), "resize did not reach the remote pty:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for("Sharing with", 30), "{}", tail(&host.text()));
    host.send(RUN_END); // End sharing.
    assert!(recipient.wait_for("Shared terminal ended", 30), "end did not tear down the terminal:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for("peer acknowledged", 20), "host did not receive the End receipt:\n{}", tail(&host.text()));
    for label in ["temporary-shell-host", "temporary-shell-recipient"] {
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        assert!(dir.join("overlay.ed25519").exists(), "confirmed temporary mutation did not persist the internal key");
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE, "capabilities.json", "up.pid"] {
            assert!(!dir.join(file).exists(), "temporary shell wrote standing state: {file}");
        }
    }
    eprintln!("REAL TEMPORARY SHELL PASS: PAKE -> accepted shell scope -> remote PTY I/O -> resize -> End teardown; no standing records");
}

#[cfg(unix)]
#[test]
fn removing_shell_from_the_live_scope_ends_the_remote_pty_without_a_standing_session() {
    let Some(backend) = backend() else { return; };
    let (mut host, exe) = fresh_term("temporary-shell-remove-host");
    let (mut recipient, _) = fresh_term("temporary-shell-remove-recipient");
    // A service remains in the revised scope: an empty scope is invalid, and
    // this also proves removal does not disturb an unrelated resource.
    open_temporary_composer(&mut host, &exe, &backend.url);
    let at = host.text().len();
    host.send(ROW_SHELL);
    assert!(host.wait_for_from(at, "Shell    \u{b7} on", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
    composer_add_service(&mut host, "3000", 0);
    let at = host.text().len();
    let code = composer_create_code(&mut host);
    assert!(host.text()[at..].contains("Shell on this device, as your account"), "{}", tail(&host.text()));
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "{}", tail(&recipient.text()));
    recipient.send("\r");
    assert!(recipient.wait_for("SHELL · shared terminal", 60), "{}", tail(&recipient.text()));
    assert!(recipient.wait_for("port 3000 is now at ", 60), "{}", tail(&recipient.text()));
    recipient.send("\r");
    assert!(recipient.wait_for("Shared terminal · host accepted revision", 30), "{}", tail(&recipient.text()));
    assert!(host.wait_for("Sharing with", 30), "{}", tail(&host.text()));
    host_open_change(&mut host);
    let at = host.text().len();
    host.send(ROW_SHELL);
    assert!(host.wait_for_from(at, "Shell    \u{b7} off", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
    let at = recipient.text().len();
    host.send(ROW_FINISH); // Apply changes.
    assert!(recipient.wait_for_from(at, "Shared terminal ended", 30), "removal did not end the PTY:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(recipient.wait_for_from(at, "being offered access", 30), "narrowed revision was not reviewed:\n{}", tail(&recipient.text()));
    assert!(!recipient.text()[at..].contains("Open a shell"), "removed shell still advertised:\n{}", tail(&recipient.text()));
    recipient.send("\r");
    assert!(recipient.wait_for_from(at, "\u{2713} Connected \u{b7}", 30), "{}", tail(&recipient.text()));
    let active_at = at + recipient.text()[at..].find("\u{2713} Connected \u{b7}").expect("activation marker");
    recipient.settle(300, 2);
    assert!(!recipient.text()[active_at..].contains("Open shared terminal"), "shell menu returned after shell removal");
    assert!(host.wait_for("Sharing with", 30), "{}", tail(&host.text()));
    host.send(RUN_END);
    assert!(host.wait_for("peer acknowledged", 20), "{}", tail(&host.text()));
    for label in ["temporary-shell-remove-host", "temporary-shell-remove-recipient"] {
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE, "exec.groups"] {
            assert!(!dir.join(file).exists(), "removed temporary shell left standing state: {file}");
        }
    }
    eprintln!("REAL TEMPORARY SHELL REMOVAL PASS: live PTY ended by signed revision narrowing; no standing session or contact");
}

#[cfg(unix)]
#[test]
fn temporary_shell_expiry_tears_down_the_pty_and_the_agreement() {
    let Some(backend) = backend() else { return; };
    let (mut host, exe) = fresh_term("temporary-shell-expiry-host");
    let (mut recipient, _) = fresh_term("temporary-shell-expiry-recipient");
    let code = offer_temporary_shell(&mut host, &exe, &backend.url);
    recipient.send(&format!("\"{exe}\" --server {} join {code}\r", backend.url));
    assert!(recipient.wait_for("being offered access", 90), "{}", tail(&recipient.text()));
    recipient.send("\r");
    assert!(recipient.wait_for("SHELL · shared terminal", 60), "{}", tail(&recipient.text()));
    recipient.send("\r");
    assert!(recipient.wait_for("Shared terminal · host accepted revision", 30), "{}", tail(&recipient.text()));
    let at = recipient.text().len();
    recipient.send("echo EXPIRY_ALIVE\r");
    assert!(recipient.wait_for_from(at, "EXPIRY_ALIVE", 20), "{}", tail(&recipient.text()));
    assert!(host.wait_for("Sharing with", 30), "{}", tail(&host.text()));
    host.settle(300, 5);
    let at = host.text().len();
    host.send(RUN_TIME_LIMIT);
    assert!(host.wait_for_from(at, "TIME LIMIT", 20), "{}", tail(&host.text()));
    host.settle(200, 3);
    host.send("5"); // Other…: a 1 s limit is not a preset.
    assert!(host.wait_for_from(at, "time limit, e.g. 45m or 3h:", 20), "{}", tail(&host.text()));
    // Someone typing: the time spent at the prompt does not count against
    // the limit, which starts when it is confirmed.
    // allowance: time (the span spent typing is the subject; it must exceed the 1 s limit)
    thread::sleep(Duration::from_millis(2_500));
    let host_at = host.text().len();
    let at = recipient.text().len();
    host.send("1s\r");
    assert!(recipient.wait_for_from(at, "Shared terminal ended", 20), "expiry did not end the PTY:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(host.wait_for("peer acknowledged", 25), "expiry did not close the agreement:\nHOST:\n{}\nRECIPIENT:\n{}", tail(&host.text()), tail(&recipient.text()));
    assert!(!host.text()[host_at..].contains("Sharing controls failed"), "the typed limit was already over when confirmed:\n{}", tail(&host.text()));
    for label in ["temporary-shell-expiry-host", "temporary-shell-expiry-recipient"] {
        let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
        for file in [filament_peerloop::recv::store::DEVICES_FILE, "access/owner-device.pkcs8", "identity/device-cert.json", filament_peerloop::recv::store::ARMED_FILE, "exec.groups"] {
            assert!(!dir.join(file).exists(), "expired temporary shell left standing state: {file}");
        }
    }
    eprintln!("REAL TEMPORARY SHELL EXPIRY PASS: 1s lifetime closed the remote PTY and the agreement; no standing records");
}

/// A fresh scratch dir for one cell.
#[cfg(unix)]
fn scratch(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tunlion-pty-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// A bare `receive` at a terminal first offers a code entry (Enter there
/// means "listen on the local network") and then a review (Enter waits).
/// The listen that follows is the long wait these cells interrupt.
#[cfg(unix)]
fn start_listening(t: &mut Term, at: usize) {
    assert!(
        t.wait_for_from(at, "enter a code", 30),
        "receive never offered its code entry; screen:\n{}",
        tail(&t.text())
    );
    t.settle(300, 3);
    t.send("\r");
    // Then the review screen: "Press Enter to wait, or type cancel".
    assert!(
        t.wait_for_from(at, "Press Enter to wait", 30),
        "receive never showed its review; screen:\n{}",
        tail(&t.text())
    );
    t.settle(300, 3);
    t.send("\r");
    assert!(
        t.wait_for_from(at, "listening", 30),
        "receive never started listening; screen:\n{}",
        tail(&t.text())
    );
}

/// The `RC=<n>` the shell printed after `want` appeared, within `secs`.
#[cfg(unix)]
fn rc_after(t: &Term, from: usize, secs: u64) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        let text = t.text();
        let tail = &text[from.min(text.len())..];
        // The echoed command line carries "RC=$?"; only digits count.
        for (i, _) in tail.match_indices("RC=") {
            let digits: String = tail[i + 3..].chars().take_while(|c| c.is_ascii_digit()).collect();
            let after = &tail[i + 3 + digits.len()..];
            if !digits.is_empty() && after.starts_with(|c: char| c == '\r' || c == '\n') {
                return digits.parse().ok();
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    None
}

#[cfg(unix)]
#[test]
#[cfg_attr(debug_assertions, ignore = "needs a release build: a debug establish is too slow for the exit bound; runs in test.yml's cargo test --release")]
fn receive_by_code_in_a_terminal_exits_right_after_done() {
    let Some(b) = backend() else { return };
    let exe = env!("CARGO_BIN_EXE_tunlion");
    let root = scratch("recv-done");
    let (sdir, rdir, drop) = (root.join("s"), root.join("r"), root.join("drop"));
    for d in [&sdir, &rdir, &drop] {
        std::fs::create_dir_all(d).unwrap();
    }
    let file = root.join("payload.txt");
    std::fs::write(&file, b"rc lab item 1\n").unwrap();
    let send_log = root.join("send.log");
    let mut sender = std::process::Command::new(exe)
        .env("TUNLION_CONFIG_DIR", &sdir)
        .env("TUNLION_NONINTERACTIVE", "1")
        .args(["--server", &b.url, "send"])
        .arg(&file)
        .args(["--word", "gigantic-element"])
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(&send_log).unwrap())
        .stderr(std::fs::File::create(root.join("send.err")).unwrap())
        .spawn()
        .expect("spawn sender");
    // The code the sender minted.
    let deadline = Instant::now() + Duration::from_secs(30);
    let code = loop {
        let text = (std::fs::read_to_string(&send_log).unwrap_or_default()
            + &std::fs::read_to_string(root.join("send.err")).unwrap_or_default())
            .to_lowercase();
        if let Some(i) = text.find("gigantic-element-") {
            let n: String = text[i + 17..].chars().take_while(|c| c.is_ascii_digit()).collect();
            if n.len() >= 3 {
                break format!("gigantic-element-{n}");
            }
        }
        assert!(Instant::now() < deadline, "the sender minted no code:\n{text}");
        thread::sleep(Duration::from_millis(100));
    };

    let mut t = Term::shell(&rdir);
    assert!(t.wait_for(PROMPT, 20), "shell never prompted:\n{}", t.text());
    let at = t.text().len();
    t.send(&format!(
        "\"{exe}\" --server {} receive {code} -y --dir \"{}\"; echo RC=$?\r",
        b.url,
        drop.display()
    ));
    assert!(
        t.wait_for_from(at, "done (1 file", 60),
        "the receive never finished; screen:\n{}",
        tail(&t.text())
    );
    let done_at = t.text().len();
    // Before the fix this waited for Enter forever. The bound is generous for
    // a loaded runner and far below "forever".
    let rc = rc_after(&t, at, 8);
    let _ = sender.kill();
    let _ = sender.wait();
    assert_eq!(
        rc,
        Some(0),
        "receive did not exit within 8s of \"done\" (exit {rc:?}); screen after done:\n{}",
        tail(&t.text()[done_at.min(t.text().len())..])
    );
    assert_eq!(std::fs::read(drop.join("payload.txt")).ok().as_deref(), Some(&b"rc lab item 1\n"[..]));
    let _ = std::fs::remove_dir_all(&root);
}

/// Ctrl-C while a receive waits in a terminal (its terminal reader live)
/// ends it at once with 130.
#[cfg(unix)]
#[test]
#[cfg_attr(debug_assertions, ignore = "needs a release build: a debug establish is too slow for the exit bound; runs in test.yml's cargo test --release")]
fn ctrl_c_ends_a_waiting_receive_in_a_terminal_with_130() {
    let Some(b) = backend() else { return };
    let exe = env!("CARGO_BIN_EXE_tunlion");
    let root = scratch("recv-int");
    let drop = root.join("drop");
    std::fs::create_dir_all(&drop).unwrap();
    let mut t = Term::shell(&root);
    assert!(t.wait_for(PROMPT, 20), "shell never prompted:\n{}", t.text());
    let at = t.text().len();
    t.send(&format!("\"{exe}\" --server {} receive --dir \"{}\"; echo RC=$?\r", b.url, drop.display()));
    start_listening(&mut t, at);
    t.settle(500, 3);
    t.send("\u{3}");
    let rc = rc_after(&t, at, 8);
    assert_eq!(rc, Some(130), "Ctrl-C did not end the waiting receive with 130 within 8s; screen:\n{}", tail(&t.text()));
    let _ = std::fs::remove_dir_all(&root);
}

/// SIGTERM while a receive waits in a terminal ends it at once with 143 (it
/// used to report 130, the SIGINT code, for a SIGTERM).
#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(debug_assertions, ignore = "needs a release build: a debug establish is too slow for the exit bound; runs in test.yml's cargo test --release")]
fn sigterm_ends_a_waiting_receive_in_a_terminal_with_143() {
    let Some(b) = backend() else { return };
    let exe = env!("CARGO_BIN_EXE_tunlion");
    let root = scratch("recv-term");
    let drop = root.join("drop");
    std::fs::create_dir_all(&drop).unwrap();
    let mut t = Term::shell(&root);
    assert!(t.wait_for(PROMPT, 20), "shell never prompted:\n{}", t.text());
    let at = t.text().len();
    t.send(&format!("\"{exe}\" --server {} receive --dir \"{}\"; echo RC=$?\r", b.url, drop.display()));
    start_listening(&mut t, at);
    // The receive's pid, found by its unique --dir.
    let marker = drop.display().to_string();
    let pid = std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
        .find(|pid| {
            std::fs::read(format!("/proc/{pid}/cmdline"))
                .map(|c| {
                    let c = String::from_utf8_lossy(&c);
                    c.contains("receive") && c.contains(&marker) && !c.contains("echo RC")
                })
                .unwrap_or(false)
        })
        .expect("the receive's pid");
    let killed = std::process::Command::new("kill").args(["-TERM", &pid.to_string()]).status().expect("kill");
    assert!(killed.success());
    let rc = rc_after(&t, at, 8);
    assert_eq!(rc, Some(143), "SIGTERM did not end the waiting receive with 143 within 8s; screen:\n{}", tail(&t.text()));
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------
// Concurrent-code lab pass: the guided code prompt of a bare `receive`.
// No network is reached before the prompt, so these need no backend.
// ---------------------------------------------------------------------------

/// Ctrl-C at the guided code prompt is an interrupt: exit 130, as a shell
/// reports one. It exited 1 with "Error: cancelled", because raw mode turns
/// Ctrl-C into a key and the prompt treated it like Esc.
#[cfg(unix)]
#[test]
fn ctrl_c_at_the_receive_code_prompt_exits_130() {
    let (mut t, exe) = fresh_term("recv-prompt-int");
    let at = t.text().len();
    t.send(&format!("\"{exe}\" --server http://127.0.0.1:9 receive; echo RC=$?\r"));
    assert!(
        t.wait_for_from(at, "enter a code", 30),
        "receive never offered its code entry; screen:\n{}",
        tail(&t.text())
    );
    t.settle(300, 3);
    t.send("\u{3}");
    let rc = rc_after(&t, at, 8);
    assert_eq!(rc, Some(130), "Ctrl-C at the code prompt did not exit 130; screen:\n{}", tail(&t.text()));
    assert!(!t.text()[at..].contains("Error: cancelled"), "an interrupt reported as a cancel:\n{}", tail(&t.text()));
}

/// `receive --room X` already says where to meet: no code prompt. It opened
/// "enter a code ... or press enter to use the local network" anyway.
#[cfg(unix)]
#[test]
fn receive_with_an_explicit_room_skips_the_code_prompt() {
    let (mut t, exe) = fresh_term("recv-room");
    let at = t.text().len();
    t.send(&format!("\"{exe}\" --server http://127.0.0.1:9 receive --room lab-room-7; echo RC=$?\r"));
    // The review screen is the first thing it asks now.
    assert!(
        t.wait_for_from(at, "Press Enter to wait", 30),
        "receive --room never reached its review; screen:\n{}",
        tail(&t.text())
    );
    assert!(
        !t.text()[at..].contains("enter a code"),
        "receive --room still opened the code prompt:\n{}",
        tail(&t.text())
    );
    t.send("cancel\r");
    assert!(rc_after(&t, at, 8).is_some(), "receive --room did not end on cancel; screen:\n{}", tail(&t.text()));
}

/// Bare `tunlion set` at a terminal is the settings menu: a digit opens a
/// group, a digit opens a setting, Enter flips a toggle, and the change is
/// stored by the same path as `tunlion set <key> <value>` (receipt and file).
/// Esc walks back out to the shell. The same binary from a pipe still prints
/// the TSV readout, with the new value in it.
#[cfg(unix)]
#[test]
fn the_set_menu_flips_a_toggle_and_a_pipe_still_reads_rows() {
    let (mut t, exe) = fresh_term("set-menu");
    let dir = std::env::temp_dir().join(format!("tunlion-pty-set-menu-{}", std::process::id()));
    let before = t.text().len();
    t.send(&format!("\"{exe}\" set\r"));
    assert!(t.wait_for_from(before, "This device", 20), "bare set did not open the menu; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    let at = t.text().len();
    t.send("1");
    assert!(t.wait_for_from(at, "auto-extract", 10), "the group did not open; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    let at = t.text().len();
    t.send("3");
    assert!(t.wait_for_from(at, "Turn on", 10), "auto-extract did not offer its toggle; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    let at = t.text().len();
    t.send("\r");
    assert!(t.wait_for_from(at, "on (global)", 10), "no receipt for the change; screen:\n{}", tail(&t.text()));
    let config = std::fs::read_to_string(dir.join("config")).unwrap_or_default();
    assert!(config.lines().any(|l| l.trim() == "auto-extract on"), "not stored as `set auto-extract on` stores it: {config:?}");
    // Back on the group's list, now showing the new value.
    assert!(t.wait_for_from(at, "auto-extract", 10), "the list did not come back; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    t.send("\u{1b}");
    t.settle(300, 3);
    let at = t.text().len();
    t.send("\u{1b}");
    assert!(t.wait_for_from(at, PROMPT, 10), "Esc did not leave the menu; screen:\n{}", tail(&t.text()));
    let at = t.text().len();
    t.send(&format!("\"{exe}\" set | cat\r"));
    assert!(t.wait_for_from(at, "warm-max", 20), "a pipe did not get the readout; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    // A pty may expand tabs, so read the row by its fields.
    let row: Vec<String> = t.text()[at..]
        .lines()
        .find(|l| l.trim_start().starts_with("auto-extract"))
        .map(|l| l.split_whitespace().take(3).map(str::to_string).collect())
        .unwrap_or_default();
    assert_eq!(row, ["auto-extract", "on", "global"], "screen:\n{}", tail(&t.text()));
    assert!(!t.text()[at..].contains("SETTINGS"), "a pipe opened the menu; screen:\n{}", tail(&t.text()));
}

/// Esc at a line prompt cancels it. The mount prompt ("Shared path on dvps
/// [.]:") read a cooked line, so the terminal echoed Esc as `^[` and only
/// Ctrl-C got out. Every line prompt shares one reader, so this one stands for
/// all of them; Ctrl-C at the same prompt still exits 130.
#[cfg(unix)]
#[test]
fn esc_cancels_a_line_prompt_and_ctrl_c_still_interrupts() {
    let (mut t, exe) = fresh_term("esc-line");
    let at = t.text().len();
    t.send(&format!("\"{exe}\" mount dvps; echo RC=$?\r"));
    assert!(t.wait_for_from(at, "Shared path on dvps", 20), "mount never asked for the path; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    t.send("abc\u{1b}");
    let rc = rc_after(&t, at, 8);
    let screen = t.text()[at..].to_string();
    assert_eq!(rc, Some(1), "Esc did not end the prompt; screen:\n{}", tail(&screen));
    assert!(screen.contains("cancelled"), "Esc was not reported as a cancel; screen:\n{}", tail(&screen));
    assert!(!screen.contains("^["), "Esc was echoed; screen:\n{}", tail(&screen));

    let at = t.text().len();
    t.send(&format!("\"{exe}\" mount dvps; echo RC=$?\r"));
    assert!(t.wait_for_from(at, "Shared path on dvps", 20), "mount never asked for the path; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    t.send("\u{3}");
    assert_eq!(rc_after(&t, at, 8), Some(130), "Ctrl-C at a line prompt did not exit 130; screen:\n{}", tail(&t.text()));
    // Read as a key, not a signal from a cooked terminal: the tty driver
    // never echoed it.
    assert!(!t.text()[at..].contains("^C"), "Ctrl-C reached a cooked terminal; screen:\n{}", tail(&t.text()));

    // Both exits gave the terminal back cooked, with echo on.
    let at = t.text().len();
    t.send("stty -a | tr ' ' '\\n' | grep -E '^-?(icanon|echo)$' | tr '\\n' ' '; echo STTY_$((40+2))_DONE\r");
    assert!(t.wait_for_from(at, "STTY_42_DONE", 10), "stty never answered; screen:\n{}", tail(&t.text()));
    let screen = t.text()[at..].to_string();
    assert!(screen.contains("icanon echo") && !screen.contains("-icanon") && !screen.contains("-echo "), "terminal not restored: {screen}");
}

/// `expose <port>` with no `--peer` at a terminal asks who can reach it. The
/// finish row refuses with nothing ticked, there is no everyone row, and Esc
/// publishes nothing. (Own devices are preselected: unit-tested in
/// src/expose.rs, since a fixture with an own device needs an owner key.)
#[cfg(unix)]
#[test]
fn expose_without_peer_asks_who_can_reach_it() {
    let (mut t, exe) = fresh_term("expose-pick");
    let dir = std::env::temp_dir().join(format!("tunlion-pty-expose-pick-{}", std::process::id()));
    let saved = || std::fs::read_to_string(dir.join("expose.json")).unwrap_or_default();

    // Esc: nothing published.
    let at = t.text().len();
    t.send(&format!("\"{exe}\" expose 4096; echo RC=$?\r"));
    assert!(t.wait_for_from(at, "Who can reach it", 20), "no picker; screen:\n{}", tail(&t.text()));
    let screen = t.text()[at..].to_string();
    assert!(screen.contains("127.0.0.1:4096 on this device's mesh address"), "screen:\n{}", tail(&screen));
    assert!(!screen.contains("Everyone in this mesh"), "there is no everyone row; screen:\n{}", tail(&screen));
    t.settle(300, 3);
    t.send("\u{1b}");
    assert!(rc_after(&t, at, 8).is_some_and(|rc| rc != 0), "Esc must not succeed; screen:\n{}", tail(&t.text()));
    assert!(t.text()[at..].contains("Nothing was published"), "screen:\n{}", tail(&t.text()));
    assert!(saved().is_empty(), "Esc saved something: {}", saved());

    // Publishing with nothing ticked is refused: nothing is saved.
    let at = t.text().len();
    t.send(&format!("\"{exe}\" expose 4096; echo RC=$?\r"));
    assert!(t.wait_for_from(at, "Who can reach it", 20), "no picker; screen:\n{}", tail(&t.text()));
    t.settle(300, 3);
    t.send("1");
    t.settle(300, 3);
    assert!(saved().is_empty(), "publishing with nothing ticked saved something: {}", saved());
    t.send("\u{1b}");
    assert!(rc_after(&t, at, 8).is_some_and(|rc| rc != 0), "Esc must not succeed; screen:\n{}", tail(&t.text()));
}
