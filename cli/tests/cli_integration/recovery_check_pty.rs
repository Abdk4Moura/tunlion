//! The first-run word check driven through a real terminal.
//!
//! The rest of the suite drives tunlion as a program: arguments in, exit code
//! and bytes out. The check is a screen: it shows the words, clears them, asks
//! for three random positions, re-asks a wrong one, and Esc brings the words
//! back. Only a pty can exercise that, and only with the real binary: the words
//! are random, so the answers are read from what the screen actually printed.
//!
//! Unix only. Windows has the same cells in `pty_flows.rs`, run by hand while
//! the ConPTY teardown bug (#197) is being diagnosed; this one is a required
//! test and must not add a second red board there.

use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const READY: Duration = Duration::from_secs(90);

struct Term {
    writer: Box<dyn Write + Send>,
    out: Arc<Mutex<Vec<u8>>>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    _master: Box<dyn MasterPty + Send>,
}

impl Term {
    fn spawn(dir: &Path) -> Term {
        let pty = native_pty_system();
        let pair = pty
            .openpty(PtySize { rows: 40, cols: 100, pixel_width: 0, pixel_height: 0 })
            .expect("openpty");
        let mut cmd = CommandBuilder::new(env!("CARGO_BIN_EXE_tunlion"));
        cmd.args(["init", "--name", "quiz-box", "--no-background"]);
        cmd.env_clear();
        cmd.env("HOME", dir);
        cmd.env("TUNLION_CONFIG_DIR", dir);
        cmd.env("TERM", "xterm-256color");
        cmd.env("NO_COLOR", "1");
        cmd.env("PATH", "/usr/bin:/bin");
        cmd.env("TMPDIR", dir);
        cmd.cwd(dir);
        let child = pair.slave.spawn_command(cmd).expect("spawn tunlion init");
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

    /// Whether `needle` arrived at or after byte `from`. Searching the whole
    /// buffer would match the prompt that was already on screen.
    fn wait_from(&self, from: usize, needle: &str, secs: u64) -> bool {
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

    fn wait(&self, needle: &str, secs: u64) -> bool {
        self.wait_from(0, needle, secs)
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn temp_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunlion-quiz-pty-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Drop CSI/OSC sequences so the capture is readable and parsable.
fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            while let Some(&n) = chars.peek() {
                chars.next();
                if n.is_ascii_alphabetic() || n == '\u{7}' {
                    break;
                }
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn tail(s: &str) -> String {
    let stripped = strip_ansi(s);
    let mut start = stripped.len().saturating_sub(3000);
    while !stripped.is_char_boundary(start) {
        start += 1;
    }
    stripped[start..].to_string()
}

/// The three positions from `Type words {a}, {b} and {c} from your paper.`
fn parse_positions(text: &str) -> [usize; 3] {
    let marker = "Type words ";
    let at = text.find(marker).expect("the check names its positions") + marker.len();
    let rest = &text[at..];
    let end = rest.find(" from your paper.").expect("the sentence ends");
    let mut numbers = Vec::new();
    for token in rest[..end].split(|c: char| !c.is_ascii_digit()) {
        if let Ok(n) = token.parse::<usize>() {
            numbers.push(n);
        }
    }
    assert_eq!(numbers.len(), 3, "three positions in {:?}", &rest[..end]);
    [numbers[0], numbers[1], numbers[2]]
}

/// The twelve words from the numbered grid printed before `before`.
fn parse_words(text: &str, before: usize) -> Vec<String> {
    let clean = strip_ansi(&text[..before.min(text.len())]);
    let title = "TUNLION / YOUR WAY BACK";
    let start = clean.rfind(title).expect("the words screen has its title");
    let mut words: Vec<Option<String>> = vec![None; 12];
    for line in clean[start..].lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut i = 0;
        while i + 1 < tokens.len() {
            if let Ok(n) = tokens[i].parse::<usize>() {
                let word = tokens[i + 1];
                if (1..=12).contains(&n)
                    && word.chars().all(|c| c.is_ascii_lowercase())
                    && words[n - 1].is_none()
                {
                    words[n - 1] = Some(word.to_string());
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }
    }
    words
        .into_iter()
        .enumerate()
        .map(|(i, w)| w.unwrap_or_else(|| panic!("word {} was not on the screen:\n{}", i + 1, tail(&clean))))
        .collect()
}

#[test]
fn interactive_init_checks_three_words_and_esc_shows_them_again() {
    let dir = temp_dir();
    let mut t = Term::spawn(&dir);

    // The words screen is shown first, with the quiet line, and waits for the
    // person to say they have written them down.
    assert!(t.wait("YOUR WAY BACK", READY.as_secs()), "the words never drew:\n{}", tail(&t.text()));
    assert!(
        t.wait("Enter to check your copy", 10),
        "the words screen has no prompt:\n{}",
        tail(&t.text())
    );
    let text = t.text();
    assert!(
        text.contains(
            "Your identity is saved on this computer only after you confirm. Going back discards these words."
        ),
        "the quiet line is missing:\n{}",
        tail(&text)
    );
    t.send("\r");

    assert!(
        t.wait("Check three words", READY.as_secs()),
        "the check never drew:\n{}",
        tail(&t.text())
    );
    assert!(t.wait("from your paper.", 10), "the check has no positions:\n{}", tail(&t.text()));
    assert!(
        t.wait("Show the words again", 10),
        "the check has no controls:\n{}",
        tail(&t.text())
    );
    let text = t.text();
    let check_at = text.find("Check three words").expect("marker");
    let positions = parse_positions(&text);
    let words = parse_words(&text, check_at);
    let answer = |position: usize| words[position - 1].clone();
    assert!(positions[0] < positions[1] && positions[1] < positions[2], "{positions:?}");

    // Nothing is saved at the check: the identity key is written only after
    // the three match.
    assert!(!dir.join("identity.ed25519").exists(), "the key is not written before the check");

    // The controls are section 22.1's two labels.
    assert!(text.contains("Finish setup"), "{}", tail(&text));
    assert!(text.contains("Show the words again"), "{}", tail(&text));

    // A wrong word names the position and re-asks it.
    let at = t.text().len();
    t.send("notaword\r");
    let mismatch = format!(
        "That doesn't match word {}. Check your paper and try again.",
        positions[0]
    );
    assert!(t.wait_from(at, &mismatch, 30), "no mismatch line:\n{}", tail(&t.text()));
    // The right word then moves on to the second position.
    let at = t.text().len();
    t.send(&format!("{}\r", answer(positions[0])));
    let second = format!("Word {}: ", positions[1]);
    assert!(t.wait_from(at, &second, 30), "the check did not move to word {}:\n{}", positions[1], tail(&t.text()));

    // Esc at the second position shows the twelve words again.
    let at = t.text().len();
    t.send("\u{1b}");
    assert!(t.wait_from(at, "YOUR WAY BACK", 30), "Esc did not show the words:\n{}", tail(&t.text()));
    assert!(t.text().matches("YOUR WAY BACK").count() >= 2, "the words were shown again");

    // Enter takes the check back, and the same three positions are asked.
    let at = t.text().len();
    t.send("\r");
    assert!(t.wait_from(at, "Check three words", 30), "the check did not return:\n{}", tail(&t.text()));
    assert!(t.text().matches("Check three words").count() >= 2, "the check was drawn again");

    // All three right: setup finishes and the identity is written.
    let mut at = t.text().len();
    for (i, position) in positions.iter().enumerate() {
        t.send(&format!("{}\r", answer(*position)));
        if let Some(next) = positions.get(i + 1) {
            let prompt = format!("Word {next}: ");
            assert!(
                t.wait_from(at, &prompt, 30),
                "the check did not move to word {next}:\n{}",
                tail(&t.text())
            );
            at = t.text().len();
        }
    }
    assert!(t.wait("Setup complete.", READY.as_secs()), "setup never finished:\n{}", tail(&t.text()));
    assert!(dir.join("identity.ed25519").exists(), "the key is written after the check");
    drop(t);
    let _ = std::fs::remove_dir_all(&dir);
}
