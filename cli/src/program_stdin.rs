//! The one reader of the stdin a program holds as a pipe (the desktop app
//! runs `add --via code --json` and owner actions this way). One thread per
//! process reads it, whoever needs it first starts it, and every line goes
//! where it belongs:
//! - `{"person":"here"}`: a person is at the program to answer ([`Heard::person_here`]);
//! - `{"answer":"yes"|"no"}`: that person's answer to `add`'s question ([`Heard::ask`]);
//! - `next-proof`: the person's choice of the next owner proof over the
//!   phone ([`Heard::next_proof`], read by `phone_ask::ParentWatch`);
//! - its end: the program went away ([`Heard::closed`]), which also stops a
//!   phone ask that is waiting.
//!
//! A second reader would split the lines between the two: the pairing's
//! reader once swallowed the desktop's `next-proof` during a phone proof.

use std::io::BufRead;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Mutex, mpsc};

use filament_peerloop::pair_host::{confirm_answer, person_here};

/// The one line a parent writes on stdin to say "not the phone, the next
/// proof" (the desktop's "Use Touch ID instead").
pub(crate) const NEXT_PROOF: &str = "next-proof";

/// What one stdin line says. Pure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Line {
    PersonHere,
    Answer(bool),
    NextProof,
    Other,
}

pub(crate) fn classify(line: &str) -> Line {
    if person_here(line) {
        Line::PersonHere
    } else if let Some(yes) = confirm_answer(line) {
        Line::Answer(yes)
    } else if line.trim() == NEXT_PROOF {
        Line::NextProof
    } else {
        Line::Other
    }
}

/// What the reader has heard so far.
pub(crate) struct Heard {
    started: AtomicBool,
    closed: AtomicBool,
    person: AtomicBool,
    next_proof: AtomicBool,
    /// The answers, in order; the sender lives in the reader, so its end
    /// ends every wait.
    answers: Mutex<Option<mpsc::Receiver<bool>>>,
    /// Run once when the stdin ends (the process's: stop a waiting phone ask).
    on_close: fn(),
    /// The first line was read, or the stdin ended ([`Heard::wait_first`]).
    first: (Mutex<bool>, std::sync::Condvar),
}

impl Heard {
    pub(crate) const fn new(on_close: fn()) -> Heard {
        Heard {
            started: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            person: AtomicBool::new(false),
            next_proof: AtomicBool::new(false),
            answers: Mutex::new(None),
            on_close,
            first: (Mutex::new(false), std::sync::Condvar::new()),
        }
    }

    /// Read `src` on a thread of its own, once per `Heard`. False when it
    /// was already being read.
    pub(crate) fn read_from(&'static self, src: impl BufRead + Send + 'static) -> bool {
        if self.started.swap(true, SeqCst) {
            return false;
        }
        let (tx, rx) = mpsc::channel();
        *self.answers.lock().unwrap_or_else(|p| p.into_inner()) = Some(rx);
        std::thread::spawn(move || {
            for line in src.lines() {
                let Ok(line) = line else { break };
                let said = classify(&line);
                match said {
                    Line::PersonHere => self.person.store(true, SeqCst),
                    Line::Answer(yes) => {
                        let _ = tx.send(yes);
                    }
                    Line::NextProof => self.next_proof.store(true, SeqCst),
                    Line::Other => {}
                }
                self.heard_first();
            }
            self.closed.store(true, SeqCst);
            self.heard_first();
            (self.on_close)();
        });
        true
    }

    fn heard_first(&self) {
        let (m, c) = &self.first;
        *m.lock().unwrap_or_else(|p| p.into_inner()) = true;
        c.notify_all();
    }

    /// Wait until the program's first line was read, or its stdin ended: a
    /// program that holds the pipe says first whether its person is there.
    /// At once when nothing is being read (no held pipe).
    pub(crate) fn wait_first(&self) {
        if !self.reading() {
            return;
        }
        let (m, c) = &self.first;
        let mut g = m.lock().unwrap_or_else(|p| p.into_inner());
        while !*g {
            g = c.wait(g).unwrap_or_else(|p| p.into_inner());
        }
    }

    /// The program is being read (a held pipe).
    pub(crate) fn reading(&self) -> bool {
        self.started.load(SeqCst)
    }

    pub(crate) fn closed(&self) -> bool {
        self.closed.load(SeqCst)
    }

    pub(crate) fn person_here(&self) -> bool {
        self.person.load(SeqCst)
    }

    pub(crate) fn next_proof(&self) -> bool {
        self.next_proof.load(SeqCst)
    }

    /// Ask the program's person: `emit` puts the question on stdout, then
    /// the first answer given after it is the answer. A stdin that ends
    /// first, or one nobody reads, is a no.
    pub(crate) fn ask(&self, emit: impl FnOnce()) -> bool {
        let guard = self.answers.lock().unwrap_or_else(|p| p.into_inner());
        let Some(rx) = guard.as_ref() else { return false };
        // Only an answer to this question counts: drop any sent before it.
        while rx.try_recv().is_ok() {}
        emit();
        rx.recv().unwrap_or(false)
    }
}

/// This process's stdin, as heard.
static STDIN: Heard = Heard::new(|| crate::phone_ask::note_interrupt(crate::exit_codes::INTERRUPTED));

/// Start reading this process's stdin when a program holds it as a pipe
/// (never a terminal, a file or `</dev/null`), once; and what it heard.
pub(crate) fn start() -> &'static Heard {
    if !STDIN.reading() && crate::platform::stdin_is_held_pipe() {
        STDIN.read_from(std::io::BufReader::new(std::io::stdin()));
    }
    &STDIN
}

/// What this process's stdin said, without starting to read it.
pub(crate) fn heard() -> &'static Heard {
    &STDIN
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A pipe a test writes lines into, read as a `BufRead`.
    pub(crate) struct Feed(pub(crate) mpsc::Receiver<Vec<u8>>, pub(crate) Vec<u8>);

    impl std::io::Read for Feed {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.1.is_empty() {
                match self.0.recv() {
                    Ok(b) => self.1 = b,
                    Err(_) => return Ok(0),
                }
            }
            let n = buf.len().min(self.1.len());
            buf[..n].copy_from_slice(&self.1[..n]);
            self.1.drain(..n);
            Ok(n)
        }
    }

    /// A `Heard` read from a feed the test writes, and the feed.
    pub(crate) fn fed() -> (&'static Heard, mpsc::Sender<Vec<u8>>) {
        let heard: &'static Heard = Box::leak(Box::new(Heard::new(|| {})));
        let (tx, rx) = mpsc::channel();
        assert!(heard.read_from(std::io::BufReader::new(Feed(rx, Vec::new()))));
        (heard, tx)
    }

    pub(crate) fn until(what: &str, f: impl Fn() -> bool) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !f() {
            assert!(std::time::Instant::now() < end, "never heard {what}");
            std::thread::yield_now();
        }
    }

    /// The first line is waited for: the person line the window writes
    /// first is heard before the decision; an ended pipe ends the wait.
    #[test]
    fn the_first_line_is_waited_for() {
        let (heard, feed) = fed();
        let waited = std::thread::spawn(move || {
            heard.wait_first();
            heard.person_here()
        });
        feed.send(b"{\"person\":\"here\"}\n".to_vec()).unwrap();
        assert!(waited.join().unwrap(), "the person line was heard before the wait ended");
        let (closed, feed) = fed();
        drop(feed);
        closed.wait_first();
        assert!(!closed.person_here());
    }

    #[test]
    fn each_line_goes_where_it_belongs() {
        assert_eq!(classify(r#"{"person":"here"}"#), Line::PersonHere);
        assert_eq!(classify(r#"{"answer":"yes"}"#), Line::Answer(true));
        assert_eq!(classify(r#"{"answer":"no"}"#), Line::Answer(false));
        assert_eq!(classify("next-proof\n"), Line::NextProof);
        assert_eq!(classify("yes"), Line::Other);
    }

    /// One reader hears all of it, in any order: the person, a next-proof
    /// choice made while the question waits, and the answer after it.
    #[test]
    fn one_reader_hears_every_line() {
        let (heard, feed) = fed();
        feed.send(b"{\"person\":\"here\"}\n".to_vec()).unwrap();
        until("the person", || heard.person_here());
        let emitted = AtomicBool::new(false);
        let asked = std::thread::scope(|s| {
            let h = s.spawn(|| heard.ask(|| emitted.store(true, SeqCst)));
            until("the question", || emitted.load(SeqCst));
            feed.send(b"next-proof\n".to_vec()).unwrap();
            until("next-proof", || heard.next_proof());
            feed.send(b"{\"answer\":\"yes\"}\n".to_vec()).unwrap();
            h.join().unwrap()
        });
        assert!(asked);
        assert!(!heard.closed());
        drop(feed);
        until("the end", || heard.closed());
        assert!(!heard.ask(|| {}), "a stdin that ended answers no");
        assert!(!heard.read_from(std::io::empty()), "read once");
    }
}
