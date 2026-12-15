//! The ONE key reader. Every raw prompt (the picker, the access ask, the first
//! screen, the settings menu, the mount browser, the code entry) reads its keys
//! here, never from the terminal library directly, so what counts as Enter is
//! decided once.
//!
//! Enter reaches a raw-mode prompt in three spellings: the Enter key (CR), a
//! line feed (typed ahead, before the prompt switched the terminal to raw mode,
//! when the line discipline had already turned CR into LF and raw mode reads it
//! as Ctrl-J) and, on some terminals, the characters themselves. They are the
//! same Enter: typed-ahead input is honoured, never dropped, and no prompt
//! matches key codes for Enter itself.

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use std::io;

/// What a key event means to a prompt: Ctrl-J and the CR / LF characters are
/// Enter. Every other event is unchanged. Pure.
pub(crate) fn normalize(ev: Event) -> Event {
    let Event::Key(mut k) = ev else { return ev };
    let ctrl_j = k.code == KeyCode::Char('j') && k.modifiers.contains(KeyModifiers::CONTROL);
    let line_end = matches!(k.code, KeyCode::Char('\r') | KeyCode::Char('\n'));
    if ctrl_j || line_end {
        k = KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, k.kind);
    }
    Event::Key(k)
}

/// The next terminal event, as a prompt should see it.
pub(crate) fn read() -> io::Result<Event> {
    Ok(normalize(crossterm::event::read()?))
}

/// Whether an event is waiting, within `wait`.
pub(crate) fn poll(wait: std::time::Duration) -> io::Result<bool> {
    crossterm::event::poll(wait)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode, m: KeyModifiers) -> Event {
        Event::Key(KeyEvent::new(code, m))
    }

    /// Typed-ahead Enter is Enter on every prompt: the three spellings read as
    /// the Enter key; a plain `j` (the picker's "down") and Ctrl-C do not.
    #[test]
    fn every_spelling_of_enter_reads_as_enter_and_nothing_else_does() {
        for ev in [
            key(KeyCode::Enter, KeyModifiers::NONE),
            key(KeyCode::Char('j'), KeyModifiers::CONTROL),
            key(KeyCode::Char('\r'), KeyModifiers::NONE),
            key(KeyCode::Char('\n'), KeyModifiers::NONE),
        ] {
            assert_eq!(normalize(ev.clone()), key(KeyCode::Enter, KeyModifiers::NONE), "{ev:?}");
        }
        for ev in [
            key(KeyCode::Char('j'), KeyModifiers::NONE),
            key(KeyCode::Char('c'), KeyModifiers::CONTROL),
            key(KeyCode::Esc, KeyModifiers::NONE),
            Event::Resize(80, 24),
        ] {
            assert_eq!(normalize(ev.clone()), ev, "{ev:?}");
        }
    }

    /// No prompt reads the terminal itself or matches Enter's spellings: the
    /// reader above is the only place. (Pure scan of the CLI sources.)
    #[test]
    fn no_prompt_reads_raw_keys_or_matches_enter_spellings_itself() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        // The demo is a recording script; roaming only drains typed input.
        let allowed = ["keys.rs", "demo.rs", "roaming.rs"];
        let mut offenders = Vec::new();
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                if !name.ends_with(".rs") || allowed.contains(&name.as_str()) || name.ends_with("_tests.rs") {
                    continue;
                }
                let src = std::fs::read_to_string(&p).unwrap();
                // Production code only: cut at the test module.
                let src = src.split("#[cfg(test)]").next().unwrap_or("");
                for needle in ["event::read(", "event::poll(", "Char('\\r')", "Char('\\n')"] {
                    if src.contains(needle) {
                        offenders.push(format!("{}: {needle}", p.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap().display()));
                    }
                }
                if src.contains("Char('j') if ctrl") || src.contains("Char('j') if k.modifiers.contains(KeyModifiers::CONTROL)") {
                    offenders.push(format!("{}: matches Ctrl-J itself", p.display()));
                }
            }
        }
        assert!(offenders.is_empty(), "prompts must read keys through crate::keys: {offenders:#?}");
    }
}
