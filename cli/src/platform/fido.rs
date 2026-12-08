//! The roaming key helper process, `tunlion-fido` (Linux and macOS).
//!
//! The helper is installed beside the tunlion binary by the same artifact and
//! run from that directory only, never from `PATH`, as `tunlion-touchid` is.
//! It runs one WebAuthn ceremony with a security key or a phone and speaks
//! JSON lines (cli/fido-helper/src/main.rs). This module starts it, shows its
//! states on one live line, answers its PIN request, and stops it on Esc. It
//! decides nothing about keys: the caller verifies every byte it returns.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use serde_json::Value;

/// The helper beside the tunlion binary.
pub(crate) const HELPER_NAME: &str = "tunlion-fido";

/// The helper beside the running binary, never from `PATH`.
fn helper_path() -> Option<PathBuf> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let helper = exe.parent()?.join(HELPER_NAME);
    helper.is_file().then_some(helper)
}

/// Whether the helper is installed beside this binary.
pub(crate) fn available() -> bool {
    helper_path().is_some()
}

/// One request to the helper (its `Request`).
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct Request {
    pub(crate) op: &'static str,
    pub(crate) rp_id: String,
    pub(crate) origin: String,
    pub(crate) challenge: String,
    pub(crate) transport: &'static str,
    pub(crate) uv: &'static str,
    pub(crate) timeout_ms: u64,
    pub(crate) user_id: String,
}

/// What the helper reported while it ran, for the caller's live line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    WaitingForKey,
    Touch,
    PinNeeded { retries: Option<u64> },
    UvRetry { retries: Option<u64> },
    Qr(String),
    PhoneConnected,
    PhoneError,
}

/// Pure: one stdout line as an event, a final result, or nothing.
pub(crate) fn parse_line(line: &str) -> Option<std::result::Result<Event, Value>> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    if v.get("ok").is_some() {
        return Some(Err(v));
    }
    let retries = v.get("retries").and_then(Value::as_u64);
    Some(Ok(match v.get("event")?.as_str()? {
        "waiting_for_key" => Event::WaitingForKey,
        "touch" => Event::Touch,
        "pin_needed" => Event::PinNeeded { retries },
        "uv_retry" => Event::UvRetry { retries },
        "qr" => Event::Qr(v.get("url")?.as_str()?.to_string()),
        "phone_connected" => Event::PhoneConnected,
        "phone_error" => Event::PhoneError,
        _ => return None,
    }))
}

/// How a ceremony ended.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The helper's result object (`"ok": true`).
    Done(Value),
    /// The helper's reason (`"ok": false`): cancelled, timeout, declined, …
    Refused(String),
    /// Esc or Ctrl-C here.
    Cancelled { interrupted: bool },
}

/// What the caller does with each event: redraw its line, and for a PIN
/// request return the PIN (None cancels).
pub(crate) trait Screen {
    fn event(&mut self, e: &Event) -> Option<String>;
    /// Esc (false) or Ctrl-C (true) was pressed.
    fn key_cancel(&mut self) -> Option<bool>;
    fn done(&mut self);
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run one ceremony through the helper.
pub(crate) fn run(req: &Request, screen: &mut dyn Screen) -> Result<Outcome> {
    let helper = helper_path().ok_or_else(|| anyhow!("the security key helper ({HELPER_NAME}) is not installed beside tunlion"))?;
    let child = crate::platform::command(&helper)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("run {}", helper.display()))?;
    let mut child = Kill(child);
    let mut stdin = child.0.stdin.take().expect("piped");
    writeln!(stdin, "{}", serde_json::to_string(req)?)?;
    stdin.flush()?;
    let stdout = child.0.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let outcome = loop {
        if let Some(interrupted) = screen.key_cancel() {
            break Outcome::Cancelled { interrupted };
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => match parse_line(&line) {
                Some(Ok(e)) => {
                    let pin = screen.event(&e);
                    if matches!(e, Event::PinNeeded { .. }) {
                        match pin {
                            Some(p) => {
                                writeln!(stdin, "{p}")?;
                                stdin.flush()?;
                            }
                            None => break Outcome::Cancelled { interrupted: false },
                        }
                    }
                }
                Some(Err(v)) if v.get("ok").and_then(Value::as_bool) == Some(true) => break Outcome::Done(v),
                Some(Err(v)) => {
                    break Outcome::Refused(v.get("reason").and_then(Value::as_str).unwrap_or("failed").to_string());
                }
                None => {}
            },
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break Outcome::Refused("failed".into()),
        }
    };
    screen.done();
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helper_lines_parse_into_events_and_results() {
        assert_eq!(parse_line(r#"{"event":"touch"}"#), Some(Ok(Event::Touch)));
        assert_eq!(parse_line(r#"{"event":"pin_needed","retries":7}"#), Some(Ok(Event::PinNeeded { retries: Some(7) })));
        assert_eq!(parse_line(r#"{"event":"qr","url":"FIDO:/123"}"#), Some(Ok(Event::Qr("FIDO:/123".into()))));
        assert!(matches!(parse_line(r#"{"ok":false,"reason":"timeout"}"#), Some(Err(_))));
        assert_eq!(parse_line("not json"), None);
        assert_eq!(parse_line(r#"{"event":"something new"}"#), None);
    }
}
