//! `tunlion send --json` progress: NDJSON event lines on stdout while the bytes
//! stream, ahead of the one result object.
//!
//! Each line is `{"bytes":N,"event":"progress","file":"<name>","rate_bps":R,
//! "total":M,"verb":"send"}`. They are throttled to one every
//! [`MIN_GAP`] across the whole send (at most 4 a second), and each file ends
//! with one unthrottled line where `bytes == total`. None of them has an `ok`
//! key, so a script that takes the last line, or the last line with `ok`, reads
//! the same result object it always did (docs/contributing/output-rules.md).
//!
//! `bytes` counts bytes that have left this side, not bytes the receiver has
//! verified: the result object's `delivered` is still the only proof of
//! delivery. They go out through `ui::json_event`, never `ui::json_out`, so an
//! interrupt after a progress line still prints its failure object.

use filament_peerloop::present::{Ask, Presentation, Progress};
use serde_json::{Map, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The shortest gap between two throttled progress lines of one send.
pub(crate) const MIN_GAP: Duration = Duration::from_millis(250);

/// One progress event. Keys are inserted in sorted order, so the line is the
/// same bytes whether or not serde_json keeps insertion order. Pure.
pub(crate) fn progress_event(file: &str, bytes: u64, total: u64, rate_bps: u64) -> Value {
    let mut m = Map::new();
    m.insert("bytes".into(), Value::from(bytes));
    m.insert("event".into(), Value::from("progress"));
    m.insert("file".into(), Value::from(file));
    m.insert("rate_bps".into(), Value::from(rate_bps));
    m.insert("total".into(), Value::from(total));
    m.insert("verb".into(), Value::from("send"));
    Value::Object(m)
}

/// The time of the last throttled line, shared by every file of one send so
/// the cap holds for the send, not per file.
pub(crate) type Gate = Arc<Mutex<Option<Instant>>>;

/// Decides, per tick, whether a progress line is due and what it says. Pure
/// apart from the shared [`Gate`]; the clock is passed in.
pub(crate) struct JsonProgress {
    file: String,
    total: u64,
    gate: Gate,
    last_at: Instant,
    last_bytes: u64,
    rate_ema: f64,
    finished: bool,
}

impl JsonProgress {
    pub(crate) fn new(file: &str, total: u64, gate: Gate, now: Instant) -> Self {
        JsonProgress {
            file: file.to_string(),
            total,
            gate,
            last_at: now,
            last_bytes: 0,
            rate_ema: 0.0,
            finished: false,
        }
    }

    /// A file with nothing to stream never ticks; its one line is due at once.
    pub(crate) fn empty_file_event(&mut self) -> Option<Value> {
        if self.total != 0 || self.finished {
            return None;
        }
        self.finished = true;
        Some(progress_event(&self.file, 0, 0, 0))
    }

    /// `bytes` have left so far. Returns the line to print, if one is due: the
    /// first time `bytes` reaches `total` always, otherwise only when the
    /// send's last line is at least [`MIN_GAP`] old. Nothing after the final one.
    pub(crate) fn observe(&mut self, bytes: u64, now: Instant) -> Option<Value> {
        if self.finished {
            return None;
        }
        let bytes = bytes.min(self.total);
        let last = bytes >= self.total;
        {
            let mut g = self.gate.lock().ok()?;
            if !last {
                if let Some(at) = *g {
                    if now.saturating_duration_since(at) < MIN_GAP {
                        return None;
                    }
                }
            }
            *g = Some(now);
        }
        let dt = now.saturating_duration_since(self.last_at).as_secs_f64().max(0.001);
        let inst = bytes.saturating_sub(self.last_bytes) as f64 / dt;
        // The same smoothing as the terminal bar, so the two read alike.
        self.rate_ema = if self.rate_ema == 0.0 { inst } else { 0.85 * self.rate_ema + 0.15 * inst };
        self.last_at = now;
        self.last_bytes = bytes;
        self.finished = last;
        Some(progress_event(&self.file, bytes, self.total, self.rate_ema as u64))
    }
}

/// The send's screen: the terminal one, plus progress lines under `--json`.
pub(crate) struct SendScreen {
    inner: Arc<dyn Presentation>,
    gate: Gate,
}

/// The presentation `send` streams through: under `--json` every transfer bar
/// also prints progress lines on stdout; otherwise it is the terminal screen.
pub(crate) fn send_screen(inner: Arc<dyn Presentation>, json: bool) -> Arc<dyn Presentation> {
    if json {
        Arc::new(SendScreen { inner, gate: Arc::new(Mutex::new(None)) })
    } else {
        inner
    }
}

impl Presentation for SendScreen {
    fn clear_sticky(&self) {
        self.inner.clear_sticky();
    }
    fn sticky(&self, line: &str) {
        self.inner.sticky(line);
    }
    fn pulse(&self) -> &'static str {
        self.inner.pulse()
    }
    fn sticky_ask(&self, question: &str) -> Ask {
        self.inner.sticky_ask(question)
    }
    fn progress(&self, label: &str, total: u64) -> Box<dyn Progress> {
        let mut json = JsonProgress::new(label, total, self.gate.clone(), Instant::now());
        if let Some(ev) = json.empty_file_event() {
            crate::ui::json_event(&ev);
        }
        Box::new(JsonBar { inner: self.inner.progress(label, total), json })
    }
    fn clipboard(&self, text: &str) {
        self.inner.clipboard(text);
    }
    fn answer_echo(&self, ch: char) {
        self.inner.answer_echo(ch);
    }
}

struct JsonBar {
    inner: Box<dyn Progress>,
    json: JsonProgress,
}

impl Progress for JsonBar {
    fn tick(&mut self, bytes: u64) {
        self.inner.tick(bytes);
        if let Some(ev) = self.json.observe(bytes, Instant::now()) {
            crate::ui::json_event(&ev);
        }
    }
    fn done(&self, bytes: u64) {
        self.inner.done(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate() -> Gate {
        Arc::new(Mutex::new(None))
    }

    /// The exact line a script parses. Changing it is a contract change.
    #[test]
    fn golden_progress_line() {
        assert_eq!(
            progress_event("report.pdf", 524288, 2097152, 1048576).to_string(),
            r#"{"bytes":524288,"event":"progress","file":"report.pdf","rate_bps":1048576,"total":2097152,"verb":"send"}"#
        );
        let v = progress_event("a", 1, 2, 3);
        assert!(v.get("ok").is_none(), "an event must never look like the result object");
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        assert_eq!(keys, ["bytes", "event", "file", "rate_bps", "total", "verb"]);
    }

    /// The empty-file line is the same shape at zero.
    #[test]
    fn golden_empty_file_line() {
        let mut p = JsonProgress::new("empty.txt", 0, gate(), Instant::now());
        assert_eq!(
            p.empty_file_event().unwrap().to_string(),
            r#"{"bytes":0,"event":"progress","file":"empty.txt","rate_bps":0,"total":0,"verb":"send"}"#
        );
        assert!(p.empty_file_event().is_none(), "once");
        assert!(p.observe(0, Instant::now()).is_none(), "nothing after the final line");
        let mut q = JsonProgress::new("x", 5, gate(), Instant::now());
        assert!(q.empty_file_event().is_none(), "only an empty file gets it");
    }

    /// Ticks every 10 ms for 2 s: at most one line per 250 ms, plus the final.
    #[test]
    fn throttled_to_four_a_second_plus_the_final_line() {
        let t0 = Instant::now();
        let total = 200 * 1000;
        let mut p = JsonProgress::new("f", total, gate(), t0);
        let mut lines = Vec::new();
        for i in 1..=200u64 {
            if let Some(v) = p.observe(i * 1000, t0 + Duration::from_millis(i * 10)) {
                lines.push(v);
            }
        }
        // 2 s of ticks: lines at 10, 260, 510, ... 1760 ms (8), then the final.
        assert_eq!(lines.len(), 9, "{lines:?}");
        let last = lines.last().unwrap();
        assert_eq!(last["bytes"], total);
        assert_eq!(last["total"], total);
        let bytes: Vec<u64> = lines.iter().map(|l| l["bytes"].as_u64().unwrap()).collect();
        assert!(bytes.windows(2).all(|w| w[0] < w[1]), "bytes only grow: {bytes:?}");
        // 1000 bytes per 10 ms is 100 kB/s.
        let r = lines[3]["rate_bps"].as_u64().unwrap();
        assert!((90_000..=110_000).contains(&r), "rate {r}");
        assert!(p.observe(total, t0 + Duration::from_secs(5)).is_none(), "one final line");
    }

    /// The final line is never throttled away, even right after another line.
    #[test]
    fn the_final_line_is_never_throttled() {
        let t0 = Instant::now();
        let mut p = JsonProgress::new("f", 100, gate(), t0);
        assert!(p.observe(50, t0 + Duration::from_millis(1)).is_some());
        let last = p.observe(100, t0 + Duration::from_millis(2)).expect("final");
        assert_eq!(last["bytes"], 100);
        // More bytes than offered (a resend) still reads as total.
        let mut q = JsonProgress::new("g", 10, gate(), t0);
        assert_eq!(q.observe(12, t0).unwrap()["bytes"], 10);
    }

    /// The cap is for the whole send: two files share one gate.
    #[test]
    fn files_of_one_send_share_the_cap() {
        let t0 = Instant::now();
        let g = gate();
        let mut a = JsonProgress::new("a", 1000, g.clone(), t0);
        let mut b = JsonProgress::new("b", 1000, g, t0);
        assert!(a.observe(10, t0 + Duration::from_millis(10)).is_some());
        assert!(b.observe(10, t0 + Duration::from_millis(20)).is_none(), "inside a's 250 ms");
        assert!(b.observe(20, t0 + Duration::from_millis(270)).is_some());
    }
}
