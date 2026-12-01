//! What `tunlion forward` shows while it runs.
//!
//! At a terminal the forward is a small STATUS PANEL redrawn in place (the
//! ngrok console layout, the Vite ready block's restraint): label/value rows,
//! nothing scrolling. Color carries state and nothing else: green reachable,
//! amber trying, red refused or unreachable, and the state is also written out
//! as a word so it reads without color (NO_COLOR, `--color never`, a
//! color-blind reader). Everything else is the terminal's own ink or dim.
//!
//! Piped, under `-q`, or on a dumb terminal, the forward prints plain lines,
//! and the same state machine decides which of them are worth printing: a
//! refusal is explained ONCE and then only counted, a flapping link is folded
//! into one line per window instead of a scroll of lost/recovered pairs.
//!
//! The decisions (`RefusalTally`, `LinkNotes`) and the rendering (`Panel::
//! render`) are pure so they are tested without a terminal; `ForwardView` is
//! the shared, locked handle the accept loop and the link tasks report into.

#![cfg_attr(not(feature = "forward-server"), allow(dead_code))]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a still-refused forward may say so again on a plain stream.
pub(crate) const REFUSED_SUMMARY_EVERY: Duration = Duration::from_secs(30);

/// The summary cadence for this run: `TUNLION_FORWARD_SUMMARY_SECS` when set
/// (the refusal gate shortens it to see a count within its run), else
/// `REFUSED_SUMMARY_EVERY`.
fn refused_summary_every() -> Duration {
    std::env::var("TUNLION_FORWARD_SUMMARY_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .map(Duration::from_secs)
        .unwrap_or(REFUSED_SUMMARY_EVERY)
}
/// How long link drops are folded before a plain stream hears of them again.
pub(crate) const LINK_NOTE_WINDOW: Duration = Duration::from_secs(60);

// ------------------------------------------------------------ refusals --

/// What to print for one refused connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RefusalNote {
    /// The first refusal of a streak: explain it and say what to do.
    First,
    /// Counted, not printed.
    Quiet,
    /// A periodic count: `count` refusals in this streak over `secs` seconds.
    Still { count: u64, secs: u64 },
}

/// Collapses a run of identical refusals into one explanation and a periodic
/// count, and notices the first connection that gets through. Pure.
#[derive(Debug, Default, Clone)]
pub(crate) struct RefusalTally {
    streak_start: Option<Instant>,
    count: u64,
    last_said: Option<Instant>,
    answered_once: bool,
    /// The summary cadence; `REFUSED_SUMMARY_EVERY` when unset.
    every: Option<Duration>,
}

impl RefusalTally {
    pub(crate) fn refused(&mut self, now: Instant) -> RefusalNote {
        self.count += 1;
        let Some(start) = self.streak_start else {
            self.streak_start = Some(now);
            self.last_said = Some(now);
            return RefusalNote::First;
        };
        let since = self.last_said.map(|t| now.saturating_duration_since(t)).unwrap_or_default();
        if since >= self.every.unwrap_or(REFUSED_SUMMARY_EVERY) {
            self.last_said = Some(now);
            return RefusalNote::Still {
                count: self.count,
                secs: now.saturating_duration_since(start).as_secs(),
            };
        }
        RefusalNote::Quiet
    }

    /// A connection was answered. True when that deserves its one line: the
    /// first answer ever, or the first after a streak of refusals.
    pub(crate) fn answered(&mut self) -> bool {
        let tell = !self.answered_once || self.streak_start.is_some();
        self.answered_once = true;
        self.streak_start = None;
        self.count = 0;
        self.last_said = None;
        tell
    }

    /// The far port answered a test connection: end any refusal streak
    /// without counting it as the first real answer. True when a streak ended.
    pub(crate) fn cleared(&mut self) -> bool {
        let had = self.streak_start.is_some();
        self.streak_start = None;
        self.count = 0;
        self.last_said = None;
        had
    }
}

/// The one-line meaning of a refusal reason, and what to do about it.
pub(crate) fn refusal_meaning(peer: &str, rport: u16, reason: &str) -> String {
    match crate::l2::classify_forward_refusal(reason) {
        crate::l2::ForwardRefusal::NothingListening => format!(
            "nothing is listening on {peer} port {rport}. Start the service there, or check the port."
        ),
        crate::l2::ForwardRefusal::Policy => format!("{peer} does not allow this forward: {}", reason.trim()),
        crate::l2::ForwardRefusal::Transient => format!("{peer} could not open port {rport}: {}", reason.trim()),
    }
}

/// The short form of a refusal for the panel's Status row. Pure.
pub(crate) fn refusal_short(reason: &str) -> String {
    match crate::l2::classify_forward_refusal(reason) {
        crate::l2::ForwardRefusal::NothingListening => "nothing listening".to_string(),
        _ => reason.trim().to_string(),
    }
}

// ---------------------------------------------------------- link notes --

/// Folds link drops for a plain stream: the first loss and its recovery are
/// said, then drops inside `LINK_NOTE_WINDOW` are only counted and reported
/// with the next recovery after the window. Pure.
#[derive(Debug, Default, Clone)]
pub(crate) struct LinkNotes {
    last_said: Option<Instant>,
    folded: u32,
    said_lost: bool,
}

impl LinkNotes {
    pub(crate) fn lost(&mut self, peer: &str, now: Instant) -> Option<String> {
        if self.quiet(now) {
            self.folded += 1;
            return None;
        }
        self.last_said = Some(now);
        self.said_lost = true;
        Some(format!("tunlion: link to {peer} dropped, reconnecting"))
    }

    pub(crate) fn recovered(&mut self, peer: &str, now: Instant) -> Option<String> {
        if self.said_lost {
            // The answer to a loss we announced is always worth its line.
            self.said_lost = false;
            self.last_said = Some(now);
            return Some(format!("tunlion: link to {peer} is back"));
        }
        if self.folded == 0 || self.quiet(now) {
            return None;
        }
        let n = std::mem::take(&mut self.folded);
        self.last_said = Some(now);
        Some(format!(
            "tunlion: link to {peer} is back (it dropped {n} more time{} in the last {})",
            if n == 1 { "" } else { "s" },
            fmt_span(LINK_NOTE_WINDOW)
        ))
    }

    fn quiet(&self, now: Instant) -> bool {
        self.last_said.is_some_and(|t| now.saturating_duration_since(t) < LINK_NOTE_WINDOW)
    }
}

// --------------------------------------------------------------- panel --

/// Where the far side stands, as the Status row shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Bringing the link up for the first time.
    Starting,
    /// No link yet, or the link dropped: attempts are being made.
    Trying { attempt: u32, next_in: Option<u64> },
    /// The link is up and the far port answered (or was not asked yet).
    Reachable,
    /// The far side answered and said no.
    Refused(String),
    /// No answer within the bound.
    Unreachable(String),
}

/// Everything the panel shows. Plain data.
#[derive(Debug, Clone)]
pub(crate) struct Panel {
    pub lport: u16,
    pub peer: String,
    pub rport: u16,
    /// Path label: "direct", "relay", or the daemon's route word.
    pub route: Option<String>,
    pub reach: Reach,
    pub hint: Option<String>,
    pub link_up_at: Option<Instant>,
    pub open: u64,
    pub total: u64,
    /// Connections the far side refused.
    pub refused_conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub rate_in: f64,
    pub rate_out: f64,
    /// Most recent event: wall-clock stamp, text, how many times in a row.
    pub last: Option<(String, String, u32)>,
    pub keys: bool,
}

/// How the panel is drawn: the caller decides color and glyphs.
pub(crate) struct Look<'a> {
    pub unicode: bool,
    pub paint: &'a dyn Fn(crate::ui::Tone, &str) -> String,
}

impl Panel {
    pub(crate) fn new(lport: u16, peer: &str, rport: u16) -> Self {
        Panel {
            lport,
            peer: peer.to_string(),
            rport,
            route: None,
            reach: Reach::Starting,
            hint: None,
            link_up_at: None,
            open: 0,
            total: 0,
            refused_conns: 0,
            bytes_in: 0,
            bytes_out: 0,
            rate_in: 0.0,
            rate_out: 0.0,
            last: None,
            keys: false,
        }
    }

    /// Record an event for the Last row; a repeat of the latest one counts up
    /// instead of replacing it.
    pub(crate) fn event(&mut self, stamp: &str, text: &str) {
        if let Some((s, t, n)) = self.last.as_mut() {
            if t == text {
                *s = stamp.to_string();
                *n += 1;
                return;
            }
        }
        self.last = Some((stamp.to_string(), text.to_string(), 1));
    }

    /// The panel's rows, each at most `width - 1` columns wide so none wraps.
    pub(crate) fn render(&self, now: Instant, width: usize, look: &Look<'_>) -> Vec<String> {
        use crate::ui::Tone;
        let w = width.clamp(20, 80).saturating_sub(1);
        let p = look.paint;
        // An outline circle, colored by state. U+25CB is one column in the
        // common monospace fonts (Menlo, SF Mono, DejaVu, Consolas, JetBrains
        // Mono); without a UTF-8 locale the state word stands alone.
        let dot = if look.unicode { "○ " } else { "" };
        let sep = if look.unicode { " · " } else { " - " };
        // Label column: 13 wide, dim. Narrow terminals drop the indent first.
        let narrow = w < 40;
        let label = |s: &str| {
            let cell = if narrow { format!("{s:<12}") } else { format!("  {s:<13}") };
            p(Tone::Dim, &cell)
        };
        let room = w.saturating_sub(if narrow { 12 } else { 15 });
        let fit = |s: &str| clip(s, room);
        let mut rows = Vec::new();

        // Title, with the key hints on the right when keys are live.
        let title = "tunlion forward";
        let hints = format!("q quit{sep}c copy");
        if self.keys && w >= title.len() + hints.len() + 2 {
            let gap = w - title.len() - hints.chars().count();
            rows.push(format!("{}{}{}", p(Tone::Bold, title), " ".repeat(gap), p(Tone::Dim, &hints)));
        } else {
            rows.push(p(Tone::Bold, title));
        }

        // Status: the only colored row. The word is always written out.
        let (tone, word, detail) = match &self.reach {
            Reach::Starting => (Tone::Warn, "connecting", String::new()),
            Reach::Trying { attempt, next_in } => {
                let mut d = String::new();
                if *attempt > 0 {
                    d = format!("attempt {attempt}");
                    if let Some(s) = next_in {
                        d.push_str(&format!(", next in {s}s"));
                    }
                }
                (Tone::Warn, "trying", d)
            }
            Reach::Reachable => (Tone::Ok, "reachable", String::new()),
            Reach::Refused(r) => (Tone::Err, "refused", r.clone()),
            Reach::Unreachable(r) => (Tone::Err, "unreachable", r.clone()),
        };
        let mut tail = String::new();
        if !detail.is_empty() {
            tail.push_str(&format!("  {detail}"));
        }
        if let (Reach::Reachable, Some(route)) = (&self.reach, &self.route) {
            tail.push_str(&format!("  ({route})"));
        }
        let status_plain = fit(&format!("{dot}{word}{tail}"));
        let colored_len = (dot.chars().count() + word.len()).min(status_plain.chars().count());
        let head: String = status_plain.chars().take(colored_len).collect();
        let rest: String = status_plain.chars().skip(colored_len).collect();
        rows.push(format!("{}{}{}", label("Status"), p(tone, &head), p(Tone::Dim, &rest)));

        rows.push(format!("{}{}", label("Local"), p(Tone::Accent, &fit(&format!("localhost:{}", self.lport)))));
        rows.push(format!("{}{}", label("Remote"), fit(&format!("{}:{}", self.peer, self.rport))));
        let up = match self.link_up_at {
            Some(t) if self.reach != Reach::Starting && !matches!(self.reach, Reach::Trying { .. }) => {
                fmt_clock(now.saturating_duration_since(t))
            }
            _ => "-".to_string(),
        };
        rows.push(format!("{}{}", label("Link up"), fit(&up)));
        rows.push(format!(
            "{}{}",
            label("Connections"),
            fit(&if self.refused_conns > 0 {
                format!("{} open{sep}{} total{sep}{} refused", self.open, self.total, self.refused_conns)
            } else {
                format!("{} open{sep}{} total", self.open, self.total)
            })
        ));
        let (down, upa) = if look.unicode { ("↓", "↑") } else { ("in", "out") };
        rows.push(format!(
            "{}{}",
            label("Traffic"),
            fit(&format!(
                "{down} {}/s  {upa} {}/s{sep}{} in, {} out",
                fmt_bytes(self.rate_in as u64),
                fmt_bytes(self.rate_out as u64),
                fmt_bytes(self.bytes_in),
                fmt_bytes(self.bytes_out)
            ))
        ));
        if let Some((stamp, text, n)) = &self.last {
            let rep = if *n > 1 { format!(" (x{n})") } else { String::new() };
            rows.push(format!("{}{}", label("Last"), fit(&format!("{stamp}  {text}{rep}"))));
        }
        if let Some(h) = &self.hint {
            rows.push(format!("{}{}", label("Hint"), fit(h)));
        }
        rows
    }
}

/// `s` cut to `width` columns with an ellipsis. Counts chars, which is the
/// column count for everything this panel prints.
pub(crate) fn clip(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        return s.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(width - 1).collect();
    out.push('~');
    out
}

/// `12m 04s`, `1h 03m`, `9s`. Pure.
pub(crate) fn fmt_clock(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}h {:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

/// `2 min`, `45 s`. Pure.
pub(crate) fn fmt_span(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 60 && s % 60 == 0 { format!("{} min", s / 60) } else { format!("{s} s") }
}

/// `0 B`, `812 B`, `1.2 KB`, `3.4 MB`. Pure.
pub(crate) fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if v < 10.0 { format!("{v:.1} {}", UNITS[u]) } else { format!("{v:.0} {}", UNITS[u]) }
}

/// One smoothing step of a byte rate. Pure.
pub(crate) fn next_rate(prev_rate: f64, prev_total: u64, total: u64, dt: Duration) -> f64 {
    let secs = dt.as_secs_f64();
    if secs <= 0.0 {
        return prev_rate;
    }
    let inst = total.saturating_sub(prev_total) as f64 / secs;
    let r = 0.5 * prev_rate + 0.5 * inst;
    if r < 1.0 { 0.0 } else { r }
}

/// The ready sentence, said once: no doubled address, the far port named
/// plainly. Pure.
pub(crate) fn ready_sentence(lport: u16, peer: &str, rport: u16, here: &str) -> String {
    format!("Open localhost:{lport} on {here} to reach {peer}'s port {rport}.")
}

/// What to call the local machine in a sentence.
pub(crate) fn this_machine() -> &'static str {
    if cfg!(target_os = "macos") {
        "this Mac"
    } else if cfg!(windows) {
        "this PC"
    } else {
        "this machine"
    }
}

// -------------------------------------------------------- shared handle --

/// Which surface this forward prints to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// A redrawn panel on a live terminal.
    Panel,
    /// Plain, rate-limited lines.
    Lines,
}

/// Pure: the panel needs a live stderr, a terminal on stdout too (a
/// redirected forward is a script), no `--json`, and the default verbosity or
/// above (`-q` asks for must-see lines only).
pub(crate) fn mode_from(live: bool, stdout_tty: bool, json: bool, quiet: bool) -> Mode {
    if live && stdout_tty && !json && !quiet { Mode::Panel } else { Mode::Lines }
}

struct Inner {
    panel: Panel,
    refusals: RefusalTally,
    links: LinkNotes,
    /// The panel was taken down; nothing draws it again.
    finished: bool,
    rate_at: Instant,
    rate_in_total: u64,
    rate_out_total: u64,
}

/// The forward's shared view: the accept loop, each connection and the link
/// tasks report here; in panel mode a ticker redraws it.
#[derive(Clone)]
pub(crate) struct ForwardView {
    inner: Arc<Mutex<Inner>>,
    pub mode: Mode,
    pub bytes_in: Arc<std::sync::atomic::AtomicU64>,
    pub bytes_out: Arc<std::sync::atomic::AtomicU64>,
}

fn stamp() -> String {
    // Local wall clock HH:MM, for the Last row.
    chrono::Local::now().format("%H:%M").to_string()
}

impl ForwardView {
    pub(crate) fn new(lport: u16, peer: &str, rport: u16, mode: Mode) -> Self {
        ForwardView {
            inner: Arc::new(Mutex::new(Inner {
                panel: Panel::new(lport, peer, rport),
                refusals: RefusalTally { every: Some(refused_summary_every()), ..RefusalTally::default() },
                links: LinkNotes::default(),
                finished: false,
                rate_at: Instant::now(),
                rate_in_total: 0,
                rate_out_total: 0,
            })),
            mode,
            bytes_in: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            bytes_out: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    fn peer(&self) -> (String, u16) {
        self.with(|i| (i.panel.peer.clone(), i.panel.rport))
    }

    pub(crate) fn set_keys(&self, on: bool) {
        self.with(|i| i.panel.keys = on);
    }

    /// The link to the peer is up over `route`.
    pub(crate) fn link_up(&self, route: Option<&str>) {
        let (peer, _) = self.peer();
        let note = self.with(|i| {
            if i.panel.link_up_at.is_none() || !matches!(i.panel.reach, Reach::Reachable | Reach::Refused(_)) {
                i.panel.link_up_at = Some(Instant::now());
            }
            if let Some(r) = route {
                i.panel.route = Some(r.to_string());
            }
            if !matches!(i.panel.reach, Reach::Refused(_)) {
                i.panel.reach = Reach::Reachable;
            }
            i.links.recovered(&peer, Instant::now())
        });
        if self.mode == Mode::Lines {
            if let Some(n) = note {
                crate::ui::say(&n);
            }
        }
    }

    /// The link is down; `attempt`/`next_in` when the caller is the one retrying.
    pub(crate) fn link_down(&self, attempt: u32, next_in: Option<u64>) {
        let (peer, _) = self.peer();
        let note = self.with(|i| {
            let was_up = !matches!(i.panel.reach, Reach::Starting | Reach::Trying { .. });
            i.panel.reach = Reach::Trying { attempt, next_in };
            i.panel.link_up_at = None;
            if was_up {
                i.panel.event(&stamp(), &format!("link to {peer} dropped"));
                i.links.lost(&peer, Instant::now())
            } else {
                None
            }
        });
        if self.mode == Mode::Lines {
            if let Some(n) = note {
                crate::ui::say(&n);
            }
        }
    }

    /// A connection was refused. Prints per the collapse rules on a plain
    /// stream, and counts it on the panel.
    pub(crate) fn refused(&self, reason: &str) {
        self.refused_as(reason, true);
    }

    fn refused_as(&self, reason: &str, conn: bool) {
        let (peer, rport) = self.peer();
        let meaning = refusal_meaning(&peer, rport, reason);
        let note = self.with(|i| {
            i.panel.reach = Reach::Refused(refusal_short(reason));
            i.panel.hint = Some(match crate::l2::classify_forward_refusal(reason) {
                crate::l2::ForwardRefusal::NothingListening => {
                    format!("nothing listens on {peer}:{rport}; start it there")
                }
                _ => meaning.clone(),
            });
            if conn {
                i.panel.refused_conns += 1;
                i.panel.event(&stamp(), "connection refused");
            } else {
                i.panel.event(&stamp(), "test connection refused");
            }
            i.refusals.refused(Instant::now())
        });
        if self.mode == Mode::Lines {
            match note {
                RefusalNote::First => crate::ui::critical(&format!("tunlion: {peer}:{rport} refused: {meaning}")),
                RefusalNote::Still { count, secs } => crate::ui::critical(&format!(
                    "tunlion: {peer}:{rport} still refused, {count} tries in {secs} s"
                )),
                RefusalNote::Quiet => {}
            }
        }
    }

    /// A probe found the far port refusing, before any client asked. Same
    /// state as a refusal, but not counted as a connection.
    pub(crate) fn probe_refused(&self, reason: &str) {
        // A re-probe of a port already known to refuse changes nothing and
        // is not a try anyone made: it must not inflate the count.
        if self.is_refused() {
            return;
        }
        self.refused_as(reason, false);
    }

    /// A connection (or, with `probe`, a test connection) got through to the
    /// far port. A real connection prints its one "connected" line the first
    /// time (and the first time after refusals); a probe only turns the state
    /// green, and says so on a plain stream when it ends a refusal streak.
    pub(crate) fn answered(&self, probe: bool) {
        let (peer, rport) = self.peer();
        let line = self.with(|i| {
            if matches!(i.panel.reach, Reach::Refused(_) | Reach::Unreachable(_) | Reach::Starting | Reach::Trying { .. }) {
                i.panel.reach = Reach::Reachable;
            }
            i.panel.hint = None;
            if i.panel.link_up_at.is_none() {
                i.panel.link_up_at = Some(Instant::now());
            }
            if probe {
                if i.refusals.cleared() {
                    i.panel.event(&stamp(), "answering now");
                    return Some(format!("tunlion: {peer}:{rport} is answering now"));
                }
                return None;
            }
            if i.refusals.answered() {
                i.panel.event(&stamp(), "connected");
                return Some(format!("tunlion: connected: {peer}:{rport} is answering"));
            }
            None
        });
        if let (Some(l), Mode::Lines) = (line, self.mode) {
            crate::ui::say(&l);
        }
    }

    /// No answer within the bound.
    pub(crate) fn unreachable(&self, line: &str, short: &str) {
        let (peer, _) = self.peer();
        let first = self.with(|i| {
            let first = !matches!(i.panel.reach, Reach::Unreachable(_));
            i.panel.reach = Reach::Unreachable(short.to_string());
            i.panel.hint = Some(format!("check that {peer} is online: tunlion reach {peer}"));
            i.panel.event(&stamp(), "connection closed, no answer");
            first
        });
        if first && self.mode == Mode::Lines {
            crate::ui::critical(line);
        }
    }

    /// A local connection that was answered with a refusal before it was
    /// served (the warm path refuses before `conn_open`): it still counts
    /// toward the total.
    pub(crate) fn conn_tried(&self) {
        self.with(|i| i.panel.total += 1);
    }

    pub(crate) fn conn_open(&self) {
        self.with(|i| {
            i.panel.open += 1;
            i.panel.total += 1;
        });
    }

    pub(crate) fn conn_close(&self, bytes: u64) {
        self.with(|i| {
            i.panel.open = i.panel.open.saturating_sub(1);
            if bytes > 0 {
                i.panel.event(&stamp(), &format!("connection closed ({})", fmt_bytes(bytes)));
            }
        });
    }

    pub(crate) fn note(&self, text: &str) {
        self.with(|i| i.panel.event(&stamp(), text));
    }

    pub(crate) fn is_refused(&self) -> bool {
        self.with(|i| matches!(i.panel.reach, Reach::Refused(_)))
    }

    /// Update rates and draw the panel (panel mode only).
    pub(crate) fn draw(&self) {
        if self.mode != Mode::Panel {
            return;
        }
        use std::sync::atomic::Ordering::Relaxed;
        let (bi, bo) = (self.bytes_in.load(Relaxed), self.bytes_out.load(Relaxed));
        let now = Instant::now();
        self.with(|i| {
            if i.finished {
                return;
            }
            let dt = now.saturating_duration_since(i.rate_at);
            if dt >= Duration::from_millis(400) {
                i.panel.rate_in = next_rate(i.panel.rate_in, i.rate_in_total, bi, dt);
                i.panel.rate_out = next_rate(i.panel.rate_out, i.rate_out_total, bo, dt);
                i.rate_at = now;
                i.rate_in_total = bi;
                i.rate_out_total = bo;
            }
            i.panel.bytes_in = bi;
            i.panel.bytes_out = bo;
            let paint = |t: crate::ui::Tone, s: &str| crate::ui::paint(t, s);
            let look = Look { unicode: crate::ui::caps().unicode, paint: &paint };
            let rows = i.panel.render(now, crate::codeentry::term_width(), &look);
            // Drawn under the view's lock, so a concurrent `finish` can never
            // be followed by one more frame.
            crate::ui::block_show(&rows);
        });
    }

    /// End the panel: leave a final plain summary in its place.
    pub(crate) fn finish(&self) {
        if self.mode != Mode::Panel {
            return;
        }
        use std::sync::atomic::Ordering::Relaxed;
        let Some((peer, rport, total)) = self.with(|i| {
            if std::mem::replace(&mut i.finished, true) {
                return None;
            }
            crate::ui::block_end();
            Some((i.panel.peer.clone(), i.panel.rport, i.panel.total))
        }) else {
            return;
        };
        crate::ui::say(&format!(
            "tunlion: forward to {peer}:{rport} stopped: {total} connection{}, {} in, {} out",
            if total == 1 { "" } else { "s" },
            fmt_bytes(self.bytes_in.load(Relaxed)),
            fmt_bytes(self.bytes_out.load(Relaxed))
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_streak_is_explained_once_then_counted() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert_eq!(t.refused(t0), RefusalNote::First);
        for k in 1..20u64 {
            assert_eq!(t.refused(t0 + Duration::from_secs(k)), RefusalNote::Quiet, "try {k}");
        }
        assert_eq!(
            t.refused(t0 + Duration::from_secs(40)),
            RefusalNote::Still { count: 21, secs: 40 }
        );
        assert_eq!(t.refused(t0 + Duration::from_secs(41)), RefusalNote::Quiet);
        assert_eq!(
            t.refused(t0 + Duration::from_secs(70)),
            RefusalNote::Still { count: 23, secs: 70 }
        );
    }

    #[test]
    fn the_first_answer_and_the_first_after_refusals_are_told() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert!(t.answered(), "the first answer is told");
        assert!(!t.answered(), "later answers are not");
        assert_eq!(t.refused(t0), RefusalNote::First);
        assert!(t.answered(), "an answer after refusals is told");
        assert_eq!(t.refused(t0), RefusalNote::First, "a new streak explains again");
    }

    #[test]
    fn a_probe_ends_a_streak_without_spending_the_first_answer() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert!(!t.cleared(), "nothing to clear");
        assert_eq!(t.refused(t0), RefusalNote::First);
        assert!(t.cleared(), "the streak ended");
        assert!(t.answered(), "the first real answer is still told");
    }

    #[test]
    fn a_flapping_link_is_folded_not_scrolled() {
        let t0 = Instant::now();
        let s = |k: u64| t0 + Duration::from_secs(k);
        let mut n = LinkNotes::default();
        assert!(n.lost("dovm", s(0)).unwrap().contains("dropped"));
        assert!(n.recovered("dovm", s(2)).unwrap().contains("is back"));
        // Six more flaps inside the window: nothing printed.
        for k in 0..6 {
            assert_eq!(n.lost("dovm", s(10 + k * 5)), None);
            assert_eq!(n.recovered("dovm", s(12 + k * 5)), None);
        }
        // After the window, the next recovery reports the fold.
        let line = n.recovered("dovm", s(70)).unwrap();
        assert!(line.contains("dropped 6 more times"), "{line}");
        assert_eq!(n.recovered("dovm", s(71)), None, "said once");
    }

    #[test]
    fn a_quiet_link_says_nothing() {
        let mut n = LinkNotes::default();
        assert_eq!(n.recovered("dovm", Instant::now()), None);
    }

    fn plain(_: crate::ui::Tone, s: &str) -> String {
        s.to_string()
    }

    #[test]
    fn the_panel_is_label_value_rows_within_the_width() {
        let now = Instant::now();
        let mut p = Panel::new(13389, "dovm", 13389);
        p.keys = true;
        p.reach = Reach::Reachable;
        p.route = Some("direct".into());
        p.link_up_at = Some(now - Duration::from_secs(724));
        p.open = 2;
        p.total = 17;
        p.rate_in = 1.2 * 1024.0 * 1024.0;
        p.rate_out = 80.0 * 1024.0;
        p.event("10:42", "connection closed (2.1 MB)");
        for unicode in [true, false] {
            let look = Look { unicode, paint: &plain };
            let rows = p.render(now, 80, &look);
            for r in &rows {
                assert!(r.chars().count() < 80, "{r:?}");
            }
            let all = rows.join("\n");
            assert!(all.contains("reachable") && all.contains("(direct)"), "{all}");
            assert!(all.contains("localhost:13389") && all.contains("dovm:13389"), "{all}");
            assert!(all.contains("12m 04s") && all.contains("2 open") && all.contains("17 total"), "{all}");
            assert!(all.contains("q quit") && all.contains("c copy"), "{all}");
            assert!(!all.contains("Hint"), "no hint while reachable: {all}");
            assert!(rows.len() <= 9);
        }
    }

    #[test]
    fn a_refused_panel_names_the_state_and_the_fix_in_words() {
        let now = Instant::now();
        let mut p = Panel::new(13389, "dovm", 13389);
        p.reach = Reach::Refused("nothing listening".into());
        p.hint = Some("nothing listens on dovm:13389; start it there".into());
        p.total = 6;
        p.refused_conns = 6;
        let look = Look { unicode: false, paint: &plain };
        let all = p.render(now, 80, &look).join("\n");
        assert!(all.contains("Status       refused  nothing listening"), "{all}");
        assert!(all.contains("0 open - 6 total - 6 refused"), "{all}");
        assert!(all.contains("Hint") && all.contains("start it there"), "{all}");
        assert!(all.contains("Link up      -"), "{all}");
    }

    #[test]
    fn trying_shows_the_attempt_and_the_wait() {
        let mut p = Panel::new(8080, "dovm", 80);
        p.reach = Reach::Trying { attempt: 3, next_in: Some(4) };
        let look = Look { unicode: true, paint: &plain };
        let all = p.render(Instant::now(), 80, &look).join("\n");
        assert!(all.contains("○ trying  attempt 3, next in 4s"), "{all}");
    }

    #[test]
    fn a_narrow_terminal_never_wraps() {
        let mut p = Panel::new(13389, "a-very-long-device-name-indeed", 13389);
        p.reach = Reach::Refused("connection refused by the remote operating system".into());
        p.hint = Some("nothing listens on a-very-long-device-name-indeed:13389; start it there".into());
        let look = Look { unicode: true, paint: &plain };
        for w in [24usize, 32, 40, 60] {
            for r in p.render(Instant::now(), w, &look) {
                assert!(r.chars().count() < w, "w={w} {r:?}");
            }
        }
    }

    #[test]
    fn color_only_touches_the_state() {
        use crate::ui::Tone;
        let tag = |t: Tone, s: &str| match t {
            Tone::Ok => format!("<ok>{s}</ok>"),
            Tone::Err => format!("<err>{s}</err>"),
            Tone::Warn => format!("<warn>{s}</warn>"),
            _ => s.to_string(),
        };
        let mut p = Panel::new(1, "d", 2);
        p.reach = Reach::Reachable;
        let look = Look { unicode: true, paint: &tag };
        let rows = p.render(Instant::now(), 80, &look);
        let colored: Vec<_> = rows.iter().filter(|r| r.contains("<ok>") || r.contains("<err>") || r.contains("<warn>")).collect();
        assert_eq!(colored.len(), 1, "{rows:?}");
        assert!(colored[0].contains("<ok>○ reachable</ok>"), "{rows:?}");
    }

    #[test]
    fn repeated_events_count_up() {
        let mut p = Panel::new(1, "d", 2);
        p.event("10:00", "connection refused");
        p.event("10:01", "connection refused");
        p.event("10:02", "connection refused");
        assert_eq!(p.last, Some(("10:02".into(), "connection refused".into(), 3)));
        p.event("10:03", "connected");
        assert_eq!(p.last.as_ref().unwrap().2, 1);
    }

    #[test]
    fn the_ready_sentence_names_each_address_once() {
        let s = ready_sentence(13389, "dovm", 13389, "this Mac");
        assert_eq!(s, "Open localhost:13389 on this Mac to reach dovm's port 13389.");
    }

    #[test]
    fn formats() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(2048), "2.0 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024 + 300_000), "5.3 MB");
        assert_eq!(fmt_clock(Duration::from_secs(724)), "12m 04s");
        assert_eq!(fmt_clock(Duration::from_secs(3780)), "1h 03m");
        assert_eq!(fmt_clock(Duration::from_secs(9)), "9s");
        assert_eq!(fmt_span(Duration::from_secs(60)), "1 min");
        assert_eq!(next_rate(0.0, 0, 1000, Duration::from_secs(1)), 500.0);
        assert_eq!(next_rate(10.0, 5, 5, Duration::from_secs(1)), 5.0);
    }

    #[test]
    fn the_panel_is_for_live_interactive_runs_only() {
        assert_eq!(mode_from(true, true, false, false), Mode::Panel);
        assert_eq!(mode_from(false, true, false, false), Mode::Lines, "pipe or dumb");
        assert_eq!(mode_from(true, false, false, false), Mode::Lines, "stdout redirected");
        assert_eq!(mode_from(true, true, true, false), Mode::Lines, "--json");
        assert_eq!(mode_from(true, true, false, true), Mode::Lines, "-q");
    }

    #[test]
    fn refusal_meaning_says_what_to_do() {
        let m = refusal_meaning("dovm", 13389, "Connection refused (os error 111)");
        assert_eq!(m, "nothing is listening on dovm port 13389. Start the service there, or check the port.");
    }
}
