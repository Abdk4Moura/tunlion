//! What `tunlion forward` shows while it runs.
//!
//! At a terminal the forward is a small STATUS PANEL redrawn in place (the
//! ngrok console layout, the Vite ready block's restraint): label/value rows,
//! nothing scrolling. Color carries state and nothing else: green reachable,
//! amber trying, red refused or unreachable, and the state is also written out
//! as a word so it reads without color (NO_COLOR, `--color never`, a
//! color-blind reader). Everything else is the terminal's own ink or dim.
//!
//! Piped, under `-q`, on a dumb terminal, in the background (`&`, `bg`), or on
//! a terminal under 20 columns, the forward prints plain lines, and the same
//! state decides which of them are worth printing: a refusal is explained ONCE
//! (again only when its reason changes) and then only counted, a flapping link
//! is folded into one line per window, and the exit prints a final count.
//!
//! Two states are kept apart on purpose. The LINK (is there a path to the
//! peer) and the FAR PORT (did the peer's port answer) change for different
//! reasons: a missed ping says nothing about the port, and a link coming back
//! says nothing about a port that refused. The Status row combines them, and
//! only a real answer (a connection or a probe) turns a refused port green.
//!
//! The decisions (`RefusalTally`, `LinkNotes`, `PingMisses`) and the rendering
//! (`Panel::render`) are pure so they are tested without a terminal;
//! `ForwardView` is the shared, locked handle the accept loop and the link
//! tasks report into.

#![cfg_attr(not(feature = "forward-server"), allow(dead_code))]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use unicode_width::UnicodeWidthStr;

/// How often a still-refused forward may say so again on a plain stream.
pub(crate) const REFUSED_SUMMARY_EVERY: Duration = Duration::from_secs(30);
/// How long link drops are folded before a plain stream hears of them again.
pub(crate) const LINK_NOTE_WINDOW: Duration = Duration::from_secs(60);
/// Consecutive failed pings before the daemon's link counts as down. One
/// missed pong on a busy or relayed link is not an outage.
pub(crate) const PING_MISSES_DOWN: u32 = 3;
/// Below this many columns the panel cannot hold its rows: plain lines.
pub(crate) const PANEL_MIN_WIDTH: usize = 20;

// ------------------------------------------------------------ refusals --

/// What to print for one refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RefusalNote {
    /// The first refusal of a streak, or one whose reason changed: explain it.
    First,
    /// Counted, not printed.
    Quiet,
    /// A periodic count: `count` refused connections in this streak over `secs`.
    Still { count: u64, secs: u64 },
}

/// Collapses a run of identical refusals into one explanation and a periodic
/// count, and notices the first connection that gets through. Only refused
/// CONNECTIONS are counted; a probe can open or explain a streak but is not a
/// try anyone made. Pure.
#[derive(Debug, Default, Clone)]
pub(crate) struct RefusalTally {
    streak_start: Option<Instant>,
    reason: Option<String>,
    count: u64,
    last_said: Option<Instant>,
    answered_once: bool,
}

impl RefusalTally {
    /// Open or continue a streak with `reason`. True when it must be
    /// explained: no streak yet, or a different reason than the last one.
    fn open(&mut self, reason: &str, now: Instant) -> bool {
        let reason = reason.trim();
        let changed = self.reason.as_deref() != Some(reason);
        if self.streak_start.is_none() || changed {
            self.streak_start = Some(now);
            self.reason = Some(reason.to_string());
            self.count = 0;
            self.last_said = Some(now);
            return true;
        }
        false
    }

    /// A connection was refused with `reason`.
    pub(crate) fn refused(&mut self, reason: &str, now: Instant) -> RefusalNote {
        let first = self.open(reason, now);
        self.count += 1;
        if first {
            return RefusalNote::First;
        }
        let since = self.last_said.map(|t| now.saturating_duration_since(t)).unwrap_or_default();
        if since >= REFUSED_SUMMARY_EVERY {
            self.last_said = Some(now);
            return RefusalNote::Still {
                count: self.count,
                secs: self.streak_start.map(|s| now.saturating_duration_since(s).as_secs()).unwrap_or(0),
            };
        }
        RefusalNote::Quiet
    }

    /// A probe was refused with `reason`: explained when new, never counted.
    pub(crate) fn probe_refused(&mut self, reason: &str, now: Instant) -> RefusalNote {
        if self.open(reason, now) { RefusalNote::First } else { RefusalNote::Quiet }
    }

    /// A connection was answered. True when that deserves its one line: the
    /// first answer ever, or the first after a streak of refusals.
    pub(crate) fn answered(&mut self) -> bool {
        let tell = !self.answered_once || self.streak_start.is_some();
        self.answered_once = true;
        self.clear();
        tell
    }

    /// A probe was answered: end any streak without spending the first real
    /// answer. True when a streak ended.
    pub(crate) fn cleared(&mut self) -> bool {
        let had = self.streak_start.is_some();
        self.clear();
        had
    }

    fn clear(&mut self) {
        self.streak_start = None;
        self.reason = None;
        self.count = 0;
        self.last_said = None;
    }
}

/// The one-line meaning of a refusal reason, and what to do about it.
pub(crate) fn refusal_meaning(peer: &crate::device_names::DeviceAddr, rport: u16, reason: &str) -> String {
    match crate::l2::classify_forward_words(reason) {
        crate::l2::ForwardRefusal::NothingListening => format!(
            "nothing is listening on {peer} port {rport}. Start the service there, or check the port.",
            peer = peer.shown()
        ),
        crate::l2::ForwardRefusal::Policy => format!("{peer} does not allow this forward: {}", reason.trim(), peer = peer.shown()),
        crate::l2::ForwardRefusal::Transient => format!("{peer} could not open port {rport}: {}", reason.trim(), peer = peer.shown()),
    }
}

/// The short form of a refusal for the panel's Status row. Pure.
pub(crate) fn refusal_short(reason: &str) -> String {
    match crate::l2::classify_forward_words(reason) {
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
    pub(crate) fn lost(&mut self, peer: &crate::device_names::DeviceAddr, now: Instant) -> Option<String> {
        if self.quiet(now) {
            self.folded += 1;
            return None;
        }
        self.last_said = Some(now);
        self.said_lost = true;
        Some(format!("tunlion: link to {peer} dropped, reconnecting", peer = peer.shown()))
    }

    pub(crate) fn recovered(&mut self, peer: &crate::device_names::DeviceAddr, now: Instant) -> Option<String> {
        if self.said_lost {
            // The answer to a loss we announced is always worth its line.
            self.said_lost = false;
            self.last_said = Some(now);
            return Some(format!("tunlion: link to {peer} is back", peer = peer.shown()));
        }
        if self.folded == 0 || self.quiet(now) {
            return None;
        }
        let n = std::mem::take(&mut self.folded);
        self.last_said = Some(now);
        Some(format!(
            "tunlion: link to {peer} is back (it dropped {n} more time{} in the last {})",
            if n == 1 { "" } else { "s" },
            fmt_span(LINK_NOTE_WINDOW),
            peer = peer.shown()
        ))
    }

    fn quiet(&self, now: Instant) -> bool {
        self.last_said.is_some_and(|t| now.saturating_duration_since(t) < LINK_NOTE_WINDOW)
    }
}

/// A link transition decided from a run of pings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PingTurn {
    Up,
    Down,
}

/// Debounces the daemon's ping: one answer brings the link up, but only
/// `PING_MISSES_DOWN` misses in a row take it down. Pure.
#[derive(Debug, Default, Clone)]
pub(crate) struct PingMisses {
    up: bool,
    misses: u32,
}

impl PingMisses {
    pub(crate) fn new(up: bool) -> Self {
        PingMisses { up, misses: 0 }
    }

    pub(crate) fn observe(&mut self, ok: bool) -> Option<PingTurn> {
        if ok {
            self.misses = 0;
            if !self.up {
                self.up = true;
                return Some(PingTurn::Up);
            }
            return None;
        }
        self.misses += 1;
        if self.up && self.misses >= PING_MISSES_DOWN {
            self.up = false;
            return Some(PingTurn::Down);
        }
        None
    }
}

// ---------------------------------------------------------------- keys --

/// Turns bytes read from the terminal into key presses. A paste is never a
/// key: text between ESC[200~ and ESC[201~ (bracketed paste) is skipped
/// whatever the read sizes, and so is an unbracketed burst of several keys in
/// one read. Escape sequences (arrows, Alt+key) are skipped whole, even when a
/// read splits them. Pure.
#[derive(Debug, Default, Clone)]
pub(crate) struct KeyParser {
    in_paste: bool,
    esc: Vec<u8>,
    /// When the pending escape began: a lone Esc press is dropped after
    /// `ESC_TIMEOUT` instead of swallowing the next key.
    esc_at: Option<Instant>,
}

/// How long the bytes of one escape sequence may take to arrive.
pub(crate) const ESC_TIMEOUT: Duration = Duration::from_millis(50);

impl KeyParser {
    pub(crate) fn feed(&mut self, buf: &[u8], now: Instant) -> Vec<u8> {
        if !self.esc.is_empty() && self.esc_at.is_some_and(|t| now.saturating_duration_since(t) > ESC_TIMEOUT) {
            self.esc.clear();
        }
        let mut keys = Vec::new();
        for &b in buf {
            if !self.esc.is_empty() || b == 0x1b {
                if self.esc.is_empty() {
                    self.esc_at = Some(now);
                }
                self.esc.push(b);
                if self.esc.len() == 2 && self.esc[1] != b'[' {
                    // ESC + key (Alt+key): neither is a key press.
                    self.esc.clear();
                } else if self.esc.len() >= 3 && (0x40..=0x7e).contains(&b) {
                    match self.esc.as_slice() {
                        b"\x1b[200~" => self.in_paste = true,
                        b"\x1b[201~" => self.in_paste = false,
                        _ => {}
                    }
                    self.esc.clear();
                } else if self.esc.len() > 16 {
                    self.esc.clear();
                }
                continue;
            }
            if !self.in_paste {
                keys.push(b);
            }
        }
        if keys.len() > 1 {
            // Several keys in one read: an unbracketed paste, not a press.
            keys.clear();
        }
        keys
    }
}

/// Whether a panic on `thread` ends the process: one on the main thread does
/// (the forward runs there); one in a runtime worker only ends its task, so
/// the terminal must be left as the live panel needs it. Pure.
pub(crate) fn panic_ends_process(thread: Option<&str>) -> bool {
    // `tunlion-main` is the thread `main` runs the command on (main.rs, for
    // its larger stack); a plain `main` covers a build that does not.
    matches!(thread, Some("main") | Some("tunlion-main"))
}

// --------------------------------------------------------------- panel --

/// The path to the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkState {
    /// Bringing the link up for the first time.
    Starting,
    /// Up since the panel's `link_up_at`.
    Up,
    /// No link: attempts are being made (`attempt` 0 when someone else, the
    /// daemon, is the one retrying).
    Trying { attempt: u32, next_in: Option<u64> },
}

/// What the peer's target port last said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortState {
    /// Not asked yet, or no conclusive answer.
    Unknown,
    /// A connection or probe got through.
    Answering,
    /// The link dropped and came back with no fresh answer from the port.
    Unchecked,
    /// The peer answered and said no (the raw reason).
    Refused(String),
    /// A connection waited out the bound with no answer.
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
    pub link: LinkState,
    pub port: PortState,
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

/// The Status row's tone, word and detail, from the two states. Pure.
///
/// An unreachable port wins (a connection gave up); then a missing link
/// (amber, attempts are being made); then a refusing port (red); otherwise
/// green. A link coming back never hides a refusal: only an answer clears it.
pub(crate) fn status_of(link: &LinkState, port: &PortState) -> (crate::ui::Tone, &'static str, String) {
    use crate::ui::Tone;
    match (port, link) {
        (PortState::Unreachable(r), _) => (Tone::Err, "unreachable", r.clone()),
        (_, LinkState::Starting) => (Tone::Warn, "connecting", String::new()),
        (_, LinkState::Trying { attempt, next_in }) => {
            let mut d = String::new();
            if *attempt > 0 {
                d = format!("attempt {attempt}");
                if let Some(s) = next_in {
                    d.push_str(&format!(", next in {s}s"));
                }
            }
            (Tone::Warn, "trying", d)
        }
        (PortState::Refused(r), _) => (Tone::Err, "refused", refusal_short(r)),
        // Neither green nor red: nothing has answered since the link came back.
        (PortState::Unchecked, _) => (Tone::Bold, "link back", "not checked".to_string()),
        _ => (Tone::Ok, "reachable", String::new()),
    }
}

/// The Hint row, when the state needs one. Pure.
pub(crate) fn hint_of(peer: &crate::device_names::DeviceAddr, rport: u16, link: &LinkState, port: &PortState) -> Option<String> {
    match (port, link) {
        (PortState::Unreachable(_), _) => Some(format!("check that {peer} is online: tunlion reach {peer}", peer = peer.shown())),
        (PortState::Refused(r), LinkState::Up) => Some(match crate::l2::classify_forward_words(r) {
            crate::l2::ForwardRefusal::NothingListening => {
                format!("nothing listens on {peer}:{rport}; start it there", peer = peer.shown())
            }
            _ => refusal_meaning(peer, rport, r),
        }),
        _ => None,
    }
}

impl Panel {
    pub(crate) fn new(lport: u16, peer: &crate::device_names::DeviceAddr, rport: u16) -> Self {
        Panel {
            lport,
            peer: peer.shown(),
            rport,
            route: None,
            link: LinkState::Starting,
            port: PortState::Unknown,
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

    /// The panel's rows, each narrower than `width` columns so none wraps.
    pub(crate) fn render(&self, now: Instant, width: usize, look: &Look<'_>) -> Vec<String> {
        use crate::ui::Tone;
        let w = width.clamp(PANEL_MIN_WIDTH, 80).saturating_sub(1);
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
        if self.keys && w >= title.width() + hints.width() + 2 {
            let gap = w - title.width() - hints.width();
            rows.push(format!("{}{}{}", p(Tone::Bold, title), " ".repeat(gap), p(Tone::Dim, &hints)));
        } else {
            rows.push(p(Tone::Bold, &clip(title, w)));
        }

        // Status: the only colored row. The word is always written out.
        let (tone, word, detail) = status_of(&self.link, &self.port);
        let mut tail = String::new();
        if !detail.is_empty() {
            tail.push_str(&format!("  {detail}"));
        }
        if let (Tone::Ok, Some(route)) = (tone, &self.route) {
            tail.push_str(&format!("  ({route})"));
        }
        let status_plain = fit(&format!("{dot}{word}{tail}"));
        let colored_len = (dot.chars().count() + word.len()).min(status_plain.chars().count());
        let head: String = status_plain.chars().take(colored_len).collect();
        let rest: String = status_plain.chars().skip(colored_len).collect();
        rows.push(format!("{}{}{}", label("Status"), p(tone, &head), p(Tone::Dim, &rest)));

        rows.push(format!("{}{}", label("Local"), p(Tone::Accent, &fit(&format!("localhost:{}", self.lport)))));
        rows.push(format!("{}{}", label("Remote"), fit(&format!("{}:{}", self.peer, self.rport))));
        let up = match (self.link_up_at, &self.link) {
            (Some(t), LinkState::Up) => fmt_clock(now.saturating_duration_since(t)),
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
        if let Some(h) = hint_of(&crate::device_names::DeviceAddr::new(self.peer.as_str()), self.rport, &self.link, &self.port) {
            rows.push(format!("{}{}", label("Hint"), fit(&h)));
        }
        rows
    }
}

/// `s` cut to `width` terminal columns with a `~` marking the cut. Measured
/// with Unicode display widths, so a wide character never overflows the row.
pub(crate) fn clip(s: &str, width: usize) -> String {
    if s.width() <= width {
        return s.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
        if used + cw > width - 1 {
            break;
        }
        out.push(c);
        used += cw;
    }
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

/// See `ForwardView::should_probe_on_reconnect`. Pure.
pub(crate) fn reconnect_probe_wanted(open: u64, answered_conn: bool) -> bool {
    open == 0 && !answered_conn
}

/// The ready sentence, said once: no doubled address, the far port named
/// plainly. Pure.
pub(crate) fn ready_sentence(lport: u16, peer: &crate::device_names::DeviceAddr, rport: u16, here: &str) -> String {
    format!("Open localhost:{lport} on {here} to reach {peer}'s port {rport}.", peer = peer.shown())
}

/// What a forward that is listening but has NOT reached the peer says. It
/// must not claim "ready": nothing has answered yet. Pure.
pub(crate) fn listening_no_link_line(lport: u16, peer: &crate::device_names::DeviceAddr, rport: u16) -> String {
    format!(
        "tunlion: listening on localhost:{lport} for {peer}'s port {rport}; no link to {peer} yet, one opens on the first connection (check with `tunlion reach {peer}`)",
        peer = peer.shown()
    )
}

/// The exit summary. Pure.
pub(crate) fn summary_line(peer: &crate::device_names::DeviceAddr, rport: u16, total: u64, refused: u64, bin: u64, bout: u64) -> String {
    let refused = if refused > 0 { format!(" ({refused} refused)") } else { String::new() };
    format!(
        "tunlion: forward to {peer}:{rport} stopped: {total} connection{}{refused}, {} in, {} out",
        if total == 1 { "" } else { "s" },
        fmt_bytes(bin),
        fmt_bytes(bout),
        peer = peer.shown()
    )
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

/// Which surface this forward asks for at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// A redrawn panel on a live terminal.
    Panel,
    /// Plain, rate-limited lines.
    Lines,
}

/// Pure: the panel needs a live stderr, a terminal on stdout too (a
/// redirected forward is a script), no `--json`, the default verbosity or
/// above (`-q` asks for must-see lines only), and the terminal's foreground
/// (a `forward ... &` must never redraw over the shell's prompt).
pub(crate) fn mode_from(live: bool, stdout_tty: bool, json: bool, quiet: bool, foreground: bool) -> Mode {
    if live && stdout_tty && !json && !quiet && foreground { Mode::Panel } else { Mode::Lines }
}

struct Inner {
    panel: Panel,
    refusals: RefusalTally,
    links: LinkNotes,
    /// The forward is ending; nothing draws the panel again.
    finished: bool,
    /// A real connection got through since the last refusal: the far service
    /// is known to work, so a reconnect needs no probe.
    answered_conn: bool,
    rate_at: Instant,
    rate_in_total: u64,
    rate_out_total: u64,
}

/// The forward's shared view: the accept loop, each connection and the link
/// tasks report here; while the panel is on, a ticker redraws it.
#[derive(Clone)]
pub(crate) struct ForwardView {
    inner: Arc<Mutex<Inner>>,
    /// The panel is drawn right now. Off at start for Lines mode, and turned
    /// off while suspended, backgrounded or too narrow; lines print instead.
    panel_on: Arc<AtomicBool>,
    pub bytes_in: Arc<std::sync::atomic::AtomicU64>,
    pub bytes_out: Arc<std::sync::atomic::AtomicU64>,
}

fn stamp() -> String {
    // Local wall clock HH:MM, for the Last row.
    chrono::Local::now().format("%H:%M").to_string()
}

impl ForwardView {
    pub(crate) fn new(lport: u16, peer: &crate::device_names::DeviceAddr, rport: u16, mode: Mode) -> Self {
        ForwardView {
            inner: Arc::new(Mutex::new(Inner {
                panel: Panel::new(lport, peer, rport),
                refusals: RefusalTally::default(),
                links: LinkNotes::default(),
                finished: false,
                answered_conn: false,
                rate_at: Instant::now(),
                rate_in_total: 0,
                rate_out_total: 0,
            })),
            panel_on: Arc::new(AtomicBool::new(mode == Mode::Panel)),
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

    /// Whether this forward prints plain lines right now.
    pub(crate) fn lines(&self) -> bool {
        !self.panel_on.load(Ordering::SeqCst)
    }

    pub(crate) fn panel_is_on(&self) -> bool {
        self.panel_on.load(Ordering::SeqCst)
    }

    /// The forward is ending.
    pub(crate) fn is_finished(&self) -> bool {
        self.with(|i| i.finished)
    }

    /// Whether a link that came back should get a probe of the far port. Not
    /// while connections are open (a single-accept service is busy with one,
    /// and a probe would fail and paint it red mid-session), and not once a
    /// real connection got through (the service is known to work).
    pub(crate) fn should_probe_on_reconnect(&self) -> bool {
        self.with(|i| reconnect_probe_wanted(i.panel.open, i.answered_conn))
    }

    pub(crate) fn set_keys(&self, on: bool) {
        self.with(|i| i.panel.keys = on);
    }

    /// Stop drawing. `erase` takes the panel off the screen (only when this
    /// process still owns the terminal's foreground); otherwise it is left as
    /// it is, so nothing writes over a shell that took the terminal back.
    pub(crate) fn panel_off(&self, erase: bool) {
        self.with(|_| {
            if self.panel_on.swap(false, Ordering::SeqCst) {
                if erase { crate::ui::block_end() } else { crate::ui::block_forget() }
            }
        });
    }

    /// Start drawing again, as a fresh block at the cursor.
    pub(crate) fn panel_on(&self) {
        let fin = self.with(|i| i.finished);
        if !fin && !self.panel_on.swap(true, Ordering::SeqCst) {
            crate::ui::block_forget();
            self.draw();
        }
    }

    /// Say `line` on a plain stream (the panel shows the state instead).
    fn tell(&self, line: &str, critical: bool) {
        if self.lines() {
            if critical { crate::ui::critical(line) } else { crate::ui::say(line) }
        }
    }

    /// The link to the peer is up over `route`.
    pub(crate) fn link_up(&self, route: Option<&str>) {
        let (peer, _) = self.peer();
        let (note, route_note) = self.with(|i| {
            if i.panel.link != LinkState::Up {
                i.panel.link = LinkState::Up;
                i.panel.link_up_at = Some(Instant::now());
            }
            let mut route_note = None;
            if let Some(r) = route {
                if i.panel.route.as_deref() != Some(r) {
                    if let Some(old) = i.panel.route.replace(r.to_string()) {
                        i.panel.event(&stamp(), &format!("route {old} -> {r}"));
                        route_note = Some(format!("tunlion: link to {peer} now over {r} (was {old})", peer = crate::device_names::shown(&peer)));
                    }
                }
            }
            (i.links.recovered(&crate::device_names::DeviceAddr::new(peer.as_str()), Instant::now()), route_note)
        });
        if let Some(n) = note {
            self.tell(&n, false);
        }
        if let Some(n) = route_note {
            self.tell(&n, false);
        }
    }

    /// The link is down; `attempt`/`next_in` when the caller is the one retrying.
    /// The far port's state is left alone: a lost link says nothing about it.
    pub(crate) fn link_down(&self, attempt: u32, next_in: Option<u64>) {
        let (peer, _) = self.peer();
        let note = self.with(|i| {
            let was_up = i.panel.link == LinkState::Up;
            if was_up && matches!(i.panel.port, PortState::Answering | PortState::Unknown) {
                // What the port said was said over the old link.
                i.panel.port = PortState::Unchecked;
            }
            i.panel.link = match i.panel.link {
                LinkState::Starting if attempt == 0 => LinkState::Starting,
                _ => LinkState::Trying { attempt, next_in },
            };
            if was_up {
                i.panel.link_up_at = None;
                i.panel.event(&stamp(), &format!("link to {peer} dropped", peer = crate::device_names::shown(&peer)));
                i.links.lost(&crate::device_names::DeviceAddr::new(peer.as_str()), Instant::now())
            } else {
                None
            }
        });
        if let Some(n) = note {
            self.tell(&n, false);
        }
    }

    /// A connection was refused. Explained per the collapse rules on a plain
    /// stream, and counted.
    pub(crate) fn refused(&self, reason: &str) {
        self.refused_as(reason, true);
    }

    /// A probe found the far port refusing. Same state as a refusal, explained
    /// when new, but not counted as a connection.
    pub(crate) fn probe_refused(&self, reason: &str) {
        self.refused_as(reason, false);
    }

    fn refused_as(&self, reason: &str, conn: bool) {
        let (peer, rport) = self.peer();
        let meaning = refusal_meaning(&crate::device_names::DeviceAddr::new(peer.as_str()), rport, reason);
        let note = self.with(|i| {
            i.panel.port = PortState::Refused(reason.trim().to_string());
            let now = Instant::now();
            if conn {
                i.answered_conn = false;
                i.panel.refused_conns += 1;
                i.panel.event(&stamp(), "connection refused");
                i.refusals.refused(reason, now)
            } else {
                i.panel.event(&stamp(), "test connection refused");
                i.refusals.probe_refused(reason, now)
            }
        });
        match note {
            RefusalNote::First => self.tell(&format!("tunlion: {peer}:{rport} refused: {meaning}", peer = crate::device_names::shown(&peer)), true),
            RefusalNote::Still { count, secs } => self.tell(
                &format!("tunlion: {peer}:{rport} still refused, {count} connections in {secs} s", peer = crate::device_names::shown(&peer)),
                true,
            ),
            RefusalNote::Quiet => {}
        }
    }

    /// A connection (or, with `probe`, a test connection) got through to the
    /// far port. A real connection prints its one "connected" line the first
    /// time (and the first time after refusals); a probe only turns the port
    /// green, and says so on a plain stream when it ends a refusal streak.
    pub(crate) fn answered(&self, probe: bool) {
        let (peer, rport) = self.peer();
        let line = self.with(|i| {
            i.panel.port = PortState::Answering;
            if probe {
                if i.refusals.cleared() {
                    i.panel.event(&stamp(), "answering now");
                    return Some(format!("tunlion: {peer}:{rport} is answering now", peer = crate::device_names::shown(&peer)));
                }
                return None;
            }
            i.answered_conn = true;
            if i.refusals.answered() {
                i.panel.event(&stamp(), "connected");
                return Some(format!("tunlion: connected: {peer}:{rport} is answering", peer = crate::device_names::shown(&peer)));
            }
            None
        });
        if let Some(l) = line {
            self.tell(&l, false);
        }
    }

    /// No answer within the bound.
    pub(crate) fn unreachable(&self, line: &str, short: &str) {
        let first = self.with(|i| {
            let first = !matches!(i.panel.port, PortState::Unreachable(_));
            i.panel.port = PortState::Unreachable(short.to_string());
            i.panel.event(&stamp(), "connection closed, no answer");
            first
        });
        if first {
            self.tell(line, true);
        }
    }

    /// The peer answered again after an outage.
    pub(crate) fn reachable_again(&self) {
        let (peer, _) = self.peer();
        self.with(|i| {
            if matches!(i.panel.port, PortState::Unreachable(_)) {
                i.panel.port = PortState::Unknown;
            }
            i.panel.event(&stamp(), &format!("{peer} reachable again", peer = crate::device_names::shown(&peer)));
        });
        self.tell(&format!("tunlion: {peer} is reachable again; forwarding connections", peer = crate::device_names::shown(&peer)), true);
    }

    /// A local connection that was refused before it was served (the warm
    /// path refuses before `conn_open`): it still counts toward the total.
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

    /// Update rates and draw the panel, when it is on. A terminal narrower
    /// than `PANEL_MIN_WIDTH` turns it off (plain lines from then on).
    pub(crate) fn draw(&self) {
        if !self.panel_is_on() {
            return;
        }
        let width = crate::codeentry::term_width();
        if width < PANEL_MIN_WIDTH {
            self.panel_off(true);
            return;
        }
        use std::sync::atomic::Ordering::Relaxed;
        let (bi, bo) = (self.bytes_in.load(Relaxed), self.bytes_out.load(Relaxed));
        let now = Instant::now();
        self.with(|i| {
            if i.finished || !self.panel_on.load(Ordering::SeqCst) {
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
            let rows = i.panel.render(now, width, &look);
            // Drawn under the view's lock, so a concurrent `finish` can never
            // be followed by one more frame.
            crate::ui::block_show(&rows);
        });
    }

    /// End the forward's output: take the panel down (if it is up and this
    /// process owns the terminal) and print the final count, in either mode.
    /// Once only.
    pub(crate) fn finish(&self, erase: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        let Some((peer, rport, total, refused)) = self.with(|i| {
            if std::mem::replace(&mut i.finished, true) {
                return None;
            }
            if self.panel_on.swap(false, Ordering::SeqCst) {
                if erase { crate::ui::block_end() } else { crate::ui::block_forget() }
            }
            Some((i.panel.peer.clone(), i.panel.rport, i.panel.total, i.panel.refused_conns))
        }) else {
            return;
        };
        crate::ui::critical(&summary_line(
            &crate::device_names::DeviceAddr::new(peer.as_str()),
            rport,
            total,
            refused,
            self.bytes_in.load(Relaxed),
            self.bytes_out.load(Relaxed),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NL: &str = "Connection refused (os error 111)";

    #[test]
    fn a_refusal_streak_is_explained_once_then_counted() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert_eq!(t.refused(NL, t0), RefusalNote::First);
        for k in 1..20u64 {
            assert_eq!(t.refused(NL, t0 + Duration::from_secs(k)), RefusalNote::Quiet, "try {k}");
        }
        assert_eq!(t.refused(NL, t0 + Duration::from_secs(40)), RefusalNote::Still { count: 21, secs: 40 });
        assert_eq!(t.refused(NL, t0 + Duration::from_secs(41)), RefusalNote::Quiet);
        assert_eq!(t.refused(NL, t0 + Duration::from_secs(70)), RefusalNote::Still { count: 23, secs: 70 });
    }

    #[test]
    fn a_changed_reason_is_explained_again() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert_eq!(t.refused(NL, t0), RefusalNote::First);
        assert_eq!(t.refused(NL, t0), RefusalNote::Quiet);
        assert_eq!(t.refused("too many streams", t0), RefusalNote::First, "a new reason");
        assert_eq!(t.refused("too many streams", t0), RefusalNote::Quiet);
    }

    #[test]
    fn probes_explain_but_never_count() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert_eq!(t.probe_refused(NL, t0), RefusalNote::First, "a probe may open the streak");
        assert_eq!(t.probe_refused(NL, t0), RefusalNote::Quiet);
        // The probe explained it: the first connection is counted, quietly.
        assert_eq!(t.refused(NL, t0 + Duration::from_secs(1)), RefusalNote::Quiet);
        assert_eq!(
            t.refused(NL, t0 + Duration::from_secs(31)),
            RefusalNote::Still { count: 2, secs: 31 },
            "only the two connections are counted"
        );
    }

    #[test]
    fn the_first_answer_and_the_first_after_refusals_are_told() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert!(t.answered(), "the first answer is told");
        assert!(!t.answered(), "later answers are not");
        assert_eq!(t.refused(NL, t0), RefusalNote::First);
        assert!(t.answered(), "an answer after refusals is told");
        assert_eq!(t.refused(NL, t0), RefusalNote::First, "a new streak explains again");
    }

    #[test]
    fn a_probe_ends_a_streak_without_spending_the_first_answer() {
        let t0 = Instant::now();
        let mut t = RefusalTally::default();
        assert!(!t.cleared(), "nothing to clear");
        assert_eq!(t.refused(NL, t0), RefusalNote::First);
        assert!(t.cleared(), "the streak ended");
        assert!(t.answered(), "the first real answer is still told");
    }

    #[test]
    fn a_flapping_link_is_folded_not_scrolled() {
        let t0 = Instant::now();
        let s = |k: u64| t0 + Duration::from_secs(k);
        let mut n = LinkNotes::default();
        assert!(n.lost(&crate::device_names::DeviceAddr::new("dvps"), s(0)).unwrap().contains("dropped"));
        assert!(n.recovered(&crate::device_names::DeviceAddr::new("dvps"), s(2)).unwrap().contains("is back"));
        for k in 0..6 {
            assert_eq!(n.lost(&crate::device_names::DeviceAddr::new("dvps"), s(10 + k * 5)), None);
            assert_eq!(n.recovered(&crate::device_names::DeviceAddr::new("dvps"), s(12 + k * 5)), None);
        }
        let line = n.recovered(&crate::device_names::DeviceAddr::new("dvps"), s(70)).unwrap();
        assert!(line.contains("dropped 6 more times"), "{line}");
        assert_eq!(n.recovered(&crate::device_names::DeviceAddr::new("dvps"), s(71)), None, "said once");
    }

    #[test]
    fn a_quiet_link_says_nothing() {
        let mut n = LinkNotes::default();
        assert_eq!(n.recovered(&crate::device_names::DeviceAddr::new("dvps"), Instant::now()), None);
    }

    #[test]
    fn one_missed_ping_is_not_an_outage() {
        let mut m = PingMisses::new(true);
        assert_eq!(m.observe(false), None);
        assert_eq!(m.observe(false), None);
        assert_eq!(m.observe(true), None, "an answer resets the run");
        assert_eq!(m.observe(false), None);
        assert_eq!(m.observe(false), None);
        assert_eq!(m.observe(false), Some(PingTurn::Down), "three in a row");
        assert_eq!(m.observe(false), None, "said once");
        assert_eq!(m.observe(true), Some(PingTurn::Up));
        let mut fresh = PingMisses::new(false);
        assert_eq!(fresh.observe(false), None, "never up, nothing to drop");
        assert_eq!(fresh.observe(true), Some(PingTurn::Up));
    }

    #[test]
    fn link_and_port_state_are_kept_apart() {
        use crate::ui::Tone;
        let refused = PortState::Refused(NL.into());
        // A link coming back does not turn a refusing port green.
        assert_eq!(status_of(&LinkState::Up, &refused).1, "refused");
        // A lost link is amber whatever the port said, and the hint waits.
        assert_eq!(status_of(&LinkState::Trying { attempt: 0, next_in: None }, &refused).0, Tone::Warn);
        assert_eq!(hint_of(&crate::device_names::DeviceAddr::new("dvps"), 1, &LinkState::Trying { attempt: 0, next_in: None }, &refused), None);
        // Only an answer is green.
        assert_eq!(status_of(&LinkState::Up, &PortState::Answering).1, "reachable");
        assert_eq!(status_of(&LinkState::Up, &PortState::Unknown).1, "reachable");
        // A connection that gave up is red even while the link is retried.
        let un = PortState::Unreachable("no answer within 10s".into());
        assert_eq!(status_of(&LinkState::Trying { attempt: 2, next_in: Some(4) }, &un).1, "unreachable");
    }

    fn plain(_: crate::ui::Tone, s: &str) -> String {
        s.to_string()
    }

    #[test]
    fn the_panel_is_label_value_rows_within_the_width() {
        let now = Instant::now();
        let mut p = Panel::new(13389, &crate::device_names::DeviceAddr::new("dvps"), 13389);
        p.keys = true;
        p.link = LinkState::Up;
        p.port = PortState::Answering;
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
                assert!(r.width() < 80, "{r:?}");
            }
            let all = rows.join("\n");
            assert!(all.contains("reachable") && all.contains("(direct)"), "{all}");
            assert!(all.contains("localhost:13389") && all.contains("dvps:13389"), "{all}");
            assert!(all.contains("12m 04s") && all.contains("2 open") && all.contains("17 total"), "{all}");
            assert!(all.contains("q quit") && all.contains("c copy"), "{all}");
            assert!(!all.contains("Hint"), "no hint while reachable: {all}");
            assert!(rows.len() <= 9);
        }
    }

    #[test]
    fn a_refused_panel_names_the_state_and_the_fix_in_words() {
        let now = Instant::now();
        let mut p = Panel::new(13389, &crate::device_names::DeviceAddr::new("dvps"), 13389);
        p.link = LinkState::Up;
        p.port = PortState::Refused(NL.into());
        p.total = 6;
        p.refused_conns = 6;
        let look = Look { unicode: false, paint: &plain };
        let all = p.render(now, 80, &look).join("\n");
        assert!(all.contains("Status       refused  nothing listening"), "{all}");
        assert!(all.contains("Hint") && all.contains("nothing listens on dvps:13389; start it there"), "{all}");
        assert!(all.contains("Link up      -"), "no start time known: {all}");
        assert!(all.contains("0 open - 6 total - 6 refused"), "{all}");
    }

    #[test]
    fn trying_shows_the_attempt_and_the_wait() {
        let mut p = Panel::new(8080, &crate::device_names::DeviceAddr::new("dvps"), 80);
        p.link = LinkState::Trying { attempt: 3, next_in: Some(4) };
        let look = Look { unicode: true, paint: &plain };
        let all = p.render(Instant::now(), 80, &look).join("\n");
        assert!(all.contains("○ trying  attempt 3, next in 4s"), "{all}");
    }

    #[test]
    fn a_narrow_terminal_never_wraps() {
        let mut p = Panel::new(13389, &crate::device_names::DeviceAddr::new("a-very-long-device-name-indeed"), 13389);
        p.link = LinkState::Up;
        p.port = PortState::Refused("connection refused by the remote operating system".into());
        let look = Look { unicode: true, paint: &plain };
        for w in [20usize, 24, 32, 40, 60] {
            for r in p.render(Instant::now(), w, &look) {
                assert!(r.width() < w, "w={w} {r:?}");
            }
        }
    }

    #[test]
    fn clip_counts_display_columns() {
        // Two-column characters: each counts twice.
        assert_eq!(clip("日本語テキスト", 7), "日本語~");
        assert!(clip("日本語テキスト", 7).width() <= 7);
        assert_eq!(clip("abc", 3), "abc");
        assert_eq!(clip("abcd", 3), "ab~");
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
        let mut p = Panel::new(1, &crate::device_names::DeviceAddr::new("d"), 2);
        p.link = LinkState::Up;
        let look = Look { unicode: true, paint: &tag };
        let rows = p.render(Instant::now(), 80, &look);
        let colored: Vec<_> = rows.iter().filter(|r| r.contains("<ok>") || r.contains("<err>") || r.contains("<warn>")).collect();
        assert_eq!(colored.len(), 1, "{rows:?}");
        assert!(colored[0].contains("<ok>○ reachable</ok>"), "{rows:?}");
    }

    #[test]
    fn repeated_events_count_up() {
        let mut p = Panel::new(1, &crate::device_names::DeviceAddr::new("d"), 2);
        p.event("10:00", "connection refused");
        p.event("10:01", "connection refused");
        p.event("10:02", "connection refused");
        assert_eq!(p.last, Some(("10:02".into(), "connection refused".into(), 3)));
        p.event("10:03", "connected");
        assert_eq!(p.last.as_ref().unwrap().2, 1);
    }

    #[test]
    fn the_ready_sentence_names_each_address_once() {
        let s = ready_sentence(13389, &crate::device_names::DeviceAddr::new("dvps"), 13389, "this Mac");
        assert_eq!(s, "Open localhost:13389 on this Mac to reach dvps's port 13389.");
    }

    #[test]
    fn a_forward_without_a_link_does_not_claim_ready() {
        let l = listening_no_link_line(13389, &crate::device_names::DeviceAddr::new("dvps"), 13389);
        assert!(!l.contains("ready"), "{l}");
        assert!(l.contains("listening on localhost:13389") && l.contains("no link to dvps yet"), "{l}");
    }

    #[test]
    fn the_summary_counts_refusals_apart() {
        assert_eq!(
            summary_line(&crate::device_names::DeviceAddr::new("bravo"), 39998, 3, 3, 0, 0),
            "tunlion: forward to bravo:39998 stopped: 3 connections (3 refused), 0 B in, 0 B out"
        );
        assert_eq!(
            summary_line(&crate::device_names::DeviceAddr::new("d"), 1, 1, 0, 2048, 10),
            "tunlion: forward to d:1 stopped: 1 connection, 2.0 KB in, 10 B out"
        );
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
    fn the_panel_is_for_live_interactive_foreground_runs_only() {
        assert_eq!(mode_from(true, true, false, false, true), Mode::Panel);
        assert_eq!(mode_from(false, true, false, false, true), Mode::Lines, "pipe or dumb");
        assert_eq!(mode_from(true, false, false, false, true), Mode::Lines, "stdout redirected");
        assert_eq!(mode_from(true, true, true, false, true), Mode::Lines, "--json");
        assert_eq!(mode_from(true, true, false, true, true), Mode::Lines, "-q");
        assert_eq!(mode_from(true, true, false, false, false), Mode::Lines, "started with &");
    }

    #[test]
    fn a_bracketed_paste_is_never_a_key_whatever_the_reads() {
        let t0 = Instant::now();
        let mut k = KeyParser::default();
        assert_eq!(k.feed(b"q", t0), b"q".to_vec());
        assert_eq!(k.feed(b"c", t0), b"c".to_vec());
        // A paste split over reads, with a lone q in the middle of it.
        assert!(k.feed(b"\x1b[20", t0).is_empty());
        assert!(k.feed(b"0~", t0).is_empty());
        assert!(k.feed(b"q", t0).is_empty(), "a q inside a paste");
        assert!(k.feed(b"some text", t0).is_empty());
        assert!(k.feed(b"\x1b[201~", t0).is_empty());
        assert_eq!(k.feed(b"q", t0), b"q".to_vec(), "after the paste, keys again");
    }

    #[test]
    fn escape_sequences_and_bursts_are_not_keys() {
        let t0 = Instant::now();
        let mut k = KeyParser::default();
        assert!(k.feed(b"\x1b[A", t0).is_empty(), "an arrow");
        assert!(k.feed(b"\x1bq", t0).is_empty(), "Alt+q");
        assert!(k.feed(b"qc", t0).is_empty(), "an unbracketed burst");
        assert_eq!(k.feed(b"c", t0), b"c".to_vec());
    }

    #[test]
    fn a_lone_esc_does_not_swallow_the_next_key() {
        let t0 = Instant::now();
        let mut k = KeyParser::default();
        assert!(k.feed(b"\x1b", t0).is_empty(), "Esc alone");
        assert_eq!(k.feed(b"q", t0 + Duration::from_millis(500)), b"q".to_vec(), "q after a pause");
        // Within the timeout it is still Alt+q.
        assert!(k.feed(b"\x1b", t0).is_empty());
        assert!(k.feed(b"q", t0 + Duration::from_millis(10)).is_empty());
    }

    #[test]
    fn a_link_that_comes_back_is_not_called_reachable_without_an_answer() {
        let v = ForwardView::new(1, &crate::device_names::DeviceAddr::new("d"), 2, Mode::Lines);
        v.link_up(Some("direct"));
        v.answered(true);
        v.link_down(1, None);
        v.link_up(Some("direct"));
        let (link, port) = v.with(|i| (i.panel.link.clone(), i.panel.port.clone()));
        assert_eq!(port, PortState::Unchecked);
        assert_eq!(status_of(&link, &port).1, "link back");
        v.answered(false);
        let port = v.with(|i| i.panel.port.clone());
        assert_eq!(status_of(&link, &port).1, "reachable");
    }

    #[test]
    fn only_a_main_thread_panic_restores_the_terminal() {
        assert!(panic_ends_process(Some("main")));
        assert!(panic_ends_process(Some("tunlion-main")), "main.rs names its thread");
        assert!(!panic_ends_process(Some("tokio-runtime-worker")));
        assert!(!panic_ends_process(None));
    }

    #[test]
    fn a_reconnect_probe_waits_for_an_idle_unproven_service() {
        assert!(reconnect_probe_wanted(0, false));
        assert!(!reconnect_probe_wanted(1, false), "a connection is open");
        assert!(!reconnect_probe_wanted(0, true), "a connection got through");
    }

    #[test]
    fn a_refusal_after_an_answer_makes_the_probe_wanted_again() {
        let v = ForwardView::new(1, &crate::device_names::DeviceAddr::new("d"), 2, Mode::Lines);
        assert!(v.should_probe_on_reconnect());
        v.answered(false);
        assert!(!v.should_probe_on_reconnect());
        v.refused(NL);
        assert!(v.should_probe_on_reconnect());
        v.conn_open();
        assert!(!v.should_probe_on_reconnect());
    }

    #[test]
    fn refusal_meaning_says_what_to_do() {
        let m = refusal_meaning(&crate::device_names::DeviceAddr::new("dvps"), 13389, NL);
        assert_eq!(m, "nothing is listening on dvps port 13389. Start the service there, or check the port.");
    }
}
