// The output layer, every styled byte goes through here, nowhere else.
//
// Capability detection happens ONCE; everything degrades in order:
//   truecolor -> ansi-256 -> mono;  unicode -> ascii;  tty -> plain pipe mode
// Pipe mode emits zero ANSI, zero \r redraws, zero spinners: appendable lines
// only, so logs and scripts stay clean. NO_COLOR and TERM=dumb are honored.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

// ------------------------------------------------------------- verbosity --
// One global output LEVEL, resolved once at startup. The default is `info`:
// the normal useful lines print, the resilience firehose (debug/trace) is
// gated, and the value-prop lines (route label, relay banner, P1 fall-to-relay,
// P5 upgrade, fatals) are `critical` so they survive even `-q`.
//
//   critical(0), always shown, even under -q. The value-prop + must-see.
//   info(1)    : DEFAULT. The normal useful lines (connection, ✓, transfer).
//   debug(2)   : resilience internals (stall/repair/reconnect/cutover/probe).
//   trace(3)   : ICE candidates, per-frame, signaling/direct-offer detail.

/// Output verbosity levels. Lower = more important / always shown.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Critical = 0,
    Info = 1,
    Debug = 2,
    Trace = 3,
}

// Stored as the configured ceiling: a line at `lvl` prints iff `lvl <= VERBOSITY`.
// Default = Info (1).
static VERBOSITY: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// Resolve and install the global verbosity ONCE, at startup. Precedence:
///   1. `TUNLION_LOG=<critical|info|debug|trace>` env, OVERRIDES the flags.
///   2. otherwise the clap flags: `-q/--quiet` -> critical; repeated `-v` raises
///      info -> debug -> trace (count saturates at trace).
///   3. persistent `verbosity` setting (e.g. `tunlion set verbosity debug`).
/// Call this from `main` right after parsing, before any worker spawns.
pub fn init_verbosity(verbose: u8, quiet: bool) {
    let level = if let Ok(s) = std::env::var("TUNLION_LOG") {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" | "quiet" | "q" => Level::Critical,
            "info" => Level::Info,
            "debug" | "v" => Level::Debug,
            "trace" | "vv" => Level::Trace,
            _ => resolve_from_flags(verbose, quiet),
        }
    } else if !quiet && verbose == 0 {
        // No CLI override; check persistent setting.
        let level = match crate::settings::get_str("verbosity", None).as_deref() {
            Some("critical" | "crit" | "quiet" | "q") => Level::Critical,
            Some("info") => Level::Info,
            Some("debug" | "v") => Level::Debug,
            Some("trace" | "vv") => Level::Trace,
            _ => Level::Info, // default
        };
        if level >= Level::Debug {
            DEBUG_FROM_SETTING.store(true, Ordering::Relaxed);
        }
        level
    } else {
        resolve_from_flags(verbose, quiet)
    };
    VERBOSITY.store(level as u8, Ordering::Relaxed);
}

/// Set when debug output comes from the SAVED `verbosity` setting rather than
/// a flag or `TUNLION_LOG` on this run, so it can be named instead of looking
/// like internal lines leaking into normal output.
static DEBUG_FROM_SETTING: AtomicBool = AtomicBool::new(false);

/// The one dim line that says debug output is on because of a saved setting,
/// and how to turn it off. None when it is not.
pub fn saved_debug_note() -> Option<String> {
    DEBUG_FROM_SETTING
        .load(Ordering::Relaxed)
        .then(|| paint(Tone::Dim, "  debug output is on for this device (saved setting); `tunlion set verbosity info` turns it off"))
}

fn resolve_from_flags(verbose: u8, quiet: bool) -> Level {
    if quiet {
        return Level::Critical;
    }
    match verbose {
        0 => Level::Info,
        1 => Level::Debug,
        _ => Level::Trace,
    }
}

/// The currently configured verbosity ceiling.
#[allow(dead_code)] // public accessor; callers use `enabled()` today
pub fn verbosity() -> Level {
    match VERBOSITY.load(Ordering::Relaxed) {
        0 => Level::Critical,
        1 => Level::Info,
        2 => Level::Debug,
        _ => Level::Trace,
    }
}

/// Hush everything below Critical for a stretch (the ask flow's repeated
/// retries, whose connect chatter would bury its one waiting line). Returns
/// the level to hand back to [`restore_verbosity`].
pub fn hush() -> u8 {
    VERBOSITY.swap(Level::Critical as u8, Ordering::Relaxed)
}

/// Undo [`hush`].
pub fn restore_verbosity(level: u8) {
    VERBOSITY.store(level, Ordering::Relaxed);
}

/// True iff a line at `lvl` should print under the configured verbosity.
pub fn enabled(lvl: Level) -> bool {
    (lvl as u8) <= VERBOSITY.load(Ordering::Relaxed)
}

pub struct Caps {
    pub tty: bool,
    /// Redraw in place (progress bar, spinner, erase-line): a tty that is not
    /// `TERM=dumb`. A dumb terminal promises no control sequences, and
    /// `ESC[2K` landed there as literal noise on every progress tick.
    pub live: bool,
    pub color: bool,
    pub unicode: bool,
    /// How many colors the terminal shows (see `style::depth_from`).
    pub depth: crate::style::Depth,
    /// The terminal's background when known, so the palette can pick the
    /// tuning that reads best on it (see `style::bg_from`).
    pub bg: crate::style::Bg,
    /// `TUNLION_REDUCED_MOTION`: the pulse and knock stay still.
    pub reduced_motion: bool,
}

pub fn caps() -> &'static Caps {
    static C: OnceLock<Caps> = OnceLock::new();
    C.get_or_init(|| {
        let tty = std::io::stderr().is_terminal();
        let term = std::env::var("TERM").unwrap_or_default();
        let color = match std::env::var("TUNLION_COLOR").as_deref() {
            Ok("always") => true,
            Ok("never") => false,
            _ => tty && std::env::var_os("NO_COLOR").is_none() && term != "dumb",
        };
        let var = |k: &str| std::env::var(k).ok();
        let unicode = unicode_from(var("LC_ALL"), var("LC_CTYPE"), var("LANG"), &term);
        let live = live_from(tty, &term);
        let depth = crate::style::depth_from(var("COLORTERM").as_deref(), &term);
        let bg = crate::style::bg_from(var("TUNLION_THEME").as_deref(), var("COLORFGBG").as_deref());
        let reduced_motion = crate::style::reduced_motion_from(var("TUNLION_REDUCED_MOTION").as_deref());
        Caps { tty, live, color, unicode, depth, bg, reduced_motion }
    })
}

/// Whether stderr can be redrawn in place: a tty whose TERM is not `dumb`.
/// Pure.
pub fn live_from(tty: bool, term: &str) -> bool {
    tty && term != "dumb"
}

/// Whether to print Unicode glyphs, from the locale and the terminal. Pure.
///
/// POSIX order: the first of LC_ALL, LC_CTYPE, LANG that is set AND non-empty
/// decides (an empty LC_ALL is unset, not "C"). `TERM=dumb` is ASCII whatever
/// the locale: a dumb terminal promises nothing beyond it. With no locale at
/// all, Windows (UTF-16 native consoles) says yes and everything else no.
pub fn unicode_from(lc_all: Option<String>, lc_ctype: Option<String>, lang: Option<String>, term: &str) -> bool {
    if term == "dumb" {
        return false;
    }
    [lc_all, lc_ctype, lang]
        .into_iter()
        .flatten()
        .find(|v| !v.is_empty())
        .map(|v| v.to_uppercase().contains("UTF"))
        .unwrap_or(cfg!(windows))
}

/// The glyphs human lines use, and their ASCII stand-ins. Applied to every
/// line `emit` prints when the terminal or locale is not Unicode (`LANG=C`,
/// `TERM=dumb`), so a glyph written inline at a call site (`✓`, `⚡ warm`,
/// `○ cold`, `→`, `●`) cannot reach an ASCII terminal as mojibake. Only these
/// characters are mapped: a file name with other non-ASCII letters is the
/// user's data and passes through.
const ASCII_GLYPHS: &[(char, &str)] = &[
    ('✓', "ok"),
    ('✗', "x"),
    ('⚡', "*"),
    ('→', "->"),
    ('←', "<-"),
    ('↳', "->"),
    ('●', "*"),
    ('○', "o"),
    ('◐', "o"),
    ('◇', "<>"),
    ('⚠', "!"),
    ('•', "*"),
    ('·', "-"),
    ('─', "-"),
    ('━', "="),
    ('╸', "-"),
    ('…', "..."),
];

/// `line` with every known glyph replaced by its ASCII stand-in. Pure.
pub fn ascii_glyphs(line: &str) -> String {
    if line.is_ascii() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        match ASCII_GLYPHS.iter().find(|(g, _)| *g == c) {
            Some((_, a)) => out.push_str(a),
            None => out.push(c),
        }
    }
    out
}

// ------------------------------------------------------------ daemon log --
//
// A detached daemon's stderr IS daemon.log. Its lines had no time on them,
// and status lines repeated without bound ("ok L3 peer ..." twice per
// reconnect, "known device 'beta' appeared" 14 times in 150 lines).
//
// - In daemon-log mode (the daemon's stderr is not a terminal) every line
//   starts with an ISO-8601 UTC timestamp.
// - A repeating STATUS line goes through `say_folded`: a copy within
//   DEDUP_WINDOW of its last printing is folded into a count that rides on
//   its next printing. Folding is opt-in per call site on purpose: refusals,
//   errors and anything a person or a gate counts stay one line per event.

static DAEMON_LOG: AtomicBool = AtomicBool::new(false);
/// This process is the daemon (`up`): its output IS the device's log.
static DAEMON_PROCESS: AtomicBool = AtomicBool::new(false);

/// From here this process is the daemon: log notes are its log's lines.
pub fn set_daemon_process() {
    DAEMON_PROCESS.store(true, Ordering::Relaxed);
}

/// A log note ([`filament_peerloop::host::LogSink::note`]): a line of the
/// daemon's log at the default level, and in a foreground command (`receive`,
/// `send`, `exec`...) a line of its verbose log only (`-v`), never one of the
/// sentences its terminal shows a person. The one place this is decided.
pub fn note(line: &str) {
    if DAEMON_PROCESS.load(Ordering::Relaxed) {
        say(line);
    } else {
        debug(line);
    }
}
const DEDUP_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// Bounds the memory the fold uses; a daemon prints far fewer distinct lines.
const DEDUP_MAX: usize = 512;

type FoldMap = std::collections::HashMap<String, (Instant, u64)>;
/// line -> (when it was last PRINTED, how many copies were folded since)
static FOLD: std::sync::Mutex<Option<FoldMap>> = std::sync::Mutex::new(None);

/// Turn daemon-log mode on (the daemon calls this when its stderr is a file).
pub fn set_daemon_log(on: bool) {
    DAEMON_LOG.store(on, Ordering::Relaxed);
}

/// What the fold does with `line` seen at `now`. Pure over the map.
/// `None`: fold it (a copy within the window). `Some(n)`: print it, noting
/// `n` folded copies since it last printed.
fn fold_decision(seen: &mut FoldMap, line: &str, now: Instant) -> Option<u64> {
    if seen.len() >= DEDUP_MAX && !seen.contains_key(line) {
        seen.retain(|_, (t, _)| now.duration_since(*t) < DEDUP_WINDOW);
        if seen.len() >= DEDUP_MAX {
            seen.clear();
        }
    }
    match seen.get_mut(line) {
        Some((t, n)) if now.duration_since(*t) < DEDUP_WINDOW => {
            *n += 1;
            None
        }
        Some((t, n)) => {
            let folded = *n;
            *t = now;
            *n = 0;
            Some(folded)
        }
        None => {
            seen.insert(line.to_string(), (now, 0));
            Some(0)
        }
    }
}

/// A folded line's text: the count of copies folded since it last printed. Pure.
pub fn folded_line(line: &str, folded: u64) -> String {
    match folded {
        0 => line.to_string(),
        n => format!("{line}  (and {n} more like it in the last {}s)", DEDUP_WINDOW.as_secs()),
    }
}

/// A daemon-log line: the ISO timestamp first. Pure.
pub fn stamped_line(stamp: &str, line: &str) -> String {
    format!("{stamp} {line}")
}

/// INFO level, for a status line a daemon repeats (a peer appearing, a route
/// coming up): printed at most once per DEDUP_WINDOW per distinct text, with
/// the number of copies it stood for.
pub fn say_folded(line: &str) {
    if !enabled(Level::Info) {
        return;
    }
    let folded = match FOLD.lock() {
        Ok(mut g) => match fold_decision(g.get_or_insert_with(FoldMap::new), line, Instant::now()) {
            Some(n) => n,
            None => return,
        },
        // A poisoned fold never costs a line: print it unfolded.
        Err(_) => 0,
    };
    emit(&folded_line(line, folded));
}

/// The line as it is written: ASCII glyphs on an ASCII terminal, and the
/// timestamp in daemon-log mode.
fn decorate(line: &str) -> String {
    let line = if caps().unicode { line.to_string() } else { ascii_glyphs(line) };
    if !DAEMON_LOG.load(Ordering::Relaxed) {
        return line;
    }
    let stamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    stamped_line(&stamp, &line)
}

// ------------------------------------------------------------------ paint --

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// The brand: the warm accent of the tunnel mark, bold. Commands to type,
    /// codes, section headings.
    Brand,
    /// The same accent without the weight: progress fill, the active choice.
    Accent,
    Ok,
    Err,
    Warn,
    Dim,
    Bold,
}

/// The escape that starts `tone`, from the design palette (`style`).
fn ansi_code(tone: Tone, depth: crate::style::Depth, bg: crate::style::Bg) -> String {
    use crate::style::{sgr, Role};
    match tone {
        Tone::Brand => sgr(Role::Accent, true, depth, bg),
        Tone::Accent => sgr(Role::Accent, false, depth, bg),
        Tone::Ok => sgr(Role::Ok, false, depth, bg),
        Tone::Err => sgr(Role::Bad, false, depth, bg),
        Tone::Warn => sgr(Role::Warn, false, depth, bg),
        Tone::Dim => sgr(Role::Sub, false, depth, bg),
        Tone::Bold => sgr(Role::Strong, false, depth, bg),
    }
}

pub fn paint(tone: Tone, s: &str) -> String {
    let c = caps();
    if !c.color {
        return s.to_string();
    }
    format!("{}{s}\x1b[0m", ansi_code(tone, c.depth, c.bg))
}

/// The escape that starts `tone` on stderr, or nothing when color is off.
/// For renderers that write their own lines (pickers, the code entry).
pub fn tone_code(tone: Tone) -> String {
    let c = caps();
    if c.color { ansi_code(tone, c.depth, c.bg) } else { String::new() }
}

/// The escape that ends a `tone_code` span, or nothing when color is off.
pub fn tone_reset() -> &'static str {
    if caps().color { "\x1b[0m" } else { "" }
}

/// A heading of `/`-separated parts (`TUNLION  /  3 DEVICES  /  AVAILABLE`,
/// `FLEET  /  your devices`): the first part in `lead`, the separators faint,
/// the rest in `rest`. The text is unchanged, so a pipe reads it as before.
pub fn header(lead: Tone, rest: Tone, s: &str) -> String {
    const SEP: &str = "  /  ";
    let mut parts = s.split(SEP);
    let mut out = paint(lead, parts.next().unwrap_or(""));
    for p in parts {
        out.push_str(&paint(Tone::Dim, SEP));
        out.push_str(&paint(rest, p));
    }
    out
}

/// `s` without terminal escapes: SGR color codes and OSC 8 links (the link
/// text stays). Pure.
pub fn strip_ansi(s: &str) -> String {
    if !s.contains('\x1b') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match it.peek() {
            Some('[') => {
                // CSI: parameters and intermediates up to a final byte @..~
                it.next();
                for d in it.by_ref() {
                    if ('@'..='~').contains(&d) {
                        break;
                    }
                }
            }
            Some(']') => {
                // OSC: up to BEL or ST (ESC \)
                it.next();
                while let Some(d) = it.next() {
                    if d == '\x07' {
                        break;
                    }
                    if d == '\x1b' && it.peek() == Some(&'\\') {
                        it.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Print a human line to STDOUT. Lines are painted against stderr's terminal
/// (`caps`), so when stdout is piped or redirected while stderr is a terminal
/// (`tunlion devices | less`, `> file`) the escapes are removed here: a pipe
/// always reads plain text.
pub fn out_line(s: &str) {
    // println! (not writeln!) on purpose: a closed pipe must take the same
    // path as every other stdout write (see exit_quietly_on_broken_pipe).
    let line = if stdout_color() { s.to_string() } else { strip_ansi(s) };
    println!("{line}");
}

/// `println!` for human output on stdout, through `ui::out_line`.
#[macro_export]
macro_rules! outln {
    () => { $crate::ui::out_line("") };
    ($($t:tt)*) => { $crate::ui::out_line(&format!($($t)*)) };
}

/// Color decision for STDOUT specifically (the `set`/`get` readout surface).
/// `caps()` is stderr-scoped; stdout must be judged on its OWN tty-ness so that
/// piped output never carries ANSI (clig.dev: humans first, machines second).
/// Same env contract as `caps()`: NO_COLOR, TERM=dumb, TUNLION_COLOR=never|always.
pub fn stdout_color() -> bool {
    match std::env::var("TUNLION_COLOR").as_deref() {
        Ok("never") => return false,
        Ok("always") => return true,
        _ => {}
    }
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").as_deref() != Ok("dumb")
}

/// Paint for an explicit color decision (used for stdout, where consulting the
/// stderr-scoped `caps()` would pick the wrong stream).
pub fn paint_when(color: bool, tone: Tone, s: &str) -> String {
    if !color {
        return s.to_string();
    }
    // Depth and background are properties of the terminal, not the stream, so
    // the stderr-scoped caps give the right answer for stdout too.
    let c = caps();
    format!("{}{s}\x1b[0m", ansi_code(tone, c.depth, c.bg))
}

pub fn glyph_ok() -> &'static str {
    if caps().unicode { "✓" } else { "ok" }
}
pub fn glyph_err() -> &'static str {
    if caps().unicode { "✗" } else { "x" }
}
pub fn glyph_arrow() -> &'static str {
    if caps().unicode { "→" } else { "->" }
}
pub fn glyph_fleet() -> &'static str {
    if caps().unicode { "●" } else { "[fleet]" }
}
pub fn glyph_extern() -> &'static str {
    if caps().unicode { "○" } else { "[extern]" }
}
pub fn glyph_warn() -> &'static str {
    if caps().unicode { "⚠" } else { "!" }
}
pub fn glyph_deliberate() -> &'static str {
    if caps().unicode { "⚠" } else { "!" }
}
pub fn glyph_echo() -> &'static str {
    if caps().unicode { "↳" } else { "->" }
}

/// The `Error:` label in front of a failure, in the failure color.
pub fn error_label() -> String {
    paint(Tone::Err, "Error:")
}

/// OSC 8 hyperlink (clickable in modern terminals); plain text elsewhere.
pub fn link(url: &str, text: &str) -> String {
    if caps().color {
        format!("\x1b]8;;{url}\x1b\\{text}\x1b]8;;\x1b\\")
    } else {
        text.to_string()
    }
}

/// OSC 52: put `s` on the terminal's clipboard (silently unsupported in some
/// terminals; harmless there). Only on a tty.
/// Offer `s` to the terminal's clipboard (OSC 52). Returns whether it can
/// plausibly have landed: written to a terminal AND a session with a
/// clipboard behind it. Callers claim "(copied to clipboard)" only on `true`.
pub fn clipboard(s: &str) -> bool {
    use base64_mini::enc;
    if caps().live {
        err_write(&format!("\x1b]52;c;{}\x07", enc(s.as_bytes())));
        return crate::platform::clipboard_reachable();
    }
    false
}

mod base64_mini {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    pub fn enc(d: &[u8]) -> String {
        let mut out = String::with_capacity(d.len().div_ceil(3) * 4);
        for ch in d.chunks(3) {
            let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
            let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if ch.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if ch.len() > 2 { T[n as usize & 63] as char } else { '=' });
        }
        out
    }
}

// ----------------------------------------------------------------- status --
// One living line on stderr, redrawn in place on a tty; on a pipe, nothing
// until a final say()/done() line. Spinner frames are braille.

static LIVE: AtomicBool = AtomicBool::new(false);

fn clear_live() {
    if LIVE.swap(false, Ordering::Relaxed) && caps().live {
        err_write("\r\x1b[2K");
    }
}

/// Write to stderr WITHOUT the print macros' panic on a closed pipe. Human
/// output is a side channel of the work: a reader that stopped reading it
/// (`send f --to b 2>&1 | head -1`) must not end the work. The write error is
/// dropped; the command finishes and exits with its real result.
fn err_write(s: &str) {
    // A process that redraws a live block hands every stderr write to one
    // writer thread (`queue_stderr`): a paused terminal (Ctrl-S, a stalled
    // ssh) then blocks that thread only, never a caller holding a lock that a
    // signal path needs. Order is kept: one queue, one writer.
    if out_push(Out::Raw(s.to_string())) {
        return;
    }
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(s.as_bytes());
    let _ = e.flush();
}

/// A latency mark line (`filament_transport::hooks::mark`): through the
/// stderr queue when this process has one (`queue_stderr`), so the caller
/// never waits on the destination; written in place otherwise.
pub fn mark_line(line: &str) {
    err_write(&format!("{line}\n"));
}

/// Write `s` to stderr as is (a terminal mode escape), in order with every
/// other line this process prints.
pub fn write_raw(s: &str) {
    err_write(s);
}

/// One queued piece of stderr output. The live block's operations are kept
/// as operations (not bytes) so the writer, which alone knows what is on the
/// screen, turns them into bytes: a frame can then be replaced by a newer
/// one while the terminal is paused, and the rewind always matches the rows
/// actually drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// Bytes as they are.
    Raw(String),
    /// A line to print above the live block (or plainly when none is drawn).
    Line(String),
    /// Draw the block with these rows, replacing what is drawn.
    Frame(Vec<String>),
    /// Erase the block.
    End,
    /// Stop tracking the block without touching the screen.
    Forget,
    /// Clear the screen (the block with it).
    Clear,
}

/// Queue `op`, keeping at most one pending frame at the tail: while the
/// terminal is paused, frames replace each other instead of piling up (about
/// 7 MB an hour at two frames a second), and on resume only the latest is
/// drawn. Lines and every other operation are never dropped. Pure.
pub fn out_coalesce(q: &mut std::collections::VecDeque<Out>, op: Out) {
    if matches!(op, Out::Frame(_)) && matches!(q.back(), Some(Out::Frame(_))) {
        q.pop_back();
    }
    q.push_back(op);
}

/// Drop the block operations still waiting (frames, erases, clears) and put
/// a Forget first, so nothing queued touches a screen that is no longer
/// ours. Lines stay, and print plainly. Pure.
pub fn out_abandon_block(q: &mut std::collections::VecDeque<Out>) {
    q.retain(|o| !matches!(o, Out::Frame(_) | Out::End | Out::Clear));
    q.push_front(Out::Forget);
}

/// The writer's view of the screen: the rows of the block it last drew.
#[derive(Debug, Default)]
pub struct Screen {
    drawn: Vec<String>,
}

impl Screen {
    /// The bytes for `op`, given what is on the screen. Pure.
    pub fn apply(&mut self, op: Out, raw: bool) -> String {
        match op {
            Out::Raw(s) => s,
            Out::Line(l) => {
                if self.drawn.is_empty() {
                    terminal_line(&l, raw)
                } else {
                    let mut s = block_rewind(self.drawn.len());
                    s.push_str(&terminal_line(&l, true));
                    s.push_str(&block_frame(&self.drawn));
                    s
                }
            }
            Out::Frame(rows) => {
                let mut s = block_rewind(self.drawn.len());
                s.push_str(&block_frame(&rows));
                self.drawn = rows;
                s
            }
            Out::End => block_rewind(std::mem::take(&mut self.drawn).len()),
            Out::Forget => {
                self.drawn.clear();
                String::new()
            }
            Out::Clear => {
                self.drawn.clear();
                "\x1b[H\x1b[2J".to_string()
            }
        }
    }
}

struct OutQueue {
    q: std::collections::VecDeque<Out>,
    /// The writer is in the middle of a write.
    busy: bool,
}

static OUTQ: OnceLock<(std::sync::Mutex<OutQueue>, std::sync::Condvar)> = OnceLock::new();

/// Queue `op` when the writer runs; false when it does not (write directly).
fn out_push(op: Out) -> bool {
    let Some((m, cv)) = OUTQ.get() else { return false };
    let Ok(mut g) = m.lock() else { return false };
    out_coalesce(&mut g.q, op);
    cv.notify_one();
    true
}

fn out_queued() -> bool {
    OUTQ.get().is_some()
}

/// From now on, this process writes stderr through one writer thread. For a
/// command that redraws a live block: no caller ever blocks on the terminal.
pub fn queue_stderr() {
    let mut first = false;
    OUTQ.get_or_init(|| {
        first = true;
        (
            std::sync::Mutex::new(OutQueue { q: std::collections::VecDeque::new(), busy: false }),
            std::sync::Condvar::new(),
        )
    });
    if first {
        std::thread::spawn(|| {
            let mut screen = Screen::default();
            loop {
                let Some((m, cv)) = OUTQ.get() else { return };
                let op = {
                    let Ok(mut g) = m.lock() else { return };
                    loop {
                        if let Some(op) = g.q.pop_front() {
                            g.busy = true;
                            break op;
                        }
                        g.busy = false;
                        g = match cv.wait(g) {
                            Ok(g) => g,
                            Err(_) => return,
                        };
                    }
                };
                let bytes = screen.apply(op, RAW.load(Ordering::Acquire));
                if !bytes.is_empty() {
                    let mut e = std::io::stderr().lock();
                    let _ = e.write_all(bytes.as_bytes());
                    let _ = e.flush();
                }
                if let Ok(mut g) = m.lock() {
                    g.busy = !g.q.is_empty();
                }
            }
        });
    }
}

/// Wait, at most `limit`, for queued stderr to reach the terminal. Called
/// before an exit or a stop so the last output is not lost or delayed;
/// bounded so a paused terminal cannot hold either forever. True when
/// everything was written.
pub fn flush_stderr(limit: Duration) -> bool {
    let Some((m, _)) = OUTQ.get() else { return true };
    let until = Instant::now() + limit;
    loop {
        if let Ok(g) = m.lock() {
            if g.q.is_empty() && !g.busy {
                return true;
            }
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

// Sticky status (C22): an open question or countdown survives interleaved
// say() lines, async events (route detection, peer chatter) print ABOVE it
// and the sticky line is repainted, instead of clobbering a half-typed
// prompt (observed live: "accept? [y/N]     route: direct").
static STICKY: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn paint_live(line: &str) {
    clear_live();
    err_write(line);
    LIVE.store(true, Ordering::Relaxed);
}

// ------------------------------------------------------------ live block --
// A multi-row panel redrawn in place at the bottom of the terminal (the
// running `forward`). Other lines print ABOVE it: `emit` erases the block,
// writes its line, and draws the block again, so nothing scrolls through it.

/// The rows on screen now (how many to rewind) and the rows to redraw.
static BLOCK: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);

/// The bytes that rewind and erase a block of `rows` rows drawn with no
/// trailing newline, leaving the cursor at column 0 of its first row. Pure.
pub fn block_rewind(rows: usize) -> String {
    if rows == 0 {
        return String::new();
    }
    let mut s = String::from("\r\x1b[2K");
    for _ in 1..rows {
        s.push_str("\x1b[1A\x1b[2K");
    }
    // Then everything below: a row the terminal wrapped (a resize) left a
    // tail under the block that the per-row erase never reaches.
    s.push_str("\x1b[J");
    s
}

/// The frame for `rows`: each row erased before it is written (a shorter
/// row leaves nothing of the longer one), joined with CR LF so the block
/// draws the same in raw and cooked mode. Pure.
pub fn block_frame(rows: &[String]) -> String {
    let mut s = String::new();
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            s.push_str("\r\n");
        }
        s.push_str("\x1b[2K");
        s.push_str(r);
    }
    s
}

/// Draw (or redraw) the live block. Live terminals only; a no-op elsewhere.
pub fn block_show(rows: &[String]) {
    if !caps().live || PTY_OWNED.load(Ordering::Acquire) {
        return;
    }
    let Ok(mut b) = BLOCK.lock() else { return };
    clear_live();
    if out_queued() {
        // The writer knows what is drawn; it rewinds exactly that.
        out_push(Out::Frame(rows.to_vec()));
        *b = Some(rows.to_vec());
        return;
    }
    let prev = b.as_ref().map(|r| r.len()).unwrap_or(0);
    // One write per frame, so the redraw never flickers row by row.
    let mut out = block_rewind(prev);
    out.push_str(&block_frame(rows));
    err_write(&out);
    *b = Some(rows.to_vec());
}

/// Erase the live block and stop redrawing it.
pub fn block_end() {
    let Ok(mut b) = BLOCK.lock() else { return };
    if let Some(rows) = b.take() {
        if out_queued() {
            out_push(Out::End);
        } else {
            err_write(&block_rewind(rows.len()));
        }
    }
}

/// Stop tracking the live block WITHOUT touching the screen: the terminal
/// belongs to someone else now (the process was backgrounded or suspended),
/// so writing a rewind there would erase the shell's prompt. The next
/// `block_show` draws a fresh block at the cursor.
pub fn block_forget() {
    if let Ok(mut b) = BLOCK.lock() {
        b.take();
        // Block output still waiting (a terminal paused, or a stop that came
        // before the writer caught up) must not land on a screen that is no
        // longer ours: drop it, keep the lines.
        if let Some((m, _)) = OUTQ.get() {
            if let Ok(mut g) = m.lock() {
                out_abandon_block(&mut g.q);
            }
        }
    }
}

/// Clear the whole screen and forget the block. After a resize the terminal
/// may have rewrapped the block's rows, so the rows to rewind are no longer
/// known; a clean screen is the one state that is.
pub fn block_clear_screen() {
    if let Ok(mut b) = BLOCK.lock() {
        b.take();
        if !out_push(Out::Clear) {
            err_write("\x1b[H\x1b[2J");
        }
    }
}

/// Whether a live block owns the bottom of the terminal.
pub fn block_active() -> bool {
    BLOCK.lock().map(|b| b.is_some()).unwrap_or(false)
}

// ------------------------------------------------------------- broken pipe --

/// A reader that stopped reading is not a failure of this command.
///
/// `tunlion status | head -2` exited 101 with a Rust panic: Rust ignores
/// SIGPIPE, so every write after `head` exits returns EPIPE, and `println!` /
/// `eprintln!` panic on any write error. Standard tools die quietly there
/// (SIGPIPE); this does the equivalent for the output macros everywhere at
/// once: a panic whose cause is a print hitting a closed pipe ends the command
/// with nothing more on the terminal, and every other panic reports exactly as
/// before. The process exits with the code the command had ALREADY decided on
/// (`exit_code_on_closed_pipe`), else 0, as ripgrep does: the consumer asked
/// for less, and a pipeline under `set -o pipefail` must not fail because
/// `head` did its job. A command whose answer IS its exit code decides it
/// before printing: `status` with no daemon exits 11 piped into `head` exactly
/// as it does unpiped (it exited 0 there, losing the answer a script needed).
///
/// SIGPIPE itself stays ignored on purpose. Restoring its default would also
/// kill the daemon on any write to a peer or a child that went away, which is
/// exactly the case the ignored signal exists for.
pub fn exit_quietly_on_broken_pipe() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or("");
        if is_broken_pipe_print(payload) {
            crate::exit_codes::terminate_process(CLOSED_PIPE_EXIT.load(Ordering::Relaxed));
        }
        // What was queued before the panic is written before its report.
        flush_stderr(Duration::from_millis(200));
        previous(info);
    }));
}

/// The exit code a closed pipe ends the command with: 0 unless the command
/// has already decided its answer, or the command is an ACTION (below).
static CLOSED_PIPE_EXIT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// 128 + SIGPIPE, what a shell reports for a process SIGPIPE killed.
pub const CLOSED_PIPE_UNFINISHED: i32 = 141;

/// Verbs that only LOOK: when their reader stops reading, nothing is left
/// undone, so a closed pipe exits with the code they decided (0 by default),
/// as `head` asked. Every other verb is an action (send, sync, exec, receive,
/// add, ...): its work is not finished when its output stops being read.
const READ_ONLY_VERBS: &[&str] = &[
    "status", "devices", "logs", "reach", "doctor", "id", "addr", "requests", "completions", "man",
    "help",
];

/// The closed-pipe exit for this verb before it decides anything. `None` is
/// bare `tunlion` (the tour) or `--help`/`--version`: read-only.
///
/// An action whose reader went away must never exit 0 for work it did not do:
/// `tunlion send f --to beta 2>&1 | head -1` exited 0 in 0.6 s with nothing
/// delivered, because the second human line panicked into this hook. Human
/// lines no longer panic (`err_write`), so an action keeps working silently
/// and exits with its real result. This default covers what is left: a bare
/// print to a closed STDOUT inside an action ends it with 141, never 0.
pub fn closed_pipe_default(verb: Option<&str>) -> i32 {
    match verb {
        None => 0,
        Some(v) if READ_ONLY_VERBS.contains(&v) => 0,
        Some(_) => CLOSED_PIPE_UNFINISHED,
    }
}

/// Record the verb on the command line, once, before anything prints.
pub fn set_closed_pipe_verb(verb: Option<&str>) {
    CLOSED_PIPE_EXIT.store(closed_pipe_default(verb), Ordering::Relaxed);
}

/// Record the exit code this command has decided on, BEFORE it prints, so a
/// reader that closes the pipe early (`| head -1`) does not turn the answer
/// into 0. Only for commands whose exit code is the answer; everything else
/// keeps the default, 0.
pub fn exit_code_on_closed_pipe(code: i32) {
    CLOSED_PIPE_EXIT.store(code, Ordering::Relaxed);
}

/// True for the panic std raises when `print!`/`eprint!` hit a closed pipe:
/// "failed printing to stdout: Broken pipe (os error 32)". Windows words EPIPE
/// as "The pipe is being closed. (os error 232)".
pub fn is_broken_pipe_print(msg: &str) -> bool {
    msg.starts_with("failed printing to")
        && (msg.contains("Broken pipe") || msg.contains("os error 32)") || msg.contains("os error 232)"))
}
// Deliberately NOT also "any error whose cause is BrokenPipe": a peer socket
// or a child's stdin closing mid-transfer is a real failure of the command,
// and exiting 0 on it would report a send that did not happen as a success.
// Only the print macros' own panic names our stdout or stderr for certain.

/// Permanent line (survives in scrollback); repaints any sticky line below.
/// The raw emitter, every leveled helper funnels through here once it has
/// decided the line is in-budget. Use the leveled helpers (`critical`/`say`/
/// `debug`/`trace`) at call sites so the verbosity gate is applied.
fn emit(line: &str) {
    let line = decorate(line);
    // An interactive shell owns the terminal: it IS the remote display, so a
    // line written there lands in the middle of the remote screen. Divert it.
    if PTY_OWNED.load(Ordering::Acquire) {
        pty_log(&line);
        return;
    }
    clear_live();
    // A live block (the forward panel) stays at the bottom: rewind it, print
    // this line where it was, and draw it again below.
    if let Ok(b) = BLOCK.lock() {
        if b.is_some() && out_push(Out::Line(line.clone())) {
            return;
        }
        if let Some(rows) = b.as_ref() {
            let mut out = block_rewind(rows.len());
            out.push_str(&terminal_line(&line, true));
            out.push_str(&block_frame(rows));
            err_write(&out);
            return;
        }
    }
    err_write(&terminal_line(&line, RAW.load(Ordering::Acquire)));
    if let Ok(s) = STICKY.lock() {
        if let Some(st) = s.as_ref() {
            if caps().live {
                paint_live(st);
            }
        }
    }
}

// ------------------------------------------------------- raw-mode terminal --

/// The terminal is in raw mode (output post-processing off): a bare `\n`
/// moves down without returning to column 0, so every line would start where
/// the last one ended (the "staircase"). Set by whoever enables raw mode.
static RAW: AtomicBool = AtomicBool::new(false);

/// An interactive `tunlion shell` owns the terminal. Every diagnostic is
/// diverted to the session log instead (see `pty_session_begin`).
static PTY_OWNED: AtomicBool = AtomicBool::new(false);

/// Lines diverted while a shell owned the terminal: where they went, the open
/// file (lazily created on the first line), and how many.
struct PtyLog {
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
    lines: usize,
}
static PTY_LOG: std::sync::Mutex<Option<PtyLog>> = std::sync::Mutex::new(None);

/// How one line is written to the terminal. Pure. Cooked: the line and `\n`
/// (the tty adds the CR). Raw: return to column 0, clear what is there, write
/// the line, then an explicit CR LF, so no line can start mid-row.
pub fn terminal_line(line: &str, raw: bool) -> String {
    if raw {
        format!("\r\x1b[2K{line}\r\n")
    } else {
        format!("{line}\n")
    }
}

/// Raw mode went on or off. Lines printed while it is on use the raw form.
pub fn set_raw(on: bool) {
    RAW.store(on, Ordering::Release);
}

/// The session log an interactive shell diverts its diagnostics to.
pub fn pty_session_log_path() -> std::path::PathBuf {
    crate::settings::config_dir().join("shell-session.log")
}

/// An interactive shell now owns the terminal (raw mode is on and the screen
/// is the remote display). Until `pty_session_end`, nothing this process
/// prints reaches the terminal; it goes to `pty_session_log_path()`, replaced
/// per session so it holds this session only.
pub fn pty_session_begin() {
    set_raw(true);
    if let Ok(mut g) = PTY_LOG.lock() {
        *g = Some(PtyLog { path: pty_session_log_path(), file: None, lines: 0 });
    }
    PTY_OWNED.store(true, Ordering::Release);
}

/// The shell released the terminal and cooked mode is back. If anything was
/// diverted, say where it is, once, on a clean line.
pub fn pty_session_end() {
    PTY_OWNED.store(false, Ordering::Release);
    set_raw(false);
    let log = PTY_LOG.lock().ok().and_then(|mut g| g.take());
    if let Some(note) = log.and_then(|l| pty_log_note(l.lines, &l.path)) {
        emit(&note);
    }
}

/// The one line that points at the diverted diagnostics. Pure.
pub fn pty_log_note(lines: usize, path: &std::path::Path) -> Option<String> {
    match lines {
        0 => None,
        1 => Some(format!("tunlion: 1 diagnostic line from this session is in {}", path.display())),
        n => Some(format!("tunlion: {n} diagnostic lines from this session are in {}", path.display())),
    }
}

fn pty_log(line: &str) {
    let Ok(mut g) = PTY_LOG.lock() else { return };
    let Some(log) = g.as_mut() else { return };
    if log.file.is_none() {
        log.file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log.path)
            .ok();
    }
    // A log that cannot be opened loses the line; the terminal still must not
    // get it, that is the point of owning it.
    if let Some(f) = log.file.as_mut() {
        let stamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ");
        if writeln!(f, "{stamp} {}", strip_ansi(line)).is_ok() {
            log.lines += 1;
        }
    }
}

/// INFO level (the default): the normal useful lines, connection established,
/// ✓ peer / route, transfer started/complete, pairing success. Printed at the
/// default verbosity and above; suppressed under `-q`.
pub fn say(line: &str) {
    if demoted(line) {
        debug(line);
        return;
    }
    if enabled(Level::Info) {
        emit(line);
    }
}

/// Line prefixes this process shows only at `-v`, whatever level their
/// sender chose. A command that reports a state its own way (the forward's
/// status view) demotes the internal lines that would repeat it, without
/// changing what the daemon and the log hosts print.
static DEMOTED: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

/// Show lines starting with `prefix` only at `-v` in this process.
pub fn demote_to_debug(prefix: &'static str) {
    if let Ok(mut d) = DEMOTED.lock() {
        if !d.contains(&prefix) {
            d.push(prefix);
        }
    }
}

fn demoted(line: &str) -> bool {
    let l = line.trim_start_matches('\r');
    DEMOTED.lock().map(|d| d.iter().any(|p| l.starts_with(p))).unwrap_or(false)
}

/// One machine-readable JSON document on STDOUT, a line of its own. The
/// `--json` result and failure envelopes go through here rather than a bare
/// print so stdout carries exactly what a script parses and nothing else; it
/// is never verbosity-gated, because a `-q` script still needs its answer.
pub fn json_out(v: &serde_json::Value) {
    // This command's answer is on stdout now; an interrupt after this must
    // not add a second document (exit_codes::report_interrupted).
    crate::exit_codes::note_json_answered();
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

/// An EVENT line on STDOUT under `--json`, ahead of the command's one result
/// object (`send --json` with a code prints `{"event":"code",...}` first).
/// Unlike [`json_out`] it does not count as the answer: the result object,
/// or the interrupt failure object, still follows.
pub fn json_event(v: &serde_json::Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

/// CRITICAL level: the value-prop + must-see lines, the route label, the relay
/// banner, P1's fall-to-relay, P5's upgrade/relay-released, and fatal errors.
/// ALWAYS printed, even under `-q` (critical is level 0).
pub fn critical(line: &str) {
    if enabled(Level::Critical) {
        emit(line);
    }
}

/// A structured, must-see PROBLEM block, for an error the user has to act on.
/// Instead of one dense sentence, it breaks the message into a red `✗` headline,
/// an optional one-line explanation, and a list of concrete next steps - far
/// easier to scan than a wall of prose. Each line rides the CRITICAL channel
/// (always shown, even under `-q`) and `paint()` (color only on a tty, clean in a
/// pipe). Steps are pre-formatted by the caller, so a step may embed a command in
/// the brand accent, e.g. `paint(Tone::Brand, "tunlion pty box")`.
pub fn problem(headline: &str, detail: &str, steps: &[String]) {
    critical(&format!("{} {}", paint(Tone::Err, glyph_err()), paint(Tone::Bold, headline)));
    if !detail.is_empty() {
        critical(&format!("  {detail}"));
    }
    if !steps.is_empty() {
        critical(&format!("  {}", paint(Tone::Dim, "try one of:")));
        for s in steps {
            critical(&format!("    {} {s}", paint(Tone::Brand, "•")));
        }
    }
}

/// A structured CAUTION block: `problem`'s shape at warning tone, for an action
/// that SUCCEEDED but did not accomplish what the operator was reaching for.
///
/// Separate from `problem` because a red `✗` after a command that worked reads
/// as failure and teaches people to distrust the output: a security verb that
/// worked but left the thing it was aimed at in place must say so, or the
/// operator loses nothing without being told (#244).
pub fn caution(headline: &str, detail: Option<&str>, steps: &[String]) {
    shortfall(headline, detail, "to actually remove it:", steps);
}

/// The same block for a ceremony that stopped short of what was asked (a pairing
/// that did not become one of your devices): the steps finish it.
pub fn unfinished(headline: &str, detail: Option<&str>, steps: &[String]) {
    shortfall(headline, detail, "to finish it:", steps);
}

fn shortfall(headline: &str, detail: Option<&str>, steps_heading: &str, steps: &[String]) {
    critical(&format!("{} {}", paint(Tone::Warn, glyph_warn()), paint(Tone::Bold, headline)));
    if let Some(d) = detail.filter(|d| !d.is_empty()) {
        critical(&format!("  {d}"));
    }
    if !steps.is_empty() {
        critical(&format!("  {}", paint(Tone::Dim, steps_heading)));
        for s in steps {
            critical(&format!("    {} {s}", paint(Tone::Brand, "•")));
        }
    }
}

/// DEBUG level (`-v`): resilience internals, stall detected, resuming, in-place
/// repair, signaling reconnecting/reconnected, warm cutover, upgrade-probe
/// attempts. No-op at the default level.
pub fn debug(line: &str) {
    if enabled(Level::Debug) {
        emit(line);
    }
}

/// TRACE level (`-vv` / `TUNLION_LOG=trace`): ICE candidates, per-frame,
/// signaling / direct-offer detail. No-op below trace.
pub fn trace(line: &str) {
    if enabled(Level::Trace) {
        emit(line);
    }
}

/// Transient line: replaced by the next say()/status()/bar tick. No-op noise
/// on pipes (suppressed entirely). An open STICKY (a question awaiting its
/// keypress) outranks transients, progress bars wait their turn rather than
/// hiding the question (C23: users answered questions they couldn't see).
pub fn status(line: &str) {
    if !caps().live || PTY_OWNED.load(Ordering::Acquire) || block_active() {
        return;
    }
    if let Ok(s) = STICKY.lock() {
        if s.is_some() {
            return;
        }
    }
    paint_live(line);
}

// ------------------------------------------------------- ceremony progress --
// The one place a ceremony says what it is waiting for. A prompt that is open
// owns the screen (nothing is printed under "Add it? [y/N]:"); on a live
// terminal the line is one line updated in place; off a terminal each change
// is one line and a repeat is none; and the line is taken down when the
// ceremony's outcome is decided.

/// What `progress` does with a line. Pure, so every combination is tested.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum ProgressStep {
    Skip,
    Replace,
    Print,
}

pub(crate) fn progress_decision(live: bool, prompt_open: bool, last: Option<&str>, line: &str) -> ProgressStep {
    if prompt_open || last == Some(line) {
        ProgressStep::Skip
    } else if live {
        ProgressStep::Replace
    } else {
        ProgressStep::Print
    }
}

static PROMPTS_OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static PROGRESS_LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub(crate) fn prompt_is_open() -> bool {
    PROMPTS_OPEN.load(Ordering::Acquire) > 0
}

/// Held for as long as a question waits for its answer.
pub(crate) struct PromptOpen;

impl PromptOpen {
    pub(crate) fn new() -> Self {
        PROMPTS_OPEN.fetch_add(1, Ordering::AcqRel);
        PromptOpen
    }
}

impl Drop for PromptOpen {
    fn drop(&mut self) {
        PROMPTS_OPEN.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The line clipped to leave the last column free: a line that wraps is cleared
/// by its last row only.
pub(crate) fn progress_fit(line: &str, width: usize) -> String {
    crate::codeentry::fit(line, width.saturating_sub(1))
}

/// Say what a ceremony is waiting for (plain text; it is dimmed here). See the
/// block comment above.
pub(crate) fn progress(text: &str) {
    let line = paint(Tone::Dim, &progress_fit(text, crate::codeentry::term_width()));
    let line = line.as_str();
    let Ok(mut last) = PROGRESS_LAST.lock() else { return };
    let live = caps().live && caps().tty && std::io::stdout().is_terminal();
    match progress_decision(live, prompt_is_open(), last.as_deref(), line) {
        ProgressStep::Skip => return,
        ProgressStep::Replace => status(line),
        ProgressStep::Print => say(line),
    }
    *last = Some(line.to_string());
}

/// Takes the progress line down however the ceremony ends.
pub(crate) struct ProgressScope;

impl Drop for ProgressScope {
    fn drop(&mut self) {
        progress_end();
    }
}

/// The ceremony is decided: take the progress line down.
pub(crate) fn progress_end() {
    if let Ok(mut last) = PROGRESS_LAST.lock() {
        if last.take().is_some() {
            clear_live();
        }
    }
}

/// How long a wait is allowed to stay silent before a transient line appears.
/// A fast warm/extablish path finishes inside this window, so it prints
/// nothing at all; only a genuinely slow one says it is waiting.
pub const WAIT_STATUS_DELAY: Duration = Duration::from_millis(300);

/// Whether a transient wait line may be shown at all: a live terminal (never a
/// pipe, so a script's stderr gets no progress chatter), not `--quiet` (info is
/// off), and not `--json` (stdout is the only machine surface; stderr stays
/// clean too). Pure so every combination is testable without a terminal.
pub fn wait_status_visible(
    tty: bool,
    live: bool,
    quiet: bool,
    json: bool,
    elapsed: Duration,
    delay: Duration,
) -> bool {
    tty && live && !quiet && !json && elapsed >= delay
}

/// The live decision behind [`wait_status_visible`], resolved against this
/// process's terminal and verbosity. Callers still own the DELAY: they print
/// with [`status`] only once `WAIT_STATUS_DELAY` has passed.
pub fn wait_status_enabled() -> bool {
    // BOTH streams must be terminals. `exec ... | head` and `exec > file` are
    // pipelines/scripts even when stderr happens to be a terminal; a transient
    // line there is exactly the complaint this delay exists to fix.
    let tty = caps().tty && std::io::stdout().is_terminal();
    wait_status_visible(
        tty,
        caps().live,
        !enabled(Level::Info),
        crate::exit_codes::json_mode(),
        WAIT_STATUS_DELAY,
        WAIT_STATUS_DELAY,
    )
}

/// Erase the transient line, if one is up. Deliberately safe when nothing is:
/// a fast path that finishes before the delay calls this unconditionally.
pub fn clear_status() {
    clear_live();
}

/// Echo a single-key answer cleanly (raw mode disables terminal echo, and a
/// bare eprint would land inside whatever transient line is on screen).
pub fn answer_echo(c: char) {
    clear_live();
    let line = format!("  {} {}", paint(Tone::Dim, glyph_echo()), paint(Tone::Bold, &c.to_string()));
    err_write(&terminal_line(&line, RAW.load(Ordering::Acquire)));
}

/// A status line that survives interleaved say()s until cleared, for open
/// questions and countdowns.
pub fn sticky(line: &str) {
    let was_open = STICKY
        .lock()
        .map(|mut s| s.replace(line.to_string()).is_some())
        .unwrap_or(false);
    let c = caps();
    if c.tty && !c.live {
        // TERM=dumb: no line to repaint, so a new question (or the first
        // frame of a countdown) is printed once, plainly, rather than not at
        // all, and its later updates are not.
        if !was_open {
            err_write(&format!("{line}\n"));
        }
        return;
    }
    status(line);
}

/// A sticky line for a question that waits on the user: the knock in front of
/// it says "your move". Live terminals only, like `sticky`; the permanent copy
/// of the question is printed with `say` and stays unmarked.
pub fn sticky_ask(line: &str) {
    sticky(&format!("  {} {}", knock(), line.trim_start()));
}

/// Echo one raw-mode keystroke (raw mode disables terminal echo).
pub fn echo_char(c: char) {
    eprint!("{c}");
}

/// Erase one echoed keystroke.
pub fn erase_one() {
    eprint!("\x08 \x08");
}

pub fn clear_sticky() {
    let had = STICKY.lock().map(|mut s| s.take().is_some()).unwrap_or(false);
    if had && caps().live {
        clear_live();
    }
}

/// Milliseconds since the process started: the clock both motifs run on.
fn motion_ms() -> u128 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis()
}

/// The waiting indicator: the design's pulse (the cursor squashes on a `|..||`
/// rhythm), for a wait on the OTHER side. Callers redraw it every ~120 ms.
pub fn spinner_frame() -> char {
    let c = caps();
    crate::style::pulse_frame(motion_ms(), c.unicode, c.reduced_motion)
}

/// The pulse, painted in the accent: ready to put at the front of a status line.
pub fn pulse() -> String {
    paint(Tone::Accent, &spinner_frame().to_string())
}

/// The design's knock (three hops of the cursor), painted in the accent: for a
/// line where something waits on YOU (a question, an approval). Static lines
/// get the resting frame; a redrawn line animates.
pub fn knock() -> String {
    let c = caps();
    paint(Tone::Accent, &crate::style::knock_frame(motion_ms(), c.unicode, c.reduced_motion).to_string())
}

// ------------------------------------------------------------- progress bar --

pub struct Progress {
    label: String,
    total: u64,
    started: Instant,
    rate_ema: f64,
    last_draw: Instant,
    last_bytes: u64,
}

impl Progress {
    pub fn new(label: &str, total: u64) -> Progress {
        Progress {
            label: label.to_string(),
            total,
            started: Instant::now(),
            rate_ema: 0.0,
            last_draw: Instant::now() - std::time::Duration::from_secs(1),
            last_bytes: 0,
        }
    }

    /// Thin bar: done in the accent (━), boundary ╸, rest dim.
    pub fn tick(&mut self, bytes: u64) {
        let now = Instant::now();
        if now.duration_since(self.last_draw).as_millis() < 100 {
            return;
        }
        let dt = now.duration_since(self.last_draw).as_secs_f64();
        let inst = (bytes.saturating_sub(self.last_bytes)) as f64 / dt.max(0.001);
        // EMA so the rate reads steady instead of jittering every frame
        self.rate_ema = if self.rate_ema == 0.0 { inst } else { 0.85 * self.rate_ema + 0.15 * inst };
        self.last_draw = now;
        self.last_bytes = bytes;
        if !caps().live {
            return;
        }
        let frac = (bytes as f64 / self.total.max(1) as f64).min(1.0);
        let width = 22usize;
        let filled = (frac * width as f64) as usize;
        let bar = if caps().unicode {
            let done = "━".repeat(filled.min(width));
            let edge = if filled < width { "╸" } else { "" };
            let rest = "─".repeat(width - filled - if filled < width { 1 } else { 0 });
            format!("{}{}{}", paint(Tone::Accent, &done), paint(Tone::Accent, edge), paint(Tone::Dim, &rest))
        } else {
            let done = "=".repeat(filled.min(width));
            let rest = "-".repeat(width - filled);
            format!("{done}{rest}")
        };
        let eta = if self.rate_ema > 1.0 && bytes < self.total {
            let s = ((self.total - bytes) as f64 / self.rate_ema) as u64;
            format!("{}:{:02}", s / 60, s % 60)
        } else {
            "-:--".into()
        };
        status(&format!(
            "  {}  {}  {}  {}  {}",
            self.label,
            bar,
            paint(Tone::Bold, &format!("{:>3.0}%", frac * 100.0)),
            paint(Tone::Dim, &format!("{}/s", crate::human(self.rate_ema as u64))),
            paint(Tone::Dim, &eta),
        ));
    }

    /// Final summary line; rings the bell (opt-in via tty) for long transfers.
    ///
    /// Times from construction to NOW, so it is only honest where "the last byte
    /// was handled" and "the transfer finished" are the same instant. That holds
    /// on the RECEIVE path (the bytes are in hand). It does NOT hold on the send
    /// path, where the sender stops writing long before the wire drains: see
    /// `transfer_summary` and #262.
    pub fn done(&self, bytes: u64) {
        let secs = self.started.elapsed().as_secs_f64().max(0.001);
        let rate = bytes as f64 / secs;
        say(&format!(
            "  {} {}  {}",
            paint(Tone::Ok, glyph_ok()),
            self.label,
            paint(Tone::Dim, &format!("{} · {}/s", crate::human(bytes), crate::human(rate as u64))),
        ));
        if caps().tty && secs > 30.0 {
            err_write("\x07");
        }
    }
}

/// The final one-line summary for a SENT transfer, timed by the caller.
///
/// Split out from `Progress::done` because on the send path the moment we stop
/// writing is not the moment the transfer finished. `flush()` on the direct-QUIC
/// transport returns once the bytes are accepted into quinn's send buffer, and
/// those buffers are deliberately large (`direct.rs`), so a 10MB file is queued
/// in about 20ms while the wire is still draining. Timing against that printed
/// `484.1 MB/s` for a transfer measured at `2.53 MB/s`, a 191x overstatement, on
/// a link whose RTT is 142ms (#262). WebRTC hid the bug because SCTP applies real
/// backpressure, so writing cannot run ahead of the wire.
///
/// The caller therefore supplies an interval that ends when delivery was
/// CONFIRMED (the whole-file-verified `delivery-ack`), not when writing stopped.
pub fn transfer_summary(label: &str, bytes: u64, secs: f64) {
    let secs = secs.max(0.001);
    let rate = bytes as f64 / secs;
    say(&format!(
        "  {} {}  {}",
        paint(Tone::Ok, glyph_ok()),
        label,
        paint(Tone::Dim, &format!("{} · {}/s", crate::human(bytes), crate::human(rate as u64))),
    ));
    if caps().tty && secs > 30.0 {
        err_write("\x07");
    }
}

// ------------------------------------------------------------- table / align --

/// A simple column-aligned table for status displays. Respects TTY/color gating.
///
/// Usage:
/// ```
/// let mut table = ui::Table::new(&["NAME", "ADDRESS", "LAST SEEN"]);
/// table.row(&[&name, &addr, &last_seen]);
/// table.print();
/// ```
pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
    widths: Vec<usize>,
}

impl Table {
    /// Create a new table with column headers.
    pub fn new(headers: &[&str]) -> Self {
        let widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
        Table {
            headers: headers.iter().map(|s| s.to_string()).collect(),
            rows: Vec::new(),
            widths,
        }
    }

    /// Add a row to the table. Column widths auto-expand as needed.
    pub fn row(&mut self, cells: &[&str]) {
        let row: Vec<String> = cells.iter().map(|s| s.to_string()).collect();
        for (i, cell) in row.iter().enumerate() {
            if i < self.widths.len() {
                self.widths[i] = self.widths[i].max(cell.len());
            }
        }
        self.rows.push(row);
    }

    /// Format a single row with padded columns.
    fn format_row(&self, cells: &[String], is_header: bool) -> String {
        let mut parts = Vec::new();
        for (i, cell) in cells.iter().enumerate() {
            let width = self.widths.get(i).copied().unwrap_or(cell.len());
            let padded = format!("{:<width$}", cell, width = width);
            if is_header && caps().tty {
                parts.push(paint(Tone::Dim, &padded));
            } else {
                parts.push(padded);
            }
        }
        parts.join("  ")
    }

    /// Print the table to stdout.
    pub fn print(&self) {
        // Header
        println!("{}", self.format_row(&self.headers, true));
        // Rows
        for row in &self.rows {
            println!("{}", self.format_row(row, false));
        }
    }

    /// Check if the table is empty.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

// --------------------------------------------------------------------- QR --

/// Render a QR code in half-height blocks (2 modules per char row). Empty
/// string when unicode is unavailable.
pub fn qr(url: &str) -> String {
    if !caps().unicode {
        return String::new();
    }
    // #184/QR: EcLevel::M (15% correction) instead of the default-adjacent
    // choice. The v2 invitation token (#186) is ~227 chars, so the QR fits an
    // 80-wide terminal at M with headroom, and M recovers more of a code
    // someone photographs off a glossy screen at an angle than L did. (L was
    // only introduced to buy columns for the 780-char v1 token; the reason is
    // gone, so L must not persist by inheritance.)
    let Ok(code) = qrcode::QrCode::with_error_correction_level(
        url.as_bytes(),
        qrcode::EcLevel::M,
    ) else {
        return String::new();
    };
    let w = code.width();
    let get = |x: i32, y: i32| -> bool {
        if x < 0 || y < 0 || x >= w as i32 || y >= w as i32 {
            false
        } else {
            code[(x as usize, y as usize)] == qrcode::Color::Dark
        }
    };
    let mut out = String::new();
    let q = 2; // quiet zone
    let mut y = -q;
    while y < w as i32 + q {
        out.push_str("         ");
        for x in -q..w as i32 + q {
            out.push(match (get(x, y), get(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
        y += 2;
    }
    out
}

/// Number of terminal rows the rendered QR needs (half-block: one row per two
/// modules, plus the quiet zone). None when unicode is unavailable.
pub fn qr_rows(url: &str) -> Option<usize> {
    if !caps().unicode {
        return None;
    }
    let Ok(code) = qrcode::QrCode::with_error_correction_level(url.as_bytes(), qrcode::EcLevel::M) else {
        return None;
    };
    Some((code.width() as usize + 4) / 2)
}

/// Does the QR fit in the terminal below `rows_used` rows of surrounding text?
pub fn qr_fits(url: &str, rows_used: usize) -> bool {
    match qr_rows(url) {
        Some(rows) => {
            let term_h = crossterm::terminal::size().map(|(_, h)| h as usize).unwrap_or(usize::MAX);
            rows_used + rows <= term_h
        }
        None => false,
    }
}

/// Render a QR if it fits the terminal height, else the payload plus the
/// numbers. A QR whose top is cut off looks broken and cannot resolve; better
/// to say so plainly (#190). `rows_used` is how many rows the surrounding text
/// has already printed above the QR (review header etc).
pub fn qr_or_text(url: &str, rows_used: usize) -> String {
    if qr_fits(url, rows_used) {
        qr(url)
    } else {
        match qr_too_tall_note(url, rows_used) {
            Some(note) => format!("  {note}\n  {url}"),
            None => format!("  {url}"),
        }
    }
}

/// Why the QR is not drawn, when the reason is the window height. `None` when
/// no QR could be drawn at all (no unicode, e.g. a plain or dumb terminal) or
/// the height is unknown: "the QR needs 0 rows and this window has 40" was a
/// sentence about a QR that never existed.
pub fn qr_too_tall_note(url: &str, rows_used: usize) -> Option<String> {
    let rows = qr_rows(url)?;
    let height = crossterm::terminal::size().ok().map(|(_, h)| h as usize)?;
    (rows_used + rows > height).then(|| {
        format!("(the QR needs {rows} rows and this window has {height}; the top would be cut off)")
    })
}

#[cfg(test)]
mod live_block_tests {
    use super::{block_frame, block_rewind, demote_to_debug, demoted, out_abandon_block, out_coalesce, Out, Screen};
    use std::collections::VecDeque;

    /// While the terminal is paused, frames replace each other; lines and
    /// erases are never dropped.
    #[test]
    fn frames_coalesce_and_lines_never_drop() {
        let mut q = VecDeque::new();
        out_coalesce(&mut q, Out::Frame(vec!["a".into()]));
        out_coalesce(&mut q, Out::Frame(vec!["b".into()]));
        out_coalesce(&mut q, Out::Line("hello".into()));
        out_coalesce(&mut q, Out::Frame(vec!["c".into()]));
        out_coalesce(&mut q, Out::Frame(vec!["d".into()]));
        assert_eq!(
            Vec::from(q),
            vec![Out::Frame(vec!["b".into()]), Out::Line("hello".into()), Out::Frame(vec!["d".into()])]
        );
        let mut q = VecDeque::new();
        for i in 0..10_000 {
            out_coalesce(&mut q, Out::Frame(vec![format!("{i}")]));
        }
        assert_eq!(q.len(), 1, "an hour of paused frames is one frame");
    }

    /// The writer rewinds exactly the rows it drew, whatever was queued.
    #[test]
    fn the_screen_rewinds_what_it_drew() {
        let mut s = Screen::default();
        let f = s.apply(Out::Frame(vec!["x".into(), "y".into()]), false);
        assert_eq!(f, "\x1b[2Kx\r\n\x1b[2Ky");
        let l = s.apply(Out::Line("hi".into()), false);
        assert!(l.starts_with(&block_rewind(2)) && l.contains("hi") && l.ends_with("\x1b[2Ky"), "{l:?}");
        assert_eq!(s.apply(Out::End, false), block_rewind(2));
        assert_eq!(s.apply(Out::Line("plain".into()), false), "plain\n", "no block, a plain line");
        s.apply(Out::Frame(vec!["z".into()]), false);
        assert_eq!(s.apply(Out::Forget, false), "");
        assert_eq!(s.apply(Out::End, false), "", "forgotten: nothing to erase");
    }

    /// Abandoning drops pending block output and keeps lines, Forget first.
    #[test]
    fn abandoning_the_block_keeps_the_lines() {
        let mut q = VecDeque::from(vec![
            Out::Frame(vec!["a".into()]),
            Out::Line("kept".into()),
            Out::End,
            Out::Clear,
        ]);
        out_abandon_block(&mut q);
        assert_eq!(Vec::from(q), vec![Out::Forget, Out::Line("kept".into())]);
    }

    /// A demoted prefix is recognised (also behind a CR); other lines are not.
    #[test]
    fn demoted_prefixes_match_only_their_lines() {
        demote_to_debug("l2: link reader exited");
        assert!(demoted("l2: link reader exited peer=x primary=true"));
        assert!(demoted("\rl2: link reader exited peer=x"));
        assert!(!demoted("l2: peer revoked, closing the live stream"));
    }

    /// Rewinding N rows clears the row the cursor is on, climbs N-1 more, and
    /// erases to the end of the screen (a wrapped tail), so a redraw starts
    /// exactly where the block began.
    #[test]
    fn rewind_climbs_one_less_than_the_rows_drawn() {
        assert_eq!(block_rewind(0), "");
        assert_eq!(block_rewind(1), "\r\x1b[2K\x1b[J");
        assert_eq!(block_rewind(3), "\r\x1b[2K\x1b[1A\x1b[2K\x1b[1A\x1b[2K\x1b[J");
    }

    /// Rows are joined with CR LF (correct in raw and cooked mode), each is
    /// erased before it is written, and there is no trailing newline, which
    /// is what `block_rewind` assumes.
    #[test]
    fn a_frame_erases_each_row_and_ends_on_the_last() {
        let f = block_frame(&["a".to_string(), "bb".to_string()]);
        assert_eq!(f, "\x1b[2Ka\r\n\x1b[2Kbb");
        assert!(!f.ends_with('\n'));
    }
}

#[cfg(test)]
mod raw_terminal_tests {
    use super::*;

    /// In raw mode a bare LF does not return the carriage, so each line would
    /// start where the last one ended. Every raw line starts at column 0 with
    /// the row cleared and ends with an explicit CR LF.
    #[test]
    fn raw_lines_start_at_column_zero_and_end_crlf() {
        let raw = terminal_line("tunlion: ICE-CONFIG peer=x", true);
        assert!(raw.starts_with("\r\x1b[2K"));
        assert!(raw.ends_with("\r\n"));
        assert_eq!(raw.matches('\n').count(), 1);
        assert!(!raw.trim_end_matches("\r\n").contains('\n'));
        assert_eq!(terminal_line("plain", false), "plain\n");
    }

    #[test]
    fn the_log_note_names_the_file_only_when_something_was_diverted() {
        let p = std::path::Path::new("/x/shell-session.log");
        assert_eq!(pty_log_note(0, p), None);
        assert_eq!(
            pty_log_note(1, p).unwrap(),
            "tunlion: 1 diagnostic line from this session is in /x/shell-session.log"
        );
        assert!(pty_log_note(37, p).unwrap().starts_with("tunlion: 37 diagnostic lines"));
    }
}

#[cfg(test)]
mod verbosity_tests {
    use super::*;

    /// D: the progress bar wrote ESC[2K under TERM=dumb. Only a tty that is
    /// not dumb is redrawn in place.
    #[test]
    fn term_dumb_is_never_redrawn_in_place() {
        assert!(!live_from(true, "dumb"));
        assert!(!live_from(false, "xterm-256color"));
        assert!(live_from(true, "xterm-256color"));
        assert!(live_from(true, ""));
    }

    /// D: `-y` said "Accept every offer without prompting", but a code is
    /// already consent and is never asked about; the help says so now.
    #[test]
    fn receive_yes_help_says_what_it_controls() {
        let cmd = <crate::Cli as clap::CommandFactory>::command();
        let recv = cmd.find_subcommand("receive").expect("receive");
        let yes = recv.get_arguments().find(|a| a.get_id() == "yes").expect("-y");
        let help = yes.get_help().map(|h| h.to_string()).unwrap_or_default();
        assert!(help.contains("room") && help.contains("code"), "{help}");
        assert!(!help.contains("every offer"), "{help}");
    }

    #[test]
    fn flags_map_to_levels() {
        // -q wins → critical; no flags → info; -v → debug; -vv (and up) → trace.
        assert_eq!(resolve_from_flags(0, true), Level::Critical);
        assert_eq!(resolve_from_flags(2, true), Level::Critical); // quiet beats -v count
        assert_eq!(resolve_from_flags(0, false), Level::Info);
        assert_eq!(resolve_from_flags(1, false), Level::Debug);
        assert_eq!(resolve_from_flags(2, false), Level::Trace);
        assert_eq!(resolve_from_flags(9, false), Level::Trace); // saturates
    }

    /// The exec wait line is a courtesy, never a contract: a fast path prints
    /// nothing, and a pipe/quiet/JSON run never sees it even when slow.
    #[test]
    fn a_wait_line_is_delayed_and_only_for_a_live_tty() {
        let d = WAIT_STATUS_DELAY;
        // Fast path: finished before the delay, so no line.
        assert!(!wait_status_visible(true, true, false, false, Duration::from_millis(50), d));
        // Slow cold path: the line appears once the delay passed.
        assert!(wait_status_visible(true, true, false, false, Duration::from_millis(350), d));
        // Piped stderr: absent, however slow.
        assert!(!wait_status_visible(false, false, false, false, Duration::from_secs(9), d));
        // `--quiet`: absent.
        assert!(!wait_status_visible(true, true, true, false, Duration::from_secs(9), d));
        // `--json`: absent.
        assert!(!wait_status_visible(true, true, false, true, Duration::from_secs(9), d));
        // TERM=dumb: tty but not live, so absent (no control sequences).
        assert!(!wait_status_visible(true, false, false, false, Duration::from_secs(9), d));
    }

    #[test]
    fn enabled_respects_ceiling() {
        // At the default (info) ceiling, critical+info print; debug+trace gated.
        VERBOSITY.store(Level::Info as u8, Ordering::Relaxed);
        assert!(enabled(Level::Critical));
        assert!(enabled(Level::Info));
        assert!(!enabled(Level::Debug));
        assert!(!enabled(Level::Trace));

        // Under -q (critical), only critical prints.
        VERBOSITY.store(Level::Critical as u8, Ordering::Relaxed);
        assert!(enabled(Level::Critical));
        assert!(!enabled(Level::Info));
        assert!(!enabled(Level::Debug));

        // Under -v (debug), critical+info+debug print, trace still gated.
        VERBOSITY.store(Level::Debug as u8, Ordering::Relaxed);
        assert!(enabled(Level::Critical));
        assert!(enabled(Level::Info));
        assert!(enabled(Level::Debug));
        assert!(!enabled(Level::Trace));

        // restore default for any later same-process readers.
        VERBOSITY.store(Level::Info as u8, Ordering::Relaxed);
    }

    /// `tunlion status | head -2` exited 101: std panics with exactly this
    /// text when a print hits a closed pipe. Only that panic is quiet; any
    /// other panic, including one that merely mentions a pipe, still reports.
    #[test]
    fn only_a_print_into_a_closed_pipe_is_a_quiet_exit() {
        assert!(is_broken_pipe_print("failed printing to stdout: Broken pipe (os error 32)"));
        assert!(is_broken_pipe_print("failed printing to stderr: Broken pipe (os error 32)"));
        assert!(is_broken_pipe_print(
            "failed printing to stdout: The pipe is being closed. (os error 232)"
        ));
        assert!(!is_broken_pipe_print("failed printing to stdout: No space left on device (os error 28)"));
        assert!(!is_broken_pipe_print("called `Result::unwrap()` on an `Err` value: Broken pipe"));
        assert!(!is_broken_pipe_print("index out of bounds"));
    }

    /// A closed pipe ends the command with the code it had decided on, 0 by
    /// default: `status | head -1` with no daemon must still exit 11.
    #[test]
    fn a_closed_pipe_keeps_the_decided_exit_code() {
        use std::sync::atomic::Ordering;
        assert_eq!(super::CLOSED_PIPE_EXIT.load(Ordering::Relaxed), 0, "default: a reader that stopped is not a failure");
        super::exit_code_on_closed_pipe(11);
        assert_eq!(super::CLOSED_PIPE_EXIT.load(Ordering::Relaxed), 11);
        super::exit_code_on_closed_pipe(0);
    }

    /// J1: `send f --to beta 2>&1 | head -1` exited 0 with nothing delivered.
    /// A read-only verb's closed pipe is the success `head` asked for; an
    /// action's is never 0 for work it did not finish.
    #[test]
    fn a_closed_pipe_never_turns_undone_work_into_success() {
        for v in ["status", "devices", "logs", "reach", "doctor", "id"] {
            assert_eq!(super::closed_pipe_default(Some(v)), 0, "{v} only looks");
        }
        assert_eq!(super::closed_pipe_default(None), 0, "bare tunlion, --help");
        for v in ["send", "sync", "exec", "receive", "backup", "add", "join", "up", "mount", "something-new"] {
            assert_eq!(super::closed_pipe_default(Some(v)), 141, "{v} is an action");
        }
        assert_ne!(super::CLOSED_PIPE_UNFINISHED, 0);
    }

    /// The other half of J1: human lines never panic into the hook, so an
    /// action whose stderr reader left keeps working. The emitter must not
    /// use the panicking print macros.
    #[test]
    fn human_lines_do_not_use_the_panicking_macros() {
        // A Windows checkout has CRLF line endings.
        let src = tunlion_source_scan::source!("ui.rs");
        let body = |name: &str| {
            let start = src.find(&format!("fn {name}(")).expect(name);
            let end = src[start..].find("\n}\n").map(|e| start + e).unwrap();
            src[start..end].to_string()
        };
        for f in ["emit", "paint_live", "clear_live", "answer_echo", "clipboard"] {
            let b = body(f);
            assert!(!b.contains("eprint"), "{f} uses a panicking print macro");
        }
    }
}

#[cfg(test)]
mod transfer_units {
    /// Transfer sizes and rates divide by 1024, so they carry the binary
    /// labels. "1.0 MB" for 1048576 bytes was a decimal label on a binary
    /// number.
    #[test]
    fn human_labels_match_the_1024_divisor() {
        assert_eq!(crate::human(512), "512 B");
        assert_eq!(crate::human(1024), "1.0 KiB");
        assert_eq!(crate::human(1536), "1.5 KiB");
        assert_eq!(crate::human(1024 * 1024), "1.0 MiB");
        assert_eq!(crate::human(5 * 1024 * 1024 * 1024), "5.0 GiB");
        assert_eq!(crate::human(2 * 1024u64.pow(4)), "2.0 TiB");
    }
}

#[cfg(test)]
mod progress_line_tests {
    use super::*;

    #[test]
    fn a_progress_line_is_never_printed_while_a_prompt_is_open() {
        // Owner-run defect 3: "waiting for ..." landed under "Add it? [y/N]:".
        for live in [true, false] {
            assert_eq!(progress_decision(live, true, None, "waiting"), ProgressStep::Skip);
            assert_eq!(progress_decision(live, true, Some("old"), "waiting"), ProgressStep::Skip);
        }
    }

    #[test]
    fn a_live_terminal_updates_the_one_line_in_place() {
        assert_eq!(progress_decision(true, false, None, "waiting"), ProgressStep::Replace);
        assert_eq!(progress_decision(true, false, Some("waiting"), "still waiting"), ProgressStep::Replace);
    }

    #[test]
    fn off_a_terminal_each_change_is_one_line_and_a_repeat_is_none() {
        assert_eq!(progress_decision(false, false, None, "waiting"), ProgressStep::Print);
        assert_eq!(progress_decision(false, false, Some("waiting"), "waiting"), ProgressStep::Skip);
        assert_eq!(progress_decision(false, false, Some("waiting"), "still waiting"), ProgressStep::Print);
    }

    #[test]
    fn a_progress_line_never_wraps() {
        // Captured in tmux, 55 columns: the 72-column line wrapped, the in-place
        // clear took only the last row, and the first row stayed on screen.
        let line = "  \u{b7} waiting for owner-host to confirm this is one of its owner's devices";
        let fitted = progress_fit(line, 55);
        assert!(fitted.chars().count() < 55, "{fitted}");
        assert!(fitted.ends_with('\u{2026}'));
        assert_eq!(progress_fit(line, 200), line, "a wide terminal keeps the whole line");
    }

    #[test]
    fn an_open_prompt_is_counted_and_closes_with_its_guard() {
        assert!(!prompt_is_open());
        let g = PromptOpen::new();
        assert!(prompt_is_open());
        drop(g);
        assert!(!prompt_is_open());
    }
}

#[cfg(test)]
mod scripting_output_tests {
    use super::*;

    /// J7: with LANG=C or TERM=dumb the output carried ✓ ⚡ → ●.
    #[test]
    fn ascii_terminals_get_ascii_glyphs() {
        let s = |v: &str| Some(v.to_string());
        assert!(!unicode_from(None, None, s("C"), "xterm"), "LANG=C");
        assert!(!unicode_from(None, None, s("en_US.UTF-8"), "dumb"), "TERM=dumb");
        assert!(unicode_from(None, None, s("en_US.UTF-8"), "xterm-256color"));
        assert!(!unicode_from(s("C"), None, s("en_US.UTF-8"), "xterm"), "LC_ALL wins");
        assert!(unicode_from(s(""), None, s("en_US.UTF-8"), "xterm"), "an empty LC_ALL is unset");
        assert_eq!(ascii_glyphs("  ✓ up (pid 7)"), "  ok up (pid 7)");
        assert_eq!(ascii_glyphs("  ⚡ warm  ○ cold → ●"), "  * warm  o cold -> *");
        assert_eq!(ascii_glyphs("café.txt delivered"), "café.txt delivered", "user data passes through");
        for (g, a) in ASCII_GLYPHS {
            assert!(a.is_ascii(), "{g} maps to non-ASCII");
        }
    }

    /// J7: "known device 'beta' appeared" 14 times in 150 lines, and no
    /// timestamps. Copies within the window fold into a count on the next
    /// printing; every printed line starts with an ISO timestamp.
    #[test]
    fn daemon_log_lines_are_stamped_and_repeats_fold() {
        let mut seen = std::collections::HashMap::new();
        let t0 = Instant::now();
        let l = "known device 'beta' appeared, connecting";
        assert_eq!(fold_decision(&mut seen, l, t0), Some(0), "first time prints");
        for i in 1..14 {
            assert_eq!(fold_decision(&mut seen, l, t0 + std::time::Duration::from_secs(i)), None);
        }
        assert_eq!(fold_decision(&mut seen, "other", t0), Some(0), "a different line is not folded");
        let later = t0 + DEDUP_WINDOW + std::time::Duration::from_secs(1);
        assert_eq!(fold_decision(&mut seen, l, later), Some(13), "the next printing carries the count");
        assert_eq!(fold_decision(&mut seen, l, later), None, "and the window restarts");
        let line = stamped_line("2026-10-11T01:02:03Z", &folded_line(l, 13));
        assert!(line.starts_with("2026-10-11T01:02:03Z known device"), "{line}");
        assert!(line.ends_with("(and 13 more like it in the last 60s)"), "{line}");
        assert_eq!(folded_line("x", 0), "x");
        // Bounded: a flood of distinct lines cannot grow the map without limit.
        for i in 0..(DEDUP_MAX * 2) {
            fold_decision(&mut seen, &format!("line {i}"), t0);
        }
        assert!(seen.len() <= DEDUP_MAX);
    }

    #[test]
    fn strip_ansi_removes_color_and_links_keeps_text() {
        assert_eq!(strip_ansi("plain"), "plain");
        assert_eq!(strip_ansi("\x1b[1;38;5;166mFLEET\x1b[0m  /  x"), "FLEET  /  x");
        assert_eq!(strip_ansi("\x1b[38;2;216;102;42mcode\x1b[0m"), "code");
        assert_eq!(strip_ansi("\x1b]8;;https://a.b\x1b\\site\x1b]8;;\x1b\\ ok"), "site ok");
        assert_eq!(strip_ansi("a\x1b]52;c;Zm9v\x07b"), "ab");
        assert_eq!(strip_ansi("caf\u{e9} \u{2713}"), "caf\u{e9} \u{2713}", "non-ASCII text survives");
    }

    #[test]
    fn header_keeps_its_text() {
        // Whatever the color decision, the words of a heading never change.
        let h = header(Tone::Brand, Tone::Dim, "TUNLION  /  3 DEVICES  /  AVAILABLE");
        assert_eq!(strip_ansi(&h), "TUNLION  /  3 DEVICES  /  AVAILABLE");
    }
}

/// Process start, for `timing`. Set once, as early in `main` as possible.
static STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Record the process start. Idempotent.
pub fn mark_start() {
    let _ = STARTED.get_or_init(std::time::Instant::now);
}

/// `TUNLION_TIMING=1`: print how long after start a user-visible moment
/// happened (menu drawn, code shown). Measures what "light" means, time to the
/// next thing on screen, instead of guessing it. Silent otherwise.
pub fn timing(moment: &str) {
    if std::env::var_os("TUNLION_TIMING").is_none() {
        return;
    }
    let ms = STARTED.get().map(|t| t.elapsed().as_millis()).unwrap_or(0);
    let mut err = std::io::stderr().lock();
    let _ = std::io::Write::write_all(&mut err, format!("\r\x1b[2K[tunlion t+{ms}ms] {moment}\r\n").as_bytes());
}


#[cfg(test)]
mod mark_queue_tests {
    use super::*;

    /// A latency mark goes through the stderr queue in a process that has one
    /// (the daemon): with the log's destination stalled (here, another thread
    /// holding stderr, as a write waiting on the journal does), the marking
    /// thread goes on. Written in place, the event loop and a link's reader
    /// stopped for 50 to 110 ms behind the store's fsyncs (link-latency L4, a
    /// keystroke 162 ms; L3, an exec 287 ms).
    #[test]
    fn a_latency_mark_never_waits_on_the_log_destination() {
        crate::install_transport_hooks();
        queue_stderr();
        let stalled = std::io::stderr().lock();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            filament_transport::hooks::mark("LATMARK 0 0 exec a-test-mark");
            let _ = tx.send(());
        });
        let went = rx.recv_timeout(Duration::from_millis(500)).is_ok();
        drop(stalled);
        assert!(went, "a latency mark waited on the log's destination");
    }

    /// Every latency mark of the daemon crates is written through the hook,
    /// never in place.
    #[test]
    fn no_latency_mark_is_written_in_place() {
        let needle = ["eprint", "ln!(\"LAT", "MARK"].concat();
        for (rel, text) in tunlion_source_scan::workspace_sources(&["crates"]) {
            let body = tunlion_source_scan::production(&text);
            assert!(!body.contains(needle.as_str()), "{rel} writes a latency mark in place");
        }
    }
}
