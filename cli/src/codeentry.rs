// Interactive, steered, color-coded code entry, the CLI sibling of the
// browser's CodeInput / CustomCodeEntry. When `pair`/`recv`/`send` run WITHOUT
// a code (or with a malformed one) AND we're allowed to be interactive (see the
// gate in main.rs), we drop into a browser-like live entry:
//
//   * auto-inserts dashes (space -> '-'), refuses bad characters entirely,
//   * judges the code instantly with color (red / amber / green),
//   * steers the user (REPL-like: won't submit an incomplete code).
//
// DESIGN: the crossterm event loop is kept THIN. ALL formatting + judging lives
// in PURE functions (`format_buffer`, `judge`) so they're unit-testable with no
// TTY. The judging uses the SHARED `filament_pake` split/normalize functions and
// the crate's `password_word_tokens`, so the CLI's verdict matches the browser
// and the actual PAKE parse byte-for-byte.

use crate::ui;
use std::io::Write;

/// Which side of the ceremony we're judging for. CREATE = the user is minting a
/// code for someone else (pair creator / `send --code`); CLAIM = the user is
/// typing a code somebody read them (`pair <code>` / `recv <code>`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Create,
    Claim,
}

/// How "done" the current buffer is. Drives the color of the steer line and
/// whether Enter is allowed to submit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    /// nothing typed yet, dim hint
    Empty,
    /// content, but not a submittable code, amber, keep steering
    Incomplete,
    /// a complete, submittable code, green, Enter submits
    Ready,
}

/// The pure verdict for a buffer: a level (color), a one-line steer message, and
/// an optional preview of the resolved code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgment {
    pub level: Level,
    pub steer: String,
    pub preview: Option<String>,
}

/// Normalize a raw buffer the way the browser's CodeInput `format` does, but
/// toward the SPAKE2-normalized lower-case form (so what the user sees IS what
/// gets hashed). Pure + total:
///   * lowercase,
///   * map space (and any whitespace) -> '-',
///   * collapse runs of '-' to a single '-',
///   * strip leading '-',
///   * KEEP only [a-z0-9-]; everything else is dropped (bad chars never enter).
///
/// We intentionally do NOT strip a trailing '-' here, the user may be mid-type
/// between words, and a visible trailing dash is correct feedback. `judge`
/// tolerates it via the shared split.
pub fn format_buffer(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        let mapped = if ch.is_whitespace() { '-' } else { ch.to_ascii_lowercase() };
        if mapped == '-' {
            // collapse runs; drop a leading dash entirely
            if prev_dash || out.is_empty() {
                continue;
            }
            out.push('-');
            prev_dash = true;
        } else if mapped.is_ascii_lowercase() || mapped.is_ascii_digit() {
            out.push(mapped);
            prev_dash = false;
        }
        // anything else (punctuation, symbols, non-ascii) is simply not inserted
    }
    out
}

/// Is `s` a 3-5 ASCII-digit nameplate (the minted-code suffix shape)?
fn is_nameplate(s: &str) -> bool {
    (3..=5).contains(&s.len()) && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Judge a buffer for the given mode. PURE, uses the shared pake split/normalize
/// and the crate strength floor, so it agrees with the browser and the real parse.
///
/// `auto_nameplate` is the stable machine-minted number shown (dimmed) in the
/// CREATE preview, mint it ONCE per session (like the browser's autoNpRef) and
/// pass it in, so the preview doesn't reshuffle on every keystroke.
pub fn judge(buf: &str, mode: Mode, auto_nameplate: &str) -> Judgment {
    let normalized = crate::pake::norm_code(buf);
    let trimmed = normalized.trim_matches('-');

    // An INVITATION pasted into a code reader. The buffer filter drops the
    // colons, so it arrives as `filament-invitev2...`. It is never a code,
    // and pressing Enter on it would mint or claim garbage: name the reader
    // that takes it instead.
    if pasted_invitation(trimmed) {
        return Judgment {
            level: Level::Incomplete,
            steer: INVITATION_IN_CODE_ENTRY.to_string(),
            preview: None,
        };
    }

    if trimmed.is_empty() {
        let steer = match mode {
            Mode::Claim => "type the code they read you, e.g. brave-otter-3141".to_string(),
            Mode::Create => "type two words, or press Enter for a generated pair".to_string(),
        };
        return Judgment { level: Level::Empty, steer, preview: None };
    }

    match mode {
        Mode::Claim => {
            // Claim side: the shared `split_code` peels the TRAILING dash-group as
            // the nameplate; everything before it is the password (words).
            let (np, pw) = crate::pake::split_code(trimmed);
            let has_words = !pw.is_empty();
            let np_ok = is_nameplate(&np);
            if np_ok && has_words {
                return Judgment {
                    level: Level::Ready,
                    steer: "✓ ready, press enter".to_string(),
                    preview: Some(format!("{pw} · {np}")),
                };
            }
            // A single trailing group, no words (split_code returns np=whole, pw
            // empty). Two shapes land here and need different nudges:
            //   * a bare NUMBER (e.g. "3141"): the words are what's missing.
            //   * a bare WORD (e.g. "brave"): split_code mistook the lone word for
            //     a nameplate, so "add the words before the number" reads wrong;
            //     nudge toward the full words-then-number shape instead.
            if !has_words {
                let bare_is_number = np.bytes().all(|b| b.is_ascii_digit());
                let steer = if bare_is_number {
                    "add the words before the number".to_string()
                } else {
                    "keep going, a full code is words then a 3-5 digit number".to_string()
                };
                return Judgment {
                    level: Level::Incomplete,
                    steer,
                    preview: None,
                };
            }
            // Words present but the trailing group isn't a 3-5 digit nameplate.
            Judgment {
                level: Level::Incomplete,
                steer: "keep going, a full code ends in a 3-5 digit number".to_string(),
                preview: None,
            }
        }
        Mode::Create => {
            // A whole code typed where words are chosen: someone was GIVEN a
            // code and is accepting it. The nameplate is always machine-minted,
            // so a creator never types one; minting `<their words>-<our number>`
            // from it (what this used to do) left both sides waiting on
            // different codes. Enter accepts it instead (Outcome::Claim).
            if let Some(code) = received_code_in_create(trimmed) {
                return Judgment {
                    level: Level::Ready,
                    steer: format!("\u{2713} that is a code you were given, press enter to accept {code}"),
                    preview: None,
                };
            }
            // Create side: keep ALL words as the password; the nameplate is always
            // machine-minted. `split_chosen_code` only strips a trailing 3-5 digit
            // group, so "gigantic-element" keeps both words.
            let (words, _np) = crate::pake::split_chosen_code(trimmed);
            if crate::password_word_tokens(&words) < 2 {
                return Judgment {
                    level: Level::Incomplete,
                    steer: "add another word, easier to say and harder to guess".to_string(),
                    preview: None,
                };
            }
            Judgment {
                level: Level::Ready,
                steer: format!("✓ {words}, press enter to create"),
                // the auto-nameplate rides along dimmed in the preview
                preview: Some(format!("{words}-{auto_nameplate}")),
            }
        }
    }
}

/// What the steer line says when an invitation lands in a code entry.
pub(crate) const INVITATION_IN_CODE_ENTRY: &str =
    "that is an invitation, not a code: press Esc, then run `tunlion join` and paste it there";

/// Does the (normalized) buffer hold a pasted invitation? Pure.
pub(crate) fn pasted_invitation(normalized: &str) -> bool {
    normalized.starts_with("filament-invite")
}

/// In a CREATE entry, a buffer that is a complete received code (two or more
/// words, then a 3-5 digit nameplate) is the code to accept, normalized. A
/// creator never types the number, so its presence is the signal. Pure.
pub(crate) fn received_code_in_create(normalized: &str) -> Option<String> {
    let trimmed = normalized.trim_matches('-');
    let (np, pw) = crate::pake::split_code(trimmed);
    if is_nameplate(&np) && crate::password_word_tokens(&pw) >= 2 {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// The OUTCOME of one interactive entry session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The user submitted a Ready buffer. For CREATE this is the words-only
    /// password (no nameplate); for CLAIM it's the normalized full code.
    Submitted(String),
    /// CREATE only: the user typed a complete code they were GIVEN. The caller
    /// accepts it (the join path) instead of minting a new one.
    Claim(String),
    /// The user pressed Enter on an EMPTY buffer (a deliberate "use the default",
    /// auto-mint for create, local-network for recv/send).
    Empty,
    /// Esc (or Ctrl-D on an empty buffer), the user backed out entirely.
    Cancelled,
    /// Ctrl-C. Raw mode turns it into a key, so no SIGINT arrives; the caller
    /// must still exit as an interrupt (130), as the shell would report it.
    Interrupted,
}

// --------------------------------------------------------------------------
// The thin crossterm event loop. Everything above is pure + tested; this part
// only wires keystrokes -> format_buffer/judge and paints.
// --------------------------------------------------------------------------

/// RAII guard: enables raw mode on construction and ALWAYS restores the terminal
/// on drop (success, cancel, error, OR panic). This is the one thing we must
/// never get wrong, a leaked raw mode wedges the user's shell.
pub struct RawGuard {
    active: bool,
    newline: bool,
}

impl RawGuard {
    pub fn enable() -> std::io::Result<RawGuard> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(RawGuard { active: true, newline: true })
    }

    /// For screens that erase themselves and manage their own line endings (the
    /// picker): restore the terminal without adding a blank line, or every
    /// answered choice would leave a gap behind it.
    pub fn enable_inline() -> std::io::Result<RawGuard> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(RawGuard { active: true, newline: false })
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        if self.active {
            // Best-effort restore; never panic in drop.
            let _ = crossterm::terminal::disable_raw_mode();
            // Move to a fresh line and show the cursor so the prompt that follows
            // starts clean.
            let mut err = std::io::stderr();
            let _ = crossterm::execute!(err, crossterm::cursor::Show);
            if self.newline {
                let _ = write!(err, "\r\n");
            }
            let _ = err.flush();
        }
    }
}

/// The color for a level, from the design palette (nothing when color is off).
fn level_color(level: Level) -> String {
    ui::tone_code(match level {
        Level::Empty => ui::Tone::Dim,
        Level::Incomplete => ui::Tone::Warn,
        Level::Ready => ui::Tone::Ok,
    })
}

/// Render the entry on a SINGLE line, redrawn in place. We deliberately avoid
/// save/restore-cursor (`\x1b[s`/`\x1b[u`) and newlines: some shells ignore SCO
/// save/restore, which made the entry walk down a line per keystroke on those
/// terminals. A single line cleared with CR + erase-line (`\r\x1b[2K`) redraws
/// consistently on every terminal.
fn render(prompt: &str, buf: &str, j: &Judgment) {
    let mut err = std::io::stderr();
    let reset = ui::tone_reset();
    let color = level_color(j.level);
    // ONE terminal row, always: a steer longer than what is left of the row
    // wrapped, and `\r\x1b[2K` then cleared only the last row, so every
    // keystroke left a stale line behind. Fit steer and preview to the width.
    let used = prompt.chars().count() + buf.chars().count() + 3;
    let room = term_width().saturating_sub(used + 1);
    let (steer, preview_text) = fit_steer(&j.steer, j.preview.as_deref(), room);
    let preview = match preview_text {
        Some(p) => format!("  {}", ui::paint(ui::Tone::Dim, &p)),
        None => String::new(),
    };
    // Clear the whole line, then draw: prompt+buffer, a gap, the colored steer
    // plus optional dim preview.
    let _ = write!(err, "\r\x1b[2K{prompt}{buf}   {color}{steer}{reset}{preview}");
    // Put the caret back right after the typed buffer (browser-like), so typing
    // continues at the end of the code rather than after the steer text.
    let col = prompt.chars().count() + buf.chars().count();
    let _ = write!(err, "\r");
    if col > 0 {
        let _ = write!(err, "\x1b[{col}C");
    }
    let _ = err.flush();
}

/// Fit the steer (and the preview after it, two spaces apart) into `room`
/// columns: the preview goes first, then the steer is clipped with an
/// ellipsis. Pure.
pub(crate) fn fit_steer(steer: &str, preview: Option<&str>, room: usize) -> (String, Option<String>) {
    let s_len = steer.chars().count();
    if let Some(p) = preview {
        if s_len + 2 + p.chars().count() <= room {
            return (steer.to_string(), Some(p.to_string()));
        }
    }
    (fit(steer, room), None)
}

/// Which slice of a list a picker shows, and how much is out of sight.
///
/// Split out because it is the only arithmetic in the renderer and it is the
/// part that can be wrong in a way nobody notices: an off-by-one here either
/// hides a row or reports a count that does not match what is drawn, and the
/// redraw then rewinds the wrong number of lines and eats the scrollback.
///
/// Returns `(first, view, above, below)`.
pub(crate) fn viewport_window(sel: usize, len: usize, max: usize) -> (usize, usize, usize, usize) {
    let view = max.min(len);
    if view == 0 {
        return (0, 0, 0, 0);
    }
    // Keep the selection inside the window, scrolling only as far as needed.
    let first = sel.saturating_sub(view - 1).min(len - view);
    (first, view, first, len - first - view)
}

/// How many list rows a picker shows at once before it starts scrolling.
pub(crate) const VIEWPORT: usize = 5;

/// The window after a move, scrolling only when the selection leaves it: ↓ on
/// the last visible row moves the window by one, ↑ on a middle row moves
/// nothing. `prev_first` is the window's first row before the move. Returns
/// `(first, view, above, below)`. Pure.
pub(crate) fn viewport_follow(prev_first: usize, sel: usize, len: usize, max: usize) -> (usize, usize, usize, usize) {
    let view = max.max(1).min(len);
    if view == 0 {
        return (0, 0, 0, 0);
    }
    let sel = sel.min(len - 1);
    let mut first = prev_first.min(len - view);
    if sel < first {
        first = sel;
    } else if sel >= first + view {
        first = sel + 1 - view;
    }
    (first, view, first, len - first - view)
}

/// Rows a picker shows: [`VIEWPORT`], or fewer on a short terminal (the
/// header, the two scroll hints and the footer need their lines too).
pub(crate) fn viewport_rows() -> usize {
    viewport_rows_for(crossterm::terminal::size().ok().map(|(_, h)| h as usize))
}

/// [`viewport_rows`] for a terminal of `height` rows (None: unknown). Pure.
pub(crate) fn viewport_rows_for(height: Option<usize>) -> usize {
    match height {
        Some(h) => h.saturating_sub(5).clamp(1, VIEWPORT),
        None => VIEWPORT,
    }
}

/// Letters for rows past the ninth, in order. j, k and q are the picker's own
/// keys and are never handed out.
const ROW_LETTERS: &str = "abcdefghilmnoprstuvwxyz";

// --------------------------------------------------------------------------
// The one picker. Every interactive choice in the CLI draws through here, so a
// flow never changes look halfway (the access screens used to have their own
// `>` picker with different keys and hints next to this one's `❯`).
//
// Fluid, not stacked: while open, the list redraws in place. Once answered, the
// list is ERASED and, by default, one dim summary line stays (`✓ Temporary
// access`), so a session reads as a short trail of decisions instead of a wall of
// stale menus. Number keys answer immediately; arrows + Enter still work.
// --------------------------------------------------------------------------

/// What remains on screen after a picker is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collapse {
    /// Erase the list, leave `✓ <chosen item>`. The default for one-shot choices.
    Summary,
    /// Erase the list and leave nothing. For menus a flow revisits in a loop
    /// (a composer's main screen), where a trail of summaries would pile up.
    Erase,
}

/// Options for one picker session. `Default` is a plain one-shot choice.
#[derive(Clone, Copy, Default)]
pub struct PickOpts<'a> {
    /// Extra single-key answers shown on the hint line, e.g. `('r', "refresh")`.
    pub hints: &'a [(char, &'a str)],
    /// `None` means Summary.
    pub collapse: Option<Collapse>,
    /// When set, the picker also returns `Cancelled` as soon as this flips, so a
    /// live screen (running access) can be torn down by the session ending.
    pub stop: Option<&'a std::sync::atomic::AtomicBool>,
    /// Which row starts selected (clamped), e.g. the finish row of a composer
    /// once something is chosen, so Enter alone completes the common path.
    pub initial: usize,
    /// One letter per row (same order as the items): pressing it chooses that
    /// row at once, and it is shown dim at the row's right as its hint. When
    /// set, rows carry no digits and the hint line is only `esc cancel`.
    pub item_keys: &'a [char],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Picked {
    Item(usize),
    Key(char),
    /// Esc / q: go back.
    Cancelled,
    /// Ctrl-C. Callers that do not tell it apart treat it as Cancelled.
    Interrupted,
}

/// The digit that answers item `i` directly, when the list is short enough for
/// one keystroke per item and the digit is not already a hint key. Pure.
pub(crate) fn digit_for(i: usize, len: usize, hints: &[(char, &str)]) -> Option<char> {
    if i >= len {
        return None;
    }
    if i < 9 {
        let d = char::from(b'1' + i as u8);
        return (!hints.iter().any(|(h, _)| *h == d)).then_some(d);
    }
    // Past nine rows a letter, never a two-key number: one keystroke each.
    ROW_LETTERS.chars().filter(|c| !hints.iter().any(|(h, _)| h == c)).nth(i - 9)
}

/// A row of a lettered menu: the label padded to `width`, then its letter.
/// Pure (no color), so tests pin the layout.
pub(crate) fn keyed_label(label: &str, key: char, width: usize) -> String {
    let pad = width.saturating_sub(label.chars().count());
    format!("{label}{}  {key}", " ".repeat(pad))
}

/// The row a letter chooses in a lettered menu, if any. Case-insensitive. Pure.
pub(crate) fn row_for_key(keys: &[char], c: char) -> Option<usize> {
    keys.iter().position(|k| k.eq_ignore_ascii_case(&c))
}

/// The hint line under a list, as plain text. Pure, so tests pin the wording.
pub(crate) fn hint_line(len: usize, hints: &[(char, &str)]) -> String {
    let mut line = String::from("\u{2191}\u{2193} move \u{b7} \u{23ce} choose");
    if digit_for(0, len, hints).is_some() {
        let last = len.min(9);
        line.push_str(&if last == 1 { " \u{b7} 1 picks".to_string() } else { format!(" \u{b7} 1-{last} pick") });
    }
    if len > 9 {
        if let (Some(a), Some(z)) = (digit_for(9, len, hints), digit_for(len - 1, len, hints)) {
            line.push_str(&if a == z { format!(" \u{b7} {a} picks row 10") } else { format!(" \u{b7} {a}-{z} pick") });
        }
    }
    for (k, label) in hints {
        line.push_str(&format!(" \u{b7} {k} {label}"));
    }
    line.push_str(" \u{b7} esc back");
    line
}

/// Clip a label to the terminal width so a long path never wraps: a wrapped row
/// makes the in-place redraw rewind the wrong number of lines.
pub(crate) fn fit(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if width < 8 || n <= width {
        return s.to_string();
    }
    let mut out: String = s.chars().take(width - 1).collect();
    out.push('\u{2026}');
    out
}

pub(crate) fn term_width() -> usize {
    crossterm::terminal::size().map(|(w, _)| w as usize).unwrap_or(80)
}

/// Draw the list once. Returns how many lines it drew, so the caller can rewind
/// exactly that many (never a recomputed guess).
///
/// The whole frame is composed in memory and written with ONE call. Written
/// line by line, an unbuffered stderr makes every line its own console write,
/// and on a Windows console that is slow enough to watch the menu paint itself
/// top to bottom on every arrow press: the redraw, not the layout, is what read
/// as heavy.
fn render_picker(header: &str, items: &[String], sel: usize, prev: usize, hints: &[(char, &str)], keys: &[char], first: usize) -> usize {
    let width = term_width().saturating_sub(4);
    let (first, view, above, below) = viewport_follow(first, sel, items.len(), viewport_rows());
    let dim = ui::tone_code(ui::Tone::Dim);
    let reset = ui::tone_reset();
    let mut frame = String::with_capacity(256 + items.len() * 64);
    if prev > 0 {
        frame.push_str(&format!("\x1b[{prev}A"));
    }
    let mut drawn = 0;
    if !header.is_empty() {
        frame.push_str(&format!("\r\x1b[2K{}\r\n", ui::header(ui::Tone::Brand, ui::Tone::Bold, header)));
        drawn += 1;
    }
    if above > 0 {
        frame.push_str(&format!("\r\x1b[2K  {dim}\u{2191} {above} above{reset}\r\n"));
        drawn += 1;
    }
    let label_w = items.iter().map(|s| s.chars().count()).max().unwrap_or(0);
    for (i, it) in items.iter().enumerate().skip(first).take(view) {
        let digit = if keys.is_empty() {
            digit_for(i, items.len(), hints)
                .map(|d| format!("{dim}{d}{reset} "))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let text = match keys.get(i) {
            Some(k) => {
                let row = keyed_label(&fit(it, width.saturating_sub(8)), *k, label_w);
                let (label, key) = row.split_at(row.len() - k.len_utf8());
                format!("{label}{dim}{key}{reset}")
            }
            None => fit(it, width.saturating_sub(4)),
        };
        if i == sel {
            let c = ui::tone_code(ui::Tone::Brand);
            frame.push_str(&format!("\r\x1b[2K  {c}\u{276f}{reset} {digit}{c}{text}{reset}\r\n"));
        } else {
            frame.push_str(&format!("\r\x1b[2K    {digit}{text}\r\n"));
        }
        drawn += 1;
    }
    if below > 0 {
        frame.push_str(&format!("\r\x1b[2K  {dim}\u{2193} {below} more{reset}\r\n"));
        drawn += 1;
    }
    let hint = if keys.is_empty() { hint_line(items.len(), hints) } else { "esc cancel".to_string() };
    frame.push_str(&format!("\r\x1b[2K  {dim}{}{reset}\r\n", fit(&hint, width)));
    drawn += 1;
    // The scroll hints come and go as the window moves: clear what the last,
    // taller frame left under this one.
    frame.push_str("\x1b[J");
    write_frame(&frame);
    drawn
}

/// One write, one flush: the unit a terminal can show without tearing.
pub(crate) fn write_frame(frame: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(frame.as_bytes());
    let _ = err.flush();
}

/// Erase what a picker drew (cursor is parked just below it) and leave the
/// cursor at the top of that space.
fn erase_drawn(drawn: usize) {
    if drawn > 0 {
        write_frame(&format!("\x1b[{drawn}A\r\x1b[J"));
    } else {
        write_frame("\r\x1b[J");
    }
}

/// The one-line record of an answered choice. Pure.
pub(crate) fn summary_line(item: &str) -> String {
    format!("\u{2713} {item}")
}

/// Interactive picker: arrows (or k/j) move, Enter or a number chooses, Esc/q/
/// Ctrl-C go back. Returns the chosen index, or None on cancel. The terminal is
/// ALWAYS restored.
pub fn pick(header: &str, items: &[String]) -> std::io::Result<Option<usize>> {
    match pick_opts(header, items, PickOpts::default())? {
        Picked::Item(i) => Ok(Some(i)),
        Picked::Key(_) | Picked::Cancelled | Picked::Interrupted => Ok(None),
    }
}

pub fn pick_with_keys(header: &str, items: &[String], hints: &[(char, &str)]) -> std::io::Result<Picked> {
    pick_opts(header, items, PickOpts { hints, ..PickOpts::default() })
}

pub fn pick_opts(header: &str, items: &[String], opts: PickOpts<'_>) -> std::io::Result<Picked> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use std::sync::atomic::Ordering;
    if items.is_empty() {
        return Ok(Picked::Cancelled);
    }
    let stopped = || opts.stop.is_some_and(|s| s.load(Ordering::Acquire));
    let _guard = RawGuard::enable_inline()?;
    let mut sel = opts.initial.min(items.len() - 1);
    let mut drawn = 0usize;
    // The window's first row, carried between frames so it scrolls by one at
    // its edges instead of re-centring.
    let mut first = viewport_follow(0, sel, items.len(), viewport_rows()).0;
    let outcome = loop {
        if stopped() {
            break Picked::Cancelled;
        }
        let first_paint = drawn == 0;
        first = viewport_follow(first, sel, items.len(), viewport_rows()).0;
        drawn = render_picker(header, items, sel, drawn, opts.hints, opts.item_keys, first);
        if first_paint {
            ui::timing(&format!("menu drawn: {}", if header.is_empty() { items[0].as_str() } else { header }));
        }
        if opts.stop.is_some() {
            // Wake periodically so a flipped stop flag tears the screen down
            // without waiting for a key.
            let mut ready = false;
            while !ready {
                if stopped() {
                    break;
                }
                ready = crate::keys::poll(std::time::Duration::from_millis(100))?;
            }
            if !ready {
                break Picked::Cancelled;
            }
        }
        let Event::Key(k) = crate::keys::read()? else { continue };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        match k.code {
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => break Picked::Interrupted,
            KeyCode::Char('\u{3}') => break Picked::Interrupted,
            KeyCode::Char(c)
                if (k.modifiers.is_empty() || k.modifiers == KeyModifiers::SHIFT)
                    && row_for_key(opts.item_keys, c).is_some_and(|i| i < items.len()) =>
            {
                let i = row_for_key(opts.item_keys, c).unwrap_or(0);
                break Picked::Item(i);
            }
            KeyCode::Up | KeyCode::Char('k') => sel = if sel == 0 { items.len() - 1 } else { sel - 1 },
            KeyCode::Down | KeyCode::Char('j') => sel = (sel + 1) % items.len(),
            KeyCode::Home => sel = 0,
            KeyCode::End => sel = items.len() - 1,
            KeyCode::PageUp => sel = sel.saturating_sub(viewport_rows()),
            KeyCode::PageDown => sel = (sel + viewport_rows()).min(items.len() - 1),
            KeyCode::Enter => break Picked::Item(sel),
            KeyCode::Esc | KeyCode::Char('q') => break Picked::Cancelled,
            KeyCode::Char(c) if k.modifiers.is_empty() && opts.hints.iter().any(|(h, _)| *h == c) => {
                break Picked::Key(c)
            }
            // y and n answer a yes/no picker the way they answer every
            // [y/N] prompt: n is the "No" row, never Enter on the default.
            KeyCode::Char(c)
                if (k.modifiers.is_empty() || k.modifiers == KeyModifiers::SHIFT) && yes_no_row(items, c).is_some() =>
            {
                sel = yes_no_row(items, c).unwrap_or(sel);
                first = viewport_follow(first, sel, items.len(), viewport_rows()).0;
                drawn = render_picker(header, items, sel, drawn, opts.hints, opts.item_keys, first);
                break Picked::Item(sel);
            }
            KeyCode::Char(c) if k.modifiers.is_empty() || k.modifiers == KeyModifiers::SHIFT => {
                if let Some(i) = (0..items.len()).find(|&i| digit_for(i, items.len(), opts.hints) == Some(c)) {
                    // Show the choice (scrolled into view) before running it.
                    sel = i;
                    first = viewport_follow(first, sel, items.len(), viewport_rows()).0;
                    drawn = render_picker(header, items, sel, drawn, opts.hints, opts.item_keys, first);
                    break Picked::Item(i);
                }
            }
            _ => {}
        }
    };
    erase_drawn(drawn);
    if let (Picked::Item(i), Collapse::Summary) = (&outcome, opts.collapse.unwrap_or(Collapse::Summary)) {
        let width = term_width().saturating_sub(4);
        write_frame(&format!("\r\x1b[2K  {}\r\n", ui::paint(ui::Tone::Dim, &fit(&summary_line(&items[*i]), width))));
    }
    Ok(outcome)
}

/// The row `y` or `n` chooses in a picker: the one row whose first word is
/// "Yes" (for y), or "No", "Not" or "Never" (for n: "Not now" is the no of an
/// offer), case-insensitive. None when the picker has
/// no such row, or more than one. Pure.
pub(crate) fn yes_no_row(items: &[String], c: char) -> Option<usize> {
    let words: &[&str] = match c.to_ascii_lowercase() {
        'y' => &["yes"],
        'n' => &["no", "not", "never"],
        _ => return None,
    };
    let starts = |item: &String| {
        let first = item.trim_start().split(|ch: char| !ch.is_alphanumeric()).next().unwrap_or("");
        words.iter().any(|w| first.eq_ignore_ascii_case(w))
    };
    let mut rows = items.iter().enumerate().filter(|(_, it)| starts(it)).map(|(i, _)| i);
    match (rows.next(), rows.next()) {
        (Some(i), None) => Some(i),
        _ => None,
    }
}

#[cfg(test)]
mod yes_no_tests {
    use super::yes_no_row;

    /// Typing n in a yes/no picker is No, whatever row the cursor is on;
    /// y is Yes; a picker with no such row ignores them.
    #[test]
    fn n_picks_the_no_row_and_y_the_yes_row() {
        let items = vec!["Yes, run in the background".to_string(), "No, only while this window is open".to_string()];
        assert_eq!(yes_no_row(&items, 'n'), Some(1));
        assert_eq!(yes_no_row(&items, 'N'), Some(1));
        assert_eq!(yes_no_row(&items, 'y'), Some(0));
        let offer = vec!["Yes, run in the background".to_string(), "Not now".to_string()];
        assert_eq!(yes_no_row(&offer, 'n'), Some(1), "n is Not now, never Enter on Yes");
        let mine = vec!["Yes, dev-a is mine".to_string(), "No, just pair (files only)".to_string()];
        assert_eq!(yes_no_row(&mine, 'n'), Some(1));
        let other = vec!["Nothing".to_string(), "Notes".to_string()];
        assert_eq!(yes_no_row(&other, 'n'), None, "a word that only starts with n is not No");
        assert_eq!(yes_no_row(&items, 'x'), None);
    }
}

/// How a live wait ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Waited<T> {
    /// `tick` returned an answer.
    Done(T),
    /// Esc: step back without acting (C10).
    Esc,
    /// Ctrl-C.
    Interrupted,
}

/// Keys pressed this soon after a live screen is first drawn are discarded,
/// so a key typed while the command was starting never answers it (C12).
pub(crate) const TYPEAHEAD_GUARD: std::time::Duration = std::time::Duration::from_millis(300);

/// One live wait at a terminal: `tick` runs at once and then every `every`
/// (it redraws its own lines, the live block, and returns `Some` when the
/// wait is over); Esc and Ctrl-C end it. Every other key is ignored. The
/// terminal is ALWAYS restored, as by the picker.
pub(crate) fn wait_live<T>(every: std::time::Duration, mut tick: impl FnMut() -> Option<T>) -> std::io::Result<Waited<T>> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    let _guard = RawGuard::enable_inline()?;
    let drawn = std::time::Instant::now();
    loop {
        if let Some(t) = tick() {
            return Ok(Waited::Done(t));
        }
        let until = std::time::Instant::now() + every;
        loop {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() || !crate::keys::poll(left)? {
                break;
            }
            let Event::Key(k) = crate::keys::read()? else { continue };
            if k.kind == KeyEventKind::Release || drawn.elapsed() < TYPEAHEAD_GUARD {
                continue;
            }
            match k.code {
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(Waited::Interrupted),
                KeyCode::Char('\u{3}') => return Ok(Waited::Interrupted),
                KeyCode::Esc => return Ok(Waited::Esc),
                _ => {}
            }
        }
    }
}

pub fn run(prompt: &str, mode: Mode, prefill: &str, auto_nameplate: &str) -> std::io::Result<Outcome> {
    use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

    let _guard = RawGuard::enable()?;

    let mut buf = format_buffer(prefill);
    // Initial paint.
    {
        let j = judge(&buf, mode, auto_nameplate);
        render(prompt, &buf, &j);
    }

    loop {
        let ev = crate::keys::read()?;
        let Event::Key(KeyEvent { code, modifiers, kind, .. }) = ev else { continue };
        // Only react to presses (Windows sends Release/Repeat too).
        if kind == KeyEventKind::Release {
            continue;
        }
        match code {
            KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
                return Ok(Outcome::Interrupted);
            }
            KeyCode::Char('\u{3}') => {
                // #203: the lone 0x03 byte in raw mode.
                return Ok(Outcome::Interrupted);
            }
            KeyCode::Char('d') if modifiers.contains(KeyModifiers::CONTROL) => {
                // Ctrl-D on empty = cancel (EOF-like); otherwise ignore.
                if buf.is_empty() {
                    return Ok(Outcome::Cancelled);
                }
            }
            KeyCode::Esc => return Ok(Outcome::Cancelled),
            KeyCode::Enter => {
                let j = judge(&buf, mode, auto_nameplate);
                match j.level {
                    Level::Ready => {
                        if mode == Mode::Create {
                            if let Some(code) =
                                received_code_in_create(&crate::pake::norm_code(&buf))
                            {
                                return Ok(Outcome::Claim(code));
                            }
                        }
                        let result = match mode {
                            // CREATE submits the words-only password (no nameplate);
                            // the caller mints the nameplate.
                            Mode::Create => {
                                let (words, _np) = crate::pake::split_chosen_code(
                                    &crate::pake::norm_code(&buf),
                                );
                                words
                            }
                            // CLAIM submits the normalized full code.
                            Mode::Claim => crate::pake::norm_code(&buf),
                        };
                        return Ok(Outcome::Submitted(result));
                    }
                    Level::Empty => return Ok(Outcome::Empty),
                    // Incomplete: refuse to submit, keep steering (REPL-like).
                    Level::Incomplete => { /* fall through, redraw */ }
                }
            }
            KeyCode::Backspace => {
                buf.pop();
                buf = format_buffer(&buf);
            }
            KeyCode::Char(c) => {
                // Run the new char through the filter by appending then
                // re-formatting; bad chars are simply not inserted.
                let mut candidate = buf.clone();
                candidate.push(c);
                buf = format_buffer(&candidate);
            }
            _ => {}
        }
        let j = judge(&buf, mode, auto_nameplate);
        render(prompt, &buf, &j);
    }
}

// --------------------------------------------------------------------------
// ACCEPT: the one `join` entry. It takes a pairing code, a pasted invitation,
// or the path to an invitation file, and it behaves like the code entry above
// for codes (live dashes, lowercase, bad characters refused, colour judgement)
// while never echoing invitation material. `classify_join_input` stays the one
// decision about what the buffer IS; this only decides how to draw it.
// --------------------------------------------------------------------------

/// How the accept buffer is drawn. Pure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcceptView {
    /// Code-shaped so far: drawn exactly as the code entry draws it.
    Code(String),
    /// A file path: drawn as typed (paths are case-sensitive).
    Path(String),
    /// Invitation material: never drawn, only its length.
    Hidden(usize),
}

/// Characters that can only belong to a path (or an invitation's `:`), so
/// typing one switches the entry out of code mode instead of being refused.
fn is_path_char(c: char) -> bool {
    matches!(c, '/' | '\\' | '.' | '~' | ':')
}

/// Which view the raw buffer is in. Pure.
pub fn accept_view(raw: &str) -> AcceptView {
    let t = raw.trim_start();
    if t.starts_with(crate::file_io::INVITE_PREFIX) {
        return AcceptView::Hidden(t.trim_end().chars().count());
    }
    if t.chars().any(is_path_char) {
        return AcceptView::Path(raw.to_string());
    }
    AcceptView::Code(format_buffer(raw))
}

/// Append one typed character under the current view's rules. In code mode a
/// character that is neither part of a code nor a path is refused (not
/// inserted), exactly like the code entry; a path or invitation takes any
/// printable character. Pure over the buffer.
pub fn accept_insert(raw: &mut String, c: char) {
    if c.is_control() {
        return;
    }
    let allowed = match accept_view(raw) {
        AcceptView::Code(_) => c.is_ascii_alphanumeric() || c == '-' || c.is_whitespace() || is_path_char(c),
        AcceptView::Path(_) | AcceptView::Hidden(_) => true,
    };
    if allowed {
        raw.push(c);
    }
}

/// One Backspace: in code mode remove one VISIBLE character (a collapsed run
/// of spaces is one dash on screen, so it goes in one press); otherwise one
/// character. Pure over the buffer.
pub fn accept_backspace(raw: &mut String) {
    match accept_view(raw) {
        AcceptView::Code(shown) => {
            while !raw.is_empty() && format_buffer(raw) == shown {
                raw.pop();
            }
        }
        _ => {
            raw.pop();
        }
    }
}

/// Judge the accept buffer. PURE: the file test is injected, and the decision
/// is `classify_join_input`, the same one `join_guided` acts on.
pub fn judge_accept(raw: &str, is_file: &dyn Fn(&str) -> bool) -> Judgment {
    use crate::identity_flow::JoinInput;
    let view = accept_view(raw);
    if raw.trim().is_empty() {
        return Judgment {
            level: Level::Empty,
            steer: "type the code, paste an invitation, or give its file".to_string(),
            preview: None,
        };
    }
    let ready = |steer: String| Judgment { level: Level::Ready, steer, preview: None };
    let more = |steer: String| Judgment { level: Level::Incomplete, steer, preview: None };
    match crate::identity_flow::classify_join_input(raw, is_file) {
        JoinInput::Code(_) => ready("\u{2713} pairing code, press enter".to_string()),
        JoinInput::Invitation(_) => ready("\u{2713} invitation, hidden on screen, press enter".to_string()),
        JoinInput::File(_) => ready("\u{2713} invitation file, press enter".to_string()),
        JoinInput::TransferCode(code) => more(format!(
            "keep going: 4 digits at the end (or `tunlion receive {code}`)"
        )),
        JoinInput::Unknown => match view {
            AcceptView::Path(_) => more("no invitation file at that path yet".to_string()),
            AcceptView::Hidden(_) => more("that invitation looks cut off; paste all of it".to_string()),
            AcceptView::Code(shown) => more(judge(&shown, Mode::Claim, "").steer),
        },
    }
}

/// What the accept entry draws after the prompt. Pure.
pub fn accept_display(raw: &str) -> String {
    match accept_view(raw) {
        AcceptView::Code(shown) => shown,
        AcceptView::Path(p) => p,
        AcceptView::Hidden(n) => format!("\u{2022}\u{2022}\u{2022}\u{2022} invitation, {n} characters"),
    }
}

/// Restores bracketed paste on every exit path, like `RawGuard` for raw mode.
struct PasteGuard(bool);

impl Drop for PasteGuard {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::execute!(std::io::stderr(), crossterm::event::DisableBracketedPaste);
        }
    }
}

/// The accept entry. Submits the classified input's text: a normalized code,
/// a trimmed path, or the trimmed invitation (the caller wraps it in
/// `Zeroizing`). Enter on an incomplete or empty buffer keeps steering.
pub fn run_accept(prompt: &str) -> std::io::Result<Outcome> {
    use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
    use zeroize::Zeroize;

    let _guard = RawGuard::enable()?;
    // A paste arrives as ONE event, so its newline cannot submit it early.
    let _paste = PasteGuard(crossterm::execute!(std::io::stderr(), event::EnableBracketedPaste).is_ok());
    let is_file = |p: &str| std::path::Path::new(p).is_file();
    // Room for an invitation without reallocating (and leaving copies behind).
    let mut raw = String::with_capacity(8192);
    let draw = |raw: &str| render(prompt, &accept_display(raw), &judge_accept(raw, &is_file));
    draw(&raw);
    let outcome = loop {
        match crate::keys::read()? {
            Event::Paste(text) => {
                for c in text.chars() {
                    accept_insert(&mut raw, c);
                }
            }
            Event::Key(KeyEvent { code, modifiers, kind, .. }) => {
                if kind == KeyEventKind::Release {
                    continue;
                }
                match code {
                    KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => break Outcome::Interrupted,
                    KeyCode::Char('\u{3}') => break Outcome::Interrupted,
                    KeyCode::Char('d') if modifiers.contains(KeyModifiers::CONTROL) => {
                        if raw.is_empty() {
                            break Outcome::Cancelled;
                        }
                    }
                    KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => raw.zeroize(),
                    KeyCode::Esc => break Outcome::Cancelled,
                    KeyCode::Enter => {
                        if judge_accept(&raw, &is_file).level == Level::Ready {
                            use crate::identity_flow::JoinInput;
                            let text = match crate::identity_flow::classify_join_input(&raw, &is_file) {
                                JoinInput::Code(c) => c,
                                _ => raw.trim().to_string(),
                            };
                            break Outcome::Submitted(text);
                        }
                    }
                    KeyCode::Backspace => accept_backspace(&mut raw),
                    KeyCode::Char(c) => accept_insert(&mut raw, c),
                    _ => {}
                }
            }
            _ => {}
        }
        draw(&raw);
    };
    // Leave the line saying what was accepted, never the material itself.
    let shown = match &outcome {
        Outcome::Submitted(_) => accept_display(&raw),
        _ => String::new(),
    };
    let mut err = std::io::stderr();
    let _ = write!(err, "\r\x1b[2K{prompt}{shown}");
    let _ = err.flush();
    raw.zeroize();
    Ok(outcome)
}

// ------------------------------------------------------------- line prompt --
//
// The one reader behind every free-text question the CLI asks at a terminal
// ("Shared path on dvps [.]:", "Press Enter to join, or type cancel:", the
// recovery phrase). A cooked `read_line` hands Esc to the terminal, which
// echoes it as `^[` and leaves Ctrl-C as the only way out; in raw mode Esc
// cancels, Ctrl-C interrupts, and both restore the terminal first.

/// Set while a screen holding material that must not stay visible (the
/// recovery words, an invitation's QR) is on the alternate screen, so an
/// interrupt at a prompt there leaves it before exiting.
static ALT_SCREEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Enter the alternate screen, cleared.
pub(crate) fn enter_alt_screen() -> std::io::Result<()> {
    crossterm::execute!(std::io::stderr(), crossterm::terminal::EnterAlternateScreen)?;
    ALT_SCREEN.store(true, std::sync::atomic::Ordering::SeqCst);
    crossterm::execute!(std::io::stderr(), crossterm::terminal::Clear(crossterm::terminal::ClearType::All))
}

/// Leave the alternate screen, if this process entered it.
pub(crate) fn leave_alt_screen() {
    if ALT_SCREEN.swap(false, std::sync::atomic::Ordering::SeqCst) {
        let _ = crossterm::execute!(std::io::stderr(), crossterm::terminal::LeaveAlternateScreen);
    }
}

/// What one key does to a line being typed. Pure, so the key table is tested
/// without a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineKey {
    Edit,
    Submit,
    Cancel,
    Interrupt,
}

/// The longest answer a line prompt keeps.
const LINE_MAX: usize = 4096;

/// Apply one key press to `buf`. Esc cancels; Ctrl-C (or the lone 0x03 byte)
/// interrupts; Ctrl-D on an empty line cancels like end of input; Ctrl-U
/// clears; Backspace deletes one character.
pub(crate) fn line_key(buf: &mut String, key: &crossterm::event::KeyEvent) -> LineKey {
    use crossterm::event::{KeyCode, KeyModifiers};
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => LineKey::Cancel,
        KeyCode::Char('c') if ctrl => LineKey::Interrupt,
        KeyCode::Char('\u{3}') => LineKey::Interrupt,
        KeyCode::Char('d') if ctrl && buf.is_empty() => LineKey::Cancel,
        KeyCode::Char('u') if ctrl => {
            buf.clear();
            LineKey::Edit
        }
        KeyCode::Enter => LineKey::Submit,
        KeyCode::Backspace => {
            buf.pop();
            LineKey::Edit
        }
        // AltGr arrives as Ctrl+Alt on Windows: still a character.
        KeyCode::Char(c) if !ctrl || key.modifiers.contains(KeyModifiers::ALT) => {
            line_insert(buf, c);
            LineKey::Edit
        }
        _ => LineKey::Edit,
    }
}

/// Insert typed or pasted text: whitespace controls become one space (a
/// pasted phrase keeps its word breaks), other controls never enter.
pub(crate) fn line_insert(buf: &mut String, c: char) {
    let c = if c.is_whitespace() { ' ' } else { c };
    if !c.is_control() && buf.len() + c.len_utf8() <= LINE_MAX {
        buf.push(c);
    }
}

/// How a line prompt ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LineAnswer {
    Line(String),
    /// Esc, Ctrl-D on an empty line, end of input, or the caller's stop flag.
    Cancelled,
    /// Ctrl-C. The terminal is already restored when this is returned.
    Interrupted,
}

#[derive(Default)]
pub(crate) struct LineOpts<'a> {
    /// Echo nothing (secrets).
    pub hidden: bool,
    /// Erase the prompt line when done instead of leaving it on screen.
    pub erase: bool,
    /// Ends the question from outside (a session that went away).
    pub stop: Option<&'a std::sync::atomic::AtomicBool>,
}

/// Columns a string takes on screen, ignoring SGR escapes. Pure.
pub(crate) fn visible_width(s: &str) -> usize {
    let mut width = 0;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if !c.is_control() {
            width += 1;
        }
    }
    width
}

/// The row the cursor sits on after drawing `width` columns from column 0 of a
/// `cols`-wide terminal (a full last row does not wrap until the next
/// character). Pure.
pub(crate) fn rows_below(width: usize, cols: usize) -> usize {
    width.saturating_sub(1) / cols.max(1)
}

/// Clear a line prompt drawn `rows` rows below its first row, leaving the
/// cursor at column 0 of that first row. Pure.
///
/// The first row is cleared with erase-line, never erase-below: an erase-below
/// issued at the top-left cell clears the whole screen, and tmux (and other
/// terminals with scroll-on-clear) then pushes the screen into scrollback. A
/// prompt on the top row, as after `clear`, then left one copy of itself in
/// the history for every key typed. Rows a wrapped answer used below the first
/// are cleared from the second row, which is never the top-left cell.
pub(crate) fn line_clear(rows: usize) -> String {
    if rows == 0 {
        return "\r\x1b[K".to_string();
    }
    format!("\x1b[{rows}A\r\x1b[K\x1b[B\x1b[J\x1b[A")
}

/// Ask one line. At a terminal this reads keys in raw mode (see the section
/// comment); anything else reads one cooked line, and end of input cancels:
/// a closed stdin is not a person pressing Enter.
pub(crate) fn read_line(prompt: &str, opts: LineOpts<'_>) -> std::io::Result<LineAnswer> {
    use std::io::IsTerminal as _;
    // Lines before the last are printed once; only the last one is redrawn.
    let (head, prompt) = match prompt.rfind('\n') {
        Some(at) => (&prompt[..=at], &prompt[at + 1..]),
        None => ("", prompt),
    };
    let mut err = std::io::stderr();
    write!(err, "{head}")?;
    if !std::io::stdin().is_terminal() {
        write!(err, "{prompt}")?;
        err.flush()?;
        let mut line = String::new();
        return Ok(match std::io::stdin().read_line(&mut line)? {
            0 => LineAnswer::Cancelled,
            _ => LineAnswer::Line(line.trim_end_matches(['\r', '\n']).to_string()),
        });
    }
    let answer = {
        let _raw = RawGuard::enable_inline()?;
        let _paste = PasteGuard(crossterm::execute!(err, crossterm::event::EnableBracketedPaste).is_ok());
        raw_line(prompt, &opts)
    };
    let _ = err.flush();
    answer
}

fn raw_line(prompt: &str, opts: &LineOpts<'_>) -> std::io::Result<LineAnswer> {
    use crossterm::event::{self, Event, KeyEventKind};
    use std::sync::atomic::Ordering;
    let mut err = std::io::stderr();
    let mut buf = String::new();
    let mut rows = 0;
    let mut draw = |buf: &str, rows: &mut usize| -> std::io::Result<()> {
        let shown: String = if opts.hidden { String::new() } else { buf.to_string() };
        write!(err, "{}{prompt}{shown}", line_clear(*rows))?;
        err.flush()?;
        *rows = rows_below(visible_width(prompt) + visible_width(&shown), term_width());
        Ok(())
    };
    draw(&buf, &mut rows)?;
    let answer = loop {
        if let Some(stop) = opts.stop {
            if stop.load(Ordering::Acquire) {
                break LineAnswer::Cancelled;
            }
            if !crate::keys::poll(std::time::Duration::from_millis(100))? {
                continue;
            }
        }
        match crate::keys::read()? {
            Event::Paste(text) => text.chars().for_each(|c| line_insert(&mut buf, c)),
            Event::Key(key) if key.kind != KeyEventKind::Release => match line_key(&mut buf, &key) {
                LineKey::Edit => {}
                LineKey::Submit => break LineAnswer::Line(std::mem::take(&mut buf)),
                LineKey::Cancel => break LineAnswer::Cancelled,
                LineKey::Interrupt => break LineAnswer::Interrupted,
            },
            _ => continue,
        }
        // A hidden answer shows nothing, so the line never changes: drawn once.
        if !opts.hidden {
            draw(&buf, &mut rows)?;
        }
    };
    let mut err = std::io::stderr();
    if opts.erase {
        write!(err, "{}", line_clear(rows))?;
    } else {
        write!(err, "\r\n")?;
    }
    Ok(answer)
}

// -------------------------------------------------------------------- tests --

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: crossterm::event::KeyCode, modifiers: crossterm::event::KeyModifiers) -> crossterm::event::KeyEvent {
        crossterm::event::KeyEvent::new(code, modifiers)
    }

    #[test]
    fn line_keys_cancel_interrupt_submit_and_edit() {
        use crossterm::event::{KeyCode, KeyModifiers as M};
        let mut buf = "path".to_string();
        assert_eq!(line_key(&mut buf, &key(KeyCode::Esc, M::NONE)), LineKey::Cancel);
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('c'), M::CONTROL)), LineKey::Interrupt);
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('\u{3}'), M::NONE)), LineKey::Interrupt);
        assert_eq!(line_key(&mut buf, &key(KeyCode::Enter, M::NONE)), LineKey::Submit);
        // Ctrl-D only cancels an empty line.
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('d'), M::CONTROL)), LineKey::Edit);
        assert_eq!(buf, "path");
        assert_eq!(line_key(&mut buf, &key(KeyCode::Backspace, M::NONE)), LineKey::Edit);
        assert_eq!(buf, "pat");
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('h'), M::NONE)), LineKey::Edit);
        assert_eq!(buf, "path");
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('u'), M::CONTROL)), LineKey::Edit);
        assert_eq!(buf, "");
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('d'), M::CONTROL)), LineKey::Cancel);
        // Arrows and other keys change nothing.
        assert_eq!(line_key(&mut buf, &key(KeyCode::Up, M::NONE)), LineKey::Edit);
        assert_eq!(buf, "");
        // AltGr (Ctrl+Alt on Windows) types a character; plain Ctrl does not.
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('\\'), M::CONTROL | M::ALT)), LineKey::Edit);
        assert_eq!(line_key(&mut buf, &key(KeyCode::Char('x'), M::CONTROL)), LineKey::Edit);
        assert_eq!(buf, "\\");
    }

    #[test]
    fn line_insert_keeps_word_breaks_and_drops_controls() {
        let mut buf = String::new();
        for c in "one\ntwo\tthree\x1b[A".chars() {
            line_insert(&mut buf, c);
        }
        assert_eq!(buf, "one two three[A");
        let mut long = "x".repeat(LINE_MAX);
        line_insert(&mut long, 'y');
        assert_eq!(long.len(), LINE_MAX);
    }

    #[test]
    fn line_redraw_counts_visible_columns_and_rows() {
        assert_eq!(visible_width("\x1b[1mdvps\x1b[0m [.]: "), 10);
        assert_eq!(rows_below(0, 80), 0);
        assert_eq!(rows_below(80, 80), 0);
        assert_eq!(rows_below(81, 80), 1);
        assert_eq!(rows_below(161, 80), 2);
    }

    #[test]
    fn a_line_redraw_never_erases_below_from_the_first_row() {
        // One row: return and erase the line, nothing that clears the screen.
        assert_eq!(line_clear(0), "\r\x1b[K");
        // Wrapped: back to the first row, erase it, and clear the rest from
        // the second row (never the top-left cell), then come back up.
        assert_eq!(line_clear(2), "\x1b[2A\r\x1b[K\x1b[B\x1b[J\x1b[A");
        for rows in 0..4 {
            let seq = line_clear(rows);
            let first_row = seq.split("\x1b[B").next().unwrap_or("");
            assert!(!first_row.contains("\x1b[J"), "erase-below on the first row: {seq:?}");
        }
    }

    #[test]
    fn format_lowercases_and_keeps_valid() {
        assert_eq!(format_buffer("Brave-Otter-3141"), "brave-otter-3141");
        assert_eq!(format_buffer("ABC123"), "abc123");
    }

    #[test]
    fn format_maps_space_to_dash() {
        assert_eq!(format_buffer("gigantic element"), "gigantic-element");
        assert_eq!(format_buffer("brave otter ruby"), "brave-otter-ruby");
    }

    #[test]
    fn format_collapses_dashes_and_strips_leading() {
        assert_eq!(format_buffer("brave---otter"), "brave-otter");
        assert_eq!(format_buffer("---brave"), "brave");
        assert_eq!(format_buffer("  leading"), "leading");
        // multiple spaces collapse too
        assert_eq!(format_buffer("a   b"), "a-b");
    }

    #[test]
    fn format_rejects_bad_chars_entirely() {
        // '!', '@', '/', emoji etc. never enter the buffer.
        assert_eq!(format_buffer("brave!otter"), "braveotter");
        assert_eq!(format_buffer("a@b/c"), "abc");
        assert_eq!(format_buffer("café"), "caf"); // non-ascii 'é' dropped
        assert_eq!(format_buffer("UP!!!"), "up");
    }

    #[test]
    fn format_keeps_trailing_dash_midtype() {
        // mid-type between words, trailing dash is honest feedback
        assert_eq!(format_buffer("brave-"), "brave-");
    }

    const NP: &str = "1234";

    // ---- CLAIM judgments ----

    #[test]
    fn claim_empty_is_dim_hint() {
        let j = judge("", Mode::Claim, NP);
        assert_eq!(j.level, Level::Empty);
        assert!(j.steer.contains("brave-otter-3141"));
        assert_eq!(j.preview, None);
    }

    #[test]
    fn claim_words_without_nameplate_is_amber() {
        let j = judge("brave-otter", Mode::Claim, NP);
        assert_eq!(j.level, Level::Incomplete);
        assert!(j.steer.contains("3-5 digit"));
    }

    #[test]
    fn claim_bare_number_steers_to_add_words() {
        let j = judge("3141", Mode::Claim, NP);
        assert_eq!(j.level, Level::Incomplete);
        assert!(j.steer.contains("add the words"));
    }

    #[test]
    fn claim_lone_word_nudges_to_full_shape() {
        // A single bare word (no number): split_code treats the lone group as the
        // nameplate, so the old "add the words before the number" read wrong.
        // It should now nudge toward the full words-then-number shape.
        let j = judge("brave", Mode::Claim, NP);
        assert_eq!(j.level, Level::Incomplete);
        assert!(j.steer.contains("words then a 3-5 digit number"));
        assert!(!j.steer.contains("add the words before the number"));
    }

    #[test]
    fn claim_full_code_is_ready_with_preview() {
        let j = judge("brave-otter-3141", Mode::Claim, NP);
        assert_eq!(j.level, Level::Ready);
        assert!(j.steer.contains("ready"));
        assert_eq!(j.preview.as_deref(), Some("brave-otter · 3141"));
    }

    #[test]
    fn claim_three_word_code_is_ready() {
        let j = judge("brave-otter-ruby-314", Mode::Claim, NP);
        assert_eq!(j.level, Level::Ready);
        assert_eq!(j.preview.as_deref(), Some("brave-otter-ruby · 314"));
    }

    #[test]
    fn claim_short_trailing_group_not_nameplate() {
        // a 2-digit trailing group is NOT a 3-5 digit nameplate
        let j = judge("brave-otter-31", Mode::Claim, NP);
        assert_eq!(j.level, Level::Incomplete);
    }

    #[test]
    fn claim_tolerates_messy_input() {
        // upper case + spaces + bad chars all normalize
        let j = judge("BRAVE  OTTER!! 3141", Mode::Claim, NP);
        assert_eq!(j.level, Level::Ready);
    }

    // ---- CREATE judgments ----

    #[test]
    fn create_empty_is_dim_hint() {
        let j = judge("", Mode::Create, NP);
        assert_eq!(j.level, Level::Empty);
    }

    #[test]
    fn create_single_word_is_amber() {
        let j = judge("gigantic", Mode::Create, NP);
        assert_eq!(j.level, Level::Incomplete);
        assert!(j.steer.contains("add another word"));
    }

    #[test]
    fn create_two_words_is_ready_with_auto_nameplate() {
        let j = judge("gigantic-element", Mode::Create, NP);
        assert_eq!(j.level, Level::Ready);
        assert!(j.steer.contains("gigantic-element"));
        assert_eq!(j.preview.as_deref(), Some("gigantic-element-1234"));
    }

    #[test]
    fn create_treats_a_typed_full_code_as_one_to_accept() {
        // Eval item 1: "Pair with a code I was given" opened this entry, the
        // person typed the code they were given, and it minted
        // `comic-otter-<our number>` from it, so both sides waited on
        // different codes. A creator never types the number (it is always
        // machine-minted), so a full code here is a code to ACCEPT. This
        // replaces the old assertion that the number was silently stripped,
        // which pinned exactly that bug.
        let j = judge("comic-otter-1950", Mode::Create, NP);
        assert_eq!(j.level, Level::Ready);
        assert!(j.steer.contains("code you were given"), "{}", j.steer);
        assert!(j.steer.contains("comic-otter-1950"), "{}", j.steer);
        assert_eq!(j.preview, None, "must not preview a freshly minted code");
        assert_eq!(
            received_code_in_create(&crate::pake::norm_code("Comic Otter 1950")).as_deref(),
            Some("comic-otter-1950")
        );
        // Choosing words is unchanged.
        assert_eq!(received_code_in_create("gigantic-element"), None);
    }

    #[test]
    fn an_invitation_in_a_code_entry_names_join() {
        let pasted = format_buffer("filament-invite:v2:AbCdEf0123");
        for mode in [Mode::Create, Mode::Claim] {
            let j = judge(&pasted, mode, NP);
            assert_eq!(j.level, Level::Incomplete, "{mode:?}");
            assert!(j.steer.contains("tunlion join"), "{}", j.steer);
        }
    }

    #[test]
    fn create_space_separated_words_ready() {
        let j = judge("brave otter", Mode::Create, NP);
        assert_eq!(j.level, Level::Ready);
    }

    #[test]
    fn create_single_word_plus_number_still_amber() {
        // "cat-12345" -> split_chosen strips 12345, leaves "cat" = 1 token
        let j = judge("cat-12345", Mode::Create, NP);
        assert_eq!(j.level, Level::Incomplete);
    }
}

#[cfg(test)]
mod accept_tests {
    use super::*;

    /// A steer never makes the entry wrap: wrapped, every redraw left a stale
    /// row behind (seen in tmux at 100 columns).
    #[test]
    fn the_steer_fits_the_row() {
        let long = "a pairing code ends in a 4-digit number; a transfer code like this is `tunlion receive x`";
        let (s, p) = fit_steer(long, Some("preview"), 40);
        assert!(s.chars().count() <= 40, "{s}");
        assert!(s.ends_with('\u{2026}'), "{s}");
        assert_eq!(p, None);
        let (s, p) = fit_steer("ok", Some("brave \u{b7} 3141"), 40);
        assert_eq!((s.as_str(), p.as_deref()), ("ok", Some("brave \u{b7} 3141")));
    }

    fn none(_: &str) -> bool {
        false
    }

    fn typed(s: &str) -> String {
        let mut raw = String::new();
        for c in s.chars() {
            accept_insert(&mut raw, c);
        }
        raw
    }

    /// Owner's check: typing "clever lynx 63" shows clever-lynx-63 live.
    #[test]
    fn spaces_become_dashes_as_you_type() {
        assert_eq!(accept_display(&typed("clever lynx 63")), "clever-lynx-63");
        assert_eq!(accept_display(&typed("Clever Lynx")), "clever-lynx");
        assert_eq!(accept_display(&typed("brave otter 3141")), "brave-otter-3141");
    }

    #[test]
    fn bad_characters_are_refused_in_a_code() {
        assert_eq!(accept_display(&typed("brave!otter@#")), "braveotter");
        assert_eq!(accept_display(&typed("caf\u{e9}")), "caf");
    }

    #[test]
    fn the_judgement_is_live_and_matches_join() {
        assert_eq!(judge_accept("", &none).level, Level::Empty);
        assert_eq!(judge_accept(&typed("brave otter"), &none).level, Level::Incomplete);
        let j = judge_accept(&typed("brave otter 3141"), &none);
        assert_eq!(j.level, Level::Ready, "{j:?}");
        // A transfer code is named, and not submitted as a pairing code.
        let j = judge_accept(&typed("clever lynx 63"), &none);
        assert_eq!(j.level, Level::Incomplete);
        assert!(j.steer.contains("tunlion receive clever-lynx-63"), "{}", j.steer);
    }

    #[test]
    fn a_pasted_invitation_is_never_drawn() {
        let secret = "filament-invite:v2:AbC_dEf-123xyzSECRET";
        let raw = typed(secret);
        assert_eq!(raw, secret, "every character of the material is kept");
        let shown = accept_display(&raw);
        assert!(!shown.contains("SECRET") && !shown.contains("AbC"), "{shown}");
        assert!(shown.contains("invitation"), "{shown}");
        assert_eq!(judge_accept(&raw, &none).level, Level::Ready);
    }

    #[test]
    fn a_path_is_drawn_as_typed_and_judged_by_existence() {
        let raw = typed("./Studio.invite");
        assert_eq!(accept_display(&raw), "./Studio.invite");
        assert_eq!(judge_accept(&raw, &none).level, Level::Incomplete);
        assert_eq!(judge_accept(&raw, &|p| p == "./Studio.invite").level, Level::Ready);
    }

    #[test]
    fn backspace_removes_one_visible_character() {
        let mut raw = typed("brave   ");
        assert_eq!(accept_display(&raw), "brave-");
        accept_backspace(&mut raw);
        assert_eq!(accept_display(&raw), "brave");
        accept_backspace(&mut raw);
        assert_eq!(accept_display(&raw), "brav");
    }
}

#[cfg(test)]
mod viewport_tests {
    use super::viewport_window;

    #[test]
    fn a_short_list_shows_everything_and_claims_nothing_hidden() {
        let (first, view, above, below) = viewport_window(0, 3, 7);
        assert_eq!((first, view, above, below), (0, 3, 0, 0));
    }

    #[test]
    fn a_long_list_admits_what_is_below_before_you_scroll() {
        // 20 items, window of 7, sitting at the top: 13 are out of sight and the
        // picker must say so. Silently truncating is the failure this prevents.
        let (first, view, above, below) = viewport_window(0, 20, 7);
        assert_eq!((first, view, above, below), (0, 7, 0, 13));
    }

    #[test]
    fn the_window_follows_the_selection_and_the_counts_stay_consistent() {
        for sel in 0..20 {
            let (first, view, above, below) = viewport_window(sel, 20, 7);
            assert!(sel >= first && sel < first + view, "selection {sel} must be visible");
            assert_eq!(above + view + below, 20, "counts must account for every row");
        }
    }

    #[test]
    fn the_end_of_the_list_pins_the_window_rather_than_running_past_it() {
        let (first, view, above, below) = viewport_window(19, 20, 7);
        assert_eq!((first, view, above, below), (13, 7, 13, 0));
    }

    #[test]
    fn an_empty_list_is_not_a_panic() {
        assert_eq!(viewport_window(0, 0, 7), (0, 0, 0, 0));
        assert_eq!(super::viewport_follow(3, 0, 0, 5), (0, 0, 0, 0));
    }

    use super::{digit_for, hint_line, viewport_follow, viewport_rows_for};

    #[test]
    fn down_on_the_last_visible_row_scrolls_by_one_and_up_inside_does_not() {
        // 12 rows, 5 visible, sitting on the last visible row (4).
        assert_eq!(viewport_follow(0, 4, 12, 5), (0, 5, 0, 7));
        // Down: the window moves by one, in place.
        assert_eq!(viewport_follow(0, 5, 12, 5), (1, 5, 1, 6));
        // Up to a row still visible: the window stays.
        assert_eq!(viewport_follow(1, 4, 12, 5), (1, 5, 1, 6));
        // Up past the top edge: by one again.
        assert_eq!(viewport_follow(1, 0, 12, 5), (0, 5, 0, 7));
        // End, and the wrap from the last row to the first.
        assert_eq!(viewport_follow(0, 11, 12, 5), (7, 5, 7, 0));
        assert_eq!(viewport_follow(7, 0, 12, 5), (0, 5, 0, 7));
    }

    #[test]
    fn a_number_or_letter_jumps_to_a_hidden_row_and_scrolls_it_into_view() {
        // Row 9 (key '9') and row 11 (the second letter) are out of sight.
        assert_eq!(digit_for(8, 12, &[]), Some('9'));
        assert_eq!(digit_for(9, 12, &[]), Some('a'));
        assert_eq!(digit_for(11, 12, &[]), Some('c'));
        assert_eq!(viewport_follow(0, 11, 12, 5).0, 7);
        assert_eq!(viewport_follow(0, 8, 12, 5), (4, 5, 4, 3));
        // A letter a menu already uses is skipped, never shared.
        assert_eq!(digit_for(9, 12, &[('a', "all")]), Some('b'));
        // The picker's own keys are never handed out.
        for i in 9..32 {
            assert!(!matches!(digit_for(i, 32, &[]), Some('j' | 'k' | 'q')), "row {i}");
        }
    }

    #[test]
    fn the_footer_names_the_keys_that_work() {
        assert_eq!(hint_line(4, &[]), "\u{2191}\u{2193} move \u{b7} \u{23ce} choose \u{b7} 1-4 pick \u{b7} esc back");
        assert_eq!(hint_line(12, &[]), "\u{2191}\u{2193} move \u{b7} \u{23ce} choose \u{b7} 1-9 pick \u{b7} a-c pick \u{b7} esc back");
    }

    #[test]
    fn a_short_terminal_shows_fewer_rows() {
        assert_eq!(viewport_rows_for(None), 5);
        assert_eq!(viewport_rows_for(Some(40)), 5);
        assert_eq!(viewport_rows_for(Some(10)), 5);
        assert_eq!(viewport_rows_for(Some(8)), 3);
        assert_eq!(viewport_rows_for(Some(3)), 1);
    }
}
