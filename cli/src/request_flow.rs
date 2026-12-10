//! The one request model on the command line: a refusal becomes an offer you
//! can act on in place.
//!
//! Two shapes, chosen by the engine's route, never by the person:
//!
//! - **one touch**: this device holds the target owner's credential, so the
//!   card is drawn here, one Space signs the answer (Touch ID, or the owner key
//!   file with no prompt), and the refused command runs again;
//! - **filed**: the request is signed and sent to whoever can say yes, one
//!   waiting line names them, Esc withdraws it, and the command runs again the
//!   moment it is accepted.
//!
//! Every string is copied from /root/Projects/briefs/requests-ux-spec.md
//! (sections 2 and 3); a string that is not there is a question for the
//! designer, never an improvisation. The shorthand in comments (`3.2`, `D2`)
//! points into that spec.
//!
//! The card is ONE component used by both surfaces (the refusal's card and
//! `tunlion requests`): one renderer, one keyboard map, one reducer. It draws
//! through `ui::block_show` (the CLI's existing live multi-line renderer) and
//! reads keys through `codeentry::RawGuard`, like every other interactive
//! screen, so no second frame or raw-mode helper is introduced.
//!
//! The signing objects are the existing ones: a request is the signed
//! `Request { grant, at, note }` (the asker's device key), an answer is the
//! signed `Answer { request, scope }` (the target's device key or an owner
//! credential), and the withdraw is the asker's own `Answer` with no scope
//! (docs/requests-contract.md section 1). Nothing new is added to the wire.

use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use filament_peerloop::access_store::{device_id, hash_id, PersistentAccessStore, RequestRow};
use tunlion_access::requests::{AtHand, CredKind};
use tunlion_objects::{DeviceKey, Grant, GrantVerb, Grantee, Hash, Object, Signed, Target, Verb as ObjectVerb};
use ring::signature::KeyPair;
use tunlion_owner_proof::OwnerVerifier;

use crate::api_types as api;
use crate::codeentry::RawGuard;
use crate::ui::{self, Tone};

// ---------------------------------------------------------------------------
// The vocabulary (spec 1.1 and 2.1)

/// The three things a request can ask for, in the card's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerbTag {
    Shell,
    Folders,
    Files,
}

impl VerbTag {
    /// The wire word (`requests --json` `verb`, the object's verb).
    pub(crate) fn wire(self) -> &'static str {
        match self {
            VerbTag::Shell => "shell",
            VerbTag::Folders => "folders",
            VerbTag::Files => "files",
        }
    }

    pub(crate) fn from_wire(s: &str) -> Option<VerbTag> {
        match s {
            "shell" => Some(VerbTag::Shell),
            "folders" => Some(VerbTag::Folders),
            "files" => Some(VerbTag::Files),
            _ => None,
        }
    }

    /// The tag for the engine's verb word (`RequestRow.held.verb`).
    pub(crate) fn of_access(v: tunlion_access::Verb) -> VerbTag {
        match v {
            tunlion_access::Verb::Shell => VerbTag::Shell,
            tunlion_access::Verb::Folders => VerbTag::Folders,
            tunlion_access::Verb::Files => VerbTag::Files,
        }
    }

    /// `{verb}`: what the asker asks to do.
    pub(crate) fn words(self, as_root: bool) -> &'static str {
        match (self, as_root) {
            (VerbTag::Shell, false) => "open a shell",
            (VerbTag::Shell, true) => "open a shell as root",
            (VerbTag::Folders, _) => "open folders",
            (VerbTag::Files, _) => "send files",
        }
    }

    /// The refusal's lead line (3.1), with the extra sentence for a one touch.
    pub(crate) fn lead(self, target: &str) -> String {
        match self {
            VerbTag::Shell => format!("{target} doesn't let this device open a shell yet."),
            VerbTag::Folders => format!("{target} doesn't let this device open its folders yet."),
            VerbTag::Files => format!("{target} doesn't take files from this device yet."),
        }
    }

    /// The object verb this tag signs.
    fn object(self) -> ObjectVerb {
        match self {
            VerbTag::Shell => ObjectVerb::Shell,
            VerbTag::Folders => ObjectVerb::Folders,
            VerbTag::Files => ObjectVerb::Files,
        }
    }

    /// `{ttl}`: how long the request waits for an answer (REQ-TTL).
    pub(crate) fn ttl_words(self) -> &'static str {
        match self {
            VerbTag::Shell => "1 hour",
            VerbTag::Folders | VerbTag::Files => "24 hours",
        }
    }
}

/// `{kind_word}`: the asker's relation to this device's owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AskKind {
    YourDevice,
    Person,
    /// Not produced by the CLI yet (a guest is a person for the card); the
    /// word is here so the card's table is complete.
    #[allow(dead_code)]
    Guest,
}

impl AskKind {
    fn word(self) -> &'static str {
        match self {
            AskKind::YourDevice => "your device",
            AskKind::Person => "person",
            AskKind::Guest => "guest",
        }
    }
}

/// `kind` (spec 1.3): what the card answers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// This device answers for itself (route `target_person`, here).
    Here,
    /// An owner answer with proof (route `one_touch`, or a primary).
    Proof,
}

/// `{proof}`: the credential the accept button names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Proof {
    OwnerKeyTouchId,
    /// The CLI has no Windows Hello signer; the word is here for the table.
    #[allow(dead_code)]
    OwnerKeyWindowsHello,
    OwnerKeyFile,
    /// A passkey that needs a typed assertion is never at hand in the CLI.
    #[allow(dead_code)]
    Passkey,
}

impl Proof {
    /// The card's words. The file owner key has no prompt, so it has no words.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Proof::OwnerKeyTouchId => "Touch ID",
            Proof::OwnerKeyWindowsHello => "Windows Hello",
            Proof::OwnerKeyFile => "",
            Proof::Passkey => "your passkey",
        }
    }

    /// The line while the prompt is up (`{proof}…`), or none: the file key
    /// signs at once (3.2).
    pub(crate) fn wait_line(self) -> Option<String> {
        match self {
            Proof::OwnerKeyFile => None,
            p => Some(format!("{}…", p.label())),
        }
    }

    /// The line for a cancelled prompt, or none: a key with no prompt cannot
    /// be cancelled (3.2's file-owner-key state).
    pub(crate) fn cancelled_line(self) -> Option<String> {
        match self {
            Proof::OwnerKeyFile => None,
            p => Some(format!("{} was cancelled. Nothing was signed.", p.label())),
        }
    }

    /// The line for a prompt that failed, or none (the file key's failure is
    /// a local error, not a card state).
    pub(crate) fn failed_line(self) -> Option<String> {
        match self {
            Proof::OwnerKeyFile => None,
            p => Some(format!("{} didn't sign. Nothing was signed.", p.label())),
        }
    }

}

/// `{here}`: this device in a sentence (glossary: this Mac / this PC / this
/// computer, lowercased where the sentence needs it).
pub(crate) fn here_word() -> &'static str {
    if cfg!(target_os = "macos") {
        "this Mac"
    } else if cfg!(windows) {
        "this PC"
    } else {
        "this computer"
    }
}

/// `{here}` lowercased into the middle of a sentence.
pub(crate) fn here_in_sentence() -> String {
    let w = here_word();
    let mut cs = w.chars();
    match cs.next() {
        Some(c) => c.to_lowercase().collect::<String>() + cs.as_str(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Time, in the words of the standard (W7: local, 24-hour, no zone)

/// The next local midnight after `now`: the end of "today" (2.2).
pub(crate) fn today_end(now: u64) -> u64 {
    use chrono::{Datelike, Local, NaiveDate, TimeZone};
    let Some(now_dt) = Local.timestamp_opt(now as i64, 0).single() else {
        return now.saturating_add(86400);
    };
    let Some(date) = NaiveDate::from_ymd_opt(now_dt.year(), now_dt.month(), now_dt.day()) else {
        return now.saturating_add(86400);
    };
    let Some(next) = date.succ_opt() else {
        return now.saturating_add(86400);
    };
    let Some(midnight) = next.and_hms_opt(0, 0, 0) else {
        return now.saturating_add(86400);
    };
    Local
        .from_local_datetime(&midnight)
        .earliest()
        .map(|t| t.timestamp().max(0) as u64)
        .unwrap_or_else(|| now.saturating_add(86400))
}

/// An end in local time, or `midnight` for the end of today: `15:35` today,
/// `Fri 11 Dec 14:35` another day, the year added when it is not this year
/// (W7, 2.1 `{end}`). Pure but for the local zone.
pub(crate) fn end_text(end: u64, now: u64) -> String {
    use chrono::{Datelike, Local, TimeZone};
    if end == today_end(now) {
        return "midnight".to_string();
    }
    let Some(t) = Local.timestamp_opt(end.min(i64::MAX as u64) as i64, 0).single() else {
        return end.to_string();
    };
    let Some(n) = Local.timestamp_opt(now.min(i64::MAX as u64) as i64, 0).single() else {
        return end.to_string();
    };
    if t.date_naive() == n.date_naive() {
        format!("{}", t.format("%H:%M"))
    } else if t.year() == n.year() {
        format!("{}", t.format("%a %-d %b %H:%M"))
    } else {
        format!("{}", t.format("%a %-d %b %Y %H:%M"))
    }
}

/// `{ago}`: just now, 3m ago, 5h ago, 2d ago (2.1).
pub(crate) fn ago_text(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        "just now".to_string()
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else if s < 86400 {
        format!("{}h ago", s / 3600)
    } else {
        format!("{}d ago", s / 86400)
    }
}

/// `{wants}`: `wants 3 days`, `wants no end`, or `wants a length it named`
/// for anything that is not a plain length (2.1).
pub(crate) fn wants_phrase(wants: Option<&str>) -> Option<String> {
    let w = wants.map(str::trim).filter(|w| !w.is_empty())?;
    if w == "never" {
        return Some("wants no end".to_string());
    }
    if w == "today" {
        return Some("wants today".to_string());
    }
    if api::valid_duration(w) {
        Some(format!("wants {}", api::dur_words(w)))
    } else {
        Some("wants a length it named".to_string())
    }
}

/// The asked length as the card shows it, from a held request's signed times:
/// `never` for no end, `today` when the end is the ask's next local midnight,
/// else the `--for` word for `until - at`. Pure. The asker's exact token is
/// M2's to carry across devices; this is the same rule where the signed end
/// answers it (an ask for today ends at the asker's local midnight).
pub(crate) fn asked_token(until: Option<i64>, at: i64) -> Option<String> {
    match until {
        None => Some("never".to_string()),
        Some(u) if u > 0 && u == today_end(at.max(0) as u64) as i64 => Some("today".to_string()),
        Some(u) => u
            .saturating_sub(at)
            .try_into()
            .ok()
            .filter(|s: &u64| *s > 0)
            .map(wire_word),
    }
}

/// The end a typed length grants, only when the card offered it: the values
/// are `card_lengths(wants)` (R5: every surface offers exactly those, so an
/// answer never grants a length the asker's card did not offer). `None` when
/// the token is not one of them. Pure.
pub(crate) fn offered_end(wants: Option<&str>, pick: &str, now: u64, today_end: u64) -> Option<u64> {
    api::card_lengths(wants)
        .iter()
        .any(|(v, _)| v.as_str() == pick)
        .then(|| pick_end(pick, now, today_end))
}

/// `{len}`: the picked length's label lowercased, with ` (asked)` removed.
pub(crate) fn len_label(label: &str) -> String {
    label.trim_end_matches(" (asked)").to_lowercase()
}

/// The end a picked length gives at `now`: `today` is the next local
/// midnight, every other value is its seconds from now (2.2).
pub(crate) fn pick_end(pick: &str, now: u64, today_end: u64) -> u64 {
    if pick == "today" {
        today_end
    } else {
        now.saturating_add(api::length_secs(pick).unwrap_or(3600))
    }
}

/// The length preselects what was asked when it is at most 30 days, else one
/// hour (2.2, `default_pick`).
pub(crate) fn default_pick(wants: Option<&str>) -> String {
    api::accept_window(wants).unwrap_or_else(|| api::DEFAULT_ACCEPT.to_string())
}

// ---------------------------------------------------------------------------
// The card (2.3)

/// A card's inputs: who, what, which device, how long, and the local facts
/// the renderer cannot read for itself.
#[derive(Clone, Debug)]
pub(crate) struct Facts {
    pub asker: String,
    pub asker_kind: AskKind,
    pub target: String,
    pub target_is_here: bool,
    pub verb: VerbTag,
    pub as_root: bool,
    pub wants: Option<String>,
    pub made: u64,
    pub note: Option<String>,
    pub holds_until: Option<u64>,
    pub lockdown: bool,
    /// The target has no live acceptance UI, so a primary had to take it.
    pub target_headless: bool,
    pub kind: Kind,
    /// The credential the accept button names (kind 2), if one is at hand.
    pub proof: Option<Proof>,
    /// The asker is this device (its own one-touch card).
    pub one_touch: bool,
}

/// A rendered card: the fields are the spec's, in its order.
#[derive(Clone, Debug)]
pub(crate) struct Card {
    pub kind: Kind,
    pub title: String,
    pub sub: String,
    pub note: Option<String>,
    pub context: Option<String>,
    pub holds: Option<String>,
    pub lockdown: Option<String>,
    pub warn: Option<String>,
    /// A proof message above the buttons (cancelled, failed, unavailable).
    pub notice: Option<String>,
    pub decline: String,
    /// The picked length's `(value, label)`.
    pub lengths: Vec<(String, String)>,
    pub picked: usize,
    /// The credential the accept button names, while it can sign.
    pub proof: Option<Proof>,
    /// Set once the proof is gone: the accept button files instead (D2).
    pub ask: Option<String>,
    pub now: u64,
    pub today_end: u64,
    /// The accept is not offered (a kind 2 card with no proof left, 3.4).
    pub accept_enabled: bool,
    /// The line under a disabled accept (3.4).
    pub fallback: Option<String>,
}

impl Card {
    /// The `{on}` phrase: this device in a sentence, or the target's name.
    fn on_phrase(f: &Facts) -> String {
        if f.target_is_here {
            here_in_sentence()
        } else {
            f.target.clone()
        }
    }

    /// Build a card from its facts. One function for every surface, so the
    /// signed object and the card cannot drift (P5).
    pub(crate) fn build(f: &Facts, now: u64, today_end: u64) -> Card {
        let on = Card::on_phrase(f);
        let verb = f.verb;
        let title = format!("{} asks to {}", f.asker, verb.words(f.as_root));
        let sub = if f.one_touch {
            format!("on {} · your device · just now", f.target)
        } else {
            let mut s = format!("on {on} · {} · asked {}", f.asker_kind.word(), ago_text(now, f.made));
            if let Some(w) = wants_phrase(f.wants.as_deref()) {
                s.push_str(&format!(" · {w}"));
            }
            s
        };
        let lengths = api::card_lengths(f.wants.as_deref());
        let picked = lengths
            .iter()
            .position(|(v, _)| *v == default_pick(f.wants.as_deref()))
            .unwrap_or(0);
        let context = match f.kind {
            Kind::Here => None,
            Kind::Proof if f.one_touch => None,
            Kind::Proof if f.target_headless => Some(format!("Nobody answers on {}, so it came to you.", f.target)),
            Kind::Proof => Some(format!("{} can answer this itself, or you confirm as the owner.", f.target)),
        };
        let holds = f.holds_until.map(|t| {
            format!("{} already has this until {}. Accepting moves the end.", f.asker, end_text(t, now))
        });
        let lockdown = (f.lockdown && verb != VerbTag::Files).then(|| {
            let line = format!("{on} is in lockdown. If you accept, it counts once lockdown is off.");
            capitalise(&line)
        });
        let warn = if f.as_root {
            Some(format!("This shell runs as root: {} can change anything on {on}.", f.asker))
        } else if verb == VerbTag::Shell && f.asker_kind != AskKind::YourDevice {
            Some(format!("A shell lets {} do anything you can on {on}.", f.asker))
        } else {
            None
        };
        let decline = if f.one_touch { "Cancel".to_string() } else { "Decline".to_string() };
        let accept_enabled = f.kind == Kind::Here || f.proof.is_some();
        Card {
            kind: f.kind,
            title,
            sub,
            note: f.note.clone().map(|n| format!("\"{n}\"")),
            context,
            holds,
            lockdown,
            warn,
            notice: None,
            decline,
            lengths,
            picked,
            proof: f.proof,
            ask: None,
            now,
            today_end,
            accept_enabled,
            fallback: None,
        }
    }

    /// `{len}` now.
    pub(crate) fn len(&self) -> String {
        self.lengths.get(self.picked).map(|(_, l)| len_label(l)).unwrap_or_default()
    }

    /// `{end}` now.
    pub(crate) fn end(&self) -> u64 {
        let pick = self.lengths.get(self.picked).map(|(v, _)| v.as_str()).unwrap_or("1h");
        pick_end(pick, self.now, self.today_end)
    }

    /// `until_line`: `For {len}, until {end}`, and the `today` form (2.3).
    pub(crate) fn until_line(&self) -> String {
        let pick = self.lengths.get(self.picked).map(|(v, _)| v.as_str()).unwrap_or("1h");
        if pick == "today" {
            "For today, until midnight".to_string()
        } else {
            format!("For {}, until {}", self.len(), end_text(self.end(), self.now))
        }
    }

    /// `accept_label` (2.3), including the `Ask {holder}` fallback (D2).
    pub(crate) fn accept_label(&self) -> String {
        if let Some(holder) = self.ask.as_ref() {
            return format!("Ask {holder}");
        }
        match self.kind {
            Kind::Here => format!("Accept for {}", self.len()),
            Kind::Proof => match self.proof {
                Some(p) if p != Proof::OwnerKeyFile => format!("Confirm with {}", p.label()),
                _ => format!("Accept for {}", self.len()),
            },
        }
    }

    /// Move the pick (Up and Down on the accept button; no wrap).
    pub(crate) fn move_pick(&mut self, delta: i32) -> bool {
        if self.lengths.len() < 2 || !self.accept_enabled {
            return false;
        }
        let next = (self.picked as i32 + delta).clamp(0, self.lengths.len() as i32 - 1) as usize;
        if next == self.picked {
            return false;
        }
        self.picked = next;
        true
    }

    /// The proof failed or was cancelled: say so, and move the accept to the
    /// next route without this device's credential (D2).
    pub(crate) fn not_signed(&mut self, notice: String, ask: Option<String>, next: Option<Proof>) {
        self.notice = Some(notice);
        self.proof = next;
        self.ask = if next.is_some() { None } else { ask };
        self.accept_enabled = self.proof.is_some() || self.ask.is_some();
    }

    /// A disabled accept with its line (3.4, kind 2 and nothing left).
    pub(crate) fn disable(&mut self, line: String) {
        self.accept_enabled = false;
        self.fallback = Some(line);
        self.proof = None;
    }

    /// The lines of a non-interactive transcript, without focus or the
    /// legend: what a capture keeps.
    fn lines(&self) -> Vec<String> {
        let mut out = vec![format!("  {}", ui::paint(Tone::Bold, &self.title))];
        out.push(format!("  {}", ui::paint(Tone::Dim, &self.sub)));
        out.push(format!("  {}", self.until_line()));
        if let Some(n) = &self.note {
            out.push(format!("  {n}"));
        }
        if let Some(c) = &self.context {
            out.push(format!("  {}", ui::paint(Tone::Dim, c)));
        }
        if let Some(h) = &self.holds {
            out.push(format!("  {}", ui::paint(Tone::Dim, h)));
        }
        if let Some(l) = &self.lockdown {
            out.push(format!("  {l}"));
        }
        if let Some(w) = &self.warn {
            out.push(format!("  {}", ui::paint(Tone::Warn, w)));
        }
        if let Some(n) = &self.notice {
            out.push(format!("  {n}"));
        }
        out
    }

    /// The card as the interactive screen draws it: title through notice, a
    /// blank line, the controls, and nothing else (the legend belongs to the
    /// screen, once).
    pub(crate) fn render(&self, focus: Focus, running: bool, done: Option<&str>) -> Vec<String> {
        let mut out = self.lines();
        out.push(String::new());
        if let Some(d) = done {
            out.push(format!("  {d}"));
            return out;
        }
        if running {
            if let Some(w) = self.proof.and_then(Proof::wait_line) {
                out.push(format!("  {w}"));
            }
            return out;
        }
        if !self.accept_enabled && self.fallback.is_some() && self.ask.is_none() {
            // The disabled accept still shows as a dim button (3.4).
            let decline = if focus == Focus::Decline {
                self.focused(&self.decline)
            } else {
                self.plain_button(&self.decline)
            };
            out.push(format!("  {decline}    {}", ui::paint(Tone::Dim, &self.accept_label())));
            out.push(String::new());
            if let Some(l) = &self.fallback {
                out.push(format!("  {}", ui::paint(Tone::Dim, l)));
            }
            return out;
        }
        out.push(format!("  {}", self.buttons(focus)));
        if let Some(l) = &self.fallback {
            out.push(String::new());
            out.push(format!("  {}", ui::paint(Tone::Dim, l)));
        }
        out
    }

    /// One button with focus: reverse video with colour, `[ ]` without it.
    fn focused(&self, label: &str) -> String {
        if ui::caps().color {
            format!("\x1b[7m{label}\x1b[0m")
        } else {
            format!("[ {label} ]")
        }
    }

    /// One button without focus: plain with colour, padded without it so
    /// nothing shifts when focus moves (C7).
    fn plain_button(&self, label: &str) -> String {
        if ui::caps().color {
            label.to_string()
        } else {
            format!("  {label}  ")
        }
    }

    /// The two buttons, four spaces apart. Focus is reverse video with colour,
    /// `[ ]` without it, so nothing shifts when focus moves (3.2, C7).
    fn buttons(&self, focus: Focus) -> String {
        let decline = if focus == Focus::Decline {
            self.focused(&self.decline)
        } else {
            self.plain_button(&self.decline)
        };
        let accept = if focus == Focus::Accept {
            self.focused(&self.accept_label())
        } else {
            self.plain_button(&self.accept_label())
        };
        format!("{decline}    {accept}")
    }

    /// The card as a finished transcript: the card, then its `done` line and
    /// its result line (2.4). Accepted is green; declined stays plain.
    pub(crate) fn transcript(&self, done: Option<&str>, result: Option<&str>, ok: bool) -> Vec<String> {
        let mut out = self.lines();
        out.push(String::new());
        match done {
            Some(d) => out.push(format!("  {d}")),
            None => out.push(format!("  {}", self.buttons(Focus::Decline))),
        }
        if let Some(r) = result {
            let line = if ok { ui::paint(Tone::Ok, r) } else { r.to_string() };
            out.push(format!("  {line}"));
        }
        out
    }
}

fn capitalise(s: &str) -> String {
    let mut cs = s.chars();
    match cs.next() {
        Some(c) => c.to_uppercase().collect::<String>() + cs.as_str(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// The keyboard (3.6)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Focus {
    Decline,
    Accept,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Next,
    Prev,
    Up,
    Down,
    /// Space: presses the focused button.
    Press,
    /// Return: presses the focused button only when it is Decline (C13).
    Return,
    Back,
    Quit,
    Interrupt,
    Other,
}

/// The key map of 3.6, from a crossterm key.
pub(crate) fn key_of(code: KeyCode, mods: KeyModifiers) -> Key {
    if mods.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c') | KeyCode::Char('\u{3}')) {
        return Key::Interrupt;
    }
    match code {
        KeyCode::Tab | KeyCode::Right => Key::Next,
        KeyCode::BackTab | KeyCode::Left => Key::Prev,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Char(' ') => Key::Press,
        KeyCode::Enter => Key::Return,
        KeyCode::Esc => Key::Back,
        KeyCode::Char('q') => Key::Quit,
        KeyCode::Char('\u{3}') => Key::Interrupt,
        _ => Key::Other,
    }
}

/// What a key does to one card, before the screen maps it across cards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Nav {
    Focus(Focus),
    Pick(i32),
    Press,
    Cancel,
    Leave,
    Interrupt,
    Ignore,
}

/// The card's key map (3.6), pure. Return presses only Decline: never the
/// accept (C13). `quit_leaves` is false on the asker's own card (`q` ignored)
/// and true in `tunlion requests`.
pub(crate) fn nav(key: Key, focus: Focus, multi_lengths: bool, quit_leaves: bool) -> Nav {
    match key {
        Key::Next => Nav::Focus(match focus {
            Focus::Decline => Focus::Accept,
            Focus::Accept => Focus::Decline,
        }),
        Key::Prev => Nav::Focus(match focus {
            Focus::Decline => Focus::Accept,
            Focus::Accept => Focus::Decline,
        }),
        Key::Up => {
            if focus == Focus::Accept && multi_lengths {
                Nav::Pick(-1)
            } else {
                Nav::Ignore
            }
        }
        Key::Down => {
            if focus == Focus::Accept && multi_lengths {
                Nav::Pick(1)
            } else {
                Nav::Ignore
            }
        }
        Key::Press => Nav::Press,
        Key::Return => Nav::Press,
        Key::Back => Nav::Cancel,
        Key::Quit if quit_leaves => Nav::Leave,
        Key::Interrupt => Nav::Interrupt,
        _ => Nav::Ignore,
    }
}

/// Whether this press answers, and with what: Space on the accept accepts;
/// Return on the accept never does (C13).
pub(crate) fn press_is_accept(key: Key, focus: Focus) -> bool {
    focus == Focus::Accept && key == Key::Press
}

// ---------------------------------------------------------------------------
// The asker's lines (2.5, 2.6, 3.1, 3.3, 3.5)

/// The refusal's lead line, plus the owner sentence for a one touch (3.1).
pub(crate) fn lead_line(verb: VerbTag, target: &str, one_touch: bool) -> String {
    let mut s = verb.lead(target);
    if one_touch {
        s.push_str(" As the owner, you can allow it here.");
    }
    s
}

/// `{holder}` (2.5), by route and ownership.
pub(crate) fn holder_name(
    route_device: &str,
    is_primary: bool,
    holder_is_mine: bool,
    holder_owner_name: Option<&str>,
    target: &str,
) -> String {
    if !is_primary {
        return match (holder_is_mine, holder_owner_name) {
            (true, _) => route_device.to_string(),
            (false, Some(name)) => format!("{name} on {route_device}"),
            (false, None) => route_device.to_string(),
        };
    }
    match (holder_is_mine, holder_owner_name) {
        (true, _) => format!("{route_device} (your primary device)"),
        (false, Some(name)) => format!("{name}'s primary device"),
        (false, None) => format!("the owner of {target}"),
    }
}

/// The one waiting line (2.5, C14).
pub(crate) fn waiting_line(holder: &str) -> String {
    format!("Waiting for {holder} to accept. Esc to withdraw.")
}

/// The second, dim line while the holder is offline (2.5). No liveness signal
/// reaches the CLI yet, so the waiting line never shows it; the window does.
#[allow(dead_code)]
pub(crate) fn offline_line(holder_device: &str) -> String {
    format!("{holder_device} is offline. It sees this request when it is back.")
}

/// When no background service runs here, the signed request and its answer
/// cannot travel to the target: say so plainly and name the command that
/// starts one (C4; no secret, nothing to copy but a command that works).
pub(crate) fn no_service_line(target: &str) -> String {
    format!("This needs a running background service to reach {target}. Start it:  tunlion up --detach")
}

/// The asker's line once the request is accepted but the target has not let
/// the action through yet (contract section 2): the retried action is the
/// proof that the target holds the answer.
pub(crate) fn accepted_waiting_line(target: &str) -> String {
    format!("Accepted, waiting for {target}.")
}

/// The asker's signed card line (3.2): `Allowed for {len}, until {end}.`
pub(crate) fn allowed_line(len: &str, end: u64, now: u64) -> String {
    format!("Allowed for {len}, until {}.", end_text(end, now))
}

/// Seconds as a `--for` word (`1h`, `3d`), the form `api_types` reads. Pure.
pub(crate) fn wire_word(secs: u64) -> String {
    crate::ask_window::short(filament_peerloop::consent::Ask::For(secs))
}

/// Seconds in words (`1 hour`, `3 days`), through the one rule. Pure.
pub(crate) fn duration_words(secs: u64) -> String {
    api::dur_words(&wire_word(secs))
}

/// `Asked {holder}. The request waits there for {ttl}.` (3.5).
pub(crate) fn asked_line(holder: &str, verb: VerbTag) -> String {
    format!("Asked {holder}. The request waits there for {}.", verb.ttl_words())
}

/// The outcome lines of 2.5, for the asker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The window's accepted line (2.5). The CLI shows `Accepted, waiting for
    /// {target}` until the retried action passes (contract section 2), so this
    /// variant is not printed here yet.
    #[allow(dead_code)]
    Accepted { holder: String, end: u64 },
    #[allow(dead_code)]
    AcceptedShorter { holder: String, granted: String, asked: String, end: u64 },
    /// Ships with W6's lockdown-off command.
    #[allow(dead_code)]
    AcceptedLockdown { holder: String, target: String, off_cmd: String },
    Declined { holder: String },
    Withdrawn,
    Expired { holder: String, ttl: &'static str },
    Superseded,
}

impl Outcome {
    /// The exact sentence (2.5). Pure but for the local clock.
    pub(crate) fn text(&self, verb: VerbTag, target: &str, now: u64) -> String {
        match self {
            Outcome::Accepted { holder, end } => format!(
                "{holder} accepted. You can {} on {target} until {}.",
                verb.words(false),
                end_text(*end, now)
            ),
            Outcome::AcceptedShorter { holder, granted, asked, end } => format!(
                "{holder} accepted for {granted} (you asked for {asked}). You can {} on {target} until {}.",
                verb.words(false),
                end_text(*end, now)
            ),
            Outcome::AcceptedLockdown { holder, target, off_cmd } => format!(
                "{holder} accepted, but {target} is in lockdown, so it refuses this until lockdown is off there. To turn it off, run on {target}:  {off_cmd}"
            ),
            Outcome::Declined { holder } => format!("{holder} declined. Nothing was granted."),
            Outcome::Withdrawn => "Withdrawn. Nothing was granted.".to_string(),
            Outcome::Expired { holder, ttl } => {
                format!("{holder} didn't answer within {ttl}. Nothing was granted.")
            }
            Outcome::Superseded => "A newer request for this replaced it.".to_string(),
        }
    }
}

/// The lockdown refusal (2.6): no card and no request. `off_cmd` is the
/// lockdown-off command W6 adds; until then `requests::lockdown` is false, so
/// this state cannot occur and the caller passes none.
pub(crate) fn lockdown_lines(target: &str, off_cmd: Option<&str>) -> Vec<String> {
    let first = match off_cmd {
        Some(cmd) => format!(
            "{target} is in lockdown, so it refuses shells and folders. Only someone at {target} can turn lockdown off, by running there:  {cmd}"
        ),
        None => format!(
            "{target} is in lockdown, so it refuses shells and folders. Only someone at {target} can turn lockdown off, by running there."
        ),
    };
    vec![first, format!("Sending files still works:  tunlion send <file> --to {target}")]
}

// ---------------------------------------------------------------------------
// The answerer's card lines (2.4, 3.4)

/// `done` for an answered request on this device (2.4).
pub(crate) fn done_accepted(len: &str) -> String {
    format!("Accepted for {len}")
}

pub(crate) fn done_declined() -> String {
    "Declined".to_string()
}

pub(crate) fn done_elsewhere(status: &str, device: &str) -> String {
    match status {
        "accepted" => format!("Accepted on {device}"),
        "declined" => format!("Declined on {device}"),
        "withdrawn" => "Withdrawn".to_string(),
        "expired" => "Expired".to_string(),
        "superseded" => "Replaced by a newer request".to_string(),
        _ => "No longer waiting".to_string(),
    }
}

/// `result` for an accepted request (2.4).
pub(crate) fn result_accepted(asker: &str, verb: VerbTag, on: &str, end: u64, now: u64) -> String {
    format!(
        "Accepted. {asker} can {} on {on} until {}.",
        verb.words(false),
        end_text(end, now)
    )
}

pub(crate) fn result_declined() -> String {
    "Declined. Nothing was granted.".to_string()
}

pub(crate) fn result_gone(asker: &str) -> String {
    format!("{asker}'s request is no longer waiting. Nothing was granted.")
}

#[allow(dead_code)]
pub(crate) fn result_service_silent() -> String {
    "The background service didn't answer, so nothing was done. Try again.".to_string()
}

#[allow(dead_code)]
pub(crate) fn result_unconfirmed(asker: &str, accepted: bool) -> String {
    let what = if accepted { "accepted" } else { "declined" };
    format!("Couldn't confirm that {asker}'s request was {what}. Check the Requests page.")
}

/// The list's header (3.4).
pub(crate) fn list_header(n: usize) -> String {
    format!("Waiting on you · {}", ui::paint(Tone::Bold, &n.to_string()))
}

pub(crate) const LIST_LEGEND: &str =
    "Tab moves, Up and Down change how long, Space chooses, Esc leaves the rest waiting.";
pub(crate) const CARD_LEGEND: &str = "Tab moves, Up and Down change how long, Space chooses, Esc cancels.";
pub(crate) const NOTHING_ELSE: &str = "Nothing else is waiting on you.";
pub(crate) const NOTHING_WAITING: &str = "Nothing is waiting on you.";
pub(crate) const NEW_REQUESTS_HERE: &str = "New requests show here and as a notification.";
pub(crate) const NOTHING_SIGNED_OR_ASKED: &str = "Nothing was signed or asked.";

/// The kind 2 fallback line when this device cannot answer (3.4).
pub(crate) fn answer_elsewhere_line(target: &str, primary: &str) -> String {
    format!(
        "This device can't answer for {target} now. Answer it on {primary}, your primary device:  tunlion requests"
    )
}

// ---------------------------------------------------------------------------
// The plain list (3.5)

/// One row of the non-TTY list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlainRow {
    pub name: String,
    pub verb: VerbTag,
    pub on: String,
    pub ago: String,
    pub wants: Option<String>,
}

/// The doctor-style rows of 3.5: name padded to the longest plus 2, the verb
/// to 16, `on {on}` padded to the longest plus 2, then `asked {ago}`, then
/// `wants {dur}`. Pure.
pub(crate) fn plain_rows(rows: &[PlainRow]) -> Vec<String> {
    let nw = rows.iter().map(|r| r.name.chars().count()).max().unwrap_or(0) + 2;
    let ons: Vec<String> = rows.iter().map(|r| format!("on {}", r.on)).collect();
    let ow = ons.iter().map(|o| o.chars().count()).max().unwrap_or(0) + 2;
    rows.iter()
        .zip(ons)
        .map(|(r, on)| {
            // The spec's example places `asked` one space after the longest
            // `on ...` (name and on are each padded to their longest plus two,
            // with two spaces between name and verb).
            let mut line = format!(
                "  {:<nw$}  {:<16}{:<ow$} asked {}",
                r.name,
                r.verb.words(false),
                on,
                r.ago
            );
            if let Some(w) = &r.wants {
                line.push_str(&format!("    wants {w}"));
            }
            line
        })
        .collect()
}

/// The hidden-count line (C6), with the command that shows them.
pub(crate) fn hidden_line(n: usize) -> String {
    format!("{n} older requests are hidden:  tunlion requests -v")
}

/// The plain list's footer (3.5).
pub(crate) const LIST_FOOTER: &str = "Answer them in a terminal:  tunlion requests";

// ---------------------------------------------------------------------------
// The signed objects (P5, contract section 1)

/// `hash` as the request id every command takes.
pub(crate) fn hash_hex(hash: &Hash) -> String {
    hash_id(hash)
}

/// A device id as the engine spells it (hex of the device key).
pub(crate) fn device_hex(key: &DeviceKey) -> String {
    device_id(key)
}

/// The machine prefix on a multi-verb ask's notes: `ask:<verb>[,<verb>...]`,
/// then a single space and the asker's own note when there is one. The
/// contract's Batch is owner-signed and cannot be device-signed, so the
/// sibling requests of one ask are grouped by their shared signed `at` and
/// this note (M2's TTL rule reads it). Pure.
pub(crate) const ASK_NOTE_PREFIX: &str = "ask:";

/// The note one Request of an ask carries (contract: one ask, one TTL). A
/// ask with one verb carries only the asker's own note; an ask with several
/// carries the machine prefix on every request, then ` human` when there is
/// a human note. Pure.
pub(crate) fn ask_note(verbs: &[VerbTag], human: Option<&str>) -> Option<String> {
    let human = human.map(str::trim).filter(|h| !h.is_empty());
    if verbs.len() < 2 {
        return human.map(str::to_string);
    }
    let list: Vec<&str> = verbs.iter().map(|v| v.wire()).collect();
    let prefix = format!("{ASK_NOTE_PREFIX}{}", list.join(","));
    Some(match human {
        Some(h) => format!("{prefix} {h}"),
        None => prefix,
    })
}

/// The note as a person reads it: the machine prefix removed, the asker's own
/// words verbatim after it. A note without a well-formed prefix is returned
/// unchanged (a malformed prefix is never a reason to fail). Pure.
pub(crate) fn human_note(note: Option<&str>) -> Option<String> {
    let text = note?;
    let Some(rest) = text.strip_prefix(ASK_NOTE_PREFIX) else {
        return Some(text.to_string());
    };
    let (list, human) = match rest.split_once(' ') {
        Some((head, tail)) => (head, Some(tail)),
        None => (rest, None),
    };
    let known = ["shell", "folders", "files"];
    let verbs: Vec<&str> = list.split(',').collect();
    if list.is_empty() || !verbs.iter().all(|v| known.contains(v)) {
        return Some(text.to_string());
    }
    human.map(str::trim).filter(|h| !h.is_empty()).map(str::to_string)
}

/// One ask's signed `Request`s: one per verb (a `Request`'s grant carries one
/// verb), all with the same asker, target and signed `at`, so the model groups
/// them as one ask with one TTL (contract section 1). They are written
/// together in one store append ([`record_all`]), and a multi-verb ask puts
/// [`ask_note`]'s prefix on every request, so M2 can group them and every
/// display can strip it.
pub(crate) fn ask_objects(
    asker: &DeviceKey,
    target: &DeviceKey,
    verbs: &[VerbTag],
    until: Option<u64>,
    at: u64,
    note: Option<String>,
) -> Vec<Object> {
    let note = ask_note(verbs, note.as_deref());
    verbs
        .iter()
        .map(|v| request_object(asker, target, *v, until, at, note.clone()))
        .collect()
}

/// The signed `Request` a refusal files: one verb, this device asking
/// `target`, with the length it asks for (`None`: no end named).
pub(crate) fn request_object(
    asker: &DeviceKey,
    target: &DeviceKey,
    verb: VerbTag,
    until: Option<u64>,
    at: u64,
    note: Option<String>,
) -> Object {
    Object::Request {
        grant: Grant {
            from: Grantee::Device(*asker),
            verb: GrantVerb::Use(verb.object()),
            target: Target::Device(*target),
            until,
            intro: None,
        },
        at,
        note,
    }
}

/// The exact `Answer` a card signs: the scope is the card's who, what, which
/// device and until (REQ-CARD). Pure.
pub(crate) fn answer_object(
    request: Hash,
    asker: &DeviceKey,
    target: &DeviceKey,
    verb: VerbTag,
    until: u64,
) -> Object {
    Object::Answer {
        request,
        scope: Some(Grant {
            from: Grantee::Device(*asker),
            verb: GrantVerb::Use(verb.object()),
            target: Target::Device(*target),
            until: Some(until),
            intro: None,
        }),
    }
}

/// The exact `Answer` a card signs for one held row (contract section 5): the
/// scope is the card's who, what, which device and until (REQ-CARD). The
/// client test drives it; the running screens build the same object through
/// [`answer_object`] (they hold the asker's own ask, not a row).
#[allow(dead_code)]
pub(crate) fn card_answer(row: &RequestRow, pick: &str, now: u64, today_end: u64) -> Object {
    answer_object(
        row.hash,
        &row.asker,
        &row.target,
        VerbTag::of_access(row.held.verb),
        pick_end(pick, now, today_end),
    )
}

/// The withdraw: the asker's own `Answer` with no scope.
pub(crate) fn withdraw_object(request: Hash) -> Object {
    Object::Answer { request, scope: None }
}

// ---------------------------------------------------------------------------
// Credentials at hand, and signing with them

/// How this device signs as the owner, in the CLI: the Touch ID key (one
/// prompt) or the owner key file (no prompt). A passkey that needs a typed
/// assertion is never "at hand" here (the contract's M3 row).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HereProof {
    pub proof: Proof,
    pub owner: [u8; 32],
}

/// The owner's id as the engine names it: hex of the owner fingerprint.
pub(crate) fn owner_id(owner: &[u8; 32]) -> String {
    hex::encode(owner)
}

/// This device's owner fingerprint, from the certificate it holds, if any.
pub(crate) fn local_owner() -> Option<[u8; 32]> {
    crate::identity_flow::local_device_cert().map(|c| c.user_pub)
}

/// The owner credentials held on this device, in the one touch's order: the
/// Touch ID key (a passkey held here) then the owner key file.
pub(crate) fn credentials_here() -> Vec<HereProof> {
    let dir = crate::settings::config_dir();
    let Some(owner) = local_owner() else { return Vec::new() };
    if !PersistentAccessStore::has_files(&dir) {
        return Vec::new();
    }
    let Ok(ps) = PersistentAccessStore::open(&dir) else { return Vec::new() };
    let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
    let verifier = OwnerVerifier::tunlion();
    let mut out = Vec::new();
    if crate::owner_proof::offered_touchid_key(&dir, &ps, self_dev.as_ref(), &verifier).is_some() {
        out.push(HereProof { proof: Proof::OwnerKeyTouchId, owner });
    }
    if crate::owner_proof::offered_owner_device_key(&dir, &ps, self_dev.as_ref()).is_some() {
        out.push(HereProof { proof: Proof::OwnerKeyFile, owner });
    }
    out
}

/// The model's `at_hand` here: every owner credential this device holds, as
/// the person it belongs to (the engine compares the person to the target's
/// owner). The phrase is never at hand; a passkey that needs a typed
/// assertion is never at hand in the CLI (contract section 3).
pub(crate) fn at_hand_here() -> Vec<AtHand> {
    credentials_here()
        .iter()
        .map(|c| AtHand { person: owner_id(&c.owner), kind: CredKind::Primary })
        .collect()
}

/// Sign `object` with the given credential, without any y/n prompt: the
/// card's button is the question (C11, A3). Returns the proof that signed.
pub(crate) fn sign_here(proof: Proof, object: Object) -> Result<Signed> {
    let dir = crate::settings::config_dir();
    match proof {
        Proof::OwnerKeyTouchId => {
            let verifier = OwnerVerifier::tunlion();
            let signed = crate::touchid::sign_object(&dir, object, &verifier)?;
            Ok(signed)
        }
        Proof::OwnerKeyFile => {
            let ps = PersistentAccessStore::open(&dir)?;
            let self_dev = crate::overlay::overlay_pubkey_bytes().ok();
            let kp = crate::owner_proof::offered_owner_device_key(&dir, &ps, self_dev.as_ref())
                .ok_or_else(|| anyhow::anyhow!("the owner key is not available"))?;
            let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().expect("Ed25519 pubkey 32B");
            Ok(Signed::sign(object, tunlion_objects::PublicKey::ed25519(pub_bytes), |m| {
                kp.sign(m).as_ref().to_vec()
            }))
        }
        Proof::OwnerKeyWindowsHello | Proof::Passkey => {
            anyhow::bail!("this device cannot sign with that credential from the command line")
        }
    }
}

/// Sign `object` with this device's own key (a request, or a withdraw). The
/// asker's device key is the only key that files and withdraws.
pub(crate) fn sign_this_device(object: Object) -> Result<Signed> {
    let id = crate::overlay::load_identity()?;
    Ok(Signed::sign(object, tunlion_objects::PublicKey::ed25519(id.public_key_bytes()), |m| {
        id.sign(m).to_vec()
    }))
}

/// Record a signed object in this device's access store; the daemon's log
/// watch gossips it on. The one write for every request and answer.
pub(crate) fn record(signed: &Signed) -> Result<()> {
    let mut ps = PersistentAccessStore::open(&crate::settings::config_dir())?;
    ps.insert_signed(signed)?;
    Ok(())
}

/// Record several signed objects in ONE store append, so an ask's Requests
/// (one per verb) always arrive together.
pub(crate) fn record_all(signed: &[Signed]) -> Result<()> {
    if signed.is_empty() {
        return Ok(());
    }
    let mut ps = PersistentAccessStore::open(&crate::settings::config_dir())?;
    let raws: Vec<Vec<u8>> = signed.iter().map(Signed::encode).collect();
    let (_, refused) = ps.insert_many_raw(&raws)?;
    if let Some((_, why)) = refused.first() {
        anyhow::bail!("the store refused an object of the ask: {}", why.as_str());
    }
    Ok(())
}

/// Whether a failed signing was a cancel rather than a failure. The Touch ID
/// helper's one cancel error is the only signal there is; anything else is a
/// failure. Pure.
pub(crate) fn was_cancelled(e: &anyhow::Error) -> bool {
    format!("{e:#}").to_ascii_lowercase().contains("cancel")
}

// ---------------------------------------------------------------------------
// The interactive screen: one renderer and one reducer for both surfaces

/// What an answer did, from the surface that performed it.
#[derive(Clone, Debug)]
pub(crate) enum AnswerDone {
    /// Answered: the `done` line, and the `result` line when there is one.
    Signed { done: String, result: Option<String>, ok: bool },
    /// The proof could not sign: say why, then move the accept to the next
    /// credential at hand, or to the next route (the asker's card).
    NotSigned { notice: String, ask: Option<String>, next: Option<Proof> },
    /// A kind 2 card with no proof left: disabled with its line.
    Disabled { line: String },
    /// It stopped waiting meanwhile (a second answer, a stale request).
    Gone { done: String },
    /// The asker pressed Cancel: nothing signed or asked (3.2).
    Cancelled,
}

/// One card on the screen.
#[derive(Clone, Debug)]
pub(crate) struct ScreenCard {
    pub card: Card,
    pub done: Option<String>,
    pub result: Option<String>,
    pub ok: bool,
    pub running: bool,
}

impl ScreenCard {
    pub(crate) fn new(card: Card) -> ScreenCard {
        ScreenCard { card, done: None, result: None, ok: false, running: false }
    }

    pub(crate) fn live(&self) -> bool {
        self.done.is_none()
    }
}

/// How the screen ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScreenEnd {
    /// Every card was answered.
    AllAnswered,
    /// Esc: leave; unanswered requests stay waiting.
    Left,
    /// Ctrl-C.
    Interrupted,
    /// Esc on the asker's own card: nothing signed or asked.
    Cancelled,
}

/// Which (card, focus) pairs Tab can reach: a disabled accept is skipped.
fn order(cards: &[ScreenCard]) -> Vec<(usize, Focus)> {
    let mut out = Vec::new();
    for (i, c) in cards.iter().enumerate() {
        if !c.live() {
            continue;
        }
        out.push((i, Focus::Decline));
        if c.card.accept_enabled {
            out.push((i, Focus::Accept));
        }
    }
    out
}

/// Draw the screen with the live focus (the renderer's one entry point).
fn draw_live(screen: &[ScreenCard], focus: (usize, Focus), header: Option<&str>, legend: &str) -> Vec<String> {
    let mut rows: Vec<String> = Vec::new();
    if let Some(h) = header {
        rows.push(format!("  {h}"));
        rows.push(String::new());
    }
    for (i, c) in screen.iter().enumerate() {
        if i > 0 {
            rows.push(String::new());
        }
        let f = if focus.0 == i { focus.1 } else { Focus::Decline };
        let mut lines = c.card.render(f, c.running, c.done.as_deref());
        if c.done.is_some() {
            if let Some(r) = &c.result {
                let tone = if c.ok { Tone::Ok } else { Tone::Dim };
                lines.push(format!("  {}", ui::paint(tone, r)));
            }
        }
        rows.extend(lines);
    }
    rows.push(String::new());
    if !screen.iter().any(|c| c.running) {
        rows.push(format!("  {}", ui::paint(Tone::Dim, legend)));
    }
    rows
}

/// Discard keys pressed in the typeahead window (C12).
fn drain_typeahead(window: Duration) {
    let start = Instant::now();
    while start.elapsed() < window {
        let left = window.saturating_sub(start.elapsed());
        match event::poll(left) {
            Ok(true) => {
                let _ = event::read();
            }
            _ => break,
        }
    }
}

/// Run one card screen: the asker's one-touch card (one card, `single`) or
/// `tunlion requests` (many). The terminal is always restored, and the final
/// screen is printed as a transcript so a capture keeps it.
pub(crate) fn run_screen(
    screen: &mut [ScreenCard],
    single: bool,
    header: Option<&str>,
    legend: &str,
    answer: &mut dyn FnMut(usize, bool, &str) -> Result<AnswerDone>,
) -> Result<ScreenEnd> {
    let guard = RawGuard::enable_inline()?;
    let mut reach = order(screen);
    if reach.is_empty() {
        return Ok(ScreenEnd::AllAnswered);
    }
    let mut at = 0usize;
    let mut drawn = false;
    let end = loop {
        let (ci, focus) = reach[at];
        ui::block_show(&draw_live(screen, (ci, focus), header, legend));
        if !drawn {
            drain_typeahead(Duration::from_millis(300));
            drawn = true;
        }
        let Event::Key(k) = event::read()? else { continue };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        let key = key_of(k.code, k.modifiers);
        let multi = screen[ci].card.lengths.len() > 1;
        match nav(key, focus, multi, !single) {
            Nav::Focus(_) => {
                // Within a card, then on to the next card's first button.
                let step = if key == Key::Prev { reach.len() - 1 } else { 1 };
                at = (at + step) % reach.len();
                continue;
            }
            Nav::Pick(d) => {
                screen[ci].card.move_pick(d);
                continue;
            }
            Nav::Cancel if single => break ScreenEnd::Cancelled,
            Nav::Cancel | Nav::Leave => break ScreenEnd::Left,
            Nav::Interrupt => break ScreenEnd::Interrupted,
            Nav::Press => {}
            Nav::Ignore => continue,
        }
        let accept = press_is_accept(key, focus);
        if focus == Focus::Accept && !accept {
            // Return on the accept never answers (C13).
            continue;
        }
        let picked = screen[ci].card.lengths.get(screen[ci].card.picked).map(|(v, _)| v.clone()).unwrap_or_default();
        screen[ci].running = screen[ci].card.proof.and_then(Proof::wait_line).is_some();
        ui::block_show(&draw_live(screen, (ci, focus), header, legend));
        let outcome = match answer(ci, accept, &picked) {
            Ok(o) => o,
            Err(e) => {
                ui::block_end();
                return Err(e);
            }
        };
        screen[ci].running = false;
        match outcome {
            AnswerDone::Signed { done, result, ok } => {
                screen[ci].done = Some(done);
                screen[ci].result = result;
                screen[ci].ok = ok;
                reach = order(screen);
                if reach.is_empty() {
                    break ScreenEnd::AllAnswered;
                }
                at = at.min(reach.len() - 1);
                // Focus moves to the NEXT live card's accept button, else the
                // first one left.
                let next = reach
                    .iter()
                    .position(|(i, f)| *i > ci && *f == Focus::Accept)
                    .or_else(|| reach.iter().position(|(_, f)| *f == Focus::Accept));
                if let Some(i) = next {
                    at = i;
                }
            }
            AnswerDone::NotSigned { notice, ask, next } => {
                screen[ci].card.not_signed(notice, ask, next);
                reach = order(screen);
                at = at.min(reach.len().saturating_sub(1));
            }
            AnswerDone::Cancelled => break ScreenEnd::Cancelled,
            AnswerDone::Disabled { line } => {
                screen[ci].card.disable(line);
                reach = order(screen);
                at = at.min(reach.len().saturating_sub(1));
            }
            AnswerDone::Gone { done } => {
                screen[ci].done = Some(done);
                reach = order(screen);
                if reach.is_empty() {
                    break ScreenEnd::AllAnswered;
                }
                at = at.min(reach.len() - 1);
            }
        }
    };
    ui::block_end();
    // Back to cooked mode before the transcript: a bare \n in raw mode would
    // staircase the lines.
    drop(guard);
    // The transcript: the final cards, so a capture reads as the screen did.
    // A cancelled card is erased and nothing else is printed (3.2).
    let keep = !(single && end != ScreenEnd::AllAnswered);
    for (i, c) in screen.iter().enumerate().filter(|_| keep) {
        if i > 0 {
            ui::say("");
        }
        for line in c.card.transcript(c.done.as_deref(), c.result.as_deref(), c.ok) {
            ui::say(&line);
        }
    }
    Ok(end)
}

// ---------------------------------------------------------------------------
// The waiting line (3.3, C14)

/// How a wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitEnd {
    Accepted,
    Declined,
    Withdrawn,
    Expired,
    Superseded,
    /// Esc: withdraw it.
    Escaped,
    /// Ctrl-C: withdraw it and exit 130.
    Interrupted,
}

/// The waiting line, live and alone: one line (two when the holder is
/// offline), and only Esc and Ctrl-C do anything (3.3). `poll` returns the
/// state when it changed.
pub(crate) async fn run_wait(
    first: String,
    offline: Option<String>,
    poll: &mut dyn FnMut() -> Option<WaitEnd>,
) -> Result<WaitEnd> {
    let mut rows = vec![format!("  {first}")];
    if let Some(o) = &offline {
        rows.push(format!("  {}", ui::paint(Tone::Dim, o)));
    }
    let _guard = RawGuard::enable_inline()?;
    ui::block_show(&rows);
    let mut last = Instant::now();
    let end = loop {
        while event::poll(Duration::from_millis(0))? {
            if let Event::Key(k) = event::read()? {
                if k.kind != KeyEventKind::Release {
                    match key_of(k.code, k.modifiers) {
                        Key::Back => {
                            ui::block_end();
                            return Ok(WaitEnd::Escaped);
                        }
                        Key::Interrupt => {
                            ui::block_end();
                            return Ok(WaitEnd::Interrupted);
                        }
                        _ => {}
                    }
                }
            }
        }
        if last.elapsed() >= Duration::from_secs(1) {
            last = Instant::now();
            if let Some(e) = poll() {
                break e;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    ui::block_end();
    Ok(end)
}

// ---------------------------------------------------------------------------
// A refusal's offer, as one decision

/// What the CLI does with a refusal, from the route alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    /// Draw the card here; one touch signs it.
    Card,
    /// Sign the request and wait on one line; `holder` names who has it.
    Filed { holder: String },
    /// Lockdown refuses first (2.6).
    Lockdown,
}

/// Map a route to the one offer the CLI makes (P2: tunlion chooses). The
/// holder is already spelled by [`holder_name`]. Pure.
pub(crate) fn offer_for(word: &str, holder: Option<&str>, target: &str) -> Offer {
    match word {
        "one_touch" => Offer::Card,
        "primary" | "target_person" => Offer::Filed {
            holder: holder.unwrap_or(target).to_string(),
        },
        // `Route::word`'s lockdown word (M2 renamed it from `refused`).
        _ => Offer::Lockdown,
    }
}

// ---------------------------------------------------------------------------
// Tests: every string the spec pins, and the signed object equals the card

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_objects::PublicKey;

    const NOW: u64 = 1_796_032_800; // Mon 30 Nov 2026 10:00 UTC

    fn facts(kind: Kind, one_touch: bool) -> Facts {
        Facts {
            asker: "ana-laptop".into(),
            asker_kind: AskKind::YourDevice,
            target: "build-server".into(),
            target_is_here: false,
            verb: VerbTag::Shell,
            as_root: false,
            wants: None,
            made: NOW,
            note: None,
            holds_until: None,
            lockdown: false,
            target_headless: false,
            kind,
            proof: Some(Proof::OwnerKeyTouchId),
            one_touch,
        }
    }

    fn card_of(f: &Facts) -> Card {
        Card::build(f, NOW, today_end(NOW))
    }

    /// The one-touch card of 3.2, line for line (times from the local clock,
    /// which the standard makes local, never UTC).
    #[test]
    fn the_one_touch_card_is_the_spec_example() {
        let c = card_of(&facts(Kind::Proof, true));
        assert_eq!(c.title, "ana-laptop asks to open a shell");
        assert_eq!(c.sub, "on build-server · your device · just now");
        assert_eq!(c.until_line(), format!("For 1 hour, until {}", end_text(NOW + 3600, NOW)));
        assert_eq!(c.decline, "Cancel");
        assert_eq!(c.accept_label(), "Confirm with Touch ID");
        let rows = c.render(Focus::Accept, false, None);
        assert_eq!(rows[0], format!("  {}", ui::paint(Tone::Bold, "ana-laptop asks to open a shell")));
        assert_eq!(rows[1], format!("  {}", ui::paint(Tone::Dim, "on build-server · your device · just now")));
        assert_eq!(rows[2], format!("  For 1 hour, until {}", end_text(NOW + 3600, NOW)));
        assert_eq!(rows[3], "");
        assert_eq!(rows[4], format!("  {}", c.buttons(Focus::Accept)));
        assert!(!rows.join("\n").contains("No end"));
    }

    /// The card's lead line, both forms (3.1).
    #[test]
    fn the_lead_line_is_the_spec_sentence() {
        assert_eq!(
            lead_line(VerbTag::Shell, "build-server", false),
            "build-server doesn't let this device open a shell yet."
        );
        assert_eq!(
            lead_line(VerbTag::Shell, "build-server", true),
            "build-server doesn't let this device open a shell yet. As the owner, you can allow it here."
        );
        assert_eq!(
            lead_line(VerbTag::Folders, "build-server", false),
            "build-server doesn't let this device open its folders yet."
        );
        assert_eq!(
            lead_line(VerbTag::Files, "build-server", false),
            "build-server doesn't take files from this device yet."
        );
    }

    /// The answerer's card of 3.4, with the note, the warn and the length the
    /// asker named, in the spec's line order.
    #[test]
    fn the_answer_card_carries_who_what_where_until() {
        let mut f = facts(Kind::Here, false);
        f.asker = "jane".into();
        f.asker_kind = AskKind::Person;
        f.target = "studio".into();
        f.target_is_here = true;
        f.wants = Some("3d".into());
        f.note = Some("Need to check the deploy logs.".into());
        f.proof = None;
        let c = card_of(&f);
        assert_eq!(c.title, "jane asks to open a shell");
        assert_eq!(
            c.sub,
            format!("on {} · person · asked just now · wants 3 days", here_in_sentence())
        );
        assert_eq!(c.until_line(), format!("For 3 days, until {}", end_text(NOW + 3 * 86400, NOW)));
        assert_eq!(c.note.as_deref(), Some("\"Need to check the deploy logs.\""));
        assert_eq!(
            c.warn.as_deref(),
            Some(&*format!("A shell lets jane do anything you can on {}.", here_in_sentence()))
        );
        assert_eq!(c.accept_label(), "Accept for 3 days");
        assert_eq!(c.decline, "Decline");
        let rows = c.render(Focus::Decline, false, None);
        let here = here_in_sentence();
        let i = |p: &str| rows.iter().position(|r| r.contains(p)).unwrap_or(999);
        assert!(i("asks to open a shell") < i(&here));
        assert!(i(&here) < i("Need to check"));
        assert!(i("Need to check") < i("A shell lets jane"));
        assert!(i("A shell lets jane") < i("Decline"));
    }

    /// The context lines: the primary (headless) and the owner override.
    #[test]
    fn kind_two_says_why_it_came_here() {
        let mut f = facts(Kind::Proof, false);
        f.proof = Some(Proof::OwnerKeyTouchId);
        f.target_headless = true;
        let c = card_of(&f);
        assert_eq!(c.context.as_deref(), Some("Nobody answers on build-server, so it came to you."));
        f.target_headless = false;
        let c = card_of(&f);
        assert_eq!(
            c.context.as_deref(),
            Some("build-server can answer this itself, or you confirm as the owner.")
        );
        let c = card_of(&facts(Kind::Proof, true));
        assert!(c.context.is_none());
    }

    /// The holds line, the lockdown line and the root warning (2.3).
    #[test]
    fn holds_lockdown_and_root_read_as_specified() {
        let mut f = facts(Kind::Here, false);
        f.target_is_here = true;
        f.holds_until = Some(NOW + 3600);
        let c = card_of(&f);
        assert_eq!(
            c.holds.as_deref(),
            Some(&*format!("ana-laptop already has this until {}. Accepting moves the end.", end_text(NOW + 3600, NOW)))
        );
        f.holds_until = None;
        f.lockdown = true;
        let c = card_of(&f);
        assert_eq!(
            c.lockdown.as_deref(),
            Some(&*capitalise(&format!(
                "{} is in lockdown. If you accept, it counts once lockdown is off.",
                here_in_sentence()
            )))
        );
        f.lockdown = false;
        f.as_root = true;
        let c = card_of(&f);
        assert_eq!(
            c.warn.as_deref(),
            Some(&*format!(
                "This shell runs as root: ana-laptop can change anything on {}.",
                here_in_sentence()
            ))
        );
        assert_eq!(c.accept_label(), "Accept for 1 hour");
    }

    /// Lengths are `api_types::card_lengths` (the desktop's re-export): the
    /// usual four, the asked first at most 30 days, and never "no end" (2.2,
    /// R5).
    #[test]
    fn the_chooser_offers_exactly_the_spec_lengths_and_never_no_end() {
        let mut f = facts(Kind::Here, false);
        f.proof = None;
        let c = card_of(&f);
        let got: Vec<String> = c.lengths.iter().map(|(v, _)| v.clone()).collect();
        assert_eq!(got, ["1h", "today", "7d", "30d"]);
        assert_eq!(c.picked, 0);
        assert_eq!(c.len(), "1 hour");
        f.wants = Some("3d".into());
        let c = card_of(&f);
        let got: Vec<String> = c.lengths.iter().map(|(v, _)| v.clone()).collect();
        assert_eq!(got, ["3d", "1h", "today", "7d", "30d"]);
        assert_eq!(c.picked, 0, "the asked length is preselected at most 30 days");
        f.wants = Some("45d".into());
        let c = card_of(&f);
        let got: Vec<String> = c.lengths.iter().map(|(v, _)| v.clone()).collect();
        assert_eq!(got, ["45d", "1h", "today", "7d", "30d"]);
        assert_eq!(c.picked, 1, "past 30 days, one hour");
        assert_eq!(c.lengths[0].1, "45 days (asked)");
        assert_eq!(len_label("45 days (asked)"), "45 days");
        for (v, l) in api::card_lengths(Some("never")) {
            assert_ne!(v, "never", "{l}");
            assert!(!l.to_ascii_lowercase().contains("no end"), "{l}");
        }
    }

    /// `today` ends at the next local midnight, and the until line says so.
    #[test]
    fn today_ends_at_midnight() {
        let mut f = facts(Kind::Here, false);
        f.proof = None;
        let mut c = card_of(&f);
        let midnight = today_end(NOW);
        c.today_end = midnight;
        c.picked = 1; // today
        assert_eq!(c.until_line(), "For today, until midnight");
        assert_eq!(c.end(), midnight);
        assert_eq!(pick_end("today", NOW, midnight), midnight);
        assert_eq!(pick_end("1h", NOW, midnight), NOW + 3600);
        assert!(midnight > NOW);
        assert_eq!(end_text(midnight, NOW), "midnight");
    }

    /// Up and Down move the pick, no wrap, and update the label and the end
    /// (3.6). A disabled accept does not change length.
    #[test]
    fn up_and_down_move_the_pick_without_wrapping() {
        let mut f = facts(Kind::Here, false);
        f.proof = None;
        let mut c = card_of(&f);
        assert!(!c.move_pick(-1), "no wrap at the first");
        assert!(c.move_pick(1));
        assert_eq!(c.accept_label(), "Accept for today");
        assert_eq!(c.until_line(), "For today, until midnight");
        assert!(c.move_pick(1));
        assert_eq!(c.accept_label(), "Accept for 7 days");
        assert!(c.move_pick(1));
        assert_eq!(c.accept_label(), "Accept for 30 days");
        assert!(!c.move_pick(1), "no wrap past the last");
        c.disable("x".into());
        assert!(!c.move_pick(-1));
    }

    /// The key map of 3.6, including Return never accepting (C13).
    #[test]
    fn the_keyboard_is_the_spec_table_and_return_never_accepts() {
        assert_eq!(key_of(KeyCode::Tab, KeyModifiers::NONE), Key::Next);
        assert_eq!(key_of(KeyCode::Right, KeyModifiers::NONE), Key::Next);
        assert_eq!(key_of(KeyCode::BackTab, KeyModifiers::SHIFT), Key::Prev);
        assert_eq!(key_of(KeyCode::Left, KeyModifiers::NONE), Key::Prev);
        assert_eq!(key_of(KeyCode::Up, KeyModifiers::NONE), Key::Up);
        assert_eq!(key_of(KeyCode::Down, KeyModifiers::NONE), Key::Down);
        assert_eq!(key_of(KeyCode::Char(' '), KeyModifiers::NONE), Key::Press);
        assert_eq!(key_of(KeyCode::Enter, KeyModifiers::NONE), Key::Return);
        assert_eq!(key_of(KeyCode::Esc, KeyModifiers::NONE), Key::Back);
        assert_eq!(key_of(KeyCode::Char('q'), KeyModifiers::NONE), Key::Quit);
        assert_eq!(key_of(KeyCode::Char('c'), KeyModifiers::CONTROL), Key::Interrupt);
        assert_eq!(key_of(KeyCode::Char('x'), KeyModifiers::NONE), Key::Other);

        assert_eq!(nav(Key::Press, Focus::Accept, true, false), Nav::Press);
        assert_eq!(nav(Key::Return, Focus::Accept, true, false), Nav::Press);
        assert!(press_is_accept(Key::Press, Focus::Accept));
        assert!(!press_is_accept(Key::Return, Focus::Accept), "Return never accepts (C13)");
        assert!(!press_is_accept(Key::Press, Focus::Decline));
        assert_eq!(nav(Key::Back, Focus::Accept, true, false), Nav::Cancel);
        assert_eq!(nav(Key::Quit, Focus::Accept, true, false), Nav::Ignore, "q is ignored on the asker's card");
        assert_eq!(nav(Key::Quit, Focus::Accept, true, true), Nav::Leave);
        assert_eq!(nav(Key::Up, Focus::Decline, true, false), Nav::Ignore);
        assert_eq!(nav(Key::Up, Focus::Accept, true, false), Nav::Pick(-1));
        assert_eq!(nav(Key::Down, Focus::Accept, false, false), Nav::Ignore);
    }

    /// A cancelled proof with nothing else at hand moves the accept to the
    /// next route (D2): the button says `Ask {holder}`, and no y/n appears.
    #[test]
    fn a_cancelled_proof_offers_the_next_route() {
        let mut c = card_of(&facts(Kind::Proof, true));
        let line = Proof::OwnerKeyTouchId.cancelled_line().expect("a prompt can be cancelled");
        c.not_signed(line, Some("build-server".into()), None);
        assert_eq!(c.notice.as_deref(), Some("Touch ID was cancelled. Nothing was signed."));
        assert_eq!(c.accept_label(), "Ask build-server");
        assert!(c.accept_enabled);
        let rows = c.render(Focus::Accept, false, None).join("\n");
        assert!(rows.contains("Ask build-server"));
        assert!(!rows.contains("[y/N]") && !rows.contains("[Y/n]"));
        assert!(Proof::OwnerKeyFile.wait_line().is_none());
        assert!(Proof::OwnerKeyFile.cancelled_line().is_none());
        assert_eq!(Proof::OwnerKeyFile.label(), "");
        assert_eq!(Proof::Passkey.label(), "your passkey");
        assert_eq!(Proof::OwnerKeyTouchId.wait_line().as_deref(), Some("Touch ID…"));
        // A second credential at hand takes the card on instead of the route.
        let mut c = card_of(&facts(Kind::Proof, true));
        c.not_signed("Touch ID was cancelled. Nothing was signed.".into(), Some("build-server".into()), Some(Proof::OwnerKeyFile));
        assert_eq!(c.accept_label(), "Accept for 1 hour");
        assert!(c.accept_enabled);
        assert!(c.notice.is_some());
    }

    /// The waiting line, its offline second line and every outcome of 2.5.
    #[test]
    fn the_waiting_line_and_every_outcome_are_the_spec_sentences() {
        assert_eq!(waiting_line("build-server"), "Waiting for build-server to accept. Esc to withdraw.");
        assert_eq!(
            offline_line("build-server"),
            "build-server is offline. It sees this request when it is back."
        );
        assert_eq!(asked_line("build-server", VerbTag::Shell), "Asked build-server. The request waits there for 1 hour.");
        assert_eq!(accepted_waiting_line("build-server"), "Accepted, waiting for build-server.");
        assert_eq!(
            allowed_line("1 hour", NOW + 3600, NOW),
            format!("Allowed for 1 hour, until {}.", end_text(NOW + 3600, NOW))
        );
        assert_eq!(duration_words(3600), "1 hour");
        assert_eq!(duration_words(3 * 86400), "3 days");
        assert_eq!(asked_line("jane-phone", VerbTag::Files), "Asked jane-phone. The request waits there for 24 hours.");
        let t = |o: &Outcome| o.text(VerbTag::Shell, "build-server", NOW);
        assert_eq!(
            t(&Outcome::Accepted { holder: "build-server".into(), end: NOW + 3600 }),
            format!("build-server accepted. You can open a shell on build-server until {}.", end_text(NOW + 3600, NOW))
        );
        assert_eq!(
            t(&Outcome::AcceptedShorter {
                holder: "build-server".into(),
                granted: "1 hour".into(),
                asked: "3 days".into(),
                end: NOW + 3600
            }),
            format!(
                "build-server accepted for 1 hour (you asked for 3 days). You can open a shell on build-server until {}.",
                end_text(NOW + 3600, NOW)
            )
        );
        assert_eq!(
            t(&Outcome::Declined { holder: "build-server".into() }),
            "build-server declined. Nothing was granted."
        );
        assert_eq!(t(&Outcome::Withdrawn), "Withdrawn. Nothing was granted.");
        assert_eq!(
            t(&Outcome::Expired { holder: "build-server".into(), ttl: "1 hour" }),
            "build-server didn't answer within 1 hour. Nothing was granted."
        );
        assert_eq!(t(&Outcome::Superseded), "A newer request for this replaced it.");
        assert!(t(&Outcome::AcceptedLockdown {
            holder: "build-server".into(),
            target: "build-server".into(),
            off_cmd: "off".into()
        })
        .contains("To turn it off, run on build-server:  off"));
    }

    /// `{holder}` for every route and ownership row of 2.5.
    #[test]
    fn the_holder_names_who_has_the_request() {
        assert_eq!(holder_name("build-server", false, true, None, "build-server"), "build-server");
        assert_eq!(holder_name("build-server", false, false, Some("jane"), "build-server"), "jane on build-server");
        assert_eq!(holder_name("build-server", false, false, None, "build-server"), "build-server");
        assert_eq!(holder_name("studio", true, true, None, "box"), "studio (your primary device)");
        assert_eq!(holder_name("studio", true, false, Some("jane"), "box"), "jane's primary device");
        assert_eq!(holder_name("studio", true, false, None, "box"), "the owner of box");
    }

    /// The lockdown refusal (2.6).
    #[test]
    fn the_lockdown_refusal_prints_both_lines() {
        let lines = lockdown_lines("build-server", Some("off"));
        assert_eq!(
            lines[0],
            "build-server is in lockdown, so it refuses shells and folders. Only someone at build-server can turn lockdown off, by running there:  off"
        );
        assert_eq!(lines[1], "Sending files still works:  tunlion send <file> --to build-server");
    }

    /// The answer outcomes of 2.4.
    #[test]
    fn the_answer_outcomes_are_the_spec_sentences() {
        assert_eq!(done_accepted("3 days"), "Accepted for 3 days");
        assert_eq!(done_declined(), "Declined");
        assert_eq!(done_elsewhere("accepted", "studio"), "Accepted on studio");
        assert_eq!(done_elsewhere("declined", "studio"), "Declined on studio");
        assert_eq!(done_elsewhere("superseded", "studio"), "Replaced by a newer request");
        assert_eq!(done_elsewhere("withdrawn", "studio"), "Withdrawn");
        assert_eq!(
            result_accepted("jane", VerbTag::Shell, "this computer", NOW + 3 * 86400, NOW),
            format!(
                "Accepted. jane can open a shell on this computer until {}.",
                end_text(NOW + 3 * 86400, NOW)
            )
        );
        assert_eq!(result_declined(), "Declined. Nothing was granted.");
        assert_eq!(result_gone("jane"), "jane's request is no longer waiting. Nothing was granted.");
        assert_eq!(
            result_service_silent(),
            "The background service didn't answer, so nothing was done. Try again."
        );
        assert_eq!(
            result_unconfirmed("jane", true),
            "Couldn't confirm that jane's request was accepted. Check the Requests page."
        );
        assert_eq!(
            answer_elsewhere_line("build-server", "studio"),
            "This device can't answer for build-server now. Answer it on studio, your primary device:  tunlion requests"
        );
        assert_eq!(list_header(2), format!("Waiting on you · {}", ui::paint(Tone::Bold, "2")));
        assert_eq!(NOTHING_WAITING, "Nothing is waiting on you.");
        assert_eq!(NEW_REQUESTS_HERE, "New requests show here and as a notification.");
        assert_eq!(NOTHING_ELSE, "Nothing else is waiting on you.");
        assert_eq!(NOTHING_SIGNED_OR_ASKED, "Nothing was signed or asked.");
    }

    /// The plain list of 3.5, the spec's own two rows.
    #[test]
    fn the_plain_list_is_the_spec_example() {
        let rows = vec![
            PlainRow {
                name: "jane".into(),
                verb: VerbTag::Shell,
                on: "this computer".into(),
                ago: "2m ago".into(),
                wants: Some("3 days".into()),
            },
            PlainRow {
                name: "ana-laptop".into(),
                verb: VerbTag::Folders,
                on: "build-server".into(),
                ago: "9m ago".into(),
                wants: None,
            },
        ];
        let got = plain_rows(&rows);
        assert_eq!(got[0], "  jane          open a shell    on this computer   asked 2m ago    wants 3 days");
        assert_eq!(got[1], "  ana-laptop    open folders    on build-server    asked 9m ago");
        assert_eq!(hidden_line(2), "2 older requests are hidden:  tunlion requests -v");
        assert_eq!(LIST_FOOTER, "Answer them in a terminal:  tunlion requests");
    }

    /// `{ago}` and `{wants}` (2.1).
    #[test]
    fn ago_and_wants_read_as_the_spec_table_says() {
        assert_eq!(ago_text(NOW, NOW - 30), "just now");
        assert_eq!(ago_text(NOW, NOW - 60), "1m ago");
        assert_eq!(ago_text(NOW, NOW - 2 * 3600), "2h ago");
        assert_eq!(ago_text(NOW, NOW - 3 * 86400), "3d ago");
        assert_eq!(wants_phrase(None), None);
        assert_eq!(wants_phrase(Some("3d")).as_deref(), Some("wants 3 days"));
        assert_eq!(wants_phrase(Some("never")).as_deref(), Some("wants no end"));
        assert_eq!(wants_phrase(Some("90s")).as_deref(), Some("wants a length it named"));
        assert_eq!(wants_phrase(Some("45d")).as_deref(), Some("wants 45 days"));
    }

    /// A route maps to exactly one offer, and no offer is a route menu (P2).
    #[test]
    fn the_offer_is_chosen_by_the_route_never_by_the_person() {
        assert_eq!(offer_for("one_touch", Some("studio"), "build-server"), Offer::Card);
        assert_eq!(
            offer_for("target_person", Some("build-server"), "build-server"),
            Offer::Filed { holder: "build-server".into() }
        );
        assert_eq!(
            offer_for("primary", Some("studio (your primary device)"), "build-server"),
            Offer::Filed { holder: "studio (your primary device)".into() }
        );
        assert_eq!(offer_for("refused_lockdown", None, "build-server"), Offer::Lockdown);
    }

    #[test]
    fn the_here_word_is_this_machine() {
        assert!(matches!(here_word(), "this Mac" | "this PC" | "this computer"));
        assert!(here_in_sentence().starts_with(char::is_lowercase));
    }

    /// P5/REQ-CARD: the signed Answer is exactly the card, for every length
    /// the chooser offers, `today` included (contract section 5's
    /// `card_answer` over a held row).
    #[test]
    fn the_signed_answer_equals_the_card() {
        use tunlion_access::requests::{AskerKind, HeldRequest, RequestState, Route};
        let asker: DeviceKey = [7u8; 32];
        let target: DeviceKey = [9u8; 32];
        let row = RequestRow {
            hash: [5u8; 32],
            asker,
            target,
            note: None,
            held: HeldRequest {
                id: "5".repeat(64),
                asker: device_hex(&asker),
                target: device_hex(&target),
                verb: tunlion_access::Verb::Shell,
                at: NOW as i64,
                until: None,
            },
            state: RequestState::Pending,
            expires_at: NOW + 3600,
            asker_kind: AskerKind::Person,
            owner_primary: None,
            route: Route::TargetPerson(device_hex(&target)),
            holder: Some(target),
            holder_is_mine: false,
            target_is_here: true,
            owner_key_here: false,
            mine: false,
            holds_until: None,
            answered_on: None,
        };
        let mut f = facts(Kind::Here, false);
        f.asker = "jane".into();
        f.asker_kind = AskKind::Person;
        f.target = "studio".into();
        f.target_is_here = true;
        f.proof = None;
        let mut c = Card::build(&f, NOW, today_end(NOW));
        for value in ["1h", "today", "7d", "30d"] {
            let i = c.lengths.iter().position(|(v, _)| v == value).unwrap();
            c.picked = i;
            let end = c.end();
            let answer = card_answer(&row, value, NOW, c.today_end);
            let Object::Answer { request: named, scope: Some(scope) } = &answer else {
                panic!("an accepted answer carries a scope");
            };
            assert_eq!(*named, row.hash, "the answer names the request");
            assert_eq!(scope.from, Grantee::Device(asker), "the subject is the card's asker");
            assert_eq!(scope.target, Target::Device(target), "the target is the card's device");
            assert_eq!(scope.verb, GrantVerb::Use(ObjectVerb::Shell), "the verb is the card's capability");
            assert_eq!(scope.until, Some(end));
            let card_end = c.until_line();
            let card_end = card_end.split_once(", until ").map(|(_, e)| e).unwrap_or("");
            assert_eq!(end_text(end, NOW), card_end, "until {value}");
        }
        let Object::Answer { request: named, scope } = withdraw_object(row.hash) else { panic!() };
        assert_eq!(named, row.hash);
        assert!(scope.is_none());
        assert_eq!(hash_hex(&row.hash).len(), 64);
        assert_eq!(device_hex(&asker).len(), 64);
    }

    /// A two-verb ask is one Request per verb with the same signed `at` (one
    /// ask, one TTL), never one object with two verbs.
    #[test]
    fn a_two_verb_ask_is_two_requests_with_one_at() {
        let asker: DeviceKey = [7u8; 32];
        let target: DeviceKey = [9u8; 32];
        let objects = ask_objects(&asker, &target, &[VerbTag::Files, VerbTag::Shell], None, NOW, None);
        assert_eq!(objects.len(), 2);
        let mut ats = Vec::new();
        let mut verbs = Vec::new();
        for o in &objects {
            let Object::Request { grant, at, .. } = o else { panic!("an ask files Requests") };
            ats.push(*at);
            verbs.push(grant.verb.clone());
        }
        assert_eq!(ats, [NOW, NOW], "the same signed at groups them as one ask");
        assert_eq!(
            verbs,
            [GrantVerb::Use(ObjectVerb::Files), GrantVerb::Use(ObjectVerb::Shell)]
        );
        // The machine prefix is on BOTH requests (M2's TTL rule reads it).
        for o in &objects {
            let Object::Request { note, .. } = o else { panic!() };
            assert_eq!(note.as_deref(), Some("ask:files,shell"), "{note:?}");
        }
        // The same ask with a human note: one space, then the asker's words.
        let with = ask_objects(&asker, &target, &[VerbTag::Files, VerbTag::Shell], None, NOW, Some("check the logs".into()));
        for o in &with {
            let Object::Request { note, .. } = o else { panic!() };
            assert_eq!(note.as_deref(), Some("ask:files,shell check the logs"));
        }
        // One verb carries the human note alone, never a prefix.
        let one = ask_objects(&asker, &target, &[VerbTag::Shell], None, NOW, Some("check the logs".into()));
        let Object::Request { note, .. } = &one[0] else { panic!() };
        assert_eq!(note.as_deref(), Some("check the logs"));
        let bare = ask_objects(&asker, &target, &[VerbTag::Shell], None, NOW, None);
        let Object::Request { note, .. } = &bare[0] else { panic!() };
        assert!(note.is_none());
    }

    /// The user-facing note: the machine prefix stripped, the asker's words
    /// kept, and a malformed prefix treated as no prefix (never an error).
    #[test]
    fn the_machine_note_prefix_is_stripped_for_people() {
        assert_eq!(human_note(Some("ask:files,shell")).as_deref(), None);
        assert_eq!(
            human_note(Some("ask:files,shell check the logs")).as_deref(),
            Some("check the logs")
        );
        assert_eq!(human_note(Some("check the logs")).as_deref(), Some("check the logs"));
        assert_eq!(human_note(None), None);
        // Malformed: no strip, the note survives as written.
        for bad in ["ask:", "ask:shells", "ask:shell,", "ASK:files,shell x"] {
            assert_eq!(human_note(Some(bad)).as_deref(), Some(bad), "{bad}");
        }
        assert_eq!(human_note(Some("ask:shell")).as_deref(), None);
        assert_eq!(human_note(Some("ask:shell do it")).as_deref(), Some("do it"));
    }

    /// `--for today` keeps its token: the card shows "wants today", offers the
    /// usual four and preselects today, and an end at the ask's local midnight
    /// reads back as today rather than a rebuilt "8h" (the review's case).
    #[test]
    fn today_keeps_its_token_on_the_card_and_the_row() {
        let at = 1_800_000_000u64; // 08:00 UTC
        let midnight = today_end(at);
        assert_eq!(asked_token(Some(midnight as i64), at as i64).as_deref(), Some("today"));
        // A duration that happens to end at midnight reads as today (the same
        // signed end); the exact token for other ends is the wire word.
        for (secs, word) in [(3 * 86400u64, "3d"), (8 * 3600, "8h")] {
            let until = at + secs;
            let want = if until == today_end(at) { "today" } else { word };
            assert_eq!(asked_token(Some(until as i64), at as i64).as_deref(), Some(want), "{word}");
        }
        assert_eq!(asked_token(None, at as i64).as_deref(), Some("never"));
        assert_eq!(wants_phrase(Some("today")).as_deref(), Some("wants today"));
        let mut f = facts(Kind::Here, false);
        f.proof = None;
        f.wants = Some("today".into());
        f.made = at;
        let c = Card::build(&f, at, midnight);
        let values: Vec<String> = c.lengths.iter().map(|(v, _)| v.clone()).collect();
        assert_eq!(values, ["1h", "today", "7d", "30d"], "the card still offers the usual four");
        assert_eq!(c.picked, 1, "the asked today is preselected");
        assert_eq!(c.accept_label(), "Accept for today");
        assert_eq!(c.until_line(), "For today, until midnight");
        assert_eq!(c.sub, format!("on build-server · your device · asked just now · wants today"));
        // `--for today` is the ask's end at the next local midnight, not hours.
        assert!(api::accept_window(Some("today")).as_deref() == Some("today"));
        assert_eq!(default_pick(Some("today")), "today");
    }

    /// An answer takes one of the card's lengths: the 1h ask offers today and
    /// the usual lengths, never 14 days, and a 14d ask offers 14 days first.
    #[test]
    fn an_answer_takes_only_a_length_the_card_offered() {
        let day = today_end(NOW);
        assert_eq!(offered_end(Some("1h"), "1h", NOW, day), Some(NOW + 3600));
        assert_eq!(offered_end(Some("1h"), "today", NOW, day), Some(day));
        assert_eq!(offered_end(Some("1h"), "30d", NOW, day), Some(NOW + 30 * 86400));
        assert_eq!(offered_end(Some("1h"), "14d", NOW, day), None, "14 days is not on a 1h card");
        assert_eq!(offered_end(Some("1h"), "2h", NOW, day), None);
        assert_eq!(offered_end(Some("14d"), "14d", NOW, day), Some(NOW + 14 * 86400));
        assert_eq!(offered_end(Some("45d"), "45d", NOW, day), Some(NOW + 45 * 86400));
        assert_eq!(offered_end(Some("45d"), "1h", NOW, day), Some(NOW + 3600));
        assert_eq!(offered_end(Some("1h"), "until fri 18:00", NOW, day), None);
    }

    /// The withdraw is the asker's own Answer with no scope, the card's done
    /// line is `Withdrawn`, and the asker reads 2.5's sentence.
    #[test]
    fn the_withdraw_is_the_askers_own_answer_and_reads_withdrawn() {
        let request = [6u8; 32];
        let Object::Answer { request: named, scope } = withdraw_object(request) else { panic!() };
        assert_eq!(named, request, "it names exactly the request Esc was waiting on");
        assert!(scope.is_none(), "a withdraw carries no scope");
        assert_eq!(
            Outcome::Withdrawn.text(VerbTag::Shell, "build-server", NOW),
            "Withdrawn. Nothing was granted."
        );
        assert_eq!(done_elsewhere("withdrawn", "build-server"), "Withdrawn");
        // Esc on the waiting line is Back, which the waiting loop signs as the
        // withdraw above (WaitEnd::Escaped).
        assert_eq!(key_of(KeyCode::Esc, KeyModifiers::NONE), Key::Back);
        assert_eq!(nav(Key::Back, Focus::Accept, true, false), Nav::Cancel);
    }

    /// P6: the offer names devices, never ids.
    #[test]
    fn no_offer_prints_a_key_or_an_id() {
        let all = [
            card_of(&facts(Kind::Here, false)).render(Focus::Accept, false, None).join("\n"),
            card_of(&facts(Kind::Proof, true)).render(Focus::Decline, false, None).join("\n"),
            waiting_line("build-server"),
            asked_line("build-server", VerbTag::Shell),
            lockdown_lines("build-server", Some("off")).join("\n"),
            plain_rows(&[PlainRow {
                name: "jane".into(),
                verb: VerbTag::Shell,
                on: "this computer".into(),
                ago: "2m ago".into(),
                wants: None,
            }])
            .join("\n"),
        ];
        for s in all {
            for w in s.split(|c: char| !c.is_ascii_alphanumeric()) {
                assert!(
                    !(w.len() >= 16 && w.chars().all(|c| c.is_ascii_hexdigit())),
                    "hex id in default output: {s}"
                );
            }
        }
    }
}
