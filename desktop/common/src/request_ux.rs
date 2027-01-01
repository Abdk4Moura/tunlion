//! The requests card's words, in one place: the exact strings of the
//! requests UX spec (/root/Projects/briefs/requests-ux-spec.md, section 2 to
//! 5), used by the window, the popover, the tray's notifications and the
//! answer path. One function (or constant) per string, so the golden test
//! below reads the same table a reviewer reads.
//!
//! Rules the spec cites are in the ergonomics standard: W1 to W8 (glossary,
//! sentence case, no jargon, no em dash, buttons are verb phrases, local
//! times, the asker's words in straight quotes), P1 to P6 and R5 (lengths
//! only from `length`). Nothing here invents a word: a string that is not in
//! the spec is a question for the designer.
//!
//! Pure, but for the local clock in [`end_word`], [`ago`] and [`window`].

use crate::api_types::{dur_words, valid_duration, valid_length};
use crate::length::window_secs;

/// Who asks, as the card's sub line says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    YourDevice,
    Person,
    Guest,
}

impl Kind {
    /// The wire word: `your_device`, `person`, `guest`.
    pub fn of(kind: &str) -> Kind {
        match kind {
            "your_device" => Kind::YourDevice,
            "guest" => Kind::Guest,
            _ => Kind::Person,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Kind::YourDevice => "your device",
            Kind::Person => "person",
            Kind::Guest => "guest",
        }
    }
}

/// What is asked: the grant's verb, in the card's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Shell { as_root: bool },
    Folders,
    Files,
    /// The use of the target's network: a subnet it reaches (`route`), or
    /// the target as exit node (`exit`: all internet traffic). Only the
    /// owner approves one, never the target's own key; an exit only with a
    /// passkey, Touch ID or the phrase (REQ-ROUTER, REQ-EXIT).
    Route { exit: bool },
    /// A capability the cards do not know (a newer one, or a malformed
    /// row). It is never named as a shell: it says "connect to a service".
    Service,
}

impl Verb {
    /// From the wire word (`shell`, `folders`, `files`) or the CLI's
    /// capability (`shell`, `mount`, `transfer`). `None` for anything else
    /// (a route, a service).
    pub fn of(capability: &str) -> Option<Verb> {
        match capability {
            "shell" => Some(Verb::Shell { as_root: false }),
            "folders" | "mount" => Some(Verb::Folders),
            "files" | "transfer" => Some(Verb::Files),
            "route" => Some(Verb::Route { exit: false }),
            "exit" => Some(Verb::Route { exit: true }),
            _ => None,
        }
    }

    /// The CLI's capability word (`shell`, `mount`, `transfer`), for the
    /// answer's `--allow`. Empty for [`Verb::Service`]: it is a display
    /// word, never an answer.
    pub fn capability(self) -> &'static str {
        match self {
            Verb::Shell { .. } => "shell",
            Verb::Folders => "mount",
            Verb::Files => "transfer",
            Verb::Route { exit: false } => "route",
            Verb::Route { exit: true } => "exit",
            Verb::Service => "",
        }
    }

    /// The wire word (`shell`, `folders`, `files`, `route`, `exit`).
    pub fn wire(self) -> &'static str {
        match self {
            Verb::Shell { .. } => "shell",
            Verb::Folders => "folders",
            Verb::Files => "files",
            Verb::Route { exit: false } => "route",
            Verb::Route { exit: true } => "exit",
            Verb::Service => "",
        }
    }

    /// A display verb for any capability: a known one, else [`Verb::Service`]
    /// (never a shell the ask did not name).
    pub fn any_of(capability: &str) -> Verb {
        Verb::of(capability).unwrap_or(Verb::Service)
    }

    /// `open a shell`, `open a shell as root`, `open folders`, `send files`,
    /// `connect to a service`.
    pub fn words(self) -> String {
        match self {
            Verb::Shell { as_root: false } => "open a shell".into(),
            Verb::Shell { as_root: true } => "open a shell as root".into(),
            Verb::Folders => "open folders".into(),
            Verb::Files => "send files".into(),
            Verb::Route { exit: false } => "use a network".into(),
            Verb::Route { exit: true } => "use an exit node".into(),
            Verb::Service => "connect to a service".into(),
        }
    }

    /// `a shell`, `a root shell`, `folders`, `files`, `a service`.
    pub fn what(self) -> String {
        match self {
            Verb::Shell { as_root: false } => "a shell".into(),
            Verb::Shell { as_root: true } => "a root shell".into(),
            Verb::Folders => "folders".into(),
            Verb::Files => "files".into(),
            Verb::Route { exit: false } => "a network".into(),
            Verb::Route { exit: true } => "an exit node".into(),
            Verb::Service => "a service".into(),
        }
    }

    /// A shell ask's TTL, else a day: `1 hour`, `24 hours`.
    pub fn ttl(self) -> &'static str {
        match self {
            Verb::Shell { .. } => "1 hour",
            _ => "24 hours",
        }
    }

    /// A shell can change anything on the target: the inline warning is
    /// due (a root shell always; a person's or guest's shell, not one of
    /// your own devices').
    pub fn needs_root_warning(self) -> bool {
        matches!(self, Verb::Shell { as_root: true })
    }
}

/// Where the card is, from the routing (`requests::Route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// This device (or its owner) signs at once: the asker's own card.
    OneTouch,
    /// The target's own person answers.
    TargetPerson,
    /// The target owner's primary answers.
    Primary,
    /// Lockdown: no card, no request.
    Refused,
}

// ---------------------------------------------------------------------------
// Untrusted text.

/// Longest text from an ask, a note or a signed request a card or a
/// notification shows.
pub const MAX_SHOWN: usize = 120;

/// Text from a signed request, an ask or a note, made safe to draw: control
/// characters (so no newline, tab or terminal escape), bidirectional
/// controls and zero-width characters are dropped, and the length is capped
/// (with `...`). The CLI's access screens apply the same rule to their
/// output (`cli/src/access_target.rs`'s `shown`); the desktop applies it
/// again before drawing, so a name or note cannot draw another line,
/// reorder the text around it, or hide what it says, whatever wrote the
/// store. Pure.
pub fn shown(s: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{00ad}' // soft hyphen
                    | '\u{061c}' // Arabic letter mark
                    | '\u{180e}' // Mongolian vowel separator
                    | '\u{200b}'..='\u{200f}' // zero-width space/joiners, LRM/RLM
                    | '\u{202a}'..='\u{202e}' // bidi embeddings/overrides
                    | '\u{2060}'..='\u{2069}' // word joiner, invisible operators, bidi isolates
                    | '\u{feff}' // zero-width no-break space
            )
    };
    let mut out = String::new();
    let mut kept = 0usize;
    for c in s.chars().filter(|c| !hidden(*c)) {
        kept += 1;
        if kept <= MAX_SHOWN {
            out.push(c);
        }
    }
    if kept > MAX_SHOWN {
        out.push_str("...");
    }
    out
}

// ---------------------------------------------------------------------------
// The card's lines (spec 2.3, order: title, sub, until, note, context,
// holds, lockdown, warn, buttons).

/// `{asker} asks to {verb}`.
pub fn title(asker: &str, verb: Verb) -> String {
    format!("{} asks to {}", shown(asker), verb.words())
}

/// A signed request's title: [`title`], or for the use of a network, which
/// network through which device: `phone asks to use studio's network
/// 192.168.1.0/24`, `phone asks to use studio as exit node`. The words are
/// `request_words::ask_words`, the one copy every surface uses.
pub fn signed_title(asker: &str, verb: Verb, target: &str, network: Option<&str>) -> String {
    use crate::request_words::{ask_words, Ask};
    let network = network.map(shown);
    match verb {
        Verb::Route { exit: true } => ask_words(&shown(asker), &shown(target), Ask::Exit),
        Verb::Route { exit: false } => ask_words(&shown(asker), &shown(target), Ask::Network(network.as_deref().unwrap_or_default())).trim_end().to_string(),
        _ => title(asker, verb),
    }
}

/// `on {on} · {kind_word} · asked {ago}` then ` · {wants}` when present.
pub fn sub(on: &str, kind: Kind, ago: &str, wants: Option<&str>) -> String {
    let mut s = format!("on {} · {} · asked {ago}", shown(on), kind.word());
    let w = wants_phrase(wants);
    if !w.is_empty() {
        s.push_str(" · ");
        s.push_str(&w);
    }
    s
}

/// The asker's own one-touch card: `on {target} · your device · just now`
/// (no "asked": the refusal filed it a moment ago), plus wants when the ask
/// named one.
pub fn sub_one_touch(on: &str, wants: Option<&str>) -> String {
    let mut s = format!("on {} · your device · just now", shown(on));
    let w = wants_phrase(wants);
    if !w.is_empty() {
        s.push_str(" · ");
        s.push_str(&w);
    }
    s
}

/// The target in a sentence: `this Mac` when the target is here, else its
/// name.
pub fn on(target: &str, target_is_here: bool, here: &str) -> String {
    if target_is_here { here.to_lowercase_first() } else { shown(target) }
}

/// `wants 3 days`, `wants no end`, `wants a length it named`; empty when the
/// ask named none.
pub fn wants_phrase(wants: Option<&str>) -> String {
    match wants {
        Some("never") => "wants no end".into(),
        Some(w) if valid_duration(w) => format!("wants {}", dur_words(w)),
        Some(_) => "wants a length it named".into(),
        None => String::new(),
    }
}

/// The picked length's label, as the card says it: lower case, without the
/// list's ` (asked)`.
pub fn len_word(label: &str) -> String {
    let l = label.strip_suffix(" (asked)").unwrap_or(label);
    l.to_lowercase_first()
}

/// `For {len}, until {end}` (`For today, until midnight`).
pub fn until_line(len: &str, end: &str) -> String {
    format!("For {}, until {end}", len_word(len))
}

/// `"{note}"`: the asker's words as theirs, on their own line (W8).
pub fn note_line(note: &str) -> String {
    // Straight quotes around the asker's words; a quote inside them is
    // doubled so the note cannot end early and write outside its line.
    format!("\"{}\"", shown(note).replace('"', "\"\""))
}

/// kind 2 only: why it came to you.
pub fn context_line(route: Route, target: &str, target_headless: bool) -> String {
    match route {
        Route::Primary if target_headless => format!("Nobody answers on {}, so it came to you.", shown(target)),
        // The owner's override, and a primary card whose target does have a
        // person: the target can answer it, and so can the owner.
        Route::Primary | Route::TargetPerson => format!("{} can answer this itself, or you confirm as the owner.", shown(target)),
        _ => String::new(),
    }
}

/// kind 2, the use of a network: why the router does not answer it.
pub const ROUTE_CONTEXT: &str = "Only you, as the owner, approve the use of a device's network.";

/// `{asker} already has this until {holds_end}. Accepting moves the end.`
pub fn holds_line(asker: &str, holds_end: &str) -> String {
    format!("{} already has this until {holds_end}. Accepting moves the end.", shown(asker))
}

/// The one inline warning, or none.
pub fn warn(verb: Verb, asker: &str, on: &str, kind: Kind) -> String {
    match verb {
        Verb::Shell { as_root: true } => format!("This shell runs as root: {} can change anything on {}.", shown(asker), shown(on)),
        Verb::Shell { as_root: false } if kind != Kind::YourDevice => format!("A shell lets {} do anything you can on {}.", shown(asker), shown(on)),
        Verb::Route { exit: true } => format!("{}.", crate::request_words::exit_warning(&shown(asker), &shown(on)).to_uppercase_first()),
        _ => String::new(),
    }
}

/// `{on} is in lockdown. If you accept, it counts once lockdown is off.`
/// (first letter capitalised: `on` is `this Mac` in a sentence).
pub fn lockdown_line(on: &str) -> String {
    format!("{} is in lockdown. If you accept, it counts once lockdown is off.", shown(on).to_uppercase_first())
}

/// `Decline`; `Cancel` on the asker's own one-touch card.
pub fn decline_label(route: Route) -> &'static str {
    if route == Route::OneTouch { "Cancel" } else { "Decline" }
}

/// kind 0 (and kind 2 with a file owner key): `Accept for {len}`; kind 2
/// otherwise: `Confirm with {proof}`.
pub fn accept_label(kind: i32, proof_is_file: bool, len: &str, proof: &str) -> String {
    if kind == 2 && !proof_is_file {
        format!("Confirm with {proof}")
    } else {
        format!("Accept for {}", len_word(len))
    }
}

/// `{proof}…`.
pub fn proof_wait(proof: &str) -> String {
    format!("{proof}…")
}

/// `{proof} was cancelled. Nothing was signed.`
pub fn proof_cancelled(proof: &str) -> String {
    format!("{proof} was cancelled. Nothing was signed.")
}

/// `{proof} didn't sign. Nothing was signed.`
pub fn proof_failed(proof: &str) -> String {
    format!("{proof} didn't sign. Nothing was signed.")
}

/// `Touch ID isn't available right now.`, `Windows Hello isn't available
/// right now.`, `Your passkey isn't connected.`
pub fn proof_unavailable(word: &str) -> &'static str {
    match word {
        "Touch ID" => "Touch ID isn't available right now.",
        "Windows Hello" => "Windows Hello isn't available right now.",
        _ => "Your passkey isn't connected.",
    }
}

/// The fail-closed line when the card cannot name the proof at hand (an
/// unknown `proofs` value, or none where one is needed): nothing can be
/// confirmed here, and the button stays off.
pub const PROOF_UNKNOWN: &str = "This device can't confirm this request right now.";

/// The fail-closed line for a capability this build does not know how to
/// answer: the card says so and its button stays off.
pub const CANNOT_ANSWER: &str = "This version can't answer this request.";

// ---------------------------------------------------------------------------
// Outcomes (spec 2.4).

/// The `done` line on the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    /// Accepted here, with the length picked.
    Accepted { len: String },
    Declined,
    AcceptedOn { device: String },
    DeclinedOn { device: String },
    Withdrawn,
    Expired,
    Superseded,
    Gone,
}

impl Done {
    pub fn line(&self) -> String {
        match self {
            Done::Accepted { len } => format!("Accepted for {}", len_word(len)),
            Done::Declined => "Declined".into(),
            Done::AcceptedOn { device } => format!("Accepted on {}", shown(device)),
            Done::DeclinedOn { device } => format!("Declined on {}", shown(device)),
            Done::Withdrawn => "Withdrawn".into(),
            Done::Expired => "Expired".into(),
            Done::Superseded => "Replaced by a newer request".into(),
            Done::Gone => "No longer waiting".into(),
        }
    }

    /// A done row keeps a dot before an accepted outcome only.
    pub fn dotted(&self) -> bool {
        matches!(self, Done::Accepted { .. } | Done::AcceptedOn { .. })
    }
}

/// `Accepted. {asker} can {verb} on {on} until {end_granted}.`
pub fn accepted_result(asker: &str, verb: Verb, on: &str, end_granted: &str) -> String {
    format!("Accepted. {} can {} on {} until {end_granted}.", shown(asker), verb.words(), shown(on))
}

/// `Declined. Nothing was granted.`
pub const DECLINED_RESULT: &str = "Declined. Nothing was granted.";

/// `{asker}'s request is no longer waiting. Nothing was granted.`
pub fn gone_result(asker: &str) -> String {
    format!("{}'s request is no longer waiting. Nothing was granted.", shown(asker))
}

/// The background service did not answer a read.
pub const SERVICE_RESULT: &str = "The background service didn't answer, so nothing was done. Try again.";

/// The read the page shows failed.
pub const SERVICE_READ_RESULT: &str = "The background service didn't answer, so nothing was shown. Try again.";

/// `Couldn't confirm that {asker}'s request was {accepted|declined}. Check
/// the Requests page.`
pub fn unconfirmed_result(asker: &str, accepted: bool) -> String {
    format!("Couldn't confirm that {}'s request was {}. Check the Requests page.", shown(asker), if accepted { "accepted" } else { "declined" })
}

/// [`unconfirmed_result`] when no answer came, with why.
pub fn unconfirmed_because(asker: &str, accepted: bool, why: crate::NoAnswer) -> String {
    format!(
        "Couldn't confirm that {}'s request was {}: {}. Check the Requests page.",
        shown(asker),
        if accepted { "accepted" } else { "declined" },
        why.sentence()
    )
}

// ---------------------------------------------------------------------------
// The asker's waiting line (spec 2.5).

/// `{holder}`, from the route and who owns it.
pub fn holder(route: Route, target: &str, primary: &str, holder_is_mine: bool, holder_owner_name: Option<&str>) -> String {
    match route {
        Route::Primary if holder_is_mine => format!("{} (your primary device)", shown(primary)),
        Route::Primary => match holder_owner_name {
            Some(n) => format!("{}'s primary device", shown(n)),
            None => format!("the owner of {}", shown(target)),
        },
        _ if holder_is_mine => shown(target),
        _ => match holder_owner_name {
            Some(n) => format!("{} on {}", shown(n), shown(target)),
            None => shown(target),
        },
    }
}

/// `Waiting for {holder} to accept.`
pub fn waiting_line(holder: &str) -> String {
    format!("Waiting for {} to accept.", shown(holder))
}

/// The CLI's live line adds the key (C14):
/// `Waiting for {holder} to accept. Esc to withdraw.`
pub fn waiting_line_cli(holder: &str) -> String {
    format!("{} Esc to withdraw.", waiting_line(holder))
}

/// `{holder_device} is offline. It sees this request when it is back.`
pub fn holder_offline(holder_device: &str) -> String {
    format!("{} is offline. It sees this request when it is back.", shown(holder_device))
}

/// `{holder} accepted. You can {verb} on {target} until {end_granted}.`
pub fn accepted_asker(holder: &str, verb: Verb, target: &str, end_granted: &str) -> String {
    format!("{} accepted. You can {} on {} until {end_granted}.", shown(holder), verb.words(), shown(target))
}

/// `{holder} accepted for {len_granted} (you asked for {dur}). You can
/// {verb} on {target} until {end_granted}.`
pub fn accepted_shorter(holder: &str, len_granted: &str, dur: &str, verb: Verb, target: &str, end_granted: &str) -> String {
    format!("{} accepted for {len_granted} (you asked for {dur}). You can {} on {} until {end_granted}.", shown(holder), verb.words(), shown(target))
}

/// `{holder} accepted, but {target} is in lockdown, so it refuses this
/// until lockdown is off there. To turn it off, run on {target}:  {cmd}`
pub fn accepted_lockdown(holder: &str, target: &str, cmd: &str) -> String {
    format!("{} accepted, but {} is in lockdown, so it refuses this until lockdown is off there. To turn it off, run on {}:  {cmd}", shown(holder), shown(target), shown(target))
}

/// `{holder} declined. Nothing was granted.`
pub fn declined_asker(holder: &str) -> String {
    format!("{} declined. Nothing was granted.", shown(holder))
}

/// `Withdrawn. Nothing was granted.`
pub const WITHDRAWN_RESULT: &str = "Withdrawn. Nothing was granted.";

/// `{holder} didn't answer within {ttl}. Nothing was granted.`
pub fn expired_asker(holder: &str, ttl: &str) -> String {
    format!("{} didn't answer within {ttl}. Nothing was granted.", shown(holder))
}

/// `A newer request for this replaced it.`
pub const SUPERSEDED_RESULT: &str = "A newer request for this replaced it.";

// ---------------------------------------------------------------------------
// Refusals and page states.

/// The lockdown refusal's first line (spec 2.6). Ships with W6, the
/// lockdown-off command.
pub fn lockdown_refusal(target: &str, cmd: &str) -> String {
    format!("{} is in lockdown, so it refuses shells and folders. Only someone at {} can turn lockdown off, by running there:  {cmd}", shown(target), shown(target))
}

/// `Sending files still works:  tunlion send <file> --to {target}`
pub fn lockdown_files(target: &str) -> String {
    format!("Sending files still works:  tunlion send <file> --to {}", shown(target))
}

/// The device page's refused line: `You can't {verb} on {target} yet.`
pub fn cant_yet(verb: Verb, target: &str) -> String {
    format!("You can't {} on {} yet.", verb.words(), shown(target))
}

pub const NOTHING_WAITING: &str = "Nothing is waiting on you.";
pub const NOTHING_WAITING_SUB: &str = "New requests show here and as a notification.";
pub const ACCEPT: &str = "Accept";
pub const WITHDRAW: &str = "Withdraw";
pub const ASK_AGAIN: &str = "Ask again";
pub const TRY_AGAIN: &str = "Try again";

/// `Lengths`, the length list's name.
pub const LENGTHS: &str = "Lengths";

// Screen-reader labels (spec 4.5).

/// `Details for {asker}'s request, in the window`
pub fn details_spoken(asker: &str) -> String {
    format!("Details for {}'s request, in the window", shown(asker))
}

/// `Decline {asker}'s request to {verb}`
pub fn decline_spoken(asker: &str, verb: Verb) -> String {
    format!("Decline {}'s request to {}", shown(asker), verb.words())
}

/// `Cancel, nothing is signed`
pub const CANCEL_SPOKEN: &str = "Cancel, nothing is signed";

/// `Accept: {asker} gets {what} on {on} for {len}, until {end}`
pub fn accept_spoken(kind: i32, proof: &str, asker: &str, verb: Verb, on: &str, len: &str, end: &str) -> String {
    let words = format!("{} gets {} on {} for {}, until {end}", shown(asker), verb.what(), shown(on), len_word(len));
    if kind == 2 { format!("Confirm with {proof}: {words}") } else { format!("Accept: {words}") }
}

/// `Confirm with {proof}, not available now: {why}`
pub fn accept_unavailable_spoken(proof: &str, why: &str) -> String {
    format!("Confirm with {proof}, not available now: {why}")
}

/// `Change how long {asker} gets {what}, now {len}`
pub fn change_spoken(asker: &str, verb: Verb, len: &str) -> String {
    format!("Change how long {} gets {}, now {}", shown(asker), verb.what(), len_word(len))
}

/// `{proof}…, waiting`
pub fn proof_wait_spoken(proof: &str) -> String {
    format!("{proof}…, waiting")
}

/// `Cancel {proof}, nothing is signed`
pub fn cancel_proof_spoken(proof: &str) -> String {
    format!("Cancel {proof}, nothing is signed")
}

/// The card's label, read as one sentence (commas for the visible `·`):
/// `{asker} asks to {verb} on {on}, {kind_word}, asked {ago}[, {wants}],
/// for {len}, until {end}[, from the notification]`. The kind word is left
/// out when the surface cannot name the asker, never guessed.
pub fn card_spoken(asker: &str, verb: Verb, on: &str, kind: Option<Kind>, ago: &str, wants: Option<&str>, len: &str, end: &str, focused: bool) -> String {
    let mut s = format!("{} asks to {} on {}", shown(asker), verb.words(), shown(on));
    if let Some(k) = kind {
        s.push_str(&format!(", {}", k.word()));
    }
    s.push_str(&format!(", asked {ago}"));
    let w = wants_phrase(wants);
    if !w.is_empty() {
        s.push_str(", ");
        s.push_str(&w);
    }
    s.push_str(&format!(", for {}, until {end}", len_word(len)));
    if focused {
        s.push_str(", from the notification");
    }
    s
}

// ---------------------------------------------------------------------------
// Times (W7) and relative words.

/// The end a picked length grants from `now`: `today` is the next local
/// midnight; anything else is `now` plus its length.
pub fn pick_end(pick: &str, now: u64) -> Option<u64> {
    if pick == "today" {
        return Some(now + crate::length::today_minutes(now) * 60);
    }
    window_secs(pick).map(|s| now + s)
}

/// Is `pick` a length a card may grant? (No "no end", never.)
pub fn pick_ok(pick: &str) -> bool {
    pick == "today" || (valid_length(pick) && window_secs(pick).is_some())
}

/// `15:35` today; `Thu 10 Dec 15:35` another day; the year added when it is
/// not this one; `midnight` for the next local midnight. Local, 24-hour,
/// no zone suffix.
pub fn end_word(t: u64, now: u64) -> String {
    use chrono::{Datelike, TimeZone};
    let (Some(at), Some(n)) = (chrono::Local.timestamp_opt(t as i64, 0).single(), chrono::Local.timestamp_opt(now as i64, 0).single()) else {
        return String::new();
    };
    if at.time() == chrono::NaiveTime::MIN {
        let days = (at.date_naive() - n.date_naive()).num_days();
        if days == 0 || days == 1 {
            return "midnight".into();
        }
    }
    if at.date_naive() == n.date_naive() {
        return at.format("%H:%M").to_string();
    }
    if at.year() == n.year() {
        return at.format("%a %-d %b %H:%M").to_string();
    }
    at.format("%a %-d %b %Y %H:%M").to_string()
}

/// `just now`, `2m ago`, `3h ago`, `2d ago`.
pub fn ago(secs: u64) -> String {
    match secs {
        0..60 => "just now".into(),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86_400 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// A small trait for the two capitalisation rules the sentences need.
pub trait CaseFirst {
    fn to_lowercase_first(&self) -> String;
    fn to_uppercase_first(&self) -> String;
}

impl CaseFirst for str {
    fn to_lowercase_first(&self) -> String {
        let mut c = self.chars();
        c.next().map(|f| f.to_lowercase().chain(c).collect()).unwrap_or_default()
    }
    fn to_uppercase_first(&self) -> String {
        let mut c = self.chars();
        c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request to use a device's network reads as the CLI's list line:
    /// which network through which device, or which device as exit node,
    /// and an exit carries the one warning.
    #[test]
    fn a_route_card_names_the_network_or_the_exit() {
        let (route, exit) = (Verb::Route { exit: false }, Verb::Route { exit: true });
        assert_eq!(Verb::of("route"), Some(route));
        assert_eq!(Verb::of("exit"), Some(exit));
        assert_eq!((route.capability(), exit.wire()), ("route", "exit"));
        assert_eq!(signed_title("phone", route, "studio", Some("192.168.1.0/24")), "phone asks to use studio's network 192.168.1.0/24");
        assert_eq!(signed_title("phone", exit, "studio", Some("0.0.0.0/0")), "phone asks to use studio as exit node");
        assert_eq!(signed_title("phone", Verb::Files, "studio", None), title("phone", Verb::Files));
        assert_eq!(
            warn(exit, "phone", "studio", Kind::YourDevice),
            "All of phone's internet traffic would go out through studio; approving needs a passkey, Touch ID or the recovery phrase."
        );
        assert_eq!(warn(route, "phone", "studio", Kind::YourDevice), "");
        assert_eq!(route.ttl(), "24 hours");
    }

    #[test]
    fn the_card_lines_are_the_specs_words() {
        let shell = Verb::Shell { as_root: false };
        assert_eq!(title("ana-laptop", shell), "ana-laptop asks to open a shell");
        assert_eq!(sub("build-server", Kind::YourDevice, "2m ago", None), "on build-server · your device · asked 2m ago");
        assert_eq!(sub("this computer", Kind::Person, "9m ago", Some("3d")), "on this computer · person · asked 9m ago · wants 3 days");
        assert_eq!(sub_one_touch("build-server", None), "on build-server · your device · just now", "the asker's one-touch card");
        assert_eq!(sub_one_touch("build-server", Some("1h")), "on build-server · your device · just now · wants 1 hour");
        assert_eq!(until_line("1 hour", "15:35"), "For 1 hour, until 15:35");
        assert_eq!(until_line("Today", "midnight"), "For today, until midnight");
        assert_eq!(until_line("3 days (asked)", "Fri 11 Dec 14:35"), "For 3 days, until Fri 11 Dec 14:35");
        assert_eq!(note_line("Need to check the deploy logs."), "\"Need to check the deploy logs.\"");
        assert_eq!(context_line(Route::Primary, "build-server", true), "Nobody answers on build-server, so it came to you.");
        assert_eq!(context_line(Route::Primary, "build-server", false), "build-server can answer this itself, or you confirm as the owner.");
        assert_eq!(context_line(Route::TargetPerson, "studio", false), "studio can answer this itself, or you confirm as the owner.", "the owner's override");
        assert_eq!(context_line(Route::OneTouch, "build-server", false), "");
        assert_eq!(holds_line("jane", "18:00"), "jane already has this until 18:00. Accepting moves the end.");
        assert_eq!(warn(shell, "jane", "this computer", Kind::Person), "A shell lets jane do anything you can on this computer.");
        assert_eq!(warn(shell, "jane", "this computer", Kind::YourDevice), "", "one of your own devices: no warning");
        assert_eq!(warn(Verb::Shell { as_root: true }, "jane", "this computer", Kind::Person), "This shell runs as root: jane can change anything on this computer.");
        assert_eq!(warn(Verb::Folders, "jane", "this computer", Kind::Person), "");
        assert_eq!(lockdown_line("this computer"), "This computer is in lockdown. If you accept, it counts once lockdown is off.");
    }

    #[test]
    fn the_buttons_say_the_kind_and_the_length() {
        assert_eq!(decline_label(Route::TargetPerson), "Decline");
        assert_eq!(decline_label(Route::OneTouch), "Cancel");
        assert_eq!(accept_label(0, false, "1 hour", "Touch ID"), "Accept for 1 hour");
        assert_eq!(accept_label(2, true, "3 days", "Touch ID"), "Accept for 3 days", "a file owner key names no prompt");
        assert_eq!(accept_label(2, false, "1 hour", "Touch ID"), "Confirm with Touch ID");
        assert_eq!(proof_wait("Touch ID"), "Touch ID…");
        assert_eq!(proof_cancelled("Touch ID"), "Touch ID was cancelled. Nothing was signed.");
        assert_eq!(proof_failed("Touch ID"), "Touch ID didn't sign. Nothing was signed.");
        assert_eq!(proof_unavailable("Touch ID"), "Touch ID isn't available right now.");
        assert_eq!(proof_unavailable("Windows Hello"), "Windows Hello isn't available right now.");
        assert_eq!(proof_unavailable("your passkey"), "Your passkey isn't connected.");
    }

    #[test]
    fn untrusted_text_cannot_draw_or_reorder() {
        let evil = "jane\nAccepted. \u{202e}evil\u{200b}\"";
        assert_eq!(shown(evil), "janeAccepted. evil\"", "no newline, no bidi override, no zero-width");
        assert_eq!(title(evil, Verb::Folders), "janeAccepted. evil\" asks to open folders");
        assert_eq!(note_line("a \"b\"\nc"), "\"a \"\"b\"\"c\"", "a quote inside the note is doubled and the newline is gone");
        let long = "x".repeat(200);
        assert_eq!(shown(&long).len(), MAX_SHOWN + 3);
        assert!(shown(&long).ends_with("..."));
        assert_eq!(shown("\u{1b}[31mred\u{1b}[0m"), "[31mred[0m", "the escape byte goes, the visible text stays");
    }

    #[test]
    fn an_unknown_capability_is_never_named_a_shell() {
        assert_eq!(Verb::any_of("route:10.0.0.0/8").words(), "connect to a service");
        assert_eq!(title("jane", Verb::any_of("route:10.0.0.0/8")), "jane asks to connect to a service");
        assert_eq!(Verb::any_of("shell").words(), "open a shell");
        assert_eq!(Verb::Service.capability(), "", "a display verb is never an answer");
    }

    #[test]
    fn the_outcomes_are_the_specs_lines() {
        assert_eq!(Done::Accepted { len: "1 hour".into() }.line(), "Accepted for 1 hour");
        assert_eq!(Done::Accepted { len: "1 hour".into() }.dotted(), true);
        for d in [Done::Declined, Done::Withdrawn, Done::Expired, Done::Gone] {
            assert!(!d.dotted(), "{d:?}");
        }
        assert_eq!(Done::AcceptedOn { device: "build-server".into() }.line(), "Accepted on build-server");
        assert_eq!(Done::DeclinedOn { device: "build-server".into() }.line(), "Declined on build-server");
        assert_eq!(Done::Superseded.line(), "Replaced by a newer request");
        assert_eq!(Done::Gone.line(), "No longer waiting");
        assert_eq!(accepted_result("jane", Verb::Folders, "this Mac", "15:35"), "Accepted. jane can open folders on this Mac until 15:35.");
        assert_eq!(DECLINED_RESULT, "Declined. Nothing was granted.");
        assert_eq!(gone_result("jane"), "jane's request is no longer waiting. Nothing was granted.");
        assert_eq!(unconfirmed_result("jane", true), "Couldn't confirm that jane's request was accepted. Check the Requests page.");
        assert!(SERVICE_RESULT.starts_with("The background service didn't answer"));
    }

    #[test]
    fn the_holders_are_the_specs_table() {
        assert_eq!(holder(Route::TargetPerson, "build-server", "dvps", true, None), "build-server");
        assert_eq!(holder(Route::TargetPerson, "build-server", "dvps", false, Some("jane")), "jane on build-server");
        assert_eq!(holder(Route::TargetPerson, "build-server", "dvps", false, None), "build-server");
        assert_eq!(holder(Route::Primary, "build-server", "dvps", true, None), "dvps (your primary device)");
        assert_eq!(holder(Route::Primary, "build-server", "dvps", false, Some("jane")), "jane's primary device");
        assert_eq!(holder(Route::Primary, "build-server", "dvps", false, None), "the owner of build-server");
        let h = "build-server";
        assert_eq!(waiting_line(h), "Waiting for build-server to accept.");
        assert_eq!(waiting_line_cli(h), "Waiting for build-server to accept. Esc to withdraw.");
        assert_eq!(holder_offline("build-server"), "build-server is offline. It sees this request when it is back.");
        assert_eq!(accepted_asker(h, Verb::Shell { as_root: false }, "build-server", "15:35"), "build-server accepted. You can open a shell on build-server until 15:35.");
        assert_eq!(
            accepted_shorter(h, "3 days", "7 days", Verb::Folders, "build-server", "Fri 11 Dec 14:35"),
            "build-server accepted for 3 days (you asked for 7 days). You can open folders on build-server until Fri 11 Dec 14:35."
        );
        assert_eq!(declined_asker(h), "build-server declined. Nothing was granted.");
        assert_eq!(WITHDRAWN_RESULT, "Withdrawn. Nothing was granted.");
        assert_eq!(expired_asker(h, "1 hour"), "build-server didn't answer within 1 hour. Nothing was granted.");
        assert_eq!(SUPERSEDED_RESULT, "A newer request for this replaced it.");
        assert_eq!(
            accepted_lockdown(h, "build-server", "tunlion lockdown off --json"),
            "build-server accepted, but build-server is in lockdown, so it refuses this until lockdown is off there. To turn it off, run on build-server:  tunlion lockdown off --json"
        );
    }

    #[test]
    fn refused_and_empty_pages_are_the_specs_words() {
        assert_eq!(cant_yet(Verb::Shell { as_root: false }, "build-server"), "You can't open a shell on build-server yet.");
        assert_eq!(lockdown_files("build-server"), "Sending files still works:  tunlion send <file> --to build-server");
        assert_eq!(NOTHING_WAITING, "Nothing is waiting on you.");
        assert_eq!(NOTHING_WAITING_SUB, "New requests show here and as a notification.");
        assert_eq!(SERVICE_READ_RESULT, "The background service didn't answer, so nothing was shown. Try again.");
        assert_eq!(
            lockdown_refusal("build-server", "tunlion lockdown off --json"),
            "build-server is in lockdown, so it refuses shells and folders. Only someone at build-server can turn lockdown off, by running there:  tunlion lockdown off --json"
        );
    }

    #[test]
    fn the_screen_reader_labels_are_the_specs() {
        let shell = Verb::Shell { as_root: false };
        assert_eq!(details_spoken("jane"), "Details for jane's request, in the window");
        assert_eq!(decline_spoken("jane", shell), "Decline jane's request to open a shell");
        assert_eq!(CANCEL_SPOKEN, "Cancel, nothing is signed");
        assert_eq!(accept_spoken(0, "Touch ID", "jane", shell, "this Mac", "1 hour", "15:35"), "Accept: jane gets a shell on this Mac for 1 hour, until 15:35");
        assert_eq!(
            accept_spoken(2, "Touch ID", "dvps", shell, "build-server", "1 hour", "15:35"),
            "Confirm with Touch ID: dvps gets a shell on build-server for 1 hour, until 15:35"
        );
        assert_eq!(accept_unavailable_spoken("Touch ID", "Touch ID isn't available right now."), "Confirm with Touch ID, not available now: Touch ID isn't available right now.");
        assert_eq!(change_spoken("jane", shell, "1 hour"), "Change how long jane gets a shell, now 1 hour");
        assert_eq!(proof_wait_spoken("Touch ID"), "Touch ID…, waiting");
        assert_eq!(cancel_proof_spoken("Touch ID"), "Cancel Touch ID, nothing is signed");
        assert_eq!(
            card_spoken("jane", shell, "this computer", Some(Kind::Person), "2m ago", Some("3d"), "3 days", "Fri 11 Dec 14:35", true),
            "jane asks to open a shell on this computer, person, asked 2m ago, wants 3 days, for 3 days, until Fri 11 Dec 14:35, from the notification"
        );
        assert_eq!(
            card_spoken("jane", Verb::Folders, "this computer", Some(Kind::Person), "2m ago", None, "1 hour", "15:35", false),
            "jane asks to open folders on this computer, person, asked 2m ago, for 1 hour, until 15:35"
        );
    }

    #[test]
    fn times_are_local_24_hour_and_midnight_says_so() {
        use chrono::{Local, TimeZone};
        let now = Local.with_ymd_and_hms(2026, 12, 8, 14, 35, 0).unwrap().timestamp() as u64;
        assert_eq!(end_word(now + 3600, now), "15:35", "today, no zone");
        let tomorrow = Local.with_ymd_and_hms(2026, 12, 9, 14, 35, 0).unwrap().timestamp() as u64;
        assert!(end_word(tomorrow, now).starts_with("Wed 9 Dec 14:35"), "{}", end_word(tomorrow, now));
        let next_year = Local.with_ymd_and_hms(2027, 1, 4, 9, 5, 0).unwrap().timestamp() as u64;
        assert_eq!(end_word(next_year, now), "Mon 4 Jan 2027 09:05");
        let midnight = Local.with_ymd_and_hms(2026, 12, 9, 0, 0, 0).unwrap().timestamp() as u64;
        assert_eq!(end_word(midnight, now), "midnight");
        assert_eq!(end_word(now - 60, now), "14:34");
        assert_eq!(pick_end("1h", now), Some(now + 3600));
        assert_eq!(pick_end("today", now), Some(midnight), "today ends at the next local midnight");
        assert_eq!(pick_end("never", now), None, "no end is never a pick");
        assert_eq!(ago(30), "just now");
        assert_eq!(ago(120), "2m ago");
        assert_eq!(ago(3 * 3600), "3h ago");
        assert_eq!(ago(3 * 86_400), "3d ago");
    }

    /// Nothing in the table is capitals for emphasis, an em dash, a
    /// decorative glyph or jargon (spec 7.4's scan, over these strings).
    #[test]
    fn the_table_passes_the_hint_scan() {
        let shell = Verb::Shell { as_root: false };
        let all = [
            title("jane", shell),
            sub("this computer", Kind::Person, "2m ago", Some("3d")),
            until_line("1 hour", "15:35"),
            note_line("a note"),
            context_line(Route::Primary, "build-server", true),
            holds_line("jane", "18:00"),
            warn(shell, "jane", "this computer", Kind::Person),
            warn(Verb::Shell { as_root: true }, "jane", "this computer", Kind::Person),
            lockdown_line("this computer"),
            proof_wait("Touch ID"),
            proof_cancelled("Touch ID"),
            proof_failed("Windows Hello"),
            proof_unavailable("your passkey").into(),
            accepted_result("jane", Verb::Folders, "this Mac", "15:35"),
            DECLINED_RESULT.into(),
            gone_result("jane"),
            SERVICE_RESULT.into(),
            SERVICE_READ_RESULT.into(),
            unconfirmed_result("jane", false),
            waiting_line("build-server"),
            waiting_line_cli("build-server"),
            holder_offline("build-server"),
            accepted_asker("build-server", shell, "build-server", "15:35"),
            accepted_shorter("build-server", "3 days", "7 days", shell, "build-server", "15:35"),
            declined_asker("build-server"),
            WITHDRAWN_RESULT.into(),
            expired_asker("build-server", "1 hour"),
            SUPERSEDED_RESULT.into(),
            cant_yet(shell, "build-server"),
            lockdown_files("build-server"),
            lockdown_refusal("build-server", "tunlion lockdown off --json"),
            NOTHING_WAITING.into(),
            NOTHING_WAITING_SUB.into(),
            TRY_AGAIN.into(),
            ACCEPT.into(),
            WITHDRAW.into(),
            ASK_AGAIN.into(),
            PROOF_UNKNOWN.into(),
            CANNOT_ANSWER.into(),
            title("jane", Verb::Service),
            details_spoken("jane"),
            decline_spoken("jane", shell),
            CANCEL_SPOKEN.into(),
            accept_spoken(0, "Touch ID", "jane", shell, "this Mac", "1 hour", "15:35"),
            accept_unavailable_spoken("Touch ID", "Touch ID isn't available right now."),
            change_spoken("jane", shell, "1 hour"),
            proof_wait_spoken("Touch ID"),
            cancel_proof_spoken("Touch ID"),
            card_spoken("jane", shell, "this computer", Some(Kind::Person), "2m ago", Some("3d"), "3 days", "Fri 11 Dec 14:35", false),
        ];
        const ACRONYMS: [&str; 7] = ["PC", "ID", "USB", "VPN", "SSH", "DNS", "IP"];
        for s in all {
            assert!(!s.contains('\u{2014}'), "{s}");
            assert!(!s.contains('\u{2013}'), "{s}");
            for g in ["●", "◐", "✓", "✔", "✗", "✘", "→", "⚠"] {
                assert!(!s.contains(g), "{s}");
            }
            for w in ["capabilit", "principal", "ceiling", "TTL", "owner-equivalent", "deliberate access", "srflx", "UTC"] {
                assert!(!s.contains(w), "{w} in {s}");
            }
            for word in s.split(|c: char| !c.is_alphanumeric()) {
                if word.chars().count() >= 3 && word.chars().all(|c| c.is_ascii_uppercase()) && !ACRONYMS.contains(&word) {
                    panic!("capitals in {s:?}: {word}");
                }
            }
            // No "no end" choice anywhere: only the asked-length phrase
            // ("wants no end", spec 2.1) may say it.
            if s.to_lowercase().contains("no end") || s.to_lowercase().contains("noend") {
                assert!(s.contains("wants no end"), "a no-end choice in {s:?}");
            }
        }
    }
}
