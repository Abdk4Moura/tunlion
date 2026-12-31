//! The words of an owner ask: the phone's card and the asker's line
//! (ask-my-phone spec sections 2 to 4, frozen API 10.2 and 10.4).
//!
//! The card comes from the ask's typed object and the phone's own names and
//! clock only. No text the asker sent is shown, except the typed fields of
//! the object it asks to sign.

use chrono::{DateTime, FixedOffset, Timelike};
use tunlion_objects::{AskPayload, BatchItem, DeviceKey, GrantVerb, Grantee, Object, Signed, Target, Time, Verb};

use super::{AskEvent, AskReceiver, AskView, DeclineReason};
use crate::access_store::device_id;
use crate::own_enrol::{claimed_name, shows_as_signed};

/// The phone's card for one ask (spec 10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskCardText {
    /// Table 2 title; also the prompt title and the notification title.
    pub title: String,
    /// `asked by {asker} ({fp8}) · {ago}`; prompt subtitle, notification body.
    pub sub: String,
    /// Table 2 detail lines; a batch gives one per item.
    pub detail: Vec<String>,
    /// Table 2 warn line.
    pub warn: Option<String>,
    /// `Only accept what you just started on {asker}.`
    pub caution: String,
    /// `Which number does {asker} show?`
    pub question: String,
}

/// Why an ask gets no card. `card_text` gives only `Unsupported`, `Stale`
/// and `Expired`; routing decides the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotShown {
    Unsupported,
    UnknownAsker,
    Stale,
    Expired,
    RateLimited,
    KeyNotCounting,
}

/// The asker's live line and its dim second line (spec section 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskerLine {
    pub main: String,
    pub second: Option<String>,
}

/// The pipe line (C4); the CLI appends two spaces and the command.
/// The fingerprint prompt shows at most this many detail lines; the card
/// shows every one.
pub const PROMPT_LINES: usize = 4;

/// The prompt's description from the card's detail lines: all of them, or the
/// first [`PROMPT_LINES`] - 1 and `and {n} more on the card`, so a long batch
/// never hides an item without saying so.
pub fn prompt_detail(detail: &[String]) -> String {
    // Count rendered lines: an entry may hold several (a join of item warns).
    let lines: Vec<&str> = detail.iter().flat_map(|d| d.split('\n')).collect();
    if lines.len() <= PROMPT_LINES {
        return lines.join("\n");
    }
    let shown = PROMPT_LINES - 1;
    format!("{}\nand {} more on the card", lines[..shown].join("\n"), lines.len() - shown)
}

pub const NO_TERMINAL_LINE: &str =
    "This needs your approval, and nobody is at this terminal to ask your phone. Run it in a terminal:";

/// The ask lifetime and clock slack, as unsigned seconds.
const ASK_TTL: u64 = tunlion_access::owner_ask::ASK_TTL as u64;
const SKEW: u64 = tunlion_access::requests::SKEW as u64;

const FREEZE_EFFECT: &str = "Its sessions close everywhere now, and nothing it signs counts.";
const OWNER_KEY_WARN: &str = "An owner key can approve changes to all your devices.";

/// The card for `ask`, a verified `OwnerAsk`, from the phone's own view.
pub fn card_text(view: &AskView, ask: &Signed, utc_offset_minutes: i32) -> Result<AskCardText, NotShown> {
    let Object::OwnerAsk { at, ask: payload, .. } = &ask.object else {
        return Err(NotShown::Unsupported);
    };
    let asker = ask.signer.device_key().ok_or(NotShown::Unsupported)?;
    let now = view.now;
    // Dated ahead, or older than the TTL plus skew, by this phone's clock.
    if *at > now.saturating_add(SKEW) || now > at.saturating_add(ASK_TTL + SKEW) {
        return Err(NotShown::Stale);
    }
    // Shown for at most the TTL from this phone's own receipt.
    let received = (view.received)(&ask.hash()).unwrap_or(now);
    if now >= received.saturating_add(ASK_TTL) {
        return Err(NotShown::Expired);
    }

    let w = Words { view, asker, offset: utc_offset_minutes };
    let shown = match payload {
        AskPayload::LockdownOff { device, .. } => {
            let t = w.name(device);
            Shown {
                title: format!("Turn lockdown off on {t}"),
                detail: vec![format!("{} accepts shells and folders again.", cap(&t))],
                warn: None,
                scope: None,
            }
        }
        AskPayload::Object(o) => match o.as_ref() {
            Object::Batch { items } => w.batch(items)?,
            one => w.one(one)?,
        },
    };

    let who = w.name(&asker);
    let ago = ago(now.saturating_sub(received));
    let sub = if w.named(&asker) {
        format!("asked by {who} ({}) · {ago}", fp8(&asker))
    } else {
        // The unnamed label already carries the short key.
        format!("asked by {who} · {ago}")
    };
    Ok(AskCardText {
        title: shown.title,
        sub,
        detail: shown.detail,
        warn: shown.warn,
        caution: format!("Only accept what you just started on {who}."),
        question: format!("Which number does {who} show?"),
    })
}

/// The asker's line for `ev` (spec section 3). `interactive` false drops the
/// `Esc for other ways.` clause.
pub fn asker_line(
    ev: &AskEvent,
    receivers: &[AskReceiver],
    number: u8,
    expires_at: u64,
    utc_offset_minutes: i32,
    interactive: bool,
) -> AskerLine {
    let esc = if interactive { " Esc for other ways." } else { "" };
    let nn = format!("{number:02}");
    // No isolates here: these words go to a terminal and to --json, where
    // the names are already cleaned (`claimed_name`).
    let names: Vec<&str> = receivers.iter().map(|r| r.name.as_str()).collect();
    let all = phones(&names);
    let line = |main: String| AskerLine { main, second: None };
    match ev {
        AskEvent::Waiting { offline } => {
            let every = if receivers.is_empty() {
                !offline.is_empty()
            } else {
                receivers.iter().all(|r| offline.contains(&r.name))
            };
            let who = if receivers.is_empty() {
                phones(&offline.iter().map(String::as_str).collect::<Vec<_>>())
            } else {
                all
            };
            // The ask started TTL before it ends; "today" is that day.
            let end = local_time(expires_at, expires_at.saturating_sub(ASK_TTL), utc_offset_minutes);
            let second = match (every, end) {
                (true, Some(end)) if who.starts_with("your phones") => {
                    Some(format!("{} are offline. They see this when they are back, until {end}.", cap(&who)))
                }
                (true, Some(end)) => Some(format!("{} is offline. It sees this when it is back, until {end}.", cap(&who))),
                _ => None,
            };
            AskerLine { main: format!("Asking {who}. Choose {nn} on your phone.{esc}"), second }
        }
        AskEvent::Seen { phone } => {
            line(format!("{} is showing it. Choose {nn} on your phone.{esc}", cap(phone)))
        }
        AskEvent::Accepted { phone, .. } => line(format!("Accepted on {phone}.")),
        AskEvent::Declined { phone, reason } => line({
            match reason {
            DeclineReason::WrongNumber => format!("The number chosen on {phone} didn't match. Nothing was signed."),
            DeclineReason::CannotShow => format!("{} can't show this change, so it can't approve it.", cap(phone)),
            // An unusable key reads as one that does not count (v1.3).
            DeclineReason::KeyNotCounting | DeclineReason::KeyUnusable => {
                format!("{}'s owner key doesn't count now. Nothing was used.", cap(phone))
            }
            DeclineReason::Declined => format!("Declined on {phone}. Nothing was signed."),
            }
        }),
        AskEvent::Expired => line(format!("{} didn't answer within 10 minutes. Nothing was signed.", cap(&all))),
        AskEvent::Withdrawn => line("Withdrawn. Nothing was signed.".to_string()),
    }
}

/// A device's own name set inside our sentence between first-strong
/// isolates (FSI ... PDI), so its direction cannot reorder the words around
/// it. Our own fallbacks (`a device`, `your phone`) are not isolated.
pub fn isolate(name: &str) -> String {
    if name == "a device" || name.is_empty() {
        return name.to_string();
    }
    format!("\u{2068}{name}\u{2069}")
}

/// One phone's name, or `your phones ({a}, {b})`.
fn phones(names: &[&str]) -> String {
    match names {
        [] => "your phone".to_string(),
        [one] => one.to_string(),
        many => format!("your phones ({})", many.join(", ")),
    }
}

/// Capitalise our own words at the start of a sentence; a device's own name
/// keeps its case.
fn cap(s: &str) -> String {
    for lower in ["a device", "your phone"] {
        if let Some(rest) = s.strip_prefix(lower) {
            let mut out = lower.to_string();
            out[..1].make_ascii_uppercase();
            return out + rest;
        }
    }
    s.to_string()
}

/// The first 8 hex digits of a device key, as #1103's `short`.
fn fp8(key: &DeviceKey) -> String {
    device_id(key)[..8].to_string()
}

/// Control and format characters removed, trimmed; `None` when nothing is left.
fn clean(raw: &str) -> Option<String> {
    let keep = claimed_name(raw);
    (keep != "(unnamed)" || raw.trim() == "(unnamed)").then_some(keep)
}

/// `{ago}` from the phone's own receipt.
fn ago(secs: u64) -> String {
    match secs / 60 {
        0 => "just now".to_string(),
        1 => "1 minute ago".to_string(),
        n => format!("{n} minutes ago"),
    }
}

/// W7: `15:35` today, `Thu 10 Dec 15:35` another day, the year added when it
/// is not this year, `midnight` for the end of today. `None` for a time
/// chrono cannot hold. Pure.
pub fn local_time(end: Time, now: Time, utc_offset_minutes: i32) -> Option<String> {
    let tz = FixedOffset::east_opt(utc_offset_minutes.saturating_mul(60))
        .unwrap_or_else(|| FixedOffset::east_opt(0).expect("zero offset"));
    let at = |t: Time| DateTime::from_timestamp(i64::try_from(t).ok()?, 0).map(|d| d.with_timezone(&tz));
    let (e, n) = (at(end)?, at(now)?);
    let (ed, nd) = (e.date_naive(), n.date_naive());
    if Some(ed) == nd.succ_opt() && e.hour() == 0 && e.minute() == 0 && e.second() == 0 {
        return Some("midnight".to_string());
    }
    Some(if ed == nd {
        e.format("%H:%M").to_string()
    } else if e.format("%Y").to_string() == n.format("%Y").to_string() {
        e.format("%a %-d %b %H:%M").to_string()
    } else {
        e.format("%a %-d %b %Y %H:%M").to_string()
    })
}

/// One payload's table 2 row. `scope` is the detail line that carries an
/// end, kept for a batch item's line.
struct Shown {
    title: String,
    detail: Vec<String>,
    warn: Option<String>,
    scope: Option<String>,
}

struct Words<'v, 'a> {
    view: &'v AskView<'a>,
    asker: DeviceKey,
    offset: i32,
}

impl Words<'_, '_> {
    fn named(&self, key: &DeviceKey) -> bool {
        (self.view.names)(key).as_deref().and_then(clean).is_some()
    }

    /// The phone's name for `key`; else its claim in quotes and its short
    /// key; else `a device ({fp8})`. Never bare hex.
    fn name(&self, key: &DeviceKey) -> String {
        if let Some(n) = (self.view.names)(key).as_deref().and_then(clean) {
            return isolate(&n);
        }
        match (self.view.claimed)(key).map(|c| c.replace('"', "")).as_deref().and_then(clean) {
            Some(c) => format!("\"{}\" ({})", isolate(&c), fp8(key)),
            None => format!("a device ({})", fp8(key)),
        }
    }

    fn end(&self, t: Time) -> Result<String, NotShown> {
        local_time(t, self.view.now, self.offset).ok_or(NotShown::Unsupported)
    }

    fn one(&self, o: &Object) -> Result<Shown, NotShown> {
        let plain = |title: String, detail: Vec<String>| Shown { title, detail, warn: None, scope: None };
        Ok(match o {
            Object::Enrol { device, until, .. } => {
                let line = match until {
                    Some(t) => format!("Until {}", self.end(*t)?),
                    None => "Until you remove it".to_string(),
                };
                Shown {
                    title: format!("Add {} to your devices", self.name(device)),
                    detail: vec![line.clone()],
                    warn: None,
                    scope: Some(line),
                }
            }
            // D8: only a key held on the asker itself.
            Object::CredAdd { cred } if cred.held_on == Some(self.asker) => {
                let a = self.name(&self.asker);
                // A label that would print other than as signed is never shown.
                if !shows_as_signed(&cred.label) {
                    return Err(NotShown::Unsupported);
                }
                let label = isolate(&cred.label);
                Shown {
                    title: format!("Add an owner key on {a}: {label}"),
                    detail: vec![format!("It counts while {a} is one of your devices.")],
                    warn: Some(OWNER_KEY_WARN.to_string()),
                    scope: None,
                }
            }
            Object::Grant(g) => {
                let (Grantee::Device(who), GrantVerb::Use(verb), Target::Device(on), Some(until)) =
                    (&g.from, &g.verb, &g.target, g.until)
                else {
                    return Err(NotShown::Unsupported);
                };
                self.let_line(who, *verb, on, until)?
            }
            Object::Exception { device, subject, verb, until: Some(until) } => {
                self.let_line(subject, *verb, device, *until)?
            }
            // One run asked by the asking device itself: the whole script as
            // signed, so what is read is what runs (RUN-HASH).
            Object::Answer { scope: Some(g), .. } => {
                let (Grantee::Device(who), GrantVerb::Run { account, script }, Target::Device(on), Some(until)) =
                    (&g.from, &g.verb, &g.target, g.until)
                else {
                    return Err(NotShown::Unsupported);
                };
                if *who != self.asker {
                    return Err(NotShown::Unsupported);
                }
                let (g, t) = (self.name(who), self.name(on));
                let end = format!("Once, before {}", self.end(until)?);
                let mut detail = vec![end.clone(), crate::owner_words::script_digest_words(script)];
                detail.extend(crate::owner_words::script_lines(script));
                Shown {
                    title: format!("Let {g} run a script as {account} on {t}"),
                    detail,
                    warn: Some(cap(&crate::owner_words::run_warning(account, &t))),
                    scope: Some(end),
                }
            }
            Object::Freeze { device } => {
                let d = self.name(device);
                plain(format!("Freeze {d}"), self.final_lines(&d))
            }
            Object::Remove { device } => {
                let d = self.name(device);
                plain(format!("Remove {d}"), self.final_lines(&d))
            }
            Object::AuthKey { groups, uses, expires, .. } => {
                // Every group as signed, or no card: a group is never dropped
                // or rewritten while it stays in the signed object.
                // Each group by the one clean name this store settles for it,
                // else by its id as signed: never a guess, never dropped.
                if groups.is_empty() {
                    return Err(NotShown::Unsupported);
                }
                let labels = crate::access_store::group_labels(self.view.store, &|_| true);
                let named: Vec<String> = groups
                    .iter()
                    .map(|g| match labels.get(g) {
                        Some((crate::access_store::GroupLabel::Named(n), _)) if shows_as_signed(n) => n.clone(),
                        _ => format!("group {}", &crate::access_store::group_id(g)[..8]),
                    })
                    .collect();
                let uses = match uses {
                    Some(n) => format!("{n} use{}", if *n == 1 { "" } else { "s" }),
                    None => "reusable".to_string(),
                };
                let shown: Vec<String> = named.iter().map(|g| isolate(g)).collect();
                let line = format!("For {}, {uses}, until {}", shown.join(", "), self.end(*expires)?);
                Shown { title: "Make a join key".to_string(), detail: vec![line.clone()], warn: None, scope: Some(line) }
            }
            Object::OwnedKey { name, expires, .. } => {
                // The name as signed, or no card: it is the name the joining
                // device is given.
                if !shows_as_signed(name) {
                    return Err(NotShown::Unsupported);
                }
                let line = format!("For one of your own devices, named {}, 1 use, until {}", isolate(name), self.end(*expires)?);
                Shown { title: "Make a join key".to_string(), detail: vec![line.clone()], warn: None, scope: Some(line) }
            }
            _ => return Err(NotShown::Unsupported),
        })
    }

    /// `Let {grantee} {verb} on {target}`, `Until {end}`, and the shell warn
    /// of requests-ux-spec 2.3.
    fn let_line(&self, who: &DeviceKey, verb: Verb, on: &DeviceKey, until: Time) -> Result<Shown, NotShown> {
        let (g, t) = (self.name(who), self.name(on));
        let words = crate::owner_words::verb_action(&verb);
        let line = format!("Until {}", self.end(until)?);
        Ok(Shown {
            title: format!("Let {g} {words} on {t}"),
            detail: vec![line.clone()],
            warn: (verb == Verb::Shell).then(|| format!("A shell lets {g} do anything you can on {t}.")),
            scope: Some(line),
        })
    }

    /// The freeze card's `effect` and `until` (requests-ux-spec 5.1).
    fn final_lines(&self, d: &str) -> Vec<String> {
        vec![
            FREEZE_EFFECT.to_string(),
            format!("This is final: to use {d} again, you add it back as a new device."),
        ]
    }

    /// `Confirm {n} changes`: one line per item, `{title} · from {queued_by}`,
    /// with the item's end when it has one; each item's warn.
    fn batch(&self, items: &[BatchItem]) -> Result<Shown, NotShown> {
        if items.is_empty() {
            return Err(NotShown::Unsupported);
        }
        let mut detail = Vec::with_capacity(items.len());
        let mut warns: Vec<String> = Vec::new();
        for item in items {
            // A batch never holds credentials, another batch, or a run (read
            // and approved alone).
            if matches!(item.object, Object::CredAdd { .. } | Object::Batch { .. } | Object::Answer { .. }) {
                return Err(NotShown::Unsupported);
            }
            let s = self.one(&item.object)?;
            let from = self.name(&item.queued_by);
            detail.push(match s.scope {
                Some(scope) => format!("{}, {} · from {from}", s.title, lower_first(&scope)),
                None => format!("{} · from {from}", s.title),
            });
            if let Some(w) = s.warn {
                if !warns.contains(&w) {
                    warns.push(w);
                }
            }
        }
        let n = items.len();
        Ok(Shown {
            title: if n == 1 { "Confirm 1 change".to_string() } else { format!("Confirm {n} changes") },
            detail,
            warn: (!warns.is_empty()).then(|| warns.join("\n")),
            scope: None,
        })
    }
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_long_batch_says_how_many_more_in_the_prompt() {
        let lines: Vec<String> = (1..=7).map(|i| format!("item {i}")).collect();
        assert_eq!(prompt_detail(&lines[..4]), "item 1\nitem 2\nitem 3\nitem 4");
        assert_eq!(prompt_detail(&lines), "item 1\nitem 2\nitem 3\nand 4 more on the card");
        // Entries that hold several lines count by their lines.
        let joined = vec!["warn a\nwarn b".to_string(), "caution".to_string(), "item 1".into(), "item 2".into()];
        assert_eq!(prompt_detail(&joined), "warn a\nwarn b\ncaution\nand 2 more on the card");
    }

    use super::*;
    use tunlion_objects::{Credential, CredKind, Grant, Hash, PublicKey, Store};

    // Wed 9 Dec 2026 14:00 UTC.
    const NOW: u64 = 1_796_824_800;
    const TODAY_1535: u64 = 1_796_830_500;
    const THU_1535: u64 = 1_796_916_900;
    const MIDNIGHT: u64 = 1_796_860_800;
    const NEXT_YEAR: u64 = 1_799_139_600; // Tue 5 Jan 2027 09:00

    const ASKER: DeviceKey = [0x11; 32]; // work-laptop
    const PHONE: DeviceKey = [0x22; 32]; // Pixel
    const DVPS: DeviceKey = [0x33; 32];
    const MINI: DeviceKey = [0x44; 32]; // unnamed, claims "Mac mini"
    const ANA: DeviceKey = [0x55; 32];
    const BARE: DeviceKey = [0x66; 32]; // unnamed, no claim

    fn names(k: &DeviceKey) -> Option<String> {
        match k[0] {
            0x11 => Some("work-laptop".into()),
            0x22 => Some("Pixel".into()),
            0x33 => Some("dvps".into()),
            0x55 => Some("ana-laptop".into()),
            _ => None,
        }
    }
    fn claimed(k: &DeviceKey) -> Option<String> {
        match k[0] {
            0x44 => Some("Mac mini".into()),
            0x11 => Some("not this".into()),
            _ => None,
        }
    }
    fn received(_: &Hash) -> Option<u64> {
        Some(NOW - 120)
    }

    fn with_view<R>(now: u64, f: impl FnOnce(&AskView) -> R) -> R {
        let store = Store::new([0; 32]);
        let view = AskView { store: &store, me: PHONE, names: &names, claimed: &claimed, received: &received, now };
        f(&view)
    }

    fn ask_from(signer: DeviceKey, at: u64, payload: AskPayload) -> Signed {
        let o = Object::OwnerAsk { at, nonce: [7; 16], ask: payload };
        Signed::sign(o, PublicKey::ed25519(signer), |_| vec![0; 64])
    }
    fn ask(o: Object) -> Signed {
        ask_from(ASKER, NOW - 120, AskPayload::Object(Box::new(o)))
    }
    /// The goldens are written without the isolates around names; one test
    /// checks the isolates themselves.
    fn bare(t: &str) -> String {
        t.replace(['\u{2068}', '\u{2069}'], "")
    }

    fn bare_card(c: AskCardText) -> AskCardText {
        AskCardText {
            title: bare(&c.title),
            sub: bare(&c.sub),
            detail: c.detail.iter().map(|d| bare(d)).collect(),
            warn: c.warn.as_deref().map(bare),
            caution: bare(&c.caution),
            question: bare(&c.question),
        }
    }

    fn card_text(v: &AskView, s: &Signed, off: i32) -> Result<AskCardText, NotShown> {
        super::card_text(v, s, off).map(bare_card)
    }

    fn asker_line(ev: &AskEvent, r: &[AskReceiver], n: u8, e: u64, off: i32, i: bool) -> AskerLine {
        let l = super::asker_line(ev, r, n, e, off, i);
        AskerLine { main: bare(&l.main), second: l.second.as_deref().map(bare) }
    }

    /// A run's card: the asker, account, device, digest and every line of
    /// the script; only for the asker's own run, and never inside a batch.
    #[test]
    fn a_run_card_shows_the_whole_script_and_only_the_askers_own() {
        let run = |from: DeviceKey, account: &str| Object::Answer {
            request: [7; 32],
            scope: Some(tunlion_objects::Grant {
                accounts: None,
                intro: None,
                from: Grantee::Device(from),
                verb: GrantVerb::Run { account: account.into(), script: "apt-get update\nrm -rf /tmp/x\n".into() },
                target: Target::Device([2; 32]),
                until: Some(u64::from(u32::MAX)),
            }),
        };
        let asked = ask(run([1; 32], "root"));
        let asker = asked.signer.device_key().expect("a device asked");
        let shown = card(&ask(run(asker, "root"))).expect("a card");
        assert!(shown.title.ends_with("run a script as root on a device (02020202)") || shown.title.contains("run a script as root on"), "{}", shown.title);
        assert_eq!(shown.detail[1], crate::owner_words::script_digest_words("apt-get update\nrm -rf /tmp/x\n"));
        assert_eq!(shown.detail[2..], ["| apt-get update".to_string(), "| rm -rf /tmp/x".to_string()]);
        assert!(shown.warn.as_deref().is_some_and(|w| w.contains("it runs as root")), "{:?}", shown.warn);
        assert_eq!(card(&ask(run([9; 32], "root"))), Err(NotShown::Unsupported), "another device's run");
        let batch = Object::Batch { items: vec![BatchItem { queued_by: asker, object: run(asker, "root") }] };
        assert_eq!(card(&ask(batch.clone())), Err(NotShown::Unsupported));
        let offered = |o: Object| crate::owner_ask::payload_offered(&AskPayload::Object(Box::new(o)), &asker);
        assert!(offered(run(asker, "root")) && !offered(run([9; 32], "root")) && !offered(batch));
    }

    #[test]
    fn a_name_sits_between_isolates() {
        let c = with_view(NOW, |v| super::card_text(v, &ask(Object::Freeze { device: DVPS }), 0)).unwrap();
        assert!(c.title.contains("\u{2068}dvps\u{2069}"), "{:?}", c.title);
        assert!(c.sub.contains("\u{2068}work-laptop\u{2069}"), "{:?}", c.sub);
        // The asker's words go to a terminal and --json: no isolates there.
        let r = [AskReceiver { device: PHONE, name: "Pixel".into(), online: true }];
        let l = super::asker_line(&AskEvent::Expired, &r, 7, TODAY_1535, 0, true);
        assert_eq!(l.main, "Pixel didn't answer within 10 minutes. Nothing was signed.");
        // A signed label and a join key's groups are isolated on the card.
        let k = with_view(NOW, |v| super::card_text(v, &ask(cred(Some(ASKER))), 0)).unwrap();
        assert!(k.title.ends_with("\u{2068}Touch ID\u{2069}"), "{:?}", k.title);
        assert_eq!(isolate("a device"), "a device");
    }

    fn card(s: &Signed) -> Result<AskCardText, NotShown> {
        with_view(NOW, |v| card_text(v, s, 0))
    }

    fn grant(who: DeviceKey, verb: Verb, on: DeviceKey, until: Option<u64>) -> Object {
        Object::Grant(Grant { accounts: None,
            from: Grantee::Device(who),
            verb: GrantVerb::Use(verb),
            target: Target::Device(on),
            until,
            intro: None,
        })
    }
    fn cred(held_on: Option<DeviceKey>) -> Object {
        Object::CredAdd {
            cred: Credential {
                kind: CredKind::Passkey,
                key: PublicKey::ed25519([0x77; 32]),
                label: "Touch ID".into(),
                held_on,
            },
        }
    }

    /// B2: a signed label or group that would print other than as signed
    /// (a line break, a bidi mark, a soft hyphen, a tag, a filler, stacked
    /// marks) makes the change unshowable, so it is never signed.
    #[test]
    fn a_spoofing_label_or_group_is_never_shown() {
        let spoofs = [
            "Touch ID\u{2028}Only accept what you just started on Pixel.",
            "Touch ID\u{2029}x",
            "Touch\u{061C}ID",
            "Touch\u{00AD}ID",
            "Touch\u{034F}ID",
            "Touch\u{180E}ID",
            "Touch ID\u{E0041}\u{E007F}",
            "\u{3164}",
            "\u{115F}Touch ID",
            "Touch\u{202E}DI",
            "Touch ID\n\nAdd laptop",
            "T\u{0301}\u{0301}\u{0301}ouch",
            " Touch ID",
            "",
        ];
        for label in spoofs {
            let o = Object::CredAdd {
                cred: Credential { kind: CredKind::Passkey, key: PublicKey::ed25519([0x77; 32]), label: label.into(), held_on: Some(ASKER) },
            };
            assert_eq!(card(&ask(o)), Err(NotShown::Unsupported), "label {label:?}");
            let k = Object::AuthKey {
                key_id: [1; 8],
                public: [2; 32],
                groups: vec![tunlion_objects::test_group("build"), tunlion_objects::test_group(label)],
                uses: Some(1),
                expires: THU_1535,
                ephemeral: false,
            };
            // A group is signed by its id: the card names it by the name this
            // store settles for it, else by that id, and never shows words
            // the signed object does not hold.
            let shown = card(&ask(k)).expect("a key shows by its groups' ids").detail.join(" ");
            assert!(shown.starts_with("For group "), "{shown}");
            assert!(label.is_empty() || !shown.contains(label), "group {label:?}: {shown}");
        }
        // A plain label still shows, word for word.
        assert_eq!(card(&ask(cred(Some(ASKER)))).unwrap().title, "Add an owner key on work-laptop: Touch ID");
    }

    const SUB: &str = "asked by work-laptop (11111111) · 2 minutes ago";
    const CAUTION: &str = "Only accept what you just started on work-laptop.";
    const QUESTION: &str = "Which number does work-laptop show?";

    fn golden(title: &str, detail: &[&str], warn: Option<&str>) -> Result<AskCardText, NotShown> {
        Ok(AskCardText {
            title: title.into(),
            sub: SUB.into(),
            detail: detail.iter().map(|s| s.to_string()).collect(),
            warn: warn.map(str::to_string),
            caution: CAUTION.into(),
            question: QUESTION.into(),
        })
    }

    fn table2() -> Vec<(&'static str, Signed, Result<AskCardText, NotShown>)> {
        // A group this store has no name for shows by its id, as signed.
        let short = |n: &str| crate::access_store::group_id(&tunlion_objects::test_group(n))[..8].to_string();
        let key_line = format!("For group {}, group {}, 1 use, until Thu 10 Dec 15:35", short("build"), short("ci"));
        let freeze_until = "This is final: to use \"Mac mini\" (44444444) again, you add it back as a new device.";
        vec![
            (
                "enrol until",
                ask(Object::Enrol { device: MINI, until: Some(THU_1535), name: None }),
                golden("Add \"Mac mini\" (44444444) to your devices", &["Until Thu 10 Dec 15:35"], None),
            ),
            (
                "enrol no end",
                ask(Object::Enrol { device: MINI, until: None, name: None }),
                golden("Add \"Mac mini\" (44444444) to your devices", &["Until you remove it"], None),
            ),
            (
                "lockdown off",
                ask_from(ASKER, NOW - 120, AskPayload::LockdownOff { challenge: [9; 32], device: DVPS }),
                golden("Turn lockdown off on dvps", &["dvps accepts shells and folders again."], None),
            ),
            (
                "cred add held on the asker",
                ask(cred(Some(ASKER))),
                golden(
                    "Add an owner key on work-laptop: Touch ID",
                    &["It counts while work-laptop is one of your devices."],
                    Some("An owner key can approve changes to all your devices."),
                ),
            ),
            ("cred add held elsewhere", ask(cred(Some(DVPS))), Err(NotShown::Unsupported)),
            ("cred add held nowhere", ask(cred(None)), Err(NotShown::Unsupported)),
            (
                "grant shell",
                ask(grant(ANA, Verb::Shell, DVPS, Some(TODAY_1535))),
                golden(
                    "Let ana-laptop open a shell on dvps",
                    &["Until 15:35"],
                    Some("A shell lets ana-laptop do anything you can on dvps."),
                ),
            ),
            (
                "grant files",
                ask(grant(ANA, Verb::Files, DVPS, Some(MIDNIGHT))),
                golden("Let ana-laptop send files on dvps", &["Until midnight"], None),
            ),
            ("grant with no end", ask(grant(ANA, Verb::Files, DVPS, None)), Err(NotShown::Unsupported)),
            (
                "exception",
                ask(Object::Exception { device: DVPS, subject: ANA, verb: Verb::Folders, until: Some(NEXT_YEAR) }),
                golden("Let ana-laptop open folders on dvps", &["Until Tue 5 Jan 2027 09:00"], None),
            ),
            (
                "freeze",
                ask(Object::Freeze { device: MINI }),
                golden("Freeze \"Mac mini\" (44444444)", &[FREEZE_EFFECT, freeze_until], None),
            ),
            (
                "remove",
                ask(Object::Remove { device: MINI }),
                golden("Remove \"Mac mini\" (44444444)", &[FREEZE_EFFECT, freeze_until], None),
            ),
            (
                "authkey",
                ask(Object::AuthKey {
                    key_id: [1; 8],
                    public: [2; 32],
                    groups: vec![tunlion_objects::test_group("build"), tunlion_objects::test_group("ci")],
                    uses: Some(1),
                    expires: THU_1535,
                    ephemeral: false,
                }),
                golden("Make a join key", &[&key_line], None),
            ),
            (
                "batch of two",
                ask(Object::Batch {
                    items: vec![
                        BatchItem { queued_by: DVPS, object: Object::Freeze { device: BARE } },
                        BatchItem { queued_by: ASKER, object: grant(ANA, Verb::Shell, DVPS, Some(TODAY_1535)) },
                    ],
                }),
                golden(
                    "Confirm 2 changes",
                    &[
                        "Freeze a device (66666666) · from dvps",
                        "Let ana-laptop open a shell on dvps, until 15:35 · from work-laptop",
                    ],
                    Some("A shell lets ana-laptop do anything you can on dvps."),
                ),
            ),
            ("unsupported kind", ask(Object::MeshName { name: "home".into(), at: NOW }), Err(NotShown::Unsupported)),
            (
                "phrase only",
                ask(Object::CredRm { key: PublicKey::ed25519([0x77; 32]), keep: vec![] }),
                Err(NotShown::Unsupported),
            ),
        ]
    }

    #[test]
    fn every_row_of_table_2() {
        for (row, s, want) in table2() {
            assert_eq!(card(&s), want, "{row}");
        }
    }

    #[test]
    fn time_rules() {
        let s = ask(Object::Freeze { device: DVPS });
        // Ten minutes after this phone's receipt: expired.
        assert_eq!(with_view(NOW - 120 + ASK_TTL, |v| card_text(v, &s, 0)), Err(NotShown::Expired));
        assert!(with_view(NOW - 121 + ASK_TTL, |v| card_text(v, &s, 0)).is_ok());
        // Dated more than SKEW ahead, or older than TTL plus SKEW.
        let ahead = ask_from(ASKER, NOW + SKEW + 1, AskPayload::Object(Box::new(Object::Freeze { device: DVPS })));
        assert_eq!(card(&ahead), Err(NotShown::Stale));
        let old = ask_from(ASKER, NOW - ASK_TTL - SKEW - 1, AskPayload::Object(Box::new(Object::Freeze { device: DVPS })));
        assert_eq!(card(&old), Err(NotShown::Stale));
        // Not an ask at all.
        let not_ask = Signed::sign(Object::Freeze { device: DVPS }, PublicKey::ed25519(ASKER), |_| vec![0; 64]);
        assert_eq!(card(&not_ask), Err(NotShown::Unsupported));
    }

    #[test]
    fn ago_words_and_local_offset() {
        assert_eq!(ago(0), "just now");
        assert_eq!(ago(59), "just now");
        assert_eq!(ago(60), "1 minute ago");
        assert_eq!(ago(540), "9 minutes ago");
        // An hour east: 14:00 UTC is 15:00 here; 23:30 UTC is 00:30 tomorrow.
        assert_eq!(local_time(TODAY_1535, NOW, 60).as_deref(), Some("16:35"));
        assert_eq!(local_time(MIDNIGHT - 3600, NOW, 60).as_deref(), Some("midnight"));
        assert_eq!(local_time(MIDNIGHT, NOW, 60).as_deref(), Some("Thu 10 Dec 01:00"));
        assert_eq!(local_time(NOW, NOW, -14 * 60).as_deref(), Some("00:00"));
        assert_eq!(local_time(u64::MAX, NOW, 0), None);
    }

    #[test]
    fn an_unnamed_asker_is_quoted_never_bare_hex() {
        let s = ask_from(MINI, NOW - 120, AskPayload::Object(Box::new(Object::Freeze { device: DVPS })));
        let c = card(&s).unwrap();
        assert_eq!(c.sub, "asked by \"Mac mini\" (44444444) · 2 minutes ago");
        assert_eq!(c.caution, "Only accept what you just started on \"Mac mini\" (44444444).");
        assert_eq!(c.question, "Which number does \"Mac mini\" (44444444) show?");
        let s = ask_from(BARE, NOW - 120, AskPayload::LockdownOff { challenge: [0; 32], device: BARE });
        let c = card(&s).unwrap();
        assert_eq!(c.title, "Turn lockdown off on a device (66666666)");
        assert_eq!(c.detail, vec!["A device (66666666) accepts shells and folders again.".to_string()]);
        assert_eq!(c.sub, "asked by a device (66666666) · 2 minutes ago");
        // A claim cannot break out of its quotes or carry control characters.
        let odd = |_: &DeviceKey| Some("x\" (11111111)\n\u{202E}y".to_string());
        let none = |_: &DeviceKey| -> Option<String> { None };
        let store = Store::new([0; 32]);
        let v = AskView { store: &store, me: PHONE, names: &none, claimed: &odd, received: &received, now: NOW };
        let c = card_text(&v, &s, 0).unwrap();
        assert_eq!(c.title, "Turn lockdown off on \"x (11111111)y\" (66666666)");
        // No string shows a full key.
        for t in all_strings() {
            for k in [ASKER, PHONE, DVPS, MINI, ANA, BARE] {
                assert!(!t.contains(&device_id(&k)), "{t}");
            }
        }
    }

    #[test]
    fn the_card_names_the_device_and_end_the_object_carries() {
        // P5: the card is a function of the object; read back what it signs.
        for s in [
            ask(Object::Enrol { device: MINI, until: Some(THU_1535), name: None }),
            ask(grant(ANA, Verb::Shell, DVPS, Some(TODAY_1535))),
            ask(grant(ANA, Verb::Files, DVPS, Some(NEXT_YEAR))),
        ] {
            let c = card(&s).unwrap();
            let Object::OwnerAsk { ask: AskPayload::Object(o), .. } = &s.object else { unreachable!() };
            let (devices, end) = match o.as_ref() {
                Object::Enrol { device, until, .. } => (vec![*device], until.unwrap()),
                Object::Grant(g) => {
                    let (Grantee::Device(a), Target::Device(b)) = (&g.from, &g.target) else { unreachable!() };
                    (vec![*a, *b], g.until.unwrap())
                }
                _ => unreachable!(),
            };
            with_view(NOW, |v| {
                let w = Words { view: v, asker: ASKER, offset: 0 };
                for d in devices {
                    assert!(c.title.contains(&bare(&w.name(&d))), "{}", c.title);
                }
                assert_eq!(c.detail, vec![format!("Until {}", local_time(end, NOW, 0).unwrap())]);
            });
        }
    }

    fn rx(name: &str, b: u8, online: bool) -> AskReceiver {
        AskReceiver { device: [b; 32], name: name.into(), online }
    }

    fn states() -> Vec<AskEvent> {
        let signed = Signed::sign(Object::Freeze { device: DVPS }, PublicKey::ed25519(PHONE), |_| vec![0; 64]);
        let declined = |reason| AskEvent::Declined { phone: "Pixel".into(), reason };
        vec![
            AskEvent::Waiting { offline: vec![] },
            AskEvent::Waiting { offline: vec!["Pixel".into(), "Pixel Fold".into()] },
            AskEvent::Seen { phone: "Pixel".into() },
            AskEvent::Accepted { phone: "Pixel".into(), approval: super::super::Approval::Object(signed) },
            declined(DeclineReason::Declined),
            declined(DeclineReason::WrongNumber),
            AskEvent::Expired,
            AskEvent::Withdrawn,
            declined(DeclineReason::KeyNotCounting),
            declined(DeclineReason::CannotShow),
            declined(DeclineReason::KeyUnusable),
        ]
    }

    fn lines(receivers: &[AskReceiver], interactive: bool) -> Vec<(String, Option<String>)> {
        states()
            .iter()
            .map(|ev| {
                let l = asker_line(ev, receivers, 7, TODAY_1535, 0, interactive);
                (l.main, l.second)
            })
            .collect()
    }

    fn l(main: &str, second: Option<&str>) -> (String, Option<String>) {
        (main.into(), second.map(str::to_string))
    }

    #[test]
    fn asker_lines_for_one_phone() {
        let one = [rx("Pixel", 0x22, false)];
        assert_eq!(
            lines(&one, true),
            vec![
                l("Asking Pixel. Choose 07 on your phone. Esc for other ways.", None),
                l(
                    "Asking Pixel. Choose 07 on your phone. Esc for other ways.",
                    Some("Pixel is offline. It sees this when it is back, until 15:35."),
                ),
                l("Pixel is showing it. Choose 07 on your phone. Esc for other ways.", None),
                l("Accepted on Pixel.", None),
                l("Declined on Pixel. Nothing was signed.", None),
                l("The number chosen on Pixel didn't match. Nothing was signed.", None),
                l("Pixel didn't answer within 10 minutes. Nothing was signed.", None),
                l("Withdrawn. Nothing was signed.", None),
                l("Pixel's owner key doesn't count now. Nothing was used.", None),
                l("Pixel can't show this change, so it can't approve it.", None),
                l("Pixel's owner key doesn't count now. Nothing was used.", None),
            ]
        );
        let quiet = lines(&one, false);
        assert_eq!(quiet[0].0, "Asking Pixel. Choose 07 on your phone.");
        assert_eq!(quiet[2].0, "Pixel is showing it. Choose 07 on your phone.");
        assert!(quiet.iter().all(|(m, _)| !m.contains("Esc")));
    }

    #[test]
    fn asker_lines_for_two_phones() {
        let two = [rx("Pixel", 0x22, true), rx("Pixel Fold", 0x23, false)];
        let main = "Asking your phones (Pixel, Pixel Fold). Choose 07 on your phone. Esc for other ways.";
        assert_eq!(
            lines(&two, true),
            vec![
                l(main, None),
                l(main, Some("Your phones (Pixel, Pixel Fold) are offline. They see this when they are back, until 15:35.")),
                l("Pixel is showing it. Choose 07 on your phone. Esc for other ways.", None),
                l("Accepted on Pixel.", None),
                l("Declined on Pixel. Nothing was signed.", None),
                l("The number chosen on Pixel didn't match. Nothing was signed.", None),
                l("Your phones (Pixel, Pixel Fold) didn't answer within 10 minutes. Nothing was signed.", None),
                l("Withdrawn. Nothing was signed.", None),
                l("Pixel's owner key doesn't count now. Nothing was used.", None),
                l("Pixel can't show this change, so it can't approve it.", None),
                l("Pixel's owner key doesn't count now. Nothing was used.", None),
            ]
        );
        // One of two offline: the other can still answer, so no second line.
        let some = asker_line(&AskEvent::Waiting { offline: vec!["Pixel Fold".into()] }, &two, 42, TODAY_1535, 0, true);
        assert_eq!(some.second, None);
        // The end is local, and "today" is the day the ask started.
        let late = asker_line(&AskEvent::Waiting { offline: vec!["Pixel".into()] }, &two[..1], 42, MIDNIGHT, 60, false);
        assert_eq!(late.second.as_deref(), Some("Pixel is offline. It sees this when it is back, until 01:00."));
        assert_eq!(late.main, "Asking Pixel. Choose 42 on your phone.");
        let at_midnight = asker_line(&AskEvent::Waiting { offline: vec!["Pixel".into()] }, &two[..1], 42, MIDNIGHT, 0, true);
        assert_eq!(at_midnight.second.as_deref(), Some("Pixel is offline. It sees this when it is back, until midnight."));
        assert_eq!(ASK_TTL, 600, "the expired line says 10 minutes");
    }

    fn all_strings() -> Vec<String> {
        let mut out = vec![NO_TERMINAL_LINE.to_string()];
        for (_, s, _) in table2() {
            if let Ok(c) = card(&s) {
                out.extend([c.title, c.sub, c.caution, c.question]);
                out.extend(c.detail);
                out.extend(c.warn);
            }
        }
        let one = [rx("Pixel", 0x22, false)];
        let two = [rx("Pixel", 0x22, false), rx("Pixel Fold", 0x23, false)];
        for r in [&one[..], &two[..]] {
            for i in [true, false] {
                for (m, s) in lines(r, i) {
                    out.push(m);
                    out.extend(s);
                }
            }
        }
        out
    }

    /// A bare `\d+[smhdw]\b`, as the W7 check reads it.
    fn bare_duration(s: &str) -> bool {
        let b = s.as_bytes();
        (1..b.len()).any(|i| {
            b"smhdw".contains(&b[i])
                && b[i - 1].is_ascii_digit()
                && b.get(i + 1).map_or(true, |c| !(c.is_ascii_alphanumeric() || *c == b'_'))
        })
    }

    #[test]
    fn no_dashes_zones_or_bare_durations() {
        assert!(bare_duration("in 5m.") && bare_duration("3d") && !bare_duration("5 minutes") && !bare_duration("3dx"));
        let strings = all_strings();
        assert!(strings.len() > 40);
        for t in strings {
            assert!(!t.contains('\u{2014}'), "{t}");
            assert!(!t.contains(" \u{2013} "), "{t}");
            assert!(!t.contains("UTC"), "{t}");
            assert!(!bare_duration(&t), "{t}");
        }
    }

    #[test]
    fn the_pipe_line_is_the_spec_words() {
        assert_eq!(
            NO_TERMINAL_LINE,
            "This needs your approval, and nobody is at this terminal to ask your phone. Run it in a terminal:"
        );
    }
}
