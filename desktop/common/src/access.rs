//! Rules and groups as the window shows them, read from the CLI's
//! `rules --json`, `groups --json` and `--preview --json` (the access brief,
//! section 6; fixtures in desktop/common/access-contract). Nothing here works out who a
//! selector matches: every match list is the CLI's, computed by the one
//! membership function in the core. This only turns those lists into words
//! and builds the argv the window runs.
//!
//! Pure, so it is tested here.

use serde::Serialize;
use serde_json::Value;

/// One side of a rule: `{"type": "group", "name": "servers"}`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sel {
    /// device, group, all, default, pattern, mesh, service, service_group.
    pub kind: String,
    pub name: String,
    /// A service's name (`jellyfin`), for `service` only.
    pub service: String,
    /// A group's stable id (32 hex), when the CLI gives one: rules and
    /// changes name the group by it, so a rename never retargets them.
    pub id: String,
}

impl Sel {
    pub fn of(v: &Value) -> Sel {
        let s = |k: &str| crate::safe_text(v[k].as_str().unwrap_or_default());
        Sel { kind: s("type"), name: s("name"), service: s("service"), id: v["id"].as_str().filter(|i| i.len() == 32 && i.chars().all(|c| c.is_ascii_hexdigit())).unwrap_or_default().to_string() }
    }

    pub fn all() -> Sel {
        Sel { kind: "all".into(), ..Sel::default() }
    }

    pub fn default_set() -> Sel {
        Sel { kind: "default".into(), ..Sel::default() }
    }

    pub fn named(kind: &str, name: &str) -> Sel {
        Sel { kind: kind.into(), name: name.into(), ..Sel::default() }
    }

    /// A group as a side of a rule: by its id when it has one.
    pub fn group(g: &Group) -> Sel {
        Sel { kind: "group".into(), name: g.name.clone(), id: g.id.clone(), ..Sel::default() }
    }

    /// As a rule's sentence shows it: `@all`, `@default`, `servers`,
    /// `web-*`, `jellyfin on nas`.
    pub fn word(&self) -> String {
        match self.kind.as_str() {
            "all" => "@all".into(),
            "default" => "@default".into(),
            "service" if !self.service.is_empty() => format!("{} on {}", self.service, self.name),
            _ => self.name.clone(),
        }
    }

    /// As the CLI takes it on the command line (section 5): `@all` (never a
    /// bare `*`, which a shell would expand), `@default`, or the name.
    pub fn arg(&self) -> String {
        match self.kind.as_str() {
            "all" => "@all".into(),
            "default" => "@default".into(),
            "service" if !self.service.is_empty() => format!("{}/{}", self.name, self.service),
            "group" | "service_group" if !self.id.is_empty() => format!("group:{}", self.id),
            _ => self.name.clone(),
        }
    }

    /// The kind, as a picker labels it: "laptops (group)".
    pub fn label(&self) -> String {
        match self.kind.as_str() {
            "all" => "@all (everyone)".into(),
            "default" => "@default (ungrouped)".into(),
            "group" => format!("{} (group)", self.name),
            "pattern" => format!("{} (pattern)", self.name),
            "device" => format!("{} (device)", self.name),
            _ => self.word(),
        }
    }

    /// A set tunlion computes, or a pattern: its matches are named in the
    /// row, as the design draws `web-1, web-2 → pop-os`.
    fn names_shown(&self) -> bool {
        matches!(self.kind.as_str(), "pattern" | "default")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What `revoke` (and `pending confirm`) takes.
    pub name: String,
    pub never: bool,
    pub who: Sel,
    pub verb: String,
    pub on: Sel,
    /// Unix seconds; None: until revoked.
    pub until: Option<u64>,
    pub who_matches: Vec<String>,
    pub on_matches: Vec<String>,
    /// Never-rules that cut this grant now, by name.
    pub overridden_by: Vec<String>,
    pub sentence: String,
    pub signed_by: String,
    /// counts, queued, ended, revoked.
    pub state: String,
    /// Its verb routes an exit prefix: the CLI's `exit` (the core's rule),
    /// never read here from the verb's text.
    pub exit: bool,
}

fn names(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(crate::safe_text)).collect()
}

/// `rules --json`. None: the CLI has no such command, or said no.
pub fn rules(v: &Value) -> Option<Vec<Rule>> {
    if v["ok"].as_bool() != Some(true) {
        return None;
    }
    Some(
        v["rules"]
            .as_array()?
            .iter()
            .filter_map(|row| {
                Some(Rule {
                    name: row["name"].as_str()?.to_string(),
                    never: row["kind"].as_str() == Some("never"),
                    who: Sel::of(&row["who"]),
                    verb: row["verb"].as_str()?.to_string(),
                    on: Sel::of(&row["on"]),
                    until: row["until"].as_u64(),
                    who_matches: names(&row["who_matches"]),
                    on_matches: names(&row["on_matches"]),
                    overridden_by: names(&row["overridden_by"]),
                    sentence: crate::clean_line(row["sentence"].as_str().unwrap_or_default()),
                    signed_by: row["signed_by"].as_str().unwrap_or_default().to_string(),
                    state: row["state"].as_str().unwrap_or("counts").to_string(),
                    exit: row["exit"].as_bool() == Some(true),
                })
            })
            .collect(),
    )
}

/// What the rule form may offer, as the CLI says it (`rules --json`
/// `forms`, from the checks `grant` and `never` run): for a grant, each
/// verb (`route` for any `route:CIDR`) with the kinds of `on` it takes; for
/// a never, its verbs and the kinds of `on`. Nothing is decided here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Forms {
    pub grant: Vec<(String, Vec<String>)>,
    pub never_verbs: Vec<String>,
    pub never_on: Vec<String>,
}

impl Forms {
    /// May the form offer `verb` (`never`: in a never)?
    pub fn verb_ok(&self, never: bool, verb: &str) -> bool {
        if never { self.never_verbs.iter().any(|v| v == verb) } else { self.grant.iter().any(|(v, _)| v == Self::key(verb)) }
    }

    /// May it offer `on` (a side of `kind`, in the words of a rule side's
    /// `type`) with `verb`?
    pub fn on_ok(&self, never: bool, verb: &str, kind: &str) -> bool {
        if never {
            return self.never_on.iter().any(|k| k == kind);
        }
        self.grant.iter().find(|(v, _)| v == Self::key(verb)).is_some_and(|(_, on)| on.iter().any(|k| k == kind))
    }

    fn key(verb: &str) -> &str {
        if verb.starts_with("route:") { "route" } else { verb }
    }
}

/// `rules --json` `forms`. None: the CLI gave none.
pub fn forms(v: &Value) -> Option<Forms> {
    let f = v.get("forms")?;
    let list = |x: &Value| x.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>();
    Some(Forms {
        grant: f["grant"].as_object()?.iter().map(|(k, on)| (k.clone(), list(on))).collect(),
        never_verbs: list(&f["never"]["verbs"]),
        never_on: list(&f["never"]["on"]),
    })
}

/// The kind of `on` a picked side is, in the words of a rule side's
/// `type`: a group of services is `service_group`.
pub fn on_kind(sel: &Sel, groups: &[Group]) -> String {
    if sel.kind == "group" && groups.iter().any(|g| g.name == sel.name && g.kind == "services") {
        return "service_group".into();
    }
    sel.kind.clone()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Its stable id (32 hex); "" for @default and @all.
    pub id: String,
    /// Its name as shown; while two renames dispute it, the names joined
    /// with " / " (`disputed`).
    pub name: String,
    pub disputed: bool,
    pub kind: String,
    /// @default and @all: tunlion computes them; read-only.
    pub computed: bool,
    pub members: Vec<String>,
    /// The rules that name it, by name.
    pub rules: Vec<String>,
}

/// `groups --json`. None: the CLI has no such command, or said no.
pub fn groups(v: &Value) -> Option<Vec<Group>> {
    if v["ok"].as_bool() != Some(true) {
        return None;
    }
    Some(
        v["groups"]
            .as_array()?
            .iter()
            .filter_map(|g| {
                let disputed = g["name"].is_null() && g["names"].is_array();
                let name = if disputed { names(&g["names"]).join(" / ") } else { crate::safe_text(g["name"].as_str()?) };
                Some(Group {
                    id: g["id"].as_str().filter(|i| i.len() == 32 && i.chars().all(|c| c.is_ascii_hexdigit())).unwrap_or_default().to_string(),
                    disputed,
                    computed: g["computed"].as_bool().unwrap_or(name.starts_with('@')),
                    name,
                    kind: g["kind"].as_str().unwrap_or("devices").to_string(),
                    members: names(&g["members"]),
                    rules: names(&g["rules"]),
                })
            })
            .collect(),
    )
}

/// One device gaining or losing one verb on one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub device: String,
    pub on: String,
    pub verb: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Preview {
    pub gains: Vec<Change>,
    pub loses: Vec<Change>,
    pub sentence: String,
    /// What the new rule's sides match now, when the CLI says (optional).
    pub who_matches: Option<Vec<String>>,
    pub on_matches: Option<Vec<String>>,
}

/// The CLI's own sentence for a refusal, or a plain one.
pub fn refusal(v: &Value) -> String {
    crate::cli_error(v).unwrap_or_else(|| "tunlion could not work out the effect.".into())
}

/// `... --preview --json`: the effect, or why there is none.
pub fn preview(v: &Value) -> Result<Preview, String> {
    if v["ok"].as_bool() != Some(true) {
        return Err(refusal(v));
    }
    let ch = |k: &str| -> Vec<Change> {
        v[k].as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| Some(Change { device: c["device"].as_str()?.into(), on: c["on"].as_str()?.into(), verb: c["verb"].as_str()?.into() }))
            .collect()
    };
    let opt = |k: &str| v.get(k).filter(|x| x.is_array()).map(names);
    Ok(Preview { gains: ch("gains"), loses: ch("loses"), sentence: v["sentence"].as_str().unwrap_or_default().into(), who_matches: opt("who_matches"), on_matches: opt("on_matches") })
}

/// The one verb table both apps word rules with: (verb, phrase, preposition),
/// from desktop/common/access-contract/verbs.json, which Android generates its table
/// from too. "route:" stands for every route, its phrase with `{cidr}`.
fn verb_table() -> &'static [(String, String, String)] {
    static T: std::sync::OnceLock<Vec<(String, String, String)>> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let v: Value = serde_json::from_str(include_str!("../access-contract/verbs.json")).expect("verbs.json");
        v["verbs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| Some((r["verb"].as_str()?.to_string(), r["phrase"].as_str()?.to_string(), r["prep"].as_str()?.to_string())))
            .collect()
    })
}

fn verb_row(verb: &str) -> Option<&'static (String, String, String)> {
    let t = verb_table();
    t.iter().find(|r| r.0 == verb).or_else(|| verb.starts_with("route:").then(|| t.iter().find(|r| r.0 == "route:")).flatten())
}

/// The verb as a rule's sentence says it: "open a shell", "route 10.0.0.0/8".
pub fn verb_phrase(verb: &str) -> String {
    match verb_row(verb) {
        Some(r) => r.1.replace("{cidr}", verb.strip_prefix("route:").unwrap_or_default()),
        None => verb.to_string(),
    }
}

/// The word between the verb and its target: "send files to", "open a
/// shell on".
pub fn prep(verb: &str) -> &'static str {
    verb_row(verb).map_or("on", |r| r.2.as_str())
}

/// The verbs the composer offers, in its order.
pub const VERBS: [&str; 4] = ["shell", "files", "folders", "connect"];

/// The grant verb that lets a device use a prefix: `route:192.168.1.0/24`.
pub fn route_verb(cidr: &str) -> String {
    format!("route:{}", cidr.trim())
}

/// The composer's confirmation for a sentence whose verb is an exit route
/// (`exit`: the CLI's word on the prefix), naming what it gives; None for any
/// other verb.
pub fn exit_line(exit: bool, who: Option<&Sel>, on: Option<&Sel>) -> Option<String> {
    if !exit {
        return None;
    }
    let who = who.filter(|w| !w.name.is_empty() || w.kind != "pattern").map_or_else(|| "who you pick".to_string(), Sel::word);
    let on = on.map_or_else(|| "this device".to_string(), Sel::word);
    Some(format!("This makes {on} an exit node: all internet traffic from {who} goes out through it, not just one network."))
}

/// The words between the two sides: "may open a shell on"; a never rule's
/// "never" is its own tag, so here only "open a shell on".
pub fn middle(r: &Rule) -> String {
    let v = format!("{} {}", verb_phrase(&r.verb), prep(&r.verb));
    if r.never { v } else { format!("may {v}") }
}

/// The rule as one sentence, as every row draws it: the core's own words
/// (the CLI's `sentence`), "everyone may open a shell on servers", "everyone,
/// including paired people, never opens a shell on servers"; worded here only
/// when the core gave none.
pub fn sentence(r: &Rule) -> String {
    if !r.sentence.is_empty() {
        return r.sentence.clone();
    }
    let kind = if r.never { "never" } else { "may" };
    format!("{} {kind} {} {} {}", r.who.word(), verb_phrase(&r.verb), prep(&r.verb), r.on.word())
}

fn plural(n: usize) -> String {
    if n == 1 { "1 device".into() } else { format!("{n} devices") }
}

fn side_words(sel: &Sel, matches: &[String], left: bool) -> String {
    if sel.names_shown() && !matches.is_empty() && matches.len() <= 3 {
        return matches.join(", ");
    }
    if left { plural(matches.len()) } else { matches.len().to_string() }
}

/// The live match counts on a row: "5 devices → 2", "web-1, web-2 → pop-os".
pub fn reach(r: &Rule) -> String {
    format!("{} → {}", side_words(&r.who, &r.who_matches, true), side_words(&r.on, &r.on_matches, false))
}

/// The never-rules that cut a grant now, as its row says it: "except
/// guests (never)". Empty when none does.
pub fn except(r: &Rule, all: &[Rule]) -> String {
    let who: Vec<String> = r.overridden_by.iter().filter_map(|n| all.iter().find(|x| &x.name == n)).map(|x| x.who.word()).collect();
    if who.is_empty() { String::new() } else { format!("except {} (never)", who.join(", ")) }
}

/// The devices a grant is cut for: the never-rules' matches that are on
/// its own who side.
pub fn overridden_for(r: &Rule, all: &[Rule]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for x in r.overridden_by.iter().filter_map(|n| all.iter().find(|x| &x.name == n)) {
        for d in &x.who_matches {
            if r.who_matches.contains(d) && !out.contains(d) {
                out.push(d.clone());
            }
        }
    }
    out
}

/// The expanded row: exactly who and what the rule matches now.
pub fn detail(r: &Rule, all: &[Rule]) -> Vec<String> {
    let list = |v: &[String]| if v.is_empty() { "none now".to_string() } else { v.join(", ") };
    let mut who = format!("Who ({}): {}", r.who_matches.len(), list(&r.who_matches));
    if r.who.kind == "pattern" {
        who = format!("Pattern {} matches {} now: {}", r.who.name, plural(r.who_matches.len()), list(&r.who_matches));
    }
    let mut on = format!("On ({}): {}", r.on_matches.len(), list(&r.on_matches));
    if r.on.kind == "default" {
        on = format!("@default matches {} now: {}", plural(r.on_matches.len()), list(&r.on_matches));
    }
    let mut out = vec![who, on];
    let cut = overridden_for(r, all);
    if !cut.is_empty() {
        out.push(format!("Overridden for: {}", cut.join(", ")));
    }
    if r.never {
        out.push("Wins over every grant.".into());
    }
    out
}

/// "until Fri 18:00" within the week, "until 11 Dec 18:00" after it.
pub fn until_words(t: u64, now: u64) -> String {
    use chrono::TimeZone;
    let Some(at) = chrono::Local.timestamp_opt(t as i64, 0).single() else { return String::new() };
    if t <= now {
        return format!("ended {}", at.format("%H:%M"));
    }
    if t - now < 6 * 86_400 {
        format!("until {}", at.format("%a %H:%M"))
    } else {
        format!("until {}", at.format("%-d %b %H:%M"))
    }
}

/// The rules the list shows: those that count, then those waiting for
/// owner proof. Ended and revoked ones are history, not rules.
pub fn shown(all: &[Rule]) -> Vec<&Rule> {
    let mut v: Vec<&Rule> = all.iter().filter(|r| r.state == "counts").collect();
    v.extend(all.iter().filter(|r| r.state == "queued"));
    v
}

/// The composer's end choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    Revoked,
    Hour,
    /// The end of the working week: Friday 18:00, local.
    Friday,
}

pub const UNTILS: [Until; 3] = [Until::Revoked, Until::Hour, Until::Friday];

impl Until {
    pub fn at(self, now: u64) -> Option<u64> {
        match self {
            Until::Revoked => None,
            Until::Hour => Some(now + 3600),
            Until::Friday => Some(next_friday_six(now)),
        }
    }

    pub fn label(self, now: u64) -> String {
        match self {
            Until::Revoked => "until revoked".into(),
            Until::Hour => "for 1 hour".into(),
            Until::Friday => until_words(next_friday_six(now), now),
        }
    }
}

/// The next Friday 18:00 local, today when it is Friday before 18:00.
fn next_friday_six(now: u64) -> u64 {
    use chrono::{Datelike, TimeZone};
    let Some(n) = chrono::Local.timestamp_opt(now as i64, 0).single() else { return now + 86_400 };
    for d in 0..8 {
        let day = n.date_naive() + chrono::Duration::days(d);
        if day.weekday() != chrono::Weekday::Fri {
            continue;
        }
        if let Some(t) = day.and_hms_opt(18, 0, 0).and_then(|x| chrono::Local.from_local_datetime(&x).single()) {
            let t = t.timestamp() as u64;
            if t > now {
                return t;
            }
        }
    }
    now + 7 * 86_400
}

/// The composer's sentence, picked word by word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub never: bool,
    pub who: Sel,
    pub verb: String,
    pub on: Sel,
    /// Unix seconds; never-rules have no end.
    pub until: Option<u64>,
}

impl Draft {
    /// Ready to preview: both sides named.
    pub fn complete(&self) -> bool {
        !self.who.arg().trim().is_empty() && !self.on.arg().trim().is_empty() && !self.verb.is_empty()
    }

    pub fn sentence(&self) -> String {
        let kind = if self.never { "never" } else { "may" };
        format!("{} {kind} {} {} {}", self.who.word(), verb_phrase(&self.verb), prep(&self.verb), self.on.word())
    }
}

/// `grant WHO VERB --on WHAT [--until T] [--preview] --json`, or `never ...`
/// (which has no end). The selectors are whole argv items: nothing passes
/// through a shell.
pub fn draft_args(d: &Draft, preview: bool) -> Vec<String> {
    let mut a = vec![if d.never { "never" } else { "grant" }.to_string(), d.who.arg(), d.verb.clone(), "--on".into(), d.on.arg()];
    if let (false, Some(t)) = (d.never, d.until) {
        a.extend(["--until".into(), t.to_string()]);
    }
    if preview {
        a.push("--preview".into());
    }
    a.push("--json".into());
    a
}

/// The same grant, ending an hour after its end (or now), for Extend; the
/// old one is revoked after it.
pub fn extend_args(r: &Rule, now: u64) -> Vec<Vec<String>> {
    let d = Draft { never: false, who: r.who.clone(), verb: r.verb.clone(), on: r.on.clone(), until: Some(r.until.unwrap_or(now).max(now) + 3600) };
    vec![draft_args(&d, false), revoke_args(&r.name)]
}

/// The rule `was` as the CLI lists it now (`listed`, a `rules --json` read
/// just before acting): itself while it counts or is queued; once revoked or
/// ended, the one rule that replaced it (the same who, verb and on, counting
/// now), as Extend replaces a rule by a new one. None: it is gone, or more
/// than one rule could be it. The page acts on this, never on the id it drew
/// from an older read. Pure.
pub fn current_rule<'a>(listed: &'a [Rule], was: &Rule) -> Option<&'a Rule> {
    let live = |r: &&Rule| r.state == "counts" || r.state == "queued";
    if let Some(r) = listed.iter().filter(live).find(|r| r.name == was.name) {
        return Some(r);
    }
    let same: Vec<&Rule> = listed.iter().filter(live).filter(|r| r.never == was.never && r.who == was.who && r.verb == was.verb && r.on == was.on).collect();
    match same.as_slice() {
        [one] => Some(one),
        _ => None,
    }
}

pub fn revoke_args(name: &str) -> Vec<String> {
    vec!["revoke".into(), name.into(), "--json".into()]
}

/// A queued rule, confirmed with owner proof or discarded: that one item.
pub fn pending_args(confirm: bool, name: &str) -> Vec<String> {
    vec!["pending".into(), if confirm { "confirm" } else { "discard" }.into(), name.into(), "--json".into()]
}

/// A change that takes access away, asked about before it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taking {
    Revoke,
    EndNow,
}

impl Taking {
    /// The question, with the rule in words: "Revoke everyone may open a
    /// shell on servers?", "End laptops may open folders on dovm now?".
    pub fn question(self, r: &Rule) -> String {
        match self {
            Taking::Revoke => format!("Revoke {}?", sentence(r)),
            Taking::EndNow => format!("End {} now?", sentence(r)),
        }
    }

    /// The asked action's button.
    pub fn action(self) -> &'static str {
        match self {
            Taking::Revoke => "Revoke",
            Taking::EndNow => "End now",
        }
    }

    /// What is said once it is done.
    pub fn done(self, r: &Rule) -> String {
        match self {
            Taking::Revoke => format!("Revoked: {}.", sentence(r)),
            Taking::EndNow => format!("Ended now: {}.", sentence(r)),
        }
    }
}

/// What a waiting group change does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitKind {
    Create,
    Add,
    Remove,
    Rename,
}

/// A group change queued for owner proof (`pending list --json`): on a device
/// without primary-device proof, a create, add, remove or rename waits there
/// until it is confirmed or discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// What `pending confirm` and `pending discard` take, in the order they
    /// are confirmed: a create's group first, then its first device.
    pub names: Vec<String>,
    pub kind: WaitKind,
    /// The group's id (32 hex), as the queued item names it.
    pub group_id: String,
    /// The group as shown: a create's own name, else its name here, else
    /// its short id.
    pub group: String,
    /// The device moved (a create's first device); "" for a rename.
    pub device: String,
    /// A rename's new name.
    pub to: String,
}

impl Waiting {
    /// The row's key: its first item's name.
    pub fn key(&self) -> &str {
        self.names.first().map_or("", String::as_str)
    }

    /// The change in words: "Create lab with build-1", "pixel joins laptops",
    /// "build-1 leaves servers", "servers becomes hosts".
    pub fn words(&self) -> String {
        match self.kind {
            WaitKind::Create if self.device.is_empty() => format!("Create {}", self.group),
            WaitKind::Create => format!("Create {} with {}", self.group, self.device),
            WaitKind::Add => format!("{} joins {}", self.device, self.group),
            WaitKind::Remove => format!("{} leaves {}", self.device, self.group),
            WaitKind::Rename => format!("{} becomes {}", self.group, self.to),
        }
    }
}

fn hex32(s: &str) -> bool {
    s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// One queued item as a group change, from the CLI's exact form of it (the
/// item's `summary`): its kind, the group's id, and the device's first key
/// digits (tag, untag) or the name (make, rename). None for any other item.
fn group_item(summary: &str) -> Option<(&'static str, String, String)> {
    let w: Vec<&str> = summary.split(' ').collect();
    let (kind, id, arg) = match w.as_slice() {
        ["make", "group", id, "named", name] => ("make", id, name),
        ["rename", "group", id, "to", name] => ("rename", id, name),
        ["tag", dev, "in", "group", id] => ("tag", id, dev),
        ["untag", dev, "from", "group", id] => ("untag", id, dev),
        _ => return None,
    };
    hex32(id).then(|| (kind, id.to_ascii_lowercase(), crate::safe_text(arg)))
}

/// A device named in a queued item: its name in `groups --json`'s devices
/// (by the key digits the item gives), else the name in the CLI's own
/// sentence ("Put pixel in group ..."), else its key digits.
fn device_named(digits: &str, sentence: &str, devices: &[(String, String)]) -> String {
    let d = digits.to_ascii_lowercase();
    if let Some((name, _)) = devices.iter().find(|(_, key)| d.len() >= 8 && key.to_ascii_lowercase().starts_with(&d)) {
        return name.clone();
    }
    let said = ["Put ", "Take "].iter().find_map(|p| sentence.strip_prefix(p)).and_then(|s| [" in group ", " out of group "].iter().find_map(|m| s.find(m).map(|i| s[..i].to_string())));
    said.map(|s| crate::safe_text(&s)).filter(|s| !s.is_empty()).unwrap_or_else(|| format!("a device (key {d})"))
}

/// `groups --json`'s devices: (name, key).
pub fn devices(v: &Value) -> Vec<(String, String)> {
    v["devices"].as_array().into_iter().flatten().filter_map(|row| Some((crate::safe_text(row["name"].as_str()?), row["key"].as_str()?.to_string()))).collect()
}

/// The name `rules` and `groups --json` call the device with `key` by: the
/// one place the two lists meet (`devices --json` addresses a device by its
/// key name, these by its label). None for no key, or a device not listed.
pub fn rules_name<'a>(devices: &'a [(String, String)], key: &str) -> Option<&'a str> {
    devices.iter().find(|(_, k)| same_key(k, key)).map(|(n, _)| n.as_str())
}

/// The inverse of [`rules_name`]: of `rows` (the window's device rows, each
/// with its key, `key_of`), the one the rules call `name`. Met at the key
/// only, never by comparing a row's key name with the rules' label (two
/// different namings: 8b3d8ed). None when the rules name no such device.
pub fn device_of_rules_name<'a, D>(rows: &'a [D], key_of: impl Fn(&D) -> &str, devices: &[(String, String)], name: &str) -> Option<&'a D> {
    let (_, key) = devices.iter().find(|(n, k)| n == name && !k.is_empty())?;
    rows.iter().find(|d| same_key(key_of(d), key))
}

/// Two device keys are the same key: hex, in either case.
fn same_key(a: &str, b: &str) -> bool {
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

/// The group changes waiting in `pending list --json`, each once: a create
/// is its group with the first devices queued into it. Items that are not
/// group changes are left out.
pub fn waiting(pending: &Value, groups: &[Group], devices: &[(String, String)]) -> Vec<Waiting> {
    if pending["ok"].as_bool() != Some(true) {
        return vec![];
    }
    let items: Vec<(String, (&'static str, String, String), String)> = pending["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| {
            let name = i["name"].as_str().filter(|n| n.len() >= 6 && n.chars().all(|c| c.is_ascii_hexdigit()))?;
            Some((name.to_string(), group_item(i["summary"].as_str()?)?, i["sentence"].as_str().unwrap_or_default().to_string()))
        })
        .collect();
    let shown_as = |id: &str| groups.iter().find(|g| g.id == id).map(|g| g.name.clone()).unwrap_or_else(|| id[..8].to_string());
    let mut out: Vec<Waiting> = items
        .iter()
        .filter(|(_, (kind, ..), _)| *kind == "make")
        .map(|(name, (_, id, group), _)| Waiting { names: vec![name.clone()], kind: WaitKind::Create, group_id: id.clone(), group: group.clone(), device: String::new(), to: String::new() })
        .collect();
    for (name, (kind, id, arg), said) in items.iter().filter(|(_, (kind, ..), _)| *kind != "make") {
        let w = |kind, device: String, to: String| Waiting { names: vec![name.clone()], kind, group_id: id.clone(), group: shown_as(id), device, to };
        match *kind {
            "tag" => match out.iter_mut().find(|c| c.kind == WaitKind::Create && &c.group_id == id) {
                Some(c) => {
                    let d = device_named(arg, said, devices);
                    c.device = if c.device.is_empty() { d } else { format!("{}, {d}", c.device) };
                    c.names.push(name.clone());
                }
                None => out.push(w(WaitKind::Add, device_named(arg, said, devices), String::new())),
            },
            "untag" => out.push(w(WaitKind::Remove, device_named(arg, said, devices), String::new())),
            _ => out.push(w(WaitKind::Rename, String::new(), arg.clone())),
        }
    }
    out
}

/// The create waiting under `name`, if any: Create a group with that name
/// shows it instead of queuing a second one.
pub fn waiting_create<'a>(all: &'a [Waiting], name: &str) -> Option<&'a Waiting> {
    let n = name.trim();
    all.iter().find(|w| w.kind == WaitKind::Create && !n.is_empty() && w.group == n)
}

/// The changes waiting for the group with this id (its view shows them).
pub fn waiting_for_group<'a>(all: &'a [Waiting], id: &str) -> Vec<&'a Waiting> {
    all.iter().filter(|w| w.kind != WaitKind::Create && !id.is_empty() && w.group_id == id).collect()
}

/// The moves waiting for `device` (its page shows them).
pub fn waiting_for_device<'a>(all: &'a [Waiting], device: &str) -> Vec<&'a Waiting> {
    all.iter().filter(|w| matches!(w.kind, WaitKind::Add | WaitKind::Remove) && w.device == device).collect()
}

/// `pending confirm|discard NAME` for each of a waiting change's items, in
/// its order.
pub fn waiting_args(w: &Waiting, confirm: bool) -> Vec<Vec<String>> {
    w.names.iter().map(|n| pending_args(confirm, n)).collect()
}

/// `group NAME add|remove DEVICE [--preview] --json`. Groups are made on
/// first use, so Create a group is an add.
/// How the group verb names a group: its id when it has one, else its name.
pub fn group_ref(g: &Group) -> String {
    if g.id.is_empty() { g.name.clone() } else { g.id.clone() }
}

pub fn group_args(group: &str, add: bool, device: &str, preview: bool) -> Vec<String> {
    let mut a = vec!["group".into(), group.into(), if add { "add" } else { "remove" }.into(), device.into()];
    if preview {
        a.push("--preview".into());
    }
    a.push("--json".into());
    a
}

/// `group ID rename NEW [--preview] --json`: one owner-proof record; in a
/// dispute the same rename settles the name.
pub fn rename_args(group: &str, to: &str, preview: bool) -> Vec<String> {
    let mut a = vec!["group".into(), group.into(), "rename".into(), to.into()];
    if preview {
        a.push("--preview".into());
    }
    a.push("--json".into());
    a
}

/// `group ID delete [--preview] --json`: every member out and every rule
/// that names it revoked, in one owner-proof change (the CLI decides what).
pub fn delete_args(group: &str, preview: bool) -> Vec<String> {
    let mut a = vec!["group".into(), group.into(), "delete".into()];
    if preview {
        a.push("--preview".into());
    }
    a.push("--json".into());
    a
}

/// A delete's confirmation: the CLI's sentence (the members that leave and
/// each rule revoked), then who loses what.
pub fn delete_effect(p: &Preview) -> String {
    format!("{}. {}", p.sentence.trim_end_matches('.'), effect_words(p))
}

/// A rename's effect: who reaches what does not change, only the name.
pub fn rename_effect(p: &Preview, from: &str, to: &str) -> String {
    let moved = !(p.gains.is_empty() && p.loses.is_empty());
    let rest = if moved { effect_words(p) } else { "No device gains or loses access; rules that name it follow the new name.".into() };
    format!("{from} becomes {to}. {rest}")
}

/// A new group's name: why it cannot be one, or None. Names people make
/// never start with @ (that mark is for sets tunlion computes).
pub fn group_name_problem(name: &str, taken: &[Group]) -> Option<String> {
    let n = name.trim();
    if n.is_empty() {
        return Some("Name the group.".into());
    }
    if n.starts_with('@') {
        return Some("Names you make never start with @.".into());
    }
    if n.contains('*') || n.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Some("Use letters, digits and dashes only.".into());
    }
    if taken.iter().any(|g| g.name == n) {
        return Some(format!("{n} already exists: open it to add devices."));
    }
    None
}

/// The effect in words: "mac, pixel, pop-os gain open a shell on dovm,
/// build-1." One sentence per verb and set of targets, gains first.
pub fn effect_words(p: &Preview) -> String {
    let mut out = vec![];
    for (changes, one, many) in [(&p.gains, "gains", "gain"), (&p.loses, "loses", "lose")] {
        // Per verb, each device's targets in the order the CLI gave them.
        let mut per: Vec<(String, String, Vec<String>)> = vec![];
        for c in changes.iter() {
            match per.iter_mut().find(|(v, d, _)| *v == c.verb && *d == c.device) {
                Some((_, _, ons)) => {
                    if !ons.contains(&c.on) {
                        ons.push(c.on.clone());
                    }
                }
                None => per.push((c.verb.clone(), c.device.clone(), vec![c.on.clone()])),
            }
        }
        let mut lines: Vec<(String, Vec<String>, Vec<String>)> = vec![];
        for (verb, dev, ons) in per {
            match lines.iter_mut().find(|(v, o, _)| *v == verb && *o == ons) {
                Some((_, _, devs)) => devs.push(dev),
                None => lines.push((verb, ons, vec![dev])),
            }
        }
        for (verb, ons, devs) in lines {
            let word = if devs.len() == 1 { one } else { many };
            out.push(format!("{} {word} {} {} {}.", devs.join(", "), verb_phrase(&verb), prep(&verb), ons.join(", ")));
        }
    }
    if out.is_empty() { "No device gains or loses access.".into() } else { out.join(" ") }
}

/// A group change's effect, as the device view says it: "If added to
/// laptops: build-1 gains open folders on dovm (until Fri 18:00)." The end
/// is the rule's that names the group, when exactly one says it.
pub fn group_effect(p: &Preview, group: &str, add: bool, device: &str, current: &[String], rules: &[Rule], now: u64) -> String {
    let mut words = effect_words(p);
    // Its move between @default and the named groups, said first (brief 7.3).
    let named: Vec<&String> = current.iter().filter(|g| !g.starts_with('@')).collect();
    if add && named.is_empty() {
        words = format!("{device} leaves @default. {words}");
    } else if !add && named.len() == 1 && named[0] == group {
        words = format!("{device} joins @default. {words}");
    }
    let ends: Vec<u64> = rules
        .iter()
        .filter(|r| !r.never && r.state == "counts" && r.who.kind == "group" && r.who.name == group)
        .filter(|r| p.gains.iter().chain(&p.loses).any(|c| c.verb == r.verb && r.on_matches.contains(&c.on)))
        .filter_map(|r| r.until)
        .collect();
    if let [t] = ends[..] {
        if let Some(stem) = words.strip_suffix('.') {
            words = format!("{stem} ({}).", until_words(t, now));
        }
    }
    format!("If {} {group}: {words}", if add { "added to" } else { "removed from" })
}

/// One "On this device, others can" line, and the rule it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    /// "open a shell", "never open a shell".
    pub what: String,
    /// "5 devices", "guests (1 device)".
    pub who: String,
    /// "From rule: @all may open a shell on servers".
    pub from: String,
    pub never: bool,
    pub rule: String,
}

/// What others may (and may never) do on `device`, from the rules that
/// reach it now.
pub fn others_can(all: &[Rule], device: &str) -> Vec<Other> {
    all.iter()
        .filter(|r| r.state == "counts" && r.on_matches.iter().any(|d| d == device))
        .map(|r| {
            // A grant's reach leaves out the devices a never cuts, so the line
            // never says more than holds.
            let cut = if r.never { 0 } else { overridden_for(r, all).len() };
            let n = plural(r.who_matches.len() - cut);
            Other {
                what: if r.never { format!("never {}", verb_phrase(&r.verb)) } else { verb_phrase(&r.verb) },
                who: if r.never || matches!(r.who.kind.as_str(), "group" | "pattern") { format!("{} ({n})", r.who.word()) } else { n },
                from: format!("From rule: {}", sentence(r)),
                never: r.never,
                rule: r.name.clone(),
            }
        })
        .collect()
}

/// The named groups a device is in; empty means it is in @default.
pub fn groups_of(all: &[Group], device: &str) -> Vec<String> {
    all.iter().filter(|g| !g.computed && g.members.iter().any(|m| m == device)).map(|g| g.name.clone()).collect()
}

/// How a computed set is made, for its read-only view.
pub fn computed_line(name: &str) -> &'static str {
    match name {
        "@default" => "@default: devices in no named group. Computed from membership, so it is read-only.",
        "@all" => "@all: every live member of the mesh, @default plus every named group. Computed, so it is read-only.",
        _ => "Computed by tunlion.",
    }
}

/// One row of "Who can do what", as the window draws it. The field names
/// are the Slint struct's (`RuleRow` in ui/access/model.slint), so the live
/// preview feeds the same rows to the interpreter as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RuleRow {
    pub key: String,
    pub who: String,
    pub never: bool,
    /// "may open a shell on"; a never's "open a shell on".
    pub middle: String,
    pub on: String,
    /// "except guests (never)".
    pub except: String,
    /// "until Fri 18:00", or "".
    pub until: String,
    /// "5 devices → 2".
    pub reach: String,
    pub queued: bool,
    /// It has an end: Extend and End now.
    pub ends: bool,
    /// The expanded lines: exactly who and what it matches now.
    pub detail: Vec<String>,
    pub spoken: String,
    /// The matches as names, each side.
    pub who_names: Vec<String>,
    pub on_names: Vec<String>,
    /// The devices on the who side a never cuts now.
    pub cut: Vec<String>,
    /// The first never-rule that cuts it ("" none), by key.
    pub cut_by: String,
    /// A never's grants it cuts now, by key, and in words.
    pub cuts: Vec<String>,
    pub cuts_words: String,
    /// The head of each side's list: "From", "From pattern web-*", "From @all"; "On", "On @default" likewise.
    pub who_head: String,
    pub on_head: String,
    pub signed_by: String,
    /// "2 h 15 min left" for a rule with an end, else "".
    pub left: String,
}

/// A side's head, led by the side's word as the rule sentence has it
/// ("From @all", "On @all"): the two sides of "everyone may open folders on
/// every device" match the same devices, and unlabelled they read as one
/// row twice.
fn head(s: &Sel, side: &str) -> String {
    match s.kind.as_str() {
        "pattern" => format!("{side} pattern {}", s.name),
        "all" => format!("{side} @all"),
        "default" => format!("{side} @default"),
        _ => side.into(),
    }
}

/// "2 h 15 min left", "45 min left", "3 d left".
pub fn left_words(until: u64, now: u64) -> String {
    if until <= now {
        return String::new();
    }
    let m = (until - now).div_ceil(60);
    if m < 60 {
        format!("{m} min left")
    } else if m < 24 * 60 {
        if m % 60 == 0 { format!("{} h left", m / 60) } else { format!("{} h {} min left", m / 60, m % 60) }
    } else {
        format!("{} d left", m / (24 * 60))
    }
}

/// A never's grants it cuts now, and the words: "Cuts: @all may open a
/// shell on servers, for guest-ipad".
pub fn cuts_of(n: &Rule, all: &[Rule]) -> (Vec<String>, String) {
    if !n.never {
        return (vec![], String::new());
    }
    let mut keys = vec![];
    let mut words = vec![];
    for g in all.iter().filter(|g| g.overridden_by.contains(&n.name)) {
        keys.push(g.name.clone());
        let who: Vec<&String> = n.who_matches.iter().filter(|d| g.who_matches.contains(d)).collect();
        words.push(if who.is_empty() { sentence(g) } else { format!("{}, for {}", sentence(g), who.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ")) });
    }
    let w = if words.is_empty() { String::new() } else { format!("Cuts: {}", words.join("; ")) };
    (keys, w)
}

/// A row's three parts from the core's sentence: who, the middle ("may open
/// a shell on"; a never's "opens a shell on", its never drawn as a tag) and
/// on. None when the sentence does not have that shape.
fn sentence_parts(r: &Rule) -> Option<(String, String, String)> {
    let s = r.sentence.as_str();
    let (who, rest) = if r.never {
        let i = s.find(" never ")?;
        (s[..i].trim_end_matches(','), &s[i + " never ".len()..])
    } else {
        let i = s.find(" may ")?;
        (&s[..i], &s[i + 1..])
    };
    let (k, len) = [" to ", " on ", " through "].iter().filter_map(|p| rest.find(p).map(|k| (k, p.len()))).min()?;
    Some((who.to_string(), rest[..k + len - 1].to_string(), rest[k + len..].to_string()))
}

pub fn rule_row(r: &Rule, all: &[Rule], now: u64) -> RuleRow {
    let (who, middle, on) = sentence_parts(r).unwrap_or_else(|| (r.who.word(), middle(r), r.on.word()));
    let until = r.until.filter(|_| !r.never).map(|t| until_words(t, now)).unwrap_or_default();
    let except = except(r, all);
    let reach = reach(r);
    let mut spoken = sentence(r);
    for part in [&except, &until] {
        if !part.is_empty() {
            spoken.push_str(", ");
            spoken.push_str(part);
        }
    }
    spoken.push_str(&format!(", reaches {}", reach.replace(" → ", " on ")));
    if r.state == "queued" {
        spoken.push_str(", queued, needs owner proof");
    }
    RuleRow {
        key: r.name.clone(),
        who,
        never: r.never,
        middle,
        on,
        except,
        ends: r.until.is_some() && !r.never && r.state == "counts",
        until,
        reach,
        queued: r.state == "queued",
        detail: detail(r, all),
        spoken,
        who_names: r.who_matches.clone(),
        on_names: r.on_matches.clone(),
        cut: overridden_for(r, all),
        cut_by: r.overridden_by.iter().find(|n| all.iter().any(|x| &x.name == *n)).cloned().unwrap_or_default(),
        cuts: cuts_of(r, all).0,
        cuts_words: cuts_of(r, all).1,
        who_head: if r.never && r.who.kind == "all" { "From @all, including paired people".into() } else { head(&r.who, "From") },
        on_head: head(&r.on, "On"),
        signed_by: r.signed_by.clone(),
        left: r.until.filter(|_| !r.never).map(|t| left_words(t, now)).unwrap_or_default(),
    }
}

/// The list's rows, in the list's order.
pub fn rule_rows(all: &[Rule], now: u64) -> Vec<RuleRow> {
    shown(all).into_iter().map(|r| rule_row(r, all, now)).collect()
}

/// The rules that name a group, as rows.
pub fn group_rule_rows(group: &Group, all: &[Rule], now: u64) -> Vec<RuleRow> {
    let by_name = all.iter().filter(|r| group.rules.contains(&r.name));
    let by_sel = all.iter().filter(|r| {
        let names = |s: &Sel| match (s.kind.as_str(), group.name.as_str()) {
            ("all", "@all") | ("default", "@default") => true,
            ("group", g) => if s.id.is_empty() || group.id.is_empty() { s.name == g } else { s.id == group.id },
            _ => false,
        };
        names(&r.who) || names(&r.on)
    });
    let mut seen: Vec<&str> = vec![];
    by_name
        .chain(by_sel)
        .filter(|r| r.state == "counts" || r.state == "queued")
        .filter(|r| {
            let new = !seen.contains(&r.name.as_str());
            seen.push(&r.name);
            new
        })
        .map(|r| rule_row(r, all, now))
        .collect()
}

/// "On this device, others can", as the Slint struct `OtherRow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct OtherRow {
    pub what: String,
    pub who: String,
    pub from: String,
    pub never: bool,
    pub rule: String,
}

pub fn other_rows(all: &[Rule], device: &str) -> Vec<OtherRow> {
    others_can(all, device).into_iter().map(|o| OtherRow { what: o.what, who: o.who, from: o.from, never: o.never, rule: o.rule }).collect()
}

/// A member of the group on show, as the Slint struct `MemberRow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct MemberRow {
    pub name: String,
    pub removable: bool,
}

pub fn member_rows(g: &Group) -> Vec<MemberRow> {
    g.members.iter().map(|m| MemberRow { name: m.clone(), removable: !g.computed }).collect()
}

/// The line under a group's name in its view.
pub fn group_line(g: &Group) -> String {
    if g.computed {
        computed_line(&g.name).to_string()
    } else {
        "Named device group. Changes require owner proof once.".into()
    }
}

/// What a picker offers, in order: the named groups, then @all and
/// @default, then devices; the who side ends with "a pattern…".
pub fn sel_choices(groups: &[Group], devices: &[String], who: bool) -> Vec<Sel> {
    // Who is always devices; a service group is a target only.
    let mut v: Vec<Sel> = groups.iter().filter(|g| !g.computed && (!who || g.kind != "services")).map(Sel::group).collect();
    v.push(Sel::all());
    v.push(Sel::default_set());
    let mut devs: Vec<&String> = devices.iter().collect();
    devs.sort();
    devs.dedup();
    v.extend(devs.into_iter().map(|d| Sel::named("device", d)));
    if who {
        v.push(Sel::named("pattern", ""));
    }
    v
}

/// A picker's label for a choice; an empty pattern is the "a pattern…" entry.
pub fn choice_label(s: &Sel) -> String {
    if s.kind == "pattern" && s.name.is_empty() { "a pattern…".into() } else { s.label() }
}

/// Every device the window knows by name: `@all`'s members and every name a
/// rule matches (a paired person is in no group).
pub fn known_devices(groups: &[Group], rules: &[Rule]) -> Vec<String> {
    let mut v: Vec<String> = groups.iter().filter(|g| g.name == "@all").flat_map(|g| g.members.clone()).collect();
    for r in rules {
        for n in r.who_matches.iter().chain(&r.on_matches) {
            if !v.contains(n) {
                v.push(n.clone());
            }
        }
    }
    v.sort();
    v
}

/// The choices whose name holds `query` (any case). A query with a `*` is a
/// pattern, offered first as one.
pub fn narrow(all: &[Sel], query: &str) -> Vec<Sel> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return all.to_vec();
    }
    let mut v: Vec<Sel> = vec![];
    if q.contains('*') && all.iter().any(|s| s.kind == "pattern") {
        v.push(Sel::named("pattern", query.trim()));
    }
    v.extend(all.iter().filter(|s| !(s.kind == "pattern" && s.name.is_empty())).filter(|s| s.word().to_lowercase().contains(&q) || choice_label(s).to_lowercase().contains(&q)).cloned());
    v
}

/// A choice's live reach, beside it in the picker: "3 devices", "pixel,
/// pop-os"; "" for one device. From `groups --json`'s members only.
pub fn choice_note(s: &Sel, groups: &[Group]) -> String {
    let members = |name: &str| groups.iter().find(|g| g.name == name).map(|g| g.members.clone());
    let m = match s.kind.as_str() {
        "group" => members(&s.name),
        "all" => members("@all"),
        "default" => members("@default"),
        _ => None,
    };
    match m {
        Some(m) if s.kind == "default" && !m.is_empty() && m.len() <= 3 => m.join(", "),
        Some(m) if groups.iter().any(|g| g.name == s.name && g.kind == "services") => if m.len() == 1 { "1 service".into() } else { format!("{} services", m.len()) },
        Some(m) => plural(m.len()),
        None => String::new(),
    }
}

/// A sentence whose sides are the wrong kind, in plain words; None when it
/// fits. The CLI refuses such a rule too; this says so before asking.
pub fn kind_problem(d: &Draft, groups: &[Group]) -> Option<String> {
    let kind = |s: &Sel| match s.kind.as_str() {
        "group" => groups.iter().find(|g| g.name == s.name).map(|g| g.kind.clone()),
        "service" | "service_group" => Some("services".into()),
        _ => Some("devices".into()),
    };
    if kind(&d.who).as_deref() == Some("services") {
        return Some(format!("{} is a group of services; who must be devices.", d.who.word()));
    }
    let on = kind(&d.on)?;
    if d.verb == "connect" && on == "devices" && d.on.kind == "group" {
        return Some(format!("{} is a group of devices; connect needs a service or a service group.", d.on.word()));
    }
    if d.verb != "connect" && on == "services" {
        return Some(format!("{} is a group of services, and {} needs devices. Pick a device or a device group, or choose connect.", d.on.word(), verb_phrase(&d.verb)));
    }
    None
}

/// The effect's two sides apart: (gains, loses), each "" when none.
pub fn effect_parts(p: &Preview) -> (String, String) {
    let one = |gains: bool| {
        let q = Preview { gains: if gains { p.gains.clone() } else { vec![] }, loses: if gains { vec![] } else { p.loses.clone() }, ..Preview::default() };
        if q.gains.is_empty() && q.loses.is_empty() { String::new() } else { effect_words(&q) }
    };
    (one(true), one(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page acts on the rule the CLI lists now: itself, the one rule that
    /// replaced it, or nothing.
    #[test]
    fn a_rule_is_acted_on_as_the_cli_lists_it_now() {
        let v = serde_json::from_str(include_str!("../access-contract/rules.json")).unwrap();
        let all = rules(&v).unwrap();
        let was = all.iter().find(|r| r.state == "counts").unwrap().clone();
        assert_eq!(current_rule(&all, &was).map(|r| r.name.as_str()), Some(was.name.as_str()));
        let mut later = all.clone();
        later.iter_mut().find(|r| r.name == was.name).unwrap().state = "revoked".into();
        let mut next = was.clone();
        next.name = "f".repeat(64);
        later.push(next);
        assert_eq!(current_rule(&later, &was).map(|r| r.name.as_str()), Some("f".repeat(64).as_str()), "the replacement, never the revoked id");
        later.pop();
        assert_eq!(current_rule(&later, &was), None, "gone: nothing to act on");
    }

    /// The rules' name meets a device row at its key only (any case): a row
    /// whose key name happens to equal the rules' label is another device.
    #[test]
    fn a_rules_name_is_the_device_with_its_key() {
        let rules = vec![("studio".to_string(), "AB12".to_string()), ("laptop".to_string(), String::new())];
        // (key name, key)
        let rows = vec![("studio".to_string(), "ffff".to_string()), ("desk-ab12".to_string(), "ab12".to_string())];
        fn key(d: &(String, String)) -> &str {
            &d.1
        }
        assert_eq!(device_of_rules_name(&rows, key, &rules, "studio").map(|d| d.0.as_str()), Some("desk-ab12"));
        assert_eq!(device_of_rules_name(&rows, key, &rules, "laptop"), None, "no key: no device");
        assert_eq!(device_of_rules_name(&rows, key, &rules, "nobody"), None);
        assert_eq!(rules_name(&rules, "ab12"), Some("studio"));
    }

    /// A preview's refusal is read from the CLI's real `--json` failure
    /// envelope through `cli_error`, cleaned; with no message, the fallback.
    #[test]
    fn a_preview_refusal_reads_the_cli_failure_envelope() {
        let env: Value = serde_json::from_str(r#"{"ok":false,"verb":"grant","error":{"code":"usage","exit":2,"message":"no device named \u202ephone"}}"#).unwrap();
        assert_eq!(preview(&env), Err("no device named phone".into()));
        let bare: Value = serde_json::from_str(r#"{"ok":false,"verb":"grant","error":{"code":"usage","exit":2}}"#).unwrap();
        assert_eq!(refusal(&bare), "tunlion could not work out the effect.");
    }

    const RULES: &str = include_str!("../access-contract/rules.json");
    const GROUPS: &str = include_str!("../access-contract/groups.json");
    const PREVIEW: &str = include_str!("../access-contract/preview-grant.json");
    const ADD: &str = include_str!("../access-contract/preview-group-add.json");
    const ERROR: &str = include_str!("../access-contract/error.json");

    fn all() -> Vec<Rule> {
        rules(&serde_json::from_str(RULES).unwrap()).unwrap()
    }

    #[test]
    fn every_rule_reads_as_its_sentence_with_live_counts() {
        let r = all();
        let rows: Vec<(String, String)> = shown(&r).iter().map(|x| (sentence(x), reach(x))).collect();
        assert_eq!(rows[0], ("everyone may open a shell on servers".into(), "10 devices → 2".into()));
        assert_eq!(rows[1], ("guests never open a shell on servers".into(), "1 device → 2".into()));
        assert_eq!(rows[2], ("web-* may send files to @default".into(), "web-1, web-2 → pixel, pop-os".into()));
        assert_eq!(rows[3].1, "3 devices → 1");
        assert_eq!(r[4].state, "queued");
        assert_eq!(shown(&r).last().unwrap().name, r[4].name, "queued rules come after those that count");
    }

    #[test]
    fn a_grant_cut_by_a_never_says_so_and_who_it_is_cut_for() {
        let r = all();
        assert_eq!(except(&r[0], &r), "except guests (never)");
        assert_eq!(except(&r[2], &r), "");
        let d = detail(&r[0], &r);
        assert_eq!(d[0], "Who (10): build-1, dovm, guest-ipad, jane, mac, pixel, pop-os, web-1, web-2, work-macbook-pro");
        assert_eq!(d[1], "On (2): build-1, dovm");
        assert_eq!(d[2], "Overridden for: guest-ipad");
        assert_eq!(detail(&r[1], &r).last().unwrap(), "Wins over every grant.");
        assert!(detail(&r[2], &r)[0].starts_with("Pattern web-* matches 2 devices now"));
    }

    #[test]
    fn the_composer_builds_argv_without_a_shell_star() {
        let d = Draft { never: false, who: Sel::all(), verb: "shell".into(), on: Sel::named("group", "servers"), until: None };
        assert_eq!(draft_args(&d, true), ["grant", "@all", "shell", "--on", "servers", "--preview", "--json"]);
        let n = Draft { never: true, until: Some(5), who: Sel::named("group", "guests"), ..d.clone() };
        assert_eq!(draft_args(&n, false), ["never", "guests", "shell", "--on", "servers", "--json"], "a never has no end");
        let t = Draft { until: Some(1800000000), on: Sel::default_set(), ..d };
        assert_eq!(draft_args(&t, false), ["grant", "@all", "shell", "--on", "@default", "--until", "1800000000", "--json"]);
        assert_eq!(pending_args(true, "ab"), ["pending", "confirm", "ab", "--json"]);
        assert_eq!(group_args("laptops", true, "build-1", true), ["group", "laptops", "add", "build-1", "--preview", "--json"]);
    }

    #[test]
    fn extend_regrants_an_hour_past_the_end_then_revokes_the_old() {
        let r = all();
        let steps = extend_args(&r[3], 1796394900);
        assert_eq!(steps[0], ["grant", &format!("group:{}", r[3].who.id), "folders", "--on", "dovm", "--until", &(1796407200u64 + 3600).to_string(), "--json"]);
        assert_eq!(r[3].who.id.len(), 32, "the rule names its group by id");
        assert_eq!(steps[1], ["revoke", &r[3].name, "--json"]);
    }

    #[test]
    fn the_effect_is_said_before_saving() {
        let p = preview(&serde_json::from_str(PREVIEW).unwrap()).unwrap();
        assert_eq!(effect_words(&p), "mac, pixel, pop-os gain open a shell on build-1, dovm.");
        assert_eq!(preview(&serde_json::from_str(ERROR).unwrap()).unwrap_err(), "refused: that rule was signed by another device and needs owner proof (tunlion pending confirm)");
        assert_eq!(effect_words(&Preview::default()), "No device gains or loses access.");
        let add = preview(&serde_json::from_str(ADD).unwrap()).unwrap();
        let b1 = ["servers".to_string()];
        assert_eq!(group_effect(&add, "laptops", true, "build-1", &b1, &all(), 1796394900).split(" (until").next().unwrap(), "If added to laptops: build-1 gains open folders on dovm");
        assert!(group_effect(&add, "laptops", true, "build-1", &b1, &all(), 1796394900).ends_with(").") );
        assert!(group_effect(&add, "laptops", true, "pop-os", &[], &all(), 1796394900).starts_with("If added to laptops: pop-os leaves @default. "));
        assert!(group_effect(&Preview::default(), "servers", false, "build-1", &b1, &all(), 1796394900).starts_with("If removed from servers: build-1 joins @default. "));
    }

    #[test]
    fn on_this_device_others_can_names_the_rule_it_comes_from() {
        let o = others_can(&all(), "build-1");
        assert_eq!((o[0].what.as_str(), o[0].who.as_str(), o[0].from.as_str()), ("open a shell", "9 devices", "From rule: everyone may open a shell on servers"), "guest-ipad is cut by the never");
        assert_eq!((o[1].what.as_str(), o[1].who.as_str()), ("never open a shell", "guests (1 device)"));
        assert!(o.iter().all(|x| !x.from.contains("sam")), "a queued rule is not access yet");
    }

    #[test]
    fn groups_and_computed_sets() {
        let g = groups(&serde_json::from_str(GROUPS).unwrap()).unwrap();
        assert_eq!(groups_of(&g, "build-1"), ["servers"]);
        assert!(groups_of(&g, "pop-os").is_empty(), "in @default only");
        assert!(g.iter().find(|x| x.name == "@default").unwrap().computed);
        assert_eq!(group_name_problem("@x", &g).unwrap(), "Names you make never start with @.");
        assert!(group_name_problem("servers", &g).is_some());
        assert!(group_name_problem("kids", &g).is_none());
        assert!(group_name_problem("a b", &g).is_some());
    }

    /// A never on @all covers paired people too: its row says so in the
    /// core's words, its who side says so, and a paired person's grant it
    /// cuts says "except @all (never)".
    #[test]
    fn a_never_on_all_reads_everyone_including_paired_people() {
        let v = serde_json::json!({"ok": true, "rules": [
            {"name": "n1", "kind": "never", "who": {"type": "all"}, "verb": "shell", "on": {"type": "device", "name": "build-1", "key": "k"},
             "until": null, "who_matches": ["dovm", "mac"], "on_matches": ["build-1"], "overridden_by": [],
             "sentence": "everyone, including paired people, never opens a shell on build-1", "signed_by": "mac", "state": "counts"},
            {"name": "g1", "kind": "grant", "who": {"type": "device", "name": "sam", "key": "s"}, "verb": "shell", "on": {"type": "device", "name": "build-1", "key": "k"},
             "until": null, "who_matches": [], "on_matches": ["build-1"], "overridden_by": ["n1"],
             "sentence": "sam may open a shell on build-1", "signed_by": "mac", "state": "counts"}]});
        let r = rules(&v).unwrap();
        let rows = rule_rows(&r, 1796394900);
        let never = rows.iter().find(|x| x.key == "n1").unwrap();
        assert_eq!((never.who.as_str(), never.middle.as_str(), never.on.as_str()), ("everyone, including paired people", "opens a shell on", "build-1"));
        assert_eq!(never.who_head, "From @all, including paired people");
        assert_eq!(sentence(&r[0]), "everyone, including paired people, never opens a shell on build-1");
        assert_eq!(rows.iter().find(|x| x.key == "g1").unwrap().except, "except @all (never)");
    }

    #[test]
    fn rows_carry_the_words_the_window_draws() {
        let r = all();
        let rows = rule_rows(&r, 1796394900);
        assert_eq!((rows[0].who.as_str(), rows[0].middle.as_str(), rows[0].on.as_str()), ("everyone", "may open a shell on", "servers"));
        assert_eq!(rows[0].except, "except guests (never)");
        assert_eq!((rows[1].never, rows[1].middle.as_str()), (true, "open a shell on"));
        assert!(rows[3].ends && rows[3].until.starts_with("until "), "{:?}", rows[3]);
        assert!(rows[4].queued && !rows[4].ends);
        let g = groups(&serde_json::from_str(GROUPS).unwrap()).unwrap();
        let servers = g.iter().find(|x| x.name == "servers").unwrap();
        assert_eq!(group_rule_rows(servers, &r, 1796394900).len(), 2);
        let all_set = g.iter().find(|x| x.name == "@all").unwrap();
        assert!(member_rows(all_set).iter().all(|m| !m.removable), "@all is read-only");
        assert_eq!(group_rule_rows(all_set, &r, 1796394900).len(), 1, "the rule that names @all");
        assert_eq!(rows[1].cuts_words, "Cuts: everyone may open a shell on servers, for guest-ipad");
        assert_eq!(rows[1].cuts, [r[0].name.clone()]);
        assert_eq!(rows[0].cut_by, r[1].name);
        assert_eq!((rows[2].who_head.as_str(), rows[2].on_head.as_str()), ("From pattern web-*", "On @default"));
        assert_eq!(rows[3].left, "3 h 25 min left");
        assert_eq!(left_words(1000 + 45 * 60, 1000), "45 min left");
        let j = serde_json::to_value(&rows[0]).unwrap();
        assert!(j.get("never").is_some() && j.get("detail").is_some());
    }

    #[test]
    fn the_composer_narrows_choices_and_refuses_a_kind_clash() {
        let r = all();
        let g = groups(&serde_json::from_str(GROUPS).unwrap()).unwrap();
        let who = sel_choices(&g, &known_devices(&g, &r), true);
        assert!(who.iter().all(|s| s.name != "web-services"), "who is devices only");
        let on = sel_choices(&g, &known_devices(&g, &r), false);
        assert!(on.iter().any(|s| s.name == "web-services"));
        let lap = narrow(&who, "lap");
        assert_eq!(lap.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["laptops"]);
        let star = narrow(&who, "web-*");
        assert_eq!((star[0].kind.as_str(), star[0].name.as_str()), ("pattern", "web-*"), "a typed pattern comes first");
        assert_eq!(narrow(&who, "").len(), who.len());
        let d = Draft { never: false, who: Sel::named("group", "laptops"), verb: "shell".into(), on: Sel::named("group", "web-services"), until: None };
        assert_eq!(kind_problem(&d, &g).unwrap(), "web-services is a group of services, and open a shell needs devices. Pick a device or a device group, or choose connect.");
        let c = Draft { verb: "connect".into(), on: Sel::named("group", "servers"), ..d.clone() };
        assert_eq!(kind_problem(&c, &g).unwrap(), "servers is a group of devices; connect needs a service or a service group.");
        assert_eq!(kind_problem(&Draft { on: Sel::named("group", "servers"), ..d }, &g), None);
        assert_eq!(choice_note(&Sel::named("group", "laptops"), &g), "3 devices");
        assert_eq!(choice_note(&Sel::default_set(), &g), "pixel, pop-os");
        assert_eq!(choice_note(&Sel::all(), &g), "10 devices");
        assert_eq!(choice_note(&Sel::named("device", "dovm"), &g), "");
        let p = preview(&serde_json::from_str(include_str!("../access-contract/preview-never.json")).unwrap()).unwrap();
        assert_eq!(effect_parts(&p), (String::new(), "guest-ipad loses open a shell on build-1, dovm.".to_string()));
    }

    #[test]
    fn every_verb_is_worded_from_the_one_table() {
        assert_eq!((verb_phrase("files"), prep("files")), ("send files".to_string(), "to"));
        assert_eq!((verb_phrase("shell"), prep("shell")), ("open a shell".to_string(), "on"));
        assert_eq!((verb_phrase("route:10.0.0.0/8"), prep("route:10.0.0.0/8")), ("route 10.0.0.0/8".to_string(), "via"));
        let p = Preview { gains: vec![Change { device: "web-1".into(), on: "pop-os".into(), verb: "files".into() }], ..Preview::default() };
        assert_eq!(effect_words(&p), "web-1 gains send files to pop-os.");
        assert!(VERBS.iter().all(|v| verb_table().iter().any(|r| r.0 == *v)), "every composer verb is in verbs.json");
    }

    #[test]
    fn an_exit_prefix_is_named_as_an_exit_node_everywhere() {
        let phone = Sel::named("device", "phone");
        let studio = Sel::named("device", "studio");
        for cidr in ["0.0.0.0/0", "::/0"] {
            let v = route_verb(cidr);
            assert_eq!((verb_phrase(&v), prep(&v)), ("send all internet traffic (exit node)".to_string(), "via"));
            let d = Draft { never: false, who: phone.clone(), verb: v.clone(), on: studio.clone(), until: None };
            assert_eq!(d.sentence(), "phone may send all internet traffic (exit node) via studio");
            assert_eq!(exit_line(true, Some(&phone), Some(&studio)).as_deref(), Some("This makes studio an exit node: all internet traffic from phone goes out through it, not just one network."));
            assert!(exit_line(true, None, Some(&studio)).unwrap().contains("from who you pick"));
        }
        assert_eq!(exit_line(false, Some(&phone), Some(&studio)), None);
        let d = Draft { never: false, who: phone, verb: route_verb("192.168.1.0/24"), on: studio, until: None };
        assert_eq!(draft_args(&d, true), ["grant", "phone", "route:192.168.1.0/24", "--on", "studio", "--preview", "--json"]);
        assert_eq!(d.sentence(), "phone may route 192.168.1.0/24 via studio");
    }

    #[test]
    fn groups_are_named_by_id_and_a_disputed_name_shows_both() {
        let id = "0123456789abcdef0123456789abcdef";
        let g = groups(&serde_json::json!({"ok": true, "groups": [
            {"id": id, "name": null, "names": ["alpha", "beta"], "kind": "devices", "members": ["dovm"], "rules": []},
            {"name": "@default", "kind": "devices", "computed": true, "members": []}
        ]})).unwrap();
        assert_eq!((g[0].name.as_str(), g[0].disputed, g[0].id.as_str()), ("alpha / beta", true, id));
        assert_eq!(group_ref(&g[0]), id);
        assert_eq!(group_ref(&g[1]), "@default");
        let d = Draft { never: false, who: Sel::group(&g[0]), verb: "shell".into(), on: Sel::group(&g[0]), until: None };
        assert_eq!(draft_args(&d, false), ["grant", &format!("group:{id}"), "shell", "--on", &format!("group:{id}"), "--json"]);
        assert_eq!(Sel::of(&serde_json::json!({"type": "group", "name": "x", "id": "nothex"})).id, "", "a malformed id is not used");
    }

    #[test]
    fn a_rename_says_what_patterns_lose_when_the_name_moves() {
        let p = Preview { loses: vec![Change { device: "dovm".into(), on: "build-1".into(), verb: "shell".into() }], ..Preview::default() };
        assert_eq!(rename_effect(&p, "servers", "hosts"), "servers becomes hosts. dovm loses open a shell on build-1.");
        assert_eq!(rename_effect(&Preview::default(), "servers", "hosts"), "servers becomes hosts. No device gains or loses access; rules that name it follow the new name.");
        assert_eq!(rename_args("0123", "hosts", true), ["group", "0123", "rename", "hosts", "--preview", "--json"]);
    }

    #[test]
    fn a_delete_says_the_clis_sentence_then_who_loses_what() {
        let p = preview(&serde_json::from_str(include_str!("../access-contract/preview-group-delete.json")).unwrap()).unwrap();
        assert_eq!(
            delete_effect(&p),
            "Delete servers: build-1, dovm leave it; the 2 rules that name it are revoked: \"everyone may open a shell on servers\", \"guests never open a shell on servers\". mac loses open a shell on build-1, dovm."
        );
        assert_eq!(delete_args("0123", true), ["group", "0123", "delete", "--preview", "--json"]);
        assert_eq!(delete_args("0123", false), ["group", "0123", "delete", "--json"]);
    }

    #[test]
    fn waiting_group_changes_are_read_from_pending_once_each() {
        let g = groups(&serde_json::from_str(GROUPS).unwrap()).unwrap();
        let devs = devices(&serde_json::from_str(GROUPS).unwrap());
        let p: Value = serde_json::from_str(include_str!("../access-contract/pending-groups.json")).unwrap();
        let w = waiting(&p, &g, &devs);
        let words: Vec<String> = w.iter().map(Waiting::words).collect();
        assert_eq!(words, ["Create media with pixel", "pixel joins laptops", "build-1 leaves servers", "servers becomes hosts"], "the grant is not a group change");
        assert_eq!(w[0].names, ["1a".repeat(32), "2b".repeat(32)], "a create confirms its group, then its first device");
        assert_eq!(waiting_args(&w[0], true), [pending_args(true, &"1a".repeat(32)), pending_args(true, &"2b".repeat(32))]);
        assert_eq!(waiting_args(&w[1], false), [pending_args(false, &"3c".repeat(32))]);
        assert_eq!(waiting_create(&w, "media").map(Waiting::key), Some("1a".repeat(32).as_str()));
        assert!(waiting_create(&w, "laptops").is_none() && waiting_create(&w, "").is_none());
        let servers = g.iter().find(|x| x.name == "servers").unwrap();
        assert_eq!(waiting_for_group(&w, &servers.id).iter().map(|x| x.words()).collect::<Vec<_>>(), ["build-1 leaves servers", "servers becomes hosts"]);
        assert_eq!(waiting_for_device(&w, "pixel").iter().map(|x| x.words()).collect::<Vec<_>>(), ["pixel joins laptops"], "a create shows on the Groups page");
        assert!(waiting(&serde_json::json!({"ok": false}), &g, &devs).is_empty());
    }

    /// The shape the CLI printed on build-1 (0.9.9) for `group lab add
    /// scratch-b` run twice on a device without primary-device proof.
    #[test]
    fn the_cli_queue_for_a_create_twice_reads_as_two_creates() {
        let p = serde_json::json!({"count":4,"needs_review":false,"ok":true,"items":[
            {"kind":"groupmake","name":"722361de970ecd86b9eb94261ef1f4834ac1e7b54a068595e48714b9b17f5b10","note":"queued just now","queued_by_name":"scratch-b","sentence":"Make the group lab","summary":"make group 18ca1e418d64b8b13e84711fbee84805 named lab"},
            {"kind":"tag","name":"4963efa2bd83e5fd4bf51b76e5427ca490af6dd75884f2cc7c9efef9efc2f5a8","note":"queued just now","queued_by_name":"scratch-b","sentence":"Put scratch-b in group 18ca1e41","summary":"tag c9218d28 in group 18ca1e418d64b8b13e84711fbee84805"},
            {"kind":"groupmake","name":"36d864aa13d8d276ef6a689d2ccf9f8562da1ac5279c0002985172a2cce453f2","note":"queued just now","queued_by_name":"scratch-b","sentence":"Make the group lab","summary":"make group ae3fd6cda1c380130c8d491dcc47840d named lab"},
            {"kind":"tag","name":"9d8835e298557942c08d5094c06a45974bd959b696dd822a5188fd5e706a271e","note":"queued just now","queued_by_name":"scratch-b","sentence":"Put scratch-b in group ae3fd6cd","summary":"tag c9218d28 in group ae3fd6cda1c380130c8d491dcc47840d"}]});
        // No device list: the name comes from the CLI's sentence.
        let w = waiting(&p, &[], &[]);
        assert_eq!(w.iter().map(Waiting::words).collect::<Vec<_>>(), ["Create lab with scratch-b", "Create lab with scratch-b"]);
        assert_eq!(w[1].names.len(), 2);
        let devs = [("scratch-b".to_string(), "c9218d287b262289c172206178d449e76887202884bb067cd11ec723e9c4285d".to_string())];
        assert_eq!(waiting(&p, &[], &devs)[0].device, "scratch-b");
    }

    #[test]
    fn revoke_and_end_now_ask_with_the_rule_in_words() {
        let r = all();
        assert_eq!(Taking::Revoke.question(&r[0]), "Revoke everyone may open a shell on servers?");
        assert_eq!(Taking::EndNow.question(&r[3]), "End laptops may open folders on dovm now?");
        assert_eq!((Taking::Revoke.action(), Taking::EndNow.action()), ("Revoke", "End now"));
        assert_eq!(Taking::EndNow.done(&r[3]), "Ended now: laptops may open folders on dovm.");
    }
}
