//! Rules and groups in the app window (the access brief, section 7): the
//! Rules page, the composer, the Groups page and a device's groups. It reads
//! `rules --json` and `groups --json`, asks `--preview --json` before every
//! change, and runs one CLI verb per change: `grant`/`never` (Save),
//! `revoke`, `pending confirm|discard NAME`, `group NAME add|remove DEVICE`,
//! `group ID rename NEW` and `group ID delete`.
//! It reads `pending list --json` too: a group change queued for owner proof
//! shows where it applies, with the queued rule's Confirm and Discard.
//! The words and argv come from tunlion_desktop_common::access; nothing here
//! works out who a rule reaches.

use super::{Ctx, State};
use crate::window_model as wm;
use crate::{Access, AppWindow, Choice, ExitRow, MemberRow, OtherRow, RouteRow, RuleRow, UseRow, WaitRow};
use serde_json::Value;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::time::Duration;
use tunlion_desktop_common as common;
use tunlion_desktop_common::access as ax;

/// A group change waiting for Save: where it shows ("group", "device",
/// "create", "rename", "delete"), and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Move {
    pub at: &'static str,
    /// A rename's new name ("" for a membership move).
    pub rename: String,
    /// The group as shown, and as the group verb names it (its id).
    pub group: String,
    pub group_ref: String,
    pub device: String,
    pub add: bool,
}

#[derive(Debug, Default)]
pub(super) struct AccessState {
    /// None: the CLI has no `rules`/`groups` (or did not answer).
    pub rules: Option<Vec<ax::Rule>>,
    /// What the form may offer, as the CLI says (`rules --json` `forms`):
    /// None offers every choice.
    pub forms: Option<ax::Forms>,
    pub groups: Option<Vec<ax::Group>>,
    pub composing: bool,
    pub never: bool,
    pub who: Option<ax::Sel>,
    /// An index into `verbs()`: the fixed verbs, then `routes`.
    pub verb: usize,
    /// The prefixes this composer offers as `route:CIDR` verbs, after the
    /// fixed ones, each with the CLI's `exit`: the router's
    /// (`wm::composer_routes`), when Share with… or Use a network opened it.
    pub routes: Vec<tunlion_desktop_common::api_types::RouteOffer>,
    pub on: Option<ax::Sel>,
    pub until: usize,
    pub patterning: bool,
    pub pattern: String,
    /// The effect before saving: (0 none, 1 working, 2 ready, 3 refused,
    /// its words), and the argv it is the effect of: Save runs only that.
    pub effect: (i32, String),
    pub effect_for: Option<Vec<String>>,
    pub matches: String,
    /// Previews are numbered: an answer for an older draft is dropped.
    pub asked: u64,
    /// The group on show on the Groups page.
    pub group: String,
    pub creating: bool,
    pub rename_problem: String,
    pub new_name: String,
    pub new_device: Option<String>,
    pub change: Option<Move>,
    pub change_effect: (i32, String),
    pub change_for: Option<Vec<String>>,
    pub busy: bool,
    /// The CLI queued the last change and said it is confirmed on this
    /// device, at its terminal, with this argv (`confirm_here`): the page
    /// offers "Approve in a terminal". None otherwise.
    pub confirm_here: Option<Vec<String>>,
    pub said: (i32, String),
    /// The open slot's filter, as typed.
    pub query: String,
    pub problem: String,
    /// The effect's sides apart, and a refused Save's message.
    pub gains: String,
    pub loses: String,
    pub refusal: String,
    /// `groups --json`'s devices (name, key): a queued change names a
    /// device by its key.
    pub devices: Vec<(String, String)>,
    /// The group changes waiting for owner proof (`pending list --json`).
    pub waiting: Vec<ax::Waiting>,
    /// Why there are no rules or groups to show, in words (empty: not read
    /// yet).
    pub missing: String,
    /// Revoke or End now pressed on this rule (by key): asked, not run.
    pub asking: Option<(ax::Taking, String)>,
}

impl AccessState {
    /// The verbs the composer offers now, in its order.
    fn verbs(&self) -> Vec<String> {
        ax::VERBS
            .iter()
            .map(|v| v.to_string())
            .chain(self.routes.iter().map(|o| ax::route_verb(&o.cidr)))
            .filter(|v| self.forms.as_ref().is_none_or(|f| f.verb_ok(self.never, v)))
            .collect()
    }

    fn known(&self) -> Vec<String> {
        ax::known_devices(self.groups.as_deref().unwrap_or_default(), self.rules.as_deref().unwrap_or_default())
    }

    /// The pickers' lists, narrowed by the query (the open slot's only;
    /// the other keeps its whole list).
    fn who_list(&self, slot: i32) -> Vec<ax::Sel> {
        let all = ax::sel_choices(self.groups.as_deref().unwrap_or_default(), &self.known(), true);
        if slot == 0 { ax::narrow(&all, &self.query) } else { all }
    }

    fn on_list(&self, slot: i32) -> Vec<ax::Sel> {
        let groups = self.groups.as_deref().unwrap_or_default();
        let verb = self.verbs().get(self.verb).cloned().unwrap_or_default();
        // Only where the CLI takes this verb (a service takes connect, a
        // never is on devices).
        let all: Vec<ax::Sel> = ax::sel_choices(groups, &self.known(), false)
            .into_iter()
            .filter(|o| self.forms.as_ref().is_none_or(|f| f.on_ok(self.never, &verb, &ax::on_kind(o, groups))))
            .collect();
        if slot == 3 { ax::narrow(&all, &self.query) } else { all }
    }

    /// Named groups first, then @default and @all.
    fn tabs(&self) -> Vec<&ax::Group> {
        let g = self.groups.as_deref().unwrap_or_default();
        g.iter().filter(|x| !x.computed).chain(g.iter().filter(|x| x.computed)).collect()
    }

    fn shown_group(&self) -> Option<&ax::Group> {
        let tabs = self.tabs();
        tabs.iter().find(|g| g.name == self.group).or(tabs.first()).copied()
    }

    /// Close the composer, cancelled or saved: its sentence ends with it, so
    /// it opens again on a new one. A sentence kept without its effect
    /// would show whole with a Save that cannot be pressed.
    fn close_composer(&mut self) {
        self.composing = false;
        self.never = false;
        self.who = None;
        self.verb = 0;
        self.routes.clear();
        self.on = None;
        self.until = 0;
        self.patterning = false;
        self.pattern.clear();
        self.effect = (0, String::new());
        self.effect_for = None;
        self.matches.clear();
        self.query.clear();
        self.problem.clear();
        self.gains.clear();
        self.loses.clear();
        self.refusal.clear();
        // A preview still out is for the old sentence.
        self.asked += 1;
    }

    /// Leave the page: a change waiting for Save, an open group list, a
    /// rename and Create a group belong to the page they were started on.
    /// Nothing waiting was signed, so nothing is lost but the preview.
    fn leave_page(&mut self) {
        self.asking = None;
        self.change = None;
        self.change_for = None;
        self.change_effect = (0, String::new());
        self.rename_problem.clear();
        self.asked += 1;
    }

    pub fn draft(&self, now: u64) -> Option<ax::Draft> {
        let who = self.who.clone().filter(|w| w.kind != "pattern" || !w.name.trim().is_empty())?;
        let d = ax::Draft { never: self.never, who, verb: self.verbs().get(self.verb)?.clone(), on: self.on.clone()?, until: ax::UNTILS.get(self.until).and_then(|u| u.at(now)) };
        d.complete().then_some(d)
    }
}

/// One read for these pages: `rules --json`, `groups --json` and `pending
/// list --json`, each as it ended.
pub(super) type Reads = (common::DaemonReply<Value>, common::DaemonReply<Value>, common::DaemonReply<Value>);

/// The CLI read for these pages.
pub(super) fn read() -> Reads {
    // Three processes at once, as the window's other reads.
    std::thread::scope(|sc| {
        let run = |argv: &'static [&'static str]| sc.spawn(move || common::run_json(argv, super::READ));
        let (rules, groups, pending) = (run(&["rules", "--json"]), run(&["groups", "--json"]), run(&["pending", "list", "--json"]));
        // A read whose thread died is a read with no answer.
        let got = |h: std::thread::ScopedJoinHandle<'_, common::DaemonReply<Value>>| h.join().unwrap_or(common::DaemonReply::NoAnswer(common::NoAnswer::Mismatch));
        (got(rules), got(groups), got(pending))
    })
}

/// The contract's own examples (desktop/common/access-contract), for preview
/// renders and the tests: the rules and groups, and for `waiting` a queue of
/// group changes.
pub(super) fn contract(key: &str) -> Reads {
    let p = |t: &str| common::DaemonReply::Answered(serde_json::from_str(t).expect("desktop/common/access-contract"));
    let pending = if key == "waiting" {
        p(include_str!("../../common/access-contract/pending-groups.json"))
    } else {
        common::DaemonReply::Answered(serde_json::json!({"ok": true, "items": []}))
    };
    (p(include_str!("../../common/access-contract/rules.json")), p(include_str!("../../common/access-contract/groups.json")), pending)
}

/// A preview render's state on these pages: "open" shows the first rule
/// expanded, "compose" the composer with the contract's example sentence and
/// its effect, "asked" End now asked on the first rule with an end.
pub(super) fn fixture_state(ui: &AppWindow, s: &mut State, key: &str) {
    match key {
        "open" => {
            if let Some(r) = s.access.rules.as_ref().and_then(|r| r.first()) {
                ui.global::<Access>().set_open_rule(r.name.clone().into());
            }
        }
        "compose" => {
            let a = &mut s.access;
            a.composing = true;
            a.who = Some(ax::Sel::all());
            a.verb = 0;
            a.on = Some(ax::Sel::named("group", "servers"));
            let p = ax::preview(&serde_json::from_str(include_str!("../../common/access-contract/preview-grant.json")).expect("desktop/common/access-contract")).expect("an effect");
            a.effect = (2, ax::effect_words(&p));
            (a.gains, a.loses) = ax::effect_parts(&p);
        }
        // Share with… pressed on studio's exit prefix, pixel picked.
        "routeexit" => {
            let routes = s.device("studio").map(wm::composer_routes).unwrap_or_default();
            let a = &mut s.access;
            a.composing = true;
            a.who = Some(ax::Sel::named("device", "pixel"));
            a.verb = ax::VERBS.len() + routes.iter().position(|o| o.exit).unwrap_or(0);
            a.routes = routes;
            a.on = Some(ax::Sel::named("device", "studio"));
            a.effect = (2, String::new());
            a.gains = "pixel gains send all internet traffic (exit node) via studio.".into();
        }
        // Route rules on studio: its LAN shared with two devices, its exit
        // granted to this Mac; and, for exituse, the same seen from here.
        "routegrants" | "exituse" => {
            let me = s.me.clone();
            let extra = ax::rules(&serde_json::json!({"ok": true, "rules": [
                {"name": "9a1e", "kind": "grant", "verb": "route:192.168.1.0/24", "who": {"type": "group", "name": "laptops"}, "on": {"type": "device", "name": "studio"}, "who_matches": [me, "pixel"], "on_matches": ["studio"], "state": "counts"},
                {"name": "9a1f", "kind": "grant", "verb": "route:0.0.0.0/0", "exit": true, "who": {"type": "device", "name": me}, "on": {"type": "device", "name": "studio"}, "who_matches": [me], "on_matches": ["studio"], "state": "counts"}
            ]}))
            .unwrap_or_default();
            if let Some(r) = s.access.rules.as_mut() {
                r.extend(extra);
            }
        }
        "asked" => {
            let now = s.now;
            let a = &mut s.access;
            a.asking = a.rules.as_ref().and_then(|r| ax::rule_rows(r, now).into_iter().find(|x| x.ends)).map(|x| (ax::Taking::EndNow, x.key));
        }
        _ => {}
    }
}

pub(super) fn apply(s: &mut State, reads: Reads) {
    apply_reads(&mut s.access, reads);
}

fn apply_reads(a: &mut AccessState, (rules, groups, pending): Reads) {
    // Why the pages have no rules or groups: a CLI without them (no JSON,
    // or a document with none), or a read that did not answer, and why.
    a.missing = match (&rules, &groups) {
        (common::DaemonReply::NoAnswer(n), _) | (_, common::DaemonReply::NoAnswer(n)) if *n != common::NoAnswer::Mismatch => {
            format!("Rules and groups couldn't be read: {n}.")
        }
        (common::DaemonReply::Refused(why), _) | (_, common::DaemonReply::Refused(why)) => {
            format!("Rules and groups couldn't be read: {}.", why.trim_end_matches('.'))
        }
        _ => MISSING.into(),
    };
    let answered = |r: &common::DaemonReply<Value>| match r {
        common::DaemonReply::Answered(v) => Some(v.clone()),
        common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_) => None,
    };
    let (rules, groups, pending) = (answered(&rules), answered(&groups), answered(&pending));
    a.rules = rules.as_ref().and_then(ax::rules);
    a.forms = rules.as_ref().and_then(ax::forms);
    a.groups = groups.as_ref().and_then(ax::groups);
    a.devices = groups.as_ref().map(ax::devices).unwrap_or_default();
    a.waiting = pending.as_ref().map(|p| ax::waiting(p, a.groups.as_deref().unwrap_or_default(), &a.devices)).unwrap_or_default();
}

/// The pages' line where the CLI has no `rules`/`groups`.
const MISSING: &str = "Rules and groups need a newer tunlion: this one has no `tunlion rules` yet.";

fn wait_rows<'a>(v: impl IntoIterator<Item = &'a ax::Waiting>) -> ModelRc<WaitRow> {
    ModelRc::new(VecModel::from(v.into_iter().map(|w| WaitRow { key: w.key().into(), words: w.words().into() }).collect::<Vec<_>>()))
}

fn choices(v: impl IntoIterator<Item = (String, String)>) -> ModelRc<Choice> {
    ModelRc::new(VecModel::from(v.into_iter().map(|(value, label)| Choice { value: value.into(), label: label.into() }).collect::<Vec<_>>()))
}

fn sel_choices(v: &[ax::Sel]) -> ModelRc<Choice> {
    choices(v.iter().map(|s| (format!("{}:{}", s.kind, s.name), ax::choice_label(s))))
}

fn names(v: &[String]) -> ModelRc<Choice> {
    choices(v.iter().map(|n| (n.clone(), n.clone())))
}

fn rule_row(r: ax::RuleRow) -> RuleRow {
    RuleRow {
        key: r.key.into(),
        who: r.who.into(),
        never: r.never,
        middle: r.middle.into(),
        on: r.on.into(),
        except: r.except.into(),
        until: r.until.into(),
        reach: r.reach.into(),
        queued: r.queued,
        ends: r.ends,
        detail: ModelRc::new(VecModel::from(r.detail.into_iter().map(SharedString::from).collect::<Vec<_>>())),
        spoken: r.spoken.into(),
        who_names: ModelRc::new(VecModel::from(r.who_names.into_iter().map(SharedString::from).collect::<Vec<_>>())),
        on_names: ModelRc::new(VecModel::from(r.on_names.into_iter().map(SharedString::from).collect::<Vec<_>>())),
        cut: ModelRc::new(VecModel::from(r.cut.into_iter().map(SharedString::from).collect::<Vec<_>>())),
        cut_by: r.cut_by.into(),
        cuts: ModelRc::new(VecModel::from(r.cuts.into_iter().map(SharedString::from).collect::<Vec<_>>())),
        cuts_words: r.cuts_words.into(),
        who_head: r.who_head.into(),
        on_head: r.on_head.into(),
        signed_by: r.signed_by.into(),
        left: r.left.into(),
    }
}

fn rows(v: Vec<ax::RuleRow>) -> ModelRc<RuleRow> {
    ModelRc::new(VecModel::from(v.into_iter().map(rule_row).collect::<Vec<_>>()))
}

/// The device whose groups and access the page shows: this device on its
/// own page, else the device on show.
/// The name `rules`/`groups --json` call a device by, for the device the
/// window addresses as `addr` (its key name, from `devices --json`): by its
/// key. This device is `me` in both.
pub(super) fn rules_name(s: &State, addr: &str) -> String {
    s.device(addr).and_then(|d| ax::rules_name(&s.access.devices, &d.key)).unwrap_or(addr).to_string()
}

/// The device page (its key name) of the device the rules call `name`
/// (`access::device_of_rules_name`); None when no row is that device.
fn device_of_rules_name(s: &State, name: &str) -> Option<String> {
    ax::device_of_rules_name(&s.devices, |d| d.key.as_str(), &s.access.devices, name).map(|d| d.name.clone())
}

fn device_shown(s: &State) -> Option<String> {
    if s.sel == "this" {
        Some(s.me.clone())
    } else if s.is_device() {
        s.device(&s.sel).map(|d| d.name.clone()).or_else(|| Some(s.sel.clone()))
    } else {
        None
    }
}

pub(super) fn render(ui: &AppWindow, s: &State) {
    let g = ui.global::<Access>();
    let a = &s.access;
    let live = a.rules.is_some() && a.groups.is_some();
    g.set_live(live);
    g.set_missing(if a.missing.is_empty() { MISSING.into() } else { a.missing.clone().into() });
    let rules = a.rules.clone().unwrap_or_default();
    let groups = a.groups.clone().unwrap_or_default();
    g.set_rules(rows(ax::rule_rows(&rules, s.now)));
    g.set_group_count(groups.iter().filter(|x| !x.computed).count() as i32);
    g.set_busy(a.busy);
    g.set_said_kind(a.said.0);
    g.set_said(a.said.1.clone().into());
    g.set_confirm_here(a.confirm_here.is_some());

    // Revoke or End now, asked before it runs.
    let asked = a.asking.as_ref().and_then(|(t, k)| Some((*t, a.rules.as_ref()?.iter().find(|r| &r.name == k)?)));
    g.set_ask_key(asked.map(|(_, r)| r.name.clone()).unwrap_or_default().into());
    let question = asked.map(|(t, r)| t.question(r)).unwrap_or_default();
    g.set_ask_spoken(question.trim_end_matches('?').into());
    g.set_ask_question(question.into());
    g.set_ask_action(asked.map(|(t, _)| t.action()).unwrap_or_default().into());

    // The composer.
    g.set_composing(a.composing);
    let slot = g.get_slot();
    let who = a.who_list(slot);
    let on = a.on_list(slot);
    g.set_who_choices(sel_choices(&who));
    g.set_on_choices(sel_choices(&on));
    let notes = |v: &[ax::Sel]| {
        ModelRc::new(VecModel::from(
            v.iter()
                .map(|x| match (x.kind.as_str(), x.name.is_empty()) {
                    ("pattern", _) if a.who.as_ref() == Some(x) && !a.matches.is_empty() => SharedString::from(a.matches.as_str()),
                    ("pattern", false) => "no match yet".into(),
                    _ => ax::choice_note(x, &groups).into(),
                })
                .collect::<Vec<_>>(),
        ))
    };
    g.set_who_notes(notes(&who));
    g.set_on_notes(notes(&on));
    g.set_pick_problem(a.problem.clone().into());
    g.set_gains(a.gains.clone().into());
    g.set_loses(a.loses.clone().into());
    g.set_refusal(a.refusal.clone().into());
    if g.get_query().as_str() != a.query {
        g.set_query(a.query.clone().into());
    }
    let verbs = a.verbs();
    g.set_verb_choices(choices(verbs.iter().map(|v| (v.clone(), ax::verb_phrase(v)))));
    g.set_until_choices(choices(ax::UNTILS.iter().map(|u| (String::new(), u.label(s.now)))));
    let at = |list: &[ax::Sel], x: &Option<ax::Sel>| x.as_ref().and_then(|x| list.iter().position(|c| c == x || (c.kind == "pattern" && x.kind == "pattern"))).map_or(-1, |i| i as i32);
    g.set_who(at(&who, &a.who));
    g.set_on(at(&on, &a.on));
    g.set_never(a.never);
    g.set_verb(a.verb as i32);
    g.set_until(a.until as i32);
    let verb = verbs.get(a.verb).map_or("shell", String::as_str);
    g.set_verb_word(ax::verb_phrase(verb).into());
    g.set_prep(ax::prep(verb).into());
    let exit = a.routes.iter().any(|o| o.exit && ax::route_verb(&o.cidr) == verb);
    g.set_exit_line(a.composing.then(|| ax::exit_line(exit, a.who.as_ref(), a.on.as_ref())).flatten().unwrap_or_default().into());
    g.set_who_word(a.who.as_ref().map(|w| if w.kind == "pattern" && w.name.is_empty() { "a pattern…".to_string() } else { w.word() }).unwrap_or_else(|| "pick who".into()).into());
    g.set_who_picked(a.who.is_some());
    g.set_on_picked(a.on.is_some());
    g.set_on_word(a.on.as_ref().map(ax::Sel::word).unwrap_or_else(|| "pick where".into()).into());
    g.set_until_word(ax::UNTILS.get(a.until).map(|u| u.label(s.now)).unwrap_or_default().into());
    g.set_patterning(a.patterning);
    if g.get_pattern().as_str() != a.pattern {
        g.set_pattern(a.pattern.clone().into());
    }
    g.set_effect_state(a.effect.0);
    g.set_effect(a.effect.1.clone().into());
    g.set_matches(a.matches.clone().into());

    // The Groups page.
    let tabs = a.tabs();
    let shown = a.shown_group();
    g.set_group_tabs(names(&tabs.iter().map(|t| t.name.clone()).collect::<Vec<_>>()));
    g.set_group(shown.and_then(|x| tabs.iter().position(|t| t.name == x.name)).map_or(-1, |i| i as i32));
    if let Some(sg) = shown {
        g.set_group_name(sg.name.clone().into());
        g.set_group_line(ax::group_line(sg).into());
        g.set_group_fixed(sg.computed);
        g.set_members(ModelRc::new(VecModel::from(ax::member_rows(sg).into_iter().map(|m| MemberRow { name: m.name.into(), removable: m.removable }).collect::<Vec<_>>())));
        g.set_group_rules(rows(ax::group_rule_rows(sg, &rules, s.now)));
        g.set_add_choices(names(&add_list(a, sg)));
        g.set_group_waits(wait_rows(ax::waiting_for_group(&a.waiting, &sg.id)));
    }
    g.set_creating(a.creating);
    // Waiting creates: in the form when its name is the one typed, else
    // above the groups.
    let in_form = if a.creating { ax::waiting_create(&a.waiting, &a.new_name) } else { None };
    g.set_form_waits(wait_rows(in_form));
    g.set_new_waits(wait_rows(a.waiting.iter().filter(|w| w.kind == ax::WaitKind::Create && Some(*w) != in_form)));
    let problem = if a.new_name.is_empty() { String::new() } else { ax::group_name_problem(&a.new_name, &groups).unwrap_or_default() };
    g.set_new_problem(problem.into());
    g.set_rename_problem(a.rename_problem.clone().into());
    let known = a.known();
    g.set_new_choices(names(&known));
    g.set_new_pick(a.new_device.as_ref().and_then(|d| known.iter().position(|k| k == d)).map_or(-1, |i| i as i32));

    // A change waiting for Save.
    g.set_change_at(a.change.as_ref().map_or("", |m| m.at).into());
    g.set_change_group(a.change.as_ref().map(|m| m.group.clone()).unwrap_or_default().into());
    g.set_change_add(a.change.as_ref().is_some_and(|m| m.add));
    g.set_change_state(a.change_effect.0);
    g.set_change_effect(a.change_effect.1.clone().into());

    // A device's groups and what others can do on it.
    if let Some(d) = device_shown(s) {
        // Drawn by its name; matched in the rules and groups by theirs.
        let named = rules_name(s, &d);
        g.set_dev_name(s.device(&d).map_or_else(|| d.clone(), |x| x.shown()).into());
        let mine = ax::groups_of(&groups, &named);
        g.set_dev_groups(ModelRc::new(VecModel::from(mine.iter().map(|x| SharedString::from(x.as_str())).collect::<Vec<_>>())));
        g.set_dev_waits(wait_rows(ax::waiting_for_device(&a.waiting, &named)));
        g.set_join_choices(names(&join_list(a, &named)));
        g.set_others(ModelRc::new(VecModel::from(
            ax::other_rows(&rules, &named).into_iter().map(|o| OtherRow { what: o.what.into(), who: o.who.into(), from: o.from.into(), never: o.never, rule: o.rule.into() }).collect::<Vec<_>>(),
        )));
        // The networks it is on (what it serves, then what it says it is
        // on, then its exit when it forwards), each with who the rules let
        // use it; its exit node grants; and the networks it could use
        // through the devices that forward, each with its state.
        let rules_read = a.rules.as_deref();
        let shown = s.device(&d).cloned();
        let mut rows: Vec<RouteRow> = shown
            .as_ref()
            .map(|x| wm::router_nets(x, rules_read))
            .unwrap_or_default()
            .into_iter()
            .map(|n| RouteRow {
                words: if n.iface.is_empty() { n.cidr.clone() } else { format!("{} ({})", n.cidr, n.iface) }.into(),
                spoken: format!("Grant access to {d}'s {}…", n.cidr).into(),
                cidr: n.cidr.into(),
                exit: false,
                state: n.state.into(),
                sub: n.sub.into(),
                shared: n.shared,
            })
            .collect();
        let exits = rules_read.map(|all| wm::exit_users(&d, &shown.as_ref().map(wm::Device::shown).unwrap_or_else(|| d.clone()), all)).unwrap_or_default();
        if shown.as_ref().is_some_and(|x| wm::composer_routes(x).iter().any(|o| o.exit)) {
            rows.push(RouteRow {
                cidr: tunlion_desktop_common::api_types::EXIT_ROUTE.into(),
                words: "Exit node".into(),
                exit: true,
                spoken: format!("Grant a device {d} as exit node…").into(),
                state: if rules_read.is_none() { "" } else if exits.is_empty() { "Not granted" } else { "Granted" }.into(),
                sub: format!("All internet traffic of a device granted it goes out through {d}.").into(),
                shared: !exits.is_empty(),
            });
        }
        g.set_dev_routes(ModelRc::new(VecModel::from(rows)));
        g.set_dev_exits(ModelRc::new(VecModel::from(exits.into_iter().map(|x| ExitRow { rule: x.rule.into(), who: x.who.into(), sub: x.sub.into() }).collect::<Vec<_>>())));
        let l3_exits = s.status.pointer("/l3/exits");
        g.set_ask_owner(wm::asks_owner(d == s.me, &s.status));
        g.set_dev_uses(ModelRc::new(VecModel::from(
            wm::use_offers(&s.devices, &d)
                .into_iter()
                .map(|u| {
                    let state = wm::use_state(&u, rules_read, &d, &s.me, l3_exits);
                    UseRow { router: u.router.into(), cidr: u.cidr.into(), exit: u.exit, words: u.words.into(), state: state.into() }
                })
                .collect::<Vec<_>>(),
        )));
    } else {
        g.set_dev_routes(ModelRc::default());
        g.set_dev_exits(ModelRc::default());
        g.set_dev_uses(ModelRc::default());
    }
}

/// Open the composer on the Rules page for a router's prefix: the verb
/// `route:CIDR` (the router's other offers one pick away), where = the
/// router, and who as given (None: the owner picks, its picker open). The
/// one composer: its effect before Save, its Confirm, its refusal.
fn compose_route(c: &Ctx, who: Option<ax::Sel>, router: &str, cidr: &str) {
    let Some(routes) = c.st.borrow().device(router).map(wm::composer_routes).filter(|r| r.iter().any(|x| x.cidr == cidr)) else { return };
    c.select("rules");
    {
        let mut s = c.st.borrow_mut();
        s.access.said = (0, String::new());
        let a = &mut s.access;
        a.close_composer();
        a.composing = true;
        a.verb = ax::VERBS.len() + routes.iter().position(|x| x.cidr == cidr).unwrap_or(0);
        a.routes = routes;
        a.who = who.clone();
        a.on = Some(ax::Sel::named("device", router));
    }
    if let Some(ui) = c.ui.upgrade() {
        ui.global::<Access>().set_slot(if who.is_none() { 0 } else { -1 });
    }
    ask_effect(c);
}

fn add_list(a: &AccessState, g: &ax::Group) -> Vec<String> {
    a.known().into_iter().filter(|d| !g.members.contains(d)).collect()
}

fn join_list(a: &AccessState, device: &str) -> Vec<String> {
    join_groups(a, device).iter().map(|g| g.name.clone()).collect()
}

fn join_groups<'a>(a: &'a AccessState, device: &str) -> Vec<&'a ax::Group> {
    a.groups.as_deref().unwrap_or_default().iter().filter(|g| !g.computed && g.kind != "services" && !g.members.iter().any(|m| m == device)).collect()
}

/// The group the verb names for a group shown as `name` (its id when known).
fn group_ref_of(a: &AccessState, name: &str) -> String {
    a.groups.as_deref().unwrap_or_default().iter().find(|g| g.name == name).map(ax::group_ref).unwrap_or_else(|| name.to_string())
}

fn redraw(c: &Ctx) {
    if let Some(ui) = c.ui.upgrade() {
        render(&ui, &c.st.borrow());
    }
}

/// Work out the effect of the composer's sentence, unless it is not whole.
fn ask_effect(c: &Ctx) {
    let argv = {
        let mut s = c.st.borrow_mut();
        let now = s.now;
        s.access.asked += 1;
        let problem = s.access.draft(now).and_then(|d| ax::kind_problem(&d, s.access.groups.as_deref().unwrap_or_default()));
        s.access.problem = problem.clone().unwrap_or_default();
        s.access.gains.clear();
        s.access.loses.clear();
        match s.access.draft(now).filter(|_| problem.is_none()) {
            Some(d) => {
                s.access.effect = (1, String::new());
                Some(ax::draft_args(&d, true))
            }
            None => {
                s.access.effect = (0, String::new());
                s.access.effect_for = None;
                s.access.matches.clear();
                None
            }
        }
    };
    redraw(c);
    let Some(argv) = argv else { return };
    let asked = c.st.borrow().access.asked;
    let c2 = c.clone();
    crate::off_thread(
        {
            let argv = argv.clone();
            move || common::run_json(&argv.iter().map(String::as_str).collect::<Vec<_>>(), super::READ)
        },
        move |v| {
            let mut s = c2.st.borrow_mut();
            if s.access.asked != asked {
                return;
            }
            let pattern = s.access.who.clone().filter(|w| w.kind == "pattern").map(|w| w.name);
            // The worker died: no answer.
            let v = v.unwrap_or(common::DaemonReply::NoAnswer(common::NoAnswer::Mismatch));
            match v.map(|v| ax::preview(&v)) {
                common::DaemonReply::Answered(Ok(p)) => {
                    s.access.effect = (2, ax::effect_words(&p));
                    (s.access.gains, s.access.loses) = ax::effect_parts(&p);
                    let mut save = argv.clone();
                    save.retain(|a| a != "--preview");
                    s.access.effect_for = Some(save);
                    s.access.matches = match (pattern, &p.who_matches) {
                        (Some(pat), Some(m)) => format!("Pattern {pat} matches {} now ({}).", if m.len() == 1 { "1 device".to_string() } else { format!("{} devices", m.len()) }, m.join(", ")),
                        _ => String::new(),
                    };
                }
                common::DaemonReply::Answered(Err(why)) | common::DaemonReply::Refused(why) => {
                    s.access.effect = (3, why);
                    s.access.effect_for = None;
                }
                common::DaemonReply::NoAnswer(n) => {
                    s.access.effect = (3, format!("Nothing was worked out: {n}."));
                    s.access.effect_for = None;
                }
            }
            drop(s);
            redraw(&c2);
        },
    );
}

/// Work out the effect of a membership change, before Save.
fn change_args(m: &Move, preview: bool) -> Vec<String> {
    if m.at == "delete" {
        ax::delete_args(&m.group_ref, preview)
    } else if m.rename.is_empty() {
        ax::group_args(&m.group_ref, m.add, &m.device, preview)
    } else {
        ax::rename_args(&m.group_ref, &m.rename, preview)
    }
}

fn ask_change(c: &Ctx, m: Move) {
    let argv = change_args(&m, true);
    {
        let mut s = c.st.borrow_mut();
        s.access.asked += 1;
        s.access.change = Some(m.clone());
        s.access.change_effect = (1, String::new());
        s.access.change_for = None;
    }
    redraw(c);
    let asked = c.st.borrow().access.asked;
    let c2 = c.clone();
    crate::off_thread(
        {
            let argv = argv.clone();
            move || common::run_json(&argv.iter().map(String::as_str).collect::<Vec<_>>(), super::READ)
        },
        move |v| {
            let mut s = c2.st.borrow_mut();
            if s.access.asked != asked {
                return;
            }
            let now = s.now;
            let rules = s.access.rules.clone().unwrap_or_default();
            let current = ax::groups_of(s.access.groups.as_deref().unwrap_or_default(), &rules_name(&s, &m.device));
            // The worker died: no answer.
            let v = v.unwrap_or(common::DaemonReply::NoAnswer(common::NoAnswer::Mismatch));
            match v.map(|v| ax::preview(&v)) {
                common::DaemonReply::Answered(Ok(p)) => {
                    let words = if m.at == "delete" {
                        ax::delete_effect(&p)
                    } else if m.rename.is_empty() {
                        ax::group_effect(&p, &m.group, m.add, &m.device, &current, &rules, now)
                    } else {
                        ax::rename_effect(&p, &m.group, &m.rename)
                    };
                    s.access.change_effect = (2, words);
                    s.access.change_for = Some(change_args(&m, false));
                }
                common::DaemonReply::Answered(Err(why)) | common::DaemonReply::Refused(why) => s.access.change_effect = (3, why),
                common::DaemonReply::NoAnswer(n) => s.access.change_effect = (3, format!("Nothing was worked out: {n}.")),
            }
            drop(s);
            redraw(&c2);
        },
    );
}

/// What a change's steps come to: its outcome and the CLI's own words.
type StepsDone = Box<dyn Fn(&Ctx, common::grants::Outcome, Option<String>)>;

thread_local! {
    /// The running change's answer, until its steps end (one at a time).
    static RUNNING: std::cell::RefCell<Option<StepsDone>> = const { std::cell::RefCell::new(None) };
}

/// Run steps in order, stopping at the first that did not happen; then read
/// the rules and groups again and say what happened. One at a time.
fn run_steps(c: &Ctx, steps: Vec<Vec<String>>, done: impl Fn(&Ctx, common::grants::Outcome) + 'static) {
    run_owner_steps(c, steps, move |c, r, _| done(c, r));
}

/// Run one CLI rule action (`grants end-rule|extend-rule RULE`): the CLI
/// acts on the rule as it lists it at that moment, as one change, and says
/// what it did; then read the rules and groups again. One at a time.
fn run_rule_action(c: &Ctx, argv: Vec<String>, done: impl Fn(&Ctx, common::grants::Outcome, Option<String>) + 'static) {
    run_owner_steps(c, vec![argv], done);
}

/// THE runner of every change on the Rules and Groups pages. Each is an
/// owner action: it runs as the window's owner proof run
/// (`ProofFor::Access`), so the CLI reaches the person at this window (the
/// phone ask shown here, then Touch ID, Windows Hello or the OS password)
/// instead of queueing it as if nobody were there.
fn run_owner_steps(c: &Ctx, steps: Vec<Vec<String>>, done: impl Fn(&Ctx, common::grants::Outcome, Option<String>) + 'static) {
    if steps.is_empty() || c.st.borrow().proof.is_some() {
        return;
    }
    {
        let mut s = c.st.borrow_mut();
        if s.access.busy {
            return;
        }
        s.access.busy = true;
        s.access.said = (3, "Working…".into());
    }
    c.st.borrow_mut().access.confirm_here = None;
    redraw(c);
    RUNNING.with(|r| *r.borrow_mut() = Some(Box::new(done)));
    super::start_proof(c, super::ProofFor::Access { steps }, false);
    // It could not start (the window already said why): nothing runs.
    if c.st.borrow().proof.is_none() {
        RUNNING.with(|r| r.borrow_mut().take());
        c.st.borrow_mut().access.busy = false;
        redraw(c);
    }
}

/// A step of a change ended (`finish_proof`): the next step, or the read
/// again and the change's answer.
pub(super) fn step_done(c: &Ctx, steps: Vec<Vec<String>>, code: Option<i32>, out: String) {
    let ran: common::Ran = match code {
        Some(0) => common::DaemonReply::Answered(out),
        Some(code) => common::DaemonReply::Refused(common::Exited { code, out }),
        None => common::DaemonReply::NoAnswer(common::NoAnswer::TimedOut),
    };
    let outcome = common::grants::outcome(&ran);
    // Where a queued change is confirmed is the CLI's to say, never the
    // window's: on the primary itself it is this device, at its terminal.
    let here = match (&outcome, &ran) {
        (common::grants::Outcome::Queued, common::DaemonReply::Refused(e)) => common::grants::confirm_here(&e.out),
        _ => None,
    };
    if outcome == common::grants::Outcome::Signed && steps.len() > 1 {
        super::start_proof(c, super::ProofFor::Access { steps: steps[1..].to_vec() }, false);
        if c.st.borrow().proof.is_some() {
            return;
        }
    }
    let message = match (&outcome, &ran) {
        (common::grants::Outcome::Signed, common::DaemonReply::Answered(out)) => common::grants::done(out).map(|d| d.message),
        _ => None,
    };
    let c2 = c.clone();
    crate::off_thread(read, move |reads| {
        c2.st.borrow_mut().access.busy = false;
        if let Some(reads) = reads {
            apply(&mut c2.st.borrow_mut(), reads);
        }
        if let Some(done) = RUNNING.with(|r| r.borrow_mut().take()) {
            done(&c2, outcome.clone(), message.clone());
        }
        if let Some(argv) = here.clone() {
            let mut s = c2.st.borrow_mut();
            s.access.said = (2, common::grants::NO_PROMPT_HERE.into());
            s.access.confirm_here = Some(argv);
        }
        redraw(&c2);
    });
}

/// The person chose to approve in a terminal instead: the change is theirs
/// to finish there.
pub(super) fn left_to_terminal(c: &Ctx, opened: bool) {
    RUNNING.with(|r| r.borrow_mut().take());
    {
        let mut s = c.st.borrow_mut();
        s.access.busy = false;
        s.access.said = if opened { (3, "Approve the change in the terminal that opened.".into()) } else { (2, "No terminal found; pick one in Settings.".into()) };
    }
    redraw(c);
}

fn said(c: &Ctx, r: &common::grants::Outcome, done: String) -> bool {
    let mut s = c.st.borrow_mut();
    s.access.said = match r {
        common::grants::Outcome::Signed => (1, done),
        common::grants::Outcome::Queued => (3, common::grants::QUEUED_LINE.into()),
        common::grants::Outcome::Refused(why) => (2, why.clone()),
        common::grants::Outcome::NoAnswer(n) => (2, format!("Couldn't confirm the change: {n}. `tunlion rules` shows what holds.")),
    };
    !matches!(r, common::grants::Outcome::Refused(_) | common::grants::Outcome::NoAnswer(_))
}

fn rule(c: &Ctx, key: &str) -> Option<ax::Rule> {
    c.st.borrow().access.rules.as_ref()?.iter().find(|r| r.name == key).cloned()
}

/// A queued change by its row's key, for Confirm and Discard: a queued rule
/// (one item) or a waiting group change (a create is two). Its words, and the
/// steps that confirm or discard it, by name.
fn queued(c: &Ctx, key: &str, confirm: bool) -> Option<(String, Vec<Vec<String>>)> {
    if let Some(r) = rule(c, key).filter(|r| r.state == "queued") {
        return Some((ax::sentence(&r), vec![ax::pending_args(confirm, &r.name)]));
    }
    let s = c.st.borrow();
    let w = s.access.waiting.iter().find(|w| w.key() == key)?;
    Some((w.words(), ax::waiting_args(w, confirm)))
}

/// Revoke or End now: asked first (`render` shows the question on the
/// rule's row); nothing runs until it is answered.
fn ask_first(c: &Ctx, taking: ax::Taking, key: &str) {
    if rule(c, key).is_none() {
        return;
    }
    c.st.borrow_mut().access.asking = Some((taking, key.to_string()));
    redraw(c);
}

pub(super) fn wire(ui: &AppWindow, c: &Ctx) {
    let g = ui.global::<Access>();
    {
        let c = c.clone();
        // Approve in a terminal: the argv the CLI named for confirming the
        // queued change here, in a terminal on this device.
        g.on_confirm_in_terminal(move || {
            let Some(argv) = c.st.borrow_mut().access.confirm_here.take() else { return };
            let opened = super::terminal_with(&argv);
            left_to_terminal(&c, opened);
        });
    }
    {
        let c = c.clone();
        g.on_compose(move |open| {
            {
                let mut s = c.st.borrow_mut();
                s.access.said = (0, String::new());
                if open {
                    s.access.composing = true;
                } else {
                    s.access.close_composer();
                }
            }
            if let Some(ui) = c.ui.upgrade() {
                ui.global::<Access>().set_slot(if open { 0 } else { -1 });
            }
            redraw(&c);
        });
    }
    {
        let c = c.clone();
        g.on_pick(move |slot, i| {
            let i = i.max(0) as usize;
            {
                let mut s = c.st.borrow_mut();
                let a = &mut s.access;
                // `i` is a row of the list as shown: narrowed when the slot
                // was filtered. The Slint side moves to the next slot.
                match slot {
                    0 => {
                        if let Some(w) = a.who_list(0).get(i).cloned() {
                            a.patterning = w.kind == "pattern";
                            if a.patterning && !w.name.is_empty() {
                                a.pattern = w.name.clone();
                            }
                            a.who = Some(if a.patterning { ax::Sel::named("pattern", a.pattern.trim()) } else { w });
                        }
                    }
                    1 => {
                        // The verb stays when the new kind of rule takes it.
                        let was = a.verbs().get(a.verb).cloned();
                        a.never = i == 1;
                        a.verb = was.and_then(|w| a.verbs().iter().position(|v| *v == w)).unwrap_or(0);
                    }
                    2 => a.verb = i.min(a.verbs().len().saturating_sub(1)),
                    3 => a.on = a.on_list(3).get(i).cloned(),
                    _ => a.until = i.min(ax::UNTILS.len() - 1),
                }
                // A side the new verb or kind of rule cannot take is picked
                // again.
                let verb = a.verbs().get(a.verb).cloned().unwrap_or_default();
                let groups = a.groups.clone().unwrap_or_default();
                if (slot == 1 || slot == 2)
                    && let (Some(f), Some(o)) = (a.forms.as_ref(), a.on.as_ref())
                    && !f.on_ok(a.never, &verb, &ax::on_kind(o, &groups))
                {
                    a.on = None;
                }
                a.query.clear();
                a.refusal.clear();
            }
            ask_effect(&c);
        });
    }
    {
        let c = c.clone();
        g.on_query_edited(move |q| {
            c.st.borrow_mut().access.query = q.to_string();
            redraw(&c);
        });
    }
    {
        let c = c.clone();
        g.on_pattern_edited(move |t| {
            {
                let mut s = c.st.borrow_mut();
                s.access.pattern = t.to_string();
                s.access.who = Some(ax::Sel::named("pattern", t.trim()));
                s.access.asked += 1;
            }
            // Asked a moment after the last key, not on every key.
            let asked = c.st.borrow().access.asked;
            let c2 = c.clone();
            slint::Timer::single_shot(Duration::from_millis(250), move || {
                if c2.st.borrow().access.asked == asked {
                    ask_effect(&c2);
                }
            });
        });
    }
    {
        let c = c.clone();
        g.on_save(move || {
            // Only the sentence whose effect is shown is saved.
            let Some(argv) = c.st.borrow().access.effect_for.clone() else { return };
            let words = c.st.borrow().access.draft(c.st.borrow().now).map(|d| d.sentence()).unwrap_or_default();
            c.st.borrow_mut().access.refusal.clear();
            run_steps(&c, vec![argv], move |c, r| {
                if let common::grants::Outcome::Refused(why) = &r {
                    c.st.borrow_mut().access.refusal = why.clone();
                }
                if said(c, &r, format!("Saved: {words}.")) {
                    c.st.borrow_mut().access.close_composer();
                }
            });
        });
    }
    {
        let c = c.clone();
        g.on_revoke(move |key| ask_first(&c, ax::Taking::Revoke, &key));
    }
    {
        let c = c.clone();
        g.on_end_now(move |key| ask_first(&c, ax::Taking::EndNow, &key));
    }
    {
        let c = c.clone();
        g.on_ask_cancel(move || {
            c.st.borrow_mut().access.asking = None;
            redraw(&c);
        });
    }
    {
        let c = c.clone();
        // The asked action: the one that was asked, on the rule as it is now
        // (gone since: nothing runs).
        g.on_ask_confirmed(move || {
            let Some((taking, key)) = c.st.borrow_mut().access.asking.take() else { return };
            let Some(r) = rule(&c, &key) else {
                redraw(&c);
                return;
            };
            let done = taking.done(&r);
            run_rule_action(&c, ax::end_rule_args(&r.name), move |c, o, _| {
                said(c, &o, done.clone());
            });
        });
    }
    {
        let c = c.clone();
        g.on_extend(move |key| {
            let Some(r) = rule(&c, &key) else { return };
            let words = ax::sentence(&r);
            run_rule_action(&c, ax::extend_rule_args(&r.name), move |c, o, message| {
                said(c, &o, message.unwrap_or_else(|| format!("Extended: {words}.")));
            });
        });
    }
    {
        let c = c.clone();
        g.on_confirm(move |key| {
            let Some((words, steps)) = queued(&c, &key, true) else { return };
            run_steps(&c, steps, move |c, o| {
                said(c, &o, format!("Confirmed: {words}."));
            });
        });
    }
    {
        let c = c.clone();
        g.on_discard(move |key| {
            let Some((words, steps)) = queued(&c, &key, false) else { return };
            run_steps(&c, steps, move |c, o| {
                said(c, &o, format!("Discarded: {words}."));
            });
        });
    }
    {
        let c = c.clone();
        g.on_pick_group(move |i| {
            {
                let mut s = c.st.borrow_mut();
                let name = s.access.tabs().get(i.max(0) as usize).map(|g| g.name.clone());
                if let Some(n) = name {
                    s.access.group = n;
                }
                s.access.change = None;
                s.access.asked += 1;
            }
            if let Some(ui) = c.ui.upgrade() {
                ui.global::<Access>().set_adding(false);
                ui.global::<Access>().set_renaming(false);
            }
            c.st.borrow_mut().access.rename_problem.clear();
            redraw(&c);
        });
    }
    {
        let c = c.clone();
        g.on_add_member(move |i| {
            let m = {
                let s = c.st.borrow();
                let Some(g) = s.access.shown_group() else { return };
                let Some(d) = add_list(&s.access, g).get(i.max(0) as usize).cloned() else { return };
                Move { rename: String::new(), at: "group", group: g.name.clone(), group_ref: ax::group_ref(g), device: d, add: true }
            };
            if let Some(ui) = c.ui.upgrade() {
                ui.global::<Access>().set_adding(false);
            }
            ask_change(&c, m);
        });
    }
    {
        let c = c.clone();
        g.on_remove_member(move |d| {
            let Some((group, group_ref)) = c.st.borrow().access.shown_group().filter(|g| !g.computed).map(|g| (g.name.clone(), ax::group_ref(g))) else { return };
            ask_change(&c, Move { rename: String::new(), at: "group", group, group_ref, device: d.to_string(), add: false });
        });
    }
    {
        let c = c.clone();
        // Delete group: the CLI's sentence of what it removes (members and
        // rules) and its effect first, then Save with the owner proof.
        g.on_delete_group(move || {
            let Some((group, group_ref)) = c.st.borrow().access.shown_group().filter(|g| !g.computed).map(|g| (g.name.clone(), ax::group_ref(g))) else { return };
            if let Some(ui) = c.ui.upgrade() {
                ui.global::<Access>().set_adding(false);
                ui.global::<Access>().set_renaming(false);
            }
            c.st.borrow_mut().access.rename_problem.clear();
            ask_change(&c, Move { rename: String::new(), at: "delete", group, group_ref, device: String::new(), add: false });
        });
    }
    {
        let c = c.clone();
        g.on_new_edited(move |t| {
            {
                let mut s = c.st.borrow_mut();
                s.access.new_name = t.trim().to_string();
                s.access.change = None;
                s.access.asked += 1;
            }
            ask_create(&c);
        });
    }
    {
        let c = c.clone();
        g.on_rename_edited(move |t| {
            let m = {
                let mut s = c.st.borrow_mut();
                let to = t.trim().to_string();
                let groups = s.access.groups.clone().unwrap_or_default();
                let Some(g) = s.access.shown_group().filter(|g| !g.computed).cloned() else { return };
                s.access.change = None;
                s.access.asked += 1;
                s.access.rename_problem = if to.is_empty() || to == g.name { String::new() } else { ax::group_name_problem(&to, &groups).unwrap_or_default() };
                (!to.is_empty() && to != g.name && s.access.rename_problem.is_empty())
                    .then(|| Move { rename: to, at: "rename", group: g.name.clone(), group_ref: ax::group_ref(&g), device: String::new(), add: false })
            };
            match m {
                // Asked a moment after the last key, not on every key.
                Some(m) => {
                    let asked = c.st.borrow().access.asked;
                    let c2 = c.clone();
                    slint::Timer::single_shot(Duration::from_millis(250), move || {
                        if c2.st.borrow().access.asked == asked {
                            ask_change(&c2, m);
                        }
                    });
                }
                None => redraw(&c),
            }
        });
    }
    {
        let c = c.clone();
        g.on_new_device(move |i| {
            {
                let mut s = c.st.borrow_mut();
                s.access.new_device = s.access.known().get(i.max(0) as usize).cloned();
            }
            ask_create(&c);
        });
    }
    {
        let c = c.clone();
        g.on_save_change(move || {
            let (Some(argv), Some(m)) = (c.st.borrow().access.change_for.clone(), c.st.borrow().access.change.clone()) else { return };
            // A create whose name came to wait meanwhile (a read since its
            // preview) is not queued again.
            if m.at == "create" && ax::waiting_create(&c.st.borrow().access.waiting, &m.group).is_some() {
                let mut s = c.st.borrow_mut();
                s.access.change = None;
                s.access.change_for = None;
                drop(s);
                redraw(&c);
                return;
            }
            run_steps(&c, vec![argv], move |c, o| {
                let deleted = m.at == "delete" && o == common::grants::Outcome::Signed;
                let done = if m.at == "delete" {
                    format!("Deleted {}.", m.group)
                } else if !m.rename.is_empty() {
                    format!("{} is now {}.", m.group, m.rename)
                } else if m.add {
                    format!("{} joined {}.", m.device, m.group)
                } else {
                    format!("{} left {}.", m.device, m.group)
                };
                if said(c, &o, done) {
                    let mut s = c.st.borrow_mut();
                    s.access.change = None;
                    s.access.change_for = None;
                    // Gone from the groups just read: the page shows the first.
                    if deleted {
                        s.access.group.clear();
                    }
                    if m.at == "rename" {
                        s.access.group = m.rename.clone();
                        if let Some(ui) = c.ui.upgrade() {
                            ui.global::<Access>().set_renaming(false);
                        }
                    }
                    if m.at == "create" {
                        s.access.group = m.group.clone();
                        drop(s);
                        set_creating(c, false);
                    }
                }
            });
        });
    }
    {
        let c = c.clone();
        g.on_cancel_change(move || {
            {
                let mut s = c.st.borrow_mut();
                s.access.change = None;
                s.access.change_for = None;
                s.access.rename_problem.clear();
                s.access.asked += 1;
            }
            redraw(&c);
        });
    }
    {
        let c = c.clone();
        g.on_create(move |open| {
            set_creating(&c, open);
            redraw(&c);
        });
    }
    {
        let c = c.clone();
        g.on_join(move |i| {
            let m = {
                let s = c.st.borrow();
                let Some(d) = device_shown(&s) else { return };
                let Some(g) = join_groups(&s.access, &rules_name(&s, &d)).get(i.max(0) as usize).copied() else { return };
                Move { rename: String::new(), at: "device", group: g.name.clone(), group_ref: ax::group_ref(g), device: d, add: true }
            };
            if let Some(ui) = c.ui.upgrade() {
                ui.global::<Access>().set_joining(false);
            }
            ask_change(&c, m);
        });
    }
    {
        let c = c.clone();
        g.on_leave(move |group| {
            let Some(d) = device_shown(&c.st.borrow()) else { return };
            let group_ref = group_ref_of(&c.st.borrow().access, &group);
            ask_change(&c, Move { rename: String::new(), at: "device", group: group.to_string(), group_ref, device: d, add: false });
        });
    }
    {
        let c = c.clone();
        g.on_reload(move || {
            c.st.borrow_mut().access.said = (3, "Reading the rules again…".into());
            redraw(&c);
            let c2 = c.clone();
            crate::off_thread(read, move |r| {
                if let Some(reads) = r {
                    let mut s = c2.st.borrow_mut();
                    apply(&mut s, reads);
                    s.access.said = (0, String::new());
                }
                redraw(&c2);
            });
        });
    }
    {
        let c = c.clone();
        // Share with… on a router's page: who is left to pick.
        g.on_share_route(move |cidr| {
            let Some(d) = device_shown(&c.st.borrow()) else { return };
            compose_route(&c, None, &d, &cidr);
        });
    }
    {
        let c = c.clone();
        // A Use row on another device's page: who is this device, the verb
        // the row's prefix (a network, or the exit), where the router.
        g.on_use_route(move |router, cidr| {
            let Some(who) = device_shown(&c.st.borrow()) else { return };
            // Not the owner, on this device's own page: ask the owner with
            // the same command a terminal uses, filed (`--yes`).
            if wm::asks_owner(who == c.st.borrow().me, &c.st.borrow().status) {
                let exit = wm::use_offers(&c.st.borrow().devices, &who).iter().any(|u| u.router == router.as_str() && u.cidr == cidr.as_str() && u.exit);
                let words = wm::ask_owner_title(&who, &router, &cidr, exit);
                let step = wm::ask_owner_args(&who, &router, &cidr);
                run_steps(&c, vec![step], move |c, r| {
                    said(c, &r, format!("Asked the owner: {words}. It waits in their requests; the route starts once approved."));
                });
                return;
            }
            compose_route(&c, Some(ax::Sel::named("device", &who)), &router, &cidr);
        });
    }
    {
        let c = c.clone();
        g.on_open_device(move |name| {
            // A device's page is addressed by its key name; a member is
            // named by the rules' device name: the two meet at its key.
            let Some(key) = device_of_rules_name(&c.st.borrow(), &name) else { return };
            c.select(&key);
        });
    }
    {
        let c = c.clone();
        g.on_show_rule(move |key| {
            c.select("rules");
            // Opened, with the list's keyboard cursor on it.
            if let Some(ui) = c.ui.upgrade() {
                ui.global::<Access>().set_open_rule(key.clone());
                ui.global::<Access>().set_focus_rule(key);
            }
        });
    }
}

/// The window leaves the Rules, Groups or a device's page: what was started
/// there ends (`AccessState::leave_page`), so another page never shows a
/// Save for it.
pub(super) fn left_page(c: &Ctx) {
    c.st.borrow_mut().access.leave_page();
    set_creating(c, false);
    if let Some(ui) = c.ui.upgrade() {
        let g = ui.global::<Access>();
        g.set_adding(false);
        g.set_joining(false);
        g.set_renaming(false);
    }
}

/// Open or close Create a group. The window's state alone says whether the
/// form is open (`render` draws it from there, on every key and every poll),
/// and the form starts and ends empty: no name, no first device, no create
/// waiting for Save.
fn set_creating(c: &Ctx, open: bool) {
    {
        let mut s = c.st.borrow_mut();
        let a = &mut s.access;
        a.creating = open;
        a.new_name.clear();
        a.new_device = None;
        if a.change.as_ref().is_some_and(|m| m.at == "create") {
            a.change = None;
            a.change_for = None;
            a.asked += 1;
        }
    }
    if let Some(ui) = c.ui.upgrade() {
        ui.global::<Access>().set_new_name(SharedString::new());
    }
}

/// Create a group: once the name is good and a first device is picked, the
/// effect of adding it. A name with a create waiting already asks nothing:
/// the form shows that one instead.
fn ask_create(c: &Ctx) {
    let m = {
        let s = c.st.borrow();
        let groups = s.access.groups.clone().unwrap_or_default();
        let waits = ax::waiting_create(&s.access.waiting, &s.access.new_name).is_some();
        match (&s.access.new_device, ax::group_name_problem(&s.access.new_name, &groups)) {
            (Some(d), None) if !waits => Some(Move { rename: String::new(), at: "create", group: s.access.new_name.clone(), group_ref: s.access.new_name.clone(), device: d.clone(), add: true }),
            _ => None,
        }
    };
    match m {
        Some(m) => ask_change(c, m),
        None => {
            c.st.borrow_mut().access.change = None;
            redraw(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The form offers only what the CLI takes, as `rules --json` `forms`
    /// says it (the contract's recording of the CLI's output): over every
    /// verb, kind of rule and side, each combination offered is one the
    /// forms allow, and the two the CLI always refused are not offered.
    #[test]
    fn the_rule_form_offers_only_what_the_cli_takes() {
        let mut a = AccessState::default();
        apply_reads(&mut a, contract("rules"));
        let forms = a.forms.clone().expect("the contract carries forms");
        let groups = a.groups.clone().unwrap_or_default();
        a.routes = [("192.168.1.0/24", false), ("0.0.0.0/0", true)]
            .map(|(cidr, exit)| tunlion_desktop_common::api_types::RouteOffer { cidr: cidr.into(), iface: String::new(), exit })
            .to_vec();
        let mut offered = 0;
        for never in [false, true] {
            a.never = never;
            for (i, verb) in a.verbs().into_iter().enumerate() {
                assert!(forms.verb_ok(never, &verb), "never={never} {verb}");
                a.verb = i;
                for on in a.on_list(-1) {
                    assert!(forms.on_ok(never, &verb, &ax::on_kind(&on, &groups)), "never={never} {verb} on {on:?}");
                    offered += 1;
                }
            }
        }
        assert!(offered > 10, "{offered}");
        a.never = true;
        assert!(!a.verbs().iter().any(|v| v == "connect"), "never connect is refused by the CLI");
        a.never = false;
        a.verb = a.verbs().iter().position(|v| v == "connect").unwrap();
        assert!(a.on_list(-1).iter().all(|o| o.kind != "all" && o.kind != "default"), "connect on @all/@default is refused by the CLI");
    }
}
