//! The app window (`tunlion-popover --window`): devices, a device, this
//! device, requests and settings, drawn natively with Slint in the
//! popover's process type. It replaces the webview for the dashboard
//! experience; the web dashboard stays for the browser and remote access.
//!
//! Data comes only from the CLI's `--json`, through the binary the tray
//! chose (`common::cli_command`, #899): `set name`, `devices`, `requests`,
//! `status` and `set` (the settings). Changes run the CLI's own verbs:
//! `requests approve|deny` after a fresh read finds the same ask still
//! waiting (`common::answer::plan`, as the tray does for the popover), and
//! `set KEY [--peer D] -- VALUE`, `set KEY --unset`, `set --reset --yes`. No
//! daemon API of its own.
//!
//! The access model's screens are drawn from `window_model::PREVIEW_JSON`
//! and marked Preview until their commands exist.

use crate::window_model as wm;
use crate::{AllowLine, AppWindow, AuthKeyRow, AskRow, Choice, DeviceItem, Fact, KeyRow, Override, PendingRow, RuleRow, SettingGroup, SettingRow, model};
use serde_json::Value;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;
use tunlion_desktop_common as common;
use tunlion_desktop_common::api_types::RequestsReport;

/// The window's logical size when it opens, and for renders.
pub const WIDTH: f32 = 920.0;
pub const HEIGHT: f32 = 640.0;
/// How often devices, asks and recent activity (and the settings, while
/// shown) are read again.
const POLL: Duration = Duration::from_secs(5);
/// A read of one `--json` verb.
const READ: Duration = Duration::from_secs(8);
/// How long an answered ask stays in Requests, marked, before it leaves.
const DONE_GRACE: u64 = 60;

/// What the window holds between reads.
pub struct State {
    me: String,
    devices: Vec<wm::Device>,
    status: Value,
    report: Option<RequestsReport>,
    rows: Vec<model::RowState>,
    picked: HashMap<u64, usize>,
    in_flight: Option<u64>,
    settings: Vec<wm::Setting>,
    preview: wm::Preview,
    /// The device opened from Devices.
    device: Option<String>,
    /// Updated in place, so a row's controls keep their focus on a refresh.
    asks: Rc<VecModel<AskRow>>,
    /// When each answered ask was first seen done (`model::expired`).
    done_since: HashMap<u64, u64>,
    now: u64,
    /// A poll's read is running: the next tick skips rather than pile up.
    loading: bool,
    /// Reads are numbered when they start; one that ends after a newer one
    /// was applied is dropped, so a slow poll never undoes a change.
    issued: u64,
    applied: u64,
}

impl State {
    fn new(me: String, now: u64) -> State {
        let preview = serde_json::from_str(wm::PREVIEW_JSON).map(|v| wm::preview(&v, &me, now)).unwrap_or_default();
        State {
            me,
            devices: vec![],
            status: Value::Null,
            report: None,
            rows: vec![],
            picked: HashMap::new(),
            in_flight: None,
            settings: vec![],
            preview,
            device: None,
            asks: Rc::new(VecModel::default()),
            done_since: HashMap::new(),
            now,
            loading: false,
            issued: 0,
            applied: 0,
        }
    }

    /// The number of a read about to start.
    fn begin(&mut self) -> u64 {
        self.issued += 1;
        self.issued
    }

    /// Whether the read numbered `generation` may be applied: not when a
    /// read that started after it already was.
    fn fresh(&mut self, generation: u64) -> bool {
        if generation < self.applied {
            return false;
        }
        self.applied = generation;
        true
    }
}

fn list<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

/// Bring a list the window shows up to date in place: rows change where
/// they differ, and the list grows or shrinks at its end. Items, and the
/// keyboard focus and an open editor in them, survive the 5 s refresh.
fn sync<T: Clone + PartialEq + 'static>(cur: ModelRc<T>, rows: Vec<T>, set: impl FnOnce(ModelRc<T>)) {
    let Some(m) = cur.as_any().downcast_ref::<VecModel<T>>() else {
        set(list(rows));
        return;
    };
    while m.row_count() > rows.len() {
        m.remove(m.row_count() - 1);
    }
    for (i, r) in rows.into_iter().enumerate() {
        if i < m.row_count() {
            if m.row_data(i).as_ref() != Some(&r) {
                m.set_row_data(i, r);
            }
        } else {
            m.push(r);
        }
    }
}

fn allow_line(a: &wm::Allow) -> AllowLine {
    AllowLine { what: a.what.clone().into(), who: a.who.clone().into(), until: a.until.clone().into(), off: a.off }
}

fn fact((label, value): &(String, String)) -> Fact {
    Fact { label: label.clone().into(), value: value.clone().into() }
}

fn device_item(d: &wm::Device, now: u64) -> DeviceItem {
    let status = wm::status_line(d, now);
    let caps = wm::caps_words(d);
    let tag = wm::tag(d);
    DeviceItem {
        name: d.name.clone().into(),
        online: match d.online {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        },
        spoken: format!("{}, {status}, can {caps}{}", d.name, if tag.is_empty() { String::new() } else { format!(", {tag}") }).into(),
        status: status.into(),
        caps: caps.into(),
        tag: tag.into(),
    }
}

/// "2 of 5 online" (your devices).
fn online_line(devs: &[wm::Device]) -> String {
    let mine: Vec<&wm::Device> = devs.iter().filter(|d| wm::is_mine(d)).collect();
    if mine.is_empty() {
        return String::new();
    }
    format!("{} of {} online", mine.iter().filter(|d| d.online == Some(true)).count(), mine.len())
}

fn render_devices(ui: &AppWindow, s: &State) {
    let (mine, others): (Vec<&wm::Device>, Vec<&wm::Device>) = s.devices.iter().partition(|d| wm::is_mine(d));
    sync(ui.get_mine(), mine.iter().map(|d| device_item(d, s.now)).collect(), |m| ui.set_mine(m));
    sync(ui.get_others(), others.iter().map(|d| device_item(d, s.now)).collect(), |m| ui.set_others(m));
    ui.set_online_line(online_line(&s.devices).into());
    sync(ui.get_my_allows(), wm::my_allows(&s.devices).iter().map(allow_line).collect(), |m| ui.set_my_allows(m));
    sync(ui.get_recent(), wm::recent(&s.status, 5).iter().map(fact).collect(), |m| ui.set_recent(m));
    sync(ui.get_device_choices(), s.devices.iter().map(|d| Choice { value: d.name.clone().into(), label: d.name.clone().into() }).collect(), |m| {
        ui.set_device_choices(m)
    });
    if let Some(name) = &s.device
        && let Some(d) = s.devices.iter().find(|d| &d.name == name)
    {
        ui.set_device(device_item(d, s.now));
        sync(ui.get_device_facts(), wm::facts(d, s.now).iter().map(fact).collect(), |m| ui.set_device_facts(m));
        sync(ui.get_device_can(), wm::device_can(d).iter().map(allow_line).collect(), |m| ui.set_device_can(m));
        ui.set_device_allows(list(s.preview.allows_of(&d.name).iter().map(allow_line).collect()));
        ui.set_device_groups(s.preview.groups_of(&d.name).into());
    }
}

fn render_asks(ui: &AppWindow, s: &State) {
    ui.set_waiting(s.rows.iter().filter(|r| r.done.is_none()).count() as i32);
    for (i, r) in s.rows.iter().enumerate() {
        let row = crate::ask_row(r, s.picked.get(&r.ask.id).copied(), s.in_flight, false, &s.me);
        if i < s.asks.row_count() {
            if s.asks.row_data(i).as_ref() != Some(&row) {
                s.asks.set_row_data(i, row);
            }
        } else {
            s.asks.push(row);
        }
    }
    let ending = s.report.as_ref().map(|r| r.ending_soon.as_slice()).unwrap_or_default();
    sync(
        ui.get_ending(),
        ending
            .iter()
            .map(|e| {
                let caps = if e.caps.is_empty() { e.cap.clone().into_iter().collect() } else { e.caps.clone() };
                let what = caps.iter().map(|c| common::answer::cap_word(c)).collect::<Vec<_>>().join(", ");
                Fact { label: e.name.clone().into(), value: format!("{what} {}", wm::until_word(e.ends)).trim().to_string().into() }
            })
            .collect(),
        |m| ui.set_ending(m),
    );
}

fn setting_row(st: &wm::Setting) -> SettingRow {
    // -1: the value is not one of the choices (an env value); the field
    // shows it as it is rather than the first choice.
    let picked = st.choices.iter().position(|c| *c == st.value).map_or(-1, |i| i as i32);
    SettingRow {
        key: st.key.clone().into(),
        value: wm::shown(&st.value).into(),
        raw: st.value.clone().into(),
        origin: st.origin.clone().into(),
        origin_kind: wm::origin_kind(&st.origin),
        default: st.default.clone().into(),
        help: st.help.clone().into(),
        kind: st.kind.clone().into(),
        choices: list(st.choices.iter().map(|c| Choice { value: c.clone().into(), label: c.clone().into() }).collect()),
        picked,
        per_device: st.per_device,
        overrides: list(st.overrides.iter().map(|(d, v)| Override { device: d.clone().into(), value: wm::shown(v).into() }).collect()),
        strength: st.strength.clone().into(),
    }
}

/// The settings, updated in place: an open editor, and what is typed in it,
/// stay put when the settings are read again after a change.
fn render_settings(ui: &AppWindow, s: &State) {
    let groups = wm::groups(&s.settings);
    let cur = ui.get_settings();
    let same_shape = cur.row_count() == groups.len()
        && groups.iter().enumerate().all(|(i, (t, ..))| cur.row_data(i).is_some_and(|g| g.title.as_str() == t.as_str()));
    if !same_shape {
        ui.set_settings(list(
            groups
                .into_iter()
                .map(|(title, advanced, rows)| SettingGroup { title: title.into(), advanced, rows: list(rows.iter().map(setting_row).collect()) })
                .collect(),
        ));
        return;
    }
    for (i, (_, _, rows)) in groups.into_iter().enumerate() {
        if let Some(g) = cur.row_data(i) {
            sync(g.rows.clone(), rows.iter().map(setting_row).collect(), |_| {});
        }
    }
}

fn render_preview(ui: &AppWindow, p: &wm::Preview) {
    ui.set_rules(list(p.rules.iter().map(|(w, v, t, u)| RuleRow { who: w.into(), verb: v.into(), target: t.into(), until: u.into() }).collect()));
    ui.set_owner_keys(list(p.owner_keys.iter().map(|(l, s)| KeyRow { label: l.into(), sub: s.into() }).collect()));
    ui.set_pending(list(p.pending.iter().map(|(w, f)| PendingRow { what: w.into(), from: f.into() }).collect()));
    ui.set_pending_from_other(p.pending_from_other);
    ui.set_auth_keys(list(p.auth_keys.iter().map(|(i, g, s, e)| AuthKeyRow { key_id: i.into(), groups: g.into(), sub: s.into(), devices: e.into() }).collect()));
}

/// One read of everything the window shows (None: that verb did not
/// answer). Settings are read only when asked: at the start, after a
/// change, and while the Settings screen is shown.
struct Read {
    me: Option<String>,
    devices: Option<Value>,
    report: Option<RequestsReport>,
    status: Option<Value>,
    settings: Option<Value>,
}

fn read(me: bool, settings: bool) -> Read {
    Read {
        me: if me { crate::read_me() } else { None },
        devices: common::run_json(&["devices", "--json"], READ),
        report: crate::read_requests(),
        status: common::run_json(&["status", "--json"], READ),
        settings: if settings { common::run_json(&["set", "--json"], READ).filter(Value::is_array) } else { None },
    }
}

fn apply(ui: &AppWindow, st: &Rc<RefCell<State>>, generation: u64, r: Read) {
    let mut s = st.borrow_mut();
    if !s.fresh(generation) {
        return;
    }
    s.now = common::now_secs();
    if let Some(me) = r.me {
        s.me = me;
        ui.set_me(s.me.clone().into());
    }
    match r.devices {
        Some(v) => {
            s.devices = wm::devices(&v);
            ui.set_note("".into());
        }
        None => ui.set_note("The background service is not answering, so devices can't be shown.".into()),
    }
    if let Some(v) = r.status {
        s.status = v;
    }
    if let Some(rep) = r.report {
        model::merge(&mut s.rows, &rep.asks);
        s.report = Some(rep);
    }
    let now = s.now;
    let State { rows, done_since, .. } = &mut *s;
    for i in model::expired(rows, done_since, now, DONE_GRACE) {
        let id = s.rows.remove(i).ask.id;
        s.picked.remove(&id);
        // The row's own item goes, so the others keep theirs (and focus).
        if i < s.asks.row_count() {
            s.asks.remove(i);
        }
    }
    if let Some(v) = r.settings {
        s.settings = wm::settings(&v);
        render_settings(ui, &s);
    }
    ui.set_loading(false);
    render_devices(ui, &s);
    render_asks(ui, &s);
}

fn load(ui: &AppWindow, st: &Rc<RefCell<State>>, me: bool, settings: bool, timing: Option<Rc<crate::Timing>>) {
    let generation = {
        let mut s = st.borrow_mut();
        s.loading = true;
        s.begin()
    };
    let w = ui.as_weak();
    let st = st.clone();
    crate::off_thread(
        move || read(me, settings),
        move |r| {
            st.borrow_mut().loading = false;
            if let Some(ui) = w.upgrade() {
                apply(&ui, &st, generation, r);
                if let Some(t) = &timing {
                    t.data();
                }
            }
        },
    );
}

fn say(ui: &AppWindow, kind: i32, text: String) {
    ui.set_status(kind);
    ui.set_status_text(text.into());
}

/// Run a `set` change, then read the settings again.
fn change(ui: &AppWindow, st: &Rc<RefCell<State>>, key: SharedString, args: Vec<String>) {
    if !ui.get_busy_key().is_empty() {
        return;
    }
    ui.set_busy_key(key.clone());
    say(ui, 3, format!("Saving {key}…"));
    let generation = st.borrow_mut().begin();
    let w = ui.as_weak();
    let st = st.clone();
    crate::off_thread(
        move || {
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let r = common::run_cli_said(&argv, Duration::from_secs(20));
            (r, read(false, true))
        },
        move |(r, fresh)| {
            let Some(ui) = w.upgrade() else { return };
            ui.set_busy_key("".into());
            match r {
                Some((0, said)) => {
                    let line = wm::said_line(&said);
                    say(&ui, 1, if line.is_empty() { format!("Saved {key}.") } else { line });
                }
                Some((_, said)) => say(&ui, 2, format!("Not saved: {}", wm::said_line(&said))),
                None => say(&ui, 2, format!("Couldn't confirm that {key} was saved; check tunlion set {key}.")),
            }
            apply(&ui, &st, generation, fresh);
        },
    );
}

/// Accept or Decline the ask with this id, as the tray does for the
/// popover: a fresh read, the same ask still waiting, then the CLI.
fn answer(ui: &AppWindow, st: &Rc<RefCell<State>>, id: u64, accept: bool) {
    let req = {
        let s = st.borrow();
        if s.in_flight.is_some() {
            return;
        }
        let Some(r) = s.rows.iter().find(|r| r.ask.id == id && r.done.is_none()) else { return };
        let a = &r.ask;
        let lens = model::lengths(a.wants.as_deref());
        let p = s.picked.get(&a.id).copied().unwrap_or_else(|| model::default_pick(a.wants.as_deref())).min(lens.len() - 1);
        common::answer::AnswerRequest {
            nonce: format!("window-{id}-{}", common::now_secs()),
            at: common::now_secs(),
            id,
            peer: a.peer.clone(),
            capability: a.capability.clone(),
            wants: a.wants.clone(),
            accept,
            pick: lens[p].0.clone(),
            me: s.me.clone(),
        }
    };
    let generation = {
        let mut s = st.borrow_mut();
        s.in_flight = Some(id);
        s.begin()
    };
    render_asks(ui, &st.borrow());
    say(ui, 3, if accept { format!("Accepting {}…", req.peer) } else { format!("Declining {}…", req.peer) });
    let w = ui.as_weak();
    let st = st.clone();
    crate::off_thread(
        move || {
            use common::answer::{outcome, plan};
            let today = common::length::today_minutes(req.at);
            let result = match plan(&req, crate::read_requests().as_ref(), common::now_secs(), today) {
                Ok(args) => {
                    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                    outcome(&req, common::run_cli_said(&argv, Duration::from_secs(20)))
                }
                Err(r) => r,
            };
            (result, read(false, false))
        },
        move |(result, fresh)| {
            let Some(ui) = w.upgrade() else { return };
            {
                let mut s = st.borrow_mut();
                s.in_flight = None;
                if let Some(label) = model::done_label(result.outcome)
                    && let Some(r) = s.rows.iter_mut().find(|r| r.ask.id == result.id)
                {
                    r.done = Some(label.into());
                }
            }
            let kind = match result.outcome {
                common::answer::Outcome::Applied => 1,
                common::answer::Outcome::Declined => 3,
                _ => 2,
            };
            say(&ui, kind, result.text);
            apply(&ui, &st, generation, fresh);
        },
    );
}

fn wire(ui: &AppWindow, st: &Rc<RefCell<State>>) {
    ui.set_asks(ModelRc::from(st.borrow().asks.clone()));
    render_preview(ui, &st.borrow().preview);
    {
        let (st, w) = (st.clone(), ui.as_weak());
        ui.on_open_device(move |name| {
            let Some(ui) = w.upgrade() else { return };
            st.borrow_mut().device = Some(name.to_string());
            render_devices(&ui, &st.borrow());
            ui.set_screen("device".into());
        });
    }
    {
        let (st, w) = (st.clone(), ui.as_weak());
        ui.on_pick(move |id, k| {
            st.borrow_mut().picked.insert(id as u64, k.max(0) as usize);
            if let Some(ui) = w.upgrade() {
                render_asks(&ui, &st.borrow());
            }
        });
    }
    for accept in [true, false] {
        let (st, w) = (st.clone(), ui.as_weak());
        let f = move |id: i32| {
            if let Some(ui) = w.upgrade() {
                answer(&ui, &st, id as u64, accept);
            }
        };
        if accept {
            ui.on_accept_ask(f);
        } else {
            ui.on_decline_ask(f);
        }
    }
    {
        let (st, w) = (st.clone(), ui.as_weak());
        ui.on_set_value(move |key, value, device, strength| {
            if let Some(ui) = w.upgrade() {
                change(&ui, &st, key.clone(), wm::set_args(&key, &value, &device, &strength));
            }
        });
    }
    {
        let (st, w) = (st.clone(), ui.as_weak());
        ui.on_unset(move |key, device| {
            if let Some(ui) = w.upgrade() {
                change(&ui, &st, key.clone(), wm::unset_args(&key, &device));
            }
        });
    }
    {
        let (st, w) = (st.clone(), ui.as_weak());
        ui.on_reset_all(move || {
            if let Some(ui) = w.upgrade() {
                change(&ui, &st, "every setting".into(), vec!["set".into(), "--reset".into(), "--yes".into()]);
            }
        });
    }
}

/// Open the window and run until it closes. `screen` picks the first screen.
/// With TUNLION_POPOVER_TIMING set (benchmarks), the first frame and the
/// first data are timed as for the popover.
pub fn run(me: Option<String>, screen: Option<String>) -> Result<(), slint::PlatformError> {
    let started = std::time::Instant::now();
    let ui = AppWindow::new()?;
    let timing = Rc::new(crate::Timing::new(std::env::var("TUNLION_POPOVER_T0_NS").ok().and_then(|s| s.parse().ok()), started));
    {
        use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
        let (t, painted) = (timing.clone(), std::cell::Cell::new(false));
        ui.window().on_winit_window_event(move |_, ev| {
            if matches!(ev, winit::event::WindowEvent::RedrawRequested) && !painted.replace(true) {
                // Slint presents this frame before the zero timer runs.
                let t = t.clone();
                slint::Timer::single_shot(Duration::ZERO, move || t.frame());
            }
            EventResult::Propagate
        });
    }
    let st = Rc::new(RefCell::new(State::new(me.clone().unwrap_or_else(|| "this device".into()), common::now_secs())));
    ui.set_me(st.borrow().me.clone().into());
    if let Some(s) = screen {
        ui.set_screen(s.into());
    }
    ui.window().set_size(slint::LogicalSize::new(WIDTH, HEIGHT));
    wire(&ui, &st);
    load(&ui, &st, me.is_none(), true, Some(timing));
    // Devices, asks and recent activity, read again while the window is open.
    let poll = slint::Timer::default();
    {
        let (st, w) = (st.clone(), ui.as_weak());
        poll.start(slint::TimerMode::Repeated, POLL, move || {
            if let Some(ui) = w.upgrade()
                && st.borrow().in_flight.is_none()
                && !st.borrow().loading
                && ui.get_busy_key().is_empty()
            {
                // Settings too while they are shown: a change made at a
                // terminal shows here within one poll.
                let settings = ui.get_screen() == "settings";
                load(&ui, &st, false, settings, None);
            }
        });
    }
    ui.run()
}

/// The sample data a headless render shows (fixtures/window.json): the
/// CLI's `--json` for each verb, as recorded.
pub const FIXTURE: &str = include_str!("../fixtures/window.json");

/// Fill `ui` from the fixture, as a live window would from the CLI, on
/// `screen`, with the setting `open` opened. `now` places the fixture's
/// times.
pub fn fixture(ui: &AppWindow, screen: &str, open: Option<&str>) -> Result<(), String> {
    let v: Value = serde_json::from_str(FIXTURE).map_err(|e| format!("fixtures/window.json: {e}"))?;
    let now = v["now"].as_u64().unwrap_or_else(common::now_secs);
    let me = v["me"].as_str().unwrap_or("this device").to_string();
    let st = Rc::new(RefCell::new(State::new(me.clone(), now)));
    wire(ui, &st);
    ui.set_me(me.into());
    let report = serde_json::from_value(v["requests"].clone()).ok();
    let generation = st.borrow_mut().begin();
    apply(ui, &st, generation, Read { me: None, devices: Some(v["devices"].clone()), report, status: Some(v["status"].clone()), settings: Some(v["settings"].clone()) });
    // apply() takes the clock's now; a render keeps the fixture's.
    st.borrow_mut().now = now;
    render_devices(ui, &st.borrow());
    if screen == "device" {
        let name = v["open_device"].as_str().unwrap_or_default().to_string();
        st.borrow_mut().device = Some(name);
        render_devices(ui, &st.borrow());
    }
    ui.set_screen(screen.into());
    if let Some(k) = open {
        ui.set_open_key(k.into());
        if wm::ADVANCED.iter().any(|g| st.borrow().settings.iter().any(|s| s.key == k && s.group == *g)) {
            ui.set_show_advanced(true);
        }
    }
    if let Some(t) = v["status_line"].as_str().filter(|_| screen == "requests") {
        say(ui, 1, t.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::State;

    #[test]
    fn a_read_that_ends_after_a_newer_one_was_applied_is_dropped() {
        let mut s = State::new("me".into(), 0);
        let poll = s.begin();
        let after_change = s.begin();
        assert!(s.fresh(after_change));
        assert!(!s.fresh(poll), "the older poll would undo the change");
        // In order, every read applies.
        let (a, b) = (s.begin(), s.begin());
        assert!(s.fresh(a) && s.fresh(b));
    }
}
