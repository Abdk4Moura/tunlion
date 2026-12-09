//! tunlion-popover: the tray popover, drawn natively with Slint (software
//! renderer, winit backend, AccessKit), as its own on-demand process. The
//! tray starts it on a click on the icon or on a notification's body, and it
//! exits when it closes (Escape, focus loss, Details, an action that opens a
//! window). An idle tray links none of it.
//!
//! Data and actions take the same paths as the tray menu and the
//! notifications: `tunlion requests --json`, then `requests approve <id>
//! --allow <cap> --for <w>` or `requests deny <id>`, each after a fresh read
//! that finds the same ask still pending. Windows (the app window, Send,
//! Make a code) are opened by the tray, through OPEN_VIEW_REQUEST.
//!
//! Its look comes from desktop/ui-slint (tokens and components), which the
//! app's native window (`window`, `--window`) shares.

pub mod bridge;
pub mod secret_clip;
#[cfg(feature = "renders")]
pub mod headless;
pub mod model;
pub mod window;
pub mod window_model;

slint::include_modules!();

use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tunlion_desktop_common as common;
use tunlion_desktop_common::api_types::RequestsReport;

/// The popover's width, logical px. Its height follows its content, from
/// MIN_H to MAX_H.
pub const WIDTH: f32 = 340.0;
pub const MIN_H: f32 = 120.0;
pub const MAX_H: f32 = 560.0;

/// What opening the popover is told.
pub struct Opts {
    /// The ask a notification was clicked for.
    pub ask: Option<u64>,
    /// The point under (macOS, Linux top bar) or above (Windows taskbar) the
    /// tray icon, in physical px. None: a normal window the OS places.
    pub at: Option<(i32, i32)>,
    /// This device's name, when the tray knows it.
    pub me: Option<String>,
    /// The first run after install: say where tunlion lives (Q6).
    pub first: bool,
    /// When the click happened, as Unix ns from the tray, for the
    /// click-to-first-frame figure (benchmarks).
    pub t0_unix_ns: Option<u128>,
}

/// What the popover hands back to its process.
pub struct Hooks {
    /// The popover closed (Escape, focus loss, or after opening a window).
    pub closed: Box<dyn Fn()>,
    /// Open something in the tray: `window ROUTE`, `send` or `code`.
    pub open: Box<dyn Fn(&str)>,
}

/// Select the winit backend with the software renderer. Call once, before
/// any window. The popover is an accessory: no Dock icon or menu bar of its
/// own on macOS, no taskbar button on Windows. The app window (`popover`
/// false) is a normal app's window, found with Cmd-Tab or the taskbar.
pub fn init_backend(popover: bool) -> Result<(), slint::PlatformError> {
    #[allow(unused_mut)]
    let mut b = winit::event_loop::EventLoop::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        b.with_activation_policy(if popover { ActivationPolicy::Accessory } else { ActivationPolicy::Regular });
    }
    slint::BackendSelector::new()
        .backend_name("winit-software".into())
        .with_winit_event_loop_builder(b)
        .with_winit_window_attributes_hook(move |a| {
            #[cfg(windows)]
            let a = {
                use winit::platform::windows::WindowAttributesExtWindows;
                a.with_skip_taskbar(popover)
            };
            let _ = popover;
            a
        })
        .select()
}

pub fn wayland() -> bool {
    cfg!(all(unix, not(target_os = "macos"))) && std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

/// The command line, read flag by flag, so a value (a device named
/// `--version`) is never taken for a flag. Pure.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub version: bool,
    /// The app window instead of the popover.
    pub window: bool,
    /// The popover's first-run note (Q6).
    pub first: bool,
    /// List the window's render states.
    pub states: bool,
    /// A render of a state whose command has not landed (send-as-request,
    /// Receive now, Touch ID): drawn from the fixture, never shipped.
    pub preview: bool,
    pub values: HashMap<String, String>,
}

/// The flags that take a value. `--state` picks what a window render shows
/// (`A/pop`, the mockup's screen and state); `--route` is a deep link the
/// tray hands the window (`device=studio`, `ask=7`, `requests`).
const VALUE_FLAGS: &[&str] = &["--ask", "--at", "--me", "--png", "--theme", "--scale", "--fixture", "--focus", "--status", "--state", "--route", "--live", "--open"];

pub fn parse_args(args: &[String]) -> Args {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--version" {
            out.version = true;
        } else if a == "--window" {
            out.window = true;
        } else if a == "--first" {
            out.first = true;
        } else if a == "--states" {
            out.states = true;
        } else if a == "--preview" {
            out.preview = true;
        } else if VALUE_FLAGS.contains(&a.as_str())
            && let Some(v) = it.next()
        {
            out.values.insert(a.clone(), v.clone());
        }
    }
    out
}

impl Args {
    pub fn get(&self, k: &str) -> Option<String> {
        self.values.get(k).cloned()
    }
}

/// A normal framed window instead of a popover: under Wayland (a window
/// cannot place itself there), or when the tray knows no point to open at.
/// Pure.
pub fn framed(at: Option<(i32, i32)>, wayland: bool) -> bool {
    wayland || at.is_none()
}

struct State {
    me: String,
    focus: Option<u64>,
    /// Every ask shown since the popover opened, in place (model::merge).
    rows: Vec<model::RowState>,
    picked: HashMap<u64, usize>,
    /// The answer handed to the tray and not yet reported: its nonce and
    /// ask id. Every row is locked meanwhile.
    in_flight: Option<(String, u64)>,
    /// Presses are ignored until then: just after a row changed under the
    /// pointer, a click meant for what was there must not act on what is.
    guard_until: Instant,
    report: Option<RequestsReport>,
    status_gen: u64,
    /// Ending soon rows answered here, by "name/cap": what became of them.
    ending_done: HashMap<String, String>,
    /// A render's fixed clock (the fixture's `now`); else the real one.
    now: Option<u64>,
    /// The rows as Slint sees them, updated in place so their items (and
    /// the keyboard focus) survive a refresh.
    model: Rc<VecModel<AskRow>>,
}

/// How long presses are ignored after the rows changed.
const GUARD: Duration = Duration::from_millis(500);
/// How long the popover waits for the tray to report an answer.
const ANSWER_WAIT: Duration = Duration::from_secs(40);

impl State {
    fn new(me: Option<String>, focus: Option<u64>) -> State {
        State {
            me: me.unwrap_or_else(|| "this device".into()),
            focus,
            rows: vec![],
            picked: HashMap::new(),
            in_flight: None,
            guard_until: Instant::now(),
            report: None,
            status_gen: 0,
            ending_done: HashMap::new(),
            now: None,
            model: Rc::new(VecModel::default()),
        }
    }

    fn row(&self, r: &model::RowState) -> AskRow {
        let at = AskPlace { here: window_model::this_word(), person: None };
        ask_row(r, self.picked.get(&r.ask.id).copied(), self.in_flight.as_ref().map(|(_, id)| *id), self.focus == Some(r.ask.id), &at)
    }
}

/// Where an ask was made, as the card's line says it.
#[derive(Clone, Copy)]
pub struct AskPlace<'a> {
    /// "This Mac": the ask is for this device.
    pub here: &'a str,
    /// Is the asker a person (Some(true)) or one of your devices
    /// (Some(false)); None when this surface does not know.
    pub person: Option<bool>,
}

/// The lengths an ask offers, in the window and the popover alike: the
/// shared rule's, then "No end" last (granted only by its second step).
pub fn ask_lengths(wants: Option<&str>) -> Vec<(String, String)> {
    let mut l = model::lengths(wants);
    l.push(("never".into(), "No end".into()));
    l
}

/// An ask as the card shows it (the popover and the window): `picked`, the
/// length chosen so far; `in_flight`, the ask whose answer is under way
/// (every row waits meanwhile).
pub(crate) fn ask_row(r: &model::RowState, picked: Option<usize>, in_flight: Option<u64>, focused: bool, at: &AskPlace) -> AskRow {
    let a = &r.ask;
    let lens = ask_lengths(a.wants.as_deref());
    let picked = picked.unwrap_or_else(|| model::default_pick(a.wants.as_deref())).min(lens.len() - 1);
    let mut sub = vec![format!("on {}", lower_first(at.here))];
    match at.person {
        Some(true) => sub.push("person".into()),
        Some(false) => sub.push("your device".into()),
        None => {}
    }
    let when = model::sub_line(a);
    if !when.is_empty() {
        sub.push(when);
    }
    let what = model::cap_word(&a.capability);
    AskRow {
        id: a.id as i32,
        peer: a.peer.clone().into(),
        title: format!("{} asks to {}", a.peer, window_model::ask_verb(&a.capability)).into(),
        sub: sub.join(" · ").into(),
        // A shell ask warns unless the asker is known to be one of your own
        // devices: not knowing (the popover, a failed read, a person not yet
        // listed) fails safe, with the warning.
        warn: if a.capability == "shell" && at.person != Some(false) {
            format!("A shell lets {} do anything you can on {}.", a.peer, lower_first(at.here)).into()
        } else {
            SharedString::default()
        },
        note: SharedString::default(),
        kind: 0,
        owner_ready: false,
        owner_why: SharedString::default(),
        step: SharedString::default(),
        what: what.into(),
        focused,
        lengths: ModelRc::new(VecModel::from(lens.into_iter().map(|(v, l)| Choice { value: v.into(), label: l.into() }).collect::<Vec<_>>())),
        picked: picked as i32,
        busy: in_flight == Some(a.id),
        locked: in_flight.is_some(),
        done: r.done.clone().unwrap_or_default().into(),
        spoken: model::spoken(a, at.here, focused).into(),
    }
}

/// "This Mac" in a sentence: "this Mac".
/// "Relayed" from "relayed": the first letter in upper case.
pub fn upper_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

pub fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_lowercase().chain(c).collect()).unwrap_or_default()
}

/// How far to scroll so the clicked ask shows: about 96 px per row under a
/// 76 px head. Pure.
pub fn focus_scroll(index: usize) -> f32 {
    if index > 1 { (76.0 + index as f32 * 96.0 - 120.0).max(0.0) } else { 0.0 }
}

/// Bring the Slint rows up to date, in place: rows only ever change or join
/// at the end while the popover is open.
fn render(ui: &Popover, s: &State) {
    ui.set_me(s.me.clone().into());
    if let Some(r) = &s.report {
        ui.set_online(model::online_line(r).into());
    }
    ui.set_waiting(s.rows.iter().filter(|r| r.done.is_none()).count() as i32);
    let ending: Vec<EndRow> = s.report.as_ref().map(|r| r.ending_soon.as_slice()).unwrap_or_default().iter().enumerate().map(|(i, e)| ending_row(i, e, &s.ending_done, s.now.unwrap_or_else(common::now_secs))).collect();
    if ui.get_ending().iter().collect::<Vec<_>>() != ending {
        ui.set_ending(ModelRc::new(VecModel::from(ending)));
    }
    for (i, r) in s.rows.iter().enumerate() {
        let row = s.row(r);
        if i < s.model.row_count() {
            if s.model.row_data(i).as_ref() != Some(&row) {
                s.model.set_row_data(i, row);
            }
        } else {
            s.model.push(row);
        }
    }
}

/// The key an end is remembered by while the popover is open.
fn ending_key(e: &tunlion_desktop_common::api_types::EndingSoon) -> String {
    format!("{}/{}", e.name, e.cap.clone().unwrap_or_default())
}

/// One end under Ending soon, as the window says it. Pure.
pub fn ending_row(i: usize, e: &tunlion_desktop_common::api_types::EndingSoon, done: &HashMap<String, String>, now: u64) -> EndRow {
    let what = window_model::ending_what(e.cap.as_deref(), &e.caps);
    EndRow {
        key: i as i32,
        title: format!("{} can use {} for: {what}", e.name, lower_first(window_model::this_word())).into(),
        sub: format!("{}{}", window_model::until_word(e.ends, now), if window_model::ending_soon(e.ends, now) { " · ending soon" } else { "" }).into(),
        done: done.get(&ending_key(e)).cloned().unwrap_or_default().into(),
    }
}

/// Extend 1 hour: handed to the tray on the answer pipe (it reads the asks
/// again and moves only an end still coming); the outcome is its
/// notification.
fn extend_ending(ui: &Popover, st: &Rc<RefCell<State>>, k: usize) {
    let Some(e) = st.borrow().report.as_ref().and_then(|r| r.ending_soon.get(k)).cloned() else { return };
    // One capability's end, or (all its access ends together) every one,
    // as the window's Extend does.
    let caps: Vec<String> = e.cap.clone().map(|c| vec![c]).unwrap_or_else(|| e.caps.clone());
    let at = common::now_secs();
    let sent = {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        caps.iter().try_for_each(|cap| {
            let req = common::answer::ExtendRequest { at, extend: e.name.clone(), capability: cap.clone() };
            writeln!(out, "{}", serde_json::to_string(&req).unwrap_or_default())
        })
        .and_then(|_| out.flush())
    };
    match sent {
        Ok(()) => {
            note(&format!("extend {}", e.name));
            st.borrow_mut().ending_done.insert(ending_key(&e), "Extending by 1 hour. tunlion says when it's done.".into());
        }
        Err(err) => say(ui, st, 2, format!("Couldn't hand Extend to tunlion ({err}). Nothing changed."), false),
    }
    render(ui, &st.borrow());
}

/// Apply a fresh `requests --json` (None: the CLI did not answer).
fn apply(ui: &Popover, st: &Rc<RefCell<State>>, rep: Option<RequestsReport>, me: Option<String>) {
    let mut s = st.borrow_mut();
    if let Some(me) = me {
        s.me = me;
    }
    let first = s.report.is_none();
    match rep {
        Some(r) => {
            if model::merge(&mut s.rows, &r.asks) && !first {
                s.guard_until = Instant::now() + GUARD;
            }
            s.report = Some(r);
            ui.set_note("".into());
        }
        None => ui.set_note("The background service is not answering, so asks can't be shown.".into()),
    }
    ui.set_phase("ok".into());
    if first {
        let idx = s.rows.iter().position(|r| Some(r.ask.id) == s.focus).unwrap_or(0);
        ui.set_focus_y(focus_scroll(idx));
    }
    render(ui, &s);
}

/// The popover's "Your devices": the window's sidebar rows (one model,
/// window_model::sidebar), your online devices and those not reached yet,
/// then one fold line (key "") for the offline and temporary ones, and when
/// `open` those rows after it. Pure.
pub fn pop_devices(devs: &[window_model::Device], now: u64, open: bool) -> Vec<PopDevice> {
    let sb = window_model::sidebar(devs, "", now);
    let row = |r: &window_model::SideRow| PopDevice {
        key: r.key.clone().into(),
        name: r.name.clone().into(),
        online: r.online,
        right: r.right.clone().into(),
        warn: r.warn,
        spoken: r.spoken.clone().into(),
    };
    let mut out: Vec<PopDevice> = sb.own.iter().map(row).collect();
    let mut parts = vec![];
    if !sb.own_off.is_empty() {
        parts.push(format!("{} offline", sb.own_off.len()));
    }
    if !sb.temp.is_empty() {
        parts.push(format!("{} temporary", sb.temp.len()));
    }
    if !parts.is_empty() {
        out.push(PopDevice { name: parts.join(" · ").into(), ..Default::default() });
        if open {
            out.extend(sb.own_off.iter().chain(&sb.temp).map(row));
        }
    }
    out
}

thread_local! {
    /// The last devices read, so a fold redraws without reading again.
    static DEVICES: RefCell<(Vec<window_model::Device>, u64)> = const { RefCell::new((Vec::new(), 0)) };
}

fn set_devices(ui: &Popover, devs: &[window_model::Device], now: u64) {
    DEVICES.with(|d| *d.borrow_mut() = (devs.to_vec(), now));
    show_devices(ui);
}

fn show_devices(ui: &Popover) {
    let rows = DEVICES.with(|d| {
        let d = d.borrow();
        pop_devices(&d.0, d.1, ui.get_more_open())
    });
    if ui.get_devices().iter().collect::<Vec<_>>() != rows {
        ui.set_devices(ModelRc::new(VecModel::from(rows)));
    }
}

/// Show the confirmation line; it goes away by itself after a few seconds,
/// unless a newer one replaced it. `stay`: until replaced.
fn say(ui: &Popover, st: &Rc<RefCell<State>>, kind: i32, text: String, stay: bool) {
    ui.set_status(kind);
    ui.set_status_text(text.into());
    let seq = {
        let mut s = st.borrow_mut();
        s.status_gen += 1;
        s.status_gen
    };
    if stay {
        return;
    }
    let w = ui.as_weak();
    let st = st.clone();
    slint::Timer::single_shot(Duration::from_secs(8), move || {
        if st.borrow().status_gen == seq
            && let Some(ui) = w.upgrade()
        {
            ui.set_status(0);
        }
    });
}

pub(crate) fn read_requests() -> Option<RequestsReport> {
    common::run_json(&["requests", "--json"], Duration::from_secs(8)).and_then(|v| serde_json::from_value(v).ok())
}

pub(crate) fn read_me() -> Option<String> {
    common::run_json(&["set", "name", "--json"], Duration::from_secs(8))
        .and_then(|v| v.get("value").and_then(|x| x.as_str()).map(str::to_string))
        .filter(|s| !s.is_empty())
}

thread_local! {
    /// The tray's answers, read from stdin (one JSON line each).
    static RESULTS: RefCell<Option<std::sync::mpsc::Receiver<common::answer::AnswerResult>>> = const { RefCell::new(None) };
}

/// Read the tray's answers from stdin, off the UI thread. Lines that are
/// not an answer are skipped; stdin closing ends the reader.
fn read_results() {
    let (tx, rx) = std::sync::mpsc::channel();
    RESULTS.with(|r| *r.borrow_mut() = Some(rx));
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if let Ok(r) = serde_json::from_str::<common::answer::AnswerResult>(&line)
                && tx.send(r).is_err()
            {
                break;
            }
        }
    });
}

thread_local! {
    /// Timers that wait for a worker or the tray; finished ones are dropped.
    static WAITERS: RefCell<Vec<Rc<slint::Timer>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn keep(t: Rc<slint::Timer>) {
    WAITERS.with(|l| {
        let mut l = l.borrow_mut();
        l.retain(|t| t.running());
        l.push(t);
    });
}

/// Run `work` on a thread and `done` with its result on the UI thread. The
/// state stays on the UI thread (it is not Send); the result comes back
/// through a short poll of a channel. `done` gets None when the thread died
/// without a result (a panic), so whatever waits on it is released.
pub(crate) fn off_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static, done: impl Fn(Option<T>) + 'static) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    let t = Rc::new(slint::Timer::default());
    let k = t.clone();
    t.start(slint::TimerMode::Repeated, Duration::from_millis(10), move || {
        if let Some(r) = outcome(&rx) {
            k.stop();
            done(r);
        }
    });
    keep(t);
}

/// What a worker's channel says: None while it works, then its result, or
/// Some(None) once it died without one.
fn outcome<T>(rx: &std::sync::mpsc::Receiver<T>) -> Option<Option<T>> {
    match rx.try_recv() {
        Ok(v) => Some(Some(v)),
        Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(None),
        Err(std::sync::mpsc::TryRecvError::Empty) => None,
    }
}

/// Load the asks off the UI thread; the window shows "Loading" meanwhile.
fn load(ui: &Popover, st: &Rc<RefCell<State>>, need_me: bool, timing: Option<Rc<Timing>>) {
    // Your devices, read beside the asks: the asks never wait for them.
    let wd = ui.as_weak();
    off_thread(
        || bridge::devices::read(Duration::from_secs(8)),
        move |d| {
            if let (Some(ui), Some(Some(devs))) = (wd.upgrade(), d) {
                set_devices(&ui, &devs, common::now_secs());
            }
        },
    );
    let w = ui.as_weak();
    let st = st.clone();
    off_thread(
        move || {
            let me = if need_me { read_me() } else { None };
            (read_requests(), me)
        },
        move |r| {
            let (rep, me) = r.unwrap_or_default();
            if let Some(ui) = w.upgrade() {
                apply(&ui, &st, rep, me);
                if let Some(t) = &timing {
                    t.data();
                }
            }
        },
    );
}

/// Accept or Decline the ask with this id (never a row index: rows can
/// change between a press and its handling). The tray runs it
/// (common::answer), so closing the popover never loses the answer and its
/// outcome is always shown, here or as a notification.
/// The answer a press on ask `id` hands the tray, or None when there is
/// nothing to hand: no such ask waiting, or a single press on "No end"
/// (only the second press, "Yes, no end", grants it). Pure.
fn answer_request(s: &State, id: u64, accept: bool, no_end: bool) -> Option<common::answer::AnswerRequest> {
    let r = s.rows.iter().find(|r| r.ask.id == id && r.done.is_none())?;
    let a = &r.ask;
    let lens = ask_lengths(a.wants.as_deref());
    let p = s.picked.get(&a.id).copied().unwrap_or_else(|| model::default_pick(a.wants.as_deref()));
    let pick = lens[p.min(lens.len() - 1)].0.clone();
    if accept && pick == "never" && !no_end {
        return None;
    }
    Some(common::answer::AnswerRequest {
        nonce: format!("{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)),
        at: common::now_secs(),
        id: a.id,
        peer: a.peer.clone(),
        capability: a.capability.clone(),
        wants: a.wants.clone(),
        accept,
        pick,
        me: s.me.clone(),
        no_end_confirmed: no_end,
    })
}

fn answer(ui: &Popover, st: &Rc<RefCell<State>>, id: u64, accept: bool, no_end: bool) {
    let req = {
        let s = st.borrow();
        if s.in_flight.is_some() || Instant::now() < s.guard_until {
            return;
        }
        let Some(req) = answer_request(&s, id, accept, no_end) else { return };
        req
    };
    // One JSON line on stdout: a pipe only the tray that started this
    // popover holds.
    let sent = {
        use std::io::Write;
        let line = serde_json::to_string(&req).unwrap_or_default();
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}").and_then(|_| out.flush())
    };
    if let Err(e) = sent {
        say(ui, st, 2, format!("Couldn't hand the answer to tunlion ({e}). Nothing changed."), false);
        return;
    }
    note(&format!("answer {} {}", req.id, if accept { "accept" } else { "decline" }));
    st.borrow_mut().in_flight = Some((req.nonce.clone(), req.id));
    render(ui, &st.borrow());
    say(ui, st, 3, if accept { format!("Accepting {}…", req.peer) } else { format!("Declining {}…", req.peer) }, true);
    // Wait for the tray's report of this press.
    let started = Instant::now();
    let w = ui.as_weak();
    let st = st.clone();
    let t = Rc::new(slint::Timer::default());
    let k = t.clone();
    t.start(slint::TimerMode::Repeated, Duration::from_millis(100), move || {
        let got = RESULTS.with(|rx| {
            let rx = rx.borrow();
            let rx = rx.as_ref()?;
            std::iter::from_fn(|| rx.try_recv().ok()).find(|r| r.nonce == req.nonce)
        });
        let result = match got {
            Some(r) => r,
            None if started.elapsed() < ANSWER_WAIT => return,
            None => common::answer::AnswerResult {
                nonce: req.nonce.clone(),
                id: req.id,
                outcome: common::answer::Outcome::Unconfirmed,
                text: format!("Couldn't confirm that {}'s ask was {}; check tunlion.", req.peer, if req.accept { "accepted" } else { "declined" }),
            },
        };
        k.stop();
        note(&format!("answer {}: {:?}", result.id, result.outcome));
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
        render(&ui, &st.borrow());
        let kind = match result.outcome {
            common::answer::Outcome::Applied => 1,
            common::answer::Outcome::Declined => 3,
            _ => 2,
        };
        say(&ui, &st, kind, result.text, false);
        load(&ui, &st, false, None);
    });
    keep(t);
}

/// Click-to-first-frame and click-to-data, written as one JSON line to the
/// file in TUNLION_POPOVER_TIMING, for desktop/scripts/popover_bench.py.
/// Nothing is written without it.
pub struct Timing {
    t0: Instant,
    first: std::cell::Cell<Option<f64>>,
    data: std::cell::Cell<Option<f64>>,
}

impl Timing {
    pub(crate) fn new(t0_unix_ns: Option<u128>, started: Instant) -> Timing {
        // A Unix time from the tray: shift it onto this Instant clock.
        let t0 = match t0_unix_ns {
            Some(ns) => {
                let now_ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(ns);
                Instant::now().checked_sub(Duration::from_nanos(now_ns.saturating_sub(ns) as u64)).unwrap_or(started)
            }
            None => started,
        };
        Timing { t0, first: Default::default(), data: Default::default() }
    }
    pub(crate) fn frame(&self) {
        if self.first.get().is_none() {
            self.first.set(Some(self.t0.elapsed().as_secs_f64() * 1000.0));
            self.write();
        }
    }
    pub(crate) fn data(&self) {
        if self.data.get().is_none() {
            self.data.set(Some(self.t0.elapsed().as_secs_f64() * 1000.0));
            self.write();
        }
    }
    fn write(&self) {
        let (Some(f), Some(d)) = (self.first.get(), self.data.get()) else { return };
        let Some(p) = std::env::var_os("TUNLION_POPOVER_TIMING") else { return };
        let line = format!("{{\"first_frame_ms\":{f:.1},\"data_ms\":{d:.1},\"pid\":{}}}", std::process::id());
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Why the popover closed, and other events, one line each, to the file in
/// TUNLION_POPOVER_DEBUG (nothing without it). Never asks or names.
pub fn note(what: &str) {
    if let Some(p) = std::env::var_os("TUNLION_POPOVER_DEBUG") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{} {what}", SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0));
        }
    }
}

/// Where the popover goes: centred on the icon, under it (a top bar) or
/// above it (a bottom taskbar), inside the area that holds the point.
/// `area` is (x, y, width, height), physical px. Pure.
pub fn place(x: i32, y: i32, pw: i32, ph: i32, area: (i32, i32, i32, i32)) -> (i32, i32) {
    let (mx, my, mw, mh) = area;
    let px = (x - pw / 2).clamp(mx + 4, (mx + mw - pw - 4).max(mx + 4));
    let py = if y > my + mh / 2 { y - ph - 8 } else { y + 6 };
    let py = py.clamp(my + 4, (my + mh - ph - 4).max(my + 4));
    (px, py)
}

/// Where a popover goes for a given size: the anchor, brought inside the
/// usable area, and that area.
pub struct Placement {
    at: (i32, i32),
    area: (i32, i32, i32, i32),
}

impl Placement {
    pub fn new(at: (i32, i32), area: (i32, i32, i32, i32)) -> Self {
        // An anchor outside the area (a stale point, a screen that changed)
        // is brought inside it first.
        let (ax, ay, aw, ah) = area;
        let at = (at.0.clamp(ax, ax + aw - 1), at.1.clamp(ay, ay + ah - 1));
        Placement { at, area }
    }
    pub fn pos(&self, pw: i32, ph: i32) -> (i32, i32) {
        place(self.at.0, self.at.1, pw, ph, self.area)
    }
}

/// The work area that holds (x, y), physical px. Windows: the monitor's
/// rcWork (without the taskbar). Elsewhere None, and the monitor is used:
/// the macOS menu bar and a Linux top bar are above the anchor, and the
/// popover opens below them.
#[cfg(windows)]
fn work_area(x: i32, y: i32) -> Option<(i32, i32, i32, i32)> {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint};
    unsafe {
        let m = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST);
        if m.is_null() {
            return None;
        }
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(m, &mut mi) == 0 {
            return None;
        }
        let r = mi.rcWork;
        Some((r.left, r.top, r.right - r.left, r.bottom - r.top))
    }
}

#[cfg(not(windows))]
fn work_area(_x: i32, _y: i32) -> Option<(i32, i32, i32, i32)> {
    None
}

/// An open popover. Dropping it closes the window.
pub struct Open {
    pub ui: Popover,
    _st: Rc<RefCell<State>>,
}

thread_local! {
    /// The open popover's placement (one popover per process).
    static PLACE: RefCell<Option<Placement>> = const { RefCell::new(None) };
    static PENDING: RefCell<Option<(Popover, (i32, i32))>> = const { RefCell::new(None) };
}

/// A popover not focused this long after it opened stops floating on top.
const UNFOCUSED_FLOAT: Duration = Duration::from_secs(3);
/// A popover never focused nor used closes after this long.
const UNUSED_CLOSE: Duration = Duration::from_secs(60);

thread_local! {
    static FAILED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The popover could not be shown: say why, end the event loop, and make
/// the process exit non-zero; the tray logs it.
fn fail(why: &str) {
    eprintln!("tunlion-popover: {why}");
    note(why);
    FAILED.with(|f| f.set(true));
    let _ = slint::quit_event_loop();
}

/// Did showing the popover fail (see `fail`)?
pub fn failed() -> bool {
    FAILED.with(|f| f.get())
}

/// Build the popover, place it and show it. Must run on the event-loop
/// thread with the loop running (from a Timer or an event).
pub fn open(o: Opts, hooks: Hooks, started: Instant) -> Result<Open, slint::PlatformError> {
    let ui = Popover::new()?;
    PLACE.with(|c| *c.borrow_mut() = None);
    let hooks = Rc::new(hooks);
    let timing = Rc::new(Timing::new(o.t0_unix_ns, started));
    let st = Rc::new(RefCell::new(State::new(o.me.clone(), o.ask)));
    let framed = framed(o.at, wayland());
    // macOS: the window is painted opaque and AppKit cuts its corners (the
    // software renderer's surface there drops alpha). Windows 11: DWM
    // rounds it. Linux: square.
    ui.set_os_rounds(cfg!(target_os = "macos") && !framed);
    ui.set_rounded(cfg!(target_os = "macos") && !framed);
    ui.set_framed(framed);
    ui.set_asks(ModelRc::from(st.borrow().model.clone()));
    ui.set_first(o.first);
    ui.global::<Words>().set_proof(window_model::proof_word().into());
    ui.global::<Words>().set_mono(window_model::mono_family().into());
    render(&ui, &st.borrow());
    {
        let st2 = st.clone();
        let w = ui.as_weak();
        ui.on_pick(move |id, k| {
            st2.borrow_mut().picked.insert(id as u64, k.max(0) as usize);
            if let Some(ui) = w.upgrade() {
                render(&ui, &st2.borrow());
            }
        });
    }
    for (accept, no_end) in [(true, false), (true, true), (false, false)] {
        let st2 = st.clone();
        let w = ui.as_weak();
        let f = move |id: i32| {
            if let Some(ui) = w.upgrade() {
                answer(&ui, &st2, id as u64, accept, no_end);
            }
        };
        match (accept, no_end) {
            (true, false) => ui.on_accept_ask(f),
            (true, true) => ui.on_accept_no_end(f),
            _ => ui.on_decline_ask(f),
        }
    }
    {
        let st2 = st.clone();
        let w = ui.as_weak();
        ui.on_let_end(move |k| {
            let Some(ui) = w.upgrade() else { return };
            let e = st2.borrow().report.as_ref().and_then(|r| r.ending_soon.get(k as usize)).cloned();
            if let Some(e) = e {
                st2.borrow_mut().ending_done.insert(ending_key(&e), format!("Ends at {}. No more reminders.", window_model::local(e.ends, "%H:%M")));
                render(&ui, &st2.borrow());
            }
        });
    }
    {
        let st2 = st.clone();
        let w = ui.as_weak();
        ui.on_extend_ending(move |k| {
            if let Some(ui) = w.upgrade() {
                extend_ending(&ui, &st2, k as usize);
            }
        });
    }
    {
        let w = ui.as_weak();
        ui.on_fold_more(move |_| {
            if let Some(ui) = w.upgrade() {
                show_devices(&ui);
            }
        });
    }
    {
        let h = hooks.clone();
        ui.on_open_view(move |what| {
            note(&format!("open {what}"));
            (h.open)(what.as_str());
            (h.closed)();
        });
    }
    {
        let h = hooks.clone();
        ui.on_dismiss(move || {
            note("escape");
            (h.closed)()
        });
    }
    // Focus loss closes a popover, once it has had focus (a window can
    // report "unfocused" before it is first focused); a framed window stays.
    // TUNLION_DESKTOP_POPOVER_STAYS keeps it
    // (benchmarks, where a CI desktop gives a new window no focus).
    {
        let h = hooks.clone();
        let t = timing.clone();
        let had_focus = Rc::new(std::cell::Cell::new(false));
        let engaged = Rc::new(std::cell::Cell::new(false));
        let stays = framed || std::env::var_os("TUNLION_DESKTOP_POPOVER_STAYS").is_some();
        // A popover the OS never focused (focus-stealing prevention, a
        // click the tray could not hand on) has no focus to lose. It stops
        // floating over everything after a few seconds, and closes after a
        // minute unless it was used.
        if !stays {
            let (w, hf) = (ui.as_weak(), had_focus.clone());
            slint::Timer::single_shot(UNFOCUSED_FLOAT, move || {
                if !hf.get()
                    && let Some(ui) = w.upgrade()
                {
                    note("never focused: no longer on top");
                    ui.set_demoted(true);
                }
            });
            let (h, e) = (hooks.clone(), engaged.clone());
            slint::Timer::single_shot(UNUSED_CLOSE, move || {
                if !e.get() {
                    note("never focused or used: closing");
                    (h.closed)();
                }
            });
        }
        let painted = std::cell::Cell::new(false);
        let debug = std::env::var_os("TUNLION_POPOVER_DEBUG").is_some();
        ui.window().on_winit_window_event(move |w, ev| {
            if debug && !matches!(ev, winit::event::WindowEvent::RedrawRequested) {
                note(&format!("{ev:?}"));
            }
            if matches!(
                ev,
                winit::event::WindowEvent::Focused(true) | winit::event::WindowEvent::MouseInput { .. } | winit::event::WindowEvent::KeyboardInput { .. }
            ) {
                engaged.set(true);
            }
            match ev {
                // The window grows when the asks arrive: place it again for
                // its new size, so a popover that opens upwards keeps its
                // bottom edge by the icon.
                winit::event::WindowEvent::Resized(sz) => PLACE.with(|c| {
                    if let Some(pl) = c.borrow().as_ref() {
                        let (px, py) = pl.pos(sz.width as i32, sz.height as i32);
                        w.set_position(slint::PhysicalPosition::new(px, py));
                    }
                }),
                winit::event::WindowEvent::Focused(true) => had_focus.set(true),
                winit::event::WindowEvent::Focused(false) if had_focus.get() && !stays => {
                    note("focus lost");
                    (h.closed)()
                }
                winit::event::WindowEvent::CloseRequested => {
                    note("close requested");
                    (h.closed)()
                }
                winit::event::WindowEvent::RedrawRequested if !painted.get() => {
                    painted.set(true);
                    // Slint presents this frame before the zero timer runs.
                    let t = t.clone();
                    slint::Timer::single_shot(Duration::ZERO, move || t.frame());
                }
                _ => {}
            }
            EventResult::Propagate
        });
    }
    load(&ui, &st, o.me.is_none(), Some(timing.clone()));
    read_results();

    match o.at {
        Some(at) if !framed => {
            // Place, then show. The monitor list needs winit's
            // ActiveEventLoop.
            PENDING.with(|p| *p.borrow_mut() = Some((ui.clone_strong(), at)));
            let placed = slint::winit_030::invoke_from_active_event_loop(move |ael| {
                let mons: Vec<(i32, i32, i32, i32, f64)> = ael
                    .available_monitors()
                    .map(|m| (m.position().x, m.position().y, m.size().width as i32, m.size().height as i32, m.scale_factor()))
                    .collect();
                let prim = ael.primary_monitor().map(|m| (m.position().x, m.position().y, m.size().width as i32, m.size().height as i32, m.scale_factor()));
                PENDING.with(|p| {
                    if let Some((ui, (x, y))) = p.borrow_mut().take() {
                        let m = mons
                            .iter()
                            .copied()
                            .find(|&(mx, my, mw, mh, _)| x >= mx && x < mx + mw && y >= my && y < my + mh)
                            .or(prim)
                            .unwrap_or((0, 0, 1920, 1080, 1.0));
                        let area = work_area(x, y).unwrap_or((m.0, m.1, m.2, m.3));
                        let sf = m.4 as f32;
                        let h = ui.get_content_height().clamp(MIN_H, MAX_H);
                        let pl = Placement::new((x, y), area);
                        let (px, py) = pl.pos((WIDTH * sf) as i32, (h * sf) as i32);
                        ui.window().set_position(slint::PhysicalPosition::new(px, py));
                        PLACE.with(|c| *c.borrow_mut() = Some(pl));
                        if let Err(e) = ui.show() {
                            fail(&format!("could not show the popover: {e}"));
                            return;
                        }
                        after_show(&ui);
                    }
                });
            });
            if let Err(e) = placed {
                return Err(slint::PlatformError::Other(format!("could not place the popover: {e}")));
            }
        }
        _ => {
            ui.show()?;
            after_show(&ui);
        }
    }
    Ok(Open { ui, _st: st })
}

fn after_show(ui: &Popover) {
    let os_rounds = ui.get_os_rounds();
    ui.window().with_winit_window(|w| {
        w.focus_window();
        #[cfg(windows)]
        round_corners_win11(w);
        #[cfg(target_os = "macos")]
        if os_rounds {
            round_corners_mac(w);
        }
        let _ = (w, os_rounds);
    });
}

/// macOS: AppKit cuts the corners. The content view's layer gets a corner
/// radius and masks its sublayers (the renderer's surface); the window is
/// non-opaque with a clear background, so the cut corners show the desktop,
/// and its shadow follows the rounded shape.
#[cfg(target_os = "macos")]
fn round_corners_mac(w: &winit::window::Window) {
    use objc2::msg_send;
    use objc2::runtime::AnyObject;
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let Ok(h) = w.window_handle() else { return };
    let RawWindowHandle::AppKit(h) = h.as_raw() else { return };
    let view = h.ns_view.as_ptr() as *mut AnyObject;
    unsafe {
        let _: () = msg_send![view, setWantsLayer: true];
        let layer: *mut AnyObject = msg_send![view, layer];
        if !layer.is_null() {
            let _: () = msg_send![layer, setCornerRadius: 10.0f64];
            let _: () = msg_send![layer, setMasksToBounds: true];
        }
        let win: *mut AnyObject = msg_send![view, window];
        if !win.is_null() {
            let clear: *mut AnyObject = msg_send![objc2::class!(NSColor), clearColor];
            let _: () = msg_send![win, setOpaque: false];
            let _: () = msg_send![win, setBackgroundColor: clear];
            let _: () = msg_send![win, setHasShadow: true];
            let _: () = msg_send![win, invalidateShadow];
        }
    }
}

/// Keep `w` out of screenshots, recordings and screen sharing while a
/// secret is on it (a join key just made): macOS `NSWindowSharingNone`,
/// Windows `WDA_EXCLUDEFROMCAPTURE`. Linux has no such switch; there the key
/// stays masked until Reveal.
pub fn keep_out_of_captures(w: &slint::Window, on: bool) {
    w.with_winit_window(|w| {
        #[cfg(target_os = "macos")]
        {
            use objc2::msg_send;
            use objc2::runtime::AnyObject;
            use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
            if let Ok(h) = w.window_handle()
                && let RawWindowHandle::AppKit(h) = h.as_raw()
            {
                let view = h.ns_view.as_ptr() as *mut AnyObject;
                unsafe {
                    let win: *mut AnyObject = msg_send![view, window];
                    if !win.is_null() {
                        // NSWindowSharingNone = 0, NSWindowSharingReadOnly = 1.
                        let _: () = msg_send![win, setSharingType: if on { 0usize } else { 1usize }];
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
            if let Ok(h) = w.window_handle()
                && let RawWindowHandle::Win32(h) = h.as_raw()
            {
                // WDA_EXCLUDEFROMCAPTURE = 0x11, WDA_NONE = 0.
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::SetWindowDisplayAffinity(h.hwnd.get() as _, if on { 0x11 } else { 0 });
                }
            }
        }
        let _ = (w, on);
    });
}

/// Windows 11: DWM rounds the borderless window (no transparency needed).
#[cfg(windows)]
fn round_corners_win11(w: &winit::window::Window) {
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let Ok(h) = w.window_handle() else { return };
    if let RawWindowHandle::Win32(h) = h.as_raw() {
        let pref: i32 = 2; // DWMWCP_ROUND
        unsafe {
            windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute(
                h.hwnd.get() as _,
                33, // DWMWA_WINDOW_CORNER_PREFERENCE
                &pref as *const i32 as _,
                4,
            );
        }
    }
}

/// Ask the tray to open `what` (`window ROUTE`, `send`, `code`). Only a
/// screen name crosses, never a link.
pub fn ask_tray(what: &str) {
    let _ = common::write_atomic(&common::state_file(common::OPEN_VIEW_REQUEST), what.as_bytes());
}

#[cfg(feature = "renders")]
/// Fixture data for headless renders: a RequestsReport, `me`, the clicked
/// ask and a confirmation line.
pub fn fixture_state(me: &str, rep: RequestsReport, focus: Option<u64>, status: Option<(i32, String)>, now: Option<u64>, ui: &Popover) {
    let st = Rc::new(RefCell::new(State::new(Some(me.into()), focus)));
    st.borrow_mut().now = now;
    ui.set_asks(ModelRc::from(st.borrow().model.clone()));
    ui.global::<Words>().set_mono(window_model::mono_family().into());
    apply(ui, &st, Some(rep), None);
    if let Some((k, t)) = status {
        ui.set_status(k);
        ui.set_status_text(SharedString::from(t));
    }
}

#[cfg(feature = "renders")]
/// A headless render of the popover from this device's own tunlion, read
/// now (`--png OUT --live -`): what it would show if opened, with no
/// window on screen. Review only.
pub fn live_state(ui: &Popover, open_more: bool) {
    let st = Rc::new(RefCell::new(State::new(read_me(), None)));
    ui.set_asks(ModelRc::from(st.borrow().model.clone()));
    ui.global::<Words>().set_mono(window_model::mono_family().into());
    apply(ui, &st, read_requests(), None);
    if let Some(d) = bridge::devices::read(Duration::from_secs(8)) {
        set_devices(ui, &d, common::now_secs());
    }
    ui.set_more_open(open_more);
    show_devices(ui);
}

#[cfg(feature = "renders")]
/// The popover beside the window in one of the mockup's B states, from the
/// window's fixture (fixtures/window.json). `preview` allows the states
/// whose commands have not landed (a file offer, Receive now).
pub fn popover_state(ui: &Popover, state: &str, preview: bool) -> Result<(), String> {
    let key = state.strip_prefix("B/").ok_or_else(|| format!("{state}: the popover shows only B states"))?;
    if matches!(key, "files" | "expect" | "other" | "touch") && !preview {
        return Err(format!("{state} waits on a command that has not landed: render it with --preview"));
    }
    let v: serde_json::Value = serde_json::from_str(window::FIXTURE).map_err(|e| e.to_string())?;
    let mut req = v["requests"].clone();
    if matches!(key, "first" | "expect" | "ending" | "empty" | "devices" | "devlock") {
        req["asks"] = serde_json::Value::Array(vec![]);
    }
    if matches!(key, "first" | "expect" | "empty" | "devices" | "devlock") {
        req["ending_soon"] = serde_json::Value::Array(vec![]);
    }
    let rep: RequestsReport = serde_json::from_value(req).map_err(|e| e.to_string())?;
    let focus = match key {
        "person" | "noend" => Some(8),
        "files" => Some(9),
        "other" | "touch" => None,
        _ => Some(7),
    };
    let status = (key == "answered").then(|| (1, "Accepted. studio can open folders on this Mac until 15:35.".to_string()));
    fixture_state(v["me"].as_str().unwrap_or("this device"), rep, focus, status, v["now"].as_u64(), ui);
    ui.set_first(key == "first");
    // Your devices (B/devices, B/devlock): the window's fixture, with
    // runners and an offline one. The mockup's other states stay as drawn.
    let devices_state = matches!(key, "devices" | "devlock");
    let mut devs = window_model::devices(&v["devices"]);
    let now = v["now"].as_u64().unwrap_or(0);
    devs.retain(|d| window_model::is_mine(d));
    devs.push(window_model::Device { name: "pi".into(), tier: "FLEET".into(), online: Some(false), last_seen: Some(now - 30 * 3600), ..Default::default() });
    for i in 0..8 {
        devs.push(window_model::Device { name: format!("{:020x}", 0x0c4f1a9e2b7d8a3c5e61u128 + i), tier: "KEY".into(), online: Some(i != 7), ephemeral: true, groups: vec!["ci".into()], ..Default::default() });
    }
    if key == "devlock"
        && let Some(d) = devs.iter_mut().find(|d| d.name == "studio")
    {
        d.lockdown = Some(true);
    }
    ui.set_more_open(key == "devices");
    if devices_state {
        set_devices(ui, &devs, now);
    }
    if key == "expect" {
        ui.set_receive(2);
        ui.set_receive_until("14:45".into());
    }
    let asks = ui.get_asks();
    if key == "answered"
        && let Some(mut a) = asks.row_data(0)
    {
        a.done = "Accepted for 1 hour".into();
        asks.set_row_data(0, a);
    }
    if key == "noend"
        && let Some(mut a) = asks.row_data(1)
    {
        // "No end" picked, then Accept pressed: the second step, in place.
        a.picked = a.lengths.row_count() as i32 - 1;
        a.step = "noend".into();
        asks.set_row_data(1, a);
    }
    // A preview draws what has not landed: another device's request (#964,
    // the owner answers with proof) and a file offer (send-as-request).
    if preview
        && matches!(key, "files" | "other" | "touch")
        && let Some(m) = asks.as_any().downcast_ref::<VecModel<AskRow>>()
    {
        if let Some(r) = v.pointer("/requests/access_requests/0") {
            let g = |k: &str| r[k].as_str().unwrap_or_default().to_string();
            let what = g("verb").replace("open a ", "").replace("open ", "");
            m.push(AskRow {
                id: 1 << 24,
                peer: g("asker").into(),
                what: what.clone().into(),
                title: format!("{} asks to {}", g("asker"), g("verb")).into(),
                sub: format!("on {} · your device · asked 9m ago", g("target")).into(),
                note: format!("{} can answer this itself, or you confirm as the owner.", g("target")).into(),
                kind: 2,
                owner_ready: true,
                step: if key == "touch" { "touch".into() } else { SharedString::default() },
                focused: matches!(key, "other" | "touch"),
                lengths: ModelRc::new(VecModel::from(vec![Choice { value: "1h".into(), label: "1 hour".into() }])),
                spoken: format!("{} asks to {} on {}", g("asker"), g("verb"), g("target")).into(),
                ..Default::default()
            });
        }
        let o = &v["preview"]["offer"];
        let g = |k: &str| o[k].as_str().unwrap_or_default().to_string();
        m.push(AskRow {
            id: 9,
            peer: g("peer").into(),
            what: g("count").into(),
            title: format!("{} wants to send you {}", g("peer"), g("count")).into(),
            sub: format!("on this Mac · your device · asked {} ago", g("ago")).into(),
            note: format!("{} · {} · saves to ~/Downloads", g("names"), g("size")).into(),
            kind: 1,
            focused: key == "files",
            spoken: format!("{} wants to send you {}", g("peer"), g("count")).into(),
            ..Default::default()
        });
        ui.set_waiting(ui.get_waiting() + 2);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Your devices in the popover: the window's sidebar rows, offline and
    /// temporary ones behind one fold line, never a key name.
    #[test]
    fn the_popover_glances_at_your_devices() {
        let d = |name: &str, tier: &str, online: Option<bool>| window_model::Device { name: name.into(), tier: tier.into(), online, ..Default::default() };
        let mut devs = vec![d("studio", "FLEET", Some(true)), d("pi", "FLEET", Some(false)), d("jane", "EXTERNAL", Some(true))];
        devs.push(window_model::Device { ephemeral: true, groups: vec!["ci".into()], ..d("0c4f1a9e2b7d8a3c5e61", "KEY", Some(true)) });
        let closed = pop_devices(&devs, 0, false);
        let names: Vec<String> = closed.iter().map(|p| p.name.to_string()).collect();
        assert_eq!(names, ["studio", "1 offline · 1 temporary"], "people are not in the glance");
        assert_eq!(closed[1].key.as_str(), "", "the fold line");
        let open: Vec<String> = pop_devices(&devs, 0, true).iter().map(|p| p.name.to_string()).collect();
        assert_eq!(open, ["studio", "1 offline · 1 temporary", "pi", "1 runner"]);
        assert!(!open.iter().any(|n| n.contains("0c4f1a9e")), "no key name: {open:?}");
    }

    /// A worker that panics releases what waits on it: its channel reads
    /// as died, not as still working (which left the window's `loading`
    /// stuck and its polling stopped for good).
    #[test]
    fn a_worker_that_died_is_told_apart_from_one_still_working() {
        let (tx, rx) = std::sync::mpsc::channel::<u8>();
        assert_eq!(outcome(&rx), None, "working");
        tx.send(7).unwrap();
        assert_eq!(outcome(&rx), Some(Some(7)));
        let (tx, rx) = std::sync::mpsc::channel::<u8>();
        let _ = std::thread::spawn(move || {
            let _keep = tx;
            panic!("read failed");
        })
        .join();
        assert_eq!(outcome(&rx), Some(None), "died");
    }

    #[test]
    fn a_shell_ask_warns_unless_the_asker_is_one_of_yours() {
        let r = model::RowState { ask: tunlion_desktop_common::api_types::Ask { accept: None, ago: "1m ago".into(), capability: "shell".into(), id: 3, peer: "jane".into(), wants: None }, done: None };
        let warn = |person| ask_row(&r, None, None, false, &AskPlace { here: "This Mac", person }).warn.to_string();
        assert_eq!(warn(Some(true)), "A shell lets jane do anything you can on this Mac.");
        assert_eq!(warn(None), warn(Some(true)), "unknown asker (the popover, a failed read): the warning shows");
        assert_eq!(warn(Some(false)), "", "one of your own devices");
        let files = model::RowState { ask: tunlion_desktop_common::api_types::Ask { capability: "transfer".into(), ..r.ask.clone() }, done: None };
        assert_eq!(ask_row(&files, None, None, false, &AskPlace { here: "This Mac", person: None }).warn.as_str(), "");
    }

    /// The popover hands the tray no end only for the second press; a
    /// single press on "No end" hands it nothing at all.
    #[test]
    fn the_popover_hands_no_end_only_for_the_second_press() {
        let mut s = State::new(Some("mac".into()), None);
        let ask = tunlion_desktop_common::api_types::Ask { accept: None, ago: "1m ago".into(), capability: "shell".into(), id: 8, peer: "jane".into(), wants: None };
        model::merge(&mut s.rows, &[ask]);
        s.picked.insert(8, ask_lengths(None).len() - 1);
        assert!(answer_request(&s, 8, true, false).is_none(), "a single press handed no end to the tray");
        let r = answer_request(&s, 8, true, true).expect("the second press");
        assert!(r.no_end_confirmed && r.pick == "never");
        assert!(answer_request(&s, 8, false, false).is_some(), "Decline needs no second step");
        s.picked.insert(8, 0);
        assert!(!answer_request(&s, 8, true, false).unwrap().no_end_confirmed);
    }

    #[test]
    fn both_surfaces_offer_no_end_last() {
        assert_eq!(ask_lengths(Some("3d")).last().unwrap(), &("never".to_string(), "No end".to_string()));
    }

    #[test]
    fn a_bottom_anchor_opens_upwards_inside_the_work_area() {
        // 1024x768 with a 40 px taskbar; the icon in the taskbar.
        let pl = Placement::new((900, 750), (0, 0, 1024, 728));
        let (x, y) = pl.pos(340, 409);
        assert!(y + 409 <= 728 && y >= 0, "{y}");
        assert!(x + 340 <= 1024, "{x}");
        // It keeps its bottom edge by the icon as it grows.
        let (_, y2) = pl.pos(340, 494);
        assert_eq!(y2 + 494, y + 409);
        // A stale anchor below the screen is brought inside first.
        let pl = Placement::new((1200, 1040), (0, 0, 1024, 728));
        let (x, y) = pl.pos(340, 409);
        assert!(y + 409 <= 728 && x + 340 <= 1024);
    }

    #[test]
    fn a_top_anchor_opens_downwards_under_the_icon() {
        // macOS Retina menu bar, the icon at x 900.
        let pl = Placement::new((900, 40), (0, 0, 3024, 1964));
        assert_eq!(pl.pos(680, 800), (560, 46));
        // Near the right edge: kept 4 px inside.
        let pl = Placement::new((3010, 40), (0, 0, 3024, 1964));
        assert_eq!(pl.pos(680, 800).0, 3024 - 680 - 4);
        // A second monitor to the left (negative x).
        let pl = Placement::new((-200, 30), (-1920, 0, 1920, 1080));
        let (x, y) = pl.pos(425, 494);
        assert!(x >= -1920 + 4 && x + 425 <= -4 && y == 36);
    }

    #[test]
    fn taller_than_the_area_is_pinned_to_its_top() {
        assert_eq!(place(500, 700, 340, 900, (0, 0, 1024, 728)).1, 4);
    }

    #[test]
    fn a_value_is_never_a_flag() {
        let v = |a: &[&str]| parse_args(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let a = v(&["--ask", "3", "--me", "--version", "--at", "900,40"]);
        assert!(!a.version);
        assert_eq!(a.get("--me").as_deref(), Some("--version"));
        assert_eq!(a.get("--at").as_deref(), Some("900,40"));
        assert!(v(&["--version"]).version);
        assert_eq!(v(&["--me", "--png", "x"]).get("--png"), None);
    }

    #[test]
    fn framed_without_a_point_or_under_wayland() {
        assert!(framed(None, false));
        assert!(framed(Some((1, 1)), true));
        assert!(!framed(Some((1, 1)), false));
    }

    #[test]
    fn the_clicked_ask_is_scrolled_into_view() {
        assert_eq!(focus_scroll(0), 0.0);
        assert_eq!(focus_scroll(1), 0.0);
        assert_eq!(focus_scroll(3), 76.0 + 288.0 - 120.0);
    }
}
