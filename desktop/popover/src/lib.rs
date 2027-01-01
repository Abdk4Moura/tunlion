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
use tunlion_desktop_common::request_ux as ux;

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
/// false) is a normal app's window, found with Cmd-Tab or the taskbar. On
/// macOS both run from the main bundle's Contents/MacOS (an LSUIElement
/// bundle, common::popover_exe), so the window's one Dock tile is the app's
/// own, "tunlion": clicking it brings the window forward, and Quit on it
/// closes the window (the tray, with its own Quit, keeps running).
pub fn init_backend(popover: bool) -> Result<(), slint::PlatformError> {
    #[allow(unused_mut)]
    let mut b = winit::event_loop::EventLoop::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        let role = if popover { common::Role::Popover } else { common::Role::Window };
        b.with_activation_policy(if common::shows_in_dock(role) { ActivationPolicy::Regular } else { ActivationPolicy::Accessory });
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
    /// The signed requests this device can answer (the one request model).
    signed: Vec<model::SignedRow>,
    next_key: i32,
    picked: HashMap<u64, usize>,
    /// The answer handed to the tray and not yet reported: its nonce and
    /// ask id. Every row is locked meanwhile.
    in_flight: Option<(String, u64)>,
    /// The key of the row being answered (a signed request's key is not an
    /// ask id).
    in_flight_key: Option<i32>,
    /// Presses are ignored until then: just after a row changed under the
    /// pointer, a click meant for what was there must not act on what is.
    guard_until: Instant,
    report: Option<RequestsReport>,
    /// The last `requests --json` did not answer: the page says so.
    read_failed: bool,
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
            signed: vec![],
            next_key: -1,
            picked: HashMap::new(),
            in_flight: None,
            in_flight_key: None,
            guard_until: Instant::now(),
            report: None,
            read_failed: false,
            status_gen: 0,
            ending_done: HashMap::new(),
            now: None,
            model: Rc::new(VecModel::default()),
        }
    }

    fn row(&self, r: &model::RowState) -> AskRow {
        let at = AskPlace { here: window_model::this_word(), person: None };
        ask_row(r, self.picked.get(&r.ask.id).copied(), self.in_flight.as_ref().map(|(_, id)| *id), self.focus == Some(r.ask.id), &at, self.now.unwrap_or_else(common::now_secs))
    }

    fn signed_row(&self, r: &model::SignedRow) -> AskRow {
        signed_ask_row(r, self.picked.get(&(r.key as u64)).copied(), self.in_flight_key, self.focus == Some(r.key as u64), window_model::this_word(), self.now.unwrap_or_else(common::now_secs))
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

/// The lengths a request offers, in the window and the popover alike: the
/// shared rule's exactly (length.rs). No end is never offered (R5).
pub fn ask_lengths(wants: Option<&str>) -> Vec<(String, String)> {
    model::lengths(wants)
}

/// An ask as the card shows it (the popover and the window): `picked`, the
/// length chosen so far; `in_flight`, the ask whose answer is under way
/// (every row waits meanwhile); `now`, the clock the until line uses.
pub(crate) fn ask_row(r: &model::RowState, picked: Option<usize>, in_flight: Option<u64>, focused: bool, at: &AskPlace, now: u64) -> AskRow {
    let a = &r.ask;
    let verb = ux::Verb::any_of(&a.capability);
    let lens = ask_lengths(a.wants.as_deref());
    let picked = picked.unwrap_or_else(|| model::default_pick(a.wants.as_deref())).min(lens.len().saturating_sub(1));
    let (pick, label) = lens.get(picked).cloned().unwrap_or_else(|| ("1h".into(), "1 hour".into()));
    // The asker's relation is the core's decision when the CLI sent it
    // (`asker_kind`, `access_store::asker_kind_here`): a device that joined
    // with a join key is never "your device". An older CLI sent none: then
    // what this surface knows of it, else no kind word at all.
    let core_kind = a.asker_kind.as_deref().map(ux::Kind::of);
    let known = core_kind.or(at.person.map(|p| if p { ux::Kind::Person } else { ux::Kind::YourDevice }));
    // The popover does not know who the asker is: the warning fails safe,
    // and the kind word is left out rather than guessed.
    let kind = known.unwrap_or(ux::Kind::Person);
    // The asker by the name `devices` lists it under, never its key.
    let asker = a.asker_name.clone().unwrap_or_else(|| a.peer.clone());
    let on = ux::on(at.here, true, at.here);
    let end = ux::pick_end(&pick, now).map(|t| ux::end_word(t, now)).unwrap_or_default();
    let lens_choice: Vec<Choice> = lens.iter().map(|(v, l)| Choice { value: v.clone().into(), label: l.clone().into() }).collect();
    let mut sub = Vec::new();
    match known {
        Some(k) => sub.push(ux::sub(&on, k, &a.ago, a.wants.as_deref())),
        None => {
            // No kind word when this surface cannot name the asker: the
            // lines that do not apply are omitted, never guessed.
            let mut s = format!("on {} · asked {}", on, a.ago);
            let w = ux::wants_phrase(a.wants.as_deref());
            if !w.is_empty() {
                s.push_str(" · ");
                s.push_str(&w);
            }
            sub.push(s);
        }
    }
    AskRow {
        id: a.id as i32,
        peer: ux::shown(&asker).into(),
        what: verb.what().into(),
        title: ux::title(&asker, verb).into(),
        sub: sub.join("").into(),
        until: ux::until_line(&label, &end).into(),
        asker_note: SharedString::default(),
        warn: ux::warn(verb, &asker, &on, kind).into(),
        note: SharedString::default(),
        lockdown: SharedString::default(),
        accept_label: ux::accept_label(0, false, &label, window_model::proof_word()).into(),
        accept_spoken: ux::accept_spoken(0, window_model::proof_word(), &asker, verb, &on, &label, &end).into(),
        decline_label: ux::decline_label(ux::Route::TargetPerson).into(),
        decline_spoken: ux::decline_spoken(&asker, verb).into(),
        change_spoken: ux::change_spoken(&asker, verb, &label).into(),
        kind: 0,
        owner_ready: false,
        owner_why: SharedString::default(),
        step: SharedString::default(),
        focused,
        lengths: ModelRc::new(VecModel::from(lens_choice)),
        picked: picked as i32,
        busy: in_flight == Some(a.id),
        locked: in_flight.is_some(),
        done: r.done.clone().unwrap_or_default().into(),
        done_dot: false,
        choosing_open: false,
        spoken: ux::card_spoken(&asker, verb, &on, known, &a.ago, a.wants.as_deref(), &label, &end, focused).into(),
    }
}

/// A signed request as the card shows it (kind 2 for the owner's card,
/// kind 0 when this device is the target). All words come from
/// common::request_ux, so the window and the popover say the same.
#[allow(clippy::too_many_arguments)]
pub(crate) fn signed_ask_row(r: &model::SignedRow, picked: Option<usize>, in_flight: Option<i32>, focused: bool, here: &str, now: u64) -> AskRow {
    let q = &r.req;
    let kind = q.kind();
    let on = ux::on(&q.target, q.target_is_here, here);
    let ago = ux::ago(now.saturating_sub(q.asked_at));
    let lens = model::lengths(q.wants.as_deref());
    let picked = picked.unwrap_or_else(|| model::default_pick(q.wants.as_deref())).min(lens.len().saturating_sub(1));
    let (pick, label) = lens.get(picked).cloned().unwrap_or_else(|| ("1h".into(), "1 hour".into()));
    let end = ux::pick_end(&pick, now).map(|t| ux::end_word(t, now)).unwrap_or_default();
    // The proof the button names: the first at hand, or the next one when
    // the first cannot run now. With none left, or one this build does not
    // know, the button is disabled and the row says why (fail closed).
    let unavailable = window_model::proof_unavailable_line(q.proof_unavailable.as_deref());
    let answerable = !q.verb.capability().is_empty();
    let first = window_model::proof_of(&q.proofs);
    let mut chosen = first.clone();
    let mut owner_ready = answerable && (kind == 0 || chosen.is_some());
    if kind == 2 && unavailable.is_some() {
        chosen = q.proofs.get(1..).and_then(window_model::proof_of);
        owner_ready = answerable && chosen.is_some();
    }
    // The label names the first proof even when it cannot run (the line
    // says which one is unavailable), else the next, else this OS's word.
    let (proof, proof_is_file) = chosen.or(first).unwrap_or_else(|| (window_model::proof_word().to_string(), false));
    let why = if !answerable {
        ux::CANNOT_ANSWER
    } else if owner_ready {
        ""
    } else {
        unavailable.unwrap_or(ux::PROOF_UNKNOWN)
    };
    let route = q.route;
    let context = match kind {
        2 if q.is_route() => ux::ROUTE_CONTEXT.to_string(),
        2 => ux::context_line(route, &q.target, q.target_headless.unwrap_or(true)),
        _ => String::new(),
    };
    let holds = q.holds_until.map(|t| ux::holds_line(&q.asker_name, &ux::end_word(t, now))).unwrap_or_default();
    let context = [context, holds].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    let lockdown = if q.target_lockdown && q.verb != ux::Verb::Files { ux::lockdown_line(&on) } else { String::new() };
    let done = r.done.clone().unwrap_or_else(|| match q.status.as_str() {
        "pending" => String::new(),
        "accepted" => match &q.answered_on {
            Some(dev) => ux::Done::AcceptedOn { device: dev.clone() }.line(),
            None => ux::Done::Accepted { len: ux::len_word(&label) }.line(),
        },
        "declined" => match &q.answered_on {
            Some(dev) => ux::Done::DeclinedOn { device: dev.clone() }.line(),
            None => ux::Done::Declined.line(),
        },
        "withdrawn" => ux::Done::Withdrawn.line(),
        "superseded" => ux::Done::Superseded.line(),
        _ => ux::Done::Expired.line(),
    });
    let done_dot = done.starts_with("Accepted");
    AskRow {
        id: r.key,
        peer: ux::shown(&q.asker_name).into(),
        what: q.verb.what().into(),
        title: q.title().into(),
        sub: ux::sub(&on, q.asker_kind, &ago, q.wants.as_deref()).into(),
        until: ux::until_line(&label, &end).into(),
        asker_note: if q.note.is_empty() { SharedString::default() } else { ux::note_line(&q.note).into() },
        warn: ux::warn(q.verb, &q.asker_name, &on, q.asker_kind).into(),
        note: context.into(),
        lockdown: lockdown.into(),
        accept_label: ux::accept_label(kind, proof_is_file, &label, &proof).into(),
        accept_spoken: if owner_ready {
            // A file owner key names no prompt: the button, and the label,
            // name the length (D10).
            ux::accept_spoken(if proof_is_file { 0 } else { kind }, &proof, &q.asker_name, q.verb, &on, &label, &end)
        } else {
            ux::accept_unavailable_spoken(&proof, why)
        }
        .into(),
        decline_label: ux::decline_label(route).into(),
        decline_spoken: ux::decline_spoken(&q.asker_name, q.verb).into(),
        change_spoken: ux::change_spoken(&q.asker_name, q.verb, &label).into(),
        kind,
        owner_ready,
        owner_why: if owner_ready { SharedString::default() } else { why.into() },
        step: SharedString::default(),
        focused,
        lengths: ModelRc::new(VecModel::from(lens.iter().map(|(v, l)| Choice { value: v.clone().into(), label: l.clone().into() }).collect::<Vec<_>>())),
        picked: picked as i32,
        busy: in_flight == Some(r.key),
        locked: in_flight.is_some(),
        done: done.into(),
        done_dot,
        choosing_open: false,
        spoken: ux::card_spoken(&q.asker_name, q.verb, &on, Some(q.asker_kind), &ago, q.wants.as_deref(), &label, &end, focused).into(),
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
    ui.set_note(if s.read_failed { ux::SERVICE_READ_RESULT.into() } else { "".into() });
    ui.set_waiting((s.rows.iter().filter(|r| r.done.is_none()).count() + s.signed.iter().filter(|r| r.done.is_none()).count()) as i32);
    let ending: Vec<EndRow> = s.report.as_ref().map(|r| r.ending_soon.as_slice()).unwrap_or_default().iter().enumerate().map(|(i, e)| ending_row(i, e, &s.ending_done, s.now.unwrap_or_else(common::now_secs))).collect();
    if ui.get_ending().iter().collect::<Vec<_>>() != ending {
        ui.set_ending(ModelRc::new(VecModel::from(ending)));
    }
    let rows: Vec<AskRow> = s.rows.iter().map(|r| s.row(r)).chain(s.signed.iter().map(|r| s.signed_row(r))).collect();
    for (i, row) in rows.iter().enumerate() {
        if i < s.model.row_count() {
            if s.model.row_data(i).as_ref() != Some(row) {
                s.model.set_row_data(i, row.clone());
            }
        } else {
            s.model.push(row.clone());
        }
    }
    while s.model.row_count() > rows.len() {
        s.model.remove(s.model.row_count() - 1);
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
        // The CLI's one decision (`grant_cmd::access_here`): drawn only where
        // it can move the end; the tray's refusal is the backstop.
        extend: e.extends_to.is_some() && e.key.is_some(),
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
            let req = common::answer::ExtendRequest { at, extend: e.name.clone(), capability: cap.clone(), key: e.key.clone() };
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
fn apply(ui: &Popover, st: &Rc<RefCell<State>>, rep: common::DaemonReply<RequestsReport>, me: Option<String>) {
    let mut s = st.borrow_mut();
    if let Some(me) = me {
        s.me = me;
    }
    let first = s.report.is_none();
    match rep {
        common::DaemonReply::Answered(r) => {
            let now = s.now.unwrap_or_else(common::now_secs);
            let mut changed = model::merge(&mut s.rows, &r.asks);
            let fresh: Vec<window_model::Signed> = window_model::signed_requests_report(&r).into_iter().filter(|q| q.card_here()).collect();
            let State { signed, next_key, .. } = &mut *s;
            changed |= model::merge_signed(signed, &fresh, next_key, -1, now);
            if changed && !first {
                s.guard_until = Instant::now() + GUARD;
            }
            s.report = Some(r);
            s.read_failed = false;
        }
        // It said no: its own words.
        common::DaemonReply::Refused(why) => {
            s.read_failed = true;
            ui.set_note(why.into());
        }
        // No answer: said as that, never as "nothing waiting".
        common::DaemonReply::NoAnswer(_) => {
            s.read_failed = true;
            ui.set_note(ux::SERVICE_READ_RESULT.into());
        }
    }
    ui.set_phase("ok".into());
    if first {
        let idx = s
            .rows
            .iter()
            .position(|r| Some(r.ask.id) == s.focus)
            .or_else(|| s.signed.iter().position(|r| Some(r.key as u64) == s.focus))
            .unwrap_or(0);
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

pub(crate) fn read_requests() -> common::DaemonReply<RequestsReport> {
    common::read_requests(Duration::from_secs(8))
}

/// This device's name, when `set name --json` answered one. A read that
/// refused or did not answer changes no name shown (the caller keeps the
/// one it has).
pub(crate) fn read_me() -> Option<String> {
    match common::run_json(&["set", "name", "--json"], Duration::from_secs(8)) {
        common::DaemonReply::Answered(v) => v.get("value").and_then(|x| x.as_str()).map(str::to_string).filter(|s| !s.is_empty()),
        common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_) => None,
    }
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
        #[cfg(feature = "renders")]
        worker_done();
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

/// The integration tests' signal: each worker reports once its result is in
/// the window's channel, so a test waits on that event (then advances Slint's
/// mock clock to the window's poll timer) instead of sleeping in real time.
#[cfg(feature = "renders")]
static WORKER_SIGNAL: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>> = std::sync::Mutex::new(None);

#[cfg(feature = "renders")]
pub fn watch_workers(tx: std::sync::mpsc::Sender<()>) {
    *WORKER_SIGNAL.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
}

#[cfg(feature = "renders")]
pub(crate) fn worker_done() {
    if let Some(tx) = WORKER_SIGNAL.lock().unwrap_or_else(|p| p.into_inner()).clone() {
        let _ = tx.send(());
    }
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

/// Load the requests off the UI thread; the window shows "Loading" meanwhile.
fn load(ui: &Popover, st: &Rc<RefCell<State>>, need_me: bool, timing: Option<Rc<Timing>>) {
    // Your devices, read beside the asks: the asks never wait for them.
    let wd = ui.as_weak();
    off_thread(
        || bridge::devices::read(Duration::from_secs(8)),
        move |d| {
            // A read that refused or did not answer keeps the devices shown;
            // the asks' own read says whether tunlion answers.
            if let (Some(ui), Some(common::DaemonReply::Answered(devs))) = (wd.upgrade(), d) {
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
            // The worker ended without a result (it panicked): no answer.
            let (rep, me) = r.unwrap_or((common::DaemonReply::NoAnswer(common::NoAnswer::Mismatch), None));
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
/// The answer a press on card `key` hands the tray, or None when there is
/// nothing to hand: no such request waiting. Pure.
fn answer_request(s: &State, key: i32, accept: bool) -> Option<common::answer::AnswerRequest> {
    let nonce = format!("{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    if key < 0 {
        let r = s.signed.iter().find(|r| r.key == key && r.done.is_none())?;
        let q = &r.req;
        if !q.card_here() || !common::answer::request_id_ok(&q.request_id) || q.verb.capability().is_empty() {
            return None;
        }
        if q.mine && accept {
            return None;
        }
        let lens = model::lengths(q.wants.as_deref());
        let p = s.picked.get(&(key as u64)).copied().unwrap_or_else(|| model::default_pick(q.wants.as_deref())).min(lens.len().saturating_sub(1));
        let pick = lens[p].0.clone();
        return Some(common::answer::AnswerRequest {
            nonce,
            at: common::now_secs(),
            id: 0,
            peer: q.asker_device.clone(),
            capability: q.verb.capability().into(),
            wants: q.wants.clone(),
            accept,
            pick,
            me: s.me.clone(),
            request: Some(q.request_id.clone()),
            as_root: matches!(q.verb, ux::Verb::Shell { as_root: true }),
            mine: q.mine,
        });
    }
    let r = s.rows.iter().find(|r| r.ask.id as i32 == key && r.done.is_none())?;
    let a = &r.ask;
    let lens = ask_lengths(a.wants.as_deref());
    let p = s.picked.get(&a.id).copied().unwrap_or_else(|| model::default_pick(a.wants.as_deref())).min(lens.len().saturating_sub(1));
    let pick = lens[p].0.clone();
    Some(common::answer::AnswerRequest {
        nonce,
        at: common::now_secs(),
        id: a.id,
        peer: a.peer.clone(),
        capability: a.capability.clone(),
        wants: a.wants.clone(),
        accept,
        pick,
        me: s.me.clone(),
        request: None,
        as_root: false,
        mine: false,
    })
}

fn answer(ui: &Popover, st: &Rc<RefCell<State>>, key: i32, accept: bool) {
    let req = {
        let s = st.borrow();
        if s.in_flight.is_some() || Instant::now() < s.guard_until {
            return;
        }
        let Some(req) = answer_request(&s, key, accept) else { return };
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
        say(ui, st, 2, format!("Couldn't hand the answer to tunlion ({e}). Nothing was done."), false);
        return;
    }
    note(&format!("answer {key} {}", if accept { "accept" } else { "decline" }));
    {
        let mut s = st.borrow_mut();
        s.in_flight = Some((req.nonce.clone(), req.id));
        s.in_flight_key = Some(key);
    }
    render(ui, &st.borrow());
    say(ui, st, 3, if accept { format!("Accepting {}…", req.peer) } else { format!("Declining {}…", req.peer) }, true);
    // Wait for the tray's report of this press.
    let started = Instant::now();
    let w = ui.as_weak();
    let st = st.clone();
    let req2 = req.clone();
    let t = Rc::new(slint::Timer::default());
    let k = t.clone();
    t.start(slint::TimerMode::Repeated, Duration::from_millis(100), move || {
        let got = RESULTS.with(|rx| {
            let rx = rx.borrow();
            let rx = rx.as_ref()?;
            std::iter::from_fn(|| rx.try_recv().ok()).find(|r| r.nonce == req2.nonce)
        });
        let result = match got {
            Some(r) => r,
            None if started.elapsed() < ANSWER_WAIT => return,
            None => common::answer::AnswerResult {
                nonce: req2.nonce.clone(),
                id: req2.id,
                outcome: common::answer::Outcome::Unconfirmed,
                text: ux::unconfirmed_result(&req2.peer, req2.accept),
            },
        };
        k.stop();
        note(&format!("answer {}: {:?}", result.id, result.outcome));
        let Some(ui) = w.upgrade() else { return };
        // A file offer (the consent store's own ask) grants that transfer, not
        // a length: its done line is the settled "Accepted" (spec 4.9).
        let offer = req2.request.is_none() && req2.capability == "transfer";
        let done = if offer && matches!(result.outcome, common::answer::Outcome::Applied) {
            Some("Accepted".to_string())
        } else {
            model::done_line(result.outcome, &req2.pick)
        };
        {
            let mut s = st.borrow_mut();
            s.in_flight = None;
            s.in_flight_key = None;
            if let Some(done) = done.clone() {
                if let Some(r) = s.rows.iter_mut().find(|r| r.ask.id as i32 == key) {
                    r.done = Some(done);
                } else if let Some(r) = s.signed.iter_mut().find(|r| r.key == key) {
                    r.done = Some(done);
                }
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
    ui.global::<Words>().set_accept(ux::ACCEPT.into());
    ui.global::<Words>().set_withdraw(ux::WITHDRAW.into());
    ui.global::<Words>().set_ask_again(ux::ASK_AGAIN.into());
    ui.global::<Words>().set_try_again(ux::TRY_AGAIN.into());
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
    for accept in [true, false] {
        let st2 = st.clone();
        let w = ui.as_weak();
        let f = move |id: i32| {
            if let Some(ui) = w.upgrade() {
                answer(&ui, &st2, id, accept);
            }
        };
        if accept {
            ui.on_accept_ask(f);
        } else {
            ui.on_decline_ask(f);
        }
    }
    {
        let st2 = st.clone();
        ui.on_cancel_ask(move |id| {
            // The proof under way is drawn only in a fixture; a live proof
            // runs in the CLI. Cancel clears that step and says nothing was
            // signed.
            let model = st2.borrow().model.clone();
            for i in 0..model.row_count() {
                let Some(mut row) = model.row_data(i) else { continue };
                if row.id == id && row.step == "touch" {
                    row.step = SharedString::default();
                    row.owner_why = ux::proof_cancelled(window_model::proof_word()).into();
                    model.set_row_data(i, row);
                    break;
                }
            }
        });
    }
    {
        let st2 = st.clone();
        let w = ui.as_weak();
        ui.on_try_again(move || {
            if let Some(ui) = w.upgrade() {
                ui.set_phase("loading".into());
                load(&ui, &st2, false, None);
            }
        });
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
    ui.global::<Words>().set_proof(window_model::proof_word().into());
    ui.global::<Words>().set_accept(ux::ACCEPT.into());
    ui.global::<Words>().set_withdraw(ux::WITHDRAW.into());
    ui.global::<Words>().set_ask_again(ux::ASK_AGAIN.into());
    ui.global::<Words>().set_try_again(ux::TRY_AGAIN.into());
    {
        // The signed requests this device may answer, in the fixture's order
        // (the one request model): the same cards a live popover shows.
        let mut s = st.borrow_mut();
        let fresh: Vec<window_model::Signed> = window_model::signed_requests_report(&rep).into_iter().filter(|q| q.card_here()).collect();
        let mut next = s.next_key;
        model::merge_signed(&mut s.signed, &fresh, &mut next, -1, now.unwrap_or_else(common::now_secs));
        s.next_key = next;
    }
    apply(ui, &st, common::DaemonReply::Answered(rep), None);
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
    match bridge::devices::read(Duration::from_secs(8)) {
        common::DaemonReply::Answered(d) => set_devices(ui, &d, common::now_secs()),
        common::DaemonReply::Refused(why) => eprintln!("devices: {why}"),
        common::DaemonReply::NoAnswer(n) => eprintln!("devices: {n}"),
    }
    ui.set_more_open(open_more);
    show_devices(ui);
}

#[cfg(feature = "renders")]
/// The popover beside the window in one of the mockup's B states, from the
/// window's fixture (fixtures/window.json). `preview` allows the states
/// whose data the CLI does not carry yet (a file offer, the proof's own
/// states).
pub fn popover_state(ui: &Popover, state: &str, preview: bool) -> Result<(), String> {
    let key = state.strip_prefix("B/").ok_or_else(|| format!("{state}: the popover shows only B states"))?;
    if matches!(key, "files") && !preview {
        return Err(format!("{state} waits on a command that has not landed: render it with --preview"));
    }
    let v: serde_json::Value = serde_json::from_str(window::FIXTURE).map_err(|e| e.to_string())?;
    let mut req = v["requests"].clone();
    if matches!(key, "first" | "expect" | "ending" | "empty" | "error" | "loading" | "devices" | "devlock") {
        req["asks"] = serde_json::Value::Array(vec![]);
        req["access_requests"] = serde_json::Value::Array(vec![]);
    }
    if matches!(key, "first" | "expect" | "empty" | "error" | "loading" | "devices" | "devlock") {
        req["ending_soon"] = serde_json::Value::Array(vec![]);
    }
    if key == "answered"
        && let Some(arr) = req["access_requests"].as_array_mut()
    {
        // The status line under the list is the state's point: one card.
        arr.retain(|r| r["request_id"] == "7f3a9c1e04ab0000000000000000000000000000000000000000000000000000");
    }
    let rep: RequestsReport = serde_json::from_value(req).map_err(|e| e.to_string())?;
    // A signed request's key, by its id: the first is -1, in card order.
    let card_ids: Vec<String> = {
        let signed = window_model::signed_requests(&v["requests"]);
        signed.iter().filter(|q| q.card_here()).map(|q| q.request_id.clone()).collect()
    };
    let key_of = |id: &str| card_ids.iter().position(|x| x == id).map(|i| (-(i as i64 + 1)) as u64);
    let focus = match key {
        "notif" | "answered" => key_of("7f3a9c1e04ab0000000000000000000000000000000000000000000000000000"),
        "person" | "choosing" => key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901"),
        "override" => key_of("e91c0f53a2b40000000000000000000000000000000000000000000000000000"),
        "other" | "touch" | "cancelledproof" => key_of("4c8d2e10f7a20000000000000000000000000000000000000000000000000000"),
        "unavailable" => key_of("5d0e11c2aa770000000000000000000000000000000000000000000000000000"),
        "files" => None,
        _ => key_of("7f3a9c1e04ab0000000000000000000000000000000000000000000000000000"),
    };
    let status = (key == "answered").then(|| {
        let on = tunlion_desktop_common::request_ux::CaseFirst::to_lowercase_first(window_model::this_word());
        (1, ux::accepted_result("studio", ux::Verb::Folders, &on, "15:35"))
    });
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
        devs.push(window_model::Device { name: format!("{:020x}", 0x0c4f1a9e2b7d8a3c5e61u128 + i), tier: "KEY".into(), online: Some(i != 7), ephemeral: true, groups: vec!["ci".into()], group_online: Some(7), group_total: Some(8), ..Default::default() });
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
    if key == "error" {
        ui.set_phase("ok".into());
        ui.set_note(tunlion_desktop_common::request_ux::SERVICE_READ_RESULT.into());
    }
    if key == "loading" {
        ui.set_phase("loading".into());
    }
    fn set_row(asks: &ModelRc<AskRow>, i: i32, f: impl Fn(&mut AskRow)) {
        if let Some(mut a) = asks.row_data(i as usize) {
            f(&mut a);
            asks.set_row_data(i as usize, a);
        }
    }
    let asks = ui.get_asks();
    match key {
        "answered" => {
            set_row(&asks, 0, |a| {
                a.done = "Accepted for 1 hour".into();
                a.done_dot = true;
            });
            ui.set_waiting(0);
        }
        "choosing" => set_row(&asks, 1, |a| {
            a.picked = 2;
            a.choosing_open = true;
        }),
        "touch" => set_row(&asks, 3, |a| a.step = "touch".into()),
        "cancelledproof" => set_row(&asks, 3, |a| a.owner_why = ux::proof_cancelled(window_model::proof_word()).into()),
        "files" => {
            // A file offer (send-as-request, not built): drawn only in a
            // preview render.
            let current = ui.get_asks();
            if let Some(m) = current.as_any().downcast_ref::<VecModel<AskRow>>() {
                let o = &v["preview"]["offer"];
                let g = |k: &str| o[k].as_str().unwrap_or_default().to_string();
                m.push(AskRow {
                    id: 9,
                    peer: g("peer").into(),
                    what: g("count").into(),
                    title: format!("{} wants to send you {}", g("peer"), g("count")).into(),
                    sub: format!("on this Mac · your device · asked {} ago", g("ago")).into(),
                    asker_note: SharedString::default(),
                    warn: SharedString::default(),
                    note: format!("{} · {} · saves to ~/Downloads", g("names"), g("size")).into(),
                    lockdown: SharedString::default(),
                    accept_label: "Accept".into(),
                    accept_spoken: format!("Accept {} from {}", g("count"), g("peer")).into(),
                    decline_label: "Decline".into(),
                    decline_spoken: format!("Decline {}'s request to send files", g("peer")).into(),
                    change_spoken: SharedString::default(),
                    until: SharedString::default(),
                    kind: 1,
                    owner_ready: false,
                    owner_why: SharedString::default(),
                    step: SharedString::default(),
                    focused: true,
                    lengths: ModelRc::new(VecModel::from(Vec::<Choice>::new())),
                    picked: 0,
                    busy: false,
                    locked: false,
                    done: SharedString::default(),
                    done_dot: false,
                    choosing_open: false,
                    spoken: format!("{} wants to send you {}", g("peer"), g("count")).into(),
                });
            }
            ui.set_waiting(ui.get_waiting() + 1);
        }
        _ => {}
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
        devs.push(window_model::Device { ephemeral: true, groups: vec!["ci".into()], group_online: Some(1), group_total: Some(1), ..d("0c4f1a9e2b7d8a3c5e61", "KEY", Some(true)) });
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
        let r = model::RowState { ask: tunlion_desktop_common::api_types::Ask { accept: None, ago: "1m ago".into(), capability: "shell".into(), id: 3, peer: "jane".into(), wants: None, asker_name: None, asker_kind: None }, done: None };
        let warn = |person| ask_row(&r, None, None, false, &AskPlace { here: "This Mac", person }, 1_800_000_000).warn.to_string();
        assert_eq!(warn(Some(true)), "A shell lets jane do anything you can on this Mac.");
        assert_eq!(warn(None), warn(Some(true)), "unknown asker (the popover, a failed read): the warning shows");
        assert_eq!(warn(Some(false)), "", "one of your own devices");
        let files = model::RowState { ask: tunlion_desktop_common::api_types::Ask { capability: "transfer".into(), ..r.ask.clone() }, done: None };
        assert_eq!(ask_row(&files, None, None, false, &AskPlace { here: "This Mac", person: None }, 1_800_000_000).warn.as_str(), "");
        // The card's words are the spec's, not the row's old ones.
        let now = 1_800_000_000u64;
        let row = ask_row(&r, None, None, false, &AskPlace { here: "This Mac", person: Some(true) }, now);
        assert_eq!(row.title.as_str(), "jane asks to open a shell");
        assert_eq!(row.until.as_str(), format!("For 1 hour, until {}", ux::end_word(now + 3600, now)));
        assert_eq!(row.decline_label.as_str(), "Decline");
        assert_eq!(row.accept_label.as_str(), "Accept for 1 hour");
        // A key-joined agent, as `requests --json` sends it now: named as
        // `devices` lists it and related as the core decided. It listed
        // among this surface's devices (is_mine counts a key member) used to
        // make it "your device", shown by its key (agent demo 2027-01-01).
        let agent = model::RowState {
            ask: tunlion_desktop_common::api_types::Ask {
                peer: "c2e5e8bf3e3b19ee662f".into(),
                asker_name: Some("agent".into()),
                asker_kind: Some("person".into()),
                ..r.ask.clone()
            },
            done: None,
        };
        let row = ask_row(&agent, None, None, false, &AskPlace { here: "This Mac", person: Some(false) }, now);
        assert_eq!(row.title.as_str(), "agent asks to open a shell");
        assert!(!row.sub.contains("your device") && row.sub.contains("person"), "{}", row.sub);
        assert!(!row.spoken.contains("c2e5e8bf"), "{}", row.spoken);
    }

    /// The card offers no end nowhere: the lengths are exactly length.rs's,
    /// and the answer hands the tray a length from the list only.
    #[test]
    fn the_popover_offers_no_end_and_answers_with_a_length_from_the_list() {
        let mut s = State::new(Some("mac".into()), None);
        let ask = tunlion_desktop_common::api_types::Ask { accept: None, ago: "1m ago".into(), capability: "shell".into(), id: 8, peer: "jane".into(), wants: None, asker_name: None, asker_kind: None };
        model::merge(&mut s.rows, &[ask]);
        assert_eq!(ask_lengths(None), vec![("1h".to_string(), "1 hour".to_string()), ("today".into(), "Today".into()), ("7d".into(), "7 days".into()), ("30d".into(), "30 days".into())]);
        s.picked.insert(8, ask_lengths(None).len() - 1);
        let r = answer_request(&s, 8, true).expect("an answer");
        assert_eq!(r.pick, "30d");
        assert_eq!(r.request, None);
        assert!(!ux::pick_ok("never"), "no end is never a length a card grants");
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

    /// The card's Slint strings pass the standard's scan (7.4): no em
    /// dash, no decorative glyph, no capitals for emphasis, no jargon.
    #[test]
    fn the_card_slint_passes_the_hint_scan() {
        let text = include_str!("../../ui-slint/asks.slint");
        let body: String = text.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        assert!(!body.contains('\u{2014}') && !body.contains('\u{2013}'), "an em or en dash");
        for g in ["●", "◐", "✓", "✔", "✗", "✘", "→", "⚠"] {
            assert!(!body.contains(g), "the glyph {g}");
        }
        // Only the string literals the card can print.
        const ACRONYMS: [&str; 7] = ["PC", "ID", "USB", "VPN", "SSH", "DNS", "IP"];
        for line in body.lines().filter(|l| l.contains("text:") || l.contains("spoken:") || l.contains("accessible-label:")) {
            let Some(q) = line.find('"') else { continue };
            let lit = &line[q + 1..];
            for word in lit.split(|c: char| !c.is_alphanumeric()) {
                if word.chars().count() >= 3 && word.chars().all(|c| c.is_ascii_uppercase()) && !ACRONYMS.contains(&word) {
                    panic!("capitals in {line:?}: {word}");
                }
            }
            for w in ["capabilit", "principal", "ceiling", "TTL", "no end", "No end", "noend"] {
                assert!(!lit.contains(w), "{w} in {line:?}");
            }
        }
    }

    #[test]
    fn the_clicked_ask_is_scrolled_into_view() {
        assert_eq!(focus_scroll(0), 0.0);
        assert_eq!(focus_scroll(1), 0.0);
        assert_eq!(focus_scroll(3), 76.0 + 288.0 - 120.0);
    }
}
