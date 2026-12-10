//! The app window (`tunlion-popover --window`), drawn natively with Slint in
//! the popover's process type: this device's control panel, and the owner's
//! actions on other devices. Headless machines are managed from here or the
//! CLI.
//!
//! Data comes only from the CLI's `--json`, through the binary the tray
//! chose (`common::cli_command`, #899): `set name`, `devices`, `devices
//! NAME` (#964), `requests`, `status`, `set`, `owner list`, `pending list`,
//! `keys` and `reach`. Every action is one CLI verb: `requests
//! approve|deny` after a fresh read finds the same ask still waiting
//! (`common::answer::plan`), `set`, `grant`/`revoke` for Extend and
//! End now, `mount`, `shell --request`, `add --via code --json` (Make a
//! code), `join` (I have a code), `devices rename`. Open a shell starts the
//! system terminal running `tl shell NAME` (Q4). No daemon API, no second
//! reader of tunlion's files, no second signer.

use crate::bridge;
use crate::window_model as wm;
use crate::{AppWindow, AskRow, Choice, DeviceItem, ProofWay, SideItem, EndingRow, Fact, FleetRow, HereRow, Override, PlainRow, SettingRow, WhoPart, model};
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
/// A read of one `--json` verb.
const READ: Duration = Duration::from_secs(8);
/// How long an answered ask stays in Requests, marked, before it leaves.
const DONE_GRACE: u64 = 60;
/// How long Undo is offered after a narrowing this device can re-grant.
const UNDO_SECS: u64 = 10;
/// Check now waits this long for `reach`.
const REACH_SECS: u64 = 10;
/// Signed requests' card keys start here, above any consent-store id.
const SIGNED_KEYS: i32 = 1 << 24;

/// A signed request as a row: the request, and what became of it.
#[derive(Debug, Clone, PartialEq)]
struct SignedRow {
    req: wm::Signed,
    key: i32,
    done: Option<String>,
    done_at: Option<u64>,
}

/// Undo for a narrowing this device made and can re-grant itself: exactly
/// the grants it revoked, each with the end it had.
#[derive(Debug, Clone)]
struct Undo {
    device: String,
    /// (cap, its end in Unix seconds, or None for no end).
    caps: Vec<(String, Option<u64>)>,
    until: u64,
}

/// What the window holds between reads.
pub struct State {
    me: String,
    here: String,
    devices: Vec<wm::Device>,
    status: Value,
    running: bool,
    report: Option<RequestsReport>,
    rows: Vec<model::RowState>,
    signed: Vec<SignedRow>,
    next_key: i32,
    picked: HashMap<i32, usize>,
    in_flight: Option<i32>,
    settings: Vec<wm::Setting>,
    fleet: wm::Fleet,
    sel: String,
    filter: String,
    /// `devices NAME --json` (#964) for the device shown, when the CLI has it.
    view: Option<(String, Value)>,
    check: HashMap<String, (i32, String)>,
    /// The round trip the last Check connection measured, by device.
    rtt: HashMap<String, u64>,
    /// The sidebar's folds: your offline devices, temporary devices.
    off_open: bool,
    temp_open: bool,
    /// Turning lockdown off is waiting for the owner's approval: on this
    /// device (None) or on another of yours.
    lock_busy: Option<Option<String>>,
    /// The join key just made, until its sheet closes (bridge::join_key:
    /// never logged; its bytes are wiped on drop).
    join_key: Option<bridge::join_key::JoinKey>,
    /// The key's copy on the clipboard, cleared after a minute (or when the
    /// window closes) if the clipboard still holds it.
    clip: Option<crate::secret_clip::Stamp>,
    /// `set lockdown on` is under way: a second press waits.
    lock_on_busy: bool,
    /// An owner action that may wait on the phone (D9), while it runs.
    proof: Option<Proof>,
    /// The last one, for Ask your phone again.
    last_proof: Option<ProofFor>,
    /// This device's own asks (`requests --json` owner_asks), and whether a
    /// phone can be asked here.
    asks_mine: Vec<bridge::owner_ask::OwnerAskRow>,
    phone_ok: bool,
    /// Where the asking row shows ("lock:NAME", "lock:" for this device,
    /// "key").
    phone_for: String,
    /// The ask the running action announced (its id and number): the only
    /// row this window shows a number for.
    phone_ask: Option<bridge::owner_ask::Asked>,
    asks_reading: bool,
    pinned: Option<i32>,
    focus: Option<i32>,
    /// Updated in place, so a row's controls keep their focus on a refresh.
    asks: Rc<VecModel<AskRow>>,
    done_since: HashMap<u64, u64>,
    ending_done: HashMap<String, String>,
    now: u64,
    /// A poll's read is running: the next tick skips rather than pile up.
    loading: bool,
    /// Reads are numbered when they start; one that ends after a newer one
    /// was applied is dropped, so a slow poll never undoes a change.
    issued: u64,
    applied: u64,
    /// The last devices read failed: (why, when the shown data was read).
    read_failed: Option<String>,
    read_at: u64,
    undo: Option<Undo>,
    /// When End now ended a device's access here, by device: its line says
    /// "nothing · ended 14:35" until it holds something here again.
    ended: HashMap<String, u64>,
    /// `grants --json` (#1002): None where the CLI has no such command,
    /// and End now, Extend and Undo are then not available.
    grants: Option<Vec<common::grants::Grant>>,
    /// A grant change is under way: a second press waits.
    grant_busy: bool,
    /// The states whose commands have not landed, for --preview renders.
    preview: Option<Value>,
    /// The home directory, shown as `~`.
    home: Option<String>,
    /// A `--preview` render: the states whose commands have not landed show.
    show_preview: bool,
    /// Make a code's `tunlion add`, while it runs.
    code: Option<CodeJob>,
}

/// Make a code's running `tunlion add --via code --json`. It ends on Cancel
/// code (SIGTERM on Unix, the kill on Windows) and when the window closes.
/// It also ends when this process does, however it ends: the CLI withdraws
/// the code when its stdin pipe, held here, closes (every OS), and
/// common::spawn_tied adds the Linux death signal and the Windows job.
struct CodeJob {
    child: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _stdin: Option<std::process::ChildStdin>,
}

impl CodeJob {
    fn stop(&self) {
        self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(c) = self.child.lock().unwrap().as_mut() {
            common::stop(c);
        }
    }
}

impl Drop for CodeJob {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_file(common::state_file(common::BUSY));
    }
}

/// What Make a code's reader thread hands the window.
enum CodeMsg {
    Code(String),
    End { exit: Option<i32>, result: Option<Value>, cancelled: bool },
}

/// What an owner action that may ask the phone is for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProofFor {
    /// Lockdown off: another device of yours, or this one (None).
    Lock(Option<String>),
    /// A join key: its argv, and whether any number of devices may use it.
    Key { argv: Vec<String>, group: String, many: bool },
}

impl ProofFor {
    fn place(&self) -> String {
        match self {
            ProofFor::Lock(d) => format!("lock:{}", d.as_deref().unwrap_or_default()),
            ProofFor::Key { .. } => "key".into(),
        }
    }
}

/// An owner action running: the CLI (cancellable), what it is for, when it
/// started.
struct Proof {
    run: bridge::owner_ask::ProofRun,
    what: ProofFor,
    /// Touch ID chosen over the phone: its ask is withdrawn as soon as the
    /// run reports it, and the same run goes on to Touch ID (v1.2, 2).
    skip_phone: bool,
    withdrawn: bool,
}

impl State {
    fn new(me: String, now: u64) -> State {
        State {
            me,
            here: wm::this_word().to_string(),
            devices: vec![],
            status: Value::Null,
            running: true,
            report: None,
            rows: vec![],
            signed: vec![],
            next_key: SIGNED_KEYS,
            picked: HashMap::new(),
            in_flight: None,
            settings: vec![],
            fleet: wm::Fleet::default(),
            sel: "this".into(),
            filter: String::new(),
            view: None,
            check: HashMap::new(),
            rtt: HashMap::new(),
            off_open: false,
            temp_open: false,
            lock_busy: None,
            join_key: None,
            clip: None,
            lock_on_busy: false,
            proof: None,
            last_proof: None,
            asks_mine: vec![],
            phone_ok: false,
            phone_for: String::new(),
            phone_ask: None,
            asks_reading: false,
            pinned: None,
            focus: None,
            asks: Rc::new(VecModel::default()),
            done_since: HashMap::new(),
            ending_done: HashMap::new(),
            now,
            loading: false,
            issued: 0,
            applied: 0,
            read_failed: None,
            read_at: now,
            undo: None,
            ended: HashMap::new(),
            grants: None,
            grant_busy: false,
            preview: None,
            show_preview: false,
            home: home(),
            code: None,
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

    fn device(&self, name: &str) -> Option<&wm::Device> {
        self.devices.iter().find(|d| d.name == name)
    }

    fn is_device(&self) -> bool {
        !matches!(self.sel.as_str(), "requests" | "activity" | "this" | "fleet" | "settings") && !self.is_group()
    }

    /// A group of join-key members is shown (`group:...`).
    fn is_group(&self) -> bool {
        self.sel.starts_with("group:")
    }

    /// The sidebar, as the devices view orders it.
    fn sidebar(&self) -> wm::Sidebar {
        wm::sidebar(&self.devices, &self.filter, self.now)
    }

    /// The sidebar's order, for Up and Down: what is shown, folds included
    /// only when open (a filter opens them).
    fn order(&self) -> Vec<String> {
        let mut o: Vec<String> = ["requests", "activity", "this"].map(String::from).to_vec();
        let all = !self.filter.is_empty();
        o.extend(self.sidebar().order(self.off_open || all, self.temp_open || all));
        if self.fleet.here {
            o.push("fleet".into());
        }
        o.push("settings".into());
        o
    }

    /// Is the asker one of your devices or a person (None: not known here).
    fn person(&self, peer: &str) -> Option<bool> {
        self.device(peer).map(|d| !wm::is_mine(d))
    }

    fn preview_str(&self, path: &str) -> Option<String> {
        self.preview.as_ref().and_then(|p| p.pointer(path)).and_then(Value::as_str).map(str::to_string)
    }
}

fn list<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

/// Bring a list the window shows up to date in place: rows change where
/// they differ, and the list grows or shrinks at its end. Items, and the
/// keyboard focus and an open editor in them, survive the refresh.
fn sync<T: Clone + PartialEq + 'static>(cur: ModelRc<T>, rows: Vec<T>, set: impl FnOnce(ModelRc<T>)) {
    let Some(m) = cur.as_any().downcast_ref::<VecModel<T>>() else {
        set(list(rows));
        return;
    };
    sync_model(m, rows);
}

fn sync_model<T: Clone + PartialEq + 'static>(m: &VecModel<T>, rows: Vec<T>) {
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

fn fact((label, value): &(String, String)) -> Fact {
    Fact { label: label.clone().into(), value: value.clone().into() }
}

fn device_item(d: &wm::Device, now: u64) -> DeviceItem {
    let status = wm::status_line(d, now);
    let line = wm::row_line(d);
    DeviceItem {
        // The key addresses the device by its whole name; the drawn name is
        // cleaned, and a marked row says why it may look like another.
        key: d.name.clone().into(),
        name: d.shown().into(),
        online: match d.online {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        },
        person: !wm::is_mine(d),
        kind: if wm::is_mine(d) { 0 } else { 1 },
        warn: d.lockdown == Some(true),
        spoken: format!("{}, {status}, {line}", d.shown()).into(),
        line: d.mark.clone().unwrap_or(line).into(),
        right: wm::short_status(d, now).into(),
        chip: wm::end_chip(d, now).into(),
    }
}

/// The sidebar as one list: headings, folds and rows, in the devices
/// view's order, this device first. A filter opens the folds.
fn side_items(s: &State) -> Vec<SideItem> {
    let sb = s.sidebar();
    let all = !s.filter.is_empty();
    let head = |t: &str| SideItem { kind: 0, text: t.into(), ..Default::default() };
    let row = |r: &wm::SideRow| SideItem { kind: 2, device: side_item(r), ..Default::default() };
    let fold = |key: &str, text: String, open: bool, count: String| SideItem { kind: 1, text: text.into(), fold: key.into(), open, count: count.into(), ..Default::default() };
    let mut out = vec![head("Your devices")];
    if all.then(|| s.me.to_lowercase().contains(&s.filter.to_lowercase())).unwrap_or(true) {
        let version_ok = s.running;
        let lock = wm::value_of(&s.settings, "lockdown").is_some_and(|x| x.value == "on");
        let right = if lock { "locked down".to_string() } else if version_ok { crate::lower_first(&s.here) } else { "not running".into() };
        out.push(SideItem {
            kind: 2,
            device: DeviceItem {
                key: "this".into(),
                name: s.me.clone().into(),
                online: if s.running { 1 } else { 0 },
                warn: lock,
                spoken: format!("{}, {}, {right}", s.here, s.me).into(),
                right: right.into(),
                ..Default::default()
            },
            ..Default::default()
        });
    }
    out.extend(sb.own.iter().map(row));
    if !sb.own_off.is_empty() {
        if !all {
            out.push(fold("off", format!("{} offline", sb.own_off.len()), s.off_open, String::new()));
        }
        if s.off_open || all {
            out.extend(sb.own_off.iter().map(row));
        }
    }
    if !sb.temp.is_empty() {
        if !all {
            out.push(fold("temp", "Temporary devices".into(), s.temp_open, sb.temp.len().to_string()));
        }
        if s.temp_open || all {
            out.extend(sb.temp.iter().map(row));
        }
    }
    for (t, rows) in [("People", &sb.people), ("Paired", &sb.paired), ("Needs review", &sb.review)] {
        if !rows.is_empty() {
            out.push(head(t));
            out.extend(rows.iter().map(row));
        }
    }
    out
}

fn side_item(r: &wm::SideRow) -> DeviceItem {
    DeviceItem {
        key: r.key.clone().into(),
        name: r.name.clone().into(),
        online: r.online,
        person: r.kind == 1,
        kind: r.kind,
        warn: r.warn,
        line: r.line.clone().into(),
        right: r.right.clone().into(),
        chip: r.chip.clone().into(),
        spoken: r.spoken.clone().into(),
    }
}

fn plain_row(p: &wm::Plain) -> PlainRow {
    PlainRow { subj: p.subj.clone().into(), obj: p.obj.clone().into(), caps: p.caps.clone().into(), extra: p.extra.clone().into(), chip: p.chip.clone().into() }
}

fn os_word() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(windows) {
        "Windows"
    } else {
        "Linux"
    }
}

/// Whether a terminal Settings may offer is on this computer: an app on
/// macOS, a program on the PATH elsewhere.
fn terminal_here(name: &str) -> bool {
    if cfg!(target_os = "macos") {
        return name == "Terminal" || std::path::Path::new(&format!("/Applications/{name}.app")).exists();
    }
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(&exe).is_file()))
}

fn os_key() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

/// The ask cards, numeric asks first, then signed requests, then (preview)
/// a file offer.
fn card_rows(s: &State) -> Vec<AskRow> {
    let at = crate::AskPlace { here: &s.here, person: None };
    let mut out: Vec<AskRow> = s
        .rows
        .iter()
        .map(|r| {
            let at = crate::AskPlace { person: s.person(&r.ask.peer), ..at };
            let key = r.ask.id as i32;
            let mut row = crate::ask_row(r, s.picked.get(&key).copied(), s.in_flight.map(|k| k as u64), s.focus == Some(key), &at);
            row.locked = s.in_flight.is_some();
            row.busy = s.in_flight == Some(key);
            row
        })
        .collect();
    // Another device's request needs owner proof from this window (Touch
    // ID, Q5) and the one request model's routing. Neither has landed
    // (#964 and the requests lane), so outside a --preview render such a
    // card is not shown at all: no button that cannot act.
    for r in s.signed.iter().filter(|r| r.req.here || s.show_preview) {
        out.push(signed_card(s, r));
    }
    if let Some(o) = s.preview.as_ref().and_then(|p| p.get("offer_live")) {
        out.push(offer_card(s, o));
    }
    out
}

/// The lengths a signed request offers: no longer than it asked (a longer
/// one needs `--widen`, the owner's explicit choice in a terminal), and No
/// end only when it asked for no end.
fn signed_lengths(r: &wm::Signed, now: u64) -> Vec<(String, String)> {
    let all = crate::ask_lengths(None);
    let left = r.until.map(|u| u.saturating_sub(now));
    let today = common::length::today_minutes(now) * 60;
    let mut l: Vec<(String, String)> = all
        .into_iter()
        .filter(|(v, _)| match (v.as_str(), left) {
            ("never", None) => true,
            ("never", Some(_)) => false,
            (_, None) => true,
            ("today", Some(t)) => today <= t,
            (v, Some(t)) => common::length::window_secs(v).is_some_and(|s| s <= t),
        })
        .collect();
    if l.is_empty() {
        l.push(("1h".into(), "1 hour".into()));
    }
    l
}

fn signed_card(s: &State, r: &SignedRow) -> AskRow {
    let q = &r.req;
    let lens = signed_lengths(q, s.now);
    let picked = s.picked.get(&r.key).copied().unwrap_or(0).min(lens.len() - 1);
    let on = if q.here { crate::lower_first(&s.here) } else { q.target.clone() };
    let mut sub = vec![format!("on {on}")];
    match s.person(&q.asker) {
        Some(true) => sub.push("person".into()),
        Some(false) => sub.push("your device".into()),
        None => {}
    }
    sub.push(match q.until {
        Some(t) => format!("asks {}", wm::until_word(t, s.now)),
        None => "asks for no end".into(),
    });
    let mut note = if q.here { String::new() } else { format!("{} can answer this itself, or you confirm as the owner.", q.target) };
    if !q.note.is_empty() {
        note = [note, format!("\"{}\"", q.note)].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
    }
    let shellish = q.verb == "open a shell";
    AskRow {
        id: r.key,
        peer: q.asker.clone().into(),
        what: q.verb.replace("open a ", "").replace("open ", "").replace("send ", "").into(),
        title: format!("{} asks to {}", q.asker, q.verb).into(),
        sub: sub.join(" · ").into(),
        warn: if shellish && q.here && s.person(&q.asker) != Some(false) {
            format!("A shell lets {} do anything you can on {}.", q.asker, crate::lower_first(&s.here)).into()
        } else {
            SharedString::default()
        },
        note: note.into(),
        kind: if q.here { 0 } else { 2 },
        // Owner proof from the window (Touch ID, design Q5) needs #964, so
        // only a --preview render draws this card (card_rows): there it is
        // the mockup's, its proof button ready. A live window never shows
        // it, so no live button waits on what has not landed.
        owner_ready: s.show_preview,
        owner_why: SharedString::default(),
        step: if s.preview_str("/ask_step/key").is_some_and(|k| k == r.key.to_string()) { s.preview_str("/ask_step/step").unwrap_or_default().into() } else { SharedString::default() },
        focused: s.focus == Some(r.key),
        lengths: list(lens.into_iter().map(|(v, l)| Choice { value: v.into(), label: l.into() }).collect()),
        picked: picked as i32,
        busy: s.in_flight == Some(r.key),
        locked: s.in_flight.is_some(),
        done: r.done.clone().unwrap_or_default().into(),
        spoken: format!("{} asks to {} on {on}", q.asker, q.verb).into(),
    }
}

fn short_id(id: &str) -> &str {
    &id[..id.len().min(12)]
}

/// A file offer (send-as-request, not built): drawn only in preview renders.
fn offer_card(s: &State, o: &Value) -> AskRow {
    let g = |k: &str| o[k].as_str().unwrap_or_default().to_string();
    let key = o["key"].as_i64().unwrap_or(9) as i32;
    let drop = s.settings.iter().find(|x| x.key == "drop-dir").map(|x| wm::home_short(&x.value, s.home.as_deref())).unwrap_or_default();
    AskRow {
        id: key,
        peer: g("peer").into(),
        what: g("count").into(),
        title: format!("{} wants to send you {}", g("peer"), g("count")).into(),
        sub: format!("on {} · your device · asked {} ago", crate::lower_first(&s.here), g("ago")).into(),
        warn: SharedString::default(),
        note: format!("{} · {} · saves to {drop}", g("names"), g("size")).into(),
        kind: 1,
        owner_ready: false,
        owner_why: SharedString::default(),
        step: SharedString::default(),
        focused: s.focus == Some(key),
        lengths: list(vec![]),
        picked: 0,
        busy: false,
        locked: false,
        done: o["done"].as_str().unwrap_or_default().into(),
        spoken: format!("{} wants to send you {}", g("peer"), g("count")).into(),
    }
}

/// Fold a fresh read of the signed requests into the rows, keeping each in
/// its place (as `model::merge` does for the asks).
fn merge_signed(rows: &mut Vec<SignedRow>, fresh: &[wm::Signed], next_key: &mut i32, now: u64) {
    for r in rows.iter_mut().filter(|r| r.done.is_none()) {
        match fresh.iter().find(|f| f.id == r.req.id) {
            Some(f) => r.req = f.clone(),
            None => {
                r.done = Some(model::DONE_ELSEWHERE.into());
                r.done_at = Some(now);
            }
        }
    }
    for f in fresh {
        if !rows.iter().any(|r| r.req.id == f.id) {
            rows.push(SignedRow { req: f.clone(), key: *next_key, done: None, done_at: None });
            *next_key += 1;
        }
    }
}

fn render_asks(ui: &AppWindow, s: &State) {
    ui.set_grants_live(s.grants.is_some());
    let waiting = s.rows.iter().filter(|r| r.done.is_none()).count() + s.signed.iter().filter(|r| r.done.is_none() && (r.req.here || s.show_preview)).count();
    ui.set_waiting(waiting as i32 + i32::from(s.preview.as_ref().is_some_and(|p| p.get("offer_live").is_some())));
    sync_model(&s.asks, card_rows(s));
    let ending = s.report.as_ref().map(|r| r.ending_soon.as_slice()).unwrap_or_default();
    sync(
        ui.get_ending(),
        ending
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let what = wm::ending_what(e.cap.as_deref(), &e.caps);
                let k = format!("{}/{}", e.name, e.cap.clone().unwrap_or_default());
                EndingRow {
                    key: i as i32,
                    title: format!("{} can use {} for: {what}", e.name, crate::lower_first(&s.here)).into(),
                    sub: format!("{}{}", wm::until_word(e.ends, s.now), if wm::ending_soon(e.ends, s.now) { " · ending soon" } else { "" }).into(),
                    done: s.ending_done.get(&k).cloned().unwrap_or_default().into(),
                }
            })
            .collect(),
        |m| ui.set_ending(m),
    );
}

fn render_sidebar(ui: &AppWindow, s: &State) {
    let side = side_items(s);
    ui.set_side_empty(!s.filter.is_empty() && side.iter().all(|i| i.kind != 2));
    sync(ui.get_side(), side, |m| ui.set_side(m));
    ui.set_is_group(s.is_group());
    let version = wm::version(&s.status);
    ui.set_me(s.me.clone().into());
    ui.set_this_word(s.here.clone().into());
    ui.set_this_lower(crate::lower_first(&s.here).into());
    ui.set_me_line(if s.running { format!("tunlion {version} · running").replace("tunlion  ·", "tunlion ·") } else { "tunlion not running".into() }.into());
    // This device's own lockdown, from `set --json` (-1 not read yet).
    ui.set_me_lock(match wm::value_of(&s.settings, "lockdown").map(|x| x.value.as_str()) {
        Some("on") => 1,
        Some(_) => 0,
        None => -1,
    });
    let mine_all: Vec<&wm::Device> = s.devices.iter().filter(|d| wm::is_mine(d)).collect();
    let online = mine_all.iter().filter(|d| d.online == Some(true)).count();
    let mut sub = vec![os_word().to_string()];
    if s.fleet.here {
        sub.push("primary device".into());
    }
    if !mine_all.is_empty() {
        sub.push(format!("{} devices, {online} online", mine_all.len()));
    }
    ui.set_me_sub(sub.join(" · ").into());
    ui.set_fleet_here(s.fleet.here);
    ui.set_version(version.into());
    ui.set_banner(if !s.running {
        1
    } else if s.read_failed.is_some() {
        2
    } else {
        0
    });
    ui.set_banner_text(match (&s.read_failed, s.running) {
        (_, false) => format!("tunlion isn't running on {}.", crate::lower_first(&s.here)),
        (Some(why), true) => format!("Couldn't read devices: {why}"),
        _ => String::new(),
    }
    .into());
    ui.set_as_of(if s.read_failed.is_some() { wm::local(s.read_at, "%H:%M") } else { String::new() }.into());
}

fn render_this(ui: &AppWindow, s: &State) {
    let own = s.view.as_ref().filter(|(n, _)| *n == s.me).map(|(_, v)| v);
    let lines = wm::here_lines(&s.devices, &s.here, own, s.now);
    ui.set_here_lines(list(
        lines
            .iter()
            .map(|l| {
                let names: Vec<&str> = if l.who.is_empty() { vec![] } else { l.who.split(", ").collect() };
                HereRow {
                    cap: l.cap.clone().into(),
                    label: l.label.clone().into(),
                    who: list(
                        names
                            .iter()
                            .map(|n| WhoPart { name: (*n).into(), chip: l.chips.iter().find(|(c, _)| c.as_str() == *n).map(|(_, t)| t.clone()).unwrap_or_default().into() })
                            .collect(),
                    ),
                    nobody: l.nobody.clone().into(),
                    // A never on this device is not readable yet (#964,
                    // step 4): every line is allowed.
                    allowed: true,
                }
            })
            .collect(),
    ));
    ui.set_allowed_live(false);
    sync(ui.get_here_recent(), wm::recent(&s.status, &s.here, None, 3).iter().map(fact).collect(), |m| ui.set_here_recent(m));
    sync(ui.get_activity(), wm::recent(&s.status, &s.here, None, 20).iter().map(fact).collect(), |m| ui.set_activity(m));
}

fn render_device(ui: &AppWindow, s: &State) {
    let Some(d) = s.device(&s.sel).cloned() else { return };
    let person = !wm::is_mine(&d);
    let off = d.online != Some(true);
    let view = s.view.as_ref().filter(|(n, _)| *n == d.name).map(|(_, v)| v);
    let theirs = view.and_then(|v| wm::their_caps(v, &s.me));
    // Its groups: its own view (#964) where there is one, else what the join
    // key it used says (`devices --json` membership, `join-keys --json`).
    let groups = view.map(wm::view_groups).filter(|g| !g.is_empty()).unwrap_or_else(|| {
        let g = if d.groups.is_empty() { s.fleet.groups_of(&d.name) } else { d.groups.clone() };
        g.join(", ")
    });
    ui.set_device(device_item(&d, s.now));
    ui.set_device_status(wm::status_line(&d, s.now).into());
    let rtt = s.rtt.get(&d.name).copied();
    sync(ui.get_device_glance(), wm::glance(&d, rtt, s.now).iter().map(fact).collect(), |m| ui.set_device_glance(m));
    sync(ui.get_device_addrs(), wm::addresses(&d).iter().map(fact).collect(), |m| ui.set_device_addrs(m));
    ui.set_device_lock(d.lockdown == Some(true));
    ui.set_lock_busy(s.lock_busy.as_ref().is_some_and(|x| x.as_deref() == Some(d.name.as_str())));
    let their_device = s.preview_str(&format!("/people/{}", d.name));
    ui.set_device_sub(
        if person {
            [their_device.clone().unwrap_or_default(), "connected with a code".to_string()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ")
        } else {
            ["your device".to_string(), groups.clone()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ")
        }
        .into(),
    );
    // A verb runs now when the device is online and, where its own view is
    // known, it lets this device do it. Unknown: the CLI says when it runs.
    let can = |c: &str| !off && theirs.as_ref().is_none_or(|t| t.iter().any(|x| x == c));
    ui.set_can_shell(can("shell"));
    ui.set_can_files(can("transfer"));
    ui.set_can_folders(can("mount"));
    let terminal = if cfg!(target_os = "macos") { "Terminal" } else { "a terminal" };
    let (kind, why, cmd) = if off {
        (1, format!("{} is offline, so these wait until it is back.", d.shown()), String::new())
    } else if person {
        if can("transfer") { (0, String::new(), String::new()) } else { (1, format!("{} hasn't let {} send files.", d.shown(), crate::lower_first(&s.here)), String::new()) }
    } else if !can("shell") {
        (2, format!("You can't open a shell on {}.", d.shown()), String::new())
    } else {
        // A name with hidden characters is never printed as a command.
        (3, format!("Open a shell starts {terminal} with"), if d.mark.is_some() { String::new() } else { format!("tl shell {}", d.name) })
    };
    ui.set_why_kind(kind);
    ui.set_why(why.into());
    ui.set_why_cmd(cmd.into());
    // The plain lines, and a person's access with End now and Extend.
    let mut lines: Vec<PlainRow> = vec![];
    let mut grant_line = -1;
    let remote = s.preview.as_ref().and_then(|p| p.pointer(&format!("/grants_elsewhere/{}", d.name))).cloned();
    if let Some(g) = &remote {
        let until = g["until"].as_u64().unwrap_or(0);
        {
            grant_line = 0;
            lines.push(PlainRow {
                subj: d.shown().into(),
                obj: g["on"].as_str().unwrap_or("").into(),
                caps: model::cap_word(g["cap"].as_str().unwrap_or("")).into(),
                extra: "".into(),
                chip: wm::until_word(until, s.now).into(),
            });
        }
        lines.push(PlainRow { subj: d.shown().into(), obj: crate::lower_first(&s.here).into(), caps: "nothing".into(), extra: "".into(), chip: "".into() });
        lines.push(PlainRow { subj: s.here.clone().into(), obj: their_device.unwrap_or(d.shown()).into(), caps: "files".into(), extra: "".into(), chip: "".into() });
        ui.set_grant_remote(true);
    } else {
        let p = wm::plain_lines(&d, &s.here, theirs.as_deref(), s.now);
        if person && !d.caps.is_empty() && wm::first_end(&d).is_some() {
            grant_line = 0;
        }
        lines.extend(p.iter().map(plain_row));
        if d.caps.is_empty()
            && let Some(t) = s.ended.get(&d.name)
            && let Some(l) = lines.first_mut()
        {
            l.extra = format!("ended {}", wm::local(*t, "%H:%M")).into();
        }
        if person
            && let Some(dev) = their_device
            && lines.len() == 1
        {
            lines.push(PlainRow { subj: s.here.clone().into(), obj: dev.into(), caps: "nothing".into(), extra: "".into(), chip: "".into() });
        }
        ui.set_grant_remote(false);
    }
    ui.set_device_lines(list(lines));
    ui.set_grant_line(grant_line);
    ui.set_grants_live(s.grants.is_some());
    ui.set_grant_busy(s.grant_busy);
    let paused = view.is_some_and(|v| v["outsiders_paused"].as_bool() == Some(true));
    ui.set_reach(
        if person && !off {
            match d.route.as_deref() {
                Some("relay") => format!("{} is online through the relay: it works, but slower.", d.shown()),
                _ => format!("{} is reachable directly.", d.shown()),
            }
        } else {
            wm::reach_sentence(&d, &s.here, s.running, paused, s.now)
        }
        .into(),
    );
    let (ck, text) = s.check.get(&d.name).cloned().unwrap_or((0, String::new()));
    ui.set_check(ck);
    ui.set_check_text(text.into());
    sync(ui.get_device_recent(), wm::recent(&s.status, &s.here, Some(&d.name), 3).iter().map(fact).collect(), |m| ui.set_device_recent(m));
    sync(ui.get_device_facts(), wm::facts(&d, &groups, s.now).iter().map(fact).collect(), |m| ui.set_device_facts(m));
    // No command to copy for a name with hidden characters.
    let cmds = if d.mark.is_some() { vec![] } else { wm::device_commands(&d.name, person) };
    ui.set_menu_cmds(list(cmds.into_iter().map(SharedString::from).collect()));
    // The ask pinned on top, from Details.
    let pinned = s.pinned.and_then(|k| card_rows(s).into_iter().find(|a| a.id == k && a.peer.as_str() == d.name));
    ui.set_pinned(pinned.is_some());
    if let Some(a) = pinned {
        let cmd = match s.signed.iter().find(|r| r.key == a.id) {
            Some(r) => format!("tl requests approve {} -y", short_id(&r.req.id)),
            None => format!("tl requests approve {}", a.id),
        };
        ui.set_pinned_cmd(cmd.into());
        ui.set_pinned_ask(a);
    }
}

/// A group of join-key members: its label, what it is, and each member by
/// its key name (the only name it has; folded, as `devices -v` lists them).
fn render_group(ui: &AppWindow, s: &State) {
    let g = wm::key_groups(&s.devices).into_iter().find(|g| g.key == s.sel);
    ui.set_group_title(g.as_ref().map(wm::KeyGroup::label).unwrap_or_else(|| "No devices".into()).into());
    ui.set_group_sub(
        match &g {
            Some(g) if g.temporary => format!("{}. Temporary: each one is removed when it ends.", crate::upper_first(&g.detail())),
            Some(g) => format!("{}.", crate::upper_first(&g.detail())),
            None => "These devices are no longer listed here.".into(),
        }
        .into(),
    );
    let members: Vec<Fact> = g
        .iter()
        .flat_map(|g| g.members.iter())
        .map(|m| Fact { label: m.shown().into(), value: wm::status_line(m, s.now).into() })
        .collect();
    sync(ui.get_group_members(), members, |m| ui.set_group_members(m));
}

fn render_fleet(ui: &AppWindow, s: &State) {
    ui.set_fleet(list(
        s.fleet
            .lines
            .iter()
            .map(|(l, c, sub)| FleetRow { label: l.into(), count: c.into(), sub: sub.into() })
            .collect(),
    ));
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

fn home() -> Option<String> {
    std::env::var("HOME").ok().or_else(|| std::env::var("USERPROFILE").ok())
}

/// The settings, updated in place: an open editor, and what is typed in it,
/// stay put when the settings are read again after a change.
fn render_settings(ui: &AppWindow, s: &State) {
    let v = |k: &str| wm::value_of(&s.settings, k);
    ui.set_set_name(v("name").map(|x| x.value.clone()).unwrap_or_else(|| s.me.clone()).into());
    ui.set_set_drop(v("drop-dir").map(|x| wm::home_short(&x.value, s.home.as_deref())).unwrap_or_default().into());
    ui.set_set_unpack(v("auto-extract").is_some_and(|x| x.value == "on"));
    let relay = v("relay");
    let choices: Vec<String> = relay.map(|r| r.choices.clone()).unwrap_or_default();
    ui.set_relay_choices(list(choices.iter().map(|c| Choice { value: c.into(), label: wm::relay_word(c).into() }).collect()));
    ui.set_set_relay(relay.and_then(|r| choices.iter().position(|c| *c == r.value)).unwrap_or(0) as i32);
    let auto = v(wm::AUTO_ACCEPT);
    ui.set_auto_accept_live(auto.is_some());
    let auto_choices: Vec<String> = auto.map(|a| a.choices.clone()).filter(|c| !c.is_empty()).unwrap_or_else(|| vec!["nobody".into(), "mine".into(), "chosen".into()]);
    ui.set_auto_accept_choices(list(
        auto_choices
            .iter()
            .map(|c| Choice {
                value: c.into(),
                label: match c.as_str() {
                    "nobody" => "Nobody, always ask",
                    "mine" => "My devices",
                    "chosen" => "Chosen devices…",
                    o => o,
                }
                .into(),
            })
            .collect(),
    ));
    ui.set_auto_accept(auto.and_then(|a| auto_choices.iter().position(|c| *c == a.value)).unwrap_or(0) as i32);
    // Open a shell in (Q4): a render shows a fixed list, not this machine's.
    let terms = if s.preview.is_some() { wm::terminal_choices(os_key(), |t| t == "Terminal" || t == "gnome-terminal") } else { wm::terminal_choices(os_key(), terminal_here) };
    let picked = if s.preview.is_some() { String::new() } else { common::prefs().terminal.unwrap_or_default() };
    ui.set_term_picked(terms.iter().position(|(v, _)| *v == picked).unwrap_or(0) as i32);
    ui.set_terminal_choices(list(terms.into_iter().map(|(v, l)| Choice { value: v.into(), label: l.into() }).collect()));
    sync(ui.get_advanced(), s.settings.iter().map(setting_row).collect(), |m| ui.set_advanced(m));
    sync(ui.get_device_choices(), s.devices.iter().map(|d| Choice { value: d.name.clone().into(), label: d.shown().into() }).collect(), |m| {
        ui.set_device_choices(m)
    });
    // Start at login, through the tray.
    let shared: common::Shared = common::read_json(&common::state_file("state.json")).unwrap_or_default();
    ui.set_tray_here(s.preview.is_some() || (common::tray_running() && !shared.no_tray));
    ui.set_set_login(shared.autostart.unwrap_or(s.preview.is_some()));
}

fn render(ui: &AppWindow, s: &State) {
    ui.set_sel(s.sel.clone().into());
    render_sidebar(ui, s);
    render_asks(ui, s);
    render_this(ui, s);
    render_fleet(ui, s);
    if s.is_device() {
        render_device(ui, s);
    }
    if s.is_group() {
        render_group(ui, s);
    }
    render_phone(ui, s);
    ui.set_proof(wm::proof_word().into());
    ui.set_me_lock_busy(s.lock_busy.as_ref().is_some_and(Option::is_none));
    render_settings(ui, s);
}

/// One read of what the window shows (None: that verb did not answer).
struct Read {
    me: Option<String>,
    devices: Option<Value>,
    requests: Option<Value>,
    status: Option<Value>,
    settings: Option<Value>,
    owner: Option<Option<Value>>,
    pending: Option<Value>,
    keys: Option<Value>,
    /// `grants --json` (#1002), when asked: Some(None) where the CLI has no
    /// such command.
    grants: Option<Option<Value>>,
    view: Option<(String, Option<Value>)>,
}

struct Want {
    me: bool,
    settings: bool,
    fleet: bool,
    grants: bool,
    view: Option<String>,
}

fn read(w: Want) -> Read {
    let fleet = w.fleet;
    Read {
        me: if w.me { crate::read_me() } else { None },
        devices: common::run_json(&bridge::devices::ARGV, READ),
        requests: common::run_json(&["requests", "--json"], READ),
        status: common::run_json(&["status", "--json"], READ),
        settings: if w.settings { common::run_json(&["set", "--json"], READ).filter(Value::is_array) } else { None },
        // `owner list` fails where there is no owner store: no Fleet here.
        owner: fleet.then(|| common::run_json(&["owner", "list", "--json"], READ).filter(|v| v["ok"] != false)),
        pending: if fleet { common::run_json(&["pending", "list", "--json"], READ) } else { None },
        keys: if fleet { common::run_json(&["join-keys", "--json"], READ) } else { None },
        grants: w.grants.then(|| common::run_json(&["grants", "--json"], READ).filter(|v| v["ok"] == true)),
        // #964's view of one device; where the CLI has none, nothing.
        view: w.view.map(|n| {
            let v = common::run_json(&["devices", &n, "--json"], READ).filter(|v| v.get("lines").is_some());
            (n, v)
        }),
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
    }
    match r.devices {
        Some(v) => {
            s.devices = wm::devices(&v);
            // "ended HH:MM" lasts while the device holds nothing here: once
            // it holds something again, a later end is not that one.
            let holding: Vec<String> = s.devices.iter().filter(|d| !d.caps.is_empty()).map(|d| d.name.clone()).collect();
            s.ended.retain(|n, _| !holding.contains(n));
            s.read_failed = None;
            s.read_at = s.now;
        }
        None => s.read_failed = Some(format!("tunlion did not answer in {} s.", READ.as_secs())),
    }
    if let Some(v) = r.status {
        s.running = wm::running(&v);
        s.status = v;
    }
    if let Some(raw) = r.requests {
        s.asks_mine = bridge::owner_ask::rows(&raw);
        s.phone_ok = bridge::owner_ask::phone_offered(&raw);
        let signed = wm::signed_requests(&raw);
        let now = s.now;
        let State { signed: rows, next_key, .. } = &mut *s;
        merge_signed(rows, &signed, next_key, now);
        if let Ok(rep) = serde_json::from_value::<RequestsReport>(raw) {
            model::merge(&mut s.rows, &rep.asks);
            s.report = Some(rep);
        }
    }
    // Answered asks leave after a minute; each row's own item goes, so the
    // others keep theirs (and focus).
    let now = s.now;
    let State { rows, done_since, .. } = &mut *s;
    for i in model::expired(rows, done_since, now, DONE_GRACE) {
        let id = s.rows.remove(i).ask.id;
        s.picked.remove(&(id as i32));
        if i < s.asks.row_count() {
            s.asks.remove(i);
        }
    }
    let base = s.rows.len();
    for j in (0..s.signed.len()).rev() {
        if s.signed[j].done_at.is_some_and(|t| now.saturating_sub(t) >= DONE_GRACE) {
            let k = s.signed.remove(j).key;
            s.picked.remove(&k);
            if base + j < s.asks.row_count() {
                s.asks.remove(base + j);
            }
        }
    }
    if let Some(v) = r.settings {
        s.settings = wm::settings(&v);
    }
    if let Some(owner) = r.owner {
        let here = s.here.clone();
        s.fleet = wm::fleet(owner.as_ref(), r.pending.as_ref(), r.keys.as_ref(), &here);
    }
    if let Some((n, v)) = r.view {
        s.view = v.map(|v| (n, v));
    }
    if let Some(g) = r.grants {
        s.grants = g.as_ref().and_then(common::grants::parse);
    }
    ui.set_loading(false);
    render(ui, &s);
}

#[derive(Clone)]
struct Ctx {
    ui: slint::Weak<AppWindow>,
    st: Rc<RefCell<State>>,
}

impl Ctx {
    fn load(&self, me: bool, settings: bool, fleet: bool) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (generation, view, grants) = {
            let mut s = self.st.borrow_mut();
            s.loading = true;
            // A device page reads that device's own view; This Mac its own.
            let view = if s.is_device() {
                Some(s.sel.clone())
            } else if s.sel == "this" {
                Some(s.me.clone())
            } else {
                None
            };
            let grants = s.is_device() || s.sel == "requests";
            (s.begin(), view, grants)
        };
        // This Mac shows its own lockdown, from `set --json`.
        let settings = settings || ui.get_sel() == "settings" || ui.get_sel() == "this";
        let fleet = fleet || ui.get_sel() == "fleet";
        let c = self.clone();
        crate::off_thread(
            move || read(Want { me, settings, fleet, grants, view }),
            move |r| {
                c.st.borrow_mut().loading = false;
                let Some(ui) = c.ui.upgrade() else { return };
                match r {
                    Some(r) => apply(&ui, &c.st, generation, r),
                    // The read thread died: say so; the next tick reads again.
                    None => {
                        c.st.borrow_mut().read_failed = Some("the read stopped unexpectedly.".into());
                        render(&ui, &c.st.borrow());
                    }
                }
            },
        );
    }

    fn say(&self, kind: i32, text: impl Into<String>) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_status(kind);
            ui.set_status_text(text.into().into());
        }
    }

    fn toast(&self, text: impl Into<String>, action: &str, ok: bool) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_toast(text.into().into());
            ui.set_toast_action(action.into());
            ui.set_toast_ok(ok);
            ui.set_toast_count("".into());
        }
    }

    /// Run one CLI verb off the UI thread, then say what it said and read
    /// again.
    fn run(&self, argv: Vec<String>, done: impl Fn(&Ctx, Option<(i32, String)>) + 'static) {
        self.run_for(argv, Duration::from_secs(20), done)
    }

    /// `run`, waiting at most `limit` for the verb.
    fn run_for(&self, argv: Vec<String>, limit: Duration, done: impl Fn(&Ctx, Option<(i32, String)>) + 'static) {
        let generation = self.st.borrow_mut().begin();
        let c = self.clone();
        crate::off_thread(
            move || {
                let a: Vec<&str> = argv.iter().map(String::as_str).collect();
                let r = common::run_cli_said(&a, limit);
                (r, read(Want { me: false, settings: true, fleet: false, grants: false, view: None }))
            },
            move |out| {
                let Some(ui) = c.ui.upgrade() else { return };
                match out {
                    Some((r, fresh)) => {
                        done(&c, r);
                        apply(&ui, &c.st, generation, fresh);
                    }
                    None => done(&c, None),
                }
            },
        );
    }

    /// Run grant and revoke steps in order, off the UI thread, stopping at
    /// the first that did not happen; then read again (with the grants) and
    /// report. One at a time: a second press while one runs does nothing.
    fn grant_steps(&self, steps: Vec<Vec<String>>, done: impl Fn(&Ctx, common::grants::Outcome) + 'static) {
        {
            let mut s = self.st.borrow_mut();
            if s.grant_busy {
                return;
            }
            s.grant_busy = true;
        }
        if let Some(ui) = self.ui.upgrade() {
            ui.set_grant_busy(true);
        }
        self.say(3, "Working…");
        let generation = self.st.borrow_mut().begin();
        let c = self.clone();
        crate::off_thread(
            move || {
                let mut last = common::grants::Outcome::Signed;
                for a in &steps {
                    let argv: Vec<&str> = a.iter().map(String::as_str).collect();
                    let r = common::run_cli_said(&argv, Duration::from_secs(20));
                    last = common::grants::outcome(r.as_ref().map(|x| x.0), r.as_ref().map(|x| x.1.as_str()).unwrap_or_default());
                    if last != common::grants::Outcome::Signed {
                        break;
                    }
                }
                (last, read(Want { me: false, settings: false, fleet: false, grants: true, view: None }))
            },
            move |out| {
                c.st.borrow_mut().grant_busy = false;
                let Some(ui) = c.ui.upgrade() else { return };
                ui.set_grant_busy(false);
                match out {
                    Some((r, fresh)) => {
                        apply(&ui, &c.st, generation, fresh);
                        done(&c, r);
                        render(&ui, &c.st.borrow());
                    }
                    None => c.say(2, "The change stopped unexpectedly; `tunlion grants` shows what holds."),
                }
            },
        );
    }

    fn select(&self, sel: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        {
            let mut s = self.st.borrow_mut();
            s.sel = sel.to_string();
            s.pinned = None;
            if s.proof.is_none() {
                s.phone_for.clear();
            }
        }
        ui.set_menu_open(false);
        ui.set_details_open(false);
        ui.set_lock_confirm(false);
        ui.set_grant_step(0);
        ui.set_grant_done("".into());
        ui.set_send(0);
        render(&ui, &self.st.borrow());
        // A device page reads its own view; Settings and Fleet theirs.
        let s = self.st.borrow();
        let need = s.is_device() || sel == "settings" || sel == "fleet";
        drop(s);
        if need && self.st.borrow().preview.is_none() {
            self.load(false, false, false);
        }
    }
}

/// Copy text with the OS's clipboard command.
fn copy_text(text: &str) -> bool {
    use std::io::Write;
    for (prog, args) in wm::clipboard_commands(os_key(), crate::wayland()) {
        let mut c = std::process::Command::new(&prog);
        common::no_window(&mut c);
        if let Ok(mut child) = c.args(&args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() {
            if let Some(mut i) = child.stdin.take() {
                let _ = i.write_all(text.as_bytes());
            }
            return child.wait().is_ok_and(|s| s.success());
        }
    }
    false
}

/// Start the first program that starts; false when none did.
fn spawn_first(cmds: &[(String, Vec<String>)]) -> bool {
    cmds.iter().any(|(p, a)| {
        let mut c = std::process::Command::new(p);
        // `tl shell NAME` run directly (Windows, no cmd): a console of its
        // own that it really reads and writes. Everything else starts
        // without one, with null stdio.
        if cfg!(windows) && a.first().is_some_and(|x| x == "shell") {
            common::own_console(&mut c);
        } else {
            common::no_window(&mut c);
            c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        }
        c.args(a).spawn().is_ok()
    })
}

/// Open a sheet with its field set (the code, the new name).
fn open_sheet(c: &Ctx, sheet: &str, entry: &str) {
    if let Some(ui) = c.ui.upgrade() {
        ui.set_menu_open(false);
        ui.set_entry(entry.into());
        ui.set_sheet(sheet.into());
    }
}

/// Open Make a code, for `kind` (0 a device of mine, 1 a person), with an
/// empty name and `note` above the form ("" for none).
fn open_make(c: &Ctx, kind: i32, note: &str) {
    if let Some(ui) = c.ui.upgrade() {
        ui.set_make_kind(kind);
        ui.set_make_name("".into());
        ui.set_make_note(note.into());
    }
    open_sheet(c, "make", "");
}

/// Make a code: run `tunlion add --via code --json` and show the code from
/// its first line; then wait for its result. The CLI mints the words.
fn make_code(c: &Ctx, kind: i32, name: String) {
    let Some(ui) = c.ui.upgrade() else { return };
    if c.st.borrow().code.is_some() {
        return;
    }
    let done = |tone: i32, line: String| {
        ui.set_make_tone(tone);
        ui.set_make_line(line.into());
        ui.set_sheet("mdone".into());
    };
    let Some(argv) = wm::code_args(kind, &name) else {
        return done(2, "Use a plain name: letters and numbers, not starting with -.".into());
    };
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut cmd = common::cli_command(&a);
    cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
    let mut child = match common::spawn_tied(cmd) {
        Ok(ch) => ch,
        Err(e) => return done(2, format!("No code was made: could not start tunlion ({e}).")),
    };
    let Some(out) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return done(2, "No code was made: no output from tunlion.".into());
    };
    let stdin = child.stdin.take();
    let job = CodeJob { child: std::sync::Arc::new(std::sync::Mutex::new(Some(child))), cancelled: Default::default(), _stdin: stdin };
    let (slot, cancelled) = (job.child.clone(), job.cancelled.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut result = None;
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            match wm::code_line(&line) {
                wm::CodeLine::Code(code) => {
                    let _ = tx.send(CodeMsg::Code(code));
                }
                wm::CodeLine::Result(v) => result = Some(v),
                wm::CodeLine::Other => {}
            }
        }
        // Its output ended; wait for it to exit without taking it from the
        // slot, so Cancel code can still end a command that closed its
        // output first.
        let exit = loop {
            let mut g = slot.lock().unwrap();
            match g.as_mut().map(|ch| ch.try_wait()) {
                Some(Ok(Some(st))) => {
                    g.take();
                    break st.code();
                }
                Some(Ok(None)) => {}
                _ => {
                    g.take();
                    break None;
                }
            }
            drop(g);
            std::thread::sleep(Duration::from_millis(50));
        };
        let _ = tx.send(CodeMsg::End { exit, result, cancelled: cancelled.load(std::sync::atomic::Ordering::SeqCst) });
    });
    c.st.borrow_mut().code = Some(job);
    // The tray's icon pulses while a code waits on someone.
    let _ = common::write_atomic(&common::state_file(common::BUSY), b"code");
    ui.set_make_name(name.trim().into());
    ui.set_sheet("making".into());
    let t = Rc::new(slint::Timer::default());
    let (k, c2) = (t.clone(), c.clone());
    let shown = std::cell::Cell::new(false);
    t.start(slint::TimerMode::Repeated, Duration::from_millis(50), move || {
        let Some(ui) = c2.ui.upgrade() else {
            // The window is gone: its code goes with it.
            drop(c2.st.borrow_mut().code.take());
            k.stop();
            return;
        };
        loop {
            match rx.try_recv() {
                Ok(CodeMsg::Code(code)) => {
                    shown.set(true);
                    // The QR waits for Show QR code; the code on screen is
                    // kept out of screenshots and sharing, like a join key.
                    ui.set_code_qr_shown(false);
                    crate::keep_out_of_captures(ui.window(), true);
                    ui.set_code_qr(qr_image(&wm::code_link(&code)));
                    ui.set_sheet_code(code.into());
                    ui.set_sheet("mcode".into());
                }
                Ok(CodeMsg::End { exit, result, cancelled }) => {
                    k.stop();
                    drop(c2.st.borrow_mut().code.take());
                    let (tone, line) = wm::code_end(exit, result.as_ref(), cancelled, shown.get(), &ui.get_make_name());
                    ui.set_make_tone(tone);
                    ui.set_make_line(line.into());
                    ui.set_sheet_code("".into());
                    ui.set_code_qr(slint::Image::default());
                    ui.set_code_qr_shown(false);
                    crate::keep_out_of_captures(ui.window(), false);
                    ui.set_sheet("mdone".into());
                    if tone == 1 {
                        c2.load(false, false, false);
                    }
                    return;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    k.stop();
                    drop(c2.st.borrow_mut().code.take());
                    return;
                }
            }
        }
    });
    crate::keep(t);
}

/// I have a code: `tunlion join CODE`, then a fresh read.
fn join_code(c: &Ctx, code: String) {
    let Some(ui) = c.ui.upgrade() else { return };
    let Some(argv) = wm::join_args(&code) else {
        c.say(2, "That is not a code: type it as the other device shows it, with no spaces.");
        return;
    };
    ui.set_entry(code.trim().into());
    ui.set_sheet("joining".into());
    c.run_for(argv, Duration::from_secs(120), move |c, r| {
        if let Some(ui) = c.ui.upgrade() {
            ui.set_sheet("".into());
        }
        match r {
            Some((0, _)) => c.say(1, "Joined with the code."),
            Some((_, said)) => c.say(2, format!("Didn't join: {}", wm::failure(&said))),
            None => c.say(2, "The join did not finish in 2 minutes; tunlion devices shows whether it did."),
        }
    });
}

/// Rename: `tunlion devices rename OLD NEW`, then the device's page under
/// its new name.
fn rename_device(c: &Ctx, new: String) {
    let old = c.st.borrow().sel.clone();
    let Some(argv) = wm::rename_args(&old, &new) else {
        c.say(2, "Use a new, plain name: letters and numbers, not starting with -.");
        return;
    };
    let new = new.trim().to_string();
    if let Some(ui) = c.ui.upgrade() {
        ui.set_sheet("".into());
    }
    let old_shown = c.st.borrow().device(&old).map(|d| d.shown()).unwrap_or_else(|| wm::safe_text(&old));
    c.say(3, format!("Renaming {old_shown}…"));
    c.run(argv, move |c, r| match r {
        Some((0, _)) => {
            c.say(1, format!("Renamed {old_shown} to {new}."));
            c.select(&new);
        }
        Some((_, said)) => c.say(2, format!("Not renamed: {}", wm::failure(&said))),
        None => c.say(2, format!("Couldn't confirm the rename; tunlion devices shows {old_shown}'s name.")),
    });
}

/// What Accept or Decline on a card runs: a consent-store ask goes
/// through `common::answer::plan` after a fresh read; a signed
/// request this device answers itself is one argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Planned {
    Ask(common::answer::AnswerRequest),
    Signed(Vec<String>),
}

impl State {
    /// The answer to the card `key`, with the length picked on it: who
    /// asked, the length's label, and what runs. None: no such card
    /// waiting, or one this window does not answer (another device's).
    /// `no_end`: the press is "Yes, no end", the second step; a single
    /// press never grants no end.
    pub fn plan_answer(&self, key: i32, accept: bool, no_end: bool, now: u64) -> Option<(Planned, String, String)> {
        if let Some(r) = self.signed.iter().find(|r| r.key == key && r.done.is_none()) {
            let lens = signed_lengths(&r.req, now);
            let p = self.picked.get(&key).copied().unwrap_or(0).min(lens.len() - 1);
            if accept && lens[p].0 == "never" && !no_end {
                return None;
            }
            let pick = if lens[p].0 == "today" { format!("{}m", common::length::today_minutes(now)) } else { lens[p].0.clone() };
            let argv = wm::signed_answer_args(&r.req, accept, &pick)?;
            return Some((Planned::Signed(argv), r.req.asker.clone(), lens[p].1.clone()));
        }
        let r = self.rows.iter().find(|r| r.ask.id as i32 == key && r.done.is_none())?;
        let a = &r.ask;
        let lens = crate::ask_lengths(a.wants.as_deref());
        let p = self.picked.get(&key).copied().unwrap_or_else(|| model::default_pick(a.wants.as_deref())).min(lens.len() - 1);
        let req = common::answer::AnswerRequest {
            nonce: format!("window-{key}-{now}"),
            at: now,
            id: a.id,
            peer: a.peer.clone(),
            capability: a.capability.clone(),
            wants: a.wants.clone(),
            accept,
            pick: lens[p].0.clone(),
            me: self.me.clone(),
            no_end_confirmed: no_end,
        };
        Some((Planned::Ask(req), a.peer.clone(), lens[p].1.clone()))
    }

    /// The argv Accept or Decline on card `key` would run now, against the
    /// asks as last read. For tests and the hands-on run; a press reads the
    /// asks again first.
    pub fn answer_argv(&self, key: i32, accept: bool, no_end: bool) -> Option<Vec<String>> {
        match self.plan_answer(key, accept, no_end, self.now)?.0 {
            Planned::Signed(a) => Some(a),
            Planned::Ask(req) => common::answer::plan(&req, self.report.as_ref(), self.now, common::length::today_minutes(self.now)).ok(),
        }
    }
}

/// Accept or Decline the card with this key (see `State::plan_answer`).
fn answer(c: &Ctx, key: i32, accept: bool, no_end: bool) {
    if c.st.borrow().in_flight.is_some() {
        return;
    }
    let Some((planned, peer, label)) = c.st.borrow().plan_answer(key, accept, no_end, common::now_secs()) else { return };
    let (argv, req) = match planned {
        Planned::Signed(a) => (a, None),
        Planned::Ask(r) => (vec![], Some(r)),
    };
    c.st.borrow_mut().in_flight = Some(key);
    if let Some(ui) = c.ui.upgrade() {
        render_asks(&ui, &c.st.borrow());
    }
    c.say(3, if accept { format!("Accepting {peer}…") } else { format!("Declining {peer}…") });
    let generation = c.st.borrow_mut().begin();
    let c2 = c.clone();
    crate::off_thread(
        move || {
            use common::answer::{Outcome, outcome, plan};
            let (ok, text) = match &req {
                Some(req) => {
                    let today = common::length::today_minutes(req.at);
                    let r = match plan(req, crate::read_requests().as_ref(), common::now_secs(), today) {
                        Ok(args) => {
                            let a: Vec<&str> = args.iter().map(String::as_str).collect();
                            outcome(req, common::run_cli_said(&a, Duration::from_secs(20)))
                        }
                        Err(r) => r,
                    };
                    (matches!(r.outcome, Outcome::Applied | Outcome::Declined), r.text)
                }
                None => {
                    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
                    match common::run_cli_said(&a, Duration::from_secs(20)) {
                        Some((0, said)) => (true, wm::said_line(&said)),
                        Some((_, said)) => (false, format!("Not done: {}", wm::said_line(&said))),
                        None => (false, format!("Couldn't confirm that {peer}'s request was answered; check tunlion requests.")),
                    }
                }
            };
            (ok, text, read(Want { me: false, settings: false, fleet: false, grants: true, view: None }))
        },
        move |out| {
            let Some(ui) = c2.ui.upgrade() else { return };
            c2.st.borrow_mut().in_flight = None;
            let Some((ok, text, fresh)) = out else {
                c2.say(2, "Couldn't confirm the answer; check tunlion requests.");
                render_asks(&ui, &c2.st.borrow());
                return;
            };
            if ok {
                let done = if !accept {
                    "Declined".to_string()
                } else if label == "No end" {
                    "Accepted with no end".to_string()
                } else {
                    format!("Accepted for {label}")
                };
                let mut s = c2.st.borrow_mut();
                let now = s.now;
                if let Some(r) = s.rows.iter_mut().find(|r| r.ask.id as i32 == key) {
                    r.done = Some(done);
                } else if let Some(r) = s.signed.iter_mut().find(|r| r.key == key) {
                    r.done = Some(done);
                    r.done_at = Some(now);
                }
            }
            c2.say(if ok && accept { 1 } else if ok { 3 } else { 2 }, text);
            apply(&ui, &c2.st, generation, fresh);
        },
    );
}

/// A QR code of `text`, ink on white, one pixel per module (the Image
/// scales it, pixelated). An empty image when it cannot be encoded.
pub(crate) fn qr_image(text: &str) -> slint::Image {
    use qrcodegen::{QrCode, QrCodeEcc};
    let Ok(q) = QrCode::encode_text(text, QrCodeEcc::Medium) else { return slint::Image::default() };
    // Four modules of white all round: the quiet zone a camera needs.
    const QUIET: i32 = 4;
    let n = (q.size() + 2 * QUIET) as u32;
    let mut buf = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(n, n);
    for (i, px) in buf.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = ((i as u32 % n) as i32 - QUIET, (i as u32 / n) as i32 - QUIET);
        // get_module is false outside the symbol.
        let v = if q.get_module(x, y) { 0x1d } else { 0xff };
        *px = slint::Rgb8Pixel { r: v, g: v, b: v };
    }
    slint::Image::from_rgb8(buf)
}

/// The join key's sheet: what it is, in a sentence. Pure.
pub(crate) fn key_line(k: &bridge::join_key::JoinKey, many: bool, now: u64) -> String {
    let groups = match k.groups.len() {
        0 => String::new(),
        1 => format!(" for group {}", k.groups[0]),
        _ => format!(" for groups {}", k.groups.join(", ")),
    };
    let who = if many { "Any number of devices" } else { "One device" };
    let until = k.expires.map(|t| format!(" until {}", wm::when_words(t, now))).unwrap_or_default();
    let stay = if k.temporary { ", each removed when it ends" } else { "" };
    format!("A join key{groups}. {who} can join with it{until}{stay}.")
}

/// Make a join key: `join-key create --json`, where the CLI asks for Touch ID
/// itself (#1112). The key goes to State only (bridge::join_key).
fn make_key(c: &Ctx) {
    let Some(ui) = c.ui.upgrade() else { return };
    let group = ui.get_key_group().trim().to_string();
    if group.is_empty() || c.st.borrow().join_key.is_some() {
        return;
    }
    let lens = ["1d", "7d", "30d", "90d"];
    let len = lens[(ui.get_key_len().max(0) as usize).min(lens.len() - 1)];
    let temporary = ui.get_key_kind() == 0;
    let many = ui.get_key_many() == 0;
    let argv = bridge::join_key::argv(&group, temporary, many, len);
    if c.st.borrow().proof.is_some() {
        return;
    }
    ui.set_key_error("".into());
    ui.set_sheet("keymaking".into());
    start_proof(c, ProofFor::Key { argv, group, many }, false);
}

/// Empty the clipboard if it still holds the join key this window copied.
fn clear_clip(c: &Ctx) {
    if let Some(stamp) = c.st.borrow_mut().clip.take() {
        crate::secret_clip::clear_if_unchanged(&stamp);
    }
}

/// Drop the join key, lift the capture block and clear its clipboard copy:
/// when its sheet closes, and when the window does.
fn forget_key(c: &Ctx, clear_clipboard: bool) {
    let had = c.st.borrow_mut().join_key.take().is_some();
    if had && let Some(ui) = c.ui.upgrade() {
        ui.set_key_shown("".into());
        ui.set_key_masked("".into());
        ui.set_key_copied(false);
        crate::keep_out_of_captures(ui.window(), false);
    }
    if clear_clipboard {
        clear_clip(c);
    }
}


/// Turn lockdown off on `device` (None: this device). On a Mac the CLI asks
/// for Touch ID itself, without a terminal; where that is not possible (no
/// Touch ID here, another OS) it opens a terminal running the same command,
/// where the CLI asks for the owner's approval.
fn lockdown_off(c: &Ctx, device: Option<String>) {
    if c.st.borrow().lock_busy.is_some() || c.st.borrow().proof.is_some() {
        return;
    }
    start_proof(c, ProofFor::Lock(device), false);
}

/// The asking row: the ask the running action itself announced, in the
/// core's words (10.5). Nothing shows before that announcement, and no
/// number at all while another ask from this device is open (any process
/// can start one, and its number must never pass for this one's).
fn render_phone(ui: &AppWindow, s: &State) {
    ui.set_phone_ok(s.phone_ok);
    let row = (!s.phone_for.is_empty()).then(|| bridge::owner_ask::mine(&s.asks_mine, s.phone_ask.as_ref())).flatten();
    let Some(r) = row else {
        ui.set_phone_for("".into());
        return;
    };
    let unsure = r.open() && bridge::owner_ask::others_open(&s.asks_mine, s.phone_ask.as_ref());
    ui.set_phone_for(s.phone_for.clone().into());
    ui.set_phone_state(r.state.clone().into());
    ui.set_phone_reason(r.reason.clone().into());
    ui.set_phone_name(r.phone().into());
    if unsure {
        ui.set_phone_number(0);
        ui.set_phone_line(bridge::owner_ask::NO_NUMBER_LINE.into());
        ui.set_phone_second("".into());
    } else {
        // The number the run announced, never a file's.
        ui.set_phone_number(s.phone_ask.as_ref().map_or(0, |a| a.number as i32));
        ui.set_phone_line(r.line.clone().into());
        ui.set_phone_second(r.second_line.clone().into());
    }
    // While the run goes on (after an expiry it moves to the next proof by
    // itself), no other way is offered.
    ui.set_phone_running(s.proof.is_some());
    // The other ways, after Cancel or a phone that cannot answer: this
    // device's own prompt (the same run, the ask withdrawn at once), then
    // a terminal for the recovery phrase.
    let mut ways = vec![];
    if cfg!(any(target_os = "macos", windows)) {
        ways.push(ProofWay { key: "touchid".into(), label: wm::proof_word().into(), sub: format!("Approve here with {}, or a security key.", wm::proof_word()).into() });
    }
    ways.push(ProofWay { key: "terminal".into(), label: "Recovery phrase".into(), sub: "In a terminal, where you type it.".into() });
    ui.set_phone_ways(list(ways));
}

/// Run an owner action that may ask the phone (D9: `--json`, no proof): the
/// CLI sends the ask and waits; the window reads the ask's state from
/// `requests --json` every second until it ends.
fn start_proof(c: &Ctx, what: ProofFor, skip_phone: bool) {
    let argv = match &what {
        ProofFor::Lock(d) => bridge::lockdown::off_argv(d.as_deref()),
        ProofFor::Key { argv, .. } => argv.clone(),
    };
    let run = match bridge::owner_ask::ProofRun::start(&argv) {
        Ok(r) => r,
        Err(e) => {
            c.say(2, format!("Couldn't start tunlion ({e}). Nothing changed."));
            return;
        }
    };
    {
        let mut s = c.st.borrow_mut();
        // With Touch ID chosen, no asking row: the ask is withdrawn at once.
        s.phone_for = if skip_phone { String::new() } else { what.place() };
        s.phone_ask = None;
        s.last_proof = Some(what.clone());
        if let ProofFor::Lock(d) = &what {
            s.lock_busy = Some(d.clone());
        }
        s.proof = Some(Proof { run, what, skip_phone, withdrawn: false });
    }
    if let Some(ui) = c.ui.upgrade() {
        render(&ui, &c.st.borrow());
    }
    let t = Rc::new(slint::Timer::default());
    let (k, c2) = (t.clone(), c.clone());
    t.start(slint::TimerMode::Repeated, Duration::from_millis(1000), move || {
        if c2.ui.upgrade().is_none() {
            drop(c2.st.borrow_mut().proof.take());
            k.stop();
            return;
        }
        let ended = c2.st.borrow().proof.as_ref().and_then(|p| p.run.done());
        let asked = c2.st.borrow().proof.as_ref().and_then(|p| p.run.asked());
        if asked.is_some() {
            c2.st.borrow_mut().phone_ask = asked;
        }
        read_asks(&c2);
        if let Some(out) = ended {
            let p = c2.st.borrow_mut().proof.take();
            if let Some(p) = p {
                finish_proof(&c2, p.what, out);
            }
            k.stop();
        }
    });
}

/// One read of this device's own asks, unless one is under way.
fn read_asks(c: &Ctx) {
    if std::mem::replace(&mut c.st.borrow_mut().asks_reading, true) {
        return;
    }
    let c2 = c.clone();
    crate::off_thread(
        || common::run_json(&["requests", "--json"], READ),
        move |v| {
            let mut s = c2.st.borrow_mut();
            s.asks_reading = false;
            if let Some(Some(v)) = v {
                s.asks_mine = bridge::owner_ask::rows(&v);
                s.phone_ok = bridge::owner_ask::phone_offered(&v);
            }
            // Touch ID chosen: withdraw the run's own ask (the id it
            // announced, nothing else) once it shows; the run goes on to
            // Touch ID.
            let own = s.phone_ask.as_ref().map(|a| a.ask_id.clone());
            let deny = match s.proof.as_mut() {
                Some(p) if p.skip_phone && !p.withdrawn => {
                    let id = own;
                    if let Some(p) = s.proof.as_mut()
                        && id.is_some()
                    {
                        p.withdrawn = true;
                    }
                    id.and_then(|i| bridge::owner_ask::withdraw_argv(&i))
                }
                _ => None,
            };
            drop(s);
            if let Some(argv) = deny {
                std::thread::spawn(move || {
                    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
                    let _ = common::run_cli(&a, Duration::from_secs(10));
                });
            }
            if let Some(ui) = c2.ui.upgrade() {
                render_phone(&ui, &c2.st.borrow());
            }
        },
    );
}

/// The owner action ended: what it printed decides. When the phone was
/// asked, its row already says what became of the ask; only the outcome of
/// the action itself is added.
fn finish_proof(c: &Ctx, what: ProofFor, (code, mut said): (Option<i32>, String)) {
    let asked = c.st.borrow().phone_ask.is_some();
    match what {
        ProofFor::Lock(device) => {
            c.st.borrow_mut().lock_busy = None;
            // `device` is the row's key (the whole name, for argv only); the
            // sentences name the device as drawn.
            let name = match device.as_deref() {
                Some(k) => c.st.borrow().device(k).map(|d| d.shown()).unwrap_or_else(|| wm::safe_text(k)),
                None => crate::lower_first(&c.st.borrow().here),
            };
            match bridge::lockdown::off_outcome(Some((code.unwrap_or(-1), said))) {
                bridge::lockdown::Off::Done => {
                    c.say(1, format!("Lockdown is off on {name}."));
                    c.load(false, true, false);
                }
                _ if asked => {}
                // No phone and no Touch ID key here: the same command in a
                // terminal, where the CLI asks for the recovery phrase.
                bridge::lockdown::Off::NeedsTerminal => lockdown_off_in_terminal(c, device.as_deref()),
                bridge::lockdown::Off::Cancelled => c.say(3, format!("Not approved. Lockdown is still on on {name}.")),
                bridge::lockdown::Off::Refused(why) => c.say(2, format!("Lockdown is still on on {name}: {why}")),
                bridge::lockdown::Off::Unknown => c.say(2, format!("Couldn't confirm that lockdown went off on {name}; check tl devices.")),
            }
        }
        ProofFor::Key { group, many, .. } => {
            let parsed = bridge::join_key::parse(&said);
            // SAFETY: zero bytes are valid UTF-8. The key's only other copy
            // is the JoinKey it moved into.
            unsafe { said.as_mut_vec().fill(0) };
            let Some(ui) = c.ui.upgrade() else { return };
            match parsed {
                Ok(k) => {
                    let now = common::now_secs();
                    ui.set_key_line(key_line(&k, many, now).into());
                    ui.set_key_masked(format!("tlk_{}", "•".repeat(28)).into());
                    ui.set_key_shown("".into());
                    ui.set_key_copied(false);
                    {
                        let mut s = c.st.borrow_mut();
                        s.join_key = Some(k);
                        s.phone_for.clear();
                    }
                    // Kept out of screenshots and screen sharing while shown.
                    crate::keep_out_of_captures(ui.window(), true);
                    ui.set_sheet("keyshow".into());
                }
                Err(why) => {
                    ui.set_key_error(if asked { String::new() } else { wm::key_error(&why, &group) }.into());
                    ui.set_sheet("key".into());
                }
            }
        }
    }
    if let Some(ui) = c.ui.upgrade() {
        render(&ui, &c.st.borrow());
    }
}

/// "Approve in a terminal": the same action, where the CLI offers every way.
fn proof_in_terminal(c: &Ctx, what: &ProofFor) {
    match what {
        ProofFor::Lock(d) => lockdown_off_in_terminal(c, d.as_deref()),
        ProofFor::Key { argv, group, .. } => {
            let tl = common::which_cli::command_exe().display().to_string();
            let args: Vec<&str> = argv.iter().map(String::as_str).filter(|a| *a != "--json").collect();
            let cmds = wm::terminal_commands_for(os_key(), &tl, &args, group, common::prefs().terminal.as_deref(), std::env::var("TERMINAL").ok().as_deref());
            if spawn_first(&cmds) {
                c.say(3, "No join key was made here. Make it in the terminal that opened; it shows the key there once.");
            } else {
                c.toast("No terminal found; pick one in Settings.", wm::PICK_TERMINAL, false);
            }
        }
    }
}

/// The fallback: a terminal running `tl set lockdown off [--device NAME]`.
fn lockdown_off_in_terminal(c: &Ctx, device: Option<&str>) {
    let tl = common::which_cli::command_exe().display().to_string();
    let chosen = common::prefs().terminal;
    let cmds = wm::lockdown_off_commands(os_key(), &tl, device, chosen.as_deref(), std::env::var("TERMINAL").ok().as_deref());
    if spawn_first(&cmds) {
        // The printed command names the device as drawn; a name with hidden
        // characters gets no printed command at all.
        let marked = device.is_some_and(|k| c.st.borrow().device(k).is_none_or(|d| d.mark.is_some()));
        let line = if marked {
            "Lockdown is still on. Approve turning it off in the terminal that opened.".to_string()
        } else {
            format!("Lockdown is still on. Approve turning it off in the terminal that opened ({}).", wm::lockdown_off_line(device))
        };
        c.say(3, line);
    } else {
        c.toast("No terminal found; pick one in Settings.", wm::PICK_TERMINAL, false);
    }
}

fn wire(ui: &AppWindow, st: &Rc<RefCell<State>>) -> Ctx {
    let c = Ctx { ui: ui.as_weak(), st: st.clone() };
    ui.set_asks(ModelRc::from(st.borrow().asks.clone()));
    {
        let c = c.clone();
        ui.on_select(move |sel| c.select(&sel));
    }
    {
        let c = c.clone();
        ui.on_nav_move(move |d| {
            let (order, cur) = {
                let s = c.st.borrow();
                (s.order(), s.sel.clone())
            };
            let i = order.iter().position(|x| *x == cur).unwrap_or(0) as i32;
            let j = (i + d).clamp(0, order.len() as i32 - 1) as usize;
            c.select(&order[j]);
        });
    }
    {
        let c = c.clone();
        ui.on_filter_edited(move |f| {
            c.st.borrow_mut().filter = f.to_string();
            if let Some(ui) = c.ui.upgrade() {
                render_sidebar(&ui, &c.st.borrow());
            }
        });
    }
    {
        let c = c.clone();
        // Picking a length only changes the card: nothing is written until
        // Accept.
        ui.on_pick(move |key, k| {
            c.st.borrow_mut().picked.insert(key, k.max(0) as usize);
            if let Some(ui) = c.ui.upgrade() {
                render(&ui, &c.st.borrow());
            }
        });
    }
    {
        let c = c.clone();
        ui.on_accept_ask(move |key| answer(&c, key, true, false));
    }
    {
        let c = c.clone();
        ui.on_accept_no_end(move |key| answer(&c, key, true, true));
    }
    {
        let c = c.clone();
        ui.on_decline_ask(move |key| answer(&c, key, false, false));
    }
    {
        let c = c.clone();
        ui.on_ask_details(move |key| {
            let peer = card_rows(&c.st.borrow()).into_iter().find(|a| a.id == key).map(|a| a.peer.to_string());
            if let Some(p) = peer.filter(|p| c.st.borrow().device(p).is_some()) {
                c.select(&p);
                c.st.borrow_mut().pinned = Some(key);
                c.st.borrow_mut().focus = Some(key);
                if let Some(ui) = c.ui.upgrade() {
                    render(&ui, &c.st.borrow());
                }
            }
        });
    }
    {
        let c = c.clone();
        ui.on_always_accept(move |_| c.select("settings"));
    }
    {
        let c = c.clone();
        ui.on_open_shell(move || {
            let name = c.st.borrow().sel.clone();
            let tl = common::which_cli::command_exe().display().to_string();
            let chosen = common::prefs().terminal;
            let cmds = wm::terminal_commands(os_key(), &tl, &name, chosen.as_deref(), std::env::var("TERMINAL").ok().as_deref());
            if spawn_first(&cmds) {
                c.say(3, format!("Opened a terminal with tl shell {name}."));
            } else {
                // The owner's answer: when no terminal starts, say so and
                // offer Settings; a pointer to the web shell comes later.
                c.toast("No terminal found; pick one in Settings.", wm::PICK_TERMINAL, false);
            }
        });
    }
    {
        let c = c.clone();
        // Sending from the window comes with send-as-request (the native
        // Send view); until then Send files opens the app's Send.
        ui.on_send_files(move || {
            crate::ask_tray("send");
            c.say(3, "Send opens in its own window.");
        });
    }
    {
        let c = c.clone();
        ui.on_open_folders(move || {
            let name = c.st.borrow().sel.clone();
            c.say(3, format!("Opening folders on {name}…"));
            let n2 = name.clone();
            c.run(vec!["mount".into(), "--".into(), name.clone()], move |c, r| match r {
                Some((0, said)) => {
                    let line = wm::said_line(&said);
                    let dir = home().map(|h| format!("{h}/Tunlion Mounts/{n2}")).unwrap_or_default();
                    let opener = if cfg!(target_os = "macos") {
                        "open"
                    } else if cfg!(windows) {
                        "explorer"
                    } else {
                        "xdg-open"
                    };
                    spawn_first(&[(opener.to_string(), vec![dir])]);
                    c.say(1, if line.is_empty() { format!("Opened folders on {n2}.") } else { line });
                }
                Some((_, said)) => c.say(2, format!("Couldn't open folders on {n2}: {}", wm::said_line(&said))),
                None => c.say(2, format!("Couldn't confirm that folders on {n2} opened; check tl mount.")),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_ask_for_hour(move || {
            let name = c.st.borrow().sel.clone();
            let n2 = name.clone();
            c.run(vec!["shell".into(), "--request".into(), "--for".into(), "1h".into(), "--".into(), name], move |c, r| match r {
                Some((0, said)) => c.say(1, {
                    let l = wm::said_line(&said);
                    if l.is_empty() { format!("Asked {n2} for a shell for 1 hour.") } else { l }
                }),
                Some((_, said)) => c.say(2, format!("Couldn't ask {n2}: {}", wm::said_line(&said))),
                None => c.say(2, format!("Couldn't confirm the ask to {n2}; check tl requests.")),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_check_now(move || {
            let name = c.st.borrow().sel.clone();
            c.st.borrow_mut().check.insert(name.clone(), (1, format!("Checking {name}… up to {REACH_SECS} s")));
            if let Some(ui) = c.ui.upgrade() {
                render_device(&ui, &c.st.borrow());
            }
            let c2 = c.clone();
            let n = name.clone();
            crate::off_thread(
                move || bridge::reach::read(&n, REACH_SECS),
                move |v| {
                    let v = v.flatten();
                    let r = wm::reach_result(&name, v.as_ref(), REACH_SECS);
                    if let Some(ms) = v.as_ref().map(bridge::reach::parse).and_then(|x| x.rtt_ms) {
                        c2.st.borrow_mut().rtt.insert(name.clone(), ms);
                    }
                    c2.st.borrow_mut().check.insert(name.clone(), r);
                    if let Some(ui) = c2.ui.upgrade() {
                        render_device(&ui, &c2.st.borrow());
                    }
                },
            );
        });
    }
    {
        let c = c.clone();
        ui.on_make_key(move || make_key(&c));
    }
    {
        let c = c.clone();
        // Cancel withdraws the ask: the CLI ends, and its withdraw runs.
        ui.on_phone_cancel(move || {
            if let Some(p) = c.st.borrow().proof.as_ref() {
                p.run.cancel();
            }
        });
    }
    {
        let c = c.clone();
        ui.on_phone_again(move || {
            let what = c.st.borrow().last_proof.clone();
            match what {
                Some(ProofFor::Lock(d)) => lockdown_off(&c, d),
                Some(w @ ProofFor::Key { .. }) => {
                    if let Some(ui) = c.ui.upgrade() {
                        ui.set_sheet("keymaking".into());
                    }
                    start_proof(&c, w, false);
                }
                None => {}
            }
        });
    }
    {
        let c = c.clone();
        ui.on_phone_other(move |way| {
            let what = c.st.borrow().last_proof.clone();
            let Some(w) = what else { return };
            if way == "touchid" {
                if c.st.borrow().proof.is_some() {
                    return;
                }
                if let (ProofFor::Key { .. }, Some(ui)) = (&w, c.ui.upgrade()) {
                    ui.set_sheet("keymaking".into());
                }
                start_proof(&c, w, true);
            } else {
                proof_in_terminal(&c, &w);
            }
        });
    }
    {
        let c = c.clone();
        ui.on_reveal_key(move |show| {
            let Some(ui) = c.ui.upgrade() else { return };
            let s = c.st.borrow();
            // One copy, in the SharedString the Text draws; Hide replaces it.
            let shown = match (&s.join_key, show) {
                (Some(k), true) => SharedString::from(k.secret()),
                _ => SharedString::default(),
            };
            ui.set_key_shown(shown);
        });
    }
    {
        let c = c.clone();
        ui.on_copy_key(move || {
            let Some(ui) = c.ui.upgrade() else { return };
            // Copied from State, marked for clipboard managers and the OS's
            // history to skip (secret_clip); never through a toast, a status
            // line or a log. Cleared after a minute if still there.
            let stamp = c.st.borrow().join_key.as_ref().and_then(|k| crate::secret_clip::copy_secret(k.secret()));
            ui.set_key_copied(stamp.is_some());
            if stamp.is_none() {
                c.say(2, "Couldn't copy here. Reveal the key and copy it by hand.");
                return;
            }
            c.st.borrow_mut().clip = stamp;
            let c2 = c.clone();
            slint::Timer::single_shot(Duration::from_secs(60), move || clear_clip(&c2));
        });
    }
    {
        let c = c.clone();
        ui.on_sheet_changed(move |sheet| {
            if sheet != "keyshow" {
                // The key goes with its sheet: wiped, and no longer shown.
                // Its clipboard copy keeps its minute.
                forget_key(&c, false);
            }
            if sheet == "" && c.st.borrow().proof.is_none() && c.st.borrow().phone_for == "key" {
                c.st.borrow_mut().phone_for.clear();
            }
            if sheet == "" || sheet == "mdone" {
                if let Some(ui) = c.ui.upgrade() {
                    ui.set_code_qr(slint::Image::default());
                    ui.set_code_qr_shown(false);
                    // The code left the screen: captures may resume, unless
                    // a join key is still shown (it keeps its own block).
                    if c.st.borrow().join_key.is_none() {
                        crate::keep_out_of_captures(ui.window(), false);
                    }
                }
            }
        });
    }
    {
        let c = c.clone();
        ui.on_fold(move |which, open| {
            {
                let mut s = c.st.borrow_mut();
                match which.as_str() {
                    "off" => s.off_open = open,
                    _ => s.temp_open = open,
                }
            }
            if let Some(ui) = c.ui.upgrade() {
                render_sidebar(&ui, &c.st.borrow());
            }
        });
    }
    {
        let c = c.clone();
        // "Turn lockdown off": this device ("") or another of yours. The
        // CLI asks for the challenge, raises Touch ID naming the action and
        // sends the approval (lockdown_off.rs); the window only waits.
        ui.on_lockdown_off(move |device| lockdown_off(&c, (!device.is_empty()).then(|| device.to_string())));
    }
    {
        let c = c.clone();
        ui.on_lockdown_on(move || {
            if c.st.borrow().lock_on_busy {
                return;
            }
            c.st.borrow_mut().lock_on_busy = true;
            if let Some(ui) = c.ui.upgrade() {
                ui.set_me_lock_on_busy(true);
            }
            let here = crate::lower_first(&c.st.borrow().here);
            c.run(bridge::lockdown::on_argv(), move |c, r| {
                c.st.borrow_mut().lock_on_busy = false;
                if let Some(ui) = c.ui.upgrade() {
                    ui.set_me_lock_on_busy(false);
                    ui.set_lock_confirm(false);
                }
                match r {
                Some((0, _)) => c.say(1, format!("Lockdown is on. No remote shell, command or folder reaches {here}.")),
                Some((_, said)) => c.say(2, format!("Lockdown is still off: {}", wm::said_line(&said))),
                None => c.say(2, "Couldn't confirm lockdown; check tl set lockdown."),
                }
            });
        });
    }
    {
        let c = c.clone();
        ui.on_copy(move |text| {
            if copy_text(&text) {
                c.toast("Copied.", "", false);
                let c2 = c.clone();
                slint::Timer::single_shot(Duration::from_millis(1500), move || {
                    if let Some(ui) = c2.ui.upgrade()
                        && ui.get_toast() == "Copied."
                    {
                        ui.set_toast("".into());
                    }
                });
            } else {
                c.say(2, format!("Couldn't copy here. The command: {text}"));
            }
        });
    }
    {
        let c = c.clone();
        ui.on_copy_details(move || {
            let s = c.st.borrow();
            let details = match s.device(&s.sel) {
                Some(d) => serde_json::json!({
                    "device": d.name, "online": d.online, "route": d.route, "lastSeen": d.last_seen, "caps": d.caps,
                    "state": d.state, "mesh": d.mesh, "address": d.address, "reach": s.check.get(&d.name).map(|x| x.1.clone()),
                    "version": wm::version(&s.status), "os": os_word(),
                })
                .to_string(),
                None => String::new(),
            };
            drop(s);
            if let Some(ui) = c.ui.upgrade() {
                ui.invoke_copy(details.into());
            }
        });
    }
    {
        let c = c.clone();
        // The device menu: Rename (`devices rename`) and Copy details.
        ui.on_menu_item(move |item| match item.as_str() {
            "Copy details" => {
                if let Some(ui) = c.ui.upgrade() {
                    ui.invoke_copy_details();
                }
            }
            "Rename…" => {
                let name = c.st.borrow().sel.clone();
                open_sheet(&c, "rename", &name);
            }
            _ => {}
        });
    }
    {
        let c = c.clone();
        // End now: revoke exactly the grants this page shows for the device
        // (its own grants on this device, from `grants --json`), with Undo
        // that re-grants each with the end it had.
        ui.on_end_now(move || {
            let plan = {
                let s = c.st.borrow();
                let Some(d) = s.device(&s.sel) else { return };
                let Some(all) = s.grants.as_ref() else { return };
                let mine = common::grants::of_device(all, &d.name, &s.me);
                // Undo re-grants each with its own end, as `grants --json`
                // says it. An end the CLI did not say is never read as no
                // end: then there is no Undo at all.
                // A grant whose verb Undo cannot name (a route) withholds
                // Undo too: it would not come back.
                let caps: Option<Vec<(String, Option<u64>)>> = mine.iter().map(|g| Some((common::grants::cap_of(g)?.to_string(), g.until?))).collect();
                (d.name.clone(), mine.iter().map(|g| common::grants::revoke_args(&g.name)).collect::<Vec<_>>(), caps)
            };
            let (name, steps, caps) = plan;
            if steps.is_empty() {
                c.say(2, format!("No grant from {name} counts here to end; `tunlion grants` lists them."));
                return;
            }
            c.grant_steps(steps, move |c, r| match r {
                common::grants::Outcome::Signed => {
                    let now = common::now_secs();
                    c.st.borrow_mut().ended.insert(name.clone(), now);
                    let here = crate::lower_first(&c.st.borrow().here);
                    match &caps {
                        Some(caps) => {
                            c.st.borrow_mut().undo = Some(Undo { device: name.clone(), caps: caps.clone(), until: now + UNDO_SECS });
                            c.toast(format!("Ended {name}'s access to {here}."), "Undo", false);
                            tick_undo(c);
                        }
                        None => c.toast(format!("Ended {name}'s access to {here}. No Undo: tunlion did not say when it was to end."), "", false),
                    }
                }
                common::grants::Outcome::Queued => c.say(3, common::grants::QUEUED_LINE),
                common::grants::Outcome::Refused(why) => c.say(2, format!("Couldn't end {name}'s access: {why}")),
            });
        });
    }
    {
        let c = c.clone();
        // Extend 1 hour: a new grant that ends an hour later, then the old
        // one revoked by name.
        ui.on_extend(move || {
            let (name, steps) = {
                let s = c.st.borrow();
                let Some(d) = s.device(&s.sel) else { return };
                let Some(all) = s.grants.as_ref() else { return };
                let steps = extend_steps(all, d, &s.me, s.now);
                (d.name.clone(), steps)
            };
            if steps.is_empty() {
                c.say(2, format!("No grant from {name} with an end counts here; `tunlion grants` lists them."));
                return;
            }
            c.grant_steps(steps, move |c, r| match r {
                common::grants::Outcome::Signed => c.say(1, format!("Extended {name}'s access by 1 hour.")),
                common::grants::Outcome::Queued => c.say(3, common::grants::QUEUED_LINE),
                common::grants::Outcome::Refused(why) => c.say(2, format!("Couldn't extend {name}'s access: {why}")),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_grant_cancel(move || {
            if let Some(ui) = c.ui.upgrade() {
                ui.set_grant_step(0);
            }
        });
    }
    {
        let c = c.clone();
        ui.on_send_cancel(move || {
            if let Some(ui) = c.ui.upgrade() {
                ui.set_send(0);
            }
        });
    }
    {
        let c = c.clone();
        ui.on_let_end(move |k| {
            let key = {
                let s = c.st.borrow();
                s.report.as_ref().and_then(|r| r.ending_soon.get(k as usize)).map(|e| (format!("{}/{}", e.name, e.cap.clone().unwrap_or_default()), e.ends))
            };
            if let Some((key, ends)) = key {
                c.st.borrow_mut().ending_done.insert(key, format!("Ends at {}. No more reminders.", wm::local(ends, "%H:%M")));
                if let Some(ui) = c.ui.upgrade() {
                    render_asks(&ui, &c.st.borrow());
                }
            }
        });
    }
    {
        let c = c.clone();
        ui.on_extend_ending(move |k| {
            let plan = {
                let s = c.st.borrow();
                let Some(e) = s.report.as_ref().and_then(|r| r.ending_soon.get(k as usize)).cloned() else { return };
                let Some(all) = s.grants.as_ref() else { return };
                let caps: Vec<String> = e.cap.clone().map(|c| vec![c]).unwrap_or_else(|| e.caps.clone());
                let new_end = e.ends.max(s.now) + 3600;
                let mut steps = vec![];
                for cap in &caps {
                    if let Some(old) = common::grants::for_cap(all, &e.name, &s.me, cap) {
                        steps.push(common::grants::grant_args(&e.name, cap, Some(new_end)));
                        steps.push(common::grants::revoke_args(&old.name));
                    }
                }
                (format!("{}/{}", e.name, e.cap.clone().unwrap_or_default()), e.name, steps, new_end)
            };
            let (key, name, steps, new_end) = plan;
            if steps.is_empty() {
                c.say(2, format!("No grant from {name} counts here to extend; `tunlion grants` lists them."));
                return;
            }
            c.grant_steps(steps, move |c, r| match r {
                common::grants::Outcome::Signed => {
                    c.st.borrow_mut().ending_done.insert(key.clone(), format!("Extended to {}", wm::local(new_end, "%H:%M")));
                }
                common::grants::Outcome::Queued => c.say(3, common::grants::QUEUED_LINE),
                common::grants::Outcome::Refused(why) => c.say(2, format!("Couldn't extend {name}'s access: {why}")),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_connect_device(move || open_make(&c, 0, ""));
    }
    {
        let c = c.clone();
        ui.on_have_code(move || open_sheet(&c, "join", ""));
    }
    {
        let c = c.clone();
        ui.on_start_tunlion(move || {
            if common::tray_running() {
                let _ = common::write_atomic(&common::state_file(common::START_REQUEST), b"start");
                c.say(3, "Starting tunlion…");
            } else {
                c.say(2, "Start tunlion from its menu bar icon, or run tl up in a terminal.");
            }
        });
    }
    {
        let c = c.clone();
        ui.on_retry(move || c.load(false, false, false));
    }
    {
        let c = c.clone();
        // Undo: the same grants again, each with the end it had; then the
        // grants are read again, and Undo says so plainly if any did not come
        // back (a re-grant with identical terms can stay revoked).
        ui.on_toast_press(move || {
            if let Some(ui) = c.ui.upgrade().filter(|ui| ui.get_toast_action() == wm::PICK_TERMINAL) {
                ui.set_toast("".into());
                c.select("settings");
                return;
            }
            if c.st.borrow().grant_busy {
                return;
            }
            let Some(u) = c.st.borrow_mut().undo.take() else {
                if let Some(ui) = c.ui.upgrade() {
                    ui.set_toast("".into());
                }
                return;
            };
            if let Some(ui) = c.ui.upgrade() {
                ui.set_toast("".into());
            }
            let steps: Vec<Vec<String>> = u.caps.iter().map(|(cap, until)| common::grants::grant_args(&u.device, cap, *until)).collect();
            c.grant_steps(steps, move |c, r| match r {
                common::grants::Outcome::Signed => {
                    let s = c.st.borrow();
                    let missing: Vec<String> = u
                        .caps
                        .iter()
                        .filter(|(cap, _)| s.grants.as_ref().is_none_or(|all| common::grants::for_cap(all, &u.device, &s.me, cap).is_none()))
                        .map(|(cap, _)| cap.clone())
                        .collect();
                    drop(s);
                    if missing.is_empty() {
                        c.st.borrow_mut().ended.remove(&u.device);
                        c.say(1, format!("Undone. {}'s access is back as it was.", u.device));
                    } else {
                        c.say(2, format!("Undo didn't bring back {}'s {}: tunlion lists no grant that counts. Grant it again with `tunlion grant`.", u.device, missing.join(", ")));
                    }
                }
                common::grants::Outcome::Queued => c.say(3, common::grants::QUEUED_LINE),
                common::grants::Outcome::Refused(why) => c.say(2, format!("Couldn't undo: {why}")),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_toast_close(move || {
            if let Some(ui) = c.ui.upgrade() {
                ui.set_toast("".into());
            }
        });
    }
    {
        let c = c.clone();
        // Let someone in's codes (temporary access) are not made from the
        // window yet (`add --allow` keeps its terminal). Show code opens Make
        // a code for a person, never one of your devices, and says that the
        // access and length picked are not applied.
        let f = move || open_make(&c, 1, "A code from Let someone in pairs them with this device. What they can do and for how long are not applied yet.");
        let f2 = f.clone();
        ui.on_show_code(f);
        ui.on_long_code(f2);
    }
    {
        let c = c.clone();
        // A code being made ends (the sheet then says "Code cancelled");
        // any other sheet just closes.
        ui.on_cancel_code(move || {
            let running = c.st.borrow().code.as_ref().map(CodeJob::stop).is_some();
            if !running && let Some(ui) = c.ui.upgrade() {
                ui.set_sheet("".into());
            }
        });
    }
    {
        let c = c.clone();
        ui.on_make_code(move |kind, name| make_code(&c, kind, name.to_string()));
    }
    {
        let c = c.clone();
        ui.on_join_code(move |code| join_code(&c, code.to_string()));
    }
    {
        let c = c.clone();
        ui.on_rename_device(move |name| rename_device(&c, name.to_string()));
    }
    {
        let c = c.clone();
        ui.on_set_value(move |key, value, device, strength| change(&c, key.to_string(), wm::set_args(&key, &value, &device, &strength)));
    }
    {
        let c = c.clone();
        ui.on_unset(move |key, device| change(&c, key.to_string(), wm::unset_args(&key, &device)));
    }
    {
        let c = c.clone();
        ui.on_reset_all(move || change(&c, "every setting".into(), vec!["set".into(), "--reset".into(), "--yes".into()]));
    }
    {
        let c = c.clone();
        ui.on_choose_drop(move || {
            let c2 = c.clone();
            crate::off_thread(
                || pick_folder(&wm::folder_pick_commands(os_key())),
                move |p| {
                    if let Some(Some(path)) = p {
                        change(&c2, "drop-dir".into(), wm::set_args("drop-dir", &path, "", ""));
                    }
                },
            );
        });
    }
    {
        let c = c.clone();
        // The tray's settings: only the tray changes them. Without it,
        // nothing changes and the row says so; with it, the row shows what
        // the tray then reports, never an assumed "Saved".
        ui.on_set_tray(move |what, on| {
            if !common::tray_running() {
                c.say(2, "tunlion's menu bar app isn't running, so this can't change now.");
                if let Some(ui) = c.ui.upgrade() {
                    render_settings(&ui, &c.st.borrow());
                }
                return;
            }
            let _ = common::write_atomic(&common::state_file(common::TRAY_SET_REQUEST), format!("{what} {}", if on { "on" } else { "off" }).as_bytes());
            c.say(3, "Asked the menu bar app…");
            let c2 = c.clone();
            // The tray applies it on its next tick and reports it in
            // state.json on its next poll (every 5 s).
            slint::Timer::single_shot(Duration::from_secs(6), move || {
                let Some(ui) = c2.ui.upgrade() else { return };
                render_settings(&ui, &c2.st.borrow());
                let shared: common::Shared = common::read_json(&common::state_file("state.json")).unwrap_or_default();
                let now_on = shared.autostart == Some(true);
                if now_on == on {
                    c2.say(1, "Saved.");
                } else {
                    c2.say(2, "The menu bar app didn't apply it; nothing changed.");
                }
            });
        });
    }
    {
        let c = c.clone();
        // Open a shell in (Q4): the window's own preference, beside its
        // others in prefs.json; read again on every Open a shell.
        ui.on_set_terminal(move |value| {
            let mut p = common::prefs();
            p.terminal = Some(value.to_string()).filter(|v| !v.is_empty());
            common::save_prefs(&p);
            let saved = common::prefs().terminal == p.terminal;
            if let Some(ui) = c.ui.upgrade() {
                render_settings(&ui, &c.st.borrow());
            }
            if saved {
                c.say(1, "Saved.");
            } else {
                c.say(2, "Couldn't save it; nothing changed.");
            }
        });
    }
    {
        // The Allowed here switches arrive with step 4 (#964): until then
        // they are drawn disabled and nothing reaches here.
        ui.on_allow_here(|_, _| {});
    }
    c
}

/// The folder dialog's answer: the first program that runs and prints a
/// path. None: cancelled, or no dialog here.
fn pick_folder(cmds: &[(String, Vec<String>)]) -> Option<String> {
    for (p, a) in cmds {
        let mut c = std::process::Command::new(p);
        common::no_window(&mut c);
        if let Ok(out) = c.args(a).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output() {
            let path = String::from_utf8_lossy(&out.stdout).trim().trim_end_matches('/').to_string();
            return (out.status.success() && !path.is_empty()).then_some(path);
        }
    }
    None
}

/// Extend 1 hour for `d`: for each of its grants here with an end, a new
/// grant an hour later, then the old one revoked by name.
fn extend_steps(all: &[common::grants::Grant], d: &wm::Device, me: &str, now: u64) -> Vec<Vec<String>> {
    let mut steps = vec![];
    for cap in &d.caps {
        let (Some(end), Some(old)) = (wm::cap_end(d, cap), common::grants::for_cap(all, &d.name, me, cap)) else { continue };
        steps.push(common::grants::grant_args(&d.name, cap, Some(end.max(now) + 3600)));
        steps.push(common::grants::revoke_args(&old.name));
    }
    steps
}

/// The Undo countdown: one tick a second while it shows, then it goes.
fn tick_undo(c: &Ctx) {
    let left = c.st.borrow().undo.as_ref().map(|u| u.until.saturating_sub(common::now_secs()));
    let Some(ui) = c.ui.upgrade() else { return };
    match left {
        Some(l) if l > 0 => {
            ui.set_toast_count(format!("{l} s").into());
            let c2 = c.clone();
            slint::Timer::single_shot(Duration::from_secs(1), move || tick_undo(&c2));
        }
        _ => {
            if c.st.borrow_mut().undo.take().is_some() {
                ui.set_toast("".into());
            }
        }
    }
}

/// Run a `set` change, then read the settings again.
fn change(c: &Ctx, key: String, args: Vec<String>) {
    let Some(ui) = c.ui.upgrade() else { return };
    if !ui.get_busy_key().is_empty() {
        return;
    }
    ui.set_busy_key(key.clone().into());
    c.say(3, format!("Saving {key}…"));
    c.run(args, move |c, r| {
        if let Some(ui) = c.ui.upgrade() {
            ui.set_busy_key("".into());
        }
        match r {
            Some((0, said)) => {
                let line = wm::said_line(&said);
                c.say(1, if line.is_empty() { format!("Saved {key}.") } else { line });
            }
            Some((_, said)) => c.say(2, format!("Not saved: {}", wm::said_line(&said))),
            None => c.say(2, format!("Couldn't confirm that {key} was saved; check tunlion set {key}.")),
        }
    });
}

/// A deep link from the tray (a notification, the popover's Details):
/// `requests`, `activity`, `settings`, `fleet`, `this`, `device=NAME`,
/// `ask=ID` (that ask, pinned on its asker's page). Links only navigate;
/// they never act. Pure.
pub fn route(r: &str) -> (String, Option<i32>) {
    let r = r.trim();
    if let Some(n) = r.strip_prefix("device=") {
        return (n.to_string(), None);
    }
    if let Some(id) = r.strip_prefix("ask=").and_then(|i| i.parse().ok()) {
        return ("requests".into(), Some(id));
    }
    match r {
        "requests" | "asks" => ("requests".into(), None),
        "activity" | "history" => ("activity".into(), None),
        "settings" | "fleet" | "this" => (r.to_string(), None),
        // Make a code (the tray's menu, the popover) is This Mac's sheet.
        "code" => ("this".into(), None),
        _ => ("this".into(), None),
    }
}

/// Open the window and run until it closes, on `route` (a deep link).
/// With TUNLION_POPOVER_TIMING set (benchmarks), the first frame and the
/// first data are timed as for the popover.
pub fn run(me: Option<String>, link: Option<String>) -> Result<(), slint::PlatformError> {
    let started = std::time::Instant::now();
    let ui = AppWindow::new()?;
    let timing = Rc::new(crate::Timing::new(std::env::var("TUNLION_POPOVER_T0_NS").ok().and_then(|s| s.parse().ok()), started));
    let st = Rc::new(RefCell::new(State::new(me.clone().unwrap_or_else(|| "this device".into()), common::now_secs())));
    let (sel, ask) = route(link.as_deref().unwrap_or(""));
    {
        let mut s = st.borrow_mut();
        s.sel = sel;
        s.focus = ask;
    }
    ui.window().set_size(slint::LogicalSize::new(WIDTH, HEIGHT));
    ui.global::<crate::Words>().set_proof(wm::proof_word().into());
    ui.global::<crate::Words>().set_mono(wm::mono_family().into());
    let c = wire(&ui, &st);
    render(&ui, &st.borrow());
    if link.as_deref().map(str::trim) == Some("code") {
        open_make(&c, 0, "");
    }
    // Polling: every 5 s while focused, every 30 s when not, none while
    // minimized; the pulse stops when unfocused.
    let poll = Rc::new(slint::Timer::default());
    let start_poll = {
        let (c, poll) = (c.clone(), poll.clone());
        move |focused: bool| {
            let Some(every) = wm::poll_every(focused, false) else { return };
            let c2 = c.clone();
            poll.start(slint::TimerMode::Repeated, every, move || {
                let Some(ui) = c2.ui.upgrade() else { return };
                let s = c2.st.borrow();
                if ui.window().is_minimized() || s.in_flight.is_some() || s.loading || !ui.get_busy_key().is_empty() {
                    return;
                }
                drop(s);
                c2.load(false, false, false);
            });
        }
    };
    start_poll(true);
    {
        use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
        let (t, painted) = (timing.clone(), std::cell::Cell::new(false));
        let (w, c2) = (ui.as_weak(), c.clone());
        ui.window().on_winit_window_event(move |_, ev| {
            match ev {
                winit::event::WindowEvent::RedrawRequested if !painted.replace(true) => {
                    // Slint presents this frame before the zero timer runs.
                    let t = t.clone();
                    slint::Timer::single_shot(Duration::ZERO, move || t.frame());
                }
                winit::event::WindowEvent::Focused(f) => {
                    if let Some(ui) = w.upgrade() {
                        ui.global::<crate::Motion>().set_still(!*f);
                    }
                    start_poll(*f);
                    if *f {
                        c2.load(false, false, false);
                    }
                }
                _ => {}
            }
            EventResult::Propagate
        });
    }
    // The first close: one note that tunlion keeps running in the menu bar
    // (Q6). Where there is no tray, the window is the app, and closes.
    {
        let c = c.clone();
        ui.window().on_close_requested(move || {
            // A join key on screen goes with the window, and its clipboard
            // copy too: no timer outlives the window.
            if let Some(ui) = c.ui.upgrade()
                && ui.get_sheet().starts_with("key")
            {
                ui.set_sheet("".into());
            }
            forget_key(&c, true);
            let shared: common::Shared = common::read_json(&common::state_file("state.json")).unwrap_or_default();
            let mut p = common::prefs();
            if p.first_close_seen || !common::tray_running() || shared.no_tray {
                return slint::CloseRequestResponse::HideWindow;
            }
            p.first_close_seen = true;
            common::save_prefs(&p);
            c.toast(format!("tunlion is still running {}. Quit from there.", common::icon_where()), "", false);
            slint::CloseRequestResponse::KeepWindowShown
        });
    }
    {
        let (c, t) = (c.clone(), timing.clone());
        let generation = st.borrow_mut().begin();
        let st2 = st.clone();
        crate::off_thread(
            move || read(Want { me: me.is_none(), settings: true, fleet: true, grants: true, view: None }),
            move |r| {
                let Some(ui) = c.ui.upgrade() else { return };
                if let Some(r) = r {
                    apply(&ui, &st2, generation, r);
                }
                t.data();
                // A link to an ask pins it on its asker's page.
                let peer = st2.borrow().focus.and_then(|k| card_rows(&st2.borrow()).into_iter().find(|a| a.id == k)).map(|a| a.peer.to_string());
                if let Some(p) = peer.filter(|p| st2.borrow().device(p).is_some()) {
                    let k = st2.borrow().focus;
                    c.select(&p);
                    st2.borrow_mut().pinned = k;
                    render(&ui, &st2.borrow());
                }
                c.load(false, false, false);
            },
        );
    }
    let r = ui.run();
    // A code still waiting ends with the window.
    drop(st.borrow_mut().code.take());
    r
}

#[cfg(feature = "renders")]
/// The sample data a headless render shows (fixtures/window.json): the
/// CLI's `--json` for each verb, with the mockup's sample devices.
pub const FIXTURE: &str = include_str!("../fixtures/window.json");

#[cfg(feature = "renders")]
/// The states a render can show: the mockup's (window-mock/index.html),
/// as `SCREEN/STATE`. `true`: it needs `--preview` (its command has not
/// landed; the fixture's `preview` block draws it).
pub const STATES: &[(&str, bool)] = &[
    // The devices view (devices-view-spec, #1089's lockdown).
    ("B/devices", false),
    ("B/devlock", false),
    ("C/connect", false),
    ("C/key", true),
    ("C/keymaking", true),
    ("C/keyshow", true),
    ("C/keyshown", true),
    // Asking your phone (ask-my-phone-spec 10.5), from a stub of
    // `requests --json` owner_asks: the words stand in for the core's.
    ("F/ready", false),
    ("F/waiting", false),
    ("F/offline", false),
    ("F/seen", false),
    ("F/accepted", false),
    ("F/declined", false),
    ("F/wrong", false),
    ("F/expired", false),
    ("F/withdrawn", false),
    ("F/thisask", false),
    ("F/keyask", true),
    ("F/keydeclined", true),
    ("D/list", false),
    ("D/folds", false),
    ("D/group", false),
    ("D/glance", false),
    ("D/lock", false),
    ("D/lockwait", false),
    ("D/thislock", false),
    ("D/thisoff", false),
    ("D/thisconfirm", false),
    ("A/pop", false),
    ("A/menu", false),
    ("A/details", false),
    ("A/local", false),
    ("A/relay", false),
    ("A/checking", false),
    ("A/direct", false),
    ("A/still", false),
    ("A/offline", false),
    ("A/jane", true),
    ("A/janeend", true),
    ("A/sam", false),
    ("A/samend", true),
    ("A/sendwait", true),
    ("A/sendauto", true),
    ("A/this", false),
    ("A/pinned", false),
    ("A/stopped", false),
    ("A/readfail", false),
    ("A/settings", false),
    ("A/adv", false),
    ("A/closed", false),
    ("A/fleet", false),
    ("A/activity", false),
    ("B/notif", false),
    ("B/person", false),
    ("B/noend", false),
    ("B/files", true),
    ("B/other", true),
    ("B/touch", true),
    ("B/answered", false),
    ("B/ending", false),
    ("B/empty", false),
    ("C/sheet", false),
    ("C/shell", false),
    ("C/code", true),
    ("C/long", true),
    ("C/joined", true),
    ("C/ended", true),
    ("C/remote", true),
    ("C/rwait", true),
    ("C/rcode", true),
    ("C/make", false),
    ("C/making", false),
    ("C/mcode", false),
    ("C/mdone", false),
    ("C/cancelled", false),
    ("A/join", false),
    ("A/rename", false),
];

#[cfg(feature = "renders")]
/// A headless render of the window from this device's own tunlion, read
/// now, on `route` (`this`, `device=NAME`, ...); `open` lists folds to show
/// open (`off`, `temp`, `addrs`, `group`). Review only (`--live`).
pub fn live(ui: &AppWindow, route_to: &str, open: &str) -> Result<Rc<RefCell<State>>, String> {
    let st = Rc::new(RefCell::new(State::new("this device".into(), common::now_secs())));
    let (sel, _) = route(route_to);
    let c = wire(ui, &st);
    ui.global::<crate::Motion>().set_still(true);
    ui.global::<crate::Words>().set_proof(wm::proof_word().into());
    ui.global::<crate::Words>().set_mono(wm::mono_family().into());
    {
        let mut s = st.borrow_mut();
        s.sel = sel.clone();
        s.off_open = open.contains("off");
        s.temp_open = open.contains("temp");
    }
    let generation = st.borrow_mut().begin();
    let view = (!matches!(sel.as_str(), "requests" | "activity" | "this" | "fleet" | "settings") && !sel.starts_with("group:")).then(|| sel.clone());
    let r = read(Want { me: true, settings: true, fleet: true, grants: true, view });
    apply(ui, &st, generation, r);
    ui.set_addrs_open(open.contains("addrs"));
    ui.set_group_open(open.contains("group"));
    render(ui, &st.borrow());
    let _ = c;
    Ok(st)
}

/// Fill `ui` from the fixture, as a live window would from the CLI, in the
/// mockup's `state` (`A/pop`). `preview` allows the states whose commands
/// have not landed. Times are the fixture's.
#[cfg(feature = "renders")]
pub fn fixture(ui: &AppWindow, state: &str, preview: bool) -> Result<Rc<RefCell<State>>, String> {
    let needs = STATES.iter().find(|(s, _)| *s == state).map(|(_, p)| *p).ok_or_else(|| format!("no state {state}; one of: {}", STATES.iter().map(|s| s.0).collect::<Vec<_>>().join(" ")))?;
    if needs && !preview {
        return Err(format!("{state} waits on a command that has not landed: render it with --preview"));
    }
    let v: Value = serde_json::from_str(FIXTURE).map_err(|e| format!("fixtures/window.json: {e}"))?;
    let now = v["now"].as_u64().unwrap_or_else(common::now_secs);
    let st = Rc::new(RefCell::new(State::new(v["me"].as_str().unwrap_or("this device").into(), now)));
    st.borrow_mut().here = "This Mac".into();
    st.borrow_mut().home = Some("/Users/you".into());
    st.borrow_mut().show_preview = preview;
    let c = wire(ui, &st);
    ui.global::<crate::Motion>().set_still(true);
    ui.global::<crate::Words>().set_proof("Touch ID".into());
    ui.global::<crate::Words>().set_mono(wm::mono_family().into());
    let mut requests = v["requests"].clone();
    let mut status = v["status"].clone();
    let mut devices = v["devices"].clone();
    let (scr, key) = state.split_once('/').unwrap_or(("A", state));
    let mut pv = v["preview"].clone();
    if !preview {
        // What only the preview knows (a person's device name, a grant held
        // on another device) stays out of a render of a live state.
        if let Some(o) = pv.as_object_mut() {
            o.remove("people");
            o.remove("grants_elsewhere");
        }
    }
    match key {
        "empty" => {
            requests["asks"] = Value::Array(vec![]);
            requests["access_requests"] = Value::Array(vec![]);
            requests["ending_soon"] = Value::Array(vec![]);
        }
        "ending" => {
            requests["asks"] = Value::Array(vec![]);
            requests["access_requests"] = Value::Array(vec![]);
        }
        "stopped" => status["running"] = Value::Bool(false),
        "files" => pv["offer_live"] = pv["offer"].clone(),
        "joined" => {
            if let Some(d) = devices.pointer_mut("/data/devices").and_then(Value::as_array_mut) {
                d.push(pv["kim"].clone());
            }
        }
        // After End now on kim: the read that follows shows kim with
        // nothing here, on the page and in the sidebar alike.
        "ended" => {
            if let Some(d) = devices.pointer_mut("/data/devices").and_then(Value::as_array_mut) {
                let mut kim = pv["kim"].clone();
                kim["caps"] = Value::Array(vec![]);
                kim["capEnds"] = serde_json::json!({});
                d.push(kim);
            }
        }
        // After End now: the read that follows shows sam with nothing here.
        "samend" => {
            if let Some(d) = devices.pointer_mut("/data/devices").and_then(Value::as_array_mut)
                && let Some(sam) = d.iter_mut().find(|x| x["name"] == "sam")
            {
                sam["caps"] = Value::Array(vec![]);
                sam["capEnds"] = serde_json::json!({});
            }
            requests["ending_soon"] = Value::Array(vec![]);
        }
        _ => {}
    }
    // The devices view's screen: more kinds of device, one locked down.
    let mut settings = v["settings"].clone();
    if scr == "D" || scr == "F" {
        if let Some(d) = devices.pointer_mut("/data/devices").and_then(Value::as_array_mut) {
            if let Some(st) = d.iter_mut().find(|x| x["name"] == "studio") {
                st["lockdown"] = Value::Bool(key == "lock" || key == "lockwait" || (scr == "F" && !key.starts_with("key") && key != "thisask"));
            }
            let ago = |h: u64| serde_json::json!(now - h * 3600);
            d.push(serde_json::json!({"name": "mini", "tier": "MESH", "online": null, "mesh": "mini.lion", "caps": []}));
            d.push(serde_json::json!({"name": "pi", "tier": "FLEET", "online": false, "lastSeen": ago(30), "mesh": "pi.lion", "address": "fd7a:115c:a1e0::7", "caps": []}));
            d.push(serde_json::json!({"name": "guest-box", "tier": "EPHEMERAL", "online": true, "route": "direct", "ephemeral": true, "caps": ["transfer"]}));
            d.push(serde_json::json!({"name": "devbox", "tier": "NEEDS REVIEW", "online": false, "lastSeen": ago(290), "caps": []}));
            for (i, on) in [true, true, true, true, true, true, true, false].iter().enumerate() {
                d.push(serde_json::json!({"name": format!("{:020x}", 0x0c4f1a9e2b7d8a3c5e61u128 + i as u128 * 0x1111), "tier": "KEY", "online": on, "ephemeral": true, "membership": {"groups": ["ci"]}, "caps": []}));
            }
            for i in 0..2u128 {
                d.push(serde_json::json!({"name": format!("{:020x}", 0x5f21a8c09e3d7b4a6c12u128 + i * 0x2222), "tier": "KEY", "online": true, "ephemeral": false, "membership": {"groups": ["servers"]}, "caps": []}));
            }
        }
        if let Some(rows) = settings.as_array_mut() {
            rows.push(serde_json::json!({"key": "lockdown", "scope": "global", "value": if key == "thislock" || (scr == "F" && key == "thisask") { "on" } else { "off" }, "origin": "config", "default": "off", "kind": "enum", "choices": ["on", "off"], "help": "Lockdown"}));
        }
    }
    // `grants --json` (#1002, on main): live and preview renders alike.
    let grants = pv.get("grants").cloned();
    let generation = st.borrow_mut().begin();
    {
        let mut s = st.borrow_mut();
        s.preview = Some(pv);
    }
    apply(
        ui,
        &st,
        generation,
        Read {
            me: None,
            devices: (key != "readfail").then(|| devices.clone()),
            requests: Some(requests),
            status: Some(status),
            settings: Some(settings),
            owner: Some(Some(v["owner"].clone())),
            pending: Some(v["pending"].clone()),
            keys: Some(v["keys"].clone()),
            grants: Some(grants),
            view: None,
        },
    );
    {
        let mut s = st.borrow_mut();
        s.now = now;
        if matches!(key, "samend" | "ended") {
            s.ended.insert(if key == "ended" { "kim" } else { "sam" }.into(), now);
        }
        if key == "readfail" {
            s.devices = wm::devices(&devices);
            s.read_at = now - 33 * 60;
        }
    }
    let sel = |c: &Ctx, n: &str, view: bool| {
        c.st.borrow_mut().sel = n.to_string();
        // A device's own view is #964's: only a preview render has it.
        if view && preview && let Some(vw) = v["views"].get(n) {
            c.st.borrow_mut().view = Some((n.to_string(), vw.clone()));
        }
    };
    // The screen's default selection, then the state's.
    match scr {
        "B" => sel(&c, "requests", false),
        "C" => sel(&c, "this", false),
        _ => sel(&c, "studio", true),
    }
    let key_of = |id: u64| id as i32;
    match key {
        _ if scr == "F" => {
            let fake = |state: &str, reason: Option<&str>, line: &str, second: Option<&str>| {
                bridge::owner_ask::rows(&serde_json::json!({"owner_asks": [{
                    "ask_id": "f".repeat(64), "number": 42, "phones": ["phone"], "state": state, "reason": reason,
                    "line_ui": line, "second_line_ui": second, "expires_at": now + 540
                }]}))
            };
            let row = match key {
                "ready" => vec![],
                "waiting" | "keyask" => fake("waiting", None, "Asking phone. Choose 42 on your phone.", None),
                "offline" => fake("waiting", None, "Asking phone. Choose 42 on your phone.", Some("phone is offline. It sees this when it is back, until 15:45.")),
                "seen" | "thisask" => fake("seen", None, "phone is showing it. Choose 42 on your phone.", None),
                "accepted" => fake("accepted", None, "Accepted on phone.", None),
                "declined" | "keydeclined" => fake("declined", Some("declined"), "Declined on phone. Nothing was signed.", None),
                "wrong" => fake("declined", Some("wrong_number"), "The number chosen on phone didn't match. Nothing was signed.", None),
                "expired" => fake("expired", None, "phone didn't answer within 10 minutes. Nothing was signed.", None),
                _ => fake("withdrawn", None, "Withdrawn. Nothing was signed.", None),
            };
            let open = row.first().is_some_and(|r| r.open());
            let mut s = c.st.borrow_mut();
            s.phone_ok = true;
            s.asks_mine = row;
            s.phone_ask = Some(bridge::owner_ask::Asked { ask_id: "f".repeat(64), number: 42 });
            match key {
                "thisask" => {
                    s.sel = "this".into();
                    s.phone_for = "lock:".into();
                    s.lock_busy = Some(None);
                }
                "keyask" | "keydeclined" => {
                    s.phone_for = "key".into();
                    drop(s);
                    ui.set_sheet(if key == "keyask" { "keymaking" } else { "key" }.into());
                }
                "ready" => s.sel = "studio".into(),
                _ => {
                    s.sel = "studio".into();
                    s.phone_for = "lock:studio".into();
                    if open {
                        s.lock_busy = Some(Some("studio".into()));
                    }
                }
            }
        }
        "menu" => ui.set_menu_open(true),
        "details" => ui.set_details_open(true),
        "local" => sel(&c, "media-pc", true),
        "relay" | "checking" | "direct" | "still" => {
            sel(&c, "nas", true);
            let r = match key {
                "checking" => Some((1, format!("Checking nas… up to {REACH_SECS} s"))),
                "direct" => Some(wm::reach_result("nas", v.pointer("/reach/direct"), REACH_SECS)),
                "still" => Some(wm::reach_result("nas", v.pointer("/reach/relay"), REACH_SECS)),
                _ => None,
            };
            if let Some(r) = r {
                c.st.borrow_mut().check.insert("nas".into(), r);
            }
        }
        "offline" => sel(&c, "old-laptop", true),
        "jane" | "janeend" => sel(&c, "jane", false),
        "sam" | "samend" => sel(&c, "sam", false),
        "this" | "join" => sel(&c, "this", false),
        "pinned" => {
            sel(&c, "studio", true);
            c.st.borrow_mut().pinned = Some(key_of(7));
            c.st.borrow_mut().focus = Some(key_of(7));
        }
        "settings" | "adv" => sel(&c, "settings", false),
        "fleet" => sel(&c, "fleet", false),
        "activity" => sel(&c, "activity", false),
        "notif" | "answered" => c.st.borrow_mut().focus = Some(key_of(7)),
        "person" | "noend" => c.st.borrow_mut().focus = Some(key_of(8)),
        "files" => c.st.borrow_mut().focus = Some(9),
        "other" | "touch" => {
            let k = c.st.borrow().signed.first().map(|r| r.key);
            c.st.borrow_mut().focus = k;
            if key == "touch"
                && let Some(k) = k
                && let Some(p) = c.st.borrow_mut().preview.as_mut()
            {
                p["ask_step"] = serde_json::json!({"key": k.to_string(), "step": "touch"});
            }
        }
        "joined" | "ended" => sel(&c, "kim", false),
        "remote" | "rwait" | "rcode" => sel(&c, "dvps", true),
        "rename" => sel(&c, "studio", true),
        "folds" => {
            c.st.borrow_mut().off_open = true;
            c.st.borrow_mut().temp_open = true;
            sel(&c, "studio", true);
        }
        "group" => {
            c.st.borrow_mut().temp_open = true;
            sel(&c, "group:t:ci", false);
            ui.set_group_open(true);
        }
        "glance" => {
            sel(&c, "nas", true);
            c.st.borrow_mut().rtt.insert("nas".into(), 98);
            c.st.borrow_mut().check.insert("nas".into(), wm::reach_result("nas", v.pointer("/reach/relay"), REACH_SECS));
            ui.set_addrs_open(true);
        }
        "lock" => sel(&c, "studio", true),
        "lockwait" => {
            sel(&c, "studio", true);
            c.st.borrow_mut().lock_busy = Some(Some("studio".into()));
        }
        "thislock" | "thisoff" | "thisconfirm" => {
            sel(&c, "this", false);
            ui.set_lock_confirm(key == "thisconfirm");
        }
        _ => {}
    }
    if key == "noend" {
        // "No end" picked, then Accept pressed: the second step, in place.
        let n = crate::ask_lengths(Some("1h")).len() - 1;
        c.st.borrow_mut().picked.insert(key_of(8), n);
    }
    if key == "answered"
        && let Some(r) = c.st.borrow_mut().rows.iter_mut().find(|r| r.ask.id == 7)
    {
        r.done = Some("Accepted for 1 hour".into());
    }
    render(ui, &st.borrow());
    if key == "noend" {
        let mut a = st.borrow().asks.row_data(1).ok_or("no jane ask")?;
        a.step = "noend".into();
        st.borrow().asks.set_row_data(1, a);
    }
    if key == "answered" {
        c.say(1, "Accepted. studio can open folders on this Mac until 15:35.");
    }
    match key {
        "adv" => {
            ui.set_show_advanced(true);
            ui.set_open_key("relay".into());
            // Scrolled to Advanced, as the mockup shows it.
            ui.set_page_y(-430.0);
        }
        "samend" => {
            c.toast("Ended sam's access to this Mac.", "Undo", false);
            ui.set_toast_count("10 s".into());
        }
        "closed" => c.toast("tunlion is still running in the menu bar. Quit from there.", "", false),
        "janeend" => {
            ui.set_grant_step(1);
            ui.set_grant_confirm("End jane's access to dvps and close 1 open shell?".into());
            ui.set_grant_confirm_sub("dvps holds this access, so this Mac can't undo it. jane would have to ask again.".into());
        }
        "sendwait" | "sendauto" => {
            ui.set_send(if key == "sendwait" { 1 } else { 2 });
            ui.set_send_title(v.pointer("/preview/send/files").and_then(Value::as_str).unwrap_or_default().into());
            ui.set_send_sub(format!("to studio · {}", v.pointer("/preview/send/size").and_then(Value::as_str).unwrap_or_default()).into());
            ui.set_send_to("studio".into());
        }
        "joined" => c.toast("kim is in. kim can ask to send files to this Mac until 15:35.", "End now", true),
        "ended" => {
            c.toast("Ended kim's access to this Mac.", "Undo", false);
            ui.set_toast_count("10 s".into());
        }
        _ => {}
    }
    // Let someone in.
    let devs: Vec<Choice> = ["This Mac (work-macbook-pro)", "dvps", "studio", "nas"]
        .iter()
        .zip(["this", "dvps", "studio", "nas"])
        .map(|(l, v)| Choice { value: v.into(), label: (*l).into() })
        .collect();
    // Only a preview offers other devices (their codes need owner proof).
    ui.set_sheet_devs(list(if preview { devs } else { devs.into_iter().take(1).collect() }));
    ui.set_sheet_lens(list(["1 hour", "8 hours", "1 day", "1 week"].iter().map(|l| Choice { value: (*l).into(), label: (*l).into() }).collect()));
    ui.set_sheet_untils(list(["15:35", "22:35", "tomorrow 14:35", "11 Dec"].iter().map(|s| SharedString::from(*s)).collect()));
    ui.set_sheet_code(v.pointer("/preview/code").and_then(Value::as_str).unwrap_or_default().into());
    ui.set_sheet_code_until("14:45".into());
    ui.set_sheet_live(preview);
    if matches!(key, "code" | "mcode") {
        ui.set_code_qr(qr_image(&wm::code_link(&ui.get_sheet_code())));
    }
    match key {
        // Connect a device: the intents, then Make a join key (#1112).
        "connect" => ui.set_sheet("connect".into()),
        "key" => ui.set_sheet("key".into()),
        "keymaking" => ui.set_sheet("keymaking".into()),
        "keyshow" | "keyshown" => {
            let k = bridge::join_key::parse(r#"{"ok":true,"key_id":"7d1f3a9c0b2e4d6f","token":"tlk_7d1f3a9c0b2e4d6f_FIXTURE0000000000000000000000","groups":["ci"],"expires":1797000000,"ephemeral":true}"#).map_err(|e| e)?;
            ui.set_key_line(key_line(&k, true, now).into());
            ui.set_key_masked(format!("tlk_{}", "•".repeat(28)).into());
            ui.set_key_shown(if key == "keyshown" { k.secret().into() } else { "".into() });
            ui.set_key_copied(key == "keyshown");
            c.st.borrow_mut().join_key = Some(k);
            ui.set_sheet("keyshow".into());
        }
        "sheet" => ui.set_sheet("sheet".into()),
        "shell" => {
            ui.set_sheet("sheet".into());
            ui.set_sheet_what(2);
        }
        "code" => ui.set_sheet("code".into()),
        // Make a code (`add --via code --json`), live: the form, the CLI
        // working, the code it printed, and how it ended.
        "make" | "making" | "mcode" | "mdone" | "cancelled" => {
            ui.set_make_kind(0);
            ui.set_make_name("phone".into());
            match key {
                "make" => ui.set_sheet("make".into()),
                "making" => ui.set_sheet("making".into()),
                "mcode" => ui.set_sheet("mcode".into()),
                _ => {
                    let member = serde_json::json!({"ok": true, "verb": "add", "outcome": "member"});
                    let (tone, line) = if key == "mdone" { wm::code_end(Some(0), Some(&member), false, true, "phone") } else { wm::code_end(None, None, true, true, "phone") };
                    ui.set_make_tone(tone);
                    ui.set_make_line(line.into());
                    ui.set_sheet("mdone".into());
                }
            }
        }
        "join" => {
            ui.set_entry(v.pointer("/preview/code").and_then(Value::as_str).unwrap_or_default().into());
            ui.set_sheet("join".into());
        }
        "rename" => {
            ui.set_entry("studio-mini".into());
            ui.set_sheet("rename".into());
        }
        "long" => {
            ui.set_sheet("long".into());
            ui.set_sheet_code(v.pointer("/preview/long_code").and_then(Value::as_str).unwrap_or_default().into());
        }
        "remote" | "rwait" | "rcode" => {
            ui.set_sheet(match key {
                "remote" => "sheet",
                "rwait" => "rwait",
                _ => "code",
            }
            .into());
            ui.set_sheet_dev(1);
            ui.set_sheet_what(2);
            if key == "rcode" {
                ui.set_sheet_made_by("dvps".into());
            }
        }
        _ => {}
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_that_ends_after_a_newer_one_was_applied_is_dropped() {
        let mut s = State::new("me".into(), 0);
        let poll = s.begin();
        let after_change = s.begin();
        assert!(s.fresh(after_change));
        assert!(!s.fresh(poll), "the older poll would undo the change");
        let (a, b) = (s.begin(), s.begin());
        assert!(s.fresh(a) && s.fresh(b));
    }

    #[test]
    fn deep_links_only_navigate() {
        assert_eq!(route("device=studio"), ("studio".to_string(), None));
        assert_eq!(route("ask=7"), ("requests".to_string(), Some(7)));
        assert_eq!(route("asks"), ("requests".to_string(), None));
        assert_eq!(route(""), ("this".to_string(), None));
        assert_eq!(route("ask=x"), ("this".to_string(), None), "a malformed id opens This Mac");
        assert_eq!(route("code"), ("this".to_string(), None), "Make a code is This Mac's sheet");
    }

    #[test]
    fn signed_requests_keep_their_place_and_offer_no_longer_than_asked() {
        let req = |id: &str, until: Option<u64>| wm::Signed { id: id.into(), asker: "jane".into(), verb: "open a shell".into(), target: "m".into(), until, note: String::new(), here: true };
        let mut rows = vec![];
        let mut k = SIGNED_KEYS;
        merge_signed(&mut rows, &[req("aa", None), req("bb", None)], &mut k, 0);
        merge_signed(&mut rows, &[req("bb", None), req("cc", None)], &mut k, 5);
        assert_eq!(rows.iter().map(|r| r.req.id.as_str()).collect::<Vec<_>>(), ["aa", "bb", "cc"]);
        assert_eq!(rows[0].done.as_deref(), Some(model::DONE_ELSEWHERE));
        assert_eq!(rows[2].key, SIGNED_KEYS + 2);
        let two_hours = signed_lengths(&req("x", Some(10_000 + 7200)), 10_000);
        assert!(two_hours.iter().all(|(v, _)| v != "7d" && v != "never"), "{two_hours:?}");
        assert!(two_hours.iter().any(|(v, _)| v == "1h"));
        let open = signed_lengths(&req("x", None), 10_000);
        assert_eq!(open.last().unwrap().0, "never", "it asked for no end: No end is offered (two steps)");
    }

    /// A signed request this device answers, asking for no end: a single
    /// press never grants it; only the second, explicit press does.
    #[test]
    fn a_signed_request_grants_no_end_only_on_the_second_press() {
        let mut s = State::new("me".into(), 10_000);
        let req = wm::Signed { id: "aa".into(), asker: "jane".into(), verb: "open a shell".into(), target: "me".into(), until: None, note: String::new(), here: true };
        let mut k = SIGNED_KEYS;
        merge_signed(&mut s.signed, &[req], &mut k, 0);
        let never = signed_lengths(&s.signed[0].req, 10_000).len() - 1;
        s.picked.insert(SIGNED_KEYS, never);
        assert!(s.plan_answer(SIGNED_KEYS, true, false, 10_000).is_none(), "a single press granted no end");
        let Some((Planned::Signed(a), _, _)) = s.plan_answer(SIGNED_KEYS, true, true, 10_000) else { panic!("the second press") };
        assert_eq!(a, ["requests", "approve", "aa", "--for", "never", "-y"]);
        assert!(s.plan_answer(SIGNED_KEYS, false, false, 10_000).is_some(), "Decline needs no second step");
    }

    #[cfg(feature = "renders")]
    #[test]
    fn every_state_has_a_render_and_the_previews_say_so() {
        let v: Value = serde_json::from_str(FIXTURE).unwrap();
        assert!(v["preview"]["offer"]["waits_for"].is_string());
        assert!(STATES.iter().filter(|(_, p)| *p).count() < STATES.len() / 2, "most states are live");
    }
}
