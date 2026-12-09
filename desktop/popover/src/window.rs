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

use crate::window_model as wm;
use crate::{AppWindow, AskRow, AwaitRow, Choice, DeviceItem, EndingRow, Fact, FleetRow, HereRow, Override, PlainRow, SettingRow, WhoPart, model};
use serde_json::Value;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};
use tunlion_desktop_common as common;
use tunlion_desktop_common::api_types::RequestsReport;
use tunlion_desktop_common::request_ux as ux;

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
/// `--request` waits up to 2 minutes for the answer, so the command gets
/// more than that before it is called unconfirmed.
const ASK: Duration = Duration::from_secs(150);
/// A fresh read that moved a card holds presses this long, so a click aimed
/// at the old row never answers the new one (the popover's rule).
const GUARD: Duration = Duration::from_millis(500);
/// Signed requests' card keys start here, above any consent-store id.
const SIGNED_KEYS: i32 = 1 << 24;

/// A signed request as a row: the request, and what became of it (shared
/// with the popover's rules, model::SignedRow).
type SignedRow = model::SignedRow;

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
    /// The last `requests --json` did not answer: the page says so.
    requests_failed: bool,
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
    /// Make a code's `tunlion add`, while it runs.
    code: Option<CodeJob>,
    /// A fresh read moved a card: a press before this does nothing.
    guard_until: Instant,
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

impl State {
    fn new(me: String, now: u64) -> State {
        State {
            me,
            here: wm::this_word().to_string(),
            devices: vec![],
            status: Value::Null,
            running: true,
            report: None,
            requests_failed: false,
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
            home: home(),
            code: None,
            guard_until: Instant::now(),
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
        !matches!(self.sel.as_str(), "requests" | "activity" | "this" | "fleet" | "settings")
    }

    /// The sidebar's order, for Up and Down.
    fn order(&self) -> Vec<String> {
        let mut o: Vec<String> = ["requests", "activity", "this"].map(String::from).to_vec();
        let (mine, people) = self.shown_devices();
        o.extend(mine.iter().chain(people.iter()).map(|d| d.name.clone()));
        if self.fleet.here {
            o.push("fleet".into());
        }
        o.push("settings".into());
        o
    }

    /// The devices the filter leaves, yours then people, alphabetical.
    fn shown_devices(&self) -> (Vec<&wm::Device>, Vec<&wm::Device>) {
        let f = self.filter.to_lowercase();
        self.devices.iter().filter(|d| f.is_empty() || d.name.to_lowercase().contains(&f)).partition(|d| wm::is_mine(d))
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
        name: d.name.clone().into(),
        online: match d.online {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        },
        person: !wm::is_mine(d),
        spoken: format!("{}, {status}, {line}", d.name).into(),
        line: line.into(),
        right: wm::short_status(d, now).into(),
        chip: wm::end_chip(d, now).into(),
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

/// The ask cards, numeric asks first, then the signed requests this device
/// answers (kind 0 as the target, kind 2 as the owner).
fn card_rows(s: &State) -> Vec<AskRow> {
    let at = crate::AskPlace { here: &s.here, person: None };
    let mut out: Vec<AskRow> = s
        .rows
        .iter()
        .map(|r| {
            let at = crate::AskPlace { person: s.person(&r.ask.peer), ..at };
            let key = r.ask.id as i32;
            let mut row = crate::ask_row(r, s.picked.get(&key).copied(), s.in_flight.map(|k| k as u64), s.focus == Some(key), &at, s.now);
            row.locked = s.in_flight.is_some();
            row.busy = s.in_flight == Some(key);
            row
        })
        .collect();
    for r in s.signed.iter().filter(|r| r.req.card_here()) {
        out.push(signed_card(s, r));
    }
    if let Some(o) = s.preview.as_ref().and_then(|p| p.get("offer_live")) {
        out.push(offer_card(s, o));
    }
    out
}

/// The lengths a signed request offers: the card's exactly (length.rs), so
/// the window, the popover and the CLI offer the same; no end never.
fn signed_lengths(r: &wm::Signed) -> Vec<(String, String)> {
    crate::ask_lengths(r.wants.as_deref())
}

fn signed_card(s: &State, r: &SignedRow) -> AskRow {
    let mut row = crate::signed_ask_row(r, s.picked.get(&r.key).copied(), s.in_flight, s.focus == Some(r.key), &s.here, s.now);
    // A render shows the proof under way and a cancelled proof: the CLI
    // runs the proof, so a live window has no event to draw until the answer
    // comes back. (The unavailable proof is live: the row's `proofs` and
    // `proof_unavailable` say so.)
    let key = r.key.to_string();
    let at_key = |p: &str| s.preview_str(&format!("{p}/key")).is_some_and(|k| k == key);
    row.step = if at_key("/ask_step") { s.preview_str("/ask_step/step").unwrap_or_default().into() } else { SharedString::default() };
    if at_key("/proof_line") {
        row.owner_why = s.preview_str("/proof_line/line").unwrap_or_default().into();
    }
    row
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
        until: SharedString::default(),
        asker_note: SharedString::default(),
        warn: SharedString::default(),
        note: format!("{} · {} · saves to {drop}", g("names"), g("size")).into(),
        lockdown: SharedString::default(),
        accept_label: "Accept".into(),
        accept_spoken: format!("Accept {} from {}", g("count"), g("peer")).into(),
        decline_label: "Decline".into(),
        decline_spoken: format!("Decline {}'s request to send files", g("peer")).into(),
        change_spoken: SharedString::default(),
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
        done_dot: false,
        choosing_open: false,
        spoken: format!("{} wants to send you {}", g("peer"), g("count")).into(),
    }
}

/// Fold a fresh read of the signed requests into the rows, keeping each in
/// its place (the shared rule, model::merge_signed).
fn merge_signed(rows: &mut Vec<SignedRow>, fresh: &[wm::Signed], next_key: &mut i32, now: u64) -> bool {
    model::merge_signed(rows, fresh, next_key, 1, now)
}

fn render_asks(ui: &AppWindow, s: &State) {
    ui.set_grants_live(s.grants.is_some());
    ui.set_requests_failed(s.requests_failed);
    let waiting = s.rows.iter().filter(|r| r.done.is_none()).count() + s.signed.iter().filter(|r| r.done.is_none() && r.req.card_here()).count();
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
    let (mine, people) = s.shown_devices();
    sync(ui.get_mine(), mine.iter().map(|d| device_item(d, s.now)).collect(), |m| ui.set_mine(m));
    sync(ui.get_people(), people.iter().map(|d| device_item(d, s.now)).collect(), |m| ui.set_people(m));
    let version = wm::version(&s.status);
    ui.set_me(s.me.clone().into());
    ui.set_this_word(s.here.clone().into());
    ui.set_this_lower(crate::lower_first(&s.here).into());
    ui.set_me_line(if s.running { format!("tunlion {version} · running").replace("tunlion  ·", "tunlion ·") } else { "tunlion not running".into() }.into());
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
    // key it used says (`devices --json` membership, `keys --json`).
    let groups = view.map(wm::view_groups).filter(|g| !g.is_empty()).unwrap_or_else(|| {
        let g = if d.groups.is_empty() { s.fleet.groups_of(&d.name) } else { d.groups.clone() };
        g.join(", ")
    });
    ui.set_device(device_item(&d, s.now));
    ui.set_device_status(wm::status_line(&d, s.now).into());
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
    // The asker's own requests for this device (spec 4.7): every one until
    // it expires, except a withdrawn one, which goes back to the refused
    // state.
    let asking: Vec<(&SignedRow, i32)> = s
        .signed
        .iter()
        .filter(|r| r.req.mine && r.req.target == d.name && r.req.status != "withdrawn")
        .map(|r| (r, r.key))
        .collect();
    let await_rows: Vec<AwaitRow> = asking
        .iter()
        .map(|(r, key)| {
            let q = &r.req;
            let holder = wm::holder_word(q);
            let mut l = wm::asker_line(q, &holder, s.now);
            // The local outcome wins: a request answered or withdrawn here
            // no longer waits, even before the next read says so.
            if let Some(done) = &r.done {
                l.line = done.clone();
                l.waiting = false;
                l.ask_again = false;
            }
            // Ask again only where the CLI has a request path for the
            // original capability, and for the length it asked.
            l.ask_again = l.ask_again && wm::ask_again_args(q).is_some();
            let offline = if l.waiting && q.holder_online == Some(false) {
                ux::holder_offline(q.holder_device.as_deref().unwrap_or(&q.target))
            } else {
                String::new()
            };
            AwaitRow { key: *key, line: l.line.into(), offline: offline.into(), waiting: l.waiting, ask_again: l.ask_again }
        })
        .collect();
    ui.set_awaiting(list(await_rows));
    let (kind, why, cmd) = if off {
        (1, format!("{} is offline, so these wait until it is back.", d.name), String::new())
    } else if person {
        if can("transfer") { (0, String::new(), String::new()) } else { (1, format!("{} hasn't let {} send files.", d.name, crate::lower_first(&s.here)), String::new()) }
    } else if !asking.is_empty() {
        // The waiting or result line under the verbs says it all.
        (0, String::new(), String::new())
    } else if !can("shell") {
        (2, ux::cant_yet(ux::Verb::Shell { as_root: false }, &d.name), String::new())
    } else {
        (3, format!("Open a shell starts {terminal} with"), format!("tl shell {}", d.name))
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
                subj: d.name.clone().into(),
                obj: g["on"].as_str().unwrap_or("").into(),
                caps: model::cap_word(g["cap"].as_str().unwrap_or("")).into(),
                extra: "".into(),
                chip: wm::until_word(until, s.now).into(),
            });
        }
        lines.push(PlainRow { subj: d.name.clone().into(), obj: crate::lower_first(&s.here).into(), caps: "nothing".into(), extra: "".into(), chip: "".into() });
        lines.push(PlainRow { subj: s.here.clone().into(), obj: their_device.unwrap_or(d.name.clone()).into(), caps: "files".into(), extra: "".into(), chip: "".into() });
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
                Some("relay") => format!("{} is online through the relay: it works, but slower.", d.name),
                _ => format!("{} is reachable directly.", d.name),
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
    ui.set_menu_cmds(list(wm::device_commands(&d.name, person).into_iter().map(SharedString::from).collect()));
    // The request pinned on top, from Details: the card itself answers it
    // (the copy-paste command line is gone, owner decision 4).
    let pinned = s.pinned.and_then(|k| card_rows(s).into_iter().find(|a| a.id == k && a.peer.as_str() == d.name));
    ui.set_pinned(pinned.is_some());
    if let Some(a) = pinned {
        ui.set_pinned_ask(a);
    }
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
    sync(ui.get_device_choices(), s.devices.iter().map(|d| Choice { value: d.name.clone().into(), label: d.name.clone().into() }).collect(), |m| {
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
        devices: common::run_json(&["devices", "--json"], READ),
        requests: common::run_json(&["requests", "--json"], READ),
        status: common::run_json(&["status", "--json"], READ),
        settings: if w.settings { common::run_json(&["set", "--json"], READ).filter(Value::is_array) } else { None },
        // `owner list` fails where there is no owner store: no Fleet here.
        owner: fleet.then(|| common::run_json(&["owner", "list", "--json"], READ).filter(|v| v["ok"] != false)),
        pending: if fleet { common::run_json(&["pending", "list", "--json"], READ) } else { None },
        keys: if fleet { common::run_json(&["keys", "--json"], READ) } else { None },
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
    let first = s.report.is_none();
    let mut changed = false;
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
    match r.requests {
        Some(raw) => {
            let signed = wm::signed_requests(&raw);
            let now = s.now;
            let State { signed: rows, next_key, .. } = &mut *s;
            changed |= merge_signed(rows, &signed, next_key, now);
            if let Ok(rep) = serde_json::from_value::<RequestsReport>(raw) {
                changed |= model::merge(&mut s.rows, &rep.asks);
                s.report = Some(rep);
            }
            s.requests_failed = false;
        }
        None => s.requests_failed = true,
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
    // A read that moved a card holds presses briefly, so a click aimed at
    // the row that was there never answers the one that replaced it.
    if changed && !first {
        s.guard_until = Instant::now() + GUARD;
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
        let settings = settings || ui.get_sel() == "settings";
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
        }
        ui.set_menu_open(false);
        ui.set_details_open(false);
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
    c.say(3, format!("Renaming {old}…"));
    c.run(argv, move |c, r| match r {
        Some((0, _)) => {
            c.say(1, format!("Renamed {old} to {new}."));
            c.select(&new);
        }
        Some((_, said)) => c.say(2, format!("Not renamed: {}", wm::failure(&said))),
        None => c.say(2, format!("Couldn't confirm the rename; tunlion devices shows {old}'s name.")),
    });
}

/// What Accept or Decline on a card runs: an [`AnswerRequest`] the same
/// code plans after a fresh read (`common::answer::plan`), whether the ask
/// is the consent store's or a signed one.
pub type Planned = common::answer::AnswerRequest;

impl State {
    /// The answer to the card `key`, with the length picked on it: who
    /// asked, the length's label, and the request to plan. None: no such
    /// card waiting, or one this window does not answer (another device's,
    /// the asker's own accept, a malformed id).
    pub fn plan_answer(&self, key: i32, accept: bool) -> Option<(Planned, String, String)> {
        if let Some(r) = self.signed.iter().find(|r| r.key == key && r.done.is_none()) {
            let q = &r.req;
            // The same gate the card's button shows: a pending ask this
            // device may answer, whose id the CLI takes. The asker's own
            // request is a waiting line, not a card, but Withdraw answers it.
            if !q.pending() || !common::answer::request_id_ok(&q.request_id) {
                return None;
            }
            if q.mine {
                if accept {
                    return None;
                }
            } else if !q.card_here() {
                return None;
            }
            if !matches!(q.verb, ux::Verb::Shell { .. } | ux::Verb::Folders | ux::Verb::Files) {
                return None;
            }
            let lens = signed_lengths(q);
            let p = self.picked.get(&key).copied().unwrap_or_else(|| model::default_pick(q.wants.as_deref())).min(lens.len().saturating_sub(1));
            let req = common::answer::AnswerRequest {
                nonce: format!("window-{key}-{}", self.now),
                at: self.now,
                id: 0,
                peer: q.asker_device.clone(),
                capability: q.verb.capability().into(),
                wants: q.wants.clone(),
                accept,
                // "Today" stays "today": plan turns it into minutes at the
                // press, from the current clock.
                pick: lens[p].0.clone(),
                me: self.me.clone(),
                request: Some(q.request_id.clone()),
                as_root: matches!(q.verb, ux::Verb::Shell { as_root: true }),
                mine: q.mine,
            };
            return Some((req, q.asker_name.clone(), lens[p].1.clone()));
        }
        let r = self.rows.iter().find(|r| r.ask.id as i32 == key && r.done.is_none())?;
        let a = &r.ask;
        let lens = crate::ask_lengths(a.wants.as_deref());
        let p = self.picked.get(&key).copied().unwrap_or_else(|| model::default_pick(a.wants.as_deref())).min(lens.len().saturating_sub(1));
        let req = common::answer::AnswerRequest {
            nonce: format!("window-{key}-{}", self.now),
            at: self.now,
            id: a.id,
            peer: a.peer.clone(),
            capability: a.capability.clone(),
            wants: a.wants.clone(),
            accept,
            pick: lens[p].0.clone(),
            me: self.me.clone(),
            request: None,
            as_root: false,
            mine: false,
        };
        Some((req, a.peer.clone(), lens[p].1.clone()))
    }

    /// The argv Accept or Decline on card `key` would run now, against the
    /// requests as last read. For tests and the hands-on run; a press reads
    /// them again first.
    pub fn answer_argv(&self, key: i32, accept: bool) -> Option<Vec<String>> {
        let (req, _, _) = self.plan_answer(key, accept)?;
        common::answer::plan(&req, self.report.as_ref(), self.now, common::length::today_minutes(self.now)).ok()
    }
}

/// Accept or Decline the card with this key (see `State::plan_answer`).
fn answer(c: &Ctx, key: i32, accept: bool) {
    if c.st.borrow().in_flight.is_some() || Instant::now() < c.st.borrow().guard_until {
        return;
    }
    let Some((mut req, peer, label)) = c.st.borrow().plan_answer(key, accept) else { return };
    // The press, not the last poll: the freshness check and "today" both
    // start here.
    req.at = common::now_secs();
    c.st.borrow_mut().in_flight = Some(key);
    if let Some(ui) = c.ui.upgrade() {
        render_asks(&ui, &c.st.borrow());
    }
    c.say(3, if accept { format!("Accepting {}…", ux::shown(&peer)) } else { format!("Declining {}…", ux::shown(&peer)) });
    let generation = c.st.borrow_mut().begin();
    let c2 = c.clone();
    // A file offer (the consent store's own ask) grants that transfer, not a
    // length: its done line is the settled "Accepted" (spec 4.9).
    let offer = req.request.is_none() && req.capability == "transfer";
    crate::off_thread(
        move || {
            use common::answer::{Outcome, outcome, plan};
            let today = common::length::today_minutes(req.at);
            let r = match plan(&req, crate::read_requests().as_ref(), common::now_secs(), today) {
                Ok(args) => {
                    let a: Vec<&str> = args.iter().map(String::as_str).collect();
                    outcome(&req, common::run_cli_said(&a, Duration::from_secs(20)))
                }
                Err(r) => r,
            };
            let ok = matches!(r.outcome, Outcome::Applied | Outcome::Declined);
            (ok, r.text, read(Want { me: false, settings: false, fleet: false, grants: true, view: None }))
        },
        move |out| {
            let Some(ui) = c2.ui.upgrade() else { return };
            c2.st.borrow_mut().in_flight = None;
            let Some((ok, text, fresh)) = out else {
                c2.say(2, "Couldn't confirm the answer; check the Requests page.");
                render_asks(&ui, &c2.st.borrow());
                return;
            };
            if ok {
                let done = if !accept {
                    ux::Done::Declined.line()
                } else if offer {
                    "Accepted".to_string()
                } else {
                    ux::Done::Accepted { len: label.clone() }.line()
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
            if !text.is_empty() {
                c2.say(if ok && accept { 1 } else if ok { 3 } else { 2 }, text);
            }
            apply(&ui, &c2.st, generation, fresh);
        },
    );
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
        ui.on_accept_ask(move |key| answer(&c, key, true));
    }
    {
        let c = c.clone();
        ui.on_cancel_ask(move |key| {
            let Some(ui) = c.ui.upgrade() else { return };
            // A proof under way is a fixture state here (the CLI runs the
            // live proof); Cancel clears it and says nothing was signed.
            let model = c.st.borrow().asks.clone();
            for i in 0..model.row_count() {
                let Some(mut row) = model.row_data(i) else { continue };
                if row.id == key && row.step == "touch" {
                    row.step = SharedString::default();
                    row.owner_why = ux::proof_cancelled(wm::proof_word()).into();
                    model.set_row_data(i, row);
                    break;
                }
            }
            if let Some(p) = c.st.borrow_mut().preview.as_mut().and_then(Value::as_object_mut) {
                p.remove("ask_step");
                p.insert("proof_line".into(), serde_json::json!({"key": key.to_string(), "line": ux::proof_cancelled(wm::proof_word())}));
            }
            render(&ui, &c.st.borrow());
        });
    }
    {
        let c = c.clone();
        ui.on_decline_ask(move |key| answer(&c, key, false));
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
            c.run(vec!["mount".into(), name.clone()], move |c, r| match r {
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
            let Some(argv) = wm::ask_args(&name, Some("1h")) else {
                c.say(2, "That device's name cannot be asked for. Nothing was filed.");
                return;
            };
            let n2 = name.clone();
            // --request waits up to 2 minutes for the answer.
            c.run_for(argv, ASK, move |c, r| match r {
                Some((0, said)) => c.say(1, {
                    let l = wm::said_line(&said);
                    if l.is_empty() { ux::waiting_line(&n2) } else { l }
                }),
                Some((_, said)) => c.say(2, format!("Couldn't ask {}: {}", ux::shown(&n2), wm::said_line(&said))),
                None => c.say(2, format!("Couldn't confirm the request to {}; check the Requests page.", ux::shown(&n2))),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_ask_again(move |key| {
            // The original capability and asked length, from the row, never
            // a shell the request did not name.
            let argv = c.st.borrow().signed.iter().find(|r| r.key == key).and_then(|r| wm::ask_again_args(&r.req));
            let Some(argv) = argv else {
                c.say(2, "Ask again isn't available for this request.");
                return;
            };
            let n2 = argv.get(1).cloned().unwrap_or_default();
            c.run_for(argv, ASK, move |c, r| match r {
                Some((0, said)) => c.say(1, {
                    let l = wm::said_line(&said);
                    if l.is_empty() { ux::waiting_line(&n2) } else { l }
                }),
                Some((_, said)) => c.say(2, format!("Couldn't ask {}: {}", ux::shown(&n2), wm::said_line(&said))),
                None => c.say(2, format!("Couldn't confirm the request to {}; check the Requests page.", ux::shown(&n2))),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_withdraw(move |key| {
            if c.st.borrow().signed.iter().any(|r| r.key == key && r.req.mine) {
                answer(&c, key, false);
            }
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
                move || common::run_json(&["reach", &n, "--json", "--timeout", &REACH_SECS.to_string()], Duration::from_secs(REACH_SECS + 5)),
                move |v| {
                    let r = wm::reach_result(&name, v.flatten().as_ref(), REACH_SECS);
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
    ui.global::<crate::Words>().set_accept(ux::ACCEPT.into());
    ui.global::<crate::Words>().set_withdraw(ux::WITHDRAW.into());
    ui.global::<crate::Words>().set_ask_again(ux::ASK_AGAIN.into());
    ui.global::<crate::Words>().set_try_again(ux::TRY_AGAIN.into());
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
    ("B/choosing", false),
    ("B/files", true),
    ("B/other", false),
    ("B/override", false),
    ("B/touch", false),
    ("B/cancelledproof", false),
    ("B/unavailable", false),
    ("B/answered", false),
    ("B/ending", false),
    ("B/empty", false),
    ("B/loading", false),
    ("B/error", false),
    ("A/ask", true),
    ("A/askwait", false),
    ("A/askok", false),
    ("A/askno", false),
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
/// Fill `ui` from the fixture, as a live window would from the CLI, in the
/// mockup's `state` (`A/pop`). `preview` allows the states whose commands
/// have not landed. Times are the fixture's.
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
    let c = wire(ui, &st);
    ui.global::<crate::Motion>().set_still(true);
    ui.global::<crate::Words>().set_proof(wm::proof_word().into());
    ui.global::<crate::Words>().set_accept(ux::ACCEPT.into());
    ui.global::<crate::Words>().set_withdraw(ux::WITHDRAW.into());
    ui.global::<crate::Words>().set_ask_again(ux::ASK_AGAIN.into());
    ui.global::<crate::Words>().set_try_again(ux::TRY_AGAIN.into());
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
        "empty" | "loading" => {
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
            requests: (key != "error").then(|| requests.clone()),
            status: Some(status),
            settings: Some(v["settings"].clone()),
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
    // A signed request's key, by its id: the first is SIGNED_KEYS, in list
    // order.
    let ids: Vec<String> = v["requests"]["access_requests"].as_array().into_iter().flatten().filter_map(|r| r["request_id"].as_str().map(str::to_string)).collect();
    let key_of = |id: &str| ids.iter().position(|x| x == id).map(|i| SIGNED_KEYS + i as i32).unwrap_or(0);
    let _ = key_of("");
    match key {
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
            sel(&c, "jane", false);
            c.st.borrow_mut().pinned = Some(key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901"));
            c.st.borrow_mut().focus = Some(key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901"));
        }
        "settings" | "adv" => sel(&c, "settings", false),
        "fleet" => sel(&c, "fleet", false),
        "activity" => sel(&c, "activity", false),
        "notif" | "answered" => c.st.borrow_mut().focus = Some(key_of("7f3a9c1e04ab0000000000000000000000000000000000000000000000000000")),
        "person" | "choosing" => c.st.borrow_mut().focus = Some(key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901")),
        "override" => c.st.borrow_mut().focus = Some(key_of("e91c0f53a2b40000000000000000000000000000000000000000000000000000")),
        "files" => c.st.borrow_mut().focus = Some(9),
        "other" | "touch" | "cancelledproof" => c.st.borrow_mut().focus = Some(key_of("4c8d2e10f7a20000000000000000000000000000000000000000000000000000")),
        "unavailable" => c.st.borrow_mut().focus = Some(key_of("5d0e11c2aa770000000000000000000000000000000000000000000000000000")),
        // The asker's own requests, on the page of the device they are for.
        "ask" => sel(&c, "media-pc", true),
        "askwait" => sel(&c, "studio", true),
        "askok" => sel(&c, "nas", true),
        "askno" => sel(&c, "jane", false),
        "joined" | "ended" => sel(&c, "kim", false),
        "remote" | "rwait" | "rcode" => sel(&c, "dvps", true),
        "rename" => sel(&c, "studio", true),
        _ => {}
    }
    match key {
        "choosing" => {
            c.st.borrow_mut().picked.insert(key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901"), 2);
        }
        "touch" => {
            let k = key_of("4c8d2e10f7a20000000000000000000000000000000000000000000000000000");
            if let Some(p) = c.st.borrow_mut().preview.as_mut() {
                p["ask_step"] = serde_json::json!({"key": k.to_string(), "step": "touch"});
            }
        }
        "cancelledproof" => {
            let k = key_of("4c8d2e10f7a20000000000000000000000000000000000000000000000000000");
            if let Some(p) = c.st.borrow_mut().preview.as_mut() {
                p["proof_line"] = serde_json::json!({"key": k.to_string(), "line": ux::proof_cancelled(wm::proof_word())});
            }
        }
        "answered" => {
            let k = key_of("7f3a9c1e04ab0000000000000000000000000000000000000000000000000000");
            if let Some(r) = c.st.borrow_mut().signed.iter_mut().find(|r| r.key == k) {
                r.done = Some("Accepted for 1 hour".into());
            }
            c.st.borrow_mut().picked.insert(key_of("7f3a9c1e04ab0000000000000000000000000000000000000000000000000000"), 0);
        }
        _ => {}
    }
    render(ui, &st.borrow());
    if key == "choosing" {
        // The lengths under the focused card, the current one marked.
        let asks = st.borrow().asks.clone();
        if let Some(i) = (0..asks.row_count()).find(|i| asks.row_data(*i).is_some_and(|a| a.id == key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901")))
            && let Some(mut a) = asks.row_data(i)
        {
            a.choosing_open = true;
            asks.set_row_data(i, a);
        }
    }
    if key == "answered" {
        c.say(1, &ux::accepted_result("studio", ux::Verb::Folders, &crate::lower_first(&c.st.borrow().here), "15:35"));
    }
    if key == "loading" {
        ui.set_loading(true);
    }
    match key {
        // The card a state is about, brought fully into the 640 px page.
        "other" | "touch" | "cancelledproof" => ui.set_page_y(-360.0),
        "unavailable" => ui.set_page_y(-520.0),
        _ => {}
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
    match key {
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

    fn signed(id: &str, target: &str) -> wm::Signed {
        wm::Signed {
            request_id: id.into(),
            asker_name: "jane".into(),
            asker_device: "jane".into(),
            asker_kind: ux::Kind::Person,
            verb: ux::Verb::Shell { as_root: false },
            target: target.into(),
            target_is_here: true,
            target_headless: None,
            target_lockdown: false,
            wants: None,
            asked_at: 0,
            expires_at: 10_000,
            granted_until: None,
            answered_on: None,
            holds_until: None,
            note: String::new(),
            mine: false,
            route: ux::Route::TargetPerson,
            holder_device: Some("me".into()),
            holder_is_mine: true,
            holder_owner_name: None,
            holder_online: None,
            proofs: vec![],
            proof_unavailable: None,
            status: "pending".into(),
            accept: Some("1h".into()),
        }
    }

    #[test]
    fn signed_requests_keep_their_place_and_offer_the_card_lengths() {
        let mut rows = vec![];
        let mut k = SIGNED_KEYS;
        merge_signed(&mut rows, &[signed("aa", "me"), signed("bb", "me")], &mut k, 0);
        merge_signed(&mut rows, &[signed("bb", "me"), signed("cc", "me")], &mut k, 5);
        assert_eq!(rows.iter().map(|r| r.req.request_id.as_str()).collect::<Vec<_>>(), ["aa", "bb", "cc"]);
        assert_eq!(rows[0].done.as_deref(), Some(model::DONE_ELSEWHERE));
        assert_eq!(rows[2].key, SIGNED_KEYS + 2);
        // Every length length.rs offers, and no end: exactly the card's.
        assert_eq!(signed_lengths(&signed("x", "me")).iter().map(|(v, _)| v.clone()).collect::<Vec<_>>(), ["1h", "today", "7d", "30d"]);
        let asked = wm::Signed { wants: Some("3d".into()), ..signed("y", "me") };
        assert_eq!(signed_lengths(&asked)[0], ("3d".to_string(), "3 days".to_string()));
    }

    fn rid(id: &str) -> String {
        format!("{id:0>64}")
    }

    /// A kind 2 card is answered with the request's own id and the length
    /// picked; the asker's own request is withdrawn with deny, and the
    /// request fields plan compares are the card's own.
    #[test]
    fn a_signed_request_is_answered_with_its_id_and_a_card_length() {
        let mut s = State::new("me".into(), 10_000);
        let mut k = SIGNED_KEYS;
        let mut owner = signed(&rid("aa"), "build-server");
        owner.target_is_here = false;
        owner.proofs = vec!["owner_key_touchid".into()];
        owner.route = ux::Route::Primary;
        merge_signed(&mut s.signed, &[owner], &mut k, 0);
        let id = rid("aa");
        let a = s.plan_answer(SIGNED_KEYS, true).unwrap().0;
        assert_eq!(a.request.as_deref(), Some(id.as_str()));
        assert_eq!((a.peer.as_str(), a.capability.as_str(), a.pick.as_str()), ("jane", "shell", "1h"));
        assert!(!a.as_root && !a.mine);
        s.picked.insert(SIGNED_KEYS, 2);
        assert_eq!(s.plan_answer(SIGNED_KEYS, true).unwrap().0.pick, "7d");
        assert!(!s.plan_answer(SIGNED_KEYS, false).unwrap().0.accept);
        // The asker's own request: only Withdraw is offered, which is deny.
        let mut mine = signed(&rid("bb"), "build-server");
        mine.mine = true;
        mine.target_is_here = false;
        mine.proofs.clear();
        merge_signed(&mut s.signed, &[mine], &mut k, 0);
        let key = s.signed[1].key;
        assert!(s.plan_answer(key, true).is_none(), "the asker does not accept their own request");
        let w = s.plan_answer(key, false).unwrap().0;
        assert!(w.mine && !w.accept && w.request.is_some(), "Withdraw is the signed deny");
        // A malformed id is never a request the CLI is asked to answer.
        s.signed[1].req.request_id = "bb".into();
        assert!(s.plan_answer(key, false).is_none());
    }

    #[cfg(feature = "renders")]
    #[test]
    fn every_state_has_a_render_and_the_previews_say_so() {
        let v: Value = serde_json::from_str(FIXTURE).unwrap();
        assert!(v["preview"]["offer"]["waits_for"].is_string());
        assert!(STATES.iter().filter(|(_, p)| *p).count() < STATES.len() / 2, "most states are live");
    }
}
