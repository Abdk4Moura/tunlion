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

#[path = "access_ui.rs"]
mod access_ui;

use crate::bridge;
use crate::window_model as wm;
use crate::{AppWindow, AskRow, AwaitRow, Choice, DeviceItem, EndingRow, Fact, FleetRow, HereRow, HereRule, OpenRow, Override, PlainRow, ProofWay, ServiceLine, SettingRow, SideItem, WhoPart, model};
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
/// A change that may ask for owner proof (a rename, this device's name) waits
/// on a person: the phone, then Touch ID. The verb gets that long before it
/// is called unconfirmed.
const OWNER_PROOF: Duration = Duration::from_secs(150);
/// A fresh read that moved a card holds presses this long, so a click aimed
/// at the old row never answers the new one (the popover's rule).
const GUARD: Duration = Duration::from_millis(500);
/// Signed requests' card keys start here, above any consent-store id.
const SIGNED_KEYS: i32 = 1 << 24;

/// A signed request as a row: the request, and what became of it (shared
/// with the popover's rules, model::SignedRow).
type SignedRow = model::SignedRow;

/// A change tunlion made but whose answer the window could not read.
const UNREAD_ANSWER: &str = "tunlion made the change but its answer could not be read; `tunlion grants` shows what holds.";

/// Undo for an End now the CLI said it can bring back: `grants restore`
/// with the grants it named.
#[derive(Debug, Clone)]
struct Undo {
    /// Its key (hex): what `grants restore` takes.
    key: String,
    /// The grants `grants end` ended, as it named them.
    grants: Vec<String>,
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
    /// Ports found listening here that could be shared (`expose --list
    /// --json`), read only when the person asks (Find things to share): the
    /// look opens a connection to each listener.
    found: Vec<wm::Service>,
    /// Whether that look was made.
    found_looked: bool,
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
    /// A Mac: `owner add --passkey` makes a Touch ID key here (the renders
    /// draw a Mac on any OS).
    mac: bool,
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
    /// Reads are numbered when they start. Each part of a read (the name,
    /// the devices, the Fleet...) is applied unless a read that started
    /// after it already answered that part: a slow poll never undoes a
    /// change, and a read that ends after a newer one still gives what the
    /// newer one did not ask for (the first read's name and Fleet, when a
    /// focus read overtook it, left the window nameless for good).
    issued: u64,
    applied: Applied,
    /// The last devices read failed: (why, when the shown data was read).
    read_failed: Option<String>,
    read_at: u64,
    undo: Option<Undo>,
    /// `grants --json` (#1002): None where the CLI has no such command,
    /// and End now, Extend and Undo are then not available.
    grants: Option<Vec<common::grants::Grant>>,
    /// Why `grants` is None when it is for want of an answer (the read did
    /// not answer: why). None: the CLI has no `grants`, or they were read.
    grants_unread: Option<String>,
    /// A grant change is under way: a second press waits.
    grant_busy: bool,
    /// The states whose commands have not landed, for --preview renders.
    preview: Option<Value>,
    /// The home directory, shown as `~`.
    home: Option<String>,
    /// Make a code's `tunlion add`, while it runs.
    code: Option<CodeJob>,
    /// The code it showed, and when that code stops working (10 minutes
    /// after it showed): Let someone in's open list.
    code_shown: Option<(String, u64)>,
    /// What the open list reads: `devices --json` `data.invitations` and
    /// `join-keys --json`, as the CLI gave them.
    invitations: Value,
    keys: Option<Value>,
    /// An open code, invitation or key being ended.
    open_busy: bool,
    /// Rules and groups (`rules --json`, `groups --json`), the composer and
    /// a membership change waiting for Save.
    access: access_ui::AccessState,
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
    /// Held for the command's life; the person's answer to its question
    /// goes down it (`wm::answer_line`).
    stdin: Option<std::process::ChildStdin>,
}

impl CodeJob {
    /// Tell the command the person's answer to "is this one of your
    /// devices?". A command already gone hears nothing and signs nothing.
    fn answer(&mut self, yes: bool) {
        use std::io::Write;
        if let Some(i) = self.stdin.as_mut() {
            let _ = writeln!(i, "{}", wm::answer_line(yes)).and_then(|()| i.flush());
        }
    }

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
    /// The device that used the code asks to be one of yours.
    Confirm(wm::OwnConfirm),
    /// After the yes, the owner key is asked for on the phone: its number.
    PhoneNumber(u8),
    End { exit: Option<i32>, result: Option<Value>, cancelled: bool },
}

/// What an owner action that may ask the phone is for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProofFor {
    /// Lockdown off: another device of yours, or this one (None).
    Lock(Option<String>),
    /// A join key: its argv, and whether any number of devices may use it.
    Key { argv: Vec<String>, group: String, many: bool },
    /// Revoke a join key: its argv (`join-key revoke ID --json`) and id.
    KeyRevoke { argv: Vec<String>, key_id: String },
    /// Freeze or remove a lost device: the CLI's own verb and argv.
    /// `name` addresses the device (its key name, where the CLI gives one);
    /// `shown` is the name every line about it says, never a key fragment.
    Cut { action: &'static str, argv: Vec<String>, name: String, shown: String },
    /// A change on the Rules or Groups page (a rule saved, ended, extended or
    /// revoked, a group changed, a queued change confirmed): its steps, run
    /// in order, each one an owner action that reaches the person here.
    Access { steps: Vec<Vec<String>> },
}

impl ProofFor {
    fn place(&self) -> String {
        match self {
            ProofFor::Lock(d) => format!("lock:{}", d.as_deref().unwrap_or_default()),
            ProofFor::Key { .. } => "key".into(),
            ProofFor::KeyRevoke { .. } => "keyrevoke".into(),
            ProofFor::Cut { name, .. } => format!("cut:{name}"),
            ProofFor::Access { .. } => "access".into(),
        }
    }
}

/// An owner action running: the CLI (cancellable), what it is for, when it
/// started.
struct Proof {
    run: bridge::owner_ask::ProofRun,
    what: ProofFor,
}

impl State {
    /// The Fleet page belongs to the primary device only: when this device
    /// is not (or is no longer) the primary, its own page shows instead of
    /// an empty list.
    fn leave_fleet_page(&mut self) {
        if self.sel == "fleet" && !self.fleet.here {
            self.sel = "this".into();
        }
    }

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
            found: vec![],
            found_looked: false,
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
            mac: cfg!(target_os = "macos"),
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
            applied: Applied::default(),
            read_failed: None,
            read_at: now,
            undo: None,
            grants: None,
            grants_unread: None,
            grant_busy: false,
            preview: None,
            home: home(),
            code: None,
            code_shown: None,
            invitations: Value::Null,
            keys: None,
            open_busy: false,
            access: Default::default(),
            guard_until: Instant::now(),
        }
    }

    /// The number of a read about to start.
    fn begin(&mut self) -> u64 {
        self.issued += 1;
        self.issued
    }

    /// Whether `part` of the read numbered `generation` may be applied:
    /// not when a read that started after it already answered that part.
    /// Yes marks the part answered by this read.
    fn fresh(&mut self, part: Part, generation: u64) -> bool {
        let newest = self.applied.of(part);
        if generation < *newest {
            return false;
        }
        *newest = generation;
        true
    }

    /// No read that started after `generation` answered `part` (a failed
    /// part says so only then). Marks nothing.
    fn newest(&mut self, part: Part, generation: u64) -> bool {
        generation >= *self.applied.of(part)
    }

    fn device(&self, name: &str) -> Option<&wm::Device> {
        self.devices.iter().find(|d| d.name == name)
    }

    fn is_device(&self) -> bool {
        !matches!(self.sel.as_str(), "letin" | "requests" | "rules" | "groups" | "activity" | "this" | "fleet" | "settings") && !self.is_group()
    }

    /// The device or group on show is gone from the list (removed or revoked
    /// elsewhere): go to this device's page, not a blank one.
    fn leave_gone_page(&mut self) {
        let gone = if self.is_group() {
            !wm::key_groups(&self.devices).iter().any(|g| g.key == self.sel)
        } else {
            self.is_device() && !self.devices.iter().any(|d| d.name == self.sel)
        };
        if gone {
            self.sel = "this".into();
            self.pinned = None;
        }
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
        let mut o: Vec<String> = ["letin", "requests", "rules", "groups", "activity", "this"].map(String::from).to_vec();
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
    // One row builder (`window_model::side_row`); this only converts types.
    let r = wm::side_row(d, now);
    DeviceItem {
        key: r.key.into(),
        name: r.name.into(),
        online: r.online,
        person: r.kind == 1,
        kind: r.kind,
        warn: r.warn,
        spoken: r.spoken.into(),
        line: r.line.into(),
        right: r.right.into(),
        chip: r.chip.into(),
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
    for (t, rows) in &sb.others {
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
    ui.set_grants_missing(s.grants_unread.as_deref().unwrap_or(GRANTS_MISSING).into());
    ui.set_grants_missing_device(s.grants_unread.as_deref().unwrap_or(GRANTS_MISSING_DEVICE).into());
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
                    // The CLI's decision (`requests --json` `extends_to`), and
                    // only for a row it names by key.
                    extend: e.extends_to.is_some() && e.key.is_some(),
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
    let mut sub = vec![os_word().to_string()];
    if s.fleet.here {
        sub.push("primary device".into());
    }
    // The headline is the CLI's own count (the owner's own devices), read
    // from the report: the window counts nothing.
    if let Some(d) = s.report.as_ref().map(|r| &r.devices).filter(|d| d.total > 0) {
        sub.push(match d.online {
            Some(on) => format!("{} devices, {on} online", d.total),
            None => format!("{} devices", d.total),
        });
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

fn service_line(sv: &wm::Service) -> ServiceLine {
    ServiceLine { name: sv.name.clone().into(), said: sv.said.clone().into(), port: i32::from(sv.port), mine: sv.mine, usable: sv.usable }
}

fn render_this(ui: &AppWindow, s: &State) {
    let mine: Vec<ServiceLine> = wm::services(&s.status).iter().filter(|x| x.mine).map(service_line).collect();
    ui.set_here_services(list(mine));
    ui.set_here_found(list(s.found.iter().map(service_line).collect()));
    ui.set_found_looked(s.found_looked);
    let own = s.view.as_ref().filter(|(n, _)| *n == s.me).map(|(_, v)| v);
    let lines = wm::here_lines(&s.devices, &s.here, own, s.now);
    // Each line opens to its devices by name and the rules behind it.
    let sources = |cap: &str| wm::here_sources(&s.devices, s.access.rules.as_deref(), &s.me, cap);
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
                    holders: format!("Who: {}", sources(&l.cap).0.join(", ")).into(),
                    rules: list(sources(&l.cap).1.into_iter().map(|(key, text)| HereRule { key: key.into(), text: text.into() }).collect()),
                    rules_read: s.access.rules.is_some(),
                }
            })
            .collect(),
    ));
    ui.set_allowed_live(false);
    let (exit, exit_line) = wm::exit_in_use(s.status.pointer("/l3/exits")).unwrap_or_default();
    ui.set_here_exit(exit.into());
    ui.set_here_exit_line(exit_line.into());
    sync(ui.get_here_recent(), wm::recent(&s.status, &s.here, None, 3).iter().map(fact).collect(), |m| ui.set_here_recent(m));
    sync(ui.get_activity(), wm::recent(&s.status, &s.here, None, 20).iter().map(fact).collect(), |m| ui.set_activity(m));
}

fn render_device(ui: &AppWindow, s: &State) {
    let Some(d) = s.device(&s.sel).cloned() else { return };
    let person = !wm::is_mine(&d);
    // Forget, where the CLI offers it (`canForget`), and what it does.
    ui.set_device_can_forget(d.can_forget);
    ui.set_forget_line(wm::forget_confirm_line(&d.shown()).into());
    let off = d.online != Some(true);
    let view = s.view.as_ref().filter(|(n, _)| *n == d.name).map(|(_, v)| v);
    let theirs = view.and_then(|v| wm::their_caps(v, &s.me));
    // Its groups: `groups --json` (the groups whose members list it), the
    // one membership tunlion computes; where the CLI has no `groups` yet, its
    // own view (#964), else `devices --json` membership. Never the join keys
    // it used: a device can leave a group its key named.
    let groups = match s.access.groups.as_deref() {
        Some(all) => tunlion_desktop_common::access::groups_of(all, &access_ui::rules_name(s, &d.name)).join(", "),
        None => view.map(wm::view_groups).filter(|g| !g.is_empty()).unwrap_or_else(|| d.groups.join(", ")),
    };
    ui.set_device(device_item(&d, s.now));
    ui.set_device_status(wm::status_line(&d, s.now).into());
    let rtt = s.rtt.get(&d.name).copied();
    sync(ui.get_device_glance(), wm::glance(&d, rtt, s.now).iter().map(fact).collect(), |m| ui.set_device_glance(m));
    sync(ui.get_device_addrs(), wm::addresses(&d).iter().map(fact).collect(), |m| ui.set_device_addrs(m));
    ui.set_device_services(list(wm::services_on(&wm::services(&s.status), &d.key).iter().map(service_line).collect()));
    ui.set_device_lock(d.lockdown == Some(true));
    ui.set_lock_busy(s.lock_busy.as_ref().is_some_and(|x| x.as_deref() == Some(d.name.as_str())));
    ui.set_cut_busy(s.proof.as_ref().is_some_and(|p| matches!(&p.what, ProofFor::Cut { name, .. } if name == &d.name)));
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
        (1, format!("{} is offline, so these wait until it is back.", d.shown()), String::new())
    } else if person {
        if can("transfer") { (0, String::new(), String::new()) } else { (1, format!("{} hasn't let {} send files.", d.shown(), crate::lower_first(&s.here)), String::new()) }
    } else if !asking.is_empty() {
        // The waiting or result line under the verbs says it all.
        (0, String::new(), String::new())
    } else if !can("shell") {
        (2, ux::cant_yet(ux::Verb::Shell { as_root: false }, &d.shown()), String::new())
    } else {
        // A name with hidden characters is never printed as a command.
        (3, format!("Open a shell starts {terminal} with"), if d.mark.is_some() { String::new() } else { format!("tunlion shell {}", d.command_name()) })
    };
    ui.set_why_kind(kind);
    ui.set_why(why.into());
    ui.set_why_cmd(cmd.into());
    // The plain lines, and a person's access with End now and Extend.
    let mut lines: Vec<PlainRow> = vec![];
    let mut grant_line = -1;
    let extendable;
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
        extendable = true;
    } else {
        let p = wm::plain_lines(&d, &s.here, theirs.as_deref(), s.now);
        // End now and Extend are offered where the CLI said this device's
        // access here is its own to end (`grants --json` `access`, the one
        // decision); before grants are read, the line shows them waiting.
        let own = s.grants.as_deref().map(|all| common::grants::of_device(all, &d.key));
        extendable = own.as_ref().is_some_and(|g| g.iter().any(|g| g.access.as_ref().is_some_and(|a| a.extends_to.is_some())));
        if person && !d.caps.is_empty() && own.as_ref().map_or(wm::first_end(&d).is_some(), |g| !g.is_empty()) {
            grant_line = 0;
        }
        lines.extend(p.iter().map(plain_row));
        // "ended" is the CLI's: its rows of this device's own grants here
        // (by key), never a memory of the window's own.
        if d.caps.is_empty()
            && let Some(when) = s.grants.as_deref().and_then(|all| common::grants::ended(all, &d.key))
            && let Some(l) = lines.first_mut()
        {
            l.extra = when.map_or_else(|| "ended".to_string(), |t| format!("ended {}", wm::local(t, "%H:%M"))).into();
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
    ui.set_grant_extend(extendable || s.grants.is_none());
    ui.set_grants_live(s.grants.is_some());
    ui.set_grant_busy(s.grant_busy);
    let paused = view.is_some_and(|v| v["outsiders_paused"].as_bool() == Some(true));
    // Offline: when it was last seen, why if a failure is known, and one
    // step to take.
    let offline = off.then(|| wm::offline_facts(&d, &s.here, person, s.now));
    ui.set_offline_why(offline.as_ref().map(|f| f.why.clone()).unwrap_or_default().into());
    ui.set_offline_known(offline.as_ref().is_some_and(|f| f.known));
    ui.set_offline_next(offline.as_ref().map(|f| f.next.clone()).unwrap_or_default().into());
    ui.set_reach(
        if let Some(f) = &offline {
            f.seen.clone()
        } else if person && !off {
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
    sync(ui.get_device_facts(), wm::facts(&d, s.now).iter().map(fact).collect(), |m| ui.set_device_facts(m));
    // No command to copy for a name with hidden characters.
    let cmds = if d.mark.is_some() { vec![] } else { wm::device_commands(d.command_name(), person) };
    ui.set_menu_cmds(list(cmds.into_iter().map(SharedString::from).collect()));
    // The request pinned on top, from Details: the card itself answers it
    // (the copy-paste command line is gone, owner decision 4).
    let pinned = s.pinned.and_then(|k| card_rows(s).into_iter().find(|a| a.id == k && a.peer.as_str() == d.name));
    ui.set_pinned(pinned.is_some());
    if let Some(a) = pinned {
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
    ui.set_set_telemetry(v("telemetry").is_some_and(|x| x.value == "on"));
    ui.set_stun_list(list(v("stun").map(|x| wm::stun_items(&x.value)).unwrap_or_default().into_iter().map(slint::SharedString::from).collect()));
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
    // The exit node: the routers this device holds an exit route through
    // (`l3.exits` of `status --json`), and the setting's value.
    let exit = v(wm::EXIT_NODE);
    let exits = s.status.pointer("/l3/exits");
    ui.set_exit_live(exit.is_some() || exits.is_some());
    let pick = wm::exit_pick(exits, exit.map(|x| x.value.as_str()));
    ui.set_exit_choices(list(pick.choices.iter().map(|(v, l)| Choice { value: v.into(), label: l.into() }).collect()));
    ui.set_set_exit(pick.picked as i32);
    ui.set_exit_sub(pick.sub.into());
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
    access_ui::render(ui, s);
    render_open(ui, s);
}

/// Let someone in's open list: this window's code, the invitations and the
/// join keys still open, each with what ends it (wm::open_items).
fn render_open(ui: &AppWindow, s: &State) {
    let devices = serde_json::json!({"data": {"invitations": s.invitations}});
    let code = s.code_shown.as_ref().map(|(c, t)| (c.as_str(), *t));
    let items = wm::open_items(code, Some(&devices), s.keys.as_ref(), s.now.max(common::now_secs()));
    ui.set_open_items(list(items.into_iter().map(|o| OpenRow { key: o.key.into(), what: o.what.into(), sub: o.sub.into(), action: o.action.into() }).collect()));
    ui.set_open_busy(s.open_busy);
}

/// End one open code, invitation or key: Cancel the code this window shows,
/// withdraw an invitation (`add --withdraw ID --yes --json`), or revoke a
/// join key (`join-key revoke ID --json`, the owner's proof asked by the
/// CLI or the phone, as making it was).
fn open_act(c: &Ctx, key: &str) {
    if c.st.borrow().open_busy {
        return;
    }
    if key == "code" {
        if let Some(j) = c.st.borrow().code.as_ref() {
            j.stop();
        }
        return;
    }
    if let Some(id) = key.strip_prefix("inv:") {
        let Some(argv) = wm::withdraw_args(id) else { return };
        c.st.borrow_mut().open_busy = true;
        c.run(argv, move |c, r| {
            c.st.borrow_mut().open_busy = false;
            match r {
                common::DaemonReply::Answered(_) => {
                    c.say(1, "Invitation withdrawn: nobody can use it now.");
                    c.load(false, false, false);
                }
                common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Not withdrawn: {}", wm::failure(&said))),
                common::DaemonReply::NoAnswer(_) => c.say(2, "Couldn't confirm the withdrawal; tunlion devices lists what is still open."),
            }
        });
        return;
    }
    if let Some(id) = key.strip_prefix("key:") {
        let Some(argv) = wm::revoke_key_args(id) else { return };
        if c.st.borrow().proof.is_some() {
            return;
        }
        c.st.borrow_mut().open_busy = true;
        start_proof(c, ProofFor::KeyRevoke { argv, key_id: id.to_string() }, false);
        if c.st.borrow().proof.is_none() {
            c.st.borrow_mut().open_busy = false;
        }
    }
}

/// Where the grant buttons would be, when the CLI has no `grants`: the
/// requests page's Ending soon, and a device's page.
const GRANTS_MISSING: &str = "Extending access from the window arrives with access grants on this device.";
const GRANTS_MISSING_DEVICE: &str = "Ending and extending access from the window arrive with access grants on this device.";

/// How a read of one verb ended: its answer, its refusal, or no answer.
type Got = common::DaemonReply<Value>;

/// The parts of a read, each applied on its own ([`State::fresh`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Me,
    Devices,
    Requests,
    Status,
    Settings,
    Fleet,
    View,
    Grants,
    Access,
}

/// Per part, the number of the newest read that answered it.
#[derive(Debug, Default)]
struct Applied {
    me: u64,
    devices: u64,
    requests: u64,
    status: u64,
    settings: u64,
    fleet: u64,
    view: u64,
    grants: u64,
    access: u64,
}

impl Applied {
    fn of(&mut self, part: Part) -> &mut u64 {
        match part {
            Part::Me => &mut self.me,
            Part::Devices => &mut self.devices,
            Part::Requests => &mut self.requests,
            Part::Status => &mut self.status,
            Part::Settings => &mut self.settings,
            Part::Fleet => &mut self.fleet,
            Part::View => &mut self.view,
            Part::Grants => &mut self.grants,
            Part::Access => &mut self.access,
        }
    }
}

/// One read of what the window shows. The outer `Option`: the verb was
/// not asked this time.
struct Read {
    me: Option<String>,
    devices: Got,
    requests: Got,
    status: Got,
    settings: Option<Got>,
    owner: Option<Got>,
    pending: Option<Got>,
    keys: Option<Got>,
    /// `grants --json` (#1002), when asked.
    grants: Option<Got>,
    view: Option<(String, Got)>,
    /// `rules --json`, `groups --json` and `pending list --json`, when asked.
    access: Option<access_ui::Reads>,
}

struct Want {
    me: bool,
    settings: bool,
    fleet: bool,
    grants: bool,
    view: Option<String>,
    access: bool,
}

fn read(w: Want) -> Read {
    // Each read is its own `tunlion` process. They run at once: the window
    // has its data after the slowest one, not after their sum (on a Mac each
    // process start is a large part of a read, and the first read is nine).
    std::thread::scope(|sc| {
        let run = |argv: &'static [&'static str]| sc.spawn(move || common::run_json(argv, READ));
        let me = w.me.then(|| sc.spawn(crate::read_me));
        let devices = run(&bridge::devices::ARGV);
        let requests = run(&["requests", "--json"]);
        // `status --json` says a daemon that is down with `ok: false` and
        // its fields: the document is the answer.
        let status = sc.spawn(|| common::run_json_document(&["status", "--json"], READ));
        let settings = w.settings.then(|| run(&["set", "--json"]));
        // `owner list` fails where there is no owner store: no Fleet here.
        let owner = w.fleet.then(|| run(&["owner", "list", "--json"]));
        let pending = w.fleet.then(|| run(&["pending", "list", "--json"]));
        let keys = w.fleet.then(|| run(&["join-keys", "--json"]));
        let grants = w.grants.then(|| run(&["grants", "--json"]));
        // #964's view of one device; where the CLI has none, nothing.
        let view = w.view.map(|n| {
            let a = n.clone();
            (n, sc.spawn(move || common::run_json(&["devices", &a, "--json"], READ)))
        });
        let access = w.access.then(|| sc.spawn(access_ui::read));
        // A read whose thread died is a read with no answer.
        let got = |h: std::thread::ScopedJoinHandle<'_, Got>| h.join().unwrap_or(common::DaemonReply::NoAnswer(common::NoAnswer::Mismatch));
        Read {
            me: me.and_then(|h| h.join().ok().flatten()),
            devices: got(devices),
            requests: got(requests),
            status: got(status),
            settings: settings.map(got),
            owner: owner.map(got),
            pending: pending.map(got),
            keys: keys.map(got),
            grants: grants.map(got),
            view: view.map(|(n, h)| (n, got(h))),
            access: access.and_then(|h| h.join().ok()),
        }
    })
}

fn apply(ui: &AppWindow, st: &Rc<RefCell<State>>, generation: u64, r: Read) {
    let mut s = st.borrow_mut();
    let first = s.report.is_none();
    let mut changed = false;
    s.now = common::now_secs();
    if let Some(me) = r.me.filter(|_| s.fresh(Part::Me, generation)) {
        s.me = me;
    }
    match r.devices {
        // A failed read says so only when no newer read answered; an
        // answer only when no newer read already gave one.
        common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_) if !s.newest(Part::Devices, generation) => {}
        common::DaemonReply::Answered(_) if !s.fresh(Part::Devices, generation) => {}
        common::DaemonReply::Answered(v) => {
            s.devices = wm::devices(&v);
            s.invitations = v.pointer("/data/invitations").cloned().unwrap_or(Value::Null);
            s.read_failed = None;
            s.read_at = s.now;
            s.leave_gone_page();
        }
        common::DaemonReply::Refused(why) => s.read_failed = Some(format!("{}.", why.trim_end_matches('.'))),
        common::DaemonReply::NoAnswer(common::NoAnswer::TimedOut) => s.read_failed = Some(format!("tunlion did not answer in {} s.", READ.as_secs())),
        common::DaemonReply::NoAnswer(n) => s.read_failed = Some(format!("{n}.")),
    }
    // A status that did not answer keeps the last one read; `read_failed`
    // (from the devices read) says tunlion is not answering.
    match r.status {
        common::DaemonReply::Answered(v) if s.fresh(Part::Status, generation) => {
            s.running = wm::running(&v);
            s.status = v;
        }
        common::DaemonReply::Answered(_) | common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_) => {}
    }
    match r.requests {
        common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_) if !s.newest(Part::Requests, generation) => {}
        common::DaemonReply::Answered(_) if !s.fresh(Part::Requests, generation) => {}
        common::DaemonReply::Answered(raw) => {
            s.asks_mine = bridge::owner_ask::rows(&raw);
            s.phone_ok = bridge::owner_ask::phone_offered(&raw);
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
        common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_) => s.requests_failed = true,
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
    // Settings that did not answer keep the ones shown.
    if let Some(common::DaemonReply::Answered(v)) = r.settings.as_ref().map(Got::as_ref)
        && v.is_array()
        && s.fresh(Part::Settings, generation)
    {
        s.settings = wm::settings(v);
    }

    // The Fleet reads. `owner list` refuses where there is no owner store:
    // that refusal is "no Fleet here". One that did not answer changes
    // nothing shown.
    let answered = |g: &Option<Got>| match g {
        Some(common::DaemonReply::Answered(v)) => Some(v.clone()),
        Some(common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_)) | None => None,
    };
    let owner = match &r.owner {
        Some(common::DaemonReply::Answered(v)) if v["ok"] != false => Some(Some(v.clone())),
        Some(common::DaemonReply::Answered(_) | common::DaemonReply::Refused(_)) => Some(None),
        Some(common::DaemonReply::NoAnswer(_)) | None => None,
    };
    if let Some(owner) = owner.filter(|_| s.fresh(Part::Fleet, generation)) {
        s.keys = answered(&r.keys);
        let here = s.here.clone();
        s.fleet = wm::fleet(owner.as_ref(), answered(&r.pending).as_ref(), answered(&r.keys).as_ref(), &here);
        s.leave_fleet_page();
    }
    // #964's view of one device: where the CLI has none (it refused, or
    // its answer has no lines), none is shown; no answer keeps the last.
    match r.view {
        Some((_, common::DaemonReply::NoAnswer(_))) | None => {}
        Some(_) if !s.fresh(Part::View, generation) => {}
        Some((n, common::DaemonReply::Answered(v))) if v.get("lines").is_some() => s.view = Some((n, v)),
        Some((_, common::DaemonReply::Answered(_) | common::DaemonReply::Refused(_))) => s.view = None,
    }
    // The grants: a CLI with no `grants` refuses (or answers no list);
    // one that did not answer says so where the buttons would be, unless a
    // newer read answered.
    match r.grants {
        None => {}
        Some(common::DaemonReply::NoAnswer(n)) => {
            if s.newest(Part::Grants, generation) {
                s.grants = None;
                s.grants_unread = Some(format!("This device's grants couldn't be read: {n}."));
            }
        }
        Some(_) if !s.fresh(Part::Grants, generation) => {}
        Some(common::DaemonReply::Answered(v)) => {
            s.grants = common::grants::parse(&v);
            s.grants_unread = None;
        }
        Some(common::DaemonReply::Refused(_)) => {
            s.grants = None;
            s.grants_unread = None;
        }
    }
    if let Some(reads) = r.access.filter(|_| s.fresh(Part::Access, generation)) {
        access_ui::apply(&mut s, reads);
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
        let (generation, view, grants, access) = {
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
            let access = s.is_device() || matches!(s.sel.as_str(), "rules" | "groups" | "this");
            (s.begin(), view, grants, access)
        };
        // This Mac shows its own lockdown, from `set --json`.
        let settings = settings || ui.get_sel() == "settings" || ui.get_sel() == "this";
        let fleet = fleet || ui.get_sel() == "fleet";
        let c = self.clone();
        crate::off_thread(
            move || read(Want { me, settings, fleet, grants, view, access }),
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
            ui.set_status_text(tunlion_desktop_common::plain_keys(&text.into()).into());
        }
    }

    fn toast(&self, text: impl Into<String>, action: &str, ok: bool) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_toast(tunlion_desktop_common::plain_keys(&text.into()).into());
            ui.set_toast_action(action.into());
            ui.set_toast_ok(ok);
            ui.set_toast_count("".into());
        }
    }

    /// Run one CLI verb off the UI thread, then say what it said and read
    /// again.
    fn run(&self, argv: Vec<String>, done: impl Fn(&Ctx, common::Ran) + 'static) {
        self.run_for(argv, Duration::from_secs(20), done)
    }

    /// `run`, waiting at most `limit` for the verb.
    fn run_for(&self, argv: Vec<String>, limit: Duration, done: impl Fn(&Ctx, common::Ran) + 'static) {
        let generation = self.st.borrow_mut().begin();
        let c = self.clone();
        crate::off_thread(
            move || {
                let a: Vec<&str> = argv.iter().map(String::as_str).collect();
                let r = common::run_cli_said(&a, limit);
                // `me` too: a change can be this device's name, and the
                // window shows the name the CLI answers after it.
                (r, read(Want { me: true, settings: true, fleet: false, grants: false, view: None, access: false }))
            },
            move |out| {
                let Some(ui) = c.ui.upgrade() else { return };
                match out {
                    Some((r, fresh)) => {
                        done(&c, r);
                        apply(&ui, &c.st, generation, fresh);
                    }
                    // The worker died before it could say how the run ended.
                    None => done(&c, common::DaemonReply::NoAnswer(common::NoAnswer::Mismatch)),
                }
            },
        );
    }

    /// Run one CLI access action (`grants end|extend|restore`), off the UI
    /// thread; then read again (with the grants) and report what the CLI
    /// said. One at a time: a second press while one runs does nothing.
    fn access_action(&self, argv: Vec<String>, done: impl Fn(&Ctx, common::grants::Outcome, Option<common::grants::Done>) + 'static) {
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
                let a: Vec<&str> = argv.iter().map(String::as_str).collect();
                let ran = common::run_cli_said(&a, Duration::from_secs(20));
                let outcome = common::grants::outcome(&ran);
                let answer = match (&outcome, &ran) {
                    (common::grants::Outcome::Signed, common::DaemonReply::Answered(said)) => common::grants::done(said),
                    _ => None,
                };
                (outcome, answer, read(Want { me: false, settings: false, fleet: false, grants: true, view: None, access: false }))
            },
            move |out| {
                c.st.borrow_mut().grant_busy = false;
                let Some(ui) = c.ui.upgrade() else { return };
                ui.set_grant_busy(false);
                match out {
                    Some((r, answer, fresh)) => {
                        apply(&ui, &c.st, generation, fresh);
                        done(&c, r, answer);
                        render(&ui, &c.st.borrow());
                    }
                    None => c.say(2, "The change stopped unexpectedly; `tunlion grants` shows what holds."),
                }
            },
        );
    }

    fn select(&self, sel: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.st.borrow().sel != sel {
            access_ui::left_page(self);
            // A join key is shown once: leaving the page ends its showing.
            if self.st.borrow().sel == "letin" && ui.get_sheet() == "keyshow" {
                ui.set_sheet("key".into());
            }
        }
        // Let someone in always shows a path: the first, unless one is open.
        if sel == "letin" && !letin_state(&ui.get_sheet()) {
            ui.set_make_kind(0);
            ui.set_make_name("".into());
            ui.set_sheet("make".into());
        }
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
        ui.set_forget_confirm(false);
        ui.set_grant_step(0);
        ui.set_grant_done("".into());
        ui.set_send(0);
        render(&ui, &self.st.borrow());
        // A device page reads its own view; Settings and Fleet theirs.
        let s = self.st.borrow();
        let need = s.is_device() || matches!(sel, "settings" | "fleet" | "rules" | "groups" | "this");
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

/// The page states of Let someone in, by path: its form first.
const PATH_FORMS: [&str; 4] = ["make", "key", "sheet", "asks"];

/// Is `sheet` one of Let someone in's page states (not a sheet over the
/// window)?
fn letin_state(sheet: &str) -> bool {
    matches!(sheet, "make" | "making" | "mcode" | "mconfirm" | "msign" | "mdone" | "key" | "keymaking" | "keyshow" | "sheet" | "asks")
}

/// Open Let someone in on `path` (0 my own new device, 1 a join key, 2
/// another person, 3 asks later), or where it was (None). A code or a key
/// being made keeps its place: it is not left by picking another path.
fn open_letin(c: &Ctx, path: Option<i32>) {
    let Some(ui) = c.ui.upgrade() else { return };
    let busy = c.st.borrow().code.is_some() || matches!(c.st.borrow().proof.as_ref().map(|p| &p.what), Some(ProofFor::Key { .. }));
    let fleet = c.st.borrow().fleet.here;
    let form = match path {
        _ if busy => None,
        // A join key only where the owner key is (the path is not shown).
        Some(1) if !fleet => None,
        Some(p) => usize::try_from(p).ok().and_then(|p| PATH_FORMS.get(p)).copied(),
        None => None,
    };
    if let Some(f) = form {
        if f == "make" {
            ui.set_make_kind(0);
            ui.set_make_name("".into());
        }
        if f == "sheet" {
            ui.set_make_kind(1);
        }
        ui.set_menu_open(false);
        ui.set_sheet(f.into());
    }
    if c.st.borrow().sel != "letin" {
        c.select("letin");
    }
}

/// Make a code: run `tunlion add --via code --json` and show the code from
/// its first line; then wait for its result. The CLI mints the words.
fn make_code(c: &Ctx, kind: i32, name: String) {
    let Some(ui) = c.ui.upgrade() else { return };
    // My own new device only: a person's code is Another person's plan
    // (invite_code), with its access and length; there is no second way.
    if kind != 0 {
        return;
    }
    // The argv of the plan whose sentence the page shows; with none, that
    // sentence says why (a name that is not plain, or the CLI's refusal).
    let plan = wm::own_plan(&name, c.st.borrow().fleet.own_refused.as_deref());
    let Some(argv) = plan.argv else {
        if c.st.borrow().code.is_none() {
            ui.set_make_tone(2);
            ui.set_make_line(plan.line.into());
            ui.set_sheet("mdone".into());
        }
        return;
    };
    ui.set_make_gets("".into());
    run_code(c, argv, name);
}

/// Another person > Show code: the code, made for a person with the access
/// and length picked (the plan whose sentence the page shows); the page
/// then says what they get.
fn invite_code(c: &Ctx, mask: i32, len: i32) {
    let Some(ui) = c.ui.upgrade() else { return };
    let here = c.st.borrow().here.clone();
    let Some(argv) = wm::invite_plan(mask, len, &here).argv else { return };
    ui.set_make_kind(1);
    ui.set_make_name("".into());
    ui.set_make_gets(wm::invite_gets(mask, len, &here).into());
    run_code(c, argv, String::new());
}

/// Another person's boxes as one mask: 1 files, 2 folders, 4 shell.
fn invite_mask(ui: &AppWindow) -> i32 {
    i32::from(ui.get_invite_files()) | i32::from(ui.get_invite_folders()) << 1 | i32::from(ui.get_invite_shell()) << 2
}

/// Run a code's `tunlion add ... --via code --json` (`argv`) for `name`.
fn run_code(c: &Ctx, argv: Vec<String>, name: String) {
    let Some(ui) = c.ui.upgrade() else { return };
    if c.st.borrow().code.is_some() {
        return;
    }
    let done = |tone: i32, line: String| {
        ui.set_make_tone(tone);
        ui.set_make_line(line.into());
        ui.set_sheet("mdone".into());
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
    let mut stdin = child.stdin.take();
    // A person is here: the command may ask them (its `confirm` event).
    if let Some(i) = stdin.as_mut() {
        use std::io::Write;
        let _ = writeln!(i, "{}", wm::PERSON_HERE).and_then(|()| i.flush());
    }
    let job = CodeJob { child: std::sync::Arc::new(std::sync::Mutex::new(Some(child))), cancelled: Default::default(), stdin };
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
                wm::CodeLine::Confirm(q) => {
                    let _ = tx.send(CodeMsg::Confirm(q));
                }
                wm::CodeLine::Result(v) => result = Some(v),
                wm::CodeLine::Other => {
                    if let Some(asked) = bridge::owner_ask::asked_event(&line) {
                        let _ = tx.send(CodeMsg::PhoneNumber(asked.number));
                    }
                }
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
                    // The CLI's code works for 10 minutes from when it shows.
                    c2.st.borrow_mut().code_shown = Some((code.clone(), common::now_secs() + 600));
                    render_open(&ui, &c2.st.borrow());
                    // The QR waits for Show QR code. A pairing code is short
                    // lived and often read out or shown over a screen
                    // share: it stays visible to captures (wm::capture_protected).
                    ui.set_code_qr_shown(false);
                    ui.set_code_qr(qr_image(&wm::code_link(&code)));
                    ui.set_sheet_code(code.into());
                    ui.set_sheet("mcode".into());
                }
                Ok(CodeMsg::Confirm(q)) => show_confirm(&ui, &q),
                Ok(CodeMsg::PhoneNumber(n)) => ui.set_confirm_number(i32::from(n)),
                Ok(CodeMsg::End { exit, result, cancelled }) => {
                    k.stop();
                    drop(c2.st.borrow_mut().code.take());
                    c2.st.borrow_mut().code_shown = None;
                    render_open(&ui, &c2.st.borrow());
                    let (tone, line) = wm::code_end(exit, result.as_ref(), cancelled, shown.get(), &ui.get_make_name());
                    // Let someone in's code: what they got, as the code gave it.
                    let line = wm::code_end_gets(tone, line, &ui.get_make_gets());
                    ui.set_make_tone(tone);
                    ui.set_make_line(line.into());
                    ui.set_sheet_code("".into());
                    ui.set_code_qr(slint::Image::default());
                    ui.set_code_qr_shown(false);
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

/// "Is this one of your devices?": the CLI's question on the code's page,
/// answered with Yes or No ([`answer_own`]).
fn show_confirm(ui: &AppWindow, q: &wm::OwnConfirm) {
    ui.set_confirm_ask(q.ask.as_str().into());
    ui.set_confirm_name(q.name.as_str().into());
    ui.set_confirm_key(q.key.as_str().into());
    ui.set_confirm_compare(q.compare.as_str().into());
    ui.set_confirm_number(0);
    ui.set_confirm_yes(false);
    ui.set_sheet("mconfirm".into());
}

/// The person's answer: to the command, once; then the owner key's proof
/// (yes) or the pairing's end (no) shows while it finishes.
fn answer_own(c: &Ctx, yes: bool) {
    let Some(ui) = c.ui.upgrade() else { return };
    if ui.get_sheet() != "mconfirm" {
        return;
    }
    if c.st.borrow_mut().code.as_mut().map(|j| j.answer(yes)).is_none() {
        return;
    }
    ui.set_confirm_yes(yes);
    ui.set_sheet("msign".into());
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
            common::DaemonReply::Answered(_) => c.say(1, "Joined with the code."),
            common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Didn't join: {}", wm::failure(&said))),
            common::DaemonReply::NoAnswer(_) => c.say(2, "The join did not finish in 2 minutes; tunlion devices shows whether it did."),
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
    c.run_for(argv, OWNER_PROOF, move |c, r| match r {
        common::DaemonReply::Answered(_) => {
            c.say(1, format!("Renamed {old_shown} to {new}."));
            c.select(&new);
        }
        common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Not renamed: {}", wm::failure(&said))),
        common::DaemonReply::NoAnswer(_) => c.say(2, format!("Couldn't confirm the rename; tunlion devices shows {old_shown}'s name.")),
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
            // `plan` reads none as "the service didn't answer": nothing is done.
            let fresh = match crate::read_requests() {
                common::DaemonReply::Answered(r) => Some(r),
                common::DaemonReply::Refused(_) | common::DaemonReply::NoAnswer(_) => None,
            };
            let r = match plan(&req, fresh.as_ref(), common::now_secs(), today) {
                Ok(args) => {
                    let a: Vec<&str> = args.iter().map(String::as_str).collect();
                    outcome(&req, common::run_cli_said(&a, Duration::from_secs(20)))
                }
                Err(r) => r,
            };
            let ok = matches!(r.outcome, Outcome::Applied | Outcome::Declined);
            (ok, r.text, read(Want { me: false, settings: false, fleet: false, grants: true, view: None, access: false }))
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
    let many = ui.get_key_many() == 0;
    // The plan whose sentence the page shows.
    let Some(argv) = wm::key_plan(&group, ui.get_key_kind() == 0, many, ui.get_key_len()).argv else { return };
    let way = wm::key_way(c.st.borrow().phone_ok, c.st.borrow().fleet.touchid);
    if c.st.borrow().proof.is_some() || way == wm::KeyWay::Refused {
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

/// Freeze or remove a lost device: the CLI's own `freeze` / `remove` verb
/// with `--json`, where the CLI performs the owner unlock (Touch ID or the OS
/// password on this device, or the owner's phone) and refuses without one.
/// The window only waits and reports what the CLI said.
fn cut_device(c: &Ctx, action: &'static str, name: String) {
    if c.st.borrow().proof.is_some() {
        return;
    }
    let Some(shown) = c.st.borrow().device(&name).filter(|d| wm::is_mine(d)).map(|d| d.shown()) else { return };
    let argv = bridge::cut::argv(action, &name);
    start_proof(c, ProofFor::Cut { action, argv, name, shown }, false);
}

/// What a share, rename or stop came to: the window's line on success, the
/// CLI's own sentence on a refusal.
fn service_done(c: &Ctx, r: common::Ran, ok: &str, failed: &str) {
    match r {
        common::DaemonReply::Answered(_) => c.say(1, ok.to_string()),
        common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("{failed}: {}", wm::said_line(&said))),
        common::DaemonReply::NoAnswer(n) => c.say(2, format!("{failed}: {n}. Check tunlion expose.")),
    }
}

/// Forget a device on this device: the CLI's own `devices forget`, once the
/// window's one-line confirmation was answered, and only where the CLI
/// offers it (`canForget`). The read after it drops the row.
fn forget_device(c: &Ctx, name: String) {
    let Some(shown) = c.st.borrow().device(&name).filter(|d| d.can_forget).map(|d| d.shown()) else { return };
    if let Some(ui) = c.ui.upgrade() {
        ui.set_forget_confirm(false);
    }
    c.say(3, "Working…");
    c.run(wm::forget_argv(&name), move |c, r| match r {
        common::DaemonReply::Answered(_) => {
            c.select("this");
            c.say(1, format!("{shown} is forgotten on this device."));
        }
        common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("{shown} is still here: {}", wm::said_line(&said))),
        common::DaemonReply::NoAnswer(n) => c.say(2, format!("Couldn't confirm that {shown} was forgotten: {n}. Check tunlion devices.")),
    });
}

/// The asking row: the ask the running action itself announced, in the
/// core's words (10.5). Nothing shows before that announcement, and no
/// number at all while another ask from this device is open (any process
/// can start one, and its number must never pass for this one's).
fn render_phone(ui: &AppWindow, s: &State) {
    ui.set_phone_ok(s.phone_ok);
    render_key(ui, s);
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

/// Make a join key's line and button, before the click: what this device
/// will ask, by the CLI's rule (wm::key_way); with nothing to ask, no button.
fn render_key(ui: &AppWindow, s: &State) {
    let way = wm::key_way(s.phone_ok, s.fleet.touchid);
    ui.set_key_way(wm::key_way_line(way, s.mac).into());
    ui.set_key_can_make(way != wm::KeyWay::Refused);
}

/// Run an owner action that may ask the phone (D9: `--json`, no proof): the
/// CLI sends the ask and waits; the window reads the ask's state from
/// `requests --json` every second until it ends.
fn start_proof(c: &Ctx, what: ProofFor, skip_phone: bool) {
    let argv = match &what {
        ProofFor::Lock(d) => bridge::lockdown::off_argv(d.as_deref()),
        ProofFor::Key { argv, .. } | ProofFor::KeyRevoke { argv, .. } | ProofFor::Cut { argv, .. } => argv.clone(),
        ProofFor::Access { steps } => steps.first().cloned().unwrap_or_default(),
    };
    let run = match bridge::owner_ask::ProofRun::start(&argv) {
        Ok(r) => r,
        Err(e) => {
            c.say(2, format!("Couldn't start tunlion ({e}). Nothing changed."));
            return;
        }
    };
    // Touch ID chosen over the phone: the person's own choice goes to the run
    // on its stdin, so it withdraws its ask and goes on to Touch ID itself.
    // (A withdraw sent over the wire, `requests deny`, ends the run.)
    if skip_phone {
        run.choose_next_proof();
    }
    {
        let mut s = c.st.borrow_mut();
        // With Touch ID chosen, no asking row: the run drops its ask at once.
        s.phone_for = if skip_phone { String::new() } else { what.place() };
        s.phone_ask = None;
        s.last_proof = Some(what.clone());
        if let ProofFor::Lock(d) = &what {
            s.lock_busy = Some(d.clone());
        }
        s.proof = Some(Proof { run, what });
    }
    if let Some(ui) = c.ui.upgrade() {
        render(&ui, &c.st.borrow());
    }
    let t = Rc::new(slint::Timer::default());
    let (k, c2) = (t.clone(), c.clone());
    // The run's end is noticed within a quarter second; its ask's state is
    // read once a second.
    let tick = std::cell::Cell::new(0u32);
    t.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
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
        tick.set(tick.get() + 1);
        if tick.get() % 4 == 0 {
            read_asks(&c2);
        }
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
            // A read that did not answer keeps the asks shown; the next
            // read asks again.
            if let Some(common::DaemonReply::Answered(v)) = v {
                s.asks_mine = bridge::owner_ask::rows(&v);
                s.phone_ok = bridge::owner_ask::phone_offered(&v);
            }
            drop(s);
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
        ProofFor::Access { steps } => access_ui::step_done(c, steps, code, said),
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
                bridge::lockdown::Off::Unknown => c.say(2, format!("Couldn't confirm that lockdown went off on {name}; check tunlion devices.")),
            }
        }
        // Said by the device's shown name: after a removal its row can carry
        // only its key name, and "key 9b25 0fdc is removed." named nothing.
        ProofFor::Cut { action, shown: name, .. } => {
            use bridge::cut::Outcome;
            match bridge::cut::outcome(action, &name, Some((code.unwrap_or(-1), said))) {
                Outcome::Frozen(line) | Outcome::Removed(line) => {
                    c.say(1, line);
                    c.load(false, false, false);
                }
                Outcome::Cancelled if !asked => c.say(3, if action == "freeze" { format!("Not approved. {name} was not frozen.") } else { format!("Not approved. {name} was not removed.") }),
                Outcome::Refused(why) if !asked => c.say(2, why),
                Outcome::Unknown if !asked => c.say(2, if action == "freeze" { format!("Couldn't confirm whether {name} is frozen; check tunlion devices.") } else { format!("Couldn't confirm whether {name} was removed; check tunlion devices.") }),
                _ => {}
            }
        }
        ProofFor::KeyRevoke { key_id, .. } => {
            c.st.borrow_mut().open_busy = false;
            let v = said.lines().rev().find_map(|l| serde_json::from_str::<Value>(l.trim()).ok());
            match v {
                Some(v) if v["ok"] == true => {
                    c.say(1, "Join key revoked: no new device can join with it. Devices it already joined stay until you remove them.");
                    c.load(false, false, true);
                }
                _ if asked => {}
                Some(v) => c.say(2, format!("Join key {key_id} is still open: {}", common::cli_error(&v).unwrap_or_else(|| "tunlion did not say why.".into()))),
                None if code == Some(0) => c.load(false, false, true),
                None => c.say(2, format!("Join key {key_id} is still open: tunlion did not say why.")),
            }
        }
        ProofFor::Key { many, .. } => {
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
                    // Kept out of screenshots and screen sharing while
                    // shown: the sheet's change applies wm::capture_protected.
                    ui.set_sheet("keyshow".into());
                }
                Err(why) => {
                    let mac = c.st.borrow().mac;
                    ui.set_key_error(if asked { String::new() } else { wm::key_error(&why, mac) }.into());
                    ui.set_sheet("key".into());
                }
            }
        }
    }
    if let Some(ui) = c.ui.upgrade() {
        render(&ui, &c.st.borrow());
    }
}

/// Open a terminal running `tunlion ARGV` (the argv as the CLI named it);
/// false when no terminal could be started.
fn terminal_with(argv: &[String]) -> bool {
    let tl = common::which_cli::command_exe().display().to_string();
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let cmds = wm::terminal_commands_for(os_key(), &tl, &args, common::prefs().terminal.as_deref(), std::env::var("TERMINAL").ok().as_deref());
    spawn_first(&cmds)
}

/// "Approve in a terminal": the same action, where the CLI offers every way.
fn proof_in_terminal(c: &Ctx, what: &ProofFor) {
    match what {
        ProofFor::Access { steps } => {
            let Some(first) = steps.first() else { return };
            let tl = common::which_cli::command_exe().display().to_string();
            let args: Vec<&str> = first.iter().map(String::as_str).filter(|a| *a != "--json").collect();
            let cmds = wm::terminal_commands_for(os_key(), &tl, &args, common::prefs().terminal.as_deref(), std::env::var("TERMINAL").ok().as_deref());
            access_ui::left_to_terminal(c, spawn_first(&cmds));
        }
        ProofFor::Lock(d) => lockdown_off_in_terminal(c, d.as_deref()),
        ProofFor::Cut { action, name, .. } => {
            let tl = common::which_cli::command_exe().display().to_string();
            let chosen = common::prefs().terminal;
            let cmds = wm::terminal_commands_for(os_key(), &tl, &[action, "--", name], chosen.as_deref(), std::env::var("TERMINAL").ok().as_deref());
            if spawn_first(&cmds) {
                let marked = c.st.borrow().device(name).is_none_or(|d| d.mark.is_some());
                let line = if marked {
                    "Approve in the terminal that opened.".to_string()
                } else {
                    format!("Approve in the terminal that opened (tunlion {action} {})", wm::sh_quote(name))
                };
                c.say(3, line);
            } else {
                c.toast("No terminal found; pick one in Settings.", wm::PICK_TERMINAL, false);
            }
        }
        ProofFor::KeyRevoke { argv, key_id } => {
            let tl = common::which_cli::command_exe().display().to_string();
            let args: Vec<&str> = argv.iter().map(String::as_str).filter(|a| *a != "--json").collect();
            let cmds = wm::terminal_commands_for(os_key(), &tl, &args, common::prefs().terminal.as_deref(), std::env::var("TERMINAL").ok().as_deref());
            if spawn_first(&cmds) {
                c.say(3, "Revoke the join key in the terminal that opened.");
            } else {
                c.toast("No terminal found; pick one in Settings.", wm::PICK_TERMINAL, false);
            }
        }
        ProofFor::Key { argv, group, .. } => {
            let tl = common::which_cli::command_exe().display().to_string();
            let args: Vec<&str> = argv.iter().map(String::as_str).filter(|a| *a != "--json").collect();
            let cmds = wm::terminal_commands_for(os_key(), &tl, &args, common::prefs().terminal.as_deref(), std::env::var("TERMINAL").ok().as_deref());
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
    access_ui::wire(ui, &c);
    ui.set_asks(ModelRc::from(st.borrow().asks.clone()));
    // Let someone in's choices, the CLI's default length picked.
    ui.set_key_lens(list(wm::KEY_LENGTHS.iter().map(|(l, _)| SharedString::from(*l)).collect()));
    ui.set_sheet_lens(list(wm::INVITE_LENGTHS.iter().map(|(l, _)| Choice { value: (*l).into(), label: (*l).into() }).collect()));
    ui.set_sheet_len(wm::INVITE_DEFAULT_LENGTH as i32);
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
        ui.on_ask_details(move |key| pin_ask(&c, key));
    }
    {
        let c = c.clone();
        ui.on_always_accept(move |_| c.select("settings"));
    }
    {
        let c = c.clone();
        ui.on_open_shell(move || {
            // The command the page printed: the name, when it is one.
            let name = {
                let s = c.st.borrow();
                s.device(&s.sel).filter(|d| d.mark.is_none()).map(|d| d.command_name().to_string()).unwrap_or_else(|| s.sel.clone())
            };
            let tl = common::which_cli::command_exe().display().to_string();
            let chosen = common::prefs().terminal;
            let cmds = wm::terminal_commands(os_key(), &tl, &name, chosen.as_deref(), std::env::var("TERMINAL").ok().as_deref());
            if spawn_first(&cmds) {
                c.say(3, format!("Opened a terminal with tunlion shell {name}."));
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
                common::DaemonReply::Answered(said) => {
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
                common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Couldn't open folders on {n2}: {}", wm::said_line(&said))),
                common::DaemonReply::NoAnswer(_) => c.say(2, format!("Couldn't confirm that folders on {n2} opened; check tl mount.")),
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
                common::DaemonReply::Answered(said) => c.say(1, {
                    let l = wm::said_line(&said);
                    if l.is_empty() { ux::waiting_line(&n2) } else { l }
                }),
                common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Couldn't ask {}: {}", ux::shown(&n2), wm::said_line(&said))),
                common::DaemonReply::NoAnswer(_) => c.say(2, format!("Couldn't confirm the request to {}; check the Requests page.", ux::shown(&n2))),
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
                common::DaemonReply::Answered(said) => c.say(1, {
                    let l = wm::said_line(&said);
                    if l.is_empty() { ux::waiting_line(&n2) } else { l }
                }),
                common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Couldn't ask {}: {}", ux::shown(&n2), wm::said_line(&said))),
                common::DaemonReply::NoAnswer(_) => c.say(2, format!("Couldn't confirm the request to {}; check the Requests page.", ux::shown(&n2))),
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
                move || bridge::reach::read(&n, REACH_SECS),
                move |v| {
                    // The worker ended without a result: no answer.
                    let v = v.unwrap_or(common::DaemonReply::NoAnswer(common::NoAnswer::Mismatch));
                    let r = wm::reach_reply(&name, &v, REACH_SECS);
                    if let common::DaemonReply::Answered(v) = &v
                        && let Some(ms) = bridge::reach::parse(v).rtt_ms
                    {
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
                Some(w @ (ProofFor::Cut { .. } | ProofFor::KeyRevoke { .. } | ProofFor::Access { .. })) => start_proof(&c, w, false),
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
            if let Some(ui) = c.ui.upgrade() {
                if sheet == "" || sheet == "mdone" {
                    ui.set_code_qr(slint::Image::default());
                    ui.set_code_qr_shown(false);
                }
                // Only a long-lived secret on screen is hidden from captures.
                crate::keep_out_of_captures(ui.window(), wm::capture_protected(&sheet));
                ui.set_capture_line(if wm::capture_protected(&sheet) { wm::CAPTURE_LINE } else { "" }.into());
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
        ui.on_freeze_device(move |name| cut_device(&c, "freeze", name.to_string()));
    }
    {
        let c = c.clone();
        ui.on_remove_device(move |name| cut_device(&c, "remove", name.to_string()));
    }
    {
        let c = c.clone();
        ui.on_forget_device(move |name| forget_device(&c, name.to_string()));
    }
    {
        let c = c.clone();
        ui.on_open_service(move |name| {
            let url = wm::service_url(&name);
            let opener = if cfg!(target_os = "macos") {
                ("open".to_string(), vec![url.clone()])
            } else if cfg!(windows) {
                ("explorer".to_string(), vec![url.clone()])
            } else {
                ("xdg-open".to_string(), vec![url.clone()])
            };
            if spawn_first(&[opener]) {
                c.say(1, format!("Opening {url} in your browser."));
            } else {
                c.say(2, format!("Couldn't open a browser here. The address is {url}"));
            }
        });
    }
    {
        let c = c.clone();
        ui.on_find_services(move || {
            c.say(3, "Looking for things to share here…");
            let c2 = c.clone();
            crate::off_thread(
                || common::run_json(&["expose", "--list", "--json"], READ),
                move |r| {
                    let Some(ui) = c2.ui.upgrade() else { return };
                    match r {
                        Some(common::DaemonReply::Answered(v)) => {
                            let mut s = c2.st.borrow_mut();
                            s.found = wm::found(&v);
                            s.found_looked = true;
                            let n = s.found.len();
                            render_this(&ui, &s);
                            drop(s);
                            c2.say(1, if n == 0 { "Nothing found listening here to share.".to_string() } else { format!("Found {n} you could share.") });
                        }
                        _ => c2.say(2, "Couldn't look for things to share here. Check tunlion expose."),
                    }
                },
            );
        });
    }
    {
        let c = c.clone();
        ui.on_share_found(move |port, name| {
            let Ok(port) = u16::try_from(port) else { return };
            c.say(3, "Working…");
            let name = name.to_string();
            c.run(wm::share_argv(port, &name), move |c, r| service_done(c, r, &format!("Shared as http://{name} with all your devices."), "Couldn't share it"));
        });
    }
    {
        let c = c.clone();
        ui.on_share_port(move |text| {
            let Some(port) = text.trim().parse::<u16>().ok().filter(|p| *p != 0) else {
                c.say(2, "Type a port number, 1 to 65535.");
                return;
            };
            if let Some(ui) = c.ui.upgrade() {
                ui.set_share_port_text("".into());
            }
            c.say(3, "Working…");
            c.run(wm::share_port_argv(port), move |c, r| service_done(c, r, &format!("Port {port} is shared with all your devices."), "Couldn't share it"));
        });
    }
    {
        let c = c.clone();
        ui.on_rename_service(move |port, name| {
            let Ok(port) = u16::try_from(port) else { return };
            let name = name.trim().to_string();
            c.say(3, "Working…");
            c.run(wm::rename_argv(port, &name), move |c, r| service_done(c, r, &format!("Renamed: open it as http://{name}"), "Couldn't rename it"));
        });
    }
    {
        let c = c.clone();
        ui.on_stop_service(move |port| {
            let Ok(port) = u16::try_from(port) else { return };
            c.say(3, "Working…");
            c.run(wm::stop_argv(port), move |c, r| service_done(c, r, &format!("Port {port} is no longer shared."), "Couldn't stop sharing it"));
        });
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
                common::DaemonReply::Answered(_) => c.say(1, format!("Lockdown is on. No remote shell, command or folder reaches {here}.")),
                common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Lockdown is still off: {}", wm::said_line(&said))),
                common::DaemonReply::NoAnswer(_) => c.say(2, "Couldn't confirm lockdown; check tunlion set lockdown."),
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
            "Lost or stolen…" | "Remove…" => {
                let name = c.st.borrow().sel.clone();
                cut_device(&c, if item == "Lost or stolen…" { "freeze" } else { "remove" }, name);
            }
            _ => {}
        });
    }
    {
        let c = c.clone();
        // End now: the CLI ends the device's own access here (`grants end`,
        // by its key), one change; the window shows what it said, and offers
        // Undo only when the CLI said it can bring the grants back.
        ui.on_end_now(move || {
            let (key, shown) = {
                let s = c.st.borrow();
                let Some(d) = s.device(&s.sel) else { return };
                (d.key.clone(), d.shown())
            };
            c.access_action(common::grants::end_args(&key), move |c, r, answer| match (r, answer) {
                (common::grants::Outcome::Signed, Some(a)) => {
                    let now = common::now_secs();
                    match a.undo {
                        Some(grants) => {
                            c.st.borrow_mut().undo = Some(Undo { key: key.clone(), grants, until: now + UNDO_SECS });
                            c.toast(a.message, "Undo", false);
                            tick_undo(c);
                        }
                        None => c.toast(a.message, "", false),
                    }
                }
                (common::grants::Outcome::Signed, None) => c.say(2, UNREAD_ANSWER),
                (common::grants::Outcome::Queued, _) => c.say(3, common::grants::QUEUED_LINE),
                (common::grants::Outcome::Refused(why), _) => c.say(2, why),
                (common::grants::Outcome::NoAnswer(n), _) => c.say(2, common::grants::no_answer_line(&format!("{shown}'s access was ended"), n)),
            });
        });
    }
    {
        let c = c.clone();
        // Extend 1 hour: the CLI moves the end (`grants extend`, by key), one
        // change, to what the engine allows, and says where it is now.
        ui.on_extend(move || {
            let Some((key, shown)) = ({
                let s = c.st.borrow();
                s.device(&s.sel).map(|d| (d.key.clone(), d.shown()))
            }) else {
                return;
            };
            c.access_action(common::grants::extend_args(&key, None), move |c, r, answer| match (r, answer) {
                (common::grants::Outcome::Signed, Some(a)) => c.say(1, a.message),
                (common::grants::Outcome::Signed, None) => c.say(2, UNREAD_ANSWER),
                (common::grants::Outcome::Queued, _) => c.say(3, common::grants::QUEUED_LINE),
                (common::grants::Outcome::Refused(why), _) => c.say(2, why),
                (common::grants::Outcome::NoAnswer(n), _) => c.say(2, common::grants::no_answer_line(&format!("{shown}'s access was extended"), n)),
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
            let Some(e) = ({
                let s = c.st.borrow();
                s.report.as_ref().and_then(|r| r.ending_soon.get(k as usize)).cloned()
            }) else {
                return;
            };
            // By the key `requests --json` names it by; a row with none
            // offers no Extend (render_asks), and none is guessed by name.
            let Some(dev_key) = e.key.clone() else { return };
            let done_key = format!("{}/{}", e.name, e.cap.clone().unwrap_or_default());
            c.access_action(common::grants::extend_args(&dev_key, e.cap.as_deref()), move |c, r, answer| match (r, answer) {
                (common::grants::Outcome::Signed, Some(a)) => {
                    let line = a.until.map_or(a.message.clone(), |t| format!("Extended to {}", wm::local(t, "%H:%M")));
                    c.st.borrow_mut().ending_done.insert(done_key.clone(), line);
                }
                (common::grants::Outcome::Signed, None) => c.say(2, UNREAD_ANSWER),
                (common::grants::Outcome::Queued, _) => c.say(3, common::grants::QUEUED_LINE),
                (common::grants::Outcome::Refused(why), _) => c.say(2, why),
                (common::grants::Outcome::NoAnswer(n), _) => c.say(2, common::grants::no_answer_line(&format!("{}'s access was extended", e.name), n)),
            });
        });
    }
    {
        let c = c.clone();
        ui.on_connect_device(move || open_letin(&c, None));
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
        // Undo: the CLI brings back what End now ended (`grants restore`),
        // offered only when it said it can.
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
            c.access_action(common::grants::restore_args(&u.key, &u.grants), move |c, r, answer| match (r, answer) {
                (common::grants::Outcome::Signed, Some(a)) => {
                    c.say(1, a.message);
                }
                (common::grants::Outcome::Signed, None) => c.say(2, UNREAD_ANSWER),
                (common::grants::Outcome::Queued, _) => c.say(3, common::grants::QUEUED_LINE),
                (common::grants::Outcome::Refused(why), _) => c.say(2, format!("Couldn't undo: {why}")),
                (common::grants::Outcome::NoAnswer(n), _) => c.say(2, common::grants::no_answer_line("the undo was done", n)),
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
        // Let someone in > Show code: a code for a person with exactly the
        // access and the length picked (`add --for person --allow
        // --expires --via code --json`).
        ui.on_show_code(move || {
            let Some(ui) = c.ui.upgrade() else { return };
            invite_code(&c, invite_mask(&ui), ui.get_sheet_len());
        });
    }
    // Each path's sentence: the plan its button runs.
    ui.on_invite_line(|mask, len, here| wm::invite_plan(mask, len, &here).line.into());
    {
        let c = c.clone();
        ui.on_own_line(move |name| {
            let s = c.st.borrow();
            wm::own_plan(&name, s.fleet.own_refused.as_deref()).line.into()
        });
    }
    ui.on_key_line_for(|group, temporary, many, len| wm::key_plan(&group, temporary, many, len).line.into());
    {
        let c = c.clone();
        ui.on_pick_path(move |p| open_letin(&c, Some(p)));
    }
    {
        let c = c.clone();
        ui.on_open_act(move |key| open_act(&c, &key));
    }
    {
        let c = c.clone();
        // A code being made ends (the sheet then says "Code cancelled");
        // any other sheet just closes.
        ui.on_confirm_own(move |yes| answer_own(&c, yes));
    }
    {
        let c = c.clone();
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
    c.run_for(args, OWNER_PROOF, move |c, r| {
        if let Some(ui) = c.ui.upgrade() {
            ui.set_busy_key("".into());
        }
        match r {
            common::DaemonReply::Answered(said) => {
                let line = wm::said_line(&said);
                c.say(1, if line.is_empty() { format!("Saved {key}.") } else { line });
            }
            common::DaemonReply::Refused(common::Exited { out: said, .. }) => c.say(2, format!("Not saved: {}", wm::said_line(&said))),
            common::DaemonReply::NoAnswer(_) => c.say(2, format!("Couldn't confirm that {key} was saved; check tunlion set {key}.")),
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
        "rules" | "groups" => (r.to_string(), None),
        "settings" | "fleet" | "this" => (r.to_string(), None),
        // Make a code (the tray's menu, the popover) is Let someone in.
        "code" | "letin" => ("letin".into(), None),
        _ => ("this".into(), None),
    }
}

/// The window opened again on `link`: to the front, on that page (an ask
/// pinned on its asker's page, Let someone in for `code`, as at the
/// start), and as it was for no link. What it holds (a sheet, a code in progress)
/// stays.
fn reopen(c: &Ctx, link: &str) {
    let Some(ui) = c.ui.upgrade() else { return };
    let _ = ui.show();
    {
        use slint::winit_030::WinitWindowAccessor;
        ui.window().with_winit_window(|w| {
            w.set_minimized(false);
            w.focus_window();
        });
    }
    if link.is_empty() {
        return;
    }
    show_link(c, link);
}

/// What a link opens: its page; Let someone in for `code` and `letin` (as
/// at the start, unless a code is in progress there, which stays as it is);
/// an ask pinned on its asker's page ([`pin_ask`]). The one place for every
/// way a link arrives (the start, a reopen).
fn show_link(c: &Ctx, link: &str) {
    let (sel, ask) = route(link);
    if sel == "letin" {
        if c.st.borrow().code.is_some() {
            c.select("letin");
        } else {
            open_letin(c, (link == "code").then_some(0));
        }
        return;
    }
    c.select(&sel);
    if let Some(k) = ask {
        pin_ask(c, k);
    }
}

/// A link to an ask (or its Details) pins it on its asker's page, the card
/// in focus. Nothing when the asker has no page here.
fn pin_ask(c: &Ctx, key: i32) {
    let peer = card_rows(&c.st.borrow()).into_iter().find(|a| a.id == key).map(|a| a.peer.to_string());
    let Some(p) = peer.filter(|p| c.st.borrow().device(p).is_some()) else { return };
    c.select(&p);
    {
        let mut s = c.st.borrow_mut();
        s.pinned = Some(key);
        s.focus = Some(key);
    }
    if let Some(ui) = c.ui.upgrade() {
        render(&ui, &c.st.borrow());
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
    let link = link.as_deref().map(str::trim).unwrap_or_default().to_string();
    let (sel, ask) = route(&link);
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
    // Let someone in opens at once; an ask is pinned once the data is read.
    if st.borrow().sel == "letin" {
        show_link(&c, &link);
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
    // Opened again (the menu, the Dock, a link, a second start): the link is
    // handed to this window (common::hand_route), which comes to the front
    // on it and is never closed.
    {
        let c = c.clone();
        let t = Rc::new(slint::Timer::default());
        t.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
            let p = common::state_file(common::WINDOW_ROUTE_REQUEST);
            let Ok(link) = std::fs::read_to_string(&p) else { return };
            let _ = std::fs::remove_file(&p);
            reopen(&c, link.trim());
        });
        crate::keep(t);
    }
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
            move || read(Want { me: me.is_none(), settings: true, fleet: true, grants: true, view: None, access: false }),
            move |r| {
                let Some(ui) = c.ui.upgrade() else { return };
                if let Some(r) = r {
                    apply(&ui, &st2, generation, r);
                }
                t.data();
                // A link to an ask pins it on its asker's page.
                if let Some(k) = st2.borrow().focus {
                    pin_ask(&c, k);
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
    ("C/letin", false),
    ("C/asks", false),
    ("C/keyopen", true),
    ("C/key", true),
    // No Touch ID owner key here and no phone: the dialog says so.
    ("C/keynone", true),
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
    ("A/offlinewhy", false),
    ("A/offlinenever", false),
    ("A/jane", true),
    ("A/janeend", true),
    ("A/sam", false),
    ("A/samend", true),
    ("A/sendwait", true),
    ("A/sendauto", true),
    ("A/this", false),
    // A device's named services (status --json `services`).
    ("A/services", false),
    ("A/thiswhy", false),
    ("A/pinned", false),
    ("A/stopped", false),
    ("A/longnames", false),
    ("A/longvalue", false),
    ("C/first", false),
    ("A/readfail", false),
    ("A/fleetfail", false),
    ("A/settingsfail", false),
    ("A/activityfail", false),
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
    ("C/nothing", false),
    ("C/code", false),
    ("C/codedone", false),
    ("C/joined", true),
    ("C/ended", true),
    ("C/make", false),
    ("C/making", false),
    ("C/mcode", false),
    ("C/mconfirm", false),
    ("C/msign", false),
    ("C/mdone", false),
    ("C/cancelled", false),
    ("A/join", false),
    ("A/rename", false),
    // Rules and groups (the access brief, 7), from desktop/common/access-contract:
    // `rules`, `groups` and `--preview` have not landed in the CLI.
    ("R/rules", true),
    ("R/open", true),
    ("R/compose", true),
    ("R/asked", true),
    ("R/groups", true),
    ("R/waiting", true),
    ("R/default", true),
    ("R/device", true),
    // Subnet routes: studio serves a LAN and is an exit node, and forwards
    // for the networks it is on; its page, and nas's page with the Use rows.
    ("R/routes", true),
    ("R/useroute", true),
    ("R/routeexit", true),
    // Who may use studio's networks and studio as an exit node, from the
    // rules, with Revoke; this Mac with studio as its exit node in use.
    ("R/routegrants", true),
    ("R/exituse", true),
];

#[cfg(feature = "renders")]
/// A headless render of the window from this device's own tunlion, read
/// now, on `route` (`this`, `device=NAME`, ...); `open` lists folds to show
/// open (`off`, `temp`, `addrs`, `group`). Review only (`--live`).
/// The integration tests' window as [`run`] starts it, wired and read
/// nothing yet (the name not known), on This Mac.
#[cfg(feature = "renders")]
pub fn unread(ui: &AppWindow) -> Rc<RefCell<State>> {
    let st = Rc::new(RefCell::new(State::new("this device".into(), common::now_secs())));
    st.borrow_mut().sel = "this".into();
    wire(ui, &st);
    render(ui, &st.borrow());
    st
}

/// Start one of the window's reads as the live window does: with the name
/// (`me`) and the Fleet (`fleet`) or without, as a focus or a poll reads.
#[cfg(feature = "renders")]
pub fn start_read(ui: &AppWindow, st: &Rc<RefCell<State>>, me: bool, fleet: bool) {
    Ctx { ui: ui.as_weak(), st: st.clone() }.load(me, false, fleet);
}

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
    let r = read(Want { me: true, settings: true, fleet: true, grants: true, view, access: true });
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
        // Every device of mine may send files here ("your devices").
        "thiswhy" => {
            for d in devices.pointer_mut("/data/devices").and_then(Value::as_array_mut).into_iter().flatten().filter(|d| d["tier"] == tunlion_desktop_common::device_section::Section::Fleet.word()) {
                d["caps"] = serde_json::json!(["transfer"]);
            }
        }
        // old-laptop offline: its last link refused, with the reason; or
        // never seen from here and nothing known (pixel-6a on the owner's Mac).
        "offlinewhy" => {
            status["health"] = "serving".into();
            // The CLI names the failure on the row (`offlineWhy`).
            if let Some(d) = devices.pointer_mut("/data/devices").and_then(Value::as_array_mut).and_then(|d| d.iter_mut().find(|x| x["name"] == "old-laptop")) {
                d["offlineWhy"] = serde_json::json!({"kind": "refused", "reason": "it did not run the link key exchange", "at": now - 3 * 86_400});
            }
        }
        "offlinenever" => {
            status["health"] = "serving".into();
            if let Some(d) = devices.pointer_mut("/data/devices").and_then(Value::as_array_mut).and_then(|d| d.iter_mut().find(|x| x["name"] == "old-laptop")) {
                d["lastSeen"] = Value::Null;
            }
        }
        // Very long names and values: the sidebar, the page head and a path.
        "longnames" | "longvalue" => {
            if let Some(d) = devices.pointer_mut("/data/devices/0/name") {
                *d = Value::String("the-render-farm-machine-in-the-basement-rack-three.example.internal".into());
            }
        }
        "routes" | "useroute" | "routeexit" | "routegrants" | "exituse" => {
            if key == "exituse" {
                status["health"] = "serving".into();
                status["l3"] = serde_json::json!({"exits": {"allowed": ["studio"], "inUse": "studio"}});
            }
            // `devices --json` rows (a listing, with its public `name`), not
            // stored device records.
            for row in devices.pointer_mut("/data/devices").and_then(Value::as_array_mut).into_iter().flatten() {
                if row["name"] == "studio" {
                    row["routes"] = serde_json::json!([{"cidr": "192.168.1.0/24", "exit": false}, {"cidr": "0.0.0.0/0", "exit": true}]);
                    row["networks"] = serde_json::json!([{"cidr": "192.168.1.0/24", "iface": "eth0"}, {"cidr": "10.20.0.0/16", "iface": "eth1"}]);
                    row["forwards"] = Value::Bool(true);
                }
                // On a network, but it cannot forward: not offered.
                if row["name"] == "dvps" {
                    row["networks"] = serde_json::json!([{"cidr": "10.0.0.0/24", "iface": "ens3"}]);
                    row["forwards"] = Value::Bool(false);
                }
            }
        }
        // First run: no device but this one, nothing waiting, nothing sent.
        "first" => {
            devices["data"]["devices"] = Value::Array(vec![]);
            requests["asks"] = Value::Array(vec![]);
            requests["access_requests"] = Value::Array(vec![]);
            requests["ending_soon"] = Value::Array(vec![]);
        }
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
    if matches!(key, "longnames" | "longvalue") {
        if let Some(rows) = settings.as_array_mut() {
            for r in rows.iter_mut().filter(|r| r["key"] == "drop-dir") {
                r["value"] = Value::String("/Users/someone-with-a-long-name/Library/Mobile Documents/com~apple~CloudDocs/Received from other devices/2026".into());
            }
        }
    }
    if scr == "D" || scr == "F" {
        if let Some(d) = devices.pointer_mut("/data/devices").and_then(Value::as_array_mut) {
            if let Some(st) = d.iter_mut().find(|x| x["name"] == "studio") {
                st["lockdown"] = Value::Bool(key == "lock" || key == "lockwait" || (scr == "F" && !key.starts_with("key") && key != "thisask"));
            }
            let ago = |h: u64| serde_json::json!(now - h * 3600);
            d.push(serde_json::json!({"name": "mini", "tier": "FLEET", "online": null, "mesh": "mini.lion", "caps": []}));
            d.push(serde_json::json!({"name": "pi", "tier": "FLEET", "online": false, "lastSeen": ago(30), "mesh": "pi.lion", "address": "fd7a:115c:a1e0::7", "caps": []}));
            d.push(serde_json::json!({"name": "guest-box", "tier": "EPHEMERAL", "online": true, "route": "direct", "routeShown": "direct", "ephemeral": true, "caps": ["transfer"]}));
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
    let mut grants = pv.get("grants").cloned();
    // After End now: the CLI's rows say that device's own grant here ended
    // (the window keeps no "ended" of its own).
    if matches!(key, "samend" | "ended") {
        let who = if key == "ended" { "kim" } else { "sam" };
        let dev = if who == "kim" { pv["kim"]["key"].clone() } else { devices.pointer("/data/devices").and_then(Value::as_array).and_then(|d| d.iter().find(|x| x["name"] == who)).map(|x| x["key"].clone()).unwrap_or(Value::Null) };
        if let Some(rows) = grants.as_mut().and_then(|g| g["grants"].as_array_mut()) {
            rows.retain(|r| r["access"]["device"] != dev);
            rows.push(serde_json::json!({"name": "e0d0000000000000000000000000000000000000000000000000000000000000", "summary": format!("from {who} may send files on this device until now"),
                "state": "ended", "counts": false, "verb": "files", "until": now, "ends_at": now, "of_device": dev, "access": null}));
        }
    }
    let generation = st.borrow_mut().begin();
    {
        let mut s = st.borrow_mut();
        s.preview = Some(pv);
        // The look Find things to share makes, as if asked.
        s.found = wm::found(&v["expose"]);
        s.found_looked = true;
    }
    apply(
        ui,
        &st,
        generation,
        Read {
            me: None,
            devices: if matches!(key, "readfail" | "fleetfail" | "settingsfail" | "activityfail") {
                common::DaemonReply::NoAnswer(common::NoAnswer::TimedOut)
            } else {
                common::DaemonReply::Answered(devices.clone())
            },
            requests: if key == "error" { common::DaemonReply::NoAnswer(common::NoAnswer::TimedOut) } else { common::DaemonReply::Answered(requests.clone()) },
            status: common::DaemonReply::Answered(status),
            settings: Some(common::DaemonReply::Answered(settings)),
            owner: Some(common::DaemonReply::Answered(v["owner"].clone())),
            pending: Some(common::DaemonReply::Answered(v["pending"].clone())),
            keys: Some(common::DaemonReply::Answered(v["keys"].clone())),
            // A preview with no grants is a CLI that has no `grants`.
            grants: Some(match grants {
                Some(g) => common::DaemonReply::Answered(g),
                None => common::DaemonReply::Refused("this tunlion has no grants command".into()),
            }),
            view: None,
            access: None,
        },
    );
    {
        let mut s = st.borrow_mut();
        s.now = now;
        if matches!(key, "readfail" | "fleetfail" | "settingsfail" | "activityfail") {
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
                    s.sel = "letin".into();
                    s.fleet.here = true;
                    drop(s);
                    ui.set_fleet_here(true);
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
        "offline" | "offlinewhy" | "offlinenever" => sel(&c, "old-laptop", true),
        "jane" | "janeend" => sel(&c, "jane", false),
        "services" => sel(&c, "nas", false),
        "sam" | "samend" => sel(&c, "sam", false),
        "this" | "join" => sel(&c, "this", false),
        // Send files opened: the devices by name and the rule behind it.
        "thiswhy" => {
            sel(&c, "this", false);
            ui.set_here_open("transfer".into());
            let me = c.st.borrow().me.clone();
            c.st.borrow_mut().access.rules = common::access::rules(&serde_json::json!({"ok": true, "rules": [
                {"name": "4f1c", "kind": "grant", "verb": "files", "who": {"type": "all"}, "on": {"type": "all"}, "on_matches": [me], "state": "counts", "sentence": "@all may send files to @all"}
            ]}));
        }
        "pinned" => {
            sel(&c, "jane", false);
            c.st.borrow_mut().pinned = Some(key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901"));
            c.st.borrow_mut().focus = Some(key_of("b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901"));
        }
        "settings" | "adv" | "settingsfail" | "longvalue" => sel(&c, "settings", false),
        "longnames" => sel(&c, "the-render-farm-machine-in-the-basement-rack-three.example.internal", false),
        "fleet" | "fleetfail" => sel(&c, "fleet", false),
        "activity" | "activityfail" => sel(&c, "activity", false),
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
        "keynone" => {
            let mut s = c.st.borrow_mut();
            s.fleet.touchid = false;
            s.phone_ok = false;
            s.mac = true;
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
        "rules" | "open" | "compose" | "asked" | "routeexit" => sel(&c, "rules", false),
        "groups" => sel(&c, "groups", false),
        "waiting" => {
            sel(&c, "groups", false);
            c.st.borrow_mut().access.group = "servers".into();
        }
        "default" => {
            sel(&c, "groups", false);
            c.st.borrow_mut().access.group = "@default".into();
        }
        "device" | "routes" | "routegrants" => sel(&c, "studio", true),
        "useroute" => sel(&c, "nas", true),
        "exituse" => sel(&c, "this", false),
        _ => {}
    }
    if preview {
        access_ui::apply(&mut c.st.borrow_mut(), access_ui::contract(key));
        access_ui::fixture_state(ui, &mut c.st.borrow_mut(), key);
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
            c.toast("Ended sam's access here (files).", "Undo", false);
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
            c.toast("Ended kim's access here (files).", "Undo", false);
            ui.set_toast_count("10 s".into());
        }
        _ => {}
    }
    // Let someone in: its page, on the path each state shows.
    ui.set_sheet_code(v.pointer("/preview/code").and_then(Value::as_str).unwrap_or_default().into());
    if matches!(key, "code" | "mcode") {
        ui.set_code_qr(qr_image(&wm::code_link(&ui.get_sheet_code())));
    }
    let path = match key {
        "letin" | "make" | "making" | "mcode" | "mconfirm" | "msign" | "mdone" | "cancelled" => Some(0),
        "key" | "keynone" | "keymaking" | "keyshow" | "keyshown" | "keyopen" => Some(1),
        "sheet" | "shell" | "code" | "codedone" | "nothing" => Some(2),
        "asks" => Some(3),
        _ => None,
    };
    if let Some(p) = path {
        // The page as a click on its path opens it (a join key only where
        // the owner key is: the fixture's Fleet says so).
        c.st.borrow_mut().fleet.here = true;
        ui.set_fleet_here(true);
        open_letin(&c, Some(p));
    }
    match key {
        "keymaking" => ui.set_sheet("keymaking".into()),
        "keyshow" | "keyshown" => {
            let k = bridge::join_key::parse(r#"{"ok":true,"key_id":"7d1f3a9c0b2e4d6f","token":"tlk_7d1f3a9c0b2e4d6f_FIXTURE0000000000000000000000","groups":["ci"],"expires":1797000000,"ephemeral":true}"#).map_err(|e| e)?;
            ui.set_key_line(key_line(&k, true, now).into());
            ui.set_key_masked(format!("tlk_{}", "•".repeat(28)).into());
            ui.set_key_shown(if key == "keyshown" { k.secret().into() } else { "".into() });
            ui.set_key_copied(key == "keyshown");
            c.st.borrow_mut().join_key = Some(k);
            ui.set_sheet("keyshow".into());
            ui.set_capture_line(wm::CAPTURE_LINE.into());
        }
        // Two join keys open, an invitation file and this window's code.
        "keyopen" => {
            let mut s = c.st.borrow_mut();
            s.keys = Some(serde_json::json!({"ok": true, "keys": [
                {"key_id": "3f9c2a7e5b1d0c84", "groups": ["servers"], "uses": 1, "used": 0, "expires": now + 86_400, "open": true},
                {"key_id": "8d41b07c2e6f9a13", "groups": ["ci"], "used": 4, "expires": now + 30 * 86_400, "open": true}
            ]}));
            s.invitations = serde_json::json!([{"id": "a1b2c3d4e5f6", "name": "dana", "kind": "person", "usesLeft": 1, "maxUses": 1, "expires": now + 3 * 86_400}]);
            s.code_shown = Some(("brave-otter-ruby-314".into(), now + 540));
        }
        "shell" => ui.set_invite_shell(true),
        "nothing" => ui.set_invite_files(false),
        // Another person > Show code: the code, and what it gives.
        "code" | "codedone" => {
            ui.set_make_kind(1);
            ui.set_make_name("".into());
            let here = c.st.borrow().here.clone();
            ui.set_make_gets(wm::invite_gets(1, wm::INVITE_DEFAULT_LENGTH as i32, &here).into());
            if key == "code" {
                ui.set_sheet("mcode".into());
            } else {
                let paired = serde_json::json!({"ok": true, "verb": "add", "label": "dana", "outcome": "paired"});
                let (tone, line) = wm::code_end(Some(0), Some(&paired), false, true, "");
                ui.set_make_tone(tone);
                ui.set_make_line(wm::code_end_gets(tone, line, &ui.get_make_gets()).into());
                ui.set_sheet("mdone".into());
            }
        }
        // My own new device (`add --for device --via code --json`), live:
        // the form, the CLI working, the code it printed, and how it ended.
        "make" | "making" | "mcode" | "mconfirm" | "msign" | "mdone" | "cancelled" => {
            ui.set_make_name("phone".into());
            match key {
                "make" => {}
                "making" => ui.set_sheet("making".into()),
                "mcode" => ui.set_sheet("mcode".into()),
                // The device that used the code asks to be one of yours, in
                // the CLI's words; then the owner key is asked for (here on
                // the phone, with its number).
                "mconfirm" | "msign" => {
                    let q = serde_json::json!({"event": "confirm", "ask": "phone asks to be one of your devices.", "name": "phone",
                        "key": "key 81eb 37bf 5045 2ec5",
                        "compare": "Compare this name and key with the joining device's screen. Yes signs it in with your owner key; a code only proves someone typed it, not whose device it is."});
                    if let wm::CodeLine::Confirm(q) = wm::code_line(&q.to_string()) {
                        show_confirm(ui, &q);
                    }
                    if key == "msign" {
                        ui.set_confirm_yes(true);
                        ui.set_confirm_number(42);
                        ui.set_sheet("msign".into());
                    }
                }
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
        _ => {}
    }
    render_open(ui, &c.st.borrow());
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device page whose device is gone from the list falls back to this
    /// device's page; one still there stays.
    #[test]
    fn a_page_for_a_device_that_is_gone_goes_to_this_device() {
        let mut s = State::new("laptop".into(), 1000);
        s.devices = wm::devices(&serde_json::json!({"data": {"devices": [{"name": "studio", "tier": "FLEET", "online": true, "mesh": "studio.lion", "caps": []}]}}));
        s.sel = "studio".into();
        s.leave_gone_page();
        assert_eq!(s.sel, "studio");
        s.devices.clear();
        s.leave_gone_page();
        assert_eq!(s.sel, "this");
        s.sel = "settings".into();
        s.leave_gone_page();
        assert_eq!(s.sel, "settings", "a page that is not a device stays");
    }

    #[test]
    fn a_read_that_ends_after_a_newer_one_gives_only_what_the_newer_did_not() {
        let mut s = State::new("me".into(), 0);
        let poll = s.begin();
        let after_change = s.begin();
        assert!(s.fresh(Part::Devices, after_change));
        assert!(!s.fresh(Part::Devices, poll), "the older poll would undo the change");
        // The newer read did not ask for the name: the older one still gives it.
        assert!(s.fresh(Part::Me, poll));
        assert!(!s.newest(Part::Devices, poll) && s.newest(Part::Fleet, poll));
        let (a, b) = (s.begin(), s.begin());
        assert!(s.fresh(Part::Devices, a) && s.fresh(Part::Devices, b));
    }

    #[test]
    fn deep_links_only_navigate() {
        assert_eq!(route("device=studio"), ("studio".to_string(), None));
        assert_eq!(route("ask=7"), ("requests".to_string(), Some(7)));
        assert_eq!(route("asks"), ("requests".to_string(), None));
        assert_eq!(route(""), ("this".to_string(), None));
        assert_eq!(route("ask=x"), ("this".to_string(), None), "a malformed id opens This Mac");
        assert_eq!(route("code"), ("letin".to_string(), None), "Make a code is Let someone in");
    }

    fn signed(id: &str, target: &str) -> wm::Signed {
        wm::Signed {
            request_id: id.into(),
            asker_name: "jane".into(),
            asker_device: "jane".into(),
            asker_kind: ux::Kind::Person,
            verb: ux::Verb::Shell { as_root: false },
            network: None,
            target: target.into(),
            target_is_here: true,
            approve_with: Some("device_key".into()),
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

    #[test]
    fn the_fleet_page_is_left_when_this_device_is_not_the_primary() {
        let mut s = State::new("me".into(), 10_000);
        s.sel = "fleet".into();
        s.fleet = wm::fleet(Some(&serde_json::json!({"credentials": []})), None, None, "This Mac");
        assert!(!s.fleet.here);
        s.leave_fleet_page();
        assert_eq!(s.sel, "this");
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
        owner.approve_with = Some("owner_proof".into());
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
