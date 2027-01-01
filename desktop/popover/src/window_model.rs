//! The app window's data as rows and sentences, pure, so it is tested here.
//! Everything comes from the CLI's `--json`, through the same binary the
//! tray runs:
//! - `devices --json`: the devices, online or not, the held link's route
//!   (`lan`, `direct`, `relay`), and what each may do on this device;
//! - `devices NAME --json` (#964): a device's own view, its lines of who may
//!   do what there, its groups, whether it pauses outsiders;
//! - `status --json`: whether tunlion runs, its version, what happened lately;
//! - `requests --json`: the asks, the signed requests (#964,
//!   `access_requests`) and what ends soon (`crate::model`);
//! - `reach NAME --json`: Check now;
//! - `owner list --json`, `pending list --json`, `join-keys --json`: the Fleet
//!   page, read-only;
//! - `set --json`: every setting, for the curated rows and Advanced.
//!
//! The words are the design's (desktop-window-design.md, section 3): "can
//! use ... for", "via relay", "local", Accept, "Waiting for your OK", "Join
//! keys". Nothing here runs a command or reads a file.

use serde_json::Value;
use tunlion_desktop_common::answer::cap_word;
use tunlion_desktop_common::device_section::{Section, SECTIONS};
use tunlion_desktop_common::request_ux as ux;

/// One device from `devices --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Device {
    /// The name exactly as tunlion knows it: what every action addresses
    /// (never drawn as is).
    pub name: String,
    /// The name as drawn ([`safe_text`]); [`Device::shown`] falls back to it.
    pub label: String,
    /// Set when the drawn name is not the whole name (hidden characters were
    /// removed: "U+200B") or another row draws the same name: the row says
    /// so, so look-alike rows stay apart.
    pub mark: Option<String>,
    /// `commandName`: the name a printed command calls it by, as the CLI's
    /// resolver decides (empty: the CLI gave none, and `name` is used).
    pub command: String,
    /// None: not known here (a device known only from the owner's roster).
    pub online: Option<bool>,
    /// `lan`, `direct` or `relay` while a link is held.
    pub route: Option<String>,
    /// The route in words, as the CLI says it ("local network", "direct",
    /// "relayed"): shown, never computed here.
    pub route_shown: Option<String>,
    /// FLEET, MESH, NEEDS REVIEW, PAIRED, EXTERNAL, EPHEMERAL.
    pub tier: String,
    /// What it may do on this device now (the gate's effective set).
    pub caps: Vec<String>,
    pub last_seen: Option<u64>,
    /// A capability that ends on its own, and when.
    pub cap_ends: Vec<(String, u64)>,
    /// When all its access here ends.
    pub access_until: Option<u64>,
    /// active, expired, revoked...
    pub state: String,
    pub address: String,
    /// Its name inside the owner's mesh (`dvps.lion`).
    pub mesh: String,
    pub ephemeral: bool,
    /// The groups it joined into with a join key (`membership.groups`).
    pub groups: Vec<String>,
    /// What this own device last said of its lockdown (#1089): Some(true)
    /// when it is locked down. Information only.
    pub lockdown: Option<bool>,
    /// A join-key member's own group, as the CLI counted it (`groupOnline`,
    /// `groupTotal` on every member row of the group): shown, never counted
    /// here. None for a device that is not a key member, or an older CLI.
    pub group_online: Option<u32>,
    pub group_total: Option<u32>,
    /// The prefixes it serves now (`routes`, each `{cidr, exit}`): the ones
    /// an owner grant names on it and that it can carry; an `exit` one makes
    /// it an exit node. No interface. Empty when the CLI gives none.
    pub routes: Vec<Network>,
    /// The networks it says it is on (`networks`, from its signed
    /// announce), each with its interface: what a grant could route
    /// through it. Empty when it said none.
    pub networks: Vec<Network>,
    /// Whether it says it can forward traffic (`forwards`): None when it
    /// said nothing. Only a device that forwards is offered as a router.
    pub forwards: Option<bool>,
    /// Its device key (`key`, 64 hex), where the CLI gives it: how this row
    /// meets the names `rules`/`groups --json` use for the same device.
    pub key: String,
    /// `offlineWhy`: the first known failure behind it being offline, as the
    /// CLI decided it (`devices_view::offline_why`); None: none is known.
    pub offline_why: Option<OfflineWhy>,
    /// `canForget`: the CLI offers Forget for it (`device_view::forget_applies`):
    /// `devices forget` then drops this device's record of it and nothing
    /// else. Rendered, never decided here.
    pub can_forget: bool,
    /// `details`: its Details rows as the CLI says them
    /// (`device_section::detail_rows`): label, words, and a time to write
    /// after them.
    pub details: Vec<(String, String, Option<u64>)>,
}

/// Why a device is offline, as the CLI says it (`offlineWhy.kind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineWhy {
    /// tunlion is not running on this device.
    NotRunning,
    /// The daemon here did not answer (timed out, or its answer could not
    /// be read): the CLI's sentence for why.
    NoAnswer(String),
    /// This device is off the tunlion server, in this signaling state.
    OffServer(String),
    /// The device refused its last link with this one: why, and when.
    Refused { reason: String, at: Option<u64> },
    /// Its access here is in this state, not active.
    Access(String),
}

impl OfflineWhy {
    /// `offlineWhy` from a `devices --json` row; None for none, or a kind
    /// this build does not know (it then claims no failure).
    pub fn of(v: &Value) -> Option<OfflineWhy> {
        let text = |k: &str| safe_text(v[k].as_str().unwrap_or_default());
        Some(match v["kind"].as_str()? {
            "not_running" => OfflineWhy::NotRunning,
            "no_answer" => OfflineWhy::NoAnswer(text("reason")),
            "off_server" => OfflineWhy::OffServer(text("state")),
            "refused" => OfflineWhy::Refused { reason: text("reason"), at: v["at"].as_u64().filter(|t| *t > 0) },
            "access" => OfflineWhy::Access(text("state")),
            _ => return None,
        })
    }
}

/// One network a device says it is on: its prefix and the interface it is
/// on (`eth0`), the interface empty when not given.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Network {
    pub cidr: String,
    pub iface: String,
    /// An exit prefix, as the CLI's JSON says (`exit`, the core's rule):
    /// never decided here from the text.
    pub exit: bool,
}

/// Text another device chose (its name, its mesh name, its groups), made
/// safe to draw: control and format characters (escapes, carriage returns,
/// bidi overrides and isolates, zero-width marks) removed, trimmed, at most
/// 64 characters. The core's `own_enrol::claimed_name` rule. A name that
/// needed cleaning is addressed by its cleaned form, so it fails safe (no
/// such device) rather than reaching a look-alike. Pure.
pub fn safe_text(raw: &str) -> String {
    tunlion_desktop_common::safe_text(raw)
}

/// The characters [`safe_text`] removes from `raw`, as code points
/// ("U+200B, U+202E"), at most three named. Pure.
pub fn hidden_chars(raw: &str) -> String {
    let format = |c: char| matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}');
    let mut seen: Vec<char> = vec![];
    for c in raw.chars().filter(|c| c.is_control() || format(*c)) {
        if !seen.contains(&c) {
            seen.push(c);
        }
    }
    let mut words: Vec<String> = seen.iter().take(3).map(|c| format!("U+{:04X}", *c as u32)).collect();
    if seen.len() > 3 {
        words.push(format!("{} more", seen.len() - 3));
    }
    words.join(", ")
}

impl Device {
    /// The name a printed command (`tunlion shell NAME`) calls it by: the
    /// CLI's `commandName`, else the name it is addressed by. Never decided
    /// here (the CLI's `device_names::command_name_in`).
    pub fn command_name(&self) -> &str {
        if self.command.is_empty() { &self.name } else { &self.command }
    }

    /// The name to draw.
    pub fn shown(&self) -> String {
        if self.label.is_empty() { safe_text(&self.name) } else { self.label.clone() }
    }
}

/// Text that is a prefix: digits, hex, `.`, `:`, one `/` and a length.
fn is_prefix(r: &str) -> bool {
    r.len() <= 43
        && r.split_once('/').is_some_and(|(a, n)| !a.is_empty() && a.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':') && !n.is_empty() && n.len() <= 3 && n.chars().all(|c| c.is_ascii_digit()))
}

/// A row's served prefixes (`[{"cidr", "exit"}]`): another device's words,
/// so only text that is a prefix is kept, each once, in the CLI's order.
fn routes(v: &Value) -> Vec<Network> {
    let mut out: Vec<Network> = vec![];
    for r in v.as_array().into_iter().flatten() {
        let Some(cidr) = r["cidr"].as_str().map(str::trim) else { continue };
        if is_prefix(cidr) && !out.iter().any(|o| o.cidr == cidr) {
            out.push(Network { cidr: cidr.to_string(), iface: String::new(), exit: r["exit"].as_bool() == Some(true) });
        }
    }
    out
}

/// A row's networks (`[{"cidr", "iface"}]`): another device's words, so a
/// network is kept only when its cidr is a prefix, in the CLI's order. The
/// interface is made safe to draw and kept short. What is offered of them is
/// `api_types::route_offers`.
fn networks(v: &Value) -> Vec<Network> {
    let mut out: Vec<Network> = vec![];
    for n in v.as_array().into_iter().flatten() {
        let Some(cidr) = n["cidr"].as_str().map(str::trim) else { continue };
        if !is_prefix(cidr) {
            continue;
        }
        let iface: String = safe_text(n["iface"].as_str().unwrap_or_default()).chars().take(16).collect();
        out.push(Network { cidr: cidr.to_string(), iface, exit: n["exit"].as_bool() == Some(true) });
    }
    out
}

/// The prefixes a grant could route through `d`, in the composer's order:
/// what it serves now, then the networks it is on, then, when it can
/// forward, the exit (`0.0.0.0/0`). Each once, with the CLI's `exit`. Pure.
pub fn composer_routes(d: &Device) -> Vec<tunlion_desktop_common::api_types::RouteOffer> {
    let mut out: Vec<tunlion_desktop_common::api_types::RouteOffer> = d
        .routes
        .iter()
        .map(|r| tunlion_desktop_common::api_types::RouteOffer { cidr: r.cidr.clone(), iface: String::new(), exit: r.exit })
        .collect();
    for o in offers_of(d) {
        if !out.iter().any(|x| x.cidr == o.cidr) {
            out.push(o);
        }
    }
    out
}

/// What `d` offers as a router (`api_types::route_offers` of its facts).
fn offers_of(d: &Device) -> Vec<tunlion_desktop_common::api_types::RouteOffer> {
    let nets: Vec<(String, String, bool)> = d.networks.iter().map(|n| (n.cidr.clone(), n.iface.clone(), n.exit)).collect();
    tunlion_desktop_common::api_types::route_offers(&nets, d.forwards == Some(true))
}

/// One "Use ROUTER's network" row on a device's page: the router (its
/// address), the prefix the grant names, and the row's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UseOffer {
    pub router: String,
    pub cidr: String,
    pub exit: bool,
    pub words: String,
}

/// The networks the device on show (`shown`) could use through the others:
/// for each other device that says it forwards, one row per network it is
/// on ("Use studio's network 192.168.1.0/24 (eth0)"), then one "Use studio
/// as exit node". A device that does not forward, or said nothing, is not
/// offered as a router. In the devices' order. Pure.
pub fn use_offers(devices: &[Device], shown: &str) -> Vec<UseOffer> {
    let mut out = vec![];
    for x in devices.iter().filter(|x| x.name != shown) {
        let who = x.shown();
        for o in offers_of(x) {
            let words = tunlion_desktop_common::api_types::route_offer_words(&who, &o);
            out.push(UseOffer { router: x.name.clone(), cidr: o.cidr, exit: o.exit, words });
        }
    }
    out
}

/// The Settings page's exit node picker: its choices (value, label), the
/// one picked, and the line under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPick {
    pub choices: Vec<(String, String)>,
    pub picked: usize,
    pub sub: String,
}

/// The exit node picker, as the CLI's `tunlion set` picker: "None" (writes
/// `exit-node none`), then each router whose exit route this device holds
/// (`l3.exits.allowed` of `status --json`), the one in use marked "in use".
/// The pick is None when the setting is `none`, else the one in use, else
/// the router the setting names, else None. `exits` is `l3.exits` (None: the CLI gave none);
/// `setting` the `exit-node` value. Pure.
pub fn exit_pick(exits: Option<&Value>, setting: Option<&str>) -> ExitPick {
    let allowed: Vec<String> = exits.and_then(|e| e["allowed"].as_array()).into_iter().flatten().filter_map(Value::as_str).map(safe_text).collect();
    let in_use = exits.and_then(|e| e["inUse"].as_str()).map(safe_text);
    let setting = setting.map(safe_text).unwrap_or_default();
    let c = tunlion_desktop_common::api_types::exit_choices(&allowed, in_use.as_deref(), &setting);
    let in_use = in_use.filter(|u| c.rows.iter().skip(1).any(|(v, _)| v == u) && allowed.contains(u));
    let none = setting.eq_ignore_ascii_case("none");
    let named = !(setting.is_empty() || none || setting.eq_ignore_ascii_case("granted"));
    // The line under the picker says what holds now; the choices are the
    // one picker every client shows.
    // Granted, but no router can carry it: the router's own reason, in the
    // words every client shows (`api_types::exit_unusable_words`).
    let unusable: Vec<String> = exits
        .and_then(|e| e["unusable"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|u| Some(tunlion_desktop_common::api_types::exit_unusable_words(&safe_text(u["router"].as_str()?), u["why"].as_str()?)))
        .collect();
    let sub = if c.rows.len() == 1 && !named && !unusable.is_empty() {
        unusable.join(" ")
    } else if c.rows.len() == 1 && !named {
        "No exit node is granted to this device.".to_string()
    } else if none {
        "Internet traffic goes out directly, not through an exit node.".to_string()
    } else if let Some(u) = &in_use {
        format!("Internet traffic goes out through {u}.")
    } else if named {
        format!("{setting} is picked but not in use now.")
    } else {
        "No exit node is in use now.".to_string()
    };
    ExitPick { choices: c.rows, picked: c.picked, sub }
}

/// Whether a Use row on a device page asks the owner instead of opening the
/// composer: the page is this device's own, and `status --json` says it
/// cannot give owner proof (`owner_proof_here` false; absent is not known,
/// and the composer stays). Pure.
pub fn asks_owner(own_page: bool, status: &Value) -> bool {
    own_page && status["owner_proof_here"].as_bool() == Some(false)
}

/// The command that files the ask: the terminal's own, with `--yes` (file
/// it) and `--json`. Pure.
pub fn ask_owner_args(me: &str, router: &str, cidr: &str) -> Vec<String> {
    ["grant", me, &format!("route:{cidr}"), "--on", router, "--yes", "--json"].iter().map(|x| x.to_string()).collect()
}

/// What was asked, in the words the owner's card shows it with
/// (`request_ux::signed_title`); `exit` is the offer's (the CLI's). Pure.
pub fn ask_owner_title(me: &str, router: &str, cidr: &str, exit: bool) -> String {
    ux::signed_title(me, ux::Verb::Route { exit }, router, Some(cidr))
}

/// `devices --json` (`{"data":{"devices":[...]}}`).
pub fn devices(v: &Value) -> Vec<Device> {
    let list = v.pointer("/data/devices").and_then(Value::as_array);
    let mut out: Vec<Device> = list
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let shown = d["name"].as_str()?.to_string();
            if shown.is_empty() {
                return None;
            }
            // A join-key member is shown by the name it says it has and
            // addressed by its key name: commands use `keyName`.
            let name = d["keyName"].as_str().filter(|k| !k.is_empty()).unwrap_or(&shown).to_string();
            let label = tunlion_desktop_common::plain_keys(&safe_text(&shown));
            let removed = hidden_chars(&shown);
            let label = if label.is_empty() { "(unnamed)".to_string() } else { label };
            let mut cap_ends: Vec<(String, u64)> =
                d["capEnds"].as_object().into_iter().flatten().filter_map(|(k, t)| Some((k.clone(), t.as_u64()?))).collect();
            cap_ends.sort();
            Some(Device {
                name,
                label,
                mark: (!removed.is_empty()).then(|| format!("Its name has hidden characters ({removed}).")),
                command: d["commandName"].as_str().unwrap_or_default().to_string(),
                online: d["online"].as_bool(),
                route: d["route"].as_str().map(str::to_string),
                route_shown: d["routeShown"].as_str().map(str::to_string),
                tier: d["tier"].as_str().unwrap_or_default().to_string(),
                caps: d["caps"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(str::to_string)).collect(),
                last_seen: d["lastSeen"].as_u64(),
                cap_ends,
                access_until: d["accessUntil"].as_u64(),
                state: d["state"].as_str().unwrap_or("active").to_string(),
                address: d["address"].as_str().unwrap_or_default().to_string(),
                mesh: safe_text(d["mesh"].as_str().unwrap_or_default()),
                ephemeral: d["ephemeral"].as_bool().unwrap_or(false),
                groups: d.pointer("/membership/groups").and_then(Value::as_array).into_iter().flatten().filter_map(|g| g.as_str().map(safe_text)).filter(|g| !g.is_empty()).collect(),
                lockdown: d["lockdown"].as_bool(),
                group_online: d["groupOnline"].as_u64().map(|n| n as u32),
                group_total: d["groupTotal"].as_u64().map(|n| n as u32),
                routes: routes(&d["routes"]),
                networks: networks(&d["networks"]),
                forwards: d["forwards"].as_bool(),
                key: d["key"].as_str().filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit())).unwrap_or_default().to_ascii_lowercase(),
                offline_why: OfflineWhy::of(&d["offlineWhy"]),
                can_forget: d["canForget"].as_bool().unwrap_or(false),
                details: d["details"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|r| Some((safe_text(r["label"].as_str()?), safe_text(r["value"].as_str().unwrap_or_default()), r["at"].as_u64())))
                    .collect(),
            })
        })
        .collect();
    // Two rows that draw the same name are both marked.
    for i in 0..out.len() {
        let same = out.iter().enumerate().any(|(j, o)| j != i && o.label.to_lowercase() == out[i].label.to_lowercase());
        if same && out[i].mark.is_none() {
            out[i].mark = Some("Another device shows the same name.".to_string());
        }
    }
    // Alphabetical and stable: rows never reorder on a poll, so the row
    // under the pointer and the focus never move (design section 4).
    out.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()).then(a.name.cmp(&b.name)));
    out
}

/// One of your own devices (enrolled in your fleet, on its roster, for a
/// while, or through a join key), rather than a person: people are listed
/// apart, with a person mark.
pub fn is_mine(d: &Device) -> bool {
    is_key_member(d) || section(d).is_some_and(|s| s.is_own())
}

/// The section the CLI filed `d` under (its `tier` word), by the one shared
/// reading of that word (`device_section::Section::from_word`).
pub fn section(d: &Device) -> Option<Section> {
    Section::from_word(&d.tier)
}

/// One of your devices the owner froze: the CLI lists it under FLEET with
/// `state` "frozen" (`device_view::row_tier`, `device_access_json`). Its
/// row says so in place of its route.
pub fn is_frozen(d: &Device) -> bool {
    d.state == "frozen"
}

/// A device that joined through a join key and has no record here: known
/// by its key name only (P6), so it is listed in its group, not by name.
pub fn is_key_member(d: &Device) -> bool {
    d.tier == "KEY"
}

/// How long ago, in words (W7; the devices view's `ago_words`).
pub fn ago(secs: u64) -> String {
    match secs {
        0..=59 => "just now".into(),
        60..=119 => "1 minute ago".into(),
        120..=3599 => format!("{} minutes ago", secs / 60),
        3600..=7199 => "1 hour ago".into(),
        7200..=86_399 => format!("{} hours ago", secs / 3600),
        86_400..=172_799 => "1 day ago".into(),
        _ => format!("{} days ago", secs / 86_400),
    }
}

/// A length in words, rounded up (the devices view's `span_words`).
pub fn span_words(secs: u64) -> String {
    let n = |count: u64, one: &str| if count == 1 { format!("1 {one}") } else { format!("{count} {one}s") };
    match secs {
        0..=60 => "1 minute".into(),
        61..=3599 => n(secs.div_ceil(60), "minute"),
        3600..=86_399 => n(secs.div_ceil(3600), "hour"),
        _ => n(secs.div_ceil(86_400), "day"),
    }
}

/// The status in words, always beside the dot: "online · direct", "online
/// · relayed", "offline · last seen 3 hours ago", "not reached from here
/// yet".
pub fn status_line(d: &Device, now: u64) -> String {
    let lock = if d.lockdown == Some(true) { " · locked down" } else { "" };
    let s = match d.online {
        Some(true) => match d.route_shown.as_deref() {
            Some(w) => format!("online · {w}"),
            None => "online".into(),
        },
        Some(false) => match d.last_seen {
            Some(t) => format!("offline · last seen {}", ago(now.saturating_sub(t))),
            None => "offline".into(),
        },
        None => "not reached from here yet".into(),
    };
    format!("{s}{lock}")
}

/// The sidebar row's one quiet word on the right: "locked down" first,
/// then the route, or when it was last seen.
pub fn short_status(d: &Device, now: u64) -> String {
    // The owner froze it: the CLI's state word, in place of any route.
    if is_frozen(d) {
        return d.state.clone();
    }
    if d.lockdown == Some(true) {
        return "locked down".into();
    }
    match d.online {
        Some(true) => d.route_shown.clone().unwrap_or_else(|| "online".to_string()),
        Some(false) => d.last_seen.map(|t| ago(now.saturating_sub(t))).unwrap_or_else(|| "offline".into()),
        None => "not reached yet".into(),
    }
}

/// One row of the sidebar: a device, or a group of join-key members.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SideRow {
    /// What selecting it selects: the device's name, or `group:...`.
    pub key: String,
    pub name: String,
    /// 1 online, 0 offline, -1 not known here.
    pub online: i32,
    /// 0 a device of yours, 1 a person's, 2 a group.
    pub kind: i32,
    pub right: String,
    /// What it can do here ("files here"), for its spoken label and the
    /// tests; the row itself shows one word.
    pub line: String,
    /// The right word is a warning ("locked down").
    pub warn: bool,
    pub chip: String,
    pub spoken: String,
}

/// The sidebar, in the devices view's order (devices-view-spec 3.2): your
/// devices (offline ones folded apart), temporary devices (folded), people,
/// paired, needs review. Join-key members are one row per group (3.5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sidebar {
    pub own: Vec<SideRow>,
    pub own_off: Vec<SideRow>,
    pub temp: Vec<SideRow>,
    /// Every other section the CLI files devices under (people, paired,
    /// needs review), in the shared order, each under its heading.
    pub others: Vec<(String, Vec<SideRow>)>,
}

impl Sidebar {
    /// Every row's key, in the order shown, the folds as given.
    pub fn order(&self, off_open: bool, temp_open: bool) -> Vec<String> {
        let mut o: Vec<&SideRow> = self.own.iter().collect();
        if off_open {
            o.extend(&self.own_off);
        }
        if temp_open {
            o.extend(&self.temp);
        }
        o.extend(self.others.iter().flat_map(|(_, rows)| rows));
        o.into_iter().map(|r| r.key.clone()).collect()
    }
}

/// A group of join-key members (3.5): temporary or lasting, and its groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyGroup {
    pub key: String,
    pub temporary: bool,
    pub groups: Vec<String>,
    pub members: Vec<Device>,
}

impl KeyGroup {
    /// "8 runners", "1 device".
    pub fn label(&self) -> String {
        let n = self.members.len();
        let one = if self.temporary { "runner" } else { "device" };
        if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") }
    }

    /// How many of the group are online and how many it has, as the CLI
    /// counted them (every member row of a group carries the same two
    /// numbers). `online` is None when no member's presence is known. A group
    /// no count came with (an older CLI) is its member rows, uncounted.
    pub fn counted(&self) -> (Option<usize>, usize) {
        let first = self.members.first();
        let total = first.and_then(|m| m.group_total).map_or(self.members.len(), |t| t as usize);
        (first.and_then(|m| m.group_online).map(|o| o as usize), total)
    }

    /// "group ci", "groups ci, lab", "" for none.
    pub fn groups_words(&self) -> String {
        match self.groups.len() {
            0 => String::new(),
            1 => format!("group {}", self.groups[0]),
            _ => format!("groups {}", self.groups.join(", ")),
        }
    }

    /// "7 of 8 online · group ci · through a join key".
    pub fn detail(&self) -> String {
        let (k, n) = self.counted();
        let k = k.unwrap_or(0);
        let mut parts = vec![];
        if k > 0 && k < n {
            parts.push(format!("{k} of {n} online"));
        }
        let g = self.groups_words();
        if !g.is_empty() {
            parts.push(g);
        }
        parts.push("through a join key".into());
        parts.join(" · ")
    }

    fn row(&self) -> SideRow {
        let (k, n) = self.counted();
        let online = match k {
            Some(k) if k > 0 => 1,
            Some(_) => 0,
            None => -1,
        };
        let k = k.unwrap_or(0);
        let right = if k > 0 && k < n {
            format!("{k} of {n} online")
        } else {
            match online {
                1 => "online".into(),
                0 => "offline".into(),
                _ => "not reached yet".into(),
            }
        };
        SideRow {
            key: self.key.clone(),
            name: self.label(),
            online,
            kind: 2,
            spoken: format!("{}, {}", self.label(), self.detail()),
            right,
            line: String::new(),
            warn: false,
            chip: String::new(),
        }
    }
}

/// The join-key members grouped by (temporary, sorted groups), sorted by
/// their group words.
pub fn key_groups(devs: &[Device]) -> Vec<KeyGroup> {
    let mut out: Vec<KeyGroup> = vec![];
    for d in devs.iter().filter(|d| is_key_member(d)) {
        let mut groups = d.groups.clone();
        groups.sort();
        let key = format!("group:{}:{}", if d.ephemeral { "t" } else { "l" }, groups.join(","));
        match out.iter_mut().find(|g| g.key == key) {
            Some(g) => g.members.push(d.clone()),
            None => out.push(KeyGroup { key, temporary: d.ephemeral, groups, members: vec![d.clone()] }),
        }
    }
    out.sort_by(|a, b| a.groups_words().cmp(&b.groups_words()).then(a.temporary.cmp(&b.temporary)));
    out
}

/// What Forget does, said before it runs: the one-line confirmation.
pub fn forget_confirm_line(name: &str) -> String {
    format!("Forget {name}? This device drops its record of it and refuses its key here. Nothing is revoked or removed anywhere else.")
}

/// `tunlion devices forget -y -- NAME`: the CLI's own forget, confirmed in
/// the window first. `--` keeps a name from being read as an option. Pure.
pub fn forget_argv(name: &str) -> Vec<String> {
    vec!["devices".into(), "forget".into(), "-y".into(), "--".into(), name.into()]
}

/// One named service, as the CLI lists it (`status --json` `services`, the
/// core's `services_view` rows): the name to open it by and the core's words
/// for where it is and who may use it. The window decides none of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub said: String,
    pub port: u16,
    pub mine: bool,
    pub usable: bool,
    pub device_key: String,
}

fn service_of(v: &Value) -> Option<Service> {
    Some(Service {
        name: safe_text(v["name"].as_str()?),
        said: safe_text(v["said"].as_str().unwrap_or("")),
        port: u16::try_from(v["port"].as_u64()?).ok()?,
        mine: v["mine"].as_bool() == Some(true),
        usable: v["usable"].as_bool() == Some(true),
        device_key: v["device_key"].as_str().unwrap_or("").to_string(),
    })
}

/// Every service `status --json` lists. Pure.
pub fn services(status: &Value) -> Vec<Service> {
    status["services"].as_array().map(|a| a.iter().filter_map(service_of).collect()).unwrap_or_default()
}

/// The services on the device with key `key` (hex). Pure.
pub fn services_on(all: &[Service], key: &str) -> Vec<Service> {
    all.iter().filter(|s| !key.is_empty() && s.device_key.eq_ignore_ascii_case(key)).cloned().collect()
}

/// What `expose --list --json` found listening here that could be shared,
/// each under the name it would be shared as. Pure.
pub fn found(list: &Value) -> Vec<Service> {
    list["found"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| {
                    let port = u16::try_from(v["port"].as_u64()?).ok()?;
                    Some(Service { name: safe_text(v["name"].as_str()?), said: format!("port {port}"), port, mine: true, ..Service::default() })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The address a service opens at: its name, no port (the front door
/// implies it). Pure.
pub fn service_url(name: &str) -> String {
    format!("http://{name}/")
}

/// `tunlion expose PORT NAME --peer mine`: share a port under a name with
/// every one of your devices, the CLI's own share. Pure.
pub fn share_argv(port: u16, name: &str) -> Vec<String> {
    vec!["expose".into(), port.to_string(), name.into(), "--peer".into(), "mine".into()]
}

/// `tunlion expose PORT`: share a port under the name the CLI suggests, with
/// every one of your devices. Pure.
pub fn share_port_argv(port: u16) -> Vec<String> {
    vec!["expose".into(), port.to_string(), "--peer".into(), "mine".into()]
}

/// `tunlion expose PORT NAME`: rename a share; who may use it stays. Pure.
pub fn rename_argv(port: u16, name: &str) -> Vec<String> {
    vec!["expose".into(), port.to_string(), name.into()]
}

/// `tunlion expose PORT --off --yes`: stop sharing, confirmed in the window.
/// Pure.
pub fn stop_argv(port: u16) -> Vec<String> {
    vec!["expose".into(), port.to_string(), "--off".into(), "--yes".into()]
}

pub fn side_row(d: &Device, now: u64) -> SideRow {
    let status = status_line(d, now);
    let line = row_line(d);
    SideRow {
        key: d.name.clone(),
        name: d.shown(),
        online: match d.online {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        },
        kind: if is_mine(d) { 0 } else { 1 },
        spoken: format!("{}, {status}, {line}", d.shown()),
        line: d.mark.clone().unwrap_or(line),
        right: short_status(d, now),
        warn: d.lockdown == Some(true) || is_frozen(d),
        chip: end_chip(d, now),
    }
}

/// The sidebar from `devices --json`, with `filter` applied to names (and
/// a group's label and group names). Pure.
pub fn sidebar(devs: &[Device], filter: &str, now: u64) -> Sidebar {
    let f = filter.to_lowercase();
    let hit = |n: &str| f.is_empty() || n.to_lowercase().contains(&f);
    let mut sb = Sidebar::default();
    for d in devs.iter().filter(|d| !is_key_member(d) && hit(&d.shown())) {
        let r = side_row(d, now);
        // The CLI's section, rendered: yours (offline ones folded), the
        // temporary ones folded, then each other section under the heading
        // the CLI gives it. A word no section has is shown under that word.
        let heading = match section(d) {
            Some(Section::Fleet) if d.online == Some(false) => {
                sb.own_off.push(r);
                continue;
            }
            Some(Section::Fleet) => {
                sb.own.push(r);
                continue;
            }
            Some(Section::Ephemeral) => {
                sb.temp.push(r);
                continue;
            }
            Some(s) => s.heading().to_string(),
            None => d.tier.clone(),
        };
        match sb.others.iter_mut().find(|(h, _)| *h == heading) {
            Some((_, rows)) => rows.push(r),
            None => sb.others.push((heading, vec![r])),
        }
    }
    // In the shared section order (`device_section::SECTIONS`).
    sb.others.sort_by_key(|(h, _)| SECTIONS.iter().position(|s| s.heading() == h).unwrap_or(SECTIONS.len()));
    for g in key_groups(devs) {
        if !(hit(&g.label()) || g.groups.iter().any(|x| hit(x)) || g.members.iter().any(|m| hit(&m.shown()))) {
            continue;
        }
        let r = g.row();
        match (g.temporary, r.online) {
            (true, _) => sb.temp.push(r),
            (false, 0) => sb.own_off.push(r),
            (false, _) => sb.own.push(r),
        }
    }
    sb
}

/// A device page's "at a glance" facts: Route, Latency (from the last
/// Check connection), Last seen (offline only). Pure.
pub fn glance(d: &Device, rtt_ms: Option<u64>, now: u64) -> Vec<(String, String)> {
    let mut f = vec![];
    match d.online {
        Some(true) => {
            if let Some(w) = d.route_shown.as_deref() {
                f.push(("Route".into(), crate::upper_first(w)));
            }
            if let Some(ms) = rtt_ms {
                f.push(("Latency".into(), format!("{ms} ms")));
            }
        }
        Some(false) => {
            if let Some(t) = d.last_seen {
                f.push(("Last seen".into(), format!("{} ({})", when_words(t, now), ago(now.saturating_sub(t)))));
            }
        }
        None => f.push(("Route".into(), "Not reached from here yet".into())),
    }
    f
}

/// The addresses a device page lets you copy: its name on your mesh and
/// its address there. Pure.
pub fn addresses(d: &Device) -> Vec<(String, String)> {
    let mut f = vec![];
    if !d.mesh.is_empty() {
        f.push(("Name on your mesh".into(), d.mesh.clone()));
    }
    if !d.address.is_empty() {
        f.push(("Address".into(), d.address.clone()));
    }
    f
}

/// A time in words (W7): `15:35` today, `Thu 10 Dec 15:35` this year, the
/// year added otherwise. Local time.
pub fn when_words(at: u64, now: u64) -> String {
    use chrono::{Datelike, TimeZone};
    let (Some(a), Some(n)) = (chrono::Local.timestamp_opt(at as i64, 0).single(), chrono::Local.timestamp_opt(now as i64, 0).single()) else {
        return String::new();
    };
    if a.date_naive() == n.date_naive() {
        a.format("%H:%M").to_string()
    } else if a.year() == n.year() {
        a.format("%a %-d %b %H:%M").to_string()
    } else {
        a.format("%a %-d %b %Y %H:%M").to_string()
    }
}

/// A device's caps in words: "files, folders", or "nothing".
pub fn caps_words(caps: &[String]) -> String {
    if caps.is_empty() {
        return "nothing".into();
    }
    sorted_caps(caps).iter().map(|c| cap_word(c)).collect::<Vec<_>>().join(", ")
}

/// The sidebar row's line: what it can do here ("files, folders here"),
/// or "nothing here".
pub fn row_line(d: &Device) -> String {
    if d.caps.is_empty() { "nothing here".into() } else { format!("{} here", caps_words(&d.caps)) }
}

/// The order verbs are listed in.
const VERBS: [&str; 4] = ["transfer", "mount", "shell", "connect"];

fn sorted_caps(caps: &[String]) -> Vec<String> {
    let mut c = caps.to_vec();
    c.sort_by_key(|c| VERBS.iter().position(|v| v == c).unwrap_or(VERBS.len()));
    c
}

/// When a capability of `d` ends: its own end, else the end of all its
/// access here.
pub fn cap_end(d: &Device, cap: &str) -> Option<u64> {
    d.cap_ends.iter().find(|(c, _)| c == cap).map(|(_, t)| *t).or(d.access_until)
}

/// The earliest end of anything `d` holds here.
pub fn first_end(d: &Device) -> Option<u64> {
    d.caps.iter().filter_map(|c| cap_end(d, c)).min()
}

/// A time as the window shows it: "15:30" today, "tomorrow 14:35", "11 Dec"
/// later, in local time. Tabular figures do the rest.
pub fn when_word(t: u64, now: u64) -> String {
    use chrono::TimeZone;
    let (Some(at), Some(n)) = (chrono::Local.timestamp_opt(t as i64, 0).single(), chrono::Local.timestamp_opt(now as i64, 0).single()) else {
        return String::new();
    };
    let days = (at.date_naive() - n.date_naive()).num_days();
    match days {
        0 => at.format("%H:%M").to_string(),
        1 => format!("tomorrow {}", at.format("%H:%M")),
        _ => at.format("%-d %b").to_string(),
    }
}

/// "until 15:30".
pub fn until_word(t: u64, now: u64) -> String {
    format!("until {}", when_word(t, now))
}

/// The accent chip beside a row: its end, when that is under 24 h away.
pub fn end_chip(d: &Device, now: u64) -> String {
    match first_end(d) {
        // Under 24 h the time alone is unambiguous, and short: the chip sits
        // beside the name in a narrow row ("tomorrow 08:35" took its room).
        Some(t) if t > now && t - now < 86_400 => local(t, "%H:%M"),
        _ => String::new(),
    }
}

/// Ends within the hour: "ending soon", and listed under Requests.
pub fn ending_soon(t: u64, now: u64) -> bool {
    t > now && t - now <= 3600
}

/// One "X can use Y for: ..." line, in its parts so the names are bold.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plain {
    pub subj: String,
    pub obj: String,
    pub caps: String,
    /// After the caps, quiet: "no end set", "ended 14:35".
    pub extra: String,
    /// The end, in the accent: "until 18:00 · ending soon".
    pub chip: String,
}

/// The device page's plain lines, both directions (design section 3):
/// "studio can use this Mac for: files, folders" and "This Mac can use
/// studio for: ...". The second needs the device's own view (`devices NAME
/// --json`, #964); without it the line is left out, never guessed.
pub fn plain_lines(d: &Device, here: &str, theirs: Option<&[String]>, now: u64) -> Vec<Plain> {
    let mut out = vec![];
    let ends: Vec<u64> = d.caps.iter().filter_map(|c| cap_end(d, c)).collect();
    let (extra, chip) = match ends.iter().min() {
        _ if d.caps.is_empty() => (String::new(), String::new()),
        None => ("no end set".to_string(), String::new()),
        Some(&t) => (String::new(), format!("{}{}", until_word(t, now), if ending_soon(t, now) { " · ending soon" } else { "" })),
    };
    out.push(Plain { subj: d.shown(), obj: here.to_lowercase_first(), caps: caps_words(&d.caps), extra, chip });
    if let Some(t) = theirs {
        out.push(Plain { subj: here.to_string(), obj: d.shown(), caps: caps_words(t), extra: String::new(), chip: String::new() });
    }
    out
}

use ux::CaseFirst;

/// What this device can use on `name`, from that device's own view
/// (`devices NAME --json`, #964): the verbs whose line is on and names this
/// device, your devices, or everyone. None when the CLI has no such view.
pub fn their_caps(view: &Value, me: &str) -> Option<Vec<String>> {
    let lines = view["lines"].as_array()?;
    let mut out = vec![];
    for l in lines {
        if l["state"].as_str() == Some("off") {
            continue;
        }
        let names_me = l["who"].as_array().into_iter().flatten().any(|w| {
            let g = w["grantee"].as_str().unwrap_or_default();
            g == me || g == "your devices" || g == "everyone"
        });
        if names_me && let Some(s) = l["subject"].as_str() {
            out.push(match s {
                "files" => "transfer".to_string(),
                "folders" => "mount".to_string(),
                other => other.to_string(),
            });
        }
    }
    Some(out)
}

/// The groups in a device's own view (#964), "servers, home".
pub fn view_groups(view: &Value) -> String {
    view["groups"].as_array().into_iter().flatten().filter_map(Value::as_str).map(safe_text).filter(|g| !g.is_empty()).collect::<Vec<_>>().join(", ")
}

/// The reachability sentence: the first check that fails, in order
/// (design section 1, journey 4). `running` is false when tunlion does not
/// run here; `paused` when the device pauses outsiders (#964's view).
pub fn reach_sentence(d: &Device, here: &str, running: bool, paused: bool, now: u64) -> String {
    if !running {
        return format!("tunlion isn't running on {}.", here.to_lowercase_first());
    }
    match d.online {
        Some(false) | None => {
            return match d.last_seen {
                Some(t) => format!("{} has been offline since {}.", d.shown(), local(t, "%-d %b %H:%M")),
                None => format!("{} hasn't been seen from {}.", d.shown(), here.to_lowercase_first()),
            };
        }
        Some(true) => {}
    }
    if paused {
        return format!("{} is pausing outsiders: it hasn't heard from your devices lately.", d.shown());
    }
    let _ = now;
    match d.route.as_deref() {
        Some("relay") => format!("{} is online through the relay: it works, but slower.", d.shown()),
        Some("lan") => "Reachable on your local network.".into(),
        Some(_) => "Reachable directly.".into(),
        None => format!("{} is online. No link is held right now.", d.shown()),
    }
}

/// What this device knows of another that is offline, from what the CLI
/// read (`devices --json`, `status --json`), never more.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Offline {
    /// When it was last seen from here ("Last seen from this Mac Thu 10 Dec
    /// 15:35 (3 days ago)."), or that it never was.
    pub seen: String,
    /// The reason is a known failure (a `why` that is not "not known").
    pub known: bool,
    pub why: String,
    /// One short next step.
    pub next: String,
}

/// Why `d` is offline, as far as this device knows: the failure the CLI
/// named (`offlineWhy`, its first known one, in its order), in words with
/// its step, else "not known" with the one step that tells. `person`:
/// someone else's device. Pure.
pub fn offline_facts(d: &Device, here: &str, person: bool, now: u64) -> Offline {
    let name = d.shown();
    let here_l = if here.trim().is_empty() { "this device".to_string() } else { here.trim().to_lowercase_first() };
    let seen = match d.last_seen {
        Some(t) => format!("Last seen from {here_l} {} ({}).", when_words(t, now), ago(now.saturating_sub(t))),
        None => format!("{name} hasn't been seen from {here_l}."),
    };
    let known = |why: String, next: String| Offline { seen: seen.clone(), known: true, why, next };
    match &d.offline_why {
        Some(OfflineWhy::NotRunning) => {
            return known(format!("tunlion isn't running on {here_l}, so it can't reach {name}."), "Start tunlion from its menu bar icon.".into());
        }
        Some(OfflineWhy::NoAnswer(reason)) => {
            let reason = reason.trim_end_matches('.');
            let reason = if reason.is_empty() { "it did not answer".to_string() } else { reason.to_string() };
            return known(format!("tunlion on {here_l} did not answer ({reason}), so whether it can reach {name} is not known."), "Restart tunlion from its menu bar icon.".into());
        }
        Some(OfflineWhy::OffServer(state)) => {
            return known(
                format!("{} is off the tunlion server ({state}), so it can't find {name}.", crate::upper_first(&here_l)),
                format!("Check {here_l}'s internet connection."),
            );
        }
        Some(OfflineWhy::Refused { reason, at }) => {
            let why = reason.trim_end_matches('.');
            let at = at.map(|t| format!(" at {}", local(t, "%H:%M"))).unwrap_or_default();
            let why = if why.is_empty() { String::new() } else { format!(": {why}") };
            return known(format!("{} refused its last link with {name}{at}{why}.", crate::upper_first(&here_l)), format!("Update tunlion on {name} and open it."));
        }
        Some(OfflineWhy::Access(state)) => {
            return known(format!("Its access here is {state}, so {here_l} doesn't link to it."), String::new());
        }
        None => {}
    }
    Offline {
        seen,
        known: false,
        why: format!("Why is not known: {here_l} has had no word from it."),
        next: if person { format!("Ask them to open tunlion on {name}.") } else { format!("Open tunlion on {name}.") },
    }
}

/// What Check now found, from `reach NAME --json` (None: it did not answer
/// in time). (kind, line): 2 reached directly, 3 still via relay, 4 no
/// answer.
pub fn reach_result(name: &str, v: Option<&Value>, waited_secs: u64) -> (i32, String) {
    let Some(v) = v else { return (4, format!("No answer from {name} in {waited_secs} s.")) };
    let d = &v["data"];
    if v["ok"].as_bool() != Some(true) {
        return (4, format!("No answer from {name} in {waited_secs} s."));
    }
    let ms = d["rtt_ms"].as_u64().or_else(|| d["connect_ms"].as_u64());
    if d["direct"].as_bool() == Some(true) {
        return (2, match ms {
            Some(ms) => format!("Reached {name} directly in {ms} ms."),
            None => format!("Reached {name} directly."),
        });
    }
    (3, "Still on a relay. Everything stays end-to-end encrypted.".into())
}

/// What Check now found, from how `reach NAME --json` ended: its answer
/// ([`reach_result`]), its refusal in its own words, or why this device's
/// tunlion gave no answer (never said as the device not answering). Pure.
pub fn reach_reply(name: &str, r: &tunlion_desktop_common::DaemonReply<Value>, waited_secs: u64) -> (i32, String) {
    use tunlion_desktop_common::DaemonReply;
    match r {
        DaemonReply::Answered(v) => reach_result(name, Some(v), waited_secs),
        DaemonReply::Refused(why) => (4, format!("Couldn't reach {name}: {}.", why.trim_end_matches('.'))),
        DaemonReply::NoAnswer(n) => (4, format!("Couldn't check {name}: {n}.")),
    }
}

/// The link a code joins with (what Copy link copies and the QR holds).
pub fn code_link(code: &str) -> String {
    format!("https://tunlion.autumated.com/#code={code}")
}

/// How Make a join key gets the owner's OK on this device: the CLI's own
/// rule for `join-key create --json` (auth_keys, no terminal). The owner's
/// phone first when one can receive the ask (`requests --json`
/// `phone_available`), then this device's Touch ID owner key (`owner list
/// --json` `touchid_offered`, the CLI's `offered_touchid_key`); with neither
/// the CLI refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyWay {
    /// The phone; `touchid`: Touch ID here as well.
    Phone { touchid: bool },
    TouchId,
    /// Neither: the CLI would refuse, so the window offers no button.
    Refused,
}

/// Pure.
pub fn key_way(phone: bool, touchid: bool) -> KeyWay {
    match (phone, touchid) {
        (true, touchid) => KeyWay::Phone { touchid },
        (false, true) => KeyWay::TouchId,
        (false, false) => KeyWay::Refused,
    }
}

/// The dialog's sentence for `way`, said before the click. `mac`: a Touch ID
/// key can be added on this device (`owner add --passkey` makes one on a
/// Mac). Pure.
pub fn key_way_line(way: KeyWay, mac: bool) -> &'static str {
    match way {
        KeyWay::Phone { touchid: true } => "Making it asks your phone, or Touch ID here.",
        KeyWay::Phone { touchid: false } => "Making it asks your phone.",
        KeyWay::TouchId => "Making it asks for Touch ID.",
        KeyWay::Refused if mac => {
            "This Mac has no Touch ID owner key, so it can't make a join key. Add one in Terminal: tunlion owner add --passkey (one touch and your recovery phrase)."
        }
        KeyWay::Refused => "A join key is made here only with your phone's OK, and no phone can be asked now. Make it in a terminal: tunlion join-key create",
    }
}

/// Why a join key was not made, in one sentence: the CLI's reason (C4: a
/// command only where the window cannot offer it, and never a key). `mac`
/// as for [`key_way_line`]. Pure.
pub fn key_error(said: &str, mac: bool) -> String {
    let l = said.to_lowercase();
    if l.contains("cancel") {
        return "Not made: the prompt was cancelled. Nothing was created.".into();
    }
    if l.contains("only with touch id") {
        // The CLI found no Touch ID key here: the same words as before the click.
        return key_way_line(KeyWay::Refused, mac).into();
    }
    // The CLI's reason, without its own "refused:" or a repeat of the lead.
    let mut why = said_line(said);
    for lead in ["refused: ", "no join key was made: ", "no join key was made"] {
        if why.get(..lead.len()).is_some_and(|h| h.eq_ignore_ascii_case(lead)) {
            why = why[lead.len()..].trim_start().to_string();
        }
    }
    let why = why.trim_end_matches(['.', ' ']);
    if why.is_empty() {
        "No join key was made.".into()
    } else {
        format!("No join key was made: {why}.")
    }
}

/// The round trip Check connection measured, from `reach NAME --json`
/// (`rtt_ms`, else `connect_ms`). Pure.
pub fn reach_rtt(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    if v["ok"].as_bool() != Some(true) {
        return None;
    }
    v["data"]["rtt_ms"].as_u64().or_else(|| v["data"]["connect_ms"].as_u64())
}

/// A device's facts, folded under Details: the rows the CLI says
/// (`details`, from `device_section::detail_rows`), shown as they come. This
/// window decides none; it only writes a row's time in its own time words
/// (`when_words`). Pure.
pub fn facts(d: &Device, now: u64) -> Vec<(String, String)> {
    d.details
        .iter()
        .map(|(label, value, at)| {
            let when = at.map(|t| when_words(t, now)).unwrap_or_default();
            let said = [value.as_str(), when.as_str()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
            (label.clone(), said)
        })
        .filter(|(_, said)| !said.is_empty())
        .collect()
}

pub(crate) fn local(t: u64, fmt: &str) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(t as i64, 0).single().map(|d| d.format(fmt).to_string()).unwrap_or_default()
}

/// What happened lately, from `status --json`'s `recent` (sends and
/// receives), newest first, at most `max`: ("14:30", "studio sent
/// report.pdf to this Mac").
pub fn recent(status: &Value, here: &str, only: Option<&str>, max: usize) -> Vec<(String, String)> {
    let mut items: Vec<&Value> = status["recent"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| only.is_none_or(|n| r["peer"].as_str() == Some(n)))
        .collect();
    items.sort_by_key(|r| std::cmp::Reverse(r["time"].as_u64().unwrap_or(0)));
    let here = here.to_lowercase_first();
    items
        .into_iter()
        .take(max)
        .map(|r| {
            let file = r["file"].as_str().unwrap_or("a file");
            let peer = r["peer"].as_str().unwrap_or("?");
            let ok = r["ok"].as_bool().unwrap_or(true);
            let line = match (r["direction"].as_str(), ok) {
                (Some("in"), true) => format!("{peer} sent {file} to {here}"),
                (Some("in"), false) => format!("{peer} could not send {file} to {here}"),
                (_, true) => format!("You sent {file} to {peer}"),
                (_, false) => format!("You could not send {file} to {peer}"),
            };
            (r["time"].as_u64().map(|t| local(t, "%H:%M")).unwrap_or_default(), line)
        })
        .collect()
}

/// `status --json`: does tunlion run here, and which version.
///
/// The same answer the tray gives: `DaemonStatus::up`, the one reading of
/// `running`, `responding` and `health` (a stalled daemon's process is alive but
/// it is not running to the person).
pub fn running(status: &Value) -> bool {
    tunlion_desktop_common::parse_status(status).up()
}

pub fn version(status: &Value) -> String {
    status.pointer("/daemon/version").and_then(Value::as_str).unwrap_or_default().to_string()
}

/// "Who can do what here": one line per verb, who may (from `devices
/// --json`), and the end when one holder has one. The "Allowed here"
/// switch is a never on this device (#964, step 4); `live` is false until
/// the CLI can set it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Here {
    pub cap: String,
    pub label: String,
    pub who: String,
    pub chips: Vec<(String, String)>,
    pub nobody: String,
}

pub fn here_lines(devs: &[Device], here: &str, own_view: Option<&Value>, now: u64) -> Vec<Here> {
    let label = |c: &str| match c {
        "transfer" => "Send files",
        "mount" => "Open folders",
        "shell" => "Open a shell",
        _ => "Connect to a service",
    };
    VERBS
        .iter()
        .map(|c| {
            let holders: Vec<&Device> = devs.iter().filter(|d| d.caps.iter().any(|x| x == c)).collect();
            // Your devices are named as a group when every one of them holds it.
            let mine: Vec<&Device> = devs.iter().filter(|d| is_mine(d)).collect();
            let all_mine = !mine.is_empty() && mine.iter().all(|d| d.caps.iter().any(|x| x == c));
            let mut names: Vec<String> = vec![];
            let mut chips = vec![];
            if all_mine {
                names.push("your devices".into());
            }
            for d in holders.iter().filter(|d| !(all_mine && is_mine(d))) {
                names.push(d.shown());
                if let Some(t) = cap_end(d, c).filter(|t| *t > now && *t - now < 86_400) {
                    chips.push((d.shown(), when_word(t, now)));
                }
            }
            // The reason shell is closed comes from this device's own view
            // (#964's `lines[].state`), never assumed.
            let subject = match *c {
                "transfer" => "files",
                "mount" => "folders",
                other => other,
            };
            let closed = own_view
                .and_then(|v| v["lines"].as_array())
                .into_iter()
                .flatten()
                .any(|l| l["subject"].as_str() == Some(subject) && l["state"].as_str() == Some("owner-closed"));
            let nobody = if closed {
                format!("Nobody: {} is your primary device, so {} stays closed unless you open it here.", here.to_lowercase_first(), cap_word(c))
            } else {
                "Nobody.".to_string()
            };
            Here { cap: c.to_string(), label: label(c).into(), who: names.join(", "), chips, nobody }
        })
        .collect()
}

/// Where one line of "Who can do what here" comes from: the devices that
/// hold `cap` here now, each by name (what "your devices" stands for), and
/// the rules (`rules --json`; None where the CLI has none) that grant it
/// on `me` now, as (the rule's key, its sentence). A never-rule grants
/// nothing, and a queued or ended rule does not count. Pure.
pub fn here_sources(devs: &[Device], rules: Option<&[tunlion_desktop_common::access::Rule]>, me: &str, cap: &str) -> (Vec<String>, Vec<(String, String)>) {
    let holders = devs.iter().filter(|d| d.caps.iter().any(|x| x == cap)).map(Device::shown).collect();
    let verb = match cap {
        "transfer" => "files",
        "mount" => "folders",
        other => other,
    };
    let granting = rules
        .into_iter()
        .flatten()
        .filter(|r| !r.never && r.state == "counts" && r.verb == verb && r.on_matches.iter().any(|d| d == me))
        .map(|r| (r.name.clone(), tunlion_desktop_common::access::sentence(r)))
        .collect();
    (holders, granting)
}

/// The words for an ask's verb, in a sentence: "open a shell".
pub fn ask_verb(cap: &str) -> String {
    match cap {
        "shell" => "open a shell".into(),
        "mount" | "folders" => "open folders".into(),
        "transfer" | "files" => "send files".into(),
        "connect" => "connect to a service".into(),
        other => other.replacen(':', " ", 1),
    }
}

/// One signed request (the one request model, `requests --json`'s
/// `access_requests`), in the requests UX spec's field names (section 1):
/// every field a card or the asker's waiting line shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// `request_id`: the request's hash, 64 hex digits.
    pub request_id: String,
    /// `asker_name`: the person's name, or the asking device's.
    pub asker_name: String,
    /// `asker_device`: the asking device's name here.
    pub asker_device: String,
    /// `asker_kind`: `your_device`, `person` or `guest`.
    pub asker_kind: ux::Kind,
    /// `capability` (`shell`, `folders`, `files`, `route`, `exit`) and
    /// `as_root`.
    pub verb: ux::Verb,
    /// `network`: the prefix a `route` or `exit` ask names.
    pub network: Option<String>,
    /// `target`: the device it asks about, by name.
    pub target: String,
    /// `target_is_here`: this device is the target.
    pub target_is_here: bool,
    /// `approve_with`: how this device may approve it (the core's rule);
    /// `None`: it cannot.
    pub approve_with: Option<String>,
    /// `target_headless`: the target has no live acceptance UI (null:
    /// unknown, which routes as headless).
    pub target_headless: Option<bool>,
    /// `target_lockdown`: the target refuses inbound (false until W6).
    pub target_lockdown: bool,
    /// `wants`: the asked length as a `--for` word (`3d`, `never`).
    pub wants: Option<String>,
    /// `asked_at`: the signed `at`, Unix seconds.
    pub asked_at: u64,
    /// `expires_at`: asked_at + the ask's TTL.
    pub expires_at: u64,
    /// `granted_until`: the signed end of an accepted request.
    pub granted_until: Option<u64>,
    /// `answered_on`: the device a counted answer came from, when not this
    /// one.
    pub answered_on: Option<String>,
    /// `holds_until`: the asker already holds this on the target until then.
    pub holds_until: Option<u64>,
    /// The asker's note, verbatim.
    pub note: String,
    /// `mine`: this device asked it (the waiting line).
    pub mine: bool,
    /// `route`: `one_touch`, `target_person`, `primary`, `refused_lockdown`.
    pub route: ux::Route,
    /// `holder_device`: the device that has the card.
    pub holder_device: Option<String>,
    /// `holder_is_mine`: the holder belongs to this device's owner.
    pub holder_is_mine: bool,
    /// `holder_owner_name`: the holder's owner's name, when someone else's.
    pub holder_owner_name: Option<String>,
    /// `holder_online`: null when unknown.
    pub holder_online: Option<bool>,
    /// `proofs`: the credentials at hand here, in one-touch order.
    pub proofs: Vec<String>,
    /// `proof_unavailable`: the first proof exists but cannot run now.
    pub proof_unavailable: Option<String>,
    /// `status`: `pending`, `accepted`, `declined`, `withdrawn`, `expired`,
    /// `superseded`.
    pub status: String,
    /// `accept`: the length one click grants, when the asker named a plain
    /// one.
    pub accept: Option<String>,
}

impl Signed {
    pub fn of(r: &tunlion_desktop_common::api_types::AccessRequest) -> Signed {
        let capability = if r.as_root { ux::Verb::Shell { as_root: true } } else { ux::Verb::any_of(&r.capability) };
        Signed {
            request_id: r.request_id.clone(),
            asker_name: r.asker_name.clone(),
            asker_device: r.asker_device.clone(),
            asker_kind: kind_of(&r.asker_kind),
            verb: capability,
            network: r.network.clone(),
            target: r.target.clone(),
            target_is_here: r.target_is_here,
            approve_with: r.approve_with.clone(),
            target_headless: r.target_headless,
            target_lockdown: r.target_lockdown,
            wants: r.wants.clone(),
            asked_at: r.asked_at,
            expires_at: r.expires_at,
            granted_until: r.granted_until,
            answered_on: r.answered_on.clone(),
            holds_until: r.holds_until,
            note: r.note.clone().unwrap_or_default(),
            mine: r.mine,
            route: route_of(&r.route),
            holder_device: r.holder_device.clone(),
            holder_is_mine: r.holder_is_mine,
            holder_owner_name: r.holder_owner_name.clone(),
            holder_online: r.holder_online,
            proofs: r.proofs.clone(),
            proof_unavailable: r.proof_unavailable.clone(),
            status: r.status.clone(),
            accept: r.accept.clone(),
        }
    }

    /// Is this request still waiting for an answer?
    pub fn pending(&self) -> bool {
        self.status == "pending"
    }

    /// Whether this request puts a card on this device (`api_types::card_here`
    /// over the row's `approve_with`). A refused route has no card (spec
    /// 2.6), and the asker's own requests show the waiting line.
    pub fn card_here(&self) -> bool {
        let wire = tunlion_desktop_common::api_types::card_here;
        wire(self.pending(), self.route == ux::Route::Refused, self.mine, self.approve_with.as_deref(), &self.proofs)
    }

    /// 0: this device answers with its own key. 2: the owner answers with
    /// proof (`api_types::card_kind`).
    pub fn kind(&self) -> i32 {
        tunlion_desktop_common::api_types::card_kind(self.approve_with.as_deref())
    }

    /// A request to use the target's network (a subnet, or as exit node).
    pub fn is_route(&self) -> bool {
        matches!(self.verb, ux::Verb::Route { .. })
    }

    /// The card's title (`ux::signed_title`).
    pub fn title(&self) -> String {
        ux::signed_title(&self.asker_name, self.verb, &self.target, self.network.as_deref())
    }
}

/// The spec's kind word, from the wire word.
pub fn kind_of(kind: &str) -> ux::Kind {
    ux::Kind::of(kind)
}

/// The wire word for a route, as the card's route.
pub fn route_of(to: &str) -> ux::Route {
    match to {
        "one_touch" => ux::Route::OneTouch,
        "primary" => ux::Route::Primary,
        "refused_lockdown" => ux::Route::Refused,
        _ => ux::Route::TargetPerson,
    }
}

/// The proof the card's button names, from `proofs` (one-touch order), and
/// whether it is the file owner key (no prompt; the button names the
/// length). None for a value this build does not know: the card then waits
/// with the fail-closed line, never a guessed prompt.
pub fn proof_of(proofs: &[String]) -> Option<(String, bool)> {
    match proofs.first().map(String::as_str) {
        Some("owner_key_touchid") => Some(("Touch ID".into(), false)),
        Some("owner_key_windows_hello") => Some(("Windows Hello".into(), false)),
        Some("owner_key_file") => Some(("the owner key".into(), true)),
        Some("passkey") => Some(("your passkey".into(), false)),
        _ => None,
    }
}

/// `proof_unavailable`'s code, as the card's line. None when the field is
/// absent; an unknown code is a line too, and the card stays closed
/// (REQ-STALE's fail-closed side).
pub fn proof_unavailable_line(code: Option<&str>) -> Option<&'static str> {
    match code {
        Some("touchid_unavailable") => Some(ux::proof_unavailable("Touch ID")),
        Some("windows_hello_unavailable") => Some(ux::proof_unavailable("Windows Hello")),
        Some("passkey_missing") => Some(ux::proof_unavailable("your passkey")),
        Some(_) => Some(ux::PROOF_UNKNOWN),
        None => None,
    }
}

/// The signed requests in one `requests --json` document.
pub fn signed_requests(report: &Value) -> Vec<Signed> {
    report["access_requests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| serde_json::from_value(r.clone()).ok())
        .filter(|r: &tunlion_desktop_common::api_types::AccessRequest| !r.request_id.is_empty())
        .map(|r: tunlion_desktop_common::api_types::AccessRequest| Signed::of(&r))
        .collect()
}

/// The signed requests in a parsed report.
pub fn signed_requests_report(report: &tunlion_desktop_common::api_types::RequestsReport) -> Vec<Signed> {
    report.access_requests.iter().filter(|r| !r.request_id.is_empty()).map(Signed::of).collect()
}

/// The argv that files a fresh ask for access: `shell <target> --request
/// --for <wants or 1h>`. The original capability and asked length, so
/// "Ask again" re-asks what was asked, never a shell the request did not
/// name; None for a name the CLI would read as a flag, or a capability the
/// CLI has no request path for yet (folders and files: cross-lane).
pub fn ask_again_args(q: &Signed) -> Option<Vec<String>> {
    if !matches!(q.verb, ux::Verb::Shell { as_root: false }) {
        return None;
    }
    ask_args(&q.target, q.wants.as_deref())
}

/// `shell <target> --request --for <wants or 1h>` for a plain target name.
pub fn ask_args(target: &str, wants: Option<&str>) -> Option<Vec<String>> {
    let target = target.trim();
    if !plain_name(target) {
        return None;
    }
    let wants = wants.filter(|w| *w == "never" || tunlion_desktop_common::length::valid_duration(w)).unwrap_or("1h");
    Some(vec!["shell".into(), target.into(), "--request".into(), "--for".into(), wants.into()])
}

/// The asker's line on a device page, and what the page offers next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskerLine {
    pub line: String,
    /// The request still waits: the pulse, and Withdraw.
    pub waiting: bool,
    /// Offer "Ask again" (declined or expired).
    pub ask_again: bool,
}

/// What the asker sees for their own request (spec 2.5), from its status
/// and the holder's name. The granted end comes from `granted_until`.
pub fn asker_line(q: &Signed, holder: &str, now: u64) -> AskerLine {
    let line = |s: String, waiting: bool, ask_again: bool| AskerLine { line: s, waiting, ask_again };
    match q.status.as_str() {
        "accepted" => match q.granted_until {
            Some(t) => line(ux::accepted_asker(holder, q.verb, &q.target, &ux::end_word(t, now)), false, false),
            None => line(ux::Done::Accepted { len: asked_words(q) }.line(), false, false),
        },
        "declined" => line(ux::declined_asker(holder), false, true),
        "withdrawn" => line(ux::WITHDRAWN_RESULT.into(), false, false),
        "expired" => line(ux::expired_asker(holder, q.verb.ttl()), false, true),
        "superseded" => line(ux::SUPERSEDED_RESULT.into(), false, false),
        _ => line(ux::waiting_line(holder), true, false),
    }
}

/// The asked length in words (`3 days`), for a done line; `1 hour` when it
/// named none or no end (the rule's first choice).
fn asked_words(q: &Signed) -> String {
    let lens = tunlion_desktop_common::length::lengths(q.wants.as_deref());
    let pick = tunlion_desktop_common::length::default_pick(q.wants.as_deref());
    ux::len_word(&lens[pick.min(lens.len().saturating_sub(1))].1)
}

/// The holder's name from spec 2.5's table, from the row's own fields.
pub fn holder_word(q: &Signed) -> String {
    ux::holder(q.route, &q.target, q.holder_device.as_deref().unwrap_or_default(), q.holder_is_mine, q.holder_owner_name.as_deref())
}

pub fn ending_what(cap: Option<&str>, caps: &[String]) -> String {
    match cap {
        Some(c) => cap_word(c),
        None => caps.iter().map(|c| cap_word(c)).collect::<Vec<_>>().join(", "),
    }
}

/// The Fleet page, read-only: (label, count, summary). Absent on a device
/// without a live owner key here (absent, not disabled).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fleet {
    pub here: bool,
    /// The CLI offers this device's Touch ID owner key (`owner list --json`
    /// `touchid_offered`): what a join key is made with here.
    pub touchid: bool,
    pub lines: Vec<(String, String, String)>,
    /// Why `add --for device` refuses here, in the CLI's words (`owner list
    /// --json` `own_device_refused`); `None` where it makes a device yours.
    pub own_refused: Option<String>,
}


/// From `owner list --json`, `pending list --json` and `join-keys --json`.
/// Groups are the join keys' groups (a key names the groups its devices
/// join); the rules ("Who can do what") arrive with #964, and until then
/// that line is left out.
/// A pending change in words: the CLI's `sentence` (names, no whole key),
/// or, from an older tunlion, its `summary` with any whole key made short.
fn change_words(item: &Value) -> String {
    match item["sentence"].as_str().filter(|s| !s.is_empty()) {
        Some(s) => safe_text(s),
        None => tunlion_desktop_common::plain_keys(item["summary"].as_str().unwrap_or("a change")),
    }
}

/// The Owner keys line: each live credential in `owner list --json`, by
/// name ("This Mac (device key)", "Touch ID on This Mac", "recovery
/// phrase"). The one reader of a credential's kind and holder; whether this
/// device holds an owner key is the CLI's `owner_key_here`, never decided
/// here. Pure.
fn owner_line(owner: &Value, here: &str) -> String {
    let creds = owner["credentials"].as_array().map(Vec::as_slice).unwrap_or_default();
    creds
        .iter()
        .filter(|c| c["live"].as_bool() == Some(true))
        .map(|c| match (c["kind"].as_str(), c["here"].as_bool() == Some(true)) {
            (Some("device"), true) => format!("{} (device key)", here),
            // This device's passkey: "Touch ID on This Mac".
            (Some("passkey"), true) => format!("{} on {}", c["label"].as_str().unwrap_or("a passkey"), here),
            (Some("phrase"), _) => "recovery phrase".to_string(),
            _ => c["label"].as_str().unwrap_or("a key").to_string(),
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Fleet, only on a device the CLI says holds an owner key it can sign
/// with now (`owner list --json` `owner_key_here`: the device key file, or
/// this Mac's Touch ID key with its helper ready).
pub fn fleet(owner: Option<&Value>, pending: Option<&Value>, keys: Option<&Value>, here: &str) -> Fleet {
    let own_refused = owner.and_then(|o| o["own_device_refused"].as_str()).map(tunlion_desktop_common::clean_line);
    let Some(owner) = owner.filter(|o| o["owner_key_here"] == true) else {
        return Fleet { own_refused, ..Fleet::default() };
    };
    let owner_line = owner_line(owner, here);
    let mut lines = vec![("Owner keys".to_string(), String::new(), owner_line)];
    let items = pending.and_then(|p| p["items"].as_array()).map(Vec::as_slice).unwrap_or_default();
    let first = items.first().map(|i| {
        format!("{} · from {}", change_words(i), safe_text(i["queued_by_name"].as_str().unwrap_or("another device")))
    });
    lines.push((
        "Waiting for your OK".into(),
        if items.is_empty() { String::new() } else { items.len().to_string() },
        first.unwrap_or_else(|| "Nothing waiting".into()),
    ));
    let ks = keys.and_then(|k| k["keys"].as_array()).map(Vec::as_slice).unwrap_or_default();
    let key_words: Vec<String> = ks
        .iter()
        .map(|k| {
            let name = k["name"].as_str().or_else(|| k["key_id"].as_str()).unwrap_or("a key").to_string();
            let used = k["used"].as_u64().unwrap_or(0);
            match k["uses"].as_u64() {
                Some(n) => format!("{name} ({used}/{n} used)"),
                None => format!("{name} (reusable, {used} used)"),
            }
        })
        .collect();
    lines.push((
        "Join keys".into(),
        if ks.is_empty() { String::new() } else { ks.len().to_string() },
        if key_words.is_empty() { "None yet".into() } else { key_words.join(" · ") },
    ));
    let str_list = |v: &Value| v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect::<Vec<String>>();
    let mut groups: Vec<String> = vec![];
    for k in ks {
        let kg = str_list(&k["groups"]);
        for g in &kg {
            if !groups.contains(g) {
                groups.push(g.clone());
            }
        }
    }
    if !groups.is_empty() {
        lines.push(("Groups".into(), groups.len().to_string(), groups.join(", ")));
    }
    Fleet { here: true, touchid: owner["touchid_offered"] == true, lines, own_refused }
}

/// One setting from `set --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Setting {
    pub key: String,
    pub value: String,
    /// default, config, env:VAR.
    pub origin: String,
    pub default: String,
    pub help: String,
    /// bool, enum, path, list, text.
    pub kind: String,
    pub choices: Vec<String>,
    pub per_device: bool,
    pub group: String,
    /// `prefer` only.
    pub strength: String,
    /// Each device's own value: (device, value).
    pub overrides: Vec<(String, String)>,
}

/// `set --json`: the global rows in the registry's order, each with the
/// per-device rows of its key.
pub fn settings(v: &Value) -> Vec<Setting> {
    let rows = v.as_array().map(Vec::as_slice).unwrap_or_default();
    let s = |r: &Value, k: &str| r[k].as_str().unwrap_or_default().to_string();
    let mut out: Vec<Setting> = rows
        .iter()
        .filter(|r| r["scope"].as_str() == Some("global"))
        .map(|r| {
            let choices: Vec<String> = r["choices"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(str::to_string)).collect();
            Setting {
                key: s(r, "key"),
                value: s(r, "value"),
                origin: s(r, "origin"),
                default: s(r, "default"),
                help: s(r, "help"),
                kind: s(r, "kind"),
                choices,
                per_device: r["per_device"].as_bool().unwrap_or(false),
                group: s(r, "group"),
                strength: s(r, "strength"),
                overrides: vec![],
            }
        })
        .collect();
    for r in rows {
        let Some(dev) = r["scope"].as_str().and_then(|s| s.strip_prefix("peer:")) else { continue };
        if let Some(set) = out.iter_mut().find(|x| x.key == r["key"].as_str().unwrap_or_default()) {
            set.overrides.push((dev.to_string(), s(r, "value")));
        }
    }
    out
}

/// The curated rows' keys (design section 2, the owner's Q2): the rest are
/// under Advanced. "Accept files without asking" is `auto-accept`, which
/// arrives with send-as-request; until `set --json` lists it, its row says
/// so and does nothing.
pub const CURATED: [&str; 4] = ["name", "drop-dir", "auto-extract", "relay"];
pub const AUTO_ACCEPT: &str = "auto-accept";
/// The exit node this device uses (`none`, a router, or unset).
pub const EXIT_NODE: &str = "exit-node";

/// The value of `key`, if `set --json` has it.
pub fn value_of<'a>(all: &'a [Setting], key: &str) -> Option<&'a Setting> {
    all.iter().find(|s| s.key == key)
}

/// The `stun` setting as its servers: comma separated, `none` for no server.
pub fn stun_items(v: &str) -> Vec<String> {
    v.split(',').map(str::trim).filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("none")).map(str::to_string).collect()
}

/// The relay choices in words, in the CLI's order.
pub fn relay_word(v: &str) -> &str {
    match v {
        "auto" => "Automatic",
        "always" => "Always use the relay",
        "never" => "Never use the relay",
        other => other,
    }
}

/// A path as people read it: the home directory as `~`.
pub fn home_short(p: &str, home: Option<&str>) -> String {
    match home.filter(|h| !h.is_empty()).and_then(|h| p.strip_prefix(h)) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') => format!("~{rest}"),
        _ => p.to_string(),
    }
}

/// Where a value comes from, as a number for the window: 0 default, 1 the
/// config file, 2 the environment.
pub fn origin_kind(origin: &str) -> i32 {
    match origin {
        "config" => 1,
        o if o.starts_with("env:") => 2,
        _ => 0,
    }
}

/// A value as the window shows it.
pub fn shown(v: &str) -> &str {
    if v.is_empty() { "(none)" } else { v }
}

/// The argv for a change: `set KEY [--peer D] [--hard|--soft] -- VALUE`.
/// The value comes after `--`, so a value is never read as a flag.
pub fn set_args(key: &str, value: &str, device: &str, strength: &str) -> Vec<String> {
    let mut a = vec!["set".to_string(), key.to_string()];
    if !device.is_empty() {
        a.extend(["--peer".to_string(), device.to_string()]);
    }
    if key == "prefer" && matches!(strength, "hard" | "soft") {
        a.push(format!("--{strength}"));
    }
    a.extend(["--".to_string(), value.to_string()]);
    a
}

/// The argv that removes a value: `set KEY --unset [--peer D]`.
pub fn unset_args(key: &str, device: &str) -> Vec<String> {
    let mut a = vec!["set".to_string(), key.to_string(), "--unset".to_string()];
    if !device.is_empty() {
        a.extend(["--peer".to_string(), device.to_string()]);
    }
    a
}

/// "Copy command" for a curated row: what a terminal would run.
pub fn set_command(key: &str, value: &str) -> String {
    format!("tunlion set {key} {}", if value.contains(' ') || value.is_empty() { format!("'{value}'") } else { value.to_string() })
}

/// The device menu's commands: one per verb (every window action is one
/// CLI command, design section 1).
pub fn device_commands(name: &str, person: bool) -> Vec<String> {
    if person {
        return vec![format!("tunlion send <file> --to {name}")];
    }
    vec![format!("tunlion shell {name}"), format!("tunlion send <file> --to {name}"), format!("tunlion mount {name}"), format!("tunlion reach {name} --json")]
}

/// What the CLI said about a change, as one line: its last lines, without
/// colour codes, joined. `set` prints its receipt and the daemon's answer
/// ("applied to the running daemon") on stderr, and an error the same way.
pub fn said_line(said: &str) -> String {
    let lines: Vec<String> = said
        .lines()
        .map(|l| tunlion_desktop_common::answer::plain(l).trim().trim_start_matches(['✓', '✔', '!', '✗']).trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let line = lines.iter().rev().take(2).rev().cloned().collect::<Vec<_>>().join(" · ");
    line.strip_prefix("error: ").map(str::to_string).unwrap_or(line)
}

/// How often the window reads again: every 5 s while focused, every 30 s
/// when not, and not at all while minimized (design section 4, weight).
pub fn poll_every(focused: bool, minimized: bool) -> Option<std::time::Duration> {
    use std::time::Duration;
    match (minimized, focused) {
        (true, _) => None,
        (false, true) => Some(Duration::from_secs(5)),
        (false, false) => Some(Duration::from_secs(30)),
    }
}

/// The OS's word for this device in the sidebar and in sentences.
pub fn this_word() -> &'static str {
    if cfg!(target_os = "macos") {
        "This Mac"
    } else if cfg!(windows) {
        "This PC"
    } else {
        "This computer"
    }
}

/// The owner proof this OS offers in a button ("Confirm with Touch ID"),
/// the one place the window's proof words come from. A Mac holds an owner
/// key behind Touch ID, a Windows PC behind Windows Hello. Linux (and any
/// other OS) has no platform passkey: the CLI signs there with this
/// device's owner key, or a security key when one is plugged in (both owner
/// keys, `owner_proof::prompted_signers`), so the words name the owner key
/// and promise no passkey.
pub fn proof_word() -> &'static str {
    if cfg!(target_os = "macos") {
        "Touch ID"
    } else if cfg!(windows) {
        "Windows Hello"
    } else {
        "your owner key"
    }
}

/// The monospace family this OS ships, for commands and codes: Slint
/// matches a family by name, so the generic "monospace" would fall back to
/// the proportional face.
pub fn mono_family() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(windows) {
        "Consolas"
    } else {
        "DejaVu Sans Mono"
    }
}

/// Quote one argument for a POSIX shell.
pub(crate) fn sh_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:@".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// A full Windows path to an .exe (`C:\...\tunlion.exe` or a UNC path).
/// Pure.
fn windows_exe_path(p: &str) -> bool {
    let b = p.as_bytes();
    let rooted = (b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')) || p.starts_with(r"\\");
    rooted && p.to_ascii_lowercase().ends_with(".exe")
}

/// A plain device name (letters, digits, `.`, `-`, `_`, not starting with
/// `-` or `.`, at most 253 characters): one Windows Terminal can take on
/// its own command line. Pure.
pub fn shell_name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 253 && !n.starts_with(['-', '.']) && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// The toast action that opens Settings when no terminal started.
pub const PICK_TERMINAL: &str = "Open Settings";

/// The terminals Settings offers for "Open a shell in" (the owner's Q4),
/// as (value, label): "System default" (value "") first, then those `found`
/// says are here. Pure: `found` answers for a program name (Linux,
/// Windows) or an app (macOS).
pub fn terminal_choices(os: &str, found: impl Fn(&str) -> bool) -> Vec<(String, String)> {
    let known: &[(&str, &str)] = match os {
        "macos" => &[("Terminal", "Terminal"), ("iTerm", "iTerm")],
        "windows" => &[("wt", "Windows Terminal"), ("cmd", "Command Prompt")],
        _ => &[
            ("gnome-terminal", "GNOME Terminal"),
            ("konsole", "Konsole"),
            ("xfce4-terminal", "Xfce Terminal"),
            ("kitty", "kitty"),
            ("alacritty", "Alacritty"),
            ("foot", "foot"),
            ("wezterm", "WezTerm"),
            ("xterm", "xterm"),
        ],
    };
    let mut out = vec![(String::new(), "System default".to_string())];
    out.extend(known.iter().filter(|(v, _)| found(v)).map(|(v, l)| (v.to_string(), l.to_string())));
    out
}

/// One terminal running `line` (`tl shell NAME`), as (program, args).
/// `args` is the same command without a shell, for Windows.
fn terminal_command(os: &str, term: &str, line: &str, tl: &str, args: &[String]) -> (String, Vec<String>) {
    let sh = |pre: &[&str]| -> Vec<String> { pre.iter().map(|x| x.to_string()).chain(["sh".into(), "-c".into(), line.to_string()]).collect() };
    match (os, term) {
        ("macos", "iTerm") => {
            let script = line.replace('\\', "\\\\").replace('"', "\\\"");
            ("osascript".into(), vec!["-e".into(), format!("tell application \"iTerm\" to create window with default profile command \"{script}\"")])
        }
        ("macos", _) => {
            // AppleScript string: backslash and double quote escaped.
            let script = line.replace('\\', "\\\\").replace('"', "\\\"");
            (
                "osascript".into(),
                vec![
                    "-e".into(),
                    format!("tell application \"Terminal\" to do script \"{script}\""),
                    "-e".into(),
                    "tell application \"Terminal\" to activate".into(),
                ],
            )
        }
        // Windows Terminal splits its command line on `;`: plain words only
        // (terminal_commands_for sends any other to the console below).
        ("windows", "wt") => ("wt".into(), ["new-tab".to_string(), "--title".into(), "tunlion".into(), tl.into()].into_iter().chain(args.iter().cloned()).collect()),
        // tl itself in a new console (spawn_first: CREATE_NEW_CONSOLE): each
        // argument is one CreateProcess argument, never parsed by cmd.
        ("windows", _) => (tl.into(), args.to_vec()),
        (_, "gnome-terminal") => (term.into(), sh(&["--"])),
        (_, "kitty") | (_, "foot") => (term.into(), sh(&[])),
        (_, "wezterm") => (term.into(), sh(&["start", "--"])),
        _ => (term.into(), sh(&["-e"])),
    }
}

/// "Open a shell": the system terminal running `tl shell NAME` (the owner's
/// Q4: the window never hosts a shell, and a setting picks the terminal).
/// (program, args) to try in order: the one picked in Settings (`chosen`),
/// then the OS's usual ones. `tl` is the CLI the tray chose. Pure.
pub fn terminal_commands(os: &str, tl: &str, device: &str, chosen: Option<&str>, env_terminal: Option<&str>) -> Vec<(String, Vec<String>)> {
    // The name alone could read as an option (`--request`): a value is
    // never option-shaped.
    if !arg_value_ok(device) {
        return vec![];
    }
    terminal_commands_for(os, tl, &["shell", device], chosen, env_terminal)
}

/// "Turn lockdown off…": the system terminal running `tl set lockdown off`
/// (this device) or `tl set lockdown off --device NAME` (another of yours),
/// where the CLI asks for the owner's approval (Touch ID or the recovery
/// phrase); it refuses without a terminal. Pure.
pub fn lockdown_off_commands(os: &str, tl: &str, device: Option<&str>, chosen: Option<&str>, env_terminal: Option<&str>) -> Vec<(String, Vec<String>)> {
    match device {
        Some(d) if !arg_value_ok(d) => vec![],
        Some(d) => terminal_commands_for(os, tl, &["set", "lockdown", "off", "--device", d], chosen, env_terminal),
        None => terminal_commands_for(os, tl, &["set", "lockdown", "off"], chosen, env_terminal),
    }
}

/// The CLI command a terminal runs for "Turn lockdown off…", as printed.
pub fn lockdown_off_line(device: Option<&str>) -> String {
    match device {
        Some(d) => format!("tunlion set lockdown off --device {}", sh_quote(d)),
        None => "tunlion set lockdown off".into(),
    }
}

/// A value (a device, group or key name) in a terminal's argv: not empty,
/// no control character, and no leading `-`, which would reach tl as an
/// option. Pure.
fn arg_value_ok(a: &str) -> bool {
    !a.is_empty() && !a.starts_with('-') && !a.chars().any(char::is_control)
}

/// An option the window itself puts in an argv: `--` or `--word[-word]`,
/// lowercase ASCII. Pure.
fn arg_option(a: &str) -> bool {
    a == "--"
        || a.strip_prefix("--").is_some_and(|o| o.starts_with(|c: char| c.is_ascii_lowercase()) && o.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
}

/// The terminal commands for `tl ARGS`. Every argument may have come from
/// outside (a peer's device name, a CLI answer's argv), so each is checked
/// here: a value by [`arg_value_ok`], an option only in [`arg_option`]'s
/// form and never after `--`. Pure.
pub(crate) fn terminal_commands_for(os: &str, tl: &str, args: &[&str], chosen: Option<&str>, env_terminal: Option<&str>) -> Vec<(String, Vec<String>)> {
    // Any argument can come from a peer, and any name opens a shell: sh gets
    // each single-quoted (then AppleScript-escaped on macOS); Windows never
    // runs one through cmd.
    if args.is_empty() {
        return vec![];
    }
    let mut after_sep = false;
    for a in args {
        let ok = if a.starts_with('-') { !after_sep && arg_option(a) } else { arg_value_ok(a) };
        if !ok {
            return vec![];
        }
        after_sep |= *a == "--";
    }
    // Windows runs tl by its full path to the .exe: never a .cmd/.bat shim
    // or a PATHEXT lookup, which cmd would parse again.
    if os == "windows" && !windows_exe_path(tl) {
        return vec![];
    }
    // Windows Terminal splits its command line on `;`: it is offered only
    // when every argument is an option or a plain name.
    let plain = args.iter().all(|a| arg_option(a) || shell_name_ok(a));
    let line = std::iter::once(sh_quote(tl)).chain(args.iter().map(|a| sh_quote(a))).collect::<Vec<_>>().join(" ");
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let mut out = vec![];
    if let Some(t) = chosen.filter(|t| !t.is_empty() && (plain || !(os == "windows" && *t == "wt"))) {
        out.push(terminal_command(os, t, &line, tl, &args));
    }
    let usual: &[&str] = match os {
        "macos" => &["Terminal"],
        "windows" => &["cmd"],
        _ => &["x-terminal-emulator", "gnome-terminal", "konsole", "xterm"],
    };
    if os != "macos" && os != "windows" {
        if let Some(t) = env_terminal.filter(|t| !t.is_empty()) {
            out.push((t.to_string(), vec!["-e".into(), "sh".into(), "-c".into(), line.clone()]));
        }
    }
    for t in usual {
        let c = terminal_command(os, t, &line, tl, &args);
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// The OS's folder dialog for "Received files go to: Choose…", each
/// printing the chosen path on stdout (nothing when cancelled). No toolkit
/// is linked: AppleScript on macOS, PowerShell on Windows, zenity or
/// kdialog on Linux.
pub fn folder_pick_commands(os: &str) -> Vec<(String, Vec<String>)> {
    match os {
        "macos" => vec![("osascript".into(), vec!["-e".into(), "POSIX path of (choose folder with prompt \"Received files go to\")".into()])],
        "windows" => vec![(
            "powershell".into(),
            vec![
                "-NoProfile".into(),
                "-Command".into(),
                "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; if ($d.ShowDialog() -eq 'OK') { $d.SelectedPath }".into(),
            ],
        )],
        _ => vec![
            ("zenity".into(), vec!["--file-selection".into(), "--directory".into(), "--title=Received files go to".into()]),
            ("kdialog".into(), vec!["--getexistingdirectory".into()]),
        ],
    }
}

/// The OS's clipboard command for "Copy command" and "Copy details".
pub fn clipboard_commands(os: &str, wayland: bool) -> Vec<(String, Vec<String>)> {
    match os {
        "macos" => vec![("pbcopy".into(), vec![])],
        "windows" => vec![("clip".into(), vec![])],
        _ if wayland => vec![("wl-copy".into(), vec![])],
        _ => vec![("xclip".into(), vec!["-selection".into(), "clipboard".into()]), ("xsel".into(), vec!["--clipboard".into(), "--input".into()])],
    }
}

// The plans for your own devices, shared with the phone.
pub use tunlion_desktop_common::let_in::{key_plan, own_code_args, plain_name, Plan, INVITE_DEFAULT_LENGTH, INVITE_LENGTHS, INVITE_WHATS, KEY_LENGTHS};
use tunlion_desktop_common::let_in::OwnJoin;

fn here_words(here: &str) -> String {
    if here.trim().is_empty() { "this device".to_string() } else { here.trim().to_lowercase_first() }
}

/// My own new device, someone at it: the code `add --for device` makes, or,
/// where it refuses here, its refusal in its own words (`refused`, the
/// CLI's `own_device_refused`) and nothing to run. Never a guess of another
/// outcome. Pure.
pub fn own_plan(name: &str, refused: Option<&str>) -> Plan {
    match refused {
        Some(words) => Plan { line: words.to_string(), argv: None },
        None => tunlion_desktop_common::let_in::own_plan(name, OwnJoin::Owner),
    }
}

/// What they get, as a clause; "" when nothing is ticked. Pure.
pub fn invite_gets(mask: i32, len: i32, here: &str) -> String {
    tunlion_desktop_common::let_in::invite_gets(mask, len, &here_words(here))
}

/// Another person: a pairing code with the access and the length picked. Pure.
pub fn invite_plan(mask: i32, len: i32, here: &str) -> Plan {
    tunlion_desktop_common::let_in::invite_plan(mask, len, &here_words(here))
}

/// One open code, invitation or join key under Let someone in: what it is,
/// when it ends and what ends it now ("Cancel", "Withdraw", "Revoke").
/// `key`: "code" (this window's own code), "inv:ID" (`add --withdraw ID`),
/// "key:KEY_ID" (`join-key revoke KEY_ID`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenItem {
    pub key: String,
    pub what: String,
    pub sub: String,
    pub action: String,
}

/// Everything that can still let someone in from here, as the CLI lists it:
/// the code this window shows (`code`: the code and when it stops working;
/// a spoken code lives only while its `add` runs, so no other is listed),
/// the outstanding invitations (`devices --json` `data.invitations`) and
/// the join keys still open for joins (`join-keys --json`, `open`). Each
/// with what ends it. Pure.
pub fn open_items(code: Option<(&str, u64)>, devices: Option<&Value>, keys: Option<&Value>, now: u64) -> Vec<OpenItem> {
    let mut out = vec![];
    if let Some((c, until)) = code.filter(|(c, _)| !c.is_empty()) {
        out.push(OpenItem { key: "code".into(), what: format!("Pairing code {c}"), sub: format!("works until {}", when_words(until, now)), action: "Cancel".into() });
    }
    for i in devices.and_then(|d| d.pointer("/data/invitations")).and_then(Value::as_array).into_iter().flatten() {
        let Some(id) = i["id"].as_str().filter(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric())) else { continue };
        let name = i["name"].as_str().map(safe_text).filter(|n| !n.is_empty());
        let kind = match i["kind"].as_str() {
            Some("device") => "a device of yours",
            Some("runner") => "a runner",
            _ => "a person",
        };
        let left = match (&i["usesLeft"], &i["maxUses"]) {
            (Value::Number(n), _) => format!(", {n} use{} left", if n.as_u64() == Some(1) { "" } else { "s" }),
            (_, Value::String(f)) if f == "forever" => ", any number of uses".to_string(),
            _ => String::new(),
        };
        let until = i["expires"].as_u64().map(|t| format!(", until {}", when_words(t, now))).unwrap_or_default();
        out.push(OpenItem {
            key: format!("inv:{id}"),
            what: match name { Some(n) => format!("Invitation file for {n}"), None => format!("Invitation file {id}") },
            sub: format!("For {kind}{left}{until}"),
            action: "Withdraw".into(),
        });
    }
    for k in keys.and_then(|k| k["keys"].as_array()).into_iter().flatten() {
        let Some(id) = k["key_id"].as_str().filter(|x| x.len() == 16 && x.chars().all(|c| c.is_ascii_hexdigit())) else { continue };
        // Open for joins: the CLI says so (`open`); older rows say only
        // revoked and expired.
        let open = k["open"].as_bool().unwrap_or(k["revoked"] != true && k["expired"] != true);
        if !open {
            continue;
        }
        let groups: Vec<String> = k["groups"].as_array().into_iter().flatten().filter_map(Value::as_str).map(safe_text).filter(|g| !g.is_empty()).collect();
        let used = k["used"].as_u64().unwrap_or(0);
        let uses = match k["uses"].as_u64() {
            Some(n) => format!("{used} of {n} used"),
            None => format!("{used} used, any number"),
        };
        let until = k["expires"].as_u64().map(|t| format!(", until {}", when_words(t, now))).unwrap_or_default();
        let what = if k["owned"] == true {
            "Join key for one of your devices".to_string()
        } else if groups.is_empty() {
            "Join key".to_string()
        } else {
            format!("Join key for {}", groups.join(", "))
        };
        out.push(OpenItem { key: format!("key:{id}"), what, sub: format!("{}{until}", crate::upper_first(&uses)), action: "Revoke".into() });
    }
    out
}

/// Withdraw an invitation: `add --withdraw ID --yes --json`. None for an id
/// that is not one. Pure.
pub fn withdraw_args(id: &str) -> Option<Vec<String>> {
    (!id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric())).then(|| ["add", "--withdraw", id, "--yes", "--json"].map(String::from).to_vec())
}

/// Revoke a join key: `join-key revoke KEY_ID --json`; the CLI asks for the
/// owner's proof itself. None for an id that is not one. Pure.
pub fn revoke_key_args(key_id: &str) -> Option<Vec<String>> {
    (key_id.len() == 16 && key_id.chars().all(|c| c.is_ascii_hexdigit())).then(|| ["join-key", "revoke", key_id, "--json"].map(String::from).to_vec())
}

/// Which screen is hidden from screenshots and screen sharing: only one
/// that shows a long-lived secret, a join key (`keyshow`). A pairing code or
/// a guest code is short lived and is often read out or shown over a screen
/// share to the person at the other device, so it is never hidden. Pure.
pub fn capture_protected(sheet: &str) -> bool {
    sheet == "keyshow"
}

/// The line a protected screen shows, so the person knows why a capture of
/// it is blank.
pub const CAPTURE_LINE: &str = "Hidden from screenshots and screen sharing while the key is shown.";

/// The route rules that count now and grant `cidr` (a network, or the
/// exit `0.0.0.0/0` / `::/0`) through `router`: never-rules, queued and
/// ended ones grant nothing.
fn route_rules<'a>(all: &'a [tunlion_desktop_common::access::Rule], router: &'a str, exit: bool, cidr: Option<&'a str>) -> impl Iterator<Item = &'a tunlion_desktop_common::access::Rule> {
    all.iter().filter(move |r| {
        let Some(c) = r.verb.strip_prefix("route:") else { return false };
        !r.never
            && r.state == "counts"
            && r.on_matches.iter().any(|d| d == router)
            && r.exit == exit
            && cidr.is_none_or(|x| x == c)
    })
}

/// A router's network on its page: the prefix and interface, and who may
/// use it through the router now ("Shared with 2 devices", "Allowed: a,
/// b"), from the rules (`rules --json`). Pure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterNet {
    pub cidr: String,
    pub iface: String,
    pub state: String,
    pub sub: String,
    pub shared: bool,
}

/// The networks `router` says it is on, each with who the rules let use it
/// through `router`. Nothing from the rules (no `rules`): who is not known,
/// and the row says so rather than "Not shared". Pure.
pub fn router_nets(d: &Device, rules: Option<&[tunlion_desktop_common::access::Rule]>) -> Vec<RouterNet> {
    composer_routes(d)
        .into_iter()
        .filter(|o| !o.exit)
        .map(|o| {
            let cidr = o.cidr;
            let iface = d.networks.iter().find(|n| n.cidr == cidr).map(|n| n.iface.clone()).unwrap_or_default();
            let Some(all) = rules else {
                return RouterNet { cidr, iface, state: String::new(), sub: "Who may use it shows here with a newer tunlion.".into(), shared: false };
            };
            let mut who: Vec<String> = vec![];
            for r in route_rules(all, &d.name, false, Some(&cidr)) {
                for w in &r.who_matches {
                    if !who.contains(w) {
                        who.push(w.clone());
                    }
                }
            }
            let (state, sub) = match who.len() {
                0 => ("Not shared".to_string(), "No device may use this network yet.".to_string()),
                1 => ("Shared with 1 device".to_string(), format!("Allowed: {}", who[0])),
                n => (format!("Shared with {n} devices"), format!("Allowed: {}", who.join(", "))),
            };
            RouterNet { cidr, iface, state, sub, shared: !who.is_empty() }
        })
        .collect()
}

/// What a "Use ROUTER's network" row says for the device on show
/// (`shown`): "In use" only where the core says so (this device's exit in
/// use, `l3.exits.inUse` of `status --json`), "Granted" where a rule lets
/// it (or, for this device's exit, `l3.exits.allowed`), else "" (the row
/// offers Use). `me`: this device. Pure.
pub fn use_state(u: &UseOffer, rules: Option<&[tunlion_desktop_common::access::Rule]>, shown: &str, me: &str, exits: Option<&Value>) -> String {
    if u.exit && shown == me {
        let in_use = exits.and_then(|e| e["inUse"].as_str()).is_some_and(|x| x == u.router);
        let allowed = exits.and_then(|e| e["allowed"].as_array()).into_iter().flatten().any(|x| x.as_str() == Some(u.router.as_str()));
        if in_use && allowed {
            return "In use".into();
        }
        if allowed {
            return "Granted".into();
        }
    }
    let granted = rules.is_some_and(|all| route_rules(all, &u.router, u.exit, (!u.exit).then_some(u.cidr.as_str())).any(|r| r.who_matches.iter().any(|w| w == shown)));
    if granted { "Granted".into() } else { String::new() }
}

/// This device's exit node in use, as the core reports it
/// (`l3.exits.inUse`, believed only when it is among `allowed`): the
/// router's name and the line under it. None: no exit node in use. Pure.
pub fn exit_in_use(exits: Option<&Value>) -> Option<(String, String)> {
    let e = exits?;
    let u = e["inUse"].as_str().map(safe_text).filter(|u| !u.is_empty())?;
    e["allowed"].as_array()?.iter().any(|a| a.as_str() == Some(u.as_str())).then(|| (u.clone(), format!("All internet traffic goes out through {u}.")))
}

/// One grant of `router` as an exit node: the rule (what Revoke takes), who
/// it lets send all internet traffic through it, and the words. "Granted":
/// the router is not told who uses it, so nothing says "in use". Pure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitUser {
    pub rule: String,
    pub who: String,
    pub sub: String,
}

pub fn exit_users(router: &str, shown: &str, rules: &[tunlion_desktop_common::access::Rule]) -> Vec<ExitUser> {
    route_rules(rules, router, true, None)
        .map(|r| {
            let names = if r.who_matches.is_empty() { "no device now".to_string() } else { r.who_matches.join(", ") };
            let who = if matches!(r.who.kind.as_str(), "device") { names } else { format!("{} ({names})", r.who.word()) };
            ExitUser { rule: r.name.clone(), who, sub: format!("Granted: may send all internet traffic through {shown}") }
        })
        .collect()
}

/// How Let someone in's code ended: [`code_end`]'s line and, once they
/// are in (tone 1), what they got (`gets`, [`invite_gets`]; "" for Make a
/// code, which adds nothing). Pure.
pub fn code_end_gets(tone: i32, line: String, gets: &str) -> String {
    if tone == 1 && !gets.trim().is_empty() { format!("{line} They can {}.", gets.trim()) } else { line }
}

/// One stdout line of `add --json`.
#[derive(Debug, Clone, PartialEq)]
pub enum CodeLine {
    /// The code to show.
    Code(String),
    /// A device that used the code asks to be one of yours: the person
    /// here compares it with that device's screen and answers.
    Confirm(OwnConfirm),
    /// A JSON line with no `event`: the result.
    Result(Value),
    Other,
}

/// What `add --json`'s question says, in the CLI's words (the terminal
/// prompt's): who asks, the device's name, its key as the grouped
/// fingerprint (never the raw key: no window draws one), and what to
/// compare before answering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnConfirm {
    pub ask: String,
    pub name: String,
    pub key: String,
    pub compare: String,
}

/// [`PERSON_HERE`] is the window's first line on `add --json`'s stdin (a
/// person is here to answer; without it the CLI asks nobody), and
/// [`answer_line`] its answer.
pub use tunlion_desktop_common::own_confirm::{answer_line, PERSON_HERE};

/// Read one stdout line of `add --json`. Pure.
pub fn code_line(line: &str) -> CodeLine {
    match serde_json::from_str::<Value>(line.trim()) {
        Ok(v) if v["event"] == "code" => match v["code"].as_str().filter(|c| !c.is_empty()) {
            Some(c) => CodeLine::Code(c.to_string()),
            None => CodeLine::Other,
        },
        Ok(v) if v["event"] == tunlion_desktop_common::own_confirm::CONFIRM_EVENT => {
            let field = |k: &str| v[k].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
            match (field("ask"), field("name"), field("key"), field("compare")) {
                (Some(ask), Some(name), Some(key), Some(compare)) => CodeLine::Confirm(OwnConfirm { ask, name, key, compare }),
                // A question the window cannot show in full is not answered.
                _ => CodeLine::Other,
            }
        }
        Ok(v) if v.is_object() && v.get("event").is_none() => CodeLine::Result(v),
        _ => CodeLine::Other,
    }
}

/// What a failed command said: the `--json` envelope's message when there
/// is one, else its last words. Pure.
pub fn failure(said: &str) -> String {
    said.lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l.trim()).ok().and_then(|v| tunlion_desktop_common::cli_error(&v)))
        .unwrap_or_else(|| said_line(said))
}

/// How Make a code ended, as (tone, line): 1 done, 2 not done, 3
/// cancelled. `shown`: the code was on screen. The result line's `outcome`
/// (`member`, `declined`, `external`, `paired`, `browser`, `unconfirmed`, worded by `let_in::code_outcome`) says what the pairing
/// became; nothing is claimed that it does not say. The device or person is
/// called by the result's `label`, the name the CLI saved it under (with no
/// name typed, the name it gave itself), else by `name`. Pure.
pub fn code_end(exit: Option<i32>, result: Option<&Value>, cancelled: bool, shown: bool, name: &str) -> (i32, String) {
    if cancelled {
        return (3, "Code cancelled. Nobody can use it now.".into());
    }
    if exit == Some(0) {
        let saved = result.and_then(|r| r["label"].as_str()).map(str::trim).filter(|l| !l.is_empty());
        let name = saved.or(Some(name.trim()).filter(|n| !n.is_empty())).unwrap_or("The other device");
        return tunlion_desktop_common::let_in::code_outcome(result.and_then(|r| r["outcome"].as_str()), name);
    }
    let why = result.and_then(tunlion_desktop_common::cli_error).unwrap_or_else(|| "tunlion stopped without saying why.".into());
    (2, if shown { format!("The code ended: {why}") } else { format!("No code was made: {why}") })
}

/// Is `code` a spoken pairing code: words, dashes, then the trailing number
/// group (the nameplate, as the CLI's split_code reads it)? Not a file path
/// (an invitation, whose summary `--json` would skip). Pure.
pub fn pairing_code_shape(code: &str) -> bool {
    let parts: Vec<&str> = code.split('-').collect();
    let Some((last, words)) = parts.split_last() else { return false };
    code.len() <= 64
        && !code.starts_with("tljoin")
        && !words.is_empty()
        && (1..=8).contains(&last.len())
        && last.bytes().all(|b| b.is_ascii_digit())
        && words.iter().all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// I have a code: `tunlion join -y --json -- CODE`. None for anything that
/// is not a pairing code. Pure.
pub fn join_args(code: &str) -> Option<Vec<String>> {
    let code = code.trim().to_ascii_lowercase();
    pairing_code_shape(&code).then(|| ["join", "-y", "--json", "--", &code].map(String::from).to_vec())
}

/// Rename: `tunlion devices rename OLD NEW`, this device's own name for
/// another. None when the new name is not plain or is the same. Pure.
pub fn rename_args(old: &str, new: &str) -> Option<Vec<String>> {
    let new = new.trim();
    // `--`: a peer may have announced a name that looks like a flag.
    (plain_name(new) && new != old && !old.is_empty()).then(|| ["devices", "rename", "--", old, new].map(String::from).to_vec())
}

#[cfg(test)]
mod tests {
    /// One copy of each small rule: the window borrows the common crate's
    /// ANSI stripper, case helper and "proof unavailable" sentences instead of
    /// typing them again (the audit found each twice).
    #[test]
    fn the_window_does_not_retype_what_common_says() {
        let src = include_str!("window_model.rs");
        let production = src.split("#[cfg(test)]").next().unwrap();
        for twin in ["fn strip_ansi", "trait LowerFirst", "isn't available right now", "isn't connected"] {
            assert!(!production.contains(twin), "window_model retypes `{twin}`");
        }
    }

    /// The tray and the window ask one question: is the daemon USABLE. A daemon
    /// whose process is alive but whose loop stalled is not running to the
    /// person; the tray already said so, the window said "running".
    #[test]
    fn a_stalled_daemon_is_not_running_in_the_window_either() {
        let alive = serde_json::json!({"running": true, "responding": true, "health": "stalled_loop", "pid": 7});
        assert!(!running(&alive));
        let serving = serde_json::json!({"running": true, "responding": true, "health": "serving", "pid": 7});
        assert!(running(&serving));
        let old_daemon = serde_json::json!({"running": true, "responding": true, "pid": 7});
        assert!(running(&old_daemon), "no health word: the old rule");
        assert!(!running(&serde_json::json!({"running": false})));
    }

    use super::*;

    /// Another device's words are drawn only once control, bidi and
    /// zero-width characters are gone (the core's claimed_name rule).
    #[test]
    fn device_text_is_drawn_safely() {
        let v = serde_json::json!({"data": {"devices": [{
            "name": "lap\u{200b}top\u{202e}\u{1b}[2J",
            "mesh": "dvps\u{2066}.lion\r",
            "membership": {"groups": ["ci\u{feff}", "\u{200b}"]}
        }, {"name": "\u{202e}\u{200b}"}]}});
        let d = devices(&v);
        assert_eq!(d.len(), 2);
        let lap = d.iter().find(|x| x.name.starts_with("lap")).unwrap();
        assert_eq!(lap.shown(), "laptop[2J", "drawn cleaned");
        assert_eq!(lap.name, "lap\u{200b}top\u{202e}\u{1b}[2J", "addressed by its whole name");
        assert_eq!(lap.mark.as_deref(), Some("Its name has hidden characters (U+200B, U+202E, U+001B)."));
        let marks_only = d.iter().find(|x| !x.name.starts_with("lap")).unwrap();
        assert_eq!(marks_only.shown(), "(unnamed)");
        assert_eq!(lap.mesh, "dvps.lion");
        assert_eq!(lap.groups, ["ci"]);
        assert_eq!(view_groups(&serde_json::json!({"groups": ["a\u{202a}b", "\u{1b}"]})), "ab");
        assert_eq!(safe_text(&"x".repeat(100)).len(), 64);
    }

    /// A look-alike: "studio" and "studio" with a zero-width space. Both rows
    /// draw "studio", both are marked, and each row's key, which every
    /// action addresses, is its own device's whole name.
    #[test]
    fn a_look_alike_name_never_reaches_the_real_device() {
        let v = serde_json::json!({"data": {"devices": [
            {"name": "studio", "tier": "FLEET", "online": true},
            {"name": "studio\u{200b}", "tier": "FLEET", "online": true}
        ]}});
        let d = devices(&v);
        assert_eq!(d.len(), 2);
        assert!(d.iter().all(|x| x.shown() == "studio"));
        let real = d.iter().find(|x| x.name == "studio").unwrap();
        let fake = d.iter().find(|x| x.name == "studio\u{200b}").unwrap();
        assert_eq!(real.mark.as_deref(), Some("Another device shows the same name."));
        assert_eq!(fake.mark.as_deref(), Some("Its name has hidden characters (U+200B)."));
        let (r, f) = (side_row(real, 0), side_row(fake, 0));
        assert_eq!(r.key, "studio", "the real row acts on the real studio");
        assert_eq!(f.key, "studio\u{200b}", "the look-alike row acts on itself");
        assert_ne!(r.line, f.line, "the rows read differently");
        assert_eq!(r.name, "studio");
        assert_eq!(f.name, "studio");
    }
    use serde_json::json;

    fn devs() -> Vec<Device> {
        devices(&json!({"data": {"devices": [
            {"name": "studio", "tier": "FLEET", "online": true, "route": "direct", "routeShown": "direct", "caps": ["shell", "transfer"], "state": "active", "lastSeen": 9990, "capEnds": {}, "accessUntil": null, "address": "fd00::1", "mesh": "studio.lion", "ephemeral": false},
            {"name": "nas", "tier": "FLEET", "online": true, "route": "lan", "routeShown": "local network", "caps": ["transfer", "mount"], "state": "active", "capEnds": {"mount": 5000}},
            {"name": "jane", "tier": "PAIRED", "online": false, "route": null, "caps": ["transfer"], "state": "active", "lastSeen": 2800},
            {"name": "ci-1", "tier": "EPHEMERAL", "online": false, "caps": [], "state": "expired", "ephemeral": true},
            {"name": "dvps", "tier": "FLEET", "online": true, "route": "relay", "routeShown": "relayed", "caps": [], "state": "active"},
            {"tier": "FLEET"}
        ]}}))
    }

    /// A join-key member is shown by the name it says it has and addressed
    /// (every command) by its key name.
    #[test]
    fn a_key_member_is_shown_by_its_name_and_addressed_by_its_key_name() {
        let d = devices(&json!({"data": {"devices": [
            {"name": "runner", "keyName": "55f00019bc7ae2d2a78b", "tier": "KEY", "online": true},
            {"name": "studio", "tier": "FLEET", "online": true}
        ]}}));
        assert_eq!(d[0].name, "55f00019bc7ae2d2a78b");
        assert_eq!(d[0].shown(), "runner");
        assert_eq!((d[1].name.as_str(), d[1].shown()), ("studio", "studio".to_string()));
    }

    #[test]
    fn status_is_words_local_and_via_relay_never_lan() {
        let d = devs();
        assert_eq!(d.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), ["ci-1", "dvps", "jane", "nas", "studio"], "alphabetical, a row without a name skipped");
        let by = |n: &str| d.iter().find(|x| x.name == n).unwrap().clone();
        assert_eq!(status_line(&by("studio"), 10_000), "online · direct");
        assert_eq!(status_line(&by("nas"), 10_000), "online · local network");
        assert_eq!(status_line(&by("dvps"), 10_000), "online · relayed");
        assert_eq!(status_line(&by("jane"), 10_000), "offline · last seen 2 hours ago");
        assert_eq!(short_status(&by("jane"), 10_000), "2 hours ago");
        assert_eq!(short_status(&by("dvps"), 10_000), "relayed");
        assert!(is_mine(&by("studio")) && is_mine(&by("ci-1")) && !is_mine(&by("jane")));
        assert_eq!(row_line(&by("studio")), "files, shell here");
        assert_eq!(row_line(&by("dvps")), "nothing here");
        assert_eq!(devices(&json!({"devices": [{"name": "x"}]})), vec![], "the envelope (`data.devices`) only");
    }

    #[test]
    fn served_routes_keep_only_prefixes_and_are_empty_without_the_key() {
        let d = devices(&json!({"data": {"devices": [
            {"name": "studio", "routes": [{"cidr": "192.168.1.0/24"}, {"cidr": " 0.0.0.0/0", "exit": true}, {"cidr": "::/0", "exit": true}, {"cidr": "192.168.1.0/24"}, {"cidr": "fd00::/8"}, {"cidr": "evil; rm -rf /"}, {"cidr": "10.0.0.0"}, {"cidr": "1.2.3.4/abc"}, {"cidr": 7}, "192.168.9.0/24"]},
            {"name": "nas"},
            {"name": "pi", "routes": null}
        ]}}));
        let by = |n: &str| d.iter().find(|x| x.name == n).unwrap().routes.iter().map(|r| (r.cidr.clone(), r.exit)).collect::<Vec<_>>();
        let r = |c: &str, exit: bool| (c.to_string(), exit);
        assert_eq!(by("studio"), [r("192.168.1.0/24", false), r("0.0.0.0/0", true), r("::/0", true), r("fd00::/8", false)], "exit is the CLI's");
        assert!(by("nas").is_empty() && by("pi").is_empty());
    }

    #[test]
    fn networks_and_forwards_read_from_the_announce_and_keep_only_prefixes() {
        let d = devices(&json!({"data": {"devices": [
            {"name": "studio", "forwards": true, "networks": [
                {"cidr": "192.168.1.0/24", "iface": "eth0"},
                {"cidr": " 10.20.0.0/16", "iface": "wg\u{202E}0"},
                {"cidr": "192.168.1.0/24", "iface": "eth1"},
                {"cidr": "0.0.0.0/0", "iface": "eth0", "exit": true},
                {"cidr": "evil; rm -rf /", "iface": "eth0"},
                {"cidr": "fd00::/64"},
                {"iface": "eth9"},
                "192.168.9.0/24"
            ]},
            {"name": "nas", "forwards": false, "networks": [{"cidr": "192.168.2.0/24", "iface": "en0"}]},
            {"name": "pi"}
        ]}}));
        let by = |n: &str| d.iter().find(|x| x.name == n).unwrap().clone();
        let s = by("studio");
        let nets: Vec<(&str, &str)> = s.networks.iter().map(|n| (n.cidr.as_str(), n.iface.as_str())).collect();
        assert_eq!(
            nets,
            [("192.168.1.0/24", "eth0"), ("10.20.0.0/16", "wg0"), ("192.168.1.0/24", "eth1"), ("0.0.0.0/0", "eth0"), ("fd00::/64", "")],
            "prefixes only, no junk; the interface made safe"
        );
        // What is offered of them is one decision (`api_types::route_offers`):
        // each network once, the exit node once, last.
        let offered: Vec<String> = offers_of(&s).into_iter().map(|o| o.cidr).collect();
        assert_eq!(offered, ["192.168.1.0/24", "10.20.0.0/16", "fd00::/64", "0.0.0.0/0"]);
        assert_eq!(s.forwards, Some(true));
        assert_eq!(by("nas").forwards, Some(false));
        assert_eq!((by("pi").forwards, by("pi").networks.is_empty()), (None, true), "said nothing: nothing assumed");
    }

    #[test]
    fn composer_routes_are_served_then_networks_then_the_exit_when_it_forwards() {
        let d = devices(&json!({"data": {"devices": [
            {"name": "studio", "forwards": true, "routes": [{"cidr": "192.168.1.0/24", "exit": false}], "networks": [{"cidr": "192.168.1.0/24", "iface": "eth0"}, {"cidr": "10.0.0.0/8", "iface": "eth1"}]},
            {"name": "nas", "forwards": false, "networks": [{"cidr": "192.168.2.0/24", "iface": "en0"}]}
        ]}}));
        let studio: Vec<(String, bool)> = composer_routes(&d.iter().find(|x| x.name == "studio").unwrap().clone()).into_iter().map(|o| (o.cidr, o.exit)).collect();
        assert_eq!(studio, [("192.168.1.0/24".to_string(), false), ("10.0.0.0/8".to_string(), false), ("0.0.0.0/0".to_string(), true)]);
        assert!(composer_routes(&d.iter().find(|x| x.name == "nas").unwrap().clone()).is_empty(), "a device that cannot forward is no router");
    }

    #[test]
    fn use_rows_come_from_forwarding_routers_networks_one_per_network_and_an_exit() {
        let d = devices(&json!({"data": {"devices": [
            {"name": "studio", "forwards": true, "routes": [{"cidr": "10.9.0.0/16"}], "networks": [{"cidr": "192.168.1.0/24", "iface": "eth0"}, {"cidr": "10.20.0.0/16", "iface": ""}]},
            {"name": "nas", "forwards": false, "networks": [{"cidr": "192.168.2.0/24", "iface": "en0"}]},
            {"name": "pi", "routes": [{"cidr": "192.168.3.0/24"}]},
            {"name": "gw", "forwards": true}
        ]}}));
        let rows = |shown: &str| use_offers(&d, shown).into_iter().map(|u| (u.router, u.cidr, u.exit, u.words)).collect::<Vec<_>>();
        let r = |router: &str, cidr: &str, exit: bool, words: &str| (router.to_string(), cidr.to_string(), exit, words.to_string());
        assert_eq!(
            rows("nas"),
            [
                r("gw", "0.0.0.0/0", true, "Use gw as exit node"),
                r("studio", "192.168.1.0/24", false, "Use studio's network 192.168.1.0/24 (eth0)"),
                r("studio", "10.20.0.0/16", false, "Use studio's network 10.20.0.0/16"),
                r("studio", "0.0.0.0/0", true, "Use studio as exit node"),
            ],
            "nas does not forward and pi said nothing: neither is a router; studio's served 10.9.0.0/16 is not a network it is on"
        );
        assert!(rows("studio").iter().all(|x| x.0 != "studio"), "a router is not offered its own network");
        assert!(use_offers(&[], "nas").is_empty());
    }

    /// On this device's own page, without owner proof here, a Use row asks
    /// the owner with the terminal's command (`--yes` files it); anywhere
    /// else, or when the status does not say, the composer stays.
    #[test]
    fn a_use_row_asks_the_owner_only_on_this_device_without_owner_proof() {
        let none = json!({"owner_proof_here": false});
        assert!(asks_owner(true, &none));
        assert!(!asks_owner(false, &none), "another device's page: the owner's composer");
        assert!(!asks_owner(true, &json!({"owner_proof_here": true})));
        assert!(!asks_owner(true, &json!({})), "not said: not assumed");
        assert_eq!(ask_owner_args("phone", "studio", "192.168.1.0/24"), ["grant", "phone", "route:192.168.1.0/24", "--on", "studio", "--yes", "--json"]);
        assert_eq!(ask_owner_title("phone", "studio", "0.0.0.0/0", true), "phone asks to use studio as exit node");
        assert_eq!(ask_owner_title("phone", "studio", "192.168.1.0/24", false), "phone asks to use studio's network 192.168.1.0/24");
    }

    #[test]
    fn the_exit_picker_offers_none_and_the_granted_exits_with_the_one_in_use_marked() {
        let ex = json!({"allowed": ["studio", "dvps", "studio", "", "none"], "inUse": "studio"});
        let p = exit_pick(Some(&ex), Some(""));
        let labels: Vec<&str> = p.choices.iter().map(|c| c.1.as_str()).collect();
        let values: Vec<&str> = p.choices.iter().map(|c| c.0.as_str()).collect();
        assert_eq!(labels, ["None", "studio (in use)", "dvps"]);
        assert_eq!(values, ["none", "studio", "dvps"], "None writes exit-node none; a router writes its name");
        assert_eq!((p.picked, p.sub.as_str()), (1, "Internet traffic goes out through studio."));
        assert_eq!(exit_pick(Some(&ex), Some("granted")), p, "granted, the default, is unset");
        // The owner chose none: None is picked, the routers still offered.
        let p = exit_pick(Some(&json!({"allowed": ["studio"], "inUse": null})), Some("none"));
        assert_eq!((p.picked, p.choices.len(), p.sub.as_str()), (0, 2, "Internet traffic goes out directly, not through an exit node."));
        // A router named but not in use now (offline): it stays picked.
        let p = exit_pick(Some(&json!({"allowed": ["studio", "dvps"], "inUse": null})), Some("dvps"));
        assert_eq!((p.picked, p.sub.as_str()), (2, "dvps is picked but not in use now."));
        let p = exit_pick(Some(&json!({"allowed": ["studio"]})), Some(""));
        assert_eq!((p.picked, p.sub.as_str()), (0, "No exit node is in use now."));
        // In use names a router not allowed: not believed.
        let p = exit_pick(Some(&json!({"allowed": ["studio"], "inUse": "evil"})), None);
        assert_eq!(p.picked, 0);
        // Nothing granted (or no l3 at all): None only, and it says so.
        for e in [None, Some(json!({"allowed": [], "inUse": null}))] {
            let p = exit_pick(e.as_ref(), Some(""));
            assert_eq!(p.choices, [("none".to_string(), "None".to_string())]);
            assert_eq!((p.picked, p.sub.as_str()), (0, "No exit node is granted to this device."));
        }
        // Granted, but the router runs without the kernel overlay: said, with
        // its reason, never "not granted".
        let ex = json!({"allowed": [], "inUse": null, "unusable": [{"router": "dovm", "why": "userspace"}]});
        let p = exit_pick(Some(&ex), Some(""));
        assert_eq!(p.choices, [("none".to_string(), "None".to_string())]);
        assert_eq!(p.sub, "Granted, but dovm cannot carry it: it runs without the kernel overlay.");
    }

    #[test]
    fn plain_lines_read_both_ways_and_leave_out_what_is_unknown() {
        let d = devs();
        let pop = d.iter().find(|x| x.name == "studio").unwrap();
        let l = plain_lines(pop, "This Mac", None, 10_000);
        assert_eq!(l.len(), 1, "no view of studio: the other line is left out, never guessed");
        assert_eq!((l[0].subj.as_str(), l[0].obj.as_str(), l[0].caps.as_str(), l[0].extra.as_str()), ("studio", "this Mac", "files, shell", "no end set"));
        let theirs = vec!["transfer".to_string(), "mount".to_string()];
        let l = plain_lines(pop, "This Mac", Some(&theirs), 10_000);
        assert_eq!((l[1].subj.as_str(), l[1].obj.as_str(), l[1].caps.as_str()), ("This Mac", "studio", "files, folders"));
        let nas = d.iter().find(|x| x.name == "nas").unwrap();
        let l = plain_lines(nas, "This Mac", None, 2000);
        assert!(l[0].chip.starts_with("until ") && l[0].chip.ends_with("ending soon"), "{:?}", l[0]);
        // #964's view: the lines that name this device or your devices.
        let view = json!({"lines": [
            {"subject": "files", "state": "on", "who": [{"grantee": "your devices", "until": null}]},
            {"subject": "shell", "state": "off", "who": [{"grantee": "your devices", "until": null}]},
            {"subject": "folders", "state": "on", "who": [{"grantee": "jane", "until": null}]}
        ], "groups": ["home", "servers"]});
        assert_eq!(their_caps(&view, "macbook"), Some(vec!["transfer".to_string()]), "an off line, or one for someone else, is not ours");
        assert_eq!(their_caps(&json!({"ok": false}), "m"), None);
        assert_eq!(view_groups(&view), "home, servers");
    }

    #[test]
    fn the_reachability_sentence_is_the_first_check_that_fails() {
        let d = devs();
        let by = |n: &str| d.iter().find(|x| x.name == n).unwrap().clone();
        assert_eq!(reach_sentence(&by("studio"), "This Mac", false, false, 0), "tunlion isn't running on this Mac.");
        assert!(reach_sentence(&by("jane"), "This Mac", true, false, 0).starts_with("jane has been offline since "));
        assert_eq!(reach_sentence(&by("dvps"), "This Mac", true, false, 0), "dvps is online through the relay: it works, but slower.");
        assert!(reach_sentence(&by("dvps"), "This Mac", true, true, 0).starts_with("dvps is pausing outsiders"));
        assert_eq!(reach_sentence(&by("nas"), "This Mac", true, false, 0), "Reachable on your local network.");
        assert_eq!(reach_sentence(&by("studio"), "This Mac", true, false, 0), "Reachable directly.");
        // Check now, from reach --json.
        let warm = json!({"ok": true, "verb": "reach", "data": {"route": "direct-quic", "direct": true, "rtt_ms": 42, "addr": "x"}});
        assert_eq!(reach_result("nas", Some(&warm), 10), (2, "Reached nas directly in 42 ms.".to_string()));
        let relay = json!({"ok": true, "data": {"route": "relay", "direct": false, "rtt_ms": 80}});
        assert_eq!(reach_result("nas", Some(&relay), 10).0, 3);
        let none = json!({"ok": false, "data": {"route": null, "direct": false}});
        assert_eq!(reach_result("nas", Some(&none), 10), (4, "No answer from nas in 10 s.".to_string()));
        assert_eq!(reach_result("nas", None, 10).0, 4);
        use tunlion_desktop_common::{DaemonReply, NoAnswer};
        assert_eq!(reach_reply("nas", &DaemonReply::Answered(warm.clone()), 10).0, 2);
        assert_eq!(reach_reply("nas", &DaemonReply::Refused("no device named nas".into()), 10), (4, "Couldn't reach nas: no device named nas.".to_string()));
        // This device's tunlion not answering is never "no answer from nas".
        assert_eq!(reach_reply("nas", &DaemonReply::NoAnswer(NoAnswer::TimedOut), 10), (4, "Couldn't check nas: tunlion did not answer in time.".to_string()));
    }

    #[test]
    fn facts_carry_no_raw_keys_and_say_how_it_joined() {
        let d = devs();
        let f = facts(d.iter().find(|x| x.name == "studio").unwrap(), 10_000);
        assert!(f.iter().all(|(l, _)| l != "Address"), "addresses are on the page, copyable");
        assert_eq!(addresses(d.iter().find(|x| x.name == "studio").unwrap()), [("Name on your mesh".to_string(), "studio.lion".to_string()), ("Address".to_string(), "fd00::1".to_string())]);
        assert!(f.iter().all(|(l, _)| l != "Kind" && l != "Route"), "no tier words, no route (the status says it)");
    }

    #[test]
    fn words_follow_the_devices_view() {
        assert_eq!(ago(59), "just now");
        assert_eq!(ago(60), "1 minute ago");
        assert_eq!(ago(3599), "59 minutes ago");
        assert_eq!(ago(3600), "1 hour ago");
        assert_eq!(ago(7200), "2 hours ago");
        assert_eq!(ago(86_400), "1 day ago");
        assert_eq!(ago(10 * 86_400), "10 days ago");
        assert_eq!(span_words(60), "1 minute");
        assert_eq!(span_words(61), "2 minutes");
        assert_eq!(span_words(3600), "1 hour");
        assert_eq!(span_words(3601), "2 hours");
        assert_eq!(span_words(86_400), "1 day");
        assert_eq!(span_words(86_401), "2 days");
    }

    fn fleet_json() -> Vec<Device> {
        devices(&json!({"data": {"devices": [
            {"name": "studio", "tier": "FLEET", "online": true, "route": "direct", "routeShown": "direct", "lockdown": true},
            {"name": "laptop", "tier": "FLEET", "online": false, "lastSeen": 1000},
            {"name": "mini", "tier": "FLEET", "online": null},
            {"name": "guest-box", "tier": "EPHEMERAL", "online": true, "ephemeral": true},
            {"name": "jane-laptop", "tier": "EXTERNAL", "online": true, "route": "relay", "routeShown": "relayed"},
            {"name": "phone", "tier": "PAIRED", "online": false},
            {"name": "devbox", "tier": "NEEDS REVIEW", "online": false},
            {"name": "0c4f1a9e2b7d8a3c5e61", "tier": "KEY", "online": true, "ephemeral": true, "groupOnline": 1, "groupTotal": 2, "membership": {"groups": ["ci"]}},
            {"name": "3b9e07d1c4a2f65e8d10", "tier": "KEY", "online": false, "ephemeral": true, "groupOnline": 1, "groupTotal": 2, "membership": {"groups": ["ci"]}},
            {"name": "5f21a8c09e3d7b4a6c12", "tier": "KEY", "online": true, "ephemeral": false, "groupOnline": 1, "groupTotal": 1, "membership": {"groups": ["servers"]}}
        ]}}))
    }

    #[test]
    fn the_sidebar_is_the_devices_view() {
        let sb = sidebar(&fleet_json(), "", 4600);
        let names = |r: &[SideRow]| r.iter().map(|x| x.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&sb.own), ["mini", "studio", "1 device"]);
        assert_eq!(names(&sb.own_off), ["laptop"]);
        assert_eq!(names(&sb.temp), ["guest-box", "2 runners"]);
        let others: Vec<(&str, Vec<String>)> = sb.others.iter().map(|(h, rows)| (h.as_str(), names(rows))).collect();
        assert_eq!(others, [("People", vec!["jane-laptop".to_string()]), ("Paired", vec!["phone".to_string()]), ("Needs review", vec!["devbox".to_string()])]);
        let studio = &sb.own[1];
        assert_eq!((studio.right.as_str(), studio.warn), ("locked down", true));
        assert_eq!(sb.own[0].right, "not reached yet");
        assert_eq!(sb.own_off[0].right, "1 hour ago");
        let runners = &sb.temp[1];
        assert_eq!((runners.kind, runners.right.as_str(), runners.key.as_str()), (2, "1 of 2 online", "group:t:ci"));
        assert!(runners.spoken.contains("group ci · through a join key"));
        // No key name is a row: they are only in their group (P6).
        let all: Vec<String> = [&sb.own, &sb.own_off, &sb.temp].into_iter().chain(sb.others.iter().map(|(_, r)| r)).flat_map(|r| names(r)).collect();
        assert!(all.iter().all(|n| n.len() < 20), "{all:?}");
        assert_eq!(sb.order(false, false), ["mini", "studio", "group:l:servers", "jane-laptop", "phone", "devbox"]);
        assert_eq!(sb.order(true, true).len(), 9);
        // The filter reaches a group by its group name.
        assert_eq!(names(&sidebar(&fleet_json(), "ci", 4600).temp), ["2 runners"]);
    }

    /// The sidebar renders the CLI's sections: no REMOVED section (a removed
    /// device is not listed), a frozen device of yours stays among yours and
    /// says frozen, and a word no section has is shown under that word rather
    /// than filed as paired. Forget is offered where the CLI says so, and
    /// nowhere else.
    #[test]
    fn the_sidebar_renders_the_clis_sections_and_decides_none() {
        let devs = devices(&serde_json::json!({"data": {"devices": [
            {"name": "jane-laptop", "tier": "EXTERNAL", "online": true, "canForget": true},
            {"name": "studio", "tier": "FLEET", "online": true},
            {"name": "pi", "tier": "FLEET", "online": false, "state": "frozen", "lastSeen": 4000},
            {"name": "odd", "tier": "SOMETHING NEW", "online": false}
        ]}}));
        let sb = sidebar(&devs, "", 4600);
        let names = |r: &[SideRow]| r.iter().map(|x| x.name.clone()).collect::<Vec<_>>();
        let heads: Vec<&str> = sb.others.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(heads, ["People", "SOMETHING NEW"], "an unknown word is never filed as paired");
        assert_eq!(names(&sb.own_off), ["pi"]);
        assert_eq!((sb.own_off[0].kind, sb.own_off[0].right.as_str(), sb.own_off[0].warn), (0, "frozen", true));
        let by = |n: &str| devs.iter().find(|d| d.name == n).unwrap();
        assert!(by("jane-laptop").can_forget && !by("studio").can_forget);
        assert_eq!(forget_argv("jane-laptop"), ["devices", "forget", "-y", "--", "jane-laptop"]);
        let line = forget_confirm_line("jane-laptop");
        assert!(line.contains("drops its record") && line.contains("Nothing is revoked or removed anywhere else"), "{line}");
    }

    /// Details are the CLI's rows, in its order; the window adds none.
    #[test]
    fn details_are_the_clis_rows() {
        let d = devices(&serde_json::json!({"data": {"devices": [
            {"name": "pi", "tier": "FLEET", "details": [{"label": "Joined", "value": "Your device"}, {"label": "State", "value": "Frozen by your owner"}]},
            {"name": "x", "tier": "PAIRED", "state": "revoked"},
            {"name": "g", "tier": "EXTERNAL", "details": [{"label": "Last change", "value": "Delivered", "at": 5000}, {"label": "Access ends", "value": "", "at": 9000}]}
        ]}}));
        let by = |n: &str| d.iter().find(|x| x.name == n).unwrap();
        assert_eq!(facts(by("pi"), 1000), [("Joined".to_string(), "Your device".to_string()), ("State".to_string(), "Frozen by your owner".to_string())]);
        assert!(facts(by("x"), 1000).is_empty(), "no rows said, none made up");
        // A time is written in this window's words, after the CLI's words.
        let timed = facts(by("g"), 1000);
        assert_eq!(timed[0].0, "Last change");
        assert_eq!(timed[0].1, format!("Delivered {}", when_words(5000, 1000)));
        assert_eq!(timed[1], ("Access ends".to_string(), when_words(9000, 1000)));
    }

    #[test]
    fn services_are_the_cli_rows_and_actions_are_the_cli_verbs() {
        let st = json!({"services": [
            {"name": "jellyfin", "said": "port 8096, for all your devices", "port": 8096, "mine": true, "usable": true, "device_key": "AB01"},
            {"name": "notes.mac", "said": "on mac, not shared with this device", "port": 8080, "mine": false, "usable": false, "device_key": "cd02"},
            {"name": "bad", "port": 70000}
        ]});
        let all = services(&st);
        assert_eq!(all.len(), 2, "a row the CLI could not have made is dropped");
        assert_eq!(services_on(&all, "ab01")[0].name, "jellyfin");
        assert!(services_on(&all, "").is_empty());
        let f = found(&json!({"found": [{"port": 3000, "name": "grafana"}]}));
        assert_eq!((f[0].name.as_str(), f[0].said.as_str()), ("grafana", "port 3000"));
        assert_eq!(service_url("jellyfin"), "http://jellyfin/");
        assert_eq!(share_argv(3000, "grafana"), ["expose", "3000", "grafana", "--peer", "mine"]);
        assert_eq!(share_port_argv(3000), ["expose", "3000", "--peer", "mine"]);
        assert_eq!(rename_argv(8096, "media"), ["expose", "8096", "media"]);
        assert_eq!(stop_argv(8096), ["expose", "8096", "--off", "--yes"]);
    }

    #[test]
    fn a_device_page_glances_and_copies() {
        let d = fleet_json();
        let by = |n: &str| d.iter().find(|x| x.name == n).unwrap().clone();
        assert_eq!(glance(&by("studio"), Some(14), 0), [("Route".to_string(), "Direct".to_string()), ("Latency".to_string(), "14 ms".to_string())]);
        assert_eq!(glance(&by("mini"), None, 0), [("Route".to_string(), "Not reached from here yet".to_string())]);
        assert!(glance(&by("laptop"), None, 4600)[0].1.ends_with("(1 hour ago)"));
        assert_eq!(status_line(&by("studio"), 0), "online · direct · locked down");
        let ok = json!({"ok": true, "data": {"rtt_ms": 42}});
        assert_eq!(reach_rtt(Some(&ok)), Some(42));
        assert_eq!(reach_rtt(Some(&json!({"ok": false}))), None);
    }

    /// Every argument is checked, not one named by the caller: an argv from
    /// a CLI answer or a peer with a `;` never reaches Windows Terminal, and
    /// one with a leading `-` value, a control character or a `-` after `--`
    /// opens no terminal at all.
    #[test]
    fn every_terminal_argument_is_checked() {
        let exe = r"C:\tl\tunlion.exe";
        let semi = terminal_commands_for("windows", exe, &["grant", "studio", "a;calc"], Some("wt"), None);
        assert_eq!(semi, [(exe.to_string(), ["grant", "studio", "a;calc"].map(String::from).to_vec())], "a ; never reaches wt");
        assert_eq!(terminal_commands_for("windows", exe, &["grant", "studio"], Some("wt"), None)[0].0, "wt");
        assert_eq!(terminal_commands_for("windows", exe, &["set", "lockdown", "off", "--device", "dvps"], Some("wt"), None)[0].0, "wt", "an option is plain");
        for os in ["windows", "linux", "macos"] {
            assert!(terminal_commands_for(os, exe, &["grant", "-x"], None, None).is_empty(), "{os}: a leading - value");
            assert!(terminal_commands_for(os, exe, &["remove", "--", "--yes"], None, None).is_empty(), "{os}: - after --");
            assert!(terminal_commands_for(os, exe, &["grant", "a\nb"], None, None).is_empty(), "{os}: a control character");
            assert!(terminal_commands_for(os, exe, &["grant", ""], None, None).is_empty(), "{os}: an empty argument");
            assert!(terminal_commands_for(os, exe, &["grant", "--Yes;"], None, None).is_empty(), "{os}: not an option's form");
        }
        assert!(!terminal_commands_for("linux", "tl", &["remove", "--", "a;b"], None, None).is_empty(), "sh quotes it");
    }

    #[test]
    fn lockdown_off_runs_in_a_terminal_for_the_owners_approval() {
        let mac = lockdown_off_commands("macos", "/Applications/tunlion.app/Contents/MacOS/tunlion", Some("studio"), None, None);
        assert_eq!(mac[0].1[1], "tell application \"Terminal\" to do script \"/Applications/tunlion.app/Contents/MacOS/tunlion set lockdown off --device studio\"");
        let here = lockdown_off_commands("linux", "/usr/bin/tunlion", None, Some("kitty"), None);
        assert_eq!(here[0], ("kitty".to_string(), ["sh", "-c", "/usr/bin/tunlion set lockdown off"].map(String::from).to_vec()));
        let win = lockdown_off_commands("windows", r"C:\tl\tunlion.exe", Some("dvps"), None, None);
        assert_eq!(win[0], (r"C:\tl\tunlion.exe".to_string(), ["set", "lockdown", "off", "--device", "dvps"].map(String::from).to_vec()));
        assert!(lockdown_off_commands("macos", "tl", Some("-x"), None, None).is_empty(), "never an option for a name");
        assert_eq!(lockdown_off_line(Some("my box")), "tunlion set lockdown off --device 'my box'");
    }

    #[test]
    fn recent_is_newest_first_in_words() {
        let st = json!({"recent": [
            {"direction": "out", "file": "a.tar", "peer": "dvps", "ok": true, "time": 100},
            {"direction": "in", "file": "b.pdf", "peer": "studio", "ok": true, "time": 300},
            {"direction": "out", "file": "c.bin", "peer": "nas", "ok": false, "time": 200}
        ]});
        let r: Vec<String> = recent(&st, "This Mac", None, 2).into_iter().map(|(_, l)| l).collect();
        assert_eq!(r, ["studio sent b.pdf to this Mac", "You could not send c.bin to nas"]);
        let r: Vec<String> = recent(&st, "This Mac", Some("dvps"), 5).into_iter().map(|(_, l)| l).collect();
        assert_eq!(r, ["You sent a.tar to dvps"]);
        assert!(recent(&json!({}), "x", None, 5).is_empty());
    }

    #[test]
    fn who_can_do_what_here_names_your_devices_as_one() {
        let d = devs();
        let owner_closed = json!({"lines": [{"subject": "shell", "state": "owner-closed", "who": []}]});
        let h = here_lines(&d, "This Mac", Some(&owner_closed), 2000);
        assert_eq!(h.iter().map(|l| l.label.as_str()).collect::<Vec<_>>(), ["Send files", "Open folders", "Open a shell", "Connect to a service"], "no ask-to-send before send-as-request");
        assert_eq!(h[0].who, "jane, nas, studio", "not every one of yours holds files (dvps does not)");
        assert_eq!(h[1].who, "nas");
        assert_eq!(h[1].chips, [("nas".to_string(), when_word(5000, 2000))], "an end under 24 h is a chip");
        assert_eq!(h[3].who, "");
        assert!(h[2].nobody.contains("is your primary device"), "the view says owner-closed");
        assert_eq!(here_lines(&d, "This Mac", None, 0)[2].nobody, "Nobody.", "no view: no reason is invented");
        assert_eq!(here_lines(&d, "This Mac", None, 0)[3].nobody, "Nobody.");
        let mut all = d.clone();
        for x in all.iter_mut().filter(|x| is_mine(x)) {
            x.caps = vec!["transfer".into()];
        }
        assert_eq!(here_lines(&all, "This Mac", None, 0)[0].who, "your devices, jane");
    }

    /// A request to use a device's network is the owner's card only, read
    /// from the CLI's own `requests --json` rows (fixtures/real/route-asks.json
    /// is written by `signed_requests::tests::route_ask_proofs_and_approver_are_the_cores`
    /// from a real store: the owner's primary, a passkey at hand). The exit
    /// card shows (kind 2, the passkey's button, never the file key), and
    /// so does the subnet card, the owner key first.
    #[test]
    fn the_real_route_asks_show_the_owners_card() {
        let raw = include_str!("../fixtures/real/route-asks.json");
        let rows = signed_requests(&serde_json::from_str(raw).unwrap());
        let exit = rows.iter().find(|q| q.network.as_deref() == Some("0.0.0.0/0")).expect("the exit ask");
        assert!(exit.card_here(), "the exit card shows where a passkey is at hand");
        assert_eq!(exit.kind(), 2);
        assert_eq!(exit.title(), "phone asks to use studio as exit node");
        assert_eq!(proof_of(&exit.proofs), Some(("your passkey".to_string(), false)));
        let subnet = rows.iter().find(|q| q.network.as_deref() == Some("192.168.1.0/24")).expect("the subnet ask");
        assert!(subnet.card_here() && subnet.kind() == 2);
        assert_eq!(subnet.title(), "phone asks to use nas's network 192.168.1.0/24");
        assert_eq!(proof_of(&subnet.proofs), Some(("the owner key".to_string(), true)));
        // With nothing at hand here the owner's card does not show; the
        // core's word alone never opens it.
        let none = Signed { proofs: vec![], ..exit.clone() };
        assert!(!none.card_here());
    }

    /// The contract's shape (docs/protocol/requests.md section 4): the spec's
    /// field names, the kind 2 card wherever proofs are at hand, and the
    /// answer with the request's own id.
    #[test]
    fn signed_requests_read_the_contract_shape() {
        let rep = json!({"asks": [], "access_requests": [
            {"request_id": "b20d64a7c1000000000000000000000000000000000000000000000000000000", "asker_name": "jane", "asker_device": "jane-thinkpad", "asker_kind": "person",
             "capability": "shell", "target": "macbook", "target_is_here": true, "approve_with": "device_key", "target_headless": null, "target_lockdown": false,
             "wants": "1h", "asked_at": 1000, "expires_at": 4600, "granted_until": null, "answered_on": null, "holds_until": null,
             "note": null, "mine": false, "route": "target_person", "holder_device": "macbook", "holder_is_mine": true,
             "holder_owner_name": null, "holder_online": null, "proofs": [], "proof_unavailable": null, "status": "pending",
             "accept": "1h"},
            {"request_id": "e91c0f5300000000000000000000000000000000000000000000000000000000", "asker_name": "dvps", "asker_device": "dvps", "asker_kind": "your_device",
             "capability": "shell", "target": "studio", "target_is_here": false, "approve_with": "owner_proof", "target_headless": true,
             "wants": null, "asked_at": 900, "expires_at": 9000, "note": "deploy", "mine": false, "route": "primary",
             "holder_device": "macbook", "holder_is_mine": true, "proofs": ["owner_key_touchid"], "status": "pending"},
            {"request_id": "a1100b7c9e000000000000000000000000000000000000000000000000000000", "asker_name": "macbook", "asker_device": "macbook", "asker_kind": "your_device",
             "capability": "folders", "target": "studio", "target_is_here": false, "mine": true, "route": "target_person",
             "holder_device": "studio", "holder_is_mine": true, "status": "pending"},
            {"request_id": "ccc", "asker_name": "jane", "asker_device": "jane", "asker_kind": "person",
             "capability": "shell", "target": "this", "target_is_here": true, "approve_with": "device_key", "wants": "1h", "status": "pending",
             "route": "refused_lockdown", "proofs": [], "mine": false},
            {"request_id": "", "asker_name": "a device"}
        ]});
        let s = signed_requests(&rep);
        assert_eq!(s.len(), 4, "a request without an id is skipped");
        assert_eq!(s[0].asker_name, "jane", "the person's name is the card's asker");
        assert_eq!(s[0].asker_device, "jane-thinkpad");
        assert_eq!(s[0].asker_kind, ux::Kind::Person);
        assert_eq!(s[0].verb.words(), "open a shell");
        assert_eq!(s[0].expires_at, 4600);
        assert_eq!(s[0].status, "pending");
        assert!(s[0].pending() && s[0].card_here(), "the target answers for itself (kind 0)");
        assert_eq!(s[0].kind(), 0);
        assert!(s[1].card_here(), "the owner's proofs are at hand: kind 2");
        assert_eq!(s[1].kind(), 2);
        assert_eq!(s[1].route, ux::Route::Primary);
        assert!(!s[2].card_here(), "the asker's own request is a waiting line, not a card");
        assert!(!s[3].card_here(), "a refused route has no card, even while the row says pending");
        // Ask again re-asks the original capability and length; a verb the
        // CLI has no request path for offers no button that cannot act.
        assert_eq!(ask_again_args(&s[0]).unwrap(), ["shell", "macbook", "--request", "--for", "1h"]);
        assert_eq!(ask_again_args(&s[1]).unwrap(), ["shell", "studio", "--request", "--for", "1h"], "no asked length: 1 hour");
        assert_eq!(ask_again_args(&s[2]), None, "folders: no request path yet");
        assert_eq!(ask_args("-rf", None), None, "a name that reads as a flag");
        assert_eq!(ask_args("studio", Some("3d")).unwrap(), ["shell", "studio", "--request", "--for", "3d"], "the asked length, not always 1 hour");
        assert_eq!(s[1].note, "deploy");
        assert_eq!(route_of("refused_lockdown"), ux::Route::Refused);
        assert_eq!(kind_of("guest"), ux::Kind::Guest);
        assert!(signed_requests(&json!({"asks": []})).is_empty(), "no signed requests");
        // The proof the button names, from proofs in one-touch order.
        assert_eq!(proof_of(&["owner_key_touchid".into()]), Some(("Touch ID".to_string(), false)));
        assert_eq!(proof_of(&["owner_key_file".into()]), Some(("the owner key".to_string(), true)));
        assert_eq!(proof_of(&["passkey".into()]), Some(("your passkey".to_string(), false)));
        assert_eq!(proof_of(&["a_new_proof".into()]), None, "unknown: no guessed prompt");
        assert_eq!(proof_unavailable_line(Some("passkey_missing")), Some("Your passkey isn't connected."));
        assert_eq!(proof_unavailable_line(Some("a_new_code")), Some(ux::PROOF_UNKNOWN), "unknown: fail closed");
        assert_eq!(proof_unavailable_line(None), None);
    }

    /// The asker's line (spec 2.5) names who has it, and what became of it.
    #[test]
    fn the_askers_line_names_the_holder_and_the_outcome() {
        let base = Signed {
            request_id: "a1".into(),
            asker_name: "me".into(),
            asker_device: "me".into(),
            asker_kind: ux::Kind::YourDevice,
            verb: ux::Verb::Shell { as_root: false },
            network: None,
            target: "studio".into(),
            target_is_here: false,
            approve_with: None,
            target_headless: None,
            target_lockdown: false,
            wants: Some("1h".into()),
            asked_at: 1000,
            expires_at: 9000,
            granted_until: None,
            answered_on: None,
            holds_until: None,
            note: String::new(),
            mine: true,
            route: ux::Route::TargetPerson,
            holder_device: Some("studio".into()),
            holder_is_mine: true,
            holder_owner_name: None,
            holder_online: None,
            proofs: vec![],
            proof_unavailable: None,
            status: "pending".into(),
            accept: Some("1h".into()),
        };
        assert_eq!(holder_word(&base), "studio");
        let primary = Signed { route: ux::Route::Primary, holder_device: Some("dvps".into()), ..base.clone() };
        assert_eq!(holder_word(&primary), "dvps (your primary device)");
        let theirs = Signed { holder_is_mine: false, holder_owner_name: Some("jane".into()), ..primary.clone() };
        assert_eq!(holder_word(&theirs), "jane's primary device");
        let unknown = Signed { holder_owner_name: None, ..theirs };
        assert_eq!(holder_word(&unknown), "the owner of studio");
        assert_eq!(asker_line(&base, "studio", 1000).line, "Waiting for studio to accept.");
        assert!(asker_line(&base, "studio", 1000).waiting);
        let accepted = Signed { status: "accepted".into(), granted_until: Some(4600), ..base.clone() };
        let l = asker_line(&accepted, "studio", 1000);
        assert!(!l.waiting && !l.ask_again);
        assert!(l.line.starts_with("studio accepted. You can open a shell on studio until "), "{}", l.line);
        let declined = Signed { status: "declined".into(), ..base.clone() };
        assert_eq!(asker_line(&declined, "studio", 1000).line, "studio declined. Nothing was granted.");
        assert!(asker_line(&declined, "studio", 1000).ask_again);
        let expired = Signed { status: "expired".into(), ..base.clone() };
        assert_eq!(asker_line(&expired, "studio", 1000).line, "studio didn't answer within 1 hour. Nothing was granted.");
        assert!(asker_line(&expired, "studio", 1000).ask_again);
        assert_eq!(asker_line(&Signed { status: "withdrawn".into(), ..base.clone() }, "studio", 1000).line, "Withdrawn. Nothing was granted.");
        assert_eq!(asker_line(&Signed { status: "superseded".into(), ..base.clone() }, "studio", 1000).line, "A newer request for this replaced it.");
    }

    #[test]
    fn ending_soon_names_only_what_ends() {
        let caps = vec!["transfer".to_string(), "shell".to_string()];
        assert_eq!(ending_what(Some("shell"), &caps), "shell", "only shell ends");
        assert_eq!(ending_what(None, &caps), "files, shell");
    }

    /// Words the window draws from the CLI's real output must never carry a
    /// raw key (16 or more hex digits in a row), a Unix timestamp, or an em
    /// dash.
    fn plain_of(what: &str, s: &str) {
        let hex = s.as_bytes().split(|b| !b.is_ascii_hexdigit()).any(|r| r.len() >= 16);
        let stamp = s.as_bytes().split(|b| !b.is_ascii_digit()).any(|r| r.len() == 10 && r[0] == b'1');
        assert!(!hex && !stamp && !s.contains('\u{2014}'), "{what} shows a raw key, timestamp or em dash: {s:?}");
    }

    /// The real recordings of an owner with a Temporary key member and a
    /// key member asking to be one of your devices (scripts/
    /// record-cli-contract.sh).
    #[test]
    fn the_real_owner_output_reads_in_plain_words() {
        let get = |n: &str| -> Value {
            let p = format!("{}/fixtures/real/{n}.json", env!("CARGO_MANIFEST_DIR"));
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))).unwrap()
        };
        let now = 1_796_965_000;
        let devs = devices(&get("devices"));
        assert_eq!(devs.len(), 2, "both key members read");
        assert!(devs.iter().all(is_key_member), "a key member is not listed as one of your devices");
        let sb = sidebar(&devs, "", now);
        for r in sb.own.iter().chain(&sb.own_off).chain(&sb.temp) {
            plain_of("a sidebar row", &format!("{} | {} | {} | {}", r.name, r.right, r.spoken, r.line));
        }
        for g in key_groups(&devs) {
            plain_of("a key group", &format!("{} | {}", g.label(), g.detail()));
        }
        for d in &devs {
            plain_of("a device name", &d.shown());
            plain_of("a status line", &status_line(d, now));
            plain_of("a short status", &short_status(d, now));
            for (k, v) in facts(d, now).iter().chain(&glance(d, None, now)).chain(&addresses(d)) {
                if !["Address", "Mesh", "Name on your mesh"].contains(&k.as_str()) {
                    plain_of(&format!("the fact {k}"), v);
                }
            }
        }
        let grants = tunlion_desktop_common::grants::parse(&get("grants")).expect("grants read");
        for g in &grants {
            plain_of("a grant", &g.summary);
        }
        let keys = get("join-keys");
        let f = fleet(None, Some(&get("pending")), Some(&keys), "this-host");
        plain_of("the fleet", &format!("{:?}", f));
    }

    /// The real `tunlion set --json` of a fresh install (names and paths
    /// made neutral): every setting the CLI lists reaches the window, with
    /// the words the Advanced list shows, and every kind is one the editor
    /// knows. A new key or kind in the CLI that the window cannot show
    /// fails here, not in front of a person.
    #[test]
    fn every_setting_the_cli_lists_reaches_the_window() {
        let v: Value = serde_json::from_str(include_str!("../fixtures/set-real.json")).unwrap();
        let cli_keys: Vec<&str> = v.as_array().unwrap().iter().filter(|r| r["scope"] == "global").map(|r| r["key"].as_str().unwrap()).collect();
        let rows = settings(&v);
        assert_eq!(rows.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(), cli_keys, "no key dropped or reordered");
        assert!(rows.len() >= 25, "{} settings", rows.len());
        for r in &rows {
            assert!(!r.help.is_empty(), "{} has no help", r.key);
            assert!(["bool", "enum", "list", "path", "text"].contains(&r.kind.as_str()), "{}: kind {}", r.key, r.kind);
            assert!(r.kind != "enum" || !r.choices.is_empty(), "{}: an enum with no choices", r.key);
        }
        for k in CURATED {
            assert!(value_of(&rows, k).is_some(), "the curated row {k} is not in the CLI's list");
        }
        assert_eq!(rows.iter().filter(|r| r.per_device).count(), 6, "the per-device keys, each with its override rows");
    }

    /// The real `tunlion requests --json` of a fresh install (fields the
    /// CLI leaves out when empty are absent): the window's reader takes it.
    #[test]
    fn the_real_empty_requests_report_reads() {
        let raw = include_str!("../fixtures/requests-real.json");
        let report: tunlion_desktop_common::api_types::RequestsReport = serde_json::from_str(raw).expect("the desktop's own reader takes the CLI's output");
        assert!(report.ok && report.asks.is_empty() && report.owner_asks.is_empty() && !report.phone_available);
        assert!(signed_requests_report(&report).is_empty());
        let v: Value = serde_json::from_str(raw).unwrap();
        assert!(crate::bridge::owner_ask::rows(&v).is_empty());
    }

    #[test]
    fn a_waiting_change_reads_as_the_clis_sentence() {
        let owner = json!({"owner_key_here": true, "credentials": [{"kind": "device", "label": "macbook", "here": true, "live": true}]});
        let key = "81eb37bf".repeat(8);
        let pending = json!({"ok": true, "count": 1, "items": [{"summary": format!("enrol {key} (until revoked)"), "sentence": "Make pixel one of your devices.", "queued_by_name": "studio"}]});
        let f = fleet(Some(&owner), Some(&pending), None, "This Mac");
        assert_eq!(f.lines[1].2, "Make pixel one of your devices. · from studio");
    }

    #[test]
    fn a_waiting_change_never_shows_a_whole_key() {
        let owner = json!({"owner_key_here": true, "credentials": [{"kind": "device", "label": "macbook", "here": true, "live": true}]});
        let key = "81eb37bf".repeat(8);
        let pending = json!({"ok": true, "count": 1, "items": [{"summary": format!("enrol {key} (until revoked)"), "queued_by_name": "studio"}]});
        let f = fleet(Some(&owner), Some(&pending), None, "This Mac");
        assert_eq!(f.lines[1].2, "enrol key 81eb 37bf (until revoked) · from studio");
        assert!(!f.lines[1].2.contains(&key));
    }

    #[test]
    fn fleet_is_absent_without_a_live_owner_key_here() {
        let owner = json!({"owner_key_here": true, "credentials": [
            {"kind": "device", "label": "macbook", "here": true, "live": true},
            {"kind": "passkey", "label": "iPhone", "here": false, "live": true},
            {"kind": "passkey", "label": "YubiKey", "here": false, "live": true},
            {"kind": "passkey", "label": "old", "here": false, "live": false}
        ]});
        let pending = json!({"ok": true, "count": 1, "items": [{"summary": "Freeze old-laptop", "queued_by_name": "studio"}]});
        let keys = json!({"keys": [{"name": "home-servers", "used": 3}, {"key_id": "3f9c", "uses": 1, "used": 0}]});
        let f = fleet(Some(&owner), Some(&pending), Some(&keys), "This Mac");
        assert!(f.here);
        assert_eq!(f.lines[0].2, "This Mac (device key) · iPhone · YubiKey", "a removed key is not listed; no Touch ID is claimed");
        assert_eq!((f.lines[1].1.as_str(), f.lines[1].2.as_str()), ("1", "Freeze old-laptop · from studio"));
        assert_eq!(f.lines[2].2, "home-servers (reusable, 3 used) · 3f9c (0/1 used)");
        assert_eq!(f.lines.len(), 3, "no Groups line when no key names a group; no rules line before #964");
        let keys = json!({"keys": [
            {"name": "home-servers", "used": 3, "groups": ["home", "servers"], "devices": ["nas", "dvps"]},
            {"name": "gpu-box", "uses": 1, "used": 1, "groups": ["servers"], "devices": ["gpu"]}
        ]});
        let f = fleet(Some(&owner), Some(&pending), Some(&keys), "This Mac");
        assert_eq!(f.lines[3], ("Groups".to_string(), "2".to_string(), "home, servers".to_string()));
        // The CLI's answer decides, whatever the credentials say.
        let elsewhere = json!({"owner_key_here": false, "credentials": [{"kind": "device", "here": false, "live": true}]});
        assert_eq!(fleet(Some(&elsewhere), None, None, "x"), Fleet::default(), "the owner key is on another device");
        let not_said = json!({"credentials": [{"kind": "device", "here": true, "live": true}]});
        assert!(!fleet(Some(&not_said), None, None, "x").here, "no owner_key_here from the CLI: none is claimed");
        assert!(!fleet(None, None, None, "x").here, "no owner store");
    }

    /// No platform passkey on Linux: the proof words never promise one.
    #[test]
    fn the_proof_words_name_a_method_this_os_has() {
        let w = proof_word();
        if cfg!(target_os = "macos") {
            assert_eq!(w, "Touch ID");
        } else if cfg!(windows) {
            assert_eq!(w, "Windows Hello");
        } else {
            assert_eq!(w, "your owner key");
            assert!(!w.contains("passkey"));
        }
    }

    /// The intended primary setup: a Touch ID owner key here and no file
    /// key (the owner's Mac, `tunlion owner list --json` as it printed it,
    /// with the CLI's `owner_key_here`). Fleet and join keys are offered,
    /// and the key is named as held here.
    #[test]
    fn a_touch_id_key_here_is_an_owner_key_here() {
        let mut owner = json!({
            "credentials": [
                {"kind": "passkey", "label": "Touch ID", "here": true, "live": true, "rank": 2},
                {"kind": "phrase", "here": false, "live": true, "rank": 3}
            ],
            "touchid_offered": true,
            "owner_key_here": true
        });
        let f = fleet(Some(&owner), None, None, "This Mac");
        assert!(f.here, "the CLI says an owner key is here: Fleet and join keys");
        assert!(f.touchid);
        assert_eq!(f.lines[0].2, "Touch ID on This Mac · recovery phrase");
        // The helper not ready: the CLI says no, and the window follows.
        owner["owner_key_here"] = json!(false);
        assert!(!fleet(Some(&owner), None, None, "This Mac").here);
    }

    /// owner_line is the one reader of a credential's kind and holder, and
    /// fleet() the one reader of `owner_key_here`: no other production
    /// line in the desktop sources reads `credentials`, a `here` field or
    /// `owner_key_here`.
    #[test]
    fn only_owner_line_reads_credentials() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let mut hits = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let text = std::fs::read_to_string(&p).unwrap();
            // Each module's tests hold the fixtures; cut them off.
            let code = text.split("#[cfg(test)]\nmod tests").next().unwrap_or_default();
            let mut inside: Option<&str> = None;
            for (n, l) in code.lines().enumerate() {
                if l.starts_with("fn owner_line(") {
                    inside = Some("owner_line");
                } else if l.starts_with("pub fn fleet(") {
                    inside = Some("fleet");
                } else if l.starts_with('}') {
                    inside = None;
                    continue;
                }
                let creds = l.contains(concat!("\"credent", "ials\"")) || l.contains(concat!("[\"he", "re\"]"));
                let said = l.contains(concat!("\"owner_key", "_here\""));
                let allowed = (creds && inside == Some("owner_line")) || (said && inside == Some("fleet"));
                if (creds || said) && !allowed {
                    hits.push(format!("{}:{}", p.display(), n + 1));
                }
            }
        }
        assert!(hits.is_empty(), "credentials are read only by owner_line, owner_key_here only by fleet: {hits:?}");
    }

    /// The dialog says what will happen here before the click, by the CLI's
    /// rule: the phone first, then this device's Touch ID key, else no key
    /// can be made and no button is offered.
    #[test]
    fn the_join_key_dialog_says_what_this_device_will_ask() {
        let mut owner = json!({"owner_key_here": true, "credentials": [{"kind": "device", "label": "macbook", "here": true, "live": true}]});
        assert!(!fleet(Some(&owner), None, None, "This Mac").touchid, "no Touch ID key named: none is claimed");
        owner["touchid_offered"] = json!(true);
        assert!(fleet(Some(&owner), None, None, "This Mac").touchid);

        assert_eq!(key_way(false, true), KeyWay::TouchId);
        assert_eq!(key_way_line(key_way(false, true), true), "Making it asks for Touch ID.");
        assert_eq!(key_way(true, false), KeyWay::Phone { touchid: false });
        assert_eq!(key_way_line(key_way(true, false), true), "Making it asks your phone.");
        assert_eq!(key_way_line(key_way(true, true), true), "Making it asks your phone, or Touch ID here.");
        assert_eq!(key_way(false, false), KeyWay::Refused);
        let none = key_way_line(KeyWay::Refused, true);
        assert!(none.starts_with("This Mac has no Touch ID owner key") && none.contains("tunlion owner add --passkey"), "{none}");
        assert!(!none.contains("Making it asks"), "{none}");
        let elsewhere = key_way_line(KeyWay::Refused, false);
        assert!(elsewhere.contains("no phone can be asked") && elsewhere.contains("tunlion join-key create"), "{elsewhere}");
    }

    /// A failure is one sentence with the CLI's reason in it, never the lead
    /// twice or the CLI's own "refused:".
    #[test]
    fn a_join_key_failure_is_one_sentence_with_the_clis_reason() {
        let refused = "refused: without a terminal, a join key is made only with Touch ID or your Mac password, through a key this device does not hold; run `tunlion join-key create` at its terminal, or pass --phrase-file -";
        assert_eq!(key_error(refused, true), key_way_line(KeyWay::Refused, true));
        let served = key_error("refused: a join key is made only by someone at this device, never from a remote session", true);
        assert_eq!(served, "No join key was made: a join key is made only by someone at this device, never from a remote session.");
        assert_eq!(key_error("refused: no join key was made: the sensor failed", true), "No join key was made: the sensor failed.");
        assert_eq!(key_error("Touch ID: cancelled", true), "Not made: the prompt was cancelled. Nothing was created.");
        for e in [served, key_error("tunlion stopped without saying why", false)] {
            assert_eq!(e.to_lowercase().matches("no join key was made").count(), 1, "{e}");
            assert!(!e.contains("refused:"), "{e}");
        }
    }

    fn settings_json() -> Value {
        json!([
            {"key": "name", "value": "dvps", "scope": "global", "origin": "config", "default": "host", "help": "Display name", "kind": "text", "choices": [], "per_device": false, "group": "This device"},
            {"key": "relay", "value": "auto", "scope": "global", "origin": "default", "default": "auto", "help": "Relay policy", "kind": "enum", "choices": ["auto", "always", "never"], "per_device": true, "group": "Connections"},
            {"key": "auto-extract", "value": "off", "scope": "global", "origin": "env:X", "default": "off", "help": "Unpack", "kind": "bool", "choices": [], "per_device": true, "group": "This device"},
            {"key": "prefer", "value": "", "scope": "global", "origin": "default", "default": "", "help": "Prefer", "kind": "list", "choices": [], "per_device": true, "group": "Connections", "strength": "soft"},
            {"key": "relay", "value": "never", "scope": "peer:studio", "origin": "peer:studio", "default": "auto"}
        ])
    }

    #[test]
    fn the_stun_setting_reads_as_its_servers_and_none_as_empty() {
        assert_eq!(stun_items("stun:stun.l.google.com:19302"), ["stun:stun.l.google.com:19302"]);
        assert_eq!(stun_items("stun:a:1, stun:b:2"), ["stun:a:1", "stun:b:2"]);
        assert!(stun_items("none").is_empty());
        assert!(stun_items("").is_empty());
        // A removal is `-URL` after `--`, so it is never read as a flag.
        assert_eq!(set_args("stun", "-stun:a:1", "", ""), ["set", "stun", "--", "-stun:a:1"]);
    }

    #[test]
    fn settings_carry_kind_provenance_and_each_devices_value() {
        let s = settings(&settings_json());
        assert_eq!(s.iter().map(|s| s.key.as_str()).collect::<Vec<_>>(), ["name", "relay", "auto-extract", "prefer"]);
        assert_eq!(s[1].choices, ["auto", "always", "never"]);
        assert_eq!(s[1].overrides, [("studio".to_string(), "never".to_string())]);
        assert_eq!(s[3].strength, "soft");
        assert_eq!((origin_kind(&s[0].origin), origin_kind(&s[1].origin), origin_kind(&s[2].origin)), (1, 0, 2));
        assert!(value_of(&s, AUTO_ACCEPT).is_none(), "send-as-request has not landed: the curated row says so");
        assert_eq!(relay_word("never"), "Never use the relay");
        assert_eq!(home_short("/Users/you/Downloads", Some("/Users/you")), "~/Downloads");
        assert_eq!(home_short("/Users/youth/x", Some("/Users/you")), "/Users/youth/x");
        assert_eq!(set_command("drop-dir", "/a b"), "tunlion set drop-dir '/a b'");
    }

    #[test]
    fn a_change_is_one_argv_whose_value_is_never_a_flag() {
        assert_eq!(set_args("relay", "never", "", ""), ["set", "relay", "--", "never"]);
        assert_eq!(set_args("relay", "never", "studio", ""), ["set", "relay", "--peer", "studio", "--", "never"]);
        assert_eq!(set_args("shell-program", "-l bash", "", ""), ["set", "shell-program", "--", "-l bash"]);
        assert_eq!(set_args("prefer", "eth0", "", "hard"), ["set", "prefer", "--hard", "--", "eth0"]);
        assert_eq!(set_args("relay", "auto", "", "hard"), ["set", "relay", "--", "auto"], "strength is prefer's alone");
        assert_eq!(unset_args("relay", ""), ["set", "relay", "--unset"]);
        assert_eq!(unset_args("relay", "nas"), ["set", "relay", "--unset", "--peer", "nas"]);
    }

    #[test]
    fn what_the_cli_said_is_one_clean_line() {
        assert_eq!(said_line("\u{1b}[32m✓\u{1b}[0m relay: auto → never (global)\n  applied to the running daemon\n"), "relay: auto → never (global) · applied to the running daemon");
        assert_eq!(said_line("error: 'relay' expects one of: auto, always, never\n"), "'relay' expects one of: auto, always, never");
        assert_eq!(said_line(""), "");
    }

    #[test]
    fn polling_slows_when_unfocused_and_stops_when_minimized() {
        use std::time::Duration;
        assert_eq!(poll_every(true, false), Some(Duration::from_secs(5)));
        assert_eq!(poll_every(false, false), Some(Duration::from_secs(30)));
        assert_eq!(poll_every(true, true), None);
    }

    #[test]
    fn open_a_shell_starts_the_system_terminal_with_tl_shell() {
        let mac = terminal_commands("macos", "/Applications/tunlion.app/Contents/MacOS/tunlion", "dvps", None, None);
        assert_eq!(mac[0].0, "osascript");
        assert_eq!(mac[0].1[1], "tell application \"Terminal\" to do script \"/Applications/tunlion.app/Contents/MacOS/tunlion shell dvps\"");
        // Any name opens a shell, and none is ever parsed as a command: on
        // Windows no cmd and no wt for a name that is not plain (the name is
        // one argument of tl itself); on sh it is one quoted word.
        for name in ["a&calc", "a|b", "a^b", "a\"b", "a'b", "Den Laptop 2", "a;b", "$(x)", "a`b`", ".x", "a%PATH%"] {
            let win = terminal_commands("windows", r"C:\tl\tunlion.exe", name, Some("wt"), None);
            assert_eq!(win, [(r"C:\tl\tunlion.exe".to_string(), vec!["shell".to_string(), name.to_string()])], "{name:?}: no cmd, no wt");
            // sh: one word, quoted whenever it holds anything but name
            // characters; macOS: that line, escaped for AppleScript.
            let word = sh_quote(name);
            assert!(word.starts_with('\'') || name.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:@".contains(c)), "{name:?} not quoted: {word}");
            let lin = terminal_commands("linux", "tl", name, None, Some("kitty"));
            assert_eq!(lin[0].1.last().unwrap(), &format!("tl shell {word}"));
            let mac = terminal_commands("macos", "tl", name, None, None);
            assert!(mac[0].1[1].contains(&format!("tl shell {word}").replace('\\', "\\\\").replace('"', "\\\"")), "{name:?}: {}", mac[0].1[1]);
        }
        assert!(terminal_commands("windows", r"C:\tl\tunlion.exe", "a\nb", None, None).is_empty(), "a control character is no name");
        for os in ["windows", "linux", "macos"] {
            assert!(terminal_commands(os, r"C:\tl\tunlion.exe", "--request", None, None).is_empty(), "{os}: a leading - reaches tl as an option");
        }
        assert_eq!(terminal_commands("windows", r"C:\tl\tunlion.exe", "dvps", Some("wt"), None)[0].0, "wt", "a plain name may use Windows Terminal");
        assert!(shell_name_ok("dvps.lion") && shell_name_ok("media-pc") && shell_name_ok("old_laptop"));
        let lin = terminal_commands("linux", "/usr/bin/tunlion", "dvps.lion", None, Some("kitty"));
        assert_eq!(lin[0], ("kitty".to_string(), ["-e", "sh", "-c", "/usr/bin/tunlion shell dvps.lion"].map(String::from).to_vec()));
        assert_eq!(lin.len(), 5, "$TERMINAL, then the usual terminals in order");
        let win = terminal_commands("windows", r"C:\tl\tunlion.exe", "dvps", None, None);
        assert_eq!(win[0].1.last().unwrap(), "dvps", "an argument of its own, never a shell line");
        assert_eq!(clipboard_commands("linux", true)[0].0, "wl-copy");
        assert_eq!(folder_pick_commands("macos")[0].1[1], "POSIX path of (choose folder with prompt \"Received files go to\")");
        assert_eq!(folder_pick_commands("linux").len(), 2);
    }

    /// Q4: the terminal picked in Settings is tried first, then the usual
    /// ones; Settings offers only the terminals found here.
    #[test]
    fn the_terminal_picked_in_settings_is_tried_first() {
        let tl = "/usr/bin/tunlion";
        let line = "/usr/bin/tunlion shell studio";
        let picked = terminal_commands("linux", tl, "studio", Some("alacritty"), Some("kitty"));
        assert_eq!(picked[0], ("alacritty".to_string(), ["-e", "sh", "-c", line].map(String::from).to_vec()));
        assert_eq!(picked[1].0, "kitty", "then $TERMINAL");
        assert_eq!(picked.iter().map(|c| c.0.as_str()).collect::<Vec<_>>()[2..], ["x-terminal-emulator", "gnome-terminal", "konsole", "xterm"]);
        assert_eq!(terminal_commands("linux", tl, "studio", Some("gnome-terminal"), None)[0].1, ["--", "sh", "-c", line]);
        assert_eq!(terminal_commands("linux", tl, "studio", Some("wezterm"), None)[0].1, ["start", "--", "sh", "-c", line]);
        assert_eq!(terminal_commands("linux", tl, "studio", Some("foot"), None)[0].1, ["sh", "-c", line]);
        // The system default ("") is the usual list, unchanged.
        assert_eq!(terminal_commands("linux", tl, "studio", Some(""), None), terminal_commands("linux", tl, "studio", None, None));
        let iterm = terminal_commands("macos", "tl", "dvps", Some("iTerm"), None);
        assert_eq!(iterm[0].1[1], "tell application \"iTerm\" to create window with default profile command \"tl shell dvps\"");
        assert!(iterm[1].1[1].contains("\"Terminal\""), "Terminal after it");
        let wt = terminal_commands("windows", r"C:\tl\tunlion.exe", "dvps", Some("wt"), None);
        assert_eq!(wt[0], ("wt".to_string(), ["new-tab", "--title", "tunlion", r"C:\tl\tunlion.exe", "shell", "dvps"].map(String::from).to_vec()));
        assert_eq!(wt[1], (r"C:\tl\tunlion.exe".to_string(), vec!["shell".to_string(), "dvps".to_string()]), "then tl itself in a new console");
        // Only the .exe by its full path: never a shim cmd would parse.
        for bad in [r"C:\tl\tl.cmd", r"C:\tl\tl.bat", "tunlion.exe", "tl", r"C:\tl\tunlion"] {
            assert!(terminal_commands("windows", bad, "dvps", None, None).is_empty(), "{bad}");
        }
        assert!(windows_exe_path(r"\\host\share\tunlion.EXE"));
        // Settings: the system default first, then only what is here.
        let here = terminal_choices("linux", |t| t == "konsole" || t == "xterm");
        assert_eq!(here.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), ["", "konsole", "xterm"]);
        assert_eq!(here[0].1, "System default");
        assert_eq!(terminal_choices("windows", |_| false).len(), 1, "nothing found: only the system default");
    }

    #[test]
    fn the_device_menu_copies_one_command_per_verb() {
        assert_eq!(device_commands("studio", false), ["tunlion shell studio", "tunlion send <file> --to studio", "tunlion mount studio", "tunlion reach studio --json"]);
        assert_eq!(device_commands("jane-thinkpad", true), ["tunlion send <file> --to jane-thinkpad"]);
        // Commands say the name the CLI printed for them (`commandName`),
        // else the key name the device is addressed by.
        let rows = devices(&json!({"data": {"devices": [
            {"name": "dovm", "keyName": "f44b33c3d03b5b42db6a", "commandName": "dovm"},
            {"name": "web", "keyName": "0c4f1a9e2b7d8a3c5e61", "commandName": "0c4f1a9e2b7d8a3c5e61"},
            {"name": "lab", "keyName": "2d4f1a9e2b7d8a3c5e61"}
        ]}}));
        let cmd = |label: &str| rows.iter().find(|d| d.label == label).unwrap().command_name().to_string();
        assert_eq!(cmd("dovm"), "dovm");
        assert_eq!(cmd("web"), "0c4f1a9e2b7d8a3c5e61", "the CLI's word, not the label");
        assert_eq!(cmd("lab"), "2d4f1a9e2b7d8a3c5e61", "none given: the address");
        assert_eq!(ask_verb("mount"), "open folders");
        assert_eq!(ask_verb("transfer"), "send files");
    }

    #[test]
    fn make_a_code_is_one_add_verb_and_the_cli_mints_the_words() {
        assert_eq!(own_code_args(" phone ").unwrap(), ["add", "--for", "device", "--name", "phone", "--via", "code", "--json"]);
        assert!(own_code_args("phone").unwrap().iter().all(|a| a != "--word"), "no words minted here");
        // The name is optional (the owner's decision, reversing the required
        // name this test asserted since 6f225aea7): no name, no --name.
        assert_eq!(own_code_args("").unwrap(), ["add", "--for", "device", "--via", "code", "--json"]);
        assert_eq!(own_code_args("  ").unwrap(), ["add", "--for", "device", "--via", "code", "--json"]);
        assert_eq!(own_code_args("--out=x"), None, "never read as a flag");
        assert_eq!(own_code_args("a\nb"), None);
        assert_eq!(own_code_args(&"x".repeat(65)), None);
    }

    /// "Your devices" opens to the devices it stands for, by name, and the
    /// rules that grant the line on this device now: not a never, not a
    /// queued or ended rule, not a rule on another device or another verb.
    #[test]
    fn a_here_line_names_its_devices_and_the_rules_behind_it() {
        let d = devices(&json!({"data": {"devices": [
            {"name": "laptop", "tier": "FLEET", "caps": ["transfer", "shell"]},
            {"name": "pixel-6a", "tier": "FLEET", "caps": ["transfer"]},
            {"name": "jane", "tier": "PAIRED", "caps": ["mount"]}
        ]}}));
        let rules = tunlion_desktop_common::access::rules(&json!({"ok": true, "rules": [
            {"name": "a1", "kind": "grant", "verb": "files", "who": {"type": "all"}, "on": {"type": "all"}, "on_matches": ["mac", "laptop"], "who_matches": ["laptop"], "state": "counts", "sentence": "@all may send files to @all"},
            {"name": "a2", "kind": "never", "verb": "files", "who": {"type": "group", "name": "guests"}, "on": {"type": "all"}, "on_matches": ["mac"], "state": "counts"},
            {"name": "a3", "kind": "grant", "verb": "files", "who": {"type": "device", "name": "x"}, "on": {"type": "device", "name": "mac"}, "on_matches": ["mac"], "state": "queued"},
            {"name": "a4", "kind": "grant", "verb": "files", "who": {"type": "all"}, "on": {"type": "device", "name": "nas"}, "on_matches": ["nas"], "state": "counts"},
            {"name": "a5", "kind": "grant", "verb": "shell", "who": {"type": "device", "name": "laptop"}, "on": {"type": "device", "name": "mac"}, "on_matches": ["mac"], "state": "counts"}
        ]})).unwrap();
        let (who, from) = here_sources(&d, Some(&rules), "mac", "transfer");
        assert_eq!(who, ["laptop", "pixel-6a"]);
        assert_eq!(from, [("a1".to_string(), "@all may send files to @all".to_string())]);
        let (who, from) = here_sources(&d, Some(&rules), "mac", "shell");
        assert_eq!(who, ["laptop"]);
        assert_eq!(from.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["a5"]);
        assert_eq!(here_sources(&d, Some(&rules), "mac", "mount"), (vec!["jane".to_string()], vec![]));
        // No `rules` from this CLI: the names, and no rule invented.
        assert_eq!(here_sources(&d, None, "mac", "transfer").1, vec![]);
    }

    /// An offline device's page says what this device knows: when it was
    /// last seen (or that it never was), a known failure when the CLI
    /// reported one (tunlion stopped here, off the server, a refused link,
    /// its access ended), and otherwise that the reason is not known, with
    /// one step to take. Nothing the CLI did not say.
    #[test]
    fn an_offline_device_says_what_is_known_and_what_to_do() {
        let now = 1_000_000;
        let dev = |extra: Value| {
            let mut d = json!({"name": "pixel-6a", "tier": "FLEET", "online": false, "caps": []});
            for (k, v) in extra.as_object().unwrap() {
                d[k] = v.clone();
            }
            devices(&json!({"data": {"devices": [d]}})).remove(0)
        };
        // Never seen, no failure known: says so, and the one step.
        let f = offline_facts(&dev(json!({})), "This Mac", false, now);
        assert_eq!(f.seen, "pixel-6a hasn't been seen from this Mac.");
        assert!(!f.known);
        assert_eq!(f.why, "Why is not known: this Mac has had no word from it.");
        assert_eq!(f.next, "Open tunlion on pixel-6a.");
        let f = offline_facts(&dev(json!({"tier": "PAIRED"})), "This Mac", true, now);
        assert_eq!(f.next, "Ask them to open tunlion on pixel-6a.");
        // Seen: when, in words and how long ago.
        let f = offline_facts(&dev(json!({"lastSeen": now - 3 * 3600})), "This Mac", false, now);
        assert!(f.seen.starts_with("Last seen from this Mac ") && f.seen.ends_with(" (3 hours ago)."), "{}", f.seen);
        // The failure the CLI named (its order, not the window's), with its step.
        let why = |w: Value| dev(json!({ "offlineWhy": w }));
        let f = offline_facts(&why(json!({"kind": "not_running"})), "This Mac", false, now);
        assert!(f.known && f.why.starts_with("tunlion isn't running on this Mac"), "{f:?}");
        // A daemon that did not answer is never "isn't running".
        let f = offline_facts(&why(json!({"kind": "no_answer", "reason": "tunlion did not answer in time"})), "This Mac", false, now);
        assert_eq!(f.why, "tunlion on this Mac did not answer (tunlion did not answer in time), so whether it can reach pixel-6a is not known.");
        assert!(f.known && !f.why.contains("isn't running"), "{f:?}");
        let f = offline_facts(&why(json!({"kind": "off_server", "state": "reconnecting"})), "This Mac", false, now);
        assert!(f.known && f.why == "This Mac is off the tunlion server (reconnecting), so it can't find pixel-6a.", "{f:?}");
        assert_eq!(f.next, "Check this Mac's internet connection.");
        let refused = why(json!({"kind": "refused", "reason": "it did not run the link key exchange", "at": null}));
        let f = offline_facts(&refused, "This Mac", false, now);
        assert_eq!(f.why, "This Mac refused its last link with pixel-6a: it did not run the link key exchange.");
        assert_eq!(f.next, "Update tunlion on pixel-6a and open it.");
        let f = offline_facts(&why(json!({"kind": "access", "state": "revoked"})), "This Mac", false, now);
        assert!(f.known && f.why == "Its access here is revoked, so this Mac doesn't link to it." && f.next.is_empty(), "{f:?}");
        // A kind this build does not know claims no failure; nor does a
        // revoked row the CLI named no reason for (the window decides none).
        assert!(!offline_facts(&why(json!({"kind": "later"})), "This Mac", false, now).known);
        assert!(!offline_facts(&dev(json!({"state": "revoked"})), "This Mac", false, now).known);
        // Every line is whole.
        for f in [offline_facts(&dev(json!({})), "", false, now), offline_facts(&refused, "This Mac", false, now)] {
            for l in [&f.seen, &f.why, &f.next].into_iter().filter(|l| !l.is_empty()) {
                assert!(l.ends_with('.') && !l.contains("  ") && !l.contains(" ."), "{l}");
            }
        }
    }

    /// Let someone in, another person: the code it makes carries exactly
    /// the access and the length picked, on the CLI's pairing path for a
    /// person, for every set of boxes and every length; the sentence shown
    /// is made by the same call, so the two cannot disagree.
    #[test]
    fn another_person_gets_the_invitation_the_page_shows() {
        let tail = |caps: &str, len: &str| ["add", "--for", "person", "--allow", caps, "--expires", len, "--via", "code", "--json"].map(String::from).to_vec();
        assert_eq!(invite_plan(1, 2, "This Mac").argv.unwrap(), tail("transfer", "24h"));
        assert_eq!(invite_plan(2, 0, "This Mac").argv.unwrap(), tail("mount", "1h"));
        assert_eq!(invite_plan(4, 3, "This Mac").argv.unwrap(), tail("shell", "7d"));
        assert_eq!(invite_plan(7, 1, "This Mac").argv.unwrap(), tail("transfer,mount,shell", "8h"));
        for mask in 1..8 {
            for (l, (label, len)) in INVITE_LENGTHS.iter().enumerate() {
                let p = invite_plan(mask, l as i32, "This Mac");
                let argv = p.argv.expect("a plan to run");
                let caps: Vec<&str> = argv[4].split(',').collect();
                assert_eq!(argv[6], *len);
                // Every box ticked is in --allow and in the sentence; no other.
                for (i, (_, cap, word)) in INVITE_WHATS.iter().enumerate() {
                    let on = mask & (1 << i) != 0;
                    assert_eq!(caps.contains(cap), on, "{mask} {cap}");
                    assert_eq!(p.line.contains(word), on, "{mask} {word}: {}", p.line);
                }
                assert!(p.line.contains(&format!(", for {label}, counted from when they join.")), "{}", p.line);
            }
        }
        // Every value is one the CLI's pairing takes: what a pairing grants,
        // and a length its `code_pair_ttl` bounds (1 s to 30 days).
        for (_, len) in INVITE_LENGTHS {
            let (n, unit) = len.split_at(len.len() - 1);
            let secs = n.parse::<u64>().unwrap() * match unit { "h" => 3600, "d" => 86_400, _ => panic!("{len}") };
            assert!(secs > 0 && secs <= 30 * 86_400, "{len}");
        }
        assert_eq!(INVITE_LENGTHS[INVITE_DEFAULT_LENGTH], ("1 day", "24h"), "the CLI's own length for a person");
        // Nothing ticked: nothing to run, and the line says so.
        assert_eq!(invite_plan(0, 2, "This Mac"), Plan { line: "Pick what they may do.".into(), argv: None });
        assert_eq!(invite_plan(1, 9, "This Mac").argv.unwrap(), tail("transfer", "24h"), "a length out of range is the default");
    }

    /// Every sentence a path shows is whole: no "until .", no doubled
    /// space, no empty slot, for every choice.
    #[test]
    fn let_someone_in_says_a_whole_sentence_for_every_choice() {
        let mut lines = vec![];
        for here in ["This Mac", "", "work-pc"] {
            for mask in 0..8 {
                for l in -1..5 {
                    lines.push(invite_plan(mask, l, here).line);
                }
            }
            for name in ["", "phone", " lap top", "-x"] {
                lines.push(own_plan(name, None).line);
            }
        }
        for g in ["ci", "", "two words"] {
            for (t, m) in [(true, true), (true, false), (false, true), (false, false)] {
                for l in -1..5 {
                    lines.push(key_plan(g, t, m, l).line);
                }
            }
        }
        for s in &lines {
            assert!(!s.contains("  ") && !s.contains(" .") && !s.contains(" ,") && !s.contains("until ."), "{s}");
            assert!(s.ends_with('.') && s.chars().next().is_some_and(char::is_uppercase), "{s}");
        }
        assert_eq!(
            invite_plan(3, 2, "This Mac").line,
            "Whoever uses this code can use this Mac for files and folders, for 1 day, counted from when they join. The code works once, for 10 minutes."
        );
        assert_eq!(invite_gets(7, 0, "This Mac"), "use this Mac for files, folders and a shell, for 1 hour");
        assert_eq!(invite_gets(0, 0, "This Mac"), "");
    }

    /// My own new device: the code's argv and its sentence from one call;
    /// a name that is not plain runs nothing.
    #[test]
    fn my_own_device_with_someone_at_it_is_a_pairing_code() {
        let p = own_plan(" phone ", None);
        assert_eq!(p.argv.unwrap(), ["add", "--for", "device", "--name", "phone", "--via", "code", "--json"]);
        assert!(p.line.starts_with("Whoever uses this code joins your devices as phone."), "{}", p.line);
        let p = own_plan("", None);
        assert_eq!(p.argv.unwrap(), ["add", "--for", "device", "--via", "code", "--json"]);
        assert_eq!(own_plan("--out=x", None).argv, None);
        // Where `add --for device` refuses, the page says the CLI's refusal
        // and runs nothing: no sentence of the window's own (bug 7).
        let refused = "This device cannot make another device one of yours: your owner key is on studio (1a2b3c4d), not here.";
        let p = own_plan("phone", Some(refused));
        assert_eq!((p.line.as_str(), p.argv), (refused, None));
        let owner = json!({"owner_key_here": false, "own_device_refused": refused, "credentials": []});
        assert_eq!(fleet(Some(&owner), None, None, "This Mac").own_refused.as_deref(), Some(refused));
    }

    /// My own device, nobody at it: the join key's argv and sentence from
    /// one call, for every choice; no group, no key.
    #[test]
    fn my_own_device_with_nobody_at_it_is_a_join_key() {
        let p = key_plan(" ci ", true, false, 2);
        assert_eq!(p.argv.unwrap(), ["join-key", "create", "--group=ci", "--expires=30d", "--ephemeral", "--json"]);
        assert_eq!(p.line, "One device can join group ci with this key for 30 days; each is removed when it ends. It can send files, nothing more, unless you grant it. The key is shown once.");
        let p = key_plan("servers", false, true, 0);
        assert_eq!(p.argv.unwrap(), ["join-key", "create", "--group=servers", "--expires=1d", "--reusable", "--json"]);
        assert!(p.line.starts_with("Any number of devices can join group servers with this key for 1 day; each stays until you remove it."), "{}", p.line);
        for (i, (label, len)) in KEY_LENGTHS.iter().enumerate() {
            let p = key_plan("ci", false, false, i as i32);
            assert!(p.line.contains(&format!(" for {label};")) && p.argv.unwrap().contains(&format!("--expires={len}")));
        }
        assert_eq!(key_plan("", false, false, 0).argv, None);
        assert_eq!(key_plan("a b", false, false, 0).argv, None);
    }

    /// The open list shows only what the CLI lists and can end: this
    /// window's code, outstanding invitations, join keys open for joins;
    /// never a used, revoked or expired key; each with the verb that ends it.
    #[test]
    fn open_codes_and_keys_are_the_clis_and_say_what_ends_them() {
        let now = 1_000_000;
        let devices = json!({"data": {"invitations": [
            {"id": "a1b2c3d4e5f6", "name": "dana", "kind": "person", "usesLeft": 1, "maxUses": 1, "expires": now + 3600},
            {"id": "bad id;rm", "name": "x"},
            {"id": "ffeeddccbbaa", "name": null, "kind": "runner", "usesLeft": null, "maxUses": "forever", "expires": now + 7200}
        ]}});
        let keys = json!({"ok": true, "keys": [
            {"key_id": "3f9c2a7e5b1d0c84", "groups": ["servers"], "uses": 1, "used": 0, "expires": now + 86_400, "open": true},
            {"key_id": "8d41b07c2e6f9a13", "groups": ["ci"], "used": 4, "open": true},
            {"key_id": "1111111111111111", "groups": ["old"], "revoked": true, "open": false},
            {"key_id": "2222222222222222", "groups": ["gone"], "expired": true}
        ]});
        let items = open_items(Some(("brave-otter-1234", now + 600)), Some(&devices), Some(&keys), now);
        let keys_of: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys_of, ["code", "inv:a1b2c3d4e5f6", "inv:ffeeddccbbaa", "key:3f9c2a7e5b1d0c84", "key:8d41b07c2e6f9a13"]);
        assert_eq!((items[0].what.as_str(), items[0].action.as_str()), ("Pairing code brave-otter-1234", "Cancel"));
        assert!(items[0].sub.starts_with("works until "), "{}", items[0].sub);
        assert_eq!(items[1].what, "Invitation file for dana");
        assert!(items[1].sub.starts_with("For a person, 1 use left, until "), "{}", items[1].sub);
        assert_eq!((items[2].what.as_str(), items[2].action.as_str()), ("Invitation file ffeeddccbbaa", "Withdraw"));
        assert!(items[2].sub.starts_with("For a runner, any number of uses, until "), "{}", items[2].sub);
        assert_eq!((items[3].what.as_str(), items[3].action.as_str()), ("Join key for servers", "Revoke"));
        assert!(items[3].sub.starts_with("0 of 1 used, until "), "{}", items[3].sub);
        assert_eq!(items[4].sub, "4 used, any number");
        assert!(open_items(None, None, None, now).is_empty());
        assert_eq!(withdraw_args("a1b2c3d4e5f6").unwrap(), ["add", "--withdraw", "a1b2c3d4e5f6", "--yes", "--json"]);
        assert_eq!(withdraw_args("-x"), None);
        assert_eq!(revoke_key_args("3f9c2a7e5b1d0c84").unwrap(), ["join-key", "revoke", "3f9c2a7e5b1d0c84", "--json"]);
        assert_eq!(revoke_key_args("--yes"), None);
    }

    /// One place decides each: the invitation's sentence and argv are
    /// worded only here (the Slint page asks the plans through callbacks),
    /// and the window hides itself from captures only through
    /// [`capture_protected`]. A second copy fails this.
    #[test]
    fn let_someone_in_decides_in_one_place() {
        let slint = include_str!("../ui/window.slint");
        for twin in ["Whoever uses this code", "can join group", "When codes come to this window"] {
            assert!(!slint.contains(twin), "window.slint words `{twin}` itself");
        }
        let window = include_str!("window.rs");
        let production = window.split("#[cfg(test)]").next().unwrap();
        let calls: Vec<&str> = production.match_indices("keep_out_of_captures(").map(|(i, _)| &production[i..i + 80.min(production.len() - i)]).collect();
        assert!(!calls.is_empty());
        for c in calls {
            assert!(c.contains("capture_protected") || c.contains("false)"), "a capture block decided outside capture_protected: {c}");
        }
    }

    /// Only a join key on screen is hidden from captures; a pairing code,
    /// a guest code, a form or a result never is.
    #[test]
    fn only_a_long_lived_secret_is_hidden_from_captures() {
        assert!(capture_protected("keyshow"));
        for s in ["", "make", "making", "mcode", "mdone", "sheet", "key", "keymaking", "asks", "join", "joining", "rename"] {
            assert!(!capture_protected(s), "{s}");
        }
    }

    /// A router's page: each network it is on with who the rules let use
    /// it (never a never-rule, a queued or an ended rule, or another
    /// router's), its exit node grants, and what a Use row says.
    #[test]
    fn networks_say_who_may_use_them_from_the_rules() {
        let d = devices(&json!({"data": {"devices": [
            {"name": "studio", "forwards": true, "networks": [{"cidr": "192.168.1.0/24", "iface": "eth0"}, {"cidr": "10.40.0.0/16", "iface": "eth1"}]},
            {"name": "nas", "forwards": true, "networks": [{"cidr": "192.168.9.0/24", "iface": "en0"}]}
        ]}}));
        let rules = tunlion_desktop_common::access::rules(&json!({"ok": true, "rules": [
            {"name": "r1", "kind": "grant", "verb": "route:192.168.1.0/24", "who": {"type": "group", "name": "laptops"}, "on": {"type": "device", "name": "studio"}, "who_matches": ["mac", "pixel"], "on_matches": ["studio"], "state": "counts"},
            {"name": "r2", "kind": "never", "verb": "route:10.40.0.0/16", "who": {"type": "all"}, "on": {"type": "device", "name": "studio"}, "who_matches": ["mac"], "on_matches": ["studio"], "state": "counts"},
            {"name": "r3", "kind": "grant", "verb": "route:10.40.0.0/16", "who": {"type": "device", "name": "x"}, "on": {"type": "device", "name": "studio"}, "who_matches": ["x"], "on_matches": ["studio"], "state": "queued"},
            {"name": "r4", "kind": "grant", "verb": "route:0.0.0.0/0", "exit": true, "who": {"type": "device", "name": "mac"}, "on": {"type": "device", "name": "studio"}, "who_matches": ["mac"], "on_matches": ["studio"], "state": "counts"},
            {"name": "r5", "kind": "grant", "verb": "route:0.0.0.0/0", "exit": true, "who": {"type": "group", "name": "ci"}, "on": {"type": "device", "name": "nas"}, "who_matches": ["b1"], "on_matches": ["nas"], "state": "counts"}
        ]})).unwrap();
        let studio = d.iter().find(|x| x.name == "studio").unwrap();
        let nets = router_nets(studio, Some(&rules));
        assert_eq!((nets[0].state.as_str(), nets[0].sub.as_str(), nets[0].shared), ("Shared with 2 devices", "Allowed: mac, pixel", true));
        assert_eq!((nets[1].state.as_str(), nets[1].sub.as_str(), nets[1].shared), ("Not shared", "No device may use this network yet.", false));
        assert_eq!(router_nets(studio, None)[0].state, "", "no rules read: no claim either way");
        let ex = exit_users("studio", "studio", &rules);
        assert_eq!(ex, [ExitUser { rule: "r4".into(), who: "mac".into(), sub: "Granted: may send all internet traffic through studio".into() }]);
        assert_eq!(exit_users("nas", "nas", &rules)[0].who, "ci (b1)");
        // A Use row: granted by a rule, or this device's exit as the core
        // reports it; "In use" only from the core.
        let offers = use_offers(&d, "mac");
        let at = |router: &str, exit: bool| offers.iter().find(|u| u.router == router && u.exit == exit && (exit || u.cidr == "192.168.1.0/24" || router == "nas")).unwrap().clone();
        let ex = json!({"allowed": ["studio"], "inUse": "studio"});
        assert_eq!(use_state(&at("studio", false), Some(&rules), "mac", "mac", None), "Granted");
        assert_eq!(use_state(&at("nas", false), Some(&rules), "mac", "mac", None), "");
        assert_eq!(use_state(&at("studio", true), Some(&rules), "mac", "mac", Some(&ex)), "In use");
        assert_eq!(use_state(&at("studio", true), Some(&rules), "mac", "mac", None), "Granted", "the rule grants it; in use is the core's word only");
        assert_eq!(use_state(&at("nas", true), Some(&rules), "mac", "mac", Some(&ex)), "");
        assert_eq!(use_state(&at("studio", true), Some(&rules), "pixel", "mac", Some(&ex)), "", "another device's use is not this one's exits");
        assert_eq!(exit_in_use(Some(&ex)), Some(("studio".to_string(), "All internet traffic goes out through studio.".to_string())));
        assert_eq!(exit_in_use(Some(&json!({"allowed": ["nas"], "inUse": "evil"}))), None, "in use is believed only among the allowed");
        assert_eq!(exit_in_use(Some(&json!({"allowed": ["nas"], "inUse": null}))), None);
        assert_eq!(exit_in_use(None), None);
    }

    /// Another person's code, once used: the line says what they got; not
    /// before, and not for a code for a device of mine.
    #[test]
    fn a_used_code_says_what_they_got() {
        // Once they are in, the line says what they got; not before, and
        // not for Make a code.
        let paired = json!({"ok": true, "verb": "add", "label": "dana", "outcome": "paired"});
        let (tone, line) = code_end(Some(0), Some(&paired), false, true, "");
        assert_eq!(
            code_end_gets(tone, line.clone(), &invite_gets(1, 2, "This Mac")),
            "They used the code. dana is paired with this device. They can use this Mac for files, for 1 day."
        );
        assert_eq!(code_end_gets(tone, line.clone(), ""), line);
        let (tone, line) = code_end(None, None, true, true, "");
        assert_eq!(code_end_gets(tone, line.clone(), "send files to this Mac for 1 day"), line);
    }

    #[test]
    fn the_code_line_comes_first_and_the_result_after() {
        assert_eq!(code_line(r#"{"event":"code","code":"brave-otter-1234"}"#), CodeLine::Code("brave-otter-1234".into()));
        assert_eq!(code_line(r#"{"event":"code","code":""}"#), CodeLine::Other);
        assert_eq!(code_line(r#"{"event":"progress"}"#), CodeLine::Other);
        assert_eq!(code_line("not json"), CodeLine::Other);
        // The question, in the CLI's words; one missing part and it is not shown.
        let q = json!({"event": "confirm", "ask": "pixel asks to be one of your devices.", "name": "pixel",
            "key": "amber-otter-9 …", "full": "ab".repeat(32), "compare": "Compare this name and key.", "lines": []});
        assert_eq!(
            code_line(&q.to_string()),
            CodeLine::Confirm(OwnConfirm {
                ask: "pixel asks to be one of your devices.".into(),
                name: "pixel".into(),
                key: "amber-otter-9 …".into(),
                compare: "Compare this name and key.".into(),
            })
        );
        for k in ["ask", "name", "key", "compare"] {
            let mut part = q.clone();
            part[k] = json!("");
            assert_eq!(code_line(&part.to_string()), CodeLine::Other, "{k}");
        }
        assert_eq!(answer_line(true), r#"{"answer":"yes"}"#);
        assert_eq!(answer_line(false), r#"{"answer":"no"}"#);
        assert_eq!(PERSON_HERE, r#"{"person":"here"}"#);
        assert!(matches!(code_line(r#"{"ok":true}"#), CodeLine::Result(_)));
    }

    #[test]
    fn a_code_ends_in_one_true_line() {
        let out = |o: &str| json!({"ok": true, "verb": "add", "outcome": o});
        assert_eq!(code_end(None, None, true, true, "phone").0, 3, "a cancel is said as a cancel, whatever the exit");
        assert_eq!(code_end(Some(0), Some(&out("member")), false, true, "phone"), (1, "They used the code. phone is one of your devices now.".into()));
        assert!(code_end(Some(0), Some(&out("paired")), false, true, "dana").1.contains("dana is paired with this device"));
        let browser = code_end(Some(0), Some(&out("browser")), false, true, "phone").1;
        assert!(browser.contains("can't be one of your devices"), "a browser claim is never membership: {browser}");
        assert_eq!(code_end(Some(0), Some(&out("unconfirmed")), false, true, "phone").0, 2, "an unconfirmed certificate is not done");
        let external = code_end(Some(0), Some(&out("external")), false, true, "phone");
        assert_eq!(external.0, 2);
        assert!(external.1.contains("not one of your devices"), "{}", external.1);
        let silent = code_end(Some(0), None, false, true, "phone").1;
        assert!(!silent.contains("one of your devices"), "exit 0 alone claims nothing: {silent}");
        let err = json!({"ok": false, "error": {"message": "the code expired"}});
        assert_eq!(code_end(Some(1), Some(&err), false, true, "p").1, "The code ended: the code expired");
        assert!(code_end(Some(1), None, false, false, "p").1.starts_with("No code was made"));
        // No name typed: the name the CLI saved it under, which is also said
        // over a typed name the one name rule had to suffix.
        let saved = json!({"ok": true, "verb": "add", "label": "pixel", "outcome": "member"});
        assert_eq!(code_end(Some(0), Some(&saved), false, true, "").1, "They used the code. pixel is one of your devices now.");
        let suffixed = json!({"ok": true, "verb": "add", "label": "phone-1a2b", "outcome": "paired"});
        assert!(code_end(Some(0), Some(&suffixed), false, true, "phone").1.contains("phone-1a2b is paired"));
        assert!(code_end(Some(0), Some(&out("paired")), false, true, "").1.starts_with("They used the code. The other device is paired"));
    }

    #[test]
    fn join_and_rename_are_one_verb_each() {
        assert_eq!(join_args(" Brave-Otter-1234 ").unwrap(), ["join", "-y", "--json", "--", "brave-otter-1234"]);
        for not_a_code in ["-x", "two words", "", "laptop.invite", "/tmp/a-1", "./x-1", "brave-otter", "1234", "brave--1"] {
            assert_eq!(join_args(not_a_code), None, "{not_a_code:?}");
        }
        assert_eq!(rename_args("studio", "studio-2").unwrap(), ["devices", "rename", "--", "studio", "studio-2"]);
        assert_eq!(rename_args("--help", "laptop").unwrap()[3], "--help", "a flag-like old name stays a name");
        assert_eq!(rename_args("studio", "studio"), None);
        assert_eq!(rename_args("studio", "--x"), None);
        assert_eq!(failure("noise\n{\"ok\":false,\"error\":{\"message\":\"no such code\"}}"), "no such code");
        assert_eq!(failure("error: nope"), "nope");
    }
}
