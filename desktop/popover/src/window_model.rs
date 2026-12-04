//! The app window's data as rows, pure, so it is tested here. Everything
//! comes from the CLI's `--json`, through the same binary the tray runs:
//! - `devices --json`: the devices, online or not, the held link's route
//!   (`lan`, `direct`, `relay`), and what each may do on this device;
//! - `status --json`: what happened lately (`recent`);
//! - `requests --json`: the asks and what ends soon (the popover's rules,
//!   `crate::model`);
//! - `set --json`: every setting, its value and where it comes from, how to
//!   edit it, and each device's own values.
//!
//! An older CLI (the sidecar can lag the daemon, #899) may leave out a field
//! a newer one gives: then the row says less, never something false. A
//! setting without `kind` is edited as text, which the CLI validates.
//!
//! The access model's screens (owner keys, pending changes, auth keys, who
//! can do what, a device's own rules) have no CLI yet. [`Preview`] reads them
//! from sample JSON in the shape those commands are expected to print, and
//! the window marks every such screen Preview.

use serde_json::Value;

/// One device from `devices --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Device {
    pub name: String,
    /// None: not known here (a device known only from the owner's roster).
    pub online: Option<bool>,
    /// `lan`, `direct` or `relay` while a link is held.
    pub route: Option<String>,
    /// FLEET, MESH, NEEDS REVIEW, PAIRED...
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
    pub ephemeral: bool,
}

/// `devices --json` (`{"data":{"devices":[...]}}`, or a bare
/// `{"devices":[...]}`).
pub fn devices(v: &Value) -> Vec<Device> {
    let list = v.pointer("/data/devices").or_else(|| v.get("devices")).and_then(Value::as_array);
    list.into_iter()
        .flatten()
        .filter_map(|d| {
            let name = d["name"].as_str()?.to_string();
            let mut cap_ends: Vec<(String, u64)> =
                d["capEnds"].as_object().into_iter().flatten().filter_map(|(k, t)| Some((k.clone(), t.as_u64()?))).collect();
            cap_ends.sort();
            Some(Device {
                name,
                online: d["online"].as_bool(),
                route: d["route"].as_str().map(str::to_string),
                tier: d["tier"].as_str().unwrap_or_default().to_string(),
                caps: d["caps"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(str::to_string)).collect(),
                last_seen: d["lastSeen"].as_u64(),
                cap_ends,
                access_until: d["accessUntil"].as_u64(),
                state: d["state"].as_str().unwrap_or("active").to_string(),
                address: d["address"].as_str().unwrap_or_default().to_string(),
                ephemeral: d["ephemeral"].as_bool().unwrap_or(false),
            })
        })
        .collect()
}

/// Is it one of your own devices (enrolled in your fleet), rather than a
/// person, a guest or a device under review? People are shown apart.
pub fn is_mine(d: &Device) -> bool {
    matches!(d.tier.as_str(), "FLEET" | "MESH" | "OWNER")
}

/// The quiet tag beside a device: what is off about it, in words. Empty for
/// one of yours in good standing.
pub fn tag(d: &Device) -> String {
    if d.state != "active" && !d.state.is_empty() {
        return d.state.clone();
    }
    match d.tier.as_str() {
        "FLEET" | "MESH" | "OWNER" | "" => {
            if d.ephemeral {
                "ephemeral".into()
            } else {
                String::new()
            }
        }
        t => t.to_lowercase(),
    }
}

/// "5m ago", "3h ago", "2d ago"; "just now" under a minute.
pub fn ago(secs: u64) -> String {
    match secs {
        0..60 => "just now".into(),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86_400 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// "online · direct", "online", "offline · seen 3h ago", "offline", or
/// "not seen here" for a device this one has never been in contact with.
pub fn status_line(d: &Device, now: u64) -> String {
    match d.online {
        Some(true) => match d.route.as_deref() {
            Some(r) => format!("online · {}", route_word(r)),
            None => "online".into(),
        },
        Some(false) => match d.last_seen {
            Some(t) => format!("offline · seen {}", ago(now.saturating_sub(t))),
            None => "offline".into(),
        },
        None => "not seen here".into(),
    }
}

/// The route as people read it: LAN, direct, relay.
pub fn route_word(r: &str) -> &str {
    match r {
        "lan" => "LAN",
        other => other,
    }
}

/// A capability as a verb line: "Send files", "Open folders", "Open a shell".
pub fn verb_line(cap: &str) -> String {
    match cap {
        "transfer" => "Send files".into(),
        "mount" => "Open folders".into(),
        "shell" => "Open a shell".into(),
        _ => match cap.split_once(':') {
            Some(("route", p)) => format!("Route {p}"),
            _ => cap.into(),
        },
    }
}

/// A device's caps in words: "files, shell", or "nothing here".
pub fn caps_words(d: &Device) -> String {
    if d.caps.is_empty() {
        return "nothing here".into();
    }
    d.caps.iter().map(|c| tunlion_desktop_common::answer::cap_word(c)).collect::<Vec<_>>().join(", ")
}

/// When a capability of `d` ends: its own end, else the end of all its
/// access here.
pub fn cap_end(d: &Device, cap: &str) -> Option<u64> {
    d.cap_ends.iter().find(|(c, _)| c == cap).map(|(_, t)| *t).or(d.access_until)
}

/// "until 21 Dec 08:27", in local time.
pub fn until_word(t: u64) -> String {
    format!("until {}", local(t, "%-d %b %H:%M"))
}

fn local(t: u64, fmt: &str) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(t as i64, 0).single().map(|d| d.format(fmt).to_string()).unwrap_or_default()
}

/// One line of "others can".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allow {
    pub what: String,
    pub who: String,
    pub until: String,
    pub off: bool,
}

/// The order verbs are listed in.
const VERBS: [&str; 3] = ["transfer", "mount", "shell"];

/// What `d` may do on this device: one line per capability, with its end.
pub fn device_can(d: &Device) -> Vec<Allow> {
    let mut caps = d.caps.clone();
    caps.sort_by_key(|c| VERBS.iter().position(|v| v == c).unwrap_or(VERBS.len()));
    caps.iter()
        .map(|c| Allow { what: verb_line(c), who: String::new(), until: cap_end(d, c).map(until_word).unwrap_or_default(), off: false })
        .collect()
}

/// "On this device, others can": for each verb, the devices that may (the
/// gate's effective caps), "nobody" when none. Files, folders and shell are
/// always listed; a route only when someone holds it. The end shows when
/// one device holds it and its access ends.
pub fn my_allows(devs: &[Device]) -> Vec<Allow> {
    let mut caps: Vec<String> = VERBS.iter().map(|s| s.to_string()).collect();
    for d in devs {
        for c in &d.caps {
            if !caps.contains(c) {
                caps.push(c.clone());
            }
        }
    }
    caps.iter()
        .map(|c| {
            // `caps` is the gate's effective set (`devices --json`): empty
            // once a device expired, lapsed or was revoked. No second
            // opinion here.
            let who: Vec<&Device> = devs.iter().filter(|d| d.caps.contains(c)).collect();
            let until = match who.as_slice() {
                [one] => cap_end(one, c).map(until_word).unwrap_or_default(),
                _ => String::new(),
            };
            let names = if who.is_empty() { "nobody".to_string() } else { who.iter().map(|d| d.name.as_str()).collect::<Vec<_>>().join(", ") };
            Allow { what: verb_line(c), who: names, until, off: false }
        })
        .collect()
}

/// A device's facts, label then value; a fact it lacks is left out.
pub fn facts(d: &Device, now: u64) -> Vec<(String, String)> {
    let mut f = vec![];
    if let Some(r) = d.route.as_deref().filter(|_| d.online == Some(true)) {
        f.push(("Route".into(), route_word(r).to_string()));
    }
    if d.online != Some(true)
        && let Some(t) = d.last_seen
    {
        f.push(("Last seen".into(), ago(now.saturating_sub(t))));
    }
    if !d.address.is_empty() {
        f.push(("Address".into(), d.address.clone()));
    }
    if !d.tier.is_empty() {
        f.push(("Kind".into(), d.tier.to_lowercase()));
    }
    if d.state != "active" {
        f.push(("State".into(), d.state.clone()));
    }
    if let Some(t) = d.access_until {
        f.push(("Access".into(), until_word(t)));
    }
    f
}

/// What happened lately, from `status --json`'s `recent` (sends and
/// receives), newest first, at most `max`: ("03:12", "sent report.pdf to
/// dovm").
pub fn recent(status: &Value, max: usize) -> Vec<(String, String)> {
    let mut items: Vec<&Value> = status["recent"].as_array().into_iter().flatten().collect();
    items.sort_by_key(|r| std::cmp::Reverse(r["time"].as_u64().unwrap_or(0)));
    items
        .into_iter()
        .take(max)
        .map(|r| {
            let file = r["file"].as_str().unwrap_or("a file");
            let peer = r["peer"].as_str().unwrap_or("?");
            let ok = r["ok"].as_bool().unwrap_or(true);
            let line = match (r["direction"].as_str(), ok) {
                (Some("in"), true) => format!("{peer} sent {file}"),
                (Some("in"), false) => format!("{peer} could not send {file}"),
                (_, true) => format!("sent {file} to {peer}"),
                (_, false) => format!("could not send {file} to {peer}"),
            };
            (r["time"].as_u64().map(|t| local(t, "%H:%M")).unwrap_or_default(), line)
        })
        .collect()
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
            let kind = match r["kind"].as_str() {
                Some(k) if k != "enum" || !choices.is_empty() => k.to_string(),
                // An older CLI says no kind: text, which the CLI validates.
                _ => "text".into(),
            };
            Setting {
                key: s(r, "key"),
                value: s(r, "value"),
                origin: s(r, "origin"),
                default: s(r, "default"),
                help: s(r, "help"),
                kind,
                choices,
                per_device: r["per_device"].as_bool().unwrap_or(false),
                group: r["group"].as_str().unwrap_or("Settings").to_string(),
                strength: s(r, "strength"),
                overrides: vec![],
            }
        })
        .collect();
    for r in rows {
        let Some(dev) = r["scope"].as_str().and_then(|s| s.strip_prefix("peer:")) else { continue };
        if let Some(set) = out.iter_mut().find(|x| x.key == r["key"].as_str().unwrap_or_default()) {
            // A key with a per-device value takes `--peer`, whatever an
            // older CLI says.
            set.per_device = true;
            set.overrides.push((dev.to_string(), s(r, "value")));
        }
    }
    out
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

/// The groups that sit under "Show connections and network": everyday
/// settings first, the network and routing ones a press away.
pub const ADVANCED: [&str; 2] = ["Connections", "Network"];

/// The settings in their groups, in the order the groups first appear (the
/// terminal menu's order), each marked advanced or not.
pub fn groups(all: &[Setting]) -> Vec<(String, bool, Vec<Setting>)> {
    let mut out: Vec<(String, bool, Vec<Setting>)> = vec![];
    for s in all {
        match out.iter_mut().find(|(g, ..)| *g == s.group) {
            Some((.., rows)) => rows.push(s.clone()),
            None => out.push((s.group.clone(), ADVANCED.contains(&s.group.as_str()), vec![s.clone()])),
        }
    }
    out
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

/// What the CLI said about a change, as one line: its last lines, without
/// colour codes, joined. `set` prints its receipt and the daemon's answer
/// ("applied to the running daemon") on stderr, and an error the same way.
pub fn said_line(said: &str) -> String {
    let lines: Vec<String> = said
        .lines()
        .map(|l| strip_ansi(l).trim().trim_start_matches(['✓', '✔', '!', '✗']).trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let line = lines.iter().rev().take(2).rev().cloned().collect::<Vec<_>>().join(" · ");
    line.strip_prefix("error: ").map(str::to_string).unwrap_or(line)
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if ('@'..='~').contains(&d) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// The access model's screens, from sample JSON, until the commands that
/// print them exist. Times in the sample are moved so its `now` is now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Preview {
    /// (who, verb, target, until).
    pub rules: Vec<(String, String, String, String)>,
    /// (label, "added 2 Dec · used today").
    pub owner_keys: Vec<(String, String)>,
    /// (what, from device).
    pub pending: Vec<(String, String)>,
    /// A pending change came from a device other than this one.
    pub pending_from_other: bool,
    /// (key id, groups, "3 of 10 uses · ends 1 Jan · ephemeral", "joined: a, b").
    pub auth_keys: Vec<(String, String, String, String)>,
    /// A device's own rules: device -> lines.
    pub device_allows: Vec<(String, Vec<Allow>)>,
    /// A device's groups: device -> "servers, home".
    pub groups: Vec<(String, String)>,
}

/// "today", "yesterday", "3 days ago", "last month".
fn used_word(secs: u64) -> String {
    match secs / 86_400 {
        0 => "today".into(),
        1 => "yesterday".into(),
        d @ 2..30 => format!("{d} days ago"),
        30..60 => "last month".into(),
        d => format!("{} months ago", d / 30),
    }
}

pub fn preview(v: &Value, me: &str, now: u64) -> Preview {
    let shift = |t: &Value| t.as_u64().map(|t| t.saturating_add(now).saturating_sub(v["now"].as_u64().unwrap_or(now)));
    let s = |r: &Value, k: &str| r[k].as_str().unwrap_or_default().to_string();
    let rules = v["rules"].as_array().into_iter().flatten().map(|r| (s(r, "who"), s(r, "verb"), s(r, "target"), s(r, "until"))).collect();
    let owner_keys = v["owner_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|k| {
            let mut sub = vec![];
            if let Some(t) = shift(&k["added"]) {
                sub.push(format!("added {}", local(t, "%-d %b")));
            }
            if let Some(t) = shift(&k["used"]) {
                sub.push(format!("used {}", used_word(now.saturating_sub(t))));
            }
            if k["synced"].as_bool() == Some(true) {
                sub.push("synced: counts as one key".into());
            }
            (s(k, "label"), sub.join(" · "))
        })
        .collect();
    let pending: Vec<(String, String)> = v["pending"].as_array().into_iter().flatten().map(|p| (s(p, "what"), s(p, "from"))).collect();
    let pending_from_other = pending.iter().any(|(_, from)| from != me);
    let auth_keys = v["auth_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|k| {
            let groups = k["groups"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
            let used = k["used"].as_u64().unwrap_or(0);
            let mut sub = vec![match k["uses"].as_u64() {
                Some(n) => format!("{used} of {n} uses"),
                None => format!("{used} uses, reusable"),
            }];
            if let Some(t) = shift(&k["expires"]) {
                sub.push(format!("ends {}", local(t, "%-d %b")));
            }
            if k["ephemeral"].as_bool() == Some(true) {
                sub.push("ephemeral".into());
            }
            // The CLI's own order of states (`tunlion keys`).
            let flag = |f: &str| k[f].as_bool() == Some(true);
            if k["signer_live"].as_bool() == Some(false) {
                sub.push("signer cut".into());
            } else if flag("revoked") {
                sub.push("revoked".into());
            } else if flag("expired") {
                sub.push("expired".into());
            } else if k["open"].as_bool() == Some(false) {
                sub.push("used up".into());
            }
            let devices = k["devices"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>();
            let devices = if devices.is_empty() { "no devices joined yet".to_string() } else { format!("joined: {}", devices.join(", ")) };
            (s(k, "key_id"), groups, sub.join(" · "), devices)
        })
        .collect();
    let device_allows = v["device_allows"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(dev, lines)| {
            let lines = lines
                .as_array()
                .into_iter()
                .flatten()
                .map(|l| Allow { what: s(l, "what"), who: s(l, "who"), until: s(l, "until"), off: l["off"].as_bool().unwrap_or(false) })
                .collect();
            (dev.clone(), lines)
        })
        .collect();
    let groups = v["groups"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(dev, g)| (dev.clone(), g.as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")))
        .collect();
    Preview { rules, owner_keys, pending, pending_from_other, auth_keys, device_allows, groups }
}

impl Preview {
    /// A device's own rules: its sample lines, else the sample's generic
    /// ones (`*`).
    pub fn allows_of(&self, device: &str) -> Vec<Allow> {
        let find = |k: &str| self.device_allows.iter().find(|(d, _)| d == k).map(|(_, l)| l.clone());
        find(device).or_else(|| find("*")).unwrap_or_default()
    }

    pub fn groups_of(&self, device: &str) -> String {
        self.groups.iter().find(|(d, _)| d == device).map(|(_, g)| g.clone()).unwrap_or_default()
    }
}

/// The sample the preview screens are drawn from.
pub const PREVIEW_JSON: &str = include_str!("../fixtures/access-preview.json");

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn devs() -> Vec<Device> {
        devices(&json!({"data": {"devices": [
            {"name": "pop-os", "tier": "FLEET", "online": true, "route": "direct", "caps": ["shell", "transfer"], "state": "active", "lastSeen": 9990, "capEnds": {}, "accessUntil": null, "address": "fd00::1", "ephemeral": false},
            {"name": "nas", "tier": "FLEET", "online": true, "route": "lan", "caps": ["transfer", "mount"], "state": "active", "capEnds": {"mount": 5000}},
            {"name": "jane", "tier": "NEEDS REVIEW", "online": false, "route": null, "caps": ["transfer"], "state": "active", "lastSeen": 2800},
            {"name": "ci-1", "tier": "FLEET", "online": false, "caps": [], "state": "expired", "ephemeral": true},
            {"name": "roster-only", "tier": "MESH", "online": null, "caps": [], "state": "active"},
            {"tier": "FLEET"}
        ]}}))
    }

    #[test]
    fn devices_read_the_cli_json_and_say_their_route() {
        let d = devs();
        assert_eq!(d.len(), 5, "a row without a name is skipped");
        assert_eq!(status_line(&d[0], 10_000), "online · direct");
        assert_eq!(status_line(&d[1], 10_000), "online · LAN");
        assert_eq!(status_line(&d[2], 10_000), "offline · seen 2h ago");
        assert_eq!(status_line(&d[3], 10_000), "offline");
        assert_eq!(status_line(&d[4], 10_000), "not seen here");
        assert!(is_mine(&d[0]) && is_mine(&d[4]) && !is_mine(&d[2]));
        assert_eq!(tag(&d[0]), "");
        assert_eq!(tag(&d[2]), "needs review");
        assert_eq!(tag(&d[3]), "expired");
        assert_eq!(caps_words(&d[0]), "shell, files");
        assert_eq!(caps_words(&d[3]), "nothing here");
        // A bare `{"devices": [...]}` reads the same.
        assert_eq!(devices(&json!({"devices": [{"name": "x"}]}))[0].name, "x");
        assert_eq!(devices(&json!({"ok": false})), vec![]);
    }

    #[test]
    fn others_can_lists_every_verb_and_who_holds_it() {
        let a = my_allows(&devs());
        let line = |w: &str| a.iter().find(|l| l.what == w).unwrap().clone();
        assert_eq!(line("Send files").who, "pop-os, nas, jane");
        assert_eq!(line("Open folders").who, "nas");
        assert!(line("Open folders").until.starts_with("until "), "one holder with an end");
        assert_eq!(line("Open a shell").who, "pop-os");
        assert_eq!(line("Open a shell").until, "");
        assert_eq!(a.iter().map(|l| l.what.as_str()).collect::<Vec<_>>(), ["Send files", "Open folders", "Open a shell"]);
        // Nobody: the line still shows.
        assert_eq!(my_allows(&[])[2].who, "nobody");
        // `caps` is what the gate allows: the CLI empties it for an
        // expired device, and what it lists is shown as it is.
        let mut d = devs();
        assert!(d[3].caps.is_empty(), "the fixture's expired device, as the CLI prints it");
        d[3].caps = vec!["shell".into()];
        assert_eq!(my_allows(&d).iter().find(|l| l.what == "Open a shell").unwrap().who, format!("pop-os, {}", d[3].name));
        d[3].caps.clear();
        // A route someone holds gets its own line.
        d[0].caps.push("route:10.0.0.0/8".into());
        assert!(my_allows(&d).iter().any(|l| l.what == "Route 10.0.0.0/8" && l.who == "pop-os"));
        // One device's own lines, in verb order.
        assert_eq!(device_can(&d[0]).iter().map(|l| l.what.as_str()).collect::<Vec<_>>(), ["Send files", "Open a shell", "Route 10.0.0.0/8"]);
    }

    #[test]
    fn facts_leave_out_what_a_device_lacks() {
        let d = devs();
        let f = facts(&d[0], 10_000);
        assert_eq!(f[0], ("Route".to_string(), "direct".to_string()));
        assert!(f.iter().all(|(l, _)| l != "Last seen"), "online: no last seen");
        assert!(f.iter().any(|(l, v)| l == "Address" && v == "fd00::1"));
        let f = facts(&d[3], 10_000);
        assert!(f.iter().any(|(l, v)| l == "State" && v == "expired"));
        assert!(f.iter().all(|(l, _)| l != "Route" && l != "Address"));
    }

    #[test]
    fn recent_is_newest_first_in_words() {
        let st = json!({"recent": [
            {"direction": "out", "file": "a.tar", "peer": "dovm", "ok": true, "time": 100},
            {"direction": "in", "file": "b.pdf", "peer": "pop-os", "ok": true, "time": 300},
            {"direction": "out", "file": "c.bin", "peer": "nas", "ok": false, "time": 200}
        ]});
        let r: Vec<String> = recent(&st, 2).into_iter().map(|(_, l)| l).collect();
        assert_eq!(r, ["pop-os sent b.pdf", "could not send c.bin to nas"]);
        assert!(recent(&json!({}), 5).is_empty());
    }

    fn settings_json() -> Value {
        json!([
            {"key": "name", "value": "dovm", "scope": "global", "origin": "config", "default": "host", "help": "Display name", "kind": "text", "choices": [], "per_device": false, "group": "This device"},
            {"key": "relay", "value": "auto", "scope": "global", "origin": "default", "default": "auto", "help": "Relay policy", "kind": "enum", "choices": ["auto", "always", "never"], "per_device": true, "group": "Connections"},
            {"key": "shell", "value": "off", "scope": "global", "origin": "env:X", "default": "off", "help": "Shell", "kind": "bool", "choices": [], "per_device": true, "group": "Shell"},
            {"key": "prefer", "value": "", "scope": "global", "origin": "default", "default": "", "help": "Prefer", "kind": "list", "choices": [], "per_device": true, "group": "Connections", "strength": "soft"},
            {"key": "relay", "value": "never", "scope": "peer:pop-os", "origin": "peer:pop-os", "default": "auto"}
        ])
    }

    #[test]
    fn settings_carry_kind_provenance_and_each_devices_value() {
        let s = settings(&settings_json());
        assert_eq!(s.iter().map(|s| s.key.as_str()).collect::<Vec<_>>(), ["name", "relay", "shell", "prefer"]);
        assert_eq!(s[1].kind, "enum");
        assert_eq!(s[1].choices, ["auto", "always", "never"]);
        assert_eq!(s[1].overrides, [("pop-os".to_string(), "never".to_string())]);
        assert_eq!(s[3].strength, "soft");
        assert_eq!(origin_kind(&s[0].origin), 1);
        assert_eq!(origin_kind(&s[1].origin), 0);
        assert_eq!(origin_kind(&s[2].origin), 2);
        let g = groups(&s);
        assert_eq!(g.iter().map(|(t, a, r)| (t.as_str(), *a, r.len())).collect::<Vec<_>>(), [("This device", false, 1), ("Connections", true, 2), ("Shell", false, 1)]);
    }

    /// An older CLI's `set --json` has no kind, choices or group: every key
    /// is still listed and editable, as text, in one group.
    #[test]
    fn an_older_cli_still_lists_every_key_as_text() {
        let old = json!([
            {"key": "relay", "value": "auto", "scope": "global", "origin": "default", "default": "auto", "daemon": true, "help": "h"},
            {"key": "relay", "value": "never", "scope": "peer:nas", "origin": "peer:nas", "default": "auto"}
        ]);
        let s = settings(&old);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].kind, "text");
        assert_eq!(s[0].group, "Settings");
        assert!(s[0].per_device, "it has a device's own value, so --peer applies");
        assert_eq!(groups(&s)[0].1, false);
        // An enum with no values is edited as text, never as an empty select.
        let odd = json!([{"key": "k", "value": "", "scope": "global", "kind": "enum", "choices": []}]);
        assert_eq!(settings(&odd)[0].kind, "text");
    }

    #[test]
    fn a_change_is_one_argv_whose_value_is_never_a_flag() {
        assert_eq!(set_args("relay", "never", "", ""), ["set", "relay", "--", "never"]);
        assert_eq!(set_args("relay", "never", "pop-os", ""), ["set", "relay", "--peer", "pop-os", "--", "never"]);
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
    fn the_preview_sample_reads_and_moves_to_now() {
        let v: Value = serde_json::from_str(PREVIEW_JSON).unwrap();
        let base = v["now"].as_u64().unwrap();
        let p = preview(&v, "macs-macbook-pro", base + 86_400 * 3);
        assert_eq!(p.owner_keys.len(), 3);
        assert!(p.owner_keys[0].1.contains("used today"), "{:?}", p.owner_keys[0]);
        assert!(p.owner_keys.iter().any(|(_, s)| s.contains("synced")));
        assert_eq!(p.pending.len(), 3);
        assert!(p.pending_from_other, "one came from pop-os");
        assert!(!preview(&json!({"pending": [{"what": "x", "from": "me"}]}), "me", 0).pending_from_other);
        assert_eq!(p.rules.len(), 3);
        assert!(!p.auth_keys.is_empty());
        assert!(p.auth_keys[0].2.contains("uses"));
        // The fields `tunlion keys --json` prints: a hex key id, `devices`.
        assert_eq!(p.auth_keys[0].0, "3f9c2a7e5b1d0c84");
        assert!(p.auth_keys[0].0.chars().all(|c| c.is_ascii_hexdigit()), "a key id, not a token");
        assert_eq!(p.auth_keys[0].3, "joined: ci-runner-1, ci-runner-2, ci-runner-3");
        assert_eq!(p.auth_keys[1].3, "no devices joined yet");
        let state = |k: serde_json::Value| preview(&json!({"auth_keys": [k]}), "me", 0).auth_keys[0].2.clone();
        assert!(state(json!({"key_id": "00", "signer_live": false, "revoked": true})).ends_with("signer cut"));
        assert!(state(json!({"key_id": "00", "signer_live": true, "revoked": true})).ends_with("revoked"));
        assert!(state(json!({"key_id": "00", "signer_live": true, "open": false})).ends_with("used up"));
        assert!(!state(json!({"key_id": "00", "signer_live": true, "open": true})).contains("used up"));
        assert!(!p.allows_of("pop-os").is_empty());
        assert_eq!(p.allows_of("unknown"), p.allows_of("*"));
        assert_eq!(p.groups_of("pop-os"), "servers, home");
        assert_eq!(used_word(0), "today");
        assert_eq!(used_word(3 * 86_400), "3 days ago");
        assert_eq!(used_word(40 * 86_400), "last month");
    }
}
