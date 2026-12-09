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
//! - `owner list --json`, `pending list --json`, `keys --json`: the Fleet
//!   page, read-only;
//! - `set --json`: every setting, for the curated rows and Advanced.
//!
//! The words are the design's (desktop-window-design.md, section 3): "can
//! use ... for", "via relay", "local", Accept, "Waiting for your OK", "Join
//! keys". Nothing here runs a command or reads a file.

use serde_json::Value;
use tunlion_desktop_common::answer::cap_word;
use tunlion_desktop_common::request_ux as ux;

/// One device from `devices --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Device {
    pub name: String,
    /// None: not known here (a device known only from the owner's roster).
    pub online: Option<bool>,
    /// `lan`, `direct` or `relay` while a link is held.
    pub route: Option<String>,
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
}

/// `devices --json` (`{"data":{"devices":[...]}}`).
pub fn devices(v: &Value) -> Vec<Device> {
    let list = v.pointer("/data/devices").and_then(Value::as_array);
    let mut out: Vec<Device> = list
        .into_iter()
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
                mesh: d["mesh"].as_str().unwrap_or_default().to_string(),
                ephemeral: d["ephemeral"].as_bool().unwrap_or(false),
                groups: d.pointer("/membership/groups").and_then(Value::as_array).into_iter().flatten().filter_map(|g| g.as_str().map(str::to_string)).collect(),
            })
        })
        .collect();
    // Alphabetical and stable: rows never reorder on a poll, so the row
    // under the pointer and the focus never move (design section 4).
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/// One of your own devices (enrolled in your fleet, or on its roster),
/// rather than a person: people are listed apart, with a person mark.
pub fn is_mine(d: &Device) -> bool {
    matches!(d.tier.as_str(), "FLEET" | "MESH" | "EPHEMERAL")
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

/// The route as people read it: "local", "direct", "via relay". "LAN"
/// means nothing to a guest.
pub fn route_word(r: &str) -> &str {
    match r {
        "lan" => "local",
        "relay" => "via relay",
        other => other,
    }
}

/// The status in words, always beside the dot: "online · direct", "online
/// · via relay", "offline · seen 3d ago", "not seen here".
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

/// The sidebar row's right-hand word: the route, or when it was last seen.
pub fn short_status(d: &Device, now: u64) -> String {
    match d.online {
        Some(true) => d.route.as_deref().map(route_word).unwrap_or("online").to_string(),
        Some(false) => d.last_seen.map(|t| ago(now.saturating_sub(t))).unwrap_or_else(|| "offline".into()),
        None => String::new(),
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
        Some(t) if t > now && t - now < 86_400 => when_word(t, now),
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
    out.push(Plain { subj: d.name.clone(), obj: here.to_lowercase_first(), caps: caps_words(&d.caps), extra, chip });
    if let Some(t) = theirs {
        out.push(Plain { subj: here.to_string(), obj: d.name.clone(), caps: caps_words(t), extra: String::new(), chip: String::new() });
    }
    out
}

trait LowerFirst {
    fn to_lowercase_first(&self) -> String;
}

impl LowerFirst for str {
    /// "This Mac" as an object: "this Mac".
    fn to_lowercase_first(&self) -> String {
        let mut c = self.chars();
        c.next().map(|f| f.to_lowercase().chain(c).collect()).unwrap_or_default()
    }
}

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
    view["groups"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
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
                Some(t) => format!("{} has been offline since {}.", d.name, local(t, "%-d %b %H:%M")),
                None => format!("{} hasn't been seen from {}.", d.name, here.to_lowercase_first()),
            };
        }
        Some(true) => {}
    }
    if paused {
        return format!("{} is pausing outsiders: it hasn't heard from your devices lately.", d.name);
    }
    let _ = now;
    match d.route.as_deref() {
        Some("relay") => format!("{} is online through the relay: it works, but slower.", d.name),
        Some("lan") => "Reachable on this network (local).".into(),
        Some(_) => "Reachable directly.".into(),
        None => format!("{} is online. No link is held right now.", d.name),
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
    (3, "Still via relay. No direct path from this network right now.".into())
}

/// A device's facts, folded under Details: how it joined, its groups, its
/// address, its version. No raw keys (design section 2).
pub fn facts(d: &Device, groups: &str, now: u64) -> Vec<(String, String)> {
    let mut f = vec![];
    let joined = match d.tier.as_str() {
        "FLEET" | "MESH" => "Your device",
        "EPHEMERAL" => "Your device, for a while (ends when it leaves)",
        "NEEDS REVIEW" => "Paired, not yet one of your devices",
        _ => "Connected with a code",
    };
    f.push(("Joined".into(), joined.into()));
    if !groups.is_empty() {
        f.push(("Groups".into(), groups.into()));
    }
    let addr = [d.mesh.as_str(), d.address.as_str()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ");
    if !addr.is_empty() {
        f.push(("Address".into(), addr));
    }
    if d.state != "active" && !d.state.is_empty() {
        f.push(("State".into(), d.state.clone()));
    }
    if d.online != Some(true)
        && let Some(t) = d.last_seen
    {
        f.push(("Last seen".into(), ago(now.saturating_sub(t))));
    }
    f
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
pub fn running(status: &Value) -> bool {
    status["running"].as_bool() == Some(true)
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
                names.push(d.name.clone());
                if let Some(t) = cap_end(d, c).filter(|t| *t > now && *t - now < 86_400) {
                    chips.push((d.name.clone(), when_word(t, now)));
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
    /// `capability` (`shell`, `folders`, `files`) and `as_root`.
    pub verb: ux::Verb,
    /// `target`: the device it asks about, by name.
    pub target: String,
    /// `target_is_here`: this device is the target.
    pub target_is_here: bool,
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
            target: r.target.clone(),
            target_is_here: r.target_is_here,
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

    /// The card this request puts on this device: kind 0 when this device is
    /// the target (it answers with its device key), kind 2 wherever the
    /// owner's proofs are at hand. The asker's own requests show the waiting
    /// line, not a card.
    pub fn card_here(&self) -> bool {
        // A refused route has no card and no request (spec 2.6), even if a
        // row still says pending.
        self.pending() && self.route != ux::Route::Refused && !self.mine && (self.target_is_here || !self.proofs.is_empty())
    }

    /// 0: this device answers for itself. 2: the owner answers with proof.
    pub fn kind(&self) -> i32 {
        if self.target_is_here { 0 } else { 2 }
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
        Some("touchid_unavailable") => Some("Touch ID isn't available right now."),
        Some("windows_hello_unavailable") => Some("Windows Hello isn't available right now."),
        Some("passkey_missing") => Some("Your passkey isn't connected."),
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
    pub lines: Vec<(String, String, String)>,
    /// The groups each device joined into, from the join keys it used
    /// (`keys --json`: a key's groups and the devices that used it).
    pub members: Vec<(String, Vec<String>)>,
}

impl Fleet {
    /// The groups `device` is in, as the join keys it used say.
    pub fn groups_of(&self, device: &str) -> Vec<String> {
        self.members.iter().find(|(d, _)| d == device).map(|(_, g)| g.clone()).unwrap_or_default()
    }
}

/// From `owner list --json`, `pending list --json` and `keys --json`.
/// Groups are the join keys' groups (a key names the groups its devices
/// join); the rules ("Who can do what") arrive with #964, and until then
/// that line is left out.
pub fn fleet(owner: Option<&Value>, pending: Option<&Value>, keys: Option<&Value>, here: &str) -> Fleet {
    let creds = owner.and_then(|o| o["credentials"].as_array()).map(Vec::as_slice).unwrap_or_default();
    let live = |c: &&Value| c["live"].as_bool() == Some(true);
    let holds = creds.iter().filter(live).any(|c| c["kind"] == "device" && c["here"] == true);
    if !holds {
        return Fleet::default();
    }
    let owner_line = creds
        .iter()
        .filter(live)
        .map(|c| match (c["kind"].as_str(), c["here"].as_bool()) {
            (Some("device"), Some(true)) => format!("{} (device key)", here),
            (Some("phrase"), _) => "recovery phrase".to_string(),
            _ => c["label"].as_str().unwrap_or("a key").to_string(),
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let mut lines = vec![("Owner keys".to_string(), String::new(), owner_line)];
    let items = pending.and_then(|p| p["items"].as_array()).map(Vec::as_slice).unwrap_or_default();
    let first = items.first().map(|i| {
        format!("{} · from {}", i["summary"].as_str().unwrap_or("a change"), i["queued_by_name"].as_str().unwrap_or("another device"))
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
    let mut members: Vec<(String, Vec<String>)> = vec![];
    for k in ks {
        let kg = str_list(&k["groups"]);
        for g in &kg {
            if !groups.contains(g) {
                groups.push(g.clone());
            }
        }
        for d in str_list(&k["devices"]) {
            let i = members.iter().position(|(n, _)| *n == d).unwrap_or_else(|| {
                members.push((d.clone(), vec![]));
                members.len() - 1
            });
            for g in &kg {
                if !members[i].1.contains(g) {
                    members[i].1.push(g.clone());
                }
            }
        }
    }
    if !groups.is_empty() {
        lines.push(("Groups".into(), groups.len().to_string(), groups.join(", ")));
    }
    Fleet { here: true, lines, members }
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

/// The value of `key`, if `set --json` has it.
pub fn value_of<'a>(all: &'a [Setting], key: &str) -> Option<&'a Setting> {
    all.iter().find(|s| s.key == key)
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
    format!("tl set {key} {}", if value.contains(' ') || value.is_empty() { format!("'{value}'") } else { value.to_string() })
}

/// The device menu's commands: one per verb (every window action is one
/// CLI command, design section 1).
pub fn device_commands(name: &str, person: bool) -> Vec<String> {
    if person {
        return vec![format!("tl send <file> --to {name}")];
    }
    vec![format!("tl shell {name}"), format!("tl send <file> --to {name}"), format!("tl mount {name}"), format!("tl reach {name} --json")]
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

/// The owner proof this OS offers in a button ("Confirm with Touch ID"):
/// Touch ID on a Mac, Windows Hello on a Windows PC (each holds an owner
/// key); elsewhere the owner's passkey.
pub fn proof_word() -> &'static str {
    if cfg!(target_os = "macos") {
        "Touch ID"
    } else if cfg!(windows) {
        "Windows Hello"
    } else {
        "your passkey"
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
fn sh_quote(s: &str) -> String {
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
fn terminal_command(os: &str, term: &str, line: &str, tl: &str, device: &str) -> (String, Vec<String>) {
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
        // Windows Terminal splits its command line on `;`: a plain name only
        // (terminal_commands sends any other to the console below).
        ("windows", "wt") => ("wt".into(), vec!["new-tab".into(), "--title".into(), "tunlion shell".into(), tl.into(), "shell".into(), device.into()]),
        // tl itself in a new console (spawn_first: CREATE_NEW_CONSOLE): the
        // name is one CreateProcess argument, never parsed by cmd.
        ("windows", _) => (tl.into(), vec!["shell".into(), device.into()]),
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
    // A device name can come from a peer, and any name opens a shell: sh
    // gets it single-quoted (then AppleScript-escaped on macOS); Windows
    // never runs it through cmd. A control character is no device's name,
    // and a leading `-` would reach tl as an option, not a name.
    if device.is_empty() || device.starts_with('-') || device.chars().any(char::is_control) {
        return vec![];
    }
    // Windows runs tl by its full path to the .exe: never a .cmd/.bat shim
    // or a PATHEXT lookup, which cmd would parse again.
    if os == "windows" && !windows_exe_path(tl) {
        return vec![];
    }
    let plain = shell_name_ok(device);
    let line = format!("{} shell {}", sh_quote(tl), sh_quote(device));
    let mut out = vec![];
    if let Some(t) = chosen.filter(|t| !t.is_empty() && (plain || !(os == "windows" && *t == "wt"))) {
        out.push(terminal_command(os, t, &line, tl, device));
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
        let c = terminal_command(os, t, &line, tl, device);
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

/// A name the CLI takes as one plain argument: not empty, not read as a
/// flag, one line, and short.
fn plain_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with('-') && !n.chars().any(char::is_control)
}

/// Make a code: `tunlion add --for device|person --name NAME --via code
/// --json`. `kind` 0 is a device of mine, 1 a person. The CLI mints the
/// words and prints the code as one event line first (`{"event":"code"}`),
/// then waits for the other side. None for a name that is not plain. Pure.
pub fn code_args(kind: i32, name: &str) -> Option<Vec<String>> {
    let name = name.trim();
    if !plain_name(name) {
        return None;
    }
    let who = if kind == 1 { "person" } else { "device" };
    Some(["add", "--for", who, "--name", name, "--via", "code", "--json"].map(String::from).to_vec())
}

/// One stdout line of `add --json`.
#[derive(Debug, Clone, PartialEq)]
pub enum CodeLine {
    /// The code to show.
    Code(String),
    /// A JSON line with no `event`: the result.
    Result(Value),
    Other,
}

/// Read one stdout line of `add --json`. Pure.
pub fn code_line(line: &str) -> CodeLine {
    match serde_json::from_str::<Value>(line.trim()) {
        Ok(v) if v["event"] == "code" => match v["code"].as_str().filter(|c| !c.is_empty()) {
            Some(c) => CodeLine::Code(c.to_string()),
            None => CodeLine::Other,
        },
        Ok(v) if v.is_object() && v.get("event").is_none() => CodeLine::Result(v),
        _ => CodeLine::Other,
    }
}

/// What a failed command said: the `--json` envelope's message when there
/// is one, else its last words. Pure.
pub fn failure(said: &str) -> String {
    said.lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l.trim()).ok().and_then(|v| v.pointer("/error/message").and_then(Value::as_str).map(str::to_string)))
        .unwrap_or_else(|| said_line(said))
}

/// How Make a code ended, as (tone, line): 1 done, 2 not done, 3
/// cancelled. `shown`: the code was on screen. The result line's `outcome`
/// (`member`, `external`, `paired`, `browser`, `unconfirmed`) says what the pairing
/// became; nothing is claimed that it does not say. Pure.
pub fn code_end(exit: Option<i32>, result: Option<&Value>, cancelled: bool, shown: bool, name: &str) -> (i32, String) {
    if cancelled {
        return (3, "Code cancelled. Nobody can use it now.".into());
    }
    if exit == Some(0) {
        let outcome = result.and_then(|r| r["outcome"].as_str());
        return match outcome {
            Some("member") => (1, format!("They used the code. {name} is one of your devices now.")),
            Some("paired") => (1, format!("They used the code. {name} is paired with this device.")),
            Some("browser") => (1, format!("A browser used the code. {name} is paired with this device, but a browser can't be one of your devices.")),
            Some("external") => (2, format!("{name} is paired with this device, but it belongs to another owner, so it is not one of your devices.")),
            Some("unconfirmed") => (2, format!("{name} was certified here but didn't confirm it. If tunlion devices on {name} doesn't list your devices, make a code again.")),
            _ => (1, format!("They used the code. tunlion devices shows what {name} became.")),
        };
    }
    let why = result.and_then(|r| r.pointer("/error/message")).and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| "tunlion stopped without saying why.".into());
    (2, if shown { format!("The code ended: {why}") } else { format!("No code was made: {why}") })
}

/// Is `code` a spoken pairing code: words, dashes, then the trailing number
/// group (the nameplate, as the CLI's split_code reads it)? Not a file path
/// (an invitation, whose summary `--json` would skip) and not a `tljoin1-`
/// mesh code. Pure.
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
    use super::*;
    use serde_json::json;

    fn devs() -> Vec<Device> {
        devices(&json!({"data": {"devices": [
            {"name": "studio", "tier": "FLEET", "online": true, "route": "direct", "caps": ["shell", "transfer"], "state": "active", "lastSeen": 9990, "capEnds": {}, "accessUntil": null, "address": "fd00::1", "mesh": "studio.lion", "ephemeral": false},
            {"name": "nas", "tier": "FLEET", "online": true, "route": "lan", "caps": ["transfer", "mount"], "state": "active", "capEnds": {"mount": 5000}},
            {"name": "jane", "tier": "PAIRED", "online": false, "route": null, "caps": ["transfer"], "state": "active", "lastSeen": 2800},
            {"name": "ci-1", "tier": "EPHEMERAL", "online": false, "caps": [], "state": "expired", "ephemeral": true},
            {"name": "dvps", "tier": "FLEET", "online": true, "route": "relay", "caps": [], "state": "active"},
            {"tier": "FLEET"}
        ]}}))
    }

    #[test]
    fn status_is_words_local_and_via_relay_never_lan() {
        let d = devs();
        assert_eq!(d.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), ["ci-1", "dvps", "jane", "nas", "studio"], "alphabetical, a row without a name skipped");
        let by = |n: &str| d.iter().find(|x| x.name == n).unwrap().clone();
        assert_eq!(status_line(&by("studio"), 10_000), "online · direct");
        assert_eq!(status_line(&by("nas"), 10_000), "online · local");
        assert_eq!(status_line(&by("dvps"), 10_000), "online · via relay");
        assert_eq!(status_line(&by("jane"), 10_000), "offline · seen 2h ago");
        assert_eq!(short_status(&by("jane"), 10_000), "2h ago");
        assert_eq!(short_status(&by("dvps"), 10_000), "via relay");
        assert!(is_mine(&by("studio")) && is_mine(&by("ci-1")) && !is_mine(&by("jane")));
        assert_eq!(row_line(&by("studio")), "files, shell here");
        assert_eq!(row_line(&by("dvps")), "nothing here");
        assert_eq!(devices(&json!({"devices": [{"name": "x"}]})), vec![], "the envelope (`data.devices`) only");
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
        assert_eq!(reach_sentence(&by("nas"), "This Mac", true, false, 0), "Reachable on this network (local).");
        assert_eq!(reach_sentence(&by("studio"), "This Mac", true, false, 0), "Reachable directly.");
        // Check now, from reach --json.
        let warm = json!({"ok": true, "verb": "reach", "data": {"route": "direct-quic", "direct": true, "rtt_ms": 42, "addr": "x"}});
        assert_eq!(reach_result("nas", Some(&warm), 10), (2, "Reached nas directly in 42 ms.".to_string()));
        let relay = json!({"ok": true, "data": {"route": "relay", "direct": false, "rtt_ms": 80}});
        assert_eq!(reach_result("nas", Some(&relay), 10).0, 3);
        let none = json!({"ok": false, "data": {"route": null, "direct": false}});
        assert_eq!(reach_result("nas", Some(&none), 10), (4, "No answer from nas in 10 s.".to_string()));
        assert_eq!(reach_result("nas", None, 10).0, 4);
    }

    #[test]
    fn facts_carry_no_raw_keys_and_say_how_it_joined() {
        let d = devs();
        let f = facts(d.iter().find(|x| x.name == "studio").unwrap(), "home", 10_000);
        assert_eq!(f[0], ("Joined".to_string(), "Your device".to_string()));
        assert!(f.iter().any(|(l, v)| l == "Address" && v == "studio.lion · fd00::1"));
        assert!(f.iter().all(|(l, _)| l != "Kind" && l != "Route"), "no tier words, no route (the status says it)");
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

    /// The contract's shape (docs/requests-contract.md section 4): the spec's
    /// field names, the kind 2 card wherever proofs are at hand, and the
    /// answer with the request's own id.
    #[test]
    fn signed_requests_read_the_contract_shape() {
        let rep = json!({"asks": [], "access_requests": [
            {"request_id": "b20d64a7c1000000000000000000000000000000000000000000000000000000", "asker_name": "jane", "asker_device": "jane-thinkpad", "asker_kind": "person",
             "capability": "shell", "target": "macbook", "target_is_here": true, "target_headless": null, "target_lockdown": false,
             "wants": "1h", "asked_at": 1000, "expires_at": 4600, "granted_until": null, "answered_on": null, "holds_until": null,
             "note": null, "mine": false, "route": "target_person", "holder_device": "macbook", "holder_is_mine": true,
             "holder_owner_name": null, "holder_online": null, "proofs": [], "proof_unavailable": null, "status": "pending",
             "accept": "1h"},
            {"request_id": "e91c0f5300000000000000000000000000000000000000000000000000000000", "asker_name": "dvps", "asker_device": "dvps", "asker_kind": "your_device",
             "capability": "shell", "target": "studio", "target_is_here": false, "target_headless": true,
             "wants": null, "asked_at": 900, "expires_at": 9000, "note": "deploy", "mine": false, "route": "primary",
             "holder_device": "macbook", "holder_is_mine": true, "proofs": ["owner_key_touchid"], "status": "pending"},
            {"request_id": "a1100b7c9e000000000000000000000000000000000000000000000000000000", "asker_name": "macbook", "asker_device": "macbook", "asker_kind": "your_device",
             "capability": "folders", "target": "studio", "target_is_here": false, "mine": true, "route": "target_person",
             "holder_device": "studio", "holder_is_mine": true, "status": "pending"},
            {"request_id": "ccc", "asker_name": "jane", "asker_device": "jane", "asker_kind": "person",
             "capability": "shell", "target": "this", "target_is_here": true, "wants": "1h", "status": "pending",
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
            target: "studio".into(),
            target_is_here: false,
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

    #[test]
    fn fleet_is_absent_without_a_live_owner_key_here() {
        let owner = json!({"credentials": [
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
        assert_eq!(f.groups_of("nas"), ["home", "servers"]);
        assert_eq!(f.groups_of("gpu"), ["servers"]);
        assert!(f.groups_of("studio").is_empty(), "joined without a key: no group is claimed");
        let elsewhere = json!({"credentials": [{"kind": "device", "here": false, "live": true}]});
        assert_eq!(fleet(Some(&elsewhere), None, None, "x"), Fleet::default(), "the owner key is on another device");
        let cut = json!({"credentials": [{"kind": "device", "here": true, "live": false}]});
        assert!(!fleet(Some(&cut), None, None, "x").here);
        assert!(!fleet(None, None, None, "x").here, "no owner store");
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
        assert_eq!(set_command("drop-dir", "/a b"), "tl set drop-dir '/a b'");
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
        assert_eq!(wt[0], ("wt".to_string(), ["new-tab", "--title", "tunlion shell", r"C:\tl\tunlion.exe", "shell", "dvps"].map(String::from).to_vec()));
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
        assert_eq!(device_commands("studio", false), ["tl shell studio", "tl send <file> --to studio", "tl mount studio", "tl reach studio --json"]);
        assert_eq!(device_commands("jane-thinkpad", true), ["tl send <file> --to jane-thinkpad"]);
        assert_eq!(ask_verb("mount"), "open folders");
        assert_eq!(ask_verb("transfer"), "send files");
    }

    #[test]
    fn make_a_code_is_one_add_verb_and_the_cli_mints_the_words() {
        assert_eq!(code_args(0, " phone ").unwrap(), ["add", "--for", "device", "--name", "phone", "--via", "code", "--json"]);
        assert_eq!(code_args(1, "dana").unwrap()[2], "person");
        assert!(code_args(0, "phone").unwrap().iter().all(|a| a != "--word"), "no words minted here");
        assert_eq!(code_args(0, ""), None);
        assert_eq!(code_args(0, "--out=x"), None, "never read as a flag");
        assert_eq!(code_args(1, "a\nb"), None);
        assert_eq!(code_args(1, &"x".repeat(65)), None);
    }

    #[test]
    fn the_code_line_comes_first_and_the_result_after() {
        assert_eq!(code_line(r#"{"event":"code","code":"brave-otter-1234"}"#), CodeLine::Code("brave-otter-1234".into()));
        assert_eq!(code_line(r#"{"event":"code","code":""}"#), CodeLine::Other);
        assert_eq!(code_line(r#"{"event":"progress"}"#), CodeLine::Other);
        assert_eq!(code_line("not json"), CodeLine::Other);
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
    }

    #[test]
    fn join_and_rename_are_one_verb_each() {
        assert_eq!(join_args(" Brave-Otter-1234 ").unwrap(), ["join", "-y", "--json", "--", "brave-otter-1234"]);
        for not_a_code in ["-x", "two words", "", "laptop.invite", "/tmp/a-1", "./x-1", "tljoin1-abc-123", "brave-otter", "1234", "brave--1"] {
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
