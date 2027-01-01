//! The tray menu as data: built from the last poll, rendered by the platform
//! backend (ksni on Linux, muda on Windows and macOS). Text items and
//! submenus only, so the same menu works on every Linux indicator host.
//! Send opens a small window; Make a code opens the app's window on it. Pure, so it is tested here.

use tunlion_desktop_common::{DaemonReply, DaemonStatus};
use tunlion_desktop_common::api_types::RequestsReport;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// The popover (`tunlion-popover`), under the icon at `at`.
    Tray { at: Option<(i32, i32)> },
    /// The native window, on a screen (`asks`, `device=<name>`, ...).
    Window(String),
    Send,
    /// The window's Make a code sheet.
    Code,
    /// The popover, focused on ask `id`: where a notification's body click
    /// lands. `at` as for Tray.
    Ask { id: u64, at: Option<(i32, i32)> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    StartDaemon,
    Open(View),
    /// Approve request `id` for `window` (a `--for` value).
    Accept { id: u64, capability: String, window: String },
    /// The heads-up's Extend: `grants extend KEY --cap CAP`, the CLI's
    /// action. `key`: the device's key (hex) from `requests --json`, never
    /// found by the name; `device` only names it in the notice.
    Extend { device: String, key: String, capability: String },
    Decline(u64),
    ToggleAutostart,
    AddToPath,
    RestartOnBundled,
    /// macOS: open System Settings at Notifications (#903).
    NotificationSettings,
    CheckUpdate,
    Quit,
    /// A notification's button or body was pressed (notice.rs).
    Notice { key: String, act: crate::notice::Act },
    /// A press was answered on a worker; show this in its place.
    NoticeDone { key: String, notice: crate::notice::Notice },
    /// The popover started as `gen` handed over an answer, on its stdout:
    /// only a popover this tray started can.
    PopoverAnswer { launch: u64, req: tunlion_desktop_common::answer::AnswerRequest },
    /// That answer was run on a worker: report it to the popover that
    /// asked, or as a notification when it is gone.
    PopoverDone { launch: u64, result: tunlion_desktop_common::answer::AnswerResult },
    /// The popover started as `launch` asked, on its stdout, to extend an
    /// end under its Ending soon by an hour.
    PopoverExtend { launch: u64, req: tunlion_desktop_common::answer::ExtendRequest },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Label(String),
    Action { label: String, cmd: Cmd },
    Check { label: String, checked: bool, cmd: Cmd },
    Sub { label: String, items: Vec<Item> },
    Sep,
}

/// A device row for the Devices submenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dev {
    pub name: String,
    /// None: the daemon did not say (never coerced to offline).
    pub online: Option<bool>,
    pub route: Option<String>,
    /// The route in words, as the CLI says it ("local network", "direct",
    /// "relayed"); shown, never computed here.
    pub route_shown: Option<String>,
    pub last_seen: Option<u64>,
}

/// How `tunlion` is reachable on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathState {
    /// A .deb or .rpm put /usr/bin/tunlion in place, and that is this app's.
    Packaged,
    /// This app's tunlion is on PATH (a symlink, shim or PATH entry).
    Ours,
    /// Another copy is on PATH (`from` names what installed it, when known).
    Other { path: String, from: Option<String> },
    /// Nothing on PATH yet.
    Absent,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    /// What `tunlion status --json` said, or why it said nothing.
    pub status: DaemonReply<DaemonStatus>,
    pub requests: Option<RequestsReport>,
    pub devices: Vec<Dev>,
    pub me: Option<String>,
    pub now: u64,
    /// #899: the app's own tunlion is older than the running daemon and the
    /// daemon's binary cannot be used: one menu line.
    pub cli_skew: Option<String>,
    /// #899: the attached daemon's binary commands run with (None: the
    /// app's own).
    pub cli: Option<std::path::PathBuf>,
}

impl Default for Snapshot {
    /// Before the first read: no answer yet.
    fn default() -> Self {
        Snapshot {
            status: DaemonReply::NoAnswer(tunlion_desktop_common::NoAnswer::TimedOut),
            requests: None,
            devices: Vec::new(),
            me: None,
            now: 0,
            cli_skew: None,
            cli: None,
        }
    }
}

impl Snapshot {
    /// The daemon answered and is serving.
    pub fn up(&self) -> bool {
        matches!(&self.status, DaemonReply::Answered(s) if s.up())
    }
}

pub struct Ctx<'a> {
    pub snap: &'a Snapshot,
    /// "app" (the daemon is this app's), "cli" (attached) or "stopped".
    pub mode: &'a str,
    pub autostart: Option<bool>,
    pub path: &'a PathState,
    pub starting: bool,
    /// The app updates itself here (not a .deb or .rpm).
    pub updates: bool,
    /// macOS: notifications are denied, or were asked for and never
    /// allowed (#903). The menu says so, since the icon's knock alone is
    /// easy to miss.
    pub notifications_off: bool,
}

/// #903, in two lines: a menu is as wide as its longest line.
pub const NOTIFICATIONS_OFF: &str = "Notifications are off for tunlion";
pub const NOTIFICATIONS_TURN_ON: &str = "Turn them on in System Settings…";

fn seen(now: u64, t: Option<u64>) -> String {
    // 0 is "never seen" (an older `devices --json` wrote 0), not 1970.
    let Some(t) = t.filter(|t| *t > 0) else { return "offline".into() };
    // The devices view's words (W7): "last seen 3 hours ago".
    let d = now.saturating_sub(t);
    let ago = match d {
        0..=59 => "just now".to_string(),
        60..=119 => "1 minute ago".into(),
        120..=3599 => format!("{} minutes ago", d / 60),
        3600..=7199 => "1 hour ago".into(),
        7200..=86_399 => format!("{} hours ago", d / 3600),
        86_400..=172_799 => "1 day ago".into(),
        _ => format!("{} days ago", d / 86_400),
    };
    format!("last seen {ago}")
}

/// "online, relayed" or "online": the words the CLI said for the route
/// (`routeShown` in `devices --json`), after the tray's "online".
fn route_word(shown: &Option<String>) -> String {
    match shown {
        Some(w) => format!("online, {w}"),
        None => "online".to_string(),
    }
}

/// The menu's line when `status` gave no answer: the reason, capitalized.
pub fn no_answer_label(n: tunlion_desktop_common::NoAnswer) -> String {
    let s = n.sentence();
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn ends_word(now: u64, ends: u64) -> String {
    let d = ends.saturating_sub(now);
    if d < 86400 { format!("ends in {}h", (d / 3600).max(1)) } else { format!("ends in {}d", d / 86400) }
}

pub fn build(c: &Ctx) -> Vec<Item> {
    let mut m = Vec::new();
    let status = match &c.snap.status {
        DaemonReply::Answered(s) if s.up() => s,
        other => {
            if c.starting {
                m.push(Item::Label("Starting tunlion…".into()));
            } else {
                match other {
                    // It answered: not running.
                    DaemonReply::Answered(_) => {
                        m.push(Item::Label("tunlion isn't running".into()));
                        m.push(Item::Sep);
                        m.push(Item::Action { label: "Start tunlion".into(), cmd: Cmd::StartDaemon });
                    }
                    // It said no, in its own words.
                    DaemonReply::Refused(why) => m.push(Item::Label(why.clone())),
                    // No answer: why, never "isn't running".
                    DaemonReply::NoAnswer(n) => m.push(Item::Label(no_answer_label(*n))),
                }
            }
            m.push(Item::Sep);
            m.push(Item::Action { label: "Open tunlion".into(), cmd: Cmd::Open(View::Window(String::new())) });
            m.push(Item::Action { label: "Quit app".into(), cmd: Cmd::Quit });
            return m;
        }
    };
    let who = c.snap.me.clone().unwrap_or_else(|| "this device".into());
    let line = match c.snap.requests.as_ref().map(|r| &r.devices) {
        Some(d) => {
            let head = match d.online {
                _ if d.total == 0 => format!("tunlion on {who} · no devices of yours yet"),
                Some(on) => format!("tunlion on {who} · {on} of {} online", d.total),
                None => format!("tunlion on {who} · {} devices", d.total),
            };
            match d.others_words() {
                o if o.is_empty() => head,
                o => format!("{head} · {o}"),
            }
        }
        None => format!("tunlion on {who}"),
    };
    m.push(Item::Label(line));
    if let Some(why) = status.outdated() {
        m.push(Item::Label(why));
        match status.info.as_ref().and_then(|i| i.supervised.clone()) {
            // A supervised daemon is the supervisor's. The app never stops
            // it, never installs a second service beside it, and never
            // changes its flags: it says what to change, in plain words.
            Some(sup) => {
                let stale = status.info.as_ref().is_some_and(|i| i.stale_binary);
                m.push(Item::Label(if stale {
                    format!("Restart its {sup} service to update")
                } else {
                    format!("Update the tunlion {sup} runs")
                }));
            }
            None => m.push(Item::Action { label: "Restart it on this app's tunlion".into(), cmd: Cmd::RestartOnBundled }),
        }
    }
    if let Some(skew) = &c.snap.cli_skew {
        m.push(Item::Label(skew.clone()));
    }
    if c.notifications_off {
        m.push(Item::Label(NOTIFICATIONS_OFF.into()));
        m.push(Item::Action { label: NOTIFICATIONS_TURN_ON.into(), cmd: Cmd::NotificationSettings });
    }
    m.push(Item::Sep);
    if let Some(r) = &c.snap.requests {
        let cards: Vec<&tunlion_desktop_common::api_types::AccessRequest> = r
            .access_requests
            .iter()
            .filter(|q| q.card_here())
            .collect();
        if !r.asks.is_empty() || !cards.is_empty() {
            m.push(Item::Label(format!("Waiting on you ({})", r.asks.len() + cards.len())));
            for a in &r.asks {
                // One-click Accept only for a window that passes the
                // CLI's own check and is at most 30 days; otherwise
                // the popover asks how long.
                let accept = match accept_window(a.wants.as_deref()) {
                    Some(window) => Item::Action { label: format!("Accept for {}", window_words(&window)), cmd: Cmd::Accept { id: a.id, capability: a.capability.clone(), window } },
                    None => Item::Action { label: "Choose how long…".into(), cmd: Cmd::Open(View::Ask { id: a.id, at: None }) },
                };
                m.push(Item::Sub {
                    label: ask_label(&a.peer, &a.capability),
                    items: vec![
                        accept,
                        Item::Action { label: "Decline".into(), cmd: Cmd::Decline(a.id) },
                        Item::Sep,
                        Item::Action { label: "Details…".into(), cmd: Cmd::Open(View::Window("asks".into())) },
                    ],
                });
            }
            // A signed card is answered with proof in the window; the tray
            // opens its page, and never offers an Accept it cannot sign.
            for q in &cards {
                let verb = if q.as_root {
                    tunlion_desktop_common::request_ux::Verb::Shell { as_root: true }
                } else {
                    tunlion_desktop_common::request_ux::Verb::any_of(&q.capability)
                };
                m.push(Item::Action {
                    label: tunlion_desktop_common::request_ux::signed_title(&q.asker_name, verb, &q.target, q.network.as_deref()),
                    cmd: Cmd::Open(View::Window("asks".into())),
                });
            }
            m.push(Item::Sep);
        }
        // A heads-up before access here ends on schedule: "dvps's shell ends
        // in 10 min · Extend". Extend moves that end an hour past where it
        // is now; an invitation's deadline (no capability) opens the device.
        let heads: Vec<&tunlion_desktop_common::api_types::EndingSoon> =
            r.ending_soon.iter().filter(|e| e.heads_up(c.snap.now)).collect();
        for e in &heads {
            m.push(heads_up_item(c.snap.now, e));
        }
        if !heads.is_empty() {
            m.push(Item::Sep);
        }
    }
    let devs: Vec<Item> = c
        .snap
        .devices
        .iter()
        .map(|d| Item::Action {
            label: format!("{} · {}", d.name, match d.online { Some(true) => route_word(&d.route_shown), Some(false) => seen(c.snap.now, d.last_seen), None => "status unknown".to_string() }),
            cmd: Cmd::Open(View::Window(format!("device={}", d.name))),
        })
        .collect();
    if !devs.is_empty() {
        m.push(Item::Sub { label: "Devices".into(), items: devs });
    }
    if let Some(r) = &c.snap.requests {
        if !r.ending_soon.is_empty() {
            m.push(Item::Sub {
                label: "Ending soon".into(),
                items: r
                    .ending_soon
                    .iter()
                    .map(|e| Item::Action {
                        label: match &e.cap {
                            Some(cap) => format!("{} · {cap} {}", e.name, ends_word(c.snap.now, e.ends)),
                            None => format!("{} · {}", e.name, ends_word(c.snap.now, e.ends)),
                        },
                        cmd: Cmd::Open(View::Window(format!("device={}", e.name))),
                    })
                    .collect(),
            });
        }
    }
    m.push(Item::Sep);
    m.push(Item::Action { label: "Send a file…".into(), cmd: Cmd::Open(View::Send) });
    m.push(Item::Action { label: "Make a code to share…".into(), cmd: Cmd::Open(View::Code) });
    m.push(Item::Sep);
    m.push(Item::Action { label: "Open tunlion".into(), cmd: Cmd::Open(View::Window(String::new())) });
    if let Some(on) = c.autostart {
        m.push(Item::Check { label: "Start at login".into(), checked: on, cmd: Cmd::ToggleAutostart });
    }
    if c.updates {
        m.push(Item::Action { label: "Check for updates".into(), cmd: Cmd::CheckUpdate });
    }
    match c.path {
        PathState::Absent => m.push(Item::Action { label: "Add tunlion to the command line".into(), cmd: Cmd::AddToPath }),
        // Another tunlion on PATH means the command line already works, so
        // there is nothing to do and nothing to show. A menu is as wide as
        // its longest line, and a full path made the whole menu wide. The
        // app logs where it is (cmdline::state) for anyone who asks.
        PathState::Other { .. } | PathState::Ours | PathState::Packaged => {}
    }
    m.push(Item::Action {
        label: if c.mode == "app" { "Quit tunlion".into() } else { "Quit app (tunlion keeps running)".into() },
        cmd: Cmd::Quit,
    });
    m
}

/// A request row: the card's title ("jane asks to open a shell").
pub fn ask_label(peer: &str, capability: &str) -> String {
    let verb = tunlion_desktop_common::request_ux::Verb::any_of(capability);
    tunlion_desktop_common::request_ux::title(peer, verb)
}

// The length rule (accept_window, window_secs and the 30-day cap) is
// reached through desktop/common/src/length.rs, which delegates to the CLI's
// api_types, so the popover process uses the very same function as the
// menu and the notifications.
pub use tunlion_desktop_common::length::{accept_window, window_secs, window_words};

/// The heads-up row for an end within the next 15 minutes. Pure.
pub fn heads_up_item(now: u64, e: &tunlion_desktop_common::api_types::EndingSoon) -> Item {
    let mins = e.ends.saturating_sub(now).div_ceil(60).max(1);
    match &e.cap {
        // Extend only where the CLI can move the end (`extends_to`, the one
        // decision): a code pairing's or an enrolment's end is not offered.
        // Only for a row the CLI names by key: a device is never found by
        // its name.
        Some(cap) if e.extends_to.is_some() && e.key.is_some() => Item::Action {
            label: format!("{}'s {cap} ends in {mins} min · Extend 1 hour", e.name),
            cmd: Cmd::Extend { device: e.name.clone(), key: e.key.clone().unwrap_or_default(), capability: cap.clone() },
        },
        Some(cap) => Item::Action {
            label: format!("{}'s {cap} ends in {mins} min", e.name),
            cmd: Cmd::Open(View::Window(format!("device={}", e.name))),
        },
        None => Item::Action {
            label: format!("{}'s access ends in {mins} min", e.name),
            cmd: Cmd::Open(View::Window(format!("device={}", e.name))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_desktop_common::api_types::{Ask, DeviceCounts, EndingSoon};

    fn up() -> DaemonStatus {
        DaemonStatus { running: true, responding: true, pid: Some(7), health: Some("serving".into()), info: None }
    }

    fn labels(items: &[Item]) -> Vec<String> {
        items
            .iter()
            .map(|i| match i {
                Item::Label(l) => l.clone(),
                Item::Action { label, .. } | Item::Check { label, .. } | Item::Sub { label, .. } => label.clone(),
                Item::Sep => "-".into(),
            })
            .collect()
    }

    #[test]
    fn stopped_offers_start() {
        // `status` answered: not running.
        let snap = Snapshot { status: DaemonReply::Answered(DaemonStatus::default()), ..Default::default() };
        let m = build(&Ctx { snap: &snap, mode: "stopped", autostart: Some(true), path: &PathState::Absent, starting: false, updates: true, notifications_off: false });
        assert_eq!(labels(&m)[..3], ["tunlion isn't running", "-", "Start tunlion"]);
    }

    #[test]
    fn running_menu_follows_the_design() {
        let snap = Snapshot {
            status: DaemonReply::Answered(DaemonStatus { info: Some(tunlion_desktop_common::api_types::DaemonInfo {
                api_version: tunlion_desktop_common::API_VERSION, installed_version: None, pid: 7, sha: "s".into(),
                stale_binary: false, supervised: None, version: "0.9.5".into() }), ..up() }),
            requests: Some(RequestsReport {
                access_requests: vec![],
                api_version: 1,
                asks: vec![
                    Ask { accept: None, ago: "1m ago".into(), capability: "shell".into(), id: 3, peer: "jane".into(), wants: None, asker_name: None, asker_kind: None },
                    Ask { accept: None, ago: "2m ago".into(), capability: "mount".into(), id: 4, peer: "web".into(), wants: Some("never".into()), asker_name: None, asker_kind: None },
                ],
                devices: DeviceCounts::own(Some(1), 2),
                ending_soon: vec![EndingSoon { cap: None, caps: vec![], ends: 100 + 2 * 86400, name: "dana".into(), key: None, extends_to: None }],
                ok: true,
                owner_asks: vec![],
                phone_available: false,
                verb: "requests".into(),
            }),
            devices: vec![Dev { name: "phone".into(), online: Some(true), route: Some("lan".into()), route_shown: Some("local network".into()), last_seen: None }],
            me: Some("laptop".into()),
            now: 100,
            ..Default::default()
        };
        let m = build(&Ctx { snap: &snap, mode: "app", autostart: Some(true), path: &PathState::Absent, starting: false, updates: true, notifications_off: false });
        let l = labels(&m);
        assert_eq!(l[0], "tunlion on laptop · 1 of 2 online");
        assert!(l.contains(&"Waiting on you (2)".to_string()));
        assert!(l.contains(&"jane asks to open a shell".to_string()));
        assert!(l.contains(&"web asks to open folders".to_string()), "{l:?}");
        assert!(l.contains(&"Ending soon".to_string()));
        assert!(l.contains(&"Send a file…".to_string()));
        assert_eq!(l.last().unwrap(), "Quit tunlion");
        let attached = build(&Ctx { snap: &snap, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, updates: true, notifications_off: false });
        assert_eq!(labels(&attached).last().unwrap(), "Quit app (tunlion keeps running)");
        assert!(!labels(&attached).contains(&"Add tunlion to the command line".to_string()));
    }

    /// A signed card is counted and has a menu row of its own: the tray
    /// cannot sign, so the row opens the window's Requests page.
    #[test]
    fn a_signed_card_counts_and_opens_the_requests_page() {
        use tunlion_desktop_common::api_types::AccessRequest;
        let mut snap = Snapshot { status: DaemonReply::Answered(up()), me: Some("laptop".into()), now: 100, ..Default::default() };
        let mut q = AccessRequest {
            request_id: format!("{:0<64}", "dddd"),
            asker_name: "jane".into(),
            asker_device: "jane".into(),
            asker_kind: "person".into(),
            capability: "shell".into(),
            target: "laptop".into(),
            route: "primary".into(),
            holder_device: Some("laptop".into()),
            holder_is_mine: true,
            approve_with: Some("owner_proof".into()),
            proofs: vec!["owner_key_file".into()],
            status: "pending".into(),
            ..Default::default()
        };
        snap.requests = Some(RequestsReport {
            access_requests: vec![q.clone()],
            api_version: 1,
            asks: vec![],
            devices: DeviceCounts::own(Some(1), 1),
            ending_soon: vec![],
            ok: true,
            owner_asks: vec![],
            phone_available: false,
            verb: "requests".into(),
        });
        let c = Ctx { snap: &snap, mode: "app", autostart: None, path: &PathState::Ours, starting: false, updates: true, notifications_off: false };
        let m = build(&c);
        let l = labels(&m);
        assert!(l.contains(&"Waiting on you (1)".to_string()), "{l:?}");
        let row = m.iter().find_map(|i| match i {
            Item::Action { label, cmd } if label == "jane asks to open a shell" => Some(cmd.clone()),
            _ => None,
        });
        assert_eq!(row, Some(Cmd::Open(View::Window("asks".into()))), "no Accept the tray cannot sign");
        drop(c);
        // An unknown capability says what it is, never a shell it did not ask for.
        q.capability = "route:10.0.0.0/8".into();
        snap.requests.as_mut().unwrap().access_requests = vec![q];
        let c = Ctx { snap: &snap, mode: "app", autostart: None, path: &PathState::Ours, starting: false, updates: true, notifications_off: false };
        let l = labels(&build(&c));
        assert!(l.contains(&"jane asks to connect to a service".to_string()), "{l:?}");
    }

    #[test]
    fn an_outdated_daemon_gets_one_plain_line_and_never_a_fight_with_its_supervisor() {
        let mut s = up();
        s.info = Some(tunlion_desktop_common::api_types::DaemonInfo {
            api_version: 0, installed_version: None, pid: 7, sha: "s".into(), stale_binary: false,
            supervised: Some("systemd".into()), version: "0.9.3".into() });
        let snap = Snapshot { status: DaemonReply::Answered(s), ..Default::default() };
        let l = labels(&build(&Ctx { snap: &snap, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, updates: true, notifications_off: false }));
        assert_eq!(l[1], "Running tunlion (0.9.3) is older than this app");
        assert_eq!(l[2], "Update the tunlion systemd runs");
        assert!(!l.iter().any(|x| x.starts_with("Restart it")));
    }

    #[test]
    fn no_fixed_line_widens_the_menu() {
        // A menu is as wide as its longest line. Lines that carry a device
        // name grow with it; every other line stays short.
        let mut s = up();
        s.info = Some(tunlion_desktop_common::api_types::DaemonInfo {
            api_version: 0, installed_version: None, pid: 7, sha: "s".into(), stale_binary: true,
            supervised: Some("launchd".into()), version: "0.9.3".into() });
        // Every optional line on at once: the skew line (#899) and the
        // notifications line (#903) too.
        let snap = Snapshot { status: DaemonReply::Answered(s), cli_skew: Some(tunlion_desktop_common::which_cli::SKEW_LINE.into()), ..Default::default() };
        let other = PathState::Other { path: "/Users/someone/.local/bin/tunlion".into(), from: Some("install.sh".into()) };
        for mode in ["app", "cli"] {
            let l = labels(&build(&Ctx { snap: &snap, mode, autostart: Some(true), path: &other, starting: false, updates: true, notifications_off: true }));
            assert!(l.contains(&NOTIFICATIONS_OFF.to_string()) && l.contains(&tunlion_desktop_common::which_cli::SKEW_LINE.to_string()), "{l:?}");
            assert!(!l.iter().any(|x| x.contains("/Users/someone")), "{l:?}");
            for x in &l {
                assert!(x.chars().count() <= 56, "too wide for a menu: {x:?}");
            }
        }
    }

    /// #899 and #903: the app's own tunlion behind the daemon, and
    /// notifications turned off, are each said in the menu; neither shows
    /// when it is not so.
    #[test]
    fn skew_and_notifications_off_are_said_in_the_menu() {
        use tunlion_desktop_common::which_cli::SKEW_LINE;
        let current = DaemonStatus {
            info: Some(tunlion_desktop_common::api_types::DaemonInfo {
                api_version: tunlion_desktop_common::API_VERSION, installed_version: None, pid: 7, sha: "s".into(),
                stale_binary: false, supervised: None, version: "0.9.5".into() }),
            ..up()
        };
        let ctx = |snap, off| labels(&build(&Ctx { snap, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, updates: true, notifications_off: off }));
        let said = |l: &[String]| l.iter().any(|x| x == SKEW_LINE || x == NOTIFICATIONS_OFF || x == NOTIFICATIONS_TURN_ON);
        let plain = Snapshot { status: DaemonReply::Answered(current.clone()), ..Default::default() };
        let l = ctx(&plain, false);
        assert!(!said(&l), "{l:?}");
        let skewed = Snapshot { status: DaemonReply::Answered(current), cli_skew: Some(SKEW_LINE.into()), ..Default::default() };
        let l = ctx(&skewed, true);
        assert_eq!(l[1], "This app's tunlion is older than the running one");
        assert_eq!(l[2], "Notifications are off for tunlion");
        assert_eq!(l[3], "Turn them on in System Settings…");
        let m = build(&Ctx { snap: &skewed, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, updates: true, notifications_off: true });
        assert!(m.contains(&Item::Action { label: NOTIFICATIONS_TURN_ON.into(), cmd: Cmd::NotificationSettings }));
        // Not running: neither line (nothing to read, no asks to miss).
        let l = ctx(&Snapshot { cli_skew: skewed.cli_skew.clone(), ..Default::default() }, true);
        assert!(!said(&l), "{l:?}");
    }

    #[test]
    fn one_click_grants_the_asked_window_never_no_end() {
        assert_eq!(accept_window(None).as_deref(), Some("1h"));
        assert_eq!(accept_window(Some("3d")).as_deref(), Some("3d"));
        assert_eq!(accept_window(Some("30d")).as_deref(), Some("30d"));
        assert_eq!(accept_window(Some("never")).as_deref(), Some("1h"));
        assert_eq!(window_words("1h"), "1 hour");
        assert_eq!(window_words("3d"), "3 days");
        assert_eq!(window_words("2w"), "2 weeks");
        assert_eq!(ask_label("jane", "shell"), "jane asks to open a shell");
    }

    /// A status that did not answer is said as that: never "tunlion isn't
    /// running" with a Start button.
    #[test]
    fn a_status_with_no_answer_is_not_told_as_not_running() {
        let snap = Snapshot { status: DaemonReply::NoAnswer(tunlion_desktop_common::NoAnswer::TimedOut), ..Default::default() };
        let m = build(&Ctx { snap: &snap, mode: "stopped", autostart: None, path: &PathState::Ours, starting: false, updates: false, notifications_off: false });
        let l = labels(&m);
        assert!(l.contains(&"Tunlion did not answer in time".to_string()), "{l:?}");
        assert!(!l.iter().any(|x| x.contains("isn't running") || x == "Start tunlion"), "{l:?}");
        let refused = Snapshot { status: DaemonReply::Refused("no identity here".into()), ..Default::default() };
        let l = labels(&build(&Ctx { snap: &refused, mode: "stopped", autostart: None, path: &PathState::Ours, starting: false, updates: false, notifications_off: false }));
        assert!(l.contains(&"no identity here".to_string()), "{l:?}");
        let stopped = Snapshot { status: DaemonReply::Answered(DaemonStatus::default()), ..Default::default() };
        let l = labels(&build(&Ctx { snap: &stopped, mode: "stopped", autostart: None, path: &PathState::Ours, starting: false, updates: false, notifications_off: false }));
        assert!(l.contains(&"tunlion isn't running".to_string()) && l.contains(&"Start tunlion".to_string()), "{l:?}");
    }

    /// #881: an end within 15 minutes gets its own line with Extend, which
    /// runs `grant --for` an hour past that end; a later one does not.
    #[test]
    fn an_end_in_ten_minutes_gets_a_heads_up_with_extend() {
        let now = 1_800_000_000;
        let soon = EndingSoon { cap: Some("shell".into()), caps: vec!["shell".into()], ends: now + 600, name: "dvps".into(), key: Some("d5".into()), extends_to: Some(now + 4200) };
        let later = EndingSoon { cap: Some("mount".into()), caps: vec![], ends: now + 3 * 3600, name: "studio".into(), key: None, extends_to: None };
        let snap = Snapshot {
            status: DaemonReply::Answered(up()),
            requests: Some(RequestsReport {
                access_requests: vec![],
                api_version: 1,
                asks: vec![],
                devices: DeviceCounts::own(Some(1), 2),
                ending_soon: vec![soon.clone(), later],
                ok: true,
                owner_asks: vec![],
                phone_available: false,
                verb: "requests".into(),
            }),
            now,
            ..Default::default()
        };
        let m = build(&Ctx { snap: &snap, mode: "app", autostart: None, path: &PathState::Ours, starting: false, updates: false, notifications_off: false });
        let l = labels(&m);
        assert!(l.contains(&"dvps's shell ends in 10 min · Extend 1 hour".to_string()), "{l:?}");
        assert!(!l.iter().any(|x| x.starts_with("studio's")), "{l:?}");
        assert_eq!(
            heads_up_item(now, &soon),
            Item::Action {
                label: "dvps's shell ends in 10 min · Extend 1 hour".into(),
                cmd: Cmd::Extend { device: "dvps".into(), key: "d5".into(), capability: "shell".into() }
            }
        );
        let fixed = EndingSoon { extends_to: None, ..soon.clone() };
        let unkeyed = EndingSoon { key: None, ..soon.clone() };
        assert!(matches!(heads_up_item(now, &unkeyed), Item::Action { cmd: Cmd::Open(_), .. }), "no key, no Extend by name");
        assert!(matches!(heads_up_item(now, &fixed), Item::Action { cmd: Cmd::Open(_), ref label } if !label.contains("Extend")), "no Extend for an end the CLI cannot move");
        let all = EndingSoon { cap: None, ..soon };
        use tunlion_desktop_common::grants::Outcome;
        let bad = crate::notice::extend_result("dvps", "shell", &Outcome::Refused("no grant to extend here".into()), None);
        assert!(bad.title.contains("Could not extend dvps's shell") && bad.body == "no grant to extend here", "the CLI's own words");
        // A read or a run that did not answer says so: never "no grant to
        // extend here", never "could not extend".
        let silent = crate::notice::extend_result("dvps", "shell", &Outcome::NoAnswer(tunlion_desktop_common::NoAnswer::TimedOut), None);
        assert_eq!(silent.title, "Couldn't confirm dvps's shell was extended");
        assert_eq!(silent.body, "Couldn't confirm that dvps's shell was extended: tunlion did not answer in time. Check `tunlion grants`.");
        // The real new end, which the CLI capped (an enrolment ending sooner
        // than an hour): never "by 1 hour".
        let done = crate::notice::extend_result("dvps", "shell", &Outcome::Signed, Some(now + 1200));
        let at = crate::notifier::clock(now + 1200).unwrap();
        assert_eq!(done.title, format!("dvps's shell extended to {at}"));
        assert!(!done.title.contains("1 hour") && !done.body.contains("hour"), "{done:?}");
        let q = crate::notice::extend_result("dvps", "shell", &Outcome::Queued, Some(now + 1200));
        assert!(q.title.contains("waits for you") && q.body.contains("Waiting for your primary device to confirm"), "queued is never reported as done");
        assert!(matches!(heads_up_item(now, &all), Item::Action { cmd: Cmd::Open(_), .. }));
    }

    /// A device never seen has lastSeen null (or 0 from an older CLI): it
    /// reads "offline", never "seen 20423d ago".
    #[test]
    fn never_seen_is_offline_not_1970() {
        assert_eq!(seen(1_800_000_000, Some(0)), "offline");
        assert_eq!(seen(1_800_000_000, None), "offline");
        assert_eq!(seen(1_800_000_000, Some(1_800_000_000 - 120)), "last seen 2 minutes ago");
    }

    #[test]
    fn a_long_or_odd_window_gets_no_one_click_accept_and_is_said_in_words() {
        // What the CLI would refuse, or longer than 30 days.
        for w in ["31535999s", "90s", "31d", "5w", "100000m", "0h", "01h", "1y", "h"] {
            assert_eq!(accept_window(Some(w)), None, "{w}");
        }
        assert_eq!(window_words("31535999s"), "about 365 days");
        assert_eq!(window_words("90s"), "about 2 minutes");
        assert_eq!(window_words("5400s"), "90 minutes");
        assert_eq!(window_words("junk"), "a length it named");
        assert_eq!(ask_label("jane", "mount"), "jane asks to open folders");
        // The menu then offers the popover instead of an Accept.
        let snap = Snapshot {
            status: DaemonReply::Answered(up()),
            requests: Some(RequestsReport {
                access_requests: vec![],
                api_version: 1,
                asks: vec![Ask { accept: None, ago: "now".into(), capability: "shell".into(), id: 5, peer: "jane".into(), wants: Some("31535999s".into()), asker_name: None, asker_kind: None }],
                devices: DeviceCounts::own(Some(1), 1),
                ending_soon: vec![],
                ok: true,
                owner_asks: vec![],
                phone_available: false,
                verb: "requests".into(),
            }),
            ..Default::default()
        };
        let m = build(&Ctx { snap: &snap, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, updates: true, notifications_off: false });
        let sub = m.iter().find_map(|i| match i { Item::Sub { label, items } if label.starts_with("jane asks") => Some(items.clone()), _ => None }).unwrap();
        assert!(!sub.iter().any(|i| matches!(i, Item::Action { cmd: Cmd::Accept { .. }, .. })), "{sub:?}");
        assert!(sub.iter().any(|i| matches!(i, Item::Action { cmd: Cmd::Open(View::Ask { id: 5, .. }), .. })));
    }
}
