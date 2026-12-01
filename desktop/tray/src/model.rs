//! The tray menu as data: built from the last poll, rendered by the platform
//! backend (ksni on Linux, muda on Windows and macOS). Text items and
//! submenus only, so the same menu works on every Linux indicator host.
//! Send and Make a code open a small window. Pure, so it is tested here.

use tunlion_desktop_common::DaemonStatus;
use tunlion_desktop_common::api_types::RequestsReport;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// The popover body (tray.html). On Linux it is a small normal window.
    Tray { at: Option<(i32, i32)> },
    /// The dashboard window, on a screen (`asks`, `device=<name>`, ...).
    Window(String),
    Send,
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
    /// Move the end of `device`'s `capability` here to `window` from now (a
    /// `--for` value): the heads-up's Extend, through `grant --for`.
    Extend { device: String, capability: String, window: String },
    Decline(u64),
    ToggleAutostart,
    ToggleBrowser,
    AddToPath,
    RestartOnBundled,
    CheckUpdate,
    Quit,
    /// A notification's button or body was pressed (notice.rs).
    Notice { key: String, act: crate::notice::Act },
    /// A press was answered on a worker; show this in its place.
    NoticeDone { key: String, notice: crate::notice::Notice },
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
    pub online: bool,
    pub route: Option<String>,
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

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// None when `tunlion status --json` did not answer at all.
    pub status: Option<DaemonStatus>,
    pub requests: Option<RequestsReport>,
    pub devices: Vec<Dev>,
    pub me: Option<String>,
    pub now: u64,
}

pub struct Ctx<'a> {
    pub snap: &'a Snapshot,
    /// "app" (the daemon is this app's), "cli" (attached) or "stopped".
    pub mode: &'a str,
    pub autostart: Option<bool>,
    pub path: &'a PathState,
    pub starting: bool,
    /// "Open the dashboard in my browser".
    pub browser: bool,
    /// The app updates itself here (not a .deb or .rpm).
    pub updates: bool,
}

fn seen(now: u64, t: Option<u64>) -> String {
    // 0 is "never seen" (an older `devices --json` wrote 0), not 1970.
    let Some(t) = t.filter(|t| *t > 0) else { return "offline".into() };
    let d = now.saturating_sub(t);
    if d < 3600 {
        format!("seen {}m ago", (d / 60).max(1))
    } else if d < 86400 {
        format!("seen {}h ago", d / 3600)
    } else {
        format!("seen {}d ago", d / 86400)
    }
}

fn route_word(r: &Option<String>) -> &'static str {
    match r.as_deref() {
        Some("lan") | Some("local") => "local network",
        Some("relay") => "online, relayed",
        _ => "online",
    }
}

fn ends_word(now: u64, ends: u64) -> String {
    let d = ends.saturating_sub(now);
    if d < 86400 { format!("ends in {}h", (d / 3600).max(1)) } else { format!("ends in {}d", d / 86400) }
}

pub fn build(c: &Ctx) -> Vec<Item> {
    let mut m = Vec::new();
    let up = c.snap.status.as_ref().is_some_and(|s| s.up());
    if !up {
        if c.starting {
            m.push(Item::Label("Starting tunlion…".into()));
        } else {
            m.push(Item::Label("tunlion isn't running".into()));
            m.push(Item::Sep);
            m.push(Item::Action { label: "Start tunlion".into(), cmd: Cmd::StartDaemon });
        }
        m.push(Item::Sep);
        m.push(Item::Action { label: "Open tunlion".into(), cmd: Cmd::Open(View::Window(String::new())) });
        m.push(Item::Action { label: "Quit app".into(), cmd: Cmd::Quit });
        return m;
    }
    let status = c.snap.status.as_ref().unwrap();
    let who = c.snap.me.clone().unwrap_or_else(|| "this device".into());
    let line = match c.snap.requests.as_ref().map(|r| &r.devices) {
        Some(d) => match d.online {
            Some(on) => format!("tunlion on {who} · {on} of {} online", d.total),
            None => format!("tunlion on {who} · {} devices", d.total),
        },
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
    m.push(Item::Sep);
    if let Some(r) = &c.snap.requests {
        if !r.asks.is_empty() {
            m.push(Item::Label(format!("Waiting on you ({})", r.asks.len())));
            for a in &r.asks {
                // One-click Accept only for a window that passes the
                // dashboard's own check and is at most 30 days; otherwise
                // the popover asks how long.
                let accept = match accept_window(a.wants.as_deref()) {
                    Some(window) => Item::Action { label: format!("Accept for {}", window_words(&window)), cmd: Cmd::Accept { id: a.id, capability: a.capability.clone(), window } },
                    None => Item::Action { label: "Choose how long…".into(), cmd: Cmd::Open(View::Ask { id: a.id, at: None }) },
                };
                m.push(Item::Sub {
                    label: ask_label(&a.peer, &a.capability, a.wants.as_deref()),
                    items: vec![
                        accept,
                        Item::Action { label: "Decline".into(), cmd: Cmd::Decline(a.id) },
                        Item::Sep,
                        Item::Action { label: "Details…".into(), cmd: Cmd::Open(View::Window("asks".into())) },
                    ],
                });
            }
            m.push(Item::Sep);
        }
        // A heads-up before access here ends on schedule: "dovm's shell ends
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
            label: format!("{} · {}", d.name, if d.online { route_word(&d.route).to_string() } else { seen(c.snap.now, d.last_seen) }),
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
    {
        m.push(Item::Check { label: "Open the dashboard in my browser".into(), checked: c.browser, cmd: Cmd::ToggleBrowser });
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

/// A request row: who asks for what, and for how long when it said.
pub fn ask_label(peer: &str, capability: &str, wants: Option<&str>) -> String {
    match wants {
        Some("never") => format!("{peer} asks for {capability} with no end"),
        Some(w) => format!("{peer} asks for {capability} for {}", window_words(w)),
        None => format!("{peer} asks for {capability}"),
    }
}

/// The longest one click grants (menu, notification): 30 days. The rule
/// lives in `api_types`, shared with the CLI and the dashboard.
pub use tunlion_desktop_common::api_types::MAX_ONE_CLICK_SECS;

/// A window in the CLI's short form (`90s`, `30m`, `3h`, `2d`, `2w`), in
/// seconds; None for anything else.
pub fn window_secs(w: &str) -> Option<u64> {
    let (n, unit) = w.split_at(w.len().checked_sub(1)?);
    let n: u64 = n.parse().ok()?;
    n.checked_mul(match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 7 * 86400,
        _ => return None,
    })
}

/// The dashboard's check for a `--for` value (`api_types::valid_duration`,
/// which cli/src/dashboard.rs uses too): 1 to 5 digits, no leading zero,
/// then m, h, d or w.
pub fn valid_duration(w: &str) -> bool {
    tunlion_desktop_common::api_types::valid_duration(w)
}

/// The window one click grants: the one rule every surface uses
/// (`api_types::accept_window`, shared with the CLI and the dashboard): what
/// was asked, else 1 hour. An ask for no end is never granted in one click:
/// the tray grants 1 hour and the dashboard confirms "no end". None when what
/// was asked is not a plain window of at most 30 days: then there is no
/// one-click Accept, and the popover asks how long.
pub fn accept_window(wants: Option<&str>) -> Option<String> {
    tunlion_desktop_common::api_types::accept_window(wants)
}

/// The heads-up row for an end within the next 15 minutes. Pure.
pub fn heads_up_item(now: u64, e: &tunlion_desktop_common::api_types::EndingSoon) -> Item {
    let mins = e.ends.saturating_sub(now).div_ceil(60).max(1);
    match &e.cap {
        Some(cap) => Item::Action {
            label: format!("{}'s {cap} ends in {mins} min · Extend 1 hour", e.name),
            // An hour past the current end, as minutes from now.
            cmd: Cmd::Extend { device: e.name.clone(), capability: cap.clone(), window: format!("{}m", mins + 60) },
        },
        None => Item::Action {
            label: format!("{}'s access ends in {mins} min", e.name),
            cmd: Cmd::Open(View::Window(format!("device={}", e.name))),
        },
    }
}

/// A window in words: `1h` -> `1 hour`, `3d` -> `3 days`; a length that is
/// not a whole number of a unit is rounded and says "about"
/// (`31535999s` -> `about 365 days`). Never raw seconds.
pub fn window_words(w: &str) -> String {
    let Some(s) = window_secs(w).filter(|s| *s > 0) else { return "a length it named".to_string() };
    let unit = |n: u64, word: &str| format!("{n} {word}{}", if n == 1 { "" } else { "s" });
    if s % (7 * 86400) == 0 && w.ends_with('w') {
        return unit(s / (7 * 86400), "week");
    }
    for (size, word) in [(86400, "day"), (3600, "hour"), (60, "minute")] {
        if s % size == 0 {
            return unit(s / size, word);
        }
    }
    let (size, word) = if s >= 86400 { (86400, "day") } else if s >= 3600 { (3600, "hour") } else { (60, "minute") };
    format!("about {}", unit(((s + size / 2) / size).max(1), word))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_desktop_common::api_types::{Ask, DeviceCounts, EndingSoon};

    fn up() -> DaemonStatus {
        DaemonStatus { running: true, responding: true, pid: Some(7), info: None }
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
        let snap = Snapshot::default();
        let m = build(&Ctx { snap: &snap, mode: "stopped", autostart: Some(true), path: &PathState::Absent, starting: false, browser: false, updates: true });
        assert_eq!(labels(&m)[..3], ["tunlion isn't running", "-", "Start tunlion"]);
    }

    #[test]
    fn running_menu_follows_the_design() {
        let snap = Snapshot {
            status: Some(DaemonStatus { info: Some(tunlion_desktop_common::api_types::DaemonInfo {
                api_version: tunlion_desktop_common::API_VERSION, installed_version: None, pid: 7, sha: "s".into(),
                stale_binary: false, supervised: None, version: "0.9.5".into() }), ..up() }),
            requests: Some(RequestsReport {
                api_version: 1,
                asks: vec![
                    Ask { accept: None, ago: "1m ago".into(), capability: "shell".into(), id: 3, peer: "jane".into(), wants: None },
                    Ask { accept: None, ago: "2m ago".into(), capability: "mount".into(), id: 4, peer: "web".into(), wants: Some("never".into()) },
                ],
                devices: DeviceCounts { online: Some(1), total: 2 },
                ending_soon: vec![EndingSoon { cap: None, caps: vec![], ends: 100 + 2 * 86400, name: "dana".into() }],
                ok: true,
                verb: "requests".into(),
            }),
            devices: vec![Dev { name: "phone".into(), online: true, route: Some("lan".into()), last_seen: None }],
            me: Some("laptop".into()),
            now: 100,
        };
        let m = build(&Ctx { snap: &snap, mode: "app", autostart: Some(true), path: &PathState::Absent, starting: false, browser: false, updates: true });
        let l = labels(&m);
        assert_eq!(l[0], "tunlion on laptop · 1 of 2 online");
        assert!(l.contains(&"Waiting on you (2)".to_string()));
        assert!(l.contains(&"jane asks for shell".to_string()));
        assert!(l.contains(&"web asks for mount with no end".to_string()), "{l:?}");
        assert!(l.contains(&"Ending soon".to_string()));
        assert!(l.contains(&"Send a file…".to_string()));
        assert_eq!(l.last().unwrap(), "Quit tunlion");
        let attached = build(&Ctx { snap: &snap, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, browser: false, updates: true });
        assert_eq!(labels(&attached).last().unwrap(), "Quit app (tunlion keeps running)");
        assert!(!labels(&attached).contains(&"Add tunlion to the command line".to_string()));
    }

    #[test]
    fn an_outdated_daemon_gets_one_plain_line_and_never_a_fight_with_its_supervisor() {
        let mut s = up();
        s.info = Some(tunlion_desktop_common::api_types::DaemonInfo {
            api_version: 0, installed_version: None, pid: 7, sha: "s".into(), stale_binary: false,
            supervised: Some("systemd".into()), version: "0.9.3".into() });
        let snap = Snapshot { status: Some(s), ..Default::default() };
        let l = labels(&build(&Ctx { snap: &snap, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, browser: false, updates: true }));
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
        let snap = Snapshot { status: Some(s), ..Default::default() };
        let other = PathState::Other { path: "/Users/someone/.local/bin/tunlion".into(), from: Some("install.sh".into()) };
        for mode in ["app", "cli"] {
            let l = labels(&build(&Ctx { snap: &snap, mode, autostart: Some(true), path: &other, starting: false, browser: true, updates: true }));
            assert!(!l.iter().any(|x| x.contains("/Users/someone")), "{l:?}");
            for x in &l {
                assert!(x.chars().count() <= 56, "too wide for a menu: {x:?}");
            }
        }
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
        assert_eq!(ask_label("jane", "shell", Some("3d")), "jane asks for shell for 3 days");
    }

    /// #881: an end within 15 minutes gets its own line with Extend, which
    /// runs `grant --for` an hour past that end; a later one does not.
    #[test]
    fn an_end_in_ten_minutes_gets_a_heads_up_with_extend() {
        let now = 1_800_000_000;
        let soon = EndingSoon { cap: Some("shell".into()), caps: vec!["shell".into()], ends: now + 600, name: "dovm".into() };
        let later = EndingSoon { cap: Some("mount".into()), caps: vec![], ends: now + 3 * 3600, name: "pop-os".into() };
        let snap = Snapshot {
            status: Some(up()),
            requests: Some(RequestsReport {
                api_version: 1,
                asks: vec![],
                devices: DeviceCounts { online: Some(1), total: 2 },
                ending_soon: vec![soon.clone(), later],
                ok: true,
                verb: "requests".into(),
            }),
            now,
            ..Default::default()
        };
        let m = build(&Ctx { snap: &snap, mode: "app", autostart: None, path: &PathState::Ours, starting: false, browser: false, updates: false });
        let l = labels(&m);
        assert!(l.contains(&"dovm's shell ends in 10 min · Extend 1 hour".to_string()), "{l:?}");
        assert!(!l.iter().any(|x| x.starts_with("pop-os's")), "{l:?}");
        assert_eq!(
            heads_up_item(now, &soon),
            Item::Action {
                label: "dovm's shell ends in 10 min · Extend 1 hour".into(),
                cmd: Cmd::Extend { device: "dovm".into(), capability: "shell".into(), window: "70m".into() }
            }
        );
        let all = EndingSoon { cap: None, ..soon };
        let bad = crate::notice::extend_result("dovm", "shell", false);
        assert!(bad.title.contains("Could not extend dovm's shell") && bad.body.contains("Nothing changed"));
        assert!(crate::notice::extend_result("dovm", "shell", true).title.contains("extended by 1 hour"));
        assert!(matches!(heads_up_item(now, &all), Item::Action { cmd: Cmd::Open(_), .. }));
    }

    /// A device never seen has lastSeen null (or 0 from an older CLI): it
    /// reads "offline", never "seen 20423d ago".
    #[test]
    fn never_seen_is_offline_not_1970() {
        assert_eq!(seen(1_800_000_000, Some(0)), "offline");
        assert_eq!(seen(1_800_000_000, None), "offline");
        assert_eq!(seen(1_800_000_000, Some(1_800_000_000 - 120)), "seen 2m ago");
    }

    #[test]
    fn a_long_or_odd_window_gets_no_one_click_accept_and_is_said_in_words() {
        // What the dashboard would refuse, or longer than 30 days.
        for w in ["31535999s", "90s", "31d", "5w", "100000m", "0h", "01h", "1y", "h"] {
            assert_eq!(accept_window(Some(w)), None, "{w}");
        }
        assert_eq!(window_words("31535999s"), "about 365 days");
        assert_eq!(window_words("90s"), "about 2 minutes");
        assert_eq!(window_words("5400s"), "90 minutes");
        assert_eq!(window_words("junk"), "a length it named");
        assert_eq!(ask_label("jane", "shell", Some("31535999s")), "jane asks for shell for about 365 days");
        // The menu then offers the popover instead of an Accept.
        let snap = Snapshot {
            status: Some(up()),
            requests: Some(RequestsReport {
                api_version: 1,
                asks: vec![Ask { accept: None, ago: "now".into(), capability: "shell".into(), id: 5, peer: "jane".into(), wants: Some("31535999s".into()) }],
                devices: DeviceCounts { online: Some(1), total: 1 },
                ending_soon: vec![],
                ok: true,
                verb: "requests".into(),
            }),
            ..Default::default()
        };
        let m = build(&Ctx { snap: &snap, mode: "cli", autostart: None, path: &PathState::Ours, starting: false, browser: true, updates: true });
        let sub = m.iter().find_map(|i| match i { Item::Sub { label, items } if label.starts_with("jane asks") => Some(items.clone()), _ => None }).unwrap();
        assert!(!sub.iter().any(|i| matches!(i, Item::Action { cmd: Cmd::Accept { .. }, .. })), "{sub:?}");
        assert!(sub.iter().any(|i| matches!(i, Item::Action { cmd: Cmd::Open(View::Ask { id: 5, .. }), .. })));
    }
}
