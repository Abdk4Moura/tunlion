//! Notifications for access asks, as data: which asks to announce, what the
//! notification says, and what a pressed button may do. The platform code in
//! notifier.rs only draws these and reports presses. Pure, so it is tested
//! here.
//!
//! The rules:
//! - every new ask is announced once (by id), with or without a tray icon;
//! - several new asks at once give one notification;
//! - a button grants exactly what the menu's Accept grants (`accept_window`),
//!   and only for an ask that is still pending, unchanged, when it is pressed.

use crate::model::{Cmd, accept_window, window_words};
pub use crate::model::window_secs;
use std::collections::{BTreeMap, BTreeSet};
use tunlion_desktop_common::api_types::{Ask, RequestsReport};

/// Where the asks are answered, in words.
pub const HERE: &str = if cfg!(target_os = "macos") {
    "this Mac"
} else if cfg!(windows) {
    "this PC"
} else {
    "this computer"
};

/// One ask as it was when it was announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub id: u64,
    pub peer: String,
    pub capability: String,
    pub wants: Option<String>,
}

impl From<&Ask> for Pending {
    fn from(a: &Ask) -> Self {
        Pending { id: a.id, peer: a.peer.clone(), capability: a.capability.clone(), wants: a.wants.clone() }
    }
}

/// A notification to show (or to show in place of the one with this key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub key: String,
    pub title: String,
    pub body: String,
    /// The Accept button's label: only for a single ask whose window one
    /// click may grant (`accept_window`).
    pub accept: Option<String>,
    /// A Decline button: every single ask has one.
    pub decline: bool,
}

impl Notice {
    fn info(key: &str, title: String, body: impl Into<String>) -> Notice {
        Notice { key: key.to_string(), title, body: body.into(), accept: None, decline: false }
    }
}

/// What the heads-up's Extend did, said in a notification (it used to
/// reach only the log): it moved the end, or it changed nothing. Pure.
pub fn extend_result(device: &str, cap: &str, r: &tunlion_desktop_common::grants::Outcome) -> Notice {
    use tunlion_desktop_common::grants::{Outcome, QUEUED_LINE};
    let key = format!("extend-{device}-{cap}");
    match r {
        Outcome::Signed => Notice::info(&key, format!("{device}'s {cap} extended by 1 hour"), "It now ends an hour later"),
        Outcome::Queued => Notice::info(&key, format!("Extending {device}'s {cap} waits for you"), QUEUED_LINE),
        Outcome::Refused(why) => Notice::info(&key, format!("Could not extend {device}'s {cap}"), why.clone()),
    }
}

/// What the person did with a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Accept,
    Decline,
    /// Clicked the body.
    Open,
    /// Dismissed, or it went away.
    Closed,
}

/// A notification on screen and the asks behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub key: String,
    pub asks: Vec<Pending>,
}

/// What the notifier should do after a poll.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Update {
    pub show: Option<Notice>,
    /// Keys whose asks were all answered elsewhere (menu, window, CLI).
    pub withdraw: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Tracker {
    /// The asks already announced, by id, as they were announced. Pruned
    /// to the asks still pending. An ask re-filed under the same id with
    /// another peer, capability or window is announced again.
    seen: BTreeMap<u64, Pending>,
    shown: Vec<Shown>,
}

impl Tracker {
    /// Fold in one poll. `None` (the CLI did not answer) changes nothing: a
    /// missing answer is not an empty list.
    pub fn observe(&mut self, report: Option<&RequestsReport>) -> Update {
        let Some(r) = report else { return Update::default() };
        let mut up = Update::default();
        let ids: BTreeSet<u64> = r.asks.iter().map(|a| a.id).collect();
        let new: Vec<Pending> = r.asks.iter().map(Pending::from).filter(|p| self.seen.get(&p.id) != Some(p)).collect();
        self.seen = r.asks.iter().map(|a| (a.id, Pending::from(a))).collect();
        // Answered elsewhere: take the notification down.
        self.shown.retain(|s| {
            let live = s.asks.iter().any(|a| ids.contains(&a.id));
            if !live {
                up.withdraw.push(s.key.clone());
            }
            live
        });
        let n = match new.len() {
            0 => None,
            1 => Some(one(&new[0])),
            _ => Some(many(&new)),
        };
        if let Some(n) = n {
            self.shown.retain(|s| s.key != n.key);
            self.shown.push(Shown { key: n.key.clone(), asks: new });
            up.show = Some(n);
        }
        up
    }

    /// Stop tracking a notification (pressed, dismissed or replaced) and
    /// return what it stood for.
    pub fn take(&mut self, key: &str) -> Option<Shown> {
        let i = self.shown.iter().position(|s| s.key == key)?;
        Some(self.shown.remove(i))
    }

    /// The first ask behind a notification still on screen.
    pub fn first_ask(&self, key: &str) -> Option<u64> {
        self.shown.iter().find(|s| s.key == key).and_then(|s| s.asks.first()).map(|a| a.id)
    }

    pub fn keys(&self) -> Vec<String> {
        self.shown.iter().map(|s| s.key.clone()).collect()
    }
}

/// The notification for one ask: who, what, how long, Decline, and Accept
/// when one click may grant what was asked.
pub fn one(p: &Pending) -> Notice {
    let window = accept_window(p.wants.as_deref());
    let body = match p.wants.as_deref() {
        Some("never") => format!("With no end on {HERE}"),
        Some(w) if !w.is_empty() => format!("For {} on {HERE}", window_words(w)),
        _ => format!("On {HERE}"),
    };
    // The button says how long whenever that is not what was asked: an ask
    // for no end, or one that named no time, is granted 1 hour.
    let accept = window.map(|w| if p.wants.as_deref() == Some(w.as_str()) { "Accept".to_string() } else { format!("Accept for {}", window_words(&w)) });
    Notice { key: format!("ask-{}", p.id), title: format!("{} asks for {}", p.peer, p.capability), body, accept, decline: true }
}

/// One notification for a burst. No buttons: each ask is answered on its own.
pub fn many(asks: &[Pending]) -> Notice {
    let mut peers: Vec<&str> = Vec::new();
    for a in asks {
        if !peers.contains(&a.peer.as_str()) {
            peers.push(&a.peer);
        }
    }
    let title = if peers.len() == 1 {
        let caps: Vec<&str> = asks.iter().map(|a| a.capability.as_str()).collect();
        format!("{} asks for {}", peers[0], and_list(&caps))
    } else {
        format!("{} devices ask for access", peers.len())
    };
    let body = if peers.len() == 1 { format!("On {HERE}") } else { and_list(&peers) };
    Notice { key: format!("asks-{}", asks[0].id), title, body, accept: None, decline: false }
}

/// `a`, `a and b`, `a, b and c`, `a, b, c and 2 more`.
fn and_list(xs: &[&str]) -> String {
    match xs {
        [] => String::new(),
        [a] => a.to_string(),
        _ if xs.len() > 4 => format!("{} and {} more", xs[..3].join(", "), xs.len() - 3),
        _ => format!("{} and {}", xs[..xs.len() - 1].join(", "), xs[xs.len() - 1]),
    }
}

/// What a press comes to, once the asks have been read again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Run this menu command (Accept or Decline) for this ask.
    Answer(Cmd, Pending),
    /// Open the asks.
    Open,
    /// Do nothing, and show this instead.
    Refuse(Notice),
    Nothing,
}

/// Decide a press. `shown` is what the notification stood for (None when
/// this process did not show it); `fresh` is `requests --json`, read again
/// at the press. Accept and Decline act only on one ask that is still
/// pending exactly as it was shown; anything else changes nothing.
pub fn resolve(key: &str, shown: Option<&Shown>, act: Act, fresh: Option<&RequestsReport>) -> Resolution {
    match act {
        Act::Closed => return Resolution::Nothing,
        Act::Open => return Resolution::Open,
        Act::Accept | Act::Decline => {}
    }
    let Some(p) = shown.and_then(|s| match s.asks.as_slice() {
        [p] => Some(p),
        _ => None,
    }) else {
        return Resolution::Refuse(Notice::info(key, "Couldn't check that ask".into(), "Nothing was changed"));
    };
    let Some(r) = fresh else {
        return Resolution::Refuse(Notice::info(key, "Couldn't check that ask".into(), "Nothing was changed"));
    };
    match r.asks.iter().find(|a| a.id == p.id) {
        Some(a) if Pending::from(a) == *p => {}
        Some(_) => return Resolution::Refuse(Notice::info(key, format!("{}'s ask has changed", p.peer), "Nothing was changed")),
        None => return Resolution::Refuse(Notice::info(key, format!("{}'s ask is no longer waiting", p.peer), "Nothing was changed")),
    }
    let cmd = match act {
        Act::Accept => match accept_window(p.wants.as_deref()) {
            Some(window) => Cmd::Accept { id: p.id, capability: p.capability.clone(), window },
            None => return Resolution::Refuse(Notice::info(key, "Choose how long in tunlion".into(), "Nothing was changed")),
        },
        _ => Cmd::Decline(p.id),
    };
    Resolution::Answer(cmd, p.clone())
}

/// The line after a press. `clock` is the local time the grant ends
/// (`15:30`), when known; it is used for grants shorter than a day.
pub fn answered(key: &str, cmd: &Cmd, p: &Pending, ok: bool, clock: Option<&str>) -> Notice {
    let accept = matches!(cmd, Cmd::Accept { .. });
    if !ok {
        let verb = if accept { "accept" } else { "decline" };
        return Notice::info(key, format!("Couldn't {verb} {}'s ask", p.peer), "Open tunlion to try again");
    }
    match cmd {
        Cmd::Accept { window, .. } => {
            let until = match (window_secs(window), clock) {
                (Some(s), Some(c)) if s < 86400 => format!("until {c}"),
                _ => format!("for {}", window_words(window)),
            };
            Notice::info(key, format!("{} has {} {until}", p.peer, p.capability), "")
        }
        _ => Notice::info(key, format!("Declined {}'s ask for {}", p.peer, p.capability), ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_desktop_common::api_types::DeviceCounts;

    fn ask(id: u64, peer: &str, cap: &str, wants: Option<&str>) -> Ask {
        Ask { accept: None, ago: "1m ago".into(), capability: cap.into(), id, peer: peer.into(), wants: wants.map(str::to_string) }
    }

    fn report(asks: Vec<Ask>) -> RequestsReport {
        RequestsReport { access_requests: vec![], api_version: 1, asks, devices: DeviceCounts { online: Some(1), total: 1 }, ending_soon: vec![], ok: true, owner_asks: vec![], phone_available: false, verb: "requests".into() }
    }

    #[test]
    fn each_ask_is_announced_once() {
        let mut t = Tracker::default();
        let r = report(vec![ask(1, "studio", "shell", Some("1h"))]);
        let u = t.observe(Some(&r));
        assert_eq!(u.show.as_ref().unwrap().key, "ask-1");
        assert_eq!(t.observe(Some(&r)), Update::default());
        // A poll the CLI did not answer is not "no asks": nothing is withdrawn
        // and nothing is announced again after it.
        assert_eq!(t.observe(None), Update::default());
        assert_eq!(t.observe(Some(&r)), Update::default());
        // A second ask later gets its own notification.
        let r2 = report(vec![ask(1, "studio", "shell", Some("1h")), ask(2, "jade", "mount", None)]);
        assert_eq!(t.observe(Some(&r2)).show.unwrap().key, "ask-2");
    }

    #[test]
    fn a_burst_is_one_notification_without_buttons() {
        let mut t = Tracker::default();
        let r = report(vec![ask(1, "studio", "shell", None), ask(2, "jade", "mount", None), ask(3, "web", "shell", Some("2h"))]);
        let n = t.observe(Some(&r)).show.unwrap();
        assert_eq!(n.title, "3 devices ask for access");
        assert_eq!(n.body, "studio, jade and web");
        assert_eq!(n.accept, None);
        let same = many(&[Pending::from(&ask(4, "studio", "shell", None)), Pending::from(&ask(5, "studio", "mount", None))]);
        assert_eq!(same.title, "studio asks for shell and mount");
        // Its buttons-less notification cannot accept anything.
        let s = t.take("asks-1").unwrap();
        assert!(matches!(resolve("asks-1", Some(&s), Act::Accept, Some(&r)), Resolution::Refuse(_)));
        assert_eq!(resolve("asks-1", Some(&s), Act::Open, Some(&r)), Resolution::Open);
    }

    #[test]
    fn answered_elsewhere_withdraws_the_notification() {
        let mut t = Tracker::default();
        t.observe(Some(&report(vec![ask(1, "studio", "shell", None)])));
        let u = t.observe(Some(&report(vec![])));
        assert_eq!(u.withdraw, vec!["ask-1".to_string()]);
        assert!(t.keys().is_empty());
    }

    #[test]
    fn the_labels_say_who_what_and_how_long() {
        let n = one(&Pending::from(&ask(1, "studio", "shell", Some("1h"))));
        assert_eq!(n.title, "studio asks for shell");
        assert_eq!(n.body, format!("For 1 hour on {HERE}"));
        assert_eq!(n.accept.as_deref(), Some("Accept"));
        let n = one(&Pending::from(&ask(1, "studio", "shell", Some("never"))));
        assert_eq!(n.body, format!("With no end on {HERE}"));
        assert_eq!(n.accept.as_deref(), Some("Accept for 1 hour"));
        let n = one(&Pending::from(&ask(1, "studio", "mount", None)));
        assert_eq!(n.body, format!("On {HERE}"));
        assert_eq!(n.accept.as_deref(), Some("Accept for 1 hour"));
        let n = one(&Pending::from(&ask(1, "studio", "mount", Some("3d"))));
        assert_eq!((n.body.as_str(), n.accept.as_deref()), (format!("For 3 days on {HERE}").as_str(), Some("Accept")));
    }

    #[test]
    fn accept_grants_what_the_menu_grants_and_never_no_end() {
        for (wants, window) in [(Some("never"), "1h"), (None, "1h"), (Some("3d"), "3d"), (Some("30m"), "30m")] {
            let a = ask(7, "studio", "shell", wants);
            let s = Shown { key: "ask-7".into(), asks: vec![Pending::from(&a)] };
            let r = report(vec![a.clone()]);
            match resolve("ask-7", Some(&s), Act::Accept, Some(&r)) {
                Resolution::Answer(Cmd::Accept { id, capability, window: w }, _) => {
                    assert_eq!((id, capability.as_str(), w.as_str()), (7, "shell", window));
                    assert_eq!(Some(w), accept_window(wants), "the menu's window");
                }
                other => panic!("{other:?}"),
            }
            assert!(matches!(resolve("ask-7", Some(&s), Act::Decline, Some(&r)), Resolution::Answer(Cmd::Decline(7), _)));
        }
    }

    #[test]
    fn a_stale_ask_is_never_acted_on() {
        let a = ask(7, "studio", "shell", Some("1h"));
        let s = Shown { key: "ask-7".into(), asks: vec![Pending::from(&a)] };
        let refused = |r: Resolution| matches!(r, Resolution::Refuse(_));
        // Gone (answered elsewhere, expired).
        assert!(refused(resolve("ask-7", Some(&s), Act::Accept, Some(&report(vec![])))));
        assert!(refused(resolve("ask-7", Some(&s), Act::Decline, Some(&report(vec![])))));
        // Changed under the same id: a longer window, another capability, another peer.
        for b in [ask(7, "studio", "shell", Some("never")), ask(7, "studio", "mount", Some("1h")), ask(7, "jade", "shell", Some("1h"))] {
            assert!(refused(resolve("ask-7", Some(&s), Act::Accept, Some(&report(vec![b])))));
        }
        // The CLI did not answer: nothing is done blind.
        assert!(refused(resolve("ask-7", Some(&s), Act::Accept, None)));
        // A notification this process did not show (an older run's).
        assert!(refused(resolve("ask-7", None, Act::Accept, Some(&report(vec![a.clone()])))));
        if let Resolution::Refuse(n) = resolve("ask-7", Some(&s), Act::Accept, Some(&report(vec![]))) {
            assert_eq!(n.title, "studio's ask is no longer waiting");
            assert_eq!(n.accept, None);
        }
        assert_eq!(resolve("ask-7", None, Act::Closed, None), Resolution::Nothing);
    }

    #[test]
    fn a_refiled_ask_is_announced_again_and_a_press_on_the_old_one_says_changed() {
        let mut t = Tracker::default();
        let first = ask(7, "studio", "shell", Some("1h"));
        assert!(t.observe(Some(&report(vec![first]))).show.is_some());
        let shown = t.take("ask-7");
        // The same id, re-filed for no end.
        let again = ask(7, "studio", "shell", Some("never"));
        let u = t.observe(Some(&report(vec![again.clone()])));
        assert_eq!(u.show.as_ref().map(|n| n.body.clone()), Some(format!("With no end on {HERE}")));
        match resolve("ask-7", shown.as_ref(), Act::Accept, Some(&report(vec![again]))) {
            Resolution::Refuse(n) => assert_eq!(n.title, "studio's ask has changed"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_long_or_odd_window_has_decline_but_no_accept_button() {
        for w in ["31535999s", "31d", "1y"] {
            let a = ask(9, "studio", "shell", Some(w));
            let n = one(&Pending::from(&a));
            assert_eq!(n.accept, None, "{w}");
            assert!(n.decline);
            assert!(!n.body.contains(w), "raw window in {:?}", n.body);
            let s = Shown { key: "ask-9".into(), asks: vec![Pending::from(&a)] };
            assert!(matches!(resolve("ask-9", Some(&s), Act::Accept, Some(&report(vec![a.clone()]))), Resolution::Refuse(_)));
            assert!(matches!(resolve("ask-9", Some(&s), Act::Decline, Some(&report(vec![a]))), Resolution::Answer(Cmd::Decline(9), _)));
        }
        assert_eq!(one(&Pending::from(&ask(9, "p", "shell", Some("31535999s")))).body, format!("For about 365 days on {HERE}"));
    }

    #[test]
    fn the_confirmation_is_one_short_line() {
        let p = Pending::from(&ask(7, "studio", "shell", Some("1h")));
        let acc = Cmd::Accept { id: 7, capability: "shell".into(), window: "1h".into() };
        assert_eq!(answered("ask-7", &acc, &p, true, Some("15:30")).title, "studio has shell until 15:30");
        assert_eq!(answered("ask-7", &acc, &p, true, None).title, "studio has shell for 1 hour");
        let long = Cmd::Accept { id: 7, capability: "shell".into(), window: "3d".into() };
        assert_eq!(answered("ask-7", &long, &p, true, Some("15:30")).title, "studio has shell for 3 days");
        assert_eq!(answered("ask-7", &Cmd::Decline(7), &p, true, None).title, "Declined studio's ask for shell");
        assert_eq!(answered("ask-7", &acc, &p, false, None).title, "Couldn't accept studio's ask");
        assert_eq!(window_secs("30m"), Some(1800));
        assert_eq!(window_secs("never"), None);
    }

    #[test]
    fn asks_keep_the_menu_and_the_notifications_narrow() {
        use crate::model::{Ctx, Item, PathState, Snapshot, build};
        use tunlion_desktop_common::DaemonStatus;
        // The longest ask the menu and a notification show for a usual
        // device name (12 characters) and the longest capability.
        let a = vec![ask(1, "macbook-pro2", "transfer", Some("never")), ask(2, "macbook-pro2", "transfer", Some("30m"))];
        let snap = Snapshot {
            status: Some(DaemonStatus { running: true, responding: true, pid: Some(7), info: None }),
            requests: Some(report(a.clone())),
            ..Default::default()
        };
        fn walk(items: &[Item], out: &mut Vec<String>) {
            for i in items {
                match i {
                    Item::Label(l) | Item::Action { label: l, .. } | Item::Check { label: l, .. } => out.push(l.clone()),
                    Item::Sub { label, items } => {
                        out.push(label.clone());
                        walk(items, out);
                    }
                    Item::Sep => {}
                }
            }
        }
        let mut lines = Vec::new();
        walk(&build(&Ctx { snap: &snap, mode: "cli", autostart: Some(true), path: &PathState::Absent, starting: false, updates: true, notifications_off: false }), &mut lines);
        for x in a.iter().map(Pending::from).map(|p| one(&p)) {
            lines.extend([x.title, x.body, x.accept.unwrap_or_default()]);
        }
        let widest = lines.iter().max_by_key(|l| l.chars().count()).unwrap();
        println!("widest line: {widest:?} ({} characters)", widest.chars().count());
        assert!(widest.chars().count() <= 56, "too wide: {widest:?}");
    }

    #[test]
    fn nothing_in_a_notification_carries_a_secret_or_a_link() {
        let mut all = vec![one(&Pending::from(&ask(1, "studio", "shell", None)))];
        all.push(many(&[Pending::from(&ask(1, "a", "shell", None)), Pending::from(&ask(2, "b", "shell", None))]));
        for n in all {
            for s in [&n.title, &n.body, &n.key] {
                assert!(!s.contains("#k=") && !s.contains("http"), "{s}");
            }
        }
    }
}
