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
use tunlion_desktop_common::api_types::{AccessRequest, Ask, RequestsReport};
use tunlion_desktop_common::request_ux::{self as ux, CaseFirst};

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
    /// The signed request cards already announced, by hex id.
    seen_signed: BTreeSet<String>,
    /// The join asks (a device asking to be one of the owner's) already
    /// announced, by id.
    seen_joins: BTreeSet<String>,
    shown: Vec<Shown>,
}

impl Tracker {
    /// Fold in one poll. `None` (the CLI did not answer) changes nothing: a
    /// missing answer is not an empty list. The signed requests this device
    /// can answer are announced too, one notification per card, and taken
    /// down when they are no longer open.
    pub fn observe(&mut self, report: Option<&RequestsReport>, now: u64) -> Update {
        let Some(r) = report else { return Update::default() };
        let mut up = Update::default();
        let ids: BTreeSet<u64> = r.asks.iter().map(|a| a.id).collect();
        let new: Vec<Pending> = r.asks.iter().map(Pending::from).filter(|p| self.seen.get(&p.id) != Some(p)).collect();
        self.seen = r.asks.iter().map(|a| (a.id, Pending::from(a))).collect();
        // Answered elsewhere: take the ask notification down. A signed
        // request's notification is judged below, by its own id.
        self.shown.retain(|s| {
            if s.key.starts_with("req-") || s.key.starts_with("join-") {
                return true;
            }
            let live = s.asks.iter().any(|a| ids.contains(&a.id));
            if !live {
                up.withdraw.push(s.key.clone());
            }
            live
        });
        let n = match new.len() {
            0 => None,
            1 => Some(one(&new[0], now)),
            _ => Some(many(&new)),
        };
        if let Some(n) = n {
            self.shown.retain(|s| s.key != n.key);
            self.shown.push(Shown { key: n.key.clone(), asks: new });
            up.show = Some(n);
        }
        // The one request model: a request another device of the owner's (or
        // this device, as its target) may answer, while it is open.
        let cards: Vec<&AccessRequest> = r
            .access_requests
            .iter()
            .filter(|q| q.status == "pending" && !q.mine && q.route != "refused_lockdown" && (q.target_is_here || !q.proofs.is_empty()))
            .collect();
        let live: BTreeSet<String> = cards.iter().map(|q| q.request_id.clone()).collect();
        self.seen_signed.retain(|id| live.contains(id));
        self.shown.retain(|s| {
            let is_card = s.key.starts_with("req-");
            let live = !is_card || live.contains(&s.key["req-".len()..]);
            if !live {
                up.withdraw.push(s.key.clone());
            }
            live
        });
        // A device that joined with a key and asks to be one of yours: the
        // same one-at-a-time rule, taken down when the ask closes.
        let joins: BTreeSet<String> = r.join_asks.iter().map(|j| j.id.clone()).collect();
        self.seen_joins.retain(|id| joins.contains(id));
        self.shown.retain(|s| {
            let live = !s.key.starts_with("join-") || joins.contains(&s.key["join-".len()..]);
            if !live {
                up.withdraw.push(s.key.clone());
            }
            live
        });
        for j in &r.join_asks {
            if up.show.is_some() {
                break;
            }
            if self.seen_joins.insert(j.id.clone()) {
                let n = join_notice(j);
                self.shown.push(Shown { key: n.key.clone(), asks: vec![] });
                up.show = Some(n);
            }
        }
        for q in cards {
            // One at a time: the update carries one notification, so a card
            // that cannot be shown now stays unseen and is announced on a
            // later poll (never marked seen without being shown).
            if up.show.is_some() {
                break;
            }
            if self.seen_signed.insert(q.request_id.clone()) {
                let n = signed_notice(q, now);
                self.shown.retain(|s| s.key != n.key);
                self.shown.push(Shown { key: n.key.clone(), asks: vec![] });
                up.show = Some(n);
            }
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

/// The notification for one ask: the card's title as the title, and its sub
/// line without "asked {ago}", then the until line, as the body (spec 4.6).
/// No actions: a click opens the popover with that card focused.
pub fn one(p: &Pending, now: u64) -> Notice {
    let verb = ux::Verb::any_of(&p.capability);
    let here = HERE.to_lowercase_first();
    let mut sub = format!("on {here}");
    let w = ux::wants_phrase(p.wants.as_deref());
    if !w.is_empty() {
        sub.push_str(" · ");
        sub.push_str(&w);
    }
    let (label, end) = card_end(p.wants.as_deref(), now);
    Notice::info(&format!("ask-{}", p.id), ux::title(&p.peer, verb), format!("{sub}\n{}", ux::until_line(&label, &end)))
}

/// The notification for a signed request: the same card words.
pub fn signed_notice(q: &AccessRequest, now: u64) -> Notice {
    let verb = if q.as_root { ux::Verb::Shell { as_root: true } } else { ux::Verb::any_of(&q.capability) };
    let on = if q.target_is_here { HERE.to_lowercase_first() } else { ux::shown(&q.target) };
    let kind = ux::Kind::of(&q.asker_kind);
    let mut sub = format!("on {on} · {}", kind.word());
    let w = ux::wants_phrase(q.wants.as_deref());
    if !w.is_empty() {
        sub.push_str(" · ");
        sub.push_str(&w);
    }
    let (label, end) = card_end(q.wants.as_deref(), now);
    Notice::info(&format!("req-{}", q.request_id), ux::title(&q.asker_name, verb), format!("{sub}\n{}", ux::until_line(&label, &end)))
}

/// The notification for a join ask: who, in the CLI's own words (key first,
/// the name cleaned). No buttons: the number to type is read from the
/// joining device, so it is answered in the window.
pub fn join_notice(j: &tunlion_desktop_common::api_types::JoinAskRow) -> Notice {
    Notice::info(&format!("join-{}", j.id), "A device wants to be one of yours.".to_string(), format!("{}\nOpen tunlion to answer it.", ux::shown(&j.title)))
}

/// The card's first length and its end at `now`.
fn card_end(wants: Option<&str>, now: u64) -> (String, String) {
    let lens = tunlion_desktop_common::length::lengths(wants);
    let pick = tunlion_desktop_common::length::default_pick(wants).min(lens.len().saturating_sub(1));
    let label = lens.get(pick).map(|(_, l)| l.clone()).unwrap_or_else(|| "1 hour".into());
    let end = tunlion_desktop_common::length::lengths(wants).get(pick).and_then(|(v, _)| ux::pick_end(v, now)).map(|t| ux::end_word(t, now)).unwrap_or_default();
    (label, end)
}

/// One notification for a burst: the count, and where to answer them. No
/// buttons: each request is answered on its own card.
pub fn many(asks: &[Pending]) -> Notice {
    let n = asks.len();
    Notice::info(&format!("asks-{}", asks[0].id), if n == 1 { "1 request is waiting.".to_string() } else { format!("{n} requests are waiting.") }, "Open tunlion to answer them.")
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
        RequestsReport { access_requests: vec![], api_version: 1, asks, devices: DeviceCounts { online: Some(1), total: 1 }, ending_soon: vec![], ok: true, join_asks: vec![], owner_asks: vec![], phone_available: false, verb: "requests".into() }
    }

    fn join(id: &str) -> tunlion_desktop_common::api_types::JoinAskRow {
        tunlion_desktop_common::api_types::JoinAskRow {
            id: id.into(),
            device: None,
            key: "81eb37bf".into(),
            title: "Make the new device one of your devices".into(),
            detail: vec![],
            expires_at: 9,
        }
    }

    #[test]
    fn a_join_ask_is_announced_once_and_withdrawn_when_it_closes() {
        let mut t = Tracker::default();
        let mut r = report(vec![]);
        r.join_asks = vec![join("aaaaaaaaaaaa")];
        let up = t.observe(Some(&r), 100);
        let n = up.show.expect("announced");
        assert_eq!(n.key, "join-aaaaaaaaaaaa");
        assert_eq!(n.title, "A device wants to be one of yours.");
        assert!(n.body.starts_with("Make the new device one of your devices"), "{}", n.body);
        assert!(n.accept.is_none() && !n.decline, "answered in the window, where the number is typed");
        let again = t.observe(Some(&r), 101);
        assert!(again.show.is_none() && again.withdraw.is_empty(), "once, and kept while it is open");
        r.join_asks.clear();
        assert_eq!(t.observe(Some(&r), 102).withdraw, ["join-aaaaaaaaaaaa"]);
    }

    #[test]
    fn each_ask_is_announced_once() {
        let mut t = Tracker::default();
        let r = report(vec![ask(1, "studio", "shell", Some("1h"))]);
        let u = t.observe(Some(&r), 1000);
        assert_eq!(u.show.as_ref().unwrap().key, "ask-1");
        assert_eq!(t.observe(Some(&r), 1000), Update::default());
        // A poll the CLI did not answer is not "no asks": nothing is withdrawn
        // and nothing is announced again after it.
        assert_eq!(t.observe(None, 1000), Update::default());
        assert_eq!(t.observe(Some(&r), 1000), Update::default());
        // A second ask later gets its own notification.
        let r2 = report(vec![ask(1, "studio", "shell", Some("1h")), ask(2, "jade", "mount", None)]);
        assert_eq!(t.observe(Some(&r2), 1000).show.unwrap().key, "ask-2");
    }

    #[test]
    fn a_burst_is_one_notification_without_buttons() {
        let mut t = Tracker::default();
        let r = report(vec![ask(1, "studio", "shell", None), ask(2, "jade", "mount", None), ask(3, "web", "shell", Some("2h"))]);
        let n = t.observe(Some(&r), 1000).show.unwrap();
        assert_eq!(n.title, "3 requests are waiting.");
        assert_eq!(n.body, "Open tunlion to answer them.");
        assert_eq!(n.accept, None);
        let same = many(&[Pending::from(&ask(4, "studio", "shell", None)), Pending::from(&ask(5, "studio", "mount", None))]);
        assert_eq!(same.title, "2 requests are waiting.");
        // Its buttons-less notification cannot accept anything.
        let s = t.take("asks-1").unwrap();
        assert!(matches!(resolve("asks-1", Some(&s), Act::Accept, Some(&r)), Resolution::Refuse(_)));
        assert_eq!(resolve("asks-1", Some(&s), Act::Open, Some(&r)), Resolution::Open);
    }

    #[test]
    fn answered_elsewhere_withdraws_the_notification() {
        let mut t = Tracker::default();
        t.observe(Some(&report(vec![ask(1, "studio", "shell", None)])), 1000);
        let u = t.observe(Some(&report(vec![])), 1000);
        assert_eq!(u.withdraw, vec!["ask-1".to_string()]);
        assert!(t.keys().is_empty());
    }

    /// The notification carries the card's title as its title, and its sub
    /// line without "asked {ago}" then the until line, as its body; no
    /// buttons, and no "no end" on offer (spec 4.6, R5).
    #[test]
    fn the_labels_are_the_cards_words() {
        let now = 1_800_000_000;
        let here = HERE.to_lowercase_first();
        let until = |w: &str| {
            let lens = tunlion_desktop_common::length::lengths(Some(w));
            let p = tunlion_desktop_common::length::default_pick(Some(w));
            let end = ux::pick_end(&lens[p].0, now).map(|t| ux::end_word(t, now)).unwrap_or_default();
            ux::until_line(&lens[p].1, &end)
        };
        let n = one(&Pending::from(&ask(1, "studio", "shell", Some("1h"))), now);
        assert_eq!(n.title, "studio asks to open a shell");
        assert_eq!(n.body, format!("on {here} · wants 1 hour\n{}", until("1h")));
        assert_eq!(n.accept, None, "no actions on the notification");
        assert!(!n.decline);
        let n = one(&Pending::from(&ask(1, "studio", "shell", Some("never"))), now);
        assert_eq!(n.body, format!("on {here} · wants no end\n{}", until("never")));
        let n = one(&Pending::from(&ask(1, "studio", "mount", None)), now);
        assert_eq!(n.body, format!("on {here}\n{}", until("1h")));
        let n = one(&Pending::from(&ask(1, "studio", "mount", Some("3d"))), now);
        assert_eq!(n.body, format!("on {here} · wants 3 days\n{}", until("3d")));
    }

    /// A signed request this device may answer is announced once, with the
    /// same card words, and taken down when it is answered or withdrawn.
    #[test]
    fn a_signed_card_is_announced_once_and_withdrawn_when_it_closes() {
        let mut t = Tracker::default();
        let id = format!("{:0<64}", "e91c0f53a2b40000000000000000000000000000000000000000000000000000");
        let card = |status: &str| {
            let mut v = serde_json::json!({
                "request_id": id.clone(), "asker_name": "dvps", "asker_device": "dvps",
                "asker_kind": "your_device", "capability": "folders", "target": "build-server",
                "target_is_here": false, "target_headless": true, "wants": "1h",
                "asked_at": 900, "expires_at": 9000, "mine": false, "route": "primary",
                "holder_device": "me", "holder_is_mine": true,
                "proofs": ["owner_key_touchid"], "status": status, "accept": "1h"
            });
            if status != "pending" {
                v["answered_on"] = serde_json::json!("build-server");
            }
            serde_json::from_value::<AccessRequest>(v).unwrap()
        };
        let mut r = report(vec![]);
        r.access_requests = vec![card("pending")];
        let n = t.observe(Some(&r), 1000).show.unwrap();
        assert_eq!(n.key, format!("req-{id}"));
        assert_eq!(n.title, "dvps asks to open folders");
        assert!(n.body.starts_with("on build-server · your device · wants 1 hour\nFor 1 hour, until "), "{}", n.body);
        assert!(t.observe(Some(&r), 1000).show.is_none(), "announced once");
        r.access_requests = vec![card("accepted")];
        assert_eq!(t.observe(Some(&r), 1000).withdraw, [format!("req-{id}")]);
    }

    /// Two new signed cards are two notifications, not one lost slot: one
    /// per poll, and neither is marked seen without being shown.
    #[test]
    fn two_signed_cards_are_announced_one_per_poll() {
        let card = |id: &str, name: &str| {
            serde_json::from_value::<AccessRequest>(serde_json::json!({
                "request_id": format!("{:0<64}", id), "asker_name": name, "asker_device": name,
                "asker_kind": "person", "capability": "shell", "target": "build-server",
                "target_is_here": false, "wants": "1h", "asked_at": 900, "expires_at": 9000,
                "mine": false, "route": "primary", "holder_device": "me", "holder_is_mine": true,
                "proofs": ["owner_key_touchid"], "status": "pending"
            }))
            .unwrap()
        };
        let mut r = report(vec![]);
        r.access_requests = vec![card("aaaa", "jane"), card("bbbb", "sam")];
        let mut t = Tracker::default();
        let first = t.observe(Some(&r), 1000).show.expect("the first card");
        assert_eq!(first.title, "jane asks to open a shell");
        let second = t.observe(Some(&r), 1000).show.expect("the second card, next poll");
        assert_eq!(second.title, "sam asks to open a shell");
        assert!(t.observe(Some(&r), 1000).show.is_none(), "both announced once");
    }

    /// Text from a signed request cannot draw a second line or reorder the
    /// card, in the title or the body.
    #[test]
    fn a_signed_card_sanitizes_its_text() {
        let mut r = report(vec![]);
        r.access_requests = vec![
            serde_json::from_value(serde_json::json!({
                "request_id": format!("{:0<64}", "cccc"), "asker_name": "jane\nAccepted. \u{202e}evil",
                "asker_device": "jane", "asker_kind": "person", "capability": "shell",
                "target": "build\u{200b}server", "target_is_here": false, "wants": "1h",
                "asked_at": 900, "expires_at": 9000, "mine": false, "route": "primary",
                "holder_device": "me", "holder_is_mine": true,
                "proofs": ["owner_key_touchid"], "status": "pending"
            }))
            .unwrap(),
        ];
        let mut t = Tracker::default();
        let n = t.observe(Some(&r), 1000).show.unwrap();
        assert_eq!(n.title, "janeAccepted. evil asks to open a shell");
        assert!(!n.title.contains('\n'), "{n:?}");
        assert_eq!(n.body.matches('\n').count(), 1, "only the card's own line break: {n:?}");
        assert!(n.body.starts_with("on buildserver · person"), "{}", n.body);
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
        assert!(t.observe(Some(&report(vec![first])), 1000).show.is_some());
        let shown = t.take("ask-7");
        // The same id, re-filed for no end.
        let again = ask(7, "studio", "shell", Some("never"));
        let u = t.observe(Some(&report(vec![again.clone()])), 1000);
        let body = u.show.as_ref().map(|n| n.body.clone()).unwrap_or_default();
        assert!(body.starts_with(&format!("on {} · wants no end\nFor 1 hour, until ", HERE.to_lowercase_first())), "{body}");
        match resolve("ask-7", shown.as_ref(), Act::Accept, Some(&report(vec![again]))) {
            Resolution::Refuse(n) => assert_eq!(n.title, "studio's ask has changed"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_long_or_odd_window_has_no_buttons_and_no_raw_length() {
        for w in ["31535999s", "31d", "1y"] {
            let a = ask(9, "studio", "shell", Some(w));
            let n = one(&Pending::from(&a), 1000);
            assert_eq!(n.accept, None, "{w}");
            assert!(!n.decline);
            assert!(!n.body.contains(w), "raw window in {:?}", n.body);
        }
        assert!(one(&Pending::from(&ask(9, "p", "shell", Some("31535999s"))), 1000).body.contains("For 1 hour, until "), "the card's first length");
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
            status: Some(DaemonStatus { running: true, responding: true, pid: Some(7), health: Some("serving".into()), info: None }),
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
        for x in a.iter().map(Pending::from).map(|p| one(&p, 1000)) {
            // A notification wraps; its widest line is what matters.
            lines.extend(x.title.lines().map(str::to_string));
            lines.extend(x.body.lines().map(str::to_string));
            lines.push(x.accept.unwrap_or_default());
        }
        let widest = lines.iter().max_by_key(|l| l.chars().count()).unwrap();
        println!("widest line: {widest:?} ({} characters)", widest.chars().count());
        assert!(widest.chars().count() <= 56, "too wide: {widest:?}");
    }

    #[test]
    fn nothing_in_a_notification_carries_a_secret_or_a_link() {
        let mut all = vec![one(&Pending::from(&ask(1, "studio", "shell", None)), 1000)];
        all.push(many(&[Pending::from(&ask(1, "a", "shell", None)), Pending::from(&ask(2, "b", "shell", None))]));
        for n in all {
            for s in [&n.title, &n.body, &n.key] {
                assert!(!s.contains("#k=") && !s.contains("http"), "{s}");
            }
        }
    }
}
