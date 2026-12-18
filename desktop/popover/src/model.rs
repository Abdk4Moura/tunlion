//! The popover's rules as data, pure, so they are tested here. They are the
//! tray menu's too:
//! - Accept grants the length picked. The pick starts at the shared rule's
//!   length (`length::accept_window`, the same function the menu and the
//!   notifications call): what the device asked for when that is a plain
//!   length of at most 30 days, else 1 hour. The lengths are exactly
//!   length.rs's: no end is never offered (R5).
//! - When the rule has no one-click length (an ask past 30 days), the pick
//!   starts at 1 hour and the asked length is offered as its own choice,
//!   marked "(asked)".
//! - The lengths: that default or asked length first when it is not one of
//!   the usual four, then 1 hour, Today, 7 days, 30 days.
//! - A press is handed to the tray (common::answer), which reads the asks
//!   again and acts only on the same ask, still pending.
//! - The rows stay where they are while the popover is open: an answered
//!   ask stays in its place, marked done, and new asks join at the end. So
//!   a press, a pointer or the keyboard focus never lands on another ask
//!   when the list refreshes.

use tunlion_desktop_common::api_types::{Ask, RequestsReport};
use tunlion_desktop_common::request_ux as ux;
// The lengths the select offers live in common::length, so the tray, which
// runs the answer, refuses any length the popover would not offer.
pub use tunlion_desktop_common::length::{default_pick, dur_words, lengths};
#[cfg(test)]
use tunlion_desktop_common::length::accept_window;
use tunlion_desktop_common::length::valid_duration;

/// One row of the popover: an ask, and what became of it while the popover
/// was open (None: still waiting).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowState {
    pub ask: Ask,
    pub done: Option<String>,
}

/// One signed request as a row (the one request model): its key on the
/// card (negative, so it never meets a consent-store id), and what became
/// of it while the surface was open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRow {
    pub req: crate::window_model::Signed,
    pub key: i32,
    pub done: Option<String>,
    pub done_at: Option<u64>,
}

pub const DONE_ELSEWHERE: &str = "No longer waiting";

/// Fold a fresh read of the signed requests into the rows, keeping each in
/// its place: an answered one is marked, not removed; a new one joins at
/// the end. True when a row a press could land on changed. Pure.
pub fn merge_signed(rows: &mut Vec<SignedRow>, fresh: &[crate::window_model::Signed], next_key: &mut i32, step: i32, now: u64) -> bool {
    let mut changed = false;
    for r in rows.iter_mut().filter(|r| r.done.is_none()) {
        match fresh.iter().find(|f| f.request_id == r.req.request_id) {
            Some(f) => {
                changed |= (&f.asker_name, &f.verb, &f.wants, f.status.as_str()) != (&r.req.asker_name, &r.req.verb, &r.req.wants, r.req.status.as_str());
                r.req = f.clone();
            }
            None => {
                r.done = Some(DONE_ELSEWHERE.into());
                r.done_at = Some(now);
                changed = true;
            }
        }
    }
    for f in fresh {
        if !rows.iter().any(|r| r.req.request_id == f.request_id) {
            rows.push(SignedRow { req: f.clone(), key: *next_key, done: None, done_at: None });
            *next_key += step;
            changed = true;
        }
    }
    changed
}

/// Fold a fresh read into the rows, keeping every row in its place:
/// - an ask still waiting keeps its row (its details updated if they
///   changed under the same id);
/// - an ask that is gone is marked done, not removed;
/// - a new ask joins at the end.
///
/// True when a row a press could land on changed. Pure.
pub fn merge(rows: &mut Vec<RowState>, fresh: &[Ask]) -> bool {
    let mut changed = false;
    for r in rows.iter_mut().filter(|r| r.done.is_none()) {
        match fresh.iter().find(|a| a.id == r.ask.id) {
            Some(a) => {
                // What a press acts on; "asked 2m ago" ticking is not a change.
                changed |= (&a.peer, &a.capability, &a.wants) != (&r.ask.peer, &r.ask.capability, &r.ask.wants);
                r.ask = a.clone();
            }
            None => {
                r.done = Some(DONE_ELSEWHERE.into());
                changed = true;
            }
        }
    }
    for a in fresh {
        if !rows.iter().any(|r| r.ask.id == a.id) {
            rows.push(RowState { ask: a.clone(), done: None });
            changed = true;
        }
    }
    changed
}

/// The rows that have been done for at least `grace` seconds, highest
/// index first, for a list that stays open for hours (the app window): an
/// answered ask stays in place, marked, for a moment, then leaves. `since`
/// holds when each row was first seen done; it forgets rows that are gone.
/// No I/O.
pub fn expired(rows: &[RowState], since: &mut std::collections::HashMap<u64, u64>, now: u64, grace: u64) -> Vec<usize> {
    since.retain(|id, _| rows.iter().any(|r| r.ask.id == *id && r.done.is_some()));
    let mut out = vec![];
    for (i, r) in rows.iter().enumerate().rev() {
        if r.done.is_some() && now.saturating_sub(*since.entry(r.ask.id).or_insert(now)) >= grace {
            out.push(i);
        }
    }
    out
}

/// What a row says once its answer came back: the spec's `done` line
/// (2.4), or None while the card stays live.
pub fn done_line(outcome: tunlion_desktop_common::answer::Outcome, len_label: &str) -> Option<String> {
    use tunlion_desktop_common::answer::Outcome::*;
    match outcome {
        Applied => Some(ux::Done::Accepted { len: dur_words(len_label) }.line()),
        Declined => Some(ux::Done::Declined.line()),
        Gone => Some(ux::Done::Gone.line()),
        NoAnswer | Unconfirmed => None,
    }
}

/// What a row says once its answer came back (a plain label).
pub fn done_label(outcome: tunlion_desktop_common::answer::Outcome) -> Option<&'static str> {
    match outcome {
        tunlion_desktop_common::answer::Outcome::Applied => Some("Accepted"),
        tunlion_desktop_common::answer::Outcome::Declined => Some("Declined"),
        tunlion_desktop_common::answer::Outcome::Gone => Some(DONE_ELSEWHERE),
        _ => None,
    }
}

/// The CLI's capability names in the words people use.
pub fn cap_word(c: &str) -> String {
    match c {
        "transfer" => "files".into(),
        "shell" => "shell".into(),
        "mount" => "folders".into(),
        _ if c.starts_with("route") => c.replacen(':', " ", 1),
        _ => c.into(),
    }
}

/// The second line of a row: when it asked, and for how long.
pub fn sub_line(a: &Ask) -> String {
    let ago = if a.ago.is_empty() { String::new() } else { format!("asked {}", a.ago) };
    let wants = match a.wants.as_deref() {
        Some("never") => "wants no end".to_string(),
        Some(w) if valid_duration(w) => format!("wants {}", dur_words(w)),
        Some(_) => "wants a length it named".to_string(),
        None => String::new(),
    };
    [ago, wants].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ")
}

/// What a screen reader says for a row.
pub fn spoken(a: &Ask, me: &str, focused: bool) -> String {
    let mut s = format!("{} asks to {} on {}", a.peer, crate::window_model::ask_verb(&a.capability), crate::lower_first(me));
    // Commas, not the visible "·", which some screen readers say as "dot".
    let sub = sub_line(a).replace(" · ", ", ");
    if !sub.is_empty() {
        s.push_str(", ");
        s.push_str(&sub);
    }
    if focused {
        s.push_str(", from the notification");
    }
    s
}

/// "1 of 3 online".
pub fn online_line(r: &RequestsReport) -> String {
    let head = match r.devices.online {
        _ if r.devices.total == 0 => "no devices of yours yet".to_string(),
        Some(on) => format!("{on} of {} online", r.devices.total),
        None if r.devices.total == 1 => "1 device".into(),
        None => format!("{} devices", r.devices.total),
    };
    match r.devices.others_words() {
        o if o.is_empty() => head,
        o => format!("{head} · {o}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Built from JSON, as `requests --json` gives them, so the tests do not
    // depend on every field of the wire type.
    fn ask(id: u64, wants: Option<&str>) -> Ask {
        let mut v = serde_json::json!({"ago": "2m ago", "capability": "shell", "id": id, "peer": "jane"});
        if let Some(w) = wants {
            v["wants"] = w.into();
        }
        serde_json::from_value(v).unwrap()
    }

    fn report(asks: Vec<Ask>) -> RequestsReport {
        let mut v = serde_json::json!({"api_version": 1, "asks": [], "devices": {"online": 1, "total": 2}, "ending_soon": [], "ok": true, "verb": "requests"});
        v["asks"] = serde_json::to_value(asks).unwrap();
        serde_json::from_value(v).unwrap()
    }

    fn values(w: Option<&str>) -> Vec<String> {
        lengths(w).into_iter().map(|(v, _)| v).collect()
    }

    #[test]
    fn answered_rows_leave_after_the_grace_and_waiting_rows_never_do() {
        let mut rows = vec![];
        merge(&mut rows, &report(vec![ask(1, None), ask(2, None), ask(3, None)]).asks);
        let mut since = std::collections::HashMap::new();
        assert!(expired(&rows, &mut since, 100, 60).is_empty(), "none done");
        rows[0].done = Some("Accepted".into());
        // Ask 2 is answered elsewhere: gone from the read.
        merge(&mut rows, &report(vec![ask(1, None), ask(3, None)]).asks);
        assert_eq!(rows[1].done.as_deref(), Some(DONE_ELSEWHERE));
        assert!(expired(&rows, &mut since, 100, 60).is_empty(), "first seen done: stays");
        assert!(expired(&rows, &mut since, 159, 60).is_empty(), "within the grace");
        assert_eq!(expired(&rows, &mut since, 160, 60), [1, 0], "highest index first");
        assert_eq!(expired(&rows, &mut since, 10_000, 60), [1, 0], "a waiting row never leaves");
        rows.truncate(0);
        assert!(expired(&rows, &mut since, 10_000, 60).is_empty());
        assert!(since.is_empty(), "forgets rows that are gone");
    }

    #[test]
    fn the_select_starts_at_the_shared_rule_and_offers_the_usual_four() {
        assert_eq!(values(None), ["1h", "today", "7d", "30d"]);
        assert_eq!(default_pick(None), 0);
        // No end is never granted here: 1 hour.
        assert_eq!(values(Some("never")), ["1h", "today", "7d", "30d"]);
        assert_eq!(default_pick(Some("never")), 0);
        // What was asked, first, and picked.
        assert_eq!(values(Some("3d")), ["3d", "1h", "today", "7d", "30d"]);
        assert_eq!(default_pick(Some("3d")), 0);
        assert_eq!(lengths(Some("3d"))[0].1, "3 days");
        // One of the usual four: picked where it is.
        assert_eq!(values(Some("7d")), ["1h", "today", "7d", "30d"]);
        assert_eq!(default_pick(Some("7d")), 2);
        assert_eq!(default_pick(Some("30d")), 3);
        // The pick is always what the shared rule says.
        for w in [None, Some("never"), Some("3d"), Some("7d"), Some("2w"), Some("45m")] {
            let l = lengths(w);
            assert_eq!(Some(l[default_pick(w)].0.clone()), accept_window(w), "{w:?}");
        }
    }

    #[test]
    fn past_30_days_starts_at_1_hour_and_offers_the_ask_marked() {
        assert_eq!(accept_window(Some("45d")), None);
        assert_eq!(lengths(Some("45d"))[0], ("45d".to_string(), "45 days (asked)".to_string()));
        assert_eq!(lengths(Some("45d"))[default_pick(Some("45d"))].0, "1h");
        assert_eq!(lengths(Some("8w"))[0].1, "8 weeks (asked)");
        // Seconds, malformed or past a year: not offered, 1 hour.
        for w in ["90s", "31535999s", "400d", "junk", "0h"] {
            assert_eq!(values(Some(w)), ["1h", "today", "7d", "30d"], "{w}");
            assert_eq!(default_pick(Some(w)), 0, "{w}");
        }
    }

    #[test]
    fn lines() {
        assert_eq!(cap_word("route:10.0.0.0/8"), "route 10.0.0.0/8");
        assert_eq!(sub_line(&ask(1, Some("never"))), "asked 2m ago · wants no end");
        assert_eq!(sub_line(&ask(1, Some("31535999s"))), "asked 2m ago · wants a length it named");
        assert_eq!(spoken(&ask(1, Some("3d")), "bench", true), "jane asks to open a shell on bench, asked 2m ago, wants 3 days, from the notification");
        assert_eq!(online_line(&report(vec![])), "1 of 2 online");
        let mut none = report(vec![]);
        none.devices.online = None;
        none.devices.total = 0;
        assert_eq!(online_line(&none), "no devices of yours yet", "no devices of its own is said, not blank");
        let mut mixed = report(vec![]);
        mixed.devices.paired = tunlion_desktop_common::api_types::Tally { online: Some(1), total: 1 };
        mixed.devices.temporary = tunlion_desktop_common::api_types::Tally { online: Some(2), total: 3 };
        assert_eq!(online_line(&mixed), "1 of 2 online · 1 paired · 3 temporary", "the others under their own labels, never in the headline");
    }

    /// Rows A, B, C; A is answered and the refresh drops it: B and C keep
    /// their places (and their indices), A stays marked done, a new ask
    /// joins at the end.
    #[test]
    fn rows_keep_their_places_across_a_refresh() {
        let mut rows = Vec::new();
        assert!(merge(&mut rows, &[ask(3, None), ask(4, Some("3d")), ask(5, Some("never"))]));
        assert!(!merge(&mut rows, &[ask(3, None), ask(4, Some("3d")), ask(5, Some("never"))]));
        rows[0].done = done_label(tunlion_desktop_common::answer::Outcome::Declined).map(str::to_string);
        assert!(!merge(&mut rows, &[ask(4, Some("3d")), ask(5, Some("never"))]));
        let ids: Vec<u64> = rows.iter().map(|r| r.ask.id).collect();
        assert_eq!(ids, [3, 4, 5]);
        assert_eq!(rows[0].done.as_deref(), Some("Declined"));
        // Answered elsewhere: marked, not removed. A new ask: at the end.
        assert!(merge(&mut rows, &[ask(5, Some("never")), ask(9, None)]));
        let ids: Vec<u64> = rows.iter().map(|r| r.ask.id).collect();
        assert_eq!(ids, [3, 4, 5, 9]);
        assert_eq!(rows[1].done.as_deref(), Some(DONE_ELSEWHERE));
        assert_eq!(rows[2].done, None);
        // A new "asked ... ago" alone is no change.
        let mut later = ask(9, None);
        later.ago = "3m ago".into();
        assert!(!merge(&mut rows, &[ask(5, Some("never")), later]));
        assert_eq!(rows[3].ask.ago, "3m ago");
        // Changed under the same id: updated in place, and reported.
        assert!(merge(&mut rows, &[ask(5, Some("7d")), ask(9, None)]));
        assert_eq!(rows[2].ask.wants.as_deref(), Some("7d"));
    }
}
