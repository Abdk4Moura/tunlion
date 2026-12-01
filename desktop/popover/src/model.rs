//! The popover's rules as data, pure, so they are tested here. They are the
//! webview popover's (frontend/src/tray/Tray.jsx) and the tray menu's:
//! - Accept grants the length picked. The pick starts at the shared rule's
//!   length (`length::accept_window`, the same function the menu and the
//!   notifications call): what the device asked for when that is a plain
//!   length of at most 30 days, else 1 hour. "No end" is never granted
//!   here: Details confirms it in the dashboard.
//! - When the rule has no one-click length (an ask past 30 days), the pick
//!   starts at 1 hour and the asked length is offered as its own choice,
//!   marked "(asked)", as the dashboard does.
//! - The lengths: that default or asked length first when it is not one of
//!   the usual four, then 1 hour, Today, 7 days, 30 days.
//! - A press is handed to the tray (common::answer), which reads the asks
//!   again and acts only on the same ask, still pending.
//! - The rows stay where they are while the popover is open: an answered
//!   ask stays in its place, marked done, and new asks join at the end. So
//!   a press, a pointer or the keyboard focus never lands on another ask
//!   when the list refreshes.

use tunlion_desktop_common::api_types::{Ask, RequestsReport};
use tunlion_desktop_common::length::{accept_window, valid_duration, window_secs};

/// One row of the popover: an ask, and what became of it while the popover
/// was open (None: still waiting).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowState {
    pub ask: Ask,
    pub done: Option<String>,
}

pub const DONE_ELSEWHERE: &str = "No longer waiting";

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

/// What a row says once its answer came back.
pub fn done_label(outcome: tunlion_desktop_common::answer::Outcome) -> Option<&'static str> {
    use tunlion_desktop_common::answer::Outcome::*;
    match outcome {
        Applied => Some("Accepted"),
        Declined => Some("Declined"),
        Gone => Some(DONE_ELSEWHERE),
        NoAnswer | Unconfirmed => None,
    }
}

/// The longest asked length the select offers as "(asked)": a year, the
/// dashboard's own limit.
const MAX_ASKED_SECS: u64 = 365 * 86400;

/// `1h` -> `1 hour`, `3d` -> `3 days`; anything else as given.
pub fn dur_words(w: &str) -> String {
    if !valid_duration(w) {
        return w.to_string();
    }
    let (n, unit) = w.split_at(w.len() - 1);
    let word = match unit {
        "m" => "minute",
        "h" => "hour",
        "d" => "day",
        _ => "week",
    };
    format!("{n} {word}{}", if n == "1" { "" } else { "s" })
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

const USUAL: [(&str, &str); 4] = [("1h", "1 hour"), ("today", "Today"), ("7d", "7 days"), ("30d", "30 days")];

/// (value, label) pairs for the length select.
pub fn lengths(wants: Option<&str>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = USUAL.iter().map(|(v, l)| (v.to_string(), l.to_string())).collect();
    let first = match accept_window(wants) {
        Some(w) => Some((w.clone(), dur_words(&w))),
        // No one-click length: offer what was asked, when it is a length
        // the CLI takes (never seconds, never past a year).
        None => wants
            .filter(|w| valid_duration(w) && window_secs(w).is_some_and(|s| s <= MAX_ASKED_SECS))
            .map(|w| (w.to_string(), format!("{} (asked)", dur_words(w)))),
    };
    if let Some(f) = first.filter(|(v, _)| !out.iter().any(|(u, _)| u == v)) {
        out.insert(0, f);
    }
    out
}

/// The index of the default pick in `lengths(wants)`: the rule's length,
/// else 1 hour.
pub fn default_pick(wants: Option<&str>) -> usize {
    let start = accept_window(wants).unwrap_or_else(|| "1h".into());
    lengths(wants).iter().position(|(v, _)| *v == start).unwrap_or(0)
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
    let mut s = format!("{} asks for {} on {me}", a.peer, cap_word(&a.capability));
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
    match r.devices.online {
        Some(on) => format!("{on} of {} online", r.devices.total),
        None if r.devices.total == 1 => "1 device".into(),
        None if r.devices.total > 0 => format!("{} devices", r.devices.total),
        None => String::new(),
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
        assert_eq!(spoken(&ask(1, Some("3d")), "bench", true), "jane asks for shell on bench, asked 2m ago, wants 3 days, from the notification");
        assert_eq!(online_line(&report(vec![])), "1 of 2 online");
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
