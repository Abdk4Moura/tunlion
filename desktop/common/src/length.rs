//! How long an Accept grants: the one rule the tray menu, the ask
//! notifications and the popover share. Pure.
//!
//! The rule itself is the CLI's, `api_types::accept_window` (#887), which
//! the dashboard uses too; this module is the desktop app's one door to it.

/// The longest one click grants (menu, notification, the popover's
/// preselected length): 30 days.
pub use crate::api_types::MAX_ONE_CLICK_SECS;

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

/// The dashboard's check for a `--for` value (`api_types::valid_duration`).
pub fn valid_duration(w: &str) -> bool {
    crate::api_types::valid_duration(w)
}

/// The window one click grants: `api_types::accept_window`. What was asked
/// when it is a plain length of at most 30 days, else 1 hour when it named
/// none or asked for no end; None (the owner picks) for anything else.
pub fn accept_window(wants: Option<&str>) -> Option<String> {
    crate::api_types::accept_window(wants)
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

const USUAL: [(&str, &str); 4] = [("1h", "1 hour"), ("today", "Today"), ("7d", "7 days"), ("30d", "30 days")];

/// (value, label) pairs for the length select.
/// Every length the popover offers, and so the only lengths the tray grants
/// for it: (value, label) pairs. Never "no end".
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_offered_lengths_never_include_no_end_or_more_than_a_year() {
        let v = |w| lengths(w).into_iter().map(|(v, _)| v).collect::<Vec<_>>();
        assert_eq!(v(None), ["1h", "today", "7d", "30d"]);
        assert_eq!(v(Some("never")), ["1h", "today", "7d", "30d"]);
        assert_eq!(v(Some("45d")), ["45d", "1h", "today", "7d", "30d"]);
        assert_eq!(v(Some("99999w")), ["1h", "today", "7d", "30d"]);
    }

    #[test]
    fn one_click_is_what_was_asked_up_to_30_days_else_1_hour_or_none() {
        assert_eq!(accept_window(None).as_deref(), Some("1h"));
        assert_eq!(accept_window(Some("never")).as_deref(), Some("1h"));
        assert_eq!(accept_window(Some("3d")).as_deref(), Some("3d"));
        assert_eq!(accept_window(Some("30d")).as_deref(), Some("30d"));
        for w in ["31d", "5w", "90s", "0h", "01h", "1y", "h", "100000m"] {
            assert_eq!(accept_window(Some(w)), None, "{w}");
        }
        assert_eq!(window_secs("2w"), Some(14 * 86400));
        assert!(valid_duration("99999m") && !valid_duration("100000m"));
    }
}
