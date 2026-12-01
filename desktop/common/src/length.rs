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

#[cfg(test)]
mod tests {
    use super::*;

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
