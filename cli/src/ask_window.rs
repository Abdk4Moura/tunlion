//! How long an access request asks for, or an approval grants: one parser for
//! `exec --request --for`, the ask line's "custom" input, and
//! `requests approve --for`, so the forms a person learns in one place work
//! in the others.
//!
//! Forms: a duration (`30m`, `3h`, `2d`, `2w`), `never` (no end), or an end
//! time: `until 2026-12-15`, `until 2026-12-15 18:00`, `until fri`,
//! `until fri 18:00`, `until 18:00`. Times are UTC, and the end is always
//! echoed back as an absolute UTC time before anything is sent.

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveTime, TimeZone, Utc, Weekday};
use filament_peerloop::consent::{Ask, MAX_ASK_SECS};

/// The forms, as printed in every "did not understand" message.
pub(crate) const FORMS: &str = "30m · 3h · 2d · 2w · never · until 2026-12-15 · until fri 18:00";

/// Parse a window at `now` (unix seconds). `allow_never` is false where "no
/// end" means nothing. Pure.
pub(crate) fn parse_window(input: &str, now: u64, allow_never: bool) -> Result<Ask, String> {
    let raw = input.trim().to_ascii_lowercase();
    let bad = || format!("'{}' is not a time I understand. Use one of: {FORMS}", input.trim());
    if raw.is_empty() {
        return Err(bad());
    }
    if matches!(raw.as_str(), "never" | "no end" | "noend" | "forever") {
        return if allow_never { Ok(Ask::NoEnd) } else { Err(bad()) };
    }
    if let Some(rest) = raw.strip_prefix("until ") {
        let end = parse_until(rest.trim(), now).ok_or_else(bad)?;
        if end <= now {
            return Err(format!("{} is already past. Use one of: {FORMS}", end_text(end)));
        }
        return Ok(Ask::For((end - now).min(MAX_ASK_SECS)));
    }
    duration_secs(&raw).map(|s| Ask::For(s.min(MAX_ASK_SECS))).ok_or_else(bad)
}

/// `30s`, `30m`, `3h`, `2d`, `2w` in seconds; None for anything else. Pure.
pub(crate) fn duration_secs(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    let unit = raw.chars().last()?;
    let n: u64 = raw[..raw.len() - unit.len_utf8()].trim().parse().ok()?;
    let mul = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        'w' => 7 * 86400,
        _ => return None,
    };
    n.checked_mul(mul).filter(|s| *s > 0)
}

fn weekday(w: &str) -> Option<Weekday> {
    Some(match w {
        "mon" | "monday" => Weekday::Mon,
        "tue" | "tues" | "tuesday" => Weekday::Tue,
        "wed" | "wednesday" => Weekday::Wed,
        "thu" | "thur" | "thurs" | "thursday" => Weekday::Thu,
        "fri" | "friday" => Weekday::Fri,
        "sat" | "saturday" => Weekday::Sat,
        "sun" | "sunday" => Weekday::Sun,
        _ => return None,
    })
}

fn time_of(t: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(t, "%H:%M").ok()
}

/// The end an `until ...` names, in unix seconds. A weekday is its next
/// occurrence (today when the time is still ahead); a bare time is today, or
/// tomorrow once it has passed; a date with no time is its midnight. Pure.
pub(crate) fn parse_until(rest: &str, now: u64) -> Option<u64> {
    let now_dt: DateTime<Utc> = Utc.timestamp_opt(now as i64, 0).single()?;
    let mut parts = rest.split_whitespace();
    let first = parts.next()?;
    let second = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let at = |d: NaiveDate, t: NaiveTime| Utc.from_utc_datetime(&d.and_time(t)).timestamp().max(0) as u64;
    if let Ok(date) = NaiveDate::parse_from_str(first, "%Y-%m-%d") {
        let t = match second {
            Some(s) => time_of(s)?,
            None => NaiveTime::MIN,
        };
        return Some(at(date, t));
    }
    if let Some(w) = weekday(first) {
        let t = match second {
            Some(s) => time_of(s)?,
            None => NaiveTime::MIN,
        };
        let today = now_dt.date_naive();
        let ahead = (w.num_days_from_monday() + 7 - today.weekday().num_days_from_monday()) % 7;
        let mut day = today + Duration::days(ahead as i64);
        if at(day, t) <= now {
            day += Duration::days(7);
        }
        return Some(at(day, t));
    }
    if second.is_none() {
        if let Some(t) = time_of(first) {
            let today = now_dt.date_naive();
            let end = at(today, t);
            return Some(if end > now { end } else { at(today + Duration::days(1), t) });
        }
    }
    None
}

/// An end time as the ask line and the request list print it:
/// `Thu 4 Dec 04:15 UTC`. Pure.
pub(crate) fn end_text(end: u64) -> String {
    Utc.timestamp_opt(end.min(i64::MAX as u64) as i64, 0)
        .single()
        .map(|t| t.format("%a %-d %b %H:%M UTC").to_string())
        .unwrap_or_else(|| end.to_string())
}

/// A window as a short word: `1h`, `1d`, `7d`, `90m`, `no end`. Pure.
pub(crate) fn short(ask: Ask) -> String {
    match ask {
        Ask::NoEnd => "no end".to_string(),
        Ask::For(s) if s % (7 * 86400) == 0 && s >= 14 * 86400 => format!("{}w", s / (7 * 86400)),
        Ask::For(s) if s % 86400 == 0 => format!("{}d", s / 86400),
        Ask::For(s) if s % 3600 == 0 => format!("{}h", s / 3600),
        Ask::For(s) if s % 60 == 0 => format!("{}m", s / 60),
        Ask::For(s) => format!("{s}s"),
    }
}

/// A window as the JSON/`--for` word: `1h`, `3d`, `never`. Pure.
pub(crate) fn wire_word(ask: Ask) -> String {
    match ask {
        Ask::NoEnd => "never".to_string(),
        a => short(a),
    }
}

/// A window in words: `1 hour`, `3 days`, `NO END`. Pure.
pub(crate) fn words(ask: Ask) -> String {
    let unit = |n: u64, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    match ask {
        Ask::NoEnd => "NO END".to_string(),
        Ask::For(s) if s % (7 * 86400) == 0 && s >= 14 * 86400 => unit(s / (7 * 86400), "week"),
        Ask::For(s) if s % 86400 == 0 => unit(s / 86400, "day"),
        Ask::For(s) if s % 3600 == 0 => unit(s / 3600, "hour"),
        Ask::For(s) if s % 60 == 0 => unit(s / 60, "minute"),
        Ask::For(s) => unit(s, "second"),
    }
}

/// "for 3 days, until Thu 4 Dec 04:15 UTC" / "with NO END" for a window
/// starting at `from`. Pure.
pub(crate) fn window_phrase(ask: Ask, from: u64) -> String {
    match ask {
        Ask::NoEnd => "with NO END (until revoked)".to_string(),
        Ask::For(s) => format!("for {}, until {}", words(ask), end_text(from.saturating_add(s))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mon 2026-11-30 10:00:00 UTC
    const NOW: u64 = 1_796_032_800;

    #[test]
    fn now_is_the_monday_the_tests_assume() {
        assert_eq!(end_text(NOW), "Mon 30 Nov 10:00 UTC");
    }

    #[test]
    fn every_duration_form_parses() {
        assert_eq!(parse_window("30m", NOW, true), Ok(Ask::For(1800)));
        assert_eq!(parse_window("3h", NOW, true), Ok(Ask::For(3 * 3600)));
        assert_eq!(parse_window("2d", NOW, true), Ok(Ask::For(2 * 86400)));
        assert_eq!(parse_window("2w", NOW, true), Ok(Ask::For(14 * 86400)));
        assert_eq!(parse_window(" 1H ", NOW, true), Ok(Ask::For(3600)));
        assert_eq!(parse_window("never", NOW, true), Ok(Ask::NoEnd));
        assert_eq!(parse_window("no end", NOW, true), Ok(Ask::NoEnd));
    }

    #[test]
    fn every_until_form_parses_to_the_named_end() {
        let end = |s: &str| match parse_window(s, NOW, true).unwrap() {
            Ask::For(secs) => end_text(NOW + secs),
            Ask::NoEnd => "no end".into(),
        };
        assert_eq!(end("until 2026-12-15"), "Tue 15 Dec 00:00 UTC");
        assert_eq!(end("until 2026-12-15 18:30"), "Tue 15 Dec 18:30 UTC");
        assert_eq!(end("until fri 18:00"), "Fri 4 Dec 18:00 UTC");
        assert_eq!(end("until friday"), "Fri 4 Dec 00:00 UTC");
        // Today's weekday with a time still ahead is today; past, next week.
        assert_eq!(end("until mon 18:00"), "Mon 30 Nov 18:00 UTC");
        assert_eq!(end("until mon 09:00"), "Mon 7 Dec 09:00 UTC");
        assert_eq!(end("until 18:00"), "Mon 30 Nov 18:00 UTC");
        assert_eq!(end("until 09:00"), "Tue 1 Dec 09:00 UTC");
    }

    #[test]
    fn bad_input_names_the_valid_forms() {
        for bad in ["", "1x", "forever-ish", "until", "until someday", "until 2026-13-40", "until fri 25:00", "3", "-1h", "0h", "until fri 18:00 x"] {
            let e = parse_window(bad, NOW, true).unwrap_err();
            assert!(e.contains(FORMS), "{bad}: {e}");
        }
        let e = parse_window("until 2026-01-01", NOW, true).unwrap_err();
        assert!(e.contains("already past") && e.contains(FORMS), "{e}");
        // Where no end means nothing, `never` is refused.
        assert!(parse_window("never", NOW, false).is_err());
    }

    #[test]
    fn windows_read_back_in_words() {
        assert_eq!(short(Ask::For(3600)), "1h");
        assert_eq!(short(Ask::For(86400)), "1d");
        assert_eq!(short(Ask::For(7 * 86400)), "7d");
        assert_eq!(short(Ask::For(14 * 86400)), "2w");
        assert_eq!(short(Ask::NoEnd), "no end");
        assert_eq!(window_phrase(Ask::For(3 * 86400), NOW), "for 3 days, until Thu 3 Dec 10:00 UTC");
        assert_eq!(window_phrase(Ask::For(3600), NOW), "for 1 hour, until Mon 30 Nov 11:00 UTC");
        assert!(window_phrase(Ask::NoEnd, NOW).contains("NO END"));
    }
}
