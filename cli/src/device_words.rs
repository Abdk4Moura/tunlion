//! The words and the place of one device row, said once for every client.
//!
//! `devices --json` rows carry a `view` object built here: whether the device
//! is one of the owner's, which section a list puts it in, the status line
//! ("online · direct", "offline · last seen 3 hours ago"), the short word for
//! a narrow row, and what it may do here. The desktop window, the tray, the
//! web app and Android render these; none of them derives its own from
//! `online`, `route`, `lastSeen` or `tier`. Pure.

use serde_json::{Value, json};

/// The route as people read it: "local network", "direct", "relayed".
pub(crate) fn route_word(r: &str) -> &str {
    match r {
        "lan" | "local" => "local network",
        "relay" => "relayed",
        other => other,
    }
}

/// One of the owner's own devices (as opposed to a person's, or a paired
/// device not yet reviewed).
pub(crate) fn is_mine(tier: &str) -> bool {
    matches!(tier, "FLEET" | "MESH" | "EPHEMERAL" | "KEY")
}

/// Where a list puts the row: `own`, `own_offline`, `temporary`, `people`,
/// `paired`, `review`, or `key` (a join-key member, listed in its group).
pub(crate) fn section(tier: &str, online: Option<bool>) -> &'static str {
    match tier {
        "FLEET" | "MESH" if online == Some(false) => "own_offline",
        "FLEET" | "MESH" => "own",
        "EPHEMERAL" => "temporary",
        "EXTERNAL" => "people",
        "NEEDS REVIEW" => "review",
        "KEY" => "key",
        _ => "paired",
    }
}

/// How the device came to be on this list, in words.
pub(crate) fn joined_word(tier: &str) -> &'static str {
    match tier {
        "FLEET" | "MESH" => "Your device",
        "EPHEMERAL" => "Your device, for a while (ends when it leaves)",
        "KEY" => "Your device, through a join key",
        "NEEDS REVIEW" => "Paired, not yet one of your devices",
        _ => "Connected with a code",
    }
}

/// "online · direct", "offline · last seen 3 hours ago", "not reached from
/// here yet"; " · locked down" when its own device said so.
pub(crate) fn status_line(online: Option<bool>, route: Option<&str>, last_seen: Option<u64>, locked: bool, now: u64) -> String {
    let s = match online {
        Some(true) => match route {
            Some(r) => format!("online · {}", route_word(r)),
            None => "online".into(),
        },
        Some(false) => match last_seen {
            Some(t) => format!("offline · last seen {}", crate::pending_view::ago_words(t, now)),
            None => "offline".into(),
        },
        None => "not reached from here yet".into(),
    };
    if locked { format!("{s} · locked down") } else { s }
}

/// The one quiet word of a narrow row.
pub(crate) fn short_status(online: Option<bool>, route: Option<&str>, last_seen: Option<u64>, locked: bool, now: u64) -> String {
    if locked {
        return "locked down".into();
    }
    match online {
        Some(true) => route.map(route_word).unwrap_or("online").to_string(),
        Some(false) => last_seen.map(|t| crate::pending_view::ago_words(t, now)).unwrap_or_else(|| "offline".into()),
        None => "not reached yet".into(),
    }
}

/// What a capability is called to a person.
pub(crate) fn cap_word(c: &str) -> String {
    match c {
        "transfer" => "files".into(),
        "mount" => "folders".into(),
        "" => "access".into(),
        _ if c.starts_with("route") => c.replacen(':', " ", 1),
        _ => c.into(),
    }
}

/// "files, folders here", or "nothing here".
pub(crate) fn caps_line(caps: &[String]) -> String {
    const ORDER: [&str; 4] = ["transfer", "mount", "shell", "connect"];
    if caps.is_empty() {
        return "nothing here".into();
    }
    let mut c = caps.to_vec();
    c.sort_by_key(|x| ORDER.iter().position(|v| v == x).unwrap_or(ORDER.len()));
    format!("{} here", c.iter().map(|x| cap_word(x)).collect::<Vec<_>>().join(", "))
}

/// The device page's at-a-glance facts: its route when online, when it was
/// last seen when offline, and that it has not been reached when unknown.
/// Latency is measured by `reach`, not known here.
pub(crate) fn glance(online: Option<bool>, route: Option<&str>, last_seen: Option<u64>, now: u64, tz: &chrono::FixedOffset) -> Vec<(String, String)> {
    let upper = |w: &str| {
        let mut c = w.chars();
        c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
    };
    match online {
        Some(true) => route.map(|r| vec![("Route".to_string(), upper(route_word(r)))]).unwrap_or_default(),
        Some(false) => last_seen
            .map(|t| {
                let at = crate::pending_view::moment_words(t, now, tz);
                vec![("Last seen".to_string(), format!("{at} ({})", crate::pending_view::ago_words(t, now)))]
            })
            .unwrap_or_default(),
        None => vec![("Route".to_string(), "Not reached from here yet".to_string())],
    }
}

/// The earliest end of anything the device holds here: a capability's own
/// end, else the end of all its access.
fn first_end(row: &Value, caps: &[String]) -> Option<u64> {
    let all = row["accessUntil"].as_u64();
    caps.iter().filter_map(|c| row["capEnds"][c.as_str()].as_u64().or(all)).min()
}

/// Each row's place in a short list (a menu): online first, then the most
/// recently seen, then as listed. `(online, last_seen)` per row; the result
/// is each row's rank, 0 first. Pure.
pub(crate) fn ranks(rows: &[(Option<bool>, Option<u64>)]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by_key(|&i| (rows[i].0 != Some(true), std::cmp::Reverse(rows[i].1), i));
    let mut rank = vec![0; rows.len()];
    for (r, i) in order.into_iter().enumerate() {
        rank[i] = r;
    }
    rank
}

/// The `view` object of one `devices --json` row. Pure.
pub(crate) fn row_view(row: &Value, now: u64, tz: &chrono::FixedOffset) -> Value {
    let tier = row["tier"].as_str().unwrap_or_default();
    let online = row["online"].as_bool();
    let route = row["route"].as_str();
    let last_seen = row["lastSeen"].as_u64();
    let locked = row["lockdown"].as_bool() == Some(true);
    let caps: Vec<String> = row["caps"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(str::to_string)).collect();
    let ends = first_end(row, &caps).filter(|t| *t > now && *t - now < 86_400);
    json!({
        "active": row["state"].as_str().is_none_or(|s| s == "active"),
        "joined": joined_word(tier),
        "mine": is_mine(tier),
        "section": section(tier, online),
        "statusLine": status_line(online, route, last_seen, locked, now),
        "shortStatus": short_status(online, route, last_seen, locked, now),
        "capsLine": caps_line(&caps),
        "endsSoon": ends,
        "glance": glance(online, route, last_seen, now, tz),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;

    fn utc() -> chrono::FixedOffset {
        chrono::FixedOffset::east_opt(0).unwrap()
    }

    #[test]
    fn the_glance_is_the_route_online_and_the_last_sighting_offline() {
        assert_eq!(glance(Some(true), Some("direct"), None, NOW, &utc()), [("Route".to_string(), "Direct".to_string())]);
        assert_eq!(glance(None, None, None, NOW, &utc()), [("Route".to_string(), "Not reached from here yet".to_string())]);
        let off = glance(Some(false), None, Some(NOW - 3600), NOW, &utc());
        assert_eq!(off[0].0, "Last seen");
        assert!(off[0].1.ends_with("(60 minutes ago)"), "{off:?}");
    }

    #[test]
    fn online_says_its_route_and_never_a_clock() {
        assert_eq!(status_line(Some(true), Some("direct"), Some(1), false, NOW), "online · direct");
        assert_eq!(status_line(Some(true), Some("lan"), None, false, NOW), "online · local network");
        assert_eq!(status_line(Some(true), Some("relay"), None, false, NOW), "online · relayed");
        assert_eq!(status_line(Some(true), None, None, false, NOW), "online");
    }

    #[test]
    fn offline_says_when_it_was_last_seen_and_unknown_is_never_offline() {
        assert_eq!(status_line(Some(false), None, Some(NOW - 3 * 3600), false, NOW), "offline · last seen 3 hours ago");
        assert_eq!(status_line(Some(false), None, None, false, NOW), "offline");
        assert_eq!(status_line(None, None, Some(NOW - 5), false, NOW), "not reached from here yet");
        assert_eq!(short_status(None, None, None, false, NOW), "not reached yet");
    }

    #[test]
    fn a_locked_down_device_says_so_first_in_the_short_word() {
        assert_eq!(status_line(Some(true), Some("lan"), None, true, NOW), "online · local network · locked down");
        assert_eq!(short_status(Some(true), Some("lan"), None, true, NOW), "locked down");
    }

    #[test]
    fn a_row_sits_in_one_section() {
        assert_eq!(section("FLEET", Some(true)), "own");
        assert_eq!(section("MESH", Some(false)), "own_offline");
        assert_eq!(section("MESH", None), "own");
        assert_eq!(section("EPHEMERAL", Some(false)), "temporary");
        assert_eq!(section("EXTERNAL", Some(true)), "people");
        assert_eq!(section("NEEDS REVIEW", None), "review");
        assert_eq!(section("KEY", Some(true)), "key");
        assert_eq!(section("PAIRED", Some(true)), "paired");
        assert!(is_mine("KEY") && !is_mine("EXTERNAL"));
    }

    #[test]
    fn a_short_list_starts_with_the_online_then_the_recent() {
        let rows = [(Some(false), Some(10)), (Some(true), Some(1)), (None, None), (Some(false), Some(50)), (Some(true), Some(5))];
        assert_eq!(ranks(&rows), [3, 1, 4, 2, 0]);
    }

    #[test]
    fn how_a_device_joined_is_said_once() {
        assert_eq!(joined_word("FLEET"), "Your device");
        assert_eq!(joined_word("KEY"), "Your device, through a join key");
        assert_eq!(joined_word("EXTERNAL"), "Connected with a code");
    }

    #[test]
    fn the_caps_line_orders_verbs_and_names_nothing() {
        assert_eq!(caps_line(&[]), "nothing here");
        assert_eq!(caps_line(&["shell".into(), "transfer".into(), "mount".into()]), "files, folders, shell here");
    }

    #[test]
    fn the_view_ends_soon_only_inside_a_day() {
        let row = json!({"tier": "EXTERNAL", "online": true, "caps": ["shell"], "capEnds": {"shell": NOW + 600}});
        assert_eq!(row_view(&row, NOW, &utc())["endsSoon"], json!(NOW + 600));
        let far = json!({"tier": "EXTERNAL", "caps": ["shell"], "accessUntil": NOW + 3 * 86_400});
        assert_eq!(row_view(&far, NOW, &utc())["endsSoon"], Value::Null);
    }
}
