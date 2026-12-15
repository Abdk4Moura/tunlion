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

/// The end of each thing the device holds here: a capability's own end,
/// else the end of all its access.
fn ends_of(row: &Value, caps: &[String]) -> Vec<(String, u64)> {
    let all = row["accessUntil"].as_u64();
    caps.iter().filter_map(|c| Some((c.clone(), row["capEnds"][c.as_str()].as_u64().or(all)?))).collect()
}

/// A time as a list shows it: `15:30` today, `tomorrow 14:35`, `11 Dec`
/// later, in `tz`. Pure.
pub(crate) fn when_word(t: u64, now: u64, tz: &chrono::FixedOffset) -> String {
    use chrono::{DateTime, TimeZone};
    let (Some(at), Some(n)) = (DateTime::from_timestamp(t as i64, 0), DateTime::from_timestamp(now as i64, 0)) else {
        return String::new();
    };
    let (at, n) = (tz.from_utc_datetime(&at.naive_utc()), tz.from_utc_datetime(&n.naive_utc()));
    match (at.date_naive() - n.date_naive()).num_days() {
        0 => at.format("%H:%M").to_string(),
        1 => format!("tomorrow {}", at.format("%H:%M")),
        _ => at.format("%-d %b").to_string(),
    }
}

/// "files, folders", or "nothing".
fn caps_words(caps: &[String]) -> String {
    if caps.is_empty() {
        return "nothing".into();
    }
    sorted(caps).iter().map(|x| cap_word(x)).collect::<Vec<_>>().join(", ")
}

const VERBS: [&str; 4] = ["transfer", "mount", "shell", "connect"];

fn sorted(caps: &[String]) -> Vec<String> {
    let mut c = caps.to_vec();
    c.sort_by_key(|x| VERBS.iter().position(|v| v == x).unwrap_or(VERBS.len()));
    c
}

/// Whether a device can be reached, in one sentence: the first thing that is
/// wrong, else how it is reached. `running` is false when tunlion does not
/// run here. Pure.
pub(crate) fn reach_line(name: &str, running: bool, online: Option<bool>, route: Option<&str>, last_seen: Option<u64>, now: u64, tz: &chrono::FixedOffset) -> String {
    if !running {
        return "The daemon is not running on this device.".into();
    }
    match online {
        Some(true) => match route {
            Some("relay") => format!("{name} is online through the relay: it works, but slower."),
            Some("lan") => "Reachable on your local network.".into(),
            Some(_) => "Reachable directly.".into(),
            None => format!("{name} is online. No link is held right now."),
        },
        _ => match last_seen {
            Some(t) => format!("{name} has been offline since {}.", crate::pending_view::moment_words(t, now, tz)),
            None => format!("{name} hasn't been seen from this device."),
        },
    }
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
pub(crate) fn row_view(row: &Value, now: u64, tz: &chrono::FixedOffset, running: bool) -> Value {
    let tier = row["tier"].as_str().unwrap_or_default();
    let name = row["name"].as_str().unwrap_or_default();
    let online = row["online"].as_bool();
    let route = row["route"].as_str();
    let last_seen = row["lastSeen"].as_u64();
    let locked = row["lockdown"].as_bool() == Some(true);
    let caps: Vec<String> = row["caps"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(str::to_string)).collect();
    let ends = ends_of(row, &caps);
    let first = ends.iter().map(|(_, t)| *t).min();
    let soon = first.filter(|t| *t > now && *t - now < 86_400);
    let (extra, chip) = match first {
        _ if caps.is_empty() => (String::new(), String::new()),
        None => ("no end set".to_string(), String::new()),
        Some(t) => (
            String::new(),
            format!("until {}{}", when_word(t, now, tz), if t > now && t - now <= 3600 { " · ending soon" } else { "" }),
        ),
    };
    let may: serde_json::Map<String, Value> = VERBS.iter().map(|v| (v.to_string(), json!(caps.iter().any(|c| c == v)))).collect();
    let mut view = json!({
        "active": row["state"].as_str().is_none_or(|s| s == "active"),
        "joined": joined_word(tier),
        "mine": is_mine(tier),
        "section": section(tier, online),
        "statusLine": status_line(online, route, last_seen, locked, now),
        "shortStatus": short_status(online, route, last_seen, locked, now),
        "capsLine": caps_line(&caps),
        "endChip": soon.map(|t| when_word(t, now, tz)).unwrap_or_default(),
        "glance": glance(online, route, last_seen, now, tz),
        "may": may,
        "holds": !caps.is_empty(),
        "ends": ends.iter().map(|(c, t)| (c.clone(), json!(t))).collect::<serde_json::Map<_, _>>(),
        "plain": {"caps": caps_words(&caps), "extra": extra, "chip": chip},
        "reach": reach_line(name, running, online, route, last_seen, now, tz),
    });
    if tier == "KEY" {
        let mut groups: Vec<String> = row["membership"]["groups"].as_array().into_iter().flatten().filter_map(|g| g.as_str().map(str::to_string)).collect();
        groups.sort();
        let temporary = row["ephemeral"].as_bool() == Some(true);
        view["group"] = json!({"key": format!("group:{}:{}", if temporary { "t" } else { "l" }, groups.join(",")), "temporary": temporary, "groups": groups});
    }
    view
}

/// The join-key members, one entry per group (temporary or lasting, and the
/// groups): its label ("8 runners"), its detail, its state word, the section
/// it is listed in, and its members. In the order a list shows them. Pure.
pub(crate) fn key_groups(rows: &[Value]) -> Vec<Value> {
    struct G {
        key: String,
        temporary: bool,
        groups: Vec<String>,
        members: Vec<(String, Option<bool>)>,
    }
    let mut out: Vec<G> = vec![];
    for r in rows.iter().filter(|r| r["view"]["section"] == "key") {
        let g = &r["view"]["group"];
        let key = g["key"].as_str().unwrap_or_default().to_string();
        // Addressed by its key name, as every action addresses it.
        let m = (r["keyName"].as_str().or(r["name"].as_str()).unwrap_or_default().to_string(), r["online"].as_bool());
        match out.iter_mut().find(|x| x.key == key) {
            Some(x) => x.members.push(m),
            None => out.push(G {
                key,
                temporary: g["temporary"].as_bool() == Some(true),
                groups: g["groups"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect(),
                members: vec![m],
            }),
        }
    }
    let words = |g: &G| match g.groups.len() {
        0 => String::new(),
        1 => format!("group {}", g.groups[0]),
        _ => format!("groups {}", g.groups.join(", ")),
    };
    out.sort_by(|a, b| words(a).cmp(&words(b)).then(a.temporary.cmp(&b.temporary)));
    out.iter()
        .map(|g| {
            let n = g.members.len();
            let k = g.members.iter().filter(|m| m.1 == Some(true)).count();
            let one = if g.temporary { "runner" } else { "device" };
            let label = if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
            let online: i32 = if k > 0 { 1 } else if g.members.iter().any(|m| m.1 == Some(false)) { 0 } else { -1 };
            let some = k > 0 && k < n;
            let mut parts = vec![];
            if some {
                parts.push(format!("{k} of {n} online"));
            }
            if !words(g).is_empty() {
                parts.push(words(g));
            }
            parts.push("through a join key".to_string());
            let right = if some {
                format!("{k} of {n} online")
            } else {
                match online {
                    1 => "online".into(),
                    0 => "offline".into(),
                    _ => "not reached yet".into(),
                }
            };
            json!({
                "key": g.key, "temporary": g.temporary, "groups": g.groups, "label": label, "detail": parts.join(" · "),
                "online": online, "right": right,
                "section": if g.temporary { "temporary" } else if online == 0 { "own_offline" } else { "own" },
                "members": g.members.iter().map(|m| m.0.clone()).collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// Who may do what here, one entry per verb: your devices as one when each
/// of them holds it, the others by name, and an end within a day. Pure.
pub(crate) fn here_lines(rows: &[Value], now: u64, tz: &chrono::FixedOffset) -> Vec<Value> {
    let holds = |r: &Value, c: &str| r["view"]["may"][c] == true;
    let mine: Vec<&Value> = rows.iter().filter(|r| r["view"]["mine"] == true).collect();
    let label = |c: &str| match c {
        "transfer" => "Send files",
        "mount" => "Open folders",
        "shell" => "Open a shell",
        _ => "Connect to a service",
    };
    VERBS
        .iter()
        .map(|c| {
            let all_mine = !mine.is_empty() && mine.iter().all(|r| holds(r, c));
            let mut who: Vec<String> = vec![];
            let mut chips: Vec<(String, String)> = vec![];
            if all_mine {
                who.push("your devices".into());
            }
            for r in rows.iter().filter(|r| holds(r, c) && !(all_mine && r["view"]["mine"] == true)) {
                let n = r["name"].as_str().unwrap_or_default().to_string();
                who.push(n.clone());
                if let Some(t) = r["view"]["ends"][*c].as_u64().filter(|t| *t > now && *t - now < 86_400) {
                    chips.push((n, when_word(t, now, tz)));
                }
            }
            json!({"cap": c, "label": label(c), "who": who.join(", "), "chips": chips, "nobody": "Nobody."})
        })
        .collect()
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

    fn key_row(name: &str, online: bool, temporary: bool, group: &str) -> Value {
        let mut r = json!({"name": name, "tier": "KEY", "online": online, "ephemeral": temporary, "membership": {"groups": [group]}, "caps": []});
        r["view"] = row_view(&r, NOW, &utc(), true);
        r
    }

    #[test]
    fn join_key_members_are_one_row_per_group_with_a_state_word() {
        let rows = [key_row("r1", true, true, "ci"), key_row("r2", false, true, "ci"), key_row("s1", true, false, "servers")];
        let g = key_groups(&rows);
        assert_eq!(g.len(), 2);
        assert_eq!((g[0]["label"].as_str(), g[0]["right"].as_str(), g[0]["section"].as_str()), (Some("2 runners"), Some("1 of 2 online"), Some("temporary")));
        assert_eq!(g[0]["detail"], json!("1 of 2 online · group ci · through a join key"));
        assert_eq!((g[1]["label"].as_str(), g[1]["right"].as_str(), g[1]["section"].as_str()), (Some("1 device"), Some("online"), Some("own")));
        let off = key_groups(&[key_row("x", false, false, "lab")]);
        assert_eq!((off[0]["right"].as_str(), off[0]["section"].as_str()), (Some("offline"), Some("own_offline")));
    }

    #[test]
    fn who_can_do_what_names_your_devices_as_one_and_the_rest_by_name() {
        let mut a = json!({"name": "studio", "tier": "FLEET", "online": true, "caps": ["shell", "transfer"], "capEnds": {"shell": NOW + 600}});
        a["view"] = row_view(&a, NOW, &utc(), true);
        let mut b = json!({"name": "nas", "tier": "FLEET", "online": true, "caps": ["transfer"]});
        b["view"] = row_view(&b, NOW, &utc(), true);
        let mut j = json!({"name": "jane", "tier": "EXTERNAL", "online": true, "caps": ["transfer"]});
        j["view"] = row_view(&j, NOW, &utc(), true);
        let h = here_lines(&[a, b, j], NOW, &utc());
        assert_eq!(h[0]["who"], json!("your devices, jane"), "files: both of yours hold it");
        assert_eq!(h[2]["who"], json!("studio"), "a shell: one of yours");
        assert_eq!(h[2]["chips"], json!([["studio", "13:56"]]));
        assert_eq!(h[1]["who"], json!(""), "folders: nobody");
    }

    #[test]
    fn the_reach_sentence_is_the_first_thing_wrong_else_the_route() {
        let z = utc();
        assert_eq!(reach_line("nas", false, Some(true), Some("lan"), None, NOW, &z), "The daemon is not running on this device.");
        assert!(reach_line("jane", true, Some(false), None, Some(NOW - 60), NOW, &z).starts_with("jane has been offline since "));
        assert_eq!(reach_line("jane", true, None, None, None, NOW, &z), "jane hasn't been seen from this device.");
        assert_eq!(reach_line("dvps", true, Some(true), Some("relay"), None, NOW, &z), "dvps is online through the relay: it works, but slower.");
        assert_eq!(reach_line("nas", true, Some(true), Some("lan"), None, NOW, &z), "Reachable on your local network.");
        assert_eq!(reach_line("studio", true, Some(true), Some("direct"), None, NOW, &z), "Reachable directly.");
    }

    #[test]
    fn what_a_device_may_do_here_and_its_plain_line() {
        let row = json!({"tier": "EXTERNAL", "online": true, "caps": ["transfer"], "capEnds": {"transfer": NOW + 1800}});
        let v = row_view(&row, NOW, &utc(), true);
        assert_eq!((v["may"]["transfer"].as_bool(), v["may"]["shell"].as_bool(), v["holds"].as_bool()), (Some(true), Some(false), Some(true)));
        assert_eq!(v["plain"]["caps"], json!("files"));
        assert_eq!(v["plain"]["chip"], json!("until 14:16 · ending soon"));
        let none = row_view(&json!({"tier": "EXTERNAL", "caps": ["shell"]}), NOW, &utc(), true);
        assert_eq!(none["plain"]["extra"], json!("no end set"));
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
        assert_eq!(row_view(&row, NOW, &utc(), true)["endChip"], json!("13:56"));
        let far = json!({"tier": "EXTERNAL", "caps": ["shell"], "accessUntil": NOW + 3 * 86_400});
        assert_eq!(row_view(&far, NOW, &utc(), true)["endChip"], json!(""));
    }
}
