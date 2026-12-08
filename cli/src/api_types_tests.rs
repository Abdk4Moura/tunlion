//! Golden tests for `api_types.rs`: each type serializes to exactly these
//! bytes and reads them back. They live outside that file so it stays
//! self-contained for the desktop crate that includes it by path.

use crate::api_types::*;
use serde::{Deserialize, Serialize};
use serde_json::{from_str, to_string};

/// `api_types.rs` is included by path into a desktop crate, so it may use
/// serde and std only, and nothing of the CLI's. Comments are not code.
#[test]
fn the_file_stays_self_contained() {
    let src = include_str!("api_types.rs");
    for (n, line) in src.lines().enumerate() {
        let code = line.trim();
        if code.starts_with("//") {
            continue;
        }
        if let Some(path) = code.strip_prefix("use ") {
            assert!(
                path.starts_with("serde::") || path.starts_with("std::"),
                "api_types.rs:{}: `{code}`: only serde and std may be imported",
                n + 1
            );
        }
        for word in ["crate::", "super::", "self::", "mod ", "include!", "#[path"] {
            assert!(!code.contains(word), "api_types.rs:{}: `{code}` reaches outside the file ({word})", n + 1);
        }
    }
}

/// Serialize to exactly `golden`, and read `golden` back to the same value.
fn pin<T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug>(v: &T, golden: &str) {
    assert_eq!(to_string(v).unwrap(), golden);
    assert_eq!(&from_str::<T>(golden).unwrap(), v);
}

#[test]
fn requests_report() {
    pin(
        &RequestsReport {
            access_requests: vec![],
            api_version: API_VERSION,
            asks: vec![Ask { accept: Some("1h".into()), ago: "2m ago".into(), capability: "shell".into(), id: 4, peer: "jane-phone".into(), wants: None }],
            devices: DeviceCounts { online: Some(1), total: 3 },
            ending_soon: vec![EndingSoon { cap: None, caps: vec!["transfer".into()], ends: 1792172800, name: "dana".into() }],
            ok: true,
            verb: "requests".into(),
        },
        r#"{"api_version":1,"asks":[{"accept":"1h","ago":"2m ago","capability":"shell","id":4,"peer":"jane-phone"}],"devices":{"online":1,"total":3},"ending_soon":[{"caps":["transfer"],"ends":1792172800,"name":"dana"}],"ok":true,"verb":"requests"}"#,
    );
    pin(&DeviceCounts { online: None, total: 0 }, r#"{"online":null,"total":0}"#);
}

/// The signed request's wire shape (docs/requests-contract.md): what the CLI
/// card, the window and the popover all read. A shell ask made at `made`
/// expires an hour later.
#[test]
fn access_request() {
    let made = 1796398500;
    let r = AccessRequest {
        accept: Some("1h".into()),
        answer_here: false,
        asker: "dvps".into(),
        expires: made + 3600,
        id: "e91c0f53a2b4".into(),
        made,
        mine: false,
        note: Some("deploy".into()),
        owner_here: true,
        route: RouteTo { device: Some("studio".into()), to: "target_person".into() },
        state: "open".into(),
        target: "studio".into(),
        until: Some(made + 3600),
        verb: "shell".into(),
        wants: Some("1h".into()),
    };
    pin(
        &r,
        r#"{"accept":"1h","answer_here":false,"asker":"dvps","expires":1796402100,"id":"e91c0f53a2b4","made":1796398500,"mine":false,"note":"deploy","owner_here":true,"route":{"device":"studio","to":"target_person"},"state":"open","target":"studio","until":1796402100,"verb":"shell","wants":"1h"}"#,
    );
    pin(
        &RouteTo { device: None, to: "refused".into() },
        r#"{"device":null,"to":"refused"}"#,
    );
    // In the report, first (the keys are alphabetical); absent when empty.
    let rep = RequestsReport {
        access_requests: vec![r],
        api_version: API_VERSION,
        asks: vec![],
        devices: DeviceCounts { online: None, total: 0 },
        ending_soon: vec![],
        ok: true,
        verb: "requests".into(),
    };
    let line = to_string(&rep).unwrap();
    assert!(line.starts_with(r#"{"access_requests":[{"accept":"1h","#), "{line}");
    assert_eq!(from_str::<RequestsReport>(&line).unwrap(), rep);
    // A line from an older CLI (no signed requests, or fewer fields) reads.
    let old: RequestsReport = from_str(r#"{"access_requests":[{"id":"e91c0f53a2b4","asker":"dvps","verb":"open a shell","target":"studio","until":null,"note":null,"answer_here":false}],"api_version":1,"asks":[],"devices":{"online":null,"total":0},"ending_soon":[],"ok":true,"verb":"requests"}"#).unwrap();
    assert_eq!(old.access_requests[0].route, RouteTo::default());
    assert_eq!(old.access_requests[0].state, "");
}

#[test]
fn daemon_version() {
    let id = ExeId { created: Some(1791990000), dev: Some(2049), ino: Some(77), len: 1000, mtime: 1792000000 };
    pin(
        &DaemonRecord { api_version: API_VERSION, exe: "/usr/local/bin/tunlion".into(), exe_id: Some(id), pid: 4242, sha: "abc1234".into(), version: "0.9.4".into() },
        r#"{"api_version":1,"exe":"/usr/local/bin/tunlion","exe_id":{"created":1791990000,"dev":2049,"ino":77,"len":1000,"mtime":1792000000},"pid":4242,"sha":"abc1234","version":"0.9.4"}"#,
    );
    pin(
        &DaemonInfo { api_version: API_VERSION, installed_version: Some("0.9.5".into()), pid: 4242, sha: "abc1234".into(), stale_binary: true, supervised: Some("systemd".into()), version: "0.9.4".into() },
        r#"{"api_version":1,"installed_version":"0.9.5","pid":4242,"sha":"abc1234","stale_binary":true,"supervised":"systemd","version":"0.9.4"}"#,
    );
    pin(
        &DaemonInfo { api_version: API_VERSION, installed_version: None, pid: 1, sha: "dev".into(), stale_binary: false, supervised: None, version: "0.9.4".into() },
        r#"{"api_version":1,"installed_version":null,"pid":1,"sha":"dev","stale_binary":false,"supervised":null,"version":"0.9.4"}"#,
    );
}

/// #881 with #884's cap: one rule for the length an approved ask lasts, on
/// every surface. Never more than was asked, never no end, never past 30
/// days without the owner picking it.
#[test]
fn an_accept_grants_what_was_asked_else_one_hour_never_no_end() {
    let a = |w: Option<&str>| accept_window(w);
    assert_eq!(a(None).as_deref(), Some("1h"));
    assert_eq!(a(Some("")).as_deref(), Some("1h"));
    assert_eq!(a(Some("3d")).as_deref(), Some("3d"));
    assert_eq!(a(Some("30m")).as_deref(), Some("30m"));
    assert_eq!(a(Some("2w")).as_deref(), Some("2w"));
    assert_eq!(a(Some("30d")).as_deref(), Some("30d"));
    // No end is its own, confirmed choice: never the default.
    assert_eq!(a(Some("never")).as_deref(), Some("1h"));
    // Anything else is the owner's pick: a length in seconds (rounding it
    // either way would grant other than was asked), past 30 days, or
    // malformed. Never a longer default.
    for w in ["30s", "90s", "7432s", "31d", "5w", "400d", "100000m", "0h", "01h", "1y", "h", "forever"] {
        assert_eq!(a(Some(w)), None, "{w}");
    }
    assert!(valid_length("365d") && !valid_length("366d") && !valid_length("90s"));
    let ask = Ask::new("1m ago".into(), "shell".into(), 3, "dvps".into(), Some("3d".into()));
    assert_eq!(ask.accept.as_deref(), Some("3d"));
    pin(
        &Ask::new("1m ago".into(), "mount".into(), 6, "dvps".into(), None),
        r#"{"accept":"1h","ago":"1m ago","capability":"mount","id":6,"peer":"dvps"}"#,
    );
    // The owner picks: null, which a reader tells apart from an older CLI's
    // row that has no field at all.
    pin(
        &Ask::new("1m ago".into(), "mount".into(), 6, "dvps".into(), Some("45d".into())),
        r#"{"accept":null,"ago":"1m ago","capability":"mount","id":6,"peer":"dvps","wants":"45d"}"#,
    );
    let old: Ask = from_str(r#"{"ago":"1m ago","capability":"mount","id":6,"peer":"dvps"}"#).unwrap();
    assert_eq!(old.accept, None);
}

#[test]
fn an_end_names_its_capability_and_says_when_to_warn() {
    let e = EndingSoon { cap: Some("shell".into()), caps: vec!["shell".into()], ends: 10_000, name: "dvps".into() };
    pin(&e, r#"{"cap":"shell","caps":["shell"],"ends":10000,"name":"dvps"}"#);
    assert!(e.heads_up(10_000 - 600));
    assert!(e.heads_up(10_000 - HEADS_UP_SECS));
    assert!(!e.heads_up(10_000 - HEADS_UP_SECS - 1));
    assert!(!e.heads_up(10_000), "an end that has passed is not a heads-up");
}

/// The card's lengths are the model's (`REQ_CARD_LENGTHS` in
/// proofs/access_model.py), row for row: one function for the CLI card, the
/// window and the popover.
#[test]
fn card_lengths_are_the_models() {
    let usual = ["1h", "today", "7d", "30d"];
    let rows: [(Option<&str>, Option<&str>); 22] = [
        (None, None),
        (Some(""), None),
        (Some(" 1h "), None),
        (Some("1h"), None),
        (Some("today"), None),
        (Some("7d"), None),
        (Some("30d"), None),
        (Some("2h"), Some("2h")),
        (Some("6h"), Some("6h")),
        (Some("1d"), Some("1d")),
        (Some("3d"), Some("3d")),
        (Some("5w"), Some("5w")),
        (Some("31d"), Some("31d")),
        (Some("45d"), Some("45d")),
        (Some("720h"), Some("720h")),
        (Some("never"), None),
        (Some("90s"), None),
        (Some("0h"), None),
        (Some("01h"), None),
        (Some("1y"), None),
        (Some("100000m"), None),
        (Some("99999w"), None),
    ];
    for (wants, first) in rows {
        let want: Vec<&str> = first.into_iter().chain(usual).collect();
        let got: Vec<String> = card_lengths(wants).into_iter().map(|(v, _)| v).collect();
        assert_eq!(got, want, "{wants:?}");
    }
    assert_eq!(card_lengths(Some("45d"))[0].1, "45 days (asked)");
    assert_eq!(card_lengths(Some("3d"))[0].1, "3 days");
}
