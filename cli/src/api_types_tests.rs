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
