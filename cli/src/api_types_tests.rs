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
fn plain_replies() {
    pin(&ErrorReply::new("No device named 'x' here."), r#"{"error":"No device named 'x' here.","ok":false}"#);
    pin(&OkReply { ok: true }, r#"{"ok":true}"#);
    pin(&MessageReply::failed("no code was shown"), r#"{"message":"no code was shown","ok":false}"#);
    pin(&CommandReply::new(0, ""), r#"{"exit":0,"message":"","ok":true}"#);
    pin(&CommandReply::new(6, "offline"), r#"{"exit":6,"message":"offline","ok":false}"#);
}

#[test]
fn session() {
    pin(&SessionRequest { secret: "ab".repeat(32) }, &format!(r#"{{"secret":"{}"}}"#, "ab".repeat(32)));
    assert_eq!(from_str::<SessionRequest>("{}").unwrap().secret, "");
}

#[test]
fn state() {
    type S = State<String, String, String, String>;
    let s: S = State {
        api_version: API_VERSION,
        daemon: DaemonState { answering: true, running: true },
        devices: vec!["d".into()],
        history: vec!["h".into()],
        invitations: vec![],
        ladder: vec![],
        me: Me { identity: true, name: "laptop".into(), owner: true },
        now: 1792000000,
        ok: true,
        perms: vec!["p".into()],
        requests: vec![Ask { ago: "3m ago".into(), capability: "shell".into(), id: 7, peer: "jane-phone".into(), wants: None }],
    };
    pin(
        &s,
        r#"{"api_version":1,"daemon":{"answering":true,"running":true},"devices":["d"],"history":["h"],"invitations":[],"ladder":[],"me":{"identity":true,"name":"laptop","owner":true},"now":1792000000,"ok":true,"perms":["p"],"requests":[{"ago":"3m ago","capability":"shell","id":7,"peer":"jane-phone"}]}"#,
    );
}

#[test]
fn act_requests_as_the_page_sends_them() {
    let a: ActRequest = from_str(r#"{"verb":"approve","id":7,"cap":"shell","for":"1d"}"#).unwrap();
    assert_eq!(a, ActRequest { verb: "approve".into(), id: Some(7), cap: Some("shell".into()), for_: Some("1d".into()), ..Default::default() });
    pin(&a, r#"{"cap":"shell","for":"1d","id":7,"verb":"approve"}"#);
    let w: ActRequest = from_str(r#"{"verb":"withdraw","invite":"0123456789ab"}"#).unwrap();
    assert_eq!(w.invite.as_deref(), Some("0123456789ab"));
    let l: ActRequest = from_str(r#"{"verb":"demote","device":"web-vps","to":"cut","extra":1}"#).unwrap();
    assert_eq!((l.device.as_deref(), l.to.as_deref()), (Some("web-vps"), Some("cut")));
    // A request id is a number, never a string.
    assert!(from_str::<ActRequest>(r#"{"verb":"deny","id":"3"}"#).is_err());
}

#[test]
fn invitations() {
    let r: InviteRequest = from_str(r#"{"kind":"person","name":"dana","allow":["transfer"],"expires":"3d"}"#).unwrap();
    pin(&r, r#"{"allow":["transfer"],"expires":"3d","kind":"person","name":"dana"}"#);
    assert!(from_str::<InviteRequest>(r#"{"kind":"runner","name":"ci","expires":"7d"}"#).unwrap().allow.is_empty());
    pin(&InviteReply { invitation: "TUNLION".into(), message: "".into(), ok: true }, r#"{"invitation":"TUNLION","message":"","ok":true}"#);
}

#[test]
fn codes() {
    pin(&CodeRequest { kind: "person".into(), name: "dana".into() }, r#"{"kind":"person","name":"dana"}"#);
    let qr = Qr { cells: "1001".into(), width: 2 };
    pin(
        &CodeStarted { code: "brave-otter-4821".into(), name: "dana".into(), ok: true, qr: Some(qr.clone()) },
        r#"{"code":"brave-otter-4821","name":"dana","ok":true,"qr":{"cells":"1001","width":2}}"#,
    );
    pin(&CodeStatus::Idle { active: false, ok: true }, r#"{"active":false,"ok":true}"#);
    pin(
        &CodeStatus::Job { active: true, code: Some("w-1".into()), done: None, kind: "person".into(), name: "dana".into(), ok: true, qr: Some(qr) },
        r#"{"active":true,"code":"w-1","done":null,"kind":"person","name":"dana","ok":true,"qr":{"cells":"1001","width":2}}"#,
    );
    pin(
        &CodeStatus::Job { active: false, code: None, done: Some(CodeDone { exit: 130, message: "Cancelled.".into(), ok: false }), kind: "device".into(), name: "phone".into(), ok: true, qr: None },
        r#"{"active":false,"code":null,"done":{"exit":130,"message":"Cancelled.","ok":false},"kind":"device","name":"phone","ok":true,"qr":null}"#,
    );
}

#[test]
fn dashboard_line() {
    pin(
        &DashboardLine { api_version: API_VERSION, port: 7420, url: format!("http://127.0.0.1:7420/#k={}", "ab".repeat(32)) },
        &format!(r#"{{"api_version":1,"port":7420,"url":"http://127.0.0.1:7420/#k={}"}}"#, "ab".repeat(32)),
    );
}

#[test]
fn requests_report() {
    pin(
        &RequestsReport {
            api_version: API_VERSION,
            asks: vec![Ask { ago: "2m ago".into(), capability: "shell".into(), id: 4, peer: "jane-phone".into(), wants: None }],
            devices: DeviceCounts { online: Some(1), total: 3 },
            ending_soon: vec![EndingSoon { caps: vec!["transfer".into()], ends: 1792172800, name: "dana".into() }],
            ok: true,
            verb: "requests".into(),
        },
        r#"{"api_version":1,"asks":[{"ago":"2m ago","capability":"shell","id":4,"peer":"jane-phone"}],"devices":{"online":1,"total":3},"ending_soon":[{"caps":["transfer"],"ends":1792172800,"name":"dana"}],"ok":true,"verb":"requests"}"#,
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

/// The committed fixture the browser test (frontend/tests/dashboard-redirect
/// .spec.cjs) opens is exactly what redirect_page writes.
#[test]
fn the_redirect_page_matches_the_browser_fixture() {
    assert_eq!(
        redirect_page("http://127.0.0.1:{{PORT}}/#k={{SECRET}}"),
        include_str!("../tests/fixtures/dashboard-redirect.html")
    );
}

#[test]
fn the_redirect_page_carries_the_link_escaped() {
    let url = format!("http://127.0.0.1:7420/#k={}", "ab".repeat(32));
    let page = redirect_page(&url);
    assert!(page.contains(&format!("<meta http-equiv=\"refresh\" content=\"0;url={url}\">")), "{page}");
    assert!(page.contains(&format!("<a href=\"{url}\">")), "{page}");
    assert!(page.contains("<meta name=\"referrer\" content=\"no-referrer\">"));
    // A quote or tag in the link cannot break out of the attribute.
    let odd = redirect_page("http://x/\"><script>1</script>&'");
    assert!(!odd.contains("<script>1</script>") && odd.contains("&quot;&gt;&lt;script&gt;") && odd.contains("&amp;&#39;"), "{odd}");
}
