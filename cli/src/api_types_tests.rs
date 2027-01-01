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
    let src = tunlion_source_scan::source!("api_types.rs");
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
            asks: vec![Ask { accept: Some("1h".into()), ago: "2m ago".into(), capability: "shell".into(), id: 4, peer: "jane-phone".into(), wants: None, asker_name: None, asker_kind: None }],
            devices: DeviceCounts::own(Some(1), 3),
            ending_soon: vec![EndingSoon { cap: None, caps: vec!["transfer".into()], ends: 1792172800, name: "dana".into(), key: None, extends_to: None }],
            ok: true,
            owner_asks: vec![],
            phone_available: false,
            verb: "requests".into(),
        },
        r#"{"api_version":1,"asks":[{"accept":"1h","ago":"2m ago","capability":"shell","id":4,"peer":"jane-phone"}],"devices":{"online":1,"paired":{"online":null,"total":0},"temporary":{"online":null,"total":0},"total":3},"ending_soon":[{"caps":["transfer"],"ends":1792172800,"name":"dana"}],"ok":true,"verb":"requests"}"#,
    );
    pin(&DeviceCounts::own(None, 0), r#"{"online":null,"paired":{"online":null,"total":0},"temporary":{"online":null,"total":0},"total":0}"#);
}

/// "Ask my phone" rows in `requests --json` (design spec 10.5, 10.9): the
/// desktop reads the number, the state and the `_ui` words while the asking
/// run waits. `phone_available` is absent when false.
#[test]
fn owner_ask_rows() {
    let row = OwnerAskRow {
        ask_id: "ab".repeat(32),
        number: 42,
        phones: vec!["Pixel".into()],
        state: "waiting".into(),
        reason: None,
        line: "Asking Pixel. Choose 42 on your phone. Esc for other ways.".into(),
        second_line: None,
        line_ui: "Asking Pixel. Choose 42 on your phone.".into(),
        second_line_ui: None,
        expires_at: 1796398500,
    };
    pin(
        &row,
        &format!(
            r#"{{"ask_id":"{}","number":42,"phones":["Pixel"],"state":"waiting","reason":null,"line":"Asking Pixel. Choose 42 on your phone. Esc for other ways.","second_line":null,"line_ui":"Asking Pixel. Choose 42 on your phone.","second_line_ui":null,"expires_at":1796398500}}"#,
            "ab".repeat(32)
        ),
    );
    let rep = RequestsReport {
        access_requests: vec![],
        api_version: API_VERSION,
        asks: vec![],
        devices: DeviceCounts::own(None, 0),
        ending_soon: vec![],
        ok: true,
        owner_asks: vec![row],
        phone_available: true,
        verb: "requests".into(),
    };
    let line = to_string(&rep).unwrap();
    assert!(line.contains(r#""owner_asks":[{"ask_id":"#) && line.contains(r#""phone_available":true"#), "{line}");
    assert_eq!(from_str::<RequestsReport>(&line).unwrap(), rep);
}

/// The signed request's wire shape (the requests UX spec's fields,
/// docs/protocol/requests.md): what the CLI card, the window and the
/// popover all read. A shell ask made at `asked_at` expires an hour later.
#[test]
fn access_request() {
    let at = 1796398500;
    let r = AccessRequest {
        accept: Some("1h".into()),
        answered_on: None,
        approve_with: Some("owner_proof".into()),
        as_root: false,
        asked_at: at,
        asker_device: "dvps".into(),
        asker_kind: "your_device".into(),
        asker_name: "dvps".into(),
        capability: "shell".into(),
        expires_at: at + 3600,
        granted_until: None,
        holder_device: Some("studio".into()),
        holder_is_mine: true,
        holder_online: None,
        holder_owner_name: None,
        holds_until: None,
        mine: false,
        network: None,
        note: Some("deploy".into()),
        proof_unavailable: None,
        proofs: vec!["owner_key_file".into(), "passkey".into()],
        request_id: "e91c0f53a2b4".into(),
        route: "target_person".into(),
        status: "pending".into(),
        target: "studio".into(),
        target_headless: None,
        target_is_here: false,
        target_lockdown: false,
        wants: Some("1h".into()),
    };
    pin(
        &r,
        r#"{"accept":"1h","answered_on":null,"approve_with":"owner_proof","as_root":false,"asked_at":1796398500,"asker_device":"dvps","asker_kind":"your_device","asker_name":"dvps","capability":"shell","expires_at":1796402100,"granted_until":null,"holder_device":"studio","holder_is_mine":true,"holder_online":null,"holder_owner_name":null,"holds_until":null,"mine":false,"note":"deploy","proof_unavailable":null,"proofs":["owner_key_file","passkey"],"request_id":"e91c0f53a2b4","route":"target_person","status":"pending","target":"studio","target_headless":null,"target_is_here":false,"target_lockdown":false,"wants":"1h"}"#,
    );
    // In the report, first (the keys are alphabetical); absent when empty.
    let rep = RequestsReport {
        access_requests: vec![r],
        api_version: API_VERSION,
        asks: vec![],
        devices: DeviceCounts::own(None, 0),
        ending_soon: vec![],
        ok: true,
        owner_asks: vec![],
        phone_available: false,
        verb: "requests".into(),
    };
    let line = to_string(&rep).unwrap();
    assert!(line.starts_with(r#"{"access_requests":[{"accept":"1h","#), "{line}");
    assert_eq!(from_str::<RequestsReport>(&line).unwrap(), rep);
    // A line from an older CLI (fewer fields) still reads.
    let old: RequestsReport = from_str(r#"{"access_requests":[{"id":"e91c0f53a2b4","asker":"dvps","verb":"open a shell","target":"studio","until":null,"note":null,"answer_here":false}],"api_version":1,"asks":[],"devices":{"online":null,"total":0},"ending_soon":[],"ok":true,"verb":"requests"}"#).unwrap();
    assert_eq!(old.access_requests[0].target, "studio");
    assert_eq!(old.access_requests[0].status, "");
}

/// A route ask in `access_requests`: `capability` is `route` (or `exit`), and
/// `network` names the prefix through the target; a device verb carries none.
#[test]
fn a_route_access_request_names_its_network() {
    let r = AccessRequest {
        asker_device: "phone".into(),
        asker_name: "phone".into(),
        capability: "exit".into(),
        network: Some("0.0.0.0/0".into()),
        request_id: "ab".repeat(32),
        status: "pending".into(),
        target: "studio".into(),
        ..Default::default()
    };
    let line = to_string(&r).unwrap();
    assert!(line.contains(r#""mine":false,"network":"0.0.0.0/0","note":null"#), "{line}");
    assert_eq!(from_str::<AccessRequest>(&line).unwrap(), r);
    let shell = to_string(&AccessRequest { capability: "shell".into(), ..Default::default() }).unwrap();
    assert!(!shell.contains("network"), "{shell}");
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

/// A router offers nothing unless it can forward; then each network once
/// (a default route is none), then its exit node; in the same words on
/// every client.
#[test]
fn route_offers_are_a_forwarding_devices_networks_then_its_exit() {
    use crate::api_types::{route_offer_words, route_offers, RouteOffer};
    // `exit` is the core's, as the JSON carries it.
    let nets = vec![
        ("192.168.1.0/24".to_string(), "eth0".to_string(), false),
        ("10.0.0.0/16".to_string(), String::new(), false),
        ("192.168.1.0/24".to_string(), "eth1".to_string(), false),
        ("0.0.0.0/0".to_string(), "eth0".to_string(), true),
    ];
    assert!(route_offers(&nets, false).is_empty(), "no forwarding, no router");
    let o = route_offers(&nets, true);
    assert_eq!(
        o,
        vec![
            RouteOffer { cidr: "192.168.1.0/24".into(), iface: "eth0".into(), exit: false },
            RouteOffer { cidr: "10.0.0.0/16".into(), iface: String::new(), exit: false },
            RouteOffer { cidr: "0.0.0.0/0".into(), iface: String::new(), exit: true },
        ]
    );
    let words: Vec<String> = o.iter().map(|x| route_offer_words("studio", x)).collect();
    assert_eq!(words, ["Use studio's network 192.168.1.0/24 (eth0)", "Use studio's network 10.0.0.0/16", "Use studio as exit node"]);
    assert_eq!(route_offers(&[], true).len(), 1, "on no network: the exit node only");
}

/// None, the granted routers (the one in use marked), a named router not
/// granted now; the setting points at its row.
#[test]
fn the_exit_choices_are_none_the_granted_routers_and_what_the_setting_names() {
    use crate::api_types::exit_choices;
    let allowed = vec!["studio".to_string(), "nas".to_string(), "studio".to_string(), String::new()];
    let c = exit_choices(&allowed, Some("studio"), "granted", &[]);
    let labels: Vec<&str> = c.rows.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(labels, ["None", "studio (in use)", "nas"]);
    assert_eq!(c.rows[c.picked].0, "studio", "granted points at the one in use");
    assert_eq!(exit_choices(&allowed, Some("studio"), "", &[]).picked, c.picked, "unset is granted");
    assert_eq!(exit_choices(&allowed, Some("studio"), "none", &[]).picked, 0);
    assert_eq!(exit_choices(&allowed, None, "nas", &[]).rows[2].0, "nas");
    assert_eq!(exit_choices(&allowed, None, "nas", &[]).picked, 2);
    let d = exit_choices(&["studio".to_string()], None, "desk", &[]);
    assert_eq!((d.rows[d.picked].0.as_str(), d.rows[d.picked].1.as_str()), ("desk", "desk (not granted now)"));
    assert_eq!(exit_choices(&[], Some("evil"), "", &[]).rows, vec![("none".to_string(), "None".to_string())], "in use must be granted");
}
