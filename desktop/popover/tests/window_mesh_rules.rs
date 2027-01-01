//! The owner's mesh as `tunlion` 0.9.10 lists it: three rules, each
//! "everyone may <send files|open a shell|open folders> on every device",
//! signed with the recovery phrase. `devices --json` addresses every device by
//! its key name (`keyName`), while `rules` and `groups --json` name it by its
//! label; the outputs below are the candidate CLI's own, from a two-machine
//! mesh (mac, dovm), with build-1 and an offline device added in the same
//! shapes.
//!
//! - A device page's "On this device, others can" lists every rule that
//!   reaches the device (an everyone/every-device rule reaches every one),
//!   and says the device's name, never its key.
//! - Open a shell prints the command with the device's name when the name is
//!   a plain one no other row draws.
//! - The Rules page labels a rule's two sides "From" and "On", so an
//!   everyone/every-device rule does not read as one row twice.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use slint::{ComponentHandle, Model};
use std::os::unix::fs::PermissionsExt;
use tunlion_popover as pop;

const DOVM: &str = "f44b33c3d03b5b42db6a2de2869da88045e63e2f45e1af670f4f57992ba4e144";
const MAC: &str = "a25fcc2c44994bde4ad9815dc1c5b8479eb52dc995bc7fabe029d8cc20e891d5";
const BUILD1: &str = "b7420f516d75bc06e49a31e7a806ce594825978082bf7ebf61dcb434127ba3e6";
const MINI: &str = "0c4f1a9e2b7d8a3c5e6177d1f00d2a6b9e4c3d2a1f0e9d8c7b6a594837261504";

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
case "$1 $2" in
  "set name") echo '{"ok":true,"key":"name","value":"mac"}' ;;
  "devices --json") cat "$d/devices.json" ;;
  "rules --json") cat "$d/rules.json" ;;
  "groups --json") cat "$d/groups.json" ;;
  "requests --json") echo '{"api_version":1,"ok":true,"verb":"requests","asks":[],"ending_soon":[],"devices":{"online":2,"total":3}}' ;;
  "status --json") echo '{"ok":true,"verb":"status","running":true,"recent":[]}' ;;
  *) exit 2 ;;
esac
"#;

fn row(name: &str, key: &str, online: Option<bool>) -> serde_json::Value {
    serde_json::json!({
        "name": name, "key": key, "keyName": &key[..20], "commandName": name, "tier": "FLEET", "online": online,
        "caps": ["transfer", "mount", "shell"], "capEnds": {}, "accessUntil": null, "state": "active",
        "address": "fdf1:1af7:c30d:26be:737e:da01:5ba5:80e5", "mesh": format!("{name}.tnmsebgvl2"),
        "membership": {"by": "owner"}, "lastSeen": null, "route": null, "routeShown": null, "lockdown": null,
    })
}

fn fake() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-mesh-rules-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let names = ["build-1", "dovm", "mac", "old-mini"];
    let devices = serde_json::json!({"ok": true, "verb": "devices", "schema": 2, "data": {"devices": [
        row("dovm", DOVM, Some(true)), row("build-1", BUILD1, Some(true)), row("old-mini", MINI, Some(false)),
    ]}});
    let rule = |name: &str, verb: &str, sentence: &str| {
        serde_json::json!({"kind": "grant", "name": name, "on": {"type": "all"}, "on_matches": names, "overridden_by": [],
            "sentence": sentence, "signed_by": "recovery-phrase", "state": "counts", "until": null, "verb": verb,
            "who": {"type": "all"}, "who_matches": names})
    };
    let rules = serde_json::json!({"allowances": [], "now": 1798721120u64, "ok": true, "rules": [
        rule("0d1617ece28d6bec45ddb585427cf48a8e88de0fa8a04b6296526f1577373495", "folders", "everyone may open folders on every device"),
        rule("369c10e6d04abf45d7988bca538f42dedce5cc071847d8e72d97c440c8c2a667", "shell", "everyone may open a shell on every device"),
        rule("937fe9c66e6bf511b9c0d13d5b70049bec0c47485f4c92b5aeb81718216f6f85", "files", "everyone may send files to every device"),
    ]});
    let groups = serde_json::json!({"ok": true,
        "devices": [{"key": BUILD1, "name": "build-1"}, {"key": DOVM, "name": "dovm"}, {"key": MAC, "name": "mac"}, {"key": MINI, "name": "old-mini"}],
        "groups": [
            {"computed": true, "kind": "devices", "members": names, "name": "@default"},
            {"computed": true, "kind": "devices", "members": names, "name": "@all"},
        ]});
    for (f, v) in [("devices.json", devices), ("rules.json", rules), ("groups.json", groups)] {
        std::fs::write(dir.join(f), v.to_string()).unwrap();
    }
    let exe = dir.join("tunlion");
    std::fs::write(&exe, FAKE).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    // SAFETY: set before any thread of this test reads the environment.
    unsafe {
        std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
        std::env::set_var("FAKE_DIR", &dir);
        std::env::set_var("TUNLION_DESKTOP_STATE", dir.join("state"));
    }
    dir
}

#[test]
fn every_device_shows_the_everyone_rules_by_name() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = fake();
    for (addr, name, online) in [(&DOVM[..20], "dovm", true), (&BUILD1[..20], "build-1", true), (&MINI[..20], "old-mini", false)] {
        let ui = pop::AppWindow::new().unwrap();
        pop::window::live(&ui, &format!("device={addr}"), "").unwrap();
        let g = ui.global::<pop::Access>();
        assert_eq!(g.get_dev_name().as_str(), name, "the page says the device's name, not its key");
        let others: Vec<(String, String)> = g.get_others().iter().map(|o| (o.what.to_string(), o.from.to_string())).collect();
        assert_eq!(
            others,
            [
                ("open folders".to_string(), "From rule: everyone may open folders on every device".to_string()),
                ("open a shell".to_string(), "From rule: everyone may open a shell on every device".to_string()),
                ("send files".to_string(), "From rule: everyone may send files to every device".to_string()),
            ],
            "{name}: every everyone/every-device rule reaches it"
        );
        if online {
            assert_eq!(ui.get_why_cmd().as_str(), format!("tunlion shell {name}"), "the command says the name, which resolves");
        }
        assert!(ui.get_menu_cmds().iter().all(|c| !c.contains(&addr[..12])), "{name}: no command prints its key");
    }

    // This Mac's page lists them as before.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::live(&ui, "this", "").unwrap();
    assert_eq!(ui.global::<pop::Access>().get_others().row_count(), 3);

    // The Rules page: each rule's two sides are labelled, "From" and "On".
    let ui = pop::AppWindow::new().unwrap();
    pop::window::live(&ui, "rules", "").unwrap();
    let heads: Vec<(String, String)> = ui.global::<pop::Access>().get_rules().iter().map(|r| (r.who_head.to_string(), r.on_head.to_string())).collect();
    assert_eq!(heads.len(), 3);
    assert!(heads.iter().all(|h| h == &("From @all".to_string(), "On @all".to_string())), "{heads:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
