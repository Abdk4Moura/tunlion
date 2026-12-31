//! Subnet routes on a device's page: a router's served prefixes (the
//! `routes` of its `devices --json` row) each say what it can reach, with
//! "Share with…", and every other device's page offers, for each device
//! that forwards, "Use ROUTER's network CIDR (IFACE)" per network it is on
//! (its `networks`) and "Use ROUTER as exit node". A device that does not
//! forward is not offered. Both open the one composer, prefilled with the verb
//! `route:CIDR`, and go through its effect (`--preview --json`) and Save; an
//! exit prefix (`0.0.0.0/0`, `::/0`) is named as an exit node on the page and
//! in the composer, and the CLI's refusal to sign one is said in full.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::{ComponentHandle, Model};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tunlion_popover as pop;

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../common/access-contract");

// `--preview` answers with a route gain; Save signs, or refuses the way the
// CLI refuses an exit grant under the file key (exit 4, its own words).
const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
c="$CONTRACT_DIR"
echo "$*" >> "$d/argv.log"
case " $* " in *" --preview "*)
  echo "{\"ok\":true,\"gains\":[{\"device\":\"$2\",\"on\":\"studio\",\"verb\":\"$3\"}],\"loses\":[],\"sentence\":\"\"}"; exit 0 ;;
esac
case "$1" in
  rules) cat "$c/rules.json" ;;
  groups) cat "$c/groups.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  grant)
    case "$(cat "$d/mode")" in
      signed) echo '{"ok":true,"action":"grant","summary":"s","hash":"h","signed_by":"this device"}' ;;
      denied) echo '{"ok":false,"error":{"code":"denied","exit":4,"message":"refused: an exit node grant needs the owner key, not the file key"}}'; exit 4 ;;
    esac ;;
  *) exit 2 ;;
esac
"#;

thread_local! {
    static WORKERS: std::cell::RefCell<Option<std::sync::mpsc::Receiver<()>>> = const { std::cell::RefCell::new(None) };
}

fn watch_workers() {
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
}

/// Run the window's timers until `f` holds; when they alone do not get
/// there, wait for the next worker's result (an event, never a sleep).
fn until(what: &str, f: impl Fn() -> bool) {
    loop {
        for _ in 0..20 {
            if f() {
                return;
            }
            i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
        }
        if f() {
            return;
        }
        let next = WORKERS.with(|w| w.borrow().as_ref().expect("watch_workers first").recv_timeout(std::time::Duration::from_secs(30)));
        next.unwrap_or_else(|_| panic!("timed out waiting for {what}: no worker finished in 30 s"));
    }
}

fn changes(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("grant ")).map(str::to_string).collect()
}

fn buttons(ui: &pop::AppWindow, label: &str) -> Vec<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).filter(|e| e.accessible_role() == Some(AccessibleRole::Button)).collect()
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    buttons(ui, label).into_iter().next().unwrap_or_else(|| panic!("no button {label:?}"))
}

fn proof(ui: &pop::AppWindow) -> String {
    ui.global::<pop::Words>().get_proof().to_string()
}

struct Fake {
    dir: PathBuf,
}

impl Fake {
    fn new() -> Fake {
        let dir = std::env::temp_dir().join(format!("tl-window-routes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
        // The devices a read brings back: studio serves its LAN and is an
        // exit node, is on two networks and forwards; dvps is on a network
        // and does not forward. As the fixture's route states have them.
        let mut devices = v["devices"].clone();
        for d in devices.pointer_mut("/data/devices").and_then(serde_json::Value::as_array_mut).unwrap() {
            if d["name"] == "studio" {
                d["routes"] = serde_json::json!([{"cidr": "192.168.1.0/24", "exit": false}, {"cidr": "0.0.0.0/0", "exit": true}]);
                d["networks"] = serde_json::json!([{"cidr": "192.168.1.0/24", "iface": "eth0"}, {"cidr": "10.20.0.0/16", "iface": "eth1"}]);
                d["forwards"] = serde_json::Value::Bool(true);
            }
            if d["name"] == "dvps" {
                d["networks"] = serde_json::json!([{"cidr": "10.0.0.0/24", "iface": "ens3"}]);
                d["forwards"] = serde_json::Value::Bool(false);
            }
        }
        std::fs::write(dir.join("devices.json"), devices.to_string()).unwrap();
        for (f, k) in [("requests.json", "requests"), ("status.json", "status")] {
            std::fs::write(dir.join(f), v[k].to_string()).unwrap();
        }
        let exe = dir.join("tunlion");
        std::fs::write(&exe, FAKE).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: set before any thread of this test reads the environment.
        unsafe {
            std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
            std::env::set_var("FAKE_DIR", &dir);
            std::env::set_var("CONTRACT_DIR", CONTRACT);
        }
        Fake { dir }
    }

    fn arm(&self, mode: &str) {
        std::fs::write(self.dir.join("mode"), mode).unwrap();
        let _ = std::fs::remove_file(self.dir.join("argv.log"));
    }
}

fn page(state: &str) -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, state, true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    ui
}

fn pick(ui: &pop::AppWindow, slot: i32, label: &str) {
    let g = ui.global::<pop::Access>();
    let list = if slot == 0 { g.get_who_choices() } else { g.get_verb_choices() };
    let i = list.iter().position(|c| c.label == label).unwrap_or_else(|| panic!("no choice {label:?} in slot {slot}"));
    g.invoke_pick(slot, i as i32);
}

#[test]
fn a_router_shares_its_prefixes_through_the_one_composer() {
    i_slint_backend_testing::init_no_event_loop();
    watch_workers();
    let fake = Fake::new();

    // (a) The router's own page: each network it is on, then its exit
    // node, each with Grant access…; the exit is marked as one.
    fake.arm("signed");
    let ui = page("R/routes");
    let g = ui.global::<pop::Access>();
    assert_eq!(g.get_dev_name().as_str(), "studio");
    let rows: Vec<_> = g.get_dev_routes().iter().collect();
    let lines: Vec<(&str, bool)> = rows.iter().map(|r| (r.words.as_str(), r.exit)).collect();
    assert_eq!(lines, [("192.168.1.0/24 (eth0)", false), ("10.20.0.0/16 (eth1)", false), ("Exit node", true)]);
    assert_eq!(g.get_dev_uses().row_count(), 0, "a router is not offered its own network, and dvps does not forward");
    assert!(buttons(&ui, "Use studio as exit node").is_empty());
    assert!(buttons(&ui, "Use dvps as exit node").is_empty());

    // Share with… opens the composer (on the Rules page) with the route verb
    // and studio as where, who left for the owner, its picker open.
    btn(&ui, "Grant access to studio's 192.168.1.0/24…").invoke_accessible_default_action();
    assert!(g.get_composing());
    assert_eq!(ui.get_sel().as_str(), "rules");
    assert_eq!(g.get_verb_word().as_str(), "route 192.168.1.0/24");
    assert_eq!(g.get_prep().as_str(), "via");
    assert!(g.get_on_picked());
    assert_eq!(g.get_on_word().as_str(), "studio");
    assert!(!g.get_who_picked(), "who is the owner's to pick");
    assert_eq!(g.get_slot(), 0, "the who picker opens first");
    assert_eq!(g.get_exit_line().as_str(), "");
    assert_eq!(g.get_effect_state(), 0, "no effect before who is picked");
    assert!(changes(&fake.dir).is_empty(), "nothing is asked or saved before who");

    // Who picked: the effect first, then Save runs exactly that grant.
    pick(&ui, 0, "pixel (device)");
    until("the effect", || g.get_effect_state() == 2);
    assert_eq!(changes(&fake.dir), ["grant pixel route:192.168.1.0/24 --on studio --preview --json"]);
    assert_eq!(g.get_gains().as_str(), "pixel gains route 192.168.1.0/24 via studio.");
    btn(&ui, &format!("Confirm with {}", proof(&ui))).invoke_accessible_default_action();
    until("the save", || g.get_said_kind() == 1);
    assert_eq!(changes(&fake.dir)[1..], ["grant pixel route:192.168.1.0/24 --on studio --json".to_string()]);
    assert_eq!(g.get_said().as_str(), "Saved: pixel may route 192.168.1.0/24 via studio.");
    assert!(!g.get_composing());

    // (d) The exit prefix: its Share names it, the composer's sentence and
    // confirmation say exit node (all traffic), and the CLI's refusal to sign
    // it with this key is said in full; nothing is called saved.
    fake.arm("denied");
    let ui = page("R/routes");
    let g = ui.global::<pop::Access>();
    btn(&ui, "Grant a device studio as exit node…").invoke_accessible_default_action();
    assert_eq!(g.get_verb_word().as_str(), "send all internet traffic (exit node)");
    assert!(g.get_exit_line().contains("exit node"), "{}", g.get_exit_line());
    assert!(g.get_exit_line().contains("all internet traffic"), "{}", g.get_exit_line());
    // The route verbs offered are studio's: what it serves, then the other
    // network it is on, after the usual ones.
    let verbs: Vec<String> = g.get_verb_choices().iter().map(|c| c.label.to_string()).collect();
    assert_eq!(verbs[verbs.len() - 3..], ["route 192.168.1.0/24".to_string(), "send all internet traffic (exit node)".to_string(), "route 10.20.0.0/16".to_string()]);
    pick(&ui, 0, "pixel (device)");
    until("the effect", || g.get_effect_state() == 2);
    assert_eq!(changes(&fake.dir), ["grant pixel route:0.0.0.0/0 --on studio --preview --json"]);
    assert_eq!(g.get_gains().as_str(), "pixel gains send all internet traffic (exit node) via studio.");
    assert!(g.get_exit_line().contains("pixel"), "the confirmation names who: {}", g.get_exit_line());
    btn(&ui, &format!("Confirm with {}", proof(&ui))).invoke_accessible_default_action();
    until("the refusal", || g.get_said_kind() == 2);
    assert_eq!(g.get_refusal().as_str(), "refused: an exit node grant needs the owner key, not the file key");
    assert!(g.get_composing(), "a refused save keeps the sentence");
    assert!(!g.get_said().contains("Saved"));

    // (b) Another device's page: one Use row per network studio is on, and
    // one for it as an exit node; dvps, on a network but not forwarding, is
    // not offered. A row opens the same composer with who = this device,
    // its prefix as the verb and where = studio, and asks its effect at
    // once (the sentence is whole).
    fake.arm("signed");
    let ui = page("R/useroute");
    let g = ui.global::<pop::Access>();
    assert_eq!(g.get_dev_name().as_str(), "nas");
    assert_eq!(g.get_dev_routes().row_count(), 0, "nas serves nothing");
    let uses: Vec<(String, String, bool, String)> = g.get_dev_uses().iter().map(|u| (u.router.to_string(), u.cidr.to_string(), u.exit, u.words.to_string())).collect();
    let row = |r: &str, c: &str, e: bool, w: &str| (r.to_string(), c.to_string(), e, w.to_string());
    assert_eq!(
        uses,
        [
            row("studio", "192.168.1.0/24", false, "Use studio's network 192.168.1.0/24 (eth0)"),
            row("studio", "10.20.0.0/16", false, "Use studio's network 10.20.0.0/16 (eth1)"),
            row("studio", "0.0.0.0/0", true, "Use studio as exit node"),
        ]
    );
    assert!(buttons(&ui, "Use dvps as exit node").is_empty(), "a device that does not forward is no router");
    btn(&ui, "Use studio's network 192.168.1.0/24 (eth0)").invoke_accessible_default_action();
    assert!(g.get_composing());
    assert_eq!(ui.get_sel().as_str(), "rules");
    assert_eq!(g.get_who_word().as_str(), "nas");
    assert_eq!(g.get_on_word().as_str(), "studio");
    assert_eq!(g.get_verb_word().as_str(), "route 192.168.1.0/24", "the row's network, never the exit by default");
    assert_eq!(g.get_exit_line().as_str(), "");
    until("the effect", || g.get_effect_state() == 2);
    assert_eq!(changes(&fake.dir), ["grant nas route:192.168.1.0/24 --on studio --preview --json"]);
    // The exit is one pick away in the same composer, and says so.
    pick(&ui, 2, "send all internet traffic (exit node)");
    until("the exit effect", || g.get_effect_state() == 2 && changes(&fake.dir).len() == 2);
    assert_eq!(changes(&fake.dir)[1], "grant nas route:0.0.0.0/0 --on studio --preview --json");
    assert!(g.get_exit_line().contains("nas") && g.get_exit_line().contains("studio"), "{}", g.get_exit_line());

    // The second network's row names that network; the exit row the exit.
    let ui = page("R/useroute");
    let g = ui.global::<pop::Access>();
    let _ = std::fs::remove_file(fake.dir.join("argv.log"));
    btn(&ui, "Use studio's network 10.20.0.0/16 (eth1)").invoke_accessible_default_action();
    assert_eq!(g.get_verb_word().as_str(), "route 10.20.0.0/16");
    until("the effect", || g.get_effect_state() == 2);
    assert_eq!(changes(&fake.dir), ["grant nas route:10.20.0.0/16 --on studio --preview --json"]);
    let ui = page("R/useroute");
    let g = ui.global::<pop::Access>();
    let _ = std::fs::remove_file(fake.dir.join("argv.log"));
    btn(&ui, "Use studio as exit node").invoke_accessible_default_action();
    assert_eq!(g.get_verb_word().as_str(), "send all internet traffic (exit node)");
    assert!(g.get_exit_line().contains("all internet traffic"), "{}", g.get_exit_line());
    until("the effect", || g.get_effect_state() == 2);
    assert_eq!(changes(&fake.dir), ["grant nas route:0.0.0.0/0 --on studio --preview --json"]);

    // (c) No `routes` key on any row: neither the lines nor the action.
    let ui = page("R/device");
    let g = ui.global::<pop::Access>();
    assert_eq!(g.get_dev_name().as_str(), "studio");
    assert_eq!(g.get_dev_routes().row_count(), 0);
    assert_eq!(g.get_dev_uses().row_count(), 0);
    assert!(buttons(&ui, "Grant access to studio's 192.168.1.0/24…").is_empty());
    assert!(ElementHandle::find_by_accessible_label(&ui, "Networks studio carries").next().is_none());
}
