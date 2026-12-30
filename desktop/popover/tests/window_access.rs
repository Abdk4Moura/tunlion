//! Rules and groups in the window (the access brief, 7) against a fake
//! `tunlion` that answers `rules`, `groups` and `--preview` from
//! desktop/common/access-contract, and each change the way the CLI can: signed,
//! queued for owner proof (exit 17), refused (exit 4). `pending confirm`
//! answers with the CLI's own documents (pending-confirm.json, and
//! pending-confirm-refused.json when no owner key here counts). The window must show
//! the effect before Save, save exactly the sentence whose effect it showed,
//! never call a queued change done, and say a refusal in full.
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

const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
c="$CONTRACT_DIR"
echo "$*" >> "$d/argv.log"
case " $* " in *" --preview "*)
  case "$1" in
    group) case " $* " in *" rename "*) echo '{"ok":true,"gains":[],"loses":[],"sentence":"servers is renamed hosts"}' ;; *) cat "$c/preview-group-add.json" ;; esac ;;
    *) [ "$(cat "$d/preview")" = refused ] && { cat "$c/error.json"; exit 4; }; cat "$c/preview-grant.json" ;;
  esac; exit 0 ;;
esac
case "$1" in
  rules) cat "$c/rules.json" ;;
  groups) cat "$c/groups.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  grant|never|revoke|pending|group)
    case "$(cat "$d/mode")" in
      signed) case "$1 $2" in "pending confirm") cat "$c/pending-confirm.json" ;; *) echo '{"ok":true,"action":"x","summary":"s","hash":"h","signed_by":"this device"}' ;; esac ;;
      queued) cat "$c/queued.json"; exit 17 ;;
      denied) case "$1 $2" in "pending confirm") cat "$c/pending-confirm-refused.json" ;; *) cat "$c/error.json" ;; esac; exit 4 ;;
    esac ;;
  *) exit 2 ;;
esac
"#;

thread_local! {
    /// Each worker the window starts reports here when its result is in.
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
        // The window polls each worker's channel every 10 ms and some
        // results wait on a 250 ms timer: 400 ms of mock time covers both.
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

/// The changes the window ran (`pending list` is a read, not a change).
fn changes(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| ["grant ", "never ", "revoke ", "pending confirm ", "pending discard ", "group "].iter().any(|p| l.starts_with(p))).map(str::to_string).collect()
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(AccessibleRole::Button)).unwrap_or_else(|| panic!("no button {label:?}"))
}

/// The owner proof's name here ("Touch ID" on a Mac).
fn proof(ui: &pop::AppWindow) -> String {
    ui.global::<pop::Words>().get_proof().to_string()
}

struct Fake {
    dir: PathBuf,
}

impl Fake {
    fn new() -> Fake {
        let dir = std::env::temp_dir().join(format!("tl-window-access-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
        for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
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

    fn arm(&self, mode: &str, preview: &str) {
        std::fs::write(self.dir.join("mode"), mode).unwrap();
        std::fs::write(self.dir.join("preview"), preview).unwrap();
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

/// A group's id in the contract fixtures: rules and the group verb name it.
fn gid(name: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{CONTRACT}/groups.json")).unwrap()).unwrap();
    v["groups"].as_array().unwrap().iter().find(|g| g["name"] == name).and_then(|g| g["id"].as_str()).unwrap_or_else(|| panic!("no id for {name}")).to_string()
}

fn pick(ui: &pop::AppWindow, slot: i32, label: &str) {
    let g = ui.global::<pop::Access>();
    let list = match slot {
        0 => g.get_who_choices(),
        1 => g.get_kind_choices(),
        2 => g.get_verb_choices(),
        3 => g.get_on_choices(),
        _ => g.get_until_choices(),
    };
    let i = list.iter().position(|c| c.label == label).unwrap_or_else(|| panic!("no choice {label:?} in slot {slot}"));
    g.invoke_pick(slot, i as i32);
}

#[test]
fn rules_and_groups_show_the_effect_first_and_say_what_the_cli_did() {
    i_slint_backend_testing::init_no_event_loop();
    watch_workers();
    let fake = Fake::new();

    // The list: every rule a sentence with its live counts; a grant cut by a
    // never says so; a queued rule offers its one confirming action.
    fake.arm("signed", "ok");
    let ui = page("R/rules");
    let g = ui.global::<pop::Access>();
    assert!(g.get_live());
    let rows: Vec<_> = g.get_rules().iter().collect();
    assert_eq!(rows.len(), 5);
    assert_eq!((rows[0].who.as_str(), rows[0].middle.as_str(), rows[0].on.as_str(), rows[0].reach.as_str()), ("everyone", "may open a shell on", "servers", "10 devices → 2"));
    assert_eq!(rows[0].except.as_str(), "except guests (never)");
    assert!(rows[4].queued);
    let sam = rows[4].key.to_string();
    btn(&ui, &format!("Confirm with {}: {}", proof(&ui), rows[4].spoken)).invoke_accessible_default_action();
    until("the confirm", || g.get_said_kind() == 1);
    assert_eq!(changes(&fake.dir), [format!("pending confirm {sam} --json")], "that one item, by name");
    assert!(g.get_said().starts_with("Confirmed: "), "{}", g.get_said());

    // `pending confirm --json` unlocks the owner key here (the phone, then
    // Touch ID); with none that counts, the CLI's refusal is said in full
    // and the rule stays queued.
    fake.arm("denied", "ok");
    let ui = page("R/rules");
    let g = ui.global::<pop::Access>();
    let row = g.get_rules().row_data(4).unwrap();
    assert!(row.queued);
    btn(&ui, &format!("Confirm with {}: {}", proof(&ui), row.spoken)).invoke_accessible_default_action();
    until("the refusal", || g.get_said_kind() == 2);
    assert_eq!(changes(&fake.dir), [format!("pending confirm {} --json", row.key)]);
    assert!(g.get_said().contains("needs the owner key on this device (Touch ID, Windows Hello, or the OS password)"), "{}", g.get_said());

    // The composer: no Save before the effect; the effect from --preview;
    // Save runs exactly that sentence, once, without --preview.
    fake.arm("signed", "ok");
    let ui = page("R/rules");
    let g = ui.global::<pop::Access>();
    g.invoke_compose(true);
    assert_eq!(g.get_effect_state(), 0);
    assert_eq!(btn(&ui, &format!("Confirm with {}", proof(&ui))).accessible_enabled(), Some(false), "Save before any effect");
    pick(&ui, 0, "@all (everyone)");
    pick(&ui, 2, "open a shell");
    pick(&ui, 3, "servers (group)");
    until("the effect", || g.get_effect_state() == 2);
    assert_eq!(g.get_effect().as_str(), "mac, pixel, pop-os gain open a shell on build-1, dovm.");
    assert_eq!(changes(&fake.dir), [format!("grant @all shell --on group:{} --preview --json", gid("servers"))]);
    let save = btn(&ui, &format!("Confirm with {}", proof(&ui)));
    assert_eq!(save.accessible_enabled(), Some(true));
    save.invoke_accessible_default_action();
    save.invoke_accessible_default_action();
    until("the save", || g.get_said_kind() == 1);
    assert_eq!(changes(&fake.dir)[1..], [format!("grant @all shell --on group:{} --json", gid("servers"))], "one save for a double press, the group by its id");
    assert_eq!(g.get_said().as_str(), "Saved: @all may open a shell on servers.");
    assert!(!g.get_composing(), "the composer stays open after a save");

    // Queued: owner proof is needed; nothing happened, and it is not said done.
    fake.arm("queued", "ok");
    let ui = page("R/rules");
    let g = ui.global::<pop::Access>();
    g.invoke_compose(true);
    pick(&ui, 0, "guests (group)");
    pick(&ui, 1, "never");
    pick(&ui, 3, "servers (group)");
    until("the effect", || g.get_effect_state() == 2);
    btn(&ui, &format!("Confirm with {}", proof(&ui))).invoke_accessible_default_action();
    until("the queued line", || g.get_said().starts_with("Waiting for your primary device to confirm"));
    assert!(changes(&fake.dir).contains(&format!("never group:{} shell --on group:{} --json", gid("guests"), gid("servers"))), "{:?}", changes(&fake.dir));
    assert!(!g.get_said().contains("Saved"));

    // A refused preview: said in full, and nothing can be saved.
    fake.arm("signed", "refused");
    let ui = page("R/rules");
    let g = ui.global::<pop::Access>();
    g.invoke_compose(true);
    pick(&ui, 0, "@all (everyone)");
    pick(&ui, 3, "dovm (device)");
    until("the refusal", || g.get_effect_state() == 3);
    assert!(g.get_effect().contains("needs owner proof (tunlion pending confirm)"), "{}", g.get_effect());
    assert_eq!(btn(&ui, &format!("Confirm with {}", proof(&ui))).accessible_enabled(), Some(false));

    // Extend: the same grant an hour past its end, then the old one revoked;
    // a refusal stops there and is said in full.
    fake.arm("signed", "ok");
    let ui = page("R/rules");
    let g = ui.global::<pop::Access>();
    let laptops = g.get_rules().row_data(3).unwrap();
    btn(&ui, &format!("Extend by 1 hour: {}", laptops.spoken)).invoke_accessible_default_action();
    until("the extension", || g.get_said_kind() == 1);
    let c = changes(&fake.dir);
    assert_eq!(c[0], format!("grant group:{} folders --on dovm --until {} --json", gid("laptops"), 1796407200 + 3600));
    assert!(c[1].starts_with("revoke ") && c[1].ends_with(" --json"));
    fake.arm("denied", "ok");
    let ui = page("R/rules");
    let g = ui.global::<pop::Access>();
    let laptops = g.get_rules().row_data(3).unwrap();
    // End now asks first; its answer runs the revoke.
    btn(&ui, &format!("End now: {}", laptops.spoken)).invoke_accessible_default_action();
    btn(&ui, &g.get_ask_spoken()).invoke_accessible_default_action();
    until("the refusal", || g.get_said_kind() == 2);
    assert!(g.get_said().contains("needs owner proof (tunlion pending confirm)"));

    // A device moved between groups: the effect first, then Save runs the
    // add, and Cancel runs nothing.
    fake.arm("signed", "ok");
    let ui = page("R/groups");
    let g = ui.global::<pop::Access>();
    let tabs: Vec<_> = g.get_group_tabs().iter().map(|c| c.label.to_string()).collect();
    assert_eq!(tabs, ["guests", "laptops", "servers", "web", "web-services", "@default", "@all"]);
    g.invoke_pick_group(1);
    let add: Vec<_> = g.get_add_choices().iter().map(|c| c.label.to_string()).collect();
    let i = add.iter().position(|d| d == "build-1").unwrap();
    g.invoke_add_member(i as i32);
    until("the move's effect", || g.get_change_state() == 2);
    assert!(g.get_change_effect().starts_with("If added to laptops: build-1 gains open folders on dovm"), "{}", g.get_change_effect());
    assert_eq!(changes(&fake.dir), [format!("group {} add build-1 --preview --json", gid("laptops"))]);
    g.invoke_cancel_change();
    assert_eq!(g.get_change_at().as_str(), "");
    g.invoke_add_member(i as i32);
    until("the move's effect", || g.get_change_state() == 2);
    btn(&ui, &format!("Save with {}", proof(&ui))).invoke_accessible_default_action();
    until("the move", || g.get_said_kind() == 1);
    assert_eq!(changes(&fake.dir).last().unwrap(), &format!("group {} add build-1 --json", gid("laptops")));
    assert_eq!(g.get_said().as_str(), "build-1 joined laptops.");

    // Rename: the effect first, then one rename by the group's id; a
    // queued rename is not done; a name that is taken is said before asking.
    fake.arm("signed", "ok");
    let ui = page("R/groups");
    let g = ui.global::<pop::Access>();
    g.invoke_pick_group(2);
    assert_eq!(g.get_group_name().as_str(), "servers");
    btn(&ui, "Rename servers").invoke_accessible_default_action();
    g.invoke_rename_edited("laptops".into());
    assert_eq!(g.get_rename_problem().as_str(), "laptops already exists: open it to add devices.");
    assert_eq!(g.get_change_at().as_str(), "", "no effect is asked for a taken name");
    g.invoke_rename_edited("hosts".into());
    until("the rename's effect", || g.get_change_state() == 2);
    assert_eq!(g.get_change_at().as_str(), "rename");
    assert_eq!(changes(&fake.dir).last().unwrap(), &format!("group {} rename hosts --preview --json", gid("servers")));
    btn(&ui, &format!("Save with {}", proof(&ui))).invoke_accessible_default_action();
    until("the rename", || g.get_said_kind() == 1);
    assert_eq!(changes(&fake.dir).last().unwrap(), &format!("group {} rename hosts --json", gid("servers")));
    assert_eq!(g.get_said().as_str(), "servers is now hosts.");
    fake.arm("queued", "ok");
    let ui = page("R/groups");
    let g = ui.global::<pop::Access>();
    g.invoke_pick_group(2);
    btn(&ui, "Rename servers").invoke_accessible_default_action();
    g.invoke_rename_edited("hosts".into());
    until("the rename's effect", || g.get_change_state() == 2);
    btn(&ui, &format!("Save with {}", proof(&ui))).invoke_accessible_default_action();
    until("the queued line", || g.get_said().starts_with("Waiting for your primary device to confirm"));

    // @default and @all are read-only.
    let ui = page("R/default");
    let g = ui.global::<pop::Access>();
    assert!(g.get_group_fixed());
    assert_eq!(g.get_group_name().as_str(), "@default");
    assert!(g.get_members().iter().all(|m| !m.removable));
    let _ = std::fs::remove_dir_all(&fake.dir);
}
