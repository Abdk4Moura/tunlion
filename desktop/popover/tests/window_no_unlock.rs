//! On a primary device that no OS prompt can unlock (a Linux file owner key),
//! the window's owner action is queued by the CLI, which says this device
//! confirms it at its terminal. The window says so and offers Approve in a
//! terminal, running the command the CLI named; it never says "Waiting for
//! your primary device" on the primary itself, and never decides the way.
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
case "$1" in
  rules) cat "$c/rules.json" ;;
  groups) cat "$c/groups.json" ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  grants)
    # A Linux primary: a file owner key, no OS prompt. The CLI queues the
    # owner action and says this device confirms it, at its terminal.
    echo '{"ok":false,"queued":true,"error":{"code":"queued","exit":17,"message":"queued"},"confirm_here":["pending","confirm"]}'; exit 17 ;;
  *) exit 2 ;;
esac
"#;

thread_local! {
    static WORKERS: std::cell::RefCell<Option<std::sync::mpsc::Receiver<()>>> = const { std::cell::RefCell::new(None) };
}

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

fn fake() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-no-unlock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    for (f, k) in [("devices.json", "devices"), ("requests.json", "requests"), ("status.json", "status")] {
        std::fs::write(dir.join(f), v[k].to_string()).unwrap();
    }
    // The terminal the window opens: it records what it was asked to run.
    let term = dir.join("term");
    std::fs::write(&term, "#!/bin/sh\necho \"$*\" >> \"$FAKE_DIR/term.log\"\n").unwrap();
    std::fs::set_permissions(&term, std::fs::Permissions::from_mode(0o755)).unwrap();
    let exe = dir.join("tunlion");
    std::fs::write(&exe, FAKE).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    // SAFETY: set before any thread of this test reads the environment.
    unsafe {
        std::env::set_var("TUNLION_DESKTOP_CLI", &exe);
        std::env::set_var("FAKE_DIR", &dir);
        std::env::set_var("CONTRACT_DIR", CONTRACT);
        std::env::set_var("TERMINAL", &term);
    }
    dir
}

fn revokes(d: &Path) -> Vec<String> {
    std::fs::read_to_string(d.join("argv.log")).unwrap_or_default().lines().filter(|l| l.starts_with("grants end-rule ")).map(str::to_string).collect()
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn btn(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    find(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}


/// The rule's own sentence, as the CLI says it.
fn sentence(name: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{CONTRACT}/rules.json")).unwrap()).unwrap();
    v["rules"].as_array().unwrap().iter().find(|r| r["name"] == name).and_then(|r| r["sentence"].as_str()).unwrap().to_string()
}

#[test]
fn the_primary_with_no_os_prompt_offers_a_terminal() {
    i_slint_backend_testing::init_no_event_loop();
    let (tx, rx) = std::sync::mpsc::channel();
    pop::watch_workers(tx);
    WORKERS.with(|w| *w.borrow_mut() = Some(rx));
    let dir = fake();

    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/rules", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    let g = ui.global::<pop::Access>();

    let laptops = g.get_rules().row_data(3).unwrap();
    let words = sentence(&laptops.key);
    btn(&ui, &format!("End now: {}", laptops.spoken)).invoke_accessible_default_action();
    btn(&ui, &format!("End {words} now")).invoke_accessible_default_action();
    until("the answer", || g.get_said_kind() == 2 || (g.get_said_kind() == 3 && !g.get_busy()));
    assert_eq!(revokes(&dir), [format!("grants end-rule {} --json", laptops.key)]);
    assert!(!g.get_said().contains("Waiting for your primary device"), "the primary was told to wait for itself: {}", g.get_said());
    assert_eq!(g.get_said().as_str(), tunlion_desktop_common::grants::NO_PROMPT_HERE);
    assert!(g.get_confirm_here());
    // The terminal is its own process. Its log is a fifo: reading it waits
    // for the terminal to open it and returns what it wrote once it closes.
    let log = dir.join("term.log");
    let _ = std::fs::remove_file(&log);
    assert!(std::process::Command::new("mkfifo").arg(&log).status().unwrap().success(), "mkfifo");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(std::fs::read_to_string(&log));
    });
    let approve = btn(&ui, "Approve in a terminal");
    approve.invoke_accessible_default_action();
    let ran = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the terminal never ran in 30 s")
        .unwrap();
    assert!(ran.contains("pending") && ran.contains("confirm"), "the terminal runs the CLI's own command: {ran}");
    assert!(!g.get_confirm_here(), "the offer stays after it was taken");
    assert_eq!(g.get_said().as_str(), "Approve the change in the terminal that opened.");
    let _ = std::fs::remove_dir_all(&dir);
}
