//! My own new device: the device that used the code asks to be one of
//! yours, and the person here answers in the window. `add --json` is told a
//! person is here (its first stdin line), prints its `confirm` question,
//! and reads the answer on stdin; the window shows the question in the
//! CLI's words (name and key, "Compare this with the other device's
//! screen"), and Yes, No or Escape sends exactly one answer.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::{PointerEventButton, WindowEvent};
use slint::{ComponentHandle, SharedString};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tunlion_popover as pop;

// `add` reads the window's first line, prints the code and the question the
// real CLI prints, then reads the answer and ends the way the CLI does.
const FAKE: &str = r#"#!/bin/sh
d="$FAKE_DIR"
echo "$*" >> "$d/argv.log"
case "$1" in
  add)
    IFS= read -r first; echo "$first" >> "$d/stdin.log"
    echo '{"event":"code","code":"brave-otter-1234"}'
    echo '{"event":"confirm","ask":"pixel asks to be one of your devices.","name":"pixel","key":"key 81eb 37bf 5045 2ec5","full":"81eb37bf50452ec5","compare":"Compare this name and key with the joining device'"'"'s screen.","lines":[]}'
    IFS= read -r answer; echo "$answer" >> "$d/stdin.log"
    case "$answer" in
      *'"yes"'*) echo '{"ok":true,"verb":"add","label":"pixel","outcome":"member"}' ;;
      *) echo '{"ok":true,"verb":"add","label":"pixel","outcome":"declined"}' ;;
    esac
    exit 0 ;;
  devices) cat "$d/devices.json" ;;
  requests) cat "$d/requests.json" ;;
  status) cat "$d/status.json" ;;
  *) exit 2 ;;
esac
"#;

/// Run the window's timers until `f` holds (the code's reader is a thread
/// of its own: the mock clock moves while it reads, no sleep stands in).
fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if f() {
            return;
        }
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
        std::thread::yield_now();
    }
    panic!("timed out waiting for {what}");
}

fn fake() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tl-window-own-confirm-{}", std::process::id()));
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
        std::env::set_var("TUNLION_DESKTOP_STATE", dir.join("state"));
    }
    dir
}

/// What the window wrote on the command's stdin, line by line.
fn said(d: &std::path::Path) -> Vec<String> {
    let all = std::fs::read_to_string(d.join("stdin.log")).unwrap_or_default();
    let _ = std::fs::remove_file(d.join("stdin.log"));
    all.lines().map(str::to_string).collect()
}

fn find(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

/// Let someone in > My own new device, its code made and the question on
/// screen.
fn asked() -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/this", false).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    ui.invoke_connect_device();
    find(&ui, "Show pairing code", AccessibleRole::Button).expect("the Show pairing code button").mock_single_click(PointerEventButton::Left);
    until("the question", || ui.get_sheet() == "mconfirm");
    ui
}

#[test]
fn the_person_here_answers_whether_the_device_is_theirs() {
    i_slint_backend_testing::init_no_event_loop();
    let dir = fake();
    let yes_label = "Yes: pixel is one of my devices; add it with my owner key";

    // The question, in the CLI's words: who asks, the name and the key to
    // compare with the other screen, and Yes / No.
    let ui = asked();
    assert_eq!(ui.get_confirm_ask().as_str(), "pixel asks to be one of your devices.");
    assert!(find(&ui, "NAME: pixel", AccessibleRole::Text).is_some(), "the name row");
    assert!(find(&ui, "KEY: key 81eb 37bf 5045 2ec5", AccessibleRole::Text).is_some(), "the key row");
    let words: Vec<String> = ElementHandle::find_by_accessible_label(&ui, "Compare this with the other device's screen")
        .filter_map(|e| e.accessible_label().map(|s| s.to_string()))
        .collect();
    assert!(!words.is_empty(), "the sheet says to compare with the other screen");
    assert!(find(&ui, "No: pixel is not one of my devices", AccessibleRole::Button).is_some());
    // Nothing is answered before the person answers: only "a person is here".
    let before = std::fs::read_to_string(dir.join("stdin.log")).unwrap_or_default();
    assert_eq!(before.lines().collect::<Vec<_>>(), [pop::window_model::PERSON_HERE]);

    // Yes: one yes on stdin, then the owner key's proof, then the result.
    find(&ui, yes_label, AccessibleRole::Button).expect("the Yes button").mock_single_click(PointerEventButton::Left);
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(said(&dir), [pop::window_model::PERSON_HERE, pop::window_model::answer_line(true)]);
    assert_eq!(ui.get_make_tone(), 1);
    assert_eq!(ui.get_make_line().as_str(), "They used the code. pixel is one of your devices now.");

    // No: one no; said as the person's choice, the device paired, not yours.
    let ui = asked();
    find(&ui, "No: pixel is not one of my devices", AccessibleRole::Button).expect("the No button").mock_single_click(PointerEventButton::Left);
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(said(&dir), [pop::window_model::PERSON_HERE, pop::window_model::answer_line(false)]);
    assert_eq!(ui.get_make_line().as_str(), tunlion_desktop_common::let_in::code_outcome(Some("declined"), "pixel").1);
    assert!(!ui.get_make_line().contains("another owner"));

    // Escape on the question is its No.
    let ui = asked();
    let esc: SharedString = slint::platform::Key::Escape.into();
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: esc.clone() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: esc });
    until("the result", || ui.get_sheet() == "mdone");
    assert_eq!(said(&dir), [pop::window_model::PERSON_HERE, pop::window_model::answer_line(false)]);
    let _ = std::fs::remove_dir_all(&dir);
}
