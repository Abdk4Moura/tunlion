//! A sheet that closes hands the keyboard back to the page underneath: the
//! press (or key) that closed it focused a control the sheet took away with
//! it, and with nothing focused the window's shortcuts went nowhere until
//! Tab. Closed with the pointer and with the keyboard, the composer and the
//! rename sheet; after each, Ctrl+1..4 and Ctrl+comma work at once.
//!
//! One test drives the window (the testing platform is installed once in
//! this process); the other reads the .slint sources.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, SharedString};
use tunlion_popover as pop;

fn settle() {
    // Change handlers (the window's land) run with the timers.
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
}

fn key(ui: &pop::AppWindow, text: impl Into<SharedString>, ctrl: bool) {
    let text: SharedString = text.into();
    if ctrl {
        ui.window().dispatch_event(WindowEvent::KeyPressed { text: Key::Control.into() });
    }
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text });
    if ctrl {
        ui.window().dispatch_event(WindowEvent::KeyReleased { text: Key::Control.into() });
    }
    settle();
}

fn click(ui: &pop::AppWindow, label: &str) {
    let b = ElementHandle::find_by_accessible_label(ui, label)
        .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .unwrap_or_else(|| panic!("a button {label:?}"));
    b.mock_single_click(PointerEventButton::Left);
    settle();
}

#[test]
fn closing_a_sheet_gives_the_keyboard_back_to_the_page() {
    i_slint_backend_testing::init_no_event_loop();
    // No CLI here: nothing below runs one.
    unsafe { std::env::set_var("TUNLION_DESKTOP_CLI", "/nonexistent/tunlion") };
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/rules", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    settle();
    let g = ui.global::<pop::Access>();
    assert_eq!(ui.get_sel().as_str(), "rules");

    // The composer, opened and closed with the pointer.
    click(&ui, "+ Add a rule");
    assert!(g.get_composing(), "+ Add a rule opens the composer");
    click(&ui, "Cancel");
    assert!(!g.get_composing(), "Cancel closes it");
    key(&ui, "1", true);
    assert_eq!(ui.get_sel().as_str(), "requests", "Ctrl+1 right after Cancel was clicked");

    // The composer closed with the keyboard: Escape in its open list,
    // then in the sentence.
    key(&ui, "3", true);
    assert_eq!(ui.get_sel().as_str(), "rules", "Ctrl+3");
    click(&ui, "+ Add a rule");
    assert!(g.get_composing());
    for _ in 0..3 {
        if !g.get_composing() {
            break;
        }
        key(&ui, Key::Escape, false);
    }
    assert!(!g.get_composing(), "Escape closes it");
    key(&ui, "4", true);
    assert_eq!(ui.get_sel().as_str(), "groups", "Ctrl+4 right after Escape closed the composer");

    // The rename sheet over the window, closed with the pointer.
    key(&ui, ",", true);
    assert_eq!(ui.get_sel().as_str(), "settings", "Ctrl+comma");
    ui.set_sheet("rename".into());
    settle();
    click(&ui, "Cancel");
    assert_eq!(ui.get_sheet().as_str(), "", "Cancel closes the rename sheet");
    key(&ui, "2", true);
    assert_eq!(ui.get_sel().as_str(), "activity", "Ctrl+2 right after the rename sheet's Cancel was clicked");
}

/// One place asks for the landing: the window's land(), on a sheet closing.
/// A second writer would be a second rule for where the keyboard goes.
#[test]
fn only_the_window_asks_the_keyboard_to_land() {
    let ui = concat!(env!("CARGO_MANIFEST_DIR"), "/ui");
    let lib = concat!(env!("CARGO_MANIFEST_DIR"), "/../ui-slint");
    let mut writers = Vec::new();
    let mut dirs = vec![std::path::PathBuf::from(ui), std::path::PathBuf::from(lib)];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.extension().is_some_and(|x| x == "slint") {
                let text = std::fs::read_to_string(&p).unwrap();
                for (n, line) in text.lines().enumerate() {
                    let l = line.trim();
                    if l.starts_with("Landing.asked") && l.contains('=') {
                        writers.push(format!("{}:{}", p.display(), n + 1));
                    }
                }
            }
        }
    }
    assert_eq!(writers.len(), 1, "Landing.asked is set only by the window's land(): {writers:?}");
    assert!(writers[0].contains("window.slint"), "{writers:?}");
}
