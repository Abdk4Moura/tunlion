//! The sidebar keys work on every page, whatever was visited before: Let
//! someone in keeps its path's state in the window's `sheet` while it is
//! left, and that state is not a sheet over the window, so Up and Down still
//! walk the sidebar afterwards. And a page change that drops the control
//! holding the keyboard lands it on a defined place (the window's land()),
//! so the next shortcut works without a Tab.
//!
//! One test drives the window (the testing platform is installed once in
//! this process); the other reads the .slint sources.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementQuery};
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

#[test]
fn the_sidebar_keys_work_after_let_someone_in() {
    i_slint_backend_testing::init_no_event_loop();
    // No CLI here: nothing below runs one.
    unsafe { std::env::set_var("TUNLION_DESKTOP_CLI", "/nonexistent/tunlion") };
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/this", false).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1200.0));
    ui.show().unwrap();
    settle();

    // A fresh window: Down walks Requests, Rules, Groups.
    key(&ui, "1", true);
    assert_eq!(ui.get_sel().as_str(), "requests", "Ctrl+1");
    key(&ui, Key::DownArrow, false);
    assert_eq!(ui.get_sel().as_str(), "rules", "Down from Requests");
    key(&ui, Key::DownArrow, false);
    assert_eq!(ui.get_sel().as_str(), "groups", "Down from Rules");

    // Up to Let someone in: it opens on a path, a state of the page.
    key(&ui, "1", true);
    key(&ui, Key::UpArrow, false);
    assert_eq!(ui.get_sel().as_str(), "letin", "Up from Requests");
    assert_ne!(ui.get_sheet().as_str(), "", "Let someone in shows a path");
    // Down from the page itself.
    key(&ui, Key::DownArrow, false);
    assert_eq!(ui.get_sel().as_str(), "requests", "Down from Let someone in");

    // The flow check's path: Ctrl+1, Up, Ctrl+1, Down.
    key(&ui, Key::UpArrow, false);
    assert_eq!(ui.get_sel().as_str(), "letin");
    key(&ui, "1", true);
    assert_eq!(ui.get_sel().as_str(), "requests", "Ctrl+1 from Let someone in");
    key(&ui, Key::DownArrow, false);
    assert_eq!(ui.get_sel().as_str(), "rules", "Down after Let someone in was visited");
    key(&ui, "2", true);
    key(&ui, Key::UpArrow, false);
    assert_eq!(ui.get_sel().as_str(), "groups", "Up from Activity after Let someone in was visited");

    // A press on one of the page's paths puts the keyboard on it; the page
    // change that drops it lands the keyboard, and the next shortcut works.
    key(&ui, Key::UpArrow, false);
    key(&ui, Key::UpArrow, false);
    key(&ui, Key::UpArrow, false);
    assert_eq!(ui.get_sel().as_str(), "letin");
    let another = ElementQuery::from_root(&ui)
        .match_descendants()
        .match_accessible_role(AccessibleRole::RadioButton)
        .find_all()
        .into_iter()
        .find(|e| e.accessible_label().is_some_and(|l| l.starts_with("Another person")))
        .expect("the Another person path");
    another.mock_single_click(PointerEventButton::Left);
    settle();
    assert_eq!(ui.get_sheet().as_str(), "sheet", "Another person is picked");
    key(&ui, "1", true);
    assert_eq!(ui.get_sel().as_str(), "requests", "Ctrl+1 with the path pressed");
    key(&ui, "3", true);
    assert_eq!(ui.get_sel().as_str(), "rules", "Ctrl+3 right after the page that had the keyboard was left");
    key(&ui, Key::DownArrow, false);
    assert_eq!(ui.get_sel().as_str(), "groups", "Down on Rules");

    // A sheet over the window does hold the arrows: the page stays under it.
    ui.set_sheet("rename".into());
    settle();
    key(&ui, Key::DownArrow, false);
    assert_eq!(ui.get_sel().as_str(), "groups", "Down under the rename sheet");
    key(&ui, Key::Escape, false);
    assert_eq!(ui.get_sheet().as_str(), "", "Escape closes the rename sheet");
    key(&ui, Key::DownArrow, false);
    assert_eq!(ui.get_sel().as_str(), "activity", "Down once the sheet is closed");
}

/// Whether a sheet covers the window is one decision, covered(): the arrow
/// keys and the sheet's scrim read it. A second test of `sheet` against ""
/// in the key handler is how Let someone in's page state got read as a
/// sheet and the arrows stopped.
#[test]
fn the_window_reads_one_rule_for_a_covering_sheet() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/ui/window.slint")).unwrap();
    let stale: Vec<usize> = src
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("sheet == \"\"") || l.contains("sheet != \"\""))
        .map(|(n, _)| n + 1)
        .collect();
    assert!(stale.is_empty(), "window.slint tests `sheet` against \"\" (a Let someone in state is not a sheet; use covered()): lines {stale:?}");
    let defs = src.matches("pure function covered()").count();
    assert_eq!(defs, 1, "covered() is defined once");
    assert!(src.contains("if root.covered(): Rectangle"), "the scrim over the window is drawn by covered()");
}
