//! The Rules list and the composer from the keyboard alone, in the window
//! (the access brief, 7; the Hex direction: full keyboard use). Keys go to
//! the window as a person's would: Up, Down, Home, End move the cursor,
//! Return opens a rule, Escape closes it, N starts a rule; in the composer
//! the open slot's list takes Down and Return, and Escape closes.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::{Key, WindowEvent};
use slint::{ComponentHandle, Model, SharedString};
use tunlion_popover as pop;

fn key(ui: &pop::AppWindow, k: impl Into<SharedString>) {
    let text: SharedString = k.into();
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text });
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
}

#[test]
fn the_rules_list_and_the_composer_work_from_the_keyboard() {
    i_slint_backend_testing::init_no_event_loop();
    // No CLI here: a change would fail, and nothing below makes one.
    unsafe { std::env::set_var("TUNLION_DESKTOP_CLI", "/nonexistent/tunlion") };
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/rules", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    let g = ui.global::<pop::Access>();
    let keys: Vec<String> = g.get_rules().iter().map(|r| r.key.to_string()).collect();
    let first = g.get_rules().row_data(0).unwrap();

    // A press on a rule puts the keyboard on the list, at that rule.
    let row = ElementHandle::find_by_accessible_label(&ui, &first.spoken).find(|e| e.accessible_role() == Some(AccessibleRole::ListItem)).expect("the first rule's row");
    row.mock_single_click(slint::platform::PointerEventButton::Left);
    assert_eq!(g.get_focus_rule().as_str(), keys[0]);
    assert_eq!(g.get_open_rule().as_str(), keys[0], "the press opens it too");
    key(&ui, Key::Escape);
    assert_eq!(g.get_open_rule().as_str(), "", "Escape closes it");

    key(&ui, Key::DownArrow);
    assert_eq!(g.get_focus_rule().as_str(), keys[1], "Down moves to the next rule");
    key(&ui, Key::End);
    assert_eq!(g.get_focus_rule().as_str(), keys[keys.len() - 1], "End");
    key(&ui, Key::Home);
    assert_eq!(g.get_focus_rule().as_str(), keys[0], "Home");
    key(&ui, Key::UpArrow);
    assert_eq!(g.get_focus_rule().as_str(), keys[0], "Up stops at the first rule");
    key(&ui, Key::Return);
    assert_eq!(g.get_open_rule().as_str(), keys[0], "Return opens the rule under the cursor");
    key(&ui, Key::Escape);
    assert_eq!(g.get_open_rule().as_str(), "", "Escape closes it");
    assert_eq!(ui.get_sel().as_str(), "rules", "the keys stayed on the list, the sidebar did not move");

    // N starts a rule; its first slot's list takes the keyboard.
    key(&ui, "n");
    assert!(g.get_composing(), "N opens the composer");
    assert_eq!(g.get_slot(), 0, "the composer opens on Who");
    assert!(!g.get_who_picked());
    key(&ui, Key::DownArrow);
    key(&ui, Key::Return);
    assert!(g.get_who_picked(), "Down and Return picked a who");
    let who = g.get_who_choices().row_data(1).unwrap().label.to_string();
    assert!(who.starts_with(g.get_who_word().as_str()), "the second choice ({who}) is the picked one ({})", g.get_who_word());
    // Escape closes an open list, then the composer.
    for _ in 0..3 {
        if !g.get_composing() {
            break;
        }
        key(&ui, Key::Escape);
    }
    assert!(!g.get_composing(), "Escape closes the composer");
    assert_eq!(ui.get_sel().as_str(), "rules");

    // A line on a device's page shows its rule, opened, with the cursor on it.
    g.invoke_show_rule(keys[1].clone().into());
    assert_eq!(ui.get_sel().as_str(), "rules");
    assert_eq!(g.get_open_rule().as_str(), keys[1]);
    assert_eq!(g.get_focus_rule().as_str(), keys[1], "the cursor is on the rule shown");
}
