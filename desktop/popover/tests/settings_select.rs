//! The settings editor's select for an enum key (`relay`, `l3-mode`, ...)
//! writes only when a choice is made: a click or Enter in its list, or
//! Save. Stepping through the choices (Up and Down, or a screen reader's
//! increment and decrement) moves the pick and writes nothing, since every
//! write runs `tunlion set` and is applied to the running daemon.
//!
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::ComponentHandle;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use std::cell::RefCell;
use std::rc::Rc;
use tunlion_popover as pop;

fn select(ui: &pop::AppWindow) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, "relay")
        .find(|e| e.accessible_role() == Some(AccessibleRole::Combobox))
        .expect("the relay select, with its editor open")
}

fn choice(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, label)
        .find(|e| e.accessible_role() == Some(AccessibleRole::ListItem))
        .unwrap_or_else(|| panic!("the choice {label} in the open list"))
}

fn key(ui: &pop::AppWindow, k: Key) {
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: k.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: k.into() });
}

#[test]
fn stepping_an_enum_select_writes_nothing_until_a_choice_or_save() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = pop::AppWindow::new().unwrap();
    // Settings, with Advanced open and relay's editor open (the mockup's A/adv).
    pop::window::fixture(&ui, "A/adv", false).unwrap();
    ui.set_page_y(0.0);
    // Tall enough that the open editor is on screen for the clicks.
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 3000.0));
    ui.show().unwrap();
    let writes: Rc<RefCell<Vec<(String, String)>>> = Rc::default();
    {
        let w = writes.clone();
        ui.on_set_value(move |k, v, _device, _strength| w.borrow_mut().push((k.into(), v.into())));
    }
    let sel = select(&ui);
    assert_eq!(sel.accessible_value().as_deref(), Some("auto"), "the fixture's value");

    // A screen reader's increment and decrement.
    sel.invoke_accessible_increment_action();
    assert!(writes.borrow().is_empty(), "one step wrote: {:?}", writes.borrow());
    assert_eq!(select(&ui).accessible_value().as_deref(), Some("always"), "the pick moved");
    select(&ui).invoke_accessible_increment_action();
    assert_eq!(select(&ui).accessible_value().as_deref(), Some("never"));
    select(&ui).invoke_accessible_decrement_action();
    assert_eq!(select(&ui).accessible_value().as_deref(), Some("always"));
    assert!(writes.borrow().is_empty(), "stepping wrote: {:?}", writes.borrow());

    // The keyboard: a click focuses the field and opens its list; Down and
    // Up step; Enter closes the list.
    select(&ui).mock_single_click(PointerEventButton::Left);
    assert_eq!(select(&ui).accessible_expanded(), Some(true), "the list is open");
    key(&ui, Key::DownArrow);
    assert_eq!(select(&ui).accessible_value().as_deref(), Some("never"), "Down stepped");
    key(&ui, Key::UpArrow);
    key(&ui, Key::UpArrow);
    assert_eq!(select(&ui).accessible_value().as_deref(), Some("auto"), "Up stepped");
    key(&ui, Key::DownArrow);
    key(&ui, Key::Return);
    assert_eq!(select(&ui).accessible_expanded(), Some(false), "Enter closed the list");
    assert!(writes.borrow().is_empty(), "the keyboard wrote: {:?}", writes.borrow());

    // A stepped pick is written by Save, once.
    let save = ElementHandle::find_by_accessible_label(&ui, "Save relay").next().expect("Save, for a pick that differs");
    save.invoke_accessible_default_action();
    assert_eq!(*writes.borrow(), [("relay".to_string(), "always".to_string())]);

    // A choice from the list is written, once.
    writes.borrow_mut().clear();
    select(&ui).invoke_accessible_default_action();
    choice(&ui, "never").invoke_accessible_default_action();
    assert_eq!(*writes.borrow(), [("relay".to_string(), "never".to_string())]);
}
