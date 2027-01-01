//! The Settings page's exit node row: None, then the routers whose exit
//! route this device holds (`l3.exits.allowed` of `status --json`), the one
//! in use marked. A choice from its list writes `tunlion set exit-node`:
//! a router's name, or `none` for None.
//!
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::{ComponentHandle, Model};
use std::cell::RefCell;
use std::rc::Rc;
use tunlion_popover as pop;

fn select(ui: &pop::AppWindow) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, "Exit node")
        .find(|e| e.accessible_role() == Some(AccessibleRole::Combobox))
        .expect("the exit node select")
}

fn choice(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, label)
        .find(|e| e.accessible_role() == Some(AccessibleRole::ListItem))
        .unwrap_or_else(|| panic!("the choice {label} in the open list"))
}

#[test]
fn the_exit_node_row_picks_from_the_granted_exits_and_writes_the_setting() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = pop::AppWindow::new().unwrap();
    // Settings; the fixture's status holds studio (in use) and dvps.
    pop::window::fixture(&ui, "A/settings", false).unwrap();
    ui.set_page_y(0.0);
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 3000.0));
    ui.show().unwrap();
    let writes: Rc<RefCell<Vec<(String, String)>>> = Rc::default();
    {
        let w = writes.clone();
        ui.on_set_value(move |k, v, _device, _strength| w.borrow_mut().push((k.into(), v.into())));
    }
    assert!(ui.get_exit_live());
    let labels: Vec<String> = ui.get_exit_choices().iter().map(|c| c.label.to_string()).collect();
    assert_eq!(labels, ["None", "studio (in use)", "dvps"]);
    assert_eq!(ui.get_set_exit(), 1, "the one in use is picked");
    assert_eq!(ui.get_exit_sub().as_str(), "Internet traffic goes out through studio.");
    assert_eq!(select(&ui).accessible_value().as_deref(), Some("studio (in use)"));

    // A router from the list writes its name.
    select(&ui).invoke_accessible_default_action();
    choice(&ui, "dvps").invoke_accessible_default_action();
    assert_eq!(*writes.borrow(), [("exit-node".to_string(), "dvps".to_string())]);

    // None writes `none`.
    writes.borrow_mut().clear();
    select(&ui).invoke_accessible_default_action();
    choice(&ui, "None").invoke_accessible_default_action();
    assert_eq!(*writes.borrow(), [("exit-node".to_string(), "none".to_string())]);
}
