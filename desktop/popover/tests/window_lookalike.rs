//! A look-alike device: "studio" plus a zero-width space draws as "studio",
//! but the device view's "Turn lockdown off" hands the window the row's KEY
//! (the whole name), never the drawn name, so the real studio's Touch ID
//! prompt never appears for the look-alike.
//!
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::ComponentHandle;
use std::cell::RefCell;
use std::rc::Rc;
use tunlion_popover as pop;

#[test]
fn turn_lockdown_off_addresses_the_rows_own_device() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/pop", false).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 2400.0));
    ui.show().unwrap();
    let got: Rc<RefCell<Vec<String>>> = Rc::default();
    let g = got.clone();
    ui.on_lockdown_off(move |d| g.borrow_mut().push(d.to_string()));
    for (key, drawn) in [("studio\u{200b}", "studio"), ("studio", "studio")] {
        let mut d = ui.get_device();
        d.key = key.into();
        d.name = drawn.into();
        ui.set_device(d);
        ui.set_device_lock(true);
        ui.set_lock_busy(false);
        let label = format!("Turn lockdown off on {drawn}, with {}", ui.get_proof());
        let b = ElementHandle::find_by_accessible_label(&ui, &label)
            .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
            .unwrap_or_else(|| panic!("no button {label:?}"));
        b.invoke_accessible_default_action();
        assert_eq!(got.borrow().last().map(String::as_str), Some(key), "the button addressed another device than its row");
    }
    assert_eq!(*got.borrow(), ["studio\u{200b}", "studio"]);
}
