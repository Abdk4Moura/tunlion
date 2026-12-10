//! The window's keyboard map (ACCESSIBILITY-WALK.md): Ctrl or Cmd with 1,
//! 2 and a comma move between Requests, Activity and Settings; the arrows
//! walk the sidebar; Escape closes a sheet. One test in its own process:
//! the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use slint::platform::{Key, WindowEvent};
use slint::ComponentHandle;
use tunlion_popover as pop;

fn press(ui: &pop::AppWindow, text: impl Into<slint::SharedString> + Clone, ctrl: bool) {
    // The testing backend has no modifier state of its own: hold Control
    // around the key the way a keyboard does.
    if ctrl {
        ui.window().dispatch_event(WindowEvent::KeyPressed { text: Key::Control.into() });
    }
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone().into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: text.into() });
    if ctrl {
        ui.window().dispatch_event(WindowEvent::KeyReleased { text: Key::Control.into() });
    }
}

#[test]
fn the_keyboard_moves_between_pages() {
    i_slint_backend_testing::init_no_event_loop();
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/this", false).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1200.0));
    ui.show().unwrap();
    assert_eq!(ui.get_sel().as_str(), "this");

    press(&ui, "1", true);
    assert_eq!(ui.get_sel().as_str(), "requests", "Ctrl+1");
    press(&ui, "2", true);
    assert_eq!(ui.get_sel().as_str(), "activity", "Ctrl+2");
    press(&ui, ",", true);
    assert_eq!(ui.get_sel().as_str(), "settings", "Ctrl+comma");
    // The number alone is not a shortcut.
    press(&ui, "1", false);
    assert_eq!(ui.get_sel().as_str(), "settings", "1 alone does nothing");
}
