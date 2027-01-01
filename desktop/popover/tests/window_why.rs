//! What the window says it knows, on screen: an offline device's page names
//! when it was last seen, a known failure or that the reason is not known,
//! and one step; "Who can do what here" opens to the devices by name and
//! the rule behind the line, and Show the rule opens it on the Rules page; a
//! router's networks say who may use them, its exit grants can be revoked,
//! this device's exit node in use shows with Turn off, and granting an exit
//! defaults to No, keep off.
//!
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::{ComponentHandle, Model};
use tunlion_popover as pop;

fn window(state: &str) -> pop::AppWindow {
    window_as(state, false)
}

fn window_as(state: &str, preview: bool) -> pop::AppWindow {
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, state, preview).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 2400.0));
    ui.show().unwrap();
    ui
}

fn text_shown(ui: &pop::AppWindow, text: &str) -> bool {
    ElementHandle::find_by_accessible_label(ui, text).next().is_some()
}

#[test]
fn the_window_shows_what_it_knows_and_where_it_comes_from() {
    i_slint_backend_testing::init_no_event_loop();

    // Never seen from here, nothing known: says so, with one step.
    let ui = window("A/offlinenever");
    assert_eq!(ui.get_reach().as_str(), "old-laptop hasn't been seen from this Mac.");
    assert!(!ui.get_offline_known());
    assert_eq!(ui.get_offline_why().as_str(), "Why is not known: this Mac has had no word from it.");
    assert_eq!(ui.get_offline_next().as_str(), "Open tunlion on old-laptop.");
    assert!(text_shown(&ui, "Next: Open tunlion on old-laptop."), "the step is not on screen");

    // Seen, and its last link refused: the known failure and its step.
    let ui = window("A/offlinewhy");
    assert!(ui.get_reach().starts_with("Last seen from this Mac "), "{}", ui.get_reach());
    assert!(ui.get_offline_known());
    assert!(ui.get_offline_why().starts_with("This Mac refused its last link with old-laptop at "), "{}", ui.get_offline_why());
    assert!(ui.get_offline_why().ends_with(": it did not run the link key exchange."), "{}", ui.get_offline_why());
    assert_eq!(ui.get_offline_next().as_str(), "Update tunlion on old-laptop and open it.");

    // An online device has no offline lines.
    let ui = window("A/pop");
    assert_eq!((ui.get_offline_why().as_str(), ui.get_offline_next().as_str()), ("", ""));

    // "your devices" opens to the devices by name and the rule behind it.
    let ui = window("A/thiswhy");
    let files = ui.get_here_lines().row_data(0).unwrap();
    assert_eq!(files.label.as_str(), "Send files");
    assert_eq!(files.who.row_data(0).unwrap().name.as_str(), "your devices");
    assert_eq!(files.holders.as_str(), "Who: dvps, media-pc, nas, old-laptop, sam, studio");
    assert_eq!(files.rules.row_count(), 1);
    assert_eq!(files.rules.row_data(0).unwrap().text.as_str(), "@all may send files to @all");
    let show = ElementHandle::find_by_accessible_label(&ui, "Show the rule: @all may send files to @all")
        .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .expect("the rule's link on screen");
    show.invoke_accessible_default_action();
    assert_eq!(ui.get_sel().as_str(), "rules");
    assert_eq!(ui.global::<pop::Access>().get_open_rule().as_str(), "4f1c");
    // A closed line shows no names until it is opened.
    let ui = window("A/this");
    assert_eq!(ui.get_here_open().as_str(), "");
    let open = ElementHandle::find_by_accessible_label(&ui, "Show who and why for Send files")
        .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .expect("Send files opens");
    open.invoke_accessible_default_action();
    assert_eq!(ui.get_here_open().as_str(), "transfer");

    // A router's page: each network with who may use it, from the rules,
    // and its exit node grants, each with Revoke, which asks first.
    let ui = window_as("R/routegrants", true);
    let a = ui.global::<pop::Access>();
    let nets: Vec<(String, String)> = (0..a.get_dev_routes().row_count()).map(|i| a.get_dev_routes().row_data(i).unwrap()).map(|r| (r.words.to_string(), r.state.to_string())).collect();
    assert_eq!(nets[0], ("192.168.1.0/24 (eth0)".to_string(), "Shared with 2 devices".to_string()));
    assert!(nets.iter().any(|n| n.0 == "10.20.0.0/16 (eth1)" && n.1 == "Not shared"), "{nets:?}");
    assert!(nets.iter().any(|n| n.0 == "Exit node" && n.1 == "Granted"), "{nets:?}");
    assert_eq!(a.get_dev_exits().row_count(), 1);
    let x = a.get_dev_exits().row_data(0).unwrap();
    assert_eq!((x.rule.as_str(), x.who.as_str()), ("9a1f", "work-macbook-pro"));
    ElementHandle::find_by_accessible_label(&ui, "Revoke work-macbook-pro using studio as exit node")
        .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .expect("Revoke on the exit grant")
        .invoke_accessible_default_action();
    assert_eq!(a.get_ask_key().as_str(), "9a1f", "Revoke asks first");

    // This Mac: the exit node in use, as the core reports it, with Turn off;
    // its Use row says In use, never claimed elsewhere.
    let ui = window_as("R/exituse", true);
    assert_eq!(ui.get_here_exit().as_str(), "studio");
    assert!(text_shown(&ui, "Exit node in use: studio"));
    let a = ui.global::<pop::Access>();
    let uses: Vec<(String, String)> = (0..a.get_dev_uses().row_count()).map(|i| a.get_dev_uses().row_data(i).unwrap()).map(|u| (u.words.to_string(), u.state.to_string())).collect();
    assert!(uses.iter().any(|u| u.0 == "Use studio as exit node" && u.1 == "In use"), "{uses:?}");
    assert!(uses.iter().any(|u| u.0.starts_with("Use studio's network 192.168.1.0/24") && u.1 == "Granted"), "{uses:?}");
    assert!(uses.iter().any(|u| u.0.starts_with("Use studio's network 10.20.0.0/16") && u.1.is_empty()), "{uses:?}");

    // Granting an exit: "No, keep off" is the default answer.
    let ui = window_as("R/routeexit", true);
    let keep = ElementHandle::find_by_accessible_label(&ui, "No, keep off").find(|e| e.accessible_role() == Some(AccessibleRole::Button)).expect("No, keep off");
    keep.invoke_accessible_default_action();
    assert!(!ui.global::<pop::Access>().get_composing(), "No, keep off closes the composer, nothing granted");
}
