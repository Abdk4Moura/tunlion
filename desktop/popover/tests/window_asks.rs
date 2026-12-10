//! The window's ask cards and pages, driven through the real `AppWindow`
//! filled from the fixture (fixtures/window.json), with the testing
//! backend's simulated input and accessibility actions:
//! - picking a length writes nothing; only Accept answers, and the answer
//!   is the request's own (`requests approve ID --allow CAP --for LEN`, or
//!   for a signed request `requests approve HEX --for LEN -y`);
//! - Return never presses Accept; Space does;
//! - "No end" is two steps in place;
//! - an ask for another device never offers a plain Accept;
//! - the curated Settings rows: "Accept files without asking" is absent until
//!   auto-accept lands; a switch writes its key;
//! - Fleet is absent without an owner key here, not disabled;
//! - every button says what it does to a screen reader.
//!
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use slint::ComponentHandle;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use std::cell::RefCell;
use std::rc::Rc;
use tunlion_popover as pop;

fn by(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn button(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    by(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}

fn key(ui: &pop::AppWindow, k: impl Into<slint::SharedString> + Clone) {
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: k.clone().into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: k.into() });
}

#[derive(Default)]
struct Calls {
    accept: Vec<i32>,
    no_end: Vec<i32>,
    decline: Vec<i32>,
    set: Vec<(String, String)>,
}

fn spy(ui: &pop::AppWindow) -> Rc<RefCell<Calls>> {
    let calls: Rc<RefCell<Calls>> = Rc::default();
    let c = calls.clone();
    ui.on_accept_ask(move |k| c.borrow_mut().accept.push(k));
    let c = calls.clone();
    ui.on_accept_no_end(move |k| c.borrow_mut().no_end.push(k));
    let c = calls.clone();
    ui.on_decline_ask(move |k| c.borrow_mut().decline.push(k));
    let c = calls.clone();
    ui.on_set_value(move |k, v, _, _| c.borrow_mut().set.push((k.into(), v.into())));
    calls
}

fn show(ui: &pop::AppWindow) {
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 2400.0));
    ui.show().unwrap();
}

#[test]
fn asks_answer_only_on_accept_and_never_on_return() {
    i_slint_backend_testing::init_no_event_loop();

    // Requests, from a notification for studio's ask (id 7, folders).
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "B/notif", false).unwrap();
    show(&ui);
    let calls = spy(&ui);

    // Picking a length: the chevron opens the lengths, a choice changes the
    // button's words. Nothing is answered.
    button(&ui, "Change how long studio gets folders, now 1 hour").invoke_accessible_default_action();
    let week = by(&ui, "7 days", AccessibleRole::ListItem).expect("the lengths, open");
    week.invoke_accessible_default_action();
    assert!(calls.borrow().accept.is_empty() && calls.borrow().decline.is_empty(), "a pick answered");
    let accept = button(&ui, "Accept studio for folders for 7 days");
    assert_eq!(accept.accessible_enabled(), Some(true));
    // What Accept would run: the request's own answer, with the length picked.
    assert_eq!(
        st.borrow().answer_argv(7, true, false).unwrap(),
        ["requests", "approve", "7", "--allow", "mount", "--for", "7d"],
        "Accept writes the request answer"
    );
    assert_eq!(st.borrow().answer_argv(7, false, false).unwrap(), ["requests", "deny", "7"]);

    // Return on the focused Accept does nothing; Space presses it.
    accept.mock_single_click(PointerEventButton::Left);
    assert_eq!(calls.borrow().accept, [7], "a click accepts");
    calls.borrow_mut().accept.clear();
    key(&ui, Key::Return);
    assert!(calls.borrow().accept.is_empty(), "Return pressed Accept");
    key(&ui, " ");
    assert_eq!(calls.borrow().accept, [7], "Space presses the focused button");

    // jane (a person) asks for a shell: one inline warning, and No end is
    // two steps in place.
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "B/person", false).unwrap();
    show(&ui);
    let calls = spy(&ui);
    assert!(by(&ui, "A shell lets jane do anything you can on this Mac.", AccessibleRole::Text).is_some(), "the inline warning");
    button(&ui, "Change how long jane gets shell, now 1 hour").invoke_accessible_default_action();
    by(&ui, "No end", AccessibleRole::ListItem).unwrap().invoke_accessible_default_action();
    button(&ui, "Accept jane for shell with no end").invoke_accessible_default_action();
    assert!(calls.borrow().accept.is_empty() && calls.borrow().no_end.is_empty(), "the first step answered");
    // Return never presses "Yes, no end"; only the second, explicit press
    // does, and only that press grants no end.
    let yes = button(&ui, "Yes, jane keeps shell with no end");
    yes.mock_single_click(PointerEventButton::Left);
    assert_eq!(calls.borrow().no_end, [8], "a click on Yes");
    calls.borrow_mut().no_end.clear();
    key(&ui, Key::Return);
    assert!(calls.borrow().no_end.is_empty() && calls.borrow().accept.is_empty(), "Return pressed Yes, no end");
    yes.invoke_accessible_default_action();
    assert_eq!(calls.borrow().no_end, [8]);
    assert!(calls.borrow().accept.is_empty(), "Yes, no end is not a plain Accept");
    assert_eq!(st.borrow().answer_argv(8, true, false), None, "a single press granted no end");
    assert_eq!(st.borrow().answer_argv(8, true, true).unwrap(), ["requests", "approve", "8", "--allow", "shell", "--for", "never"]);

    // dvps asks for a shell on studio (a signed request, #964's shape): the
    // owner answers it with proof, which this window cannot give yet, so a
    // live window shows no card for it at all (no button that cannot act).
    // Only a --preview render draws it, as the mockup does: the focused
    // proof button primary and enabled. Pressed there, it answers nothing.
    assert!(pop::window::fixture(&pop::AppWindow::new().unwrap(), "B/other", false).is_err(), "B/other renders only as a preview");
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/notif", false).unwrap();
    show(&ui);
    assert!(
        !ui_buttons(&ui).any(|e| e.accessible_label().is_some_and(|l| l.starts_with("Confirm with Touch ID"))),
        "a live window shows another device's request"
    );
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "B/other", true).unwrap();
    show(&ui);
    let calls = spy(&ui);
    assert!(by(&ui, "Accept dvps for shell for 1 hour", AccessibleRole::Button).is_none());
    let proof = ui_buttons(&ui)
        .find(|e| e.accessible_label().is_some_and(|l| l.starts_with("Confirm with Touch ID: dvps gets shell")))
        .expect("the owner-proof button, in the preview");
    assert_eq!(proof.accessible_enabled(), Some(true), "the preview's proof button, as the mockup draws it");
    assert!(by(&ui, "Touch ID from this window is not available yet.", AccessibleRole::Text).is_none());
    let key_of_signed = 1 << 24;
    assert_eq!(st.borrow().answer_argv(key_of_signed, true, false), None, "another device's request is not answered here");
    assert!(calls.borrow().accept.is_empty());

    // Settings: the curated rows.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/settings", false).unwrap();
    show(&ui);
    let calls = spy(&ui);
    assert!(by(&ui, "Accept files without asking", AccessibleRole::Combobox).is_none(), "auto-accept has not landed: no row that does nothing");
    by(&ui, "Unpack received archives", AccessibleRole::Switch).unwrap().invoke_accessible_default_action();
    assert_eq!(calls.borrow().set, [("auto-extract".to_string(), "off".to_string())]);
    // Stepping the Connection select writes nothing; a choice does.
    calls.borrow_mut().set.clear();
    let conn = by(&ui, "Connection", AccessibleRole::Combobox).unwrap();
    conn.invoke_accessible_increment_action();
    assert!(calls.borrow().set.is_empty(), "a step wrote");
    conn.invoke_accessible_default_action();
    by(&ui, "Never use the relay", AccessibleRole::ListItem).unwrap().invoke_accessible_default_action();
    assert_eq!(calls.borrow().set, [("relay".to_string(), "never".to_string())]);
    // Open a shell in (Q4): the system default first, a choice from the list
    // is the window's own preference, not a CLI setting.
    let picked: Rc<RefCell<Vec<String>>> = Rc::default();
    let p = picked.clone();
    ui.on_set_terminal(move |v| p.borrow_mut().push(v.into()));
    calls.borrow_mut().set.clear();
    let term = by(&ui, "Open a shell in", AccessibleRole::Combobox).expect("the terminal row");
    assert_eq!(term.accessible_value().as_deref(), Some("System default"));
    term.invoke_accessible_increment_action();
    assert!(picked.borrow().is_empty(), "a step wrote");
    term.invoke_accessible_default_action();
    by(&ui, "GNOME Terminal", AccessibleRole::ListItem).expect("a terminal found here").invoke_accessible_default_action();
    assert_eq!(*picked.borrow(), ["gnome-terminal"]);
    assert!(calls.borrow().set.is_empty(), "no `tunlion set` for a window preference");
    // Fleet is in the sidebar: this Mac holds a live owner key.
    assert!(by(&ui, "Fleet", AccessibleRole::Tab).is_some());

    // Let someone in, in a live build: a code for another device needs owner
    // proof, which has not landed, so there is no device to pick and no
    // proof button; and no copy row for a command that does not exist.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "C/sheet", false).unwrap();
    show(&ui);
    assert!(by(&ui, "On which device", AccessibleRole::Combobox).is_none(), "a picker with nothing else to pick");
    assert!(!ui_buttons(&ui).any(|e| e.accessible_label().is_some_and(|l| l.starts_with("Confirm with Touch ID"))));
    assert!(by(&ui, "tl pair --long-code --for 1h", AccessibleRole::Text).is_none(), "no copy row for a command that does not exist");
    assert!(pop::window::fixture(&pop::AppWindow::new().unwrap(), "C/remote", false).is_err(), "C/remote renders only as a preview");

    // The code sheet: both chips sit inside the sheet, at both renders' code
    // lengths (C/code; C/rcode is the same sheet for dvps).
    for state in ["C/code", "C/rcode"] {
        let ui = pop::AppWindow::new().unwrap();
        pop::window::fixture(&ui, state, true).unwrap();
        show(&ui);
        let sheet = by(&ui, "Let someone in", AccessibleRole::Groupbox).expect("the sheet");
        let right = sheet.absolute_position().x + sheet.size().width;
        let code = ui.get_sheet_code();
        for chip in [code.to_string(), format!("tl join {code}")] {
            let c = by(&ui, &chip, AccessibleRole::Text).unwrap_or_else(|| panic!("{state}: no chip {chip:?}"));
            let end = c.absolute_position().x + c.size().width;
            assert!(end <= right - 20.0, "{state}: {chip:?} ends at {end}, past the sheet's right edge {right}");
        }
    }

    // C/ended: after End now the page and the sidebar say kim holds nothing,
    // with when it ended, beside the toast.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "C/ended", true).unwrap();
    show(&ui);
    assert_eq!(ui.get_toast().as_str(), "Ended kim's access to this Mac.");
    let kim = slint::Model::iter(&ui.get_side()).map(|i| i.device).find(|d| d.name == "kim").expect("kim in the sidebar");
    assert_eq!((kim.line.as_str(), kim.chip.as_str()), ("nothing here", ""));
    let line = slint::Model::row_data(&ui.get_device_lines(), 0).unwrap();
    assert_eq!((line.caps.as_str(), line.chip.as_str()), ("nothing", ""));
    assert!(line.extra.starts_with("ended "), "{:?}", line.extra);
    assert_eq!(ui.get_grant_line(), -1, "End now and Extend for an ended grant");

    // Extend under Ending soon is ready wherever the grants are read, live
    // or preview (B/ending, B/other), as the mockup draws it.
    for (state, preview) in [("B/ending", false), ("B/notif", false), ("B/other", true), ("B/touch", true)] {
        let ui = pop::AppWindow::new().unwrap();
        pop::window::fixture(&ui, state, preview).unwrap();
        show(&ui);
        assert_eq!(button(&ui, "Extend 1 hour").accessible_enabled(), Some(true), "{state}");
    }

    // Every button says what it does.
    for state in ["A/pop", "A/menu", "A/this", "A/settings", "A/adv", "A/sam", "B/notif", "C/sheet", "A/fleet"] {
        let ui = pop::AppWindow::new().unwrap();
        pop::window::fixture(&ui, state, false).unwrap();
        show(&ui);
        for b in ui_buttons(&ui) {
            let l = b.accessible_label().unwrap_or_default();
            assert!(!l.trim().is_empty(), "{state}: a button with no name");
        }
    }

    // Without a live owner key here, Fleet is absent (not disabled).
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "A/pop", false).unwrap();
    show(&ui);
    ui.set_fleet_here(false);
    assert!(by(&ui, "Fleet", AccessibleRole::Tab).is_none());
    drop(st);
}

fn ui_buttons(ui: &pop::AppWindow) -> impl Iterator<Item = ElementHandle> {
    ElementQuery::from_root(ui).match_accessible_role(AccessibleRole::Button).find_all().into_iter()
}
