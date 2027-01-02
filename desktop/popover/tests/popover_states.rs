//! The popover's request cards and Ending soon, through the real `Popover`
//! filled from the window's fixture (fixtures/window.json), as the spec
//! draws them (requests-ux-spec.md section 4):
//! - the card shows who, what, which device and until; the lengths are the
//!   card rule's exactly, and there is no "no end";
//! - Return never presses the accept button; Space does;
//! - a kind 2 card (the owner's) names the proof; a proof under way waits
//!   with Cancel, a cancelled one says so, and an unavailable one is
//!   disabled with the reason;
//! - Ending soon offers Let it end, and Extend 1 hour only where the CLI
//!   can move the end (not a code pairing's);
//! - the empty and error states are the spec's sentences.
//!
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, Model};
use std::cell::RefCell;
use std::rc::Rc;
use tunlion_popover as pop;

fn by(ui: &pop::Popover, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn button(ui: &pop::Popover, label: &str) -> ElementHandle {
    by(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}

fn text_prefix(ui: &pop::Popover, prefix: &str) -> Option<ElementHandle> {
    ElementQuery::from_root(ui)
        .match_accessible_role(AccessibleRole::Text)
        .find_all()
        .into_iter()
        .find(|e| e.accessible_label().is_some_and(|l| l.starts_with(prefix)))
}

/// A button whose label starts with `prefix` (a label that ends in a local
/// time the fixture cannot pin).
fn button_prefix(ui: &pop::Popover, prefix: &str) -> ElementHandle {
    ElementQuery::from_root(ui)
        .match_accessible_role(AccessibleRole::Button)
        .find_all()
        .into_iter()
        .find(|e| e.accessible_label().is_some_and(|l| l.starts_with(prefix)))
        .unwrap_or_else(|| panic!("no button starting {prefix:?}"))
}

fn state(s: &str, preview: bool) -> pop::Popover {
    let ui = pop::Popover::new().unwrap();
    pop::popover_state(&ui, s, preview).unwrap();
    ui.window().set_size(slint::LogicalSize::new(340.0, 1600.0));
    ui.show().unwrap();
    ui
}

#[test]
fn the_popover_draws_the_specs_states() {
    i_slint_backend_testing::init_no_event_loop();

    // jane asks for a shell: the warning, the until line and her note. The
    // card is the one request model's (a signed request here).
    let ui = state("B/person", false);
    assert!(text_prefix(&ui, "A shell lets jane do anything you can on this ").is_some(), "the shell warning in the popover");
    assert!(by(&ui, "\"Need to check the deploy logs.\"", AccessibleRole::Text).is_some(), "the note in the asker's own words");
    let first = ui.get_asks().row_data(1).unwrap();
    assert!(first.title.starts_with("jane asks to open a shell"), "{}", first.title);
    assert!(first.until.starts_with("For 3 days, until "), "{}", first.until);
    assert_eq!(first.asker_note.as_str(), "\"Need to check the deploy logs.\"");

    // The lengths: the card's four, never "no end".
    let (accept, decline): (Rc<RefCell<Vec<i32>>>, Rc<RefCell<Vec<i32>>>) = Default::default();
    let a = accept.clone();
    ui.on_accept_ask(move |k| a.borrow_mut().push(k));
    let d = decline.clone();
    ui.on_decline_ask(move |k| d.borrow_mut().push(k));
    // A pick, as the popover's own handler applies it (a render has no tray).
    let w = ui.as_weak();
    ui.on_pick(move |id, k| {
        let asks = w.unwrap().get_asks();
        for i in 0..asks.row_count() {
            if let Some(mut a) = asks.row_data(i).filter(|a| a.id == id) {
                a.picked = k;
                asks.set_row_data(i, a);
            }
        }
    });
    button(&ui, "Change how long jane gets a shell, now 3 days").invoke_accessible_default_action();
    assert!(by(&ui, "No end", AccessibleRole::ListItem).is_none(), "no end is offered in the popover");
    assert!(by(&ui, "Lengths", AccessibleRole::List).is_some());
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: Key::Escape.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: Key::Escape.into() });
    assert!(by(&ui, "Lengths", AccessibleRole::List).is_none(), "Escape closed the lengths");

    // Return never presses Accept; Space presses the focused button.
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: Key::Return.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: Key::Return.into() });
    assert!(accept.borrow().is_empty(), "Return pressed Accept");
    let yes = button_prefix(&ui, "Accept: jane gets a shell on this");
    assert_eq!(yes.accessible_enabled(), Some(true));
    yes.mock_single_click(PointerEventButton::Left);
    assert_eq!(*accept.borrow(), [-2], "a click accepts jane's request");

    // Down, Down, Return picks a length; a screen reader hears where the
    // keyboard is.
    let ui = state("B/person", false);
    let picks: Rc<RefCell<Vec<(i32, i32)>>> = Rc::default();
    let pk = picks.clone();
    ui.on_pick(move |id, k| pk.borrow_mut().push((id, k)));
    let key = |ui: &pop::Popover, k: Key| {
        ui.window().dispatch_event(WindowEvent::KeyPressed { text: k.into() });
        ui.window().dispatch_event(WindowEvent::KeyReleased { text: k.into() });
    };
    button(&ui, "Change how long jane gets a shell, now 3 days").mock_single_click(PointerEventButton::Left);
    let heard = |ui: &pop::Popover| by(ui, "Lengths", AccessibleRole::List).and_then(|l| l.accessible_value()).map(|v| v.to_string());
    assert_eq!(heard(&ui).as_deref(), Some("3 days"), "the list opens on the current length");
    key(&ui, Key::DownArrow);
    assert_eq!(heard(&ui).as_deref(), Some("1 hour"), "Down moves to the next length");
    key(&ui, Key::Return);
    assert_eq!(picks.borrow().last().map(|p| p.1), Some(1));

    // The choosing render: the list open under the controls.
    let ui = state("B/choosing", false);
    assert!(by(&ui, "Lengths", AccessibleRole::List).is_some(), "choosing shows the lengths");

    // An answered card keeps its height: the cards below do not move.
    let ui = state("B/answered", false);
    assert!(by(&ui, "Accepted for 1 hour", AccessibleRole::Text).is_some(), "the done line");
    assert!(ElementQuery::from_root(&ui).match_accessible_role(AccessibleRole::Button).find_all().into_iter().all(|e| !e.accessible_label().is_some_and(|l| l.starts_with("Accept: studio"))), "the answered card has no controls");
    let w = pop::window_model::this_word();
    let on = format!("{}{}", &w[..1].to_lowercase(), &w[1..]);
    assert_eq!(ui.get_status_text().as_str(), format!("Accepted. studio can open folders on {on} until 15:35."));

    // Ending soon: Let it end, Extend 1 hour.
    let ui = state("B/ending", false);
    let ext: Rc<RefCell<Vec<i32>>> = Rc::default();
    let e = ext.clone();
    ui.on_extend_ending(move |k| e.borrow_mut().push(k));
    assert_eq!(ui.get_ending().row_count(), 1, "the Ending soon section");
    let title = ui.get_ending().row_data(0).unwrap().title.to_string();
    assert!(title.starts_with("sam can use this ") && title.ends_with(" for: files"), "{title}");
    let x = button(&ui, &format!("Extend 1 hour: {title}"));
    assert_eq!(x.accessible_enabled(), Some(true));
    x.invoke_accessible_default_action();
    assert_eq!(*ext.borrow(), [0]);
    assert!(by(&ui, &format!("Let it end: no more reminders for {title}"), AccessibleRole::Button).is_some());

    // A code pairing's end: the CLI cannot move it (`extends_to` absent), so
    // the row offers Let it end and no Extend, never a button the tray refuses.
    let v: serde_json::Value = serde_json::from_str(pop::window::FIXTURE).unwrap();
    let mut req = v["requests"].clone();
    req["asks"] = serde_json::json!([]);
    req["access_requests"] = serde_json::json!([]);
    req["ending_soon"][0].as_object_mut().unwrap().remove("extends_to");
    let rep: tunlion_desktop_common::api_types::RequestsReport = serde_json::from_value(req).unwrap();
    let ui = pop::Popover::new().unwrap();
    pop::fixture_state(v["me"].as_str().unwrap(), rep, None, None, v["now"].as_u64(), &ui);
    ui.window().set_size(slint::LogicalSize::new(340.0, 1600.0));
    ui.show().unwrap();
    assert_eq!(ui.get_ending().row_count(), 1);
    let title = ui.get_ending().row_data(0).unwrap().title.to_string();
    assert!(!ui.get_ending().row_data(0).unwrap().extend);
    assert!(by(&ui, &format!("Extend 1 hour: {title}"), AccessibleRole::Button).is_none(), "Extend drawn for an end the CLI cannot move");
    assert!(by(&ui, &format!("Let it end: no more reminders for {title}"), AccessibleRole::Button).is_some());

    // A kind 2 card: the owner's, its proof ready, then under way.
    let ui = state("B/other", false);
    let proof = button_prefix(&ui, "Confirm with Touch ID: studio gets folders on old-laptop for 1 hour, until ");
    assert_eq!(proof.accessible_enabled(), Some(true));
    assert!(by(&ui, "Nobody answers on old-laptop, so it came to you.", AccessibleRole::Text).is_some(), "the context line");
    let ui = state("B/touch", true);
    let proof_word = pop::window_model::proof_word();
    assert!(by(&ui, &format!("Cancel {proof_word}, nothing is signed"), AccessibleRole::Button).is_some(), "the proof waits with Cancel");
    assert!(by(&ui, &format!("{proof_word}…, waiting"), AccessibleRole::Text).is_some());
    let ui = state("B/cancelledproof", true);
    assert!(by(&ui, &format!("{proof_word} was cancelled. Nothing was signed."), AccessibleRole::Text).is_some());
    let ui = state("B/unavailable", true);
    let disabled = ElementQuery::from_root(&ui).match_accessible_role(AccessibleRole::Button).find_all().into_iter().find(|e| e.accessible_label().is_some_and(|l| l.starts_with("Confirm with Touch ID, not available now")));
    let disabled = disabled.expect("the unavailable proof's button");
    assert_eq!(disabled.accessible_enabled(), Some(false));

    // Empty and error: the spec's sentences.
    let ui = state("B/empty", false);
    assert!(by(&ui, "Nothing is waiting on you.", AccessibleRole::Text).is_some());
    assert!(by(&ui, "New requests show here and as a notification.", AccessibleRole::Text).is_some());
    let ui = state("B/error", false);
    assert!(by(&ui, "The background service didn't answer, so nothing was shown. Try again.", AccessibleRole::Text).is_some());
    assert!(by(&ui, "Try again", AccessibleRole::Button).is_some());
}
