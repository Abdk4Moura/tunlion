//! The popover's ask cards and Ending soon, through the real `Popover`
//! filled from the window's fixture (fixtures/window.json), as the mockup
//! draws them:
//! - "No end" is two steps in place, as in the window: the first press only
//!   changes the card, Return never presses "Yes, no end", and only that
//!   second press reaches `accept-no-end` (the one way the tray grants no
//!   end, common::answer::plan);
//! - Ending soon offers Let it end and Extend 1 hour;
//! - another device's request (#964) is drawn only in a --preview render,
//!   its proof button ready, and the proof under way waits with Cancel.
//!
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use slint::{ComponentHandle, Model};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use std::cell::RefCell;
use std::rc::Rc;
use tunlion_popover as pop;

fn by(ui: &pop::Popover, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn button(ui: &pop::Popover, label: &str) -> ElementHandle {
    by(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}

fn state(s: &str, preview: bool) -> pop::Popover {
    let ui = pop::Popover::new().unwrap();
    pop::popover_state(&ui, s, preview).unwrap();
    ui.window().set_size(slint::LogicalSize::new(340.0, 1600.0));
    ui.show().unwrap();
    ui
}

#[test]
fn the_popover_draws_the_mockups_states() {
    i_slint_backend_testing::init_no_event_loop();

    // jane asks for a shell: the warning, though the popover does not know
    // who jane is (it fails safe); studio's folders ask has none.
    let ui = state("B/person", false);
    assert!(by(&ui, "A shell lets jane do anything you can on this Mac.", AccessibleRole::Text).is_some() || by(&ui, "A shell lets jane do anything you can on this computer.", AccessibleRole::Text).is_some(), "the shell warning in the popover");
    assert_eq!(ui.get_asks().row_data(0).unwrap().warn.as_str(), "", "no warning on a folders ask");
    // No end, then Accept, then Yes.
    let (accept, no_end): (Rc<RefCell<Vec<i32>>>, Rc<RefCell<Vec<i32>>>) = Default::default();
    let a = accept.clone();
    ui.on_accept_ask(move |k| a.borrow_mut().push(k));
    let n = no_end.clone();
    ui.on_accept_no_end(move |k| n.borrow_mut().push(k));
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
    button(&ui, "Change how long jane gets shell, now 1 hour").invoke_accessible_default_action();
    by(&ui, "No end", AccessibleRole::ListItem).expect("No end, offered in the popover").invoke_accessible_default_action();
    button(&ui, "Accept jane for shell with no end").invoke_accessible_default_action();
    assert!(accept.borrow().is_empty() && no_end.borrow().is_empty(), "the first press answered");
    let yes = button(&ui, "Yes, jane keeps shell with no end");
    assert!(by(&ui, "Cancel, keep jane's ask waiting", AccessibleRole::Button).is_some());
    yes.mock_single_click(PointerEventButton::Left);
    assert_eq!(*no_end.borrow(), [8]);
    no_end.borrow_mut().clear();
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: Key::Return.into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: Key::Return.into() });
    assert!(no_end.borrow().is_empty() && accept.borrow().is_empty(), "Return pressed Yes, no end");

    // The keyboard picks a length too: the chevron takes Return, the list
    // opens with the keyboard on the current length, Down steps, Return
    // chooses, and Escape closes it without choosing.
    let ui = state("B/person", false);
    let picks: Rc<RefCell<Vec<(i32, i32)>>> = Rc::default();
    let pk = picks.clone();
    ui.on_pick(move |id, k| pk.borrow_mut().push((id, k)));
    let key = |ui: &pop::Popover, k: Key| {
        ui.window().dispatch_event(WindowEvent::KeyPressed { text: k.into() });
        ui.window().dispatch_event(WindowEvent::KeyReleased { text: k.into() });
    };
    let chev = button(&ui, "Change how long jane gets shell, now 1 hour");
    chev.mock_single_click(PointerEventButton::Left);
    assert!(by(&ui, "Lengths", AccessibleRole::List).is_some(), "a click opens the lengths");
    key(&ui, Key::Escape);
    assert!(by(&ui, "Lengths", AccessibleRole::List).is_none(), "Escape closed the lengths");
    assert!(picks.borrow().is_empty(), "Escape chose a length");
    // The chevron keeps the keyboard: Return opens the list again.
    key(&ui, Key::Return);
    assert!(by(&ui, "Lengths", AccessibleRole::List).is_some(), "Return on the chevron opens the lengths");
    // A screen reader hears where the keyboard is: the list's value is
    // the row it is on, and that row is the selected item.
    let heard = |ui: &pop::Popover| by(ui, "Lengths", AccessibleRole::List).and_then(|l| l.accessible_value()).map(|v| v.to_string());
    let selected = |ui: &pop::Popover| {
        ElementQuery::from_root(ui)
            .match_accessible_role(AccessibleRole::ListItem)
            .find_all()
            .into_iter()
            .filter(|e| e.accessible_item_selected() == Some(true))
            .filter_map(|e| e.accessible_label().map(|l| l.to_string()))
            .collect::<Vec<_>>()
    };
    let first = heard(&ui);
    assert_eq!(first.as_deref(), Some("1 hour"), "the list opens on the current length, and says so");
    key(&ui, Key::DownArrow);
    let then = heard(&ui);
    assert_ne!(then, first, "Down changes what the reader hears");
    assert_eq!(then.as_deref(), Some("Today"), "Down moves to the next length");
    assert_eq!(selected(&ui), vec!["Today".to_string()], "the keyboard's row is the selected item");
    key(&ui, Key::DownArrow);
    key(&ui, Key::Return);
    assert_eq!(picks.borrow().last().map(|p| p.1), Some(2), "Down, Down, Return picks the third length: {:?}", picks.borrow());
    assert!(by(&ui, "Lengths", AccessibleRole::List).is_none(), "choosing closed the lengths");

    // An answered ask keeps its height: the asks below do not move under
    // the pointer (the shell warning and the note stay).
    // popover_bench's three asks: jane's shell (with its warning) first.
    let ui = pop::Popover::new().unwrap();
    let rep: tunlion_desktop_common::api_types::RequestsReport = serde_json::from_str(r#"{"api_version":1,"asks":[
        {"ago":"1m ago","capability":"shell","id":3,"peer":"jane"},
        {"ago":"4m ago","capability":"transfer","id":4,"peer":"phone","wants":"3d"},
        {"ago":"9m ago","capability":"mount","id":5,"peer":"web","wants":"never"}],
        "devices":{"online":2,"total":4},"ending_soon":[],"ok":true,"verb":"requests"}"#).unwrap();
    pop::fixture_state("bench", rep, Some(3), None, None, &ui);
    ui.window().set_size(slint::LogicalSize::new(340.0, 1600.0));
    ui.show().unwrap();
    let below: Vec<(String, f32)> = ElementQuery::from_root(&ui)
        .match_accessible_role(AccessibleRole::Button)
        .find_all()
        .into_iter()
        .filter_map(|e| Some((e.accessible_label()?.to_string(), e.absolute_position().y)))
        .collect();
    let asks = ui.get_asks();
    // An ask with a warning or a note, and an ask below it.
    let i = (0..asks.row_count()).find(|&i| asks.row_data(i).is_some_and(|a| a.warn != "" || a.note != "")).expect("an ask with a warning or a note");
    assert!(i + 1 < asks.row_count(), "an ask below it");
    let mut first = asks.row_data(i).unwrap();
    let peer = first.peer.to_string();
    let its_y = below.iter().filter(|(l, _)| l.contains(peer.as_str())).map(|(_, y)| *y).fold(f32::MIN, f32::max);
    let warn = first.warn.to_string();
    first.done = "Accepted for 1 hour".into();
    asks.set_row_data(i, first);
    if !warn.is_empty() {
        assert!(by(&ui, &warn, AccessibleRole::Text).is_none(), "an answered ask's warning is not read again");
    }
    let others: Vec<_> = below.iter().filter(|(l, y)| !l.contains(peer.as_str()) && *y > its_y).collect();
    assert!(others.iter().any(|(l, _)| l.starts_with("Accept ")), "an ask below to watch: {others:?}");
    for (label, y) in others {
        let now = by(&ui, label, AccessibleRole::Button).map(|e| e.absolute_position().y);
        assert_eq!(now, Some(*y), "{label} moved when the first ask was answered");
    }

    // The noend render: the second step, in place.
    let ui = state("B/noend", false);
    assert!(by(&ui, "Yes, jane keeps shell with no end", AccessibleRole::Button).is_some(), "pop-noend shows the second step");

    // Receive now has not landed: no button for it in a live popover.
    let receive = ElementQuery::from_root(&ui).match_accessible_role(AccessibleRole::Button).find_all().into_iter().filter(|e| e.accessible_label().is_some_and(|l| l.starts_with("Receiv"))).count();
    assert_eq!(receive, 0, "a Receive now that cannot act");
    assert!(ElementQuery::from_root(&ui).match_accessible_role(AccessibleRole::Button).find_all().into_iter().any(|e| e.accessible_label().is_some_and(|l| l.starts_with("Send"))), "the query finds the footer's buttons");

    // Ending soon: Let it end, Extend 1 hour.
    let ui = state("B/ending", false);
    let ext: Rc<RefCell<Vec<i32>>> = Rc::default();
    let e = ext.clone();
    ui.on_extend_ending(move |k| e.borrow_mut().push(k));
    assert_eq!(ui.get_ending().row_count(), 1, "the Ending soon section");
    // "this Mac", "this computer": the OS's word for this device.
    let title = ui.get_ending().row_data(0).unwrap().title.to_string();
    assert!(title.starts_with("sam can use this ") && title.ends_with(" for: files"), "{title}");
    let x = button(&ui, &format!("Extend 1 hour: {title}"));
    assert_eq!(x.accessible_enabled(), Some(true));
    x.invoke_accessible_default_action();
    assert_eq!(*ext.borrow(), [0]);
    assert!(by(&ui, &format!("Let it end: no more reminders for {title}"), AccessibleRole::Button).is_some());

    // Another device's request: preview only; the proof ready, then under way.
    assert!(pop::popover_state(&pop::Popover::new().unwrap(), "B/other", false).is_err(), "B/other renders only as a preview");
    let ui = state("B/other", true);
    let proof = button(&ui, "Confirm with Touch ID: dvps gets shell for 1 hour");
    assert_eq!(proof.accessible_enabled(), Some(true));
    let ui = state("B/touch", true);
    assert!(by(&ui, "Confirm with Touch ID: dvps gets shell for 1 hour", AccessibleRole::Button).is_none(), "the proof is under way");
    assert!(by(&ui, "Cancel", AccessibleRole::Button).is_some());
}
