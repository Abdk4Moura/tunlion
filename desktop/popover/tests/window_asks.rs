//! The window's request cards and pages, driven through the real `AppWindow`
//! filled from the fixture (fixtures/window.json), with the testing
//! backend's simulated input and accessibility actions:
//! - the card shows who, what, which device and until; the lengths are the
//!   card rule's exactly (requests-ux-spec.md 2.2), and there is no "no
//!   end";
//! - picking a length writes nothing; only Accept answers, and the answer
//!   is the request's own (`requests approve HEX --for LEN -y` for a signed
//!   request, or the consent store's own argv);
//! - Return never presses Accept; Space does;
//! - a kind 2 card names the owner proof, and is answered with its own id;
//! - the asker's waiting line names who has the request, and Withdraw is
//!   `requests deny HEX -y`;
//! - the refused page offers "Ask for 1 hour";
//! - the curated Settings rows, Fleet, and every button's screen-reader
//!   name, as before.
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

fn by(ui: &pop::AppWindow, label: &str, role: AccessibleRole) -> Option<ElementHandle> {
    ElementHandle::find_by_accessible_label(ui, label).find(|e| e.accessible_role() == Some(role))
}

fn button(ui: &pop::AppWindow, label: &str) -> ElementHandle {
    by(ui, label, AccessibleRole::Button).unwrap_or_else(|| panic!("no button {label:?}"))
}

fn text_prefix(ui: &pop::AppWindow, prefix: &str) -> Option<ElementHandle> {
    ElementQuery::from_root(ui)
        .match_accessible_role(AccessibleRole::Text)
        .find_all()
        .into_iter()
        .find(|e| e.accessible_label().is_some_and(|l| l.starts_with(prefix)))
}

fn button_prefix(ui: &pop::AppWindow, prefix: &str) -> ElementHandle {
    ui_buttons(ui)
        .find(|e| e.accessible_label().is_some_and(|l| l.starts_with(prefix)))
        .unwrap_or_else(|| panic!("no button starting {prefix:?}"))
}

fn key(ui: &pop::AppWindow, k: impl Into<slint::SharedString> + Clone) {
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: k.clone().into() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text: k.into() });
}

#[derive(Default)]
struct Calls {
    accept: Vec<i32>,
    decline: Vec<i32>,
    withdraw: Vec<i32>,
    ask_again: Vec<i32>,
    ask_hour: i32,
    set: Vec<(String, String)>,
}

fn spy(ui: &pop::AppWindow) -> Rc<RefCell<Calls>> {
    let calls: Rc<RefCell<Calls>> = Rc::default();
    let c = calls.clone();
    ui.on_accept_ask(move |k| c.borrow_mut().accept.push(k));
    let c = calls.clone();
    ui.on_decline_ask(move |k| c.borrow_mut().decline.push(k));
    let c = calls.clone();
    ui.on_withdraw(move |k| c.borrow_mut().withdraw.push(k));
    let c = calls.clone();
    ui.on_ask_again(move |k| c.borrow_mut().ask_again.push(k));
    let c = calls.clone();
    ui.on_ask_for_hour(move || c.borrow_mut().ask_hour += 1);
    let c = calls.clone();
    ui.on_set_value(move |k, v, _, _| c.borrow_mut().set.push((k.into(), v.into())));
    calls
}

fn show(ui: &pop::AppWindow) {
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 2400.0));
    ui.show().unwrap();
}

/// The first signed request's key in the window's fixture.
const FIRST: i32 = 1 << 24;

#[test]
fn requests_answer_only_on_accept_and_never_on_return() {
    i_slint_backend_testing::init_no_event_loop();

    // Requests, from a notification for studio's folders request.
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "B/notif", false).unwrap();
    show(&ui);
    let calls = spy(&ui);

    // Picking a length: the chevron opens the lengths, a choice changes the
    // button's words. Nothing is answered.
    button(&ui, "Change how long studio gets folders, now 1 hour").invoke_accessible_default_action();
    let week = by(&ui, "7 days", AccessibleRole::ListItem).expect("the lengths, open");
    week.invoke_accessible_default_action();
    assert!(by(&ui, "No end", AccessibleRole::ListItem).is_none(), "no end is not offered");
    assert!(calls.borrow().accept.is_empty() && calls.borrow().decline.is_empty(), "a pick answered");
    let accept = button_prefix(&ui, "Accept: studio gets folders on this");
    assert_eq!(accept.accessible_enabled(), Some(true));
    // What Accept would run: the request's own answer, with the length picked.
    assert_eq!(
        st.borrow().answer_argv(FIRST, true).unwrap(),
        ["requests", "approve", "7f3a9c1e04ab0000000000000000000000000000000000000000000000000000", "--for", "7d", "-y"],
        "Accept writes the request answer"
    );
    assert_eq!(st.borrow().answer_argv(FIRST, false).unwrap(), ["requests", "deny", "7f3a9c1e04ab0000000000000000000000000000000000000000000000000000", "-y"]);

    // Return on the focused Accept does nothing; Space presses it.
    accept.mock_single_click(PointerEventButton::Left);
    assert_eq!(calls.borrow().accept, [FIRST], "a click accepts");
    calls.borrow_mut().accept.clear();
    key(&ui, Key::Return);
    assert!(calls.borrow().accept.is_empty(), "Return pressed Accept");
    key(&ui, " ");
    assert_eq!(calls.borrow().accept, [FIRST], "Space presses the focused button");

    // jane (a person) asks for a shell: one inline warning, her note, and
    // the until line.
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "B/person", false).unwrap();
    show(&ui);
    assert!(text_prefix(&ui, "A shell lets jane do anything you can on this ").is_some(), "the inline warning");
    assert!(by(&ui, "\"Need to check the deploy logs.\"", AccessibleRole::Text).is_some(), "the asker's note");
    let card = ui.get_asks().row_data(1).unwrap();
    assert!(card.until.starts_with("For 3 days, until "), "{}", card.until);
    assert_eq!(st.borrow().answer_argv(FIRST + 1, true).unwrap(), ["requests", "approve", "b20d64a7c1003da2c682a39fc85a63a0ea3832cfe4420290aec6afbcadf3e901", "--for", "3d", "-y"]);

    // A device that joined with a key asks to be one of yours: the CLI's
    // title, a field for the number it shows (never shown here), Decline,
    // and an Approve that waits for a number.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/joinask", false).unwrap();
    show(&ui);
    assert_eq!(ui.get_joins().row_count(), 1);
    let j = ui.get_joins().row_data(0).unwrap();
    assert_eq!(j.title.as_str(), "Make device key 81eb 37bf, named \"jane-laptop\", one of your devices");
    assert!(by(&ui, "The number the device shows", AccessibleRole::TextInput).is_some(), "the number field");
    assert_eq!(button(&ui, "Decline").accessible_enabled(), Some(true));
    assert_eq!(button_prefix(&ui, "Approve").accessible_enabled(), Some(false), "no number typed yet");

    // A kind 2 card: another device's request, answered as the owner with
    // its own id; the card names the proof and says why it came here.
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "B/other", false).unwrap();
    show(&ui);
    assert!(by(&ui, "Nobody answers on old-laptop, so it came to you.", AccessibleRole::Text).is_some(), "the context line");
    let proof = button_prefix(&ui, "Confirm with Touch ID: studio gets folders on old-laptop");
    assert_eq!(proof.accessible_enabled(), Some(true));
    assert_eq!(st.borrow().answer_argv(FIRST + 3, true).unwrap(), ["requests", "approve", "4c8d2e10f7a20000000000000000000000000000000000000000000000000000", "--for", "1h", "-y"]);
    let calls = spy(&ui);
    proof.mock_single_click(PointerEventButton::Left);
    assert_eq!(calls.borrow().accept, [FIRST + 3], "the owner's card answers its request");

    // The owner override: the target can answer itself, or the owner does.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/override", false).unwrap();
    show(&ui);
    assert!(by(&ui, "studio can answer this itself, or you confirm as the owner.", AccessibleRole::Text).is_some());
    assert!(button_prefix(&ui, "Confirm with Touch ID: dvps gets a shell on studio").accessible_enabled() == Some(true));

    // The asker's own request, waiting: one line naming who has it, and
    // Withdraw, which is the request's deny.
    let ui = pop::AppWindow::new().unwrap();
    let st = pop::window::fixture(&ui, "A/askwait", false).unwrap();
    show(&ui);
    assert!(by(&ui, "Waiting for studio to accept.", AccessibleRole::Text).is_some(), "the waiting line");
    let calls = spy(&ui);
    button(&ui, "Withdraw").mock_single_click(PointerEventButton::Left);
    assert_eq!(calls.borrow().withdraw, [FIRST + 4]);
    assert_eq!(st.borrow().answer_argv(FIRST + 4, false).unwrap(), ["requests", "deny", "a1100b7c9e00e6df52c007fb40334536cae0fb359076ad26e4e155ac32024802", "-y"]);

    // The refused page offers Ask for 1 hour, which files the request.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/ask", true).unwrap();
    show(&ui);
    assert!(by(&ui, "You can't open a shell on media-pc yet.", AccessibleRole::Text).is_some());
    let calls = spy(&ui);
    button(&ui, "Ask for 1 hour").mock_single_click(PointerEventButton::Left);
    assert_eq!(calls.borrow().ask_hour, 1);

    // The asker's accepted and declined outcomes are sentences with the
    // device that answered; only a declined shell offers Ask again.
    for (state, text) in [
        ("A/askok", "nas accepted."),
        ("A/askno", "jane declined. Nothing was granted."),
    ] {
        let ui = pop::AppWindow::new().unwrap();
        pop::window::fixture(&ui, state, false).unwrap();
        show(&ui);
        assert!(ElementQuery::from_root(&ui).match_accessible_role(AccessibleRole::Text).find_all().into_iter().any(|e| e.accessible_label().is_some_and(|l| l.starts_with(text))), "{state}: {text}");
        assert_eq!(by(&ui, "Ask again", AccessibleRole::Button).is_some(), state == "A/askno", "{state}");
    }

    // Empty and error: the spec's sentences, and Try again.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/empty", false).unwrap();
    show(&ui);
    assert!(by(&ui, "Nothing is waiting on you.", AccessibleRole::Text).is_some());
    assert!(by(&ui, "New requests show here and as a notification.", AccessibleRole::Text).is_some());
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/error", false).unwrap();
    show(&ui);
    assert!(by(&ui, "The background service didn't answer, so nothing was shown. Try again.", AccessibleRole::Text).is_some());
    assert!(by(&ui, "Try again", AccessibleRole::Button).is_some());

    // The proof's own states (a preview: the CLI runs the proof): under way
    // with Cancel, a cancelled line, the proof unavailable with its reason.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/touch", true).unwrap();
    show(&ui);
    let proof_word = pop::window_model::proof_word();
    assert!(by(&ui, &format!("{proof_word}…, waiting"), AccessibleRole::Text).is_some());
    assert!(by(&ui, &format!("Cancel {proof_word}, nothing is signed"), AccessibleRole::Button).is_some());
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/cancelledproof", true).unwrap();
    show(&ui);
    assert!(by(&ui, &format!("{proof_word} was cancelled. Nothing was signed."), AccessibleRole::Text).is_some());
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "B/unavailable", true).unwrap();
    show(&ui);
    let b = button_prefix(&ui, "Confirm with Touch ID, not available now");
    assert_eq!(b.accessible_enabled(), Some(false));

    // Settings: the curated rows.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "A/settings", false).unwrap();
    show(&ui);
    let calls = spy(&ui);
    assert!(by(&ui, "Accept files without asking", AccessibleRole::Combobox).is_none(), "auto-accept has not landed: no row that does nothing");
    by(&ui, "Unpack received archives", AccessibleRole::Switch).unwrap().invoke_accessible_default_action();
    assert_eq!(calls.borrow().set, [("auto-extract".to_string(), "off".to_string())]);
    calls.borrow_mut().set.clear();
    let conn = by(&ui, "Connection", AccessibleRole::Combobox).unwrap();
    conn.invoke_accessible_increment_action();
    assert!(calls.borrow().set.is_empty(), "a step wrote");
    conn.invoke_accessible_default_action();
    by(&ui, "Never use the relay", AccessibleRole::ListItem).unwrap().invoke_accessible_default_action();
    assert_eq!(calls.borrow().set, [("relay".to_string(), "never".to_string())]);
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
    assert!(by(&ui, "Fleet", AccessibleRole::Tab).is_some());

    // Let someone in, in a live build: no device picker, no proof button.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "C/sheet", false).unwrap();
    show(&ui);
    assert!(by(&ui, "On which device", AccessibleRole::Combobox).is_none(), "a picker with nothing else to pick");
    assert!(pop::window::fixture(&pop::AppWindow::new().unwrap(), "C/remote", false).is_err(), "C/remote renders only as a preview");

    // The code sheet: both chips sit inside the sheet.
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

    // C/ended: after End now the page and the sidebar say kim holds nothing.
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "C/ended", true).unwrap();
    show(&ui);
    assert_eq!(ui.get_toast().as_str(), "Ended kim's access to this Mac.");
    let kim = slint::Model::iter(&ui.get_side()).map(|i| i.device).find(|d| d.name == "kim").expect("kim in the sidebar");
    assert_eq!((kim.line.as_str(), kim.chip.as_str()), ("nothing here", ""));

    // Extend under Ending soon is ready wherever the grants are read.
    for (state, preview) in [("B/ending", false), ("B/notif", false), ("B/other", false)] {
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
