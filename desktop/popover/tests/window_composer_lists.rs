//! The composer's four lists (Who, What, Where, Until) say the same things
//! to a screen reader: each, when open, is a list named for its word, and
//! every choice in view is a list item. Who opens with the composer; each
//! pick opens the next word's list (Until is pressed open).
//!
//! What this cannot see: the platform tree (AccessKit, then AT-SPI) the
//! window hands a screen reader. The flow harness reads that one.
//!
//! One test in its own process: the testing platform is installed once.
#![cfg(unix)]
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, Model, ModelRc, SharedString};
use tunlion_popover as pop;

fn key(ui: &pop::AppWindow, k: impl Into<SharedString>) {
    let text: SharedString = k.into();
    ui.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    ui.window().dispatch_event(WindowEvent::KeyReleased { text });
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
}

/// The open list named `word`: its items' labels.
fn items(ui: &pop::AppWindow, word: &str) -> Vec<String> {
    let lists: Vec<ElementHandle> = ElementHandle::find_by_accessible_label(ui, word).filter(|e| e.accessible_role() == Some(AccessibleRole::List)).collect();
    assert_eq!(lists.len(), 1, "one list named {word}");
    lists[0]
        .query_descendants()
        .match_accessible_role(AccessibleRole::ListItem)
        .find_all()
        .iter()
        .map(|e| e.accessible_label().unwrap_or_default().to_string())
        .collect()
}

fn labels(m: ModelRc<pop::Choice>) -> Vec<String> {
    m.iter().map(|c| c.label.to_string()).collect()
}

#[test]
fn every_word_of_the_composer_lists_its_choices_the_same_way() {
    i_slint_backend_testing::init_no_event_loop();
    // No CLI here: nothing below runs one.
    unsafe { std::env::set_var("TUNLION_DESKTOP_CLI", "/nonexistent/tunlion") };
    let ui = pop::AppWindow::new().unwrap();
    pop::window::fixture(&ui, "R/rules", true).unwrap();
    ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 1400.0));
    ui.show().unwrap();
    let g = ui.global::<pop::Access>();
    ElementHandle::find_by_accessible_label(&ui, "+ Add a rule")
        .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .expect("+ Add a rule")
        .mock_single_click(PointerEventButton::Left);
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));

    let mut seen = Vec::new();
    for (word, slot) in [("Who", 0), ("What", 2), ("Where", 3), ("Until", 4)] {
        if g.get_slot() != slot {
            // Until is not opened by the pick before it: press its word.
            ElementHandle::find_by_accessible_label(&ui, &format!("{word}: {}", g.get_until_word()))
                .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
                .unwrap_or_else(|| panic!("the {word} word"))
                .mock_single_click(PointerEventButton::Left);
            i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
        }
        assert_eq!(g.get_slot(), slot, "{word}'s list is open");
        let shown = items(&ui, word);
        let choices = labels(match slot {
            0 => g.get_who_choices(),
            2 => g.get_verb_choices(),
            3 => g.get_on_choices(),
            _ => g.get_until_choices(),
        });
        assert!(!choices.is_empty(), "{word} has choices");
        // A long list scrolls: the rows in view (eight, and the edge of a
        // ninth) are the ones a reader is given, the first ones first.
        assert_eq!(shown.len(), choices.len().min(9), "{word}: every choice in view is a list item ({shown:?})");
        for (s, c) in shown.iter().zip(&choices) {
            assert!(s.starts_with(c.as_str()), "{word}: the item {s:?} reads its choice {c:?}");
        }
        seen.push(word);
        if slot != 4 {
            key(&ui, Key::Return);
        }
    }
    assert_eq!(seen, ["Who", "What", "Where", "Until"]);
}
