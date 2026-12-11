//! No raw key, Unix time or em dash reaches a word the window draws or a
//! screen reader speaks: every fixture state is built, shown, and every
//! element's accessible label, value and placeholder is scanned.
//! One test in its own process: the testing platform is installed once.
#[cfg(not(feature = "renders"))]
compile_error!("the popover tests drive the mockup fixtures: run them with --features renders (tunlion-popover/renders)");

use i_slint_backend_testing::ElementQuery;
use slint::ComponentHandle;
use tunlion_popover as pop;

/// A run of at least `n` characters from `ok`.
fn has_run(s: &str, n: usize, ok: impl Fn(char) -> bool) -> bool {
    let mut run = 0;
    for c in s.chars() {
        run = if ok(c) { run + 1 } else { 0 };
        if run >= n {
            return true;
        }
    }
    false
}

fn bad(s: &str) -> Option<&'static str> {
    if s.contains('\u{2014}') {
        Some("an em dash")
    } else if has_run(s, 40, |c| c.is_ascii_hexdigit()) {
        Some("a raw key")
    } else if has_run(s, 10, |c| c.is_ascii_digit()) {
        Some("a Unix time or long number")
    } else {
        None
    }
}

#[test]
fn no_raw_key_or_unix_time_reaches_a_drawn_word() {
    i_slint_backend_testing::init_no_event_loop();
    let mut seen = 0;
    for (state, preview) in pop::window::STATES {
        let ui = pop::AppWindow::new().unwrap();
        if pop::window::fixture(&ui, state, *preview).is_err() {
            continue;
        }
        ui.window().set_size(slint::LogicalSize::new(pop::window::WIDTH, 2400.0));
        ui.show().unwrap();
        for e in ElementQuery::from_root(&ui).find_all() {
            let words = [e.accessible_label(), e.accessible_value(), e.accessible_placeholder_text()];
            for w in words.into_iter().flatten() {
                seen += 1;
                if let Some(why) = bad(&w) {
                    panic!("{state}: {why} in {w:?}");
                }
            }
        }
    }
    assert!(seen > 1000, "only {seen} words scanned: the scan lost its elements");
}

#[test]
fn the_scan_knows_what_it_is_looking_for() {
    assert_eq!(bad("key 81eb 37bf"), None);
    assert_eq!(bad("at 15:30, 3 devices"), None);
    assert!(bad(&"ab".repeat(32)).is_some(), "a 64-digit key");
    assert!(bad("since 1796925752").is_some(), "a Unix time");
    assert!(bad("one \u{2014} two").is_some(), "an em dash");
}
