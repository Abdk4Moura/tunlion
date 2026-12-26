//! A refused pairing code reads the same on every surface: the sentences live
//! in `filament-pair`'s `pair_words`, the browser reads the JSON made from
//! them, and no other file spells them. Regenerate the JSON with
//! `cargo test -p filament-pair print_pair_words -- --ignored --nocapture`.

use filament_pair::pair_words::{remedy, seen, table_json, ALL};

#[test]
fn the_browsers_table_is_the_one_table() {
    let checked_in = tunlion_source_scan::workspace_read("frontend/src/lib/pairWords.json");
    assert_eq!(tunlion_source_scan::lf(&checked_in), table_json(), "frontend/src/lib/pairWords.json is out of date");
}

/// Sentences are spelled once. No other Rust file carries one, and the browser
/// page spells none: it looks them up in the JSON.
#[test]
fn no_other_file_spells_a_pair_error_sentence() {
    let mut stray = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.ends_with("pair_words.rs") || rel.contains("source-guards") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for f in ALL {
            // What was seen, and what to do: neither is spelled elsewhere.
            for part in [seen(f), remedy(f)] {
                let lead = part.split(". ").next().unwrap_or(part);
                if prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains(lead)) {
                    stray.push(format!("{rel}: {lead}"));
                }
            }
        }
        let in_code = |needle: &str| prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains(needle));
        if in_code("fn pair_error_sentence") || in_code("codes burn after one use") {
            stray.push(format!("{rel}: its own pair-error words"));
        }
    }
    assert!(stray.is_empty(), "these spell pairing-refusal words themselves: {stray:?}");
}

#[test]
fn the_browser_page_looks_the_words_up() {
    let page = tunlion_source_scan::workspace_read("frontend/src/lib/useTunlion.js");
    assert!(page.contains("pairWords.json"), "the page must import the table");
    for f in ALL {
        for part in [seen(f), remedy(f)] {
            let lead = part.split(". ").next().unwrap_or("");
            assert!(!page.contains(lead), "the page spells a refusal sentence itself: {lead}");
        }
    }
    for old in ["may be mistyped, expired, or already used", "left before you paired", "that code is not valid"] {
        assert!(!page.contains(old), "old browser wording left in the page: {old}");
    }
}

/// A refused code reaches the feedback typed (`{ failure, text }`): the
/// feedback picks its action by the key and never reads the sentence.
#[test]
fn the_feedback_is_keyed_by_the_failure_not_matched_on_the_sentence() {
    let feedback = tunlion_source_scan::workspace_read("frontend/src/ui/codeFeedback.js");
    assert!(feedback.contains("ps.failure"), "codeFeedback must read the typed failure");
    let page = tunlion_source_scan::workspace_read("frontend/src/lib/useTunlion.js");
    assert!(page.contains("failure: pairFailureKey("), "the hook must set the typed failure on a pair-error");
    // No pattern in the feedback is one of the table's words: nothing there
    // classifies a refusal by its sentence.
    for f in ALL {
        for part in [seen(f), remedy(f)] {
            let lead = part.split(". ").next().unwrap_or(part);
            assert!(!feedback.contains(lead), "codeFeedback spells a table sentence: {lead}");
        }
    }
}

/// A ceremony's waiting line is progress: it goes through `ui::progress` (never
/// under an open prompt, one line in place on a terminal), and the ceremony
/// takes it down when it is decided. `say` would leave it in the scrollback,
/// under a question, once per message.
#[test]
fn the_waiting_line_is_progress_not_a_say() {
    let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/pair_cmd.rs"));
    let at = text.find("to confirm this is one of its owner's devices").expect("the waiting line");
    let call = &text[at.saturating_sub(200)..at];
    assert!(call.contains("ui::progress(") && !call.contains("ui::say("), "the waiting line is said with ui::say: {call}");
    assert!(text.contains("ui::progress_end()"), "the ceremony never takes its progress line down");
}

/// A pairing that stopped short says so with its own steps ("to finish it:").
/// `ui::caution` is the remove verb's block and its steps are headed "to
/// actually remove it:", which reads as nonsense under a pairing.
#[test]
fn a_pairing_shortfall_is_not_worded_as_a_removal() {
    let text = tunlion_source_scan::production(&tunlion_source_scan::workspace_read("cli/src/pair_cmd.rs"));
    assert!(!text.contains("ui::caution("), "pair_cmd.rs still uses the remove verb's block");
}

/// Every sentence that says how a ceremony ended is in `pair_words`, spelled
/// once: a surface that needs one asks the table, and a new outcome cannot be
/// worded in two places that drift.
#[test]
fn the_outcome_sentences_are_the_tables_not_the_cli_files() {
    let mut stray = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        if rel.ends_with("pair_words.rs") || rel.contains("source-guards") {
            continue;
        }
        let prod = tunlion_source_scan::production(&text);
        for lead in [
            "did NOT become one of your devices",
            "so this is only a pairing",
            "was certified here, but",
            "kept as a pairing",
            "a browser reaches this device through",
            "to join that mesh instead",
            "is held by another device of this mesh",
        ] {
            if prod.lines().any(|l| !l.trim_start().starts_with("//") && l.contains(lead)) {
                stray.push(format!("{rel}: {lead}"));
            }
        }
    }
    assert!(stray.is_empty(), "these spell ceremony-outcome words themselves: {stray:?}");
}
