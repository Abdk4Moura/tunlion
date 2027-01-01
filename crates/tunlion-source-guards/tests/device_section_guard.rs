//! A listed device's section and its Details rows are decided in one place:
//! `cli/src/device_section.rs` (`section_of`, `detail_rows`), the one file
//! the CLI compiles and the desktop and the phone's core include by path.
//! The CLI's `devices` (its text and `--json`) and the core's list call it;
//! the desktop and Android render what they are handed. A removed device was
//! filed under EXTERNAL ("other people") on the owner's Mac and PAIRED ("you
//! can send each other files") on a spoke because each list sectioned by its
//! own rule, and the desktop and Android each kept a Details label table that
//! worded one fact two ways.
//!
//! The guard fails when a second place decides: a `SectionFacts` built
//! outside `device_listing::section_facts` (the one reading of its inputs),
//! a caller of `section_of` or
//! `detail_rows` outside the two lists, a client that spells a section's wire
//! word or a Details label, or a client table over the core's relationship.

const SHARED: &str = "cli/src/device_section.rs";

/// The one reading of a listed device's facts: `SectionFacts` is built here
/// and nowhere else, so the CLI and the phone cannot read a record two ways.
const FACTS_READER: &str = "crates/filament-peerloop/src/device_listing.rs";

/// The two lists that decide by the shared file, and nothing else.
const SECTION_CALLERS: &[&str] = &["cli/src/device_view.rs", "crates/tunlion-core/src/devices.rs"];
const DETAIL_CALLERS: &[&str] = &["cli/src/dispatch/devices_view.rs", "crates/tunlion-core/src/devices.rs"];

/// The section wire words and the Details labels: spelled in the shared file only.
const WORDS: &[&str] = &["\"FLEET\"", "\"EXTERNAL\"", "\"PAIRED\"", "\"NEEDS REVIEW\"", "\"EPHEMERAL\"", "\"REMOVED\"", "\"MESH\""];
const LABELS: &[&str] = &["\"Joined\"", "\"Invitation allows\"", "\"On its way to it\"", "\"Through a join key\"", "\"Paired with a code\""];

fn code_lines(text: &str) -> Vec<String> {
    tunlion_source_scan::production(text)
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with("//") && !l.starts_with("///") && !l.starts_with("//!"))
        .map(str::to_string)
        .collect()
}

#[test]
fn a_devices_section_and_details_are_decided_in_one_place() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src", "desktop"]) {
        let rel = rel.as_str();
        if rel == SHARED || rel.contains("/tests/") || rel.ends_with("tests.rs") || rel.ends_with("_tests.rs") || rel.contains("source-guards") {
            continue;
        }
        scanned += 1;
        let client = rel.starts_with("desktop/");
        for (i, t) in code_lines(&text).iter().enumerate() {
            let at = format!("{rel}:{}: {}", i + 1, t.chars().take(100).collect::<String>());
            if t.contains("SectionFacts {") && !t.contains("pub struct SectionFacts") && rel != FACTS_READER {
                hits.push(format!("a listed device's facts read outside device_listing::section_facts: {at}"));
            }
            if t.contains("section_of(") && !SECTION_CALLERS.contains(&rel) {
                hits.push(format!("section decided outside the lists: {at}"));
            }
            if t.contains("detail_rows(") && !DETAIL_CALLERS.contains(&rel) {
                hits.push(format!("details decided outside the lists: {at}"));
            }
            // A client renders: it matches on no section word (sample data
            // that spells one, as the CLI would print it, is data) and
            // writes no Details label.
            let decides_on = |w: &&str| {
                t.contains(&format!("{w} =>")) || t.contains(&format!("{w} |")) || t.contains(&format!("== {w}")) || t.contains(&format!("!= {w}"))
            };
            if client && (WORDS.iter().any(decides_on) || LABELS.iter().any(|w| t.contains(w))) {
                hits.push(format!("a client decides a section or a Details row: {at}"));
            }
            // The CLI's lists and renderers say them through the shared file.
            let cli_render = ["cli/src/fleet_ui/devices.rs", "cli/src/dispatch/devices_view.rs", "cli/src/device_view.rs"].contains(&rel);
            if cli_render && LABELS.iter().any(|w| t.contains(w)) {
                hits.push(format!("a Details label outside the shared file: {at}"));
            }
            if cli_render && WORDS.iter().any(|w| t.contains(w)) {
                hits.push(format!("a section word outside the shared file: {at}"));
            }
        }
    }
    assert!(scanned > 100, "the guard scanned only {scanned} files");
    assert!(hits.is_empty(), "{hits:#?}");

    // The phone renders the core's section and rows: no label table over the
    // core's relationship, no Details label of its own.
    let mut kotlin = 0;
    for (rel, text) in tunlion_source_scan::workspace_files_with(&["android/app/src/main"], "kt")
        .into_iter()
        .map(|(rel, p)| (rel, tunlion_source_scan::read(p)))
    {
        kotlin += 1;
        for (i, t) in text.lines().map(str::trim_start).filter(|l| !l.starts_with("//") && !l.starts_with('*')).enumerate() {
            let at = format!("{rel}:{}: {}", i + 1, t.chars().take(100).collect::<String>());
            if t.contains("CoreRelationship.") && t.contains("-> \"") {
                hits.push(format!("the phone labels a relationship itself: {at}"));
            }
            if LABELS.iter().any(|w| t.contains(w)) {
                hits.push(format!("the phone makes a Details row: {at}"));
            }
        }
    }
    assert!(kotlin > 20, "the guard read only {kotlin} Kotlin files");
    assert!(hits.is_empty(), "{hits:#?}");

    // Inside the CLI list, a row's tier is `row_tier`'s, over `section_of`.
    let view = tunlion_source_scan::workspace_read("cli/src/device_view.rs");
    let lets: Vec<String> = code_lines(&view).into_iter().filter(|l| l.starts_with("let tier =")).collect();
    assert_eq!(lets.len(), 1, "one `let tier =` in device_view.rs: {lets:#?}");
    assert!(lets[0].contains("row_tier("), "the row's tier is not row_tier's: {}", lets[0]);
    // The pickers render the same section: `send`/`mount`'s picker word and
    // the share picker's kind are read off `record_section`, no rule of their own.
    let names = code_lines(&tunlion_source_scan::workspace_read("cli/src/device_names.rs")).join("\n");
    let relation = &names[names.find("pub(crate) fn device_relation(").expect("device_relation is gone")..];
    let relation = &relation[..relation.find("\n}").unwrap_or(relation.len())];
    assert!(relation.contains("record_section(") && relation.contains("picker_word()"), "device_relation decides on its own:\n{relation}");
    assert!(!relation.contains("cert_for_key") && !relation.contains("owner_device_here("), "device_relation reads a fact of its own:\n{relation}");
    let expose = code_lines(&tunlion_source_scan::workspace_read("cli/src/expose.rs")).join("\n");
    assert!(!expose.contains("fn classify("), "expose keeps a second rule (classify)");
    assert!(expose.contains("kind_of(crate::device_view::record_section("), "the share picker's kind is not the listed section");
    for (rel, text) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        if rel == SHARED || rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        for t in code_lines(&text) {
            assert!(!t.contains("\"MY DEVICE\""), "{rel}: a picker word outside the shared file: {t}");
            assert!(!t.contains("row_tier(") || rel == "cli/src/device_view.rs", "{rel}: a section made outside device_view: {t}");
        }
    }
    // A removed device is in no section, in the shared rule.
    let shared = tunlion_source_scan::workspace_read(SHARED);
    assert!(shared.contains("if f.removed || f.standing_unknown {\n        return None;"), "section_of no longer leaves a removed or unread device out");
}
