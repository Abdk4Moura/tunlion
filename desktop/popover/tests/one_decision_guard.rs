//! One decision, one function: guards that fail when a second copy appears.
//!
//! - Which name `rules`/`groups --json` call a device the window addresses by
//!   its key name: only access_ui::rules_name asks the common rule
//!   (`access::rules_name`); every page goes through it.
//! - Which tunlion a window or popover runs: only which_cli::command_exe
//!   reads the tray's choice from state.json.

use std::path::Path;

fn production(text: &str) -> &str {
    // A file's own tests come after its test module; they may name anything.
    text.find("#[cfg(test)]\nmod tests").map_or(text, |i| &text[..i])
}

fn sources(dir: &str) -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(dir);
    let mut out = vec![];
    for e in std::fs::read_dir(&root).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "rs") {
            let text = std::fs::read_to_string(&p).unwrap();
            out.push((format!("{dir}/{}", p.file_name().unwrap().to_string_lossy()), production(&text).to_string()));
        }
    }
    out
}

fn calls(files: &[(String, String)], needles: &[&str]) -> Vec<String> {
    let mut hits = vec![];
    for (f, text) in files {
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default();
            if needles.iter().any(|n| code.contains(n)) {
                hits.push(format!("{f}:{}", i + 1));
            }
        }
    }
    hits
}

#[test]
fn only_rules_name_meets_a_device_row_with_the_rules() {
    let files = sources("popover/src");
    let hits = calls(&files, &["ax::rules_name(", "access::rules_name("]);
    assert_eq!(hits.len(), 1, "one place asks how the rules name a device: {hits:?}");
    assert!(hits[0].starts_with("popover/src/access_ui.rs:"), "{hits:?}");
}

#[test]
fn only_command_exe_reads_the_trays_choice_of_tunlion() {
    let mut files = sources("common/src");
    files.extend(sources("popover/src"));
    files.extend(sources("tray/src"));
    let hits = calls(&files, &["shared.cli"]);
    assert_eq!(hits.len(), 1, "one place reads which tunlion the tray chose: {hits:?}");
    assert!(hits[0].starts_with("common/src/which_cli.rs:"), "{hits:?}");
}
