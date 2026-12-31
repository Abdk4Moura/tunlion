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

/// Only shipped code: no `*_tests.rs` file, and each file up to its first
/// test-gated item (a test module of any name).
fn shipped(files: Vec<(String, String)>) -> Vec<(String, String)> {
    files
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs"))
        .map(|(f, t)| {
            let cut = t.find("\n#[cfg(test)]").map_or(t.as_str(), |i| &t[..i]).to_string();
            (f, cut)
        })
        .collect()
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
    // And one asks the other way, which device the rules' name is.
    let back = calls(&files, &["ax::device_of_rules_name(", "access::device_of_rules_name("]);
    assert_eq!(back.len(), 1, "one place asks which device a rules name is: {back:?}");
    assert!(back[0].starts_with("popover/src/access_ui.rs:"), "{back:?}");
    // Nothing outside desktop/common walks the rules' device list itself.
    let mut all = files.clone();
    all.extend(sources("tray/src"));
    let walks = calls(&all, &["access.devices.iter()", "access.devices.first(", "access.devices.get("]);
    assert!(walks.is_empty(), "the rules' devices are met only in access::rules_name / device_of_rules_name: {walks:?}");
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

/// Who may approve a request is the core's (`requests::approve_with`, carried
/// as `approve_with`): no client decides it again from the verb, the target
/// or the proofs at hand. A line that reads `target_is_here` beside a route
/// test or the proofs is that second copy.
#[test]
fn no_client_decides_who_approves_a_request() {
    let mut files = sources("common/src");
    files.extend(sources("popover/src"));
    files.extend(sources("tray/src"));
    files.extend(sources("../cli/src"));
    let files = shipped(files);
    let mut hits = vec![];
    for (f, text) in &files {
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default();
            let near = ["is_route", "Asked::Route", "Asked::Use", "is_exit", "proofs.is_empty", "\"route\"", "\"exit\""];
            if code.contains("target_is_here") && near.iter().any(|n| code.contains(n)) {
                hits.push(format!("{f}:{}: {}", i + 1, l.trim()));
            }
        }
    }
    assert!(hits.is_empty(), "who approves is decided again outside approve_with: {hits:#?}");
    // The card's rule is one function, in the file every client compiles.
    let defs = calls(&files, &["fn card_here("]);
    let outside: Vec<_> = defs.iter().filter(|h| !h.starts_with("../cli/src/api_types.rs:")).collect();
    for h in &outside {
        let (f, line) = h.rsplit_once(':').unwrap();
        let text = &files.iter().find(|(n, _)| n == f).unwrap().1;
        let body: String = text.lines().skip(line.parse::<usize>().unwrap()).take(4).collect();
        assert!(body.contains("api_types::card_here"), "{h} decides the card itself: {body}");
    }
}

/// Which name a printed command calls a device by is the CLI's resolver's
/// (`devices --json` `commandName`, `device_names::command_name_in`): the
/// window prints it and decides nothing about it.
#[test]
fn the_window_prints_the_clis_command_name() {
    let files = sources("popover/src");
    let defs = calls(&files, &["fn command_name("]);
    assert_eq!(defs.len(), 1, "{defs:?}");
    let (f, line) = defs[0].rsplit_once(':').unwrap();
    assert_eq!(f, "popover/src/window_model.rs");
    let text = &files.iter().find(|(n, _)| n == f).unwrap().1;
    let def = text.lines().nth(line.parse::<usize>().unwrap() - 1).unwrap();
    assert!(def.contains("(&self)"), "it reads the row, never the other rows: {def}");
    let body: String = text.lines().skip(line.parse::<usize>().unwrap()).take(3).collect();
    assert!(body.contains("self.command"), "{body}");
}

/// "A link to an ask pins it on its asker's page" is one function (pin_ask):
/// the start, a reopen and Details all call it.
#[test]
fn one_function_pins_an_ask() {
    // window.rs's renders states (headless screenshots of fixtures, after
    // the window's own code) set what they draw directly.
    let files: Vec<(String, String)> = shipped(sources("popover/src"))
        .into_iter()
        .map(|(f, t)| {
            let cut = if f.ends_with("/window.rs") { t.find("\n#[cfg(feature = \"renders\")]").map_or(t.as_str(), |i| &t[..i]).to_string() } else { t };
            (f, cut)
        })
        .collect();
    let pins = calls(&files, &["pinned = Some("]);
    assert_eq!(pins.len(), 1, "{pins:?}");
    assert!(pins[0].starts_with("popover/src/window.rs:"), "{pins:?}");
    let callers = calls(&files, &["pin_ask(&c,", "pin_ask(c,"]);
    assert_eq!(callers.len(), 3, "the start, a link, Details: {callers:?}");
}

/// A person's access lengths and the one the CLI gives when none is picked
/// live in the CLI's let_in.rs (its `OUTSIDER_PAIR_LIFETIME` reads them):
/// the window keeps no copy of either.
#[test]
fn the_persons_default_length_is_the_clis() {
    let files = sources("popover/src");
    let copies = calls(&files, &["const INVITE_LENGTHS", "const INVITE_DEFAULT_LENGTH", "\"24h\")]"]);
    assert!(copies.is_empty(), "{copies:?}");
    let cli = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../cli/src/pair_cmd.rs")).unwrap();
    assert!(cli.contains("OUTSIDER_PAIR_LIFETIME: u64 = crate::let_in::PERSON_PAIR_SECS"), "the CLI's default is let_in's");
}
