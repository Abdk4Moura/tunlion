//! What stdin is, asked once: `platform::stdin_is_terminal` and
//! `platform::stdin_is_held_pipe` answer from the record `main` makes before
//! anything reads stdin (`platform::note_stdin`). A second place that asks
//! the OS again can block on Windows: a type or name query on a pipe handle
//! waits behind the synchronous read the stdin reader has pending on it, and
//! `add --via code --json` asked on its event loop and sent no offer.

/// The shipped CLI: production text (test modules cut, line numbers kept).
fn shipped() -> Vec<(String, String)> {
    tunlion_source_scan::workspace_sources(&["cli/src"])
        .into_iter()
        .filter(|(f, _)| !f.ends_with("_tests.rs") && !f.ends_with("/tests.rs") && !f.contains("/tests/") && !f.contains("/target"))
        .map(|(f, t)| (f, tunlion_source_scan::production_keeping_lines(&t)))
        .collect()
}

#[test]
fn only_the_platform_record_asks_what_stdin_is() {
    let needles = ["stdin().is_terminal()", "is_terminal(&std::io::stdin())", "is_terminal(&stdin)", "stdin_is_held_pipe() -> bool", "stdin_is_terminal() -> bool"];
    let mut hits = vec![];
    for (f, text) in shipped() {
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default();
            if needles.iter().any(|n| code.contains(n)) {
                hits.push(format!("{f}:{}: {}", i + 1, code.trim()));
            }
        }
    }
    let outside: Vec<_> = hits.iter().filter(|h| !h.starts_with("cli/src/platform/interrupts.rs:")).collect();
    assert!(outside.is_empty(), "stdin's kind is asked outside platform::interrupts (ask platform::stdin_is_terminal): {outside:?}");
    assert!(!hits.is_empty(), "the guard found the platform record itself: the scan reads nothing");
}

#[test]
fn main_records_stdin_before_anything_else_runs() {
    let main = shipped().into_iter().find(|(f, _)| f == "cli/src/main.rs").expect("cli/src/main.rs").1;
    let body = tunlion_source_scan::body_of(&main, "fn main_inner()", "}");
    let first = body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")).take(3).collect::<Vec<_>>();
    assert!(first.iter().any(|l| l.starts_with("crate::platform::note_stdin();")), "main_inner records stdin first: {first:?}");
}
