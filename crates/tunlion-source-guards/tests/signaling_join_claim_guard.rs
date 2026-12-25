//! Every signaling `join` claims the relay session its process holds, so a
//! socket that replaces a dead one continues that session and the relay
//! retires the dead sid at once. The claim is made in one place,
//! `Session::join` (filament-peerloop/src/session.rs); a `join` emitted with
//! a hand-built payload skips it, and its process can be listed its own
//! previous socket and dial it (2026-12-24 slow-link gate).

/// The production lines that emit a `join` event, as `path:line`.
fn join_emits() -> Vec<String> {
    let mut found = Vec::new();
    for (rel, path) in tunlion_source_scan::workspace_files(&["cli/src", "crates"]) {
        if rel.split('/').any(|d| d == "tests") || rel.ends_with("_tests.rs") {
            continue;
        }
        let text = tunlion_source_scan::production_keeping_lines(&tunlion_source_scan::read(path));
        let mut from = 0;
        while let Some(at) = text[from..].find("\"join\"") {
            let at = from + at;
            from = at + 1;
            // The call this literal is an argument of: the nearest open paren
            // before it, with nothing closing in between.
            let before = &text[..at];
            let Some(open) = before.rfind('(') else { continue };
            if before[open..].contains([')', ';', '{', '}']) {
                continue;
            }
            let callee = before[..open].trim_end();
            let ident = &callee[callee
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(0, |i| i + 1)..];
            if ident.starts_with("emit") {
                let line = text[..at].matches('\n').count() + 1;
                found.push(format!("{rel}:{line}"));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn every_join_claims_the_held_session() {
    let emits = join_emits();
    assert_eq!(
        emits.len(),
        1,
        "a `join` is emitted only by Session::join, which claims the relay session: {emits:?}"
    );
    assert!(
        emits[0].starts_with("crates/filament-peerloop/src/session.rs:"),
        "the one `join` emit is Session::join: {emits:?}"
    );
}
