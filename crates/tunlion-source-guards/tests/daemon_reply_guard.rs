//! Every request made of the daemon answers in ONE type,
//! `tunlion_client::DaemonReply` (crates/tunlion-client/src/reply.rs):
//! answered, refused with its words, or no answer with the reason. An
//! `Option<Value>` reply folded "no daemon", "timed out" and "unreadable"
//! into "it said no" or "nothing there", and each caller guessed which (the
//! tray's "no grant to extend here" on a timeout, `mount` spawning sshfs
//! after the daemon refused).
//!
//! It scans every crate, so it lives here.

use tunlion_source_scan::{production, workspace_read, workspace_sources};

/// The request functions of the client crate and the CLI's wrappers.
const REQUESTS: &[&str] = &[
    "try_",
    "daemon_responds",
    "forward_probe",
    "warm_pty_end_reason",
    "notify_access_sync",
    "read_verb",
    "tell_daemon_access_changed",
];

/// The signature from `fn` to its body's `{`, on one line.
fn signature(code: &str, at: usize) -> String {
    let end = code[at..].find('{').map_or(code.len(), |i| at + i);
    code[at..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Each request function in `rel` and its signature.
fn requests_in(rel: &str) -> Vec<(String, String)> {
    let code = production(&workspace_read(rel));
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = code[from..].find("pub async fn ").map(|i| from + i).or_else(|| code[from..].find("pub fn ").map(|i| from + i)) {
        let sig = signature(&code, i);
        from = i + 1;
        let name = sig.split("fn ").nth(1).and_then(|s| s.split(['(', '<']).next()).unwrap_or_default().to_string();
        if REQUESTS.iter().any(|r| name.starts_with(r)) {
            out.push((name, sig));
        }
    }
    out
}

#[test]
fn every_request_answers_in_the_one_reply_type() {
    let mut wrong = Vec::new();
    for rel in ["crates/tunlion-client/src/lib.rs", "crates/tunlion-client/src/socket_path.rs", "cli/src/ctl.rs"] {
        let found = requests_in(rel);
        assert!(!found.is_empty(), "no request functions found in {rel}");
        for (name, sig) in found {
            // A resize is sent and never answered: it reads no reply.
            if name == "try_resize" {
                continue;
            }
            if !sig.contains("-> DaemonReply<") && !sig.contains("-> crate::DaemonReply<") && !sig.contains("-> tunlion_client::DaemonReply<") {
                wrong.push(format!("{rel}: {sig}"));
            }
        }
    }
    assert!(wrong.is_empty(), "a request that does not answer in DaemonReply: {wrong:#?}");
}

/// The type is defined once; the desktop includes that file by path.
#[test]
fn the_reply_type_is_defined_once() {
    // Built at run time, so this file's own text never matches.
    let (reply, no_answer) = (["pub enum ", "DaemonReply<"].concat(), ["pub enum ", "NoAnswer {"].concat());
    let mut defs = Vec::new();
    for (rel, text) in workspace_sources(&["crates", "cli/src", "desktop"]) {
        if text.contains(&reply) || text.contains(&no_answer) {
            defs.push(rel);
        }
    }
    assert_eq!(defs, ["crates/tunlion-client/src/reply.rs"], "one definition of the reply type");
    let shared = workspace_read("desktop/common/src/lib.rs");
    assert!(
        shared.contains("#[path = \"../../../crates/tunlion-client/src/reply.rs\"]"),
        "the desktop reads daemon answers in the same type, by path"
    );
}

/// No caller reads a reply into an Option or a bool, or unwraps a default
/// out of it: each one matches the three outcomes (or reads the data of an
/// answer through `answered()`, which says nothing about the others).
#[test]
fn no_caller_reads_a_reply_lossily() {
    const LOSSY: &[&str] = &[
        ".ok()", ".is_some()", ".is_none()", ".unwrap_or(", ".unwrap_or_default()", ".unwrap_or_else(", ".map_or(",
        ".flatten()", ".expect(", ".unwrap()", "== Some(", "!= Some(", ".ok_or_else(", ".ok_or(",
    ];
    let mut hits = Vec::new();
    for (rel, text) in workspace_sources(&["cli/src", "crates/tunlion-core/src", "crates/filament-peerloop/src"]) {
        if rel.ends_with("_tests.rs") || rel.contains("/tests/") || rel == "cli/src/ctl.rs" {
            continue;
        }
        let code: String = production(&text).split_whitespace().collect::<Vec<_>>().join(" ");
        for call in ["ctl::try_", "ctl::daemon_responds(", "ctl::forward_probe(", "ctl::warm_pty_end_reason(", "tell_daemon_access_changed("] {
            let mut from = 0;
            while let Some(i) = code[from..].find(call).map(|i| from + i) {
                from = i + call.len();
                // The call's own expression: up to the statement's end or a
                // block opening.
                let rest = &code[i..];
                let end = rest.find([';', '{']).unwrap_or(rest.len());
                let expr = &rest[..end];
                // What precedes it on the statement: `if let Some(` / `let Some(`.
                let head = &code[code[..i].rfind([';', '{', '}']).map_or(0, |s| s + 1)..i];
                let lossy = LOSSY.iter().find(|p| expr.contains(*p)).copied().or_else(|| {
                    (head.contains("let Some(") || expr.contains(".await?")).then_some("Some/?")
                });
                if let Some(p) = lossy {
                    hits.push(format!("{rel}: {p}: {}", expr.chars().take(110).collect::<String>()));
                }
            }
        }
    }
    assert!(hits.is_empty(), "a daemon reply read into an Option/bool or a default: {hits:#?}");
}

/// The words for "no answer" come from one place (`NoAnswer::sentence`).
#[test]
fn no_answer_words_live_in_one_place() {
    let reply = workspace_read("crates/tunlion-client/src/reply.rs");
    assert!(reply.contains("pub fn sentence(self) -> &'static str"));
    let mut hits = Vec::new();
    for (rel, text) in workspace_sources(&["cli/src", "crates/tunlion-client/src", "crates/tunlion-core/src"]) {
        if rel.ends_with("reply.rs") || rel.contains("/tests/") {
            continue;
        }
        let code = production(&text);
        for old in ["\"no daemon answers here\".into()", "\"the daemon did not answer\".into()", "\"no reply\".to_string()"] {
            if code.contains(old) {
                hits.push(format!("{rel}: {old}"));
            }
        }
    }
    assert!(hits.is_empty(), "a no-answer sentence of its own: {hits:#?}");
}
