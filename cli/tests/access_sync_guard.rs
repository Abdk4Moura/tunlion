//! A signed object written to the access store outside the daemon reaches the
//! daemon through ONE notifier, `tunlion_client::tell_daemon_access_changed`.
//!
//! The daemon learns of a write another process made only when it is told
//! (`access-sync`): it then rebuilds what it decides on and starts the
//! members' fanout. A write it is not told of waits for its periodic round.
//! The `add --for device` ceremony signed its Enrol without telling it, and a
//! new device reached the members 0.3 to 8.6 s late on a LAN fleet
//! (2026-12-19); the file-level list this guard used before accepted that
//! file because it named a revocation sync elsewhere.
//!
//! So the rule is per write, not per file: every production `insert_signed`
//! call reaches the notifier in the function that makes it, or in a function
//! that one calls directly (`membership_confirm::after_change`, which waits
//! for the members and says who was not told). No file is exempt by
//! description.

use tunlion_source_scan::{enclosing_fn, fn_spans, production_keeping_lines, workspace_sources};

const NOTIFIER: &str = "tell_daemon_access_changed(";
const WRITE: &str = ".insert_signed(";

/// The names a body calls: identifiers directly followed by `(`.
fn callees(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_alphabetic() || chars[i] == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            if chars.get(i) == Some(&'(') {
                out.push(chars[start..i].iter().collect());
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The one notifier exists once, and sends the daemon `access-sync` (waiting
/// for the members' answer or not).
#[test]
fn there_is_one_notifier_and_it_sends_access_sync() {
    let defs: Vec<(String, String)> = workspace_sources(&["cli/src", "crates"])
        .into_iter()
        .filter(|(f, _)| f.ends_with(".rs"))
        .filter_map(|(f, text)| {
            let prod = production_keeping_lines(&text);
            let lines: Vec<&str> = prod.lines().collect();
            let span = fn_spans(&prod).into_iter().find(|s| s.name == "tell_daemon_access_changed")?;
            Some((f, lines[span.head..=span.end].join("\n")))
        })
        .collect();
    assert_eq!(defs.len(), 1, "one notifier, defined once: {:?}", defs.iter().map(|d| &d.0).collect::<Vec<_>>());
    let (file, body) = &defs[0];
    assert_eq!(file, "crates/tunlion-client/src/socket_path.rs");
    assert!(body.contains("try_access_sync()") && body.contains("notify_access_sync()"), "the notifier sends access-sync:\n{body}");
}

#[test]
fn every_signed_write_outside_the_daemon_reaches_the_one_notifier() {
    let files: Vec<(String, String)> = workspace_sources(&["cli/src", "crates/tunlion-core/src"])
        .into_iter()
        .filter(|(f, _)| f.ends_with(".rs") && !f.contains("tests"))
        .map(|(f, text)| (f, production_keeping_lines(&text)))
        .collect();
    // Every function's body, by name, across the scanned sources: a call is
    // resolved by name (a direct callee anywhere in these files).
    let mut bodies: std::collections::HashMap<String, Vec<String>> = Default::default();
    for (_, prod) in &files {
        let lines: Vec<&str> = prod.lines().collect();
        for span in fn_spans(prod) {
            bodies.entry(span.name).or_default().push(lines[span.head..=span.end].join("\n"));
        }
    }
    let reaches = |name: &str| bodies.get(name).is_some_and(|bs| bs.iter().any(|b| b.contains(NOTIFIER)));
    let mut writes = 0;
    let mut silent = Vec::new();
    for (file, prod) in &files {
        let lines: Vec<&str> = prod.lines().collect();
        let spans = fn_spans(prod);
        for (n, line) in lines.iter().enumerate() {
            if !line.contains(WRITE) {
                continue;
            }
            writes += 1;
            let Some(f) = enclosing_fn(&spans, n) else {
                silent.push(format!("{file}:{} (outside any function)", n + 1));
                continue;
            };
            let body = lines[f.head..=f.end].join("\n");
            let told = body.contains(NOTIFIER) || callees(&body).iter().any(|c| *c != f.name && reaches(c));
            if !told {
                silent.push(format!("{file}:{} in fn {}", n + 1, f.name));
            }
        }
    }
    assert!(writes >= 10, "the scan found {writes} writes: it is not looking");
    assert!(
        silent.is_empty(),
        "signed objects written without telling the daemon (call tunlion_client::tell_daemon_access_changed \
         in the writing function, or a function it calls directly, such as membership_confirm::after_change):\n  {}",
        silent.join("\n  ")
    );
}

/// The guard's own reading: a write is told through the function itself or a
/// direct callee, and a write two calls away from the notifier is not.
#[test]
fn the_rule_reads_a_direct_callee_and_no_further() {
    let src = "fn told_here(ps: &mut S) {\n    ps.insert_signed(&o);\n    tell_daemon_access_changed(d, W);\n}\nfn helper() {\n    tell_daemon_access_changed(d, W);\n}\nfn told_by_callee(ps: &mut S) {\n    ps.insert_signed(&o);\n    helper();\n}\nfn middle() {\n    helper();\n}\nfn too_far(ps: &mut S) {\n    ps.insert_signed(&o);\n    middle();\n}\n";
    let spans = fn_spans(src);
    let lines: Vec<&str> = src.lines().collect();
    let body = |name: &str| {
        let s = spans.iter().find(|s| s.name == name).unwrap();
        lines[s.head..=s.end].join("\n")
    };
    let reaches = |name: &str| spans.iter().any(|s| s.name == name && body(name).contains(NOTIFIER));
    let told = |name: &str| body(name).contains(NOTIFIER) || callees(&body(name)).iter().any(|c| c != name && reaches(c));
    assert!(told("told_here"));
    assert!(told("told_by_callee"));
    assert!(!told("too_far"));
}
