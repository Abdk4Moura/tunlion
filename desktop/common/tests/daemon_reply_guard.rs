//! Every way the desktop asks tunlion for an answer returns the one
//! three-state reply (`DaemonReply`: answered, refused with its words, or no
//! answer with the reason), and no caller folds it back into an `Option` or
//! a `bool` on the spot. An `Option` made "tunlion timed out" read as "no
//! grant to extend here" in the tray, and "tunlion isn't running" when
//! `status` only did not answer in time.

use std::path::{Path, PathBuf};

/// The functions that ask tunlion (run the CLI) for an answer.
const ASKERS: [&str; 7] = ["run_json", "run_json_document", "run_cli", "run_cli_said", "run_exe", "daemon_status", "read_requests"];

/// Readers that fold a reply into `Option`/`bool` or guess a default.
const LOSSY: [&str; 12] = [
    ".ok()", ".ok()?", ".is_some", ".is_none", ".unwrap_or", ".map_or", ".and_then(", ".filter(", ".flatten()", ".answered()", ".no_answer()", "?;",
];

fn sources(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        if p.is_dir() {
            if !matches!(name.as_str(), "target" | "node_modules" | "gen" | "dist" | "tests") {
                sources(&p, out);
            }
        } else if name.ends_with(".rs") {
            out.push(p);
        }
    }
}

fn desktop() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The hits in one file's product code (its test module cut off).
fn hits_in(rel: &str, text: &str) -> Vec<String> {
    let body = text.split("\n#[cfg(test)]\nmod tests").next().unwrap_or(text);
    let lines: Vec<&str> = body.lines().collect();
    let mut hits = vec![];
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with("//") {
            continue;
        }
        for f in ASKERS {
            // A call: `name(` not preceded by an identifier character (so
            // `run_cli(` never matches inside `run_cli_said(`), and not its
            // definition.
            let needle = format!("{f}(");
            let mut at = 0;
            while let Some(k) = line[at..].find(&needle) {
                let k = at + k;
                at = k + needle.len();
                let before = line[..k].chars().last();
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') || line[..k].trim_end().ends_with("fn") {
                    continue;
                }
                // The call's own statement: the rest of this line and, when
                // the chain continues, the next line.
                let mut rest = line[k..].to_string();
                if let Some(next) = lines.get(i + 1) {
                    if next.trim_start().starts_with('.') {
                        rest.push_str(next.trim());
                    }
                }
                let head = &line[..k];
                let folded = LOSSY.iter().any(|l| rest.contains(l))
                    || head.contains("let Some(")
                    || head.contains("if let Some(")
                    || head.contains("matches!(")
                    || head.contains("Some(") && head.trim_end().ends_with("=>");
                if folded {
                    hits.push(format!("{rel}:{}: {}", i + 1, t.chars().take(110).collect::<String>()));
                }
            }
        }
        // No asker returns an Option or a bare pair.
        if t.starts_with("pub fn ") || t.starts_with("fn ") || t.starts_with("pub(crate) fn ") {
            for f in ASKERS {
                if t.contains(&format!("fn {f}(")) && (t.contains("-> Option<") || t.contains("-> bool") || t.contains("-> (i32")) {
                    hits.push(format!("{rel}:{}: {f} returns a lossy type", i + 1));
                }
            }
        }
    }
    hits
}

#[test]
fn no_caller_folds_a_reply_into_an_option_or_a_bool() {
    let root = desktop();
    let mut files = vec![];
    for dir in ["common/src", "popover/src", "tray/src", "src-tauri/src", "live-preview/src"] {
        sources(&root.join(dir), &mut files);
    }
    assert!(files.len() > 10, "the scan found the desktop sources: {}", files.len());
    let mut hits = vec![];
    for f in files {
        let rel = f.strip_prefix(&root).unwrap_or(&f).display().to_string();
        let text = std::fs::read_to_string(&f).unwrap();
        hits.extend(hits_in(&rel, &text));
    }
    assert!(hits.is_empty(), "read the DaemonReply with a match (answered, refused, no answer), never as an Option or a bool: {hits:#?}");
}

/// The scan catches the shapes it bans (checked on text, so a rename of the
/// scan cannot pass silently).
#[test]
fn the_scan_catches_each_lossy_shape() {
    for bad in [
        "let x = common::run_json(&a, t).and_then(|v| parse(&v));",
        "if let Some(v) = common::run_json(&a, t) {",
        "let named = common::daemon_status().map_or(false, |s| s.up());",
        "    .unwrap_or(Value::Null)",
        "pub fn run_json(args: &[&str], limit: Duration) -> Option<Value> {",
        "if !matches!(common::run_cli(&a, t), Some((0, _))) {",
    ] {
        let text = if bad.starts_with("    .") { format!("let v = run_json(&a, t)\n{bad}") } else { bad.to_string() };
        assert!(!hits_in("x.rs", &text).is_empty(), "not caught: {bad}");
    }
    for good in ["match common::run_json(&a, t) {", "let r = common::run_cli_said(&a, t);", "let ran = run_cli(&a, t);"] {
        assert!(hits_in("x.rs", good).is_empty(), "caught a match: {good}");
    }
}
