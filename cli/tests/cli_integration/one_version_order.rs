//! One place decides which version is newer: `cli/src/version_order.rs`.
//!
//! The CLI's `update` command and the desktop's `which_cli` each parsed a
//! version string and ordered it themselves (one lenient, one strict, only one
//! counting the pre-release number), so "is this newer" could differ between
//! `tunlion update` and the app's own check. The type is defined in `api_types.rs` (the
//! one file the desktop shares) and re-exported by `version_order.rs`; neither
//! side keeps a copy.
//!
//! Rule: outside `version_order.rs`, no function parses a dotted version or
//! splits a version on `-` to order it.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if name != "target" && name != "tests" {
                rust_files(&p, out);
            }
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn only_version_order_parses_and_orders_versions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&root.join("cli/src"), &mut files);
    rust_files(&root.join("desktop"), &mut files);
    let mut hits = Vec::new();
    for f in files {
        if f.ends_with("version_order.rs") || f.ends_with("cli/src/api_types.rs") {
            continue;
        }
        let text = tunlion_source_scan::read_to_string(&f).unwrap();
        // The test modules of a file may build version strings; only code that
        // parses is the subject.
        let code = tunlion_source_scan::production(&text);
        for (n, line) in code.lines().enumerate() {
            let l = line.trim_start();
            if l.starts_with("//") {
                continue;
            }
            let parses = l.contains("fn parse_version")
                || l.contains("fn key(v: &str)")
                || (l.contains(".split_once('-')") && code.contains("parse::<u64>") && code.contains("version"));
            if parses {
                hits.push(format!("{}:{}: {}", f.strip_prefix(&root).unwrap_or(&f).display(), n + 1, l.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a second place parses or orders versions; call version_order::Version instead:\n{}",
        hits.join("\n")
    );
}
