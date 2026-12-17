//! The daemon runs the peerloop engine; the CLI keeps only what is the CLI's.
//!
//! The audit found six CLI files holding a second copy of functions that
//! `crates/filament-peerloop` owns (identical bodies; the CLI copy was reached
//! only by tests and a dead sweep). Rule: for each pair below, no function
//! name is defined in both files (outside tests). A CLI file that needs one
//! re-exports the engine's.

use std::collections::BTreeSet;
use std::path::Path;

const PAIRS: &[(&str, &str)] = &[
    ("cli/src/recv_files.rs", "crates/filament-peerloop/src/recv/files.rs"),
    ("cli/src/mount.rs", "crates/filament-peerloop/src/mount/daemon.rs"),
    ("cli/src/revocation_live.rs", "crates/filament-peerloop/src/recv/revocation.rs"),
    ("cli/src/runtime_support.rs", "crates/filament-peerloop/src/recv/events.rs"),
    ("cli/src/l2.rs", "crates/filament-peerloop/src/l2/warm.rs"),
    ("cli/src/crypto_atoms.rs", "crates/filament-transport/src/direct.rs"),
];

/// Names the file defines in production code that are not trivially shared.
fn fns(rel: &str) -> BTreeSet<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
    let mut out = BTreeSet::new();
    for line in code.lines() {
        let l = line.trim_start();
        let l = l.strip_prefix("pub(crate) ").or_else(|| l.strip_prefix("pub ")).unwrap_or(l);
        let l = l.strip_prefix("async ").unwrap_or(l);
        if let Some(rest) = l.strip_prefix("fn ") {
            let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            if !matches!(name.as_str(), "new" | "drop" | "default" | "fmt" | "from" | "main") {
                out.insert(name);
            }
        }
    }
    out
}

#[test]
fn no_function_is_defined_in_both_the_cli_and_the_engine() {
    let mut twins = Vec::new();
    for (cli, engine) in PAIRS {
        let both: Vec<_> = fns(cli).intersection(&fns(engine)).cloned().collect();
        if !both.is_empty() {
            twins.push(format!("{cli} and {engine}: {}", both.join(", ")));
        }
    }
    assert!(twins.is_empty(), "a second copy of an engine function in the CLI:\n{}", twins.join("\n"));
}

/// One HMAC-SHA256: `tunlion_lan::wire::hmac_sha256`. The audit found four
/// hand-written copies (cli, transport, peerloop binding, lan); the pad byte
/// 0x36 only appears in the one.
#[test]
fn hmac_sha256_is_written_once() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut hits = Vec::new();
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                if !matches!(name.as_str(), "target" | "tests" | "node_modules" | ".git") {
                    walk(&p, out);
                }
            } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    for d in ["cli/src", "crates"] {
        walk(&root.join(d), &mut files);
    }
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        if code.contains("^ 0x36") || code.contains("^ 0x5c") {
            let rel = f.strip_prefix(&root).unwrap_or(&f).to_string_lossy().to_string();
            if rel != "crates/tunlion-lan/src/wire.rs" {
                hits.push(rel);
            }
        }
    }
    assert!(hits.is_empty(), "a second HMAC-SHA256 is written by hand in: {hits:?}");
}
