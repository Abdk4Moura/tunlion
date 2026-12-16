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
    ("cli/src/fleet_enrollment.rs", "crates/filament-fleet/src/lib.rs"),
    ("cli/src/crypto_atoms.rs", "crates/filament-transport/src/direct.rs"),
];

/// Names the file defines in production code that are not trivially shared.
fn fns(rel: &str) -> BTreeSet<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    let code = text.split("\n#[cfg(test)]").next().unwrap();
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
