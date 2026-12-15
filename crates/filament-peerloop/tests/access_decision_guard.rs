//! Access decisions have one evaluator over an immutable snapshot
//! (`filament_peerloop::access_store::BridgeOutput::engine` / `engine_from_parts`).
//! Production code outside `access_store.rs` must not construct
//! `tunlion_access::Engine::new` directly.
use std::path::Path;

const ALLOWED: &[&str] = &[
    "crates/filament-peerloop/src/access_store.rs",
    "crates/tunlion-access/src/lib.rs",
];

fn production_text(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]" {
            if let Some(next) = lines.peek() {
                if next.trim_start().starts_with("mod ") {
                    break;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[test]
fn access_decision_guard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let out = std::process::Command::new("git")
        .args(["ls-files", "crates", "cli/src"])
        .current_dir(root)
        .output()
        .expect("git ls-files");
    assert!(out.status.success());
    let listing = String::from_utf8(out.stdout).unwrap();
    let mut scanned = 0;
    let mut hits = Vec::new();
    for rel in listing.lines() {
        if !rel.ends_with(".rs")
            || rel.contains("/tests/")
            || rel.ends_with("tests.rs")
            || rel.ends_with("_tests.rs")
            || ALLOWED.contains(&rel)
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else { continue };
        scanned += 1;
        for (i, line) in production_text(&text).lines().enumerate() {
            if line.contains("Engine::new(")
                && !line.contains("AgreementEngine::new(")
            {
                hits.push(format!("{rel}:{}: Engine::new(", i + 1));
            }
        }
    }
    assert!(scanned > 100, "guard scanned only {scanned} files");
    assert!(
        hits.is_empty(),
        "use access_store::BridgeOutput::engine / engine_from_parts instead:\n{}",
        hits.join("\n")
    );
}
