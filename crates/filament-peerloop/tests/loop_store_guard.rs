//! The daemon's loop reads the store through its facts, never the disk
//! (`recv/store/loop_facts.rs`). A store module that reads a file directly,
//! behind the loop's back, is invisible to the facts and to the trace that
//! gates them. So the store's files are read in one of two ways: through
//! `read_state_bytes` / `read_state_text` (answered from the facts on the
//! loop), or through `loop_facts::fs_read*` (the disk, reported as a miss on
//! the loop). A bare `std::fs::read*` is allowed only where it cannot run on
//! the loop: a writer under its lock, the lane's own snapshot read, and the
//! shared reader itself.

use std::path::Path;

const FILES: &[&str] = &[
    "src/recv/store.rs",
    "src/recv/store/invitations.rs",
    "src/recv/store/records.rs",
    "src/recv/store/revocations.rs",
    "src/recv/store/transfers.rs",
    "src/owner_authority.rs",
];

/// The direct reads that stay, by their line: each is a writer under a lock,
/// the store lane's `ReadSnapshot::read`, or the shared reader.
const ALLOWED: &[&str] = &[
    r#"std::fs::read(&self.path).context("read overlay key after mint")"#,
    "if let Ok(raw) = std::fs::read_to_string(path) {",
    "let Ok(raw) = std::fs::read_to_string(path) else { return };",
    ".map(|p| (p.clone(), std::fs::read_to_string(p).map_err(|e| e.kind())))",
    "let bytes = Arc::new(std::fs::read(path)?);",
    "let mut lines: Vec<String> = std::fs::read_to_string(&p)",
];

fn production(text: &str) -> &str {
    let cut = text.find("\nmod tests;").or_else(|| text.find("\n#[cfg(test)]\nmod "));
    cut.map_or(text, |at| &text[..at])
}

#[test]
fn only_the_loop_safe_store_reads_touch_the_disk_directly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in FILES {
        let text = std::fs::read_to_string(root.join(file)).expect(file);
        for (n, line) in production(&text).lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") || !(t.contains("std::fs::read(") || t.contains("std::fs::read_to_string(")) {
                continue;
            }
            assert!(
                ALLOWED.iter().any(|a| t.contains(a)),
                "{file}:{}: a bare std::fs read in store code the loop can reach: {t}\n\
                 read it with read_state_text / read_state_bytes (the facts answer on the loop) or loop_facts::fs_read*",
                n + 1
            );
        }
    }
}
