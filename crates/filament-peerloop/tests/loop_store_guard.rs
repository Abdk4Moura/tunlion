//! The daemon's loop reads the store through its facts, never the disk
//! (`recv/store/loop_facts.rs`). A store module that reads a file directly,
//! behind the loop's back, is invisible to the facts and to the trace that
//! gates them. So the store's files are read in one of two ways: through
//! `read_state_bytes` / `read_state_text` (answered from the facts on the
//! loop), or through `loop_facts::fs_read*` (the disk, reported as a miss on
//! the loop). A bare `std::fs::read*` is allowed only where it cannot run on
//! the loop: a writer under its lock, the lane's own snapshot read, and the
//! shared reader itself.

const FILES: &[&str] = &[
    "crates/filament-peerloop/src/recv/store.rs",
    "crates/filament-peerloop/src/recv/store/invitations.rs",
    "crates/filament-peerloop/src/recv/store/records.rs",
    "crates/filament-peerloop/src/recv/store/revocations.rs",
    "crates/filament-peerloop/src/recv/store/transfers.rs",
    "crates/filament-peerloop/src/owner_authority.rs",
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

#[test]
fn only_the_loop_safe_store_reads_touch_the_disk_directly() {
    let mut seen = 0;
    for (file, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        if !FILES.contains(&file.as_str()) {
            continue;
        }
        seen += 1;
        let production = tunlion_source_scan::production_keeping_lines(&text);
        for (n, line) in production.lines().enumerate() {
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
    assert_eq!(seen, FILES.len(), "a store file this guard names was not scanned");
}
