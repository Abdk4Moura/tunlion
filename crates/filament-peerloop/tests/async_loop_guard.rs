//! Async event-loop code must not call blocking utun helpers (`utun_helper::client_*`
//! or `apply_dns`) or open state stores inline (`PersistentAccessStore::open` /
//! `DeviceStore::open`). All such work runs on dedicated blocking workers or
//! `held_reads` / `priority_lane`.
use std::path::Path;

const NEEDLES: &[&str] = &[
    "utun_helper::client_",
    "apply_dns(",
    "PersistentAccessStore::open(",
    "DeviceStore::open(",
    "blocking_recv(",
    "open_blocking(",
    "request_blocking(",
    "std::sync::mpsc",
    "KernelTun::open(",
    "tun::add_route(",
    "tun::add_addr(",
    "tun::del_route(",
];

const LOOP_DIRS: &[&str] = &[
    "crates/filament-peerloop/src/recv/dispatch/phases",
];

const LOOP_FILES: &[&str] = &[
    "crates/filament-peerloop/src/l3/mod.rs",
    "crates/filament-peerloop/src/send/engine.rs",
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
fn no_blocking_helper_or_store_io_in_async_loop() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let out = std::process::Command::new("git")
        .args(["ls-files", "crates/filament-peerloop/src"])
        .current_dir(root)
        .output()
        .expect("git ls-files");
    assert!(out.status.success());
    let listing = String::from_utf8(out.stdout).unwrap();
    let mut scanned = 0;
    let mut hits = Vec::new();
    for rel in listing.lines() {
        if !rel.ends_with(".rs") {
            continue;
        }
        let in_scope = LOOP_FILES.contains(&rel)
            || LOOP_DIRS.iter().any(|d| rel.starts_with(d));
        if !in_scope {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else { continue };
        scanned += 1;
        for (i, line) in production_text(&text).lines().enumerate() {
            for n in NEEDLES {
                if line.contains(n) {
                    hits.push(format!("{rel}:{}: {n}", i + 1));
                }
            }
        }
    }
    assert!(scanned >= 8, "guard scanned only {scanned} files");
    assert!(
        hits.is_empty(),
        "blocking helper or store I/O in async loop:\n{}",
        hits.join("\n")
    );
}
