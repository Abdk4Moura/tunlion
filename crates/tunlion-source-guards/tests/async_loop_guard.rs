//! Async event-loop code must not call blocking utun helpers (`utun_helper::client_*`
//! or `apply_dns`) or open state stores inline (`PersistentAccessStore::open` /
//! `DeviceStore::open`). All such work runs on dedicated blocking workers or
//! `held_reads` / `priority_lane`. The owner-ask book's push read
//! (`owner_ask::link::due_frames`: a stat, the book's file lock, a read and an
//! fsynced write) is the same class.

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
    "due_frames(",
];

const LOOP_DIRS: &[&str] = &[
    "crates/filament-peerloop/src/recv/dispatch/phases",
];

const LOOP_FILES: &[&str] = &[
    "crates/filament-peerloop/src/l3/mod.rs",
    "crates/filament-peerloop/src/send/engine.rs",
];

#[test]
fn no_blocking_helper_or_store_io_in_async_loop() {
    let mut scanned = 0;
    let mut hits = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]) {
        let rel = rel.as_str();
        let in_scope = LOOP_FILES.contains(&rel)
            || LOOP_DIRS.iter().any(|d| rel.starts_with(d));
        if !in_scope {
            continue;
        }
        scanned += 1;
        for (i, line) in tunlion_source_scan::production(&text).lines().enumerate() {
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
