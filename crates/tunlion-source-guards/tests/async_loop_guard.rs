//! Async event-loop code must not call blocking utun helpers (`utun_helper::client_*`
//! or `apply_dns`) or open state stores inline (`PersistentAccessStore::open` /
//! `DeviceStore::open`). All such work runs on dedicated blocking workers or
//! `held_reads` / `priority_lane`. The owner-ask book's push read
//! (`owner_ask::link::due_frames`: a stat, the book's file lock, a read and an
//! fsynced write) is the same class, and so is the book work an inbound
//! owner-ask frame does (`on_ask`, `on_withdraw`, `on_reply`, `on_ack`,
//! `note_flood`): the handler hands it to a task, it neither runs it nor
//! awaits it on the loop.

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
    // The owner-ask book (access/owner-asks.json) on an inbound frame: each
    // takes the book's file lock, reads it and writes it back fsynced.
    "link::on_ask(",
    "link::on_withdraw(",
    "link::on_reply(",
    "link::on_ack(",
    "link::note_flood(",
    "book::update(",
    "book::load(",
];

const LOOP_DIRS: &[&str] = &[
    "crates/filament-peerloop/src/recv/dispatch/phases",
];

const LOOP_FILES: &[&str] = &[
    // The control-frame handlers run on the loop: an owner-ask frame's book
    // work goes to `spawn_owner_ask_frame`, never inline nor awaited here.
    "crates/filament-peerloop/src/recv/dispatch/handlers/control.rs",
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

/// A control send awaited on the daemon loop can park forever on a dead or
/// half-open transport's flow control. The channel-ready path (including its
/// identity challenge) must queue the send on the per-link ordered writer.
#[test]
fn channel_ready_sends_control_through_the_writer() {
    let files = [
        "crates/filament-peerloop/src/recv/dispatch/handlers/channel_ready.rs",
        "crates/filament-peerloop/src/recv/identity.rs",
    ];
    let mut hits = Vec::new();
    for file in files {
        let text = tunlion_source_scan::workspace_read(file);
        for (i, line) in tunlion_source_scan::production(&text).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains(".send_control") {
                hits.push(format!("{file}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    assert!(hits.is_empty(), "control sends must go through spawn_control_send, never awaited on the daemon loop:\n{}", hits.join("\n"));
}
