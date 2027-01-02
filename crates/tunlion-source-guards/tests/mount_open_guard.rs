//! It scans every crate, so it lives here: a whole-tree scan inside a product
//! crate makes every change an input of that crate's test shard.

/// The one path that answers a `mount-open`: `open_mount`, which holds a
/// refusal a proof could overturn before answering it. A second caller of
/// the admission, or a second place that answers its refusal, would refuse
/// without that hold, as the gate A failure did.
#[test]
fn a_mount_open_is_answered_only_through_open_mount() {
    let mut found = Vec::new();
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates", "cli/src"]) {
        // Test files drive the admission directly, this one included.
        if rel.ends_with("_tests.rs") || rel.contains("/tests/") {
            continue;
        }
        let code = tunlion_source_scan::production(&text);
        for needle in ["handle_mount_open(", ".refuse(conn)"] {
            if code.contains(needle) {
                found.push(format!("{rel}: {needle}"));
            }
        }
    }
    found.sort();
    assert_eq!(
        found,
        [
            "crates/filament-peerloop/src/mount/mod.rs: handle_mount_open(",
            "crates/filament-peerloop/src/recv/servers.rs: .refuse(conn)",
            "crates/filament-peerloop/src/recv/servers.rs: handle_mount_open(",
        ],
        "a mount-open answered outside recv::servers::open_mount"
    );
}
