//! Presence has one writer: the daemon, from its link verdict, keyed by the
//! device key it proved. A one-shot command (`shell`, `exec`, `send`) stamps
//! nothing of its own: it reads what the daemon recorded, and a device its
//! daemon holds no link to shows the daemon's truth. A second stamper read the
//! raw transport and matched the record by name ignoring case, and could
//! contradict `devices`.

/// Files that call `devices_touch` in production code.
const WRITERS: &[&str] = &[
    "cli/src/device_view.rs",  // the definition
    "cli/src/recv_ports.rs",   // the daemon's store port
];

#[test]
fn only_the_daemon_stamps_a_device_as_seen() {
    let mut offenders = Vec::new();
    let mut seen = 0;
    for (file, text) in tunlion_source_scan::workspace_sources(&["cli/src"]) {
        if file.contains("tests") {
            continue;
        }
        seen += 1;
        if tunlion_source_scan::production_keeping_lines(&text).contains("devices_touch(")
            && !WRITERS.contains(&file.as_str())
        {
            offenders.push(file);
        }
    }
    assert!(seen > 100, "the scan saw {seen} files: it is not looking");
    assert!(offenders.is_empty(), "these stamp lastSeen outside the daemon: {offenders:?}");
}
