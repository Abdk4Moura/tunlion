//! "Which peers this device keeps linked" is one fact with one function,
//! `Conn::kept_warm_peers` (pairings plus live mesh members, each with the dial
//! that holds it). The fleet arm decides pair-versus-fleet from it; it never
//! scans the device list for a secret on its own.

const FILES: &[&str] = &[
    "crates/filament-peerloop/src/recv/dispatch/fleet_link.rs",
    "crates/filament-peerloop/src/recv/dispatch/handlers/signaling.rs",
];

/// A device-list scan for a pair secret.
const NEEDLES: &[&str] = &["devices.iter().any(|(_, d)|", ".secret_holders().iter()", "store_devices().iter()"];

fn hits_in(rel: &str, text: &str) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let mut hits = Vec::new();
    for (i, line) in body.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for n in NEEDLES {
            if line.contains(n) {
                hits.push(format!("{rel}:{}: {n}", i + 1));
            }
        }
    }
    hits
}

#[test]
fn the_fleet_arm_reads_the_kept_peers_not_the_device_list() {
    let mut hits = Vec::new();
    let mut seen = 0;
    for (rel, text) in tunlion_source_scan::workspace_sources(&["crates"]) {
        if FILES.contains(&rel.as_str()) {
            seen += 1;
            hits.extend(hits_in(&rel, &text));
        }
    }
    assert_eq!(seen, FILES.len(), "a guarded file moved: the guard must follow it");
    assert!(hits.is_empty(), "the fleet arm decides pair-versus-fleet from kept_warm_peers only: {hits:#?}");
}

#[test]
fn the_guard_sees_a_device_list_scan() {
    let src = "fn f() { let held = devices.iter().any(|(_, d)| d == s); }\n";
    assert!(!hits_in("x.rs", src).is_empty());
}
