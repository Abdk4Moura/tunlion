#![cfg(feature = "sim")]
//! The overlay control-plane decision in the simulator: which peers each
//! daemon admits a route for, with no data plane.

use filament_peerloop::sim::{Fault, NodeSpec, Proto, ScheduledFault, SimConfig, SimWorld};

fn node(n: &str) -> NodeSpec {
    NodeSpec { name: n.to_string(), uid: format!("uid-{n}"), peers: Vec::new() }
}

/// `a` holds the owner key. `b` and `c` joined by a code: the access engine
/// counts them members, but neither holds a certificate the owner signed, so
/// their fleet hellos never verify. No link carries a pair secret.
fn code_joined(seed: u64, uncertified: &[&str]) -> SimConfig {
    let nodes = ["a", "b", "c"];
    SimConfig {
        seed,
        duration_ms: 30_000,
        nodes: nodes.iter().map(|n| node(n)).collect(),
        reach: true,
        fleet: true,
        l3: true,
        identity_proofs: true,
        fleet_primary: Some("a".to_string()),
        uncertified: uncertified.iter().map(|s| s.to_string()).collect(),
        l3_queries: nodes.iter().map(|n| (n.to_string(), 25_000)).collect(),
        ..Default::default()
    }
}

#[test]
fn code_joined_members_get_overlay_routes_both_ways() {
    let out = SimWorld::run(code_joined(7, &["b", "c"]));
    let by = routes(&out);
    assert_eq!(by["a"], vec!["b", "c"]);
    assert_eq!(by["b"], vec!["a", "c"]);
    assert_eq!(by["c"], vec!["a", "b"]);
}

fn routes(out: &filament_peerloop::sim::SimOutcome) -> std::collections::BTreeMap<String, Vec<String>> {
    out.l3_routes.iter().map(|r| (r.node.clone(), r.peers.clone())).collect()
}

/// The same members with direct paths blocked, so every link rides the relay.
#[test]
fn code_joined_members_get_overlay_routes_over_the_relay() {
    let mut cfg = code_joined(7, &["b", "c"]);
    for (x, y) in [("a", "b"), ("a", "c"), ("b", "c")] {
        cfg.schedule.push(ScheduledFault {
            at_ms: 0,
            fault: Fault::Partition { a: x.to_string(), b: y.to_string(), proto: Proto::Udp },
        });
    }
    let out = SimWorld::run(cfg);
    let by = routes(&out);
    assert_eq!(by["a"], vec!["b", "c"]);
    assert_eq!(by["b"], vec!["a", "c"]);
    assert_eq!(by["c"], vec!["a", "b"]);
}
