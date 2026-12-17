#![cfg(feature = "sim")]
//! dovm's flapping owner link in the simulator: two devices the owner
//! enrolled, a link that drops and returns, restarts. After the churn each
//! side must still count the other a member of the mesh: never "another
//! owner", never "not a member".

use filament_peerloop::sim::{Fault, NodeSpec, Proto, ScheduledFault, SimConfig, SimWorld};

fn node(n: &str) -> NodeSpec {
    NodeSpec { name: n.to_string(), uid: format!("uid-{n}"), peers: Vec::new() }
}

fn churn(seed: u64, cycles: u64) -> SimConfig {
    let mut cfg = SimConfig {
        seed,
        duration_ms: 20_000 + cycles * 12_000,
        nodes: vec![node("a"), node("b")],
        reach: true,
        fleet: true,
        l3: true,
        identity_proofs: true,
        fleet_primary: Some("a".to_string()),
        ..Default::default()
    };
    for i in 0..cycles {
        let at = 10_000 + i * 12_000;
        let (a, b) = ("a".to_string(), "b".to_string());
        cfg.schedule.push(ScheduledFault { at_ms: at, fault: Fault::Partition { a: a.clone(), b: b.clone(), proto: Proto::Udp } });
        cfg.schedule.push(ScheduledFault { at_ms: at + 6_000, fault: Fault::HealPartition { a, b } });
        cfg.l3_queries.push(("a".to_string(), at + 11_000));
        cfg.l3_queries.push(("b".to_string(), at + 11_000));
    }
    cfg
}

const WRONG: [&str; 2] = ["of another owner", "not a member of the mesh"];

#[test]
fn an_owner_enrolled_pair_stays_members_through_link_churn() {
    let out = SimWorld::run(churn(11, 4));
    let wrong: Vec<_> = out
        .events
        .iter()
        .filter(|e| WRONG.iter().any(|w| e.message.contains(w)))
        .map(|e| format!("{}ms {}: {}", e.at_ms, e.node, e.message))
        .collect();
    assert!(wrong.is_empty(), "membership verdict broke:\n{}", wrong.join("\n"));
    for r in &out.l3_routes {
        let other = if r.node == "a" { "b" } else { "a" };
        assert_eq!(r.peers, vec![other.to_string()], "{} at {}ms holds no route to its enrolled peer", r.node, r.at_ms);
    }
}

#[test]
fn an_owner_enrolled_pair_stays_members_through_restarts_over_many_seeds() {
    for seed in 0..40u64 {
        for restart in ["a", "b"] {
            let mut cfg = churn(seed, 3);
            cfg.restart_node = Some((restart.to_string(), 15_000, 18_000));
            let out = SimWorld::run(cfg);
            let wrong: Vec<_> = out
                .events
                .iter()
                .filter(|e| WRONG.iter().any(|w| e.message.contains(w)))
                .map(|e| format!("{}ms {}: {}", e.at_ms, e.node, e.message))
                .collect();
            assert!(wrong.is_empty(), "seed {seed} restart {restart}:\n{}", wrong.join("\n"));
        }
    }
}

/// Canary: the sim does emit the fleet verdict lines this scenario watches.
#[test]
fn the_sim_traces_fleet_hello_verdicts() {
    let out = SimWorld::run(churn(1, 1));
    assert!(
        out.events.iter().any(|e| e.message.contains("fhello") || e.message.contains("fleet")),
        "no fleet line traced: {:?}",
        out.events.iter().take(5).collect::<Vec<_>>()
    );
}

/// dovm's period: the link drops for 20 s of every 60 s. Each cycle ends with
/// a quiet sample of the hashes the world has made.
fn slow_flap(seed: u64, cycles: u64) -> SimConfig {
    let mut cfg = churn(seed, 0);
    cfg.duration_ms = 30_000 + cycles * 60_000;
    cfg.l3_queries.clear();
    for i in 0..cycles {
        let at = 30_000 + i * 60_000;
        let (a, b) = ("a".to_string(), "b".to_string());
        cfg.schedule.push(ScheduledFault { at_ms: at, fault: Fault::Partition { a: a.clone(), b: b.clone(), proto: Proto::Udp } });
        cfg.schedule.push(ScheduledFault { at_ms: at + 20_000, fault: Fault::HealPartition { a, b } });
        cfg.l3_queries.push(("a".to_string(), at + 55_000));
    }
    cfg
}

#[test]
fn a_reconnect_does_not_rehash_an_unchanged_object_set() {
    let out = SimWorld::run(slow_flap(3, 6));
    let samples: Vec<u64> = out.l3_routes.iter().map(|r| r.hashes).collect();
    eprintln!("hash samples per cycle: {samples:?}");
    let deltas: Vec<u64> = samples.windows(2).map(|w| w[1] - w[0]).collect();
    eprintln!("hashes per reconnect cycle: {deltas:?}");
    assert!(deltas.iter().all(|d| *d == 0), "a reconnect re-hashed an unchanged object set: {deltas:?}");
}

#[test]
fn transport_resources_return_to_baseline_after_each_flap() {
    let out = SimWorld::run(slow_flap(3, 8));
    let held: Vec<usize> = out.l3_routes.iter().map(|r| r.transports).collect();
    eprintln!("transports held per cycle: {held:?}");
    let base = held[0];
    assert!(held.iter().all(|h| *h <= base), "transports grew with each flap: {held:?}");
}
