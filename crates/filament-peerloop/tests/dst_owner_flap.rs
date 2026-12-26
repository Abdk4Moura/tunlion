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

/// A device of another owner, on the fleet's channel, that keeps reconnecting
/// to a member: the member refuses it, holds nothing extra, and the retries
/// back off.
fn stranger(seed: u64, cycles: u64) -> SimConfig {
    let mut cfg = slow_flap(seed, cycles);
    cfg.nodes.push(node("s"));
    cfg.foreign_owner = vec!["s".to_string()];
    cfg.enrolled = Some(vec!["a".to_string(), "b".to_string()]);
    cfg
}

fn stranger_run() -> filament_peerloop::sim::SimOutcome {
    SimWorld::run(stranger(3, 8))
}

#[test]
fn a_member_refuses_a_device_of_another_owner_and_holds_nothing_for_it() {
    let out = stranger_run();
    let verdicts: Vec<&str> = out
        .events
        .iter()
        .filter(|e| e.node == "a" && e.message.contains("fhello-verdict") && e.message.contains("claimed=\"s\""))
        .filter_map(|e| e.message.split("outcome=").nth(1)?.split_whitespace().next())
        .collect();
    assert!(!verdicts.is_empty(), "the stranger never reached a member");
    assert!(verdicts.iter().all(|v| *v == "rejected"), "a stranger was not refused: {verdicts:?}");
    // The stranger is no member: no route to it, and the members keep theirs.
    for r in out.l3_routes.iter().filter(|r| r.node == "a") {
        assert_eq!(r.peers, vec!["b".to_string()], "a at {}ms", r.at_ms);
    }
    let held: Vec<usize> = out.l3_routes.iter().map(|r| r.transports).collect();
    assert!(held.iter().all(|h| *h <= held[0]), "transports grew: {held:?}");
}

/// A refused device costs the members no object hashing: the access store is not
/// reloaded and re-verified for each attempt. RED: each refused hello reaches
/// `DeviceStore::sibling_admissible`, which reopens the access store
/// (`mesh_reader`, then `PersistentAccessStore::open`, then `load_own_log`) and
/// hashes every object in the log again, about 40 hashes per attempt here.
#[test]
fn a_refused_stranger_costs_the_members_no_object_hashing() {
    let out = stranger_run();
    let hashes: Vec<u64> = out.l3_routes.iter().map(|r| r.hashes).collect();
    // Early writes (first sight of a device) may reload once; after the first
    // minutes, further refused attempts add nothing.
    let steady = &hashes[hashes.len() / 2..];
    assert!(steady.windows(2).all(|w| w[0] == w[1]), "a refused stranger made the members re-hash: {hashes:?}");
}

/// The stranger's redials back off: a device that is refused every time asks
/// less often as it goes. Its dial attempts in a late window are fewer than in
/// an early one.
#[test]
fn a_refused_stranger_redials_less_often_as_it_goes() {
    let out = stranger_run();
    let mut at: Vec<u64> = out.events.iter().filter(|e| e.node == "s" && e.message.contains("ADOPT")).map(|e| e.at_ms).collect();
    at.dedup();
    let window = |from: u64, to: u64| at.iter().filter(|t| (from..to).contains(t)).count();
    let early = window(30_000, 150_000);
    let late = window(390_000, 510_000);
    assert!(early > 0, "the stranger never dialled");
    assert!(late * 2 <= early, "no backoff: {early} dials in the first two minutes, {late} in the last two");
}

fn with_sampling(mut cfg: SimConfig) -> SimConfig {
    for i in 0..40u64 {
        cfg.l3_queries.push(("s".to_string(), 35_000 + i * 7_000));
    }
    cfg
}

/// A refused stranger gives its transports back: its own held transports go
/// back to nothing between attempts, and never pile up.
#[test]
fn a_refused_strangers_transports_are_released_between_attempts() {
    let out = SimWorld::run(with_sampling(stranger(3, 6)));
    let mut held: Vec<(u64, usize)> =
        out.l3_routes.iter().filter(|r| r.node == "s").map(|r| (r.at_ms, r.node_transports)).collect();
    held.sort();
    assert!(held.iter().all(|(_, n)| *n <= 4), "transports piled up on the stranger: {held:?}");
    for w in held.chunks(10) {
        assert!(w.iter().any(|(_, n)| *n == 0), "no refusal released its transports within 70 s: {w:?}");
    }
}

/// Chaos on top: dropped, doubled and reordered messages (hello nonce retries)
/// and a hang in the member's peer connect. The members still count each other
/// members, the stranger is still refused, and nothing piles up.
#[test]
fn nonce_retries_and_a_hung_connect_do_not_change_who_is_a_member() {
    use filament_peerloop::sim::{HangSite, MessageChaosPolicy};
    for seed in 0..12u64 {
        let mut cfg = with_sampling(stranger(seed, 6));
        cfg.schedule.push(ScheduledFault {
            at_ms: 0,
            fault: Fault::SetMessageChaos { policy: MessageChaosPolicy { drop_pct: 15, duplicate_pct: 15, reorder_max_delay_ms: 300 } },
        });
        cfg.schedule.push(ScheduledFault {
            at_ms: 100_000,
            fault: Fault::Hang { node: "a".to_string(), site: HangSite::PeerConnect, duration_ms: 20_000 },
        });
        let out = SimWorld::run(cfg);
        // The refusals that are right: a member's line about the stranger, and
        // the stranger's lines about the members (to it they are another owner's).
        let names: Vec<String> = ["a", "b", "s"].iter().map(|n| n.to_string()).collect();
        let fleet = filament_peerloop::sim::fleet::SimFleet::new(seed, &names).expect("sim fleet");
        let s_key = hex::encode(fleet.member("s").expect("s").device_pub())[..20].to_string();
        let wrong: Vec<_> = out
            .events
            .iter()
            .filter(|e| e.node != "s" && WRONG.iter().any(|w| e.message.contains(w)) && !e.message.contains(&s_key))
            .map(|e| format!("{}ms {}: {}", e.at_ms, e.node, e.message))
            .collect();
        assert!(wrong.is_empty(), "seed {seed}: membership verdict broke:\n{}", wrong.join("\n"));
        let held: Vec<usize> = out.l3_routes.iter().filter(|r| r.node == "s").map(|r| r.node_transports).collect();
        assert!(held.iter().all(|n| *n <= 6), "seed {seed}: transports piled up: {held:?}");
        let hashes: Vec<u64> = out.l3_routes.iter().map(|r| r.hashes).collect();
        eprintln!("seed {seed}: hashes {:?}..{:?}", hashes.iter().min(), hashes.iter().max());
    }
}

/// A stranger that also holds a pair secret with `a`. The pairing grants what
/// a pairing grants, between the two of them: it must not lift the other
/// owner's device into the mesh (no route, no fleet standing).
fn paired_stranger(seed: u64) -> SimConfig {
    let mut cfg = with_sampling(stranger(seed, 4));
    for n in cfg.nodes.iter_mut() {
        match n.name.as_str() {
            "a" => n.peers.push(("s".to_string(), "pair-secret-as".to_string())),
            "s" => n.peers.push(("a".to_string(), "pair-secret-as".to_string())),
            _ => {}
        }
    }
    cfg
}

/// What the pairing grants is pairwise: `a` may route to the stranger it paired
/// with. Nothing spreads past the pair: `b` (a member, unpaired with it) holds
/// no route to it, and no fleet standing is given.
#[test]
fn a_pair_secret_grants_the_pair_and_nothing_mesh_wide() {
    for seed in 0..6u64 {
        let mut cfg = paired_stranger(seed);
        for i in 0..8u64 {
            cfg.l3_queries.push(("b".to_string(), 35_000 + i * 30_000));
            cfg.l3_queries.push(("a".to_string(), 35_000 + i * 30_000));
        }
        let out = SimWorld::run(cfg);
        for r in &out.l3_routes {
            match r.node.as_str() {
                "b" => assert_eq!(r.peers, vec!["a".to_string()], "seed {seed}: b routes to {:?} at {}ms", r.peers, r.at_ms),
                // The stranger's own routes are not asserted: the sim enrols one owner's
                // members in every access store, so `s` counts `a` and `b` its own mesh.
                "s" => {}
                _ => assert!(r.peers.contains(&"b".to_string()), "seed {seed}: a lost its member route at {}ms", r.at_ms),
            }
        }
        let admitted = out.events.iter().any(|e| {
            e.node == "a" && e.message.contains("fhello-verdict") && e.message.contains("claimed=\"s\"") && e.message.contains("outcome=admitted")
        });
        assert!(!admitted, "seed {seed}: a paired stranger was admitted to the fleet");
    }
}

/// The stranger reaches the members over the relay only (no direct path).
fn relay_only_stranger(seed: u64) -> SimConfig {
    let mut cfg = with_sampling(stranger(seed, 6));
    for m in ["a", "b"] {
        cfg.schedule.push(ScheduledFault {
            at_ms: 0,
            fault: Fault::Partition { a: m.to_string(), b: "s".to_string(), proto: Proto::Udp },
        });
    }
    cfg
}

#[test]
fn a_stranger_refused_over_the_relay_releases_its_transports_too() {
    let out = SimWorld::run(relay_only_stranger(3));
    let mut held: Vec<(u64, usize)> =
        out.l3_routes.iter().filter(|r| r.node == "s").map(|r| (r.at_ms, r.node_transports)).collect();
    held.sort();
    eprintln!("relay-only s transports: {held:?}");
    assert!(held.iter().all(|(_, n)| *n <= 4), "transports piled up on the relay-only stranger: {held:?}");
    for w in held.chunks(10) {
        assert!(w.iter().any(|(_, n)| *n == 0), "no refusal released its transports within 70 s: {w:?}");
    }
}

/// A link that is authenticated only by the fleet's rendezvous secret, whose
/// fleet hello then fails (another owner's certificate), is no member and no
/// pairing: it holds no overlay route. RED: after the first refusal the
/// stranger redials as a fleet link (`expected_secret` is the rendezvous
/// secret), `announce_store_check` takes that for a pair secret
/// (`paired = link.expected_secret.is_some()`), skips the membership check, and
/// grants the route in the window before the failing hello drops the link.
#[test]
fn a_fleet_secret_link_with_a_failing_hello_gets_no_overlay_route() {
    let mut cfg = relay_only_stranger(3);
    for i in 0..30u64 {
        cfg.l3_queries.push(("a".to_string(), 1_000 + i * 2_000));
    }
    let out = SimWorld::run(cfg);
    let mut seen: Vec<(u64, Vec<String>)> =
        out.l3_routes.iter().filter(|r| r.node == "a").map(|r| (r.at_ms, r.peers.clone())).collect();
    seen.sort();
    let first = seen.iter().find(|(_, p)| p.contains(&"s".to_string()));
    assert!(first.is_none(), "a granted the non-member stranger an overlay route, first seen at {first:?}");
}

#[test]
fn a_relay_only_stranger_redials_less_often_as_it_goes() {
    let out = SimWorld::run(relay_only_stranger(3));
    let mut at: Vec<u64> = out.events.iter().filter(|e| e.node == "s" && e.message.contains("ADOPT")).map(|e| e.at_ms).collect();
    at.dedup();
    let window = |from: u64, to: u64| at.iter().filter(|t| (from..to).contains(t)).count();
    let (early, late) = (window(30_000, 150_000), window(390_000, 510_000));
    eprintln!("relay-only dials: early {early}, late {late}");
    assert!(early > 0, "the stranger never dialled");
    assert!(late * 2 <= early, "no backoff over the relay: {early} dials in the first two minutes, {late} in the last two");
}

