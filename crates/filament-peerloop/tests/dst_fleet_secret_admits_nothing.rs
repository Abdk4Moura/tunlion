#![cfg(feature = "sim")]
//! Knowing the fleet channel admits nothing. Every member derives the same
//! fleet secret from the mesh's genesis, and a device that once held it keeps
//! it: a removed member's fleet.rv still names the members' channel, and any
//! device that learned the secret can meet the members there. So a hello
//! that arrives with the real secret must still be judged by the key it
//! proves: a removed member's key is refused as cut in the store, another
//! owner's key is refused as another owner's, and neither is ever admitted.
//!
//! In the simulator every fleet device, members and these two alike, holds
//! the fleet's one secret and meets on its one channel.

use filament_peerloop::sim::{NodeSpec, SimConfig, SimWorld};

fn node(n: &str) -> NodeSpec {
    NodeSpec { name: n.to_string(), uid: format!("uid-{n}"), peers: Vec::new() }
}

fn world(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        duration_ms: 90_000,
        nodes: vec![node("a"), node("b"), node("r"), node("s")],
        reach: true,
        fleet: true,
        l3: true,
        identity_proofs: true,
        fleet_primary: Some("a".to_string()),
        enrolled: Some(vec!["a".to_string(), "b".to_string()]),
        removed: vec!["r".to_string()],
        foreign_owner: vec!["s".to_string()],
        ..Default::default()
    }
}

fn said<'a>(out: &'a filament_peerloop::sim::SimOutcome, member: &'a str, what: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    out.events.iter().filter(move |e| e.node == member && e.message.contains(what)).map(|e| e.message.as_str())
}

/// Every member meets both on the fleet channel and refuses each by the key
/// it proved there: the removed member as cut in the store (its link told it
/// is revoked), the other owner's device as another owner's. Neither is ever
/// admitted, and no member holds a route to either.
#[test]
fn a_hello_with_the_real_fleet_secret_from_a_removed_or_foreign_key_is_refused_by_every_member() {
    for seed in [1u64, 7, 23] {
        let out = SimWorld::run(world(seed));
        for member in ["a", "b"] {
            let removed = said(&out, member, "step=refused reason=device-revoked").count();
            assert!(removed > 0, "seed {seed}: {member} never refused the removed member as removed");
            let foreign = said(&out, member, "refused: another owner's device").count();
            assert!(foreign > 0, "seed {seed}: {member} never refused the other owner's device");
            for who in ["r", "s"] {
                let (joined, verified) = (format!("fleet device '{who}' joined"), format!("verified=Some(\"{who}\")"));
                let admitted: Vec<_> = said(&out, member, &joined).chain(said(&out, member, &verified)).collect();
                assert!(admitted.is_empty(), "seed {seed}: {member} admitted {who}: {admitted:?}");
            }
        }
        for r in out.l3_routes.iter().filter(|r| r.node == "a" || r.node == "b") {
            assert!(
                !r.peers.iter().any(|p| p == "r" || p == "s"),
                "seed {seed}: {} routes to a refused device at {}ms: {:?}",
                r.node,
                r.at_ms,
                r.peers
            );
        }
    }
}
