#![cfg(feature = "sim")]

use std::time::Instant;

use filament_peerloop::sim::{
    Fault, NodeSpec, Proto, ScheduledFault, SimConfig, SimMutant, SimSend, SimWorld,
};

fn two_node_config(seed: u64, duration_ms: u64) -> SimConfig {
    let secret = "sim-shared-secret-alpha-bravo".to_string();
    SimConfig {
        seed,
        duration_ms,
        nodes: vec![
            NodeSpec {
                name: "alpha".to_string(),
                uid: "uid-alpha".to_string(),
                peers: vec![("bravo".to_string(), secret.clone())],
            },
            NodeSpec {
                name: "bravo".to_string(),
                uid: "uid-bravo".to_string(),
                peers: vec![("alpha".to_string(), secret)],
            },
        ],
        schedule: Vec::new(),
        restart_node: None,
        cap_status_queries: vec![("alpha".to_string(), 6_000)],
        inline_stall_injection: None,
        mutant: SimMutant::None,
        ..Default::default()
    }
}

#[test]
fn test_two_daemon_connect_and_determinism() {
    let cfg = two_node_config(42, 8_000);
    let run1 = SimWorld::run(cfg.clone());
    let run2 = SimWorld::run(cfg);

    assert!(
        run1.budget_violations.is_empty(),
        "unexpected budget violations: {:?}",
        run1.budget_violations
    );
    assert!(
        run1.events
            .iter()
            .any(|e| e.message.contains("known device") && e.message.contains("connecting")),
        "expected known-device connection attempt in trace, got {} events: {:?}",
        run1.events.len(),
        run1.events
    );
    assert!(
        run1.cap_status_results
            .iter()
            .any(|r| r.response["ok"] == true),
        "expected CapStatus ok:true, got {:?}",
        run1.cap_status_results
    );
    assert_eq!(
        run1.events, run2.events,
        "same seed must produce identical log events"
    );
    assert_eq!(
        run1.trace_hash, run2.trace_hash,
        "same seed must produce bit-exact trace hash"
    );
}

#[test]
fn test_replay_loop_stall_under_loss() {
    // Replays fuzz/chaos/corpus/loop-stall-under-loss-debug.json (seed 391743414)
    let mut cfg = two_node_config(391_743_414, 48_000);
    cfg.schedule = vec![
        ScheduledFault {
            at_ms: 0,
            fault: Fault::Impair {
                node: "bravo".to_string(),
                delay_ms: 80,
                jitter_ms: 50,
                loss_pct: 30,
            },
        },
        ScheduledFault {
            at_ms: 5_400,
            fault: Fault::Partition {
                a: "alpha".to_string(),
                b: "bravo".to_string(),
                proto: Proto::All,
            },
        },
        ScheduledFault {
            at_ms: 7_500,
            fault: Fault::HealPartition {
                a: "alpha".to_string(),
                b: "bravo".to_string(),
            },
        },
        ScheduledFault {
            at_ms: 45_000,
            fault: Fault::ClearImpair {
                node: "bravo".to_string(),
            },
        },
    ];
    cfg.cap_status_queries = vec![("bravo".to_string(), 10_000), ("alpha".to_string(), 20_000)];

    let outcome = SimWorld::run(cfg);
    assert!(
        outcome.budget_violations.is_empty(),
        "loop stall regression under loss: {:?}",
        outcome.budget_violations
    );
    assert_eq!(outcome.cap_status_results.len(), 2);
    for res in &outcome.cap_status_results {
        assert_eq!(res.response["ok"], true, "cap status failed: {res:?}");
        assert!(
            res.latency_ms < 1_000,
            "cap status stalled {}ms on {}",
            res.latency_ms,
            res.node
        );
    }
}

#[test]
fn test_replay_status_stall_blackhole_plus_peer_restart() {
    // Replays fuzz/chaos/corpus/status-stall-blackhole-plus-peer-restart.json (seed 950782088)
    let sec_ab = "sim-sec-alpha-bravo".to_string();
    let sec_ac = "sim-sec-alpha-charlie".to_string();
    let sec_bc = "sim-sec-bravo-charlie".to_string();
    let cfg = SimConfig {
        seed: 950_782_088,
        duration_ms: 60_000,
        nodes: vec![
            NodeSpec {
                name: "alpha".to_string(),
                uid: "uid-alpha".to_string(),
                peers: vec![
                    ("bravo".to_string(), sec_ab.clone()),
                    ("charlie".to_string(), sec_ac.clone()),
                ],
            },
            NodeSpec {
                name: "bravo".to_string(),
                uid: "uid-bravo".to_string(),
                peers: vec![
                    ("alpha".to_string(), sec_ab),
                    ("charlie".to_string(), sec_bc.clone()),
                ],
            },
            NodeSpec {
                name: "charlie".to_string(),
                uid: "uid-charlie".to_string(),
                peers: vec![
                    ("alpha".to_string(), sec_ac),
                    ("bravo".to_string(), sec_bc),
                ],
            },
        ],
        schedule: vec![
            ScheduledFault {
                at_ms: 900,
                fault: Fault::Partition {
                    a: "alpha".to_string(),
                    b: "charlie".to_string(),
                    proto: Proto::Udp,
                },
            },
            ScheduledFault {
                at_ms: 4_900,
                fault: Fault::BlackholeSignaling {
                    node: "charlie".to_string(),
                    active: true,
                },
            },
            ScheduledFault {
                at_ms: 8_700,
                fault: Fault::HealPartition {
                    a: "alpha".to_string(),
                    b: "charlie".to_string(),
                },
            },
            ScheduledFault {
                at_ms: 54_600,
                fault: Fault::BlackholeSignaling {
                    node: "charlie".to_string(),
                    active: false,
                },
            },
        ],
        restart_node: Some(("bravo".to_string(), 18_500, 21_800)),
        cap_status_queries: vec![("charlie".to_string(), 39_100)],
        inline_stall_injection: None,
        mutant: SimMutant::None,
        ..Default::default()
    };

    let outcome = SimWorld::run(cfg);
    assert!(
        outcome.budget_violations.is_empty(),
        "loop stall detected under blackhole+restart: {:?}",
        outcome.budget_violations
    );
    assert_eq!(outcome.cap_status_results.len(), 1);
    let st = &outcome.cap_status_results[0];
    assert_eq!(st.response["ok"], true, "status failed: {st:?}");
    assert!(
        st.latency_ms < 1_000,
        "status on blackholed charlie stalled {}ms",
        st.latency_ms
    );
}

#[test]
fn test_oracle_catches_injected_inline_stall() {
    let mut cfg = two_node_config(777, 10_000);
    cfg.inline_stall_injection = Some((2_000, 1_500));
    let outcome = SimWorld::run(cfg);
    assert!(
        !outcome.budget_violations.is_empty(),
        "expected LOOP-BUDGET-EXCEEDED oracle violation, got 0 violations; events={:?}",
        outcome.events
    );
    assert!(
        outcome
            .budget_violations
            .iter()
            .any(|v| v.contains("LOOP-BUDGET-EXCEEDED") && v.contains("budget_ms=1000")),
        "unexpected oracle format: {:?}",
        outcome.budget_violations
    );
}

#[test]
fn test_throughput_benchmark() {
    const RUNS: usize = 100;
    let t0 = Instant::now();
    for i in 0..RUNS {
        let cfg = two_node_config(10_000 + i as u64, 5_000);
        let outcome = SimWorld::run(cfg);
        assert!(
            outcome.budget_violations.is_empty(),
            "run {i} had violations: {:?}",
            outcome.budget_violations
        );
    }
    let elapsed = t0.elapsed();
    let runs_per_sec = RUNS as f64 / elapsed.as_secs_f64();
    println!(
        "DST_BENCHMARK: runs={} wall_ms={} runs_per_sec={:.2}",
        RUNS,
        elapsed.as_millis(),
        runs_per_sec
    );
    assert!(runs_per_sec > 5.0, "too slow: {runs_per_sec:.2} runs/sec");
}

fn fleet_config(seed: u64, dials: Vec<(u64, &str)>) -> SimConfig {
    let (ab, ac, bc) = ("s-ab".to_string(), "s-ac".to_string(), "s-bc".to_string());
    let node = |n: &str, u: &str, peers: Vec<(&str, &String)>| NodeSpec {
        name: n.to_string(),
        uid: u.to_string(),
        peers: peers.into_iter().map(|(p, s)| (p.to_string(), s.clone())).collect(),
    };
    SimConfig {
        seed,
        duration_ms: 40_000,
        nodes: vec![
            node("alpha", "uid-alpha", vec![("bravo", &ab), ("charlie", &ac)]),
            node("bravo", "uid-bravo", vec![("alpha", &ab), ("charlie", &bc)]),
            node("charlie", "uid-charlie", vec![("alpha", &ac), ("bravo", &bc)]),
        ],
        reach: true,
        fleet: true,
        one_shot_dials: dials
            .into_iter()
            .map(|(at_ms, t)| filament_peerloop::sim::OneShotDial {
                at_ms,
                target: t.to_string(),
            })
            .collect(),
        ..Default::default()
    }
}

/// With no fault, a one-shot fleet dial of a live daemon is answered, for
/// either order of the two session ids (they are random in the reach world,
/// so a spread of seeds covers both), and the oracle is not vacuous.
#[test]
fn test_one_shot_fleet_dial_is_answered_on_a_clean_world() {
    let mut answered = 0;
    for seed in 1..=12u64 {
        let cfg = fleet_config(seed, vec![(6_000, "bravo"), (12_000, "charlie"), (18_000, "alpha")]);
        let out = SimWorld::run(cfg.clone());
        let v = filament_peerloop::sim::evaluate_oracles(&out, &cfg);
        assert!(v.is_empty(), "seed {seed}: {v:?}");
        answered += out
            .net_events
            .iter()
            .filter(|e| e.event.starts_with("oneshot:answered:"))
            .count();
        // Deterministic replay with the new world.
        let again = SimWorld::run(cfg);
        if out.trace_hash != again.trace_hash {
            for (a, b) in out.events.iter().zip(again.events.iter()) {
                if a != b {
                    println!("FIRST_EV_DIFF: {a:?}\n          vs {b:?}");
                    break;
                }
            }
            for (a, b) in out.net_events.iter().zip(again.net_events.iter()) {
                if a.event != b.event || a.at_ms != b.at_ms {
                    println!("FIRST_NET_DIFF: {a:?}\n           vs {b:?}");
                    break;
                }
            }
        }
        assert_eq!(out.trace_hash, again.trace_hash, "seed {seed} did not replay");
    }
    assert_eq!(answered, 36);
}

/// The fleet paths run: daemons of one fleet verify each other's
/// production `fleet-hello` over the direct link's channel binding.
#[test]
fn test_fleet_daemons_verify_each_others_hello() {
    let cfg = fleet_config(3, vec![]);
    let out = SimWorld::run(cfg);
    let verified = out
        .events
        .iter()
        .filter(|e| e.message.contains("step=verified") || e.message.contains("step=admitted"))
        .count();
    let refused = out
        .events
        .iter()
        .filter(|e| e.message.contains("fleet-hello") && (e.message.contains("rejected") || e.message.contains("refused")))
        .map(|e| e.message.clone())
        .collect::<Vec<_>>();
    println!("FLEET_HELLO: admitted_lines={verified} refused={refused:?}");
    assert!(refused.is_empty(), "fleet-hello refused: {refused:?}");
    assert!(verified >= 2, "no fleet-hello was verified");
}

/// A slow disk makes a durable write ON the loop visible to the loop-budget
/// oracle, and leaves an off-loop write alone: on clean main every periodic
/// store write runs on a blocking thread, so a slow disk alone trips nothing
/// in a world with no fleet traffic.
#[test]
fn test_slow_disk_is_invisible_when_writes_stay_off_the_loop() {
    let mut cfg = two_node_config(77, 70_000);
    cfg.reach = true;
    cfg.schedule = vec![
        ScheduledFault { at_ms: 1_000, fault: Fault::SlowDisk { node: "alpha".to_string(), write_ms: 2_500 } },
        ScheduledFault { at_ms: 65_000, fault: Fault::ClearSlowDisk { node: "alpha".to_string() } },
    ];
    let out = SimWorld::run(cfg);
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// The first verified fleet-hello from a sibling this daemon holds no record
/// for makes it index that sibling (`devices_upsert_atomic`: a locked
/// read-modify-write of devices.json with an fsync). With every disk slower
/// than the loop budget, that write must not run on the event loop: the
/// loop-budget oracle fires on the first hello if it does.
#[test]
fn test_first_fleet_hello_index_write_stays_off_the_loop() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.schedule = ["alpha", "bravo", "charlie"]
        .iter()
        .map(|n| ScheduledFault {
            at_ms: 0,
            fault: Fault::SlowDisk { node: n.to_string(), write_ms: 1_500 },
        })
        .collect();
    let out = SimWorld::run(cfg.clone());
    assert_eq!(out.trace_hash, SimWorld::run(cfg).trace_hash, "did not replay");
    let indexed: Vec<String> = out
        .events
        .iter()
        .filter(|e| e.message.contains("fleet peer indexed as"))
        .map(|e| format!("{}: {}", e.node, e.message))
        .collect();
    println!("FLEET_INDEXED: {indexed:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: the fleet-hello did index a sibling under the slow disk.
    assert!(!indexed.is_empty(), "no fleet sibling was indexed");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// Every `fleet-hello` carries an announce sequence that must stay strictly
/// increasing across a restart (`filament_overlay::next_announce_seq_at`), so
/// it is kept on disk. With every disk slower than the loop budget, taking the
/// next number must not wait for that disk on the event loop: the hello is
/// signed in the `ChannelReady` handler, and the loop-budget oracle fires
/// there if it does. The numbers must still only go up, also after alpha
/// restarts, or its siblings would refuse its announces.
#[test]
fn test_fleet_hello_announce_seq_stays_off_the_loop() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 45_000;
    cfg.restart_node = Some(("alpha".to_string(), 20_000, 23_000));
    cfg.schedule = ["alpha", "bravo", "charlie"]
        .iter()
        .map(|n| ScheduledFault {
            at_ms: 0,
            fault: Fault::SlowDisk { node: n.to_string(), write_ms: 1_500 },
        })
        .collect();
    let out = SimWorld::run(cfg.clone());
    let again = SimWorld::run(cfg);
    let seqs: Vec<(u64, u64)> = out
        .events
        .iter()
        .filter(|e| e.node == "alpha")
        .filter_map(|e| {
            let (_, n) = e.message.split_once("sim: fleet-hello announce seq ")?;
            Some((e.at_ms, n.trim().parse().ok()?))
        })
        .collect();
    let verified = |node: &str, after_ms: u64| {
        out.events
            .iter()
            .filter(|e| e.node == node && e.at_ms >= after_ms && e.message.contains("step=verified"))
            .count()
    };
    println!("ALPHA_SEQS: {seqs:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: alpha signed hellos before and after its restart, and its
    // siblings verified them on both sides of it.
    assert!(seqs.iter().any(|(t, _)| *t < 20_000), "no hello before the restart: {seqs:?}");
    assert!(seqs.iter().any(|(t, _)| *t >= 23_000), "no hello after the restart: {seqs:?}");
    for member in ["bravo", "charlie"] {
        assert!(verified(member, 0) > 0, "{member} verified no hello");
        assert!(verified(member, 23_000) > 0, "{member} verified no hello after alpha restarted");
    }
    // Strictly increasing over the whole run, the restart included.
    assert!(
        seqs.windows(2).all(|w| w[1].1 > w[0].1),
        "announce sequence went back: {seqs:?}"
    );
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
    assert_eq!(out.trace_hash, again.trace_hash, "did not replay");
}

/// A certificate renewal writes on both ends: the owner upserts the renewed
/// certificate into its device record before it acks
/// (`renew_device_cert`), and the requester writes its own certificate
/// record when it adopts the ack (`adopt_renewed_cert`). Each is a durable
/// write. With every disk slower than the loop budget, neither may run on
/// the event loop: the loop-budget oracle fires if one does. The ack must
/// still follow the owner's write.
#[test]
fn test_cert_renewal_writes_stay_off_the_loop() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.fleet_primary = Some("alpha".to_string());
    cfg.renewal_due = vec!["bravo".to_string()];
    cfg.schedule = ["alpha", "bravo", "charlie"]
        .iter()
        .map(|n| ScheduledFault {
            at_ms: 0,
            fault: Fault::SlowDisk { node: n.to_string(), write_ms: 1_500 },
        })
        .collect();
    let out = SimWorld::run(cfg.clone());
    assert_eq!(out.trace_hash, SimWorld::run(cfg).trace_hash, "did not replay");
    let first = |node: &str, needle: &str| {
        out.events
            .iter()
            .position(|e| e.node == node && e.message.contains(needle))
    };
    let renewed = first("alpha", "renewed certificate for");
    let adopted = first("bravo", "certificate renewed");
    let renewal_lines: Vec<String> = out
        .events
        .iter()
        .filter(|e| e.message.contains("renew"))
        .map(|e| format!("{}@{}: {}", e.node, e.at_ms, e.message))
        .collect();
    println!("RENEWAL: {renewal_lines:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: the owner renewed and the requester adopted the renewal,
    // under the slow disk.
    let renewed = renewed.expect("the owner never renewed a certificate");
    let adopted = adopted.expect("the requester never adopted a renewed certificate");
    // The requester adopts only what the owner acked, after its write.
    assert!(renewed < adopted, "adopted at event {adopted} before the owner renewed at {renewed}");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// Owner roster push: the primary mints the roster (`mint_roster`), which
/// writes its owner state durably when the epoch or the validity changes,
/// and pushes it to every live link; each member stores a newer roster
/// (`verify_and_store_roster`), also a durable write. With every disk slower
/// than the loop budget, none of it may run on the event loop: the
/// loop-budget oracle fires on `roster-push` (owner) or `Control:roster`
/// (member) if it does. A member must accept the roster only after the
/// owner wrote its state, and the epoch must not move or repeat across an
/// owner restart.
#[test]
fn test_roster_push_writes_stay_off_the_loop() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 45_000;
    cfg.fleet_primary = Some("alpha".to_string());
    cfg.restart_node = Some(("alpha".to_string(), 20_000, 23_000));
    cfg.schedule = ["alpha", "bravo", "charlie"]
        .iter()
        .map(|n| ScheduledFault {
            at_ms: 0,
            fault: Fault::SlowDisk { node: n.to_string(), write_ms: 1_500 },
        })
        .collect();
    let out = SimWorld::run(cfg.clone());
    let again = SimWorld::run(cfg);
    let lines: Vec<(usize, &str, u64, &str)> = out
        .events
        .iter()
        .enumerate()
        .filter(|(_, e)| e.message.contains("roster: "))
        .map(|(i, e)| (i, e.node.as_str(), e.at_ms, e.message.as_str()))
        .collect();
    println!("ROSTER: {lines:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    let written: Vec<usize> = lines
        .iter()
        .filter(|(_, n, _, m)| *n == "alpha" && m.contains("owner state written"))
        .map(|(i, ..)| *i)
        .collect();
    // The first mint writes epoch 1; the restarted owner reads it back and
    // does not write (or reissue) an epoch again.
    assert_eq!(written.len(), 1, "owner state writes: {lines:?}");
    for member in ["bravo", "charlie"] {
        let accepted: Vec<(usize, &str)> = lines
            .iter()
            .filter(|(_, n, _, m)| *n == member && m.contains("accepted epoch"))
            .map(|(i, _, _, m)| (*i, *m))
            .collect();
        // Not vacuous: the roster reached the member, under the slow disk.
        assert_eq!(accepted.len(), 1, "{member} accepted: {accepted:?}");
        assert!(accepted[0].1.contains("accepted epoch 1 "), "{member}: {accepted:?}");
        // Pushed only after the owner's durable write.
        assert!(accepted[0].0 > written[0], "{member} accepted before the owner wrote its state");
    }
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
    assert_eq!(out.trace_hash, again.trace_hash, "did not replay");
}

/// Receive completion: the fsync of the received file, the whole-file check
/// and the rename. With the receiver's disk slower than the loop budget,
/// none of it may run on the event loop: the loop-budget oracle fires on
/// `file-end` (or `MaybeComplete`) if it does. The sender must still get its
/// `delivery-ack`, and only after the receiver verified and stored the file.
#[test]
fn test_receive_completion_stays_off_the_loop() {
    // A fleet world: the sender's fleet-hello proves its identity, so the
    // receiving daemon decides the offer instead of holding it.
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 60_000;
    cfg.schedule = vec![ScheduledFault {
        at_ms: 0,
        fault: Fault::SlowDisk { node: "bravo".to_string(), write_ms: 1_500 },
    }];
    cfg.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes: 1 << 20,
        ..Default::default()
    }];
    let out = SimWorld::run(cfg.clone());
    let again = SimWorld::run(cfg);
    if out.trace_hash != again.trace_hash {
        if let Some((a, b)) = out.events.iter().zip(again.events.iter()).find(|(a, b)| a != b) {
            println!("FIRST_EV_DIFF: {a:?}\n          vs {b:?}");
        }
        if let Some((a, b)) = out
            .net_events
            .iter()
            .zip(again.net_events.iter())
            .find(|(a, b)| a.event != b.event || a.at_ms != b.at_ms)
        {
            println!("FIRST_NET_DIFF: {a:?}\n           vs {b:?}");
        }
    }
    assert_eq!(out.trace_hash, again.trace_hash, "did not replay");
    let sends: Vec<String> = out
        .net_events
        .iter()
        .filter(|e| e.event.starts_with("send:"))
        .map(|e| format!("{}@{}", e.event, e.at_ms))
        .collect();
    let verified = out
        .events
        .iter()
        .find(|e| e.node == "bravo" && e.message.contains("verified (whole-file sha256 matched), acked"))
        .map(|e| e.at_ms);
    let acked = out
        .net_events
        .iter()
        .find(|e| e.event.starts_with("send:acked:alpha:bravo"))
        .map(|e| e.at_ms);
    println!("SENDS: {sends:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: the file went through the receiver's completion and the
    // sender heard the delivery-ack, under the slow disk.
    let acked = acked.unwrap_or_else(|| panic!("the send was not acked: {sends:?}"));
    let verified = verified.expect("bravo never verified the file");
    // The ack follows the receiver's check and store, never precedes it.
    assert!(verified <= acked, "acked at {acked} ms before bravo verified at {verified} ms");
    let stored = std::fs::metadata("/tmp/sim-send-inbox-bravo/sim-send-1.bin").map(|m| m.len());
    assert_eq!(stored.ok(), Some(1 << 20), "the file was not stored whole");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// Every disk in the world slower than the loop budget, from t=0.
fn slow_disks(nodes: &[&str], write_ms: u64) -> Vec<ScheduledFault> {
    nodes
        .iter()
        .map(|n| ScheduledFault {
            at_ms: 0,
            fault: Fault::SlowDisk { node: n.to_string(), write_ms },
        })
        .collect()
}

/// Run `cfg` twice: the outcome, after checking that it replays.
fn run_replayed(cfg: SimConfig) -> filament_peerloop::sim::SimOutcome {
    let out = SimWorld::run(cfg.clone());
    let again = SimWorld::run(cfg);
    if out.trace_hash != again.trace_hash {
        if let Some((a, b)) = out.events.iter().zip(again.events.iter()).find(|(a, b)| a != b) {
            println!("FIRST_EV_DIFF: {a:?}\n          vs {b:?}");
        }
    }
    assert_eq!(out.trace_hash, again.trace_hash, "did not replay");
    out
}

fn lines(out: &filament_peerloop::sim::SimOutcome, node: &str, needle: &str) -> Vec<String> {
    out.events
        .iter()
        .filter(|e| e.node == node && e.message.contains(needle))
        .map(|e| format!("{}@{}: {}", e.node, e.at_ms, e.message))
        .collect()
}

/// A verified `identity-expose` stores the provisional identity record (a
/// tmp write, an fsync and a rename) before the link is marked proven. With
/// every disk slower than the loop budget, that write may not run on the
/// event loop: the loop-budget oracle fires on `Control:identity-expose` if
/// it does. The link must still be proven, after the write.
#[test]
fn test_identity_expose_record_stays_off_the_loop() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.identity_proofs = true;
    cfg.schedule = slow_disks(&["alpha", "bravo", "charlie"], 1_500);
    let out = run_replayed(cfg);
    let received: Vec<String> = ["alpha", "bravo", "charlie"]
        .iter()
        .flat_map(|n| lines(&out, n, "identity-expose received on"))
        .collect();
    let proven: Vec<String> = ["alpha", "bravo", "charlie"]
        .iter()
        .flat_map(|n| lines(&out, n, "identity proven for peer"))
        .collect();
    println!("EXPOSE_RECEIVED: {received:?}");
    println!("PROVEN: {proven:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: proofs arrived and links were proven, under the slow disk.
    assert!(!proven.is_empty(), "no link was proven: {received:?}");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// A warm send that ends part way leaves the sending daemon to park the
/// stream (`file-park`); the receiver fsyncs the partial and releases the
/// stream so the resume is not a duplicate. With the receiver's disk slower
/// than the loop budget, that fsync may not run on the event loop. The
/// resume must still pick up the partial and the file must arrive whole.
#[test]
fn test_parked_stream_fsync_stays_off_the_loop() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 60_000;
    cfg.inbox_tag = "park".to_string();
    cfg.schedule = slow_disks(&["bravo"], 1_500);
    cfg.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes: 1 << 20,
        abandon_at: Some(1 << 19),
        ..Default::default()
    }];
    let out = run_replayed(cfg);
    let sends: Vec<String> = out
        .net_events
        .iter()
        .filter(|e| e.event.starts_with("send:"))
        .map(|e| format!("{}@{}", e.event, e.at_ms))
        .collect();
    let parked = lines(&out, "bravo", "for resume (the sender moved it to another link)");
    println!("SENDS: {sends:?}");
    println!("PARKED: {parked:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: the stream was parked, the transfer resumed from the
    // partial and was acked.
    assert!(!parked.is_empty(), "bravo never parked the stream: {sends:?}");
    assert!(
        sends.iter().any(|e| e.starts_with("send:accepted:alpha:bravo:")
            && !e.starts_with("send:accepted:alpha:bravo:0@")),
        "the second send did not resume from the partial: {sends:?}"
    );
    assert!(
        sends.iter().any(|e| e.starts_with("send:acked:alpha:bravo")),
        "not acked: {sends:?}"
    );
    let stored =
        std::fs::metadata("/tmp/sim-send-inbox-park-bravo/sim-send-1.bin").map(|m| m.len());
    assert_eq!(stored.ok(), Some(1 << 20), "the file was not stored whole");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// A 64 MiB send from alpha to bravo at 10 s, bravo's disk slower than the
/// loop budget, inboxes named `tag`.
fn sender_gone_config(tag: &str, bytes: u64, skip_end: bool) -> SimConfig {
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 60_000;
    cfg.inbox_tag = tag.to_string();
    cfg.schedule = slow_disks(&["bravo"], 1_500);
    cfg.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes,
        skip_end,
        ..Default::default()
    }];
    cfg
}

/// The length of bravo's partial of the send, if one is on disk.
fn partial_len(tag: &str) -> Option<u64> {
    std::fs::metadata(format!("/tmp/sim-send-inbox-{tag}-bravo/sim-send-1.bin.part"))
        .map(|m| m.len())
        .ok()
}

/// The sender's daemon dies mid-transfer: bravo hears `peer-left`, keeps the
/// partial for a resume and fsyncs it. With bravo's disk slower than the
/// loop budget, that fsync may not run on the event loop (the oracle fires
/// on `PeerLeft`). The partial must still be kept.
#[test]
fn test_peer_left_park_stays_off_the_loop() {
    let mut cfg = sender_gone_config("peerleft", 64 << 20, false);
    cfg.restart_node = Some(("alpha".to_string(), 13_000, 25_000));
    let out = run_replayed(cfg);
    let parked = lines(&out, "bravo", "sender disconnected mid-transfer");
    println!("PARKED: {parked:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: bravo parked the stream when the sender left.
    assert!(!parked.is_empty(), "bravo never parked the stream on peer-left");
    let kept = partial_len("peerleft");
    assert!(kept.is_some_and(|n| n > 0), "the partial was not kept: {kept:?}");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// The link to the sender goes silent mid-transfer (a partition): bravo's
/// stall detector parks the stream for the resume on a repaired link and
/// fsyncs the partial. With bravo's disk slower than the loop budget, that
/// fsync may not run on the event loop (the oracle fires on
/// `TransferStalled`). The partial must still be kept.
#[test]
fn test_stalled_stream_park_stays_off_the_loop() {
    let mut cfg = sender_gone_config("stalled", 64 << 20, false);
    cfg.schedule.push(ScheduledFault {
        at_ms: 13_000,
        fault: Fault::Partition { a: "alpha".into(), b: "bravo".into(), proto: Proto::All },
    });
    let out = run_replayed(cfg);
    // Either park path preserves the partial off-loop: the stall park
    // (bounded inbox blocks the liveness ping under a permanent
    // partition, so the verdict-Down retire wins the race) or the
    // peer-left park. The load-bearing asserts are the kept partial and
    // the empty budget below.
    let parked = lines(&out, "bravo", "sim-send-1.bin: parked at");
    let peer_left_parked = lines(&out, "bravo", "sender disconnected mid-transfer");
    println!("PARKED: {parked:?} PEER_LEFT_PARKED: {peer_left_parked:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    assert!(
        !parked.is_empty() || !peer_left_parked.is_empty(),
        "bravo never parked the stalled stream"
    );
    let kept = partial_len("stalled");
    assert!(kept.is_some_and(|n| n > 0), "the partial was not kept: {kept:?}");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// Every byte arrived but the sender's daemon died before `file-end`, and
/// bravo never heard the `peer-left`: when the link goes, the completion
/// sweep finalizes the stream (fsync, rename, record). With bravo's disk
/// slower than the loop budget, that may not run on the event loop (the
/// oracle fires on the `completion-sweep` stretch). The file must still be
/// stored whole.
#[test]
fn test_completion_sweep_finalize_stays_off_the_loop() {
    let mut cfg = sender_gone_config("sweep", 1 << 20, true);
    cfg.schedule.push(ScheduledFault {
        at_ms: 0,
        fault: Fault::LosePeerLeft { node: "bravo".into(), active: true },
    });
    cfg.restart_node = Some(("alpha".to_string(), 13_000, 25_000));
    let out = run_replayed(cfg);
    let swept = lines(&out, "bravo", "sender left before file-end; finalizing");
    println!("SWEPT: {swept:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: the sweep finalized the stream.
    assert!(!swept.is_empty(), "bravo never swept the stream");
    let stored =
        std::fs::metadata("/tmp/sim-send-inbox-sweep-bravo/sim-send-1.bin").map(|m| m.len());
    assert_eq!(stored.ok(), Some(1 << 20), "the file was not stored whole");
    assert_eq!(partial_len("sweep"), None, "the partial was left behind");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// Guard against real-time leaks into the sim: with the access lock held, a
/// bounded store wait in a sim build must come back busy at once, never by
/// sleeping the runtime thread against a real-clock deadline.
#[test]
fn sim_store_wait_is_busy_at_once_not_a_real_sleep() {
    use filament_peerloop::access_store::{AccessLock, PersistentAccessStore, SharedAccessStore};
    let dir = std::env::temp_dir().join(format!("tunlion-sim-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("guard dir");
    std::fs::create_dir_all(dir.join("access")).expect("guard access dir");
    let _held = AccessLock::acquire(&dir.join("access/access.lock")).expect("hold the lock");
    let cache = SharedAccessStore::new();
    let started = Instant::now();
    let err = cache
        .with_store_within(&dir, std::time::Duration::from_secs(3), |_| Ok(()))
        .expect_err("a held lock is busy, not a wait");
    let elapsed = started.elapsed();
    assert!(
        filament_peerloop::access_store::is_busy(&err),
        "expected busy, got: {err:#}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "sim wait slept for {elapsed:?} of real time; poll_until must not sleep in sim builds"
    );
    let _ = PersistentAccessStore::exists(&dir);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Relay establishment under direct churn (structural P1 sweep): a large
/// transfer is in flight while the direct path (Udp) partitions and heals in
/// repeated cycles and the relay (Tcp) stays up. The relay build must
/// complete under the churn (no competing direct install may cancel it),
/// the transfer must finish over the churn with a verified sha256, both
/// daemons keep answering cap-status, and once the churn stops the session
/// upgrades back to direct (unit-pinned; see asserts).
#[test]
fn test_relay_establishes_under_direct_churn() {
    let mut cfg = fleet_config(2_026_121, vec![]);
    cfg.duration_ms = 120_000;
    cfg.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes: 64 << 20,
        ..Default::default()
    }];
    let mut schedule = Vec::new();
    for i in 0..4u64 {
        let at = if i == 0 { 14_000 } else { 50_000 + (i - 1) * 8_000 };
        schedule.push(ScheduledFault {
            at_ms: at,
            fault: Fault::Partition {
                a: "alpha".to_string(),
                b: "bravo".to_string(),
                proto: Proto::Udp,
            },
        });
        schedule.push(ScheduledFault {
            at_ms: at + if i == 0 { 30_000 } else { 2_500 },
            fault: Fault::HealPartition {
                a: "alpha".to_string(),
                b: "bravo".to_string(),
            },
        });
    }
    cfg.schedule = schedule;
    cfg.inbox_tag = "churn".to_string();
    cfg.cap_status_queries = vec![
        ("alpha".to_string(), 12_000),
        ("bravo".to_string(), 40_000),
        ("alpha".to_string(), 80_000),
        ("bravo".to_string(), 110_000),
    ];
    let outcome = SimWorld::run(cfg);
    assert!(
        outcome.budget_violations.is_empty(),
        "budget violations under relay-under-churn: {:?}",
        outcome.budget_violations
    );
    assert_eq!(outcome.cap_status_results.len(), 4);
    for res in &outcome.cap_status_results {
        assert_eq!(res.response["ok"], true, "cap status failed under churn: {res:?}");
    }
    let messages: Vec<String> = outcome.events.iter().map(|e| e.message.clone()).collect();
    let joined = messages.join(" | ");
    // Two-party path switch: the receiver parks its partial and stays put
    // (explicit refusals onward); the sender - holder of the transfer state -
    // proposes the relay switch and the transfer completes over it with a
    // matching sha256. The receiver must NOT cut over unilaterally.
    // Partial preservation across the switch: the resume session was
    // accepted at a non-zero receiver offset (in-memory deferred stream
    // or on-disk parked partial - either way the bytes already received
    // were kept, never restarted from zero).
    let resumed_at = outcome
        .net_events
        .iter()
        .filter(|e| e.event.starts_with("send:accepted:alpha:bravo:"))
        .filter_map(|e| e.event.rsplit(':').next().and_then(|o| o.parse::<u64>().ok()))
        .max();
    assert!(
        resumed_at.is_some_and(|o| o > 0),
        "no resume-at-offset accept under churn (accepted offsets: {resumed_at:?}); events: {joined}"
    );
    assert!(
        lines(&outcome, "bravo", "cutting over to the warm relay standby").is_empty(),
        "receiver cut over unilaterally instead of staying put; events: {joined}"
    );
    assert!(
        joined.contains("verified (whole-file sha256 matched)"),
        "transfer did not complete byte-exact under churn; events: {joined}"
    );
    assert!(
        joined.contains("upgraded back to a direct path"),
        "never upgraded back after the churn stopped; events: {joined}"
    );
}

fn stored_sha256(path: &str) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn expected_payload_sha256(len: u64) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut i = 0u64;
    while i < len {
        let n = ((len - i) as usize).min(buf.len());
        for (j, slot) in buf[..n].iter_mut().enumerate() {
            *slot = ((i + j as u64).wrapping_mul(31) % 251) as u8;
        }
        h.update(&buf[..n]);
        i += n as u64;
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn warm_link_for<'a>(res: &'a filament_peerloop::sim::CapStatusResult, peer: &str) -> Option<&'a serde_json::Value> {
    res.response["links"]
        .as_array()?
        .iter()
        .find(|l| l["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(peer)))
}

/// Relay-upgrade churn across multiple event orders: verifies link verdicts
/// (`list-warm` `state == "up"` before churn, on relay during churn, and back
/// on `direct-quic` after upgrade) and whole-file sha256 on disk.
#[test]
fn test_relay_establishes_under_direct_churn_verdicts_and_sha256() {
    let want_sha = expected_payload_sha256(64 << 20);
    for (label, seed, first_part_at) in [
        ("mid-stream", 2_026_121u64, 14_000u64),
        ("early-churn", 2_026_122u64, 12_000u64),
        ("late-churn", 2_026_123u64, 18_000u64),
    ] {
        let mut cfg = fleet_config(seed, vec![]);
        cfg.duration_ms = 120_000;
        cfg.sends = vec![SimSend {
            at_ms: 10_000,
            from: "alpha".to_string(),
            to: "bravo".to_string(),
            bytes: 64 << 20,
            ..Default::default()
        }];
        let mut schedule = Vec::new();
        for i in 0..4u64 {
            let at = if i == 0 { first_part_at } else { 50_000 + (i - 1) * 8_000 };
            schedule.push(ScheduledFault {
                at_ms: at,
                fault: Fault::Partition {
                    a: "alpha".to_string(),
                    b: "bravo".to_string(),
                    proto: Proto::Udp,
                },
            });
            schedule.push(ScheduledFault {
                at_ms: at + if i == 0 { 30_000 } else { 2_500 },
                fault: Fault::HealPartition {
                    a: "alpha".to_string(),
                    b: "bravo".to_string(),
                },
            });
        }
        cfg.schedule = schedule;
        let tag = format!("churn-{label}");
        cfg.inbox_tag = tag.clone();
        cfg.list_warm_queries = vec![
            ("alpha".to_string(), 8_000),
            ("alpha".to_string(), first_part_at + 24_000),
            ("alpha".to_string(), 110_000),
        ];
        let outcome = SimWorld::run(cfg);
        assert!(
            outcome.budget_violations.is_empty(),
            "[{label}] budget violations: {:?}",
            outcome.budget_violations
        );
        assert_eq!(outcome.list_warm_results.len(), 3, "[{label}] list_warm count");
        let pre = warm_link_for(&outcome.list_warm_results[0], "bravo")
            .unwrap_or_else(|| panic!("[{label}] alpha missing Up link to bravo pre-churn: {:?}", outcome.list_warm_results[0]));
        assert_eq!(pre["state"], "up", "[{label}] pre-churn state");
        assert_eq!(pre["route"], "direct-quic", "[{label}] pre-churn route");

        let mid = warm_link_for(&outcome.list_warm_results[1], "bravo")
            .unwrap_or_else(|| panic!("[{label}] alpha missing Up link to bravo on relay: {:?}", outcome.list_warm_results[1]));
        assert_eq!(mid["state"], "up", "[{label}] mid-churn state");
        assert_eq!(mid["route"], "relay", "[{label}] mid-churn route");

        let post = warm_link_for(&outcome.list_warm_results[2], "bravo")
            .unwrap_or_else(|| panic!("[{label}] alpha missing Up link to bravo post-upgrade: {:?}", outcome.list_warm_results[2]));
        assert_eq!(post["state"], "up", "[{label}] post-upgrade state");
        assert_eq!(post["route"], "direct-quic", "[{label}] post-upgrade route");

        let path = format!("/tmp/sim-send-inbox-{tag}-bravo/sim-send-1.bin");
        assert!(
            outcome.net_events.iter().any(|e| e.event.starts_with("send:acked:alpha:bravo")),
            "[{label}] send was not acked: {:?}\nalpha events (35s..60s): {:#?}",
            outcome.net_events.iter().filter(|e| e.event.starts_with("send:")).map(|e| format!("{}@{}", e.event, e.at_ms)).collect::<Vec<_>>(),
            outcome.events.iter().filter(|e| e.node == "alpha" && e.at_ms >= 35_000 && e.at_ms <= 60_000).map(|e| format!("{}@{}", e.message, e.at_ms)).collect::<Vec<_>>()
        );
        assert_eq!(
            stored_sha256(&path),
            want_sha,
            "[{label}] stored file sha256 mismatch"
        );
    }
}

/// Peer-restart LAN scenario across every event order (restarting while old
/// LAN is still Up, while Suspect, and after Down):
/// - Pre-restart LAN link reaches Up (`route == "lan"`).
/// - Silent peer death (`bravo` killed with signaling blackholed / no peer-left):
///   old LAN link on `alpha` transitions to `Down` within 9 s (plus dispatch budget).
/// - `alpha` and restarted `bravo` reconnect on a new acked LAN generation
///   (`list-warm` shows `state == "up"`, `route == "lan"`, new `pid`), and a
///   post-restart transfer completes with matching sha256.
#[test]
fn test_lan_peer_restart_down_within_9s_and_reconnects() {
    let want_sha = expected_payload_sha256(1 << 20);
    for (label, seed, restart_ms) in [
        ("restart-while-up", 101u64, 12_000u64),
        ("restart-while-suspect", 102u64, 17_500u64),
        ("restart-after-down", 103u64, 22_000u64),
    ] {
        let kill_ms = 10_000u64;
        let mut cfg = fleet_config(seed, vec![]);
        cfg.nodes.truncate(2);
        for n in &mut cfg.nodes {
            n.peers.retain(|(p, _)| p == "alpha" || p == "bravo");
        }
        cfg.lan = true;
        cfg.identity_proofs = true;
        cfg.duration_ms = 55_000;
        cfg.inbox_tag = format!("lan-restart-{label}");
        // Blackhole signaling on bravo from t=0 so only LAN connects and reconnects.
        cfg.schedule = vec![
            ScheduledFault {
                at_ms: 0,
                fault: Fault::BlackholeSignaling {
                    node: "bravo".to_string(),
                    active: true,
                },
            },
            ScheduledFault {
                at_ms: 0,
                fault: Fault::LosePeerLeft {
                    node: "alpha".to_string(),
                    active: true,
                },
            },
        ];
        cfg.restart_node = Some(("bravo".to_string(), kill_ms, restart_ms));
        cfg.list_warm_queries = vec![
            ("alpha".to_string(), 8_000),
            ("alpha".to_string(), 45_000),
        ];
        cfg.sends = vec![SimSend {
            at_ms: restart_ms + 12_000,
            from: "alpha".to_string(),
            to: "bravo".to_string(),
            bytes: 1 << 20,
            ..Default::default()
        }];
        let out = SimWorld::run(cfg);
        assert!(
            out.budget_violations.is_empty(),
            "[{label}] budget violations: {:?}\nnet_events: {:?}\nalpha events: {:?}",
            out.budget_violations,
            out.net_events.iter().map(|e| format!("{}@{}", e.event, e.at_ms)).collect::<Vec<_>>(),
            out.events.iter().filter(|e| e.node == "alpha").map(|e| format!("{}@{}", e.message, e.at_ms)).collect::<Vec<_>>()
        );
        assert_eq!(out.list_warm_results.len(), 2, "[{label}] list_warm count");
        let pre = warm_link_for(&out.list_warm_results[0], "bravo")
            .unwrap_or_else(|| panic!("[{label}] alpha missing pre-restart LAN link: {:?}", out.list_warm_results[0]));
        assert_eq!(pre["state"], "up", "[{label}] pre-restart state");
        assert_eq!(pre["route"], "lan", "[{label}] pre-restart route");
        let pre_pid = pre["pid"].as_str().expect("pre_pid").to_string();

        // Old LAN link must go Down within 9s (+ 1s dispatch budget) of kill_ms.
        let down_hb = format!("heartbeat: link {pre_pid} down");
        let down_upkeep = format!("tunlion: link to '{pre_pid}' died");
        let down_ev = out
            .events
            .iter()
            .find(|e| e.node == "alpha" && (e.message.contains(&down_hb) || e.message.contains(&down_upkeep)));
        let down_at = down_ev
            .unwrap_or_else(|| {
                let evs: Vec<String> = out
                    .events
                    .iter()
                    .filter(|e| e.node == "alpha" && (e.message.contains(&pre_pid) || e.message.contains("heartbeat:") || e.message.contains("lan:")))
                    .map(|e| format!("{}@{}", e.message, e.at_ms))
                    .collect();
                panic!("[{label}] old LAN link {pre_pid} never went Down; alpha events: {evs:#?}")
            })
            .at_ms;
        assert!(
            down_at <= kill_ms + 10_000,
            "[{label}] old LAN link {pre_pid} went Down too late at {down_at}ms (kill={kill_ms}ms)"
        );

        let post = warm_link_for(&out.list_warm_results[1], "bravo")
            .unwrap_or_else(|| panic!("[{label}] alpha missing post-restart LAN link: {:?}", out.list_warm_results[1]));
        assert_eq!(post["state"], "up", "[{label}] post-restart state");
        assert_eq!(post["route"], "lan", "[{label}] post-restart route");
        let post_pid = post["pid"].as_str().expect("post_pid").to_string();
        assert_ne!(
            post_pid, pre_pid,
            "[{label}] post-restart link reused old pid {pre_pid}"
        );

        assert!(
            out.net_events
                .iter()
                .any(|e| e.event.starts_with("send:acked:alpha:bravo")),
            "[{label}] post-restart transfer was not acked: {:?}\nalpha events: {:#?}",
            out.net_events
                .iter()
                .filter(|e| e.event.starts_with("send:"))
                .collect::<Vec<_>>(),
            out.events
                .iter()
                .filter(|e| e.at_ms >= 12_000)
                .map(|e| format!("{}:{}@{}", e.node, e.message, e.at_ms))
                .collect::<Vec<_>>()
        );
        let path = format!("/tmp/sim-send-inbox-lan-restart-{label}-bravo/sim-send-1.bin");
        assert_eq!(
            stored_sha256(&path),
            want_sha,
            "[{label}] post-restart stored file sha256 mismatch"
        );
    }
}

/// Completion fidelity: a transfer whose link partitions mid-send must
/// not complete until the partition heals. The sender cannot call
/// itself done on bytes the impaired network is still holding, and
/// the receiver's whole-file sha256 must match what was sent once the
/// held frames deliver. The partition (10_200-13_200) lands after the
/// accept and mid-stream, and heals well inside the receiver's 6 s
/// inbound-stall bound, so the same session completes: frames are
/// held and backpressure, never dropped, and the delivery ack can
/// only return after the heal.
#[test]
fn test_transfer_completes_only_after_partition_heals() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 60_000;
    cfg.inbox_tag = "partition-heal".to_string();
    cfg.schedule = vec![
        ScheduledFault {
            at_ms: 10_200,
            fault: Fault::Partition {
                a: "alpha".to_string(),
                b: "bravo".to_string(),
                proto: Proto::All,
            },
        },
        ScheduledFault {
            at_ms: 13_200,
            fault: Fault::HealPartition {
                a: "alpha".to_string(),
                b: "bravo".to_string(),
            },
        },
    ];
    cfg.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes: 4 << 20,
        ..Default::default()
    }];
    let out = SimWorld::run(cfg);
    let acked = out
        .net_events
        .iter()
        .find(|e| e.event.starts_with("send:acked:alpha:bravo"))
        .map(|e| e.at_ms)
        .expect("the send was never acked across the partition/heal");
    let verified = out
        .events
        .iter()
        .find(|e| e.node == "bravo" && e.message.contains("verified (whole-file sha256 matched), acked"))
        .map(|e| e.at_ms)
        .expect("bravo never verified the file across the partition/heal");
    assert!(verified <= acked, "acked at {acked} before bravo verified at {verified}");
    assert!(
        acked >= 13_200,
        "acked at {acked} during the partition (heals at 13200): sender completed before its ack could return"
    );
    assert!(verified >= 13_200, "verified at {verified} during the partition (heals at 13200)");
    let stored =
        std::fs::metadata("/tmp/sim-send-inbox-partition-heal-bravo/sim-send-1.bin").map(|m| m.len());
    assert_eq!(stored.ok(), Some(4 << 20), "the file was not stored whole");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}
