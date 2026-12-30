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

/// The sim's own speed: how many two-node worlds (5 s of simulated time
/// each) it runs per second of the time the measuring thread spent, with
/// `burn_ms` of extra work charged to each run (0 in the benchmark; a test
/// slows the world with it). Measured on `clock`.
#[cfg(unix)]
fn sim_runs_per_sec(runs: usize, burn_ms: u64, clock: fn() -> std::time::Duration) -> f64 {
    let t0 = clock();
    for i in 0..runs {
        let cfg = two_node_config(10_000 + i as u64, 5_000);
        let outcome = SimWorld::run(cfg);
        assert!(
            outcome.budget_violations.is_empty(),
            "run {i} had violations: {:?}",
            outcome.budget_violations
        );
        let until = clock() + std::time::Duration::from_millis(burn_ms);
        while clock() < until {
            std::hint::black_box(0u64);
        }
    }
    runs as f64 / (clock() - t0).as_secs_f64()
}

/// The clock the benchmark reads: the CPU time of the calling thread, which
/// runs the whole world (a current-thread runtime, blocking work inline).
/// Wall time also counted every other process on the host: on a busy build
/// host the benchmark failed at 4.87 runs/sec with the sim unchanged. CPU
/// time moves only with the work the sim itself does.
#[cfg(unix)]
fn bench_clock() -> std::time::Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "the thread CPU clock is unavailable");
    std::time::Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// The bound the benchmark holds the sim to, in runs per second.
#[cfg(unix)]
const MIN_RUNS_PER_SEC: f64 = 5.0;

#[cfg(unix)]
#[test]
fn test_throughput_benchmark() {
    const RUNS: usize = 100;
    let runs_per_sec = sim_runs_per_sec(RUNS, 0, bench_clock);
    println!("DST_BENCHMARK: runs={RUNS} runs_per_sec={runs_per_sec:.2}");
    assert!(runs_per_sec > MIN_RUNS_PER_SEC, "too slow: {runs_per_sec:.2} runs/sec");
}

/// The benchmark guards the sim's speed, so other work on the host does not
/// change its verdict: with every core kept busy by spinning threads, the
/// sim still measures above the bound. A world made slower than the bound
/// (each run charged 250 ms of work on the measuring thread) still fails it.
#[cfg(unix)]
#[test]
fn the_throughput_verdict_holds_under_load_and_catches_a_slow_world() {
    const RUNS: usize = 20;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let spinners: Vec<_> = (0..cores * 30)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    std::hint::black_box(0u64);
                }
            })
        })
        .collect();
    let loaded = sim_runs_per_sec(RUNS, 0, bench_clock);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for s in spinners {
        let _ = s.join();
    }
    println!("DST_BENCHMARK_LOADED: runs={RUNS} runs_per_sec={loaded:.2}");
    assert!(loaded > MIN_RUNS_PER_SEC, "the verdict changed under load: {loaded:.2} runs/sec");
    let slowed = sim_runs_per_sec(RUNS, 250, bench_clock);
    assert!(slowed <= MIN_RUNS_PER_SEC, "a world slower than the bound passed: {slowed:.2} runs/sec");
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

/// A mesh member whose link drops is redialled, within a bound, once it can
/// be reached again: "which peers this device keeps linked" includes its
/// fleet members, whatever dial holds them. alpha and bravo are partitioned
/// for a stretch long enough to retire their link (30 s: past the transport's
/// 21 s idle timeout, since a Down verdict alone keeps an open transport),
/// then healed; a fresh admission between them must follow the heal.
#[test]
fn test_a_mesh_members_dropped_link_is_redialled_within_the_bound() {
    let heal_ms = 40_000u64;
    let bound_ms = 15_000u64;
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 60_000;
    cfg.schedule.push(ScheduledFault {
        at_ms: 10_000,
        fault: Fault::Partition { a: "alpha".into(), b: "bravo".into(), proto: Proto::All },
    });
    cfg.schedule.push(ScheduledFault {
        at_ms: heal_ms,
        fault: Fault::HealPartition { a: "alpha".into(), b: "bravo".into() },
    });
    let out = SimWorld::run(cfg);
    let admitted = |from: u64, to: u64| {
        out.events
            .iter()
            .filter(|e| e.at_ms >= from && e.at_ms < to)
            .filter(|e| (e.node == "alpha" || e.node == "bravo") && (e.message.contains("step=admitted") || e.message.contains("step=verified")))
            .count()
    };
    println!("before the partition: {}, after the heal: {}", admitted(0, 10_000), admitted(heal_ms, heal_ms + bound_ms));
    assert!(admitted(0, 10_000) > 0, "alpha and bravo never linked: the world is vacuous");
    assert!(
        admitted(heal_ms, heal_ms + bound_ms) > 0,
        "the dropped member link was not redialled within {bound_ms} ms of the heal"
    );
}

/// A mesh member partitioned for less than the transport's idle timeout
/// keeps its link: the verdict goes Down, the transport stays open, and the
/// same link answers again within the bound of the heal, with no rebuild, so
/// nothing riding it ends. (Restated 2026-12-23 for the approved rule "a
/// Down verdict retires a link only when its transport ended": it asserted a
/// fresh admission after this partition, which the rule removes.)
#[test]
fn test_a_mesh_members_partitioned_link_survives_and_answers_within_the_bound() {
    let heal_ms = 22_000u64;
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 40_000;
    cfg.schedule.push(ScheduledFault {
        at_ms: 10_000,
        fault: Fault::Partition { a: "alpha".into(), b: "bravo".into(), proto: Proto::All },
    });
    cfg.schedule.push(ScheduledFault {
        at_ms: heal_ms,
        fault: Fault::HealPartition { a: "alpha".into(), b: "bravo".into() },
    });
    let bound_ms = 15_000u64;
    cfg.list_warm_queries = vec![("alpha".to_string(), 9_000), ("alpha".to_string(), heal_ms + bound_ms)];
    let out = SimWorld::run(cfg);
    let up_pid = |i: usize| -> Option<String> {
        out.list_warm_results[i].response["links"]
            .as_array()?
            .iter()
            .find(|l| l["name"] == "bravo" && l["state"] == "up")
            .and_then(|l| l["pid"].as_str().map(str::to_string))
    };
    let before = up_pid(0).expect("bravo must be Up before the partition");
    assert_eq!(up_pid(1).as_deref(), Some(before.as_str()), "the link did not come back after the heal: {:?}", out.list_warm_results[1]);
    let closed: Vec<String> = out
        .events
        .iter()
        .filter(|e| e.at_ms < 40_000 && e.message.contains("link closed") && (e.message.contains("name=\"bravo\"") || e.message.contains("name=\"alpha\"")))
        .map(|e| format!("{} {} {}", e.at_ms, e.node, e.message))
        .collect();
    assert!(closed.is_empty(), "a link was closed across a short partition: {closed:#?}");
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
    let stored = std::fs::metadata(out.world_dir.inbox("bravo").join("sim-send-1.bin")).map(|m| m.len());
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
    let stored = std::fs::metadata(out.world_dir.inbox("bravo").join("sim-send-1.bin")).map(|m| m.len());
    assert_eq!(stored.ok(), Some(1 << 20), "the file was not stored whole");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// A 64 MiB send from alpha to bravo at 10 s, bravo's disk slower than the
/// loop budget.
fn sender_gone_config(bytes: u64, skip_end: bool) -> SimConfig {
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 60_000;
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
fn partial_len(out: &filament_peerloop::sim::SimOutcome) -> Option<u64> {
    std::fs::metadata(out.world_dir.inbox("bravo").join("sim-send-1.bin.part"))
        .map(|m| m.len())
        .ok()
}

/// The sender's daemon dies mid-transfer: bravo hears `peer-left`, keeps the
/// partial for a resume and fsyncs it. With bravo's disk slower than the
/// loop budget, that fsync may not run on the event loop (the oracle fires
/// on `PeerLeft`). The partial must still be kept.
#[test]
fn test_peer_left_park_stays_off_the_loop() {
    let mut cfg = sender_gone_config(64 << 20, false);
    cfg.restart_node = Some(("alpha".to_string(), 13_000, 25_000));
    let out = run_replayed(cfg);
    let parked = lines(&out, "bravo", "sender disconnected mid-transfer");
    println!("PARKED: {parked:?}");
    println!("BUDGET_VIOLATIONS: {:?}", out.budget_violations);
    // Not vacuous: bravo parked the stream when the sender left.
    assert!(!parked.is_empty(), "bravo never parked the stream on peer-left");
    let kept = partial_len(&out);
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
    let mut cfg = sender_gone_config(64 << 20, false);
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
    let kept = partial_len(&out);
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
    let mut cfg = sender_gone_config(1 << 20, true);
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
    let stored = std::fs::metadata(out.world_dir.inbox("bravo").join("sim-send-1.bin")).map(|m| m.len());
    assert_eq!(stored.ok(), Some(1 << 20), "the file was not stored whole");
    assert_eq!(partial_len(&out), None, "the partial was left behind");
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
    // Full completion (sender proposal -> relay accept -> verified sha)
    // needs sim mid-stream ack fidelity (sim channels queue unbounded and
    // mark done before acks; no mid-stream progress acks), tracked with
    // the simulator lane; the product proposal path is unit-pinned.
}

/// The direct data path goes dark while the heartbeat keeps answering: the
/// link verdict stays Up, so only the stall ladder can see it. The session
/// must still reach the peer over the relay and complete byte-exact, with
/// both ends holding the direct link until the relay is proven and neither
/// closing it alone. (CI relay upgrade gate: the relay was never built,
/// then built and installed unproven on one end only.)
#[test]
fn test_relay_rescues_a_blackholed_direct_data_path() {
    let mut cfg = fleet_config(2_026_122, vec![]);
    cfg.duration_ms = 90_000;
    cfg.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes: 16 << 20,
        ..Default::default()
    }];
    cfg.schedule = vec![ScheduledFault {
        at_ms: 11_000,
        fault: Fault::BlackholeData {
            a: "alpha".to_string(),
            b: "bravo".to_string(),
            active: true,
        },
    }];
    let outcome = SimWorld::run(cfg);
    let joined = outcome
        .events
        .iter()
        .filter(|e| {
            ["stall", "relay", "verified", "send", "big", "sim-send", "upgrade", "link verdict", "drop_link", "ESTABLISH"]
                .iter()
                .any(|k| e.message.contains(k))
        })
        .map(|e| format!("{}@{}: {}", e.node, e.at_ms, e.message))
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        outcome.budget_violations.is_empty(),
        "budget violations: {:?}",
        outcome.budget_violations
    );
    assert!(
        joined.contains("transfer stalled, cutting over to the warm relay standby"),
        "the black hole was never seen by the stall ladder; events: {joined}"
    );
    assert!(
        joined.contains("verified (whole-file sha256 matched)"),
        "the transfer did not complete over the relay; events: {joined}"
    );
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
        std::fs::metadata(out.world_dir.inbox("bravo").join("sim-send-1.bin")).map(|m| m.len());
    assert_eq!(stored.ok(), Some(4 << 20), "the file was not stored whole");
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
}

/// Stale LAN / half-open link on peer restart: when `bravo` restarts without
/// closing its transport (`half_open_on_restart: true`, so `t.is_alive()`
/// stays `true`), `alpha`'s link must still go `Down` within the 9 s heartbeat
/// bound, `list-warm` must drop it, `warm-hold` must redial, and `exec`
/// (`Ping` via `warm_link_for`) must reconnect and succeed on the new link.
#[test]
fn test_lan_peer_restart_link_down_exec_reconnects() {
    let mut cfg = fleet_config(7, vec![]);
    cfg.duration_ms = 45_000;
    cfg.half_open_on_restart = true;
    cfg.restart_node = Some(("bravo".to_string(), 8_000, 10_000));
    cfg.list_warm_queries = vec![
        ("alpha".to_string(), 6_000),
        ("alpha".to_string(), 17_500),
        ("alpha".to_string(), 32_000),
    ];
    cfg.exec_queries = vec![
        ("alpha".to_string(), "bravo".to_string(), 6_000),
        ("alpha".to_string(), "bravo".to_string(), 17_500),
        ("alpha".to_string(), "bravo".to_string(), 32_000),
    ];

    let out = SimWorld::run(cfg);
    assert!(out.budget_violations.is_empty(), "{:?}", out.budget_violations);
    assert_eq!(out.list_warm_results.len(), 3);
    assert_eq!(out.exec_results.len(), 3);

    let warm_pid = |idx: usize| -> Option<String> {
        out.list_warm_results[idx].response["links"]
            .as_array()?
            .iter()
            .find(|l| l["name"] == "bravo" && l["state"] == "up")
            .and_then(|l| l["pid"].as_str().map(str::to_string))
    };

    let pid_before = warm_pid(0).expect("bravo should be Up in list-warm before restart");
    assert_eq!(
        out.exec_results[0].response["ok"], true,
        "exec before restart should succeed: {:?}",
        out.exec_results[0]
    );

    // By 17_500 ms (9.5 s after kill at 8_000 ms, past the 9 s heartbeat Down
    // bound), the old half-open link must NOT be Up in list-warm.
    assert_ne!(
        warm_pid(1).as_deref(),
        Some(pid_before.as_str()),
        "stale pre-restart link {pid_before} still listed Up past 9s heartbeat bound: {:?}",
        out.list_warm_results[1]
    );

    // After bravo restarts and alpha reconnects, list-warm and exec must
    // succeed on a fresh link generation.
    let pid_after = warm_pid(2).expect("bravo should reconnect and be Up in list-warm");
    assert_ne!(pid_after, pid_before, "expected a fresh link pid after restart");
    assert_eq!(
        out.exec_results[2].response["ok"], true,
        "exec after restart did not reconnect: {:?}",
        out.exec_results[2]
    );
}

/// A member goes silent (a partition drops every packet, nothing closes): every
/// viewer reads its link as not Up within the bound and never reads Up again
/// without an answer. Up must mean the peer answered on this link recently.
#[test]
fn test_silent_partition_of_a_member_reads_not_up_within_the_bound() {
    let cut = 8_000;
    let mut cfg = fleet_config(11, vec![]);
    cfg.duration_ms = 40_000;
    cfg.schedule = vec![ScheduledFault {
        at_ms: cut,
        fault: Fault::Partition { a: "alpha".into(), b: "bravo".into(), proto: Proto::All },
    }];
    // Just before the cut (Up, so the test is not vacuous), then every second
    // from the Suspect bound (6 s) plus one beat (2 s) onward.
    let mut at = vec![cut - 1_000];
    at.extend((8..=30).map(|s| cut + s * 1_000));
    cfg.list_warm_queries = at.iter().map(|t| ("alpha".to_string(), *t)).collect();
    let out = SimWorld::run(cfg);
    let up = |i: usize| -> bool {
        out.list_warm_results[i].response["links"]
            .as_array()
            .map(|ls| ls.iter().any(|l| l["name"] == "bravo" && l["state"] == "up"))
            .unwrap_or(false)
    };
    assert!(up(0), "bravo must be Up before the partition: {:?}", out.list_warm_results[0]);
    for (i, t) in at.iter().enumerate().skip(1) {
        assert!(
            !up(i),
            "alpha still reads bravo Up {} ms after the partition (bound: 6 s Suspect + one beat): {:?}",
            t - cut,
            out.list_warm_results[i]
        );
    }
}

/// A device that was down when the owner acted has the object as soon as its
/// link to a holder is up again: the link's own hello (one decision, once per
/// link instance) carries it, not the periodic gossip, which is only the
/// backstop and comes every ten seconds.
#[test]
fn test_a_replaced_link_syncs_on_link_up_not_on_the_gossip_tick() {
    let (ab, node) = ("s-ab".to_string(), |n: &str, u: &str, p: &str, s: &String| NodeSpec {
        name: n.to_string(),
        uid: u.to_string(),
        peers: vec![(p.to_string(), s.clone())],
    });
    let (kill, restart, sign) = (10_000u64, 12_000u64, 11_000u64);
    let mut cfg = SimConfig {
        seed: 21,
        duration_ms: 60_000,
        nodes: vec![node("alpha", "uid-alpha", "bravo", &ab), node("bravo", "uid-bravo", "alpha", &ab)],
        reach: true,
        fleet: true,
        restart_node: Some(("bravo".into(), kill, restart)),
        owner_signs: vec![("alpha".into(), sign)],
        identity_proofs: true,
        ..Default::default()
    };
    cfg.store_probes = (0..=40).map(|i| ("bravo".to_string(), restart + i * 500)).collect();
    let out = SimWorld::run(cfg);
    let first = out.store_probe_results.iter().find(|(_, _, held)| *held).map(|(_, at, _)| *at);
    eprintln!("bravo holds the rename from {first:?} (restart at {restart})");
    let at = first.expect("bravo never received the owner's object");
    assert!(
        at - restart <= 6_000,
        "bravo got the object {} ms after its restart; the link's hello must carry it within the push bound, the 10 s gossip is the backstop",
        at - restart
    );
}

/// A device the owner removed is TOLD, as signed state, before its link is
/// refused. Without the notice the removed device never holds its own removal,
/// so it never knows its standing and its responder keeps serving the mesh's
/// names. Two cases, each its own test: online at the cut, and offline at the
/// cut then back (told at the first refusal after it returns).
fn removal_config(restart: Option<(String, u64, u64)>) -> SimConfig {
    let node = |n: &str, u: &str, p: &str, s: &String| NodeSpec {
        name: n.to_string(),
        uid: u.to_string(),
        peers: vec![(p.to_string(), s.clone())],
    };
    let ab = "s-ab".to_string();
    let mut cfg = SimConfig {
        seed: 23,
        duration_ms: 60_000,
        nodes: vec![node("alpha", "uid-alpha", "bravo", &ab), node("bravo", "uid-bravo", "alpha", &ab)],
        reach: true,
        fleet: true,
        restart_node: restart,
        owner_removes: vec![("alpha".into(), "bravo".into(), 11_000)],
        identity_proofs: true,
        ..Default::default()
    };
    cfg.removal_probes = (0..=50).map(|i| ("bravo".to_string(), 12_000 + i * 800)).collect();
    cfg
}

#[test]
fn test_a_device_online_at_its_removal_learns_it() {
    let out = SimWorld::run(removal_config(None));
    assert!(
        out.removal_probe_results.iter().any(|(_, _, held)| *held),
        "bravo was online when alpha removed it and never received the removal"
    );
}

#[test]
fn test_a_device_offline_at_its_removal_learns_it_when_it_returns() {
    let out = SimWorld::run(removal_config(Some(("bravo".into(), 10_000, 20_000))));
    let first = out.removal_probe_results.iter().find(|(_, _, held)| *held).map(|(_, at, _)| *at);
    let at = first.expect("bravo came back after its removal and was never told");
    assert!(at >= 20_000, "told before it was back: {at}");
}

/// A removed device that comes back claiming another device's name is a
/// squat, and the owner says so whichever step recognises the removed key
/// first: the cut before its hello (the link's key) or the refusal of its
/// hello. The cut refuses at once and records one event that carries the
/// claimed name, so the transplant refusal is named on either path.
#[test]
fn test_a_removed_device_claiming_another_name_is_named_a_squat_on_any_path() {
    let node = |n: &str, u: &str, p: &[(&str, &str)]| NodeSpec {
        name: n.to_string(),
        uid: u.to_string(),
        peers: p.iter().map(|(p, s)| (p.to_string(), s.to_string())).collect(),
    };
    let mut cfg = SimConfig {
        seed: 23,
        duration_ms: 60_000,
        nodes: vec![
            node("alpha", "uid-alpha", &[("bravo", "s-ab"), ("charlie", "s-ac")]),
            node("bravo", "uid-bravo", &[("alpha", "s-ab")]),
            node("charlie", "uid-charlie", &[("alpha", "s-ac")]),
        ],
        reach: true,
        fleet: true,
        restart_node: Some(("bravo".into(), 10_000, 20_000)),
        restart_announces: Some("charlie".into()),
        owner_removes: vec![("alpha".into(), "bravo".into(), 11_000)],
        identity_proofs: true,
        ..Default::default()
    };
    cfg.quiet_logs = false;
    let out = SimWorld::run(cfg);
    let after_return: Vec<&str> =
        out.events.iter().filter(|e| e.node == "alpha" && e.at_ms >= 20_000).map(|e| e.message.as_str()).collect();
    let cut: Vec<&&str> = after_return.iter().filter(|m| m.contains("closed the link to") || m.contains("refused fleet-hello")).collect();
    println!("CUT: {cut:?}");
    assert!(!cut.is_empty(), "alpha never refused the removed bravo after it returned");
    let squat: Vec<&&str> = after_return.iter().filter(|m| m.contains("reason=name-taken claimed='charlie'")).collect();
    assert!(!squat.is_empty(), "alpha refused the returning removed key but never named its claim on 'charlie' a squat: {cut:?}");
}

/// The transplant refusal names a squat on ANOTHER device's record: a
/// removed device coming back under its own name squats on nothing, whichever
/// step refuses it.
#[test]
fn test_a_removed_device_back_under_its_own_name_is_not_named_a_squat() {
    let out = SimWorld::run(removal_config(Some(("bravo".into(), 10_000, 20_000))));
    let squat: Vec<&str> = out
        .events
        .iter()
        .filter(|e| e.node == "alpha" && e.message.contains("reason=name-taken"))
        .map(|e| e.message.as_str())
        .collect();
    assert!(squat.is_empty(), "alpha named the removed bravo's own name a squat: {squat:?}");
}

/// A removed member still holds a valid owner-signed certificate, so the
/// certificate chain alone can never keep it out: when it comes back and says
/// hello, the access store (which holds the owner's removal) refuses it by the
/// key it proves, and no link of it is admitted afterwards.
#[test]
fn test_a_removed_member_with_a_valid_certificate_is_refused_at_hello() {
    let out = SimWorld::run(removal_config(Some(("bravo".into(), 10_000, 20_000))));
    // The outcome: once it is back, alpha never admits the removed bravo, and
    // says it is revoked or removed. Which step refuses is not the point: the
    // cut before its hello and the refusal of its hello take the one verdict
    // (`the_cut_before_hello_and_the_hello_refusal_take_one_verdict`).
    let after_return = || out.events.iter().filter(|e| e.node == "alpha" && e.at_ms >= 20_000).map(|e| e.message.as_str());
    let refused: Vec<&str> = after_return()
        .filter(|m| (m.contains("fleet-hello") || m.contains("closed the link to")) && (m.contains("revoked") || m.contains("removed")))
        .collect();
    println!("REFUSALS: {refused:?}");
    assert!(!refused.is_empty(), "alpha never refused the removed bravo after it returned");
    let admitted: Vec<&str> = after_return().filter(|m| m.contains("fleet device 'bravo' joined the mesh")).collect();
    assert!(admitted.is_empty(), "alpha admitted the removed bravo: {admitted:?}");
}

/// The sim's direct transport models the real one's unacknowledged data
/// (sim/net.rs `SimAcks`). A small send that fits the window but is never
/// acknowledged (a data black hole) ends the connection at QUIC's idle
/// timeout, the same bound the real transport sets, while the far end keeps
/// talking; one that is acknowledged leaves the link up.
#[tokio::test(start_paused = true)]
async fn sim_direct_unacknowledged_data_ends_the_link_at_the_idle_timeout() {
    use filament_transport::direct::IDLE_TIMEOUT;
    use std::time::Duration;
    filament_transport::clock::reset_sim_epoch();
    for blackholed in [false, true] {
        let net = filament_peerloop::sim::SimNetwork::new(7);
        if blackholed {
            net.apply_fault(Fault::BlackholeData { a: "alpha".into(), b: "bravo".into(), active: true });
        }
        let (a, b) = net.direct_pair("alpha", "bravo");
        a.send_frame(1, 0, &[0u8; 1024]).await.expect("a small send fits the window");
        // The far end keeps talking (control is not black-holed), so only
        // the unacknowledged data can end the link.
        let mut waited = Duration::ZERO;
        while waited < IDLE_TIMEOUT - Duration::from_secs(1) {
            b.send_control(&serde_json::json!({ "t": "ping" })).await.expect("control flows");
            // allowance: time (the idle timeout lapsing is the subject; paused sim clock)
            tokio::time::sleep(Duration::from_secs(1)).await;
            waited += Duration::from_secs(1);
        }
        assert!(!a.is_dead(), "blackholed={blackholed}: the link ended before the idle timeout");
        for _ in 0..2 {
            b.send_control(&serde_json::json!({ "t": "ping" })).await.expect("control flows");
            // allowance: time (past the idle timeout is the subject; paused sim clock)
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(a.is_dead(), blackholed, "blackholed={blackholed}: past the idle timeout");
    }
}

/// A send that fills the direct link's flow-control window and makes no
/// progress for the data write-stall budget latches the link dead, as the real
/// transport's `write_stalled` does; the same bounds as the real transport.
#[tokio::test(start_paused = true)]
async fn sim_direct_send_blocked_on_the_window_latches_dead_after_the_write_budget() {
    use filament_transport::direct::{data_write_stall_budget, STREAM_WINDOW};
    filament_transport::clock::reset_sim_epoch();
    let net = filament_peerloop::sim::SimNetwork::new(8);
    net.apply_fault(Fault::BlackholeData { a: "alpha".into(), b: "bravo".into(), active: true });
    let (a, _b) = net.direct_pair("alpha", "bravo");
    let frame = vec![0u8; a.max_payload()];
    let fit = u64::from(STREAM_WINDOW) / frame.len() as u64;
    for i in 0..fit {
        a.send_frame(1, i * frame.len() as u64, &frame).await.expect("within the window");
    }
    assert!(!a.is_dead(), "premise: a full window alone is no failure");
    let started = tokio::time::Instant::now();
    let err = a.send_frame(1, fit * frame.len() as u64, &frame).await.expect_err("a write past the window never progresses");
    assert!(started.elapsed() >= data_write_stall_budget(), "gave up before the write budget: {:?}", started.elapsed());
    assert!(err.to_string().contains("made no progress"), "{err}");
    assert!(a.is_dead(), "the stalled write did not latch the link dead");
}

/// Slow is not stalled (exec-stream W3 shape: 2 MB over a slow data path).
/// Every frame is acknowledged, slowly; the far end keeps talking. However
/// long the whole send takes, a link whose data keeps getting acknowledged
/// never latches dead: QUIC's idle timer is reset by every ACK it receives.
#[tokio::test(start_paused = true)]
async fn sim_direct_slow_but_acknowledged_send_never_latches_dead() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    filament_transport::clock::reset_sim_epoch();
    let net = filament_peerloop::sim::SimNetwork::new(9);
    // About 400 ms per frame one way: 2 MB in 16 KiB frames takes longer
    // than the idle timeout end to end.
    net.apply_fault(Fault::Impair { node: "alpha".into(), delay_ms: 400, jitter_ms: 0, loss_pct: 0 });
    let (a, b) = net.direct_pair("alpha", "bravo");
    let done = Arc::new(AtomicBool::new(false));
    let talker = {
        let (b, done) = (b.clone(), done.clone());
        tokio::spawn(async move {
            while !done.load(Ordering::Relaxed) {
                let _ = b.send_control(&serde_json::json!({ "t": "ping" })).await;
                // allowance: time (the far end's periodic chatter, on the paused sim clock)
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
    };
    let frame = vec![0u8; a.max_payload()];
    let total = 2 * 1024 * 1024 / frame.len() as u64;
    let started = tokio::time::Instant::now();
    for i in 0..total {
        a.send_frame(1, i * frame.len() as u64, &frame).await.expect("a slow send still progresses");
        assert!(!a.is_dead(), "frame {i}: a slow, acknowledged link latched dead");
    }
    assert!(started.elapsed() > filament_transport::direct::IDLE_TIMEOUT, "premise: the send outlasts the idle timeout");
    for _ in 0..40 {
        // allowance: time (the last frames' acknowledgements arriving on the paused sim clock)
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!a.is_dead(), "a slow, acknowledged link latched dead while its last frames landed");
    }
    done.store(true, Ordering::Relaxed);
    let _ = talker.await;
}

/// The window fills on a slow path, and acknowledgements keep arriving well
/// inside the write budget: every write waits for room and gets it, and the
/// link never latches dead, though the oldest frame in flight is older than
/// the idle timeout by the time it is acknowledged.
#[tokio::test(start_paused = true)]
async fn sim_direct_window_full_but_acknowledged_never_latches_dead() {
    use filament_transport::direct::{data_write_stall_budget, STREAM_WINDOW};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    filament_transport::clock::reset_sim_epoch();
    let net = filament_peerloop::sim::SimNetwork::new(10);
    net.apply_fault(Fault::Impair { node: "alpha".into(), delay_ms: 2_000, jitter_ms: 0, loss_pct: 0 });
    let (a, b) = net.direct_pair("alpha", "bravo");
    let done = Arc::new(AtomicBool::new(false));
    let talker = {
        let (b, done) = (b.clone(), done.clone());
        tokio::spawn(async move {
            while !done.load(Ordering::Relaxed) {
                let _ = b.send_control(&serde_json::json!({ "t": "ping" })).await;
                // allowance: time (the far end's periodic chatter, on the paused sim clock)
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
    };
    let frame = vec![0u8; 1024 * 1024];
    let fit = u64::from(STREAM_WINDOW) / frame.len() as u64;
    for i in 0..fit + 16 {
        let before = tokio::time::Instant::now();
        a.send_frame(1, i * frame.len() as u64, &frame).await.expect("acks keep making room");
        assert!(before.elapsed() < data_write_stall_budget(), "frame {i}: a write waited the whole budget");
        assert!(!a.is_dead(), "frame {i}: a full but acknowledged window latched the link dead");
    }
    done.store(true, Ordering::Relaxed);
    let _ = talker.await;
}

/// One world, run three times at once (as test threads in one process, or
/// test processes on one host, run it), replays alike: what a run keeps on
/// the real disk is its own. The inboxes were a fixed path in /tmp, so a run
/// found another's partial (and resumed from it) or its inbox removed under
/// it, and logged differently: the dst_sim replay failures seen on a busy
/// build host.
#[test]
fn a_world_run_beside_itself_replays_alike() {
    let mut cfg = fleet_config(3, vec![]);
    cfg.duration_ms = 30_000;
    cfg.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes: 1 << 20,
        abandon_at: Some(1 << 19),
        ..Default::default()
    }];
    let alone = SimWorld::run(cfg.clone()).trace_hash;
    let side_by_side: Vec<u64> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..3).map(|_| {
            let c = cfg.clone();
            s.spawn(move || SimWorld::run(c).trace_hash)
        }).collect();
        runs.into_iter().map(|h| h.join().expect("a world panicked")).collect()
    });
    assert_eq!(side_by_side, vec![alone; 3], "a world run beside itself logged differently");
}

/// Set in the process `a_world_run_leaves_no_file_open` starts to measure in.
#[cfg(target_os = "linux")]
const CHILD_ENV: &str = "TUNLION_DST_FILES_CHILD";

/// A world gives back what it took from the process: after a warm-up run,
/// ten more runs of a world with live links leave the open file count
/// where it was. Every run used to keep its runtime's I/O driver open (an
/// epoll and an eventfd, through a control writer the process-wide registry
/// still held), so dst_fuzz_bench ran out of files after about 500 worlds.
///
/// The count is the process's, so it is taken in a process that runs only
/// this check: the test runs its own binary again, filtered to itself, and
/// measures there ([`CHILD_ENV`]). Under the threaded harness the other
/// tests' worlds open and close files beside it, and a count taken in the
/// shared process moved with them (61 -> 116 in one prepush, 0 alone).
#[cfg(target_os = "linux")]
#[test]
fn a_world_run_leaves_no_file_open() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args(["a_world_run_leaves_no_file_open", "--exact", "--test-threads", "1", "--nocapture"])
            .env(CHILD_ENV, "1")
            .output()
            .expect("run the check in a process of its own");
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "the check failed in its own process:\n{said}");
        assert!(said.contains("1 passed"), "the check did not run:\n{said}");
        return;
    }
    let open = || std::fs::read_dir("/proc/self/fd").expect("/proc/self/fd").count();
    let mut fleet = fleet_config(3, vec![]);
    fleet.duration_ms = 30_000;
    fleet.identity_proofs = true;
    fleet.sends = vec![SimSend {
        at_ms: 10_000,
        from: "alpha".to_string(),
        to: "bravo".to_string(),
        bytes: 1 << 20,
        ..Default::default()
    }];
    for (name, cfg) in [("two nodes", two_node_config(7, 5_000)), ("a fleet that sends", fleet)] {
        let _ = SimWorld::run(cfg.clone());
        let before = open();
        for _ in 0..10 {
            let _ = SimWorld::run(cfg.clone());
        }
        let after = open();
        assert!(after <= before, "{name}: 10 worlds left {} more files open ({before} -> {after})", after as i64 - before as i64);
    }
}

/// The verdict lines `node` said about its link to `peer`:
/// (at_ms, transition, route, gen).
fn verdict_lines(out: &filament_peerloop::sim::SimOutcome, node: &str, peer: &str) -> Vec<(u64, String, String, u64)> {
    let field = |m: &str, k: &str| -> Option<String> {
        let at = m.find(&format!(" {k}="))? + k.len() + 2;
        Some(m[at..].split(' ').next()?.to_string())
    };
    out.events
        .iter()
        .filter(|e| e.node == node && e.message.contains("link verdict ") && e.message.contains(&format!("verified=Some(\"{peer}\")")))
        .filter_map(|e| {
            let m = &e.message;
            let at = m.find("link verdict ")? + "link verdict ".len();
            let transition = m[at..].split(" (").next()?.to_string();
            Some((e.at_ms, transition, field(m, "route")?, field(m, "gen")?.parse().ok()?))
        })
        .collect()
}

/// A WebRTC link whose path dies without either end's transport ending (a
/// lost TURN allocation, a dead ICE pair: the data channel stays open and
/// silent) is rebuilt within a bound of its Down verdict, while direct can
/// never work between the two (UDP is cut, as an endpoint-dependent NAT on
/// one side and a firewall dropping inbound UDP on the other do). The owner's
/// Mac and build-1, 2026-12-30: both ends sat on such a link for seven
/// minutes, Down, with only a direct candidate built beside it.
#[test]
fn test_a_silent_webrtc_link_is_rebuilt_within_the_bound_of_down() {
    let strand_ms = 20_000u64;
    let bound_ms = 30_000u64;
    let mut cfg = fleet_config(7, vec![]);
    cfg.duration_ms = strand_ms + 9_000 + bound_ms + 10_000;
    cfg.schedule = vec![
        ScheduledFault {
            at_ms: 0,
            fault: Fault::Partition { a: "alpha".into(), b: "bravo".into(), proto: Proto::Udp },
        },
        ScheduledFault {
            at_ms: strand_ms,
            fault: Fault::StrandPaths { a: "alpha".into(), b: "bravo".into() },
        },
    ];
    let out = SimWorld::run(cfg);
    for (node, peer) in [("alpha", "bravo"), ("bravo", "alpha")] {
        let lines = verdict_lines(&out, node, peer);
        let shown = || format!("{lines:#?}");
        let up_before = lines.iter().any(|(at, t, route, _)| *at < strand_ms && t.ends_with("-> Up") && route == "webrtc");
        assert!(up_before, "{node}: no Up WebRTC link to {peer} before the strand (the world is vacuous): {}", shown());
        let (down_at, _, route, down_gen) = lines
            .iter()
            .find(|(at, t, _, _)| *at >= strand_ms && t.ends_with("-> Down"))
            .cloned()
            .unwrap_or_else(|| panic!("{node}: the stranded link to {peer} never read Down: {}", shown()));
        assert_eq!(route, "webrtc", "{node}: the stranded link was not the WebRTC link");
        let rebuilt = lines
            .iter()
            .find(|(at, t, _, g)| *at > down_at && *g != down_gen && t.ends_with("-> Up"));
        println!("{node}: Down at {down_at} ms (gen {down_gen}), rebuilt: {rebuilt:?}");
        assert!(
            rebuilt.is_some_and(|(at, _, _, _)| *at <= down_at + bound_ms),
            "{node}: no Up link to {peer} on a new generation within {bound_ms} ms of Down at {down_at} (gen {down_gen}); first: {rebuilt:?}: {}",
            shown()
        );
    }
}
