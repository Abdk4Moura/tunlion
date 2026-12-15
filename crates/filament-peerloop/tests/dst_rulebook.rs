#![cfg(feature = "sim")]
//! Rule-book fuzzing in the deterministic simulator.
//!
//! The rule book (`proofs/rulebook`, Python) is the ONE model. This driver
//! holds none of it: it asks `python3 -m proofs.rulebook serve` which actions
//! are enabled, applies the one it picks, runs the simulator on the resulting
//! state, and sends what the simulator observed back to the rule book's
//! oracle (`check`). A failing sequence is shrunk through the same bridge and
//! printed as a replayable list of actions.
//!
//! The simulator is a batch world with a fixed membership, so each step is
//! checked by running the world the model's state describes (who is a member,
//! who is online, who is cut off, who ever held an owner-signed certificate).
//! Identical worlds run once.
//!
//! Environment: `RULEBOOK_SEQS` (default 200), `RULEBOOK_LEN` (steps per
//! sequence, default 12), `RULEBOOK_SEED` (default 1), `RULEBOOK_DEVICES`
//! (default `a,b,c`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use filament_peerloop::sim::{Fault, NodeSpec, Proto, ScheduledFault, SimConfig, SimWorld};
use serde_json::{json, Value};

type Action = (String, Value);

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

// ---------------------------------------------------------------- the bridge

struct Bridge {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

impl Bridge {
    fn start(labels: &[String]) -> Bridge {
        let mut child = Command::new("python3")
            .args(["-m", "proofs.rulebook", "serve", "--devices", &labels.join(",")])
            .current_dir(repo_root())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3 -m proofs.rulebook serve");
        let to = child.stdin.take().unwrap();
        let from = BufReader::new(child.stdout.take().unwrap());
        Bridge { child, to, from }
    }

    fn call(&mut self, req: Value) -> Value {
        writeln!(self.to, "{req}").unwrap();
        self.to.flush().unwrap();
        let mut line = String::new();
        self.from.read_line(&mut line).expect("rule book answer");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("rule book said {line:?}: {e}"))
    }

    fn reset(&mut self) {
        self.call(json!({"op": "reset"}));
    }

    /// The enabled actions, each with whether the rule book has already seen
    /// its transition (absent: unknown, treated as seen).
    fn enabled(&mut self) -> Vec<(Action, bool)> {
        let r = self.call(json!({"op": "enabled"}));
        r["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| ((a["name"].as_str().unwrap().to_string(), a["args"].clone()), a["covered"] != false))
            .collect()
    }

    /// Apply an action; `Ok(state)` or the refusal.
    fn step(&mut self, a: &Action) -> Result<Value, String> {
        let r = self.call(json!({"op": "step", "action": {"name": a.0, "args": a.1}}));
        if r["ok"] == true {
            Ok(r["state"].clone())
        } else {
            Err(r["refused"].as_str().unwrap_or("refused").to_string())
        }
    }

    fn check(&mut self, observed: Value) -> Vec<Value> {
        let r = self.call(json!({"op": "check", "observed": observed}));
        r["divergences"].as_array().cloned().unwrap_or_default()
    }

    fn coverage(&mut self) -> Value {
        self.call(json!({"op": "coverage"}))
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ------------------------------------------------------------ the simulator

const MEMBER: [&str; 4] = ["code", "group", "ownedkey", "primary"];
/// When the world is asked what each daemon decided. Overlay routes settle in
/// the first seconds of sim time.
const OBSERVE_AT_MS: u64 = 8_000;

/// What the simulated mesh looks like for one model state. The key of the
/// world cache: two states with one key run once.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct WorldKey {
    running: Vec<String>,
    stopped: Vec<String>,
    enrolled: Vec<String>,
    removed: Vec<String>,
    cut: Vec<String>,
    primary: Option<String>,
    certified: Vec<String>,
    /// Every link rides the relay (direct paths blocked).
    relay: bool,
}

fn world_key(state: &Value, setup_dev: &Option<String>) -> WorldKey {
    let devs = state["devices"].as_object().unwrap();
    let mut k = WorldKey {
        running: vec![],
        stopped: vec![],
        enrolled: vec![],
        removed: vec![],
        cut: state["partition"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect(),
        primary: None,
        certified: vec![],
        relay: false,
    };
    for (l, d) in devs {
        let hist = d["hist"].as_str().unwrap();
        if hist == "fresh" {
            continue;
        }
        if d["online"] == true {
            k.running.push(l.clone());
        } else {
            k.stopped.push(l.clone());
        }
        if MEMBER.contains(&hist) {
            k.enrolled.push(l.clone());
        }
        if hist == "revoked" {
            k.removed.push(l.clone());
        }
    }
    let primaries: Vec<&String> = k
        .running
        .iter()
        .filter(|l| devs[l.as_str()]["hist"] == "primary")
        .collect();
    k.primary = setup_dev
        .as_ref()
        .filter(|s| primaries.contains(s))
        .cloned()
        .or_else(|| primaries.first().map(|s| (*s).clone()));
    // Only the device `setup` made holds a certificate the owner signed. A
    // device that joined by a code, a group key or an owned key never earns
    // one, whatever it becomes later.
    if let Some(s) = setup_dev {
        if k.running.contains(s) || k.stopped.contains(s) {
            k.certified.push(s.clone());
        }
    }
    k
}

fn sim_config(k: &WorldKey) -> SimConfig {
    let relay_only = k.relay;
    let mut schedule = Vec::new();
    for x in k.cut.iter().filter(|x| k.running.contains(x)) {
        // Cut off from the rest: no direct path and no relay.
        schedule.push(ScheduledFault { at_ms: 0, fault: Fault::BlackholeSignaling { node: x.clone(), active: true } });
    }
    for x in &k.cut {
        for y in k.running.iter().filter(|y| !k.cut.contains(y)) {
            if k.running.contains(x) {
                schedule.push(ScheduledFault {
                    at_ms: 0,
                    fault: Fault::Partition { a: x.clone(), b: y.clone(), proto: Proto::All },
                });
            }
        }
    }
    if relay_only {
        for (i, x) in k.running.iter().enumerate() {
            for y in &k.running[i + 1..] {
                schedule.push(ScheduledFault {
                    at_ms: 0,
                    fault: Fault::Partition { a: x.clone(), b: y.clone(), proto: Proto::Udp },
                });
            }
        }
    }
    let uncertified: Vec<String> = k
        .running
        .iter()
        .chain(&k.stopped)
        .filter(|l| !k.certified.contains(l))
        .cloned()
        .collect();
    SimConfig {
        seed: 7,
        duration_ms: OBSERVE_AT_MS + 1_000,
        nodes: k
            .running
            .iter()
            .map(|n| NodeSpec { name: n.clone(), uid: format!("uid-{n}"), peers: Vec::new() })
            .collect(),
        schedule,
        reach: true,
        fleet: true,
        l3: true,
        identity_proofs: true,
        fleet_primary: k.primary.clone(),
        fleet_extra: k.stopped.clone(),
        enrolled: Some(k.enrolled.clone()),
        removed: k.removed.clone(),
        uncertified,
        l3_queries: k.running.iter().map(|n| (n.clone(), OBSERVE_AT_MS)).collect(),
        quiet_logs: true,
        ..Default::default()
    }
}

/// What the simulator observed for `k`, in the rule book's observation shape:
/// `l3` `"a>b"` is true when `a`'s daemon admitted an overlay route to `b`.
fn observe(k: &WorldKey, labels: &[String]) -> Value {
    let out = SimWorld::run(sim_config(k));
    let routes: BTreeMap<&str, BTreeSet<&str>> = out
        .l3_routes
        .iter()
        .map(|r| (r.node.as_str(), r.peers.iter().map(|s| s.as_str()).collect()))
        .collect();
    let mut l3 = serde_json::Map::new();
    for a in &k.running {
        for b in labels.iter().filter(|b| *b != a) {
            let has = routes.get(a.as_str()).is_some_and(|r| r.contains(b.as_str()));
            l3.insert(format!("{a}>{b}"), json!(has));
        }
    }
    json!({ "l3": l3 })
}

struct Driver {
    bridge: Bridge,
    labels: Vec<String>,
    cache: HashMap<WorldKey, Value>,
    runs: usize,
}

impl Driver {
    fn new(labels: Vec<String>) -> Driver {
        Driver { bridge: Bridge::start(&labels), labels, cache: HashMap::new(), runs: 0 }
    }

    fn observed(&mut self, k: WorldKey) -> Value {
        if let Some(o) = self.cache.get(&k) {
            return o.clone();
        }
        self.runs += 1;
        let o = observe(&k, &self.labels);
        self.cache.insert(k, o.clone());
        o
    }

    /// Run `actions` from a fresh mesh, checking after every step. Returns the
    /// failing step and what diverged, or None when the simulator agreed all
    /// the way. A step the rule book refuses is reported as invalid.
    fn run(&mut self, actions: &[Action]) -> Result<Option<(usize, Vec<Value>)>, usize> {
        self.bridge.reset();
        let mut setup_dev: Option<String> = None;
        for (i, a) in actions.iter().enumerate() {
            let state = self.bridge.step(a).map_err(|_| i)?;
            if a.0 == "setup" {
                setup_dev = a.1["d"].as_str().map(str::to_string);
            }
            // The same state is observed on direct links and with every link
            // forced onto the relay: the rule book expects one answer.
            for relay in [false, true] {
                let mut k = world_key(&state, &setup_dev);
                k.relay = relay;
                let o = self.observed(k);
                let bad = self.bridge.check(o);
                if !bad.is_empty() {
                    return Ok(Some((i, bad)));
                }
            }
        }
        Ok(None)
    }

    /// The shortest still-failing, still-valid subsequence: chunks of every
    /// size are tried at every offset, until no removal helps. Worlds are
    /// cached, so the many replays are cheap.
    fn shrink(&mut self, actions: &[Action]) -> Vec<Action> {
        let mut best = actions.to_vec();
        loop {
            let before = best.len();
            let mut chunk = best.len();
            while chunk >= 1 {
                let mut i = 0;
                while i < best.len() {
                    let mut cand = best[..i].to_vec();
                    cand.extend_from_slice(&best[(i + chunk).min(best.len())..]);
                    if !cand.is_empty() && matches!(self.run(&cand), Ok(Some(_))) {
                        best = cand;
                    } else {
                        i += 1;
                    }
                }
                chunk /= 2;
            }
            if best.len() == before {
                return best;
            }
        }
    }
}

// --------------------------------------------------------------- generation

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn fmt_seq(actions: &[Action]) -> String {
    serde_json::to_string(&actions.iter().map(|(n, a)| json!({"name": n, "args": a})).collect::<Vec<_>>()).unwrap()
}

/// How often a kind of action is tried. Only the shape of the walk: it keeps
/// the mesh built up (joins, adds) instead of resetting itself every other
/// step. Which actions are legal is the rule book's alone.
fn weight(name: &str) -> u64 {
    match name {
        "setup" | "code_join" | "group_join" | "owned_join" => 6,
        "owner_add" => 5,
        "rename" | "remove" | "offline" | "online" => 3,
        "grant" | "revoke" | "partition" | "heal" => 2,
        _ => 1,
    }
}

/// A random walk over the rule book: every step is one the model enables,
/// biased toward transitions it has not yet seen.
fn generate(d: &mut Driver, rng: &mut SplitMix, len: usize) -> Vec<Action> {
    d.bridge.reset();
    let mut seq = Vec::new();
    for _ in 0..len {
        let en = d.bridge.enabled();
        if en.is_empty() {
            break;
        }
        let w: Vec<u64> = en.iter().map(|((n, _), covered)| weight(n) * if *covered { 1 } else { 8 }).collect();
        let mut pick = rng.next() % w.iter().sum::<u64>();
        let mut at = 0;
        while pick >= w[at] {
            pick -= w[at];
            at += 1;
        }
        let a = en[at].0.clone();
        d.bridge.step(&a).expect("an enabled action applies");
        seq.push(a);
    }
    seq
}

#[test]
fn rulebook_fuzz() {
    let labels: Vec<String> = std::env::var("RULEBOOK_DEVICES")
        .unwrap_or_else(|_| "a,b,c".to_string())
        .split(',')
        .map(str::to_string)
        .collect();
    let (seqs, len, seed) = (env_u64("RULEBOOK_SEQS", 200), env_u64("RULEBOOK_LEN", 12) as usize, env_u64("RULEBOOK_SEED", 1));
    let mut d = Driver::new(labels);
    let mut rng = SplitMix(seed);
    let mut steps = 0;
    let mut failing = 0;
    let mut minimal: BTreeMap<String, String> = BTreeMap::new();
    for _ in 0..seqs {
        let seq = generate(&mut d, &mut rng, len);
        steps += seq.len();
        if let Ok(Some((_, bad))) = d.run(&seq) {
            failing += 1;
            // Shrink the first few distinct failures; count the rest.
            if minimal.len() < 5 {
                let m = d.shrink(&seq);
                minimal.entry(fmt_seq(&m)).or_insert_with(|| serde_json::to_string(&bad).unwrap());
            }
        }
    }
    let cov = d.bridge.coverage();
    eprintln!(
        "rulebook fuzz: {seqs} sequences, {steps} steps, {} distinct worlds run, {} of {} transitions covered, {failing} failing sequences; device histories: {}",
        d.runs, cov["covered"], cov["total"], cov["histories"]
    );
    assert!(
        failing == 0,
        "the simulator diverged from the rule book in {failing} sequences; minimal replayable sequences (sequence => first divergence): {minimal:#?}"
    );
}

/// The fixed journeys of `proofs/rulebook/journeys.py`, one per bug found by
/// hand, run before any random sequence.
#[test]
fn rulebook_journeys() {
    let out = Command::new("python3")
        .args([
            "-c",
            "import json; from proofs.rulebook.journeys import JOURNEYS; print(json.dumps(JOURNEYS))",
        ])
        .current_dir(repo_root())
        .output()
        .expect("python3");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let all: BTreeMap<String, (Vec<String>, Vec<(String, Value)>)> = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!all.is_empty(), "the rule book lists no journeys");
    for (name, (labels, actions)) in all {
        let mut d = Driver::new(labels);
        match d.run(&actions) {
            Ok(None) => {}
            Ok(Some((step, bad))) => panic!("journey {name} diverged at step {step}: {}", serde_json::to_string(&bad).unwrap()),
            Err(step) => panic!("journey {name}: the rule book refuses step {step}"),
        }
    }
}

/// KNOWN BUG, red until the daemon is fixed: a removed device must hold no
/// overlay routes, but its own daemon keeps the ones it admitted (over relay
/// links) after the owner removes it. Found by `rulebook_fuzz` (seed 1) and
/// shrunk to these three steps.
#[test]
fn a_removed_device_holds_no_overlay_routes() {
    let seq: Vec<Action> = vec![
        ("setup".into(), json!({"d": "b"})),
        ("owned_join".into(), json!({"d": "c"})),
        ("remove".into(), json!({"d": "c"})),
    ];
    let mut d = Driver::new(vec!["a".into(), "b".into(), "c".into()]);
    if let Ok(Some((step, bad))) = d.run(&seq) {
        panic!("step {step}: {}", serde_json::to_string(&bad).unwrap());
    }
}
