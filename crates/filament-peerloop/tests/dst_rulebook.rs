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

use filament_peerloop::sim::{Fault, NodeSpec, Proto, ScheduledFault, SimConfig, SimSend, SimWorld};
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
    tunlion_source_scan::workspace_root()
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

const MEMBER: [&str; 4] = ["code", "temporary", "ownedkey", "primary"];
/// When the world is asked what each daemon decided. Overlay routes settle in
/// the first seconds of sim time.
const OBSERVE_AT_MS: u64 = 8_000;

/// Whether an observation is on: `RULEBOOK_OBSERVE` lists them
/// (`l3,send`); `l3` alone by default.
fn observes(what: &str) -> bool {
    std::env::var("RULEBOOK_OBSERVE").unwrap_or_else(|_| "l3".to_string()).split(',').any(|w| w == what)
}

/// How long after the observation a send may take to settle or give up (a
/// send to a device with no live link retries for about eight virtual minutes).
const SEND_WINDOW_MS: u64 = 900_000;

/// One small send from every running device to every other device.
fn sends_of(k: &WorldKey, labels: &[String]) -> Vec<SimSend> {
    let mut v = Vec::new();
    if !observes("send") {
        return v;
    }
    // A cut device never reaches its own daemon's control socket in this
    // world, so it has no send to observe.
    for a in k.running.iter().filter(|a| !k.cut.contains(a)) {
        for b in labels.iter().filter(|b| *b != a) {
            v.push(SimSend { at_ms: OBSERVE_AT_MS, from: a.clone(), to: b.clone(), bytes: 1_000, ..Default::default() });
        }
    }
    v
}

/// What the simulated mesh looks like for one model state. The key of the
/// world cache: two states with one key run once.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct WorldKey {
    running: Vec<String>,
    stopped: Vec<String>,
    enrolled: Vec<String>,
    removed: Vec<String>,
    /// Joined with a group join key: a member of the mesh, not enrolled.
    key_joined: Vec<String>,
    cut: Vec<String>,
    primary: Option<String>,
    certified: Vec<String>,
    /// Every link rides the relay (direct paths blocked).
    relay: bool,
}

/// What device `l` is in the running stores: its history, except that a
/// removal no running store holds (signed on a device now cut off or offline)
/// leaves it what it was before.
fn standing<'a>(state: &'a Value, l: &str) -> &'a str {
    let d = &state["devices"][l];
    let heard = state["removed_heard"].as_array().is_some_and(|r| r.iter().any(|v| v == l));
    match d["hist"].as_str().unwrap() {
        "revoked" if !heard => d["was"].as_str().unwrap_or("revoked"),
        h => h,
    }
}

fn world_key(state: &Value, setup_dev: &Option<String>) -> WorldKey {
    let devs = state["devices"].as_object().unwrap();
    let mut k = WorldKey {
        running: vec![],
        stopped: vec![],
        enrolled: vec![],
        removed: vec![],
        key_joined: vec![],
        cut: state["partition"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect(),
        primary: None,
        certified: vec![],
        relay: false,
    };
    for (l, d) in devs {
        // A removal no running store holds (signed on a device now cut off
        // or offline) is no removal in this world: the device is what it was
        // before it, in every store. Built from the history alone, the world
        // put the removal in every store and cut links the rule book keeps.
        let hist = standing(state, l);
        if hist == "fresh" {
            continue;
        }
        if d["online"] == true {
            k.running.push(l.clone());
        } else {
            k.stopped.push(l.clone());
        }
        if hist == "temporary" {
            k.key_joined.push(l.clone());
        } else if MEMBER.contains(&hist) {
            k.enrolled.push(l.clone());
        }
        if hist == "revoked" {
            k.removed.push(l.clone());
        }
    }
    let primaries: Vec<&String> = k
        .running
        .iter()
        .filter(|l| standing(state, l) == "primary")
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

fn sim_config(k: &WorldKey, labels: &[String]) -> SimConfig {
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
        duration_ms: OBSERVE_AT_MS + if observes("send") { SEND_WINDOW_MS } else { 1_000 },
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
        key_joined: k.key_joined.clone(),
        removed: k.removed.clone(),
        uncertified,
        l3_queries: k.running.iter().map(|n| (n.clone(), OBSERVE_AT_MS)).collect(),
        sends: sends_of(k, labels),
        quiet_logs: true,
        ..Default::default()
    }
}

/// What the simulator observed for `k`, in the rule book's observation shape:
/// `l3` `"a>b"` is true when `a`'s daemon admitted an overlay route to `b`.
fn observe(k: &WorldKey, labels: &[String]) -> Value {
    let out = SimWorld::run(sim_config(k, labels));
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
    // `send`: one small file from each running device to each other device.
    // Whether it arrives is what the daemons did. A send that finds no live
    // link says only that; the reason the rule book names for it comes from
    // the store the world was built from (see `refusal`).
    let mut send = serde_json::Map::new();
    for e in &out.net_events {
        if std::env::var("RULEBOOK_DEBUG_SEND").is_ok() && e.event.starts_with("send:") {
            eprintln!("    {}ms {}", e.at_ms, e.event);
        }
        let Some(rest) = e.event.strip_prefix("send:") else { continue };
        let mut it = rest.splitn(4, ':');
        let (kind, from, to) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
        let outcome = match kind {
            "acked" => "ok".to_string(),
            "gaveup" => {
                let why = it.next().unwrap_or("");
                if why.starts_with("refused:no_warm_path") {
                    refusal(k, from, to).to_string()
                } else {
                    why.to_string()
                }
            }
            _ => continue,
        };
        send.insert(format!("{from}>{to}"), json!(outcome));
    }
    if observes("send") {
        json!({ "l3": l3, "send": send })
    } else {
        json!({ "l3": l3 })
    }
}

/// Why a send from `from` to `to` found no live link, in the rule book's
/// words: a removed device first, then a device that was never enrolled, else
/// the other end is unreachable.
fn refusal(k: &WorldKey, from: &str, to: &str) -> &'static str {
    let either = |set: &[String]| set.iter().any(|x| x == from || x == to);
    if either(&k.removed) {
        "revoked"
    } else if !(k.enrolled.iter().any(|x| x == from) && k.enrolled.iter().any(|x| x == to)) {
        "not-member"
    } else {
        "offline"
    }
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
            // A world here is one store every device holds. A state in which a
            // device has not heard a signed change (made across a partition)
            // has stores that differ per device: this world cannot be that
            // state, so it is not compared (the real mesh compares it).
            if state["unheard"] == true {
                continue;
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

    /// The shortest still-valid subsequence that still diverges in `kind`: chunks of every
    /// size are tried at every offset, until no removal helps. Worlds are
    /// cached, so the many replays are cheap.
    fn shrink(&mut self, actions: &[Action], kind: &str) -> Vec<Action> {
        let mut best = actions.to_vec();
        loop {
            let before = best.len();
            let mut chunk = best.len();
            while chunk >= 1 {
                let mut i = 0;
                while i < best.len() {
                    let mut cand = best[..i].to_vec();
                    cand.extend_from_slice(&best[(i + chunk).min(best.len())..]);
                    if !cand.is_empty() && matches!(self.run(&cand), Ok(Some((_, bad))) if bad.iter().any(|b| kind_of(b) == kind)) {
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

/// What a divergence is about, without which devices it names: the check
/// (`l3`, `send`, ...) and the two answers. Shrinking keeps one kind, so a
/// failure is not reduced to a different, smaller one.
fn kind_of(bad: &Value) -> String {
    let what = bad["what"].as_str().unwrap_or("").split(' ').next().unwrap_or("");
    format!("{what} model={} real={}", bad["model"], bad["real"])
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
    let mut kinds: BTreeSet<String> = BTreeSet::new();
    for _ in 0..seqs {
        let seq = generate(&mut d, &mut rng, len);
        steps += seq.len();
        if let Ok(Some((_, bad))) = d.run(&seq) {
            failing += 1;
            // Shrink each distinct kind of divergence once (a few at most);
            // count the rest.
            for b in &bad {
                let kind = kind_of(b);
                if kinds.len() < 8 && kinds.insert(kind.clone()) {
                    let m = d.shrink(&seq, &kind);
                    let at = match d.run(&m) {
                        Ok(Some((_, bad))) => serde_json::to_string(&bad.iter().filter(|b| kind_of(b) == kind).collect::<Vec<_>>()).unwrap(),
                        _ => String::new(),
                    };
                    minimal.insert(fmt_seq(&m), at);
                }
            }
        }
    }
    let cov = d.bridge.coverage();
    eprintln!(
        "rulebook fuzz: {seqs} sequences, {steps} steps, {} distinct worlds run, {} of {} transitions covered, {failing} failing sequences, {} kinds of divergence",
        d.runs, cov["covered"], cov["total"], kinds.len()
    );
    assert!(
        failing == 0,
        "the simulator diverged from the rule book in {failing} sequences; minimal replayable sequence per kind of divergence (sequence => divergence): {minimal:#?}"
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

/// A removal signed on a device that is cut off, which then goes offline,
/// has reached no running store: the others still count the removed device
/// and keep their link to it. The world was built from the removed device's
/// history alone and put the removal in every store, so the simulator cut a
/// link the rule book keeps (rulebook_fuzz, shrunk: l3 a>c and c>a).
#[test]
fn a_removal_no_running_device_has_heard_cuts_nothing() {
    let seq: Vec<Action> = vec![
        ("setup".into(), json!({"d": "a"})),
        ("owned_join".into(), json!({"d": "b"})),
        ("partition".into(), json!({"d": "b"})),
        ("owned_join".into(), json!({"d": "c"})),
        ("owner_add".into(), json!({"d": "b"})),
        ("remove".into(), json!({"d": "a"})),
        ("offline".into(), json!({"d": "b"})),
    ];
    let mut d = Driver::new(vec!["a".into(), "b".into(), "c".into()]);
    match d.run(&seq) {
        Ok(None) => {}
        Ok(Some((step, bad))) => panic!("step {step}: {}", serde_json::to_string(&bad).unwrap()),
        Err(step) => panic!("the rule book refuses step {step}"),
    }
}

/// A join key is admitted only by a device that holds its record. Fuzz seed
/// 1587 (user lane): the key was made on b, the owner-key device the person
/// acts on, while b was partitioned, so no other device received it and only
/// b answered on the key's channel; a could not reach b and its join failed.
/// The rule book expected it to pass through c, an owner device a can reach
/// that never held the key. The rule book must refuse the step.
#[test]
fn a_key_made_on_a_cut_off_owner_is_admitted_by_no_other_owner() {
    let seq: Vec<Action> = vec![
        ("setup".into(), json!({"d": "b"})),
        ("owned_join".into(), json!({"d": "c"})),
        ("code_join".into(), json!({"d": "a"})),
        ("reset_device".into(), json!({"d": "a"})),
        ("partition".into(), json!({"d": "b"})),
        ("owner_add".into(), json!({"d": "c"})),
        ("owned_join".into(), json!({"d": "a"})),
    ];
    let mut d = Driver::new(vec!["a".into(), "b".into(), "c".into()]);
    match d.run(&seq) {
        Err(6) => {}
        Err(step) => panic!("the rule book refused step {step}, not the owned join (step 6)"),
        Ok(None) => panic!("the rule book admitted a's owned join through an owner device that never held the key"),
        Ok(Some((step, bad))) => panic!("step {step}: {}", serde_json::to_string(&bad).unwrap()),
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

/// Replay one sequence (`RULEBOOK_REPLAY`, the JSON a failure prints) and show
/// what the simulator observed at every step, on direct links and on the
/// relay. Not a check: a way to look at a minimal sequence.
#[test]
fn rulebook_replay() {
    let Ok(text) = std::env::var("RULEBOOK_REPLAY") else { return };
    let seq: Vec<Value> = serde_json::from_str(&text).expect("a JSON list of {name, args}");
    let labels = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    let mut d = Driver::new(labels);
    d.bridge.reset();
    let mut setup_dev = None;
    for a in &seq {
        let a: Action = (a["name"].as_str().unwrap().to_string(), a["args"].clone());
        let state = d.bridge.step(&a).expect("the rule book accepts it");
        if a.0 == "setup" {
            setup_dev = a.1["d"].as_str().map(str::to_string);
        }
        eprintln!("after {} {}", a.0, a.1);
        for relay in [false, true] {
            let mut k = world_key(&state, &setup_dev);
            k.relay = relay;
            let o = d.observed(k);
            let bad = d.bridge.check(o.clone());
            eprintln!("  relay={relay} observed={o} divergences={}", serde_json::to_string(&bad).unwrap());
        }
    }
}
