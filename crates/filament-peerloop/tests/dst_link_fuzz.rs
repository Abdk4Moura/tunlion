#![cfg(feature = "sim")]
//! Deterministic link-lifecycle fuzzer over the two-node fleet simulator.
//!
//! A sequence is a list of ordinary lifecycle events: a partition and heal
//! (UDP-only to force the WebRTC fallback and direct upgrade, or all protocols),
//! a peer restart (optionally half-open and with peer-left lost, which creates
//! a duplicate link to the restarted device), a local network change, and
//! exec/send work placed while a path is switching. The model derives the
//! expected availability from the event intervals and checks the outcome at a
//! checkpoint after every event and after every recovery bound.
//!
//! Continuous observations from the daemon (the arbiter's decision, placement,
//! close notifications, liveness reads and proof verdicts) are checked against
//! the same model. A failing sequence is shrunk by deleting steps while the
//! same invariant still fails, and replayed twice in full.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use filament_peerloop::link_manager::FlapParams;
use filament_peerloop::sim::{
    Fault, LinkEvent, NodeSpec, Proto, ScheduledFault, SimConfig, SimOutcome, SimSend, SimWorld,
};

const NAMES: [&str; 2] = ["a", "b"];
const UIDS: [&str; 2] = ["uid-a", "uid-b"];
/// The fleet redial bound used by `tests/dst_sim.rs` (15 s).
const BOUND_MS: u64 = 15_000;
const INITIAL_MS: u64 = 2_500;
/// Past the 6 s Suspect window and one heartbeat beat, for a partitioned link.
const STALE_MS: u64 = 9_500;
const POST_MS: u64 = 1_000;
const SEND_TAIL_MS: u64 = 10_000;
const DRAIN_MS: u64 = 16_000;
const SEED_ENV: &str = "LINKFUZZ_SEED";
const CASES_ENV: &str = "LINKFUZZ_SEQS";
const CASE_ENV: &str = "LINKFUZZ_CASE";
const BUDGET_ENV: &str = "LINKFUZZ_TIME_MS";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtoKind {
    Udp,
    All,
}

impl ProtoKind {
    fn proto(self) -> Proto {
        match self {
            ProtoKind::Udp => Proto::Udp,
            ProtoKind::All => Proto::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            ProtoKind::Udp => "Udp",
            ProtoKind::All => "All",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkKind {
    Exec,
    Send,
}

impl WorkKind {
    fn label(self) -> &'static str {
        match self {
            WorkKind::Exec => "Exec",
            WorkKind::Send => "Send",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Partition {
        at: u64,
        until: u64,
        proto: ProtoKind,
    },
    Restart {
        node: usize,
        at: u64,
        until: u64,
        half_open: bool,
        lose_peer_left: bool,
    },
    NetworkChange {
        node: usize,
        at: u64,
    },
    Work {
        at: u64,
        kind: WorkKind,
        from: usize,
        to: usize,
    },
}

impl Step {
    fn start(&self) -> u64 {
        match self {
            Step::Partition { at, .. }
            | Step::Restart { at, .. }
            | Step::NetworkChange { at, .. }
            | Step::Work { at, .. } => *at,
        }
    }

    fn end(&self) -> u64 {
        match self {
            Step::Partition { until, .. } | Step::Restart { until, .. } => *until,
            Step::NetworkChange { at, .. } | Step::Work { at, .. } => *at,
        }
    }

    fn label(&self) -> String {
        match self {
            Step::Partition { at, until, proto } => {
                format!("Part({at}..{until},{})", proto.label())
            }
            Step::Restart { node, at, until, half_open, lose_peer_left } => format!(
                "Restart({},{at}..{until},half_open={half_open},lose_peer_left={lose_peer_left})",
                NAMES[*node]
            ),
            Step::NetworkChange { node, at } => format!("NetChange({},{at})", NAMES[*node]),
            Step::Work { at, kind, from, to } => {
                format!("Work({},{at},{}>{})", kind.label(), NAMES[*from], NAMES[*to])
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Sequence {
    sim_seed: u64,
    flap: bool,
    steps: Vec<Step>,
}

impl Sequence {
    fn label(&self) -> String {
        let steps: Vec<String> = self.steps.iter().map(Step::label).collect();
        format!("[{}]", steps.join(", "))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Identity {
    KeptAgree,
    L3(usize, usize),
    Up(usize, usize),
    NotUp(usize, usize),
    Exec(usize, usize),
    SendAck(usize, usize),
    PlacementNotKept(usize),
    PlacementNotLive(usize),
    RouteNotKept(usize),
    UpAfterClosed(usize),
    ProofRefused(usize),
    CloseNotNotified(usize),
}

impl Identity {
    fn label(self) -> String {
        match self {
            Identity::KeptAgree => "kept_link_agreement".into(),
            Identity::L3(a, b) => format!("reach_l3:{}>{}", NAMES[a], NAMES[b]),
            Identity::Up(a, b) => format!("reach_up:{}>{}", NAMES[a], NAMES[b]),
            Identity::NotUp(a, b) => format!("stale_up:{}>{}", NAMES[a], NAMES[b]),
            Identity::Exec(a, b) => format!("reach_exec:{}>{}", NAMES[a], NAMES[b]),
            Identity::SendAck(a, b) => format!("reach_send:{}>{}", NAMES[a], NAMES[b]),
            Identity::PlacementNotKept(a) => format!("placement_not_kept:{}", NAMES[a]),
            Identity::PlacementNotLive(a) => format!("placement_not_live:{}", NAMES[a]),
            Identity::RouteNotKept(a) => format!("route_not_kept:{}", NAMES[a]),
            Identity::UpAfterClosed(a) => format!("up_after_transport_closed:{}", NAMES[a]),
            Identity::ProofRefused(a) => format!("valid_proof_refused:{}", NAMES[a]),
            Identity::CloseNotNotified(a) => format!("close_not_notified:{}", NAMES[a]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Verdict {
    id: Identity,
    ok: bool,
    detail: String,
}

impl Verdict {
    fn new(id: Identity, ok: bool, detail: impl Into<String>) -> Self {
        Self { id, ok, detail: detail.into() }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Coverage {
    webrtc_open: usize,
    direct_pair: usize,
    direct_adopt_refused: usize,
    duplicate_close: usize,
    link_keep: usize,
    cooldown: usize,
    proof_admitted: usize,
    proof_refused: usize,
    placements: usize,
    close_received: usize,
    sends_acked: usize,
    exec_ok: usize,
}

impl Coverage {
    fn add(&mut self, other: &Coverage) {
        self.webrtc_open += other.webrtc_open;
        self.direct_pair += other.direct_pair;
        self.direct_adopt_refused += other.direct_adopt_refused;
        self.duplicate_close += other.duplicate_close;
        self.link_keep += other.link_keep;
        self.cooldown += other.cooldown;
        self.proof_admitted += other.proof_admitted;
        self.proof_refused += other.proof_refused;
        self.placements += other.placements;
        self.close_received += other.close_received;
        self.sends_acked += other.sends_acked;
        self.exec_ok += other.exec_ok;
    }
}

fn coverage_of(out: &SimOutcome) -> Coverage {
    let mut c = Coverage::default();
    for e in &out.net_events {
        if e.event.starts_with("webrtc:open:") {
            c.webrtc_open += 1;
        }
        if e.event.starts_with("direct:pair:") {
            c.direct_pair += 1;
        }
        if e.event.starts_with("send:acked:") {
            c.sends_acked += 1;
        }
    }
    for e in &out.events {
        let m = &e.message;
        if m.contains("DIRECT-ADOPT-REFUSED") {
            c.direct_adopt_refused += 1;
        }
        if m.contains("DIRECT-COOLDOWN") {
            c.cooldown += 1;
        }
        if m.contains("link arbiter: link-keep on") {
            c.link_keep += 1;
        }
        if m.contains("fhello-verdict ") {
            if m.contains("outcome=admitted") {
                c.proof_admitted += 1;
            }
            if m.contains("outcome=refused") || m.contains("outcome=rejected") || m.contains("outcome=unadmitted") || m.contains("outcome=held") {
                c.proof_refused += 1;
            }
        }
    }
    for e in &out.link_events {
        match e {
            LinkEvent::Placement { .. } => c.placements += 1,
            LinkEvent::CloseReceived { .. } => c.close_received += 1,
            LinkEvent::CloseSent { reason, candidate: false, .. } if reason == "duplicate" => c.duplicate_close += 1,
            _ => {}
        }
    }
    c.exec_ok = out.exec_results.iter().filter(|r| r.response["ok"] == true).count();
    c
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Pass { trace_hash: u64, verdicts: Vec<Verdict>, coverage: Coverage },
    Fail { trace_hash: u64, verdicts: Vec<Verdict>, coverage: Coverage },
    Error(String),
}

#[derive(Clone, Debug)]
struct Checkpoint {
    at: u64,
    reach: bool,
    not_up: bool,
}

#[derive(Clone, Debug)]
struct PlannedWork {
    at: u64,
    kind: WorkKind,
    from: usize,
    to: usize,
    expect_success: bool,
}

#[derive(Clone, Copy, Debug)]
struct RestartSpan {
    node: usize,
    start: u64,
    end: u64,
}

#[derive(Clone, Debug, Default)]
struct Availability {
    restarts: Vec<RestartSpan>,
    all_parts: Vec<(u64, u64)>,
    udp_parts: Vec<(u64, u64)>,
    net_changes: Vec<u64>,
}

impl Availability {
    fn reach_at(&self, at: u64) -> bool {
        if self.restarts.iter().any(|r| r.start <= at && at < r.end) {
            return false;
        }
        if self.all_parts.iter().any(|&(s, e)| s <= at && at < e) {
            return false;
        }
        let mut settled = INITIAL_MS;
        for r in &self.restarts {
            if r.end <= at {
                settled = settled.max(r.end.saturating_add(BOUND_MS));
            }
        }
        for &(_, e) in self.all_parts.iter().chain(self.udp_parts.iter()) {
            if e <= at {
                settled = settled.max(e.saturating_add(BOUND_MS));
            }
        }
        for &at_nc in &self.net_changes {
            if at_nc <= at {
                settled = settled.max(at_nc.saturating_add(BOUND_MS));
            }
        }
        if let Some(&(s, _)) = self.udp_parts.iter().find(|&&(s, e)| s <= at && at < e) {
            return at >= settled && at >= s.saturating_add(BOUND_MS);
        }
        at >= settled
    }

    fn peer_can_receive(&self, node: usize, at: u64) -> bool {
        if self.restarts.iter().any(|r| r.start <= at && at < r.end && (r.node == node || r.node == 1 - node)) {
            return false;
        }
        !self.all_parts.iter().any(|&(s, e)| s <= at && at < e)
    }
}

struct Plan {
    cfg: SimConfig,
    checkpoints: Vec<Checkpoint>,
    auto_execs: Vec<(u64, usize, usize)>,
    planned_works: Vec<PlannedWork>,
    availability: Availability,
}

fn build_plan(seq: &Sequence) -> Result<Plan, String> {
    if seq.steps.iter().filter(|s| matches!(s, Step::Restart { .. })).count() > 1 {
        return Err("a world holds at most one restart step".into());
    }
    let mut schedule = Vec::new();
    let mut restart_node = None;
    let mut half_open = false;
    let mut list_warm_queries = Vec::new();
    let mut l3_queries = Vec::new();
    let mut exec_queries = Vec::new();
    let mut sends = Vec::new();
    let mut restarts = Vec::new();
    let mut all_parts = Vec::new();
    let mut udp_parts = Vec::new();
    let mut net_changes = Vec::new();
    let mut planned_works = Vec::new();
    let mut not_up_times = BTreeSet::new();

    for step in &seq.steps {
        match step {
            Step::Partition { at, until, proto } => {
                if *until <= *at {
                    return Err(format!("partition {at}..{until} ends before it starts"));
                }
                let (a, b) = (NAMES[0].to_string(), NAMES[1].to_string());
                schedule.push(ScheduledFault {
                    at_ms: *at,
                    fault: Fault::Partition { a: a.clone(), b: b.clone(), proto: proto.proto() },
                });
                schedule.push(ScheduledFault {
                    at_ms: *until,
                    fault: Fault::HealPartition { a, b },
                });
                match proto {
                    ProtoKind::All => all_parts.push((*at, *until)),
                    ProtoKind::Udp => udp_parts.push((*at, *until)),
                }
                if *proto == ProtoKind::All {
                    let t = at.saturating_add(STALE_MS);
                    let restart_overlaps = seq.steps.iter().any(|other| match other {
                        Step::Restart { at: r_at, until: r_until, .. } => {
                            *r_at <= t && t <= *r_until
                        }
                        _ => false,
                    });
                    if t.saturating_add(500) < *until && !restart_overlaps {
                        not_up_times.insert(t);
                    }
                }
            }
            Step::Restart { node, at, until, half_open: ho, lose_peer_left } => {
                if *until <= *at {
                    return Err(format!("restart {at}..{until} ends before it starts"));
                }
                restart_node = Some((NAMES[*node].to_string(), *at, *until));
                half_open = *ho;
                restarts.push(RestartSpan { node: *node, start: *at, end: *until });
                if *lose_peer_left {
                    schedule.push(ScheduledFault {
                        at_ms: *at,
                        fault: Fault::LosePeerLeft { node: NAMES[1 - *node].to_string(), active: true },
                    });
                }
            }
            Step::NetworkChange { node, at } => {
                schedule.push(ScheduledFault {
                    at_ms: *at,
                    fault: Fault::NetworkChange { node: NAMES[*node].to_string() },
                });
                net_changes.push(*at);
            }
            Step::Work { at, kind, from, to } => {
                if from == to || *from >= 2 || *to >= 2 {
                    return Err(format!("work names endpoints {from}>{to}"));
                }
                planned_works.push(PlannedWork {
                    at: *at,
                    kind: *kind,
                    from: *from,
                    to: *to,
                    expect_success: false,
                });
            }
        }
    }

    let availability = Availability { restarts, all_parts, udp_parts, net_changes };
    let mut times = BTreeSet::new();
    times.insert(INITIAL_MS);
    for step in &seq.steps {
        let end = step.end();
        times.insert(end.saturating_add(POST_MS));
        times.insert(end.saturating_add(BOUND_MS));
        if let Step::Partition { at, until, proto: ProtoKind::Udp } = step {
            let probe_at = at.saturating_add(BOUND_MS);
            if probe_at < *until {
                times.insert(probe_at);
            }
        }
    }
    times.extend(not_up_times.iter().copied());
    let checkpoints = times
        .into_iter()
        .map(|at| {
            let not_up = not_up_times.contains(&at);
            Checkpoint { at, reach: !not_up && availability.reach_at(at), not_up }
        })
        .collect::<Vec<_>>();

    for work in &mut planned_works {
        work.expect_success = availability.reach_at(work.at);
        if work.kind == WorkKind::Send {
            sends.push(SimSend {
                at_ms: work.at,
                from: NAMES[work.from].to_string(),
                to: NAMES[work.to].to_string(),
                bytes: 1024,
                ..Default::default()
            });
        }
    }
    let inbox_tag = format!("linkfuzz-{}", seq.sim_seed);
    let mut auto_execs = Vec::new();
    for (i, cp) in checkpoints.iter().enumerate() {
        if !cp.reach || cp.not_up {
            continue;
        }
        let already_work = planned_works.iter().any(|w| w.kind == WorkKind::Exec && w.at == cp.at);
        if already_work {
            continue;
        }
        let from = i % 2;
        let to = 1 - from;
        auto_execs.push((cp.at, from, to));
        exec_queries.push((NAMES[from].to_string(), NAMES[to].to_string(), cp.at));
    }
    for w in &planned_works {
        if w.kind == WorkKind::Exec {
            exec_queries.push((NAMES[w.from].to_string(), NAMES[w.to].to_string(), w.at));
        }
    }
    exec_queries.sort_by_key(|(_, _, at)| *at);
    for cp in &checkpoints {
        for i in 0..2 {
            list_warm_queries.push((NAMES[i].to_string(), cp.at));
            if cp.reach && !cp.not_up {
                l3_queries.push((NAMES[i].to_string(), cp.at));
            }
        }
    }
    let mut all_times = seq.steps.iter().map(Step::end).collect::<Vec<_>>();
    all_times.push(INITIAL_MS);
    let max_end = all_times.into_iter().max().unwrap_or(0);
    let duration_ms = max_end.saturating_add(BOUND_MS).saturating_add(DRAIN_MS);
    if duration_ms > 180_000 {
        return Err(format!("world duration {duration_ms}ms exceeds the 180s fuzz budget"));
    }
    let flap_params = seq.flap.then_some(FlapParams {
        early_ms: 15_000,
        proven_ms: 40_000,
        strikes: 2,
        strike_window_ms: 40_000,
        base_ms: 5_000,
        cap_ms: 10_000,
    });
    let cfg = SimConfig {
        seed: seq.sim_seed,
        duration_ms,
        nodes: NAMES
            .iter()
            .enumerate()
            .map(|(i, n)| NodeSpec {
                name: (*n).to_string(),
                uid: UIDS[i].to_string(),
                peers: vec![],
            })
            .collect(),
        schedule,
        restart_node,
        half_open_on_restart: half_open,
        l3_queries,
        list_warm_queries,
        exec_queries,
        sends,
        inbox_tag,
        reach: true,
        fleet: true,
        fleet_primary: Some(NAMES[0].to_string()),
        l3: true,
        identity_proofs: true,
        flap_params,
        ..Default::default()
    };
    Ok(Plan { cfg, checkpoints, auto_execs, planned_works, availability })
}

fn node_of_uid(uid: &str) -> Option<usize> {
    UIDS.iter().position(|u| *u == uid)
}

fn find_list_warm<'a>(
    out: &'a SimOutcome,
    node: &str,
    at: u64,
) -> Option<&'a filament_peerloop::sim::CapStatusResult> {
    out.list_warm_results
        .iter()
        .find(|r| r.node == node && r.at_ms == at)
        .or_else(|| {
            out.list_warm_results
                .iter()
                .filter(|r| r.node == node)
                .min_by_key(|r| r.at_ms.abs_diff(at))
                .filter(|r| r.at_ms.abs_diff(at) <= 50)
        })
}

fn find_l3<'a>(out: &'a SimOutcome, node: &str, at: u64) -> Option<&'a filament_peerloop::sim::L3Routes> {
    out.l3_routes
        .iter()
        .find(|r| r.node == node && r.at_ms == at)
        .or_else(|| {
            out.l3_routes
                .iter()
                .filter(|r| r.node == node)
                .min_by_key(|r| r.at_ms.abs_diff(at))
                .filter(|r| r.at_ms.abs_diff(at) <= 50)
        })
}

fn find_exec(out: &SimOutcome, node: &str, at: u64) -> Option<bool> {
    out.exec_results
        .iter()
        .find(|r| r.node == node && r.at_ms == at)
        .or_else(|| {
            out.exec_results
                .iter()
                .filter(|r| r.node == node)
                .min_by_key(|r| r.at_ms.abs_diff(at))
                .filter(|r| r.at_ms.abs_diff(at) <= 50)
        })
        .map(|r| r.response["ok"] == true)
}

fn latest_arbiter_primary(events: &[LinkEvent], uid: &str, at: u64) -> Option<Option<Vec<u8>>> {
    let mut seen = None;
    let mut primary = None;
    for e in events {
        if let LinkEvent::Arbiter { at_ms, uid: u, primary: p, .. } = e {
            if *at_ms <= at && u == uid {
                seen = Some(());
                primary = p.clone();
            }
        }
    }
    seen.map(|_| primary)
}

fn listed_peer_up(result: &filament_peerloop::sim::CapStatusResult, peer: &str) -> bool {
    result.response["links"].as_array().is_some_and(|links| {
        links.iter().any(|l| l["name"] == peer && l["state"] == "up")
    })
}

fn proof_verdicts(out: &SimOutcome, verdicts: &mut Vec<Verdict>) {
    for e in &out.events {
        let Some(pos) = e.message.find("fhello-verdict ") else { continue };
        let rest = &e.message[pos + "fhello-verdict ".len()..];
        let outcome = rest
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("outcome="))
            .unwrap_or("");
        let why = rest
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("why="))
            .unwrap_or("");
        let node = NAMES.iter().position(|n| *n == e.node);
        if let Some(node) = node {
            if matches!(outcome, "refused" | "rejected" | "unadmitted" | "held") {
                verdicts.push(Verdict::new(
                    Identity::ProofRefused(node),
                    false,
                    format!("{}@{} fhello-verdict outcome={outcome} why={why}", e.node, e.at_ms),
                ));
            }
        }
    }
}

fn check_trace(plan: &Plan, out: &SimOutcome, verdicts: &mut Vec<Verdict>) {
    let mut latest_primary: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut has_any_arbiter: BTreeSet<String> = BTreeSet::new();
    let mut pending_closes: Vec<(String, String, u64, String, u64)> = Vec::new();
    let mut close_done: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut received: BTreeMap<String, u64> = BTreeMap::new();
    for e in &out.link_events {
        match e {
            LinkEvent::Arbiter { uid, primary, .. } => {
                latest_primary.insert(uid.clone(), primary.clone());
                has_any_arbiter.insert(uid.clone());
            }
            LinkEvent::Placement { at_ms, uid, pid, binding, kept, live, transport_dead, .. } => {
                let Some(node) = node_of_uid(uid) else { continue };
                if !live || *transport_dead {
                    verdicts.push(Verdict::new(
                        Identity::PlacementNotLive(node),
                        false,
                        format!("placement on dead link pid={pid} at {at_ms} live={live} transport_dead={transport_dead}"),
                    ));
                }
                let arbiter_here = latest_primary.get(uid).is_some_and(|p| p.is_some());
                if *kept == Some(false) {
                    verdicts.push(Verdict::new(
                        Identity::PlacementNotKept(node),
                        false,
                        format!("placement on non-kept link pid={pid} at {at_ms}"),
                    ));
                } else if kept.is_none() && arbiter_here {
                    verdicts.push(Verdict::new(
                        Identity::PlacementNotKept(node),
                        false,
                        format!("placement on link without a kept arbiter link pid={pid} at {at_ms}"),
                    ));
                }
                if let (Some(expected), Some(got)) = (latest_primary.get(uid).and_then(|p| p.as_ref()), binding.as_ref()) {
                    if expected != got {
                        verdicts.push(Verdict::new(
                            Identity::PlacementNotKept(node),
                            false,
                            format!("placement binding at {at_ms} differs from arbiter primary"),
                        ));
                    }
                }
            }
            LinkEvent::Route { at_ms, uid, pid, binding, kept, live, transport_dead, .. } => {
                let Some(node) = node_of_uid(uid) else { continue };
                if *kept == Some(false) {
                    verdicts.push(Verdict::new(
                        Identity::RouteNotKept(node),
                        false,
                        format!("L3 route on non-kept link pid={pid} at {at_ms}"),
                    ));
                } else if kept.is_none() && has_any_arbiter.contains(uid) && latest_primary.get(uid).is_some_and(|p| p.is_some()) {
                    verdicts.push(Verdict::new(
                        Identity::RouteNotKept(node),
                        false,
                        format!("L3 route on link without a kept arbiter link pid={pid} at {at_ms}"),
                    ));
                }
                if !live || *transport_dead {
                    verdicts.push(Verdict::new(
                        Identity::PlacementNotLive(node),
                        false,
                        format!("L3 route on dead link pid={pid} at {at_ms}"),
                    ));
                }
                if let (Some(expected), Some(got)) = (latest_primary.get(uid).and_then(|p| p.as_ref()), binding.as_ref()) {
                    if expected != got {
                        verdicts.push(Verdict::new(
                            Identity::RouteNotKept(node),
                            false,
                            format!("L3 route binding at {at_ms} differs from arbiter primary"),
                        ));
                    }
                }
            }
            LinkEvent::CloseSent { at_ms, uid, pid, nonce, reason, candidate, transport_dead, age_ms } => {
                if !candidate && !transport_dead {
                    pending_closes.push((uid.clone(), pid.clone(), *at_ms, nonce.clone(), *age_ms));
                    let _ = reason;
                }
            }
            LinkEvent::CloseReceived { at_ms, nonce, .. } => {
                if let Some(n) = nonce {
                    received.insert(n.clone(), *at_ms);
                }
            }
            LinkEvent::CloseDone { at_ms, nonce, outcome } => {
                close_done.insert(nonce.clone(), (*at_ms, outcome.clone()));
            }
            LinkEvent::UpAfterClosed { at_ms, uid, pid, transport_id } => {
                if let Some(node) = node_of_uid(uid) {
                    verdicts.push(Verdict::new(
                        Identity::UpAfterClosed(node),
                        false,
                        format!("{uid} read Up after transport closed pid={pid} transport={transport_id} at {at_ms}"),
                    ));
                }
            }
        }
    }
    for (uid, pid, at, nonce, age_ms) in pending_closes {
        let Some(node) = node_of_uid(&uid) else { continue };
        let peer = 1 - node;
        if !plan.availability.peer_can_receive(peer, at) {
            continue;
        }
        // A link to a peer process that has since restarted belongs to the
        // dead process; there is no live peer link to carry its close notice.
        if plan
            .availability
            .restarts
            .iter()
            .any(|r| r.node == peer && at.saturating_sub(age_ms) <= r.start)
        {
            continue;
        }
        let done = close_done.get(&nonce);
        if done.is_some_and(|(_, outcome)| outcome.starts_with("send failed")) {
            continue;
        }
        let ok = received
            .get(&nonce)
            .is_some_and(|recv_at| done.is_none_or(|(done_at, _)| recv_at <= done_at));
        if !ok {
            verdicts.push(Verdict::new(
                Identity::CloseNotNotified(node),
                false,
                format!("close of pid={pid} at {at} was not acknowledged before close (done={done:?})"),
            ));
        }
    }
    proof_verdicts(out, verdicts);
}

fn arbiter_agreement(events: &[LinkEvent], at: u64) -> (bool, String) {
    let a = latest_arbiter_primary(events, UIDS[0], at);
    let b = latest_arbiter_primary(events, UIDS[1], at);
    let agree = match (&a, &b) {
        (Some(None), Some(None)) => true,
        (Some(Some(x)), Some(Some(y))) => x == y,
        _ => false,
    };
    let detail = format!(
        "at {at} arbiter primaries a={:?} b={:?}",
        a.as_ref().map(|p| p.as_ref().map(hex_prefix)),
        b.as_ref().map(|p| p.as_ref().map(hex_prefix))
    );
    (agree, detail)
}

fn check_models(plan: &Plan, out: &SimOutcome, verdicts: &mut Vec<Verdict>) {
    for cp in &plan.checkpoints {
        if cp.not_up {
            for viewer in 0..2 {
                let peer = 1 - viewer;
                let me = NAMES[viewer];
                let them = NAMES[peer];
                match find_list_warm(out, me, cp.at) {
                    Some(r) => {
                        let up = listed_peer_up(r, them);
                        verdicts.push(Verdict::new(
                            Identity::NotUp(viewer, peer),
                            !up,
                            format!("{me} list-warm at {}: {}", cp.at, r.response["links"]),
                        ));
                    }
                    None => verdicts.push(Verdict::new(
                        Identity::NotUp(viewer, peer),
                        false,
                        format!("{me}: no list-warm observation at {}", cp.at),
                    )),
                }
            }
            continue;
        }
        if !cp.reach {
            let up_a = find_list_warm(out, NAMES[0], cp.at).is_some_and(|r| listed_peer_up(r, NAMES[1]));
            let up_b = find_list_warm(out, NAMES[1], cp.at).is_some_and(|r| listed_peer_up(r, NAMES[0]));
            if up_a && up_b {
                let (agree, detail) = arbiter_agreement(&out.link_events, cp.at);
                verdicts.push(Verdict::new(Identity::KeptAgree, agree, detail));
            }
            continue;
        }
        for viewer in 0..2 {
            let peer = 1 - viewer;
            let me = NAMES[viewer];
            let them = NAMES[peer];
            match find_list_warm(out, me, cp.at) {
                Some(r) => {
                    let up = listed_peer_up(r, them);
                    verdicts.push(Verdict::new(
                        Identity::Up(viewer, peer),
                        up,
                        format!("{me} list-warm at {}: {}", cp.at, r.response["links"]),
                    ));
                }
                None => verdicts.push(Verdict::new(
                    Identity::Up(viewer, peer),
                    false,
                    format!("{me}: no list-warm observation at {}", cp.at),
                )),
            }
            match find_l3(out, me, cp.at) {
                Some(r) => {
                    let reached = r.peers.iter().any(|p| p == them);
                    verdicts.push(Verdict::new(
                        Identity::L3(viewer, peer),
                        reached,
                        format!("{me} l3 at {}: {:?}", cp.at, r.peers),
                    ));
                }
                None => verdicts.push(Verdict::new(
                    Identity::L3(viewer, peer),
                    false,
                    format!("{me}: no l3 observation at {}", cp.at),
                )),
            }
        }
        let (agree, detail) = arbiter_agreement(&out.link_events, cp.at);
        verdicts.push(Verdict::new(Identity::KeptAgree, agree, detail));
        if let Some((_, from, to)) = plan.auto_execs.iter().find(|(at, _, _)| *at == cp.at) {
            let ok = find_exec(out, NAMES[*from], cp.at).unwrap_or(false);
            verdicts.push(Verdict::new(
                Identity::Exec(*from, *to),
                ok,
                format!("auto exec {}>{} at {} ok={ok}", NAMES[*from], NAMES[*to], cp.at),
            ));
        }
    }
    for work in &plan.planned_works {
        let me = NAMES[work.from];
        let them = NAMES[work.to];
        match work.kind {
            WorkKind::Exec => {
                let ok = find_exec(out, me, work.at).unwrap_or(false);
                let pass = ok || !work.expect_success;
                verdicts.push(Verdict::new(
                    Identity::Exec(work.from, work.to),
                    pass,
                    format!("exec {me}>{them} at {} ok={ok} expected={}", work.at, work.expect_success),
                ));
            }
            WorkKind::Send => {
                if work.expect_success {
                    let acked = out.net_events.iter().any(|e| {
                        e.event == format!("send:acked:{me}:{them}")
                            && e.at_ms >= work.at
                            && e.at_ms < work.at.saturating_add(SEND_TAIL_MS)
                    });
                    verdicts.push(Verdict::new(
                        Identity::SendAck(work.from, work.to),
                        acked,
                        format!("send {me}>{them} at {} acked={acked}", work.at),
                    ));
                }
            }
        }
    }
}

fn hex_prefix(b: &Vec<u8>) -> String {
    hex::encode(&b[..b.len().min(12)])
}

fn canonical_trace_hash(out: &SimOutcome) -> u64 {
    let mut events: Vec<(u64, &str, &str)> = out
        .events
        .iter()
        .map(|e| (e.at_ms, e.node.as_str(), e.message.as_str()))
        .collect();
    events.sort_unstable();
    let mut net: Vec<(u64, &str)> = out
        .net_events
        .iter()
        .map(|e| (e.at_ms, e.event.as_str()))
        .collect();
    net.sort_unstable();
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    };
    for (at, node, message) in events {
        feed(&at.to_le_bytes());
        feed(node.as_bytes());
        feed(message.as_bytes());
    }
    for (at, event) in net {
        feed(&at.to_le_bytes());
        feed(event.as_bytes());
    }
    hash
}

fn evaluate_out(plan: &Plan, out: &SimOutcome) -> Outcome {
    let mut verdicts = Vec::new();
    check_trace(plan, out, &mut verdicts);
    check_models(plan, out, &mut verdicts);
    let hash = canonical_trace_hash(out);
    let coverage = coverage_of(out);
    if verdicts.iter().all(|v| v.ok) {
        Outcome::Pass { trace_hash: hash, verdicts, coverage }
    } else {
        Outcome::Fail { trace_hash: hash, verdicts, coverage }
    }
}

fn evaluate(seq: &Sequence) -> Outcome {
    let plan = match build_plan(seq) {
        Ok(p) => p,
        Err(e) => return Outcome::Error(e),
    };
    let out = SimWorld::run(plan.cfg.clone());
    evaluate_out(&plan, &out)
}

fn replay(seq: &Sequence, label: &str) -> Outcome {
    let first = evaluate(seq);
    let second = evaluate(seq);
    assert_eq!(first, second, "{label}: full verdicts and trace hash must replay");
    first
}

fn shrink_identity(seq: &Sequence, identity: Identity, mut eval: impl FnMut(&Sequence) -> Outcome) -> Sequence {
    let mut best = seq.clone();
    loop {
        let mut changed = false;
        for i in 0..best.steps.len() {
            let mut cand = best.clone();
            cand.steps.remove(i);
            if let Outcome::Fail { verdicts, .. } = eval(&cand) {
                if verdicts.iter().any(|v| !v.ok && v.id == identity) {
                    best = cand;
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            return best;
        }
    }
}

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        lo + self.next() % (hi - lo + 1)
    }
}

fn generate(root: u64, case: usize) -> Sequence {
    let mut rng = SplitMix(root ^ (case as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let sim_seed = rng.next();
    let mut steps = Vec::new();
    let mut flap = false;
    let first = rng.range(3_000, 5_000);

    match case % 11 {
        0 => {}
        1 => {
            let until = first + rng.range(10_000, 13_000);
            steps.push(Step::Partition { at: first, until, proto: ProtoKind::Udp });
            let exec_at = until + rng.range(4_500, 6_500);
            steps.push(Step::Work { at: exec_at, kind: WorkKind::Exec, from: 0, to: 1 });
            let send_at = exec_at + rng.range(2_000, 3_000);
            steps.push(Step::Work { at: send_at, kind: WorkKind::Send, from: 1, to: 0 });
        }
        2 => {
            let until = first + rng.range(7_000, 11_000);
            steps.push(Step::Partition { at: first, until, proto: ProtoKind::All });
            steps.push(Step::Work { at: until + rng.range(2_000, 4_000), kind: WorkKind::Send, from: 0, to: 1 });
            steps.push(Step::Work { at: until + rng.range(16_000, 18_000), kind: WorkKind::Exec, from: 1, to: 0 });
        }
        3 => {
            let until = first + rng.range(3_000, 5_000);
            steps.push(Step::Restart { node: 1, at: first, until, half_open: true, lose_peer_left: false });
            steps.push(Step::Work { at: until + rng.range(2_000, 4_000), kind: WorkKind::Exec, from: 0, to: 1 });
        }
        4 => {
            let until = first + rng.range(1_000, 2_500);
            steps.push(Step::Restart { node: 1, at: first, until, half_open: true, lose_peer_left: true });
            steps.push(Step::Work { at: until + rng.range(4_000, 6_000), kind: WorkKind::Send, from: 0, to: 1 });
            steps.push(Step::Work { at: until + rng.range(16_000, 18_000), kind: WorkKind::Exec, from: 1, to: 0 });
        }
        5 => {
            let heal = first + rng.range(9_000, 12_000);
            let r_at = first + rng.range(6_000, 8_000);
            let r_until = r_at + rng.range(1_000, 2_500);
            steps.push(Step::Partition { at: first, until: heal, proto: ProtoKind::Udp });
            steps.push(Step::Restart {
                node: rng.range(0, 1) as usize,
                at: r_at,
                until: r_until,
                half_open: true,
                lose_peer_left: true,
            });
            let later = heal.max(r_until);
            steps.push(Step::Work { at: later + rng.range(4_000, 6_000), kind: WorkKind::Exec, from: 0, to: 1 });
        }
        6 => {
            steps.push(Step::NetworkChange { node: 0, at: first });
            steps.push(Step::NetworkChange { node: 1, at: first + rng.range(1_000, 2_000) });
            steps.push(Step::Work { at: first + rng.range(16_000, 18_000), kind: WorkKind::Exec, from: 0, to: 1 });
        }
        7 => {
            flap = true;
            let p1_end = first + rng.range(10_000, 11_500);
            steps.push(Step::Partition { at: first, until: p1_end, proto: ProtoKind::Udp });
            let p2_start = p1_end + rng.range(6_000, 8_000);
            let p2_end = p2_start + rng.range(10_000, 11_500);
            steps.push(Step::Partition { at: p2_start, until: p2_end, proto: ProtoKind::Udp });
            steps.push(Step::Work { at: p2_start + rng.range(6_500, 8_000), kind: WorkKind::Exec, from: 0, to: 1 });
            steps.push(Step::Work { at: p2_end + rng.range(6_000, 8_000), kind: WorkKind::Send, from: 1, to: 0 });
        }
        8 => {
            let proto = if rng.range(0, 1) == 0 { ProtoKind::Udp } else { ProtoKind::All };
            let until = first + rng.range(8_000, 12_000);
            steps.push(Step::Partition { at: first, until, proto });
            if rng.range(0, 1) == 1 {
                let r_at = until + rng.range(0, 2_000);
                steps.push(Step::Restart {
                    node: 1,
                    at: r_at,
                    until: r_at + rng.range(2_000, 4_000),
                    half_open: true,
                    lose_peer_left: true,
                });
            } else {
                steps.push(Step::NetworkChange { node: 0, at: until + rng.range(0, 1_000) });
            }
            steps.push(Step::Work { at: until + rng.range(4_000, 7_000), kind: WorkKind::Send, from: 0, to: 1 });
        }
        9 => {
            let until = first + rng.range(9_000, 12_000);
            steps.push(Step::Partition { at: first, until, proto: ProtoKind::Udp });
            steps.push(Step::Work { at: until + rng.range(3_000, 4_500), kind: WorkKind::Exec, from: 1, to: 0 });
            steps.push(Step::Work { at: until + rng.range(5_000, 6_500), kind: WorkKind::Send, from: 0, to: 1 });
            if rng.range(0, 1) == 1 {
                steps.push(Step::NetworkChange { node: 0, at: until + rng.range(500, 1_500) });
            }
        }
        _ => {
            let mut cursor = first;
            let mut used_restart = false;
            let n = rng.range(1, 3) as usize;
            let mut used_send = false;
            for _ in 0..n {
                let pick = rng.range(0, 4) as usize;
                match pick {
                    0 => {
                        let proto = if rng.range(0, 1) == 0 { ProtoKind::Udp } else { ProtoKind::All };
                        let until = cursor + rng.range(8_000, 12_000);
                        steps.push(Step::Partition { at: cursor, until, proto });
                        cursor = until + rng.range(1_000, 3_000);
                    }
                    1 if !used_restart => {
                        used_restart = true;
                        let until = cursor + rng.range(1_000, 2_500);
                        steps.push(Step::Restart {
                            node: rng.range(0, 1) as usize,
                            at: cursor,
                            until,
                            half_open: true,
                            lose_peer_left: true,
                        });
                        cursor = until + rng.range(1_000, 3_000);
                    }
                    2 => {
                        steps.push(Step::NetworkChange { node: rng.range(0, 1) as usize, at: cursor });
                        cursor += rng.range(1_000, 3_000);
                    }
                    3 | 4 => {
                        let kind = if !used_send && rng.range(0, 1) == 0 { WorkKind::Send } else { WorkKind::Exec };
                        if kind == WorkKind::Send {
                            used_send = true;
                        }
                        let from = rng.range(0, 1) as usize;
                        steps.push(Step::Work { at: cursor, kind, from, to: 1 - from });
                        cursor += rng.range(1_500, 3_000);
                    }
                    _ => {
                        steps.push(Step::NetworkChange { node: 0, at: cursor });
                        cursor += rng.range(2_000, 4_000);
                    }
                }
            }
        }
    }
    steps.sort_by_key(|s| (s.start(), s.end()));
    Sequence { sim_seed, flap, steps }
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn clean_inboxes(seq: &Sequence) {
    for name in NAMES {
        let dir = format!("/tmp/sim-send-inbox-linkfuzz-{}-{name}", seq.sim_seed);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn link_lifecycle_fuzz() {
    let root = env_u64(SEED_ENV, 1);
    let budget_ms = env_u64(BUDGET_ENV, 90_000);
    let cases: Vec<usize> = match std::env::var(CASE_ENV).ok().and_then(|v| v.parse().ok()) {
        Some(c) => vec![c],
        None => (0..env_u64(CASES_ENV, 32).max(1) as usize).collect(),
    };
    let started = Instant::now();
    let (mut passed, mut failed, mut errors, mut checked) = (0usize, 0usize, 0usize, 0usize);
    let mut failures = Vec::new();
    let mut total_coverage = Coverage::default();
    for (pos, &idx) in cases.iter().enumerate() {
        if pos > 0 && started.elapsed() >= Duration::from_millis(budget_ms) {
            break;
        }
        let seq = generate(root, idx);
        let first = replay(&seq, &format!("case {idx} root seed {root}"));
        match first {
            Outcome::Pass { trace_hash, verdicts, coverage } => {
                passed += 1;
                checked += verdicts.len();
                total_coverage.add(&coverage);
                println!(
                    "LINKFUZZ_PASS root_seed={root} case={idx} sim_seed={} flap={} steps={} verdicts={} trace_hash={trace_hash:016x} replay=full",
                    seq.sim_seed, seq.flap, seq.label(), verdicts.len()
                );
            }
            Outcome::Fail { trace_hash, verdicts, coverage } => {
                failed += 1;
                total_coverage.add(&coverage);
                let mut ids = Vec::new();
                for v in verdicts.iter().filter(|v| !v.ok) {
                    if !ids.contains(&v.id) {
                        ids.push(v.id);
                    }
                }
                for id in ids.into_iter().take(3) {
                    let minimal = shrink_identity(&seq, id, evaluate);
                    let min_out = replay(&minimal, &format!("minimal case {idx} root seed {root}"));
                    let Outcome::Fail { trace_hash: minimal_hash, verdicts: mv, .. } = min_out else {
                        panic!("minimal did not fail for case {idx}: {min_out:?}");
                    };
                    assert!(mv.iter().any(|v| !v.ok && v.id == id), "minimal lost {id:?} for case {idx}");
                    for i in 0..minimal.steps.len() {
                        let mut cand = minimal.clone();
                        cand.steps.remove(i);
                        if let Outcome::Fail { verdicts: cv, .. } = evaluate(&cand) {
                            assert!(
                                !cv.iter().any(|v| !v.ok && v.id == id),
                                "minimal is not deletion-1 minimal for {id:?}: removing step {i} still fails"
                            );
                        }
                    }
                    let line = format!(
                        "LINKFUZZ_FAILURE root_seed={root} case={idx} sim_seed={} flap={} invariant={} steps={} minimal={} original_trace_hash={trace_hash:016x} minimal_trace_hash={minimal_hash:016x} replay=full verdicts={:?}",
                        minimal.sim_seed,
                        seq.flap,
                        id.label(),
                        seq.label(),
                        minimal.label(),
                        mv.iter().filter(|v| !v.ok && v.id == id).collect::<Vec<_>>()
                    );
                    eprintln!("{line}");
                    failures.push(line);
                }
            }
            Outcome::Error(e) => {
                errors += 1;
                eprintln!("LINKFUZZ_ERROR root_seed={root} case={idx} sim_seed={} reason={e}", seq.sim_seed);
            }
        }
        clean_inboxes(&seq);
    }
    let elapsed_ms = started.elapsed().as_millis();
    println!("link fuzz: {} seeds checked", passed + failed);
    println!(
        "LINKFUZZ_SUMMARY root_seed={root} cases={} passed={passed} failures={failed} errors={errors} checked_verdicts={checked} elapsed_ms={elapsed_ms} budget_ms={budget_ms} replay=full replay_cmd=\"LINKFUZZ_SEED={root} LINKFUZZ_CASE=<case> CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=6 CARGO_TARGET_DIR=/var/tmp/oc-linkfuzz/target-linkfuzz nice -n 19 cargo test --profile fast-dev --locked -p filament-peerloop --features sim --test dst_link_fuzz -- --nocapture --test-threads=1\"",
        cases.len()
    );
    println!("LINKFUZZ_COVERAGE {total_coverage:?}");
    assert_eq!(errors, 0, "schedule or harness error");
    assert!(passed + failed > 0, "no sequence ran; fuzzer is vacuous");
    assert!(
        total_coverage.direct_pair > 0
            && total_coverage.webrtc_open > 0
            && total_coverage.proof_admitted > 0
            && total_coverage.placements > 0
            && total_coverage.exec_ok > 0,
        "fuzzer did not exercise the link paths: {total_coverage:?}"
    );
    assert!(failed == 0, "{failed} link lifecycle failure(s):\n{}", failures.join("\n"));
}

fn exhaustive_alphabet() -> Vec<Step> {
    vec![
        Step::Partition { at: 3_000, until: 13_000, proto: ProtoKind::Udp },
        Step::Partition { at: 3_000, until: 11_000, proto: ProtoKind::All },
        Step::Restart { node: 1, at: 4_000, until: 7_000, half_open: true, lose_peer_left: false },
        Step::Restart { node: 1, at: 4_000, until: 7_000, half_open: true, lose_peer_left: true },
        Step::NetworkChange { node: 0, at: 4_000 },
        Step::Work { at: 18_000, kind: WorkKind::Exec, from: 0, to: 1 },
        Step::Work { at: 19_000, kind: WorkKind::Send, from: 1, to: 0 },
    ]
}

fn exhaustive_sequences(depth: usize, base_seed: u64) -> Vec<Sequence> {
    let alphabet = exhaustive_alphabet();
    let mut out = Vec::new();
    let mut stack = vec![Vec::new()];
    while let Some(steps) = stack.pop() {
        let mut steps = steps;
        steps.sort_by_key(|s: &Step| (s.start(), s.end()));
        let seq = Sequence { sim_seed: base_seed.wrapping_add(out.len() as u64), flap: false, steps: steps.clone() };
        if build_plan(&seq).is_ok() {
            out.push(seq);
        }
        if steps.len() < depth {
            for step in &alphabet {
                let mut next = steps.clone();
                next.push(step.clone());
                stack.push(next);
            }
        }
    }
    out.sort_by(|a, b| a.label().cmp(&b.label()));
    out.dedup_by(|a, b| a.steps == b.steps);
    for (i, seq) in out.iter_mut().enumerate() {
        seq.sim_seed = base_seed.wrapping_add(i as u64);
    }
    out
}

#[test]
fn link_lifecycle_exhaustive_small_depth() {
    if env_u64("LINKFUZZ_EXHAUSTIVE", 1) == 0 {
        return;
    }
    let depth = env_u64("LINKFUZZ_EXHAUSTIVE_DEPTH", 1) as usize;
    let seqs = exhaustive_sequences(depth, 0x5eed_0000);
    let mut failed = 0usize;
    for (i, seq) in seqs.iter().enumerate() {
        clean_inboxes(seq);
        let first = replay(seq, &format!("exhaustive #{i}"));
        if let Outcome::Fail { verdicts, trace_hash, .. } = first {
            failed += 1;
            let id = verdicts.iter().find(|v| !v.ok).expect("failure has a verdict").id;
            let minimal = shrink_identity(seq, id, evaluate);
            let line = format!(
                "LINKFUZZ_EXHAUSTIVE_FAILURE seq={i} flap={} invariant={} steps={} minimal={} hash={trace_hash:016x} verdicts={:?}",
                seq.flap,
                id.label(),
                seq.label(),
                minimal.label(),
                verdicts.iter().filter(|v| !v.ok && v.id == id).collect::<Vec<_>>()
            );
            eprintln!("{line}");
        }
        clean_inboxes(seq);
    }
    println!("link fuzz exhaustive: {} sequences checked", seqs.len());
    println!("LINKFUZZ_EXHAUSTIVE_SUMMARY depth={depth} cases={} failed={failed}", seqs.len());
    assert!(!seqs.is_empty(), "exhaustive mode ran nothing");
    assert_eq!(failed, 0, "exhaustive small-depth failures: {failed}");
}

#[test]
fn shrink_is_deletion_one_minimal_and_retains_identity() {
    let a = Step::Partition { at: 5_000, until: 8_000, proto: ProtoKind::Udp };
    let b = Step::Partition { at: 20_000, until: 30_000, proto: ProtoKind::All };
    let c = Step::Restart { node: 0, at: 31_000, until: 33_000, half_open: true, lose_peer_left: false };
    let d = Step::Restart { node: 1, at: 60_000, until: 62_000, half_open: true, lose_peer_left: false };
    let wanted = Identity::L3(0, 1);
    let other = Identity::Exec(0, 1);
    let verdict = |id, ok| Verdict::new(id, ok, "stub");
    let seq = Sequence { sim_seed: 9, flap: false, steps: vec![a.clone(), b.clone(), c.clone(), d.clone()] };
    let eval = |s: &Sequence| -> Outcome {
        let has = |step: &Step| s.steps.iter().any(|x| x == step);
        if !s.steps.iter().any(|x| matches!(x, Step::Partition { .. })) {
            return Outcome::Error("no disruption".into());
        }
        if has(&a) && has(&b) && has(&c) {
            Outcome::Fail { trace_hash: 1, verdicts: vec![verdict(wanted, false)], coverage: Coverage::default() }
        } else if has(&a) && has(&b) {
            Outcome::Fail { trace_hash: 1, verdicts: vec![verdict(other, false)], coverage: Coverage::default() }
        } else {
            Outcome::Pass { trace_hash: 0, verdicts: vec![verdict(Identity::Up(0, 1), true)], coverage: Coverage::default() }
        }
    };
    let minimal = shrink_identity(&seq, wanted, eval);
    assert_eq!(minimal.steps, vec![a.clone(), b.clone(), c.clone()]);
    for i in 0..minimal.steps.len() {
        let mut cand = minimal.clone();
        cand.steps.remove(i);
        let still = matches!(eval(&cand), Outcome::Fail { verdicts, .. } if verdicts.iter().any(|v| !v.ok && v.id == wanted));
        assert!(!still, "removing step {i} still fails {wanted:?}");
    }
    let lone = Sequence { sim_seed: 9, flap: false, steps: vec![c] };
    assert_eq!(shrink_identity(&lone, wanted, |_| Outcome::Error("setup".into())).steps.len(), 1);
    assert_eq!(exhaustive_sequences(1, 0x5eed_0000).len(), exhaustive_alphabet().len() + 1);
}
