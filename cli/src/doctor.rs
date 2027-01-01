// `tunlion doctor`: an on-demand local probe that shows WHERE SSH/L2 connect
// establishment is slow or stalls. Two modes:
//
//   * `tunlion doctor <device>`  -> run the establish-then-drop probe
//     (l2::establish_probe) and print the per-phase ladder + a one-line verdict.
//     `--repeat N` / `--watch` run it many times and print a distribution (the
//     key tool for the intermittent "fails on the first try" case). `--json`
//     emits the timings + verdict for scripting.
//
//   * `tunlion doctor`           -> environment preflight + history: signaling
//     reachability (timed GET /api/config), one STUN binding (srflx + class),
//     local interfaces (flagging a tailscale/vpn confounder), and a digest of
//     the local diag.jsonl (diag::summarize). `--json` emits the whole report.
//
// It reuses the SAME diag phases/budgets a real connect records (over_budget,
// budget_ms), so a probe ladder matches what a live `tunlion ssh` would hit.
// It is purely additive: it changes no wire framing or control messages.

use crate::diag::{self, Phase};
use crate::exit_codes::{self, ExitKind};
use crate::ui::{self, Tone};
use anyhow::Result;
use serde_json::{json, Value};

/// How many history spans the no-arg report digests by default.
const HISTORY_LIMIT: usize = 20;

/// `--watch` with no explicit `--repeat` runs this many probes (a sensible
/// bounded default; the intermittent case usually shows within a handful).
const WATCH_DEFAULT_REPEAT: u32 = 5;

/// Entry point from main's dispatch. `device` None => preflight+history; Some =>
/// probe. `watch`/`repeat`/`json` shape the probe mode.
pub async fn doctor_cmd(
    server: &str,
    device: Option<crate::device_names::DeviceAddr>,
    watch: bool,
    repeat: Option<u32>,
    json_out: bool,
    relay: bool,
    timeout: Option<u64>,
) -> Result<()> {
    match device {
        Some(dev) => probe_mode(server, &dev, watch, repeat, json_out, relay, timeout).await,
        None => preflight_mode(server, json_out).await,
    }
}

// ============================================================== probe (device) =

async fn probe_mode(
    server: &str,
    device: &crate::device_names::DeviceAddr,
    watch: bool,
    repeat: Option<u32>,
    json_out: bool,
    relay: bool,
    timeout: Option<u64>,
) -> Result<()> {
    // Resolve the run count: --repeat wins; else --watch => WATCH_DEFAULT_REPEAT;
    // else a single probe.
    let runs = repeat.filter(|n| *n > 0).unwrap_or(if watch { WATCH_DEFAULT_REPEAT } else { 1 });
    let shown = device.shown();

    // How this device is reached is ONE decision, the one `reach` makes
    // (`ping::how_reached`): the daemon's link when it holds one that answers,
    // a fresh dial only where a cold path exists (a pairing). A member has
    // none: a cold probe of it could only fail, while reach and shell rode
    // the daemon's link to it at the same moment.
    match crate::ping::how_reached(device, relay).await {
        crate::ping::Reached::Daemon(v) => return daemon_link_mode(device, &shown, v, runs, json_out).await,
        crate::ping::Reached::MemberNoLink => {
            let (kind, why) = crate::l2::key_member_error_now(&device).await;
            let why = crate::ping::shown_text(&why);
            if json_out {
                ui::json_out(&json!({
                    "ok": false,
                    "kind": "tunlion-doctor-probe",
                    "device": shown,
                    "established": false,
                    "via": "none",
                    "error": verb_error(kind, Some(&why)),
                    "verdict": { "healthy": false, "culprit": Value::Null, "text": why },
                }));
            } else {
                crate::outln!();
                crate::outln!("{}", ui::paint(Tone::Bold, &format!("tunlion doctor: '{shown}'")));
                crate::outln!();
                crate::outln!("  {} {}", ui::paint(Tone::Bold, "verdict:"), ui::paint(Tone::Err, &format!("unreachable: {why}")));
                crate::outln!();
            }
            return Err(exit_codes::reported(kind));
        }
        crate::ping::Reached::Cold => {}
    }

    if runs == 1 {
        // Say what is happening before the wait: a probe to an offline or reset
        // device sat silent for its whole 30 s bound, then printed FAILED.
        if !json_out {
            ui::say(&probe_progress_line(&shown, crate::l2::doctor_probe_secs(timeout)));
        }
        let outcome = crate::l2::establish_probe_within(server, &device, relay, timeout).await?;
        if json_out {
            ui::json_out(&single_json(&shown, &outcome));
        } else {
            print_ladder(&shown, &outcome);
            // Ask the daemon about our own link only when the probe failed.
            let own = if outcome.established { None } else { crate::ping::own_link_state(&outcome).await };
            print_reset_hint(device, &outcome, own);
        }
        return probe_result(std::slice::from_ref(&outcome));
    }

    // Repeat: collect outcomes, then print (or emit) a distribution summary.
    let mut outcomes = Vec::with_capacity(runs as usize);
    for i in 0..runs {
        if !json_out {
            ui::say(&format!("tunlion doctor: probe {}/{} to '{shown}'...", i + 1, runs));
        }
        let outcome = crate::l2::establish_probe_within(server, &device, relay, timeout).await?;
        if !json_out {
            // A compact per-run line so the user sees progress, with its verdict.
            let v = verdict(&outcome);
            let tone = if outcome.established && v.healthy { Tone::Ok } else { Tone::Warn };
            ui::say(&format!(
                "  run {}: {}",
                i + 1,
                ui::paint(tone, &v.line)
            ));
        }
        outcomes.push(outcome);
    }

    if json_out {
        ui::json_out(&repeat_json(&shown, &outcomes));
    } else {
        print_distribution(&shown, &outcomes);
        if let Some(failed) = outcomes.iter().find(|o| !o.established) {
            print_reset_hint(device, failed, crate::ping::own_link_state(failed).await);
        }
    }
    probe_result(&outcomes)
}

/// `doctor <device>` when the daemon holds a link to it that answers: the
/// report is that link (the same `ping` answer `reach` prints, through the
/// same line), its route, and its verdict. No cold probe: the verbs ride this
/// link, so it is what there is to diagnose. With `--repeat`/`--watch`, one
/// sample of the link per run; a run that finds no link fails like reach.
async fn daemon_link_mode(device: &crate::device_names::DeviceAddr, shown: &str, first: Value, runs: u32, json_out: bool) -> Result<()> {
    let mut samples = vec![crate::ctl::DaemonReply::Answered(first)];
    for _ in 1..runs {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        samples.push(crate::ctl::try_ping(device.address_form()).await);
    }
    // A sample the daemon answered "no link" to, or did not answer, is lost.
    let lost = samples.iter().filter(|s| !matches!(s, crate::ctl::DaemonReply::Answered(_))).count();
    if json_out {
        let detail: Vec<Value> = samples.iter().map(|s| daemon_link_json(shown, s.answered())).collect();
        if detail.len() == 1 {
            ui::json_out(&detail[0]);
        } else {
            ui::json_out(&json!({
                "ok": lost == 0,
                "kind": "tunlion-doctor-repeat",
                "device": shown,
                "via": "daemon-link",
                "runs": detail.len(),
                "established": detail.len() - lost,
                "runs_detail": detail,
            }));
        }
    } else {
        crate::outln!();
        crate::outln!("{}", ui::paint(Tone::Bold, &format!("tunlion doctor: '{shown}' over this device's daemon link")));
        crate::outln!();
        for s in &samples {
            match s {
                crate::ctl::DaemonReply::Answered(v) => crate::outln!("{}", crate::ping::warm_line(v)),
                crate::ctl::DaemonReply::Refused(_) => {
                    crate::outln!("  {}", ui::paint(Tone::Err, &crate::ping::probe_line(&crate::ping::Probe::NoLink)))
                }
                crate::ctl::DaemonReply::NoAnswer(why) => crate::outln!("  {}", ui::paint(Tone::Err, &format!("no answer: {why}"))),
            }
        }
        crate::outln!();
        let line = daemon_link_verdict(shown, samples.last().and_then(|s| s.answered()), lost, samples.len());
        let tone = if lost == 0 { Tone::Ok } else { Tone::Err };
        crate::outln!("  {} {}", ui::paint(Tone::Bold, "verdict:"), ui::paint(tone, &line));
        crate::outln!();
    }
    if lost == 0 {
        Ok(())
    } else {
        Err(exit_codes::reported(ExitKind::Unreachable))
    }
}

/// The verdict line for a device reached over the daemon's link: what reach
/// says of the same link. Pure.
fn daemon_link_verdict(shown: &str, last: Option<&Value>, lost: usize, runs: usize) -> String {
    if lost > 0 {
        return format!("the daemon's link to {shown} was gone in {lost} of {runs} samples");
    }
    let Some(v) = last else {
        return format!("no link to {shown}");
    };
    let r = filament_peerloop::daemon_ctl::warm_reach(v);
    let route = filament_peerloop::route_kind::RouteKind::reach_words(&r.route);
    let rtt = r.rtt_ms.map(|ms| format!(", {ms} ms")).unwrap_or_default();
    let how = if r.relayed { "over the relay" } else { "directly" };
    format!(
        "healthy: {shown} answers {how} over the link this device's daemon holds ({route}{rtt}); every verb rides it"
    )
}

/// One daemon-link sample as JSON. Pure.
fn daemon_link_json(shown: &str, sample: Option<&Value>) -> Value {
    match sample {
        Some(v) => {
            let r = filament_peerloop::daemon_ctl::warm_reach(v);
            json!({
                "ok": true,
                "kind": "tunlion-doctor-probe",
                "device": shown,
                "established": true,
                "via": "daemon-link",
                "route": r.route,
                "relayed": r.relayed,
                "rtt_ms": r.rtt_ms,
                "addr": r.addr,
                "path": v["path"].clone(),
                "verdict": { "healthy": true, "culprit": Value::Null, "text": daemon_link_verdict(shown, Some(v), 0, 1) },
            })
        }
        None => json!({
            "ok": false,
            "kind": "tunlion-doctor-probe",
            "device": shown,
            "established": false,
            "via": "daemon-link",
            "error": verb_error(ExitKind::Unreachable, Some(&format!("no link to {shown}"))),
        }),
    }
}

/// Every state-file problem under `dir`, one line each: the corrupt-state
/// error (path, parse error, `.bak` recovery) for each checked file.
pub(crate) fn state_problems(dir: &std::path::Path) -> Vec<String> {
    crate::state_files::FILES
        .iter()
        .filter_map(|(name, shape)| {
            crate::state_files::check_file(&dir.join(name), *shape)
                .err()
                .map(|e| e.to_string())
        })
        .chain(crate::state_files::readable_by_this_build(dir, filament_peerloop::access_store::StateCheck::Verified).err().map(|e| e.to_string()))
        .collect()
}

/// The line doctor prints before a probe: who, and the longest it will wait.
/// Where the daemon's log is and whether it holds anything: the one file
/// `tunlion logs` follows, and the one a service (a launchd job's output path)
/// writes to. Pure over the path.
pub(crate) fn daemon_log_facts(path: &std::path::Path) -> Value {
    match std::fs::metadata(path) {
        Ok(m) => json!({ "path": path.display().to_string(), "exists": true, "bytes": m.len() }),
        Err(_) => json!({ "path": path.display().to_string(), "exists": false, "bytes": 0 }),
    }
}

fn probe_progress_line(shown: &str, secs: u64) -> String {
    format!(
        "tunlion doctor: probing '{shown}' (signaling, presence, establishing; gives up after {secs}s)..."
    )
}

/// A probe that never saw the device on the server gets the same reset hint
/// `send` gives: a device that was reset runs `up` under a NEW key the old
/// record can never find, so "presence FAILED" alone sent people to check a
/// machine that was running fine.
fn print_reset_hint(device: &crate::device_names::DeviceAddr, o: &crate::l2::ProbeOutcome, own: Option<crate::ping::OwnLink>) {
    let names: Vec<String> = crate::devices_store::paired_labels();
    if let Some(hint) = reset_hint_for(&device, o, &names, own) {
        ui::say(&format!("  {}", crate::ping::shown_text(&hint)));
    }
}

/// Pure half of `print_reset_hint`: the hint when the probe died before the
/// device appeared (signaling up, presence never satisfied), else None.
fn reset_hint_for(device: &crate::device_names::DeviceAddr, o: &crate::l2::ProbeOutcome, names: &[String], own: Option<crate::ping::OwnLink>) -> Option<String> {
    if o.established || o.failed_phase != Some(Phase::Presence) {
        return None;
    }
    // Our own link to the server was over budget: the peer may be fine, and
    // the reset advice (forget, re-pair) would delete a healthy pairing.
    if let Some(own) = own.or_else(|| crate::ping::slow_own_link(o)) {
        return Some(crate::ping::own_link_hint(&device.shown(), own));
    }
    let successor = crate::reset_hints::successor_of(device.address_form(), names.iter().map(String::as_str));
    Some(crate::reset_hints::offline_hint(device, successor.as_deref()))
}

/// The process result for a set of probes. `doctor <device>` used to exit 0
/// whatever it found, so `doctor laptop && deploy` deployed to an offline
/// laptop. Every probe must establish: one that did not is exit 6 (the peer),
/// or 7 when what failed was reaching the tunlion server. The report was
/// already printed, so the error carries only the code.
fn probe_result(outcomes: &[crate::l2::ProbeOutcome]) -> Result<()> {
    match probe_failure_kind(outcomes) {
        None => Ok(()),
        Some(kind) => Err(exit_codes::reported(kind)),
    }
}

/// Pure half of `probe_result`: `None` when every probe established.
fn probe_failure_kind(outcomes: &[crate::l2::ProbeOutcome]) -> Option<ExitKind> {
    let failed = outcomes.iter().find(|o| !o.established)?;
    Some(crate::ping::probe_outcome_kind(failed))
}

/// A computed verdict for one probe: the headline phase + a human line.
struct Verdict {
    healthy: bool,
    /// The phase named as slow/stalled, if any.
    culprit: Option<Phase>,
    line: String,
}

/// Decide the verdict for one outcome. PURE (no IO): testable. Healthy means it
/// established with no phase over budget; otherwise name the worst phase (the
/// first over-budget phase, or the failed phase).
fn verdict(o: &crate::l2::ProbeOutcome) -> Verdict {
    if !o.established {
        let where_ = o
            .failed_phase
            .map(|p| format!(" on the {} phase", p.label()))
            .unwrap_or_default();
        let why = o.error.clone().unwrap_or_else(|| "establishment failed".into());
        return Verdict {
            healthy: false,
            culprit: o.failed_phase,
            line: format!("establishment FAILED{where_}: {why}"),
        };
    }
    // Established: is any phase over budget? Pick the FIRST over-budget phase as
    // the headline culprit (it is the earliest place the connect ran slow).
    let over = o.timings.iter().find(|t| t.over_budget);
    match over {
        Some(t) => Verdict {
            healthy: false,
            culprit: Some(t.phase),
            line: format!(
                "established but the {} phase ran over budget ({} > budget {})",
                t.phase.label(),
                fmt_ms(t.dur_ms),
                fmt_ms(diag::budget_ms(t.phase)),
            ),
        },
        None => Verdict {
            healthy: true,
            culprit: None,
            line: format!("healthy (total {})", fmt_ms(o.total_ms)),
        },
    }
}

/// Render one probe's phase ladder + verdict to stdout (the house style: an
/// aligned, colored listing like `tunlion devices`).
fn print_ladder(shown: &str, o: &crate::l2::ProbeOutcome) {
    crate::outln!();
    crate::outln!("{}", ui::paint(Tone::Bold, &format!("tunlion doctor: probe to '{shown}'")));
    crate::outln!();
    // Column widths: phase label (longest is "establishing" = 12) + time.
    for t in &o.timings {
        let status = if t.over_budget {
            ui::paint(Tone::Err, &format!("STALL  (budget {})", fmt_ms(diag::budget_ms(t.phase))))
        } else {
            ui::paint(Tone::Ok, "ok")
        };
        crate::outln!("  {:<13} {:>6}  {}", t.phase.label(), fmt_ms(t.dur_ms), status);
    }
    // If it never established, show the phase it died in as a failed rung.
    if !o.established {
        if let Some(p) = o.failed_phase {
            // Only add a rung if it isn't already the last recorded phase.
            let already = o.timings.last().map(|t| t.phase == p).unwrap_or(false);
            if !already {
                crate::outln!("  {:<13} {:>6}  {}", p.label(), "-", ui::paint(Tone::Err, "FAILED"));
            }
        }
    }
    // The path the link actually took: same fine detail as `tunlion ping` so the
    // diagnosis names the interface + endpoints, not just the timings.
    if let Some(p) = &o.path {
        crate::outln!("  {:<13} {:>6}  {}", "path", "", fmt_path(p));
        if let Some(k) = &p.key_exchange {
            crate::outln!("  {:<13} {:>6}  {}", "key exchange", "", ui::paint(Tone::Dim, k));
        }
    }
    crate::outln!();
    let v = verdict(o);
    let tone = if v.healthy { Tone::Ok } else { Tone::Err };
    crate::outln!("  {} {}", ui::paint(Tone::Bold, "verdict:"), ui::paint(tone, &crate::ping::shown_text(&v.line)));
    crate::outln!();
}

/// Render a `PathInfo` to one elegant line: interface · class, the endpoints
/// (direct shows `→remote`; a webrtc pair shows `local ↔ remote` plus the
/// candidate types), or the relay caveat. A VPN/tailscale interface is tinted
/// mint so the tunnel is obvious. Doctor keeps the full class form.
fn fmt_path(p: &crate::net::PathInfo) -> String {
    if p.relay {
        return format!(
            "{}   {}",
            ui::paint(Tone::Warn, "relay · TURN"),
            ui::paint(Tone::Dim, "(encrypted, no direct 5-tuple)")
        );
    }
    let mut s = String::new();
    if let Some(iface) = &p.iface {
        let tone = if p.vpn { Tone::Brand } else { Tone::Dim };
        s.push_str(&ui::paint(tone, iface));
        if let Some(c) = &p.class {
            s.push_str(&format!(" {} {}", ui::paint(Tone::Dim, "·"), ui::paint(Tone::Dim, c)));
        }
    } else if let Some(c) = &p.class {
        s.push_str(&ui::paint(Tone::Dim, c));
    }
    let addrs = match (&p.local, &p.remote, p.cand.is_some()) {
        (Some(l), Some(r), true) => format!("{l} \u{2194} {r}"),
        (_, Some(r), _) => format!("\u{2192}{r}"),
        _ => String::new(),
    };
    if !addrs.is_empty() {
        s.push_str(&format!("  {}", ui::paint(Tone::Dim, &addrs)));
    }
    if let Some(c) = &p.cand {
        s.push_str(&format!("  {}", ui::paint(Tone::Dim, &format!("({c})"))));
    }
    s
}

/// Render the distribution across N probes: per-phase min/median/max, the stall
/// rate per phase, and the overall established rate.
fn print_distribution(shown: &str, outcomes: &[crate::l2::ProbeOutcome]) {
    let n = outcomes.len();
    crate::outln!();
    crate::outln!(
        "{}",
        ui::paint(Tone::Bold, &format!("tunlion doctor: {n} probes to '{shown}'"))
    );
    crate::outln!();

    let established = outcomes.iter().filter(|o| o.established).count();
    let est_tone = if established == n { Tone::Ok } else { Tone::Warn };
    crate::outln!(
        "  established: {}",
        ui::paint(est_tone, &format!("{established} of {n}"))
    );
    crate::outln!();

    // Per-phase distribution across all probes that recorded that phase.
    crate::outln!("  {:<13} {:>7} {:>7} {:>7}   {}", "phase", "min", "median", "max", "over budget");
    for phase in PHASES {
        let mut durs: Vec<u64> = outcomes
            .iter()
            .flat_map(|o| o.timings.iter())
            .filter(|t| t.phase == *phase)
            .map(|t| t.dur_ms)
            .collect();
        if durs.is_empty() {
            continue;
        }
        durs.sort_unstable();
        let over = outcomes
            .iter()
            .flat_map(|o| o.timings.iter())
            .filter(|t| t.phase == *phase && t.over_budget)
            .count();
        let seen = durs.len();
        let over_str = format!("{over} of {seen} over budget");
        let over_tone = if over == 0 { Tone::Ok } else { Tone::Warn };
        crate::outln!(
            "  {:<13} {:>7} {:>7} {:>7}   {}",
            phase.label(),
            fmt_ms(durs[0]),
            fmt_ms(median(&durs)),
            fmt_ms(durs[seen - 1]),
            ui::paint(over_tone, &over_str),
        );
    }
    crate::outln!();

    // The headline: how often did it stall ANYWHERE (over budget or failed)?
    let unhealthy = outcomes.iter().filter(|o| !verdict(o).healthy).count();
    let line = if unhealthy == 0 {
        ui::paint(Tone::Ok, &format!("all {n} probes healthy"))
    } else {
        ui::paint(
            Tone::Warn,
            &format!("{unhealthy} of {n} probes stalled or failed (the intermittent case)"),
        )
    };
    crate::outln!("  {} {line}", ui::paint(Tone::Bold, "verdict:"));
    crate::outln!();
}

/// The phases in ladder order (for the distribution table). Up is the steady
/// state, never a bring-up rung, so it is excluded.
const PHASES: &[Phase] = &[
    Phase::Signaling,
    Phase::Presence,
    Phase::Establishing,
    Phase::Ready,
    Phase::L2Open,
];

fn single_json(shown: &str, o: &crate::l2::ProbeOutcome) -> Value {
    let v = verdict(o);
    json!({
        // `ok` is the answer: the peer was reached. Exit code agrees (6 if not).
        "ok": o.established,
        "kind": "tunlion-doctor-probe",
        "device": shown,
        "established": o.established,
        "total_ms": o.total_ms,
        "phases": o.timings.iter().map(timing_json).collect::<Vec<_>>(),
        "failed_phase": o.failed_phase.map(|p| p.label()),
        // The shared failure object (null when the probe established).
        "error": (!o.established).then(|| {
            verb_error(crate::ping::probe_outcome_kind(o), o.error.as_deref())
        }),
        "path": o.path.as_ref().map(|p| p.to_json()),
        "verdict": {
            "healthy": v.healthy,
            "culprit": v.culprit.map(|p| p.label()),
            "text": v.line,
        },
    })
}

fn repeat_json(shown: &str, outcomes: &[crate::l2::ProbeOutcome]) -> Value {
    let n = outcomes.len();
    let established = outcomes.iter().filter(|o| o.established).count();
    let mut phases = Vec::new();
    for phase in PHASES {
        let mut durs: Vec<u64> = outcomes
            .iter()
            .flat_map(|o| o.timings.iter())
            .filter(|t| t.phase == *phase)
            .map(|t| t.dur_ms)
            .collect();
        if durs.is_empty() {
            continue;
        }
        durs.sort_unstable();
        let over = outcomes
            .iter()
            .flat_map(|o| o.timings.iter())
            .filter(|t| t.phase == *phase && t.over_budget)
            .count();
        phases.push(json!({
            "phase": phase.label(),
            "min_ms": durs[0],
            "median_ms": median(&durs),
            "max_ms": durs[durs.len() - 1],
            "seen": durs.len(),
            "over_budget": over,
        }));
    }
    let unhealthy = outcomes.iter().filter(|o| !verdict(o).healthy).count();
    let error = outcomes.iter().find(|o| !o.established).map(|o| {
        verb_error(crate::ping::probe_outcome_kind(o), o.error.as_deref())
    });
    json!({
        // Every run established, the same rule the exit code applies.
        "ok": established == n,
        "error": error,
        "kind": "tunlion-doctor-repeat",
        "device": shown,
        "runs": n,
        "established": established,
        "unhealthy": unhealthy,
        "phases": phases,
        "runs_detail": outcomes.iter().map(|o| single_json(shown, o)).collect::<Vec<_>>(),
    })
}

fn timing_json(t: &diag::PhaseTiming) -> Value {
    json!({
        "phase": t.phase.label(),
        "dur_ms": t.dur_ms,
        "over_budget": t.over_budget,
        "budget_ms": diag::budget_ms(t.phase),
    })
}

// ===================================================== preflight (no device) ==

async fn preflight_mode(server: &str, json_out: bool) -> Result<()> {
    let context = crate::transport_context::for_root(&crate::settings::config_dir())?;
    // #2 (parallelism): the signaling reachability probe and the STUN probe are
    // independent network round-trips; run them CONCURRENTLY so the preflight's
    // wall-clock is the slower of the two, not their sum (on a slow link that is
    // ~2.7s + ~0.9s sequential -> ~2.7s).
    // Both probes are network GETs, and `http_get_json` retries three times
    // with a 10 s connect timeout each; against a host that DROPS the packets
    // (firewall, captive portal, blocked port) the preflight therefore took
    // 31.5 s before it could report anything, which reads as a hang and is
    // longer than the bound callers put around it (the lan-discovery gate
    // allows 30 s and saw rc=124). A preflight is a status report, not a
    // transfer: give it one shared deadline and say plainly that it passed.
    const NET_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);
    let probes = async {
        tokio::join!(check_signaling(&context, server), check_stun(&context, server), check_key_exchange(&context, server))
    };
    let (sig, ice, kx) = match tokio::time::timeout(NET_DEADLINE, probes).await {
        Ok(all) => all,
        Err(_) => (
            Err(format!("no answer within {}s (the server may be blocked, not refusing)", NET_DEADLINE.as_secs())),
            IceResult::Failed(format!("no answer within {}s", NET_DEADLINE.as_secs())),
            Vec::new(),
        ),
    };
    let ifaces = list_interfaces();
    let stun_servers = filament_transport::net::stun_list(context.setting("stun", None).as_deref());
    let history = diag::summarize(HISTORY_LIMIT);
    // The RUNNING daemon, not just a fresh connection from here: a daemon stuck
    // re-dialing the server passed every check above while no peer could reach
    // it. See daemon_health.
    let daemon = crate::daemon_health::inspect().await;
    let lan = crate::lan_doctor::facts(&context);
    let state = state_problems(&crate::settings::config_dir());
    let names = crate::names_doctor::facts().await;
    let names_row = crate::names_doctor::row(std::env::consts::OS, &names);
    let log = daemon_log_facts(&crate::platform::Paths::config_path("daemon.log"));
    // The UDP port the running daemon's direct connections use (its
    // `cap-status`), and the one the setting asks for.
    // Data only: the port row is blank when the daemon gave no report.
    let held_port = crate::ctl::try_cap_status()
        .await
        .answered()
        .and_then(|r| filament_transport::direct::port::from_report(&r["direct_port"]));
    let wanted_port = filament_transport::direct::port::wanted(
        context.setting(filament_transport::direct::port::SETTING, None).as_deref(),
    );

    if json_out {
        let mut v = preflight_json(server, &sig, &ice, &ifaces, &history);
        v["daemon"] = daemon.to_json();
        // The running daemon's build, and whether it was left on a binary
        // that has since been replaced (status --json's `daemon`).
        v["daemon_version"] = json!(crate::daemon_version::current().map(|(i, _)| i));
        v["lan"] = lan;
        v["ice"]["stun"] = json!(stun_servers);
        v["ice"]["direct_port"] = json!({
            "port": held_port.map(|p| p.port),
            "wanted": wanted_port,
            "note": held_port.and_then(|p| filament_transport::direct::port::fallback_note(&p)),
        });
        v["daemon_log"] = log.clone();
        v["state_files"] = json!({ "ok": state.is_empty(), "problems": state });
        v["key_exchange"] = kx.iter().map(KxRow::to_json).collect::<Vec<_>>().into();
        v["names"] = match &names_row {
            Some((tone, word, detail, fix)) => json!({
                "ok": *tone == Tone::Ok,
                "state": word,
                "detail": detail,
                "fix": fix,
                "local_names": names.names.join(", <device>."),
            }),
            None => json!(null),
        };
        // `ok` agrees with the exit code (see `preflight_result`).
        v["ok"] = json!(sig.is_ok() && state.is_empty());
        ui::json_out(&v);
        return preflight_result(&sig, !state.is_empty());
    }

    crate::outln!();
    crate::outln!("{}", ui::paint(Tone::Bold, "tunlion doctor: environment preflight"));
    crate::outln!();

    // Signaling.
    match &sig {
        Ok(ms) => crate::outln!(
            "  {:<13} {}  {}",
            "signaling",
            ui::paint(Tone::Ok, "reachable"),
            ui::paint(Tone::Dim, &format!("{server} ({} round trip)", fmt_ms(*ms))),
        ),
        Err(e) if exit_codes::is_certificate_text(e) => {
            let line = filament_signal::tls::untrusted_line_for(e);
            let word = if line == filament_signal::tls::NO_TRUST_STORE_LINE {
                "NO TRUST STORE"
            } else {
                "CERTIFICATE NOT TRUSTED"
            };
            crate::outln!(
                "  {:<13} {}  {}",
                "signaling",
                ui::paint(Tone::Err, word),
                ui::paint(Tone::Dim, &format!("{server}: {e}")),
            );
            crate::outln!("  {:<13} {}", "", ui::paint(Tone::Warn, line));
        }
        Err(e) => crate::outln!(
            "  {:<13} {}  {}",
            "signaling",
            ui::paint(Tone::Err, "UNREACHABLE"),
            ui::paint(Tone::Dim, &format!("{server}: {e}")),
        ),
    }

    // The key exchange each of tunlion's servers chose with this machine.
    for row in &kx {
        let (tone, word) = match &row.group {
            Ok(g) if *g == filament_signal::hybrid_kx::HYBRID_GROUP => (Tone::Ok, filament_signal::hybrid_kx::group_label(*g)),
            Ok(g) => (Tone::Warn, filament_signal::hybrid_kx::group_label(*g)),
            Err(e) => (Tone::Warn, format!("unknown ({e})")),
        };
        crate::outln!(
            "  {:<13} {}  {}",
            "key exchange",
            ui::paint(tone, &word),
            ui::paint(Tone::Dim, &format!("{} {}", row.server, row.endpoint)),
        );
    }

    // State files: a damaged one is reported here, by path, with its recovery.
    if state.is_empty() {
        ui::say(&format!("  {:<13} {}", "state files", ui::paint(Tone::Ok, "ok")));
    } else {
        for p in &state {
            ui::say(&format!(
                "  {:<13} {}  {}",
                "state files",
                ui::paint(Tone::Err, "DAMAGED"),
                ui::paint(Tone::Dim, p),
            ));
        }
    }

    // The running daemon (its own signaling link, not this probe's).
    let (tone, word, detail) = daemon.row();
    ui::say(&format!(
        "  {:<13} {}  {}",
        "daemon",
        ui::paint(tone, word),
        ui::paint(Tone::Dim, &detail),
    ));
    // Where its log is (`tunlion logs -f` follows it).
    ui::say(&format!(
        "  {:<13} {}  {}",
        "daemon log",
        log["path"].as_str().unwrap_or(""),
        ui::paint(
            Tone::Dim,
            &if log["exists"].as_bool() == Some(true) {
                format!("({} bytes)", log["bytes"])
            } else {
                "(not written yet)".to_string()
            }
        ),
    ));
    // Kernel or userspace overlay: the running daemon's mode, read where
    // `status` reads it; userspace means no other app reaches a device. The
    // row always prints, saying why when the overlay was refused.
    {
        let l3 = crate::l3_state::current().await;
        let (tone, word, notes) = crate::l3_state::doctor_overlay_row(&l3);
        if notes.is_empty() {
            ui::say(&format!("  {:<13} {}", "overlay", ui::paint(tone, word)));
        } else {
            for note in notes {
                ui::say(&format!("  {:<13} {}  {}", "overlay", ui::paint(tone, word), ui::paint(Tone::Dim, &note)));
            }
        }
    }
    // A daemon left running a binary that was replaced since it started.
    if let Some((info, sup)) = crate::daemon_version::current().filter(|(i, _)| i.stale_binary) {
        ui::say(&format!(
            "  {:<13} {}  {}",
            "binary",
            ui::paint(Tone::Warn, "STALE"),
            ui::paint(Tone::Dim, &crate::daemon_version::stale_advice(&info, sup)),
        ));
    }
    // The running daemon's inbox: deleted under it, every file sent was
    // refused with a bare "No such file or directory".
    if crate::daemon_alive().is_some() {
        let inbox = crate::recv_files::inbox_to_check(true);
        match crate::recv_files::inbox_problem(&inbox) {
            None => ui::say(&format!(
                "  {:<13} {}  {}",
                "inbox",
                ui::paint(Tone::Ok, "ok"),
                ui::paint(Tone::Dim, &inbox.display().to_string()),
            )),
            Some(problem) => ui::say(&format!(
                "  {:<13} {}  {}",
                "inbox",
                ui::paint(Tone::Warn, "MISSING"),
                ui::paint(Tone::Dim, &problem),
            )),
        }
    }

    // ICE / STUN.
    match &ice {
        IceResult::Ok { srflx, class, ms } => crate::outln!(
            "  {:<13} {}  {}",
            "ice/stun",
            ui::paint(Tone::Ok, "works"),
            ui::paint(Tone::Dim, &format!("srflx {srflx} ({class}, {} round trip)", fmt_ms(*ms))),
        ),
        IceResult::NoServer => crate::outln!(
            "  {:<13} {}  {}",
            "ice/stun",
            ui::paint(Tone::Dim, "off"),
            ui::paint(Tone::Dim, "your STUN list is empty; devices connect through the relay when no direct path is found"),
        ),
        IceResult::Failed(e) => crate::outln!(
            "  {:<13} {}  {}",
            "ice/stun",
            ui::paint(Tone::Warn, "FAILED"),
            ui::paint(Tone::Dim, &format!("no srflx learned: {e}")),
        ),
    }
    crate::outln!("  {:<13} {}", "", ui::paint(Tone::Dim, &stun_list_line(&stun_servers)));
    {
        let (tone, line) = direct_port_line(held_port, wanted_port);
        crate::outln!("  {:<13} {}", "", ui::paint(tone, &line));
    }

    // Local discovery.
    {
        let (tone, word, detail, cause) = crate::lan_doctor::row(&lan);
        crate::outln!("  {:<13} {}  {}", "lan", ui::paint(tone, &word), ui::paint(Tone::Dim, &detail));
        if let Some(c) = cause {
            crate::outln!("  {:<13} {}", "", ui::paint(Tone::Warn, &c));
        }
    }

    // Device names: system-wide, or only through tunlion's own commands.
    if let Some((tone, word, detail, fix)) = &names_row {
        ui::say(&format!("  {:<13} {}  {}", "names", ui::paint(*tone, word), ui::paint(Tone::Dim, detail)));
        if let Some(f) = fix {
            ui::say(&format!("  {:<13} {}", "", ui::paint(Tone::Warn, f)));
        }
    }

    // Interfaces.
    crate::outln!("  {:<13} {}", "interfaces", iface_summary(&ifaces));
    if ifaces.iter().any(|i| i.vpn) {
        let mut names: Vec<&str> = ifaces.iter().filter(|i| i.vpn).map(|i| i.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        crate::outln!(
            "  {:<13} {}",
            "",
            ui::paint(
                Tone::Warn,
                &format!("vpn/tailscale interface present ({}): a common direct-path confounder", names.join(", "))
            ),
        );
    }

    // History.
    crate::outln!();
    crate::outln!("{}", ui::paint(Tone::Bold, "history (recent connect spans)"));
    crate::outln!();
    print_history(&history);
    crate::outln!();
    if !crate::identity_flow::has_identity() {
        ui::say(&format!("  {}", crate::identity_flow::NO_IDENTITY_MSG));
    }
    preflight_result(&sig, !state.is_empty())
}

/// The preflight is healthy when the tunlion server answered; without it
/// nothing else works, so that is exit 7 rather than 0 (13 when it answered
/// with a certificate this machine does not trust).
/// The preflight's exit: the signaling failure's code when the server was not
/// reached (7, or 13), else 2 (a local file problem, as every other command
/// says for it) when a state file is damaged, else 0. The damage itself was
/// already printed, with its recovery.
fn preflight_result(sig: &std::result::Result<u64, String>, state_damaged: bool) -> Result<()> {
    match sig {
        Err(e) => Err(exit_codes::reported(signaling_failure_kind(e))),
        Ok(_) if state_damaged => Err(exit_codes::reported(ExitKind::Usage)),
        Ok(_) => Ok(()),
    }
}

/// Why the signaling check failed: an untrusted certificate (13) or, for
/// anything else, the network (7).
fn signaling_failure_kind(error: &str) -> ExitKind {
    if exit_codes::is_certificate_text(error) {
        ExitKind::TlsCertificate
    } else {
        ExitKind::Network
    }
}

fn print_history(h: &diag::Summary) {
    if h.considered == 0 {
        crate::outln!("  {}", ui::paint(Tone::Dim, "no recorded connect attempts yet (send, shell, exec and forward to a known device record them; `tunlion doctor` with a device name measures one now)"));
        return;
    }
    crate::outln!("  attempts     {}", h.considered);
    crate::outln!("  succeeded    {}", ui::paint(Tone::Ok, &format!("{} of {}", h.ups, h.considered)));
    if h.fails > 0 {
        crate::outln!("  failed       {}", ui::paint(Tone::Warn, &format!("{} of {}", h.fails, h.considered)));
    }
    if let Some(m) = h.median_total_ms {
        crate::outln!("  median total {}", fmt_ms(m));
    }
    match &h.worst_phase {
        Some((p, c)) => crate::outln!(
            "  worst phase  {}",
            ui::paint(Tone::Warn, &format!("{} (over budget in {} of {} spans)", p.label(), c, h.considered)),
        ),
        None => crate::outln!("  worst phase  {}", ui::paint(Tone::Ok, "none over budget")),
    }
    let stall_tone = if h.spans_with_stall == 0 { Tone::Ok } else { Tone::Warn };
    crate::outln!(
        "  stall rate   {}",
        ui::paint(stall_tone, &format!("{} of {} spans stalled", h.spans_with_stall, h.considered)),
    );
}

/// Timed GET {server}/api/config (reuses net::http_get_json). Returns the round
/// trip in ms on success.
async fn check_signaling(context: &filament_transport::TransportContext, server: &str) -> std::result::Result<u64, String> {
    let url = format!("{server}/api/config");
    let start = std::time::Instant::now();
    match crate::net::http_get_json(context, &url).await {
        Ok(_) => Ok(start.elapsed().as_millis() as u64),
        // The whole chain: its top is only "GET <url>", and the cause (DNS,
        // refused, an untrusted certificate) is what decides the verdict.
        Err(e) => Err(format!("{e:#}")),
    }
}

/// One of tunlion's TLS servers and the key exchange group it chose.
struct KxRow {
    server: &'static str,
    endpoint: String,
    group: std::result::Result<rustls::NamedGroup, String>,
}

impl KxRow {
    fn to_json(&self) -> Value {
        match &self.group {
            Ok(g) => json!({
                "server": self.server,
                "endpoint": self.endpoint,
                "group": filament_signal::hybrid_kx::group_label(*g),
                "group_id": u16::from(*g),
                "hybrid": *g == filament_signal::hybrid_kx::HYBRID_GROUP,
            }),
            Err(e) => json!({ "server": self.server, "endpoint": self.endpoint, "error": e }),
        }
    }
}

/// The host and port of an `https://` server URL; `None` for plain `http://`,
/// which has no TLS to report on.
fn https_endpoint(server: &str) -> Option<(String, u16)> {
    let rest = server.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !authority.ends_with(']') => (h, p.parse().ok()?),
        _ => (authority, 443),
    };
    Some((host.trim_start_matches('[').trim_end_matches(']').to_string(), port))
}

/// The key exchange the signaling server and the TURN-over-TLS server choose
/// with this machine's TLS config: one TLS connection to each.
async fn check_key_exchange(context: &filament_transport::TransportContext, server: &str) -> Vec<KxRow> {
    // Each probe has its own bound, well inside the preflight's shared
    // deadline: a TLS host that drops the packets (or a network that only
    // allows a proxy, which this direct probe does not use) must cost this
    // row an "unknown", never the signaling verdict next to it.
    async fn probe(server: &'static str, (host, port): (String, u16)) -> KxRow {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(3);
        let group = match tokio::time::timeout(BOUND, filament_transport::http::server_key_exchange(&host, port)).await {
            Ok(r) => r.map_err(|e| format!("{e:#}")),
            Err(_) => Err(format!("no answer within {}s", BOUND.as_secs())),
        };
        KxRow { server, endpoint: format!("{host}:{port}"), group }
    }
    // The two probes run side by side, so the rows cost one bound, not two.
    let signaling = async {
        match https_endpoint(server) {
            Some(ep) => Some(probe("signaling", ep).await),
            None => None,
        }
    };
    let turn = async {
        let cfg = crate::net::fetch_config(context, server).await.ok()?;
        let urls: Vec<String> = cfg.ice_servers.iter().flat_map(|s| s.urls.iter().cloned()).collect();
        Some(probe("TURN", filament_transport::http::turns_endpoint(&urls)?).await)
    };
    let (signaling, turn) = tokio::join!(signaling, turn);
    signaling.into_iter().chain(turn).collect()
}

/// The doctor's line for the STUN list: which servers are asked, from the
/// `stun` setting. Pure.
fn stun_list_line(servers: &[String]) -> String {
    if servers.is_empty() {
        "stun list: none (tunlion set stun +stun:host:port to add one)".to_string()
    } else {
        format!("stun list: {} (tunlion set stun)", servers.join(", "))
    }
}

enum IceResult {
    Ok { srflx: String, class: String, ms: u64 },
    NoServer,
    Failed(String),
}

/// The line under the ice/stun row about the UDP port direct connections
/// use: the one the running daemon holds (and why it is not the one asked
/// for, `direct::port::fallback_note`), or the one it will ask for. Pure.
fn direct_port_line(held: Option<filament_transport::direct::port::DirectPort>, wanted: u16) -> (Tone, String) {
    match held {
        Some(p) => match filament_transport::direct::port::fallback_note(&p) {
            Some(note) => (Tone::Warn, note),
            None => (
                Tone::Dim,
                format!("direct connections use UDP {}: open it on a firewalled host (setting direct-port)", p.port),
            ),
        },
        None => (
            Tone::Dim,
            format!("direct connections will use UDP {wanted} when the daemon runs (setting direct-port)"),
        ),
    }
}

/// One STUN binding to learn the srflx address: fetch the config's iceServers,
/// pick a stun: url, bind a UDP socket, send a Binding request, classify the
/// reflexive address. Reuses holepunch::{stun_srflx, stun_server_addr}.
async fn check_stun(context: &filament_transport::TransportContext, _server: &str) -> IceResult {
    // The owner's STUN list (the `stun` setting), the one source a connect
    // uses; the server's advertised STUN is never asked.
    let stun_urls = filament_transport::net::stun_list(context.setting("stun", None).as_deref());
    if stun_urls.is_empty() {
        return IceResult::NoServer;
    }
    // Resolve a STUN server to an IPv4 address. The hand-rolled STUN parser
    // (holepunch::stun_srflx) reads the IPv4 XOR-MAPPED-ADDRESS family, and the
    // srflx ADDRESS CLASS (public / RFC1918 / CGNAT) is the IPv4 direct-path
    // signal the report cares about; an IPv6 server answers with a v6 srflx the
    // parser rejects. So prefer a v4 resolution; fall back to whatever resolves.
    let Some(stun_addr) = resolve_stun_v4(&stun_urls).or_else(|| crate::holepunch::stun_server_addr(&stun_urls)) else {
        return IceResult::NoServer;
    };
    // Bind an ephemeral UDP socket and time the binding. stun_srflx is blocking
    // (std UdpSocket), so run it on a blocking thread to keep the runtime clean.
    let start = std::time::Instant::now();
    let res = tokio::task::spawn_blocking(move || {
        // Bind a socket of the SAME family as the STUN server, or send_to fails
        // with "address family not supported" (an IPv4 0.0.0.0 socket cannot
        // reach an IPv6 stun: url, which some configs advertise first).
        let bind = if stun_addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = std::net::UdpSocket::bind(bind).map_err(|e| e.to_string())?;
        crate::holepunch::stun_srflx(&sock, stun_addr).map_err(|e| e.to_string())
    })
    .await;
    match res {
        Ok(Ok(srflx)) => {
            let ms = start.elapsed().as_millis() as u64;
            IceResult::Ok { srflx: srflx.to_string(), class: address_class(&srflx), ms }
        }
        Ok(Err(e)) => IceResult::Failed(e),
        Err(e) => IceResult::Failed(e.to_string()),
    }
}

/// Resolve the first `stun:`/`stuns:` url to an IPv4 socket address. Honors a
/// `TUNLION_STUN` override (host:port) first, mirroring stun_server_addr. Used
/// so the doctor's binding learns an IPv4 srflx (the parser + class are v4).
fn resolve_stun_v4(stun_urls: &[String]) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let mut hostports: Vec<String> = Vec::new();
    if let Ok(v) = std::env::var("TUNLION_STUN") {
        hostports.push(v.trim().to_string());
    }
    for url in stun_urls {
        if let Some(rest) = url.strip_prefix("stun:").or_else(|| url.strip_prefix("stuns:")) {
            hostports.push(rest.split('?').next().unwrap_or(rest).to_string());
        }
    }
    for hp in hostports {
        let hp = if hp.contains(':') { hp } else { format!("{hp}:3478") };
        if let Ok(addrs) = hp.to_socket_addrs() {
            if let Some(v4) = addrs.filter(|a| a.is_ipv4()).next() {
                return Some(v4);
            }
        }
    }
    None
}

/// A coarse class for a reflexive address: public, private (RFC1918/CGNAT), or
/// loopback. A private/CGNAT srflx hints at carrier-grade NAT (the direct-path
/// confounder the doctor wants to surface).
fn address_class(addr: &std::net::SocketAddr) -> String {
    let ip = addr.ip();
    if ip.is_loopback() {
        return "loopback".into();
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_private() {
                "private (RFC1918)".into()
            } else if is_cgnat(v4) {
                "CGNAT (100.64/10)".into()
            } else {
                "public".into()
            }
        }
        std::net::IpAddr::V6(_) => "ipv6".into(),
    }
}

/// RFC 6598 carrier-grade NAT range 100.64.0.0/10.
fn is_cgnat(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// Coarse class for a bare IP. `tunlion ping`/`doctor` path display reuses the
/// doctor's taxonomy so "public"/"private (RFC1918)"/"CGNAT (100.64/10)" read
/// identically everywhere. (Tailscale hands out CGNAT addresses, so a local end
/// in 100.64/10 on a `tailscale0` interface is the tailnet, stated as data.)
pub(crate) fn ip_class(ip: std::net::IpAddr) -> String {
    address_class(&std::net::SocketAddr::new(ip, 0))
}

/// Map a local IP (the near end of a selected path) to the interface it belongs
/// to, plus whether that interface is a VPN/tailscale tunnel. `None` when the IP
/// isn't among local interfaces or `ip` is unavailable, the caller then just
/// omits the interface name rather than guessing one.
pub(crate) fn iface_for_ip(ip: std::net::IpAddr) -> Option<(String, bool)> {
    list_interfaces()
        .into_iter()
        .find(|i| i.ip == ip)
        .map(|i| (i.name, i.vpn))
}

struct Iface {
    name: String,
    ip: std::net::IpAddr,
    vpn: bool,
}

/// List local interface IPs, flagging tailscale/vpn interfaces (a common
/// direct-path confounder). Read from the kernel in-process (the transport's
/// one interface enumerator), never by running a program: the daemon asks
/// this from async workers. Empty where there is no enumerator (the report
/// then says "unknown").
fn list_interfaces() -> Vec<Iface> {
    let mut out = Vec::new();
    for i in filament_transport::lan::interfaces() {
        if i.name == "lo" {
            continue;
        }
        for a in &i.addrs {
            // Skip link-local addresses (fe80::/10): noise that never carries a
            // connect. We keep global IPv6 + all IPv4 (including RFC1918/CGNAT, which
            // are exactly the direct-path signal the report wants).
            if is_link_local(&a.ip) {
                continue;
            }
            out.push(Iface { name: i.name.clone(), ip: a.ip, vpn: is_vpn_iface(&i.name) });
        }
    }
    out
}

/// Link-local addresses (IPv6 fe80::/10, IPv4 169.254/16) never carry a connect;
/// the report drops them to stay readable.
fn is_link_local(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Heuristic: interface names that denote a VPN / tailscale tunnel.
fn is_vpn_iface(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("tailscale")
        || n.starts_with("ts")
        || n.starts_with("tun")
        || n.starts_with("tap")
        || n.starts_with("wg")
        || n.starts_with("zt") // zerotier
}

fn iface_summary(ifaces: &[Iface]) -> String {
    if ifaces.is_empty() {
        return ui::paint(Tone::Dim, "unknown (no interface list)");
    }
    let parts: Vec<String> = ifaces
        .iter()
        .map(|i| {
            let s = format!("{}={}", i.name, i.ip);
            if i.vpn {
                ui::paint(Tone::Warn, &s)
            } else {
                s
            }
        })
        .collect();
    parts.join("  ")
}

fn preflight_json(
    server: &str,
    sig: &std::result::Result<u64, String>,
    ice: &IceResult,
    ifaces: &[Iface],
    history: &diag::Summary,
) -> Value {
    let sig_json = match sig {
        Ok(ms) => json!({ "reachable": true, "round_trip_ms": ms }),
        // `tls_certificate_trusted` is false when the server answered with a
        // certificate this machine refused, null when it was never reached.
        Err(e) => json!({
            "reachable": false,
            "error": e,
            "tls_certificate_trusted": if exit_codes::is_certificate_text(e) { json!(false) } else { Value::Null },
        }),
    };
    let ice_json = match ice {
        IceResult::Ok { srflx, class, ms } => json!({ "works": true, "srflx": srflx, "class": class, "round_trip_ms": ms }),
        IceResult::NoServer => json!({ "works": false, "reason": "the stun list is empty" }),
        IceResult::Failed(e) => json!({ "works": false, "error": e }),
    };
    let identity = crate::status_cmd::identity_fields(crate::auth_keys::self_membership().as_ref());
    let mut v = json!({
        // Healthy means the tunlion server answered (the exit code agrees).
        "ok": sig.is_ok(),
        // Read only, and the same two fields `status --json` carries: the
        // owner fingerprint (or null) and the role.
        "identity": identity.0,
        "role": identity.1,
        "kind": "tunlion-doctor-preflight",
        "server": server,
        "signaling": sig_json,
        "ice": ice_json,
        "interfaces": ifaces.iter().map(|i| json!({ "name": i.name, "ip": i.ip.to_string(), "vpn": i.vpn })).collect::<Vec<_>>(),
        "history": {
            "considered": history.considered,
            "ups": history.ups,
            "fails": history.fails,
            "median_total_ms": history.median_total_ms,
            "worst_phase": history.worst_phase.map(|(p, c)| json!({ "phase": p.label(), "count": c })),
            "spans_with_stall": history.spans_with_stall,
        },
    });
    if let Err(e) = sig {
        v["error"] = verb_error(signaling_failure_kind(e), Some(e));
    }
    v
}

/// The `error` object every verb's `--json` failure carries:
/// `{"code","exit","message"}`, plus `detail` with the raw cause when there is
/// one. `doctor` used to put a bare string here.
fn verb_error(kind: ExitKind, raw: Option<&str>) -> Value {
    let message = match exit_codes::summary_line(kind, raw.unwrap_or_default()) {
        Some(line) => line.to_string(),
        None => raw.unwrap_or("the peer did not answer").to_string(),
    };
    let mut e = json!({ "code": kind.token(), "exit": kind.code(), "message": message });
    if let Some(d) = raw.filter(|d| *d != e["message"].as_str().unwrap_or_default()) {
        e["detail"] = json!(d);
    }
    e
}

// ----------------------------------------------------------------- helpers ----

/// Format ms as a compact "X.Ys" (seconds, one decimal) for the ladder/report.
fn fmt_ms(ms: u64) -> String {
    format!("{:.1}s", ms as f64 / 1000.0)
}

/// Median of a SORTED slice (lower-middle for even length). Mirrors
/// diag::median's contract; kept local so doctor owns its own number-crunching.
fn median(sorted: &[u64]) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[(sorted.len() - 1) / 2]
}

#[cfg(test)]
mod tests {
    /// A device reached over the daemon's link is reported as that link: the
    /// verdict says healthy, names the device as shown, and the route reach
    /// shows for the same reply.
    #[test]
    fn a_daemon_link_verdict_is_healthy_and_names_the_route() {
        let v = serde_json::json!({
            "ok": true, "warm": true, "route": "direct over wlo1", "rtt_ms": 12,
            "path": { "remote": "46.62.187.220:42894" },
        });
        let line = super::daemon_link_verdict("build-1", Some(&v), 0, 1);
        assert!(line.starts_with("healthy: build-1 answers directly"), "{line}");
        assert!(line.contains("12 ms"), "{line}");
        let j = super::daemon_link_json("build-1", Some(&v));
        assert_eq!(j["ok"], true);
        assert_eq!(j["via"], "daemon-link");
        assert_eq!(j["device"], "build-1");
        let lost = super::daemon_link_verdict("build-1", None, 1, 3);
        assert!(lost.contains("gone in 1 of 3"), "{lost}");
    }

    use super::*;

    /// The doctor names the daemon's log: its path, and whether it holds
    /// anything. A service whose output went nowhere had no such file at all.
    #[test]
    fn the_doctor_names_the_daemon_log_and_whether_it_exists() {
        let dir = std::env::temp_dir().join(format!("doctor-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("daemon.log");
        let missing = daemon_log_facts(&log);
        assert_eq!(missing["exists"], json!(false));
        assert_eq!(missing["path"], json!(log.display().to_string()));
        std::fs::write(&log, "hello\n").unwrap();
        let present = daemon_log_facts(&log);
        assert_eq!((present["exists"].clone(), present["bytes"].clone()), (json!(true), json!(6)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_key_exchange_probe_targets_the_https_endpoint() {
        assert_eq!(https_endpoint("https://api.example.com"), Some(("api.example.com".into(), 443)));
        assert_eq!(https_endpoint("https://api.example.com:8443/x"), Some(("api.example.com".into(), 8443)));
        assert_eq!(https_endpoint("http://127.0.0.1:8000"), None);
        assert_eq!(https_endpoint("https://[::1]:8443"), Some(("::1".into(), 8443)));
        assert_eq!(https_endpoint("https://[::1]"), Some(("::1".into(), 443)));
    }

    /// A damaged state file is a nonzero preflight (2, the local-file-problem
    /// code every other command uses for it); a clean one with the server
    /// reached is 0.
    #[test]
    fn a_damaged_state_file_makes_the_preflight_exit_2() {
        assert!(preflight_result(&Ok(5), false).is_ok());
        let err = preflight_result(&Ok(5), true).unwrap_err();
        assert_eq!(exit_codes::classify(&err).code(), 2);
    }

    use crate::diag::PhaseTiming;
    use crate::l2::ProbeOutcome;

    fn t(phase: Phase, dur_ms: u64) -> PhaseTiming {
        PhaseTiming { phase, dur_ms, over_budget: diag::over_budget(phase, dur_ms) }
    }

    fn offline(error: &str) -> ProbeOutcome {
        ProbeOutcome {
            timings: vec![t(Phase::Signaling, 300)],
            total_ms: 30_000,
            established: false,
            failed_phase: Some(Phase::Presence),
            error: Some(error.to_string()),
            path: None,
        }
    }

    /// A probe that never saw the device names the reset possibility and, when
    /// the device re-paired under a suffixed name, the successor; a probe that
    /// failed later (it was present) or succeeded says nothing about resets.
    #[test]
    fn a_presence_failure_carries_the_reset_hint() {
        let names = vec!["p9-b".to_string(), "p9-b-2".to_string()];
        let o = offline("establishment timed out after 30s");
        let hint = reset_hint_for(&crate::device_names::DeviceAddr::new("p9-b"), &o, &names, None).expect("presence failure hints");
        assert!(hint.contains("p9-b-2") && hint.contains("tunlion devices forget p9-b"), "{hint}");
        let alone = reset_hint_for(&crate::device_names::DeviceAddr::new("p9-b"), &o, &["p9-b".to_string()], None).unwrap();
        assert!(alone.contains("reset"), "{alone}");
        let mut later = offline("l2 open refused");
        later.failed_phase = Some(Phase::L2Open);
        assert_eq!(reset_hint_for(&crate::device_names::DeviceAddr::new("p9-b"), &later, &names, None), None);
        assert!(probe_progress_line("p9-b", 30).contains("30s"));
    }

    /// The reported defect: `doctor <offline> --json` said ok and exited 0.
    #[test]
    fn an_offline_peer_is_not_ok_and_exits_unreachable() {
        let o = offline("establishment timed out after 30s");
        assert_eq!(single_json("laptop", &o)["ok"], json!(false));
        assert_eq!(probe_failure_kind(std::slice::from_ref(&o)), Some(ExitKind::Unreachable));
        let net = offline("signaling connect to https://x: dns error");
        assert_eq!(probe_failure_kind(&[net]), Some(ExitKind::Network));
        let mut up = offline("");
        up.established = true;
        up.error = None;
        assert_eq!(single_json("laptop", &up)["ok"], json!(true));
        assert_eq!(probe_failure_kind(std::slice::from_ref(&up)), None);
        // One failed run in a --repeat is not healthy.
        let v = repeat_json("laptop", &[up, offline("timed out")]);
        assert_eq!(v["ok"], json!(false));
    }

    /// A doctor failure carries the same `error` object as every other verb:
    /// `{"code","exit","message"}`, never a bare string.
    #[test]
    fn the_json_error_has_the_shared_shape() {
        let o = offline("establishment timed out after 30s");
        let e = &single_json("laptop", &o)["error"];
        assert_eq!(e["code"], json!("unreachable"));
        assert_eq!(e["exit"], json!(6));
        assert_eq!(e["message"], json!("establishment timed out after 30s"));
        let net = offline("signaling connect to https://x: dns error");
        let e = &single_json("laptop", &net)["error"];
        assert_eq!(e["code"], json!("network"));
        assert_eq!(e["exit"], json!(7));
        assert_eq!(e["message"], json!(exit_codes::NETWORK_LINE));
        assert_eq!(e["detail"], json!("signaling connect to https://x: dns error"));
        let mut up = offline("");
        up.established = true;
        up.error = None;
        assert_eq!(single_json("laptop", &up)["error"], Value::Null);
        let v = repeat_json("laptop", &[up, o]);
        assert_eq!(v["error"]["exit"], json!(6));
    }

    /// Behind a TLS-inspecting proxy, doctor said "UNREACHABLE" and exit 7
    /// ("no internet or DNS?"). The server answered; its certificate was
    /// refused. That is 13 with the certificate sentence, for the preflight
    /// and for a device probe whose signaling step hit it.
    #[test]
    fn an_untrusted_certificate_is_its_own_verdict() {
        let raw = "GET https://x/api/config: error sending request for url (https://x/api/config): client error (Connect): invalid peer certificate: UnknownIssuer";
        assert_eq!(signaling_failure_kind(raw), ExitKind::TlsCertificate);
        assert_eq!(signaling_failure_kind("GET https://x/api/config: dns error: failed to lookup address information"), ExitKind::Network);
        let err = preflight_result(&Err(raw.to_string()), false).unwrap_err();
        assert_eq!(exit_codes::classify(&err).code(), 13);
        // A signaling failure keeps its own code over a damaged state file.
        let err = preflight_result(&Err(raw.to_string()), true).unwrap_err();
        assert_eq!(exit_codes::classify(&err).code(), 13);
        let e = verb_error(ExitKind::TlsCertificate, Some(raw));
        assert_eq!(e["code"], json!("tls_certificate"));
        assert_eq!(e["exit"], json!(13));
        assert_eq!(e["message"], json!(exit_codes::CERT_LINE));
        assert_eq!(e["detail"], json!(raw));

        let mut o = offline("signaling connect to https://x: websocket connect to wss://x: IO error: invalid peer certificate: UnknownIssuer");
        o.failed_phase = Some(Phase::Signaling);
        assert_eq!(probe_failure_kind(std::slice::from_ref(&o)), Some(ExitKind::TlsCertificate));
        assert_eq!(single_json("laptop", &o)["error"]["message"], json!(exit_codes::CERT_LINE));
    }

    #[test]
    fn verdict_healthy_when_all_under_budget() {
        let o = ProbeOutcome {
            timings: vec![t(Phase::Signaling, 300), t(Phase::Presence, 700), t(Phase::Establishing, 1500)],
            total_ms: 2500,
            established: true,
            failed_phase: None,
            error: None,
            path: None,
        };
        let v = verdict(&o);
        assert!(v.healthy);
        assert!(v.culprit.is_none());
        assert!(v.line.contains("healthy"));
        assert!(v.line.contains("2.5s"));
    }

    #[test]
    fn verdict_names_first_over_budget_phase() {
        // Establishing budget is 3000ms; 4100 is over. Presence is fine.
        let o = ProbeOutcome {
            timings: vec![t(Phase::Signaling, 300), t(Phase::Presence, 700), t(Phase::Establishing, 4100)],
            total_ms: 5100,
            established: true,
            failed_phase: None,
            error: None,
            path: None,
        };
        let v = verdict(&o);
        assert!(!v.healthy);
        assert_eq!(v.culprit, Some(Phase::Establishing));
        assert!(v.line.contains("establishing"));
    }

    #[test]
    fn verdict_reports_failure_phase() {
        let o = ProbeOutcome {
            timings: vec![t(Phase::Signaling, 300)],
            total_ms: 0,
            established: false,
            failed_phase: Some(Phase::Establishing),
            error: Some("establishment timed out after 30s".into()),
            path: None,
        };
        let v = verdict(&o);
        assert!(!v.healthy);
        assert_eq!(v.culprit, Some(Phase::Establishing));
        assert!(v.line.contains("FAILED"));
        assert!(v.line.contains("establishing"));
    }

    #[test]
    fn the_direct_port_line_names_the_port_and_a_fallback() {
        use filament_transport::direct::port::DirectPort;
        let (tone, line) = direct_port_line(Some(DirectPort { port: 47822, wanted: 47822 }), 47822);
        assert!(matches!(tone, Tone::Dim) && line.contains("UDP 47822") && line.contains("direct-port"), "{line}");
        let (tone, line) = direct_port_line(Some(DirectPort { port: 39001, wanted: 47822 }), 47822);
        assert!(matches!(tone, Tone::Warn) && line.contains("UDP 39001") && line.contains("UDP 47822"), "{line}");
        let (_, line) = direct_port_line(None, 41641);
        assert!(line.contains("UDP 41641"), "{line}");
    }

    #[test]
    fn the_stun_list_line_names_the_setting() {
        assert_eq!(
            stun_list_line(&["stun:stun.l.google.com:19302".to_string()]),
            "stun list: stun:stun.l.google.com:19302 (tunlion set stun)"
        );
        assert!(stun_list_line(&[]).starts_with("stun list: none"));
    }

    #[test]
    fn address_class_buckets() {
        let pub_addr: std::net::SocketAddr = "8.8.8.8:1".parse().unwrap();
        let priv_addr: std::net::SocketAddr = "192.168.1.5:1".parse().unwrap();
        let cgnat_addr: std::net::SocketAddr = "100.107.184.100:1".parse().unwrap();
        let lo_addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(address_class(&pub_addr), "public");
        assert_eq!(address_class(&priv_addr), "private (RFC1918)");
        assert_eq!(address_class(&cgnat_addr), "CGNAT (100.64/10)");
        assert_eq!(address_class(&lo_addr), "loopback");
    }

    #[test]
    fn vpn_iface_detection() {
        assert!(is_vpn_iface("tailscale0"));
        assert!(is_vpn_iface("wg0"));
        assert!(is_vpn_iface("tun0"));
        assert!(!is_vpn_iface("eth0"));
        assert!(!is_vpn_iface("enp0s3"));
    }

    #[test]
    fn fmt_ms_is_one_decimal_seconds() {
        assert_eq!(fmt_ms(0), "0.0s");
        assert_eq!(fmt_ms(1500), "1.5s");
        assert_eq!(fmt_ms(4100), "4.1s");
    }

    #[test]
    fn median_lower_middle() {
        assert_eq!(median(&[]), 0);
        assert_eq!(median(&[5]), 5);
        assert_eq!(median(&[1, 2, 3]), 2);
        assert_eq!(median(&[1, 2, 3, 4]), 2);
    }
}
