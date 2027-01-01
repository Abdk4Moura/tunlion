//! What `status` and `doctor` say about the RUNNING daemon, beyond "its pid is
//! alive".
//!
//! WHY THIS EXISTS. A daemon stuck re-dialing the signaling server about 2.5
//! times a second still answered on its control socket, so `status` printed "up"
//! and exited 0, and `doctor` reported every check healthy because it only tested
//! a fresh connection from the CLI, never the daemon's own link. Peers meanwhile
//! could not reach it. The daemon now reports its signaling state in its
//! `cap-status` reply (`signaling`: connected, reconnecting or flapping), and
//! both commands read it: a daemon that is not connected, or keeps dropping, is
//! reported degraded with the reason, not "up".

use crate::ui::Tone;
use serde_json::{Value, json};
use std::time::Duration;

use crate::ctl::DaemonReply;

/// How long `doctor` waits for the daemon to answer.
pub(crate) const PROBE: Duration = Duration::from_millis(1500);

/// The daemon's `signaling` object as data: None when it is too old to
/// report one, and when it gave no answer (its callers then say only what
/// their own probe saw; none tells a person the daemon's state from this).
pub(crate) async fn signaling() -> Option<Value> {
    match crate::ctl::try_cap_status().await {
        DaemonReply::Answered(reply) => reply.get("signaling").filter(|s| !s.is_null()).cloned(),
        DaemonReply::Refused(_) | DaemonReply::NoAnswer(_) => None,
    }
}

/// The daemon's `signaling`, `read_lane`, `priority_lane`, `store_lane`, and
/// `loop_tick` progress counter from one `cap-status`.
type Lanes = (Option<Value>, Option<Value>, Option<Value>, Option<Value>, Option<u64>);

/// [`Lanes`] from one `cap-status`, or why the daemon did not give them.
pub(crate) async fn health_lanes() -> DaemonReply<Lanes> {
    crate::ctl::try_cap_status().await.map(|reply| {
        let field = |k: &str| reply.get(k).filter(|v| !v.is_null()).cloned();
        (
            field("signaling"),
            field("read_lane"),
            field("priority_lane"),
            field("store_lane"),
            reply.get("loop_tick").and_then(|v| v.as_u64()),
        )
    })
}

/// One line for a person from a `read_lane` object: None when its store reads
/// come back (or the daemon is too old to say), else what is stuck. A read
/// that does not come back stalls the peers' events held behind it, warm-link
/// requests (exec, pty, a warm send) and the devices scan. Pure.
pub(crate) fn read_lane_reason(lane: &Value) -> Option<String> {
    match lane["state"].as_str()? {
        "stuck" => Some(format!(
            "a {} store read has not come back for {}s, so {} held peer events, warm-link requests and device changes wait behind it; restart the daemon (`tunlion status` names how)",
            lane["job"].as_str().unwrap_or("daemon"),
            lane["for_secs"].as_u64().unwrap_or(0),
            lane["held"].as_u64().unwrap_or(0),
        )),
        "failing" => {
            let failed = ["held", "ctl", "scan"]
                .iter()
                .filter_map(|k| {
                    let l = &lane["lost"][k];
                    let n = l["lost"].as_u64().filter(|n| *n > 0)?;
                    Some(format!("{n} in a row ({})", l["last_error"].as_str().unwrap_or("no message")))
                })
                .collect::<Vec<_>>()
                .join("; ");
            Some(format!("its store reads keep failing: {failed}; it retries with backoff"))
        }
        _ => None,
    }
}

/// One line for a person from a `signaling` object: None when the link is
/// healthy (or the daemon is too old to say), else what is wrong. Pure.
pub(crate) fn degraded_reason(sig: &Value) -> Option<String> {
    let secs = sig["for_secs"].as_u64().unwrap_or(0);
    match sig["state"].as_str()? {
        // Established links do not ride the server (shell and send were
        // verified over them with the server blocked, #940): only a new
        // connection or pairing waits for it.
        "reconnecting" => Some(format!(
            "not connected to the tunlion server (for {secs}s{}); it keeps retrying with backoff. New connections and pairings need the server; established links keep working",
            sig["last_reason"].as_str().map(|r| format!(", last: {r}")).unwrap_or_default()
        )),
        "flapping" => Some(format!(
            "its link to the tunlion server keeps dropping ({} reconnects in the last {}s), so peers may fail to reach it",
            sig["redials"].as_u64().unwrap_or(0),
            sig["redials_window_secs"].as_u64().unwrap_or(120)
        )),
        _ => None,
    }
}

/// The peers the daemon holds a live link to now, sorted, from its
/// `list-warm` reply (passive: listing never dials or wakes a peer). None
/// when no daemon answered. Pure.
pub(crate) fn linked_names(warm: Option<&Value>) -> Option<Vec<String>> {
    Some(filament_peerloop::warm_view::WarmView::parse(warm?).names())
}

/// The refused links in the daemon's `list-warm` reply: (name, reason, unix
/// seconds). None when no daemon answered. Pure.
pub(crate) fn refused_links(warm: Option<&Value>) -> Option<Vec<(String, String, u64)>> {
    let warm = warm?;
    Some(
        warm["refused"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|r| {
                        Some((r["name"].as_str()?.to_string(), r["reason"].as_str()?.to_string(), r["at"].as_u64().unwrap_or(0)))
                    })
                    .collect()
            })
            .unwrap_or_default(),
    )
}

/// The refusal `peer` gave this device, as the daemon recorded it in its
/// `list-warm` reply, keyed by the target's identity ([`refusal_is_from`]).
/// Its typed code comes with it, so a caller tells a policy refusal from a
/// refused key exchange without reading the words. None when no daemon
/// answered or that peer refused nothing. Verbs ask through
/// `l2::refusal_of`. Pure.
pub(crate) fn refusal_from(
    warm: Option<&Value>,
    peer: &crate::device_names::DeviceAddr,
    key: Option<&[u8; 32]>,
) -> Option<Held> {
    let r = refused_entry(warm, peer, key)?;
    let claimed = r["by"].as_str() == Some("claimed");
    Some(Held { claimed, refused: filament_peerloop::refusal::Refused {
        reason: r["reason"].as_str()?.to_string(),
        code: r["code"].as_str().and_then(filament_peerloop::refusal::Code::from_wire),
        as_name: None,
        rule: r["rule"].as_str().map(str::to_string),
    } })
}

/// The `list-warm` entry of the refusal `peer` gave this device
/// ([`refusal_is_from`]). Pure.
pub(crate) fn refused_entry<'a>(warm: Option<&'a Value>, peer: &crate::device_names::DeviceAddr, key: Option<&[u8; 32]>) -> Option<&'a Value> {
    warm?["refused"].as_array()?.iter().find(|r| refusal_is_from(r, peer, key))
}

/// Is the held refusal `r` (a `list-warm` entry) one that the device a verb
/// targets gave: when both the entry and the target carry a device key, the
/// keys decide (one device is one key, whatever it is called); else the
/// entry's PROVED name is the target's (an unverified entry is named by its
/// uid, which no target is called). Pure.
fn refusal_is_from(r: &Value, peer: &crate::device_names::DeviceAddr, key: Option<&[u8; 32]>) -> bool {
    match (r["key"].as_str(), key) {
        (Some(held), Some(k)) => held.eq_ignore_ascii_case(&hex::encode(k)),
        // A peer on the owner's fleet channel that proved nothing is held under
        // the name it claims there: it matches the target's exact name only,
        // the name this device gives the target (a verb resolves a member to
        // its key address and says it by that name) or the address itself.
        _ if r["by"].as_str() == Some("claimed") => {
            r["claimed"].as_str().is_some_and(|c| c == peer.address_form() || c == peer.shown())
        }
        _ => r["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(peer.address_form())),
    }
}

/// A held refusal as a verb reads it: the refusal, and whether the device it
/// is from only CLAIMED the target's name (on the owner's fleet channel)
/// rather than proving it or being the record this end dialed.
#[derive(Clone, Debug)]
pub(crate) struct Held {
    pub refused: filament_peerloop::refusal::Refused,
    pub claimed: bool,
}

/// Who refused, as a verb says it: the target by name, or, for a claimed
/// refusal, a device that says it is the target. Pure.
pub(crate) fn refused_by(peer: &crate::device_names::DeviceAddr, claimed: bool) -> String {
    let peer = peer.shown();
    if claimed {
        format!("A device that says it is '{peer}' (on this owner's fleet channel)")
    } else {
        format!("'{peer}'")
    }
}

/// The lines `status` prints for refused links, one per peer. Pure.
pub(crate) fn refused_lines(refused: &[(String, String, u64)]) -> Vec<String> {
    refused.iter().map(|(name, why, _)| format!("link to {name} refused: {why}")).collect()
}

/// The line `status` prints under a daemon that is off the server: which
/// peers its established links still reach. Pure.
pub(crate) fn linked_line(linked: &[String]) -> String {
    if linked.is_empty() {
        "no peer is linked now, so none is reachable until the server is back".into()
    } else {
        format!("linked now, and still reachable: {}", linked.join(", "))
    }
}

/// Canonical daemon health state, owned exclusively by `daemon_health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HealthState {
    Serving,
    Starting,
    StalledLoop,
    NotRunning,
}

impl HealthState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            HealthState::Serving => "serving",
            HealthState::Starting => "starting",
            HealthState::StalledLoop => "stalled_loop",
            HealthState::NotRunning => "not_running",
        }
    }
}

/// Complete daemon health snapshot returned by [`check`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DaemonHealth {
    pub(crate) state: HealthState,
    pub(crate) pid: Option<u32>,
    pub(crate) starting: Option<u32>,
    pub(crate) responding: Option<bool>,
    pub(crate) suspended: bool,
    pub(crate) stall_reason: Option<String>,
    pub(crate) signaling: Option<Value>,
    pub(crate) read_lane: Option<Value>,
    pub(crate) priority_lane: Option<Value>,
    pub(crate) store_lane: Option<Value>,
    pub(crate) loop_tick: Option<u64>,
    pub(crate) degraded: Option<String>,
}

impl DaemonHealth {
    /// What supervises this daemon (systemd, launchd, or nothing): read where
    /// the pid is, so restart advice and `status` ask the same snapshot.
    pub(crate) fn supervisor(&self) -> crate::update_cmd::Supervisor {
        self.pid.map(crate::update_cmd::supervisor_of).unwrap_or(crate::update_cmd::Supervisor::None)
    }

    pub(crate) fn is_serving(&self) -> bool {
        self.state == HealthState::Serving
    }

    pub(crate) fn serving_pid(&self) -> Option<u32> {
        self.is_serving().then_some(self.pid).flatten()
    }

    pub(crate) fn exit_code(&self, has_identity: bool) -> i32 {
        let base = match self.state {
            HealthState::NotRunning => crate::status_cmd::STATUS_NOT_RUNNING,
            HealthState::Starting => {
                if self.pid.is_none() {
                    crate::status_cmd::STATUS_NOT_RUNNING
                } else {
                    crate::status_cmd::STATUS_NOT_RESPONDING
                }
            }
            HealthState::StalledLoop => crate::status_cmd::STATUS_NOT_RESPONDING,
            HealthState::Serving => 0,
        };
        crate::status_cmd::status_identity_code(base, has_identity)
    }

    pub(crate) fn to_doctor_daemon(&self) -> Daemon {
        classify(
            self.pid,
            self.suspended,
            self.responding != Some(false),
            self.signaling.as_ref(),
            self.read_lane.as_ref(),
        )
    }
}

fn stuck_lane_reason(
    read_lane: Option<&Value>,
    priority_lane: Option<&Value>,
    store_lane: Option<&Value>,
) -> Option<String> {
    if let Some(reason) = read_lane.and_then(read_lane_reason) {
        if read_lane.and_then(|v| v["state"].as_str()) == Some("stuck") {
            return Some(reason);
        }
    }
    for (name, lane) in [("priority", priority_lane), ("store", store_lane)] {
        if let Some(v) = lane.filter(|v| v["state"].as_str() == Some("stuck")) {
            let job = v["job"].as_str().unwrap_or(name);
            let secs = v["for_secs"].as_u64().unwrap_or(0);
            return Some(format!("{name} lane stuck on {job} for {secs}s"));
        }
    }
    None
}

/// Pure classification of daemon health from process, control socket, and loop
/// progress signals. Tells a stalled loop apart from a dead process.
#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_health(
    pid: Option<u32>,
    election_holder: Option<u32>,
    pidfile_young: bool,
    suspended: bool,
    responding: Option<bool>,
    signaling: Option<&Value>,
    read_lane: Option<&Value>,
    priority_lane: Option<&Value>,
    store_lane: Option<&Value>,
    loop_tick: Option<u64>,
) -> DaemonHealth {
    let starting = match pid {
        None => election_holder,
        Some(p) if responding == Some(false) && !suspended && pidfile_young => Some(p),
        Some(_) => None,
    };
    let degraded = signaling
        .and_then(degraded_reason)
        .or_else(|| read_lane.and_then(read_lane_reason));
    let stuck_lane = stuck_lane_reason(read_lane, priority_lane, store_lane);

    let (state, stall_reason) = match pid {
        None => {
            if starting.is_some() {
                (HealthState::Starting, None)
            } else {
                (HealthState::NotRunning, None)
            }
        }
        Some(_) if suspended => (
            HealthState::StalledLoop,
            Some("process suspended (SIGSTOP)".to_string()),
        ),
        Some(_) if starting.is_some() => (HealthState::Starting, None),
        Some(_) if responding == Some(false) => (
            HealthState::StalledLoop,
            Some("control socket not responding".to_string()),
        ),
        Some(_) if stuck_lane.is_some() => (HealthState::StalledLoop, stuck_lane),
        Some(_) => (HealthState::Serving, None),
    };

    DaemonHealth {
        state,
        pid,
        starting,
        responding,
        suspended,
        stall_reason,
        signaling: signaling.cloned(),
        read_lane: read_lane.cloned(),
        priority_lane: priority_lane.cloned(),
        store_lane: store_lane.cloned(),
        loop_tick,
        degraded,
    }
}

/// The ONE function answering whether the daemon is up and serving.
/// Covers process liveness, control socket responsiveness, and event-loop
/// progress (read/priority/store lanes + loop_tick).
pub(crate) async fn check() -> DaemonHealth {
    let pid = crate::daemon_alive();
    let suspended = pid.is_some_and(|p| crate::platform::process_stopped(p) == Some(true));
    let mut responding = match pid {
        Some(_) => match crate::ctl::daemon_responds(PROBE).await {
            DaemonReply::Answered(()) => Some(true),
            // Silent, unreadable or gone: it does not respond.
            DaemonReply::Refused(_) | DaemonReply::NoAnswer(_) => Some(false),
        },
        None => Some(false),
    };
    let election_holder = if pid.is_none() {
        crate::daemon_stop::election_holder()
    } else {
        None
    };
    let (sig, read_lane, priority_lane, store_lane, loop_tick) = if responding == Some(true) {
        match health_lanes().await {
            DaemonReply::Answered(lanes) => lanes,
            // It answered the probe and then not this: it does not respond
            // now, rather than serving with lanes nobody read.
            DaemonReply::Refused(_) | DaemonReply::NoAnswer(_) => {
                responding = Some(false);
                (None, None, None, None, None)
            }
        }
    } else {
        (None, None, None, None, None)
    };
    let pidfile_young = pid.is_some() && responding == Some(false) && !suspended && crate::up_logs::pidfile_is_young();
    classify_health(
        pid,
        election_holder,
        pidfile_young,
        suspended,
        responding,
        sig.as_ref(),
        read_lane.as_ref(),
        priority_lane.as_ref(),
        store_lane.as_ref(),
        loop_tick,
    )
}

/// The daemon as `doctor` sees it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Daemon {
    NotRunning,
    /// Suspended (SIGSTOP): its pid is alive and it serves nothing.
    Suspended(u32),
    /// Alive but silent on its control socket.
    NotResponding(u32),
    /// Answers, but its signaling link is down or flapping.
    Degraded(u32, String),
    /// Answers, and its link is up (or it is too old to say otherwise).
    Serving(u32, Option<u64>),
}

/// Pure classification, so every branch is testable without a daemon.
pub(crate) fn classify(
    pid: Option<u32>,
    suspended: bool,
    responding: bool,
    sig: Option<&Value>,
    lane: Option<&Value>,
) -> Daemon {
    let Some(pid) = pid else { return Daemon::NotRunning };
    if suspended {
        return Daemon::Suspended(pid);
    }
    if !responding {
        return Daemon::NotResponding(pid);
    }
    match sig.and_then(degraded_reason).or_else(|| lane.and_then(read_lane_reason)) {
        Some(why) => Daemon::Degraded(pid, why),
        None => Daemon::Serving(pid, sig.and_then(|s| s["for_secs"].as_u64())),
    }
}

/// Look at the running daemon.
pub(crate) async fn inspect() -> Daemon {
    check().await.to_doctor_daemon()
}

impl Daemon {
    /// The tone, short word and detail for doctor's `daemon` row.
    pub(crate) fn row(&self) -> (Tone, &'static str, String) {
        match self {
            Daemon::NotRunning => (Tone::Dim, "not running", "start it with: tunlion up".into()),
            Daemon::Suspended(p) => (
                Tone::Err,
                "SUSPENDED",
                format!("pid {p} is stopped (SIGSTOP) and serves nothing; resume it with `kill -CONT {p}` or restart the daemon (`tunlion status` names how)"),
            ),
            Daemon::NotResponding(p) => (
                Tone::Err,
                "NOT RESPONDING",
                format!("pid {p} did not answer on its control socket within {}s", PROBE.as_secs_f32()),
            ),
            Daemon::Degraded(p, why) => (Tone::Warn, "DEGRADED", format!("pid {p}: {why}")),
            Daemon::Serving(p, Some(s)) => {
                (Tone::Ok, "serving", format!("pid {p}, connected to the server for {s}s"))
            }
            Daemon::Serving(p, None) => (Tone::Ok, "serving", format!("pid {p}")),
        }
    }

    /// Healthy enough that nothing needs doing.
    pub(crate) fn healthy(&self) -> bool {
        matches!(self, Daemon::NotRunning | Daemon::Serving(..))
    }

    pub(crate) fn to_json(&self) -> Value {
        let (_, word, detail) = self.row();
        json!({
            "state": word.to_ascii_lowercase(),
            "healthy": self.healthy(),
            "detail": detail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names_each_refused_link_and_why() {
        let warm = json!({ "ok": true, "links": [], "refused": [
            { "name": "old-laptop", "reason": "the other device did not run the ML-KEM-768 link key exchange", "at": 5 },
        ] });
        let refused = refused_links(Some(&warm)).unwrap();
        assert_eq!(refused, vec![(
            "old-laptop".to_string(),
            "the other device did not run the ML-KEM-768 link key exchange".to_string(),
            5,
        )]);
        assert_eq!(
            refused_lines(&refused),
            ["link to old-laptop refused: the other device did not run the ML-KEM-768 link key exchange"]
        );
        assert_eq!(refused_links(Some(&json!({ "ok": true, "links": [] }))), Some(vec![]));
        assert_eq!(refused_links(None), None, "no daemon answered: unknown, not none");
    }

    /// A held refusal that named the rule that refused (a never rule, on the
    /// link-revoked frame) keeps it: `exec` and the apps link the refusal to
    /// its rule, and a refusal read back from the daemon used to drop it.
    #[test]
    fn a_held_refusal_keeps_the_rule_that_refused() {
        let warm = json!({ "ok": true, "links": [], "refused": [
            { "name": "mac", "reason": "a never rule refuses this", "at": 7, "code": "not-granted",
              "key": "cd".repeat(32), "by": "proved", "rule": "r-0123abcd" },
            { "name": "dovm", "reason": "device revoked", "at": 8, "code": "cert-revoked", "key": "ef".repeat(32), "by": "proved" },
        ] });
        let addr = crate::device_names::DeviceAddr::new;
        let held = refusal_from(Some(&warm), &addr("mac"), Some(&[0xcd; 32])).expect("mac's refusal");
        assert_eq!(held.refused.rule.as_deref(), Some("r-0123abcd"));
        let other = refusal_from(Some(&warm), &addr("dovm"), Some(&[0xef; 32])).expect("dovm's refusal");
        assert_eq!(other.refused.rule, None, "no rule named, none invented");
    }

    /// A refusal held as CLAIMED (a peer on the owner's fleet channel that
    /// proved nothing, under the name it says it has) is an answer about that
    /// exact name only, and is said as a claim. An unattributed one is still
    /// no device's answer (`tunlion ssh dovm` and another device's refusal).
    #[test]
    fn a_claimed_refusal_answers_only_the_name_claimed_and_says_so() {
        let why = "the other device runs version 1 of the link key exchange, this one runs 2; update both devices";
        let warm = json!({ "ok": true, "links": [], "refused": [
            { "name": "cli-r-023dbbdc-1 (unverified)", "reason": why, "at": 3, "by": "unknown" },
            { "name": "cli-r-0c0c0c0c-1 (unverified)", "reason": why, "at": 4, "by": "claimed", "claimed": "dev-c" },
        ] });
        let addr = crate::device_names::DeviceAddr::new;
        let held = refusal_from(Some(&warm), &addr("dev-c"), Some(&[0x11; 32])).expect("dev-c's claimed refusal");
        assert!(held.claimed);
        assert_eq!(held.refused.reason, why);
        assert!(refusal_from(Some(&warm), &addr("dovm"), Some(&[0x22; 32])).is_none(), "nobody claimed dovm");
        assert!(refusal_from(Some(&warm), &addr("dev-c2"), None).is_none(), "exact name only");
        assert!(refusal_from(Some(&warm), &addr("cli-r-0c0c0c0c-1 (unverified)"), None).is_none(), "a claim matches by its claim");
        let said = crate::l2::key_member_unreachable(&addr("dev-c"), Some(&held), "x");
        assert!(said.starts_with("A device that says it is 'dev-c'"), "{said}");
    }

    #[test]
    fn a_peer_s_held_refusal_is_found_by_its_name_or_its_key_with_its_code() {
        use filament_peerloop::refusal::Code;
        let key = [0xab; 32];
        let warm = json!({ "ok": true, "links": [], "refused": [
            { "name": "old-laptop", "reason": "the other device did not run the ML-KEM-768 link key exchange", "at": 5 },
            { "name": "alpha", "reason": "device revoked", "at": 6, "code": "cert-revoked", "key": hex::encode(key) },
        ] });
        let by_key = refusal_from(Some(&warm), &crate::device_names::DeviceAddr::new("abababababababababab"), Some(&key)).unwrap().refused;
        assert_eq!((by_key.reason.as_str(), by_key.code), ("device revoked", Some(Code::CertRevoked)));
        assert_eq!(refusal_from(Some(&warm), &crate::device_names::DeviceAddr::new("ALPHA"), None).unwrap().refused.code, Some(Code::CertRevoked));
        // A refused key exchange carries no code: never mistaken for policy.
        assert_eq!(refusal_from(Some(&warm), &crate::device_names::DeviceAddr::new("old-laptop"), None).unwrap().refused.code, None);
        // Another peer's refusal is not this peer's.
        assert!(refusal_from(Some(&warm), &crate::device_names::DeviceAddr::new("bravo"), Some(&[0xcd; 32])).is_none());
        // A device that goes by the refusing device's name but holds another key
        // is another device.
        assert!(refusal_from(Some(&warm), &crate::device_names::DeviceAddr::new("alpha"), Some(&[0xcd; 32])).is_none());
        // An unverified entry names a uid, never a device a verb targets.
        let uid = json!({ "ok": true, "links": [], "refused": [
            { "name": "cli-r-023dbbdc-6595134e7dfdf (unverified)", "reason": "version 1", "at": 5 },
        ] });
        assert!(refusal_from(Some(&uid), &crate::device_names::DeviceAddr::new("dovm"), None).is_none());
        assert!(refusal_from(None, &crate::device_names::DeviceAddr::new("alpha"), Some(&key)).is_none(), "no daemon answered");
    }

    #[test]
    fn degraded_reasons_are_said_and_healthy_is_silent() {
        assert!(degraded_reason(&json!({"state": "connected", "for_secs": 9})).is_none());
        assert!(degraded_reason(&json!({})).is_none(), "an older daemon says nothing, not degraded");
        let r = degraded_reason(&json!({"state": "reconnecting", "for_secs": 12, "last_reason": "closed (close)"})).unwrap();
        assert!(r.contains("not connected") && r.contains("12s") && r.contains("closed (close)"), "{r}");
        let f = degraded_reason(&json!({"state": "flapping", "redials": 7, "redials_window_secs": 120})).unwrap();
        assert!(f.contains("7 reconnects") && f.contains("120s"), "{f}");
    }

    /// The defect: a daemon in a reconnect storm answered its control socket,
    /// so it was "up". It must be degraded.
    #[test]
    fn a_flapping_daemon_that_answers_is_degraded_not_serving() {
        let sig = json!({"state": "flapping", "redials": 40, "redials_window_secs": 120});
        let d = classify(Some(5), false, true, Some(&sig), None);
        assert!(matches!(d, Daemon::Degraded(5, _)), "{d:?}");
        assert!(!d.healthy());
        assert_eq!(d.to_json()["state"], "degraded");
    }

    /// A daemon whose read lane is stuck (a store read that never came back)
    /// or keeps failing answers here and is connected, yet held events and
    /// warm-link requests wait behind it: degraded, with the reason.
    #[test]
    fn a_stuck_or_failing_read_lane_is_degraded() {
        let ok = json!({"state": "connected", "for_secs": 30});
        let healthy = json!({"state": "ok", "job": null, "for_secs": null, "held": 0});
        assert!(read_lane_reason(&healthy).is_none());
        assert!(read_lane_reason(&json!({})).is_none(), "an older daemon says nothing");
        assert_eq!(classify(Some(5), false, true, Some(&ok), Some(&healthy)), Daemon::Serving(5, Some(30)));
        let stuck = json!({"state": "stuck", "job": "devices scan", "for_secs": 41, "held": 7});
        let r = read_lane_reason(&stuck).unwrap();
        assert!(r.contains("devices scan") && r.contains("41s") && r.contains("7 held"), "{r}");
        let d = classify(Some(5), false, true, Some(&ok), Some(&stuck));
        assert!(matches!(d, Daemon::Degraded(5, _)), "{d:?}");
        assert!(!d.healthy());
        let failing = json!({"state": "failing", "held": 0, "lost": {
            "held": {"lost": 0, "last_error": null},
            "ctl": {"lost": 3, "last_error": "boom"},
            "scan": {"lost": 0, "last_error": null},
        }});
        let r = read_lane_reason(&failing).unwrap();
        assert!(r.contains("3 in a row (boom)"), "{r}");
    }

    /// #940: off the server, established links keep working (shell and send
    /// were verified over them); only new connections and pairings wait. The
    /// reason must say so, not that peers cannot reach the device.
    #[test]
    fn off_the_server_established_links_are_said_to_keep_working() {
        let r = degraded_reason(&json!({"state": "reconnecting", "for_secs": 31, "last_reason": "silent for 30s"})).unwrap();
        assert!(!r.contains("cannot reach"), "{r}");
        assert!(r.contains("New connections and pairings need the server"), "{r}");
        assert!(r.contains("established links keep working"), "{r}");
    }

    #[test]
    fn linked_peers_come_from_the_daemons_live_links() {
        assert_eq!(linked_names(None), None, "no daemon answered: nothing is asserted");
        let warm = json!({"ok": true, "links": [
            {"name": "sd-b", "warm": true},
            {"name": "laptop", "warm": true},
            {"name": "cold", "warm": false},
        ]});
        let names = linked_names(Some(&warm)).unwrap();
        assert_eq!(names, vec!["laptop".to_string(), "sd-b".to_string()]);
        assert_eq!(linked_line(&names), "linked now, and still reachable: laptop, sd-b");
        assert_eq!(linked_names(Some(&json!({"ok": true, "links": []}))), Some(vec![]));
        assert!(linked_line(&[]).starts_with("no peer is linked now"));
    }

    #[test]
    fn every_branch() {
        assert_eq!(classify(None, false, false, None, None), Daemon::NotRunning);
        assert_eq!(classify(Some(5), true, true, None, None), Daemon::Suspended(5));
        assert_eq!(classify(Some(5), false, false, None, None), Daemon::NotResponding(5));
        let ok = json!({"state": "connected", "for_secs": 30});
        assert_eq!(classify(Some(5), false, true, Some(&ok), None), Daemon::Serving(5, Some(30)));
        assert_eq!(classify(Some(5), false, true, None, None), Daemon::Serving(5, None));
        assert!(!Daemon::Suspended(5).healthy());
        assert!(!Daemon::NotResponding(5).healthy());
    }

    #[test]
    fn classify_health_distinguishes_all_four_states_and_stalled_vs_dead() {
        // Dead process: NotRunning, exit 11
        let dead = classify_health(None, None, false, false, Some(false), None, None, None, None, None);
        assert_eq!(dead.state, HealthState::NotRunning);
        assert_eq!(dead.exit_code(true), 11);

        // Starting via election lock (no pidfile yet)
        let starting_lock = classify_health(None, Some(42), false, false, Some(false), None, None, None, None, None);
        assert_eq!(starting_lock.state, HealthState::Starting);
        assert_eq!(starting_lock.starting, Some(42));

        // Starting via young pidfile while control socket not bound yet
        let starting_young = classify_health(Some(42), None, true, false, Some(false), None, None, None, None, None);
        assert_eq!(starting_young.state, HealthState::Starting);
        assert_eq!(starting_young.starting, Some(42));

        // Stalled loop (live process, control socket silent) vs dead process
        let stalled_silent = classify_health(Some(42), None, false, false, Some(false), None, None, None, None, None);
        assert_eq!(stalled_silent.state, HealthState::StalledLoop);
        assert_eq!(stalled_silent.exit_code(true), 6);
        assert_ne!(stalled_silent.exit_code(true), dead.exit_code(true));

        // Stalled loop (SIGSTOP)
        let stalled_stop = classify_health(Some(42), None, false, true, Some(false), None, None, None, None, None);
        assert_eq!(stalled_stop.state, HealthState::StalledLoop);
        assert_eq!(stalled_stop.exit_code(true), 6);

        // Stalled loop (stuck lane while control socket answers)
        let stuck = json!({"state": "stuck", "job": "devices scan", "for_secs": 41, "held": 7});
        let stalled_lane = classify_health(Some(42), None, false, false, Some(true), None, Some(&stuck), None, None, Some(10));
        assert_eq!(stalled_lane.state, HealthState::StalledLoop);
        assert_eq!(stalled_lane.exit_code(true), 6);

        // Serving
        let ok = json!({"state": "connected", "for_secs": 30});
        let healthy = json!({"state": "ok"});
        let serving = classify_health(Some(42), None, false, false, Some(true), Some(&ok), Some(&healthy), Some(&healthy), Some(&healthy), Some(15));
        assert_eq!(serving.state, HealthState::Serving);
        assert!(serving.is_serving());
        assert_eq!(serving.loop_tick, Some(15));
        assert_eq!(serving.exit_code(true), 0);
        assert_eq!(serving.exit_code(false), 9);
    }
}
