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

/// How long `doctor` waits for the daemon to answer.
const PROBE: Duration = Duration::from_millis(1500);

/// The daemon's `signaling` object, or None when no daemon answered or it is
/// too old to report one.
pub(crate) async fn signaling() -> Option<Value> {
    let reply = crate::ctl::try_cap_status().await?;
    let sig = reply.get("signaling")?.clone();
    (!sig.is_null()).then_some(sig)
}

/// The daemon's `signaling` and `read_lane` objects, from one `cap-status`
/// (either None when no daemon answered or it is too old to report it).
pub(crate) async fn health() -> (Option<Value>, Option<Value>) {
    let Some(reply) = crate::ctl::try_cap_status().await else { return (None, None) };
    let field = |k: &str| reply.get(k).filter(|v| !v.is_null()).cloned();
    (field("signaling"), field("read_lane"))
}

/// One line for a person from a `read_lane` object: None when its store reads
/// come back (or the daemon is too old to say), else what is stuck. A read
/// that does not come back stalls the peers' events held behind it, warm-link
/// requests (exec, pty, a warm send) and the devices scan. Pure.
pub(crate) fn read_lane_reason(lane: &Value) -> Option<String> {
    match lane["state"].as_str()? {
        "stuck" => Some(format!(
            "a {} store read has not come back for {}s, so {} held peer events, warm-link requests and device changes wait behind it; `tunlion down` then `tunlion up` restarts it",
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
    let warm = warm?;
    let mut names: Vec<String> = crate::warm_device_names(Some(warm)).into_iter().collect();
    names.sort();
    Some(names)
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
    let pid = crate::daemon_alive();
    let suspended = pid.is_some_and(|p| crate::platform::process_stopped(p) == Some(true));
    let responding = match pid {
        Some(_) if !suspended => crate::ctl::daemon_responds(PROBE).await == Some(true),
        _ => false,
    };
    let (sig, lane) = if responding { health().await } else { (None, None) };
    classify(pid, suspended, responding, sig.as_ref(), lane.as_ref())
}

impl Daemon {
    /// The tone, short word and detail for doctor's `daemon` row.
    pub(crate) fn row(&self) -> (Tone, &'static str, String) {
        match self {
            Daemon::NotRunning => (Tone::Dim, "not running", "start it with: tunlion up".into()),
            Daemon::Suspended(p) => (
                Tone::Err,
                "SUSPENDED",
                format!("pid {p} is stopped (SIGSTOP) and serves nothing; `tunlion down` then `tunlion up` restarts it"),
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
}
