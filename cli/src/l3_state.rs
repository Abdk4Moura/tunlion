//! Machine-readable L3 state, shared with siblings.
//!
//! A derived overlay address is an IDENTITY, not evidence that a packet
//! endpoint exists. `addr` used to print one while the daemon had no TUN and no
//! netstack, so an adapter dialed it and got ENETUNREACH. This module publishes
//! the daemon's live state next to the config and reads it back for `addr`,
//! `devices --json` and `expose`.
//!
//! The daemon owns the endpoint, so only the daemon writes `ready`. The record
//! carries its PID: a state file left by a dead daemon is never trusted, the
//! same rule `expose-bound.json` already uses.

use serde_json::{Value, json};
use std::path::PathBuf;

use filament_peerloop::mesh::L3Status;

/// How long a `ready` file record stays trustworthy without a refresh. The
/// daemon rewrites it about once a second while its endpoint is live.
const READY_MAX_AGE_SECS: u64 = 6;
/// Future timestamps beyond this are treated as stale, not as "age zero".
const CLOCK_SKEW_SECS: u64 = 2;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `{config_dir}/l3-state.json`.
pub fn state_path() -> PathBuf {
    crate::settings::config_dir().join("l3-state.json")
}

/// Write the daemon's live state. Stamps the PID so a stale record from a
/// previous daemon can be recognised and ignored.
pub fn write(status: &L3Status) {
    let mut v = match serde_json::to_value(status) {
        Ok(Value::Object(m)) => m,
        _ => return,
    };
    v.insert("pid".into(), json!(std::process::id()));
    // A freshness stamp, so a daemon that stops refreshing (wedged, killed)
    // cannot leave a `ready` record that readers still trust. The daemon loop
    // rewrites this every ~1s while the endpoint is live.
    v.insert("updatedAt".into(), json!(now_secs()));
    // A record of this boot's daemon (its pid, a freshness stamp): replaced
    // atomically, never forced to disk once a second.
    if let Err(e) =
        crate::platform::SecretFile::write_for_this_boot(&state_path(), Value::Object(v).to_string().as_bytes())
    {
        crate::ui::debug(&format!("tunlion: could not record the L3 state: {e}"));
    }
}

/// What to report when no daemon is running at all.
pub fn no_daemon() -> Value {
    serde_json::to_value(L3Status::down(
        "none",
        "no running tunlion daemon (start it with: tunlion up; use `tunlion up --userspace` when no TUN is available)",
    ))
    .unwrap_or_else(|_| json!({"state":"down","mode":"none","reason":"no running tunlion daemon"}))
}

/// Read the daemon's published state, verifying the PID still belongs to THIS
/// config's daemon. Missing/mismatched/corrupt is `down`, never `ready`.
pub fn read_file_for(daemon: Option<u32>) -> Value {
    let Some(pid) = daemon else {
        return no_daemon();
    };
    let Some(v) = std::fs::read_to_string(state_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    else {
        return serde_json::to_value(L3Status::down(
            "none",
            "the daemon has not reported an L3 endpoint yet",
        ))
        .unwrap_or_else(
            |_| json!({"state":"down","mode":"none","reason":"no L3 endpoint reported"}),
        );
    };
    if v["pid"].as_u64() != Some(u64::from(pid)) {
        return serde_json::to_value(L3Status::down(
            "none",
            "the daemon has not reported an L3 endpoint yet",
        ))
        .unwrap_or_else(
            |_| json!({"state":"down","mode":"none","reason":"no L3 endpoint reported"}),
        );
    }
    let state = v["state"].as_str().unwrap_or("down");
    if state == "ready" {
        let now = now_secs();
        // checked_sub: a FUTURE timestamp is not a fresh one. Saturating
        // subtraction made now+3600 look like age 0 and trusted stale ready
        // forever. Allow only a tiny clock-skew tolerance.
        let fresh = match v["updatedAt"].as_u64() {
            Some(at) => match now.checked_sub(at) {
                Some(age) => age <= READY_MAX_AGE_SECS,
                None => at.saturating_sub(now) <= CLOCK_SKEW_SECS,
            },
            None => false,
        };
        if !fresh {
            return serde_json::to_value(L3Status::down(
                "none",
                "the daemon stopped refreshing its L3 state; the endpoint is not known to be live",
            ))
            .unwrap_or_else(|_| json!({"state":"down","mode":"none","reason":"stale L3 state"}));
        }
    }
    let mut out = json!({
        "state": state,
        "mode": v["mode"].as_str().unwrap_or("none"),
        "reason": v.get("reason").cloned().unwrap_or(Value::Null),
    });
    // The record is the ONLY source on Windows (no control socket there), so
    // a missing native IPv4 has to survive this read, or `addr` reports a
    // kernel endpoint as fine on exactly the platform of the incident.
    if let Some(problem) = v.get("v4Problem").and_then(Value::as_str) {
        out["v4Problem"] = json!(problem);
    }
    out
}

/// The live state: ask the daemon on a platform with a control socket, else
/// read the PID-checked record. Never blocks on a missing daemon for long.
pub async fn current() -> Value {
    match crate::platform::l3_state_over_control().await {
        crate::ctl::DaemonReply::Answered(l3) if l3.is_object() => l3,
        // The daemon's own record, PID-checked, says what it published last;
        // with no daemon it says down.
        crate::ctl::DaemonReply::Answered(_) | crate::ctl::DaemonReply::Refused(_) | crate::ctl::DaemonReply::NoAnswer(_) => {
            read_file_for(crate::daemon_alive())
        }
    }
}

/// Is this state live enough to bind/dial?
pub fn is_ready(state: &Value) -> bool {
    state["state"].as_str() == Some("ready")
}

/// Does a socket of the operating system (its resolver, a TCP connect) reach
/// the overlay in this state? Only a live KERNEL endpoint: the TUN carries the
/// overlay prefix and the daemon's responder answers device names. A
/// userspace netstack or no endpoint reaches nothing there, and asking the
/// system resolver for a device name then only waits on the upstream DNS (10 s
/// on a host with search domains, every `tunlion ssh`). Pure.
pub fn system_sockets_reach(state: &Value) -> bool {
    is_ready(state) && state["mode"].as_str() == Some("kernel")
}

/// The one-line text warning for a non-ready state, or `None` when ready.
/// Pure so `addr`'s honesty is testable without a daemon.
pub fn not_ready_note(state: &Value) -> Option<String> {
    if is_ready(state) {
        return None;
    }
    let mode = state["mode"].as_str().unwrap_or("none");
    let reason = state["reason"].as_str().unwrap_or("no live L3 endpoint");
    Some(format!(
        "no live overlay endpoint (mode={mode}): {reason}. The overlay address above is \
         identity-only: it is not routed, cannot be dialed, and `expose` will not bind it"
    ))
}

/// What the userspace overlay means, plainly, with what gives kernel mode on
/// `platform` ([`kernel_overlay_how`], the one hint). Pure.
pub fn userspace_note(platform: filament_peerloop::mesh::OverlayPlatform) -> String {
    format!(
        "L3 userspace: other apps can't reach devices by name or IP (ping, ssh, a browser); only tunlion's own commands do. \
         The kernel overlay for all apps comes from {}.",
        filament_peerloop::mesh::kernel_overlay_how(platform)
    )
}

/// The doctor's overlay row: the running daemon's mode as `status` reads it
/// ([`current`]), plus why it is not live, or the same notes `status` and
/// `addr` print for a live endpoint. This process's own rights never enter it:
/// the doctor runs as the plain user while the daemon may hold the capability
/// (a system service with AmbientCapabilities). Pure.
pub(crate) fn doctor_overlay_row(state: &Value) -> (crate::ui::Tone, &'static str, Vec<String>) {
    let word = match state["mode"].as_str() {
        Some("kernel") => "KERNEL",
        Some("userspace") => "USERSPACE",
        _ => "DOWN",
    };
    if !is_ready(state) {
        let reason = state["reason"].as_str().unwrap_or("no live overlay endpoint");
        let note = if state["state"].as_str() == Some("starting") {
            format!("starting: {reason}")
        } else {
            format!("refused: {reason}")
        };
        return (crate::ui::Tone::Warn, word, vec![note]);
    }
    let notes = native_notes(state);
    let tone = if notes.is_empty() { crate::ui::Tone::Ok } else { crate::ui::Tone::Warn };
    (tone, word, notes)
}

/// Warnings for a READY endpoint that still is not what a person expects from
/// "native" overlay access (incident: a Windows device). Pure, testable without a daemon.
/// - userspace mode: tunlion's own commands reach the overlay, but other apps on
///   this machine (a browser, curl) cannot, because no adapter carries it;
/// - kernel mode with native IPv4 missing: the v4 address prints but is not
///   installed, so IPv4 overlay traffic cannot use the adapter.
pub fn native_notes(state: &Value) -> Vec<String> {
    let mut notes = Vec::new();
    if !is_ready(state) {
        return notes;
    }
    match state["mode"].as_str() {
        Some("userspace") => notes.push(userspace_note(filament_peerloop::mesh::OverlayPlatform::host())),
        Some("kernel") => {
            if let Some(problem) = state["v4Problem"].as_str() {
                notes.push(format!(
                    "native IPv4 is NOT installed on the overlay adapter ({problem}). IPv6 overlay \
                     works; the v4 address above is not reachable from other apps here."
                ));
            }
        }
        _ => {}
    }
    notes.extend(v4_withheld_note(state));
    notes
}

/// One line for the devices whose v4 overlay address another device holds
/// (the daemon's `access.v4_withheld`), in the daemon's own words
/// (`l3::v4_withheld_words`). `None` when there are none. Pure.
pub fn v4_withheld_note(state: &Value) -> Option<String> {
    let rows = state["access"]["v4_withheld"].as_array().filter(|r| !r.is_empty())?;
    let name = |name: &Value, key: &Value| {
        name.as_str().map(str::to_string).unwrap_or_else(|| key.as_str().unwrap_or("").chars().take(20).collect())
    };
    let parts: Vec<String> = rows
        .iter()
        .map(|r| {
            let by = r["held_by"].is_string().then(|| name(&r["held_by_device"], &r["held_by"]));
            filament_peerloop::l3::v4_withheld_words(&name(&r["device"], &r["key"]), r["addr"].as_str().unwrap_or("?"), by.as_deref())
        })
        .collect();
    Some(parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a live kernel endpoint is reached by the system's sockets: no
    /// daemon, a starting one and a userspace netstack are not, so `tunlion
    /// ssh` never asks the system resolver for a device name there.
    /// A device whose v4 overlay address another device holds is one line
    /// in `status` and `doctor`: who, the address, and who keeps it.
    #[test]
    fn a_withheld_v4_address_is_one_line() {
        let mut v = serde_json::to_value(L3Status::ready("kernel")).unwrap();
        assert!(native_notes(&v).is_empty());
        v["access"] = json!({ "v4_withheld": [{
            "addr": "198.18.3.7", "key": "ab".repeat(32), "device": "laptop",
            "held_by": "cd".repeat(32), "held_by_device": "mac"
        }]});
        let notes = native_notes(&v);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("laptop") && notes[0].contains("198.18.3.7") && notes[0].contains("mac"), "{}", notes[0]);
        assert!(!notes[0].contains('\n'));
    }

    #[test]
    fn only_a_ready_kernel_endpoint_is_reached_by_system_sockets() {
        let v = |s: L3Status| serde_json::to_value(s).unwrap();
        assert!(system_sockets_reach(&v(L3Status::ready("kernel"))));
        assert!(!system_sockets_reach(&v(L3Status::ready("userspace"))));
        assert!(!system_sockets_reach(&v(L3Status::starting("kernel"))));
        assert!(!system_sockets_reach(&no_daemon()));
    }

    /// Windows reads the L3 state from the daemon's record, never over a
    /// control socket. A recorded v4Problem must reach `addr`/`status`.
    #[test]
    fn a_recorded_v4_problem_survives_the_file_read() {
        let _guard = crate::tests::lock_test_config();
        let dir = std::env::temp_dir().join(format!("tunlion-l3-v4problem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = std::env::var_os("TUNLION_CONFIG_DIR");
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let problem = "IPv4 198.18.194.149 not installed on tunlion0: x";
        write(&L3Status::ready("kernel").with_v4_problem(Some(problem.into())));
        let v = read_file_for(Some(std::process::id()));
        let notes = native_notes(&v);
        write(&L3Status::ready("kernel"));
        let healthy = read_file_for(Some(std::process::id()));
        unsafe {
            match old {
                Some(v) => std::env::set_var("TUNLION_CONFIG_DIR", v),
                None => std::env::remove_var("TUNLION_CONFIG_DIR"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(v["state"], "ready", "{v}");
        assert_eq!(v["v4Problem"], problem, "{v}");
        assert!(notes.iter().any(|n| n.contains("NOT installed")), "{notes:?}");
        assert!(healthy.get("v4Problem").is_none(), "{healthy}");
    }

    #[test]
    fn native_notes_distinguish_userspace_and_missing_native_v4() {
        let kernel_ok = serde_json::to_value(L3Status::ready("kernel")).unwrap();
        assert!(native_notes(&kernel_ok).is_empty(), "a healthy kernel endpoint says nothing extra");
        let user = serde_json::to_value(L3Status::ready("userspace")).unwrap();
        let notes = native_notes(&user);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("L3 userspace") && notes[0].contains("by name or IP") && notes[0].contains("tunlion up --install"), "{notes:?}");
        // Every command it names, on every platform, parses as typed.
        use clap::Parser;
        use filament_peerloop::mesh::OverlayPlatform;
        for platform in [OverlayPlatform::Linux, OverlayPlatform::Macos, OverlayPlatform::Windows] {
            let note = userspace_note(platform);
            // The `tunlion ...` ones.
            let cmds: Vec<&str> = note.split('`').skip(1).step_by(2).filter(|c| c.starts_with("tunlion ")).collect();
            assert!(!cmds.is_empty(), "{platform:?}: {note}");
            for cmd in cmds {
                let argv: Vec<&str> = cmd.split_whitespace().collect();
                assert!(crate::Cli::try_parse_from(&argv).is_ok(), "{platform:?}: {cmd}");
            }
        }
        let v4_missing = serde_json::to_value(
            L3Status::ready("kernel").with_v4_problem(Some("IPv4 198.18.194.149 not installed on tunlion0: x".into())),
        )
        .unwrap();
        assert_eq!(v4_missing["v4Problem"], "IPv4 198.18.194.149 not installed on tunlion0: x");
        let notes = native_notes(&v4_missing);
        assert!(notes.iter().any(|n| n.contains("NOT installed") && n.contains("198.18.194.149")), "{notes:?}");
        // not ready: the existing not_ready_note speaks, native_notes stays quiet
        let down = serde_json::to_value(L3Status::down("none", "no tun")).unwrap();
        assert!(native_notes(&down).is_empty());
    }

    #[test]
    fn ready_is_ready_and_says_nothing_extra() {
        let v = serde_json::to_value(L3Status::ready("userspace")).unwrap();
        assert!(is_ready(&v));
        assert_eq!(not_ready_note(&v), None);
        assert_eq!(v["state"], "ready");
        assert_eq!(v["mode"], "userspace");
    }

    #[test]
    fn down_and_starting_are_never_ready_and_name_their_reason() {
        for st in [
            L3Status::down("none", "/dev/net/tun does not exist"),
            L3Status::starting("kernel"),
        ] {
            let v = serde_json::to_value(st).unwrap();
            assert!(!is_ready(&v), "{v}");
            let note = not_ready_note(&v).expect("a note");
            assert!(note.contains("identity-only"), "{note}");
        }
        let down = serde_json::to_value(L3Status::down("none", "boom")).unwrap();
        assert_eq!(down["reason"], "boom");
        assert!(not_ready_note(&down).unwrap().contains("boom"));
    }

    /// A future updatedAt must not defeat the freshness check.
    #[test]
    fn a_future_updated_at_is_stale_ready() {
        let _guard = crate::tests::lock_test_config();
        let dir = std::env::temp_dir().join(format!("tunlion-l3-future-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = std::env::var_os("TUNLION_CONFIG_DIR");
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let pid = std::process::id();
        let now = now_secs();
        let future = json!({
            "pid": pid,
            "state": "ready",
            "mode": "userspace",
            "updatedAt": now + 3600,
        });
        std::fs::write(state_path(), future.to_string()).unwrap();
        let v = read_file_for(Some(pid));
        assert_eq!(v["state"], "down", "future ready must read as down: {v}");
        unsafe {
            match old {
                Some(v) => std::env::set_var("TUNLION_CONFIG_DIR", v),
                None => std::env::remove_var("TUNLION_CONFIG_DIR"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A matching PID never makes a stale `ready` record live. The daemon must
    /// keep refreshing it; this is the regression for the reviewer's scenario.
    #[test]
    fn a_stale_ready_record_is_down_and_not_ready() {
        let _guard = crate::tests::lock_test_config();
        let dir = std::env::temp_dir().join(format!("tunlion-l3-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = std::env::var_os("TUNLION_CONFIG_DIR");
        unsafe { std::env::set_var("TUNLION_CONFIG_DIR", &dir) };
        let pid = std::process::id();
        let stale = json!({
            "pid": pid,
            "state": "ready",
            "mode": "userspace",
            "updatedAt": 1,
        });
        std::fs::write(state_path(), stale.to_string()).unwrap();
        let v = read_file_for(Some(pid));
        assert_eq!(v["state"], "down", "stale ready must read as down: {v}");
        assert!(v["reason"].as_str().unwrap().contains("stopped refreshing"));
        unsafe {
            match old {
                Some(v) => std::env::set_var("TUNLION_CONFIG_DIR", v),
                None => std::env::remove_var("TUNLION_CONFIG_DIR"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_state_file_is_down_not_ready() {
        let v = read_file_for(None);
        assert_eq!(v["state"], "down");
        assert_eq!(v["mode"], "none");
        assert!(
            v["reason"]
                .as_str()
                .unwrap()
                .contains("no running tunlion daemon")
        );
    }

    /// Incident: a Linux daemon running as a system service with
    /// AmbientCapabilities=cap_net_admin is in kernel mode, while the doctor
    /// runs as the plain user without the capability. The row reports the
    /// daemon's mode, not this process's rights.
    #[test]
    fn doctor_overlay_row_reports_a_kernel_daemon_as_kernel_whatever_this_process_holds() {
        let kernel = serde_json::to_value(L3Status::ready("kernel")).unwrap();
        let (tone, word, notes) = doctor_overlay_row(&kernel);
        assert_eq!(word, "KERNEL");
        assert_eq!(tone, crate::ui::Tone::Ok);
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// The row's word is the daemon state's mode, and its notes are the ones
    /// `status` and `addr` print for the same state; a refused or starting
    /// overlay says why.
    #[test]
    fn doctor_overlay_row_reads_the_daemon_state() {
        let user = serde_json::to_value(L3Status::ready("userspace")).unwrap();
        let (tone, word, notes) = doctor_overlay_row(&user);
        assert_eq!((tone, word), (crate::ui::Tone::Warn, "USERSPACE"));
        assert_eq!(notes, native_notes(&user));
        assert!(notes[0].contains("tunlion up --install"), "{notes:?}");

        let v4 = serde_json::to_value(L3Status::ready("kernel").with_v4_problem(Some("no v4 on tunlion0".into()))).unwrap();
        let (tone, word, notes) = doctor_overlay_row(&v4);
        assert_eq!((tone, word), (crate::ui::Tone::Warn, "KERNEL"));
        assert_eq!(notes, native_notes(&v4));

        let starting = serde_json::to_value(L3Status::starting("kernel")).unwrap();
        let (tone, word, notes) = doctor_overlay_row(&starting);
        assert_eq!((tone, word), (crate::ui::Tone::Warn, "KERNEL"));
        assert!(notes[0].starts_with("starting: "), "{notes:?}");

        let refused = serde_json::to_value(L3Status::down("none", "the network helper refused: utun6 holds the address")).unwrap();
        let (tone, word, notes) = doctor_overlay_row(&refused);
        assert_eq!((tone, word), (crate::ui::Tone::Warn, "DOWN"));
        assert_eq!(notes, vec!["refused: the network helper refused: utun6 holds the address".to_string()]);

        let (_, word, notes) = doctor_overlay_row(&no_daemon());
        assert_eq!(word, "DOWN");
        assert!(notes[0].contains("no running tunlion daemon"), "{notes:?}");
    }
}
