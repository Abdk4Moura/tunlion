//! The receive command's process adapter.
//!
//! The production loop lives in `filament_peerloop::recv::dispatch`. This file
//! owns only what is genuinely the CLI's: argument/env resolution, signal
//! installation, the engine task, the 130/143 exit policy, the pid/ready
//! markers and the terminal adapters. It builds a [`RecvPorts`] and calls the
//! one library dispatch.

use crate::exit_codes;
use crate::recv_lifecycle::Signals;
use crate::recv_report::RecvReport;
use crate::{display_name, host_impl, mk_uid, ShellPolicy};
use anyhow::Result;
use filament_peerloop::driver::{Cancellation, DriverOutcome, Engine};
use filament_peerloop::host::{HostServices, LogSink, Tone};
use filament_peerloop::recv::dispatch::{drive, RecvCleanup};
use filament_peerloop::recv::ports::{RecvEnv, RecvPorts};
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) use crate::recv_ports::cli_park_on_deny as park_on_deny;
/// Re-exported so the CLI's host-side server implementations (and the existing
/// `exec_recv`/`sync_cmd`/`ssh_ca` modules) share the one parked-open type.
pub(crate) use filament_peerloop::recv::dispatch::{settle_timeout_reason, ParkKind, ParkedOpen};

/// The daemon's way out of a loop that stalled past its hard limit
/// (`LOOP_STALL_EXIT_SECS`, 120 s; `TUNLION_LOOP_STALL_EXIT_SECS` overrides it,
/// `0` disables the exit). The library has already logged the critical line;
/// this drops the pidfile if it is ours and exits with
/// [`exit_codes::DAEMON_LOOP_STALLED`], so a supervisor restarts the daemon and
/// a plain `tunlion up` starts a fresh one (the OS releases the instance lock).
fn stall_exit() -> filament_peerloop::recv::lifecycle::StallExit {
    let after_secs = std::env::var("TUNLION_LOOP_STALL_EXIT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(filament_peerloop::recv::lifecycle::LOOP_STALL_EXIT_SECS);
    filament_peerloop::recv::lifecycle::StallExit {
        after_secs,
        on_stall: Arc::new(|secs| {
            eprintln!(
                "tunlion: daemon exiting with code {} after a {secs}s event-loop stall",
                exit_codes::DAEMON_LOOP_STALLED
            );
            crate::file_io::remove_pidfile_if_ours();
            std::process::exit(exit_codes::DAEMON_LOOP_STALLED);
        }),
    }
}

/// CLI process adapter. Returns only after the library dispatch and its owned
/// cleanup have completed; cancellation is translated into the CLI exit policy.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn recv_cmd(
    server: &str,
    code: Option<String>,
    dir: PathBuf,
    yes: bool,
    room: Option<String>,
    to: Option<String>,
    keep_open: bool,
    timeout: Option<u64>,
    expect_sha256: Option<String>,
    relay: bool,
    remember: Option<String>,
    daemon: bool,
    output: Option<String>,
    shell_policy: ShellPolicy,
    shell_user: Option<String>,
    no_proxy_fallback: bool,
    transport_context: filament_transport::TransportContext,
    log: Arc<dyn LogSink>,
    host: Arc<dyn HostServices>,
    report: &RecvReport,
) -> Result<()> {
    let stop = Cancellation::default();
    let mut signals = Signals::install(stop.clone())?;
    let server = server.to_string();
    let engine_log = log.clone();
    let engine_report = RecvReport::clone(report);
    let l2_launch = shell_policy.enables_l2() || crate::any_shell_grant();
    let env = RecvEnv {
        display_name: display_name(),
        uid: mk_uid("r"),
        interactive_allowed: crate::interactive_allowed(),
        interactive_requested: crate::interactive_requested(),
        config_name: crate::config_get("name"),
        consent_token: crate::consent_token().to_string(),
        direct_ok: crate::direct_ok_for(daemon, l2_launch),
        quiet_window: crate::quiet_exit_window(),
        l2_forced: std::env::var("TUNLION_L2")
            .map(|x| x == "1")
            .unwrap_or(false),
        daemon_ready: false,
        pid: std::process::id(),
        interactive_terminal: std::io::IsTerminal::is_terminal(&std::io::stdin()),
        pair_grace: std::env::var("TUNLION_PAIR_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(std::time::Duration::from_secs)
            .unwrap_or(std::time::Duration::from_secs(60)),
        fleet_offer_grace: std::env::var("TUNLION_FLEET_OFFER_GRACE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(std::time::Duration::from_secs)
            .unwrap_or(std::time::Duration::from_secs(8)),
        trace_throughput: trace_throughput_requested(),
        fleet_hello_trace: std::env::var_os("TUNLION_FLEET_HELLO_TRACE")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from),
        supervised: std::env::var("INVOCATION_ID").is_ok(),
        loop_stall_secs: std::env::var("TUNLION_LOOP_STALL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20),
        stall_exit: daemon.then(stall_exit),
        remember_stored: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        delivery: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    };
    let remember_stored = env.remember_stored.clone();
    let engine = Engine::start(stop.clone(), move |stop, readiness| async move {
        let cli = Arc::new(crate::recv_ports::CliRecv::new(engine_log.clone()));
        let ports = RecvPorts::new(
            cli.clone(),
            cli.clone(),
            Box::new(crate::recv_ports::CliRecv::new(engine_log.clone())),
            Box::new(crate::recv_ports::CliRecv::new(engine_log.clone())),
            Arc::new(crate::recv_ports::CliPrompt),
            crate::recv_ports::pty_backend(cli.pty_sessions.clone()),
            crate::host_impl::cli_screen(),
            env,
        );
        let mut cleanup = RecvCleanup::default();
        drive(
            &server,
            code,
            dir,
            yes,
            room,
            to,
            keep_open,
            timeout,
            expect_sha256,
            relay,
            remember,
            daemon,
            output,
            shell_policy,
            shell_user,
            no_proxy_fallback,
            transport_context,
            engine_log,
            host,
            ports,
            engine_report,
            &stop,
            &readiness,
            &mut cleanup,
        )
        .await
    });
    let outcome = match engine.wait().await {
        Ok(outcome) => outcome,
        Err(error) => {
            signals.stop().await;
            return Err(anyhow::anyhow!("the receive engine task failed: {error}"));
        }
    };
    signals.stop().await;
    if remember_stored.load(std::sync::atomic::Ordering::Relaxed) {
        crate::shared_defs::REMEMBER_STORED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    match outcome {
        DriverOutcome::Returned(result) => result.map_err(map_dispatch_error),
        DriverOutcome::Cancelled => {
            if daemon {
                log.say(&format!(
                    "  {} stopped serving; `tunlion up` starts again",
                    log.paint(Tone::Dim, "·")
                ));
                crate::file_io::remove_pidfile();
                // The process exits without dropping the overlay, so what it
                // registered with the OS that outlives it goes now.
                if let Err(e) = filament_peerloop::l3::withdraw_os_names() {
                    log.say(&format!("  device names are still registered with the system: {e}"));
                }
            } else {
                log.say(&format!(
                    "  {} interrupted, partials kept; run the same command to resume",
                    log.paint(Tone::Warn, "!")
                ));
            }
            exit_codes::interrupted_exit(signals.code());
        }
    }
}

/// Coerce the library's typed failures onto the CLI exit taxonomy. The chain
/// is preserved when the error is not one of the library types.
pub(crate) fn map_dispatch_error(error: anyhow::Error) -> anyhow::Error {
    let error = match error.downcast::<filament_peerloop::recv::report::RefusedFailure>() {
        Ok(refused) => {
            return crate::recv_report::as_error(crate::recv_report::RefusedOutcome {
                kind: refused.kind,
                message: refused.message,
            });
        }
        Err(error) => error,
    };
    match error.downcast::<filament_peerloop::recv::dispatch::DispatchFailure>() {
        Ok(failure) => {
            let kind = match failure.kind {
                filament_peerloop::recv::dispatch::DispatchFailureKind::Usage => {
                    exit_codes::ExitKind::Usage
                }
                filament_peerloop::recv::dispatch::DispatchFailureKind::Unreachable => {
                    exit_codes::ExitKind::Unreachable
                }
            };
            exit_codes::err(kind, &failure.message)
        }
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_library_owns_the_single_dispatch() {
        // The adapter must not contain a second event loop: the only reference
        // to `Ev` is the library import path.
        let source = include_str!("recv_cmd.rs");
        assert!(source.lines().count() < 500, "the adapter is thin");
        assert!(source.contains("recv::dispatch"));
        assert!(!source.contains(concat!("Ev::", "Chunk(")));
    }

    #[test]
    fn invalid_expect_pin_maps_to_usage_exit_and_json() {
        let error =
            filament_peerloop::recv::dispatch::validate_expect_sha256(Some("bad")).unwrap_err();
        let mapped = map_dispatch_error(error);
        assert_eq!(
            crate::exit_codes::classify(&mapped),
            crate::exit_codes::ExitKind::Usage
        );
        assert_eq!(crate::exit_codes::classify(&mapped).code(), 2);
        assert_eq!(crate::exit_codes::json_code(&mapped), "usage");
    }

    #[test]
    fn empty_timeout_maps_to_unreachable_exit_and_json() {
        let error = anyhow::Error::new(filament_peerloop::recv::dispatch::receive_timeout_failure(
            0,
        ));
        let mapped = map_dispatch_error(error);
        assert_eq!(
            crate::exit_codes::classify(&mapped),
            crate::exit_codes::ExitKind::Unreachable
        );
        assert_eq!(crate::exit_codes::classify(&mapped).code(), 6);
        assert_eq!(crate::exit_codes::json_code(&mapped), "unreachable");
    }

    #[test]
    fn parked_open_aliases_resolve() {
        let _ = std::mem::size_of::<ParkedOpen>();
        let _ = ParkKind::Exec;
        let _ = host_impl::cli_screen;
        let _ = exit_codes::ExitKind::Usage;
    }
}

/// `TUNLION_TRACE_THROUGHPUT` is a `debug-logs` build knob: a release build
/// must not even carry its name (cli-release fails a binary that does).
#[cfg(feature = "debug-logs")]
fn trace_throughput_requested() -> bool {
    std::env::var("TUNLION_TRACE_THROUGHPUT").is_ok()
}

#[cfg(not(feature = "debug-logs"))]
fn trace_throughput_requested() -> bool {
    false
}
