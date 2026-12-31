//! The `exec-open` protocol state machine.
//!
//! This is the single implementation of the acceptor side of exec: admission,
//! capacity/collision registration, the ack, the detached serve loop, its
//! stdout/stderr pumps, and every cancellation path. The CLI supplies only the
//! process primitive in [`crate::shell::exec::ExecProcess`]; it must not run a
//! second serve loop.
//!
//! The contract is preserved from `cli::exec_recv` verbatim:
//!
//! * admission is [`admit_exec_open`] (serving close, transport, frame parse,
//!   sid, shared shell gate), then the per-link mux is created, the stream cap
//!   is checked BEFORE spawning, and the sid is registered collision-safe;
//! * `argv[]` is spawned DIRECTLY -- no shell, no login shell, no re-parse;
//! * cwd/env/user-drop policy is decided here, with the host supplying only its
//!   process facts;
//! * stdout and stderr travel on SEPARATE sids (`sid` and the initiator's
//!   `err_sid`), announced in `exec-open-ack`;
//! * stdin EOF is non-terminal; channel death ends the tree;
//! * exit is the raw code, or 128+signal, and a lost close is followed by both
//!   stream-end sentinels and named `l2-close`s;
//! * initiator heartbeats/link death, forwarded signals, and live
//!   revocation/expiry/ceiling narrowing all end the same process tree through
//!   one escalation ladder.
//!
//! The `SERVED_GROUPS` file and platform process tokens stay in the CLI
//! adapter: the library never reads a settings path, an environment variable,
//! a process id or a clock for those facts.

use crate::conn::Conn;
use crate::host::{HostServices, LogSink};
use crate::l2;
use crate::l2::mux::{ExecCtl, TreeSignal};
use crate::recv::dispatch::{park_on_deny, ParkKind, ParkedOpen};
use crate::refusal::{expired_at_from_reason, Code, Refusal};
use crate::shell::admit::{admit_exec_open, ShellAdmission, ShellAdmissionConfig};
use crate::shell::exec::{
    alive_deadline, ExecChild, ExecOpen, ExecProcess, ExecSpawnSpec, ExecUserContext,
};
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// Grace each gentler signal gets before the next, harder one.
const TREE_GRACE: std::time::Duration = std::time::Duration::from_millis(1500);

/// How often the serve loop checks initiator liveness.
const LIVENESS_TICK: std::time::Duration = std::time::Duration::from_millis(500);

/// How one exec is spawned: the resolved program, its args, and the account it
/// runs as (None = the daemon user, only when no `--shell-user` is set).
#[derive(Debug)]
struct ExecSpawnPlan {
    program: PathBuf,
    args: Vec<String>,
    run_as: Option<String>,
}

/// Decide how to spawn an exec. With `--shell-user` set, the command runs as
/// that account through the PTY path's own drop (`Paths::exec_as_user_argv`,
/// runuser on Unix); where that drop does not exist, or its tool cannot be
/// found, the exec is REFUSED with the reason rather than run as the daemon
/// user. `program` is argv[0] already resolved on the daemon PATH.
fn exec_spawn_plan(
    process: &dyn ExecProcess,
    program: &Path,
    args: &[String],
    shell_user: Option<&str>,
) -> Result<ExecSpawnPlan, String> {
    let Some(user) = shell_user else {
        return Ok(ExecSpawnPlan {
            program: program.to_path_buf(),
            args: args.to_vec(),
            run_as: None,
        });
    };
    let argv = process.user_drop_argv(program, args, user)?;
    let (head, rest) = argv
        .split_first()
        .ok_or_else(|| "exec refused: empty spawn argv".to_string())?;
    // The drop tool resolves on the daemon PATH like argv[0] does: the child
    // env is cleared, so a bare name would otherwise search no PATH at all.
    let wrapper = process.resolve_program(head).ok_or_else(|| {
        format!(
            "exec refused: --shell-user {user} is set but `{head}` was not found on the daemon PATH, and running the command as the daemon user would ignore that setting"
        )
    })?;
    Ok(ExecSpawnPlan {
        program: wrapper,
        args: rest.to_vec(),
        run_as: Some(user.to_string()),
    })
}

/// Starting directory when the initiator names none: the account's home, or
/// `/` when a dropped account has no usable home (the same fallback a login
/// shell documents for an account whose passwd home is missing). `HOME` still
/// names the account's passwd home, so the exception is named here rather than
/// silently substituting the daemon's identity.
/// Why an exec was not started: the `l2-close` reason, and whether the
/// daemon's log says it too.
pub(crate) struct ExecRefused {
    pub(crate) err: String,
    pub(crate) say: bool,
}

/// From an `exec-open` to a running child: the program resolved on the
/// child's PATH, the account to run as and its environment, the working
/// directory, and the spawn. Blocking (it reads the disk and waits for the
/// child's exec): run on a blocking thread.
pub(crate) fn prepare_exec(
    process: &dyn ExecProcess,
    argv: &[String],
    explicit_env: &[(String, String)],
    cwd: Option<PathBuf>,
    tty: bool,
    shell_user: Option<&str>,
    log: &dyn LogSink,
) -> Result<Box<dyn ExecChild>, ExecRefused> {
    let quiet = |err: &str| ExecRefused { err: err.to_string(), say: false };
    let said = |err: String| ExecRefused { err, say: true };
    // argv[0] resolves on the PATH the child gets: an explicit `--env PATH`
    // when the initiator sent one, else the account's default.
    let explicit_path = explicit_env
        .iter()
        .rev()
        .find(|(k, _)| if cfg!(windows) { k.eq_ignore_ascii_case("PATH") } else { k == "PATH" })
        .map(|(_, v)| v.as_str());
    let resolved = match explicit_path {
        Some(path) => process.resolve_program_on(&argv[0], path),
        None => process.resolve_program(&argv[0]),
    };
    // The wording is wire contract (initiators map it to 127); the PATH
    // searched is the child's, see `resolve_program`.
    let program = resolved.ok_or_else(|| quiet("argv[0] not found on daemon PATH"))?;
    // tty/pty is a later slice: refuse loudly rather than silently serving
    // pipes to an initiator that is showing a terminal (wrong rendering, and
    // the user would blame the remote command, not the missing pty).
    if tty {
        return Err(quiet("tty not supported in this build"));
    }
    // --shell-user: the same account drop the PTY gets, or no exec at all.
    // Never the daemon user when an operator configured a lesser one.
    let plan = exec_spawn_plan(process, &program, &argv[1..], shell_user).map_err(said)?;
    let dropped = plan.run_as.is_some();
    let user = process.user_context(plan.run_as.as_deref()).map_err(said)?;
    let cwd = cwd.unwrap_or_else(|| default_exec_cwd(&user));
    if !cwd.is_dir() {
        // Fail closed: a requested directory that does not exist refuses
        // rather than silently running somewhere else.
        return Err(quiet("cwd does not exist"));
    }
    let account = process.account_environment();
    if cfg!(windows) {
        if let Err(why) = &account {
            log.debug(&format!(
                "l2: account environment unavailable ({why}); keeping the filtered Windows baseline"
            ));
        }
    }
    let env = build_env(process, explicit_env, &user, dropped, account).map_err(said)?;
    let spec = ExecSpawnSpec { program: plan.program, args: plan.args, cwd, env };
    crate::test_hooks::latmark("exec spawn");
    let spawned = process.spawn(spec).map_err(|e| quiet(&format!("spawn failed: {e}")));
    crate::test_hooks::latmark("exec spawned");
    spawned
}

fn default_exec_cwd(user: &ExecUserContext) -> PathBuf {
    user.home
        .is_dir()
        .then(|| user.home.clone())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// The child's environment: the account's own default, as sshd builds it,
/// never the daemon's process environment (`shell::user_env`). Windows with no
/// account block (a service-account daemon, an API failure) keeps the filtered
/// daemon baseline instead, and the caller logs why.
fn build_env(
    process: &dyn ExecProcess,
    explicit: &[(String, String)],
    user: &ExecUserContext,
    dropped: bool,
    account: Result<Vec<(String, String)>, String>,
) -> Result<Vec<(String, String)>, String> {
    let mut env = super::user_env::child_env(
        cfg!(windows),
        user,
        dropped,
        account,
        &process.daemon_environment(),
        explicit,
    )?;
    // Last, so an explicit `--env` cannot clear it.
    env.retain(|(k, _)| !k.eq_ignore_ascii_case(super::user_env::REMOTE_SESSION_ENV));
    // Its value names the serving daemon, so lockdown ends this daemon's
    // sessions and never another's on the same host.
    env.push((super::user_env::REMOTE_SESSION_ENV.to_string(), crate::served_procs::session_marker()));
    Ok(env)
}

/// Send `sig` to the session's whole tree (its own process group), or to the
/// leader alone where there are no groups.
fn deliver_signal(child: &mut dyn ExecChild, sig: TreeSignal) {
    let sent = child.signal_group(sig);
    if !sent && sig == TreeSignal::Kill {
        child.start_kill();
    }
}

/// Has the whole tree exited? Reaps the leader as it goes (a zombie leader
/// still counts as a member of its group), then asks about the group.
async fn tree_gone_within(child: &mut dyn ExecChild, within: std::time::Duration) -> bool {
    let end = tokio::time::Instant::now() + within;
    loop {
        let leader_done = matches!(child.try_wait(), Ok(Some(_)));
        if leader_done && !child.group_alive() {
            return true;
        }
        if tokio::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// The escalation ladder, starting at `first`: each step signals the whole
/// tree and waits up to [`TREE_GRACE`] for it to go; `Kill` always ends it.
fn ladder(first: TreeSignal) -> &'static [TreeSignal] {
    match first {
        TreeSignal::Kill => &[TreeSignal::Kill],
        TreeSignal::Terminate => &[TreeSignal::Terminate, TreeSignal::Kill],
        TreeSignal::Interrupt => &[
            TreeSignal::Interrupt,
            TreeSignal::Terminate,
            TreeSignal::Kill,
        ],
        TreeSignal::Hangup => &[TreeSignal::Hangup, TreeSignal::Terminate, TreeSignal::Kill],
    }
}

/// End a served exec whose initiator is gone (or whose access was revoked):
/// close the output read ends first, so a writer gets EPIPE/SIGPIPE at once
/// the way it would under a closed local pipe, then walk the signal ladder
/// over the whole process group until nothing of it is left.
async fn end_session_tree(
    child: &mut dyn ExecChild,
    readers: [&tokio::task::JoinHandle<u64>; 2],
    first: TreeSignal,
    first_already_sent: bool,
    why: &str,
    log: &dyn LogSink,
) -> Option<i32> {
    for r in readers {
        r.abort();
    }
    stop_session_tree(child, first, first_already_sent, why, log).await
}

/// Stop remaining group members without aborting output readers. A signalled
/// leader can exit before its descendants, which still hold the output pipes.
async fn stop_session_tree(
    child: &mut dyn ExecChild,
    first: TreeSignal,
    first_already_sent: bool,
    why: &str,
    log: &dyn LogSink,
) -> Option<i32> {
    let mut gone = false;
    for (step, &sig) in ladder(first).iter().enumerate() {
        // A signal the initiator forwarded moments ago is not sent twice: the
        // ladder only gives it its grace before the next, harder one. Sending
        // SIGHUP straight after a forwarded SIGINT killed a shell before its
        // INT trap could run.
        if !(step == 0 && first_already_sent) {
            deliver_signal(child, sig);
        }
        let wait = if sig == TreeSignal::Kill {
            std::time::Duration::from_secs(5)
        } else {
            TREE_GRACE
        };
        if tree_gone_within(child, wait).await {
            gone = true;
            break;
        }
    }
    let group = child
        .group_alive()
        .then(|| " (process group is still present)".to_string())
        .unwrap_or_default();
    if gone {
        log.say(&format!(
            "l2: exec ended: {why}; the remote command{group} was stopped"
        ));
    } else {
        log.critical(&format!(
            "l2: exec ended: {why}; the remote command{group} did not exit after SIGKILL"
        ));
    }
    match child.try_wait() {
        Ok(Some(exit)) => exit.wire_code(),
        _ => None,
    }
}

/// Session-scoped authz snapshot for mid-session revoke re-checks: the
/// verified device name (None when unverified, meaning nothing store-bound
/// to re-check), its identity device key for cert-revoke checks, and whether
/// the serving policy auto-allows it (static for the session). Resolved once
/// in [`handle_exec_open`]; the ticker below re-reads the STORE each tick.
#[derive(Clone)]
pub struct ExecSessionAuthz {
    pub terminal_scope: Option<crate::shell_gate::TerminalSessionScope>,
    pub dev_name: Option<String>,
    pub idev: Option<[u8; 32]>,
    /// When the grant that allowed this command ends (UTC seconds), if it does.
    pub ends: Option<u64>,
}

/// `ends` when it falls within [`crate::consent::WARN_BEFORE_END_SECS`] of
/// `now`; else None (no end, or later). Pure.
fn ends_soon(now: u64, ends: Option<u64>) -> Option<u64> {
    ends.filter(|t| *t > now && *t - now <= crate::consent::WARN_BEFORE_END_SECS)
}

/// Claim an approved run and put it in the signed history, off the async
/// threads (both write to disk).
async fn take_run(
    host: &Arc<dyn HostServices>,
    run: &crate::approved_run::Approved,
    asker: [u8; 32],
) -> Result<crate::approved_run::Record, String> {
    let dir = host.config_dir();
    let now = host.now_secs();
    let (host, run) = (host.clone(), run.clone());
    let failed = |e: String| format!("the run could not be recorded, so it was not started: {e}");
    let written = crate::sim_rt::run_blocking(move || {
        let record = crate::approved_run::claim_blocking(&dir, &run, &asker, now)?;
        record_history(&host, &dir, &crate::approved_run::history_line(&run), asker, now).map_err(|e| failed(e.to_string()))?;
        Ok(record)
    })
    .await;
    written.unwrap_or_else(|e| Err(failed(e.to_string())))
}

/// The run in this device's signed history, under the asker's key.
fn record_history(
    host: &Arc<dyn HostServices>,
    dir: &std::path::Path,
    line: &str,
    asker: [u8; 32],
    now: u64,
) -> anyhow::Result<()> {
    let me = host.device_pubkey_bytes().ok_or_else(|| anyhow::anyhow!("no identity"))?;
    let mut ps = crate::access_store::PersistentAccessStore::open(dir)?;
    let mut unsigned = None;
    ps.append_history(&me, now, asker, line, "allowed", |m| match host.device_sign_bytes(m) {
        Ok(sig) => sig.to_vec(),
        Err(e) => {
            unsigned = Some(e);
            Vec::new()
        }
    })?;
    unsigned.map_or(Ok(()), |e| Err(anyhow::anyhow!("signing failed: {e}")))
}

/// Serve one accepted exec open: spawn argv[] directly (NO shell, NO login
/// shell -- that path does not exist here), pump stdout and stderr to their
/// separate stream channels, feed stdin from the registered pipe, and on child
/// exit send the exec-close payload and clean up. One-shot by design: unlike a
/// PTY session there is nothing persistent, so there is nothing to reattach.
#[allow(clippy::too_many_arguments)]
pub async fn serve_exec(
    t: Arc<dyn Transport>,
    mux: Arc<l2::Mux>,
    sid: u32,
    req: ExecOpen,
    stdin_rx: mpsc::Receiver<Option<bytes::Bytes>>,
    exec_ctl: mpsc::Receiver<ExecCtl>,
    authz: ExecSessionAuthz,
    shell_user: Option<String>,
    process: Arc<dyn ExecProcess>,
    host: Arc<dyn HostServices>,
    log: Arc<dyn LogSink>,
) {
    // stderr rides the initiator-allocated `err_sid` from the open frame
    // (same value the initiator registered before sending): allocating a
    // second sid here would name a stream nobody listens on.
    let err_sid = req.err_sid;
    // Everything between the open and a running child reads the disk (the
    // program's resolution on PATH, the account's records and home, the
    // spawn itself, which waits for the child's exec): on a blocking thread,
    // never a runtime worker. A disk whose journal is behind held a worker
    // here for 323 ms on a CI runner, and every task that worker owed waited.
    // An approved run is taken before anything is spawned, and only once.
    let mut record = match req.approved.as_ref() {
        None => None,
        Some((run, asker)) => match take_run(&host, run, *asker).await {
            Ok(record) => Some(record),
            Err(why) => {
                log.say(&format!("l2: run refused: {why}"));
                let _ = t.send_control(&crate::shell::admit::run_refusal(why).close_frame(sid)).await;
                return;
            }
        },
    };
    let prepared = {
        let process = process.clone();
        let argv = req.argv.clone();
        let env = req.env.clone();
        let cwd = req.cwd.clone();
        let tty = req.tty;
        let shell_user = shell_user.clone();
        let log = log.clone();
        tokio::task::spawn_blocking(move || {
            prepare_exec(process.as_ref(), &argv, &env, cwd, tty, shell_user.as_deref(), log.as_ref())
        })
        .await
        .unwrap_or_else(|e| Err(ExecRefused { err: format!("spawn failed: {e}"), say: false }))
    };
    let mut child = match prepared {
        Ok(child) => child,
        Err(refused) => {
            if refused.say {
                log.say(&format!("l2: {}", refused.err));
            }
            let _ = t
                .send_control(&json!({ "type": "l2-close", "sid": sid, "err": refused.err }))
                .await;
            return;
        }
    };
    let mut ack = json!({ "type": "exec-open-ack", "sid": sid, "out": sid, "err": err_sid });
    // A grant that ends within the warning window says when, so the requester
    // hears it before it lands (#881). Additive: an older initiator ignores it.
    if let Some(end) = ends_soon(host.now_secs(), authz.ends) {
        ack["ends"] = json!(end);
    }
    let _ = t.send_control(&ack).await;
    let stdout = match child.take_stdout() {
        Some(s) => s,
        None => {
            let _ = t
                .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "no stdout pipe" }))
                .await;
            return;
        }
    };
    let stderr = match child.take_stderr() {
        Some(s) => s,
        None => {
            let _ = t
                .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "no stderr pipe" }))
                .await;
            return;
        }
    };
    let mut stdin = match child.take_stdin() {
        Some(s) => Some(s),
        None => {
            let _ = t
                .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "no stdin pipe" }))
                .await;
            return;
        }
    };
    let mut stdin_rx = stdin_rx;
    // Pump tasks report bytes SENT: the close carries both counts so the
    // initiator can drain stragglers deterministically (a fast-exiting child
    // can beat its own tail frames -- close travels control, bytes travel
    // frames -- and breaking on close would truncate output, observed live
    // as a missing 8 KiB tail with rc=0).
    // An initiator that announced a window paces the output with grants; one
    // that did not is served unpaced, exactly as before.
    let (out_gate, err_gate) = match req.window {
        Some(window) => {
            let credit = mux.register_exec_credit(sid).await;
            let idle = req
                .alive_ms
                .map(alive_deadline)
                .unwrap_or(std::time::Duration::from_secs(60));
            let gate = |stderr| OutputGate {
                credit: credit.clone(),
                stderr,
                window,
                idle,
                frames: 0,
            };
            (Some(gate(false)), Some(gate(true)))
        }
        None => (None, None),
    };
    let t_out = t.clone();
    let out_task = tokio::spawn(pump_output(stdout, t_out, sid, out_gate));
    let t_err = t.clone();
    let err_task = tokio::spawn(pump_output(stderr, t_err, err_sid, err_gate));
    // Every exit below awaits or aborts both pumps; this guard covers an unwind
    // out of the recheck, which would otherwise leave them detached.
    let _pumps = crate::l2::mux::AbortOnDrop(vec![out_task.abort_handle(), err_task.abort_handle()]);
    // Revoke re-check (pty precedent): a dedicated ticker at the shared
    // interval re-asks the gate while the child runs. A peer revoked
    // mid-session -- certificate OR shell grant -- loses the live exec.
    let mut revoke_ticker = tokio::time::interval(host.revoke_recheck_interval());
    revoke_ticker.tick().await; // consume the immediate first tick
    // Counted until it ends, so turning lockdown on can wait for it; the
    // recheck below also wakes at once when lockdown begins.
    let mut served = crate::access_gate::ServedSession::begin();
                                // Liveness of the INITIATOR, not only of the link. A client killed with
                                // SIGKILL, or one whose host vanished, sends no close, and its link can
                                // look alive for a long time after (the transport's own idle timeout, or
                                // never, when the link is shared). Observed: `exec beta -- sleep 300`
                                // killed locally left the sleep running for the full five minutes. An
                                // initiator that announces heartbeats (`alive_ms` in its open) is held to
                                // them; any initiator is held to its link.
    let heartbeat_deadline = req.alive_ms.map(alive_deadline);
    let mut last_heard = tokio::time::Instant::now();
    let mut liveness = tokio::time::interval(LIVENESS_TICK);
    liveness.tick().await;
    let mut exec_ctl = exec_ctl;
    let mut exec_ctl_open = true;
    // The last signal the initiator forwarded, so the close that follows it
    // gives that signal its grace instead of sending SIGHUP on top of it.
    let mut forwarded: Option<TreeSignal> = None;
    // stdin: chunks in, EOF shuts the child's write-half (it may still produce
    // output -- EOF is non-terminal, same rule as the pty pumps). Channel
    // death (link gone) kills the child: nobody is left to report to, and an
    // orphaned child outliving its link is a resource leak with a trust tail.
    loop {
        tokio::select! {
            status = child.wait() => {
                crate::test_hooks::latmark("exec child-exited");
                if forwarded.is_some() && child.group_alive() {
                    // The leader's INT trap may have exited while a background
                    // child ignored INT. End that child BEFORE waiting for pipe
                    // EOF, or the output drain prevents us handling l2-close.
                    // Preserve both the leader's status and already-written tail.
                    stop_session_tree(
                        child.as_mut(), TreeSignal::Terminate, false,
                        "signalled command exited with descendants", log.as_ref(),
                    ).await;
                }
                let out_bytes = out_task.await.unwrap_or(0);
                let err_bytes = err_task.await.unwrap_or(0);
                crate::test_hooks::latmark("exec output-drained");
                let mut close = json!({ "type": "exec-close", "sid": sid, "out_bytes": out_bytes, "err_bytes": err_bytes });
                if let Ok(exit) = status {
                    if let Some(code) = exit.wire_code() {
                        close["status"] = json!(code);
                        if let Some(r) = record.as_mut() {
                            r.status = Some(code);
                        }
                    }
                }
                if let Err(e) = t.send_control(&close).await {
                    // The close is the only other way the initiator learns the session finished,
                    // so when it cannot be delivered the streams have to END on the wire instead.
                    // An EMPTY payload is the mux's pipe-end sentinel (`on_frame` maps it to
                    // None), which is the same mechanism stdin EOF uses, and the initiator's
                    // closed-pipe arm reads it as a terminal end without an exit status rather
                    // than waiting forever for a frame that will never be actioned.
                    // A close that never arrives leaves the initiator in a select with nothing
                    // left to select: this file already documents that hazard class a few lines
                    // above, for a different early break ("hanging the initiator"). The old
                    // `let _ =` made a LOST close indistinguishable from a delivered one, so the
                    // acceptor believed it had reported the exit while the initiator never heard
                    // it and the only artifact was silence. Say so instead.
                    log.say(&format!(
                        "tunlion: could not deliver exec-close for sid {sid}: {e}; the initiator will not learn the exit status"
                    ));
                }
                // THE END OF THE STREAM IS SIGNALLED UNCONDITIONALLY, and that is the correction
                // this fix carries: the sentinel was inside the error branch, so it fired only
                // when the close send FAILED. The observed run is the case where the send
                // returns Ok and the frame is still not acted on downstream, which left the
                // initiator waiting with nothing to observe -- the `fs.out`/`fs.done` evidence
                // from the gate, and the reason commit 5 did not remove the hang.
                //
                // An EMPTY payload is the mux's pipe-end convention (`on_frame` maps it to
                // None, and `exec_send` already uses it for stdin EOF), so these two frames are
                // how a stream's end reaches its reader whether or not the status frame made
                // it. Sent after the close attempt so the normal path still exits on the STATUS.
                // AND THE SEND'S OUTCOME IS OBSERVED, because the previous attempt discarded it
                // and therefore could not tell whether the end was emitted at all -- the same
                // discarded-error shape this file's close path already carries a fix for. If
                // these fail, the initiator cannot have observed an end, and the next run says so
                // instead of leaving "emitted but unseen" and "never emitted" indistinguishable.
                if let Err(e) = t.send_frame(sid, 0, &[]).await {
                    log.say(&format!(
                        "tunlion: could not signal the end of exec stream sid {sid}: {e}"
                    ));
                }
                if let Err(e) = t.send_frame(err_sid, 0, &[]).await {
                    log.say(&format!(
                        "tunlion: could not signal the end of exec stream sid {err_sid}: {e}"
                    ));
                }
                // THE CONTROL CHANNEL CARRIES THE END TOO, because the data-frame sentinel does
                // not reach the peer -- an empty frame is not forwarded, which is its own claim
                // and filed separately. `l2-close` demonstrably delivers: the peer's `on_close`
                // records the reason and calls `drop_stream`, whose own comment says that
                // dropping the pipe's sender is what closes it, so the consumer's `recv()`
                // returns None and its select bails with a name instead of waiting. Sent AFTER
                // the close attempt and on the SAME ordered control channel, so the normal path
                // still exits on the STATUS and this is only what the wedged path sees.
                for s in [sid, err_sid] {
                    let _ = t.send_control(&json!({
                        "type": "l2-close",
                        "sid": s,
                        "err": "exec session ended without a delivered exit status",
                    }))
                    .await;
                }
                mux.drop_stream(sid).await;
                mux.drop_stream(err_sid).await;
                return;
            }
            chunk = stdin_rx.recv() => {
                // on_frame maps a real empty payload to inner None (stdin
                // EOF) and reserves Some(empty) as a liveness marker, so:
                // inner None shuts the child's write-half but keeps waiting
                // for its output and exit -- EOF is non-terminal, same rule
                // as the pty pumps. Outer None is channel death (link gone):
                // kill the child rather than orphaning it with a trust tail
                // past its link's death.
                match chunk {
                    Some(Some(bytes)) => {
                        if let Some(s) = stdin.as_mut() {
                            if s.write_all(&bytes).await.is_err() {
                                // Write error (child gone or pipe broken): treat
                                // as EOF -- drop the write end and CONTINUE.
                                // break here would skip child.wait() AND the
                                // exec-close, hanging the initiator (yes |
                                // exec -- head -1). Only child.wait() (exit)
                                // or channel death (link gone) ends the loop.
                                stdin.take();
                            }
                        }
                    }
                    Some(None) => {
                        // EOF: CLOSE (drop) the write end. shutdown() is a
                        // socket operation and silently no-ops on a pipe --
                        // observed live: the daemon still held the write fd
                        // open after shutdown(), the child starved forever
                        // in pipe_wait_readable. EOF stays non-terminal: the
                        // loop keeps waiting for output and exit.
                        stdin.take();
                    }
                    None => {
                        // The initiator closed the session (its l2-close: it
                        // was interrupted, its output went away, or it quit),
                        // or the link carrying it was torn down. Nobody is
                        // left to report to: end the whole tree, gently first.
                        // A Ctrl-C the initiator forwarded just before its
                        // close may still be queued: it goes first, so the
                        // command sees the signal its user sent.
                        let (mut first, mut already_sent) = match forwarded {
                            Some(sig) => (sig, true),
                            None => (TreeSignal::Hangup, false),
                        };
                        while let Ok(m) = exec_ctl.try_recv() {
                            if let ExecCtl::Signal(sig) = m {
                                first = sig;
                                already_sent = false;
                            }
                        }
                        let status = end_session_tree(
                            &mut *child,
                            [&out_task, &err_task],
                            first,
                            already_sent,
                            "the initiator closed the session",
                            log.as_ref(),
                        )
                        .await;
                        // An initiator that closed on purpose may still be
                        // listening for a moment: tell it the tree is gone,
                        // with the status it ended on (128+signal).
                        let mut close = json!({ "type": "exec-close", "sid": sid, "ended": "initiator-closed" });
                        if let Some(code) = status {
                            close["status"] = json!(code);
                        }
                        let _ = t.send_control(&close).await;
                        mux.drop_stream(sid).await;
                        mux.drop_stream(err_sid).await;
                        return;
                    }
                }
            }
            ctl = exec_ctl.recv(), if exec_ctl_open => match ctl {
                Some(ExecCtl::Alive) => last_heard = tokio::time::Instant::now(),
                Some(ExecCtl::Signal(sig)) => {
                    // The initiator's user pressed Ctrl-C (or it was asked to
                    // stop): the remote tree gets the same signal, now. Its
                    // l2-close follows and ends whatever ignores it.
                    last_heard = tokio::time::Instant::now();
                    deliver_signal(&mut *child, sig);
                    forwarded = Some(sig);
                }
                // The stream was dropped; the stdin arm sees it too and ends
                // the session, so stop polling a closed channel.
                None => exec_ctl_open = false,
            },
            _ = liveness.tick() => {
                let silent = heartbeat_deadline.is_some_and(|d| last_heard.elapsed() >= d);
                let link_gone = t.is_dead() || !t.is_alive();
                if silent || link_gone {
                    let why = if link_gone {
                        "the link to the initiator died"
                    } else {
                        "the initiator stopped answering"
                    };
                    end_session_tree(
                        &mut *child,
                        [&out_task, &err_task],
                        TreeSignal::Hangup,
                        false,
                        why,
                        log.as_ref(),
                    )
                    .await;
                    mux.drop_stream(sid).await;
                    mux.drop_stream(err_sid).await;
                    return;
                }
            }
            _ = served.tick_or_lockdown(&mut revoke_ticker) => {
                // Re-ask the gate. Cert revoke is re-read from the store
                // each tick; the shell grant is re-read the same way (the
                // policy half is static per session). Either way the peer
                // loses the live exec: kill the child and close with the
                // revoked reason, so the initiator surfaces nonzero with a
                // reason instead of hanging or rendering a clean exit.
                // Revocation and the delegated deadline, from the one live
                // re-check every serving loop shares.
                // The engine no longer allows this terminal's device a shell.
                // Asked off the async threads (the store wait is bounded,
                // but must not hold a worker).
                let withdrawn = match authz.terminal_scope.as_ref() {
                    Some(scope) => scope.withdrawn_off_thread(host.clone()).await,
                    None => None,
                };
                // The record's half and the engine's half, composed once.
                // Only a WITHDRAWN grant may read as one that ended on
                // schedule; a narrowed ceiling or a lapsed certificate keeps
                // the revoked reason (#881 review).
                if let Some(end) = crate::liveness::session_end(host.as_ref(), authz.idev.as_ref(), withdrawn) {
                    let cut = end.cut.clone();
                    let reason = end.reason.clone();
                    if matches!(&cut, Some(c) if c.cause == crate::host::LiveCutCause::Expired) {
                        log.critical("exec: peer access expired, closing live session");
                    } else if end.ended_at.is_some() {
                        log.critical("exec: the owner's grant for this peer ended, closing live session");
                        if let Some(line) = authz.dev_name.as_deref().and_then(|n| {
                            crate::refusal::ended_log_for(n, &reason, host.now_secs())
                        }) {
                            log.say(&line);
                        }
                    } else if matches!(&cut, Some(c) if c.cause == crate::host::LiveCutCause::Forgotten) {
                        log.critical("exec: peer forgotten, closing live session");
                    } else {
                        log.critical("exec: peer access revoked, closing live session");
                    }
                    // Revocation is immediate: the whole tree, no grace.
                    end_session_tree(
                        &mut *child,
                        [&out_task, &err_task],
                        TreeSignal::Kill,
                        false,
                        "peer access revoked",
                        log.as_ref(),
                    )
                    .await;
                    // Test hook (gate proof, compiled out of release builds): close
                    // the link BEFORE the cut message, the order a racing close
                    // produces, so the initiator's handling of that order is gated
                    // deterministically (cli/tests/expiry-race-gates.sh).
                    if process.test_expiry_close_first() && end.is_expiry() {
                        log.critical("test hook: expiry closes the link before the cut message");
                        t.force_close();
                        mux.drop_stream(sid).await;
                        mux.drop_stream(err_sid).await;
                        return;
                    }
                    // Typed, so the initiator prints the cause and its remedy
                    // without reading the sentence: the code is the end's own.
                    let mut close = end.close_frame(sid);
                    if let Some(name) = authz.dev_name.as_deref() {
                        close["as"] = json!(name);
                    }
                    if matches!(&cut, Some(c) if c.cause == crate::host::LiveCutCause::Forgotten) {
                        let r = Refusal::new(Code::Unrecognized, authz.dev_name.clone());
                        r.annotate(&mut close);
                    }
                    if matches!(&cut, Some(c) if c.cause == crate::host::LiveCutCause::Expired) {
                        // The host carries the invitation end as a typed fact.
                        let at = cut.as_ref().and_then(|c| c.expires_at);
                        let r = match at {
                            Some(at) => Refusal::expired(
                                at,
                                authz.dev_name.clone(),
                                authz.idev.as_ref().and_then(|p| host.reinvite_for(p)),
                            ),
                            None => Refusal::new(Code::Expired, authz.dev_name.clone()),
                        };
                        r.annotate(&mut close);
                    }
                    let _ = t.send_control(&close).await;
                    mux.drop_stream(sid).await;
                    mux.drop_stream(err_sid).await;
                    return;
                }
            }
        }
    }
}

async fn pump_output(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    t: Arc<dyn Transport>,
    sid: u32,
    mut gate: Option<OutputGate>,
) -> u64 {
    // The window counts FRAMES, so the bytes it keeps in flight scale with the
    // frame size: 64 KiB reads (a full Linux pipe buffer) let a window of
    // EXEC_OUTPUT_WINDOW frames cover a long-RTT link, where 8 KiB reads would
    // cap a paced stream at a few MB per round trip. Still chunked to the
    // link's own payload bound below.
    let mut buf = vec![0u8; 64 * 1024];
    let mut sent: u64 = 0;
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let cap = t.max_payload().max(1);
                for chunk in buf[..n].chunks(cap) {
                    if let Some(g) = gate.as_mut() {
                        if !g.wait_for_room().await {
                            // The initiator went away (its stream was
                            // dropped, or it stopped answering while
                            // holding the window shut): nobody is left to
                            // read. Report what was SENT, never more.
                            return sent;
                        }
                    }
                    if t.send_frame(sid, 0, chunk).await.is_err() {
                        return sent;
                    }
                    sent += chunk.len() as u64;
                    if let Some(g) = gate.as_mut() {
                        g.frames += 1;
                    }
                }
            }
        }
    }
    sent
}

/// The acceptor half of exec output flow control (see
/// [`crate::shell::exec::EXEC_OUTPUT_WINDOW`]): one output stream may have at
/// most `window` frames in flight beyond what the initiator says it consumed.
/// A reader slower than the link therefore slows the COMMAND (its pipe fills
/// and it blocks on write, as it would locally) instead of overflowing the
/// initiator's bounded pipe and resetting the stream.
struct OutputGate {
    credit: tokio::sync::watch::Receiver<(u64, u64)>,
    stderr: bool,
    window: u64,
    /// Longest wait with NO word from the initiator (a grant or a heartbeat
    /// restating one) before it is treated as gone. A slow reader still
    /// heartbeats, so slowness alone never trips this.
    idle: std::time::Duration,
    frames: u64,
}

impl OutputGate {
    /// Wait until one more frame fits in the window. False when the
    /// initiator is gone: the stream was dropped, or it said nothing at all
    /// for `idle`.
    async fn wait_for_room(&mut self) -> bool {
        loop {
            let consumed = {
                let (o, e) = *self.credit.borrow_and_update();
                if self.stderr { e } else { o }
            };
            if self.frames < consumed.saturating_add(self.window) {
                return true;
            }
            match tokio::time::timeout(self.idle, self.credit.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return false,
            }
        }
    }
}

/// Handle one `exec-open` frame: admission, then register, ack, serve. Sends
/// its own replies (ack/close/deny) and returns. The admission endpoint owns
/// the serving guard, frame validation and the gate; this function owns the
/// caller's mux, capacity/collision rules and the detached [`serve_exec`].
#[allow(clippy::too_many_arguments)]
pub async fn handle_exec_open(
    conn: &mut Conn,
    pid: &str,
    v: &Value,
    shell_user: &Option<String>,
    l2_muxes: &mut HashMap<String, Arc<l2::Mux>>,
    serving: bool,
    parked: &mut Vec<ParkedOpen>,
    process: Arc<dyn ExecProcess>,
) -> bool {
    let admission = admit_exec_open(
        conn,
        pid,
        v,
        &ShellAdmissionConfig { serving },
        shell_user,
        &|account| process.user_context(Some(account)).ok().and_then(|c| c.uid),
    )
    .await;
    let (login, t, sid, device, device_pub, until, req) = match admission {
        ShellAdmission::Admitted {
            login,
            transport,
            sid,
            device,
            device_pub,
            until,
            plan,
        } => (login, transport, sid, device, device_pub, until, plan),
        ShellAdmission::Ignored => return false,
        ShellAdmission::Denied(d) => {
            let reason = d.reason.clone();
            let host = conn.host.clone();
            // Settle-then-evaluate: the verdict may rest on stale (unproven)
            // identity. Park for re-drive on proof when the deny is
            // attributable to it; otherwise the live verdict stands.
            let known = |p: &[u8; 32]| host.device_key_known(p);
            let revoked = |p: &[u8; 32]| host.cert_revoked_for(Some(p));
            let delegated = |p: &[u8; 32]| crate::recv::dispatch::park::delegated_expired(&*host, p);
            if d.refusal.code != crate::refusal::Code::StaleCert
                && park_on_deny(
                    &known,
                    &revoked,
                    &delegated,
                    host.gate_settle_ms(),
                    parked,
                    conn,
                    pid,
                    ParkKind::Exec,
                    &d.transport,
                    d.sid,
                    v,
                    &reason,
                    d.engine,
                )
                .await
            {
                return false;
            }
            conn.log.say(&format!("l2: exec refused: {reason}"));
            if let Some(line) = d.device.as_deref().and_then(|n| {
                crate::refusal::ended_log_for(n, &reason, conn.host.now_secs())
            }) {
                conn.log.say(&line);
            }
            // An access request is filed only when this open ASKS (the asker
            // chose to); a plain refusal reports the newest one, if any. Keyed
            // by the verified petname, never the raw pid.
            let mut d = d;
            crate::shell::off::attach_request(conn.host.as_ref(), &mut d.refusal, d.device_pub, Some(v), "shell");
            let refusal = match d.refusal.code {
                Code::Expired => {
                    let mut r = d.refusal;
                    if r.reinvite.is_none() {
                        r.reinvite = d.device_pub.as_ref().and_then(|p| host.reinvite_for(p));
                    }
                    r
                }
                _ => d.refusal,
            };
            let _ = d.transport.send_control(&refusal.close_frame(d.sid)).await;
            return false;
        }
    };
    // The shared mux is created only AFTER admission, so a refused exec no
    // longer leaves an empty per-peer entry behind.
    let mux = l2::mux_for_link(l2_muxes, pid, &t, conn.host.clone(), &conn.log).await;
    // H-1 (DoS): refuse over the per-link stream cap BEFORE spawning, same as
    // pty-open -- a hostile paired device must not flood exec opens.
    crate::test_hooks::latmark("exec open-mux");
    if mux.at_stream_cap().await {
        conn.log
            .say("l2: exec refused: too many streams on this link");
        let _ = t
            .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "too many streams" }))
            .await;
        return false;
    }
    // Collision-safe: refuse (don't displace) an already-live sid.
    let Some(stdin_rx) = mux.register_stream(sid).await else {
        conn.log
            .say(&format!("l2: exec refused: sid {sid:#x} in use"));
        let _ = t
            .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "sid in use" }))
            .await;
        return false;
    };
    // Heartbeats and forwarded signals from the initiator, for this sid only.
    let exec_ctl = mux.register_exec_ctl(sid).await;
    crate::test_hooks::latmark("exec open-registered");
    // Serve DETACHED: awaiting the session inline would park the daemon's
    // single recv loop for its whole lifetime, so no inbound data frame
    // could ever be dispatched while a session runs (stdin starves, the
    // child never exits, every later open hangs behind the parked loop --
    // observed live as hung stdin sessions wedging the acceptor). The pty
    // path spawns its session pumps for exactly this reason; validation,
    // gating and registration above already ran in-hook, so the detached
    // task owns only owned values from here. The revoke ticker needs the
    // same authz context, resolved once here (re-reads the store per tick).
    let dev_name = device;
    let idev = device_pub;
    let authz = ExecSessionAuthz {
        terminal_scope: Some(match req.run {
            Some(_) => crate::shell_gate::TerminalSessionScope::capture_run(conn, pid),
            None => crate::shell_gate::TerminalSessionScope::capture(conn, pid),
        }),
        dev_name,
        idev,
        ends: until,
    };
    let host = conn.host.clone();
    let log = conn.log.clone();
    // The session rides a frame gate on the path it was opened on, the way a
    // warm send does: while it runs, a path that replaces this one (a direct
    // path adopted in place) keeps the old one draining and moves the session
    // at a frame boundary (`warm_send::hand_off_sessions`). On the bare
    // transport the session counted as nothing riding: the replaced path was
    // released at once, what still arrived on it was dropped as stale, and it
    // closed under the command.
    let t: Arc<dyn Transport> = crate::l2::warm_send::gate_for(pid, t);
    tokio::spawn(serve_exec(
        t,
        mux,
        sid,
        req,
        stdin_rx,
        exec_ctl,
        authz,
        login.drop_to(),
        process,
        host,
        log,
    ));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::VecLog;
    use crate::l2::L2_SID_BASE;
    use crate::shell::exec::ExecExit;
    use serde_json::json;
    use std::io;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    const SID: u32 = L2_SID_BASE + 1;
    const ERR_SID: u32 = L2_SID_BASE + 2;

    #[cfg(windows)]
    use std::os::windows::process::CommandExt;

    // The Windows acceptance test is a console process too; keep its child
    // from flashing a window when a developer runs the suite interactively.
    #[cfg(windows)]
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn env_value<'a>(env: &'a [(String, String)], name: &str) -> Option<&'a str> {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn env_value_exact<'a>(env: &'a [(String, String)], name: &str) -> Option<&'a str> {
        env.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    fn env_name_count(env: &[(String, String)], name: &str) -> usize {
        env.iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    }

    // A transport that records control messages and stream frames in order.
    #[derive(Default)]
    struct FakeTransport {
        controls: Mutex<Vec<Value>>,
        frames: Mutex<Vec<(u32, Vec<u8>)>>,
        dead: std::sync::atomic::AtomicBool,
    }

    impl FakeTransport {
        fn controls(&self) -> Vec<Value> {
            self.controls.lock().unwrap().clone()
        }
        fn frames(&self) -> Vec<(u32, Vec<u8>)> {
            self.frames.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl Transport for FakeTransport {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, sid: u32, _offset: u64, payload: &[u8]) -> anyhow::Result<()> {
            self.frames.lock().unwrap().push((sid, payload.to_vec()));
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            4
        }
        fn is_alive(&self) -> bool {
            !self.dead.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn is_dead(&self) -> bool {
            self.dead.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    struct BytesReader {
        bytes: Vec<u8>,
        at: usize,
    }

    impl AsyncRead for BytesReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.at >= self.bytes.len() {
                return Poll::Ready(Ok(()));
            }
            let n = (self.bytes.len() - self.at).min(buf.remaining());
            let start = self.at;
            let end = start + n;
            buf.put_slice(&self.bytes[start..end]);
            self.at = end;
            Poll::Ready(Ok(()))
        }
    }

    /// A deterministic child: scripted streams, one exit, recorded signals.
    struct FakeChild {
        stdin: Option<Box<dyn tokio::io::AsyncWrite + Unpin + Send>>,
        stdout: Option<Box<dyn AsyncRead + Unpin + Send>>,
        stderr: Option<Box<dyn AsyncRead + Unpin + Send>>,
        exit: ExecExit,
        alive: bool,
        group_stops_on_terminate: bool,
        signals: Arc<Mutex<Vec<TreeSignal>>>,
    }

    impl FakeChild {
        fn new(stdout: &[u8], stderr: &[u8], exit: ExecExit) -> Self {
            Self {
                stdin: Some(Box::new(tokio::io::sink())),
                stdout: Some(Box::new(BytesReader {
                    bytes: stdout.to_vec(),
                    at: 0,
                })),
                stderr: Some(Box::new(BytesReader {
                    bytes: stderr.to_vec(),
                    at: 0,
                })),
                exit,
                alive: true,
                group_stops_on_terminate: false,
                signals: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[async_trait::async_trait]
    impl ExecChild for FakeChild {
        fn take_stdin(&mut self) -> Option<Box<dyn tokio::io::AsyncWrite + Unpin + Send>> {
            self.stdin.take()
        }
        fn take_stdout(&mut self) -> Option<Box<dyn AsyncRead + Unpin + Send>> {
            self.stdout.take()
        }
        fn take_stderr(&mut self) -> Option<Box<dyn AsyncRead + Unpin + Send>> {
            self.stderr.take()
        }
        async fn wait(&mut self) -> io::Result<ExecExit> {
            Ok(self.exit)
        }
        fn try_wait(&mut self) -> io::Result<Option<ExecExit>> {
            Ok(Some(self.exit))
        }
        fn start_kill(&mut self) {
            self.alive = false;
        }
        fn signal_group(&self, sig: TreeSignal) -> bool {
            self.signals.lock().unwrap().push(sig);
            true
        }
        fn group_alive(&self) -> bool {
            self.alive && !(self.group_stops_on_terminate
                && self.signals.lock().unwrap().iter().any(|sig| {
                    matches!(sig, TreeSignal::Terminate | TreeSignal::Kill)
                }))
        }
    }

    #[tokio::test]
    async fn exited_signal_trap_does_not_leave_a_child_holding_output_open() {
        let mut child = FakeChild::new(b"tail", b"", ExecExit { code: Some(130), signal: None });
        child.group_stops_on_terminate = true;
        assert_eq!(child.wait().await.unwrap().wire_code(), Some(130));
        assert!(child.group_alive(), "leader exit is not group exit");
        let status = stop_session_tree(
            &mut child, TreeSignal::Terminate, false,
            "signalled command exited with descendants", &crate::host::NoLog,
        ).await;
        assert_eq!(status, Some(130));
        assert!(!child.group_alive());
        assert_eq!(*child.signals.lock().unwrap(), vec![TreeSignal::Terminate]);
        let mut output = Vec::new();
        child.take_stdout().unwrap().read_to_end(&mut output).await.unwrap();
        assert_eq!(output, b"tail", "cleanup must not abort the output reader");
    }

    /// A process primitive with scripted facts and a captured spawn request.
    struct FakeProcess {
        program: Option<PathBuf>,
        daemon_env: Vec<(String, String)>,
        context: ExecUserContext,
        target_context: Result<ExecUserContext, String>,
        user_drop: Result<Vec<String>, String>,
        child: Mutex<Option<FakeChild>>,
        spawned: Mutex<Option<ExecSpawnSpec>>,
    }

    impl FakeProcess {
        fn new(child: FakeChild) -> Self {
            let home = std::env::temp_dir();
            Self {
                program: Some(PathBuf::from("/bin/echo")),
                daemon_env: vec![
                    ("TERM".into(), "xterm".into()),
                    ("LC_ALL".into(), "C".into()),
                    ("SECRET".into(), "nope".into()),
                ],
                context: ExecUserContext {
                    name: "daemon".into(),
                    home: home.clone(),
                    shell: Some("/bin/sh".into()),
                    uid: Some(1000),
                },
                target_context: Ok(ExecUserContext {
                    name: "target".into(),
                    home,
                    shell: Some("/bin/sh".into()),
                    uid: Some(1001),
                }),
                user_drop: Err("no drop here".into()),
                child: Mutex::new(Some(child)),
                spawned: Mutex::new(None),
            }
        }
        fn spawned(&self) -> Option<ExecSpawnSpec> {
            self.spawned.lock().unwrap().clone()
        }
    }

    impl ExecProcess for FakeProcess {
        fn resolve_program(&self, _program: &str) -> Option<PathBuf> {
            self.program.clone()
        }
        fn daemon_environment(&self) -> Vec<(String, String)> {
            self.daemon_env.clone()
        }
        fn account_environment(&self) -> Result<Vec<(String, String)>, String> {
            Ok(vec![("LC_ALL".into(), "C".into())])
        }
        fn user_context(&self, user: Option<&str>) -> Result<ExecUserContext, String> {
            match user {
                None => Ok(self.context.clone()),
                Some(_) => self.target_context.clone(),
            }
        }
        fn user_drop_argv(
            &self,
            _program: &Path,
            _args: &[String],
            _user: &str,
        ) -> Result<Vec<String>, String> {
            self.user_drop.clone()
        }
        fn spawn(&self, spec: ExecSpawnSpec) -> Result<Box<dyn ExecChild>, String> {
            *self.spawned.lock().unwrap() = Some(spec);
            self.child
                .lock()
                .unwrap()
                .take()
                .map(|c| Box::new(c) as Box<dyn ExecChild>)
                .ok_or_else(|| "spawned twice".into())
        }
    }

    fn request() -> ExecOpen {
        ExecOpen {
            run: None,
            approved: None,
            argv: vec!["echo".into(), "my dir/with spaces".into(), "*.log".into()],
            cwd: Some(std::env::temp_dir()),
            env: vec![
                ("FOO".into(), "bar".into()),
                ("TERM".into(), "explicit".into()),
            ],
            tty: false,
            err_sid: ERR_SID,
            alive_ms: None,
            window: None,
        }
    }

    fn host() -> Arc<dyn HostServices> {
        Arc::new(crate::host::NoHost)
    }

    async fn serve(
        process: Arc<FakeProcess>,
        t: Arc<FakeTransport>,
        req: ExecOpen,
    ) -> Result<(), tokio::time::error::Elapsed> {
        serve_with_user(process, t, req, None).await
    }

    async fn serve_with_user(
        process: Arc<FakeProcess>,
        t: Arc<FakeTransport>,
        req: ExecOpen,
        shell_user: Option<&str>,
    ) -> Result<(), tokio::time::error::Elapsed> {
        let mux = l2::Mux::new(t.clone(), host());
        let (_stdin_tx, stdin_rx) = mpsc::channel(1);
        let (_ctl_tx, ctl_rx) = mpsc::channel(1);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            serve_exec(
                t,
                mux,
                SID,
                req,
                stdin_rx,
                ctl_rx,
                ExecSessionAuthz {
                    dev_name: Some("phone".into()),
                    idev: None,
                    terminal_scope: None,
                    ends: None,
                },
                shell_user.map(str::to_string),
                process,
                host(),
                Arc::new(VecLog::new()),
            ),
        )
        .await
    }

    #[tokio::test]
    async fn serve_spawns_argv_exactly_and_keeps_streams_separate() {
        let process = Arc::new(FakeProcess::new(FakeChild::new(
            b"hello out",
            b"hello err",
            ExecExit {
                code: Some(7),
                signal: None,
            },
        )));
        let t = Arc::new(FakeTransport::default());
        serve(process.clone(), t.clone(), request())
            .await
            .expect("serve finishes");

        let spec = process.spawned().expect("spawn happened");
        assert_eq!(
            spec.args,
            vec!["my dir/with spaces".to_string(), "*.log".to_string()],
            "argv stays exact; no shell re-parse"
        );
        assert_eq!(spec.cwd, std::env::temp_dir());
        assert_eq!(
            env_value(&spec.env, "TERM"),
            Some("explicit"),
            "explicit wins over the daemon's TERM"
        );
        assert_eq!(env_name_count(&spec.env, "TERM"), 1);
        assert_eq!(env_value(&spec.env, "LC_ALL"), Some("C"), "the account default");
        assert_eq!(env_value(&spec.env, "FOO"), Some("bar"));
        assert_eq!(
            env_value(&spec.env, "SECRET"),
            None,
            "secrets stay on the daemon side"
        );

        let controls = t.controls();
        assert_eq!(
            controls[0],
            json!({"type": "exec-open-ack", "sid": SID, "out": SID, "err": ERR_SID}),
            "ack first, with both separate stream sids"
        );
        let close = controls
            .iter()
            .find(|c| c["type"] == "exec-close")
            .expect("exit close");
        assert_eq!(close["status"], 7);
        assert_eq!(close["out_bytes"], 9);
        assert_eq!(close["err_bytes"], 9);

        let frames = t.frames();
        let out: Vec<u8> = frames
            .iter()
            .filter(|(sid, _)| *sid == SID)
            .flat_map(|(_, b)| b.clone())
            .collect();
        let err: Vec<u8> = frames
            .iter()
            .filter(|(sid, _)| *sid == ERR_SID)
            .flat_map(|(_, b)| b.clone())
            .collect();
        assert_eq!(out, b"hello out");
        assert_eq!(err, b"hello err");
        assert!(
            frames.iter().all(|(sid, _)| *sid == SID || *sid == ERR_SID),
            "stdout and stderr never share a channel"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_child_sees_resolved_home_user_shell_and_cwd() {
        let home = std::env::temp_dir().join(format!(
            "tunlion-exec-child-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&home).expect("create test home");
        let user = ExecUserContext {
            name: "tunlion-exec-user".into(),
            home: home.clone(),
            shell: Some("/bin/sh".into()),
            uid: Some(4242),
        };
        let env = super::super::user_env::child_env(false, &user, true, Ok(Vec::new()), &[], &[])
            .expect("unix env");

        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"printf '%s|%s|%s|%s|%s' "$HOME" "$USER" "$LOGNAME" "$SHELL" "$PWD""#)
            .current_dir(&home)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .output()
            .expect("spawn /bin/sh");
        let _ = std::fs::remove_dir_all(&home);

        assert!(
            output.status.success(),
            "sh failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!(
                "{}|tunlion-exec-user|tunlion-exec-user|/bin/sh|{}",
                home.display(),
                home.display()
            )
        );
    }

    #[cfg(windows)]
    fn program_on_path(env: &[(String, String)], name: &str) -> Option<std::path::PathBuf> {
        let path = env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))?
            .1
            .as_str();
        std::env::split_paths(path)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    }

    /// Decode a Windows console child's bytes: `wsl.exe` writes UTF-16LE,
    /// ordinary tools write UTF-8.
    #[cfg(windows)]
    fn windows_text(bytes: &[u8]) -> String {
        let nul = bytes.iter().filter(|b| **b == 0).count();
        if bytes.len() >= 2 && nul * 4 > bytes.len() {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        }
    }

    #[cfg(windows)]
    fn windows_current_user() -> ExecUserContext {
        ExecUserContext {
            name: std::env::var("USERNAME").unwrap_or_default(),
            home: std::env::var("USERPROFILE")
                .map(PathBuf::from)
                .unwrap_or_else(|_| std::env::temp_dir()),
            shell: None,
            uid: None,
        }
    }

    #[cfg(windows)]
    fn windows_filtered_env() -> Vec<(String, String)> {
        windows_child_env(&[])
    }

    /// The real thing: this account's environment block plus the session.
    #[cfg(windows)]
    fn windows_child_env(explicit: &[(String, String)]) -> Vec<(String, String)> {
        let daemon: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();
        super::super::user_env::child_env(
            true,
            &windows_current_user(),
            false,
            super::super::user_env::os_account_environment(),
            &daemon,
            explicit,
        )
        .expect("windows env")
    }

    /// A user variable and a user PATH entry written AFTER this process
    /// started must be in the account block, read fresh. This is the runtime
    /// half of the freshness claim and runs on the real windows-latest runner.
    /// `HKCU\Environment` is restored on drop, panic included.
    #[cfg(windows)]
    #[test]
    fn windows_account_block_is_read_fresh_after_start() {
        struct Guard {
            name: String,
            old_path: Option<(String, String)>,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::process::Command::new("reg")
                    .args(["delete", r"HKCU\Environment", "/v", &self.name, "/f"])
                    .output();
                match &self.old_path {
                    Some((kind, data)) => {
                        let _ = std::process::Command::new("reg")
                            .args([
                                "add", r"HKCU\Environment", "/v", "Path", "/t", kind, "/d", data,
                                "/f",
                            ])
                            .output();
                    }
                    None => {
                        let _ = std::process::Command::new("reg")
                            .args(["delete", r"HKCU\Environment", "/v", "Path", "/f"])
                            .output();
                    }
                }
            }
        }
        fn reg_value(name: &str) -> Option<(String, String)> {
            let out = std::process::Command::new("reg")
                .args(["query", r"HKCU\Environment", "/v", name])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text.lines().find(|l| l.trim_start().starts_with(name))?;
            let (_, rest) = line.split_once("REG_")?;
            let (suffix, data) = rest.split_once(char::is_whitespace)?;
            Some((format!("REG_{suffix}"), data.trim_start().to_string()))
        }
        let nonce = std::process::id();
        let name = format!("TUNLION_ENVPROBE_FRESH_{nonce}");
        let value = format!("fresh-{nonce}");
        let dir = std::env::temp_dir().join(format!("tunlion-envprobe-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        let guard = Guard {
            name: name.clone(),
            old_path: reg_value("Path"),
        };
        let old = guard
            .old_path
            .clone()
            .unwrap_or_else(|| ("REG_SZ".to_string(), String::new()));
        let joined = if old.1.is_empty() {
            dir.display().to_string()
        } else {
            format!("{};{}", old.1, dir.display())
        };
        for (var, kind, data) in [
            (name.as_str(), "REG_SZ", value.as_str()),
            ("Path", old.0.as_str(), joined.as_str()),
        ] {
            let status = std::process::Command::new("reg")
                .args([
                    "add", r"HKCU\Environment", "/v", var, "/t", kind, "/d", data, "/f",
                ])
                .status()
                .expect("reg add");
            assert!(status.success(), "reg add {var} failed");
        }

        let account =
            super::super::user_env::os_account_environment().expect("the account block");
        let env = super::super::user_env::child_env(
            true,
            &windows_current_user(),
            false,
            Ok(account),
            &[],
            &[],
        )
        .expect("windows env");
        assert_eq!(
            env_value(&env, &name),
            Some(value.as_str()),
            "a user variable set after this process started is missing from the block"
        );
        let path = env_value(&env, "PATH").unwrap_or_default();
        let want = dir.display().to_string();
        assert!(
            path.split(';').any(|d| d.eq_ignore_ascii_case(&want)),
            "a user PATH entry added after this process started is missing from the block: {path}"
        );
        drop(guard);
    }

    /// Acceptance on a real Windows child: the filtered environment must let
    /// Node's CSPRNG work and let Node resolve `node` again through PATH.
    #[cfg(windows)]
    #[test]
    fn windows_child_prng_and_nested_node_run_with_the_filtered_env() {
        let env = windows_filtered_env();
        assert!(
            env_value(&env, "SystemRoot").is_some(),
            "the account block supplies SystemRoot"
        );
        assert!(env_value(&env, "PATH").is_some());

        let Some(node) = program_on_path(&env, "node.exe") else {
            if std::env::var_os("CI").is_some() {
                panic!("node.exe is not on the daemon PATH; Windows Node acceptance cannot run");
            }
            eprintln!("skipping Windows Node acceptance: node.exe is not on PATH");
            return;
        };

        let mut command = std::process::Command::new(&node);
        command
            .args(["-e", NODE_ACCEPTANCE])
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .creation_flags(CREATE_NO_WINDOW);
        let output = command
            .output()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", node.display()));
        assert!(
            output.status.success(),
            "node with the filtered env failed ({}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ok");
    }

    /// Values are not shell-expanded or normalized on the way to the child:
    /// an empty value stays present, `%VAR%` stays literal, CRLF survives, and
    /// non-ASCII Windows UTF-16 text survives the wide-character environment.
    #[cfg(windows)]
    #[test]
    fn windows_child_env_preserves_literal_values() {
        let explicit = vec![
            ("TUNLION_TEST_EMPTY".into(), String::new()),
            ("TUNLION_TEST_PERCENT".into(), r"%SystemRoot%;%PATH%".into()),
            ("TUNLION_TEST_CRLF".into(), "line1\r\nline2".into()),
            ("TUNLION_TEST_UNICODE".into(), "Grüße-世界-🚀".into()),
        ];
        let env = windows_child_env(&explicit);
        assert_eq!(env_value_exact(&env, "TUNLION_TEST_EMPTY"), Some(""));
        assert_eq!(
            env_value_exact(&env, "TUNLION_TEST_PERCENT"),
            Some(r"%SystemRoot%;%PATH%")
        );
        assert_eq!(
            env_value_exact(&env, "TUNLION_TEST_CRLF"),
            Some("line1\r\nline2")
        );

        let Some(node) = program_on_path(&env, "node.exe") else {
            panic!("node.exe is not on the daemon PATH; literal-value acceptance cannot run");
        };
        let mut command = std::process::Command::new(&node);
        command
            .args(["-e", LITERAL_ENV_ACCEPTANCE])
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .creation_flags(CREATE_NO_WINDOW);
        let output = command
            .output()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", node.display()));
        assert!(
            output.status.success(),
            "node literal-value probe failed ({}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let got: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("node emitted JSON");
        assert_eq!(got["empty"], "");
        assert_eq!(got["percent"], r"%SystemRoot%;%PATH%");
        assert_eq!(got["crlf"], "line1\r\nline2");
        assert_eq!(got["unicode"], "Grüße-世界-🚀");
    }

    /// A WSL-style launch: `wsl.exe` is a Windows child that needs the same
    /// baseline. `--help` does not require an installed distribution, so this
    /// proves the executable starts without turning a missing distro into a
    /// skip.
    #[cfg(windows)]
    #[test]
    fn windows_wsl_executable_starts_with_the_filtered_env() {
        let env = windows_filtered_env();
        let system_root =
            env_value(&env, "SystemRoot").expect("SystemRoot is in the filtered baseline");
        let wsl = std::path::Path::new(system_root)
            .join("System32")
            .join("wsl.exe");
        assert!(
            wsl.is_file(),
            "{} is missing from the Windows image",
            wsl.display()
        );

        let mut command = std::process::Command::new(&wsl);
        command
            .arg("--help")
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .creation_flags(CREATE_NO_WINDOW);
        let output = command
            .output()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", wsl.display()));
        // Hosted Windows images have WSL installed but no distribution, so
        // `wsl.exe --help` prints its usage and exits with 0xffffffff. The
        // launch itself is the assertion here; no distro execution is claimed.
        let text = windows_text(&output.stdout);
        assert!(
            text.contains("Usage:") || text.contains("wsl.exe"),
            "wsl.exe did not print its usage ({}): stdout={:?} stderr={:?}",
            output.status,
            text,
            windows_text(&output.stderr)
        );
    }

    #[cfg(windows)]
    const LITERAL_ENV_ACCEPTANCE: &str = r#"
process.stdout.write(JSON.stringify({
  empty: process.env.TUNLION_TEST_EMPTY,
  percent: process.env.TUNLION_TEST_PERCENT,
  crlf: process.env.TUNLION_TEST_CRLF,
  unicode: process.env.TUNLION_TEST_UNICODE
}));
"#;

    #[cfg(windows)]
    const NODE_ACCEPTANCE: &str = r#"
const crypto = require('crypto');
const missing = ['SystemRoot', 'WINDIR', 'PATH', 'PATHEXT', 'COMSPEC', 'TEMP', 'TMP', 'USERPROFILE', 'USERNAME']
  .filter((name) => !process.env[name]);
if (missing.length) {
  console.error('missing baseline: ' + missing.join(','));
  process.exit(2);
}
crypto.randomBytes(32);
crypto.getRandomValues(new Uint8Array(16));
const { execFileSync } = require('child_process');
const cmdRoot = execFileSync(process.env.COMSPEC, ['/C', 'echo %SystemRoot%'], { encoding: 'utf8' }).trim();
if (cmdRoot.toLowerCase() !== process.env.SystemRoot.toLowerCase()) {
  console.error('cmd.exe saw SystemRoot=' + JSON.stringify(cmdRoot));
  process.exit(3);
}
const nested = execFileSync('node', ['-e', 'process.stdout.write("nested-ok")'], { encoding: 'utf8' });
if (nested !== 'nested-ok') {
  console.error('nested node output: ' + JSON.stringify(nested));
  process.exit(4);
}
process.stdout.write('ok\n');
"#;

    #[tokio::test]
    async fn serve_refuses_tty_and_missing_program_before_spawning() {
        let process = Arc::new(FakeProcess::new(FakeChild::new(
            b"",
            b"",
            ExecExit {
                code: Some(0),
                signal: None,
            },
        )));
        let mut req = request();
        req.tty = true;
        let t = Arc::new(FakeTransport::default());
        serve(process.clone(), t.clone(), req)
            .await
            .expect("serve finishes");
        assert!(process.spawned().is_none());
        assert_eq!(
            t.controls(),
            vec![json!({
                "type": "l2-close",
                "sid": SID,
                "err": "tty not supported in this build",
            })]
        );

        let process = Arc::new(FakeProcess {
            program: None,
            ..FakeProcess::new(FakeChild::new(
                b"",
                b"",
                ExecExit {
                    code: Some(0),
                    signal: None,
                },
            ))
        });
        let t = Arc::new(FakeTransport::default());
        serve(process.clone(), t.clone(), request())
            .await
            .expect("serve finishes");
        assert!(process.spawned().is_none());
        assert_eq!(
            t.controls(),
            vec![json!({
                "type": "l2-close",
                "sid": SID,
                "err": "argv[0] not found on daemon PATH",
            })]
        );
    }

    #[tokio::test]
    async fn missing_cwd_refuses_before_spawning() {
        let process = Arc::new(FakeProcess::new(FakeChild::new(
            b"",
            b"",
            ExecExit {
                code: Some(0),
                signal: None,
            },
        )));
        let mut req = request();
        req.cwd = Some(PathBuf::from("/definitely/not/here/xyz"));
        let t = Arc::new(FakeTransport::default());
        serve(process.clone(), t.clone(), req)
            .await
            .expect("serve finishes");
        assert!(process.spawned().is_none());
        assert_eq!(t.controls()[0]["err"], "cwd does not exist");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_user_env_and_cwd_come_from_the_target_not_the_daemon() {
        let mut process = FakeProcess::new(FakeChild::new(
            b"",
            b"",
            ExecExit {
                code: Some(0),
                signal: None,
            },
        ));
        process.daemon_env = vec![
            ("HOME".into(), "/home/daemon".into()),
            ("USER".into(), "daemon".into()),
            ("LOGNAME".into(), "daemon".into()),
            ("SHELL".into(), "/bin/daemon-shell".into()),
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("SECRET".into(), "nope".into()),
        ];
        process.user_drop = Ok(vec![
            "/usr/sbin/runuser".into(),
            "-p".into(),
            "-u".into(),
            "guest".into(),
            "--".into(),
        ]);
        process.program = Some(PathBuf::from("/usr/sbin/runuser"));
        let target_home = std::env::temp_dir();
        process.target_context = Ok(ExecUserContext {
            name: "guest".into(),
            home: target_home.clone(),
            shell: Some("/bin/zsh".into()),
            uid: Some(1001),
        });
        let mut req = request();
        req.cwd = None;
        let process = Arc::new(process);

        let t = Arc::new(FakeTransport::default());
        serve_with_user(process.clone(), t.clone(), req, Some("guest"))
            .await
            .expect("serve finishes");

        let spec = process.spawned().expect("spawn happened");
        assert_eq!(spec.cwd, target_home, "default cwd is the target home");
        assert_eq!(env_value(&spec.env, "HOME"), target_home.to_str());
        assert_eq!(env_value(&spec.env, "USER"), Some("guest"));
        assert_eq!(env_value(&spec.env, "LOGNAME"), Some("guest"));
        assert_eq!(env_value(&spec.env, "SHELL"), Some("/bin/zsh"));
        assert_ne!(env_value(&spec.env, "HOME"), Some("/home/daemon"));
        assert_ne!(env_value(&spec.env, "SHELL"), Some("/bin/daemon-shell"));
        assert_eq!(env_value(&spec.env, "SECRET"), None);
    }

    #[tokio::test]
    async fn unresolved_shell_user_refuses_before_spawn() {
        let mut process = FakeProcess::new(FakeChild::new(
            b"",
            b"",
            ExecExit {
                code: Some(0),
                signal: None,
            },
        ));
        process.user_drop = Ok(vec![
            "/usr/sbin/runuser".into(),
            "-p".into(),
            "-u".into(),
            "ghost".into(),
            "--".into(),
        ]);
        process.program = Some(PathBuf::from("/usr/sbin/runuser"));
        process.target_context =
            Err("exec refused: --shell-user ghost is not a resolvable local account".into());
        let process = Arc::new(process);
        let t = Arc::new(FakeTransport::default());
        serve_with_user(process.clone(), t.clone(), request(), Some("ghost"))
            .await
            .expect("serve finishes");

        assert!(
            process.spawned().is_none(),
            "an unknown account must not run"
        );
        assert_eq!(
            t.controls()[0]["err"],
            "exec refused: --shell-user ghost is not a resolvable local account"
        );
    }

    #[test]
    fn user_drop_is_all_or_refused_never_silently_dropped() {
        let mut process = FakeProcess::new(FakeChild::new(
            b"",
            b"",
            ExecExit {
                code: Some(0),
                signal: None,
            },
        ));
        let direct = exec_spawn_plan(
            &process,
            std::path::Path::new("/usr/bin/id"),
            &["-un".into()],
            None,
        )
        .expect("no user: direct");
        assert_eq!(direct.program, PathBuf::from("/usr/bin/id"));
        assert_eq!(direct.args, vec!["-un".to_string()]);
        assert_eq!(direct.run_as, None);

        // The drop's wrapper resolves through the same daemon PATH.
        process.user_drop = Ok(vec![
            "/usr/sbin/runuser".into(),
            "-l".into(),
            "nobody".into(),
            "-c".into(),
        ]);
        process.program = Some(PathBuf::from("/usr/sbin/runuser"));
        let dropped = exec_spawn_plan(
            &process,
            std::path::Path::new("/usr/bin/id"),
            &["-un".into()],
            Some("nobody"),
        )
        .expect("drop resolves");
        assert_eq!(dropped.program, PathBuf::from("/usr/sbin/runuser"));
        assert_eq!(dropped.run_as.as_deref(), Some("nobody"));
        assert_eq!(dropped.args, vec!["-l", "nobody", "-c"]);

        // An unresolvable drop refuses with the setting named, rather than
        // running as the daemon user.
        process.program = None;
        let err = exec_spawn_plan(
            &process,
            std::path::Path::new("/usr/bin/id"),
            &["-un".into()],
            Some("nobody"),
        )
        .expect_err("must refuse");
        assert!(err.contains("--shell-user nobody"), "{err}");

        // A platform without a drop says so and is refused.
        process.program = Some(PathBuf::from("/usr/sbin/runuser"));
        process.user_drop = Err("no account drop on this platform".into());
        assert_eq!(
            exec_spawn_plan(
                &process,
                std::path::Path::new("/usr/bin/id"),
                &["-un".into()],
                Some("nobody"),
            )
            .expect_err("must refuse"),
            "no account drop on this platform"
        );
    }

    #[test]
    fn default_cwd_uses_the_account_home_and_a_documented_root_fallback() {
        let home = std::env::temp_dir();
        let user = ExecUserContext {
            name: "somebody".into(),
            home: home.clone(),
            shell: Some("/bin/sh".into()),
            uid: Some(1000),
        };
        assert_eq!(default_exec_cwd(&user), home);

        let missing = ExecUserContext {
            name: "nobody".into(),
            home: PathBuf::from("/definitely/not/here/xyz"),
            shell: None,
            uid: None,
        };
        assert_eq!(
            default_exec_cwd(&missing),
            PathBuf::from("/"),
            "a passwd home that is not a directory falls back to / explicitly"
        );
    }

    #[test]
    fn every_ladder_ends_in_kill() {
        for first in [
            TreeSignal::Hangup,
            TreeSignal::Interrupt,
            TreeSignal::Terminate,
            TreeSignal::Kill,
        ] {
            let steps = ladder(first);
            assert_eq!(steps.first(), Some(&first), "{first:?}");
            assert_eq!(steps.last(), Some(&TreeSignal::Kill), "{first:?}");
        }
    }

    /// The acceptor's transport for the streaming tests: every output frame
    /// lands in the INITIATOR's real mux through `on_frame`, the same
    /// never-parking `try_send` the receive loop uses, so a producer that
    /// outruns the reader hits the real 256-slot pipe and its real flood
    /// reset. Control frames are recorded.
    struct WireTransport {
        initiator: Arc<l2::Mux>,
        controls: Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl Transport for WireTransport {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, sid: u32, _offset: u64, payload: &[u8]) -> anyhow::Result<()> {
            self.initiator
                .on_frame(sid, bytes::Bytes::copy_from_slice(payload))
                .await;
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            8192
        }
        fn is_alive(&self) -> bool {
            true
        }
        fn is_dead(&self) -> bool {
            false
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// Serve a command whose stdout is `total` bytes to an initiator that
    /// reads SLOWER than the command writes, over a healthy link. With
    /// `window`, the initiator grants credit exactly as the warm and cold
    /// initiators do. Returns what the reader received, the acceptor's
    /// controls, and the controls the initiator's mux sent (a flood reset
    /// shows up there).
    async fn stream_to_slow_reader(
        total: usize,
        window: Option<u64>,
    ) -> (Vec<u8>, Vec<Value>, Vec<Value>) {
        let output: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let initiator_t = Arc::new(FakeTransport::default());
        let initiator = l2::Mux::new(initiator_t.clone(), host());
        let mut out_pipe = initiator.register_stream(SID).await.unwrap();
        let mut err_pipe = initiator.register_stream(ERR_SID).await.unwrap();
        let wire = Arc::new(WireTransport {
            initiator: initiator.clone(),
            controls: Mutex::new(Vec::new()),
        });
        let acceptor = l2::Mux::new(wire.clone(), host());
        let process = Arc::new(FakeProcess::new(FakeChild::new(
            &output,
            b"",
            ExecExit { code: Some(0), signal: None },
        )));
        let mut req = request();
        req.alive_ms = Some(crate::shell::exec::EXEC_ALIVE_INTERVAL.as_millis() as u64);
        req.window = window;
        let (_stdin_tx, stdin_rx) = mpsc::channel(1);
        let (_ctl_tx, ctl_rx) = mpsc::channel(1);
        let reader_acceptor = acceptor.clone();
        let reader = tokio::spawn(async move {
            let ledger = crate::shell::exec::ExecCreditLedger::default();
            let mut got = Vec::new();
            let mut frames = 0u64;
            loop {
                tokio::select! {
                    item = out_pipe.recv() => match item {
                        Some(Some(bytes)) => {
                            got.extend_from_slice(&bytes);
                            ledger.consumed(false);
                            frames += 1;
                            // The slow local reader: a pause every few frames,
                            // far slower than the command produces.
                            if frames % 8 == 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                            }
                            if ledger.due() {
                                reader_acceptor.on_exec_credit(SID, &ledger.grant(SID)).await;
                            }
                        }
                        // End sentinel (clean) or the pipe dropped (reset).
                        Some(None) | None => break,
                    },
                    item = err_pipe.recv() => if item.is_none() { break },
                }
            }
            got
        });
        let served = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            serve_exec(
                wire.clone(),
                acceptor,
                SID,
                req,
                stdin_rx,
                ctl_rx,
                ExecSessionAuthz {
                    dev_name: Some("phone".into()),
                    idev: None,
                    terminal_scope: None,
                    ends: None,
                },
                None,
                process,
                host(),
                Arc::new(VecLog::new()),
            ),
        )
        .await;
        assert!(served.is_ok(), "the session must end, never wedge");
        let got = tokio::time::timeout(std::time::Duration::from_secs(10), reader)
            .await
            .expect("the reader ends")
            .unwrap();
        let acceptor_controls = wire.controls.lock().unwrap().clone();
        (got, acceptor_controls, initiator_t.controls())
    }

    fn flooded(controls: &[Value]) -> bool {
        controls.iter().any(|c| {
            c["type"] == "l2-close"
                && c["err"].as_str().is_some_and(|e| e.contains("flooded"))
        })
    }

    /// THE CONTRACT: an exec over a healthy link streams arbitrary output to
    /// completion, at the reader's pace. 8 MiB is 1024 frames, four times the
    /// initiator's pipe; the reader is slower than the command. Every byte
    /// arrives in order, the close announces exactly that many, and the
    /// initiator never resets the stream as flooded.
    #[tokio::test]
    async fn large_output_to_a_slow_reader_streams_to_completion_under_the_window() {
        let total = 8 * 1024 * 1024;
        let (got, acceptor, initiator) = stream_to_slow_reader(
            total,
            Some(crate::shell::exec::EXEC_OUTPUT_WINDOW),
        )
        .await;
        assert!(!flooded(&initiator), "a slow reader reset the stream: {initiator:?}");
        assert_eq!(got.len(), total, "every byte reaches the reader");
        assert!(
            got.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8),
            "the bytes arrive exact and in order"
        );
        let close = acceptor
            .iter()
            .find(|c| c["type"] == "exec-close")
            .expect("the acceptor reports the exit");
        assert_eq!(close["status"], 0);
        assert_eq!(close["out_bytes"], total as u64);
    }

    /// Why the window exists, and proof the test above can fail: the SAME slow
    /// reader against an initiator that announces no window overflows the
    /// bounded pipe, and the mux resets the stream. This was `tunlion exec
    /// <worker> -- base64 -w0 <archive>` dying midway with "the warm link
    /// died" while the link was healthy.
    #[tokio::test]
    async fn without_a_window_the_same_slow_reader_overflows_the_pipe() {
        let total = 8 * 1024 * 1024;
        let (got, _, initiator) = stream_to_slow_reader(total, None).await;
        assert!(flooded(&initiator), "an unpaced producer must overflow a slow reader");
        assert!(got.len() < total);
    }

    /// The acceptor never puts more than the window in flight beyond the
    /// initiator's grants, and an initiator that goes away while holding the
    /// window shut ends the pump (its stream is dropped) instead of wedging
    /// the session after the child exited.
    #[tokio::test]
    async fn the_pump_stops_at_the_window_and_ends_when_the_stream_drops() {
        let t = Arc::new(FakeTransport::default());
        let mux = l2::Mux::new(t.clone(), host());
        let credit = mux.register_exec_credit(SID).await;
        let gate = OutputGate {
            credit,
            stderr: false,
            window: 3,
            idle: std::time::Duration::from_secs(30),
            frames: 0,
        };
        // 40 bytes at max_payload 4 = 10 frames; only 3 may go unacknowledged.
        let reader: Box<dyn AsyncRead + Unpin + Send> =
            Box::new(BytesReader { bytes: vec![7u8; 40], at: 0 });
        let t2: Arc<dyn Transport> = t.clone();
        let pump = tokio::spawn(pump_output(reader, t2, SID, Some(gate)));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(t.frames().len(), 3, "exactly the window is in flight");
        // A heartbeat restating the same count is not credit.
        mux.on_exec_credit(SID, &json!({ "type": "exec-alive", "sid": SID, "out": 0, "err": 0 }))
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(t.frames().len(), 3);
        // Two consumed: two more may go.
        mux.on_exec_credit(SID, &json!({ "type": "exec-credit", "sid": SID, "out": 2, "err": 0 }))
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(t.frames().len(), 5);
        // A stale, smaller count never takes credit back.
        mux.on_exec_credit(SID, &json!({ "type": "exec-credit", "sid": SID, "out": 1 }))
            .await;
        // The initiator goes away: the pump ends and reports what it SENT.
        mux.drop_stream(SID).await;
        let sent = tokio::time::timeout(std::time::Duration::from_secs(2), pump)
            .await
            .expect("the pump ends when the stream drops")
            .unwrap();
        assert_eq!(sent, 20);
    }

    struct TestTransport {
        controls: Mutex<Vec<Value>>,
    }
    impl TestTransport {
        fn new() -> Self { Self { controls: Mutex::new(Vec::new()) } }
        fn controls(&self) -> Vec<Value> { self.controls.lock().unwrap().clone() }
    }
    #[async_trait::async_trait]
    impl Transport for TestTransport {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> { Ok(()) }
        async fn flush(&self) -> anyhow::Result<()> { Ok(()) }
        fn max_payload(&self) -> usize { 8192 }
        fn is_alive(&self) -> bool { true }
        fn is_dead(&self) -> bool { false }
        fn as_any(&self) -> &dyn std::any::Any { self }
    }
    struct NoExec;
    impl ExecProcess for NoExec {
        fn resolve_program(&self, _: &str) -> Option<PathBuf> { None }
        fn daemon_environment(&self) -> Vec<(String, String)> { Vec::new() }
        fn account_environment(&self) -> std::result::Result<Vec<(String, String)>, String> { Ok(Vec::new()) }
        fn user_context(&self, _: Option<&str>) -> std::result::Result<ExecUserContext, String> { Err("unused".into()) }
        fn user_drop_argv(&self, _: &Path, _: &[String], _: &str) -> std::result::Result<Vec<String>, String> { Err("unused".into()) }
        fn spawn(&self, _: ExecSpawnSpec) -> std::result::Result<Box<dyn ExecChild>, String> { Err("unused".into()) }
    }

    #[tokio::test]
    async fn pre_registry_device_grant_mismatch_refuses_exec_explicitly() {
        use ring::signature::KeyPair as _;
        let dir = std::env::temp_dir().join(format!("fil-exec-pre-reg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mac_overlay = crate::recv::store::OverlayKey::new(dir.join("overlay.ed25519"));
        let mac_pub = mac_overlay.public_key_bytes().unwrap();
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let phrase_sk = phrase.signing_key();
        let phrase_pk = phrase_sk.public_key();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let dev_kp = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let dev_pub: [u8; 32] = dev_kp.public_key().as_ref().try_into().unwrap();
        let mut ps = crate::access_store::PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&phrase_pk)).unwrap();
        let by_phrase = |o: tunlion_objects::Object| {
            tunlion_objects::Signed::sign(o, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())
        };
        ps.insert_signed(&by_phrase(tunlion_objects::Object::Genesis {
            cred: tunlion_objects::Credential {
                kind: tunlion_objects::CredKind::Phrase,
                key: phrase_pk.clone(),
                label: "recovery-phrase".into(),
                held_on: None,
            },
        })).unwrap();
        ps.insert_signed(&by_phrase(tunlion_objects::Object::Mesh { window: 3600, until: None })).unwrap();
        ps.insert_signed(&by_phrase(tunlion_objects::Object::Enrol { device: mac_pub, until: None, name: None })).unwrap();
        ps.insert_signed(&by_phrase(tunlion_objects::Object::CredAdd {
            cred: tunlion_objects::Credential {
                kind: tunlion_objects::CredKind::Device,
                key: tunlion_objects::PublicKey::ed25519(dev_pub),
                label: "owner-device".into(),
                held_on: Some(mac_pub),
            },
        })).unwrap();
        ps.mark_setup_complete_and_activate(&mac_pub).unwrap();
        std::fs::write(dir.join("access").join("owner-device.pkcs8"), doc.as_ref()).unwrap();

        let dovm_pub = [0x33u8; 32];
        let t = Arc::new(TestTransport::new());
        struct ExecTestHost {
            dir: PathBuf,
            mac_pub: [u8; 32],
        }
        impl crate::host::HostServices for ExecTestHost {
            fn config_dir(&self) -> PathBuf { self.dir.clone() }
            fn device_pubkey_bytes(&self) -> Option<[u8; 32]> { Some(self.mac_pub) }
            fn now_secs(&self) -> u64 { filament_id::now_secs() }
            fn settings_get_str(&self, k: &str) -> Option<String> { crate::host::NoHost.settings_get_str(k) }
            fn pairings(&self) -> Vec<crate::recv::store::Pairing> { crate::host::NoHost.pairings() }
            fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { crate::host::NoHost.is_self_uid(a, b) }
            fn rejoin_unwarned(&self) -> std::time::Duration { crate::host::NoHost.rejoin_unwarned() }
            fn relay_banner(&self) -> String { crate::host::NoHost.relay_banner() }
            fn relay_forbidden(&self) -> bool { false }
            fn channel_of(&self, s: &str) -> String { crate::host::NoHost.channel_of(s) }
            fn fleet_rv_present(&self) -> bool { false }
        }
        let host: Arc<dyn crate::host::HostServices> = Arc::new(ExecTestHost { dir: dir.clone(), mac_pub });
        let mut link = crate::shell_gate::link_fixture::link(host.clone(), Some(dev_pub), Some(dovm_pub));
        link.transport = Some(t.clone());
        let (mut conn, _far) = crate::shell_gate::link_fixture::conn_with(host.clone(), link).await;
        let pid = crate::shell_gate::link_fixture::PID.to_string();
        let sid = crate::l2::L2_SID_BASE | 1;
        let open = json!({
            "type": "exec-open",
            "sid": sid,
            "err_sid": crate::l2::L2_SID_BASE | 2,
            "argv": ["true"],
        });
        let mut muxes = HashMap::new();
        let mut parked = Vec::new();
        let proc_exec: Arc<dyn ExecProcess> = Arc::new(NoExec);
        let opened = handle_exec_open(&mut conn, &pid, &open, &None, &mut muxes, true, &mut parked, proc_exec.clone()).await;
        assert!(!opened);
        assert!(parked.is_empty(), "proven peer must not park silently");
        let controls = t.controls();
        let close = controls.iter().find(|v| v["type"] == "l2-close" && v["sid"] == sid)
            .unwrap_or_else(|| panic!("expected explicit l2-close refusal, got {controls:?}"));
        assert!(!close["err"].as_str().unwrap_or("").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An admitted exec-open is decided once, on the loop: the end of the
    /// grant it rides comes from that decision. It was decided a second time
    /// for the end alone (a full engine build each), which kept the
    /// acceptor's loop over its budget on every exec.
    #[tokio::test]
    async fn an_admitted_exec_open_is_decided_once() {
        use crate::access_gate::test_store::TestMesh;
        const ME: [u8; 32] = [0x61; 32];
        const PEER: [u8; 32] = [0x62; 32];
        let m = TestMesh::new(ME, &[PEER]);
        m.grant(PEER, tunlion_objects::Verb::Shell);
        crate::access_store::PersistentAccessStore::open(&m.dir).unwrap().mark_setup_complete_and_activate(&ME).unwrap();
        let host: Arc<dyn crate::host::HostServices> =
            Arc::new(crate::shell_gate::link_fixture::StoreHost { dir: m.dir.clone(), me: ME });
        let t = Arc::new(TestTransport::new());
        let mut link = crate::shell_gate::link_fixture::link(host.clone(), Some(PEER), None);
        link.transport = Some(t.clone());
        let (mut conn, _far) = crate::shell_gate::link_fixture::conn_with(host.clone(), link).await;
        let pid = crate::shell_gate::link_fixture::PID.to_string();
        let sid = crate::l2::L2_SID_BASE | 5;
        let open = json!({ "type": "exec-open", "sid": sid, "err_sid": crate::l2::L2_SID_BASE | 6, "argv": ["true"] });
        let mut muxes = HashMap::new();
        let mut parked = Vec::new();
        let before = crate::access_gate::decisions_in_thread();
        let opened = handle_exec_open(&mut conn, &pid, &open, &None, &mut muxes, true, &mut parked, Arc::new(NoExec)).await;
        let decided = crate::access_gate::decisions_in_thread() - before;
        assert!(opened, "admitted: {:?}", t.controls());
        assert_eq!(decided, 1, "an admitted exec-open was decided {decided} times");
    }

    /// A served exec counts as riding the path its open came in on, for as
    /// long as it runs, so a path adopted in place beside it (WebRTC replaced
    /// by direct QUIC) keeps the old one draining and moves the session
    /// instead of closing the path under the command. It counted as nothing:
    /// Capability CI run 51888710561, `warm_exec_rides_the_daemon_link_over_
    /// the_control_channel`, "WARM-HANDOFF ...: 0 session(s) on the link" on
    /// the acceptor right after it took the exec-open, then the WebRTC path
    /// closed with the answer still on it.
    #[tokio::test]
    async fn a_served_exec_rides_the_path_it_was_opened_on_until_it_ends() {
        use crate::access_gate::test_store::TestMesh;
        const ME: [u8; 32] = [0x63; 32];
        const PEER: [u8; 32] = [0x64; 32];
        let m = TestMesh::new(ME, &[PEER]);
        m.grant(PEER, tunlion_objects::Verb::Shell);
        crate::access_store::PersistentAccessStore::open(&m.dir).unwrap().mark_setup_complete_and_activate(&ME).unwrap();
        let host: Arc<dyn crate::host::HostServices> =
            Arc::new(crate::shell_gate::link_fixture::StoreHost { dir: m.dir.clone(), me: ME });
        let t = Arc::new(TestTransport::new());
        let path: Arc<dyn Transport> = t.clone();
        let mut link = crate::shell_gate::link_fixture::link(host.clone(), Some(PEER), None);
        link.transport = Some(t.clone());
        let (mut conn, _far) = crate::shell_gate::link_fixture::conn_with(host.clone(), link).await;
        let pid = crate::shell_gate::link_fixture::PID.to_string();
        let sid = crate::l2::L2_SID_BASE | 7;
        let open = json!({ "type": "exec-open", "sid": sid, "err_sid": crate::l2::L2_SID_BASE | 8, "argv": ["true"] });
        let mut muxes = HashMap::new();
        let mut parked = Vec::new();
        assert!(!crate::l2::warm_send::rides(&pid, &path), "premise: nothing rides the path yet");
        let opened = handle_exec_open(&mut conn, &pid, &open, &None, &mut muxes, true, &mut parked, Arc::new(NoExec)).await;
        assert!(opened, "admitted: {:?}", t.controls());
        assert!(
            crate::l2::warm_send::rides(&pid, &path),
            "a served exec is a session on the path it was opened on"
        );
        // NoExec refuses the spawn (on a blocking thread): the session ends,
        // and with it the ride. Awaited on the gate's drop, never on a count
        // of yields (the refusal finishes off the runtime, so no count of
        // them is enough under load).
        let ended = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let dropped = crate::handoff::GATE_DROPPED.notified();
                tokio::pin!(dropped);
                dropped.as_mut().enable();
                if !crate::l2::warm_send::rides(&pid, &path) {
                    return;
                }
                dropped.await;
            }
        })
        .await
        .is_ok();
        assert!(ended, "the session ended but still rides the path: {:?}", t.controls());
    }

    #[tokio::test]
    async fn malformed_exec_open_with_valid_sid_refuses_explicitly() {
        let host: Arc<dyn crate::host::HostServices> = Arc::new(crate::host::NoHost);
        let t = Arc::new(TestTransport::new());
        let mut link = crate::shell_gate::link_fixture::link(host.clone(), Some([0x11; 32]), Some([0x22; 32]));
        link.transport = Some(t.clone());
        let (mut conn, _far) = crate::shell_gate::link_fixture::conn_with(host.clone(), link).await;
        let pid = crate::shell_gate::link_fixture::PID.to_string();
        let sid = crate::l2::L2_SID_BASE | 3;
        let bad_open = json!({ "type": "exec-open", "sid": sid });
        let mut muxes = HashMap::new();
        let mut parked = Vec::new();
        let proc_exec: Arc<dyn ExecProcess> = Arc::new(NoExec);
        let opened = handle_exec_open(&mut conn, &pid, &bad_open, &None, &mut muxes, true, &mut parked, proc_exec).await;
        assert!(!opened);
        let controls = t.controls();
        assert!(
            controls.iter().any(|v| v["type"] == "l2-close" && v["sid"] == sid && !v["err"].as_str().unwrap_or("").is_empty()),
            "malformed exec-open with valid sid must send explicit l2-close, got {controls:?}"
        );
    }

    #[tokio::test]
    async fn legacy_signed_cert_refuses_exec_with_re_enrol_reason() {
        use ring::signature::KeyPair as _;
        let dir = std::env::temp_dir().join(format!("fil-exec-legacy-cert-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mac_overlay = crate::recv::store::OverlayKey::new(dir.join("overlay.ed25519"));
        let mac_pub = mac_overlay.public_key_bytes().unwrap();
        let phrase = tunlion_owner_proof::phrase::RecoveryPhrase::generate().unwrap();
        let phrase_sk = phrase.signing_key();
        let phrase_pk = phrase_sk.public_key();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let dev_kp = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let dev_pub: [u8; 32] = dev_kp.public_key().as_ref().try_into().unwrap();
        let mut ps = crate::access_store::PersistentAccessStore::open(&dir).unwrap();
        ps.set_root(tunlion_objects::owner_fingerprint(&phrase_pk)).unwrap();
        let by_phrase = |o: tunlion_objects::Object| {
            tunlion_objects::Signed::sign(o, phrase_pk.clone(), |m| phrase_sk.sign(m).to_vec())
        };
        ps.insert_signed(&by_phrase(tunlion_objects::Object::Genesis {
            cred: tunlion_objects::Credential {
                kind: tunlion_objects::CredKind::Phrase,
                key: phrase_pk.clone(),
                label: "recovery-phrase".into(),
                held_on: None,
            },
        })).unwrap();
        ps.insert_signed(&by_phrase(tunlion_objects::Object::Mesh { window: 3600, until: None })).unwrap();
        ps.insert_signed(&by_phrase(tunlion_objects::Object::Enrol { device: mac_pub, until: None, name: None })).unwrap();
        ps.insert_signed(&by_phrase(tunlion_objects::Object::CredAdd {
            cred: tunlion_objects::Credential {
                kind: tunlion_objects::CredKind::Device,
                key: tunlion_objects::PublicKey::ed25519(dev_pub),
                label: "owner-device".into(),
                held_on: Some(mac_pub),
            },
        })).unwrap();
        ps.mark_setup_complete_and_activate(&mac_pub).unwrap();
        std::fs::write(dir.join("access").join("owner-device.pkcs8"), doc.as_ref()).unwrap();

        let dovm_pub = [0x44u8; 32];
        let old_owner_pub = [0x99u8; 32];
        let t = Arc::new(TestTransport::new());
        struct LegacyCertHost {
            dir: PathBuf,
            mac_pub: [u8; 32],
        }
        impl crate::host::HostServices for LegacyCertHost {
            fn config_dir(&self) -> PathBuf { self.dir.clone() }
            fn device_pubkey_bytes(&self) -> Option<[u8; 32]> { Some(self.mac_pub) }
            fn now_secs(&self) -> u64 { filament_id::now_secs() }
            fn settings_get_str(&self, k: &str) -> Option<String> { crate::host::NoHost.settings_get_str(k) }
            fn pairings(&self) -> Vec<crate::recv::store::Pairing> { crate::host::NoHost.pairings() }
            fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { crate::host::NoHost.is_self_uid(a, b) }
            fn rejoin_unwarned(&self) -> std::time::Duration { crate::host::NoHost.rejoin_unwarned() }
            fn relay_banner(&self) -> String { crate::host::NoHost.relay_banner() }
            fn relay_forbidden(&self) -> bool { false }
            fn channel_of(&self, s: &str) -> String { crate::host::NoHost.channel_of(s) }
            fn fleet_rv_present(&self) -> bool { false }
        }
        let host: Arc<dyn crate::host::HostServices> = Arc::new(LegacyCertHost { dir: dir.clone(), mac_pub });
        let mut link = crate::shell_gate::link_fixture::link(host.clone(), Some(dev_pub), Some(dovm_pub));
        link.identity_user_pub = Some(old_owner_pub);
        link.transport = Some(t.clone());
        let (mut conn, _far) = crate::shell_gate::link_fixture::conn_with(host.clone(), link).await;
        let pid = crate::shell_gate::link_fixture::PID.to_string();
        let sid = crate::l2::L2_SID_BASE;
        let open = json!({
            "type": "exec-open",
            "sid": sid,
            "err_sid": crate::l2::L2_SID_BASE | 1,
            "argv": ["true"],
        });
        let mut muxes = HashMap::new();
        let mut parked = Vec::new();
        let proc_exec: Arc<dyn ExecProcess> = Arc::new(NoExec);
        let opened = handle_exec_open(&mut conn, &pid, &open, &None, &mut muxes, true, &mut parked, proc_exec.clone()).await;
        assert!(!opened);
        assert!(parked.is_empty(), "legacy-cert peer must not park silently");
        let controls = t.controls();
        let close = controls.iter().find(|v| v["type"] == "l2-close" && v["sid"] == sid)
            .unwrap_or_else(|| panic!("expected explicit l2-close refusal, got {controls:?}"));
        let err = close["err"].as_str().unwrap_or("");
        assert!(
            err.contains("certificate not signed by the current owner authority: re-enrol this device"),
            "expected legacy-cert re-enrol refusal, got {err:?}"
        );
        // Also verify unproven (`Inferred`) legacy-cert link bypasses `park_on_deny`
        // and sends `l2-close` immediately without parking.
        let t2 = Arc::new(TestTransport::new());
        let mut link2 = crate::shell_gate::link_fixture::link(host.clone(), Some(dev_pub), Some(dovm_pub));
        link2.identity_user_pub = Some(old_owner_pub);
        link2.identity_binding = filament_cap::capability::BindingStrength::Inferred;
        link2.transport = Some(t2.clone());
        let (mut conn2, _far2) = crate::shell_gate::link_fixture::conn_with(host, link2).await;
        let mut parked2 = Vec::new();
        let opened2 = handle_exec_open(&mut conn2, &pid, &open, &None, &mut muxes, true, &mut parked2, proc_exec).await;
        assert!(!opened2);
        assert!(parked2.is_empty(), "unproven legacy-cert peer must bypass park_on_deny");
        let controls2 = t2.controls();
        let close2 = controls2.iter().find(|v| v["type"] == "l2-close" && v["sid"] == sid)
            .unwrap_or_else(|| panic!("expected immediate l2-close refusal, got {controls2:?}"));
        assert!(
            close2["err"].as_str().unwrap_or("").contains("certificate not signed by the current owner authority: re-enrol this device"),
            "expected legacy-cert re-enrol refusal, got {close2:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
