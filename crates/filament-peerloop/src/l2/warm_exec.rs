//! Warm `exec`: carry a one-shot command over a link the daemon ALREADY holds.
//!
//! The cold `exec` path (`cli/src/exec_send.rs`) establishes a fresh link, sends
//! `exec-open`, pumps stdin/stdout/stderr and returns the remote status. When a
//! local `up` daemon already holds a live, identity-proven link to the peer,
//! doing that again costs an entire establish and puts a second presence on the
//! peer for a command that lasts milliseconds. This module is the daemon half of
//! riding the existing link instead.
//!
//! WHAT IS REUSED: the peer's transport and its per-peer [`Mux`] from the
//! daemon's table. No second link, no second mux, no re-derived identity. The
//! daemon sends the SAME `exec-open` a cold initiator sends, so the peer runs the
//! SAME admission (serving switch, capability/ceiling, revocation) at request
//! time. This module decides only whether a warm path EXISTS; it never grants
//! anything the peer would not grant a cold open.
//!
//! WHAT IS NOT REUSED: a session. An exec is one-shot. Once `exec-open` has left
//! this machine, link death is reported loudly and NEVER retried on a fresh link:
//! the command may have run, and re-running a non-idempotent command is the one
//! thing exec must not do. Before the open is sent, a miss is safe to report as
//! `no warm path`, which is what lets the CLI fall back to its normal one-shot
//! establish.
//!
//! BRIDGE: the control socket becomes a binary frame pipe (see
//! [`crate::exec_frame`]): stdin/EOF/signal in, stdout/stderr/exit out. The exit
//! status is a frame, not a process signal, so stdout, stderr and the status stay
//! exactly what the cold path produces.
//!
//! PLATFORM: Unix control socket only. Windows has no control socket yet; the
//! CLI's warm client returns `NoPath` there and every exec uses the cold path.

use crate::conn::{warm_link_for, Conn};
use crate::control;
use crate::exec_frame::{
    read_frame, write_frame, FRAME_CLOSE, FRAME_EXIT, FRAME_SIGNAL, FRAME_STDERR, FRAME_STDIN,
    FRAME_STDIN_EOF, FRAME_STDOUT,
};
use crate::l2::{Mux, MuxMap, TreeSignal};
use bytes::Bytes;
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader, BufWriter};
use tokio::sync::mpsc;

/// How long a delivered `exec-close` may wait for announced tail bytes. Same
/// bound as the cold path's drain.
const EXEC_TAIL_DRAIN: Duration = Duration::from_secs(3);
/// A running warm exec may hear NOTHING from the serving daemon for this long
/// before it is declared gone. The daemon answers every `exec-alive` with
/// `exec-alive-ack` (and output counts too), so a SIGKILLed peer is noticed
/// here instead of on QUIC's much longer idle timeout. This is the same 12 s
/// bound the cold initiator uses.

/// Handle one `exec` control request. Resolves the warm link inline (cheap) and
/// spawns the session: waiting for the peer's ack must never block the daemon's
/// single receive loop.
pub async fn handle_warm_exec(
    conn: &Conn,
    muxes: &mut MuxMap,
    tx: &mpsc::UnboundedSender<filament_transport::net::Ev>,
    req: control::Req,
) {
    let control::ReqKind::Exec {
        peer,
        argv,
        cwd,
        env,
        tty,
        ask,
        account,
        hold_until: _,
    } = req.kind.clone()
    else {
        return;
    };
    crate::test_hooks::latmark("exec daemon-req");
    let Some((pid, t)) = warm_link_for(conn, &peer) else {
        crate::daemon_ctl::log_warm_miss(conn, &peer);
        // Nothing was sent to the peer, so holding for a link in flight is
        // safe: the one decision holds it or answers.
        crate::conn::hold_or_answer_miss(conn, req, "warm-exec", "no warm path: no live link to that peer").await;
        return;
    };
    // Placement is said at info: which link carried this request, so a
    // request that dies can be matched to the link it died on.
    conn.log.say(&format!(
        "warm-exec: '{peer}' placed on {}",
        conn.links.get(&pid).map_or_else(|| format!("pid={pid}"), |l| conn.link_facts(&pid, l))
    ));
    let mux = crate::l2::mux_for_link(muxes, &pid, &t, conn.host.clone(), &conn.log);
    let board = conn.verdict_board.clone();
    board.note(&pid, conn.link_liveness(&pid));
    let tx = tx.clone();
    let log = conn.log.clone();
    tokio::spawn(async move {
        // No preflight ping: the warm selection above rode only an Up
        // link (identity proven, heartbeat answering when chosen). The
        // exec-open itself is the operation's own confirmation, final
        // under the no-replay rule as before.
        run_warm_exec(mux, t, board, pid, peer, argv, cwd, env, tty, ask, account, tx, log, req).await;
    });
}

/// The session body, detached from the receive loop.
#[allow(clippy::too_many_arguments)]
async fn run_warm_exec(
    mux: Arc<Mux>,
    t: Arc<dyn Transport>,
    board: crate::conn::VerdictBoard,
    pid: String,
    peer: String,
    argv: Vec<String>,
    cwd: Option<String>,
    env: Vec<String>,
    tty: bool,
    ask: Option<crate::consent::Ask>,
    account: Option<String>,
    tx: mpsc::UnboundedSender<filament_transport::net::Ev>,
    log: Arc<dyn crate::host::LogSink>,
    req: control::Req,
) {
    // Keeps the receive loop on its fast tick for as long as this exec runs.
    let _live = crate::l2::mux::WarmExecLive::enter();
    // From here the request is this session's: its slots, the open and the
    // peer's answer come when the link carries them, and the answer is
    // waited for until it comes or the link verdict gives the link up, never
    // on a clock (`await_ack`). The client waits on that, not on its own
    // bound for the first line.
    let mut req = req;
    control::send_reply(&mut req.sock, &json!({ "held": "the exec rides the warm link; waiting for the peer" })).await;
    // Our own two streams (stdout and stderr) wait, in order, for slots of
    // this end's own budget on the link (`Mux::reserve_local`): they never
    // count against the cap the peer's opens are held to.
    let Some(mut slots) = mux.reserve_local(2).await else {
        req.reject("no warm path: the link is gone").await;
        return;
    };
    let err_slot = slots.split(1).expect("two slots reserved");
    let sid = mux.alloc_sid();
    let Some(mut out_pipe) = mux.register_local(sid, slots).await else {
        req.reject("no warm path: exec sid already in use").await;
        return;
    };
    let err_sid = mux.alloc_sid();
    let Some(mut err_pipe) = mux.register_local(err_sid, err_slot).await else {
        mux.drop_stream(sid).await;
        req.reject("no warm path: exec stderr sid already in use")
            .await;
        return;
    };
    // Register the control waiter BEFORE the open leaves, so the ack/refusal
    // cannot race a missing receiver (same ordering as the data pipes).
    let mut ctl = mux.register_exec_initiator(sid).await;
    let mut open = json!({
        "type": "exec-open",
        "sid": sid,
        "err_sid": err_sid,
        "argv": argv,
        "alive_ms": crate::shell::exec::EXEC_ALIVE_INTERVAL.as_millis() as u64,
        // Output flow control: the peer keeps at most this many frames per
        // stream in flight beyond what this session has consumed, so a slow
        // local reader slows the command instead of overflowing the pipe.
        "window": crate::shell::exec::EXEC_OUTPUT_WINDOW,
    });
    if let Some(cwd) = cwd {
        open["cwd"] = json!(cwd);
    }
    if !env.is_empty() {
        open["env"] = json!(env);
    }
    if tty {
        open["tty"] = json!(true);
    }
    if let Some(ask) = ask {
        open["ask"] = ask.to_json();
    }
    if let Some(account) = account {
        open["as"] = json!(account);
    }
    // ATTEMPTED, NOT NECESSARILY SENT. `send_control` has no "nothing left the
    // box" guarantee: its bounded select can expire after the write was queued
    // (net.rs / direct.rs), so the peer may have received `exec-open` and
    // started the command. A cold fallback here would run it twice. This is
    // FINAL, never `no warm path`; only failures BEFORE this call may fall back.
    if t.send_control(&open).await.is_err() {
        mux.drop_stream(sid).await;
        mux.drop_stream(err_sid).await;
        req.reject("failed: the warm link could not carry the exec open")
            .await;
        return;
    }
    crate::test_hooks::latmark("exec open-sent");
    // FROM HERE ON an `exec-open` is on the wire: no fallback, except the
    // peer's explicit "sid in use" refusal, which it sends before running
    // anything (see `is_sid_in_use`).
    // The link's round trip: the transport's own estimate, else the one its
    // heartbeats measured.
    let acked = await_ack(&mux, &mut ctl, &t, &board, &pid, sid, &peer).await;
    // The links round trip, for the tail drain: the transports own
    // estimate, else the one its heartbeats measured.
    let rtt_ms = t.rtt_ms().or_else(|| board.rtt_ms(&pid));
    crate::test_hooks::latmark("exec open-acked");
    let (ends, served) = match acked {
        Ack::Opened(e) => (e, None),
        Ack::Served(close) => (None, Some(close)),
        // The peer refused because the sid we chose is already live on its
        // end (crossed opens on a link whose ends took the same sid role).
        // It refuses that BEFORE it registers or spawns anything, so nothing
        // ran: this is the one post-send answer that may fall back cold.
        Ack::Refused(frame) if is_sid_in_use(&frame) => {
            mux.drop_stream(sid).await;
            mux.drop_stream(err_sid).await;
            log.debug(&format!(
                "warm-exec to '{peer}': the peer already uses sid {sid:#x}; cold fallback"
            ));
            req.reject(&format!("no warm path: the peer already uses sid {sid:#x} on this link"))
                .await;
            return;
        }
        Ack::Refused(frame) => {
            mux.drop_stream(sid).await;
            mux.drop_stream(err_sid).await;
            // Carry the WHOLE refusal frame, not just its reason: the CLI builds
            // the same code/as/reinvite remedy a cold exec prints.
            req.reject(&format!("refused-frame: {frame}")).await;
            return;
        }
        Ack::Failed(end) => {
            // Release the streams first: on a starved link the close below
            // waits out its send bound, and streams held meanwhile count
            // against the link's cap, refusing the peer's own opens.
            mux.drop_stream(sid).await;
            mux.drop_stream(err_sid).await;
            // The open MAY have been served even though its answer was lost.
            // Tell the peer to end whatever it started before reporting the
            // failure; there is no second link and no replay.
            let _ = t
                .send_control(&json!({
                    "type": "l2-close",
                    "sid": sid,
                    "err": "the initiator lost the exec open answer",
                }))
                .await;
            log.debug(&format!(
                "warm-exec to '{peer}' failed before the ack: {}",
                end.text()
            ));
            // The end rides typed (`end`, `cause`): the client reads it, never
            // the sentence.
            let mut answer = end.frame();
            answer["ok"] = json!(false);
            answer["err"] = json!(format!("failed: {}", end.text()));
            req.reject_with(answer).await;
            return;
        }
    };

    // An end within the warning window (the ack's `ends`) rides to the CLI,
    // which tells the person before it lands (#881).
    let sock = match ends {
        Some(t) => req.accept_with(&json!({ "ends": t })).await,
        None => req.accept().await,
    };
    let (read_half, write_half) = sock.into_split();
    // A dedicated reader task owns the read half so a partial frame can never be
    // lost to select cancellation; its channel closing means the CLIENT went
    // away, which is the signal to hang up the remote tree.
    let (in_tx, mut in_rx) = mpsc::channel::<(u8, Vec<u8>)>(8);
    let reader = tokio::spawn(async move {
        let mut r = BufReader::new(read_half);
        loop {
            match read_frame(&mut r).await {
                Ok(Some(f)) => {
                    if in_tx.send(f).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    });
    // One writer owns the write half, so stdout, stderr and the terminal frame
    // keep wire order. Backpressure reaches the peer through `send_frame`.
    enum Out {
        Data(u8, Bytes),
        Close(Value),
        Exit(i32),
    }
    let (out_tx, mut out_rx) = mpsc::channel::<Out>(64);
    let writer = tokio::spawn(async move {
        let mut w = BufWriter::new(write_half);
        while let Some(msg) = out_rx.recv().await {
            let res = match msg {
                Out::Data(kind, bytes) => write_frame(&mut w, kind, bytes.as_ref()).await,
                Out::Close(v) => {
                    let payload = v.to_string();
                    write_frame(&mut w, FRAME_CLOSE, payload.as_bytes()).await
                }
                Out::Exit(code) => {
                    let _ = write_frame(&mut w, FRAME_EXIT, &code.to_be_bytes()).await;
                    let _ = w.flush().await;
                    return;
                }
            };
            if res.is_err() {
                return;
            }
        }
        let _ = w.flush().await;
    });
    // Output frames consumed per stream, granted back to the peer as credit.
    let ledger = Arc::new(crate::shell::exec::ExecCreditLedger::default());
    // Heartbeat: the peer ends the remote command when these stop. Spawned so a
    // slow local socket never looks like a dead initiator. Each beat restates
    // the consumed counts, so a lost grant cannot hold the window shut.
    let beats = {
        let t = t.clone();
        let ledger = ledger.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(crate::shell::exec::EXEC_ALIVE_INTERVAL);
            tick.tick().await;
            loop {
                tick.tick().await;
                if t.send_control(&ledger.alive(sid)).await.is_err() {
                    break;
                }
            }
        })
    };

    let mut out_count: u64 = 0;
    let mut err_count: u64 = 0;
    let mut status: Option<i32> = None;
    let mut want_out: Option<u64> = None;
    let mut want_err: Option<u64> = None;
    let mut terminal: Option<Value> = None;
    let mut client_gone = false;
    let mut out_open = true;
    let mut err_open = true;
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.tick().await;
    // One output frame taken off a pipe and not yet handed to the client
    // writer. While it waits for room, the pipes are not read (so the peer's
    // window closes and the command slows down), but control frames, stdin
    // and the liveness ticker still are: a slow local reader must never stop
    // this loop from hearing the peer, or the silence watchdog would read the
    // reader's slowness as a dead link.
    let mut pending: Option<Out> = None;
    // The answer to the open was its `exec-close`: the command ran and ended
    // before its ack arrived; nothing is left to read but its tail.
    if let Some(close) = &served {
        let _ = queued_ctl(close, sid, &mut status, &mut want_out, &mut want_err);
    }
    while served.is_none() {
        tokio::select! {
            permit = out_tx.reserve(), if pending.is_some() => match permit {
                Ok(permit) => {
                    if let Some(msg) = pending.take() {
                        permit.send(msg);
                    }
                }
                Err(_) => {
                    client_gone = true;
                    break;
                }
            },
            frame = in_rx.recv() => match frame {
                Some((FRAME_STDIN, payload)) => {
                    // The link's own payload bound decides the chunk size, the
                    // same rule the cold initiator uses; the local framing is
                    // transport-agnostic.
                    let cap = t.max_payload().max(1);
                    let mut failed = false;
                    for chunk in payload.chunks(cap) {
                        if t.send_frame(sid, 0, chunk).await.is_err() {
                            failed = true;
                            break;
                        }
                    }
                    if failed {
                        terminal = Some(crate::link_end::link_died_frame("while sending stdin", None));
                        break;
                    }
                }
                Some((FRAME_STDIN_EOF, _)) => {
                    let _ = t.send_frame(sid, 0, &[]).await;
                }
                Some((FRAME_SIGNAL, payload)) => {
                    let wire = std::str::from_utf8(&payload).unwrap_or("");
                    if let Some(sig) = TreeSignal::from_wire(wire) {
                        let _ = t
                            .send_control(&json!({
                                "type": "exec-signal", "sid": sid, "signal": sig.wire()
                            }))
                            .await;
                    }
                }
                Some(_) => {}
                // The client dropped the control socket. Unlike a stdin EOF
                // frame, this is "nobody is listening": end the remote tree.
                None => {
                    let _ = t
                        .send_control(&json!({
                            "type": "l2-close",
                            "sid": sid,
                            "err": "the initiator's warm control connection closed",
                        }))
                        .await;
                    break;
                }
            },
            msg = ctl.recv() => match msg {
                Some(v) if v["type"].as_str() == Some("exec-close") => {
                    status = v["status"].as_i64().map(|s| s as i32);
                    want_out = v["out_bytes"].as_u64();
                    want_err = v["err_bytes"].as_u64();
                    break;
                }
                Some(v) if v["type"].as_str() == Some("l2-close")
                    && v["sid"].as_u64() == Some(sid as u64) =>
                {
                    // The peer's own close, with its code/as/reinvite fields
                    // intact, so the CLI renders the same refusal the cold path
                    // would (a bare reason loses the expiry remedy).
                    terminal = Some(v);
                    break;
                }
                Some(v) if v["type"].as_str() == Some("link-revoked") => {
                    terminal = Some(v);
                    break;
                }
                Some(_) => {
                    // `exec-alive-ack` (and any other answer) proves the peer
                    // is still there even when the command is quiet.
                }
                None => {
                    terminal = Some(crate::link_end::link_died_frame(
                        "before an exit status",
                        Some("the control channel closed"),
                    ));
                    break;
                }
            },
            item = out_pipe.recv(), if out_open && pending.is_none() => match item {
                Some(Some(bytes)) => {
                    out_count += bytes.len() as u64;
                    pending = Some(Out::Data(FRAME_STDOUT, bytes));
                    ledger.consumed(false);
                    if ledger.due() {
                        let _ = t.send_control(&ledger.grant(sid)).await;
                    }
                }
                // A clean stream EOF is not the end of the session: the
                // `exec-close` carrying the status is what ends it.
                Some(None) => {}
                None => {
                    out_open = false;
                    // The pipe can end BEFORE the control frame is polled (a
                    // fast command's output drains first). Pull everything
                    // already queued: an `exec-close` carries the exact status
                    // and byte counts, so dropping it for the generic
                    // "no status" fallback loses a clean exit.
                    match wait_queued_ctl(
                        &mut ctl,
                        sid,
                        &mut status,
                        &mut want_out,
                        &mut want_err,
                        Duration::from_millis(500),
                    )
                    .await
                    {
                        WaitEnd::Ended => {}
                        WaitEnd::Terminal(v) => terminal = Some(v),
                        WaitEnd::None => {
                            // The dispatch loop queues the full `l2-close` frame
                            // BEFORE it drops the stream, so prefer that frame over
                            // the reason-only fallback (it carries the remedy).
                            terminal = Some(stream_ended(&mux, &peer, sid).await);
                        }
                    }
                    break;
                }
            },
            item = err_pipe.recv(), if err_open && pending.is_none() => match item {
                Some(Some(bytes)) => {
                    err_count += bytes.len() as u64;
                    pending = Some(Out::Data(FRAME_STDERR, bytes));
                    ledger.consumed(true);
                    if ledger.due() {
                        let _ = t.send_control(&ledger.grant(sid)).await;
                    }
                }
                Some(None) => {}
                None => err_open = false,
            },
            _ = ticker.tick() => {
                if let Some(end) = link_ended_for_exec(&board, &pid, t.is_dead(), "during exec") {
                    terminal = Some(end.frame());
                    break;
                }
            }
        }
    }
    // A refusal the link recorded outranks a local transport verdict: the
    // per-exec channel is lossy, and the link the peer revoked then dies under
    // the exec, which must still end as that refusal, not as "link died".
    if status.is_none() && terminal.as_ref().is_some_and(is_warm_error) {
        if let Some(v) = mux.link_revoked() {
            terminal = Some(v);
        }
    }
    // A terminal set above means a failure path; a status of None with no
    // terminal means the control channel ended silently. Either way, never
    // invent success.
    if terminal.is_none() && status.is_none() {
        terminal = Some(stream_ended(&mux, &peer, sid).await);
    }
    // Output already taken off a pipe belongs to the client whatever ends the
    // session: deliver it before the drain or the terminal frame.
    if let Some(msg) = pending.take() {
        if !client_gone && out_tx.send(msg).await.is_err() {
            client_gone = true;
        }
    }
    // Bounded drain: a fast-exiting child can beat its own tail. The close
    // announces both byte counts, so collect until they are met. The 3 s
    // bound is on the LINK going quiet, not on the local reader: it restarts
    // whenever a frame arrives, so a slow reader draining a full window is
    // never cut short (a fixed deadline truncated output with a clean exit).
    if terminal.is_none() && status.is_some() && !client_gone {
        let quiet = crate::l2::answer_wait(EXEC_TAIL_DRAIN, rtt_ms);
        let mut deadline = tokio::time::Instant::now() + quiet;
        loop {
            let met = match (want_out, want_err) {
                (Some(o), Some(e)) => out_count >= o && err_count >= e,
                _ => false,
            };
            if met || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::select! {
                item = out_pipe.recv(), if out_open => match item {
                    Some(Some(bytes)) => {
                        out_count += bytes.len() as u64;
                        ledger.consumed(false);
                        if out_tx.send(Out::Data(FRAME_STDOUT, bytes)).await.is_err() {
                            client_gone = true;
                            break;
                        }
                        deadline = tokio::time::Instant::now() + quiet;
                    }
                    _ => out_open = false,
                },
                item = err_pipe.recv(), if err_open => match item {
                    Some(Some(bytes)) => {
                        err_count += bytes.len() as u64;
                        ledger.consumed(true);
                        if out_tx.send(Out::Data(FRAME_STDERR, bytes)).await.is_err() {
                            client_gone = true;
                            break;
                        }
                        deadline = tokio::time::Instant::now() + quiet;
                    }
                    _ => err_open = false,
                },
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    }
    beats.abort();
    reader.abort();
    // A client that stopped reading is not a reason to leave the remote tree
    // running until its heartbeat deadline. Same hang-up the cold initiator
    // sends when its output pipe closes.
    if client_gone {
        let _ = t
            .send_control(&json!({
                "type": "l2-close",
                "sid": sid,
                "err": "the initiator's warm output channel closed",
            }))
            .await;
    }
    mux.drop_stream(sid).await;
    mux.drop_stream(err_sid).await;
    let terminal = match terminal {
        Some(v) => Out::Close(v),
        None => match status {
            Some(code) => match crate::shell::exec::exec_end(code, (want_out, want_err), (out_count, err_count)) {
                Ok(code) => Out::Exit(code),
                Err(why) => Out::Close(warm_error(&why)),
            },
            None => Out::Close(warm_error(
                "the peer closed the exec stream without an exit status",
            )),
        },
    };
    let _ = out_tx.send(terminal).await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    // A stream that ended must not leave a half-live remote tree behind.
    if t.is_dead() {
        let _ = tx.send(filament_transport::net::Ev::DropLink(pid));
    }
}

enum WaitEnd {
    Ended,
    Terminal(Value),
    None,
}

/// After the output pipe ends, a fast command's `exec-close` can still be in
/// flight (control and data are separate channels). Read what is queued, then
/// wait a short bounded grace for the ordered control frame before falling back
/// to the reason-only terminal. A queued/prefilled frame is handled at once.
async fn wait_queued_ctl(
    ctl: &mut mpsc::Receiver<Value>,
    sid: u32,
    status: &mut Option<i32>,
    want_out: &mut Option<u64>,
    want_err: &mut Option<u64>,
    grace: Duration,
) -> WaitEnd {
    let deadline = tokio::time::Instant::now() + grace;
    loop {
        let v = match ctl.try_recv() {
            Ok(v) => Some(v),
            Err(mpsc::error::TryRecvError::Empty) => {
                match tokio::time::timeout_at(deadline, ctl.recv()).await {
                    Ok(Some(v)) => Some(v),
                    _ => None,
                }
            }
            Err(mpsc::error::TryRecvError::Disconnected) => None,
        };
        let Some(v) = v else { return WaitEnd::None };
        match queued_ctl(&v, sid, status, want_out, want_err) {
            QueuedCtl::Ignore => {}
            QueuedCtl::Ended => return WaitEnd::Ended,
            QueuedCtl::Terminal(v) => return WaitEnd::Terminal(v),
        }
    }
}

/// One already-queued control frame, classified for a stream that ended first.
enum QueuedCtl {
    Ignore,
    /// `exec-close`: the clean end, with the exact status and byte counts.
    Ended,
    /// A close/refusal that must be relayed as-is (code/as/reinvite intact).
    Terminal(Value),
}

fn queued_ctl(
    v: &Value,
    sid: u32,
    status: &mut Option<i32>,
    want_out: &mut Option<u64>,
    want_err: &mut Option<u64>,
) -> QueuedCtl {
    match v["type"].as_str() {
        Some("exec-close") if v["sid"].as_u64() == Some(sid as u64) => {
            *status = v["status"].as_i64().map(|s| s as i32);
            *want_out = v["out_bytes"].as_u64();
            *want_err = v["err_bytes"].as_u64();
            QueuedCtl::Ended
        }
        Some("l2-close") if v["sid"].as_u64() == Some(sid as u64) => QueuedCtl::Terminal(v.clone()),
        Some("link-revoked") => QueuedCtl::Terminal(v.clone()),
        _ => QueuedCtl::Ignore,
    }
}

/// The peer's answer to a warm `exec-open`, or the honest reason there was none.
/// Is this refusal the acceptor's "sid in use" (refused before anything was
/// registered or spawned)? Only an `l2-close` carries it.
fn is_sid_in_use(frame: &Value) -> bool {
    frame["type"].as_str() == Some("l2-close")
        && frame["err"].as_str() == Some(crate::l2::mux::SID_IN_USE)
}

enum Ack {
    /// Opened; the end the peer named (`ends`) when the capability ends soon.
    Opened(Option<u64>),
    /// Served and already ended: the peer's `exec-close` arrived before its
    /// ack (the close rides behind the output, the ack does not, so a lost and
    /// resent ack can come later). The close is the answer.
    Served(Value),
    /// The peer answered with a refusal: the exact `l2-close`/`link-revoked`
    /// frame, so the CLI can render its code/as/reinvite remedy.
    Refused(Value),
    /// The open may have reached the peer, but no answer did: how it ended.
    /// Never a fallback.
    Failed(crate::link_end::End),
}

async fn await_ack(
    mux: &Arc<Mux>,
    ctl: &mut mpsc::Receiver<Value>,
    t: &Arc<dyn Transport>,
    board: &crate::conn::VerdictBoard,
    pid: &str,
    sid: u32,
    peer: &str,
) -> Ack {
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.tick().await;
    loop {
        tokio::select! {
            msg = ctl.recv() => match msg {
                Some(v) if v["type"].as_str() == Some("exec-open-ack")
                    && v["sid"].as_u64() == Some(sid as u64) => return Ack::Opened(v["ends"].as_u64()),
                Some(v) if v["type"].as_str() == Some("exec-close")
                    && v["sid"].as_u64() == Some(sid as u64) => return Ack::Served(v),
                Some(v) if v["type"].as_str() == Some("l2-close")
                    && v["sid"].as_u64() == Some(sid as u64) =>
                {
                    return Ack::Refused(v);
                }
                Some(v) if v["type"].as_str() == Some("link-revoked") => {
                    return Ack::Refused(v);
                }
                Some(_) => {}
                None => {
                    if let Some(v) = mux.link_revoked() {
                        return Ack::Refused(v);
                    }
                    return match mux.take_close_err(sid).await {
                        Some(reason) => Ack::Refused(reason.close_frame(sid)),
                        None => Ack::Failed(crate::link_end::End::other(&format!(
                            "'{peer}' closed the exec stream before answering"
                        ))),
                    };
                }
            },
            _ = ticker.tick() => {
                if let Some(v) = mux.link_revoked() {
                    return Ack::Refused(v);
                }
                if let Some(end) = link_ended_for_exec(board, pid, t.is_dead(), "before the peer answered") {
                    return Ack::Failed(end);
                }
            }
        }
    }
}

/// The terminal frame for a stream that ended without a status. If the mux
/// recorded a peer close reason, forward that exact `l2-close` so the CLI can
/// render the same refusal the cold path would.
async fn stream_ended(mux: &Arc<Mux>, peer: &str, sid: u32) -> Value {
    if let Some(v) = mux.link_revoked() {
        return v;
    }
    match mux.take_close_err(sid).await {
        Some(reason) => reason.close_frame(sid),
        None => json!({
            "type": "warm-error",
            "err": format!(
                "exec stream ended without an exit status; the peer's close frame did not arrive ('{peer}')"
            ),
        }),
    }
}

/// Has the link this exec rides ended? The transport latched dead, or the
/// one link verdict (the registry's, as the loop last published it) gave it
/// up. No timer of this session's own: a silent peer is the verdict's to call.
fn link_ended_for_exec(
    board: &crate::conn::VerdictBoard,
    pid: &str,
    transport_dead: bool,
    when: &str,
) -> Option<crate::link_end::End> {
    if transport_dead {
        return Some(crate::link_end::End::link_died(when));
    }
    board.lost(pid).then(|| crate::link_end::End::LinkDied {
        when: when.into(),
        cause: Some("the device is unreachable: its session ended".into()),
    })
}

fn warm_error(why: &str) -> Value {
    json!({ "type": "warm-error", "err": why })
}

fn is_warm_error(v: &Value) -> bool {
    v["type"].as_str() == Some("warm-error")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An exec on a link the verdict gives up ends at the verdict, as a typed
    /// link end with its cause, with no silence timer of the exec's own; Up,
    /// Suspect and Proving keep it going.
    #[test]
    fn an_exec_ends_when_the_link_verdict_gives_the_link_up() {
        use crate::link_end::End;
        use filament_proto::link_liveness::Liveness;
        let board = crate::conn::VerdictBoard::default();
        for kept in [Liveness::Up { rtt_ms: 3 }, Liveness::Suspect, Liveness::Proving] {
            board.note("p", kept);
            assert_eq!(link_ended_for_exec(&board, "p", false, "during exec"), None, "{kept:?}");
        }
        board.publish(vec![("p".into(), Liveness::Down)]);
        let end = link_ended_for_exec(&board, "p", false, "during exec").expect("a Down link ends the exec");
        assert!(matches!(&end, End::LinkDied { cause: Some(_), .. }), "{end:?}");
        assert_eq!(crate::link_end::link_died_in(&end.frame()).map(|c| c.is_some()), Some(true));
        board.note("p", Liveness::Up { rtt_ms: 3 });
        assert_eq!(link_ended_for_exec(&board, "p", true, "during exec"), Some(End::link_died("during exec")), "a latched transport ends it too");
    }

    struct Alive;
    #[async_trait::async_trait]
    impl Transport for Alive {
        async fn send_control(&self, _msg: &Value) -> anyhow::Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn is_dead(&self) -> bool {
            false
        }
        fn is_alive(&self) -> bool {
            true
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// The peer's answer to an exec open is waited for until it comes or the
    /// link verdict gives the link up, never on a timer: on a starved link
    /// the open and its answer queue behind seconds of other traffic (the
    /// direct slow-link gate at 64 kbit/s, run 21: the open took 9 s to reach
    /// the peer, its answer queued behind 7 s more, and the 10.6 s wait gave
    /// up on a live session, which the CLI then printed as a dead link).
    #[tokio::test]
    async fn an_exec_open_answered_late_on_a_live_link_is_opened() {
        use filament_proto::link_liveness::Liveness;
        let t: Arc<dyn Transport> = Arc::new(Alive);
        let mux = Mux::new(t.clone(), Arc::new(crate::host::NoHost));
        let board = crate::conn::VerdictBoard::default();
        board.note("p", Liveness::Suspect);
        let sid = 0x8000_0011;
        let (tx, mut ctl) = mpsc::channel(4);
        tokio::spawn(async move {
            // allowance: time. The answer comes later than the 10.6 s the
            // wait once allowed a 200 ms link.
            tokio::time::sleep(Duration::from_secs(12)).await;
            let _ = tx.send(json!({ "type": "exec-open-ack", "sid": sid })).await;
        });
        let acked = await_ack(&mux, &mut ctl, &t, &board, "p", sid, "m2").await;
        assert!(matches!(acked, Ack::Opened(None)), "{:?}", match acked { Ack::Failed(w) => w.text(), _ => "another answer".into() });
        // The verdict giving the link up is what ends the wait.
        let (_tx, mut ctl) = mpsc::channel::<Value>(4);
        board.publish(vec![("p".into(), Liveness::Down)]);
        let gone = await_ack(&mux, &mut ctl, &t, &board, "p", sid, "m2").await;
        assert!(
            matches!(&gone, Ack::Failed(e) if crate::link_end::link_died_in(&e.frame()).is_some()),
            "{:?}",
            match gone { Ack::Failed(w) => w.text(), _ => "another answer".into() }
        );
    }

    /// Every wait for the peer's answer is the link's answer wait: no fixed
    /// per-request bound in the exec paths.
    #[test]
    fn exec_waits_are_derived_from_the_links_round_trip() {
        for path in ["crates/filament-peerloop/src/l2/warm_exec.rs", "cli/src/exec_send.rs"] {
            let (_, text) = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src/l2", "cli/src"])
                .into_iter()
                .find(|(rel, _)| rel.ends_with(path))
                .expect("scanned");
            let prod = tunlion_source_scan::production(&text);
            for line in prod.lines() {
                let fixed = line.contains("ACK_WAIT") || line.contains("EXEC_TAIL_DRAIN") || line.contains("timeout(std::time::Duration::from_secs(10)") || line.contains("Instant::now() + std::time::Duration::from_secs(3)");
                assert!(!fixed || line.contains("const ") || line.contains("answer_wait("), "{path}: a fixed answer wait: {}", line.trim());
            }
        }
    }

    /// A warm request that found no warm path is held or answered by one
    /// decision, `conn::hold_or_answer_miss`: no request site asks what is in
    /// flight or holds a request itself, and no hold has a clock of its own.
    #[test]
    fn every_warm_miss_takes_the_one_hold_decision() {
        let sources = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src"]);
        let mut sites = 0;
        for (rel, text) in &sources {
            if rel.contains("/tests/") || rel.ends_with("tests.rs") {
                continue;
            }
            let prod = tunlion_source_scan::production(text);
            if rel.ends_with("filament-peerloop/src/conn.rs") {
                assert!(!prod.contains("WARM_HOLD"), "a hold clock beside the in-flight link's deadline");
                continue;
            }
            for needle in ["replacement_connecting(", ".hold_request(", "link_in_flight("] {
                assert!(!prod.contains(needle), "{rel}: {needle} outside the one decision");
            }
            sites += prod.matches("hold_or_answer_miss(").count();
        }
        assert_eq!(sites, 3, "exec, pty and send each take the one decision");
    }

    /// Every exit of the warm exec before its session releases both of its
    /// streams before anything else awaits the link. The lost-answer exit
    /// sent its best-effort `l2-close` first, and on a starved link that send
    /// waits out its bound: at 64 kbit/s (slow-link run 19, relayed) probe
    /// execs failed before the ack about once a second while each still held
    /// its two streams, the link's eight were taken by execs already given
    /// up, and the peer's own exec was refused "too many streams".
    #[test]
    fn every_early_exit_releases_its_streams_before_awaiting_the_link() {
        let (_, text) = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src/l2"])
            .into_iter()
            .find(|(rel, _)| rel.ends_with("l2/warm_exec.rs"))
            .expect("warm_exec.rs is scanned");
        let prod = tunlion_source_scan::production(&text);
        let body = prod.split("async fn run_warm_exec(").nth(1).expect("run_warm_exec");
        let body = body.split("let sock = match ends").next().expect("the early exits");
        // Each exit: the text from a branch's start to its `return;`.
        // The open's own send is what the streams are for; every other
        // exit releases them before it awaits the link.
        for exit in body.split("return;").filter(|e| e.contains("mux.drop_stream(sid)") && !e.contains("send_control(&open)")) {
            let tail = exit.rsplit("=>").next().unwrap_or(exit);
            let drop_at = tail.find("mux.drop_stream(sid)").expect("dropped");
            if let Some(send_at) = tail.find(".send_control(") {
                assert!(send_at > drop_at, "an early exit awaits the link before releasing its streams:\n{}", tail.trim());
            }
        }
    }

    /// The exec keeps no liveness timer of its own beside the link verdict.
    #[test]
    fn the_exec_session_has_no_silence_timer_of_its_own() {
        let (_, text) = tunlion_source_scan::workspace_sources(&["crates/filament-peerloop/src/l2"])
            .into_iter()
            .find(|(rel, _)| rel.ends_with("l2/warm_exec.rs"))
            .expect("warm_exec.rs is scanned");
        let prod = tunlion_source_scan::production(&text);
        assert!(!prod.contains("EXEC_PEER_SILENT") && !prod.contains("last_heard"), "a second liveness verdict beside the link's");
    }


    /// A fast command can drain stdout before the select ever polls the
    /// control channel. When the pipe then ends, a QUEUED `exec-close` must be
    /// honoured (status + exact byte counts), not replaced by the generic
    /// "no exit status" terminal.
    /// The control frame may be a few milliseconds behind the pipe end. The
    /// helper must wait for it within the grace, not substitute a generic end.
    #[tokio::test]
    async fn a_late_exec_close_is_waited_for_not_replaced() {
        let sid = 0x8000_0009;
        let (tx, mut rx) = mpsc::channel(4);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = tx
                .send(json!({
                    "type": "exec-close", "sid": sid,
                    "status": 0, "out_bytes": 2, "err_bytes": 0,
                }))
                .await;
        });
        let mut status = None;
        let mut want_out = None;
        let mut want_err = None;
        let end = wait_queued_ctl(
            &mut rx,
            sid,
            &mut status,
            &mut want_out,
            &mut want_err,
            Duration::from_millis(500),
        )
        .await;
        assert!(matches!(end, WaitEnd::Ended));
        assert_eq!(status, Some(0));
        assert_eq!(want_out, Some(2));
    }

    #[test]
    fn a_queued_exec_close_survives_the_output_pipe_ending_first() {
        let sid = 0x8000_0007;
        let mut status = None;
        let mut want_out = None;
        let mut want_err = None;
        let close = json!({
            "type": "exec-close", "sid": sid,
            "status": 3, "out_bytes": 11, "err_bytes": 4,
        });
        assert!(matches!(
            queued_ctl(&close, sid, &mut status, &mut want_out, &mut want_err),
            QueuedCtl::Ended
        ));
        assert_eq!(status, Some(3));
        assert_eq!(want_out, Some(11));
        assert_eq!(want_err, Some(4));

        let mut s = None;
        let mut o = None;
        let mut e = None;
        let refusal = json!({ "type": "l2-close", "sid": sid, "err": "denied" });
        assert!(matches!(
            queued_ctl(&refusal, sid, &mut s, &mut o, &mut e),
            QueuedCtl::Terminal(_)
        ));
        let other_sid = json!({ "type": "exec-close", "sid": sid + 1, "status": 0 });
        assert!(matches!(
            queued_ctl(&other_sid, sid, &mut s, &mut o, &mut e),
            QueuedCtl::Ignore
        ));
    }
}

#[cfg(test)]
mod sid_in_use_tests {
    use super::is_sid_in_use;
    use serde_json::json;

    /// Only the acceptor's "sid in use" close is the fallback case; every other
    /// refusal stays final (no replay of an exec the peer may have run).
    #[test]
    fn only_a_sid_in_use_close_falls_back() {
        assert!(is_sid_in_use(&json!({ "type": "l2-close", "sid": 1, "err": "sid in use" })));
        assert!(!is_sid_in_use(&json!({ "type": "l2-close", "sid": 1, "err": "too many streams" })));
        assert!(!is_sid_in_use(&json!({ "type": "l2-close", "sid": 1 })));
        assert!(!is_sid_in_use(&json!({ "type": "link-revoked", "err": "sid in use" })));
    }
}
