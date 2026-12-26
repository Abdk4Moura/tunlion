//! WARM STREAM VERIFICATION: prove a held link still delivers before committing
//! a client to it.
//!
//! These are the `l2` helpers the daemon's warm-reuse handlers use, moved out of
//! `cli/src/l2.rs` with their bodies unchanged. They are host-free: a mux, a
//! port/session and a duration in, a verdict out. The daemon handlers that
//! decide what to do with the verdict live in [`crate::daemon_ctl`].

use anyhow::{anyhow, Result};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};

use crate::l2::mux::{serve_stream, Mux, OpenOutcome, PipeItem};

/// How long warm-reuse waits for the first inbound frame proving a held link
/// still delivers, before treating it as a zombie. A healthy link answers in ~1
/// RTT; for ssh that frame is sshd's banner and for pty the shell prompt, both of
/// which the peer sends UNPROMPTED, so the wait overlaps work we needed anyway.
/// Only a black-holed link burns the whole window. Override with
/// TUNLION_WARM_VERIFY_MS.
pub fn warm_verify_window() -> std::time::Duration {
    let ms = std::env::var("TUNLION_WARM_VERIFY_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(2500);
    std::time::Duration::from_millis(ms)
}

/// Open one stream to `peer:rport`, sending l2-open and waiting (briefly) until
/// the inbound pipe is wired. Returns the registered receiver. The initiator
/// registers its OWN pipe up front so a server-speaks-first protocol (ssh
/// banner) can't lose bytes.
pub async fn open_stream(mux: &Arc<Mux>, rport: u16) -> Result<(u32, mpsc::Receiver<PipeItem>)> {
    let (sid, rx) = reserve_stream(mux)
        .await
        .map_err(|LocalRefusal(why)| anyhow!(why))?;
    send_l2_open(mux, sid, rport).await?;
    Ok((sid, rx))
}

/// The peer refused our open because the sid we chose is already live on its
/// end (crossed opens on a link whose ends took the same sid role). That is
/// bookkeeping, not the peer's answer about the target, so it reads as
/// `Unavailable`: the link is kept and the client falls back to a fresh path.
fn sid_in_use_on_peer(sid: u32) -> String {
    format!("the peer already uses sid {sid:#x} on this link")
}

/// This end could not register a fresh sid for a new stream. That is local
/// bookkeeping (the stream table refused the sid), NOT evidence about the
/// link: nothing was sent, and the link may be carrying live sessions.
pub struct LocalRefusal(pub String);

/// Allocate a fresh sid and register its inbound pipe. alloc_sid hands out a
/// fresh sid, so register should never refuse; the refusal is still surfaced
/// (never ignored, which would re-open the collision hole) but as a
/// [`LocalRefusal`], so no caller mistakes it for a dead link.
async fn reserve_stream(mux: &Arc<Mux>) -> std::result::Result<(u32, mpsc::Receiver<PipeItem>), LocalRefusal> {
    let Some(slot) = mux.reserve_local(1).await else {
        return Err(LocalRefusal("l2 open: the link is gone".into()));
    };
    let sid = mux.alloc_sid();
    match mux.register_local(sid, slot).await {
        Some(rx) => Ok((sid, rx)),
        None => Err(LocalRefusal(format!("l2 open: sid {sid:#x} already in use"))),
    }
}

async fn send_l2_open(mux: &Arc<Mux>, sid: u32, rport: u16) -> Result<()> {
    // The dial target is ALWAYS 127.0.0.1 in production (localhost-only is the
    // contract). TUNLION_L2_DIALHOST is a TEST-ONLY override so the SSRF gate
    // can drive a non-loopback open and observe the acceptor refuse it.
    let host = std::env::var("TUNLION_L2_DIALHOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    if let Err(e) = mux
        .transport()
        .send_control(&json!({ "type": "l2-open", "sid": sid, "host": host, "rport": rport }))
        .await
    {
        // The open never left: release the sid we registered for it.
        mux.drop_stream(sid).await;
        return Err(e);
    }
    Ok(())
}

/// Confirm a just-opened warm stream (`sid` + its inbound `rx`) actually delivers,
/// BEFORE the caller commits the client to it. Waits up to `verify` for the first
/// inbound frame - data OR an l2-close (a real refusal): either proves the link is
/// alive. Returns the frame so the caller can replay it (no bytes lost). `Err` if
/// nothing arrives in time: a ZOMBIE link, up at the QUIC layer but black-holing
/// new streams, so the caller drops it and falls back to a fresh establish rather
/// than handing the client a dead connection (which would stall until ITS own
/// timeout - the 25s ssh ConnectTimeout we measured). Verifying first means the
/// fallback is immediate and the client never sends bytes into a black hole.
async fn verify_first_frame(
    mux: &Arc<Mux>,
    sid: u32,
    mut rx: mpsc::Receiver<PipeItem>,
    verify: std::time::Duration,
) -> Result<(PipeItem, mpsc::Receiver<PipeItem>)> {
    match tokio::time::timeout(verify, rx.recv()).await {
        Ok(Some(first)) => Ok((first, rx)),
        Ok(None) => Err(anyhow!("warm stream closed before any frame")),
        Err(_) => {
            // Best-effort tear-down of the half-open sid on the peer, then bail so
            // the caller drops this zombie link and establishes fresh.
            mux.drop_stream(sid).await;
            let _ = mux
                .transport()
                .send_control(&json!({ "type": "l2-close", "sid": sid }))
                .await;
            Err(anyhow!(
                "warm link unresponsive after {}ms (zombie)",
                verify.as_millis()
            ))
        }
    }
}

/// Open an L2 stream over a warm link and CONFIRM the peer responds before the
/// caller commits the client. Returns (sid, first_frame, remaining_rx) once the
/// first inbound frame lands. `Err` on a zombie link (see `verify_first_frame`).
/// Production goes through `open_stream_verified_reason` (the daemon must tell a
/// refusal from a zombie); this flattening of it is what the zombie tests pin.
#[doc(hidden)]
pub async fn open_stream_verified(
    mux: &Arc<Mux>,
    rport: u16,
    verify: std::time::Duration,
) -> Result<(u32, PipeItem, mpsc::Receiver<PipeItem>)> {
    match open_stream_verified_reason(mux, rport, verify).await {
        WarmOpen::Opened(sid, first, rx) => Ok((sid, first, rx)),
        WarmOpen::Refused(reason) => Err(anyhow!("warm stream refused: {}", reason.reason)),
        WarmOpen::Unavailable(why) => Err(anyhow!("warm stream unavailable: {why}")),
        WarmOpen::Dead(e) => Err(e),
    }
}

/// `open_stream_verified`, but a REFUSAL stays a refusal. The plain version maps
/// a peer's `l2-close{err}` to the same error as a zombie link, so the daemon
/// dropped a healthy warm link every time a forward was refused, and the client
/// fell to a cold path that refused again with nothing on its terminal.
///
/// `Unavailable` is this end's own refusal (the stream table would not take a
/// fresh sid). Nothing was sent and the link says nothing about its health, so
/// a caller must NOT drop the link for it; it may fall back to another path.
pub enum WarmOpen {
    Opened(u32, PipeItem, mpsc::Receiver<PipeItem>),
    Refused(crate::refusal::Refused),
    Unavailable(String),
    Dead(anyhow::Error),
}

pub async fn open_stream_verified_reason(
    mux: &Arc<Mux>,
    rport: u16,
    verify: std::time::Duration,
) -> WarmOpen {
    let (sid, rx) = match reserve_stream(mux).await {
        Ok(v) => v,
        Err(LocalRefusal(why)) => return WarmOpen::Unavailable(why),
    };
    if let Err(e) = send_l2_open(mux, sid, rport).await {
        return WarmOpen::Dead(e);
    }
    match verify_first_frame(mux, sid, rx, verify).await {
        Ok((first, rx)) => WarmOpen::Opened(sid, first, rx),
        // on_close records the reason BEFORE it closes the pipe the verify
        // reads, so a refusal is always visible here.
        Err(e) => match mux.take_close_err(sid).await {
            Some(r) if r.reason == crate::l2::mux::SID_IN_USE => {
                WarmOpen::Unavailable(sid_in_use_on_peer(sid))
            }
            Some(r) => WarmOpen::Refused(r),
            None => WarmOpen::Dead(e),
        },
    }
}

/// How a member stream open ended (see [`open_member_stream`]).
pub enum MemberOpen {
    /// The peer acked: the sid, the inbound pipe and the ack frame.
    Opened(u32, mpsc::Receiver<PipeItem>, serde_json::Value),
    /// The peer answered with a refusal; the link is healthy.
    Refused(crate::refusal::Refused),
    /// This end could not use the link for it (its own sid table).
    Unavailable(String),
    /// The open never left, or the peer said nothing in `wait`: the link does
    /// not deliver.
    Dead(String),
}

/// ONE open for every stream a member is reached by: allocate the sid, send
/// `open` (the frame, `sid` filled in here) over the existing link's `mux` and
/// wait for the acceptor's `*-open-ack` or its refusal. The caller bridges the
/// returned pipe. mount, sync and any later stream verb open through this;
/// none of them dials a member itself.
pub async fn open_member_stream(mux: &Arc<Mux>, mut open: serde_json::Value, wait: Duration) -> MemberOpen {
    let Some(slot) = mux.reserve_local(1).await else {
        return MemberOpen::Unavailable("the link is gone".into());
    };
    let sid = mux.alloc_sid();
    let Some(rx) = mux.register_local(sid, slot).await else {
        return MemberOpen::Unavailable(format!("sid {sid:#x} already in use"));
    };
    let outcome = mux.arm_open_ack(sid).await;
    open["sid"] = json!(sid);
    if let Err(e) = mux.transport().send_control(&open).await {
        mux.drop_stream(sid).await;
        return MemberOpen::Dead(e.to_string());
    }
    match tokio::time::timeout(wait, outcome).await {
        Ok(Ok(crate::l2::mux::OpenOutcome::Opened(ack))) => MemberOpen::Opened(sid, rx, ack),
        Ok(Ok(crate::l2::mux::OpenOutcome::Refused(reason))) => {
            mux.drop_stream(sid).await;
            MemberOpen::Refused(reason)
        }
        Ok(Ok(crate::l2::mux::OpenOutcome::ClosedWithoutAck)) => {
            mux.drop_stream(sid).await;
            MemberOpen::Refused(crate::refusal::Refused::plain("connection closed by the peer"))
        }
        Ok(Err(_)) | Err(_) => {
            mux.drop_stream(sid).await;
            MemberOpen::Dead("no answer to the open".into())
        }
    }
}

/// Bridge a verified warm stream to the client `sock`, replaying the already-read
/// `first` frame so no peer bytes are lost.
pub async fn serve_verified_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mux: Arc<Mux>,
    sid: u32,
    sock: S,
    first: PipeItem,
    rx: mpsc::Receiver<PipeItem>,
) {
    serve_stream(mux, sid, sock, rx, true, Some(first), None, None).await;
}

/// [`serve_verified_stream`] that returns the trailing close instead of
/// sending it (see [`crate::l2::mux::serve_stream_until_close`]).
pub async fn serve_verified_stream_until_close<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mux: Arc<Mux>,
    sid: u32,
    sock: S,
    first: Option<PipeItem>,
    rx: mpsc::Receiver<PipeItem>,
) -> crate::l2::mux::StreamEnd {
    crate::l2::mux::serve_stream_until_close(mux, sid, sock, rx, first, None, None).await
}

/// WARM pty (daemon side): open a PTY on the peer over an EXISTING link's `mux`,
/// sending `pty-open` (vs `open_stream`'s `l2-open`). Returns the sid + inbound
/// pipe; the caller bridges with `serve_opened_stream` and relays `pty-resize` by
/// the sid. `session` keys the peer's persistent PTY so a reconnect reattaches.
/// The remote acceptor serves this exactly as a cold `pty-open`.
async fn open_pty_stream(
    mux: &Arc<Mux>,
    session: &str,
    cols: u16,
    rows: u16,
    term: &str,
    cmd: &str,
    ask: Option<crate::consent::Ask>,
    account: Option<&str>,
    resume_from: Option<u64>,
) -> std::result::Result<(u32, mpsc::Receiver<PipeItem>, oneshot::Receiver<OpenOutcome>), PtyOpenError> {
    let Some(slot) = mux.reserve_local(1).await else {
        return Err(PtyOpenError::Local("pty open: the link is gone".into()));
    };
    let sid = mux.alloc_sid();
    let Some(rx) = mux.register_local(sid, slot).await else {
        return Err(PtyOpenError::Local(format!("pty open: sid {sid:#x} already in use")));
    };
    // Armed before the send, so the acceptor's ack (or refusal) cannot race
    // past it.
    let acked = mux.arm_open_ack(sid).await;
    let ctl = pty_open_frame(sid, session, cols, rows, term, cmd, ask, account, resume_from);
    if mux.transport().send_control(&ctl).await.is_err() {
        mux.drop_stream(sid).await;
        return Err(PtyOpenError::Send);
    }
    Ok((sid, rx, acked))
}

/// The `pty-open` frame the daemon sends for a warm shell. A reattach
/// (`resume_from`: the bytes its client already showed) is RESUME-ONLY, the
/// same frame the cold reattach sends: the acceptor reattaches the live
/// session and replays only what was missed, or answers "no such session"
/// and never starts a fresh shell in its place. Pure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pty_open_frame(
    sid: u32,
    session: &str,
    cols: u16,
    rows: u16,
    term: &str,
    cmd: &str,
    ask: Option<crate::consent::Ask>,
    account: Option<&str>,
    resume_from: Option<u64>,
) -> serde_json::Value {
    let mut ctl = json!({
        "type": "pty-open", "sid": sid, "session": session, "cols": cols, "rows": rows, "term": term
    });
    if !cmd.is_empty() {
        ctl["cmd"] = json!(cmd);
    }
    if let Some(n) = resume_from {
        ctl["resume"] = json!(true);
        ctl["resume_from"] = json!(n);
    } else if let Some(ask) = ask {
        // A reattach asks for nothing: the session was granted when it opened.
        ctl["ask"] = ask.to_json();
    }
    if let Some(account) = account {
        ctl["as"] = json!(account);
    }
    ctl
}

/// Why [`open_pty_stream`] did not open: a local sid refusal (link untouched)
/// or a send failure (the link is gone).
enum PtyOpenError {
    Local(String),
    Send,
}

/// Verdict of a verified warm pty open, decided where the sid is in scope
/// (the caller never sees it on failure, so reason/link checks that need it
/// live here, not at the call site).
/// - Opened: first frame arrived, session bridged from here.
/// - Refused: the peer answered with a close reason (definitive; report it).
/// - LinkDead: our link died under the verify (or the open never left):
///   the caller drops it and falls back to cold, which re-verifies there.
/// - Unavailable: this end refused its own fresh sid (stream-table
///   bookkeeping). Nothing was sent; the link is NOT dropped, the caller
///   falls back to a cold path.
/// - Silent: stream closed with no reason on a live link. Every refusal
///   carries err, so this is a CLEAN session end with no output (fast
///   `true`), never a denial: the caller accepts and closes at once so
///   the client reads EOF as a clean exit, mirroring the cold path.
pub enum WarmPtyVerdict {
    Opened(u32, Option<PipeItem>, mpsc::Receiver<PipeItem>),
    Refused(crate::refusal::Refused),
    LinkDead,
    Unavailable(String),
    Silent,
}

/// What answered a warm pty open first.
enum PtyAnswer {
    Frame(Option<PipeItem>),
    Ack(Option<OpenOutcome>),
}

/// The peer closed the open with `reason`: a crossed sid is bookkeeping (fall
/// back, keep the link), anything else is its definitive refusal.
async fn pty_refused(mux: &Arc<Mux>, sid: u32, reason: crate::refusal::Refused) -> WarmPtyVerdict {
    if reason.reason == crate::l2::mux::SID_IN_USE {
        WarmPtyVerdict::Unavailable(sid_in_use_on_peer(sid))
    } else {
        mux.drop_stream(sid).await;
        WarmPtyVerdict::Refused(reason)
    }
}

pub async fn open_pty_stream_verified(
    mux: &Arc<Mux>,
    session: &str,
    cols: u16,
    rows: u16,
    term: &str,
    cmd: &str,
    ask: Option<crate::consent::Ask>,
    account: Option<&str>,
    resume_from: Option<u64>,
    verify: std::time::Duration,
) -> WarmPtyVerdict {
    let (sid, mut rx, mut acked) =
        match open_pty_stream(mux, session, cols, rows, term, cmd, ask, account, resume_from).await {
            Ok(v) => v,
            // A local sid refusal is bookkeeping on this end: fall back without
            // touching the link (it may carry live shells). A send failure means
            // the link is already gone. Neither is a refusal the peer sent.
            Err(PtyOpenError::Local(why)) => return WarmPtyVerdict::Unavailable(why),
            Err(PtyOpenError::Send) => return WarmPtyVerdict::LinkDead,
        };
    // The link delivered when the acceptor ANSWERED: its `pty-open-ack` or the
    // first output frame, whichever arrives first. The first frame alone is
    // not an answer a reattach always gets: a session whose program printed
    // nothing since its client last read has nothing to replay, and waiting
    // for output there read a live link as a zombie and dropped it.
    let answer = tokio::time::timeout(verify, async {
        // The ack first: a refusal is handed to the open waiter BEFORE the
        // stream is dropped (`Mux::on_close`), so when both are ready the
        // closed pipe must not be read as a silent end that lost the reason.
        tokio::select! {
            biased;
            outcome = &mut acked => PtyAnswer::Ack(outcome.ok()),
            item = rx.recv() => PtyAnswer::Frame(item),
        }
    })
    .await;
    match answer {
        Ok(PtyAnswer::Frame(Some(first))) => {
            // Disarm the ack: a later close is then recorded as the
            // session's reason, never handed to a waiter nobody reads.
            let _ = mux.take_open_ack(sid).await;
            WarmPtyVerdict::Opened(sid, Some(first), rx)
        }
        Ok(PtyAnswer::Ack(Some(OpenOutcome::Opened(_)))) => WarmPtyVerdict::Opened(sid, None, rx),
        Ok(PtyAnswer::Ack(Some(OpenOutcome::Refused(reason)))) => pty_refused(mux, sid, reason).await,
        Ok(PtyAnswer::Frame(None)) | Ok(PtyAnswer::Ack(_)) => {
            // Pipe closed with no frames: a recorded close reason means the
            // peer answered (refusal); a dead link means the verify raced a
            // flap (the mux entry dies with the link) -- fall back. Silent
            // close on a live link stays the legacy refusal.
            let _ = mux.take_open_ack(sid).await;
            if let Some(reason) = mux.take_close_err(sid).await {
                pty_refused(mux, sid, reason).await
            } else if !mux.transport().is_alive() {
                WarmPtyVerdict::LinkDead
            } else {
                WarmPtyVerdict::Silent
            }
        }
        Err(_) => {
            // Timeout (zombie): same teardown verify_first_frame performs --
            // free the half-open sid, tell the peer, and let the caller drop
            // the link and fall back.
            mux.drop_stream(sid).await;
            let _ = mux
                .transport()
                .send_control(&json!({ "type": "l2-close", "sid": sid }))
                .await;
            WarmPtyVerdict::LinkDead
        }
    }
}

/// Bridge an already-opened L2 stream (`sid` + its inbound `rx`) to a local
/// `stream` (the warm pty client's control stream), running to completion (stream
/// EOF or peer FIN). The daemon's warm-pty path uses this after a verified open.
pub async fn serve_opened_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mux: Arc<Mux>,
    sid: u32,
    stream: S,
    rx: mpsc::Receiver<PipeItem>,
) {
    serve_stream(mux, sid, stream, rx, true, None, None, None).await;
}
