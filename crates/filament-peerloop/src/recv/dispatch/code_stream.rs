//! A code receive's transfer events are bound to the code-authorized link.

use super::*;

/// A code receive's transfer events are bound to the code-authorized link. Pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CodeStreamAction {
    Continue,
    Ignore,
    /// End the transfer: release the peer's in-flight streams.
    Retire,
}

/// The transfer event a code receive is deciding for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CodeStreamEvent {
    Ready,
    Chunk,
    FileEnd,
    Completion,
    Cancel,
}

impl CodeStreamEvent {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Ready => "a ready channel",
            Self::Chunk => "a chunk",
            Self::FileEnd => "file-end",
            Self::Completion => "a completion",
            Self::Cancel => "file-cancel",
        }
    }
}

pub(super) fn code_stream_action(
    recv_code_path: bool,
    recv_pake_done: bool,
    code_peer: bool,
    continuation: Option<CodeContinuation>,
    event: CodeStreamEvent,
) -> CodeStreamAction {
    if !recv_code_path {
        return CodeStreamAction::Continue;
    }
    if !recv_pake_done {
        return CodeStreamAction::Ignore;
    }
    match continuation {
        Some(CodeContinuation::Holds) => CodeStreamAction::Continue,
        Some(CodeContinuation::Lost) if code_peer => CodeStreamAction::Retire,
        // A completion finishes bytes already written; it needs no link.
        Some(CodeContinuation::NoLink) if code_peer && event == CodeStreamEvent::Completion => {
            CodeStreamAction::Continue
        }
        _ => CodeStreamAction::Ignore,
    }
}

/// Remove and return `pid`'s in-flight streams.
pub(super) fn take_streams_of<V>(by_sid: &mut HashMap<(String, u32), V>, pid: &str) -> Vec<V> {
    let keys: Vec<(String, u32)> = by_sid.keys().filter(|(p, _)| p == pid).cloned().collect();
    keys.into_iter().filter_map(|k| by_sid.remove(&k)).collect()
}

pub(super) const CODE_LINK_REBUILT_RECV: &str = "transfer stopped: the connection to the sender was rebuilt after the code was confirmed, so nothing more is accepted on this code. Any partial file is kept; ask for a FRESH code.";

/// `Ok(true)`: act on the event. `Ok(false)`: ignore it. `Err`: the transfer
/// ends; `pid`'s streams are flushed to their `.part` (kept) and released.
pub(super) async fn apply_code_stream_action(
    action: CodeStreamAction,
    by_sid: &mut HashMap<(String, u32), IncomingFile>,
    pid: &str,
    log: &dyn LogSink,
    event: CodeStreamEvent,
) -> Result<bool> {
    match action {
        CodeStreamAction::Continue => Ok(true),
        CodeStreamAction::Ignore => {
            log.debug(&format!(
                "recv: ignoring {} from {pid}: not on the code's confirmed link",
                event.label()
            ));
            Ok(false)
        }
        CodeStreamAction::Retire => {
            for inc in take_streams_of(by_sid, pid) {
                let f = inc.file.clone();
                let _ = crate::sim_rt::run_blocking(move || {
                    let _ = f.sync_all();
                })
                .await;
                log.debug(&format!(
                    "{}: kept at {}",
                    inc.name,
                    crate::present::human(inc.received.load(Ordering::Relaxed))
                ));
            }
            log.critical(&log.paint(Tone::Warn, CODE_LINK_REBUILT_RECV));
            Err(anyhow!(CODE_LINK_REBUILT_RECV))
        }
    }
}

/// Code path: decide and apply [`code_stream_action`] for `pid`'s current link.
#[allow(clippy::too_many_arguments)]
pub(super) async fn admit_code_stream_event(
    conn: &Conn,
    cache: &mut CodeAuthorityCache,
    recv_code_path: bool,
    recv_pake_done: bool,
    pid: &str,
    by_sid: &mut HashMap<(String, u32), IncomingFile>,
    log: &dyn LogSink,
    event: CodeStreamEvent,
) -> Result<bool> {
    if !recv_code_path {
        return Ok(true);
    }
    let code_peer = conn.code_session.as_ref().is_some_and(|s| s.sid() == pid);
    let continuation = if recv_pake_done {
        Some(conn.code_continuation(pid, cache).await)
    } else {
        None
    };
    let action = code_stream_action(recv_code_path, recv_pake_done, code_peer, continuation, event);
    apply_code_stream_action(action, by_sid, pid, log, event).await
}
