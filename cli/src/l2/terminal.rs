//! Interactive and one-shot PTY terminal client, raw mode, and stdin/stdout bridging.

use filament_peerloop::link_manager::liveness::writable;
use super::pty_session::SESSION_DETACHED_IDLE;
use super::{Mux, OpenOutcome, bring_up_to_known, pump_initiator};
use crate::net::Transport;
use anyhow::{Result, anyhow, bail};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// Warm-pty variant of `pump_stdio_over` that draws input from the SHARED,
/// invocation-long stdin reader instead of its own `tokio::io::stdin()`. The pty
/// client can hand off warm->cold on a drop, so both halves MUST consume the one
/// fd0 reader or a stale singleton swallows input after the handoff (see
/// `spawn_stdin_reader`). `pending` preserves an input chunk pulled just as the
/// warm socket died so the cold reattach re-sends it. Returns when the socket's
/// remote half closes (warm session over: a drop OR a clean shell exit).
async fn pump_warm_pty_stdio(
    sock: tunlion_client::ControlStream,
    stdin_rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    pending: &mut Option<Vec<u8>>,
    received: &mut u64,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(sock);
    if let Some(buf) = pending.take() {
        if wr.write_all(&buf).await.is_err() {
            *pending = Some(buf);
            return Ok(());
        }
        let _ = wr.flush().await;
    }
    let mut stdout = tokio::io::stdout();
    let mut buf = [0u8; 16 * 1024];
    loop {
        tokio::select! {
            r = rd.read(&mut buf) => match r {
                Ok(0) | Err(_) => break, // remote half closed: warm session over
                Ok(n) => {
                    stdout.write_all(&buf[..n]).await?;
                    stdout.flush().await?;
                    *received += n as u64;
                }
            },
            chunk = stdin_rx.recv() => match chunk {
                Some(c) if c.is_empty() => { let _ = wr.shutdown().await; } // fd0 EOF
                Some(c) => {
                    if wr.write_all(&c).await.is_err() { *pending = Some(c); break; }
                    let _ = wr.flush().await;
                }
                None => { let _ = wr.shutdown().await; }
            },
        }
    }
    let _ = stdout.flush().await;
    Ok(())
}

/// Pump a one-shot warm pty: stream output to stdout until the command exits.
/// No raw mode, no SIGWINCH, no interactive features. Forwards stdin to match
/// cold path parity (supports `echo hi | tunlion shell peer -- cat`).
async fn pump_warm_pty_one_shot(
    sock: tunlion_client::ControlStream,
    stdin_rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    pending: &mut Option<Vec<u8>>,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(sock);
    if let Some(buf) = pending.take() {
        if wr.write_all(&buf).await.is_err() {
            *pending = Some(buf);
            return Ok(());
        }
        let _ = wr.flush().await;
    }
    // For scripted one-shot: on stdin-EOF, shut down the write-half to signal
    // stdin-EOF to the daemon (cat etc. will see stdin EOF and exit), but do
    // NOT let serve_stream tear down the pty session yet. The daemon's
    // socket_to_dc sees the read-EOF and sends an empty frame (FIN) to the
    // daemon transport, which closes the pty stdin. The daemon keeps the pty
    // open until the command exits, then closes the socket (dc_to_socket
    // finishes as the pty output pipe closes), which we see as read-EOF.
    //
    // Key insight: on a Unix socket, closing the write-half sends FIN to the
    // reader, but the reader half stays open. socket_to_dc sees the FIN and
    // returns Ok(()), but the writer (dc_to_socket) is NOT aborted until the
    // daemon's pty output pipe closes. serve_stream's select! picks up the
    // writer finishing AFTER the reader, not before.
    let mut stdin_done = false;
    let mut stdout = tokio::io::stdout();
    let mut buf = [0u8; 16 * 1024];
    loop {
        tokio::select! {
            r = rd.read(&mut buf) => match r {
                Ok(0) | Err(_) => break, // command exited / link closed
                Ok(n) => {
                    stdout.write_all(&buf[..n]).await?;
                    stdout.flush().await?;
                }
            },
            chunk = stdin_rx.recv(), if !stdin_done => match chunk {
                Some(c) if c.is_empty() => {
                    // stdin-EOF: shut down write-half to signal the daemon.
                    // socket_to_dc sees read-EOF, sends FIN to daemon transport.
                    // Daemon keeps pty open until command exits, then closes socket.
                    let _ = wr.shutdown().await;
                    stdin_done = true;
                }
                Some(c) => {
                    if wr.write_all(&c).await.is_err() { *pending = Some(c); break; }
                    let _ = wr.flush().await;
                }
                None => {
                    // Shared reader gone (only at shutdown) - don't close socket.
                    stdin_done = true;
                }
            },
        }
    }
    let _ = stdout.flush().await;
    Ok(())
}

/// Recovery for the LOCAL terminal at client entry/final exit only. Interactive
/// shell takes ownership of its attached tty; a parent TUI must suspend its own
/// modes before launching the child and restore them after it returns. A killed
/// TUI may leave mouse/focus/paste reports enabled, polluting the next shell's
/// stdin. These bytes belong on local stdout, NEVER in transport frames or the
/// PTY replay ring: the remote application owns modes while attached, including
/// across reconnects. Do not touch the alternate screen or discard scrollback.
const LOCAL_TERMINAL_INPUT_RESET: &[u8] =
    b"\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?1004l\x1b[?2004l";

#[derive(Clone, Copy)]
pub(super) enum LocalTerminalReset {
    Entry,
    Exit,
}

/// The only sink is a local writer, not a Transport. The tty check also applies
/// to final cleanup, so redirected stdout never acquires escape sequences.
pub(super) fn write_local_terminal_reset(
    out: &mut impl std::io::Write,
    is_terminal: bool,
    phase: LocalTerminalReset,
) -> std::io::Result<()> {
    if !is_terminal {
        return Ok(());
    }
    out.write_all(LOCAL_TERMINAL_INPUT_RESET)?;
    if matches!(phase, LocalTerminalReset::Exit) {
        out.write_all(b"\x1b[?1l\x1b>\x1b[?25h")?;
    }
    out.flush()
}

fn reset_terminal_modes(phase: LocalTerminalReset) {
    use std::io::IsTerminal;
    let mut out = std::io::stdout();
    let is_terminal = out.is_terminal();
    let _ = write_local_terminal_reset(&mut out, is_terminal, phase);
}

/// Input that arrived before the remote PTY was ready is kept (typing ahead at
/// "waiting for known device" works), but mouse reports are taken out of it:
/// a terminal an earlier session left in mouse mode reports every mouse move,
/// and those must not reach the new shell as if typed. Runs once, when raw
/// mode is first entered; what is left goes out first through `pending`.
///
/// The bytes are also restored from cooked-mode line discipline to what a raw
/// terminal would have sent (`normalize_cooked_newlines`): Enter reached us as
/// LF, and a Windows ConPTY shell treats LF as "insert a newline in the edit
/// buffer", not "submit". That left the first typed command sitting behind a
/// `>>` continuation prompt until a later raw-mode CR arrived; its output then
/// appeared late (and out of order) with that command. Unix ttys map CR back to
/// LF via ICRNL, so normalizing is safe there too.
fn scrub_typeahead(
    stdin_rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    pending: &mut Option<Vec<u8>>,
) {
    let mut queued = pending.take().unwrap_or_default();
    while let Ok(chunk) = stdin_rx.try_recv() {
        queued.extend_from_slice(&chunk);
    }
    let kept = normalize_cooked_newlines(&strip_mouse_reports(&queued));
    if !kept.is_empty() {
        *pending = Some(kept);
    }
}

/// Undo the terminal's cooked-mode line-ending translation for input typed
/// before raw mode: Enter arrives as LF (`ICRNL`) or CRLF (a Windows console
/// read), while a raw terminal sends the CR a remote PTY expects. `\n` and
/// `\r\n` each become one `\r`; a lone `\r` is already right. This is not
/// applied to piped stdin, where LF is the script's own line ending, nor to
/// raw-mode input, where a deliberate Ctrl+J must reach a remote TUI unchanged.
pub(crate) fn normalize_cooked_newlines(input: &[u8]) -> Vec<u8> {
    CookedNewlines::default().push(input)
}

/// State carried across cooked stdin reads, because a CRLF can be split by the
/// reader: chunk `A\r` followed by chunk `\nB` must be one Enter, not two.
///
/// The CR at the end of a chunk is emitted immediately (no latency, no hold);
/// this only remembers that if the NEXT cooked chunk opens with LF, that LF is
/// the second half of the same line ending.
#[derive(Default)]
pub(crate) struct CookedNewlines {
    /// The last byte emitted from a cooked chunk was a CR.
    cr_at_chunk_end: bool,
}

impl CookedNewlines {
    /// Restore the line endings of ONE cooked chunk. LF and CRLF become one CR;
    /// a lone CR stays CR. An empty chunk changes nothing (the reader's EOF
    /// sentinel never reaches here).
    pub(crate) fn push(&mut self, input: &[u8]) -> Vec<u8> {
        if input.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0;
        // The previous chunk ended in CR. If this one opens with LF, the CR is
        // already out; drop the LF instead of making a second Enter.
        if self.cr_at_chunk_end && input.first() == Some(&b'\n') {
            i = 1;
        }
        self.cr_at_chunk_end = false;
        while i < input.len() {
            match input[i] {
                b'\r' => {
                    out.push(b'\r');
                    if input.get(i + 1) == Some(&b'\n') {
                        // CRLF within this chunk is ONE Enter.
                        i += 1;
                    } else if i + 1 == input.len() {
                        // Remember it for a split CRLF in the next chunk.
                        self.cr_at_chunk_end = true;
                    }
                }
                b'\n' => out.push(b'\r'),
                byte => out.push(byte),
            }
            i += 1;
        }
        out
    }
}

/// One read's contribution to the cooked-input stream. `cooked=false` means the
/// terminal is already raw (or stdin is a pipe): bytes pass through exactly, and
/// any split-CRLF state is cleared so a stale CR can never eat a later raw LF.
pub(crate) fn normalize_stdin_chunk(
    state: &mut CookedNewlines,
    input: &[u8],
    cooked: bool,
) -> Vec<u8> {
    if !cooked {
        state.cr_at_chunk_end = false;
        return input.to_vec();
    }
    state.push(input)
}

/// Queue data from a successful, nonzero stdin read. A suppressed split-CRLF
/// tail can normalize to nothing: do not queue that as the bridge's EOF sentinel.
fn queue_stdin_chunk(
    state: &mut CookedNewlines,
    input: &[u8],
    cooked: bool,
    tx: &mpsc::UnboundedSender<Vec<u8>>,
) -> std::result::Result<(), mpsc::error::SendError<Vec<u8>>> {
    let chunk = normalize_stdin_chunk(state, input, cooked);
    if chunk.is_empty() {
        return Ok(());
    }
    tx.send(chunk)
}

/// Remove terminal mouse reports from `input`: SGR (`ESC [ < b ; x ; y M|m`),
/// urxvt (`ESC [ b ; x ; y M`) and the original X10 form (`ESC [ M` and three
/// bytes). Everything else, keystrokes and other escape sequences, is kept.
pub(crate) fn strip_mouse_reports(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == 0x1b && input.get(i + 1) == Some(&b'[') {
            let rest = &input[i + 2..];
            // X10: ESC [ M Cb Cx Cy
            if rest.first() == Some(&b'M') && rest.len() >= 4 {
                i += 6;
                continue;
            }
            // SGR (with '<') or urxvt (without): digits;digits;digits then M or m
            let body = if rest.first() == Some(&b'<') { &rest[1..] } else { rest };
            let lead = rest.len() - body.len();
            let mut j = 0;
            let mut fields = 1;
            while j < body.len() && (body[j].is_ascii_digit() || body[j] == b';') {
                if body[j] == b';' {
                    fields += 1;
                }
                j += 1;
            }
            let sgr = lead == 1;
            if j > 0 && fields == 3 && j < body.len() && (body[j] == b'M' || (sgr && body[j] == b'm')) {
                i += 2 + lead + j + 1;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// RAII guard: put the local terminal in raw mode for an interactive PTY and
/// ALWAYS restore cooked mode on drop (normal exit, error, or `?`). Without raw
/// mode the local tty line-buffers + echoes and swallows control keys, so a
/// remote TUI (claude/opencode/vim/htop) can't receive keystrokes or escape
/// sequences and renders unusable.
struct RawGuard {
    active: bool,
    /// The console's original modes, restored exactly on drop. On Windows this
    /// is what turns on VT input so mouse and special keys reach the remote PTY
    /// (see platform::ConsoleModes); elsewhere it is a no-op.
    console: crate::platform::ConsoleModes,
}
impl RawGuard {
    fn enable() -> Result<Self> {
        let console = crate::platform::ConsoleModes::snapshot();
        crossterm::terminal::enable_raw_mode()?;
        console.enable_vt();
        // On Windows this must follow enable_vt, otherwise a classic console
        // may not interpret the cleanup escapes. Never repeat on reconnect.
        reset_terminal_modes(LocalTerminalReset::Entry);
        // From here the screen is the remote display: diagnostics go to the
        // session log, never between the remote shell's bytes.
        crate::ui::pty_session_begin();
        Ok(RawGuard { active: true, console })
    }
}
impl Drop for RawGuard {
    fn drop(&mut self) {
        if self.active {
            // Flush reporting/keypad/cursor recovery while VT output is still
            // enabled, before restoring raw mode and the Windows console modes.
            reset_terminal_modes(LocalTerminalReset::Exit);
            let _ = crossterm::terminal::disable_raw_mode();
            self.console.restore();
            eprint!("\r\n");
            // Cooked again: release the terminal and point at the log once.
            crate::ui::pty_session_end();
        }
    }
}

/// The acceptor's answer to a RESUME-only attach whose session is gone: the
/// shell exited while we were away (or on the warm path, which cannot tell a
/// clean exit from a drop, see `pty_cmd`). It is the normal end of a session,
/// never a refusal. The wire string is fixed: older acceptors send exactly it.
///
/// Re-exported from the library, which sends it: the string we compare against
/// is the string this build sends, not a second copy of it.
pub(crate) use filament_peerloop::l2::NO_SUCH_SESSION;

/// Why a single PTY attach ended.
enum PtyOutcome {
    /// The remote shell exited (acceptor sent `l2-close` while the link was
    /// healthy) - we are DONE, do not reconnect.
    Exited,
    /// The link died under us (transport not alive) - the remote PTY session may
    /// still be alive on the acceptor; reconnect and REATTACH the same session.
    Dropped,
    /// The acceptor refused the open with an explicit reason (no shell cap,
    /// acceptor off, stream cap, ...). Nonzero, print the reason.
    Refused(filament_peerloop::refusal::Refused),
    /// The stream closed (or never answered) before we could confirm the peer
    /// opened a shell. Nonzero, with a weaker sentence rather than a confident
    /// wrong one.
    Unconfirmed(String),
}

/// A single, process-lifetime reader of fd0 for the resumable pty client.
///
/// tokio's `io::stdin()` is a GLOBAL singleton backed by an UNCANCELLABLE blocking
/// read thread. The resumable client re-attaches on every link drop (and hands off
/// warm->cold), and the old code spawned a fresh stdin reader per attach then
/// `abort()`ed the previous one. Aborting a task parked in that shared blocking
/// read does NOT stop the read: a stale reader keeps draining fd0 and routing bytes
/// to a DEAD stream, so after a real reattach every keystroke is silently swallowed
/// (observed live: a 30s outage closes QUIC, forces a true reattach, input dies -
/// the read even shows up in strace, it just goes nowhere). Fix: read fd0 exactly
/// ONCE, on a dedicated thread that lives for the whole invocation, and fan chunks
/// to whichever attach is current over an mpsc channel. An empty Vec is the EOF
/// sentinel (matches the `send_frame(sid, &[])` FIN convention). The thread ends on
/// EOF/error; on a clean session exit the process exits right after, reaping it.
///
/// `cooked` is true while stdin is a tty that has not reached raw mode. Each
/// chunk read in that state is restored from cooked line endings before it is
/// queued, with `CookedNewlines` carrying the split-CRLF state across reads.
///
/// The flag is sampled AFTER the blocking read returns, so this NARROWS but
/// cannot CLOSE the cooked/raw switch: a line the tty completed while cooked
/// whose reader thread is not scheduled until after the caller clears the flag
/// is classified as raw, and its LF still passes through. Userspace cannot see
/// the tty mode at the instant the kernel delivered those bytes, so a residual
/// of one scheduler delay remains. The caller stores `false` only after
/// `enable_raw_mode`, which makes a chunk read during the switch over-normalize
/// (only a deliberate raw Ctrl-J can differ) rather than under-normalize.
/// The invocation's ONE stdin reader, started on first use: only once a shell
/// actually opened. A refused open must leave fd0 untouched, because the
/// reader thread cannot be stopped and would swallow the keys of the ask
/// menu (and of the retried attempt) that follows a refusal.
pub(crate) struct LazyStdin {
    cooked: Arc<AtomicBool>,
    rx: Option<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl LazyStdin {
    pub(crate) fn new(cooked: Arc<AtomicBool>) -> Self {
        LazyStdin { cooked, rx: None }
    }
    pub(crate) fn get(&mut self) -> &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>> {
        let cooked = self.cooked.clone();
        self.rx.get_or_insert_with(|| spawn_stdin_reader(cooked))
    }
}

pub(crate) fn spawn_stdin_reader(
    cooked: Arc<AtomicBool>,
) -> tokio::sync::mpsc::UnboundedReceiver<Vec<u8>> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 16 * 1024];
        let mut newlines = CookedNewlines::default();
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = tx.send(Vec::new()); // EOF sentinel
                    break;
                }
                Ok(n) => {
                    if queue_stdin_chunk(
                        &mut newlines,
                        &buf[..n],
                        cooked.load(Ordering::Acquire),
                        &tx,
                    ).is_err() {
                        break; // the client hung up
                    }
                }
            }
        }
    });
    rx
}

/// Send `data` to the peer over one L2 stream, split into transport-sized frames.
/// `Err(())` means a frame was rejected (the link is gone); the caller stashes the
/// unsent input for the next attach so a keystroke typed at the drop is not lost.
async fn send_frames_chunked(
    t: &Arc<dyn Transport>,
    sid: u32,
    data: &[u8],
) -> std::result::Result<(), ()> {
    let cap = t.max_payload().max(1);
    for chunk in data.chunks(cap) {
        if t.send_frame(sid, 0, chunk).await.is_err() {
            return Err(());
        }
    }
    Ok(())
}

/// #927: a deliberate end of THIS client process (SIGHUP when its terminal
/// window closes, SIGTERM, SIGQUIT) is a hangup, not a dropped link. A dropped
/// link keeps the remote shell for a reattach; a client that is going away
/// will never reattach (its session id lives only in this process), so the
/// shell it leaves behind is an orphan holding a PTY slot until the reaper.
///
/// The signal task asks the live cold attachment to send `pty-close` for the
/// session (the same explicit end the browser's close button sends) and waits
/// a bounded moment for it to go out before the process exits. With no cold
/// attachment up (warm bridge, mid-reconnect) the process exits at once: the
/// warm bridge's daemon sees its client's socket hang up and ends the session
/// itself, and a session mid-reconnect is left to the detached bounds.
///
/// Windows: there is no warm bridge (the control socket is unix-only), and
/// `termination_signal` never fires there, so a closed console is seen by the
/// peer as a dropped link: the shell is detached, not ended, and the detached
/// bounds (10 minutes idle, `MAX_DETACHED_PER_PEER` per device) end it.
#[derive(Clone)]
struct Hangup {
    req: tokio::sync::watch::Receiver<bool>,
    /// True while a cold attachment can carry the `pty-close`.
    attached: Arc<AtomicBool>,
    /// Signalled once the `pty-close` went out and the peer answered (bounded).
    sent: Arc<tokio::sync::Notify>,
}

/// Marks a cold attachment as able to carry a hangup for as long as it lives.
struct AttachedMark<'a>(&'a AtomicBool);

impl<'a> AttachedMark<'a> {
    fn set(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        AttachedMark(flag)
    }
}

impl Drop for AttachedMark<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The session name `TUNLION_SHELL_SESSION` gives, when it is a usable one.
fn named_session_id() -> Option<String> {
    std::env::var("TUNLION_SHELL_SESSION")
        .ok()
        .filter(|s| !s.is_empty() && s.len() <= 64)
}

/// Whether this client's session is named, i.e. meant to outlive the client.
fn named_session() -> bool {
    named_session_id().is_some()
}

/// A refusal for capacity (the peer's shell or stream limit), as opposed to
/// one for permission. Every capacity reason keeps this wire prefix. Pure.
fn is_capacity_refusal(reason: &str) -> bool {
    reason.trim_start().starts_with("too many streams")
}

/// How long a hangup waits for the acceptor to confirm it ended the session.
/// The `pty-close` is one control frame; the answer is the stream's close.
const HANGUP_CONFIRM: Duration = Duration::from_millis(1500);

/// One attach to the peer's PTY over a freshly-established link: open/reattach the
/// `session_id`, bridge stdio, and return why it ended. Raw mode is owned by the
/// caller (held across reconnects), so this only does size/resize/IO. `stdin_rx`
/// is the shared, invocation-long stdin source (see `spawn_stdin_reader`); `pending`
/// carries input pulled-but-unsent when the previous attach dropped, so a keystroke
/// at the seam survives the reconnect.
#[allow(clippy::too_many_arguments)]
async fn pty_attach_once(
    server: &str,
    peer: &crate::device_names::DeviceAddr,
    relay: bool,
    role: &'static str,
    session_id: &str,
    term: &str,
    cmd: &str,
    interactive: bool,
    resume: bool,
    raw: &mut Option<RawGuard>,
    stdin_rx: &mut LazyStdin,
    pending: &mut Option<Vec<u8>>,
    received: &mut u64,
    cooked: &Arc<AtomicBool>,
    hangup: &Hangup,
) -> Result<PtyOutcome> {
    // Bound the connect so an unreachable peer fails with a clear message
    // instead of hanging forever. Override with TUNLION_CONNECT_SECS.
    let connect_secs: u64 = std::env::var("TUNLION_CONNECT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(45);
    let (t, rx, guard, mut diag) = match tokio::time::timeout(
        std::time::Duration::from_secs(connect_secs),
        bring_up_to_known(server, &peer, relay, role),
    )
    .await
    {
        Ok(inner) => inner?,
        Err(_) => {
            bail!("connect timeout: couldn't reach '{peer}' in {connect_secs}s", peer = peer.shown());
        }
    };
    guard.forget();
    let mux = Mux::new(t, crate::host_impl::cli_host());
    let pump = tokio::spawn(pump_initiator(rx, mux.clone()));

    diag.enter(crate::diag::Phase::L2Open);
    let sid = mux.alloc_sid();
    let mut rx_pipe = mux
        .register(sid)
        .await
        .ok_or_else(|| anyhow!("pty open: sid {sid:#x} already in use"))?;

    // Register the open waiter BEFORE the pty-open goes out, so an ack/close that
    // races back cannot be lost. Only the FIRST attach needs this: a resume that
    // finds no session is a clean end (the acceptor says "no such session"), not a
    // denial, and exit 0 is correct there.
    let ack_rx = if resume {
        None
    } else {
        Some(mux.arm_open_ack(sid).await)
    };

    // Real terminal: query the ACTUAL tty size (crossterm asks the tty via
    // ioctl), NOT the COLUMNS/LINES shell vars which are usually unexported and
    // leave a TUI rendering at a stale size. Fall back to env/defaults for a pipe.
    let (cols, rows) = if interactive {
        crate::platform::terminal_size().unwrap_or(filament_peerloop::shell::UNKNOWN_SIZE)
    } else {
        (
            std::env::var("COLUMNS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(80u16),
            std::env::var("LINES")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(24u16),
        )
    };
    // `session` makes reconnects REATTACH the same shell (acceptor keys it per
    // verified device); a fresh per-invocation id means two `tunlion shell` runs
    // never collide. `term` is forwarded so the remote matches THIS terminal.
    mux.transport()
        .send_control(&{
            let mut ctl = json!({
                "type": "pty-open", "sid": sid, "session": session_id,
                "cols": cols, "rows": rows, "term": term, "resume": resume,
            });
            // A reattach says how much output it already has, so the acceptor
            // replays only what was missed.
            if resume {
                ctl["resume_from"] = json!(*received);
            }
            if !cmd.is_empty() {
                ctl["cmd"] = json!(cmd);
            }
            // The person chose to ask for access if this is refused.
            if let Some(ask) = crate::access_ask::pty_ask().filter(|_| !resume) {
                ctl["ask"] = ask.to_json();
            }
            if let Some(account) = crate::login_target::requested() {
                ctl["as"] = json!(account);
            }
            ctl
        })
        .await?;
    diag.up("tunnel", "datachannel-or-direct");

    // Exit 0 must mean "the peer told me it opened". Wait (bounded) for the
    // pty-open-ack before committing to the session, so a refusal, a silent
    // close, or a black hole all become nonzero instead of an empty-success.
    // `-- true` stays exit 0: the ack arrives, then the clean l2-close follows.
    if let Some(ack_rx) = ack_rx {
        let outcome = tokio::time::timeout(Duration::from_secs(10), ack_rx).await;
        match outcome {
            Ok(Ok(OpenOutcome::Opened(_))) => {}
            Ok(Ok(OpenOutcome::Refused(reason))) => {
                mux.drop_stream(sid).await;
                pump.abort();
                return Ok(PtyOutcome::Refused(reason));
            }
            Ok(Ok(OpenOutcome::ClosedWithoutAck)) => {
                mux.drop_stream(sid).await;
                pump.abort();
                return Ok(PtyOutcome::Unconfirmed(format!(
                    "could not confirm '{peer}' opened a shell (the connection closed before it answered)",
                    peer = peer.shown()
                )));
            }
            Ok(Err(_)) => {
                mux.drop_stream(sid).await;
                pump.abort();
                return Ok(PtyOutcome::Unconfirmed(format!(
                    "could not confirm '{peer}' opened a shell (the link closed)",
                    peer = peer.shown()
                )));
            }
            Err(_) => {
                mux.drop_stream(sid).await;
                pump.abort();
                return Ok(PtyOutcome::Unconfirmed(format!(
                    "no answer from '{peer}' - it may be unresponsive or running a build that does not ack shell opens",
                    peer = peer.shown()
                )));
            }
        }
    }

    // Enable raw mode LAZILY, AFTER the establishment status lines have printed in
    // cooked mode (so `\n` still does CR+LF and they don't "staircase"). Held in
    // the caller's scope so it persists across reconnects and is restored on exit.
    // On a reconnect raw is already on; the acceptor's buffer replay redraws the
    // screen cleanly anyway.
    if interactive && raw.is_none() {
        scrub_typeahead(stdin_rx.get(), pending);
        *raw = Some(RawGuard::enable()?);
        // Only now is new input raw. The reader samples the flag after each
        // blocking read, so clearing it here narrows (but does not close) the
        // cooked/raw switch; see spawn_stdin_reader.
        cooked.store(false, Ordering::Release);
    }

    // Forward terminal resizes to the remote PTY (acceptor handles `pty-resize`).
    #[cfg(unix)]
    let winch = if interactive {
        let t_resize = mux.transport();
        Some(tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sig = match signal(SignalKind::window_change()) {
                Ok(s) => s,
                Err(_) => return,
            };
            while sig.recv().await.is_some() {
                if let Some((c, r)) = crate::platform::terminal_size() {
                    let _ = t_resize
                        .send_control(
                            &json!({ "type": "pty-resize", "sid": sid, "cols": c, "rows": r }),
                        )
                        .await;
                }
            }
        }))
    } else {
        None
    };

    let t_in = mux.transport();
    // Input buffered-but-unsent by the PREVIOUS (dropped) attach goes out first, so
    // a keystroke typed right at the seam survives the reconnect. If this link is
    // already dead, keep it stashed and report a drop so the loop reattaches again.
    if let Some(buf) = pending.take() {
        if send_frames_chunked(&t_in, sid, &buf).await.is_err() {
            *pending = Some(buf);
            #[cfg(unix)]
            if let Some(w) = winch {
                w.abort();
            }
            mux.drop_stream(sid).await;
            pump.abort();
            return Ok(PtyOutcome::Dropped);
        }
    }

    // Stream remote output to stdout AND forward local input, driven by the SHARED
    // stdin reader (see `spawn_stdin_reader`) so reconnects never spawn a second
    // fd0 consumer. End when the pipe closes (shell exit OR link death) - disambiguated
    // by the transport's liveness. A 2s liveness poll is the backstop for a silent
    // black-hole that never closes the pipe.
    let mut stdout = tokio::io::stdout();
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.tick().await; // consume the immediate tick
    let mut stdin_done = false; // fd0 hit EOF: stop reading it, keep pumping stdout
    let dropped;
    let mut close_reason: Option<filament_peerloop::refusal::Refused> = None;
    let mut hangup_req = hangup.req.clone();
    // Cleared on every way out of this attach, `?` included.
    let _attached = AttachedMark::set(&hangup.attached);
    loop {
        tokio::select! {
            // #927: this client is being closed on purpose. End the remote
            // session explicitly, wait (bounded) for the acceptor's close of
            // this stream, then let the signal task exit the process.
            Ok(()) = hangup_req.changed() => {
                let _ = mux
                    .transport()
                    .send_control(&json!({ "type": "pty-close", "session": session_id }))
                    .await;
                let _ = tokio::time::timeout(HANGUP_CONFIRM, async {
                    while let Some(Some(_)) = rx_pipe.recv().await {}
                })
                .await;
                hangup.sent.notify_one();
                // The signal task owns the exit (and its status code).
                std::future::pending::<()>().await;
            }
            item = rx_pipe.recv() => match item {
                Some(Some(bytes)) => {
                    stdout.write_all(&bytes).await?;
                    stdout.flush().await?;
                    *received += bytes.len() as u64;
                }
                // Pipe closed: clean exit (l2-close, link still alive), a mid-session
                // denial (l2-close{err}, the revoke case), or a drop.
                _ => {
                    dropped = !writable(&mux.transport());
                    close_reason = mux.take_close_err(sid).await;
                    break;
                }
            },
            chunk = stdin_rx.get().recv(), if !stdin_done => match chunk {
                // Empty Vec = fd0 EOF: send the FIN once, then stop reading stdin but
                // keep draining remote output until the shell actually closes.
                Some(c) if c.is_empty() => { let _ = t_in.send_frame(sid, 0, &[]).await; stdin_done = true; }
                Some(c) => {
                    if send_frames_chunked(&t_in, sid, &c).await.is_err() {
                        // Link died mid-send: stash the input for the next attach and
                        // reconnect rather than lose it.
                        *pending = Some(c);
                        dropped = true;
                        break;
                    }
                }
                None => { stdin_done = true; } // shared reader gone (only at shutdown)
            },
            _ = ticker.tick() => {
                if !writable(&mux.transport()) { dropped = true; break; }
            }
        }
    }

    drop(_attached);
    #[cfg(unix)]
    if let Some(w) = winch {
        w.abort();
    }
    mux.drop_stream(sid).await;
    // Only send our own l2-close on a CLEAN exit. On a drop the link is gone and,
    // crucially, an l2-close would tell the acceptor to END the session we want
    // to reattach - so we stay silent and let it buffer for the reattach.
    if !dropped {
        let _ = mux
            .transport()
            .send_control(&json!({ "type": "l2-close", "sid": sid }))
            .await;
    }
    pump.abort();
    // A link the peer cut ends every stream on it: that is a refusal with the
    // peer's reason, never a clean exit or a drop to reattach.
    let close_reason = close_reason.or_else(|| mux.link_revoked().map(|v| filament_peerloop::refusal::Refused::from_revoked(&v)));
    match close_reason {
        // A resume that finds no session is the shell having exited: the
        // common case is `exit` in a shell opened over the warm link, which
        // hands off to this resume-only attach. Reported as a refusal it
        // printed "shell refused ... no such session", exited 1, and left the
        // terminal raw. It is a clean end.
        Some(reason) if resume && reason.reason.trim() == NO_SUCH_SESSION => Ok(PtyOutcome::Exited),
        // A mid-session denial (revoke): nonzero with the reason, never a clean
        // exit that would carry a `&&` pipeline forward (#223).
        Some(reason) => Ok(PtyOutcome::Refused(reason)),
        None if dropped => Ok(PtyOutcome::Dropped),
        None => Ok(PtyOutcome::Exited),
    }
}

/// The peer's answer to a warm REATTACH: `None` when the session is gone (the
/// shell exited while the link was down, a clean end), else the reason the
/// session ended. Pure.
fn warm_resume_refused(reason: &str) -> Option<&str> {
    if reason.trim() == NO_SUCH_SESSION {
        None
    } else {
        Some(reason)
    }
}

/// How a warm session ended, from the client's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WarmEnd {
    /// The shell exited (the daemon recorded a clean close on a live link).
    Exited,
    /// The bridge ended without that marker: possibly a link drop, so the
    /// caller makes a resume-only attach. An older daemon always lands here.
    Ended,
}

/// How a live shell that its access ended under says so: the one ended
/// sentence exec says too ([`crate::refusal::ended_text`]), never the wire
/// reason; any other scoped end in its own words. Pure but for the clock.
fn scoped_end_words(peer: &crate::device_names::DeviceAddr, reason: &str) -> String {
    match filament_peerloop::refusal::grant_ended_from_reason(reason) {
        Some((action, end)) => crate::refusal::ended_text("shell", peer, &action, end, crate::capability::now_secs()),
        None => reason.to_string(),
    }
}

/// Map the daemon's record of a finished warm bridge. Pure. A scoped reason
/// is the error the user sees; nothing recorded is treated as a drop.
fn warm_end_from(peer: &crate::device_names::DeviceAddr, end: crate::ctl::DaemonReply<Option<crate::ctl::WarmPtyEnd>>) -> Result<WarmEnd> {
    match end {
        crate::ctl::DaemonReply::Answered(Some(crate::ctl::WarmPtyEnd::Reason(reason))) => Err(anyhow!("{}", scoped_end_words(peer, &reason.reason))),
        crate::ctl::DaemonReply::Answered(Some(crate::ctl::WarmPtyEnd::Exited)) => Ok(WarmEnd::Exited),
        // Nothing recorded: a possible drop, resumed.
        crate::ctl::DaemonReply::Answered(None) => Ok(WarmEnd::Ended),
        // The daemon did not say how it ended: resumed too, and the reattach
        // asks the daemon again, which then says what it knows.
        crate::ctl::DaemonReply::Refused(_) | crate::ctl::DaemonReply::NoAnswer(_) => Ok(WarmEnd::Ended),
    }
}

/// How long a dropped session keeps retrying: a bit under the acceptor's
/// detached-session reaper, counted from the last time the session was up.
#[derive(Debug, Clone, Copy)]
struct ReconnectWindow {
    last_up: std::time::Instant,
}

impl ReconnectWindow {
    fn new(now: std::time::Instant) -> Self {
        ReconnectWindow { last_up: now }
    }

    /// The session was up until `now` (an attach just ended).
    fn mark_up(&mut self, now: std::time::Instant) {
        self.last_up = now;
    }

    fn limit() -> Duration {
        SESSION_DETACHED_IDLE.saturating_sub(Duration::from_secs(30))
    }

    fn expired(&self, now: std::time::Instant) -> bool {
        now.saturating_duration_since(self.last_up) > Self::limit()
    }
}

/// Warm fast path for `tunlion shell`: if the local daemon already holds a link to
/// `peer`, open the PTY over it (via the control socket) and bridge this process's
/// stdio to it - raw mode + SIGWINCH forwarded as a `resize` op. Returns
/// `Some(result)` once it has handled the session (stdio EOF = shell exit or a
/// warm-link drop -> we exit), or `None` when there is no warm link, so the caller
/// falls through to the cold resumable path.
async fn try_warm_pty(
    peer: &crate::device_names::DeviceAddr,
    session: &str,
    term: &str,
    cmd: &str,
    interactive: bool,
    raw: &mut Option<RawGuard>,
    stdin_rx: &mut LazyStdin,
    pending: &mut Option<Vec<u8>>,
    received: &mut u64,
    cooked: &Arc<AtomicBool>,
    resume_from: Option<u64>,
) -> Option<Result<WarmEnd>> {
    let (cols, rows) = crate::platform::terminal_size().unwrap_or(filament_peerloop::shell::UNKNOWN_SIZE);
    // `Err(Some(reason))` means the DAEMON answered. A `refused:` reason is the
    // PEER's answer relayed back, and it is definitive: returning None here would
    // send the caller down the cold path, which for a fleet peer dies at name
    // resolution and reports "can't reach ... may be offline" for a peer that is
    // demonstrably reachable and simply said no.
    let keep = named_session();
    let sock = match crate::ctl::try_pty_reason(peer.address_form(), session, cols, rows, term, cmd, keep, resume_from).await {
        crate::ctl::DaemonReply::Answered(sock) => sock,
        crate::ctl::DaemonReply::Refused(crate::ctl::DaemonNo::Peer(said)) => {
            let refused = crate::refusal::from_client(said);
            // A reattach that finds no session is the shell having exited
            // while the link was down: a clean end, as on the cold path. Any
            // other answer to a reattach is the session ending, never a
            // question to ask.
            if resume_from.is_some() {
                return Some(match warm_resume_refused(&refused.reason) {
                    None => Ok(WarmEnd::Exited),
                    Some(why) => Err(anyhow!("{}", crate::refusal::head(&peer, "the shell", &why))),
                });
            }
            return Some(Err(crate::access_ask::refused_from("a shell", &peer, &refused)));
        }
        // The daemon's own no (no warm path) or no answer from it: the cold
        // path is the other way, with its own words when it fails.
        crate::ctl::DaemonReply::Refused(crate::ctl::DaemonNo::Daemon(_)) | crate::ctl::DaemonReply::NoAnswer(_) => return None,
    };
    if let Some(from) = resume_from {
        crate::ui::debug(&format!(
            "tunlion shell: reattached the session over this device's daemon link to '{peer}' ({from} bytes already shown)",
            peer = peer.address_form()
        ));
    }
    if interactive {
        crate::ui::trace(&format!(
            "tunlion: reusing warm link to '{peer}' for pty (no establish)",
            peer = peer.address_form()
        ));
        if raw.is_none() {
            scrub_typeahead(stdin_rx.get(), pending);
            match RawGuard::enable() {
                Ok(g) => *raw = Some(g),
                Err(e) => return Some(Err(e)),
            }
            cooked.store(false, Ordering::Release);
        }
        // Forward SIGWINCH as a `resize` control op (a fresh short connection
        // each time). Windows has no SIGWINCH, and its cold path forwards no
        // resize either.
        #[cfg(unix)]
        let winch = {
            let session_owned = session.to_string();
            Some(tokio::spawn(async move {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sig = match signal(SignalKind::window_change()) {
                    Ok(s) => s,
                    Err(_) => return,
                };
                while sig.recv().await.is_some() {
                    if let Some((c, r)) = crate::platform::terminal_size() {
                        crate::ctl::try_resize(&session_owned, c, r).await;
                    }
                }
            }))
        };
        #[cfg(not(unix))]
        let winch: Option<tokio::task::JoinHandle<()>> = None;
        let r = pump_warm_pty_stdio(sock, stdin_rx.get(), pending, received).await;
        if let Some(w) = winch {
            w.abort();
        }
        let r = match r {
            Ok(()) => warm_end_from(&peer, crate::ctl::warm_pty_end_reason(session).await),
            Err(error) => Err(error),
        };
        Some(r)
    } else {
        // One-shot (scripted): no raw mode, no SIGWINCH, just stream output.
        crate::ui::trace(&format!(
            "tunlion: reusing warm link to '{peer}' for one-shot pty",
            peer = peer.address_form()
        ));
        // A scoped close (revoked, expired, forgotten) is still recorded by
        // the daemon bridge even though the socket itself just reaches EOF.
        // Ask for it so a one-shot exits nonzero with the reason instead of
        // reporting a clean shell exit.
        let result = pump_warm_pty_one_shot(sock, stdin_rx.get(), pending).await;
        match result {
            Ok(()) => match crate::ctl::warm_pty_end_reason(session).await {
                crate::ctl::DaemonReply::Answered(Some(crate::ctl::WarmPtyEnd::Reason(reason))) => {
                    Some(Err(anyhow::anyhow!("{}", scoped_end_words(&peer, &reason.reason))))
                }
                // A one-shot is over whichever way its stream ended.
                crate::ctl::DaemonReply::Answered(Some(crate::ctl::WarmPtyEnd::Exited) | None) => Some(Ok(WarmEnd::Exited)),
                // Not a clean exit on no word: whether it was cut is unknown.
                crate::ctl::DaemonReply::Refused(why) => {
                    Some(Err(anyhow::anyhow!("the command's output ended, and the daemon did not say how: {why}")))
                }
                crate::ctl::DaemonReply::NoAnswer(why) => {
                    Some(Err(anyhow::anyhow!("the command's output ended, and the daemon did not say how: {why}")))
                }
            },
            Err(error) => Some(Err(error)),
        }
    }
}

/// `tunlion shell <peer>`: open a PTY shell on the peer and bridge it to this
/// terminal (the CLI sibling of the browser web-shell). On a real terminal it is
/// a FULL interactive client - real tty size, raw mode, SIGWINCH, $TERM - AND
/// RESUMABLE: a per-invocation random session id lets a dropped link reconnect
/// and reattach the SAME live shell (mosh/tmux-style, the acceptor replays its
/// output buffer), so a flaky link (e.g. a Coder workspace reconnecting every
/// ~90s) no longer loses the session. The session id lives only in THIS process,
/// so a separate `tunlion shell` run always gets a fresh shell, never this one.
/// A non-tty stdio (a pipe) keeps the plain cooked, non-resuming bridge.
pub async fn pty_cmd(server: &str, peer: &crate::device_names::DeviceAddr, relay: bool, cmd: Vec<String>) -> Result<()> {
    let one_shot = cmd.join(" ");
    use std::io::IsTerminal;
    let stdin_is_tty = std::io::stdin().is_terminal();
    let interactive = stdin_is_tty && std::io::stdout().is_terminal();
    // Random, per-invocation, in-memory only: distinct runs never collide; only
    // THIS process's reconnects reattach (see the user's "same client" concern).
    // TUNLION_SHELL_SESSION names the session instead, so a later run on THIS
    // device can pick a detached shell back up. The acceptor scopes every
    // session id to the device that proved itself on the link, so a name is
    // never a way into another device's shell.
    let session_id = named_session_id().unwrap_or_else(crate::fresh_secret);
    let term = std::env::var("TERM")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "xterm-256color".into());

    // Raw mode is held for the WHOLE invocation (enabled lazily inside the first
    // attach, AFTER its status lines, so they don't staircase), persists across
    // reconnects, and is restored on every exit path by this guard's Drop.
    let mut raw: Option<RawGuard> = None;
    // The guard's Drop does not run on `process::exit` (every exit below drops
    // it first) nor on a signal from outside: SIGTERM, or
    // SIGHUP when the terminal goes away. Restore the terminal for those too.
    if interactive {
        // A terminal an earlier session left in mouse mode (or a different
        // client entirely) is fixed before anything else is shown.
        reset_terminal_modes(LocalTerminalReset::Entry);
    }
    // #927: the same signals are a HANGUP of the remote session (see `Hangup`),
    // for a scripted session too: its process is going away either way.
    let (hangup_tx, hangup_rx) = tokio::sync::watch::channel(false);
    let hangup = Hangup {
        req: hangup_rx,
        attached: Arc::new(AtomicBool::new(false)),
        sent: Arc::new(tokio::sync::Notify::new()),
    };
    {
        let hangup = hangup.clone();
        tokio::spawn(async move {
            let code = crate::platform::termination_signal().await;
            // A NAMED session is meant to be picked up by a later run: this
            // client leaving only detaches it (the link's drop does that).
            if !named_session()
                && hangup.attached.load(Ordering::Acquire)
                && hangup_tx.send(true).is_ok()
            {
                // Bounded above the confirm wait: a wedged link never holds
                // the exit hostage.
                let _ = tokio::time::timeout(
                    HANGUP_CONFIRM + Duration::from_millis(500),
                    hangup.sent.notified(),
                )
                .await;
            }
            if interactive {
                reset_terminal_modes(LocalTerminalReset::Exit);
                let _ = crossterm::terminal::disable_raw_mode();
                crate::ui::pty_session_end();
            }
            crate::exit_codes::interrupted_exit(code);
        });
    }

    // ONE fd0 reader for the whole invocation, shared across the warm bridge and
    // every cold reattach. tokio's stdin singleton can't be cancelled, so a
    // per-attach reader leaks and swallows input after a reconnect (see
    // `spawn_stdin_reader`). `pending` carries input pulled just as a link died so
    // the reattach re-sends it instead of losing the keystroke.
    //
    // `cooked` follows STDIN, not `interactive`: with a tty stdin and a piped
    // stdout, raw mode is never entered, so the tty stays cooked for the whole
    // session and every line still arrives as LF and needs restoring. Piped
    // stdin (non-interactive) is never normalized: its LF is the script's own
    // line ending.
    let cooked = Arc::new(AtomicBool::new(stdin_is_tty));
    let mut stdin_rx = LazyStdin::new(cooked.clone());
    let mut pending: Option<Vec<u8>> = None;

    // WARM FAST PATH: if the local `up` daemon already holds a (verified, direct)
    // link to `peer`, open the PTY over it - no signaling, no establishment, ~0.2s
    // instead of seconds. A miss / no daemon / no warm link falls through to the
    // cold resumable path below. Skipped under --relay (the user forced relay; a
    // warm link may be direct). It is the same for a typed session, a one-shot
    // command and piped stdio: ONE decision (is there a link?), not one per kind of
    // session. Only a typed session resumes after a drop; a scripted one ends there
    // on either path. A device with no pairing has no cold path, so for it the warm
    // link is the only path and a miss is its refusal or its absence, said as such.
    // Loop state up front so the warm path can hand off INTO the resumable loop
    // instead of returning (the old behavior, which re-logged-in on a warm drop).
    let mut ever_connected = false;
    // When the session was last known up. The reconnect window counts from
    // HERE, so it must be stamped every time an attach (warm or cold) ends a
    // live session, never left at the process start: a warm session that ran
    // longer than the window used to give up after a single failed reattach.
    let mut window = ReconnectWindow::new(std::time::Instant::now());
    let mut backoff = Duration::from_millis(300);
    let mut role: &'static str = "init";
    // Set when a WARM session ended without an exit marker, i.e. possibly a
    // drop. The first cold attach after that is RESUME-ONLY: a warm drop
    // reattaches the SAME live shell/TUI (seamless, no re-login); a clean exit
    // the daemon could not record (an older daemon) finds no session and the
    // acceptor closes it, so we exit cleanly.
    //
    // A clean exit is told apart at the daemon, which sees what the socket
    // cannot: the peer closed the stream while the link was still alive (the
    // same test the cold path makes). It parks an exit marker that
    // `warm_pty_end_reason` returns, and `try_warm_pty` answers
    // `WarmEnd::Exited`. Before that, every `exit` over a warm link paid a cold
    // establish to learn the shell was gone, and on a flaky network hung on it.
    // A probe of the daemon's warm_ptys map cannot answer this (the entry is
    // dropped for both outcomes); the bridge's own view of the link can.
    let mut warm_ended = false;
    // Bytes of this session's output already written to the terminal, across
    // every attach (warm or cold). A reattach sends it so the acceptor replays
    // only what this terminal has not shown yet.
    let mut received: u64 = 0;

    if !relay {
        match try_warm_pty(
            peer,
            &session_id,
            &term,
            &one_shot,
            interactive,
            &mut raw,
            &mut stdin_rx,
            &mut pending,
            &mut received,
            &cooked,
            None,
        )
        .await
        {
            Some(Err(e)) => return Err(e),
            // The daemon saw the peer close the stream on a live link: the
            // shell exited. Done, with no resume-only cold attach (which cost
            // a full establish and printed its diagnostics after every `exit`).
            Some(Ok(WarmEnd::Exited)) => return Ok(()),
            Some(Ok(WarmEnd::Ended)) => {
                // A scripted (non-tty) session does not resume. An interactive
                // one does, with or without a command: `shell box -- htop` over
                // a warm link that drops is the same live program to reattach.
                // (A scripted one-shot never gets here: it answers Exited.)
                if !interactive {
                    return Ok(());
                }
                warm_ended = true;
                role = "reconnect";
                window.mark_up(std::time::Instant::now());
            }
            None => {} // no warm link -> normal cold path below
        }
    }

    loop {
        // Resume-only after any prior connection (warm or cold). If the session
        // is gone (shell exited cleanly on a prior drop), the acceptor returns
        // "no such session" and we exit cleanly instead of spawning a fresh shell.
        let resume = ever_connected || warm_ended;
        // A reattach goes over this device's daemon link first, the way the
        // session opened: a member (a device with no pairing here) has no
        // cold path at all, so before this a member's dropped session could
        // never come back, even once the daemon held its link again. A miss
        // (no daemon, or no link yet) falls through to the cold attach,
        // which a paired device still has and a member answers at once.
        if resume && !relay {
            let from = received;
            match try_warm_pty(
                peer,
                &session_id,
                &term,
                &one_shot,
                interactive,
                &mut raw,
                &mut stdin_rx,
                &mut pending,
                &mut received,
                &cooked,
                Some(from),
            )
            .await
            {
                Some(Ok(WarmEnd::Exited)) => return Ok(()),
                Some(Ok(WarmEnd::Ended)) => {
                    ever_connected = true;
                    window.mark_up(std::time::Instant::now());
                    backoff = Duration::from_millis(300);
                    role = "reconnect";
                    continue;
                }
                Some(Err(e)) => {
                    drop(raw.take());
                    return Err(e);
                }
                None => {}
            }
        }
        match pty_attach_once(
            server,
            peer,
            relay,
            role,
            &session_id,
            &term,
            &one_shot,
            interactive,
            resume,
            &mut raw,
            &mut stdin_rx,
            &mut pending,
            &mut received,
            &cooked,
            &hangup,
        )
        .await
        {
            Ok(PtyOutcome::Exited) => return Ok(()),
            Ok(PtyOutcome::Refused(reason)) => {
                // Cooked mode first: the message must not stair-step, and the
                // exit below skips the guard's Drop.
                drop(raw.take());
                // An approval could lift it: hand it to the ask flow (which
                // offers to ask on a terminal, or fails with the command that
                // asks). Only before anything opened: a refusal of a REattach
                // is the session ending, not a question to ask.
                if !ever_connected && !warm_ended && crate::access_ask::is_askable(&reason) {
                    return Err(crate::access_ask::refused_from("a shell", &peer, &reason));
                }
                // The peer is up and said no. Nonzero with the reason; never a
                // false success that would carry a `&&` pipeline forward.
                // The remedy depends on WHICH refusal, and the acceptor's reason
                // says which: a revoked certificate is not repaired by a grant,
                // a ceiling cannot be widened by one, and a missing grant is not
                // Lockdown: the spec's two lines replace the wire's, no list
                // of fixes (requests spec 2.6), exit 4.
                // Access that ended (its own end, or its owner's End now):
                // the one sentence exec and the live PTY say too, then how to
                // ask again. Never the wire reason itself.
                if let Some((action, end)) = filament_peerloop::refusal::grant_ended_from_reason(&reason.reason) {
                    eprintln!(
                        "{}",
                        crate::refusal::ended_text("shell", &peer, &action, end, crate::capability::now_secs())
                    );
                    return Err(crate::exit_codes::exit_with(4));
                }
                if let Some([first, files]) = crate::refusal::lockdown_refusal(&peer, &reason) {
                    crate::ui::problem(&crate::refusal::refused_by("shell", &peer), &format!("{first}\n  {files}"), &[]);
                    return Err(crate::exit_codes::exit_with(4));
                }
                // "serving is off". `refusal` maps each to its one fix, naming
                // this device the way the peer knows it.
                let hint = match reason.code {
                    Some(code) => {
                        let me = reason
                            .as_name
                            .clone()
                            .or_else(|| crate::refusal::name_from_reason(&reason.reason))
                            .unwrap_or_else(crate::device_names::this_device_name);
                        let (text, cmd) = crate::refusal::remedy_from_reason(code, &peer, &me, &reason.reason);
                        match cmd {
                            Some(c) => format!(
                                "{text} {}",
                                crate::ui::paint(crate::ui::Tone::Brand, &c)
                            ),
                            None => text,
                        }
                    }
                    None => format!(
                        "if this device should have a shell there: {}",
                        crate::refusal::paint_command(&crate::refusal::shell_remedy_command(&peer))
                    ),
                };
                // A capacity refusal is not a missing grant: its reason already
                // says what to do, and the grant hint would send the user to fix
                // a permission they have (#927).
                let steps = if is_capacity_refusal(&reason.reason) { Vec::new() } else { vec![hint] };
                crate::ui::problem(&crate::refusal::refused_by("shell", &peer), &reason.reason, &steps);
                return Err(crate::exit_codes::exit_with(1));
            }
            Ok(PtyOutcome::Unconfirmed(reason)) => {
                drop(raw.take());
                // We could not establish that the peer opened a shell. Say the
                // weaker true sentence rather than a confident wrong one.
                crate::ui::problem(
                    &format!("shell could not be confirmed on '{peer}'", peer = peer.shown()),
                    &reason,
                    &[],
                );
                return Err(crate::exit_codes::exit_with(1));
            }
            Ok(PtyOutcome::Dropped) => {
                // Non-tty (scripted) sessions don't resume; a drop is the end.
                if !interactive {
                    return Ok(());
                }
                ever_connected = true;
                window.mark_up(std::time::Instant::now());
                backoff = Duration::from_millis(300);
                role = "reconnect";
                // The local terminal is the remote PTY display. Writing even to
                // stderr here can overwrite a TUI row or split a partial escape
                // sequence, so reconnect silently and keep it a byte-stream
                // continuation. Connection diagnostics remain in trace logs.
                continue;
            }
            Err(e) => {
                // A first COLD connect (no warm session) failing is fatal. But if a
                // warm session just ended, a failed reattach should RETRY (the mesh
                // may be mid-repair) until the reaper window, not bail.
                if !ever_connected && !warm_ended {
                    drop(raw.take());
                    // A REFUSAL is not a reachability failure, and saying it is
                    // sends the user to `ping`/`doctor` to debug a healthy link.
                    // The peer answers an unauthorized open with an l2-close
                    // carrying a reason, which arrives in milliseconds; report
                    // that instead of the connect-timeout copy.
                    let refused = {
                        let msg = e.to_string();
                        (msg.contains("closed the shell request")
                            || msg.contains("refused")
                            || msg.contains("not authorized")
                            || msg.contains("capability")
                            || msg.contains("not in auth key caps"))
                        .then_some(msg)
                    };
                    if let Some(reason) = refused {
                        // Both verbs here used to be invented: `tunlion pty` and
                        // `tunlion request`. Neither exists, so the hint sent the
                        // user to a command that would not run. main's
                        // printed_hints_name_verbs_that_exist gate caught it on
                        // merge, which is exactly what that gate is for.
                        //
                        // A refused open queues nothing: asking is the person's
                        // choice. Name the command that asks, and the one that
                        // answers an ask on the other side.
                        let facts = crate::refusal::peer_facts(peer.address_form());
                        crate::ui::problem(
                            &format!("tunlion shell: {}", crate::refusal::refused_what(&peer, "the shell")),
                            &reason,
                            &[
                                format!(
                                    "to ask its owner for shell: {}",
                                    crate::ui::paint(
                                        crate::ui::Tone::Brand,
                                        &format!("tunlion shell {} --request", crate::refusal::word(&peer.shown()))
                                    )
                                ),
                                if facts.in_mesh {
                                    format!(
                                        "or its owner grants it outright: {}",
                                        crate::refusal::paint_command(&crate::refusal::owner_grant_shell_text(
                                            &peer,
                                            &crate::refusal::name_from_reason(&reason).unwrap_or_else(crate::device_names::this_device_name),
                                            &facts,
                                        ))
                                    )
                                } else {
                                    format!(
                                        "or '{peer}' pairs this device again, with shell: {}",
                                        crate::ui::paint(crate::ui::Tone::Brand, "tunlion add --for person --allow transfer,shell"),
                                        peer = peer.shown()
                                    )
                                },
                            ],
                        );
                        return Err(crate::exit_codes::exit_with(1));
                    }
                    crate::ui::debug(&format!("tunlion shell: connect failed: {e:#}"));
                    crate::ui::problem(
                        &format!("tunlion shell: can't reach '{peer}'", peer = peer.shown()),
                        &connect_failure_reason(peer, &e),
                        &[
                            format!(
                                "check it's reachable: {}",
                                crate::ui::paint(
                                    crate::ui::Tone::Brand,
                                    &format!("tunlion reach {peer}", peer = peer.shown())
                                )
                            ),
                            format!(
                                "diagnose the connect: {}",
                                crate::ui::paint(
                                    crate::ui::Tone::Brand,
                                    &format!("tunlion doctor {peer}", peer = peer.shown())
                                )
                            ),
                        ],
                    );
                    // 6 = unreachable in the exit-code taxonomy (#393's
                    // exit_codes::ExitKind::Unreachable), the code `exec` and
                    // `send` give for the same "it did not answer" outcome.
                    return Err(crate::exit_codes::exit_with(6));
                }
                crate::ui::debug(&format!("tunlion shell: reattach to '{peer}' failed: {e:#}", peer = peer.address_form()));
                // A reconnect attempt failed. Keep trying until the acceptor would
                // have reaped the detached session (SESSION_DETACHED_IDLE); stop a
                // bit under that so we don't reattach into a fresh shell. A peer
                // on an older build with a shorter window answers the resume with
                // "no such session", which ends cleanly.
                if window.expired(std::time::Instant::now()) {
                    drop(raw.take());
                    crate::render::shell_reconnect_expired();
                    return Ok(());
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
                role = "reconnect";
                continue;
            }
        }
    }
}

/// Build the user-facing message for the case where `tunlion forward` could
/// not bind its local listener because the requested port is in use. The
/// tunnel itself is healthy; only the local bind failed. We suggest
/// lport+1 with a saturating increment so the suggestion is always a valid
/// u16 (the helper is pure so the unit test below can pin the message shape
/// without touching the network).

/// Why a first cold connect failed, in the failure's own words. The shell used
/// to say "couldn't establish a link in 45s" for EVERY failure, including one
/// that failed at once because the device is known only by its key (so a person
/// debugged a link that was healthy). An error that already classifies itself
/// (an unknown device, an unreachable member) is its own sentence; any other is
/// said with its real cause. Pure.
fn connect_failure_reason(peer: &crate::device_names::DeviceAddr, e: &anyhow::Error) -> String {
    if let Some(c) = e.chain().find_map(|c| c.downcast_ref::<crate::exit_codes::Classified>()) {
        return c.msg.clone();
    }
    format!("couldn't establish a link to '{peer}': {e:#}", peer = peer.shown())
}

#[cfg(test)]
mod connect_failure_tests {
    use super::connect_failure_reason;

    #[test]
    fn a_failure_is_said_with_its_cause_not_an_invented_timeout() {
        let instant = anyhow::anyhow!("no known device named 'x', run `tunlion add` first");
        let said = connect_failure_reason(&crate::device_names::DeviceAddr::new("x"), &instant);
        assert!(said.contains("no known device named 'x'"), "{said}");
        assert!(!said.contains("45s"), "an instant failure is not a 45 s timeout: {said}");
        let classified = crate::exit_codes::err(crate::exit_codes::ExitKind::Unreachable, "'x' is reached over the daemon link, which is down");
        assert_eq!(connect_failure_reason(&crate::device_names::DeviceAddr::new("x"), &classified), "'x' is reached over the daemon link, which is down");
    }
}

#[cfg(test)]
mod reconnect_window_tests {
    use super::{ReconnectWindow, WarmEnd, warm_end_from};
    use crate::ctl::WarmPtyEnd;
    use std::time::{Duration, Instant};

    /// The 2026-11-28 incident: a warm shell ran for longer than the window,
    /// the link dropped, and the client gave up after ONE 45 s attempt because
    /// the window was measured from process start. Stamped at the drop, it
    /// keeps retrying for the whole window.
    #[test]
    fn a_long_warm_session_that_drops_retries_for_the_full_window() {
        let start = Instant::now();
        let mut window = ReconnectWindow::new(start);
        // The warm session lasted 20 minutes, then dropped.
        let dropped_at = start + Duration::from_secs(20 * 60);
        window.mark_up(dropped_at);
        // One failed 45 s attempt later: still inside the window.
        assert!(!window.expired(dropped_at + Duration::from_secs(45)));
        // Just under the full window: still retrying.
        assert!(!window.expired(dropped_at + ReconnectWindow::limit()));
        // Past it: give up, before the acceptor reaps the session.
        assert!(window.expired(dropped_at + ReconnectWindow::limit() + Duration::from_secs(1)));
        // The old behavior, measured from process start, had already expired.
        assert!(ReconnectWindow::new(start).expired(dropped_at + Duration::from_secs(45)));
    }

    /// A warm reattach that finds no session is the shell having exited while
    /// the link was down (a clean end); any other answer ends the session
    /// with its reason.
    #[test]
    fn a_warm_reattach_with_no_session_is_a_clean_end() {
        use super::{warm_resume_refused, NO_SUCH_SESSION};
        assert_eq!(warm_resume_refused(NO_SUCH_SESSION), None);
        assert_eq!(warm_resume_refused(&format!(" {NO_SUCH_SESSION}\n")), None);
        assert_eq!(warm_resume_refused("device revoked"), Some("device revoked"));
    }

    #[test]
    fn a_capacity_refusal_is_told_apart_from_a_permission_refusal() {
        use super::is_capacity_refusal;
        assert!(is_capacity_refusal(&filament_peerloop::l2::pty_capacity_reason()));
        assert!(is_capacity_refusal(&filament_peerloop::l2::pty_link_full_reason()));
        assert!(is_capacity_refusal("too many streams"), "an older peer's bare reason");
        assert!(!is_capacity_refusal("shell capability not granted"));
        assert!(!is_capacity_refusal(crate::capability::REVOKED_REASON));
    }

    #[test]
    fn warm_end_maps_exit_reason_and_unknown() {
        use crate::ctl::{DaemonReply, NoAnswer};
        assert_eq!(warm_end_from(&crate::device_names::DeviceAddr::new("mac"), DaemonReply::Answered(Some(WarmPtyEnd::Exited))).unwrap(), WarmEnd::Exited);
        assert_eq!(warm_end_from(&crate::device_names::DeviceAddr::new("mac"), DaemonReply::Answered(None)).unwrap(), WarmEnd::Ended, "unknown is a drop, resumed");
        assert_eq!(warm_end_from(&crate::device_names::DeviceAddr::new("mac"), DaemonReply::NoAnswer(NoAnswer::TimedOut)).unwrap(), WarmEnd::Ended, "no answer is resumed, never an exit");
        let err = warm_end_from(&crate::device_names::DeviceAddr::new("mac"), DaemonReply::Answered(Some(WarmPtyEnd::Reason(tunlion_client::PeerRefusal::plain("revoked"))))).unwrap_err();
        assert_eq!(err.to_string(), "revoked");
    }
}

#[cfg(test)]
mod terminal_reset_tests {
    use super::{LocalTerminalReset, write_local_terminal_reset};

    /// Entry only stops unsolicited input reports. Final exit does that first,
    /// then restores normal keys and cursor visibility. Neither changes screens.
    #[test]
    fn local_reset_bytes_and_order_are_exact() {
        let expected = b"\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?1004l\x1b[?2004l";
        let mut entry = Vec::new();
        write_local_terminal_reset(&mut entry, true, LocalTerminalReset::Entry).unwrap();
        assert_eq!(entry, expected);
        let mut exit = Vec::new();
        write_local_terminal_reset(&mut exit, true, LocalTerminalReset::Exit).unwrap();
        assert_eq!(exit, [expected.as_slice(), b"\x1b[?1l\x1b>\x1b[?25h"].concat());
        for screen in [b"?47".as_slice(), b"?1047", b"?1049"] {
            assert!(!exit.windows(screen.len()).any(|w| w == screen));
        }
    }

    #[test]
    fn redirected_local_stdout_gets_no_reset_bytes_or_flush() {
        struct NotATerminal;
        impl std::io::Write for NotATerminal {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                panic!("redirected stdout must not be written");
            }
            fn flush(&mut self) -> std::io::Result<()> {
                panic!("redirected stdout must not be flushed");
            }
        }
        for phase in [LocalTerminalReset::Entry, LocalTerminalReset::Exit] {
            write_local_terminal_reset(&mut NotATerminal, false, phase).unwrap();
        }
    }

    /// Mouse reports are taken out of typed-ahead input; keystrokes, Enter and
    /// other escape sequences (arrow keys) are kept, in order.
    #[test]
    fn typeahead_keeps_keys_and_drops_mouse_reports() {
        use super::strip_mouse_reports;
        let input = b"ls\x1b[<35;84;9M\x1b[<0;1;2m -la\x1b[35;80;12M\x1b[M #!\r\x1b[A";
        assert_eq!(strip_mouse_reports(input), b"ls -la\r\x1b[A".to_vec());
        assert_eq!(strip_mouse_reports(b"echo G-42\n"), b"echo G-42\n".to_vec());
        // Not a mouse report: two fields, or no terminator yet.
        assert_eq!(strip_mouse_reports(b"\x1b[1;5A"), b"\x1b[1;5A".to_vec());
        assert_eq!(strip_mouse_reports(b"\x1b[<35;84"), b"\x1b[<35;84".to_vec());
    }

    /// Cooked-mode line endings are restored to the CR a raw terminal sends.
    /// Enter in a cooked local tty arrives as LF; a Windows ConPTY shell inserts
    /// that as a new edit line instead of submitting, so the command waits behind
    /// `>>` until a later CR. CRLF is one Enter, and a lone CR must stay one.
    #[test]
    fn cooked_typeahead_newlines_become_cr() {
        use super::normalize_cooked_newlines;
        assert_eq!(normalize_cooked_newlines(b"echo A\n"), b"echo A\r".to_vec());
        assert_eq!(normalize_cooked_newlines(b"echo A\r\n"), b"echo A\r".to_vec());
        assert_eq!(normalize_cooked_newlines(b"echo A\r"), b"echo A\r".to_vec());
        assert_eq!(
            normalize_cooked_newlines(b"a\nb\r\nc\r\n"),
            b"a\rb\rc\r".to_vec(),
            "each cooked line ending is exactly one Enter"
        );
        assert_eq!(
            normalize_cooked_newlines(b"\x1b[A\n\x1b[<35;84;9M\n"),
            b"\x1b[A\r\x1b[<35;84;9M\r".to_vec(),
            "escape sequences pass through untouched"
        );
        assert_eq!(normalize_cooked_newlines(b""), Vec::<u8>::new());
    }

    /// A CRLF split by the reader must still be ONE Enter. Test every possible
    /// split point, plus one byte at a time, because the reader's chunk
    /// boundaries are arbitrary.
    #[test]
    fn cooked_newlines_survive_a_split_at_every_boundary() {
        use super::{CookedNewlines, normalize_cooked_newlines};
        let input = b"a\r\nb\nc\r";
        let expected = normalize_cooked_newlines(input);
        assert_eq!(expected, b"a\rb\rc\r".to_vec());

        for split in 0..=input.len() {
            let mut state = CookedNewlines::default();
            let mut got = state.push(&input[..split]);
            got.extend_from_slice(&state.push(&input[split..]));
            assert_eq!(got, expected, "split after byte {split}");
        }

        let mut state = CookedNewlines::default();
        let mut got = Vec::new();
        for byte in input {
            got.extend_from_slice(&state.push(std::slice::from_ref(byte)));
        }
        assert_eq!(got, expected, "one byte per read");
    }

    /// Several split CRLFs in a row, and a lone CR followed by a non-LF byte:
    /// the state must not turn one Enter into two, nor eat the next key.
    #[test]
    fn cooked_newlines_multiple_splits_and_lone_cr() {
        use super::CookedNewlines;
        let mut state = CookedNewlines::default();
        let mut got = Vec::new();
        let chunks: [&[u8]; 5] = [b"a\r", b"\n", b"b\r", b"\n", b"c\n"];
        for chunk in chunks {
            got.extend_from_slice(&state.push(chunk));
        }
        assert_eq!(got, b"a\rb\rc\r".to_vec());

        let mut state = CookedNewlines::default();
        assert_eq!(state.push(b"x\r"), b"x\r".to_vec());
        assert_eq!(
            state.push(b"y"),
            b"y".to_vec(),
            "a lone CR must not eat the next ordinary byte"
        );
        assert_eq!(state.push(b"\n"), b"\r".to_vec(), "a later LF is its own Enter");
    }

    /// An empty chunk is a no-op: it neither emits nor forgets a split CRLF.
    #[test]
    fn cooked_newlines_empty_chunk_changes_nothing() {
        use super::CookedNewlines;
        let mut state = CookedNewlines::default();
        assert!(state.push(b"").is_empty());
        assert_eq!(state.push(b"a\r"), b"a\r".to_vec());
        assert!(state.push(b"").is_empty());
        assert_eq!(state.push(b"\nb"), b"b".to_vec(), "the CRLF stays one Enter");
    }

    #[test]
    fn suppressed_split_lf_is_not_queued_as_eof() {
        use super::{CookedNewlines, queue_stdin_chunk};
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut state = CookedNewlines::default();
        queue_stdin_chunk(&mut state, b"a\r", true, &tx).unwrap();
        // CR is emitted immediately, without waiting for the next read.
        assert_eq!(rx.try_recv().unwrap(), b"a\r".to_vec());
        queue_stdin_chunk(&mut state, b"\n", true, &tx).unwrap();
        assert!(matches!(rx.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)));
        queue_stdin_chunk(&mut state, b"b\n", true, &tx).unwrap();
        assert_eq!(rx.try_recv().unwrap(), b"b\r".to_vec());
        queue_stdin_chunk(&mut state, b"raw\n\r\n", false, &tx).unwrap();
        assert_eq!(rx.try_recv().unwrap(), b"raw\n\r\n".to_vec());
        // The actual EOF path still sends exactly one empty sentinel.
        tx.send(Vec::new()).unwrap();
        assert!(rx.try_recv().unwrap().is_empty());
    }

    /// The reader honors its flag: raw/piped input passes LF and CR through
    /// exactly, and clears any stale split-CRLF state.
    #[test]
    fn raw_and_piped_input_passes_through_unchanged() {
        use super::{CookedNewlines, normalize_stdin_chunk};
        let mut state = CookedNewlines::default();
        assert_eq!(
            normalize_stdin_chunk(&mut state, b"a\nb\r\nc\rd", false),
            b"a\nb\r\nc\rd".to_vec()
        );

        // A cooked chunk ends in CR, then the terminal goes raw: the raw LF
        // must pass, not be consumed as the second half of a cooked CRLF.
        let mut state = CookedNewlines::default();
        assert_eq!(normalize_stdin_chunk(&mut state, b"x\r", true), b"x\r".to_vec());
        assert_eq!(normalize_stdin_chunk(&mut state, b"\ny", false), b"\ny".to_vec());
        // And the cleared state cannot eat a cooked LF if normalization resumes.
        assert_eq!(normalize_stdin_chunk(&mut state, b"\nz", true), b"\rz".to_vec());
    }

    /// The whole typeahead scrub (mouse removal + newline restoration), as the
    /// client uses it before entering raw mode. This is the regression cell: with
    /// the LF left in place, a Windows shell never ran the first typed command.
    #[test]
    fn typeahead_scrub_restores_enter_and_strips_mouse() {
        use super::scrub_typeahead;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tx.send(b"echo one\n".to_vec()).unwrap();
        tx.send(b"echo two\r\n".to_vec()).unwrap();
        tx.send(b"\x1b[<35;84;9M".to_vec()).unwrap();
        let mut pending = None;
        scrub_typeahead(&mut rx, &mut pending);
        assert_eq!(pending.as_deref(), Some(b"echo one\recho two\r".as_slice()));
    }
}
